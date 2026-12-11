package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMergePublishedListings(t *testing.T) {
	a, admin, owner, _ := galleryFixture(t)
	first, old := publishImageFixture(t, a, owner, 40000010, "1.0", "first.png")
	e := exampleExtraction()
	e.Name, e.Version, e.ImageURL = "Renamed Fishing", "1.2", "https://example.org/second.png"
	last := seedCandidate(t, a, 40000020, e)
	var create int64
	id, err := a.publishCandidate(context.Background(), last.ID, owner.ID, nil, &create, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.importCandidateImage(context.Background(), last, id, owner.ID, nil); err != nil {
		t.Fatal(err)
	}
	keep, err := a.readMod(id)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := a.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO mod_redirects VALUES(1000,?)", old.ID)
	exec("INSERT INTO mod_overviews VALUES(?,?)", id, last.PostID)
	exec("INSERT INTO mod_thread_updates VALUES(?,0)", id)
	exec("INSERT INTO audit_jobs(mod_id,revision,version,url,state,error) VALUES(?,?,?,?,'failed','old review')", old.ID, old.Revision, old.Version, old.DownloadURL)
	exec("UPDATE mods SET description='Edited by operator' WHERE id=?", id)
	keep.Description = "Edited by operator"
	reviewer := client(a, "192.0.2.7")
	reviewer.provision(t, "review_user", "reviewer")
	status(t, reviewer.request("PUT", modPath(keep)+"/approval", map[string]any{"approved": true, "revision": keep.Revision}, nil), 200)
	for _, v := range []struct {
		c     *testClient
		m     mod
		value int
	}{{reviewer, old, -1}, {reviewer, keep, 1}, {admin, old, 1}} {
		status(t, v.c.request("PUT", modPath(v.m)+"/vote", map[string]int{"value": v.value}, nil), 200)
	}
	path := fmt.Sprintf("/api/admin/mods/%d/merge/%d", id, old.ID)
	w := admin.request("GET", path, nil, nil)
	status(t, w, 200)
	preview := readJSON[modMergePreview](t, w)
	if preview.Keep.ID != id || preview.Duplicate.ID != old.ID || preview.Duplicate.Entries != 1 {
		t.Fatal(preview)
	}
	body := map[string]string{"etag": preview.ETag}
	// A late failure after staging images must roll back the whole merge.
	exec("CREATE TRIGGER abort_merge BEFORE DELETE ON mods BEGIN SELECT RAISE(ABORT,'test rollback'); END")
	status(t, admin.request("POST", path, body, nil), 500)
	assertImagePair(t, a, old.ImageURL, true)
	files, err := os.ReadDir(filepath.Join(a.cfg.DataDir, "uploads"))
	if err != nil || len(files) != 4 {
		t.Fatal(files, err)
	}
	exec("DROP TRIGGER abort_merge")
	status(t, admin.request("POST", path, body, nil), 200)
	status(t, admin.request("POST", path, body, nil), 404)
	after, err := a.readMod(id)
	if err != nil || fingerprint(after) != fingerprint(keep) || after.UserID != keep.UserID || after.Revision != keep.Revision || after.Approval != "current" || after.Rating != 2 || after.CreatedAt != first.Source.Time || after.UpdatedAt != last.Source.Time {
		t.Fatal(after, err)
	}
	traveler := client(a, "192.0.2.99")
	traveler.voteCookie = admin.voteCookie
	if got := readJSON[mod](t, traveler.request("GET", modPath(keep), nil, nil)); got.MyVote != 1 || got.Rating != 2 {
		t.Fatal("moved vote lost its browser binding", got)
	}
	history, err := readModHistory(context.Background(), a.db, id)
	if err != nil || len(history) != 2 || history[0].PostID != first.PostID || history[1].PostID != last.PostID {
		t.Fatal(history, err)
	}
	var source int64
	var fp string
	if err = a.db.QueryRow("SELECT post_id,fingerprint FROM mod_sources WHERE mod_id=?", id).Scan(&source, &fp); err != nil || source != last.PostID || fp == fingerprint(after) {
		t.Fatal("manual hold or current source lost", source, err)
	}
	var enabled bool
	if err = a.db.QueryRow("SELECT enabled FROM mod_thread_updates WHERE mod_id=?", id).Scan(&enabled); err != nil || enabled {
		t.Fatal("thread update preference lost", err)
	}
	var count int
	if err = a.db.QueryRow("SELECT COUNT(*) FROM mod_overviews WHERE mod_id=?", id).Scan(&count); err != nil || count != 0 {
		t.Fatal("overview still current", count, err)
	}
	gallery := readJSON[[]modImage](t, admin.request("GET", modPath(keep)+"/images", nil, nil))
	if len(gallery) != 2 || gallery[1].PostID != first.PostID || gallery[1].Version != old.Version || !validLocalImage(gallery[1].ImageURL, id) {
		t.Fatal(gallery)
	}
	assertImagePair(t, a, gallery[1].ImageURL, true)
	assertImagePair(t, a, old.ImageURL, false)
	review := readJSON[struct {
		Reports []auditPublicReport
		Summary auditPublicSummary
	}](t, admin.request("GET", modPath(keep)+"/security-review", nil, nil))
	if len(review.Reports) != 1 || review.Reports[0].Current || review.Reports[0].Fresh || review.Reports[0].Summary != "old review" || review.Summary.Reviewed != 0 {
		t.Fatal(review)
	}
	for _, retired := range []int64{old.ID, 1000} {
		w := admin.request("GET", fmt.Sprintf("/api/mods/%d/history", retired), nil, nil)
		status(t, w, 308)
		if w.Header().Get("Location") != modPath(keep)+"/history" {
			t.Fatal(w.Header())
		}
	}
	status(t, admin.request("DELETE", modPath(old), nil, nil), 404)
	status(t, admin.request("DELETE", modPath(keep), nil, nil), 200)
	assertImagePair(t, a, gallery[1].ImageURL, false)
	if err = a.db.QueryRow("SELECT COUNT(*) FROM merged_audit_jobs").Scan(&count); err != nil || count != 0 {
		t.Fatal("orphaned archived review", count, err)
	}
}

func TestMergeRequiresAdminAndCurrentPair(t *testing.T) {
	a := testApp(t)
	admin := client(a, "192.0.2.1")
	admin.provision(t, "operator", "admin")
	author := client(a, "192.0.2.2")
	author.register(t, "author")
	keep, old := author.addMod(t, "Current"), admin.addMod(t, "Duplicate")
	path := fmt.Sprintf("/api/admin/mods/%d/merge/%d", keep.ID, old.ID)
	status(t, client(a, "192.0.2.3").request("GET", path, nil, nil), 401)
	status(t, author.request("GET", path, nil, nil), 403)
	w := admin.request("GET", path, nil, nil)
	status(t, w, 200)
	body := map[string]string{"etag": readJSON[modMergePreview](t, w).ETag}
	status(t, author.request("POST", path, body, nil), 403)
	status(t, admin.request("POST", path, body, map[string]string{"X-CSRF-Token": ""}), 403)
	bearer := client(a, "192.0.2.4")
	bearer.token = readJSON[map[string]any](t, admin.request("POST", "/api/tokens", map[string]string{"name": "limited"}, nil))["token"].(string)
	status(t, bearer.request("POST", path, body, nil), 403)
	status(t, admin.request("GET", fmt.Sprintf("/api/admin/mods/%d/merge/%d", keep.ID, keep.ID), nil, nil), 400)
	old.Description = "Intervening edit"
	status(t, admin.request("PUT", modPath(old), old.modInput, nil), 200)
	status(t, admin.request("POST", path, body, nil), 409)
	w = admin.request("GET", path, nil, nil)
	body["etag"] = readJSON[modMergePreview](t, w).ETag
	status(t, admin.request("POST", path, body, nil), 200)
	got, err := a.readMod(keep.ID)
	if err != nil || got.UserID != keep.UserID || got.CreatedAt != keep.CreatedAt || got.UpdatedAt != keep.UpdatedAt {
		t.Fatal(got, err)
	}
}
