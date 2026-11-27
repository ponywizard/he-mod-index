package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func TestPatchManifestEvidence(t *testing.T) {
	const patch = `{"id":"hair","version":"1.0","patches":{"npc":"1.0.0"}}`
	const path = "package!/mods/hair/mod.json"
	for _, tc := range []struct {
		path, body string
		want       string
	}{
		{path, patch, patch},
		{path, `{"id":"hair","version":"1.0","PATCHES":{"npc":"1.0.0"}}`, `{"id":"hair","version":"1.0"}`},
		{"package!/release.pck!/mods/hair/mod.json", patch, patch},
		{"package!/examples/mods/hair/mod.json", patch, ""},
		{"package!/mods/hair/mod.built.json", patch, ""},
		{"package!/mods/copy/mod.json", patch, ""},
		{path, `{"id":"hair","version":"1.0","description":"patch for npc"}`, `{"id":"hair","version":"1.0"}`},
		{path, `{"id":"hair","version":"1.0","patches":{"npc":">=1.0","hair":"1.0"}}`, `{"id":"hair","version":"1.0"}`},
		{path, `{"id":"hair","version":"1.0","author":"  Māne Studio  "}`, `{"id":"hair","version":"1.0","author":"Māne Studio"}`},
		{path, `{"id":"hair","version":"preview","author":"A Creator"}`, `{"id":"hair","author":"A Creator"}`},
		{path, `{"id":"hair","version":"1.0","patches":[],"author":"A Creator"}`, `{"id":"hair","author":"A Creator"}`},
		{path, `{"id":"hair","version":"1.0","Author":"A Creator"}`, `{"id":"hair","version":"1.0"}`},
		{path, `{"id":"hair","version":"1.0","author":["A Creator"]}`, `{"id":"hair","version":"1.0"}`},
		{path, `{"id":"hair","version":"1.0","author":"Mane\u202e Studio"}`, `{"id":"hair","version":"1.0"}`},
	} {
		in := auditInspection{Files: []auditFile{{Path: tc.path, Text: tc.body, Kind: "text"}}}
		if got := inspectedPackageManifest(in); got != tc.want {
			t.Errorf("%s %s: got %q, want %q", tc.path, tc.body, got, tc.want)
		}
	}
	in := auditInspection{Files: []auditFile{{Path: path, Text: patch, Kind: "text"}}}
	in.Files = append(in.Files, auditFile{Path: "package!/mods/npc/mod.json", Kind: "text", Text: `{"id":"npc","version":"1.0.0"}`})
	if inspectedPackageManifest(in) != "" {
		t.Fatal("identified a bundled base and patch as one mod")
	}
}

func TestPatchLinkReview(t *testing.T) {
	a, admin, base, _, deps := pipelineFixture(t)
	patch := admin.addMod(t, "Anonfilly patch")
	ctx := context.Background()
	const route = "/api/admin/patch-links"
	inspect := func(m mod, data []byte) {
		t.Helper()
		if err := a.queueAudits(ctx); err != nil {
			t.Fatal(err)
		}
		job, err := scanAuditJob(a.db.QueryRow(auditJobSelect+"WHERE mod_id=? AND revision=?", m.ID, m.Revision))
		if err != nil {
			t.Fatal(err)
		}
		deps.Fetch = func(context.Context, string) ([]byte, error) { return data, nil }
		if err = a.processAuditJob(ctx, job, deps); err != nil {
			t.Fatal(err)
		}
	}
	suggestions := func() []patchMatch {
		w := admin.request("GET", route, nil, nil)
		status(t, w, 200)
		return readJSON[[]patchMatch](t, w)
	}
	basePackage := auditTestPCK(3, 2, 0, "res://mods/anonfilly/mod.json", []byte(`{"id":"anonfilly","version":"1.0.0"}`))
	patchPackage := auditTestPCK(3, 2, 0, "res://mods/hair/mod.json", []byte(`{"id":"hair","version":"1.1","patches":{"anonfilly":"1.0.0"},"author":"Mane Studio"}`))
	inspect(patch, patchPackage)
	if len(suggestions()) != 0 {
		t.Fatal("suggested a base without matching package evidence")
	}
	inspect(base, basePackage)
	// A deployment may already have patch decisions based on the same bytes
	// before the worker began including the manifest's author in its projection.
	if _, err := a.db.Exec("UPDATE audit_patch_manifests SET manifest=json_remove(manifest,'$.author')"); err != nil {
		t.Fatal(err)
	}
	public := client(a, "192.0.2.60")
	detail := func(m mod) mod {
		w := public.request("GET", modPath(m), nil, nil)
		status(t, w, 200)
		return readJSON[mod](t, w)
	}
	rows := suggestions()
	if len(rows) != 1 || rows[0].State != "pending" || rows[0].Base.ID != base.ID || rows[0].Patch.ID != patch.ID || len(detail(base).PatchLinks) != 0 {
		t.Fatal("unexpected initial suggestion", rows)
	}
	w := admin.request("GET", fmt.Sprintf("%s/%d/%d", route, patch.ID, base.ID), nil, nil)
	status(t, w, 200)
	if picked := readJSON[patchMatch](t, w); picked.Manual || picked.ETag != rows[0].ETag {
		t.Fatal("picker returned a different decision for the same manifest match", picked)
	}
	decision := map[string]any{"patch_id": patch.ID, "base_id": base.ID, "state": "confirmed", "etag": rows[0].ETag}
	status(t, public.request("PUT", route, decision, nil), 401)
	reviewer := client(a, "192.0.2.61")
	reviewer.provision(t, "reviewer", "reviewer")
	status(t, reviewer.request("PUT", route, decision, nil), 403)
	token := client(a, "192.0.2.62")
	token.token = readJSON[map[string]any](t, admin.request("POST", "/api/tokens", map[string]string{"name": "limited"}, nil))["token"].(string)
	status(t, token.request("PUT", route, decision, nil), 403)
	status(t, admin.request("PUT", route, decision, map[string]string{"X-CSRF-Token": "wrong"}), 403)
	status(t, admin.request("PUT", route, decision, nil), 200)
	status(t, admin.request("PUT", route, decision, nil), 409)
	for _, pair := range []struct {
		from, to          mod
		relation, version string
	}{{patch, base, "requires", "1.0.0"}, {base, patch, "available_patch", "1.1"}} {
		got := detail(pair.from)
		if len(got.PatchLinks) != 1 || got.PatchLinks[0] != (patchLink{ID: pair.to.ID, Name: pair.to.Name, Version: pair.version, Relation: pair.relation}) ||
			fingerprint(got) != fingerprint(pair.from) || got.UserID != pair.from.UserID || got.Revision != pair.from.Revision || got.UpdatedAt != pair.from.UpdatedAt {
			t.Fatal("wrong linked release", got)
		}
	}
	inspect(patch, patchPackage)
	if suggestions()[0].State != "confirmed" {
		t.Fatal("identical-byte recheck lost the decision")
	}
	if got := detail(patch); got.Author != "Mane Studio" || got.AuthorSource != "manifest" {
		t.Fatal("identical-byte recheck did not add package credit", got)
	}
	decision["etag"] = suggestions()[0].ETag
	decision["state"] = "dismissed"
	status(t, admin.request("PUT", route, decision, nil), 200)
	if len(detail(base).PatchLinks) != 0 || suggestions()[0].State != "dismissed" {
		t.Fatal("dismissal did not remove the public link")
	}
	decision["etag"] = suggestions()[0].ETag
	decision["state"] = "confirmed"
	status(t, admin.request("PUT", route, decision, nil), 200)
	decision["etag"] = suggestions()[0].ETag
	// Same URL and manifest identity, changed bytes.
	patchPackage = auditTestPCK(3, 2, 0, "res://mods/hair/mod.json", []byte(`{"id":"hair","version":"1.1","patches":{"anonfilly":"1.0.0"},"name":"New build"}`))
	inspect(patch, patchPackage)
	if suggestions()[0].State != "pending" || len(detail(base).PatchLinks) != 0 {
		t.Fatal("new bytes inherited a prior decision")
	}
	status(t, admin.request("PUT", route, decision, nil), 409)
	other := admin.addMod(t, "Another NPC")
	inspect(other, basePackage)
	if len(suggestions()) != 0 {
		t.Fatal("multiple listings supply the same dependency")
	}
	status(t, admin.request("DELETE", modPath(other), nil, nil), 200)
	mismatch := auditTestPCK(3, 2, 0, "res://mods/anonfilly/mod.json", []byte(`{"id":"anonfilly","version":"2.0.0"}`))
	inspect(base, mismatch)
	if len(suggestions()) != 0 {
		t.Fatal("offered an incompatible base version")
	}
	status(t, admin.request("DELETE", modPath(patch), nil, nil), 200)
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM mod_patch_decisions").Scan(&count); err != nil || count != 0 {
		t.Fatal("deleted listing retained patch decision", count, err)
	}
	if ledgerTotal(t, a) != 0 || strings.Contains(public.request("GET", modPath(base), nil, nil).Body.String(), "etag") {
		t.Fatal("patch matching spent API credits or exposed private decisions")
	}
}

func TestManualPatchLink(t *testing.T) {
	a := testApp(t)
	admin := client(a, "192.0.2.1")
	admin.provision(t, "operator", "admin")
	author := client(a, "192.0.2.2")
	author.register(t, "mod_author")
	base, patch := author.addMod(t, "Base mod"), admin.addMod(t, "Patch")
	const route = "/api/admin/patch-links"
	pair := fmt.Sprintf("%s/%d/%d", route, patch.ID, base.ID)
	preview := func() patchMatch {
		t.Helper()
		w := admin.request("GET", pair, nil, nil)
		status(t, w, 200)
		return readJSON[patchMatch](t, w)
	}
	decide := func(m patchMatch, state string, want int) {
		t.Helper()
		status(t, admin.request("PUT", route, map[string]any{
			"patch_id": m.Patch.ID, "base_id": m.Base.ID, "etag": m.ETag, "state": state,
		}, nil), want)
	}
	links := func(m mod) []patchLink {
		t.Helper()
		w := author.request("GET", modPath(m), nil, nil)
		status(t, w, 200)
		return readJSON[mod](t, w).PatchLinks
	}
	status(t, author.request("GET", pair, nil, nil), 403)
	status(t, admin.request("GET", fmt.Sprintf("%s/%d/%d", route, base.ID, base.ID), nil, nil), 400)
	status(t, admin.request("GET", fmt.Sprintf("%s/%d/9090", route, patch.ID), nil, nil), 404)
	draft := preview()
	if !draft.Manual || draft.State != "unlinked" || draft.Patch.ID != patch.ID || draft.Base.ID != base.ID || draft.Base.Package != "" {
		t.Fatal(draft)
	}
	if rows := readJSON[[]patchMatch](t, admin.request("GET", route, nil, nil)); len(rows) != 0 {
		t.Fatal("preview created a suggestion", rows)
	}
	decide(draft, "confirmed", 200)
	decide(draft, "confirmed", 409)
	for _, pair := range []struct {
		from, to mod
		relation string
	}{{patch, base, "requires"}, {base, patch, "available_patch"}} {
		got := links(pair.from)
		if len(got) != 1 || got[0] != (patchLink{ID: pair.to.ID, Name: pair.to.Name, Version: pair.to.Version, Relation: pair.relation, Manual: true}) {
			t.Fatal(got)
		}
		after, err := a.readMod(pair.from.ID, 0)
		if err != nil || fingerprint(after) != fingerprint(pair.from) || after.UserID != pair.from.UserID || after.Revision != pair.from.Revision || after.UpdatedAt != pair.from.UpdatedAt {
			t.Fatal(after, err)
		}
	}
	base.Version = "2.0"
	status(t, author.request("PUT", modPath(base), base.modInput, nil), 200)
	stale := preview()
	if stale.State != "pending" || !stale.Manual || len(links(base)) != 0 {
		t.Fatal("new base release inherited manual decision", stale)
	}
	decide(stale, "confirmed", 200)
	confirmed := preview()
	if _, err := a.db.Exec("INSERT INTO audit_jobs(mod_id,revision,version,url,sha256) VALUES(?,?,?,?,?)", patch.ID, patch.Revision, patch.Version, patch.DownloadURL, strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if preview().State != "pending" || len(links(patch)) != 0 {
		t.Fatal("new download evidence inherited manual decision")
	}
	decide(confirmed, "dismissed", 409)
	decide(preview(), "confirmed", 200)
	if _, err := a.db.Exec("UPDATE audit_jobs SET sha256=? WHERE mod_id=?", strings.Repeat("b", 64), patch.ID); err != nil {
		t.Fatal(err)
	}
	held := readJSON[[]patchMatch](t, admin.request("GET", route, nil, nil))
	if len(held) != 1 || held[0].State != "pending" || len(links(base)) != 0 {
		t.Fatal("changed bytes were not held for review", held)
	}
	decide(held[0], "dismissed", 200)
	if rows := readJSON[[]patchMatch](t, admin.request("GET", route, nil, nil)); len(rows) != 0 || preview().State != "unlinked" {
		t.Fatal("removed manual decision still present", rows)
	}
	decide(preview(), "confirmed", 200)
	status(t, admin.request("DELETE", modPath(patch), nil, nil), 200)
	if got := links(base); len(got) != 0 || ledgerTotal(t, a) != 0 {
		t.Fatal(got)
	}
}
