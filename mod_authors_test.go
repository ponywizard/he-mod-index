package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func getAuthorEdit(t *testing.T, admin *testClient, m mod) authorEdit {
	t.Helper()
	w := admin.request("GET", modPath(m), nil, nil)
	status(t, w, 200)
	state := readJSON[struct {
		Edit authorEdit `json:"author_edit"`
	}](t, w).Edit
	if state.ETag == "" {
		t.Fatal("missing admin author settings")
	}
	return state
}

func TestAdminAuthorOverride(t *testing.T) {
	a := testApp(t)
	admin, owner := client(a, "192.0.2.1"), client(a, "192.0.2.2")
	admin.provision(t, "operator", "admin")
	owner.register(t, "modmaker")
	m := owner.addMod(t, "First mod")
	other := owner.addMod(t, "Second mod")
	if _, err := a.db.Exec("DROP TABLE mod_author_overrides; PRAGMA user_version=17"); err != nil {
		t.Fatal(err)
	}
	if err := migrateDB(a.db); err != nil {
		t.Fatal(err)
	}
	reviewer, guest := client(a, "192.0.2.3"), client(a, "192.0.2.4")
	reviewer.provision(t, "reviewer", "reviewer")
	token := client(a, "192.0.2.5")
	token.token = readJSON[struct{ Token string }](t, admin.request("POST", "/api/tokens", map[string]string{"name": "test"}, nil)).Token
	path := fmt.Sprintf("/api/admin/mods/%d/author", m.ID)
	etag := getAuthorEdit(t, admin, m).ETag
	body := map[string]any{"author": "  New Credit  ", "etag": etag}
	status(t, guest.request("PUT", path, body, nil), 401)
	for _, c := range []*testClient{owner, reviewer, token} {
		status(t, c.request("PUT", path, body, nil), 403)
	}
	status(t, admin.request("PUT", path, body, map[string]string{"X-CSRF-Token": ""}), 403)
	status(t, admin.request("PUT", "/api/admin/mods/999/author", body, nil), 404)
	for _, bad := range []map[string]any{
		{}, {"author": nil}, {"author": " "}, {"author": "a\nb"}, {"author": strings.Repeat("é", 51)},
		{"author": "user", "reset": true}, {"author": "user", "user_id": 42},
	} {
		bad["etag"] = etag
		status(t, admin.request("PUT", path, bad, nil), 400)
	}
	status(t, admin.request("PUT", path, body, nil), 200)
	status(t, admin.request("PUT", path, map[string]any{"reset": true, "etag": etag}, nil), 409)
	if got := readJSON[mod](t, guest.request("GET", modPath(other), nil, nil)); got.Author != "modmaker" {
		t.Fatal("author correction changed another listing", got)
	}
	m.Version = "2.0"
	w := owner.request("PUT", modPath(m), m.modInput, nil)
	status(t, w, 200)
	if got := readJSON[mod](t, w); got.Author != "New Credit" || got.AuthorSource != "admin" {
		t.Fatal("new release lost author credit", got)
	}
	status(t, owner.request("PUT", "/api/settings", map[string]bool{"anonymous": true}, nil), 200)
	for _, c := range []*testClient{guest, owner, token} {
		for _, url := range []string{modPath(m), "/api/mods"} {
			w := c.request("GET", url, nil, nil)
			status(t, w, 200)
			if s := w.Body.String(); strings.Contains(s, "New Credit") || strings.Contains(s, "author_edit") || !strings.Contains(s, `"author":"Anonymous"`) {
				t.Fatal("incorrect anonymous projection", s)
			}
		}
	}
	if state := getAuthorEdit(t, admin, m); !state.Hidden || state.Override != "New Credit" || state.Unclaimed {
		t.Fatal("wrong settings for private credit", state)
	}
	status(t, owner.request("DELETE", modPath(m), nil, nil), 200)
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM mod_author_overrides").Scan(&count); err != nil || count != 0 {
		t.Fatal("orphaned author override", count, err)
	}
}

func TestGitHubRepositoryOwner(t *testing.T) {
	for raw, want := range map[string]string{
		"https://github.com/Mane-Studio/Mods":                              "Mane-Studio",
		"https://github.com/Mane-Studio/Mods/releases/download/v1/mod.pck": "Mane-Studio",
		"https://raw.githubusercontent.com/Mane-Studio/Mods/main/mod.pck":  "Mane-Studio",
		"https://github.com/Mane-Studio":                                   "",
		"https://github.com/orgs/Mane-Studio/repositories":                 "",
		"https://github.com/topics/mods":                                   "",
		"https://github.com/Mane-Studio%2FMods":                            "",
		"https://github.com.evil.example/Mane-Studio/Mods":                 "",
		"https://Mane-Studio@github.com/Other/Mods":                        "",
		"https://notgithub.example/Mane-Studio/Mods":                       "",
		"https://raw.githubusercontent.com/Mane-Studio/Mods":               "",
	} {
		if got := githubRepositoryOwner(raw); got != want {
			t.Errorf("owner of %q = %q, want %q", raw, got, want)
		}
	}
}

func TestCreatorCreditFromCurrentDownload(t *testing.T) {
	a, admin, personal, _, deps := pipelineFixture(t)
	ctx := context.Background()
	operator := admin.login(t, "admin")
	status(t, admin.request("PUT", "/api/settings", map[string]bool{"anonymous": true}, nil), 200)
	visitor := client(a, "192.0.2.2")
	w := visitor.request("GET", modPath(personal), nil, nil)
	status(t, w, 200)
	if got := readJSON[mod](t, w); got.Author != "Anonymous" || got.AuthorSource != "" {
		t.Fatal("personal listing did not respect the admin's anonymity", got)
	}
	e := exampleExtraction()
	e.Downloads = append(e.Downloads, download{Filename: "mirror.pck", URL: "https://mirror.example/mod.pck"})
	c := seedCandidate(t, a, 40000001, e)
	id, err := a.publishCandidate(ctx, c.ID, operator.ID, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	m := mod{ID: id}
	checkCredit := func(author, source string) mod {
		t.Helper()
		check := func(got mod) {
			t.Helper()
			if got.Author != author || got.AuthorSource != source || got.UserID != operator.ID {
				t.Fatalf("credit = %q (%s) for owner %d, want %q (%s) for owner %d", got.Author, got.AuthorSource, got.UserID, author, source, operator.ID)
			}
		}
		w := visitor.request("GET", modPath(m), nil, nil)
		status(t, w, 200)
		detail := readJSON[mod](t, w)
		check(detail)
		w = visitor.request("GET", "/api/mods", nil, nil)
		status(t, w, 200)
		for _, got := range readJSON[[]mod](t, w) {
			if got.ID == id {
				check(got)
				return detail
			}
		}
		t.Fatal("listing missing from index")
		return mod{}
	}
	m = checkCredit("example", "github")
	reviewer := client(a, "192.0.2.3")
	reviewer.provision(t, "reviewer", "reviewer")
	status(t, reviewer.request("PUT", modPath(m)+"/approval", map[string]any{"approved": true, "revision": m.Revision}, nil), 200)
	if err = a.queueAudits(ctx); err != nil {
		t.Fatal(err)
	}
	deps.Review = func(context.Context, auditInspection, auditContext) (auditReport, error) {
		return auditReport{}, errors.New("review unavailable")
	}
	inspect := func(d download, body string) {
		t.Helper()
		job, err := scanAuditJob(a.db.QueryRow(auditJobSelect+"WHERE mod_id=? AND revision=? AND url=?", m.ID, m.Revision, d.URL))
		if err != nil {
			t.Fatal(err)
		}
		deps.Fetch = func(context.Context, string) ([]byte, error) {
			return auditTestPCK(3, 2, 0, "res://mods/fishing/mod.json", []byte(body)), nil
		}
		if err = a.processAuditJob(ctx, job, deps); err != nil {
			t.Fatal(err)
		}
	}
	inspect(m.Downloads[0], `{"id":"fishing","version":"1.0","author":"Mane Studio"}`)
	got := checkCredit("Mane Studio", "manifest")
	if got.Approval != "current" || got.Revision != m.Revision || got.UpdatedAt != m.UpdatedAt || got.SourceURL != m.SourceURL || ledgerTotal(t, a) != 0 {
		t.Fatal("creator credit changed the listing, approval, or budget", got)
	}
	path := fmt.Sprintf("/api/admin/mods/%d/author", m.ID)
	editor := getAuthorEdit(t, admin, m)
	if !editor.Unclaimed || editor.Hidden {
		t.Fatal("wrong import settings", editor)
	}
	creator := client(a, "192.0.2.4")
	creator.register(t, "corrected")
	status(t, admin.request("PUT", path, map[string]string{"author": "Corrected", "etag": editor.ETag}, nil), 200)
	corrected := checkCredit("Corrected", "admin")
	if corrected.Approval != "current" || corrected.Revision != got.Revision || corrected.CreatedAt != got.CreatedAt ||
		corrected.UpdatedAt != got.UpdatedAt || corrected.SourceURL != got.SourceURL || fingerprint(corrected) != fingerprint(got) {
		t.Fatal("author correction changed the release", corrected)
	}
	if !readJSON[mod](t, creator.request("GET", modPath(m), nil, nil)).CanClaim {
		t.Fatal("corrected credit did not update claim eligibility")
	}
	status(t, admin.request("PUT", path, map[string]any{"reset": true, "etag": getAuthorEdit(t, admin, m).ETag}, nil), 200)
	checkCredit("Mane Studio", "manifest")
	status(t, creator.request("POST", modPath(m)+"/claim", nil, nil), 403)
	inspect(m.Downloads[1], `{"id":"fishing","version":"1.0","author":"Also Studio"}`)
	checkCredit("example", "github")
	inspect(m.Downloads[1], `{"id":"fishing","version":"1.0"}`)
	checkCredit("Mane Studio", "manifest")
	inspect(m.Downloads[0], `{"id":"fishing","version":"1.0"}`)
	checkCredit("example", "github")
	inspect(m.Downloads[0], `{"id":"fishing","version":"1.0","author":"Mane Studio"}`)
	m.Version = "2.0"
	status(t, admin.request("PUT", modPath(m), m.modInput, nil), 200)
	checkCredit("example", "github")

	m.RepositoryURL = ""
	m.Downloads = []download{{Filename: "fishing.pck", URL: "https://files.example/fishing.pck"}}
	status(t, admin.request("PUT", modPath(m), m.modInput, nil), 200)
	checkCredit("Anonymous", "")
	if _, err = a.db.Exec("UPDATE mod_sources SET author='Thread author' WHERE mod_id=?", m.ID); err != nil {
		t.Fatal(err)
	}
	checkCredit("Thread author", "")
}

func TestGitHubCreditRequiresAnAnonymousPostAndAgreement(t *testing.T) {
	m := mod{Author: "Anonymous", SourceURL: "https://example.org/post", modInput: modInput{
		Downloads: []download{{URL: "https://github.com/Creator/Mod/releases/tag/1"}, {URL: "https://raw.githubusercontent.com/creator/mod/main/mod.pck"}},
	}}
	m.setCreatorCredit("")
	if m.Author != "Creator" || m.AuthorSource != "github" {
		t.Fatal("missed agreeing downloads", m)
	}
	m.Author, m.AuthorSource = "Anonymous", ""
	m.RepositoryURL = "https://github.com/Other/Mod"
	m.setCreatorCredit("")
	if m.Author != "Anonymous" || m.AuthorSource != "" {
		t.Fatal("credited a conflicting repository", m)
	}
	m.Author, m.RepositoryURL = "Named poster", "https://github.com/Creator/Mod"
	m.setCreatorCredit("")
	if m.Author != "Named poster" || m.AuthorSource != "" {
		t.Fatal("overrode a named announcement", m)
	}
}
