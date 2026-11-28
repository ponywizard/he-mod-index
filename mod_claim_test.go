package main

import (
	"context"
	"testing"
)

func TestCreatorClaimsAndDeletesImport(t *testing.T) {
	a := testApp(t)
	admin := client(a, "192.0.2.1")
	operator := admin.provision(t, "operator", "admin")
	creator := client(a, "192.0.2.2")
	account := creator.register(t, "Example")
	other := client(a, "192.0.2.3")
	other.register(t, "other")
	guest := client(a, "192.0.2.4")
	token := client(a, "192.0.2.5")
	w := creator.request("POST", "/api/tokens", map[string]string{"name": "upload"}, nil)
	status(t, w, 201)
	token.token = readJSON[struct{ Token string }](t, w).Token

	c := seedCandidate(t, a, 40000001, exampleExtraction())
	id, err := a.publishCandidate(context.Background(), c.ID, operator.ID, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	path := modPath(mod{ID: id})
	for _, viewer := range []*testClient{creator, other, token, guest} {
		w := viewer.request("GET", path, nil, nil)
		status(t, w, 200)
		detail := readJSON[mod](t, w)
		w = viewer.request("GET", "/api/mods", nil, nil)
		status(t, w, 200)
		list := readJSON[[]mod](t, w)
		if len(list) != 1 || detail.AuthorSource != "github" || detail.CanClaim != (viewer == creator) || list[0].CanClaim != detail.CanClaim {
			t.Fatal("wrong claim availability", detail, list)
		}
	}
	claim := path + "/claim"
	status(t, guest.request("POST", claim, nil, nil), 401)
	status(t, other.request("POST", claim, nil, nil), 403)
	status(t, token.request("POST", claim, nil, nil), 403)
	status(t, creator.request("POST", claim, nil, map[string]string{"X-CSRF-Token": ""}), 403)
	status(t, creator.request("DELETE", path, nil, nil), 403)

	// The credit a user saw on the page can change before they click Claim.
	if _, err = a.db.Exec("UPDATE mod_sources SET author='other' WHERE mod_id=?", id); err != nil {
		t.Fatal(err)
	}
	status(t, creator.request("POST", claim, nil, nil), 403)
	if _, err = a.db.Exec("UPDATE mod_sources SET author='EXAMPLE' WHERE mod_id=?", id); err != nil {
		t.Fatal(err)
	}
	status(t, other.request("PUT", path+"/vote", map[string]int{"value": 1}, nil), 200)
	before, err := a.readMod(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	status(t, creator.request("POST", claim, nil, nil), 200)
	after := readJSON[mod](t, creator.request("GET", path, nil, nil))
	if after.UserID != account.ID || after.CanClaim || after.Revision != before.Revision || after.Rating != 1 ||
		after.CreatedAt != before.CreatedAt || after.UpdatedAt != before.UpdatedAt || after.SourceURL != before.SourceURL {
		t.Fatal("unexpected listing after claim", after)
	}
	if _, err = a.db.Exec("UPDATE mod_sources SET author='other' WHERE mod_id=?", id); err != nil {
		t.Fatal(err)
	}
	status(t, other.request("POST", claim, nil, nil), 403)
	status(t, other.request("DELETE", path, nil, nil), 403)
	status(t, creator.request("DELETE", path, nil, nil), 200)
	status(t, guest.request("GET", path, nil, nil), 404)
}

func TestLegacyImportClaimEligibility(t *testing.T) {
	a := testApp(t)
	admin := client(a, "192.0.2.1")
	operator := admin.provision(t, "operator", "admin")
	member := client(a, "192.0.2.2")
	member.register(t, "example")
	anonymous := client(a, "192.0.2.3")
	anonymous.register(t, "Anonymous")

	personal := admin.addMod(t, "Personal listing")
	owned := member.addMod(t, "Member listing")
	c := seedCandidate(t, a, 40000001, exampleExtraction())
	importID, err := a.publishCandidate(context.Background(), c.ID, operator.ID, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	c = seedCandidate(t, a, 40000002, exampleExtraction())
	if _, err = a.publishCandidate(context.Background(), c.ID, operator.ID, nil, &owned.ID, owned.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec("DROP TABLE unclaimed_imports; PRAGMA user_version=14"); err != nil {
		t.Fatal(err)
	}
	if err = migrateDB(a.db); err != nil {
		t.Fatal(err)
	}
	for _, listing := range []mod{personal, owned, {ID: importID}} {
		m, err := a.readMod(listing.ID, 0)
		if err != nil || m.unclaimedImport != (listing.ID == importID) {
			t.Fatal("incorrect migration eligibility", m, err)
		}
	}
	path := modPath(mod{ID: importID})
	w := member.request("GET", path, nil, nil)
	if !readJSON[mod](t, w).CanClaim {
		t.Fatal("matching account cannot claim a legacy import")
	}
	if _, err = a.db.Exec("UPDATE mods SET repository_url='', downloads_json='[]' WHERE id=?", importID); err != nil {
		t.Fatal(err)
	}
	w = anonymous.request("GET", path, nil, nil)
	if m := readJSON[mod](t, w); m.Author != "Anonymous" || m.CanClaim {
		t.Fatal("anonymous placeholder was claimable", m)
	}
	status(t, anonymous.request("POST", path+"/claim", nil, nil), 403)
}
