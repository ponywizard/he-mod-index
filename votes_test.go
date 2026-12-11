package main

import (
	"net/http"
	"sync"
	"testing"
)

func TestVoteCookieAcrossNetworks(t *testing.T) {
	a := testApp(t)
	owner := client(a, "192.0.2.1")
	owner.register(t, "author")
	m := owner.addMod(t, "Night Sky")
	other := owner.addMod(t, "Other listing")
	first := client(a, "192.0.2.10")
	second := client(a, "192.0.2.20")

	check := func(got mod, mine, up, down int) {
		t.Helper()
		if got.MyVote != mine || got.Rating != up-down || got.Upvotes != up || got.Downvotes != down {
			t.Fatalf("got my_vote %d, up %d, down %d, rating %d; want %d, %d, %d, %d", got.MyVote, got.Upvotes, got.Downvotes, got.Rating, mine, up, down, up-down)
		}
	}
	vote := func(c *testClient, listing mod, value int) mod {
		t.Helper()
		w := c.request("PUT", modPath(listing)+"/vote", map[string]int{"value": value}, nil)
		status(t, w, 200)
		return readJSON[mod](t, w)
	}
	views := func(c *testClient, mine, up, down int) {
		t.Helper()
		w := c.request("GET", modPath(m), nil, nil)
		status(t, w, 200)
		check(readJSON[mod](t, w), mine, up, down)
		w = c.request("GET", "/api/mods", nil, nil)
		status(t, w, 200)
		for _, got := range readJSON[[]mod](t, w) {
			if got.ID == m.ID {
				check(got, mine, up, down)
				return
			}
		}
		t.Fatal("missing listing")
	}

	views(first, 0, 0, 0)
	check(vote(first, m, 0), 0, 0, 0)
	status(t, first.request("PUT", "/api/mods/999/vote", map[string]int{"value": 1}, nil), 404)
	if first.voteCookie != nil {
		t.Fatal("cookie issued before casting a vote")
	}
	check(vote(first, m, 1), 1, 1, 0)
	c := first.voteCookie
	if c == nil || !c.Secure || !c.HttpOnly || c.Domain != "" || c.Path != "/api/mods" || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 365*86400 {
		t.Fatal("incorrect voting cookie")
	}
	check(vote(first, other, 1), 1, 1, 0)
	for _, listing := range []mod{m, other} {
		var matches int
		if err := a.db.QueryRow("SELECT COUNT(*) FROM vote_keys WHERE mod_id=? AND key_hash=?", listing.ID, browserVoteHash(c.Value, listing.ID)).Scan(&matches); err != nil || matches != 1 {
			t.Fatal("missing listing-specific browser hash", err)
		}
	}
	first.ip = "192.0.2.30"
	views(first, 1, 1, 0)
	check(vote(first, m, 1), 1, 1, 0)
	views(client(a, first.ip), 1, 1, 0)
	check(vote(first, m, -1), -1, 0, 1)
	views(client(a, "192.0.2.10"), -1, 0, 1)
	check(vote(second, m, 1), 1, 1, 1)
	first.ip = second.ip
	views(first, 1, 1, 1)
	check(vote(first, m, -1), -1, 0, 2)
	first.ip = "192.0.2.40"
	views(first, -1, 0, 2)
	check(vote(first, m, 0), 0, 0, 1)
	views(client(a, "192.0.2.10"), 0, 0, 1)
	views(client(a, "192.0.2.30"), 0, 0, 1)
	views(second, -1, 0, 1)
	check(vote(second, m, 0), 0, 0, 0)
	if first.voteCookie.Value != c.Value {
		t.Fatal("valid voting cookie was replaced")
	}

	first.voteCookie = &http.Cookie{Name: voteCookieName, Value: "malformed"}
	check(vote(first, m, 1), 1, 1, 0)
	if !voteTokenPattern.MatchString(first.voteCookie.Value) {
		t.Fatal("invalid cookie was not replaced")
	}
}

func TestConcurrentVotesWithSameBrowser(t *testing.T) {
	a := testApp(t)
	owner := client(a, "192.0.2.1")
	owner.register(t, "author")
	m := owner.addMod(t, "Concurrent votes")
	seed := owner.addMod(t, "First vote")
	status(t, owner.request("PUT", modPath(seed)+"/vote", map[string]int{"value": 1}, nil), 200)

	var wg sync.WaitGroup
	for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
		c := client(a, ip)
		c.voteCookie = owner.voteCookie
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := c.request("PUT", modPath(m)+"/vote", map[string]int{"value": 1}, nil)
			if w.Code != 200 {
				t.Errorf("vote failed: %d", w.Code)
			}
		}()
	}
	wg.Wait()
	got, err := a.readMod(m.ID)
	if err != nil || got.Upvotes != 1 {
		t.Fatal("concurrent votes did not converge", got.Upvotes, err)
	}
}

func TestVersion17PreservesNetworkVotes(t *testing.T) {
	a := testApp(t)
	author := client(a, "192.0.2.1")
	user := author.register(t, "author")
	m := author.addMod(t, "Existing release")
	guest := client(a, "192.0.2.2")
	if _, err := a.db.Exec(`DROP TABLE vote_keys;
		DROP INDEX mod_redirects_target;
		INSERT INTO votes(mod_id,ip_hash,value,user_id) VALUES(?1,?2,1,NULL),(?1,?3,-1,?4);
		PRAGMA user_version=16;`, m.ID, a.keyed("ip:"+guest.ip), a.keyed("ip:"+author.ip), user.ID); err != nil {
		t.Fatal(err)
	}
	if err := migrateDB(a.db); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		c    *testClient
		want int
	}{{guest, 1}, {author, -1}} {
		got := readJSON[mod](t, row.c.request("GET", modPath(m), nil, nil))
		if got.MyVote != row.want || got.Upvotes != 1 || got.Downvotes != 1 || row.c.voteCookie != nil {
			t.Fatal("migration changed an existing vote or issued a cookie on read")
		}
	}
	w := guest.request("PUT", modPath(m)+"/vote", map[string]int{"value": 1}, nil)
	status(t, w, 200)
	if guest.voteCookie == nil {
		t.Fatal("missing cookie after confirming a legacy vote")
	}
	guest.ip = "192.0.2.3"
	if err := migrateDB(a.db); err != nil {
		t.Fatal(err)
	}
	got := readJSON[mod](t, guest.request("GET", modPath(m), nil, nil))
	if got.MyVote != 1 || got.Upvotes != 1 || got.Downvotes != 1 {
		t.Fatal("legacy vote failed to follow its browser")
	}
	var guestRows, signedRows int
	if err := a.db.QueryRow("SELECT COUNT(*) FILTER (WHERE user_id IS NULL), COUNT(*) FILTER (WHERE user_id=?) FROM votes WHERE mod_id=?", user.ID, m.ID).Scan(&guestRows, &signedRows); err != nil || guestRows != 1 || signedRows != 1 {
		t.Fatal("legacy attribution changed", err)
	}
}
