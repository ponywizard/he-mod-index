package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"modernc.org/sqlite"
)

const voteCookieName = "he_vote"

var voteTokenPattern = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)

type voteViewer struct{ ip, cookie string }

func (a *app) voteViewer(r *http.Request) voteViewer {
	v := voteViewer{ip: a.keyed("ip:" + a.clientIP(r))}
	if c, err := r.Cookie(voteCookieName); err == nil && voteTokenPattern.MatchString(c.Value) {
		v.cookie = c.Value
	}
	return v
}

// Use the random browser secret as the HMAC key. Only the listing-specific
// result is stored, so cookie hashes on unrelated listings cannot be joined.
func browserVoteHash(cookie string, id int64) string {
	mac := hmac.New(sha256.New, []byte(cookie))
	mac.Write([]byte("vote:" + strconv.FormatInt(id, 10)))
	return hex.EncodeToString(mac.Sum(nil))
}

func init() {
	// The catalog projects every listing and its personalized vote in one snapshot.
	sqlite.MustRegisterDeterministicScalarFunction("browser_vote_hash", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		cookie, ok := args[0].(string)
		id, okID := args[1].(int64)
		if !ok || !okID || cookie == "" {
			return nil, nil
		}
		return browserVoteHash(cookie, id), nil
	})
}

const networkVote = `(SELECT ip_hash FROM vote_keys WHERE mod_id=m.id AND key_hash=?1)`

// Moved votes retain hashes scoped to their original listing. Prefer the
// surviving listing's own binding if the browser voted on both before a merge.
const browserVote = `CASE WHEN ?2<>'' THEN COALESCE(
	(SELECT ip_hash FROM vote_keys WHERE mod_id=m.id AND key_hash=browser_vote_hash(?2,m.id)),
	(SELECT k.ip_hash FROM mod_redirects d JOIN vote_keys k
	 ON k.mod_id=d.mod_id AND k.key_hash=browser_vote_hash(?2,d.old_id)
	 WHERE d.mod_id=m.id ORDER BY d.old_id LIMIT 1)
) END`

func (a *app) vote(w http.ResponseWriter, r *http.Request) error {
	i, err := a.checkCredentials(r, true)
	if err != nil {
		return err
	}
	id, err := idParam(r)
	if err != nil {
		return err
	}
	if err = a.limit("vote:"+a.keyed(a.clientIP(r)), 120, time.Hour); err != nil {
		return err
	}
	var in struct {
		Value *int `json:"value"`
	}
	if err = decode(w, r, &in); err != nil {
		return err
	}
	if in.Value == nil || *in.Value < -1 || *in.Value > 1 {
		return problem(400, "Vote must be -1, 0, or 1.")
	}
	var tx *sql.Tx
	var userID *int64
	if i.User == nil {
		tx, err = a.db.Begin()
	} else {
		userID = &i.User.ID
		tx, err = a.beginWrite(i)
	}
	if err != nil {
		return err
	}
	defer tx.Rollback()
	v := a.voteViewer(r)
	var issueCookie bool
	if v.cookie == "" && *in.Value != 0 {
		v.cookie = randomToken()
		issueCookie = true
	}
	var network, browser sql.NullString
	err = tx.QueryRow("SELECT "+networkVote+","+browserVote+" FROM mods m WHERE m.id=?3", v.ip, v.cookie, id).Scan(&network, &browser)
	if errors.Is(err, sql.ErrNoRows) {
		return problem(404, "Mod not found.")
	}
	if err != nil {
		return err
	}
	target := v.ip
	if network.Valid {
		target = network.String
	} else if browser.Valid {
		target = browser.String
	}
	if *in.Value == 0 {
		_, err = tx.Exec("DELETE FROM votes WHERE mod_id=? AND ip_hash=?", id, target)
	} else {
		_, err = tx.Exec(`INSERT INTO votes(mod_id,ip_hash,value,user_id) VALUES(?,?,?,?)
			ON CONFLICT(mod_id,ip_hash) DO UPDATE SET value=excluded.value,user_id=excluded.user_id
			WHERE votes.value<>excluded.value`, id, target, *in.Value, userID)
		if err == nil && !network.Valid {
			_, err = tx.Exec("INSERT INTO vote_keys(mod_id,key_hash,ip_hash) VALUES(?,?,?)", id, v.ip, target)
		}
		if err == nil && !browser.Valid {
			_, err = tx.Exec("INSERT INTO vote_keys(mod_id,key_hash,ip_hash) VALUES(?,?,?)", id, browserVoteHash(v.cookie, id), target)
		}
	}
	if err != nil {
		return err
	}
	m, err := scanMod(tx.QueryRow(voterModSelect+" WHERE m.id=?3", v.ip, v.cookie, id))
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if issueCookie {
		http.SetCookie(w, &http.Cookie{Name: voteCookieName, Value: v.cookie, Path: "/api/mods",
			MaxAge: 365 * 24 * 60 * 60, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	}
	return writeJSON(w, 200, m)
}
