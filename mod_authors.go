package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

func normalizedAuthor(name string) string {
	name = strings.TrimSpace(name)
	if len(name) > 100 || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return ""
	}
	return name
}

func (m *mod) setCreatorCredit(manifestAuthor string) {
	if m.authorOverride != "" {
		m.Author, m.AuthorSource = m.authorOverride, "admin"
		return
	}
	if manifestAuthor != "" {
		m.Author, m.AuthorSource = manifestAuthor, "manifest"
		return
	}
	// A repository namespace is a fallback for an anonymous announcement.
	// Manual submissions and named announcements already have a display credit.
	if m.SourceURL == "" || !strings.EqualFold(m.Author, "Anonymous") {
		return
	}
	owner := githubRepositoryOwner(m.RepositoryURL)
	for _, d := range m.Downloads {
		candidate := githubRepositoryOwner(d.URL)
		if candidate == "" {
			continue
		}
		if owner == "" {
			owner = candidate
		} else if !strings.EqualFold(owner, candidate) {
			return
		}
	}
	if owner != "" {
		m.Author, m.AuthorSource = owner, "github"
	}
}

// Only browser admins receive this state, including a correction masked by
// the owner's anonymity setting. A claim or attribution change invalidates it.
type authorEdit struct {
	Override  string `json:"override"`
	Hidden    bool   `json:"hidden"`
	Unclaimed bool   `json:"unclaimed"`
	ETag      string `json:"etag"`
}

func (m mod) authorEdit() authorEdit {
	state := authorEdit{Override: m.authorOverride, Hidden: m.authorHidden, Unclaimed: m.unclaimedImport}
	raw, _ := json.Marshal([]any{m.ID, m.UserID, m.Author, m.AuthorSource, state})
	state.ETag = digest(string(raw))
	return state
}

func (a *app) updateModAuthor(w http.ResponseWriter, r *http.Request) error {
	i, err := a.admin(r)
	if err != nil {
		return err
	}
	id, err := idParam(r)
	if err != nil {
		return err
	}
	var in struct {
		Author string `json:"author"`
		Reset  bool   `json:"reset"`
		ETag   string `json:"etag"`
	}
	if err = decode(w, r, &in); err != nil {
		return err
	}
	if in.ETag == "" {
		return problem(400, "Reload the listing before editing its author.")
	}
	if in.Reset && in.Author != "" {
		return problem(400, "Choose either a new author or automatic credit.")
	}
	author := normalizedAuthor(in.Author)
	if !in.Reset && author == "" {
		return problem(400, "Author must be printable text (1–100 bytes).")
	}
	tx, err := a.beginWrite(i)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	m, err := scanMod(tx.QueryRow(modSelect+" WHERE m.id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return problem(404, "Mod not found.")
	}
	if err != nil {
		return err
	}
	if m.authorEdit().ETag != in.ETag {
		return problem(409, "Author or ownership changed. Reload and try again.")
	}
	if in.Reset {
		_, err = tx.Exec("DELETE FROM mod_author_overrides WHERE mod_id=?", id)
	} else {
		_, err = tx.Exec(`INSERT INTO mod_author_overrides(mod_id,author) VALUES(?,?)
			ON CONFLICT(mod_id) DO UPDATE SET author=excluded.author`, id, author)
	}
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return writeJSON(w, 200, map[string]bool{"ok": true})
}

var githubOwnerName = regexp.MustCompile(`^[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*$`)
var githubRepoName = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func githubRepositoryOwner(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	parts := strings.SplitN(strings.Trim(u.EscapedPath(), "/"), "/", 4)
	if len(parts) < 2 || len(parts[0]) > 39 || !githubOwnerName.MatchString(parts[0]) ||
		!githubRepoName.MatchString(parts[1]) || parts[1] == "." || parts[1] == ".." {
		return ""
	}
	switch strings.ToLower(u.Host) {
	case "github.com":
		switch strings.ToLower(parts[0]) {
		case "apps", "collections", "features", "marketplace", "orgs", "search", "settings", "sponsors", "topics", "trending", "users":
			return ""
		}
		if len(parts) > 2 {
			switch parts[2] {
			case "archive", "blob", "raw", "releases", "tree":
			default:
				return ""
			}
		}
	case "raw.githubusercontent.com":
		if len(parts) < 4 || parts[2] == "" || parts[3] == "" {
			return ""
		}
	default:
		return ""
	}
	return parts[0]
}
