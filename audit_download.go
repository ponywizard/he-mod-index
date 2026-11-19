package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"strings"
)

type auditResolutionError struct{ message string }

func (e *auditResolutionError) Error() string { return e.message }
func auditSourceExtension(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".gd", ".gdscript", ".py":
		return true
	}
	return false
}
func auditArtifactExtension(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".pck", ".zip", ".gde":
		return true
	}
	return auditSourceExtension(p)
}

func resolveAuditDownload(ctx context.Context, raw string) (string, error) {
	return resolveAuditDownloadWith(ctx, raw, func(ctx context.Context, u string) ([]byte, error) { return fetchAuditBytes(ctx, u, 2<<20) })
}
func resolveAuditDownloadWith(ctx context.Context, raw string, get func(context.Context, string) ([]byte, error)) (string, error) {
	u, err := imageURL(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" || u.Host != "github.com" {
		return raw, nil
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 {
		return raw, nil
	}
	for _, s := range parts {
		if s == "" || s == "." || s == ".." || strings.Contains(s, "\\") {
			return "", errors.New("invalid GitHub path")
		}
	}
	if len(parts) >= 5 && parts[2] == "blob" && auditArtifactExtension(parts[len(parts)-1]) {
		resolved := &url.URL{Scheme: "https", Host: "raw.githubusercontent.com", Path: "/" + strings.Join(append(parts[:2:2], parts[3:]...), "/")}
		return resolved.String(), nil
	}
	if len(parts) >= 5 && parts[2] == "releases" && parts[3] == "tag" {
		tag := strings.Join(parts[4:], "/")
		api := "https://api.github.com/repos/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]) + "/releases/tags/" + url.PathEscape(tag)
		b, err := get(ctx, api)
		if err != nil {
			return "", err
		}
		var release struct {
			Tag    string `json:"tag_name"`
			Assets []struct {
				Name  string `json:"name"`
				URL   string `json:"browser_download_url"`
				State string `json:"state"`
				Size  int64  `json:"size"`
			} `json:"assets"`
		}
		if err = json.Unmarshal(b, &release); err != nil {
			return "", err
		}
		if release.Tag != tag {
			return "", errors.New("GitHub release tag mismatch")
		}
		candidates := []string{}
		oversized := false
		for _, a := range release.Assets {
			if a.State != "uploaded" || !auditArtifactExtension(a.Name) {
				continue
			}
			au, e := imageURL(a.URL)
			prefix := "/" + parts[0] + "/" + parts[1] + "/releases/download/" + tag + "/"
			if e != nil || au.Scheme != "https" || au.Host != "github.com" || au.RawQuery != "" || au.Fragment != "" || au.Path != prefix+a.Name || path.Base(a.Name) != a.Name {
				return "", errors.New("GitHub asset does not belong to the requested release")
			}
			// Count every supported asset before checking size; never silently choose
			// a small companion instead of a larger primary package.
			candidates = append(candidates, a.URL)
			if a.Size < 0 || a.Size > auditMaxPackage {
				oversized = true
			}
		}
		if len(candidates) != 1 || oversized {
			return resolveGitHubReleaseSource(ctx, parts[0], parts[1], tag, get)
		}
		return candidates[0], nil
	}
	return raw, nil
}

var auditGitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Resolve the tag itself, not target_commitish (which can name a moving branch).
// Annotated tags are peeled with a fixed bound. All URLs are host-constructed;
// response URLs and release-body links never select where we fetch next.
func resolveGitHubReleaseSource(ctx context.Context, owner, repo, tag string, get func(context.Context, string) ([]byte, error)) (string, error) {
	base := "https://api.github.com/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
	next := base + "/git/ref/tags/" + url.PathEscape(tag)
	for depth := 0; depth < 5; depth++ {
		b, err := get(ctx, next)
		if err != nil {
			return "", err
		}
		var ref struct {
			Ref    string `json:"ref"`
			SHA    string `json:"sha"`
			Object struct {
				Type string `json:"type"`
				SHA  string `json:"sha"`
			} `json:"object"`
		}
		if err = json.Unmarshal(b, &ref); err != nil {
			return "", err
		}
		if depth == 0 && ref.Ref != "refs/tags/"+tag || depth > 0 && next != base+"/git/tags/"+ref.SHA || !auditGitSHA.MatchString(ref.Object.SHA) {
			return "", errors.New("GitHub source tag identity mismatch")
		}
		switch ref.Object.Type {
		case "commit":
			u := url.URL{Scheme: "https", Host: "codeload.github.com", Path: "/" + owner + "/" + repo + "/zip/" + ref.Object.SHA}
			return u.String(), nil
		case "tag":
			next = base + "/git/tags/" + ref.Object.SHA
		default:
			return "", errors.New("GitHub release tag does not identify a commit")
		}
	}
	return "", errors.New("GitHub release tag nesting exceeds limit")
}

// Source archives provide useful evidence, but do not attest to release binaries,
// dependencies or separately distributed components. Derive this at publication
// as well as projection, including when reusing a report cached by artifact hash.
func auditReleaseSourceCommit(listed, resolved string) string {
	u, err := url.Parse(listed)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" {
		return ""
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) < 5 || p[2] != "releases" || p[3] != "tag" {
		return ""
	}
	r, err := url.Parse(resolved)
	if err != nil || r.Scheme != "https" || r.Host != "codeload.github.com" || r.RawQuery != "" || r.Fragment != "" {
		return ""
	}
	q := strings.Split(strings.Trim(r.Path, "/"), "/")
	if len(q) != 4 || q[0] != p[0] || q[1] != p[1] || q[2] != "zip" || !auditGitSHA.MatchString(q[3]) {
		return ""
	}
	return q[3]
}

const auditReleaseSourceScope = "Release source review only. The SHA-256 identifies the downloaded source archive at the recorded commit. Shipped packages, native runtimes, external dependencies and separately distributed components have not been verified against this source."

func scopeAuditReleaseSource(r auditReport, listed, resolved string) auditReport {
	if commit := auditReleaseSourceCommit(listed, resolved); commit != "" {
		for _, issue := range r.Issues {
			if issue.Code == "release_source_only" {
				return r
			}
		}
		r.Scope = auditReleaseSourceScope + " Commit: " + commit + ". " + r.Scope
		r.Issues = append(append([]auditIssue(nil), r.Issues...), auditIssue{"release", "release_source_only", auditReleaseSourceScope})
		if r.State == "no_findings" {
			r.State = "incomplete"
		}
	}
	return r
}

// Only resolver failures are reconsidered. Neither a paid failed attempt nor a
// published report is reset by introducing tagged-source fallback.
func (a *app) queueGitHubSourceReviews(ctx context.Context) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM settings WHERE key='audit_github_source_v1'").Scan(&n); err != nil || n != 0 {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,url FROM audit_jobs WHERE state='failed' AND report_json='' AND error IN (?,?)`,
		"Release needs an explicit package link: no single supported asset could be selected.",
		"A release asset exceeds the download limit. Choose a direct supported package link.")
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		var raw string
		if err = rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		u, e := url.Parse(raw)
		if e == nil && u.Scheme == "https" && u.Host == "github.com" {
			p := strings.Split(strings.Trim(u.Path, "/"), "/")
			if len(p) >= 5 && p[2] == "releases" && p[3] == "tag" {
				ids = append(ids, id)
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err = tx.ExecContext(ctx, "UPDATE audit_jobs SET state='pending',next_check_at=0,error='' WHERE id=?", id); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES('audit_github_source_v1','done')"); err != nil {
		return err
	}
	return tx.Commit()
}

// Revisit only old format rejections once after adding resolvers. Paid failed
// reviews are never reset, and ordinary retries retain their backoff.
func (a *app) queueNewDownloadFormats(ctx context.Context) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM settings WHERE key='audit_download_resolver_v1'").Scan(&n); err != nil {
		return err
	}
	if n != 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,url FROM audit_jobs WHERE state='failed' AND error='Download is not a supported package or direct source file. A direct PCK, ZIP or GDScript download is required.'`)
	if err != nil {
		return err
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		var raw string
		if err = rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		u, e := url.Parse(raw)
		if e == nil && ((u.Host == "github.com" && (strings.Contains(u.Path, "/blob/") || strings.Contains(u.Path, "/releases/tag/"))) || strings.EqualFold(path.Ext(u.Path), ".py")) {
			ids = append(ids, id)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err = tx.ExecContext(ctx, "UPDATE audit_jobs SET state='pending',next_check_at=0 WHERE id=?", id); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES('audit_download_resolver_v1','done')"); err != nil {
		return err
	}
	return tx.Commit()
}
