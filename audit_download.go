package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"path"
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
				return "", &auditResolutionError{"A release asset exceeds the download limit. Choose a direct supported package link."}
			}
		}
		if len(candidates) != 1 {
			return "", &auditResolutionError{"Release needs an explicit package link: no single supported asset could be selected."}
		}
		return candidates[0], nil
	}
	return raw, nil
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
