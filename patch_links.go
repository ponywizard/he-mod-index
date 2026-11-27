package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Only the game manifest at its install path identifies a package. A ZIP may
// wrap the shipped PCK. Example manifests and source-tree copies are excluded.
var installManifestPath = regexp.MustCompile(`^package!/(?:[^!/]+\.[pP][cC][kK]!/)?mods/([A-Za-z0-9_-]{1,100})/mod\.json$`)
var packageID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

func inspectedPackageManifest(in auditInspection) string {
	for _, issue := range in.Issues {
		switch issue.Code {
		case "malformed", "duplicate_path", "unsafe_path", "limit", "encrypted":
			return ""
		}
	}
	var directory, body string
	for _, file := range in.Files {
		match := installManifestPath.FindStringSubmatch(file.Path)
		if match == nil {
			continue
		}
		if directory != "" {
			return ""
		}
		directory, body = match[1], file.Text
		if file.Kind == "text_alias" {
			for _, original := range in.Files {
				if original.Path == file.SameAs {
					body = original.Text
					break
				}
			}
		}
	}
	if body == "" {
		return ""
	}

	var manifest struct {
		ID      string            `json:"id"`
		Version string            `json:"version,omitempty"`
		Patches map[string]string `json:"patches,omitempty"`
		Author  string            `json:"author,omitempty"`
	}
	// Manifest keys are case-sensitive. Decoding directly into a Go struct
	// would also accept spellings such as PATCHES that the game doesn't read.
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &fields) != nil ||
		json.Unmarshal(fields["id"], &manifest.ID) != nil || manifest.ID != directory {
		return ""
	}
	if json.Unmarshal(fields["author"], &manifest.Author) == nil {
		manifest.Author = strings.TrimSpace(manifest.Author)
		if len(manifest.Author) > 100 || strings.ContainsFunc(manifest.Author, func(r rune) bool { return !unicode.IsPrint(r) }) {
			manifest.Author = ""
		}
	}
	// Patch matching needs a numeric version even when author credit is available.
	var version string
	var patches map[string]string
	if json.Unmarshal(fields["version"], &version) == nil && len(version) <= 64 && plainReleaseVersion.MatchString(version) {
		if raw := fields["patches"]; raw == nil || json.Unmarshal(raw, &patches) == nil && len(patches) <= 32 {
			manifest.Version, manifest.Patches = version, patches
		}
	}
	if manifest.Version == "" && manifest.Author == "" {
		return ""
	}
	for id, version := range manifest.Patches {
		if id == manifest.ID || !packageID.MatchString(id) || len(version) > 64 || !plainReleaseVersion.MatchString(version) {
			delete(manifest.Patches, id)
		}
	}
	data, _ := json.Marshal(manifest)
	return string(data)
}

// The package declaration is independent of the model result. Joining on the
// exact download hash drops obsolete evidence as soon as changed bytes arrive.
func (a *app) savePackageManifest(ctx context.Context, job auditJob, hash, resolved, manifest string) error {
	if manifest == "" || auditReleaseSourceCommit(job.URL, resolved) != "" {
		_, err := a.db.ExecContext(ctx, "DELETE FROM audit_patch_manifests WHERE job_id=? AND sha256=?", job.ID, hash)
		return err
	}
	_, err := a.db.ExecContext(ctx, `INSERT INTO audit_patch_manifests(job_id,sha256,manifest)
		SELECT id,sha256,? FROM audit_jobs WHERE id=? AND sha256=?
		ON CONFLICT(job_id) DO UPDATE SET sha256=excluded.sha256,manifest=excluded.manifest`, manifest, job.ID, hash)
	return err
}

type patchListing struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Package string `json:"package"`
	Version string `json:"version"`
}

type patchMatch struct {
	Patch    patchListing `json:"patch"`
	Base     patchListing `json:"base"`
	Manual   bool         `json:"manual,omitempty"`
	State    string       `json:"state"`
	ETag     string       `json:"etag"`
	evidence string
}

// Mirrors of one listing count once. Multiple listings supplying the same
// package/version, or conflicting manifests within one listing, need more
// evidence. The decision covers both release revisions and their inspected bytes.
// Exclude author credit from the decision fingerprint to preserve existing links.
const patchMatchesSQL = `
WITH current_files AS (
 SELECT m.id,m.name,m.revision,json_remove(f.manifest,'$.author') AS patch_manifest,j.sha256,j.url
 FROM mods m JOIN audit_jobs j ON j.mod_id=m.id AND j.revision=m.revision
 JOIN audit_patch_manifests f ON f.job_id=j.id AND f.sha256=j.sha256
 WHERE f.manifest->>'version' IS NOT NULL AND EXISTS (
   SELECT 1 FROM json_each(m.downloads_json) WHERE value->>'url'=j.url)
), packages AS (
 SELECT id,name,revision,min(patch_manifest) manifest,json_group_array(sha256 ORDER BY url) hashes
 FROM current_files GROUP BY id HAVING count(DISTINCT patch_manifest)=1
), providers AS (
 SELECT patch_manifest->>'id' package,patch_manifest->>'version' version,min(id) listing
 FROM current_files GROUP BY package,version HAVING count(DISTINCT id)=1
), manifest_matches AS (
 SELECT p.id patch_id,b.id base_id,p.manifest->>'id' patch_package,p.manifest->>'version' patch_version,
        t.key base_package,t.value base_version,
        json_array(p.id,p.revision,p.hashes,p.manifest,b.id,b.revision,b.hashes,b.manifest) evidence
 FROM packages p JOIN json_each(p.manifest,'$.patches') t
 JOIN providers owner ON owner.package=t.key AND owner.version=t.value
 JOIN packages b ON b.id=owner.listing AND b.id<>p.id
), pairs(patch_id,base_id) AS (
 SELECT patch_id,base_id FROM manifest_matches
 UNION SELECT patch_id,base_id FROM mod_patch_decisions WHERE evidence GLOB 'manual:*'
 UNION SELECT ?1,?2 WHERE ?2>0
), releases AS NOT MATERIALIZED (
 SELECT m.id,m.name,m.version,m.revision,(
   SELECT json_group_array(json_array(j.url,j.sha256) ORDER BY j.url)
   FROM audit_jobs j WHERE j.mod_id=m.id AND j.revision=m.revision AND j.sha256<>''
   AND EXISTS (SELECT 1 FROM json_each(m.downloads_json) WHERE value->>'url'=j.url)
 ) hashes FROM mods m
)
SELECT p.id,p.name,coalesce(s.patch_package,''),coalesce(s.patch_version,p.version),
       b.id,b.name,coalesce(s.base_package,''),coalesce(s.base_version,b.version),
       s.evidence IS NULL,
       coalesce(s.evidence,json_array(p.id,p.revision,p.hashes,b.id,b.revision,b.hashes)),
       coalesce(d.evidence,''),coalesce(d.state,'pending')
FROM pairs k JOIN releases p ON p.id=k.patch_id JOIN releases b ON b.id=k.base_id
LEFT JOIN mod_patch_decisions d ON d.patch_id=p.id AND d.base_id=b.id
LEFT JOIN manifest_matches s ON s.patch_id=p.id AND s.base_id=b.id
 AND coalesce(d.evidence,'') NOT GLOB 'manual:*'
WHERE (?1=0 OR p.id=?1 OR b.id=?1) AND (?2=0 OR (p.id=?1 AND b.id=?2))
ORDER BY p.name,p.id,b.name,b.id`

type patchReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readPatchMatches(ctx context.Context, db patchReader, id, baseID int64) ([]patchMatch, error) {
	rows, err := db.QueryContext(ctx, patchMatchesSQL, id, baseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []patchMatch{}
	for rows.Next() {
		var m patchMatch
		var evidence, decided string
		if err = rows.Scan(&m.Patch.ID, &m.Patch.Name, &m.Patch.Package, &m.Patch.Version, &m.Base.ID, &m.Base.Name, &m.Base.Package, &m.Base.Version, &m.Manual, &evidence, &decided, &m.State); err != nil {
			return nil, err
		}
		m.evidence = digest(evidence)
		// Existing manifest decisions use the bare digest. The prefix records
		// a manually selected pair even when neither package has a manifest.
		if m.Manual {
			m.evidence = "manual:" + m.evidence
		}
		if m.Manual && !strings.HasPrefix(decided, "manual:") {
			m.State = "unlinked"
		} else if decided != m.evidence {
			m.State = "pending"
		}
		m.ETag = digest(m.evidence + m.State)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (a *app) getPatchSuggestions(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.admin(r); err != nil {
		return err
	}
	matches, err := readPatchMatches(r.Context(), a.db, 0, 0)
	if err != nil {
		return err
	}
	return writeJSON(w, 200, matches)
}

func (a *app) previewPatchLink(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.admin(r); err != nil {
		return err
	}
	patchID, err := idParam(r)
	if err != nil {
		return err
	}
	baseID, err := strconv.ParseInt(r.PathValue("base"), 10, 64)
	if err != nil || baseID < 1 || baseID == patchID {
		return problem(400, "Choose a patch and a different base mod.")
	}
	matches, err := readPatchMatches(r.Context(), a.db, patchID, baseID)
	if err != nil {
		return err
	}
	if len(matches) == 0 {
		return problem(404, "Patch or base listing no longer exists.")
	}
	return writeJSON(w, 200, matches[0])
}

func (a *app) decidePatchLink(w http.ResponseWriter, r *http.Request) error {
	i, err := a.admin(r)
	if err != nil {
		return err
	}
	var in struct {
		PatchID int64  `json:"patch_id"`
		BaseID  int64  `json:"base_id"`
		State   string `json:"state"`
		ETag    string `json:"etag"`
	}
	if err = decode(w, r, &in); err != nil {
		return err
	}
	if in.PatchID < 1 || in.BaseID < 1 || in.PatchID == in.BaseID || in.ETag == "" || in.State != "confirmed" && in.State != "dismissed" {
		return problem(400, "Choose a patch, a different base mod, and a decision.")
	}
	tx, err := a.beginWrite(i)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	matches, err := readPatchMatches(r.Context(), tx, in.PatchID, in.BaseID)
	if err != nil {
		return err
	}
	if len(matches) != 1 || matches[0].ETag != in.ETag {
		return problem(409, "Patch evidence or decision changed. Reload to review it.")
	}
	m := matches[0]
	if m.Manual && in.State == "dismissed" {
		_, err = tx.Exec("DELETE FROM mod_patch_decisions WHERE patch_id=? AND base_id=? AND evidence GLOB 'manual:*'", in.PatchID, in.BaseID)
	} else {
		_, err = tx.Exec(`INSERT INTO mod_patch_decisions(patch_id,base_id,evidence,state) VALUES(?,?,?,?)
			ON CONFLICT(patch_id,base_id) DO UPDATE SET evidence=excluded.evidence,state=excluded.state`, in.PatchID, in.BaseID, m.evidence, in.State)
	}
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return writeJSON(w, 200, map[string]bool{"ok": true})
}

type patchLink struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Relation string `json:"relation"`
	Manual   bool   `json:"manual,omitempty"`
}

func (a *app) confirmedPatchLinks(ctx context.Context, id int64) ([]patchLink, error) {
	matches, err := readPatchMatches(ctx, a.db, id, 0)
	if err != nil {
		return nil, err
	}
	var links []patchLink
	for _, m := range matches {
		if m.State == "confirmed" {
			if id == m.Patch.ID {
				links = append(links, patchLink{ID: m.Base.ID, Name: m.Base.Name, Version: m.Base.Version, Relation: "requires", Manual: m.Manual})
			} else {
				links = append(links, patchLink{ID: m.Patch.ID, Name: m.Patch.Name, Version: m.Patch.Version, Relation: "available_patch", Manual: m.Manual})
			}
		}
	}
	return links, nil
}
