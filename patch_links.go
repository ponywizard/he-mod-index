package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"regexp"
)

// Only the game manifest at its install path identifies a package. A ZIP may
// wrap the shipped PCK. Example manifests and source-tree copies are excluded.
var installManifestPath = regexp.MustCompile(`^package!/(?:[^!/]+\.[pP][cC][kK]!/)?mods/([A-Za-z0-9_-]{1,100})/mod\.json$`)
var packageID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

func inspectedPatchManifest(in auditInspection) string {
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
		Version string            `json:"version"`
		Patches map[string]string `json:"patches,omitempty"`
	}
	// Manifest keys are case-sensitive. Decoding directly into a Go struct
	// would also accept spellings such as PATCHES that the game doesn't read.
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &fields) != nil ||
		json.Unmarshal(fields["id"], &manifest.ID) != nil || manifest.ID != directory ||
		json.Unmarshal(fields["version"], &manifest.Version) != nil ||
		len(manifest.Version) > 64 || !plainReleaseVersion.MatchString(manifest.Version) {
		return ""
	}
	if patches, ok := fields["patches"]; ok {
		if json.Unmarshal(patches, &manifest.Patches) != nil || len(manifest.Patches) > 32 {
			return ""
		}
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
func (a *app) savePatchManifest(ctx context.Context, job auditJob, hash, resolved, manifest string) error {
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
	State    string       `json:"state"`
	ETag     string       `json:"etag"`
	evidence string
}

// Mirrors of one listing count once. Multiple listings supplying the same
// package/version, or conflicting manifests within one listing, need more
// evidence. The decision covers both release revisions and their inspected bytes.
const patchMatchesSQL = `
WITH current_files AS (
 SELECT m.id,m.name,m.revision,f.manifest AS patch_manifest,j.sha256,j.url
 FROM mods m JOIN audit_jobs j ON j.mod_id=m.id AND j.revision=m.revision
 JOIN audit_patch_manifests f ON f.job_id=j.id AND f.sha256=j.sha256
 WHERE EXISTS (
   SELECT 1 FROM json_each(m.downloads_json) WHERE value->>'url'=j.url)
), packages AS (
 SELECT id,name,revision,min(patch_manifest) manifest,json_group_array(sha256 ORDER BY url) hashes
 FROM current_files GROUP BY id HAVING count(DISTINCT patch_manifest)=1
), providers AS (
 SELECT patch_manifest->>'id' package,patch_manifest->>'version' version,min(id) listing
 FROM current_files GROUP BY package,version HAVING count(DISTINCT id)=1
)
SELECT p.id,p.name,p.manifest->>'id',p.manifest->>'version',
       b.id,b.name,t.key,t.value,
       json_array(p.id,p.revision,p.hashes,p.manifest,b.id,b.revision,b.hashes,b.manifest),
       coalesce(d.evidence,''),coalesce(d.state,'pending')
FROM packages p JOIN json_each(p.manifest,'$.patches') t
JOIN providers owner ON owner.package=t.key AND owner.version=t.value
JOIN packages b ON b.id=owner.listing AND b.id<>p.id
LEFT JOIN mod_patch_decisions d ON d.patch_id=p.id AND d.base_id=b.id
WHERE (?1=0 OR p.id=?1 OR b.id=?1)
ORDER BY p.name,p.id,b.name,b.id`

type patchReader interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func readPatchMatches(ctx context.Context, db patchReader, id int64) ([]patchMatch, error) {
	rows, err := db.QueryContext(ctx, patchMatchesSQL, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []patchMatch{}
	for rows.Next() {
		var m patchMatch
		var evidence, decided string
		if err = rows.Scan(&m.Patch.ID, &m.Patch.Name, &m.Patch.Package, &m.Patch.Version, &m.Base.ID, &m.Base.Name, &m.Base.Package, &m.Base.Version, &evidence, &decided, &m.State); err != nil {
			return nil, err
		}
		m.evidence = digest(evidence)
		if decided != m.evidence {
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
	matches, err := readPatchMatches(r.Context(), a.db, 0)
	if err != nil {
		return err
	}
	return writeJSON(w, 200, matches)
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
		return problem(400, "Choose a patch suggestion and decision.")
	}
	tx, err := a.beginWrite(i)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	matches, err := readPatchMatches(r.Context(), tx, in.PatchID)
	if err != nil {
		return err
	}
	for _, m := range matches {
		if m.Patch.ID != in.PatchID || m.Base.ID != in.BaseID || m.ETag != in.ETag {
			continue
		}
		if _, err = tx.Exec(`INSERT INTO mod_patch_decisions(patch_id,base_id,evidence,state) VALUES(?,?,?,?)
			ON CONFLICT(patch_id,base_id) DO UPDATE SET evidence=excluded.evidence,state=excluded.state`, in.PatchID, in.BaseID, m.evidence, in.State); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		return writeJSON(w, 200, map[string]bool{"ok": true})
	}
	return problem(409, "Patch evidence or decision changed. Reload to review it.")
}

type patchLink struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Relation string `json:"relation"`
}

func (a *app) confirmedPatchLinks(ctx context.Context, id int64) ([]patchLink, error) {
	matches, err := readPatchMatches(ctx, a.db, id)
	if err != nil {
		return nil, err
	}
	var links []patchLink
	for _, m := range matches {
		if m.State == "confirmed" {
			if id == m.Patch.ID {
				links = append(links, patchLink{m.Base.ID, m.Base.Name, m.Base.Version, "requires"})
			} else {
				links = append(links, patchLink{m.Patch.ID, m.Patch.Name, m.Patch.Version, "available_patch"})
			}
		}
	}
	return links, nil
}
