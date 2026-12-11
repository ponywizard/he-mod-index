package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

type mergeListing struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	Version   string     `json:"version"`
	Entries   int        `json:"entries"`
	Downloads []download `json:"downloads"`
}

type modMergePreview struct {
	Keep      mergeListing `json:"keep"`
	Duplicate mergeListing `json:"duplicate"`
	ETag      string       `json:"etag"`
}

func readModMerge(tx *sql.Tx, r *http.Request) (modMergePreview, error) {
	var p modMergePreview
	keep, err := idParam(r)
	if err != nil {
		return p, err
	}
	duplicate, err := strconv.ParseInt(r.PathValue("duplicate"), 10, 64)
	if err != nil || duplicate < 1 || keep == duplicate {
		return p, problem(400, "Choose two different listings.")
	}
	var snapshots []any
	for _, id := range []int64{keep, duplicate} {
		m, err := scanMod(tx.QueryRow(modSelect+" WHERE m.id=?", id))
		if errors.Is(err, sql.ErrNoRows) {
			return p, problem(404, "Listing no longer exists. Reload the listings.")
		}
		if err != nil {
			return p, err
		}
		item := mergeListing{ID: id, Name: m.Name, Version: m.Version, Downloads: m.Downloads}
		if err = tx.QueryRow("SELECT COUNT(*) FROM ingest_candidates WHERE mod_id=? AND state='published'", id).Scan(&item.Entries); err != nil {
			return p, err
		}
		if id == keep {
			p.Keep = item
		} else {
			p.Duplicate = item
		}
		snapshots = append(snapshots, item, m.UserID, m.Revision, fingerprint(m), m.Approval, m.ApprovedAt, m.SourceURL)
	}
	raw, err := json.Marshal(snapshots)
	if err != nil {
		return p, err
	}
	p.ETag = digest(string(raw))
	return p, nil
}

func (a *app) previewModMerge(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.admin(r); err != nil {
		return err
	}
	tx, err := a.db.BeginTx(r.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	p, err := readModMerge(tx, r)
	if err != nil {
		return err
	}
	return writeJSON(w, 200, p)
}

func (a *app) mergeMods(w http.ResponseWriter, r *http.Request) error {
	actor, err := a.admin(r)
	if err != nil {
		return err
	}
	var in struct {
		ETag string `json:"etag"`
	}
	if err = decode(w, r, &in); err != nil {
		return err
	}
	tx, err := a.beginWrite(actor)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	p, err := readModMerge(tx, r)
	if err != nil {
		return err
	}
	if p.ETag != in.ETag {
		return problem(409, "A listing changed. Preview the merge again.")
	}
	keep, old := p.Keep.ID, p.Duplicate.ID
	var running bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit_jobs WHERE mod_id=? AND state='running')", old).Scan(&running); err != nil {
		return err
	}
	if running {
		return problem(409, "A download review is running on the duplicate. Retry after it finishes.")
	}
	oldPaths, err := modImagePaths(tx, old)
	if err != nil {
		return err
	}
	newPaths, err := a.moveMergeGallery(tx, old, keep)
	committed := false
	defer func() {
		if committed {
			for _, path := range oldPaths {
				a.removeImage(path, old)
			}
		} else {
			for _, path := range newPaths {
				a.removeImage(path, keep)
			}
		}
	}()
	if err != nil {
		return err
	}
	// Retarget earlier merges directly to the survivor before the FK cascade.
	for _, query := range []string{
		"UPDATE mod_redirects SET mod_id=?1 WHERE mod_id=?2",
		"INSERT INTO mod_redirects(old_id,mod_id) VALUES(?2,?1)",
		"UPDATE ingest_candidates SET mod_id=?1 WHERE mod_id=?2",
		// Conflicting network votes on the survivor take precedence.
		`UPDATE votes SET mod_id=?1 WHERE mod_id=?2 AND NOT EXISTS (
			SELECT 1 FROM vote_keys src JOIN vote_keys dst ON dst.mod_id=?1 AND dst.key_hash=src.key_hash
			WHERE src.mod_id=?2 AND src.ip_hash=votes.ip_hash)`,
	} {
		if _, err = tx.Exec(query, keep, old); err != nil {
			return err
		}
	}
	if p.Duplicate.Entries > 0 {
		if err = refreshSourceDates(r.Context(), tx, keep); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM mod_overviews WHERE mod_id=?", keep); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("INSERT INTO merged_audit_jobs ("+auditJobColumns+") "+auditJobSelect+"WHERE mod_id=?", old); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM mods WHERE id=?", old); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	committed = true
	return writeJSON(w, 200, map[string]int64{"id": keep})
}

// Each gallery file has a listing-scoped name. Stage links to the same bytes
// before moving the database rows, leaving the old names usable until commit.
func (a *app) moveMergeGallery(tx *sql.Tx, old, keep int64) ([]string, error) {
	rows, err := tx.Query("SELECT DISTINCT image_url,thumbnail_url FROM mod_images WHERE mod_id=? AND image_url<>''", old)
	if err != nil {
		return nil, err
	}
	var images []storedImage
	for rows.Next() {
		var im storedImage
		if err = rows.Scan(&im.ImageURL, &im.ThumbnailURL); err != nil {
			rows.Close()
			return nil, err
		}
		images = append(images, im)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var created []string
	dir := filepath.Join(a.cfg.DataDir, "uploads")
	for _, im := range images {
		if !validLocalImage(im.ImageURL, old) || im.ThumbnailURL != thumbnailURL(im.ImageURL) {
			return created, errors.New("invalid source gallery image")
		}
		dest := fmt.Sprintf("/uploads/%d-%s.jpg", keep, randomToken())
		name := filepath.Join(dir, filepath.Base(dest))
		if err = os.Link(filepath.Join(dir, filepath.Base(im.ImageURL)), name); err != nil {
			return created, err
		}
		if err = os.Link(filepath.Join(dir, filepath.Base(im.ThumbnailURL)), filepath.Join(dir, filepath.Base(thumbnailURL(dest)))); err != nil {
			os.Remove(name)
			return created, err
		}
		created = append(created, dest)
		if _, err = tx.Exec("UPDATE mod_images SET image_url=?,thumbnail_url=? WHERE mod_id=? AND image_url=?", dest, thumbnailURL(dest), old, im.ImageURL); err != nil {
			return created, err
		}
	}
	// Include empty rows, which record explicit gallery removals.
	_, err = tx.Exec("UPDATE mod_images SET mod_id=? WHERE mod_id=?", keep, old)
	return created, err
}
