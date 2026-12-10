package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
)

// Keep the listing as it was actually published, including editorial changes
// made after extraction. A history entry alone cannot reconstruct those fields.
type previousRelease struct {
	modInput
	Thumbnail string
	Crop      cropRect
	Aliases   string
}

func saveThreadUndo(tx *sql.Tx, m mod, candidate int64) error {
	previous := previousRelease{modInput: m.modInput, Thumbnail: m.ThumbnailURL, Crop: m.ImageCrop}
	if err := tx.QueryRow("SELECT COALESCE((SELECT aliases_json FROM mod_audit_aliases WHERE mod_id=?),'')", m.ID).Scan(&previous.Aliases); err != nil {
		return err
	}
	raw, err := json.Marshal(previous)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO mod_thread_undo(mod_id,candidate_id,revision,previous,previous_post_id)
		SELECT mod_id,?,?,?,post_id FROM mod_sources WHERE mod_id=?
		ON CONFLICT(mod_id) DO UPDATE SET candidate_id=excluded.candidate_id,revision=excluded.revision,
		previous=excluded.previous,previous_post_id=excluded.previous_post_id`, candidate, m.Revision+1, string(raw), m.ID)
	return err
}

func (a *app) undoThreadUpdate(w http.ResponseWriter, r *http.Request) error {
	actor, err := a.admin(r)
	if err != nil {
		return err
	}
	id, err := idParam(r)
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
	m, err := scanMod(tx.QueryRow(modSelect+" WHERE m.id=?", nil, id))
	if err == sql.ErrNoRows {
		return problem(404, "Mod not found.")
	}
	if err != nil {
		return err
	}
	state, err := readThreadUpdateState(tx, m, a.cfg.IngestOptions.owner)
	if err != nil {
		return err
	}
	if state.UndoVersion == "" || state.ETag != in.ETag {
		return problem(409, "Listing changed or there is no automatic update to undo. Reload before restoring.")
	}
	var snapshot, priorPost, galleryImage string
	var candidate int64
	err = tx.QueryRow(`SELECT u.previous,p.payload,u.candidate_id,COALESCE(g.image_url,'')
		FROM mod_thread_undo u JOIN ingest_posts p ON p.id=u.previous_post_id
		LEFT JOIN mod_images g ON g.candidate_id=u.candidate_id WHERE u.mod_id=?`, id).Scan(&snapshot, &priorPost, &candidate, &galleryImage)
	if err != nil {
		return err
	}
	var old previousRelease
	var source threadPost
	if err = json.Unmarshal([]byte(snapshot), &old); err != nil {
		return err
	}
	if err = json.Unmarshal([]byte(priorPost), &source); err != nil {
		return err
	}
	downloads, err := json.Marshal(old.Downloads)
	if err != nil {
		return err
	}
	// A restore is another release change. Never reuse a human approval or a
	// security report from either the withdrawn revision or the earlier one.
	_, err = tx.Exec(`UPDATE mods SET name=?,version=?,game_version=?,download_url=?,downloads_json=?,repository_url=?,
		short_description=?,description=?,image_url=?,thumbnail_url=?,crop_x=?,crop_y=?,crop_size=?,revision=revision+1
		WHERE id=?`, old.Name, old.Version, old.GameVersion, old.DownloadURL, string(downloads), old.RepositoryURL,
		old.ShortDescription, old.Description, old.ImageURL, old.Thumbnail, old.Crop.X, old.Crop.Y, old.Crop.Size, id)
	if err != nil {
		return err
	}
	m.modInput, m.ThumbnailURL, m.ImageCrop = old.modInput, old.Thumbnail, old.Crop
	if _, err = tx.Exec("UPDATE mod_sources SET post_id=?,author=?,source_url=?,posted_at=?,fingerprint=? WHERE mod_id=?",
		source.ID, source.Author, source.URL, source.Time, fingerprint(m), id); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE ingest_candidates SET state='rejected',reason='Automatic update withdrawn by an admin.' WHERE id=?", candidate); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM mod_images WHERE candidate_id=?", candidate); err != nil {
		return err
	}
	if err = refreshSourceDates(r.Context(), tx, id); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM mod_overviews WHERE mod_id=?", id); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM mod_audit_aliases WHERE mod_id=?", id); err != nil {
		return err
	}
	if old.Aliases != "" {
		if _, err = tx.Exec("INSERT INTO mod_audit_aliases(mod_id,aliases_json) VALUES(?,?)", id, old.Aliases); err != nil {
			return err
		}
	}
	if _, err = tx.Exec("DELETE FROM mod_thread_undo WHERE mod_id=?", id); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	a.removeUnusedImage(galleryImage, id)
	return writeJSON(w, 200, map[string]bool{"ok": true})
}
