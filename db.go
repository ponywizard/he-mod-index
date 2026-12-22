package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

func openDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: path}
	q := u.Query()
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err = migrateDB(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize database: %w", err)
	}
	if err = os.Chmod(path, 0600); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

const schemaVersion = 18

func migrateDB(db *sql.DB) (err error) {
	// Table rebuilds require foreign_keys to be disabled before the transaction.
	// Pin the connection so enforcement is restored on the same connection on
	// success and rollback, before it is returned to the pool.
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var version int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > schemaVersion {
		return fmt.Errorf("database schema %d is newer than this executable supports", version)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		return err
	}
	if version == schemaVersion {
		return nil
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	defer func() {
		if _, restoreErr := conn.ExecContext(ctx, "PRAGMA foreign_keys=ON"); restoreErr != nil {
			err = fmt.Errorf("restore foreign key enforcement: %w (migration: %v)", restoreErr, err)
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if version == 0 {
		if _, err = tx.Exec(schemaV1); err != nil {
			return err
		}
		version = 1
	}
	if version == 1 {
		if _, err = tx.Exec(`ALTER TABLE mods ADD COLUMN downloads_json TEXT NOT NULL DEFAULT '[]';
		ALTER TABLE mods ADD COLUMN thumbnail_url TEXT NOT NULL DEFAULT '';
		ALTER TABLE mods ADD COLUMN crop_x INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE mods ADD COLUMN crop_y INTEGER NOT NULL DEFAULT 0;
		ALTER TABLE mods ADD COLUMN crop_size INTEGER NOT NULL DEFAULT 0;`); err != nil {
			return err
		}
		rows, err := tx.Query("SELECT id,download_url FROM mods")
		if err != nil {
			return err
		}
		type legacy struct {
			id  int64
			url string
		}
		old := []legacy{}
		for rows.Next() {
			var m legacy
			if err = rows.Scan(&m.id, &m.url); err != nil {
				rows.Close()
				return err
			}
			old = append(old, m)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, m := range old {
			data, err := json.Marshal([]download{{Filename: downloadFilename(m.url), URL: m.url}})
			if err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE mods SET downloads_json=? WHERE id=?", string(data), m.id); err != nil {
				return err
			}
		}
		if _, err = tx.Exec("PRAGMA user_version=2"); err != nil {
			return err
		}
		version = 2
	}
	if version == 2 {
		if _, err = tx.Exec(`ALTER TABLE users ADD COLUMN anonymous INTEGER NOT NULL DEFAULT 0 CHECK(anonymous IN (0,1));
		PRAGMA user_version=3;`); err != nil {
			return err
		}
		version = 3
	}
	if version == 3 {
		if _, err = tx.Exec("DROP TABLE IF EXISTS activity; PRAGMA user_version=4;"); err != nil {
			return err
		}
		version = 4
	}
	if version == 4 {
		if _, err = tx.Exec(schemaV5); err != nil {
			return err
		}
		version = 5
	}
	if version == 5 {
		if _, err = tx.Exec(schemaV6); err != nil {
			return err
		}
		version = 6
	}
	if version == 6 {
		if _, err = tx.Exec(schemaV7); err != nil {
			return err
		}
		version = 7
	}
	if version == 7 {
		if _, err = tx.Exec(schemaV8); err != nil {
			return err
		}
		version = 8
	}
	if version == 8 {
		if _, err = tx.Exec(schemaV9); err != nil {
			return err
		}
		version = 9
	}
	if version == 9 {
		if _, err = tx.Exec(schemaV10); err != nil {
			return err
		}
		version = 10
	}
	if version == 10 {
		if _, err = tx.Exec(schemaV11); err != nil {
			return err
		}
		version = 11
	}
	if version == 11 {
		if _, err = tx.Exec(schemaV12); err != nil {
			return err
		}
		version = 12
	}
	if version == 12 {
		if _, err = tx.Exec(schemaV13); err != nil {
			return err
		}
		version = 13
	}
	if version == 13 {
		if _, err = tx.Exec(schemaV14); err != nil {
			return err
		}
		version = 14
	}
	if version == 14 {
		if _, err = tx.Exec(schemaV15); err != nil {
			return err
		}
		version = 15
	}
	if version == 15 {
		if _, err = tx.Exec(schemaV16); err != nil {
			return err
		}
		version = 16
	}
	if version == 16 {
		if _, err = tx.Exec(schemaV17); err != nil {
			return err
		}
		version = 17
	}
	if version == 17 {
		if _, err = tx.Exec(schemaV18); err != nil {
			return err
		}
	}
	rows, err := tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	invalid := rows.Next()
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if invalid {
		return fmt.Errorf("migration would leave invalid foreign key references")
	}
	return tx.Commit()
}

// Corrections follow the listing across releases without rewriting source posts.
const schemaV18 = `
CREATE TABLE IF NOT EXISTS mod_author_overrides (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE,
 author TEXT NOT NULL CHECK(length(author)>0)
);
PRAGMA user_version=18;
`

// Every original network, subsequent voting network and per-listing browser key
// resolves to one vote. Its lifetime follows the vote, including listing merges.
const schemaV17 = `
CREATE TABLE IF NOT EXISTS vote_keys (
 mod_id INTEGER NOT NULL, key_hash TEXT NOT NULL, ip_hash TEXT NOT NULL,
 PRIMARY KEY(mod_id,key_hash),
 FOREIGN KEY(mod_id,ip_hash) REFERENCES votes(mod_id,ip_hash) ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX IF NOT EXISTS mod_redirects_target ON mod_redirects(mod_id,old_id);
CREATE INDEX IF NOT EXISTS vote_keys_parent ON vote_keys(mod_id,ip_hash);
INSERT OR IGNORE INTO vote_keys(mod_id,key_hash,ip_hash) SELECT mod_id,ip_hash,ip_hash FROM votes;
PRAGMA user_version=17;
`

// The network owns the vote. Optional account attribution supports admin cleanup.
const schemaV16 = `
CREATE TABLE votes_v16 (
 mod_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 ip_hash TEXT NOT NULL,
 value INTEGER NOT NULL CHECK(value IN (-1,1)),
 user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
 PRIMARY KEY(mod_id,ip_hash)
);
INSERT INTO votes_v16(mod_id,ip_hash,value,user_id) SELECT mod_id,ip_hash,value,user_id FROM votes;
DROP TABLE votes;
ALTER TABLE votes_v16 RENAME TO votes;
PRAGMA user_version=16;
`

// Older imports used an admin owner plus a current source to identify site-managed listings.
const schemaV15 = `
CREATE TABLE IF NOT EXISTS unclaimed_imports (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE
);
INSERT OR IGNORE INTO unclaimed_imports(mod_id)
 SELECT m.id FROM mods m JOIN users u ON u.id=m.user_id JOIN mod_sources s ON s.mod_id=m.id WHERE u.role='admin';
PRAGMA user_version=15;
`

// Merged jobs keep their original listing ID and revision. They are outside
// the worker queue and follow the redirect when listings are merged again.
const schemaV14 = `
CREATE TABLE IF NOT EXISTS merged_audit_jobs (
 id INTEGER PRIMARY KEY, mod_id INTEGER NOT NULL REFERENCES mod_redirects(old_id) ON DELETE CASCADE,
 revision INTEGER NOT NULL, version TEXT NOT NULL, url TEXT NOT NULL, state TEXT NOT NULL,
 sha256 TEXT NOT NULL, checked_at INTEGER NOT NULL, next_check_at INTEGER NOT NULL,
 report_json TEXT NOT NULL, error TEXT NOT NULL, metadata_state TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS merged_audit_mod ON merged_audit_jobs(mod_id);
PRAGMA user_version=14;
`

const schemaV13 = `
CREATE TABLE IF NOT EXISTS mod_thread_undo (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE,
 candidate_id INTEGER NOT NULL REFERENCES ingest_candidates(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL, previous TEXT NOT NULL,
 previous_post_id INTEGER NOT NULL REFERENCES ingest_posts(id)
);
PRAGMA user_version=13;
`

const schemaV12 = `
CREATE TABLE IF NOT EXISTS audit_patch_manifests (
 job_id INTEGER PRIMARY KEY REFERENCES audit_jobs(id) ON DELETE CASCADE,
 sha256 TEXT NOT NULL, manifest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mod_patch_decisions (
 patch_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 base_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 evidence TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('confirmed','dismissed')),
 PRIMARY KEY(patch_id,base_id), CHECK(patch_id<>base_id)
);
PRAGMA user_version=12;
`

const schemaV11 = `
CREATE TABLE IF NOT EXISTS audit_jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 mod_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 revision INTEGER NOT NULL, version TEXT NOT NULL, url TEXT NOT NULL,
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','running','done','failed')),
 sha256 TEXT NOT NULL DEFAULT '', checked_at INTEGER NOT NULL DEFAULT 0,
 next_check_at INTEGER NOT NULL DEFAULT 0, report_json TEXT NOT NULL DEFAULT '',
 error TEXT NOT NULL DEFAULT '', metadata_state TEXT NOT NULL DEFAULT '',
 UNIQUE(mod_id,revision,url)
);
CREATE INDEX IF NOT EXISTS audit_jobs_due ON audit_jobs(next_check_at,id);
CREATE TABLE IF NOT EXISTS mod_audit_aliases (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE,
 aliases_json TEXT NOT NULL DEFAULT '[]'
);
PRAGMA user_version=11;
`

// Store explicit follow settings independently of the default for new listings.
const schemaV10 = `
CREATE TABLE IF NOT EXISTS mod_thread_updates (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE,
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
);
PRAGMA user_version=10;
`

// Retired listing IDs redirect to a surviving listing after an operator merge.
const schemaV9 = `
CREATE TABLE IF NOT EXISTS mod_redirects (
 old_id INTEGER PRIMARY KEY CHECK(old_id>0),
 mod_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 CHECK(old_id<>mod_id)
);
PRAGMA user_version=9;
`

// Each published announcement retains its local image independently of the
// current index thumbnail. Empty URLs mark an explicitly removed image, so a
// later historical import cannot resurrect it.
const schemaV8 = `
CREATE TABLE IF NOT EXISTS mod_images (
 candidate_id INTEGER PRIMARY KEY REFERENCES ingest_candidates(id) ON DELETE CASCADE,
 mod_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 image_url TEXT NOT NULL, thumbnail_url TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS mod_images_mod ON mod_images(mod_id);
PRAGMA user_version=8;
`

// Keep imported publication dates tied to the accepted source history. Summary
// progress is separate from content so rebuilding an overview never bumps a release.
const schemaV7 = `
CREATE TABLE IF NOT EXISTS mod_overviews (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE,
 post_id INTEGER NOT NULL REFERENCES ingest_posts(id)
);
CREATE INDEX IF NOT EXISTS ingest_mod_history ON ingest_candidates(mod_id,post_id,ordinal) WHERE state='published';
UPDATE mods SET
 created_at=COALESCE((SELECT MIN(p.posted_at) FROM ingest_candidates c JOIN ingest_posts p ON p.id=c.post_id WHERE c.mod_id=mods.id AND c.state='published'),(SELECT posted_at FROM mod_sources WHERE mod_id=mods.id)),
 updated_at=(SELECT posted_at FROM mod_sources WHERE mod_id=mods.id)
 WHERE EXISTS(SELECT 1 FROM mod_sources WHERE mod_id=mods.id);
PRAGMA user_version=7;
`

// Source records are independent of accounts. Candidate publication and mod
// provenance are committed together; deletion cannot resurrect an old import.
const schemaV6 = `
CREATE TABLE IF NOT EXISTS ingest_posts (
 id INTEGER PRIMARY KEY, thread_id INTEGER NOT NULL, posted_at INTEGER NOT NULL,
 payload TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'pending'
 CHECK(state IN ('pending','other','candidate','done')), reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ingest_pending ON ingest_posts(state,id);
CREATE TABLE IF NOT EXISTS ingest_candidates (
 id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL REFERENCES ingest_posts(id) ON DELETE CASCADE,
 ordinal INTEGER NOT NULL, payload TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '',
 state TEXT NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','published','rejected')),
 mod_id INTEGER REFERENCES mods(id) ON DELETE SET NULL, UNIQUE(post_id,ordinal)
);
CREATE TABLE IF NOT EXISTS mod_sources (
 mod_id INTEGER PRIMARY KEY REFERENCES mods(id) ON DELETE CASCADE,
 post_id INTEGER NOT NULL REFERENCES ingest_posts(id), author TEXT NOT NULL,
 source_url TEXT NOT NULL, posted_at INTEGER NOT NULL, fingerprint TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ingest_usage (
 id INTEGER PRIMARY KEY AUTOINCREMENT, model TEXT NOT NULL, stage TEXT NOT NULL,
 reserved_micros INTEGER NOT NULL, actual_micros INTEGER, created_at INTEGER NOT NULL
);
INSERT OR IGNORE INTO settings(key,value) VALUES('current_thread','43715264');
PRAGMA user_version=6;
`

// AUTOINCREMENT retains the highest committed ID even after deletion. Preserve
// existing IDs and references; never rename the old tables before rebuilding.
const schemaV5 = `
CREATE TABLE users_v5 (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
 password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','reviewer','admin')),
 created_at INTEGER NOT NULL, anonymous INTEGER NOT NULL DEFAULT 0 CHECK(anonymous IN (0,1))
);
INSERT INTO users_v5 SELECT id,username,password,role,created_at,anonymous FROM users;
DROP TABLE users;
ALTER TABLE users_v5 RENAME TO users;

CREATE TABLE mods_v5 (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, version TEXT NOT NULL, game_version TEXT NOT NULL DEFAULT '',
 download_url TEXT NOT NULL, repository_url TEXT NOT NULL DEFAULT '',
 short_description TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', image_url TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
 approved_revision INTEGER, approved_by INTEGER REFERENCES users(id) ON DELETE SET NULL, approved_at INTEGER,
 downloads_json TEXT NOT NULL DEFAULT '[]', thumbnail_url TEXT NOT NULL DEFAULT '',
 crop_x INTEGER NOT NULL DEFAULT 0, crop_y INTEGER NOT NULL DEFAULT 0, crop_size INTEGER NOT NULL DEFAULT 0
);
INSERT INTO mods_v5 SELECT id,user_id,name,version,game_version,download_url,repository_url,
 short_description,description,image_url,created_at,updated_at,revision,approved_revision,approved_by,approved_at,
 downloads_json,thumbnail_url,crop_x,crop_y,crop_size FROM mods;
DROP TABLE mods;
ALTER TABLE mods_v5 RENAME TO mods;
CREATE INDEX mods_owner ON mods(user_id);

CREATE TABLE tokens_v5 (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
INSERT INTO tokens_v5 SELECT id,user_id,name,hash,created_at,expires_at FROM tokens;
DROP TABLE tokens;
ALTER TABLE tokens_v5 RENAME TO tokens;
PRAGMA user_version=5;
`

// Keep the original schema as the migration baseline for older installations.
const schemaV1 = `
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, username TEXT NOT NULL COLLATE NOCASE UNIQUE,
 password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','reviewer','admin')),
 created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
 hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS mods (
 id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 name TEXT NOT NULL, version TEXT NOT NULL, game_version TEXT NOT NULL DEFAULT '',
 download_url TEXT NOT NULL, repository_url TEXT NOT NULL DEFAULT '',
 short_description TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', image_url TEXT NOT NULL DEFAULT '',
 created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
 approved_revision INTEGER, approved_by INTEGER REFERENCES users(id) ON DELETE SET NULL, approved_at INTEGER
);
CREATE TABLE IF NOT EXISTS votes (
 mod_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 ip_hash TEXT NOT NULL, value INTEGER NOT NULL CHECK(value IN (-1,1)),
 PRIMARY KEY(mod_id,user_id), UNIQUE(mod_id,ip_hash)
);
CREATE TABLE IF NOT EXISTS activity (
 id INTEGER PRIMARY KEY, mod_id INTEGER NOT NULL REFERENCES mods(id) ON DELETE CASCADE,
 actor_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('release','vote')), created_at INTEGER NOT NULL,
 UNIQUE(mod_id,actor_id,kind)
);
CREATE INDEX IF NOT EXISTS activity_recent ON activity(created_at);
CREATE INDEX IF NOT EXISTS mods_owner ON mods(user_id);
CREATE TABLE IF NOT EXISTS limits (
 key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
PRAGMA user_version=1;
`
