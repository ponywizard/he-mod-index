package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/url"
	"os"
	"path/filepath"
)

// Deployment checks use the application's SQLite engine. This command never
// creates a database/account and migrates only when explicitly requested.
func runAuditDatabase(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit database", flag.ContinueOnError)
	fs.SetOutput(out)
	migrate := fs.Bool("migrate", false, "apply versioned migrations to an existing database (stop service first)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	path, err := filepath.Abs(filepath.Join(env("DATA_DIR", "data"), "index.db"))
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("expected existing regular database")
	}
	u := url.URL{Scheme: "file", Path: path}
	mode := "ro"
	if *migrate {
		mode = "rw"
	}
	u.RawQuery = url.Values{"mode": {mode}, "_pragma": {"foreign_keys(1)", "busy_timeout(5000)"}}.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if *migrate {
		if err = migrateDB(db); err != nil {
			return err
		}
	}
	var version int
	if err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return err
	}
	integrity := []string{}
	for rows.Next() {
		var line string
		if err = rows.Scan(&line); err != nil {
			rows.Close()
			return err
		}
		integrity = append(integrity, line)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	rows, err = db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	foreign := 0
	for rows.Next() {
		foreign++
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	counts := map[string]int64{}
	for _, table := range []string{"mods", "users", "votes", "ingest_posts", "ingest_candidates", "ingest_usage", "mod_sources", "mod_images", "mod_overviews"} {
		var count int64
		if err = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
			return err
		}
		counts[table] = count
	}
	var spent int64
	if err = db.QueryRowContext(ctx, `SELECT COALESCE(SUM(COALESCE(actual_micros,reserved_micros)),0) FROM ingest_usage`).Scan(&spent); err != nil {
		return err
	}
	ok := len(integrity) == 1 && integrity[0] == "ok" && foreign == 0 && version <= schemaVersion
	if err = json.NewEncoder(out).Encode(map[string]any{"ok": ok, "schema_version": version, "integrity": integrity, "foreign_key_problems": foreign, "counts": counts, "api_spent_or_reserved_usd": float64(spent) / 1e6}); err != nil {
		return err
	}
	if !ok {
		return errors.New("database checks failed")
	}
	return nil
}
