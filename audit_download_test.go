package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditDownloadResolvesOnlyUnambiguousGitHubSources(t *testing.T) {
	ctx := context.Background()
	noAPI := func(context.Context, string) ([]byte, error) { t.Fatal("unexpected API call"); return nil, nil }
	blob := "https://github.com/modChad/home-equestria-mods/blob/main/release_packs/mod.pck?raw=1"
	resolved, err := resolveAuditDownloadWith(ctx, blob, noAPI)
	if err != nil || resolved != "https://raw.githubusercontent.com/modChad/home-equestria-mods/main/release_packs/mod.pck" {
		t.Fatal(resolved, err)
	}
	fake := "https://github.com.evil.example/owner/repo/blob/main/mod.pck"
	if got, err := resolveAuditDownloadWith(ctx, fake, noAPI); err != nil || got != fake {
		t.Fatal("lookalike rewritten", got, err)
	}
	release := "https://github.com/owner/repo/releases/tag/v1.0"
	asset := map[string]any{"name": "mod.pck", "browser_download_url": "https://github.com/owner/repo/releases/download/v1.0/mod.pck", "state": "uploaded", "size": 100}
	get := func(ctx context.Context, u string) ([]byte, error) {
		if u != "https://api.github.com/repos/owner/repo/releases/tags/v1.0" {
			t.Fatal(u)
		}
		return json.Marshal(map[string]any{"tag_name": "v1.0", "assets": []any{asset}})
	}
	if got, err := resolveAuditDownloadWith(ctx, release, get); err != nil || got != asset["browser_download_url"] {
		t.Fatal(got, err)
	}
	ambiguous := func(context.Context, string) ([]byte, error) {
		return json.Marshal(map[string]any{"tag_name": "v1.0", "assets": []any{asset, asset}})
	}
	if _, err := resolveAuditDownloadWith(ctx, release, ambiguous); err == nil {
		t.Fatal("ambiguous release guessed")
	}
	asset["browser_download_url"] = "http://127.0.0.1/secrets.pck"
	if _, err := resolveAuditDownloadWith(ctx, release, get); err == nil {
		t.Fatal("untrusted asset accepted")
	}
}
func TestAuditPythonSourceAndResolverProvenance(t *testing.T) {
	if !auditPackageSupported([]byte("import sys\n"), "https://example.org/tool.py") || auditPackageSupported([]byte("<!doctype html>"), "https://example.org/tool.py") {
		t.Fatal("Python content check failed")
	}
	a, _, m, _, deps := pipelineFixture(t)
	original := deps.Fetch
	resolved := "https://example.org/raw/mod.pck"
	deps.Resolve = func(context.Context, string) (string, error) { return resolved, nil }
	deps.Fetch = func(ctx context.Context, u string) ([]byte, error) {
		if u != resolved {
			t.Fatal(u)
		}
		return original(ctx, u)
	}
	if err := a.processAuditJob(context.Background(), pipelineNext(t, a), deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	var report auditReport
	if len(jobs) != 1 || json.Unmarshal([]byte(jobs[0].ReportJSON), &report) != nil || report.ResolvedURL != resolved || report.Context.ArtifactURL != m.Downloads[0].URL {
		t.Fatal("resolution provenance lost", jobs)
	}
}
func TestNewDownloadFormatsRequeueOnlyOldUnpaidFailuresOnce(t *testing.T) {
	a, _, _, _, _ := pipelineFixture(t)
	j := pipelineNext(t, a)
	old := "Download is not a supported package or direct source file. A direct PCK, ZIP or GDScript download is required."
	if _, err := a.db.Exec(`UPDATE audit_jobs SET state='failed',url=?,error=?,next_check_at=42 WHERE id=?`, "https://github.com/o/r/blob/main/m.pck", old, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.queueNewDownloadFormats(context.Background()); err != nil {
		t.Fatal(err)
	}
	var state string
	a.db.QueryRow("SELECT state FROM audit_jobs WHERE id=?", j.ID).Scan(&state)
	if state != "pending" {
		t.Fatal(state)
	}
	a.db.Exec("UPDATE audit_jobs SET state='failed',error=?,next_check_at=99 WHERE id=?", strings.Repeat("paid validation failure", 1), j.ID)
	if err := a.queueNewDownloadFormats(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.db.QueryRow("SELECT state FROM audit_jobs WHERE id=?", j.ID).Scan(&state)
	if state != "failed" {
		t.Fatal("repeated migration retried paid failure")
	}
}
