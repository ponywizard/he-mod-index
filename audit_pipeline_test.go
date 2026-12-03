package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pipelineFixture(t *testing.T) (*app, *testClient, mod, []byte, auditPipelineDeps) {
	t.Helper()
	a := testApp(t)
	admin := client(a, "192.0.2.1")
	admin.provision(t, "admin", "admin")
	m := admin.addMod(t, "Original title")
	b := auditTestZip(t, []string{"main.gd"}, []string{"extends Node\n"})
	deps := auditPipelineDeps{
		Fetch: func(context.Context, string) ([]byte, error) { return b, nil },
		Scan: func(context.Context, []byte) (auditClamScan, error) {
			return auditClamScan{Status: "no_detection", Engine: "1.4.3", DailyVersion: "28000"}, nil
		},
		Inspect: func(_ context.Context, path string) (auditInspection, error) {
			b, err := os.ReadFile(path)
			return inspectAuditBytes(b), err
		},
		Review: func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
			return pipelineTestReport(in, c), nil
		},
	}
	return a, admin, m, b, deps
}

func pipelineTestReport(in auditInspection, c auditContext) auditReport {
	result := auditTestResult(in, c)
	return auditReport{Policy: in.Policy, SHA256: in.SHA256, Model: "gpt-6.2-sol", Reasoning: "xhigh", State: auditResultState(in, result), CreatedAt: time.Now().Unix(), Context: c, ContextSHA256: auditContextHash(c), MetadataCurrent: true, Result: &result, Issues: in.Issues, ValidationVersion: auditValidationVersion}
}

func pipelineNext(t *testing.T, a *app) auditJob {
	t.Helper()
	if err := a.queueAudits(context.Background()); err != nil {
		t.Fatal(err)
	}
	j, err := a.nextAuditJob(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func TestAuditPipelinePublishesPreservesApprovalAndManualEdits(t *testing.T) {
	a, admin, m, _, deps := pipelineFixture(t)
	if _, err := a.db.Exec(`UPDATE mods SET approved_by=?,approved_revision=revision,approved_at=1 WHERE id=?`, m.UserID, m.ID); err != nil {
		t.Fatal(err)
	}
	j := pipelineNext(t, a)
	if err := a.queueAudits(context.Background()); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	if len(jobs) != 1 {
		t.Fatal("discovery not idempotent")
	}
	deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r := pipelineTestReport(in, c)
		r.Result.Metadata.ShortDescription = "Updated overview"
		r.Result.Metadata.Rationale = "Preserve the title and improve the overview."
		r.Result.Metadata.Evidence = []auditEvidence{{Path: "package!/main.gd", Line: 1, Quote: "extends Node"}}
		r.Result.Metadata.Aliases = []string{"Former title"}
		return r, nil
	}
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	got, err := a.readMod(m.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.ShortDescription != "Updated overview" || got.Revision != m.Revision || got.UserID != m.UserID || got.UpdatedAt != m.UpdatedAt || got.Approval != "current" {
		t.Fatal("editorial update changed release", got)
	}
	public := readJSON[mod](t, admin.request("GET", fmt.Sprintf("/api/mods/%d", m.ID), nil, nil))
	if public.SecurityReview.State != "no_findings" || !public.SecurityReview.Complete || len(public.SearchAliases) != 1 {
		t.Fatal(public)
	}
	if _, err = a.nextAuditJob(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("immediately requeued completed work", err)
	}
	status(t, admin.request("POST", fmt.Sprintf("/api/admin/mods/%d/security-review", m.ID), map[string]int64{"revision": m.Revision}, nil), 200)
	queued := readJSON[mod](t, admin.request("GET", modPath(m), nil, nil)).SecurityReview
	if queued.State != "incomplete" || queued.Progress != "queued" || queued.Complete || queued.Reviewed != 0 {
		t.Fatal("requeued report looked current or failed", queued)
	}
	previous := deps.Review
	deps.Review = func(ctx context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r, err := previous(ctx, in, c)
		_, editErr := a.db.Exec(`UPDATE mods SET description='Manual edit while reviewing' WHERE id=?`, m.ID)
		if editErr != nil {
			t.Fatal(editErr)
		}
		return r, err
	}
	if err = a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	got, _ = a.readMod(m.ID, 0)
	jobs, _ = a.readAuditJobs(m.ID)
	if got.Description != "Manual edit while reviewing" || jobs[0].MetadataState != "stale" {
		t.Fatal("overwrote intervening edit", got, jobs)
	}
}

func TestAuditPipelineSameURLReplacementAndStaleRelease(t *testing.T) {
	a, _, m, b, deps := pipelineFixture(t)
	j := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	oldHash := auditHash(b)
	b = auditTestZip(t, []string{"main.gd"}, []string{"extends Node\n# replacement\n"})
	deps.Fetch = func(context.Context, string) ([]byte, error) { return b, nil }
	deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
		jobs, _ := a.readAuditJobs(m.ID)
		if jobs[0].SHA256 == oldHash || summarizeAudits(m, jobs, time.Now().Unix()).State == "no_findings" {
			t.Fatal("old verdict survived changed bytes")
		}
		// A release can change while the request is in flight.
		_, err := a.db.Exec(`UPDATE mods SET version='2',revision=revision+1 WHERE id=?`, m.ID)
		if err != nil {
			t.Fatal(err)
		}
		return pipelineTestReport(in, c), nil
	}
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	current, _ := a.readMod(m.ID, 0)
	jobs, _ := a.readAuditJobs(m.ID)
	if summary := summarizeAudits(current, jobs, time.Now().Unix()); summary.State != "stale" || summary.Complete {
		t.Fatal(summary)
	}
	if p := projectAuditReport(current, jobs[0], time.Now().Unix()); p.Current || p.Fresh {
		t.Fatal("old release report marked current")
	}
}

func TestAuditPipelineRejectsLandingPagesAndInvalidReports(t *testing.T) {
	for _, kind := range []string{"html", "invalid_quote", "mismatched_hash", "provider_error", "encrypted"} {
		t.Run(kind, func(t *testing.T) {
			a, _, m, _, deps := pipelineFixture(t)
			j := pipelineNext(t, a)
			calls := 0
			if kind == "html" {
				deps.Fetch = func(context.Context, string) ([]byte, error) {
					return []byte("<!doctype html><a>Download now</a>"), nil
				}
			}
			if kind == "encrypted" {
				deps.Fetch = func(context.Context, string) ([]byte, error) { return []byte("GDEC\x00\x01"), nil }
			}
			deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
				calls++
				r := pipelineTestReport(in, c)
				switch kind {
				case "invalid_quote":
					r.Result.Conclusion = "findings"
					r.Result.Findings = []auditFinding{{Category: "malware", Severity: "high", Title: "Fake", Evidence: []auditEvidence{{Path: "package!/main.gd", Line: 1, Quote: "invented"}}}}
				case "mismatched_hash":
					r.SHA256 = strings.Repeat("0", 64)
				case "provider_error":
					return r, errors.New("private provider detail")
				case "encrypted":
					r.Result = nil
					r.State = "red_flag"
				}
				return r, nil
			}
			if err := a.processAuditJob(context.Background(), j, deps); err != nil {
				t.Fatal(err)
			}
			jobs, _ := a.readAuditJobs(m.ID)
			s := summarizeAudits(m, jobs, time.Now().Unix())
			if kind == "encrypted" {
				if s.State != "red_flag" {
					t.Fatal(s)
				}
			} else if s.State == "no_findings" || jobs[0].State != "failed" {
				t.Fatal(s, jobs)
			}
			if kind == "html" && calls != 0 {
				t.Fatal("paid for landing page")
			}
			encoded, _ := json.Marshal(projectAuditReport(m, jobs[0], time.Now().Unix()))
			if strings.Contains(string(encoded), "private provider detail") || strings.Contains(string(encoded), "current_context") {
				t.Fatal("private diagnostics published")
			}
		})
	}
}

func TestAuditMultipleDownloadsAndExpiry(t *testing.T) {
	a, _, m, _, deps := pipelineFixture(t)
	downloads := append(m.Downloads, download{Filename: "companion.zip", URL: "https://example.org/companion.zip"})
	raw, _ := json.Marshal(downloads)
	if _, err := a.db.Exec(`UPDATE mods SET downloads_json=? WHERE id=?`, string(raw), m.ID); err != nil {
		t.Fatal(err)
	}
	m, _ = a.readMod(m.ID, 0)
	first := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), first, deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	if s := summarizeAudits(m, jobs, time.Now().Unix()); s.Complete || s.State == "no_findings" {
		t.Fatal("partial release green", s)
	}
	second := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), second, deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ = a.readAuditJobs(m.ID)
	if s := summarizeAudits(m, jobs, time.Now().Unix()); !s.Complete || s.Reviewed != 2 {
		t.Fatal(s)
	}
	for _, j := range jobs {
		if j.MetadataState != "held" {
			t.Fatal("component overwrote overview")
		}
	}
	if s := summarizeAudits(m, jobs, time.Now().Add(25*time.Hour).Unix()); s.Complete || s.State == "no_findings" {
		t.Fatal("expired verification green", s)
	}
}

func TestAuditAdminAuthorizationAndMigrationCascade(t *testing.T) {
	a, admin, m, _, _ := pipelineFixture(t)
	if _, err := a.db.Exec(`DROP TABLE audit_jobs; DROP TABLE mod_audit_aliases; PRAGMA user_version=10;`); err != nil {
		t.Fatal(err)
	}
	if err := migrateDB(a.db); err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("/api/admin/mods/%d/security-review", m.ID)
	body := map[string]any{"revision": m.Revision}
	anon := client(a, "192.0.2.2")
	status(t, anon.request("POST", url, body, nil), 401)
	user := client(a, "192.0.2.3")
	user.provision(t, "modder", "user")
	status(t, user.request("POST", url, body, nil), 403)
	status(t, admin.request("POST", url, body, map[string]string{"X-CSRF-Token": "wrong"}), 403)
	status(t, admin.request("POST", url, body, nil), 200)
	status(t, anon.request("GET", fmt.Sprintf("/api/admin/mods/%d/audit-editorial", m.ID), nil, nil), 401)
	token := readJSON[map[string]any](t, admin.request("POST", "/api/tokens", map[string]string{"name": "test"}, nil))["token"].(string)
	bearer := client(a, "192.0.2.4")
	bearer.token = token
	status(t, bearer.request("POST", url, body, nil), 403)
	if _, err := a.db.Exec(`DELETE FROM users WHERE id=?`, m.UserID); err != nil {
		t.Fatal(err)
	}
	jobs, err := a.readAuditJobs(m.ID)
	if err != nil || len(jobs) != 0 {
		t.Fatal("audit rows did not cascade", jobs, err)
	}
}

func TestAuditPipelineAdoptsPriorSolWithoutPaidRetry(t *testing.T) {
	a, _, m, b, _ := pipelineFixture(t)
	in := inspectAuditBytes(b)
	c, _ := a.auditListingContext(context.Background(), m.ID)
	r := pipelineTestReport(in, c)
	source := filepath.Join(a.cfg.DataDir, "audits", "comparisons", "gpt-6.2-sol", "xhigh", in.SHA256)
	for name, value := range map[string]any{"inspection.json": in, "report.json": r, "attempt.json": r} {
		if err := auditWriteJSON(filepath.Join(source, name), value); err != nil {
			t.Fatal(err)
		}
	}
	cache := filepath.Join(a.cfg.DataDir, "audits", "pipeline-sol-xhigh-v1")
	if err := adoptAuditPilot(a.cfg.DataDir, cache, auditHash(b)); err != nil {
		t.Fatal(err)
	}
	var adopted auditReport
	if err := auditReadJSON(filepath.Join(cache, in.SHA256, "report.json"), &adopted); err != nil || !adopted.Cached || adopted.State != "no_findings" {
		t.Fatal(adopted, err)
	}
	if err := adoptAuditPilot(a.cfg.DataDir, cache, auditHash(b)); err != nil {
		t.Fatal(err)
	}
}

func TestAuditOpaqueOnlyCoverageAndPublicProjection(t *testing.T) {
	a, admin, m, _, deps := pipelineFixture(t)
	b := auditTestZip(t, []string{"native.dll"}, []string{"MZ\x00opaque"})
	deps.Fetch = func(context.Context, string) ([]byte, error) { return b, nil }
	deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r := pipelineTestReport(in, c)
		r.Result = nil
		r.State = "incomplete"
		r.Error = "No readable source files"
		return r, nil
	}
	j := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	w := admin.request("GET", fmt.Sprintf("/api/mods/%d/security-review", m.ID), nil, nil)
	status(t, w, 200)
	var response struct {
		Summary auditPublicSummary  `json:"summary"`
		Reports []auditPublicReport `json:"reports"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Summary.State != "incomplete" || response.Summary.Complete || len(response.Reports[0].Issues) == 0 {
		t.Fatal(response)
	}
	for _, key := range []string{`"context":`, `"metadata":`, `"usage":`, `"input_sha256":`} {
		if strings.Contains(w.Body.String(), key) {
			t.Fatal("private report fields leaked", key)
		}
	}
}

func TestAuditDatabaseCommandNeverCreatesAccountsOrMissingDatabase(t *testing.T) {
	a, _, _, _, _ := pipelineFixture(t)
	t.Setenv("DATA_DIR", a.cfg.DataDir)
	var before, after bytes.Buffer
	if err := runAuditDatabase(context.Background(), nil, &before); err != nil {
		t.Fatal(err)
	}
	if err := runAuditDatabase(context.Background(), []string{"--migrate"}, &after); err != nil {
		t.Fatal(err)
	}
	if before.String() != after.String() {
		t.Fatal("maintenance command changed data", before.String(), after.String())
	}
	dir := filepath.Join(t.TempDir(), "missing")
	t.Setenv("DATA_DIR", dir)
	if err := runAuditDatabase(context.Background(), []string{"--migrate"}, &bytes.Buffer{}); err == nil {
		t.Fatal("initialized missing database")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("created missing data directory")
	}
}
