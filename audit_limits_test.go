package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditPreflightLimitsNeverDispatchOrApprove(t *testing.T) {
	for _, kind := range []string{"inspection_limit", "request_limit"} {
		t.Run(kind, func(t *testing.T) {
			source := "extends Node\n"
			if kind == "request_limit" {
				source += strings.Repeat("\"", auditMaxText-20)
			}
			in := inspectAuditBytes([]byte(source))
			if kind == "inspection_limit" {
				in.Issues = append(in.Issues, auditIssue{"omitted.gd", "limit", "Source exceeds inspection limit"})
			}
			c := auditContext{Listing: modInput{Name: "Keep operator title"}}
			// No HTTP client or database: any attempt to reserve/send would fail.
			client := &modelClient{model: "gpt-6.2-sol", reasoning: "xhigh", maxOutput: 24000}
			cache := t.TempDir()
			for i := 0; i < 2; i++ {
				r, err := reviewAudit(context.Background(), client, cache, in, c)
				if err != nil || !auditPreflightIncomplete(r) || r.ReviewSkipped != kind || r.Cached != (i == 1) {
					t.Fatalf("unexpected local result: %+v, %v", r, err)
				}
				verified, err := revalidateAudit(in, r, nil)
				if err != nil || !auditPreflightIncomplete(verified) {
					t.Fatal("could not revalidate local block", err)
				}
				raw, _ := json.Marshal(verified)
				p := projectAuditReport(mod{}, auditJob{State: "done", SHA256: in.SHA256, ReportJSON: string(raw), CheckedAt: time.Now().Unix()}, time.Now().Unix())
				if p.State != "incomplete" || p.Complete || !strings.Contains(p.Summary, "No model review was performed") {
					t.Fatalf("misleading public report: %+v", p)
				}
				if p.ModelReviewed || p.Model != "" || p.ReviewedAt != 0 {
					t.Fatal("uncharged inspection presented as model review", p)
				}
			}
		})
	}
}

func TestAuditLegacyInputRejectionPreservesEvidenceAndNeverRetries(t *testing.T) {
	in := inspectAuditBytes([]byte("extends Node\n"))
	c := auditContext{Listing: modInput{Name: "Operator correction"}}
	cache := t.TempDir()
	dir := filepath.Join(cache, in.SHA256)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old := auditReport{Policy: in.Policy, SHA256: in.SHA256, Model: "gpt-6.2-sol", Reasoning: "xhigh", State: "incomplete", Error: "model input exceeds 180 KB", Context: c, ContextSHA256: auditContextHash(c)}
	if err := auditWriteJSON(filepath.Join(dir, "report.json"), old); err != nil {
		t.Fatal(err)
	}
	marker := []byte("original attempt marker")
	if err := os.WriteFile(filepath.Join(dir, "attempt.json"), marker, 0600); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	client := &modelClient{model: "gpt-6.2-sol", reasoning: "xhigh"}
	r, err := reviewAudit(context.Background(), client, cache, in, c)
	if err != nil || !auditPreflightIncomplete(r) || !r.Cached {
		t.Fatal(r, err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	attempt, _ := os.ReadFile(filepath.Join(dir, "attempt.json"))
	if !bytes.Equal(original, after) || !bytes.Equal(marker, attempt) {
		t.Fatal("modified original rejection evidence")
	}
	old.Usage = &modelUsage{ID: 1, ReservedMicros: 42}
	if err := auditWriteJSON(filepath.Join(dir, "report.json"), old); err != nil {
		t.Fatal(err)
	}
	r, err = reviewAudit(context.Background(), client, cache, in, c)
	if err != nil || auditPreflightIncomplete(r) || r.Error == "" {
		t.Fatal("paid or uncertain attempt converted", r, err)
	}
}

func TestAuditPipelinePublishesInspectionLimitWithoutEditing(t *testing.T) {
	a, _, m, _, deps := pipelineFixture(t)
	inspect := deps.Inspect
	deps.Inspect = func(ctx context.Context, path string) (auditInspection, error) {
		in, err := inspect(ctx, path)
		in.Issues = append(in.Issues, auditIssue{"omitted.gd", "limit", "Too much source"})
		return in, err
	}
	cache := t.TempDir()
	deps.Review = func(ctx context.Context, in auditInspection, c auditContext) (auditReport, error) {
		return reviewAudit(ctx, &modelClient{model: "gpt-6.2-sol", reasoning: "xhigh"}, cache, in, c)
	}
	j := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	jobs, err := a.readAuditJobs(m.ID)
	if err != nil || len(jobs) != 1 || jobs[0].State != "done" {
		t.Fatal(jobs, err)
	}
	s := summarizeAudits(m, jobs, time.Now().Unix())
	if s.State != "incomplete" || s.Complete {
		t.Fatal(s)
	}
	if s.Processed != 1 || s.Reviewed != 0 || s.Progress != "inspection_limit" {
		t.Fatal("misleading progress counts", s)
	}
	updated, err := a.readMod(m.ID, 0)
	if err != nil || updated.Name != m.Name || updated.Description != m.Description || updated.Revision != m.Revision {
		t.Fatal("listing changed", updated, err)
	}
	var count int
	if err := a.db.QueryRow("SELECT count(*) FROM ingest_usage").Scan(&count); err != nil || count != 0 {
		t.Fatal("unexpected reservation", count, err)
	}
}

func TestAuditOnlyRequeuesProvenUnchargedRejections(t *testing.T) {
	a, _, _, _, _ := pipelineFixture(t)
	j := pipelineNext(t, a)
	hash := strings.Repeat("a", 64)
	cache := t.TempDir()
	dir := filepath.Join(cache, hash)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, paid := range []bool{true, false} {
		r := auditReport{SHA256: hash, State: "incomplete", Error: "model input exceeds 180 KB"}
		if paid {
			r.Usage = &modelUsage{ID: 1}
		}
		if err := auditWriteJSON(filepath.Join(dir, "report.json"), r); err != nil {
			t.Fatal(err)
		}
		if _, err := a.db.Exec(`UPDATE audit_jobs SET state='failed',sha256=?,next_check_at=123,error='Review could not be validated or completed. Paid attempts are retained; no automatic retry is made for the same bytes.' WHERE id=?`, hash, j.ID); err != nil {
			t.Fatal(err)
		}
		if err := a.queueRecoverableAuditReports(context.Background(), cache); err != nil {
			t.Fatal(err)
		}
		var state string
		var next int64
		if err := a.db.QueryRow(`SELECT state,next_check_at FROM audit_jobs WHERE id=?`, j.ID).Scan(&state, &next); err != nil {
			t.Fatal(err)
		}
		if paid && (state != "failed" || next != 123) || !paid && (state != "pending" || next != 0) {
			t.Fatal(paid, state, next)
		}
	}
	if _, err := a.db.Exec(`UPDATE audit_jobs SET state='failed',next_check_at=456,error='Download unavailable or blocked. No current review established.' WHERE id=?`, j.ID); err != nil {
		t.Fatal(err)
	}
	if err := a.queueRecoverableAuditReports(context.Background(), cache); err != nil {
		t.Fatal(err)
	}
	var next int64
	if err := a.db.QueryRow(`SELECT next_check_at FROM audit_jobs WHERE id=?`, j.ID).Scan(&next); err != nil || next != 456 {
		t.Fatal("download failure bypassed its retry interval", next, err)
	}
}
