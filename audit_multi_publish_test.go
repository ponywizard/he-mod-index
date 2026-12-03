package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompletedMultiPublicationRevalidatesContinuation(t *testing.T) {
	a, p, c, calls, source := multiOverflowFixture(t)
	if _, err := continueAuditMulti(context.Background(), c, source, p); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(a.cfg.DataDir, "audits", "multipass-sol-xhigh-v1", p.Inspection.SHA256)
	os.MkdirAll(filepath.Dir(target), 0700)
	auditWriteJSON(filepath.Join(source, "plan.json"), p)
	if err := os.Rename(source, target); err != nil {
		t.Fatal(err)
	}
	before := ledgerTotal(t, a)
	r, found, err := a.completedMultiReview(context.Background(), p.Inspection.SHA256)
	if err != nil || !found || r.MultiPass == nil || r.State != "incomplete" || *calls != 2 || ledgerTotal(t, a) != before {
		t.Fatalf("publication: %+v %t %v", r, found, err)
	}
	if r.Result == nil || r.MultiPass.SourcePasses != 1 || !hasAuditIssue(auditInspection{Issues: r.Issues}, "cross_file_scope") {
		t.Fatal("lost coverage boundary")
	}
	// Combined reports are only completion markers, not authority for findings.
	path := filepath.Join(target, auditMultiOverflowPolicy, "report.json")
	var saved auditMultiReport
	auditReadJSON(path, &saved)
	saved.Findings = []auditFinding{{Title: "Unvalidated extra claim"}}
	auditWriteJSON(path, saved)
	r, found, err = a.completedMultiReview(context.Background(), p.Inspection.SHA256)
	if err != nil || !found || len(r.Result.Findings) != 0 {
		t.Fatal("trusted unvalidated combined findings", err)
	}
	path = filepath.Join(target, auditMultiOverflowPolicy, "final.json")
	var final auditMultiPassReport
	auditReadJSON(path, &final)
	final.Result.Reviewed = []string{"unknown"}
	auditWriteJSON(path, final)
	if _, _, err = a.completedMultiReview(context.Background(), p.Inspection.SHA256); err == nil {
		t.Fatal("tampered final coverage published")
	}
	if ledgerTotal(t, a) != before || *calls != 2 {
		t.Fatal("publication changed spend")
	}
}

func publicationFixture(t *testing.T) (*app, *testClient, mod, []byte, auditPipelineDeps, *int) {
	a, admin, m, b, deps := pipelineFixture(t)
	in := inspectAuditBounded(b, nil, auditMultiPolicy, auditMultiMaxText)
	contextData, err := a.auditListingContext(context.Background(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	contextData.ArtifactURL = m.Downloads[0].URL
	p, err := buildAuditMultiPlan(in, contextData)
	if err != nil {
		t.Fatal(err)
	}
	c, calls := multiTestClient(t, a, p, false)
	dir := filepath.Join(a.cfg.DataDir, "audits", "multipass-sol-xhigh-v1", in.SHA256)
	os.MkdirAll(dir, 0700)
	auditWriteJSON(filepath.Join(dir, "plan.json"), p)
	if _, err = executeAuditMulti(context.Background(), c, dir, p, 0); err != nil {
		t.Fatal(err)
	}
	deps.CachedReview = a.completedMultiReview
	deps.Inspect = func(context.Context, string) (auditInspection, error) {
		t.Error("reinspected an exact completed artifact")
		return auditInspection{}, errors.New("unexpected inspection")
	}
	deps.Review = func(context.Context, auditInspection, auditContext) (auditReport, error) {
		t.Error("repeated paid review")
		return auditReport{}, errors.New("unexpected review")
	}
	return a, admin, m, b, deps, calls
}

func TestPipelinePublishesMultiAndPreservesListingAndApproval(t *testing.T) {
	a, admin, m, _, deps, calls := publicationFixture(t)
	a.db.Exec("UPDATE mods SET approved_by=?,approved_revision=revision,approved_at=1 WHERE id=?", m.UserID, m.ID)
	before := ledgerTotal(t, a)
	j := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	got, err := a.readMod(m.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != m.Name || got.Description != m.Description || got.Revision != m.Revision || got.UserID != m.UserID || got.UpdatedAt != m.UpdatedAt || got.Approval != "current" {
		t.Fatal("report altered listing or approval")
	}
	jobs, _ := a.readAuditJobs(m.ID)
	public := projectAuditReport(got, jobs[0], time.Now().Unix())
	if public.MultiPass == nil || !public.Fresh || public.Complete || !public.ModelReviewed || public.Status != "partial_review" {
		t.Fatalf("bad public report %+v", public)
	}
	summary := summarizeAudits(got, jobs, time.Now().Unix())
	if summary.Complete || summary.State == "no_findings" {
		t.Fatal("multi-pass acquired a green badge")
	}
	if ledgerTotal(t, a) != before || *calls != 2 {
		t.Fatal("publication repeated billing")
	}
	w := admin.request("GET", fmt.Sprintf("/api/admin/mods/%d/audit-editorial", m.ID), nil, nil)
	if strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatal("multi-pass exposed an empty editorial proposal", w.Body.String())
	}
	anon := client(a, "192.0.2.99")
	w = anon.request("GET", fmt.Sprintf("/api/mods/%d/security-review.txt", m.ID), nil, nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatal(w.Code, w.Header())
	}
	for _, text := range []string{"SHA-256:", "Coverage complete: false", "Fresh download check: true", "For a coding agent:", "cross-file synthesis", "Coverage limitations:"} {
		if !strings.Contains(w.Body.String(), text) {
			t.Fatal("missing export detail", text)
		}
	}
	if strings.Contains(w.Body.String(), "actual_micros") || strings.Contains(w.Body.String(), "context_sha256") {
		t.Fatal("private bookkeeping in export")
	}
}

func TestMultiPublicationRevokesChangedBytesAndChecksCurrentRelease(t *testing.T) {
	a, _, m, _, deps, _ := publicationFixture(t)
	j := pipelineNext(t, a)
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	newBytes := auditTestZip(t, []string{"main.gd"}, []string{"# changed artifact\n"})
	deps.Fetch = func(context.Context, string) ([]byte, error) { return newBytes, nil }
	deps.Inspect = func(context.Context, string) (auditInspection, error) {
		return auditInspection{}, errors.New("held synthetic replacement")
	}
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	var latest auditReport
	if jobs[0].SHA256 != auditHash(newBytes) || json.Unmarshal([]byte(jobs[0].ReportJSON), &latest) != nil || latest.State != "scan_only" || latest.SHA256 != auditHash(newBytes) {
		t.Fatal("old bytes retained review")
	}
	if projectAuditReport(m, jobs[0], time.Now().Unix()).MultiPass != nil {
		t.Fatal("old multi-pass shown for new bytes")
	}
}

func TestCompletedMultiQueuesOnce(t *testing.T) {
	a, _, _, b, _, _ := publicationFixture(t)
	j := pipelineNext(t, a)
	future := time.Now().Add(24 * time.Hour).Unix()
	a.db.Exec("UPDATE audit_jobs SET sha256=?,state='done',next_check_at=? WHERE id=?", auditHash(b), future, j.ID)
	if err := a.queueCompletedMultiReviews(context.Background()); err != nil {
		t.Fatal(err)
	}
	var next int64
	a.db.QueryRow("SELECT next_check_at FROM audit_jobs WHERE id=?", j.ID).Scan(&next)
	if next != 0 {
		t.Fatal("completed pilot not queued")
	}
	a.db.Exec("UPDATE audit_jobs SET state='failed',next_check_at=? WHERE id=?", future, j.ID)
	if err := a.queueCompletedMultiReviews(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.db.QueryRow("SELECT next_check_at FROM audit_jobs WHERE id=?", j.ID).Scan(&next)
	if next != future {
		t.Fatal("same completion repeatedly queued")
	}
}

func TestAuditTextRetainsActionableEvidenceAndStaleScope(t *testing.T) {
	m := mod{ID: 19, modInput: modInput{Name: "Mirror Pool", Version: "0.3.4"}}
	r := auditPublicReport{Version: "0.3.4", Current: true, Fresh: false, SHA256: strings.Repeat("a", 64), State: "findings", ModelReviewed: true, Model: "gpt-6.2-sol", Reasoning: "xhigh", Findings: []auditFinding{{Severity: "low", Category: "vulnerability", Title: "Shared state cleanup", Detail: "Only remove owned records.", Evidence: []auditEvidence{{Path: "pool.gd", Line: 42, Quote: "erase(id)"}}}}, MultiPass: &auditMultiCoverage{SourcePasses: 2, CrossFileCompleted: true, OpenQuestions: []string{"Is this ID namespace reserved?"}}}
	out := auditReportText(m, []auditPublicReport{r})
	for _, value := range []string{"pool.gd:42", "> erase(id)", "Only remove owned records.", "Is this ID namespace reserved?", "stale or unfinished"} {
		if !strings.Contains(out, value) {
			t.Fatal("export omitted evidence", value)
		}
	}
	var decoded map[string]any
	b, _ := json.Marshal(r)
	json.Unmarshal(b, &decoded)
	if decoded["multi_pass"] == nil {
		t.Fatal("missing public multi-pass fields")
	}
}

func TestMultiPublicationRejectsReleaseChangedDuringValidation(t *testing.T) {
	a, _, m, _, deps, _ := publicationFixture(t)
	j := pipelineNext(t, a)
	deps.CachedReview = func(ctx context.Context, hash string) (auditReport, bool, error) {
		r, found, err := a.completedMultiReview(ctx, hash)
		if err == nil {
			_, err = a.db.Exec("UPDATE mods SET version='new release',revision=revision+1 WHERE id=?", m.ID)
		}
		return r, found, err
	}
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	public := projectAuditReport(m, jobs[0], time.Now().Unix())
	if jobs[0].State != "failed" || public.MultiPass != nil || public.ModelReviewed || public.Fresh || !strings.Contains(jobs[0].Error, "Release changed") {
		t.Fatal("published after release changed")
	}
}

func TestPublicMultiQuestionsResolveSourceIDs(t *testing.T) {
	p := multiTestPlan(t, false)
	if got := publicMultiText(p, "Inspect s0001:12 and s9999:3."); got != "Inspect package:12 and s9999:3." {
		t.Fatal(got)
	}
}

func TestPipelineMultiStepOnlyForUnchargedLimits(t *testing.T) {
	for _, paid := range []bool{false, true} {
		t.Run(fmt.Sprint("paid=", paid), func(t *testing.T) {
			a, _, m, _, deps := pipelineFixture(t)
			steps := 0
			deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
				r := pipelineTestReport(in, c)
				r.Result = nil
				r.State = "incomplete"
				r.ReviewSkipped = "inspection_limit"
				r.Issues = []auditIssue{{Path: "package", Code: "limit", Detail: "synthetic size blocker"}}
				if paid {
					r.Usage = &modelUsage{ID: 123, ReservedMicros: 1}
				}
				return r, nil
			}
			deps.MultiStep = func(_ context.Context, file string, c auditContext) (auditMultiReport, error) {
				steps++
				b, err := os.ReadFile(file)
				return auditMultiReport{Policy: auditMultiPolicy, SHA256: auditHash(b), SourcePasses: 2, CompletedSourcePasses: 1, DryRun: true, State: "incomplete"}, err
			}
			j := pipelineNext(t, a)
			if err := a.processAuditJob(context.Background(), j, deps); err != nil {
				t.Fatal(err)
			}
			jobs, _ := a.readAuditJobs(m.ID)
			if paid {
				if steps != 0 {
					t.Fatal("paid size-limited artifact was reviewed again")
				}
			} else {
				public := projectAuditReport(m, jobs[0], time.Now().Unix())
				if steps != 1 || jobs[0].State != "pending" || jobs[0].NextCheckAt != 0 || public.Status != "queued" || public.ClamAV == nil || public.MultiPass != nil || public.ModelReviewed {
					t.Fatal("partial multi-pass not scheduled for continuation", jobs[0])
				}
			}
		})
	}
}

func TestPipelineMultiFinalPublishesThroughEvidenceValidator(t *testing.T) {
	a, _, m, b, deps, _ := publicationFixture(t)
	real := a.completedMultiReview
	lookups := 0
	deps.CachedReview = func(ctx context.Context, hash string) (auditReport, bool, error) {
		lookups++
		if lookups == 1 {
			return auditReport{}, false, nil
		}
		return real(ctx, hash)
	}
	deps.Inspect = func(context.Context, string) (auditInspection, error) { return inspectAuditBytes(b), nil }
	deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r := pipelineTestReport(in, c)
		r.Result = nil
		r.State = "incomplete"
		r.ReviewSkipped = "inspection_limit"
		r.Issues = []auditIssue{{Path: "package", Code: "limit", Detail: "synthetic limit"}}
		return r, nil
	}
	deps.MultiStep = func(context.Context, string, auditContext) (auditMultiReport, error) {
		return auditMultiReport{Policy: auditMultiPolicy, SHA256: auditHash(b), Terminal: true, CrossFileCompleted: true}, nil
	}
	j := pipelineNext(t, a)
	before := ledgerTotal(t, a)
	if err := a.processAuditJob(context.Background(), j, deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	if jobs[0].State != "done" || projectAuditReport(m, jobs[0], time.Now().Unix()).MultiPass == nil || lookups != 2 || ledgerTotal(t, a) != before {
		t.Fatal("final multi-pass skipped evidence validation")
	}
}
