package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAuditPublicStopReasons(t *testing.T) {
	for _, tc := range []struct{ detail, code string }{
		{"invalid review coverage", "source_coverage"},
		{"invalid finding citation: private/source:6 (unknown source)", "citation_invalid"},
		{"plan needs 17 source passes; pilot limit is 16", "plan_pass_limit"},
		{"whole plan exceeds pilot allowance; no model reservation made", "plan_allowance"},
		{"source cannot be split on bounded original lines; no paid plan created", "source_line_limit"},
		{"source chunk plus context exceeds request limit: model input exceeds 180 KB", "source_request_limit"},
		{"insufficient shared budget to reserve the whole multi-pass plan", "shared_budget"},
		{"OpenAI returned HTTP 503 (request private-id)", "provider_incomplete"},
		{"private error with no known classification", ""},
	} {
		if got := auditStopCode(tc.detail, ""); got != tc.code {
			t.Errorf("%q: got %q", tc.detail, got)
		}
	}

	a, _, m, _, deps := pipelineFixture(t)
	j := pipelineNext(t, a)
	deps.Review = func(context.Context, auditInspection, auditContext) (auditReport, error) {
		return auditReport{Error: "invalid finding citation: private/source:6"}, nil
	}
	ctx := context.Background()
	if err := a.processAuditJob(ctx, j, deps); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		jobs, err := a.readAuditJobs(m.ID)
		if err != nil || len(jobs) != 1 {
			t.Fatal(err)
		}
		s := summarizeAudits(m, jobs, time.Now().Unix())
		p := projectAuditReport(m, jobs[0], time.Now().Unix())
		if jobs[0].State != "failed" || s.Reason == "" || s.Progress != want || p.Status != want || p.Summary != s.Reason || strings.Contains(p.Summary, "private") || s.Reviewed != 0 || s.Complete {
			t.Fatal(s, p)
		}
		if !strings.Contains(auditReportText(m, []auditPublicReport{p}), s.Reason) {
			t.Fatal("export lost stop reason")
		}
	}
	check("citation_invalid")
	deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r := pipelineTestReport(in, c)
		r.Result = nil
		r.State, r.ReviewSkipped = "incomplete", "request_limit"
		return r, nil
	}
	deps.MultiStep = func(context.Context, string, auditContext) (auditMultiReport, error) {
		return auditMultiReport{}, errors.New("whole plan exceeds pilot allowance; no model reservation made")
	}
	if err := a.processAuditJob(ctx, j, deps); err != nil {
		t.Fatal(err)
	}
	check("plan_allowance")
	if ledgerTotal(t, a) != 0 {
		t.Fatal("preflight reserved funds")
	}
}
