package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func multiCaseFixture(t *testing.T) (*app, auditMultiPlan, *modelClient, *int, string) {
	t.Helper()
	a := testApp(t)
	source := strings.Repeat("the model, voice pack, patches and router files are verified against pinned hashes;\n", 5000)
	b := auditTestZip(t, []string{"docs/README.md"}, []string{source})
	p, err := buildAuditMultiPlan(inspectAuditBounded(b, nil, auditMultiPolicy, auditMultiMaxText), auditContext{})
	if err != nil || len(p.Passes) < 3 {
		t.Fatal(err, len(p.Passes))
	}
	c, calls := multiTestClient(t, a, p, false)
	dir := t.TempDir()
	r, err := executeAuditMulti(context.Background(), c, dir, p, 2)
	if err != nil || r.Terminal || r.CompletedSourcePasses != 2 {
		t.Fatal(err, r)
	}
	file := filepath.Join(dir, "pass-02.json")
	var pass auditMultiPassReport
	if err = auditReadJSON(file, &pass); err != nil {
		t.Fatal(err)
	}
	e := &pass.Result.Flows[0].Evidence[0]
	e.Quote = "T" + e.Quote[1:]
	pass.Error = auditMultiQuoteError
	if err = auditWriteJSON(file, pass); err != nil {
		t.Fatal(err)
	}
	r.Error = auditMultiQuoteError
	r.Terminal = true
	r.CompletedSourcePasses = 1
	if err = auditWriteJSON(filepath.Join(dir, "report.json"), r); err != nil {
		t.Fatal(err)
	}
	if err = closeAuditMultiHold(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return a, p, c, calls, dir
}

func TestAuditCaseContinuationPreservesOriginalsAndOnlyCallsUnattempted(t *testing.T) {
	a, p, c, calls, dir := multiCaseFixture(t)
	before := ledgerTotal(t, a)
	originals := map[string][]byte{}
	for _, name := range []string{"report.json", "pass-01.json", "pass-02.json", "pass-01.attempt.json", "pass-02.attempt.json"} {
		originals[name], _ = os.ReadFile(filepath.Join(dir, name))
	}
	v, err := prepareAuditMultiCase(context.Background(), c, dir, p)
	if err != nil || len(v.Corrections) != 1 || len(v.passes) != 2 || v.ReservationMicros != int64(len(p.Passes)-1)*auditMultiCallMicros || v.SourceCostMicros != 2400 || ledgerTotal(t, a) != before {
		t.Fatal("bad no-cost derivation", err, v)
	}
	if v.Corrections[0].Original[0] != 'T' || v.Corrections[0].Corrected[0] != 't' {
		t.Fatal(v.Corrections)
	}
	r, err := continueAuditMultiCase(context.Background(), c, dir, p, 1)
	if err != nil || r.Terminal || r.CompletedSourcePasses != 3 || *calls != 3 {
		t.Fatal("step limit failed", err, r, *calls)
	}
	r, err = continueAuditMultiCase(context.Background(), c, dir, p, 0)
	if err != nil || !r.CrossFileCompleted || !r.Terminal || *calls != len(p.Passes)+1 {
		t.Fatal("continuation failed", err, r, *calls)
	}
	if ledgerTotal(t, a) != int64(*calls)*1200 {
		t.Fatal("original calls charged twice", ledgerTotal(t, a))
	}
	spent := ledgerTotal(t, a)
	if _, err = continueAuditMultiCase(context.Background(), c, dir, p, 0); err != nil || ledgerTotal(t, a) != spent || *calls != len(p.Passes)+1 {
		t.Fatal("cached continuation repeated calls", err)
	}
	for name, want := range originals {
		got, _ := os.ReadFile(filepath.Join(dir, name))
		if string(got) != string(want) {
			t.Fatal("original changed", name)
		}
	}
	// Publication reconstructs the repaired prefix from original source/results,
	// and validates all newly paid results. It never trusts the combined verdict.
	target := filepath.Join(a.cfg.DataDir, "audits", "multipass-sol-xhigh-v1", p.Inspection.SHA256)
	os.MkdirAll(filepath.Dir(target), 0700)
	auditWriteJSON(filepath.Join(dir, "plan.json"), p)
	if err = os.Rename(dir, target); err != nil {
		t.Fatal(err)
	}
	got, found, err := a.completedMultiReview(context.Background(), p.Inspection.SHA256)
	if err != nil || !found || got.MultiPass == nil || got.MultiPass.SourcePasses != len(p.Passes) || got.State != "incomplete" || ledgerTotal(t, a) != spent {
		t.Fatal("publication failed", err, got)
	}
	file := filepath.Join(target, auditMultiCasePolicy, "validation.json")
	var changed auditMultiCaseContinuation
	auditReadJSON(file, &changed)
	changed.Corrections[0].Corrected = "invented quotation"
	auditWriteJSON(file, changed)
	if _, _, err = a.completedMultiReview(context.Background(), p.Inspection.SHA256); err == nil {
		t.Fatal("modified derivation published")
	}
}

func TestAuditCaseContinuationRejectsIneligibleEvidenceAndAttempts(t *testing.T) {
	for _, kind := range []string{"wording", "line", "finding", "later_attempt", "usage", "source_attempt", "plan"} {
		t.Run(kind, func(t *testing.T) {
			a, p, c, calls, dir := multiCaseFixture(t)
			file := filepath.Join(dir, "pass-02.json")
			var pass auditMultiPassReport
			auditReadJSON(file, &pass)
			switch kind {
			case "wording":
				pass.Result.Flows[0].Evidence[0].Quote += "invented"
			case "line":
				pass.Result.Flows[0].Evidence[0].Line = 999999
			case "finding":
				pass.Result.Conclusion = "findings"
				pass.Result.Findings = []auditFinding{{Severity: "low", Category: "vulnerability", Title: "inert", Evidence: pass.Result.Flows[0].Evidence}}
			case "later_attempt":
				os.WriteFile(filepath.Join(dir, "pass-03.attempt.json"), []byte("uncertain original dispatch"), 0600)
			case "usage":
				a.db.Exec("UPDATE ingest_usage SET actual_micros=NULL WHERE id=?", pass.Usage.ID)
			case "source_attempt":
				os.WriteFile(filepath.Join(dir, "pass-02.attempt.json"), []byte(`{}`), 0600)
			case "plan":
				p.Context.Listing.Name = "changed context"
			}
			auditWriteJSON(file, pass)
			before := ledgerTotal(t, a)
			if _, err := continueAuditMultiCase(context.Background(), c, dir, p, 0); err == nil || *calls != 2 || ledgerTotal(t, a) != before {
				t.Fatal("unsafe recovery", err, *calls)
			}
		})
	}
}

func TestAuditCaseContinuationRetainsUncertainNewCall(t *testing.T) {
	a, p, _, _, dir := multiCaseFixture(t)
	c, calls := multiTestClient(t, a, p, true)
	r, err := continueAuditMultiCase(context.Background(), c, dir, p, 0)
	if err == nil || !r.Terminal || *calls != 1 {
		t.Fatal("expected failed dispatch", err, r)
	}
	spent := ledgerTotal(t, a)
	if spent <= 2400 {
		t.Fatal("uncertain dispatch refunded")
	}
	if _, err = continueAuditMultiCase(context.Background(), c, dir, p, 0); err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("uncertain request repeated or refunded")
	}
}

func TestAuditCaseCorrectionDoesNotRepairCodeOrMoveCitations(t *testing.T) {
	p := multiTestPlan(t, false)
	r := multiTestResponse(p, p.sourceInput(p.Passes[0]))
	r.Flows[0].Evidence[0].Quote = "Extends Node"
	if _, _, err := correctAuditFlowCase(p, r, p.Passes[0], 1); err == nil {
		t.Fatal("code citation repaired")
	}
	q := "the model, voice pack, patches and router files are verified against pinned hashes;"
	b := auditTestZip(t, []string{"README.md"}, []string{"A different first line\n" + q + "\n"})
	p, err := buildAuditMultiPlan(inspectAuditBounded(b, nil, auditMultiPolicy, auditMultiMaxText), auditContext{})
	if err != nil {
		t.Fatal(err)
	}
	r = multiTestResponse(p, p.sourceInput(p.Passes[0]))
	r.Flows[0].Evidence[0].Quote = "T" + q[1:]
	if _, _, err = correctAuditFlowCase(p, r, p.Passes[0], 1); err == nil {
		t.Fatal("quotation relocated to another line")
	}
}
