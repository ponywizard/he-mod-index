package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Construct a historical v1 aggregate-size rejection with genuine mock usage
// rows and durable attempts. All input is inert; no provider is contacted.
func multiOverflowFixture(t *testing.T) (*app, auditMultiPlan, *modelClient, *int, string) {
	t.Helper()
	a := testApp(t)
	p := multiTestPlan(t, false)
	c, calls := multiTestClient(t, a, p, false)
	dir := t.TempDir()
	partial, err := executeAuditMulti(context.Background(), c, dir, p, 1)
	if err != nil || partial.Terminal {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pass-01.json")
	var pass auditMultiPassReport
	if err = auditReadJSON(path, &pass); err != nil {
		t.Fatal(err)
	}
	flow := pass.Result.Flows[0]
	flow.Detail = strings.Repeat("inert note ", 85)
	pass.Result.Flows = nil
	for i := 0; i < 14; i++ {
		pass.Result.Flows = append(pass.Result.Flows, flow)
	}
	b, _ := json.Marshal(pass.Result.Flows)
	if len(b) <= 12000 {
		t.Fatal("fixture did not overflow")
	}
	pass.Error = auditMultiOverflowError
	if err = auditWriteJSON(path, pass); err != nil {
		t.Fatal(err)
	}
	parent := newAuditMultiReport(p)
	parent.Terminal = true
	parent.Error = auditMultiOverflowError
	parent.Usage = []modelUsage{*pass.Usage}
	if err = auditWriteJSON(filepath.Join(dir, "report.json"), parent); err != nil {
		t.Fatal(err)
	}
	if err = closeAuditMultiHold(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	return a, p, c, calls, dir
}

func TestAuditMultiOverflowContinuesOnlyUnattemptedFinal(t *testing.T) {
	a, p, c, calls, dir := multiOverflowFixture(t)
	originals := map[string][]byte{}
	for _, name := range []string{"report.json", "pass-01.json", "pass-01.attempt.json"} {
		originals[name], _ = os.ReadFile(filepath.Join(dir, name))
	}
	spent := ledgerTotal(t, a)
	v, err := prepareAuditMultiContinuation(context.Background(), c, dir, p)
	if err != nil || v.InputBytes > 180000 || len(v.results[0].Flows) != 14 || ledgerTotal(t, a) != spent {
		t.Fatal("preflight lost notes or charged", err)
	}
	r, err := continueAuditMulti(context.Background(), c, dir, p)
	if err != nil || !r.CrossFileCompleted || r.CompletedSourcePasses != 1 || r.State != "incomplete" || *calls != 2 {
		t.Fatalf("continuation: %+v %v calls=%d", r, err, *calls)
	}
	if ledgerTotal(t, a) != 2400 {
		t.Fatal("source was charged again", ledgerTotal(t, a))
	}
	for name, want := range originals {
		got, _ := os.ReadFile(filepath.Join(dir, name))
		if string(got) != string(want) {
			t.Fatal("original evidence changed", name)
		}
	}
	_, err = continueAuditMulti(context.Background(), c, dir, p)
	if err != nil || *calls != 2 || ledgerTotal(t, a) != 2400 {
		t.Fatal("cached continuation repeated a call", err)
	}
}
func TestAuditMultiOverflowRejectsHiddenCitationError(t *testing.T) {
	a, p, c, calls, dir := multiOverflowFixture(t)
	path := filepath.Join(dir, "pass-01.json")
	var pass auditMultiPassReport
	auditReadJSON(path, &pass)
	pass.Result.Flows[0].Evidence = append([]auditEvidence(nil), pass.Result.Flows[0].Evidence...)
	pass.Result.Flows[0].Evidence[0].Line = 999
	auditWriteJSON(path, pass)
	spent := ledgerTotal(t, a)
	if _, err := continueAuditMulti(context.Background(), c, dir, p); err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("invalid oversized source notes recovered")
	}
}
func TestAuditMultiOverflowRejectsAttemptedFinal(t *testing.T) {
	a, p, c, calls, dir := multiOverflowFixture(t)
	spent := ledgerTotal(t, a)
	os.WriteFile(filepath.Join(dir, "pass-02.attempt.json"), []byte("uncertain prior request"), 0600)
	if _, err := continueAuditMulti(context.Background(), c, dir, p); err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("uncertain original final call repeated")
	}
}
func TestAuditMultiOverflowFinalFailureNotRetriedOrRefunded(t *testing.T) {
	a, p, _, _, dir := multiOverflowFixture(t)
	c, calls := multiTestClient(t, a, p, true)
	r, err := continueAuditMulti(context.Background(), c, dir, p)
	if err == nil || !r.Terminal || r.CrossFileCompleted || *calls != 1 {
		t.Fatal("expected uncertain final request failure")
	}
	spent := ledgerTotal(t, a)
	if spent <= 1200 {
		t.Fatal("uncertain final call refunded")
	}
	_, err = continueAuditMulti(context.Background(), c, dir, p)
	if err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("uncertain continuation repeated or refunded")
	}
}
func TestAuditMultiOverflowChecksLedgerIdentity(t *testing.T) {
	a, p, c, calls, dir := multiOverflowFixture(t)
	a.db.Exec("UPDATE ingest_usage SET actual_micros=actual_micros+1 WHERE stage='audit_multi_source'")
	spent := ledgerTotal(t, a)
	if _, err := continueAuditMulti(context.Background(), c, dir, p); err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("tampered usage accepted")
	}
}
func TestAuditMultiFinalTransportBoundKeepsAllNotes(t *testing.T) {
	source := strings.Repeat("x", 700) + "\n"
	in := inspectAuditBounded([]byte(source), nil, auditMultiPolicy, auditMultiMaxText)
	p, err := buildAuditMultiPlan(in, auditContext{})
	if err != nil {
		t.Fatal(err)
	}
	r := multiTestResponse(p, p.sourceInput(p.Passes[0]))
	r.Flows = nil
	evidence := auditEvidence{Path: p.Chunks[0].ID, Line: 1, Quote: strings.Repeat("x", 600)}
	for i := 0; i < 40; i++ {
		flow := auditMultiFlow{Detail: strings.Repeat("detail ", 140)}
		for j := 0; j < 8; j++ {
			flow.Evidence = append(flow.Evidence, evidence)
		}
		r.Flows = append(r.Flows, flow)
	}
	if err = p.validate(r, p.Passes[0], nil, false); err != nil {
		t.Fatal("valid citations rejected solely for aggregate size", err)
	}
	input, _ := p.finalInput([]auditMultiResult{r})
	if _, _, err = auditMultiClient().request("audit_multi_final", auditMultiInstructions, input, auditMultiSchema()); err == nil {
		t.Fatal("oversized complete final request admitted")
	}
	if len(input["previous_passes"].([]auditMultiResult)[0].Flows) != 40 {
		t.Fatal("notes silently truncated")
	}
}
