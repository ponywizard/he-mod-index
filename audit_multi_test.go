package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func multiTestPlan(t *testing.T, large bool) auditMultiPlan {
	t.Helper()
	source := "extends Node\r\n# inert audit fixture\r\n"
	if large {
		source += strings.Repeat("var fixture_value = 12345 # inert\r\n", 6000)
	}
	in := inspectAuditBounded([]byte(source), nil, auditMultiPolicy, auditMultiMaxText)
	p, err := buildAuditMultiPlan(in, auditContext{Listing: modInput{Name: "Operator title", ShortDescription: "Manual correction"}})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func multiTestResponse(p auditMultiPlan, input map[string]any) auditMultiResult {
	var ids []string
	b, _ := json.Marshal(input["required_ids"])
	json.Unmarshal(b, &ids)
	r := auditMultiResult{Conclusion: "no_findings", Summary: "Synthetic test response", Reviewed: ids, Findings: []auditFinding{}, Flows: []auditMultiFlow{}, Unresolved: []string{}}
	if input["mode"] == "source" {
		for _, id := range ids {
			ch, _ := p.chunk(id)
			line := strings.Split(strings.ReplaceAll(p.text(ch), "\r\n", "\n"), "\n")[0]
			r.Flows = append(r.Flows, auditMultiFlow{Detail: "Inert fixture", Evidence: []auditEvidence{{Path: id, Line: ch.StartLine, Quote: line}}})
		}
	}
	return r
}
func multiTestClient(t *testing.T, a *app, p auditMultiPlan, fail bool) (*modelClient, *int) {
	t.Helper()
	calls := new(int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if fail {
			http.Error(w, "synthetic failure", 502)
			return
		}
		var req struct {
			Input string `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		var input map[string]any
		json.Unmarshal([]byte(req.Input), &input)
		result := multiTestResponse(p, input)
		b, _ := json.Marshal(result)
		json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(b)}}}}, "usage": map[string]int{"input_tokens": 100, "output_tokens": 100}})
	}))
	t.Cleanup(server.Close)
	c := auditMultiClient()
	c.app = a
	c.budget = 20e6
	c.endpoint = server.URL
	c.client = server.Client()
	return c, calls
}
func ledgerTotal(t *testing.T, a *app) int64 {
	t.Helper()
	var n int64
	if err := a.db.QueryRow("SELECT COALESCE(SUM(COALESCE(actual_micros,reserved_micros)),0) FROM ingest_usage").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
func TestAuditMultiResumeAndConservativeFinal(t *testing.T) {
	a := testApp(t)
	p := multiTestPlan(t, true)
	if len(p.Passes) < 2 {
		t.Fatal("fixture did not require multiple passes")
	}
	client, calls := multiTestClient(t, a, p, false)
	dir := t.TempDir()
	first, err := executeAuditMulti(context.Background(), client, dir, p, 1)
	if err != nil || first.Terminal || first.CompletedSourcePasses != 1 || *calls != 1 {
		t.Fatalf("partial: %+v %v calls=%d", first, err, *calls)
	}
	if ledgerTotal(t, a) < auditMultiCallMicros {
		t.Fatal("future requests were not reserved")
	}
	final, err := executeAuditMulti(context.Background(), client, dir, p, 0)
	if err != nil || !final.Terminal || !final.CrossFileCompleted || final.State != "incomplete" || *calls != len(p.Passes)+1 {
		t.Fatalf("final: %+v %v calls=%d", final, err, *calls)
	}
	want := int64(*calls * 1200)
	if ledgerTotal(t, a) != want {
		t.Fatalf("unused future balance not released: %d want %d", ledgerTotal(t, a), want)
	}
	_, err = executeAuditMulti(context.Background(), client, dir, p, 0)
	if err != nil || *calls != len(p.Passes)+1 || ledgerTotal(t, a) != want {
		t.Fatal("cached run repeated calls or changed spend", err)
	}
	p.Context.Listing.Name = "Edited title"
	if _, err = executeAuditMulti(context.Background(), client, dir, p, 0); err == nil {
		t.Fatal("changed frozen context accepted")
	}
}
func TestAuditMultiBudgetRejectsWholePlanBeforeCall(t *testing.T) {
	a := testApp(t)
	p := multiTestPlan(t, false)
	client, calls := multiTestClient(t, a, p, false)
	client.budget = p.ReservationMicros - 1
	if _, err := executeAuditMulti(context.Background(), client, t.TempDir(), p, 0); err == nil || *calls != 0 || ledgerTotal(t, a) != 0 {
		t.Fatal("started an unaffordable plan")
	}
}
func TestAuditMultiUncertainFailureIsNeverRetriedOrRefunded(t *testing.T) {
	a := testApp(t)
	p := multiTestPlan(t, false)
	client, calls := multiTestClient(t, a, p, true)
	dir := t.TempDir()
	r, err := executeAuditMulti(context.Background(), client, dir, p, 0)
	if err == nil || !r.Terminal || *calls != 1 {
		t.Fatal("expected failed paid attempt")
	}
	spent := ledgerTotal(t, a)
	if spent <= 0 || spent >= p.ReservationMicros {
		t.Fatal("uncertain child reservation not retained separately", spent)
	}
	_, err = executeAuditMulti(context.Background(), client, dir, p, 0)
	if err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("failed request repeated or refunded")
	}
}
func TestAuditMultiCrashMarkerBlocksPaidRepeat(t *testing.T) {
	a := testApp(t)
	p := multiTestPlan(t, false)
	client, calls := multiTestClient(t, a, p, false)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pass-01.attempt.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := executeAuditMulti(context.Background(), client, dir, p, 0); err == nil || *calls != 0 {
		t.Fatal("uncertain attempt repeated")
	}
	if ledgerTotal(t, a) != p.ReservationMicros {
		t.Fatal("uncertain plan balance released")
	}
}
func TestAuditMultiGlobalLineAndExcerptValidation(t *testing.T) {
	p := multiTestPlan(t, true)
	last := p.Chunks[len(p.Chunks)-1]
	ids := []string{last.ID}
	r := multiTestResponse(p, p.sourceInput(ids))
	if last.StartLine <= 1 {
		t.Fatal("missing later chunk")
	}
	if err := p.validate(r, ids, nil, false); err != nil {
		t.Fatal(err)
	}
	r.Flows[0].Evidence[0].Line = 1
	if p.validate(r, ids, nil, false) == nil {
		t.Fatal("chunk-relative citation accepted")
	}
	all := []auditMultiResult{}
	for _, pass := range p.Passes {
		all = append(all, multiTestResponse(p, p.sourceInput(pass)))
	}
	input, excerpts := p.finalInput(all)
	r = multiTestResponse(p, input)
	r.Conclusion = "findings"
	r.Findings = []auditFinding{{Severity: "low", Category: "vulnerability", Title: "Fixture", Detail: "Inert test", Evidence: []auditEvidence{{Path: last.ID, Line: last.EndLine, Quote: "fixture_value"}}}}
	var allIDs []string
	for _, ch := range p.Chunks {
		allIDs = append(allIDs, ch.ID)
	}
	if p.validate(r, allIDs, excerpts, true) == nil {
		t.Fatal("final model cited unseen source")
	}
	r.Findings[0].Evidence = all[len(all)-1].Flows[0].Evidence
	if err := p.validate(r, allIDs, excerpts, true); err != nil {
		t.Fatal(err)
	}
}
func TestAuditMultiNoTruncationOrPaidInspectionRelaxation(t *testing.T) {
	in := inspectAuditBounded([]byte(strings.Repeat("var x=1\n", 20000)), nil, auditMultiPolicy, auditMultiMaxText)
	if validateAuditInspection(in) == nil {
		t.Fatal("large inspection admitted by ordinary reviewer")
	}
	if _, err := buildAuditMultiPlan(in, auditContext{}); err != nil {
		t.Fatal(err)
	}
	giant := inspectAuditBounded([]byte(strings.Repeat("x", 100000)), nil, auditMultiPolicy, auditMultiMaxText)
	if _, err := buildAuditMultiPlan(giant, auditContext{}); err == nil {
		t.Fatal("giant original line silently omitted")
	}
	encrypted := inspectAuditBounded(auditTestPCK(2, 1, 0, "a.gd", []byte("x")), nil, auditMultiPolicy, auditMultiMaxText)
	if _, err := buildAuditMultiPlan(encrypted, auditContext{}); err == nil {
		t.Fatal("encrypted package admitted")
	}
}
func TestAuditMultiReservationTransfersAcrossDatabaseHandles(t *testing.T) {
	a := testApp(t)
	p := multiTestPlan(t, false)
	c := auditMultiClient()
	c.app = a
	c.budget = p.ReservationMicros
	id, err := reserveAuditMulti(context.Background(), c, p.Inspection.SHA256, auditMultiPlanHash(p), p.ReservationMicros)
	if err != nil {
		t.Fatal(err)
	}
	c.allowanceID = id
	second, err := openAuditLedger(a.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	other := auditMultiClient()
	other.app = &app{db: second}
	other.budget = c.budget
	if _, err = other.reserveUsage(context.Background(), "synthetic", 1); err == nil {
		t.Fatal("other worker spent reserved plan balance")
	}
	child, err := c.reserveUsage(context.Background(), "audit_multi_source", 100)
	if err != nil {
		t.Fatal(err)
	}
	if ledgerTotal(t, a) != p.ReservationMicros {
		t.Fatal("transfer changed total reservation")
	}
	if _, err = a.db.Exec("UPDATE ingest_usage SET actual_micros=50 WHERE id=?", child); err != nil {
		t.Fatal(err)
	}
	if _, err = other.reserveUsage(context.Background(), "synthetic", 50); err != nil {
		t.Fatal("settled savings unavailable", err)
	}
	if _, err = other.reserveUsage(context.Background(), "synthetic", 1); err == nil {
		t.Fatal("exceeded settled savings")
	}
	if err = closeAuditMultiHold(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if _, err = c.reserveUsage(context.Background(), "audit_multi_source", 1); err == nil {
		t.Fatal("closed plan resumed dispatch")
	}
	t.Setenv("DATA_DIR", a.cfg.DataDir)
	var output strings.Builder
	if err = runAudit(context.Background(), []string{"status"}, &output); err != nil {
		t.Fatal(err)
	}
	var status map[string]int64
	if err = json.Unmarshal([]byte(output.String()), &status); err != nil {
		t.Fatal(err)
	}
	if status["settled_micros"] != 50 || status["multi_pass_settled_micros"] != 50 ||
		status["outstanding_reserved_micros"] != 50 || status["spent_or_reserved_micros"] != 100 {
		t.Fatal("unexpected ledger totals after releasing the plan hold", status)
	}
}

// Opt-in end-to-end check of the compiled static binary with a public package.
// All database state is temporary and --prepare-only prohibits model calls.
func TestAuditMultiIsolatedPreparation(t *testing.T) {
	binary := os.Getenv("HE_AUDIT_INTEGRATION_BINARY")
	file := os.Getenv("HE_AUDIT_INTEGRATION_PACKAGE")
	if binary == "" || file == "" {
		t.Skip("explicit static binary/package required")
	}
	a := testApp(t)
	fixture := filepath.Join(t.TempDir(), "context.json")
	if err := auditWriteJSON(fixture, auditContext{Listing: modInput{Name: "Mirror Pool", ShortDescription: "Local sizing fixture"}}); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "audit", "multipass", "--file", file, "--context", fixture, "--prepare-only")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "DATA_DIR=" + a.cfg.DataDir}
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated preparation: %s %v", b, err)
	}
	var summary struct {
		Prepared    bool    `json:"prepared"`
		Passes      int     `json:"source_passes"`
		Reservation float64 `json:"reservation_usd"`
	}
	if json.Unmarshal(b, &summary) != nil || !summary.Prepared || summary.Passes < 2 || summary.Reservation > 4 {
		t.Fatalf("unexpected plan: %s", b)
	}
	if ledgerTotal(t, a) != 0 {
		t.Fatal("preparation reserved model spend")
	}
	t.Logf("Isolated Mirror Pool plan: %s", b)
}

func TestAuditMultiRecoveryKeepsHashesAndOpaqueCoverage(t *testing.T) {
	scene := []byte("RSRC\x00inert scene")
	pkg := auditTestZip(t, []string{"main.gd", "room.scn"}, []string{strings.Repeat("var fixture=1\n", 10000), string(scene)})
	var resources []auditResource
	in := inspectAuditBounded(pkg, &resources, auditMultiPolicy, auditMultiMaxText)
	text := "[gd_scene format=3]\n[node name=\"Fixture\" type=\"Node\"]\n"
	recovered := auditRecoveryResult{Policy: auditRecoveryPolicy, SHA256: in.SHA256, Files: []auditRecoveredFile{{Path: resources[0].Path, SourceSHA256: resources[0].SHA256, SHA256: auditHash([]byte(text)), Text: text}}}
	merged, err := mergeAuditRecoveryBounded(in, recovered, resources, auditMultiPolicy, auditMultiMaxText)
	if err != nil || len(merged.Recovery) != 1 || !hasAuditIssue(merged, "unsupported") {
		t.Fatal("lost scene provenance or opaque issue", err)
	}
	plan, err := buildAuditMultiPlan(merged, auditContext{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ch := range plan.Chunks {
		if ch.Path == merged.Recovery[0].EvidencePath {
			found = true
		}
	}
	if !found {
		t.Fatal("recovered source omitted from multi-pass plan")
	}
	recovered.Files[0].SourceSHA256 = strings.Repeat("0", 64)
	if _, err = mergeAuditRecoveryBounded(in, recovered, resources, auditMultiPolicy, auditMultiMaxText); err == nil {
		t.Fatal("recovery accepted mismatched original scene")
	}
}
