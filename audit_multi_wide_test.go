package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Inert oversized synthesis after the same citation-prefix recovery as Breeze.
// Every source pass has a settled mock charge; no provider is contacted.
func multiWideFixture(t *testing.T) (*app, auditMultiPlan, *modelClient, *int, string) {
	t.Helper()
	a, p, c, calls, dir := multiCaseFixture(t)
	for n := 1; n <= 2; n++ {
		file := filepath.Join(dir, fmt.Sprintf("pass-%02d.json", n))
		var pass auditMultiPassReport
		if err := auditReadJSON(file, &pass); err != nil {
			t.Fatal(err)
		}
		e := pass.Result.Flows[0].Evidence[0]
		ch, _ := p.chunk(e.Path)
		lines := strings.Split(strings.ReplaceAll(p.text(ch), "\r\n", "\n"), "\n")
		e.Quote = strings.Join(lines[:3], "\n")
		flow := auditMultiFlow{Detail: strings.Repeat("Inert source flow note. ", 40), Evidence: []auditEvidence{e, e, e, e, e, e, e, e}}
		for len(pass.Result.Flows) < 40 {
			pass.Result.Flows = append(pass.Result.Flows, flow)
		}
		if err := auditWriteJSON(file, pass); err != nil {
			t.Fatal(err)
		}
	}
	r, err := continueAuditMultiCase(context.Background(), c, dir, p, 0)
	if err == nil || r.Error != (&modelInputLimitError{}).Error() || r.CompletedSourcePasses != len(p.Passes) || r.CrossFileCompleted || *calls != len(p.Passes) {
		t.Fatalf("expected unattempted oversized synthesis: %+v %v calls=%d", r, err, *calls)
	}
	return a, p, c, calls, dir
}

func TestWideFinalReusesAllSourcesAndPublishesWithoutDroppingEvidence(t *testing.T) {
	a, p, c, calls, dir := multiWideFixture(t)
	before := ledgerTotal(t, a)
	parent := filepath.Join(dir, auditMultiCasePolicy, "report.json")
	original, _ := os.ReadFile(parent)
	v, err := prepareAuditWideFinal(context.Background(), c, dir, p)
	if err != nil || v.InputBytes <= 180000 || v.InputBytes > auditWideFinalMaxBytes || len(v.results) != len(p.Passes) || ledgerTotal(t, a) != before || v.SourceCostMicros != before || v.ReservationMicros+before > p.ReservationMicros {
		t.Fatal("bad no-charge preparation", err, v.InputBytes)
	}
	if len(v.results[0].Flows) != 40 || len(v.results[1].Flows) != 40 {
		t.Fatal("source notes discarded")
	}
	wide := *c
	wide.wideAuditFinal = true
	body, reserve, err := wide.request("audit_multi_final", auditMultiInstructions, v.input, auditMultiSchema())
	if err != nil || auditHash(body) != v.InputHash || reserve != v.ReservationMicros {
		t.Fatal("request changed", err)
	}
	r, err := continueAuditWideFinal(context.Background(), c, dir, p)
	if err != nil || !r.CrossFileCompleted || r.CompletedSourcePasses != len(p.Passes) || *calls != len(p.Passes)+1 || ledgerTotal(t, a) != before+1200 {
		t.Fatal("final repeated sources or mischarged", err, r)
	}
	spent := ledgerTotal(t, a)
	if _, err = continueAuditWideFinal(context.Background(), c, dir, p); err != nil || *calls != len(p.Passes)+1 || ledgerTotal(t, a) != spent {
		t.Fatal("final retried", err)
	}
	unchanged, _ := os.ReadFile(parent)
	if string(original) != string(unchanged) {
		t.Fatal("failed parent report overwritten")
	}
	target := filepath.Join(a.cfg.DataDir, "audits", "multipass-sol-xhigh-v1", p.Inspection.SHA256)
	os.MkdirAll(filepath.Dir(target), 0700)
	auditWriteJSON(filepath.Join(dir, "plan.json"), p)
	if err = os.Rename(dir, target); err != nil {
		t.Fatal(err)
	}
	got, found, err := a.completedMultiReview(context.Background(), p.Inspection.SHA256)
	if err != nil || !found || got.MultiPass == nil || got.State != "incomplete" || ledgerTotal(t, a) != spent {
		t.Fatal("publication failed", err, got)
	}
	file := filepath.Join(target, auditWideFinalPolicy, "validation.json")
	var changed auditMultiContinuation
	auditReadJSON(file, &changed)
	changed.SourceReportHashes[0] = "changed"
	auditWriteJSON(file, changed)
	if _, _, err = a.completedMultiReview(context.Background(), p.Inspection.SHA256); err == nil {
		t.Fatal("changed derivation published")
	}
}

func TestWideFinalRejectsAttemptedFinalInvalidEvidenceAndBudget(t *testing.T) {
	for _, kind := range []string{"attempt", "usage", "citation", "budget"} {
		t.Run(kind, func(t *testing.T) {
			a, p, c, calls, dir := multiWideFixture(t)
			switch kind {
			case "attempt":
				os.WriteFile(filepath.Join(dir, auditMultiCasePolicy, fmt.Sprintf("pass-%02d.attempt.json", len(p.Passes)+1)), []byte("uncertain"), 0600)
			case "usage":
				a.db.Exec("UPDATE ingest_usage SET actual_micros=NULL WHERE stage='audit_multi_source'")
			case "citation":
				file := filepath.Join(dir, auditMultiCasePolicy, "pass-03.json")
				var pass auditMultiPassReport
				auditReadJSON(file, &pass)
				pass.Result.Flows[0].Evidence[0].Quote = "invented"
				auditWriteJSON(file, pass)
			case "budget":
				c.budget = ledgerTotal(t, a) + 1
			}
			before := ledgerTotal(t, a)
			if _, err := continueAuditWideFinal(context.Background(), c, dir, p); err == nil || *calls != len(p.Passes) || ledgerTotal(t, a) != before {
				t.Fatal("unsafe final recovery", err)
			}
		})
	}
}

func TestWideFinalUncertainRequestIsNeverRepeatedOrRefunded(t *testing.T) {
	a, p, _, _, dir := multiWideFixture(t)
	c, calls := multiTestClient(t, a, p, true)
	before := ledgerTotal(t, a)
	if _, err := continueAuditWideFinal(context.Background(), c, dir, p); err == nil || *calls != 1 {
		t.Fatal("expected transport failure")
	}
	spent := ledgerTotal(t, a)
	if spent <= before {
		t.Fatal("uncertain charge refunded")
	}
	if _, err := continueAuditWideFinal(context.Background(), c, dir, p); err == nil || *calls != 1 || ledgerTotal(t, a) != spent {
		t.Fatal("repeated uncertain final")
	}
}

func TestWideFinalLimitsAndLongContextAccounting(t *testing.T) {
	c := auditMultiClient()
	input := strings.Repeat("a", 300000)
	if _, _, err := c.request("audit_multi_final", auditMultiInstructions, input, auditMultiSchema()); err == nil {
		t.Fatal("ordinary limit relaxed")
	}
	c.wideAuditFinal = true
	if _, _, err := c.request("audit_multi_source", auditMultiInstructions, input, auditMultiSchema()); err == nil {
		t.Fatal("wide source requests allowed")
	}
	if _, _, err := c.request("audit_multi_final", auditMultiInstructions, strings.Repeat("a", auditWideFinalMaxBytes), auditMultiSchema()); err == nil {
		t.Fatal("wide bound not enforced")
	}
	b, reserve, err := c.request("audit_multi_final", auditMultiInstructions, input, auditMultiSchema())
	if err != nil || reserve != int64(len(b)+4096)*4+24000*15 {
		t.Fatal("long-context reservation underpriced", err, reserve)
	}
	for _, tokens := range []int64{272000, 272001} {
		t.Run(fmt.Sprint(tokens), func(t *testing.T) {
			a := testApp(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": "{}"}}}}, "usage": map[string]int64{"input_tokens": tokens, "output_tokens": 1000}})
			}))
			defer server.Close()
			client := *c
			client.app = a
			client.client = server.Client()
			client.endpoint = server.URL
			client.budget = 20e6
			var out map[string]any
			if err := client.call(context.Background(), "audit_multi_final", auditMultiInstructions, input, auditMultiSchema(), &out); err != nil {
				t.Fatal(err)
			}
			want := tokens*2 + 1000*10
			if tokens > 272000 {
				want = tokens*4 + 1000*15
			}
			if ledgerTotal(t, a) != want {
				t.Fatal("incorrect tier accounting", ledgerTotal(t, a), want)
			}
		})
	}
}
