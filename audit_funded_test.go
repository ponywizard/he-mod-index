package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQueueFundedPlanPreservesLedgerAndPaidAttempts(t *testing.T) {
	ctx := context.Background()
	a, _, m, b, _ := pipelineFixture(t)
	j := pipelineNext(t, a)
	c, err := a.auditListingContext(ctx, m.ID)
	if err != nil {
		t.Fatal(err)
	}
	c.ArtifactURL = j.URL
	p, err := buildAuditMultiPlan(inspectAuditBounded(b, nil, auditMultiPolicy, auditMultiMaxText), c)
	if err != nil {
		t.Fatal(err)
	}
	hash := p.Inspection.SHA256
	cache := filepath.Join(a.cfg.DataDir, "audits")
	base := filepath.Join(cache, "pipeline-sol-xhigh-v1", hash)
	multi := filepath.Join(cache, "multipass-sol-xhigh-v1", hash)
	for _, dir := range []string{base, multi} {
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	r := auditReport{Policy: auditPolicy, Model: "gpt-6.2-sol", Reasoning: "xhigh", SHA256: hash, State: "incomplete", ReviewSkipped: "request_limit"}
	if err = auditWriteJSON(filepath.Join(base, "report.json"), r); err != nil {
		t.Fatal(err)
	}
	if err = auditWriteJSON(filepath.Join(multi, "plan.json"), p); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec("UPDATE audit_jobs SET sha256=?,state='failed',error='shared_budget',next_check_at=99 WHERE id=?", hash, j.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec("INSERT INTO ingest_usage(model,stage,reserved_micros,actual_micros,created_at) VALUES('test','source',20000000,19500000,1),('test','other',12000,NULL,1)"); err != nil {
		t.Fatal(err)
	}
	check := func(want string, cap int64) {
		t.Helper()
		err := a.queueFundedAuditPlan(ctx, hash, cap, io.Discard)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatal(want, err)
		}
		var state string
		if err = a.db.QueryRow("SELECT state FROM audit_jobs WHERE id=?", j.ID).Scan(&state); err != nil || state != "failed" {
			t.Fatal(state, err)
		}
	}
	check("insufficient shared budget", 20e6)
	if _, err = a.db.Exec("UPDATE audit_jobs SET error=? WHERE id=?", legacyMultiStop, j.ID); err != nil {
		t.Fatal(err)
	}
	check("legacy failure", 38_500_000)
	if _, err = a.db.Exec("UPDATE audit_jobs SET error='shared_budget' WHERE id=?", j.ID); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(multi, "pass-01.attempt.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check("existing multi-pass evidence", 38_500_000)
	if err = os.Remove(filepath.Join(multi, "pass-01.attempt.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec(`UPDATE audit_jobs SET report_json=json_object('state','scan_only','sha256',sha256,'clamav',json_object('status','no_detection')) WHERE id=?`, j.ID); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DATA_DIR", a.cfg.DataDir)
	t.Setenv("INGEST_BUDGET_USD", "38.50")
	var out bytes.Buffer
	if err = runAuditPipeline(ctx, []string{"--queue-funded-plan", hash}, &out); err != nil {
		t.Fatal(err)
	}
	var state string
	if err = a.db.QueryRow("SELECT state FROM audit_jobs WHERE id=?", j.ID).Scan(&state); err != nil || state != "pending" || ledgerTotal(t, a) != 19_512_000 || !strings.Contains(out.String(), `"model_calls":0`) {
		t.Fatal(state, out.String(), err)
	}
}

func TestProductionAuditBudgetIsExplicitAndBounded(t *testing.T) {
	for _, cfg := range []string{"0", "NaN", "-1", "1e22", "+Inf", "broken"} {
		t.Setenv("INGEST_BUDGET_USD", cfg)
		if _, err := productionAuditCeiling(); err == nil {
			t.Fatal(cfg)
		}
	}
	t.Setenv("INGEST_BUDGET_USD", "")
	if cap, err := productionAuditCeiling(); err != nil || cap != 20 {
		t.Fatal(cap, err)
	}
	a := testApp(t)
	t.Setenv("DATA_DIR", a.cfg.DataDir)
	for _, tc := range []struct {
		cfg     string
		allowed bool
	}{{"58.50", false}, {"80", true}, {"80.01", true}} {
		t.Setenv("INGEST_BUDGET_USD", tc.cfg)
		ctx := context.Background()
		err := runAuditPipeline(ctx, []string{"--budget", "80", "--queue-only"}, io.Discard)
		if (err == nil) != tc.allowed {
			t.Fatal(tc, err)
		}
		// A valid budget passes argument validation and reaches the missing file.
		err = runAuditMulti(ctx, []string{"--budget", "80", "--file", filepath.Join(t.TempDir(), "missing"), "--context", "unused", "--prepare-only"}, io.Discard)
		if tc.allowed && !os.IsNotExist(err) || !tc.allowed && (err == nil || !strings.Contains(err.Error(), "configured shared ceiling")) {
			t.Fatal(tc, err)
		}
	}
}
