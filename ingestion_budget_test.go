package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRollingBudgetUsesRecordedDispatchTimeAndCarriesOpenPlan(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	now := time.Now().UTC()
	t.Setenv("INGEST_BUDGET_ROLLING_FROM", now.AddDate(0, -3, 0).Format(time.DateOnly))
	t.Setenv("INGEST_BUDGET_USD", "80")
	t.Setenv("OPENAI_KEY", "synthetic")
	c, err := newProductionModelClient(a, "gpt-6.2-sol", 100e6, "")
	if err != nil || c.budget != 80e6 {
		t.Fatal(c, err)
	}
	past := now.Add(-32 * 24 * time.Hour).Unix()
	_, err = a.db.Exec(`INSERT INTO ingest_usage(model,stage,reserved_micros,actual_micros,created_at) VALUES
		('test','old',60000000,59000000,?), ('test','old_uncertain',1000000,NULL,?),
		('test','current',70000000,70000000,?)`, past, past, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	hold, err := reserveAuditMulti(ctx, c, "example", "test-plan", 6e6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec("UPDATE ingest_usage SET created_at=? WHERE id=?", past, hold); err != nil {
		t.Fatal(err)
	}
	if _, err = reserveAuditMulti(ctx, c, "other", "over", 4e6+1); err == nil {
		t.Fatal("ignoring an open plan admitted a second plan over the limit")
	}
	if _, err = c.reserveUsage(ctx, "classify", 4e6); err != nil {
		t.Fatal(err)
	}
	if _, err = c.reserveUsage(ctx, "overview", 1); err == nil {
		t.Fatal("admitted an ordinary reservation over the limit")
	}
	c.allowanceID = hold
	if _, err = c.reserveUsage(ctx, "audit_multi_source", 2e6); err != nil {
		t.Fatal("transferring the old hold failed", err)
	}
	t.Setenv("DATA_DIR", a.cfg.DataDir)
	var output strings.Builder
	if err = runAudit(ctx, []string{"status"}, &output); err != nil {
		t.Fatal(err)
	}
	var status struct {
		Lifetime int64 `json:"spent_or_reserved_micros"`
		Rolling  struct {
			Used int64 `json:"spent_or_reserved_micros"`
			Left int64 `json:"remaining_micros"`
		} `json:"rolling_budget"`
	}
	if err = json.Unmarshal([]byte(output.String()), &status); err != nil || status.Lifetime != 140e6 || status.Rolling.Used != 80e6 || status.Rolling.Left != 0 {
		t.Fatal(output.String(), err)
	}
	if err = closeAuditMultiHold(ctx, c); err != nil {
		t.Fatal(err)
	}
	pilot, err := newModelClient(a, "gpt-6.2-sol", 20e6, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pilot.reserveUsage(ctx, "audit_source", 1); err == nil {
		t.Fatal("the pilot's lifetime ceiling rolled over")
	}
	c.allowanceID = 0
	if _, err = c.reserveUsage(ctx, "classify", 4e6); err != nil {
		t.Fatal("the unused part of the closed hold still counted", err)
	}
}

func TestRollingBudgetStartsAtFirstGrantThenAdvancesAcrossYear(t *testing.T) {
	first := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	cycle := budgetCycle{firstGrant: first}
	for _, tc := range []struct{ now, start time.Time }{
		{first.Add(12 * time.Hour), first},
		{first.AddDate(0, 0, 31), first},
		{first.AddDate(0, 0, 31).Add(time.Second), first.Add(time.Second)},
		{first.AddDate(0, 0, 50), first.AddDate(0, 0, 19)},
	} {
		if got := cycle.start(tc.now); got != tc.start.Unix() {
			t.Fatalf("window at %v starts %v, want %v", tc.now, time.Unix(got, 0), tc.start)
		}
	}
	t.Setenv("INGEST_BUDGET_USD", "80")
	for _, value := range []string{"yesterday", "2099-01-01", "2026-99-77"} {
		t.Setenv("INGEST_BUDGET_ROLLING_FROM", value)
		if _, err := configuredBudgetCycle(); err == nil {
			t.Fatal("accepted", value)
		}
	}
}

func TestRollingAuditLocalBudgetDeferralCanResumeButHTTPFailureStaysHeld(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	t.Setenv("INGEST_BUDGET_ROLLING_FROM", time.Now().UTC().Format(time.DateOnly))
	t.Setenv("INGEST_BUDGET_USD", "80")
	t.Setenv("OPENAI_KEY", "synthetic")
	client, err := newProductionModelClient(a, "gpt-6.2-sol", 80e6, "")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client.client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		return fakeImageResponse(r, 429, []byte("{}")), nil
	})}
	used, err := client.reserveUsage(ctx, "classify", 80e6)
	if err != nil {
		t.Fatal(err)
	}
	in := inspectAuditBytes([]byte("extends Node\n"))
	cache := t.TempDir()
	review := func() (auditReport, error) { return reviewAudit(ctx, client, cache, in, auditContext{}) }
	if _, err = review(); !errors.Is(err, errReservationDenied) || calls != 0 {
		t.Fatal(err, calls)
	}
	if _, err = os.Stat(filepath.Join(cache, in.SHA256, "budget-deferred.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = a.db.Exec("UPDATE ingest_usage SET created_at=1 WHERE id=?", used); err != nil {
		t.Fatal(err)
	}
	if _, err = review(); err == nil || !strings.Contains(err.Error(), "HTTP 429") || calls != 1 {
		t.Fatal(err, calls)
	}
	cached, err := review()
	if err != nil || !cached.Cached || cached.Usage == nil || calls != 1 {
		t.Fatal(cached, err, calls)
	}
}
