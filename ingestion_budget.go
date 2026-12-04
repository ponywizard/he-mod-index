package main

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"time"
)

// The first grant date bounds the initial window. Keep it fixed across renewals
// and restarts so reconfiguring the dollar limit cannot erase recent spending.
type budgetCycle struct{ firstGrant time.Time }

func configuredBudgetCycle() (budgetCycle, error) {
	raw := os.Getenv("INGEST_BUDGET_ROLLING_FROM")
	if raw == "" {
		return budgetCycle{}, nil
	}
	if os.Getenv("INGEST_BUDGET_USD") == "" {
		return budgetCycle{}, errors.New("set INGEST_BUDGET_USD when enabling a rolling budget")
	}
	first, err := time.Parse(time.DateOnly, raw)
	if err != nil || first.Unix() <= 0 || first.After(time.Now()) {
		return budgetCycle{}, errors.New("INGEST_BUDGET_ROLLING_FROM must be a past or current UTC date (YYYY-MM-DD)")
	}
	return budgetCycle{firstGrant: first}, nil
}

func (c budgetCycle) start(now time.Time) int64 {
	if c.firstGrant.IsZero() {
		return 0
	}
	return max(c.firstGrant.Unix(), now.Add(-31*24*time.Hour).Unix())
}

// Explicit command and pilot limits can tighten the shared operator limit.
func effectiveBudget(budget int64) (int64, error) {
	if os.Getenv("INGEST_BUDGET_USD") == "" {
		return budget, nil
	}
	ceiling, err := productionAuditCeiling()
	return min(budget, int64(math.Floor(ceiling*1e6))), err
}

func newProductionModelClient(a *app, model string, budget int64, envFile string) (*modelClient, error) {
	cycle, err := configuredBudgetCycle()
	if err != nil {
		return nil, err
	}
	client, err := newModelClient(a, model, budget, envFile)
	if err == nil {
		client.cycle = cycle
	}
	return client, err
}

// Keep existing lifetime status totals available to operators and pilot tooling.
func addBudgetCycleStatus(ctx context.Context, db *sql.DB, stats map[string]any) error {
	cycle, err := configuredBudgetCycle()
	if err != nil || cycle.firstGrant.IsZero() {
		return err
	}
	cap, err := effectiveBudget(math.MaxInt64)
	if err != nil {
		return err
	}
	start := cycle.start(time.Now())
	var committed int64
	if err = db.QueryRowContext(ctx, budgetUsageSQL, start).Scan(&committed); err != nil {
		return err
	}
	stats["rolling_budget"] = map[string]any{
		"days": 31, "start_utc": time.Unix(start, 0).UTC(), "cap_micros": cap,
		"spent_or_reserved_micros": committed, "remaining_micros": max(0, cap-committed),
	}
	return nil
}
