package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const legacyMultiStop = "Multi-pass review could not complete within its limits or failed validation. Existing attempts are retained."

// Operator-only admission for a prepared, never-dispatched plan. The normal
// worker rechecks the bytes and makes the actual atomic reservation at dispatch.
func (a *app) queueFundedAuditPlan(ctx context.Context, hash string, ceiling int64, out io.Writer) error {
	if len(hash) != 64 || strings.Trim(hash, "0123456789abcdef") != "" {
		return errors.New("expected a lowercase SHA-256")
	}
	cache := filepath.Join(a.cfg.DataDir, "audits")
	var r auditReport
	if err := auditReadJSON(filepath.Join(cache, "pipeline-sol-xhigh-v1", hash, "report.json"), &r); err != nil {
		return err
	}
	if r.SHA256 != hash || r.Policy != auditPolicy || r.Model != "gpt-6.2-sol" || r.Reasoning != "xhigh" || (!auditPreflightIncomplete(r) && !auditLegacyInputRejection(r)) {
		return errors.New("baseline is not a proven uncharged size rejection")
	}

	dir := filepath.Join(cache, "multipass-sol-xhigh-v1", hash)
	unlock, err := auditPipelineLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() != "plan.json" && e.Name() != "audit-pipeline.lock" {
			return errors.New("existing multi-pass evidence or attempt requires inspection")
		}
	}
	var p auditMultiPlan
	if err = auditReadMulti(filepath.Join(dir, "plan.json"), &p); err != nil {
		return err
	}
	rebuilt, err := buildAuditMultiPlan(p.Inspection, p.Context)
	if err != nil {
		return err
	}
	if p.Inspection.SHA256 != hash || auditMultiPlanHash(rebuilt) != auditMultiPlanHash(p) || p.ReservationMicros > automaticPlanUSD*1e6 {
		return errors.New("invalid or oversized automatic plan")
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var held bool
	var committed int64
	cycle, err := configuredBudgetCycle()
	if err != nil {
		return err
	}
	ceiling, err = effectiveBudget(ceiling)
	if err != nil {
		return err
	}
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM settings WHERE key=?), (`+budgetUsageSQL+`)`,
		"audit_multi_hold:"+auditMultiPolicy+":"+hash, cycle.start(time.Now())).Scan(&held, &committed)
	if err != nil {
		return err
	}
	if held {
		return errors.New("plan already has a reservation")
	}
	j, err := scanAuditJob(tx.QueryRowContext(ctx, auditJobSelect+`WHERE mod_id=? AND revision=? AND url=? AND sha256=?
		AND state='failed' AND (report_json='' OR json_extract(NULLIF(report_json,''),'$.state')='scan_only') AND error IN ('shared_budget','plan_allowance',?)
		AND EXISTS(SELECT 1 FROM mods m,json_each(m.downloads_json) d WHERE m.id=audit_jobs.mod_id AND m.revision=audit_jobs.revision AND json_extract(d.value,'$.url')=audit_jobs.url)`, p.Context.ModID, p.Context.Revision, p.Context.ArtifactURL, hash, legacyMultiStop))
	if err != nil {
		return fmt.Errorf("no eligible failed current download: %w", err)
	}
	// Older workers used one label for all multi-pass failures. Admit those
	// only when the validated plan demonstrably exceeds their old $4 limit.
	if j.Error == legacyMultiStop && p.ReservationMicros <= 4_000_000 {
		return errors.New("legacy failure cannot be attributed to the old plan allowance")
	}
	if committed+p.ReservationMicros > ceiling {
		return fmt.Errorf("insufficient shared budget: plan needs $%.6f with $%.6f available", float64(p.ReservationMicros)/1e6, float64(ceiling-committed)/1e6)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE audit_jobs SET state='pending',next_check_at=0,error='' WHERE id=?`, j.ID); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"mod_id": j.ModID, "job_id": j.ID, "queued": true, "reservation_needed_micros": p.ReservationMicros, "model_calls": 0})
}
