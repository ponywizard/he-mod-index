package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

// The production poller and audit worker read the same operator ceiling.
const maxProductionAuditUSD = 58.50
const automaticPlanUSD = 6

func productionAuditCeiling() (float64, error) {
	ceiling, err := strconv.ParseFloat(env("INGEST_BUDGET_USD", "20"), 64)
	if err != nil || math.IsNaN(ceiling) || ceiling <= 0 || ceiling > maxProductionAuditUSD {
		return 0, fmt.Errorf("INGEST_BUDGET_USD must be positive and at most $%.2f for production audits", maxProductionAuditUSD)
	}
	return ceiling, nil
}

// Held future calls and dispatched calls share ingest_usage. Transferring a
// reservation is atomic: neither a double charge nor a gap can admit overspend.
func (c *modelClient) reserveUsage(ctx context.Context, stage string, reserve int64) (int64, error) {
	var id int64
	if c.allowanceID == 0 {
		err := c.app.db.QueryRowContext(ctx, `INSERT INTO ingest_usage(model,stage,reserved_micros,created_at)
 SELECT ?,?,?,? WHERE ?+(SELECT COALESCE(SUM(COALESCE(actual_micros,reserved_micros)),0) FROM ingest_usage)<=? RETURNING id`, c.model, stage, reserve, time.Now().Unix(), reserve, c.budget).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("ingestion API budget exhausted: request reservation exceeds $%.2f shared cap", float64(c.budget)/1e6)
		}
		return id, err
	}
	tx, err := c.app.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE ingest_usage SET reserved_micros=reserved_micros-? WHERE id=? AND model=? AND stage='audit_multi_hold' AND actual_micros IS NULL AND reserved_micros>=? AND (SELECT COALESCE(SUM(COALESCE(actual_micros,reserved_micros)),0) FROM ingest_usage)<=?`, reserve, c.allowanceID, c.model, reserve, c.budget)
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return 0, err
	}
	if n != 1 {
		return 0, errors.New("multi-pass allowance closed, exhausted, or above the shared cap")
	}
	if err = tx.QueryRowContext(ctx, `INSERT INTO ingest_usage(model,stage,reserved_micros,created_at) VALUES(?,?,?,?) RETURNING id`, c.model, stage, reserve, time.Now().Unix()).Scan(&id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

type auditMultiHold struct {
	PlanHash string `json:"plan_hash"`
	UsageID  int64  `json:"usage_id"`
	Total    int64  `json:"total_micros"`
}

func reserveAuditMulti(ctx context.Context, c *modelClient, artifact, planHash string, total int64) (int64, error) {
	if total <= 0 || total > c.budget {
		return 0, errors.New("multi-pass plan exceeds cumulative budget")
	}
	key := "audit_multi_hold:" + auditMultiPolicy + ":" + artifact
	tx, err := c.app.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var raw string
	err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", key).Scan(&raw)
	if err == nil {
		var h auditMultiHold
		if json.Unmarshal([]byte(raw), &h) != nil || h.PlanHash != planHash || h.Total != total || h.UsageID <= 0 {
			return 0, errors.New("multi-pass reservation identity changed")
		}
		return h.UsageID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO ingest_usage(model,stage,reserved_micros,created_at) SELECT ?,'audit_multi_hold',?,? WHERE ?+(SELECT COALESCE(SUM(COALESCE(actual_micros,reserved_micros)),0) FROM ingest_usage)<=? RETURNING id`, c.model, total, time.Now().Unix(), total, c.budget).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, errors.New("insufficient shared budget to reserve the whole multi-pass plan")
	}
	if err != nil {
		return 0, err
	}
	b, _ := json.Marshal(auditMultiHold{planHash, id, total})
	if _, err = tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES(?,?)", key, string(b)); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// Only called after a terminal report has been durably saved. The exclusive
// plan lock and closed balance prevent further calls. Dispatched reservations,
// including uncertain requests, are separate rows and are never refunded here.
func closeAuditMultiHold(ctx context.Context, c *modelClient) error {
	_, err := c.app.db.ExecContext(ctx, "UPDATE ingest_usage SET actual_micros=0 WHERE id=? AND stage='audit_multi_hold' AND model=? AND actual_micros IS NULL", c.allowanceID, c.model)
	return err
}
