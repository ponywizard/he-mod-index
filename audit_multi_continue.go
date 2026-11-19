package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const auditMultiOverflowPolicy = "flow-overflow-continuation-v1"
const auditMultiOverflowError = "flow notes exceed final-pass allowance"

type auditMultiContinuation struct {
	Policy                 string   `json:"policy"`
	PlanHash               string   `json:"plan_sha256"`
	ParentReportHash       string   `json:"parent_report_sha256"`
	SourceReportHashes     []string `json:"source_report_sha256"`
	InputHash              string   `json:"input_sha256"`
	InputBytes             int      `json:"input_bytes"`
	ReservationMicros      int64    `json:"reservation_micros"`
	SourceCostMicros       int64    `json:"source_cost_micros"`
	UpstreamValidationHash string   `json:"upstream_validation_sha256,omitempty"`
	SourceAttemptHashes    []string `json:"source_attempt_sha256,omitempty"`
	usages                 []modelUsage
	results                []auditMultiResult
	input                  map[string]any
	excerpts               []auditMultiExcerpt
}

func (v auditMultiContinuation) hash() string { b, _ := json.Marshal(v); return auditHash(b) }

// Only the known aggregate-size failure is recoverable here. Every original
// identity, citation, coverage record and settled usage row is checked before
// any reservation. No source request or original result is changed or repeated.
func prepareAuditMultiContinuation(ctx context.Context, c *modelClient, dir string, p auditMultiPlan) (auditMultiContinuation, error) {
	v := auditMultiContinuation{Policy: auditMultiOverflowPolicy, PlanHash: auditMultiPlanHash(p), SourceReportHashes: []string{}, ReservationMicros: auditMultiCallMicros}
	rebuilt, err := buildAuditMultiPlan(p.Inspection, p.Context)
	if err != nil {
		return v, err
	}
	if auditMultiPlanHash(rebuilt) != v.PlanHash {
		return v, errors.New("continuation plan changed")
	}
	raw, err := auditReadFile(filepath.Join(dir, "report.json"), 2<<20)
	if err != nil {
		return v, err
	}
	var parent auditMultiReport
	if err = auditDecodeMulti(raw, &parent); err != nil {
		return v, err
	}
	if parent.Error != auditMultiOverflowError || !parent.Terminal || !parent.DryRun || parent.CrossFileCompleted || parent.PlanHash != v.PlanHash || parent.SHA256 != p.Inspection.SHA256 || parent.SourcePasses != len(p.Passes) || len(parent.Usage) != len(p.Passes) {
		return v, errors.New("not an eligible terminal flow-size failure")
	}
	v.ParentReportHash = auditHash(raw)
	var hold auditMultiHold
	var encoded string
	key := "audit_multi_hold:" + auditMultiPolicy + ":" + p.Inspection.SHA256
	if err = c.app.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", key).Scan(&encoded); err != nil {
		return v, err
	}
	if json.Unmarshal([]byte(encoded), &hold) != nil || hold.PlanHash != v.PlanHash || hold.Total != p.ReservationMicros {
		return v, errors.New("original reservation identity mismatch")
	}
	var closed sql.NullInt64
	if err = c.app.db.QueryRowContext(ctx, "SELECT actual_micros FROM ingest_usage WHERE id=? AND model='gpt-6.2-sol' AND stage='audit_multi_hold'", hold.UsageID).Scan(&closed); err != nil || !closed.Valid || closed.Int64 != 0 {
		return v, errors.New("original future-call reservation must be closed before continuation")
	}
	seenUsage := map[int64]bool{}
	overflow := false
	for i, ids := range p.Passes {
		base := filepath.Join(dir, fmt.Sprintf("pass-%02d", i+1))
		raw, err = auditReadFile(base+".json", 2<<20)
		if err != nil {
			return v, err
		}
		var pass auditMultiPassReport
		if err = auditDecodeMulti(raw, &pass); err != nil {
			return v, err
		}
		body, _, e := c.request("audit_multi_source", auditMultiInstructions, p.sourceInput(ids), auditMultiSchema())
		if e != nil {
			return v, e
		}
		if pass.PlanHash != v.PlanHash || pass.InputHash != auditHash(body) || pass.Usage == nil || (pass.Error != "" && pass.Error != auditMultiOverflowError) {
			return v, errors.New("source pass identity or failure is ineligible")
		}
		if pass.Error == auditMultiOverflowError {
			overflow = true
		}
		if err = p.validate(pass.Result, ids, nil, false); err != nil {
			return v, fmt.Errorf("source pass %d still fails evidence validation: %w", i+1, err)
		}
		var attempt struct {
			PlanHash    string `json:"plan_sha256"`
			InputHash   string `json:"input_sha256"`
			AllowanceID int64  `json:"allowance_id"`
			CreatedAt   int64  `json:"created_at"`
		}
		if err = auditReadJSON(base+".attempt.json", &attempt); err != nil {
			return v, err
		}
		if attempt.PlanHash != v.PlanHash || attempt.InputHash != pass.InputHash || attempt.AllowanceID != hold.UsageID {
			return v, errors.New("source attempt identity mismatch")
		}
		u := pass.Usage
		left, _ := json.Marshal(u)
		right, _ := json.Marshal(parent.Usage[i])
		if string(left) != string(right) || seenUsage[u.ID] || u.ActualMicros == nil {
			return v, errors.New("source usage is inconsistent or unsettled")
		}
		seenUsage[u.ID] = true
		var reserved int64
		var actual sql.NullInt64
		if err = c.app.db.QueryRowContext(ctx, "SELECT reserved_micros,actual_micros FROM ingest_usage WHERE id=? AND model='gpt-6.2-sol' AND stage='audit_multi_source'", u.ID).Scan(&reserved, &actual); err != nil {
			return v, err
		}
		if reserved != u.ReservedMicros || !actual.Valid || actual.Int64 != *u.ActualMicros || actual.Int64 < 0 {
			return v, errors.New("source usage does not match the shared ledger")
		}
		v.SourceCostMicros += actual.Int64
		v.SourceReportHashes = append(v.SourceReportHashes, auditHash(raw))
		v.results = append(v.results, pass.Result)
		v.usages = append(v.usages, *pass.Usage)
	}
	if !overflow {
		return v, errors.New("no recoverable flow-size failure")
	}
	finalBase := filepath.Join(dir, fmt.Sprintf("pass-%02d", len(p.Passes)+1))
	for _, suffix := range []string{".json", ".attempt.json"} {
		if _, err = os.Lstat(finalBase + suffix); !os.IsNotExist(err) {
			return v, errors.New("original final pass already exists or cannot be inspected; refusing a repeated request")
		}
	}
	v.input, v.excerpts = p.finalInput(v.results)
	body, _, err := c.request("audit_multi_final", auditMultiInstructions, v.input, auditMultiSchema())
	if err != nil {
		return v, fmt.Errorf("complete final request does not fit; no notes were dropped: %w", err)
	}
	v.InputHash, v.InputBytes = auditHash(body), len(body)
	if v.SourceCostMicros+v.ReservationMicros > p.ReservationMicros {
		return v, errors.New("continuation would exceed the original total plan allowance")
	}
	return v, nil
}

// Caller holds the original artifact's exclusive plan lock. This child cache
// records a derived validation and the one previously unattempted final call.
// Original pass files, attempts, failed report and closed ledger hold stay intact.
func continueAuditMulti(ctx context.Context, c *modelClient, dir string, p auditMultiPlan) (auditMultiReport, error) {
	report := newAuditMultiReport(p)
	report.Continuation = auditMultiOverflowPolicy
	if c.model != "gpt-6.2-sol" || c.reasoning != "xhigh" || c.maxOutput != auditMultiMaxOutput {
		return report, errors.New("continuation requires the frozen Sol xhigh configuration")
	}
	v, err := prepareAuditMultiContinuation(ctx, c, dir, p)
	if err != nil {
		return report, err
	}
	return executeAuditMultiFinal(ctx, c, dir, p, v)
}

func executeAuditMultiFinal(ctx context.Context, c *modelClient, dir string, p auditMultiPlan, v auditMultiContinuation) (auditMultiReport, error) {
	var err error
	report := newAuditMultiReport(p)
	report.Continuation = v.Policy
	if c.model != "gpt-6.2-sol" || c.reasoning != "xhigh" || c.maxOutput != auditMultiMaxOutput {
		return report, errors.New("final continuation requires Sol xhigh")
	}
	c.wideAuditFinal = v.Policy == auditWideFinalPolicy
	dir = filepath.Join(dir, v.Policy)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return report, err
	}
	validationPath := filepath.Join(dir, "validation.json")
	var old auditMultiContinuation
	if err = auditReadJSON(validationPath, &old); err == nil {
		if old.hash() != v.hash() {
			return report, errors.New("continuation validation changed")
		}
	} else if os.IsNotExist(err) {
		if err = auditWriteJSON(validationPath, v); err != nil {
			return report, err
		}
	} else {
		return report, err
	}
	id, err := reserveAuditMulti(ctx, c, p.Inspection.SHA256+":"+v.Policy, v.hash(), v.ReservationMicros)
	if err != nil {
		return report, err
	}
	c.allowanceID = id
	for i, r := range v.results {
		appendAuditMultiResult(&report, p, r, i, false)
	}
	report.Usage = append(report.Usage, v.usages...)
	ids := []string{}
	for _, ch := range p.Chunks {
		ids = append(ids, ch.ID)
	}
	passPath := filepath.Join(dir, "final.json")
	var pass auditMultiPassReport
	err = auditReadJSON(passPath, &pass)
	if os.IsNotExist(err) {
		if err = ctx.Err(); err != nil {
			return report, err
		}
		if err = auditMultiAttempt(filepath.Join(dir, "final.attempt.json"), map[string]any{"plan_sha256": v.hash(), "input_sha256": v.InputHash, "allowance_id": id, "created_at": time.Now().Unix()}); err != nil {
			return report, err
		}
		pass = auditMultiPassReport{PlanHash: v.hash(), InputHash: v.InputHash}
		err = c.call(ctx, "audit_multi_final", auditMultiInstructions, v.input, auditMultiSchema(), &pass.Result)
		pass.Usage = c.lastUsage
		if err == nil {
			err = p.validate(pass.Result, ids, v.excerpts, true)
		}
		if err != nil {
			pass.Error = err.Error()
		}
		if err = auditWriteJSON(passPath, pass); err != nil {
			return report, err
		}
	} else if err != nil {
		return report, err
	}
	if pass.PlanHash != v.hash() || pass.InputHash != v.InputHash {
		return report, errors.New("saved continuation result identity mismatch")
	}
	if pass.Usage != nil {
		report.Usage = append(report.Usage, *pass.Usage)
	}
	if pass.Error != "" {
		err = errors.New(pass.Error)
	} else if pass.Usage == nil {
		err = errors.New("missing continuation usage")
	} else {
		err = p.validate(pass.Result, ids, v.excerpts, true)
	}
	if err == nil {
		appendAuditMultiResult(&report, p, pass.Result, len(p.Passes), true)
	} else {
		report.Error = err.Error()
	}
	report.Terminal = true
	if len(report.Findings) > 0 {
		report.State = "findings"
	}
	if e := auditWriteJSON(filepath.Join(dir, "report.json"), report); e != nil {
		return report, e
	}
	if e := closeAuditMultiHold(context.WithoutCancel(ctx), c); e != nil {
		return report, e
	}
	return report, err
}
