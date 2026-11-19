package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const auditWideFinalPolicy = "wide-final-continuation-v1"

// With one token reserved per byte plus 4096 protocol tokens, this is below
// Sol's documented 922K input limit, including the existing 24K output ceiling.
const auditWideFinalMaxBytes = 768000

// Validate every paid source pass and its settled charge, including a derived
// citation prefix if present. The final must be PROVEN unattempted. Neither
// source, notes, excerpts nor earlier findings are discarded or rewritten.
func prepareAuditWideFinal(ctx context.Context, c *modelClient, dir string, p auditMultiPlan) (auditMultiContinuation, error) {
	v := auditMultiContinuation{Policy: auditWideFinalPolicy, PlanHash: auditMultiPlanHash(p)}
	plain := *c
	plain.wideAuditFinal = false
	rebuilt, err := buildAuditMultiPlan(p.Inspection, p.Context)
	if err != nil {
		return v, err
	}
	if auditMultiPlanHash(rebuilt) != v.PlanHash {
		return v, errors.New("wide final plan changed")
	}
	var root auditMultiReport
	if err = auditReadJSON(filepath.Join(dir, "report.json"), &root); err != nil {
		return v, err
	}
	passDir, holdArtifact := dir, p.Inspection.SHA256
	holdHash, holdTotal := v.PlanHash, p.ReservationMicros
	var prefix []auditMultiPassReport
	continuation := ""
	if root.Error == auditMultiQuoteError {
		derived, e := prepareAuditMultiCase(ctx, &plain, dir, p)
		if e != nil {
			return v, e
		}
		passDir = filepath.Join(dir, auditMultiCasePolicy)
		raw, e := auditReadFile(filepath.Join(passDir, "validation.json"), 2<<20)
		if e != nil {
			return v, e
		}
		var recorded auditMultiCaseContinuation
		if e = auditDecodeMulti(raw, &recorded); e != nil {
			return v, e
		}
		if recorded.hash() != derived.hash() {
			return v, errors.New("upstream citation validation changed")
		}
		v.UpstreamValidationHash = auditHash(raw)
		prefix = derived.passes
		holdArtifact += ":" + auditMultiCasePolicy
		holdHash, holdTotal = derived.hash(), derived.ReservationMicros
		continuation = auditMultiCasePolicy
	}
	raw, err := auditReadFile(filepath.Join(passDir, "report.json"), 2<<20)
	if err != nil {
		return v, err
	}
	var parent auditMultiReport
	if err = auditDecodeMulti(raw, &parent); err != nil {
		return v, err
	}
	if parent.Error != (&modelInputLimitError{}).Error() || !parent.Terminal || !parent.DryRun || parent.CrossFileCompleted || parent.Continuation != continuation || parent.PlanHash != v.PlanHash || parent.SHA256 != p.Inspection.SHA256 || parent.SourcePasses != len(p.Passes) || parent.CompletedSourcePasses != len(p.Passes) || len(parent.Usage) != len(p.Passes) {
		return v, errors.New("not an eligible unattempted oversized final")
	}
	v.ParentReportHash = auditHash(raw)
	var hold auditMultiHold
	var encoded string
	if err = c.app.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", "audit_multi_hold:"+auditMultiPolicy+":"+holdArtifact).Scan(&encoded); err != nil {
		return v, err
	}
	if json.Unmarshal([]byte(encoded), &hold) != nil || hold.PlanHash != holdHash || hold.Total != holdTotal {
		return v, errors.New("upstream reservation identity mismatch")
	}
	var closed sql.NullInt64
	if err = c.app.db.QueryRowContext(ctx, "SELECT actual_micros FROM ingest_usage WHERE id=? AND model='gpt-6.2-sol' AND stage='audit_multi_hold'", hold.UsageID).Scan(&closed); err != nil || !closed.Valid || closed.Int64 != 0 {
		return v, errors.New("upstream reservation is not closed")
	}
	seen := map[int64]bool{}
	for i, ids := range p.Passes {
		var pass auditMultiPassReport
		base := filepath.Join(passDir, fmt.Sprintf("pass-%02d", i+1))
		if i < len(prefix) {
			pass = prefix[i]
			base = filepath.Join(dir, fmt.Sprintf("pass-%02d", i+1))
		} else {
			if err = auditReadJSON(base+".json", &pass); err != nil {
				return v, err
			}
		}
		raw, err = auditReadFile(base+".json", 2<<20)
		if err != nil {
			return v, err
		}
		v.SourceReportHashes = append(v.SourceReportHashes, auditHash(raw))
		body, _, e := plain.request("audit_multi_source", auditMultiInstructions, p.sourceInput(ids), auditMultiSchema())
		if e != nil {
			return v, e
		}
		if pass.PlanHash != v.PlanHash || pass.InputHash != auditHash(body) || pass.Error != "" || pass.Usage == nil {
			return v, errors.New("source identity or validation failed")
		}
		if err = p.validate(pass.Result, ids, nil, false); err != nil {
			return v, err
		}
		raw, err = auditReadFile(base+".attempt.json", 65536)
		if err != nil {
			return v, err
		}
		v.SourceAttemptHashes = append(v.SourceAttemptHashes, auditHash(raw))
		if i >= len(prefix) {
			var attempt struct {
				PlanHash    string `json:"plan_sha256"`
				InputHash   string `json:"input_sha256"`
				AllowanceID int64  `json:"allowance_id"`
				CreatedAt   int64  `json:"created_at"`
			}
			if err = auditDecodeMulti(raw, &attempt); err != nil {
				return v, err
			}
			if attempt.PlanHash != v.PlanHash || attempt.InputHash != pass.InputHash || attempt.AllowanceID != hold.UsageID {
				return v, errors.New("source attempt identity mismatch")
			}
		}
		actual, _ := json.Marshal(pass.Usage)
		expected, _ := json.Marshal(parent.Usage[i])
		if string(actual) != string(expected) || seen[pass.Usage.ID] {
			return v, errors.New("inconsistent source usage")
		}
		seen[pass.Usage.ID] = true
		if _, err = c.app.verifyMultiUsage(ctx, pass.Usage, "audit_multi_source"); err != nil {
			return v, err
		}
		v.SourceCostMicros += *pass.Usage.ActualMicros
		v.usages = append(v.usages, *pass.Usage)
		v.results = append(v.results, pass.Result)
	}
	for _, suffix := range []string{".json", ".attempt.json"} {
		if _, e := os.Lstat(filepath.Join(passDir, fmt.Sprintf("pass-%02d%s", len(p.Passes)+1, suffix))); !os.IsNotExist(e) {
			return v, errors.New("original final was already attempted or cannot be inspected")
		}
	}
	v.input, v.excerpts = p.finalInput(v.results)
	_, _, err = plain.request("audit_multi_final", auditMultiInstructions, v.input, auditMultiSchema())
	var sizeError *modelInputLimitError
	if !errors.As(err, &sizeError) {
		return v, errors.New("original final size failure cannot be reproduced")
	}
	wide := plain
	wide.wideAuditFinal = true
	body, reserve, err := wide.request("audit_multi_final", auditMultiInstructions, v.input, auditMultiSchema())
	if err != nil {
		return v, err
	}
	v.InputHash, v.InputBytes, v.ReservationMicros = auditHash(body), len(body), reserve
	if v.SourceCostMicros+reserve > p.ReservationMicros {
		return v, errors.New("wide final exceeds the original whole-plan allowance")
	}
	return v, nil
}

func continueAuditWideFinal(ctx context.Context, c *modelClient, dir string, p auditMultiPlan) (auditMultiReport, error) {
	v, err := prepareAuditWideFinal(ctx, c, dir, p)
	if err != nil {
		return newAuditMultiReport(p), err
	}
	return executeAuditMultiFinal(ctx, c, dir, p, v)
}
