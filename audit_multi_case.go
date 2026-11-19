package main

// An explicit, offline derivation for a narrow citation formatting failure.
// Original reports/attempts remain immutable; normal validation stays exact.
import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const auditMultiCasePolicy = "citation-case-continuation-v1"
const auditMultiQuoteError = "quote does not match original chunk line"

type auditQuoteCaseCorrection struct {
	Pass      int    `json:"pass"`
	Flow      int    `json:"flow"`
	Evidence  int    `json:"evidence"`
	Path      string `json:"path"`
	Line      int    `json:"line"`
	Original  string `json:"original"`
	Corrected string `json:"corrected"`
}
type auditMultiCaseContinuation struct {
	Policy              string                     `json:"policy"`
	PlanHash            string                     `json:"plan_sha256"`
	ParentReportHash    string                     `json:"parent_report_sha256"`
	SourceReportHashes  []string                   `json:"source_report_sha256"`
	SourceAttemptHashes []string                   `json:"source_attempt_sha256"`
	Corrections         []auditQuoteCaseCorrection `json:"corrections"`
	SourceCostMicros    int64                      `json:"source_cost_micros"`
	ReservationMicros   int64                      `json:"reservation_micros"`
	passes              []auditMultiPassReport
}

func (v auditMultiCaseContinuation) hash() string { b, _ := json.Marshal(v); return auditHash(b) }

// Only a flow-note quotation from Markdown prose can be repaired: one ASCII
// initial letter, on the SAME supplied line, with all remaining bytes identical.
// Findings, code, line numbers, IDs, wording and punctuation are never repaired.
func correctAuditFlowCase(p auditMultiPlan, r auditMultiResult, ids []string, pass int) (auditMultiResult, []auditQuoteCaseCorrection, error) {
	b, _ := json.Marshal(r)
	var fixed auditMultiResult
	if err := json.Unmarshal(b, &fixed); err != nil {
		return r, nil, err
	}
	var changes []auditQuoteCaseCorrection
	allowed := map[string]bool{}
	for _, id := range ids {
		allowed[id] = true
	}
	for i := range fixed.Flows {
		for j := range fixed.Flows[i].Evidence {
			e := &fixed.Flows[i].Evidence[j]
			ch, ok := p.chunk(e.Path)
			if !ok || !allowed[e.Path] || e.Line < ch.StartLine || e.Line > ch.EndLine {
				return r, nil, errors.New("citation outside supplied source")
			}
			local := *e
			local.Line -= ch.StartLine - 1
			if auditEvidenceMatches(p.text(ch), local) {
				continue
			}
			q := e.Quote
			if !strings.HasSuffix(ch.Path, ".md") || len(q) < 40 || len(strings.Fields(q)) < 6 || strings.ContainsAny(q, "\r\n`") {
				return r, nil, errors.New("not an eligible documentation quotation")
			}
			first := q[0]
			switch {
			case first >= 'A' && first <= 'Z':
				first += 'a' - 'A'
			case first >= 'a' && first <= 'z':
				first -= 'a' - 'A'
			default:
				return r, nil, errors.New("quotation does not start with an ASCII letter")
			}
			candidate := string(first) + q[1:]
			lines := strings.Split(strings.ReplaceAll(p.text(ch), "\r\n", "\n"), "\n")
			if local.Line > len(lines) || strings.Count(lines[local.Line-1], candidate) != 1 {
				return r, nil, errors.New("quotation correction is missing or ambiguous on its cited line")
			}
			changes = append(changes, auditQuoteCaseCorrection{pass, i, j, ch.Path, e.Line, q, candidate})
			e.Quote = candidate
		}
	}
	if len(changes) == 0 {
		return r, nil, errors.New("no eligible quotation correction")
	}
	if err := p.validate(fixed, ids, nil, false); err != nil {
		return r, nil, err
	}
	return fixed, changes, nil
}

func prepareAuditMultiCase(ctx context.Context, c *modelClient, dir string, p auditMultiPlan) (auditMultiCaseContinuation, error) {
	v := auditMultiCaseContinuation{Policy: auditMultiCasePolicy, PlanHash: auditMultiPlanHash(p)}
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
	n := len(parent.Usage)
	if parent.Error != auditMultiQuoteError || !parent.Terminal || !parent.DryRun || parent.Continuation != "" || parent.CrossFileCompleted || parent.PlanHash != v.PlanHash || parent.SHA256 != p.Inspection.SHA256 || parent.SourcePasses != len(p.Passes) || n < 1 || n > len(p.Passes) || parent.CompletedSourcePasses != n-1 {
		return v, errors.New("not an eligible source citation failure")
	}
	v.ParentReportHash = auditHash(raw)
	var encoded string
	var hold auditMultiHold
	if err = c.app.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", "audit_multi_hold:"+auditMultiPolicy+":"+p.Inspection.SHA256).Scan(&encoded); err != nil {
		return v, err
	}
	if json.Unmarshal([]byte(encoded), &hold) != nil || hold.PlanHash != v.PlanHash || hold.Total != p.ReservationMicros {
		return v, errors.New("original reservation identity mismatch")
	}
	var closed sql.NullInt64
	if err = c.app.db.QueryRowContext(ctx, "SELECT actual_micros FROM ingest_usage WHERE id=? AND model='gpt-6.2-sol' AND stage='audit_multi_hold'", hold.UsageID).Scan(&closed); err != nil || !closed.Valid || closed.Int64 != 0 {
		return v, errors.New("original reservation is not closed")
	}
	seen := map[int64]bool{}
	for i, ids := range p.Passes[:n] {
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
		if pass.PlanHash != v.PlanHash || pass.InputHash != auditHash(body) || pass.Usage == nil || (i < n-1 && pass.Error != "") || (i == n-1 && pass.Error != auditMultiQuoteError) {
			return v, errors.New("original pass identity or error mismatch")
		}
		v.SourceReportHashes = append(v.SourceReportHashes, auditHash(raw))
		raw, err = auditReadFile(base+".attempt.json", 65536)
		if err != nil {
			return v, err
		}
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
			return v, errors.New("original attempt identity mismatch")
		}
		v.SourceAttemptHashes = append(v.SourceAttemptHashes, auditHash(raw))
		u, _ := json.Marshal(pass.Usage)
		want, _ := json.Marshal(parent.Usage[i])
		if string(u) != string(want) || seen[pass.Usage.ID] {
			return v, errors.New("original usage identity mismatch")
		}
		seen[pass.Usage.ID] = true
		if _, err = c.app.verifyMultiUsage(ctx, pass.Usage, "audit_multi_source"); err != nil {
			return v, err
		}
		v.SourceCostMicros += *pass.Usage.ActualMicros
		if i == n-1 {
			if e = p.validate(pass.Result, ids, nil, false); e == nil || e.Error() != auditMultiQuoteError {
				return v, errors.New("original citation failure cannot be reproduced")
			}
			pass.Result, v.Corrections, err = correctAuditFlowCase(p, pass.Result, ids, i+1)
			if err != nil {
				return v, err
			}
			pass.Error = ""
		} else if err = p.validate(pass.Result, ids, nil, false); err != nil {
			return v, err
		}
		v.passes = append(v.passes, pass)
	}
	// No missing response may be mistaken for an unattempted request.
	for i := n; i <= len(p.Passes); i++ {
		for _, suffix := range []string{".json", ".attempt.json"} {
			if _, e := os.Lstat(filepath.Join(dir, fmt.Sprintf("pass-%02d%s", i+1, suffix))); !os.IsNotExist(e) {
				return v, errors.New("later original pass already exists or is unreadable")
			}
		}
	}
	v.ReservationMicros = int64(len(p.Passes)+1-n) * auditMultiCallMicros
	if v.SourceCostMicros+v.ReservationMicros > p.ReservationMicros {
		return v, errors.New("continuation exceeds original plan allowance")
	}
	return v, nil
}

func continueAuditMultiCase(ctx context.Context, c *modelClient, dir string, p auditMultiPlan, steps int) (auditMultiReport, error) {
	r := newAuditMultiReport(p)
	v, err := prepareAuditMultiCase(ctx, c, dir, p)
	if err != nil {
		return r, err
	}
	dir = filepath.Join(dir, auditMultiCasePolicy)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return r, err
	}
	file := filepath.Join(dir, "validation.json")
	var saved auditMultiCaseContinuation
	if err = auditReadJSON(file, &saved); err == nil {
		if saved.hash() != v.hash() {
			return r, errors.New("citation derivation changed")
		}
	} else if os.IsNotExist(err) {
		if err = auditWriteJSON(file, v); err != nil {
			return r, err
		}
	} else {
		return r, err
	}
	return executeAuditMultiWithPrefix(ctx, c, dir, p, steps, &v)
}
