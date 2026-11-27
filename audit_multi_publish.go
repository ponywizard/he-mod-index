package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// Public projection contains no private context, billing records or source
// snapshots. Every current download still needs a fresh exact-byte check.
type auditMultiCoverage struct {
	SourcePasses       int      `json:"source_passes"`
	CrossFileCompleted bool     `json:"cross_file_completed"`
	OpenQuestions      []string `json:"open_questions"`
}

var auditMultiPublicID = regexp.MustCompile(`\bs[0-9]{4}\b`)

func publicMultiText(p auditMultiPlan, text string) string {
	return auditMultiPublicID.ReplaceAllStringFunc(text, func(id string) string {
		if ch, ok := p.chunk(id); ok {
			return ch.Path
		}
		return id
	})
}

func (a *app) verifyMultiUsage(ctx context.Context, u *modelUsage, stage string) (int64, error) {
	if u == nil || u.ActualMicros == nil || u.ID <= 0 {
		return 0, errors.New("multi-pass usage is missing or unsettled")
	}
	var model, gotStage string
	var reserved, created int64
	var actual sql.NullInt64
	err := a.db.QueryRowContext(ctx, "SELECT model,stage,reserved_micros,actual_micros,created_at FROM ingest_usage WHERE id=?", u.ID).Scan(&model, &gotStage, &reserved, &actual, &created)
	if err != nil {
		return 0, err
	}
	if model != "gpt-6.2-sol" || gotStage != stage || reserved != u.ReservedMicros || !actual.Valid || actual.Int64 != *u.ActualMicros || actual.Int64 < 0 {
		return 0, errors.New("multi-pass usage differs from shared ledger")
	}
	return created, nil
}

func readCompletedMulti(dir string) (auditMultiReport, string, error) {
	var r auditMultiReport
	path := filepath.Join(dir, "report.json")
	if err := auditReadJSON(path, &r); err != nil {
		return r, "", err
	}
	if r.Error == auditMultiOverflowError || r.Error == auditMultiQuoteError {
		policy := auditMultiOverflowPolicy
		if r.Error == auditMultiQuoteError {
			policy = auditMultiCasePolicy
		}
		path = filepath.Join(dir, policy, "report.json")
		r = auditMultiReport{}
		if err := auditReadJSON(path, &r); err != nil {
			return r, "", err
		}
	}
	if r.Error == (&modelInputLimitError{}).Error() {
		path = filepath.Join(dir, auditWideFinalPolicy, "report.json")
		r = auditMultiReport{}
		if err := auditReadJSON(path, &r); err != nil {
			return r, "", err
		}
	}
	if !r.Terminal || r.Error != "" || !r.CrossFileCompleted {
		return r, "", nil
	}
	return r, path, nil
}

// Rebuild from all original paid responses; the combined JSON verdict is never
// trusted on its own. This function cannot make API calls or change the ledger.
func (a *app) completedMultiReview(ctx context.Context, hash string) (auditReport, bool, error) {
	var out auditReport
	dir := filepath.Join(a.cfg.DataDir, "audits", "multipass-sol-xhigh-v1", hash)
	saved, path, err := readCompletedMulti(dir)
	if os.IsNotExist(err) || path == "" && err == nil {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	unlock, err := auditPipelineLock(dir)
	if err != nil {
		return out, false, err
	}
	defer unlock()
	// The CLI uses this same lock, so no paid pass can be replaced mid-validation.
	saved, path, err = readCompletedMulti(dir)
	if err != nil {
		return out, false, err
	}
	if path == "" {
		return out, false, nil
	}
	var p auditMultiPlan
	if err = auditReadMulti(filepath.Join(dir, "plan.json"), &p); err != nil {
		return out, false, err
	}
	rebuilt, err := buildAuditMultiPlan(p.Inspection, p.Context)
	if err != nil {
		return out, false, err
	}
	planHash := auditMultiPlanHash(p)
	if p.Inspection.SHA256 != hash || saved.SHA256 != hash || saved.PlanHash != planHash || auditMultiPlanHash(rebuilt) != planHash || saved.Model != "gpt-6.2-sol" || saved.Reasoning != "xhigh" {
		return out, false, errors.New("completed multi-pass identity mismatch")
	}
	combined := newAuditMultiReport(p)
	c := auditMultiClient()
	c.app = a
	results := []auditMultiResult{}
	var final auditMultiPassReport
	var excerpts []auditMultiExcerpt
	var input map[string]any
	seenUsage := map[int64]bool{}
	addUsage := func(u *modelUsage, stage string) (int64, error) {
		at, e := a.verifyMultiUsage(ctx, u, stage)
		if e != nil {
			return 0, e
		}
		if seenUsage[u.ID] {
			return 0, errors.New("repeated multi-pass usage identity")
		}
		seenUsage[u.ID] = true
		return at, nil
	}
	if saved.Continuation == auditMultiOverflowPolicy || saved.Continuation == auditWideFinalPolicy {
		var v auditMultiContinuation
		var e error
		if saved.Continuation == auditWideFinalPolicy {
			v, e = prepareAuditWideFinal(ctx, c, dir, p)
		} else {
			v, e = prepareAuditMultiContinuation(ctx, c, dir, p)
		}
		if e != nil {
			return out, false, e
		}
		var recorded auditMultiContinuation
		if e = auditReadJSON(filepath.Join(dir, v.Policy, "validation.json"), &recorded); e != nil {
			return out, false, e
		}
		if recorded.hash() != v.hash() {
			return out, false, errors.New("continuation validation changed")
		}
		results, input, excerpts = v.results, v.input, v.excerpts
		for _, u := range v.usages {
			if _, e = addUsage(&u, "audit_multi_source"); e != nil {
				return out, false, e
			}
		}
		if e = auditReadJSON(filepath.Join(dir, v.Policy, "final.json"), &final); e != nil {
			return out, false, e
		}
		if final.PlanHash != v.hash() || final.InputHash != v.InputHash {
			return out, false, errors.New("continuation final identity mismatch")
		}
	} else if saved.Continuation == "" || saved.Continuation == auditMultiCasePolicy {
		passDir := dir
		var prefix []auditMultiPassReport
		if saved.Continuation == auditMultiCasePolicy {
			v, e := prepareAuditMultiCase(ctx, c, dir, p)
			if e != nil {
				return out, false, e
			}
			passDir = filepath.Join(dir, auditMultiCasePolicy)
			var recorded auditMultiCaseContinuation
			if e = auditReadJSON(filepath.Join(passDir, "validation.json"), &recorded); e != nil {
				return out, false, e
			}
			if recorded.hash() != v.hash() {
				return out, false, errors.New("citation derivation changed")
			}
			prefix = v.passes
		}
		for i, ids := range p.Passes {
			var pass auditMultiPassReport
			if i < len(prefix) {
				pass = prefix[i]
			} else if err = auditReadJSON(filepath.Join(passDir, fmt.Sprintf("pass-%02d.json", i+1)), &pass); err != nil {
				return out, false, err
			}
			body, _, e := c.request("audit_multi_source", auditMultiInstructions, p.sourceInput(ids), auditMultiSchema())
			if e != nil {
				return out, false, e
			}
			if pass.PlanHash != planHash || pass.InputHash != auditHash(body) || pass.Error != "" {
				return out, false, errors.New("source pass cannot be published")
			}
			if err = p.validate(pass.Result, ids, nil, false); err != nil {
				return out, false, err
			}
			if _, err = addUsage(pass.Usage, "audit_multi_source"); err != nil {
				return out, false, err
			}
			results = append(results, pass.Result)
		}
		input, excerpts = p.finalInput(results)
		body, _, e := c.request("audit_multi_final", auditMultiInstructions, input, auditMultiSchema())
		if e != nil {
			return out, false, e
		}
		if e = auditReadJSON(filepath.Join(passDir, fmt.Sprintf("pass-%02d.json", len(p.Passes)+1)), &final); e != nil {
			return out, false, e
		}
		if final.PlanHash != planHash || final.InputHash != auditHash(body) {
			return out, false, errors.New("final pass identity mismatch")
		}
	} else {
		return out, false, errors.New("unknown multi-pass continuation")
	}
	if final.Error != "" {
		return out, false, errors.New("final pass failed")
	}
	ids := []string{}
	for _, ch := range p.Chunks {
		ids = append(ids, ch.ID)
	}
	if err = p.validate(final.Result, ids, excerpts, true); err != nil {
		return out, false, err
	}
	at, err := addUsage(final.Usage, "audit_multi_final")
	if err != nil {
		return out, false, err
	}
	for i, r := range results {
		appendAuditMultiResult(&combined, p, r, i, false)
	}
	appendAuditMultiResult(&combined, p, final.Result, len(p.Passes), true)
	state := "incomplete"
	if len(combined.Findings) > 0 {
		state = "findings"
	}
	issues := append([]auditIssue(nil), p.Inspection.Issues...)
	issues = append(issues, auditIssue{"package", "cross_file_scope", "Cross-file synthesis used cited excerpts and source-pass notes; complete whole-program coverage is not established."})
	questions := make([]string, len(final.Result.Unresolved))
	for i, q := range final.Result.Unresolved {
		questions[i] = publicMultiText(p, q)
	}
	out = auditReport{Policy: auditMultiPolicy, SHA256: hash, Model: "gpt-6.2-sol", Reasoning: "xhigh", State: state, CreatedAt: at, Context: p.Context, ContextSHA256: auditContextHash(p.Context), Cached: true, ValidationVersion: auditValidationVersion, Issues: issues, MetadataError: "Multi-pass review has no editorial proposal", Scope: "Static multi-pass source review. Exact downloaded bytes are SHA-256 checked by the index. The final cross-file pass uses validated notes and cited excerpts. Opaque content remains unreviewed; no runtime testing or safety guarantee.", Result: &auditModelResult{Conclusion: state, Summary: publicMultiText(p, combined.CrossFileSummary), Findings: combined.Findings}, MultiPass: &auditMultiCoverage{SourcePasses: len(p.Passes), CrossFileCompleted: true, OpenQuestions: questions}}
	out.packageManifest = inspectedPackageManifest(p.Inspection)
	return out, true, nil
}

// A newly completed pilot becomes due once. Invalid evidence is held rather
// than repeatedly jumping the queue; normal 24-hour checks and admin rechecks
// remain available. The cache is revalidated after downloading the actual bytes.
func (a *app) queueCompletedMultiReviews(ctx context.Context) error {
	rows, err := a.db.QueryContext(ctx, auditJobSelect+`WHERE sha256!='' AND EXISTS(SELECT 1 FROM mods m WHERE m.id=audit_jobs.mod_id AND m.revision=audit_jobs.revision)`)
	if err != nil {
		return err
	}
	jobs := []auditJob{}
	for rows.Next() {
		j, e := scanAuditJob(rows)
		if e != nil {
			rows.Close()
			return e
		}
		jobs = append(jobs, j)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, j := range jobs {
		var old auditReport
		if json.Unmarshal([]byte(j.ReportJSON), &old) == nil && old.MultiPass != nil {
			continue
		}
		r, path, e := readCompletedMulti(filepath.Join(a.cfg.DataDir, "audits", "multipass-sol-xhigh-v1", j.SHA256))
		if e != nil || path == "" || r.SHA256 != j.SHA256 {
			continue
		}
		raw, e := auditReadFile(path, 2<<20)
		if e != nil {
			return e
		}
		value := auditHash(raw)
		tx, e := a.db.BeginTx(ctx, nil)
		if e != nil {
			return e
		}
		res, e := tx.ExecContext(ctx, `INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value WHERE settings.value!=excluded.value`, fmt.Sprintf("audit_multi_ready:%d", j.ID), value)
		if e == nil {
			var n int64
			n, e = res.RowsAffected()
			if e == nil && n > 0 {
				_, e = tx.ExecContext(ctx, "UPDATE audit_jobs SET state='pending',next_check_at=0 WHERE id=?", j.ID)
			}
		}
		if e != nil {
			tx.Rollback()
			return e
		}
		if e = tx.Commit(); e != nil {
			return e
		}
	}
	return nil
}
