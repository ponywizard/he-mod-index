package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type auditMultiPassReport struct {
	PlanHash  string           `json:"plan_sha256"`
	InputHash string           `json:"input_sha256"`
	Result    auditMultiResult `json:"result"`
	Usage     *modelUsage      `json:"usage,omitempty"`
	Error     string           `json:"error,omitempty"`
}
type auditMultiReport struct {
	Policy                string         `json:"policy"`
	SHA256                string         `json:"sha256"`
	PlanHash              string         `json:"plan_sha256"`
	Continuation          string         `json:"continuation,omitempty"`
	ContextHash           string         `json:"context_sha256"`
	Model                 string         `json:"model"`
	Reasoning             string         `json:"reasoning"`
	State                 string         `json:"state"`
	Terminal              bool           `json:"terminal"`
	DryRun                bool           `json:"dry_run"`
	SourcePasses          int            `json:"source_passes"`
	CompletedSourcePasses int            `json:"completed_source_passes"`
	CrossFileCompleted    bool           `json:"cross_file_completed"`
	CrossFileSummary      string         `json:"cross_file_summary,omitempty"`
	Unresolved            []string       `json:"unresolved"`
	Findings              []auditFinding `json:"findings"`
	Limitations           []string       `json:"limitations"`
	Issues                []auditIssue   `json:"issues"`
	Usage                 []modelUsage   `json:"usage"`
	Error                 string         `json:"error,omitempty"`
}

func auditReadMulti(path string, out any) error {
	b, err := auditReadFile(path, 40<<20)
	if err != nil {
		return err
	}
	// Reject unknown fields and trailing data just as the ordinary report reader.
	return auditDecodeMulti(b, out)
}
func auditMultiAttempt(path string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("existing or unwritable durable attempt; do not repeat paid request: %w", err)
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func executeAuditMulti(ctx context.Context, client *modelClient, dir string, p auditMultiPlan, steps int) (auditMultiReport, error) {
	return executeAuditMultiWithPrefix(ctx, client, dir, p, steps, nil)
}

func executeAuditMultiWithPrefix(ctx context.Context, client *modelClient, dir string, p auditMultiPlan, steps int, prefix *auditMultiCaseContinuation) (auditMultiReport, error) {
	planHash := auditMultiPlanHash(p)
	report := newAuditMultiReport(p)
	artifact, holdHash, reservation := p.Inspection.SHA256, planHash, p.ReservationMicros
	if prefix != nil {
		report.Continuation = auditMultiCasePolicy
		artifact += ":" + auditMultiCasePolicy
		holdHash, reservation = prefix.hash(), prefix.ReservationMicros
	}
	if client.model != "gpt-6.2-sol" || client.reasoning != "xhigh" || client.maxOutput != auditMultiMaxOutput {
		return report, errors.New("multi-pass pilot requires Sol xhigh with fixed output bounds")
	}
	// Rebuild from frozen source and context to reject modified ranges, hashes,
	// pass membership, bounds or changed contracts before using any saved result.
	rebuilt, err := buildAuditMultiPlan(p.Inspection, p.Context)
	if err != nil {
		return report, err
	}
	if auditMultiPlanHash(rebuilt) != planHash {
		return report, errors.New("saved multi-pass plan differs from current validated contract")
	}
	id, err := reserveAuditMulti(ctx, client, artifact, holdHash, reservation)
	if err != nil {
		return report, err
	}
	client.allowanceID = id
	var saved auditMultiReport
	terminalPath := filepath.Join(dir, "report.json")
	if err = auditReadJSON(terminalPath, &saved); err == nil {
		if saved.PlanHash != planHash || !saved.Terminal || saved.Continuation != report.Continuation {
			return report, errors.New("invalid saved terminal report")
		}
		// Still revalidate all paid pass evidence below; never trust a cached verdict.
	} else if !os.IsNotExist(err) {
		return report, err
	}
	results := []auditMultiResult{}
	calls := 0
	finish := func(e error) (auditMultiReport, error) {
		report.Terminal = true
		if e != nil {
			report.Error = e.Error()
		}
		if len(report.Findings) > 0 {
			report.State = "findings"
		}
		if err := auditWriteJSON(terminalPath, report); err != nil {
			return report, err
		}
		// Remaining parent balance covers only undispatched calls. Uncertain child
		// rows retain their full reservation, even when a model response was lost.
		if err := closeAuditMultiHold(context.WithoutCancel(ctx), client); err != nil {
			return report, err
		}
		return report, e
	}
	for index := 0; index <= len(p.Passes); index++ {
		final := index == len(p.Passes)
		stage := "audit_multi_source"
		ids := []string{}
		var input map[string]any
		var excerpts []auditMultiExcerpt
		if final {
			stage = "audit_multi_final"
			input, excerpts = p.finalInput(results)
			for _, ch := range p.Chunks {
				ids = append(ids, ch.ID)
			}
		} else {
			ids = p.Passes[index]
			input = p.sourceInput(ids)
		}
		body, _, err := client.request(stage, auditMultiInstructions, input, auditMultiSchema())
		if err != nil {
			return finish(err)
		}
		inputHash := auditHash(body)
		base := filepath.Join(dir, fmt.Sprintf("pass-%02d", index+1))
		var pass auditMultiPassReport
		if prefix != nil && index < len(prefix.passes) {
			pass = prefix.passes[index]
			err = nil
		} else {
			err = auditReadJSON(base+".json", &pass)
		}
		if err == nil {
			if pass.PlanHash != planHash || pass.InputHash != inputHash {
				return finish(errors.New("saved pass identity mismatch"))
			}
		} else if os.IsNotExist(err) {
			if saved.Terminal {
				return report, errors.New("terminal report is missing a saved pass; refusing another request")
			}
			if steps > 0 && calls >= steps {
				return report, nil
			}
			if err = ctx.Err(); err != nil {
				return report, err
			}
			if err = auditMultiAttempt(base+".attempt.json", map[string]any{"plan_sha256": planHash, "input_sha256": inputHash, "allowance_id": id, "created_at": time.Now().Unix()}); err != nil {
				return report, err
			}
			pass = auditMultiPassReport{PlanHash: planHash, InputHash: inputHash}
			err = client.call(ctx, stage, auditMultiInstructions, input, auditMultiSchema(), &pass.Result)
			calls++
			pass.Usage = client.lastUsage
			if err == nil {
				err = p.validate(pass.Result, ids, excerpts, final)
			}
			if err != nil {
				pass.Error = err.Error()
			}
			if err = auditWriteJSON(base+".json", pass); err != nil {
				return report, err
			}
		} else {
			return report, err
		}
		if pass.Usage != nil {
			report.Usage = append(report.Usage, *pass.Usage)
		}
		if pass.Error != "" {
			return finish(errors.New(pass.Error))
		}
		if pass.Usage == nil {
			return finish(errors.New("saved paid pass has no usage identity"))
		}
		if err = p.validate(pass.Result, ids, excerpts, final); err != nil {
			return finish(err)
		}
		appendAuditMultiResult(&report, p, pass.Result, index, final)
		if !final {
			results = append(results, pass.Result)
		}
	}
	return finish(nil)
}

func newAuditMultiReport(p auditMultiPlan) auditMultiReport {
	planHash := auditMultiPlanHash(p)
	report := auditMultiReport{Policy: p.Policy, SHA256: p.Inspection.SHA256, PlanHash: planHash, Model: "gpt-6.2-sol", Reasoning: "xhigh", State: "incomplete", DryRun: true, SourcePasses: len(p.Passes), Findings: []auditFinding{}, Usage: []modelUsage{}, Issues: p.Inspection.Issues, Limitations: []string{"Final cross-file analysis uses validated notes and selected original excerpts, not a simultaneous review of every source file.", "Opaque components remain unreviewed. This pilot does not publish security badges, approve releases, or edit listings."}}
	report.ContextHash = auditContextHash(p.Context)
	report.Unresolved = []string{}
	return report
}

func appendAuditMultiResult(report *auditMultiReport, p auditMultiPlan, result auditMultiResult, index int, final bool) {
	for _, f := range result.Findings {
		// Preserve every validated earlier finding. The synthesis cannot erase it.
		f.Evidence = append([]auditEvidence(nil), f.Evidence...)
		for i := range f.Evidence {
			ch, _ := p.chunk(f.Evidence[i].Path)
			f.Evidence[i].Path = ch.Path
		}
		b, _ := json.Marshal(f)
		duplicate := false
		for _, old := range report.Findings {
			x, _ := json.Marshal(old)
			if string(x) == string(b) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			report.Findings = append(report.Findings, f)
		}
	}
	if final {
		report.CrossFileCompleted = true
		report.CrossFileSummary = result.Summary
	} else {
		report.CompletedSourcePasses++
	}
	for _, note := range result.Unresolved {
		report.Unresolved = append(report.Unresolved, fmt.Sprintf("Pass %d: %s", index+1, note))
	}
}
