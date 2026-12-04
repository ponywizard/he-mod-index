package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func auditDecodeMulti(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing multi-pass JSON")
	}
	return nil
}
func sandboxAuditMulti(ctx context.Context, file string) (auditResourceInspection, error) {
	var bundle auditResourceInspection
	raw, hash, size, err := sandboxAuditOutput(ctx, file, "multi-resources")
	if err != nil {
		return bundle, err
	}
	if err = auditDecodeMulti(raw, &bundle); err != nil {
		return bundle, err
	}
	if bundle.Inspection.SHA256 != hash || bundle.Inspection.Size != size {
		return bundle, errors.New("multi-pass artifact identity mismatch")
	}
	return bundle, validateAuditInspectionBounded(bundle.Inspection, auditMultiPolicy, auditMultiMaxText)
}

// This uses the same controller, tool cache and persistent $15 monthly ledger as
// production. Only bounded scenes enter the network-blocked VM, never source,
// credentials or the site database. Result identities are checked before merge.
func recoverAuditMulti(ctx context.Context, bundle auditResourceInspection, dataDir, python, bridge, gdre, envFile string) (auditInspection, error) {
	in := bundle.Inspection
	if len(bundle.Resources) == 0 {
		return in, nil
	}
	for _, issue := range in.Issues {
		if issue.Code == "limit" && strings.HasPrefix(issue.Detail, "Text exceeds review context limit") {
			return in, errors.New(auditMultiTextLimit)
		}
		if issue.Code != "unsupported" && issue.Code != "opaque_buffer" {
			return in, fmt.Errorf("recovery blocked: %s", issue.Code)
		}
	}
	if gdre == "" {
		return in, errors.New("--recover-scenes requires --gdre-zip")
	}
	temp, err := os.MkdirTemp("", "he-multi-recovery-")
	if err != nil {
		return in, err
	}
	defer os.RemoveAll(temp)
	request, response := filepath.Join(temp, "request.json"), filepath.Join(temp, "response.json")
	// The controller only needs identity and scene bytes. Do not hand it source.
	minimal := auditResourceInspection{Inspection: in, Resources: bundle.Resources}
	minimal.Inspection.Files = append([]auditFile(nil), in.Files...)
	for i := range minimal.Inspection.Files {
		minimal.Inspection.Files[i].Text = ""
	}
	if err = auditWriteJSON(request, minimal); err != nil {
		return in, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, bridge, "--request", request, "--out", response, "--cache", filepath.Join(dataDir, "audits", "modal-recovery"), "--gdre-zip", gdre, "--env-file", envFile, "--monthly-cap", "15")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + os.Getenv("HOME")}
	log := &auditBoundedBuffer{limit: 16384}
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Run(); err != nil {
		return in, errors.New("Modal recovery failed; inspect durable recovery state before retry (provider diagnostics suppressed)")
	}
	raw, err := auditReadFile(response, 16<<20)
	if err != nil {
		return in, err
	}
	var recovered auditRecoveryResult
	if err = auditDecodeMulti(raw, &recovered); err != nil {
		return in, err
	}
	return mergeAuditRecoveryBounded(in, recovered, bundle.Resources, auditMultiPolicy, auditMultiMaxText)
}

func runAuditMulti(ctx context.Context, args []string, out io.Writer) error {
	return runAuditMultiScoped(ctx, args, out, newModelClient)
}

func runAuditMultiScoped(ctx context.Context, args []string, out io.Writer, makeClient func(*app, string, int64, string) (*modelClient, error)) error {
	ceiling, err := productionAuditCeiling()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("audit multipass", flag.ContinueOnError)
	fs.SetOutput(out)
	file := fs.String("file", "", "bounded local package")
	modID := fs.Int64("mod", 0, "current listing context")
	rawURL := fs.String("url", "", "current listing download URL")
	contextFile := fs.String("context", "", "inert fixture context (mod_id 0)")
	resumeOverflow := fs.Bool("resume-note-overflow", false, "validate saved oversized notes and run only the unattempted final pass")
	resumeCase := fs.Bool("resume-citation-case", false, "derive exact documentation quotations and continue only unattempted passes")
	resumeWide := fs.Bool("resume-wide-final", false, "reuse all paid source passes for one bounded larger final synthesis")
	prepare := fs.Bool("prepare-only", false, "freeze plan without OpenAI calls or reservation")
	allowance := fs.Float64("allowance", 4, "maximum full-plan reservation, within cumulative cap")
	budget := fs.Float64("budget", min(20, ceiling), "cumulative budget within the configured shared ceiling")
	steps := fs.Int("steps", 0, "maximum new calls this invocation (0 runs to completion)")
	envFile := fs.String("env-file", "", "OpenAI key file")
	recoverScenes := fs.Bool("recover-scenes", false, "recover scenes using the shared Modal cache/ledger")
	python := fs.String("python", env("AUDIT_PYTHON", "python3"), "Modal Python interpreter")
	bridge := fs.String("bridge", env("AUDIT_MODAL_BRIDGE", "scripts/modal-recovery.py"), "trusted Modal controller")
	gdre := fs.String("gdre-zip", os.Getenv("AUDIT_GDRE_ZIP"), "pinned GDRE ZIP")
	modalEnv := fs.String("modal-env-file", env("AUDIT_MODAL_ENV", ".env"), "Modal credential file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *file == "" || (*modID <= 0) == (*contextFile == "") || *steps < 0 || *resumeCase && *resumeOverflow || math.IsNaN(*allowance) || math.IsNaN(*budget) || *allowance <= 0 || *allowance > 20 || *budget <= 0 || *budget > ceiling {
		return errors.New("multipass requires --file and either --mod/--url or --context; allowance at most $20 and budget within the configured shared ceiling")
	}
	if *resumeWide && (*resumeCase || *resumeOverflow) {
		return errors.New("choose only one continuation mode")
	}
	if modelPrices["gpt-6.2-sol"] != (modelPrice{2, 10}) {
		return errors.New("multi-pass reservation pricing needs revalidation")
	}
	dataDir := env("DATA_DIR", "data")
	db, err := openAuditLedger(dataDir)
	if err != nil {
		return err
	}
	defer db.Close()
	a := &app{db: db, cfg: config{DataDir: dataDir}}
	b, err := auditReadFile(*file, auditMaxPackage)
	if err != nil {
		return err
	}
	hash := auditHash(b)
	// Preserve ordinary paid attempts; this pilot is for previously size-blocked
	// artifacts, not an implicit permission to repeat a paid baseline review.
	var baseline auditReport
	err = auditReadJSON(filepath.Join(dataDir, "audits", "pipeline-sol-xhigh-v1", hash, "report.json"), &baseline)
	if err == nil && baseline.Usage != nil {
		return errors.New("artifact already has a paid baseline; explicit comparison is required")
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Join(dataDir, "audits", "multipass-sol-xhigh-v1", hash)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	unlock, err := auditPipelineLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	var current auditContext
	if *modID > 0 {
		current, err = a.auditListingContext(ctx, *modID)
		if err != nil {
			return err
		}
		match := false
		for _, d := range current.Listing.Downloads {
			if d.URL == *rawURL {
				match = true
			}
		}
		if !match {
			return errors.New("--url must belong to the current listing")
		}
		current.ArtifactURL = *rawURL
	} else {
		if err = auditReadJSON(*contextFile, &current); err != nil {
			return err
		}
		if current.ModID != 0 {
			return errors.New("fixture context must have mod_id 0")
		}
	}
	planPath := filepath.Join(dir, "plan.json")
	var plan auditMultiPlan
	err = auditReadMulti(planPath, &plan)
	if os.IsNotExist(err) {
		if *resumeOverflow || *resumeCase || *resumeWide {
			return errors.New("continuation requires the original frozen plan")
		}
		bundle, e := sandboxAuditMulti(ctx, *file)
		if e != nil {
			return e
		}
		if bundle.Inspection.SHA256 != hash {
			return errors.New("package changed during preparation")
		}
		for _, issue := range bundle.Inspection.Issues {
			if issue.Code == "encrypted" {
				blocked := map[string]any{"policy": auditMultiPolicy, "sha256": hash, "state": "red_flag", "dry_run": true, "model_calls": 0, "modal_jobs": 0, "issues": bundle.Inspection.Issues}
				if err = auditWriteJSON(filepath.Join(dir, "preflight.json"), blocked); err != nil {
					return err
				}
				return json.NewEncoder(out).Encode(blocked)
			}
		}
		if *recoverScenes {
			bundle.Inspection, e = recoverAuditMulti(ctx, bundle, dataDir, *python, *bridge, *gdre, *modalEnv)
			if e != nil {
				return e
			}
		}
		plan, err = buildAuditMultiPlan(bundle.Inspection, current)
		if err != nil {
			return err
		}
		if plan.ReservationMicros > int64(math.Floor(*allowance*1e6)) {
			return errors.New("whole plan exceeds pilot allowance; no model reservation made")
		}
		if err = auditWriteJSON(planPath, plan); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if plan.Inspection.SHA256 != hash {
		return errors.New("saved plan artifact mismatch")
	}
	rebuilt, err := buildAuditMultiPlan(plan.Inspection, plan.Context)
	if err != nil {
		return err
	}
	if auditMultiPlanHash(rebuilt) != auditMultiPlanHash(plan) {
		return errors.New("frozen plan changed; preserve evidence and do not retry")
	}
	if plan.ReservationMicros > int64(math.Floor(*allowance*1e6)) {
		return errors.New("saved plan exceeds pilot allowance")
	}
	if *prepare && *resumeWide {
		check := auditMultiClient()
		check.app = a
		v, err := prepareAuditWideFinal(ctx, check, dir, plan)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"prepared": true, "continuation": v.Policy, "sha256": hash, "source_passes_reused": len(v.results), "max_new_model_calls": 1, "model_calls": 0, "modal_jobs": 0, "final_request_bytes": v.InputBytes, "reservation_usd": float64(v.ReservationMicros) / 1e6, "original_source_cost_usd": float64(v.SourceCostMicros) / 1e6, "context_current": auditContextHash(current) == auditContextHash(plan.Context)})
	}
	if *prepare && *resumeCase {
		check := auditMultiClient()
		check.app = a
		v, err := prepareAuditMultiCase(ctx, check, dir, plan)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"prepared": true, "continuation": v.Policy, "sha256": hash, "source_passes_reused": len(v.passes), "remaining_source_passes": len(plan.Passes) - len(v.passes), "max_new_model_calls": len(plan.Passes) + 1 - len(v.passes), "model_calls": 0, "modal_jobs": 0, "reservation_usd": float64(v.ReservationMicros) / 1e6, "original_source_cost_usd": float64(v.SourceCostMicros) / 1e6, "corrections": len(v.Corrections), "context_current": auditContextHash(current) == auditContextHash(plan.Context)})
	}
	if *prepare && *resumeOverflow {
		check := auditMultiClient()
		check.app = a
		v, err := prepareAuditMultiContinuation(ctx, check, dir, plan)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"prepared": true, "continuation": v.Policy, "sha256": hash, "source_passes_reused": len(plan.Passes), "max_new_model_calls": 1, "model_calls": 0, "modal_jobs": 0, "final_request_bytes": v.InputBytes, "reservation_usd": float64(v.ReservationMicros) / 1e6, "original_source_cost_usd": float64(v.SourceCostMicros) / 1e6, "context_current": auditContextHash(current) == auditContextHash(plan.Context)})
	}
	if *prepare {
		return json.NewEncoder(out).Encode(map[string]any{"prepared": true, "sha256": hash, "source_passes": len(plan.Passes), "cross_file_passes": 1, "reservation_usd": float64(plan.ReservationMicros) / 1e6, "model_calls": 0, "recovered_scenes": len(plan.Inspection.Recovery), "context_current": auditContextHash(current) == auditContextHash(plan.Context)})
	}
	client, err := makeClient(a, "gpt-6.2-sol", int64(math.Floor(*budget*1e6)), *envFile)
	if err != nil {
		return err
	}
	client.reasoning, client.maxOutput = "xhigh", auditMultiMaxOutput
	client.client.Timeout = 8 * time.Minute
	client.client.Transport.(*http.Transport).ResponseHeaderTimeout = 8 * time.Minute
	var report auditMultiReport
	var runErr error
	if *resumeWide {
		report, runErr = continueAuditWideFinal(ctx, client, dir, plan)
	} else if *resumeCase {
		report, runErr = continueAuditMultiCase(ctx, client, dir, plan, *steps)
	} else if *resumeOverflow {
		report, runErr = continueAuditMulti(ctx, client, dir, plan)
	} else {
		report, runErr = executeAuditMulti(ctx, client, dir, plan, *steps)
	}
	if err = json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	return runErr
}
