package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const auditCheckLifetime = 24 * time.Hour

type auditJob struct {
	ID, ModID, Revision              int64
	Version, URL, State, SHA256      string
	CheckedAt, NextCheckAt           int64
	ReportJSON, Error, MetadataState string
}

const auditJobColumns = `id,mod_id,revision,version,url,state,sha256,checked_at,next_check_at,report_json,error,metadata_state`
const auditJobSelect = `SELECT ` + auditJobColumns + ` FROM audit_jobs `

func scanAuditJob(s scanner) (j auditJob, err error) {
	err = s.Scan(&j.ID, &j.ModID, &j.Revision, &j.Version, &j.URL, &j.State, &j.SHA256, &j.CheckedAt, &j.NextCheckAt, &j.ReportJSON, &j.Error, &j.MetadataState)
	return
}

// Discovery covers every write path (manual, import, history/merge) without
// granting an upload token permission to call the worker or spend directly.
func (a *app) queueAudits(ctx context.Context) error {
	rows, err := a.db.QueryContext(ctx, `SELECT id,revision,version,downloads_json FROM mods ORDER BY updated_at DESC,id DESC`)
	if err != nil {
		return err
	}
	var jobs []auditJob
	for rows.Next() {
		var j auditJob
		var raw string
		if err = rows.Scan(&j.ModID, &j.Revision, &j.Version, &raw); err != nil {
			rows.Close()
			return err
		}
		var downloads []download
		if err = json.Unmarshal([]byte(raw), &downloads); err != nil {
			rows.Close()
			return err
		}
		for _, d := range downloads {
			j.URL = d.URL
			jobs = append(jobs, j)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, j := range jobs {
		// The listing might change or disappear between discovery and insertion.
		_, err = a.db.ExecContext(ctx, `INSERT OR IGNORE INTO audit_jobs(mod_id,revision,version,url) SELECT id,revision,version,? FROM mods WHERE id=? AND revision=?`, j.URL, j.ModID, j.Revision)
		if err != nil {
			return err
		}
	}
	return nil
}

func (a *app) nextAuditJob(ctx context.Context) (auditJob, error) {
	return scanAuditJob(a.db.QueryRowContext(ctx, auditJobSelect+`WHERE next_check_at<=? AND EXISTS(SELECT 1 FROM mods m WHERE m.id=audit_jobs.mod_id AND m.revision=audit_jobs.revision) ORDER BY CASE state WHEN 'pending' THEN 0 ELSE 1 END,id LIMIT 1`, time.Now().Unix()))
}

func auditHasURL(c auditContext, j auditJob) bool {
	if c.ModID != j.ModID || c.Revision != j.Revision {
		return false
	}
	for _, d := range c.Listing.Downloads {
		if d.URL == j.URL {
			return true
		}
	}
	return false
}

type auditPipelineDeps struct {
	MultiStep    func(context.Context, string, auditContext) (auditMultiReport, error)
	CachedReview func(context.Context, string) (auditReport, bool, error)
	Resolve      func(context.Context, string) (string, error)
	Fetch        func(context.Context, string) ([]byte, error)
	Scan         func(context.Context, []byte) (auditClamScan, error)
	Inspect      func(context.Context, string) (auditInspection, error)
	Review       func(context.Context, auditInspection, auditContext) (auditReport, error)
}

// Landing pages are not source packages. Never pay a model to audit a host's
// HTML page and accidentally publish a green badge for the mod behind it.
func auditPackageSupported(b []byte, rawURL string) bool {
	if bytes.HasPrefix(b, []byte("GDPC")) || bytes.HasPrefix(b, []byte("GDEC")) || bytes.HasPrefix(b, []byte("PK\x03\x04")) || bytes.HasPrefix(b, []byte("PK\x05\x06")) {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || len(b) == 0 || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	if !auditSourceExtension(u.Path) {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(string(b)))
	return !strings.HasPrefix(t, "<")
}

func (a *app) processAuditJob(ctx context.Context, j auditJob, deps auditPipelineDeps) error {
	c, err := a.auditListingContext(ctx, j.ModID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // The listing was retired after the job was selected.
	}
	if err != nil {
		return err
	}
	if !auditHasURL(c, j) {
		return nil
	}
	c.ArtifactURL = j.URL
	claim, err := a.db.ExecContext(ctx, `UPDATE audit_jobs SET state='running',error='',metadata_state='' WHERE id=?`, j.ID)
	if err != nil {
		return err
	}
	if n, err := claim.RowsAffected(); err != nil || n == 0 {
		return err // Listing was removed or merged after discovery.
	}
	fail := func(message string) error {
		_, e := a.db.ExecContext(ctx, `UPDATE audit_jobs SET state='failed',error=?,next_check_at=? WHERE id=?`, message, time.Now().Add(auditCheckLifetime).Unix(), j.ID)
		return e
	}
	resolved := j.URL
	if deps.Resolve != nil {
		resolved, err = deps.Resolve(ctx, j.URL)
		if err != nil {
			var selection *auditResolutionError
			if errors.As(err, &selection) {
				return fail(selection.Error())
			}
			return fail("Download resolution failed. The source will be checked again.")
		}
	}
	b, err := deps.Fetch(ctx, resolved)
	if err != nil {
		return fail("Download unavailable or blocked. No current review established.")
	}
	hash := auditHash(b)
	checked := time.Now().Unix()
	// Immediately revoke any earlier hash's verdict, including same-URL replacements.
	if _, err = a.db.ExecContext(ctx, `UPDATE audit_jobs SET sha256=?,checked_at=?,report_json='',error='' WHERE id=?`, hash, checked, j.ID); err != nil {
		return err
	}
	scan, scanErr := deps.Scan(ctx, b)
	if scanErr != nil {
		log.Printf("audit job %d ClamAV scan: %v", j.ID, scanErr)
		scan = auditClamScan{Status: "unavailable"}
	}
	publish := func(r auditReport) error {
		r.ClamAV = &scan
		return a.storeAuditJobReport(ctx, j, r, resolved, hash, checked)
	}
	local := auditReport{SHA256: hash, ResolvedURL: resolved, ValidationVersion: auditValidationVersion, ClamAV: &scan}
	if scan.Status == "detected" {
		local.State = "red_flag"
		return publish(local)
	}
	// Keep the independent scan visible even if source review fails, hits its
	// spending cap or needs another invocation to finish a multi-pass review.
	local.State = "scan_only"
	encoded, err := json.Marshal(local)
	if err != nil {
		return err
	}
	if _, err = a.db.ExecContext(ctx, `UPDATE audit_jobs SET report_json=? WHERE id=? AND sha256=?`, string(encoded), j.ID, hash); err != nil {
		return err
	}
	if !auditPackageSupported(b, resolved) {
		return fail("Download needs a direct package or source link (PCK, ZIP, GDScript or Python). Webpages and media previews cannot be reviewed as code.")
	}
	if deps.CachedReview != nil {
		cached, found, e := deps.CachedReview(ctx, hash)
		if e != nil {
			return fail(auditStopCode(e.Error(), "saved_evidence_invalid"))
		}
		if found {
			if cached.SHA256 != hash || cached.Policy != auditMultiPolicy || cached.MultiPass == nil || cached.ValidationVersion != auditValidationVersion {
				return fail("Multi-pass report identity mismatch.")
			}
			latest, e := a.auditListingContext(ctx, j.ModID)
			if e != nil || !auditHasURL(latest, j) {
				return fail("Release changed before report publication.")
			}
			latest.ArtifactURL = j.URL
			cached.MetadataCurrent = cached.ContextSHA256 == auditContextHash(latest)
			return publish(cached)
		}
	}
	temp, err := os.MkdirTemp("", "he-pipeline-")
	if err != nil {
		return fail("Could not prepare isolated inspection.")
	}
	defer os.RemoveAll(temp)
	file := filepath.Join(temp, "package")
	if err = os.WriteFile(file, b, 0400); err != nil {
		return fail("Could not prepare isolated inspection.")
	}
	in, err := deps.Inspect(ctx, file)
	if err != nil {
		return fail("Isolated inspection failed. No unsandboxed fallback was used.")
	}
	if in.SHA256 != hash || validateAuditInspection(in) != nil {
		return fail("Inspection did not match the downloaded artifact.")
	}
	if err = a.savePackageManifest(ctx, j, hash, resolved, inspectedPackageManifest(in)); err != nil {
		return err
	}
	// Take current edits/history immediately before the model request. Never pay
	// for a release already removed or superseded while downloading/inspecting.
	latest, readErr := a.auditListingContext(ctx, j.ModID)
	if readErr != nil || !auditHasURL(latest, j) {
		return fail("Release changed before review; the current release will be queued separately.")
	}
	latest.ArtifactURL = j.URL
	c = latest
	r, reviewErr := deps.Review(ctx, in, c)
	noSource := true
	for _, f := range in.Files {
		if f.Kind == "text" {
			noSource = false
		}
	}
	localIncomplete := noSource && r.State == "incomplete" && r.Result == nil && r.Error == "No readable source files"
	if reviewErr != nil || r.Error != "" && !localIncomplete {
		detail := r.Error
		if reviewErr != nil {
			detail = reviewErr.Error()
		}
		return fail(auditStopCode(detail, legacyAuditReviewFailure))
	}
	if r.SHA256 != hash || r.Model != "gpt-6.2-sol" || r.Reasoning != "xhigh" {
		return fail("Review identity did not match the downloaded artifact.")
	}
	if auditPreflightIncomplete(r) && deps.MultiStep != nil {
		// Only proven uncharged size rejections may start a new multi-pass
		// plan. Paid/uncertain single-pass attempts never enter this path.
		progress, e := deps.MultiStep(ctx, file, c)
		if e != nil {
			return fail(auditStopCode(e.Error(), "multipass_stopped"))
		}
		if progress.SHA256 != hash || progress.Policy != auditMultiPolicy {
			return fail("Multi-pass progress identity mismatch.")
		}
		if progress.CrossFileCompleted && progress.Terminal {
			if deps.CachedReview == nil {
				return fail("Multi-pass evidence validator is unavailable.")
			}
			verified, found, e := deps.CachedReview(ctx, hash)
			if e != nil || !found || verified.SHA256 != hash || verified.MultiPass == nil {
				if e != nil {
					return fail(auditStopCode(e.Error(), "saved_evidence_invalid"))
				}
				return fail("saved_evidence_invalid")
			}
			latest, e := a.auditListingContext(ctx, j.ModID)
			if e != nil || !auditHasURL(latest, j) {
				return fail("Release changed before report publication.")
			}
			latest.ArtifactURL = j.URL
			verified.MetadataCurrent = verified.ContextSHA256 == auditContextHash(latest)
			return publish(verified)
		}
		if progress.Terminal {
			return fail(auditStopCode(progress.Error, "multipass_stopped"))
		}
		_, e = a.db.ExecContext(ctx, "UPDATE audit_jobs SET state='pending',error='',next_check_at=0 WHERE id=? AND sha256=?", j.ID, hash)
		return e
	}
	// Recheck the saved result against exact evidence, even on a cache hit.
	verified, err := revalidateAudit(in, r, r.Result)
	if localIncomplete {
		verified = r
		verified.Error = ""
		verified.ValidationVersion = auditValidationVersion
		verified.Issues = in.Issues
	} else if err != nil {
		return fail(auditStopCode(err.Error(), "saved_evidence_invalid"))
	}
	verified.MetadataCurrent = r.ContextSHA256 == auditContextHash(c)
	return publish(verified)
}

func (a *app) storeAuditJobReport(ctx context.Context, j auditJob, verified auditReport, resolved, hash string, checked int64) error {
	verified.ResolvedURL = resolved
	verified = scopeAuditReleaseSource(verified, j.URL, resolved)
	if verified.MultiPass != nil {
		if err := a.savePackageManifest(ctx, j, hash, resolved, verified.packageManifest); err != nil {
			return err
		}
	}
	encoded, err := json.Marshal(verified)
	if err != nil {
		return err
	}
	if _, err = a.db.ExecContext(ctx, `UPDATE audit_jobs SET state='done',report_json=?,error='',next_check_at=?,metadata_state='held' WHERE id=? AND sha256=?`, string(encoded), checked+int64(auditCheckLifetime/time.Second), j.ID, hash); err != nil {
		return err
	}
	return a.applyAuditMetadata(ctx, j, verified)
}

func (a *app) applyAuditMetadata(ctx context.Context, j auditJob, r auditReport) error {
	if !r.ClamAV.noDetection() || r.MultiPass != nil || r.State != "no_findings" || len(r.Issues) != 0 || r.Result == nil || r.MetadataError != "" || !r.MetadataCurrent || len(r.Context.Listing.Downloads) != 1 {
		return nil
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	m, err := scanMod(tx.QueryRowContext(ctx, modSelect+" WHERE m.id=?", nil, j.ModID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	history, err := readModHistory(ctx, tx, m.ID)
	if err != nil {
		return err
	}
	c := auditContext{ModID: m.ID, Revision: m.Revision, ArtifactURL: j.URL, Listing: m.modInput, AcceptedHistory: history}
	if !auditHasURL(c, j) || auditContextHash(c) != r.ContextSHA256 {
		if _, err = tx.ExecContext(ctx, `UPDATE audit_jobs SET metadata_state='stale' WHERE id=?`, j.ID); err != nil {
			return err
		}
		return tx.Commit()
	}
	proposal := r.Result.Metadata
	in := m.modInput
	in.Name, in.ShortDescription, in.Description = proposal.Name, proposal.ShortDescription, proposal.Description
	if err = in.validate(m.ID); err != nil {
		return nil
	}
	var collisions int
	if err = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM mods WHERE id<>? AND name=? COLLATE NOCASE`, m.ID, in.Name).Scan(&collisions); err != nil {
		return err
	}
	if collisions != 0 {
		return nil
	}
	oldFingerprint := fingerprint(m)
	// Editorial changes do not change dates, ownership, releases or human checks.
	if _, err = tx.ExecContext(ctx, `UPDATE mods SET name=?,short_description=?,description=? WHERE id=?`, in.Name, in.ShortDescription, in.Description, m.ID); err != nil {
		return err
	}
	m.modInput = in
	// Keep an existing automatic-import chain, but never unpause a manual edit.
	if _, err = tx.ExecContext(ctx, `UPDATE mod_sources SET fingerprint=? WHERE mod_id=? AND fingerprint=?`, fingerprint(m), m.ID, oldFingerprint); err != nil {
		return err
	}
	aliases, _ := json.Marshal(proposal.Aliases)
	if _, err = tx.ExecContext(ctx, `INSERT INTO mod_audit_aliases(mod_id,aliases_json) VALUES(?,?) ON CONFLICT(mod_id) DO UPDATE SET aliases_json=excluded.aliases_json`, m.ID, string(aliases)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE audit_jobs SET metadata_state='applied' WHERE id=?`, j.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func auditPipelineLock(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, "audit-pipeline.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another audit worker is running")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

const legacyAuditReviewFailure = "Review could not be validated or completed. Paid attempts are retained; no automatic retry is made for the same bytes."

// Recheck proven uncharged input rejections and security-valid cached output
// held only for invalid metadata. Preserve every original attempt and paid
// report; these recoveries cannot dispatch another call for the same bytes.
func (a *app) queueRecoverableAuditReports(ctx context.Context, cache string) error {
	rows, err := a.db.QueryContext(ctx, auditJobSelect+`WHERE state='failed' AND sha256<>'' AND error=?`, legacyAuditReviewFailure)
	if err != nil {
		return err
	}
	var jobs []auditJob
	for rows.Next() {
		j, err := scanAuditJob(rows)
		if err != nil {
			rows.Close()
			return err
		}
		jobs = append(jobs, j)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, j := range jobs {
		if len(j.SHA256) != 64 || strings.Trim(j.SHA256, "0123456789abcdef") != "" {
			continue
		}
		var r auditReport
		if auditReadJSON(filepath.Join(cache, j.SHA256, "report.json"), &r) != nil || r.SHA256 != j.SHA256 {
			continue
		}
		if !auditLegacyInputRejection(r) {
			var in auditInspection
			recovered := false
			if auditReadJSON(filepath.Join(cache, j.SHA256, "inspection.json"), &in) == nil {
				_, recovered = recoverAuditEditorial(filepath.Join(cache, j.SHA256), in, r)
			}
			if !recovered {
				// Explain an existing failure without requeueing it or touching paid evidence.
				if reason := auditStopCode(r.Error, ""); reason != "" {
					if _, err := a.db.ExecContext(ctx, `UPDATE audit_jobs SET error=? WHERE id=? AND state='failed' AND sha256=? AND error=?`, reason, j.ID, j.SHA256, legacyAuditReviewFailure); err != nil {
						return err
					}
				}
				continue
			}
		}
		if _, err := a.db.ExecContext(ctx, `UPDATE audit_jobs SET state='pending',next_check_at=0 WHERE id=? AND state='failed' AND sha256=?`, j.ID, j.SHA256); err != nil {
			return err
		}
	}
	return nil
}

// Bring prior real-package Sol xhigh evidence forward without paying again.
// Synthetic regressions are intentionally not eligible for public publication.
func adoptAuditPilot(dir, cache, hash string) error {
	target := filepath.Join(cache, hash)
	if _, err := os.Stat(filepath.Join(target, "attempt.json")); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	source := filepath.Join(dir, "audits", "comparisons", "gpt-6.2-sol", "xhigh", hash)
	var saved auditReport
	if err := auditReadJSON(filepath.Join(source, "report.json"), &saved); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	if saved.Model != "gpt-6.2-sol" || saved.Reasoning != "xhigh" || saved.Context.ModID <= 0 || saved.SHA256 != hash {
		return errors.New("prior audit identity mismatch")
	}
	var in auditInspection
	if err := auditReadJSON(filepath.Join(source, "inspection.json"), &in); err != nil {
		return err
	}
	result := saved.Result
	if result == nil {
		var raw auditModelResult
		if err := auditReadJSON(filepath.Join(source, "model-output.json"), &raw); err == nil {
			result = &raw
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	verified, validationErr := revalidateAudit(in, saved, result)
	if err := auditWriteJSON(filepath.Join(target, "attempt.json"), saved); err != nil {
		return err
	}
	if err := auditWriteJSON(filepath.Join(target, "inspection.json"), in); err != nil {
		return err
	}
	if validationErr != nil {
		return nil
	} // Durable marker blocks repeating a failed call.
	verified.Cached = true
	return auditWriteJSON(filepath.Join(target, "report.json"), verified)
}

func runAuditPipeline(ctx context.Context, args []string, out io.Writer) error {
	ceiling, err := productionAuditCeiling()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("audit process", flag.ContinueOnError)
	fs.SetOutput(out)
	limit := fs.Int("limit", 1, "maximum downloads checked this invocation")
	queueOnly := fs.Bool("queue-only", false, "discover releases without downloads or model calls")
	retryPlan := fs.String("queue-funded-plan", "", "queue an unattempted budget-blocked multi-pass plan by artifact SHA-256")
	budget := fs.Float64("budget", ceiling, "shared OpenAI budget within INGEST_BUDGET_USD")
	python := fs.String("python", env("AUDIT_PYTHON", "python3"), "Python with pinned Modal SDK")
	bridge := fs.String("bridge", env("AUDIT_MODAL_BRIDGE", "scripts/modal-recovery.py"), "trusted recovery controller")
	gdre := fs.String("gdre-zip", os.Getenv("AUDIT_GDRE_ZIP"), "pinned GDRE ZIP; empty disables recovery")
	modalEnv := fs.String("modal-env", env("AUDIT_MODAL_ENV", ".env"), "Modal credential file, never sent to guest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *limit < 1 || *limit > 20 || math.IsNaN(*budget) || math.IsInf(*budget, 0) || *budget <= 0 || *budget > ceiling || (*retryPlan != "" && *queueOnly) {
		return errors.New("invalid audit process flags or cap")
	}
	dir := env("DATA_DIR", "data")
	db, err := openAuditLedger(dir)
	if err != nil {
		return err
	}
	defer db.Close()
	a := &app{db: db, cfg: config{DataDir: dir}}
	unlock, err := auditPipelineLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	if *retryPlan != "" {
		return a.queueFundedAuditPlan(ctx, *retryPlan, int64(math.Floor(*budget*1e6)), out)
	}
	if err = a.queueAudits(ctx); err != nil {
		return err
	}
	if *queueOnly {
		return json.NewEncoder(out).Encode(map[string]any{"queued": true, "model_calls": 0})
	}
	if err = a.queueNewDownloadFormats(ctx); err != nil {
		return err
	}
	if err = a.queueGitHubSourceReviews(ctx); err != nil {
		return err
	}
	// The audit worker has its own exclusive lock. API reservations are atomic
	// across processes, so polling can continue while a model or Modal is busy.
	// With the exclusive worker lock, any prior running row was interrupted.
	if _, err = db.ExecContext(ctx, `UPDATE audit_jobs SET state='failed',error='Worker interrupted; review coverage is incomplete.',next_check_at=? WHERE state='running'`, time.Now().Add(auditCheckLifetime).Unix()); err != nil {
		return err
	}
	client, err := newProductionModelClient(a, "gpt-6.2-sol", int64(math.Floor(*budget*1e6)), "")
	if err != nil {
		return err
	}
	client.reasoning, client.maxOutput = "xhigh", 24000
	client.auditLineIDs = true
	client.client.Timeout = 8 * time.Minute
	client.client.Transport.(*http.Transport).ResponseHeaderTimeout = 8 * time.Minute
	cache := filepath.Join(dir, "audits", "pipeline-sol-xhigh-v1")
	if err = a.queueRecoverableAuditReports(ctx, cache); err != nil {
		return err
	}
	if err = a.queueCompletedMultiReviews(ctx); err != nil {
		return err
	}
	deps := auditPipelineDeps{Fetch: fetchAuditPackage, Resolve: resolveAuditDownload, CachedReview: a.completedMultiReview}
	deps.Scan = func(ctx context.Context, data []byte) (auditClamScan, error) {
		return modalClamScan(ctx, data, *python, *bridge, *modalEnv, dir)
	}
	deps.MultiStep = func(ctx context.Context, file string, current auditContext) (auditMultiReport, error) {
		args := []string{"--file", file, "--mod", fmt.Sprint(current.ModID), "--url", current.ArtifactURL, "--budget", fmt.Sprintf("%.6f", *budget), "--allowance", fmt.Sprint(automaticPlanUSD), "--steps", "1"}
		if *gdre != "" {
			args = append(args, "--recover-scenes", "--python", *python, "--bridge", *bridge, "--gdre-zip", *gdre, "--modal-env-file", *modalEnv)
		}
		var output bytes.Buffer
		err := runAuditMultiScoped(ctx, args, &output, newProductionModelClient)
		var progress auditMultiReport
		if err != nil {
			return progress, err
		}
		if err = json.Unmarshal(output.Bytes(), &progress); err != nil {
			return progress, err
		}
		return progress, nil
	}
	deps.Inspect = func(ctx context.Context, file string) (auditInspection, error) {
		// Once paid, freeze the inspection/recovery evidence as well as the bytes.
		b, err := auditReadFile(file, auditMaxPackage)
		if err != nil {
			return auditInspection{}, err
		}
		var prior auditInspection
		if err = adoptAuditPilot(dir, cache, auditHash(b)); err != nil {
			return prior, err
		}
		if err = auditReadJSON(filepath.Join(cache, auditHash(b), "inspection.json"), &prior); err == nil {
			return prior, validateAuditInspection(prior)
		} else if !os.IsNotExist(err) {
			return prior, err
		}
		if *gdre == "" {
			return sandboxAuditInspect(ctx, file)
		}
		output := filepath.Join(filepath.Dir(file), "inspection.json")
		err = runAuditRecovery(ctx, []string{"--file", file, "--out", output, "--python", *python, "--bridge", *bridge, "--gdre-zip", *gdre, "--env-file", *modalEnv, "--cache", filepath.Join(dir, "audits", "modal-recovery")}, io.Discard)
		var in auditInspection
		// Failed recovery saves conservative coverage. It may still be reviewed,
		// but can never produce a complete clean badge.
		if readErr := auditReadJSON(output, &in); readErr != nil {
			return in, errors.Join(err, readErr)
		}
		return in, validateAuditInspection(in)
	}
	deps.Review = func(ctx context.Context, in auditInspection, c auditContext) (auditReport, error) {
		return reviewAudit(ctx, client, cache, in, c)
	}
	for n := 0; n < *limit; n++ {
		j, err := a.nextAuditJob(ctx)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		if err = a.processAuditJob(ctx, j, deps); err != nil {
			return err
		}
		if err = json.NewEncoder(out).Encode(map[string]any{"job_id": j.ID, "mod_id": j.ModID}); err != nil {
			return err
		}
	}
	return nil
}
