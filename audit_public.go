package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type auditPublicSummary struct {
	State     string `json:"state"`
	Complete  bool   `json:"complete"`
	CheckedAt int64  `json:"checked_at"`
	Total     int    `json:"total"`
	Reviewed  int    `json:"reviewed"`
	Processed int    `json:"processed"`
	Progress  string `json:"progress"`
	Reason    string `json:"reason,omitempty"`
}

type auditPublicReport struct {
	ClamAV        *auditClamScan      `json:"clamav,omitempty"`
	MultiPass     *auditMultiCoverage `json:"multi_pass,omitempty"`
	Version       string              `json:"version"`
	Revision      int64               `json:"revision"`
	URL           string              `json:"url"`
	ResolvedURL   string              `json:"resolved_url,omitempty"`
	Current       bool                `json:"current_release"`
	Fresh         bool                `json:"fresh"`
	SHA256        string              `json:"sha256"`
	CheckedAt     int64               `json:"checked_at"`
	ReviewedAt    int64               `json:"reviewed_at"`
	State         string              `json:"state"`
	Complete      bool                `json:"complete"`
	Summary       string              `json:"summary"`
	Scope         string              `json:"scope"`
	Model         string              `json:"model"`
	Reasoning     string              `json:"reasoning"`
	Findings      []auditFinding      `json:"findings"`
	Issues        []auditIssue        `json:"issues"`
	Status        string              `json:"status"`
	ModelReviewed bool                `json:"model_reviewed"`
}

func auditJobCurrent(m mod, j auditJob) bool {
	return auditHasURL(auditContext{ModID: m.ID, Revision: m.Revision, Listing: m.modInput}, j)
}

func projectAuditReport(m mod, j auditJob, now int64) auditPublicReport {
	p := auditPublicReport{Version: j.Version, Revision: j.Revision, URL: j.URL, Current: auditJobCurrent(m, j), SHA256: j.SHA256, CheckedAt: j.CheckedAt, State: j.State, Findings: []auditFinding{}, Issues: []auditIssue{}}
	p.Status = j.State
	if j.State == "pending" {
		p.Status = "queued"
	}
	if j.State == "failed" {
		p.Status = "review_failed"
		switch reason := auditStopMessages[j.Error]; {
		case reason != "":
			p.Status, j.Error = j.Error, reason
		case strings.Contains(j.Error, "direct") || strings.Contains(j.Error, "explicit package") || strings.Contains(j.Error, "not a supported"):
			p.Status = "needs_download"
		case strings.Contains(j.Error, "Download"):
			p.Status = "download_failed"
		case strings.Contains(j.Error, "inspection"):
			p.Status = "inspection_failed"
		}
	}
	p.Fresh = p.Current && j.State == "done" && j.CheckedAt > 0 && j.CheckedAt+int64(auditCheckLifetime/time.Second) > now
	if j.State != "done" && j.ReportJSON == "" {
		p.Summary = j.Error
		return p
	}
	jobStatus := p.Status
	var r auditReport
	err := json.Unmarshal([]byte(j.ReportJSON), &r)
	scanOnly := r.State == "scan_only" && j.State != "done" && r.ClamAV != nil
	if err != nil || r.SHA256 != j.SHA256 || r.Error != "" || r.ValidationVersion != auditValidationVersion || (r.State != "red_flag" && r.State != "incomplete" && !scanOnly && r.Result == nil) {
		p.State = "incomplete"
		p.Status = "review_failed"
		p.Summary = "A validated report is unavailable."
		p.Fresh = false
		return p
	}
	r = scopeAuditReleaseSource(r, j.URL, r.ResolvedURL)
	p.State, p.ReviewedAt, p.Scope, p.Model, p.Reasoning = r.State, r.CreatedAt, r.Scope, r.Model, r.Reasoning
	if validURL(r.ResolvedURL) {
		p.ResolvedURL = r.ResolvedURL
	}
	p.ClamAV = r.ClamAV
	if scanOnly {
		p.State, p.Summary = j.State, j.Error
		if r.Issues != nil {
			p.Issues = r.Issues
		}
		return p
	}
	p.MultiPass = r.MultiPass
	scanComplete := p.ClamAV.noDetection()
	p.Complete = scanComplete && r.MultiPass == nil && len(r.Issues) == 0 && (r.State == "findings" || r.State == "no_findings")
	p.Status = "reviewed"
	p.ModelReviewed = r.Result != nil
	if !p.ModelReviewed {
		p.Model = ""
		p.Reasoning = ""
		p.ReviewedAt = 0
	}
	if !p.Complete {
		p.Status = "partial_review"
	}
	if r.Issues != nil {
		p.Issues = r.Issues
	}
	if r.Result != nil {
		p.Summary = r.Result.Summary
		p.Findings = r.Result.Findings
	}
	if p.ClamAV != nil && p.ClamAV.Status == "detected" {
		p.State, p.Status, p.Complete = "red_flag", "clamav_detected", false
		p.Summary = "ClamAV detected a threat in this download."
	} else if r.State == "red_flag" {
		p.Status = "encrypted"
		p.Summary = "Encrypted content blocks source review."
	} else if auditPreflightIncomplete(r) {
		p.Status = r.ReviewSkipped
		if r.ReviewSkipped == "inspection_limit" {
			p.Summary = "Package exceeds inspection limits; some content was not inspected. No model review was performed."
		} else {
			p.Summary = "Review input exceeds the request-size limit. No model review was performed."
		}
	} else if r.Result == nil {
		p.Status = "unreadable"
		p.Summary = "No readable source files were available; no model review was performed."
	}
	if !scanComplete && p.State == "no_findings" {
		p.State, p.Status = "incomplete", "clamav_incomplete"
	}
	if !p.Fresh && p.Current && j.State == "done" {
		p.Status = "stale"
	}
	if j.State != "done" {
		p.Status = jobStatus
		p.Summary = strings.TrimSpace("Earlier download check: " + p.Summary + " " + j.Error)
	}
	return p
}

func summarizeAudits(m mod, jobs []auditJob, now int64) auditPublicSummary {
	s := auditPublicSummary{State: "not_reviewed", Progress: "not_reviewed", Total: len(m.Downloads), Complete: len(m.Downloads) > 0}
	statuses := map[string]bool{}
	hasOld, hasCurrent, warning, red := false, false, false, false
	for _, j := range jobs {
		if j.ModID != m.ID {
			continue
		}
		if !auditJobCurrent(m, j) {
			hasOld = true
			continue
		}
		hasCurrent = true
		p := projectAuditReport(m, j, now)
		statuses[p.Status] = true
		if !p.Fresh {
			s.Complete = false
			continue
		}
		s.Processed++
		if p.ModelReviewed {
			s.Reviewed++
		}
		if s.CheckedAt == 0 || p.CheckedAt < s.CheckedAt {
			s.CheckedAt = p.CheckedAt
		}
		s.Complete = s.Complete && p.Complete
		red = red || p.State == "red_flag"
		warning = warning || len(p.Findings) > 0
		for _, f := range p.Findings {
			red = red || f.Severity == "high" || f.Severity == "critical"
		}
	}
	s.Complete = s.Complete && s.Processed == s.Total
	for status := range statuses {
		s.Progress = status
	}
	if len(statuses) > 1 {
		s.Progress = "mixed"
	}
	if len(statuses) == 1 {
		s.Reason = auditStopMessages[s.Progress]
	}
	switch {
	case red:
		s.State = "red_flag"
	case warning:
		s.State = "findings"
	case s.Complete:
		s.State = "no_findings"
	case hasCurrent:
		s.State = "incomplete"
	case hasOld:
		s.State = "stale"
	}
	return s
}

func (a *app) readAuditJobs(id int64) ([]auditJob, error) {
	q := auditJobSelect
	var args []any
	if id != 0 {
		q = "SELECT * FROM (" + q + "WHERE mod_id=? UNION ALL SELECT " + auditJobColumns +
			" FROM merged_audit_jobs WHERE mod_id IN (SELECT old_id FROM mod_redirects WHERE mod_id=?)) ORDER BY (mod_id=?) DESC,revision DESC,id DESC LIMIT 80"
		args = append(args, id, id, id)
	} else {
		q += ` WHERE revision=(SELECT revision FROM mods WHERE id=audit_jobs.mod_id) OR id=(SELECT MAX(latest.id) FROM audit_jobs latest WHERE latest.mod_id=audit_jobs.mod_id) ORDER BY revision DESC,id DESC`
	}
	rows, err := a.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []auditJob{}
	for rows.Next() {
		j, err := scanAuditJob(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, j)
	}
	return list, rows.Err()
}

func (a *app) attachAuditSummaries(list []mod) error {
	jobs, err := a.readAuditJobs(0)
	if err != nil {
		return err
	}
	byID := map[int64][]auditJob{}
	for _, j := range jobs {
		byID[j.ModID] = append(byID[j.ModID], j)
	}
	rows, err := a.db.Query(`SELECT mod_id,aliases_json FROM mod_audit_aliases`)
	if err != nil {
		return err
	}
	aliases := map[int64][]string{}
	for rows.Next() {
		var id int64
		var raw string
		if err = rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return err
		}
		var names []string
		if err = json.Unmarshal([]byte(raw), &names); err != nil {
			rows.Close()
			return err
		}
		aliases[id] = names
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for i := range list {
		list[i].SecurityReview = summarizeAudits(list[i], byID[list[i].ID], time.Now().Unix())
		list[i].SearchAliases = aliases[list[i].ID]
	}
	return nil
}

func (a *app) getSecurityReview(w http.ResponseWriter, r *http.Request) error {
	id, err := idParam(r)
	if err != nil {
		return err
	}
	m, err := a.readMod(id, 0)
	if err != nil {
		return err
	}
	jobs, err := a.readAuditJobs(id)
	if err != nil {
		return err
	}
	reports := []auditPublicReport{}
	for _, j := range jobs {
		reports = append(reports, projectAuditReport(m, j, time.Now().Unix()))
		if len(reports) >= 80 {
			break
		}
	}
	return writeJSON(w, 200, map[string]any{"summary": summarizeAudits(m, jobs, time.Now().Unix()), "reports": reports})
}

func (a *app) getAuditEditorial(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.admin(r); err != nil {
		return err
	}
	id, err := idParam(r)
	if err != nil {
		return err
	}
	m, err := a.readMod(id, 0)
	if err != nil {
		return err
	}
	jobs, err := a.readAuditJobs(id)
	if err != nil {
		return err
	}
	proposals := []map[string]any{}
	for _, j := range jobs {
		if !auditJobCurrent(m, j) {
			continue
		}
		var report auditReport
		if json.Unmarshal([]byte(j.ReportJSON), &report) == nil && report.Result != nil && report.MultiPass == nil {
			state := j.MetadataState
			if report.MetadataError != "" {
				state = "invalid editorial proposal; listing unchanged"
			}
			proposals = append(proposals, map[string]any{"url": j.URL, "state": state, "proposal": report.Result.Metadata})
		}
	}
	return writeJSON(w, 200, proposals)
}

func (a *app) recheckAudit(w http.ResponseWriter, r *http.Request) error {
	i, err := a.admin(r)
	if err != nil {
		return err
	}
	id, err := idParam(r)
	if err != nil {
		return err
	}
	var in struct {
		Revision int64 `json:"revision"`
	}
	if err = decode(w, r, &in); err != nil {
		return err
	}
	if err = a.limit("audit-recheck:"+strconv.FormatInt(id, 10), 2, time.Hour); err != nil {
		return err
	}
	tx, err := a.beginWrite(i)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	m, err := scanMod(tx.QueryRow(modSelect+" WHERE m.id=?", 0, id))
	if errors.Is(err, sql.ErrNoRows) {
		return problem(404, "Mod not found.")
	}
	if err != nil {
		return err
	}
	if m.Revision != in.Revision {
		return problem(409, "Release changed. Reload before checking downloads.")
	}
	var running int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM audit_jobs WHERE mod_id=? AND state='running'`, id).Scan(&running); err != nil {
		return err
	}
	if running != 0 {
		return problem(409, "A review is already running.")
	}
	for _, d := range m.Downloads {
		_, err = tx.Exec(`INSERT INTO audit_jobs(mod_id,revision,version,url) VALUES(?,?,?,?) ON CONFLICT(mod_id,revision,url) DO UPDATE SET state='pending',next_check_at=0,error=''`, id, m.Revision, m.Version, d.URL)
		if err != nil {
			return err
		}
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	return writeJSON(w, 200, map[string]bool{"queued": true})
}
