package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClamScanRequiresACompletedVerdict(t *testing.T) {
	const version = "ClamAV 1.4.3/28200/Thu Dec  3 00:00:00 2026\n"
	for _, tc := range []struct {
		output, diagnostics, status string
		code                        int
	}{
		{version + "stdin: OK\n", "", "no_detection", 0},
		{version + "stdin: Test-Signature FOUND\n", "", "detected", 1},
		{version + "stdin: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n", "", "limit", 1},
		{version + "stdin: OK", "WARNING: database error", "", 0},
		{version + "stdin: OK", "", "", 2},
		{version + "stdin: Test-Signature FOUND", "", "", 0},
		{version + "stdin: invalid/path FOUND", "", "", 1},
		{version + "stdin: OK\nextra output", "", "", 0},
		{"ClamAV 1.4.3\nstdin: OK", "", "", 0},
		{"", "", "", 0},
	} {
		s, err := parseClamScan(tc.code, tc.output, tc.diagnostics)
		if (err != nil) != (tc.status == "") || s.Status != tc.status {
			t.Errorf("code %d, %q, %q: %+v, %v", tc.code, tc.output, tc.diagnostics, s, err)
		}
		if err == nil && (s.Engine != "1.4.3" || s.DailyVersion != "28200") {
			t.Errorf("scan lost versions: %+v", s)
		}
	}
	t.Setenv("AUDIT_CLAMAV_DB", t.TempDir())
	if _, err := sandboxClamScan(context.Background(), []byte("test")); err == nil {
		t.Fatal("scanned with missing definitions")
	}
}

func TestClamDetectionOverridesCachedReviewOnSameBytes(t *testing.T) {
	a, _, m, b, deps, calls := publicationFixture(t)
	j := pipelineNext(t, a)
	ctx := context.Background()
	if err := a.processAuditJob(ctx, j, deps); err != nil {
		t.Fatal(err)
	}
	deps.Scan = func(_ context.Context, data []byte) (auditClamScan, error) {
		if !bytes.Equal(data, b) {
			t.Fatal("scan input differs from download")
		}
		return auditClamScan{Status: "detected", Engine: "1.4.3", DailyVersion: "28201", Signature: "Test-Signature"}, nil
	}
	deps.CachedReview = func(context.Context, string) (auditReport, bool, error) {
		t.Fatal("consulted cached model evidence after detection")
		return auditReport{}, false, nil
	}
	before := ledgerTotal(t, a)
	if err := a.processAuditJob(ctx, j, deps); err != nil {
		t.Fatal(err)
	}
	jobs, err := a.readAuditJobs(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	p := projectAuditReport(m, jobs[0], now)
	s := summarizeAudits(m, jobs, now)
	if !p.Fresh || p.Status != "clamav_detected" || p.SHA256 != auditHash(b) || p.ClamAV.Signature != "Test-Signature" || p.MultiPass != nil ||
		p.ModelReviewed || p.Model != "" || s.State != "red_flag" || s.Complete || s.Reviewed != 0 || *calls != 2 || ledgerTotal(t, a) != before {
		t.Fatal(p, s)
	}
	export := auditReportText(m, []auditPublicReport{p})
	if !strings.Contains(export, "Test-Signature") || !strings.Contains(export, "28201") || !strings.Contains(export, auditHash(b)) {
		t.Fatal(export)
	}
	if s := summarizeAudits(m, jobs, now+86400); s.State == "red_flag" {
		t.Fatal("expired scan presented as current", s)
	}
}

func TestClamCoverageRequiredForGreenAndEditorialChanges(t *testing.T) {
	for _, status := range []string{"limit", "unavailable"} {
		t.Run(status, func(t *testing.T) {
			a, _, m, _, deps := pipelineFixture(t)
			j := pipelineNext(t, a)
			deps.Scan = func(context.Context, []byte) (auditClamScan, error) {
				if status == "unavailable" {
					return auditClamScan{}, errors.New("private scanner diagnostic")
				}
				return auditClamScan{Status: "limit", Signature: "Heuristics.Limits.Exceeded.MaxScanSize"}, nil
			}
			if err := a.processAuditJob(context.Background(), j, deps); err != nil {
				t.Fatal(err)
			}
			jobs, err := a.readAuditJobs(m.ID)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().Unix()
			p := projectAuditReport(m, jobs[0], now)
			if p.ClamAV.Status != status || p.Status != "clamav_incomplete" || !p.ModelReviewed || p.Complete ||
				jobs[0].MetadataState != "held" || summarizeAudits(m, jobs, now).State != "incomplete" || strings.Contains(jobs[0].ReportJSON, "private scanner") {
				t.Fatal(p, jobs[0])
			}
			var old auditReport
			if err := json.Unmarshal([]byte(jobs[0].ReportJSON), &old); err != nil {
				t.Fatal(err)
			}
			old.ClamAV = nil // Previously published model evidence.
			raw, err := json.Marshal(old)
			if err != nil {
				t.Fatal(err)
			}
			jobs[0].ReportJSON = string(raw)
			p = projectAuditReport(m, jobs[0], now)
			if p.ClamAV != nil || !p.ModelReviewed || p.Complete || summarizeAudits(m, jobs, now).State != "incomplete" {
				t.Fatal("legacy source-only report granted scan coverage", p)
			}
		})
	}
}

func TestModalClamScanValidatesControllerEvidence(t *testing.T) {
	data := []byte("modal test package")
	hash := auditHash(data)
	dir := t.TempDir()
	script := filepath.Join(dir, "controller")
	// A local stand-in for the private controller. Never contact a provider.
	if err := os.WriteFile(script, []byte(`#!/bin/sh
test "$1" = "--clamav" && test "$3" = "--out" && test "$5" = "--cache" && test "$7" = "--env-file" || exit 11
test -z "$OPENAI_API_KEY" && test "$(cat "$2")" = "modal test package" || exit 12
cat "$8" > "$4"`), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_API_KEY", "must-not-be-inherited")
	response := map[string]any{
		"sha256": hash, "size": len(data), "exit_code": 0, "diagnostics": "",
		"output": "ClamAV 1.5.5/28202/date\nstdin: OK\n",
	}
	file := filepath.Join(dir, "mock.json")
	check := func(ok bool) {
		t.Helper()
		if err := auditWriteJSON(file, response); err != nil {
			t.Fatal(err)
		}
		scan, err := modalClamScan(context.Background(), data, "/bin/sh", script, file, dir)
		if ok != (err == nil && scan.noDetection()) {
			t.Fatalf("scan=%+v err=%v", scan, err)
		}
	}
	check(true)
	for _, k := range []string{"exit_code", "size", "sha256", "diagnostics", "output"} {
		saved := response[k]
		delete(response, k)
		check(false)
		response[k] = saved
	}
	response["sha256"] = auditHash([]byte("other"))
	check(false)
	response["sha256"] = hash
	response["size"] = 1
	check(false)
}
