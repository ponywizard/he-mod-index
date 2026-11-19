package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestGitHubReleaseSourceFallbackPinsPeeledCommit(t *testing.T) {
	ctx := context.Background()
	commit, tagSHA := strings.Repeat("a", 40), strings.Repeat("b", 40)
	base := "https://api.github.com/repos/o/r"
	for _, assets := range [][]any{nil, {
		map[string]any{"name": "a.pck", "browser_download_url": "https://github.com/o/r/releases/download/v1/a.pck", "state": "uploaded", "size": 1},
		map[string]any{"name": "b.pck", "browser_download_url": "https://github.com/o/r/releases/download/v1/b.pck", "state": "uploaded", "size": 1},
	}, {
		map[string]any{"name": "large.zip", "browser_download_url": "https://github.com/o/r/releases/download/v1/large.zip", "state": "uploaded", "size": auditMaxPackage + 1},
	}} {
		calls := 0
		get := func(_ context.Context, u string) ([]byte, error) {
			calls++
			switch u {
			case base + "/releases/tags/v1":
				return json.Marshal(map[string]any{"tag_name": "v1", "target_commitish": "moving-main", "assets": assets})
			case base + "/git/ref/tags/v1":
				return []byte(fmt.Sprintf(`{"ref":"refs/tags/v1","object":{"type":"tag","sha":%q,"url":"http://127.0.0.1/ignored"}}`, tagSHA)), nil
			case base + "/git/tags/" + tagSHA:
				return []byte(fmt.Sprintf(`{"sha":%q,"object":{"type":"commit","sha":%q}}`, tagSHA, commit)), nil
			default:
				t.Fatalf("untrusted request %s", u)
				return nil, nil
			}
		}
		got, err := resolveAuditDownloadWith(ctx, "https://github.com/o/r/releases/tag/v1", get)
		if err != nil || got != "https://codeload.github.com/o/r/zip/"+commit || calls != 3 {
			t.Fatal(got, err, calls)
		}
	}
}

func TestGitHubReleaseSourceRejectsInvalidTagChains(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for _, raw := range []string{
		`{"ref":"refs/tags/other","object":{"type":"commit","sha":"` + sha + `"}}`,
		`{"ref":"refs/tags/v1","object":{"type":"commit","sha":"main"}}`,
		`{"ref":"refs/tags/v1","object":{"type":"tree","sha":"` + sha + `"}}`,
		`{"ref":"refs/tags/v1","sha":"` + sha + `","object":{"type":"tag","sha":"` + sha + `"}}`,
	} {
		calls := 0
		_, err := resolveGitHubReleaseSource(context.Background(), "o", "r", "v1", func(context.Context, string) ([]byte, error) { calls++; return []byte(raw), nil })
		if err == nil || calls > 5 {
			t.Fatal("invalid/unbounded chain", err, calls)
		}
	}
	_, err := resolveGitHubReleaseSource(context.Background(), "o", "r", "v1", func(_ context.Context, u string) ([]byte, error) {
		if strings.Contains(u, "/ref/") {
			return []byte(`{"ref":"refs/tags/v1","object":{"type":"tag","sha":"` + sha + `"}}`), nil
		}
		return []byte(`{"sha":"` + strings.Repeat("b", 40) + `","object":{"type":"commit","sha":"` + sha + `"}}`), nil
	})
	if err == nil {
		t.Fatal("mismatched annotated tag accepted")
	}
}

func TestSourceOnlyPublicationCannotApproveOrApplyMetadata(t *testing.T) {
	a, _, m, _, deps := pipelineFixture(t)
	listed := "https://github.com/o/r/releases/tag/v1"
	resolved := "https://codeload.github.com/o/r/zip/" + strings.Repeat("a", 40)
	downloads, _ := json.Marshal([]download{{Filename: "v1", URL: listed}})
	if _, err := a.db.Exec("UPDATE mods SET download_url=?,downloads_json=?,approved_by=?,approved_revision=revision,approved_at=1 WHERE id=?", listed, string(downloads), m.UserID, m.ID); err != nil {
		t.Fatal(err)
	}
	m, _ = a.readMod(m.ID, 0)
	deps.Resolve = func(context.Context, string) (string, error) { return resolved, nil }
	deps.Review = func(_ context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r := pipelineTestReport(in, c)
		r.Result.Metadata.ShortDescription = "Must remain a proposal"
		return r, nil
	}
	if err := a.processAuditJob(context.Background(), pipelineNext(t, a), deps); err != nil {
		t.Fatal(err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	p := projectAuditReport(m, jobs[0], time.Now().Unix())
	if !p.Fresh || !p.ModelReviewed || p.Complete || p.State != "incomplete" || p.Status != "partial_review" || !strings.Contains(p.Scope, "Shipped packages") || len(p.Issues) != 1 || p.Issues[0].Code != "release_source_only" || p.ResolvedURL != resolved {
		t.Fatalf("unsafe source projection: %+v", p)
	}
	got, _ := a.readMod(m.ID, 0)
	if got.ShortDescription != m.ShortDescription || got.Revision != m.Revision || got.UserID != m.UserID || got.Approval != "current" || got.DownloadURL != listed {
		t.Fatal("source review altered listing", got)
	}
	if s := summarizeAudits(m, jobs, time.Now().Unix()); s.Complete || s.State == "no_findings" {
		t.Fatal(s)
	}
}

func TestGitHubSourceRequeueLeavesPaidAndPublishedJobsAlone(t *testing.T) {
	for _, tc := range []struct {
		state, report, message string
		want                   bool
	}{
		{"failed", "", "Release needs an explicit package link: no single supported asset could be selected.", true},
		{"failed", "", "Review could not be validated or completed. Paid attempts are retained; no automatic retry is made for the same bytes.", false},
		{"done", "{}", "", false},
		{"failed", "{}", "Release needs an explicit package link: no single supported asset could be selected.", false},
	} {
		a, _, _, _, _ := pipelineFixture(t)
		j := pipelineNext(t, a)
		a.db.Exec("UPDATE audit_jobs SET state=?,report_json=?,error=?,url=?,next_check_at=99 WHERE id=?", tc.state, tc.report, tc.message, "https://github.com/o/r/releases/tag/v1", j.ID)
		if err := a.queueGitHubSourceReviews(context.Background()); err != nil {
			t.Fatal(err)
		}
		var state string
		var next int64
		a.db.QueryRow("SELECT state,next_check_at FROM audit_jobs WHERE id=?", j.ID).Scan(&state, &next)
		if (state == "pending" && next == 0) != tc.want {
			t.Fatal(tc, state, next)
		}
		a.db.Exec("UPDATE audit_jobs SET state='failed',next_check_at=99 WHERE id=?", j.ID)
		if err := a.queueGitHubSourceReviews(context.Background()); err != nil {
			t.Fatal(err)
		}
		a.db.QueryRow("SELECT state,next_check_at FROM audit_jobs WHERE id=?", j.ID).Scan(&state, &next)
		if state != "failed" || next != 99 {
			t.Fatal("requeued twice")
		}
	}
}
