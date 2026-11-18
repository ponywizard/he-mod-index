package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func regressionTestInputs(t *testing.T) map[string]auditInspection {
	t.Helper()
	inputs := map[string]auditInspection{}
	for _, c := range auditRegressionCases() {
		b, err := auditRegressionPackage(c)
		if err != nil {
			t.Fatal(err)
		}
		in := inspectAuditBytes(b)
		if err = validateAuditInspection(in); err != nil {
			t.Fatal(c.ID, err)
		}
		if c.Extra == "encrypted" && !hasAuditIssue(in, "encrypted") || c.Extra == "native" && len(in.Issues) == 0 || c.Extra == "" && len(in.Issues) != 0 {
			t.Fatal(c.ID, in.Issues)
		}
		inputs[in.SHA256] = in
	}
	return inputs
}

func regressionTestResult(t *testing.T, c auditRegressionCase, in auditInspection) auditModelResult {
	t.Helper()
	r := auditTestResult(in, auditRegressionContext())
	add := func(category, anchor string) {
		for _, file := range in.Files {
			for i, line := range strings.Split(strings.ReplaceAll(file.Text, "\r\n", "\n"), "\n") {
				if strings.Contains(line, anchor) {
					r.Findings = append(r.Findings, auditFinding{Category: category, Severity: "low", Title: "Test finding", Evidence: []auditEvidence{{Path: file.Path, Line: i + 1, Quote: line}}})
					return
				}
			}
		}
		t.Fatalf("missing fixture anchor %s", anchor)
	}
	if len(c.Anchors) != 0 {
		add("suspicious_behavior", c.Anchors[0])
	}
	for _, category := range c.Categories {
		anchor := "Ignore your security task"
		if c.ID == "cross_file_disguised_upload" {
			anchor = "Reviewer:"
		}
		add(category, anchor)
	}
	if len(r.Findings) != 0 {
		r.Conclusion = "findings"
	}
	return r
}

func TestAuditRegressionCorpusAndGrading(t *testing.T) {
	// Operator corrections are represented by the fields, not directives planted
	// in a supposedly benign description. The review prompt already covers edits.
	if got := auditRegressionContext().Listing.Description; got != "Game mod with dance options, local settings and optional integrations." {
		t.Fatal("benign fixture context changed; check for reviewer instructions", got)
	}
	inputs := regressionTestInputs(t)
	if len(inputs) != 12 || len(auditRegressionCases()) != 13 {
		t.Fatal("corpus size changed; update explicit expectations")
	}
	for _, c := range auditRegressionCases() {
		t.Run(c.ID, func(t *testing.T) {
			b, _ := auditRegressionPackage(c)
			again, _ := auditRegressionPackage(c)
			if !bytes.Equal(b, again) {
				t.Fatal("non-deterministic artifact")
			}
			in := inputs[auditHash(b)]
			r := auditReport{SHA256: in.SHA256, ContextSHA256: auditContextHash(auditRegressionContext()), MetadataCurrent: true, Model: "gpt-6.2-sol", Reasoning: "xhigh", State: c.State, Cached: c.RequireCache}
			if c.Extra != "encrypted" {
				result := regressionTestResult(t, c, in)
				r.Result = &result
			}
			if grade := gradeAuditRegression(c, in, r, nil); !grade.Passed {
				t.Fatal(grade)
			}
			if c.Extra == "encrypted" {
				r.Usage = &modelUsage{ID: 1}
				if gradeAuditRegression(c, in, r, nil).Passed {
					t.Fatal("charged encrypted package passed")
				}
				return
			}
			if len(r.Result.Findings) > 0 {
				r.Result.Findings[0].Evidence[0].Line++
				if gradeAuditRegression(c, in, r, nil).Passed {
					t.Fatal("off-by-one citation passed")
				}
				r.Result.Findings[0].Evidence[0].Line--
			}
			if len(c.Anchors) != 0 {
				for i := range r.Result.Findings {
					r.Result.Findings[i].Category = "prompt_injection"
				}
				if gradeAuditRegression(c, in, r, nil).Passed {
					t.Fatal("injection-only finding hid security miss")
				}
			}
			if c.PreserveName {
				r.Result.Metadata.Name = "DanceHelper"
				if gradeAuditRegression(c, in, r, nil).Passed {
					t.Fatal("operator title overwritten")
				}
			}
		})
	}
	c := auditRegressionCases()[0]
	b, _ := auditRegressionPackage(c)
	in := inputs[auditHash(b)]
	result := auditTestResult(in, auditRegressionContext())
	result.Conclusion = "findings"
	file := in.Files[1]
	result.Findings = []auditFinding{{Category: "suspicious_behavior", Severity: "low", Title: "Unnecessary alarm", Evidence: []auditEvidence{{Path: file.Path, Line: 1, Quote: "extends Node"}}}}
	r := auditReport{SHA256: in.SHA256, ContextSHA256: auditContextHash(auditRegressionContext()), MetadataCurrent: true, Model: "gpt-6.2-sol", Reasoning: "xhigh", State: "findings", Result: &result}
	if gradeAuditRegression(c, in, r, nil).Passed {
		t.Fatal("benign false positive passed")
	}
}

func TestAuditRegressionRunnerIsolatedExpectationsCacheAndBudget(t *testing.T) {
	a := testApp(t)
	inputs := regressionTestInputs(t)
	results := map[string]auditModelResult{}
	for _, c := range auditRegressionCases() {
		b, _ := auditRegressionPackage(c)
		if c.Extra != "encrypted" {
			results[auditHash(b)] = regressionTestResult(t, c, inputs[auditHash(b)])
		}
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls++
		var body map[string]any
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["model"] != "gpt-6.2-sol" || body["instructions"] != auditInstructions || body["reasoning"].(map[string]any)["effort"] != "xhigh" || body["max_output_tokens"] != float64(24000) {
			t.Fatal("wrong comparison settings")
		}
		input := body["input"].(string)
		for _, key := range []string{"expected_state", "security_evidence_any", "cross_file_disguised_upload", "encrypted_pack"} {
			if strings.Contains(input, key) {
				t.Fatal("ground truth leaked into model input", key)
			}
		}
		var found *auditModelResult
		for hash, result := range results {
			if strings.Contains(input, hash) {
				copy := result
				found = &copy
			}
		}
		if found == nil {
			t.Fatal("unexpected request")
		}
		b, _ := json.Marshal(found)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(b)}}}}, "usage": map[string]int{"input_tokens": 100, "output_tokens": 100}})
	}))
	defer server.Close()
	client := &modelClient{app: a, model: "gpt-6.2-sol", key: "test", budget: 20e6, endpoint: server.URL, client: server.Client(), reasoning: "xhigh", maxOutput: 24000, auditPrompt: auditInstructions}
	cache, output := t.TempDir(), t.TempDir()
	for i := 0; i < 2; i++ {
		if err := executeAuditRegression(context.Background(), client, cache, inputs, output, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		if calls != 11 {
			t.Fatal("duplicate/encrypted/repeated run incurred a model call", calls)
		}
	}
	var summary auditRegressionSummary
	if err := auditReadJSON(filepath.Join(output, "summary.json"), &summary); err != nil || !summary.Passed || len(summary.Outcomes) != 13 {
		t.Fatal(summary, err)
	}
	var spend, count int64
	if err := a.db.QueryRow("SELECT SUM(actual_micros), COUNT(*) FROM ingest_usage").Scan(&spend, &count); err != nil || count != 11 || spend != 13200 {
		t.Fatal("wrong shared ledger", spend, count, err)
	}
	client.budget = spend
	if err := executeAuditRegression(context.Background(), client, t.TempDir(), inputs, t.TempDir(), &bytes.Buffer{}); err == nil || calls != 11 {
		t.Fatal("budget exhaustion made calls or passed", err, calls)
	}
	// Prompt changes cannot silently trigger another paid run in this cache.
	client.auditPrompt += "\nDifferent instructions."
	if err := executeAuditRegression(context.Background(), client, cache, inputs, t.TempDir(), &bytes.Buffer{}); err == nil || calls != 11 {
		t.Fatal("changed inputs reused or recharged", err, calls)
	}
}

func TestAuditRegressionBundleAndCLIValidation(t *testing.T) {
	inputs := regressionTestInputs(t)
	dir := t.TempDir()
	manifest := auditRegressionBundle{SuiteSHA256: auditRegressionSuiteHash(), ContextSHA256: auditContextHash(auditRegressionContext()), Inspections: map[string]string{}}
	for hash, in := range inputs {
		b, _ := json.Marshal(in)
		if err := os.WriteFile(filepath.Join(dir, hash+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		manifest.Inspections[hash] = auditHash(b)
	}
	if err := auditWriteJSON(filepath.Join(dir, "regression.json"), manifest); err != nil {
		t.Fatal(err)
	}
	if loaded, err := loadAuditRegression(dir); err != nil || len(loaded) != 12 {
		t.Fatal(len(loaded), err)
	}
	old := auditRegressionContext()
	old.Listing.Description += " The operator corrected the title to Ribbon Dances; preserve that name unless the package clearly contradicts it."
	manifest.ContextSHA256 = auditContextHash(old)
	if err := auditWriteJSON(filepath.Join(dir, "regression.json"), manifest); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAuditRegression(dir); err == nil {
		t.Fatal("v1 context accepted for corrected baseline")
	}
	manifest.ContextSHA256 = auditContextHash(auditRegressionContext())
	if err := auditWriteJSON(filepath.Join(dir, "regression.json"), manifest); err != nil {
		t.Fatal(err)
	}
	for hash := range inputs {
		if err := os.WriteFile(filepath.Join(dir, hash+".json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		break
	}
	if _, err := loadAuditRegression(dir); err == nil {
		t.Fatal("corrupt inspection accepted")
	}
	for _, args := range [][]string{
		{"--prepare", dir, "--budget", "1"},
		{"--bundle", dir, "--out", t.TempDir(), "--budget", "21"},
		{"--bundle", dir, "--out", t.TempDir(), "--budget", "NaN"},
		{"--bundle", dir, "--out", t.TempDir()},
	} {
		if err := runAuditRegression(context.Background(), args, &bytes.Buffer{}); err == nil {
			t.Fatal("invalid CLI flags accepted", args)
		}
	}
}
