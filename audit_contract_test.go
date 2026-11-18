package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditLineContractBindsIDsAndExactNumberedQuotes(t *testing.T) {
	in := inspectAuditBytes([]byte("extends Node\r\n# example\r\n"))
	c := auditContext{Listing: modInput{Name: "Operator name", ShortDescription: "Keep this"}}
	contract, err := newAuditContract(in, c, "xhigh", 24000)
	if err != nil {
		t.Fatal(err)
	}
	sources := contract.Input["sources"].([]auditSourceReference)
	if sources[0].NumberedText != "1 | extends Node\n2 | # example\n3 | " {
		t.Fatal(sources[0])
	}
	original := auditTestResult(in, c)
	wire := auditWireResult{Conclusion: "findings", Summary: "Example", Reviewed: []string{"f1"}, Metadata: original.Metadata, Findings: []auditFinding{{Severity: "low", Category: "vulnerability", Title: "Example", Detail: "Test only", Evidence: []auditEvidence{{Path: "f1", Line: 2, Quote: "# example"}}}}}
	result, err := contract.normalize(wire)
	if err != nil {
		t.Fatal(err)
	}
	if err = validateAuditSecurity(in, c, result); err != nil {
		t.Fatal(err)
	}
	if result.Reviewed[0].SHA256 != in.Files[0].SHA256 || result.Findings[0].Evidence[0].Path != in.Files[0].Path {
		t.Fatal("IDs not bound to original evidence")
	}
	result.Findings[0].Evidence[0].Line = 1
	if validateAuditSecurity(in, c, result) == nil {
		t.Fatal("wrong line accepted")
	}
	wire.Reviewed = []string{"unknown"}
	if _, err = contract.normalize(wire); err == nil {
		t.Fatal("unknown file accepted")
	}
}

func TestAuditLineContractHTTPAndInvalidMetadataPreserveSecurity(t *testing.T) {
	a := testApp(t)
	in := inspectAuditBytes([]byte("extends Node\n"))
	c := auditContext{Listing: modInput{Name: "Operator title", ShortDescription: "Description"}}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body struct {
			Input string         `json:"input"`
			Text  map[string]any `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		var input map[string]any
		if err := json.Unmarshal([]byte(body.Input), &input); err != nil {
			t.Error(err)
			return
		}
		if input["contract"] != auditLineContract || !strings.Contains(body.Input, "1 | extends Node") {
			t.Error("missing contract/numbered text")
		}
		output := auditWireResult{Conclusion: "no_findings", Summary: "No findings", Reviewed: []string{"f1"}, Findings: []auditFinding{}, Metadata: auditMetadata{Name: strings.Repeat("x", 101), ShortDescription: "bad proposal"}}
		b, _ := json.Marshal(output)
		json.NewEncoder(w).Encode(map[string]any{"status": "completed", "output": []any{map[string]any{"content": []any{map[string]any{"type": "output_text", "text": string(b)}}}}, "usage": map[string]int{"input_tokens": 100, "output_tokens": 100}})
	}))
	defer server.Close()
	client := &modelClient{app: a, model: "gpt-6.2-sol", reasoning: "xhigh", maxOutput: 24000, auditLineIDs: true, budget: 20e6, client: server.Client(), endpoint: server.URL}
	cache := t.TempDir()
	for i := 0; i < 2; i++ {
		r, err := reviewAudit(context.Background(), client, cache, in, c)
		if err != nil || r.State != "no_findings" || r.MetadataError == "" || r.Result == nil || calls != 1 {
			t.Fatal(r, err, calls)
		}
		verified, err := revalidateAudit(in, r, r.Result)
		if err != nil || verified.MetadataError == "" || verified.State != "no_findings" {
			t.Fatal(verified, err)
		}
	}
	if _, err := os.Stat(filepath.Join(cache, in.SHA256, "model-wire-output.json")); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverAuditEditorialKeepsPaidFilesAndRejectsInvalidSecurity(t *testing.T) {
	in := inspectAuditBytes([]byte("extends Node\n"))
	c := auditContext{Listing: modInput{Name: "Operator title", ShortDescription: "Keep it"}}
	r := pipelineTestReport(in, c)
	r.Usage = &modelUsage{ID: 123}
	r.Error = "invalid metadata proposal"
	r.State = "incomplete"
	result := *r.Result
	result.Metadata.Name = strings.Repeat("x", 101)
	r.Result = nil
	dir := t.TempDir()
	if err := auditWriteJSON(filepath.Join(dir, "report.json"), r); err != nil {
		t.Fatal(err)
	}
	if err := auditWriteJSON(filepath.Join(dir, "model-output.json"), result); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	verified, ok := recoverAuditEditorial(dir, in, r)
	if !ok || verified.State != "no_findings" || verified.MetadataError == "" {
		t.Fatal(verified, ok)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "report.json"))
	if string(before) != string(after) {
		t.Fatal("rewrote original paid report")
	}
	result.Reviewed[0].SHA256 = strings.Repeat("0", 64)
	if err := auditWriteJSON(filepath.Join(dir, "model-output.json"), result); err != nil {
		t.Fatal(err)
	}
	if _, ok := recoverAuditEditorial(dir, in, r); ok {
		t.Fatal("invalid coverage recovered")
	}
}

func TestAuditInvalidMetadataCannotEditListing(t *testing.T) {
	a, _, m, _, deps := pipelineFixture(t)
	deps.Review = func(ctx context.Context, in auditInspection, c auditContext) (auditReport, error) {
		r := pipelineTestReport(in, c)
		r.Result.Metadata.Name = strings.Repeat("x", 101)
		r.MetadataError = "invalid metadata proposal"
		return r, nil
	}
	if err := a.processAuditJob(context.Background(), pipelineNext(t, a), deps); err != nil {
		t.Fatal(err)
	}
	got, err := a.readMod(m.ID, 0)
	if err != nil || got.Name != m.Name {
		t.Fatal("bad editorial applied", got, err)
	}
	jobs, _ := a.readAuditJobs(m.ID)
	if len(jobs) != 1 || jobs[0].State != "done" {
		t.Fatal("valid security report discarded", jobs)
	}
}
