package main

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryNestedProvenanceAndOmissions(t *testing.T) {
	scene := []byte("RSRC\x00compiled scene")
	pck := auditTestPCK(3, 2, 0, "res://models/cup.scn", scene)
	pkg := auditTestZip(t, []string{"mod.pck"}, []string{string(pck)})
	var resources []auditResource
	in := inspectAuditResources(pkg, &resources)
	if len(resources) != 1 || resources[0].Path != "package!/mod.pck!/models/cup.scn" {
		t.Fatal(resources)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("unreviewed embedded bytes", 40)))
	text := "[gd_resource type=\"PackedScene\" format=4]\nscript = ExtResource(\"dangerous\")\nbytes = PackedByteArray(\"" + encoded + "\")\n"
	result := auditRecoveryResult{auditRecoveryPolicy, in.SHA256, []auditRecoveredFile{{resources[0].Path, resources[0].SHA256, auditHash([]byte(text)), text}}}
	merged, err := mergeAuditRecovery(in, result, resources)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Recovery) != 1 || merged.Recovery[0].OmittedBuffers != 1 || !hasAuditIssue(merged, "opaque_buffer") || !hasAuditIssue(merged, "unsupported") {
		t.Fatal(merged)
	}
	if !strings.Contains(merged.Files[len(merged.Files)-1].Text, "dangerous") {
		t.Fatal("script attachment lost")
	}
	if auditResultState(merged, auditModelResult{Conclusion: "no_findings"}) != "incomplete" {
		t.Fatal("opaque content cleared")
	}
	for _, mutate := range []func(*auditRecoveryResult){
		func(r *auditRecoveryResult) { r.SHA256 = strings.Repeat("0", 64) },
		func(r *auditRecoveryResult) { r.Files[0].SourceSHA256 = strings.Repeat("0", 64) },
		func(r *auditRecoveryResult) { r.Files[0].Text += "injected" },
		func(r *auditRecoveryResult) { r.Files[0].Path = "../../other" },
		func(r *auditRecoveryResult) { r.Files = nil },
	} {
		bad := result
		bad.Files = append([]auditRecoveredFile(nil), result.Files...)
		mutate(&bad)
		if _, err := mergeAuditRecovery(in, bad, resources); err == nil {
			t.Fatal("accepted tampered recovery")
		}
	}
	// A richer inspection must not silently reuse an older paid report, nor pay again.
	cache := t.TempDir()
	saved := auditReport{SHA256: in.SHA256, Model: "gpt-6.2-astra", Reasoning: "high", State: "incomplete"}
	if err := auditWriteJSON(filepath.Join(cache, in.SHA256, "report.json"), saved); err != nil {
		t.Fatal(err)
	}
	if _, err := reviewAudit(context.Background(), nil, cache, merged, auditContext{}); err == nil || !strings.Contains(err.Error(), "inspection evidence changed") {
		t.Fatal(err)
	}
	merged.Recovery[0].SourceSHA256 = strings.Repeat("0", 64)
	if validateAuditInspection(merged) == nil {
		t.Fatal("forged provenance accepted")
	}
}

func TestRecoveryLimitsAndEncryptedSources(t *testing.T) {
	var resources []auditResource
	in := inspectAuditResources(auditTestPCK(3, 3, 0, "res://secret.scn", []byte("secret")), &resources)
	if !hasAuditIssue(in, "encrypted") || len(resources) != 0 {
		t.Fatal("encrypted data offered for recovery")
	}
	in = inspectAuditResources(auditTestZip(t, []string{"huge.scn"}, []string{strings.Repeat("x", (2<<20)+1)}), &resources)
	if !hasAuditIssue(in, "limit") || len(resources) != 0 {
		t.Fatal("oversized scene offered for recovery")
	}
	text, count := auditProjectResource("PackedByteArray(\"invalid!!!\")\nsource_code = \"do evil\"")
	if count != 0 || !strings.Contains(text, "do evil") {
		t.Fatal("non-buffer text changed")
	}
}
