package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditSizingLargeSourceExactRanges(t *testing.T) {
	source := strings.Repeat("var example = \"quoted \\\" text\" # inert fixture\r\n", 6000)
	p := sizeAuditBytes([]byte(source))
	if !p.SourcePlanComplete || p.UniqueTextBytes != len(source) || len(p.Chunks) < 2 || len(p.Issues) != 0 || p.ModelCalls != 0 || p.ModalJobs != 0 {
		t.Fatalf("bad size summary: bytes=%d chunks=%d issues=%v", p.UniqueTextBytes, len(p.Chunks), p.Issues)
	}
	lines := strings.SplitAfter(source, "\n")
	next, total := 1, 0
	for _, c := range p.Chunks {
		if c.StartLine != next || c.EndLine < c.StartLine || c.WireBytes > auditSizeChunkWire {
			t.Fatalf("invalid chunk: %+v", c)
		}
		part := strings.Join(lines[c.StartLine-1:c.EndLine], "")
		if c.Hash != auditHash([]byte(part)) || c.Bytes != len(part) || c.FileHash != auditHash([]byte(source)) {
			t.Fatal("chunk identity mismatch")
		}
		total += c.Bytes
		next = c.EndLine + 1
	}
	if total != len(source) || next != 6001 {
		t.Fatal("lost source bytes or lines")
	}
	b, _ := json.Marshal(p)
	if bytes.Contains(b, []byte("inert fixture")) {
		t.Fatal("source leaked into plan")
	}
	// The normal production inspection still refuses this oversized input.
	in := inspectAuditBytes([]byte(source))
	if len(in.Issues) == 0 || in.Files[0].Text != "" {
		t.Fatal("sizing changed paid inspection limits")
	}
}

func TestAuditSizingAliasesOpaqueAndEncrypted(t *testing.T) {
	source := "extends Node\n# inert fixture\n"
	b := auditTestZip(t, []string{"a.gd", "b.gd", "native.dll", "secret.gde"}, []string{source, source, "\x00\x01", "GDEC\x00"})
	p := sizeAuditBytes(b)
	if p.TextFiles != 2 || p.UniqueTextBytes != len(source) || p.DuplicateTextBytes != len(source) || len(p.Chunks) != 1 {
		t.Fatal("aliases not deduplicated")
	}
	codes := map[string]bool{}
	for _, i := range p.Issues {
		codes[i.Code] = true
	}
	if !codes["encrypted"] || !codes["unsupported"] {
		t.Fatalf("missing blockers: %v", p.Issues)
	}
}

func TestAuditSizingGiantLineAndEmptyFile(t *testing.T) {
	p := sizeAuditBytes([]byte(strings.Repeat("x", auditSizeChunkWire)))
	if p.SourcePlanComplete || len(p.Issues) != 1 || p.Issues[0].Code != "sizing_limit" || len(p.Chunks) != 0 {
		t.Fatal("giant line silently split")
	}
	p = sizeAuditBytes(nil)
	if len(p.Chunks) != 1 || p.Chunks[0].Bytes != 0 || p.Chunks[0].StartLine != 1 {
		t.Fatal("empty file lost")
	}
}

func TestAuditSizingRefusesInputOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "package.gd")
	if err := os.WriteFile(path, []byte("inert"), 0600); err != nil {
		t.Fatal(err)
	}
	err := runAudit(context.Background(), []string{"size", "--file", path, "--out", path}, new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "replace an input") {
		t.Fatalf("overwrite accepted: %v", err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "inert" {
		t.Fatal("input changed")
	}
}
