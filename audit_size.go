package main

// This is a no-cost inventory planner, not a security review. Source remains
// inside the existing networkless inspector; only sizes, hashes and ranges leave.
import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

const auditSizePolicy = "source-sizing-v1"
const auditSizeChunkWire = 90000
const auditSizeMaxChunks = 4096

type auditSizeChunk struct {
	Path      string `json:"path"`
	FileHash  string `json:"file_sha256"`
	Hash      string `json:"chunk_sha256"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Bytes     int    `json:"bytes"`
	WireBytes int    `json:"estimated_wire_bytes"`
}

type auditSizePlan struct {
	Policy             string           `json:"policy"`
	SHA256             string           `json:"sha256"`
	PackageBytes       int              `json:"package_bytes"`
	Files              int              `json:"files"`
	TextFiles          int              `json:"text_files"`
	UniqueTextBytes    int              `json:"unique_text_bytes"`
	DuplicateTextBytes int              `json:"duplicate_text_bytes"`
	Chunks             []auditSizeChunk `json:"chunks"`
	Issues             []auditIssue     `json:"issues"`
	SourcePasses       int              `json:"estimated_source_passes"`
	SourcePlanComplete bool             `json:"source_plan_complete"`
	PlanningOnly       bool             `json:"planning_only"`
	ModelCalls         int              `json:"model_calls"`
	ModalJobs          int              `json:"modal_jobs"`
	seen               map[string]bool
}

func sizeAuditBytes(b []byte) auditSizePlan {
	p := auditSizePlan{Policy: auditSizePolicy, SHA256: auditHash(b), PackageBytes: len(b), PlanningOnly: true, SourcePlanComplete: true, Chunks: []auditSizeChunk{}, Issues: []auditIssue{}, seen: map[string]bool{}}
	s := auditInspector{auditInspection: auditInspection{Policy: auditPolicy}, sizing: &p}
	if len(b) > auditMaxPackage {
		s.issue("package", "limit", "Package exceeds 64 MiB")
	} else {
		s.visit("package", b, 0)
	}
	p.Files = len(s.Files)
	p.Issues = append(p.Issues, s.Issues...)
	// Even when all visible text fits, structural limits may hide more files.
	for _, issue := range p.Issues {
		if issue.Code == "limit" || issue.Code == "malformed" || issue.Code == "encrypted" {
			p.SourcePlanComplete = false
		}
	}
	sort.Slice(p.Chunks, func(i, j int) bool {
		if p.Chunks[i].Path != p.Chunks[j].Path {
			return p.Chunks[i].Path < p.Chunks[j].Path
		}
		return p.Chunks[i].StartLine < p.Chunks[j].StartLine
	})
	// A source-only packing estimate, allowing at most 32 references per pass.
	// Context, inventory and cross-file synthesis must be sized by the eventual
	// runner before reserving spend. Recovered scenes are deliberately excluded.
	used, count := 0, 0
	for _, c := range p.Chunks {
		if count == 0 || used+c.WireBytes > auditSizeChunkWire || count == 32 {
			p.SourcePasses++
			used, count = 0, 0
		}
		used += c.WireBytes
		count++
	}
	return p
}

func (p *auditSizePlan) issue(path, detail string) {
	p.SourcePlanComplete = false
	if len(p.Issues) < auditMaxFiles {
		p.Issues = append(p.Issues, auditIssue{path, "sizing_limit", detail})
	}
}

func (p *auditSizePlan) addText(f auditFile, b []byte) {
	p.TextFiles++
	if p.seen[f.SHA256] {
		p.DuplicateTextBytes += len(b)
		return
	}
	p.seen[f.SHA256] = true
	p.UniqueTextBytes += len(b)
	// Include a bounded per-reference allowance for the path and hashes, after
	// the two JSON encodings used by Responses. This is an estimate, not a bill.
	pathJSON, _ := json.Marshal(f.Path)
	pathWire, _ := json.Marshal(string(pathJSON))
	overhead := len(pathWire) + 512
	start, startLine, line, wire := 0, 1, 1, overhead
	appendChunk := func(end, endLine int) {
		if len(p.Chunks) >= auditSizeMaxChunks {
			p.issue(f.Path, "Chunk count exceeds sizing limit")
			return
		}
		p.Chunks = append(p.Chunks, auditSizeChunk{f.Path, f.SHA256, auditHash(b[start:end]), startLine, endLine, end - start, wire})
	}
	for offset := 0; offset < len(b); line++ {
		n := bytes.IndexByte(b[offset:], '\n')
		end := len(b)
		if n >= 0 {
			end = offset + n + 1
		}
		// Keep original CRLF bytes and global line numbers in the plan. Quoting
		// each line separately slightly overestimates a combined JSON string.
		numbered := fmt.Sprintf("%d | %s", line, b[offset:end])
		encoded, _ := json.Marshal(numbered)
		escaped, _ := json.Marshal(string(encoded))
		if overhead+len(escaped) > auditSizeChunkWire {
			p.issue(f.Path, fmt.Sprintf("Line %d exceeds source-pass allowance; file cannot be planned completely", line))
			// Never skip a giant line and present the remaining file as covered.
			return
		}
		if wire+len(escaped) > auditSizeChunkWire && offset > start {
			appendChunk(offset, line-1)
			start, startLine, wire = offset, line, overhead
		}
		wire += len(escaped)
		offset = end
	}
	endLine := line - 1
	if endLine == 0 {
		endLine = 1
	}
	appendChunk(len(b), endLine)
}

func sandboxAuditSize(ctx context.Context, file string) (auditSizePlan, error) {
	var p auditSizePlan
	b, hash, size, err := sandboxAuditOutput(ctx, file, "size")
	if err != nil {
		return p, err
	}
	if err = json.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if p.Policy != auditSizePolicy || p.SHA256 != hash || p.PackageBytes != size || !p.PlanningOnly || p.ModelCalls != 0 || p.ModalJobs != 0 || len(p.Chunks) > auditSizeMaxChunks || p.Files > auditMaxFiles {
		return p, errors.New("invalid sizing worker output")
	}
	return p, nil
}
