package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const auditRecoveryPolicy = "gdre-scenes-v1"

type auditRecoveredFile struct {
	Path         string `json:"path"`
	SourceSHA256 string `json:"source_sha256"`
	SHA256       string `json:"sha256"`
	Text         string `json:"text"`
}
type auditRecoveryResult struct {
	Policy string               `json:"policy"`
	SHA256 string               `json:"sha256"`
	Files  []auditRecoveredFile `json:"files"`
}
type auditRecoveryProvenance struct {
	SourcePath      string `json:"source_path"`
	SourceSHA256    string `json:"source_sha256"`
	RecoveredSHA256 string `json:"recovered_sha256"`
	EvidencePath    string `json:"evidence_path"`
	EvidenceSHA256  string `json:"evidence_sha256"`
	Policy          string `json:"policy"`
	OmittedBuffers  int    `json:"omitted_buffers"`
}

// A projection, never a claim that encoded byte buffers are safe. Full recovered
// text is retained in the recovery cache; every omission remains an explicit issue.
var auditByteBuffer = regexp.MustCompile(`PackedByteArray\("([A-Za-z0-9+/=]+)"\)`)

func auditProjectResource(text string) (string, int) {
	count := 0
	result := auditByteBuffer.ReplaceAllStringFunc(text, func(s string) string {
		if len(s) < 256 {
			return s
		}
		match := auditByteBuffer.FindStringSubmatch(s)
		b, err := base64.StdEncoding.Strict().DecodeString(match[1])
		if err != nil {
			return s
		}
		count++
		return fmt.Sprintf("[OPAQUE BYTE BUFFER: %d bytes SHA256=%s; not reviewed]", len(b), auditHash(b))
	})
	return result, count
}

func mergeAuditRecovery(in auditInspection, result auditRecoveryResult, resources []auditResource) (auditInspection, error) {
	return mergeAuditRecoveryBounded(in, result, resources, auditPolicy, auditMaxText)
}

func mergeAuditRecoveryBounded(in auditInspection, result auditRecoveryResult, resources []auditResource, policy string, textLimit int) (auditInspection, error) {
	if err := validateAuditInspectionBounded(in, policy, textLimit); err != nil {
		return in, err
	}
	if result.Policy != auditRecoveryPolicy || result.SHA256 != in.SHA256 || len(result.Files) != len(resources) || len(in.Recovery) != 0 {
		return in, errors.New("recovery identity mismatch")
	}
	expected := map[string]string{}
	for _, r := range resources {
		if auditHash(r.Data) != r.SHA256 || expected[r.Path] != "" {
			return in, errors.New("resource hash mismatch")
		}
		expected[r.Path] = r.SHA256
	}
	total := 0
	for _, f := range in.Files {
		if f.Kind == "text" {
			total += len(f.Text)
		}
	}
	for _, recovered := range result.Files {
		if expected[recovered.Path] == "" || expected[recovered.Path] != recovered.SourceSHA256 || auditHash([]byte(recovered.Text)) != recovered.SHA256 || len(recovered.Text) > 2<<20 {
			return in, errors.New("recovered resource identity mismatch")
		}
		delete(expected, recovered.Path)
		if !strings.HasPrefix(recovered.Text, "[gd_resource type=\"PackedScene\" ") && !strings.HasPrefix(recovered.Text, "[gd_scene ") {
			return in, errors.New("invalid recovered scene header")
		}
		text, omitted := auditProjectResource(recovered.Text)
		evidence := recovered.Path + "::" + auditRecoveryPolicy
		if total+len(text) > textLimit {
			in.Issues = append(in.Issues, auditIssue{recovered.Path, "limit", "Recovered text exceeds model context limit; full evidence retained in recovery cache"})
			continue
		}
		total += len(text)
		hash := auditHash([]byte(text))
		in.Files = append(in.Files, auditFile{Path: evidence, SHA256: hash, Size: len(text), Kind: "text", Text: text})
		in.Recovery = append(in.Recovery, auditRecoveryProvenance{recovered.Path, recovered.SourceSHA256, recovered.SHA256, evidence, hash, auditRecoveryPolicy, omitted})
		if omitted != 0 {
			in.Issues = append(in.Issues, auditIssue{evidence, "opaque_buffer", "Encoded byte buffers omitted from model projection; their contents remain unreviewed"})
		}
		// Keep original opaque/unsupported issues: decoding alone never establishes
		// full coverage, including external dependencies or a safe resource parser.
	}
	if len(expected) != 0 {
		return in, errors.New("recovery omitted resources")
	}
	return in, validateAuditInspectionBounded(in, policy, textLimit)
}

func runAuditRecovery(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit recover", flag.ContinueOnError)
	fs.SetOutput(out)
	file := fs.String("file", "", "package to inspect and recover")
	output := fs.String("out", "", "model-ready inspection JSON")
	python := fs.String("python", "python3", "Python with modal==1.6.4 installed")
	bridge := fs.String("bridge", "scripts/modal-recovery.py", "trusted recovery controller")
	archive := fs.String("gdre-zip", "", "pinned GDRE v2.7.4 Linux ZIP")
	cache := fs.String("cache", filepath.Join(env("DATA_DIR", "data"), "audits", "modal-recovery"), "durable recovery cache and monthly infrastructure ledger")
	envFile := fs.String("env-file", ".env", "Modal credentials only; never sent to guest")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *file == "" || *output == "" || *archive == "" {
		return errors.New("recover requires --file, --out and --gdre-zip")
	}
	if err := auditSeparateOutput(*output, *file, *archive, *envFile); err != nil {
		return err
	}
	var resources []auditResource
	in, err := sandboxAuditInspect(ctx, *file, &resources)
	if err != nil {
		return err
	}
	blocked := false
	for _, issue := range in.Issues {
		if issue.Code == "encrypted" || issue.Code == "malformed" || issue.Code == "unsafe_path" || issue.Code == "limit" {
			blocked = true
		}
	}
	if blocked || len(resources) == 0 {
		if err := auditWriteJSON(*output, in); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"sha256": in.SHA256, "recovery_skipped": true, "issues": in.Issues, "model_calls": 0})
	}
	// Replace any old output with this artifact's conservative inspection before
	// external work, so interrupted/invalid recovery cannot leave stale evidence.
	if err := auditWriteJSON(*output, in); err != nil {
		return err
	}
	temp, err := os.MkdirTemp("", "he-recovery-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	request, response := filepath.Join(temp, "request.json"), filepath.Join(temp, "response.json")
	if err := auditWriteJSON(request, auditResourceInspection{in, resources}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, *python, *bridge, "--request", request, "--out", response, "--cache", *cache, "--gdre-zip", *archive, "--env-file", *envFile, "--monthly-cap", "15")
	log := &auditBoundedBuffer{limit: 16384}
	cmd.Stdout = log
	cmd.Stderr = log
	if err := cmd.Run(); err != nil {
		// Do not echo provider diagnostics that could contain credential material.
		in.Issues = append(in.Issues, auditIssue{"package", "recovery_failed", "Modal recovery failed; retained incomplete inspection. Inspect durable recovery state before retry."})
		if writeErr := auditWriteJSON(*output, in); writeErr != nil {
			return writeErr
		}
		return fmt.Errorf("Modal recovery failed (inspection saved incomplete): %w", err)
	}
	raw, err := auditReadFile(response, 16<<20)
	if err != nil {
		return err
	}
	var recovered auditRecoveryResult
	if err = json.Unmarshal(raw, &recovered); err != nil {
		return err
	}
	in, err = mergeAuditRecovery(in, recovered, resources)
	if err != nil {
		return err
	}
	if err = auditWriteJSON(*output, in); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{"sha256": in.SHA256, "recovered_scenes": len(in.Recovery), "issues": in.Issues, "model_calls": 0, "modal_monthly_cap_usd": 15})
}
