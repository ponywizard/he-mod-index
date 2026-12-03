package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Attached only by the local pipeline, after fetching the bytes for this check.
type auditClamScan struct {
	Status       string `json:"status"`
	Engine       string `json:"engine,omitempty"`
	DailyVersion string `json:"daily_version,omitempty"`
	Signature    string `json:"signature,omitempty"`
}

func (s *auditClamScan) noDetection() bool {
	return s != nil && s.Status == "no_detection" && s.Engine != "" && s.DailyVersion != "" && s.Signature == ""
}

var (
	clamDatabase = regexp.MustCompile(`^(main|daily|bytecode)(\.(cvd|cld)|-[0-9]+\.(cvd|cld)\.sign)$`)
	clamVersion  = regexp.MustCompile(`^ClamAV ([0-9][a-zA-Z0-9._+-]{0,39})/([1-9][0-9]{0,9})/[^\r\n]+$`)
	clamMatch    = regexp.MustCompile(`^stdin: ([A-Za-z0-9][A-Za-z0-9._-]{0,159}) FOUND$`)
)

func sandboxClamScan(ctx context.Context, data []byte) (auditClamScan, error) {
	if len(data) > auditMaxPackage {
		return auditClamScan{}, errors.New("ClamAV input exceeds download limit")
	}
	dir := env("AUDIT_CLAMAV_DB", "/var/lib/clamav")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return auditClamScan{}, err
	}
	args := []string{"--as=3221225472", "--cpu=120", "--nofile=128", "--core=0", "--", "/usr/bin/bwrap",
		"--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
		"--ro-bind", "/usr/bin/clamscan", "/clamscan", "--ro-bind", "/bin/sh", "/sh",
		"--ro-bind", "/usr/lib", "/usr/lib", "--ro-bind", "/lib", "/lib",
		"--ro-bind-try", "/usr/lib64", "/usr/lib64", "--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
		"--ro-bind-try", "/etc/clamav/certs/clamav.crt", "/etc/clamav/certs/clamav.crt",
		"--ro-bind-try", "/etc/certs/clamav.crt", "/etc/certs/clamav.crt",
		"--proc", "/proc", "--dev", "/dev", "--size", "536870912", "--tmpfs", "/tmp", "--chdir", "/"}
	// Pin each database inode for both --version and the scan. FreshClam can
	// replace files concurrently. Its config, credentials and state stay outside.
	found := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		match := clamDatabase.FindStringSubmatch(name)
		if match == nil || !entry.Type().IsRegular() {
			continue
		}
		if match[3] != "" {
			found[match[1]] = true
		}
		args = append(args, "--ro-bind", filepath.Join(dir, name), "/db/"+name)
	}
	if !found["main"] || !found["daily"] || !found["bytecode"] {
		return auditClamScan{}, errors.New("FreshClam main, daily and bytecode databases are required")
	}
	// Allow any single member the source inspector could cover. The outer
	// deadline also covers engine startup, avoiding a silent scan-time cutoff.
	args = append(args, "--remount-ro", "/", "/sh", "-c",
		`/clamscan --database=/db --version && exec /clamscan "$@"`, "scan",
		"--database=/db", "--official-db-only", "--fail-if-cvd-older-than=7", "--no-summary", "--stdout",
		"--tempdir=/tmp", fmt.Sprint("--max-filesize=", auditMaxExpanded), fmt.Sprint("--max-scansize=", auditMaxPackage+auditMaxExpanded),
		"--max-scantime=0", "--alert-exceeds-max", "-")
	// Fresh signature loads can spend several minutes waiting on swap on
	// the single-core production VPS. prlimit bounds actual CPU separately.
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/prlimit", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.Stdin = bytes.NewReader(data)
	stdout, stderr := &auditBoundedBuffer{limit: 8192}, &auditBoundedBuffer{limit: 8192}
	// Hide the embedded buffer's ReadFrom so os/exec copies through bounded Write.
	cmd.Stdout, cmd.Stderr = struct{ io.Writer }{stdout}, struct{ io.Writer }{stderr}
	err = cmd.Run()
	if ctx.Err() != nil {
		return auditClamScan{}, ctx.Err()
	}
	code := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 1 {
			return auditClamScan{}, fmt.Errorf("isolated ClamAV: %w (%q %q)", err, stderr.String(), stdout.String())
		}
		code = 1
	}
	return parseClamScan(code, stdout.String(), stderr.String())
}

func parseClamScan(code int, output, diagnostics string) (auditClamScan, error) {
	version, result, ok := strings.Cut(strings.TrimSpace(output), "\n")
	v := clamVersion.FindStringSubmatch(version)
	if !ok || v == nil {
		return auditClamScan{}, errors.New("missing ClamAV engine or daily database version")
	}
	s := auditClamScan{Engine: v[1], DailyVersion: v[2]}
	match := clamMatch.FindStringSubmatch(result)
	switch {
	case code == 0 && result == "stdin: OK" && diagnostics == "":
		s.Status = "no_detection"
	case code == 1 && match != nil:
		s.Signature = match[1]
		s.Status = "detected"
		if strings.HasPrefix(s.Signature, "Heuristics.Limits.Exceeded") {
			s.Status = "limit"
		}
	default:
		return auditClamScan{}, fmt.Errorf("inconclusive ClamAV output (%q %q)", result, diagnostics)
	}
	return s, nil
}
