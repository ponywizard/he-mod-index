package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Offsets are half-open byte ranges in the exact original member. Citations
// target the separately hashed evidence view, whose line numbers can differ.
const auditDataView = "::data-view-v1"
const auditRangeLimit = 1024
const auditBufferMin = 1024

type auditByteRange struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	SHA256 string `json:"sha256"`
}

func auditQuotedEnd(b []byte, start int) int {
	for i := start + 1; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case b[start]:
			return i + 1
		}
	}
	return len(b)
}

// JSON syntax has already been validated. A string, object or literal anywhere
// in an array disqualifies that array, while independent numeric children qualify.
func auditJSONRanges(b []byte) []auditByteRange {
	type opening struct{ offset, prior int }
	var stack []opening
	var ranges []auditByteRange
	disqualified := -1
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"':
			disqualified = i
			i = auditQuotedEnd(b, i) - 1
		case '{', '}', 't', 'f', 'n':
			disqualified = i
		case '[':
			stack = append(stack, opening{i, len(ranges)})
		case ']':
			last := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if last.offset > disqualified && i-last.offset-1 >= auditBufferMin {
				ranges = append(ranges[:last.prior], auditByteRange{Start: last.offset + 1, End: i})
			}
		}
		if len(ranges) > auditRangeLimit {
			return nil
		}
	}
	return ranges
}

func auditIdentifier(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c >= 128
}

func auditPackedNumbers(b []byte) bool {
	for len(b) > 0 {
		item, rest, more := bytes.Cut(b, []byte(","))
		item = bytes.TrimSpace(item)
		// The caller restricts the alphabet to numeric syntax, commas and whitespace.
		if len(item) == 0 || !json.Valid(item) {
			return false
		}
		if !more {
			return true
		}
		b = rest
	}
	return false
}

func auditSceneRanges(b []byte) []auditByteRange {
	if !bytes.HasPrefix(b, []byte("[gd_scene ")) && !bytes.HasPrefix(b, []byte("[gd_resource type=\"PackedScene\" ")) {
		return nil
	}
	var ranges []auditByteRange
	for i := 0; i < len(b); {
		switch b[i] {
		case '"', '\'':
			i = auditQuotedEnd(b, i)
			continue
		case ';', '#':
			end := bytes.IndexByte(b[i:], '\n')
			if end < 0 {
				return ranges
			}
			i += end + 1
			continue
		}
		if !auditIdentifier(b[i]) {
			i++
			continue
		}
		start := i
		for i < len(b) && auditIdentifier(b[i]) {
			i++
		}
		if i >= len(b) || b[i] != '(' {
			continue
		}
		name := string(b[start:i])
		switch name {
		case "PackedByteArray", "PackedFloat32Array", "PackedFloat64Array", "PackedInt32Array", "PackedInt64Array", "PackedVector2Array", "PackedVector3Array", "PackedVector4Array", "PackedColorArray":
		default:
			continue
		}
		start = i + 1
		end := start
		if name == "PackedByteArray" && start < len(b) && b[start] == '"' {
			end = auditQuotedEnd(b, start)
			if end >= len(b) || b[end] != ')' {
				continue
			}
			start++
			end--
			payload := b[start:end]
			if len(payload) < auditBufferMin || bytes.ContainsAny(payload, "\r\n") {
				continue
			}
			if _, err := io.Copy(io.Discard, base64.NewDecoder(base64.StdEncoding.Strict(), bytes.NewReader(payload))); err != nil {
				continue
			}
			i = end + 2
		} else {
			// Stop at the first nonnumeric token, including nested constructors.
			for end < len(b) && bytes.IndexByte([]byte("0123456789.eE-+, \t\r\n"), b[end]) >= 0 {
				end++
			}
			if end >= len(b) || b[end] != ')' || end-start < auditBufferMin || !auditPackedNumbers(b[start:end]) {
				continue
			}
			i = end + 1
		}
		ranges = append(ranges, auditByteRange{Start: start, End: end})
		if len(ranges) > auditRangeLimit {
			return nil
		}
	}
	return ranges
}

// Insert line breaks only at JSON separators outside strings. This preserves
// every original token in mixed animation tracks that cannot be elided.
func auditWrapJSON(b []byte) []byte {
	var out bytes.Buffer
	start, line := 0, 0
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '"':
			i = auditQuotedEnd(b, i) - 1
		case '\n':
			line = i + 1
		case ',':
			if i-line >= 1024 {
				out.Write(b[start : i+1])
				out.WriteByte('\n')
				start, line = i+1, i+1
			}
		}
	}
	if start == 0 {
		return b
	}
	out.Write(b[start:])
	return out.Bytes()
}

func (s *auditInspector) projectData(f auditFile, b []byte, ext string) bool {
	if (ext != ".json" && ext != ".tscn") || len(b) < 32<<10 || len(s.Files)+2 > auditMaxFiles || len(f.Path)+len(auditDataView) > 4096 {
		return false
	}
	// Keep an ordinary single-pass review byte-for-byte when the original fits.
	if s.sizing == nil && s.Policy == auditPolicy && (s.textBytes+len(b) <= s.textLimit || s.textHashes[f.SHA256] != "") {
		return false
	}
	var ranges []auditByteRange
	marker := "[omitted buffer]"
	switch ext {
	case ".json":
		if !json.Valid(b) {
			return false
		}
		ranges = auditJSONRanges(b)
		marker = `"[omitted buffer]"`
	case ".tscn":
		ranges = auditSceneRanges(b)
	}
	if len(ranges) > 0 && (s.omittedRanges+len(ranges) > auditRangeLimit || len(s.Issues) >= auditMaxFiles) {
		return false
	}
	size := len(b)
	for _, r := range ranges {
		size -= r.End - r.Start - len(marker)
	}
	if size > auditMultiMaxText {
		return false
	}
	view := b
	if len(ranges) > 0 {
		var out bytes.Buffer
		out.Grow(size)
		start := 0
		for i, r := range ranges {
			out.Write(b[start:r.Start])
			out.WriteString(marker)
			ranges[i].SHA256 = auditHash(b[r.Start:r.End])
			start = r.End
		}
		out.Write(b[start:])
		view = out.Bytes()
	}
	if ext == ".json" {
		for line := range bytes.SplitSeq(view, []byte("\n")) {
			if len(line) >= 32<<10 {
				view = auditWrapJSON(view)
				break
			}
		}
	}
	if len(ranges) == 0 && len(view) == len(b) {
		return false
	}
	evidence := auditFile{Path: f.Path + auditDataView, Size: len(view), SHA256: auditHash(view)}
	if s.sizing == nil && s.textHashes[evidence.SHA256] == "" && s.textBytes+len(view) > s.textLimit {
		return false
	}
	s.inspectText(&evidence, view)
	f.Kind, f.Omitted = "projected_source", ranges
	s.Files = append(s.Files, f, evidence)
	s.omittedRanges += len(ranges)
	if len(ranges) > 0 {
		s.issue(f.Path, "opaque_buffer", "The evidence view marks omitted numeric or encoded buffers. Their original bytes remain unassessed.")
	}
	return true
}

// Include this guidance only in requests that actually contain projected files.
// Existing paid plans and their input fingerprints must remain reproducible.
func (in auditInspection) describeDataViews(input map[string]any) map[string]any {
	for _, f := range in.Files {
		if f.Kind == "projected_source" {
			input["data_views"] = "A ::data-view-v1 path identifies a separately hashed evidence view. Cite lines in that view. [omitted buffer] is an inspector placeholder. Original byte offsets and hashes are in the member’s omitted_ranges. Those bytes remain unassessed."
			break
		}
	}
	return input
}

func validateAuditProjections(in auditInspection, files map[string]auditFile) error {
	opaque := map[string]bool{}
	for _, issue := range in.Issues {
		if issue.Code == "opaque_buffer" {
			opaque[issue.Path] = true
		}
	}
	total := 0
	for _, f := range in.Files {
		if strings.HasSuffix(f.Path, auditDataView) {
			if files[strings.TrimSuffix(f.Path, auditDataView)].Kind != "projected_source" {
				return errors.New("orphan projected evidence")
			}
		}
		if f.Kind != "projected_source" {
			if len(f.Omitted) > 0 {
				return errors.New("unexpected omitted ranges")
			}
			continue
		}
		view := files[f.Path+auditDataView]
		if (view.Kind != "text" && view.Kind != "text_alias") || (len(f.Omitted) > 0 && !opaque[f.Path]) {
			return errors.New("invalid projected evidence")
		}
		total += len(f.Omitted)
		if total > auditRangeLimit {
			return errors.New("too many omitted ranges")
		}
		end := 0
		for _, r := range f.Omitted {
			if r.Start < end || r.End <= r.Start || r.End > f.Size || len(r.SHA256) != 64 {
				return errors.New("invalid omitted range")
			}
			if _, err := hex.DecodeString(r.SHA256); err != nil {
				return err
			}
			end = r.End
		}
	}
	return nil
}
