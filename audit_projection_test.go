package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditJSONBufferEvidence(t *testing.T) {
	numbers := strings.Repeat("[1,-2e3,4.5],", 12000) + "[0]"
	source := `{"vertices":[` + numbers + `],"tracks":[{"resource":"res://track.gd","value":"[0,1]"}],"step":true}`
	b := auditTestPCK(2, 0, 0, "mod/data.json", []byte(source))
	in := inspectAuditBytes(b)
	if err := validateAuditInspection(in); err != nil {
		t.Fatal(err)
	}
	if len(in.Files) != 3 || len(in.Issues) != 1 || in.Issues[0].Code != "opaque_buffer" {
		t.Fatalf("unexpected inspection: %d files, %+v", len(in.Files), in.Issues)
	}
	original, view := in.Files[1], in.Files[2]
	if original.Kind != "projected_source" || original.SHA256 != auditHash([]byte(source)) || len(original.Omitted) != 1 || view.Path != original.Path+auditDataView || view.SHA256 != auditHash([]byte(view.Text)) {
		t.Fatal("missing source or evidence identity")
	}
	r := original.Omitted[0]
	if source[r.Start:r.End] != numbers || r.SHA256 != auditHash([]byte(numbers)) || view.Text != strings.Replace(source, numbers, `"[omitted buffer]"`, 1) {
		t.Fatal("omission not bound to the original numeric range")
	}
	if auditResultState(in, auditModelResult{Conclusion: "no_findings"}) != "incomplete" {
		t.Fatal("omissions incorrectly eligible for complete review")
	}
	in.Issues = nil
	if validateAuditInspection(in) == nil {
		t.Fatal("accepted omission without coverage issue")
	}
	in.Issues = []auditIssue{{Path: original.Path, Code: "opaque_buffer"}}
	in.Files[1].Omitted[0].End = original.Size + 1
	if validateAuditInspection(in) == nil {
		t.Fatal("accepted invalid range")
	}
}

func TestAuditSceneBufferEvidence(t *testing.T) {
	payload := strings.Repeat("QUJD", 34000)
	numbers := strings.Repeat("0.5,-2,", 200) + "0"
	fake := "PackedFloat32Array(" + numbers + ")"
	retained := "# " + fake + "\n; " + fake + "\nscript/source = \"call(\\\"example\\\") " + fake + "\"\nscript = ExtResource(\"code\")\n"
	bad := "bad = PackedByteArray(\"" + payload[:2048] + "%\")\n"
	mixed := "mixed = PackedFloat32Array(" + numbers + ",ExtResource(\"other\"))\n"
	src := "[gd_scene format=3]\n" + retained + bad + mixed + "mesh = PackedByteArray(\"" + payload + "\")\nvalues = " + fake + "\n"
	b := auditTestPCK(2, 0, 0, "scene.tscn", []byte(src))
	in := inspectAuditBytes(b)
	if err := validateAuditInspection(in); err != nil {
		t.Fatal(err)
	}
	if len(in.Files) != 3 {
		t.Fatal("missing scene view")
	}
	f, view := in.Files[1], in.Files[2]
	if len(f.Omitted) != 2 || src[f.Omitted[0].Start:f.Omitted[0].End] != payload || src[f.Omitted[1].Start:f.Omitted[1].End] != numbers {
		t.Fatal("incorrect scene ranges")
	}
	if !strings.Contains(view.Text, retained+bad+mixed) || !strings.HasSuffix(view.Text, "mesh = PackedByteArray(\"[omitted buffer]\")\nvalues = PackedFloat32Array([omitted buffer])\n") {
		t.Fatal("changed script, comment, invalid buffer or resource reference")
	}
	if got := auditSceneRanges([]byte("[other]\n" + src)); len(got) > 0 {
		t.Fatal("projected an unrecognized scene")
	}
}

func TestAuditReflowOnlyAndOrdinarySource(t *testing.T) {
	// Commas and escaped quotes inside names cannot be used as line breaks.
	source := `{"names":[` + strings.Repeat(`"bone,\"a",`, 9200) + `"end"]}`
	b := auditTestPCK(2, 0, 0, "tracks.json", []byte(source))
	single := inspectAuditBytes(b)
	if len(single.Files) != 2 || single.Files[1].Text != source || len(single.Issues) != 0 {
		t.Fatal("changed source that fits the ordinary review")
	}
	in := inspectAuditBounded(b, nil, auditMultiPolicy, auditMultiMaxText)
	if len(in.Files) != 3 || len(in.Issues) != 0 || len(in.Files[1].Omitted) != 0 {
		t.Fatal("reflow lost coverage")
	}
	view := in.Files[2]
	if !strings.Contains(view.Text, "\n") || strings.ReplaceAll(view.Text, "\n", "") != source || !json.Valid([]byte(view.Text)) {
		t.Fatal("reflow changed a JSON token")
	}
	p, err := buildAuditMultiPlan(in, auditContext{})
	if err != nil || len(p.Passes) == 0 || len(p.Chunks) < 2 {
		t.Fatal("reflow could not be planned", err)
	}
	sizing := sizeAuditBytes(b)
	if !sizing.SourcePlanComplete || len(sizing.Chunks) != len(p.Chunks) || sizing.Chunks[0].FileHash != view.SHA256 {
		t.Fatal("sizing diverged from the worker")
	}
	invalid := bytes.Replace([]byte(source), []byte("]}"), []byte(",]}"), 1)
	malformed := inspectAuditBounded(auditTestPCK(2, 0, 0, "bad.json", invalid), nil, auditMultiPolicy, auditMultiMaxText)
	if len(malformed.Files) != 2 || malformed.Files[1].Text != string(invalid) {
		t.Fatal("projected invalid JSON")
	}
}
