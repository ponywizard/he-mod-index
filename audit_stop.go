package main

import "strings"

// Only these worker-owned descriptions cross the publication boundary. Stored
// provider errors and validation diagnostics can contain private paths or IDs.
const auditMultiTextLimit = "multi-pass text exceeds inspection limit"

var auditStopMessages = map[string]string{
	"source_coverage":        "The model’s review did not account for every required source exactly once.",
	"citation_invalid":       "An evidence citation could not be verified against the supplied source.",
	"response_invalid":       "The model returned a report that failed format or consistency checks.",
	"provider_incomplete":    "The model request ended without a complete response.",
	"source_line_limit":      "A source line is too large to fit in a review pass.",
	"source_request_limit":   "A source chunk and its review context exceed the request size limit.",
	"review_request_limit":   "The review input exceeds the size limit for a model request.",
	"plan_pass_limit":        "The package requires more source passes than the worker permits.",
	"plan_allowance":         "The review plan exceeds the automatic allowance for one download.",
	"shared_budget":          "The shared review budget cannot cover the required reservation.",
	"inspection_text_limit":  "The package’s readable text exceeds the inspector’s coverage limit.",
	"inspection_bound":       "A package inspection limit prevented the worker from building a review plan.",
	"package_invalid":        "The inspector could not verify the package structure.",
	"scene_recovery_failed":  "Scene recovery stopped before the review plan could be completed.",
	"attempt_held":           "A previous review attempt is recorded. Automatic retry is on hold.",
	"no_readable_source":     "The inspector found no readable source to review.",
	"saved_evidence_invalid": "The worker could not verify the saved review evidence.",
	"multipass_stopped":      "The multi-pass review stopped before it produced a validated report.",
}

func auditStopCode(detail, fallback string) string {
	var code string
	switch detail {
	case "invalid review coverage", "review omitted text files", "review omitted source IDs", "unknown or repeated review source ID", "unknown or duplicate chunk coverage", "flow notes omit a source chunk":
		code = "source_coverage"
	case "invalid finding citation", "unknown evidence source ID", "evidence outside supplied chunk", "final evidence not present in supplied excerpts", "quote does not match original chunk line":
		code = "citation_invalid"
	case "invalid model JSON", "invalid finding", "review too verbose", "inconsistent review conclusion", "invalid multi-pass result bounds or coverage", "invalid flow note", "invalid multi-pass finding", "inconsistent multi-pass conclusion", auditMultiOverflowError:
		code = "response_invalid"
	case "model response incomplete", "model declined this input":
		code = "provider_incomplete"
	case "source cannot be split on bounded original lines; no paid plan created":
		code = "source_line_limit"
	case (&modelInputLimitError{}).Error():
		code = "review_request_limit"
	case "whole plan exceeds pilot allowance; no model reservation made", "saved plan exceeds pilot allowance":
		code = "plan_allowance"
	case "multi-pass plan exceeds cumulative budget", "insufficient shared budget to reserve the whole multi-pass plan":
		code = "shared_budget"
	case auditMultiTextLimit:
		code = "inspection_text_limit"
	case "multi-pass preflight blocked: limit", "recovery blocked: limit":
		code = "inspection_bound"
	case "no readable source", "No readable source files":
		code = "no_readable_source"
	case "multi-pass preflight blocked: malformed", "multi-pass preflight blocked: unsafe_path", "multi-pass preflight blocked: duplicate_path", "recovery blocked: malformed", "recovery blocked: unsafe_path", "recovery blocked: duplicate_path":
		code = "package_invalid"
	default:
		switch {
		case strings.HasPrefix(detail, "invalid finding citation: "), strings.HasPrefix(detail, "finding quote does not match source line: "):
			code = "citation_invalid"
		case strings.HasPrefix(detail, "source chunk plus context exceeds request limit: "):
			code = "source_request_limit"
		case strings.HasPrefix(detail, "plan needs ") && strings.Contains(detail, " source passes; pilot limit is "):
			code = "plan_pass_limit"
		case strings.HasPrefix(detail, "ingestion API budget exhausted: "):
			code = "shared_budget"
		case strings.HasPrefix(detail, "artifact already attempted;"), strings.HasPrefix(detail, "existing or unwritable durable attempt;"), strings.HasPrefix(detail, "terminal report is missing a saved pass;"):
			code = "attempt_held"
		case strings.HasPrefix(detail, "OpenAI request failed: "), strings.HasPrefix(detail, "OpenAI returned HTTP "):
			code = "provider_incomplete"
		case strings.HasPrefix(detail, "Modal recovery failed;"):
			code = "scene_recovery_failed"
		}
	}
	if code == "" {
		return fallback
	}
	return code
}
