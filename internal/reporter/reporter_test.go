package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/smoioli/gha_sha_checker/internal/checker"
)

func sampleFindings() []checker.Finding {
	return []checker.Finding{
		{
			Severity:     checker.SeverityWarning,
			Kind:         checker.KindTagOnly,
			Repo:         "owner/repo",
			WorkflowFile: "ci.yml",
			Line:         10,
			ActionOwner:  "actions",
			ActionRepo:   "checkout",
			Ref:          "v4",
			Message:      "action actions/checkout is pinned to tag \"v4\" instead of a SHA",
		},
		{
			Severity:     checker.SeverityError,
			Kind:         checker.KindOrphanedCommit,
			Repo:         "owner/repo",
			WorkflowFile: "ci.yml",
			Line:         20,
			ActionOwner:  "actions",
			ActionRepo:   "setup-go",
			Ref:          "aaaa000000000000000000000000000000000001",
			Message:      "action actions/setup-go: orphaned commit",
		},
	}
}

func TestReportText_Findings(t *testing.T) {
	var buf bytes.Buffer
	if err := Report(&buf, sampleFindings(), FormatText); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "owner/repo") {
		t.Error("expected repo name in output")
	}
	if !strings.Contains(out, "[warning]") {
		t.Error("expected [warning] in output")
	}
	if !strings.Contains(out, "[error]") {
		t.Error("expected [error] in output")
	}
	if !strings.Contains(out, "ci.yml:10") {
		t.Error("expected ci.yml:10 in output")
	}
	if !strings.Contains(out, "ci.yml:20") {
		t.Error("expected ci.yml:20 in output")
	}
	if !strings.Contains(out, "1 warning(s), 1 error(s)") {
		t.Errorf("expected summary line in output; got:\n%s", out)
	}
}

func TestReportText_NoFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := Report(&buf, nil, FormatText); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "No findings") {
		t.Errorf("expected 'No findings' in output; got: %q", out)
	}
}

func TestReportJSON_Structure(t *testing.T) {
	var buf bytes.Buffer
	if err := Report(&buf, sampleFindings(), FormatJSON); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var out jsonOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("JSON decode error: %v\noutput: %s", err, buf.String())
	}

	if len(out.Findings) != 2 {
		t.Errorf("expected 2 findings, got %d", len(out.Findings))
	}
	if out.Summary.Warnings != 1 {
		t.Errorf("expected 1 warning, got %d", out.Summary.Warnings)
	}
	if out.Summary.Errors != 1 {
		t.Errorf("expected 1 error, got %d", out.Summary.Errors)
	}
	if out.Summary.Total != 2 {
		t.Errorf("expected total=2, got %d", out.Summary.Total)
	}
}

func TestReportJSON_FindingFields(t *testing.T) {
	findings := []checker.Finding{
		{
			Severity:     checker.SeverityError,
			Kind:         checker.KindVersionMismatch,
			Repo:         "org/project",
			WorkflowFile: "deploy.yml",
			Line:         42,
			ActionOwner:  "aquasecurity",
			ActionRepo:   "setup-trivy",
			Ref:          "bbbb000000000000000000000000000000000002",
			Message:      "version mismatch",
		},
	}

	var buf bytes.Buffer
	if err := Report(&buf, findings, FormatJSON); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var out jsonOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("JSON decode error: %v", err)
	}

	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(out.Findings))
	}
	f := out.Findings[0]
	if f.Severity != "error" {
		t.Errorf("Severity: got %q, want %q", f.Severity, "error")
	}
	if f.Kind != string(checker.KindVersionMismatch) {
		t.Errorf("Kind: got %q, want %q", f.Kind, checker.KindVersionMismatch)
	}
	if f.Repo != "org/project" {
		t.Errorf("Repo: got %q, want %q", f.Repo, "org/project")
	}
	if f.Line != 42 {
		t.Errorf("Line: got %d, want 42", f.Line)
	}
}

func TestReportJSON_NoFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := Report(&buf, nil, FormatJSON); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var out jsonOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("JSON decode error: %v", err)
	}

	if len(out.Findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(out.Findings))
	}
	if out.Summary.Total != 0 {
		t.Errorf("expected total=0, got %d", out.Summary.Total)
	}
}

func TestSummary(t *testing.T) {
	w, e := Summary(sampleFindings())
	if w != 1 {
		t.Errorf("warnings: got %d, want 1", w)
	}
	if e != 1 {
		t.Errorf("errors: got %d, want 1", e)
	}
}

func TestSummary_Empty(t *testing.T) {
	w, e := Summary(nil)
	if w != 0 || e != 0 {
		t.Errorf("expected (0,0), got (%d,%d)", w, e)
	}
}

// TestReportJSON_ActualTags verifies that actual_tags is populated in JSON
// output for KindTagNotFound findings.
func TestReportJSON_ActualTags(t *testing.T) {
	findings := []checker.Finding{
		{
			Severity:     checker.SeverityError,
			Kind:         checker.KindTagNotFound,
			Repo:         "org/project",
			WorkflowFile: "ci.yml",
			Line:         15,
			ActionOwner:  "actions",
			ActionRepo:   "checkout",
			Ref:          "aaaa000000000000000000000000000000000001",
			ActualTags:   []string{"v4.1.1", "v4.1.0"},
			Message:      `action actions/checkout: version tag "v4" not found in repo; SHA is tagged as v4.1.1, v4.1.0`,
		},
	}

	var buf bytes.Buffer
	if err := Report(&buf, findings, FormatJSON); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var out jsonOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("JSON decode error: %v\noutput: %s", err, buf.String())
	}

	if len(out.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(out.Findings))
	}
	f := out.Findings[0]
	if f.Kind != string(checker.KindTagNotFound) {
		t.Errorf("Kind: got %q, want %q", f.Kind, checker.KindTagNotFound)
	}
	if len(f.ActualTags) != 2 {
		t.Fatalf("ActualTags: expected 2, got %d: %v", len(f.ActualTags), f.ActualTags)
	}
	if f.ActualTags[0] != "v4.1.1" || f.ActualTags[1] != "v4.1.0" {
		t.Errorf("ActualTags: got %v, want [v4.1.1 v4.1.0]", f.ActualTags)
	}
}

// TestReportText_ActualTags verifies that actual_tags are appended to the text
// output line for KindTagNotFound findings.
func TestReportText_ActualTags(t *testing.T) {
	findings := []checker.Finding{
		{
			Severity:     checker.SeverityError,
			Kind:         checker.KindTagNotFound,
			Repo:         "org/project",
			WorkflowFile: "ci.yml",
			Line:         15,
			ActionOwner:  "actions",
			ActionRepo:   "checkout",
			Ref:          "aaaa000000000000000000000000000000000001",
			ActualTags:   []string{"v4.1.1", "v4.1.0"},
			Message:      `action actions/checkout: version tag "v4" not found in repo; SHA is tagged as v4.1.1, v4.1.0`,
		},
	}

	var buf bytes.Buffer
	if err := Report(&buf, findings, FormatText); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "SHA is tagged as: v4.1.1, v4.1.0") {
		t.Errorf("expected '(SHA is tagged as: v4.1.1, v4.1.0)' in output; got:\n%s", out)
	}
}
