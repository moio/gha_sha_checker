// Package reporter formats and prints scan findings.
package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/smoioli/gha_sha_checker/internal/checker"
)

// Format is the output format requested by the user.
type Format string

const (
	// FormatText is the human-readable default output.
	FormatText Format = "text"
	// FormatJSON is the machine-readable JSON output.
	FormatJSON Format = "json"
)

// Report writes findings to w in the specified format and returns a summary.
func Report(w io.Writer, findings []checker.Finding, format Format) error {
	switch format {
	case FormatJSON:
		return reportJSON(w, findings)
	default:
		return reportText(w, findings)
	}
}

// jsonFinding is the JSON representation of a single finding.
type jsonFinding struct {
	Severity     string   `json:"severity"`
	Kind         string   `json:"kind"`
	Repo         string   `json:"repo"`
	WorkflowFile string   `json:"workflow_file"`
	Line         int      `json:"line"`
	ActionOwner  string   `json:"action_owner"`
	ActionRepo   string   `json:"action_repo"`
	Ref          string   `json:"ref"`
	ActualTags   []string `json:"actual_tags,omitempty"`
	Message      string   `json:"message"`
}

// jsonOutput is the top-level JSON envelope.
type jsonOutput struct {
	Findings []jsonFinding `json:"findings"`
	Summary  jsonSummary   `json:"summary"`
}

type jsonSummary struct {
	Warnings int `json:"warnings"`
	Errors   int `json:"errors"`
	Total    int `json:"total"`
}

func reportJSON(w io.Writer, findings []checker.Finding) error {
	out := jsonOutput{
		Findings: make([]jsonFinding, 0, len(findings)),
	}
	for _, f := range findings {
		out.Findings = append(out.Findings, jsonFinding{
			Severity:     f.Severity.String(),
			Kind:         string(f.Kind),
			Repo:         f.Repo,
			WorkflowFile: f.WorkflowFile,
			Line:         f.Line,
			ActionOwner:  f.ActionOwner,
			ActionRepo:   f.ActionRepo,
			Ref:          f.Ref,
			ActualTags:   f.ActualTags,
			Message:      f.Message,
		})
		switch f.Severity {
		case checker.SeverityWarning:
			out.Summary.Warnings++
		case checker.SeverityError:
			out.Summary.Errors++
		}
	}
	out.Summary.Total = out.Summary.Warnings + out.Summary.Errors

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("reporter: JSON encode: %w", err)
	}
	return nil
}

func reportText(w io.Writer, findings []checker.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}

	currentRepo := ""
	warnings, errs := 0, 0

	for _, f := range findings {
		if f.Repo != currentRepo {
			currentRepo = f.Repo
			if _, err := fmt.Fprintf(w, "\nRepo: %s\n", currentRepo); err != nil {
				return err
			}
		}

		level := f.Severity.String()
		tag := level
		if f.Kind == checker.KindOrphanedCommit {
			tag = "CRITICAL"
		}
		if _, err := fmt.Fprintf(w, "  [%s] %s:%d  %s",
			tag, f.WorkflowFile, f.Line, f.Message); err != nil {
			return err
		}
		if f.Kind == checker.KindTagNotFound {
			if len(f.ActualTags) > 0 {
				if _, err := fmt.Fprintf(w, " (SHA is tagged as: %s)", strings.Join(f.ActualTags, ", ")); err != nil {
					return err
				}
			} else {
				if _, err := fmt.Fprint(w, " (SHA has no known tags)"); err != nil {
					return err
				}
			}
		}
		if _, err := fmt.Fprintln(w); err != nil {
			return err
		}

		switch f.Severity {
		case checker.SeverityWarning:
			warnings++
		case checker.SeverityError:
			errs++
		}
	}

	_, err := fmt.Fprintf(w, "\nSummary: %d warning(s), %d error(s)\n", warnings, errs)
	return err
}

// Summary returns counts of warnings and errors in the findings slice.
func Summary(findings []checker.Finding) (warnings, errors int) {
	for _, f := range findings {
		switch f.Severity {
		case checker.SeverityWarning:
			warnings++
		case checker.SeverityError:
			errors++
		}
	}
	return
}
