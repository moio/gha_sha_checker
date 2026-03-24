// Package parser extracts GitHub Actions references from workflow YAML files.
package parser

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// RefType classifies an action reference.
type RefType int

const (
	// RefTypeSHA indicates a 40-character hex commit SHA.
	RefTypeSHA RefType = iota
	// RefTypeTag indicates a version tag (e.g. v4, v1.2.3).
	RefTypeTag
	// RefTypeBranch indicates a branch name (e.g. main, master).
	RefTypeBranch
)

func (r RefType) String() string {
	switch r {
	case RefTypeSHA:
		return "sha"
	case RefTypeTag:
		return "tag"
	case RefTypeBranch:
		return "branch"
	default:
		return "unknown"
	}
}

// ActionRef represents a single `uses:` directive found in a workflow.
type ActionRef struct {
	// Owner is the GitHub organisation or user owning the action repo.
	Owner string
	// Repo is the action repository name.
	Repo string
	// Ref is the raw ref string after the '@' (SHA, tag, or branch).
	Ref string
	// RefType classifies Ref.
	RefType RefType
	// VersionComment is the optional inline version hint extracted from a
	// trailing comment, e.g. `# v4` in `uses: actions/checkout@SHA # v4`.
	VersionComment string
	// Line is the 1-based line number of the `uses:` directive.
	Line int
	// WorkflowFile is the filename (not the full path) of the workflow.
	WorkflowFile string
}

var (
	shaRE = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	tagRE = regexp.MustCompile(`^v\d`)
)

// classifyRef returns the RefType for a raw ref string.
func classifyRef(ref string) RefType {
	if shaRE.MatchString(ref) {
		return RefTypeSHA
	}
	if tagRE.MatchString(ref) {
		return RefTypeTag
	}
	return RefTypeBranch
}

// Parse parses the raw YAML content of a single GitHub Actions workflow file
// and returns all action references found within it.
//
// workflowFile should be the filename (e.g. "ci.yml") used to populate
// ActionRef.WorkflowFile.
func Parse(workflowFile string, content []byte) ([]ActionRef, error) {
	// We need line numbers, so we walk the raw YAML node tree instead of
	// unmarshalling into the typed struct directly.
	var root yaml.Node
	if err := yaml.Unmarshal(content, &root); err != nil {
		return nil, fmt.Errorf("parse %s: %w", workflowFile, err)
	}

	if root.Kind == 0 {
		// Empty document.
		return nil, nil
	}

	// yaml.Unmarshal wraps the document in a Document node.
	doc := &root
	if doc.Kind == yaml.DocumentNode && len(doc.Content) > 0 {
		doc = doc.Content[0]
	}

	refs, err := extractRefs(doc, workflowFile, content)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", workflowFile, err)
	}
	return refs, nil
}

// extractRefs walks the YAML node tree looking for `uses:` keys inside steps.
func extractRefs(node *yaml.Node, workflowFile string, raw []byte) ([]ActionRef, error) {
	var refs []ActionRef

	// We look for the pattern: jobs → <job-name> → steps → items with `uses` key.
	// Walk the top-level mapping to find "jobs".
	if node.Kind != yaml.MappingNode {
		return nil, nil
	}

	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		val := node.Content[i+1]
		if key.Value != "jobs" {
			continue
		}
		// val is the jobs mapping: job-name → job-object
		if val.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(val.Content); j += 2 {
			jobVal := val.Content[j+1]
			jobRefs, err := extractJobRefs(jobVal, workflowFile, raw)
			if err != nil {
				return nil, err
			}
			refs = append(refs, jobRefs...)
		}
	}
	return refs, nil
}

// extractJobRefs extracts refs from a single job node.
func extractJobRefs(jobNode *yaml.Node, workflowFile string, raw []byte) ([]ActionRef, error) {
	if jobNode.Kind != yaml.MappingNode {
		return nil, nil
	}

	var refs []ActionRef
	lines := strings.Split(string(raw), "\n")

	for i := 0; i+1 < len(jobNode.Content); i += 2 {
		key := jobNode.Content[i]
		val := jobNode.Content[i+1]
		if key.Value != "steps" {
			continue
		}
		// val is a sequence of step mappings
		if val.Kind != yaml.SequenceNode {
			continue
		}
		for _, stepNode := range val.Content {
			if stepNode.Kind != yaml.MappingNode {
				continue
			}
			stepRefs := extractStepRefs(stepNode, workflowFile, lines)
			refs = append(refs, stepRefs...)
		}
	}
	return refs, nil
}

// extractStepRefs extracts the `uses:` ref from a single step node, if any.
func extractStepRefs(stepNode *yaml.Node, workflowFile string, lines []string) []ActionRef {
	for i := 0; i+1 < len(stepNode.Content); i += 2 {
		key := stepNode.Content[i]
		val := stepNode.Content[i+1]
		if key.Value != "uses" {
			continue
		}

		uses := strings.TrimSpace(val.Value)
		if uses == "" {
			continue
		}

		// Skip local actions (e.g. ./my-action) and reusable workflows.
		if strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, ".github/") {
			continue
		}

		ref, ok := parseUses(uses, val.Line, workflowFile, lines)
		if !ok {
			continue
		}
		return []ActionRef{ref}
	}
	return nil
}

// parseUses converts a raw `uses:` string and its source line into an ActionRef.
// The lines slice is used to extract inline comments.
func parseUses(uses string, lineNum int, workflowFile string, lines []string) (ActionRef, bool) {
	// Extract inline comment from the source line for version hints like `# v4`.
	versionComment := extractVersionComment(lineNum, lines)

	// Strip any inline comment appended directly to the uses value (unusual but
	// possible if the YAML parser doesn't strip it).
	if idx := strings.Index(uses, " #"); idx != -1 {
		uses = strings.TrimSpace(uses[:idx])
	}

	// Expected format: owner/repo@ref  (optionally owner/repo/sub@ref)
	atIdx := strings.LastIndex(uses, "@")
	if atIdx == -1 {
		// No ref — treat whole thing as missing ref, skip.
		return ActionRef{}, false
	}

	ownerRepo := uses[:atIdx]
	ref := uses[atIdx+1:]

	parts := strings.SplitN(ownerRepo, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ActionRef{}, false
	}

	// Only keep the first two path segments (owner/repo) — sub-paths like
	// actions/checkout/.github/workflows/... are reusable workflows and we
	// handle them by stripping the sub-path for the owner/repo identification
	// but recording the full ref.
	repoParts := strings.SplitN(parts[1], "/", 2)
	repoName := repoParts[0]

	return ActionRef{
		Owner:          parts[0],
		Repo:           repoName,
		Ref:            ref,
		RefType:        classifyRef(ref),
		VersionComment: versionComment,
		Line:           lineNum,
		WorkflowFile:   workflowFile,
	}, true
}

// extractVersionComment looks at the raw source line (1-based lineNum) for a
// trailing comment that looks like a version tag, e.g. `# v4` or `# v1.2.3`.
func extractVersionComment(lineNum int, lines []string) string {
	if lineNum < 1 || lineNum > len(lines) {
		return ""
	}
	line := lines[lineNum-1]
	hashIdx := strings.Index(line, "#")
	if hashIdx == -1 {
		return ""
	}
	comment := strings.TrimSpace(line[hashIdx+1:])
	// Accept any comment that starts with 'v' followed by a digit, or is a
	// plain semantic-version-like string.
	if tagRE.MatchString(comment) {
		return comment
	}
	// Also accept things like "v4.1.1" that may have trailing words.
	fields := strings.Fields(comment)
	if len(fields) > 0 && tagRE.MatchString(fields[0]) {
		return fields[0]
	}
	return ""
}
