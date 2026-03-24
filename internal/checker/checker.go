// Package checker orchestrates security checks on GitHub Actions references.
package checker

import (
	"fmt"
	"sort"
	"sync"

	"github.com/smoioli/gha_sha_checker/internal/github"
	"github.com/smoioli/gha_sha_checker/internal/parser"
)

// Severity represents the level of a finding.
type Severity int

const (
	// SeverityWarning is used for issues that are not directly exploitable but
	// represent security best-practice violations (e.g. pinned to a tag, not a SHA).
	SeverityWarning Severity = iota
	// SeverityError is used for findings that indicate a likely compromise or
	// mismatch (version tag mismatch, orphaned commit).
	SeverityError
)

func (s Severity) String() string {
	switch s {
	case SeverityWarning:
		return "warning"
	case SeverityError:
		return "error"
	default:
		return "unknown"
	}
}

// FindingKind describes the specific type of security issue found.
type FindingKind string

const (
	// KindTagOnly means the action is pinned to a version tag without a SHA.
	KindTagOnly FindingKind = "tag_only"
	// KindVersionMismatch means the SHA does not match the annotated version tag.
	KindVersionMismatch FindingKind = "version_mismatch"
	// KindOrphanedCommit means the SHA is not reachable from any branch or tag.
	KindOrphanedCommit FindingKind = "orphaned_commit"
)

// Finding is a single security issue discovered for one action reference.
type Finding struct {
	Severity     Severity
	Kind         FindingKind
	Repo         string // the repo being scanned (owner/repo)
	WorkflowFile string
	Line         int
	ActionOwner  string
	ActionRepo   string
	Ref          string
	Message      string
}

// GitHubClient is the interface the checker uses to call the GitHub API.
// Using an interface allows easy mocking in tests.
type GitHubClient interface {
	ListWorkflowFiles(owner, repo string) ([]string, error)
	FetchWorkflowFile(owner, repo, filename string) ([]byte, error)
	ResolveTagToCommitSHA(owner, repo, tag string) (string, error)
	IsCommitReachable(owner, repo, sha string) (bool, error)
}

// Checker scans GitHub repositories for action security violations.
type Checker struct {
	client  GitHubClient
	workers int
}

// New creates a Checker with the given GitHub client. workers controls the
// maximum number of concurrent goroutines used for API calls. If workers <= 0
// a sensible default (5) is used.
func New(client GitHubClient, workers int) *Checker {
	if workers <= 0 {
		workers = 5
	}
	return &Checker{
		client:  client,
		workers: workers,
	}
}

// ScanRepo scans a single repository (owner/repo format) and returns all
// findings sorted by workflow file then line number.
func (c *Checker) ScanRepo(ownerRepo string) ([]Finding, error) {
	owner, repo, err := splitOwnerRepo(ownerRepo)
	if err != nil {
		return nil, err
	}

	files, err := c.client.ListWorkflowFiles(owner, repo)
	if err != nil {
		if github.IsNotFound(err) {
			// No .github/workflows directory — not an error, just no findings.
			return nil, nil
		}
		return nil, fmt.Errorf("scan %s: list workflow files: %w", ownerRepo, err)
	}

	type result struct {
		findings []Finding
		err      error
	}

	jobs := make(chan string, len(files))
	results := make(chan result, len(files))

	// Launch workers.
	var wg sync.WaitGroup
	for i := 0; i < c.workers && i < len(files); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for filename := range jobs {
				findings, err := c.scanWorkflowFile(owner, repo, filename)
				results <- result{findings: findings, err: err}
			}
		}()
	}

	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	// Wait for all workers in a separate goroutine so we can drain results.
	go func() {
		wg.Wait()
		close(results)
	}()

	var allFindings []Finding
	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		allFindings = append(allFindings, r.findings...)
	}
	if firstErr != nil {
		return allFindings, firstErr
	}

	sort.Slice(allFindings, func(i, j int) bool {
		if allFindings[i].WorkflowFile != allFindings[j].WorkflowFile {
			return allFindings[i].WorkflowFile < allFindings[j].WorkflowFile
		}
		return allFindings[i].Line < allFindings[j].Line
	})

	return allFindings, nil
}

// ScanRepos scans multiple repositories concurrently and returns all findings
// sorted by repo → workflow file → line.
func (c *Checker) ScanRepos(repos []string) ([]Finding, error) {
	type result struct {
		repo     string
		findings []Finding
		err      error
	}

	jobs := make(chan string, len(repos))
	results := make(chan result, len(repos))

	var wg sync.WaitGroup
	for i := 0; i < c.workers && i < len(repos); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range jobs {
				findings, err := c.ScanRepo(r)
				results <- result{repo: r, findings: findings, err: err}
			}
		}()
	}

	for _, r := range repos {
		jobs <- r
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var allFindings []Finding
	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		allFindings = append(allFindings, r.findings...)
	}

	sort.Slice(allFindings, func(i, j int) bool {
		if allFindings[i].Repo != allFindings[j].Repo {
			return allFindings[i].Repo < allFindings[j].Repo
		}
		if allFindings[i].WorkflowFile != allFindings[j].WorkflowFile {
			return allFindings[i].WorkflowFile < allFindings[j].WorkflowFile
		}
		return allFindings[i].Line < allFindings[j].Line
	})

	return allFindings, firstErr
}

// scanWorkflowFile fetches, parses, and checks a single workflow file.
func (c *Checker) scanWorkflowFile(owner, repo, filename string) ([]Finding, error) {
	ownerRepo := owner + "/" + repo

	content, err := c.client.FetchWorkflowFile(owner, repo, filename)
	if err != nil {
		return nil, fmt.Errorf("fetch workflow %s/%s: %w", ownerRepo, filename, err)
	}

	refs, err := parser.Parse(filename, content)
	if err != nil {
		return nil, fmt.Errorf("parse workflow %s/%s: %w", ownerRepo, filename, err)
	}

	// Check each ref — use bounded concurrency within this file too.
	type refResult struct {
		findings []Finding
		err      error
	}
	jobs := make(chan parser.ActionRef, len(refs))
	results := make(chan refResult, len(refs))

	var wg sync.WaitGroup
	workers := c.workers
	if workers > len(refs) {
		workers = len(refs)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ref := range jobs {
				findings, err := c.checkRef(ownerRepo, ref)
				results <- refResult{findings: findings, err: err}
			}
		}()
	}

	for _, ref := range refs {
		jobs <- ref
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	var allFindings []Finding
	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		allFindings = append(allFindings, r.findings...)
	}
	return allFindings, firstErr
}

// checkRef runs the three checks on a single action reference.
func (c *Checker) checkRef(ownerRepo string, ref parser.ActionRef) ([]Finding, error) {
	var findings []Finding

	switch ref.RefType {
	case parser.RefTypeTag, parser.RefTypeBranch:
		// Warning: not pinned to a SHA.
		findings = append(findings, Finding{
			Severity:     SeverityWarning,
			Kind:         KindTagOnly,
			Repo:         ownerRepo,
			WorkflowFile: ref.WorkflowFile,
			Line:         ref.Line,
			ActionOwner:  ref.Owner,
			ActionRepo:   ref.Repo,
			Ref:          ref.Ref,
			Message: fmt.Sprintf(
				"action %s/%s is pinned to %s %q instead of a SHA — consider using a full commit SHA",
				ref.Owner, ref.Repo, ref.RefType, ref.Ref,
			),
		})
		return findings, nil

	case parser.RefTypeSHA:
		// Check 1: version comment mismatch.
		if ref.VersionComment != "" {
			tagSHA, err := c.client.ResolveTagToCommitSHA(ref.Owner, ref.Repo, ref.VersionComment)
			if err != nil {
				if !github.IsNotFound(err) {
					return nil, fmt.Errorf("resolve tag %s/%s@%s: %w", ref.Owner, ref.Repo, ref.VersionComment, err)
				}
				// Tag not found — treat as mismatch (can't verify).
				findings = append(findings, Finding{
					Severity:     SeverityError,
					Kind:         KindVersionMismatch,
					Repo:         ownerRepo,
					WorkflowFile: ref.WorkflowFile,
					Line:         ref.Line,
					ActionOwner:  ref.Owner,
					ActionRepo:   ref.Repo,
					Ref:          ref.Ref,
					Message: fmt.Sprintf(
						"action %s/%s: version comment %q tag not found in repository",
						ref.Owner, ref.Repo, ref.VersionComment,
					),
				})
			} else if tagSHA != ref.Ref {
				findings = append(findings, Finding{
					Severity:     SeverityError,
					Kind:         KindVersionMismatch,
					Repo:         ownerRepo,
					WorkflowFile: ref.WorkflowFile,
					Line:         ref.Line,
					ActionOwner:  ref.Owner,
					ActionRepo:   ref.Repo,
					Ref:          ref.Ref,
					Message: fmt.Sprintf(
						"action %s/%s: SHA %s does not match version comment %q (tag resolves to %s)",
						ref.Owner, ref.Repo, ref.Ref, ref.VersionComment, tagSHA,
					),
				})
			}
		}

		// Check 2: orphaned commit.
		reachable, err := c.client.IsCommitReachable(ref.Owner, ref.Repo, ref.Ref)
		if err != nil {
			return nil, fmt.Errorf("check reachability %s/%s@%s: %w", ref.Owner, ref.Repo, ref.Ref, err)
		}
		if !reachable {
			findings = append(findings, Finding{
				Severity:     SeverityError,
				Kind:         KindOrphanedCommit,
				Repo:         ownerRepo,
				WorkflowFile: ref.WorkflowFile,
				Line:         ref.Line,
				ActionOwner:  ref.Owner,
				ActionRepo:   ref.Repo,
				Ref:          ref.Ref,
				Message: fmt.Sprintf(
					"action %s/%s@%s: commit is not reachable from any branch or tag — possible supply-chain attack",
					ref.Owner, ref.Repo, ref.Ref,
				),
			})
		}
	}

	return findings, nil
}

// splitOwnerRepo splits "owner/repo" into two parts.
func splitOwnerRepo(ownerRepo string) (owner, repo string, err error) {
	idx := -1
	for i, ch := range ownerRepo {
		if ch == '/' {
			idx = i
			break
		}
	}
	if idx == -1 || idx == 0 || idx == len(ownerRepo)-1 {
		return "", "", fmt.Errorf("invalid repo format %q: expected owner/repo", ownerRepo)
	}
	return ownerRepo[:idx], ownerRepo[idx+1:], nil
}
