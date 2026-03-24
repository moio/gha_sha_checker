// Package checker orchestrates security checks on GitHub Actions references.
package checker

import (
	"fmt"
	"io"
	"sort"
	"strings"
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
	// KindVersionMismatch means the SHA does not match the annotated version tag
	// (the tag exists in the repo but resolves to a different commit).
	KindVersionMismatch FindingKind = "version_mismatch"
	// KindTagNotFound means the version comment tag does not exist in the action
	// repo at all. ActualTags on the Finding lists what tags the SHA does have,
	// which helps distinguish a stale comment from a suspicious substitution.
	KindTagNotFound FindingKind = "tag_not_found"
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
	// ActualTags holds the tag names that point to Ref in the action's repo.
	// Populated for KindTagNotFound findings so callers can see whether the SHA
	// is legitimately tagged under a different name (stale comment) or has no
	// tags at all (potentially suspicious).
	ActualTags []string
	Message    string
}

// GitHubClient is the interface the checker uses to call the GitHub API.
// Using an interface allows easy mocking in tests.
type GitHubClient interface {
	// ListWorkflowFiles returns YAML filenames under .github/workflows/.
	// When ref is non-empty the listing is fetched at that git ref instead of
	// the repository's default branch.
	ListWorkflowFiles(owner, repo, ref string) ([]string, error)
	// FetchWorkflowFile returns the decoded content of a workflow file.
	// When ref is non-empty the file is fetched at that git ref.
	FetchWorkflowFile(owner, repo, filename, ref string) ([]byte, error)
	ResolveTagToCommitSHA(owner, repo, tag string) (string, error)
	IsCommitReachable(owner, repo, sha string) (bool, error)
	// FindTagsForCommit returns tag names in the action repo that point to sha.
	FindTagsForCommit(owner, repo, sha string) ([]string, error)
}

// RepoSpec identifies a repository to scan, optionally pinned to a specific
// git ref (branch, tag, or SHA). When Ref is empty the repository's default
// branch is used.
type RepoSpec struct {
	FullName string // "owner/repo"
	Ref      string // optional git ref, e.g. "v2.11.0", "main", ""
}

// String returns "owner/repo" or "owner/repo@ref" when a ref is set.
func (r RepoSpec) String() string {
	if r.Ref == "" {
		return r.FullName
	}
	return r.FullName + "@" + r.Ref
}

// ParseRepoSpec parses a string of the form "owner/repo" or "owner/repo@ref"
// into a RepoSpec. The ref portion is optional.
func ParseRepoSpec(s string) RepoSpec {
	if idx := strings.LastIndex(s, "@"); idx > 0 {
		return RepoSpec{FullName: s[:idx], Ref: s[idx+1:]}
	}
	return RepoSpec{FullName: s}
}

// Checker scans GitHub repositories for action security violations.
type Checker struct {
	client  GitHubClient
	workers int
	logger  io.Writer
	logMu   sync.Mutex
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

// SetLogger sets a writer for real-time progress output. Each action reference
// checked produces one log line with an emoji indicating the result:
//
//	✅  clean (reachable SHA, version matches)
//	⚠️   pinned to a tag or branch instead of a SHA
//	❌  SHA/tag mismatch or tag not found
//	🚨  orphaned commit — likely supply-chain compromise
//
// Pass nil to disable logging (the default).
func (c *Checker) SetLogger(w io.Writer) *Checker {
	c.logger = w
	return c
}

// logLine writes a single line atomically so concurrent goroutines don't
// interleave their output.
func (c *Checker) logLine(line string) {
	if c.logger == nil {
		return
	}
	c.logMu.Lock()
	_, _ = fmt.Fprintln(c.logger, line)
	c.logMu.Unlock()
}

// logRef emits a single log line for a checked action reference. If findings
// is empty the reference is clean (✅). Otherwise each finding gets its own
// ⚠️/❌ line, all written atomically as one block.
func (c *Checker) logRef(ref parser.ActionRef, findings []Finding) {
	if c.logger == nil {
		return
	}

	action := ref.Owner + "/" + ref.Repo + "@" + shortSHA(ref.Ref)
	if ref.VersionComment != "" {
		action += " (" + ref.VersionComment + ")"
	}
	loc := fmt.Sprintf("%s:%d", ref.WorkflowFile, ref.Line)

	var sb strings.Builder
	if len(findings) == 0 {
		detail := "reachable"
		if ref.RefType == parser.RefTypeSHA && ref.VersionComment != "" {
			detail = "version OK · reachable"
		}
		fmt.Fprintf(&sb, "  ✅  %-28s  %s  — %s", loc, action, detail)
	} else {
		for i, f := range findings {
			if i > 0 {
				sb.WriteByte('\n')
			}
			emoji := "⚠️ "
			if f.Severity == SeverityError {
				emoji = "❌"
			}
			if f.Kind == KindOrphanedCommit {
				emoji = "🚨"
			}
			fmt.Fprintf(&sb, "  %s  %-28s  %s  — %s", emoji, loc, action, briefMessage(f))
		}
	}

	c.logMu.Lock()
	_, _ = fmt.Fprintln(c.logger, sb.String())
	c.logMu.Unlock()
}

// shortSHA abbreviates a 40-char hex SHA to "abc123456789..." for readability.
// Non-SHA refs (tags, branches) are returned unchanged.
func shortSHA(ref string) string {
	if len(ref) != 40 {
		return ref
	}
	for _, ch := range ref {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return ref
		}
	}
	return ref[:12] + "..."
}

// briefMessage returns a concise description of a finding for log output.
func briefMessage(f Finding) string {
	switch f.Kind {
	case KindTagOnly:
		return "pinned to " + f.Ref + " (not a SHA)"
	case KindVersionMismatch:
		return "SHA/tag mismatch"
	case KindTagNotFound:
		if len(f.ActualTags) > 0 {
			tags := strings.Join(f.ActualTags, ", ")
			if len(f.ActualTags) > 3 {
				tags = strings.Join(f.ActualTags[:3], ", ") + ", ..."
			}
			return "tag not found; SHA is tagged as " + tags
		}
		return "tag not found in repo"
	case KindOrphanedCommit:
		return "ORPHANED COMMIT — not reachable from any branch or tag, likely injected via fork"
	default:
		return f.Message
	}
}

// ScanRepo scans a single repository and returns all findings sorted by
// workflow file then line number.
func (c *Checker) ScanRepo(spec RepoSpec) ([]Finding, error) {
	owner, repo, err := splitOwnerRepo(spec.FullName)
	if err != nil {
		return nil, err
	}

	displayName := spec.String()

	files, err := c.client.ListWorkflowFiles(owner, repo, spec.Ref)
	if err != nil {
		if github.IsNotFound(err) {
			// No .github/workflows directory — not an error, just no findings.
			return nil, nil
		}
		return nil, fmt.Errorf("scan %s: list workflow files: %w", displayName, err)
	}

	plural := "s"
	if len(files) == 1 {
		plural = ""
	}
	c.logLine(fmt.Sprintf("🔍 %s  (%d workflow file%s)", displayName, len(files), plural))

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
				findings, err := c.scanWorkflowFile(owner, repo, spec.Ref, displayName, filename)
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
func (c *Checker) ScanRepos(repos []RepoSpec) ([]Finding, error) {
	type result struct {
		repo     string
		findings []Finding
		err      error
	}

	jobs := make(chan RepoSpec, len(repos))
	results := make(chan result, len(repos))

	var wg sync.WaitGroup
	for i := 0; i < c.workers && i < len(repos); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range jobs {
				findings, err := c.ScanRepo(r)
				results <- result{repo: r.String(), findings: findings, err: err}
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
// displayName is used in findings/logs (e.g. "owner/repo" or "owner/repo@ref").
func (c *Checker) scanWorkflowFile(owner, repo, ref, displayName, filename string) ([]Finding, error) {
	content, err := c.client.FetchWorkflowFile(owner, repo, filename, ref)
	if err != nil {
		return nil, fmt.Errorf("fetch workflow %s/%s: %w", displayName, filename, err)
	}

	refs, err := parser.Parse(filename, content)
	if err != nil {
		return nil, fmt.Errorf("parse workflow %s/%s: %w", displayName, filename, err)
	}

	if len(refs) == 0 {
		return nil, nil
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
			for actionRef := range jobs {
				findings, err := c.checkRef(displayName, actionRef)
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
// displayName is used in finding messages (e.g. "owner/repo" or "owner/repo@ref").
func (c *Checker) checkRef(displayName string, ref parser.ActionRef) ([]Finding, error) {
	var findings []Finding

	switch ref.RefType {
	case parser.RefTypeTag, parser.RefTypeBranch:
		// Warning: not pinned to a SHA.
		findings = append(findings, Finding{
			Severity:     SeverityWarning,
			Kind:         KindTagOnly,
			Repo:         displayName,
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
		c.logRef(ref, findings)
		return findings, nil

	case parser.RefTypeSHA:
		// Check 1: version comment mismatch / missing tag.
		if ref.VersionComment != "" {
			tagSHA, err := c.client.ResolveTagToCommitSHA(ref.Owner, ref.Repo, ref.VersionComment)
			if err != nil {
				if !github.IsNotFound(err) {
					return nil, fmt.Errorf("resolve tag %s/%s@%s: %w", ref.Owner, ref.Repo, ref.VersionComment, err)
				}
				// The version comment tag does not exist in the action repo at all.
				// Look up what tags (if any) the SHA actually has so the user can
				// tell whether this is a stale comment or something more suspicious.
				actualTags, _ := c.client.FindTagsForCommit(ref.Owner, ref.Repo, ref.Ref)
				msg := fmt.Sprintf(
					"action %s/%s: version tag %q not found in repo",
					ref.Owner, ref.Repo, ref.VersionComment,
				)
				findings = append(findings, Finding{
					Severity:     SeverityError,
					Kind:         KindTagNotFound,
					Repo:         displayName,
					WorkflowFile: ref.WorkflowFile,
					Line:         ref.Line,
					ActionOwner:  ref.Owner,
					ActionRepo:   ref.Repo,
					Ref:          ref.Ref,
					ActualTags:   actualTags,
					Message:      msg,
				})
			} else if tagSHA != ref.Ref {
				findings = append(findings, Finding{
					Severity:     SeverityError,
					Kind:         KindVersionMismatch,
					Repo:         displayName,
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
			// Return any findings already collected (e.g. version mismatch)
			// together with the error so callers still see them.
			return findings, fmt.Errorf("check reachability %s/%s@%s: %w", ref.Owner, ref.Repo, ref.Ref, err)
		}
		if !reachable {
			findings = append(findings, Finding{
				Severity:     SeverityError,
				Kind:         KindOrphanedCommit,
				Repo:         displayName,
				WorkflowFile: ref.WorkflowFile,
				Line:         ref.Line,
				ActionOwner:  ref.Owner,
				ActionRepo:   ref.Repo,
				Ref:          ref.Ref,
				Message: fmt.Sprintf(
					"CRITICAL: action %s/%s@%s is an ORPHANED COMMIT — "+
						"it does not belong to any branch or tag in the repository. "+
						"This commit may have been injected via a fork and could indicate "+
						"a supply-chain compromise (see https://github.com/%s/%s/commit/%s)",
					ref.Owner, ref.Repo, ref.Ref,
					ref.Owner, ref.Repo, ref.Ref,
				),
			})
		}

		c.logRef(ref, findings)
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
