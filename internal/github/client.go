// Package github provides a client for the GitHub API used to fetch
// workflow files, resolve tags, and check commit reachability.
package github

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBaseURL        = "https://api.github.com"
	rateLimitMinRemaining = 10
)

// Client is a minimal GitHub REST API v3 client.
type Client struct {
	token      string
	baseURL    string
	httpClient *http.Client
}

// NewClient creates a new Client. If token is empty the client makes
// unauthenticated requests (lower rate limits).
func NewClient(token string) *Client {
	return &Client{
		token:   token,
		baseURL: defaultBaseURL,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// WithBaseURL overrides the API base URL (useful in tests).
func (c *Client) WithBaseURL(u string) *Client {
	c.baseURL = strings.TrimRight(u, "/")
	return c
}

// contentItem is a single entry from the Contents API.
type contentItem struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Type        string `json:"type"` // "file" or "dir"
	DownloadURL string `json:"download_url"`
	Content     string `json:"content"`  // base64-encoded, only for single-file requests
	Encoding    string `json:"encoding"` // "base64"
}

// refObject is the nested object inside a git ref response.
type refObject struct {
	SHA  string `json:"sha"`
	Type string `json:"type"` // "commit" or "tag"
	URL  string `json:"url"`
}

// gitRef is the response from GET /repos/{owner}/{repo}/git/ref/{ref}.
type gitRef struct {
	Ref    string    `json:"ref"`
	NodeID string    `json:"node_id"`
	Object refObject `json:"object"`
}

// tagObject is the response from GET /repos/{owner}/{repo}/git/tags/{sha}
// (for annotated tags that point to a tag object rather than directly to a commit).
type tagObject struct {
	Object refObject `json:"object"`
}

// compareResponse is a partial parse of GET /repos/{owner}/{repo}/compare/{base}...{head}.
type compareResponse struct {
	Status   string `json:"status"` // "ahead", "behind", "identical", "diverged"
	AheadBy  int    `json:"ahead_by"`
	BehindBy int    `json:"behind_by"`
}

// ListWorkflowFiles returns the names of YAML files in .github/workflows/ for
// the given repo. When ref is non-empty the listing is fetched at that git ref
// instead of the repository's default branch.
func (c *Client) ListWorkflowFiles(owner, repo, ref string) ([]string, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/contents/.github/workflows", c.baseURL, owner, repo)
	if ref != "" {
		url += "?ref=" + ref
	}
	body, err := c.get(url)
	if err != nil {
		return nil, err
	}

	var items []contentItem
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, fmt.Errorf("list workflows %s/%s: %w", owner, repo, err)
	}

	var names []string
	for _, item := range items {
		if item.Type != "file" {
			continue
		}
		if strings.HasSuffix(item.Name, ".yml") || strings.HasSuffix(item.Name, ".yaml") {
			names = append(names, item.Name)
		}
	}
	return names, nil
}

// FetchWorkflowFile fetches and decodes the content of a workflow file.
// When ref is non-empty the file is fetched at that git ref.
func (c *Client) FetchWorkflowFile(owner, repo, filename, ref string) ([]byte, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/contents/.github/workflows/%s", c.baseURL, owner, repo, filename)
	if ref != "" {
		url += "?ref=" + ref
	}
	body, err := c.get(url)
	if err != nil {
		return nil, err
	}

	var item contentItem
	if err := json.Unmarshal(body, &item); err != nil {
		return nil, fmt.Errorf("fetch workflow %s/%s/%s: %w", owner, repo, filename, err)
	}

	if item.Encoding != "base64" {
		return nil, fmt.Errorf("fetch workflow %s/%s/%s: unexpected encoding %q", owner, repo, filename, item.Encoding)
	}

	// GitHub wraps lines at 60 chars; remove newlines before decoding.
	encoded := strings.ReplaceAll(item.Content, "\n", "")
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("fetch workflow %s/%s/%s: base64 decode: %w", owner, repo, filename, err)
	}
	return decoded, nil
}

// ResolveTagToCommitSHA resolves a tag name to its commit SHA, following
// annotated tags through to their underlying commit.
func (c *Client) ResolveTagToCommitSHA(owner, repo, tag string) (string, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/git/ref/tags/%s", c.baseURL, owner, repo, tag)
	body, err := c.get(url)
	if err != nil {
		return "", err
	}

	var ref gitRef
	if err := json.Unmarshal(body, &ref); err != nil {
		return "", fmt.Errorf("resolve tag %s/%s@%s: %w", owner, repo, tag, err)
	}

	if ref.Object.Type == "commit" {
		return ref.Object.SHA, nil
	}

	// Annotated tag: ref.Object.Type == "tag", need to dereference.
	if ref.Object.Type == "tag" {
		return c.dereferenceTagObject(owner, repo, tag, ref.Object.SHA)
	}

	return "", fmt.Errorf("resolve tag %s/%s@%s: unexpected object type %q", owner, repo, tag, ref.Object.Type)
}

// FindTagsForCommit returns the names of all tags in the repository whose
// commit SHA equals sha. The /repos/{owner}/{repo}/tags endpoint returns the
// commit SHA for both lightweight and annotated tags (GitHub dereferences
// annotated tags automatically), so no further API calls are needed.
//
// An empty slice (and nil error) is returned when no tags point to the SHA.
func (c *Client) FindTagsForCommit(owner, repo, sha string) ([]string, error) {
	var matching []string
	page := 1
	for {
		url := fmt.Sprintf("%s/repos/%s/%s/tags?per_page=100&page=%d", c.baseURL, owner, repo, page)
		body, err := c.get(url)
		if err != nil {
			return nil, err
		}

		var tags []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}
		if err := json.Unmarshal(body, &tags); err != nil {
			return nil, fmt.Errorf("find tags for commit %s/%s@%s: %w", owner, repo, sha, err)
		}
		if len(tags) == 0 {
			break
		}
		for _, t := range tags {
			if t.Commit.SHA == sha {
				matching = append(matching, t.Name)
			}
		}
		if len(tags) < 100 {
			break
		}
		page++
	}
	return matching, nil
}

// dereferenceTagObject fetches a tag object and returns its underlying commit SHA.
func (c *Client) dereferenceTagObject(owner, repo, tag, tagSHA string) (string, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/git/tags/%s", c.baseURL, owner, repo, tagSHA)
	body, err := c.get(url)
	if err != nil {
		return "", fmt.Errorf("deref tag object %s/%s@%s: %w", owner, repo, tag, err)
	}

	var obj tagObject
	if err := json.Unmarshal(body, &obj); err != nil {
		return "", fmt.Errorf("deref tag object %s/%s@%s: %w", owner, repo, tag, err)
	}
	return obj.Object.SHA, nil
}

// IsCommitReachable reports whether the given commit SHA is reachable from any
// branch or tag in the repository.
//
// The strategy: iterate over all tags and branches, using the compare API to
// check whether base...sha returns status != "ahead" (i.e. sha is reachable
// from base when ahead_by == 0 or sha == base).
//
// A more efficient approach: use the commits API with the sha parameter —
// GET /repos/{owner}/{repo}/commits?sha={sha} returns 200 if the commit is on
// at least one branch. However the most reliable check against the attack
// vector described in PLAN-001 is to ensure the SHA is reachable from a named
// ref, not merely present in the DB.
//
// We use: GET /repos/{owner}/{repo}/compare/{sha}...{sha} which always returns
// identical/0, so instead we check each branch via the commits API:
// GET /repos/{owner}/{repo}/commits/{sha} — if the commit exists the API
// returns 200 but that doesn't prove reachability from a branch.
//
// Definitive approach: check all branches with
// GET /repos/{owner}/{repo}/commits?sha={branch}&per_page=1 won't work either.
//
// Best available approach with REST API: use the "is ancestor" check via
// GET /repos/{owner}/{repo}/compare/{sha}...{branchSHA}
// If behind_by == 0 AND (status == "identical" OR ahead_by > 0), then sha is
// an ancestor of branchSHA.  But this requires enumerating branches.
//
// Simplified but effective: try
// GET /repos/{owner}/{repo}/commits?sha={sha}&per_page=1
// The GitHub API returns commits reachable from the given SHA. If the SHA
// itself is orphaned the endpoint returns 422 or 404. If it returns 200 the
// commit exists but we still need to confirm it's on a branch.
//
// Definitive approach we implement:
//  1. List all branches and tags (paginated).
//  2. For each, compare base...sha. If status != "ahead", the sha is reachable.
//
// This is O(branches+tags) API calls which can be expensive; we optimise by
// stopping at the first "reachable" result.
func (c *Client) IsCommitReachable(owner, repo, sha string) (bool, error) {
	// First check: do branches contain the commit?
	reachable, err := c.isReachableFromRefs(owner, repo, sha, "branches")
	if err != nil {
		return false, err
	}
	if reachable {
		return true, nil
	}
	// Second check: do tags contain the commit?
	return c.isReachableFromRefs(owner, repo, sha, "tags")
}

// isReachableFromRefs checks whether sha is reachable from any ref of the
// given kind ("branches" or "tags") by paging through them and using the
// compare API.
func (c *Client) isReachableFromRefs(owner, repo, sha, kind string) (bool, error) {
	page := 1
	for {
		url := fmt.Sprintf("%s/repos/%s/%s/%s?per_page=100&page=%d", c.baseURL, owner, repo, kind, page)
		body, err := c.get(url)
		if err != nil {
			return false, err
		}

		// Both branches and tags have at minimum a "name" and "commit.sha" field.
		var refs []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}
		if err := json.Unmarshal(body, &refs); err != nil {
			return false, fmt.Errorf("list %s %s/%s: %w", kind, owner, repo, err)
		}
		if len(refs) == 0 {
			break
		}

		for _, r := range refs {
			if r.Commit.SHA == sha {
				return true, nil
			}
			// Use compare API: if sha is an ancestor of r.Commit.SHA then
			// the comparison base=sha, head=r.Commit.SHA will show sha is
			// "behind" (behind_by > 0) or "identical" (same commit).
			reachable, err := c.isAncestor(owner, repo, sha, r.Commit.SHA)
			if err != nil {
				// Compare can fail for unrelated histories; treat as not reachable
				// from this specific ref and continue.
				continue
			}
			if reachable {
				return true, nil
			}
		}

		if len(refs) < 100 {
			break
		}
		page++
	}
	return false, nil
}

// isAncestor returns true if base is an ancestor of (or identical to) head,
// by calling GET /repos/{owner}/{repo}/compare/{base}...{head}.
func (c *Client) isAncestor(owner, repo, base, head string) (bool, error) {
	if base == head {
		return true, nil
	}
	url := fmt.Sprintf("%s/repos/%s/%s/compare/%s...%s", c.baseURL, owner, repo, base, head)
	body, err := c.get(url)
	if err != nil {
		return false, err
	}

	var cmp compareResponse
	if err := json.Unmarshal(body, &cmp); err != nil {
		return false, fmt.Errorf("compare %s/%s %s...%s: %w", owner, repo, base, head, err)
	}

	// GitHub's compare API status field describes the HEAD ref relative to BASE:
	//   "ahead"     — head is ahead of base → base is an ancestor of head ✓
	//   "behind"    — head is behind base  → base is a descendant of head ✗
	//   "diverged"  — both have unique commits ✗
	//   "identical" — same commit ✓
	return cmp.Status == "identical" || cmp.Status == "ahead", nil
}

// get performs a GET request to url, handling auth, rate-limit awareness and
// error responses.
func (c *Client) get(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", url, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Check rate-limit headers and warn if low (we don't block here to keep
	// things simple, but callers can observe the error on 429/403).
	if remaining := resp.Header.Get("X-RateLimit-Remaining"); remaining != "" {
		n, _ := strconv.Atoi(remaining)
		if n < rateLimitMinRemaining && n >= 0 {
			// We log nothing here; the checker layer may surface this.
			// For now, continue — subsequent calls will fail with 403.
			_ = n
		}
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body %s: %w", url, err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Try to extract the GitHub error message.
		var ghErr struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &ghErr)
		if ghErr.Message != "" {
			return nil, &APIError{StatusCode: resp.StatusCode, Message: ghErr.Message, URL: url}
		}
		return nil, &APIError{StatusCode: resp.StatusCode, URL: url}
	}

	return body, nil
}

// APIError represents a non-2xx response from the GitHub API.
type APIError struct {
	StatusCode int
	Message    string
	URL        string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("GitHub API %d: %s (url: %s)", e.StatusCode, e.Message, e.URL)
	}
	return fmt.Sprintf("GitHub API %d (url: %s)", e.StatusCode, e.URL)
}

// IsNotFound returns true if err is an APIError with status 404.
func IsNotFound(err error) bool {
	var ae *APIError
	// manual type assertion since we don't import errors here
	if ae, _ = err.(*APIError); ae != nil {
		return ae.StatusCode == http.StatusNotFound
	}
	return false
}
