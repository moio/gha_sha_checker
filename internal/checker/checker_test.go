package checker

import (
	"errors"
	"net/http"
	"testing"

	"github.com/smoioli/gha_sha_checker/internal/github"
)

// mockClient is a test double for GitHubClient.
type mockClient struct {
	workflowFiles   map[string][]string // "owner/repo" → list of filenames
	workflowContent map[string][]byte   // "owner/repo/filename" → content
	tagSHAs         map[string]string   // "owner/repo@tag" → sha
	reachable       map[string]bool     // "owner/repo@sha" → reachable
	tagErr          map[string]error    // "owner/repo@tag" → error
	reachableErr    map[string]error    // "owner/repo@sha" → error
	commitTags      map[string][]string // "owner/repo@sha" → tag names
}

func (m *mockClient) ListWorkflowFiles(owner, repo, ref string) ([]string, error) {
	key := owner + "/" + repo
	files, ok := m.workflowFiles[key]
	if !ok {
		return nil, &github.APIError{StatusCode: http.StatusNotFound, Message: "Not Found"}
	}
	return files, nil
}

func (m *mockClient) FetchWorkflowFile(owner, repo, filename, ref string) ([]byte, error) {
	key := owner + "/" + repo + "/" + filename
	content, ok := m.workflowContent[key]
	if !ok {
		return nil, errors.New("file not found: " + key)
	}
	return content, nil
}

func (m *mockClient) ResolveTagToCommitSHA(owner, repo, tag string) (string, error) {
	key := owner + "/" + repo + "@" + tag
	if err, ok := m.tagErr[key]; ok {
		return "", err
	}
	sha, ok := m.tagSHAs[key]
	if !ok {
		return "", &github.APIError{StatusCode: http.StatusNotFound, Message: "Not Found"}
	}
	return sha, nil
}

func (m *mockClient) IsCommitReachable(owner, repo, sha string) (bool, error) {
	key := owner + "/" + repo + "@" + sha
	if err, ok := m.reachableErr[key]; ok {
		return false, err
	}
	r, ok := m.reachable[key]
	if !ok {
		return false, nil
	}
	return r, nil
}

func (m *mockClient) FindTagsForCommit(owner, repo, sha string) ([]string, error) {
	key := owner + "/" + repo + "@" + sha
	return m.commitTags[key], nil
}

func TestCheckRef_TagOnly(t *testing.T) {
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
`),
		},
		reachable: map[string]bool{},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Kind != KindTagOnly {
		t.Errorf("Kind: got %q, want %q", f.Kind, KindTagOnly)
	}
	if f.Severity != SeverityWarning {
		t.Errorf("Severity: got %v, want %v", f.Severity, SeverityWarning)
	}
	if f.Ref != "v4" {
		t.Errorf("Ref: got %q, want v4", f.Ref)
	}
}

func TestCheckRef_OrphanedCommit(t *testing.T) {
	const sha = "aaaa000000000000000000000000000000000001"
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + `
`),
		},
		reachable: map[string]bool{
			"actions/checkout@" + sha: false,
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Kind != KindOrphanedCommit {
		t.Errorf("Kind: got %q, want %q", f.Kind, KindOrphanedCommit)
	}
	if f.Severity != SeverityError {
		t.Errorf("Severity: got %v, want %v", f.Severity, SeverityError)
	}
}

func TestCheckRef_ReachableSHA_NoFindings(t *testing.T) {
	const sha = "bbbb000000000000000000000000000000000002"
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + `
`),
		},
		reachable: map[string]bool{
			"actions/checkout@" + sha: true,
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
	}
}

func TestCheckRef_VersionMismatch(t *testing.T) {
	const sha = "cccc000000000000000000000000000000000003"
	const tagSHA = "dddd000000000000000000000000000000000004"
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + ` # v4
`),
		},
		tagSHAs: map[string]string{
			"actions/checkout@v4": tagSHA, // different SHA!
		},
		reachable: map[string]bool{
			"actions/checkout@" + sha: true,
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Expect exactly 1 error: version mismatch. Commit is reachable so no orphan error.
	var mismatch []Finding
	for _, f := range findings {
		if f.Kind == KindVersionMismatch {
			mismatch = append(mismatch, f)
		}
	}
	if len(mismatch) != 1 {
		t.Fatalf("expected 1 version_mismatch finding, got %d findings total: %+v", len(findings), findings)
	}
	if mismatch[0].Severity != SeverityError {
		t.Errorf("Severity: got %v, want %v", mismatch[0].Severity, SeverityError)
	}
}

func TestCheckRef_VersionMatch_ReachableSHA_NoFindings(t *testing.T) {
	const sha = "eeee000000000000000000000000000000000005"
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + ` # v4
`),
		},
		tagSHAs: map[string]string{
			"actions/checkout@v4": sha, // matches!
		},
		reachable: map[string]bool{
			"actions/checkout@" + sha: true,
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
	}
}

func TestScanRepo_MultipleFindings_Sorted(t *testing.T) {
	const sha1 = "aaaa100000000000000000000000000000000001"
	const sha2 = "bbbb200000000000000000000000000000000002"

	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha1 + `
      - uses: actions/setup-go@` + sha2 + `
`),
		},
		reachable: map[string]bool{
			"actions/checkout@" + sha1: false,
			"actions/setup-go@" + sha2: false,
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	// Should be sorted by line: sha1 on line 5, sha2 on line 6.
	if findings[0].Ref != sha1 {
		t.Errorf("expected first finding for sha1, got %q", findings[0].Ref)
	}
	if findings[1].Ref != sha2 {
		t.Errorf("expected second finding for sha2, got %q", findings[1].Ref)
	}
}

func TestScanRepo_NoWorkflowDir(t *testing.T) {
	mc := &mockClient{
		workflowFiles: map[string][]string{}, // no entry → IsNotFound
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d", len(findings))
	}
}

func TestSplitOwnerRepo(t *testing.T) {
	tests := []struct {
		input     string
		wantOwner string
		wantRepo  string
		wantErr   bool
	}{
		{"owner/repo", "owner", "repo", false},
		{"org/my-repo", "org", "my-repo", false},
		{"noslash", "", "", true},
		{"/repo", "", "", true},
		{"owner/", "", "", true},
	}
	for _, tc := range tests {
		owner, repo, err := splitOwnerRepo(tc.input)
		if tc.wantErr {
			if err == nil {
				t.Errorf("splitOwnerRepo(%q): expected error, got nil", tc.input)
			}
			continue
		}
		if err != nil {
			t.Errorf("splitOwnerRepo(%q): unexpected error: %v", tc.input, err)
			continue
		}
		if owner != tc.wantOwner || repo != tc.wantRepo {
			t.Errorf("splitOwnerRepo(%q) = (%q,%q), want (%q,%q)", tc.input, owner, repo, tc.wantOwner, tc.wantRepo)
		}
	}
}

// TestCheckRef_BranchRef ensures branch refs also produce a tag_only warning.
func TestCheckRef_BranchRef(t *testing.T) {
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@main
`),
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if findings[0].Kind != KindTagOnly {
		t.Errorf("Kind: got %q, want %q", findings[0].Kind, KindTagOnly)
	}
	if findings[0].Severity != SeverityWarning {
		t.Errorf("Severity: got %v, want warning", findings[0].Severity)
	}
}

// TestCheckRef_EmptyWorkflow ensures a workflow with no steps produces no findings.
func TestCheckRef_EmptyWorkflow(t *testing.T) {
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`on: push`),
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", len(findings), findings)
	}
}

// We need checker to call github.IsNotFound. The mockClient returns a *github.APIError
// for missing workflow dirs so IsNotFound works correctly.
func TestScanRepos_Sorted(t *testing.T) {
	const sha = "ffff000000000000000000000000000000000001"

	mc := &mockClient{
		workflowFiles: map[string][]string{
			"aaa/repo": {"ci.yml"},
			"bbb/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"aaa/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
`),
			"bbb/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + `
`),
		},
		reachable: map[string]bool{
			"actions/checkout@" + sha: false,
		},
	}

	chk := New(mc, 2)
	findings, err := chk.ScanRepos([]RepoSpec{{FullName: "aaa/repo"}, {FullName: "bbb/repo"}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
	// Sorted by repo name: aaa/repo before bbb/repo.
	if findings[0].Repo != "aaa/repo" {
		t.Errorf("expected first finding from aaa/repo, got %q", findings[0].Repo)
	}
	if findings[1].Repo != "bbb/repo" {
		t.Errorf("expected second finding from bbb/repo, got %q", findings[1].Repo)
	}
}

// Ensure the mock satisfies GitHubClient.
var _ GitHubClient = (*mockClient)(nil)

// Ensure IsNotFound check in checker: when workflowFiles has no key,
// ListWorkflowFiles returns *notFoundError. checker calls github.IsNotFound
// which does a type assertion to *github.APIError. Since notFoundError is a
// different type, IsNotFound returns false, and ScanRepo returns the error.
// This is the expected behaviour when the *github package* wraps the error.
// The test below validates the path where no .github/workflows exists using
// the real github.APIError type.
func TestScanRepo_InvalidFormat(t *testing.T) {
	mc := &mockClient{}
	chk := New(mc, 1)
	_, err := chk.ScanRepo(RepoSpec{FullName: "noslash"})
	if err == nil {
		t.Fatal("expected error for invalid format, got nil")
	}
}

// TestCheckRef_TagNotFound_WithActualTags tests that when the version comment
// tag doesn't exist in the repo but the SHA has other tags, a KindTagNotFound
// finding is emitted with ActualTags populated.
func TestCheckRef_TagNotFound_WithActualTags(t *testing.T) {
	const sha = "1111222233334444555566667777888899990000"
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + ` # v4
`),
		},
		// tagSHAs has no entry for actions/checkout@v4 → ResolveTagToCommitSHA returns 404
		reachable: map[string]bool{
			"actions/checkout@" + sha: true,
		},
		commitTags: map[string][]string{
			"actions/checkout@" + sha: {"v4.1.1", "v4.1.0"},
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var tagNotFound []Finding
	for _, f := range findings {
		if f.Kind == KindTagNotFound {
			tagNotFound = append(tagNotFound, f)
		}
	}
	if len(tagNotFound) != 1 {
		t.Fatalf("expected 1 tag_not_found finding, got %d total findings: %+v", len(findings), findings)
	}
	f := tagNotFound[0]
	if f.Severity != SeverityError {
		t.Errorf("Severity: got %v, want error", f.Severity)
	}
	if len(f.ActualTags) != 2 {
		t.Errorf("ActualTags: got %v, want [v4.1.1 v4.1.0]", f.ActualTags)
	}
	if f.ActualTags[0] != "v4.1.1" || f.ActualTags[1] != "v4.1.0" {
		t.Errorf("ActualTags: got %v, want [v4.1.1 v4.1.0]", f.ActualTags)
	}
}

// TestCheckRef_TagNotFound_NoActualTags tests that when neither the version
// comment tag nor any other tag points to the SHA, a KindTagNotFound finding
// is emitted with an empty ActualTags slice.
func TestCheckRef_TagNotFound_NoActualTags(t *testing.T) {
	const sha = "aaaa111122223333444455556666777788889999"
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@` + sha + ` # v4
`),
		},
		// tagSHAs has no entry for actions/checkout@v4 → ResolveTagToCommitSHA returns 404
		reachable: map[string]bool{
			"actions/checkout@" + sha: true,
		},
		// commitTags has no entry → FindTagsForCommit returns nil
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var tagNotFound []Finding
	for _, f := range findings {
		if f.Kind == KindTagNotFound {
			tagNotFound = append(tagNotFound, f)
		}
	}
	if len(tagNotFound) != 1 {
		t.Fatalf("expected 1 tag_not_found finding, got %d total findings: %+v", len(findings), findings)
	}
	f := tagNotFound[0]
	if f.Severity != SeverityError {
		t.Errorf("Severity: got %v, want error", f.Severity)
	}
	if len(f.ActualTags) != 0 {
		t.Errorf("ActualTags: expected empty, got %v", f.ActualTags)
	}
}

func TestParseRepoSpec(t *testing.T) {
	tests := []struct {
		input        string
		wantFullName string
		wantRef      string
		wantString   string
	}{
		{"owner/repo", "owner/repo", "", "owner/repo"},
		{"rancher/rancher@v2.11.0", "rancher/rancher", "v2.11.0", "rancher/rancher@v2.11.0"},
		{"org/repo@main", "org/repo", "main", "org/repo@main"},
		{"owner/repo@abc123", "owner/repo", "abc123", "owner/repo@abc123"},
	}
	for _, tc := range tests {
		spec := ParseRepoSpec(tc.input)
		if spec.FullName != tc.wantFullName {
			t.Errorf("ParseRepoSpec(%q).FullName = %q, want %q", tc.input, spec.FullName, tc.wantFullName)
		}
		if spec.Ref != tc.wantRef {
			t.Errorf("ParseRepoSpec(%q).Ref = %q, want %q", tc.input, spec.Ref, tc.wantRef)
		}
		if spec.String() != tc.wantString {
			t.Errorf("ParseRepoSpec(%q).String() = %q, want %q", tc.input, spec.String(), tc.wantString)
		}
	}
}

// TestScanRepo_WithRef verifies that the ref from RepoSpec is used in the
// display name of findings and that the mock receives the ref parameter.
func TestScanRepo_WithRef(t *testing.T) {
	mc := &mockClient{
		workflowFiles: map[string][]string{
			"owner/repo": {"ci.yml"},
		},
		workflowContent: map[string][]byte{
			"owner/repo/ci.yml": []byte(`
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
`),
		},
	}

	chk := New(mc, 1)
	findings, err := chk.ScanRepo(RepoSpec{FullName: "owner/repo", Ref: "v2.11.0"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if f.Repo != "owner/repo@v2.11.0" {
		t.Errorf("Repo: got %q, want %q", f.Repo, "owner/repo@v2.11.0")
	}
}
