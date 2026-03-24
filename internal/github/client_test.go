package github

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestClient(mux *http.ServeMux) (*Client, *httptest.Server) {
	srv := httptest.NewServer(mux)
	c := NewClient("test-token").WithBaseURL(srv.URL)
	return c, srv
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// TestListWorkflowFiles verifies that ListWorkflowFiles returns only YAML files.
func TestListWorkflowFiles(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/contents/.github/workflows", func(w http.ResponseWriter, r *http.Request) {
		items := []contentItem{
			{Name: "ci.yml", Type: "file"},
			{Name: "deploy.yaml", Type: "file"},
			{Name: "README.md", Type: "file"},
			{Name: "scripts", Type: "dir"},
		}
		writeJSON(w, items)
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.ListWorkflowFiles("owner", "repo", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := []string{"ci.yml", "deploy.yaml"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] got %q, want %q", i, got[i], want[i])
		}
	}
}

// TestFetchWorkflowFile verifies base64 decoding of a workflow file.
func TestFetchWorkflowFile(t *testing.T) {
	content := "on: push\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(content))

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/contents/.github/workflows/ci.yml", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, contentItem{
			Name:     "ci.yml",
			Type:     "file",
			Encoding: "base64",
			Content:  encoded,
		})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.FetchWorkflowFile("owner", "repo", "ci.yml", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != content {
		t.Errorf("got %q, want %q", string(got), content)
	}
}

// TestResolveTagToCommitSHA_LightweightTag tests a tag that directly points to a commit.
func TestResolveTagToCommitSHA_LightweightTag(t *testing.T) {
	const sha = "aabbccddeeff00112233445566778899aabbccdd"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/git/ref/tags/v4", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, gitRef{
			Ref: "refs/tags/v4",
			Object: refObject{
				SHA:  sha,
				Type: "commit",
			},
		})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.ResolveTagToCommitSHA("owner", "repo", "v4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != sha {
		t.Errorf("got %q, want %q", got, sha)
	}
}

// TestResolveTagToCommitSHA_AnnotatedTag tests an annotated tag that points to a tag object.
func TestResolveTagToCommitSHA_AnnotatedTag(t *testing.T) {
	const tagObjectSHA = "1111111111111111111111111111111111111111"
	const commitSHA = "2222222222222222222222222222222222222222"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/git/ref/tags/v4", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, gitRef{
			Ref: "refs/tags/v4",
			Object: refObject{
				SHA:  tagObjectSHA,
				Type: "tag",
			},
		})
	})
	mux.HandleFunc("/repos/owner/repo/git/tags/"+tagObjectSHA, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, tagObject{
			Object: refObject{
				SHA:  commitSHA,
				Type: "commit",
			},
		})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.ResolveTagToCommitSHA("owner", "repo", "v4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != commitSHA {
		t.Errorf("got %q, want %q", got, commitSHA)
	}
}

// TestIsCommitReachable_ReachableViaBranch tests that a commit reachable from a
// branch tip is correctly identified as reachable.
func TestIsCommitReachable_ReachableViaBranch(t *testing.T) {
	const sha = "aaaa000000000000000000000000000000000001"
	const branchTip = "bbbb000000000000000000000000000000000002"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/branches", func(w http.ResponseWriter, r *http.Request) {
		refs := []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}{
			{Name: "main", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: branchTip}},
		}
		writeJSON(w, refs)
	})
	mux.HandleFunc("/repos/owner/repo/compare/"+sha+"..."+branchTip, func(w http.ResponseWriter, r *http.Request) {
		// sha (base) is an ancestor of branchTip (head) → head is "ahead"
		writeJSON(w, compareResponse{Status: "ahead", AheadBy: 5, BehindBy: 0})
	})
	// tags returns empty
	mux.HandleFunc("/repos/owner/repo/tags", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []interface{}{})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.IsCommitReachable("owner", "repo", sha)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got {
		t.Error("expected reachable=true, got false")
	}
}

// TestIsCommitReachable_OrphanedCommit tests that an orphaned commit is
// identified as not reachable.
func TestIsCommitReachable_OrphanedCommit(t *testing.T) {
	const sha = "dead000000000000000000000000000000000001"
	const branchTip = "bbbb000000000000000000000000000000000002"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/branches", func(w http.ResponseWriter, r *http.Request) {
		refs := []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}{
			{Name: "main", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: branchTip}},
		}
		writeJSON(w, refs)
	})
	mux.HandleFunc("/repos/owner/repo/compare/"+sha+"..."+branchTip, func(w http.ResponseWriter, r *http.Request) {
		// Orphaned commit from a fork: histories diverged, sha is not an
		// ancestor of branchTip.
		writeJSON(w, compareResponse{Status: "diverged", AheadBy: 1, BehindBy: 3})
	})
	mux.HandleFunc("/repos/owner/repo/tags", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []interface{}{})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.IsCommitReachable("owner", "repo", sha)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got {
		t.Error("expected reachable=false, got true")
	}
}

// TestIsCommitReachable_IsExactBranchTip tests that a commit that IS the branch tip
// is reachable (sha == branchTip).
func TestIsCommitReachable_IsExactBranchTip(t *testing.T) {
	const sha = "cccc000000000000000000000000000000000003"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/branches", func(w http.ResponseWriter, r *http.Request) {
		refs := []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}{
			{Name: "main", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: sha}},
		}
		writeJSON(w, refs)
	})
	// tags returns empty
	mux.HandleFunc("/repos/owner/repo/tags", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []interface{}{})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.IsCommitReachable("owner", "repo", sha)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !got {
		t.Error("expected reachable=true (branch tip), got false")
	}
}

// TestAPIError_NotFound tests that 404 responses are wrapped in APIError and
// detected by IsNotFound.
func TestAPIError_NotFound(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/contents/.github/workflows", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	_, err := c.ListWorkflowFiles("owner", "repo", "")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !IsNotFound(err) {
		t.Errorf("expected IsNotFound=true, got false; err=%v", err)
	}
}

// TestFetchWorkflowFile_NewlineInBase64 tests that GitHub's line-wrapped
// base64 encoding is handled correctly.
func TestFetchWorkflowFile_NewlineInBase64(t *testing.T) {
	content := strings.Repeat("x", 200)
	raw := base64.StdEncoding.EncodeToString([]byte(content))
	// simulate GitHub wrapping at 60 chars
	var wrapped strings.Builder
	for i := 0; i < len(raw); i += 60 {
		end := i + 60
		if end > len(raw) {
			end = len(raw)
		}
		wrapped.WriteString(raw[i:end])
		wrapped.WriteByte('\n')
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/contents/.github/workflows/ci.yml", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, contentItem{
			Name:     "ci.yml",
			Type:     "file",
			Encoding: "base64",
			Content:  wrapped.String(),
		})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.FetchWorkflowFile("owner", "repo", "ci.yml", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != content {
		t.Errorf("content mismatch: got len=%d, want len=%d", len(got), len(content))
	}
}

// TestFindTagsForCommit verifies that FindTagsForCommit returns only the tag
// names whose commit SHA matches the requested SHA.
func TestFindTagsForCommit(t *testing.T) {
	const targetSHA = "aaaa000000000000000000000000000000000001"
	const otherSHA = "bbbb000000000000000000000000000000000002"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/tags", func(w http.ResponseWriter, r *http.Request) {
		tags := []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}{
			{Name: "v4.1.1", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: targetSHA}},
			{Name: "v4.1.0", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: targetSHA}},
			{Name: "v3.6.0", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: otherSHA}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tags)
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.FindTagsForCommit("owner", "repo", targetSHA)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 matching tags, got %d: %v", len(got), got)
	}
	if got[0] != "v4.1.1" || got[1] != "v4.1.0" {
		t.Errorf("got %v, want [v4.1.1 v4.1.0]", got)
	}
}

// TestFindTagsForCommit_NoMatch verifies that FindTagsForCommit returns an
// empty slice when no tags point to the requested SHA.
func TestFindTagsForCommit_NoMatch(t *testing.T) {
	const targetSHA = "cccc000000000000000000000000000000000003"

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/tags", func(w http.ResponseWriter, r *http.Request) {
		tags := []struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}{
			{Name: "v1.0.0", Commit: struct {
				SHA string `json:"sha"`
			}{SHA: "dddd000000000000000000000000000000000004"}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tags)
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.FindTagsForCommit("owner", "repo", targetSHA)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected 0 matching tags, got %d: %v", len(got), got)
	}
}

// TestListWorkflowFiles_WithRef verifies that a non-empty ref is passed as a
// query parameter to the GitHub Contents API.
func TestListWorkflowFiles_WithRef(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/contents/.github/workflows", func(w http.ResponseWriter, r *http.Request) {
		gotRef := r.URL.Query().Get("ref")
		if gotRef != "v2.11.0" {
			t.Errorf("expected ref=v2.11.0, got %q", gotRef)
		}
		items := []contentItem{
			{Name: "ci.yml", Type: "file"},
		}
		writeJSON(w, items)
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.ListWorkflowFiles("owner", "repo", "v2.11.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 1 || got[0] != "ci.yml" {
		t.Errorf("got %v, want [ci.yml]", got)
	}
}

// TestFetchWorkflowFile_WithRef verifies that a non-empty ref is passed as a
// query parameter when fetching a workflow file.
func TestFetchWorkflowFile_WithRef(t *testing.T) {
	content := "on: push\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(content))

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/owner/repo/contents/.github/workflows/ci.yml", func(w http.ResponseWriter, r *http.Request) {
		gotRef := r.URL.Query().Get("ref")
		if gotRef != "v2.11.0" {
			t.Errorf("expected ref=v2.11.0, got %q", gotRef)
		}
		writeJSON(w, contentItem{
			Name:     "ci.yml",
			Type:     "file",
			Encoding: "base64",
			Content:  encoded,
		})
	})

	c, srv := newTestClient(mux)
	defer srv.Close()

	got, err := c.FetchWorkflowFile("owner", "repo", "ci.yml", "v2.11.0")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(got) != content {
		t.Errorf("got %q, want %q", string(got), content)
	}
}
