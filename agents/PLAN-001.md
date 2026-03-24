# PLAN-001: GHA SHA Checker — Initial Implementation

## Goal

Build a CLI tool that scans GitHub repositories for GitHub Actions security
best-practice violations related to action pinning and commit integrity.

Given a list of GitHub repos, the tool:

1. Fetches their `.github/workflows/*.yml` files.
2. Parses each workflow to extract action references (`owner/repo@ref`).
3. For each action reference, runs three checks:
   - **Warning** — action is pinned to a version tag without a SHA
     (e.g. `actions/checkout@v4`).
   - **Error** — action is pinned to a SHA with a version comment/tag that
     does not match the SHA (the tag resolves to a different commit).
   - **Error** — action is pinned to a SHA that is an orphaned commit in
     the action's repository (not reachable from any branch or tag). This is
     the attack vector used in the 2026 Trivy supply-chain incident where
     attackers pushed malicious orphaned commits and then pointed tags at them.

## Background

In March 2026 the Trivy project was compromised via a supply-chain attack.
The attacker pushed orphaned commits (unreachable from any branch/tag) to
action repositories such as `actions/checkout` and
`aquasecurity/setup-trivy`, then moved version tags to point at the malicious
commits. Pinning by SHA alone is insufficient if the SHA itself is orphaned —
it indicates the commit was likely injected.

Reference: https://github.com/aquasecurity/trivy/discussions/10425

## Architecture

```
gha_sha_checker/
├── AGENTS.md
├── Makefile
├── go.mod
├── main.go                 # entry point, CLI flag parsing
├── agents/
│   └── PLAN-001.md
└── internal/
    ├── parser/
    │   ├── workflow.go      # parse workflow YAML, extract action refs
    │   └── workflow_test.go
    ├── checker/
    │   ├── checker.go       # orchestrate checks per action reference
    │   └── checker_test.go
    ├── github/
    │   ├── client.go        # GitHub API: fetch files, resolve tags, check reachability
    │   └── client_test.go
    └── reporter/
        ├── reporter.go      # format and print findings (text, JSON)
        └── reporter_test.go
```

### Design Principles

- **Minimal dependencies.** Use `gopkg.in/yaml.v3` for YAML parsing and the
  standard library for everything else (`net/http`, `flag`, `encoding/json`,
  `fmt`). No CLI framework (cobra, urfave) — `flag` is sufficient.
- **No configuration files.** All input via CLI flags and arguments.
- **Deterministic output.** Findings are sorted by repo → workflow → line.
- **Exit codes.** 0 = clean, 1 = warnings only, 2 = errors found.

### Authentication

GitHub API calls require a token for reasonable rate limits and to access
private repos. Accept via `GITHUB_TOKEN` env var or `--token` flag.

## Phases

### Phase 1 — Project Scaffolding

- [x] `go.mod` with module path `github.com/smoioli/gha_sha_checker`
- [x] `AGENTS.md` with project conventions
- [x] `Makefile` with targets: `build`, `test`, `lint`, `fmt`, `check` (all of the above)
- [x] Stub `main.go` that parses flags and exits

### Phase 2 — Workflow Parsing (`internal/parser`)

- [x] Parse a single workflow YAML file into a structured representation
- [x] Extract all `uses:` directives with owner, repo, ref, and optional
      inline version comment (e.g. `actions/checkout@SHA # v4`)
- [x] Classify each ref as: SHA (40-hex), tag, or branch
- [x] Unit tests with embedded YAML fixtures

### Phase 3 — GitHub API Client (`internal/github`)

- [x] Fetch `.github/workflows/` file listing for a repo via Contents API
- [x] Fetch individual workflow file contents
- [x] Resolve a tag to its commit SHA (`GET /repos/{owner}/{repo}/git/ref/tags/{tag}`)
- [x] Check if a commit is reachable from any branch or tag — use
      `GET /repos/{owner}/{repo}/compare/{base}...{head}` or
      `GET /repos/{owner}/{repo}/commits/{sha}` and verify the commit appears
      in branch history. Alternatively, list all tags + branches and check
      `GET /repos/{owner}/{repo}/compare/{tag}...{sha}` for `ahead_by == 0`.
- [x] Rate-limit awareness: respect `X-RateLimit-Remaining`, back off when low
- [x] Unit tests with HTTP test server

### Phase 4 — Checker Logic (`internal/checker`)

- [x] For each action ref in a workflow:
  - If ref is a tag/version without SHA → emit **warning**
  - If ref is a SHA with a version comment:
    - Resolve the version tag to a SHA in the action's repo
    - If they differ → emit **error** (version mismatch)
  - If ref is a SHA (with or without version):
    - Check if the SHA is reachable from any branch/tag in the action's repo
    - If unreachable → emit **error** (orphaned commit)
- [x] Concurrency: scan multiple repos and actions in parallel with bounded
      goroutines (respect GitHub rate limits)
- [x] Unit tests

### Phase 5 — Reporter (`internal/reporter`)

- [x] Text output: human-readable table/list grouped by repo and workflow
- [x] JSON output: machine-readable for CI integration (`--format json`)
- [x] Summary line: X warnings, Y errors
- [x] Unit tests

### Phase 6 — CLI Integration (`main.go`)

- [x] Wire all packages together
- [x] Flags: `--repos` (comma-separated or file with `@file.txt`),
      `--token`, `--format` (text/json), `--verbose`
- [x] Exit codes: 0 clean, 1 warnings, 2 errors
- [ ] Integration test with a known public repo

### Phase 7 — Polish

- [ ] Caching: avoid redundant API calls for the same action+version across
      repos (e.g. many repos use `actions/checkout@v4`)
- [ ] `--help` output with examples
- [ ] Edge cases: composite actions, reusable workflows, local actions (`./`)
