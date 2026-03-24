# gha_sha_checker

A CLI tool that scans GitHub Actions workflows for security issues related to
action pinning and commit integrity. Inspired by the March 2026 Trivy
supply-chain attack.

## Checks

| Severity | Kind | Description |
|----------|------|-------------|
| Warning | `tag_only` | Action is pinned to a version tag instead of a commit SHA |
| Error | `version_mismatch` / `tag_not_found` | SHA's version comment doesn't match the resolved tag |
| Error | `orphaned_commit` | SHA is not reachable from any branch or tag |

## Usage

```
gha_sha_checker --repos owner/repo[,owner/repo2] [flags]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--repos` | *(required)* | Comma-separated `owner/repo` list, or `@file.txt` |
| `--token` | `$GITHUB_TOKEN` | GitHub API token |
| `--format` | `text` | Output format: `text` or `json` |
| `--workers` | `5` | Concurrent API workers |

## Exit codes

- **0** -- no findings
- **1** -- warnings only
- **2** -- one or more errors

## Build

```
go build -o gha_sha_checker .
```

Run the full quality gate:

```
make check
```
