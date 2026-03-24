# AGENTS.md

## Build & Quality Gates

Before every commit, the following must pass:

```
make check
```

This runs, in order: `fmt`, `lint`, `test`, and `build`. Do not commit if any
step fails.

## Dependencies

**Do not add new dependencies without explicit approval.** The project
intentionally keeps dependencies minimal. If you believe a new dependency is
warranted, explain why and wait for confirmation before proceeding.

Current approved dependencies:
- `gopkg.in/yaml.v3` — YAML parsing

## Plans

- Plans live in `agents/PLAN-XXX.md` (zero-padded three-digit number).
- A plan is committed together with the code that implements it.
- Plans are never deleted — they serve as historical record of design decisions.

## Code Style

- Follow standard Go conventions (`gofmt`, `go vet`).
- Use `golangci-lint` for linting (config in `.golangci.yml` if present).
- Prefer the standard library over third-party packages.
- Keep packages small and focused. Use `internal/` to prevent external imports.
- Write table-driven tests.
