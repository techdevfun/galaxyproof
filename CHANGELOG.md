# Changelog

## 0.1.0 - 2026-12-29

First release.

- `inventory`: scan installed collections and roles, verify the
  MANIFEST.json / FILES.json chain link by link, and report requirement
  pin quality (exact, floating, range, git commit, git branch).
- `lock`: write a deterministic, repo-held lockfile with per-collection
  manifest hashes, tree hashes and per-file hash maps. Refuses to
  overwrite an existing lock without `--force`. `__pycache__` and
  `*.pyc` exclusions are recorded in the lock.
- `check`: PASS (0) / REVIEW (1) / DENY (2) verdicts with named
  per-file differences, floating-pin findings, exposure-window mtime
  triage for lock-uncovered items, and a receipt JSON with no file
  contents.
- `replay`: synthetic same-version swap demo, offline and self-cleaning.
- `explain`: sourced incident, verify and lock background with caveats.
- `mcp`: stdio MCP server (inventory, check, explain; lock only with an
  explicit output path).
- Composite GitHub Action with verdict and findings outputs.
- Zero runtime dependencies, Node.js 20 or newer, no network, never
  executes collection or role code.
