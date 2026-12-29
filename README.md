# galaxyproof

Lock the Ansible collections and roles installed on your machines by content, commit that lock to your repo, and check later - offline - whether the bytes still match what you reviewed. Built for platform and SRE engineers who need an answer the registry cannot give them: did anything we pulled change under the same version number?

![galaxyproof demo: a same-version swap is denied, the clean copy passes, a floating pin is flagged for review](demo/galaxyproof-demo.gif)

## Why this exists

In December 2026 Ansible Galaxy went offline and the Ansible Community confirmed a security incident (2026-12-28), with credentials rotated and forensic work ongoing. No collection has been named as tampered, and none has been ruled out. Run `galaxyproof explain incident` for the sourced summary and its caveats.

The built-in checks do not settle the operator's question:

- Install verifies the tarball against a SHA-256 advertised by the same Galaxy API that served it. A registry that can edit metadata can advertise the hash of a swapped archive.
- `ansible-galaxy collection verify` online compares against what the registry serves now - backwards while the registry is the suspect, unavailable while it is down.
- `verify --offline` checks files against the MANIFEST.json / FILES.json chain inside the archive. A swapped archive carries a regenerated, self-consistent chain, so it passes.
- `requirements.yml` has no field for your own hash, Galaxy has no lockfile, and roles have no verify subcommand at all.

galaxyproof adds the missing anchor: a lockfile you hold, in your repo, made from a copy you trust. The hash that matters lives with you, not with the registry.

## Install from source

Requires Node.js 20 or newer. Zero runtime dependencies.

```bash
git clone https://github.com/techdevfun/galaxyproof.git
cd galaxyproof
npm ci --ignore-scripts --no-audit --no-fund && npm run build
```

Then run it as `node dist/cli.js <command>`, or link the `galaxyproof` bin from `package.json` into your PATH. The examples below write `galaxyproof` for brevity.

## Quick start: see a swap caught

```bash
galaxyproof replay
```

Replay builds a synthetic tree in a temp directory: `acme.web` 1.4.2 locked from a clean copy, then the same version swapped in with one extra task file and a self-consistent manifest chain, then restored, then checked against a floating requirement. Real output:

```text
2. The registry serves acme.web 1.4.2 again, same version, one
   extra task file, manifest chain regenerated to match.
   check verdict: DENY (exit 2)
   - MANIFEST.json bytes differ from the lock (same-version swap shape)
   - FILES.json bytes differ from the lock
   - file present now but not in the lock: tasks/extra.yml

3. Clean copy restored.
   check verdict: PASS (exit 0)

4. Same clean tree, but requirements.yml floats with >=1.0.0.
   check verdict: REVIEW (exit 1)
```

## Commands

### inventory

Scan an installed tree and report what is actually there: identity, version, manifest-chain status, tree hash, install-info timestamp, and how firmly each requirement pins its version.

```bash
galaxyproof inventory --root . --requirements requirements.yml
```

```text
galaxyproof inventory of .
  collection acme.web 1.4.2 chain=ok files=5 tree=1c66807547d1...
  role webserver files=3 tree=131e965ee5cd...
  requirement collection acme.web version=1.4.2 pin=exact
  requirement role webserver version=2.0.1 pin=exact
```

The root is the directory containing `ansible_collections/` and/or `roles/`. Add `--json` for machine-readable output. Unparseable files and broken chains are findings, never silent skips.

### lock

Write the lockfile. Per collection it records the version, SHA-256 of MANIFEST.json and FILES.json, a deterministic tree hash, and a per-file hash map; per role, the tree hash and per-file map. `__pycache__` and `*.pyc` are excluded and the exclusion is recorded in the lock, because bytecode churn after first use is not tampering.

```bash
galaxyproof lock --root . --out galaxyproof.lock.json
```

Locking refuses to overwrite an existing lock without `--force`: silently re-locking after an incident would bless whatever bytes happen to be on disk. Commit the lock to your repo.

### check

Compare the installed tree against the lock, audit requirement pins, and optionally triage what landed inside an exposure window.

```bash
galaxyproof check --root . --lock galaxyproof.lock.json \
  --requirements requirements.yml --since 2026-12-07 --out receipt.json
```

| Verdict | Exit | Meaning |
| --- | --- | --- |
| PASS | 0 | Every installed item is lock-covered and byte-identical, and every requirement is exact-pinned (or commit-pinned) and covered. |
| REVIEW | 1 | Something needs a human: an item the lock does not cover, a locked item missing, a floating or range pin, a git source not pinned to a full commit, files not listed in FILES.json, or an uncovered item whose install timestamp falls in the `--since` / `--until` window. |
| DENY | 2 | Content differs from the lock (named per file), a version mismatch, a broken manifest chain (FILES.json hash mismatch, listed file modified or missing), or a FILES.json entry escaping the collection root. |

`--json` prints a receipt instead of the human summary; `--out` also writes it to a file. The receipt carries the lock hash, per-item verdicts and findings - evidence an auditor can re-run. It never contains file contents.

Exposure-window triage uses install-info and manifest mtimes, and only for items the lock does not cover. It is labeled triage in the output, because that is all it is.

### replay

The synthetic swap demo above. Offline, deterministic, self-cleaning.

### explain

Sourced background with caveats: `galaxyproof explain incident`, `explain verify`, or `explain lock`.

### mcp

A stdio MCP server exposing `inventory`, `check` and `explain` tools, plus `lock` which requires an explicit output path argument.

```bash
galaxyproof mcp
```

## GitHub Action

Gate CI on the lock. The action exits with the verdict code, so REVIEW and DENY fail the job, and exposes `verdict` and `findings` outputs.

```yaml
name: galaxyproof
on: [push, pull_request]
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techdevfun/galaxyproof@v0.1.0
        with:
          root: .
          lock: galaxyproof.lock.json
          requirements: requirements.yml
          since: "2026-12-07"
```

## How it treats your tree

- No network, ever. It works while Galaxy is down, which is rather the point.
- Collection and role code is hashed, never executed.
- FILES.json entries that escape the collection root (`../`) are reported, never followed. Symlinks are not followed either; a link resolving outside the item root is a DENY finding.
- The manifest chain is verified link by link: SHA-256 of FILES.json against MANIFEST.json, then every listed file against disk.

## Honest limits

- A lock created after a compromise only freezes the bytes you have; it cannot prove they were clean. The lock's value depends on when and where it was made - ideally at review time, from a copy you trust, and committed to your repo.
- mtime exposure triage can be fooled by clock changes, restores and image rebuilds. It prioritizes review; it does not clear anything.
- galaxyproof does not verify publisher identity or GPG signatures. Use ansible-galaxy signature options where your server supports them.
- It does not contact Galaxy and cannot tell you whether any specific collection was tampered with in December 2026. Nobody has published that list.
- Roles are locked by tree hash only; there is no upstream role manifest to chain to.
- It does not install or resolve dependencies. ansible-galaxy keeps that job.

## Roadmap

- Lock diffing between two lockfiles, for reviewing what a version bump actually changed.
- A `requirements.yml` rewrite helper that pins floating specs to the locked versions.
- Optional detached-signature verification of the lockfile itself for teams that sign repo artifacts.

## Development

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm run preflight
```

Tests cover the requirements parser, manifest-chain breaks, tree-hash determinism, bytecode exclusion, path traversal, the full verdict matrix, lock overwrite refusal, replay, and the MCP handshake. The `examples/` tree is a small clean collection plus role that inventory, lock and check run against in CI.

## License

MIT. See [LICENSE](LICENSE).
