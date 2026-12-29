#!/usr/bin/env bash
# Capture demo/transcript.txt from real CLI runs. Run from the repo root
# after `npm run build`. The GIF is rendered from this transcript by
# scripts/render-gif.py, so what the demo shows is what the tool printed.
set -u
cd "$(dirname "$0")/.."
out="demo/transcript.txt"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

{
  echo '$ galaxyproof replay'
  node dist/cli.js replay
  echo
  echo '$ galaxyproof lock --root examples --out galaxyproof.lock.json'
  node dist/cli.js lock --root examples --out "$tmp/galaxyproof.lock.json" \
    | sed "s|$tmp/galaxyproof.lock.json|galaxyproof.lock.json|"
  echo
  echo '$ galaxyproof check --root examples --lock galaxyproof.lock.json --requirements examples/requirements.yml'
  node dist/cli.js check --root examples --lock "$tmp/galaxyproof.lock.json" \
    --requirements examples/requirements.yml
  echo "exit code: $?"
} > "$out"
echo "wrote $out"
