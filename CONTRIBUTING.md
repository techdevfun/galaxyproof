# Contributing

Thanks for looking. galaxyproof is small on purpose: zero runtime
dependencies, offline by design, and it never executes the code it
hashes. Changes that keep those properties are welcome.

## Setup

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm run build
npm test
npm run preflight
```

## Ground rules

- New verdict behavior needs a test in `test/unit.test.js` or
  `test/e2e.test.js` that pins the verdict and the exit code.
- Anything that reads a tree must treat it as hostile: no following
  symlinks or `../` entries out of an item root, no executing content.
- Keep the honest-limits section of the README true. If a change makes
  a limit smaller, say so in the same pull request.
- Public text is plain ASCII with hyphens, not em dashes; the preflight
  script enforces this in CI.

## Reporting a problem

Open an issue with the command you ran, the verdict you got, and the
verdict you expected. A minimal tree (collection or role) that
reproduces it helps more than a screenshot. Please do not paste lock
files from private infrastructure without checking what they reveal
about your estate first.
