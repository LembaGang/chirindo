# Contributing to Chirindo

This file holds the house rules that apply to every change, whoever or
whatever writes it (a person, or an AI agent working from a handoff or a
prompt). Agents: `CLAUDE.md` points here; a handoff or prompt that asks for a
demo, a fixture or a test inherits these rules without restating them.

## Before you push

- `npm ci`, then `npm run typecheck`, `npm run build` and `npm test`.
- `node scripts/scan-own-commits.mjs` (see below). CI runs it on every pull
  request; running it first saves a red check.

## Key-like values in tests and demos

The secret scan (`.github/workflows/gitleaks.yml`, with `.gitleaks.toml`)
reads the full history of **every branch** on each run. So one branch that
commits a value that looks like a key turns the scan red on every other
branch too, and sends failure emails, until someone adds an allowlist entry.
That happened three times on 2026-12-20 (the KYAPay issuer-records demo, the
key-history demo, and committed WAG `.jwt` test vectors).

**The rule.** Demo and test code builds key-like values at run time. It does
not commit them. Key-like means anything a secret scanner reads as a
credential: private or public keys and JWKs, JWTs and other signed tokens,
RFC 7638 thumbprints, salts, API-key-shaped strings, any long random string in
a field named like `key`, `token`, `secret` or `salt`.

- In a test: generate the key or token in the test (or in a helper the test
  calls) on each run, in memory, with fresh made-up keys.
- In a demo: have the demo script generate what it needs when it runs, and
  have its README show the command and the shape of the output rather than
  committed output that carries the values. If a demo must reproduce the same
  values across runs, derive them from a short, plainly made-up label at run
  time, as `openIssuerRecords({ demoDeterministic: true, demoLabel })` does,
  and commit the label, not the derived values.
- A value that is fine to publish is still not fine to commit, if nothing
  outside this repository needs the committed bytes.

**The allowlist is narrow on purpose.** An entry in `.gitleaks.toml` is only
for a value that outside implementers depend on, such as the published
conformance vectors in `conformance/vectors-v1.json`. Each entry names one
path and one exact value, with `condition = "AND"`, so the path alone never
silences anything; the header of `.gitleaks.toml` explains why, and the
workflow's canary step proves the AND is live on every run. A new entry needs
a comment saying why the value is public and who depends on it.

## The own-commit scan

`scripts/scan-own-commits.mjs` scans only the commits your branch adds to
`origin/main` (from their merge base to `HEAD`), with the repo's
`.gitleaks.toml`, and prints each commit, file, line and rule that adds a
key-like value. It never prints the value.

```
node scripts/scan-own-commits.mjs                 # HEAD against origin/main
node scripts/scan-own-commits.mjs --fetch         # fetch origin main first
node scripts/scan-own-commits.mjs --base origin/<branch> --head <rev>
```

Exit 0: nothing found (or no commits of its own). Exit 1: findings, each named.
Exit 2: the check could not run (no base, no config, no gitleaks); a 2 is
never a pass. On Linux x64 the script downloads the gitleaks release the CI
workflow pins and checks its SHA-256 against the workflow's
`GITLEAKS_SHA256`. Elsewhere, install that gitleaks version and put it on
`PATH`, or set `GITLEAKS_BIN`.

In CI it runs as the step "Scan this pull request's own commits (L-17)" in
the gitleaks job, on pull requests, before the full-history scan, which stays
as it is.

### Opt-in pre-push hook

To run the same check on every push from your clone:

```
git config core.hooksPath .githooks
```

`.githooks/pre-push` blocks a push whose commits add a key-like value, and
warns (and lets the push through) when the check cannot run, since CI runs it
anyway. If your clone already uses another hooks folder (for example a local
`scripts/git-hooks/`, which is git-ignored), setting `core.hooksPath` replaces
it; copy what you need from it into your local setup first.
