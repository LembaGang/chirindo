#!/usr/bin/env node
// L-17. Scan only this branch's OWN commits for values that look like keys.
//
// The full secret scan (.github/workflows/gitleaks.yml, "Scan full history")
// reads every branch (`--log-opts="--all"`), so one branch that commits a
// key-like demo or test value turns every other branch's check red, and the
// failure names no branch. This check runs first and answers the narrower
// question: do the commits this branch adds, the ones not yet on the base
// branch, add such a value? If they do, it names each commit, file, line and
// rule, and never the value (gitleaks runs with --redact and the value is not
// printed at all).
//
//   node scripts/scan-own-commits.mjs [--base <ref>] [--head <rev>] [--fetch]
//                                     [--config <file>] [--gitleaks <binary>]
//   node scripts/scan-own-commits.mjs --install-only   prints the binary's path
//
// Range: merge-base(<base>, <head>)..<head>. Defaults: --base origin/main,
// --head HEAD, --config <repo>/.gitleaks.toml (the repo's own config, never
// gitleaks' built-in rules: a missing config is an error, not a fallback).
// When <base> does not resolve and it names a remote branch, the script fetches
// it once; --fetch fetches it first even when it resolves (a failed fetch then
// only warns, and the local ref is used).
//
// The gitleaks binary: --gitleaks, else $GITLEAKS_BIN, else on Linux x64 the
// release the CI scan pins, downloaded once and checked against the SHA-256 the
// workflow pins (GITLEAKS_VERSION and GITLEAKS_SHA256 are read from
// .github/workflows/gitleaks.yml, so the pin lives in one place), else
// `gitleaks` on PATH.
//
// Exit codes: 0 no finding in the branch's own commits (or no own commits);
// 1 findings, each named; 2 the check could not run (no base, no config, no
// gitleaks, an unreadable report). A 2 is never a pass.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from "node:fs";
import { arch, platform, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const WORKFLOW = join(SCRIPT_DIR, "..", ".github", "workflows", "gitleaks.yml");

export const ADVICE =
  "Build such values at run time in the test or demo instead of committing them " +
  "(see CONTRIBUTING.md, \"Key-like values in tests and demos\"). " +
  "The .gitleaks.toml allowlist is only for values outside implementers depend on, " +
  "such as published conformance vectors, one entry per path and value with condition = \"AND\".";

class CannotRun extends Error {}

function parseArgs(argv) {
  const opts = { base: "origin/main", head: "HEAD", fetch: false, config: null, gitleaks: null, installOnly: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => {
      const v = argv[++i];
      if (v === undefined || v.startsWith("--")) throw new CannotRun(`${a} needs a value`);
      return v;
    };
    if (a === "--base") opts.base = val();
    else if (a === "--head") opts.head = val();
    else if (a === "--config") opts.config = val();
    else if (a === "--gitleaks") opts.gitleaks = val();
    else if (a === "--fetch") opts.fetch = true;
    else if (a === "--install-only") opts.installOnly = true;
    else if (a === "--help" || a === "-h") opts.help = true;
    else throw new CannotRun(`unknown argument ${a}`);
  }
  return opts;
}

function git(args, opts = {}) {
  const r = spawnSync("git", args, { encoding: "utf8", ...opts });
  if (r.error) throw new CannotRun(`git could not start: ${r.error.message}`);
  return r;
}

function gitOut(args, what) {
  const r = git(args);
  if (r.status !== 0) throw new CannotRun(`${what}: ${(r.stderr || "").trim() || `git ${args.join(" ")} exited ${r.status}`}`);
  return r.stdout.trim();
}

// The version and tarball digest the CI scan pins, read from the workflow so
// they are stated once. Exactly one of each, or refuse.
export function readPin(workflowText) {
  const one = (name) => {
    const re = new RegExp(`^\\s*${name}:\\s*"([^"]+)"\\s*$`, "gm");
    const hits = [...workflowText.matchAll(re)].map((m) => m[1]);
    if (hits.length !== 1) throw new CannotRun(`expected exactly one ${name} in .github/workflows/gitleaks.yml, found ${hits.length}`);
    return hits[0];
  };
  const version = one("GITLEAKS_VERSION");
  const sha256 = one("GITLEAKS_SHA256");
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new CannotRun(`GITLEAKS_VERSION ${JSON.stringify(version)} is not a version`);
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new CannotRun("GITLEAKS_SHA256 is not a lowercase SHA-256 hex digest");
  return { version, sha256 };
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function runs(bin) {
  const r = spawnSync(bin, ["version"], { encoding: "utf8" });
  return r.status === 0 ? r.stdout.trim() : null;
}

// Downloads the pinned Linux x64 release once into the OS temp folder, checks
// the tarball against the pinned digest before extracting it (and again on
// every later use of the cached tarball), and returns the binary's path.
function installPinned(pin, log) {
  const dir = join(tmpdir(), `chirindo-gitleaks-${pin.version}`);
  mkdirSync(dir, { recursive: true });
  const tarball = join(dir, `gitleaks_${pin.version}_linux_x64.tar.gz`);
  const url = `https://github.com/gitleaks/gitleaks/releases/download/v${pin.version}/gitleaks_${pin.version}_linux_x64.tar.gz`;
  if (existsSync(tarball) && sha256File(tarball) !== pin.sha256) rmSync(tarball, { force: true });
  if (!existsSync(tarball)) {
    log(`[scan-own-commits] downloading gitleaks ${pin.version} (pinned in .github/workflows/gitleaks.yml)`);
    const part = `${tarball}.part-${process.pid}`;
    const r = spawnSync("curl", ["-sSfL", "--retry", "3", "-o", part, url], { encoding: "utf8" });
    if (r.error || r.status !== 0) {
      rmSync(part, { force: true });
      throw new CannotRun(`could not download gitleaks ${pin.version}: ${r.error ? r.error.message : (r.stderr || "").trim()}`);
    }
    const got = sha256File(part);
    if (got !== pin.sha256) {
      rmSync(part, { force: true });
      throw new CannotRun(`gitleaks ${pin.version} tarball has SHA-256 ${got}, not the pinned ${pin.sha256}; refusing to run it`);
    }
    renameSync(part, tarball);
  }
  const bin = join(dir, "gitleaks");
  const x = spawnSync("tar", ["-xzf", tarball, "-C", dir, "gitleaks"], { encoding: "utf8" });
  if (x.error || x.status !== 0) throw new CannotRun(`could not extract gitleaks: ${x.error ? x.error.message : (x.stderr || "").trim()}`);
  if (runs(bin) === null) throw new CannotRun(`the extracted gitleaks at ${bin} does not run`);
  return bin;
}

export function findGitleaks(opts, log = (l) => process.stderr.write(l + "\n")) {
  const pin = readPin(readFileSync(WORKFLOW, "utf8"));
  const explicit = opts.gitleaks || process.env.GITLEAKS_BIN;
  let bin;
  if (explicit) {
    if (runs(explicit) === null) throw new CannotRun(`gitleaks at ${explicit} does not run`);
    bin = explicit;
  } else if (platform() === "linux" && arch() === "x64") {
    bin = installPinned(pin, log);
  } else if (runs("gitleaks") !== null) {
    bin = "gitleaks";
  } else {
    throw new CannotRun(
      `no gitleaks found. Install gitleaks ${pin.version} (the version CI pins) and put it on PATH, ` +
        `or set GITLEAKS_BIN to its path. Only the Linux x64 release is downloaded automatically, ` +
        `because only its checksum is pinned.`,
    );
  }
  const version = (runs(bin) || "").replace(/^v/, "");
  if (version !== pin.version) {
    log(`[scan-own-commits] warning: gitleaks ${version || "(unknown version)"} at ${bin}; CI pins ${pin.version}, so results may differ`);
  }
  return bin;
}

function resolveRev(rev) {
  const r = git(["rev-parse", "--verify", "--quiet", `${rev}^{commit}`]);
  return r.status === 0 ? r.stdout.trim() : null;
}

// "origin/main" -> ["origin", "main"] when "origin" is a configured remote.
function remoteBranch(ref) {
  const m = /^(?:refs\/remotes\/)?([^/]+)\/(.+)$/.exec(ref);
  if (!m) return null;
  const remotes = git(["remote"]).stdout.split("\n").map((s) => s.trim());
  return remotes.includes(m[1]) ? [m[1], m[2]] : null;
}

function fetchBase(base, mustSucceed, log) {
  const rb = remoteBranch(base);
  if (!rb) {
    if (mustSucceed) throw new CannotRun(`base ${base} does not resolve and is not a remote branch to fetch`);
    return;
  }
  const [remote, branch] = rb;
  const r = git(["fetch", "--quiet", "--no-tags", remote, `+refs/heads/${branch}:refs/remotes/${remote}/${branch}`]);
  if (r.status !== 0) {
    const why = (r.stderr || "").trim();
    if (mustSucceed) throw new CannotRun(`could not fetch ${remote} ${branch}: ${why}`);
    log(`[scan-own-commits] warning: could not fetch ${remote} ${branch}, using the local ${base}: ${why}`);
  }
}

export function main(argv, log = (l) => process.stderr.write(l + "\n"), out = (l) => process.stdout.write(l + "\n")) {
  try {
    const opts = parseArgs(argv);
    if (opts.help) {
      out("usage: node scripts/scan-own-commits.mjs [--base <ref>] [--head <rev>] [--fetch] [--config <file>] [--gitleaks <binary>] [--install-only]");
      return 0;
    }
    if (opts.installOnly) {
      out(findGitleaks(opts, log));
      return 0;
    }

    const top = gitOut(["rev-parse", "--show-toplevel"], "not inside a git repository");
    const config = resolve(opts.config ?? join(top, ".gitleaks.toml"));
    process.chdir(top);
    if (!existsSync(config)) throw new CannotRun(`no gitleaks config at ${config}; refusing to fall back to gitleaks' built-in rules`);

    if (opts.fetch) fetchBase(opts.base, false, log);
    let baseSha = resolveRev(opts.base);
    if (baseSha === null) {
      fetchBase(opts.base, true, log);
      baseSha = resolveRev(opts.base);
      if (baseSha === null) throw new CannotRun(`base ${opts.base} does not resolve after fetching it`);
    }
    const headSha = resolveRev(opts.head);
    if (headSha === null) throw new CannotRun(`head ${opts.head} does not resolve`);
    const mb = git(["merge-base", baseSha, headSha]);
    if (mb.status !== 0) {
      throw new CannotRun(`no merge base between ${opts.base} and ${opts.head} (a shallow clone? fetch full history first)`);
    }
    const mergeBase = mb.stdout.trim();
    const range = `${mergeBase}..${headSha}`;
    const count = Number(gitOut(["rev-list", "--count", range], "could not count the branch's commits"));
    if (count === 0) {
      out(`[scan-own-commits] no commits of its own: ${opts.head} adds nothing to ${opts.base}. Nothing to scan.`);
      return 0;
    }

    const bin = findGitleaks(opts, log);
    const scratch = mkdtempSync(join(tmpdir(), "scan-own-commits-"));
    try {
      const report = join(scratch, "report.json");
      const r = spawnSync(
        bin,
        [
          "git", top,
          `--log-opts=${range}`,
          "--config", config,
          "--redact",
          "--no-banner",
          "--exit-code", "1",
          "--report-format", "json",
          "--report-path", report,
        ],
        { encoding: "utf8" },
      );
      if (r.error) throw new CannotRun(`gitleaks could not start: ${r.error.message}`);
      // gitleaks exits 1 both for "leaks found" and for a config or git error,
      // so the verdict is read from the report, never from the exit code alone.
      let findings;
      try {
        findings = JSON.parse(readFileSync(report, "utf8"));
      } catch {
        throw new CannotRun(`gitleaks wrote no readable report (exit ${r.status}): ${(r.stderr || "").trim().split("\n").slice(-3).join(" | ")}`);
      }
      if (!Array.isArray(findings)) throw new CannotRun("gitleaks report is not a list");
      if (findings.length === 0) {
        if (r.status !== 0) throw new CannotRun(`gitleaks exited ${r.status} with no findings: ${(r.stderr || "").trim()}`);
        out(`[scan-own-commits] OK: the ${count} commit(s) ${opts.head} adds to ${opts.base} add no value that looks like a key.`);
        return 0;
      }
      out(reportText(findings, count, opts));
      return 1;
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }
  } catch (e) {
    if (e instanceof CannotRun) {
      log(`[scan-own-commits] could not run: ${e.message}`);
      return 2;
    }
    throw e;
  }
}

// The plain message. Commit, subject, file, line and rule only: never the
// value, its match or its fingerprint's secret part.
export function reportText(findings, count, opts) {
  const byCommit = new Map();
  for (const f of findings) {
    const c = String(f.Commit || "(unknown commit)");
    if (!byCommit.has(c)) byCommit.set(c, { message: String(f.Message || "").split("\n")[0], rows: [] });
    byCommit.get(c).rows.push(`    ${f.File}:${f.StartLine}  rule ${f.RuleID}`);
  }
  const lines = [
    `These commits add values that look like keys (${findings.length} finding(s) in the ${count} commit(s) ${opts.head} adds to ${opts.base}):`,
  ];
  for (const [commit, { message, rows }] of byCommit) {
    lines.push(`  ${commit.slice(0, 12)}  ${message}`);
    lines.push(...[...new Set(rows)]);
  }
  lines.push(ADVICE);
  return lines.join("\n");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
