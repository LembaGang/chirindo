// L-17: scripts/scan-own-commits.mjs scans only the commits a branch adds to
// its base, with the repo's .gitleaks.toml, and names commit, file and rule,
// never the value.
//
// Every key-like value here is made at run time (random base64url), never
// committed: the rule this check enforces applies to its own test too. Before
// the value is used, a plain `gitleaks dir` scan with the repo's config must
// report it, so the test proves the real binary matches it rather than
// assuming so.
//
// The gitleaks binary comes from the script itself (--install-only): on Linux
// x64, CI included, it downloads the release .github/workflows/gitleaks.yml
// pins and checks its SHA-256, and a failure there fails this test. Elsewhere
// the suite is skipped only when no gitleaks is on PATH or in $GITLEAKS_BIN,
// and says so.

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { arch, platform } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";

const ROOT = join(import.meta.dirname, "..");
const SCRIPT = join(ROOT, "scripts", "scan-own-commits.mjs");
const CONFIG = join(ROOT, ".gitleaks.toml");
const TIMEOUT = 120_000;

function run(cmd: string, args: string[], cwd: string) {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8" });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

const install = spawnSync(process.execPath, [SCRIPT, "--install-only"], { encoding: "utf8", timeout: TIMEOUT });
const autoDownload = platform() === "linux" && arch() === "x64";
const haveGitleaks = install.status === 0;
const GITLEAKS = install.stdout.trim();
const SKIP_REASON = haveGitleaks
  ? ""
  : `no gitleaks on this machine (${platform()} ${arch()}); install the version CI pins or set GITLEAKS_BIN: ${install.stderr.trim()}`;

if (!haveGitleaks && !autoDownload) {
  // Visible in the run log: this is the only case the suite skips.
  process.stderr.write(`[scan-own-commits.test] SKIPPED: ${SKIP_REASON}\n`);
}

const dirs: string[] = [];
afterAll(() => dirs.forEach(cleanupTmpDir));

function git(cwd: string, ...args: string[]) {
  const r = run("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], cwd);
  if (r.status !== 0) throw new Error(`git ${args.join(" ")}: ${r.stderr}`);
  return r.stdout.trim();
}

// A JSON "key" field holding 43 random base64url characters, confirmed to be
// reported by the real gitleaks with the repo's config (generic-api-key). A
// random value can, rarely, contain a gitleaks stopword and be suppressed, so
// up to five values are tried; one that is never reported fails the test.
function keyLikeJson(): { text: string; value: string } {
  for (let i = 0; i < 5; i++) {
    const value = randomBytes(32).toString("base64url");
    const text = `{\n  "key": "${value}"\n}\n`;
    const dir = makeTmpDir("scan-own-probe-");
    dirs.push(dir);
    writeFileSync(join(dir, "probe.json"), text);
    const report = join(dir, "report.json");
    run(GITLEAKS, ["dir", join(dir, "probe.json"), "--config", CONFIG, "--redact", "--no-banner", "--exit-code", "1",
      "--report-format", "json", "--report-path", report], dir);
    const findings = JSON.parse(readFileSync(report, "utf8")) as { RuleID: string }[];
    if (findings.some((f) => f.RuleID === "generic-api-key")) return { text, value };
  }
  throw new Error("five random key-like values were all left unreported by gitleaks generic-api-key");
}

// A repo whose main (and refs/remotes/origin/main) holds the real config and,
// optionally, a key-like value of its own, with branch `feat` checked out.
function repo(opts: { mainValue?: boolean } = {}): string {
  const dir = makeTmpDir("scan-own-repo-");
  dirs.push(dir);
  git(dir, "init", "-q", "-b", "main");
  copyFileSync(CONFIG, join(dir, ".gitleaks.toml"));
  writeFileSync(join(dir, "README.md"), "base\n");
  git(dir, "add", "-A");
  git(dir, "commit", "-qm", "base");
  if (opts.mainValue) {
    writeFileSync(join(dir, "already-on-main.json"), keyLikeJson().text);
    git(dir, "add", "-A");
    git(dir, "commit", "-qm", "a value already on main");
  }
  git(dir, "update-ref", "refs/remotes/origin/main", "main");
  git(dir, "checkout", "-qb", "feat");
  return dir;
}

function scan(dir: string, ...args: string[]) {
  return run(process.execPath, [SCRIPT, "--gitleaks", GITLEAKS, ...args], dir);
}

describe.skipIf(!haveGitleaks && !autoDownload)("scan-own-commits: the branch's own commits only", () => {
  it("the binary is available (on Linux x64 it is downloaded and checksum-verified)", () => {
    expect(install.status, SKIP_REASON).toBe(0);
  });

  it("fails and names commit, file and rule, never the value, for a committed key-like value", () => {
    const dir = repo();
    const { text, value } = keyLikeJson();
    mkdirSync(join(dir, "examples", "demo"), { recursive: true });
    writeFileSync(join(dir, "examples", "demo", "proof.json"), text);
    git(dir, "add", "-A");
    git(dir, "commit", "-qm", "demo: commit a proof");
    const sha = git(dir, "rev-parse", "HEAD").slice(0, 12);

    const r = scan(dir);
    expect(r.status, r.stderr).toBe(1);
    expect(r.stdout).toContain("These commits add values that look like keys");
    expect(r.stdout).toContain(`${sha}  demo: commit a proof`);
    expect(r.stdout).toContain("examples/demo/proof.json:2  rule generic-api-key");
    expect(r.stdout).toContain("Build such values at run time in the test or demo instead of committing them");
    expect(r.stdout + r.stderr).not.toContain(value);
  }, TIMEOUT);

  it("passes a clean branch even when main itself holds a key-like value (only own commits are read)", () => {
    const dir = repo({ mainValue: true });
    writeFileSync(join(dir, "notes.txt"), "nothing key-like here\n");
    git(dir, "add", "-A");
    git(dir, "commit", "-qm", "clean change");

    const r = scan(dir);
    expect(r.status, r.stdout + r.stderr).toBe(0);
    expect(r.stdout).toContain("OK: the 1 commit(s) HEAD adds to origin/main add no value that looks like a key");

    // The same history scanned in full does report main's value: the clean
    // result above is the narrowing, not a blind scan.
    const full = run(GITLEAKS, ["git", dir, "--log-opts=--all", "--config", join(dir, ".gitleaks.toml"), "--redact", "--no-banner",
      "--exit-code", "1"], dir);
    expect(full.status).toBe(1);
  }, TIMEOUT);

  it("passes when the branch has no commits of its own", () => {
    const dir = repo({ mainValue: true });
    const r = scan(dir);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain("no commits of its own");
  }, TIMEOUT);

  it("scans a given --head, as the pre-push hook does for each pushed commit", () => {
    const dir = repo();
    writeFileSync(join(dir, "fixture.json"), keyLikeJson().text);
    git(dir, "add", "-A");
    git(dir, "commit", "-qm", "fixture");
    const dirty = git(dir, "rev-parse", "HEAD");
    git(dir, "checkout", "-q", "main");
    expect(scan(dir).stdout).toContain("no commits of its own");
    const r = scan(dir, "--head", dirty);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("fixture.json:2  rule generic-api-key");
  }, TIMEOUT);

  it("refuses (exit 2, never a pass) without the repo's config or a base", () => {
    const dir = repo();
    git(dir, "rm", "-q", ".gitleaks.toml");
    git(dir, "commit", "-qm", "drop config");
    const noConfig = scan(dir);
    expect(noConfig.status).toBe(2);
    expect(noConfig.stderr).toContain("refusing to fall back to gitleaks' built-in rules");

    const noBase = scan(dir, "--base", "no-such-branch", "--config", CONFIG);
    expect(noBase.status).toBe(2);
    expect(noBase.stderr).toContain("could not run");
  }, TIMEOUT);
});

describe("scan-own-commits: wiring", () => {
  const workflow = readFileSync(join(ROOT, ".github", "workflows", "gitleaks.yml"), "utf8");

  it("runs on pull requests in the gitleaks job, before the full-history scan, against the PR's base", () => {
    const own = workflow.indexOf("node scripts/scan-own-commits.mjs");
    const full = workflow.indexOf("- name: Scan full history");
    expect(own).toBeGreaterThan(-1);
    expect(full).toBeGreaterThan(own);
    const step = workflow.slice(workflow.lastIndexOf("- name:", own), own);
    expect(step).toContain("if: github.event_name == 'pull_request'");
    expect(workflow.slice(own, own + 200)).toContain("--base \"origin/${BASE_REF}\"");
    expect(workflow.slice(own, own + 200)).toContain("--gitleaks ./gitleaks");
  });

  it("the full scan still reads every branch", () => {
    expect(workflow).toContain('--log-opts="--all --full-history"');
  });

  it("the opt-in pre-push hook runs the script for each pushed commit", () => {
    const hook = readFileSync(join(ROOT, ".githooks", "pre-push"), "utf8");
    expect(hook.startsWith("#!/bin/sh\n")).toBe(true);
    expect(hook).toContain("scripts/scan-own-commits.mjs");
    expect(hook).toContain('--head "$local_sha"');
  });
});
