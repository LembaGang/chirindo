// The two workflows that put something on the internet, read as text: what must stay true of
// them for a release to be the reviewed code and nothing else. No YAML parser is needed for
// files that this repository writes itself.

import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const DIR = resolve(import.meta.dirname, "..", ".github", "workflows");
const read = (name: string): string => readFileSync(join(DIR, name), "utf8").replace(/^\s*#.*\n/gm, "");

// The lines that belong to `key` at this depth, without it.
function block(text: string, key: string, depth = 0): string {
  const pad = " ".repeat(depth);
  const all = text.split("\n");
  const at = all.findIndex((l) => l.startsWith(`${pad}${key}:`));
  if (at < 0) throw new Error(`no ${key}`);
  const end = all.findIndex((l, i) => i > at && l.trim() !== "" && !l.startsWith(`${pad} `));
  return [all[at]!.slice(pad.length + key.length + 1), ...all.slice(at + 1, end < 0 ? undefined : end)].join("\n");
}
// A job's steps, each with its place.
const stepsOf = (job: string): string[] => block(job, "steps", 4).split(/^      - /m).slice(1);
const place = (steps: string[], what: RegExp): number => {
  const found = steps.map((s, i) => (what.test(s) ? i : -1)).filter((i) => i >= 0);
  expect(found, String(what)).toHaveLength(1);
  return found[0]!;
};

for (const [name, jobs] of [["release.yml", ["pack", "test", "stage"]], ["publish-mcp-registry.yml", ["check", "registry"]]] as const) {
  describe(name, () => {
    const text = read(name);
    const job = (n: string): string => block(block(text, "jobs"), n, 2);

    it("has exactly the jobs that are looked at here", () => {
      expect([...block(text, "jobs").matchAll(/^  (\S+):/gm)].map((m) => m[1])).toEqual([...jobs]);
    });
    it("runs only when somebody starts it by hand", () => {
      expect([...block(text, "on").matchAll(/^  (\S+):/gm)].map((m) => m[1])).toEqual(["workflow_dispatch"]);
    });
    it("names every action by its commit, and each package installer by its lock file without install scripts", () => {
      const uses = [...text.matchAll(/uses:\s*(\S+)/g)].map((m) => m[1]!);
      expect(uses.length).toBeGreaterThan(2);
      for (const u of uses) expect(u).toMatch(/^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/);
      for (const [cmd] of text.matchAll(/npm (ci|install|i|add)\b.*/g)) expect(cmd).toBe("npm ci --ignore-scripts");
      for (const [, pkg] of text.matchAll(/npx\s+(?:--yes\s+)?(\S+)/g)) expect(pkg).toMatch(/^[a-z@/-]+@\d+\.\d+\.\d+$/);
    });
    it("uses no secret, keeps no sign-in to the repository, and puts no input into a script's text", () => {
      expect(text).not.toMatch(/secrets\./);
      const checkouts = text.split(/^      - /m).filter((s) => s.includes("actions/checkout@"));
      expect(checkouts.length).toBeGreaterThan(0);
      for (const c of checkouts) expect(c).toContain("persist-credentials: false");
      for (const s of text.split(/^      - /m)) if (s.includes("run:")) expect(s.slice(s.indexOf("run:"))).not.toMatch(/\$\{\{/);
    });
    it("only the last job can prove who it is, and it waits for all the others", () => {
      const last = jobs.at(-1)!;
      expect(block(text, "permissions").trim()).toBe("contents: read");
      for (const j of jobs) {
        if (j === last) expect(job(j)).toMatch(/^      id-token: write/m);
        else expect(job(j)).not.toMatch(/permissions:|id-token/);
      }
      const needs = /^    needs: \[?([^\]\n]+)\]?$/m.exec(job(last))![1]!.split(",").map((n) => n.trim());
      expect(needs).toEqual(jobs.slice(0, -1));
      expect(text).not.toMatch(/continue-on-error|\|\| true/);
      expect(job(last).match(/^    if:/m)).toBeNull();
    });
    it("stops first of all unless it was confirmed, and on main", () => {
      const first = stepsOf(job(jobs[0]))[0]!;
      expect(first).toContain("REF: ${{ github.ref }}");
      expect(first).toContain("CONFIRM: ${{ inputs.confirm }}");
      expect(first).toMatch(/^ +\[ "\$REF" = "refs\/heads\/main" \] \|\| \{ .*exit 1; \}$/m);
      expect(first).toMatch(name === "release.yml" ? /^ +\[ "\$CONFIRM" = "release" \] \|\| \{ .*exit 1; \}$/m : /^ +\[ "\$CONFIRM" = "\$ACTION" \] \|\| \{ .*exit 1; \}$/m);
    });
  });
}

describe("release.yml: the package that goes out", () => {
  const jobs = block(read("release.yml"), "jobs");
  const [pack, test, stage] = ["pack", "test", "stage"].map((n) => block(jobs, n, 2)) as [string, string, string];

  it("is packed on a machine where nothing but the compiler has run", () => {
    const steps = stepsOf(pack);
    const [install, build, sum, pins, upload] = [/npm ci/, /npm run build/, /npm pack/, /check-witness-pins/, /upload-artifact/].map((r) => place(steps, r)) as number[];
    expect([install!, build!, sum!, pins!, upload!]).toEqual([install, install! + 1, install! + 2, install! + 3, install! + 4]);
    expect(upload).toBe(steps.length - 1);
    expect(steps[sum!]).toMatch(/npm pack .*--ignore-scripts/);
    expect(steps[sum!]).toMatch(/sha256sum[^\n]*\n.*echo "file=\$file" >> "\$GITHUB_OUTPUT"\n.*echo "sha256=\$sum" >> "\$GITHUB_OUTPUT"/);
    expect(pack).not.toMatch(/npm test|vitest|npx|tsx|release-gate|run test/);
    expect(pack).toMatch(/^      sha256: \$\{\{ steps\.pack\.outputs\.sha256 \}\}$/m);
  });
  it("is the one that was tested: the first job's SHA-256 is checked before anything is done with it", () => {
    for (const j of [test, stage]) {
      const steps = stepsOf(j);
      const step = steps.find((s) => s.includes('"in/$FILE"'))!;
      expect(step).toContain("SHA256: ${{ needs.pack.outputs.sha256 }}");
      const script = step.slice(step.indexOf("run: |")).split("\n").map((l) => l.trim()).filter((l) => l.includes("in/$FILE"));
      expect(script[0]).toBe('echo "$SHA256  in/$FILE" | sha256sum --check');
      expect(script.length).toBeGreaterThan(1);
    }
    expect(stepsOf(test).some((s) => s.startsWith("run: npm test"))).toBe(true);
    // The secret scan reads the history, so it needs all of it; and CI's own pin.
    expect(stepsOf(test)[0]).toContain("fetch-depth: 0");
    for (const [pin] of read("gitleaks.yml").matchAll(/GITLEAKS_(VERSION|SHA256): .*/g)) expect(test).toContain(pin);
    for (const gate of ["ref-self-test", "check-vectors", "check-thumbprint", "check-chain"]) expect(test).toContain(`run: node ${gate}.mjs`);
    expect(test).toContain("npm audit --omit=dev --audit-level=high");
    expect(test).toMatch(/release-gate\.mjs --from-tarball "in\/\$FILE" --expect-version "\$VERSION"/);
  });
  it("is handed to npm by a job that has none of the repository's code, as a staged package", () => {
    expect(stage).not.toMatch(/actions\/checkout|npm ci|node scripts/);
    // npm trusts repository, file and environment together; its owner saved it without one.
    expect(jobs).not.toMatch(/^ *environment:/m);
    const publishing = [...stage.matchAll(/npm@\S+ (.*)/g)].map((m) => m[1]!);
    expect(publishing).toHaveLength(1);
    expect(publishing[0]).toMatch(/^stage publish "\$GITHUB_WORKSPACE\/in\/\$FILE" .*--ignore-scripts .*--registry=https:\/\/registry\.npmjs\.org\//);
    expect(jobs.match(/\bpublish "/g)).toHaveLength(1);
  });
});

describe("publish-mcp-registry.yml: the program that has the identity", () => {
  const text = read("publish-mcp-registry.yml");
  it("is the registry's own publisher by its SHA-256, checked before it is unpacked, and nothing else runs", () => {
    expect(block(text, "env")).toMatch(/PUBLISHER_SHA256: [0-9a-f]{64}$/m);
    const registry = block(block(text, "jobs"), "registry", 2);
    const get = stepsOf(registry).find((s) => s.includes("curl") && s.includes("$ARCHIVE"))!;
    expect(get.indexOf('echo "$PUBLISHER_SHA256  $ARCHIVE" | sha256sum --check')).toBeGreaterThan(0);
    expect(get.indexOf("sha256sum --check")).toBeLessThan(get.indexOf("tar xzf"));
    expect(get).toContain("set -euo pipefail");
    expect(registry).not.toMatch(/npm |npx |node /);
    const check = block(block(text, "jobs"), "check", 2);
    expect(check).toContain("cosign verify-blob");
    expect(check).toMatch(/if: inputs\.action == 'list'/);
  });
});

it("no other workflow can publish", () => {
  for (const f of readdirSync(DIR)) if (f !== "release.yml" && f !== "publish-mcp-registry.yml") expect(read(f), f).not.toMatch(/id-token: write|npm publish|stage publish|NPM_TOKEN|secrets\./);
});
