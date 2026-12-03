// B2c (truth fixes 2026-12-03): `chirindo issuer-pack-check --json` prints one
// JSON object (v issuer-pack-check-result/1) with the verdict and each check's
// id, state and message; the text output is the same checks as lines.

import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cleanupTmpDir, runCli } from "./helpers.js";
import { buildFixture, bytesOf, jsonOf, resign, zipWithName, type Fixture } from "./issuer-pack-fixture.js";

const CLI_TIMEOUT = 60_000;
const IDS = ["zip", "member-names", "manifest", "members", "manifest-sig", "provider-kid", "gate-key", "gate-pin", "instruction", "chain"];
const MEMBERS = ["v", "verdict", "provider_thumbprint", "gate_thumbprint", "gate_pinned", "checks"];
const PREFIX: Record<string, string> = { PASS: "OK", FAIL: "FAIL", "NOT-VERIFIED": "NOT-VERIFIED" };

let good: Fixture;
let unverified: Fixture;
beforeAll(async () => {
  good = await buildFixture();
  unverified = await buildFixture({ badSignature: true });
}, 120_000);
afterAll(() => {
  for (const f of [good, unverified]) if (f !== undefined) cleanupTmpDir(f.root);
});

interface Out {
  v: string;
  verdict: string;
  provider_thumbprint: string | null;
  gate_thumbprint: string | null;
  gate_pinned: boolean;
  checks: { id: string; state: string; message: string }[];
}

function run(f: Fixture, zip: Buffer, name: string, extra: string[] = []) {
  const p = join(f.root, name);
  writeFileSync(p, zip);
  return runCli(["issuer-pack-check", p, ...extra], { timeoutMs: CLI_TIMEOUT });
}

// stdout must be exactly one JSON object on one line, ending in one LF.
function parsed(stdout: string): Out {
  expect(stdout.endsWith("\n")).toBe(true);
  expect(stdout.slice(0, -1).includes("\n")).toBe(false);
  const o = JSON.parse(stdout) as Out;
  expect(Object.keys(o)).toEqual(MEMBERS);
  for (const c of o.checks) {
    expect(Object.keys(c)).toEqual(["id", "state", "message"]);
    expect([c.id, IDS.includes(c.id)]).toEqual([c.id, true]);
    expect(["PASS", "FAIL", "NOT-VERIFIED"]).toContain(c.state);
  }
  return o;
}

describe("B2c issuer-pack-check --json", () => {
  it("B2c-01 --json on a valid pack prints one object with verdict OK", { timeout: CLI_TIMEOUT }, () => {
    const r = run(good, good.zip, "c01.zip", ["--json"]);
    expect(r.status).toBe(0);
    const o = parsed(r.stdout);
    expect([o.v, o.verdict, o.provider_thumbprint, o.gate_thumbprint, o.gate_pinned]).toEqual(["issuer-pack-check-result/1", "OK", good.provider.tp, good.gate.tp, false]);
    expect(o.checks.every((c) => c.state === "PASS")).toBe(true);
    expect(o.checks.map((c) => c.id)).toEqual(expect.arrayContaining(["members", "manifest-sig", "provider-kid", "gate-key", "instruction", "chain"]));
  });

  it("B2c-02 --json on a FAIL pack gives verdict FAIL and the failing check", { timeout: CLI_TIMEOUT }, () => {
    const zip = resign(good.zip, good.provider.priv, (z) => z.set("keys/gate-identity.json", bytesOf({ ...jsonOf(z.get("keys/gate-identity.json")!), kid: "not-the-gate" })));
    const r = run(good, zip, "c02.zip", ["--json"]);
    expect(r.status).toBe(1);
    const o = parsed(r.stdout);
    expect(o.verdict).toBe("FAIL");
    expect(o.checks).toContainEqual({ id: "gate-key", state: "FAIL", message: `keys/gate-identity.json states kid "not-the-gate"; the computed thumbprint is ${good.gate.tp}` });
  });

  it("B2c-03 --json on a NOT-VERIFIED pack gives verdict NOT-VERIFIED", { timeout: CLI_TIMEOUT }, () => {
    const r = run(unverified, unverified.zip, "c03.zip", ["--json"]);
    expect(r.status).toBe(1);
    const o = parsed(r.stdout);
    expect(o.verdict).toBe("NOT-VERIFIED");
    expect(o.checks.filter((c) => c.state !== "PASS")).toEqual([{ id: "instruction", state: "NOT-VERIFIED", message: expect.stringContaining("(bad-signature)") }]);
  });

  it("B2c-04 the text output is the json checks rendered as lines", { timeout: 2 * CLI_TIMEOUT }, () => {
    for (const [f, zip, n] of [[good, good.zip, "c04a.zip"], [unverified, unverified.zip, "c04b.zip"]] as const) {
      const j = parsed(run(f, zip, n, ["--json"]).stdout);
      const text = run(f, zip, n);
      expect(text.status).toBe(j.verdict === "OK" ? 0 : 1);
      const lines = text.stdout.trimEnd().split("\n");
      expect(lines[lines.length - 1]).toBe(`VERDICT ${j.verdict}`);
      expect(lines.filter((l) => !l.startsWith("NOTE ") && !l.startsWith("VERDICT "))).toEqual(j.checks.map((c) => `${PREFIX[c.state]} ${c.message}`));
      expect(lines.some((l) => l.trimStart().startsWith("{"))).toBe(false);
    }
  });

  it("B2c-05 --json on an unsafe-name pack gives verdict FAIL with id member-names", { timeout: CLI_TIMEOUT }, () => {
    const name = `../x-${Math.random().toString(16).slice(2, 14)}.txt`;
    const { zip, placeholderCount } = zipWithName(name);
    expect(placeholderCount).toBe(2);
    const r = run(good, zip, "c05.zip", ["--json"]);
    expect(r.status).toBe(1);
    const o = parsed(r.stdout);
    expect([o.verdict, o.provider_thumbprint, o.gate_thumbprint]).toEqual(["FAIL", null, null]);
    expect(o.checks).toEqual([{ id: "member-names", state: "FAIL", message: `unsafe member name ${JSON.stringify(name)}: contains a .. segment; nothing was written to disk` }]);
  });
});
