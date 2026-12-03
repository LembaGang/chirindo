// B2 (truth fixes 2026-12-03): the issuer-pack checker recomputes the RFC 7638
// thumbprint of the keys it carries, checks every stated kid against it,
// verifies the instruction under its own principal (PASS, FAIL or
// NOT-VERIFIED) and pins the gate key on request. Keys are made in memory.

import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkIssuerPack, GATE_NOT_PINNED_NOTE } from "../src/issuer/pack.js";
import { cleanupTmpDir, runCli } from "./helpers.js";
import { buildFixture, bytesOf, jsonOf, newKey, publicJwkOf, resign, type Fixture } from "./issuer-pack-fixture.js";

const CLI_TIMEOUT = 60_000;
let good: Fixture;
let unverified: Fixture;

beforeAll(async () => {
  good = await buildFixture();
  unverified = await buildFixture({ badSignature: true });
}, 120_000);
afterAll(() => {
  for (const f of [good, unverified]) if (f !== undefined) cleanupTmpDir(f.root);
});

const cli = (f: Fixture, zip: Buffer, name: string, extra: string[] = []) => {
  const p = join(f.root, name);
  writeFileSync(p, zip);
  return runCli(["issuer-pack-check", p, ...extra], { timeoutMs: CLI_TIMEOUT });
};
const last = (lines: string[]) => lines[lines.length - 1];

describe("B2 issuer-pack check: computed thumbprints and the instruction", () => {
  it("B2-01 a valid pack passes with the computed thumbprint", { timeout: 2 * CLI_TIMEOUT }, async () => {
    const c = await checkIssuerPack(good.zip);
    expect(c.lines).toContain(`OK MANIFEST.sig verifies against keys/provider-jwk.json (computed RFC 7638 thumbprint ${good.provider.tp})`);
    expect(c.lines.filter((l) => l.startsWith('OK "instructions/'))).toEqual([expect.stringContaining(`whose thumbprint ${good.provider.tp} is the signing key's`)]);
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["OK", true, "VERDICT OK"]);
    expect([c.provider_thumbprint, c.gate_thumbprint]).toEqual([good.provider.tp, good.gate.tp]);
    const r = cli(good, good.zip, "b2-01.zip");
    expect([r.status, r.stdout.trimEnd().split("\n").pop()]).toEqual([0, "VERDICT OK"]);
    expect(r.stdout).toContain("OK MANIFEST.sig verifies against keys/provider-jwk.json");
  });

  it("B2-02 a wrong kid in keys/provider-jwk.json fails", async () => {
    const zip = resign(good.zip, good.provider.priv, (z) => z.set("keys/provider-jwk.json", bytesOf({ ...jsonOf(z.get("keys/provider-jwk.json")!), kid: "wrong-kid" })));
    const c = await checkIssuerPack(zip);
    expect(c.lines).toContain(`FAIL keys/provider-jwk.json states kid "wrong-kid"; the computed thumbprint is ${good.provider.tp}`);
    expect([c.verdict, c.ok]).toEqual(["FAIL", false]);
  });

  it("B2-03 signed_by.kid not equal to the computed thumbprint fails", async () => {
    const zip = resign(good.zip, good.provider.priv, (_z, m) => (m["signed_by"] = { ...(m["signed_by"] as object), kid: "other-kid" }));
    const c = await checkIssuerPack(zip);
    expect(c.lines).toContain(`FAIL MANIFEST.json signed_by.kid is "other-kid"; the computed thumbprint is ${good.provider.tp}`);
    expect(c.verdict).toBe("FAIL");
  });

  it("B2-04 an instruction principal other than the signing key fails, naming both thumbprints", async () => {
    const other = newKey();
    const zip = resign(
      good.zip,
      other.priv,
      (z, m) => {
        z.set("keys/provider-jwk.json", bytesOf(publicJwkOf(other)));
        m["signed_by"] = { ...(m["signed_by"] as object), kid: other.tp };
      },
      other.tp,
    );
    const c = await checkIssuerPack(zip);
    expect(c.lines).toContain(`OK MANIFEST.sig verifies against keys/provider-jwk.json (computed RFC 7638 thumbprint ${other.tp})`);
    const ins = c.lines.filter((l) => l.includes("instructions/"));
    expect(ins).toEqual([expect.stringMatching(/^FAIL "instructions\//)]);
    expect(ins[0]).toContain(`its principal's thumbprint ${good.provider.tp} is not the signing key's computed thumbprint ${other.tp}`);
    expect(c.verdict).toBe("FAIL");
  });

  it("B2-05 a wrong stated kid in keys/gate-identity.json fails", async () => {
    const zip = resign(good.zip, good.provider.priv, (z) => z.set("keys/gate-identity.json", bytesOf({ ...jsonOf(z.get("keys/gate-identity.json")!), kid: "not-the-gate" })));
    const c = await checkIssuerPack(zip);
    expect(c.lines).toContain(`FAIL keys/gate-identity.json states kid "not-the-gate"; the computed thumbprint is ${good.gate.tp}`);
    expect(c.verdict).toBe("FAIL");
  });

  it("B2-06 --expect-thumbprint with the gate thumbprint passes", { timeout: 2 * CLI_TIMEOUT }, async () => {
    const c = await checkIssuerPack(good.zip, { expectThumbprints: [good.gate.tp] });
    expect(c.lines).toContain(`OK gate key thumbprint ${good.gate.tp} is among the pinned thumbprints`);
    expect(c.lines).not.toContain(GATE_NOT_PINNED_NOTE);
    expect([c.verdict, c.gate_pinned]).toEqual(["OK", true]);
    const r = cli(good, good.zip, "b2-06.zip", ["--expect-thumbprint", newKey().tp, "--expect-thumbprint", good.gate.tp]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(`OK gate key thumbprint ${good.gate.tp} is among the pinned thumbprints`);
    expect(r.stdout.trimEnd().endsWith("VERDICT OK")).toBe(true);
  });

  it("B2-07 --expect-thumbprint with only a different thumbprint fails", { timeout: 2 * CLI_TIMEOUT }, async () => {
    const pin = newKey().tp;
    const c = await checkIssuerPack(good.zip, { expectThumbprints: [pin] });
    expect(c.lines).toContain(`FAIL gate key thumbprint ${good.gate.tp} is not among the pinned thumbprints (${pin})`);
    expect(c.lines.some((l) => l.startsWith('FAIL "chains/') && l.includes("untrusted_key"))).toBe(true);
    expect(c.verdict).toBe("FAIL");
    const r = cli(good, good.zip, "b2-07.zip", ["--expect-thumbprint", pin]);
    expect([r.status, r.stdout.trimEnd().split("\n").pop()]).toEqual([1, "VERDICT FAIL"]);
  });

  it("B2-08 without --expect-thumbprint the pack passes and prints the not-pinned note", async () => {
    const c = await checkIssuerPack(good.zip);
    expect(c.lines).toContain("NOTE gate key not pinned: chains were verified under the keys/gate-identity.json carried in the pack");
    expect([c.verdict, c.gate_pinned]).toEqual(["OK", false]);
  });

  it("B2-09 a pack with no instruction is treated as ruled", async () => {
    const zip = resign(good.zip, good.provider.priv, (z) => {
      for (const p of [...z.keys()]) if (p.startsWith("instructions/")) z.delete(p);
    });
    const c = await checkIssuerPack(zip);
    expect(c.lines).toContain("FAIL the pack carries no instruction (no member under instructions/)");
    expect([c.verdict, c.ok]).toEqual(["FAIL", false]);
  });

  it("B2-10 a MANIFEST.sig kid not equal to the computed thumbprint fails", async () => {
    const zip = resign(good.zip, good.provider.priv, () => {}, "sig-kid-other");
    const c = await checkIssuerPack(zip);
    expect(c.lines).toContain(`OK MANIFEST.sig verifies against keys/provider-jwk.json (computed RFC 7638 thumbprint ${good.provider.tp})`);
    expect(c.lines).toContain(`FAIL MANIFEST.sig kid is "sig-kid-other"; the computed thumbprint is ${good.provider.tp}`);
    expect(c.verdict).toBe("FAIL");
  });

  it("B2-11 an instruction that does not verify under its principal is NOT-VERIFIED", { timeout: 2 * CLI_TIMEOUT }, async () => {
    // Built by the builder itself from step-2 denies (instruction-invalid:bad-signature).
    const c = await checkIssuerPack(unverified.zip);
    const ins = c.lines.filter((l) => l.includes("instructions/"));
    expect(ins).toEqual([expect.stringMatching(/^NOT-VERIFIED "instructions\/[0-9a-f]{64}\.json": does not verify under its principal \(bad-signature\)/)]);
    expect(c.lines.some((l) => l.includes("principal's thumbprint") || l.includes("is the signing key's"))).toBe(false);
    expect(c.lines).not.toContain("VERDICT OK");
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["NOT-VERIFIED", false, "VERDICT NOT-VERIFIED"]);
    const r = cli(unverified, unverified.zip, "b2-11.zip");
    expect([r.status, r.stdout.trimEnd().split("\n").pop()]).toEqual([1, "VERDICT NOT-VERIFIED"]);
    expect(r.stdout).not.toContain("VERDICT OK");
  });

  it("B2-12 a FAIL check and a NOT-VERIFIED check together give VERDICT FAIL", async () => {
    const zip = resign(unverified.zip, unverified.provider.priv, (z) => z.set("keys/gate-identity.json", bytesOf({ ...jsonOf(z.get("keys/gate-identity.json")!), kid: "not-the-gate" })));
    const c = await checkIssuerPack(zip);
    expect(c.checks.some((k) => k.state === "NOT-VERIFIED" && k.id === "instruction")).toBe(true);
    expect(c.checks.some((k) => k.state === "FAIL" && k.id === "gate-key")).toBe(true);
    expect([c.verdict, c.ok, last(c.lines)]).toEqual(["FAIL", false, "VERDICT FAIL"]);
  });
});
