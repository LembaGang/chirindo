// WAG-01 C: issuer-pack/2, a pack that carries WIMSE Workload Authorization
// Grants and each chain's policy digest state, and its checker. The
// scenarios of the WAG-01 prompt, each with the exact verdict it must give.
// With WAG01_PACK_DIR set, the packs are also written there (the report runs
// main c078463's checker on them).

import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { buildIssuerPack, checkIssuerPack, type IssuerPackOptions, type IssuerPackResult } from "../src/issuer/pack.js";
import { FIRST_SCREEN_LIMITS, FIRST_SCREEN_LIMITS_2, ISSUER_PACK_2_MARKER_PATH, GRANT_LIMITS, POLICY_DIGEST_LIMIT } from "../src/issuer/texts.js";
import { readZip } from "../src/issuer/zip.js";
import { pdfLines } from "../src/issuer/pdf.js";
import { createPurchaseCheck } from "../src/purchase/check.js";
import { mapCrossmintOrderIntent } from "../src/purchase/mappers.js";
import { jcsSha256, signInstruction } from "../src/purchase/m6.js";
import { jwkThumbprint } from "../src/wag/verify.js";
import { writeIdentity } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { NOW, bytesOf, jsonOf, newKey, resign, type Obj } from "./issuer-pack-fixture.js";
import { AS, grantOf, newIssuer, type TestIssuer } from "./wag-helpers.js";

const roots: string[] = [];
afterAll(() => roots.forEach(cleanupTmpDir));

const IAT = "2026-11-05T11:59:50Z";
const EXP = "2026-11-05T12:04:50Z";
const TIMES = ["2026-11-05T12:00:00.000Z", "2026-11-05T12:00:01.000Z", "2026-11-05T12:00:02.000Z", "2026-11-05T12:10:00.000Z"];
const OUT = process.env["WAG01_PACK_DIR"];

interface GrantFixture {
  root: string;
  dir: string;
  inputs: string;
  wip: TestIssuer;
  grant: string;
  provider: ReturnType<typeof newKey>;
  opts: IssuerPackOptions;
  zip: Buffer;
  wipTp: string;
}

// One customer instruction (max_uses 4), one agent's grant, four decisions:
// three allowed while the grant is in force, one after it expired.
async function buildGrantFixture(): Promise<GrantFixture> {
  const root = makeTmpDir("chirindo-wag-pack-");
  roots.push(root);
  const dir = join(root, "provider");
  const inputs = join(root, "inputs");
  mkdirSync(join(inputs, "instructions"), { recursive: true });
  const provider = newKey();
  const gate = newKey();
  writeIdentity(dir, gate.priv, gate.pub);
  const wip = newIssuer();
  const body = mapCrossmintOrderIntent(
    { paymentMethodId: "pm_123", amount: { value: "150.00", currency: "USD" }, merchant: { name: "Acme Store", url: "https://acme.example.com", countryCode: "US" }, description: "Weekly grocery purchases", expiresAt: "2026-11-12T00:00:00.000Z" },
    { principalKey: provider.priv, agentKids: [gate.tp], maxUses: 4, approvedAt: "2026-11-05T11:00:00.000Z" },
  ) as Obj;
  const text = JSON.stringify(signInstruction(body, provider.priv));
  const grant = grantOf(wip, { iat: IAT, exp: EXP, scope: "purchase" });
  let n = 0;
  const pc = createPurchaseCheck({ dir, now: () => TIMES[n++]!, grant: { issuers: [wip.entry], audiences: [AS], requiredScope: "purchase", mode: "require" } });
  const answers = ["A-1", "A-2", "A-3", "A-4"].map((id) =>
    pc.check({ instruction: text, order: { merchant_id: "https://acme.example.com", merchant_order_id: id, currency: "USD", total_minor: "1000", items: [{ sku: "GROCERIES", quantity: 1, unit_price_minor: "1000", name: "GROCERIES" }] }, grant }),
  );
  await pc.close();
  expect(answers.map((a) => [a.decision, a.reasons, a.grant_reasons])).toEqual([
    ["allow", [], []],
    ["allow", [], []],
    ["allow", [], []],
    ["deny", [], ["grant-expired"]],
  ]);
  const digest = jcsSha256(JSON.parse(text));
  writeFileSync(join(inputs, "instructions", "crossmint.json"), text);
  writeFileSync(join(inputs, "request.json"), JSON.stringify({ requester: "Example Issuing Bank", reference: "RFI-2026-0002", received: "2026-11-06" }));
  writeFileSync(join(inputs, "consent.json"), JSON.stringify({ [digest]: { reference: "consent-crossmint-002" } }));
  writeFileSync(join(inputs, "grant-issuers.json"), JSON.stringify([wip.entry]));
  const keyFile = join(inputs, "provider.pem");
  writeFileSync(keyFile, provider.priv.export({ format: "pem", type: "pkcs8" }));
  const opts: IssuerPackOptions = {
    dir,
    selection: { kind: "instruction", sha256: digest },
    instructionsDir: join(inputs, "instructions"),
    requestFile: join(inputs, "request.json"),
    consentFile: join(inputs, "consent.json"),
    providerKeyFile: keyFile,
    now: NOW,
    grantIssuersFile: join(inputs, "grant-issuers.json"),
    grantRequiredScope: "purchase",
  };
  const r = await buildIssuerPack(opts);
  if (!r.ok) throw new Error(`expected a pack, got ${r.refusal}: ${r.message}`);
  const wipTp = jwkThumbprint((wip.entry.jwks as { keys: Obj[] }).keys[0]!);
  return { root, dir, inputs, wip, grant, provider, opts, zip: r.zip, wipTp };
}

const save = (name: string, zip: Buffer) => {
  if (OUT === undefined) return;
  mkdirSync(OUT, { recursive: true });
  writeFileSync(join(OUT, name), zip);
};
const grantMember = (z: Map<string, Buffer>) => [...z.keys()].find((k) => /^grants\/[0-9a-f]{64}\.jwt$/.test(k))!;
const ids = (c: { checks: { id: string; state: string }[] }, state: string) => [...new Set(c.checks.filter((k) => k.state === state).map((k) => k.id))].sort();

describe("WAG-01: issuer-pack/2 scenarios", () => {
  let f: GrantFixture;
  const fx = async () => (f ??= await buildGrantFixture());

  it("honest pack: VERDICT OK with the grant issuer pinned, and OK with a NOTE when not pinned", async () => {
    const { zip, wipTp } = await fx();
    save("honest.zip", zip);
    const pinned = await checkIssuerPack(zip, { expectGrantIssuerThumbprints: [wipTp] });
    expect(pinned.lines.at(-1)).toBe("VERDICT OK");
    expect(pinned.checks.filter((c) => c.id === "grant").map((c) => c.state)).toEqual(["PASS", "PASS", "PASS", "PASS"]);
    expect(pinned.lines.filter((l) => l.startsWith("OK ") && l.includes("in force at decision")).map((l) => /in force at decision seq (\d) time \S+: (yes|no)/.exec(l)!.slice(1))).toEqual([
      ["0", "yes"],
      ["1", "yes"],
      ["2", "yes"],
      ["3", "no"],
    ]);
    expect(pinned.lines.some((l) => l.includes("scope required: present"))).toBe(true);
    // aud is printed and read as stated: the pack carries no list of the audiences the gate accepted.
    const grantLines = pinned.lines.filter((l) => l.startsWith("OK ") && l.includes("in force at decision"));
    expect(grantLines.length).toBe(4);
    for (const l of grantLines) {
      expect(l).toContain("; aud https://as.provider.example (as stated: the pack does not carry the audiences the gate accepted, so the checker reads aud as stated, not as checked against the provider's own authorization server); in force at decision");
    }
    expect(pinned.lines.some((l) => /^NOTE .* policy digest absent: .* this is not a pass$/.test(l))).toBe(true);
    const unpinned = await checkIssuerPack(zip);
    expect(unpinned.verdict).toBe("OK");
    expect(unpinned.lines).toContain("NOTE grant issuer keys not pinned: grants were verified under the grants/issuers.json carried in the pack, which is the provider's statement of who holds each issuer key");
  });

  it("the pack: issuer-pack/2, the grant once, issuers.json, the marker, policy digest absent, and the expired decision not read as 'no reasons'", async () => {
    const { zip } = await fx();
    const z = readZip(zip);
    const grants = [...z.keys()].filter((k) => k.startsWith("grants/")).sort();
    expect(grants).toHaveLength(2);
    expect(grants[1]).toBe("grants/issuers.json");
    expect(z.has(ISSUER_PACK_2_MARKER_PATH)).toBe(true);
    const pj = jsonOf(z.get("pack.json")!);
    expect(pj["v"]).toBe("issuer-pack/2");
    expect(jsonOf(z.get("MANIFEST.json")!)["v"]).toBe("issuer-pack/2");
    expect((pj["chains"] as Obj[]).map((c) => c["policy_digest"])).toEqual([{ state: "absent", entries: 4 }]);
    const ds = pj["decisions"] as Obj[];
    expect(ds.map((d) => [d["decision"], d["reasons"], d["grant_reasons"]])).toEqual([
      ["allow", [], []],
      ["allow", [], []],
      ["allow", [], []],
      ["deny", [], ["grant-expired"]],
    ]);
    expect((ds[3]!["grant"] as Obj)["sub"]).toBe("agent/7f3d9as3");
    const limits = z.get("LIMITS.txt")!.toString("utf8");
    for (const t of [...Object.values(GRANT_LIMITS), POLICY_DIGEST_LIMIT]) expect(limits).toContain(t);
    expect(Object.keys(GRANT_LIMITS)).toEqual(["grant 1", "grant 2", "grant 3", "grant 4", "grant 5", "grant 6", "grant 7", "grant 8"]);
    expect(GRANT_LIMITS["grant 7"]).toBe("A provider holds the key that signs the pack, so it could take the grants out and label the pack issuer-pack/1. The receipts in the chain still name each grant, so this checker fails such a pack; a checker built from earlier code does not look, and could read it as OK.");
    expect(GRANT_LIMITS["grant 8"]).toBe("The refusal to pack an unexpired grant reads the pack's creation time, which is the generator's clock or the --now the person building the pack gives. It protects the provider from handing out a live credential by mistake; it is not a check a reader of the pack can rely on.");
    expect(FIRST_SCREEN_LIMITS_2).toEqual([...FIRST_SCREEN_LIMITS, "grant 1", "grant 2"]);
    expect(limits.indexOf("grant 7:")).toBeLessThan(limits.indexOf("grant 8:"));
    expect(limits.indexOf("grant 8:")).toBeLessThan(limits.indexOf("policy digest:"));
    expect(limits.includes("\u2014")).toBe(false);
    const pdf = pdfLines(z.get("summary.pdf")!).join(" ").replace(/\s+/g, " ");
    for (const t of [...Object.values(GRANT_LIMITS), POLICY_DIGEST_LIMIT]) expect([t, pdf.includes(t)]).toEqual([t, true]);
    expect(pdf).toContain("2026-11-05T12:10:00.000Z DENY instruction: no reasons; grant: grant-expired");
    expect(pdf).toContain("policy digest: absent (no receipt names a policy; purchase-check receipts carry none; this is not a pass)");
  });

  it("a grant file swapped for another valid grant (same issuer, other jti): FAIL grant-binding", async () => {
    const { zip, provider, wip } = await fx();
    const other = grantOf(wip, { iat: IAT, exp: EXP, scope: "purchase", jti: "jti-other" });
    const swapped = resign(zip, provider.priv, (z) => z.set(grantMember(z), Buffer.from(other)));
    save("swapped-grant.zip", swapped);
    const c = await checkIssuerPack(swapped);
    expect(c.verdict).toBe("FAIL");
    expect(ids(c, "FAIL")).toEqual(["grant-binding"]);
  });

  it("a grant file replaced by the same claims signed again (other bytes, same claims): FAIL grant-binding on the sha256 alone", async () => {
    const { zip, provider, wip } = await fx();
    // ES256 signatures are randomized, so these bytes differ from the stored ones.
    const again = Buffer.from(grantOf(wip, { iat: IAT, exp: EXP, scope: "purchase" }));
    const replaced = resign(zip, provider.priv, (z) => {
      expect(z.get(grantMember(z))!.equals(again)).toBe(false);
      z.set(grantMember(z), again);
    });
    const c = await checkIssuerPack(replaced);
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-binding"]]);
    expect(c.lines.some((l) => l.startsWith("FAIL") && l.includes("is not the check.grant.sha256"))).toBe(true);
  });

  // Corrected expectations (WAG-01b). The WAG-01 prompt expected "issuers.json
  // replaced and the grant re-signed" to be FAIL when pinned and NOT-VERIFIED
  // when not. That split belongs to replacing ONLY grants/issuers.json, the
  // grant unchanged: the grant then fails to verify under the attacker's key
  // (NOT-VERIFIED unpinned), and the pins refuse the attacker's key (FAIL).
  // A re-signed grant has other bytes than the check.grant.sha256 the gate
  // signed into each receipt, so it is FAIL grant-binding whether pinned or not.
  it("ONLY grants/issuers.json replaced by an attacker's key, grant unchanged: FAIL when pinned, NOT-VERIFIED when not", async () => {
    const { zip, provider, wipTp } = await fx();
    const attacker = newIssuer();
    const replaced = resign(zip, provider.priv, (z) => z.set("grants/issuers.json", Buffer.from(JSON.stringify([attacker.entry], null, 2) + "\n")));
    save("attacker-issuers.zip", replaced);
    const pinned = await checkIssuerPack(replaced, { expectGrantIssuerThumbprints: [wipTp] });
    expect(pinned.verdict).toBe("FAIL");
    expect(ids(pinned, "FAIL")).toEqual(["grant-issuers"]);
    const unpinned = await checkIssuerPack(replaced);
    expect(unpinned.verdict).toBe("NOT-VERIFIED");
    expect(ids(unpinned, "NOT-VERIFIED")).toEqual(["grant"]);
  });

  it("issuers.json replaced by an attacker's key AND the grant re-signed by it: FAIL grant-binding whether pinned or not, never NOT-VERIFIED", async () => {
    const { zip, provider, wipTp } = await fx();
    const attacker = newIssuer();
    const forged = Buffer.from(grantOf(attacker, { iat: IAT, exp: EXP, scope: "purchase" }));
    const resigned = resign(zip, provider.priv, (z, m) => {
      const old = grantMember(z);
      z.delete(old);
      const name = `grants/${createHash("sha256").update(forged).digest("hex")}.jwt`;
      z.set(name, forged);
      (m["members"] as Obj[]).push({ path: name, sha256: "", bytes: 0 });
      z.set("grants/issuers.json", Buffer.from(JSON.stringify([attacker.entry], null, 2) + "\n"));
    });
    save("attacker-resigned.zip", resigned);
    const pinned = await checkIssuerPack(resigned, { expectGrantIssuerThumbprints: [wipTp] });
    expect(pinned.verdict).toBe("FAIL");
    expect(ids(pinned, "FAIL")).toEqual(["grant-binding", "grant-issuers"]);
    const unpinned = await checkIssuerPack(resigned);
    expect(unpinned.verdict).toBe("FAIL");
    expect(ids(unpinned, "FAIL")).toEqual(["grant-binding"]);
    expect(ids(unpinned, "NOT-VERIFIED")).toEqual([]);
  });

  it("an extra unknown member: FAIL", async () => {
    const { zip, provider } = await fx();
    const extra = resign(zip, provider.priv, (z, m) => {
      z.set("notes.txt", Buffer.from("anything"));
      (m["members"] as Obj[]).push({ path: "notes.txt", sha256: "", bytes: 0 });
    });
    save("extra-member.zip", extra);
    const c = await checkIssuerPack(extra);
    expect(c.verdict).toBe("FAIL");
    expect(ids(c, "FAIL")).toEqual(["members"]);
  });

  it("relabelled issuer-pack/1 with its grants taken out: FAIL, the receipts still name the grant", async () => {
    const { zip, provider } = await fx();
    const down = resign(zip, provider.priv, (z, m) => {
      for (const k of [...z.keys()]) if (k.startsWith("grants/") || k === ISSUER_PACK_2_MARKER_PATH) z.delete(k);
      m["v"] = "issuer-pack/1";
      z.set("pack.json", bytesOf({ ...jsonOf(z.get("pack.json")!), v: "issuer-pack/1" }));
    });
    save("downgraded-v1.zip", down);
    const c = await checkIssuerPack(down);
    expect(c.verdict).toBe("FAIL");
    expect(ids(c, "FAIL")).toEqual(["grant"]);
  });

  it("a pack v that is neither issuer-pack/1 nor issuer-pack/2: FAIL pack-version", async () => {
    const { zip, provider } = await fx();
    const odd = resign(zip, provider.priv, (_z, m) => (m["v"] = "issuer-pack/3"));
    const c = await checkIssuerPack(odd);
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["pack-version"]]);
  });

  it("built before the grant's exp: refused grant-unexpired, exit 8; a missing grant file: decision-without-grant, exit 4; no --grant-issuers: invalid-input", async () => {
    const { opts, dir } = await fx();
    const early = (await buildIssuerPack({ ...opts, now: "2026-11-05T12:04:00.000Z" })) as Extract<IssuerPackResult, { ok: false }>;
    expect([early.ok, early.refusal, early.exit]).toEqual([false, "grant-unexpired", 8]);
    const atExp = await buildIssuerPack({ ...opts, now: "2026-11-05T12:04:50.000Z" });
    expect(atExp.ok).toBe(true);
    const { grantIssuersFile: _g, ...noIssuers } = opts;
    const ni = (await buildIssuerPack(noIssuers)) as Extract<IssuerPackResult, { ok: false }>;
    expect([ni.refusal, ni.exit]).toEqual(["invalid-input", 2]);
    const gdir = join(dir, "purchase-grants");
    const session = readdirSync(gdir)[0]!;
    const file = readdirSync(join(gdir, session))[0]!;
    const bytes = readFileSync(join(gdir, session, file));
    rmSync(join(gdir, session, file));
    try {
      const missing = (await buildIssuerPack(opts)) as Extract<IssuerPackResult, { ok: false }>;
      expect([missing.refusal, missing.exit]).toEqual(["decision-without-grant", 4]);
    } finally {
      writeFileSync(join(gdir, session, file), bytes);
    }
  });

  it("no receipt, args file, pack member outside grants/, or checker line carries the raw grant", async () => {
    const { zip, dir, grant, wipTp } = await fx();
    const parts = [grant, ...grant.split(".")];
    let hits = 0;
    const walk = (d: string, rel: string): void => {
      for (const n of readdirSync(d)) {
        const p = join(d, n);
        const r = rel === "" ? n : `${rel}/${n}`;
        if (statSync(p).isDirectory()) walk(p, r);
        else if (!r.startsWith("purchase-grants/")) for (const s of parts) if (readFileSync(p, "utf8").includes(s)) hits++;
      }
    };
    walk(dir, "");
    for (const [k, b] of readZip(zip)) if (!k.startsWith("grants/")) for (const s of parts) if (b.toString("latin1").includes(s)) hits++;
    const c = await checkIssuerPack(zip, { expectGrantIssuerThumbprints: [wipTp] });
    for (const s of parts) for (const l of c.lines) if (l.includes(s)) hits++;
    expect(hits).toBe(0);
  });
});
