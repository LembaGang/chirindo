// L-18: a witnessed key history of a WIMSE grant issuer's key set, carried in
// the issuer pack (issuer-pack/3, grants/key-history/), and the checker's
// answer for each decision citing a grant: was the key the grant verified
// under in the issuer's set at the decision time? IN HISTORY, NOT IN HISTORY,
// NO HISTORY or PROOF FAILS. L-18b: a history of a URL is tied to the issuer
// only by the jwks_url grants/issuers.json gives for it. Every key, grant and history is made in memory
// on each run (CONTRIBUTING.md); a local JWKS server and the in-process stub
// witness (test/witness-stub.ts) stand in for the platform and the witness.

import { generateKeyPairSync } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { buildIssuerPack, checkIssuerPack, type IssuerPackOptions, type PackCheck, type PackCheckOptions } from "../src/issuer/pack.js";
import { FIRST_SCREEN_LIMITS_2, FIRST_SCREEN_LIMITS_3, ISSUER_PACK_2_MARKER_PATH, ISSUER_PACK_3_MARKER_PATH, KEY_HISTORY_LIMITS } from "../src/issuer/texts.js";
import { readZip } from "../src/issuer/zip.js";
import { pdfLines } from "../src/issuer/pdf.js";
import { createPurchaseCheck } from "../src/purchase/check.js";
import { mapCrossmintOrderIntent } from "../src/purchase/mappers.js";
import { jcsSha256, signInstruction } from "../src/purchase/m6.js";
import { jwkThumbprint as wagThumbprint, readIssuers } from "../src/wag/verify.js";
// A namespace import, so this file still loads where L-18b's exports are absent.
import * as keyHistoryModule from "../src/issuer-records/key-history.js";
import { rfc7638Thumbprint, writeIdentity } from "../src/vendor/recorder/index.js";
import {
  KeyHistoryError,
  jwkThumbprint,
  openKeyHistory,
  registeredJwksUrl,
  registeredKeySet,
  snapshotKeySet,
  verifyKeyProof,
  type KeyHistory,
  type PublicJwk,
} from "../src/issuer-records/index.js";
import { runKeyHistoryJob } from "../src/issuer-records/key-history-job.js";
import { CLI_E2E_TIMEOUT_MS, cleanupTmpDir, makeTmpDir, runCliAsync } from "./helpers.js";
import { NOW, bytesOf, jsonOf, newKey, resign, type Obj } from "./issuer-pack-fixture.js";
import { testClock, witnessCfg } from "./issuer-records-helpers.js";
import { AS, grantOf, newIssuer, type TestIssuer } from "./wag-helpers.js";
import { startStubWitness, type StubWitness } from "./witness-stub.js";
import { ROOT } from "./trial-helpers.js";

const roots: string[] = [];
const stubs: StubWitness[] = [];
const servers: Server[] = [];
const handles: KeyHistory[] = [];
afterAll(async () => {
  for (const h of handles) await h.close({ checkpoint: false }).catch(() => {});
  for (const s of stubs) await s.close().catch(() => {});
  for (const s of servers) await new Promise((r) => s.close(r));
  roots.forEach(cleanupTmpDir);
});
const tmp = (p: string) => {
  const d = makeTmpDir(p);
  roots.push(d);
  return d;
};

const IAT = "2026-11-05T11:59:50Z";
const EXP = "2026-11-05T12:04:50Z";
const TIMES = ["2026-11-05T12:00:00.000Z", "2026-11-05T12:00:01.000Z", "2026-11-05T12:00:02.000Z", "2026-11-05T12:10:00.000Z"];

// A platform's JWKS endpoint whose reply the test sets.
async function jwksServer() {
  let body = JSON.stringify({ keys: [] });
  const srv = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(srv);
  return {
    url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/.well-known/jwks.json`,
    serve: (keys: unknown[]) => {
      body = JSON.stringify({ keys });
    },
  };
}

function otherKey(kid: string): PublicJwk {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  return { ...publicKey.export({ format: "jwk" }), kid, use: "sig" } as PublicJwk;
}

interface Fixture {
  opts: IssuerPackOptions;
  wip: TestIssuer;
  wipJwk: PublicJwk;
  wipTp: string;
  provider: ReturnType<typeof newKey>;
  w: StubWitness;
  v2zip: Buffer;
}

// One customer instruction, one agent's grant from a made-up platform, four
// decisions (three allowed in the grant's life, one after it expired): the
// WAG-01 scenario, plus a stub witness for the key histories.
async function fixture(): Promise<Fixture> {
  const root = tmp("chirindo-l18-");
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
  for (const id of ["A-1", "A-2", "A-3", "A-4"]) {
    pc.check({ instruction: text, order: { merchant_id: "https://acme.example.com", merchant_order_id: id, currency: "USD", total_minor: "1000", items: [{ sku: "GROCERIES", quantity: 1, unit_price_minor: "1000", name: "GROCERIES" }] }, grant });
  }
  await pc.close();
  const digest = jcsSha256(JSON.parse(text));
  writeFileSync(join(inputs, "instructions", "crossmint.json"), text);
  writeFileSync(join(inputs, "request.json"), JSON.stringify({ requester: "Example Issuing Bank", reference: "RFI-2026-0003", received: "2026-11-06" }));
  writeFileSync(join(inputs, "consent.json"), JSON.stringify({ [digest]: { reference: "consent-crossmint-003" } }));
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
  const wipJwk = (wip.entry.jwks as { keys: PublicJwk[] }).keys[0]!;
  const w = await startStubWitness();
  stubs.push(w);
  return { opts, wip, wipJwk, wipTp: wagThumbprint(wipJwk), provider, w, v2zip: r.zip };
}

// A key history kept by an observer: observations at 06:00 on 5 November
// (before the decisions) and 6 November (after), each served by `serve`,
// checkpointed to the stub witness after each day. Proofs of the grant key at
// each decision time are written to a fresh directory.
async function history(f: Fixture, day1: unknown[], day2: unknown[], how: "url" | "registered" | "same-origin" = "url") {
  const dir = tmp("chirindo-l18-history-");
  const clock = testClock("2026-11-05T06:00:00.000Z");
  const h = openKeyHistory({ dir, witnesses: [witnessCfg(f.w)], checkpointEvery: { records: 1_000_000, seconds: 3600 }, now: clock.now });
  handles.push(h);
  const js = await jwksServer();
  // "same-origin": the platform's own https origin, served by a stub fetch.
  const sameOriginUrl = `${f.wip.iss}/.well-known/jwks.json`;
  const observe = async (keys: unknown[]) => {
    if (how === "url") {
      js.serve(keys);
      return h.observe(await snapshotKeySet({ jwksUrl: js.url, now: clock.now }));
    }
    if (how === "same-origin") {
      const stub = async () => new Response(JSON.stringify({ keys }), { status: 200, headers: { "content-type": "application/json" } });
      return h.observe(await snapshotKeySet({ jwksUrl: sameOriginUrl, fetch: stub, now: clock.now }));
    }
    return h.observe(registeredKeySet({ iss: f.wip.iss, jwks: { keys }, now: clock.now }));
  };
  await observe(day1);
  await h.checkpointNow();
  clock.jump("2026-11-06T06:00:00.000Z");
  await observe(day2);
  await h.checkpointNow();
  const url = how === "url" ? js.url : how === "same-origin" ? sameOriginUrl : registeredJwksUrl(f.wip.iss);
  const proofs = tmp("chirindo-l18-proofs-");
  TIMES.forEach((at, i) => writeFileSync(join(proofs, `decision-${i}.json`), JSON.stringify(h.proveKey({ url, thumbprint: f.wipTp, at }), null, 2)));
  return { h, url, proofs, observer: rfc7638Thumbprint(h.publicKey) };
}

const online = (f: Fixture, observer: string): PackCheckOptions => ({
  keyHistoryWitnessKeys: [{ name: "stub.invalid", publicKeyHex: f.w.publicKeyHex, baseUrl: f.w.url }],
  expectKeyHistoryObserverThumbprints: [observer],
});
const ids = (c: PackCheck, state: string) => [...new Set(c.checks.filter((k) => k.state === state).map((k) => k.id))].sort();
const kh = (c: PackCheck) => c.grant_key_history.map((e) => [e.seq, e.history, e.state]);
// A grant issuers file: the fixture's issuer, with `extra` members (L-18b: jwks_url).
function issuersFile(f: Fixture, extra: Obj): string {
  const p = join(tmp("chirindo-l18-issuers-"), "grant-issuers.json");
  writeFileSync(p, JSON.stringify([{ ...f.wip.entry, ...extra }]));
  return p;
}
// The pack built with the history's proofs. For a history of a URL the grant
// issuers file gives that URL as the issuer's jwks_url (L-18b), unless
// `jwksUrl` says otherwise (null: no jwks_url).
async function packWith(f: Fixture, hist: { url: string; proofs: string }, jwksUrl?: string | null): Promise<Buffer> {
  const url = jwksUrl !== undefined ? jwksUrl : hist.url.startsWith("urn:") ? null : hist.url;
  const r = await buildIssuerPack({ ...f.opts, grantKeyProofsDir: hist.proofs, ...(url !== null ? { grantIssuersFile: issuersFile(f, { jwks_url: url }) } : {}) });
  if (!r.ok) throw new Error(`expected a pack, got ${r.refusal}: ${r.message}`);
  return r.zip;
}
// The pack re-signed by the provider with grants/issuers.json replaced.
const withIssuers = (f: Fixture, zip: Buffer, entry: Obj) => resign(zip, f.provider.priv, (z) => z.set("grants/issuers.json", bytesOf([entry])));
const khMembers = (zip: Buffer) => [...readZip(zip).keys()].filter((k) => k.startsWith("grants/key-history/")).sort();

describe("L-18: before, a pack with no key history", () => {
  let f: Fixture;
  const fx = async () => (f ??= await fixture());

  it("issuer-pack/2 as before: VERDICT OK, each decision NO HISTORY as a NOTE; FAIL with requireGrantKeyHistory", async () => {
    const { v2zip, wipTp } = await fx();
    const z = readZip(v2zip);
    expect(jsonOf(z.get("MANIFEST.json")!)["v"]).toBe("issuer-pack/2");
    expect(khMembers(v2zip)).toEqual([]);
    const c = await checkIssuerPack(v2zip, { expectGrantIssuerThumbprints: [wipTp] });
    expect(c.verdict).toBe("OK");
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "NO HISTORY", null]));
    expect(c.lines.filter((l) => l.startsWith("NOTE ") && l.includes("NO HISTORY: the pack carries no key history"))).toHaveLength(4);
    const req = await checkIssuerPack(v2zip, { expectGrantIssuerThumbprints: [wipTp], requireGrantKeyHistory: true });
    expect([req.verdict, ids(req, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(kh(req)).toEqual([0, 1, 2, 3].map((s) => [s, "NO HISTORY", "FAIL"]));
  });

  it("an issuer-pack/2 pack that carries a key history member: FAIL grant-binding (only issuer-pack/3 carries them)", async () => {
    const f = await fx();
    const hist = await history(f, [f.wipJwk], [f.wipJwk]);
    const v3 = await packWith(f, hist);
    const name = khMembers(v3)[0]!;
    const smuggled = resign(f.v2zip, f.provider.priv, (z, m) => {
      z.set(name, readZip(v3).get(name)!);
      (m["members"] as Obj[]).push({ path: name, sha256: "", bytes: 0 });
    });
    const c = await checkIssuerPack(smuggled, online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-binding"]]);
  });
});

describe("L-18: after, a pack carrying the grant issuer's key history (issuer-pack/3)", () => {
  let f: Fixture;
  let hist: Awaited<ReturnType<typeof history>>;
  let zip: Buffer;
  const fx = async () => {
    if (f === undefined) {
      f = await fixture();
      hist = await history(f, [f.wipJwk, otherKey("other-1")], [f.wipJwk]);
      zip = await packWith(f, hist);
    }
    return { f, hist, zip };
  };

  it("the pack: issuer-pack/3, its marker, one history per decision named by the decision's entry hash, pack.json and LIMITS say so", async () => {
    const { zip } = await fx();
    const z = readZip(zip);
    expect(jsonOf(z.get("MANIFEST.json")!)["v"]).toBe("issuer-pack/3");
    expect(z.has(ISSUER_PACK_3_MARKER_PATH)).toBe(true);
    expect(z.has(ISSUER_PACK_2_MARKER_PATH)).toBe(false);
    const members = khMembers(zip);
    expect(members).toHaveLength(4);
    const pj = jsonOf(z.get("pack.json")!);
    expect(pj["v"]).toBe("issuer-pack/3");
    const ds = pj["decisions"] as Obj[];
    expect(ds.map((d) => d["grant_key_history"]).sort()).toEqual(members);
    for (const d of ds) expect(d["grant_key_history"]).toBe(`grants/key-history/${String(d["entry_hash"]).slice("sha256:".length)}.json`);
    expect(((pj["grants"] as Obj)["key_history"] as Obj)["members"]).toEqual(members);
    const limits = z.get("LIMITS.txt")!.toString("utf8");
    expect(limits).toContain(`grant 9: ${KEY_HISTORY_LIMITS["grant 9"]}`);
    expect(limits.indexOf("grant 8:")).toBeLessThan(limits.indexOf("grant 9:"));
    expect(limits.indexOf("grant 9:")).toBeLessThan(limits.indexOf("policy digest:"));
    expect(limits.includes("\u2014")).toBe(false);
    expect(FIRST_SCREEN_LIMITS_3).toEqual([...FIRST_SCREEN_LIMITS_2, "grant 9"]);
    const pdf = pdfLines(z.get("summary.pdf")!).join(" ").replace(/\s+/g, " ");
    expect(pdf).toContain("issuer key histories carried: 4");
    expect(pdf).toContain(KEY_HISTORY_LIMITS["grant 9"]!);
    // The README prints the limit verbatim.
    expect(readFileSync(join(ROOT, "README.md"), "utf8").replace(/\r\n/g, "\n")).toContain(`grant 9: ${KEY_HISTORY_LIMITS["grant 9"]}`);
    // The carried history is the proof file's exact bytes.
    expect(z.get(members[0]!)!.toString("utf8")).toMatch(/^\{\n {2}"v": "key-history-proof\/1"/);
  });

  it("online, observer pinned: VERDICT OK, every decision IN HISTORY (PASS), at the 06:00 observation before it", async () => {
    const { f, hist, zip } = await fx();
    const c = await checkIssuerPack(zip, { expectGrantIssuerThumbprints: [f.wipTp], ...online(f, hist.observer) });
    expect(c.verdict).toBe("OK");
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "IN HISTORY", "PASS"]));
    for (const e of c.grant_key_history) expect([e.kind, e.tie, e.url, e.observed_at, e.key_thumbprint]).toEqual(["published", "provider-statement", hist.url, "2026-11-05T06:00:00.000Z", f.wipTp]);
    const line = c.lines.find((l) => l.startsWith("OK ") && l.includes("IN HISTORY"))!;
    // The history is of http://127.0.0.1:<port>/..., not the issuer's origin: only the provider's statement ties it.
    expect(line).toContain(`grant key ${f.wipTp} (issuer https://wip.example) IN HISTORY: in the set served at ${hist.url}, the jwks_url grants/issuers.json gives for the issuer (tied to the issuer by: the provider's statement in grants/issuers.json) at the observation of 2026-11-05T06:00:00.000Z, the last at or before the decision time 2026-11-05T12:00:00.000Z; the next observation, 2026-11-06T06:00:00.000Z, shows it IN the set`);
    expect(line).not.toContain("observer's statement");
    expect(line).toContain("pinned; the witness was asked for every receipt");
  });

  it("fail-closed as key-history-check is: offline, an unpinned observer, or no witness key reads NOT-VERIFIED, never OK", async () => {
    const { f, hist, zip } = await fx();
    const offline = await checkIssuerPack(zip, { keyHistoryWitnessKeys: [{ name: "stub.invalid", publicKeyHex: f.w.publicKeyHex }], expectKeyHistoryObserverThumbprints: [hist.observer] });
    expect([offline.verdict, ids(offline, "NOT-VERIFIED")]).toEqual(["NOT-VERIFIED", ["grant-key-history"]]);
    expect(kh(offline)).toEqual([0, 1, 2, 3].map((s) => [s, "IN HISTORY", "NOT-VERIFIED"]));
    expect(offline.lines.find((l) => l.includes("IN HISTORY"))).toMatch(/the witness was not asked \(offline\).*not verified: receipt-completeness/);
    const unpinned = await checkIssuerPack(zip, { keyHistoryWitnessKeys: online(f, hist.observer).keyHistoryWitnessKeys! });
    expect(kh(unpinned)).toEqual([0, 1, 2, 3].map((s) => [s, "IN HISTORY", "NOT-VERIFIED"]));
    expect(unpinned.lines.find((l) => l.includes("IN HISTORY"))).toMatch(/not pinned.*not verified: observer-key/);
    // The pack carries no witness key of its own (built without --witness).
    const bare = await checkIssuerPack(zip);
    expect([bare.verdict, ids(bare, "NOT-VERIFIED")]).toEqual(["NOT-VERIFIED", ["grant-key-history"]]);
    expect(kh(bare)).toEqual([0, 1, 2, 3].map((s) => [s, "NOT CHECKED", "NOT-VERIFIED"]));
  });

  it("another observer pinned: FAIL PROOF FAILS", async () => {
    const { f, zip } = await fx();
    const c = await checkIssuerPack(zip, online(f, "A".repeat(43)));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "PROOF FAILS", "FAIL"]));
  });

  it("a tampered history (the observed key set edited, the pack re-signed by the provider): FAIL PROOF FAILS", async () => {
    const { f, hist, zip } = await fx();
    const name = khMembers(zip)[0]!;
    const forged = resign(zip, f.provider.priv, (z) => {
      const p = jsonOf(z.get(name)!);
      const sets = p["keysets"] as Record<string, Obj[]>;
      // Drop the other key from the stored set: its hash no longer matches the record.
      for (const k of Object.keys(sets)) sets[k] = sets[k]!.filter((j) => jwkThumbprint(j) === f.wipTp);
      z.set(name, bytesOf(p));
    });
    const c = await checkIssuerPack(forged, online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(kh(c).filter(([, h]) => h === "PROOF FAILS")).toHaveLength(1);
    expect(c.lines.find((l) => l.startsWith("FAIL") && l.includes("PROOF FAILS"))).toMatch(/does not verify \(.*observations:/);
  });

  it("a history swapped between decisions (another decision time), or about another key: FAIL PROOF FAILS before it is checked", async () => {
    const { f, hist, zip } = await fx();
    const [a, b] = khMembers(zip);
    const swapped = resign(zip, f.provider.priv, (z) => {
      const x = z.get(a!)!;
      z.set(a!, z.get(b!)!);
      z.set(b!, x);
    });
    const c = await checkIssuerPack(swapped, online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(c.lines.filter((l) => l.startsWith("FAIL") && /PROOF FAILS: .* is at "[^"]+", not the decision's gate time/.test(l))).toHaveLength(2);
    const other = otherKey("other-1");
    const wrongKey = resign(zip, f.provider.priv, (z) => z.set(a!, bytesOf({ ...jsonOf(z.get(a!)!), thumbprint: jwkThumbprint(other) })));
    const d = await checkIssuerPack(wrongKey, online(f, hist.observer));
    expect(d.lines.some((l) => l.startsWith("FAIL") && l.includes("not the key the grant verified under"))).toBe(true);
  });

  it("a key history member no decision names: FAIL grant-key-history", async () => {
    const { f, hist, zip } = await fx();
    const name = `grants/key-history/${"0".repeat(64)}.json`;
    const extra = resign(zip, f.provider.priv, (z, m) => {
      z.set(name, z.get(khMembers(zip)[0]!)!);
      (m["members"] as Obj[]).push({ path: name, sha256: "", bytes: 0 });
    });
    const c = await checkIssuerPack(extra, online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(c.lines.some((l) => l.includes(`"${name}": a key history no verified decision citing a grant is named by`))).toBe(true);
  });

  it("relabelled issuer-pack/2 with the histories left in, or the marker swapped: FAIL", async () => {
    const { f, hist, zip } = await fx();
    const down = resign(zip, f.provider.priv, (z, m) => {
      m["v"] = "issuer-pack/2";
      z.set("pack.json", bytesOf({ ...jsonOf(z.get("pack.json")!), v: "issuer-pack/2" }));
    });
    const c = await checkIssuerPack(down, online(f, hist.observer));
    expect(c.verdict).toBe("FAIL");
    expect(ids(c, "FAIL")).toEqual(["grant-binding", "pack-version"]);
  });

  it("the CLI: --json carries grant_key_history; the key history flags take values", async () => {
    const { f, hist, zip } = await fx();
    const root = tmp("chirindo-l18-cli-");
    const p = join(root, "pack.zip");
    writeFileSync(p, zip);
    const r = await runCliAsync(
      ["issuer-pack-check", p, "--key-history-witness-key", f.w.publicKeyHex, "--key-history-witness-name", "stub.invalid", "--key-history-witness", f.w.url, "--expect-key-history-observer", hist.observer, "--json"],
      { timeoutMs: CLI_E2E_TIMEOUT_MS },
    );
    expect(r.status).toBe(0);
    const o = JSON.parse(r.stdout) as Obj;
    expect([o["verdict"], o["pack_version"]]).toEqual(["OK", "issuer-pack/3"]);
    expect((o["grant_key_history"] as Obj[]).map((e) => [e["history"], e["state"]])).toEqual([0, 1, 2, 3].map(() => ["IN HISTORY", "PASS"]));
    const bad = await runCliAsync(["issuer-pack-check", p, "--key-history-witness-name", "stub.invalid"], { timeoutMs: CLI_E2E_TIMEOUT_MS });
    expect(bad.status).toBe(2);
    const bare = await runCliAsync(["issuer-pack-check", p, "--expect-key-history-observer"], { timeoutMs: CLI_E2E_TIMEOUT_MS });
    expect(bare.status).toBe(2);
  }, CLI_E2E_TIMEOUT_MS * 3);
});

describe("L-18: NOT IN HISTORY", () => {
  it("the grant key absent from the platform's set before and after the decisions: FAIL NOT IN HISTORY, online and pinned", async () => {
    const f = await fixture();
    const hist = await history(f, [otherKey("other-1")], [otherKey("other-2")]);
    const zip = await packWith(f, hist);
    const c = await checkIssuerPack(zip, online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "NOT IN HISTORY", "FAIL"]));
    expect(c.lines.find((l) => l.includes("NOT IN HISTORY"))).toContain("not in the set served at");
  });

  it("first in the set at the next observation, after the decisions: NOT-VERIFIED, as it may have been added in between", async () => {
    const f = await fixture();
    const hist = await history(f, [otherKey("other-1")], [f.wipJwk]);
    const zip = await packWith(f, hist);
    const c = await checkIssuerPack(zip, online(f, hist.observer));
    expect([c.verdict, ids(c, "NOT-VERIFIED")]).toEqual(["NOT-VERIFIED", ["grant-key-history"]]);
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "NOT IN HISTORY", "NOT-VERIFIED"]));
    expect(c.lines.find((l) => l.includes("NOT IN HISTORY"))).toContain("so it was added in between and the history cannot show it was published at the decision");
  });
});

describe("L-18: a registered JWK Set (configured for the issuer, not fetched)", () => {
  it("recorded under urn:chirindo:registered-jwks:<iss>; the pack's history reads IN HISTORY, kind registered", async () => {
    const f = await fixture();
    const hist = await history(f, [f.wipJwk], [f.wipJwk], "registered");
    expect(hist.url).toBe("urn:chirindo:registered-jwks:https://wip.example");
    const zip = await packWith(f, hist);
    const c = await checkIssuerPack(zip, online(f, hist.observer));
    expect(c.verdict).toBe("OK");
    expect(c.grant_key_history.map((e) => [e.history, e.state, e.kind])).toEqual([0, 1, 2, 3].map(() => ["IN HISTORY", "PASS", "registered"]));
    expect(c.lines.find((l) => l.includes("IN HISTORY"))).toContain("IN HISTORY: in the provider's registered set for it at the observation of");
    // The proof also checks alone, as chirindo key-history-check checks it.
    const alone = await verifyKeyProof(JSON.parse(readFileSync(join(hist.proofs, "decision-0.json"), "utf8")), { witnessKeys: online(f, hist.observer).keyHistoryWitnessKeys!, observerKeyThumbprint: hist.observer });
    expect([alone.verdict, alone.before?.in_set]).toEqual(["OK", true]);
  });

  it("the builder never carries another issuer's registered set; a pack made to carry one fails", async () => {
    const f = await fixture();
    const other = newIssuer("https://other-wip.example");
    // The other platform registered the same key: a history of it is still not this issuer's.
    other.entry.jwks = f.wip.entry.jwks;
    const hist = await history({ ...f, wip: { ...f.wip, iss: other.iss } }, [f.wipJwk], [f.wipJwk], "registered");
    const r = await buildIssuerPack({ ...f.opts, grantKeyProofsDir: hist.proofs });
    expect(r.ok && jsonOf(readZip(r.zip).get("MANIFEST.json")!)["v"]).toBe("issuer-pack/2");
    // Crafted: the provider builds a v3 pack from an honest history, then swaps in the other issuer's.
    const honest = await history(f, [f.wipJwk], [f.wipJwk], "registered");
    const zip = await packWith(f, honest);
    const name = khMembers(zip)[0]!;
    const at = jsonOf(readZip(zip).get(name)!)["at"];
    const i = TIMES.indexOf(String(at));
    const forged = resign(zip, f.provider.priv, (z) => z.set(name, readFileSync(join(hist.proofs, `decision-${i}.json`))));
    const c = await checkIssuerPack(forged, online(f, hist.observer));
    expect(c.lines.some((l) => l.startsWith("FAIL") && l.includes("is a history of issuer https://other-wip.example's registered set, not of https://wip.example"))).toBe(true);
  });

  it("registeredKeySet refuses a private member and an iss that is not an https issuer identifier; the job records a grant issuers file", async () => {
    const f = await fixture();
    const priv = { ...(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ format: "jwk" }) as Obj), kid: "p" };
    expect(() => registeredKeySet({ iss: f.wip.iss, jwks: { keys: [priv] } })).toThrow(KeyHistoryError);
    expect(() => registeredKeySet({ iss: "http://wip.example", jwks: f.wip.entry.jwks })).toThrow(/https URL/);
    const dir = tmp("chirindo-l18-job-");
    const seed = openKeyHistory({ dir, witnesses: [witnessCfg(f.w)] });
    await seed.close({ checkpoint: false });
    const r = await runKeyHistoryJob({ dir, phase: "both", urls: [], registered: [{ iss: f.wip.iss, jwks: f.wip.entry.jwks }, { iss: "https://bad.example", jwks: { keys: [priv] } }], witnesses: [witnessCfg(f.w)], now: testClock("2026-11-05T06:00:00.000Z").now });
    expect(r.urls.map((u) => [u.url, u.ok, u.written ?? u.error?.code])).toEqual([
      ["urn:chirindo:registered-jwks:https://wip.example", true, "keyset"],
      ["urn:chirindo:registered-jwks:https://bad.example", false, "private-member"],
    ]);
    const records = readFileSync(join(dir, "records.jsonl"), "utf8");
    expect(records).toContain('"url":"urn:chirindo:registered-jwks:https://wip.example"');
    await expect(runKeyHistoryJob({ dir, phase: "witness", urls: [], registered: [{ iss: f.wip.iss, jwks: f.wip.entry.jwks }], witnesses: [witnessCfg(f.w)] })).rejects.toThrow(/give no URL/);
  });
});

describe("L-18b: a history of a URL is tied to the grant issuer only by grants/issuers.json jwks_url", () => {
  let f: Fixture;
  let hist: Awaited<ReturnType<typeof history>>;
  let zip: Buffer;
  const fx = async () => {
    if (f === undefined) {
      f = await fixture();
      hist = await history(f, [f.wipJwk], [f.wipJwk]);
      zip = await packWith(f, hist);
    }
    return { f, hist, zip };
  };
  const wrongUrl = "https://wip.example/other/jwks.json";

  it("jwksUrlProblem: https with no credentials, query or fragment; http only for 127.0.0.1 or localhost", () => {
    const { jwksUrlProblem } = keyHistoryModule;
    for (const ok of ["https://wip.example/.well-known/jwks.json", "https://wip.example:8443/keys", "http://127.0.0.1:8080/jwks.json", "http://localhost/jwks.json"]) expect([ok, jwksUrlProblem(ok)]).toEqual([ok, null]);
    const bad: [unknown, RegExp][] = [
      ["http://wip.example/jwks.json", /not https/],
      ["http://[::1]/jwks.json", /not https/],
      ["ftp://wip.example/jwks.json", /not https/],
      ["https://u:p@wip.example/jwks.json", /credentials/],
      ["https://wip.example/jwks.json?v=1", /query or a fragment/],
      ["https://wip.example/jwks.json#k", /query or a fragment/],
      [" https://wip.example/jwks.json", /whitespace/],
      ["urn:chirindo:registered-jwks:https://wip.example", /not https/],
      ["", /non-empty string/],
      [42, /non-empty string/],
      ["not a url", /whitespace|not a URL/],
    ];
    for (const [v, why] of bad) expect(jwksUrlProblem(v)).toMatch(why);
  });

  it("grantIssuerJwksUrls reads each entry's jwks_url by iss and names a bad one; readIssuers ignores jwks_url and other extra members", () => {
    const { grantIssuerJwksUrls } = keyHistoryModule;
    const a = newIssuer("https://a.example");
    const b = newIssuer("https://b.example");
    expect([...grantIssuerJwksUrls([{ ...a.entry, jwks_url: "https://a.example/jwks" }, b.entry])]).toEqual([["https://a.example", "https://a.example/jwks"]]);
    expect(() => grantIssuerJwksUrls([a.entry, { ...b.entry, jwks_url: "http://b.example/jwks" }])).toThrow(/^issuers\[1\]\.jwks_url is not a JWKS URL \(not https/);
    const plain = readIssuers([a.entry, b.entry]);
    expect(readIssuers([{ ...a.entry, jwks_url: "not even a URL", note: 1 }, { ...b.entry, jwks_url: 7 }])).toEqual(plain);
  });

  it("the builder skips a proof of a URL the issuer's entry does not name as its jwks_url: issuer-pack/2, byte for byte as before", async () => {
    const { f, hist } = await fx();
    // No jwks_url: the same issuers file as the issuer-pack/2 build, so the same bytes.
    const none = await buildIssuerPack({ ...f.opts, grantKeyProofsDir: hist.proofs });
    expect(none.ok && none.zip.equals(f.v2zip)).toBe(true);
    // Another URL: still issuer-pack/2, nothing under grants/key-history/.
    const other = await packWith(f, hist, wrongUrl);
    expect([jsonOf(readZip(other).get("MANIFEST.json")!)["v"], khMembers(other)]).toEqual(["issuer-pack/2", []]);
    // The jwks_url compared as an exact string: a trailing slash is another URL.
    const slash = await packWith(f, hist, `${hist.url}/`);
    expect(jsonOf(readZip(slash).get("MANIFEST.json")!)["v"]).toBe("issuer-pack/2");
    // The history's own URL: carried.
    expect(khMembers(await packWith(f, hist))).toHaveLength(4);
  });

  it("the builder refuses a jwks_url that is not a JWKS URL when it reads key histories; without --grant-key-proofs the grant check ignores it", async () => {
    const { f, hist } = await fx();
    for (const bad of ["http://wip.example/jwks.json", "https://wip.example/jwks.json?x=1", "https://u:p@wip.example/jwks.json"]) {
      const r = await buildIssuerPack({ ...f.opts, grantKeyProofsDir: hist.proofs, grantIssuersFile: issuersFile(f, { jwks_url: bad }) });
      expect(r.ok ? "built" : [r.refusal, /issuers\[0\]\.jwks_url is not a JWKS URL/.test(r.message)]).toEqual(["invalid-input", true]);
    }
    const v2 = await buildIssuerPack({ ...f.opts, grantIssuersFile: issuersFile(f, { jwks_url: "http://wip.example/jwks.json" }) });
    expect(v2.ok && jsonOf(readZip(v2.zip).get("MANIFEST.json")!)["v"]).toBe("issuer-pack/2");
    // An issuer-pack/2 checker reads no key history, so the jwks_url is not read either.
    const c = await checkIssuerPack((v2 as { zip: Buffer }).zip, { expectGrantIssuerThumbprints: [f.wipTp] });
    expect(c.verdict).toBe("OK");
  });

  it("checker, the issuer's entry has no jwks_url: NOT CHECKED (NOT-VERIFIED), the history cannot be tied to the issuer", async () => {
    const { f, hist, zip } = await fx();
    const c = await checkIssuerPack(withIssuers(f, zip, { ...f.wip.entry }), online(f, hist.observer));
    expect([c.verdict, ids(c, "NOT-VERIFIED"), ids(c, "FAIL")]).toEqual(["NOT-VERIFIED", ["grant-key-history"], []]);
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "NOT CHECKED", "NOT-VERIFIED"]));
    expect(c.grant_key_history.map((e) => [e.kind, e.tie])).toEqual([0, 1, 2, 3].map(() => ["published", null]));
    const line = c.lines.find((l) => l.includes("NOT CHECKED") || l.includes("was not checked"))!;
    expect(line).toContain("grants/issuers.json does not say where https://wip.example publishes its keys, so this history cannot be tied to the issuer");
    expect(line).toContain(`it is a history of ${hist.url}`);
  });

  it("checker, the entry's jwks_url is another URL: FAIL PROOF FAILS, naming both URLs", async () => {
    const { f, hist, zip } = await fx();
    const c = await checkIssuerPack(withIssuers(f, zip, { ...f.wip.entry, jwks_url: wrongUrl }), online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "PROOF FAILS", "FAIL"]));
    expect(c.lines.filter((l) => l.startsWith("FAIL") && l.includes(`is a history of ${hist.url}, not of ${wrongUrl}, where grants/issuers.json says https://wip.example publishes its keys`))).toHaveLength(4);
  });

  it("checker, a jwks_url that is not a JWKS URL in an issuer-pack/3 pack: FAIL", async () => {
    const { f, hist, zip } = await fx();
    const c = await checkIssuerPack(withIssuers(f, zip, { ...f.wip.entry, jwks_url: "http://wip.example/jwks.json" }), online(f, hist.observer));
    expect([c.verdict, ids(c, "FAIL")]).toEqual(["FAIL", ["grant-key-history"]]);
    expect(c.lines.some((l) => l.startsWith("FAIL") && l.includes("grants/issuers.json issuers[0].jwks_url (issuer https://wip.example) is not a JWKS URL (not https"))).toBe(true);
    expect(kh(c)).toEqual([0, 1, 2, 3].map((s) => [s, "PROOF FAILS", "FAIL"]));
  });

  it("checker, the jwks_url is the history's URL on another origin: IN HISTORY, tied by the provider's statement", async () => {
    const { f, hist, zip } = await fx();
    const c = await checkIssuerPack(zip, { expectGrantIssuerThumbprints: [f.wipTp], ...online(f, hist.observer) });
    expect(c.verdict).toBe("OK");
    expect(c.grant_key_history.map((e) => [e.history, e.state, e.tie])).toEqual([0, 1, 2, 3].map(() => ["IN HISTORY", "PASS", "provider-statement"]));
    expect(c.lines.filter((l) => l.startsWith("OK ") && l.includes(`IN HISTORY: in the set served at ${hist.url}, the jwks_url grants/issuers.json gives for the issuer (tied to the issuer by: the provider's statement in grants/issuers.json)`))).toHaveLength(4);
  });

  it("checker, the jwks_url is on the issuer identifier's own origin: IN HISTORY, tied by same origin", async () => {
    const { f } = await fx();
    const same = await history(f, [f.wipJwk], [f.wipJwk], "same-origin");
    expect(same.url).toBe("https://wip.example/.well-known/jwks.json");
    const z = await packWith(f, same);
    const c = await checkIssuerPack(z, { expectGrantIssuerThumbprints: [f.wipTp], ...online(f, same.observer) });
    expect(c.verdict).toBe("OK");
    expect(c.grant_key_history.map((e) => [e.history, e.state, e.kind, e.tie])).toEqual([0, 1, 2, 3].map(() => ["IN HISTORY", "PASS", "published", "same-origin"]));
    const line = c.lines.find((l) => l.startsWith("OK ") && l.includes("IN HISTORY"))!;
    expect(line).toContain("IN HISTORY: in the set served at https://wip.example/.well-known/jwks.json, the jwks_url grants/issuers.json gives for the issuer (tied to the issuer by: same origin as the issuer identifier)");
    expect(line).not.toContain("provider's statement");
  });

  it("a registered set needs no jwks_url: unchanged, IN HISTORY with no tie", async () => {
    const { f } = await fx();
    const reg = await history(f, [f.wipJwk], [f.wipJwk], "registered");
    const z = await packWith(f, reg);
    const c = await checkIssuerPack(z, online(f, reg.observer));
    expect(c.verdict).toBe("OK");
    expect(c.grant_key_history.map((e) => [e.history, e.kind, e.tie])).toEqual([0, 1, 2, 3].map(() => ["IN HISTORY", "registered", null]));
  });

  it("the wording: no text calls the key location the observer's statement; the limit says what ties it", () => {
    const limit = KEY_HISTORY_LIMITS["grant 9"]!;
    expect(limit).toContain("grants/issuers.json");
    expect(limit).toContain("jwks_url");
    expect(limit).toContain("the provider's statement unless the URL has the same origin as the issuer identifier");
    for (const rel of ["README.md", "examples/wag-grant-key-history/README.md", "src/issuer/texts.ts", "src/issuer/pack.ts", "src/cli.ts"]) {
      expect([rel, readFileSync(join(ROOT, rel), "utf8").includes("observer's statement")]).toEqual([rel, false]);
    }
  });
});
