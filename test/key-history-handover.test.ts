// key-history: changing the observer key. A planned hand-over and a recovery
// take-over, the proofs that span them and their checker, against a local
// JWKS server and a local stub witness (test/witness-stub.ts). Every key is
// made at run time; no network is used beyond localhost.

import { copyFileSync, existsSync, readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  contentOf,
  entryHashOfCanonical,
  genesisPrevHash,
  jcsBytes,
  loadFullIdentity,
  publicKeyBase64Url,
  publicKeyFromPrivate,
  signEd25519,
  type SignedRecord,
} from "../src/vendor/recorder/index.js";
import {
  KEY_PROOF_VERSION,
  KEY_PROOF_VERSION_2,
  KeyHistoryError,
  generateObserverKey,
  jwkThumbprint,
  openKeyHistory,
  snapshotKeySet,
  takeOverKeyHistory,
  verifyKeyProof,
  type KeyHistory,
  type KeyProofBundle,
  type KeyProofResult,
  type PublicJwk,
} from "../src/issuer-records/index.js";
import { runKeyHistoryJob } from "../src/issuer-records/key-history-job.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { testClock, witnessCfg } from "./issuer-records-helpers.js";
import { startStubWitness, type StubWitness } from "./witness-stub.js";

const dirs: string[] = [];
const stubs: StubWitness[] = [];
const servers: Server[] = [];
const handles: { close: () => Promise<void> }[] = [];
afterEach(async () => {
  for (const h of handles.splice(0)) await h.close().catch(() => {});
  for (const s of stubs.splice(0)) await s.close().catch(() => {});
  for (const s of servers.splice(0)) await new Promise((r) => s.close(r));
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});
function tmp(): string {
  const d = makeTmpDir("key-handover-");
  dirs.push(d);
  return d;
}

function ecKey(kid: string) {
  const { publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pub = { ...publicKey.export({ format: "jwk" }), kid, alg: "ES256" } as PublicJwk;
  return { pub, tp: jwkThumbprint(pub) };
}

async function jwksServer() {
  let body = JSON.stringify({ keys: [] });
  const srv = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(body);
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  servers.push(srv);
  const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/.well-known/jwks.json`;
  return { url, serve: (keys: unknown[]) => void (body = JSON.stringify({ keys })) };
}

const state = (r: KeyProofResult, id: string) => r.checks.find((c) => c.id === id)?.state;
const detail = (r: KeyProofResult, id: string) => r.checks.find((c) => c.id === id)?.detail ?? "";
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;

// One issuer's JWKS observed by key 1: day 1 (A, B) with a commitment to key 2
// (made offline, in a directory of its own), day 2 unchanged. Witnessed after
// each day. Then, by `how`:
//   planned:  key 1 hands over to key 2 on day 2 and the head is witnessed;
//             key 2 takes over on day 3.
//   recovery: key 1 is lost after day 2; key 2 takes over on day 3.
// On day 3 key 2 observes the rotation (A out, C in) and is witnessed.
async function history(how: "planned" | "recovery", witnessClock?: (stored: number) => string) {
  const w = await startStubWitness(witnessClock === undefined ? {} : { clock: witnessClock });
  stubs.push(w);
  const dir = tmp();
  const next = tmp();
  const following = tmp();
  const clock = testClock("2026-12-01T10:00:00.000Z");
  const js = await jwksServer();
  const A = ecKey("a-1");
  const B = ecKey("b-1");
  const C = ecKey("c-1");
  const cfg = { witnesses: [witnessCfg(w)], checkpointEvery: { records: 1_000_000, seconds: 3600 }, now: clock.now };
  const snap = () => snapshotKeySet({ jwksUrl: js.url, now: clock.now });

  const h1 = openKeyHistory({ dir, ...cfg });
  handles.push(h1);
  const kid1 = h1.kid;
  const kid2 = generateObserverKey(next);
  const kid3 = generateObserverKey(following);
  js.serve([A.pub, B.pub]);
  h1.observe(await snap());
  const commitment = h1.commitNextKey(kid2);
  await h1.checkpointNow();
  clock.jump("2026-12-02T10:00:00.000Z");
  h1.observe(await snap());
  if (how === "planned") h1.handOver(kid2);
  await h1.checkpointNow();
  await h1.close();

  clock.jump("2026-12-03T08:00:00.000Z");
  const take = await takeOverKeyHistory({ dir, ...cfg, keyDir: next, followingKid: kid3, ...(how === "recovery" ? { recovery: true } : {}) });
  const h2 = openKeyHistory({ dir, ...cfg, keyDir: next });
  handles.push(h2);
  clock.jump("2026-12-03T10:00:00.000Z");
  js.serve([C.pub, B.pub]);
  h2.observe(await snap());
  await h2.checkpointNow();
  return { w, dir, next, following, clock, js, A, B, C, kid1, kid2, kid3, h2, take, commitment, cfg };
}

const keysFor = (w: StubWitness) => [{ name: "stub.invalid", publicKeyHex: w.publicKeyHex, baseUrl: w.url }];
const DAY2 = "2026-12-02T12:00:00.000Z";

// Re-signs the entries of segment `si` (from its start, which must be count 1)
// with the key in `keyDir`, as a forger holding that key would.
function resign(b: KeyProofBundle, si: number, keyDir: string): void {
  const id = loadFullIdentity(join(keyDir, "identity.json"));
  const s = b.segments[si]!;
  let prev = genesisPrevHash(s.session_id);
  s.entries = s.entries.map((e) => {
    const c = { ...contentOf(e), kid: id.kid, key_thumbprint: id.kid, prev_hash: prev } as Record<string, unknown>;
    const bytes = jcsBytes(c);
    prev = entryHashOfCanonical(bytes);
    return { ...c, sig: signEd25519(id.privateKey, bytes) } as unknown as SignedRecord;
  });
}

describe("key-history: changing the observer key", () => {
  it("a planned hand-over: key 1's last record names key 2, key 2's first session links to it; the spanning proof verifies OK online", async () => {
    const { w, dir, js, A, kid1, kid2, kid3, h2, take } = await history("planned");
    expect(take).toMatchObject({ kind: "planned", from_kid: kid1, kid: kid2 });
    expect(h2.kid).toBe(kid2);
    expect(h2.nextKeyCommitment).toBe(kid3);
    const keys = readFileSync(join(dir, "observer-keys.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(keys.map((k) => [k.kid, k.took_over?.kind ?? null])).toEqual([[kid1, null], [kid2, "planned"]]);
    expect(JSON.parse(readFileSync(join(dir, "identity.json"), "utf8")).kid).toBe(kid2);
    expect(h2.checkStore()).toEqual({ ok: true, problems: [] });

    const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
    expect(p.v).toBe(KEY_PROOF_VERSION_2);
    expect(p.kid).toBe(kid1);
    expect(p.handovers?.map((h) => [h.segment, h.kid])).toEqual([[1, kid2]]);
    const r = await verifyKeyProof(p, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1 });
    expect(r.verdict, JSON.stringify(r.checks, null, 1)).toBe("OK");
    expect(state(r, "handover")).toBe("pass");
    expect(detail(r, "handover")).toMatch(/^planned hand-over: key \S+ signed a hand-over to key \S+ as its last record/);
    expect([r.before?.in_set, r.after?.in_set]).toEqual([true, false]);
    expect(detail(r, "chain")).toContain(`under key ${kid2}`);
  });

  it("a recovery: the committed key takes over without a signature from the lost key; the spanning proof verifies OK online", async () => {
    const { w, js, A, kid1, kid2, h2, take } = await history("recovery");
    expect(take).toMatchObject({ kind: "recovery", from_kid: kid1, kid: kid2 });
    const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
    // The commitment in force on day 2 is the one day 2's link record restates.
    const link = p.segments[0]!.records.find((x) => x.count === 1)!.record;
    expect(link).toMatchObject({ type: "link", next_kid: kid2 });
    const r = await verifyKeyProof(p, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1 });
    expect(r.verdict, JSON.stringify(r.checks, null, 1)).toBe("OK");
    expect(detail(r, "handover")).toMatch(/^recovery take-over: key \S+ wrote no hand-over; the commitment in force at its last head .* names key \S+, a witness received it at/);
  });

  it("a take-over by a key that was not committed is FAIL", async () => {
    const { w, js, A, kid1, h2 } = await history("recovery");
    const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
    // A third key re-signs the new key's session and claims the take-over.
    const forger = tmp();
    const kidX = generateObserverKey(forger);
    const f = clone(p);
    resign(f, 1, forger);
    f.segments[1]!.receipts = [];
    const x = publicKeyBase64Url(publicKeyFromPrivate(loadFullIdentity(join(forger, "identity.json")).privateKey));
    f.handovers = [{ segment: 1, kid: kidX, observer_key: { kty: "OKP", crv: "Ed25519", x } }];
    const r = await verifyKeyProof(f, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1, online: false });
    expect(r.verdict).toBe("FAIL");
    expect(state(r, "chain")).toBe("pass");
    expect(state(r, "handover")).toBe("fail");
    expect(detail(r, "handover")).toMatch(/a take-over by key \S+, which was not committed/);

    // And the API refuses it before anything is written.
    const { dir, cfg, following } = await history("recovery");
    const other = tmp();
    generateObserverKey(other);
    await expect(
      takeOverKeyHistory({ dir, ...cfg, keyDir: other, followingKid: generateObserverKey(tmp()), recovery: true }),
    ).rejects.toThrow(/only the committed key can take over|already signs/);
    void following;
  });

  it("a hand-over record not signed by the old key is FAIL", async () => {
    const { w, js, A, kid1, h2, next } = await history("planned");
    const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
    const f = clone(p);
    // The new key signs the hand-over entry in the old key's place.
    const s0 = f.segments[0]!;
    const last = s0.entries[s0.entries.length - 1]!;
    expect((last.event as { tool_name: string }).tool_name).toMatch(/key-handover$/);
    const id = loadFullIdentity(join(next, "identity.json"));
    const c = { ...contentOf(last), kid: id.kid, key_thumbprint: id.kid } as Record<string, unknown>;
    s0.entries[s0.entries.length - 1] = { ...c, sig: signEd25519(id.privateKey, jcsBytes(c)) } as unknown as SignedRecord;
    const r = await verifyKeyProof(f, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1, online: false });
    expect(r.verdict).toBe("FAIL");
    expect(detail(r, "chain")).toMatch(/signed under another key/);
  });

  it("a commitment not witnessed before the take-over is FAIL, and the API refuses such a take-over", async () => {
    const { w, js, A, kid1, h2 } = await history("recovery");
    const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
    const f = clone(p);
    f.segments[0]!.receipts = [];
    const r = await verifyKeyProof(f, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1, online: false });
    expect(r.verdict).toBe("FAIL");
    expect(state(r, "handover")).toBe("fail");
    expect(detail(r, "handover")).toMatch(/no pinned witness receipt in the proof covers key \S+'s commitment/);

    // The key is lost after committing and before any witness saw it.
    const w2 = await startStubWitness();
    stubs.push(w2);
    const dir = tmp();
    const next = tmp();
    const clock = testClock("2026-12-01T10:00:00.000Z");
    const cfg = { witnesses: [witnessCfg(w2)], checkpointEvery: { records: 1_000_000, seconds: 3600 }, now: clock.now, checkpointBudget: 0 };
    const h1 = openKeyHistory({ dir, ...cfg });
    handles.push(h1);
    const js2 = await jwksServer();
    js2.serve([A.pub]);
    h1.observe(await snapshotKeySet({ jwksUrl: js2.url, now: clock.now }));
    h1.commitNextKey(generateObserverKey(next));
    await h1.close({ checkpoint: false });
    await expect(takeOverKeyHistory({ dir, ...cfg, keyDir: next, followingKid: generateObserverKey(tmp()), recovery: true })).rejects.toThrow(
      /never witnessed cannot authorize a recovery/,
    );
    expect(existsSync(join(dir, "observer-keys.jsonl"))).toBe(false);
  });

  it("a commitment whose first witness receipt is not earlier than the take-over's is FAIL", async () => {
    // A witness whose clock runs backwards: each receipt it signs is dated a
    // minute before the one before it, so the new key's session reads as
    // witnessed before the commitment.
    const back = (stored: number) => new Date(Date.parse("2026-12-10T00:00:00.000Z") - stored * 60_000).toISOString();
    const { w, js, A, kid1, h2 } = await history("recovery", back);
    const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
    const r = await verifyKeyProof(p, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1, online: false });
    expect(r.verdict).toBe("FAIL");
    expect(detail(r, "handover")).toMatch(/commitment was first witnessed at \S+, not before the new key's session/);
  });

  it("offline, a proof spanning either kind of hand-over reads NOT-VERIFIED, as today", async () => {
    for (const how of ["planned", "recovery"] as const) {
      const { w, js, A, kid1, h2 } = await history(how);
      const p = h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 });
      const r = await verifyKeyProof(p, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1, online: false });
      expect(r.verdict).toBe("NOT-VERIFIED");
      expect(state(r, "handover")).toBe("pass");
      expect(state(r, "receipt-completeness")).toBe("skipped");
    }
  });

  it("a proof that spans no hand-over is key-history-proof/1 with no handover line, before and after the change", async () => {
    const { w, js, A, B, kid1, kid2, h2 } = await history("planned");
    // Inside key 1's sessions: day 1 to day 2.
    const p1 = h2.proveKey({ url: js.url, thumbprint: A.tp, at: "2026-12-01T12:00:00.000Z" });
    expect(p1.v).toBe(KEY_PROOF_VERSION);
    expect("handovers" in p1).toBe(false);
    expect(p1.kid).toBe(kid1);
    const r1 = await verifyKeyProof(p1, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1 });
    expect(r1.verdict, JSON.stringify(r1.checks, null, 1)).toBe("OK");
    expect(r1.checks.map((c) => c.id)).toEqual([
      "bundle", "records", "chain", "continuity", "observations", "observer-key",
      "coverage", "receipt-consistency", "receipt-completeness", "timing", "unwitnessed",
    ]);
    // Inside key 2's: after the rotation.
    const p2 = h2.proveKey({ url: js.url, thumbprint: B.tp, at: "2026-12-04T00:00:00.000Z" });
    expect(p2.v).toBe(KEY_PROOF_VERSION);
    expect(p2.kid).toBe(kid2);
    const r2 = await verifyKeyProof(p2, { witnessKeys: keysFor(w), observerKeyThumbprint: kid2 });
    expect(r2.verdict).toBe("OK");
    // A /1 bundle cannot smuggle a key change: the chain check fails.
    const p3 = clone(h2.proveKey({ url: js.url, thumbprint: A.tp, at: DAY2 }));
    (p3 as { v: string }).v = KEY_PROOF_VERSION;
    expect((await verifyKeyProof(p3, { witnessKeys: keysFor(w), observerKeyThumbprint: kid1, online: false })).verdict).toBe("FAIL");
  });

  it("the old key refuses to write after its hand-over and cannot open the history after the take-over; the job runs on with the new key", async () => {
    const w = await startStubWitness();
    stubs.push(w);
    const dir = tmp();
    const next = tmp();
    const clock = testClock("2026-12-01T10:00:00.000Z");
    const js = await jwksServer();
    js.serve([ecKey("a").pub]);
    const cfg = { witnesses: [witnessCfg(w)], checkpointEvery: { records: 1_000_000, seconds: 3600 }, now: clock.now };
    const h1 = openKeyHistory({ dir, ...cfg });
    handles.push(h1);
    h1.observe(await snapshotKeySet({ jwksUrl: js.url, now: clock.now }));
    const kid2 = generateObserverKey(next);
    // A planned hand-over to a key other than the committed one is refused.
    h1.commitNextKey(kid2);
    expect(() => h1.handOver(generateObserverKey(tmp()))).toThrow(/the committed next key is/);
    h1.handOver(kid2);
    expect(() => h1.commitNextKey(kid2)).toThrow(KeyHistoryError);
    await expect(snapshotKeySet({ jwksUrl: js.url, now: clock.now }).then((s) => h1.observe(s))).rejects.toThrow(/handed over/);
    // The take-over waits for a witness receipt of the hand-over.
    await expect(takeOverKeyHistory({ dir, ...cfg, keyDir: next, followingKid: generateObserverKey(tmp()) })).rejects.toThrow(/run the witness phase/);
    await h1.close();
    // A recovery flag on a planned take-over is refused.
    await expect(takeOverKeyHistory({ dir, ...cfg, keyDir: next, followingKid: generateObserverKey(tmp()), recovery: true })).rejects.toThrow(/planned take-over/);
    await takeOverKeyHistory({ dir, ...cfg, keyDir: next, followingKid: generateObserverKey(tmp()) });
    // The old private key still in dir no longer matches dir/identity.json.
    expect(() => openKeyHistory({ dir, ...cfg })).toThrow();
    // The scheduled job, with the new private key put in dir (as the job's
    // secret would be), runs on: one identity, unchanged.
    copyFileSync(join(next, "private-key.pem"), join(dir, "private-key.pem"));
    clock.jump("2026-12-02T10:00:00.000Z");
    const r = await runKeyHistoryJob({ dir, urls: [js.url], witnesses: [witnessCfg(w)], now: clock.now, sleep: async () => {} });
    expect(r.ok, JSON.stringify(r)).toBe(true);
    expect(r.urls[0]).toMatchObject({ ok: true, written: "keyset-unchanged" });
  });
});

// Keep the type import used.
export type _H = KeyHistory;
