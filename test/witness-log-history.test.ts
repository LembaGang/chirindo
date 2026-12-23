// docs/spec/witness-log-1.md section 2.1: the witness signs a log's checkpoint only
// when it extends the last one it signed. Keys are made per run.

import { createHash, generateKeyPairSync, type KeyObject } from "node:crypto";
import { appendFileSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MAX_BODY_BYTES, MAX_CONSISTENCY_PATH, MemoryWitnessStore, createReferenceWitness, extendsRoot, generateWitnessJwk, importWitnessKey, signReceipt, verifyReceipt, type Receipt } from "../src/reference-witness/core.js";
import { PRIVATE_KEY_FILE, RECEIPTS_FILE, serveHandler, startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { jcsBytes, publicKeyBase64Url, publicKeyFromPrivate, rfc7638Thumbprint, signEd25519 } from "../src/vendor/recorder/index.js";
import { runWitnessCli, type WitnessCliIo } from "../src/witness-log/command.js";
import { openWitnessedLog } from "../src/witness-log/log.js";
import { checkActionReceipt, receiptFault, type ActionReceipt } from "../src/witness-log/receipt.js";
import { objectHash } from "../src/witness-log/signed.js";
import { KnownWitness } from "../src/witness-log/known.js";
import { proofFileFor, readEvidence } from "../src/witness-log/prooffile.js";
import { chooseWitness, loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { LogTree, leafHash, tagged } from "../src/witness-log/tree.js";
import { verifyWitnessSignature, witnessPubFromRaw, type WitnessReceipt } from "../src/witness.js";
import { startStubWitness } from "./witness-stub.js";

const WIT = "witness.test";
const dirs: string[] = [];
const closers: (() => unknown)[] = [];
let dir: string;
let log: string;
let rw: RunningWitness;
let opts: Opts;
type Opts = { url: string; key: string; name: string };
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "wlh-"));
  dirs.push(dir);
  log = join(dir, "agent.log");
  rw = await startReferenceWitness({ dir: join(dir, "witness"), name: WIT });
  closers.push(rw.close);
  opts = { url: rw.url, key: rw.publicKeyHex, name: WIT };
});
afterEach(async () => {
  for (const c of closers.splice(0)) await c();
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function run(positional: string[], witness: Opts = opts, flags: Record<string, string | true> = {}): Promise<{ code: number; out: string; err: string }> {
  let out = "";
  let err = "";
  const io: WitnessCliIo = { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) };
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([["witness", witness.url], ["witness-key", witness.key], ["witness-name", witness.name], ...Object.entries(flags)]) }, io);
  return { code, out, err };
}
const lines = (n: number, from = 1, mark = "") => Array.from({ length: n }, (_, i) => `{"n":${from + i}${mark}}\n`).join("");
const kept = (p = log) => readEvidence(proofFileFor(p), false).receipts;
const stored = (d = join(dir, "witness")) => readFileSync(join(d, RECEIPTS_FILE), "utf8").trim().split("\n").map((l) => JSON.parse(l) as WitnessReceipt);
const chain = (rs: WitnessReceipt[]) => rs.map((r) => [r["count"], r["extends_count"]]);

// Something between the client and the witness. `answer` may replace what comes back,
// `refusal` answers every POST before the witness sees it, and `to.url` may change.
async function between(answer: (q: { method: string; path: string; sent: any }, a: { status: number; body: any }) => { status: number; body: unknown } | undefined, to: { url: string } = rw): Promise<Opts & { sent: any[]; refusal?: unknown }> {
  const sent: any[] = [];
  const self: Opts & { sent: any[]; refusal?: unknown } = { ...opts, sent };
  const s: Server = createServer((q, a) => {
    const chunks: Buffer[] = [];
    q.on("data", (c) => chunks.push(c));
    q.on("end", async () => {
      const raw = Buffer.concat(chunks);
      const body = q.method === "POST" ? JSON.parse(raw.toString("utf8")) : undefined;
      if (body !== undefined) sent.push(body);
      if (body !== undefined && self.refusal !== undefined) {
        a.writeHead(409, { "content-type": "application/json", connection: "close" });
        return void a.end(JSON.stringify(self.refusal));
      }
      const r = await fetch(to.url + q.url, { method: q.method!, headers: { "content-type": "application/json", connection: "close" }, ...(q.method === "POST" ? { body: raw } : {}) });
      const got = { status: r.status, body: await r.json() };
      const c = answer({ method: q.method!, path: q.url!, sent: body }, got) ?? got;
      a.writeHead(c.status, { "content-type": "application/json", connection: "close" });
      a.end(JSON.stringify(c.body));
    });
  });
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  closers.push(() => new Promise<void>((r) => { s.closeAllConnections(); s.close(() => r()); }));
  self.url = `http://127.0.0.1:${(s.address() as AddressInfo).port}`;
  return self;
}
const emptyList = (q: { path: string }, a: { body: any }) => (q.path.startsWith("/v1/witness/checkpoints?") ? { status: 200, body: { ...a.body, receipts: [], next_after: undefined } } : undefined);

// ---------------------------------------------------------------------------
// The proof itself, against RFC 6962 section 2.1.2 written out from its text
// ---------------------------------------------------------------------------

const sha = (...p: Buffer[]) => createHash("sha256").update(Buffer.concat(p)).digest();
const largestBelow = (n: number) => { let k = 1; while (k * 2 < n) k *= 2; return k; };
function mth(d: Buffer[]): Buffer {
  if (d.length === 1) return sha(Buffer.from([0]), d[0]!);
  const k = largestBelow(d.length);
  return sha(Buffer.from([1]), mth(d.slice(0, k)), mth(d.slice(k)));
}
function subproof(m: number, d: Buffer[], b: boolean): Buffer[] {
  if (m === d.length) return b ? [] : [mth(d)];
  const k = largestBelow(d.length);
  return m <= k ? [...subproof(m, d.slice(0, k), b), mth(d.slice(k))] : [...subproof(m - k, d.slice(k), false), mth(d.slice(0, k))];
}

describe("the consistency proof", () => {
  const N = 64;
  const data = Array.from({ length: N }, (_, i) => Buffer.from(`entry ${i}`));
  const tree = new LogTree();
  for (const e of data) tree.add(leafHash(e));
  const roots = Array.from({ length: N + 1 }, (_, n) => (n === 0 ? "" : tagged(mth(data.slice(0, n)))));

  it("equals RFC 6962 and is accepted for every m < n <= 64; m = n has none", async () => {
    for (let n = 1; n <= N; n++) {
      for (let m = 1; m < n; m++) {
        const p = tree.consistency(m, n);
        expect(p.map(tagged)).toEqual(subproof(m, data.slice(0, n), true).map(tagged));
        expect(await extendsRoot(m, roots[m]!, n, roots[n]!, p.map(tagged)), `${m} to ${n}`).toBe(true);
      }
      expect(() => tree.consistency(n, n)).toThrow(/out of range/);
      expect(await extendsRoot(n, roots[n]!, n, roots[n]!, [])).toBe(false);
    }
    expect(() => tree.consistency(0, 3)).toThrow(/out of range/);
    expect(() => tree.consistency(1, 65)).toThrow(/out of range/);
  }, 30_000);

  it("is refused when anything about it is altered", async () => {
    const other = tagged(sha(Buffer.from("other")));
    let tried = 0;
    for (let n = 2; n <= N; n++) for (let m = 1; m < n; m++) {
      const p = tree.consistency(m, n).map(tagged);
      const no = async (from: number, r1: string, size: number, r2: string, path: string[], what: string) => {
        tried++;
        if (await extendsRoot(from, r1, size, r2, path)) throw new Error(`${what} accepted for ${m} to ${n}`);
      };
      for (let i = 0; i < p.length; i++) {
        await no(m, roots[m]!, n, roots[n]!, p.map((x, j) => (j === i ? other : x)), `node ${i} replaced`);
        await no(m, roots[m]!, n, roots[n]!, p.filter((_, j) => j !== i), `node ${i} left out`);
        if (i > 0) await no(m, roots[m]!, n, roots[n]!, p.map((x, j) => (j === i ? p[i - 1]! : j === i - 1 ? p[i]! : x)), `nodes ${i - 1} and ${i} swapped`);
      }
      await no(m, roots[m]!, n, roots[n]!, [...p, other], "a node more at the end");
      await no(m, roots[m]!, n, roots[n]!, [other, ...p], "a node more at the start");
      await no(m, other, n, roots[n]!, p, "another earlier root");
      await no(m, roots[m]!, n, other, p, "another later root");
      await no(m, roots[n]!, n, roots[m]!, p, "the roots exchanged");
      // As a proof for any other pair of sizes.
      if (n <= 24) for (let s = 1; s <= 24; s++) {
        if (s !== m && s < n) await no(s, roots[s]!, n, roots[n]!, p, `the earlier size ${s}`);
        if (s !== n && s > m) await no(m, roots[m]!, s, roots[s]!, p, `the later size ${s}`);
      }
    }
    expect(tried).toBeGreaterThan(30_000);
  }, 60_000);

  it("holds for a log of a million entries, and for sizes beyond 32 bits", async () => {
    const t = new LogTree();
    const leaf = leafHash(Buffer.from("x"));
    for (let i = 0; i < 1_000_000; i++) t.add(leaf);
    for (const m of [1, 524_288, 777_777, 999_999]) {
      const p = t.consistency(m).map(tagged);
      expect(p.length).toBeLessThanOrEqual(21);
      expect(await extendsRoot(m, tagged(t.root(m)), 1_000_000, tagged(t.root()), p)).toBe(true);
    }
    // 2^33 equal entries and one more: the proof is that one entry's hash.
    let full = leaf;
    for (let i = 0; i < 33; i++) full = sha(Buffer.from([1]), full, full);
    const after = tagged(sha(Buffer.from([1]), full, leaf));
    expect(await extendsRoot(2 ** 33, tagged(full), 2 ** 33 + 1, after, [tagged(leaf)])).toBe(true);
    expect(await extendsRoot(2 ** 33 + 1, tagged(full), 2 ** 33 + 2, after, [tagged(leaf)])).toBe(false);
  }, 60_000);
});

// ---------------------------------------------------------------------------
// What the witness signs and refuses
// ---------------------------------------------------------------------------

interface Key { privateKey: KeyObject; kid: string; x: string }
function newKey(): Key {
  const { privateKey } = generateKeyPairSync("ed25519");
  const pub = publicKeyFromPrivate(privateKey);
  return { privateKey, kid: rfc7638Thumbprint(pub), x: publicKeyBase64Url(pub) };
}
const treeOf = (entries: string[]) => {
  const t = new LogTree();
  for (const e of entries) t.add(leafHash(Buffer.from(e)));
  return t;
};
const upTo = (n: number, change: Record<number, string> = {}) => Array.from({ length: n }, (_, i) => change[i + 1] ?? `entry ${i + 1}`);
async function send(url: string, k: Key, session: string, t: LogTree, from?: number, over: { consistency?: unknown; sig?: string; ts?: string; count?: number } = {}): Promise<{ status: number; body: any }> {
  const c = { v: "evidence.action/1", type: "checkpoint", session_id: session, count: over.count ?? t.size, last_entry_hash: tagged(t.root()), ts: over.ts ?? "2026-12-22T10:00:00.000Z", kid: k.kid };
  const consistency = "consistency" in over ? { consistency: over.consistency } : from === undefined ? {} : { consistency: { from_count: from, path: t.consistency(from).map(tagged) } };
  const text = JSON.stringify({ checkpoint: { ...c, sig: over.sig ?? signEd25519(k.privateKey, jcsBytes(c)) }, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: k.x }, ...consistency });
  const res = await fetch(`${url}/v1/witness/checkpoints`, { method: "POST", headers: { "content-type": "application/json" }, body: text });
  return { status: res.status, body: await res.json() };
}

describe("the witness signs one history", () => {
  const S = `wl1-${"t".repeat(42)}A`;
  it("says in the signed receipt what it extends, and a verifier that doesn't know the field still accepts it", async () => {
    const k = newKey();
    const a = await send(rw.url, k, S, treeOf(upTo(3)));
    const b = await send(rw.url, k, S, treeOf(upTo(8)), 3);
    const c = await send(rw.url, k, S, treeOf(upTo(9)), 8);
    expect([a, b, c].map((r) => [r.status, r.body.extends_count, r.body.fork])).toEqual([[201, "0", "false"], [201, "3", "false"], [201, "8", "false"]]);
    for (const { body } of [a, b, c]) {
      expect(await verifyReceipt(body as Receipt, rw.publicKeyHex)).toBe(true);
      expect(verifyWitnessSignature(body, witnessPubFromRaw(Buffer.from(rw.publicKeyHex, "hex")))).toBe(true);
      // It is signed: taken out or altered, the receipt no longer verifies.
      const { extends_count: _x, ...without } = body;
      expect(await verifyReceipt(without as Receipt, rw.publicKeyHex)).toBe(false);
      const { extends_receipt_sha256: _y, ...unnamed } = body;
      expect(await verifyReceipt(unnamed as Receipt, rw.publicKeyHex)).toBe(false);
      expect(await verifyReceipt({ ...body, extends_count: "1" }, rw.publicKeyHex)).toBe(false);
    }
    expect([a, b, c].map((r) => r.body.extends_receipt_sha256)).toEqual(["", objectHash(a.body), objectHash(b.body)]);
    // It starts again with the same receipts, and goes on from the last.
    await rw.close();
    rw = await startReferenceWitness({ dir: join(dir, "witness") });
    closers.push(rw.close);
    expect((await send(rw.url, k, S, treeOf(upTo(9)), 8)).body).toEqual(c.body);
    expect((await send(rw.url, k, S, treeOf(upTo(10)), 9)).body.extends_count).toBe("9");
  });

  it("refuses a fork at any other count, whatever it is sent with, and stores nothing", async () => {
    const k = newKey();
    await send(rw.url, k, S, treeOf(upTo(5)));
    const last = (await send(rw.url, k, S, treeOf(upTo(8)), 5)).body;
    const forks: [string, LogTree, number | undefined, Record<string, unknown>][] = [
      ["consistency_proof_required", treeOf(upTo(12, { 2: "changed" })), undefined, {}],
      ["consistency_proof_invalid", treeOf(upTo(12, { 2: "changed" })), 8, {}],
      ["consistency_proof_invalid", treeOf(upTo(12, { 8: "changed" })), 8, {}],
      ["consistency_from_count_mismatch", treeOf(upTo(12, { 8: "changed" })), 5, {}], // true from 5 on, but 5 isn't the latest
      ["consistency_proof_invalid", treeOf(upTo(12, { 2: "changed" })), undefined, { consistency: { from_count: 8, path: treeOf(upTo(12)).consistency(8).map(tagged) } }],
      ["other_log_at_count", treeOf(upTo(8, { 2: "changed" })), undefined, {}],
      ["other_log_at_count", treeOf(upTo(8, { 2: "changed" })), 5, {}],
      ["count_behind_latest", treeOf(upTo(7, { 2: "changed" })), 5, {}],
      ["count_behind_latest", treeOf(upTo(7)), 5, {}], // a rollback of the true log
      ["count_behind_latest", treeOf(upTo(2)), undefined, {}],
    ];
    for (const [error, t, from, over] of forks) {
      const r = await send(rw.url, k, S, t, from, over);
      expect([r.status, r.body.error, r.body.latest, r.body.docs]).toEqual([error === "consistency_proof_invalid" ? 422 : 409, error, last, `${rw.url}/v1/witness/spec`]);
      expect(r.body.message).toMatch(/^[A-Z].*\.$/);
    }
    expect(chain(stored())).toEqual([["5", "0"], ["8", "5"]]);
    // Every stored checkpoint is still answered with its own receipt, proof or none.
    expect(await send(rw.url, k, S, treeOf(upTo(5)), undefined, { ts: "2026-12-22T11:00:00.000Z" })).toMatchObject({ status: 200, body: { count: "5", extends_count: "0" } });
    expect((await send(rw.url, k, S, treeOf(upTo(8)))).body).toEqual(last);
    // Another log of the same key, and the same session of another key, are their own.
    expect((await send(rw.url, k, `wl1-${"u".repeat(42)}A`, treeOf(upTo(2)))).body.extends_count).toBe("0");
    expect((await send(rw.url, newKey(), S, treeOf(upTo(2)))).body.extends_count).toBe("0");
  });

  it("refuses a proof when it has signed nothing for the log", async () => {
    const r = await send(rw.url, newKey(), S, treeOf(upTo(9)), 4);
    expect([r.status, r.body.error, r.body.latest]).toEqual([409, "consistency_from_count_mismatch", null]);
  });

  it("refuses a malformed proof before it checks the signature or looks anything up", async () => {
    const k = newKey();
    const t = treeOf(upTo(9));
    const h = tagged(t.leaf(0));
    const bad: unknown[] = [
      null, [], "x", {}, { from_count: 4 }, { path: [h] }, { from_count: "4", path: [h] }, { from_count: 0, path: [h] }, { from_count: 1.5, path: [h] }, { from_count: -1, path: [h] },
      { from_count: 4, path: [] }, { from_count: 4, path: h }, { from_count: 4, path: [h.slice(7)] }, { from_count: 4, path: [h.toUpperCase()] }, { from_count: 4, path: [4] },
      { from_count: 4, path: Array(MAX_CONSISTENCY_PATH + 1).fill(h) }, { from_count: 4, path: [h], more: 1 },
    ];
    for (const consistency of bad) {
      const r = await send(rw.url, k, S, t, undefined, { consistency, sig: "A".repeat(86) });
      expect([r.status, r.body.error], JSON.stringify(consistency)).toEqual([400, "bad_consistency"]);
    }
    // The longest proof fits in a body with the longest session id.
    const c = { v: "evidence.action/1", type: "checkpoint", session_id: S, count: 2 ** 39, last_entry_hash: h, ts: "2026-12-22T10:00:00.123456789Z", kid: k.kid, sig: "A".repeat(86) };
    const longest = JSON.stringify({ checkpoint: c, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: k.x }, consistency: { from_count: Number.MAX_SAFE_INTEGER, path: Array(MAX_CONSISTENCY_PATH).fill(h) } });
    expect(Buffer.byteLength(longest)).toBeLessThanOrEqual(MAX_BODY_BYTES);
  });

  it("leaves every other session as it was: no proof taken, none asked for, forks marked, no new field", async () => {
    const k = newKey();
    const t = treeOf(upTo(9));
    expect(await send(rw.url, k, "gate", t, 4)).toMatchObject({ status: 400, body: { error: "bad_request" } });
    const a = await send(rw.url, k, "gate", t);
    const fork = await send(rw.url, k, "gate", treeOf(upTo(9, { 1: "x" })));
    const less = await send(rw.url, k, "gate", treeOf(upTo(4, { 1: "y" })));
    expect([a, fork, less].map((r) => [r.status, r.body.fork, Object.keys(r.body).length, "extends_count" in r.body])).toEqual([[201, "false", 12, false], [201, "true", 12, false], [201, "false", 12, false]]);
  });

  it("takes one form of log ID, up to 2^39 entries, and dates each receipt after the one before", async () => {
    const k = newKey();
    const at = (h: number): Date => new Date(Date.UTC(2027, 0, 1, h));
    let clock = at(5);
    const w = await startReferenceWitness({ name: WIT, now: () => clock });
    closers.push(w.close);
    for (const id of ["wl1-00000000-0000-4000-8000-000000000000", "wl2-" + "A".repeat(43), "wl1-" + "A".repeat(42)]) expect(await send(w.url, k, id, treeOf(upTo(1)))).toMatchObject({ status: 400, body: { error: "unknown_log_version" } });
    const log1 = "wl1-" + "A".repeat(43);
    expect((await send(w.url, k, log1, treeOf(upTo(1)), undefined, { count: 2 ** 39 + 1 })).status).toBe(400);
    expect((await send(w.url, k, log1, treeOf(upTo(1)))).status).toBe(201);
    clock = at(3); // the machine's clock was set back
    const { status, body } = await send(w.url, k, log1, treeOf(upTo(2)), 1);
    expect(status).toBe(201);
    expect(Date.parse(body.received_at)).toBeGreaterThan(at(5).getTime());
    // The keys, and every change of them, where the service has them too.
    expect(await (await fetch(`${w.url}/v1/witness/keys`)).json()).toMatchObject({ handovers: [], keys: [{ public_key: w.publicKeyHex, valid_until: null }] });
  });
  it("stores one of two different extensions that arrive at once", async () => {
    // A store that gives way between every look and the next step, as a database does.
    class Slow extends MemoryWitnessStore {
      override async get(id: Parameters<MemoryWitnessStore["get"]>[0]) { const r = await super.get(id); await new Promise((d) => setTimeout(d, 2)); return r; }
      override async latest(kid: string, s: string) { const r = await super.latest(kid, s); await new Promise((d) => setTimeout(d, 5)); return r; }
    }
    const key = await importWitnessKey(await generateWitnessJwk());
    const served = await serveHandler(createReferenceWitness({ name: WIT, key, store: new Slow() }));
    closers.push(served.close);
    const k = newKey();
    let base = upTo(3);
    await send(served.url, k, S, treeOf(base));
    for (let round = 0; round < 10; round++) {
      const n = base.length;
      const versions = [0, 1, 2, 3].map((v) => [...base, ...Array.from({ length: 1 + (v % 3) }, (_, i) => `round ${round} version ${v} entry ${i}`)]);
      const got = await Promise.all(versions.map((v) => send(served.url, k, S, treeOf(v), n)));
      expect(got.filter((r) => r.status === 201)).toHaveLength(1);
      const at = got.findIndex((r) => r.status === 201);
      for (const [i, r] of got.entries()) if (i !== at) {
        expect(r).toMatchObject({ status: 409, body: { latest: got[at]!.body } });
        expect(["consistency_from_count_mismatch", "other_log_at_count", "count_behind_latest"]).toContain(r.body.error);
      }
      base = versions[at]!;
    }
    // The same one twice at once is stored once, and both get its receipt.
    const next = [...base, "same"];
    const same = await Promise.all([1, 2].map(() => send(served.url, k, S, treeOf(next), base.length)));
    expect(same.map((r) => r.status).sort()).toEqual([200, 201]);
    expect(same[0]!.body).toEqual(same[1]!.body);
  });
});

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

describe("a log's own process", () => {
  it("proves each checkpoint against the one before, also after a restart", async () => {
    const seen = await between(() => undefined);
    for (const n of [3, 4, 9]) {
      writeFileSync(log, lines(n));
      expect(await run([log], seen)).toMatchObject({ code: 0, err: n === 3 ? expect.stringMatching(/^NEW RECORD.*\nThis log has no recovery key.*\n$/) : "" });
    }
    expect(chain(kept())).toEqual([["3", "0"], ["4", "3"], ["9", "4"]]);
    expect(seen.sent.map((b) => b.consistency?.from_count)).toEqual([undefined, 3, 4]);
  });

  it("a lost answer costs nothing: the next request finds what the witness signed and goes on from there", async () => {
    let lose = false;
    let hide = false;
    const w = await between((q, a) => (lose && q.method === "POST" ? { status: 502, body: {} } : hide ? emptyList(q, a) : undefined));
    const l = await openWitnessedLog(log, { witness: w });
    await l.record("a");
    lose = true;
    expect((await l.record("b", { timeoutMs: 1500 })).receipt).toBeNull();
    lose = false;
    hide = true; // so that only the refusal can tell
    await new Promise((r) => setTimeout(r, 3100));
    const c = await l.record("c", { require: true });
    expect(c.receipt!.witness_receipt).toMatchObject({ count: "3", extends_count: "2", fork: "false" });
    expect(l.receipt(2)!.witness_receipt["count"]).toBe("2"); // the lost one was taken in
    await l.close();
    expect(chain(stored())).toEqual([["1", "0"], ["2", "1"], ["3", "2"]]);
    expect(kept()).toEqual(stored());
    expect((await run(["check", log])).out).toContain("One history: each of its receipts names the one before it by its hash, and the witness checked before signing that it extends it.");
  }, 20_000);

  it("a process that ended between the answer and saving it goes on the same way", async () => {
    let hide = false; // the witness's list, so that only its refusal can tell
    const w = await between((q, a) => (hide ? emptyList(q, a) : undefined));
    writeFileSync(log, lines(2));
    await run([log], w);
    const before = readFileSync(proofFileFor(log));
    appendFileSync(log, lines(3, 3));
    await run([log], w);
    for (const [more, hidden] of [[lines(1, 6), true], ["", false], [lines(1, 7), false]] as const) {
      writeFileSync(proofFileFor(log), before);
      appendFileSync(log, more);
      hide = hidden;
      expect(await run([log], w), more).toMatchObject({ code: 0, err: "" });
      expect((await run(["check", log])).code).toBe(0);
      expect(kept().at(-1)).toEqual(stored().at(-1));
    }
    expect(chain(stored())).toEqual([["2", "0"], ["5", "2"], ["6", "5"], ["7", "6"]]);
  });

  it("a second copy that differs is stopped at any count, and the first one goes on", async () => {
    const other = join(dir, "copy", "agent.log");
    mkdirSync(join(dir, "copy", ".witness"), { recursive: true });
    const hidden = await between(emptyList);
    writeFileSync(log, lines(3));
    await run([log], hidden);
    writeFileSync(other, lines(3));
    mkdirSync(stateDirFor(other), { recursive: true });
    for (const f of ["key.json", "leaves"]) copyFileSync(join(stateDirFor(log), f), join(stateDirFor(other), f));
    copyFileSync(proofFileFor(log), proofFileFor(other));
    appendFileSync(log, lines(2, 4));
    appendFileSync(other, lines(4, 4, ',"changed":true'));
    expect((await run([log], hidden)).code).toBe(0);
    const r = await run([other], hidden);
    expect(r).toMatchObject({ code: 10, out: "" });
    expect(r.err).toMatch(/^FORKED: the witness already holds a different record of entries 1 to 5 under this log's ID\./);
    // One that is only behind can't tell, and says so.
    writeFileSync(other, lines(4));
    rmSync(join(stateDirFor(other), "state.json"));
    copyFileSync(join(stateDirFor(log), "leaves"), join(stateDirFor(other), "leaves"));
    writeFileSync(join(stateDirFor(other), "leaves"), readFileSync(join(stateDirFor(other), "leaves")).subarray(0, 96));
    const behind = await run([other], hidden);
    expect(behind).toMatchObject({ code: 11, out: "" });
    expect(behind.err).toContain("SHORTER: the witness already signed for 5 entries of this log and 4 are here.");
    appendFileSync(log, lines(1, 6));
    expect((await run([log], hidden)).code).toBe(0);
    expect(chain(stored())).toEqual([["3", "0"], ["5", "3"], ["6", "5"]]);
    expect((await run(["check", log])).code).toBe(0);
  });

  it("two processes with one key and different logs: one goes on, the other stops, whoever is first", async () => {
    const secret = createHash("sha256").update("two writers").digest("hex");
    const hidden = await between(emptyList);
    const logs = await Promise.all(["1", "2"].map(async (n) => {
      mkdirSync(join(dir, n));
      return openWitnessedLog(join(dir, n, "log"), { witness: hidden, secret, onNotice: () => {} });
    }));
    const got = await Promise.allSettled(logs.map((l, i) => l.record(`from ${i}`, { require: true })));
    expect(got.map((r) => r.status).sort()).toEqual(["fulfilled", "rejected"]);
    const lost = got.find((r) => r.status === "rejected") as PromiseRejectedResult;
    expect(lost.reason.message).toMatch(/^FORKED/);
    const won = logs[got.findIndex((r) => r.status === "fulfilled")]!;
    expect((await won.record("more", { require: true })).entry).toBe(2);
    for (const l of logs) await l.close();
    expect(chain(stored())).toEqual([["1", "0"], ["2", "1"]]);
  });

  it("a witness that lost its receipts is noticed, and gets nothing more to sign", async () => {
    const to = { url: rw.url };
    const w = await between(() => undefined, to);
    writeFileSync(log, lines(3));
    await run([log], w);
    const jwk = readFileSync(join(dir, "witness", PRIVATE_KEY_FILE));
    const empty = join(dir, "witness-2");
    mkdirSync(empty);
    writeFileSync(join(empty, PRIVATE_KEY_FILE), jwk);
    const w2 = await startReferenceWitness({ dir: empty, name: WIT });
    closers.push(w2.close);
    appendFileSync(log, lines(1, 4));
    to.url = w2.url;
    const r = await run([log], w);
    // Another first receipt would contradict the one that is kept.
    expect(r.code).toBe(4);
    expect(r.err).toMatch(/^STOPPED: the witness no longer holds its receipt for 3 entries of this log\./);
    expect(chain(kept())).toEqual([["3", "0"]]);
    expect((await run(["check", log], w)).code).toBe(4); // its list lacks the first one
  });

  it("a witness that refuses without a reason isn't pressed, and it is never a verdict on the log", async () => {
    const w = await between(() => undefined);
    writeFileSync(log, lines(3));
    await run([log], w);
    appendFileSync(log, lines(1, 4));
    const last = kept()[0]!;
    const cases: [string, unknown, RegExp][] = [
      ["consistency_proof_invalid", last, /the witness says that this log doesn't extend the last version it signed \(consistency_proof_invalid\), without showing one that differs/],
      ["consistency_proof_required", { ...last, count: "2" }, /consistency_proof_required/], // its signature doesn't hold
      ["other_log_at_count", "junk", /other_log_at_count/],
      ["RATE_LIMITED", undefined, /too many requests/],
    ];
    for (const [error, latest, said] of cases) {
      w.refusal = { error, latest };
      w.sent.length = 0;
      const r = await run([log], w);
      expect(r.code, error).toBe(3);
      expect(r.err).toMatch(said);
      expect(w.sent).toHaveLength(1);
      expect((await run(["check", log])).code).toBe(5); // the fourth entry waits
    }
    expect(chain(stored())).toEqual([["3", "0"]]);
  });
});

describe("an older witness", () => {
  // test/witness-stub.ts speaks spec 0.5: it refuses a body with a third member and
  // treats the hash as opaque. Here it has the same key as `rw`.
  const older = async () => {
    const jwk = JSON.parse(readFileSync(join(dir, "witness", PRIVATE_KEY_FILE), "utf8")) as { d: string };
    const s = await startStubWitness({ seed: Buffer.from(jwk.d, "base64url"), name: WIT, clock: (n) => new Date(Date.parse("2026-12-22T10:00:00.000Z") + n * 1000).toISOString() });
    closers.push(s.close);
    return s;
  };
  const NOTICE = "The witness \"witness.test\" is an older one: it doesn't check that each receipt extends the one before.";

  it("still works, is never sent a proof, and what isn't covered is said", async () => {
    const stub = await older();
    const w = await between(() => undefined, stub);
    for (const n of [2, 5, 6]) {
      writeFileSync(log, lines(n));
      const r = await run([log], w);
      expect(r.code).toBe(0);
      expect(r.err).toContain(NOTICE);
    }
    expect(w.sent.map((b) => Object.keys(b))).toEqual(Array(3).fill(["checkpoint", "public_key_jwk"]));
    const c = await run(["check", log], w);
    expect(c.code).toBe(0);
    expect(c.out).toContain("One history: NOT CHECKED by the witness, which is an older one.");
    const r = await run(["receipt", log, "1"], w);
    writeFileSync(join(dir, "r.json"), r.out);
    expect((await run(["verify", join(dir, "r.json")], w)).out).toContain("One receipt can't show that no other version of this log was signed.");
    // Said once by a process that stays.
    const said: string[] = [];
    const l = await openWitnessedLog(join(dir, "code.log"), { witness: w, onNotice: (t) => said.push(t) });
    for (const x of ["a", "b", "c"]) await l.record(x, { require: true });
    await l.close();
    expect(said.filter((t) => t.startsWith(NOTICE))).toHaveLength(1);
  });

  it("goes on through an update of the witness, and through one that is taken back", async () => {
    const stub = await older();
    const to = { url: stub.url };
    const w = await between(() => undefined, to);
    writeFileSync(log, lines(2));
    await run([log], w);
    appendFileSync(log, lines(1, 3));
    await run([log], w);
    // Updated: the same rows and key.
    await rw.close();
    writeFileSync(join(dir, "witness", RECEIPTS_FILE), stub.rows.map((r) => JSON.stringify(r) + "\n").join(""));
    rw = await startReferenceWitness({ dir: join(dir, "witness") });
    closers.push(rw.close);
    to.url = rw.url;
    appendFileSync(log, lines(2, 4));
    expect(await run([log], w)).toMatchObject({ code: 0, err: "" });
    appendFileSync(log, lines(2, 6));
    await run([log], w);
    expect(chain(kept())).toEqual([["2", undefined], ["3", undefined], ["5", "3"], ["7", "5"]]);
    expect(w.sent.slice(2).map((b) => b.consistency?.from_count)).toEqual([undefined, 3, 5]);
    const c = await run(["check", log], w);
    expect(c.out).toContain("One history: each of its receipts but 2 names the one before it by its hash");
    // Taken back.
    stub.rows.push(...stored().slice(2));
    stub.rowPools.push("anon", "anon");
    to.url = stub.url;
    appendFileSync(log, lines(1, 8));
    const back = await run([log], w);
    expect(back.code).toBe(0);
    expect(back.err).toContain(NOTICE);
    expect(w.sent.slice(5).map((b) => b.consistency?.from_count)).toEqual([7, undefined]);
    expect((await run(["check", log], w)).out).toContain("One history: each of its receipts but 3 names the one before it by its hash");
  });
});

describe("what the checker says of it", () => {
  it("one line on a whole log, also without the witness, and a receipt left out in the middle shows", async () => {
    for (const n of [1, 4, 6]) {
      writeFileSync(log, lines(n));
      await run([log]);
    }
    const id = (await run(["id", log])).out.trim();
    const all = kept();
    const offline = async (rs: WitnessReceipt[]) => {
      const f = join(dir, "e.ndjson");
      const own = readFileSync(proofFileFor(log), "utf8").split("\n").filter((l) => /^{"type":"witness\.(log|reading-key)\/1"/.test(l));
      writeFileSync(f, own.join("\n") + "\n" + rs.map((r) => JSON.stringify(r) + "\n").join(""));
      return run(["check", log], opts, { id, receipts: f, offline: true });
    };
    const whole = await offline(all);
    expect(whole.code).toBe(7); // the witness was not asked
    expect(whole.out.match(/One history:/g)).toHaveLength(1);
    // The missing one is named by its exact hash, and it is no clean answer.
    for (const rs of [[all[0]!, all[2]!], [all[2]!]]) {
      const r = await offline(rs);
      expect(r.code).toBe(4);
      expect(r.out).toContain(`A RECEIPT IS MISSING: the one for entries 1 to 4, which a later one names as ${objectHash(all[1]!)}. The proof file leaves it out: ask the log's owner.`);
      expect(r.out).toContain("One history: NOT SHOWN, because a receipt is missing.");
    }
  });

  it("one line on a single receipt; a malformed value is refused", async () => {
    writeFileSync(log, lines(2));
    await run([log]);
    appendFileSync(log, lines(3, 3));
    await run([log]);
    const out: string[] = [];
    for (const n of ["1", "4"]) {
      const f = join(dir, `r${n}.json`);
      writeFileSync(f, (await run(["receipt", log, n])).out);
      out.push((await run(["verify", f], opts, { entry: log })).out);
      expect(checkActionReceipt(JSON.parse(readFileSync(f, "utf8")) as ActionReceipt, new KnownWitness(chooseWitness(opts, {})!)).extends).toBe(n === "1" ? 0 : 2);
      expect(JSON.parse((await run(["verify", f], opts, { json: true })).out)).toMatchObject({ extends: n === "1" ? 0 : 2 });
    }
    expect(out[0]).toContain("It is the first receipt the witness signed for this log, and each later one must extend it: one history, for whoever trusts the witness.");
    expect(out[1]).toContain("Before signing, the witness checked that these 5 entries extend the 2 it had signed for before: one history, for whoever trusts the witness.");
    const id = loadIdentity(stateDirFor(log));
    const jwk = JSON.parse(readFileSync(join(dir, "witness", PRIVATE_KEY_FILE), "utf8"));
        for (const v of ["", "00", "2.0", "-1", "5", "6", "x"]) {
      expect(receiptFault(await signReceipt({ ...kept()[1]!, extends_count: v }, await importWitnessKey(jwk)), id, new KnownWitness(id.witness)), v).toMatch(/what it says it extends is malformed/);
    }
  });
});
