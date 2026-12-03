// B1 (truth fixes 2026-12-03): the purchase check's opt-in wait for the
// witness receipt of a decision's own record (checkWitnessed). Keys are made
// in memory; every witness is on loopback: the existing stub, or a small
// server of this file's own for receipts the stub cannot make on request.

import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, describe, expect, it } from "vitest";
import { createPurchaseCheck, deliverWitnessOutcome, receiptIsForRecord, witnessStatusOf, type PurchaseCheck, type WitnessStatus, type WitnessWait } from "../src/purchase/check.js";
import { readSidecar, sidecarPathFor, type WitnessReceipt } from "../src/witness.js";
import { cleanupTmpDir } from "./helpers.js";
import { AT, chainPathOf, checkDir, constraintsOf, order, signedText } from "./purchase-helpers.js";
import { signWitnessReceipt, startStubWitness, STUB_WITNESS_NAME } from "./witness-stub.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach(cleanupTmpDir));
const fresh = () => {
  const d = checkDir();
  dirs.push(d);
  return d;
};
const ref = (id: string) => order((o) => (o["merchant_order_id"] = id));
const maxUses = (n: number) => signedText((b) => (constraintsOf(b)["max_uses"] = n));
const overCap = (id: string) => order((o) => ((o["merchant_order_id"] = id), (o["total_minor"] = "99999")));

type Obj = Record<string, unknown>;

// A loopback witness of this file's own. `reply` gets the n-th POST's
// checkpoint (from 1) and answers with a status and body.
interface OwnWitness {
  url: string;
  publicKeyHex: string;
  key: KeyObject;
  posts: number;
  close: () => Promise<void>;
}
async function startOwnWitness(reply: (cp: Obj, n: number, w: OwnWitness) => { status: number; body: unknown }): Promise<OwnWitness> {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const x = (publicKey.export({ format: "jwk" }) as { x: string }).x;
  const w: OwnWitness = { url: "", publicKeyHex: Buffer.from(x, "base64url").toString("hex"), key: privateKey, posts: 0, close: async () => {} };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      w.posts++;
      const cp = (JSON.parse(Buffer.concat(chunks).toString("utf8")) as { checkpoint: Obj }).checkpoint;
      const r = reply(cp, w.posts, w);
      res.writeHead(r.status, { "content-type": "application/json" });
      res.end(JSON.stringify(r.body));
    });
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  w.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  w.close = () => new Promise<void>((ok) => server.close(() => ok()));
  return w;
}

// A receipt signed by `w` for checkpoint `cp`, with `edit` applied before signing.
function receiptFor(cp: Obj, w: OwnWitness, edit: (r: Record<string, string>) => void = () => {}): Record<string, string> {
  const r: Record<string, string> = {
    type: "witness.checkpoint/1",
    witness: STUB_WITNESS_NAME,
    received_at: "2026-11-05T12:00:00.100Z",
    kid: String(cp["kid"]),
    session_id: String(cp["session_id"]),
    count: String(cp["count"]),
    last_entry_hash: String(cp["last_entry_hash"]),
    checkpoint_ts: String(cp["ts"]),
    checkpoint_sha256: "sha256:" + "0".repeat(64),
    fork: "false",
    public_key_id: "own-witness",
  };
  edit(r);
  return signWitnessReceipt(r, w.key);
}

function waitingCheck(url: string, pinnedKey: string, timeoutMs: number): { pc: PurchaseCheck; dir: string } {
  const dir = fresh();
  const pc = createPurchaseCheck({ dir, now: () => AT, witness: { baseUrl: url, name: STUB_WITNESS_NAME, pinnedKey }, awaitWitness: { timeoutMs } });
  return { pc, dir };
}

const tick = () => new Promise<void>((r) => setTimeout(r, 50));

describe("B1 purchase check: checkWitnessed", () => {
  it("B1-01 check() is unchanged with awaitWitness off and on", async () => {
    const stub = await startStubWitness();
    try {
      const witness = { baseUrl: stub.url, name: STUB_WITNESS_NAME, pinnedKey: stub.publicKeyHex };
      const off = createPurchaseCheck({ dir: fresh(), now: () => AT, witness });
      const on = createPurchaseCheck({ dir: fresh(), now: () => AT, witness, awaitWitness: { timeoutMs: 1000 } });
      const a = off.check({ instruction: signedText(), order: ref("H-1") });
      const postsAfterOff = stub.posts;
      const b = on.check({ instruction: signedText(), order: ref("H-1") });
      const postsAfterOn = stub.posts;
      // Returned before any POST: the POST is still queued after return.
      expect([postsAfterOff, postsAfterOn]).toEqual([0, 0]);
      expect(Object.keys(b).sort()).toEqual(Object.keys(a).sort());
      expect(Object.keys(a).sort()).toEqual(["at", "card_limits", "decision", "exceeded", "instruction_sha256", "reasons", "receipt", "repeat"]);
      expect("witness" in b).toBe(false);
      // Same decision; only the record's own hash differs (another session).
      const strip = (r: typeof a) => ({ ...r, receipt: { seq: r.receipt!.seq } });
      expect(strip(b)).toEqual(strip(a));
      for (let i = 0; i < 40 && stub.posts < 2; i++) await tick();
      expect(stub.posts).toBe(2);
      await off.close();
      await on.close();
    } finally {
      await stub.close();
    }
  });

  it("B1-02 checkWitnessed is witnessed by its own record's receipt and returns it", async () => {
    const stub = await startStubWitness();
    try {
      const { pc, dir } = waitingCheck(stub.url, stub.publicKeyHex, 3000);
      const r = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(r.decision).toBe("allow");
      expect(r.witness.status).toBe("witnessed");
      if (r.witness.status !== "witnessed") throw new Error("unreachable");
      const { seq, entry_hash } = r.receipt!;
      expect(r.witness.receipt["last_entry_hash"]).toBe(entry_hash);
      expect(r.witness.receipt["count"]).toBe(String(seq + 1));
      await pc.close();
      const line = readSidecar(sidecarPathFor(chainPathOf(dir, pc.session_id))).find((l) => l.checkpoint.count === seq + 1 && l.witness_receipt !== null);
      expect(line).toBeDefined();
      expect(r.witness.receipt).toEqual(line!.witness_receipt);
    } finally {
      await stub.close();
    }
  });

  it("B1-03 checkWitnessed times out with the decision unchanged", { timeout: 20_000 }, async () => {
    const stub = await startStubWitness({ delayMs: 2500 });
    try {
      const timeoutMs = 300;
      const { pc } = waitingCheck(stub.url, stub.publicKeyHex, timeoutMs);
      const plain = createPurchaseCheck({ dir: fresh(), now: () => AT }).check({ instruction: signedText(), order: ref("H-1") });
      const t0 = Date.now();
      const r = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      const elapsed = Date.now() - t0;
      expect(r.witness).toEqual({ status: "unwitnessed", reason: "timeout" });
      expect([r.decision, r.reasons, r.exceeded]).toEqual([plain.decision, plain.reasons, plain.exceeded]);
      expect(elapsed).toBeGreaterThanOrEqual(timeoutMs - 20);
      expect(elapsed).toBeLessThan(timeoutMs + 1000);
      await pc.close();
    } finally {
      await stub.close();
    }
  });

  it("B1-04 witness error and bad signature leave the decision unchanged", { timeout: 20_000 }, async () => {
    // An error the client reports itself: nothing listens on port 9.
    const stub = await startStubWitness({ corruptSignature: true });
    try {
      const down = waitingCheck("http://127.0.0.1:9", stub.publicKeyHex, 3000);
      const e = await down.pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(e.decision).toBe("allow");
      expect(e.witness).toEqual({ status: "unwitnessed", reason: "error", code: "witness_unreachable" });
      await down.pc.close();

      const bad = waitingCheck(stub.url, stub.publicKeyHex, 3000);
      const s = await bad.pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(s.decision).toBe("allow");
      expect(s.witness).toEqual({ status: "unwitnessed", reason: "refused", code: "bad_witness_signature" });
      await bad.pc.close();
    } finally {
      await stub.close();
    }
    // A refusal from the witness: its own error code, verbatim.
    const refusing = await startStubWitness({ anonymousCap: 0 });
    try {
      const { pc } = waitingCheck(refusing.url, refusing.publicKeyHex, 3000);
      const r = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(r.decision).toBe("allow");
      expect(r.witness).toEqual({ status: "unwitnessed", reason: "refused", code: "witness_unavailable" });
      await pc.close();
    } finally {
      await refusing.close();
    }
  });

  it("B1-05 a receipt for another entry hash is a mismatch", async () => {
    const own = await startOwnWitness((cp, _n, w) => ({
      status: 201,
      body: receiptFor(cp, w, (r) => (r["last_entry_hash"] = "sha256:" + "a".repeat(64))),
    }));
    try {
      const { pc } = waitingCheck(own.url, own.publicKeyHex, 3000);
      const r = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(r.decision).toBe("allow");
      expect(r.witness).toEqual({ status: "unwitnessed", reason: "mismatch", code: "witness_receipt_mismatch" });
      expect(own.posts).toBe(1);
      await pc.close();
    } finally {
      await own.close();
    }
  });

  it("B1-06 a deny that writes a record is waited for like an allow", async () => {
    const stub = await startStubWitness();
    try {
      const { pc } = waitingCheck(stub.url, stub.publicKeyHex, 3000);
      const r = await pc.checkWitnessed({ instruction: signedText(), order: overCap("H-1") });
      expect(r.decision).toBe("deny");
      expect(r.reasons).toEqual(["limit-exceeded:max_total_minor"]);
      expect(r.receipt).not.toBeNull();
      expect(r.witness.status).toBe("witnessed");
      if (r.witness.status === "witnessed") expect(r.witness.receipt["count"]).toBe(String(r.receipt!.seq + 1));
      await pc.close();
    } finally {
      await stub.close();
    }
  });

  it("B1-07 a step-1 refusal is no-record with no wait", async () => {
    const stub = await startStubWitness({ hangPosts: true });
    try {
      const { pc } = waitingCheck(stub.url, stub.publicKeyHex, 3500);
      const t0 = Date.now();
      const r = await pc.checkWitnessed({ instruction: 42, order: order() } as never);
      expect(Date.now() - t0).toBeLessThan(1000);
      expect(r.decision).toBe("deny");
      expect(r.receipt).toBeNull();
      expect(r.witness).toEqual({ status: "no-record" });
      await tick();
      expect(stub.posts).toBe(0);
      await pc.close();
    } finally {
      await stub.close();
    }
  });

  it("B1-08 a repeat is marked as ruled", async () => {
    const stub = await startStubWitness();
    try {
      const { pc } = waitingCheck(stub.url, stub.publicKeyHex, 3000);
      const first = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(first.witness.status).toBe("witnessed");
      const again = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(again.repeat).toBe(true);
      expect(again.receipt).toEqual(first.receipt);
      expect(again.witness).toEqual({ status: "unwitnessed", reason: "repeat" });
      await pc.close();
    } finally {
      await stub.close();
    }
  });

  it("B1-09 construction errors and checkWitnessed without the option", async () => {
    const stub = await startStubWitness();
    try {
      const witness = { baseUrl: stub.url, name: STUB_WITNESS_NAME, pinnedKey: stub.publicKeyHex };
      const open = (o: Obj) => () => createPurchaseCheck({ dir: fresh(), now: () => AT, ...o } as never);
      expect(open({ awaitWitness: { timeoutMs: 1000 } })).toThrow(/awaitWitness needs a witness/);
      expect(open({ witness: { baseUrl: stub.url, name: STUB_WITNESS_NAME }, awaitWitness: { timeoutMs: 1000 } })).toThrow(/needs witness\.pinnedKey/);
      for (const t of [0, -1, 1.5, 3501, Number.NaN, "1000"]) {
        expect(open({ witness, awaitWitness: { timeoutMs: t } })).toThrow(/timeoutMs must be a positive integer of at most 3500 ms/);
      }
      expect(open({ witness, awaitWitness: null })).toThrow(/awaitWitness must be an object/);
      const ok = createPurchaseCheck({ dir: fresh(), now: () => AT, witness, awaitWitness: { timeoutMs: 3500 } });
      await ok.close();

      const plain = createPurchaseCheck({ dir: fresh(), now: () => AT });
      expect(typeof plain.checkWitnessed).toBe("function");
      await expect(plain.checkWitnessed({ instruction: signedText(), order: order() })).rejects.toThrow(/the awaitWitness option is not set/);
      await plain.close();
    } finally {
      await stub.close();
    }
  });

  it("B1-10 a later decision's receipt never marks an earlier decision witnessed", async () => {
    const own = await startOwnWitness((cp, n, w) => (n === 1 ? { status: 500, body: { error: "boom" } } : { status: 201, body: receiptFor(cp, w) }));
    try {
      const { pc } = waitingCheck(own.url, own.publicKeyHex, 3000);
      const p1 = pc.checkWitnessed({ instruction: maxUses(2), order: ref("H-1") });
      const p2 = pc.checkWitnessed({ instruction: maxUses(2), order: ref("H-2") });
      const [r1, r2] = await Promise.all([p1, p2]);
      expect([r1.decision, r2.decision]).toEqual(["allow", "allow"]);
      expect(r2.witness.status).toBe("witnessed");
      if (r2.witness.status === "witnessed") expect(r2.witness.receipt["count"]).toBe("2");
      expect(r1.witness).toEqual({ status: "unwitnessed", reason: "refused", code: "boom" });
      await pc.close();
    } finally {
      await own.close();
    }

    // Direct part: through the real path the first checkpoint's own outcome
    // always settles the first wait before the second receipt exists, so the
    // matcher itself is driven here. A later checkpoint's outcome must leave
    // the earlier wait unanswered; a "count or later" matcher fails this.
    const h0 = "sha256:" + "a".repeat(64);
    const h1 = "sha256:" + "b".repeat(64);
    const got: Record<number, WitnessStatus[]> = { 0: [], 1: [] };
    const waits = new Set<WitnessWait>();
    for (const [seq, entryHash] of [[0, h0], [1, h1]] as const) {
      const w: WitnessWait = { seq, entryHash, timer: setTimeout(() => {}, 0), finish: (s) => (got[seq]!.push(s), waits.delete(w)) };
      clearTimeout(w.timer);
      waits.add(w);
    }
    const receipt: WitnessReceipt = { count: "2", last_entry_hash: h1, fork: "false" };
    expect(receiptIsForRecord(receipt, 1, h1)).toBe(true);
    deliverWitnessOutcome(waits, { count: 2, last_entry_hash: h1 }, { receipt, error: null });
    expect(got[0]).toEqual([]);
    expect(got[1]).toEqual([{ status: "witnessed", receipt }]);
    for (const seq of [0, 1]) {
      const later: WitnessReceipt = { count: String(seq + 2), last_entry_hash: seq === 0 ? h0 : h1, fork: "false" };
      expect([seq, witnessStatusOf({ receipt: later, error: null }, seq, seq === 0 ? h0 : h1)]).toEqual([seq, { status: "unwitnessed", reason: "mismatch" }]);
    }
  });

  it("B1-11 a fork receipt is not counted as witnessed", async () => {
    const own = await startOwnWitness((cp, _n, w) => ({ status: 201, body: receiptFor(cp, w, (r) => (r["fork"] = "true")) }));
    try {
      const { pc } = waitingCheck(own.url, own.publicKeyHex, 3000);
      const r = await pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      expect(r.decision).toBe("allow");
      expect(r.witness).toEqual({ status: "unwitnessed", reason: "fork" });
      await pc.close();
    } finally {
      await own.close();
    }
  });

  it("B1-12 the count is compared as the exact string String(seq + 1)", () => {
    const h = "sha256:" + "b".repeat(64);
    const other = "sha256:" + "c".repeat(64);
    expect(receiptIsForRecord({ count: "3", last_entry_hash: h }, 2, h)).toBe(true);
    for (const count of [3, "03", "3.0", " 3", "4"]) {
      expect([count, receiptIsForRecord({ count, last_entry_hash: h }, 2, h)]).toEqual([count, false]);
    }
    expect(receiptIsForRecord({ count: "3", last_entry_hash: other }, 2, h)).toBe(false);
  });

  it("B1-13 close() settles a pending wait as closed", { timeout: 20_000 }, async () => {
    const stub = await startStubWitness({ delayMs: 2000 });
    try {
      const { pc } = waitingCheck(stub.url, stub.publicKeyHex, 3500);
      const p = pc.checkWitnessed({ instruction: signedText(), order: ref("H-1") });
      const t0 = Date.now();
      const closing = pc.close();
      const r = await p;
      expect(Date.now() - t0).toBeLessThan(1000);
      expect(r.decision).toBe("allow");
      expect(r.witness).toEqual({ status: "unwitnessed", reason: "closed" });
      await closing;
    } finally {
      await stub.close();
    }
  });
});
