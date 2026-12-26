// What a log's own process does with a witness that breaks the rule of one history (spec
// section 2.1), that changes its key while an answer is lost, and with lines in the proof
// file that nobody signed. Keys are made per run.

import { generateKeyPairSync } from "node:crypto";
import { appendFileSync, cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MemoryWitnessStore, createReferenceWitness, importWitnessKey, signReceipt, type Receipt } from "../src/reference-witness/core.js";
import { PRIVATE_KEY_FILE, serveHandler, startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { makeHandover } from "../src/witness-log/handover.js";
import { LogWriter, explain, openWitnessedLog, receiptFromDisk } from "../src/witness-log/log.js";
import { proofFileFor, readEvidence } from "../src/witness-log/prooffile.js";
import { checkReadingKeyLine } from "../src/witness-log/seal.js";
import { keyHash, keyHex } from "../src/witness-log/signed.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import type { WitnessReceipt } from "../src/witness.js";

const WIT = "witness.test";
type Opts = { url: string; key: string; name: string; next?: string };
let dir: string;
let log: string;
const closers: (() => unknown)[] = [];
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "ww-"));
  log = join(dir, "agent.log");
});
afterEach(async () => {
  for (const c of closers.splice(0)) await c();
  rmSync(dir, { recursive: true, force: true });
});

async function run(positional: string[], w: Opts, flags: Record<string, string | true> = {}) {
  let out = "";
  let err = "";
  const own: [string, string][] = [["witness", w.url], ["witness-key", w.key], ["witness-name", w.name], ...(w.next === undefined ? [] : [["witness-next-key", w.next] as [string, string]])];
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([...own, ...Object.entries(flags)]) }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, out, err };
}
const lines = (n: number, from = 1) => Array.from({ length: n }, (_, i) => `{"n":${from + i}}\n`).join("");
const kept = () => readEvidence(proofFileFor(log), false).receipts;

describe("a receipt that names another one before it than the one held here", () => {
  let rw: RunningWitness;
  let w: Opts;
  let lie: ((r: WitnessReceipt) => object) | null;
  let list: string;
  const given = new Map<string, WitnessReceipt>(); // the false receipt by the true one's signature
  beforeEach(async () => {
    rw = await startReferenceWitness({ dir: join(dir, "witness"), name: WIT });
    lie = null;
    given.clear();
    const key = await importWitnessKey(JSON.parse(readFileSync(join(dir, "witness", PRIVATE_KEY_FILE), "utf8")));
    const s = createServer(async (q, a) => {
      const chunks: Buffer[] = [];
      for await (const c of q) chunks.push(c as Buffer);
      const r = await fetch(rw.url + q.url, { method: q.method!, headers: { "content-type": "application/json", connection: "close" }, ...(q.method === "POST" ? { body: Buffer.concat(chunks) } : {}) });
      let body = (await r.json()) as any;
      if (lie !== null && q.method === "POST" && r.status < 300 && !given.has(body.signature)) {
        const { signature, ...rest } = body as Receipt;
        given.set(signature!, (body = await signReceipt({ ...rest, ...lie(body) } as never, key)));
      } else if (Array.isArray(body.receipts)) {
        if (list === "the same false receipt") body.receipts = body.receipts.map((x: any) => given.get(x.signature) ?? x);
        if (list === "nothing") body.receipts = body.receipts.filter((x: any) => !given.has(x.signature));
      }
      a.writeHead(r.status, { "content-type": "application/json", connection: "close" });
      a.end(JSON.stringify(body));
    });
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    closers.push(rw.close, () => (s.closeAllConnections(), s.close()));
    w = { url: `http://127.0.0.1:${(s.address() as AddressInfo).port}`, key: rw.publicKeyHex, name: WIT };
  });
  const hash = (c: string) => "sha256:" + c.repeat(32);
  const cases: [string, () => object][] = [
    ["another receipt of the same earlier count", () => ({ extends_receipt_sha256: hash("ab") })],
    ["none before it", () => ({ extends_count: "0", extends_receipt_sha256: "" })],
    ["one for a count that nobody lists", () => ({ extends_count: "4", extends_receipt_sha256: hash("cd") })],
  ];
  for (const [what, change] of cases) {
    for (const lists of ["the same false receipt", "the true one", "nothing"]) {
      it(`names ${what} and the witness lists ${lists}: the command stops, and so does every later run`, async () => {
        list = lists;
        writeFileSync(log, lines(3));
        expect((await run([log], w)).code).toBe(0);
        lie = change;
        appendFileSync(log, lines(2, 4));
        // The second run has nothing new to send: it must not call the false receipt good.
        for (let i = 0; i < 3; i++) {
          expect(await run([log], w), `run ${i + 1}`).toMatchObject({ code: 4, out: "", err: expect.stringContaining("STOPPED") });
        }
        // Another process that reads the disk gives out the good receipt, and not the refused one.
        expect(receiptFromDisk(stateDirFor(log), 3)).toMatchObject({ entry: 3 });
        expect(() => receiptFromDisk(stateDirFor(log), 5)).toThrow(/STOPPED/);
        // It is signed, and shows the witness's fault to anyone.
        expect(kept().map((r) => r["count"])).toContain("5");
      });
      if (what.startsWith("one for")) continue; // that count wouldn't be smaller than the receipt's own
      it(`names ${what} and the witness lists ${lists}: record() with require hands out nothing`, async () => {
        list = lists;
        writeFileSync(log, lines(3));
        expect((await run([log], w)).code).toBe(0);
        lie = change;
        const l = await openWitnessedLog(log, { witness: w, onNotice: () => {} });
        try {
          for (let i = 0; i < 2; i++) await expect(l.record({ pay: i }, { require: true, timeoutMs: 5_000 })).rejects.toThrow(/^STOPPED/);
          await expect(l.waitFor(4, 1_000)).rejects.toThrow(/^STOPPED/);
          expect(l.receipt(4)).toBeNull();
          expect(l.receipt(3)).toMatchObject({ entry: 3 });
        } finally {
          await l.close();
        }
      });
    }
  }

  it("a receipt that is only missing here is fetched, however far back, and the log goes on", async () => {
    list = "the true one";
    for (let i = 1; i <= 5; i++) {
      appendFileSync(log, lines(1, i));
      expect((await run([log], w)).code).toBe(0);
    }
    // The owner put back a proof file that lacks a receipt in the middle, with its keys kept.
    const file = proofFileFor(log);
    writeFileSync(file, readFileSync(file, "utf8").split("\n").filter((l) => !l.includes('"count":"2"')).join("\n"));
    expect(kept()).toHaveLength(4);
    appendFileSync(log, lines(1, 6));
    expect(await run([log], w)).toMatchObject({ code: 0, out: expect.stringContaining("WITNESSED: 6 entries") });
    expect(kept().map((r) => r["count"]).sort()).toEqual(["1", "2", "3", "4", "5", "6"]);
  });
});

describe("the witness changes its key while the answer to a log is lost", () => {
  const k1 = generateKeyPairSync("ed25519").privateKey;
  const k2 = generateKeyPairSync("ed25519").privateKey;
  const pledge = keyHash(keyHex(generateKeyPairSync("ed25519").privateKey));
  async function witness() {
    const store = new MemoryWitnessStore();
    const imp = (k: typeof k1, id: string) => importWitnessKey(k.export({ format: "jwk" }) as never, id);
    const self = { h: createReferenceWitness({ name: WIT, key: await imp(k1, "w1"), store }), lose: false, keysAsked: 0, posts: 0 };
    const served = await serveHandler(async (q) => {
      if (q.url.endsWith("/v1/witness/keys")) self.keysAsked++;
      if (q.method === "POST") self.posts++;
      const r = await self.h(q);
      if (q.method !== "POST" || !self.lose) return r;
      self.lose = false;
      return new Response("gateway", { status: 502 });
    });
    closers.push(served.close);
    const change = makeHandover({ witness: WIT, previous: null, from: { id: "w1", hex: keyHex(k1) }, toId: "w2", reason: "planned", effectiveAt: new Date().toISOString(), lastBatch: null, next: pledge }, k2, k1);
    const next = async () => void (self.h = createReferenceWitness({ name: WIT, key: await imp(k2, "w2"), store, handovers: [change] }));
    return { self, next, w: { url: served.url, key: keyHex(k1), name: WIT, next: keyHash(keyHex(k2)) } };
  }

  it("the log goes on in the same process, and asks for the change once", async () => {
    const { self, next, w } = await witness();
    const l = await openWitnessedLog(log, { witness: w, onNotice: () => {} });
    expect((await l.record(1)).receipt).not.toBeNull();
    await next();
    self.keysAsked = 0;
    self.lose = true;
    const two = l.record(2, { timeoutMs: 9_000 });
    await new Promise((r) => setTimeout(r, 300)); // while the first retry waits
    const three = l.record(3, { timeoutMs: 9_000 });
    expect([(await two).receipt?.entry, (await three).receipt?.entry]).toEqual([2, 3]);
    expect(self.keysAsked).toBe(1);
    await l.close();
    expect((await run(["check", log], w)).code).toBe(0);
  }, 30_000);

  it("a receipt under the new key that the witness lists is taken in, not put aside, by a run on the same day", async () => {
    const { self, next, w } = await witness();
    writeFileSync(log, lines(1));
    expect((await run([log], w)).code).toBe(0);
    await next();
    // The witness signs, and the process ends before it hears of it.
    appendFileSync(log, lines(1, 2));
    self.lose = true;
    const first = await LogWriter.open({ path: log, witness: w });
    expect((await first.cover()).ok).toBe(false);
    first.close();
    self.posts = 0;
    const r = await run([log], w);
    expect(r).toMatchObject({ code: 0, out: expect.stringContaining("WITNESSED: 2 entries") });
    expect(r.err).not.toContain("left aside");
    expect(self.posts).toBe(0); // the one listed is it
  }, 30_000);

  it("a receipt just signed under the replaced key isn't taken in", async () => {
    const { self, next, w } = await witness();
    const old = self.h;
    writeFileSync(log, lines(1));
    expect((await run([log], w)).code).toBe(0);
    await next();
    appendFileSync(log, lines(1, 2));
    expect((await run([log], w)).code).toBe(0); // knows of the change now
    appendFileSync(log, lines(1, 3));
    self.h = async (q) => (q.method === "POST" ? old(q) : createReferenceWitness({ name: WIT, key: await importWitnessKey(k2.export({ format: "jwk" }) as never, "w2"), store: new MemoryWitnessStore() })(q));
    const l = await LogWriter.open({ path: log, witness: w });
    try {
      expect(l.receipts).toHaveLength(2);
      expect(await l.cover()).toMatchObject({ ok: false });
      expect(l.covered).toBe(2);
    } finally {
      l.close();
    }
  }, 30_000);
});

describe("id --reading-key", () => {
  it("goes by receipts that verify, and never past what the log has", async () => {
    const rw = await startReferenceWitness({ name: WIT });
    closers.push(rw.close);
    const w = { url: rw.url, key: rw.publicKeyHex, name: WIT };
    writeFileSync(log, lines(3));
    await run([log], w);
    const [signed] = kept();
    const header = loadIdentity(stateDirFor(log)).header;
    const through = async (): Promise<number> => {
      const r = await run(["id", log], w, { "reading-key": true });
      expect(r.code).toBe(0);
      expect(r.err).toContain("For entries 1 to 3, and no others.");
      const last = checkReadingKeyLine(JSON.parse(r.out.trim().split("\n").at(-1)!), header).at(-1)!;
      return last.from + last.entries - 1;
    };
    expect(await through()).toBe(3);
    appendFileSync(log, lines(2, 4));
    const l = await LogWriter.open({ path: log, witness: w }); // they are on record, and have no receipt yet
    l.close();
    // Anybody who can write to the proof file, which is meant to go around.
    for (const o of [{ type: "witness.checkpoint/1", count: "5", signature: "x" }, { ...signed, count: "5" }, { ...signed, count: "1000000" }]) {
      appendFileSync(proofFileFor(log), JSON.stringify(o) + "\n");
      expect(await through()).toBe(3);
    }
  });
});

describe("a log that gets no more receipts under its ID", () => {
  const cases: [string, string, () => void][] = [
    ["CHANGED", "between two runs", () => writeFileSync(log, readFileSync(log, "utf8").replace('"n":3', '"n":9'))],
    ["SHORTER", "cut at its end", () => writeFileSync(log, lines(3))],
    ["FORKED", "a copy got ahead", () => {}],
  ];
  for (const [first, what, spoil] of cases) {
    it(`${first} (${what}): the owner is told the way on, and it works as printed`, async () => {
      const rw = await startReferenceWitness({ name: WIT });
      closers.push(rw.close);
      const w = { url: rw.url, key: rw.publicKeyHex, name: WIT };
      for (const n of [2, 4]) {
        appendFileSync(log, lines(2, n - 1));
        expect((await run([log], w)).code).toBe(0);
      }
      if (first === "FORKED") {
        const copy = mkdtempSync(join(tmpdir(), "ww-copy-"));
        closers.push(() => rmSync(copy, { recursive: true, force: true }));
        cpSync(dir, copy, { recursive: true });
        appendFileSync(join(copy, "agent.log"), "x\n");
        expect((await run([join(copy, "agent.log")], w)).code).toBe(0);
        appendFileSync(log, lines(1, 5));
      }
      spoil();
      const spoilt = readFileSync(log, "utf8");
      const r = await run([log], w);
      expect(r.err).toMatch(new RegExp(`^${first}: `));
      expect(r.err).toMatch(/leave the log as it is and go on in a new one that names it: .*\. Give the new ID to whoever has this one's\.\n$/);
      const [, how, old] = /chirindo witness successor (--overtaken )?(\S+) <new log>/.exec(r.err)!;
      expect(how !== undefined).toBe(first === "FORKED");
      expect(old).toBe(log);
      const next = join(dir, "agent-2.log");
      expect(await run(["successor", old!, next], w, how === undefined ? {} : { overtaken: true })).toMatchObject({ code: 5, out: expect.stringMatching(how === undefined ? /^NOT CLOSED: [^]*New log ID: / : /^"[^"]*" ended at its entry 4, [^]*New log ID: /) });
      expect(readFileSync(log, "utf8")).toBe(spoilt);
      appendFileSync(next, "goes on\n");
      expect((await run([next], w)).code).toBe(0);
    }, 20_000);
  }
});

it("never promises when an entry gets its receipt: others can use up the free limit again", () => {
  for (const r of [{ ok: false, error: "quota_exceeded" }, { ok: false, error: "witness_unavailable", limit: "all_free", waitMs: 18_000_000 }]) {
    expect(explain(r)).toContain("safe in the log, and the next receipt covers them.");
    expect(explain(r)).not.toContain("will be");
  }
});
