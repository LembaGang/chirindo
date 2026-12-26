// `chirindo witness` and docs/spec/witness-log-1.md: a receipt for every entry of
// any log. Runs against the reference witness on loopback; keys are made per run.

import { createHash, createPrivateKey, generateKeyPairSync, sign, type JsonWebKey, type KeyObject } from "node:crypto";
import { appendFileSync, mkdirSync, utimesSync, copyFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { gzipSync } from "node:zlib";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { jcsBytes } from "../src/vendor/recorder/index.js";
import { checkFiles } from "../src/witness-log/check.js";
import { runWitnessCli, type WitnessCliIo } from "../src/witness-log/command.js";
import { EntrySplitter, LogWriter, openWitnessedLog, Pump, type Recorded } from "../src/witness-log/log.js";
import { NoReceiptError } from "../src/witness-log/index.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { readOts } from "../src/witness-log/ots.js";
import { checkActionReceipt, checkAnchor, fetchAnchor, type ActionReceipt } from "../src/witness-log/receipt.js";
import { KnownWitness } from "../src/witness-log/known.js";
import { ProofFile, proofFileFor, readEvidence } from "../src/witness-log/prooffile.js";
import { chooseWitness, loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { ProofKeeper } from "../src/witness-log/proofs.js";
import { LogTree, leafHash, nodeHash, rootFromPath, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { startStubWitness } from "./witness-stub.js";
import { hurry } from "./witness-rotation-ways.js";

const WIT = "witness.test";
let root: string;
let rw: RunningWitness;
let choice: KnownWitness;
let opts: { url: string; key: string; name: string };
let dir: string;
let log: string;

// A command waits some seconds for the lines of a program that writes on in a renamed file. Here nobody does.
const quickly = (t: () => Promise<void>) => async (): Promise<void> => {
  const calm = hurry();
  await t().finally(calm);
};
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wl-"));
  rw = await startReferenceWitness({ port: 0, dir: join(root, "witness"), name: WIT });
  const keys = (await (await fetch(`${rw.url}/v5/keys`)).json()) as { keys: { public_key: string }[] };
  opts = { url: rw.url, key: keys.keys[0]!.public_key, name: WIT };
  choice = new KnownWitness(chooseWitness(opts, {})!);
});
afterAll(async () => {
  await rw.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  dir = mkdtempSync(join(root, "t-"));
  log = join(dir, "agent.log");
});
const servers: Server[] = [];
afterEach(() => {
  for (const s of servers.splice(0)) s.close();
});

interface Ran { code: number; out: string; err: string }
async function run(positional: string[], flags: Record<string, string | true> = {}, more: { multi?: Record<string, string[]>;  stdin?: string; stopped?: Promise<void>; onOut?: (t: string) => void; witness?: typeof opts } = {}): Promise<Ran> {
  let out = "";
  let err = "";
  const io: WitnessCliIo = {
    out: (t) => { out += t; more.onOut?.(t); },
    err: (t) => void (err += t),
    stdin: () => Buffer.from(more.stdin ?? ""),
    stopped: () => more.stopped ?? new Promise(() => {}),
  };
  const w = more.witness ?? opts;
  const f = new Map<string, string | true>([["witness", w.url], ["witness-key", w.key], ["witness-name", w.name], ...Object.entries(flags)]);
  const code = await runWitnessCli({ positional, flags: f, ...(more.multi === undefined ? {} : { multi: new Map(Object.entries(more.multi)) }) }, io);
  return { code, out, err };
}
const lines = (n: number, from = 1) => Array.from({ length: n }, (_, i) => `{"n":${from + i},"amount":"${from + i}.00"}\n`).join("");
const idOf = async (p = log) => (await run(["id", p])).out.trim();
const receiptsOf = (p = log) => readEvidence(proofFileFor(p), false).receipts;

// RFC 6962 written out from its text, to check the tree against.
const sha = (...p: Buffer[]) => createHash("sha256").update(Buffer.concat(p)).digest();
function mth(d: Buffer[]): Buffer {
  if (d.length === 1) return sha(Buffer.from([0]), d[0]!);
  let k = 1;
  while (k * 2 < d.length) k *= 2;
  return sha(Buffer.from([1]), mth(d.slice(0, k)), mth(d.slice(k)));
}
function mpath(m: number, d: Buffer[]): Buffer[] {
  if (d.length === 1) return [];
  let k = 1;
  while (k * 2 < d.length) k *= 2;
  return m < k ? [...mpath(m, d.slice(0, k)), mth(d.slice(k))] : [...mpath(m - k, d.slice(k)), mth(d.slice(0, k))];
}

describe("the tree", () => {
  it("equals RFC 6962 for every root and path up to 40 entries", () => {
    const d = Array.from({ length: 40 }, (_, i) => Buffer.from(`entry ${i}`));
    const t = new LogTree();
    for (const e of d) t.add(leafHash(e));
    for (let n = 1; n <= 40; n++) {
      const r = mth(d.slice(0, n));
      expect(t.root(n)).toEqual(r);
      for (let i = 0; i < n; i++) {
        const p = t.path(i, n);
        expect(p).toEqual(mpath(i, d.slice(0, n)));
        expect(rootFromPath(leafHash(d[i]!), i, n, p)).toEqual(r);
      }
    }
  }, 60_000);
  it("refuses a path at any other place, too long, too short or altered", () => {
    const t = new LogTree();
    for (let i = 0; i < 13; i++) t.add(leafHash(Buffer.from(String(i))));
    for (let n = 2; n <= 13; n++) for (let i = 0; i < n; i++) {
      const p = t.path(i, n);
      const leaf = t.leaf(i);
      const r = t.root(n);
      const same = (x: Buffer | null) => x !== null && x.equals(r);
      for (let j = 0; j < n; j++) if (j !== i) expect(same(rootFromPath(leaf, j, n, p))).toBe(false);
      expect(same(rootFromPath(leaf, i, n, p.slice(1)))).toBe(false);
      expect(same(rootFromPath(leaf, i, n, [...p, r]))).toBe(false);
      expect(same(rootFromPath(nodeHash(leaf, leaf), i, n, p))).toBe(false);
    }
    expect(rootFromPath(t.leaf(0), 0, 0, [])).toBeNull();
    expect(rootFromPath(t.leaf(0), -1, 1, [])).toBeNull();
  });
  it("publishes a fixed vector", () => {
    const t = new LogTree();
    for (const e of ["one", "two", "three"]) t.add(leafHash(Buffer.from(e)));
    expect(tagged(t.root())).toBe(tagged(mth(["one", "two", "three"].map((x) => Buffer.from(x)))));
  });
});

describe("entries", () => {
  it("are the bytes between newlines, whatever the chunks", () => {
    const text = Buffer.from("a\r\n\n\r\nb\xffc\n d \nlast", "latin1");
    const want = ["a", "b\xffc", " d "];
    for (let cut = 1; cut <= text.length; cut++) {
      const s = new EntrySplitter();
      const got: string[] = [];
      for (let i = 0; i < text.length; i += cut) got.push(...s.push(text.subarray(i, i + cut)).map((e) => e.toString("latin1")));
      expect(got).toEqual(want);
      expect(s.unfinished.toString()).toBe("last");
    }
  });
});

describe("one receipt for the log so far", () => {
  it("witnesses, checks, and never sends the log", async () => {
    writeFileSync(log, lines(10));
    const a = await run([log]);
    expect(a.code).toBe(0);
    expect(a.out).toContain("WITNESSED: 10 entries");
    expect(a.out).toMatch(new RegExp(`--id[ =]${await idOf()} `));
    expect((await run([log])).out).toContain("ALREADY WITNESSED");
    appendFileSync(log, lines(2, 11));
    expect((await run(["check", log])).out).toMatch(/^UNCHANGED through entry 10 of 12\. 2 entries NOT COVERED: nobody outside vouches for them/);
    expect((await run([log])).out).toContain("WITNESSED: 12 entries");
    expect(receiptsOf()).toHaveLength(2);
    expect(readFileSync(join(root, "witness", "receipts.ndjson"), "utf8")).not.toContain("amount");
  });
  it("catches a change, a cut and a copy, for the owner and for an auditor with the ID and the proof file", async () => {
    writeFileSync(log, lines(10));
    await run([log]);
    const id = await idOf();
    const copy = join(dir, "copy.log");
    writeFileSync(copy, readFileSync(log, "utf8").replace('"4.00"', '"400.00"'));
    const receipts = proofFileFor(log);
    const auditor = await run(["check", copy], { id, receipts });
    expect(auditor.code).toBe(10);
    expect(auditor.out).toMatch(/^CHANGED: Something in entries 1 to 10 was changed/);
    // With the ID alone nothing can be compared, and that is no verdict on the log.
    const alone = await run(["check", copy], { id });
    expect(alone.code).toBe(6);
    expect(alone.out).toMatch(/^NOT CHECKED: this log's reading key is missing/);
    expect(alone.out).toMatch(/1 receipt, the last for entries 1 to 10/);
    expect((await run(["check", copy])).code).toBe(2);
    expect((await run(["check", log], { id })).code).toBe(0);
    copyFileSync(copy, log);
    const owner = await run(["check", log]);
    expect(owner.code).toBe(10);
    expect(owner.out).toContain("CHANGED: from entry 4 on");
    const again = await run([log]);
    expect(again.code).toBe(10);
    expect(receiptsOf()).toHaveLength(1);
    writeFileSync(log, lines(9));
    expect((await run(["check", log], { id })).code).toBe(11);
    expect((await run([log])).code).toBe(11);
  });
  it("catches an owner who starts again under a new key, with the ID handed out on day one", async () => {
    writeFileSync(log, lines(5));
    await run([log]);
    const id = await idOf();
    const receipts = join(dir, "handed-over");
    copyFileSync(proofFileFor(log), receipts);
    rmSync(stateDirFor(log), { recursive: true });
    writeFileSync(log, lines(5).replace('"2.00"', '"2000.00"'));
    // The proof file still names the old ID, so nothing is started.
    const refused = await run([log]);
    expect(refused.code).toBe(4);
    expect(refused.err).toContain(id);
    expect(refused.err).toContain("successor --lost-key");
    rmSync(proofFileFor(log));
    expect((await run([log], { id })).code).toBe(4);
    const anew = await run([log]);
    expect(anew.code).toBe(0);
    expect(anew.err).toMatch(/^NEW RECORD\. Entries 1 to 5 were written before it; nothing vouches for them so far\./);
    const own = await run(["check", log]);
    expect(own.code).toBe(0);
    expect(own.out).toMatch(/The first 5 entries were first seen on .*; earlier changes wouldn't show/);
    expect((await run(["check", log], { id })).code).toBe(6);
    expect((await run(["check", log], { id, receipts })).code).toBe(10);
  });
  it("counts a half-written line only when it is finished, and accepts a lost final newline", async () => {
    writeFileSync(log, "one\ntwo\nthr");
    expect((await run([log])).out).toContain("WITNESSED: 2 entries");
    appendFileSync(log, "ee\n");
    expect((await run([log])).out).toContain("WITNESSED: 3 entries");
    const id = await idOf();
    const cut = join(dir, "cut.log");
    writeFileSync(cut, "one\ntwo\nthree");
    const receipts = proofFileFor(log);
    expect((await run(["check", cut], { id, receipts })).out).toMatch(/^UNCHANGED: entries 1 to 3/);
    writeFileSync(cut, "one\ntwo\nthree\nforged");
    expect((await run(["check", cut], { id, receipts })).out).toMatch(/^UNCHANGED through entry 3 of 4\. 1 entry NOT COVERED/);
  });
  it("keeps the key private and out of git", async () => {
    writeFileSync(log, lines(1));
    await run([log]);
    if (process.platform !== "win32") expect(statSync(join(stateDirFor(log), "key.json")).mode & 0o077).toBe(0);
    expect(readFileSync(join(dir, ".witness", ".gitignore"), "utf8")).toBe("*\n");
  });
});

describe("a log kept in several files", () => {
  it("goes on under one ID when it was rotated while nothing watched, its tail included", quickly(async () => {
    writeFileSync(log, lines(4));
    await run([log]);
    const id = await idOf();
    appendFileSync(log, lines(1, 5)); // never seen before the rotation
    renameSync(log, log + ".1");
    writeFileSync(log, lines(2, 6));
    expect((await run([log])).out).toContain("WITNESSED: 7 entries");
    // Again, and once more: nothing is counted twice.
    expect((await run([log], { rotated: log + ".1" })).out).toContain("ALREADY WITNESSED: all 7 entries");
    expect((await run([log])).out).toContain("ALREADY WITNESSED: all 7 entries");
    expect((await run(["check", log + ".1", log], { id })).code).toBe(0);
    for (const flags of [{ id }, {}]) {
      const own = await run(["check", log], flags);
      expect(own.code).toBe(11);
      expect(own.out).toMatch(/^SHORTER: entries 6 to 7 are unchanged\. Entries 1 to 5 are not in the files you gave\./);
      expect(await run(["check", log], { ...flags, from: "6" })).toMatchObject({ code: 0, out: expect.stringMatching(/^UNCHANGED: entries 6 to 7 are what the witness saw\.\n[^]*As --from 6 asked, that doesn't count\./) });
      expect((await run(["check", log], { ...flags, from: "5" })).code).toBe(11); // entry 5 isn't here
      expect((await run(["check", log + ".1", log], { ...flags, from: "6" })).code).toBe(0);
    }
    writeFileSync(log + ".1", lines(5).replace('"1.00"', '"9.00"'));
    expect((await run(["check", log + ".1", log], { id })).code).toBe(10);
  }));
  it("asks for the older file when it can't be sure, and takes it by name", quickly(async () => {
    writeFileSync(log, lines(4));
    await run([log]);
    const id = await idOf();
    const old = join(dir, "archive-of-monday");
    renameSync(log, old);
    writeFileSync(log, lines(3, 5));
    const r = await run([log]);
    expect(r.code).toBe(2);
    expect(r.err).toContain('the log was rotated to "archive-of-monday", and this command doesn\'t know names of that form');
    // Named by hand it is refused as well: the next run couldn't tell its place. The printed command puts it right.
    expect(await run([log], { rotated: old })).toMatchObject({ code: 2, err: expect.stringContaining("doesn't know names of that form") });
    const [, from, to] = /^mv (\S+) (\S+)$/m.exec(r.err)!;
    expect([from, dirname(to!)]).toEqual([old, dir]);
    renameSync(from!, to!);
    expect((await run([log])).out).toContain("WITNESSED: 7 entries");
    expect((await run(["check", to!, log], { id })).code).toBe(0);
  }));
  it("takes a file in another folder by name, whatever it is called", quickly(async () => {
    writeFileSync(log, lines(4));
    await run([log]);
    const id = await idOf();
    const old = join(mkdtempSync(join(root, "archive-")), "of-monday");
    renameSync(log, old);
    writeFileSync(log, lines(3, 5));
    expect((await run([log])).code).not.toBe(0);
    const r = await run([log], { rotated: old });
    expect(r.out, r.err).toContain("WITNESSED: 7 entries");
    expect((await run(["check", old, log], { id })).code).toBe(0);
  }));
  it("never takes an edited log for a rotated one, also with a backup beside it", async () => {
    writeFileSync(log, lines(6));
    await run([log]);
    copyFileSync(log, log + ".1");
    writeFileSync(log, lines(6).replace('"3.00"', '"0.03"') + lines(1, 7));
    // Lines that every new file begins with look the same, so with a copy there it asks.
    const r = await run([log]);
    expect(r.code).toBe(2);
    expect(r.err).toContain('If "agent.log" was changed instead, and "agent.log.1" is a copy from before, put that copy back in its place.');
    writeFileSync(log, lines(6).replace(/^.*"5.00".*\n/m, ""));
    expect((await run([log])).code).toBe(2);
    rmSync(log + ".1");
    expect(await run([log])).toMatchObject({ code: 10, err: expect.stringContaining("CHANGED: from entry 5 on") });
  });
  it("takes in every file that came in between, or says which one is missing", quickly(async () => {
    writeFileSync(log, "service started\n");
    await run([log]);
    const id = await idOf();
    const step = (n: number) => new Promise((r) => setTimeout(r, n));
    // The new file begins with the same line, and two rotations go by unwatched.
    renameSync(log, log + ".2");
    await step(5);
    writeFileSync(log, "service started\nmonday\n");
    renameSync(log, log + ".1");
    await step(5);
    writeFileSync(log, "service started\ntuesday\n");
    const left = await run([log], { rotated: log + ".2" }, { multi: { rotated: [log + ".2"] } });
    expect(left.code).toBe(2);
    expect(left.err).toContain('"agent.log.1" came in between');
    // It doesn't guess which of several files belong to the log: it asks.
    const unsure = await run([log]);
    expect(unsure.code).toBe(2);
    expect(unsure.err).toContain(`isn't certain which files belong to it: "agent.log.2", "agent.log.1".`);
    expect(unsure.err).toContain(`--rotated ${log}.2 --rotated ${log}.1`);
    expect((await run([log], { rotated: log + ".1" }, { multi: { rotated: [log + ".2", log + ".1"] } })).out).toContain("WITNESSED: 5 entries");
    expect((await run(["check", log + ".2", log + ".1", log], { id })).code).toBe(0);
    // Seen while still empty, filled and rotated before the next look.
    renameSync(log, log + ".3x");
    renameSync(log + ".3x", log + ".0");
    await step(5);
    writeFileSync(log, "");
    expect((await run([log])).out).toContain("ALREADY WITNESSED: all 5");
    appendFileSync(log, "wednesday\n");
    renameSync(log, log + ".00");
    await step(5);
    writeFileSync(log, "thursday\n");
    expect((await run([log])).out).toContain("WITNESSED: 7 entries");
    // A gzipped older file is read too.
    writeFileSync(log + ".00.gz", gzipSync(readFileSync(log + ".00")));
    utimesSync(log + ".00.gz", new Date(), statSync(log + ".00").mtime);
    rmSync(log + ".00");
    expect((await run(["check", log + ".2", log + ".1", log + ".0", log + ".00.gz", log], { id })).code).toBe(0);
  }));
  it("rebuilds lost or damaged hashes from the log's own files, never from a changed log", quickly(async () => {
    writeFileSync(log, lines(4));
    await run([log]);
    const leaves = join(stateDirFor(log), "leaves");
    writeFileSync(leaves, Buffer.concat([readFileSync(leaves).subarray(0, 96), Buffer.alloc(32)]));
    appendFileSync(log, lines(1, 5));
    expect((await run([log])).out).toContain("WITNESSED: 5 entries");
    renameSync(log, log + ".1");
    writeFileSync(log, lines(1, 6));
    expect((await run([log])).out).toContain("WITNESSED: 6 entries");
    // The older file is found by its name, and the receipts say whether it is the one.
    rmSync(leaves);
    expect((await run([log])).out).toContain("ALREADY WITNESSED: all 6");
    const away = join(dir, "away");
    renameSync(log + ".1", away);
    rmSync(leaves);
    const r = await run([log]);
    expect(r.code).toBe(4);
    expect(r.err).toContain('leaves" is damaged');
    expect((await run([log], { rotated: away })).out).toContain("ALREADY WITNESSED: all 6");
    rmSync(leaves);
    writeFileSync(log + ".1", lines(5).replace('"1.00"', '"9.00"'));
    expect((await run([log], { rotated: log + ".1" })).code).toBe(4);
  }));
  it("a half-written last line of an older file is an entry, not something to hide in", async () => {
    writeFileSync(log, "a\nb");
    renameSync(log, log + ".1");
    writeFileSync(log, "c\n");
    copyFileSync(log + ".1", join(dir, "x"));
    writeFileSync(join(dir, "all"), "a\nc\n");
    await run([join(dir, "all")]);
    const id = await idOf(join(dir, "all"));
    expect((await run(["check", join(dir, "x"), log], { id, receipts: proofFileFor(join(dir, "all")) })).code).toBe(10);
  });
});

describe("the receipt for one entry", () => {
  it("shows its number and content, offline, and nothing else passes", async () => {
    writeFileSync(log, lines(7));
    await run([log]);
    appendFileSync(log, lines(30, 8));
    await run([log]);
    const all = lines(37).trim().split("\n");
    const docs: ActionReceipt[] = [];
    for (const n of [1, 7, 8, 20, 37]) {
      const r = await run(["receipt", log, String(n)]);
      expect(r.code).toBe(0);
      const doc = JSON.parse(r.out) as ActionReceipt;
      docs.push(doc);
      expect(Number(doc.witness_receipt["count"])).toBe(n <= 7 ? 7 : 37);
      expect(checkActionReceipt(doc, choice, Buffer.from(all[n - 1]!))).toMatchObject({ entry: n, entryChecked: true });
      expect(() => checkActionReceipt(doc, choice, Buffer.from(all[n % 37]!))).toThrow(/not the one/);
      expect(checkActionReceipt(doc, choice)).toMatchObject({ entry_text: all[n - 1]!, entryChecked: true });
    }
    const doc = docs[3]!;
    const bad = (change: (d: ActionReceipt) => void): string => {
      const d = structuredClone(doc);
      change(d);
      try {
        checkActionReceipt(d, choice);
        return "accepted";
      } catch (e) {
        return (e as Error).message;
      }
    };
    expect(bad((d) => (d.entry = 21))).toMatch(/does not lead/);
    expect(bad((d) => (d.entry = 0))).toMatch(/outside/);
    expect(bad((d) => (d.entry = 38))).toMatch(/outside/);
    expect(bad((d) => (d.entry = 20.5))).toMatch(/outside/);
    expect(bad((d) => (d.leaf_hash = docs[2]!.leaf_hash))).toMatch(/does not lead/);
    expect(bad((d) => (d.entry_text = d.entry_text!.replace("20.00", "2.00")))).toMatch(/entry in it is not the one/);
    expect(bad((d) => (d.salt = docs[2]!.salt!))).toMatch(/entry in it is not the one/);
    expect(bad((d) => (d.salt = "zz"))).toMatch(/salt is malformed/);
    expect(bad((d) => d.path.pop())).toMatch(/does not lead/);
    expect(bad((d) => (d.path[0] = "sha256:zz"))).toMatch(/malformed/);
    expect(bad((d) => (d.log_id = d.log_id.replace("wl1-", "log-")))).toMatch(/malformed/);
    expect(bad((d) => (d.log_id = d.log_id.slice(0, -1) + (d.log_id.endsWith("0") ? "4" : "0")))).toMatch(/another log/);
    expect(bad((d) => (d.witness_receipt["received_at"] = "2020-01-01T00:00:00.000Z"))).toMatch(/signature/);
    expect(bad((d) => (d.witness_receipt["count"] = "38"))).toMatch(/signature/);
    expect(() => checkActionReceipt(doc, new KnownWitness({ ...chooseWitness(opts, {})!, name: "other" }))).toThrow(/another witness/);
    const { publicKey } = generateKeyPairSync("ed25519");
    const hex = Buffer.from((publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex");
    expect(() => checkActionReceipt(doc, new KnownWitness(chooseWitness({ ...opts, key: hex }, {})!))).toThrow(/signature/);
  });
  it("is not accepted for a receipt made under another rule", async () => {
    writeFileSync(log, lines(1));
    await run([log]);
    const doc = JSON.parse((await run(["receipt", log, "1"])).out) as ActionReceipt;
    const d = structuredClone(doc);
    d.witness_receipt["session_id"] = "some-chain";
    expect(() => checkActionReceipt(d, choice)).toThrow();
  });
  it("holds the entry; without it, says that nothing was compared", async () => {
    writeFileSync(log, lines(3));
    await run([log]);
    const f = join(dir, "r.json");
    expect((await run(["receipt", log, "2"], { out: f })).code).toBe(0);
    const alone = await run(["verify", f]);
    expect(alone.code).toBe(0);
    expect(alone.out).toContain("VALID: this entry was number 2");
    expect(alone.out).toContain(`The entry, in its writer's words: '${lines(1, 2).trim()}'`);
    expect((await run(["verify", f], { offline: true })).code).toBe(7);
    // An earlier receipt of this log is replaced, anything else is left alone.
    const sealed = await run(["receipt", log, "2"], { out: f, sealed: true });
    expect(sealed.code).toBe(0);
    expect(readFileSync(f, "utf8")).not.toMatch(/salt|entry_text|amount/);
    const shut = await run(["verify", f]);
    expect(shut.code).toBe(5);
    expect(shut.out).toMatch(/^SEALED: the entry could not be compared/);
    expect((await run(["verify", f], { entry: lines(1, 2).trim() })).out).toMatch(/^SEALED/);
    expect((await run(["receipt", log, "2"], { out: f })).code).toBe(0);
    const mine = join(dir, "mine.json");
    writeFileSync(mine, "{}");
    expect((await run(["receipt", log, "2"], { out: mine })).code).toBe(2);
    expect(readFileSync(mine, "utf8")).toBe("{}");
    const e = join(dir, "e");
    writeFileSync(e, lines(1, 2));
    expect((await run(["verify", f], { entry: e })).out).toContain("VALID: this entry was number 2");
    writeFileSync(e, lines(1, 3));
    const wrong = await run(["verify", f], { entry: e });
    expect(wrong).toMatchObject({ code: 4 });
    expect(wrong.err).toContain("NOT VALID");
    // No block within 48 hours is normal.
    const btc = await run(["verify", f], { bitcoin: true });
    expect(btc.code).toBe(0);
    expect(btc.out).toContain("nothing to compare yet");
    expect((await run(["verify", f], { entry: log })).out).toContain("VALID: this entry was number 2");
    expect((await run(["verify", f], { entry: lines(1, 2).trim() })).out).toContain("VALID: this entry was number 2");
    writeFileSync(e, lines(3, 7));
    expect((await run(["verify", f], { entry: e })).out).toContain("NOT FOUND");
    expect((await run(["receipt", log, "4"])).code).toBe(2);
  });
});

describe("recording from code", () => {
  it("gives every action its own receipt, with concurrent calls sharing requests", async () => {
    const l = await openWitnessedLog(log, { witness: opts });
    const got = await Promise.all(Array.from({ length: 25 }, (_, i) => l.record({ refund: `R-${i}` })));
    expect(got.map((g) => g.entry)).toEqual(Array.from({ length: 25 }, (_, i) => i + 1));
    for (const g of got) expect(checkActionReceipt(g.receipt, choice, Buffer.from(g.line))).toMatchObject({ entry: g.entry });
    await l.close();
    expect(receiptsOf().length).toBeLessThan(6);
    expect((await run(["check", log])).code).toBe(0);
    const f = join(dir, "rec.json");
    writeFileSync(f, JSON.stringify(got[4]));
    expect((await run(["verify", f])).out).toContain("VALID: this entry was number 5");
  });
  it("works beside another program that writes to the same file, even in the middle of a line", async () => {
    const l = await openWitnessedLog(log, { witness: opts });
    await l.record("a");
    appendFileSync(log, "other\nhalf");
    setTimeout(() => appendFileSync(log, " a line\n"), 300);
    const r = await l.record("b");
    expect(r.entry).toBe(4);
    expect(readFileSync(log, "utf8").split("\n").slice(1, 3)).toEqual(["other", "half a line"]);
    expect(checkActionReceipt(r.receipt, choice, Buffer.from(r.line)).entry).toBe(4);
    await l.close();
  });
  it("keeps the entry and says so when no receipt comes; `require` refuses instead", async () => {
    const down = { url: "http://127.0.0.1:9", key: opts.key, name: WIT };
    const l = await openWitnessedLog(log, { witness: down });
    const r = await l.record("x", { timeoutMs: 200 });
    expect(r).toMatchObject({ entry: 1, receipt: null });
    expect(r.why).toContain('at "http://127.0.0.1:9" could not be reached');
    await expect(l.record("y", { require: true, timeoutMs: 200 })).rejects.toMatchObject({ name: "NoReceiptError", recorded: { entry: 2, receipt: null } });
    await l.close();
    expect(readFileSync(log, "utf8").trim().split("\n")).toHaveLength(2);
  });
  it("closes in the time it was given, also when the witness takes the call and never answers", async () => {
    const silent = createServer(() => {});
    await new Promise<void>((r) => silent.listen(0, "127.0.0.1", () => r()));
    servers.push(silent);
    writeFileSync(log, "x\n");
    const w = await LogWriter.open({ path: log, witness: { ...opts, url: `http://127.0.0.1:${(silent.address() as AddressInfo).port}` } });
    const from = Date.now();
    expect(await new Pump(w).close(300)).toBe(false);
    expect(Date.now() - from).toBeLessThan(3000);
    w.close();
  });
  it("covers what a stopped process left behind", async () => {
    const l = await openWitnessedLog(log, { witness: opts });
    await l.record("x");
    await l.close();
    appendFileSync(log, "left behind\n");
    const again = await openWitnessedLog(log, { witness: opts });
    const r = await again.record("y");
    expect(r.entry).toBe(3);
    expect(again.receipt(2)).not.toBeNull();
    await again.close();
  });
  it("several processes may use one log; one takes over when another ends", async () => {
    const a = await openWitnessedLog(log, { witness: opts });
    const b = await openWitnessedLog(log, { witness: opts });
    expect(b.logId).toBe(a.logId);
    const got = await Promise.all([a.record("a1"), b.record("b1"), a.record("a2"), b.record("b2"), run(["record", log, "shell"])]);
    expect((got[4] as Ran).code).toBe(0);
    for (const g of got.slice(0, 4) as Recorded[]) expect(checkActionReceipt(g.receipt, choice, Buffer.from(g.line)).entry).toBe(g.entry);
    await a.close();
    expect((await b.record("b3", { require: true })).entry).toBe(6);
    await b.close();
    expect((await run(["check", log])).out).toContain("entries 1 to 6");
  });
  it("takes over the lock of a process that is gone, also one that had this process's number", async () => {
    writeFileSync(log, "x\n");
    await run([log]);
    const lock = join(stateDirFor(log), "lock");
    const old = new Date(Date.now() - 60_000);
    for (const held of ["999999999 gone", `${process.pid} an-earlier-process-with-this-number`, "7 t another-container 5", ""]) {
      writeFileSync(lock, held);
      utimesSync(lock, old, old);
      const w = await LogWriter.open({ path: log, witness: opts, lockWaitMs: 100 });
      await expect(LogWriter.open({ path: log, witness: opts, lockWaitMs: 60 })).rejects.toThrow(/Another process/);
      w.close();
    }
    writeFileSync(lock, "7 t another-container 5"); // touched just now: still alive there
    await expect(LogWriter.open({ path: log, witness: opts, lockWaitMs: 60 })).rejects.toThrow(/Another process/);
    rmSync(lock);
    expect(readdirSync(stateDirFor(log)).filter((f) => f.startsWith("lock"))).toEqual([]);
  });
  it("paces itself: after the burst nobody waits in vain, and one request covers everything", async () => {
    const l = await openWitnessedLog(log, { witness: opts, burst: 2, refillSeconds: 4 });
    const t0 = Date.now();
    expect((await l.record("e1")).receipt).not.toBeNull();
    expect((await l.record("e2")).receipt).not.toBeNull();
    const third = await l.record("e3", { timeoutMs: 500 });
    expect(third).toMatchObject({ entry: 3, receipt: null });
    expect(third.why).toContain("many receipts");
    expect(Date.now() - t0).toBeLessThan(3000);
    await expect(l.record("e4", { require: true, timeoutMs: 500 })).rejects.toThrow(/many receipts/);
    const fifth = await l.record("e5", { timeoutMs: 9000 });
    expect(fifth.receipt).not.toBeNull();
    expect(l.receipt(3)!.witness_receipt).toEqual(fifth.receipt!.witness_receipt);
    // The pace is kept on disk, so another process can't start afresh.
    await l.close();
    expect(receiptsOf()).toHaveLength(3);
  }, 20_000);
  it("whoever can wait for the next turn gets the receipt, and isn't told no", async () => {
    await (await openWitnessedLog(log, { witness: opts, burst: 1, refillSeconds: 60 })).close();
    writeFileSync(join(stateDirFor(log), "pace.json"), JSON.stringify({ turns: 0, at: Date.now() - 59_000 }) + "\n");
    const l = await openWitnessedLog(log, { witness: opts, burst: 1, refillSeconds: 60 });
    const [soon, later] = await Promise.all([l.record("a", { timeoutMs: 200 }), l.record("b", { timeoutMs: 8_000 })]);
    expect(soon.receipt).toBeNull();
    expect(later.receipt).not.toBeNull();
    await l.close();
  }, 20_000);
  it("--follow says when entries wait because the log is busy", async () => {
    writeFileSync(log, lines(1));
    await run([log]);
    writeFileSync(join(stateDirFor(log), "pace.json"), JSON.stringify({ turns: 0, at: Date.now() }) + "\n");
    appendFileSync(log, lines(3, 2));
    let stop = () => {};
    let seen = "";
    const f = run([log], { follow: true }, { stopped: new Promise<void>((r) => (stop = r)), onOut: (t) => void (seen += t) });
    for (let i = 0; i < 50 && !seen.includes("this log is busy"); i++) await new Promise((r) => setTimeout(r, 100));
    stop();
    expect((await f).code).toBe(5);
    expect(seen).toMatch(/entries 2 to 4 wait for a receipt: this log is busy\. The next one goes in 1\d\d s and covers everything written until then\./);
    expect(seen.match(/this log is busy/g)).toHaveLength(1);
  }, 20_000);
  it("is back as soon as the witness is", async () => {
    let up = false;
    const w = await front(() => (up ? undefined : { status: 502, body: {} }));
    const l = await openWitnessedLog(log, { witness: w });
    const t0 = Date.now();
    await expect(l.record("x", { require: true })).rejects.toThrow(/no outside receipt/);
    expect(Date.now() - t0).toBeLessThan(3000); // told soon, not after the full wait
    up = true;
    await new Promise((r) => setTimeout(r, 3100));
    // The entry already recorded gets its receipt without being recorded again.
    expect((await l.waitFor(1, 1000))!.entry).toBe(1);
    expect((await l.record("y", { require: true, timeoutMs: 1000 })).entry).toBe(2);
    // The outage used up nothing of the pace.
    expect(JSON.parse(readFileSync(join(stateDirFor(log), "pace.json"), "utf8")).turns).toBe(38);
    await l.close();
  }, 15_000);
  it("stops for good when the log is changed under it or its ID is used elsewhere", async () => {
    const l = await openWitnessedLog(log, { witness: opts, onNotice: () => {} });
    for (const x of ["a", "b", "c"]) await l.record(x);
    writeFileSync(log, readFileSync(log, "utf8").replace('"b"', '"B"'));
    await expect(l.record("d")).rejects.toThrow(/CHANGED: from entry 2/);
    await expect(l.record("e")).rejects.toThrow(/CHANGED/);
    // Another process is told the same at once, and the entries are in the log anyway.
    const f = await run(["record", log, "f"]);
    expect(f.code).toBe(10);
    expect(readFileSync(log, "utf8").match(/"action":"[def]"/g)).toHaveLength(3);
    await l.close();

    const secret = createHash("sha256").update("fork").digest("hex");
    mkdirSync(join(dir, "1"));
    mkdirSync(join(dir, "2"));
    const one = await openWitnessedLog(join(dir, "1", "log"), { witness: opts, secret });
    const two = await openWitnessedLog(join(dir, "2", "log"), { witness: opts, secret });
    await one.record("one");
    // A second process on the second copy gets no receipt for it either.
    const beside = await openWitnessedLog(join(dir, "2", "log"), { witness: opts, secret });
    await Promise.all([expect(two.record("two")).rejects.toThrow(/NOTHING SENT.*--log-name/), expect(beside.record("beside", { require: true })).rejects.toThrow(/NOTHING SENT/)]);
    await beside.close();
    await one.close();
    await two.close();
  });
  it("with an older witness, a copy that got ahead stops the other one too, and a receipt marked as a fork is never handed out", async () => {
    // One that treats the hash as opaque and signs a second record with fork "true". A
    // newer one refuses it: test/witness-log-history.test.ts.
    const old = await startStubWitness({ name: WIT, clock: () => new Date().toISOString() });
    const opts = { url: old.url, key: old.publicKeyHex, name: WIT };
    const runOld = (p: string[], f: Record<string, string> = {}) => run(p, f, { witness: opts });
    const secret = createHash("sha256").update("fork 2").digest("hex");
    mkdirSync(join(dir, "1"));
    mkdirSync(join(dir, "2"));
    const at = (n: string) => join(dir, n, "log");
    let hide = true;
    // Until told otherwise the witness's list is empty, so each copy thinks it is alone.
    const w = await front((p, _s, b) => (hide && p.startsWith("/v1/witness/checkpoints?") ? { status: 200, body: { ...b, receipts: [], next_after: undefined } } : undefined), old, opts);
    const one = await openWitnessedLog(at("1"), { witness: w, secret });
    const two = await openWitnessedLog(at("2"), { witness: w, secret });
    await one.record("one");
    await expect(two.record("two", { require: true })).rejects.toThrow(/FORKED/);
    await two.close();
    expect(readFileSync(proofFileFor(at("2")), "utf8")).toContain('"fork":"true"');
    expect((await runOld(["check", at("2")], { id: two.logId })).out).toContain("forked");
    const r = await run(["receipt", at("2"), "1"], {}, { witness: w }); // under the address that this copy knows
    expect(r).toMatchObject({ code: 10, out: "" });
    await one.close();
    hide = false;
    const again = await openWitnessedLog(at("1"), { witness: w, secret });
    await expect(again.record("one more")).rejects.toThrow(/FORKED/);
    await again.close();
    await old.close();
  });
  it("writes the entry also when the file was rotated away and nobody made a new one", quickly(async () => {
    const l = await openWitnessedLog(log, { witness: opts, onNotice: () => {} });
    await l.record("a");
    renameSync(log, log + ".1");
    expect((await l.record("b")).entry).toBe(2);
    await l.close();
    renameSync(log, log + ".2");
    utimesSync(log + ".2", new Date(), new Date());
    expect((await run(["record", log, "c"])).code).toBe(0);
    expect(statSync(log).mode & 0o077).toBe(0);
    expect((await run(["check", log + ".1", log + ".2", log], { id: l.logId })).code).toBe(0);
  }));
  it("shows which agent's record is missing from several", async () => {
    // Each agent has its own log and ID. Whoever holds the IDs sees from the witness
    // alone how far each record went and when, so a withheld one doesn't go unnoticed.
    const ids: string[] = [];
    for (const who of ["planner", "refunds"]) {
      const l = await openWitnessedLog(join(dir, who), { witness: opts });
      for (const x of ["one", "two", "three"]) await l.record({ who, x });
      await l.close();
      ids.push(l.logId);
    }
    writeFileSync(join(dir, "refunds"), readFileSync(join(dir, "refunds"), "utf8").replace(/^.*"two".*\n/m, ""));
    expect((await run(["check", join(dir, "planner")], { id: ids[0]! })).code).toBe(0);
    const cut = await run(["check", join(dir, "refunds")], { id: ids[1]! });
    expect(cut.out).toContain("SHORTER: the witness signed for 3 entries, the last on");
    writeFileSync(join(dir, "none"), "");
    expect((await run(["check", join(dir, "none")], { id: ids[1]!, receipts: join(dir, "refunds.witness") })).out).toContain("SHORTER: the witness signed for 3 entries");
    expect((await run(["check", join(dir, "none")], { id: ids[1]! })).out).toContain("3 receipts, the last for entries 1 to 3");
  });
  it("keeps JSON as it was given", async () => {
    const r = JSON.parse((await run(["record", log, '{"order":12345678901234567890,\n "amount":49.00}'])).out) as Recorded;
    expect(r.line).toContain('"action":{"order":12345678901234567890,  "amount":49.00}');
    expect((await run(["record", log, '{"a":1,"a":2}'])).code).toBe(2);
    expect((await run(["record", log, "{refund: 1}"])).code).toBe(2);
    expect(JSON.parse((await run(["record", log, "plain words"])).out).line).toContain('"action":"plain words"');
    // What is printed holds no control or direction marks and still says the same.
    const rtl = await run(["record", log, '{"customer":"\u200fשלום"}']);
    expect(rtl.out).not.toContain("\u200f");
    const f = join(dir, "rtl.json");
    writeFileSync(f, rtl.out);
    expect((await run(["verify", f])).out).toContain("VALID: this entry was number");
  });
  it("record on the command line exits 0 only with a receipt", async () => {
    const ok = await run(["record", log, '{"refund":"R-1"}']);
    expect(ok.code).toBe(0);
    expect(JSON.parse(ok.out)).toMatchObject({ entry: 1, receipt: { type: "witness.action/1" } });
    const other = join(dir, "down.log");
    const no = await run(["record", other, "text"], {}, { witness: { url: "http://127.0.0.1:9", key: opts.key, name: WIT } });
    expect(no.code).toBe(5);
    expect(JSON.parse(no.out).receipt).toBeNull();
    expect(readFileSync(other, "utf8")).toContain('"action":"text"');
  });
});

describe("a log whose folder is lost", () => {
  const secret = createHash("sha256").update("test only").digest("hex");
  it("goes on with the same ID and receipts after its folder is lost", async () => {
    const l = await openWitnessedLog(log, { witness: opts, secret });
    const first = await l.record("a");
    await l.close();
    rmSync(stateDirFor(log), { recursive: true });
    const m = await openWitnessedLog(log, { witness: opts, secret });
    expect(m.logId).toBe(l.logId);
    expect((await m.record("b")).entry).toBe(2); // asks the witness first
    expect(m.receipt(1)!.witness_receipt).toEqual(first.receipt!.witness_receipt);
    await m.close();
    // A changed log is still caught, though nothing was kept here.
    rmSync(stateDirFor(log), { recursive: true });
    writeFileSync(log, readFileSync(log, "utf8").replace('"a"', '"A"'));
    await expect(openWitnessedLog(log, { witness: opts, secret, onNotice: () => {} })).rejects.toThrow(/CHANGED/);
    rmSync(stateDirFor(log), { recursive: true });
    rmSync(proofFileFor(log));
    const n = await openWitnessedLog(log, { witness: opts, secret, onNotice: () => {} });
    await expect(n.record("c")).rejects.toThrow(/NOTHING SENT.*this file doesn't go on from them/);
    await n.close();
  });
  it("asks the witness before its first receipt whether the log exists, and never swaps a key", async () => {
    const secret = createHash("sha256").update("another log").digest("hex");
    const gone = await openWitnessedLog(log, { witness: opts, secret });
    await gone.record("a");
    await gone.close();
    rmSync(stateDirFor(log), { recursive: true });
    rmSync(proofFileFor(log));
    writeFileSync(log, "something else\n");
    let up = false;
    const w = await front(() => (up ? undefined : { status: 502, body: {} }));
    const l0 = await openWitnessedLog(log, { witness: w, secret });
    expect((await l0.record("b", { timeoutMs: 1500 })).receipt).toBeNull();
    up = true;
    await new Promise((r) => setTimeout(r, 3100));
    await expect(l0.record("c")).rejects.toThrow(/NOTHING SENT.*--log-name/);
    await l0.close();
    // With a name of its own it is another log, also after that try.
    const named = await openWitnessedLog(log, { witness: opts, secret, name: "second", onNotice: () => {} });
    expect(named.logId).not.toBe(l0.logId);
    expect((await named.record("d")).receipt).not.toBeNull();
    await named.close();
    const again = await openWitnessedLog(log, { witness: opts, secret, onNotice: () => {} });
    expect(again.logId).toBe(named.logId);
    await again.close();
    await expect(openWitnessedLog(log, { witness: opts, secret, name: "third" })).rejects.toThrow(/began under the name "second"/);
    rmSync(stateDirFor(log), { recursive: true });
    rmSync(proofFileFor(log));
    await expect(openWitnessedLog(log, { witness: opts, secret: "short" })).rejects.toThrow(/64 hex characters/);
    const l = await openWitnessedLog(log, { witness: opts });
    await l.close();
    await expect(openWitnessedLog(log, { witness: opts, secret })).rejects.toThrow(/was not made from/);
    const other = await openWitnessedLog(join(dir, "other.log"), { witness: opts, secret });
    const third = await openWitnessedLog(join(dir, "third.log"), { witness: opts, secret });
    expect(other.logId).not.toBe(third.logId);
    await other.close();
    await third.close();
  }, 30_000);
});

describe("following a log", () => {
  it("gives entries receipts as they are written and carries on through a rotation", async () => {
    let stop!: () => void;
    const stopped = new Promise<void>((r) => (stop = r));
    let seen = "";
    const until = async (re: RegExp, ms = 5000) => {
      for (let i = 0; i < ms / 25 && !re.test(seen); i++) await new Promise((r) => setTimeout(r, 25));
      expect(seen).toMatch(re);
    };
    const f = run([log], { follow: true }, { stopped, onOut: (t) => void (seen += t) });
    await until(/Watching/);
    appendFileSync(log, "a\nb\n");
    await until(/(entries 1 to 2|entry 2): receipt/);
    // Another command can read receipts while this one runs.
    expect((await run(["receipt", log, "1"])).code).toBe(0);
    renameSync(log, log + ".1");
    writeFileSync(log, "c\n");
    await new Promise((r) => setTimeout(r, 1000));
    appendFileSync(log + ".1", "late\n"); // the program hadn't reopened its log yet
    await until(/goes on from entry 4[\s\S]*(entry 4|to 4): receipt/, 8000);
    copyFileSync(log, log + ".0"); // copytruncate
    writeFileSync(log, "");
    await until(/goes on from entry 5/);
    appendFileSync(log, "d\n");
    stop();
    expect((await f).code).toBe(0);
    const id = await idOf();
    writeFileSync(join(dir, "2"), "c\n");
    expect((await run(["check", log + ".1", join(dir, "2"), log], { id })).out).toContain("entries 1 to 5");
  }, 20_000);
  it("notices an edit, a cut and an emptied file that has grown again", async () => {
    for (const [change, code, says] of [
      [() => { writeFileSync(log + "~", "1\nX\n3\n4\n"); renameSync(log + "~", log); }, 10, /from entry 2/],
      [() => { writeFileSync(log + "~", "1\n2\n"); renameSync(log + "~", log); }, 11, /2 are left/],
      [() => writeFileSync(log, "1\nX\n3\n"), 10, /from entry 2/],
      [() => writeFileSync(log, "9\nX\nY\nZ\n"), 10, /from entry 1/], // mostly rewritten, no older file anywhere
      [() => writeFileSync(log, ""), 11, /0 are left/],
    ] as [() => void, number, RegExp][]) {
      rmSync(stateDirFor(log), { recursive: true, force: true });
      rmSync(proofFileFor(log), { force: true });
      writeFileSync(log, "1\n2\n3\n");
      let seen = "";
      const f = run([log], { follow: true }, { onOut: (t) => void (seen += t) });
      for (let i = 0; i < 200 && !/to 3: receipt/.test(seen); i++) await new Promise((r) => setTimeout(r, 25));
      change();
      const r = await f;
      expect(r.code).toBe(code);
      expect(r.err).toMatch(says);
      expect(receiptsOf()).toHaveLength(1);
    }
    const w = await LogWriter.open({ path: log + "2", witness: opts }).catch(() => null);
    expect(w).toBeNull(); // no such file
    writeFileSync(log + "2", "aaaa\nbbbb\n");
    const g = await LogWriter.open({ path: log + "2", witness: opts });
    copyFileSync(log + "2", log + "2.1");
    writeFileSync(log + "2", "cccc\ndddd\neeee\n"); // emptied and past its old length at once
    g.readNew();
    expect(g.tree.size).toBe(5);
    g.close();
  }, 30_000);
});

// A witness that lies, in front of the real one.
async function front(change: (path: string, status: number, body: any) => { status: number; body: unknown } | undefined, behind: { url: string } = rw, as: typeof opts = opts): Promise<typeof opts> {
  const s = createServer((q, a) => {
    const chunks: Buffer[] = [];
    q.on("data", (c) => chunks.push(c));
    q.on("end", async () => {
      const r = await fetch(behind.url + q.url, { method: q.method!, headers: { "content-type": "application/json" }, ...(q.method === "POST" ? { body: Buffer.concat(chunks) } : {}) });
      const body: unknown = await r.json();
      const c = change(q.url!, r.status, body) ?? { status: r.status, body };
      a.writeHead(c.status, { "content-type": "application/json" });
      a.end(JSON.stringify(c.body));
    });
  });
  servers.push(s);
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  return { ...as, url: `http://127.0.0.1:${(s.address() as AddressInfo).port}` };
}

describe("a witness that can't be trusted or reached", () => {
  it("another witness needs its key", async () => {
    expect(() => chooseWitness({ url: "https://w.example" }, {})).toThrow(/public key/);
    expect(chooseWitness({}, {})).toBeUndefined();
  });
  it("a receipt it withholds is reported when the owner's file is given", async () => {
    writeFileSync(log, lines(3));
    await run([log]);
    appendFileSync(log, lines(1, 4));
    await run([log]);
    const id = await idOf();
    const w = await front((p, _s, b) => (p.startsWith("/v1/witness/checkpoints?") ? { status: 200, body: { ...b, receipts: b.receipts.slice(0, 1) } } : undefined));
    const kept = readFileSync(proofFileFor(log), "utf8").trim().split("\n");
    // Whoever has only what covers the first receipt can't see it.
    const older = join(dir, "older");
    writeFileSync(older, kept.slice(0, 3).join("\n") + "\n");
    expect((await run(["check", log], { id, receipts: older }, { witness: w })).code).toBe(5);
    const r = await run(["check", log], { id }, { witness: w });
    expect(r).toMatchObject({ code: 4 });
    expect(r.out).toContain("leaves out 1 receipt");
  });
  it("altered receipts, errors and silence never read as a verdict on the log", async () => {
    writeFileSync(log, lines(3));
    await run([log]);
    const id = await idOf();
    const altered = await front((_p, s, b) => ({ status: s, body: { ...b, receipts: b.receipts?.map((r: WitnessReceipt) => ({ ...r, count: "2" })) } }));
    const odd = await run(["check", log], { id }, { witness: altered });
    expect(odd.code).toBe(4);
    expect(odd.out).toMatch(/^NOT CHECKED: the witness's own list leaves out 1 receipt[\s\S]*\nApart from that: NOT CHECKED: a receipt can't be used: one from the witness for entries 1 to 2: its signature does not verify.\nApart from that: UNCHANGED/);
    const broken = await front(() => ({ status: 503, body: { error: "witness_unavailable" } }));
    expect((await run(["check", log], { id }, { witness: broken })).code).toBe(3);
    const empty = await front((_p, _s, b) => ({ status: 200, body: { ...b, receipts: [] } }));
    expect((await run(["check", log], { id }, { witness: empty })).code).toBe(4); // the owner holds one that it leaves out
    rmSync(proofFileFor(log));
    expect((await run(["check", log], { id }, { witness: empty })).code).toBe(2);
  }, 15_000);
});

// ---------------------------------------------------------------------------
// Bitcoin (spec section 4)
// ---------------------------------------------------------------------------

const varint = (n: number) => { const o: number[] = []; do { let b = n & 127; n = Math.floor(n / 128); if (n) b |= 128; o.push(b); } while (n); return Buffer.from(o); };
const vb = (b: Buffer) => Buffer.concat([varint(b.length), b]);
const MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const PEND = Buffer.concat([Buffer.from([0]), Buffer.from("83dfe30d2ef90c8e", "hex"), vb(vb(Buffer.from("https://cal.example")))]);
function otsFor(digest: Buffer, height?: number): { file: Buffer; merkle: string } {
  const nonce = Buffer.from("0011", "hex");
  const m = sha(Buffer.concat([digest, nonce]));
  const claim = height === undefined ? PEND : Buffer.concat([Buffer.from([0xff]), PEND, Buffer.from([0]), Buffer.from("0588960d73d71901", "hex"), vb(varint(height))]);
  return { file: Buffer.concat([MAGIC, varint(1), Buffer.from([8]), digest, Buffer.from([0xf0]), vb(nonce), Buffer.from([8]), claim]), merkle: Buffer.from(m).reverse().toString("hex") };
}
function witnessKey(): KeyObject {
  return generateKeyPairSync("ed25519").privateKey;
}
const signed = (o: Record<string, string>, k: KeyObject) => ({ ...o, signature: sign(null, jcsBytes(o), k).toString("hex") });

// The proof of "Hello World!\n" that the OpenTimestamps project publishes
// (opentimestamps-client, examples/hello-world.txt.ots).
const REAL_OTS = Buffer.from(
  "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEIA7ogTlDRJuRnTABeBNguhMITZngK8fQ71Uo3gWtqs0AD8cgBAQAAAAHkgvnTLsw7pl" +
  "e2nYmAEIV7VEV6kEl5gv9W+XxOxY5vmAEAAABrSDBFAiEAslOt0dHPkIRDOKR1oE/xP8nnvSQrB3Yt6gf1YIst42cCIACyaMqcM0KzdpzdBiiR" +
  "MXzc74eqwxC2hV6dk4mOu+jsASECDY5NEH0rM5sAUO/dS0oJJFqgVgSPElOWN06moqsHCcb/////AmUz5gUAAAAAGXapFAvwV9QPu6Z0SGJRX1" +
  "tVojEN5XcviKyghgEAAAAAABl2qRTwBoisAAAAAAgI8SCph/cWxTORPDFMeONdNYhMrJQ/pCysSdKyxp9AA/hfiAgI8SDexVs0h+Hj9yKkm1Wn" +
  "eDIVhieF9KOss5KEYBn3HcZKnQgI8SCyyhj0heCAR44CXas9RktBbA4ey2Ypya786MghTQQkMggI8CARsOkGYRlv9LCBPD7aFBurXpFgSDe996" +
  "DJ3zfbDjoRmAgI8CDDS8GkoQk//RSMAWseZkdCkU6Tnvq+TT01ZRWRSybZ4ggI8CDD5ufDjGn2ryTCvjTrrEglft5h7AohuVNeREMne+MGRggI" +
  "8SAHmL+GBuAAJOXV1UvwyWD2Kd+52taRV0VbbyZSwOjegQgI8CA/mtptYLqiRABrsKrVFEitL6+51LZIegmZz/JrkfD1NggI8SDHAwGelZqN0/" +
  "rvdIm7MoukhVdHWOcJHwFGTrZYcsl1yAgI8CDL/v/1E/+EuRXj/tb515lnZjD4Nk6ipsdVf62UpbXXiAgI8SAL4jcJhZkTur1EYLvd+O0hPnyH" +
  "c6Sx+s4w+Kz98JO3BQgIAAWIlg1z1xkBA/fvFQ==",
  "base64",
);

describe("a receipt tied to Bitcoin", () => {
  const k = witnessKey();
  const w = new KnownWitness({ url: "http://127.0.0.1:9", name: WIT, keys: [{ id: "k1", hex: Buffer.from((k.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex") }], next: null });
  const receipt = (n: number) => signed({ type: "witness.checkpoint/1", witness: WIT, kid: "x", session_id: "wl1-x", count: String(n), last_entry_hash: tagged(sha(Buffer.from([n]))), fork: "false", received_at: "2026-12-22T00:00:00.000Z", public_key_id: "k1" }, k);
  const rs = [1, 2, 3, 4, 5].map(receipt);
  const t = new LogTree();
  for (const r of rs) t.add(leafHash(jcsBytes(r)));
  const batch = (over: Record<string, string> = {}) => signed({ type: "witness.anchor/1", witness: WIT, batch: "7", tree: "rfc6962-sha256", receipts: "5", root: tagged(t.root()), previous_batch_sha256: "", created_at: "2026-12-22T00:10:00.000Z", public_key_id: "k1", ...over }, k);
  const proof = (i: number, height?: number, b = batch()) => {
    const o = otsFor(sha(jcsBytes(b)), height);
    return { merkle: o.merkle, doc: { type: "witness.anchor-proof/1", receipt: rs[i], leaf_index: i, path: t.path(i).map(tagged), batch: b, ots: { status: "complete", bitcoin_heights: [height], proof_base64: o.file.toString("base64") } } };
  };

  it("verifies, and names the block and merkle root the proof itself ends in", () => {
    for (let i = 0; i < 5; i++) {
      const p = proof(i, 900_123);
      expect(checkAnchor(p.doc, rs[i]!, w)).toEqual({ batch: 7, createdAt: "2026-12-22T00:10:00.000Z", status: "complete", claims: [{ height: 900_123, merkleRoot: p.merkle }] });
    }
  });
  it("goes by the proof, not by what the witness says about it", () => {
    expect(checkAnchor(proof(0).doc, rs[0]!, w)).toMatchObject({ status: "pending", claims: [] });
    const none = proof(0).doc;
    expect(checkAnchor({ ...none, ots: { status: "complete", bitcoin_heights: [1], proof_base64: null } }, rs[0]!, w)).toMatchObject({ status: "failed", claims: [] });
  });
  it("refuses every mismatch", () => {
    const good = proof(1, 5).doc;
    const bad: [string, unknown, WitnessReceipt?][] = [
      ["another receipt", good, rs[2]!],
      ["not in the batch", { ...good, leaf_index: 2 }],
      ["not in the batch", { ...good, path: good.path.slice(1) }],
      ["signature", { ...good, batch: { ...good.batch, created_at: "2020-01-01T00:00:00.000Z" } }],
      ["another kind", { ...good, batch: { ...signed({ ...batch(), type: "witness.checkpoint/1" }, k) } }],
      ["not in the batch", { ...good, batch: batch({ root: tagged(sha(Buffer.from("x"))) }) }],
      ["dated before", { ...good, batch: batch({ created_at: "2026-12-21T00:00:00.000Z" }) }],
      ["something else", { ...good, ots: { proof_base64: otsFor(sha(Buffer.from("x")), 5).file.toString("base64") } }],
      ["not an OpenTimestamps", { ...good, ots: { proof_base64: "AAAA".repeat(20) } }],
    ];
    for (const [why, doc, r] of bad) expect(() => checkAnchor(doc, r ?? rs[1]!, w), why).toThrow(new RegExp(why));
  });
  it("reads a real proof down to the merkle root of a real block", () => {
    const r = readOts(REAL_OTS);
    expect(r.digest).toBe(sha(Buffer.from("Hello World!\n")).toString("hex"));
    // Block 358391 as blockstream.info shows it, read on 22 December 2026.
    expect(r.bitcoin).toEqual([{ height: 358391, merkleRoot: "8a1b66ecb7cbd07d8139a7e7d7f2c41aab1f5009b8364aaf61d03ad245e47e00" }]);
  });
  it("the proof reader refuses damaged files", () => {
    const { file } = otsFor(sha(Buffer.from("x")), 77);
    expect(readOts(file)).toMatchObject({ bitcoin: [{ height: 77 }], pending: ["https://cal.example"] });
    for (let n = 0; n < file.length; n++) expect(() => readOts(file.subarray(0, n))).toThrow();
    expect(() => readOts(Buffer.concat([file, Buffer.from([0])]))).toThrow(/extra bytes/);
  });
});

describe("the whole log, when the witness is gone", () => {
  const HOUR = 3_600_000;
  // The reference witness with a Bitcoin part of its own: one batch per receipt.
  const withBitcoin = async (blocks: () => boolean) => {
    const k = createPrivateKey({ key: JSON.parse(readFileSync(join(root, "witness", "witness-key.private.jwk"), "utf8")) as JsonWebKey, format: "jwk" });
    let asked = 0;
    const w = await front((p, _s, _b) => {
      if (!p.startsWith("/v1/witness/anchor?")) return undefined;
      asked++;
      const q = new URL(p, "http://x").searchParams;
      const r = receiptsOf().find((x) => x["count"] === q.get("count") && x["last_entry_hash"] === q.get("last_entry_hash"))!;
      if (!blocks()) return { status: 202, body: { status: "not_anchored_yet" } };
      const b = signed({ type: "witness.anchor/1", witness: WIT, batch: "3", tree: "rfc6962-sha256", receipts: "1", root: tagged(leafHash(jcsBytes(r))), previous_batch_sha256: "", created_at: new Date(Date.parse(r["received_at"]!) + 60_000).toISOString(), public_key_id: r["public_key_id"]! }, k);
      return { status: 200, body: { type: "witness.anchor-proof/1", receipt: r, leaf_index: 0, path: [], batch: b, ots: { status: "complete", proof_base64: otsFor(sha(jcsBytes(b)), 900_001).file.toString("base64") } } };
    });
    return { w, asked: () => asked };
  };
  const gone = () => ({ ...opts, url: "http://127.0.0.1:9" });
  const keeper = (w: typeof opts) => new ProofKeeper(stateDirFor(log), new KnownWitness(chooseWitness(w, {})!), new ProofFile(stateDirFor(log), loadIdentity(stateDirFor(log))));
  const proofsOf = () => readEvidence(proofFileFor(log), false).proofs as unknown as { receipt: WitnessReceipt; batch: Record<string, string>; ots: { proof_base64: string } }[];

  it("saves a Bitcoin proof beside the log once there is a block, and asks no more than it must", async () => {
    let block = false;
    const { w, asked } = await withBitcoin(() => block);
    writeFileSync(log, lines(3));
    await run([log]);
    rmSync(join(stateDirFor(log), "proof-wanted.json"), { force: true });
    const p = keeper(w);
    const t0 = Date.now();
    await p.step(t0);
    await p.step(t0 + HOUR / 2);
    expect(asked()).toBe(0);
    await p.step(t0 + 2 * HOUR);
    await p.step(t0 + 2 * HOUR + 1000);
    expect(asked()).toBe(1);
    // New receipts don't move the goal, or it would never be reached.
    appendFileSync(log, lines(1, 4));
    await run([log]);
    block = true;
    await keeper(w).step(t0 + 3 * HOUR); // another process goes on
    expect(asked()).toBe(2);
    expect(proofsOf().map((x) => x.receipt["count"])).toEqual(["3"]);
    const q = keeper(w);
    await q.step(t0 + 4 * HOUR);
    await q.step(t0 + 6 * HOUR);
    await q.step(t0 + 9 * HOUR);
    await q.step(t0 + 20 * HOUR);
    expect(asked()).toBe(3); // the fourth entry's, and then nothing is left to ask
  });
  it("evidence adds the newest one to the proof file, once, and prints the command that checks it", async () => {
    const { w } = await withBitcoin(() => true);
    writeFileSync(log, lines(3));
    await run([log], {}, { witness: w });
    for (let i = 0; i < 2; i++) {
      const r = await run(["evidence", log], {}, { witness: w });
      expect(r).toMatchObject({ code: 0, out: "" });
      expect(r.err).toContain("1 receipt(s) for entries 1 to 3. Bitcoin proofs cover all of them.");
      expect(r.err).toMatch(/checks with: chirindo witness check \S*agent\.log --id[ =]\S+ --bitcoin/);
      expect(proofsOf()).toHaveLength(1);
    }
  });
  it("both --follow and a log opened from code save it as they go", async () => {
    const { w } = await withBitcoin(() => true);
    for (const how of ["code", "follow"]) {
      const before = existsSync(log) ? proofsOf().length : 0;
      appendFileSync(log, lines(1));
      await run([log], {}, { witness: w });
      writeFileSync(join(stateDirFor(log), "proof-wanted.json"), JSON.stringify({ signature: receiptsOf().at(-1)!["signature"], ask_at: 0 }));
      const l = how === "code" ? await openWitnessedLog(log, { witness: w }) : undefined;
      let stop = () => {};
      const f = how === "follow" ? run([log], { follow: true }, { witness: w, stopped: new Promise((r) => (stop = r)) }) : undefined;
      await expect.poll(() => proofsOf().length, { timeout: 4000 }).toBe(before + 1);
      await l?.close();
      stop();
      await f;
    }
  });
  it("a closed keeper writes nothing, whatever the witness then answers", async () => {
    const { w } = await withBitcoin(() => true);
    writeFileSync(log, lines(1));
    await run([log]);
    const p = keeper(w);
    await p.step(Date.now());
    const going = p.step(Date.now() + 2 * HOUR);
    p.close();
    await going;
    expect(proofsOf()).toHaveLength(0);
  });
  it("one file and the ID are enough: UNCHANGED, CHANGED and SHORTER without the witness", async () => {
    const { w } = await withBitcoin(() => true);
    writeFileSync(log, lines(3));
    await run([log]);
    const p = keeper(w);
    await p.step(Date.now());
    await p.step(Date.now() + 2 * HOUR);
    appendFileSync(log, lines(2, 4));
    await run([log]);
    const id = await idOf();
    const f = join(dir, "handover.ndjson");
    const made = await run(["evidence", log], { out: f });
    expect(made.err).toContain("2 receipt(s) for entries 1 to 5. Bitcoin proofs cover entries 1 to 3 so far");
    expect((await run(["evidence", log], { out: f })).code).toBe(0); // again tomorrow, over the same file
    writeFileSync(join(dir, "mine"), "my own notes\n");
    expect((await run(["evidence", log], { out: join(dir, "mine") })).code).toBe(2);
    rmSync(join(dir, ".witness"), { recursive: true });
    rmSync(proofFileFor(log));

    const ok = await run(["check", log], { id, receipts: f, offline: true }, { witness: gone() });
    expect(ok.code).toBe(7); // no fault found, and the witness was not asked
    expect(await checkFiles({ paths: [log], id, receipts: f, offline: true, witness: gone() })).toMatchObject({ exit: 7, verdict: "UNCHANGED" });
    expect(ok.out).toContain("UNCHANGED: entries 1 to 5 are what the witness saw");
    expect(ok.out).toContain("The witness was NOT asked");
    expect(ok.out).toContain("For entries 1 to 3: Bitcoin: the receipt is in batch 3, whose proof ends in block 900001");
    writeFileSync(join(dir, "edited"), lines(5).replace('"2.00"', '"9.00"'));
    expect((await run(["check", join(dir, "edited")], { id, receipts: f, offline: true }, { witness: gone() })).code).toBe(10);
    writeFileSync(join(dir, "cut"), lines(4));
    expect((await run(["check", join(dir, "cut")], { id, receipts: f, offline: true }, { witness: gone() })).code).toBe(11);
  });
  // What a security review of this part found on 22 December 2026, replayed.
  it("--bitcoin is only a yes for all entries when the proof covers all entries", async () => {
    const { w } = await withBitcoin(() => true);
    writeFileSync(log, lines(1));
    await run([log]);
    const p = keeper(w);
    await p.step(Date.now());
    await p.step(Date.now() + 2 * HOUR);
    appendFileSync(log, lines(4, 2));
    await run([log]);
    const later = await withBitcoin(() => false);
    const real = globalThis.fetch;
    // The two explorers, standing in: they show the block the proof ends in.
    const root = readOts(Buffer.from(proofsOf()[0]!.ots.proof_base64, "base64")).bitcoin[0]!.merkleRoot;
    globalThis.fetch = (async (u: string, i?: RequestInit) =>
      /blockstream|mempool/.test(String(u))
        ? new Response(String(u).includes("/block-height/") ? "ab".repeat(32) : JSON.stringify({ id: "ab".repeat(32), height: 900_001, merkle_root: root, timestamp: Math.floor(Date.now() / 1000) + 3600 }))
        : real(u, i)) as typeof fetch;
    try {
      const r = await run(["check", log], { bitcoin: true }, { witness: later.w });
      expect(r.out).toContain("For entries 1 to 5: Bitcoin: not yet");
      expect(r.out).toContain("That is for entry 1 ONLY: entries 2 to 5 rest on the witness's signature.");
      expect(r.code).toBe(0); // the newest receipt is minutes old: its block can't be there yet
    } finally {
      globalThis.fetch = real;
    }
  });
  it("a damaged proof file is made again, and a made-up proof costs nothing", async () => {
    writeFileSync(log, lines(2));
    await run([log]);
    appendFileSync(proofFileFor(log), '{"type":"witness.anch\n');
    for (const c of [["check", log], [log]]) {
      const r = await run(c);
      expect(r.code).toBe(4);
      expect(r.out + r.err).toMatch(/is damaged.*[Mm]ove the file away and run chirindo witness/);
    }
    rmSync(proofFileFor(log));
    expect((await run([log])).out).toContain("WITNESSED: 2 entries");
    expect((await run(["check", log])).code).toBe(0);
    appendFileSync(proofFileFor(log), '{"type":"witness.anchor-proof/1","receipt":{"count":"999999"}}\n');
    expect((await run(["evidence", log], { out: join(dir, "h") })).code).toBe(0);
    const { w, asked } = await withBitcoin(() => true);
    await keeper(w).step(Date.now());
    await keeper(w).step(Date.now() + 2 * HOUR);
    expect(asked()).toBe(1); // the row with a made-up count didn't end the asking
  });
  it("gives a receipt up after two days when a newer one exists, and asks once per half hour at most", async () => {
    let block = false;
    const { w, asked } = await withBitcoin(() => block);
    writeFileSync(log, lines(1));
    await run([log]);
    await keeper(w).step(Date.now());
    appendFileSync(log, lines(1, 2));
    await run([log]);
    for (let i = 0; i < 8; i++) await keeper(w).step(Date.now() + 2 * HOUR + i); // eight short-lived processes
    expect(asked()).toBe(1);
    await keeper(w).step(Date.now() + 49 * HOUR);
    block = true;
    await keeper(w).step(Date.now() + 51 * HOUR);
    expect(proofsOf().map((p) => p.receipt["count"])).toEqual(["2"]);
  });
  it("an evidence file that was cut short is refused", async () => {
    writeFileSync(log, lines(2));
    await run([log]);
    appendFileSync(log, lines(1, 3));
    await run([log]);
    const id = await idOf();
    const f = join(dir, "h");
    await run(["evidence", log], { out: f });
    writeFileSync(f, readFileSync(f).subarray(0, -40));
    expect((await run(["check", log], { id, receipts: f, offline: true }, { witness: gone() })).code).toBe(4);
  });
  it("an oversized answer is not kept, and neither is anything that wasn't checked", async () => {
    const { w } = await withBitcoin(() => true);
    writeFileSync(log, lines(1));
    await run([log]);
    const extra = { junk: "" };
    const chatty = await front((p, s, b) => (p.startsWith("/v1/witness/anchor?") ? { status: s, body: { ...b, ...extra } } : undefined), w);
    const [r] = receiptsOf();
    const c = new KnownWitness(chooseWitness(chatty, {})!);
    extra.junk = "x".repeat(1000);
    const small = await fetchAnchor(c, r!);
    expect(small.kind === "proof" && Object.keys(small.proof)).toEqual(["type", "receipt", "leaf_index", "path", "batch", "ots"]);
    extra.junk = "x".repeat(300_000);
    expect(await fetchAnchor(c, r!)).toMatchObject({ kind: "none", why: "the witness's answer was too long" });
  });
  it("offline, it says what it can't know, on every verdict", async () => {
    writeFileSync(log, lines(2));
    await run([log]);
    const id = await idOf();
    const f = join(dir, "h");
    await run(["evidence", log], { out: f });
    appendFileSync(log, lines(1, 3));
    const r = await run(["check", log], { id, receipts: f, offline: true }, { witness: gone() });
    expect(r.out).toMatch(/^UNCHANGED through entry 2 of 3\. 1 entry NOT COVERED: no receipt given covers it/);
    expect(r.code).toBe(5);
    writeFileSync(join(dir, "cut"), lines(1));
    const cut = await run(["check", join(dir, "cut")], { id, receipts: f, offline: true }, { witness: gone() });
    expect(cut.code).toBe(11);
    expect(cut.out).toContain("The witness was NOT asked");
    expect(JSON.parse((await run(["check", join(dir, "cut")], { id, receipts: f, offline: true, json: true }, { witness: gone() })).out)).toMatchObject({ offline: true, verdict: "SHORTER" });
  });
  it("a rotated log's evidence says that the older files belong to it", quickly(async () => {
    writeFileSync(log, lines(2));
    await run([log]);
    renameSync(log, log + ".1");
    writeFileSync(log, lines(1, 3));
    await run([log]);
    expect((await run(["evidence", log], { out: join(dir, "h") })).err).toMatch(/check \S*agent\.log\.1 \S*agent\.log --id/);
  }));
  it("never goes offline by itself, and says how to", async () => {
    writeFileSync(log, lines(2));
    await run([log]);
    const id = await idOf();
    const f = join(dir, "h");
    await run(["evidence", log], { out: f });
    const r = await run(["check", log], { id, receipts: f }, { witness: gone() });
    expect(r.code).toBe(3);
    expect(r.out).toContain("--offline");
    expect((await run(["check", log], { id, offline: true }, { witness: gone() })).code).toBe(7); // the proof file is beside it
    rmSync(proofFileFor(log));
    expect((await run(["check", log], { id, offline: true }, { witness: gone() })).code).toBe(2);
  });
  it("made-up receipts, another log's and a proof for something else don't help", async () => {
    const { w } = await withBitcoin(() => true);
    writeFileSync(log, lines(2));
    await run([log]);
    const id = await idOf();
    const f = join(dir, "h");
    const check = async (rows: object[]) => {
      writeFileSync(f, rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
      return run(["check", log], { id, receipts: f, offline: true }, { witness: gone() });
    };
    const [r] = receiptsOf();
    const keys = readFileSync(proofFileFor(log), "utf8").split("\n").slice(0, 2).map((l) => JSON.parse(l) as object);
    expect((await check([{ ...r, received_at: "2020-01-01T00:00:00.000Z" }])).code).toBe(4);
    expect((await check([signed({ ...Object.fromEntries(Object.entries(r!).filter(([n]) => n !== "signature")) } as Record<string, string>, witnessKey())])).code).toBe(4);
    const p = keeper(w);
    await p.step(Date.now());
    await p.step(Date.now() + 2 * HOUR);
    const [proof] = proofsOf();
    const bad = await check([...keys, r!, { ...proof!, batch: { ...proof!.batch, created_at: "2020-01-01T00:00:00.000Z" } }]);
    expect(bad.code).toBe(7); // the receipt stands on its own signature
    expect(bad.out).toContain("a kept proof can't be used (the signature on batch 3 does not verify)");
    expect(bad.out).not.toContain("block 900001");
    expect((await check([...keys, proof!])).out).toContain("block 900001"); // a proof brings its receipt along
    expect((await check([{ type: "witness.anchor-proof/1" }])).code).toBe(4);
  });
});

describe("as tools an agent can call", () => {
  it("records, checks and hands out receipts over stdio", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const replies = new Map<unknown, any>();
    let buf = "";
    output.on("data", (c) => {
      buf += c;
      for (let i = buf.indexOf("\n"); i >= 0; i = buf.indexOf("\n")) {
        const m = JSON.parse(buf.slice(0, i));
        replies.set(m.id, m);
        buf = buf.slice(i + 1);
      }
    });
    const done = runWitnessMcp(log, opts, input, output);
    const ask = async (id: number, method: string, params: unknown = {}) => {
      input.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      for (let i = 0; i < 400 && !replies.has(id); i++) await new Promise((r) => setTimeout(r, 10));
      return replies.get(id);
    };
    expect((await ask(1, "initialize", { protocolVersion: "2025-06-18" })).result.protocolVersion).toBe("2025-06-18");
    expect((await ask(2, "tools/list")).result.tools.map((x: { name: string }) => x.name)).toEqual(["record_action", "check_log", "get_receipt", "get_log_id", "make_evidence"]);
    const r = (await ask(3, "tools/call", { name: "record_action", arguments: { action: { refund: "R-1" } } })).result;
    expect(r.isError).toBeUndefined();
    expect(checkActionReceipt(r.structuredContent.receipt, choice, Buffer.from(r.structuredContent.line)).entry).toBe(1);
    expect((await ask(4, "tools/call", { name: "check_log" })).result.content[0].text).toContain("UNCHANGED");
    expect(JSON.parse((await ask(5, "tools/call", { name: "get_receipt", arguments: { entry: 1 } })).result.content[0].text)).toMatchObject({ entry: 1, entry_text: r.structuredContent.line });
    const ev = (await ask(10, "tools/call", { name: "make_evidence" })).result;
    expect(ev.isError).toBeUndefined();
    expect(ev.structuredContent).toEqual({ file: proofFileFor(log), name: "agent.log.witness", log_id: await idOf() });
    expect(ev.content[0].text).toMatch(/Hand over together: .*agent\.log, .*agent\.log\.witness, and the log ID\./);
    expect((await ask(9, "tools/call", { name: "record_action", arguments: { action: { order: 12345678901234567890 } } })).result.content[0].text).toContain("too large");
    expect((await ask(6, "tools/call", { name: "get_receipt", arguments: { entry: 9 } })).result.isError).toBe(true);
    expect((await ask(7, "tools/call", { name: "nope" })).error.code).toBe(-32602);
    expect((await ask(8, "nope")).error.code).toBe(-32601);
    input.end();
    expect(await done).toBe(0);
  });
});
