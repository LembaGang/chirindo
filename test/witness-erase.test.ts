// Taking the content of entries out of a witnessed log (docs/spec/witness-log-1.md section 8),
// against the reference witness on loopback. Keys are made per run.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { jcs } from "../src/vendor/recorder/index.js";
import { runWitnessCli, type WitnessCliIo } from "../src/witness-log/command.js";
import { filler, isFiller, noticeLine, readNotice } from "../src/witness-log/erased.js";
import { openWitnessedLog } from "../src/witness-log/log.js";
import { proofFileFor, readEvidence } from "../src/witness-log/prooffile.js";
import { SaltSource, keysFor, sealedLeaf, type SaltNode } from "../src/witness-log/seal.js";
import { keyHex, signatureOver } from "../src/witness-log/signed.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { contentHash, tagged } from "../src/witness-log/tree.js";
import { newKey, rnd } from "./witness-sealed-helpers.js";

vi.setConfig({ testTimeout: 60_000 });
const WIT = "witness.test";
let dir: string;
let home: string;
let log: string;
let rw: RunningWitness;
const closers: (() => unknown)[] = [];
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "we-"));
  home = join(dir, "own");
  mkdirSync(home);
  log = join(home, "agent.log");
  rw = await startReferenceWitness({ dir: join(dir, "witness"), name: WIT });
});
afterEach(async () => {
  await rw.close();
  for (const c of closers.splice(0)) await c();
  rmSync(dir, { recursive: true, force: true });
});

interface Ran {
  code: number;
  out: string;
  err: string;
  first: string;
}
async function run(positional: string[], flags: Record<string, string | true> = {}, stopped: Promise<void> = new Promise(() => {})): Promise<Ran> {
  let out = "";
  let err = "";
  const io: WitnessCliIo = { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => stopped };
  const w: [string, string][] = positional[0] === "erase" ? [] : [["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", WIT]];
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([...w, ...Object.entries(flags)]) }, io);
  return { code, out, err, first: (out || err).split("\n")[0]! };
}
const erase = (n: number | number[], flags: Record<string, string | true> = {}, p = log) => run(["erase", p, ...[n].flat().map(String)], { yes: true, ...flags });
const entry = (i: number): string => `{"n":${i},"to":"Jane Doe ${i}","amount":"${i}.00"}`;
const add = (n: number, from: number, p = log): void => appendFileSync(p, Array.from({ length: n }, (_, i) => entry(from + i) + "\n").join(""));
const witness = async (n: number, from: number): Promise<void> => {
  add(n, from);
  expect((await run([log])).code).toBe(0);
};
const lines = (p = log): string[] => readFileSync(p, "utf8").split("\n").filter((l) => l !== "");

// Somebody who has the log's files, the ID and the proof file, and nothing private.
let visits = 0;
async function auditor(files: string[] = [log], flags: Record<string, string | true> = {}): Promise<Ran & { json: Record<string, unknown> }> {
  const at = join(dir, `auditor-${++visits}`);
  mkdirSync(at);
  const copies = files.map((f) => join(at, f.split("/").at(-1)!));
  files.forEach((f, i) => copyFileSync(f, copies[i]!));
  copyFileSync(proofFileFor(log), `${copies.at(-1)!}.witness`);
  const json = JSON.parse((await run(["check", ...copies], { id: loadIdentity(stateDirFor(log)).logId, json: true, ...flags })).out) as Record<string, unknown>;
  const text = await run(["check", ...copies], { id: loadIdentity(stateDirFor(log)).logId, ...flags });
  expect(json["exit"]).toBe(text.code);
  return { ...text, json };
}

// Every file under the log's folder, a compressed one as what it holds.
function everything(at = home): { path: string; bytes: Buffer }[] {
  return readdirSync(at, { withFileTypes: true }).flatMap((e) => {
    const path = join(at, e.name);
    if (e.isDirectory()) return everything(path);
    const bytes = readFileSync(path);
    return [{ path, bytes: path.endsWith(".gz") ? gunzipSync(bytes) : bytes }];
  });
}

// Whoever has all of the owner's files after an erasure can't confirm a guess at it.
function nothingLeftOf(n: number, text: string, salt: Buffer, before: Buffer): void {
  const content = contentHash(Buffer.from(text));
  const seed = createHash("sha256").update(before).digest("hex");
  for (const { path, bytes } of everything()) {
    for (const [what, b] of [["the entry", text], ["its hash", content], ["its hash", content.toString("hex")], ["its salt", salt], ["its salt", salt.toString("hex")], ["the hash of the file that held it", seed]] as const) {
      expect(bytes.includes(b as string), `${what} in ${path}`).toBe(false);
    }
  }
  const nodes: SaltNode[] = [...loadIdentity(stateDirFor(log)).salts.nodes, ...readEvidence(proofFileFor(log), true).keys];
  for (const k of nodes) expect(n < k.from || n >= k.from + k.entries, `a key for ${k.from}`).toBe(true);
}
const saltOf = (n: number): Buffer => loadIdentity(stateDirFor(log)).salts.salt(n)!;

describe("erasing an entry", () => {
  it("shows first what would go, then takes it out of every file; the rest still checks, and nobody can pass it for untouched", async () => {
    await witness(3, 1);
    await witness(4, 4);
    const salt = saltOf(5);
    const before = readFileSync(log);
    expect(await run(["erase", log, "5"])).toMatchObject({ code: 2, out: `NOTHING ERASED YET. This would go, for good:\n  5 in "${log}": '${entry(5)}'\nTo do it, run the same again with --yes.\n` });
    expect(readFileSync(log)).toEqual(before);
    const older = join(dir, "older");
    cpSync(home, older, { recursive: true });

    const r = await erase(5, { reason: "request" });
    expect(r).toMatchObject({ code: 0, first: "ERASED: entry 5. Entry 8 of the log announces it." });
    nothingLeftOf(5, entry(5), salt, before);
    const now = lines();
    expect(now).toHaveLength(8);
    expect(now[4]).toBe('{"erased":true}'.padEnd(entry(5).length));
    expect(now.filter((_, i) => i !== 4 && i !== 7)).toEqual([1, 2, 3, 4, 6, 7].map(entry));

    const c = await auditor();
    expect(c).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what entry 5 said. The other entries, 1 to 8, are what the witness saw." });
    const { receipts } = readEvidence(proofFileFor(log), true);
    expect(c.out).toContain(`Entry 5 erased (reason given: "request"): announced in entry 8, which was on record by ${receipts[2]!["received_at"]} and not yet at ${receipts[1]!["received_at"]}.`);
    expect(c.out).not.toMatch(/^UNCHANGED/m);
    expect(c.json).toMatchObject({ verdict: "ERASED", exit: 12, coveredThrough: 8, erased: [{ entry: 5, reason: "request", notice: { entry: 8 } }] });
    // The owner's own check, and the log goes on.
    expect((await run(["check", log])).code).toBe(12);
    await witness(2, 9);
    expect(await auditor()).toMatchObject({ code: 12, first: expect.stringContaining("The other entries, 1 to 10,") });
    // The next receipts' keys begin after it, and the whole can be made again from scratch.
    expect((await run(["evidence", log])).code).toBe(0);
    rmSync(proofFileFor(log));
    expect((await run([log])).code).toBe(0);
    nothingLeftOf(5, entry(5), salt, before);
    expect((await auditor()).code).toBe(12);

    // Whoever kept an older copy, with its proof file, has what it said and can show it.
    expect(await run(["check", join(older, "agent.log")], { id: loadIdentity(stateDirFor(log)).logId })).toMatchObject({ out: expect.stringMatching(/^(UNCHANGED|SHORTER)/) });
    copyFileSync(proofFileFor(join(older, "agent.log")), join(dir, "old.witness"));
    const old = new SaltSource(readEvidence(join(dir, "old.witness"), true).keys);
    expect(tagged(sealedLeaf(old.salt(5)!, contentHash(Buffer.from(entry(5)))))).toBe((JSON.parse(now[7]!) as { erased: { leaf_hash: string }[] }).erased[0]!.leaf_hash);
  });

  it("counts them all in the first line, whatever their number", async () => {
    await witness(12, 1);
    await erase([3, 7, 8, 9, 10, 11, 12]);
    await erase([1, 2]);
    expect((await auditor()).first).toBe("ERASED: the log's owner removed what 9 of 14 entries said (entries 1 to 3, 7 to 12). The other entries, 1 to 14, are what the witness saw.");
    await erase(4);
    expect((await auditor()).first).toMatch(/^ERASED: the log's owner removed what 10 of 15 entries said \(entries 1 to 4, 7 to 12\)\./);
  });

  it("with later entries that have no receipt, says both", async () => {
    await witness(3, 1);
    await erase(2);
    add(2, 5);
    expect(await auditor()).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what entry 2 said. For the rest: UNCHANGED through entry 4 of 6. 2 entries NOT COVERED: nobody outside vouches for them." });
  });

  it("twice: the second time finds it done", async () => {
    await witness(3, 1);
    await erase(2);
    const all = readFileSync(log);
    expect(await erase(2)).toMatchObject({ code: 0, first: "ALREADY ERASED: entry 2." });
    expect(await run(["erase", log, "2"])).toMatchObject({ code: 0, out: "ALREADY ERASED: entry 2.\n" });
    expect(readFileSync(log)).toEqual(all);
    expect(await erase([2, 3])).toMatchObject({ code: 0 });
    expect((await auditor()).json["erased"]).toMatchObject([{ entry: 2 }, { entry: 3 }]);
  });

  it("not an entry without a receipt, nor one that isn't there", async () => {
    await witness(2, 1);
    add(1, 3);
    const all = readFileSync(log);
    expect(await erase(3)).toMatchObject({ code: 5, first: expect.stringContaining("entry 3 has no receipt yet") });
    expect(await erase(4)).toMatchObject({ code: 2, first: "NOT DONE: this log has 3 entries, and no entry 4." });
    expect(readFileSync(log)).toEqual(all);
    expect((await run(["erase", log, "0"])).code).toBe(2);
    expect((await run(["erase", log, "1"], { reason: "for Jane Doe" })).err).toContain("--reason is one of request, retention, mistake, other");
    rmSync(stateDirFor(log), { recursive: true });
    expect((await erase(1)).err).toContain("has no private folder here");
  });

  it("while the witness can't be reached it is done all the same, and the notice gets its receipt later", async () => {
    await witness(2, 1);
    const port = Number(new URL(rw.url).port);
    await rw.close();
    const r = await run(["erase", log, "1"], { yes: true });
    rw = await startReferenceWitness({ dir: join(dir, "witness"), port });
    expect(r).toMatchObject({ code: 5, first: "ERASED: entry 1. Entry 3 of the log announces it.", err: expect.stringContaining("has no receipt yet") });
    const c = await auditor();
    expect(c.code).toBe(12);
    expect(c.out).toContain("Entry 1 erased: announced in entry 3, which has no receipt yet, so nobody outside can say when.");
    expect(await erase(1)).toMatchObject({ code: 0, first: "ALREADY ERASED: entry 1." });
    expect((await auditor()).out).toContain("which was on record by");
  }, 90_000);
});

describe("what stands in the way", () => {
  it("--follow, or a service that uses the log; a program that has the file open doesn't", async () => {
    await witness(2, 1);
    let stop!: () => void;
    const following = run([log], { follow: true }, new Promise((r) => (stop = r)));
    for (let i = 0; !existsSync(join(stateDirFor(log), "lock")) && i < 100; i++) await new Promise((r) => setTimeout(r, 20));
    expect(await erase(1)).toMatchObject({ code: 2, first: expect.stringContaining("another process gets this log's receipts") });
    stop();
    expect((await following).code).toBe(0);
    if (process.platform !== "linux") return;
    const holder = spawn("sh", ["-c", `exec cat >>"${log}"`], { stdio: ["pipe", "ignore", "inherit"] });
    holder.stdin.write(`${entry(3)}\n`);
    for (let i = 0; lines().length < 3 && i < 200; i++) await new Promise((r) => setTimeout(r, 20));
    const { ino } = statSync(log);
    expect((await erase(1)).code).toBe(0);
    holder.stdin.end(`${entry(4)}\n`);
    await new Promise((r) => holder.on("exit", r));
    expect(statSync(log).ino).toBe(ino);
    expect(lines().filter((l) => l.includes("Jane"))).toEqual([2, 3, 4].map(entry));
    expect((await run([log])).code).toBe(0);
    expect((await auditor()).code).toBe(12);
  });

  it("the lines that end a log, that name the one before it and that announce erasures stay; a text that only looks like one can go", async () => {
    add(2, 1);
    appendFileSync(log, '{"type":"witness.successor/1","to":"Jane Doe"}\n{"type":"witness.erasure/1","erased":[]}\n');
    await run([log]);
    await erase(1);
    expect(await erase(5)).toMatchObject({ code: 2, first: expect.stringContaining("entry 5 is a line that announces erasures") });
    const next = join(home, "next.log");
    expect((await run(["successor", log, next])).code).toBe(0);
    expect(await erase(6)).toMatchObject({ code: 2, first: expect.stringContaining("entry 6 is the line that ends this log") });
    expect(await erase(1, {}, next)).toMatchObject({ code: 2, first: expect.stringContaining("which log this one goes on from") });
    // A closed log can still be cleaned, and that is no going on.
    expect(await erase([3, 4])).toMatchObject({ code: 0, first: "ERASED: entries 3 to 4. Entry 7 of the log announces it." });
    const old = await run(["check", log]);
    expect(old).toMatchObject({ code: 12, first: expect.stringMatching(/^ERASED: the log's owner removed what 3 of 7 entries said/) });
    expect(old.out).not.toContain("went on after it was closed");
    const both = await run(["check", next], { before: log });
    expect(both.code).toBe(12);
    expect(both.out).toContain("NOT CONFIRMED"); // CHANGED: only a recovery key confirms it
    expect(both.out).toContain("after its end it announces erasures");
    expect((await run(["successor", log, next])).code).toBe(0);
    add(1, 9);
    expect(await run(["check", log])).toMatchObject({ code: 10, first: expect.stringContaining("went on after it was closed") });
  });
});

describe("rotated files", () => {
  // agent.log.2.gz has 1 to 4, agent.log.1 has 5 to 8 and agent.log 9 to 11.
  async function rotated(): Promise<string[]> {
    await witness(4, 1);
    renameSync(log, `${log}.1`);
    await witness(4, 5);
    renameSync(`${log}.1`, `${log}.2`);
    renameSync(log, `${log}.1`);
    const st = statSync(`${log}.2`);
    writeFileSync(`${log}.2.gz`, gzipSync(readFileSync(`${log}.2`)));
    const { utimesSync } = await import("node:fs");
    utimesSync(`${log}.2.gz`, st.atime, st.mtime);
    rmSync(`${log}.2`);
    await witness(3, 9);
    return [`${log}.2.gz`, `${log}.1`, log];
  }

  it("an entry in any of them, compressed or not, the first of a file too; the newer files check by themselves", async () => {
    const files = await rotated();
    const before = files.map((f) => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)));
    const salts = [2, 5, 9].map(saltOf);
    const { mtimeMs } = statSync(`${log}.1`);
    expect(await erase([2, 5, 9])).toMatchObject({ code: 0, first: "ERASED: entries 2, 5, 9. Entry 12 of the log announces it." });
    [2, 5, 9].forEach((n, i) => nothingLeftOf(n, entry(n), salts[i]!, before[i]!));
    expect(statSync(`${log}.1`).mtimeMs).toBeCloseTo(mtimeMs, 0);
    expect(await auditor(files)).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what 3 of 12 entries said (entries 2, 5, 9). The other entries, 1 to 12, are what the witness saw." });
    expect(await auditor(files.slice(1))).toMatchObject({ code: 11, first: "SHORTER: entries 5 to 12 are unchanged, but for entries 5, 9, which the log's owner erased. Entries 1 to 4 are not in the files you gave.", out: expect.stringContaining("\nApart from that: ERASED: the log's owner removed what 2 of 8 entries said (entries 5, 9). The other entries, 5 to 12, are what the witness saw.\n") });
    expect(await auditor(files.slice(2))).toMatchObject({ code: 11, out: expect.stringContaining("removed what entry 9 said") });
    expect(await auditor(files.slice(1), { from: "5" })).toMatchObject({ code: 12, first: "ERASED: the log's owner removed what 2 of 8 entries said (entries 5, 9). The other entries, 5 to 12, are what the witness saw." });
    // An edit beside an erased entry shows in each of these views.
    for (let k = 0; k < 3; k++) {
      const p = files[2]!;
      const good = readFileSync(p);
      writeFileSync(p, good.toString().replace("Doe 10", "Doe 11"));
      expect((await auditor(files.slice(k))).code).toBe(10);
      writeFileSync(p, good);
    }
    // It rotates on, and the files are still told apart.
    renameSync(`${log}.1`, `${log}.2`);
    renameSync(log, `${log}.1`);
    await witness(2, 13);
    expect((await auditor([files[0]!, `${log}.2`, `${log}.1`, log])).code).toBe(12);
    expect((await run(["evidence", log])).err).toContain("agent.log.2.gz");
  });

  it("a file that isn't beside the log has to be named, and its copies beside it go too", async () => {
    await rotated();
    const away = join(dir, "archive.log");
    renameSync(`${log}.1`, away);
    expect(await erase(6)).toMatchObject({ code: 2, first: expect.stringContaining("the file with entry 6 (entries 5 to 8) isn't beside the log. Name it: --rotated <file>") });
    expect((await erase(6, { rotated: away })).code).toBe(0);
    expect(lines(away)[1]).toBe(filler(entry(6).length).toString());
    copyFileSync(`${log}.2.gz`, `${log}.3.gz`);
    expect((await erase(1)).code).toBe(0);
    for (const f of [2, 3]) expect(gunzipSync(readFileSync(`${log}.${f}.gz`)).includes("Jane Doe 1")).toBe(false);
  });
});

describe("what else is said of an erased entry", () => {
  it("receipts given out before still show it; one made now shows its place only", async () => {
    await witness(3, 1);
    const old = join(dir, "old.json");
    const sealed = join(dir, "sealed.json");
    await run(["receipt", log, "2"], { out: old });
    await run(["receipt", log, "2"], { out: sealed, sealed: true });
    await erase(2);
    const kept = await run(["verify", old]);
    expect(kept).toMatchObject({ code: 0, first: expect.stringContaining("VALID: this entry was number 2") });
    expect(kept.out).toContain("Jane Doe 2");
    const beside = await run(["verify", old], { entry: log });
    expect(beside.code).toBe(0);
    expect(beside.out).toContain("The log's owner has erased this entry in the log since. This receipt still shows what it said.");
    expect(await run(["verify", sealed], { entry: log })).toMatchObject({ code: 5, out: expect.stringContaining("The log's owner has erased this entry in the log since.") });
    expect(await run(["verify", sealed], { entry: lines()[3]! })).toMatchObject({ code: 5, out: expect.stringContaining("has erased this entry") });
    const now = await run(["receipt", log, "2"]);
    expect(now).toMatchObject({ code: 0, err: expect.stringContaining("Entry 2 was erased") });
    const doc = JSON.parse(now.out) as Record<string, unknown>;
    expect(doc).not.toHaveProperty("salt");
    expect(doc).not.toHaveProperty("entry_text");
    expect(doc["note"]).toContain("erased this entry");
    writeFileSync(sealed, now.out);
    expect((await run(["verify", sealed])).code).toBe(5);
    const w = await openWitnessedLog(log);
    expect(w.receipt(2)).toMatchObject({ entry: 2, leaf_hash: doc["leaf_hash"] });
    expect((await w.record({ n: 9 })).receipt).not.toBeNull();
    await w.close();
    expect((await run(["check", log])).code).toBe(12);
  });

  it("two keepers don't vouch for it", async () => {
    await witness(3, 1);
    await erase(2);
    const r = await run(["keepers", log]);
    expect(r.code).toBe(12);
    expect(r.out).toContain("Erased by the log's owner, so neither counts for what it said: entry 2.");
    expect(r.out).toContain('Only the witness "witness.test": entries 1, 3 to 4.');
  });
});

describe("losses beside the log", () => {
  const state = () => stateDirFor(log);
  it("damaged or lost hashes are made again from the log and what its notices say", async () => {
    await witness(6, 1);
    const salt = saltOf(4);
    const before = readFileSync(log);
    await erase(4);
    for (const spoil of [
      () => writeFileSync(join(state(), "tree"), Buffer.alloc(320, 1)),
      () => rmSync(join(state(), "tree")),
      () => writeFileSync(join(state(), "leaves"), Buffer.alloc(224, 1)),
      () => rmSync(join(state(), "leaves")),
      () => rmSync(join(state(), "state.json")),
      () => rmSync(proofFileFor(log)),
      () => (rmSync(join(state(), "leaves")), rmSync(join(state(), "tree")), rmSync(join(state(), "state.json")), rmSync(proofFileFor(log))),
    ]) {
      spoil();
      expect(await run([log])).toMatchObject({ code: 0 });
      expect((await auditor()).code).toBe(12);
      nothingLeftOf(4, entry(4), salt, before);
    }
  });

  it("an older private folder put back is noticed, and the erasure is finished anew", async () => {
    await witness(4, 1);
    const salt = saltOf(3);
    const before = readFileSync(log);
    const backup = join(dir, "backup");
    cpSync(home, backup, { recursive: true });
    await erase(3);
    rmSync(state(), { recursive: true });
    cpSync(join(backup, ".witness", "agent.log"), state(), { recursive: true });
    copyFileSync(proofFileFor(join(backup, "agent.log")), proofFileFor(log));
    expect(await run([log])).toMatchObject({ code: 10, err: expect.stringContaining("entry 3 was erased, and a later entry announces it, signed with this log's key. Nothing here did that.") });
    const own = await run(["check", log]);
    expect(own).toMatchObject({ code: 12 });
    expect(own.out).toContain("knows nothing of erasing entry 3");
    expect(await erase(3)).toMatchObject({ code: 0 });
    nothingLeftOf(3, entry(3), salt, before);
    expect(lines()).toHaveLength(5);
    expect((await run([log])).code).toBe(0);
    // The other way round: an older copy of the log.
    copyFileSync(join(backup, "agent.log"), log);
    expect(await run([log])).toMatchObject({ code: 10, err: expect.stringContaining("entry 3 was erased here, and this file has something else in its place") });
  });

  it("a damaged key.json is refused, not guessed at", async () => {
    await witness(3, 1);
    await erase(2);
    const p = join(state(), "key.json");
    const doc = JSON.parse(readFileSync(p, "utf8")) as { reading_keys: { type: string; keys?: { key: string }[] }[]; reading_key?: string };
    expect(doc.reading_key).toBeUndefined();
    const put = (d: unknown) => writeFileSync(p, JSON.stringify(d));
    const node = doc.reading_keys.at(-1)!.keys![0]!;
    put({ ...doc, reading_keys: [...doc.reading_keys.slice(0, -1), { ...doc.reading_keys.at(-1)!, keys: [{ ...node, key: node.key.replace(/^./, (c) => (c === "0" ? "1" : "0")) }, ...doc.reading_keys.at(-1)!.keys!.slice(1)] }] });
    expect((await run([log])).code).toBe(4);
    put({ ...doc, reading_keys: doc.reading_keys.slice(1) });
    expect((await run([log])).code).toBe(4);
    put(doc);
    expect((await run([log])).code).toBe(0);
  });

  it("id --reading-key leaves it out, --whole too, and a check with either works", async () => {
    await witness(4, 1);
    await erase([2, 4]);
    const { logId } = loadIdentity(state());
    for (const whole of [false, true]) {
      const f = join(dir, `key-${whole}`);
      writeFileSync(f, (await run(["id", log], { "reading-key": true, ...(whole ? { whole: true as const } : {}) })).out);
      const nodes = readEvidence(f, true);
      expect(new SaltSource(nodes.keys).salt(2)).toBeNull();
      expect(new SaltSource(nodes.keys).salt(6) === null).toBe(!whole);
      const at = join(dir, `bare-${whole}.log`);
      copyFileSync(log, at);
      expect((await run(["check", at], { id: logId, "reading-key": f })).code).toBe(12);
      writeFileSync(at, readFileSync(at, "utf8").replace("Doe 3", "Doe 2"));
      expect((await run(["check", at], { id: logId, "reading-key": f })).code).toBe(10);
    }
  });
});

describe("a log whose keys come from a secret", () => {
  const secret = createHash("sha256").update(String(Math.random())).digest("hex");
  beforeEach(() => void (process.env["CHIRINDO_LOG_SECRET"] = secret));
  afterEach(() => void delete process.env["CHIRINDO_LOG_SECRET"]);
  it("says that the secret gives the keys again, and a new place with the log's lines goes on with it", async () => {
    await witness(3, 1);
    const salt = saltOf(2);
    const before = readFileSync(log);
    expect((await erase(2)).out).toContain("This log's keys come from CHIRINDO_LOG_SECRET. Whoever has that secret can make the erased keys again");
    const { logId } = loadIdentity(stateDirFor(log));
    rmSync(stateDirFor(log), { recursive: true });
    rmSync(proofFileFor(log));
    await witness(1, 5);
    expect(loadIdentity(stateDirFor(log)).logId).toBe(logId);
    nothingLeftOf(2, entry(2), salt, before);
    expect((await auditor()).code).toBe(12);
    // With something else in the entry's place it isn't the log any more.
    rmSync(stateDirFor(log), { recursive: true });
    const erased = lines();
    writeFileSync(log, [erased[0], "x", ...erased.slice(2)].join("\n") + "\n");
    expect((await run([log])).code).toBe(10);
    // Without the secret, the private folder is enough to go on.
    writeFileSync(log, erased.join("\n") + "\n");
    await run([log]);
    delete process.env["CHIRINDO_LOG_SECRET"];
    await witness(1, 6);
    expect((await auditor()).code).toBe(12);
  });
});

describe("who might misuse it", () => {
  const id = () => loadIdentity(stateDirFor(log));
  const leaf = (n: number): Buffer => sealedLeaf(id().salts.salt(n)!, contentHash(Buffer.from(entry(n))));
  const notice = (n: number, l = leaf(n), key = id().privateKey): string => noticeLine(id().header, [{ entry: n, leaf: l }], key) + "\n";
  const gone = (n: number): string => filler(entry(n).length).toString();
  const put = (n: number, line: string): void => writeFileSync(log, lines().map((l, i) => (i === n - 1 ? line : l)).join("\n") + "\n");

  it("whoever has the log's key and leaves the notice out: CHANGED; with a notice: ERASED, and the owner's own program stops", async () => {
    await witness(4, 1);
    const good = readFileSync(log);
    put(3, gone(3));
    expect(await auditor()).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: /), out: expect.stringContaining("Entry 3 looks like an erased one, and neither the files given nor the proof file have a notice for it.") });
    expect(await auditor([log], { offline: true })).toMatchObject({ code: 10 });
    // In the proof file alone it isn't announced.
    const honest = readFileSync(proofFileFor(log));
    appendFileSync(proofFileFor(log), notice(3));
    expect(await auditor()).toMatchObject({ code: 10, first: expect.stringContaining("CHANGED: entry 3 was taken out after") });
    writeFileSync(proofFileFor(log), honest);
    appendFileSync(log, notice(3));
    const c = await auditor();
    expect(c).toMatchObject({ code: 12 });
    expect(c.out).toContain("has no receipt yet, so nobody outside can say when");
    expect((await run(["check", log])).out).toContain("somebody else has this log's key");
    expect(await run([log])).toMatchObject({ code: 10 });
    expect(id().salts.salt(3)).not.toBeNull(); // what shows the theft isn't thrown away
    // A notice for another entry, with another leaf or by another key, is none.
    for (const other of [notice(2, leaf(3)), notice(3, leaf(2)), notice(3, leaf(3), newKey())]) {
      writeFileSync(log, good);
      put(3, gone(3));
      appendFileSync(log, other);
      expect((await auditor()).code).toBe(10);
    }
  });

  it("whoever has the key can't give an entry another leaf, place or log, and no byte of the filler can be changed", async () => {
    await witness(5, 1);
    await erase([2, 4]);
    const good = readFileSync(log);
    const { logId, erased } = id();
    const { line, leaf: two } = erased.get(2)!;
    const proofs = readFileSync(proofFileFor(log));
    appendFileSync(log, notice(2, erased.get(4)!.leaf));
    expect((await auditor()).code).toBe(12); // the first one stands
    writeFileSync(log, good);
    writeFileSync(proofFileFor(log), proofs.toString().replace('{"erased"', `${notice(2, erased.get(4)!.leaf)}{"erased"`));
    expect((await auditor()).code).toBe(10); // in the proof file another one came first
    writeFileSync(proofFileFor(log), proofs);
    for (const line of [` ${gone(2)}`.slice(0, -1), gone(2).replace("true", "TRUE"), `${gone(2).slice(0, -1)}\t`, `${gone(2).slice(0, -1)}.`, gone(2).replace("  ", " x"), entry(2), entry(4)]) {
      put(2, line);
      const c = await auditor();
      expect(c.code, line).toBe(10);
      expect(c.out).toContain("ERASED with this log's key, and named here whatever else is wrong: entries 2, 4.");
      writeFileSync(log, good);
    }
    // How long it was isn't signed: only the notice says what stood there.
    put(2, "{}");
    expect((await auditor()).code).toBe(12);
    writeFileSync(log, good);
    // Taken out together with its line, or with everything after it.
    writeFileSync(log, lines().filter((_, i) => i !== 1).join("\n") + "\n");
    expect((await auditor()).code).toBe(10);
    writeFileSync(log, lines().slice(0, 3).join("\n") + "\n");
    expect((await auditor()).code).toBeGreaterThanOrEqual(10);
    expect(readNotice(Buffer.from(line), logId)).toMatchObject([{ entry: 2, leaf: two }, { entry: 4 }]);
    expect(readNotice(Buffer.from(line), `${logId.startsWith("A") ? "B" : "A"}${logId.slice(1)}`)).toBeNull();
  });

  it("a person whose text reaches the log: a filler, a copied or made-up notice or anything like it is an entry like the others", async () => {
    await witness(3, 1);
    await erase(2);
    const [, line, , notice] = lines() as [string, string, string, string];
    const key = newKey();
    const own = noticeLine(id().header, [{ entry: 1, leaf: Buffer.alloc(32, 7) }], key);
    appendFileSync(log, [line, notice, own, '{"type":"witness.erasure/1"}', '{"type":"witness.new/9","entry":"9"}', '"witness."'].join("\n") + "\n");
    expect((await run([log])).code).toBe(0);
    expect((await auditor()).json).toMatchObject({ exit: 12, coveredThrough: 10, erased: [{ entry: 2, notice: { entry: 4 } }] });
    const last = lines();
    writeFileSync(log, last.map((l, i) => (i === 4 ? "{}" : l)).join("\n") + "\n");
    expect((await auditor()).code).toBe(10);
    writeFileSync(log, last.join("\n") + "\n");
    // And such an entry can be erased.
    expect((await erase([5, 7])).code).toBe(0);
    expect((await auditor()).json).toMatchObject({ erased: [{ entry: 2 }, { entry: 5 }, { entry: 7 }] });
  });

  it("a line of a kind that only a later version knows, signed by the log's key: update, instead of a verdict", async () => {
    await witness(2, 1);
    const { logId, privateKey } = id();
    const o = { type: "witness.note/1", log_id: logId, entry: "3", public_key: keyHex(privateKey), more: ["x"] };
    appendFileSync(log, jcs({ ...o, signature: signatureOver(o, privateKey) }) + "\n");
    expect(await run([log])).toMatchObject({ code: 4, err: expect.stringContaining("entry 3 is a line of a kind that this version doesn't know") });
    const at = join(dir, "x.log");
    copyFileSync(log, at);
    copyFileSync(proofFileFor(log), `${at}.witness`);
    expect(await run(["check", at], { id: logId })).toMatchObject({ code: 4, first: expect.stringMatching(/Entries 1 to 2 were compared: unchanged\. Update the package, and ask the owner\.$/) });
  });

  it("an owner who erases before a receipt covers the entry gets nothing signed for it", async () => {
    await witness(2, 1);
    add(1, 3);
    put(3, gone(3));
    appendFileSync(log, notice(3));
    expect(await run([log])).toMatchObject({ code: 2, err: expect.stringContaining("NOTHING SENT: entry 3 says that it was erased, and no receipt covers it") });
  });
});

it("random logs, erasures and edits: an edit always reads CHANGED or worse, and an erasure is always named", async () => {
  let edits = 0;
  for (let t = 0; t < 12; t++) {
    const p = join(home, `r${t}.log`);
    log = p;
    const files: string[] = [];
    const total = { n: 0 };
    const grow = async (): Promise<void> => {
      const n = 1 + rnd(9);
      // Repeated lines, blank ones, other line ends, and texts that look like the package's own.
      for (let i = 0; i < n; i++) appendFileSync(p, [entry(++total.n), `same ${files.length}`, `Zoë \u{1f600} ${files.length}`, `{"type":"witness.erasure/1","erased":"${files.length}"}`, "{}", '{"erased":true}', "7"][rnd(i === 0 ? 3 : 7)]! + ["\n", "\r\n", "\n\n"][rnd(3)]!);
      let r = await run([p]);
      // A new file that has much in common with the one before could be that one, edited.
      if (r.err.includes("isn't certain which files belong to it")) r = await run([p], { rotated: files.at(-1)! });
      expect(r.code, r.err).toBe(0);
    };
    for (let f = 0, k = 1 + rnd(3); f < k; f++) {
      for (let i = 0, m = 1 + rnd(3); i < m; i++) await grow();
      if (f < k - 1) {
        // Each file ends differently, so that its place is certain.
        appendFileSync(p, `end of file ${f}\n`);
        expect((await run([p])).code).toBe(0);
        const older = `${p}.${9 - f}${rnd(2) === 0 ? "" : ".gz"}`;
        renameSync(p, `${p}.${9 - f}`);
        if (older.endsWith(".gz")) {
          writeFileSync(older, gzipSync(readFileSync(`${p}.${9 - f}`)));
          rmSync(`${p}.${9 - f}`);
        }
        files.push(older);
        writeFileSync(p, "");
      }
    }
    files.push(p);
    const text = (f: string): string => (f.endsWith(".gz") ? gunzipSync(readFileSync(f)) : readFileSync(f)).toString("utf8");
    const count = files.reduce((n, f) => n + text(f).split(/\r?\n/).filter((l) => l !== "").length, 0);
    const gone = [...new Set(Array.from({ length: 1 + rnd(5) }, () => 1 + rnd(count)))].sort((a, b) => a - b);
    for (const part of rnd(2) === 0 ? [gone] : gone.map((n) => [n])) expect(await erase(part, {}, p)).toMatchObject({ code: 0 });
    if (rnd(2) === 0) await grow();
    const honest = await auditor(files);
    expect(honest.code).toBe(12);
    expect((honest.json["erased"] as { entry: number }[]).map((e) => e.entry)).toEqual(gone);
    expect((await auditor(files.slice(-1))).code).toBeGreaterThanOrEqual(5);

    const all = files.map((f) => text(f).split(/\r?\n/).filter((l) => l !== ""));
    const flat = all.flat();
    for (let e = 0; e < 25; e++) {
      const now = [...flat];
      const i = rnd(now.length);
      const j = rnd(now.length);
      switch (rnd(6)) {
        case 0: now[i] = now[i]! + "x"; break;
        case 1: now[i] = now[i]!.replace(/.$/u, (c) => (c === "1" ? "2" : "1")); break;
        case 2: now.splice(i, 1); break;
        case 3: now.splice(i, 0, now[j]!); break;
        case 4: [now[i], now[j]] = [now[j]!, now[i]!]; break;
        case 5: now[i] = now[gone[rnd(gone.length)]! - 1]!; break;
      }
      // A filler of another length is still one.
      if (now.length >= flat.length && gone.every((n) => isFiller(Buffer.from(now[n - 1]!)))) for (const n of gone) now[n - 1] = flat[n - 1]!;
      if (now.join("\n") === flat.join("\n") || (now.length > flat.length && now.slice(0, flat.length).join("\n") === flat.join("\n"))) continue;
      const at = join(dir, `edited-${t}-${e}.log`);
      writeFileSync(at, now.join("\n") + "\n");
      copyFileSync(proofFileFor(p), `${at}.witness`);
      const r = await run(["check", at], { id: id0(p), json: true, ...(rnd(2) === 0 ? { offline: true as const } : {}) });
      expect([10, 11], `${r.out}\n${now.join("\n")}`).toContain(r.code);
      const left = gone.filter((n) => now[n - 1] === flat[n - 1]);
      const named = ((JSON.parse(r.out) as { erased?: { entry: number }[] }).erased ?? []).map((x) => x.entry);
      for (const n of left) expect(named).toContain(n);
      edits++;
    }
  }
  expect(edits).toBeGreaterThan(200);
}, 170_000);
const id0 = (p: string): string => loadIdentity(stateDirFor(p)).logId;

it("a key tree without some entries gives the salts of all others, and keys for any range of them", () => {
  const R = createHash("sha256").update(String(Math.random())).digest();
  const whole = new SaltSource(keysFor(R, 1, 2 ** 40));
  const some = new SaltSource(keysFor(R, 1, 2 ** 40));
  const gone = new Set<number>();
  for (let i = 0; i < 60; i++) {
    const n = i === 0 ? 1 : i === 1 ? 2 ** 40 : 1 + rnd(200);
    gone.add(n);
    some.drop(n);
    some.drop(n);
  }
  expect(some.whole).toBeUndefined();
  const walked = [...some.walk(1, 220)];
  for (let n = 1; n <= 220; n++) {
    const want = gone.has(n) ? null : whole.salt(n);
    expect(some.salt(n)).toEqual(want);
    expect(walked[n - 1]).toEqual(want);
  }
  expect(some.salt(2 ** 40)).toBeNull();
  expect(some.salt(2 ** 39)).toEqual(whole.salt(2 ** 39));
});
