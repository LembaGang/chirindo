// Witness logs as a whole, against the reference witness on loopback: how a log ends and
// goes on in another, how the witness changes its key, and what `check` says of each case
// (docs/spec/witness-log-1.md). Keys are made per run.

import { spawn } from "node:child_process";
import { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { signReceipt, importWitnessKey } from "../src/reference-witness/core.js";
import { PRIVATE_KEY_FILE, startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli, type WitnessCliIo } from "../src/witness-log/command.js";
import { makeHandover, type HandoverReason } from "../src/witness-log/handover.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { proofFileFor, readEvidence } from "../src/witness-log/prooffile.js";
import { keyHash, keyHex, type Strings } from "../src/witness-log/signed.js";
import { loadIdentity, stateDirFor } from "../src/witness-log/state.js";
import { buildCheckpointFromHead } from "../src/checkpoint.js";
import { publicKeyBase64Url } from "../src/vendor/recorder/index.js";
import type { WitnessReceipt } from "../src/witness.js";

// Whatever key src/witness-log/pins.ts holds, these tests have a version without one: with a
// key, a command that names no witness would ask the real one.
vi.mock("../src/witness-log/pins.js", async (original) => {
  const pins = await original<typeof import("../src/witness-log/pins.js")>();
  return { ...pins, HEADLESS_ORACLE: { ...pins.HEADLESS_ORACLE, keys: [], next: null } };
});
vi.setConfig({ testTimeout: 30_000 }); // the first run after a rotation waits for whoever still writes the older file
const WIT = "witness.test";
type Opts = { url: string; key: string; name: string; next?: string };
let dir: string;
let log: string;
let wdir: string;
let rw: RunningWitness;
let opts: Opts;
const closers: (() => unknown)[] = [];
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), "wj-"));
  log = join(dir, "agent.log");
  wdir = join(dir, "witness");
  rw = await startReferenceWitness({ dir: wdir, name: WIT });
  opts = { url: rw.url, key: rw.publicKeyHex, name: WIT };
});
afterEach(async () => {
  await rw.close();
  for (const c of closers.splice(0)) await c();
  rmSync(dir, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true> = {}, witness: Opts | null = opts): Promise<{ code: number; out: string; err: string; first: string }> {
  let out = "";
  let err = "";
  const io: WitnessCliIo = { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) };
  const w: [string, string][] = witness === null ? [] : [["witness", witness.url], ["witness-key", witness.key], ["witness-name", witness.name], ...(witness.next === undefined ? [] : [["witness-next-key", witness.next] as [string, string]])];
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([...w, ...Object.entries(flags)]) }, io);
  return { code, out, err, first: (out || err).split("\n")[0]! };
}
const lines = (n: number, from = 1) => Array.from({ length: n }, (_, i) => `{"n":${from + i},"amount":"${from + i}.00"}\n`).join("");
const add = (n: number, from: number, p = log) => appendFileSync(p, lines(n, from));
const id = async (p = log) => (await run(["id", p])).out.trim();
const kept = (p = log) => readEvidence(proofFileFor(p), false);
// Changes the proof file as its holder could: line by line.
const edit = (p: string, f: (o: Strings) => boolean) => writeFileSync(p, readFileSync(p, "utf8").trim().split("\n").filter((l) => f(JSON.parse(l) as Strings)).map((l) => l + "\n").join(""));

describe("a log that ends and goes on in another", () => {
  const next = () => join(dir, "agent-2.log");
  it("checked under the old log's ID says that they are another log's files, and speaks of no circle", async () => {
    add(3, 1);
    await run([log]);
    const old = await id();
    expect((await run(["successor", log, next()])).code).toBe(0);
    const r = await run(["check", next()], { id: old });
    expect([0, 5]).not.toContain(r.code);
    expect(r.out).toContain(`entry 1 says that these files go on from ${old}, and that is the ID they were checked under.`);
    expect(r.out).not.toContain("in a circle");
  });

  it("names the new one in its last entry, and `check` follows both, from either side", async () => {
    add(3, 1);
    await run([log]);
    const a = await id();
    const r = await run(["successor", log, next()]);
    expect(r).toMatchObject({ code: 0, first: `CLOSED: "${log}" ends with its entry 4, which names the new log and has its receipt.` });
    const b = await id(next());
    expect(r.out).toContain(`New log ID: ${b}`);
    add(2, 1, next());
    await run([next()]);
    // The old log says where it goes on; the new one, with the old beside it, is one record.
    expect((await run(["check", log], { id: a })).out).toContain(b);
    const both = await run(["check", next()], { id: b, before: log });
    // CHANGED: this was exit 0, "Confirmed". Whoever copies the old log's folder can write the same line.
    expect(both.code).toBe(5);
    expect(both.first).toMatch(/^UNCHANGED, but where it comes from is NOT CONFIRMED\. .*signed with that log's own key, and whoever had a copy of the old log's key could have done this\./);
    expect(both.out).toContain("\nApart from that: UNCHANGED: entries 1 to 3 are what the witness saw.\n");
    expect(both.out).toContain('\nApart from that: UNCHANGED, in the log before this one, "agent.log": entries 1 to 4 are what the witness saw.\n');
    expect(both.out).toContain(a);
    // An edit in the older log shows through the new one.
    const old = readFileSync(log, "utf8");
    writeFileSync(log, old.replace("2.00", "9.00"));
    expect((await run(["check", next()], { id: b, before: log })).code).toBe(10);
    writeFileSync(log, old);
    // Run again, it finds everything done.
    expect((await run(["successor", log, next()])).code).toBe(0);
    expect(readFileSync(log, "utf8")).toBe(old);
    expect((await run([next()])).code).toBe(0);
    // The closed log takes nothing more, and what is written to it anyway is a change.
    expect((await run(["record", log, '{"n":9}'])).code).not.toBe(0);
    expect(readFileSync(log, "utf8")).toBe(old);
    add(1, 9);
    const after = await run(["check", log], { id: a });
    expect(after.code).toBe(10);
  });
  it("doesn't end a log that a program still has open for writing", async () => {
    add(1, 1);
    await run([log]);
    const holder = spawn(process.execPath, ["-e", `require("fs").openSync(${JSON.stringify(log)},"a");console.log(1);setInterval(()=>{},1e6)`], { stdio: ["ignore", "pipe", "inherit"] });
    closers.push(() => holder.kill());
    await new Promise((r) => holder.stdout.once("data", r));
    if (process.platform !== "linux") return;
    expect(await run(["successor", log, next()])).toMatchObject({ code: 2, first: expect.stringContaining(`process ${holder.pid} ("node") has`) });
    expect(readFileSync(log, "utf8")).toBe(lines(1));
  });
  it("with the key lost, goes on from the last receipt and says that nothing confirms it", async () => {
    add(3, 1);
    await run([log]);
    const a = await id();
    // While the key is there, the old log can speak for itself.
    expect(await run(["successor", log, next()], { "lost-key": true })).toMatchObject({ code: 2, first: expect.stringMatching(/^NOT DONE: the key of .* is still here/) });
    rmSync(stateDirFor(log), { recursive: true });
    add(1, 4);
    expect(await run([log])).toMatchObject({ code: 4, first: expect.stringContaining("successor --lost-key") });
    const r = await run(["successor", log, next()], { "lost-key": true });
    expect(r).toMatchObject({ code: 5, first: `"${log}" ended at its entry 3, the last that its receipts vouch for. 1 later entry has no receipt of this log: if it matters, add it to the new one.` });
    const both = await run(["check", next()], { before: log });
    expect(both.out).toContain(a);
    expect(both).toMatchObject({ code: 5, first: expect.stringContaining("NOT CONFIRMED. Entry 1 says") });
  });
  it("with a copy ahead of it, goes on where both still agreed", async () => {
    add(2, 1);
    await run([log]);
    const thief = mkdtempSync(join(tmpdir(), "wj-copy-"));
    closers.push(() => rmSync(thief, { recursive: true, force: true }));
    cpSync(dir, thief, { recursive: true, filter: (s) => !s.startsWith(wdir) });
    // Nobody is ahead yet.
    expect((await run(["successor", log, next()], { overtaken: true })).code).toBe(2);
    appendFileSync(join(thief, "agent.log"), '{"n":"stolen"}\n');
    expect((await run([join(thief, "agent.log")])).code).toBe(0);
    add(2, 3);
    // What it advises keeps the word of a recovery key.
    expect((await run([log])).err).toMatch(/^FORKED: .*chirindo witness successor --overtaken \S*agent\.log <new log>/m);
    const r = await run(["successor", log, next()], { overtaken: true });
    expect(r).toMatchObject({ code: 5, first: `"${log}" ended at its entry 2, the last that its receipts vouch for. 2 later entries have no receipt of this log: if they matter, add them to the new one.` });
  });
});

describe("the witness changes its key", () => {
  const nextKey = generateKeyPairSync("ed25519").privateKey;
  const own = (): KeyObject => createPrivateKey({ key: JSON.parse(readFileSync(join(wdir, PRIVATE_KEY_FILE), "utf8")), format: "jwk" });
  // The witness comes back at the same address, signing under the new key.
  async function change(reason: HandoverReason, to = nextKey, toId = "key_2027_v1"): Promise<Strings> {
    const from = own();
    const fromId = (JSON.parse(readFileSync(join(wdir, PRIVATE_KEY_FILE), "utf8")) as { kid: string }).kid;
    await rw.close();
    const h = makeHandover({ witness: WIT, previous: null, from: { id: fromId, hex: keyHex(from) }, toId, reason, effectiveAt: new Date().toISOString(), lastBatch: null, next: keyHash(keyHex(generateKeyPairSync("ed25519").privateKey)) }, to, from);
    writeFileSync(join(wdir, PRIVATE_KEY_FILE), JSON.stringify({ ...to.export({ format: "jwk" }), kid: toId }));
    writeFileSync(join(wdir, "handovers.json"), JSON.stringify([h]));
    rw = await startReferenceWitness({ dir: wdir, port: Number(new URL(rw.url).port) });
    return h;
  }
  beforeEach(() => {
    opts.next = keyHash(keyHex(nextKey));
  });
  it("planned: receipts go on, and everything under both keys checks, with the witness and without", async () => {
    add(2, 1);
    await run([log]);
    const single = join(dir, "r.json");
    await run(["receipt", log, "1"], { out: single });
    await change("planned");
    // A single receipt from before the change still holds.
    expect((await run(["verify", single])).code).toBe(0);
    add(1, 3);
    expect(await run([log])).toMatchObject({ code: 0 });
    expect(kept().receipts.map((r) => r["public_key_id"])).toEqual(["key_2026_v1", "key_2027_v1"]);
    expect(kept().handovers).toHaveLength(1);
    const r = await run(["check", log]);
    expect(r).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 3 are what the witness saw." });
    const proofs = readFileSync(proofFileFor(log), "utf8");
    const e = await run(["evidence", log]);
    expect(e).toMatchObject({ code: 0, out: "" });
    expect(e.err).toContain(`Hand over together: ${log}, ${proofFileFor(log)}, and the log ID.`);
    expect(readFileSync(proofFileFor(log), "utf8")).toBe(proofs);
    // The proof file holds the change, so nobody has to be asked.
    expect((await run(["check", log], { offline: true })).code).toBe(7);
    // Without it, offline, the second receipt is under a key that isn't known here.
    edit(proofFileFor(log), (o) => o["type"] !== "witness.key-handover/1");
    expect(await run(["check", log], { offline: true })).toMatchObject({ code: 4, first: expect.stringContaining("key_2027_v1") });
  });
  for (const reason of ["key_lost", "key_stolen"] as const) {
    it(`${reason}: ${reason === "key_lost" ? "what it signed before still counts" : "a receipt that nothing else vouches for no longer counts, until a new one names it"}`, async () => {
      add(2, 1);
      await run([log]);
      const single = join(dir, "r.json");
      await run(["receipt", log, "1"], { out: single });
      await change(reason);
      const alone = await run(["verify", single]);
      const before = await run(["check", log]);
      if (reason === "key_lost") {
        expect(before).toMatchObject({ code: 0 });
        expect(alone.code).toBe(0);
      } else {
        expect(alone).toMatchObject({ code: 4, first: expect.stringContaining("no longer counts") });
        expect(before.code).toBe(4);
        expect(before.out).toContain("was stolen, and neither a batch nor a later receipt vouches for it");
      }
      // The witness, under its new key, signs for a log that goes on from the old receipt,
      // and so vouches for it.
      add(1, 3);
      expect(await run([log])).toMatchObject({ code: 0 });
      expect(await run(["check", log])).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 3 are what the witness saw." });
    });
  }
  it("a key that the pinned pledge doesn't name is not followed after a loss, and nothing is signed off", async () => {
    add(1, 1);
    await run([log]);
    await change("key_lost", generateKeyPairSync("ed25519").privateKey);
    add(1, 2);
    expect((await run([log])).code).not.toBe(0);
    expect(kept().receipts).toHaveLength(1);
  });
  it("two key changes that contradict each other stop everything that rests on them", async () => {
    add(1, 1);
    await run([log]);
    const old = own();
    await change("planned");
    const h = makeHandover({ witness: WIT, previous: null, from: { id: "key_2026_v1", hex: keyHex(old) }, toId: "key_2027_v2", reason: "planned", effectiveAt: new Date().toISOString(), lastBatch: null, next: keyHash(keyHex(generateKeyPairSync("ed25519").privateKey)) }, nextKey, old);
    appendFileSync(proofFileFor(log), JSON.stringify(h) + "\n");
    expect(await run(["check", log])).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: two conflicting key changes of the witness: update the package/) });
  });
});

describe("what `check` says", () => {
  it("names the first receipted range that no longer fits, in text and as JSON", async () => {
    for (const [n, from] of [[4, 1], [7, 5], [2, 12], [3, 14]] as const) {
      add(n, from);
      await run([log]);
    }
    const good = readFileSync(log, "utf8");
    writeFileSync(log, good.replace('"12.00"', '"13.50"'));
    const [, r11, r13] = kept().receipts as WitnessReceipt[];
    const r = await run(["check", log]);
    expect(r.code).toBe(10);
    expect(r.out).toContain(`Entries 1 to 11 fit the receipt of ${r11!["received_at"]}.`);
    // The owner's own notes name the entry; an auditor, who has only the receipts, gets the range.
    expect(r.first).toContain(`CHANGED: from entry 12 on, the log is not what the witness saw on ${r13!["received_at"]}.`);
    const theirs = join(dir, "theirs.log");
    copyFileSync(log, theirs);
    copyFileSync(proofFileFor(log), proofFileFor(theirs));
    expect((await run(["check", theirs])).first).toBe(`CHANGED: Entries 1 to 11 fit the receipt of ${r11!["received_at"]}. Something in entries 12 to 13 was changed, removed, added or moved after ${r13!["received_at"]}. Or the proof file doesn't belong to these entries. Either way the owner has to explain it.`);
    const j = JSON.parse((await run(["check", log], { json: true })).out) as { verdict: string; exit: number; changed: { from: number; through: number } };
    expect(j).toMatchObject({ verdict: "CHANGED", exit: 10, changed: { from: 12, through: 13 } });
    // An edit in the first range has nothing before it that fits.
    writeFileSync(log, good.replace('"1.00"', '"1.50"'));
    expect((JSON.parse((await run(["check", log], { json: true })).out) as typeof j).changed).toMatchObject({ from: 1, through: 4 });
  });
  it("an extra record signed with the log's own key for the same count is refused, and the honest log goes on", async () => {
    add(3, 1);
    await run([log]);
    const { kid, sessionId, privateKey } = loadIdentity(stateDirFor(log));
    const other = buildCheckpointFromHead({ sessionId, count: 3, lastEntryHash: `sha256:${"ab".repeat(32)}` }, { kid, privateKey });
    const res = await fetch(`${rw.url}/v1/witness/checkpoints`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ checkpoint: other, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(createPublicKey(privateKey)) } }) });
    expect(res.status).toBe(409);
    add(1, 4);
    expect((await run([log])).code).toBe(0);
    expect(await run(["check", log], { id: await id() })).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 4 are what the witness saw." });
  });
  it("says which entries it couldn't compare when their key and receipt were cut from the proof file", async () => {
    add(2, 1);
    await run([log]);
    add(1, 3);
    await run([log]);
    const i = await id();
    const other = join(dir, "auditor");
    mkdirSync(other);
    const copy = join(other, "agent.log");
    writeFileSync(copy, readFileSync(log, "utf8").replace("3.00", "300.00"));
    copyFileSync(proofFileFor(log), proofFileFor(copy));
    edit(proofFileFor(copy), (o) => o["through"] !== "3" && o["count"] !== "3");
    const r = await run(["check", copy], { id: i });
    expect(r).toMatchObject({ code: 6, first: expect.stringMatching(/^NOT CHECKED: 1 entry here NOT COMPARED: the witness has signed for entries 1 to 3, and the reading keys given end at entry 2\..* Entries 1 to 2 are unchanged\./) });
    expect(r.out).not.toContain("The record goes on");
    expect((await run(["check", copy], { id: i, json: true })).out).toContain('"exit":6');
  });
  it("names a receipt that was left out, by the hash that a later one gives", async () => {
    for (const n of [1, 2, 3]) {
      add(1, n);
      await run([log]);
    }
    edit(proofFileFor(log), (o) => o["count"] !== "2");
    expect(await run(["check", log], { offline: true })).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: A RECEIPT IS MISSING: the one for entries 1 to 2/) });
    // The witness still has it, so with the witness nothing is missing.
    expect((await run(["check", log])).code).toBe(0);
  });
  it("shows two contradicting receipts as the witness's own fault", async () => {
    add(1, 1);
    await run([log]);
    add(1, 2);
    await run([log]);
    const key = await importWitnessKey(JSON.parse(readFileSync(join(wdir, PRIVATE_KEY_FILE), "utf8")));
    const { signature: _, ...last } = kept().receipts[1] as WitnessReceipt;
    const false2 = await signReceipt({ ...last, last_entry_hash: "sha256:" + "ab".repeat(32) }, key);
    appendFileSync(proofFileFor(log), JSON.stringify(false2) + "\n");
    const r = await run(["check", log]);
    expect(r.code).toBe(4);
    expect(r.out).toMatch(/witness.*(contradict|two different)/i);
    expect(r.first).not.toMatch(/^CHANGED/);
  });
  it("checks the newer files of a rotated log by themselves, and says which entries weren't compared", async () => {
    add(3, 1);
    await run([log]);
    renameSync(log, log + ".1");
    add(2, 4);
    await run([log]);
    expect(await run(["check", log])).toMatchObject({
      code: 11, first: "SHORTER: entries 4 to 5 are unchanged. Entries 1 to 3 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it.",
      err: expect.stringMatching(/All of it: chirindo witness check .*agent\.log\.1 .*agent\.log /),
    });
    writeFileSync(log, readFileSync(log, "utf8").replace("5.00", "6.00"));
    expect((await run(["check", log])).code).toBe(10);
  });
  it("says NOT COVERED first when the last entries have no receipt", async () => {
    add(3, 1);
    await run([log]);
    add(57, 4);
    expect(await run(["check", log])).toMatchObject({ code: 5, first: "UNCHANGED through entry 3 of 60. 57 entries NOT COVERED: nobody outside vouches for them." });
  });
  it("refuses a proof file or receipt in which a member stands twice", async () => {
    add(1, 1);
    await run([log]);
    const single = join(dir, "r.json");
    await run(["receipt", log, "1"], { out: single });
    writeFileSync(single, readFileSync(single, "utf8").replace(/"entry":\s*1/, '"entry":2,"entry":1'));
    expect(await run(["verify", single])).toMatchObject({ code: 4 });
    const f = proofFileFor(log);
    writeFileSync(f, readFileSync(f, "utf8").replace('"count":"1"', '"count":"2","count":"1"'));
    expect(await run(["check", log])).toMatchObject({ code: 4, first: expect.stringContaining("names a member twice") });
  });
});

describe("the time that Bitcoin takes", () => {
  // A witness whose batches wait for a block, with receipts from `hours` ago.
  async function waiting(hours: number): Promise<{ code: number; out: string }> {
    await rw.close();
    const at = new Date(Date.now() - hours * 3_600_000);
    const w = await startReferenceWitness({ name: WIT, now: () => at });
    closers.push(w.close);
    const front = createServer(async (q, a) => {
      if (q.url!.startsWith("/v1/witness/anchor?")) return void a.writeHead(202, { "content-type": "application/json" }).end('{"status":"not_yet"}');
      const body: Buffer[] = [];
      for await (const c of q) body.push(c as Buffer);
      const r = await fetch(w.url + q.url!, { method: q.method!, headers: { "content-type": "application/json" }, ...(q.method === "POST" ? { body: Buffer.concat(body) } : {}) });
      a.writeHead(r.status, { "content-type": "application/json" }).end(await r.text());
    });
    await new Promise<void>((r) => front.listen(0, "127.0.0.1", r));
    closers.push(() => front.close());
    const o = { url: `http://127.0.0.1:${(front.address() as AddressInfo).port}`, key: w.publicKeyHex, name: WIT };
    add(1, 1);
    expect((await run([log], {}, o)).code).toBe(0);
    return run(["check", log], { bitcoin: true }, o);
  }
  it("is normal up to 48 hours: said in the text, exit 0", async () => {
    const r = await waiting(47);
    expect(r.code).toBe(0);
    expect(r.out).toContain("That is normal.");
  });
  it("is overdue after that: exit 8, and the receipt still counts", async () => {
    const r = await waiting(49);
    expect(r.code).toBe(8);
    expect(r.out).toMatch(/^UNCHANGED: entry 1/);
    expect(r.out).toContain("Bitcoin: OVERDUE.");
  });
});

describe("a log's identity", () => {
  it("is there before the log's first entry, and never replaced unasked", async () => {
    const first = await id();
    expect(first).toMatch(/^[\w-]{43}\/wl1-[\w-]{43}$/);
    expect(await id()).toBe(first);
    add(2, 1);
    const r = await run([log], { id: first });
    expect(r.code).toBe(0);
    expect(r.out).toContain(first);
    // Both lost: a new record says so aloud, and the old ID refuses it.
    rmSync(stateDirFor(log), { recursive: true });
    rmSync(proofFileFor(log));
    expect((await run([log], { id: first })).code).not.toBe(0);
    expect(existsSync(proofFileFor(log))).toBe(false);
    expect((await run([log])).err).toMatch(/^NEW RECORD\. Entries 1 to 2 were written before it; nothing vouches for them so far\./);
    expect((await run(["check", log], { id: first })).code).toBe(6);
  });
  it("gives a reading key for the entries that have a receipt, or for all of them when asked", async () => {
    add(2, 1);
    await run([log]);
    const first = await id();
    const some = join(dir, "some.key");
    const all = join(dir, "all.key");
    writeFileSync(some, (await run(["id", log], { "reading-key": true })).out);
    writeFileSync(all, (await run(["id", log], { "reading-key": true, whole: true })).out);
    // The proof file goes missing: with the ID and either key, the witness's list is enough.
    const alone = join(dir, "copy.log");
    copyFileSync(log, alone);
    expect(await run(["check", alone], { id: first })).toMatchObject({ code: 6 });
    for (const k of [some, all]) expect((await run(["check", alone], { id: first, "reading-key": k })).code).toBe(0);
    add(1, 3);
    await run([log]);
    copyFileSync(log, alone);
    expect((await run(["check", alone], { id: first, "reading-key": some })).code).not.toBe(0);
    expect((await run(["check", alone], { id: first, "reading-key": all })).code).toBe(0);
  });
});

describe("a witness that signs nothing for now", () => {
  async function refusing(status: number, body: object): Promise<Opts> {
    const s = createServer((q, a) => {
      q.resume();
      const get = q.method === "GET";
      a.writeHead(get ? 200 : status, { "content-type": "application/json" });
      a.end(JSON.stringify(get ? { receipts: [], keys: [], handovers: [] } : body));
    });
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
    closers.push(() => s.close());
    return { ...opts, url: `http://127.0.0.1:${(s.address() as AddressInfo).port}` };
  }
  const used = { error: "witness_unavailable", limit: "all_free", retry_after_seconds: 18_720, upgrade: { pricing: "https://witness.test/pricing" } };
  async function mcp(w: Opts): Promise<string> {
    const input = new PassThrough();
    const output = new PassThrough();
    let got = "";
    output.on("data", (c) => (got += c));
    const done = runWitnessMcp(log, w, input, output);
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } }) + "\n");
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "record_action", arguments: { action: "pay" } } }) + "\n");
    await expect.poll(() => got.includes('"id":2'), { timeout: 30_000 }).toBe(true);
    input.end();
    await done;
    return got;
  }
  it("says why, until when in hours, that the entry is safe, and the way out; also to an agent", async () => {
    const w = await refusing(503, used);
    const r = await run(["record", log, '{"n":1}'], {}, w);
    expect(r.code).toBe(5);
    for (const t of [r.err, await mcp(w)]) {
      expect(t).toContain("the free limit for everybody together is used up");
      expect(t).toMatch(/in 5 h/);
      expect(t).toContain("safe in the log");
      expect(t).toContain("use a plan key (https://witness.test/pricing).");
      expect(t).not.toContain("in a moment");
    }
  }, 60_000);
  it("a short cause is told as one", async () => {
    const t = await mcp(await refusing(503, { error: "witness_unavailable" }));
    expect(t).toContain("store is down at the moment");
    expect(t).toContain("in a moment");
  }, 60_000);
});

describe("Headless Oracle's witness, for which this version holds no key", () => {
  it("every command that needs it says so in one plain line, and makes nothing", async () => {
    add(1, 1);
    const receipt = join(dir, "r.json");
    await run([log]);
    await run(["receipt", log, "1"], { out: receipt });
    const other = join(dir, "other.log");
    add(1, 1, other);
    const held = join(dir, "held.log"); // a log and its proof file, as somebody was handed them
    copyFileSync(log, held);
    copyFileSync(proofFileFor(log), proofFileFor(held));
    for (const args of [[other], ["record", other, "x"], ["check", held], ["batches"], ["successor", other, join(dir, "new.log")], ["keepers", held]]) {
      const r = await run(args, {}, null);
      const text = (r.err + r.out).trim();
      // CHANGED: record says in a second line that the entry isn't in the log.
      expect([args[0], r.code, text.split("\n").slice(1)]).toEqual([args[0], 4, args[0] === "record" ? ["NOT RECORDED: the entry was not written to the log."] : []]);
      expect(text).toMatch(/^(NOT CHECKED: )?This version holds no key for Headless Oracle's witness yet/);
    }
    // A receipt of another witness says so, whatever this version holds.
    expect(await run(["verify", receipt], {}, null)).toMatchObject({ code: 2, first: expect.stringMatching(/^NOT CHECKED: this receipt names the witness "witness\.test"/) });
    expect(readFileSync(other, "utf8")).toBe(lines(1));
    expect(existsSync(proofFileFor(other))).toBe(false);
  });
});
