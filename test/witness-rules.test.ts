// What a check may rest on (docs/spec/witness-log-1.md section 8): the entries, the ID, and
// the answers of a witness that whoever checks chose. What was handed over with the log
// may make a verdict worse or name a cause, and never makes it better.

import { closeSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { jcsBytes } from "../src/vendor/recorder/index.js";
import { checkBatches } from "../src/witness-log/batches.js";
import { checkFiles } from "../src/witness-log/check.js";
import { filler } from "../src/witness-log/erased.js";
import { noticeLine } from "./witness-erasing.js";
import { makeHandover } from "../src/witness-log/handover.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { KnownWitness } from "../src/witness-log/known.js";
import { fileLine, readFileLine } from "../src/witness-log/partial.js";
import { buildActionReceipt } from "../src/witness-log/receipt.js";
import { keyHash, keyHex, objectHash, type Strings } from "../src/witness-log/signed.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { parseLogId } from "../src/witness-log/state.js";
import { leafHash, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { CLI_E2E_TIMEOUT_MS, runCli } from "./helpers.js";
import { SealedLog, WITNESS, newKey, receipt, resign, rnd, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, jsonl, proofRows, put, textOf, world, type Ran, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wr-"));
  w = await world();
});
afterAll(() => {
  w.close();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  w.hook = undefined;
  w.rows = [];
  w.handovers = [];
  w.anchors = [];
});
const fresh = (): string => mkdtempSync(join(root, "t-"));
const ago = (minutes: number): string => new Date(Date.now() - minutes * 60_000).toISOString();
const check = (path: string | string[], flags: Record<string, string | true>): Promise<Ran> => cli(["check", ...[path].flat()], flags, w, signer);
const json = async (path: string, flags: Record<string, string | true>): Promise<Record<string, unknown>> => JSON.parse((await check(path, { ...flags, json: true })).out) as Record<string, unknown>;
const lines = (l: SealedLog, from = 1, to = l.entries.length): string => l.entries.slice(from - 1, to).map((e) => `${e.toString()}\n`).join("");

// Receipts for these counts, newest a minute old.
function honest(l: SealedLog, counts: readonly number[], by = signer): WitnessReceipt[] {
  const out: WitnessReceipt[] = [];
  counts.forEach((n, i) => out.push(receipt(l, n, out.at(-1) ?? null, by, ago(10 * (counts.length - i)))));
  return out;
}

const notice = (l: SealedLog, entry: number, leaf = l.tree.leaf(entry - 1)): string => noticeLine(l.header, [{ entry, leaf, reason: "request" }], l.key);

const ORDER = [10, 11, 2, 4, 6, 3, 9, 12, 5, 8, 7, 0];

describe("nothing handed over makes a verdict better", () => {
  it("random logs, random damage, random hand-overs: never better than the entries, the ID and the witness say", async () => {
    const seen = new Map<string, number>();
    for (let round = 0; round < 150; round++) {
      const l = new SealedLog();
      const size = 2 + rnd(9);
      for (let i = 0; i < size; i++) l.add(rnd(4) === 0 ? "same" : `entry ${i}`);
      const counts = Array.from({ length: size }, (_, i) => i + 1).filter((n) => rnd(2) === 0 || n === size - 1);
      const rs = honest(l, counts);
      w.rows = rnd(12) === 0 ? [] : rs;
      const rows: (object | string)[] = proofRows(l, rs);
      const all = proofRows(l, [receipt(l, size, null, signer, ago(1))]).slice(0, -1); // the keys for every entry

      // The entries as somebody hands them over.
      const text = l.entries.map((e) => e.toString());
      const k = rnd(size);
      const damage = [
        () => {}, () => (text[k] = "changed"), () => text.splice(k), () => text.splice(0, k), () => text.splice(k, 1), () => text.splice(k, 0, "put in"), () => text.reverse(), () => text.push("later"),
        () => (text[k] = filler(text[k]!.length).toString()), () => { text[k] = filler(text[k]!.length).toString(); text.push(notice(l, k + 1)); },
      ];
      damage[rnd(damage.length)]!();
      const given = text.map((t) => `${t}\n`).join("");
      const base = await check(put(fresh(), "agent.log", given, all), { id: l.id });

      // Its owner holds every key of the log and none of the witness's.
      const thief: Signer = { id: "w1", key: newKey() };
      const fake = new SealedLog().add(...text);
      Object.assign(fake, { id: l.id }); // the receipts that would fit what is given
      const forged = text.length === 0 ? rs : honest(fake, [text.length], thief);
      const hint = fileLine(l.tree, 1 + rnd(size), "agent.log");
      const other = honest(new SealedLog().add("x", "y"), [2]);
      const steal = makeHandover({ witness: WITNESS, previous: null, from: { id: "w1", hex: keyHex(signer.key) }, toId: "w2", reason: "key_stolen", effectiveAt: ago(500), lastBatch: null, next: keyHash(keyHex(newKey())) }, thief.key, signer.key);
      const extra: (() => void)[] = [
        () => rows.push(...forged), () => rows.unshift(...forged), () => rows.push(hint), () => rows.push({ ...hint, first: String(1 + rnd(size + 3)) }), () => rows.push(steal), () => rows.push(...other),
        () => rows.splice(rnd(rows.length), 1), () => rows.reverse(), () => rows.push({ ...rs[0]!, count: String(text.length) }), () => rows.push({ ...rs.at(-1)!, extends_receipt_sha256: tagged(Buffer.alloc(32)) }),
        () => rows.push(JSON.parse(notice(l, 1 + rnd(size), l.tree.leaf(rnd(size)))) as object), () => rows.push({ type: "witness.later/1", first: "1" }), () => rows.push({ type: "witness.anchor-proof/1", receipt: rs[0], batch: {}, path: [], leaf_index: 0, ots: {} }),
        () => rows.push(fileLine(l.tree, Math.min(size, 1 + size - text.length < 1 ? 1 : 1 + size - text.length), "agent.log")),
      ];
      for (let i = 1 + rnd(4); i > 0; i--) extra[rnd(extra.length)]!();
      const dir = fresh();
      const path = put(dir, "agent.log", given, rows);
      if (rnd(2) === 0) {
        // Its private folder too, with another witness and other keys in it.
        mkdirSync(join(dir, ".witness", "agent.log"), { recursive: true });
        writeFileSync(join(dir, ".witness", "agent.log", "key.json"), JSON.stringify({ header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: WITNESS, url: w.url, keys: [{ id: "w1", hex: keyHex(thief.key) }], next: null } }));
      }
      const got = await check(path, { id: l.id });
      const about = `${base.code} -> ${got.code}`;
      seen.set(about, (seen.get(about) ?? 0) + 1);
      if ([4, 6, 3, 2].includes(got.code)) {
        expect(got.first).toMatch(/^NOT CHECKED: /);
        continue;
      }
      if (ORDER.indexOf(got.code) <= ORDER.indexOf(base.code) || (got.code === 12 && got.first.includes("NOT COMPARED"))) continue;
      // Without the keys nobody can say more than that the end is missing, and it says no more.
      const same = /^SHORTER: (?:entry|entries) (\d+)(?: to (\d+))? /.exec(got.first);
      if (got.code === 11 && (same === null || l.entries.slice(Number(same[1]) - 1, Number(same[2] ?? same[1])).every((e, i) => e.toString() === text[i]))) continue;
      // The one exception: the part of the log from entry k on, which the proof file points to
      // and the receipts bear out as far as they go. The first line says what is missing.
      const m = /(?:Entry 1 is|Entries 1 to (\d+) are) not in the files you gave \./.exec(got.first);
      if (got.code !== 11 || m === null || !l.entries.slice(Number(m[1] ?? 1), counts.at(-1)).every((e, i) => i >= text.length || e.toString() === text[i])) throw new Error(`${about}\n${base.out}\n${got.out}\n${jsonl(rows).replace(/(sha256:.{6}|"[0-9a-f]{6})[0-9a-f]+/g, "$1")}\n${given}`);
    }
    expect([...seen.keys()].length).toBeGreaterThan(8);
  }, 120_000);

  it("a hint to a later entry that says the same: the first line says which entries nothing was compared with", async () => {
    const l = new SealedLog().add("same", "b", "same", "d");
    const rs = honest(l, [2, 3]);
    w.rows = rs;
    const path = put(fresh(), "agent.log", "same\nCHANGED\nsame\nd\n", [...proofRows(l, rs), fileLine(l.tree, 3, "agent.log")]);
    const r = await check(path, { id: l.id });
    expect(r.code).toBe(11);
    expect(r.first).toBe("SHORTER: entry 3 is unchanged. Entries 1 to 2 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it. 3 entries after 3 NOT COVERED.");
  });

  it("an erasure that nothing announces is a change, also when the last keys were left out", async () => {
    const l = new SealedLog().add("a", "b", "c", "d");
    const rs = honest(l, [3, 4]);
    w.rows = rs;
    const line = notice(l, 2);
    const rows = [...proofRows(l, rs), JSON.parse(line) as object];
    const less = rows.filter((x) => (x as Strings)["type"] !== "witness.reading-key/1" || (x as Strings)["from"] === "1");
    const silent = put(fresh(), "agent.log", "a\n0\nc\nd\n", rows);
    expect((await check(silent, { id: l.id })).code).toBe(10);
    writeFileSync(`${silent}.witness`, jsonl(less));
    expect(await check(silent, { id: l.id })).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: entry 2 was taken out after /) });
    // Announced in an entry that can't be compared: the first line says which one that is.
    const told = new SealedLog().add("a", "b", "c");
    const gone = announce(told, [2], "request");
    w.rows = honest(told, [3, 4]);
    const part = proofRows(told, w.rows as WitnessReceipt[], gone).filter((x) => (x as Strings)["type"] !== "witness.reading-key/1" || (x as Strings)["through"] !== "4");
    expect(await check(put(fresh(), "agent.log", textOf(told, gone), part), { id: told.id })).toMatchObject({ code: 6, out: expect.stringMatching(/\nApart from that: ERASED: .* entry 2 said\. .* Entry 4 NOT COMPARED\.\n/) });
  });

  it("the folder beside a log can't name the witness that is asked", async () => {
    const evil = await world();
    try {
      const thief: Signer = { id: "w1", key: newKey() };
      const l = new SealedLog().add("a", "b");
      w.rows = honest(l, [2]);
      const other = new SealedLog().add("a", "CHANGED");
      Object.assign(other, { header: l.header, id: l.id, salts: l.salts });
      const faked = new SealedLog();
      Object.assign(faked, { header: l.header, id: l.id, salts: l.salts });
      faked.add("a", "CHANGED");
      evil.rows = honest(faked, [2], thief);
      const dir = fresh();
      const path = put(dir, "agent.log", textOf(faked), proofRows(l, evil.rows as WitnessReceipt[]));
      mkdirSync(join(dir, ".witness", "agent.log"), { recursive: true });
      writeFileSync(join(dir, ".witness", "agent.log", "key.json"), JSON.stringify({ header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: "witness.evil", url: evil.url, keys: [{ id: "w1", hex: keyHex(thief.key) }], next: null } }));
      expect((await check(path, { id: l.id })).code).toBe(10);
      expect((await check(path, {})).code).toBe(10);
      for (const what of ["check", "keepers", "batches"]) {
        const r = await cli([what, path], {});
        expect([what, r.code]).toEqual([what, 2]);
        expect(r.err).toMatch(/^NOT CHECKED: this log's own folder names another witness than Headless Oracle's, "witness.evil" at "http/);
      }
      expect(evil.asked).toEqual([]);
    } finally {
      evil.close();
    }
  });

  it("two histories of the witness are told whichever receipt the proof file puts first", async () => {
    const l = new SealedLog().add("a", "b", "c");
    const rs = honest(l, [2, 3]);
    const twin = receipt(l, 2, null, signer, ago(19), { last_entry_hash: tagged(Buffer.alloc(32, 7)) });
    w.rows = rs;
    for (const kept of [[twin, ...rs], [...rs, twin]]) {
      const r = await check(put(fresh(), "agent.log", textOf(l), [...proofRows(l, rs).filter((x) => (x as Strings)["count"] === undefined), ...kept]), { id: l.id });
      expect(r).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: THE WITNESS CONTRADICTS ITSELF/) });
    }
  });

  it("junk key changes neither hide the witness's own word of a theft, however many, nor name a key", async () => {
    const next = newKey();
    const from = { id: "w1", hex: keyHex(signer.key) };
    w.handovers = [makeHandover({ witness: WITNESS, previous: null, from, toId: "w2", reason: "key_stolen", effectiveAt: ago(9), lastBatch: null, next: keyHash(keyHex(newKey())) }, next)];
    const pins = { "witness-next-key": keyHash(keyHex(next)) };
    const l = new SealedLog().add("a");
    // Anybody can make one: it carries the signature of the key that it leads to.
    const junk = (hex: string, id: string): Strings => {
      const k = newKey();
      return makeHandover({ witness: WITNESS, previous: null, from: { id, hex }, toId: `x${rnd(1e9)}`, reason: "key_lost", effectiveAt: ago(1), lastBatch: null, next: keyHash(keyHex(newKey())) }, k);
    };
    for (const [id, rows] of [["w1", Array.from({ length: 1000 }, () => junk("00".repeat(32), "x"))], ["evil", [junk(from.hex, "evil")]]] as const) {
      const forged = receipt(l, 1, null, { id, key: signer.key }, ago(400 * 1440));
      w.rows = [forged];
      const path = put(fresh(), "agent.log", "a\n", [...proofRows(l, [forged]), ...rows]);
      const one = put(fresh(), "r.json", JSON.stringify(buildActionReceipt(l.tree, parseLogId(l.id), 1, forged, l.salts.salt(1)!)));
      for (const r of [await check(path, { ...pins, id: l.id }), await cli(["verify", one], { ...pins, receipts: `${path}.witness` }, w, signer)]) expect([id, r.code, /^NOT (CHECKED|VALID): /.test(r.first)]).toEqual([id, 4, true]);
    }
  });

  it("a log that is written while it is checked is never SHORTER or CHANGED for that", async () => {
    const l = new SealedLog().add("a", "b");
    const path = put(fresh(), "agent.log", textOf(l), proofRows(l, honest(l, [2])));
    w.rows = honest(l, [2]);
    let hit = 0;
    w.hook = (at) => {
      if (at !== "/v1/witness/checkpoints" || hit++ > 0) return undefined;
      l.add("c"); // recorded, witnessed and kept between the question and the reading of the files
      const three = [...(w.rows as WitnessReceipt[]), receipt(l, 3, w.rows[0] as WitnessReceipt, signer, ago(0))];
      put(join(path, ".."), "agent.log", textOf(l), proofRows(l, three));
      return undefined;
    };
    const r = await check(path, { id: l.id });
    expect(r).toMatchObject({ code: 5, first: expect.stringMatching(/^UNCHANGED through entry 2 of 3/) });
    // The other way round: the witness has one more than the files had when they were read.
    const four = new SealedLog().add("a", "b", "c");
    const all = honest(four, [2, 3]);
    const late = put(fresh(), "agent.log", lines(four, 1, 2), proofRows(four, all.slice(0, 1)));
    w.hook = undefined;
    w.rows = all;
    const soon = setTimeout(() => put(join(late, ".."), "agent.log", textOf(four), proofRows(four, all)), 150);
    expect(await check(late, { id: four.id })).toMatchObject({ code: 0 });
    clearTimeout(soon);
  });
});

describe("an end that is missing", () => {
  it("is SHORTER when the witness signed for more, and --through is the checker's own wish", async () => {
    const l = new SealedLog().add("a", "b", "c", "d", "e");
    const rs = honest(l, [3, 5]);
    w.rows = rs;
    const path = put(fresh(), "agent.log", lines(l, 1, 3), proofRows(l, rs.slice(0, 1)));
    const r = await check(path, { id: l.id });
    expect(r).toMatchObject({ code: 11, first: `SHORTER: entries 1 to 3 are unchanged, and the witness signed for 5, the last on ${rs[1]!["received_at"]}. This copy may be older than that, or its end was cut off, or somebody else put more on record with this log's key. Ask the owner for the rest.` });
    expect(await json(path, { id: l.id })).toMatchObject({ exit: 11, verdict: "SHORTER", witnessed: 5, coveredThrough: 3 });
    const t = await check(path, { id: l.id, through: "3" });
    expect(t).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 3 are what the witness saw." });
    expect(t.out).toContain("As --through 3 asked, nothing after entry 3 was looked at. The witness signed for 5.");
    expect((await check(path, { id: l.id, through: "2" })).code).toBe(5);
    for (const through of ["0", "x", "4", "-1"]) expect([2, 11]).toContain((await check(path, { id: l.id, through })).code);
    // Offline nobody can say so.
    expect((await check(path, { id: l.id, offline: true })).first).toBe("UNCHANGED: entries 1 to 3 are what the witness saw. The witness was NOT asked.");
  });

  it("is named together with a change before it, and the change decides", async () => {
    const l = new SealedLog().add("a", "b", "c", "d", "e");
    w.rows = honest(l, [3, 5]);
    const r = await check(put(fresh(), "agent.log", "a\nX\nc\n", proofRows(l, w.rows as WitnessReceipt[])), { id: l.id });
    expect(r).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: Something in entries 1 to 3 was changed/) });
    expect(r.first).toContain("Or the proof file doesn't belong to these entries. Either way the owner has to explain it.");
    expect(r.out).toContain("\nApart from that: SHORTER: ");
  });
});

describe("a log that goes on from another", () => {
  const recovery = newKey();
  function pair(recover: boolean, change?: (old: SealedLog) => void) {
    const old = new SealedLog(recover ? keyHash(keyHex(recovery)) : "").add("one", "two");
    const log = new SealedLog();
    old.add(successorLine(old.header, 3, log.id, recover ? recovery : old.key));
    const was = honest(old, [2, 3]);
    log.add(predecessorLine("closed", was[1]!), "goes on");
    const now = [receipt(log, 2, null, signer, ago(1))];
    w.rows = [...was, ...now];
    const dir = fresh();
    const path = put(dir, "new.log", textOf(log), proofRows(log, now));
    change?.(old);
    const before = put(dir, "old.log", textOf(old), proofRows(old, was));
    return { old, log, was, path, before };
  }

  it("is confirmed by the old log's recovery key, and by nothing else", async () => {
    const yes = pair(true);
    expect(await check(yes.path, { id: yes.log.id, before: yes.before })).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 2 are what the witness saw." });
    // Without the old log it is not confirmed either.
    expect((await check(yes.path, { id: yes.log.id })).code).toBe(5);
    const no = pair(false);
    const r = await check(no.path, { id: no.log.id, before: no.before });
    expect(r).toMatchObject({ code: 5, first: expect.stringMatching(/^UNCHANGED, but where it comes from is NOT CONFIRMED\..*whoever had a copy of the old log's key could have done this/) });
    expect((await json(no.path, { id: no.log.id, before: no.before }))["predecessor"]).toMatchObject({ log_id: no.old.id, confirmed: false, exit: 0 });
  });

  it("a claim that the witness or the old log contradicts is false, and what is wrong with the old log counts", async () => {
    const l = pair(true);
    const thief = new SealedLog();
    thief.add(predecessorLine("closed", l.was[1]!), "mine");
    const r1 = receipt(thief, 2, null, signer, ago(1));
    w.rows = [...w.rows, r1];
    const path = put(fresh(), "thief.log", textOf(thief), proofRows(thief, [r1]));
    const r = await check(path, { id: thief.id, before: l.before });
    expect(r).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: A FALSE CLAIM\. .*names another successor/) });
    const bad = pair(true, (old) => void (old.entries[0] = Buffer.from("ONE")));
    expect(await check(bad.path, { id: bad.log.id, before: bad.before })).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED, in the log before this one, "old\.log": /) });
    const more = pair(true, (old) => void old.add("after"));
    expect(await check(more.path, { id: more.log.id, before: more.before })).toMatchObject({ code: 10, first: expect.stringContaining("went on after it was closed") });
  });

  it("the list for the old log waits when the witness asks for it, and says so", async () => {
    const l = pair(false);
    let refused = 0;
    w.hook = (at, q) => (at === "/v1/witness/checkpoints" && `${q.get("kid")}/${q.get("session_id")}` === l.old.id && refused++ === 0 ? { status: 429, body: { error: "rate_limited" }, headers: { "retry-after": "1" } } : undefined);
    const r = await check(l.path, { id: l.log.id });
    expect(refused).toBeGreaterThan(1);
    expect(r.err).toContain("asks to wait 1 s");
    expect(r.code).toBe(5);
    // The same for the log's own list, when TrustNotch's receipts are looked for.
    refused = 0;
    w.hook = (at) => (at === "/v1/witness/checkpoints" && refused++ === 0 ? { status: 429, body: {}, headers: { "retry-after": "1" } } : undefined);
    const k = await cli(["keepers", l.path], { id: l.log.id }, w, signer);
    expect(k.err).toContain("asks to wait 1 s");
    expect(k.code).toBe(5);
  }, 30_000);

  it("the question about the witness's key waits too, and an answer that never comes is named", async () => {
    const l = new SealedLog().add("a", "b");
    const rows = honest(l, [2]);
    w.rows = rows;
    const path = put(fresh(), "a.log", textOf(l), proofRows(l, rows));
    let asked = 0;
    w.hook = (at) => (at === "/v1/witness/keys" && asked++ === 0 ? { status: 429, body: { error: "RATE_LIMITED" }, headers: { "retry-after": "1" } } : undefined);
    const r = await check(path, { id: l.id });
    expect(asked).toBe(2);
    expect(r.err).toContain("The witness asks to wait 1 s before it says whether its key was replaced.");
    expect(r.code).toBe(0);
    w.hook = (at) => (at === "/v1/witness/keys" ? { status: 429, body: {}, headers: { "retry-after": "600" } } : undefined);
    expect(await check(path, { id: l.id })).toMatchObject({ code: 3, first: expect.stringContaining("gave no answer to that (the witness answered 429)") });
  });
});

describe("one worst finding", () => {
  it("decides the first line, the verdict and the code, and the others follow", async () => {
    const l = new SealedLog().add("a", "b", "c", "d");
    w.rows = honest(l, [2, 4]);
    // Erased as it should be, and one more changed.
    const line = notice(l, 1);
    const text = ["0", "b", "X", "d", line].map((t) => `${t}\n`).join("");
    const rows = proofRows(l, w.rows as WitnessReceipt[], new Map([[1, { entry: 1, leaf: l.tree.leaf(0), line }]]));
    const r = await json(put(fresh(), "agent.log", text, rows), { id: l.id });
    expect(r).toMatchObject({ exit: 10, verdict: "CHANGED", text: expect.stringMatching(/^CHANGED/) });
    const of = async (l2: SealedLog, listed: WitnessReceipt[], kept: object[], given: string): Promise<[unknown, unknown, string]> => {
      w.rows = listed;
      const x = await json(put(fresh(), "agent.log", given, kept), { id: l2.id });
      return [x["exit"], x["verdict"], String(x["text"]).split("\n")[0]!];
    };
    const rs = honest(l, [1, 2, 4]);
    const held = [rs[0]!, rs[2]!];
    const missing = expect.stringMatching(/^NOT CHECKED: A RECEIPT IS MISSING: the one for entries 1 to 2/);
    expect(await of(l, held, [l.header, ...held], textOf(l))).toEqual([4, "NOT CHECKED", missing]); // and no reading key
    expect(await of(l, held, proofRows(l, held).slice(0, 2), "a\nb\n")).toEqual([11, "SHORTER", expect.stringMatching(/^SHORTER/)]);
    const two = [receipt(l, 2, null, signer, ago(50)), receipt(l, 4, null, signer, ago(40))];
    expect(await of(l, two, proofRows(l, two), "X\nb\nc\nd\n")).toEqual([10, "CHANGED", expect.stringMatching(/^CHANGED/)]);
    expect(await of(l, two, proofRows(l, two), textOf(l))).toEqual([4, "NOT CHECKED", expect.stringMatching(/^NOT CHECKED: THE WITNESS CONTRADICTS ITSELF/)]);
    const batch = (n: number): Strings => resign({ type: "witness.anchor/1", witness: WITNESS, batch: "1", tree: "rfc6962-sha256", receipts: String(n), root: tagged(Buffer.alloc(32, n)), previous_batch_sha256: "", created_at: ago(1), public_key_id: "w1" }, signer.key);
    expect(await of(l, rs, [...proofRows(l, rs), batch(1), batch(2)], textOf(l))).toEqual([4, "NOT CHECKED", expect.stringMatching(/^NOT CHECKED: TWO HISTORIES/)]);
    // Nothing wrong with the entries, and the witness's own list can't be read.
    w.rows = rs;
    w.hook = (at) => (at === "/v1/witness/checkpoints" ? { status: 500, body: "x" } : undefined);
    expect(await json(put(fresh(), "agent.log", textOf(l), proofRows(l, w.rows as WitnessReceipt[])), { id: l.id })).toMatchObject({ exit: 3, verdict: "NOT CHECKED", text: expect.stringMatching(/^NOT CHECKED: /) });
  });

  it("the widest group that one receipt was the first for is named", async () => {
    const l = new SealedLog().add(...Array.from({ length: 9 }, (_, i) => `e${i}`));
    const rs = [2, 3, 8, 9].reduce<WitnessReceipt[]>((a, n, i) => [...a, receipt(l, n, a.at(-1) ?? null, signer, ago([4000, 3999, 1000, 999][i]!))], []);
    w.rows = rs;
    const path = put(fresh(), "agent.log", textOf(l), proofRows(l, rs));
    const j = await json(path, { id: l.id });
    expect(j["widest"]).toEqual({ from: 4, through: 8, at: rs[2]!["received_at"], after: rs[1]!["received_at"] });
    expect(j["exit"]).toBe(0);
    expect(j["text"]).toContain(`Entries 4 to 8 were first seen together on ${rs[2]!["received_at"]}, 49 hours after the receipt before (${rs[1]!["received_at"]}). A change to them in between wouldn't show.`);
  });
});

describe("the answer names what matters, and accuses nobody without a reason", () => {
  it("the group that waited longest is named beside the largest, also when that is the first", async () => {
    for (const [counts, minutes, widest, longest] of [
      [[5, 9], [50_000, 10], [1, 5], [6, 9]],
      [[1, 7, 10, 12], [50_000, 49_999, 100, 99], [2, 7], [8, 10]],
    ] as [number[], number[], number[], number[]][]) {
      const l = new SealedLog().add(...Array.from({ length: 12 }, (_, i) => `e${i}`));
      const rs = counts.reduce<WitnessReceipt[]>((a, n, i) => [...a, receipt(l, n, a.at(-1) ?? null, signer, ago(minutes[i]!))], []);
      w.rows = rs;
      const j = await json(put(fresh(), "agent.log", lines(l, 1, counts.at(-1)), proofRows(l, rs)), { id: l.id });
      expect(j).toMatchObject({ exit: 0, widest: { from: widest[0], through: widest[1] }, longest: { from: longest[0], through: longest[1] } });
      expect(j["text"]).toMatch(new RegExp(`Entries ${longest.join(" to ")} were first seen together on .*, 34 days after the receipt before`));
      expect(String(j["text"]).match(/wouldn't show\./g)).toHaveLength(2);
    }
  });

  it("the reading key as 64 characters is enough beside the proof file of a log with a recovery key; without one it isn't called wrong", async () => {
    const l = new SealedLog(keyHash(keyHex(newKey()))).add("a", "b");
    const rs = honest(l, [2]);
    w.rows = rs;
    const flags = { id: l.id, "reading-key": l.readingKey.toString("hex") };
    expect(await check(put(fresh(), "agent.log", textOf(l), [l.header, ...rs]), flags)).toMatchObject({ code: 0, first: "UNCHANGED: entries 1 to 2 are what the witness saw." });
    expect(await check(put(fresh(), "agent.log", textOf(l)), flags)).toMatchObject({ code: 6, first: expect.stringMatching(/isn't|is not the reading key of .*, or the log has a recovery key too.*--reading-key --whole/) });
    expect(await check(put(fresh(), "agent.log", textOf(l), [l.header, ...rs]), { ...flags, "reading-key": rnd(2) + "0".repeat(63) })).toMatchObject({ code: 6, first: expect.stringContaining("is not the reading key of") });
  });

  it("somebody with the log's key got ahead of its owner: the reader is told that this may be so, and what to ask", async () => {
    const l = new SealedLog().add("a", "b", "c");
    const [one] = honest(l, [3]);
    const thief = new SealedLog();
    Object.assign(thief, { key: l.key, header: l.header, id: l.id, salts: l.salts });
    thief.add("a", "b", "c", "evil", "evil");
    const rs = [one!, receipt(thief, 5, one!, signer, ago(1))];
    w.rows = rs;
    for (const [more, code] of [[["d", "e", "f"], 6], [[], 11]] as [string[], number][]) {
      const r = await check(put(fresh(), "agent.log", "a\nb\nc\n" + more.map((x) => `${x}\n`).join(""), proofRows(l, rs.slice(0, 1))), { id: l.id });
      expect(r).toMatchObject({ code, first: expect.stringMatching(/or somebody else put more on record with this log's key\. Ask the owner/) });
      expect(r.first).toMatch(/entries 1 to 3 are unchanged/i);
      expect(r.first).not.toContain("whole proof file");
      expect(r.out).toContain("chirindo witness successor --overtaken: ask for that one");
    }
  });

  it("files in the wrong order: says so and names the right one, and a changed file stays CHANGED", async () => {
    for (const same of [false, true]) {
      const l = new SealedLog();
      const parts = [0, 1, 2, 3].map((k) => [...(same ? ["start"] : []), ...Array.from({ length: 2 + (k % 2) }, (_, i) => `e${k}${i}`)]);
      parts.forEach((p) => l.add(...p));
      const ends = parts.map((_, k) => parts.slice(0, k + 1).flat().length);
      const rs = honest(l, ends.slice(0, 3)); // the newest file has no receipt yet
      w.rows = rs;
      const starts = ends.slice(0, 3).map((n) => fileLine(l.tree, n + 1, "agent.log"));
      const dir = fresh();
      const text = (k: number): string => parts[k]!.map((e) => `${e}\n`).join("");
      const path = put(dir, "agent.log", text(3), [...proofRows(l, rs), ...starts]);
      const [a, b, c] = [2, 1, 0].map((k) => put(dir, `agent.log.${3 - k}`, text(k))) as [string, string, string]; // .1 is the newest
      const right = [c, b, a, path];
      expect((await check(right, { id: l.id })).code).toBe(5);
      for (const wrong of [[path, a, b, c], [a, b, c, path], [b, c, a, path], [a, b, path], [b, a, path, c]]) {
        const r = await check(wrong, { id: l.id });
        // One that is missing besides is named first: without it nobody can say that all is well.
        const whole = wrong.length === right.length;
        expect(r, wrong.join()).toMatchObject({ code: whole ? 2 : 11, first: expect.stringMatching(whole ? /^NOT CHECKED: the files look to be in the wrong order: / : /^SHORTER: .* are not in the files you gave/) });
        const line = r.out.split("\n").find((x) => x.includes("NOT CHECKED: the files look to be in the wrong order: ")) ?? "";
        expect(line.endsWith(`oldest first, so: ${right.filter((p) => wrong.includes(p)).join(" ")}`), r.out).toBe(true);
      }
      writeFileSync(b, text(1).replace("e10", "X"));
      expect((await check(right, { id: l.id })).code).toBe(10);
      for (const order of [[a, b, c, path], [c, a, b, path], [b, path]]) expect([10, 11], order.join()).toContain((await check(order, { id: l.id })).code);
    }
  });

  it("a receipt dated after this computer's clock is no answer to how old it is", async () => {
    const l = new SealedLog().add("a");
    w.rows = [receipt(l, 1, null, signer, ago(-600))];
    for (const ran of [await cli(["check"], { id: l.id, "max-age": "24h" }, w, signer), await check(put(fresh(), "agent.log", "a\n", proofRows(l, w.rows as WitnessReceipt[])), { id: l.id, "max-age": "24h" })]) {
      expect(ran).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: the newest receipt is from .*, and this computer's clock says .*One of the two clocks is wrong/) });
    }
    w.rows = [receipt(l, 1, null, signer, ago(-1))]; // clocks that differ a little
    expect(await cli(["check"], { id: l.id, "max-age": "24h" }, w, signer)).toMatchObject({ code: 0, first: expect.stringMatching(/^NOT QUIET: /) });
  });

  it("the first line names the log that it is about, however far back", async () => {
    const [a, b, c] = [new SealedLog(), new SealedLog(), new SealedLog()] as const;
    const rows: WitnessReceipt[] = [];
    a.add("one", successorLine(a.header, 2, b.id, a.key));
    rows.push(...honest(a, [2]));
    b.add(predecessorLine("closed", rows[0]!));
    b.add(successorLine(b.header, 2, c.id, b.key));
    rows.push(...honest(b, [2]));
    c.add(predecessorLine("closed", rows[1]!), "three");
    rows.push(...honest(c, [2]));
    w.rows = rows;
    const dir = fresh();
    const of = (l: SealedLog, name: string, i: number, text = textOf(l)): string => put(dir, name, text, proofRows(l, [rows[i]!]));
    const older = [of(a, "first.log", 0, textOf(a).replace("one", "ONE")), of(b, "second.log", 1)];
    let out = "";
    const code = await runWitnessCli(
      { positional: ["check", of(c, "third.log", 2)], flags: new Map<string, string | true>([["witness", w.url], ["witness-key", keyHex(signer.key)], ["witness-name", WITNESS], ["id", c.id], ["before", older[1]!]]), multi: new Map([["before", older]]) },
      { out: (t) => void (out += t), err: () => {}, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) },
    );
    expect(code).toBe(10);
    expect(out.split("\n")[0]).toMatch(/^CHANGED, in a log further back, "first\.log": Something in entries 1 to 2 was changed/);
  });
});

describe("limits", () => {
  // Every one ends within seconds, exit 4, with the reason.
  const quick = async (path: string, flags: Record<string, string | true>, why: RegExp): Promise<void> => {
    const from = performance.now();
    const r = await check(path, flags);
    expect(r).toMatchObject({ code: 4, first: expect.stringMatching(why) });
    expect(performance.now() - from).toBeLessThan(8000);
  };

  it("a proof file of 256 MB, a line of 1 MB, a million lines", async () => {
    const l = new SealedLog().add("a");
    w.rows = honest(l, [1]);
    const path = put(fresh(), "agent.log", "a\n", proofRows(l, w.rows as WitnessReceipt[]));
    const good = readFileSync(`${path}.witness`, "utf8");
    writeFileSync(`${path}.witness`, `${good}{"type":"x","y":"${"z".repeat(1 << 20)}"}\n`);
    await quick(path, { id: l.id }, /has more than 1 MB in line \d+\. .*: --no-limits\.$/);
    writeFileSync(`${path}.witness`, good + "{}\n".repeat(1_000_001));
    await quick(path, { id: l.id }, /holds more than a million lines\. .*--no-limits/);
    const fd = openSync(`${path}.witness`, "w");
    writeSync(fd, "\n", 256 * 1024 * 1024 + 1); // a hole: it takes no room
    closeSync(fd);
    await quick(path, { id: l.id }, /^NOT CHECKED: ".*agent\.log\.witness" holds more than 256 MB\. .*--no-limits/);
  });

  it("a packed file that unpacks to more than 1 GB, and an entry of more than 64 MB", async () => {
    const l = new SealedLog().add("a");
    w.rows = honest(l, [1]);
    const path = put(fresh(), "agent.log", "a\n", proofRows(l, w.rows as WitnessReceipt[]));
    const packed = async (line: Buffer, times: number, why: string): Promise<void> => {
      const piece = gzipSync(Buffer.alloc(32 << 20, line));
      writeFileSync(`${path}.1.gz`, Buffer.concat(Array.from({ length: times }, () => piece)));
      const from = performance.now();
      // The part that was read says something else than the witness saw, and that comes first.
      expect(await check([`${path}.1.gz`, path], { id: l.id })).toMatchObject({ code: 10, out: expect.stringContaining(why) });
      expect(performance.now() - from).toBeLessThan(20_000);
    };
    await packed(Buffer.from("x".repeat(9999) + "\n"), 33, "unpack to more than 1 GB up to this place");
    await packed(Buffer.from("x\n"), 33, "entries, too many for a file of its size");
    writeFileSync(`${path}.1.gz`, gzipSync(Buffer.alloc(65 << 20, "x")));
    expect(await check([`${path}.1.gz`, path], { id: l.id })).toMatchObject({ code: 4, first: expect.stringMatching(/has a line of more than 64 MB.*No entry before that could be compared/) });
  }, 90_000);

  it("a list longer than its newest count allows", async () => {
    const l = new SealedLog().add("a");
    const [r] = honest(l, [1]);
    w.hook = (at, q) => (at === "/v1/witness/checkpoints" ? { status: 200, body: { receipts: Array.from({ length: 500 }, () => r), next_after: `${1 + Number((q.get("after") ?? "0").split(":")[0])}:sha256:${"0".repeat(64)}` } } : undefined);
    await quick(put(fresh(), "agent.log", "a\n", proofRows(l, [r!])), { id: l.id }, /^NOT CHECKED: /);
    expect(w.asked.filter((x) => x.endsWith("checkpoints")).length).toBeGreaterThan(0);
  });

  it("thousands of hints that fit nothing", async () => {
    const l = new SealedLog().add(...Array.from({ length: 300 }, (_, i) => `e${i}`));
    w.rows = honest(l, [300]);
    const h = fileLine(l.tree, 200, "agent.log");
    const hints = Array.from({ length: 5000 }, (_, i) => ({ ...h, first_leaf: tagged(createHash("sha256").update(String(i)).digest()) }));
    const from = performance.now();
    const r = await check(put(fresh(), "agent.log", lines(l, 201), [...proofRows(l, w.rows as WitnessReceipt[]), ...hints]), { id: l.id });
    expect([10, 11]).toContain(r.code);
    expect(performance.now() - from).toBeLessThan(5000);
    expect(readFileLine(h)).not.toBeNull();
  });
});

describe("small things that a check rests on", () => {
  it("a receipt under a new key that is dated before the change isn't the witness's", () => {
    const next = newKey();
    const known = new KnownWitness({ name: WITNESS, url: "https://w.test", keys: [{ id: "w1", hex: keyHex(signer.key) }], next: keyHash(keyHex(next)) });
    const change = ago(60);
    expect(known.learn([makeHandover({ witness: WITNESS, previous: null, from: { id: "w1", hex: keyHex(signer.key) }, toId: "w2", reason: "planned", effectiveAt: change, lastBatch: null, next: keyHash(keyHex(newKey())) }, next, signer.key)])).toHaveLength(1);
    const l = new SealedLog().add("a");
    const by = { id: "w2", key: next };
    expect(known.keyFault(receipt(l, 1, null, by, ago(61)))).toBe("it is dated before w2 was in use");
    expect(known.keyFault(receipt(l, 1, null, by, ago(59)))).toBeNull();
  });

  it("offline it says what a receipt left out would hide", async () => {
    const l = new SealedLog().add("a");
    const r = await check(put(fresh(), "agent.log", "a\n", proofRows(l, honest(l, [1]))), { id: l.id, offline: true });
    expect(r.code).toBe(7);
    expect(r.out).toContain("a newer one that was left out would not show, nor whether the witness's signing key has been replaced since");
  });

  it("a batch statement that was kept and that the witness's list leaves out", async () => {
    const l = new SealedLog().add("a");
    const [r] = honest(l, [1]);
    w.rows = [r];
    const batch = (n: number, before: Strings | null): Strings => {
      const b: Strings = { type: "witness.anchor/1", witness: WITNESS, batch: String(n), tree: "rfc6962-sha256", receipts: "1", root: tagged(leafHash(jcsBytes(r))), previous_batch_sha256: before === null ? "" : objectHash(before), created_at: ago(9 - n), public_key_id: "w1" };
      return resign(b, signer.key);
    };
    const one = batch(1, null);
    const two = batch(2, one);
    w.anchors = [one].map((b) => ({ batch: b, sha256: objectHash(b), ots_status: "failed", bitcoin_heights: [] }));
    const known = (): KnownWitness => new KnownWitness({ name: WITNESS, url: w.url, keys: [{ id: "w1", hex: keyHex(signer.key) }], next: null });
    expect(await checkBatches(known(), { known: [one, two] as never })).toMatchObject({ exit: 10, verdict: "BROKEN", text: expect.stringMatching(/^BROKEN: batch 2 was signed, and the witness's list ends at batch 1/) });
    expect(await checkBatches(known(), { known: [one] as never })).toMatchObject({ exit: 0 });
  });

  it("a receipt for one entry never holds the log's reading key", () => {
    const l = new SealedLog().add("a", "b");
    const r = honest(l, [2])[0]!;
    const id = { ...parseLogId(l.id), readingKey: l.readingKey };
    const text = JSON.stringify(buildActionReceipt(l.tree, id, 1, r, l.salts.salt(1)!));
    expect(text).not.toContain(l.readingKey.toString("hex"));
    expect(text).not.toContain(l.readingKey.toString("base64"));
    expect(text).not.toContain(l.salts.salt(2)!.toString("hex"));
  });

  it("a witness that sends on to another address isn't followed", async () => {
    const l = new SealedLog().add("a");
    const rs = honest(l, [1]);
    const path = put(fresh(), "agent.log", "a\n", proofRows(l, rs));
    const other = await world();
    other.rows = rs;
    w.hook = (at, q) => ({ status: 302, body: {}, headers: { location: `${other.url}${at}?${q}` } });
    try {
      expect(await check(path, { id: l.id })).toMatchObject({ code: 3, first: expect.stringMatching(/^NOT CHECKED: the witness could not be asked/) });
      w.rows = rs;
      w.hook = (at, q) => (at.endsWith("/keys") ? { status: 302, body: {}, headers: { location: `${other.url}${at}?${q}` } } : undefined);
      expect((await check(path, { id: l.id })).code).toBe(3);
      expect(other.asked).toEqual([]);
    } finally {
      other.close();
    }
  });

  it("a log ID that begins with one dash or two is taken as it is", () => {
    for (const dashes of [/^-[^-]/, /^--/]) {
      let l = new SealedLog();
      while (!dashes.test(l.id)) l = new SealedLog();
      const path = put(fresh(), "agent.log", "a\n", proofRows(l.add("a"), honest(l, [1])));
      const named = ["--witness", "https://w.test", "--witness-key", keyHex(signer.key), "--witness-name", WITNESS];
      for (const id of [["--id", l.id], [`--id=${l.id}`]]) expect(runCli(["witness", "check", path, ...id, "--offline", ...named])).toMatchObject({ status: 7, stdout: expect.stringMatching(/^UNCHANGED/) });
    }
  }, CLI_E2E_TIMEOUT_MS);

  it("the whole answer is the same for a program and for people", async () => {
    const l = new SealedLog().add("a", "b");
    const rs = honest(l, [2]);
    w.rows = rs;
    const path = put(fresh(), "agent.log", textOf(l), proofRows(l, rs));
    const direct = await checkFiles({ paths: [path], id: l.id, witness: { url: w.url, key: keyHex(signer.key), name: WITNESS } });
    expect(await check(path, { id: l.id })).toMatchObject({ code: direct.exit, out: direct.text + "\n" });
  });
});
