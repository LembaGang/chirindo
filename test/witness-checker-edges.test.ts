// One test for each small change to the checker that no other test noticed: the title says
// what must not happen.

import { appendFileSync, mkdirSync, mkdtempSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { readNotice } from "../src/witness-log/erased.js";
import { keyLines, noticeLine } from "./witness-erasing.js";
import { makeHandover } from "../src/witness-log/handover.js";
import { KnownWitness } from "../src/witness-log/known.js";
import { Work, fileLine } from "../src/witness-log/partial.js";
import { HEADLESS_ORACLE } from "../src/witness-log/pins.js";
import { readEvidence } from "../src/witness-log/prooffile.js";
import { buildActionReceipt } from "../src/witness-log/receipt.js";
import { conclude } from "../src/witness-log/say.js";
import type { SaltSource } from "../src/witness-log/seal.js";
import { keyHash, keyHex, objectHash, signatureOver, type Strings } from "../src/witness-log/signed.js";
import { EXIT, parseLogId } from "../src/witness-log/state.js";
import { checkLink, predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { contentHash, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { SealedLog, WITNESS, comparePart, newKey, receipt, type Signer } from "./witness-sealed-helpers.js";
import { announce, cli, proofRows, put, textOf, world, type World } from "./witness-world.js";

let root: string;
let w: World;
const signer: Signer = { id: "w1", key: newKey() };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "we-"));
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
  vi.useRealTimers();
});
const fresh = (): string => mkdtempSync(join(root, "t-"));
const ago = (minutes: number): string => new Date(Date.now() - minutes * 60_000).toISOString();
// One receipt per count, each so many minutes ago, and the witness lists them.
function seen(l: SealedLog, counts: readonly number[], minutes = counts.map((_, i) => 10 * (counts.length - i))): WitnessReceipt[] {
  const out: WitnessReceipt[] = [];
  counts.forEach((n, i) => out.push(receipt(l, n, out.at(-1) ?? null, signer, ago(minutes[i]!))));
  w.rows.push(...out);
  return out;
}
const given = (l: SealedLog, rs: readonly WitnessReceipt[], text = textOf(l), more: readonly object[] = []): string => put(fresh(), "agent.log", text, [...proofRows(l, rs), ...more]);
// A log with the same keys, for what somebody else puts at the same numbers.
function twin(l: SealedLog, ...texts: string[]): SealedLog {
  const t = new SealedLog();
  Object.assign(t, { header: l.header, id: l.id, salts: l.salts });
  return t.add(...texts);
}

it("a folder that came with a log, with another address under Headless Oracle's own name, isn't asked (f1c)", async () => {
  const thief: Signer = { id: "w1", key: newKey() };
  const l = new SealedLog().add("a", "CHANGED");
  const rs = [receipt(l, 2, null, thief, ago(5), { witness: HEADLESS_ORACLE.name })];
  w.rows = rs;
  const path = given(l, rs);
  const own = join(path, "..", ".witness", "agent.log");
  mkdirSync(own, { recursive: true });
  writeFileSync(join(own, "key.json"), JSON.stringify({ header: l.header, jwk: l.key.export({ format: "jwk" }), reading_key: l.readingKey.toString("hex"), witness: { name: HEADLESS_ORACLE.name, url: w.url, keys: [{ id: "w1", hex: keyHex(thief.key) }], next: null } }));
  const before = w.asked.length;
  expect(await cli(["check", path], {})).toMatchObject({ code: 2, first: expect.stringMatching(/^NOT CHECKED: this log's own folder names another witness/) });
  expect(w.asked.length).toBe(before);
});

it("a reading key that is written a moment after its receipt was listed is waited for (f2d)", async () => {
  const l = new SealedLog().add("a", "b", "c");
  const rs = seen(l, [2, 3]);
  const path = given(l, rs.slice(0, 1));
  w.hook = (at) => {
    if (at.endsWith("/keys")) setTimeout(() => put(join(path, ".."), "agent.log", textOf(l), proofRows(l, rs)), 100);
    return undefined;
  };
  expect(await cli(["check", path], { id: l.id }, w, signer)).toMatchObject({ code: 0 });
});

it("a receipt under the third key counts, and an unsigned key change doesn't (f3d, f3e)", async () => {
  const [k2, k3] = [newKey(), newKey()];
  const h1 = makeHandover({ witness: WITNESS, previous: null, from: { id: "w1", hex: keyHex(signer.key) }, toId: "w2", reason: "planned", effectiveAt: ago(100), lastBatch: null, next: keyHash(keyHex(k3)) }, k2, signer.key);
  const h2 = makeHandover({ witness: WITNESS, previous: h1, from: { id: "w2", hex: keyHex(k2) }, toId: "w3", reason: "planned", effectiveAt: ago(50), lastBatch: null, next: keyHash(keyHex(newKey())) }, k3, k2);
  const flags = { "witness-next-key": keyHash(keyHex(k2)) };
  const l = new SealedLog().add("a");
  w.handovers = [h1, h2];
  w.rows = [receipt(l, 1, null, { id: "w3", key: k3 }, ago(5))];
  expect(await cli(["check", given(l, w.rows as WitnessReceipt[])], { id: l.id, ...flags }, w, signer)).toMatchObject({ code: 0 });
  // The first change with another name for the first key, which nobody signed: under it no
  // receipt of the first key would count.
  w.handovers = [];
  w.rows = [];
  const rs = seen(l, [1]);
  expect(await cli(["check", given(l, rs, textOf(l), [{ ...h1, from_key_id: "evil" } as Strings])], { id: l.id, ...flags }, w, signer)).toMatchObject({ code: 0 });
});

it("no list of the witness's keys is no answer: not for check, --max-age or verify, and 404 isn't one from Headless Oracle (f7b, f7c, f7d, f7e)", async () => {
  const l = new SealedLog().add("a", "b");
  const rs = seen(l, [2], [1]);
  const path = given(l, rs);
  const doc = join(fresh(), "r.json");
  writeFileSync(doc, JSON.stringify(buildActionReceipt(l.tree, parseLogId(l.id), 1, rs[0]!, l.salts.salt(1)!)));
  const entry = join(fresh(), "e");
  writeFileSync(entry, "a");
  const flags: [string[], Record<string, string>][] = [[["check", path], { id: l.id }], [["check"], { id: l.id, "max-age": "24h" }], [["verify", doc], { entry }]];
  for (const [a, f] of flags) expect(await cli(a, f, w, signer)).toMatchObject({ code: 0 });
  for (const answer of [{ status: 500, body: "x" }, { status: 200, body: {} }, { status: 200, body: { handovers: "none" } }, { status: 200, body: "[]" }]) {
    w.hook = (at) => (at.endsWith("/keys") ? answer : undefined);
    for (const [a, f] of flags) expect(await cli(a, f, w, signer), `${a[0]}, ${JSON.stringify(answer)}`).toMatchObject({ code: 3, first: expect.stringMatching(/^NOT CHECKED: .*key/) });
  }
  const real = globalThis.fetch;
  globalThis.fetch = (async () => new Response("no", { status: 404 })) as typeof fetch;
  try {
    const ho = new KnownWitness(HEADLESS_ORACLE);
    await ho.ask();
    expect(ho.asked).toBe(false);
    const another = new KnownWitness({ ...HEADLESS_ORACLE, url: "https://witness.example", name: WITNESS });
    await another.ask();
    expect(another.asked).toBe(true);
  } finally {
    globalThis.fetch = real;
  }
});

it("a note of where a file begins never takes the place of what the receipts show (f7h, f7i)", async () => {
  // It says that the file begins after the last receipt, so that nothing could be compared.
  const l = new SealedLog().add("a", "b", "c", "d");
  const rs = seen(l, [3]);
  const path = given(l, rs, "X\nb\nc\n", [...keyLines(l.header, l.salts, new Map(), 4, 10, l.key).map((x) => JSON.parse(x) as object), fileLine(twin(l, "a", "b", "c", "X").tree, 4, "agent.log")]);
  // Whoever has the newest file alone may have just that. So both are said, and it never passes.
  for (const flags of [{}, { from: "4" }]) expect(await cli(["check", path], { id: l.id, ...flags }, w, signer), JSON.stringify(flags)).toMatchObject({ code: 11, first: expect.stringMatching(/^SHORTER: where these entries begin isn't certain\. If the first is entry 4, as the proof file says, .* no receipt reaches those that are\. If it is entry 1, something in entries 1 to 2 was changed/) });
  // It says that it begins where fewer of its entries fit than from entry 1 on.
  const m = new SealedLog().add("x", "x", "x", "x", "y");
  const ms = seen(m, [1, 2, 3, 4, 5]);
  const r = await cli(["check", given(m, ms, "x\nx\nCHANGED\n", [fileLine(m.tree, 4, "agent.log")])], { id: m.id, json: true }, w, signer);
  expect(JSON.parse(r.out)).toMatchObject({ exit: 10, coveredThrough: 2, changed: { from: 3, through: 3 } });
});

it("the newest file alone, with a change before its first receipt, is CHANGED for whoever has only the proof file too", async () => {
  const l = new SealedLog().add("a", "b", "c", "d", "e");
  const rs = seen(l, [3, 5]);
  const rows = [fileLine(l.tree, 4, "agent.log")];
  expect(await cli(["check", given(l, rs, "d\ne\n", rows)], { id: l.id }, w, signer)).toMatchObject({ code: 11, first: "SHORTER: entries 4 to 5 are unchanged. Entries 1 to 3 are not in the files you gave. If these are all of the log's files, those entries were changed or taken out, and the owner has to explain it." });
  expect(await cli(["check", given(l, rs, "d\nE\n", rows)], { id: l.id }, w, signer)).toMatchObject({ code: 10 });
});

it("a missing receipt comes before QUIET, and --json says quiet beside it (f7j, a11)", async () => {
  const l = new SealedLog().add("a", "b", "c");
  const rs = seen(l, [2, 3], [4000, 3000]);
  w.rows = rs.slice(1);
  const r = JSON.parse((await cli(["check", given(l, rs.slice(1))], { id: l.id, "max-age": "24h", json: true }, w, signer)).out) as { text: string };
  expect(r).toMatchObject({ exit: 4, quiet: true });
  expect(r.text).toMatch(/^NOT CHECKED: A RECEIPT IS MISSING/);
  expect(r.text).toContain("Apart from that: QUIET: ");
});

it("a receipt that is exactly as old as allowed isn't too old (a01)", async () => {
  const now = Date.now();
  const l = new SealedLog().add("a");
  w.rows = [receipt(l, 1, null, signer, new Date(now - 3_600_000).toISOString())];
  vi.useFakeTimers({ now, toFake: ["Date"] });
  expect(await cli(["check"], { id: l.id, "max-age": "60m" }, w, signer)).toMatchObject({ code: 0 });
  vi.useFakeTimers({ now: now + 1, toFake: ["Date"] });
  expect(await cli(["check"], { id: l.id, "max-age": "60m" }, w, signer)).toMatchObject({ code: 9 });
});

it("the witness's two statements can't move the reader's screen (f9k)", async () => {
  const l = new SealedLog().add("a");
  const rs = seen(l, [1]);
  const two = ["x", "y\u009b2J\u202e\u2028UNCHANGED"].map((note): Strings => {
    const b: Strings = { type: "witness.anchor/1", witness: WITNESS, batch: "1", tree: "rfc6962-sha256", receipts: "1", root: tagged(contentHash(Buffer.from(note))), previous_batch_sha256: "", created_at: ago(5), public_key_id: "w1", note };
    return { ...b, signature: signatureOver(b, signer.key) };
  });
  const r = await cli(["check", given(l, rs, textOf(l), two)], { id: l.id }, w, signer);
  expect(r).toMatchObject({ code: 4, first: expect.stringMatching(/^NOT CHECKED: TWO HISTORIES/) });
  expect(r.out).toContain("y\\u009b2J\\u202e\\u2028UNCHANGED");
  expect(r.out).not.toMatch(/[\u009b\u202e\u2028]/);
});

it("a line of the owner's proof file that is being written at this moment stops nothing (f10f)", async () => {
  const l = new SealedLog().add("a", "b");
  const path = given(l, seen(l, [2]));
  appendFileSync(`${path}.witness`, '{"type":"witness.checkpoint/1","witn');
  expect(await cli(["check", path], { id: l.id }, w, signer)).toMatchObject({ code: 0, err: "" });
});

it("an older file that is written over while it is checked is read again, plain or packed, though it has its size and time back", async () => {
  const said = "Jane Doe ".repeat(100);
  const l = new SealedLog().add("a", said, "c");
  const gone = announce(l, [2]);
  l.add("e", "f");
  const lines = textOf(l, gone).split(/(?<=\n)/);
  const rs = seen(l, [3, 6]);
  const newer = put(fresh(), "agent.log", lines.slice(3).join(""), [...proofRows(l, rs), fileLine(l.tree, 4, "agent.log")]);
  const first = lines.slice(0, 3).join("");
  const packed = gzipSync(first);
  for (const [name, before, after] of [["agent.log.1", `${first.slice(0, 512)}${said.slice(510)}\nc\n`, first], ["agent.log.1.gz", Buffer.concat([Buffer.alloc(1), packed.subarray(1)]), packed]] as const) {
    const older = join(fresh(), name);
    writeFileSync(older, before);
    utimesSync(older, 1e9, 1e9);
    const { size, mtimeMs } = statSync(older);
    setTimeout(() => {
      writeFileSync(older, after);
      utimesSync(older, 1e9, 1e9);
    }, 150);
    expect(await cli(["check", older, newer], { id: l.id }, w, signer), name).toMatchObject({ code: 12, first: expect.stringMatching(/^ERASED: /) });
    expect(statSync(older)).toMatchObject({ size, mtimeMs });
  }
});

it("only entries that came together are told as first seen together, not one that waited longer (f11f)", async () => {
  const day = 1440;
  const l = new SealedLog().add("a", "b", "c", "d", "e", "f", "g");
  // Entries 2 and 3 came together after 30 days, entry 4 alone after 60, 5 to 7 at once.
  const rs = seen(l, [1, 3, 4, 7], [100 * day, 70 * day, 10 * day, 10 * day - 1]);
  const told = (await cli(["check", given(l, rs)], { id: l.id }, w, signer)).out.split("\n").filter((x) => x.includes("first seen together"));
  expect(told.map((x) => x.slice(0, 15))).toEqual(["Entries 5 to 7 ", "Entries 2 to 3 "]);
});

it("a reason of free words is no reason, so that no line of the log carries them (d03)", () => {
  const l = new SealedLog().add("a", "b");
  const line = (reason: string): Buffer => Buffer.from(noticeLine(l.header, [{ entry: 2, leaf: l.tree.leaf(1), reason }], l.key));
  expect(readNotice(line("request"), l.id)).toMatchObject([{ entry: 2, reason: "request" }]);
  expect(readNotice(line("Jane Doe asked, call her"), l.id)).toBeNull();
});

it("an announcement before the entry that it is about is none (d09)", async () => {
  const l = new SealedLog().add("a");
  const gone = announce(l, [3], undefined, () => twin(l, "a", "?", "c").tree.leaf(2));
  l.add("c", "d");
  const rs = seen(l, [2, 4]);
  const r = await cli(["check", put(fresh(), "agent.log", textOf(l, gone), proofRows(l, rs))], { id: l.id }, w, signer);
  expect(r).toMatchObject({ code: 10, first: expect.stringMatching(/^CHANGED: Entries 1 to 2 fit .* Something in entries 3 to 4 was changed/) });
});

it("one endless line of a proof file is given up at 1 MB (l07)", () => {
  const p = join(fresh(), "x.witness");
  writeFileSync(p, Buffer.alloc(40 << 20, 0x61));
  const told: string[] = [];
  const kept: number[] = [];
  const concat = vi.spyOn(Buffer, "concat").mockImplementation((list) => {
    const out = Buffer.allocUnsafe(list.reduce((n, b) => n + b.length, 0));
    let at = 0;
    for (const b of list) at += Buffer.from(b.buffer, b.byteOffset, b.length).copy(out, at);
    kept.push(out.length);
    return out;
  });
  try {
    readEvidence(p, true, true, (e) => void told.push(e.message));
  } finally {
    concat.mockRestore();
  }
  expect(told[0]).toContain("has more than 1 MB in line 1");
  expect(Math.max(...kept)).toBeLessThan(4 << 20);
});

it("notes of file beginnings that fit nothing cost no more than a check may compute (l09)", () => {
  const l = new SealedLog().add(...Array.from({ length: 20_000 }, () => "x"));
  const rs = seen(l, [19_999]);
  const hashes = Array.from({ length: 10_000 }, () => contentHash(Buffer.from("x")));
  let salts = 0;
  const counted = { salt: (n: number) => l.salts.salt(n), *walk(a: number, b: number) { for (const s of l.salts.walk(a, b)) { salts++; yield s; } } } as unknown as SaltSource;
  const hints = Array.from({ length: 60 }, (_, i) => ({ first: 9_000 + i, before: fileLine(l.tree, 9_000 + i, "x").before.map(() => Buffer.alloc(32, i)), firstLeaf: l.tree.leaf(8_999 + i) }));
  const work = new Work(80_000);
  expect(comparePart(hashes, counted, hints, rs, undefined, undefined, false, work)).toBeNull();
  expect(work.over).toBe(true);
  expect(salts).toBeLessThan(2 * hashes.length + 80_000);
}, 30_000);

it("--no-limits and the word that it is waiting reach the log before this one too (l13, p2h2)", async () => {
  const old = new SealedLog().add("a", "b");
  const log = new SealedLog();
  old.add(successorLine(old.header, 3, log.id, old.key));
  const was = seen(old, [3]);
  log.add(predecessorLine("closed", was[0]!), "c");
  const path = given(log, seen(log, [2], [1]));
  const before = given(old, was, textOf(old), [{ type: "note", text: "x".repeat(1_100_000) }]);
  const flags = { id: log.id, before };
  expect(await cli(["check", path], flags, w, signer)).toMatchObject({ code: 4, first: expect.stringContaining("more than 1 MB in line") });
  let refused = 0;
  w.hook = (at, q) => (at.endsWith("checkpoints") && q.get("session_id") === old.id.split("/")[1] && refused++ === 0 ? { status: 429, body: {}, headers: { "retry-after": "1" } } : undefined);
  const r = await cli(["check", path], { ...flags, "no-limits": true }, w, signer);
  expect(r.code).toBe(5); // the closing line is signed with the log's own key only
  expect(r.first).toContain("NOT CONFIRMED");
  expect(r.err).toMatch(/wait/i);
}, 20_000);

it("a small packed file that holds more than a million lines is no entry to read for verify or keepers (l15)", async () => {
  const l = new SealedLog().add("a", "b");
  const rs = seen(l, [2], [1]);
  const doc = join(fresh(), "r.json");
  writeFileSync(doc, JSON.stringify(buildActionReceipt(l.tree, parseLogId(l.id), 1, rs[0]!, l.salts.salt(1)!)));
  const big = join(fresh(), "x.log.gz");
  writeFileSync(big, gzipSync("z\n".repeat(1_200_000)));
  const r = await cli(["verify", doc], { entry: big }, w, signer);
  expect(r).toMatchObject({ code: 4 });
  expect(r.out).toContain("too many for a file of its size");
  const k = await cli(["keepers", big], { id: l.id, receipts: `${given(l, rs)}.witness` }, w, signer);
  expect(k.first).toMatch(/^CHANGED: /);
  expect(k.out).not.toContain("1200000");
}, 60_000);

it("a closing line under the recovery key confirms a new log only from where that log says it goes on (k13)", () => {
  const l = new SealedLog().add("a", "b", "c", "d", "e");
  const [r] = seen(l, [5]);
  const claim = { logId: l.id, reason: "key_lost" as const, entries: 5, root: r!["last_entry_hash"]!, receiptSha256: objectHash(r!) };
  const link = (entry: number) => checkLink("new/id", claim, [r!], { successor: "new/id", entry, after: 0, recovery: true, notices: 0 });
  expect(link(6)).toMatchObject({ confirmed: true });
  expect(link(5)).toMatchObject({ confirmed: false, disproved: false });
});

it("the closing note says that a copy of the log's key was enough, and not so for a recovery key (f6f)", async () => {
  for (const recovery of [false, true]) {
    const k = newKey();
    const l = new SealedLog(recovery ? keyHash(keyHex(k)) : "").add("a");
    l.add(successorLine(l.header, 2, new SealedLog().id, recovery ? k : l.key));
    const r = await cli(["check", given(l, seen(l, [2]))], { id: l.id }, w, signer);
    expect(r).toMatchObject({ code: 0 });
    expect(r.out).toContain(`Closed with entry 2: whoever holds this log's ${recovery ? "recovery " : ""}key says`);
    expect(r.out.includes("Whoever had a copy of that key could have written this.")).toBe(!recovery);
  }
});

it("the same finding of two parts is said once (c05)", () => {
  const f = (first: string, exit: number) => ({ exit, verdict: "X", first });
  expect(conclude([f("X: b", EXIT.unreachable), f("X: a", EXIT.changed), f("X: b", EXIT.unreachable)]).text).toBe("X: a\nApart from that: X: b");
});

it("an honest erasure is no change, wherever its announcement stands among what was given", async () => {
  const l = new SealedLog().add("a", "Jane 0", "start", "x", "y", "start", "Jane 1", "z", "start");
  const gone = announce(l, [2, 7]);
  const lines = textOf(l, gone).split(/(?<=\n)/);
  const rs = seen(l, [2, 7]);
  const rows = [...proofRows(l, rs, gone), ...[3, 6, 8, 9].map((n) => fileLine(l.tree, n, "agent.log"))];
  const check = (files: string[], flags = {}): ReturnType<typeof cli> => cli(["check", ...files], { id: l.id, ...flags }, w, signer);

  // The last line lost its line break.
  expect(await check([put(fresh(), "agent.log", lines.join("").slice(0, -1), rows)])).toMatchObject({ code: 12, out: expect.stringContaining("Entries 2, 7 erased: announced in entry 10, which has no receipt yet") });
  // The file is damaged there, and nobody asked for more than what comes before it.
  const dir = fresh();
  put(dir, "agent.log.gz", "", rows);
  const packed = gzipSync(lines.join(""), { level: 0 });
  packed[packed.length - 20]! ^= 1;
  writeFileSync(join(dir, "agent.log.gz"), packed);
  expect(await check([join(dir, "agent.log.gz")], { through: "7" })).toMatchObject({ code: 4, out: expect.stringMatching(/^NOT CHECKED: [^\n]*is damaged[^]*\nApart from that: ERASED: /) });
  // Two files are missing, so the others are looked at one by one. The newest begins like an older one, but
  // it announces what comes after that place.
  const parts = [lines.slice(8), lines.slice(5, 7), lines.slice(0, 2)].map((x, i) => put(join(root, "one-by-one"), `part-${i}.log`, x.join(""), rows));
  const r = await check(parts);
  expect(r, r.out).toMatchObject({ code: 11, out: expect.stringContaining("Entry 2 erased: announced in another of the files given.") });
  expect(r.out).toContain(`so: ${parts[2]} ${parts[1]} ${parts[0]}\n`);
  expect(r.out).not.toContain("NOT ERASED");
});

it("a file is not taken for a later one that begins alike, as every erased entry does", async () => {
  const l = new SealedLog().add("a", "Jane 1", "c", "d", "Jane 2", "e");
  const gone = announce(l, [2, 5]);
  l.add("f");
  const rs = seen(l, [1, 2, 5, 6]);
  const rows = [...proofRows(l, rs, gone), fileLine(l.tree, 2, "agent.log.1"), fileLine(l.tree, 5, "agent.log")];
  const path = put(fresh(), "agent.log.1", textOf(l, gone).split(/(?<=\n)/).slice(1, 4).join(""), rows);
  // Up to there, one entry at number 5 reaches as far as the receipts do.
  const r = await cli(["check", path], { id: l.id, from: "2", through: "5" }, w, signer);
  expect(r, r.out).toMatchObject({ code: 11, first: expect.stringContaining("entry 2 is unchanged") });
  // Without a receipt that shows where it does belong, too.
  w.rows = [];
  const few = seen(l, [1, 5, 6]);
  const alone = put(fresh(), "agent.log.1", textOf(l, gone).split(/(?<=\n)/).slice(1, 4).join(""), [...proofRows(l, few, gone), ...rows.filter((x) => JSON.stringify(x).includes('"witness.file/1"'))]);
  const q = await cli(["check", alone], { id: l.id, through: "5" }, w, signer);
  expect(q, q.out).toMatchObject({ code: 11 });
  expect(q.out).not.toContain("entry 5 is unchanged");
});
