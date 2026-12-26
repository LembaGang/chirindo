// Random rotated logs, handed over in every way that people and dishonest owners do it: all files
// or some, in any order, copied at different moments, without the last line break, packed and cut
// or with a wrong byte, with lines that repeat, with erased entries among them, with false notes of where files begin, with other
// logs before them, and looked at from any place up to any other. What is right is worked out
// here from the lines alone:
//
// - all files given in their order, and an entry that a receipt covers was changed, moved or taken
//   out of what was asked for: never 0, 2, 5, 7, 8 or 12;
// - only true copies given, whatever is missing and however they are ordered: never 10;
// - every entry that an answer calls unchanged says what the log says at that number.
//
// SEEDS=<n> and FROM=<seed> for more than the few that run every time; SEEDS=1 shows the answers.

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, expect, it } from "vitest";
import { filler, isFiller, type Erased } from "../src/witness-log/erased.js";
import { fileLine } from "../src/witness-log/partial.js";
import { sealedLeaf } from "../src/witness-log/seal.js";
import { sha256 } from "../src/witness-log/signed.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { LogTree } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { Dice } from "./witness-dice.js";
import { SealedLog, at, newKey, receipt, type Signer } from "./witness-sealed-helpers.js";
import { hurry } from "./witness-rotation-ways.js";
import { announce, cli, jsonl, proofRows, put, world, type World } from "./witness-world.js";

const SEEDS = Number(process.env["SEEDS"] ?? 100);
const FROM = Number(process.env["FROM"] ?? 1);
const signer: Signer = { id: "w1", key: newKey() };
let root = "";
let w: World;
let calm: () => void;
beforeAll(async () => {
  calm = hurry(); // a check looks again a moment later whether a file is still being written
  root = mkdtempSync(join(tmpdir(), "wp-"));
  w = await world();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});

interface Log {
  l: SealedLog;
  text: string[]; // the entries as the witness saw them, and what is there now for the erased ones
  gone: Map<number, Erased>;
  starts: number[]; // the number of each file's first entry
  rs: WitnessReceipt[];
  top: number;
}

let clock = 0;
function make(d: Dice, first?: string, last?: (l: SealedLog) => string): Log {
  const l = new SealedLog();
  const text: string[] = [];
  const starts: number[] = [];
  const add = (x: string): void => void (l.add(x), text.push(x));
  const kinds = d.often(0.6) ? 1 + d.below(3) : 0; // how many different lines there are; 0 for no two alike
  const head = d.often(0.4);
  const line = (): string => (kinds > 0 && !d.often(0.1) ? (d.often(0.05) ? filler(4).toString() : `ok ${d.below(kinds)}`) : `entry ${text.length + 1} ${d.below(1e6)}`);
  for (let f = 1 + d.below(4); f > 0; f--) {
    starts.push(text.length + 1);
    if (first !== undefined && text.length === 0) add(first);
    if (head) add("start");
    for (let k = d.below(7) + (head ? 0 : 1); k > 0; k--) add(line());
  }
  const gone = new Map<number, Erased>();
  if (d.often(0.4)) {
    const some = text.map((_, i) => i + 1).filter((n) => (n > 1 || first === undefined) && d.often(0.3));
    for (const [n, e] of some.length === 0 ? [] : announce(l, some)) gone.set(n, e);
    if (some.length > 0) text.push(String(l.entries.at(-1)));
    for (const n of some) text[n - 1] = filler(text[n - 1]!.length).toString();
    for (let k = d.below(3); k > 0; k--) add(line());
  }
  if (last !== undefined) add(last(l));
  const ends = new Set<number>(d.often(0.6) || last !== undefined ? [text.length] : [Math.max(1, text.length - d.below(5))]);
  if (gone.size > 0) ends.add(Math.max(...gone.keys())); // only what has a receipt is erased
  for (let k = d.below(5); k > 0; k--) ends.add(1 + d.below(Math.max(...ends)));
  const rs: WitnessReceipt[] = [];
  for (const n of [...ends].sort((a, b) => a - b)) rs.push(receipt(l, n, rs.at(-1) ?? null, signer, at(clock++)));
  return { l, text, gone, starts, rs, top: Math.max(...ends) };
}

// Where file `i` ends.
const endOf = (g: Log, i: number): number => (g.starts[i + 1] ?? g.text.length + 1) - 1;
const fileOf = (g: Log, i: number): string[] => g.text.slice(g.starts[i]! - 1, endOf(g, i));

// What a dishonest owner makes of the files. The number of files stays.
function spoil(d: Dice, files: string[][]): void {
  for (let k = 1 + d.below(3); k > 0; k--) {
    const i = d.below(files.length);
    const f = files[i]!;
    const j = d.below(Math.max(1, f.length));
    const other = d.of(files);
    const roll = d.next();
    if (roll < 0.25 && f.length > 0) f[j] = d.often(0.5) ? "TRANSFER 1,000,000" : (d.of(files.flat()) ?? "x");
    else if (roll < 0.4) f.splice(j, 1 + d.below(3));
    else if (roll < 0.5) f.splice(j, 0, d.often(0.5) ? "put in" : (d.of(files.flat()) ?? "x"));
    else if (roll < 0.6 && f.length > 1) f.splice(d.below(f.length - 1), 0, ...f.splice(j, 1));
    else if (roll < 0.75) files[i] = [...other.slice(d.below(2))];
    else if (roll < 0.85) files.splice(i, 0, ...files.splice(d.below(files.length), 1));
    else if (roll < 0.95) f.push(...Array.from({ length: 1 + d.below(4) }, () => d.of([...files.flat(), "more"])));
    else f.length = 0;
  }
}

interface Handed {
  paths: string[];
  files: (readonly string[])[];
  // The lines in the files given, in the order given.
  lines: string[];
  readable: boolean;
  // A wrong byte in a packed file, or its end missing.
  hurt: boolean;
}

// Writes the files `take` in that order, each as text or packed, and the proof file.
function hand(d: Dice, dir: string, g: Log, files: readonly string[][], take: readonly number[], o: { hurt: boolean; rows: (object | string)[]; named: boolean }): Handed & { proof: string } {
  const out: Handed = { paths: [], files: [], lines: [], readable: true, hurt: false };
  const n = files.length;
  const names = files.map((_, i) => (o.named ? (i === n - 1 ? "agent.log" : `agent.log.${n - 1 - i}`) : `part-${"abcdefgh"[(i * 5) % 8]}`));
  for (const i of take) {
    const lines = files[i]!;
    out.files.push(lines);
    out.lines.push(...lines);
    // The last line break can get lost.
    const text = lines.map((x) => `${x}\n`).join("").slice(0, d.often(0.2) ? -1 : undefined);
    if (!d.often(o.hurt ? 0.6 : 0.1)) {
      out.paths.push(put(dir, names[i]!, text));
      continue;
    }
    let gz = gzipSync(text);
    if (o.hurt && d.often(0.7)) {
      out.hurt = true;
      out.readable = false;
      if (d.often(0.4)) gz = gz.subarray(0, d.below(gz.length));
      else if (d.often(0.9)) gz[d.below(gz.length)]! ^= 1 << d.below(8);
      else gz = Buffer.concat([gz, Buffer.from("junk".slice(0, 1 + d.below(4)))]);
    }
    const p = put(dir, `${names[i]!}.gz`, "");
    writeFileSync(p, gz);
    out.paths.push(p);
  }
  return { ...out, proof: put(dir, "agent.log.witness", jsonl(o.rows)) };
}

const PASS = [0, 2, 5, 7, 8, 12];
// What an answer about true copies says when nothing is wrong.
const fine = (g: Log): number[] => (g.gone.size > 0 ? [0, 5, 12] : [0, 5]);
const same = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((x, i) => x === b[i]);

// Whether that is what the log has as entry `n`. How long an erased one was, nobody can tell.
const is = (g: Log, line: string | undefined, n: number): boolean => line === g.text[n - 1] || (line !== undefined && g.gone.has(n) && isFiller(Buffer.from(line)));

// Whether these lines, the first of them being number `s`, are those of the log up to `through`.
const fitsFrom = (g: Log, lines: readonly string[], s: number, through: number): boolean => through - s + 1 <= lines.length && lines.slice(0, through - s + 1).every((x, i) => is(g, x, s + i));

function* orders<T>(files: readonly T[]): Generator<T[]> {
  if (files.length === 0) yield [];
  for (let i = 0; i < files.length; i++) for (const rest of orders([...files.slice(0, i), ...files.slice(i + 1)])) yield [files[i]!, ...rest];
}

// Whether what was asked for differs from what the witness saw. When only the files' names were
// exchanged, the answer that they stand in the wrong order is the right one.
function altered(g: Log, files: readonly (readonly string[])[], from: number, through: number): boolean {
  const last = Math.max(0, ...g.rs.map((r) => Number(r["count"])).filter((n) => n <= through));
  const lines = files.flat();
  for (let n = from; n <= last; n++) if (!is(g, lines[n - 1], n)) return !onlyNewer(g, lines, from, last) && ![...orders(files)].some((o) => fitsFrom(g, o.flat(), 1, g.top));
  return false;
}

// The one thing that nobody can tell from newer files given alone: the older part was taken away
// or made into a copy of the newer one, so that nothing is left of how the log began, and what was
// asked for stands there whole, right at the beginning.
function onlyNewer(g: Log, lines: readonly string[], from: number, last: number): boolean {
  if (g.rs.some((r) => fitsFrom(g, lines, 1, Number(r["count"])))) return false;
  for (let s = 2; s <= from; s++) {
    let half = 1;
    while (half * 2 <= s - 1) half *= 2;
    if (last >= s && fitsFrom(g, lines, s, last) && !fitsFrom(g, lines, 1, half)) return true;
  }
  return false;
}

async function answer(paths: string[], flags: Record<string, string>): Promise<{ code: number; first: string; out: string; json: Record<string, any> }> {
  const r = await cli(["check", ...paths], { ...flags, json: true }, w, signer);
  const json = JSON.parse(r.out) as Record<string, any>;
  if (SEEDS === 1) console.log(paths.map((p) => p.replace(root, "")).join(" "), flags, r.code, json["text"]);
  expect(json["exit"]).toBe(r.code);
  return { code: r.code, first: (json["text"] as string).split("\n")[0]!, out: json["text"] as string, json };
}

// What the answer calls unchanged is what the log says there, and is in the files given.
function literally(g: Log, { files, lines }: Handed, r: { json: Record<string, any>; first: string; out: string; code: number }, why: string): void {
  const { first, coveredThrough: through } = r.json as { first: number; coveredThrough: number };
  const claims = [...r.out.matchAll(/((?:entr(?:y|ies) \d+(?: to \d+)?(?:, | and )?)+) (?:is|are) (?:unchanged|what the witness saw)/gi)].flatMap((m) => [...m[1]!.matchAll(/(\d+)(?: to (\d+))?/g)]).map((m) => [Number(m[1]), Number(m[2] ?? m[1])] as const);
  // In the order that the answer goes by, when it isn't the one given.
  const other = /oldest first, so:|leave it out/.test(r.out);
  if (through >= first && !other) expect(fitsFrom(g, lines, first, through), `entries ${first} to ${through} ${why}`).toBe(true);
  for (const [a, b] of claims) {
    const there = [...orders(files)].some((o) => o.flat().some((_, k, all) => fitsFrom(g, all.slice(k), a, b)));
    expect(there && b <= g.text.length, `entries ${a} to ${b} ${why}`).toBe(true);
  }
  if (r.code !== 0) return;
  const m = /^UNCHANGED: entr(?:y|ies) (\d+)(?: to (\d+))? /.exec(r.first);
  expect([Number(m?.[1]), Number(m?.[2] ?? m?.[1])], why).toEqual([first, through]);
}

// And those that once went wrong.
const ONCE = process.env["FROM"] === undefined ? [9780783, 9780985, 9781008, 9782472, 9782481, 9794790, 9796884, 9920574, 9968394] : [];
const seeds = [...Array.from({ length: SEEDS }, (_, i) => FROM + i), ...ONCE];
async function each(f: (d: Dice, dir: string) => Promise<void>): Promise<void> {
  const wrong: string[] = [];
  for (const seed of seeds) {
    const dir = mkdtempSync(join(root, "s-"));
    try {
      await f(new Dice(seed * 7919), dir);
    } catch (e) {
      wrong.push(`seed ${seed}: ${(e as Error).message}`);
    }
    rmSync(dir, { recursive: true, force: true });
    if (wrong.length === 12) break;
  }
  if (wrong.length > 0) throw new Error(wrong.join("\n\n"));
}
const LONG = 60_000 + SEEDS * 2_000;
const said = (n: Record<string, number>): void => {
  if (SEEDS >= 10_000) for (const [what, k] of Object.entries(n)) expect(k, what).toBeGreaterThan(0);
  if (SEEDS > 400) console.log(FROM, n);
};

const notes = (g: Log): object[] => g.starts.slice(1).map((s) => fileLine(g.l.tree, s, "agent.log"));

// Notes that somebody made up, for the lines as they are in the files.
function falseNotes(d: Dice, g: Log, lines: readonly string[]): object[] {
  const out: object[] = [];
  const mine = new LogTree();
  lines.forEach((x, i) => mine.add(sealedLeaf(g.l.salts.salt(i + 1)!, sha256(x))));
  for (let k = d.below(4); k > 0; k--) {
    const tree = d.often(0.5) || mine.size === 0 ? g.l.tree : mine;
    const s = 1 + d.below(tree.size);
    const first = lines[d.often(0.7) ? 0 : d.below(Math.max(1, lines.length))] ?? "x";
    out.push({ ...fileLine(tree, s, "agent.log"), first_leaf: `sha256:${sealedLeaf(g.l.salts.salt(s)!, sha256(first)).toString("hex")}` });
  }
  return out;
}

function wishes(d: Dice, g: Log, n: number): Record<string, string> {
  const most = Math.max(n, g.text.length) + 1;
  const from = d.often(0.5) ? d.of([...g.starts, 1 + d.below(most)]) : undefined;
  const through = d.often(0.4) ? (from ?? 1) + d.below(most - (from ?? 1) + 1) : undefined;
  return { ...(from === undefined ? {} : { from: String(from) }), ...(through === undefined ? {} : { through: String(through) }) };
}

const why = (g: Log, lines: readonly string[], flags: Record<string, string>, r: { code: number; out: string }): string =>
  `${JSON.stringify({ ...flags, id: undefined, receipts: undefined })} -> ${r.code} ${r.out.split("\n").slice(0, 3).join(" / ")}\nlog:   ${g.text.map((x, i) => `${g.starts.includes(i + 1) ? "| " : ""}${x.slice(0, 20)}`).join(", ")}\ngiven: ${lines.map((x) => x.slice(0, 20)).join(", ")}\nreceipts ${g.rs.map((r) => r["count"]).join()}`;

it("all files in their order: what was changed, moved or taken out never reads as fine", async () => {
  const seen = { altered: 0, wished: 0, onlyNewer: 0, hurt: 0, fine: 0, before: 0 };
  await each(async (d, dir) => {
    const g = make(d);
    w.rows = g.rs;
    const files = g.starts.map((_, i) => fileOf(g, i));
    spoil(d, files);
    const all = files.flat();
    const rows = [...proofRows(g.l, g.rs, g.gone), ...(d.often(0.85) ? notes(g) : []), ...(d.often(0.4) ? falseNotes(d, g, all) : [])];
    const h = hand(d, dir, g, files, files.map((_, i) => i), { hurt: d.often(0.25), rows, named: d.often(0.8) });
    const flags: Record<string, string> = { id: g.l.id, receipts: h.proof, ...wishes(d, g, all.length) };
    const r = await answer(h.paths, flags);
    const [from, through] = [Number(flags["from"] ?? 1), Number(flags["through"] ?? Infinity)];
    const text = why(g, all, flags, r);
    if (h.hurt) seen.hurt++;
    if (altered(g, files, from, through)) {
      seen.altered++;
      if (flags["from"] !== undefined || flags["through"] !== undefined) seen.wished++;
      // An erased entry is told before a file that can't be read, and that one all the same.
      if (r.code !== 12 || !h.hurt || !r.out.includes("NOT CHECKED: ")) expect(PASS, text).not.toContain(r.code);
    } else seen.fine++;
    if (from > 1 && onlyNewer(g, all, from, g.top)) seen.onlyNewer++;
    if (h.readable) literally(g, h, r, text);
  });
  said({ ...seen, before: 1 });
}, LONG);

it("true copies: whatever is missing, however they are ordered, an honest owner is never accused", async () => {
  const seen = { right: 0, erased: 0, silent: 0, some: 0, mixed: 0, older: 0, twice: 0, hurt: 0, newer: 0 };
  await each(async (d, dir) => {
    const g = make(d);
    w.rows = g.rs;
    const files = g.starts.map((_, i) => fileOf(g, i));
    // The newest file was copied some time ago. What a copy has as erased, it has announced.
    const older = d.often(0.3);
    const newest = files.at(-1)!;
    const least = newest.findIndex((x) => [...g.gone.values()].some((e) => e.line === x)) + 1;
    if (older) newest.length = least + d.below(newest.length - least + 1);
    // Or it still is what was rotated since, and both are given.
    const twice = !older && g.gone.size === 0 && files.length > 1 && d.often(0.1);
    if (twice) files[files.length - 1] = files.at(-2)!.slice(0, 1 + d.below(files.at(-2)!.length));
    let take = files.map((_, i) => i);
    const some = d.often(0.5);
    if (some) take = take.filter(() => d.often(0.6));
    if (take.length === 0) take = [d.below(files.length)];
    const mixed = d.often(0.4);
    const right = [...take];
    if (mixed) take = take.map((x) => [d.next(), x] as const).sort((a, b) => a[0] - b[0]).map(([, x]) => x);
    const named = d.often(0.8);
    const h = hand(d, dir, g, files, take, { hurt: d.often(0.15), rows: [...proofRows(g.l, g.rs, g.gone), ...notes(g)], named });
    const flags: Record<string, string> = { id: g.l.id, receipts: h.proof, ...(d.often(0.5) ? wishes(d, g, h.lines.length) : {}) };
    const r = await answer(h.paths, flags);
    const text = `files ${take.map((x) => x + 1).join()} of ${files.length} ${why(g, h.lines, flags, r)}`;
    if (h.hurt) {
      seen.hurt++;
      // A packed file that its own checksum doesn't fit may say anything.
      if (r.code === 10) expect(r.out, text).toMatch(/cut short|damaged|something after its end/);
      return;
    }
    // Announced behind all receipts, in a file that wasn't given: nothing outside speaks for the owner.
    const silent = [...g.gone.values()].some((e) => g.text.indexOf(e.line) >= g.top && !h.lines.includes(e.line));
    if (silent) seen.silent++;
    else expect(r.code, text).not.toBe(10);
    literally(g, h, r, text);
    if (g.gone.size > 0) seen.erased++;
    if (older) seen.older++;
    if (twice) seen.twice++;
    const inOrder = same(right.map(String), take.map(String));
    if (!inOrder) seen.mixed++;
    if (some) seen.some++;
    const [from, through] = [Number(flags["from"] ?? 1), Number(flags["through"] ?? Infinity)];
    // Nothing is missing, nothing is wrong.
    if (inOrder && right.length === files.length && !older && !twice) {
      seen.right++;
      expect(fine(g), text).toContain(r.code);
      const erased = [...g.gone.keys()].some((n) => n <= g.top);
      if (from === 1 && through === Infinity && erased) expect(r.code, text).toBe(12);
      if (!erased && from === 1 && through >= g.text.length && g.top === g.text.length && through !== Infinity === (through > g.text.length)) expect(r.code, text).toBe(5);
      if (!erased && from === 1 && through === Infinity) expect(r.code, text).toBe(g.top === g.text.length ? 0 : 5);
    }
    // The newer files alone, by whoever wants just those: as good as all, when they don't begin like the log.
    const s = g.starts[right[0]!]!;
    if (inOrder && s > 1 && from >= s && from <= g.top && g.rs.some((x) => Number(x["count"]) >= from && Number(x["count"]) <= through) && right.length === files.length - right[0]! && !older && !twice && !g.rs.some((x) => fitsFrom(g, h.lines, 1, Number(x["count"]))) && h.lines[0] !== g.text[0]) {
      seen.newer++;
      expect(fine(g), text).toContain(r.code);
    }
  });
  said(seen);
}, LONG);

it("logs before this one: each that is named stands by itself", async () => {
  const seen = { altered: 0, broken: 0, unnamed: 0, chain: 0 };
  await each(async (d, dir) => {
    // Up to four logs, each going on from the one before, or not.
    const logs: Log[] = [];
    let named = true;
    for (let k = 2 + d.below(3); k > 0; k--) {
      const old = logs.at(-1);
      named = old !== undefined && d.often(0.8);
      logs.push(make(d, named ? predecessorLine("closed", old!.rs.at(-1)!) : undefined, k > 1 ? (l) => successorLine(l.header, l.entries.length + 1, new SealedLog().id, l.key) : undefined));
    }
    w.rows = logs.flatMap((g) => g.rs);
    const before: string[] = [];
    let wrong = false;
    let more = false; // whole files exchanged, or entries after the closing line
    let broken = false;
    let last: string[] = [];
    let id = "";
    logs.forEach((g, i) => {
      const newest = i === logs.length - 1;
      const files = g.starts.map((_, k) => fileOf(g, k));
      const bad = !newest && d.often(0.4);
      if (bad) spoil(d, files);
      const lines = files.flat();
      const name = `log${i}.log`;
      const paths = files.map((f, k) => put(join(dir, String(i)), k === files.length - 1 ? name : `${name}.${files.length - 1 - k}`, f.map((x) => `${x}\n`).join("")));
      const fault = !newest && d.often(0.25) ? d.of(["none", "damaged", "gone"] as const) : undefined;
      if (fault !== "none") writeFileSync(`${paths.at(-1)!}.witness`, (fault === "damaged" ? "x" : "") + jsonl([...proofRows(g.l, g.rs, g.gone), ...notes(g)]));
      if (fault === "gone") rmSync(paths.at(-1)!);
      if (newest) [last, id] = [paths, g.l.id];
      else {
        before.push(...paths);
        if (fault !== undefined) broken = true;
        else if (bad && altered(g, files, 1, Infinity)) wrong = true;
        if (!same(lines, g.text)) more = true;
      }
    });
    // Whole logs in another order: each still has its own files together.
    const r = await cliBefore(last, before, id);
    const text = `${r.code} ${r.out.split("\n").slice(0, 6).join(" / ")}`;
    if (broken) seen.broken++;
    if (!named) seen.unnamed++;
    else seen.chain++;
    if (wrong) {
      seen.altered++;
      expect([10, 11], text).toContain(r.code);
    } else if (!broken && !more) expect(r.code, text).not.toBe(10);
    if (broken) expect([0, 5], text).not.toContain(r.code);
  });
  said(seen);
}, LONG);

async function cliBefore(paths: string[], before: string[], id: string): Promise<{ code: number; out: string }> {
  const { runWitnessCli } = await import("../src/witness-log/command.js");
  const { keyHex } = await import("../src/witness-log/signed.js");
  const { WITNESS } = await import("./witness-sealed-helpers.js");
  let out = "";
  const flags = new Map<string, string | true>(Object.entries({ id, witness: w.url, "witness-key": keyHex(signer.key), "witness-name": WITNESS, before: before.at(-1)! }));
  const code = await runWitnessCli({ positional: ["check", ...paths], flags, multi: new Map([["before", before]]) }, { out: (t) => void (out += t), err: (t) => void (out += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  if (SEEDS === 1) console.log(before, out);
  return { code, out };
}
