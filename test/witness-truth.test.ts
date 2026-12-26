// Random logs whose truth is known, handed over with random hostile things beside them, some
// signed with the log's own key. Whatever is handed over: entries that contradict a receipt
// that the witness lists read CHANGED or SHORTER, in the first line and in the exit code; an
// erasure passes for one only when it is announced, and is dated by a receipt that covers the
// announcement and that the entries fit; and an honest log is never accused.
//
// What is right is worked out here from the entries, the true salts and the receipts alone.
// SEEDS=<n> and FROM=<seed> for more than the few that run every time; SEEDS=1 shows a whole answer.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { jcs } from "../src/vendor/recorder/index.js";
import { isFiller, type Erased } from "../src/witness-log/erased.js";
import { noticeLine } from "./witness-erasing.js";
import { fileLine } from "../src/witness-log/partial.js";
import { readingKeyLine, sealedLeaf } from "../src/witness-log/seal.js";
import { keyHex, sha256, signatureOver } from "../src/witness-log/signed.js";
import { predecessorLine, successorLine } from "../src/witness-log/successor.js";
import { LogTree, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";
import { Dice } from "./witness-dice.js";
import { SealedLog, at, newKey, receipt, type Signer } from "./witness-sealed-helpers.js";
import { hurry } from "./witness-rotation-ways.js";
import { cli, jsonl, proofRows, put, world, type Ran, type World } from "./witness-world.js";

const SEEDS = Number(process.env["SEEDS"] ?? 60);
const FROM = Number(process.env["FROM"] ?? 1);
const signer: Signer = { id: "w1", key: newKey() };
let root = "";
let w: World;
let calm: () => void;
beforeAll(async () => {
  calm = hurry(); // a check looks again a moment later whether something is still being written
  root = mkdtempSync(join(tmpdir(), "wt-"));
  w = await world();
});
afterAll(() => {
  calm();
  w.close();
  rmSync(root, { recursive: true, force: true });
});

const signed = (l: SealedLog, o: object): string => {
  const x = { ...o, log_id: l.id, public_key: keyHex(l.key) };
  return jcs({ ...x, signature: signatureOver(x, l.key) });
};
const unknown = (l: SealedLog, entry: number): string => signed(l, { type: "witness.other/1", entry: String(entry) });

// What was made here with the log's key: what a line means, by its bytes.
interface Made {
  notices: Map<string, { entry: number; leaf: Buffer }[]>;
  unknown: Map<string, number>;
}

interface Judged {
  contradicts: boolean;
  // Erased entries that nothing here announces, and announcements of what still stands here.
  silent: number[];
  empty: number[];
  erased: number[];
  covered: number;
  // The first line of a kind that nobody here knows.
  later: number;
  fits: (r: WitnessReceipt) => boolean;
}

interface Truth {
  l: SealedLog;
  rs: WitnessReceipt[];
  made: Made;
  // The entries as they stand now, with those that were erased and announced.
  lines: string[];
  erased: Map<number, Erased>;
  // Those that the proof file alone says are erased, with something else in their place.
  hidden: Map<number, Erased>;
  // How many entries each older file holds.
  files: number[];
  closed: number | undefined;
}

// What stands in an erased entry's place, by the spec's table.
const emptied = (text: string): string => {
  const n = Buffer.byteLength(text);
  return n === 1 ? "0" : (n < 15 ? "{}" : '{"erased":true}').padEnd(n);
};
const isEmpty = (line: string): boolean => /^(0|\{\} {0,12}|\{"erased":true\} *)$/.test(line);

interface Row {
  entry: number;
  leaf: Buffer;
  reason?: string;
}
const row = (t: Pick<Truth, "l">, entry: number, leaf = t.l.tree.leaf(entry - 1), reason?: string): Row => ({ entry, leaf, ...(reason === undefined ? {} : { reason }) });
function announce(t: Pick<Truth, "l" | "made">, rows: readonly Row[]): string {
  const line = noticeLine(t.l.header, rows, t.l.key);
  t.made.notices.set(line, [...rows]);
  return line;
}
// What the notices in a proof file name. The first one for an entry counts.
function toldBy(t: Truth, rows: readonly (object | string)[]): Map<number, Buffer> {
  const out = new Map<number, Buffer>();
  for (const x of rows) for (const e of (typeof x === "string" ? undefined : t.made.notices.get(jcs(x))) ?? []) if (!out.has(e.entry)) out.set(e.entry, e.leaf);
  return out;
}

// A log as its owner's tools make it. `early`: this owner also announces what isn't erased.
function live(d: Dice, first: string | undefined, dishonest: boolean): Truth {
  const l = new SealedLog();
  const t: Truth = { l, rs: [], made: { notices: new Map(), unknown: new Map() }, lines: [], erased: new Map(), hidden: new Map(), files: [], closed: undefined };
  const repeats = d.often(0.3);
  const add = (line: string): void => {
    l.add(line);
    t.lines.push(line);
  };
  const control = new Set<number>();
  const cover = (): void => {
    if (l.entries.length > Number(t.rs.at(-1)?.["count"] ?? 0)) t.rs.push(receipt(l, l.entries.length, t.rs.at(-1) ?? null, signer, at(t.rs.length * 7)));
  };
  if (first !== undefined) {
    add(first);
    control.add(1);
  }
  const steps = 4 + d.below(12);
  for (let i = 0; i < steps; i++) {
    const free = Array.from({ length: Number(t.rs.at(-1)?.["count"] ?? 0) }, (_, k) => k + 1).filter((n) => !t.erased.has(n) && !control.has(n));
    const roll = d.next();
    if (roll < 0.45 && t.closed === undefined) for (let k = d.below(3); k >= 0; k--) add(repeats ? d.of(["ok", "start", "ok", "{}", "0"]) : `entry ${l.entries.length + 1} ${d.below(1e6)}`);
    else if (roll < 0.7) cover();
    else if (roll < 0.85 && free.length > 0) {
      const some = [...new Set(Array.from({ length: 1 + d.below(3) }, () => d.of(free)))].map((n) => row(t, n, undefined, d.often(0.5) ? "request" : undefined));
      control.add(l.entries.length + 1);
      const line = announce(t, some);
      add(line);
      const early = dishonest && d.often(0.4);
      if (!early) for (const e of some) {
        t.erased.set(e.entry, { ...e, line });
        t.lines[e.entry - 1] = emptied(t.lines[e.entry - 1]!);
      }
    } else if (roll < 0.95 && t.closed === undefined && l.entries.length > t.files.reduce((a, b) => a + b, 0)) t.files.push(l.entries.length - t.files.reduce((a, b) => a + b, 0));
    else if (dishonest && d.often(0.3) && t.closed === undefined) {
      const line = unknown(l, l.entries.length + 1);
      t.made.unknown.set(line, l.entries.length + 1);
      control.add(l.entries.length + 1);
      add(line);
    } else if (d.often(0.3) && l.entries.length > 0 && t.closed === undefined) {
      control.add(l.entries.length + 1);
      add(successorLine(l.header, l.entries.length + 1, new SealedLog().id, l.key));
      t.closed = l.entries.length;
      cover();
    }
  }
  if (l.entries.length === 0) add("one");
  if (t.rs.length === 0 || d.often(0.5)) cover();
  if (t.files.reduce((a, b) => a + b, 0) === l.entries.length) t.files.pop(); // the newest one isn't empty
  return t;
}

// What a check has to say of these lines, up to entry `through`. `told`: by the proof file.
function judge(t: Truth, lines: readonly string[], told: ReadonlyMap<number, Buffer>, through = Infinity): Judged {
  const tree = new LogTree();
  const after = (n: number): Row[] => lines.slice(n).flatMap((x) => t.made.notices.get(x) ?? []).filter((a) => a.entry === n);
  const stated = (n: number): Buffer | undefined => (isEmpty(lines[n - 1]!) ? told.get(n) ?? after(n)[0]?.leaf : undefined);
  const erased: number[] = [];
  let later = Infinity;
  lines.forEach((line, i) => {
    const leaf = stated(i + 1);
    if (leaf !== undefined) erased.push(i + 1);
    if (t.made.unknown.get(line) === i + 1) later = Math.min(later, i + 1);
    tree.add(leaf ?? sealedLeaf(t.l.salts.salt(i + 1)!, sha256(Buffer.from(line, "latin1"))));
  });
  const fits = (r: WitnessReceipt): boolean => Number(r["count"]) <= tree.size && tagged(tree.root(Number(r["count"]))) === r["last_entry_hash"];
  const top = Number(t.rs.at(-1)!["count"]);
  const compared = t.rs.filter((r) => Number(r["count"]) <= through && Number(r["count"]) < later);
  const contradicts = compared.some((r) => !fits(r)) || (top > lines.length && through > lines.length);
  const announced = (n: number): boolean => after(n).some((a) => a.leaf.equals(stated(n)!));
  const looked = Math.min(through, later - 1);
  return {
    contradicts, later, fits,
    erased: erased.filter((n) => n <= looked),
    empty: lines.slice(0, Math.min(looked, lines.length)).flatMap((x) => t.made.notices.get(x) ?? []).map((a) => a.entry).filter((n) => n <= lines.length && !erased.includes(n)),
    silent: erased.filter((n) => n <= looked && n <= top && !announced(n)),
    covered: Math.max(0, ...compared.filter(fits).map((r) => Number(r["count"]))),
  };
}

// Lines that the owner changed, or cut, or took out without a word.
function spoil(d: Dice, t: Truth): string[] {
  const out = [...t.lines];
  for (let k = 1 + d.below(2); k > 0; k--) {
    const i = d.below(out.length);
    const roll = d.next();
    if (out.length === 0) break;
    if (roll < 0.15) out[i] = `${out[i]} changed`;
    else if (roll < 0.3) {
      // The bytes that an entry's leaf is the hash of: whoever takes the hash of what stands there for a leaf finds the true one.
      const x = i < t.l.tree.size ? Buffer.concat([Buffer.of(0), t.l.salts.salt(i + 1)!, sha256(Buffer.from(t.lines[i]!, "latin1"))]) : Buffer.of(10);
      if (x.includes(10) || x.at(-1) === 13) continue;
      out[i] = x.toString("latin1");
      if (d.often(0.8)) t.hidden.set(i + 1, { entry: i + 1, leaf: t.l.tree.leaf(i), line: announce(t, [row(t, i + 1)]) });
    }
    else if (roll < 0.4) out.splice(i, 1);
    else if (roll < 0.5) out.splice(i, 0, "put in");
    else if (roll < 0.6) out.push(...out.splice(i, 1));
    else if (roll < 0.75) out.length = i;
    else if (roll < 0.95) {
      out[i] = emptied(out[i]!);
      if (d.often(0.5)) out.push(announce(t, [row(t, i + 1, d.often(0.7) && i < t.l.tree.size ? undefined : sha256("another leaf"))]));
    } else out[i] = d.of([`${emptied(out[i]!)}\t`, `{"erased":true}.`, '{"erased": true}', "{ }", "00"]);
  }
  return out;
}

// More lines at the end, signed with the log's key or not.
function addLines(d: Dice, t: Truth, lines: string[]): void {
  while (d.often(0.4)) {
    const n = lines.length + 1;
    const roll = d.next();
    if (roll < 0.35) {
      const line = unknown(t.l, n);
      t.made.unknown.set(line, n);
      lines.push(line);
    } else if (roll < 0.7) {
      // An announcement of whatever stands there, true or not, or of something not here.
      const m = 1 + d.below(n + 2);
      const rows = [row(t, m, m <= t.l.tree.size && d.often(0.7) ? undefined : sha256("no such leaf"), "retention"), ...(d.often(0.2) ? [row(t, m, sha256("and another"))] : [])];
      const other = new SealedLog();
      // Signed for another log, or with another key, it is text.
      const [header, key] = d.often(0.8) ? [t.l.header, t.l.key] : [d.often(0.5) ? other.header : t.l.header, d.often(0.5) ? t.l.key : other.key];
      lines.push(header === t.l.header && key === t.l.key ? announce(t, rows) : noticeLine(header, rows, key));
    } else if (roll < 0.8) lines.push(successorLine(t.l.header, n, new SealedLog().id, t.l.key));
    else lines.push(`more ${n}`);
  }
}

// Lines in the proof file that say something false, or nothing.
function addRows(d: Dice, t: Truth, rows: (object | string)[], lines: readonly string[]): void {
  const { l } = t;
  const n = 1 + d.below(l.entries.length);
  const other = new SealedLog().add("x");
  const strange: (() => object | string)[] = [
    () => "not json",
    () => "[1]",
    () => '{"type":"later/1","type":"later/1"}',
    () => ({ type: "later/1", x: "y".repeat(1 << 20) }),
    () => ({ type: "witness.anchor-proof/1" }),
    () => ({ type: "witness.anchor-proof/1", receipt: t.rs[0]!, batch: { type: "witness.anchor/1", batch: "1" }, path: [], leaf_index: 0, ots: {} }),
    () => ({ type: "witness.anchor/1", witness: "witness.test", batch: "3", root: tagged(sha256("r")) }),
    () => ({ type: "witness.key-handover/1", from_key: keyHex(signer.key), to_key: keyHex(l.key), sequence: "1" }),
    () => receipt(other, 1, null, signer, at(1)), // another log's
    () => ({ ...t.rs.at(-1)!, last_entry_hash: tagged(sha256("x")) }),
    () => receipt(l, n, null, { id: "w1", key: l.key }, at(0)), // the owner isn't the witness
    () => ({ ...readingKeyLine(l.header, l.salts, n, n, l.key), signature: "0".repeat(128) }),
    () => {
      // Signed, and not the true key.
      const o = { type: "witness.reading-key/1", log_id: l.id, from: String(n), through: String(n), keys: [{ from: String(n), entries: "1", key: sha256("false").toString("hex") }], public_key: keyHex(l.key) };
      return { ...o, signature: signatureOver(o, l.key) };
    },
    () => readingKeyLine(other.header, other.salts, 1, 2, other.key),
    () => other.header,
    () => ({ ...fileLine(l.tree, n, "agent.log"), first: String(1 + d.below(l.entries.length)) }),
    () => fileLine(l.tree, n, "agent.log"),
    () => ({ ...fileLine(l.tree, n, "agent.log"), before: [] }),
    ...[n, 1 + lines.findIndex(isEmpty)].filter((m) => m > 0 && m <= l.tree.size).flatMap((m) => [
      () => JSON.parse(announce(t, [row(t, m)])) as object,
      () => JSON.parse(announce(t, [row(t, m, sha256("no such leaf"))])) as object,
    ]),
  ];
  // Notices that no entry of the log has.
  if (d.often(0.5)) lines.forEach((x, i) => {
    if (isEmpty(x) && i < l.tree.size) rows.push(JSON.parse(announce(t, [row(t, i + 1)])) as object);
  });
  while (d.often(0.6)) rows.splice(1 + d.below(rows.length), 0, d.of(strange)());
}

// Splits the lines into the files of a rotated log, oldest first, and returns their paths.
function write(dir: string, t: Truth, lines: readonly string[], rows: readonly (object | string)[], broken?: number): string[] {
  const ends: string[][] = [];
  let i = 0;
  for (const n of t.files) ends.push(lines.slice(i, (i += n)));
  ends.push(lines.slice(i));
  return ends.map((some, k) => {
    const name = k === ends.length - 1 ? "agent.log" : `agent.log.${ends.length - 1 - k}`;
    const p = put(dir, name, "", k === ends.length - 1 ? rows : undefined);
    writeFileSync(p, some.map((x) => `${x}\n`).join(""), "latin1");
    if (k !== broken) return p;
    rmSync(p);
    const gz = gzipSync(Buffer.from(some.map((x) => `${x}\n`).join(""), "latin1"));
    writeFileSync(`${p}.gz`, gz.subarray(0, Math.max(5, gz.length - 9)));
    return `${p}.gz`;
  });
}

const honestRows = (t: Truth): object[] => {
  const rows = proofRows(t.l, t.rs, new Map([...t.erased, ...t.hidden]));
  let at = 0;
  for (const n of t.files) rows.push(fileLine(t.l.tree, (at += n) + 1, "agent.log"));
  return rows;
};

interface Checked extends Ran {
  json: Record<string, any>;
  // The files in the order that the answer is about.
  order: string[];
}

async function check(paths: string[], flags: Record<string, string | true>): Promise<Checked> {
  let r = await cli(["check", ...paths], flags, w, signer);
  // Files in the wrong order: the order it names is the one to look at.
  const order = r.code === 2 ? /^NOT CHECKED: .* Name them oldest first, so: (.*)$/.exec(r.first)?.[1]?.split(" ") : undefined;
  if (order !== undefined) {
    r = await cli(["check", ...order], flags, w, signer);
    expect(r.first).not.toContain("Name them oldest first");
  }
  const j = await cli(["check", ...(order ?? paths)], { ...flags, json: true }, w, signer);
  const json = JSON.parse(j.out) as Record<string, any>;
  // The first line, the exit code and the verdict are one answer.
  expect([j.code, json["exit"]]).toEqual([r.code, r.code]);
  expect(r.first.startsWith(json["verdict"] as string), r.first).toBe(true);
  expect(r.first).toMatch(({ 10: /^CHANGED/, 11: /^SHORTER/, 12: /^ERASED/, 0: /^UNCHANGED: / } as Record<number, RegExp>)[r.code] ?? /^(UNCHANGED|NOT CHECKED)/);
  const named = / Name them oldest first, so: (.*)$/m.exec(r.out)?.[1]?.split(" ");
  return { ...r, json, order: named ?? order ?? paths };
}

const startsOf = (t: Truth): number[] => t.files.map((_, i) => 1 + t.files.slice(0, i + 1).reduce((a, b) => a + b, 0));

// The lines of the files, in the order that the check took them.
const held = (r: Checked): string[] => r.order.flatMap((p) => readFileSync(p.replaceAll('"', ""), "latin1").split("\n").filter((x) => x !== ""));

// Every date that is given for an erasure is that of a receipt that covers the announcement,
// and that these entries fit.
function datesHold(t: Truth, lines: readonly string[], told: ReadonlyMap<number, Buffer>, r: { out: string; json: Record<string, any> }, broken = false): void {
  const j = judge(t, lines, told);
  // When entries repeat, the ones given can also be read as later ones of the log.
  const first = r.json["first"] as number;
  const facts = [...(r.json["erased"] ?? []), ...(r.json["announcedNotErased"] ?? [])] as { entry: number; notice?: { entry: number; by?: string; after?: string } }[];
  for (const { entry, notice } of facts) {
    if (notice?.by === undefined) {
      expect(notice?.after).toBeUndefined();
      continue;
    }
    // Files with a gap between them, or after one that is broken, are at the numbers that the log itself gives them.
    const gaps = broken || r.json["uncertain"] === true;
    const named = t.made.notices.get((gaps ? t.lines[notice.entry - 1] : lines[notice.entry - first]) ?? "") ?? [];
    expect(named.some((a) => a.entry === entry), `entry ${notice.entry} announces ${entry}`).toBe(true);
    const by = t.rs.find((x) => Number(x["count"]) >= notice.entry)!;
    expect(notice.by).toBe(by["received_at"]);
    if (first === 1 && !gaps) expect(j.fits(by)).toBe(true);
    expect(notice.after).toBe(t.rs.filter((x) => Number(x["count"]) < notice.entry).at(-1)?.["received_at"]);
  }
  const dated = new Set(facts.map((f) => f.notice?.by));
  for (const [, time] of r.out.matchAll(/^Entr.*: announced in entry \d+, which was on record by (\d{4}-\S+Z)/gm)) expect(dated.has(time)).toBe(true);
}

// And those that once went wrong.
const ONCE = process.env["FROM"] === undefined ? [9627983, 9643879, 9667130] : [];
const seeds = [...Array.from({ length: SEEDS }, (_, i) => FROM + i), ...ONCE];
const each = async (f: (d: Dice, dir: string) => Promise<void>): Promise<void> => {
  const wrong: string[] = [];
  for (const seed of seeds) {
    const dir = mkdtempSync(join(root, "s-"));
    try {
      await f(new Dice(seed * 7919), dir);
    } catch (e) {
      wrong.push(`seed ${seed} (${dir}): ${(e as Error).stack}`);
      if (wrong.length === 10) break;
      continue;
    }
    rmSync(dir, { recursive: true, force: true });
  }
  if (wrong.length > 0) throw new Error(wrong.join("\n\n"));
};
const LONG = 60_000 + SEEDS * 3_000;

describe("entries that contradict a receipt that the witness lists", () => {
  it("read CHANGED or SHORTER, whatever else is handed over; an erasure passes only when announced, with a date that holds", async () => {
    const seen = { contradicts: 0, silent: 0, erased: 0, empty: 0, later: 0, broken: 0, before: 0, unlisted: 0 };
    await each(async (d, dir) => {
      // The log before this one, honest or not, and one that has nothing to do with it.
      const old = live(d, undefined, true);
      const goesOn = d.often(0.4);
      const t = live(d, goesOn ? predecessorLine(d.of(["closed", "key_lost", "overtaken"] as const), old.rs.at(-1)!) : undefined, true);
      w.rows = [...old.rs, ...t.rs];
      const lines = d.often(0.8) ? spoil(d, t) : [...t.lines];
      addLines(d, t, lines);
      const rows: (object | string)[] = honestRows(t);
      addRows(d, t, rows, lines);
      const told = toldBy(t, rows);
      const broken = t.files.length > 0 && d.often(0.2) ? d.below(t.files.length) : undefined;
      const paths = write(dir, t, lines, rows, broken);

      const before: string[] = [];
      if (d.often(goesOn ? 0.8 : 0.3)) {
        const theirs: (object | string)[] = honestRows(old);
        const text = [...(d.often(0.5) ? spoil(d, old) : old.lines), ...(d.often(0.4) ? [unknown(old.l, old.lines.length + 1)] : [])];
        old.files = [];
        if (d.often(0.6)) addRows(d, old, theirs, text);
        if (d.often(0.1)) theirs.shift();
        const [p] = write(join(dir, "old"), old, text, theirs);
        before.push(d.often(0.05) ? `${p}.none` : p!);
        if (d.often(0.1)) before.push(paths[0]!);
      }
      const through = d.often(0.25) ? 1 + d.below(lines.length + 2) : undefined;
      const flags: Record<string, string | true> = { id: t.l.id, ...(through === undefined ? {} : { through: String(through) }) };
      if (d.often(0.15)) flags["offline"] = true;
      if (d.often(0.1)) flags["max-age"] = "1h";
      if (flags["offline"] === true) delete flags["max-age"];
      // A witness that answers half of what it is asked.
      const mute = d.often(0.1) ? "/v1/witness/keys" : d.often(0.1) ? "/v1/witness/checkpoints" : "";
      w.hook = (path) => (path === mute ? { status: 500, body: {} } : undefined);
      if (mute.endsWith("checkpoints") && flags["offline"] === undefined) seen.unlisted++;
      const named = { ...flags };
      const run = async (): Promise<Checked> => {
        if (before[0] === undefined) return check(paths, named);
        return check(paths, { ...named, before: before[0] });
      };
      const r = await run();
      if (broken === undefined) {
        lines.splice(0, lines.length, ...held(r));
      }

      const j = judge(t, lines, told, through);
      const why = `${r.code} ${SEEDS === 1 ? r.out : r.first}\n${lines.map((x, i) => `${i + 1} ${x.slice(0, 90)}`).join("\n")}\nreceipts ${t.rs.map((x) => x["count"]).join()} files ${t.files.join()} broken ${broken} through ${through}`;
      if (broken !== undefined) {
        seen.broken++;
        // Of a file that can't be read to its end only what comes before it is certain.
        const known = Math.min(lines.length, t.files.slice(0, broken).reduce((a, b) => a + b, 0));
        const b = judge(t, lines.slice(0, known), told, Math.min(known, through ?? Infinity));
        // An erased entry can be announced in what is still read of that file.
        const more = judge(t, lines.slice(0, known + t.files[broken]!), told, Math.min(known, through ?? Infinity));
        if (b.contradicts && more.contradicts) expect([10, 11], why).toContain(r.code);
        else if (b.contradicts) expect([0, 5, 7], why).not.toContain(r.code);
        else if (through === undefined) expect([0, 7], why).not.toContain(r.code);
        datesHold(t, lines, told, r, true);
        return;
      }
      if (before.length > 0) seen.before++;
      // Without the witness's list an erasure is named, and what else is known decides.
      const unasked = mute.endsWith("checkpoints") && flags["offline"] === undefined;
      if (j.contradicts) {
        seen.contradicts++;
        expect([10, 11], why).toContain(r.code);
        const both = await cli(["keepers", ...r.order], { id: t.l.id }, w, signer);
        expect(both.code, why).toBeGreaterThan(0);
        // In another order than the one that was given a changed log can read another way.
        if (flags["offline"] === undefined && through === undefined && before.length === 0 && r.order === paths) expect(both, why).toMatchObject({ code: r.code, first: expect.stringMatching(/^(CHANGED|SHORTER)/) });
      } else if (j.silent.length > 0 && lines.length >= Number(t.rs.at(-1)!["count"]) && (j.later > Number(t.rs.at(-1)!["count"]))) {
        seen.silent++;
        // A false key makes entries read as changed, and that comes to the same. A note of where files
        // begin can then name another start (spec section 9), and the change is said with it.
        const falseKey = rows.some((x) => JSON.stringify(x).includes(sha256("false").toString("hex")));
        if (j.covered > 0 && falseKey && r.code === 11) expect(r.first, why).toMatch(/where these entries begin isn't certain\. .* If it is entry 1, something in .* was changed/);
        else if (j.covered > 0 && unasked && through !== undefined) {
          // Nothing then sounds like an erasure and no more (spec section 8).
          expect([2, 3, 4, 6, 10, 11], why).toContain(r.code);
          for (const n of j.erased) expect((r.json["erased"] as { entry: number }[]).some((e) => e.entry === n), why).toBe(true);
        } else if (j.covered > 0 && t.files.length > 0 && r.code === 11 && rows.some((x) => (x as { type?: string }).type === "witness.file/1" && !startsOf(t).includes(Number((x as { first: string }).first)))) {
          // With a note of a file that never was, one with a change in it can pass for one that comes later, and
          // the change is said with it, too (spec section 9).
          expect(r.first, why).toMatch(/If these are all of the log's files, something in .* was changed/);
        } else if (j.covered > 0 && through !== undefined && t.rs.some((x) => Number(x["count"]) > through && !j.fits(x))) {
          // Behind the part that was asked for something doesn't fit: a file that is missing there can hold the announcement.
          expect([2, 3, 4, 6, 10, 11, 12], why).toContain(r.code);
          if (![10, 11].includes(r.code)) expect(r.out, why).toMatch(/erased(?: \([^)]*\))?: nothing in the files given announces it\. Ask for the log's newer files/);
        } else if (j.covered > 0) expect(r.code, why).toBe(10);
      } else if (j.erased.length > 0 && j.covered > 0) {
        seen.erased++;
        expect(unasked ? [2, 3, 4, 6, 10, 11] : [2, 3, 4, 6, 9, 10, 11, 12], why).toContain(r.code);
        // What wasn't checked, or fits badly, comes before the erasure in the code, and the text still names it.
        if (!unasked && ![10, 11, 12].includes(r.code)) expect(r.out, why).toMatch(/^(Apart from that: )?ERASED/m);
        // Whatever the answer is, and also when files whose contents were exchanged fit in another order.
        for (const n of j.erased) expect((r.json["erased"] as { entry: number }[] | undefined)?.some((e) => e.entry === n), why).toBe(true);
      }
      if (r.json["first"] === 1 && j.covered > 0 && j.empty.length > 0 && !mute.endsWith("checkpoints")) {
        seen.empty++;
        expect([0, 7], why).not.toContain(r.code);
        // With a false key, or none, nothing fits a receipt, so nothing shows which entry is which.
        // And in the wrong order only the right one is told.
        // Files with a gap between them don't hold the entries that they seem to.
        if (r.json["coveredThrough"] > 0) expect(r.out, why).toMatch(r.json["uncertain"] === true ? /^SHORTER|^CHANGED/ : /NOT ERASED AS ANNOUNCED|Name them oldest first/);
        else expect([5, 8, 9], why).not.toContain(r.code);
      }
      if (r.json["first"] === 1 && r.json["uncertain"] !== true && !mute.endsWith("checkpoints") && j.later !== Infinity && (through ?? Infinity) >= j.later) {
        seen.later++;
        expect(r.out, why).toMatch(/is a line of a kind that this version doesn't know|holds no receipts|none of the receipts|stops before that|CHANGED or forked/);
        expect([0, 7], why).not.toContain(r.code);
      }
      datesHold(t, lines, told, r);
    });
    w.hook = undefined;
    if (SEEDS >= 60) for (const [what, n] of Object.entries(seen)) expect(n, what).toBeGreaterThan(0);
    if (SEEDS > 60) console.log(seen);
  }, LONG);
});

describe("an honest log", () => {
  it("is never accused: rotated, erased, closed, whole or in part", async () => {
    w.hook = undefined;
    const seen = { whole: 0, erased: 0, closed: 0, rotated: 0 };
    await each(async (d, dir) => {
      const t = live(d, undefined, false);
      w.rows = [...t.rs];
      const paths = write(dir, t, t.lines, honestRows(t));
      const told = toldBy(t, honestRows(t));
      const n = t.lines.length;
      const top = Number(t.rs.at(-1)!["count"]);
      const id = { id: t.l.id };
      const why = (r: Ran): string => `${r.code} ${r.first}\n${t.lines.map((x, i) => `${i + 1} ${x.slice(0, 90)}`).join("\n")}\nreceipts ${t.rs.map((x) => x["count"]).join()} files ${t.files.join()}`;
      seen.whole++;
      if (t.erased.size > 0) seen.erased++;
      if (t.closed !== undefined) seen.closed++;
      if (t.files.length > 0) seen.rotated++;

      const all = await check(paths, id);
      expect(all.code, why(all)).toBe(t.erased.size > 0 ? 12 : top < n ? 5 : 0);
      if (t.erased.size > 0) expect((all.json["erased"] as { entry: number }[]).map((e) => e.entry).sort((a, b) => a - b)).toEqual([...t.erased.keys()].sort((a, b) => a - b));
      if (all.json["closed"] !== undefined) expect(all.json["closed"].entries_after).toBe(0);
      datesHold(t, t.lines, told, all);

      // Up to some entry, all files given.
      const through = 1 + d.below(n);
      const part = await check(paths, { ...id, through: String(through) });
      expect([0, 5, 12], `--through ${through} ${why(part)}`).toContain(part.code);
      datesHold(t, t.lines, told, part);
      if (part.json["closed"] !== undefined) expect(part.json["closed"].entries_after).toBe(0);

      if (t.files.length === 0) return;
      // The older files alone, and the newer ones alone, as far as a receipt vouches for them.
      const k = 1 + d.below(t.files.length);
      const before = t.files.slice(0, k).reduce((a, b) => a + b, 0);
      const proof = { ...id, receipts: `${paths.at(-1)}.witness` };
      const olds = await check(paths.slice(0, k), { ...proof, through: String(before) });
      // An announcement that has no receipt yet and isn't given is known to nobody.
      const known = t.lines.every((x, i) => !t.made.notices.has(x) || i < Math.max(top, before));
      if (known) expect([0, 5, 12], `older ${k}, --through ${before} ${why(olds)}`).toContain(olds.code);
      const alone = await check(paths.slice(0, k), proof);
      if (known) expect([0, 5, 11, 12], `older ${k} ${why(alone)}`).toContain(alone.code);
      const news = await check(paths.slice(k), { ...proof, from: String(before + 1) });
      // Newer entries that begin like the log itself could be all that there is of it. How long an
      // erased entry was, nobody can tell: any filler is like it.
      const alike = t.lines[before] === t.lines[0] || (t.erased.has(1) && isFiller(Buffer.from(t.lines[before] ?? "x")));
      if (top > before) expect(alike ? [0, 5, 11, 12] : [0, 5, 12], `newer from ${k} ${why(news)}`).toContain(news.code);
      // With nothing that shows where they belong, a missing file is the first cause named.
      else if (news.code === 10) expect(news.first).toContain("first ask whether you have all the files");
      const newest = await check(paths.slice(k), proof);
      // The same lines once more are the same entries, also in the order that the check gives.
      const again = held(newest).slice(0, Math.max(top, 1)).every((x, i) => x === t.lines[i]);
      if (top > before && !again) expect([11, 12], `newer ${k} alone ${why(newest)}`).toContain(newest.code);
      for (const r of [olds, alone, news, newest]) datesHold(t, held(r), told, r);

      // In any order it says which one is right, and accuses nobody.
      const wrong = [...paths].sort(() => d.next() - 0.5);
      const mixed = await cli(["check", ...wrong], proof, w, signer);
      if (wrong.join() !== paths.join() && top >= before && mixed.code === 10) expect(mixed.out, why(mixed)).toMatch(/first ask whether you have all the files|named in another order|Something in/);
      expect(basename(dirname(paths[0]!))).toBe(basename(dir));
    });
    if (SEEDS >= 60) for (const [what, n] of Object.entries(seen)) expect(n, what).toBeGreaterThan(0);
  }, LONG);
});
