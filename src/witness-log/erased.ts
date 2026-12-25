// An entry whose content its owner took out (docs/spec/witness-log-1.md section 8.1). Its bytes
// are written over where they stand with a filler of the same length, so that nothing else in the
// file moves. An entry added to the log before that, the notice, names it and the leaf that it had,
// signed with the log's key: so the fact is on record with the witness like any other entry.

import type { KeyObject } from "node:crypto";
import { jcs } from "../vendor/recorder/index.js";
import { HEADER_TYPE, READING_KEY_TYPE, SALT_LEVELS, SaltSource, checkReadingKeyLine, logIdOf, readingKeyLine, type LogHeader, type SaltNode } from "./seal.js";
import { pause } from "./limit.js";
import { HEX32, allStrings, decimal, keyHex, readLine, signatureHolds, signatureOver, thumbprint } from "./signed.js";
import { PREDECESSOR_TYPE, SUCCESSOR_TYPE } from "./successor.js";
import { tagged, untag } from "./tree.js";

export const NOTICE_TYPE = "witness.erasure/1";
// One word and no more: a sentence would soon hold again what was to go.
export const REASONS = ["request", "retention", "mistake", "other"] as const;
// How many entries one notice names at most: about half of the longest entry.
export const NOTICE_ENTRIES = 5_000;
const REASON = /^[a-z-]{1,32}$/;
const EVERY = 2 ** SALT_LEVELS;

const WORDS = Buffer.from('{"erased":true}');

// What stands in the place of an erased entry of this many bytes.
export const filler = (length: number): Buffer => Buffer.from((length >= WORDS.length ? WORDS.toString() : length > 1 ? "{}" : "0").padEnd(length));

export const saysErased = (entry: Buffer): boolean => entry.length >= WORDS.length && entry.compare(WORDS, 0, WORDS.length, 0, WORDS.length) === 0;
export const isFiller = (entry: Buffer): boolean => (entry.length < WORDS.length || saysErased(entry)) && entry.equals(filler(entry.length));

export interface Erased {
  entry: number;
  leaf: Buffer;
  reason?: string;
  // The notice that names it, as it stands in the log.
  line: string;
}

export function noticeLine(h: LogHeader, erased: readonly Omit<Erased, "line">[], key: KeyObject): string {
  const rows = erased.map((e) => ({ entry: String(e.entry), leaf_hash: tagged(e.leaf), ...(e.reason === undefined ? {} : { reason: e.reason }) }));
  const o = { type: NOTICE_TYPE, log_id: logIdOf(h), erased: rows, public_key: keyHex(key) };
  return jcs({ ...o, signature: signatureOver(o, key) });
}

// The erased entries that a notice names, or null when the entry is none, or isn't signed with
// this log's key.
export function readNotice(line: Buffer, logId: string): Erased[] | null {
  const v = readLine(line, NOTICE_TYPE);
  const rows = v?.["erased"];
  if (v === null || v["log_id"] !== logId || !Array.isArray(rows) || rows.length === 0 || rows.length > NOTICE_ENTRIES || !allStrings({ ...v, erased: "" })) return null;
  const out: Erased[] = [];
  const text = line.toString("utf8");
  for (const x of rows as unknown[]) {
    const leaf = allStrings(x) ? untag(x["leaf_hash"]) : null;
    if (!allStrings(x) || leaf === null || !(decimal(x["entry"], EVERY) >= 1) || !(x["reason"] === undefined || REASON.test(x["reason"]))) return null;
    out.push({ entry: Number(x["entry"]), leaf, ...(x["reason"] === undefined ? {} : { reason: x["reason"] }), line: text });
  }
  return jcs(v) === text && signedBy(v, logId) ? out : null;
}

function signedBy(v: Record<string, unknown>, logId: string): boolean {
  const key = v["public_key"];
  return typeof key === "string" && HEX32.test(key) && thumbprint(key) === logId.split("/")[0] && signatureHolds(v, key);
}

// Adds what notices say to a list by the entry's number. The first one for an entry counts.
export function addTo<T extends Erased>(map: Map<number, T>, rows: Iterable<T>): Map<number, T> {
  for (const e of rows) if (!map.has(e.entry)) map.set(e.entry, e);
  return map;
}

// The types of docs/spec/witness-log-1.md. A line of one of these is read, or it is an entry
// like all the rest.
const KNOWN: readonly unknown[] = [
  SUCCESSOR_TYPE, PREDECESSOR_TYPE, NOTICE_TYPE, HEADER_TYPE, READING_KEY_TYPE,
  "witness.checkpoint/1", "witness.action/1", "witness.anchor/1", "witness.anchor-proof/1", "witness.key-handover/1", "witness.file/1",
];

// The entry that a line of a kind that a later version made is for: this log's key signed it
// for that place, and its type is none of those that are known here. Null for any other.
export function fromLaterVersion(line: Buffer, logId: string): number | null {
  const v = readLine(line, "witness.");
  if (v === null || KNOWN.includes(v["type"]) || v["log_id"] !== logId || !(decimal(v["entry"], EVERY) >= 1)) return null;
  return signedBy(v, logId) ? Number(v["entry"]) : null;
}

export const inOrder = (erased: ReadonlyMap<number, unknown>): number[] => [...erased.keys()].sort((a, b) => a - b);

// Where the first of these numbers stands that is `from` or more.
export function firstFrom(numbers: readonly number[], from: number): number {
  let lo = 0;
  for (let hi = numbers.length; lo < hi; ) {
    const mid = (lo + hi) >>> 1;
    if (numbers[mid]! < from) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

// What lets the entries `from` to `through` be compared, as lines of JSON: signed keys, and where
// the key of an erased entry was, a copy of its notice. `said`: the notices that are there already.
// `gone`: the erased entries' numbers in order.
export function keyLines(h: LogHeader, salts: SaltSource, erased: ReadonlyMap<number, Erased>, from: number, through: number, key: KeyObject, said = new Set<string>(), gone = inOrder(erased)): string[] {
  const out: string[] = [];
  let at = from;
  for (let i = firstFrom(gone, from); ; i++) {
    const n = Math.min(gone[i] ?? Infinity, through + 1);
    if (at < n) out.push(JSON.stringify(readingKeyLine(h, salts, at, n - 1, key)));
    if (n > through) return out;
    const { line } = erased.get(n)!;
    if (!said.has(line)) out.push(line);
    said.add(line);
    at = n + 1;
  }
}

// The other way, for a log's own folder: lines that together reach every entry. An entry that has
// no key there is an erased one, and a notice has to name it.
export function readKeyLines(lines: unknown, h: LogHeader): { salts: SaltSource; erased: Map<number, Erased> } {
  const nodes: SaltNode[] = [];
  const named = new Map<number, Erased>();
  for (const v of lines as Record<string, unknown>[]) {
    pause(16);
    if (v["type"] === NOTICE_TYPE) addTo(named, readNotice(Buffer.from(jcs(v)), logIdOf(h)) ?? []);
    else nodes.push(...checkReadingKeyLine(v, h));
  }
  const erased = new Map<number, Erased>();
  let next = 1;
  for (const { from, entries } of [...nodes, { from: EVERY + 1, entries: 0 }]) {
    for (; next < from; next++) {
      const e = named.get(next);
      if (e === undefined) throw new Error("the keys don't reach every entry");
      erased.set(next, e);
    }
    next += entries;
  }
  return { salts: new SaltSource(nodes, undefined, pause), erased };
}
