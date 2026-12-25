// What a later version writes when it erases an entry. This one only reads it.

import type { KeyObject } from "node:crypto";
import { jcs } from "../src/vendor/recorder/index.js";
import { NOTICE_TYPE, type Erased } from "../src/witness-log/erased.js";
import { logIdOf, readingKeyLine, type LogHeader, type SaltSource } from "../src/witness-log/seal.js";
import { keyHex, signatureOver } from "../src/witness-log/signed.js";
import { tagged } from "../src/witness-log/tree.js";

export function noticeLine(h: LogHeader, erased: readonly Omit<Erased, "line">[], key: KeyObject): string {
  const rows = erased.map((e) => ({ entry: String(e.entry), leaf_hash: tagged(e.leaf), ...(e.reason === undefined ? {} : { reason: e.reason }) }));
  const o = { type: NOTICE_TYPE, log_id: logIdOf(h), erased: rows, public_key: keyHex(key) };
  return jcs({ ...o, signature: signatureOver(o, key) });
}

const inOrder = (erased: ReadonlyMap<number, unknown>): number[] => [...erased.keys()].sort((a, b) => a - b);

// Where the first of these numbers stands that is `from` or more.
function firstFrom(numbers: readonly number[], from: number): number {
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

