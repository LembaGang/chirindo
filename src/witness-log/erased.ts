// An entry whose content its owner took out (docs/spec/witness-log-1.md section 8). Its line
// is replaced by one that states the leaf it had, signed with the log's key, and a later
// entry of the log, the notice, names that line by its hash: so the fact and its time are on
// record with the witness like any other entry.

import type { KeyObject } from "node:crypto";
import { jcs } from "../vendor/recorder/index.js";
import { HEADER_TYPE, READING_KEY_TYPE, SALT_LEVELS, SaltSource, checkReadingKeyLine, logIdOf, readingKeyLine, type LogHeader, type SaltNode } from "./seal.js";
import { HEX32, TAGGED, allStrings, decimal, keyHex, readLine, sha256, signatureHolds, signatureOver, thumbprint } from "./signed.js";
import { PREDECESSOR_TYPE, SUCCESSOR_TYPE } from "./successor.js";
import { tagged, untag } from "./tree.js";

export const ERASED_TYPE = "witness.erased/1";
export const NOTICE_TYPE = "witness.erasure/1";
// One word and no more: a sentence would soon hold again what was to go.
export const REASONS = ["request", "retention", "mistake", "other"] as const;
const REASON = /^[a-z-]{1,32}$/;
const EVERY = 2 ** SALT_LEVELS;

export interface Erased {
  entry: number;
  leaf: Buffer;
  reason?: string;
  // The whole line, as it stands in the log.
  line: string;
}

// The same for the same entry and reason each time it is made.
export function erasedLine(h: LogHeader, entry: number, leaf: Buffer, reason: string | undefined, key: KeyObject): Erased {
  const o = { type: ERASED_TYPE, log_id: logIdOf(h), entry: String(entry), leaf_hash: tagged(leaf), ...(reason === undefined ? {} : { reason }), public_key: keyHex(key) };
  const e = readErased(Buffer.from(jcs({ ...o, signature: signatureOver(o, key) })), logIdOf(h));
  if (e === null) throw new Error("this key can't erase an entry of this log");
  return e;
}

// Reads a line that says that an entry of this log was erased, exactly as erasedLine writes
// it. Null for any other line, also for one that was changed in one byte. Whether it stands
// at the entry that it names is for the caller.
export function readErased(line: Buffer, logId: string): Erased | null {
  const v = readLine(line, ERASED_TYPE);
  if (!allStrings(v)) return null;
  const entry = decimal(v["entry"], EVERY);
  const leaf = untag(v["leaf_hash"]);
  if (v["log_id"] !== logId || !(entry >= 1) || leaf === null || !(v["reason"] === undefined || REASON.test(v["reason"])) || !signedBy(v, logId)) return null;
  const text = jcs(v);
  return Buffer.from(text).equals(line) ? { entry, leaf, ...(v["reason"] === undefined ? {} : { reason: v["reason"] }), line: text } : null;
}

function signedBy(v: Record<string, unknown>, logId: string): boolean {
  const key = v["public_key"];
  return typeof key === "string" && HEX32.test(key) && thumbprint(key) === logId.split("/")[0] && signatureHolds(v, key);
}

export const hashOfLine = (e: Erased): string => tagged(sha256(e.line));

// The entry that puts erasures on record.
export function noticeLine(h: LogHeader, erased: readonly Erased[], key: KeyObject): string {
  const o = { type: NOTICE_TYPE, log_id: logIdOf(h), erased: erased.map((e) => ({ entry: String(e.entry), line_sha256: hashOfLine(e) })), public_key: keyHex(key) };
  return jcs({ ...o, signature: signatureOver(o, key) });
}

export interface Announced {
  entry: number;
  lineSha256: string;
}

// What a notice names, or null when the entry is none, or isn't signed with this log's key.
export function readNotice(line: Buffer, logId: string): Announced[] | null {
  const v = readLine(line, NOTICE_TYPE);
  if (v === null || v["log_id"] !== logId || !Array.isArray(v["erased"]) || !signedBy(v, logId)) return null;
  const out: Announced[] = [];
  for (const x of v["erased"] as unknown[]) {
    if (!allStrings(x) || !(decimal(x["entry"], EVERY) >= 1) || !TAGGED.test(x["line_sha256"] ?? "")) return null;
    out.push({ entry: Number(x["entry"]), lineSha256: x["line_sha256"]! });
  }
  return out;
}

// The types of docs/spec/witness-log-1.md. A line of one of these is read, or it is an entry
// like all the rest.
const KNOWN: readonly unknown[] = [
  SUCCESSOR_TYPE, PREDECESSOR_TYPE, ERASED_TYPE, NOTICE_TYPE, HEADER_TYPE, READING_KEY_TYPE,
  "witness.checkpoint/1", "witness.action/1", "witness.anchor/1", "witness.anchor-proof/1", "witness.key-handover/1", "witness.file/1",
];

// The entry that a line of a kind that a later version made is for: this log's key signed it
// for that place, and its type is none of those that are known here. Null for any other.
export function fromLaterVersion(line: Buffer, logId: string): number | null {
  const v = readLine(line, "witness.");
  if (v === null || KNOWN.includes(v["type"]) || v["log_id"] !== logId || !(decimal(v["entry"], EVERY) >= 1)) return null;
  return signedBy(v, logId) ? Number(v["entry"]) : null;
}

// What lets the entries `from` to `through` be compared: signed keys, and in place of the
// key of an erased entry the line that says so. As lines of JSON.
export function keyLines(h: LogHeader, salts: SaltSource, erased: ReadonlyMap<number, Erased>, from: number, through: number, key: KeyObject): string[] {
  const out: string[] = [];
  let at = from;
  for (const n of [...[...erased.keys()].filter((n) => n >= from && n <= through).sort((a, b) => a - b), through + 1]) {
    if (at < n) out.push(JSON.stringify(readingKeyLine(h, salts, at, n - 1, key)));
    if (n <= through) out.push(erased.get(n)!.line);
    at = n + 1;
  }
  return out;
}

// The other way, for a log's own folder: lines that together reach every entry.
export function readKeyLines(lines: unknown, h: LogHeader): { salts: SaltSource; erased: Map<number, Erased> } {
  const nodes: SaltNode[] = [];
  const erased = new Map<number, Erased>();
  let next = 1;
  for (const v of lines as Record<string, unknown>[]) {
    if (v["type"] === READING_KEY_TYPE) {
      nodes.push(...checkReadingKeyLine(v, h));
      if (v["from"] !== String(next)) break;
      next = Number(v["through"]) + 1;
    } else {
      const e = readErased(Buffer.from(jcs(v)), logIdOf(h));
      if (e?.entry !== next) break;
      erased.set(next++, e);
    }
  }
  if (next !== EVERY + 1) throw new Error("the keys don't reach every entry");
  return { salts: new SaltSource(nodes), erased };
}
