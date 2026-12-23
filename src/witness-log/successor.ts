// A log that ends and goes on under another ID (docs/spec/witness-log-1.md section 7).
// The old log's last entry names the new one, signed; the new log's first entry says
// where it comes from. Anybody whose text reaches a log can write such a line, so an
// unsigned one, or one at another place, is an entry like any other.

import type { KeyObject } from "node:crypto";
import { jcs } from "../vendor/recorder/index.js";
import type { WitnessReceipt } from "../witness.js";
import { MAX_COUNT, SESSION_ID, logIdOf, type LogHeader } from "./seal.js";
import { HEX32, TAGGED, allStrings, decimal, keyHash, keyHex, objectHash, readLine, signatureHolds, signatureOver, thumbprint, type Strings } from "./signed.js";

export const SUCCESSOR_TYPE = "witness.successor/1";
export const PREDECESSOR_TYPE = "witness.predecessor/1";
export const MAX_LOGS = 100;

export function isLogId(s: unknown): s is string {
  if (typeof s !== "string") return false;
  const [kid, session, ...more] = s.split("/");
  return more.length === 0 && /^[A-Za-z0-9_-]{43}$/.test(kid!) && session !== undefined && SESSION_ID.test(session);
}

function read(entry: Buffer, type: string): Strings | null {
  const v = readLine(entry, type);
  return allStrings(v) ? v : null;
}

// The line that closes a log, to be written as its entry number `entry`. Signed with the
// log's own key, or with its recovery key when its header names one.
export function successorLine(old: LogHeader, entry: number, successor: string, key: KeyObject): string {
  const o = { type: SUCCESSOR_TYPE, log_id: logIdOf(old), entry: String(entry), successor, public_key: keyHex(key) };
  const line = jcs({ ...o, signature: signatureOver(o, key) });
  if (readSuccessor(Buffer.from(line), entry, old) === null) throw new Error("this key can't name a successor for this log, or the successor isn't another log's ID");
  return line;
}

// The log ID that entry number `entry` of the log names as its successor, or null when
// the entry is an ordinary one.
export function readSuccessor(bytes: Buffer, entry: number, h: LogHeader): string | null {
  const v = read(bytes, SUCCESSOR_TYPE);
  if (v === null || v["log_id"] !== logIdOf(h) || v["entry"] !== String(entry) || !isLogId(v["successor"]) || v["successor"] === v["log_id"]) return null;
  const key = v["public_key"] ?? "";
  if (!HEX32.test(key)) return null;
  const right = h.recovery_key_sha256 === "" ? thumbprint(key) === h.kid : keyHash(key) === h.recovery_key_sha256;
  return right && signatureHolds(v, key) ? v["successor"] : null;
}

export interface Closing {
  entry: number;
  successor: string;
  // Signed with the recovery key that the log's header names, not with the log's own.
  recovery: boolean;
  // Entries after the closing line. The log was closed and went on: exit 10.
  after: number;
  // Entries after it that only announce erasures.
  notices?: number;
}

// The first valid closing line among a log's entries, the first of which is number `first`.
export function findClosing(entries: Iterable<Buffer>, h: LogHeader, first = 1): Closing | null {
  let n = first - 1;
  let found: Closing | null = null;
  for (const e of entries) {
    n++;
    if (found !== null) found.after++;
    else {
      const successor = readSuccessor(e, n, h);
      if (successor !== null) found = { entry: n, successor, recovery: h.recovery_key_sha256 !== "", after: 0 };
    }
  }
  return found;
}

export const WHY = ["closed", "key_lost", "overtaken"] as const;
export interface Predecessor {
  logId: string;
  reason: (typeof WHY)[number];
  entries: number;
  root: string;
  receiptSha256: string;
}

// The new log's first entry. `last` is the old log's last receipt that its owner's file fits.
export function predecessorLine(reason: Predecessor["reason"], last: WitnessReceipt): string {
  const line = jcs({ type: PREDECESSOR_TYPE, log_id: `${last["kid"]}/${last["session_id"]}`, reason, entries: last["count"], root: last["last_entry_hash"], receipt_sha256: objectHash(last) });
  if (readPredecessor(Buffer.from(line)) === null) throw new Error("that receipt can't be the end of a log");
  return line;
}

// What a log's entry 1 says of the log before it, or null. Always a claim by the new log.
export function readPredecessor(entryOne: Buffer): Predecessor | null {
  const v = read(entryOne, PREDECESSOR_TYPE);
  const entries = decimal(v?.["entries"], MAX_COUNT);
  if (v === null || !isLogId(v["log_id"]) || !WHY.includes(v["reason"] as Predecessor["reason"]) || !(entries >= 1) || !TAGGED.test(v["root"] ?? "") || !TAGGED.test(v["receipt_sha256"] ?? "")) return null;
  return { logId: v["log_id"], reason: v["reason"] as Predecessor["reason"], entries, root: v["root"]!, receiptSha256: v["receipt_sha256"]! };
}

export interface Link {
  // By a key that nobody can have who only had a copy of the old log's folder.
  confirmed: boolean;
  // What the witness holds, or the old log itself, says otherwise.
  disproved: boolean;
  // The old log's receipts for more entries than the new log claims.
  later: number;
  text: string;
}

const COPY = "whoever had a copy of the old log's key could have done this";

// How the claim in a new log's entry 1 stands. `receipts`: the witness's for the old log,
// already verified. `closing`: what the old log's own file shows; undefined when that
// file wasn't given, null when it has no valid closing line.
export function checkLink(newId: string, p: Predecessor, receipts: readonly WitnessReceipt[], closing: Closing | null | undefined): Link {
  const later = receipts.filter((r) => Number(r["count"]) > p.entries).length;
  const held = receipts.some((r) => objectHash(r) === p.receiptSha256 && r["count"] === String(p.entries) && r["last_entry_hash"] === p.root && `${r["kid"]}/${r["session_id"]}` === p.logId);
  const says = `Entry 1 says that this log goes on from ${p.logId} after its entry ${p.entries}`;
  const more = later > 0 ? ` The witness signed ${later} later receipt(s) for the old log: ${closing?.notices ? "after its end it announces erasures" : "it went on after that"}.` : "";
  const open = (why: string): Link => ({ confirmed: false, disproved: false, later, text: `${says}. Not confirmed: ${why}` });
  const no = (why: string): Link => ({ confirmed: false, disproved: true, later, text: `${says}. That is false: ${why}` });
  if (!held) return no("the witness holds no such receipt for that log.");
  if (closing != null && closing.successor !== newId) return no(`the old log names another successor, ${closing.successor}.${more}`);
  if (p.reason === "closed" && closing != null && closing.entry !== p.entries) return no(`the old log was closed at its entry ${closing.entry}.${more}`);
  if (closing != null && closing.after > 0) return open(`the old log went on after it was closed.${more}`);
  // A log whose key is gone gets no receipt for its closing line, so that line stands
  // after the last receipt.
  if (closing?.recovery && (p.reason === "closed" || closing.entry > p.entries)) return { confirmed: true, disproved: false, later, text: `${says}. Confirmed by the old log's last entry: whoever holds that log's recovery key says that it goes on here.${more}` };
  if (p.reason === "overtaken") {
    if (later === 0) return no(`the record under the old ID has nothing after entry ${p.entries}, so nobody got ahead of it there.`);
    return open(`the record under the old ID goes on after entry ${p.entries} with a version that isn't this log. Either a copy or a thief got ahead, or this log was changed after entry ${p.entries}. The witness can't tell which.`);
  }
  if (p.reason === "key_lost") return open(`its owner says that the old log's key was lost, and nothing signed shows it: ${COPY}.${more}`);
  if (closing === undefined) return open(`only the old log's own last entry can confirm it, and that log wasn't given.${more}`);
  if (closing === null) return open(`the old log has no signed closing line.${more}`);
  return open(`the old log's last entry says the same, signed with that log's own key, and ${COPY}. Only a recovery key, made when a log begins and kept elsewhere, can confirm it.${more}`);
}

export interface Chain {
  logs: string[]; // the first one included
  // Why the walk ended: no further log, one that was already seen, or MAX_LOGS reached.
  ended: "end" | "loop" | "limit";
}

// Follows a log's successors, or its predecessors: `next` gives the log that one names.
export async function followLogs(start: string, next: (logId: string) => Promise<string | null> | string | null, max = MAX_LOGS): Promise<Chain> {
  const seen = new Set([start]);
  for (let at = start; ; ) {
    const to = await next(at);
    if (to === null) return { logs: [...seen], ended: "end" };
    if (seen.has(to)) return { logs: [...seen], ended: "loop" };
    if (seen.size >= max) return { logs: [...seen], ended: "limit" };
    seen.add((at = to));
  }
}
