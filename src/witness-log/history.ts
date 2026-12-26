// Whether a log's receipts form one history (docs/spec/witness-log-1.md section 5).
// Each names the one before by its count and by its hash, so the receipts alone show a
// missing one and a witness that signed two versions. No log is needed.

import type { WitnessReceipt } from "../witness.js";
import { pause } from "./limit.js";
import { MAX_COUNT } from "./seal.js";
import { TAGGED, decimal, objectHash } from "./signed.js";

export interface MissingReceipt {
  count: number;
  sha256: string;
  namedBy: WitnessReceipt;
}

export interface Contradiction {
  // Both signed by the witness: together they show its fault to anyone with its key.
  receipts: [WitnessReceipt, WitnessReceipt];
  why: string;
}

export interface History {
  one: boolean; // nothing missing, nothing contradicted, and every receipt names the one before
  missing: MissingReceipt[];
  contradictions: Contradiction[];
  // From a witness that doesn't say what a receipt extends: nothing is known about these.
  silent: WitnessReceipt[];
}

export interface Extends {
  count: number; // 0: the first receipt that the witness signed for the log
  sha256: string;
}

// What a receipt says it extends. Undefined when it says nothing, null when what it says
// is malformed: such a receipt can't be used.
export function extendsIn(r: WitnessReceipt): Extends | null | undefined {
  const c = r["extends_count"];
  const sha256 = r["extends_receipt_sha256"];
  if (c === undefined && sha256 === undefined) return undefined;
  const count = decimal(c, MAX_COUNT);
  if (sha256 === undefined || !(count < decimal(r["count"], MAX_COUNT)) || !(count === 0 ? sha256 === "" : TAGGED.test(sha256))) return null;
  return { count, sha256 };
}

// `receipts` are for one log, each already verified under the witness's key.
export function oneHistory(receipts: readonly WitnessReceipt[]): History {
  const out: History = { one: false, missing: [], contradictions: [], silent: [] };
  const silent = new Set<string>();
  const linked: { r: WitnessReceipt; hash: string; count: number; ext: Extends }[] = [];
  const log = receipts[0] === undefined ? "" : `${receipts[0]["kid"]}/${receipts[0]["session_id"]}`;
  for (const [hash, r] of new Map(receipts.map((x) => [objectHash(x), x]))) {
    pause(8);
    if (`${r["kid"]}/${r["session_id"]}` !== log) throw new Error("the receipts are for different logs");
    const ext = extendsIn(r);
    if (ext === null) throw new Error(`what the receipt for ${r["count"]} entries says it extends is malformed`);
    if (ext === undefined) {
      out.silent.push(r);
      silent.add(hash);
    }
    else linked.push({ r, hash, count: Number(r["count"]), ext });
  }
  linked.sort((a, b) => a.count - b.count || (a.hash < b.hash ? -1 : 1));
  const hashes = new Set(linked.map((x) => x.hash));
  linked.forEach((b, i) => {
    const a = linked[i - 1];
    const both = (why: string): void => void out.contradictions.push({ receipts: [a!.r, b.r], why });
    if (a !== undefined && a.count === b.count) {
      return both(a.r["last_entry_hash"] === b.r["last_entry_hash"] ? `the witness signed two receipts for the same ${b.count} entries` : `the witness signed two versions of the log with ${b.count} entries`);
    }
    if (a !== undefined && b.ext.count < a.count) {
      return both(`the witness signed for ${b.count} entries as if its last receipt had been for ${b.ext.count}, though it had signed for ${a.count}`);
    }
    if (a !== undefined && b.ext.count === a.count) {
      if (!hashes.has(b.ext.sha256)) both(`the receipt for ${b.count} entries extends another receipt for ${a.count} entries than this one`);
      else if (Date.parse(b.r["received_at"]!) < Date.parse(a.r["received_at"]!)) both(`the receipt for ${b.count} entries is dated before the one for ${a.count} that it extends`);
      return;
    }
    // One that says nothing of its own can still be the one named.
    if (b.ext.count > 0 && !silent.has(b.ext.sha256)) out.missing.push({ count: b.ext.count, sha256: b.ext.sha256, namedBy: b.r });
  });
  out.one = linked.length > 0 && out.missing.length === 0 && out.contradictions.length === 0 && out.silent.length === 0;
  return out;
}
