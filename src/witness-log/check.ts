// Compares a log with everything the witness holds for its ID. For an auditor who
// has only the log and its ID, and for the log's owner.

import { collectReceiptsFromWitness, type WitnessReceipt } from "../witness.js";
import { countOf, fetchAnchor, receiptFault, type AnchorAnswer } from "./receipt.js";
import { EXIT, WitnessLogError, type LogId, type WitnessChoice } from "./state.js";
import { LogTree, leafHash, tagged } from "./tree.js";

export interface CheckInput {
  id: LogId;
  witness: WitnessChoice;
  leaves: Buffer[]; // of the entries given, oldest first
  unfinished: Buffer; // bytes after the last newline
  // Receipts the log's owner kept. One the witness doesn't list is reported.
  kept?: readonly WitnessReceipt[];
  // The owner's own leaf hashes: they let the check name the entry that changed.
  // They are used only when they lead to what the witness signed.
  knownLeaves?: readonly Buffer[];
  // How many entries at the start come from knownLeaves and not from a file.
  notInFiles?: number;
  // Skip the question about Bitcoin.
  noAnchor?: boolean;
}

export interface CheckResult {
  exit: number;
  verdict: "UNCHANGED" | "CHANGED" | "SHORTER" | "NOT CHECKED";
  text: string;
  entries: number;
  coveredThrough: number;
  notCovered: number;
  receipts: number;
  firstSeen?: string;
  lastSeen?: string;
  // The Bitcoin proof of the earliest receipt that covers every covered entry.
  anchor?: AnchorAnswer;
}

export async function checkLog(o: CheckInput): Promise<CheckResult> {
  const tree = new LogTree();
  for (const l of o.leaves) tree.add(l);
  const base = { entries: tree.size, coveredThrough: 0, notCovered: tree.size, receipts: 0 };
  const not = (exit: number, why: string): CheckResult => ({ ...base, exit, verdict: "NOT CHECKED", text: `NOT CHECKED: ${why}` });

  const got = await collectReceiptsFromWitness(o.witness.url, o.id.kid, o.id.sessionId);
  if (!got.ok) return not(EXIT.unreachable, `the witness could not be asked (${got.reason}).`);
  const listed: WitnessReceipt[] = [];
  for (const r of got.receipts) {
    const fault = receiptFault(r, o.id, o.witness);
    if (fault !== null) return not(EXIT.unreadable, `the witness returned a receipt that can't be used: ${fault}.`);
    listed.push(r as WitnessReceipt);
  }
  const seen = new Set(listed.map((r) => `${r["count"]}:${r["last_entry_hash"]}`));
  const missing: WitnessReceipt[] = [];
  for (const r of o.kept ?? []) {
    const fault = receiptFault(r, o.id, o.witness);
    if (fault !== null) return not(EXIT.unreadable, `a receipt from the owner can't be used: ${fault}.`);
    if (!seen.has(`${r["count"]}:${r["last_entry_hash"]}`)) missing.push(r);
  }
  const all = [...listed, ...missing].sort((a, b) => countOf(a) - countOf(b) || (a["received_at"]! < b["received_at"]! ? -1 : 1));
  if (all.length === 0) return not(EXIT.usage, "the witness holds no receipts for this log ID.");
  const times = all.map((r) => r["received_at"]!).sort();
  const facts = { receipts: all.length, firstSeen: times[0]!, lastSeen: times.at(-1)! };
  const top = countOf(all.at(-1)!);

  // A log that lost only its final newline: the last line counts when a receipt says so.
  let openTail = o.unfinished.length > 0;
  if (openTail && top === tree.size + 1) {
    const withTail = new LogTree();
    for (const l of o.leaves) withTail.add(l);
    withTail.add(leafHash(o.unfinished));
    if (all.some((r) => countOf(r) === top && r["last_entry_hash"] === tagged(withTail.root()))) {
      tree.add(leafHash(o.unfinished));
      openTail = false;
    }
  }

  let last = 0;
  for (const r of all) {
    const n = countOf(r);
    if (n > tree.size) {
      const missed = top - tree.size;
      return {
        ...base, ...facts, exit: EXIT.shorter, verdict: "SHORTER", coveredThrough: last, notCovered: tree.size - last,
        text: `SHORTER: the witness saw ${top} entries by ${facts.lastSeen}; ${tree.size} are here, so ${missed} ${missed === 1 ? "is" : "are"} missing. ${last > 0 ? `Entries 1 to ${last} match.` : "Nothing in the part given could be checked."} It is an older copy, one file of several, or it was cut.`,
      };
    }
    if (tagged(tree.root(n)) !== r["last_entry_hash"]) {
      const text = n === last
        ? `CHANGED or forked: the witness holds two different records for entries 1 to ${n}, both signed with this log's key.`
        : `CHANGED: ${where(o.knownLeaves, tree, r, last)} what the witness saw on ${r["received_at"]}.${last > 0 ? ` Entries 1 to ${last} match an earlier receipt.` : ""}`;
      return { ...base, ...facts, exit: EXIT.changed, verdict: "CHANGED", text, coveredThrough: last, notCovered: tree.size - last };
    }
    last = n;
  }
  if (missing.length > 0) {
    return { ...not(EXIT.unreadable, `the log matches, but the witness's own list leaves out ${missing.length} receipt(s) that the owner holds. Ask the witness why.`), ...facts };
  }
  const later = tree.size - last;
  const lines = [
    `UNCHANGED: entries 1 to ${last} are what the witness saw. First seen ${facts.firstSeen}, last seen ${facts.lastSeen}, ${all.length} receipt(s).`,
  ];
  if ((o.notInFiles ?? 0) > 0) lines.push(`Entries 1 to ${o.notInFiles} are in an older file and only their kept hashes were compared. Give the older files first to check them too.`);
  if (later > 0 || openTail) lines.push(`${later + (openTail ? 1 : 0)} later ${later + (openTail ? 1 : 0) === 1 ? "entry has" : "entries have"} no receipt yet.`);
  const result: CheckResult = { ...base, ...facts, exit: EXIT.ok, verdict: "UNCHANGED", text: "", coveredThrough: last, notCovered: later + (openTail ? 1 : 0) };
  if (o.noAnchor !== true) {
    result.anchor = await fetchAnchor(o.witness, all.find((r) => countOf(r) === last)!);
    lines.push(anchorLine(result.anchor));
  }
  result.text = lines.join("\n");
  return result;
}

export function anchorLine(a: AnchorAnswer): string {
  if (a.kind === "not_yet") return "Bitcoin: not yet. The witness ties its receipts to Bitcoin every few minutes and a block confirms them some hours later.";
  if (a.kind === "none") return `Bitcoin: no proof (${a.why}).`;
  const { claims, batch } = a.check;
  if (claims.length === 0) return `Bitcoin: batch ${batch} is waiting for a block, usually some hours.`;
  return `Bitcoin: the receipt is in batch ${batch}, whose proof ends in block ${claims[0]!.height}. That is a claim until it is compared with the block: add --bitcoin.`;
}

// "entry 12 is not" when the owner's hashes show which, else the span.
function where(known: readonly Buffer[] | undefined, tree: LogTree, r: WitnessReceipt, last: number): string {
  const n = countOf(r);
  if (known !== undefined && known.length >= n) {
    const t = new LogTree();
    for (const l of known.slice(0, n)) t.add(l);
    if (tagged(t.root()) === r["last_entry_hash"]) {
      const bad: number[] = [];
      for (let i = 0; i < n; i++) if (!t.leaf(i).equals(tree.leaf(i))) bad.push(i + 1);
      if (bad.length === 1) return `entry ${bad[0]} is not`;
      if (bad.length > 1) return `${bad.length} entries, the first of them entry ${bad[0]}, are not`;
    }
  }
  return last + 1 === n ? `entry ${n} is not` : `entries ${last + 1} to ${n} are not`;
}

export function unusable(e: unknown): never {
  throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${(e as Error).message}.`);
}
