// Compares a log with everything the witness holds for its ID. For an auditor who
// has only the log and its ID, and for the log's owner.

import { collectReceiptsFromWitness, type Collected, type WitnessReceipt } from "../witness.js";
import { countOf, extendsOf, fetchAnchor, receiptFault, type AnchorAnswer } from "./receipt.js";
import { entriesOf } from "./files.js";
import { readKeptProofs, usableProofs } from "./proofs.js";
import {
  EXIT,
  HO_WITNESS,
  WitnessLogError,
  chooseWitness,
  findIdentity,
  parseLogId,
  parseEvidence,
  readReceipts,
  readPlace,
  stateDirFor,
  type LogId,
  type WitnessChoice,
  type WitnessOptions,
} from "./state.js";
import { atOnce, keptContents } from "./store.js";
import { HashList, LogTree, contentHash, tagged } from "./tree.js";

export interface CheckInput {
  id: LogId;
  witness: WitnessChoice;
  entries: HashList; // SHA-256 of each entry given, oldest first
  unfinished: Buffer; // bytes after the last newline
  // Receipts the log's owner kept. One the witness doesn't list is reported.
  kept?: readonly WitnessReceipt[];
  // The owner's own hashes of the entries: they let the check name the one that changed.
  // They are used only when they lead to what the witness signed.
  known?: HashList;
  // How many entries at the start come from `known` and not from a file.
  notInFiles?: number;
  // Skip the question about Bitcoin.
  noAnchor?: boolean;
  // Bitcoin proofs that were kept (witness.anchor-proof/1).
  proofs?: readonly unknown[];
  // Don't ask the witness, which may be gone: go by `kept` alone.
  offline?: boolean;
  // Told when the witness asks to wait: how long, and how many receipts it has listed.
  onWait?: ((ms: number, got: number) => void) | undefined;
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
  // When the witness first signed for all the covered entries.
  allSeen?: string;
  // The Bitcoin proof of the earliest receipt that covers every covered entry, or a
  // kept one that covers fewer: `anchorFor` says which receipt it is for.
  anchor?: AnchorAnswer;
  anchorFor?: { entries: number; receivedAt: string };
  // The witness wasn't asked.
  offline?: true;
}

export async function checkLog(o: CheckInput): Promise<CheckResult> {
  const tree = treeOf(o.entries);
  const base = { entries: tree.size, coveredThrough: 0, notCovered: tree.size, receipts: 0, ...(o.offline === true ? { offline: true as const } : {}) };
  const not = (exit: number, why: string): CheckResult => ({ ...base, exit, verdict: "NOT CHECKED", text: `NOT CHECKED: ${why}` });

  const got: Collected = o.offline === true ? { ok: true, receipts: [] } : await collectReceiptsFromWitness(o.witness.url, o.id.kid, o.id.sessionId, { onWait: o.onWait ?? (() => {}) });
  if (!got.ok) return not(EXIT.unreachable, `the witness could not be asked (${got.reason}). With the file the log's owner kept (chirindo witness evidence), it can be checked without the witness: --offline --receipts <file>.`);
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
  if (all.length === 0) return not(EXIT.usage, o.offline === true ? "there are no receipts to check with. Give the file the log's owner kept: --receipts <file>." : "the witness holds no receipts for this log ID.");
  const times = all.map((r) => r["received_at"]!).sort();
  const facts = { receipts: all.length, firstSeen: times[0]!, lastSeen: times.at(-1)! };
  const top = countOf(all.at(-1)!);

  // A log that lost only its final newline: the last line counts when a receipt says so.
  let openTail = o.unfinished.length > 0;
  if (openTail && top === tree.size + 1) {
    const withTail = treeOf(o.entries);
    withTail.addEntry(contentHash(o.unfinished));
    if (all.some((r) => countOf(r) === top && r["last_entry_hash"] === tagged(withTail.root()))) {
      tree.addEntry(contentHash(o.unfinished));
      openTail = false;
    }
  }

  const fork = all.find((r) => r["fork"] === "true");
  if (fork !== undefined) {
    return { ...base, ...facts, exit: EXIT.changed, verdict: "CHANGED", text: `CHANGED or forked: the witness holds two different records for entries 1 to ${countOf(fork)}, both signed with this log's key.` };
  }
  const firstOne = (): number | undefined => (o.known === undefined ? undefined : firstDifference(o.known, tree, all.at(-1)!));
  let last = 0;
  for (const r of all) {
    const n = countOf(r);
    const matched = last > 0 ? ` ${last === 1 ? "Entry 1 matches" : `Entries 1 to ${last} match`} an earlier receipt.` : "";
    if (n > tree.size) {
      const missed = top - tree.size;
      const first = firstOne();
      return {
        ...base, ...facts, exit: EXIT.shorter, verdict: "SHORTER", coveredThrough: last, notCovered: tree.size - last,
        text: `SHORTER: the witness saw ${top} entries by ${facts.lastSeen}; ${tree.size} are here, so ${missed} ${missed === 1 ? "is" : "are"} missing.${first === undefined || first > tree.size ? "" : ` The first difference is at entry ${first}.`}${matched} Either this copy is older than the last receipt, or only some of the log's files were given, or entries were removed.`,
      };
    }
    if (tagged(tree.root(n)) !== r["last_entry_hash"]) {
      const first = firstOne();
      const text = n === last
        ? `CHANGED or forked: the witness holds two different records for entries 1 to ${n}, both signed with this log's key.`
        : first !== undefined && first <= n
          ? `CHANGED: from entry ${first} on, the log is not what the witness saw on ${r["received_at"]}.`
          : `CHANGED: ${last + 1 === n ? `entry ${n}` : `at least one of entries ${last + 1} to ${n}`} was changed, removed, added or moved after the witness saw ${last + 1 === n ? "it" : "them"} on ${r["received_at"]}.${matched}${top > tree.size ? ` The witness saw ${top} entries in all; ${tree.size} are here.` : ""}${last === 0 ? " (The same shows when an older file of the log is missing or the files are out of order.)" : ""}`;
      return { ...base, ...facts, exit: EXIT.changed, verdict: "CHANGED", text, coveredThrough: last, notCovered: tree.size - last };
    }
    last = n;
  }
  if (missing.length > 0 && o.offline !== true) {
    return { ...not(EXIT.unreadable, `the log matches, but the witness's own list leaves out ${missing.length} receipt(s) that the owner holds. Ask the witness why.`), ...facts };
  }
  const later = tree.size - last + (openTail ? 1 : 0);
  const wholeBy = all.find((r) => countOf(r) === last)!; // sorted by time within a count
  const whole = wholeBy["received_at"]!;
  const start = countOf(all[0]!);
  const from = o.notInFiles ?? 0;
  const lines = [
    from >= last
      ? `NOT CHECKED: no entry in the file given has a receipt yet; entries 1 to ${from} are in older files that were not given.`
      : `UNCHANGED: ${from + 1 === last ? `entry ${last} is` : `entries ${from + 1} to ${last} are`} what the witness saw. ${last === 1 ? "It was" : "All of them were"} on record by ${whole}${start < last ? `; the first receipt, for ${start === 1 ? "entry 1" : `entries 1 to ${start}`}, is from ${facts.firstSeen}` : ""}. ${all.length} receipt(s).`,
  ];
  if (from > 0 && from < last) lines.push(`${from === 1 ? "Entry 1 is" : `Entries 1 to ${from} are`} in older files that were not given: NOT CHECKED. Give those files first to check them too.`);
  if (later > 0) lines.push(o.offline === true ? `${later} later ${later === 1 ? "entry has" : "entries have"} no receipt among those given: NOT CHECKED. The witness may hold one that shows a change.` : `${later} later ${later === 1 ? "entry has" : "entries have"} no receipt: nobody outside vouches for ${later === 1 ? "it" : "them"}.`);
  lines.push(historyLine(all));
  const ok = from < last;
  const result: CheckResult = { ...base, ...facts, exit: !ok ? EXIT.waiting : o.offline === true ? EXIT.offline : EXIT.ok, verdict: ok ? "UNCHANGED" : "NOT CHECKED", text: "", coveredThrough: last, notCovered: later, allSeen: whole };
  if (o.offline === true) {
    lines.push("The witness was NOT asked. This goes by the receipts given: each is signed by the witness, and one that was left out would not show. When the witness can be reached, check without --offline.");
  }
  if (o.noAnchor !== true) {
    result.anchor = o.offline === true ? { kind: "none", why: "none was kept" } : await fetchAnchor(o.witness, wholeBy);
    result.anchorFor = { entries: last, receivedAt: whole };
    if ((result.anchor.kind !== "proof" || result.anchor.check.claims.length === 0) && o.proofs !== undefined && o.proofs.length > 0) {
      const { good, wrong } = usableProofs(o.proofs, all, o.witness);
      const best = good.at(-1);
      if (best !== undefined) {
        if (o.offline !== true && countOf(best.receipt) < last) lines.push(`For entries 1 to ${last}: ${anchorLine(result.anchor)}`);
        result.anchor = { kind: "proof", proof: {}, check: best.check };
        result.anchorFor = { entries: countOf(best.receipt), receivedAt: best.receipt["received_at"]! };
      }
      if (wrong !== undefined) lines.push(`Bitcoin: a kept proof can't be used (${wrong}).`);
    }
    lines.push((result.anchorFor.entries < last ? `For entries 1 to ${result.anchorFor.entries}: ` : "") + anchorLine(result.anchor));
  }
  result.text = lines.join("\n");
  return result;
}

export interface CheckRequest {
  // The log's files, oldest first.
  paths: readonly string[];
  // The ID someone was handed. Without it, the one kept beside the last file.
  id?: string | undefined;
  // A file of receipts the owner kept.
  receipts?: string | undefined;
  // Don't ask the witness: go by `receipts`, or by what is kept beside the log.
  offline?: boolean | undefined;
  witness?: WitnessOptions | undefined;
  // Told when the witness asks to wait: how long, and how many receipts it has listed.
  onWait?: ((ms: number, got: number) => void) | undefined;
}

// Checks a log's files with what was handed over, or with what is kept beside them.
export async function checkFiles(q: CheckRequest): Promise<CheckResult & { id: LogId; witness: WitnessChoice; keptList: boolean }> {
  const choice = chooseWitness(q.witness);
  let entries = new HashList();
  let unfinished: Buffer = Buffer.alloc(0);
  q.paths.forEach((p, i) => {
    const f = atOnce(entriesOf(p, i < q.paths.length - 1));
    entries.push(f.hashes.bytes);
    unfinished = f.unfinished;
  });
  const given = q.receipts === undefined ? undefined : parseEvidence(q.receipts);
  let kept = given?.receipts;
  let proofs: readonly unknown[] | undefined = given?.proofs;
  if (kept !== undefined && kept.length === 0) throw new WitnessLogError(EXIT.usage, `${q.receipts} holds no receipts.`);
  let known: HashList | undefined;
  let notInFiles = 0;
  let id: LogId;
  let witness = choice ?? HO_WITNESS;
  if (q.id !== undefined) id = parseLogId(q.id);
  else {
    const dir = stateDirFor(q.paths.at(-1)!);
    const own = findIdentity(dir, choice);
    if (own === undefined) {
      throw new WitnessLogError(EXIT.usage, "NOT CHECKED: no log ID is known for this file. Give the ID you were handed: --id <log ID>. Don't witness this file to get past this: that would start a new record of whatever it says now.");
    }
    id = { kid: own.kid, sessionId: own.sessionId };
    witness = choice ?? own.witness;
    if (kept === undefined) {
      kept = readReceipts(dir);
      proofs = readKeptProofs(dir);
    }
    known = keptContents(dir);
    const { start } = readPlace(dir);
    if (start > 0 && start <= known.length && q.paths.length === 1) {
      notInFiles = start;
      const given = entries;
      entries = new HashList(Buffer.from(known.slice(0, start).bytes));
      entries.push(given.bytes);
    }
  }
  const r = await checkLog({ id, witness, entries, unfinished, notInFiles, onWait: q.onWait, ...(kept === undefined ? {} : { kept }), ...(proofs === undefined ? {} : { proofs }), ...(q.offline === true ? { offline: true } : {}), ...(known === undefined ? {} : { known }) });
  if (q.offline === true && !r.text.includes("NOT asked")) r.text += "\nThe witness was NOT asked.";
  if (witness.keyHex !== HO_WITNESS.keyHex || witness.url !== HO_WITNESS.url) {
    r.text += `\nWitness: ${witness.name} at ${witness.url}, key ${witness.keyHex}${choice === undefined ? ". This is what the log's own folder names. Rely on it only if you know that address and key from elsewhere" : ""}.`;
  }
  return { ...r, id, witness, keptList: kept !== undefined };
}

function treeOf(entries: HashList): LogTree {
  const t = new LogTree();
  for (let i = 0; i < entries.length; i++) t.addEntry(entries.at(i));
  return t;
}

// What the witness's own check before each signature adds (spec section 2.1).
function historyLine(all: readonly WitnessReceipt[]): string {
  const at = all.findIndex((r) => extendsOf(r) !== undefined);
  if (at < 0) return "One history: NOT CHECKED by the witness, which is an older one. That these receipts fit one log is shown by this comparison only.";
  for (let i = at; i < all.length; i++) {
    const before = extendsOf(all[i]!);
    if (before === undefined) return `One history: the witness did not say of its receipt for ${upTo(countOf(all[i]!))} that it extends the one before. Ask the witness why.`;
    const have = i === 0 ? 0 : countOf(all[i - 1]!);
    if (before !== have) return `One history: the receipt for ${upTo(countOf(all[i]!))} extends one for ${upTo(before)}, and ${have === 0 ? "none before it is" : `the one before it here is for ${upTo(have)}, so that one isn't`} among these receipts. One is missing here, or the witness broke its own rule.`;
  }
  const since = at === 0 ? "each of its receipts" : `each of its receipts after the one for ${upTo(countOf(all[at - 1]!))}`;
  return `One history: before signing, the witness checked that ${since} extends the one before. It can't show that the witness itself never signed a second version.`;
}

const upTo = (n: number): string => (n === 0 ? "nothing" : n === 1 ? "entry 1" : `entries 1 to ${n}`);

export function anchorLine(a: AnchorAnswer): string {
  if (a.kind === "not_yet") return "Bitcoin: not yet. The witness ties its receipts to Bitcoin every few minutes and a block confirms them some hours later.";
  if (a.kind === "none") return `Bitcoin: no proof (${a.why}).`;
  const { claims, batch } = a.check;
  if (claims.length === 0) return `Bitcoin: batch ${batch} is waiting for a block, usually some hours.`;
  return `Bitcoin: the receipt is in batch ${batch}, whose proof ends in block ${claims[0]!.height}. That is a claim until it is compared with the block: add --bitcoin.`;
}

// The first entry that differs from the owner's own hashes. Only when those lead to
// what the witness signed; otherwise they prove nothing.
function firstDifference(known: HashList, now: LogTree, r: WitnessReceipt): number | undefined {
  const n = countOf(r);
  if (known.length < n) return undefined;
  const t = treeOf(known.slice(0, n));
  if (tagged(t.root()) !== r["last_entry_hash"]) return undefined;
  for (let i = 0; i < n; i++) if (i >= now.size || !t.leaf(i).equals(now.leaf(i))) return i + 1;
  return undefined;
}

export function unusable(e: unknown): never {
  throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${(e as Error).message}.`);
}
