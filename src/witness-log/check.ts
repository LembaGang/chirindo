// Compares a log with everything the witness holds for its ID. For an auditor who
// has the log, its ID and its proof file, and for the log's owner.

import { existsSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { collectReceiptsFromWitness, type WitnessReceipt } from "../witness.js";
import { batchesAfter } from "./batches.js";
import { entriesOf, type FileEntries } from "./files.js";
import { judgeReceipts, type InBatch, type Judged } from "./handover.js";
import { oneHistory, type History } from "./history.js";
import { KnownWitness } from "./known.js";
import { comparePart, type FileStart } from "./partial.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { evidenceBeside, proofFileFor, readEvidence, type Evidence } from "./prooffile.js";
import { checkAnchor, countOf, fetchAnchor, firstSeenNote, receiptFault, type AnchorAnswer } from "./receipt.js";
import { SaltSource, checkHeader, logIdOf, readingKeyHash, sealInto, sessionIdOf, wholeTree, type LogHeader } from "./seal.js";
import { objectHash, type Strings } from "./signed.js";
import { EXIT, WitnessLogError, chooseWitness, hasState, loadIdentity, parseLogId, readPlace, stateDirFor, worst, type Identity, type LogId, type WitnessChoice, type WitnessOptions } from "./state.js";
import { atOnce, keptContents } from "./store.js";
import { MAX_LOGS, checkLink, findClosing, readPredecessor, readSuccessor, type Closing } from "./successor.js";
import { usableProofs } from "./proofs.js";
import { HashList, LogTree, contentHash, tagged } from "./tree.js";

// A receipt without a Bitcoin proof after this long is overdue.
export const OVERDUE_MS = 48 * 3_600_000;

export interface CheckInput {
  id: LogId;
  witness: KnownWitness;
  entries: HashList; // SHA-256 of each entry given, oldest first
  unfinished: Buffer; // bytes after the last newline
  // The salts that the owner's reading keys give. Null: no key is at hand.
  salts: SaltSource | null;
  // The last entry that they reach; Infinity with the reading key itself.
  keysThrough: number;
  // Where files of a rotated log begin, from its proof file.
  files?: readonly FileStart[];
  // Receipts the log's owner kept. One the witness doesn't list is reported.
  kept?: readonly WitnessReceipt[];
  // The owner's own hashes of the entries: they let the check name the one that changed.
  known?: HashList;
  // Skip the question about Bitcoin.
  noAnchor?: boolean;
  // Bitcoin proofs and batch statements that were kept.
  proofs?: readonly unknown[];
  statements?: readonly Strings[];
  // Don't ask the witness, which may be gone: go by `kept` alone.
  offline?: boolean;
  // What the owner's proof file is called, for the texts.
  proofFile?: string;
  // Told when the witness asks to wait: how long, and how many receipts it has listed.
  onWait?: ((ms: number, got: number) => void) | undefined;
}

export interface CheckResult {
  exit: number;
  verdict: "UNCHANGED" | "CHANGED" | "SHORTER" | "NOT CHECKED";
  text: string;
  // The number of the first entry given, and of the last.
  first: number;
  entries: number;
  coveredThrough: number;
  notCovered: number;
  receipts: number;
  firstSeen?: string;
  lastSeen?: string;
  // When the witness first signed for all the covered entries.
  allSeen?: string;
  // CHANGED: between which entries, and after which time.
  changed?: { from: number; through: number; after: string };
  // Receipts that another one names and that nobody showed.
  missing?: { count: number; sha256: string }[];
  // Two receipts that show the witness's own fault.
  contradiction?: [WitnessReceipt, WitnessReceipt];
  // Receipts that were not used, and why.
  aside?: { count: number; received_at: string; why: string }[];
  // The Bitcoin proof of the earliest receipt that covers every covered entry, or a
  // kept one that covers fewer: `anchorFor` says which receipt it is for.
  anchor?: AnchorAnswer;
  anchorFor?: { entries: number; receivedAt: string };
  // The witness wasn't asked.
  offline?: true;
  // The last receipt that the entries given fit.
  lastFit?: WitnessReceipt;
}

const s = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const range = (a: number, b: number): string => (a === b ? `entry ${a}` : `entries ${a} to ${b}`);
const Range = (a: number, b: number): string => (a === b ? `Entry ${a}` : `Entries ${a} to ${b}`);

export async function checkLog(o: CheckInput): Promise<CheckResult> {
  const offline = o.offline === true;
  const { witness } = o;
  const base = { first: 1, entries: o.entries.length, coveredThrough: 0, notCovered: o.entries.length, receipts: 0, ...(offline ? { offline: true as const } : {}) };
  const not = (exit: number, why: string, more: Partial<CheckResult> = {}): CheckResult => ({ ...base, ...more, exit, verdict: "NOT CHECKED", text: `NOT CHECKED: ${why}` });
  void witness.history; // a witness without a key, or with two that contradict each other, ends it here

  let list: unknown[] = [];
  if (!offline) {
    const got = await collectReceiptsFromWitness(witness.url, o.id.kid, o.id.sessionId, { onWait: o.onWait ?? (() => {}) });
    if (!got.ok) return not(EXIT.unreachable, `the witness could not be asked (${got.reason}). With the log's proof file (${o.proofFile ?? "<log>.witness"}) it can be checked without the witness: --offline.`);
    list = got.receipts;
    await witness.ask();
  }
  const sorted = await sortOut(o, list);
  const { aside, judged } = sorted;
  const all = [...judged.good].sort((a, b) => countOf(a) - countOf(b) || (a["received_at"]! < b["received_at"]! ? -1 : 1));
  const used = aside.length === 0 ? {} : { aside: aside.map(({ receipt: r, why }) => ({ count: countOf(r), received_at: String(r["received_at"]), why })) };
  const asideText = aside.slice(0, 5).map(({ receipt: r, why, from }) => `NOT USED: a receipt ${from}${countOf(r) > 0 ? ` for ${range(1, countOf(r))}` : ""}: ${why}.`).concat(aside.length > 5 ? [`${aside.length - 5} more receipts were not used.`] : []);
  if (all.length === 0) {
    const why = aside.length > 0 ? `none of the receipts can be used.\n${asideText.join("\n")}` : offline ? "there are no receipts to check with. Give the log's proof file: --receipts <file>." : "the witness holds no receipts for this log ID.";
    return not(aside.length > 0 ? EXIT.unreadable : EXIT.usage, why, used);
  }
  const times = all.map((r) => r["received_at"]!).sort();
  const facts = { receipts: all.length, firstSeen: times[0]!, lastSeen: times.at(-1)!, ...used };
  const top = countOf(all.at(-1)!);
  const history = oneHistory(all);
  const lost = history.missing.map((m) => ({ count: m.count, sha256: m.sha256 }));
  // What the witness or the owner has to answer for: it comes first, also on a log that is unchanged.
  const faults = [
    ...lost.map((m) => `A RECEIPT IS MISSING: the one for ${range(1, m.count)}, which a later one names as ${m.sha256}. ${offline ? "The proof file leaves it out: ask the log's owner." : "Neither the witness nor the proof file has it: ask the witness why."}`),
    ...(sorted.unlisted > 0 ? [`The witness's own list leaves out ${s(sorted.unlisted, "receipt")} that the owner holds. Ask the witness why.`] : []),
    ...(aside.some((a) => a.fault) ? asideText : []),
  ];
  const notes = [
    ...(aside.some((a) => a.fault) ? [] : asideText),
    ...changesOf(witness),
    offline
      ? "The witness was NOT asked. This goes by the receipts given: each is signed by the witness, but a newer one that was left out would not show, nor whether the witness's signing key has been replaced since. When it can be reached, check without --offline."
      : witness.asked ? "" : "Not asked whether the witness's signing key has been replaced since: it gave no answer to that.",
  ].filter((l) => l !== "");
  const more = [...faults, ...notes];
  if (lost.length > 0) Object.assign(facts, { missing: lost });
  const faulty = faults.length > 0 ? EXIT.unreadable : EXIT.ok;

  if (o.salts === null) {
    const kept = o.proofFile ?? "<log>.witness";
    return not(EXIT.readingKey, `this log's reading key is missing, so its entries can't be compared with the witness's receipts. Ask the log's owner for the file ${kept}, or for what this prints: chirindo witness id <log> --reading-key. The log's ID was made from that key on the first day, so the owner had it. Until then treat the log as unproven, like one without receipts.\n${[`What the witness shows without it: ${s(all.length, "receipt")}, the last for ${range(1, top)}, from ${facts.firstSeen} to ${facts.lastSeen}. A single receipt with its entry can still be checked: chirindo witness verify.`, ...more].join("\n")}`, facts);
  }
  const forked = all.find((r) => r["fork"] === "true");
  const got = compare(o, o.salts, all);
  const contradiction = history.contradictions[0];
  if (contradiction !== undefined) {
    const fitsOf = (r: WitnessReceipt): string => (countOf(r) > got.tree.size ? "is for more entries than are here" : tagged(got.tree.root(countOf(r))) === r["last_entry_hash"] ? "fits this log" : "doesn't fit this log");
    const [a, b] = contradiction.receipts;
    return not(EXIT.unreadable, `THE WITNESS CONTRADICTS ITSELF: ${contradiction.why}. That is the witness's own fault, and no verdict on this log. Its receipt for ${range(1, countOf(a))} of ${a["received_at"]} ${fitsOf(a)}; the one for ${range(1, countOf(b))} of ${b["received_at"]} ${fitsOf(b)}. Keep both: they show it to anyone who has the witness's key.\n${JSON.stringify(a)}\n${JSON.stringify(b)}${more.length > 0 ? `\n${more.join("\n")}` : ""}`, { ...facts, contradiction: contradiction.receipts });
  }
  const { first, through: last, entries } = got;
  const place = { first, entries, coveredThrough: last, notCovered: Math.max(0, entries - last) + (got.openTail ? 1 : 0), ...(got.fit === undefined ? {} : { lastFit: got.fit }) };
  const fitting = got.fit === undefined ? "" : ` ${Range(first, last)} ${first === last ? "fits" : "fit"} the receipt of ${got.fit["received_at"]}.`;
  // With the reading key itself the ID tells a wrong key; keys for some entries are only signed.
  const orKey = o.keysThrough === Infinity ? "" : " Or the owner signed a wrong reading key. Both are for the owner to answer.";
  if (forked !== undefined) return { ...base, ...facts, exit: EXIT.changed, verdict: "CHANGED", text: `CHANGED or forked: the witness holds two different records for ${range(1, countOf(forked))}, both signed with this log's key.` };
  if (got.misfit !== undefined) {
    const n = countOf(got.misfit);
    const at = got.misfit["received_at"]!;
    const exact = o.known === undefined || first > 1 ? undefined : firstDifference(o.known, o.entries, o.salts, got.misfit);
    const where = Math.max(last + 1, 1);
    const text = [
      exact !== undefined
        ? `CHANGED: from entry ${exact} on, the log is not what the witness saw on ${at}.${fitting}`
        : `CHANGED:${fitting} Something in ${range(where, n)} was changed, removed, added or moved after ${at}.${orKey}`,
      `Whoever holds a receipt for ${where === n ? "that entry" : "one of those entries"}, with the entry in it, can show what it said: chirindo witness verify <receipt>.`,
      ...(top > entries ? [`The witness saw ${top} entries in all; ${s(entries, "is", "are")} here.`] : []),
      ...(last < first && exact === undefined ? ["The same shows when an older file of the log is missing or the files are out of order."] : []),
      ...more,
    ].join("\n");
    return { ...base, ...facts, ...place, exit: EXIT.changed, verdict: "CHANGED", text, changed: { from: where, through: n, after: at } };
  }
  const beyond = top > last;
  if (top > entries && o.keysThrough > entries) {
    const gone = o.known === undefined || first > 1 ? undefined : firstDifference(o.known, o.entries, o.salts, all.at(-1)!);
    const text = [
      `SHORTER: the witness saw ${top} entries by ${facts.lastSeen}; ${s(entries, "is", "are")} here, so ${s(top - entries, "is", "are")} missing.${gone === undefined || gone > entries ? "" : ` The first difference is at entry ${gone}.`}${fitting} Either this copy is older than the last receipt, or only some of the log's files were given, or entries were removed.`,
      ...more,
    ].join("\n");
    return { ...base, ...facts, ...place, exit: EXIT.shorter, verdict: "SHORTER", text };
  }
  if (last < first) {
    if (got.noKey !== undefined) return not(EXIT.readingKey, `the reading keys given don't reach entry ${got.noKey}. Ask the log's owner for the whole proof file.`, facts);
    return not(EXIT.waiting, `no entry here has a receipt yet that it could be compared with.${more.length > 0 ? `\n${more.join("\n")}` : ""}`, { ...facts, ...place });
  }

  const wholeBy = all.find((r) => countOf(r) === last)!;
  const whole = wholeBy["received_at"]!;
  const uncovered = place.notCovered;
  const open = beyond ? 0 : uncovered;
  const older = first > 1 ? ` ${Range(1, first - 1)} ${first === 2 ? "is" : "are"} not in the files you gave and ${first === 2 ? "was" : "were"} not compared.` : "";
  // Entries that are here and that the witness signed for, without the key to compare them.
  const unread = beyond ? uncovered : 0;
  const lines = [
    ...faults,
    unread > 0
      ? `UNCHANGED only through entry ${last} of ${entries + (got.openTail ? 1 : 0)}. ${s(unread, "entry", "entries")} here NOT COMPARED: the witness has signed for ${range(1, top)}, and the reading keys given end at entry ${last}. Take ${unread === 1 ? "it" : "them"} as unproven until the log's owner hands over the whole proof file.${older}`
      : open > 0
      ? `UNCHANGED through entry ${last} of ${entries + (got.openTail ? 1 : 0)}${first > 1 ? `, from entry ${first} on` : ""}. ${s(open, "entry", "entries")} NOT COVERED: ${offline ? "no receipt given covers" : "nobody outside vouches for"} ${open === 1 ? "it" : "them"}.${older}`
      : `UNCHANGED: ${range(first, last)}${first > 1 ? `.${older}` : ` ${first === last ? "is" : "are"} what the witness saw.`}`,
    `${Range(first, last)} ${first === last ? "was" : "were"} on record by ${whole}. ${s(all.length, "receipt")}.`,
  ];
  if (beyond && unread === 0) lines.push(`The record goes on to entry ${top}. Ask the owner for the rest.`);
  const early = countOf(all[0]!) > 0 ? firstSeenNote(all[0]!) : undefined;
  if (early !== undefined && first === 1) lines.push(early);
  lines.push(historyLine(history, all));
  lines.push(...notes);
  const result: CheckResult = { ...base, ...facts, ...place, exit: EXIT.ok, verdict: "UNCHANGED", text: "", allSeen: whole };
  let overdue = false;
  if (o.noAnchor !== true) {
    result.anchor = offline ? { kind: "none", why: "none was kept" } : await fetchAnchor(witness, wholeBy);
    result.anchorFor = { entries: last, receivedAt: whole };
    const waits = result.anchor.kind === "not_yet" || (result.anchor.kind === "proof" && result.anchor.check.claims.length === 0);
    overdue = waits && Date.now() - Date.parse(whole) > OVERDUE_MS;
    if ((result.anchor.kind !== "proof" || result.anchor.check.claims.length === 0) && o.proofs !== undefined && o.proofs.length > 0) {
      const { good, wrong } = usableProofs(o.proofs, all, witness);
      const best = good.at(-1);
      if (best !== undefined) {
        if (!offline && countOf(best.receipt) < last) lines.push(`For ${range(1, last)}: ${anchorLine(result.anchor)}`);
        result.anchor = { kind: "proof", proof: {}, check: best.check };
        result.anchorFor = { entries: countOf(best.receipt), receivedAt: best.receipt["received_at"]! };
      }
      if (wrong !== undefined) lines.push(`Bitcoin: a kept proof can't be used (${wrong}).`);
    }
    lines.push((result.anchorFor.entries < last ? `For ${range(1, result.anchorFor.entries)}: ` : "") + anchorLine(result.anchor));
    if (overdue) lines.push(`Bitcoin: OVERDUE. The receipt is from ${whole}, more than 48 hours ago, and no block confirms it yet. The receipt itself is not in doubt: ask the witness why.`);
  }
  result.exit = worst(faulty, unread > 0 ? EXIT.readingKey : EXIT.ok, uncovered > 0 || beyond || first > 1 ? EXIT.waiting : EXIT.ok, overdue ? EXIT.overdue : EXIT.ok, offline ? EXIT.offline : EXIT.ok);
  result.text = lines.join("\n");
  return result;
}

interface Aside {
  receipt: WitnessReceipt;
  why: string;
  from: string;
  // Somebody has to explain it: it isn't only out of date.
  fault: boolean;
}

// Which receipts count: those of the witness's list and those the owner kept, under the
// keys that the witness had.
async function sortOut(o: CheckInput, list: readonly unknown[]): Promise<{ judged: Judged; aside: Aside[]; unlisted: number }> {
  const aside: Aside[] = [];
  const good = new Map<string, WitnessReceipt>();
  const take = (rows: readonly unknown[], from: string): number => {
    let fresh = 0;
    for (const r of rows) {
      const why = receiptFault(r, o.id, o.witness);
      if (why !== null) aside.push({ receipt: (r ?? {}) as WitnessReceipt, why, from, fault: true });
      else if (!good.has(objectHash(r as WitnessReceipt))) {
        good.set(objectHash(r as WitnessReceipt), r as WitnessReceipt);
        fresh++;
      }
    }
    return fresh;
  };
  take(list, "from the witness");
  const fresh = take(o.kept ?? [], "from the log's owner");
  const { history } = o.witness;
  const inBatch: InBatch[] = [];
  const batches: Strings[] = [...(o.statements ?? [])];
  for (const p of o.proofs ?? []) {
    const own = (p as { receipt?: WitnessReceipt }).receipt;
    try {
      if (own !== undefined) checkAnchor(p, own, o.witness);
      if (own !== undefined) inBatch.push({ receipt: objectHash(own), batch: (p as { batch: Strings }).batch });
    } catch {
      /* said where the proofs are used */
    }
  }
  const all = [...good.values()];
  let judged = judgeReceipts(history, all, inBatch, batches);
  // After a theft the newest receipt that a genuine batch holds vouches for those before it.
  if (o.offline !== true && history.eras.some((e) => e.end?.reason === "key_stolen")) {
    const newest = judged.setAside.map((a) => a.receipt).sort((a, b) => countOf(b) - countOf(a)).slice(0, 5);
    for (const r of newest) {
      const a = await fetchAnchor(o.witness, r);
      if (a.kind !== "proof") continue;
      const batch = a.proof["batch"] as Strings;
      inBatch.push({ receipt: objectHash(r), batch });
      batches.push(batch, ...(await batchesAfter(o.witness, batch, Math.max(...history.eras.map((e) => e.end?.lastBatch ?? 0)))));
      const before = judged.setAside.length;
      judged = judgeReceipts(history, all, inBatch, batches);
      if (judged.setAside.length < before) break;
    }
  }
  for (const { receipt, why } of judged.setAside) aside.push({ receipt, why, from: "that no longer counts", fault: false });
  return { judged, aside, unlisted: o.offline === true ? 0 : fresh };
}

function changesOf(w: KnownWitness): string[] {
  return w.history.applied.map((h) => `The witness changed its signing key from ${h["from_key_id"]} to ${h["to_key_id"]} on ${h["effective_at"]} (${h["reason"]!.replace("_", " ")}).${w.asked ? "" : " This comes from the log's owner, and is signed as this version expects."}`);
}

interface Compared {
  first: number;
  through: number; // the last entry that a receipt covers and that is unchanged; first-1 when none is
  entries: number; // the number of the last entry given
  tree: LogTree;
  fit?: WitnessReceipt | undefined;
  misfit?: WitnessReceipt | undefined;
  noKey?: number | undefined;
  openTail: boolean;
}

// The entries against every receipt in order, from entry 1; when that doesn't fit, from
// where a rotated log's file is noted to begin.
function compare(o: CheckInput, salts: SaltSource, all: readonly WitnessReceipt[]): Compared {
  const tree = new LogTree();
  const noKey = atOnce(sealInto(tree, o.entries, salts)) ?? undefined;
  const top = countOf(all.at(-1)!);
  // A log that lost only its final newline: the last line counts when a receipt says so.
  let openTail = o.unfinished.length > 0;
  let entries = o.entries.length;
  if (openTail && top === entries + 1 && noKey === undefined && salts.salt(top) !== null) {
    const longer = new HashList(Buffer.concat([o.entries.bytes, contentHash(o.unfinished)]));
    const t = new LogTree();
    atOnce(sealInto(t, longer, salts));
    if (all.some((r) => countOf(r) === top && r["last_entry_hash"] === tagged(t.root()))) {
      tree.add(t.leaf(entries));
      entries++;
      openTail = false;
    }
  }
  const out: Compared = { first: 1, through: 0, entries, tree, noKey, openTail };
  for (const r of all) {
    const n = countOf(r);
    if (n > tree.size) break;
    if (tagged(tree.root(n)) !== r["last_entry_hash"]) {
      out.misfit = r;
      break;
    }
    out.through = n;
    out.fit ??= r;
    if (n > countOf(out.fit)) out.fit = r;
  }
  if ((out.misfit === undefined && top <= entries) || (o.files ?? []).length === 0) return out;
  const part = comparePart(Array.from({ length: o.entries.length }, (_, i) => o.entries.at(i)), salts, o.files!, all);
  if (part === null || part.first === 1 || (out.through > 0 && part.through - part.first + 1 <= out.through)) return out;
  return { first: part.first, through: part.through, entries: part.entries, tree, fit: all.find((r) => countOf(r) === part.through), misfit: part.misfit, noKey: part.noKey, openTail };
}

export interface CheckRequest {
  // The log's files, oldest first.
  paths: readonly string[];
  // The ID someone was handed. Without it, the one kept beside the last file.
  id?: string | undefined;
  // The log's proof file, when it isn't beside the log.
  receipts?: string | undefined;
  // The reading key as 64 hex characters, or a file that `id --reading-key` printed.
  readingKey?: string | undefined;
  // Logs that this one goes on from, each with its proof file beside it.
  before?: readonly string[] | undefined;
  // Don't ask the witness: go by the proof file.
  offline?: boolean | undefined;
  witness?: WitnessOptions | undefined;
  // Told when the witness asks to wait: how long, and how many receipts it has listed.
  onWait?: ((ms: number, got: number) => void) | undefined;
}

export interface FilesResult extends CheckResult {
  id: LogId;
  witness: KnownWitness;
  // Whether the owner's own receipts were compared with the witness's list.
  keptList: boolean;
  header?: LogHeader | undefined;
  // The log's closing line, when it has a valid one.
  closing?: Closing | undefined;
  // The log that entry 1 says this one goes on from.
  predecessor?: { log_id: string; confirmed: boolean } | undefined;
}

// Checks a log's files with what was handed over, or with what is kept beside them, and
// the logs that it goes on from when their files are given.
export async function checkFiles(q: CheckRequest): Promise<FilesResult> {
  const seen = new Map<string, FilesResult>();
  return checkOne(q, seen);
}

async function checkOne(q: CheckRequest, seen: Map<string, FilesResult>): Promise<FilesResult> {
  const choice = chooseWitness(q.witness);
  const files = q.paths.map((p, i) => atOnce(entriesOf(p, i < q.paths.length - 1)));
  const entries = new HashList();
  for (const f of files) entries.push(f.hashes.bytes);
  const { unfinished } = files.at(-1)!;
  const log = q.paths.at(-1)!;

  const given = q.receipts === undefined ? undefined : readEvidence(q.receipts, true);
  if (given !== undefined && given.receipts.length === 0) throw new WitnessLogError(EXIT.usage, `${q.receipts} holds no receipts.`);
  let ev: Evidence | null = given ?? evidenceBeside(log);
  const proofFile = basename(q.receipts ?? proofFileFor(log));
  const dir = stateDirFor(log);
  let own: Identity | undefined = hasState(dir) ? loadIdentity(dir) : undefined;
  const beside = own?.logId ?? (ev?.header === undefined ? undefined : logIdOf(ev.header));
  if (q.id === undefined && beside === undefined) {
    throw new WitnessLogError(EXIT.usage, "NOT CHECKED: no log ID is known for this file. Give the ID you were handed: --id <log ID>, and put the log's proof file (<log>.witness) beside it. Don't witness this file to get past this: that would start a new record of whatever it says now.");
  }
  const id = parseLogId(q.id ?? beside!);
  const logId = `${id.kid}/${id.sessionId}`;
  if (own !== undefined && own.logId !== logId) own = undefined;
  if (ev?.header !== undefined && logIdOf(ev.header) !== logId) {
    if (given !== undefined) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${q.receipts} belongs to another log, ${logIdOf(ev.header)}. Ask the log's owner for the proof file of ${logId}.`);
    // Beside the log lies another log's: the one that the ID names was not handed over.
    ev = null;
  }
  let header = ev?.header ?? own?.header;
  const keys = [...(ev?.keys ?? [])];
  let keysThrough = ev?.keysThrough ?? 0;
  if (q.readingKey !== undefined) {
    const k = readKey(q.readingKey, id);
    header ??= k.header;
    keys.push(...k.keys);
    keysThrough = Math.max(keysThrough, k.through);
  }
  if (own !== undefined || keysThrough >= 2 ** 40) keysThrough = Infinity;
  let salts: SaltSource | null;
  try {
    salts = own !== undefined ? new SaltSource([wholeTree(own.readingKey)]) : keys.length > 0 ? new SaltSource(keys) : null;
  } catch (e) {
    throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${(e as Error).message}. Ask the log's owner for the proof file again.`);
  }
  const witness = new KnownWitness(choice ?? own?.witness ?? HEADLESS_ORACLE, ev?.handovers);
  const r = await checkLog({
    id, witness, entries, unfinished, salts, keysThrough, proofFile, onWait: q.onWait,
    ...(ev === null ? {} : { kept: ev.receipts, proofs: ev.proofs, files: ev.files, statements: ev.statements }),
    ...(q.offline === true ? { offline: true } : {}),
    ...(own === undefined ? {} : { known: keptContents(dir) }),
  });
  // An owner's file that begins after the last receipt: nothing in it was ever covered.
  if (own !== undefined && r.verdict === "SHORTER" && q.paths.length === 1) {
    const { start } = readPlace(dir);
    if (start > 0 && entries.length === 0) Object.assign(r, { exit: EXIT.waiting, verdict: "NOT CHECKED", text: `NOT CHECKED: this file has no finished entry yet; ${range(1, start)} ${start === 1 ? "is" : "are"} in older files that were not given.` });
  }
  const out: FilesResult = { ...r, id, witness, header, keptList: (ev?.receipts.length ?? 0) > 0 };
  seen.set(logId, out);
  const lines: string[] = [];
  closingOf(out, files, lines);
  await goOnFrom(out, files, q, own, seen, lines);
  if (!witness.isHeadlessOracle || choice !== undefined) {
    lines.push(`Witness: ${witness.name} at ${witness.url}, key ${witness.key}${choice === undefined ? ". This is what the log's own folder names. Rely on it only if you know that address and key from elsewhere" : ""}.`);
  }
  out.text = [out.text, ...lines].join("\n");
  return out;
}

// The log's own closing line (spec section 7), and entries after it.
function closingOf(out: FilesResult, files: readonly FileEntries[], lines: string[]): void {
  const { header } = out;
  if (header === undefined) return;
  let at = out.first - 1;
  for (const f of files) {
    for (const c of f.closing) {
      const n = at + c.at + 1;
      const successor = readSuccessor(c.entry, n, header);
      if (successor === null || out.closing !== undefined) continue;
      out.closing = { entry: n, successor, recovery: header.recovery_key_sha256 !== "", after: 0 };
    }
    at += f.hashes.length;
  }
  if (out.closing === undefined) return;
  out.closing.after = at - out.closing.entry;
  const { entry, successor, after } = out.closing;
  if (after > 0) {
    out.exit = worst(out.exit, EXIT.changed);
    if (out.verdict !== "CHANGED" && out.verdict !== "SHORTER") {
      out.verdict = "CHANGED";
      out.text = `CHANGED: this log went on after it was closed: ${s(after, "entry", "entries")} after its closing entry ${entry}.\n${out.text.replace(/^UNCHANGED/, "Before that, compared with the receipts: unchanged")}`;
    } else lines.push(`This log also went on after it was closed at its entry ${entry}: ${s(after, "entry", "entries")} came after it.`);
  }
  lines.push(`Closed with entry ${entry}: whoever holds this log's ${out.closing.recovery ? "recovery " : ""}key says that it goes on in ${successor}. Check that log too, with this one as --before.`);
}

// What entry 1 says of a log before this one, and that log's own check.
async function goOnFrom(out: FilesResult, files: readonly FileEntries[], q: CheckRequest, own: Identity | undefined, seen: Map<string, FilesResult>, lines: string[]): Promise<void> {
  const one = out.first === 1 ? files.find((f) => f.first !== undefined)?.first : undefined;
  const p = one === undefined ? null : readPredecessor(one);
  if (p === null) return;
  const known = own?.before === undefined ? [] : [resolve(dirname(q.paths.at(-1)!), own.before)].filter((x) => existsSync(x));
  const path = [...(q.before ?? []), ...known].find((x) => proofIdOf(x) === p.logId);
  let old = seen.get(p.logId);
  if (old !== undefined) {
    lines.push(`Entry 1 names ${p.logId}, which was looked at already: these logs name each other in a circle, and at least one of the claims is false.`);
    return;
  }
  if (path !== undefined && seen.size < MAX_LOGS) old = await checkOne({ paths: [path], id: p.logId, witness: q.witness, offline: q.offline, before: q.before, onWait: q.onWait }, seen);
  let receipts: readonly WitnessReceipt[] = [];
  const oldId = parseLogId(p.logId);
  if (q.offline !== true) {
    const got = await collectReceiptsFromWitness(out.witness.url, oldId.kid, oldId.sessionId, { onWait: q.onWait ?? (() => {}) });
    if (got.ok) receipts = got.receipts.filter((r) => receiptFault(r, oldId, out.witness) === null) as WitnessReceipt[];
  } else if (path !== undefined) receipts = (evidenceBeside(path)?.receipts ?? []).filter((r) => receiptFault(r, oldId, out.witness) === null);
  const newId = `${out.id.kid}/${out.id.sessionId}`;
  if (receipts.length === 0 && q.offline === true) {
    lines.push(`Entry 1 says that this log goes on from ${p.logId} after its entry ${p.entries}. The witness was not asked about that log.`);
    out.predecessor = { log_id: p.logId, confirmed: false };
    return;
  }
  const link = checkLink(newId, p, judgeReceipts(out.witness.history, receipts).good, old === undefined ? undefined : (old.closing ?? null));
  out.predecessor = { log_id: p.logId, confirmed: link.confirmed };
  lines.push(link.text);
  if (old === undefined) {
    lines.push("Its entries were not compared. With that log and its proof file: --before <that log>.");
    return;
  }
  // A log that ended because a copy got ahead of it reads CHANGED under its old ID.
  const expectedEnd = p.reason === "overtaken" && old.lastFit !== undefined && countOf(old.lastFit) === p.entries;
  if (!expectedEnd) out.exit = worst(out.exit, old.exit);
  lines.push(`The log before it (${basename(path!)}), up to its entry ${p.entries}${expectedEnd ? ", which is where it ended" : ""}:\n  ${(expectedEnd ? `Entries 1 to ${p.entries} fit its receipts.` : old.text).split("\n").join("\n  ")}`);
}

function proofIdOf(log: string): string | undefined {
  const { header } = evidenceBeside(log) ?? {};
  return header === undefined ? undefined : logIdOf(header);
}

// The reading key itself, or a file with the header and keys for some entries.
function readKey(given: string, id: LogId): { header: LogHeader; keys: Evidence["keys"]; through: number } {
  const logId = `${id.kid}/${id.sessionId}`;
  if (/^[0-9a-f]{64}$/.test(given)) {
    const key = Buffer.from(given, "hex");
    const header = checkHeader({ type: "witness.log/1", kid: id.kid, reading_key_sha256: readingKeyHash(key), recovery_key_sha256: "" });
    if (sessionIdOf(header) !== id.sessionId) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: that is not the reading key of ${logId}. Ask the log's owner for it: the ID was made from it.`);
    return { header, keys: [wholeTree(key)], through: Infinity };
  }
  if (!existsSync(given)) throw new WitnessLogError(EXIT.usage, "--reading-key takes 64 lowercase hex characters, or the file that chirindo witness id <log> --reading-key printed.");
  const ev = readEvidence(given, true);
  if (ev.header === undefined || ev.keys.length === 0) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${given} holds no reading key.`);
  if (logIdOf(ev.header) !== logId) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${given} holds the reading key of another log, ${logIdOf(ev.header)}.`);
  return { header: ev.header, keys: ev.keys, through: ev.keysThrough };
}

// What the witness's own check before each signature adds (spec section 2.1).
function historyLine(h: History, all: readonly WitnessReceipt[]): string {
  if (h.silent.length === all.length) return "One history: NOT CHECKED by the witness, which is an older one. That these receipts fit one log is shown by this comparison only.";
  if (h.missing.length > 0) return "One history: NOT SHOWN, because a receipt is missing.";
  const since = h.silent.length === 0 ? "each of its receipts" : `each of its receipts but ${h.silent.length}`;
  return `One history: ${since} names the one before it by its hash, and the witness checked before signing that it extends it.`;
}

export function anchorLine(a: AnchorAnswer): string {
  if (a.kind === "not_yet") return "Bitcoin: not yet. The witness ties its receipts to Bitcoin every few minutes and a block confirms them some hours later.";
  if (a.kind === "none") return `Bitcoin: no proof (${a.why}).`;
  const { claims, batch } = a.check;
  if (claims.length === 0) return `Bitcoin: batch ${batch} is waiting for a block, usually some hours.`;
  return `Bitcoin: the receipt is in batch ${batch}, whose proof ends in block ${claims[0]!.height}. That is a claim until it is compared with the block: add --bitcoin.`;
}

// The first entry that differs from the owner's own hashes. Only when those lead to
// what the witness signed; otherwise they prove nothing.
function firstDifference(known: HashList, now: HashList, salts: SaltSource, r: WitnessReceipt): number | undefined {
  const n = countOf(r);
  if (known.length < n) return undefined;
  const t = new LogTree();
  atOnce(sealInto(t, known.slice(0, n), salts));
  if (tagged(t.root()) !== r["last_entry_hash"]) return undefined;
  const same = known.slice(0, n).sameUpTo(now);
  return same < n ? same + 1 : undefined;
}

export function unusable(e: unknown): never {
  throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${(e as Error).message}.`);
}

