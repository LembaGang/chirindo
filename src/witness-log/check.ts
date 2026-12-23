// Compares a log with everything the witness holds for its ID. For an auditor who
// has the log, its ID and its proof file, and for the log's owner.

import { existsSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { collectReceiptsFromWitness, type WitnessReceipt } from "../witness.js";
import { batchesAfter } from "./batches.js";
import { hashOfLine, type Erased } from "./erased.js";
import { Entries, entriesOf, type FileEntries } from "./files.js";
import { judgeReceipts, type InBatch, type Judged } from "./handover.js";
import { oneHistory, type History } from "./history.js";
import { KnownWitness } from "./known.js";
import { comparePart, type FileStart } from "./partial.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { evidenceBeside, proofFileFor, readEvidence, type Evidence } from "./prooffile.js";
import { checkAnchor, countOf, fetchAnchor, firstSeenNote, receiptFault, type AnchorAnswer } from "./receipt.js";
import { SaltSource, checkHeader, logIdOf, readingKeyHash, sealInto, sessionIdOf, wholeTree, type Leaves, type LogHeader } from "./seal.js";
import { objectHash, type Strings } from "./signed.js";
import { EXIT, WitnessLogError, chooseWitness, hasState, loadIdentity, parseLogId, readErasing, readPlace, stateDirFor, worst, type Identity, type LogId, type WitnessChoice, type WitnessOptions } from "./state.js";
import { atOnce, keptContents } from "./store.js";
import { MAX_LOGS, checkLink, findClosing, readPredecessor, readSuccessor, type Closing } from "./successor.js";
import { usableProofs } from "./proofs.js";
import { HashList, LogTree, tagged } from "./tree.js";

// A receipt without a Bitcoin proof after this long is overdue.
export const OVERDUE_MS = 48 * 3_600_000;

export interface CheckInput {
  id: LogId;
  witness: KnownWitness;
  entries: Entries; // the entries given, oldest first
  unfinished: Buffer; // bytes after the last newline
  // The salts that the owner's reading keys give. Null: no key is at hand.
  salts: SaltSource | null;
  // The last entry that they reach; Infinity with the reading key itself.
  keysThrough: number;
  // Where files of a rotated log begin, from its proof file.
  files?: readonly FileStart[];
  // Receipts the log's owner kept. One the witness doesn't list is reported.
  kept?: readonly WitnessReceipt[];
  // Entries whose key the owner's proof file, or the log's own folder, says was erased.
  erased?: ReadonlyMap<number, Erased>;
  // The owner's own hashes of the entries: they let the check name the one that changed.
  known?: HashList;
  // The newest receipt may be this old. An older one: QUIET.
  maxAgeMs?: number | undefined;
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
  // ERASED: the owner took the content of some entries out, and nothing else was changed.
  verdict: "UNCHANGED" | "ERASED" | "CHANGED" | "SHORTER" | "NOT CHECKED";
  text: string;
  // The number of the first entry given, and of the last.
  first: number;
  entries: number;
  coveredThrough: number;
  notCovered: number;
  // How many there are. Not told without the log.
  receipts?: number;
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
  // Entries whose content the owner took out. `notice`: the entry that announces it, and
  // between which two receipts that came on record.
  erased?: ErasedFact[];
  // With an age given: whether the newest receipt is older.
  quiet?: boolean;
}

export interface ErasedFact {
  entry: number;
  reason?: string;
  notice?: { entry: number; after?: string; by?: string };
}

const s = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const range = (a: number, b: number): string => (a === b ? `entry ${a}` : `entries ${a} to ${b}`);
const Range = (a: number, b: number): string => (a === b ? `Entry ${a}` : `Entries ${a} to ${b}`);

// "entries 1 to 3, 7"
export function spans(n: readonly number[]): string {
  const out: string[] = [];
  for (let i = 0; i < n.length; ) {
    let j = i;
    while (j + 1 < n.length && n[j + 1] === n[j]! + 1) j++;
    out.push(i === j ? String(n[i]) : `${n[i]} to ${n[j]}`);
    i = j + 1;
  }
  const shown = out.length > 12 ? [...out.slice(0, 12), "..."] : out;
  return `${n.length === 1 ? "entry" : "entries"} ${shown.join(", ")}`;
}
const Spans = (n: readonly number[]): string => spans(n).replace("e", "E");

const HOUR_MS = 3_600_000;
function ago(ms: number): string {
  if (ms < 2 * HOUR_MS) return s(Math.max(0, Math.floor(ms / 60_000)), "minute");
  return ms < 72 * HOUR_MS ? s(Math.floor(ms / HOUR_MS), "hour") : s(Math.floor(ms / (24 * HOUR_MS)), "day");
}

export async function checkLog(o: CheckInput): Promise<CheckResult> {
  const r = await compareLog(o);
  return o.maxAgeMs === undefined ? r : withAge(r, o.maxAgeMs, false);
}

function withAge(r: CheckResult, maxAgeMs: number, alone: boolean): CheckResult {
  if (r.lastSeen === undefined && r.exit !== EXIT.usage) return r;
  const age = r.lastSeen === undefined ? Infinity : Date.now() - Date.parse(r.lastSeen);
  const quiet = age > maxAgeMs;
  const line = r.lastSeen === undefined
    ? "QUIET: the witness holds no receipt for this log ID at all. Either nothing was ever logged, or no program watches the log, or the ID is wrong."
    : quiet
      ? `QUIET: no new entry was put on record for ${ago(age)}: the newest receipt is from ${r.lastSeen}. Either nothing was logged, or the program that gets the receipts stopped.`
      : `NOT QUIET: the newest receipt is from ${r.lastSeen}, ${ago(age)} ago.`;
  const exit = worst(r.lastSeen === undefined ? EXIT.ok : r.exit, quiet ? EXIT.quiet : EXIT.ok);
  const first = exit === EXIT.quiet || (alone && exit === EXIT.ok);
  return { ...r, quiet, exit, text: r.lastSeen === undefined ? line : first ? `${line}\n${r.text}` : `${r.text}\n${line}` };
}

async function compareLog(o: CheckInput): Promise<CheckResult> {
  const offline = o.offline === true;
  const { witness } = o;
  const logId = `${o.id.kid}/${o.id.sessionId}`;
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
  const asideText = aside.slice(0, 5).map(notUsed).concat(aside.length > 5 ? [`${aside.length - 5} more receipts were not used.`] : []);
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
      : witness.asked ? "" : NOT_ASKED,
  ].filter((l) => l !== "");
  const more = [...faults, ...notes];
  if (lost.length > 0) Object.assign(facts, { missing: lost });
  const faulty = faults.length > 0 ? EXIT.unreadable : EXIT.ok;

  const twice = history.contradictions[0];
  // When something is wrong, an erased entry may stand elsewhere than at its own number.
  const signed = [...new Map(o.entries.erasedLines(logId).map((e) => [e.entry, fact(e)])).values()].sort((a, b) => a.entry - b.entry);
  const wrong = signed.length === 0 ? {} : { erased: signed };
  const goneText = signed.length === 0 ? [] : [`ERASED by the log's owner, and named here whatever else is wrong: ${spans(signed.map((e) => e.entry))}.`];
  if (o.salts === null) {
    const kept = o.proofFile ?? "<log>.witness";
    return not(EXIT.readingKey, `this log's reading key is missing, so its entries can't be compared with the witness's receipts. Ask the log's owner for the file ${kept}, or for what this prints: chirindo witness id <log> --reading-key. The log's ID was made from that key on the first day, so the owner had it. Until then treat the log as unproven, like one without receipts.\n${[`What the witness shows without it: ${s(all.length, "receipt")}, the last for ${range(1, top)}, from ${facts.firstSeen} to ${facts.lastSeen}. A single receipt with its entry can still be checked: chirindo witness verify.`, ...goneText, ...more].join("\n")}`, { ...facts, ...wrong });
  }
  const forked = all.find((r) => r["fork"] === "true");
  const got = compare(o, o.salts, all, logId);
  const gone = erasedIn(o.entries, got.first, all, logId);
  if (gone.length > 0) Object.assign(facts, { erased: gone });
  if (twice !== undefined) {
    const fitsOf = (r: WitnessReceipt): string => (countOf(r) > got.tree.size ? "is for more entries than are here" : tagged(got.tree.root(countOf(r))) === r["last_entry_hash"] ? "fits this log" : "doesn't fit this log");
    const [a, b] = twice.receipts;
    return not(EXIT.unreadable, `THE WITNESS CONTRADICTS ITSELF: ${twice.why}. That is the witness's own fault, and no verdict on this log. Its receipt for ${range(1, countOf(a))} of ${a["received_at"]} ${fitsOf(a)}; the one for ${range(1, countOf(b))} of ${b["received_at"]} ${fitsOf(b)}. Keep both: they show it to anyone who has the witness's key.\n${[JSON.stringify(a), JSON.stringify(b), ...goneText, ...more].join("\n")}`, { ...facts, ...wrong, contradiction: twice.receipts });
  }
  const { first, through: last, entries } = got;
  const place = { first, entries, coveredThrough: last, notCovered: Math.max(0, entries - last) + (got.openTail ? 1 : 0), ...(got.fit === undefined ? {} : { lastFit: got.fit }) };
  const fitting = got.fit === undefined ? "" : ` ${Range(first, last)} ${first === last ? "fits" : "fit"} the receipt of ${got.fit["received_at"]}.`;
  // With the reading key itself the ID tells a wrong key; keys for some entries are only signed.
  const orKey = o.salts.whole !== undefined ? "" : " Or the owner signed a wrong reading key. Both are for the owner to answer.";
  if (forked !== undefined) return { ...base, ...facts, ...wrong, exit: EXIT.changed, verdict: "CHANGED", text: [`CHANGED or forked: the witness holds two different records for ${range(1, countOf(forked))}, both signed with this log's key.`, ...goneText].join("\n") };
  if (got.misfit !== undefined) {
    const n = countOf(got.misfit);
    const at = got.misfit["received_at"]!;
    const exact = o.known === undefined || first > 1 ? undefined : firstDifference(o, o.known, logId, got.misfit);
    const where = Math.max(last + 1, 1);
    const instead = [...(o.erased?.keys() ?? [])].filter((e) => got.leaves.has(e) && !gone.some((g) => g.entry === e));
    const text = [
      exact !== undefined
        ? `CHANGED: from entry ${exact} on, the log is not what the witness saw on ${at}.${fitting}`
        : `CHANGED:${fitting} Something in ${range(where, n)} was changed, removed, added or moved after ${at}.${orKey}`,
      `Whoever holds a receipt for ${where === n ? "that entry" : "one of those entries"}, with the entry in it, can show what it said: chirindo witness verify <receipt>.`,
      ...(top > entries ? [`The witness saw ${top} entries in all; ${s(entries, "is", "are")} here.`] : []),
      ...(last < first && exact === undefined ? ["The same shows when an older file of the log is missing or the files are out of order."] : []),
      ...(instead.length > 0 ? [`${Spans(instead)} ${instead.length === 1 ? "was" : "were"} erased by the log's owner, and the files given have something else there. Either they are older than that, or a line was put in its place.`] : []),
      ...goneText,
      ...more,
    ].join("\n");
    return { ...base, ...facts, ...wrong, ...place, exit: EXIT.changed, verdict: "CHANGED", text, changed: { from: where, through: n, after: at } };
  }
  const beyond = top > last;
  if (top > entries && o.keysThrough > entries) {
    const gone = o.known === undefined || first > 1 ? undefined : firstDifference(o, o.known, logId, all.at(-1)!);
    const text = [
      `SHORTER: the witness saw ${top} entries by ${facts.lastSeen}; ${s(entries, "is", "are")} here, so ${s(top - entries, "is", "are")} missing.${gone === undefined || gone > entries ? "" : ` The first difference is at entry ${gone}.`}${fitting} Either this copy is older than the last receipt, or only some of the log's files were given, or entries were removed.`,
      ...goneText,
      ...more,
    ].join("\n");
    return { ...base, ...facts, ...wrong, ...place, exit: EXIT.shorter, verdict: "SHORTER", text };
  }
  if (last < first) {
    if (got.noKey !== undefined) return not(EXIT.readingKey, [`the reading keys given don't reach entry ${got.noKey}. Ask the log's owner for the whole proof file.`, ...goneText].join("\n"), { ...facts, ...wrong });
    return not(EXIT.waiting, `no entry here has a receipt yet that it could be compared with.${more.length > 0 ? `\n${more.join("\n")}` : ""}`, { ...facts, ...place });
  }

  const silently = beyond ? [] : gone.filter((e) => e.notice === undefined).map((e) => e.entry);
  if (silently.length > 0) {
    const at = (all.find((r) => countOf(r) >= silently[0]!) ?? all.at(-1)!)["received_at"]!;
    const text = [
      `CHANGED: ${spans(silently)} ${silently.length === 1 ? "was" : "were"} taken out after ${at}, and no later entry of the log announces it. An erasure made as it should be is announced in the log. If the log's files were copied at different moments, ask for all of them again.`,
      ...goneText,
      ...more,
    ].join("\n");
    return { ...base, ...facts, ...place, exit: EXIT.changed, verdict: "CHANGED", text, changed: { from: silently[0]!, through: silently.at(-1)!, after: at } };
  }

  const wholeBy = all.find((r) => countOf(r) === last)!;
  const whole = wholeBy["received_at"]!;
  const uncovered = place.notCovered;
  const open = beyond ? 0 : uncovered;
  const older = first > 1 ? ` ${Range(1, first - 1)} ${first === 2 ? "is" : "are"} not in the files you gave and ${first === 2 ? "was" : "were"} not compared.` : "";
  // Entries that are here and that the witness signed for, without the key to compare them.
  const unread = beyond ? uncovered : 0;
  const headline =
    unread > 0
      ? `UNCHANGED only through entry ${last} of ${entries + (got.openTail ? 1 : 0)}. ${s(unread, "entry", "entries")} here NOT COMPARED: the witness has signed for ${range(1, top)}, and the reading keys given end at entry ${last}. Take ${unread === 1 ? "it" : "them"} as unproven until the log's owner hands over the whole proof file.${older}`
      : open > 0
      ? `UNCHANGED through entry ${last} of ${entries + (got.openTail ? 1 : 0)}${first > 1 ? `, from entry ${first} on` : ""}. ${s(open, "entry", "entries")} NOT COVERED: ${offline ? "no receipt given covers" : "nobody outside vouches for"} ${open === 1 ? "it" : "them"}.${older}`
      : `UNCHANGED: ${range(first, last)}${first > 1 ? `.${older}` : ` ${first === last ? "is" : "are"} what the witness saw.`}`;
  const given = entries - first + 1;
  const what = gone.length === given ? (given === 1 ? "the only entry" : `all ${given} entries`) : gone.length === 1 ? spans([gone[0]!.entry]) : `${gone.length} of ${given} entries`;
  const rest = open > 0 || unread > 0 ? `For the rest: ${headline}` : gone.length === given ? "Only their numbers and times are left to compare." : `The other entries, ${first} to ${last}, are what the witness saw.${older}`;
  const lines = [
    ...(gone.length === 0 ? [...faults, headline] : [`ERASED: the log's owner removed what ${what} said${gone.length > 1 && gone.length < given ? ` (${spans(gone.map((e) => e.entry))})` : ""}. ${rest}`, ...faults]),
    `${Range(first, last)} ${first === last ? "was" : "were"} on record by ${whole}. ${s(all.length, "receipt")}.`,
  ];
  if (beyond && unread === 0) lines.push(`The record goes on to entry ${top}. Ask the owner for the rest.`);
  const early = countOf(all[0]!) > 0 ? firstSeenNote(all[0]!) : undefined;
  if (early !== undefined && first === 1) lines.push(early);
  if (gone.length > 0) lines.push(...announced(gone), ERASED_MEANS);
  lines.push(historyLine(history, all));
  lines.push(...notes);
  const result: CheckResult = { ...base, ...facts, ...place, exit: EXIT.ok, verdict: gone.length > 0 ? "ERASED" : "UNCHANGED", text: "", allSeen: whole };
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
  result.exit = worst(faulty, gone.length > 0 ? EXIT.erased : EXIT.ok, unread > 0 ? EXIT.readingKey : EXIT.ok, uncovered > 0 || beyond || first > 1 ? EXIT.waiting : EXIT.ok, overdue ? EXIT.overdue : EXIT.ok, offline ? EXIT.offline : EXIT.ok);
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

const notUsed = ({ receipt: r, why, from }: Aside): string => `NOT USED: a receipt ${from}${countOf(r) > 0 ? ` for ${range(1, countOf(r))}` : ""}: ${why}.`;

// Which receipts count: those of the witness's list and those the owner kept, under the
// keys that the witness had.
async function sortOut(o: Pick<CheckInput, "id" | "witness" | "kept" | "proofs" | "statements" | "offline">, list: readonly unknown[]): Promise<{ judged: Judged; aside: Aside[]; unlisted: number }> {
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

const NOT_ASKED = "Not asked whether the witness's signing key has been replaced since: it gave no answer to that.";

function changesOf(w: KnownWitness): string[] {
  return w.history.applied.map((h) => `The witness changed its signing key from ${h["from_key_id"]} to ${h["to_key_id"]} on ${h["effective_at"]} (${h["reason"]!.replace("_", " ")}).${w.asked ? "" : " This comes from the log's owner, and is signed as this version expects."}`);
}

// What an erasure leaves open, for people.
const ERASED_MEANS =
  "What an erased entry said can't be checked any more; that some entry stood there by then can. Whoever holds a receipt for it with the entry in it, or an older copy of the log and its proof file, can still show what it said. An erasure is signed with the log's key: it is the word of whoever holds that key.";

const fact = (e: Erased): ErasedFact => ({ entry: e.entry, ...(e.reason === undefined ? {} : { reason: e.reason }) });

// The entries given that say that they were erased, each with the later entry that announces
// it, and when that came on record.
function erasedIn(entries: Entries, first: number, all: readonly WitnessReceipt[], logId: string): ErasedFact[] {
  const erased = [...entries.erased(first, logId).values()];
  if (erased.length === 0) return [];
  const notices = entries.notices(first, logId);
  return erased.map((e) => {
    const by = notices.find((n) => n.lineSha256 === hashOfLine(e) && n.by > e.entry)?.by;
    const out = fact(e);
    if (by === undefined) return out;
    const after = all.filter((r) => countOf(r) < by).at(-1)?.["received_at"];
    const seen = all.find((r) => countOf(r) >= by)?.["received_at"];
    return { ...out, notice: { entry: by, ...(after === undefined ? {} : { after }), ...(seen === undefined ? {} : { by: seen }) } };
  });
}

function announced(gone: readonly ErasedFact[]): string[] {
  const groups = new Map<string, ErasedFact[]>();
  for (const e of gone) {
    const key = `${e.notice?.entry} ${e.reason}`;
    groups.set(key, [...(groups.get(key) ?? []), e]);
  }
  return [...groups.values()].map((g) => {
    const { notice: n, reason } = g[0]!;
    const how = n === undefined
      ? "nothing in the files given announces it. Ask for the log's newer files"
      : `announced in entry ${n.entry}, ${n.by === undefined ? "which has no receipt yet, so nobody outside can say when" : `which was on record by ${n.by}${n.after === undefined ? "" : ` and not yet at ${n.after}`}`}`;
    return `${Spans(g.map((e) => e.entry))} erased${reason === undefined ? "" : ` (${reason})`}: ${how}.`;
  });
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
  // The leaves that didn't come from an entry given here.
  leaves: Leaves;
}

// The entries against every receipt in order, from entry 1; when that doesn't fit, from
// where a rotated log's file is noted to begin.
function compare(o: CheckInput, salts: SaltSource, all: readonly WitnessReceipt[], logId: string): Compared {
  // An erased entry's leaf is the one its line states. Where the owner's own records say
  // that an entry was erased and the file has anything else, that can fit no receipt.
  const known = new Map<number, Leaves>();
  const leaves = (first: number): Leaves => {
    if (known.has(first)) return known.get(first)!;
    const out = new Map<number, { leaf: Buffer }>(o.entries.erased(first, logId));
    for (const n of o.erased?.keys() ?? []) if (!out.has(n) && n >= first && n < first + o.entries.length && salts.salt(n) === null) out.set(n, { leaf: o.entries.at(n - first) });
    known.set(first, out);
    return out;
  };
  const tree = new LogTree();
  const noKey = atOnce(sealInto(tree, o.entries, salts, leaves(1))) ?? undefined;
  const top = countOf(all.at(-1)!);
  // A log that lost only its final newline: the last line counts when a receipt says so.
  let openTail = o.unfinished.length > 0;
  let entries = o.entries.length;
  const longer = o.entries.slice(0);
  longer.take([o.unfinished]);
  const t = new LogTree();
  if (openTail && top === entries + 1 && noKey === undefined && atOnce(sealInto(t, longer, salts, longer.erased(1, logId))) === null) {
    if (all.some((r) => countOf(r) === top && r["last_entry_hash"] === tagged(t.root()))) {
      tree.add(t.leaf(entries));
      entries++;
      openTail = false;
      o.entries = longer;
    }
  }
  const out: Compared = { first: 1, through: 0, entries, tree, noKey, openTail, leaves: leaves(1) };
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
  const part = comparePart(Array.from({ length: o.entries.length }, (_, i) => o.entries.at(i)), salts, o.files!, all, leaves);
  if (part === null || part.first === 1 || (out.through > 0 && part.through - part.first + 1 <= out.through)) return out;
  return { first: part.first, through: part.through, entries: part.entries, tree, fit: all.find((r) => countOf(r) === part.through), misfit: part.misfit, noKey: part.noKey, openTail, leaves: leaves(part.first) };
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
  // How old the newest receipt may be.
  maxAgeMs?: number | undefined;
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

// How long ago the newest receipt for a log ID came, without the log. It goes by that one
// receipt, so that a timer costs the witness one row however long the log is.
export async function checkSilence(q: { id: string; maxAgeMs: number; witness?: WitnessOptions | undefined; onWait?: CheckRequest["onWait"] }): Promise<FilesResult> {
  const id = parseLogId(q.id);
  const witness = new KnownWitness(chooseWitness(q.witness) ?? HEADLESS_ORACLE);
  const out: FilesResult = { ...withAge(await newestOnly(id, witness, q.onWait), q.maxAgeMs, true), id, witness, keptList: false };
  if (!witness.isHeadlessOracle || q.witness?.url !== undefined) out.text += `\nWitness: ${witness.name} at ${witness.url}, key ${witness.key}.`;
  return out;
}

async function newestOnly(id: LogId, witness: KnownWitness, onWait: CheckRequest["onWait"]): Promise<CheckResult> {
  const not = (exit: number, text: string, more: Partial<CheckResult> = {}): CheckResult => ({ first: 1, entries: 0, coveredThrough: 0, notCovered: 0, ...more, exit, verdict: "NOT CHECKED", text });
  void witness.history; // a witness without a key, or with two that contradict each other, ends it here
  const got = await collectReceiptsFromWitness(witness.url, id.kid, id.sessionId, { latest: true, onWait: onWait ?? (() => {}) });
  if (!got.ok) return not(EXIT.unreachable, `NOT CHECKED: the witness could not be asked (${got.reason}).`);
  await witness.ask();
  const { judged, aside } = await sortOut({ id, witness }, got.receipts.slice(-1));
  const r = judged.good[0];
  if (r === undefined) return aside[0] === undefined ? not(EXIT.usage, "") : not(EXIT.unreadable, `NOT CHECKED: the newest receipt can't be used.\n${notUsed(aside[0])}`);
  const text = [
    `The newest receipt covers ${range(1, countOf(r))}. No log was given, so nothing was compared.`,
    ...changesOf(witness),
    ...(witness.asked ? [] : [NOT_ASKED]),
  ].join("\n");
  return not(EXIT.ok, text, { coveredThrough: countOf(r), lastSeen: r["received_at"]! });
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
  const entries = new Entries();
  for (const f of files) entries.append(f.hashes);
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
  const erased = new Map(ev?.erased);
  if (q.readingKey !== undefined) {
    const k = readKey(q.readingKey, id);
    header ??= k.header;
    keys.push(...k.keys);
    for (const [n, e] of k.erased) erased.set(n, e);
    keysThrough = Math.max(keysThrough, k.through);
  }
  if (own !== undefined || keysThrough >= 2 ** 40) keysThrough = Infinity;
  let salts: SaltSource | null;
  try {
    salts = own !== undefined ? own.salts : keys.length > 0 || erased.size > 0 ? new SaltSource(keys) : null;
  } catch (e) {
    throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${(e as Error).message}. Ask the log's owner for the proof file again.`);
  }
  const witness = new KnownWitness(choice ?? own?.witness ?? HEADLESS_ORACLE, ev?.handovers);
  const r = await checkLog({
    id, witness, entries, unfinished, salts, keysThrough, erased, proofFile, onWait: q.onWait, maxAgeMs: q.maxAgeMs,
    ...(ev === null ? {} : { kept: ev.receipts, proofs: ev.proofs, files: ev.files, statements: ev.statements }),
    ...(q.offline === true ? { offline: true } : {}),
    ...(own === undefined ? {} : { known: keptContents(dir), erased: own.erased }),
  });
  // An owner's file that begins after the last receipt: nothing in it was ever covered.
  if (own !== undefined && r.verdict === "SHORTER" && q.paths.length === 1) {
    const { start } = readPlace(dir);
    if (start > 0 && entries.length === 0) Object.assign(r, { exit: EXIT.waiting, verdict: "NOT CHECKED", text: `NOT CHECKED: this file has no finished entry yet; ${range(1, start)} ${start === 1 ? "is" : "are"} in older files that were not given.` });
  }
  const out: FilesResult = { ...r, id, witness, header, keptList: (ev?.receipts.length ?? 0) > 0 };
  seen.set(logId, out);
  const lines: string[] = [];
  if (own !== undefined) {
    const begun = readErasing(dir, logId).map((e) => e.entry);
    const odd = (r.erased ?? []).map((e) => e.entry).filter((n) => !own.erased.has(n) && !begun.includes(n));
    if (odd.length > 0) lines.push(`This log's own folder, ${relative(process.cwd(), dir) || dir}, knows nothing of erasing ${spans(odd)}. If you didn't do it on another machine, somebody else has this log's key.`);
  }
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
  // An erasure is announced in a closed log too, and that is no going on.
  const { closing } = out;
  closing.notices = new Set((out.erased ?? []).map((e) => e.notice?.entry ?? 0).filter((n) => n > closing.entry)).size;
  closing.after = at - closing.entry - closing.notices;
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
  if (old.erased !== undefined) out.exit = worst(out.exit, EXIT.erased);
  lines.push(`The log before it (${basename(path!)}), up to its entry ${p.entries}${expectedEnd ? ", which is where it ended" : ""}:\n  ${(expectedEnd ? `Entries 1 to ${p.entries} fit its receipts.${old.erased === undefined ? "" : ` ERASED there by its owner: ${spans(old.erased.map((e) => e.entry))}.`}` : old.text).split("\n").join("\n  ")}`);
}

function proofIdOf(log: string): string | undefined {
  const { header } = evidenceBeside(log) ?? {};
  return header === undefined ? undefined : logIdOf(header);
}

// The reading key itself, or a file with the header and keys for some entries.
function readKey(given: string, id: LogId): Pick<Evidence, "keys" | "erased"> & { header: LogHeader; through: number } {
  const logId = `${id.kid}/${id.sessionId}`;
  if (/^[0-9a-f]{64}$/.test(given)) {
    const key = Buffer.from(given, "hex");
    const header = checkHeader({ type: "witness.log/1", kid: id.kid, reading_key_sha256: readingKeyHash(key), recovery_key_sha256: "" });
    if (sessionIdOf(header) !== id.sessionId) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: that is not the reading key of ${logId}. Ask the log's owner for it: the ID was made from it.`);
    return { header, keys: [wholeTree(key)], erased: new Map(), through: Infinity };
  }
  if (!existsSync(given)) throw new WitnessLogError(EXIT.usage, "--reading-key takes 64 lowercase hex characters, or the file that chirindo witness id <log> --reading-key printed.");
  const ev = readEvidence(given, true);
  if (ev.header === undefined || ev.keys.length === 0) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${given} holds no reading key.`);
  if (logIdOf(ev.header) !== logId) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${given} holds the reading key of another log, ${logIdOf(ev.header)}.`);
  return { header: ev.header, keys: ev.keys, erased: ev.erased, through: ev.keysThrough };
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
function firstDifference(o: CheckInput, known: HashList, logId: string, r: WitnessReceipt): number | undefined {
  const n = countOf(r);
  if (known.length < n) return undefined;
  const t = new LogTree();
  const erased = new Map([...(o.erased ?? [])].map(([i]) => [i, { leaf: known.at(i - 1) }]));
  atOnce(sealInto(t, known.slice(0, n), o.salts!, erased));
  if (tagged(t.root()) !== r["last_entry_hash"]) return undefined;
  const same = known.slice(0, n).sameUpTo(o.entries.kept(1, logId));
  return same < n ? same + 1 : undefined;
}

export function unusable(e: unknown): never {
  throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${(e as Error).message}.`);
}

