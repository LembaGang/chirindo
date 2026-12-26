// Compares a log with everything the witness holds for its ID. For an auditor who
// has the log, its ID and its proof file, and for the log's owner.
//
// Each part of a check only says what it found. `conclude` (say.ts) orders that and alone
// gives the first line, the verdict and the exit code. A part that can't go on is one more
// finding (`part`), and never the end of the others: whatever goes wrong with one thing that
// was handed over, what the rest showed is said. Which witness is asked is up to whoever
// checks, never to a file that came with the log.

import { randomBytes } from "node:crypto";
import { existsSync, statSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { NoList, receiptPages, type WitnessReceipt } from "../witness.js";
import { batchWarning, batchesAfter, twoAmong, type TwoHistories } from "./batches.js";
import { OVERDUE_MS, compareWithBitcoin } from "./bitcoin.js";
import { addTo, type Erased } from "./erased.js";
import { Broken, Entries, MAX_ENTRIES, TooMuch, byName, ended, hasOlderName, joined, readGiven, unknownKind, withoutCr, type Announced, type Counted, type Counts, type FileEntries, type Joined } from "./files.js";
import { judgeReceipts, type InBatch } from "./handover.js";
import { oneHistory, type History } from "./history.js";
import { KnownWitness, keyUnknown } from "./known.js";
import { PartialTree, Work, begins as beginsAt, contradicted, lay, place, unreached, upTo as reaches, type Apart, type FileStart, type Given, type LeafOf, type Place, type Reading, type Signed, type Start } from "./partial.js";
import { halfOf, isLate, look, pause, tooLong, within } from "./limit.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { MAX_FAULTS, evidenceBeside, proofFileFor, proofFileLogId, readEvidence, type AnchorProof, type Evidence } from "./prooffile.js";
import { usableProofs } from "./proofs.js";
import { checkInBatch, countOf, fetchAnchor, firstSeenNote, receiptFault, type AnchorAnswer } from "./receipt.js";
import { missingOf } from "./older.js";
import { conclude, errorText, escaped, inCommand, plainName, quoted, quotedTo, refused, wordInCommand, type Finding } from "./say.js";
import { SaltSource, checkHeader, logIdOf, readingKeyHash, sealInto, sealedLeaf, sessionIdOf, wholeTree, type LogHeader } from "./seal.js";
import { allStrings, objectHash, type Strings } from "./signed.js";
import { EXIT, KEY_ENV, NAME_ENV, TooLong, URL_ENV, WitnessLogError, chooseWitness, hasState, loadIdentity, parseLogId, readErasing, readPlace, realPath, startsOf, stateDirFor, type Identity, type LogId, type WitnessChoice, type WitnessOptions } from "./state.js";
import { keptContents, keptEntries } from "./store.js";
import { MAX_LOGS, checkLink, readPredecessor, readSuccessor, type Closing } from "./successor.js";
import { HASH, HashList, LogTree, tagged } from "./tree.js";

export interface CheckInput {
  id: LogId;
  witness: KnownWitness;
  entries: Entries; // the entries given, oldest first
  unfinished: Buffer; // bytes after the last newline
  // The salts that the owner's reading keys give. Null: no key is at hand.
  salts: SaltSource | null;
  // Where files of a rotated log begin, from its proof file.
  files?: readonly FileStart[];
  // The number of the first entry given, as the owner's own folder has it.
  begins?: number | undefined;
  // Receipts the log's owner kept. One the witness doesn't list is reported.
  kept?: readonly WitnessReceipt[];
  // The entries that notices in the owner's proof file, or in the log's own folder, name.
  erased?: ReadonlyMap<number, Erased>;
  // The owner's own hashes of the entries: they let the check name the one that changed.
  known?: HashList;
  // Whoever checks wants to look at the entries up to this one only.
  through?: number | undefined;
  // And that it doesn't count when the entries before this one aren't given.
  from?: number | undefined;
  // The newest receipt may be this old. An older one: QUIET.
  maxAgeMs?: number | undefined;
  // Skip the question about Bitcoin, or compare the block too.
  noAnchor?: boolean;
  bitcoin?: boolean | undefined;
  // Bitcoin proofs and batch statements that were kept.
  proofs?: readonly AnchorProof[];
  statements?: readonly Strings[];
  // Don't ask the witness, which may be gone: go by `kept` alone.
  offline?: boolean | undefined;
  // What the owner's proof file is called, for the texts.
  proofFile?: string;
  // Why the entries after these couldn't be read, when there are more.
  cut?: WitnessLogError | undefined;
  // After how many of these entries another file begins, and what those files are called.
  seams?: readonly number[];
  names?: readonly string[];
  // By the owner's own folder one of the log's files is missing among them.
  missing?: boolean | undefined;
  whole?: boolean | undefined; // as in partial.ts
  // How many of these entries stand before a file that isn't what was packed.
  sure?: number;
  // These aren't all of the files, but some that are looked at by themselves.
  apart?: Apart | undefined;
  // What all of the files announce as erased then, by the entries: where a notice stands isn't known.
  elsewhere?: (() => Iterable<Erased>) | undefined;
  // How much may still be computed.
  work?: Work | undefined;
  // What the receipts say by themselves, once it is known: with and without the witness's list.
  sorted?: Map<boolean, Promise<Sorted>>;
  // Told when the witness asks to wait: how long, and how many receipts it has listed, or null
  // when it was asked about its key.
  onWait?: ((ms: number, got: number | null) => void) | undefined;
}

// ERASED: the owner took the content of some entries out, and nothing else was changed.
export type Verdict = "UNCHANGED" | "ERASED" | "CHANGED" | "SHORTER" | "NOT CHECKED" | "QUIET" | "NOT QUIET";

interface Group {
  from: number;
  through: number;
  at: string;
  after?: string;
}

interface Facts {
  // The number of the first entry given, and of the last.
  first: number;
  entries: number;
  coveredThrough: number;
  notCovered: number;
  // How many entries the witness signed for.
  witnessed?: number;
  // How many there are. Not told without the log.
  receipts?: number;
  firstSeen?: string;
  lastSeen?: string;
  // When the witness first signed for all the covered entries.
  allSeen?: string;
  // The most entries that one receipt was the first for, when it is more than one, and when
  // the receipt before it came. And those that came the longest after the receipt before,
  // when they are others.
  widest?: Group;
  longest?: Group;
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
  // What comparing it with the block gave, and what there is to say of the witness's batches.
  bitcoin?: string;
  batches?: string;
  // The witness wasn't asked.
  offline?: true;
  // The last receipt that the entries given fit, and all that count.
  lastFit?: WitnessReceipt;
  used?: readonly WitnessReceipt[];
  // Entries whose content the owner took out.
  erased?: ErasedFact[];
  // Entries that the log says were erased, and whose content is still here; or that aren't in
  // the files given.
  announcedNotErased?: ErasedFact[];
  announcedNotGiven?: ErasedFact[];
  // With an age given: whether the newest receipt is older.
  quiet?: boolean;
  // The log that entry 1 says this one goes on from, and its own check when it was given.
  predecessor?: { log_id: string; confirmed: boolean; exit?: number; verdict?: Verdict };
  // Something couldn't be read or asked, so that there may be more to find.
  incomplete?: true;
  // Where the entries given begin, or some of them, rests on the proof file's word.
  uncertain?: true;
}

export interface CheckResult extends Facts {
  exit: number;
  verdict: Verdict;
  text: string;
}

export interface ErasedFact {
  entry: number;
  reason?: string;
  // The entry that announces it. The two times, of the last receipt without that entry and of
  // the first with it, are there only when it was itself compared with a receipt and fits.
  notice?: { entry: number; after?: string; by?: string };
  // No receipt covers what stands in its place, or none does without its notice: then nothing shows
  // that anything else ever stood there.
  uncovered?: true;
  unseen?: true;
}

type Found = Finding<Verdict>;
// What one check has so far.
interface Seen {
  facts: Facts;
  found: Found[];
  notes: string[];
  place?: Place | null | undefined;
  signed?: Signed;
}

const not = (exit: number, why: string, ...more: string[]): Found => ({ exit, verdict: "NOT CHECKED", first: `NOT CHECKED: ${why}`, more });

function finish({ facts, found, notes }: Seen): CheckResult {
  if (found.length === 0) found.push(not(EXIT.unreadable, "nothing here could be compared."));
  // Beside something worse, no other finding begins as if all were well.
  const bad = found.some((f) => ([EXIT.changed, EXIT.shorter, EXIT.erased] as number[]).includes(f.exit));
  const all = bad ? found.map((f) => (f.first.startsWith(BUT) ? { ...f, first: f.first[BUT.length]!.toUpperCase() + f.first.slice(BUT.length + 1) } : f)) : found;
  return { ...facts, ...conclude(all, notes) };
}
const BUT = "UNCHANGED, but ";

// What stopped one part of a check, as a finding. `where`: which log it is about.
function stopped(e: unknown, where = ""): Found {
  const { exit, first } = refused(e);
  const [begin = "", end = ""] = /^NOT CHECKED( to the end)?: /.exec(first) ?? [];
  return { exit, verdict: "NOT CHECKED", first: `NOT CHECKED${end}${where === "" ? "" : `, in ${where}`}: ${first.slice(begin.length)}` };
}

// The one place where an error ends a part of a check. What was found before it stays.
async function part<T>({ facts, found }: Pick<Seen, "facts" | "found">, work: () => T | Promise<T>, where?: string): Promise<T | undefined> {
  try {
    return await work();
  } catch (e) {
    facts.incomplete = true;
    found.push(stopped(e, where));
    return undefined;
  }
}

// Without the limit that a call has on how many it can be given.
const addAll = <T>(to: T[], from: readonly T[]): void => from.forEach((x) => void to.push(x));

const s = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const range = (a: number, b: number): string => (a === b ? `entry ${a}` : `entries ${a} to ${b}`);
const Range = (a: number, b: number): string => (a === b ? `Entry ${a}` : `Entries ${a} to ${b}`);

// "entries 1 to 3, 7". Of many groups the first twelve, or the first thousand with `all`: an owner's
// notices can name half a million entries, and the answer as JSON has each.
export function spans(n: readonly number[], all = false): string {
  const out: string[] = [];
  for (let i = 0; i < n.length; ) {
    let j = i;
    while (j + 1 < n.length && n[j + 1] === n[j]! + 1) j++;
    out.push(i === j ? String(n[i]) : `${n[i]} to ${n[j]}`);
    i = j + 1;
  }
  const most = all ? 1_000 : 12;
  const shown = out.length <= most ? out : [...out.slice(0, most), all ? `... (${n.length} in all: --json has them)` : "..."];
  return `${n.length === 1 ? "entry" : "entries"} ${shown.join(", ")}`;
}
const Spans = (n: readonly number[]): string => spans(n, true).replace("e", "E");

const HOUR_MS = 3_600_000;
const CLOCKS_MS = 5 * 60_000; // how far two clocks that are right may be apart
function ago(ms: number): string {
  if (ms < 2 * HOUR_MS) return s(Math.max(0, Math.floor(ms / 60_000)), "minute");
  return ms < 72 * HOUR_MS ? s(Math.floor(ms / HOUR_MS), "hour") : s(Math.floor(ms / (24 * HOUR_MS)), "day");
}

export async function checkLog(o: CheckInput): Promise<CheckResult> {
  return finish(await compared(o, await listOf(o.witness, o.id, o)));
}

const blank = (entries = 0): Seen => ({ facts: { first: 1, entries, coveredThrough: 0, notCovered: entries, receipts: 0 }, found: [], notes: [] });

const tooMuchWork = (): Found => stopped(isLate() ? tooLong() : new TooMuch(TOO_MUCH));

async function compared(o: CheckInput, list: Listed): Promise<Seen> {
  const seen = blank(o.entries.length);
  await part(seen, () => compareLog(o, list, seen));
  return seen;
}

// `trouble`: why the list isn't whole. What came before that counts.
interface Listed {
  rows: readonly unknown[];
  trouble?: Found;
}

// Asks the witness for the log's receipts, and then for the changes of its key.
async function listOf(witness: KnownWitness, id: LogId, o: Pick<CheckInput, "offline" | "onWait">, latest = false): Promise<Listed> {
  void witness.history; // a witness without a key, or with two that contradict each other, ends it here
  if (o.offline === true) return { rows: [] };
  const rows: unknown[] = [];
  try {
    for await (const page of receiptPages(witness.url, id.kid, id.sessionId, { onWait: o.onWait ?? (() => {}), latest })) {
      for (const r of page) rows.push(r);
      // Each receipt is for more entries than the one before. Some room for a witness that
      // contradicts itself, which is to be shown.
      const newest = countOf((rows.at(-1) ?? {}) as WitnessReceipt);
      if (rows.length > 2 * newest + 1_000) return { rows, trouble: not(EXIT.unreadable, `the witness's list can't be used: it is longer than a log of ${newest} entries can have. Ask the witness why.`) };
    }
  } catch (e) {
    if (e instanceof NoList) return { rows, trouble: not(EXIT.unreachable, `the witness could not be asked (${quotedTo(400, e.message)}).`) };
    throw e;
  }
  await witness.ask(undefined, undefined, (ms) => o.onWait?.(ms, null));
  return { rows };
}

const keysUnasked = (w: KnownWitness): Found => not(EXIT.unreachable, `${keyUnknown(w)}. If a key was stolen, only that answer shows it. Check again later.`);

function age(facts: Facts, maxAgeMs: number): Found {
  const { lastSeen } = facts;
  if (lastSeen === undefined) return { exit: EXIT.quiet, verdict: "QUIET", first: "QUIET: the witness holds no receipt for this log ID at all. Either nothing was ever logged, or no program watches the log, or the ID is wrong." };
  const ms = Date.now() - Date.parse(lastSeen);
  if (ms < -CLOCKS_MS) return not(EXIT.unreadable, `the newest receipt is from ${lastSeen}, and this computer's clock says ${new Date().toISOString()}. One of the two clocks is wrong, so nobody can tell from this how old the receipt is. Set this computer's clock and check again.`);
  return ms > maxAgeMs
    ? { exit: EXIT.quiet, verdict: "QUIET", first: `QUIET: no new entry was put on record for ${ago(ms)}: the newest receipt is from ${lastSeen}. Either nothing was logged, or the program that gets the receipts stopped, or it got none: a free limit was used up, or the witness couldn't be reached.`, more: ["This is the witness's answer: if it had left out a newer receipt, it would look the same."] }
    : { exit: EXIT.ok, verdict: "NOT QUIET", first: `NOT QUIET: the newest receipt is from ${lastSeen}, ${ago(ms)} ago.` };
}

async function compareLog(o: CheckInput, list: Listed, about: Seen): Promise<void> {
  look();
  const { facts, found, notes } = about;
  const { witness } = o;
  const { trouble } = list;
  const logId = `${o.id.kid}/${o.id.sessionId}`;
  // When something is wrong, an erased entry may stand elsewhere than at its own number, and is
  // named all the same.
  const name = (): void => {
    const here = new Set((facts.announcedNotErased ?? []).map((e) => e.entry));
    const signed = [...addTo(addTo(new Map<number, Erased>(), o.entries.notices(1, logId)), o.erased?.values() ?? []).values()].filter((e) => !here.has(e.entry)).sort((a, b) => a.entry - b.entry);
    if (signed.length === 0) return;
    facts.erased = signed.map(fact);
    notes.push(`ANNOUNCED AS ERASED with this log's key, and named here whatever else is wrong: ${spans(signed.map((e) => e.entry), true)}.`);
  };
  // Without its answer, the witness is as good as gone.
  const offline = o.offline === true || trouble !== undefined;
  if (o.offline === true) facts.offline = true;
  if (trouble !== undefined) {
    // What the receipts at hand show against the log is said, and nothing that sounds like a pass.
    const seen = blank(o.entries.length);
    await part(seen, () => compareLog({ ...o, offline: true, maxAgeMs: undefined, bitcoin: false, noAnchor: true }, { rows: list.rows }, seen));
    const against = seen.found.filter((f) => f.exit === EXIT.changed || f.exit === EXIT.shorter || (f.exit === EXIT.unreadable && (seen.facts.receipts ?? 0) > 0));
    const { offline: _, ...rest } = seen.facts;
    if (against.length > 0) Object.assign(facts, rest);
    facts.incomplete = true;
    if (seen.place !== undefined) about.place = seen.place;
    if (seen.signed !== undefined) about.signed = seen.signed;
    if (against.length > 0) addAll(notes, seen.notes.filter((n) => n !== NOT_NOW));
    else name();
    found.push({ ...trouble, more: [`With the log's proof file, ${quoted(o.proofFile ?? "<log>.witness")}, it can be checked without the witness: --offline.`] }, ...against);
    return;
  }
  if (!offline && !witness.asked) found.push(keysUnasked(witness));
  const cut = o.cut === undefined ? undefined : stopped(o.cut);
  const nothing = (): void => {
    if (cut === undefined) return;
    facts.incomplete = true;
    found.push(cut);
  };

  const { aside, unlisted, all, history, two } = await once(o.sorted, offline, () => sortOut({ ...o, offline }, list.rows));
  if (aside.length > 0) facts.aside = aside.map(({ receipt: r, why }) => ({ count: countOf(r), received_at: String(r["received_at"]), why }));
  const asideText = aside.slice(0, 5).map((a) => `NOT USED: ${whyNot(a)}`).concat(aside.length > 5 ? [`${aside.length - 5} more receipts were not used.`] : []);
  if (all.length === 0) {
    if (o.maxAgeMs !== undefined && aside.length === 0) {
      facts.quiet = true;
      found.push(age(facts, 0));
    } else if (aside.length > 0) found.push(not(EXIT.unreadable, `none of the receipts can be used: ${whyNot(aside[0]!)}`, ...asideText.slice(1)));
    else found.push(not(EXIT.usage, offline ? "there are no receipts to check with. Give the log's proof file: --receipts <file>." : "the witness holds no receipts for this log ID."));
    name();
    return nothing();
  }
  const times = all.map((r) => r["received_at"]!).sort();
  const top = countOf(all.at(-1)!);
  about.signed = signedBy(all, history);
  Object.assign(facts, { receipts: all.length, firstSeen: times[0]!, lastSeen: times.at(-1)!, witnessed: top, used: all });
  if (o.maxAgeMs !== undefined) {
    const a = age(facts, o.maxAgeMs);
    if (a.exit !== EXIT.unreadable) facts.quiet = a.exit === EXIT.quiet;
    if (a.exit === EXIT.ok) notes.push(a.first);
    else found.push(a);
  }
  if (history.missing.length > 0) facts.missing = history.missing.map((m) => ({ count: m.count, sha256: m.sha256 }));
  for (const m of history.missing.slice(0, 5)) {
    found.push(not(EXIT.unreadable, `A RECEIPT IS MISSING: the one for ${range(1, m.count)}, which a later one names as ${m.sha256}. ${offline ? "The proof file leaves it out: ask the log's owner." : "Neither the witness nor the proof file has it: ask the witness why."}`));
  }
  if (unlisted > 0) found.push(not(EXIT.unreadable, `the witness's own list leaves out ${s(unlisted, "receipt")} that the owner holds. Ask the witness why.`));
  if (aside.some((a) => a.fault)) found.push(not(EXIT.unreadable, `${aside.length === 1 ? "a receipt" : `${aside.length} receipts`} can't be used: ${whyNot(aside.find((a) => a.fault)!)}`, ...(aside.length > 1 ? asideText : [])));
  if (two !== null) {
    facts.batches = `TWO HISTORIES: ${two.message}. This is about the witness and not about the log. Both are signed under its key: keep them, they show it to anyone.`;
    found.push(not(EXIT.unreadable, facts.batches, escaped(JSON.stringify(two.one)), escaped(JSON.stringify(two.other))));
  }
  const last = [...(aside.some((a) => a.fault) ? [] : asideText), ...changesOf(witness), ...(offline ? [NOT_NOW] : [])];

  // The entries against them.
  const early = (): void => {
    name();
    notes.push(...last);
  };
  const contradiction = history.contradictions[0];
  const says = (more: string): Found => not(EXIT.unreadable, `THE WITNESS CONTRADICTS ITSELF: ${contradiction!.why}. That is the witness's own fault, and says nothing against this log. ${more}Keep both receipts: they show it to anyone who has the witness's key.`, ...contradiction!.receipts.map((r) => escaped(JSON.stringify(r))));
  if (contradiction !== undefined) facts.contradiction = contradiction.receipts;
  if (o.salts === null) {
    found.push(not(
      EXIT.readingKey,
      `this log's reading key is missing, so its entries can't be compared with the witness's receipts. Ask the log's owner for the file ${quoted(o.proofFile ?? "<log>.witness")}, or for what this prints: chirindo witness id <log> --reading-key. The log's ID was made from that key on the first day, so the owner had it. Until then treat the log as unproven, like one without receipts.`,
      `What the witness shows without it: ${s(all.length, "receipt")}, the last for ${range(1, top)}, from ${facts.firstSeen} to ${facts.lastSeen}. A single receipt with its entry can still be checked: chirindo witness verify.`,
    ));
  }
  const forked = all.find((r) => r["fork"] === "true");
  if (forked !== undefined) {
    if (contradiction !== undefined) found.unshift(says(""));
    found.push({ exit: EXIT.changed, verdict: "CHANGED", first: `CHANGED or forked: the witness says that it holds two different records for ${range(1, countOf(forked))}, both signed with this log's key. Ask it for both: until you have them, this rests on its word.` });
    nothing();
    return early();
  }
  const upTo = o.through ?? Infinity;
  const used = all.filter((r) => countOf(r) <= upTo);
  if (used.length === 0) {
    if (contradiction !== undefined) found.unshift(says(""));
    found.push(not(EXIT.waiting, `the first receipt is for ${range(1, countOf(all[0]!))}, and --through ${upTo} stops before that. Entries that got their receipt together can only be compared together.`));
    if (cut === undefined && (o.from ?? 1) - 1 + o.entries.length < upTo) found.push({ exit: EXIT.shorter, verdict: "SHORTER", first: `SHORTER: the witness signed for ${s(top, "entry", "entries")}, the last on ${facts.lastSeen}; ${s(o.entries.length, "is", "are")} here, fewer than --through ${upTo} asks for. Ask the owner for the rest.` });
    nothing();
    return early();
  }
  // Without any key only how many there are can be compared.
  const salts = o.salts ?? new SaltSource([]);
  const got = compare(o, salts, all, history, logId, upTo);
  about.place = got.place;
  if (got.place === null) return early();
  if (contradiction !== undefined) {
    const [a, b] = contradiction.receipts;
    const says1 = (r: WitnessReceipt): string => `The receipt for ${range(1, countOf(r))} of ${r["received_at"]} ${got.looked.get(r) === undefined ? "can't be compared with what is here" : got.looked.get(r) ? "fits this log" : "doesn't fit this log"}. `;
    found.unshift(says(o.salts === null ? "" : says1(a) + says1(b)));
  }
  const { first, through, entries: end } = got;
  const entries = Math.min(end, upTo);
  // Where the comparison had to stop, though there are more entries, and why.
  const later = got.later !== undefined && got.later <= upTo ? got.later : undefined;
  // Behind the part that was asked for, a file that isn't whole still counts when it isn't the log's
  // beginning, since only a note says which part it is, or when something doesn't fit, or when an
  // announcement is missing that can stand there.
  const until = later === undefined ? entries : later - 1;
  const { gone, still, away, silent } = announcements(got.all, logId, o.erased, { first, end, until, through }, all.filter((r) => countOf(r) <= through && !got.voided.has(r)), top);
  const elsewhere = new Set<number>();
  if (silent.size > 0) for (const e of o.elsewhere?.() ?? []) if (silent.get(e.entry)?.equals(e.leaf) === true) elsewhere.add(e.entry);
  const unreadable = upTo > end || first > 1 || got.misfit !== undefined || silent.size > 0 ? cut : undefined;
  const stops = later !== undefined || unreadable !== undefined;
  const damaged = cut !== undefined && got.misfit !== undefined && countOf(got.misfit) > first - 1 + (o.sure ?? Infinity);
  const openTail = got.openTail && upTo > end;
  Object.assign(facts, { first, entries, coveredThrough: through, notCovered: Math.max(0, entries - through) + (openTail ? 1 : 0), ...(got.fit === undefined ? {} : { lastFit: got.fit }) });
  const fitting = got.fit === undefined || through < first ? "" : ` ${Range(first, through)} ${first === through ? "fits" : "fit"} the receipt of ${got.fit["received_at"]}.`;
  // Entries before the first one given that count as missing.
  const from = Math.min(o.from ?? 1, first);
  const missing = first > from;
  const older = missing ? ` ${Range(from, first - 1)} ${from === first - 1 ? "is" : "are"} not in the files you gave. ${orChanged(first - from)}` : "";
  const { told } = got.place;
  const where = told === undefined ? [] : [`The proof file says that the first entry given is number ${told.first}. Nothing signed shows that. If it is so, ${range(1, told.first - 1)} ${told.first === 2 ? "is" : "are"} in older files: ask for those.${changedIn(told, upTo) === undefined ? "" : ` But then something in ${changedIn(told, upTo)}.`}`];
  if (still.length > 0) facts.announcedNotErased = still;
  if (away.length > 0) facts.announcedNotGiven = away;
  const taken = gone.filter((e) => e.entry <= through).map((e) => e.entry);
  const unchanged = `${range(first, through)} ${first === through ? "is" : "are"} unchanged${taken.length === 0 ? "" : `, but for ${spans(taken)}, which the log's owner erased`}`;
  // Whether the proof file knows of more files than were given.
  const moreFiles = o.missing === true || new Set((o.files ?? []).map((f) => f.first)).size > (o.seams ?? []).length;
  const difference = (r: WitnessReceipt): number | undefined => (o.known === undefined || first > 1 ? undefined : firstDifference(o, o.known, logId, r));

  if (stops || damaged) {
    facts.incomplete = true;
    const rest = through < until && through >= first ? ` ${Range(through + 1, until)} ${through + 1 === until ? "is" : "are"} covered only together with what comes after.` : "";
    const result = got.misfit !== undefined ? ` ${Range(first, until)} ${first === until ? "was" : "were"} compared: not what the witness saw.` : through < first ? " No entry before that could be compared." : ` ${Range(first, through)} ${first === through ? "was" : "were"} compared: unchanged${taken.length === 0 ? "" : `, but for ${spans(taken)}, which the log's owner erased`}.${rest}`;
    if (later !== undefined) found.push(not(EXIT.unreadable, `${unknownKind(later)}${result} Update the package, and ask the owner.`));
    // What was read of a file that isn't what was packed can be the damage.
    if (damaged) found.push({ ...cut!, first: `${cut!.first} What can be read of it isn't what the witness saw: something in ${changedIn(got.place.at, upTo)}, or the damage did that.` });
    else if (unreadable !== undefined) found.push({ ...unreadable, first: `${unreadable.first}${later === undefined ? result : ""}` });
  }
  if (still.length > 0) {
    const by = [...new Set(still.map((e) => e.notice!.entry))].sort((a, b) => a - b);
    const which = [...new Set(still.map((e) => e.entry))].sort((a, b) => a - b);
    found.push({
      exit: EXIT.waiting,
      verdict: "UNCHANGED",
      first: `${BUT}NOT ERASED AS ANNOUNCED: ${spans(by)} ${by.length === 1 ? "says" : "say"} that ${spans(which)} ${which.length === 1 ? "was erased, and its" : "were erased, and their"} content is still here. The owner can take it out at any time, and the announcement would then look older than the erasure.`,
      more: which.length > 1 ? [`Announced and not erased: ${spans(which, true)}.`] : [],
    });
  }
  if (away.length > 0) {
    const [by, which] = [away.map((e) => e.notice!.entry), away.map((e) => e.entry)].map((n) => [...new Set(n)].sort((a, b) => a - b)) as [number[], number[]];
    notes.push(`${Spans(by)} ${by.length === 1 ? "says" : "say"} that ${spans(which, true)} ${which.length === 1 ? "was" : "were"} erased. ${which.length === 1 ? "That one isn't" : "Those aren't"} in the files you gave.`);
  }

  if (got.limited) {
    const so = [got.place.at, got.place.doubt, told].map((r) => (r === undefined ? r : changedIn(r, upTo))).find((c) => c !== undefined);
    found.push({ ...tooMuchWork(), more: so === undefined ? [] : [`As far as it was compared, something in ${so}.`] });
    facts.incomplete = true;
    return early();
  }
  const { doubt } = got.place;
  if (doubt !== undefined) {
    facts.uncertain = true;
    found.push({ exit: EXIT.shorter, verdict: "SHORTER", first: inDoubt(got.place.at, doubt, { upTo, unchanged, gone: Math.max(0, entries - through), own: o.files?.find((f) => f.first === got.place.at.first)?.own === true }), more: ["Ask whether these are all of the log's files. If they are, the owner has to explain it. If they aren't, check again with all of them, oldest first."] });
    return early();
  }
  if (damaged) return early();
  if (got.misfit !== undefined) {
    const n = countOf(got.misfit);
    const at = got.misfit["received_at"]!;
    const exact = difference(got.misfit);
    const from = Math.max(through + 1, 1);
    // With the reading key itself the ID tells a wrong key; keys for some entries are only signed.
    const signedKey = salts.whole === undefined;
    const erased = new Set(gone.map((e) => e.entry));
    const instead = new Set([...(o.erased?.keys() ?? [])].filter((e) => (pause(), got.leaves.get(e) !== undefined && !erased.has(e))));
    const inside = (e: number): boolean => e >= from && e <= n;
    const like = got.all.unannounced(first, logId, o.erased).filter(inside);
    const halfway = [...new Set(got.all.notices(first, logId).map((e) => e.entry))].filter((e) => inside(e) && !erased.has(e) && !instead.has(e)).sort((a, b) => a - b);
    // Whether a file that is missing or in the wrong place would look the same: the proof file
    // knows of more files than were given, or another one begins where the entries go wrong.
    const seam = o.missing === true || (exact === undefined && (moreFiles || (o.seams ?? []).some((b) => b + first - 1 >= through && b + first - 1 < n)));
    facts.changed = { from, through: n, after: at };
    found.push({
      exit: EXIT.changed,
      verdict: "CHANGED",
      first: exact !== undefined && !seam ? `CHANGED: from entry ${exact} on, the log is not what the witness saw on ${at}.${fitting}`
        : seam ? `CHANGED:${fitting} What is here as ${range(from, n)} is not what the witness saw by ${at}. A file of the log may be missing, or in the wrong place: first ask whether you have all the files. If you have, something there was changed, removed, added or moved${signedKey ? ", or the proof file doesn't belong to these entries" : ""}, and the owner has to explain it.`
        : `CHANGED:${fitting} Something in ${range(from, n)} was changed, removed, added or moved after ${at}.${signedKey ? " Or the proof file doesn't belong to these entries. Either way the owner has to explain it." : ""}`,
      more: [
        ...(exact === 1 && !seam ? ["The same shows when an older file of the log is missing, or was deleted. First ask whether you have all of the log's files. If you have, the owner has to explain it."] : []),
        ...(exact !== undefined && seam ? [`The first difference is at entry ${exact}.`] : []),
        `Whoever holds a receipt for ${from === n ? "that entry" : "one of those entries"}, with the entry in it, can show what it said: chirindo witness verify <receipt>.`,
        ...(exact === undefined && !seam ? ["The same shows when an older file of the log is missing or the files are out of order. If this is the log's newest file alone, made after its last receipt, nothing in it could be compared: ask for the older files first."] : []),
        ...(older === "" ? where : [older.trim()]),
        ...(instead.size > 0 ? [`${Spans([...instead])} ${instead.size === 1 ? "was" : "were"} erased by the log's owner, and the files given have something else there. Either they are older than that, or a line was put in its place.`] : []),
        ...(like.length > 0 ? [`${Spans(like)} ${like.length === 1 ? "looks like an erased one" : "look like erased ones"}, and neither the files given nor the proof file have a notice for ${like.length === 1 ? "it" : "them"}. If newer files of the log are missing here, ask for those, and for the proof file as it is now.`] : []),
        ...(halfway.length > 0 ? [`${Spans(halfway)} ${halfway.length === 1 ? "is" : "are"} announced as erased. An erasure that was stopped in the middle of a line looks the same: ask the owner to finish it.`] : []),
      ],
    });
  }
  // Nobody knows how many entries there are behind a place that can't be read.
  const whole = unreadable === undefined;
  // Without a key nothing shows at which number the entries given begin: where the user says.
  const reach = o.salts === null ? Math.min((o.from ?? 1) - 1 + end, top) : end;
  const shorter = whole && top > reach && upTo > reach;
  if (shorter && o.entries.length === 0 && (top < (o.from ?? 1) || (o.begins ?? 1) > 1)) {
    const before = o.begins ?? 1;
    if (top < (o.from ?? 1)) found.push(not(EXIT.waiting, `there is no finished entry here yet, and the witness signed for none from entry ${o.from} on.`));
    else found.push({ exit: EXIT.shorter, verdict: "SHORTER", first: `SHORTER: this file has no finished entry yet. ${Range(1, before - 1)} ${before === 2 ? "is" : "are"} in older files, which you didn't give.` });
    return early();
  }
  if (shorter) {
    const same = o.salts === null ? undefined : difference(all.at(-1)!);
    const fine = got.misfit === undefined && through >= first;
    const rest = entries > through ? ` ${Range(through + 1, entries)} can't be compared without what came after.` : "";
    found.push({
      exit: EXIT.shorter,
      verdict: "SHORTER",
      first: fine
        ? `SHORTER: ${unchanged}, and the witness signed for ${top}, the last on ${facts.lastSeen}. This copy may be older than that, or its end was cut off, or somebody else put more on record with this log's key. Ask the owner for the rest.${rest}${older}`
        : `SHORTER: the witness signed for ${s(top, "entry", "entries")}, the last on ${facts.lastSeen}; ${s(entries, "is", "are")} here. This copy may be older than that, only some of the log's files were given, entries were removed, or somebody else put more on record with this log's key. Ask the owner for the rest.${told === undefined || changedIn(told, upTo) === undefined ? "" : ` ${where[0]!}`}`,
      more: [...(same === undefined || same > entries ? [] : [`The first difference is at entry ${same}.`]), AHEAD, ...(got.misfit === undefined && (fine || told === undefined || changedIn(told, upTo) === undefined) ? where : [])],
    });
  }
  if (got.misfit !== undefined || o.salts === null) return early();
  // Entries that are here and that the witness signed for, without the key to compare them.
  const unread = got.noKey !== undefined && got.noKey <= Math.min(until, top);
  const open = shorter || unread || stops ? 0 : facts.notCovered;
  if (missing && !shorter) {
    found.push({
      exit: EXIT.shorter,
      verdict: "SHORTER",
      first: `SHORTER: ${through >= first ? unchanged : "no entry here has a receipt yet that it could be compared with"}.${older}${open > 0 && through >= first ? ` ${s(open, "entry", "entries")} after ${through} NOT COVERED.` : ""}${offline ? " The witness was NOT asked." : ""}`,
      more: ["Ask for the older files too, and name all of them, oldest first."],
    });
  }
  if (unread) {
    const n = until - through;
    found.push(not(EXIT.readingKey, `${s(n, "entry", "entries")} here NOT COMPARED: the witness has signed for ${range(1, top)}, and the reading keys given end at entry ${got.noKey! - 1}. Take ${n === 1 ? "it" : "them"} as unproven.${through >= first ? ` ${Range(first, through)} ${first === through ? "is" : "are"} unchanged.` : ""} The proof file may be cut off or older than the log, or somebody else put more on record with this log's key. Ask the owner for the proof file as it is now.`, AHEAD));
  }
  // A part that whoever checks asked for and that nobody has.
  const given = end + (got.openTail ? 1 : 0);
  if (o.through !== undefined && o.through > given && !shorter && whole) found.push(not(EXIT.waiting, `--through ${o.through} asks for entries that aren't here: the last one given is ${given}, and the witness signed for ${top}.`));
  if (o.from !== undefined && o.from > given && !shorter && whole) found.push(not(EXIT.waiting, `--from ${o.from} asks for entries that aren't here: the last one given is ${given}, and the witness signed for ${top}.`));
  if (through < first) {
    if (!shorter && !unread && !missing && !stops) found.push(not(EXIT.waiting, "no entry here has a receipt yet that it could be compared with."));
    return early();
  }

  // Only when every entry that the witness signed for is here, and none that can't be read
  // could be the announcement.
  const silently = end >= top && whole && (!stops || until >= top) && got.place.elsewhere === undefined ? [...silent.keys()].filter((n) => !elsewhere.has(n)) : [];
  if (silently.length > 0) {
    const at = (all.find((r) => countOf(r) >= silently[0]!) ?? all.at(-1)!)["received_at"]!;
    facts.changed = { from: silently[0]!, through: silently.at(-1)!, after: at };
    found.push({ exit: EXIT.changed, verdict: "CHANGED", first: `CHANGED: ${spans(silently)} ${silently.length === 1 ? "was" : "were"} taken out after ${at}, and ${moreFiles ? "nothing in the files given announces it. A file of the log may be missing: first ask whether you have all the files. If you have, the owner has to explain it: an" : "no later entry of the log announces it. An"} erasure made as it should be is announced in the log. If the log's files were copied at different moments, ask for all of them again.` });
    return early();
  }

  // Nothing is wrong with the entries that were compared.
  if (gone.length > 0) facts.erased = gone;
  const wholeBy = used.find((r) => countOf(r) === through && !got.voided.has(r))!;
  const seenAt = wholeBy["received_at"]!;
  facts.allSeen = seenAt;
  const { widest, longest } = groupsOf(used, first, through);
  if (widest !== undefined) facts.widest = widest;
  if (longest !== undefined && longest !== widest) facts.longest = longest;
  notes.push(`${Range(first, through)} ${first === through ? "was" : "were"} on record by ${seenAt}. ${s(all.length, "receipt")}.`);
  if (upTo < Math.max(top, end)) notes.push(`As --through ${upTo} asked, nothing after entry ${upTo} was looked at. The witness signed for ${top}.`);
  const apart = unreached({ hashes: o.entries, seams: o.seams ?? [] }, got.place.at);
  if (apart !== undefined) notes.push(`Nothing in ${quoted(o.names?.[(o.seams ?? []).lastIndexOf(apart - first) + 1])} was compared: no receipt reaches it.`);
  if (first > 1 && !missing) notes.push(`${Range(1, first - 1)} ${first === 2 ? "is" : "are"} not in the files you gave. ${orChanged(first - 1)} As --from ${o.from} asked, that doesn't count.`);
  const start = first === 1 ? firstSeenNote(all[0]!) : undefined;
  if (start !== undefined) notes.push(start);
  for (const g of new Set([widest, longest])) {
    if (g?.after !== undefined) notes.push(`${Range(g.from, g.through)} were first seen together on ${g.at}, ${ago(waited(g))} after the receipt before (${g.after}). A change to them in between wouldn't show.`);
  }
  const real = gone.filter((e) => e.uncovered !== true);
  if (gone.length > 0) addAll(notes, announced(gone, top, elsewhere));
  if (real.length > 0) notes.push(ERASED_MEANS);
  notes.push(historyLine(history, all), ...last);

  const buts: Found[] = [];
  let tail = offline ? " The witness was NOT asked." : "";
  if (o.noAnchor !== true && !shorter) {
    await part({ facts, found }, async () => {
      const { anchor, anchorFor, lines } = await bitcoinOf(o, all, wholeBy);
      Object.assign(facts, { anchor, anchorFor });
      notes.push(...lines);
      const late = Date.now() - Date.parse(seenAt) > OVERDUE_MS;
      let overdue = late && (anchor.kind === "not_yet" || (anchor.kind === "proof" && anchor.check.claims.length === 0));
      if (overdue) notes.push(`Bitcoin: OVERDUE. The receipt is from ${seenAt}, more than 48 hours ago, and no block confirms it yet. The receipt itself is not in doubt: ask the witness why.`);
      if (o.bitcoin === true) {
        const btc = await compareWithBitcoin(anchor.kind === "proof" ? anchor.check : undefined, anchorFor.receivedAt, seenAt);
        facts.bitcoin = btc.text;
        if (btc.confirmed === true && anchorFor.entries < through) {
          facts.bitcoin += ` That is for ${range(1, anchorFor.entries)} ONLY: ${range(anchorFor.entries + 1, through)} ${anchorFor.entries + 1 === through ? "rests" : "rest"} on the witness's signature.`;
          overdue ||= late;
        }
        overdue ||= btc.exit === EXIT.overdue;
        if (btc.exit === EXIT.unreadable || btc.exit === EXIT.unreachable) found.push(not(btc.exit, facts.bitcoin));
        else notes.push(facts.bitcoin);
      }
      if (overdue) {
        tail += " Its Bitcoin proof is OVERDUE.";
        buts.push({ exit: EXIT.overdue, verdict: "UNCHANGED", first: "" });
      }
    });
  }
  const next = all.find((r) => countOf(r) > through);
  const because = next !== undefined ? `the next receipt is for ${range(1, countOf(next))}, and --through ${upTo} stops before that` : `${offline ? "no receipt given covers" : "nobody outside vouches for"} ${open === 1 ? "it" : "them"}`;
  const headline =
    (open > 0
      ? `UNCHANGED through entry ${through} of ${entries + (openTail ? 1 : 0)}${first > 1 ? `, from entry ${first} on` : ""}. ${s(open, "entry", "entries")} NOT COVERED: ${because}.`
      : `UNCHANGED: ${range(first, through)} ${first === through ? "is" : "are"} what the witness saw.`) + tail;
  if (offline) buts.push({ exit: EXIT.offline, verdict: "UNCHANGED", first: "" });
  buts.push({ exit: open > 0 ? EXIT.waiting : EXIT.ok, verdict: "UNCHANGED", first: "" });
  if (gone.length > 0) {
    const given = entries - first + 1;
    const what = real.length === given ? (given === 1 ? "the only entry" : `all ${given} entries`) : real.length === 1 ? spans([real[0]!.entry]) : `${real.length} of ${given} entries`;
    const others = through - first + 1 - gone.filter((e) => e.entry <= through).length;
    const rest = (open > 0 ? `For the rest: ${headline}` : real.length === given ? "Only their numbers and times are left to compare." : others === 0 ? "No other entry here has a receipt." : `The other ${others === 1 ? "entry" : `${others} entries`} up to entry ${through} ${others === 1 ? "is" : "are"} what the witness saw.`) + (unread ? ` ${Range(through + 1, entries)} NOT COMPARED.` : "");
    const bare = gone.filter((e) => e.uncovered === true).map((e) => e.entry);
    found.push({
      exit: EXIT.erased,
      verdict: "ERASED",
      first: real.length === 0
        ? `ERASED: ${spans(bare)} ${bare.length === 1 ? "says that it was" : "say that they were"} erased, and no receipt covers ${bare.length === 1 ? "it" : "them"}: nothing shows that anything stood there. ${rest}`
        : `ERASED: the log's owner removed what ${what} said${real.length > 1 && real.length < given ? ` (${spans(real.map((e) => e.entry))})` : ""}. ${rest}`,
    });
  } else if (!shorter && !unread && !missing && !stops) found.push(...buts.map((b) => ({ ...b, first: headline })));
}

const waited = (g: Group): number => (g.after === undefined ? -1 : Date.parse(g.at) - Date.parse(g.after));

// Of the groups of entries that one receipt was the first for, the largest, and the one that
// came the longest after the receipt before it.
function groupsOf(used: readonly WitnessReceipt[], first: number, through: number): { widest?: Group; longest?: Group } {
  const out: { widest?: Group; longest?: Group } = {};
  let before: WitnessReceipt | undefined;
  for (const r of used) {
    const from = Math.max(before === undefined ? 1 : countOf(before) + 1, first);
    const n = countOf(r);
    if (n > through) break;
    const g: Group = { from, through: n, at: r["received_at"]!, ...(before === undefined ? {} : { after: before["received_at"]! }) };
    if (n > from && (out.widest === undefined || n - from > out.widest.through - out.widest.from)) out.widest = g;
    if (n > from && g.after !== undefined && (out.longest === undefined || waited(g) > waited(out.longest))) out.longest = g;
    before = r;
  }
  return out;
}

// The Bitcoin proof for the receipt that covers all the compared entries, from the witness,
// or a kept one for as many of them as there is.
async function bitcoinOf(o: CheckInput, all: readonly WitnessReceipt[], wholeBy: WitnessReceipt): Promise<{ anchor: AnchorAnswer; anchorFor: NonNullable<Facts["anchorFor"]>; lines: string[] }> {
  const through = countOf(wholeBy);
  const lines: string[] = [];
  let anchor: AnchorAnswer = o.offline === true ? { kind: "none", why: "none was kept" } : await fetchAnchor(o.witness, wholeBy);
  let of = wholeBy;
  if ((anchor.kind !== "proof" || anchor.check.claims.length === 0) && o.proofs !== undefined && o.proofs.length > 0) {
    const { good: [best], wrong } = usableProofs(o.proofs, all, o.witness, through);
    if (best !== undefined) {
      if (o.offline !== true && countOf(best.receipt) < through) lines.push(`For ${range(1, through)}: ${anchorLine(anchor)}`);
      anchor = { kind: "proof", proof: {}, check: best.check };
      of = best.receipt;
    }
    if (wrong !== undefined) lines.push(`Bitcoin: a kept proof can't be used (${wrong}).`);
  }
  const entries = countOf(of);
  lines.push((entries < through ? `For ${range(1, entries)}: ` : "") + anchorLine(anchor));
  return { anchor, anchorFor: { entries, receivedAt: of["received_at"]! }, lines };
}

interface Aside {
  receipt: WitnessReceipt;
  why: string;
  from: string;
  // Somebody has to explain it: it isn't only out of date.
  fault: boolean;
}

const whyNot = ({ receipt: r, why, from }: Aside): string => `one ${from}${countOf(r) > 0 ? ` for ${range(1, countOf(r))}` : ""}: ${why}.`;

const once = <K, T>(done: Map<K, T> | undefined, key: K, work: () => T): T => {
  const had = done?.get(key);
  if (had !== undefined) return had;
  const made = work();
  done?.set(key, made);
  return made;
};

// What the receipts say by themselves.
interface Sorted {
  // Those that count, by their count.
  all: WitnessReceipt[];
  aside: Aside[];
  // How many of them the witness's list leaves out.
  unlisted: number;
  history: History;
  two: TwoHistories | null;
}

// Which receipts count: those of the witness's list and those the owner kept, under the
// keys that the witness had.
async function sortOut(o: Pick<CheckInput, "id" | "witness" | "kept" | "proofs" | "statements" | "offline">, list: readonly unknown[]): Promise<Sorted> {
  const aside: Aside[] = [];
  const good = new Map<string, WitnessReceipt>();
  const take = (rows: readonly unknown[], from: string): number => {
    let fresh = 0;
    for (const r of rows) {
      pause(16);
      if (aside.length > MAX_FAULTS && rows !== list) {
        aside.push({ receipt: {}, why: `more than ${MAX_FAULTS} can't be used, and the rest wasn't looked at`, from, fault: true });
        break;
      }
      const why = receiptFault(r, o.id, o.witness);
      if (why !== null) {
        aside.push({ receipt: allStrings(r) ? r : {}, why, from, fault: true });
        continue;
      }
      const hash = objectHash(r as WitnessReceipt);
      if (good.has(hash)) continue;
      good.set(hash, r as WitnessReceipt);
      fresh++;
    }
    return fresh;
  };
  take(list, "from the witness");
  const fresh = take(o.kept ?? [], "from the log's owner");
  const { history: keys } = o.witness;
  const inBatch: InBatch[] = [];
  const batches: Strings[] = [...(o.statements ?? [])];
  for (const p of o.proofs ?? []) {
    pause(16);
    try {
      checkInBatch(p, p.receipt, o.witness);
      inBatch.push({ receipt: objectHash(p.receipt), batch: p.batch });
    } catch {
      /* said where the proofs are used */
    }
  }
  const two = twoAmong([...batches, ...(o.proofs ?? []).map((p) => p.batch)], o.witness);
  const all = [...good.values()];
  let judged = judgeReceipts(keys, all, inBatch, batches);
  // After a theft the newest receipt that a genuine batch holds vouches for those before it.
  if (o.offline !== true && keys.eras.some((e) => e.end?.reason === "key_stolen")) {
    const newest = judged.setAside.map((a) => a.receipt).sort((a, b) => countOf(b) - countOf(a)).slice(0, 5);
    for (const r of newest) {
      const a = await fetchAnchor(o.witness, r);
      if (a.kind !== "proof") continue;
      const batch = a.proof["batch"] as Strings;
      inBatch.push({ receipt: objectHash(r), batch });
      const last = keys.eras.reduce((n, e) => Math.max(n, e.end?.lastBatch ?? 0), 0);
      batches.push(batch);
      for (const b of await batchesAfter(o.witness, batch, last)) batches.push(b);
      const before = judged.setAside.length;
      judged = judgeReceipts(keys, all, inBatch, batches);
      if (judged.setAside.length < before) break;
    }
  }
  for (const { receipt, why } of judged.setAside) aside.push({ receipt, why, from: "that no longer counts", fault: false });
  const counted = judged.good.sort((a, b) => countOf(a) - countOf(b) || (a["received_at"]! < b["received_at"]! ? -1 : 1));
  return { all: counted, aside, unlisted: o.offline === true ? 0 : fresh, history: oneHistory(counted), two };
}

const AHEAD =
  "If the owner has no more than this, ask whether somebody else could have had the log's key: whoever gets ahead of the owner with it leaves receipts here that the owner has no entries or keys for. The owner's way on is a new log, made with chirindo witness successor --overtaken: ask for that one, and check it with this one as --before.";

const NOT_NOW = "The witness was NOT asked. This goes by the receipts given: each is signed by the witness, but a newer one that was left out would not show, nor whether the witness's signing key has been replaced since. When it can be reached, check without --offline.";

function changesOf(w: KnownWitness): string[] {
  return w.history.applied.map((h) => `The witness changed its signing key from ${h["from_key_id"]} to ${h["to_key_id"]} on ${h["effective_at"]} (${h["reason"]!.replace("_", " ")}).${w.asked ? "" : " This comes from the log's owner, and is signed as this version expects."}`);
}

// What an erasure leaves open, for people.
const ERASED_MEANS =
  "What an erased entry said can't be checked any more; that some entry stood there by then can. Whoever holds a receipt for it with the entry in it, or an older copy of the log and its proof file, can still show what it said. An erasure is signed with the log's key: it is the word of whoever holds that key.";

const fact = (e: Erased): ErasedFact => ({ entry: e.entry, ...(e.reason === undefined ? {} : { reason: e.reason }) });

// What the entries given say of erasures. `gone`: those that say that they were erased, up to
// `until`, each with the later entry that announces it. That one dates it only when it was
// compared itself, so at most as entry `through`: a line that no receipt covers, or that
// doesn't fit one, is only the owner's word. And it dates the announcement, not the erasure.
// `silent`: those that the witness signed for and that nothing announces. `still` and `away`:
// what is announced and has its content, or isn't among the files. `counted`: the receipts that
// the entries fit, by their count.
function announcements(entries: Entries, logId: string, told: ReadonlyMap<number, Erased> | undefined, at: { first: number; end: number; until: number; through: number }, counted: readonly WitnessReceipt[], top: number) {
  const { first, end, until, through } = at;
  const erased = entries.erased(first, logId, told);
  const notices = entries.notices(first, logId);
  const dated = (by: number, entry: number): Pick<ErasedFact, "notice" | "unseen"> => {
    if (by > through) return { notice: { entry: by } };
    let [lo, hi] = [0, counted.length];
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (countOf(counted[mid]!) < by) lo = mid + 1;
      else hi = mid;
    }
    const [after, seen] = [counted[lo - 1]?.["received_at"], counted[lo]?.["received_at"]];
    const before = lo === 0 ? 0 : countOf(counted[lo - 1]!);
    return { notice: { entry: by, ...(after === undefined ? {} : { after }), ...(seen === undefined ? {} : { by: seen }) }, ...(entry <= before ? {} : { unseen: true as const }) };
  };
  const by = addTo(new Map<number, Announced>(), notices.filter((n) => n.by > n.entry && erased.get(n.entry)?.leaf.equals(n.leaf) === true));
  const gone = [...erased.values()].filter((e) => e.entry <= until).sort((a, b) => a.entry - b.entry).map((e): ErasedFact => {
    const n = by.get(e.entry);
    return { ...fact(e), ...(n === undefined ? {} : dated(n.by, e.entry)), ...(e.entry > top ? { uncovered: true as const } : {}) };
  });
  // Until a receipt fits, nothing shows which numbers the entries have.
  const rest = new Map<number, ErasedFact>();
  if (through >= first) for (const n of notices) if (n.by <= until && !erased.has(n.entry) && !rest.has(n.entry)) rest.set(n.entry, { entry: n.entry, notice: dated(n.by, 0).notice! });
  const here = (e: ErasedFact): boolean => e.entry >= first && e.entry <= end;
  return { gone, silent: new Map(gone.filter((e) => e.notice === undefined && e.uncovered !== true).map((e) => [e.entry, erased.get(e.entry)!.leaf])), still: [...rest.values()].filter(here), away: [...rest.values()].filter((e) => !here(e)) };
}

function announced(all: readonly ErasedFact[], top: number, elsewhere: ReadonlySet<number>): string[] {
  const groups = new Map<string, ErasedFact[]>();
  // An owner can give each of a million entries another reason.
  const gone = new Set(all.map((e) => e.reason)).size > 100 ? all.map(({ reason: _, ...e }): ErasedFact => e) : all;
  for (const e of gone) {
    const key = `${e.uncovered} ${e.unseen} ${e.notice?.entry ?? elsewhere.has(e.entry)} ${e.reason}`;
    const same = groups.get(key);
    if (same === undefined) groups.set(key, [e]);
    else same.push(e);
  }
  const more = groups.size > 100 ? [`${groups.size - 100} more announcements name erased entries: --json has each.`] : [];
  return [...groups.values()].slice(0, 100).map((g) => {
    const { entry, notice: n, reason, uncovered, unseen } = g[0]!;
    const how = uncovered === true ? "no receipt covers what stands there now or what stood there before"
      : n === undefined && elsewhere.has(entry) ? "announced in another of the files given. No receipt shows here at which number that stands, so nothing here shows when"
      : n === undefined ? "nothing in the files given announces it. Ask for the log's newer files"
      : n.by !== undefined ? `announced in entry ${n.entry}, which was on record by ${n.by}${n.after === undefined ? "" : ` and not yet at ${n.after}`}. That dates the announcement: the content can have gone at any time after it`
      : n.entry > top ? `announced in entry ${n.entry}, which has no receipt yet, so nobody outside can say when`
      : `entry ${n.entry} of the files says so, and that entry wasn't compared with a receipt, so nothing here shows when`;
    return `${Spans(g.map((e) => e.entry))} erased${reason === undefined ? "" : ` (reason given: ${quoted(reason)})`}: ${how}.${unseen === true ? " The first receipt for it came with the announcement or after it, so nothing shows that anything else ever stood there." : ""}`;
  }).concat(more);
}

interface Compared {
  place: Place;
  // The entries, and an unfinished last line: a whole notice there says as much as with its newline.
  all: Entries;
  first: number;
  through: number; // the last entry that a receipt covers and that is unchanged; first-1 when none is
  entries: number; // the number of the last entry given
  // Of every receipt that was reached, whether the entries fit it.
  looked: ReadonlyMap<WitnessReceipt, boolean>;
  fit?: WitnessReceipt | undefined;
  misfit?: WitnessReceipt | undefined;
  noKey?: number | undefined;
  // The first entry that is a line of a kind unknown here. No receipt for it was compared.
  later?: number | undefined;
  // Receipts that contradict another one, which this log fits.
  voided: ReadonlySet<WitnessReceipt>;
  openTail: boolean;
  // The leaves that didn't come from an entry given here.
  leaves: LeafOf;
  // Something wasn't compared, because it takes too long.
  limited: boolean;
}

// Drawn anew by each process, so that nobody can have put it on record.
const FITS_NOTHING = randomBytes(HASH);

// Entries for partial.ts.
function givenOf(o: Pick<CheckInput, "erased" | "seams">, longer: Entries, open: boolean, salts: SaltSource, logId: string): Given {
  // An erased entry's leaf is the one that its notice states. Where the owner's own records say
  // that an entry was erased and the file has anything else, that fits no receipt. Nothing that is made from
  // what stands there may stand for that: an owner can choose it so that it fits.
  const other = (n: number): Buffer | undefined => (o.erased?.has(n) === true && salts.salt(n) === null ? FITS_NOTHING : undefined);
  const leaf = (n: number, first: number): Buffer | undefined => (n < first || n >= first + longer.length ? undefined : (longer.erasedAt(n - first, first, logId, o.erased)?.leaf ?? other(n)));
  const leaves = (first: number): LeafOf => ({
    get: (n) => {
      const l = leaf(n, first);
      return l === undefined ? undefined : { leaf: l };
    },
  });
  return { hashes: longer, open, seams: o.seams ?? [], salts, leaves, opening: (first) => leaf(first, first), stops: (first) => longer.later(first, logId), after: longer.notices(0, logId).reduce((n, e) => Math.max(n, e.entry - e.by), 0) };
}

const signedBy = (receipts: readonly WitnessReceipt[], { contradictions }: History): Signed => ({ receipts, contradictions: contradictions.map((c) => c.receipts) });

// The entries against every receipt in order, from wherever they can begin (partial.ts).
function compare(o: CheckInput, salts: SaltSource, receipts: readonly WitnessReceipt[], history: History, logId: string, through: number): Compared | { place: null } {
  // A log that lost only its final newline: the last line counts when a receipt says so.
  const tail = withoutCr(o.unfinished);
  const open = tail.length > 0;
  const longer = open ? o.entries.slice(0) : o.entries;
  if (open) longer.take([tail]);
  const work = o.work ?? new Work();
  const given = { ...givenOf(o, longer, open, salts, logId), whole: o.whole };
  const found = place(given, o.files ?? [], signedBy(receipts, history), through, work, o.apart);
  if (found === null) return { place: null };
  const { at } = found;
  if (at.closed) o.entries = longer;
  const until = reaches(at, through);
  return {
    place: found, all: longer, first: at.first, through: until, entries: at.entries, looked: at.looked, voided: at.voided,
    fit: until < at.first ? undefined : at.fits.find((r) => countOf(r) === until), misfit: contradicted(at, through) ? at.misfit : undefined,
    noKey: at.noKey, later: at.stops, openTail: open && !at.closed, leaves: given.leaves(at.first), limited: work.over,
  };
}

// Nothing signed tells older files that are missing from entries that were changed or taken out.
const orChanged = (n: number): string => `If these are all of the log's files, ${n === 1 ? "that entry was" : "those entries were"} changed or taken out, and the owner has to explain it.`;

// "entries 4 to 6 was changed, ... after <time>", when a receipt contradicts these entries there.
function changedIn(r: Reading, through: number): string | undefined {
  return contradicted(r, through) ? `${range(reaches(r, through) + 1, countOf(r.misfit!))} was changed, removed, added or moved after ${r.misfit!["received_at"]}` : undefined;
}

// What the first line says when the files given can be all that there are, with a change in them,
// or only the newer ones: nothing signed tells the two apart.
function inDoubt(at: Reading, one: Reading, n: { upTo: number; unchanged: string; gone: number; own: boolean }): string {
  const { first } = at;
  const through = reaches(at, n.upTo);
  const older = `${range(1, first - 1)} ${first === 2 ? "is" : "are"} not in the files you gave`;
  const so = through >= first ? `${n.unchanged}${n.gone > 0 ? `, ${s(n.gone, "entry", "entries")} after ${through} NOT COVERED,` : ""} and ${older}` : `${older}, and no receipt reaches those that are`;
  const change = changedIn(one, n.upTo);
  const otherwise = change !== undefined ? `something in ${change}`
    : one.noKey !== undefined ? `the reading key for entry ${one.noKey} is missing, and nothing from there on was compared`
    : one.stops !== undefined ? `entry ${one.stops} is a line of a kind that this version doesn't know, and nothing from there on was compared`
    : `${reaches(one, n.upTo) > 0 ? `${range(1, reaches(one, n.upTo))} ${reaches(one, n.upTo) === 1 ? "is" : "are"} unchanged and ` : ""}what comes after ${one.entries} is missing`;
  return `SHORTER: where these entries begin isn't certain. If the first is entry ${first}, as ${n.own ? "this log's own folder" : "the proof file"} says, ${so}. If it is entry 1, ${otherwise}.`;
}

export interface CheckRequest extends Pick<CheckInput, "through" | "from" | "maxAgeMs" | "bitcoin" | "offline" | "onWait"> {
  // The log's files, oldest first.
  paths: readonly string[];
  // The ID someone was handed. Without it, the one kept beside the last file.
  id?: string | undefined;
  // The log's proof file, when it isn't beside the log.
  receipts?: string | undefined;
  // The reading key as 64 hex characters, or a file that `id --reading-key` printed.
  readingKey?: string | undefined;
  // Logs that this one goes on from, each with its proof file beside it. Files without one are
  // older files of the log that the next one belongs to.
  before?: readonly string[] | undefined;
  // Reads files of any size.
  noLimits?: boolean | undefined;
  // How much this check and those of the logs before this one may still compute.
  work?: Work | undefined;
  // What was read before of what was handed over.
  read?: Counted | undefined;
  // What --before names, read once.
  older?: (() => readonly OlderLog[]) | undefined;
  // Given the entries of the files as they were compared, in the order they were named.
  onRead?: ((all: Joined) => void) | undefined;
  // Another witness than Headless Oracle's, which only whoever checks can name.
  witness?: WitnessOptions | undefined;
  // The one to ask in any case. Only for what the log's owner does with their own log: they go
  // by the witness that its folder names.
  chosen?: WitnessChoice | undefined;
}

export interface FilesResult extends CheckResult {
  id: LogId;
  witness: KnownWitness;
  // The log's closing line, when it has a valid one.
  closing?: Closing | undefined;
}

// The witness to ask: Headless Oracle's, or the one that whoever checks names. What a log's
// own folder names is only told.
export function witnessNamed(o: WitnessOptions | undefined, own: WitnessChoice = HEADLESS_ORACLE): KnownWitness {
  const choice = chooseWitness(o);
  if (choice === undefined && (own.url !== HEADLESS_ORACLE.url || own.name !== HEADLESS_ORACLE.name)) {
    throw new WitnessLogError(EXIT.usage, `NOT CHECKED: this log's own folder names another witness than Headless Oracle's, ${quoted(own.name)} at ${quoted(own.url)}, and a check asks only one that you name. If you know its address and its key from elsewhere: --witness <url> --witness-key <key> --witness-name <name>, or ${URL_ENV}, ${KEY_ENV} and ${NAME_ENV}.`);
  }
  return new KnownWitness(choice ?? HEADLESS_ORACLE);
}

export const isPinned = (w: KnownWitness): boolean => w.isHeadlessOracle && HEADLESS_ORACLE.keys.some((k) => k.hex === w.key);
// The flags someone needs who checks with another witness than the pinned one.
export function flagsFor(w: KnownWitness): string {
  return isPinned(w) ? "" : ` --witness ${wordInCommand(w.url)} --witness-key ${w.key ?? "<its key>"} --witness-name ${wordInCommand(w.name)}${w.next === null ? "" : ` --witness-next-key ${w.next}`}`;
}

const witnessLine = (w: KnownWitness): string => `Witness: ${quoted(w.name)} at ${quoted(w.url)}, key ${w.key}.`;

// How long ago the newest receipt for a log ID came, without the log. It goes by that one
// receipt, so that a timer costs the witness one row however long the log is.
export async function checkSilence(q: { id: string; maxAgeMs: number; witness?: WitnessOptions | undefined; onWait?: CheckRequest["onWait"] }): Promise<FilesResult> {
  const id = parseLogId(q.id);
  const witness = witnessNamed(q.witness);
  const facts: Facts = { first: 1, entries: 0, coveredThrough: 0, notCovered: 0 };
  const found: Found[] = [];
  const notes: string[] = [];
  const list = await listOf(witness, id, q, true);
  if (list.trouble !== undefined) found.push(list.trouble);
  else {
    if (!witness.asked) found.push(keysUnasked(witness));
    await part({ facts, found }, async () => {
      const { all: [r], aside } = await sortOut({ id, witness }, list.rows.slice(-1));
      if (r !== undefined) {
        Object.assign(facts, { coveredThrough: countOf(r), lastSeen: r["received_at"]! });
        notes.push(`The newest receipt covers ${range(1, countOf(r))}. No log was given, so nothing was compared.`, ...changesOf(witness));
      }
      if (r === undefined && aside[0] !== undefined) found.push(not(EXIT.unreadable, `the newest receipt can't be used: ${whyNot(aside[0])}`));
      else {
        found.push(age(facts, q.maxAgeMs));
        if (found.at(-1)!.exit !== EXIT.unreadable) facts.quiet = found.at(-1)!.exit === EXIT.quiet;
      }
    });
  }
  if (!isPinned(witness)) notes.push(witnessLine(witness));
  return { ...finish({ facts, found, notes }), id, witness };
}

// A shell's agent.log* takes the proof file in too. It is no file of the log, and is used as what it is.
export function withoutProofFile<Q extends CheckRequest>(q: Q): Q {
  const beside = new Set(q.paths.map(proofFileFor));
  const isBeside = (p: string): boolean => beside.has(resolve(p));
  const proofs = new Set(q.paths.filter((p) => p.endsWith(".witness") && (isBeside(p) || idIn(p) !== undefined)));
  const [one] = proofs;
  if (one === undefined) return q;
  const paths = q.paths.filter((p) => !proofs.has(p));
  if (paths.length === 0) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: ${quoted(one)} is a log's proof file and not a log. Name the log's own files.`);
  const all = q.receipts === undefined ? [...proofs] : [q.receipts, ...proofs];
  if (new Set(all.map(realPath)).size > 1) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: ${all.map((p) => quoted(p)).join(" and ")} are proof files, and only one can be used. Leave out the ones that aren't this log's.`);
  return { ...q, paths, receipts: q.receipts ?? (isBeside(one) ? undefined : one) };
}

// Checks a log's files with what was handed over, or with what is kept beside them, and
// the logs that it goes on from when their files are given.
export async function checkFiles(given: CheckRequest): Promise<FilesResult> {
  // An owner's own log takes as long as it takes.
  const limits = given.noLimits !== true && given.chosen === undefined;
  return within(limits, async () => {
    const q = withoutProofFile(given);
    const real = new Set<string>();
    for (const p of q.paths) {
      if (real.has(realPath(p))) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: ${quoted(p)} was named twice. Name each of the log's files once, oldest first.`);
      real.add(realPath(p));
    }
    let logs: OlderLog[] | undefined;
    const older = (): OlderLog[] => (logs ??= logsIn(q.before ?? []));
    return checkOne({ ...q, older, work: new Work(limits ? MAX_WORK : Infinity, given.read) }, new Set(), true);
  });
}
// Entries put into a tree. A log of three million fits.
const MAX_WORK = 3_100_000;

const TOO_MUCH = "comparing all this with the receipts takes more work than a check does";
// Whether a check of this many entries stops there.
export const tooMuchFor = (entries: number): TooMuch | null => (entries > MAX_WORK ? new TooMuch(TOO_MUCH) : null);

// What there is beside the entries: the proof file, and without an ID given the log's own
// private folder, which a file handed over with the log may not stand in for.
interface Beside {
  id: LogId;
  read: string; // the proof file as it was read: when, and how long it was
  ev: Evidence | null;
  own: Identity | undefined;
  header: LogHeader | undefined;
  salts: SaltSource | null;
  erased: Map<number, Erased>;
  // What can't be used of it. The rest is.
  faults: Seen;
  // What reading it added to what the check has read.
  counted: Counts;
}

// Another answer: it was written to in between.
function stateOf(path: string): string {
  const st = attempt(() => statSync(path));
  // An erasure gives an older file its time back, and not this one.
  return `${st?.ino} ${st?.mtimeMs} ${st?.ctimeMs} ${st?.size}`;
}

// `home`: the file that the proof file lies beside.
function readBeside(q: CheckRequest, home: string, last?: Beside): Beside {
  const faults = blank();
  const read = stateOf(q.receipts ?? proofFileFor(home));
  const all = q.work!.read;
  if (last !== undefined && last.own === undefined && last.read === read) return last;
  if (last !== undefined) all.add(last.counted, -1);
  const before = { ...all };
  const fault = (exit: number, why: string): void => void faults.found.push(not(exit, why));
  const limits = q.noLimits !== true;
  const bad: WitnessLogError[] = [];
  const told = (e: WitnessLogError): void => void ((bad.length <= MAX_FAULTS || e instanceof TooMuch) && bad.push(e));
  const tried = <T>(work: () => T): T | null => {
    try {
      return work();
    } catch (e) {
      told(e as WitnessLogError);
      return null;
    }
  };
  let ev = tried(() => (q.receipts === undefined ? evidenceBeside(home, limits, told, all) : readEvidence(q.receipts, true, limits, told, all)));
  if (q.receipts !== undefined && ev?.receipts.length === 0 && bad.length === 0) fault(EXIT.usage, `${quoted(q.receipts)} holds no receipts.`);
  const dir = stateDirFor(home);
  const own = q.id === undefined && hasState(dir) ? loadIdentity(dir) : undefined;
  const logId = q.id ?? own?.logId ?? (ev?.header === undefined ? undefined : logIdOf(ev.header));
  if (logId === undefined) {
    if (bad[0] !== undefined) throw bad[0];
    throw new WitnessLogError(EXIT.usage, "NOT CHECKED: no log ID is known for this file. Give the ID you were handed: --id <log ID>, and put the log's proof file (<log>.witness) beside it. Don't witness this file to get past this: that would start a new record of whatever it says now.");
  }
  const id = parseLogId(logId);
  if (ev?.header !== undefined && logIdOf(ev.header) !== `${id.kid}/${id.sessionId}`) {
    if (q.receipts !== undefined) fault(EXIT.readingKey, `${quoted(q.receipts)} belongs to another log, ${logIdOf(ev.header)}. Ask the log's owner for the proof file of ${logId}.`);
    // Beside the log lies another log's: the one that the ID names was not handed over.
    ev = null;
    bad.length = 0;
  }
  let header = ev?.header ?? own?.header;
  let keys = ev?.keys ?? [];
  const erased = new Map(ev?.erased);
  if (q.readingKey !== undefined) {
    const k = tried(() => readKey(q.readingKey!, id, limits, header, told, all));
    header ??= k?.header;
    keys = keys.concat(k?.keys ?? []);
    for (const [n, e] of k?.erased ?? []) erased.set(n, e);
  }
  const salts = own !== undefined ? own.salts : keys.length > 0 || erased.size > 0 ? new SaltSource(keys, (e) => told(new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${e.message}. Ask the log's owner for the proof file again.`)), pause) : null;
  // One of each kind is enough to act on, first of all one that ended the reading.
  bad.sort((a, b) => Number(b instanceof TooMuch) - Number(a instanceof TooMuch));
  for (const exit of new Set(bad.map((e) => stopped(e).exit))) {
    const same = bad.map((e) => stopped(e)).filter((f) => f.exit === exit);
    faults.found.push({ ...same[0]!, more: same.length > 1 ? [`${same.length - 1} more of this kind.`] : [] });
  }
  if (faults.found.length > 0) faults.facts.incomplete = true;
  return { id, read, ev, own, header, erased: addTo(new Map(own?.erased), erased.values()), salts, faults, counted: all.since(before) };
}

// A program may be writing the log while it is checked. An entry is on disk before its
// receipt is asked for, and its key and its receipt are in the proof file a moment after.
const SETTLE_MS = 300;

async function checkOne(q: CheckRequest, visited: Set<string>, asked = false): Promise<FilesResult> {
  for (const p of q.paths) if (!existsSync(p)) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: there is no file ${quoted(p)}.`);
  const { home, newest } = newestOf(q);
  const dir = stateDirFor(home);
  const back = q.work!.mark();
  let beside = readBeside(q, home);
  const { id, read } = beside;
  const logId = `${id.kid}/${id.sessionId}`;
  visited.add(logId);
  const witness = q.chosen === undefined ? witnessNamed(q.witness, beside.own?.witness) : new KnownWitness(q.chosen);
  const before = new Set(beside.ev?.receipts.map((r) => r["signature"]));
  // The witness first, then the files: so nothing that was written in between reads as missing.
  const list = await listOf(witness, id, q);
  const listed = new Set(list.rows.map((r) => (r as WitnessReceipt | null)?.["signature"]));
  const limits = q.noLimits !== true && q.chosen === undefined;
  let runs: Run[];
  const states = (): string => [...q.paths, q.receipts ?? proofFileFor(home)].map(stateOf).join();
  for (let again = false; ; again = true) {
    const files: NamedFile[] = [];
    if (again) back(beside.counted);
    const was = states();
    for (const path of q.paths) files.push({ path, ...(await readGiven(path, false, limits, q.work!.read)) });
    beside = readBeside(q, home, beside);
    const { ev, own, salts, erased, faults } = beside;
    let conflict: unknown;
    try {
      conflict = witness.learnGiven(ev?.handovers ?? []);
    } catch (e) {
      conflict = e;
    }
    // Where the owner's own folder says that they begin. That can take long, and then the files are looked
    // at without it.
    const at = own === undefined ? undefined : attempt(() => readPlace(dir, own));
    const begins = at === undefined || q.paths.length > 1 ? undefined : at.start + 1;
    const noted = ev?.files.some((f) => f.first === begins) === true;
    let unread: WitnessLogError | undefined;
    const mine = own === undefined ? undefined : await halfOf(() => ownStarts(own, dir, home, files, at === undefined ? 0 : startsOf(at).length + Number(keptEntries(dir) > at.start), noted ? undefined : begins, { limits, all: q.work!.read })).catch((e: unknown) => {
      if (e instanceof TooMuch || e instanceof TooLong) unread = e;
      return undefined;
    });
    const starts = [...(ev?.files ?? []), ...(mine?.starts ?? [])];
    const startsAt = new Map<number, FileStart[]>();
    for (const x of starts) startsAt.get(x.first)?.push(x) ?? startsAt.set(x.first, [x]);
    // With more entries than a check reads, no difference can be named.
    const known = own === undefined || (q.noLimits !== true && keptEntries(dir) > MAX_ENTRIES) ? undefined : attempt(() => keptContents(dir));
    // What the notices in any of the files name.
    const elsewhere = function* (): Generator<Erased> {
      for (const f of files) yield* f.hashes.named(logId);
    };
    const sorted = new Map<boolean, Promise<Sorted>>();
    const allNoted = (first: number, { seams }: Joined): boolean => seams.every((s) => startsAt.has(first + s));
    let asGiven: Joined | undefined; // all of them, as they were given
    // `plain`: whatever whoever checks wants to look at.
    const against: Against = async (given, { plain = false, noAnchor = plain, apart, told = erased } = {}) => {
      const all = joined(given);
      if (given === files) asGiven = all;
      const paths = given.map((f) => f.path);
      const seams = new Set(all.seams);
      const isAt = (f: FileEntries, x: FileStart): boolean => (pause(64), beginsAt(givenOf({ erased }, f.hashes, false, salts!, logId), x) !== false);
      const whole = salts !== null && [...startsAt.keys()].every((n) => seams.has(n - 1)) && namedOrder(paths, newest)?.join("\0") === paths.join("\0") &&
        attempt(() => all.seams.every((s, i) => given[i + 1]!.hashes.length > 0 && startsAt.get(s + 1)?.some((x) => isAt(given[i + 1]!, x)) === true) && copiesAmong(given.map((f) => f.hashes)).size === 0) === true;
      const seen = await compared({
        ...q, ...(plain ? { from: undefined, through: undefined } : {}), noAnchor, id, witness, salts, erased: told, apart, begins, missing: mine?.missing, sorted,
        entries: all.hashes, seams: all.seams, names: given.map((f) => basename(f.path)), unfinished: all.unfinished, sure: all.sure, cut: all.fault, proofFile: basename(q.receipts ?? proofFileFor(home)), files: starts, whole,
        // One that came after the witness was asked can't be in its list.
        ...(ev === null ? {} : { kept: ev.receipts.filter((r) => q.offline === true || before.has(r["signature"]) || listed.has(r["signature"])), proofs: ev.proofs, statements: ev.statements }),
        ...(known === undefined ? {} : { known }),
        ...(given.length === files.length ? {} : { elsewhere }),
      }, list);
      return { all, seen, whole };
    };
    const broken = files.findIndex((f) => f.fault !== undefined);
    // Newer files that nothing contradicts stand as they should when each begins where one is noted to.
    const right = ({ at }: Place, all: Joined): boolean => at.first === 1 || unreached({ hashes: all.hashes, seams: all.seams }, at) === undefined || allNoted(at.first, all);
    const laid = function* (some: readonly NamedFile[], { all, seen: { place, signed } }: Run): Generator<Laid> {
      if (place == null || signed === undefined || salts === null || (!place.changed && right(place, all))) return;
      // Which of them can begin the log without a receipt that shows it.
      const oldest = namedOrder(some.map((f) => f.path), newest)?.[0];
      const ways = (told: ReadonlyMap<number, Erased>): Iterable<Laid> => layOut(some, starts, signed, q.through ?? Infinity, q.work!, (f) => {
        const tail = withoutCr(f.unfinished);
        const longer = f.hashes.slice(0);
        if (tail.length > 0) longer.take([tail]);
        return { ...givenOf({ erased: told }, longer, tail.length > 0, salts, logId), oldest: oldest === undefined ? place.changed : f.path === oldest };
      });
      yield* ways(erased);
      // A notice in any of the files counts for all of them, once it is known to stand behind what it names.
      const others = addTo(new Map(erased), elsewhere());
      if (others.size === erased.size) return;
      for (const l of ways(others)) {
        const told = new Map(erased);
        for (const { files: part, at } of l.parts) {
          let n = at.first;
          for (const f of part) {
            addTo(told, f.hashes.notices(n, logId).filter((e) => e.by > e.entry));
            n += f.hashes.length;
          }
        }
        yield { ...l, told };
      }
    };
    // The files that belong together, and each by itself when the receipts don't fit them so.
    const judged = async (some: readonly NamedFile[], how?: How): Promise<Run[]> => {
      const run = await against(some, how);
      // What was found by then stays when the time is up. But in another order, or by themselves, the files
      // can still fit, unless they are all of the log's in their order.
      const outOfTime = (): Run[] => {
        if (some.length > 1 && !run.whole) unsettle(run, tooLong());
        run.seen.facts.incomplete = true;
        run.seen.found.push(stopped(tooLong()));
        return [run];
      };
      // Whether something was changed, or a file is only missing, is then more than can be told.
      const unsure = (): boolean => {
        look();
        if (!q.work!.over) return false;
        unsettle(run, isLate() ? tooLong() : new TooMuch(TOO_MUCH));
        return true;
      };
      try {
        const ways = laid(some, run)[Symbol.iterator]();
        let l = ways.next().value as Laid | undefined;
        if (unsure()) return [run];
        const other = broken < 0 && some.length > 1 ? await otherOrder(some, newest, run, against, l?.order) : undefined;
        look();
        if (other !== undefined) return [other];
        while (l !== undefined) {
          const pieces = await apart(some, l, run, against);
          look();
          if (pieces !== undefined && !q.work!.over) return pieces;
          l = ways.next().value as Laid | undefined;
          if (unsure()) break;
        }
        return [run];
      } catch (e) {
        if (e instanceof TooLong) return outOfTime();
        throw e;
      }
    };
    runs = broken >= 0 && broken < files.length - 1 ? await aroundBroken(files, judged, q.through) : await judged(files);
    // Nor whether the files begin where the owner's own folder could have said.
    if (unread !== undefined) for (const run of runs) if (!run.whole && run.seen.place?.likeTheLog !== true) unsettle(run, unread);
    const { seen } = runs[0]!;
    // A proof file that can't be read is why there are no receipts to check with.
    if (q.offline === true && faults.found.length > 0) seen.found = seen.found.filter((f) => f.exit !== EXIT.usage || (seen.facts.receipts ?? 0) > 0);
    seen.found.unshift(...faults.found);
    if (conflict !== null) seen.found.push(stopped(conflict));
    if (conflict !== null || faults.found.length > 0) seen.facts.incomplete = true;
    // An erasure that is under way at this moment may have written over a part of an entry, and it
    // takes the keys after the content. A packed file is written anew.
    const erasing = beside.read !== read || beside.erased.size > 0 || (attempt(() => runs[0]!.all.hashes.notices(1, logId).length) ?? 0) > 0;
    const moving = seen.found.some((f) => (f.exit === EXIT.changed && (erasing || states() !== was)) || (q.offline !== true && ((f.exit === EXIT.shorter && seen.facts.witnessed! > seen.facts.entries) || (f.exit === EXIT.readingKey && salts !== null))));
    if (asked) q.onRead?.(asGiven ?? joined(files));
    if (again || !(moving || files.some((f) => f.fault instanceof Broken))) break;
    await new Promise((r) => setTimeout(r, SETTLE_MS));
    if (states() === was) break;
  }
  const { own, header } = beside;
  const [{ all, seen }] = runs as [Run];
  const { facts, found, notes } = seen;
  if (own !== undefined) {
    await part(seen, () => {
      const begun = readErasing(dir, logId);
      const odd = (facts.erased ?? []).map((e) => e.entry).filter((n) => !own.erased.has(n) && !begun.has(n));
      if (odd.length > 0) notes.push(`This log's own folder, ${quoted(relative(process.cwd(), dir) || dir)}, knows nothing of erasing ${spans(odd, true)}. If you didn't do it on another machine, somebody else has this log's key.`);
    });
    await part(seen, () => {
      const warning = facts.batches === undefined ? batchWarning(dir) : null;
      if (warning !== null) facts.batches = warning.text;
      if (warning?.twoHistories === true) found.push(not(EXIT.unreadable, warning.text));
      else if (warning !== null) notes.push(warning.text);
    });
  }
  let closing: Closing | undefined;
  if (header !== undefined) for (const run of runs) if (run.unsettled !== true && run.seen.place != null && run.seen.place.doubt === undefined) closing = (await part(seen, () => closingOf(run, header, q.through ?? Infinity, seen))) ?? closing;
  await part(seen, () => goOnFrom(q, id, witness, all.first, own, visited, seen));
  if (asked) {
    for (const b of q.older!()) {
      if (b.fault !== undefined) found.push(stopped(b.fault));
      else if (b.logId === logId || !visited.has(b.logId!)) found.push(...(await notBefore(q, b, logId, facts)));
    }
  }
  if (!isPinned(witness)) notes.push(witnessLine(witness));
  return { ...finish(seen), id, witness, closing };
}

type NamedFile = FileEntries & { path: string };
// Files that were read as one, and what that gave.
interface Run {
  all: Joined;
  seen: Seen;
  whole: boolean; // as in partial.ts
  unsettled?: boolean; // that something was changed, or is missing, isn't certain
}
// A finding that more looking could have taken back is no accusation. It is named all the same.
function unsettle(run: Run, why: WitnessLogError): void {
  const { seen } = run;
  run.unsettled = true;
  seen.facts.incomplete = true;
  seen.found = seen.found.map((f) => (f.exit === EXIT.changed || f.exit === EXIT.shorter ? { ...stopped(why), more: [`As far as it was compared: ${f.first}`] } : f));
}
type How = { plain?: boolean; noAnchor?: boolean; apart?: CheckInput["apart"]; told?: ReadonlyMap<number, Erased> | undefined };
type Against = (given: readonly NamedFile[], how?: How) => Promise<Run>;

// Where each file belongs by itself.
interface Laid {
  order: string[];
  // Those that follow each other without a gap, and where the first of them begins.
  parts: { files: NamedFile[]; at: Start }[];
  // Files that hold no more than another one begins with.
  copies: { path: string; of: string }[];
  // The erased entries, when notices in other files than their own name some of them.
  told?: ReadonlyMap<number, Erased>;
}

function* layOut(files: readonly NamedFile[], starts: readonly FileStart[], signed: Signed, through: number, work: Work, givenBy: (f: NamedFile) => Given): Generator<Laid> {
  const all = files.filter((f) => f.hashes.length > 0 || f.unfinished.length > 0).map((file) => ({ file, given: givenBy(file) }));
  if (all.length < 2) return;
  const laid = (some: typeof all, copies: Laid["copies"], eachAtOne = false): Laid[] => {
    const at = lay(some.map((x) => x.given), starts, signed, through, work, eachAtOne);
    return at === undefined ? [] : [arranged(files, some.map((x, i) => ({ ...x, ...at[i]! })), copies)];
  };
  const whole = laid(all, []);
  yield* whole;
  if (whole.length > 0) yield* laid(all, [], true);
  // The newest file, copied before it was rotated, beside what it became.
  const copies = copiesAmong(all.map((x) => x.given.hashes));
  if (copies.size > 0) yield* laid(all.filter((_, i) => !copies.has(i)), [...copies].map(([i, of]) => ({ path: all[i]!.file.path, of: all[of]!.file.path })).sort((a, b) => (a.path < b.path ? -1 : 1)));
}

// Those that hold no more than what another one begins with, each with that one. Sorted by what they
// say, such a one stands right before one that goes on from it.
function copiesAmong(some: readonly HashList[]): Map<number, number> {
  const order = [...some.keys()].sort((a, b) => (pause(8), some[a]!.bytes.compare(some[b]!.bytes) || b - a));
  const out = new Map<number, number>();
  for (let i = order.length - 2; i >= 0; i--) {
    pause(8);
    const [one, next] = [order[i]!, order[i + 1]!];
    if (some[one]!.sameUpTo(some[next]!) === some[one]!.length) out.set(one, out.get(next) ?? next);
  }
  return out;
}

function arranged(files: readonly NamedFile[], some: readonly { file: NamedFile; given: Given; at: Start; full: boolean }[], copies: Laid["copies"]): Laid {
  const sorted = [...some].sort((a, b) => a.at.first - b.at.first);
  const parts: Laid["parts"] = [];
  let next = NaN;
  for (const x of sorted) {
    const file = x.full ? { ...x.file, ...ended(x.file) } : x.file;
    if (x.at.first === next) parts.at(-1)!.files.push(file);
    else parts.push({ files: [file], at: x.at });
    next = x.at.first + x.given.hashes.length;
  }
  const order = new Set(sorted.map((x) => x.file.path));
  const copied = new Set(copies.map((c) => c.path));
  return { order: [...order, ...files.map((f) => f.path).filter((p) => !order.has(p) && !copied.has(p))], parts, copies };
}

const OUT_OF_PLACE = "NOT CHECKED: the files don't fit as they were given, and each by itself does.";

// The answer when each file fits by itself, and together they don't as they were given: some are
// missing between them, or they were named in another order, or one was given twice. `given`: what
// the receipts say of them as they were given.
async function apart(files: readonly NamedFile[], { order, parts, copies, told }: Laid, given: Run, against: Against): Promise<Run[] | undefined> {
  const ordered = new Set(order);
  const unlike = files.map((f) => f.path).filter((p) => ordered.has(p)).join("\0") !== order.join("\0");
  if (given.whole || (given.seen.place?.changed === false && parts.length === 1 && !unlike)) return undefined;
  const runs: Run[] = [];
  for (const { files: some, at } of parts) {
    const run = await against(some, { noAnchor: true, apart: { at }, told });
    if (run.seen.place?.changed !== false) return undefined;
    runs.push(run);
  }
  const { found, notes, facts, place } = given.seen;
  const spots = runs.map(({ seen: { facts: f } }) => f);
  const top = facts.witnessed!;
  const gone: string[] = [];
  let next = 1;
  for (const f of [...spots, { first: top + 1, entries: top }]) {
    if (f.first > next) gone.push(range(next, f.first - 1));
    next = f.entries + 1;
  }
  const fine = spots.filter((f) => f.coveredThrough >= f.first).map((f) => range(f.first, f.coveredThrough));
  const and = (x: readonly string[]): string => (x.length < 2 ? x.join("") : x.length > 12 ? `${x.slice(0, 12).join(", ")} and ${x.length - 12} more ranges` : `${x.slice(0, -1).join(", ")} and ${x.at(-1)!}`);
  const up = (x: string): string => x[0]!.toUpperCase() + x.slice(1);
  const wrong = changedIn(place!.at, Infinity) ?? (place!.doubt === undefined ? undefined : changedIn(place!.doubt, Infinity));
  const so = `${fine.length === 0 ? "" : ` ${up(and(fine))} ${fine.length === 1 && !fine[0]!.startsWith("entries") ? "is" : "are"} unchanged.`}${spots.some((f) => f.coveredThrough < f.entries) ? " What else is here can't be compared: no receipt is for just that." : ""}`;
  const all = wrong === undefined && gone.length === 0 ? "" : ` If ${gone.length > 0 ? "these are all of the log's files" : "they were given as they should be"}, something in ${wrong ?? "them was changed, and the owner has to explain it"}.`;
  const rename = ` ${inOrder(order)}`;
  const more = copies.map((c) => `${quoted(basename(c.path))} holds nothing but what ${quoted(basename(c.of))} begins with. It looks like an older copy of the same file: leave it out.`);
  const first: Found = gone.length > 0
    ? { exit: EXIT.shorter, verdict: "SHORTER", first: `SHORTER: ${and(gone)} of the log ${gone.length === 1 && !gone[0]!.startsWith("entries") ? "isn't" : "aren't"} in the files you gave, by what the proof file says of where each begins.${so}${all}`, more: ["Ask for the files that are missing, and check all of them together, oldest first.", ...more] }
    : not(EXIT.unreadable, `${OUT_OF_PLACE.slice("NOT CHECKED: ".length)}${so}${copies.length > 0 ? ` ${more.join(" ")}` : ""}${all}${unlike ? rename : ""}`);
  const main = runs[0]!;
  // Whether something was erased without a word can only be told from the last files.
  const said = new Set(found.map((f) => f.first));
  const others = runs.flatMap((r) => r.seen.found.filter((f) => (f.exit === EXIT.changed && r === runs.at(-1)) || f.exit === EXIT.erased || (f.exit === EXIT.unreadable && !said.has(f.first)) || f.first.startsWith(`${BUT}NOT ERASED`)));
  const erased = runs.flatMap((r) => r.seen.facts.erased ?? []);
  main.seen = {
    facts: { ...main.seen.facts, ...(erased.length > 0 ? { erased } : {}), uncertain: true },
    place: main.seen.place,
    found: [first, ...(unlike && gone.length > 0 ? [not(EXIT.usage, `the files weren't named in the log's order.${rename}`)] : []), ...found.filter((f) => f.exit !== EXIT.changed && f.exit !== EXIT.shorter), ...others],
    notes: [...notes.filter((n) => !ERASED_NOTE.test(n)), ...runs.flatMap((r) => r.seen.notes.filter((n) => ERASED_NOTE.test(n)))],
  };
  return runs;
}

const hasEvidence = (log: string): boolean => existsSync(proofFileFor(log)) || hasState(stateDirFor(log));
const idIn = (proofFile: string): string | undefined => attempt(() => proofFileLogId(proofFile));
const idBeside = (log: string): string | undefined => idIn(proofFileFor(log));

// `home`: the file that the proof file lies beside, or the last one. `newest`: the path of the
// log's newest file by the proof file's own name, when that tells it. That file needn't be given.
function newestOf(q: CheckRequest): { home: string; newest?: string } {
  const log = q.paths.at(-1)!;
  if (q.receipts === undefined) {
    const home = hasEvidence(log) ? log : q.paths.find((p) => hasEvidence(p) && (q.id === undefined || idBeside(p) === q.id));
    return home === undefined ? { home: log } : { home, newest: home };
  }
  const home = q.paths.find((p) => proofFileFor(p) === resolve(q.receipts!)) ?? q.paths.find((p) => `${basename(p)}.witness` === basename(q.receipts!));
  return { home: home ?? log, ...(home !== undefined ? { newest: home } : q.receipts.endsWith(".witness") ? { newest: q.receipts.slice(0, -".witness".length) } : {}) };
}

// Where the files given begin, by the owner's own record: at the place of the log's newest file, `begins`, or
// where they do when the log was rotated since anything was recorded. And whether one of the files on record,
// of which there are `known`, is missing among them.
async function ownStarts(own: Identity, dir: string, log: string, files: readonly NamedFile[], known: number, begins: number | undefined, how: { limits: boolean; all: Counted }): Promise<{ starts: FileStart[]; missing: boolean }> {
  const moved = await missingOf(log, files, how);
  const missing = moved !== undefined || known > files.filter((f) => f.hashes.length > 0 || f.unfinished.length > 0).length;
  if (moved?.rest !== undefined) return { starts: startAt(own, dir, moved.from, moved.rest), missing };
  if (begins === undefined || begins < 2) return { starts: [], missing };
  const kept = keptEntries(dir);
  const first = kept >= begins ? keptContents(dir, begins - 1, begins) : kept === begins - 1 ? files[0]!.hashes.slice(0, 1) : new HashList();
  return { starts: first.length === 0 ? [] : startAt(own, dir, begins - 1, first), missing };
}

const NEVER = Buffer.alloc(HASH);

// A file that begins after the first `kept` entries on record and these, the last of which is its first.
function startAt(own: Identity, dir: string, kept: number, rest: HashList): FileStart[] {
  const tree = new PartialTree(0, []);
  const first = kept + rest.length;
  let [part, from] = [rest, kept];
  for (const salt of own.salts.walk(1, first)) {
    pause(4);
    if (tree.size < kept && tree.size % 4096 === 0) [part, from] = [keptContents(dir, tree.size, Math.min(kept, tree.size + 4096)), tree.size];
    else if (tree.size === kept) [part, from] = [rest, kept];
    const hash = part.at(tree.size - from);
    if (hash.equals(NEVER)) return []; // a hole: nothing was ever recorded there
    const isErased = own.erased.has(tree.size + 1); // its leaf is what is kept of it
    if (salt === null && !isErased) return [];
    const leaf = isErased ? hash : sealedLeaf(salt!, hash);
    if (tree.size === first - 1) return [{ first, before: tree.before, firstLeaf: leaf, own: true }];
    tree.add(leaf);
  }
  return [];
}

// What the owner's own folder says, when it can be read. What is wrong with it is said elsewhere.
function attempt<T>(work: () => T): T | undefined {
  try {
    return work();
  } catch {
    return undefined;
  }
}

// Files of which some can't be read to their end. Those up to the first of these are compared as
// usual. What comes after such a file, up to the next, is compared by itself, and counts against
// the log only when a receipt shows where it belongs.
async function aroundBroken(files: readonly NamedFile[], judged: (some: readonly NamedFile[], how?: How) => Promise<Run[]>, through = Infinity): Promise<Run[]> {
  const runs: Run[] = [];
  for (let from = 0; from < files.length; ) {
    const end = files.findIndex((f, i) => i >= from && f.fault !== undefined);
    const some = files.slice(from, end < 0 ? files.length : end + 1);
    from += some.length;
    const [main] = runs;
    if (main === undefined) {
      runs.push(...(await judged(some)));
      continue;
    }
    // Only one part can be the log's beginning.
    const [run, ...others] = (await judged(some, { noAnchor: true, apart: { fromOne: !(main.seen.place?.at.first === 1 && main.seen.place.likeTheLog) } })) as [Run, ...Run[]];
    const { seen } = main;
    const { place, facts, found } = run.seen;
    if (run.all.fault !== undefined) seen.found.push(stopped(run.all.fault));
    const names = some.map((f) => quoted(basename(f.path))).join(", ");
    if (facts.erased !== undefined) seen.facts.erased = [...(seen.facts.erased ?? []), ...facts.erased];
    if (place == null) {
      if (run.all.hashes.length > 0) seen.notes.push(`Nothing shows where the entries of ${names} belong, so they were not compared.`);
    } else {
      runs.push(run, ...others);
      const changed = found.filter((f) => f.exit === EXIT.changed);
      if (facts.uncertain === true || place.told !== undefined) seen.found.push(...found.filter((f) => f.exit === EXIT.shorter || f.exit === EXIT.usage || f.first.startsWith(OUT_OF_PLACE)).map((f) => ({ ...f, first: f.first.replace(/^(SHORTER|NOT CHECKED):/, `$1, in ${names}:`) })));
      seen.found.push(...changed.map((f) => ({ ...f, first: f.first.replace(/^CHANGED:/, `CHANGED, in ${names}:`) })));
      const last = reaches(place.at, through);
      if (!place.changed && place.told === undefined) seen.notes.push(last >= place.at.first ? `In ${names}: ${range(place.at.first, last)} ${place.at.first === last ? "is" : "are"} what the witness saw.` : `Nothing in ${names} was compared: no receipt reaches it.`);
    }
    if (facts.erased !== undefined) addAll(seen.notes, run.seen.notes.filter((n) => ERASED_NOTE.test(n)));
  }
  return runs;
}
const ERASED_NOTE = /^(ERASED with|ANNOUNCED AS ERASED|Entr\S+ [\d ,to]+ erased)/;

// Files in another order than the log's read as if somebody had changed it. Another order is the
// answer only when nothing contradicts it, looked at without any wish of whoever checks, and
// either receipts reach into every file, or it is the one that the files' names say and the order
// given isn't. A file that was changed could pass for one that comes later: that is told, and
// the answer for the order given stands.
async function otherOrder(files: readonly NamedFile[], newest: string | undefined, given: Run, against: Against, noted: readonly string[] = []): Promise<Run | undefined> {
  const { found, place } = given.seen;
  if (place == null) return undefined;
  const paths = files.map((f) => f.path);
  const same = (a: readonly string[], b: readonly string[]): boolean => a.join("\0") === b.join("\0");
  const home = newest !== undefined && paths.includes(newest) ? newest : undefined;
  const last = home ?? paths.at(-1)!;
  const others = paths.filter((p) => p !== last);
  const named = namedOrder(paths, newest);
  const byPath = new Map(files.map((f) => [f.path, f]));
  const inThe = (order: readonly string[], how?: How): Promise<Run> => against(order.map((p) => byPath.get(p)!), how);
  // What counts of the right order beside the word that it is the right one: that something is missing
  // in it, erased, or was taken out without a word. The part that was asked for is one of the order given.
  const wrongOrder = (run: Run, order: readonly string[], why = "NOT CHECKED: the files look to be in the wrong order: in another order the entries fit the witness's receipts."): Run => {
    const { facts, found, notes, place, signed } = run.seen;
    const counts = found.filter((f) => ([EXIT.changed, EXIT.shorter, EXIT.erased] as number[]).includes(f.exit));
    return { ...run, seen: { facts, place, ...(signed === undefined ? {} : { signed }), found: [{ exit: EXIT.usage, verdict: "NOT CHECKED", first: `${why} ${inOrder(order)}` }, ...counts], notes: notes.filter((n) => ERASED_NOTE.test(n)) } };
  };
  if (!found.some((f) => ([EXIT.readingKey, EXIT.shorter, EXIT.changed] as number[]).includes(f.exit))) {
    // The entries fit, but what the receipts don't reach is a file that isn't the newest.
    if (home === undefined || home === paths.at(-1) || unreached({ hashes: given.all.hashes, seams: given.all.seams }, place.at) === undefined) return undefined;
    const order = named ?? [...others, home];
    const run = await inThe(order, { plain: true });
    const fits = run.seen.place != null && !run.seen.place.changed && run.seen.place.doubt === undefined;
    const first = `NOT CHECKED: ${quoted(basename(home))} is the log's newest file, by the name of its proof file, and it wasn't named last.`;
    return fits ? wrongOrder(run, order, first) : { ...given, seen: { ...given.seen, found: [{ exit: EXIT.usage, verdict: "NOT CHECKED", first: `${first} Name the files oldest first.` }], notes: [] } };
  }
  const orders = [noted, ...(named === null ? [] : [named]), ...(noted.length === paths.length ? [] : [[...others, last], [...others].reverse().concat(last), [...paths].reverse()])].filter((o) => o.length === paths.length);
  const kept = (p: Place): number => reaches(p.at) - p.at.first + 1;
  let could: readonly string[] | undefined;
  let known: Run | undefined;
  for (const order of new Map(orders.map((o) => [o.join("\0"), o])).values()) {
    if (same(order, paths)) continue;
    const run = await inThe(order, { plain: true });
    const { place: to, facts } = run.seen;
    if (run.whole && to?.changed === true && facts.incomplete !== true) known = run;
    if (to == null || to.changed || kept(to) <= 0 || facts.incomplete === true) continue;
    // No better than the order given.
    if (!place.changed && place.doubt === undefined && kept(to) <= kept(place)) continue;
    const all = to.doubt === undefined && run.all.seams.every((s, i) => reaches(to.at) >= to.at.first + s || (i === run.all.seams.length - 1 && order.at(-1) === home));
    if ((all && (home === undefined || order.at(-1) === home)) || (named !== null && same(order, named))) return wrongOrder(run, order);
    could ??= order;
  }
  if (known !== undefined) return wrongOrder(known, named!, "NOT CHECKED: by their names, and by where the proof file says that each begins, the files are in the wrong order.");
  const changed = found.findIndex((f) => f.exit === EXIT.changed);
  if (changed < 0) return undefined;
  const more = could !== undefined ? [`In the order ${could.map((p) => quoted(p)).join(", ")} no receipt contradicts them, but that alone isn't an answer: a file that was changed can pass for one that comes later.`]
    : named === null ? ["The same shows when the files were named in another order than oldest first."] : [];
  found[changed] = { ...found[changed]!, more: [...more, ...(found[changed]!.more ?? [])] };
  return undefined;
}

// Oldest first, as far as their names tell.
function namedOrder(paths: readonly string[], newest: string | undefined): string[] | null {
  if (newest === undefined) return null;
  const home = paths.includes(newest) ? [newest] : [];
  return byName(newest, paths.filter((p) => p !== home[0]))?.concat(home) ?? null;
}

// The files in the order that they should be named in. A name that can't stand in a command is told.
function inOrder(order: readonly string[]): string {
  const odd = order.filter((p) => !plainName(p)).map((p) => quoted(basename(p)));
  return odd.length > 0
    ? `Name them oldest first. A shell could take ${odd.length === 1 ? "one name" : "some names"} for more than a name, so rename ${odd.join(", ")} and check again: the order is then told.`
    : `Name them oldest first, so: ${order.map(inCommand).join(" ")}`;
}

// The log's own closing line (spec section 7), and entries after it: up to the last one that
// is looked at, and up to one of a kind that this version doesn't know.
function closingOf({ all: { hashes, closing: lines, seams }, seen: { place } }: Run, header: LogHeader, through: number, { found, notes }: Seen): Closing | undefined {
  const logId = logIdOf(header);
  const { first } = place!.at;
  const most = Math.min(through, (hashes.later(first, logId) ?? Infinity) - 1);
  const upTo = Math.min(first - 1 + hashes.length, most);
  let closing: Closing | undefined;
  for (const c of lines) {
    pause(16);
    const n = first + c.at;
    const successor = closing === undefined && n <= most ? readSuccessor(c.entry, n, header) : null;
    if (successor !== null) closing = { entry: n, successor, recovery: header.recovery_key_sha256 !== "", after: 0 };
  }
  if (closing === undefined) return undefined;
  const { entry, successor, recovery } = closing;
  // An erasure is announced in a closed log too, and that is no going on.
  closing.notices = new Set(hashes.notices(first, logId).map((n) => n.by).filter((by) => by > entry && by <= upTo)).size;
  closing.after = Math.max(0, upTo - entry - closing.notices);
  if (closing.after > 0) found.push({ exit: EXIT.changed, verdict: "CHANGED", first: `CHANGED: this log went on after it was closed: ${s(closing.after, "entry", "entries")} after its closing entry ${entry}.`, more: entry < first + (seams.at(-1) ?? 0) ? ["The same shows when the files were named in another order than oldest first."] : [] });
  notes.push(`Closed with entry ${entry}: whoever holds this log's ${recovery ? "recovery " : ""}key says that it goes on in ${successor}. ${recovery ? "" : "Whoever had a copy of that key could have written this. "}Check that log too, with this one as --before.`);
  return closing;
}

// What entry 1 says of a log before this one, and that log's own check, which counts in full.
async function goOnFrom(q: CheckRequest, id: LogId, witness: KnownWitness, opening: Buffer | undefined, own: Identity | undefined, visited: Set<string>, seen: Seen): Promise<void> {
  const { facts, found, notes } = seen;
  const one = facts.first === 1 ? opening : undefined;
  const p = one === undefined ? null : readPredecessor(one);
  if (p === null) return;
  facts.predecessor = { log_id: p.logId, confirmed: false };
  if (p.logId === `${id.kid}/${id.sessionId}`) {
    found.push(not(EXIT.unreadable, `entry 1 says that these files go on from ${p.logId}, and that is the ID they were checked under. They are another log's files: check them under its own ID.`));
    return;
  }
  if (visited.has(p.logId)) {
    found.push(not(EXIT.unreadable, `entry 1 names ${p.logId}, which was looked at already: these logs name each other in a circle, and at least one of the claims is false.`));
    return;
  }
  const mine = own?.before === undefined ? [] : [resolve(dirname(q.paths.at(-1)!), own.before)];
  // What is wrong with the files that --before names is said once, by checkOne.
  const older = [...q.older!(), ...logsIn(mine.filter((f) => existsSync(f) && existsSync(proofFileFor(f))))].filter((l) => l.fault === undefined);
  const paths = older.find((l) => l.logId === p.logId)?.paths;
  const oldId = parseLogId(p.logId);
  const old = paths === undefined || visited.size >= MAX_LOGS ? undefined : await part(seen, () => checkOne({ paths, id: p.logId, witness: q.witness, chosen: q.chosen, offline: q.offline, older: q.older, noLimits: q.noLimits, work: q.work, onWait: q.onWait }, visited), `${BEFORE}${quoted(basename(paths.at(-1)!))}`);
  const list: Listed = old !== undefined ? { rows: old.used ?? [] } : await listOf(witness, oldId, q);
  const receipts = list.trouble !== undefined ? [] : judgeReceipts(witness.history, list.rows.filter((r) => receiptFault(r, oldId, witness) === null) as WitnessReceipt[]).good;
  // Then its receipts may not all have been looked at.
  if (old !== undefined && isLate()) found.push(stopped(tooLong()));
  else if (list.trouble !== undefined) found.push({ ...list.trouble, more: [`Entry 1 says that this log goes on from ${p.logId}, and nothing is known of that one.`] });
  else if (receipts.length === 0 && (q.offline === true || old?.exit === EXIT.unreachable)) found.push(notConfirmed(`Entry 1 says that this log goes on from ${p.logId} after its entry ${p.entries}. The witness was not asked about that log.`));
  else {
    const link = checkLink(`${id.kid}/${id.sessionId}`, p, receipts, old === undefined ? undefined : (old.closing ?? null));
    facts.predecessor.confirmed = link.confirmed;
    if (link.confirmed) notes.push(link.text);
    else found.push(link.disproved ? not(EXIT.unreadable, `A FALSE CLAIM. ${link.text}`) : notConfirmed(link.text));
  }
  if (old === undefined) {
    if (paths === undefined || visited.size >= MAX_LOGS) notes.push("The entries of the log before this one were not compared. With that log and its proof file: --before <that log>.");
    return;
  }
  Object.assign(facts.predecessor, { exit: old.exit, verdict: old.verdict });
  const [first = "", ...more] = old.text.split("\n");
  // When it is about a log further back, that one is named and not the ones in between.
  const further = first.startsWith(`${old.verdict}, in ${BEFORE}`) ? first.slice(`${old.verdict}, in ${BEFORE}`.length) : first.startsWith(`${old.verdict}, in ${FURTHER}`) ? first.slice(`${old.verdict}, in ${FURTHER}`.length) : null;
  const where = further !== null ? `${FURTHER}${further}` : `${BEFORE}${quoted(basename(paths!.at(-1)!))}: ${first.slice(old.verdict.length).replace(/^( to the end:|:|, but)? */, "")}`;
  found.push({ exit: old.exit, verdict: old.verdict, first: `${old.verdict}, in ${where}`, more: more.map((l) => `  ${l}`) });
}

const BEFORE = "the log before this one, ";
const FURTHER = "a log further back, ";

export interface OlderLog {
  paths: string[];
  logId?: string;
  // Why it can't be told which log these are. It is about these files, and no others.
  fault?: WitnessLogError;
}

// The logs that these files make up, each named by the proof file beside its last one. A file
// without one is an older file of the next, when its name says so.
function logsIn(files: readonly string[]): OlderLog[] {
  const out: OlderLog[] = [];
  let paths: string[] = [];
  const wrong = (some: string[], why: string): void => void out.push({ paths: some, fault: new WitnessLogError(EXIT.usage, `NOT CHECKED: ${why}`) });
  const alone = (f: string): void => wrong([f], `there is no proof file beside ${quoted(f)}, which --before names, so nothing says which log it is. Put ${quoted(`${basename(f)}.witness`)} beside it. An older file of a log goes before the newer ones, and has the name that rotation gave it.`);
  for (const f of files) {
    if (!existsSync(f)) {
      wrong([f], `there is no file ${quoted(f)}, which --before names.`);
      continue;
    }
    let logId: string | undefined;
    try {
      logId = proofFileLogId(proofFileFor(f));
    } catch (e) {
      out.push({ paths: [f], fault: e instanceof WitnessLogError ? e : new WitnessLogError(EXIT.usage, errorText(e)) });
      continue;
    }
    if (logId === undefined) {
      paths.push(f);
      continue;
    }
    const ours = paths.filter((p) => hasOlderName(f, basename(p)));
    for (const p of paths) if (!ours.includes(p)) alone(p);
    paths = [];
    const same = out.find((l) => l.logId === logId);
    if (same !== undefined) wrong([f], `--before names two files of one log with a proof file beside each, ${quoted(same.paths.at(-1)!)} and ${quoted(f)}. Give one of them.`);
    else out.push({ paths: [...ours, f], logId });
  }
  paths.forEach(alone);
  return out;
}

// An older log that whoever checked named, and that this one doesn't go on from. That is said, and
// what is wrong with that log counts as if it were alone.
async function notBefore(q: CheckRequest, { paths, logId }: OlderLog, mine: string, facts: Facts): Promise<Found[]> {
  const name = quoted(basename(paths.at(-1)!));
  if (logId === mine) return [not(EXIT.unreadable, `${name}, which --before names, is a file of this very log. Name it with the log's other files, oldest first.`)];
  const why = facts.first > 1 ? "Entry 1 of this log, which would name the log before it, isn't in the files you gave" : facts.predecessor === undefined ? "Entry 1 of this log names no log before it" : `The logs before this one, as far as they name each other, are others`;
  const alone = blank();
  const r = await part(alone, () => checkOne({ paths, id: logId, witness: q.witness, chosen: q.chosen, offline: q.offline, older: () => [], noLimits: q.noLimits, work: q.work, onWait: q.onWait }, new Set()));
  const [first = "", ...more] = (r?.text ?? alone.found[0]!.first).split("\n");
  const found = [not(EXIT.unreadable, `${name}, which --before names, is the log ${logId}. ${why}, so nothing ties the two together. That log alone reads: ${first}`)];
  if (r !== undefined && ([EXIT.changed, EXIT.shorter] as number[]).includes(r.exit)) found.push({ exit: r.exit, verdict: r.verdict, first: `${r.verdict}, in ${name}, which --before names: ${first.slice(r.verdict.length).replace(/^( to the end:|:|,)? */, "")}`, more: more.map((l) => `  ${l}`) });
  return found;
}

const notConfirmed = (why: string): Found => ({ exit: EXIT.waiting, verdict: "UNCHANGED", first: `${BUT}where it comes from is NOT CONFIRMED. ${why}` });

// The reading key itself, or a file with the header and keys for some entries.
function readKey(given: string, id: LogId, limits: boolean, known: LogHeader | undefined, bad: (e: WitnessLogError) => void, all: Counted): Pick<Evidence, "keys" | "erased"> & { header: LogHeader; through: number } {
  const logId = `${id.kid}/${id.sessionId}`;
  if (/^[0-9a-f]{64}$/.test(given)) {
    const key = Buffer.from(given, "hex");
    const header = checkHeader({ type: "witness.log/1", kid: id.kid, reading_key_sha256: readingKeyHash(key), recovery_key_sha256: known?.recovery_key_sha256 ?? "" });
    if (sessionIdOf(header) !== id.sessionId) {
      throw new WitnessLogError(EXIT.readingKey, known !== undefined
        ? `NOT CHECKED: that is not the reading key of ${logId}. Ask the log's owner for it: the ID was made from it.`
        : `NOT CHECKED: that is not the reading key of ${logId}, or the log has a recovery key too, which the ID was also made from. Put the log's proof file beside the log, or ask the owner for what this prints: chirindo witness id <log> --reading-key --whole`);
    }
    return { header, keys: [wholeTree(key)], erased: new Map(), through: Infinity };
  }
  if (!existsSync(given)) throw new WitnessLogError(EXIT.usage, "--reading-key takes 64 lowercase hex characters, or the file that chirindo witness id <log> --reading-key printed.");
  const ev = readEvidence(given, true, limits, bad, all);
  if (ev.header === undefined || ev.keys.length === 0) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${quoted(given)} holds no reading key.`);
  if (logIdOf(ev.header) !== logId) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${quoted(given)} holds the reading key of another log, ${logIdOf(ev.header)}.`);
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
  for (const _ of sealInto(t, known.slice(0, n), o.salts!, erased)) look();
  if (tagged(t.root()) !== r["last_entry_hash"]) return undefined;
  const same = known.slice(0, n).sameUpTo(o.entries.kept(1, o.entries.erased(1, logId, o.erased)));
  return same < n ? same + 1 : undefined;
}

export function unusable(e: unknown): never {
  throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${(e as Error).message}.`);
}

