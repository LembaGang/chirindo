// Compares a log with everything the witness holds for its ID. For an auditor who
// has the log, its ID and its proof file, and for the log's owner.
//
// Each part of a check only says what it found. `conclude` (say.ts) orders that and alone
// gives the first line, the verdict and the exit code. A part that can't go on is one more
// finding (`part`), and never the end of the others: whatever goes wrong with one thing that
// was handed over, what the rest showed is said. Which witness is asked is up to whoever
// checks, never to a file that came with the log.

import { existsSync, statSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { NoList, receiptPages, type WitnessReceipt } from "../witness.js";
import { batchWarning, batchesAfter, twoAmong } from "./batches.js";
import { OVERDUE_MS, compareWithBitcoin } from "./bitcoin.js";
import { addTo, type Erased } from "./erased.js";
import { Entries, byName, readGiven, unknownKind, type Announced, type FileEntries } from "./files.js";
import { judgeReceipts, type InBatch, type Judged } from "./handover.js";
import { oneHistory, type History } from "./history.js";
import { KnownWitness, keyUnknown } from "./known.js";
import { comparePart, type FileStart, type PartResult } from "./partial.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { evidenceBeside, proofFileFor, proofFileLogId, readEvidence, type Evidence } from "./prooffile.js";
import { usableProofs } from "./proofs.js";
import { checkAnchor, countOf, fetchAnchor, firstSeenNote, receiptFault, type AnchorAnswer } from "./receipt.js";
import { conclude, escaped, inCommand, quoted, quotedTo, refused, type Finding } from "./say.js";
import { SaltSource, checkHeader, logIdOf, readingKeyHash, sealInto, sealedLeaf, sessionIdOf, wholeTree, type Leaves, type LogHeader } from "./seal.js";
import { objectHash, type Strings } from "./signed.js";
import { EXIT, KEY_ENV, NAME_ENV, URL_ENV, WitnessLogError, chooseWitness, hasState, loadIdentity, parseLogId, readErasing, readPlace, realPath, stateDirFor, type Identity, type LogId, type WitnessChoice, type WitnessOptions } from "./state.js";
import { atOnce, keptContents } from "./store.js";
import { MAX_LOGS, checkLink, readPredecessor, readSuccessor, type Closing } from "./successor.js";
import { HashList, LogTree, tagged } from "./tree.js";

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
  // The same as the proof file says it of the newest file, when that alone was given. Only
  // good for making an answer worse.
  newestFrom?: number | undefined;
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
  proofs?: readonly unknown[];
  statements?: readonly Strings[];
  // Don't ask the witness, which may be gone: go by `kept` alone.
  offline?: boolean | undefined;
  // What the owner's proof file is called, for the texts.
  proofFile?: string;
  // Why the entries after these couldn't be read, when there are more.
  cut?: WitnessLogError | undefined;
  // After how many of these entries another file begins.
  seams?: readonly number[];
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
  return { exit, verdict: "NOT CHECKED", first: `NOT CHECKED${where === "" ? "" : `, in ${where}`}: ${first.replace(/^NOT CHECKED: /, "")}` };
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

const s = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;
const range = (a: number, b: number): string => (a === b ? `entry ${a}` : `entries ${a} to ${b}`);
const Range = (a: number, b: number): string => (a === b ? `Entry ${a}` : `Entries ${a} to ${b}`);

// "entries 1 to 3, 7". Of many groups the first twelve, unless all are wanted.
export function spans(n: readonly number[], all = false): string {
  const out: string[] = [];
  for (let i = 0; i < n.length; ) {
    let j = i;
    while (j + 1 < n.length && n[j + 1] === n[j]! + 1) j++;
    out.push(i === j ? String(n[i]) : `${n[i]} to ${n[j]}`);
    i = j + 1;
  }
  const shown = out.length > 12 && !all ? [...out.slice(0, 12), "..."] : out;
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

async function compareLog(o: CheckInput, list: Listed, { facts, found, notes }: Seen): Promise<void> {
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
    if (against.length > 0) notes.push(...seen.notes.filter((n) => n !== NOT_NOW));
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

  // The receipts by themselves.
  const { aside, judged, unlisted } = await sortOut(o, list.rows);
  const all = [...judged.good].sort((a, b) => countOf(a) - countOf(b) || (a["received_at"]! < b["received_at"]! ? -1 : 1));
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
  Object.assign(facts, { receipts: all.length, firstSeen: times[0]!, lastSeen: times.at(-1)!, witnessed: top, used: all });
  if (o.maxAgeMs !== undefined) {
    const a = age(facts, o.maxAgeMs);
    if (a.exit !== EXIT.unreadable) facts.quiet = a.exit === EXIT.quiet;
    if (a.exit === EXIT.ok) notes.push(a.first);
    else found.push(a);
  }
  const history = oneHistory(all);
  if (history.missing.length > 0) facts.missing = history.missing.map((m) => ({ count: m.count, sha256: m.sha256 }));
  for (const m of history.missing.slice(0, 5)) {
    found.push(not(EXIT.unreadable, `A RECEIPT IS MISSING: the one for ${range(1, m.count)}, which a later one names as ${m.sha256}. ${offline ? "The proof file leaves it out: ask the log's owner." : "Neither the witness nor the proof file has it: ask the witness why."}`));
  }
  if (unlisted > 0) found.push(not(EXIT.unreadable, `the witness's own list leaves out ${s(unlisted, "receipt")} that the owner holds. Ask the witness why.`));
  if (aside.some((a) => a.fault)) found.push(not(EXIT.unreadable, `${aside.length === 1 ? "a receipt" : `${aside.length} receipts`} can't be used: ${whyNot(aside.find((a) => a.fault)!)}`, ...(aside.length > 1 ? asideText : [])));
  await part({ facts, found }, () => {
    const two = twoAmong([...(o.statements ?? []), ...(o.proofs ?? []).map((p) => (p as { batch?: Strings }).batch).filter((b) => b !== undefined)], witness);
    if (two === null) return;
    facts.batches = `TWO HISTORIES: ${two.message}. This is about the witness and not about the log. Both are signed under its key: keep them, they show it to anyone.`;
    found.push(not(EXIT.unreadable, facts.batches, escaped(JSON.stringify(two.one)), escaped(JSON.stringify(two.other))));
  });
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
    if (cut === undefined && o.entries.length < upTo) found.push({ exit: EXIT.shorter, verdict: "SHORTER", first: `SHORTER: the witness signed for ${s(top, "entry", "entries")}, the last on ${facts.lastSeen}; ${s(o.entries.length, "is", "are")} here, fewer than --through ${upTo} asks for. Ask the owner for the rest.` });
    nothing();
    return early();
  }
  // Without any key only how many there are can be compared.
  const salts = o.salts ?? new SaltSource([]);
  const got = compare(o, salts, used, history, logId);
  if (contradiction !== undefined) {
    const [a, b] = contradiction.receipts;
    const says1 = (r: WitnessReceipt): string => `The receipt for ${range(1, countOf(r))} of ${r["received_at"]} ${got.fits(r) === undefined ? "can't be compared with what is here" : got.fits(r) ? "fits this log" : "doesn't fit this log"}. `;
    found.unshift(says(o.salts === null ? "" : says1(a) + says1(b)));
  }
  const { first, through, entries: end } = got;
  const entries = Math.min(end, upTo);
  // Where the comparison had to stop, though there are more entries, and why.
  const later = got.later !== undefined && got.later <= upTo ? got.later : undefined;
  const unreadable = upTo > end ? cut : undefined;
  const stops = later !== undefined || unreadable !== undefined;
  const until = later === undefined ? entries : later - 1;
  const openTail = got.openTail && upTo > end;
  Object.assign(facts, { first, entries, coveredThrough: through, notCovered: Math.max(0, entries - through) + (openTail ? 1 : 0), ...(got.fit === undefined ? {} : { lastFit: got.fit }) });
  const fitting = got.fit === undefined || through < first ? "" : ` ${Range(first, through)} ${first === through ? "fits" : "fit"} the receipt of ${got.fit["received_at"]}.`;
  // Entries before the first one given that count as missing.
  const from = Math.min(o.from ?? 1, first);
  const missing = first > from;
  const older = missing ? ` ${Range(from, first - 1)} ${from === first - 1 ? "is" : "are"} not in the files you gave.` : "";
  const where = got.told === undefined ? [] : [`The proof file says that the first entry given is number ${got.told}. Nothing signed shows that. If it is so, ${range(1, got.told - 1)} ${got.told === 2 ? "is" : "are"} in older files: ask for those.${got.against?.misfit === undefined ? "" : ` But then something in ${range(got.against.through + 1, countOf(got.against.misfit))} was changed, removed, added or moved after ${got.against.misfit["received_at"]}.`}`];
  const { gone, still, away, silent } = announcements(o.entries, logId, o.erased, { first, end, until, through }, all.filter((r) => countOf(r) <= through && !got.voided.has(r)), top);
  if (still.length > 0) facts.announcedNotErased = still;
  if (away.length > 0) facts.announcedNotGiven = away;
  const taken = gone.filter((e) => e.entry <= through).map((e) => e.entry);
  const unchanged = `${range(first, through)} ${first === through ? "is" : "are"} unchanged${taken.length === 0 ? "" : `, but for ${spans(taken)}, which the log's owner erased`}`;
  const difference = (r: WitnessReceipt): number | undefined => (o.known === undefined || first > 1 ? undefined : firstDifference(o, o.known, logId, r));

  if (stops) {
    facts.incomplete = true;
    const rest = through < until && through >= first ? ` ${Range(through + 1, until)} ${through + 1 === until ? "is" : "are"} covered only together with what comes after.` : "";
    const result = got.misfit !== undefined ? ` ${Range(first, until)} ${first === until ? "was" : "were"} compared: not what the witness saw.` : through < first ? " No entry before that could be compared." : ` ${Range(first, through)} ${first === through ? "was" : "were"} compared: unchanged${taken.length === 0 ? "" : `, but for ${spans(taken)}, which the log's owner erased`}.${rest}`;
    if (later !== undefined) found.push(not(EXIT.unreadable, `${unknownKind(later)}${result} Update the package, and ask the owner.`));
    if (unreadable !== undefined) found.push({ ...unreadable, first: `${unreadable.first}${later === undefined ? result : ""}` });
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

  if (got.misfit !== undefined) {
    const n = countOf(got.misfit);
    const at = got.misfit["received_at"]!;
    const exact = difference(got.misfit);
    const from = Math.max(through + 1, 1);
    // With the reading key itself the ID tells a wrong key; keys for some entries are only signed.
    const signedKey = salts.whole === undefined;
    const erased = new Set(gone.map((e) => e.entry));
    const instead = [...(o.erased?.keys() ?? [])].filter((e) => got.leaves.has(e) && !erased.has(e));
    const inside = (e: number): boolean => e >= from && e <= n;
    const like = o.entries.unannounced(first, got.leaves).filter(inside);
    const halfway = [...new Set(o.entries.notices(first, logId).map((e) => e.entry))].filter((e) => inside(e) && !erased.has(e) && !instead.includes(e)).sort((a, b) => a - b);
    // Whether a file that is missing or in the wrong place would look the same: the proof file
    // knows of more files than were given, or another one begins where the entries go wrong.
    const seam = exact === undefined && (new Set((o.files ?? []).map((f) => f.first)).size > (o.seams ?? []).length || (o.seams ?? []).some((b) => b + first - 1 >= through && b + first - 1 < n));
    facts.changed = { from, through: n, after: at };
    found.push({
      exit: EXIT.changed,
      verdict: "CHANGED",
      first: exact !== undefined ? `CHANGED: from entry ${exact} on, the log is not what the witness saw on ${at}.${fitting}`
        : seam ? `CHANGED:${fitting} What is here as ${range(from, n)} is not what the witness saw by ${at}. A file of the log may be missing, or in the wrong place: first ask whether you have all the files. If you have, something there was changed, removed, added or moved${signedKey ? ", or the proof file doesn't belong to these entries" : ""}, and the owner has to explain it.`
        : `CHANGED:${fitting} Something in ${range(from, n)} was changed, removed, added or moved after ${at}.${signedKey ? " Or the proof file doesn't belong to these entries. Either way the owner has to explain it." : ""}`,
      more: [
        `Whoever holds a receipt for ${from === n ? "that entry" : "one of those entries"}, with the entry in it, can show what it said: chirindo witness verify <receipt>.`,
        ...(through < first && exact === undefined && !seam ? ["The same shows when an older file of the log is missing or the files are out of order."] : []),
        ...(older === "" ? where : [older.trim()]),
        ...(instead.length > 0 ? [`${Spans(instead)} ${instead.length === 1 ? "was" : "were"} erased by the log's owner, and the files given have something else there. Either they are older than that, or a line was put in its place. If this is your own log, erase the same again.`] : []),
        ...(like.length > 0 ? [`${Spans(like)} ${like.length === 1 ? "looks like an erased one" : "look like erased ones"}, and neither the files given nor the proof file have a notice for ${like.length === 1 ? "it" : "them"}. If newer files of the log are missing here, ask for those, and for the proof file as it is now.`] : []),
        ...(halfway.length > 0 ? [`${Spans(halfway)} ${halfway.length === 1 ? "is" : "are"} announced as erased. An erasure that was stopped in the middle of a line looks the same: the owner erases the same again, and then this fits.`] : []),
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
        : `SHORTER: the witness signed for ${s(top, "entry", "entries")}, the last on ${facts.lastSeen}; ${s(entries, "is", "are")} here. This copy may be older than that, only some of the log's files were given, entries were removed, or somebody else put more on record with this log's key. Ask the owner for the rest.`,
      more: [...(same === undefined || same > entries ? [] : [`The first difference is at entry ${same}.`]), AHEAD, ...(got.misfit === undefined ? where : [])],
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
  const silently = end >= top && whole && (!stops || until >= top) ? silent : [];
  if (silently.length > 0) {
    const at = (all.find((r) => countOf(r) >= silently[0]!) ?? all.at(-1)!)["received_at"]!;
    facts.changed = { from: silently[0]!, through: silently.at(-1)!, after: at };
    found.push({ exit: EXIT.changed, verdict: "CHANGED", first: `CHANGED: ${spans(silently)} ${silently.length === 1 ? "was" : "were"} taken out after ${at}, and no later entry of the log announces it. An erasure made as it should be is announced in the log. If the log's files were copied at different moments, ask for all of them again.` });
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
  if (first > 1 && !missing) notes.push(`${Range(1, first - 1)} ${first === 2 ? "is" : "are"} not in the files you gave. As --from ${o.from} asked, that doesn't count.`);
  const start = first === 1 ? firstSeenNote(all[0]!) : undefined;
  if (start !== undefined) notes.push(start);
  for (const g of new Set([widest, longest])) {
    if (g?.after !== undefined) notes.push(`${Range(g.from, g.through)} were first seen together on ${g.at}, ${ago(waited(g))} after the receipt before (${g.after}). A change to them in between wouldn't show.`);
  }
  const real = gone.filter((e) => e.uncovered !== true);
  if (gone.length > 0) notes.push(...announced(gone, top));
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
    const rest = (open > 0 ? `For the rest: ${headline}` : real.length === given ? "Only their numbers and times are left to compare." : `The other entries, ${first} to ${through}, are what the witness saw.`) + (unread ? ` ${Range(through + 1, entries)} NOT COMPARED.` : "");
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
    const { good, wrong } = usableProofs(o.proofs, all, o.witness);
    const best = good.filter((g) => countOf(g.receipt) <= through).at(-1);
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
  return { gone, silent: gone.filter((e) => e.notice === undefined && e.uncovered !== true).map((e) => e.entry), still: [...rest.values()].filter(here), away: [...rest.values()].filter((e) => !here(e)) };
}

function announced(gone: readonly ErasedFact[], top: number): string[] {
  const groups = new Map<string, ErasedFact[]>();
  for (const e of gone) {
    const key = `${e.uncovered} ${e.unseen} ${e.notice?.entry} ${e.reason}`;
    const same = groups.get(key);
    if (same === undefined) groups.set(key, [e]);
    else same.push(e);
  }
  return [...groups.values()].map((g) => {
    const { notice: n, reason, uncovered, unseen } = g[0]!;
    const how = uncovered === true ? "no receipt covers what stands there now or what stood there before"
      : n === undefined ? "nothing in the files given announces it. Ask for the log's newer files"
      : n.by !== undefined ? `announced in entry ${n.entry}, which was on record by ${n.by}${n.after === undefined ? "" : ` and not yet at ${n.after}`}. That dates the announcement: the content can have gone at any time after it`
      : n.entry > top ? `announced in entry ${n.entry}, which has no receipt yet, so nobody outside can say when`
      : `entry ${n.entry} of the files says so, and that entry wasn't compared with a receipt, so nothing here shows when`;
    return `${Spans(g.map((e) => e.entry))} erased${reason === undefined ? "" : ` (${reason})`}: ${how}.${unseen === true ? " The first receipt for it came with the announcement or after it, so nothing shows that anything else ever stood there." : ""}`;
  });
}

interface Compared {
  first: number;
  through: number; // the last entry that a receipt covers and that is unchanged; first-1 when none is
  entries: number; // the number of the last entry given
  // Whether a receipt fits the entries given, or undefined when it is for more than those.
  fits(r: WitnessReceipt): boolean | undefined;
  fit?: WitnessReceipt | undefined;
  misfit?: WitnessReceipt | undefined;
  noKey?: number | undefined;
  // The first entry that is a line of a kind unknown here. No receipt for it was compared.
  later?: number | undefined;
  // Receipts that contradict another one, which this log fits.
  voided: ReadonlySet<WitnessReceipt>;
  openTail: boolean;
  // The leaves that didn't come from an entry given here.
  leaves: Leaves;
  // Where the proof file says that the files given begin, when nothing else shows it.
  told?: number | undefined;
  // What the receipts say against the entries if they begin there.
  against?: PartResult;
}

// The entries against every receipt in order, from entry 1; when that doesn't fit, from
// where a rotated log's file is noted to begin. That note is the owner's word: it counts
// only when an entry given here then fits a receipt.
function compare(o: CheckInput, salts: SaltSource, all: readonly WitnessReceipt[], history: History, logId: string): Compared {
  // An erased entry's leaf is the one that its notice states. Where the owner's own records say
  // that an entry was erased and the file has anything else, that can fit no receipt.
  const known = new Map<number, Leaves>();
  const leaves = (first: number): Leaves => {
    if (known.has(first)) return known.get(first)!;
    const out = new Map<number, { leaf: Buffer }>(o.entries.erased(first, logId, o.erased));
    for (const n of o.erased?.keys() ?? []) if (!out.has(n) && n >= first && n < first + o.entries.length && salts.salt(n) === null) out.set(n, { leaf: o.entries.at(n - first) });
    known.set(first, out);
    return out;
  };
  const laters = new Map<number, number | undefined>();
  const later = (first: number): number | undefined => {
    if (!laters.has(first)) laters.set(first, o.entries.later(first, logId));
    return laters.get(first);
  };
  const tree = new LogTree();
  const top = countOf(all.at(-1)!);
  // What no receipt covers needs no hash.
  const noKey = atOnce(sealInto(tree, o.entries.slice(0, Math.min(top, o.entries.length)), salts, leaves(1))) ?? undefined;
  // A log that lost only its final newline: the last line counts when a receipt says so.
  const tail = o.unfinished.at(-1) === 13 ? o.unfinished.subarray(0, -1) : o.unfinished;
  let openTail = tail.length > 0;
  let entries = o.entries.length;
  const longer = o.entries.slice(0);
  longer.take([tail]);
  const t = new LogTree();
  if (openTail && top === entries + 1 && noKey === undefined && atOnce(sealInto(t, longer, salts, longer.erased(1, logId, o.erased))) === null) {
    if (all.some((r) => countOf(r) === top && r["last_entry_hash"] === tagged(t.root()))) {
      tree.add(t.leaf(entries));
      entries++;
      openTail = false;
      o.entries = longer;
    }
  }
  const unknown = later(1);
  const fits = (r: WitnessReceipt): boolean | undefined => (countOf(r) > tree.size || countOf(r) >= (unknown ?? Infinity) ? undefined : tagged(tree.root(countOf(r))) === r["last_entry_hash"]);
  // Of two receipts that contradict each other, the one that this log doesn't fit says nothing
  // against it when it fits the other.
  const voided = new Set(history.contradictions.flatMap(({ receipts: [a, b] }) => (fits(a) === true && fits(b) !== true ? [b] : fits(b) === true && fits(a) !== true ? [a] : [])));
  const out: Compared = { first: 1, through: 0, entries, fits, noKey, later: unknown, voided, openTail, leaves: leaves(1) };
  for (const r of all) {
    const ok = voided.has(r) ? null : fits(r);
    if (ok === undefined) break;
    if (ok === null) continue;
    if (!ok) {
      out.misfit = r;
      break;
    }
    out.through = countOf(r);
    if (out.fit === undefined || out.through > countOf(out.fit)) out.fit = r;
  }
  if ((out.misfit === undefined && (top <= entries || unknown !== undefined)) || (o.files ?? []).length === 0) return out;
  const part = comparePart(Array.from({ length: o.entries.length }, (_, i) => o.entries.at(i)), salts, o.files!, all, leaves, later, false);
  if (part === null || part.first === 1) return out;
  // Files often begin alike. A reading that no receipt contradicts, with entries that one fits,
  // goes before any that is contradicted: else an honest file, taken for another one of the
  // log's, would read as changed.
  const fine = part.misfit === undefined && part.through >= part.first;
  if (part.misfit !== undefined && out.misfit === undefined && (out.through > 0 || part.first !== (o.begins ?? o.newestFrom))) return { ...out, told: part.first, against: part };
  if (part.through < part.first && part.misfit === undefined && part.first !== o.begins) return { ...out, told: part.first };
  const better = fine && (out.misfit !== undefined || part.through === top);
  if (!better && out.through > 0 && part.through - part.first + 1 <= out.through) return out;
  return { ...out, first: part.first, through: part.through, entries: part.entries, fit: all.find((r) => countOf(r) === part.through), misfit: part.misfit, noKey: part.noKey, later: later(part.first), leaves: leaves(part.first) };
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
  return isPinned(w) ? "" : ` --witness ${inCommand(w.url)} --witness-key ${w.key ?? "<its key>"} --witness-name ${inCommand(w.name)}${w.next === null ? "" : ` --witness-next-key ${w.next}`}`;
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
      const { judged, aside } = await sortOut({ id, witness }, list.rows.slice(-1));
      const r = judged.good[0];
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

// Checks a log's files with what was handed over, or with what is kept beside them, and
// the logs that it goes on from when their files are given.
export async function checkFiles(q: CheckRequest): Promise<FilesResult> {
  const real = q.paths.map(realPath);
  const twice = q.paths.find((_, i) => real.indexOf(real[i]!) !== i);
  if (twice !== undefined) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: ${quoted(twice)} was named twice. Name each of the log's files once, oldest first.`);
  return checkOne(q, new Set(), true);
}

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
}

// `home`: the file that the proof file lies beside.
function readBeside(q: CheckRequest, home: string, last?: Beside): Beside {
  const faults = blank();
  const st = statSync(q.receipts ?? proofFileFor(home), { throwIfNoEntry: false });
  const read = `${st?.ino} ${st?.mtimeMs} ${st?.size}`;
  if (last !== undefined && last.own === undefined && last.read === read) return last;
  const fault = (exit: number, why: string): void => void faults.found.push(not(exit, why));
  const limits = q.noLimits !== true;
  const bad: WitnessLogError[] = [];
  const tried = <T>(work: () => T): T | null => {
    try {
      return work();
    } catch (e) {
      bad.push(e as WitnessLogError);
      return null;
    }
  };
  const told = (e: WitnessLogError): void => void bad.push(e);
  let ev = tried(() => (q.receipts === undefined ? evidenceBeside(home, limits, told) : readEvidence(q.receipts, true, limits, told)));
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
  const keys = [...(ev?.keys ?? [])];
  const erased = new Map(ev?.erased);
  if (q.readingKey !== undefined) {
    const k = tried(() => readKey(q.readingKey!, id, limits, header, told));
    header ??= k?.header;
    keys.push(...(k?.keys ?? []));
    for (const [n, e] of k?.erased ?? []) erased.set(n, e);
  }
  const salts = own !== undefined ? own.salts : keys.length > 0 || erased.size > 0 ? new SaltSource(keys, (e) => told(new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${e.message}. Ask the log's owner for the proof file again.`))) : null;
  // One of each kind is enough to act on.
  for (const exit of new Set(bad.map((e) => stopped(e).exit))) {
    const same = bad.map((e) => stopped(e)).filter((f) => f.exit === exit);
    faults.found.push({ ...same[0]!, more: same.length > 1 ? [`${same.length - 1} more of this kind.`] : [] });
  }
  if (faults.found.length > 0) faults.facts.incomplete = true;
  return { id, read, ev, own, header, erased: addTo(new Map(own?.erased), erased.values()), salts, faults };
}

// A program may be writing the log while it is checked. An entry is on disk before its
// receipt is asked for, and its key and its receipt are in the proof file a moment after.
const SETTLE_MS = 300;

async function checkOne(q: CheckRequest, visited: Set<string>, asked = false): Promise<FilesResult> {
  const log = q.paths.at(-1)!;
  for (const p of q.paths) if (!existsSync(p)) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: there is no file ${quoted(p)}.`);
  // The newest file is the one that the proof file belongs to by its name, also when another
  // was named last.
  const home = (q.receipts !== undefined ? q.paths.find((p) => proofFileFor(p) === resolve(q.receipts!)) : hasEvidence(log) ? log : q.paths.find((p) => hasEvidence(p) && (q.id === undefined || idBeside(p) === q.id))) ?? log;
  const dir = stateDirFor(home);
  let beside = readBeside(q, home);
  const { id, read } = beside;
  const logId = `${id.kid}/${id.sessionId}`;
  visited.add(logId);
  const witness = q.chosen === undefined ? witnessNamed(q.witness, beside.own?.witness) : new KnownWitness(q.chosen);
  const before = new Set(beside.ev?.receipts.map((r) => r["signature"]));
  // The witness first, then the files: so nothing that was written in between reads as missing.
  const list = await listOf(witness, id, q);
  const listed = new Set(list.rows.map((r) => (r as WitnessReceipt | null)?.["signature"]));
  let files: FileEntries[] = [];
  let seen: Seen;
  for (let again = false; ; again = true) {
    files = [];
    for (const [i, p] of q.paths.entries()) files.push(await readGiven(p, i < q.paths.length - 1, q.noLimits !== true));
    beside = readBeside(q, home, beside);
    const { ev, own, salts, erased, faults } = beside;
    const conflict = witness.learnGiven(ev?.handovers ?? []);
    const against = (given: readonly FileEntries[], noAnchor = false): Promise<Seen> => {
      const entries = new Entries();
      const seams: number[] = [];
      for (const [i, f] of given.entries()) {
        if (i > 0) seams.push(entries.length);
        entries.append(f.hashes);
      }
      const known = own === undefined ? undefined : attempt(() => keptContents(dir));
      return compared({
        ...q, noAnchor, id, witness, entries, seams, unfinished: given.at(-1)!.unfinished, salts, erased, proofFile: basename(q.receipts ?? proofFileFor(home)),
        cut: given.at(-1)!.fault,
        // One that came after the witness was asked can't be in its list.
        ...(ev === null ? {} : { kept: ev.receipts.filter((r) => q.offline === true || before.has(r["signature"]) || listed.has(r["signature"])), proofs: ev.proofs, files: ev.files, statements: ev.statements }),
        ...(known === undefined ? {} : { known }),
        ...(q.paths.length === 1 && (q.receipts === undefined || proofFileFor(home) === resolve(q.receipts)) ? { newestFrom: ev?.files.at(-1)?.first } : {}),
        begins: own !== undefined && q.paths.length === 1 ? attempt(() => readPlace(dir).start + 1) : undefined,
      }, list);
    };
    const broken = files.findIndex((f) => f.fault !== undefined);
    let order: string[] | null = null;
    if (broken >= 0) seen = await aroundBroken(files, broken, against);
    else {
      seen = await against(files);
      order = await otherOrder(q, home, files, seen, beside, against);
      if (order !== null) {
        const other = order.map((p) => files[q.paths.indexOf(p)]!);
        files = other;
        const { facts } = await against(files, true);
        seen = { facts, found: [{ exit: EXIT.usage, verdict: "NOT CHECKED", first: `NOT CHECKED: the files look to be in the wrong order: in another order the entries fit the witness's receipts. Name them oldest first, so: ${order.map(inCommand).join(" ")}` }], notes: [] };
      }
    }
    // A proof file that can't be read is why there are no receipts to check with.
    if (q.offline === true && faults.found.length > 0) seen.found = seen.found.filter((f) => f.exit !== EXIT.usage || order !== null || broken >= 0);
    seen.found.unshift(...faults.found);
    if (conflict !== null) seen.found.push(stopped(conflict));
    if (conflict !== null || faults.found.length > 0) seen.facts.incomplete = true;
    // An erasure that is under way at this moment takes the keys after the content.
    const erasing = beside.read !== read || seen.facts.announcedNotErased !== undefined;
    if (again || order !== null || !seen.found.some((f) => f.exit === EXIT.changed && erasing) && (q.offline === true || !seen.found.some((f) => (f.exit === EXIT.shorter && seen.facts.witnessed! > seen.facts.entries) || (f.exit === EXIT.readingKey && salts !== null)))) break;
    await new Promise((r) => setTimeout(r, SETTLE_MS));
  }
  const { own, header } = beside;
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
  const closing = header === undefined ? undefined : await part(seen, () => closingOf(files, header, q.through ?? Infinity, seen));
  await part(seen, () => goOnFrom(q, id, witness, files, own, visited, seen));
  if (asked) {
    for (const b of (await part(seen, () => logsIn(q.before ?? []))) ?? []) {
      if (b.logId === logId || !visited.has(b.logId)) found.push(await notBefore(q, b, logId, facts));
    }
  }
  if (!isPinned(witness)) notes.push(witnessLine(witness));
  return { ...finish(seen), id, witness, closing };
}

// What the owner's own folder says, when it can be read. What is wrong with it is said elsewhere.
function attempt<T>(work: () => T): T | undefined {
  try {
    return work();
  } catch {
    return undefined;
  }
}

// Files of which one can't be read to its end. What comes before that place is compared as
// usual. What comes after the last such file is compared too, and counts against the log only
// when a receipt shows where it belongs.
async function aroundBroken(files: readonly FileEntries[], broken: number, against: (given: readonly FileEntries[], noAnchor?: boolean) => Promise<Seen>): Promise<Seen> {
  const seen = await against(files.slice(0, broken + 1));
  const later = files.slice(files.reduce((n, f, i) => (f.fault === undefined ? n : i), broken) + 1);
  for (const f of files.slice(broken + 1)) if (f.fault !== undefined) seen.found.push(stopped(f.fault));
  if (later.length === 0) return seen;
  const { facts, found } = await against(later, true);
  if (facts.first > 1 && facts.coveredThrough >= facts.first) {
    const changed = found.filter((f) => f.exit === EXIT.changed);
    seen.found.push(...changed);
    if (changed.length === 0) seen.notes.push(`After that file: ${range(facts.first, facts.coveredThrough)} ${facts.first === facts.coveredThrough ? "is" : "are"} what the witness saw${facts.erased === undefined ? "" : `, but for ${spans(facts.erased.map((e) => e.entry), true)}, which the log's owner erased`}.`);
  } else seen.notes.push("Nothing shows where the entries after that file belong, so they were not compared.");
  return seen;
}

const hasEvidence = (log: string): boolean => existsSync(proofFileFor(log)) || hasState(stateDirFor(log));
const idBeside = (log: string): string | undefined => attempt(() => proofFileLogId(proofFileFor(log)));

// Files in another order than the log's read as if somebody had changed it. Returns the order
// to name them in, when what the witness signed shows it.
async function otherOrder(q: CheckRequest, home: string, files: readonly FileEntries[], seen: Seen, { salts, ev }: Beside, against: (given: readonly FileEntries[], noAnchor?: boolean) => Promise<Seen>): Promise<string[] | null> {
  const reads = (s: Seen): number => Math.max(...s.found.map((f) => ([EXIT.readingKey, EXIT.shorter, EXIT.changed] as number[]).indexOf(f.exit) + 1));
  const covers = ({ facts: f }: Seen): number => f.coveredThrough - f.first + 1;
  if (q.paths.length < 2 || reads(seen) === 0) return null;
  const lengths = new Map(q.paths.map((p, i) => [p, files[i]!.hashes.length]));
  const others = q.paths.filter((p) => p !== home);
  const orders = [[...(byName(home, others) ?? others), home], ...otherOrders(q.paths, files, salts, ev?.files ?? [])];
  for (const order of new Map(orders.map((o) => [o.join("\0"), o])).values()) {
    if (order.join("\0") === q.paths.join("\0")) continue;
    const other = await against(order.map((p) => files[q.paths.indexOf(p)]!), true);
    if (covers(other) <= 0) continue;
    // Every receipt fits: this is the order.
    if (reads(other) === 0 && other.facts.incomplete !== true) return order;
    // Else only when receipts vouch for all of it, up to what is new in the newest file: a file
    // that was changed could pass for one that comes later.
    const inNewest = covers(other) - order.slice(0, -1).reduce((n, p) => n + lengths.get(p)!, 0);
    if ((reads(other) < reads(seen) || (reads(other) === reads(seen) && covers(other) > covers(seen))) && (inNewest > 0 || (inNewest === 0 && order.at(-1) === home))) return order;
  }
  const changed = seen.found.findIndex((f) => f.exit === EXIT.changed);
  if (changed >= 0 && byName(home, others) === null) seen.found[changed] = { ...seen.found[changed]!, more: ["The same shows when the files were named in another order than oldest first.", ...(seen.found[changed]!.more ?? [])] };
  return null;
}

// The orders that people mix up: newest first, or not as the files' names say. And the one
// that the proof file notes, where files begin with different lines.
function otherOrders(paths: readonly string[], files: readonly FileEntries[], salts: SaltSource | null, starts: readonly FileStart[]): string[][] {
  const begins = (p: string): number => {
    const hash = files[paths.indexOf(p)]!.hashes.at(0);
    return starts.find((f) => hash !== undefined && salts?.salt(f.first) != null && sealedLeaf(salts.salt(f.first)!, hash).equals(f.firstLeaf))?.first ?? (hash === undefined ? Infinity : 1);
  };
  const last = paths.at(-1)!;
  const older = byName(last, paths.slice(0, -1)) ?? paths.slice(0, -1);
  const all = [[...paths].reverse(), [...older, last], [...older].reverse().concat(last), [...paths].sort((a, b) => begins(a) - begins(b) || 0)];
  return [...new Map(all.map((o) => [o.join("\0"), o])).values()].filter((o) => o.join("\0") !== paths.join("\0"));
}

// The log's own closing line (spec section 7), and entries after it: up to the last one that
// is looked at, and up to one of a kind that this version doesn't know.
function closingOf(files: readonly FileEntries[], header: LogHeader, through: number, { facts, found, notes }: Seen): Closing | undefined {
  const logId = logIdOf(header);
  const all = new Entries();
  for (const f of files) all.append(f.hashes);
  const upTo = Math.min(facts.first - 1 + all.length, through, (all.later(facts.first, logId) ?? Infinity) - 1);
  let at = facts.first - 1;
  let closing: Closing | undefined;
  for (const f of files) {
    for (const c of f.closing) {
      const n = at + c.at + 1;
      const successor = closing === undefined && n <= upTo ? readSuccessor(c.entry, n, header) : null;
      if (successor !== null) closing = { entry: n, successor, recovery: header.recovery_key_sha256 !== "", after: 0 };
    }
    at += f.hashes.length;
  }
  if (closing === undefined) return undefined;
  const { entry, successor, recovery } = closing;
  // An erasure is announced in a closed log too, and that is no going on.
  closing.notices = new Set(all.notices(facts.first, logId).map((n) => n.by).filter((by) => by > entry && by <= upTo)).size;
  closing.after = upTo - entry - closing.notices;
  if (closing.after > 0) found.push({ exit: EXIT.changed, verdict: "CHANGED", first: `CHANGED: this log went on after it was closed: ${s(closing.after, "entry", "entries")} after its closing entry ${entry}.`, more: entry <= at - (files.at(-1)?.hashes.length ?? 0) ? ["The same shows when the files were named in another order than oldest first."] : [] });
  notes.push(`Closed with entry ${entry}: whoever holds this log's ${recovery ? "recovery " : ""}key says that it goes on in ${successor}. ${recovery ? "" : "Whoever had a copy of that key could have written this. "}Check that log too, with this one as --before.`);
  return closing;
}

// What entry 1 says of a log before this one, and that log's own check, which counts in full.
async function goOnFrom(q: CheckRequest, id: LogId, witness: KnownWitness, files: readonly FileEntries[], own: Identity | undefined, visited: Set<string>, seen: Seen): Promise<void> {
  const { facts, found, notes } = seen;
  const one = facts.first === 1 ? files.find((f) => f.first !== undefined)?.first : undefined;
  const p = one === undefined ? null : readPredecessor(one);
  if (p === null) return;
  facts.predecessor = { log_id: p.logId, confirmed: false };
  if (visited.has(p.logId)) {
    found.push(not(EXIT.unreadable, `entry 1 names ${p.logId}, which was looked at already: these logs name each other in a circle, and at least one of the claims is false.`));
    return;
  }
  const mine = own?.before === undefined ? [] : [resolve(dirname(q.paths.at(-1)!), own.before)];
  // What is wrong with the files that --before names is said once, by checkOne.
  const older = [...(attempt(() => logsIn(q.before ?? [])) ?? []), ...((await part(seen, () => logsIn(mine.filter((f) => existsSync(f) && existsSync(proofFileFor(f)))))) ?? [])];
  const paths = older.find((l) => l.logId === p.logId)?.paths;
  const oldId = parseLogId(p.logId);
  const old = paths === undefined || visited.size >= MAX_LOGS ? undefined : await part(seen, () => checkOne({ paths, id: p.logId, witness: q.witness, chosen: q.chosen, offline: q.offline, before: q.before, noLimits: q.noLimits, onWait: q.onWait }, visited), `${BEFORE}${quoted(basename(paths.at(-1)!))}`);
  const list: Listed = old !== undefined ? { rows: old.used ?? [] } : await listOf(witness, oldId, q);
  const receipts = list.trouble !== undefined ? [] : judgeReceipts(witness.history, list.rows.filter((r) => receiptFault(r, oldId, witness) === null) as WitnessReceipt[]).good;
  if (list.trouble !== undefined) found.push({ ...list.trouble, more: [`Entry 1 says that this log goes on from ${p.logId}, and nothing is known of that one.`] });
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
  const where = further !== null ? `${FURTHER}${further}` : `${BEFORE}${quoted(basename(paths!.at(-1)!))}: ${first.slice(old.verdict.length).replace(/^(:|, but)? */, "")}`;
  found.push({ exit: old.exit, verdict: old.verdict, first: `${old.verdict}, in ${where}`, more: more.map((l) => `  ${l}`) });
}

const BEFORE = "the log before this one, ";
const FURTHER = "a log further back, ";

interface OlderLog {
  paths: string[];
  logId: string;
}

// The logs that these files make up, each named by the proof file beside its last one.
function logsIn(files: readonly string[]): OlderLog[] {
  const out: OlderLog[] = [];
  let paths: string[] = [];
  for (const f of files) {
    if (!existsSync(f)) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: there is no file ${quoted(f)}, which --before names.`);
    paths.push(f);
    const logId = proofFileLogId(proofFileFor(f));
    if (logId === undefined) continue;
    const same = out.find((l) => l.logId === logId);
    if (same !== undefined) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: --before names two files of one log with a proof file beside each, ${quoted(same.paths.at(-1)!)} and ${quoted(f)}. Give one of them.`);
    out.push({ paths, logId });
    paths = [];
  }
  if (paths.length > 0) throw new WitnessLogError(EXIT.usage, `NOT CHECKED: there is no proof file beside ${quoted(paths.at(-1)!)}, which --before names, so nothing says which log it is. Put ${quoted(`${basename(paths.at(-1)!)}.witness`)} beside it, or name it before the newer files of its log if it is an older one.`);
  return out;
}

// An older log that whoever checks named, and that this one doesn't go on from. What it reads by
// itself is said, and counts for nothing here.
async function notBefore(q: CheckRequest, { paths, logId }: OlderLog, mine: string, facts: Facts): Promise<Found> {
  const name = quoted(basename(paths.at(-1)!));
  if (logId === mine) return not(EXIT.unreadable, `${name}, which --before names, is a file of this very log. Name it with the log's other files, oldest first.`);
  const why = facts.first > 1 ? "Entry 1 of this log, which would name the log before it, isn't in the files you gave" : facts.predecessor === undefined ? "Entry 1 of this log names no log before it" : `The logs before this one, as far as they name each other, are others`;
  const alone = blank();
  const r = await part(alone, () => checkOne({ paths, id: logId, witness: q.witness, chosen: q.chosen, offline: q.offline, noLimits: q.noLimits, onWait: q.onWait }, new Set()));
  return not(EXIT.unreadable, `${name}, which --before names, is the log ${logId}. ${why}, so nothing ties the two together. That log alone reads: ${(r?.text ?? alone.found[0]!.first).split("\n")[0]}`);
}

const notConfirmed = (why: string): Found => ({ exit: EXIT.waiting, verdict: "UNCHANGED", first: `${BUT}where it comes from is NOT CONFIRMED. ${why}` });

// The reading key itself, or a file with the header and keys for some entries.
function readKey(given: string, id: LogId, limits: boolean, known: LogHeader | undefined, bad: (e: WitnessLogError) => void): Pick<Evidence, "keys" | "erased"> & { header: LogHeader; through: number } {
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
  const ev = readEvidence(given, true, limits, bad);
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
  atOnce(sealInto(t, known.slice(0, n), o.salts!, erased));
  if (tagged(t.root()) !== r["last_entry_hash"]) return undefined;
  const same = known.slice(0, n).sameUpTo(o.entries.kept(1, o.entries.erased(1, logId, o.erased)));
  return same < n ? same + 1 : undefined;
}

export function unusable(e: unknown): never {
  throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${(e as Error).message}.`);
}

