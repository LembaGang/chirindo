// A log whose every entry gets an outside receipt.
//
//   const log = await openWitnessedLog("agent.log");
//   const { receipt } = await log.record({ refund: "R-1042", amount: "49.00" });
//
// Entries stay in the log file. The witness gets a count, one hash, an id, a time,
// a public key and a signature. While one request is on its way, further entries
// wait and share the next one, so a busy log needs no more than one request at a
// time and every entry still gets its own receipt.
//
// Any number of processes may write the log. One of them asks for the receipts.

import { createHash, randomBytes, type Hash } from "node:crypto";
import { closeSync, constants, existsSync, fstatSync, fsyncSync, openSync, readSync, statSync, truncateSync, utimesSync, writeSync, type Stats } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { buildCheckpointFromHead } from "../checkpoint.js";
import { publicKeyFromPrivate } from "../vendor/recorder/index.js";
import { NoList, WITNESS_POST_TIMEOUT_MS, fetchWitnessQuota, isWitnessAccountKey, receiptPages, witnessCheckpoint, type WitnessReceipt } from "../witness.js";
import { clock, longAgo, sleep } from "./clock.js";
import { Entries, EntrySplitter, byName, chunksOf, findEntry, entriesOf, fateOf, fileId, later, rotatedFiles, readable, startsWith, surelyOurs, unknownKind, type Rotated } from "./files.js";
import { NOTICE_ENTRIES, noticeLine, type Erased } from "./erased.js";
import { extendsIn, oneHistory, type History } from "./history.js";
import { KnownWitness, noKey } from "./known.js";
import { Beside, byAge, wrongWay, type Reading } from "./rotation.js";
import { fileLine } from "./partial.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { ProofFile, lastReceipts, proofFileFor, proofFileLogId } from "./prooffile.js";
import { ProofKeeper } from "./proofs.js";
import { ROTATE_GRACE_MS, stillWritten, writerOf } from "./writers.js";
import { dropNote, finishWriting } from "./overwrite.js";
import { inCommand, quoted } from "./say.js";
import { buildActionReceipt, countOf, coveringReceipt, holdsTogether, receiptFault, withText, type ActionReceipt } from "./receipt.js";
import { sealInto, type Leaves, type SaltSource } from "./seal.js";
import { objectHash, type Strings } from "./signed.js";
import {
  ClosedLog,
  EXIT,
  SECRET_ENV,
  WitnessLogError,
  chooseWitness,
  dropSalts,
  hasState,
  loadIdentity,
  loadOrCreateIdentity,
  makeFile,
  mayLookInto,
  mayWrite,
  mustAgree,
  mustBeALog,
  aboutRecovery,
  readClosed,
  readErasing,
  readPlace,
  readQuota,
  realPath,
  readStopped,
  refuseClosed,
  returnTurn,
  stateDirFor,
  statOrNull,
  sweep,
  takeLock,
  takeTurn,
  tryLock,
  writeErasing,
  writePlace,
  writeQuota,
  writeStopped,
  type Identity,
  type Lock,
  type Place,
  type Sealed,
  type WitnessOptions,
} from "./state.js";
import { LogStore, StoreReader, atOnce, inSlices, keptContents, keptEntries, type Work } from "./store.js";
import { HASH, HashList, LogTree, contentHash, tagged, type HashTree } from "./tree.js";

// How often a log may ask for a receipt: at most 40 in a burst and then one every 3
// minutes, 520 in a day. Headless Oracle's witness gives each log 600 a day free.
// Each covers every entry written so far, however many. An Evidence plan key has a
// quota of its own, which the witness states; until it is known, the smallest plan's.
export const BURST = 40;
// For one command: long enough to wait as a busy witness asks, and then for its receipt.
export const ONCE_MS = 200_000;
export const REFILL_SECONDS = 180;
const ACCOUNT_KEY_ENV = "CHIRINDO_WITNESS_ACCOUNT_KEY";
const SMALLEST_QUOTA = 1_000;
const RETRY_FIRST_MS = 1_000;
const RETRY_MAX_MS = 60_000;
// The longest a request waits because the witness asked for it. An allowance is used up
// until midnight UTC, but it can also be raised before that.
const TOLD_MAX_MS = 900_000;
// The witness is asked for newer receipts than those kept here when a process starts and
// after every so many receipts: a second copy of the log would show there.
const ASK_EVERY = 25;
const PAGE = 500; // receipts in one answer
const DAY_MS = 86_400_000;
// A log up to this long is compared from its first byte each time it is opened: that
// takes a fraction of a second.
const SHORT_ENTRIES = 20_000;
const SHORT_RECEIPTS = 500;
const SMALL_BYTES = 4 << 20;
// Requests one receipt may take: the witness can name another last receipt than the
// one kept here, and the proof is then made again from that one.
const MAX_TRIES = 4;
// A new entry may wake a waiting retry, at most this often.
const WAKE_AFTER_MS = 3_000;
const STAYS_MS = 10_000;
export const POLL_MS = 200;
// The new file's entries wait until the old one has been quiet for ROTATE_GRACE_MS, and no process
// is seen that still has it open for writing.
const WATCH_OLD_MS = 600_000;
const HELD_MS = 12_000; // how long a command waits for that
const LINE_MS = 5_000; // and for the end of a line that another program is writing
const WAIT_MS = 25;
const TAIL = 64;
export const MAX_ENTRY = 1 << 20;

export { EntrySplitter } from "./files.js";

// Whether `now` looks like the known entries edited: at least half of what it says, and at
// least two things, were said before. Each counts once, since some lines repeat all day.
function looksEdited(known: HashList, now: HashList): boolean {
  const all = (l: HashList): Set<string> => new Set(Array.from({ length: l.length }, (_, i) => l.at(i).toString("latin1")));
  const had = all(known);
  const says = all(now);
  let kept = 0;
  for (const h of says) if (had.has(h)) kept++;
  return kept >= 2 && kept * 2 >= says.size;
}

// Without a packed file whose plain twin is named too.
function oneOfEach(older: readonly string[]): string[] {
  const plain = new Set(older.map((f) => resolve(f)));
  return older.filter((f) => !(f.endsWith(".gz") && plain.has(resolve(f).slice(0, -3)) && readable(f).bytes.equals(readable(f.slice(0, -3)).bytes)));
}

export interface CoverResult {
  ok: boolean;
  error?: string;
  // How long the witness asked to wait.
  waitMs?: number | undefined;
  // Which of its allowances is used up, and where a plan with its own is sold.
  limit?: string | undefined;
  upgrade?: string | undefined;
}

const ROTATED_HINT = "If this is a new file after a rotation, run once with --rotated <the older file>, once for each file in between, oldest first.";
// What an owner can do when a log gets no more receipts under its ID.
const wayOn = (path: string): string => `If it can't be put back as it was, leave it as it is and go on in a new log that names it: chirindo witness successor --overtaken ${inCommand(path)} <new log>. If no receipt fits it any more, start a new log. Give the new ID to whoever has this one's.`;

// Something passing, a full disk for example, stopped the work halfway: what is held in memory
// may no longer be what is on the disk, so the log has to be opened again. Nothing is lost.
export class Reopen extends Error {}

// Another process took over while this one stood still, and goes on.
export class TakenOver extends Reopen {}

// What stands in the way of an entry at this moment, and can be over in the next. Nothing was written.
export class NotNow extends WitnessLogError {
  constructor(
    text: string,
    readonly forMs: number,
  ) {
    super(EXIT.usage, text);
  }
}

// The log was rotated, and its program may still write to the file before.
class Between extends NotNow {}

// Tries again while something stands in the way, up to the time that this is waited for. The last time
// `last` is true.
export async function inTime<T>(act: (last: boolean) => T, most = Infinity): Promise<T> {
  const from = clock();
  for (let last = false; ; ) {
    try {
      return act(last);
    } catch (e) {
      if (last || !(e instanceof NotNow)) throw e;
      last = clock() - from >= (e instanceof Between ? Math.min(most, e.forMs) : e.forMs);
    }
    await sleep(WAIT_MS);
  }
}

const lasting = (e: unknown): Error => (e instanceof WitnessLogError || e instanceof Reopen ? e : new Reopen((e as Error).message));

// Before anything is made or written: without the witness's key no receipt could be taken in.
export function needKey(dir: string, witness: WitnessOptions | undefined): void {
  mayLookInto(dir);
  const pins = chooseWitness(witness) ?? (hasState(dir) ? loadIdentity(dir).witness : HEADLESS_ORACLE);
  if (pins.keys.length === 0) throw new WitnessLogError(EXIT.unreadable, noKey(pins));
}

// The newest of a log's older files, going by their names.
const newestOlder = (path: string): Rotated | undefined => rotatedFiles(path).filter(surelyOurs).sort(byAge).at(-1);

// Makes the log when it isn't there: like the file that it was before a rotation (`last`, when that
// is known), or else for the user that its private folder belongs to. Its own program has to be able
// to go on with it.
export function makeLog(path: string, last?: Stats): void {
  if (existsSync(path)) return;
  const older = newestOlder(path);
  const like = last ?? (older === undefined ? null : statOrNull(older.path));
  const folder = statOrNull(stateDirFor(path));
  const mode = like === null ? 0o600 : like.mode & 0o777;
  try {
    makeFile(path, like ?? folder, mode);
  } catch (e) {
    const { code } = e as NodeJS.ErrnoException;
    // The older file was packed or put back by another user than the one who keeps this log.
    if (code === "EPERM" && folder?.uid === process.geteuid?.()) return makeFile(path, null, mode);
    if (code === "EPERM") throw new WitnessLogError(EXIT.usage, awayText(path));
    if (code !== "EEXIST") throw e;
    closeSync(openSync(path, "a", mode)); // made meanwhile, or a link to a place where nothing is yet
  }
}

// Of lines that came to an older file when the entries after it were on record already.
export const lateText = (file: string, path: string): string =>
  `Lines were still written to ${file} after the log had moved on. They have no receipts, and a check of all files reads CHANGED from there. Move them from there to the end of ${quoted(basename(path))}: then they get theirs. Make the program reopen its log at rotation.`;

// The same after a rotation that made no new file, when that is certain: the file that was read
// last is there under a name that rotation gives.
export function makeAgain(path: string, last: Place, notice: (text: string) => void): void {
  // It was packed since: then it is known by what it says. An empty one by the file before it.
  const saysTheLast = (f: Rotated): boolean => {
    const dir = stateDirFor(path);
    const from = keptEntries(dir) > last.start ? last.start : (last.starts.at(-1) ?? 0);
    const want = keptContents(dir, from, from === last.start ? undefined : last.start);
    return want.length > 0 && atOnce(startsWith(f.path, want, (e) => e.kept(from + 1, loadIdentity(dir).erased))) !== null;
  };
  if (existsSync(path)) return;
  if (!rotatedFiles(path).some((f) => surelyOurs(f) && (f.id === last.file || saysTheLast(f)))) throw new WitnessLogError(EXIT.usage, awayText(path));
  makeLog(path);
  notice(`${quoted(path)} wasn't there: the log was rotated, and no new file had been made. An empty one was made, for the same user as the older one.`);
}

// What to do when the log's file is away, as it is after a rotation until its program writes again.
export function awayText(path: string): string {
  const last = newestOlder(path);
  return `NOT DONE: there is no file ${quoted(path)}. Nothing was sent.${last === undefined ? "" : ` ${quoted(basename(last.path))} is there. If that is the log, rotated a moment ago, start the program that writes it, or make an empty file for it that the program may write to, and run this again.`}`;
}

export interface OpenWriter {
  path: string;
  // Files that came before `path` and that nothing watched, oldest first.
  older?: readonly string[] | undefined;
  witness?: WitnessOptions | undefined;
  secret?: string | undefined;
  // The log's name under the secret.
  name?: string | undefined;
  // The only log ID that this may go on with or start.
  expect?: string | undefined;
  // The log that this one goes on from.
  before?: string | undefined;
  // The file for its recovery key, at its first use.
  recovery?: string | undefined;
  // To write or find its closing entry: a log that has ended is opened for nothing else.
  ending?: boolean | undefined;
  // To erase these: the filler may stand there already, from a run on another machine, and what was
  // erased before may be back, from a backup.
  erasing?: readonly number[] | undefined;
  // And the older files that were named for it: they count when nothing else tells which belong to the log.
  holding?: readonly string[] | undefined;
  onNotice?: ((text: string) => void) | undefined;
  // Make the file when it isn't there.
  make?: boolean | undefined;
  lock?: Lock | undefined;
  lockWaitMs?: number | undefined;
  // Once a day, compare the log, its hashes and its receipts from their first byte even
  // when the log is long and nothing speaks for a change. Takes seconds for a million entries.
  daily?: boolean | undefined;
}

// Which entries of the log a file begins with: the number of those before its first one, one for
// each part of the log that says the same. `sure`: it has nothing in the place of an erased entry
// but the filler, or what is on record. `whole`: all of that part.
export interface Fit {
  starts: number[];
  sure: boolean;
  whole: boolean;
}

// How far a file was read to a newline, and the hash of all bytes before it.
interface AtLine {
  bytes: number;
  hash: Hash;
}

interface OldFile {
  fd: number;
  offset: number;
  until: number;
  told: boolean; // that lines still came
  foreign: boolean;
  start: number;
  atLine: AtLine;
}

// The one process that asks for receipts: reads the file, keeps the tree.
//
// What is compared with what was recorded, before anything new is signed:
// - On opening, the whole current file: by its hash when `state.json` (under a MAC of the
//   log's key) says how far it was read, else entry by entry with `leaves`. The tree's
//   hashes that new roots are made from, by the last known root. For a short log, once a
//   day with `daily`, and when anything of this doesn't fit: everything from the first
//   byte, entries to `leaves`, `leaves` to the tree, the tree to every receipt.
// - Before each receipt, the whole current file again, if any other program wrote to it
//   since it was last compared.
export class LogWriter {
  readonly dir: string;
  readonly tree: LogStore;
  // Entries covered by a receipt.
  covered = 0;
  // Whether the account key may go to this log's witness.
  readonly accountKey: string | undefined;
  // What the witness signed last for this log, as far as known: the next checkpoint
  // must be shown to extend these entries (spec section 2.1).
  private from = 0;
  // Whether the witness asks for that. An older one doesn't know such a proof.
  private proves = false;
  private toldOld = false;
  readonly witness: KnownWitness;
  private readonly salts: SaltSource;
  // An erasure that is on its way, or was stopped: its entries can say what they said, or not any more.
  begun: ReadonlyMap<number, Erased>;
  private asked: readonly number[] = []; // to be erased now
  private again = false; // what was erased can be back
  private holding: readonly string[] = [];
  tookHolding = false;
  private onRecord: Leaves | undefined;
  private recovery: string | null = null;
  kept!: ProofFile;
  private last: WitnessReceipt | undefined; // the receipt for `from` entries
  private place!: Place;
  private fd = -1;
  private ino = 0n;
  private id = "";
  private offset = 0;
  private tail: Buffer = Buffer.alloc(0); // the last bytes read before `offset`
  private readAt = 0n; // the file's ctime at the last read: nobody can set that one back
  private splitter = new EntrySplitter();
  // The hash of all bytes read, and what it was at the last newline.
  private hash = createHash("sha256");
  private atLine: AtLine = { bytes: 0, hash: createHash("sha256") };
  private file = 0; // counts the files read, and one that was emptied as a new one
  private foreign = true; // another program wrote since the file was last compared
  // Files seen at the path since, still open, and how the one before each lost its name.
  private next: { fd: number; ino: bigint; before: ReturnType<typeof fateOf>; at: number }[] = [];
  private grewAt = 0; // when something was last added to the current file
  // Which process still has the current file open for writing, though another one is at the log's path.
  private heldBy: string | null = null;
  private heldAt = -Infinity;
  private toldHeld = false;
  private sinceAsked = Infinity; // receipts since the witness was asked for newer ones
  // Files read to their end, for a while: lines may still come, and an entry changed in
  // one shows before the next receipt.
  private old: OldFile[] = [];
  private readonly have = new Set<string | undefined>(); // the signatures of the receipts kept
  // Receipts kept that name another one before them than the one held here. Nothing rests on
  // them, nor on any for as many entries or more.
  private loose: WitnessReceipt[] = [];
  private readonly toldAside = new Set<unknown>();
  // The number of the entry that ended the log, once it is known.
  private closedAt: number | undefined;
  // Why nothing more may be signed or remembered: found while a request was on its way.
  private fault: Error | null = null;
  private listing: Promise<void> | null = null;

  private constructor(
    readonly path: string,
    dir: string,
    readonly identity: Identity,
    readonly created: boolean,
    private readonly onNotice: (text: string) => void,
    private readonly lock: Lock,
    named: boolean,
    private readonly ending: boolean,
  ) {
    this.dir = dir;
    this.salts = identity.salts;
    this.begun = readErasing(dir, identity.logId);
    this.tree = new LogStore(dir, this.salts, identity.erased);
    this.witness = new KnownWitness(identity.witness);
    const key = accountKeyOf();
    const { url, name } = identity.witness;
    this.accountKey = named || url === HEADLESS_ORACLE.url ? key : undefined;
    if (key !== undefined && this.accountKey === undefined) {
      onNotice(`$${ACCOUNT_KEY_ENV} was NOT sent: only this log's own folder names the witness ${quoted(name)} at ${quoted(url)}, and a folder can come from anyone. If the key is meant for that witness, name it yourself with --witness ${inCommand(url)} and its key.`);
    }
  }

  static async open(o: OpenWriter): Promise<LogWriter> {
    mustBeALog(o.path);
    const dir = stateDirFor(o.path);
    if (o.lock === undefined) needKey(dir, o.witness);
    const lock = o.lock ?? (await takeLock(dir, o.lockWaitMs ?? 1_000));
    let w: LogWriter | undefined;
    // What is said while it is opened, once each: that can take more than one try.
    let said: Set<string> | null = new Set();
    const notice = (text: string): void => void (said?.add(text) ?? o.onNotice?.(text));
    try {
      const choice = chooseWitness(o.witness);
      if (o.ending !== true) refuseClosed(o.path);
      const proofs = proofFileFor(o.path);
      const proofFor = proofFileLogId(proofs);
      const hasReceipts = lastReceipts(dir, Infinity).length > 0;
      const { identity, created } = loadOrCreateIdentity({ dir, choice, secret: o.secret ?? process.env[SECRET_ENV], name: o.name, expect: o.expect, before: o.before, recovery: o.recovery, proofFor, hasReceipts });
      // Made anew from the secret under another name, before anything was sent.
      if (created && proofFor !== undefined && proofFor !== identity.logId) truncateSync(proofs);
      for (const until = clock() + HELD_MS; ; ) {
        const last = clock() >= until;
        w = new LogWriter(o.path, dir, identity, created, notice, lock, choice !== undefined, o.ending === true);
        w.closedAt = readClosed(dir)?.entry || undefined;
        w.again = o.erasing !== undefined;
        w.asked = o.erasing ?? [];
        w.holding = o.holding ?? [];
        w.recovery = created ? aboutRecovery(identity, o.recovery) : null;
        try {
          await inSlices(w.load(o.older ?? [], o.make === true, o.daily === true, last));
          if (last) w.readNew();
          break;
        } catch (e) {
          if (!(e instanceof NotNow) || last) throw e;
          w.closeFiles();
          w = undefined;
          await sleep(100);
        }
      }
      writeStopped(dir, null);
      return w;
    } catch (e) {
      if (w !== undefined && e instanceof WitnessLogError && (e.exit === EXIT.changed || e.exit === EXIT.shorter)) writeStopped(dir, e);
      if (w !== undefined) w.close();
      else lock.release();
      throw e;
    } finally {
      const all = said;
      said = null;
      for (const t of all) notice(t);
    }
  }

  get logId(): string {
    return this.identity.logId;
  }

  get receipts(): readonly WitnessReceipt[] {
    return this.kept.receipts;
  }

  // What to say when a log starts its record now.
  get news(): string[] {
    return [this.newRecord, this.recovery].filter((t) => t !== null);
  }

  private get newRecord(): string | null {
    const n = this.tree.size;
    if (!this.created || this.identity.secretName !== undefined || n === 0) return null;
    return `NEW RECORD. ${n === 1 ? "Entry 1 was" : `Entries 1 to ${n} were`} written before it; nothing vouches for ${n === 1 ? "it" : "them"} so far. An earlier ID for this log, if you gave one out, isn't continued.`;
  }

  // Whether nobody can have this log's ID yet from an earlier receipt.
  get first(): boolean {
    return this.created || this.receipts.length === 0;
  }

  get unfinished(): boolean {
    return this.splitter.unfinished.length > 0;
  }

  // How many entries the log's older files have.
  get fileStart(): number {
    return this.place.start;
  }

  // The entries of the current file, as they were recorded.
  private get segment(): HashList {
    return this.tree.contents(this.place.start);
  }

  // `last`: a file that may still be written to isn't waited for any longer.
  private *load(older: readonly string[], make: boolean, daily: boolean, last: boolean): Work<void> {
    this.place = readPlace(this.dir, this.identity);
    const since = this.since;
    let sealed = this.place.sealed;
    const short = this.tree.kept <= SHORT_ENTRIES && (sealed?.receipts.count ?? 0) <= SHORT_RECEIPTS;
    if (short || (daily && longAgo(this.place.comparedAll, DAY_MS))) sealed = undefined;
    this.kept = new ProofFile(this.dir, this.identity, sealed?.receipts);
    if (sealed !== undefined && (this.kept.verified < sealed.receipts.count || !this.tree.resume(sealed.entries, sealed.root))) {
      sealed = undefined;
      this.kept = new ProofFile(this.dir, this.identity);
    }
    this.witness.learn(this.kept.handovers);
    for (const r of this.receipts.slice(this.kept.verified)) {
      const fault = receiptFault(r, this.identity, this.witness);
      if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `A receipt kept in ${quoted(this.kept.path)} can't be used: ${fault}.`);
      yield;
    }
    if (this.kept.verified < this.receipts.length) this.loose = this.oneHistory().missing.map((m) => m.namedBy);
    finishWriting(this.dir, [this.path, ...rotatedFiles(this.path).map((f) => f.path), ...older]);
    if (make) makeLog(this.path);
    else makeAgain(this.path, this.place, this.onNotice);
    const before = older.length > 0 ? undefined : this.before(last);
    this.openFile(before);
    this.checkNamed(older);
    older = oneOfEach(older);
    if (this.place.file === null) this.checkOrder(older);
    if (sealed === undefined) this.tree.resume(0, "");
    yield* this.tree.remake();
    if (!(yield* this.holdsAll(this.receipts.slice(this.kept.verified)))) return yield* this.repair(older);
    for (const r of this.receipts) this.fits(r, false);
    this.standOn();
    if (sealed !== undefined) {
      if (yield* this.goOnAfter(sealed, older.length > 0)) {
        this.tellLate(since);
        return this.save();
      }
      // Something is different: `leaves`, which now has to say what, is checked first.
      this.tree.resume(0, "");
      yield* this.tree.remake();
      if (!(yield* this.holdsAll(this.receipts))) return yield* this.repair(older);
    }

    const now = yield* this.whole();
    if (this.place.file === null) {
      // The first time, or `state.json` is lost.
      if (this.receipts.length > 0 && (older.length > 0 || this.same(now) < this.segment.length)) {
        this.rewind();
        return yield* this.repair(older);
      }
      if (this.receipts.length === 0) {
        const beside = rotatedFiles(this.path);
        const named = beside.filter((f) => older.some((o) => realPath(o).replace(/\.gz$/, "") === realPath(f.path).replace(/\.gz$/, "")));
        const others = older.length === 0 && this.tree.size > 0 ? [] : beside.filter((f) => surelyOurs(f) && f.ino !== this.ino && !named.includes(f)).sort(byAge);
        const between = others.filter((f) => named.some((n) => later(f, n)) && readable(f.path).length > 0);
        if (between.length > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${between.map((f) => quoted(basename(f.path))).join(", ")} came in between, going by ${between.length === 1 ? "its name, and wasn't" : "their names, and weren't"} named. Give every older file, oldest first. If ${between.length === 1 ? "it isn't part of the log, move it" : "they aren't part of the log, move them"} to another folder first. Nothing was sent.`);
        if (others.length > 0) this.onNotice(`${others.map((f) => quoted(basename(f.path))).join(", ")} ${others.length === 1 ? "isn't" : "aren't"} part of this record: it begins with ${quoted(basename(older[0] ?? this.path))}. An older file can only be taken in now, before the first receipt, with --rotated.`);
        yield* this.tree.replace(new HashList()); // nothing vouched for what a stopped process left
        this.place.start = 0;
        this.place.starts = [];
        const files: Entries[] = [];
        for (const f of older) files.push((yield* entriesOf(f, true)).hashes);
        const all = new Entries();
        for (const f of [...files, now]) all.append(f);
        this.takeOver(all);
        for (const f of files) {
          yield* this.add(f);
          this.endFile();
        }
      }
      yield* this.goOnIn(now);
    } else {
      yield* this.afterGap(now, older, since);
      this.tellLate(since);
    }
    // Any of them will do: a run finishes what was begun.
    const begun = this.again ? [] : [...this.begun.keys()];
    if (begun.length > 0) this.onNotice(`An erasure of ${begun.length === 1 ? `entry ${begun[0]}` : `${begun.length} entries`} was begun and isn't finished. Finish it with: chirindo witness erase ${inCommand(this.path)} ${begun.slice(0, 20).join(" ")} --yes`);
    this.place.file = this.id;
    this.place.next = this.place.next.slice(0, this.next.length);
    this.place.comparedAll = Date.now();
    this.save();
  }

  // The file that was read last, when the log was rotated since and a program still has that one open,
  // however long this waits. Then this goes on there, as if it had been watching all the time.
  private before(last: boolean): number | undefined {
    const { file, next } = this.place;
    const now = statSync(this.path, { bigint: true, throwIfNoEntry: false });
    if (file === null || file.endsWith(".0") || now === undefined || fileId(now) === file) return undefined;
    const files = rotatedFiles(this.path);
    const old = files.find((f) => f.id === file);
    if (old === undefined || !stillWritten(old.path)) return undefined;
    if (!last) throw new NotNow("", HELD_MS);
    const fd = openSync(old.path, "r");
    // Those that were seen in between.
    const between = files.filter((f) => next.includes(f.id)).sort((a, b) => next.indexOf(a.id) - next.indexOf(b.id));
    this.next = between.map((f) => ({ fd: openSync(f.path, "r"), ino: f.ino, before: "rotated", at: clock() }));
    this.place.next = between.map((f) => f.id);
    return fd;
  }

  // Whether the tree has the entries before the current file, and what these receipts say.
  private *holdsAll(receipts: readonly WitnessReceipt[]): Work<boolean> {
    if (this.tree.size < this.place.start) return false;
    for (const r of receipts) {
      if (!heldBy(this.tree, r)) return false;
      yield;
    }
    return true;
  }

  // The hashes kept here are damaged or lost, or older than the log. The log's own files replace
  // them, if they are what the receipts say: those that are named, or that stand beside it.
  private *repair(older: readonly string[]): Work<void> {
    const now = yield* this.whole();
    const beside = byName(this.path, oneOfEach(rotatedFiles(this.path).filter((f) => surelyOurs(f) && f.ino !== this.ino).map((f) => f.path)));
    let alone: LogTree | undefined;
    let odd: number | undefined;
    for (const files of older.length > 0 || beside === null ? [older] : [[], beside]) {
      const read = new Entries();
      const starts: number[] = [];
      for (const f of files) {
        starts.push(read.length);
        read.append((yield* entriesOf(f, true)).hashes);
      }
      const start = read.length;
      read.append(now);
      const gone = this.newlyErased(read, 1);
      const known = new Map([...this.gone, ...gone.map((e) => [e.entry, e] as const)]);
      const all = this.asKept(this.toItsEnd(read, 1), 1, undefined, known);
      const t = new LogTree();
      yield* sealInto(t, all, this.salts, new Map([...this.identity.erased, ...gone.map((e) => [e.entry, e] as const)]));
      if (this.receipts.length === 0 || !this.receipts.every((r) => heldBy(t, r))) {
        if (files.length === 0) alone = t;
        odd = [...read.erased(1, this.logId).keys()].find((n) => !known.has(n));
        continue;
      }
      if (gone.length > 0) this.forget(gone);
      yield* this.tree.replace(all);
      this.onRecord = undefined;
      for (const r of this.receipts) this.fits(r);
      this.standOn();
      this.place = { ...this.place, start, ...(files.length > 0 ? { starts } : {}), file: this.id, next: [], comparedAll: Date.now() };
      return this.save();
    }
    if (odd !== undefined) this.notByUs(odd);
    if (this.place.start === 0 && alone !== undefined) for (const r of this.receipts) this.fits(r, true, alone);
    throw new WitnessLogError(EXIT.unreadable, `${quoted(join(this.dir, "leaves"))} is damaged. Run once with every older file of the log: --rotated <file>, oldest first.`);
  }

  // Goes on where the last process stopped, when the same file still begins with exactly
  // the bytes it had read. False when it has to be compared entry by entry.
  private *goOnAfter(sealed: Sealed, named: boolean): Work<boolean> {
    const { bytes, sha256 } = sealed.read;
    // A new file with the same beginning is the log saved anew (a database export), if
    // nothing beside it could be the file read last.
    if (named || this.place.next.length > this.next.length || (this.place.file !== this.id && rotatedFiles(this.path).length > 0)) return false;
    const at = fstatSync(this.fd, { bigint: true }).ctimeNs;
    for (const c of chunksOf(this.fd, 0, bytes)) {
      this.hash.update(c);
      this.passed(c);
      yield;
    }
    if (this.offset !== bytes || this.hash.copy().digest("hex") !== sha256) return this.rewind();
    this.atLine = { bytes, hash: this.hash.copy() };
    const now = yield* this.read();
    const known = this.tree.contents(sealed.entries);
    if (this.asKept(now, sealed.entries + 1).sameUpTo(known) < known.length) return this.rewind();
    yield* this.add(now.slice(known.length));
    this.place.file = this.id;
    this.readAt = at;
    this.foreign = false;
    return true;
  }

  private rewind(): false {
    this.openFile(this.fd);
    return false;
  }

  // Every entry of the current file, from its first byte.
  private *whole(): Work<Entries> {
    const now = yield* this.read();
    this.foreign = false;
    return now;
  }

  // Goes on after a time in which nothing watched the log. `now` are the entries of the
  // file that is at its path.
  private *afterGap(now: Entries, older: readonly string[], since: bigint): Work<void> {
    const same = this.same(now);
    const seg = this.segment;
    const sameFile = this.place.file === this.id;
    const goesOn = sameFile && same === seg.length;
    const files = rotatedFiles(this.path).filter((f) => f.ino !== this.ino);
    const beside = this.beside(files);
    // Beside the same file, only a program that copies the log and empties it can have put a new part.
    const copied = (f: Rotated): boolean => (surelyOurs(f) || beside.files.some((g) => g.name.how === f.name.how && beside.onRecordAs(g.path) !== null)) && BigInt(f.id.split(".")[1]!) >= since && beside.begins(f) && beside.isNew(f);
    if (older.length === 0 && goesOn && !beside.files.some(copied)) return yield* this.add(now.slice(same));
    const readings = yield* beside.readings(now, sameFile, this.place.file, this.place.next, since);
    if (older.length > 0) return yield* this.takeNamed(beside, older, readings, now);
    const [r, ...more] = readings;
    if (r === undefined) {
      const packed = files.find((f) => surelyOurs(f) && beside.entries(f) === null);
      if (packed !== undefined) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(relative(dirname(resolve(this.path)), packed.path))} can't be read here, and the log's entries from number ${this.place.start + 1} on may be in it. Nothing was sent. Unpack it, or pack it with gzip, and run this again.`);
      this.differs(now);
    }
    if (more.length > 0 && this.holding.length > 0) {
      this.tookHolding = true;
      return yield* this.takeNamed(beside, this.holding, readings, now);
    }
    if (more.length > 0) this.unsure(beside, readings, now);
    const copies = beside.files.filter((f) => !r.fresh.includes(f) && copied(f)).map((f) => quoted(basename(f.path)));
    if ((sameFile || r.byId) && copies.length > 0) this.onNotice(`${copies.join(", ")} came since the last run and says what the log's newest file begins with, so it was taken for a copy. If the log was copied and then emptied instead, lines are missing from its record now. Rotating by rename loses none.`);
    if (r.fresh.length === 0) return yield* this.add(now.slice(same));
    if (!r.byId && (seg.length === 0 || this.looksEdited(now))) this.unsure(beside, readings, now);
    if (r.fresh.slice(1).some((f) => !this.place.next.includes(f.id))) this.unsure(beside, readings, now);
    yield* this.goOnWith(r.fresh.map((f) => f.path), now);
  }

  // When the record was written last.
  private get since(): bigint {
    return statSync(join(this.dir, "state.json"), { bigint: true, throwIfNoEntry: false })?.mtimeNs ?? 0n;
  }

  // Older files that are on record, and got more lines since.
  private tellLate(since: bigint): void {
    const beside = this.beside(rotatedFiles(this.path).filter((f) => f.ino !== this.ino && f.mtime >= since));
    for (const f of beside.files) if (beside.onRecordAs(f.path)?.late === true) this.onNotice(lateText(quoted(basename(f.path)), this.path));
  }

  private beside(files: readonly Rotated[]): Beside {
    const { size } = this.tree;
    const { start, starts, here, written, alone } = this.place;
    return new Beside({ size, start, starts, here, written: written === undefined ? undefined : BigInt(written), alone: alone === true, contents: (from, to) => this.tree.contents(from, to), asKept: (e, first) => this.asKept(e, first) }, files);
  }

  // Refuses files with --rotated that can't be meant.
  private checkNamed(older: readonly string[]): void {
    const refuse = (why: string): never => {
      throw new WitnessLogError(EXIT.usage, `NOT DONE: ${why} Nothing was sent.`);
    };
    const seen = new Set<string>();
    for (const f of older) {
      const st = statSync(f, { bigint: true, throwIfNoEntry: false });
      if (st === undefined) refuse(`there is no file ${quoted(f)}.`);
      const id = `${st!.dev} ${st!.ino}`;
      if (fileId(st!) === this.id) refuse(`${quoted(f)} is the log's current file. --rotated takes the older ones.`);
      if (seen.has(id)) refuse(`${quoted(f)} was named twice.`);
      seen.add(id);
    }
  }

  private checkOrder(older: readonly string[]): void {
    const files = rotatedFiles(this.path);
    older.map((f) => files.find((b) => b.path === resolve(f))).forEach((r, i, all) => {
      const before = all[i - 1];
      if (r !== undefined && before !== undefined && wrongWay(before, r)) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(basename(r.path))} is older than ${quoted(basename(before.path))}, going by their names and their times. Name the oldest first. Nothing was sent.`);
    });
  }

  // Takes in the files that somebody named, oldest first. Those that are on record already say
  // where the others belong, and nothing else.
  private *takeNamed(beside: Beside, older: readonly string[], readings: readonly Reading[], now: Entries): Work<void> {
    const paths = older.map((f) => beside.plain(resolve(f))).filter((f, i, all) => all.indexOf(f) === i && beside.entries({ path: f })?.length !== 0);
    for (const f of paths) if (beside.entries({ path: f }) === null) yield* entriesOf(f, true); // says why
    const place = beside.placeOf(paths, now);
    const fresh = paths.slice(place ?? 0);
    const agreed = readings.find((r) => r.fresh.length === fresh.length && r.fresh.every((f, i) => f.path === fresh[i]));
    if (agreed === undefined) this.checkOrder(older);
    if (this.place.file === this.id && agreed === undefined && fresh.length > 0 && this.same(now) === this.segment.length) throw new WitnessLogError(EXIT.usage, `NOT DONE: the log's file is still the one that was read last, so nothing came between that ${quoted(basename(fresh[0]!))} could hold. Nothing was sent. Run it without --rotated.`);
    if (place == null) {
      const known = paths.map((f) => ({ f, on: beside.onRecordAs(f) })).filter((x) => x.on !== null);
      if (known.length === 0) return yield* this.goOnWith(paths, now); // says how it differs
      const { f, on } = known.at(-1)!;
      const all = `Name every file that the log has had, from entry 1 on, oldest first, also one that isn't beside it any more.`;
      throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(basename(f))} says what is on record as ${on!.from === on!.to ? `entry ${on!.from}` : `entries ${on!.from} to ${on!.to}`}${on!.late ? ", and lines that were added to it later, which can't be put on record any more" : ""}. ${place === null ? `It isn't certain whether it is that file or a later one. ${all}` : "Leave it out, and name those that came after it, oldest first."} Nothing was sent.`);
    }
    const last = beside.files.find((f) => f.path === (fresh[0] ?? paths.at(-1)));
    const left = last === undefined ? [] : this.leftOut(beside, last, [...paths, ...(agreed?.known ?? []).map((f) => f.path)]);
    if (left.length > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${left.map((f) => quoted(basename(f.path))).join(", ")} came in between and ${left.length === 1 ? "wasn't" : "weren't"} named. Give every older file, oldest first. If ${left.length === 1 ? "it isn't" : "they aren't"} part of the record, move ${left.length === 1 ? "it" : "them"} to another folder first.`);
    if (place > 0) this.onNotice(`${paths.slice(0, place).map((f) => quoted(basename(f))).join(", ")} ${place === 1 ? "is" : "are"} on record already, and nothing was added from ${place === 1 ? "it" : "them"}.`);
    if (fresh.length > 0) return yield* this.goOnWith(fresh, now);
    yield* this.add(now.slice(this.same(now)));
  }

  // Files that aren't among `but` and can hold entries that aren't on record: their names say that
  // they came after this one; or before it, when it isn't surely the one read last, and they
  // were written since the record was.
  private leftOut(beside: Beside, last: Rotated, but: readonly string[]): Rotated[] {
    const missed = (f: Rotated): boolean => last.id !== this.place.file && later(last, f) && beside.missed(f);
    return beside.files.filter((f) => surelyOurs(f) && (later(f, last) || missed(f)) && !but.includes(f.path) && beside.entries(f)?.length !== 0).sort(byAge);
  }

  // Asks whoever runs the log which of these is so. Each command brings about just what it is for.
  private unsure(beside: Beside, readings: readonly Reading[], now: Entries | null, when = "while nothing watched it"): never {
    const shown = (f: string): string => relative(dirname(resolve(this.path)), f);
    const names = [...new Map(readings.flatMap((r) => r.fresh).map((f) => [f.path, f])).values()].sort(byAge).map((f) => quoted(shown(f.path))).join(", ");
    const log = `chirindo witness ${inCommand(this.path)}`;
    const command = (r: Reading): string | undefined =>
      [r.fresh, [...r.known, ...r.fresh]].map((l) => l.map((f) => f.path)).filter((l) => beside.placeOf(l, now) === l.length - r.fresh.length).map((l) => `${log} ${l.map((f) => `--rotated ${inCommand(join(dirname(this.path), shown(f)))}`).join(" ")}`)[0];
    // A packed one that stands beside its plain one goes with it, or it would be asked about next.
    const list = (files: readonly Rotated[], twins = true): string => files.flatMap((f) => [f.path, ...(twins && existsSync(`${f.path}.gz`) ? [`${f.path}.gz`] : [])]).map((f) => quoted(shown(f))).join(", ");
    // Never left out by a command alone: whoever forgot one would lose what it holds.
    const others = (r: Reading): Rotated[] => this.leftOut(beside, r.fresh[0]!, [...r.fresh, ...r.known].map((f) => f.path));
    const all = [...new Map([...beside.files.filter((f) => surelyOurs(f) || f.name.number < 0), ...readings.flatMap((r) => r.fresh)].map((f) => [f.path, f])).values()].sort(byAge);
    const aside = `move ${list(all)} to another folder, not one beside the log, and run: ${log}`;
    const head = `NOT DONE: the log was rotated ${when}, and it isn't certain which files belong to it: ${names}. A wrong one would spoil its record, so nothing was sent.`;
    const only = readings.length === 1 && others(readings[0]!).length === 0 ? command(readings[0]!) : undefined;
    if (only !== undefined) {
      const edited = now !== null && !readings[0]!.byId && this.segment.length > 0 && this.looksEdited(now) ? ` If ${quoted(basename(this.path))} was changed instead, and ${names} is a copy from before, put that copy back in its place.` : "";
      throw new WitnessLogError(EXIT.usage, `${head} Name those that do, oldest first, once: ${only}${edited !== "" ? edited : this.segment.length === 0 ? `\nIf none does: ${aside}` : ""}`);
    }
    const from = this.place.start + 1;
    const lines = readings.map((r) => {
      if (r.fresh.length === 0) return `If nothing was rotated, and the log was only moved, copied or saved anew: ${aside}`;
      const out = others(r);
      const those = `${r.fresh.map((f) => quoted(shown(f.path))).join(", then ")} ${r.fresh.length === 1 ? "holds" : "hold"} the log's entries from number ${from} on${out.length === 0 ? "" : `, and ${list(out, false)} nothing of them`}`;
      return `If ${those}: ${out.length === 0 || command(r) === undefined ? "" : `move ${list(out)} to another folder, not one beside the log, and run: `}${command(r) ?? "that can't be told apart from what is on record. Bring the older files back beside the log, from entry 1 on, and run this again. If they are gone for good, this record can't go on: keep it as it is, start a new log under another name, and give its ID to whoever has this one's."}`;
    });
    throw new WitnessLogError(EXIT.usage, `${head} Run once what is true. A wrong answer can't be taken back, so ask somebody who knows if you don't:\n${lines.join("\n")}`);
  }

  // Takes in the rest of these files, the first of which was being read, and then the
  // current file as a new one.
  private *goOnWith(files: readonly string[], now: Entries): Work<void> {
    let left = this.segment.length;
    const open = files.find(stillWritten);
    if (open !== undefined) throw new NotNow(`NOT DONE: the log was rotated a moment ago, and a program may still write to ${quoted(open)}. Nothing was sent. Run this again in a moment. If it stays so, make that program reopen its log, or restart it.`, HELD_MS);
    for (const f of files) {
      const { hashes } = yield* entriesOf(f, true);
      const ok = left === 0 ? 0 : this.same(hashes);
      if (ok < left) {
        if (ok === 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(f)} isn't the file that holds the log's entries from number ${this.place.start + 1} on. Nothing was sent.`);
        const n = this.place.start + ok + 1;
        if (hashes.isFiller(ok) && [now, ...files.map((x) => atOnce(entriesOf(x, true)).hashes)].some((e) => e.notices(1, this.logId).some((x) => x.entry === n && x.leaf.equals(this.tree.leaf(n - 1))))) this.notByUs(n, files);
        throw new WitnessLogError(EXIT.changed, `CHANGED: ${quoted(f)} should go on from entry ${this.place.start + 1}, and it differs from entry ${this.place.start + ok + 1} on. Nothing was sent.`);
      }
      if (f !== files[0]) this.endFile();
      left = 0;
      yield* this.add(hashes.slice(ok));
    }
    yield* this.newFile(now, files.map((f) => `${quoted(basename(f))} read to the end`).join(", "), "");
  }

  // What comes now is another file's.
  private endFile(): void {
    if (this.tree.size > this.place.start) this.place.starts.push(this.place.start);
    this.place.start = this.tree.size;
  }

  private *newFile(now: Entries, how: string, ending: string): Work<void> {
    this.endFile();
    this.place.file = this.id;
    const next = this.tree.size + 1;
    this.save(true); // before its entries: they must not be taken for the last file's
    yield* this.add(now);
    if (next > 1) this.onNotice(`The log was rotated${how === "" ? "" : ` (${how})`}. The same record goes on from entry ${next}. Keep the older files: whoever checks the log needs them all.${ending}`);
  }

  private notByUs(n: number, older: readonly string[] = []): never {
    throw new WitnessLogError(EXIT.changed, `CHANGED: entry ${n} was erased, and a later entry announces it, signed with this log's key. Nothing here did that. If you did it on another machine, or put back an older ${quoted(dirname(this.dir))}, run: chirindo witness erase ${inCommand(this.path)} ${n} --yes${older.map((f) => ` --rotated ${inCommand(f)}`).join("")}. If you didn't, somebody else has this log's key. Nothing more is sent. ${wayOn(this.path)}`);
  }

  private differs(now: Entries): never {
    const first = this.place.start;
    const same = this.same(now);
    const n = first + same + 1;
    const again = `chirindo witness erase ${inCommand(this.path)}`;
    if (this.identity.erased.has(n) && same < now.length) throw new WitnessLogError(EXIT.changed, `CHANGED: entry ${n} was erased here, and this file has something else in its place. Is it an older copy of the log? Put the newer one back, or erase it there too: ${again} ${n} --yes. Nothing more is sent. ${ROTATED_HINT}`);
    if (now.erased(first + 1, this.logId).has(n)) this.notByUs(n);
    const seg = this.segment;
    const last = this.asKept(Entries.of(this.splitter.end()), n);
    if (same === now.length && seg.length === same + 1 && last.length === 1 && last.at(0).equals(seg.at(same))) throw new WitnessLogError(EXIT.usage, `NOT DONE: the last line of ${quoted(this.path)}, entry ${first + same + 1}, has lost its line break. Nothing else is missing. Give it one and run this again: echo >> ${inCommand(this.path)}`);
    if (same === now.length) throw new WitnessLogError(EXIT.shorter, `SHORTER: ${this.tree.size} entries were recorded and ${first + now.length} are left. Nothing more is sent for this log. ${ROTATED_HINT} ${wayOn(this.path)}`);
    throw new WitnessLogError(EXIT.changed, `CHANGED: from entry ${first + same + 1} on, the log is not what was recorded. Nothing more is sent: a new receipt would vouch for the changed log. ${ROTATED_HINT} ${wayOn(this.path)}`);
  }

  // Throws when the log no longer is what this receipt was signed for. `compare` is false
  // for one that was compared already.
  private fits(r: WitnessReceipt, compare = true, tree: HashTree = this.tree): void {
    const n = countOf(r);
    if (r["fork"] === "true") throw new WitnessLogError(EXIT.changed, forked(n, this.path));
    if (n > tree.size) throw new WitnessLogError(EXIT.shorter, `SHORTER: the witness saw ${n} entries on ${r["received_at"]} and ${tree.size} are here. Nothing was sent. ${tree.size === 0 ? "If the log's disk is gone, bring back a copy of the log." : ROTATED_HINT} ${wayOn(this.path)}`);
    if (compare && !heldBy(tree, r)) throw new WitnessLogError(EXIT.changed, `CHANGED: ${n === 1 ? "entry 1" : `at least one of entries 1 to ${n}`} is not what the witness saw on ${r["received_at"]}. Nothing was sent. ${wayOn(this.path)}`);
  }

  private signedFor(r: WitnessReceipt): void {
    this.covered = this.from = countOf(r);
    this.last = r;
    this.proves = r["extends_count"] !== undefined;
  }

  // The first number of entries for which nothing here can be relied on.
  private get unsound(): number {
    return this.loose.reduce((n, r) => Math.min(n, countOf(r)), Infinity);
  }

  // Goes by the last receipt that can be relied on.
  private standOn(): void {
    this.covered = this.from = 0;
    this.last = undefined;
    const { unsound } = this;
    for (const r of this.receipts) {
      this.have.add(r["signature"]);
      if (countOf(r) >= this.covered && countOf(r) < unsound) this.signedFor(r);
    }
  }

  // Throws when the receipts kept show that the witness signed two versions of this log.
  private oneHistory(): History {
    const history = oneHistory(this.receipts);
    const { contradictions } = history;
    if (contradictions[0] !== undefined) throw new WitnessLogError(EXIT.unreadable, `STOPPED: the witness contradicts itself: ${contradictions[0].why}. That is its fault and not this log's. Both receipts are in ${quoted(basename(this.kept.path))}: keep that file, it shows this to anyone. Nothing more is sent for this log.`);
    return history;
  }

  // Whether what a receipt says it extends is the receipt held here (spec section 2.1).
  private follows(r: WitnessReceipt): boolean {
    const named = extendsIn(r);
    if (!named) return true; // an older witness, which says nothing
    const is = (x: WitnessReceipt): boolean => countOf(x) === named.count && objectHash(x) === named.sha256;
    if (this.loose.length === 0 && this.last !== undefined && is(this.last)) return true;
    const n = countOf(r);
    const known = this.receipts.filter((x) => countOf(x) < n && !this.loose.includes(x));
    return (named.count === 0 || known.some(is)) && !known.some((x) => countOf(x) > named.count && extendsIn(x));
  }

  // Goes by a receipt that is kept here, if it follows the one before it.
  private rely(r: WitnessReceipt): boolean {
    const was = this.loose;
    this.loose = was.filter((x) => x !== r);
    if (!this.follows(r)) {
      this.loose = [...this.loose, r];
      return false;
    }
    if (countOf(r) >= this.covered && countOf(r) < this.unsound) this.signedFor(r);
    return true;
  }

  // Refuses the first of the receipts that can't be placed, now that everything was asked
  // for. It stays in the proof file: it is signed, and shows the witness's fault.
  private refuse(): never {
    const r = this.loose.reduce((a, b) => (countOf(b) < countOf(a) ? b : a));
    this.standOn();
    this.note();
    this.oneHistory();
    const named = extendsIn(r)!;
    throw new WitnessLogError(EXIT.unreadable, `STOPPED: the witness's receipt for ${countOf(r)} entries says that it extends one for ${named.count} that neither this log holds nor the witness lists (${named.sha256}). Ask the witness why. Nothing more is sent for this log.`);
  }

  // Takes in the receipt that was just signed, after the one that it names.
  private async goesOn(r: WitnessReceipt, stop?: AbortSignal): Promise<CoverResult> {
    // Not the one held here: an answer was lost, or another copy of this very log got it.
    if (!this.follows(r)) {
      const asked = await this.ask(stop);
      if (!asked.ok) return asked;
    }
    let mine = this.receipts.find((x) => x["signature"] === r["signature"]);
    if (mine === undefined) this.keep((mine = r));
    if (r["fork"] === "true") throw new WitnessLogError(EXIT.changed, forked(countOf(r), this.path));
    if (!this.rely(mine)) this.refuse();
    return { ok: true };
  }

  // Notes where each file of a rotated log begins, so that newer files can be checked
  // without the older ones.
  private noteFiles(): void {
    for (const s of [...this.place.starts, this.place.start]) {
      if (s > 0 && s < this.tree.size && !this.kept.hasNoted(s + 1)) this.kept.note(fileLine(this.tree, s + 1, basename(this.path)));
    }
  }

  // Asks for changes of the witness's key and keeps those that count.
  private async learnKeys(stop?: AbortSignal): Promise<boolean> {
    const fresh = await this.witness.ask(undefined, stop);
    if (!this.lock.mine()) throw new TakenOver();
    this.kept.addHandovers(fresh);
    for (const h of fresh) this.onNotice(`The witness ${quoted(this.witness.name)} changed its signing key to ${h["to_key_id"]} from ${h["effective_at"]} on (${h["reason"]!.replace("_", " ")}). The change is signed as this version expects, and is kept with the receipts.`);
    return fresh.length > 0;
  }

  // Whether this log has the entries that the receipt was signed for.
  private holds(r: WitnessReceipt): boolean {
    return heldBy(this.tree, r);
  }

  private takeIn(r: WitnessReceipt): void {
    this.fits(r);
    this.keep(r);
    this.rely(r);
  }

  private keep(r: WitnessReceipt): void {
    this.noteFiles();
    this.kept.addReceipt(r);
    this.have.add(r["signature"]);
  }

  private openFile(fd?: number): void {
    try {
      this.fd = fd ?? openSync(this.path, "r");
    } catch (e) {
      throw new WitnessLogError(EXIT.usage, `Can't read ${quoted(this.path)}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
    }
    const st = fstatSync(this.fd, { bigint: true });
    if (!st.isFile()) throw new WitnessLogError(EXIT.usage, `${quoted(this.path)} is not a file.`);
    this.ino = st.ino;
    this.id = fileId(st);
    this.file++;
    this.offset = 0;
    this.tail = Buffer.alloc(0);
    this.splitter = new EntrySplitter();
    this.hash = createHash("sha256");
    this.atLine = { bytes: 0, hash: this.hash.copy() };
  }

  // Reads what the open file has beyond `offset`.
  private *read(): Work<Entries> {
    const out = new Entries();
    // Taken first: what is written meanwhile makes the next look a closer one.
    this.readAt = fstatSync(this.fd, { bigint: true }).ctimeNs;
    for (const c of chunksOf(this.fd, this.offset)) {
      out.take(this.took(c));
      this.lock.touch();
      yield;
    }
    return out;
  }

  private took(c: Buffer): Buffer[] {
    const nl = c.lastIndexOf(10) + 1;
    if (nl > 0) {
      this.hash.update(c.subarray(0, nl));
      this.atLine = { bytes: this.offset + nl, hash: this.hash.copy() };
    }
    this.hash.update(c.subarray(nl));
    this.passed(c);
    return this.splitter.push(c);
  }

  private passed(c: Buffer): void {
    this.offset += c.length;
    this.tail = Buffer.from(c.length >= TAIL ? c.subarray(c.length - TAIL) : Buffer.concat([this.tail, c]).subarray(-TAIL));
  }

  private *add(fresh: Entries): Work<void> {
    if (fresh.length === 0) return;
    if (!this.lock.mine()) throw new TakenOver();
    const first = this.tree.size + 1;
    fresh = this.toItsEnd(fresh, first);
    this.takeOver(fresh, first);
    const known = this.gone;
    const wrong = fresh.notices(first, this.logId).find((e) => e.entry < first && !known.has(e.entry) && !e.leaf.equals(this.tree.leaf(e.entry - 1)));
    if (wrong !== undefined) throw new WitnessLogError(EXIT.changed, `CHANGED: entry ${wrong.by} says, signed with this log's key, that entry ${wrong.entry} was erased, and names it wrongly. Nothing here did that, so somebody else has this log's key. Nothing more is sent. ${wayOn(this.path)}`);
    yield* this.tree.add(this.asKept(fresh, first));
  }

  // These without what stands behind the line that ends the log, but for announcements of
  // erasures: a receipt for more would make the log read CHANGED for ever.
  private toItsEnd(fresh: Entries, first: number): Entries {
    this.closedAt ??= fresh.closing(first, this.identity.header);
    if (this.closedAt === undefined) return fresh;
    if (!this.ending) throw new ClosedLog(`entry ${this.closedAt} of this log ends it, and names the log that it goes on in`, `Write to that one. If nobody finished that here: chirindo witness successor ${inCommand(this.path)} <new log>.`);
    const notices = new Set(fresh.notices(first, this.logId).map((n) => n.by));
    let n = Math.max(0, this.closedAt - first + 1);
    while (n < fresh.length && notices.has(first + n)) n++;
    return fresh.slice(0, n);
  }

  // How many entries of the current file, from its first, are the ones on record.
  private same(now: Entries): number {
    const kept = this.asKept(now, this.place.start + 1);
    return kept.sameUpTo(this.segment);
  }

  // Adds what a file has beyond the current file's entries on record, which must be there.
  private *goOnIn(now: Entries): Work<void> {
    const { length } = this.segment;
    if (this.same(now) < length) this.differs(now);
    yield* this.add(now.slice(length));
  }

  private looksEdited(now: Entries): boolean {
    return looksEdited(this.segment, this.asKept(now, this.place.start + 1));
  }

  // These as they are kept beside the log. In the place of an entry that was erased here, or whose
  // erasure was begun, the filler counts as what is on record. `again`: anything does, for an entry
  // that is erased: nothing here can tell any more what it said.
  private asKept(e: Entries, first: number, again = this.again, gone = this.gone): HashList {
    const later = e.later(first, this.logId);
    if (later !== undefined) throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${unknownKind(later)} Update the package.`);
    const kept = e.kept(first, gone);
    if (!again || this.identity.erased.size === 0) return kept;
    const out = Buffer.from(kept.bytes);
    for (const [n, { leaf }] of this.identity.erased) if (n >= first && n < first + e.length) leaf.copy(out, (n - first) * HASH);
    return new HashList(out);
  }

  // What is on record for these entries.
  private get gone(): Leaves {
    if (this.begun.size === 0 && this.asked.length === 0) return this.identity.erased;
    const open = (): number[] => [...this.begun.keys(), ...this.asked].filter((n) => n <= this.tree.kept && !this.identity.erased.has(n));
    return (this.onRecord ??= new Map([...this.identity.erased, ...open().map((n) => [n, { leaf: this.tree.contents(n - 1, n).at(0) }] as const)]));
  }

  // What isn't on record here can have been erased before it was: the log's notices say so. What is
  // on record is not taken for erased: whoever else has the log's key could take it out that way.
  private newlyErased(all: Entries, first: number): Erased[] {
    return [...all.erased(first, this.logId, this.begun).values()].filter((e) => !this.identity.erased.has(e.entry) && e.entry > this.tree.kept);
  }

  private takeOver(all: Entries, first = 1): void {
    const gone = this.newlyErased(all, first);
    if (gone.length > 0) this.forget(gone);
  }

  // Takes what these entries said, and what a guess at it could be tested with, out of
  // everything that is kept beside the log. Can be repeated.
  private forget(gone: readonly Erased[]): void {
    dropSalts(this.dir, this.identity, gone);
    this.onRecord = undefined;
    this.tree.blank();
    this.kept.dropErased();
  }

  // Notes what is to be erased, and announces what no entry of the log announces yet. Returns
  // the numbers of the entries that do.
  async beginErasure(fresh: readonly Omit<Erased, "line">[], known: readonly Erased[]): Promise<number[]> {
    const { header, privateKey } = this.identity;
    const erased = [...known];
    for (let i = 0; i < fresh.length; i += NOTICE_ENTRIES) {
      const some = fresh.slice(i, i + NOTICE_ENTRIES);
      const line = noticeLine(header, some, privateKey);
      erased.push(...some.map((e) => ({ ...e, line })));
    }
    writeErasing(this.dir, erased);
    this.begun = new Map(erased.map((e) => [e.entry, e]));
    this.onRecord = undefined;
    const lines = [...new Set(erased.map((e) => e.line))];
    const numbers = (): number[] => {
      const all = this.tree.contents(0);
      return lines.map((line) => {
        const hash = contentHash(Buffer.from(line));
        for (let i = all.length - 1; i >= 0; i--) if (all.has(i, hash)) return i + 1;
        return 0;
      });
    };
    let by = numbers();
    if (by.includes(0)) {
      lines.forEach((line, i) => void (by[i] === 0 && appendLine(this.path, Buffer.from(line))));
      // The log may have been rotated at this very moment. What its program still writes to the file
      // before comes first.
      const until = clock() + ROTATE_GRACE_MS + 1_000;
      while ((this.readNew(), this.rotating) && clock() < until) await new Promise((go) => setTimeout(go, 100));
      if (this.rotating) this.readNew(0);
      by = numbers();
      if (by.includes(0)) throw new Error("the announcement was written but not found in the log afterwards");
    }
    for (const e of erased) this.kept.addNotice(e.line);
    return by.sort((a, b) => a - b);
  }

  // Once none of the log's files says any more what these entries said.
  endErasure(): void {
    // The hash of the file as it was would let a guess at an entry be tested.
    this.place.sealed = undefined;
    writePlace(this.dir, this.identity, this.place);
    this.forget([...this.begun.values()].filter((e) => !this.identity.erased.has(e.entry)));
    sweep(this.dir);
    dropNote(this.dir);
    if (Number(fstatSync(this.fd).size) >= this.offset) {
      this.rewind();
      atOnce(this.goOnIn(atOnce(this.whole())));
    }
    this.readNew();
    this.save();
    this.begun = new Map();
    this.asked = [];
    writeErasing(this.dir, []);
  }

  // Which of the log's entries a file has from its first one on. Null when it has others. The file
  // that is being read is known by itself: it may have more by now. Any other that has more than a
  // part of the log is another file that begins the same.
  fitOf(e: Entries, id: string): Fit | null {
    const all = [...this.place.starts, this.place.start];
    const { size } = this.tree;
    if (e.length === 0) return null;
    const lengthOf = (from: number): number => (all[all.lastIndexOf(from) + 1] ?? size) - from;
    const parts = (id === this.id ? [this.place.start] : [...new Set(all)].filter((from) => e.length <= lengthOf(from))).filter((from) => lengthOf(from) > 0);
    for (const again of this.identity.erased.size === 0 ? [false] : [false, true]) {
      const fits = parts.filter((from) => {
        const n = Math.min(e.length, lengthOf(from));
        if (!again && !e.isFiller(0) && !this.tree.contents(from, from + 1).has(0, e.at(0))) return false;
        return this.asKept(e.slice(0, n), from + 1, again).bytes.equals(this.tree.contents(from, from + n).bytes);
      });
      const whole = fits.filter((from) => e.length >= lengthOf(from));
      if (fits.length > 0) return { starts: whole.length > 0 ? whole : fits, sure: !again, whole: whole.length > 0 };
    }
    return null;
  }

  // The file that holds an entry: the number of entries before it, and where it ends. Null
  // when that isn't known any more.
  fileOf(entry: number): { from: number; to: number; current: boolean } | null {
    const starts = [...this.place.starts, this.place.start];
    const i = starts.filter((s) => s < entry).length - 1;
    return i < 0 ? null : { from: starts[i]!, to: starts[i + 1] ?? this.tree.size, current: i === starts.length - 1 };
  }

  // Whether another file is at the log's path whose entries aren't on record yet, since the one before
  // may still be written to.
  get rotating(): boolean {
    return this.next.some((n) => fstatSync(n.fd).size > 0);
  }

  // Why they aren't.
  get between(): string {
    const heldBy = this.fd < 0 ? null : writerOf(fstatSync(this.fd));
    return heldBy === null
      ? `the log was rotated a moment ago, and its program may still write to the older file. What stands in the new one goes on record after that`
      : `the log was rotated, and process ${heldBy} still has the older file open for writing. A line that it adds there comes before those in the new file, so none of these goes on record until it has reopened the log or ended`;
  }

  // Goes on in the file that is at the log's path now, to write there. Not while the one before may
  // still be written to: its lines come first.
  enter(): void {
    if (!existsSync(this.path)) makeLog(this.path, fstatSync(this.fd));
    this.readNew(ROTATE_GRACE_MS, true);
    if (this.next.length > 0) throw new Between(this.between, HELD_MS);
  }

  // Takes in what was added since the last call, through a rotation too. Throws
  // CHANGED or SHORTER when the file was rewritten: a rewritten log must not get
  // another receipt. `into`: goes on in a new file also while that is empty.
  readNew(graceMs = ROTATE_GRACE_MS, into = graceMs === 0): void {
    if (this.fault !== null) throw this.fault;
    try {
      this.look(graceMs, into);
    } catch (e) {
      throw (this.fault = lasting(e));
    }
  }

  private look(graceMs: number, into: boolean): void {
    this.lateLines();
    this.lookForNext();
    const st = fstatSync(this.fd, { bigint: true });
    if (Number(st.size) < this.offset || !this.tailStands()) {
      if (this.next.length === 0) return this.emptied();
    } else if (this.next.length === 0 && Number(st.size) === this.offset && st.ctimeNs !== this.readAt) this.compareAll(); // the same length and a new time: written over in place, or only touched
    const before = this.offset;
    this.take();
    if (this.next.length === 0) return;
    if (this.offset > before) this.grewAt = clock();
    if (!into && this.next.length === 1 && fstatSync(this.next[0]!.fd).size === 0) return; // nothing to go on with yet
    // One that was saved anew, or deleted, holds nothing of the log any more.
    if (graceMs > 0 && !(into && this.next[0]!.before !== "rotated") && this.mayGrow(graceMs)) return;
    atOnce(this.replaced());
    if (this.next.length > 0) this.look(graceMs, into);
  }

  // Whether the program that wrote the current file may not write to the next one yet.
  private mayGrow(graceMs: number): boolean {
    const now = clock();
    if (now - Math.max(this.grewAt, this.next[0]!.at) < graceMs) return true;
    if (this.heldBy !== null && now - this.heldAt < 1_000) return true;
    this.heldBy = writerOf(fstatSync(this.fd));
    this.heldAt = now;
    if (this.heldBy !== null && !this.toldHeld) {
      this.toldHeld = true;
      this.onNotice(`${this.between[0]!.toUpperCase()}${this.between.slice(1)}.`);
    }
    return this.heldBy !== null;
  }

  // Another file at the log's path is opened as soon as it is seen: from then on it is
  // known by itself, wherever rotation moves it.
  private lookForNext(): void {
    const newest = this.next.at(-1) ?? { fd: this.fd, ino: this.ino };
    const st = statSync(this.path, { bigint: true, throwIfNoEntry: false });
    if (st === undefined || st.ino === newest.ino) return; // or moved away and not made again yet
    let fd: number;
    try {
      fd = openSync(this.path, "r");
    } catch {
      return;
    }
    const seen = fstatSync(fd, { bigint: true });
    if (seen.ino === newest.ino) return closeSync(fd);
    this.next.push({ fd, ino: seen.ino, before: fateOf(newest.fd, this.path), at: clock() });
    this.place.next.push(fileId(seen));
    this.save();
  }

  private take(): void {
    const fresh = atOnce(this.read());
    if (fresh.length > 0) this.foreign = true;
    atOnce(this.add(fresh));
  }

  // False when the bytes before `offset` are no longer the ones read there: the file
  // was emptied and has already grown past where it was.
  private tailStands(): boolean {
    if (this.tail.length === 0) return true;
    const b = Buffer.alloc(this.tail.length);
    return readSync(this.fd, b, 0, b.length, this.offset - b.length) === b.length && b.equals(this.tail);
  }

  // Compares the current file with what was read from it: by its hash, and only when that
  // differs entry by entry, since blank lines and line ends don't count.
  private compareAll(): void {
    const at = fstatSync(this.fd, { bigint: true }).ctimeNs;
    if (atOnce(this.stands()) === true) {
      this.readAt = at;
      return;
    }
    this.rewind();
    atOnce(this.goOnIn(atOnce(this.whole())));
  }

  // Whether the current file, or an older one, still begins with exactly the lines that
  // were read. Null when the current one was replaced meanwhile.
  private *stands(old?: OldFile): Work<boolean | null> {
    const { file } = this;
    const { bytes, hash } = old === undefined ? this.atLine : old.atLine;
    const want = hash.copy().digest();
    const h = createHash("sha256");
    if (old === undefined) this.foreign = false;
    else old.foreign = false;
    for (const c of chunksOf(old === undefined ? this.fd : old.fd, 0, bytes)) {
      h.update(c);
      yield;
      if (old === undefined && this.file !== file) return null;
    }
    return h.digest().equals(want);
  }

  // Nothing is signed for a log in which an old entry was changed meanwhile. A large file
  // that only this process wrote to needs no look: any other write shows by its time.
  private async compareBeforeSigning(): Promise<void> {
    for (const o of [...this.old]) {
      if (!o.foreign || (await inSlices(this.stands(o)))) continue;
      const s = new EntrySplitter();
      const now = new Entries();
      for (const c of chunksOf(o.fd, 0, o.atLine.bytes)) now.take(s.push(c));
      const was = this.tree.contents(o.start, o.start + now.length);
      const same = this.asKept(now, o.start + 1).sameUpTo(was);
      if (same < was.length) throw new WitnessLogError(EXIT.changed, `CHANGED: entry ${o.start + same + 1}, in the file before the current one, is not what was recorded. Nothing more is sent: a new receipt would vouch for the changed log. ${wayOn(this.path)}`);
    }
    if (this.atLine.bytes <= SMALL_BYTES) this.foreign = true; // it takes no time
    while (this.foreign) {
      const same = await inSlices(this.stands());
      if (same === null) continue;
      if (!same) {
        this.readNew(); // emptied, perhaps
        this.compareAll();
      }
      break;
    }
  }

  // The file was cut to a shorter one in place, as `copytruncate` does after copying.
  private emptied(): void {
    this.rewind();
    const now = atOnce(this.whole());
    const seg = this.segment;
    let copy = "";
    if (seg.length > 0) {
      const beside = this.beside(rotatedFiles(this.path));
      const readings = atOnce(beside.readings(null, true, null, [], 0n));
      const [r, ...more] = readings;
      if (r === undefined) this.differs(now);
      if (more.length > 0 || r.fresh.length > 1 || this.looksEdited(now)) this.unsure(beside, readings, now);
      copy = `${quoted(basename(r.fresh[0]!.path))} read to the end`;
      atOnce(this.add(beside.entries(r.fresh[0]!)!.slice(seg.length)));
    }
    atOnce(this.newFile(now, copy, " Lines written while it was copied and emptied may be missing from the record; rotating by rename loses none."));
    this.save();
  }

  // Goes on with the next file that was seen at the log's path, now that the one before
  // has been read to its end. Nothing but those two is read.
  private *replaced(): Work<void> {
    const { fd, before } = this.next.shift()!;
    this.heldBy = null;
    this.toldHeld = false;
    const from = this.ino;
    const since = fstatSync(this.fd, { bigint: true }).mtimeNs;
    this.old.push({ fd: this.fd, offset: this.offset, until: clock() + WATCH_OLD_MS, told: false, foreign: this.foreign, start: this.place.start, atLine: this.atLine });
    const gone = fateOf(this.fd, this.path) === "gone";
    yield* this.add(Entries.of(this.splitter.end()));
    const seg = this.segment;
    this.openFile(fd);
    this.place.next.shift();
    const now = yield* this.whole();
    let packed = false;
    if (gone && seg.length > 0) {
      const beside = this.beside(rotatedFiles(this.path).filter((f) => f.ino !== this.ino));
      const readings = yield* beside.readings(now, false, null, [], 0n);
      if (readings.length > 1 || (readings[0]?.fresh.length ?? 0) > 1) this.unsure(beside, readings, now);
      packed = readings[0]?.fresh.length === 1;
    }
    if (before !== "rotated" && !packed) {
      // The file was written anew under the same name, as an editor or `sed -i` does it,
      // or removed. Was the log edited?
      const same = this.same(now);
      if (seg.length > 0 && same === seg.length) {
        this.place.file = this.id;
        yield* this.add(now.slice(same));
        return this.save();
      }
      if (seg.length > 0 && (gone || this.looksEdited(now))) this.differs(now);
    }
    // Rotated more than once between two looks: another file was written since, and was never
    // seen at the log's path.
    const all = this.beside(rotatedFiles(this.path).filter((f) => f.ino !== this.ino && !this.next.some((n) => n.ino === f.ino)));
    const last = all.files.find((f) => f.ino === from);
    const { read, missed } = all.since(last, since);
    if (missed) {
      const readings = yield* all.readings(null, false, last?.id ?? null, [], since);
      if (readings.length !== 1 || readings[0]!.fresh.some((f) => f !== read)) this.unsure(all, readings, now, "more than once between two looks at it");
    }
    yield* this.newFile(now, last === undefined ? "" : `${quoted(basename(last.path))} read to the end`, "");
    this.save();
  }

  private lateLines(): void {
    this.old = this.old.filter((o) => {
      if (!o.told && fstatSync(o.fd).size > o.offset) {
        o.told = true;
        this.onNotice(lateText("the older file", this.path));
      }
      if (o.foreign || (clock() < o.until && !o.told)) return true;
      closeSync(o.fd);
      return false;
    });
  }

  // Remembers how far everything was compared. `unread`: nothing of the current file is
  // on record yet.
  private save(unread = false): void {
    if (this.fault !== null || !this.lock.mine()) return;
    const { size } = this.tree;
    const { bytes, hash } = unread ? { bytes: 0, hash: createHash("sha256") } : this.atLine;
    this.place.sealed = this.loose.length > 0 ? undefined : { entries: size, root: size === 0 ? "" : this.tree.root().toString("hex"), read: { bytes, sha256: hash.copy().digest("hex") }, receipts: this.kept.seal };
    this.tree.flush();
    this.kept.flush();
    // Its time says up to when no file can have been missed: not while another one waits.
    const state = join(this.dir, "state.json");
    const at = this.next.length === 0 ? undefined : statSync(state, { throwIfNoEntry: false })?.mtimeMs;
    const { mtimeNs } = fstatSync(this.fd, { bigint: true });
    this.place.written = String(mtimeNs);
    this.place.alone = !rotatedFiles(this.path).some((f) => f.mtime === mtimeNs);
    writePlace(this.dir, this.identity, this.place);
    this.place.here = true;
    if (at !== undefined) utimesSync(state, (at - 1) / 1000, (at - 1) / 1000);
  }

  // The same after a receipt came. It is in the proof file already, so a full disk costs only
  // a longer look at the next start.
  private note(): void {
    try {
      this.save();
    } catch {
      /* the last state that was saved still holds */
    }
  }

  // Adds one entry to the log file and returns its number. To be called through inTime.
  append(line: Buffer, last = true): number {
    try {
      this.enter();
    } catch (e) {
      if (!(e instanceof ClosedLog || e instanceof NotNow)) appendLine(this.path, line, last); // the entry is written whatever happens to receipts
      throw e;
    }
    const before = this.tree.size;
    const { file, offset, foreign } = this;
    const written = appendLine(this.path, line, last);
    this.readNew(0);
    if (this.file === file && this.offset === offset + written) this.foreign = foreign; // nobody else wrote
    // Another program may write to the same file, so its lines are skipped over.
    const want = contentHash(line);
    const fresh = this.tree.contents(before);
    for (let i = fresh.length - 1; i >= 0; i--) if (fresh.at(i).equals(want)) return before + i + 1;
    throw new Error("the entry was written but not found in the log afterwards");
  }

  holdsLock(): boolean {
    return this.lock.mine();
  }

  // One receipt for everything recorded so far.
  async cover(timeoutMs = WITNESS_POST_TIMEOUT_MS, stop?: AbortSignal): Promise<CoverResult> {
    if (!this.lock.mine()) throw new TakenOver();
    if ((this.sinceAsked >= ASK_EVERY || this.loose.length > 0) && this.tree.size > this.covered) {
      const asked = await this.ask(stop, this.loose.length > 0);
      if (!asked.ok) return asked;
    }
    const early = [...this.identity.erased.keys()].find((n) => n > this.covered);
    if (early !== undefined) throw new WitnessLogError(EXIT.usage, `NOTHING SENT: entry ${early} says that it was erased, and no receipt covers it, so nobody outside ever saw what stood there.`);
    if (this.tree.size > this.covered) await this.compareBeforeSigning().catch((e: unknown) => {
      throw (this.fault = lasting(e));
    });
    const w = this.witness;
    if (w.key === undefined) throw new WitnessLogError(EXIT.unreadable, noKey(w));
    const target = { baseUrl: w.url, name: w.name, verify: (r: Strings) => w.keyFault(r) === null && w.isCurrent(r), ...(this.accountKey === undefined ? {} : { accountKey: this.accountKey }) };
    const deadline = clock() + timeoutMs;
    let askedKeys = false;
    for (let tries = 1; ; tries++) {
      if (this.fault !== null) throw this.fault;
      const count = this.tree.size;
      if (count === 0 || count === this.covered) return { ok: true };
      try {
        if (this.fd >= 0) fsyncSync(this.fd); // lines other programs wrote, before anyone signs for them
      } catch {
        /* not on this system */
      }
      const cp = buildCheckpointFromHead({ sessionId: this.identity.sessionId, count, lastEntryHash: tagged(this.tree.root(count)) }, this.identity);
      const proof = this.proves && this.from > 0 ? { from_count: this.from, path: this.tree.consistency(this.from, count).map(tagged) } : undefined;
      const out = await witnessCheckpoint(cp, publicKeyFromPrivate(this.identity.privateKey), target, Math.max(1, deadline - clock()), stop, proof);
      if (out.receipt !== null) {
        if (receiptFault(out.receipt, this.identity, w) !== null) return { ok: false, error: "witness_receipt_mismatch" };
        const goes = await this.goesOn(out.receipt, stop);
        if (!goes.ok) return goes;
        this.note();
        this.sinceAsked++;
        if (!this.proves && !this.toldOld) {
          this.toldOld = true;
          this.onNotice(`The witness ${quoted(w.name)} is an older one: it doesn't check that each receipt extends the one before. If a second version of this log is ever signed under this ID, that shows only when the whole log is checked.`);
        }
        return { ok: true };
      }
      if (out.error === "bad_witness_signature" && !askedKeys) {
        askedKeys = true;
        if (await this.learnKeys(stop)) continue; // the same checkpoint gets the same receipt
      }
      if (tries < MAX_TRIES) {
        // Signed under a key that isn't known here: the witness may have changed it.
        if (!askedKeys && out.latest && receiptFault(out.latest, this.identity, w) !== null) {
          askedKeys = true;
          await this.learnKeys(stop);
        }
        if (out.latest !== undefined && this.goOnFrom(out.latest)) {
          if (this.loose.length > 0) {
            const asked = await this.ask(stop, true);
            if (!asked.ok) return asked;
          }
          if (this.from !== proof?.from_count) continue;
        }
        // A witness that was put back to an older version refuses the proof as such. One
        // that knows it never signs without it.
        if (out.error === "bad_request" && proof !== undefined) {
          this.proves = false;
          continue;
        }
      }
      return { ok: false, error: out.error, waitMs: out.waitMs, limit: out.limit, upgrade: out.upgrade };
    }
  }

  // Asks the witness for receipts that aren't kept here, and compares the log with them:
  // those from the last one kept on, and once a day all of them, since a second version
  // of the log would show there. More than one page of those is lookThroughAll's.
  private async ask(stop?: AbortSignal, all = false): Promise<CoverResult> {
    const { identity: id } = this;
    const last = this.receipts.reduce((n, r) => Math.max(n, countOf(r)), 0);
    if (last === 0 || (this.receipts.length < PAGE && this.listDue)) all = true;
    const pages = receiptPages(this.witness.url, id.kid, id.sessionId, {
      stop,
      // The last one's count is asked for again: another version may have as many entries.
      ...(all ? {} : { after: `${last - 1}:sha256:${"f".repeat(64)}` }),
      onWait: (ms, got) => this.onNotice(`The witness asks to wait ${Math.ceil(ms / 1000)} s before it lists more of this log's receipts. ${got} compared so far.`),
    });
    // A secret and a name that another log has too: that shows before anything is sent.
    const first = this.receipts.length === 0 && id.secretName !== undefined;
    const found: WitnessReceipt[] = [];
    let askedKeys = all;
    if (all) await this.learnKeys(stop);
    try {
      for await (const page of pages) {
        if (!this.lock.mine()) throw new TakenOver();
        for (const r of page) {
          const receipt = r as WitnessReceipt;
          if (this.have.has(receipt?.["signature"])) continue;
          let fault = receiptFault(r, id, this.witness);
          if (fault !== null && !askedKeys) {
            askedKeys = true;
            await this.learnKeys(stop);
            fault = receiptFault(r, id, this.witness);
          }
          if (fault !== null) {
            if (this.toldAside.has(receipt?.["signature"])) continue;
            this.toldAside.add(receipt?.["signature"]);
            this.onNotice(`The witness lists a receipt that can't be used, and it is left aside: ${fault}.`);
          } else if (first) {
            if (!this.holds(receipt)) throw new WitnessLogError(EXIT.usage, `NOTHING SENT: this secret and the name ${JSON.stringify(id.secretName)} already belong to another log, or this file isn't the whole log: the witness saw ${countOf(receipt)} entries under this ID by ${receipt["received_at"]}, and this file doesn't go on from them. Give another log a name of its own: --log-name. For the same log, bring back the whole file.`);
            found.push(receipt);
          } else if (this.receipts.length > 0 && !this.holds(receipt)) throw new WitnessLogError(EXIT.changed, forked(countOf(receipt), this.path));
          else this.takeIn(receipt);
        }
      }
    } catch (e) {
      if (e instanceof NoList) return e.waitMs === undefined ? { ok: false, error: "witness_unreachable" } : { ok: false, error: "witness_busy", waitMs: e.waitMs };
      throw e;
    }
    for (const r of found) this.takeIn(r);
    if (this.loose.length > 0) {
      for (const r of [...this.loose].sort((a, b) => countOf(a) - countOf(b))) this.rely(r);
      if (this.loose.length > 0) return all ? this.refuse() : this.ask(stop, true);
      this.standOn();
    }
    this.sinceAsked = 0;
    if (all) this.place.askedAll = Date.now();
    this.note();
    return { ok: true };
  }

  private get listDue(): boolean {
    return longAgo(this.place.askedAll, DAY_MS);
  }

  // Once a day, the witness's whole list for a log with many receipts. It can take
  // minutes, so it goes on beside the receipts and holds none up.
  lookThroughAll(stop: AbortSignal): Promise<void> {
    if (this.listing !== null) return this.listing;
    if (!this.listDue || this.receipts.length < PAGE) return Promise.resolve();
    this.place.askedAll = Date.now(); // one try a day, also when it doesn't get through
    this.save();
    return (this.listing = this.ask(stop, true).then(() => {}).finally(() => (this.listing = null)));
  }

  // The witness signed nothing because its last receipt for this log isn't the one the
  // checkpoint was made from: an answer was lost, or the log is written elsewhere too.
  // False when what it names can't be used.
  private goOnFrom(latest: unknown): boolean {
    if (!this.lock.mine()) throw new TakenOver();
    if (latest === null && this.from === 0) return false;
    if (latest !== null && receiptFault(latest, this.identity, this.witness) !== null) return false;
    if (latest === null || countOf(latest as WitnessReceipt) < this.from) {
      throw new WitnessLogError(EXIT.unreadable, `STOPPED: the witness no longer holds its receipt for ${this.from} entries of this log${latest === null ? "" : `: it names one for ${countOf(latest as WitnessReceipt)} as its last`}. Those kept in ${quoted(basename(this.kept.path))} still count: ask the witness why. Another receipt would contradict them, so nothing more is sent for this log.`);
    }
    const r = latest as WitnessReceipt;
    if (countOf(r) > this.tree.size) throw new WitnessLogError(EXIT.shorter, `SHORTER: the witness already signed for ${countOf(r)} entries of this log and ${this.tree.size} are here. Another copy of the log is ahead of this one, or entries were removed here. Nothing was sent. ${wayOn(this.path)}`);
    if (!this.holds(r)) throw new WitnessLogError(EXIT.changed, forked(countOf(r), this.path));
    if (!this.have.has(r["signature"])) this.takeIn(r);
    this.proves = true;
    return true;
  }

  receiptFor(entry: number): ActionReceipt | null {
    if (!Number.isSafeInteger(entry) || entry < 1 || entry > this.tree.size) throw new WitnessLogError(EXIT.usage, `This log has ${this.tree.size} entries.`);
    const { unsound } = this;
    const r = coveringReceipt(unsound === Infinity ? this.receipts : this.receipts.filter((x) => countOf(x) < unsound), entry);
    if (r === undefined) return null;
    const salt = this.salts.salt(entry);
    const one = buildActionReceipt(this.tree, this.identity, entry, r, salt);
    if (holdsTogether(one)) return one;
    // `tree` is damaged where nothing had looked yet.
    this.tree.resume(0, "");
    atOnce(this.tree.remake());
    const again = buildActionReceipt(this.tree, this.identity, entry, r, salt);
    if (!holdsTogether(again)) throw new WitnessLogError(EXIT.unreadable, `${quoted(join(this.dir, "leaves"))} was damaged while in use. Start again: it is then made from the log's own files.`);
    return again;
  }

  close(): void {
    this.closeFiles();
    this.lock.release();
  }

  private closeFiles(): void {
    for (const fd of [this.fd, ...this.old.map((o) => o.fd), ...this.next.map((n) => n.fd)]) if (fd >= 0) closeSync(fd);
    this.fd = -1;
    this.old = [];
    this.next = [];
    this.tree.close();
  }
}

function heldBy(tree: HashTree, r: WitnessReceipt): boolean {
  return countOf(r) <= tree.size && tagged(tree.root(countOf(r))) === r["last_entry_hash"];
}

function forked(n: number, path: string): string {
  return `FORKED: the witness already holds a different record of ${n === 1 ? "entry 1" : `entries 1 to ${n}`} under this log's ID. Two copies of the log are being written, or its key was used elsewhere. Stopped: a log ID belongs to one log in one place. If this is the true one, leave it as it is and go on in a new log that says so: chirindo witness successor --overtaken ${inCommand(path)} <new log>. Give the new ID to whoever has this one's.`;
}

export function accountKeyOf(): string | undefined {
  const k = process.env[ACCOUNT_KEY_ENV]?.trim();
  if (k === undefined || k === "") return undefined;
  if (!isWitnessAccountKey(k)) throw new WitnessLogError(EXIT.usage, `$${ACCOUNT_KEY_ENV} is not ho_live_ followed by 64 lowercase hex characters.`);
  return k;
}

// What stands behind the last line break of a file.
export function lineLeftOpen(path: string): Buffer {
  const fd = openSync(path, "r");
  try {
    const { size } = fstatSync(fd);
    const b = Buffer.alloc(Math.min(size, 1 << 16));
    let end = Buffer.alloc(0);
    for (let to = size; to > 0; to -= b.length) {
      const from = Math.max(0, to - b.length);
      const part = b.subarray(0, readSync(fd, b, 0, to - from, from));
      const nl = part.lastIndexOf(10);
      // Of a long line its beginning is enough.
      end = Buffer.concat([part.subarray(nl + 1), end]).subarray(0, OWN_START);
      if (nl >= 0) break;
    }
    return end;
  } finally {
    closeSync(fd);
  }
}
const OWN_START = 4_096;
// How a line begins that this package was writing when the disk was full or the power went.
const OWN = /^\{"(?:time":"[0-9T:.-]{23}Z","action|entry":"\d+","log_id|erased":\[\{"entry)":/;
export const isOwnStart = (part: Buffer): boolean => OWN.test(part.toString("latin1"));
// Where this process had to stop in the middle of a line, by the file.
const stoppedAt = new Map<string, number>();

// Written to the disk before it returns: the witness must not sign for a line that a
// power cut then takes away. Returns how many bytes it was. A line that another program hasn't
// finished is never cut or gone on with. Of this package's own a part can stand there for good:
// when that was so for a while (`last`), it is an entry of its own.
export function appendLine(path: string, line: Buffer, last = true): number {
  if (line.includes(10) || line.includes(13)) throw new Error("an entry is one line");
  if (line.length === 0) throw new Error("an entry can't be empty");
  if (line.length > MAX_ENTRY) throw new Error(`an entry can hold at most ${MAX_ENTRY} bytes`);
  makeLog(path);
  const fd = openSync(path, constants.O_RDWR | constants.O_APPEND);
  try {
    const st = fstatSync(fd, { bigint: true });
    const size = Number(st.size);
    const end = Buffer.alloc(1);
    const open = size > 0 && readSync(fd, end, 0, 1, size - 1) === 1 && end[0] !== 10;
    if (open && stoppedAt.get(fileId(st)) !== size && !(last && isOwnStart(lineLeftOpen(path)))) {
      throw new NotNow(`NOT RECORDED: another program is in the middle of a line at the end of ${quoted(path)}. An entry put there now would cut that line in two, so nothing was written. Try again in a moment. If no program is writing that line any more, end it: echo >> ${inCommand(path)}\nA program that writes in blocks leaves its log so nearly all the time. Make it write whole lines, for example with jq --unbuffered, grep --line-buffered or stdbuf -oL.`, LINE_MS);
    }
    const bytes = Buffer.concat([Buffer.from(open ? "\n" : ""), line, Buffer.from("\n")]);
    let at = 0;
    try {
      while (at < bytes.length) at += writeSync(fd, bytes, at);
    } catch (e) {
      const now = fstatSync(fd).size;
      const part = Buffer.alloc(Math.max(0, Math.min(now - size, bytes.length)));
      readSync(fd, part, 0, part.length, size);
      const ours = part.length > 0 && now === size + part.length && part.equals(bytes.subarray(0, part.length));
      if (ours) stoppedAt.set(fileId(st), now);
      // It isn't cut off again: another program may have written behind it since.
      const half = !ours && at === 0 ? "" : " Part of its line stands at the end of the file and stays there: it counts as an entry of its own once a line follows it, and the next entry begins on a new line.";
      throw new Error(`NOT RECORDED: the entry could not be written to ${quoted(path)} (${(e as NodeJS.ErrnoException).code ?? (e as Error).message}).${half}`);
    }
    fsyncSync(fd);
    return bytes.length;
  } finally {
    closeSync(fd);
  }
}

// "at 00:00 UTC (in 5 h 12 min)", or "in 45 s".
export function when(ms: number, now = Date.now()): string {
  const minutes = Math.ceil(ms / 60_000);
  if (minutes <= 2) return `in ${Math.ceil(ms / 1000)} s`;
  // Midnight as the witness counts it, whatever this clock says of the last minute.
  const at = new Date(now + ms + 60_000).toISOString().slice(11, 16);
  const h = Math.floor(minutes / 60);
  return `at ${/^00:0[0-2]$/.test(at) ? "00:00" : new Date(now + ms).toISOString().slice(11, 16)} UTC (in ${h > 0 ? `${h} h ` : ""}${minutes % 60} min)`;
}

const LIMITS: Record<string, string> = {
  all_free: "the free limit for everybody together is used up",
  log_key: "today's free allowance for this log is used up",
  address: "today's free allowance for this network address is used up",
  network: "today's free allowance for the network that this address belongs to is used up, by its addresses together",
  new_keys_per_address: "this network address has started as many new free logs as it may today",
  new_keys_per_network: "the network that this address belongs to has started as many new free logs as it may today",
  new_keys: "the free limit for logs that are new today is used up",
  recent_keys: "the free limit for logs that the witness has known for only a few days is used up. The rest of the day's is kept for older logs",
};

// Why there is no receipt, until when, and what can be done about it.
export function explain(r: CoverResult | undefined, url?: string): string {
  const error = r?.error;
  const wait = r?.waitMs;
  const spent = (what: string): string => {
    const start = wait === undefined ? "at 00:00 UTC" : when(wait);
    return `${what}, and starts again ${start}. The entries are safe in the log, and the next receipt covers them.${r?.upgrade === undefined ? "" : ` For a receipt now, use a plan key (${r.upgrade}).`}`;
  };
  switch (error) {
    case undefined:
    case "witness_unreachable":
    case "witness_timeout":
      return `the witness${url === undefined ? "" : ` at ${quoted(url)}`} could not be reached`;
    case "witness_busy":
      return `the witness${url === undefined ? "" : ` at ${quoted(url)}`} asked to wait${wait === undefined ? "" : `; the next request may go ${when(wait)}`}`;
    case "witness_unavailable":
      return r?.limit === undefined && r?.upgrade === undefined ? "the witness's store is down at the moment" : spent(LIMITS[r.limit ?? ""] ?? LIMITS["all_free"]!);
    case "witness_key_unconfigured":
      return "the witness has no signing key for logs at the moment";
    case "quota_exceeded":
      return spent(LIMITS[r?.limit ?? ""] ?? "today's allowance for this log or account is used up");
    case "RATE_LIMITED":
      return `too many requests from this network address in the last minute${wait === undefined ? "" : `; the next may go ${when(wait)}`}`;
    case "bad_witness_response":
    case "bad_witness_signature":
    case "witness_receipt_mismatch":
      return "the answer was not a receipt from the witness this log names. Check the witness's address, key and name";
    case "count_behind_latest":
    case "other_log_at_count":
    case "consistency_proof_required":
    case "consistency_from_count_mismatch":
    case "consistency_proof_invalid":
      return `the witness says that this log doesn't extend the last version it signed (${error}), without showing one that differs from this log`;
    case "pacing":
      return `this log asked for many receipts in a short time${wait === undefined ? "" : `; the next may go ${when(wait)}`}`;
    default:
      return /^[A-Za-z0-9_]+$/.test(error) ? `the witness refused (${error})` : `the receipt could not be handled here (${error})`;
  }
}

// Ends with one full stop.
export const sentence = (s: string): string => (/[.!?]$/.test(s) ? s : `${s}.`);

// A fifth of a day's quota at once and the rest over the day, just inside it.
export function paceFor(quota: number): { burst: number; refillSeconds: number } {
  const burst = Math.floor(quota / 5);
  return { burst, refillSeconds: Math.ceil(86_400 / (0.79 * quota)) };
}

export interface PumpOptions {
  burst?: number | undefined;
  refillSeconds?: number | undefined;
  onCovered?: ((count: number, receivedAt: string) => void) | undefined;
  onTrouble?: ((why: string, retryInMs: number) => void) | undefined;
  // The log is busier than its receipts may be asked for: the next request goes in `nextInMs`.
  onPaced?: ((nextInMs: number) => void) | undefined;
}

// Keeps asking for receipts while entries wait for one, within the pacing above.
export class Pump {
  private burst: number;
  private refillMs: number;
  private loop: Promise<void> | null = null;
  private closed = false;
  private wake: (() => void) | null = null;
  private pausedFor: "retry" | "told" | "pacing" | null = null;
  private pausedUntil = 0;
  private triedAt = 0;
  private readonly stop = new AbortController();
  private readonly since = clock();
  private asked = false;
  private readonly waiters = new Set<{ entry: number; until: number; done: (ok: boolean) => void }>();
  // Why the last request brought no receipt.
  private last: CoverResult | undefined;
  private toldAt = 0;
  // Set when the log must get no more receipts (it was changed, or is forked).
  fatal: Error | undefined;

  constructor(
    private readonly log: LogWriter,
    private readonly o: PumpOptions = {},
  ) {
    const pace = this.pace(log.accountKey === undefined ? null : (readQuota(log.dir, log.accountKey) ?? SMALLEST_QUOTA));
    this.burst = pace.burst;
    this.refillMs = pace.refillMs;
  }

  private pace(quota: number | null): { burst: number; refillMs: number } {
    const p = quota === null ? { burst: BURST, refillSeconds: REFILL_SECONDS } : paceFor(quota);
    return { burst: this.o.burst ?? p.burst, refillMs: (this.o.refillSeconds ?? p.refillSeconds) * 1000 };
  }

  // Asks once a day how much the account's plan allows.
  private async learnQuota(): Promise<void> {
    const key = this.log.accountKey;
    if (key === undefined || this.asked || readQuota(this.log.dir, key) !== null) return;
    this.asked = true;
    const quota = await fetchWitnessQuota(this.log.witness.url, key, this.stop.signal);
    if (quota === null) return;
    writeQuota(this.log.dir, key, quota);
    Object.assign(this, this.pace(quota));
  }

  kick(): void {
    if (this.loop !== null || this.closed || this.fatal !== undefined) return;
    this.loop = this.run().finally(() => {
      this.loop = null;
      // An entry may have come in between the loop's last look and its end.
      if (this.log.tree.size > this.log.covered) this.kick();
    });
  }

  fail(e: Error): void {
    this.fatal = e;
    try {
      if (e instanceof WitnessLogError) writeStopped(this.log.dir, e);
    } catch {
      /* a full disk: whoever opens the log finds the same */
    }
    this.wake?.();
    this.release();
  }

  // Resolves true when a receipt covers `entry`; false after `timeoutMs`, or sooner
  // when it is clear that none will come in that time.
  waitFor(entry: number, timeoutMs: number): Promise<boolean> {
    if (this.log.covered >= entry) return Promise.resolve(true);
    if (this.fatal !== undefined) return Promise.resolve(false);
    if ((this.pausedFor === "pacing" || this.pausedFor === "told") && this.pausedUntil - clock() > timeoutMs) return Promise.resolve(false);
    return new Promise((resolve) => {
      const w = {
        entry,
        until: clock() + timeoutMs,
        done: (ok: boolean) => {
          clearTimeout(timer);
          this.waiters.delete(w);
          resolve(ok);
        },
      };
      const timer = setTimeout(() => w.done(false), timeoutMs);
      this.waiters.add(w);
      if (this.pausedFor === "retry") {
        if (clock() - this.triedAt >= WAKE_AFTER_MS) this.wake?.();
        else if (this.pausedUntil - clock() > timeoutMs) w.done(false);
      }
      this.kick();
    });
  }

  private failed(r: CoverResult): void {
    this.last = r.ok ? undefined : r;
    this.toldAt = clock();
  }

  // Why there is no receipt now, with the time still to go.
  get why(): CoverResult {
    const { last } = this;
    if (last === undefined) return { ok: false, error: "witness_timeout" };
    return last.waitMs === undefined ? last : { ...last, waitMs: Math.max(1_000, last.waitMs - (clock() - this.toldAt)) };
  }

  private release(): void {
    for (const w of [...this.waiters]) w.done(w.entry <= this.log.covered);
  }

  private async run(): Promise<void> {
    let failures = 0;
    this.learnQuota().catch(() => {});
    while (!this.closed && this.fatal === undefined && this.log.tree.size > this.log.covered) {
      const r = await this.once(WITNESS_POST_TIMEOUT_MS);
      if (r === null) return;
      if (typeof r === "number") {
        this.failed({ ok: false, error: "pacing", waitMs: r });
        // Whoever can wait until then goes on waiting.
        for (const w of [...this.waiters]) if (w.until < clock() + r) w.done(false);
        this.o.onPaced?.(r);
        await this.pause("pacing", r);
        continue;
      }
      if (r.ok) {
        failures = 0;
        this.last = undefined;
        this.o.onCovered?.(this.log.covered, this.log.receipts.at(-1)!["received_at"]!);
        for (const w of [...this.waiters]) if (w.entry <= this.log.covered) w.done(true);
        continue;
      }
      if (this.closed) return;
      this.failed(r);
      const own = Math.min(RETRY_FIRST_MS * 5 ** failures, RETRY_MAX_MS);
      const wait = Math.max(own, Math.min(r.waitMs ?? 0, TOLD_MAX_MS));
      failures++;
      // One quick second try, then whoever waits is told.
      if (failures > 1 || wait > own) {
        this.release();
        this.o.onTrouble?.(explain(r, this.log.witness.url), wait);
      }
      await this.pause(wait > own ? "told" : "retry", wait);
    }
    if (!this.closed && this.fatal === undefined) this.lookThroughAll();
  }

  // Not in a process that is there for one entry only: it would never get far.
  private lookThroughAll(): void {
    if (clock() - this.since < STAYS_MS) return;
    this.log.lookThroughAll(this.stop.signal).catch((e: Error) => {
      if (e instanceof WitnessLogError || e instanceof Reopen) this.fail(e);
    });
  }

  // One request. A number: how long until one may go. Null: never again.
  private async once(timeoutMs: number): Promise<CoverResult | number | null> {
    let turn = false;
    try {
      const wait = takeTurn(this.log.dir, this.burst, this.refillMs);
      if (wait > 0) return wait;
      turn = true;
      this.triedAt = clock();
      const r = await this.log.cover(timeoutMs, this.stop.signal);
      if (!r.ok) returnTurn(this.log.dir, this.burst);
      return r;
    } catch (e) {
      if (turn) returnTurn(this.log.dir, this.burst);
      if (e instanceof WitnessLogError || e instanceof Reopen) {
        this.fail(e);
        return null;
      }
      return { ok: false, error: (e as Error).message };
    }
  }

  // Never keeps the process alive by itself: close() is what waits.
  private pause(why: "retry" | "told" | "pacing", ms: number): Promise<void> {
    this.pausedFor = why;
    this.pausedUntil = clock() + ms;
    return new Promise((done) => {
      const timer = setTimeout(() => this.wake?.(), ms);
      timer.unref();
      this.wake = () => {
        clearTimeout(timer);
        this.wake = null;
        this.pausedFor = null;
        done();
      };
    });
  }

  // One last receipt if one may be asked for, then stops. True when nothing waits.
  async close(timeoutMs = WITNESS_POST_TIMEOUT_MS): Promise<boolean> {
    this.closed = true;
    this.wake?.();
    const deadline = setTimeout(() => this.stop.abort(), timeoutMs);
    if (this.loop !== null) {
      let timer: NodeJS.Timeout | undefined; // cleared, or a process with nothing else to do waits for it
      await Promise.race([this.loop, new Promise((r) => (timer = setTimeout(r, timeoutMs)))]);
      clearTimeout(timer);
    }
    if (this.loop === null && this.fatal === undefined && this.log.tree.size > this.log.covered && !this.stop.signal.aborted) {
      const r = await this.once(Math.min(timeoutMs, WITNESS_POST_TIMEOUT_MS));
      if (r !== null) this.failed(typeof r === "number" ? { ok: false, error: "pacing", waitMs: r } : r);
    }
    clearTimeout(deadline);
    this.release();
    return this.log.tree.size === this.log.covered;
  }
}

export interface Recorded {
  // The entry's number in the log, from 1. Null when it isn't known yet: another
  // process asks for this log's receipts and hasn't read the entry.
  entry: number | null;
  // The exact line written, without its newline. The receipt is for these bytes.
  line: string;
  // The entry's own receipt, or null while it waits for one (`why` says why). Ask
  // for it again with waitFor(entry); recording the action again would make a second
  // entry.
  receipt: ActionReceipt | null;
  why?: string;
  // About how long until one can come, when that is known.
  waitMs?: number;
}

// What `record(..., { require: true })` rejects with: the entry is in the log.
export class NoReceiptError extends WitnessLogError {
  constructor(readonly recorded: Recorded) {
    super(EXIT.waiting, `The entry is in the log${recorded.entry === null ? "" : ` (number ${recorded.entry})`} and has no outside receipt yet: ${sentence(recorded.why ?? "")} Don't record it again: ask with waitFor.`);
    this.name = "NoReceiptError";
  }
}

export interface RecordOptions {
  // Reject with NoReceiptError instead of returning without a receipt. Use it before
  // a step that must not happen unrecorded: no receipt, no refund.
  require?: boolean;
  // How long to wait for the receipt. Default 10,000. It returns sooner when it is
  // clear that none will come in that time.
  timeoutMs?: number;
}

export interface OpenOptions {
  witness?: WitnessOptions;
  // 64 random hex characters. The same secret and log name give the same log ID
  // on any machine; without one the key is made at random and kept beside the log.
  // It brings back the ID, not the log: use it for a log that can be written out
  // again whole, and in one place at a time.
  secret?: string;
  // The log's name under that secret, when it isn't the file's own: two logs need two.
  name?: string;
  // The only log ID that this may go on with: it never starts another record then.
  id?: string;
  // At the log's first use: a file somewhere else, which gets a new recovery key. Only that key
  // can then name the log that goes on from this one. It can't be added later.
  recoveryKey?: string;
  // At most this many receipts in a burst, then one every `refillSeconds`.
  burst?: number;
  refillSeconds?: number;
  // Told about rotations and other things worth knowing. Default: standard error.
  onNotice?: (text: string) => void;
}

export interface Asked {
  receipt: ActionReceipt | null;
  // Why there is none, and about how long until one can come, when that is known.
  why: string;
  waitMs?: number | undefined;
}

export interface WitnessedLog {
  readonly logId: string;
  // Writes one entry and waits for its receipt. The entry is written whatever
  // happens; it rejects when the log was changed or forked, since it then gets no more
  // receipts.
  record(action: unknown, o?: RecordOptions): Promise<Recorded>;
  // The same for an entry you wrote as a line yourself.
  recordLine(line: string, o?: RecordOptions): Promise<Recorded>;
  // An entry's receipt if there is one by now.
  receipt(entry: number): ActionReceipt | null;
  // Waits for the receipt of an entry already recorded. Null when none came.
  waitFor(entry: number, timeoutMs?: number): Promise<ActionReceipt | null>;
  // The same, with the reason when none came.
  askFor(entry: number, timeoutMs?: number): Promise<Asked>;
  // Waits up to 10 seconds for a last receipt and releases the log.
  close(): Promise<void>;
}

// The last line of a refusal that came before the entry was written.
export const NOT_RECORDED = "NOT RECORDED: the entry was not written to the log.";

const GUEST_LOOKS_MS = 2_000;

// Opens a log and makes it if it isn't there. Several processes may open the same
// log: the first asks for the receipts, the others write and wait for theirs, and
// one of them takes over when the first ends.
export async function openWitnessedLog(path: string, o: OpenOptions = {}): Promise<WitnessedLog> {
  const dir = stateDirFor(path);
  mustBeALog(path);
  needKey(dir, o.witness);
  refuseClosed(path);
  statSync(dirname(resolve(path))); // the folder isn't made
  if (existsSync(path)) mayWrite(path);
  const notice = o.onNotice ?? ((t: string) => void process.stderr.write(`chirindo: ${t}\n`));
  let host: { log: LogWriter; pump: Pump; proofs: ProofKeeper } | null = null;
  let closed = false;
  let becoming: Promise<boolean> | null = null;

  // Why the log couldn't be opened again so far.
  let trouble: string | undefined;

  const dropped = (e: unknown): boolean => {
    if (!(e instanceof Reopen) || host === null) return false;
    host.pump.fail(e);
    host.proofs.close();
    host.log.close();
    host = null; // this process writes and waits like any other, until it can open the log again
    if (!(e instanceof TakenOver)) notice(`${sentence((trouble = e.message))} Entries get no receipts until that is over. Then it goes on by itself.`);
    return true;
  };

  const become = (): Promise<boolean> =>
    (becoming ??= (async () => {
      if (host !== null) return true;
      if (closed) return false;
      const lock = tryLock(dir);
      trouble = undefined;
      if (lock === null) return false;
      const log = await LogWriter.open({ path, make: true, witness: o.witness, secret: o.secret, name: o.name, expect: o.id, recovery: o.recoveryKey, onNotice: notice, lock });
      for (const t of log.news) notice(t);
      host = { log, pump: new Pump(log, { burst: o.burst, refillSeconds: o.refillSeconds }), proofs: new ProofKeeper(dir, log.witness, log.kept, () => log.holdsLock(), notice) };
      host.pump.kick(); // entries a stopped process left without a receipt
      return true;
    })().finally(() => (becoming = null)));

  const retry = (): Promise<boolean> =>
    become().catch((e: Error) => {
      if (e instanceof WitnessLogError) throw e;
      trouble = e.message;
      return false;
    });

  // The process that makes the log's key needs a moment before others can read it.
  for (let i = 0; !(await become()) && !hasState(dir); i++) {
    if (i === 100) throw new WitnessLogError(EXIT.unreadable, `Another process holds ${quoted(join(dir, "lock"))} and has made no key.`);
    await sleep(50);
  }
  const { logId } = loadIdentity(dir);
  if (host === null) mustAgree(dir, { witness: o.witness, expect: o.id, name: o.name, recovery: o.recoveryKey, secret: o.secret });

  // Other processes' entries, a rotation and the end of the process that asks for
  // receipts are noticed without a call here.
  let looked = clock();
  const timer = setInterval(() => {
    if (host === null) {
      if (clock() - looked < GUEST_LOOKS_MS) return;
      looked = clock();
      retry().catch(() => {});
      return;
    }
    const { log, pump } = host;
    if (pump.fatal !== undefined) return void dropped(pump.fatal);
    try {
      log.readNew();
      if (log.tree.size > log.covered) pump.kick();
      host.proofs.tick();
    } catch (e) {
      if (dropped(e)) return;
      pump.fail(e as Error);
      notice((e as Error).message);
    }
  }, POLL_MS);
  timer.unref();

  const reasonOf = (h: { log: LogWriter; pump: Pump }): string => explain(h.pump.why, h.log.witness.url);

  // Waits until `entry` has a receipt, whoever asks for it.
  const wait = async (entry: number, deadline: number): Promise<Asked> => {
    for (;;) {
      if (host !== null) {
        const h: { log: LogWriter; pump: Pump } = host;
        const there = h.log.receiptFor(entry); // refuses a number the log doesn't have
        if (there !== null) return { receipt: there, why: "" };
        if (await h.pump.waitFor(entry, Math.max(1, deadline - clock()))) return { receipt: h.log.receiptFor(entry), why: "" };
        if (h.pump.fatal instanceof Reopen) dropped(h.pump.fatal);
        else if (h.pump.fatal !== undefined) throw h.pump.fatal;
        else return { receipt: null, why: reasonOf(h), waitMs: h.pump.why.waitMs };
      }
      const receipt = receiptFromDisk(dir, entry);
      if (receipt !== null) return { receipt, why: "" };
      const stopped = readStopped(dir);
      if (stopped !== null) throw stopped;
      if (closed || clock() >= deadline) return { receipt: null, why: trouble ?? "the process that asks for this log's receipts has none for it yet" };
      await sleep(POLL_MS / 2);
      await retry();
    }
  };

  // Every refusal says what became of the entry.
  const recordLine = async (line: string, ro: RecordOptions = {}): Promise<Recorded> => {
    if (closed) throw new Error("this log is closed");
    try {
      refuseClosed(path);
      return await recorded(line, ro);
    } catch (e) {
      if (!(e instanceof WitnessLogError) || e instanceof NoReceiptError || e instanceof NotNow) throw e;
      throw new WitnessLogError(e.exit, `${e.message}\n${e instanceof ClosedLog ? NOT_RECORDED : "The entry is in the log, and has no receipt. Don't record it again."}`);
    }
  };

  const recorded = async (line: string, ro: RecordOptions): Promise<Recorded> => {
    const deadline = clock() + (ro.timeoutMs ?? 10_000);
    const bytes = Buffer.from(line, "utf8");
    let entry: number | null = null;
    let written = false;
    if (host !== null) {
      const h: { log: LogWriter; pump: Pump } = host;
      if (h.pump.fatal !== undefined && !dropped(h.pump.fatal)) {
        const { fatal } = h.pump;
        if (!(fatal instanceof ClosedLog)) await inTime((last) => appendLine(path, bytes, last));
        throw fatal;
      }
      if (host !== null) {
        const from = h.log.tree.size;
        written = true;
        try {
          entry = await inTime((last) => {
            if (host !== h) throw new Between("", 0); // another process took over meanwhile
            return h.log.append(bytes, last);
          }, deadline - clock());
        } catch (e) {
          if (e instanceof Between) written = false; // it is written, and goes on record later
          else if (e instanceof NotNow) throw e;
          else if (dropped(e)) entry = await numberOf(bytes, from, deadline);
          else {
            if (e instanceof WitnessLogError) h.pump.fail(e);
            throw e;
          }
        }
      }
    }
    if (!written) {
      const from = keptEntries(dir);
      await inTime((last) => appendLine(path, bytes, last));
      entry = await numberOf(bytes, from, deadline);
    }
    const got: Asked = entry === null ? { receipt: null, why: trouble ?? ((host as { log: LogWriter } | null)?.log.rotating ? host!.log.between : "the process that asks for this log's receipts hasn't read it yet") } : await wait(entry, deadline);
    const r: Recorded = got.receipt === null ? { entry, line, receipt: null, why: got.why, ...(got.waitMs === undefined ? {} : { waitMs: got.waitMs }) } : { entry, line, receipt: withText(got.receipt, bytes) };
    if (r.receipt === null && ro.require === true) throw new NoReceiptError(r);
    return r;
  };

  // The number of a line just written, as the process that reads the log gives it.
  const numberOf = async (bytes: Buffer, from: number, deadline: number): Promise<number | null> => {
    const want = contentHash(bytes);
    for (;;) {
      if (await retry()) {
        const h = host!;
        try {
          h.log.readNew();
        } catch (e) {
          if (!dropped(e)) {
            h.pump.fail(e as Error);
            throw e;
          }
        }
      }
      const fresh = keptContents(dir, from);
      for (let i = fresh.length - 1; i >= 0; i--) if (fresh.at(i).equals(want)) return from + i + 1;
      const stopped = readStopped(dir);
      if (stopped !== null) throw stopped;
      if (closed || clock() >= deadline) return null;
      await sleep(POLL_MS / 2);
    }
  };

  const askFor = async (entry: number, timeoutMs = 10_000): Promise<Asked> => {
    const got = await wait(entry, clock() + timeoutMs);
    return got.receipt === null ? got : { ...got, receipt: withEntry(path, got.receipt) };
  };

  return {
    logId,
    record: async (action, ro) => recordLine(entryLine(JSON.stringify(action)), ro),
    recordLine,
    receipt: (entry) => {
      const r = host !== null ? host.log.receiptFor(entry) : receiptFromDisk(dir, entry);
      return r === null ? null : withEntry(path, r);
    },
    waitFor: async (entry, timeoutMs = 10_000) => (await askFor(entry, timeoutMs)).receipt,
    askFor,
    async close() {
      if (closed) return;
      closed = true;
      clearInterval(timer);
      if (becoming !== null) await becoming.catch(() => {});
      if (host === null) return;
      const { log, pump } = host;
      try {
        if (pump.fatal === undefined) log.readNew();
      } catch (e) {
        pump.fail(e as Error);
      }
      await pump.close();
      host.proofs.close();
      log.close();
    },
  };
}

// The receipt with the entry itself in it, when one of the log's files still has it as text.
export function withEntry(path: string, r: ActionReceipt): ActionReceipt {
  if (r.salt === undefined) return r; // erased
  const hash = keptContents(stateDirFor(path), r.entry - 1, r.entry).at(0);
  const bytes = findEntry([path, ...rotatedFiles(path).reverse().map((f) => f.path)], hash);
  return bytes === null ? r : withText(r, bytes);
}

// Whether a receipt goes on from the ones kept with it, as the witness has to sign them.
function placed(r: WitnessReceipt, all: readonly WitnessReceipt[]): boolean {
  const { missing, contradictions } = oneHistory(all.filter((x) => countOf(x) <= countOf(r)));
  const is = (x: WitnessReceipt): boolean => x["signature"] === r["signature"];
  return !missing.some((m) => is(m.namedBy)) && !contradictions.some(({ receipts: [a, b] }) => is(b) || (is(a) && countOf(a) === countOf(b)));
}

// One entry's receipt from what is kept beside the log, whoever is running. Null
// while no receipt covers it.
export function receiptFromDisk(dir: string, entry: number): ActionReceipt | null {
  if (!existsSync(join(dir, "key.json"))) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
  const id = loadIdentity(dir);
  const size = keptEntries(dir);
  if (!Number.isSafeInteger(entry) || entry < 1 || entry > size) throw new WitnessLogError(EXIT.usage, `This log has ${size} entries on record.`);
  const receipts = lastReceipts(dir, entry);
  const fork = receipts.find((x) => x["fork"] !== "false");
  if (fork !== undefined) throw new WitnessLogError(EXIT.changed, forked(countOf(fork), basename(dir)));
  const r = coveringReceipt(receipts, entry);
  if (r === undefined) return null;
  if (!placed(r, receipts) && !placed(r, lastReceipts(dir, Infinity))) throw readStopped(dir) ?? new WitnessLogError(EXIT.unreadable, `STOPPED: the witness's receipt for entry ${entry} names another receipt before it than the one held here. Run: chirindo witness <log>`);
  if (size < countOf(r)) throw new WitnessLogError(EXIT.unreadable, `${quoted(join(dir, "leaves"))} is shorter than the receipts beside it. Run once: chirindo witness <log>`);
  const { salts } = id;
  try {
    const kept = new StoreReader(dir);
    try {
      const one = buildActionReceipt(kept, id, entry, r, salts.salt(entry));
      if (holdsTogether(one)) return one;
    } finally {
      kept.close();
    }
  } catch {
    /* no `tree`, or it is being written */
  }
  const tree = new LogTree();
  atOnce(sealInto(tree, keptContents(dir, 0, countOf(r)), salts, id.erased));
  const one = buildActionReceipt(tree, id, entry, r, salts.salt(entry));
  if (!holdsTogether(one)) throw new WitnessLogError(EXIT.unreadable, `${quoted(join(dir, "leaves"))} is damaged. Run once: chirindo witness <log>`);
  return one;
}

// The line record() writes, around the action's JSON text exactly as given. The nonce
// makes two entries that say the same differ, so that neither can stand for the other.
export function entryLine(json: string | undefined): string {
  if (json === undefined) throw new Error("the action has no JSON form");
  return `{"time":${JSON.stringify(new Date().toISOString())},"action":${json},"nonce":"${randomBytes(12).toString("base64url")}"}`;
}
