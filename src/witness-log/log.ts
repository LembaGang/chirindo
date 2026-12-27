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
import { closeSync, constants, existsSync, fstatSync, fsyncSync, openSync, readSync, statSync, truncateSync, writeSync, type BigIntStats, type Stats } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { buildCheckpointFromHead } from "../checkpoint.js";
import { publicKeyFromPrivate } from "../vendor/recorder/index.js";
import { NoList, WITNESS_POST_TIMEOUT_MS, fetchWitnessQuota, isWitnessAccountKey, receiptPages, witnessCheckpoint, type WitnessReceipt } from "../witness.js";
import { clock, longAgo, sleep } from "./clock.js";
import { COMPRESSED, Entries, FORMS, EntrySplitter, chunksOf, findEntry, entriesOf, fateOf, fileId, later, resembles, rotatedFiles, readable, startsWith, strayFiles, unknownKind, type Rotated, type Stray } from "./files.js";
import { extendsIn, oneHistory, type History } from "./history.js";
import { KnownWitness, noKey } from "./known.js";
import { Beside, between, byAge, lateText, leftOver, newest, lengthOf, setApart, wrongWay, type Newest, type Reading } from "./rotation.js";
import { fileLine } from "./partial.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { ProofFile, lastReceipts, proofFileFor, proofFileLogId } from "./prooffile.js";
import { ProofKeeper } from "./proofs.js";
import { ROTATE_GRACE_MS, stillWritten, writerOf } from "./writers.js";
import { inCommand, quoted } from "./say.js";
import { buildActionReceipt, countOf, coveringReceipt, holdsTogether, receiptFault, withText, type ActionReceipt } from "./receipt.js";
import { sealInto, type SaltSource } from "./seal.js";
import { objectHash, type Strings } from "./signed.js";
import {
  ClosedLog,
  EXIT,
  SECRET_ENV,
  WitnessLogError,
  chooseWitness,
  hasState,
  loadIdentity,
  loadOrCreateIdentity,
  makeFile,
  mayGoOn,
  mayLookInto,
  mayWrite,
  mustAgree,
  mustBeALog,
  aboutRecovery,
  readClosed,
  readPlace,
  readQuota,
  realPath,
  readStopped,
  refuseClosed,
  returnTurn,
  startsOf,
  stateDirFor,
  statOrNull,
  takeLock,
  takeTurn,
  tryLock,
  tooOld,
  writePlace,
  writeQuota,
  writeStopped,
  type Identity,
  type Lock,
  type Place,
  type ReadFile,
  type Sealed,
  type WitnessOptions,
} from "./state.js";
import { LogStore, StoreReader, atOnce, inSlices, keptContents, keptEntries, type Work } from "./store.js";
import { HashList, LogTree, contentHash, tagged, type HashTree } from "./tree.js";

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

const UNSORTED = "Nothing here shows whether the highest number is the oldest file or the newest, so look into them first.";
const BEGINS_THE_SAME = "The log's file isn't the one that was read last, and begins with the same lines. It was taken for a copy of that one, such as after a move. If it is a new one, and the file before it was deleted, its first lines are missing from the record. A time in each entry, or a number that never starts again, avoids that.";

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

// Whether any entry of the one is in the other, too.
function sharesOne(known: HashList, now: HashList): boolean {
  const had = new Set(Array.from({ length: known.length }, (_, i) => known.at(i).toString("latin1")));
  for (let i = 0; i < now.length; i++) if (had.has(now.at(i).toString("latin1"))) return true;
  return false;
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
// What nobody can tell from a changed log by the files alone, and how it can be told.
const ALL_DELETED = (from: number, to: number): string =>
  `The same shows when nobody changed anything and the file with ${from === to ? `entry ${to}` : `entries ${from} to ${to}`} was deleted, with every newer one, by hand or by a rotation that keeps no older file. To tell the two apart, run once with --rotated <a copy of that file, such as one from a backup>: when only the file was missing, the record goes on. Keep at least one older file.`;
const PUT_BACK = "Put the log's files back as they were, and run this again.";

// The log here can't be gone on with as it is. Its words end with the one way out that always works.
export class Stuck extends WitnessLogError {
  constructor(exit: number, readonly why: string, path: string, how = "", tail = "") {
    super(exit, tail !== "" ? `${why} ${tail}` : `${why}${why.endsWith("\n") ? "" : " "}If that can't be done, leave the log as it is and go on in a new one that names it: chirindo witness successor ${how}${inCommand(path)} <new log>. Give the new ID to whoever has this one's.`);
  }
}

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
  mayGoOn(dir);
  const pins = chooseWitness(witness) ?? (hasState(dir) ? loadIdentity(dir).witness : HEADLESS_ORACLE);
  if (pins.keys.length === 0) throw new WitnessLogError(EXIT.unreadable, noKey(pins));
}

// The newest of a log's older files, going by their names.
const newestOlder = (path: string): Rotated | undefined => rotatedFiles(path).sort(byAge).at(-1);

// Makes the log when it isn't there: like the file that it was before a rotation (`last`, when that
// is known), or else for the user that its private folder belongs to. Its own program has to be able
// to go on with it.
export function makeLog(path: string, last?: Stats): void {
  if (existsSync(path)) return;
  const older = newestOlder(path);
  const like = last ?? (older === undefined ? null : statOrNull(older.path));
  const folder = statOrNull(stateDirFor(path)) ?? (process.geteuid?.() === 0 ? statOrNull(dirname(resolve(path))) : null);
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

const LATE_NEXT = "Something was written to the older file while the newer one was empty. It is read next.";
const LOST = "Lines were written to an older file of the log after it was packed or deleted. They are in no file any more, so they are lost, and not on record. Make the program reopen its log at rotation, and let logrotate pack each file one rotation later (delaycompress).";

// The same after a rotation that made no new file, when that is certain: the file that was read
// last is there under a name that rotation gives.
export function makeAgain(path: string, last: Place, notice: (text: string) => void): void {
  // It was packed since: then it is known by what it says. An empty one by the file before it.
  const saysTheLast = (f: Rotated): boolean => {
    const dir = stateDirFor(path);
    const kept = keptEntries(dir);
    if (kept < last.start) return false;
    const from = kept > last.start ? last.start : (startsOf(last).at(-1) ?? 0);
    const want = keptContents(dir, from, from === last.start ? undefined : last.start);
    return want.length > 0 && atOnce(startsWith(f.path, want, (e) => e)) !== null;
  };
  if (existsSync(path)) return;
  if (!rotatedFiles(path).some((f) => f.id === last.file || saysTheLast(f))) {
    if (last.file === null && lastReceipts(stateDirFor(path), 1).length === 0) throw new WitnessLogError(EXIT.usage, awayText(path)); // nothing is known of it: perhaps a name typed wrong
    throw new Stuck(EXIT.usage, `${awayText(path)} If it was moved away or deleted, put it back and run this again.`, path);
  }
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
  onNotice?: ((text: string) => void) | undefined;
  // Make the file when it isn't there.
  make?: boolean | undefined;
  lock?: Lock | undefined;
  lockWaitMs?: number | undefined;
  // Once a day, compare the log, its hashes and its receipts from their first byte even
  // when the log is long and nothing speaks for a change. Takes seconds for a million entries.
  daily?: boolean | undefined;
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
  record?: ReadFile | undefined; // what is kept of it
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
// How long the log's files must stay as they are before the log is said to be changed.
const SETTLE_MS = 300;
// The log's file and those beside it that may be older ones, by their names and numbers.
const filesOf = (path: string): string => {
  const now = statSync(path, { bigint: true, throwIfNoEntry: false });
  return JSON.stringify([now === undefined ? "" : fileId(now), ...rotatedFiles(path).map((f) => [f.path, f.id])]);
};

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
  private readonly seen = new Set<string>(); // files that this read to their end, and that are somewhere
  private readonly asNew = new Set<string>(); // files that somebody named as new ones, or that come after the one read last
  private next: { fd: number; ino: bigint; before: ReturnType<typeof fateOf>; at: number }[] = [];
  private unread: string[] = []; // files that came next and were packed before they could be read
  private behind = false; // the current file was an older one already when this began to read it
  private strange = true; // files are there that nothing explains: they stay as new as they are now
  private saved = 0; // entries on record when that was noted last
  private grace = ROTATE_GRACE_MS; // how long a file must be quiet before the next one is read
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
  // While `look` runs: a file can be between two names then.
  private looking = false;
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
    this.tree = new LogStore(dir, this.salts);
    this.saved = this.tree.kept;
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
        const files = filesOf(o.path);
        w = new LogWriter(o.path, dir, identity, created, notice, lock, choice !== undefined, o.ending === true);
        w.closedAt = readClosed(dir)?.entry || undefined;
        w.recovery = created ? aboutRecovery(identity, o.recovery) : null;
        try {
          await inSlices(w.load(o.older ?? [], o.make === true, o.daily === true, last));
          if (last) w.readNew();
          break;
        } catch (e) {
          // What was found while they were being renamed says nothing.
          let moved = e instanceof WitnessLogError && !(e instanceof NotNow) && filesOf(o.path) !== files;
          // A rotation can delete the oldest file before it renames the log: nobody is told of a change on what stands in between.
          if (!moved && e instanceof WitnessLogError && (e.exit === EXIT.changed || e.exit === EXIT.shorter)) {
            await sleep(SETTLE_MS);
            moved = filesOf(o.path) !== files;
          }
          if (moved && last) throw new NotNow(`NOT DONE: files of ${quoted(o.path)} were renamed or packed while they were read. Nothing was sent. Run this again in a moment.`, 0);
          if (!(moved || e instanceof NotNow || e instanceof Reopen) || last) {
            const right = await w.putRight(e, o.older ?? []);
            if (right === true) break;
            if (right === false || last) throw e;
          }
          w.undo();
          w.closeFiles();
          w = undefined;
          await sleep(e instanceof NotNow ? 100 : 300);
        }
      }
      writeStopped(dir, null);
      return w;
    } catch (e) {
      w?.undo();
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
    let sealed = this.place.sealed;
    const was = sealed === undefined ? undefined : this.wasLast(sealed.entries);
    if (was !== undefined) {
      this.goBackTo(was);
      sealed = undefined;
    }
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
    if (make) makeLog(this.path);
    else makeAgain(this.path, this.place, this.onNotice);
    const before = older.length > 0 ? undefined : this.before(last);
    this.openFile(before);
    this.checkNamed(older);
    older = oneOfEach(older);
    if (this.place.file === null) this.checkOrder(older);
    if (sealed === undefined) this.tree.resume(0, "");
    yield* this.tree.remake();
    if (!(yield* this.holdsAll(this.receipts.slice(this.kept.verified)))) return void (yield* this.repair(older));
    this.standOn();
    if (sealed !== undefined) {
      if (yield* this.goOnAfter(sealed, older.length > 0)) return this.settle();
      // Something is different: `leaves`, which now has to say what, is checked first.
      this.tree.resume(0, "");
      yield* this.tree.remake();
      if (!(yield* this.holdsAll(this.receipts))) return void (yield* this.repair(older));
    }

    const now = yield* this.whole();
    if (this.place.file === null) {
      // The first time, or `state.json` is lost.
      if (this.receipts.length > 0 && (older.length > 0 || this.same(now) < this.segment.length)) {
        this.rewind();
        return void (yield* this.repair(older));
      }
      if (this.receipts.length === 0) {
        const beside = rotatedFiles(this.path);
        const named = beside.filter((f) => older.some((o) => realPath(o).replace(/\.gz$/, "") === realPath(f.path).replace(/\.gz$/, "")));
        const others = older.length === 0 && this.tree.size > 0 ? [] : beside.filter((f) => f.ino !== this.ino && !named.includes(f)).sort(byAge);
        const missed = others.filter((f) => named.some((n) => later(f, n)) && readable(f.path).length > 0);
        if (missed.length > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${missed.map((f) => quoted(basename(f.path))).join(", ")} came in between, going by ${missed.length === 1 ? "its name, and wasn't" : "their names, and weren't"} named. Give every older file, oldest first. If ${missed.length === 1 ? "it isn't part of the log, move it" : "they aren't part of the log, move them"} to another folder first. Nothing was sent.`);
        if (others.length > 0) this.onNotice(`${others.map((f) => quoted(basename(f.path))).join(", ")} ${others.length === 1 ? "isn't" : "aren't"} part of this record: it begins with ${quoted(basename(older[0] ?? this.path))}. An older file can only be taken in now, before the first receipt, with --rotated.`);
        const strays = strayFiles(this.path).filter((f) => resembles(this.path, f, "year") && !hasState(stateDirFor(f.path)));
        if (strays.length > 0) this.onNotice(`${strays.map((f) => quoted(this.shown(f.path))).join(", ")} ${strays.length === 1 ? "looks" : "look"} like an older file of this log, under a name of a form that this command doesn't know. If the log is rotated to such names, this command will stop at the next rotation. Names that it knows: ${FORMS(this.path)}.`);
        yield* this.tree.replace(new HashList()); // nothing vouched for what a stopped process left
        this.place = { ...this.place, start: 0, read: [], apart: others.map((f) => setApart(f, this.entriesOr(f.path))) };
        this.settled(older);
        const files: { e: Entries; st: BigIntStats }[] = [];
        for (const f of older) files.push({ st: statSync(f, { bigint: true }), e: (yield* entriesOf(f, true)).hashes });
        const all = new Entries();
        for (const e of [...files.map((f) => f.e), now]) all.append(e);
        this.canRead(all, 1);
        for (const { e, st } of files) {
          yield* this.add(e);
          this.endFile(st);
        }
      }
      yield* this.add(now.slice(this.segment.length));
    } else yield* this.afterGap(now, older, last);
    this.place.next = this.place.next.slice(0, this.unread.length + this.next.length);
    this.place.comparedAll = Date.now();
    this.settle();
  }

  // The entries of a file, or null when it can't be read here.
  private entriesOr(path: string): Entries | null {
    try {
      return atOnce(entriesOf(path, true)).hashes;
    } catch {
      return null;
    }
  }

  // Notes how far everything was compared, and what each file beside the log is.
  private settle(): void {
    this.place.file = this.id;
    for (const r of this.receipts) this.fits(r, false);
    if (this.next.length === 0 && !this.behind) {
      const beside = this.beside(this.around(), this.segment);
      const at = statSync(this.path, { bigint: true, throwIfNoEntry: false });
      for (const { file, as } of beside.supposed) {
        const one = as.to - as.from === 1;
        this.onNotice(`${quoted(this.shown(file.path))} was taken for the older file that is on record as ${one ? `entry ${as.to}` : `entries ${as.from + 1} to ${as.to}`}, because it begins with the same ${one ? "line" : `${as.to - as.from} lines`}. If that file was deleted instead, and this is a newer one that only begins with the same, ${one ? "its first line is" : "those lines are"} missing from the record. A time in each entry, or a number that never starts again, avoids that.`);
      }
      Object.assign(this.place, beside.settled(at === undefined || fileId(at) !== this.id));
      this.strange = beside.explain([]).left.some((l) => l.after === 0);
    }
    this.save();
    if (this.next.length === 0 && !this.behind && this.wasLast(this.tree.size) !== undefined) throw new Reopen(LATE_NEXT);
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
    const packed = this.packed(files);
    this.stayAt(next.flatMap((id) => files.find((f) => f.id === id) ?? (packed.includes(id) ? { path: ".gz", id } : [])));
    return fd;
  }

  // Whether the tree has the entries before the current file, and what the receipts for these say.
  private *holdsAll(receipts: readonly WitnessReceipt[]): Work<boolean> {
    if (this.tree.size < this.place.start) return false;
    for (const r of receipts) {
      if (countOf(r) <= this.tree.size && !heldBy(this.tree, r)) return false;
      yield;
    }
    return true;
  }

  // Whether the log goes on although its files aren't what is kept here: the witness itself signed for them
  // as they are, for the first entry that differs too. Then another version of the log was in their place
  // for a while, an older backup for example, and what is kept came from that.
  // Undefined: not known yet, since they were put there a moment ago.
  private async putRight(e: unknown, older: readonly string[]): Promise<boolean | undefined> {
    if (!(e instanceof Stuck) || this.next.length > 0 || this.fd < 0) return false;
    const { kid, sessionId } = this.identity;
    const all: WitnessReceipt[] = [];
    try {
      await this.learnKeys();
      for await (const page of receiptPages(this.witness.url, kid, sessionId)) all.push(...(page as WitnessReceipt[]));
    } catch (no) {
      if (!(no instanceof NoList)) throw no;
      throw Object.assign(e, { message: `${e.message}\nThe witness couldn't be asked whether it signed for the log as it is now. If you have put the right file back, run this again when it can be reached.` });
    }
    if (all.some((r) => receiptFault(r, this.identity, this.witness) !== null || r["fork"] === "true")) return false;
    if (all.every((r) => countOf(r) <= this.tree.size && heldBy(this.tree, r))) return false; // it says nothing else than what is kept here
    this.rewind();
    const was = keptContents(this.dir);
    return inSlices(this.repair(older, all.filter((r) => !this.receipts.some((x) => x["signature"] === r["signature"])), (now, n) => {
      const same = now.sameUpTo(was);
      if (n <= same) return false;
      this.onNotice(`${quoted(this.path)} is what the witness signed for: its receipts fit entries 1 to ${n} as they are now. What was kept here of entry ${same + 1} and later came from another version of the file, such as an older backup, and was replaced. The same record goes on.`);
      return true;
    })).catch((no: unknown) => {
      if (no instanceof WitnessLogError) return no instanceof NotNow ? undefined : false;
      throw no;
    });
  }

  // The hashes kept here are damaged or lost, or older than the log. The log's own files replace
  // them, if they are what the receipts say: those that are named, or that stand beside it. `more`: what the
  // witness lists beyond those kept here. `may` is asked before anything is replaced, with the entries and
  // the last one that has a receipt.
  private *repair(older: readonly string[], more: readonly WitnessReceipt[] = [], may: (now: HashList, n: number) => boolean = () => true): Work<boolean> {
    const receipts = [...this.receipts, ...more];
    const now = yield* this.whole();
    // Up to where one of the files on record begins, what is kept here can stand for the older ones: they may
    // be deleted by now.
    const { read, start } = this.place;
    const kept = this.tree.contents(0);
    const beside = rotatedFiles(this.path).filter((f) => f.ino !== this.ino);
    const up = [...new Set(beside.map((f) => f.name.how))].map((how) => oneOfEach(beside.filter((f) => f.name.how === how).sort(byAge).map((f) => f.path)));
    const lists = older.length > 0 ? [older] : [[], ...up.flatMap((l) => [l, [...l].reverse(), ...l.map((_, i) => l.slice(i))])];
    const tried = new Set<string>();
    let alone: LogTree | undefined;
    // Where somebody names every older file, entry 1 is in the first of these. And the file read last may be gone,
    // with all that it said kept: then the receipts of what came after it have to show that.
    const end = this.tree.size;
    const heads = [...new Set([start, ...startsOf(this.place).reverse(), 0, ...(receipts.some((r) => countOf(r) > end) ? [end] : [])])];
    let fit: { right: HashList; to: number; read: ReadFile[] } | undefined;
    for (const at of older.length > 0 ? [0, ...heads.filter((h) => h > 0)] : heads) {
      if (at > 0 && fit !== undefined && older.length > 0) break;
      for (const files of lists) {
        const all = new Entries(kept.slice(0, at).bytes);
        if (at > 0 && at < end && !(files[0] === undefined ? now : readable(files[0])).slice(0, 1).bytes.equals(kept.slice(at, at + 1).bytes)) continue;
        const what = JSON.stringify([at, files]);
        if (tried.has(what)) continue;
        tried.add(what);
        this.settled(files);
        const ended: ReadFile[] = [];
        for (const f of files) {
          const st = statSync(f, { bigint: true });
          const from = all.length;
          all.append((yield* entriesOf(f, true)).hashes);
          ended.push(readFile(st, from, all.length));
        }
        const to = all.length;
        all.append(now);
        const right = this.toItsEnd(this.canRead(all, 1), 1);
        const t = new LogTree();
        yield* sealInto(t, right, this.salts);
        if (receipts.length === 0 || !receipts.every((r) => heldBy(t, r))) {
          if (files.length === 0 && at === 0) alone = t;
          continue;
        }
        // The receipts say nothing of what comes after them: in a log that repeats itself more can fit.
        if (fit !== undefined && !fit.right.bytes.equals(right.bytes)) this.uncertain();
        fit ??= { right, to, read: [...read.filter((r) => r.to <= at), ...(at === end && end > start ? [{ id: this.place.file ?? "0.0", time: this.place.written ?? "0", size: 0, from: start, to: end }] : []), ...ended] };
      }
    }
    if (fit !== undefined) {
      if (!may(fit.right, Math.max(...receipts.map(countOf)))) return false;
      yield* this.tree.replace(fit.right);
      this.standOn();
      this.place = { ...this.place, start: fit.to, read: fit.read, next: [], comparedAll: Date.now() };
      for (const r of more) this.takeIn(r);
      this.settle();
      return true;
    }
    if (start === 0 && alone !== undefined) for (const r of this.receipts) this.fits(r, true, alone);
    throw new Stuck(EXIT.unreadable, `${quoted(join(this.dir, "leaves"))} is damaged. Run once with every older file of the log: --rotated <file>, oldest first.`, this.path);
  }

  private uncertain(): never {
    throw new Stuck(EXIT.usage, `NOT DONE: what is kept here of ${quoted(this.path)} is damaged or older than the log, its files say the same more than once, and its receipts fit them in more than one way. Nothing was sent. Run once with every older file of the log: --rotated <file>, oldest first.`, this.path);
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
    if (this.canRead(now, sealed.entries + 1).sameUpTo(known) < known.length) return this.rewind();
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
  private *afterGap(now: Entries, older: readonly string[], last: boolean): Work<void> {
    const seg = this.segment;
    // The file that was read last, wherever it is by now: what came after it has its turn when nobody writes to this one.
    if (this.behind) return this.same(now) < seg.length ? this.differs(now) : yield* this.add(now.slice(seg.length));
    const beside = this.beside(this.around(), now);
    const readings = beside.readings();
    this.checkNames(beside, now, readings.length === 0 || readings.some((r) => r.gone === true || (r.fresh.length === 0 && beside.guessed(r) === "ask")));
    // Those that can be the log's own: files that came since, and all of them when the one read last can't be told by its ID.
    const found = [this.id, ...beside.files.map((f) => f.id)].includes(this.place.file ?? "");
    const others = beside.isStill ? [] : beside.others.filter((f) => !found || beside.cameSince(f));
    if (others.length > 0) this.onNotice(`${others.map((f) => quoted(basename(f.path))).join(", ")} ${others.length === 1 ? "has a record of its own, so it was" : "have records of their own, so they were"} taken for another log. Nothing that ${others.length === 1 ? "it holds" : "they hold"} goes on this record.`);
    if (older.length > 0) return yield* this.takeNamed(beside, older, readings, now, last);
    const [r, ...more] = readings;
    if (r === undefined) {
      this.unexplained(beside);
      const last = beside.theLast;
      if (last !== undefined && this.place.file !== this.id) throw new Stuck(EXIT.usage, `NOT DONE: ${quoted(this.shown(last.path))} is the file that was read last, and nothing here shows how the log goes on from it. Nothing was sent. Name it and every file that came after it, oldest first, each with --rotated.`, this.path);
      // Nothing of that one is on record, so nothing can have been changed.
      if (this.segment.length === 0) throw new Stuck(EXIT.usage, `NOT DONE: the file that was read last held no entry yet, and nothing here shows what came after it. Nothing was sent. Name every older file that holds entries from number ${this.tree.size + 1} on, oldest first, each with --rotated.`, this.path);
      // A file under another ID still says all that is on record of the one read last: that isn't a change.
      const holds = beside.files.filter((f) => beside.recordOf(f.path) === undefined && (beside.entries(f)?.sameUpTo(seg) ?? 0) === seg.length);
      const gone = this.place.file !== this.id && !beside.files.some((f) => f.id === this.place.file);
      if (gone && (this.same(now) === seg.length || holds.length > 0)) this.unclear(holds);
      // Perhaps in the middle of a rotation: opening it again waits until the files stay as they are.
      if (gone && this.looking) throw new Reopen("The file that was read last isn't there any more.");
      const deleted = gone && !this.looksEdited(now);
      this.differs(now, deleted ? `${ALL_DELETED(this.place.start + 1, this.tree.size)} ` : "");
    }
    if (beside.isUnclear(readings)) this.unclear(readings.flatMap((r) => r.fresh));
    this.checkTwice(beside, readings);
    if (more.length > 0) this.unsure(beside, readings, now);
    const guessed = beside.guessed(r);
    const { copies } = beside;
    if (r.fresh.length === 0 && seg.length > 0 && copies.length > 0) this.onNotice(`${copies.map((f) => quoted(basename(f.path))).join(", ")} came since the last run and says what the log's newest file begins with, so it was taken for a copy. If the log was copied and then emptied instead, lines are missing from its record now. Rotating by rename loses none.`);
    // So few lines can be what the program begins every file with, or such that say the same each time. An export that
    // is saved anew each time holds more, and says more.
    if (r.fresh.length === 0 && guessed === "say" && (seg.length <= 50 || beside.isDull)) this.onNotice(BEGINS_THE_SAME);
    if (r.fresh.length === 0) return yield* this.add(now.slice(seg.length));
    if (r.gone === true || (!r.byId && !beside.follows(r.fresh[0]!) && (seg.length === 0 || this.looksEdited(now)))) this.unsure(beside, readings, now);
    // Those that came between were seen, or packed since: as many as aren't there any more.
    const strange = r.fresh.slice(1).filter((f) => !this.place.next.includes(f.id));
    if (strange.length > this.packed(beside.files).length || strange.some((f) => !f.path.endsWith(".gz"))) this.unsure(beside, readings, now);
    if (guessed === "say") this.onNotice(`${quoted(basename(r.fresh[0]!.path))} was taken for the file that was read last, because it begins with the same ${seg.length === 1 ? "line" : `${seg.length} lines`}. If that file was deleted instead, and this is a newer one that only begins with the same, ${seg.length === 1 ? "its first line is" : "those lines are"} missing from the record.`);
    yield* this.goOnWith(r.files.map((f) => f.path), now, last);
  }

  // Of the files that were seen after the one read last, those that nothing here has the ID of.
  private packed(files: readonly Rotated[]): string[] {
    const now = statSync(this.path, { bigint: true, throwIfNoEntry: false });
    return this.place.next.filter((id) => !files.some((f) => f.id === id) && (now === undefined || fileId(now) !== id));
  }

  // The files beside the log, but for the one that is open.
  private around = (): Rotated[] => rotatedFiles(this.path).filter((f) => f.ino !== this.ino);

  // `now`: what the open one says, or another one.
  private beside(files: readonly Rotated[], entries: HashList, st = fstatSync(this.fd, { bigint: true })): Beside {
    const { size } = this.tree;
    const now: Newest = { id: fileId(st), time: st.mtimeNs, entries };
    const own = rotatedFiles(this.path).find((f) => f.ino === st.ino);
    return new Beside({ ...this.place, path: this.path, size, since: BigInt(this.place.since), contents: (from, to) => this.tree.contents(from, to) }, own === undefined ? files : [...files, own], now);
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
      const own = stateDirFor(f);
      if (hasState(own) && readPlace(own).file === fileId(st!)) refuse(`${quoted(f)} has a record of its own, so it isn't taken for an older file of this log. If that record was made by mistake, move ${quoted(own)} and ${quoted(`${f}.witness`)} to another folder first.`);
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
  private *takeNamed(beside: Beside, older: readonly string[], readings: readonly Reading[], now: Entries, last: boolean): Work<void> {
    const named = older.map((f) => beside.plain(resolve(f))).filter((f, i, all) => all.indexOf(f) === i && beside.entries({ path: f })?.length !== 0);
    for (const f of named) if (beside.entries({ path: f }) === null) yield* entriesOf(f, true); // says why
    const own = named.filter((path) => beside.recordOf(path) !== undefined);
    const paths = named.filter((f) => !own.includes(f));
    const n = beside.named(paths, readings);
    const fresh = paths.slice(n ?? 0);
    // Where nothing shows which of them is the oldest, the order is the one that was given.
    const given = fresh.flatMap((p) => beside.files.find((f) => f.path === p) ?? []);
    const asGiven = readings.map((r) => (r.unsorted === true && r.fresh.filter((f) => beside.entries(f)?.length !== 0).map((f) => f.path).sort().join("\n") === [...fresh].sort().join("\n") ? { ...r, fresh: given, files: given } : r));
    const agree = asGiven.filter((r) => r.fresh.filter((f) => beside.entries(f)?.length !== 0).map((f) => f.path).join("\n") === fresh.join("\n")); // an empty one says nothing
    const agreed = agree.find((r) => r.fresh.some((f) => older.some((o) => resolve(o) === f.path))) ?? agree[0]; // but that the log was rotated
    if (agreed === undefined) this.checkOrder(older);
    if (this.place.file === this.id && agreed === undefined && fresh.length > 0 && this.same(now) === this.segment.length) throw new WitnessLogError(EXIT.usage, `NOT DONE: the log's file is still the one that was read last, so nothing came between that ${quoted(basename(fresh[0]!))} could hold. Nothing was sent. Run it without --rotated.`);
    if (n === null) throw new Stuck(EXIT.usage, `NOT DONE: ${paths.map((f) => quoted(basename(f))).join(", ")}: what ${paths.length === 1 ? "it says" : "they say"} is on record in part, and it isn't certain which of it is new. Nothing was sent. Name every file that the log has had, from entry 1 on, oldest first, also one that isn't beside it any more.`, this.path);
    const files = fresh.map((f) => beside.files.find((g) => g.path === f)).filter((f) => f !== undefined);
    const left = agreed !== undefined ? [] : beside.leftOut(files).filter((f) => !named.includes(f.path));
    if (left.length > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${left.map((f) => quoted(basename(f.path))).join(", ")} came in between and ${left.length === 1 ? "wasn't" : "weren't"} named. Give every older file, oldest first. If ${left.length === 1 ? "it isn't" : "they aren't"} part of the log, move ${left.length === 1 ? "it" : "them"} to another folder first. Nothing was sent.`);
    const known = named.filter((f) => (own.includes(f) ? beside.entries({ path: f })!.length === lengthOf(beside.recordOf(f)!) : paths.indexOf(f) < (n ?? 0)));
    if (known.length > 0 && n !== undefined) this.onNotice(`${known.map((f) => quoted(basename(f))).join(", ")} ${known.length === 1 ? "is" : "are"} on record already, and nothing was added from ${known.length === 1 ? "it" : "them"}.`);
    if (files.length > 0) for (const id of [...files.map((f) => f.id), this.id]) this.asNew.add(id);
    const all = agreed?.files.map((f) => f.path) ?? fresh;
    this.checkTwice(beside, [{ fresh: all.flatMap((p) => beside.files.find((f) => f.path === p) ?? []), byId: false, ...(agreed?.gone === true ? { gone: true } : {}) }]);
    // Who names only empty ones says that the log was rotated since, and that the file read last is gone.
    const only = all.length > 0 && all.every((f) => beside.entries({ path: f })?.length === 0);
    if (this.segment.length > 0 && this.place.file !== this.id && (all.length === 0 || agreed?.gone === true ? beside.isUnclear(readings) && !only : beside.isUnclearAs(all[0]!))) this.unclear([]);
    if (all.length > 0) return yield* this.goOnWith(all, now, last, agreed?.gone);
    if (this.same(now) < this.segment.length) this.differs(now);
    yield* this.add(now.slice(this.segment.length));
  }

  // Refuses when files here can hold the log's next entries, and nothing shows how they go on from the record.
  private unexplained(beside: Beside): void {
    const files = [...beside.strangers, ...beside.explain([]).left.filter((l) => l.apart).map((l) => l.file)];
    if (files.length === 0) return;
    const names = files.sort(byAge).map((f) => quoted(this.shown(f.path)));
    const packed = files.filter((f) => beside.entries(f) === null).map((f) => quoted(this.shown(f.path)));
    if (packed.length > 0) throw new Stuck(EXIT.usage, `NOT DONE: ${packed.join(", ")} can't be read here, and the log's entries from number ${this.place.start + 1} on may be in it. Nothing was sent. Unpack it, or pack it with gzip, and run this again.`, this.path);
    // The file read last can be gone, and these came after it.
    const since = (f: Rotated): boolean => this.place.file !== this.id && beside.cameSince(f);
    if (this.segment.length > 0 && !beside.hasLast && !files.some((f) => since(f) || beside.entries(f)!.sameUpTo(this.segment) > 0)) return;
    const own = files.filter(beside.maybeOther).map((f) => ` If ${quoted(this.shown(f.path))} is another log, such as another agent's, give it its own record first, and run this again after that: chirindo witness ${inCommand(join(dirname(this.path), this.shown(f.path)))}\n`).join("");
    throw new Stuck(EXIT.usage, `NOT DONE: ${names.join(", ")} ${files.length === 1 ? "holds" : "hold"} lines that aren't on record, and nothing here shows where they belong. Nothing was sent.${own === "" ? " " : own}If ${files.length === 1 ? "it is" : "they are"} the log's, name every file that came after entry ${this.tree.size}, oldest first, each with --rotated.${beside.oldestFirst(files.filter((f) => f.name.number >= 0)).unsorted === true ? ` ${UNSORTED}` : ""} If not, move ${files.length === 1 ? "it" : "them"} to another folder and run this again.`, this.path);
  }

  // Refuses to go on when the log was rotated to a name of a form that isn't known here, before anything of the
  // next file goes on record: whatever came in between could be missed. Also when a file with a record of its
  // own could be the log's.
  private checkNames(beside: Beside, now: Entries, lost: boolean): void {
    if (beside.isStill) return;
    const { file, since, apart } = this.place;
    const own = (which: readonly Rotated[], another: (one: boolean, f: readonly Rotated[]) => string): void => {
      const files = which.filter((f) => !apart.some((a) => a.id === f.id));
      if (files.length === 0) return;
      const one = files.length === 1;
      const records = files.map((f) => `${quoted(this.shown(stateDirFor(f.path)))} and ${quoted(`${this.shown(f.path)}.witness`)}`).join(", ");
      throw new Stuck(EXIT.usage, `NOT DONE: ${files.map((f) => quoted(this.shown(f.path))).join(", ")} ${one ? "has a record of its own, and may be an older file" : "have records of their own, and may be older files"} of this log, too. Nothing was sent. If ${one ? "it is this log's, and that record was made by mistake, move" : "they are this log's, and those records were made by mistake, move"} ${records} to another folder, and run this again. ${another(one, files)}`, this.path);
    };
    own(beside.disputed, (one) => `If ${one ? "it is another log, move it" : "they are other logs, move them"} to another folder: this log's rotation gives its own files such names, and would write over ${one ? "it" : "them"}.`);
    own(beside.stale, (one, files) => `If ${one ? "it is another log, bring its record" : "they are other logs, bring their records"} up to date first, and run this again after that:\n${files.map((f) => `chirindo witness ${inCommand(join(dirname(this.path), this.shown(f.path)))}`).join("\n")}\n`);
    this.refuseStrays(strayFiles(this.path).filter((f) => !hasState(stateDirFor(f.path)) || f.id === file), file, BigInt(since), lost && beside.lastSeen === undefined, now);
  }

  private refuseStrays(all: readonly Stray[], file: string | null, since: bigint, lost: boolean, now: Entries): void {
    const isLast = (f: Stray): boolean => f.id === file && !f.id.endsWith(".0");
    const was = all.find(isLast);
    const isNew = (f: Stray): boolean => since === 0n || (f.id.endsWith(".0") ? f.mtime : BigInt(f.id.split(".")[1]!)) >= since || this.place.next.includes(f.id);
    // One without a number, such as agent.log.old.gz, is known by how it begins.
    const begins = (f: Stray): boolean => this.segment.length > 0 && readable(f.path).sameUpTo(this.segment) > 0;
    const may = (f: Stray): boolean => (was === undefined && !lost ? resembles(this.path, f, "year") : resembles(this.path, f, "number") || (resembles(this.path, f, "any") && begins(f)));
    // An empty one can show, too, that the log was rotated since, when the file read last is gone.
    // So can one that begins with what it said, however old it seems: on a Mac a packed file is as old as its time says.
    const strays = all.filter((f) => isLast(f) || ((f.size > 0 || lost) && (isNew(f) || (lost && begins(f))) && may(f))).sort((a, b) => (a.mtime < b.mtime ? -1 : a.mtime > b.mtime ? 1 : 0));
    if (strays.length === 0) return;
    const names = strays.map((f) => quoted(this.shown(f.path)));
    // Edited or copied, with a backup beside it, or rotated and its lines repeat: with a name that is known, those lines would go on record twice.
    const same = strays.filter((f) => sharesOne(readable(f.path), now));
    if (same.length > 0) {
      const log = quoted(basename(this.path));
      const nothing = "nothing here shows which. Nothing was sent, because lines could go on record twice.";
      if (was !== undefined && same.includes(was)) {
        const old = quoted(this.shown(was.path));
        throw new Stuck(EXIT.usage, `NOT DONE: the file that was read last is ${old} now, and ${log} holds lines of it, too. So the log was edited, or copied, or it was rotated and its lines repeat: ${nothing} If it was edited or copied, and ${old} is what it was before, add the lines that came since to the end of ${old}, put that back in the place of ${log}, and run this again.`, this.path);
      }
      const like = same.map((f) => quoted(this.shown(f.path))).join(", ");
      const one = same.length === 1;
      throw new Stuck(EXIT.usage, `NOT DONE: ${like} came since the last run, and ${log} holds some of the same lines. So ${one ? "it is a copy or a backup, or a file" : "they are copies or backups, or files"} that the log was rotated to, and its lines repeat: ${nothing} If ${one ? "it is a copy or a backup, move it" : "they are copies or backups, move them"} to another folder, and run this again.`, this.path);
    }
    const edited = was !== undefined && now.length > 0 ? ` If the log was edited instead, and ${quoted(this.shown(was.path))} is what it was before, put that back in its place.` : "";
    // Names that sort as the files' times do.
    let at = 0;
    const moves = strays.map((f) => {
      at = Math.max(at + 1000, Math.floor(Number(f.mtime / 1_000_000_000n)) * 1000);
      const to = `${basename(this.path)}-${new Date(at).toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-")}${COMPRESSED.exec(f.path)?.[0] ?? ""}`;
      return `mv ${inCommand(join(dirname(this.path), this.shown(f.path)))} ${inCommand(join(dirname(this.path), to))}`;
    });
    throw new Stuck(EXIT.usage, `NOT DONE: ${was === undefined ? `${names.join(", ")} came since the last run and ${names.length === 1 ? "looks" : "look"} like ${names.length === 1 ? "a file" : "files"} that the log was rotated to` : `the log was rotated to ${quoted(this.shown(was.path))}`}, and this command doesn't know names of that form: it couldn't tell which file came when. Nothing was sent.${edited} Names that it knows: ${FORMS(this.path)}. Make the rotation use one of these forms. Then give ${strays.length === 1 ? "this file" : "each of these files"} such a name, the later one the later date, and run this again:\n${moves.join("\n")}\nIf there are more files that came after the last run, rename those too. A file that isn't the log's goes to another folder.${was === undefined ? ` If ${names.length === 1 ? "it" : "one of them"} is another log, such as another agent's, give it its own record first, and run this again after that:\n${strays.map((f) => `chirindo witness ${inCommand(join(dirname(this.path), this.shown(f.path)))}`).join("\n")}\n` : ""}`, this.path);
  }

  private shown = (f: string): string => relative(dirname(resolve(this.path)), f);

  // Refuses when a file that would be taken for a new one can be on record already: its lines would stand there twice.
  private checkTwice(beside: Beside, readings: Parameters<Beside["twice"]>[0]): void {
    const files = beside.twice(readings);
    if (files.length === 0) return;
    // Moved away with the older ones, the file that was read last would be missing.
    if (files.some(beside.canBeLast)) this.unclear(files);
    const one = files.length === 1;
    const names = files.map((f) => quoted(this.shown(f.path))).join(", ");
    throw new Stuck(EXIT.usage, `NOT DONE: ${names} ${one ? "says" : "say"} nothing but what is on record already, so nothing here shows whether ${one ? "it is one of those older files, copied or packed anew, or a newer one" : "they are those older files, copied or packed anew, or newer ones"}. Nothing was sent. If ${one ? "it is an older one" : "they are older ones"}, move ${one ? "it" : "them"} to another folder, not one beside the log, and run this again. Keep ${one ? "it" : "them"} there: a check needs every file.`, this.path, "", `If ${one ? "it is a newer one" : "they are newer ones"}, only a new log goes on, one that names this one: chirindo witness successor ${inCommand(this.path)} <new log>. Give the new ID to whoever has this one's.`);
  }

  // The file read last may be gone, and what is here only begin like it. No answer is asked for: a natural one could
  // leave lines out, or put them on record twice.
  private unclear(files: readonly Rotated[]): never {
    const names = [...new Set(files.map((f) => f.path))];
    const n = this.segment.length;
    const on = `This record ends with entry ${this.tree.size}, and what it holds can be checked as before. Go on in a new log that names it: chirindo witness successor ${inCommand(this.path)} <new log>. Give the new ID to whoever has this one's. Lines after entry ${this.tree.size} stay in the files that they are in, without a receipt: keep those. So that it doesn't happen again: ${n === 0 ? "" : "let every entry differ, by a time, as record does, or by a number that never starts again, and "}keep the files' times when you move or copy them (mv, cp -a).`;
    throw new Stuck(EXIT.usage, `NOT DONE: ${this.place.file === this.id ? "the log's file was emptied or cut, and nothing shows for certain which file holds what it said." : "the file that was read last isn't here under its own ID, and nothing shows whether it was packed or deleted."} What is here ${names.length === 0 ? "" : `(${names.map((f) => quoted(this.shown(f))).join(", ")}) `}${n === 0 ? "can be older files, copied or packed anew, or newer ones" : `begins with the same ${n === 1 ? "line" : `${n} lines`}, and so can a newer file`}. Going on could leave lines out of the record, or put them in twice, so nothing was sent, and no answer is asked for.`, this.path, "", on);
  }

  // Asks whoever runs the log which of these is so. Each command brings about just what it is for.
  private unsure(beside: Beside, readings: readonly Reading[], now: Entries): never {
    const { shown } = this;
    const fresh = [...new Map(readings.flatMap((r) => r.fresh).map((f) => [f.path, f])).values()].sort(byAge);
    const names = fresh.map((f) => quoted(shown(f.path))).join(", ");
    const log = `chirindo witness ${inCommand(this.path)}`;
    const command = (r: Reading): string | undefined => (r.unsorted === true ? `${log} --rotated <the oldest> --rotated <the next>, and so on. ${UNSORTED}` : beside.named(r.fresh.map((f) => f.path), readings) !== 0 ? undefined : `${log} ${r.fresh.map((f) => `--rotated ${inCommand(join(dirname(this.path), shown(f.path)))}`).join(" ")}`);
    // A packed one that stands beside its plain one goes with it, or it would be asked about next.
    const list = (files: readonly Rotated[]): string => files.flatMap((f) => [f.path, ...(existsSync(`${f.path}.gz`) ? [`${f.path}.gz`] : [])]).map((f) => quoted(shown(f))).join(", ");
    const head = `NOT DONE: the log was rotated more than once between two looks at it, or while nothing watched it, and it isn't certain which files belong to it: ${names}. A wrong one would spoil its record, so nothing was sent.`;
    const other = fresh.filter(beside.maybeOther);
    const own = other.map((f) => `If ${quoted(shown(f.path))} is another log, such as another agent's, give it its own record first, and run this again after that: chirindo witness ${inCommand(join(dirname(this.path), shown(f.path)))}\n`).join("");
    const forGood = "What is named with --rotated goes on this record for good. A wrong file can't be taken off it again.";
    const foreign = `If one of them isn't part of the log, move it to another folder, with its packed copy if it has one, and run this again.`;
    // Which file was read last may be known by nothing but how it begins.
    const guess = readings.some((r) => beside.guessed(r) !== undefined) ? `If the file that was read last was deleted, and the next one only begins with the same ${this.segment.length === 1 ? "line" : "lines"}, don't run ${readings.length === 1 ? "that" : "any of these"}: ${this.segment.length === 1 ? "that line" : "those lines"} of the next one would be missing from the record. Then it can only go on in a new log.\n` : "";
    const only = readings.length === 1 ? command(readings[0]!) : undefined;
    if (only !== undefined) {
      const edited = !readings[0]!.byId && this.segment.length > 0 && this.looksEdited(now) ? ` If ${quoted(basename(this.path))} was changed instead, and ${names} is a copy from before, put that copy back in its place.` : "";
      throw new Stuck(EXIT.usage, own === "" ? `${head} Name those that do, oldest first, once: ${only}${edited}\n${guess}${foreign}` : `${head}\n${own}${forGood} If ${names} ${fresh.length === 1 ? "belongs" : "belong"} to this log: ${only}${edited}\n${guess}${foreign}`, this.path);
    }
    const lines = readings.map((r) => {
      if (r.fresh.length === 0) return `If nothing was rotated, and the log was only moved, copied or saved anew: move ${list(fresh)} to another folder, not one beside the log, and run: ${log}`;
      const those = `${r.fresh.map((f) => quoted(shown(f.path))).join(", then ")} ${r.fresh.length === 1 ? "holds" : "hold"} the log's entries from number ${(r.gone === true ? this.tree.size : this.place.start) + 1} on`;
      return `If ${those}: ${command(r) ?? "nothing here tells that from what is on record, so it can only go on in a new log."}`;
    });
    throw new Stuck(EXIT.usage, `${head} Run once what is true. A wrong answer can't be taken back, so ask somebody who knows if you don't:\n${own}${own === "" ? "" : `${forGood}\n`}${lines.join("\n")}\n${guess}${foreign}`, this.path);
  }

  // The current file is an older one, and these came after it.
  private stayAt(after: readonly { path: string; id: string }[]): void {
    this.behind = true;
    const plain = after.filter((f) => !f.path.endsWith(".gz"));
    this.next = plain.map((f) => ({ fd: openSync(f.path, "r"), ino: BigInt(f.id.split(".")[0]!), before: "rotated", at: clock() }));
    this.unread = after.filter((f) => !plain.includes(f)).map((f) => f.id);
    this.place.next = after.map((f) => f.id);
  }

  // Before anything that comes after them goes on record.
  private settled(files: readonly string[]): void {
    const open = files.find(stillWritten);
    if (open !== undefined && this.grace > 0) throw new NotNow(`NOT DONE: the log was rotated a moment ago, and a program may still write to ${quoted(open)}. Nothing was sent. Run this again in a moment. If it stays so, make that program reopen its log, or restart it.`, HELD_MS);
  }

  // Takes in the rest of these files, the first of which was being read, and then the
  // current file as a new one. `last`: up to the first one that a program still has open, and stays there.
  private *goOnWith(files: readonly string[], now: Entries, last: boolean, gone = false): Work<void> {
    if (gone) {
      this.place.read.push({ id: this.place.file!, time: this.place.written ?? "0", size: 0, from: this.place.start, to: this.tree.size });
      this.place.start = this.tree.size;
    }
    let left = this.segment.length;
    const here = this.id;
    const was = this.place.file;
    // Copied and emptied: then the copy is done.
    if (!last && here !== was) this.settled(files);
    const held = this.grace === 0 || here === was ? -1 : files.findIndex(stillWritten);
    const after = this.next.length > 0 ? this.place.next : [];
    const stats = files.map((f) => statSync(f, { bigint: true }));
    const ids = stats.map(fileId);
    for (const id of ids) this.seen.add(id);
    if (left > 0) for (const id of [...ids.slice(1), here]) this.asNew.add(id);
    for (const [i, f] of files.entries()) {
      if (i === held) {
        closeSync(this.fd);
        this.openFile(openSync(f, "r"));
      }
      const hashes = i === held ? yield* this.whole() : (yield* entriesOf(f, true)).hashes;
      const ok = left === 0 ? 0 : this.same(hashes);
      if (ok < left) {
        if (ok === 0) throw new Stuck(EXIT.usage, `NOT DONE: ${quoted(f)} isn't the file that holds the log's entries from number ${this.place.start + 1} on. Nothing was sent. Name the one that does first.`, this.path);
        throw new Stuck(EXIT.changed, `CHANGED: ${quoted(f)} should go on from entry ${this.place.start + 1}, and it differs from entry ${this.place.start + ok + 1} on. Nothing was sent. ${PUT_BACK}`, this.path);
      }
      if (i > 0) {
        this.endFile(stats[i - 1]!);
        this.place.file = ids[i]!;
        this.place.next = [...ids.slice(i + 1), here, ...after];
        this.save(true); // as in newFile
      }
      left = 0;
      yield* this.add(hashes.slice(ok), stats[i]!);
      if (i === held) return this.stayAt(files.slice(i + 1).map((path, k) => ({ path, id: ids[i + 1 + k]! })));
    }
    this.place.next = after;
    const emptied = here === was ? " Lines written while it was copied and emptied may be missing from the record; rotating by rename loses none." : "";
    yield* this.newFile(now, stats.at(-1)!, files.map((f) => `${quoted(basename(f))} read to the end`).join(", "), emptied);
  }

  // What comes now is another file's than this one.
  private endFile(was: BigIntStats): void {
    this.place.read.push(readFile(was, this.place.start, this.tree.size));
    this.place.start = this.tree.size;
  }

  private *newFile(now: Entries, was: BigIntStats, how: string, ending: string): Work<void> {
    this.endFile(was);
    this.place.file = this.id;
    const next = this.tree.size + 1;
    this.save(true); // before its entries: they must not be taken for the last file's
    yield* this.add(now);
    if (next > 1) this.onNotice(`The log was rotated${how === "" ? "" : ` (${how})`}. The same record goes on from entry ${next}. Keep the older files: whoever checks the log needs them all.${ending}`);
  }

  private differs(now: Entries, deleted = ""): never {
    const first = this.place.start;
    const same = this.same(now);
    const seg = this.segment;
    const last = Entries.of(this.splitter.end());
    if (same === now.length && seg.length === same + 1 && last.length === 1 && last.at(0).equals(seg.at(same))) throw new WitnessLogError(EXIT.usage, `NOT DONE: the last line of ${quoted(this.path)}, entry ${first + same + 1}, has lost its line break. Nothing else is missing. Give it one and run this again: echo >> ${inCommand(this.path)}`);
    if (same === now.length) throw new Stuck(EXIT.shorter, `SHORTER: ${this.tree.size} entries were recorded and ${first + now.length} are left. Nothing more is sent for this log. ${ROTATED_HINT} ${deleted}${PUT_BACK}`, this.path);
    throw new Stuck(EXIT.changed, `CHANGED: from entry ${first + same + 1} on, the log is not what was recorded. Nothing more is sent: a new receipt would vouch for the changed log. ${ROTATED_HINT} ${deleted}${PUT_BACK}`, this.path);
  }

  // Throws when the log no longer is what this receipt was signed for. `compare` is false
  // for one that was compared already.
  private fits(r: WitnessReceipt, compare = true, tree: HashTree = this.tree): void {
    const n = countOf(r);
    if (r["fork"] === "true") throw gotAhead(n, this.path);
    if (n > tree.size) throw new Stuck(EXIT.shorter, `SHORTER: the witness saw ${n} entries on ${r["received_at"]} and ${tree.size} are here. Nothing was sent. ${tree.size === 0 ? "If the log's disk is gone, bring back a copy of the log." : `${ROTATED_HINT} ${PUT_BACK}`}`, this.path);
    if (compare && !heldBy(tree, r)) throw new Stuck(EXIT.changed, `CHANGED: ${n === 1 ? "entry 1" : `at least one of entries 1 to ${n}`} is not what the witness saw on ${r["received_at"]}. Nothing was sent. ${PUT_BACK}`, this.path);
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
    if (r["fork"] === "true") throw gotAhead(countOf(r), this.path);
    if (!this.rely(mine)) this.refuse();
    return { ok: true };
  }

  // Notes where each file of a rotated log begins, so that newer files can be checked
  // without the older ones.
  private noteFiles(): void {
    for (const s of [...startsOf(this.place), this.place.start]) {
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

  // The only way into the record. `st`: the file that says these, when it isn't the open one.
  private *add(fresh: Entries, st = fstatSync(this.fd, { bigint: true })): Work<void> {
    if (fresh.length === 0) return;
    if (!this.lock.mine()) throw new TakenOver();
    if (this.tree.size > 0 && this.tree.size === this.place.start) fresh = this.notAgain(fresh, st);
    const { size } = this.tree;
    const next = this.toItsEnd(this.canRead(fresh, size + 1), size + 1);
    // Receipts that are newer than the private folder.
    const ahead = this.receipts.filter((r) => countOf(r) > size && countOf(r) <= size + next.length);
    if (ahead.length > 0) {
      const t = new LogTree();
      yield* sealInto(t, new HashList(Buffer.concat([this.tree.contents(0).bytes, next.bytes])), this.salts);
      for (const r of ahead) this.fits(r, true, t);
    }
    yield* this.tree.add(next);
  }

  // Of the first lines of a file, those that aren't on record. They are when it is an older file again, whose
  // own file is gone, such as after a rotation that somebody took back with a copy.
  private notAgain(fresh: Entries, st: BigIntStats): Entries {
    const beside = this.beside(rotatedFiles(this.path).filter((f) => f.ino !== st.ino), fresh, st);
    const back = beside.cameBack();
    const rotated = statSync(this.path, { bigint: true, throwIfNoEntry: false })?.ino !== st.ino; // since then
    if (back === undefined || (this.seen.has(back.part.id) && back.part.id !== fileId(st)) || this.asNew.has(fileId(st)) || rotated) return fresh;
    const { part: r, lines } = back;
    const one = lines === 1;
    const says = `${quoted(rotatedFiles(this.path).find((f) => f.ino === st.ino)?.path ?? this.path)} begins with what is on record as ${one ? `entry ${r.from + 1}` : `entries ${r.from + 1} to ${r.from + lines}`}, and the file that held ${one ? "it" : "these"} isn't there any more`;
    if (back.as === "new") {
      this.onNotice(`${says}. The log was rotated and empty since, so its lines go on record as new ones. If you put that older file back instead, with a copy, ${one ? "that line is" : "those lines are"} on record twice now.`);
      return fresh;
    }
    if (back.as === "unsure") throw new Stuck(EXIT.usage, `NOT DONE: ${says}. It can be that file again, or a new one that begins the same, and nothing here shows which. Nothing was sent. If you have the older file, put it back beside this one and run this again.`, this.path);
    const on = this.tree.contents(r.from);
    const same = fresh.sameUpTo(on);
    if (same < on.length) throw new Stuck(EXIT.usage, `NOT DONE: ${says}. The log has gone on since: entry ${r.from + same + 1} and later are on record too, and not in it. Nothing was sent. Put the log's newest file back in its place, and run this again.`, this.path);
    this.place = { ...this.place, start: r.from, read: this.place.read.slice(0, this.place.read.indexOf(r)) };
    this.onNotice(`${says}. So it is that file again. Nothing of it goes on record a second time.`);
    return fresh.slice(same);
  }

  // Takes off again what a run that has to stop had added since the last time that all was in order.
  private undo(): void {
    if (this.lock.mine() && this.tree.kept > this.saved) this.tree.cut(this.saved);
  }

  // These without what stands behind the line that ends the log: a receipt for more would make it read
  // CHANGED for ever.
  private toItsEnd(fresh: Entries, first: number): Entries {
    this.closedAt ??= fresh.closing(first, this.identity.header);
    if (this.closedAt === undefined) return fresh;
    if (!this.ending) throw new ClosedLog(`entry ${this.closedAt} of this log ends it, and names the log that it goes on in`, `Write to that one. If nobody finished that here: chirindo witness successor ${inCommand(this.path)} <new log>.`);
    return fresh.slice(0, Math.max(0, this.closedAt - first + 1));
  }

  // How many entries of the current file, from its first, are the ones on record.
  private same(now: Entries): number {
    return this.canRead(now, this.place.start + 1).sameUpTo(this.segment);
  }

  private looksEdited(now: Entries): boolean {
    return looksEdited(this.segment, now);
  }

  // Refuses lines that only a later version of the package makes, signed with this log's key: one of a
  // kind that is unknown here, and one that announces an erasure (spec section 8.1).
  private canRead(e: Entries, first: number): Entries {
    const later = e.later(first, this.logId);
    if (later !== undefined) throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${unknownKind(later)} Update the package.`);
    const erased = e.notices(first, this.logId)[0];
    if (erased !== undefined) throw tooOld(`entry ${erased.by} of this log, signed with its key, announces that entry ${erased.entry} was erased`, "Nothing more is sent for this log. If you erased nothing, somebody else has this log's key.");
    return e;
  }

  // Why the entries of a new file at the log's path aren't on record yet, or null when none wait.
  get waits(): string | null {
    return this.fd >= 0 && (this.unread.length > 0 || this.next.some((n) => fstatSync(n.fd).size > 0)) ? between(fstatSync(this.fd)) : null;
  }

  // Goes on in the file that is at the log's path now, to write there. Not while the one before may
  // still be written to: its lines come first.
  enter(): void {
    if (!existsSync(this.path)) makeLog(this.path, fstatSync(this.fd));
    this.readNew(ROTATE_GRACE_MS, true);
    if (this.next.length > 0) throw new Between(between(fstatSync(this.fd)), HELD_MS);
  }

  // Takes in what was added since the last call, through a rotation too. Throws
  // CHANGED or SHORTER when the file was rewritten: a rewritten log must not get
  // another receipt. `into`: goes on in a new file also while that is empty.
  readNew(graceMs = ROTATE_GRACE_MS, into = graceMs === 0): void {
    if (this.fault !== null) throw this.fault;
    this.looking = true;
    try {
      this.look(graceMs, into);
    } catch (e) {
      // What was found while they were being renamed says nothing.
      const moved = e instanceof WitnessLogError && !(e instanceof ClosedLog) && statSync(this.path, { bigint: true, throwIfNoEntry: false })?.ino !== (this.next.at(-1)?.ino ?? this.ino);
      throw (this.fault = lasting(moved ? new Reopen("The log's files were renamed or packed while they were read.") : e));
    } finally {
      this.looking = false;
    }
  }

  private look(graceMs: number, into: boolean): void {
    this.grace = graceMs;
    this.lateLines();
    this.lookForNext();
    const st = fstatSync(this.fd, { bigint: true });
    if (Number(st.size) < this.offset || !this.tailStands()) {
      if (this.next.length === 0) return atOnce(this.gap()); // cut to a shorter one in place, as `copytruncate` does after copying
    } else if (this.next.length === 0 && Number(st.size) === this.offset && st.ctimeNs !== this.readAt) this.compareAll(); // the same length and a new time: written over in place, or only touched
    const before = this.offset;
    const held = this.held();
    if (held === "there") this.take();
    if (this.next.length === 0) return;
    if (this.offset > before) this.grewAt = clock();
    if (!into && this.next.length === 1 && fstatSync(this.next[0]!.fd).size === 0) return; // nothing to go on with yet
    // One that was saved anew, or deleted, holds nothing of the log any more.
    if (held !== "gone" && graceMs > 0 && !(into && this.next[0]!.before !== "rotated") && this.mayGrow(graceMs)) return;
    if (held === "packing" && fstatSync(this.fd).nlink > 0) this.take();
    if (this.unread.length > 0) throw new Reopen("A file that came in between was packed. It is read now that nobody writes to the one before it.");
    atOnce(this.replaced());
    if (this.next.length > 0) this.look(graceMs, into);
  }

  // What became of the current file. A line that is written to it once it was packed, or while it is, may be
  // in no file at all afterwards, so it isn't read on then: what the packed one says counts.
  private held(): "there" | "packing" | "gone" {
    if (fstatSync(this.fd).nlink === 0) return "gone";
    if (statSync(this.path, { bigint: true, throwIfNoEntry: false })?.ino === this.ino) return "there";
    const all = rotatedFiles(this.path);
    const name = all.find((f) => f.ino === this.ino)?.path;
    return all.some((f) => COMPRESSED.test(f.path) && f.path.replace(COMPRESSED, "") === name) ? "packing" : "there";
  }

  // Whether the program that wrote the current file may not write to the next one yet.
  private mayGrow(graceMs: number): boolean {
    const now = clock();
    if (now - Math.max(this.grewAt, this.next[0]!.at) < graceMs || !longAgo(fstatSync(this.fd).mtimeMs, graceMs)) return true;
    if (this.heldBy !== null && now - this.heldAt < 1_000) return true;
    this.heldBy = writerOf(fstatSync(this.fd));
    this.heldAt = now;
    if (this.heldBy !== null && !this.toldHeld) {
      this.toldHeld = true;
      const why = between(fstatSync(this.fd));
      this.onNotice(`${why[0]!.toUpperCase()}${why.slice(1)}.`);
    }
    return this.heldBy !== null;
  }

  // Another file at the log's path is opened as soon as it is seen: from then on it is
  // known by itself, wherever rotation moves it.
  private lookForNext(): void {
    const newest = this.next.at(-1) ?? { fd: this.fd, ino: this.ino };
    const st = statSync(this.path, { bigint: true, throwIfNoEntry: false });
    if (st === undefined || st.ino === newest.ino) return; // or moved away and not made again yet
    if (st.ino === this.ino) return this.takenBack();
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

  // Somebody undid the rotation: the current file is at the log's path again.
  private takenBack(): void {
    if (this.next.some((n) => fstatSync(n.fd).size > 0)) this.onNotice(`${quoted(this.path)} is the file again that it was before the last rotation. What was written to the one in between isn't on record. If it belongs in the log, add it there.`);
    for (const n of this.next) closeSync(n.fd);
    this.next = [];
    this.place.next = [];
    this.unread = [];
    this.behind = false;
    this.save();
  }

  // The first of the files read to their end after which nothing went on record, and that got more since or is
  // at the log's path again: what was added to it comes next then. Its place in `read`.
  private wasLast(size: number): number | undefined {
    const { read, start, file } = this.place;
    if (start !== size) return undefined;
    const at = statSync(this.path, { bigint: true, throwIfNoEntry: false });
    const files = rotatedFiles(this.path);
    const i = read.findIndex((r) => {
      if (r.to !== size || r.id === file || r.id.endsWith(".0")) return false;
      const own = files.find((f) => f.id === r.id);
      const back = at !== undefined && fileId(at) === r.id;
      if (!back && (own === undefined || own.size === r.size)) return false;
      // What a stopped process put on record after that can be from the file that came next: then nothing goes back.
      const { kept } = this.tree;
      return kept <= size || (this.entriesOr(back ? this.path : own!.path)?.sameUpTo(keptContents(this.dir, r.from, kept)) ?? 0) > size - r.from;
    });
    return i < 0 ? undefined : i;
  }

  // Goes on in one of the files that were read to their end, as if none had come after it.
  private goBackTo(i: number): void {
    const { file, next, read } = this.place;
    const { id, from, time } = read[i]!;
    this.place = { ...this.place, start: from, file: id, next: [...read.slice(i + 1).map((r) => r.id), ...(file === null ? [] : [file]), ...next], read: read.slice(0, i), written: time };
  }

  private take(): void {
    const fresh = atOnce(this.read());
    if (fresh.length > 0) this.foreign = true;
    atOnce(this.add(fresh));
    this.saved = this.tree.size;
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
    atOnce(this.gap());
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
      const same = now.sameUpTo(was);
      if (same < was.length) throw new Stuck(EXIT.changed, `CHANGED: entry ${o.start + same + 1}, in the file before the current one, is not what was recorded. Nothing more is sent: a new receipt would vouch for the changed log. ${PUT_BACK}`, this.path);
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

  // Finds out from the files that are there how the log goes on, as after a time in which nothing watched it.
  private *gap(): Work<void> {
    const { fd } = this;
    for (const n of this.next.splice(0)) closeSync(n.fd);
    this.unread = [];
    this.behind = false;
    this.openFile();
    if (!this.old.some((o) => o.fd === fd)) closeSync(fd);
    yield* this.afterGap(yield* this.whole(), [], true);
    this.place.next = this.place.next.slice(0, this.unread.length + this.next.length);
    this.settle();
  }

  // Goes on with the next file that was seen at the log's path, now that the one before
  // has been read to its end. Nothing but those two is read, unless something else happened too.
  private *replaced(): Work<void> {
    const { fd, before } = this.next.shift()!;
    this.behind = false;
    this.heldBy = null;
    this.toldHeld = false;
    const { start } = this.place;
    const rest = yield* this.read();
    rest.append(Entries.of(this.splitter.end()));
    const said = new HashList(Buffer.concat([this.segment.bytes, rest.bytes]));
    let was = fstatSync(this.fd, { bigint: true });
    const own = fileId(was);
    const old: OldFile = { fd: this.fd, offset: this.offset, until: clock() + WATCH_OLD_MS, told: false, foreign: this.foreign, start, atLine: this.atLine };
    this.old.push(old);
    this.openFile(fd);
    const now = yield* this.whole();
    const others = this.beside(this.around().filter((f) => !this.next.some((n) => n.ino === f.ino)), this.segment);
    let strange = others.strangers;
    let name = this.around().find((f) => f.id === own)?.path;
    if (was.nlink > 0n) this.seen.add(own);
    let more: Entries | null = rest;
    // It is gone. What it was packed into says what was in it: a line written afterwards is in no file.
    if (was.nlink === 0n) {
      const packed = strange.filter((f) => f.path.endsWith(".gz") && [others.entries(f)?.sameUpTo(said)].some((n) => n !== undefined && n > 0 && n >= this.segment.length && (n === said.length || n === others.entries(f)!.length)));
      name = packed.length === 1 ? packed[0]!.path : undefined;
      more = name === undefined ? null : others.entries(packed[0]!)!.slice(this.segment.length);
      strange = strange.filter((f) => f !== packed[0]);
      if (name !== undefined) was = statSync(name, { bigint: true });
    }
    const { length } = this.place.read;
    // Saved anew under the same name, as an editor or `sed -i` does it.
    const saved = before !== "rotated" && this.segment.length > 0 && (this.same(now) === this.segment.length || this.looksEdited(now));
    if (before === "renamed" && was.nlink > 0n && !saved) this.refuseStrays(strayFiles(this.path).filter((f) => f.ino === was.ino), own, 0n, false, now);
    if (more === null || strange.length > 0 || (saved && name === undefined)) yield* this.gap();
    else {
      yield* this.add(more, was);
      if (this.wasLast(this.tree.size) !== undefined) throw new Reopen(LATE_NEXT);
      this.place.next.shift();
      yield* this.newFile(now, was, name === undefined ? "" : `${quoted(basename(name))} read to the end`, "");
      this.save();
    }
    old.record = this.place.read.find((r) => r.id === own);
    if ((this.place.read[length]?.to ?? this.tree.size) - start < said.length) this.onNotice(LOST);
  }

  private lateLines(): void {
    this.old = this.old.filter((o) => {
      const { size, nlink, mtimeNs } = fstatSync(o.fd, { bigint: true });
      if (nlink > 0n && o.record !== undefined) {
        if (size > BigInt(o.offset) && o.record.to === this.tree.size) throw new Reopen(LATE_NEXT);
        o.record.time = String(mtimeNs); // it is known by that when it is packed
      }
      if (!o.told && size > BigInt(o.offset)) {
        o.told = true;
        this.onNotice(nlink === 0n ? LOST : lateText("the older file", this.path));
      }
      if (o.foreign || (clock() < o.until && !o.told)) return true;
      closeSync(o.fd);
      return false;
    });
  }

  // Remembers how far everything was compared. `unread`: nothing of the current file is
  // on record yet.
  private save(unread = false): void {
    // Not with another file open than the one that this is about.
    const own = this.place.file === this.id;
    if (this.fault !== null || !this.lock.mine() || (!own && !unread)) return;
    const { size } = this.tree;
    const { bytes, hash } = unread ? { bytes: 0, hash: createHash("sha256") } : this.atLine;
    this.place.sealed = this.loose.length > 0 ? undefined : { entries: size, root: size === 0 ? "" : this.tree.root().toString("hex"), read: { bytes, sha256: hash.copy().digest("hex") }, receipts: this.kept.seal };
    this.tree.flush();
    this.kept.flush();
    const { mtimeNs, nlink } = fstatSync(this.fd, { bigint: true });
    if (!own) this.place.written = undefined;
    else if (nlink > 0n) this.place.written = String(mtimeNs); // what is written to it once it is packed is in no file
    writePlace(this.dir, this.identity, this.place, () => !this.behind && !this.strange && this.place.next.length === 0 && statSync(this.path, { bigint: true, throwIfNoEntry: false })?.ino === this.ino);
    this.saved = size;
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

  // Adds one entry to the log file and returns its number, or null when the log was rotated at that very
  // moment: then it goes on record once nobody writes to the older file any more. To be called through inTime.
  append(line: Buffer, last = true): number | null {
    try {
      this.enter();
    } catch (e) {
      if (!(e instanceof ClosedLog || e instanceof NotNow)) appendLine(this.path, line, last); // the entry is written whatever happens to receipts
      throw e;
    }
    const before = this.tree.size;
    const { file, offset, foreign } = this;
    const written = appendLine(this.path, line, last);
    this.readNew(ROTATE_GRACE_MS, true);
    if (this.file === file && this.offset === offset + written) this.foreign = foreign; // nobody else wrote
    // Another program may write to the same file, so its lines are skipped over.
    const want = contentHash(line);
    const fresh = this.tree.contents(before);
    for (let i = fresh.length - 1; i >= 0; i--) if (fresh.at(i).equals(want)) return before + i + 1;
    if (this.next.length > 0) return null;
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
          } else if (this.receipts.length > 0 && !this.holds(receipt)) throw gotAhead(countOf(receipt), this.path);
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
    if (countOf(r) > this.tree.size) throw new Stuck(EXIT.shorter, `SHORTER: the witness already signed for ${countOf(r)} entries of this log and ${this.tree.size} are here. Another copy of the log is ahead of this one, or entries were removed here. Nothing was sent. ${PUT_BACK}`, this.path);
    if (!this.holds(r)) throw gotAhead(countOf(r), this.path);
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

const readFile = (st: BigIntStats, from: number, to: number): ReadFile => ({ id: fileId(st), time: String(st.mtimeNs), size: Number(st.size), from, to });

function heldBy(tree: HashTree, r: WitnessReceipt): boolean {
  return countOf(r) <= tree.size && tagged(tree.root(countOf(r))) === r["last_entry_hash"];
}

// With --overtaken the log's recovery key, if it has one, still confirms the new log.
function gotAhead(n: number, path: string): Stuck {
  return new Stuck(EXIT.changed, `FORKED: the witness already holds a different record of ${n === 1 ? "entry 1" : `entries 1 to ${n}`} under this log's ID. Two copies of the log are being written, or its key was used elsewhere. Stopped: a log ID belongs to one log in one place. If an older copy of the log is here, put the newest one in its place and run this again.`, path, "--overtaken ");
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
const OWN = /^\{"(?:time":"[0-9T:.-]{23}Z","action|entry":"\d+","log_id)":/;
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
    if (fstatSync(fd).nlink === 0) throw new NotNow(`NOT RECORDED: ${quoted(path)} was packed or deleted at the very moment at which the entry was written to it. Run this again.`, LINE_MS);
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
      for (const t of [...log.news, ...leftOver(path)]) notice(t);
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
        if (written) entry ??= await numberOf(bytes, from, deadline);
      }
    }
    if (!written) {
      const from = keptEntries(dir);
      await inTime((last) => appendLine(path, bytes, last));
      entry = await numberOf(bytes, from, deadline);
    }
    const got: Asked = entry === null ? { receipt: null, why: trouble ?? ((host as { log: LogWriter } | null)?.log.waits ?? "the process that asks for this log's receipts hasn't read it yet") } : await wait(entry, deadline);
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
  const hash = keptContents(stateDirFor(path), r.entry - 1, r.entry).at(0);
  const bytes = findEntry([path, ...rotatedFiles(path).reverse().map((f) => f.path)], hash);
  // One with a carriage return in it is an entry, and no line of text.
  return bytes === null || bytes.includes(13) ? r : withText(r, bytes);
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
  if (fork !== undefined) throw gotAhead(countOf(fork), join(dir, "..", "..", basename(dir)));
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
  atOnce(sealInto(tree, keptContents(dir, 0, countOf(r)), salts));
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
