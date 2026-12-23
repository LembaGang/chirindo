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

import { randomBytes } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { closeSync, constants, existsSync, fstatSync, fsyncSync, openSync, readFileSync, readSync, readdirSync, statSync, writeSync } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { buildCheckpointFromHead } from "../checkpoint.js";
import { publicKeyFromPrivate } from "../vendor/recorder/index.js";
import { WITNESS_POST_TIMEOUT_MS, collectReceiptsFromWitness, isWitnessAccountKey, witnessCheckpoint, type WitnessReceipt } from "../witness.js";
import { ProofKeeper } from "./proofs.js";
import { buildActionReceipt, countOf, coveringReceipt, receiptFault, type ActionReceipt } from "./receipt.js";
import {
  EXIT,
  SECRET_ENV,
  WitnessLogError,
  appendLeaves,
  appendReceipt,
  chooseWitness,
  loadIdentity,
  hasState,
  loadOrCreateIdentity,
  readLeaves,
  readReceipts,
  readSegment,
  readStopped,
  returnTurn,
  rewriteLeaves,
  stateDirFor,
  takeLock,
  takeTurn,
  tryLock,
  witnessPubOf,
  writeSegment,
  writeStopped,
  type Identity,
  type Lock,
  type WitnessOptions,
} from "./state.js";
import { LogTree, leafHash, tagged } from "./tree.js";

// How often a log may ask for a receipt: at most 40 in a burst and then one every 3
// minutes, 520 in a day. Headless Oracle's witness gives each log 600 a day free.
// Each covers every entry written so far, however many. An Evidence plan key has a
// quota of its own: 200, then one every 110 seconds, stays inside the smallest one.
export const BURST = 40;
export const REFILL_SECONDS = 180;
const ACCOUNT_BURST = 200;
const ACCOUNT_REFILL_SECONDS = 110;
const ACCOUNT_KEY_ENV = "CHIRINDO_WITNESS_ACCOUNT_KEY";
const RETRY_FIRST_MS = 1_000;
const RETRY_MAX_MS = 60_000;
// The witness is asked for everything it holds for this log when a process starts
// and after every so many receipts: a second copy of the log would show there.
const ASK_EVERY = 25;
// Requests one receipt may take: the witness can name another last receipt than the
// one kept here, and the proof is then made again from that one.
const MAX_TRIES = 4;
// A new entry may wake a waiting retry, at most this often.
const WAKE_AFTER_MS = 3_000;
export const POLL_MS = 200;
// After a rename, programs go on writing to the old file until they reopen the log.
// The new file's entries wait until the old one has been quiet for this long.
const ROTATE_GRACE_MS = 5_000;
const WATCH_OLD_MS = 600_000;
const READ_CHUNK = 1 << 20;
const TAIL = 64;
export const MAX_ENTRY = 1 << 20;

// Splits bytes into entries as section 1 of the spec says.
export class EntrySplitter {
  private carry: Buffer[] = [];

  push(chunk: Buffer): Buffer[] {
    const out: Buffer[] = [];
    let at = 0;
    for (let nl = chunk.indexOf(10); nl >= 0; nl = chunk.indexOf(10, at)) {
      const e = this.join(chunk.subarray(at, nl));
      const end = e.length > 0 && e[e.length - 1] === 13 ? e.length - 1 : e.length;
      if (end > 0) out.push(e.subarray(0, end));
      at = nl + 1;
    }
    if (at < chunk.length) this.carry.push(Buffer.from(chunk.subarray(at)));
    return out;
  }

  private join(rest: Buffer): Buffer {
    if (this.carry.length === 0) return rest;
    const e = Buffer.concat([...this.carry, rest]);
    this.carry = [];
    return e;
  }

  // Bytes after the last newline: an entry still being written.
  get unfinished(): Buffer {
    if (this.carry.length > 1) this.carry = [Buffer.concat(this.carry)];
    return this.carry[0] ?? Buffer.alloc(0);
  }

  // The end of a file that another file follows ends its last entry.
  end(): Buffer[] {
    const e = this.unfinished;
    this.carry = [];
    const n = e.length > 0 && e[e.length - 1] === 13 ? e.length - 1 : e.length;
    return n > 0 ? [e.subarray(0, n)] : [];
  }
}

export function readFrom(fd: number, offset: number, each: (chunk: Buffer) => void): number {
  let at = offset;
  const buf = Buffer.allocUnsafe(READ_CHUNK);
  for (;;) {
    const n = readSync(fd, buf, 0, READ_CHUNK, at);
    if (n === 0) return at;
    at += n;
    each(buf.subarray(0, n));
  }
}

// The leaf hashes of one file's entries, a gzipped file's too. `closed` counts text
// after the last newline as an entry.
export function leavesOf(path: string, closed: boolean): { leaves: Buffer[]; unfinished: Buffer } {
  const s = new EntrySplitter();
  const leaves: Buffer[] = [];
  const take = (c: Buffer): void => {
    for (const e of s.push(c)) leaves.push(leafHash(e));
  };
  let fd = -1;
  try {
    if (!statSync(path).isFile()) throw new Error("not a file");
    if (path.endsWith(".gz")) take(gunzipSync(readFileSync(path), { maxOutputLength: 1 << 30 }));
    else {
      fd = openSync(path, "r");
      readFrom(fd, 0, take);
    }
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, `Can't read ${path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
  if (closed) for (const e of s.end()) leaves.push(leafHash(e));
  return { leaves, unfinished: s.unfinished };
}

function sameUpTo(a: readonly Buffer[], b: readonly Buffer[]): number {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a[i]!.equals(b[i]!)) i++;
  return i;
}

// Whether `now` looks like the known entries edited: at least half of its entries,
// and at least two, were there before.
function looksEdited(known: readonly Buffer[], now: readonly Buffer[]): boolean {
  const had = new Set(known.map((l) => l.toString("latin1")));
  const kept = now.filter((l) => had.has(l.toString("latin1"))).length;
  return kept >= 2 && kept * 2 >= now.length;
}

// The files beside `path` that rotation makes: the log's name with a number or date
// behind it or before its ending, gzipped or not. Oldest first.
function rotatedFiles(path: string): { path: string; ino: string; mtime: number }[] {
  const full = resolve(path);
  const base = basename(full);
  const ext = extname(base);
  const stem = base.slice(0, base.length - ext.length);
  const out: { path: string; ino: string; mtime: number }[] = [];
  for (const f of readdirSync(dirname(full))) {
    const behind = f.startsWith(base) && /^[.-]\d[\d._-]*(\.gz)?$/.test(f.slice(base.length));
    const inside = ext !== "" && f.startsWith(stem) && /^[.-]\d[\d._-]*$/.test(f.slice(stem.length).replace(/\.gz$/, "").slice(0, -ext.length)) && f.replace(/\.gz$/, "").endsWith(ext);
    if (!behind && !inside) continue;
    try {
      const st = statSync(join(dirname(full), f), { bigint: true });
      if (st.isFile()) out.push({ path: join(dirname(full), f), ino: String(st.ino), mtime: Number(st.mtimeNs / 1000n) });
    } catch {
      /* gone meanwhile */
    }
  }
  return out.sort((a, b) => a.mtime - b.mtime);
}

// The files that came between the one read last (`ino`, whose entries so far are
// `seg`) and the current one: that file itself first. Null when it isn't there.
function findOlder(path: string, ino: string | null, seg: readonly Buffer[]): { files: string[]; moved: boolean } | null {
  const near = rotatedFiles(path);
  const fits = (f: { path: string }): boolean => {
    try {
      return sameUpTo(seg, leavesOf(f.path, true).leaves) === seg.length;
    } catch {
      return false;
    }
  };
  const moved = near.find((f) => f.ino === ino && fits(f));
  // A copy, or one gzipped meanwhile. An empty beginning proves nothing.
  const first = moved ?? (seg.length > 0 ? near.filter(fits).at(-1) : undefined);
  if (first === undefined) return null;
  return { files: [first.path, ...near.filter((f) => f !== first && f.mtime > first.mtime).map((f) => f.path)], moved: moved !== undefined };
}

export interface CoverResult {
  ok: boolean;
  error?: string;
}

const ROTATED_HINT = "If this is a new file after a rotation, run once with --rotated <the older file>, once for each file in between, oldest first.";

// Another process took over while this one stood still. It goes on; nothing is lost.
class TakenOver extends Error {}

export interface OpenWriter {
  path: string;
  // Files that came before `path` and that nothing watched, oldest first.
  older?: readonly string[] | undefined;
  witness?: WitnessOptions | undefined;
  secret?: string | undefined;
  onNotice?: ((text: string) => void) | undefined;
  // Make the file when it isn't there.
  make?: boolean | undefined;
  lock?: Lock | undefined;
  lockWaitMs?: number | undefined;
}

// The one process that asks for receipts: reads the file, keeps the tree.
export class LogWriter {
  readonly dir: string;
  readonly tree = new LogTree();
  readonly receipts: WitnessReceipt[];
  // Entries covered by a receipt.
  covered = 0;
  // What the witness signed last for this log, as far as known: the next checkpoint
  // must be shown to extend these entries (spec section 2.1).
  private from = 0;
  // Whether the witness asks for that. An older one doesn't know such a proof.
  private proves = false;
  private toldOld = false;
  private segment: Buffer[] = []; // the leaves of the current file
  private fd = -1;
  private ino = 0n;
  private offset = 0;
  private tail: Buffer = Buffer.alloc(0); // the last bytes read before `offset`
  private readAt = 0n; // the file's mtime at the last read
  private splitter = new EntrySplitter();
  private movedAt = 0; // when a new file was first seen, 0 when none
  private movedAway = false; // the old one still had a name then: it wasn't written over
  private sinceAsked = Infinity; // receipts since the witness was asked for its list
  private old: { fd: number; offset: number; until: number; told: boolean } | null = null;

  private constructor(
    readonly path: string,
    dir: string,
    readonly identity: Identity,
    readonly created: boolean,
    private readonly onNotice: (text: string) => void,
    private readonly lock: Lock,
  ) {
    this.dir = dir;
    this.receipts = readReceipts(dir);
  }

  static async open(o: OpenWriter): Promise<LogWriter> {
    const dir = stateDirFor(o.path);
    const lock = o.lock ?? (await takeLock(dir, o.lockWaitMs ?? 1_000));
    let w: LogWriter | undefined;
    try {
      const { identity, created } = loadOrCreateIdentity(dir, chooseWitness(o.witness), o.secret ?? process.env[SECRET_ENV]);
      w = new LogWriter(o.path, dir, identity, created, o.onNotice ?? (() => {}), lock);
      w.load(o.older ?? [], o.make === true);
      writeStopped(dir, null);
      return w;
    } catch (e) {
      if (w !== undefined && e instanceof WitnessLogError && (e.exit === EXIT.changed || e.exit === EXIT.shorter)) writeStopped(dir, e);
      if (w !== undefined) w.close();
      else lock.release();
      throw e;
    }
  }

  get logId(): string {
    return `${this.identity.kid}/${this.identity.sessionId}`;
  }

  get unfinished(): boolean {
    return this.splitter.unfinished.length > 0;
  }

  private load(older: readonly string[], make: boolean): void {
    for (const r of this.receipts) {
      const fault = receiptFault(r, this.identity, this.identity.witness);
      if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `A receipt kept in ${this.dir} can't be used: ${fault}.`);
    }
    const { start, ino } = readSegment(this.dir);
    let known = readLeaves(this.dir);
    this.openFile(make);
    const now: Buffer[] = [];
    this.read((e) => now.push(leafHash(e)));
    if (known.length < start || !this.receiptsFit(known)) {
      // The hashes kept here are damaged or lost. The log's own files replace them,
      // if they are what the receipts say.
      const all = [...older.flatMap((f) => leavesOf(f, true).leaves), ...now];
      if (this.receipts.length === 0 || !this.receiptsFit(all)) {
        if (start === 0 && older.length === 0) {
          for (const l of all) this.tree.add(l);
          for (const r of this.receipts) this.fits(r);
        }
        throw new WitnessLogError(EXIT.unreadable, `${join(this.dir, "leaves")} is damaged. Run once with every older file of the log: --rotated <file>, oldest first.`);
      }
      known = all;
      rewriteLeaves(this.dir, all);
      writeSegment(this.dir, { start: all.length - now.length, ino: String(this.ino) });
      for (const l of all) this.tree.add(l);
      this.segment = now;
      for (const r of this.receipts) this.fits(r);
      return;
    }
    for (const l of known) this.tree.add(l);
    for (const r of this.receipts) this.fits(r);
    this.segment = known.slice(start);
    if (ino === null) {
      // The first time, or a folder from before the file was remembered.
      if (sameUpTo(this.segment, now) < this.segment.length) this.differs(now);
      writeSegment(this.dir, { start, ino: String(this.ino) });
      return this.add(now.slice(this.segment.length));
    }
    this.goOn(now, ino, older, "");
  }

  private receiptsFit(leaves: readonly Buffer[]): boolean {
    const t = new LogTree();
    for (const l of leaves) t.add(l);
    return this.receipts.every((r) => countOf(r) <= t.size && tagged(t.root(countOf(r))) === r["last_entry_hash"]);
  }

  // Goes on with the file that is now open and holds `now`, after the one with inode
  // `was`. A rotated file is found beside the log or was named; without one the
  // entries read before must all still be here.
  private goOn(now: readonly Buffer[], was: string, older: readonly string[], ending: string, movedAway = false): void {
    const seg = this.segment;
    const same = sameUpTo(seg, now);
    const sameFile = String(this.ino) === was;
    const found = sameFile && same === seg.length ? null : findOlder(this.path, was, seg);
    if (same === seg.length && (found === null || !found.moved) && (seg.length > 0 || sameFile)) {
      // The same file grown, or the same entries saved as a new file.
      this.add(now.slice(same));
      if (!sameFile) writeSegment(this.dir, { start: this.tree.size - this.segment.length, ino: String(this.ino) });
      return;
    }
    let files = found?.files ?? [];
    if (older.length > 0) {
      const named = older.map((f) => resolve(f));
      const left = files.filter((f) => !named.includes(f));
      if (left.length > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${left.map((f) => basename(f)).join(", ")} came in between and ${left.length === 1 ? "wasn't" : "weren't"} named. Give every older file, oldest first.`);
      files = named;
    } else if (found !== null && !found.moved && looksEdited(seg, now)) files = [];
    if (files.length === 0) {
      if (seg.length > 0 && (!movedAway || looksEdited(seg, now))) this.differs(now);
    } else {
      files.forEach((f, i) => {
        const { leaves } = leavesOf(f, true);
        const ok = i === 0 ? sameUpTo(seg, leaves) : 0;
        if (i === 0 && ok < seg.length) {
          throw new WitnessLogError(EXIT.changed, `CHANGED: ${f} should go on from entry ${this.tree.size - seg.length + 1}, and it differs from entry ${this.tree.size - seg.length + ok + 1} on. Nothing was sent.`);
        }
        this.add(leaves.slice(ok));
      });
    }
    this.segment = [];
    writeSegment(this.dir, { start: this.tree.size, ino: String(this.ino) });
    const next = this.tree.size + 1;
    this.add(now);
    if (next > 1) this.onNotice(`The log was rotated${files.length > 0 ? ` (${files.map((f) => basename(f)).join(", ")} read to the end)` : ""}. The same record goes on from entry ${next}. Keep the older files: whoever checks the log needs them all.${ending}`);
  }

  private differs(now: readonly Buffer[]): never {
    const first = this.tree.size - this.segment.length;
    const same = sameUpTo(this.segment, now);
    if (same === now.length) throw new WitnessLogError(EXIT.shorter, `SHORTER: ${this.tree.size} entries were recorded and ${first + now.length} are left. Nothing more is sent for this log. ${ROTATED_HINT}`);
    throw new WitnessLogError(EXIT.changed, `CHANGED: from entry ${first + same + 1} on, the log is not what was recorded. Nothing more is sent: a new receipt would vouch for the changed log. ${ROTATED_HINT}`);
  }

  // Throws when the log no longer is what this receipt was signed for.
  private fits(r: WitnessReceipt): void {
    const n = countOf(r);
    if (r["fork"] === "true") throw new WitnessLogError(EXIT.changed, forked(n));
    if (n > this.tree.size) throw new WitnessLogError(EXIT.shorter, `SHORTER: the witness saw ${n} entries on ${r["received_at"]} and ${this.tree.size} are here. Nothing was sent. ${this.tree.size === 0 ? "If the log's disk is gone, bring back a copy of the log, or start a new log under another name." : ROTATED_HINT}`);
    if (tagged(this.tree.root(n)) !== r["last_entry_hash"]) throw new WitnessLogError(EXIT.changed, `CHANGED: ${n === 1 ? "entry 1" : `at least one of entries 1 to ${n}`} is not what the witness saw on ${r["received_at"]}. Nothing was sent.`);
    if (n >= this.covered) this.signedFor(r);
  }

  private signedFor(r: WitnessReceipt): void {
    this.covered = this.from = countOf(r);
    this.proves = r["extends_count"] !== undefined;
  }

  // Compares the log with everything the witness holds for it, and takes in receipts
  // that aren't kept here. False when the witness can't be asked.
  private async askWitness(stop?: AbortSignal): Promise<boolean> {
    const { identity: id } = this;
    const got = await collectReceiptsFromWitness(id.witness.url, id.kid, id.sessionId, stop);
    if (!got.ok) return false;
    const have = new Set(this.receipts.map((r) => r["signature"]));
    for (const r of got.receipts) {
      const fault = receiptFault(r, id, id.witness);
      if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `The witness returned a receipt that can't be used: ${fault}.`);
      const receipt = r as WitnessReceipt;
      if (have.has(receipt["signature"])) continue;
      if (this.receipts.length > 0 && !this.holds(receipt)) throw new WitnessLogError(EXIT.changed, forked(countOf(receipt)));
      this.takeIn(receipt);
    }
    this.sinceAsked = 0;
    return true;
  }

  // Whether this log has the entries that the receipt was signed for.
  private holds(r: WitnessReceipt): boolean {
    return countOf(r) <= this.tree.size && tagged(this.tree.root(countOf(r))) === r["last_entry_hash"];
  }

  private takeIn(r: WitnessReceipt): void {
    this.fits(r);
    appendReceipt(this.dir, r);
    this.receipts.push(r);
  }

  // The witness signed nothing because its last receipt for this log isn't the one the
  // checkpoint was made from: an answer was lost, or the log is written elsewhere too.
  // False when what it names can't be used.
  private goOnFrom(latest: unknown): boolean {
    if (!this.lock.mine()) throw new TakenOver();
    this.proves = true;
    if (latest === null) {
      if (this.from === 0) return false;
      this.onNotice("The witness no longer holds the receipts it gave for this log. Those kept here still count; ask the witness why. It starts again with one for all entries so far.");
      this.from = 0;
      return true;
    }
    if (receiptFault(latest, this.identity, this.identity.witness) !== null) return false;
    const r = latest as WitnessReceipt;
    if (countOf(r) > this.tree.size) throw new WitnessLogError(EXIT.shorter, `SHORTER: the witness already signed for ${countOf(r)} entries of this log and ${this.tree.size} are here. Another copy of the log is ahead of this one, or entries were removed here. Nothing was sent.`);
    if (!this.holds(r)) throw new WitnessLogError(EXIT.changed, forked(countOf(r)));
    if (!this.receipts.some((x) => x["signature"] === r["signature"])) this.takeIn(r);
    this.from = countOf(r);
    return true;
  }

  // `make`: a program that rotates the log may take the file away at any moment.
  private openFile(make = true): void {
    try {
      this.fd = openSync(this.path, make ? constants.O_RDONLY | constants.O_CREAT : "r", 0o600);
    } catch (e) {
      throw new WitnessLogError(EXIT.usage, `Can't read ${this.path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
    }
    const st = fstatSync(this.fd, { bigint: true });
    if (!st.isFile()) throw new WitnessLogError(EXIT.usage, `${this.path} is not a file.`);
    this.ino = st.ino;
    this.offset = 0;
    this.tail = Buffer.alloc(0);
    this.splitter = new EntrySplitter();
  }

  // Reads what the open file has beyond `offset`.
  private read(each: (entry: Buffer) => void): void {
    this.offset = readFrom(this.fd, this.offset, (c) => {
      for (const e of this.splitter.push(c)) each(e);
      this.tail = Buffer.from(c.length >= TAIL ? c.subarray(c.length - TAIL) : Buffer.concat([this.tail, c]).subarray(-TAIL));
      this.lock.touch();
    });
    this.readAt = fstatSync(this.fd, { bigint: true }).mtimeNs;
  }

  private add(fresh: readonly Buffer[]): void {
    if (fresh.length === 0) return;
    if (!this.lock.mine()) throw new TakenOver();
    appendLeaves(this.dir, this.tree.size, fresh);
    for (const l of fresh) {
      this.tree.add(l);
      this.segment.push(l);
    }
  }

  // Takes in what was added since the last call, through a rotation too. Throws
  // CHANGED or SHORTER when the file was rewritten: a rewritten log must not get
  // another receipt.
  readNew(graceMs = ROTATE_GRACE_MS): void {
    this.lateLines();
    let there: bigint | null = null;
    let size = 0;
    try {
      const s = statSync(this.path, { bigint: true });
      there = s.ino;
      size = Number(s.size);
    } catch {
      /* moved away and not made again yet */
    }
    if (there === null || there === this.ino) {
      const st = fstatSync(this.fd, { bigint: true });
      if (Number(st.size) < this.offset || !this.tailStands()) return this.emptied();
      // The same length and a new time: written over in place, or only touched.
      if (Number(st.size) === this.offset && st.mtimeNs !== this.readAt) this.compareAll();
      this.take();
      return;
    }
    const before = this.offset;
    this.take();
    if (this.movedAt === 0) this.movedAway = fstatSync(this.fd).nlink > 0;
    if (this.movedAt === 0 || this.offset > before) this.movedAt = Date.now();
    if (size === 0 && graceMs > 0) return; // nothing to go on with yet
    if (Date.now() - this.movedAt < graceMs) return;
    this.movedAt = 0;
    this.replaced();
  }

  private take(): void {
    const fresh: Buffer[] = [];
    this.read((e) => fresh.push(leafHash(e)));
    this.add(fresh);
  }

  // False when the bytes before `offset` are no longer the ones read there: the file
  // was emptied and has already grown past where it was.
  private tailStands(): boolean {
    if (this.tail.length === 0) return true;
    const b = Buffer.alloc(this.tail.length);
    return readSync(this.fd, b, 0, b.length, this.offset - b.length) === b.length && b.equals(this.tail);
  }

  private compareAll(): void {
    const { leaves } = leavesOf(this.path, false);
    const same = sameUpTo(this.segment, leaves);
    if (same < this.segment.length) this.differs(leaves);
    this.readAt = fstatSync(this.fd, { bigint: true }).mtimeNs;
  }

  // The file was cut to a shorter one in place, as `copytruncate` does after copying.
  private emptied(): void {
    closeSync(this.fd);
    this.openFile();
    const now: Buffer[] = [];
    this.read((e) => now.push(leafHash(e)));
    this.goOn(now, "emptied", [], " Lines written while it was copied and emptied may be missing from the record; rotating by rename loses none.");
  }

  // The path names another file now.
  private replaced(): void {
    const was = this.ino;
    const fd = this.fd;
    const offset = this.offset;
    const ending = this.splitter.end().map(leafHash);
    this.openFile();
    const now: Buffer[] = [];
    this.read((e) => now.push(leafHash(e)));
    try {
      this.add(ending);
      this.goOn(now, String(was), [], "", this.movedAway);
    } finally {
      if (this.old !== null) closeSync(this.old.fd);
      this.old = { fd, offset, until: Date.now() + WATCH_OLD_MS, told: false };
    }
  }

  private lateLines(): void {
    const o = this.old;
    if (o === null) return;
    const size = fstatSync(o.fd).size;
    if (size > o.offset && !o.told) {
      o.told = true;
      this.onNotice("Lines were still written to the older file after the log had moved on. They have no receipts, and a check of both files will read CHANGED from there. Make the program reopen its log at rotation.");
    }
    if (Date.now() > o.until || o.told) {
      closeSync(o.fd);
      this.old = null;
    }
  }

  // Adds one entry to the log file and returns its number.
  append(line: Buffer): number {
    try {
      this.readNew(0);
    } catch (e) {
      appendLine(this.path, line); // the entry is written whatever happens to receipts
      throw e;
    }
    const before = this.tree.size;
    appendLine(this.path, line);
    this.readNew(0);
    // Another program may write to the same file, so its lines are skipped over.
    const want = leafHash(line);
    for (let i = this.tree.size - 1; i >= before; i--) if (this.tree.leaf(i).equals(want)) return i + 1;
    throw new Error("the entry was written but not found in the log afterwards");
  }

  holdsLock(): boolean {
    return this.lock.mine();
  }

  // One receipt for everything recorded so far.
  async cover(timeoutMs = WITNESS_POST_TIMEOUT_MS, stop?: AbortSignal): Promise<CoverResult> {
    if (!this.lock.mine()) throw new TakenOver();
    if (this.sinceAsked >= ASK_EVERY && this.tree.size > this.covered && !(await this.askWitness(stop))) return { ok: false, error: "witness_unreachable" };
    const w = this.identity.witness;
    const accountKey = accountKeyOf();
    const target = { baseUrl: w.url, name: w.name, pinned: witnessPubOf(w), ...(accountKey === undefined ? {} : { accountKey }) };
    const deadline = Date.now() + timeoutMs;
    for (let tries = 1; ; tries++) {
      const count = this.tree.size;
      if (count === 0 || count === this.covered) return { ok: true };
      try {
        if (this.fd >= 0) fsyncSync(this.fd); // lines other programs wrote, before anyone signs for them
      } catch {
        /* not on this system */
      }
      const cp = buildCheckpointFromHead({ sessionId: this.identity.sessionId, count, lastEntryHash: tagged(this.tree.root(count)) }, this.identity);
      const proof = this.proves && this.from > 0 ? { from_count: this.from, path: this.tree.consistency(this.from, count).map(tagged) } : undefined;
      const out = await witnessCheckpoint(cp, publicKeyFromPrivate(this.identity.privateKey), target, Math.max(1, deadline - Date.now()), stop, proof);
      if (out.receipt !== null) {
        if (receiptFault(out.receipt, this.identity, w) !== null) return { ok: false, error: "witness_receipt_mismatch" };
        appendReceipt(this.dir, out.receipt);
        this.receipts.push(out.receipt);
        if (out.receipt["fork"] === "true") throw new WitnessLogError(EXIT.changed, forked(count));
        this.signedFor(out.receipt);
        this.sinceAsked++;
        if (!this.proves && !this.toldOld) {
          this.toldOld = true;
          this.onNotice(`The witness ${w.name} is an older one: it doesn't check that each receipt extends the one before. If a second version of this log is ever signed under this ID, that shows only when the whole log is checked.`);
        }
        return { ok: true };
      }
      if (tries < MAX_TRIES) {
        if (out.latest !== undefined && this.goOnFrom(out.latest) && this.from !== proof?.from_count) continue;
        // A witness that was put back to an older version refuses the proof as such. One
        // that knows it never signs without it.
        if (out.error === "bad_request" && proof !== undefined) {
          this.proves = false;
          continue;
        }
      }
      return { ok: false, error: out.error };
    }
  }

  receiptFor(entry: number): ActionReceipt | null {
    if (!Number.isSafeInteger(entry) || entry < 1 || entry > this.tree.size) throw new WitnessLogError(EXIT.usage, `This log has ${this.tree.size} entries.`);
    const r = coveringReceipt(this.receipts, entry);
    return r === undefined ? null : buildActionReceipt(this.tree, this.identity, entry, r);
  }

  close(): void {
    if (this.fd >= 0) closeSync(this.fd);
    if (this.old !== null) closeSync(this.old.fd);
    this.fd = -1;
    this.old = null;
    this.lock.release();
  }
}

function forked(n: number): string {
  return `FORKED: the witness already holds a different record of ${n === 1 ? "entry 1" : `entries 1 to ${n}`} under this log's ID. Two copies of the log are being written, or its key was used elsewhere. Stopped: a log ID belongs to one log in one place.`;
}

export function accountKeyOf(): string | undefined {
  const k = process.env[ACCOUNT_KEY_ENV]?.trim();
  if (k === undefined || k === "") return undefined;
  if (!isWitnessAccountKey(k)) throw new WitnessLogError(EXIT.usage, `$${ACCOUNT_KEY_ENV} is not ho_live_ followed by 64 lowercase hex characters.`);
  return k;
}

// Written to the disk before it returns: the witness must not sign for a line that a
// power cut then takes away.
function appendLine(path: string, line: Buffer): void {
  if (line.includes(10) || line.includes(13)) throw new Error("an entry is one line");
  if (line.length === 0) throw new Error("an entry can't be empty");
  if (line.length > MAX_ENTRY) throw new Error(`an entry can hold at most ${MAX_ENTRY} bytes`);
  const fd = openSync(path, "a+", 0o600);
  try {
    const size = fstatSync(fd).size;
    const last = Buffer.alloc(1);
    const open = size > 0 && readSync(fd, last, 0, 1, size - 1) === 1 && last[0] !== 10;
    const bytes = Buffer.concat([Buffer.from(open ? "\n" : ""), line, Buffer.from("\n")]);
    let at = 0;
    while (at < bytes.length) at += writeSync(fd, bytes, at);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function explain(error: string | undefined, url?: string): string {
  switch (error) {
    case "witness_unreachable":
    case "witness_timeout":
      return `the witness${url === undefined ? "" : ` at ${url}`} could not be reached`;
    case "witness_unavailable":
      return "the witness's daily limit for free receipts is used up or its store is down";
    case "quota_exceeded":
      return "today's allowance for this log or account is used up";
    case "RATE_LIMITED":
      return "too many requests from this network address in the last minute";
    case "witness_receipt_mismatch":
      return "the answer was not a receipt from the witness this log names. Check the witness's address, key and name";
    case "count_behind_latest":
    case "other_log_at_count":
    case "consistency_proof_required":
    case "consistency_from_count_mismatch":
    case "consistency_proof_invalid":
      return `the witness says that this log doesn't extend the last version it signed (${error}), without showing one that differs from this log`;
    case "pacing":
      return "this log asked for many receipts in a short time";
    default:
      return /^[A-Za-z0-9_]+$/.test(error ?? "") ? `the witness refused (${error})` : `the receipt could not be handled here (${error ?? "unknown"})`;
  }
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
  private readonly burst: number;
  private readonly refillMs: number;
  private loop: Promise<void> | null = null;
  private closed = false;
  private wake: (() => void) | null = null;
  private pausedFor: "retry" | "pacing" | null = null;
  private pausedUntil = 0;
  private triedAt = 0;
  private readonly stop = new AbortController();
  private readonly waiters = new Set<{ entry: number; done: (ok: boolean) => void }>();
  lastError: string | undefined;
  // Set when the log must get no more receipts (it was changed, or is forked).
  fatal: Error | undefined;

  constructor(
    private readonly log: LogWriter,
    private readonly o: PumpOptions = {},
  ) {
    const own = accountKeyOf() !== undefined;
    this.burst = o.burst ?? (own ? ACCOUNT_BURST : BURST);
    this.refillMs = (o.refillSeconds ?? (own ? ACCOUNT_REFILL_SECONDS : REFILL_SECONDS)) * 1000;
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
    if (e instanceof WitnessLogError) writeStopped(this.log.dir, e);
    this.wake?.();
    this.release();
  }

  // Resolves true when a receipt covers `entry`; false after `timeoutMs`, or sooner
  // when it is clear that none will come in that time.
  waitFor(entry: number, timeoutMs: number): Promise<boolean> {
    if (this.log.covered >= entry) return Promise.resolve(true);
    if (this.fatal !== undefined) return Promise.resolve(false);
    if (this.pausedFor === "pacing" && this.pausedUntil - Date.now() > timeoutMs) return Promise.resolve(false);
    return new Promise((resolve) => {
      const w = {
        entry,
        done: (ok: boolean) => {
          clearTimeout(timer);
          this.waiters.delete(w);
          resolve(ok);
        },
      };
      const timer = setTimeout(() => w.done(false), timeoutMs);
      this.waiters.add(w);
      if (this.pausedFor === "retry") {
        if (Date.now() - this.triedAt >= WAKE_AFTER_MS) this.wake?.();
        else if (this.pausedUntil - Date.now() > timeoutMs) w.done(false);
      }
      this.kick();
    });
  }

  private release(): void {
    for (const w of [...this.waiters]) w.done(w.entry <= this.log.covered);
  }

  private async run(): Promise<void> {
    let failures = 0;
    while (!this.closed && this.fatal === undefined && this.log.tree.size > this.log.covered) {
      const r = await this.once(WITNESS_POST_TIMEOUT_MS);
      if (r === null) return;
      if (typeof r === "number") {
        this.lastError = "pacing";
        this.release();
        this.o.onPaced?.(r);
        await this.pause("pacing", r);
        continue;
      }
      if (r.ok) {
        failures = 0;
        this.lastError = undefined;
        this.o.onCovered?.(this.log.covered, this.log.receipts.at(-1)!["received_at"]!);
        for (const w of [...this.waiters]) if (w.entry <= this.log.covered) w.done(true);
        continue;
      }
      if (this.closed) return;
      this.lastError = r.error;
      const wait = Math.min(RETRY_FIRST_MS * 5 ** failures, RETRY_MAX_MS);
      failures++;
      // One quick second try, then whoever waits is told.
      if (failures > 1) {
        this.release();
        this.o.onTrouble?.(explain(r.error, this.log.identity.witness.url), wait);
      }
      await this.pause("retry", wait);
    }
  }

  // One request. A number: how long until one may go. Null: never again.
  private async once(timeoutMs: number): Promise<CoverResult | number | null> {
    let turn = false;
    try {
      const wait = takeTurn(this.log.dir, this.burst, this.refillMs);
      if (wait > 0) return wait;
      turn = true;
      this.triedAt = Date.now();
      const r = await this.log.cover(timeoutMs, this.stop.signal);
      if (!r.ok) returnTurn(this.log.dir, this.burst);
      return r;
    } catch (e) {
      if (turn) returnTurn(this.log.dir, this.burst);
      if (e instanceof WitnessLogError || e instanceof TakenOver) {
        this.fail(e);
        return null;
      }
      return { ok: false, error: (e as Error).message };
    }
  }

  // Never keeps the process alive by itself: close() is what waits.
  private pause(why: "retry" | "pacing", ms: number): Promise<void> {
    this.pausedFor = why;
    this.pausedUntil = Date.now() + ms;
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
    if (this.loop !== null) await Promise.race([this.loop, sleep(timeoutMs)]);
    if (this.loop === null && this.fatal === undefined && this.log.tree.size > this.log.covered && !this.stop.signal.aborted) {
      const r = await this.once(timeoutMs);
      this.lastError = typeof r === "number" ? "pacing" : r?.error;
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
}

// What `record(..., { require: true })` rejects with: the entry is in the log.
export class NoReceiptError extends WitnessLogError {
  constructor(readonly recorded: Recorded) {
    super(EXIT.waiting, `The entry is in the log${recorded.entry === null ? "" : ` (number ${recorded.entry})`} and has no outside receipt yet: ${recorded.why}. Don't record it again: ask with waitFor.`);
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
  // At least 32 random characters. The same secret and log name give the same log ID
  // on any machine; without one the key is made at random and kept beside the log.
  // It brings back the ID, not the log: use it for a log that can be written out
  // again whole, and in one place at a time.
  secret?: string;
  // At most this many receipts in a burst, then one every `refillSeconds`.
  burst?: number;
  refillSeconds?: number;
  // Told about rotations and other things worth knowing. Default: standard error.
  onNotice?: (text: string) => void;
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
  // Waits up to 10 seconds for a last receipt and releases the log.
  close(): Promise<void>;
}

const GUEST_LOOKS_MS = 2_000;

// Opens a log and makes it if it isn't there. Several processes may open the same
// log: the first asks for the receipts, the others write and wait for theirs, and
// one of them takes over when the first ends.
export async function openWitnessedLog(path: string, o: OpenOptions = {}): Promise<WitnessedLog> {
  closeSync(openSync(path, "a", 0o600));
  const dir = stateDirFor(path);
  const notice = o.onNotice ?? ((t: string) => void process.stderr.write(`chirindo: ${t}\n`));
  let host: { log: LogWriter; pump: Pump; proofs: ProofKeeper } | null = null;
  let closed = false;
  let becoming: Promise<boolean> | null = null;

  const dropped = (e: unknown): boolean => {
    if (!(e instanceof TakenOver) || host === null) return false;
    host.pump.fail(e);
    host.proofs.close();
    host.log.close();
    host = null; // another process goes on; this one writes and waits like any other
    return true;
  };

  const become = (): Promise<boolean> =>
    (becoming ??= (async () => {
      if (host !== null) return true;
      if (closed) return false;
      const lock = tryLock(dir);
      if (lock === null) return false;
      const log = await LogWriter.open({ path, make: true, witness: o.witness, secret: o.secret, onNotice: notice, lock });
      host = { log, pump: new Pump(log, { burst: o.burst, refillSeconds: o.refillSeconds }), proofs: new ProofKeeper(dir, log.identity.witness, () => log.receipts, () => log.holdsLock(), notice) };
      host.pump.kick(); // entries a stopped process left without a receipt
      return true;
    })().finally(() => (becoming = null)));

  // The process that makes the log's key needs a moment before others can read it.
  for (let i = 0; !(await become()) && !hasState(dir); i++) {
    if (i === 100) throw new WitnessLogError(EXIT.unreadable, `Another process holds ${join(dir, "lock")} and has made no key.`);
    await sleep(50);
  }
  const known = loadIdentity(dir);
  const logId = `${known.kid}/${known.sessionId}`;

  // Other processes' entries, a rotation and the end of the process that asks for
  // receipts are noticed without a call here.
  let looked = Date.now();
  const timer = setInterval(() => {
    if (host === null) {
      if (Date.now() - looked < GUEST_LOOKS_MS) return;
      looked = Date.now();
      become().catch(() => {});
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

  const reasonOf = (h: { log: LogWriter; pump: Pump }): string => explain(h.pump.lastError ?? "witness_timeout", h.log.identity.witness.url);

  // Waits until `entry` has a receipt, whoever asks for it.
  const wait = async (entry: number, deadline: number): Promise<{ receipt: ActionReceipt | null; why: string }> => {
    for (;;) {
      if (host !== null) {
        const h: { log: LogWriter; pump: Pump } = host;
        const there = h.log.receiptFor(entry); // refuses a number the log doesn't have
        if (there !== null) return { receipt: there, why: "" };
        if (await h.pump.waitFor(entry, Math.max(1, deadline - Date.now()))) return { receipt: h.log.receiptFor(entry), why: "" };
        if (h.pump.fatal instanceof TakenOver) dropped(h.pump.fatal);
        else if (h.pump.fatal !== undefined) throw h.pump.fatal;
        else return { receipt: null, why: reasonOf(h) };
      }
      const receipt = receiptFromDisk(dir, entry);
      if (receipt !== null) return { receipt, why: "" };
      const stopped = readStopped(dir);
      if (stopped !== null) throw stopped;
      if (closed || Date.now() >= deadline) return { receipt: null, why: "the process that asks for this log's receipts has none for it yet" };
      await sleep(POLL_MS / 2);
      await become();
    }
  };

  const recordLine = async (line: string, ro: RecordOptions = {}): Promise<Recorded> => {
    if (closed) throw new Error("this log is closed");
    const deadline = Date.now() + (ro.timeoutMs ?? 10_000);
    const bytes = Buffer.from(line, "utf8");
    let entry: number | null = null;
    if (host !== null) {
      const h: { log: LogWriter; pump: Pump } = host;
      if (h.pump.fatal !== undefined && !dropped(h.pump.fatal)) {
        appendLine(path, bytes);
        throw h.pump.fatal;
      }
      if (host !== null) {
        const from = h.log.tree.size;
        try {
          entry = h.log.append(bytes);
        } catch (e) {
          if (dropped(e)) entry = await numberOf(bytes, from, deadline);
          else {
            if (e instanceof WitnessLogError) h.pump.fail(e);
            throw e;
          }
        }
      }
    }
    if (entry === null) {
      const from = readLeaves(dir).length;
      appendLine(path, bytes);
      entry = await numberOf(bytes, from, deadline);
    }
    const got = entry === null ? { receipt: null, why: "the process that asks for this log's receipts hasn't read it yet" } : await wait(entry, deadline);
    const r: Recorded = got.receipt === null ? { entry, line, receipt: null, why: got.why } : { entry, line, receipt: got.receipt };
    if (r.receipt === null && ro.require === true) throw new NoReceiptError(r);
    return r;
  };

  // The number of a line just written, as the process that reads the log gives it.
  const numberOf = async (bytes: Buffer, from: number, deadline: number): Promise<number | null> => {
    const want = leafHash(bytes);
    for (;;) {
      if (await become()) {
        const h = host!;
        try {
          h.log.readNew(0);
        } catch (e) {
          if (!dropped(e)) {
            h.pump.fail(e as Error);
            throw e;
          }
        }
      }
      const now = readLeaves(dir);
      for (let i = now.length - 1; i >= from; i--) if (now[i]!.equals(want)) return i + 1;
      const stopped = readStopped(dir);
      if (stopped !== null) throw stopped;
      if (closed || Date.now() >= deadline) return null;
      await sleep(POLL_MS / 2);
    }
  };

  return {
    logId,
    record: async (action, ro) => recordLine(entryLine(JSON.stringify(action)), ro),
    recordLine,
    receipt: (entry) => (host !== null ? host.log.receiptFor(entry) : receiptFromDisk(dir, entry)),
    waitFor: async (entry, timeoutMs = 10_000) => (await wait(entry, Date.now() + timeoutMs)).receipt,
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

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// One entry's receipt from what is kept beside the log, whoever is running. Null
// while no receipt covers it.
export function receiptFromDisk(dir: string, entry: number): ActionReceipt | null {
  if (!existsSync(join(dir, "key.json"))) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
  const id = loadIdentity(dir);
  const leaves = readLeaves(dir);
  if (!Number.isSafeInteger(entry) || entry < 1 || entry > leaves.length) throw new WitnessLogError(EXIT.usage, `This log has ${leaves.length} entries on record.`);
  const receipts = readReceipts(dir);
  const fork = receipts.find((x) => x["fork"] !== "false");
  if (fork !== undefined) throw new WitnessLogError(EXIT.changed, forked(countOf(fork)));
  const r = coveringReceipt(receipts, entry);
  if (r === undefined) return null;
  const tree = new LogTree();
  for (const l of leaves.slice(0, countOf(r))) tree.add(l);
  if (tree.size < countOf(r)) throw new WitnessLogError(EXIT.unreadable, `${join(dir, "leaves")} is shorter than the receipts beside it. Run once: chirindo witness <log>`);
  return buildActionReceipt(tree, id, entry, r);
}

// The line record() writes, around the action's JSON text exactly as given. The nonce
// keeps a neighbour's receipt from confirming a guess at what this entry says (spec
// section 3).
export function entryLine(json: string | undefined): string {
  if (json === undefined) throw new Error("the action has no JSON form");
  return `{"time":${JSON.stringify(new Date().toISOString())},"action":${json},"nonce":"${randomBytes(12).toString("base64url")}"}`;
}
