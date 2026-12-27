// A log's files: reading their entries, and telling which of the files beside a log are
// older parts of it. A program or logrotate gives those the log's name with a number or
// a date behind it or before its ending, compressed or not. So may another log's name
// look: a name alone never makes a file part of a log.

import { closeSync, existsSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync, readlinkSync, readSync, realpathSync, statSync, type BigIntStats } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { constants as zlib, createGunzip, gunzipSync } from "node:zlib";
import { firstFrom, fromLaterVersion, isFiller, readNotice, saysErased, type Erased } from "./erased.js";
import { quoted } from "./say.js";
import type { Leaves, LogHeader } from "./seal.js";
import { look, pause } from "./limit.js";
import { EXIT, WitnessLogError, openOrdinary } from "./state.js";
import { atOnce, type Work } from "./store.js";
import { SUCCESSOR_TYPE, readSuccessor } from "./successor.js";
import { HASH, HashList, contentHash } from "./tree.js";

// A check stops at a file that would take it too long. Whoever checks can tell it not to.
export class TooMuch extends WitnessLogError {
  constructor(readonly what: string) {
    super(EXIT.unreadable, `NOT CHECKED: ${what}. A check stops there, so that a stranger's file can't keep it busy. If you expect this one, check it on the command line with: --no-limits.`);
  }
}

const CHUNK = 1 << 15; // small, so that what a piece of it takes in memory is soon free again
const MAX_UNPACKED = 1 << 30;
// What they may have packed: as much, and room for what a packer adds. A hole in a file costs its
// sender nothing.
const MAX_PACKED = MAX_UNPACKED + (1 << 26);
const MAX_READ = 2 ** 34;
// The longest entry that a check takes in, and the most of all files together.
const MAX_ENTRY = 1 << 26;
export const MAX_ENTRIES = 3_000_000;
// The longest line that is read as one of the package's own (spec section 0), and how many of
// those a check reads.
const MAX_OWN = 1 << 20;
// Each signature takes time to check, about as much as twenty entries (a log has two for each
// receipt, and 480 receipts a day without a plan), and each entry that a notice
// names takes many times its size in memory. These are for all of them, in the proof files and in the logs.
export const MAX_SIGNED = 250_000;
const MAX_OWN_BYTES = 1 << 26;

// All of an ordinary file, when it isn't too large for one that is read at once.
export function readOrdinary(path: string, limits = true, most = MAX_WHOLE): Buffer {
  const fd = openOrdinary(path);
  try {
    if (limits && fstatSync(fd).size > most) throw new TooMuch(`${quoted(path)} holds more than ${most >> 20} MB`);
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}
const MAX_WHOLE = 1 << 27;

// How much was read so far of everything that was handed over together: each limit is for the sum.
export class Counted {
  // Of the log's files, and of those of the logs before it.
  entries = 0;
  bytes = 0;
  packed = 0;
  unpacked = 0;
  own = 0;
  ownBytes = 0;
  // Of proof files, and of files with reading keys.
  proofLines = 0;
  proofBytes = 0;
  signed = 0;
  faults = 0;

  add(o: Counts, sign: 1 | -1 = 1): void {
    for (const k of Object.keys(o) as (keyof Counts)[]) this[k] += sign * o[k];
  }

  // Lines of this package's own kind in a log are signed, too.
  limit(path: string): void {
    if (this.signed + this.own > MAX_SIGNED) throw new TooMuch(`there are more than ${MAX_SIGNED} signatures up to this place in ${quoted(path)}`);
    if (this.ownBytes > MAX_OWN_BYTES) throw new TooMuch(`there are more than 64 MB of notices and other lines of this package's own kind up to this place in ${quoted(path)}`);
  }

  // What was read since it stood at `before`.
  since(before: Counts): Counts {
    const out = { ...before };
    for (const k of Object.keys(out) as (keyof Counts)[]) out[k] = this[k] - before[k];
    return out;
  }
}
export type Counts = Omit<Counted, "add" | "since" | "limit">;

export const unknownKind = (entry: number): string =>
  `entry ${entry} is a line of a kind that this version doesn't know. A newer version of the package made it, or somebody with the log's key wrote it.`;

// Splits bytes into entries as section 1 of the spec says.
export class EntrySplitter {
  private carry: Buffer[] = [];

  push(chunk: Buffer): Buffer[] {
    const out: Buffer[] = [];
    let at = 0;
    for (let nl = chunk.indexOf(10); nl >= 0; nl = chunk.indexOf(10, at)) {
      // Of empty lines a small packed file can hold a billion.
      if (nl === at && this.carry.length === 0) {
        while (chunk[at] === 10 || (chunk[at] === 13 && chunk[at + 1] === 10)) at += chunk[at] === 10 ? 1 : 2;
        continue;
      }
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

  // How long the entry is that isn't finished yet.
  get waiting(): number {
    return this.carry.reduce((n, b) => n + b.length, 0);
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

// A line that may be one of the package's own. What it says is read once, whatever files it is looked at
// with, and in whatever order.
class OwnText {
  private said: { logId: string; notice: Erased[] | null; later: number | null } | undefined;
  private named: Map<number, number> | undefined;
  constructor(readonly line: Buffer) {}

  // The entries that it says were erased, or the number that a line of a kind unknown here is signed for.
  read(logId: string): { notice: Erased[] | null; later: number | null } {
    if (this.said?.logId !== logId) {
      const notice = readNotice(this.line, logId);
      this.named = undefined;
      this.said = { logId, notice, later: notice === null ? fromLaterVersion(this.line, logId) : null };
    }
    return this.said!;
  }

  // What it says of this entry.
  naming(entry: number, logId: string): Erased | undefined {
    const { notice } = this.read(logId);
    this.named ??= new Map((notice ?? []).map((e, i) => [e.entry, i] as const).reverse());
    return notice?.[this.named.get(entry) ?? -1];
  }
}

// An erased entry, and the entry that announces it.
export type Announced = Erased & { by: number };

// Entries by their hashes, the places of those that look like erased ones, and the text of those
// that may be lines of the package's own: what these mean depends on the number that they stand at.
export class Entries extends HashList {
  private readonly own: { at: number; text: OwnText }[] = [];
  private readonly fillers: number[] = [];
  private readonly inWords: number[] = []; // those of them that can hardly be a program's own line
  private ownBytes = 0;
  private read: { logId: string; own: number; rows: Map<number, number | number[]>; later: Map<number, number> } | undefined;

  static of(lines: readonly Buffer[]): Entries {
    const out = new Entries();
    out.take(lines);
    return out;
  }

  take(lines: readonly Buffer[]): void {
    for (const e of lines) {
      if (isFiller(e)) {
        this.fillers.push(this.length);
        if (saysErased(e)) this.inWords.push(this.length);
      } else if (e.length <= MAX_OWN && e.includes('"witness.')) {
        this.own.push({ at: this.length, text: new OwnText(Buffer.from(e)) });
        this.ownBytes += e.length;
      }
      this.push(contentHash(e));
    }
  }

  // How many lines may be the package's own, and how long they are together.
  get ownSize(): { lines: number; bytes: number } {
    return { lines: this.own.length, bytes: this.ownBytes };
  }

  append(o: Entries): void {
    for (const { at, text } of o.own) this.own.push({ at: this.length + at, text });
    for (const at of o.fillers) this.fillers.push(this.length + at);
    for (const at of o.inWords) this.inWords.push(this.length + at);
    this.push(o.bytes);
  }

  override slice(from: number, to = this.length): Entries {
    const out = new Entries(super.slice(from, to).bytes);
    for (const { at, text } of this.own) if (at >= from && at < to) out.own.push({ at: at - from, text });
    for (const at of this.fillers) if (at >= from && at < to) out.fillers.push(at - from);
    for (const at of this.inWords) if (at >= from && at < to) out.inWords.push(at - from);
    return out;
  }

  // What those lines say for this log: which of them name an entry as erased, in order. There can be a
  // million such entries, so one alone stands without a list around it.
  private lines(logId: string): NonNullable<Entries["read"]> {
    if (this.read?.logId !== logId || this.read.own !== this.own.length) {
      const rows = new Map<number, number | number[]>();
      const later = new Map<number, number>();
      for (const [i, { at, text }] of this.own.entries()) {
        pause(16);
        const { notice, later: n } = text.read(logId);
        if (n !== null && !later.has(n - at)) later.set(n - at, n);
        for (const { entry } of notice ?? []) {
          const same = rows.get(entry);
          if (same === undefined) rows.set(entry, i);
          else if (typeof same !== "number") same.push(i);
          else if (same !== i) rows.set(entry, [same, i]);
        }
      }
      this.read = { logId, own: this.own.length, rows, later };
    }
    return this.read;
  }

  // The first line at its own number that this version can't read, when the first of these is
  // entry `first` of the log.
  later(first: number, logId: string): number | undefined {
    return this.own.length === 0 ? undefined : this.lines(logId).later.get(first);
  }

  // The erased entry at place `at`: what stands there is the filler, and a notice names it, one of
  // `told` or the first that comes after it here.
  erasedAt(at: number, first: number, logId: string, told?: ReadonlyMap<number, Erased>): Erased | undefined {
    if (!this.isFiller(at)) return undefined;
    const e = told?.get(first + at);
    if (e !== undefined) return e;
    const row = this.lines(logId).rows.get(first + at);
    const rows = row === undefined ? [] : typeof row === "number" ? [row] : row;
    let lo = 0;
    for (let hi = rows.length; lo < hi; ) {
      const mid = (lo + hi) >>> 1;
      if (this.own[rows[mid]!]!.at <= at) lo = mid + 1;
      else hi = mid;
    }
    return lo === rows.length ? undefined : this.own[rows[lo]!]!.text.naming(first + at, logId);
  }

  // All of them.
  erased(first: number, logId: string, told?: ReadonlyMap<number, Erased>): Map<number, Erased> {
    const out = new Map<number, Erased>();
    if (this.lines(logId).rows.size === 0 && (told?.size ?? 0) === 0) return out;
    for (const at of this.fillers) {
      pause();
      const e = this.erasedAt(at, first, logId, told);
      if (e !== undefined) out.set(first + at, e);
    }
    return out;
  }

  // The number of the first of these that ends the log, when the first is entry `first`.
  closing(first: number, h: LogHeader): number | undefined {
    const ends = this.own.find(({ at, text }) => readSuccessor(text.line, first + at, h) !== null);
    return ends === undefined ? undefined : first + ends.at;
  }

  // The entries that the notices among these name.
  *named(logId: string): Generator<Erased> {
    for (const { text } of this.own) for (const e of text.read(logId).notice ?? []) {
      pause();
      yield e;
    }
  }

  // The same, each with the number of the entry that names it.
  notices(first: number, logId: string): Announced[] {
    const out: Announced[] = [];
    for (const { at, text } of this.own) for (const e of text.read(logId).notice ?? []) {
      pause();
      out.push({ ...e, by: first + at });
    }
    return out;
  }

  // The entries that say that they were erased and that nothing names.
  unannounced(first: number, logId: string, told?: ReadonlyMap<number, Erased>): number[] {
    return this.inWords.filter((at) => (pause(), this.erasedAt(at, first, logId, told) === undefined)).map((at) => first + at);
  }

  isFiller(at: number): boolean {
    return this.fillers[firstFrom(this.fillers, at)] === at;
  }

  // As they are kept beside the log: an erased entry by the leaf that `gone` has for it.
  kept(first: number, gone: Leaves): HashList {
    let out: Buffer | undefined;
    for (const at of gone.size === 0 ? [] : this.fillers) gone.get(first + at)?.leaf.copy((out ??= Buffer.from(this.bytes)), at * HASH);
    return out === undefined ? this : new HashList(out);
  }
}

export function* chunksOf(fd: number, from = 0, to = Infinity): Generator<Buffer> {
  const buf = Buffer.allocUnsafe(CHUNK);
  for (let at = from; at < to; ) {
    const n = readSync(fd, buf, 0, Math.min(CHUNK, to - at), at);
    if (n === 0) return;
    at += n;
    yield buf.subarray(0, n);
  }
}

export interface FileEntries {
  hashes: Entries;
  unfinished: Buffer; // bytes after the last newline
  first?: Buffer | undefined; // the first entry
  // Entries that may close the log, with their place among these, from 0.
  closing: { at: number; entry: Buffer }[];
  // Why the file couldn't be read to its end. These are the entries before that place.
  fault?: WitnessLogError;
  // By its own checksum it isn't what was packed: what was read after so many entries may be the
  // damage.
  certain?: number;
}

// The files of a log, one after the other, read as one.
export interface Joined extends FileEntries {
  // After how many entries another file begins, one for each file but the first.
  seams: number[];
  // How many of the entries stand before a file that is damaged.
  sure: number;
}

// The end of a file that another one follows ends its last entry.
export function joined(files: readonly FileEntries[]): Joined {
  // Of a single one no copy is needed.
  const hashes = files.length === 1 ? files[0]!.hashes : new Entries();
  const out: Joined = { hashes, unfinished: Buffer.alloc(0), closing: [], seams: [], sure: 0 };
  files.forEach((f, i) => {
    const before = i === 0 ? 0 : hashes.length;
    if (i > 0) out.seams.push(before);
    out.sure = before + (f.certain ?? 0);
    for (const c of f.closing) out.closing.push({ at: before + c.at, entry: c.entry });
    out.first ??= f.first;
    if (files.length > 1) hashes.append(f.hashes);
    const end = withoutCr(f.unfinished);
    if (i === files.length - 1) {
      Object.assign(out, { unfinished: f.unfinished, ...(f.fault === undefined ? {} : { fault: f.fault }) });
      // Its signature shows whether such a line is whole.
      if (mayClose(end)) out.closing.push({ at: hashes.length, entry: end });
    }
    else if (end.length > 0) {
      out.first ??= end;
      if (mayClose(end)) out.closing.push({ at: hashes.length, entry: end });
      hashes.take([end]);
    }
  });
  if (files.at(-1)?.certain === undefined) out.sure = hashes.length;
  return out;
}

// A file that others follow, though they aren't here.
export function ended(f: FileEntries): FileEntries {
  const { hashes, first, closing } = joined([f, { hashes: new Entries(), unfinished: Buffer.alloc(0), closing: [] }]);
  return { ...f, hashes, first, closing, unfinished: Buffer.alloc(0) };
}

export const withoutCr = (b: Buffer): Buffer => (b.at(-1) === 13 ? b.subarray(0, -1) : b);
const mayClose = (e: Buffer): boolean => e.length <= MAX_OWN && e.includes(SUCCESSOR_TYPE);

class Reading {
  private readonly s = new EntrySplitter();
  private readonly hashes = new Entries();
  private readonly closing: FileEntries["closing"] = [];
  private first: Buffer | undefined;

  push(chunk: Buffer): void {
    this.take(this.s.push(chunk));
  }

  get waiting(): number {
    return this.s.waiting;
  }

  get count(): number {
    return this.hashes.length;
  }

  get own(): { lines: number; bytes: number } {
    return this.hashes.ownSize;
  }

  // `closed` counts text after the last newline as an entry.
  end(closed: boolean): FileEntries {
    if (closed) this.take(this.s.end());
    return { hashes: this.hashes, unfinished: this.s.unfinished, first: this.first, closing: this.closing };
  }

  private take(entries: Buffer[]): void {
    if (this.first === undefined && entries[0] !== undefined) this.first = Buffer.from(entries[0]);
    entries.forEach((e, i) => {
      if (mayClose(e)) this.closing.push({ at: this.hashes.length + i, entry: Buffer.from(e) });
    });
    this.hashes.take(entries);
  }
}

// Read as it is, such a file would be taken for a few entries of odd bytes.
const OTHERWISE = /\.(bz2|xz|zst)$/;
function packed(path: string): void {
  if (OTHERWISE.test(path)) throw new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: of packed files only gzip's are read. Unpack it first.`);
}

// What can't be unpacked isn't a mistake of whoever names it.
export class Broken extends WitnessLogError {
  constructor(path: string, readonly damaged: boolean, why: string) {
    super(EXIT.unreadable, `${quoted(path)} ${why}`);
  }
}

const beginsWithZero = (fd: number): boolean => chunksOf(fd, 0, 1).next().value?.[0] === 0;
const STOPPED = "can't be unpacked. It begins with zeros: whatever wrote it was stopped halfway, or it was damaged since. Take it from a backup, or ask for the file again.";

// The most entries that a packed file of fewer bytes is taken to hold where it is read at once.
const MAX_ALIKE = 1 << 22;

// What a packed file says, in one piece. It ends with how much that is: given room for as much, the
// unpacker needn't put it together from smaller pieces, which takes as much memory again.
function unpackedAtOnce(path: string): Buffer {
  const raw = readFileSync(path);
  if (raw[0] === 0) throw new Broken(path, false, STOPPED);
  // A byte can't hold more than 1,032.
  const chunkSize = Math.max(CHUNK, Math.min(MAX_UNPACKED, 1032 * raw.length, raw.length < 4 ? 0 : raw.readUInt32LE(raw.length - 4) + 1));
  return gunzipSync(raw, { maxOutputLength: MAX_UNPACKED, chunkSize });
}

const cantRead = (path: string, e: unknown): WitnessLogError => (e instanceof WitnessLogError ? e : new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: ${(e as NodeJS.ErrnoException).code ?? quoted((e as Error).message)}.`));

// The hashes of one file's entries, a gzipped file's too. `longest`: an entry of more bytes ends it.
export function* entriesOf(path: string, closed: boolean, longest = Infinity): Work<FileEntries> {
  const r = new Reading();
  let fd = -1;
  try {
    packed(path);
    const st = statSync(path);
    if (!st.isFile()) throw new Error("not a file");
    if (path.endsWith(".gz")) {
      if (st.size > MAX_PACKED) throw new Error("it holds more than 1 GB");
      const all = unpackedAtOnce(path);
      for (let at = 0; at < all.length; at += CHUNK) {
        look();
        r.push(all.subarray(at, at + CHUNK));
        if (r.count > MAX_ALIKE && r.count > st.size) throw new Error(`it unpacks to more than ${MAX_ALIKE} entries, too many for a file of its size`);
        yield;
      }
    } else {
      fd = openSync(path, "r");
      for (const c of chunksOf(fd)) {
        look();
        r.push(c);
        if (r.waiting > longest) throw new Error("it has a line of more than 64 MB");
        yield;
      }
    }
  } catch (e) {
    throw cantRead(path, e);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
  return r.end(closed);
}

// The bytes of a file that somebody handed over, a piece at a time and unpacked: a small
// one can hold a great many. Of a file that is cut short or damaged come all that there are
// before that place. An empty piece says that all before it is whole, by its own checksum.
export async function* piecesOf(path: string, limits: boolean, all = new Counted()): AsyncGenerator<Buffer, void> {
  let fd = -1;
  try {
    packed(path);
    fd = openOrdinary(path);
    if (!path.endsWith(".gz")) {
      for (const c of chunksOf(fd)) {
        look();
        if ((all.bytes += c.length) > MAX_READ && limits) throw new TooMuch(`the files hold more than 16 GB up to this place in ${quoted(path)}`);
        yield c;
      }
      return;
    }
    const took = (n: number): void => {
      look();
      if ((all.packed += n) > MAX_PACKED && limits) throw new TooMuch(`the packed files hold more than 1 GB up to this place in ${quoted(path)}`);
    };
    for await (const c of unpacked(path, fd, took)) {
      if ((all.unpacked += c.length) > MAX_UNPACKED && limits) throw new TooMuch(`the packed files unpack to more than 1 GB up to this place in ${quoted(path)}`);
      yield c;
    }
  } catch (e) {
    throw cantRead(path, e);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

const PACKED = 1 << 14;
const NOTHING = Buffer.alloc(0);
const ZEROS = Buffer.alloc(CHUNK);

// What a packed file says. Zeros up to its end are padding. Whatever else comes after its end was
// put there: what can be unpacked of that is given too, and then the file counts as broken.
async function* unpacked(path: string, fd: number, took: (bytes: number) => void): AsyncGenerator<Buffer, void> {
  if (beginsWithZero(fd)) throw new Broken(path, false, STOPPED);
  const { size } = fstatSync(fd);
  for (let from = 0, more = false; ; more = true) {
    try {
      from = yield* unpackedFrom(path, fd, from, took);
    } catch (e) {
      throw more && e instanceof Broken ? new Broken(path, e.damaged, MORE) : e;
    }
    yield NOTHING;
    for (const c of chunksOf(fd, from)) {
      took(c.length);
      const other = c.equals(ZEROS.subarray(0, c.length)) ? -1 : c.findIndex((x) => x !== 0);
      from += other < 0 ? c.length : other;
      if (other >= 0) break;
    }
    if (from < size) continue;
    if (more) throw new Broken(path, false, MORE);
    return;
  }
}
const MORE = "has something after its end that isn't packed with the rest. Ask for it again.";
// What an unpacker says when something else begins where another packed part could.
const NO_PART = /incorrect header check|unknown compression method|unknown header flags|header crc mismatch/;

// The packed parts that follow each other from `from` on. Returns where the last one ends. The
// unpacker gives nothing of the piece in which it fails. So that piece is then given to
// another one byte by byte.
async function* unpackedFrom(path: string, fd: number, from: number, took: (bytes: number) => void): AsyncGenerator<Buffer, number> {
  let told = 0; // bytes that were given already
  for (let slowAt = -1; ; ) {
    const gz = createGunzip({ chunkSize: CHUNK, flush: zlib.Z_SYNC_FLUSH });
    const out: Buffer[] = [];
    let failed: (Error & { code?: string }) | undefined;
    let wake = (): void => {};
    let got = 0;
    gz.on("data", (c: Buffer) => {
      if (got + c.length > told) out.push(c.subarray(Math.max(0, told - got)));
      got += c.length;
    });
    gz.on("error", (e) => ((failed = e), wake()));
    // At a zero after its end it takes in nothing more, and doesn't say so.
    let ended = false;
    gz.on("end", () => ((ended = true), wake()));
    const put = (b: Buffer | null): Promise<void> => new Promise((go) => (ended ? go() : ((wake = go), b === null ? gz.end() : gz.write(b, () => go()))));
    let at = from;
    let n = PACKED;
    try {
      while (failed === undefined && !ended && n === PACKED) {
        const piece = Buffer.allocUnsafe(PACKED);
        n = readSync(fd, piece, 0, PACKED, at);
        took(n);
        const step = at === slowAt ? 1 : PACKED;
        for (let i = 0; i < n && failed === undefined && !ended; i += step) await put(piece.subarray(i, Math.min(i + step, n)));
        for (const c of out.splice(0)) {
          told += c.length;
          yield c;
        }
        if (failed === undefined) at += n;
      }
      if (failed === undefined) await put(null);
    } finally {
      gz.destroy();
    }
    if (failed === undefined) return from + gz.bytesWritten;
    const { code, message } = failed as Error & { code?: string };
    if (code !== "Z_BUF_ERROR" && slowAt < 0) {
      slowAt = at;
      continue;
    }
    if (code === "Z_BUF_ERROR") throw new Broken(path, hasItsEnd(fd, got), "can't be unpacked to its end: it was cut short, or it is damaged. Ask for it again.");
    if (got > 0 && NO_PART.test(message)) throw new Broken(path, false, MORE);
    throw new Broken(path, true, "is damaged: it doesn't unpack to what was packed. Ask for it again.");
  }
}

// Whether a packed file still ends with the length of its content, though the unpacker found no
// end: then it is damaged, and not cut. `got`: how much there was in it.
function hasItsEnd(fd: number, got: number): boolean {
  const { size } = fstatSync(fd);
  if (size < 18) return false;
  const last = Buffer.alloc(4);
  readSync(fd, last, 0, 4, size - 4);
  const length = last.readUInt32LE();
  // Up to three bytes cut off that length itself.
  return length <= 1032 * size && ![1, 2, 3].some((k) => length >>> (8 * k) === got % 2 ** (32 - 8 * k));
}

// Throws when a stranger's files hold more than a check reads, up to this place in this one.
export function limitsOf(path: string, limits: boolean, all = new Counted()): (entries: number, waiting: number, own?: { lines: number; bytes: number }) => void {
  // Text that differs from line to line takes more than a byte an entry, packed.
  const most = limits && path.endsWith(".gz") ? 1_000_000 + (statSync(path, { throwIfNoEntry: false })?.size ?? 0) : Infinity;
  const before = { ...all };
  return (entries, waiting, own = { lines: 0, bytes: 0 }) => {
    all.entries = before.entries + entries;
    all.own = before.own + own.lines;
    all.ownBytes = before.ownBytes + own.bytes;
    if (entries > most) throw new TooMuch(`${quoted(path)} unpacks to more than ${most} entries, too many for a file of its size`);
    if (!limits) return;
    if (all.entries > MAX_ENTRIES) throw new TooMuch(`there are more than ${MAX_ENTRIES} entries up to this place in ${quoted(path)}`);
    if (waiting > MAX_ENTRY) throw new TooMuch(`${quoted(path)} has a line of more than 64 MB`);
    if (all.own > before.own) all.limit(path);
  };
}

// The same as entriesOf for whoever checks such a file. What stops it is part of the answer.
export async function readGiven(path: string, closed: boolean, limits: boolean, all?: Counted): Promise<FileEntries> {
  const r = new Reading();
  let certain = 0;
  try {
    const fits = limitsOf(path, limits, all);
    for await (const c of piecesOf(path, limits, all)) {
      if (c.length === 0) certain = r.count;
      r.push(c);
      fits(r.count, r.waiting, r.own);
    }
  } catch (e) {
    const fault = cantRead(path, e);
    return { ...r.end(false), unfinished: NOTHING, fault, ...(fault instanceof Broken && fault.damaged ? { certain } : {}) };
  }
  return r.end(closed);
}

export async function readLog(path: string, closed: boolean, limits: boolean, all?: Counted): Promise<FileEntries> {
  const f = await readGiven(path, closed, limits, all);
  if (f.fault !== undefined) throw f.fault;
  return f;
}

// A file's entries, some at a time. Nothing of it is kept, so whoever has seen enough can stop. The end
// of the file ends its last entry.
export async function* someOf(path: string, limits: boolean, all: Counted): AsyncGenerator<Entries, void> {
  const s = new EntrySplitter();
  const fits = limitsOf(path, limits, all);
  let n = 0;
  for await (const c of piecesOf(path, limits, all)) {
    const some = s.push(c);
    fits((n += some.length), s.waiting);
    if (some.length > 0) yield Entries.of(some);
  }
  const end = s.end();
  if (end.length > 0) yield Entries.of(end);
}

// The entries of a file, or none when it can't be read: that is said where it matters.
export function readable(path: string): Entries {
  try {
    return atOnce(entriesOf(path, true, MAX_ENTRY)).hashes;
  } catch {
    return new Entries();
  }
}

// The bytes of the first entry with this hash in these files, or null.
export function findEntry(paths: readonly string[], hash: Buffer): Buffer | null {
  const is = (e: Buffer): boolean => contentHash(e).equals(hash);
  for (const path of paths) {
    const s = new EntrySplitter();
    let fd = -1;
    try {
      if (path.endsWith(".gz")) {
        const all = unpackedAtOnce(path);
        const { size } = statSync(path);
        for (let at = 0, n = 0; at < all.length && (n <= MAX_ALIKE || n <= size); at += CHUNK) {
          const some = s.push(all.subarray(at, at + CHUNK));
          n += some.length;
          const found = some.find(is);
          if (found !== undefined) return Buffer.from(found);
        }
        const found = s.end().find(is);
        if (found !== undefined) return found;
        continue;
      }
      fd = openSync(path, "r");
      for (const c of chunksOf(fd)) {
        const found = s.push(c).find(is);
        if (found !== undefined) return Buffer.from(found);
      }
      const found = s.end().find(is);
      if (found !== undefined) return found;
    } catch {
      /* moved, or can't be read */
    } finally {
      if (fd >= 0) closeSync(fd);
    }
  }
  return null;
}

// The entries of a file that begins with exactly these, once they are as they are kept; or null.
export function* startsWith(path: string, seg: HashList, kept: (e: Entries) => HashList): Work<Entries | null> {
  try {
    if (seg.length > 0 && !beginsLike(path, seg, kept)) return null;
    const { hashes } = yield* entriesOf(path, true);
    return kept(hashes).sameUpTo(seg) === seg.length ? hashes : null;
  } catch {
    return null; // can't be read, or is still being compressed
  }
}

function firstPart(path: string): Buffer {
  const fd = openSync(path, "r");
  let part: Buffer;
  try {
    const b = Buffer.alloc(CHUNK);
    part = b.subarray(0, readSync(fd, b, 0, CHUNK, 0));
  } finally {
    closeSync(fd);
  }
  return path.endsWith(".gz") ? gunzipSync(part, { finishFlush: zlib.Z_SYNC_FLUSH, maxOutputLength: MAX_UNPACKED }).subarray(0, CHUNK) : part;
}

// The first lines of a file as text, without empty ones. None of a file that can't be read.
export function firstLines(path: string): string[] {
  try {
    return firstPart(path).toString("latin1").split("\n").map((l) => l.trim()).filter((l) => l !== "");
  } catch {
    return [];
  }
}

// A look at the first part only: most files beside a log differ from the first line on.
function beginsLike(path: string, seg: HashList, kept: (e: Entries) => HashList): boolean {
  const some = kept(Entries.of(new EntrySplitter().push(firstPart(path))));
  return some.sameUpTo(seg) === Math.min(some.length, seg.length);
}

// What a rotated file's name says: how it was made, and when compared with others made
// the same way.
interface Name {
  how: string;
  number: number; // agent.log.3; -1 for a date
  date: string;
}

export const COMPRESSED = /\.(gz|bz2|xz|zst)$/;

// A log by its own path, and by the one that it leads to when it is a link: rotation renames the file there.
function pathsOf(log: string): string[] {
  const own = resolve(log);
  if (lstatSync(own, { throwIfNoEntry: false })?.isSymbolicLink() !== true) return [own];
  try {
    return [own, realpathSync(own)];
  } catch {
    return [own, resolve(dirname(own), readlinkSync(own))]; // no file is there at the moment
  }
}

// The names that a log's older files can have, all of them forms that sort by age whatever the day is: a
// number behind the log's name or before its extension, or a date that begins with the year and has each part
// at its full width, with a time behind it or not. README, "Rotation", has the list. A file of the log under
// any other name is told (`strayFiles`), and never guessed about.
const HOUR = "(?:[01]\\d|2[0-3])";
const SIXTY = "[0-5]\\d";
const DATED = new RegExp(`^[.-]20\\d\\d(-?)(?:0[1-9]|1[0-2])\\1(?:0[1-9]|[12]\\d|3[01])(?:[T_]?${HOUR}|[T_-]?${HOUR}([:-]?)${SIXTY}(?:\\2${SIXTY}(?:[._]\\d{3,9})?)?Z?|-\\d{10})?$`);
const NUMBERED = /^\.\d{1,5}$/;
export const FORMS = (log: string): string => {
  const base = basename(log);
  const ext = extname(base);
  const stem = base.slice(0, base.length - ext.length);
  return `${base}.1, ${base}-20261231, ${base}.2026-12-31${ext === "" ? "" : `, ${stem}.1${ext}, ${stem}-20261231${ext}, ${stem}-2026-12-31T23-59-59.123${ext}`}`;
};

// `any`: for whoever checks files that somebody gave: there a name only says what to try first.
function readName(log: string, file: string, any = false): Name | null {
  const base = basename(log);
  const ext = extname(base);
  const stem = base.slice(0, base.length - ext.length);
  const f = file.replace(COMPRESSED, "");
  let how: string;
  let mid: string;
  if (f.startsWith(base) && f.length > base.length) [how, mid] = ["behind", f.slice(base.length)];
  else if (ext !== "" && f.startsWith(stem) && f.endsWith(ext) && f.length > base.length) [how, mid] = ["inside", f.slice(stem.length, -ext.length)];
  else return null;
  if (!(any ? /^[._-]\d[\dT:._-]*$/.test(mid) : NUMBERED.test(mid) || DATED.test(mid))) return null;
  if (/^.\d{1,5}$/.test(mid)) return { how: how + mid[0], number: Number(mid.slice(1)), date: "" };
  return { how: how + mid.replace(/\d/g, "d"), number: -1, date: mid };
}

// A file's inode with the time it was made: the number alone is given again soon after a
// file is deleted. Where that time isn't known, what the file says has to decide.
export function fileId(st: BigIntStats): string {
  return `${st.ino}.${st.birthtimeNs}`;
}

export interface Rotated {
  path: string;
  id: string;
  ino: bigint; // of a file that is still open, and so can't be given again
  mtime: bigint;
  size: number;
  name: Name;
}

// The files beside a log, and in the folders beside it (logrotate's `olddir`), whose names
// rotation could have made.
export function rotatedFiles(log: string): Rotated[] {
  return filesAround(log).filter((f): f is Rotated => f.name !== null);
}

// The others there: a file that was the log's can be one of them, under a name of a form that isn't known here.
export type Stray = Omit<Rotated, "name">;
export function strayFiles(log: string): Stray[] {
  const own = new Set(pathsOf(log));
  return filesAround(log, true).filter((f) => f.name === null && !own.has(f.path) && !lstatSync(f.path, { throwIfNoEntry: false })?.isSymbolicLink());
}

// Whether a stray's name says that it may be this log's: it has the log's name in it, and a year (or as many digits),
// a number or anything, and isn't that of an older file of another log there.
export function resembles(log: string, f: Stray, and: "year" | "number" | "any"): boolean {
  const base = basename(log);
  const ext = extname(base);
  const stem = ext === "" ? base : base.slice(0, -ext.length);
  const name = basename(f.path);
  const plain = name.replace(COMPRESSED, "");
  const rest = plain.replace(stem, "");
  if (!plain.includes(stem) || name.endsWith(".witness")) return false;
  if (and === "year" ? !/\d{4}/.test(rest) || !/^[\dTZ:._+-]*$/.test(rest.replace(ext, "")) : and === "number" && !/\d/.test(rest)) return false;
  const dir = dirname(resolve(log));
  const others = new Set([...readdirSync(dir), ...(existsSync(join(dir, ".witness")) ? readdirSync(join(dir, ".witness")) : [])]);
  return ![...others].some((o) => o !== base && o !== name && readName(o, name) !== null);
}

function filesAround(log: string, strays = false): (Stray & { name: Name | null })[] {
  const out: (Stray & { name: Name | null })[] = [];
  const at = new Map<string, Stray & { name: Name | null }>(); // by its real place: a folder can be a link, too
  const lookIn = (log: string, dir: string, deeper: boolean): void => {
    let entries;
    let real: string;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
      real = realpathSync(dir);
    } catch {
      return; // not ours to read
    }
    for (const e of entries) {
      pause();
      const path = join(dir, e.name);
      // Not one with another log of that name.
      if (deeper && e.isDirectory() && !existsSync(join(path, ".witness", basename(log)))) lookIn(log, path, false);
      const name = readName(log, e.name);
      const there = at.get(join(real, e.name));
      if (there !== undefined) there.name ??= name; // the log is a link, and has two names
      if ((name === null && !strays) || there !== undefined) continue;
      const st = statSync(path, { bigint: true, throwIfNoEntry: false });
      if (st?.isFile() !== true) continue;
      const f = { path, id: fileId(st), ino: st.ino, mtime: st.mtimeNs, size: Number(st.size), name };
      out.push(f);
      at.set(join(real, e.name), f);
    }
  };
  for (const p of pathsOf(log)) lookIn(p, dirname(p), true);
  return out.sort((a, b) => (a.mtime < b.mtime ? -1 : a.mtime > b.mtime ? 1 : 0));
}

// A log's older files by their names, oldest first, or null when those don't say it.
export function byName(log: string, paths: readonly string[]): string[] | null {
  const named = paths.map((path) => ({ path, name: readName(log, basename(path), true) }));
  if (new Set(named.map((f) => f.name?.how)).size > 1 || named[0]?.name == null) return null;
  return named.sort((a, b) => b.name!.number - a.name!.number || (a.name!.date < b.name!.date ? -1 : 1)).map((f) => f.path);
}

// Whether a name could be that of one of the log's older files.
export const hasOlderName = (log: string, name: string): boolean => readName(log, name, true) !== null;

// Whether rotation would give the log's files this name.
export const isRotatedName = (log: string, path: string): boolean => dirname(resolve(log)) === dirname(resolve(path)) && readName(log, basename(path)) !== null;

// Whether `a` was rotated later than `b`, by their names: agent.log.1 later than
// agent.log.2, and the later date.
export function later(a: Rotated, b: Rotated): boolean {
  return a.name.how === b.name.how && (a.name.number >= 0 ? a.name.number < b.name.number : a.name.date > b.name.date);
}

// Whether a name can be another log's just as well: agent.1.log beside agent.log.
export const maybeOther = (f: Rotated): boolean => f.name.how.startsWith("inside") && !f.path.endsWith(".gz");

// How a file that is still open lost its name: "rotated" to a name that rotation gives,
// or to another folder; "gone" when it has none left; "renamed" when it was kept under
// some other name, as an editor keeps its backup.
export function fateOf(fd: number, log: string): "rotated" | "gone" | "renamed" {
  const st = fstatSync(fd, { bigint: true });
  if (st.nlink === 0n) return "gone";
  const paths = pathsOf(log);
  for (const p of paths) {
    for (const f of readdirSync(dirname(p))) {
      if (f === basename(p)) continue;
      if (statSync(join(dirname(p), f), { bigint: true, throwIfNoEntry: false })?.ino === st.ino) return readName(p, f) === null ? "renamed" : "rotated";
    }
  }
  let now: string;
  try {
    now = readlinkSync(`/proc/self/fd/${fd}`);
  } catch {
    return "rotated"; // not Linux: it is in another folder, where no editor keeps one
  }
  const name = basename(now);
  return paths.some((p) => name.replace(COMPRESSED, "") === basename(p) || readName(p, name) !== null) ? "rotated" : "renamed";
}

