// A log's files: reading their entries, and telling which of the files beside a log are
// older parts of it. A program or logrotate gives those the log's name with a number or
// a date behind it or before its ending, compressed or not. So may another log's name
// look: a name alone never makes a file part of a log.

import { closeSync, constants, fstatSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, statSync, type BigIntStats } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { constants as zlib, createGunzip, gunzipSync } from "node:zlib";
import { fromLaterVersion, isFiller, readNotice, saysErased, type Erased } from "./erased.js";
import { quoted } from "./say.js";
import type { Leaves, LogHeader } from "./seal.js";
import { EXIT, WitnessLogError } from "./state.js";
import { atOnce, type Work } from "./store.js";
import { SUCCESSOR_TYPE, readSuccessor } from "./successor.js";
import { HASH, HashList, contentHash } from "./tree.js";

// A check stops at a file that would take it too long. Whoever checks can tell it not to.
export class TooMuch extends WitnessLogError {
  constructor(readonly what: string) {
    super(EXIT.unreadable, `NOT CHECKED: ${what}. A check stops there, so that a stranger's file can't keep it busy. If you expect this one, check it on the command line with: --no-limits.`);
  }
}

const CHUNK = 1 << 18;
const MAX_UNPACKED = 1 << 30;
// The longest entry that a check takes in, and the most of all files together.
const MAX_ENTRY = 1 << 26;
const MAX_ENTRIES = 3_000_000;
// The longest line that is read as one of the package's own (spec section 0), and how many of
// those a check reads.
const MAX_OWN = 1 << 20;
const MAX_OWN_LINES = 100_000;
const MAX_OWN_BYTES = 1 << 27;

// Opens a file that somebody named, or that lies where one is looked for: a pipe or a device
// would keep whoever reads it waiting, or never end.
export function openOrdinary(path: string): number {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  if (fstatSync(fd).isFile()) return fd;
  closeSync(fd);
  throw new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: it is no ordinary file. Only those are read.`);
}

// All of such a file, when it isn't too large for one that is read at once.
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

export const unknownKind = (entry: number): string =>
  `entry ${entry} is a line of a kind that this version doesn't know. A newer version of the package made it, or somebody with the log's key wrote it.`;

// Splits bytes into entries as section 1 of the spec says.
export class EntrySplitter {
  private carry: Buffer[] = [];
  private line = 0;

  // `places`: gets where each entry begins and how long it is, one after the other.
  constructor(private readonly places?: number[]) {}

  push(chunk: Buffer): Buffer[] {
    const out: Buffer[] = [];
    let at = 0;
    for (let nl = chunk.indexOf(10); nl >= 0; nl = chunk.indexOf(10, at)) {
      // Of empty lines a small packed file can hold a billion.
      if (nl === at && this.carry.length === 0) {
        const from = at;
        while (chunk[at] === 10 || (chunk[at] === 13 && chunk[at + 1] === 10)) at += chunk[at] === 10 ? 1 : 2;
        this.line += at - from;
        continue;
      }
      const e = this.join(chunk.subarray(at, nl));
      const end = e.length > 0 && e[e.length - 1] === 13 ? e.length - 1 : e.length;
      if (end > 0) {
        out.push(e.subarray(0, end));
        this.places?.push(this.line, end);
      }
      this.line += e.length + 1;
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
    if (n > 0) this.places?.push(this.line, n);
    return n > 0 ? [e.subarray(0, n)] : [];
  }
}

interface OwnLine {
  at: number;
  notice: Erased[] | null;
  // The number that a line of a kind unknown here is signed for.
  later: number | null;
}

// An erased entry, and the entry that announces it.
export type Announced = Erased & { by: number };

// Entries by their hashes, the places of those that look like erased ones, and the text of those
// that may be lines of the package's own: what these mean depends on the number that they stand at.
export class Entries extends HashList {
  private readonly own: { at: number; line: Buffer }[] = [];
  private readonly fillers: number[] = [];
  private readonly inWords: number[] = []; // those of them that can hardly be a program's own line
  private places: Set<number> | undefined;
  private ownBytes = 0;
  private read: { logId: string; lines: OwnLine[]; rows: Map<number, (Erased & { at: number })[]>; later: Map<number, number> } | undefined;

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
        this.own.push({ at: this.length, line: Buffer.from(e) });
        this.ownBytes += e.length;
      }
      this.push(contentHash(e));
    }
  }

  // Whether there are more lines of the package's own kind than a check reads.
  get tooManyOwn(): boolean {
    return this.own.length > MAX_OWN_LINES || this.ownBytes > MAX_OWN_BYTES;
  }

  append(o: Entries): void {
    for (const { at, line } of o.own) this.own.push({ at: this.length + at, line });
    for (const at of o.fillers) this.fillers.push(this.length + at);
    for (const at of o.inWords) this.inWords.push(this.length + at);
    this.push(o.bytes);
  }

  override slice(from: number, to = this.length): Entries {
    const out = new Entries(super.slice(from, to).bytes);
    for (const { at, line } of this.own) if (at >= from && at < to) out.own.push({ at: at - from, line });
    for (const at of this.fillers) if (at >= from && at < to) out.fillers.push(at - from);
    for (const at of this.inWords) if (at >= from && at < to) out.inWords.push(at - from);
    return out;
  }

  // What each of those lines says for this log. Read once: a check asks for every place that
  // the files may begin at.
  private lines(logId: string): NonNullable<Entries["read"]> {
    if (this.read?.logId !== logId || this.read.lines.length !== this.own.length) {
      const lines = this.own.map(({ at, line }): OwnLine => {
        const notice = readNotice(line, logId);
        return { at, notice, later: notice === null ? fromLaterVersion(line, logId) : null };
      });
      const rows = new Map<number, (Erased & { at: number })[]>();
      const later = new Map<number, number>();
      for (const { at, notice, later: n } of lines) {
        if (n !== null && !later.has(n - at)) later.set(n - at, n);
        for (const e of notice ?? []) {
          const same = rows.get(e.entry);
          if (same === undefined) rows.set(e.entry, [{ ...e, at }]);
          else if (same.at(-1)!.at !== at) same.push({ ...e, at });
        }
      }
      this.read = { logId, lines, rows, later };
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
    const rows = this.lines(logId).rows.get(first + at) ?? [];
    let lo = 0;
    for (let hi = rows.length; lo < hi; ) {
      const mid = (lo + hi) >>> 1;
      if (rows[mid]!.at <= at) lo = mid + 1;
      else hi = mid;
    }
    return rows[lo];
  }

  // All of them.
  erased(first: number, logId: string, told?: ReadonlyMap<number, Erased>): Map<number, Erased> {
    const out = new Map<number, Erased>();
    if (this.lines(logId).rows.size === 0 && (told?.size ?? 0) === 0) return out;
    for (const at of this.fillers) {
      const e = this.erasedAt(at, first, logId, told);
      if (e !== undefined) out.set(first + at, e);
    }
    return out;
  }

  // The number of the first of these that ends the log, when the first is entry `first`.
  closing(first: number, h: LogHeader): number | undefined {
    const ends = this.own.find(({ at, line }) => readSuccessor(line, first + at, h) !== null);
    return ends === undefined ? undefined : first + ends.at;
  }

  // What the notices among these name, each with the number of the entry that does so.
  notices(first: number, logId: string): Announced[] {
    return this.lines(logId).lines.flatMap(({ at, notice }) => (notice ?? []).map((e) => ({ ...e, by: first + at })));
  }

  // The entries that say that they were erased and that nothing names.
  unannounced(first: number, logId: string, told?: ReadonlyMap<number, Erased>): number[] {
    return this.inWords.filter((at) => this.erasedAt(at, first, logId, told) === undefined).map((at) => first + at);
  }

  isFiller(at: number): boolean {
    return (this.places ??= new Set(this.fillers)).has(at);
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
  // By its own checksum it isn't what was packed: what was read may be the damage.
  damaged?: true;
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
  const hashes = new Entries();
  const out: Joined = { hashes, unfinished: Buffer.alloc(0), closing: [], seams: [], sure: 0 };
  files.forEach((f, i) => {
    if (i > 0) out.seams.push(hashes.length);
    out.sure = hashes.length;
    for (const c of f.closing) out.closing.push({ at: hashes.length + c.at, entry: c.entry });
    out.first ??= f.first;
    hashes.append(f.hashes);
    const end = withoutCr(f.unfinished);
    if (i === files.length - 1) Object.assign(out, { unfinished: f.unfinished, ...(f.fault === undefined ? {} : { fault: f.fault }) });
    else if (end.length > 0) {
      out.first ??= end;
      if (mayClose(end)) out.closing.push({ at: hashes.length, entry: end });
      hashes.take([end]);
    }
  });
  if (files.at(-1)?.damaged !== true) out.sure = hashes.length;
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

  get tooManyOwn(): boolean {
    return this.hashes.tooManyOwn;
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
const STOPPED = "can't be unpacked. An erasure that was stopped while it wrote a packed file leaves it so. If this is your own log, erase the same again, and it is whole. Otherwise ask for the file again.";

const cantRead = (path: string, e: unknown): WitnessLogError => (e instanceof WitnessLogError ? e : new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: ${(e as NodeJS.ErrnoException).code ?? quoted((e as Error).message)}.`));

// The hashes of one file's entries, a gzipped file's too.
export function* entriesOf(path: string, closed: boolean): Work<FileEntries> {
  const r = new Reading();
  let fd = -1;
  try {
    packed(path);
    if (!statSync(path).isFile()) throw new Error("not a file");
    if (path.endsWith(".gz")) {
      const raw = readFileSync(path);
      if (raw[0] === 0) throw new Broken(path, false, STOPPED);
      const all = gunzipSync(raw, { maxOutputLength: MAX_UNPACKED });
      for (let at = 0; at < all.length; at += CHUNK) {
        r.push(all.subarray(at, at + CHUNK));
        yield;
      }
    } else {
      fd = openSync(path, "r");
      for (const c of chunksOf(fd)) {
        r.push(c);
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
// before that place.
export async function* piecesOf(path: string, limits: boolean, all = { unpacked: 0 }): AsyncGenerator<Buffer, void> {
  let fd = -1;
  try {
    packed(path);
    fd = openOrdinary(path);
    if (!path.endsWith(".gz")) return yield* chunksOf(fd);
    for await (const c of unpacked(path, fd)) {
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

// The unpacker gives nothing of the piece in which it fails. So that piece is then given to
// another one byte by byte.
async function* unpacked(path: string, fd: number): AsyncGenerator<Buffer, void> {
  if (beginsWithZero(fd)) throw new Broken(path, false, STOPPED);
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
    // Zeros may follow what was packed. It takes in nothing more then, and doesn't say so.
    let ended = false;
    gz.on("end", () => ((ended = true), wake()));
    const put = (b: Buffer | null): Promise<void> => new Promise((go) => (ended ? go() : ((wake = go), b === null ? gz.end() : gz.write(b, () => go()))));
    let at = 0;
    let n = PACKED;
    try {
      while (failed === undefined && n === PACKED) {
        const piece = Buffer.allocUnsafe(PACKED);
        n = readSync(fd, piece, 0, PACKED, at);
        const step = at === slowAt ? 1 : PACKED;
        for (let i = 0; i < n && failed === undefined; i += step) await put(piece.subarray(i, Math.min(i + step, n)));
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
    if (failed === undefined) return;
    const { code, message } = failed as Error & { code?: string };
    if (code !== "Z_BUF_ERROR" && slowAt < 0) {
      slowAt = at;
      continue;
    }
    if (code !== "Z_BUF_ERROR") {
      const more = got > 0 && message.includes("incorrect header check");
      throw new Broken(path, !more, more ? "has something after its end that isn't packed. Ask for it again." : "is damaged: it doesn't unpack to what was packed. Ask for it again.");
    }
    throw new Broken(path, hasItsEnd(fd, got), "can't be unpacked to its end: it was cut short, or it is damaged. Ask for it again.");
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

// Throws when a stranger's file holds more entries, or a longer one, than is read. `all` counts
// those of all the files of a check.
export function limitsOf(path: string, limits: boolean, all = { entries: 0 }): (entries: number, waiting: number) => void {
  // Text that differs from line to line takes more than a byte an entry, packed.
  const most = limits && path.endsWith(".gz") ? 1_000_000 + (statSync(path, { throwIfNoEntry: false })?.size ?? 0) : Infinity;
  const before = all.entries;
  return (entries, waiting) => {
    all.entries = before + entries;
    if (entries > most) throw new TooMuch(`${quoted(path)} unpacks to more than ${most} entries, too many for a file of its size`);
    if (limits && all.entries > MAX_ENTRIES) throw new TooMuch(`there are more than ${MAX_ENTRIES} entries up to this place in ${quoted(path)}`);
    if (limits && waiting > MAX_ENTRY) throw new TooMuch(`${quoted(path)} has a line of more than 64 MB`);
  };
}

// The same as entriesOf for whoever checks such a file. What stops it is part of the answer.
export async function readGiven(path: string, closed: boolean, limits: boolean, all?: { entries: number; unpacked: number }): Promise<FileEntries> {
  const r = new Reading();
  try {
    const fits = limitsOf(path, limits, all);
    for await (const c of piecesOf(path, limits, all)) {
      r.push(c);
      fits(r.count, r.waiting);
      if (limits && r.tooManyOwn) throw new TooMuch(`${quoted(path)} holds more than ${MAX_OWN_LINES} lines, or 128 MB, of this package's own kind`);
    }
  } catch (e) {
    const fault = cantRead(path, e);
    return { ...r.end(false), unfinished: Buffer.alloc(0), fault, ...(fault instanceof Broken && fault.damaged ? { damaged: true } : {}) };
  }
  return r.end(closed);
}

export async function readLog(path: string, closed: boolean, limits: boolean, all?: { entries: number; unpacked: number }): Promise<FileEntries> {
  const f = await readGiven(path, closed, limits, all);
  if (f.fault !== undefined) throw f.fault;
  return f;
}

// The entries of a file, or none when it can't be read: that is said where it matters.
export function readable(path: string): Entries {
  try {
    return atOnce(entriesOf(path, true)).hashes;
  } catch {
    return new Entries();
  }
}

export interface Looked {
  id: string;
  ino: number;
  hashes: Entries;
  // Some of the entries: where they stand, in a packed file in what it says, and their bytes.
  places: { at: number; text: Buffer }[];
  // What a packed file says.
  plain?: Buffer;
}

// Reads a file and tells where the entries stand that `which` picks. Null when it can't be read.
export function lookInto(path: string, which: (e: Entries, id: string) => readonly number[]): Looked | null {
  const hashes = new Entries();
  const spots: number[] = [];
  let fd = -1;
  let plain: Buffer | undefined;
  try {
    try {
      fd = openSync(path, "r");
      if (!fstatSync(fd).isFile() || OTHERWISE.test(path)) return null;
      if (path.endsWith(".gz")) plain = gunzipSync(readFileSync(fd), { maxOutputLength: MAX_UNPACKED });
      const s = new EntrySplitter(spots);
      for (const c of plain === undefined ? chunksOf(fd) : [plain]) hashes.take(s.push(c));
      hashes.take(s.end());
    } catch {
      return null;
    }
    const st = fstatSync(fd, { bigint: true });
    const places = which(hashes, fileId(st)).map((i) => {
      const [at, length] = [spots[2 * i]!, spots[2 * i + 1]!];
      const text = Buffer.alloc(length);
      if (plain === undefined) readSync(fd, text, 0, length, at);
      else plain.copy(text, 0, at, at + length);
      return { at, text };
    });
    return { id: fileId(st), ino: Number(st.ino), hashes, places, ...(plain === undefined ? {} : { plain }) };
  } finally {
    if (fd >= 0) closeSync(fd);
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
        const found = [...s.push(gunzipSync(readFileSync(path), { maxOutputLength: MAX_UNPACKED })), ...s.end()].find(is);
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

// A look at the first part only: most files beside a log differ from the first line on.
function beginsLike(path: string, seg: HashList, kept: (e: Entries) => HashList): boolean {
  const fd = openSync(path, "r");
  let part: Buffer;
  try {
    const b = Buffer.alloc(CHUNK);
    part = b.subarray(0, readSync(fd, b, 0, CHUNK, 0));
  } finally {
    closeSync(fd);
  }
  if (path.endsWith(".gz")) part = gunzipSync(part, { finishFlush: zlib.Z_SYNC_FLUSH, maxOutputLength: MAX_UNPACKED });
  const some = kept(Entries.of(new EntrySplitter().push(part)));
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

function readName(log: string, file: string): Name | null {
  const base = basename(log);
  const ext = extname(base);
  const stem = base.slice(0, base.length - ext.length);
  const f = file.replace(COMPRESSED, "");
  let how: string;
  let mid: string;
  if (f.startsWith(base) && f.length > base.length) [how, mid] = ["behind", f.slice(base.length)];
  else if (ext !== "" && f.startsWith(stem) && f.endsWith(ext) && f.length > base.length) [how, mid] = ["inside", f.slice(stem.length, -ext.length)];
  else return null;
  if (!/^[._-]\d[\dT:._-]*$/.test(mid)) return null;
  if (/^.\d{1,5}$/.test(mid)) return { how, number: Number(mid.slice(1)), date: "" };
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
  name: Name;
}

// The files beside a log, and in the folders beside it (logrotate's `olddir`), whose names
// rotation could have made.
export function rotatedFiles(log: string): Rotated[] {
  const out: Rotated[] = [];
  const lookIn = (dir: string, deeper: boolean): void => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return; // not ours to read
    }
    for (const e of entries) {
      const path = join(dir, e.name);
      if (deeper && e.isDirectory()) lookIn(path, false);
      const name = readName(log, e.name);
      if (name === null) continue;
      const st = statSync(path, { bigint: true, throwIfNoEntry: false });
      if (st?.isFile() === true) out.push({ path, id: fileId(st), ino: st.ino, mtime: st.mtimeNs, name });
    }
  };
  lookIn(dirname(resolve(log)), true);
  return out.sort((a, b) => (a.mtime < b.mtime ? -1 : a.mtime > b.mtime ? 1 : 0));
}

// A log's older files by their names, oldest first, or null when those don't say it.
export function byName(log: string, paths: readonly string[]): string[] | null {
  const named = paths.map((path) => ({ path, name: readName(log, basename(path)) }));
  if (new Set(named.map((f) => f.name?.how)).size > 1 || named[0]?.name == null) return null;
  return named.sort((a, b) => b.name!.number - a.name!.number || (a.name!.date < b.name!.date ? -1 : 1)).map((f) => f.path);
}

// Whether a name could be that of one of the log's older files.
export const hasOlderName = (log: string, name: string): boolean => readName(log, name) !== null;

// Whether rotation would give the log's files this name.
export const isRotatedName = (log: string, path: string): boolean => dirname(resolve(log)) === dirname(resolve(path)) && readName(log, basename(path))?.how.startsWith("behind") === true;

// Whether `a` was rotated later than `b`, by their names: agent.log.1 later than
// agent.log.2, and the later date.
export function later(a: Rotated, b: Rotated): boolean {
  return a.name.how === b.name.how && (a.name.number >= 0 ? a.name.number < b.name.number : a.name.date > b.name.date);
}

// A name that begins with the log's whole name can hardly be another log's.
export function surelyOurs(f: Rotated): boolean {
  return f.name.how.startsWith("behind");
}

// How a file that is still open lost its name: "rotated" to a name that rotation gives,
// or to another folder; "gone" when it has none left; "renamed" when it was kept under
// some other name, as an editor keeps its backup.
export function fateOf(fd: number, log: string): "rotated" | "gone" | "renamed" {
  const st = fstatSync(fd, { bigint: true });
  if (st.nlink === 0n) return "gone";
  const dir = dirname(resolve(log));
  for (const f of readdirSync(dir)) {
    if (f === basename(log)) continue;
    if (statSync(join(dir, f), { bigint: true, throwIfNoEntry: false })?.ino === st.ino) return readName(log, f) === null ? "renamed" : "rotated";
  }
  let now: string;
  try {
    now = readlinkSync(`/proc/self/fd/${fd}`);
  } catch {
    return "rotated"; // not Linux: it is in another folder, where no editor keeps one
  }
  const name = basename(now);
  return name.replace(COMPRESSED, "") === basename(log) || readName(log, name) !== null ? "rotated" : "renamed";
}

