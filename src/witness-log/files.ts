// A log's files: reading their entries, and telling which of the files beside a log are
// older parts of it. A program or logrotate gives those the log's name with a number or
// a date behind it or before its ending, compressed or not. So may another log's name
// look: a name alone never makes a file part of a log.

import { appendFileSync, closeSync, createReadStream, existsSync, fstatSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, realpathSync, renameSync, rmSync, statSync, type BigIntStats } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { constants as zlib, createGunzip, gunzipSync } from "node:zlib";
import { fromLaterVersion, readErased, readNotice, type Announced, type Erased } from "./erased.js";
import { quoted } from "./say.js";
import { NONE, type Leaves } from "./seal.js";
import { EXIT, WitnessLogError } from "./state.js";
import { atOnce, type Work } from "./store.js";
import { SUCCESSOR_TYPE } from "./successor.js";
import { HASH, HashList, contentHash } from "./tree.js";

// A check stops at a file that would take it too long. Whoever checks can tell it not to.
export class TooMuch extends WitnessLogError {
  constructor(readonly what: string) {
    super(EXIT.unreadable, `NOT CHECKED: ${what}. A check stops there, so that a stranger's file can't keep it busy. If you expect this one, check it on the command line with: --no-limits.`);
  }
}

const CHUNK = 1 << 18;
const MAX_UNPACKED = 1 << 30;
// The longest entry that a check takes in.
const MAX_ENTRY = 1 << 26;

export const unknownKind = (entry: number): string =>
  `entry ${entry} is a line of a kind that this version doesn't know. A newer version of the package made it, or somebody with the log's key wrote it.`;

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

interface OwnLine {
  at: number;
  erased: Erased | null;
  notice: Announced[] | null;
  // The number that a line of a kind unknown here is signed for.
  later: number | null;
}

// Entries by their hashes, and the text of those that may be lines of the package's own:
// what these mean depends on the number that they stand at.
export class Entries extends HashList {
  private readonly own: { at: number; line: Buffer }[] = [];
  private read: { logId: string; lines: OwnLine[] } | undefined;

  static of(lines: readonly Buffer[]): Entries {
    const out = new Entries();
    out.take(lines);
    return out;
  }

  take(lines: readonly Buffer[]): void {
    for (const e of lines) {
      if (e.includes('"witness.')) this.own.push({ at: this.length, line: Buffer.from(e) });
      this.push(contentHash(e));
    }
  }

  append(o: Entries): void {
    for (const { at, line } of o.own) this.own.push({ at: this.length + at, line });
    this.push(o.bytes);
  }

  override slice(from: number, to = this.length): Entries {
    const out = new Entries(super.slice(from, to).bytes);
    for (const { at, line } of this.own) if (at >= from && at < to) out.own.push({ at: at - from, line });
    return out;
  }

  // What each of those lines says for this log. Read once: a check asks for every place that
  // the files may begin at.
  private lines(logId: string): OwnLine[] {
    if (this.read?.logId !== logId || this.read.lines.length !== this.own.length) {
      const one = ({ at, line }: { at: number; line: Buffer }): OwnLine => {
        const erased = readErased(line, logId);
        const notice = erased === null ? readNotice(line, logId) : null;
        return { at, erased, notice, later: erased === null && notice === null ? fromLaterVersion(line, logId) : null };
      };
      this.read = { logId, lines: this.own.map(one) };
    }
    return this.read.lines;
  }

  // Lines among these that say that an entry was erased, wherever they stand.
  erasedLines(logId: string): Erased[] {
    return this.lines(logId).flatMap(({ erased }) => (erased === null ? [] : [erased]));
  }

  // The erased entries among these, when the first is entry `first` of the log, and the first
  // line at its own number that this version can't read.
  marks(first: number, logId: string): { erased: Map<number, Erased>; later?: number } {
    const erased = new Map<number, Erased>();
    let later: number | undefined;
    for (const { at, erased: e, later: n } of this.lines(logId)) {
      if (e?.entry === first + at) erased.set(e.entry, e);
      else if (n === first + at) later ??= n;
    }
    return { erased, ...(later === undefined ? {} : { later }) };
  }

  // The same for a writer, who can't go on behind such a line.
  erased(first: number, logId: string): Map<number, Erased> {
    const { erased, later } = this.marks(first, logId);
    if (later !== undefined) throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${unknownKind(later)} Update the package.`);
    return erased;
  }

  // The erasures announced among these, each with the number of the entry that does so.
  notices(first: number, logId: string): (Announced & { by: number })[] {
    return this.lines(logId).flatMap(({ at, notice }) => (notice ?? []).map((a) => ({ ...a, by: first + at })));
  }

  // As they are kept beside the log: an erased entry by the leaf that it states.
  kept(first: number, logId: string, gone: Leaves = this.own.length === 0 ? NONE : this.erased(first, logId)): HashList {
    if (gone.size === 0) return this;
    const out = Buffer.from(this.bytes);
    for (const [n, { leaf }] of gone) leaf.copy(out, (n - first) * HASH);
    return new HashList(out);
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
}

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

  // `closed` counts text after the last newline as an entry.
  end(closed: boolean): FileEntries {
    if (closed) this.take(this.s.end());
    return { hashes: this.hashes, unfinished: this.s.unfinished, first: this.first, closing: this.closing };
  }

  private take(entries: Buffer[]): void {
    if (this.first === undefined && entries[0] !== undefined) this.first = Buffer.from(entries[0]);
    entries.forEach((e, i) => {
      if (e.includes(SUCCESSOR_TYPE)) this.closing.push({ at: this.hashes.length + i, entry: Buffer.from(e) });
    });
    this.hashes.take(entries);
  }
}

// Read as it is, such a file would be taken for a few entries of odd bytes.
const OTHERWISE = /\.(bz2|xz|zst)$/;
function packed(path: string): void {
  if (OTHERWISE.test(path)) throw new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: of packed files only gzip's are read. Unpack it first.`);
}

const cantRead = (path: string, e: unknown): WitnessLogError => (e instanceof WitnessLogError ? e : new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: ${(e as NodeJS.ErrnoException).code ?? quoted((e as Error).message)}.`));

// The hashes of one file's entries, a gzipped file's too.
export function* entriesOf(path: string, closed: boolean): Work<FileEntries> {
  const r = new Reading();
  let fd = -1;
  try {
    packed(path);
    if (!statSync(path).isFile()) throw new Error("not a file");
    if (path.endsWith(".gz")) {
      const all = gunzipSync(readFileSync(path), { maxOutputLength: MAX_UNPACKED });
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
// one can hold a great many.
export async function* piecesOf(path: string, limits: boolean): AsyncGenerator<Buffer, void> {
  let fd = -1;
  try {
    packed(path);
    if (!statSync(path).isFile()) throw new Error("not a file");
    if (path.endsWith(".gz")) {
      const gz = createGunzip({ chunkSize: CHUNK });
      createReadStream(path).on("error", (e) => gz.destroy(e)).pipe(gz);
      let size = 0;
      for await (const c of gz as AsyncIterable<Buffer>) {
        if ((size += c.length) > MAX_UNPACKED && limits) throw new TooMuch(`${quoted(path)} unpacks to more than 1 GB`);
        yield c;
      }
    } else {
      fd = openSync(path, "r");
      yield* chunksOf(fd);
    }
  } catch (e) {
    throw cantRead(path, e);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
}

// Throws when a stranger's file holds more entries, or a longer one, than is read.
export function limitsOf(path: string, limits: boolean): (entries: number, waiting: number) => void {
  // Text that differs from line to line takes more than a byte an entry, packed.
  const most = limits && path.endsWith(".gz") ? 1_000_000 + (statSync(path, { throwIfNoEntry: false })?.size ?? 0) : Infinity;
  return (entries, waiting) => {
    if (entries > most) throw new TooMuch(`${quoted(path)} unpacks to more than ${most} entries, too many for a file of its size`);
    if (limits && waiting > MAX_ENTRY) throw new TooMuch(`${quoted(path)} has a line of more than 64 MB`);
  };
}

// The same as entriesOf for whoever checks such a file. What stops it is part of the answer.
export async function readGiven(path: string, closed: boolean, limits: boolean): Promise<FileEntries> {
  const r = new Reading();
  try {
    const fits = limitsOf(path, limits);
    for await (const c of piecesOf(path, limits)) {
      r.push(c);
      fits(r.count, r.waiting);
    }
  } catch (e) {
    return { ...r.end(false), unfinished: Buffer.alloc(0), fault: cantRead(path, e) };
  }
  return r.end(closed);
}

export async function readLog(path: string, closed: boolean, limits: boolean): Promise<FileEntries> {
  const f = await readGiven(path, closed, limits);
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

// The bytes of a file with other text in place of some entries, by their place from 0, and
// what those said. Not one byte beside them changes.
export function withEntries(all: Buffer, put: ReadonlyMap<number, string>): { bytes: Buffer; was: Map<number, Buffer> } {
  const parts: Buffer[] = [];
  const was = new Map<number, Buffer>();
  let done = 0;
  for (let at = 0, i = 0; at < all.length; ) {
    const nl = all.indexOf(10, at);
    let end = nl < 0 ? all.length : nl;
    if (end > at && all[end - 1] === 13) end--;
    if (end > at) {
      const text = put.get(i++);
      if (text !== undefined) {
        was.set(i - 1, all.subarray(at, end));
        parts.push(all.subarray(done, at), Buffer.from(text));
        done = end;
      }
    }
    at = nl < 0 ? all.length : nl + 1;
  }
  return { bytes: Buffer.concat([...parts, all.subarray(done)]), was };
}

// While an erasure puts another file in the place of a log's current one, a second name
// keeps the old one: `.agent.log.<bytes read>.erasing-from`. Lines that another program
// added to it meanwhile then go on in the new file, all of them, also those that are the same
// as others. The name says from which byte they are being added, so that a run after a
// stopped one knows which are there.
export const asideName = (file: string, read: number, at?: number): string =>
  join(dirname(file), `.${basename(file)}.${read}${at === undefined ? "" : `-${at}`}.erasing-from`);
const ASIDE = /^\.(.+)\.(\d+)(?:-(\d+))?\.erasing-from$/;

// `aside` is null on a disk without second names. Returns when nothing is missing any more.
export function endAside(file: string, late: Buffer, aside: { path: string; read: number; at?: number } | null): void {
  if (aside?.at !== undefined) addLate(file, late, aside.at);
  else if (late.length > 0) {
    if (aside !== null) {
      const path = asideName(file, aside.read, statSync(file).size);
      renameSync(aside.path, path);
      aside = { ...aside, path };
    }
    appendFileSync(file, late, { flush: true });
  }
  if (aside !== null) rmSync(aside.path);
}

// The rest of lines that a stopped run began to add at byte `at`. A full disk can have cut
// them short.
export function addLate(file: string, late: Buffer, at: number): void {
  const since = Buffer.concat([Buffer.from("\n"), readFileSync(file).subarray(at)]);
  if (late.length === 0 || since.includes(Buffer.concat([Buffer.from("\n"), late]))) return;
  let had = Math.min(late.length, since.length - 1);
  while (!since.subarray(since.length - had - 1).equals(Buffer.concat([Buffer.from("\n"), late.subarray(0, had)])) && had > 0) had--;
  appendFileSync(file, late.subarray(had), { flush: true });
}

// The same after an erasure that was stopped in between.
export function takeLate(log: string): void {
  if (!existsSync(log)) return;
  const file = realpathSync(log);
  for (const name of readdirSync(dirname(file))) {
    const [, of, read, at] = ASIDE.exec(name) ?? [];
    if (of !== basename(file)) continue;
    const path = join(dirname(file), name);
    const { ino } = statSync(path, { bigint: true });
    // Under another name it was not replaced, and nothing can be missing.
    if (statSync(file, { bigint: true }).ino === ino || rotatedFiles(log).some((f) => f.ino === ino)) rmSync(path);
    else endAside(file, readFileSync(path).subarray(Number(read)), { path, read: Number(read), ...(at === undefined ? {} : { at: Number(at) }) });
  }
}

// The entries of a file that begins with exactly these, kept as they are for the log's
// entries from `first` on; or null.
export function* startsWith(path: string, seg: HashList, first: number, logId: string): Work<Entries | null> {
  try {
    if (seg.length > 0 && !beginsLike(path, seg, first, logId)) return null;
    const { hashes } = yield* entriesOf(path, true);
    return hashes.kept(first, logId).sameUpTo(seg) === seg.length ? hashes : null;
  } catch {
    return null; // can't be read, or is still being compressed
  }
}

// A look at the first part only: most files beside a log differ from the first line on.
function beginsLike(path: string, seg: HashList, first: number, logId: string): boolean {
  const fd = openSync(path, "r");
  let part: Buffer;
  try {
    const b = Buffer.alloc(CHUNK);
    part = b.subarray(0, readSync(fd, b, 0, CHUNK, 0));
  } finally {
    closeSync(fd);
  }
  if (path.endsWith(".gz")) part = gunzipSync(part, { finishFlush: zlib.Z_SYNC_FLUSH, maxOutputLength: MAX_UNPACKED });
  const some = Entries.of(new EntrySplitter().push(part)).kept(first, logId);
  return some.sameUpTo(seg) === Math.min(some.length, seg.length);
}

// What a rotated file's name says: how it was made, and when compared with others made
// the same way.
interface Name {
  how: string;
  number: number; // agent.log.3; -1 for a date
  date: string;
}

const COMPRESSED = /\.(gz|bz2|xz|zst)$/;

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

