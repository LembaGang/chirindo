// A log's files: reading their entries, and telling which of the files beside a log are
// older parts of it. A program or logrotate gives those the log's name with a number or
// a date behind it or before its ending, compressed or not. So may another log's name
// look: a name alone never makes a file part of a log.

import { closeSync, fstatSync, openSync, readFileSync, readSync, readdirSync, readlinkSync, statSync, type BigIntStats } from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { constants as zlib, gunzipSync } from "node:zlib";
import { EXIT, WitnessLogError } from "./state.js";
import type { Work } from "./store.js";
import { SUCCESSOR_TYPE } from "./successor.js";
import { HashList, contentHash } from "./tree.js";

const CHUNK = 1 << 18;
const MAX_UNPACKED = 1 << 30;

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

export function hashesOf(entries: readonly Buffer[]): HashList {
  const out = new HashList();
  for (const e of entries) out.push(contentHash(e));
  return out;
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
  hashes: HashList;
  unfinished: Buffer; // bytes after the last newline
  first?: Buffer | undefined; // the first entry
  // Entries that may close the log, with their place among these, from 0.
  closing: { at: number; entry: Buffer }[];
}

// The hashes of one file's entries, a gzipped file's too. `closed` counts text after the
// last newline as an entry.
export function* entriesOf(path: string, closed: boolean): Work<FileEntries> {
  const s = new EntrySplitter();
  const hashes = new HashList();
  const closing: FileEntries["closing"] = [];
  let first: Buffer | undefined;
  const take = (entries: Buffer[]): void => {
    if (first === undefined && entries[0] !== undefined) first = Buffer.from(entries[0]);
    entries.forEach((e, i) => {
      if (e.includes(SUCCESSOR_TYPE)) closing.push({ at: hashes.length + i, entry: Buffer.from(e) });
    });
    hashes.push(hashesOf(entries).bytes);
  };
  let fd = -1;
  try {
    if (!statSync(path).isFile()) throw new Error("not a file");
    if (path.endsWith(".gz")) {
      const all = gunzipSync(readFileSync(path), { maxOutputLength: MAX_UNPACKED });
      for (let at = 0; at < all.length; at += CHUNK) {
        take(s.push(all.subarray(at, at + CHUNK)));
        yield;
      }
    } else {
      fd = openSync(path, "r");
      for (const c of chunksOf(fd)) {
        take(s.push(c));
        yield;
      }
    }
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, `Can't read ${path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
  } finally {
    if (fd >= 0) closeSync(fd);
  }
  if (closed) take(s.end());
  return { hashes, unfinished: s.unfinished, first, closing };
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

// The entries of a file that begins with exactly these, or null.
export function* startsWith(path: string, seg: HashList): Work<HashList | null> {
  try {
    if (seg.length > 0 && !beginsLike(path, seg)) return null;
    const { hashes } = yield* entriesOf(path, true);
    return hashes.sameUpTo(seg) === seg.length ? hashes : null;
  } catch {
    return null; // can't be read, or is still being compressed
  }
}

// A look at the first part only: most files beside a log differ from the first line on.
function beginsLike(path: string, seg: HashList): boolean {
  const fd = openSync(path, "r");
  let first: Buffer;
  try {
    const b = Buffer.alloc(CHUNK);
    first = b.subarray(0, readSync(fd, b, 0, CHUNK, 0));
  } finally {
    closeSync(fd);
  }
  if (path.endsWith(".gz")) first = gunzipSync(first, { finishFlush: zlib.Z_SYNC_FLUSH, maxOutputLength: MAX_UNPACKED });
  const some = hashesOf(new EntrySplitter().push(first));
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

