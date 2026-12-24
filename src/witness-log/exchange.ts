// Puts a file with other text in the place of one of a log's files, for an erasure, while other
// programs may add lines, rotate the log or pack its files at any moment; and brings to its end
// what a stopped run has left. Beside `agent.log` it uses these names, and no others:
//
//   .agent.log.erasing                 the new file, and a second name of it once it is in place
//   .agent.log.<bytes>.erasing-from    the old one, of which the first <bytes> are in the new one
//   .agent.log.<n>.erasing-next        what a program made at the log's path in between, in order:
//                                      from 1 on what was rotated again by then, from 1000 on the rest
//
// A file is never written over: another one could have come to its name a moment ago. It is
// moved to a name beside it, looked at there, and the new one gets the name only while that is
// free. A run that is stopped between those two steps leaves the log's name free, and whoever
// opens the log next puts the old file back. Whatever was added to a file that lost its place
// goes on behind the new one: then `-<bytes>` in its name says how long that one was before.

import { appendFileSync, existsSync, linkSync, lstatSync, readFileSync, readdirSync, readlinkSync, renameSync, rmSync, statSync, type BigIntStats } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { gunzipSync } from "node:zlib";
import { ERASED_TYPE } from "./erased.js";
import { fileId, hasOlderName, later, readable, rotatedFiles, surelyOurs, type Rotated } from "./files.js";
import { olderFiles } from "./older.js";
import { inCommand, quoted } from "./say.js";
import { EXIT, WitnessLogError, flushFolder, hasState, realPath, stateDirFor, writeLike } from "./state.js";
import { writerOf } from "./writers.js";

interface Piece {
  path: string;
  had: number; // bytes of it that the new file holds already
  at?: number; // how long that one was before the rest was added
}

interface Left {
  file: string;
  isLog: boolean;
  fresh?: string;
  from?: Piece;
  next: (Piece & { n: number })[];
}

const HIDDEN = /^\.(.+?)\.(?:(\d+)(?:-(\d+))?\.erasing-(from|next)|erasing)$/;
const freshName = (file: string): string => join(dirname(file), `.${basename(file)}.erasing`);
const pieceName = (file: string, kind: "from" | "next", n: number, at?: number): string => join(dirname(file), `.${basename(file)}.${n}${at === undefined ? "" : `-${at}`}.erasing-${kind}`);
const statOf = (path: string): BigIntStats | undefined => statSync(path, { bigint: true, throwIfNoEntry: false });
const codeOf = (e: unknown): string | undefined => (e as NodeJS.ErrnoException).code;

// Where a path leads, also while no file is there.
function realOf(path: string, most = 40): string {
  const p = realPath(path);
  return most > 0 && lstatSync(p, { throwIfNoEntry: false })?.isSymbolicLink() === true ? realOf(resolve(dirname(p), readlinkSync(p)), most - 1) : p;
}

// The folders in which the log's files are looked for, and those of the files in `more`.
function foldersOf(log: string, more: readonly string[]): string[] {
  const own = dirname(resolve(log));
  let deeper: string[] = [];
  try {
    deeper = readdirSync(own, { withFileTypes: true }).flatMap((e) => (e.isDirectory() && e.name !== ".witness" ? [join(own, e.name)] : []));
  } catch {
    /* not ours to read */
  }
  return [...new Set([own, ...deeper, ...[log, ...more].map((f) => dirname(realOf(f)))])];
}

// Older files that are only a link to another place, which has nothing there while a file is away.
function linksOf(log: string): string[] {
  const list = (dir: string): string[] => {
    try {
      return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isSymbolicLink() && hasOlderName(log, e.name) ? [join(dir, e.name)] : []));
    } catch {
      return []; // not ours to read
    }
  };
  return foldersOf(log, []).flatMap(list);
}

// What is there under those names, for the log and its older files. A file that has a private
// folder of its own is another log, whatever its name.
function leftOf(log: string, more: readonly string[]): Left[] {
  const real = realOf(log);
  const others = [...more, ...linksOf(log)];
  const named = new Set(others.map((f) => realOf(f)));
  const out = new Map<string, Left>();
  for (const dir of foldersOf(log, others)) {
    let names: string[] = [];
    try {
      names = readdirSync(dir);
    } catch {
      /* not ours to read */
    }
    for (const name of names) {
      const [, of, n, at, kind] = HIDDEN.exec(name) ?? [];
      if (of === undefined) continue;
      const file = join(dir, of);
      const isLog = file === real;
      if (!isLog && !named.has(file) && file !== `${resolve(log)}.witness` && !(hasOlderName(log, of) && !hasState(stateDirFor(file)))) continue;
      const l = out.get(file) ?? { file, isLog, next: [] };
      const piece = { path: join(dir, name), ...(at === undefined ? {} : { at: Number(at) }) };
      if (kind === undefined) l.fresh = piece.path;
      else if (kind === "from") l.from = { ...piece, had: Number(n) };
      else l.next.push({ ...piece, had: 0, n: Number(n) });
      out.set(file, l);
    }
  }
  return [...out.values()];
}

// Whether the log's file is under one of these names only, since a run was stopped.
export const isAway = (log: string): boolean => !existsSync(log) && leftOf(log, []).some((l) => l.isLog && l.from !== undefined);

// Whether a program still writes to a file that lost its place.
export const stillWritten = (log: string, file: string, more: readonly string[]): boolean => leftOf(log, more).some((l) => l.file === file && [l.from, ...l.next].some((p) => p !== undefined && writerOf(p.path) !== null));

// What it still writes there would be lost with that file.
function notWritten(path: string, file: string): void {
  const writer = writerOf(path);
  if (writer !== null) throw new WitnessLogError(EXIT.usage, `NOT DONE: process ${writer} still has the file open for writing that stood at ${quoted(file)}. Stop it, and run this again.`);
}

// Gives a file another name if that is free. On a disk without second names it loses the one
// it had.
function put(from: string, to: string): boolean {
  try {
    linkSync(from, to);
  } catch (e) {
    if (codeOf(e) === "EEXIST" || existsSync(to)) return false;
    renameSync(from, to);
  }
  return true;
}

// Puts a file in the place of `l.file`. A program may have made a new one there meanwhile: for the
// log itself that one holds the lines that come next. For an older one the log was rotated, and it
// has the next higher number by now.
function place(from: string, l: Left): string {
  if (l.isLog) {
    for (let n = Math.max(999, ...l.next.map((p) => p.n)) + 1; !put(from, l.file); n++) {
      const path = pieceName(l.file, "next", n);
      try {
        renameSync(l.file, path);
        l.next.push({ path, had: 0, n });
      } catch (e) {
        if (codeOf(e) !== "ENOENT") throw e;
      }
    }
    return l.file;
  }
  // Nor may the packed or the plain form of another file be there.
  const own = [l.fresh, l.from?.path].filter((p) => p !== undefined).map(textOf);
  const isOwn = (path: string): boolean => own.some((t) => sameButErased(t, textOf(path)));
  const free = (to: string): boolean => {
    const other = to.endsWith(".gz") ? to.slice(0, -3) : `${to}.gz`;
    return !existsSync(other) || isOwn(other);
  };
  const [, before, number, behind] = /^(.*[._-])(\d{1,5})(\D*)$/.exec(l.file) ?? [];
  for (let to = l.file, n = Number(number) + 1; ; n++) {
    if (free(to) && put(from, to)) {
      if (free(to)) return to;
      // One came in this very moment.
      if (existsSync(from)) rmSync(to);
      else renameSync(to, from);
    } else if (free(to) && existsSync(to) && isOwn(to)) return to; // packed again just now
    if (before === undefined) break;
    to = `${before}${n}${behind}`;
  }
  throw new WitnessLogError(EXIT.usage, `NOT DONE: an erasure was stopped before the file that stood at ${quoted(l.file)} had its name back, and another one is there now. It is ${quoted(from)}. Give it a name that the log's rotation would give it, and run this again.`);
}

// Puts another file in the place of one of the log's files, which is known by its ID and of which
// `had` bytes were read. Returns the new one's ID, or null when that file isn't there any more:
// then everything is as it was.
export function exchange(log: string, file: string, id: string, had: number, bytes: Buffer, more: readonly string[]): string | null {
  const fresh = freshName(file);
  writeLike(file, fresh, bytes);
  const now = fileId(statOf(fresh)!);
  const l: Left = { file, isLog: file === realOf(log), fresh, from: { path: pieceName(file, "from", had), had }, next: [] };
  const older = new Set(l.isLog ? rotatedFiles(log).map((f) => f.id) : []);
  try {
    if (fileId(statOf(file)!) !== id) throw Object.assign(new Error("rotated"), { code: "ENOENT" });
    renameSync(file, l.from!.path);
  } catch (e) {
    rmSync(fresh, { force: true });
    if (statOf(file) === undefined || codeOf(e) === "ENOENT") return null;
    throw e;
  }
  try {
    if (fileId(statOf(l.from!.path)!) === id) {
      place(fresh, l);
      strays(log, l, l.file, (f) => !older.has(f.id));
      flushFolder(file);
      return now;
    }
  } catch (e) {
    settle(log, more);
    throw e;
  }
  settle(log, more);
  return null;
}

// Brings every exchange that was made or stopped to its end, and takes away what is left of it.
export function settle(log: string, more: readonly string[] = []): void {
  for (const l of leftOf(log, more)) {
    if (l.from !== undefined || l.next.length > 0) settleOne(log, l, more);
    if (l.fresh !== undefined) rmSync(l.fresh, { force: true });
  }
}

function settleOne(log: string, l: Left, more: readonly string[]): void {
  const files = [...new Set([l.file, realOf(log), ...rotatedFiles(log).map((f) => f.path), ...more])];
  const named = (path: string | undefined): string | undefined => {
    const ino = path === undefined ? undefined : statOf(path)?.ino;
    return ino === undefined ? undefined : files.find((f) => statOf(f)?.ino === ino);
  };
  const { mode } = statOf((l.from ?? l.next[0])!.path)!;
  let to = named(l.fresh) ?? l.file;
  let packed: Buffer = Buffer.alloc(0); // of the new file, when it was packed since
  if (l.from !== undefined && named(l.fresh) === undefined) {
    const back = named(l.from.path);
    if (back !== undefined) {
      to = back;
      rmSync(l.from.path);
      delete l.from;
    } else if (l.fresh !== undefined) {
      const all = readFileSync(l.fresh);
      const holds = (f: string): boolean => f.endsWith(".gz") && (packed = textOf(f)).subarray(0, all.length).equals(all);
      if (all.length === 0 || !files.some(holds)) {
        packed = Buffer.alloc(0);
        to = putBack(log, l);
        delete l.from;
      }
    }
  }
  strays(log, l, to, surelyOurs);
  l.next.sort((a, b) => a.n - b.n);
  const pieces = [...(l.from === undefined ? [] : [l.from]), ...l.next];
  for (const p of pieces) if (!l.file.endsWith(".gz")) notWritten(p.path, l.file);
  for (const p of pieces) add(p, to, l, packed, Number(mode) & 0o7777);
}

// Whether two files say the same but for entries that were erased in one of them.
function sameButErased(a: Buffer, b: Buffer): boolean {
  if (a.equals(b)) return true;
  const [x, y] = [a, b].map((t) => t.toString("latin1").split("\n")) as [string[], string[]];
  const gone = (l: string): boolean => l.startsWith("{") && l.includes(`"${ERASED_TYPE}"`);
  return x.length === y.length && x.every((l, i) => l === y[i] || gone(l) || gone(y[i]!));
}

// What a file says, packed or not, or nothing when it can't be read.
function textOf(path: string): Buffer {
  try {
    const b = readFileSync(path);
    return b[0] === 0x1f && b[1] === 0x8b ? gunzipSync(b) : b;
  } catch {
    return Buffer.alloc(0);
  }
}

// While the log's file had no name a program can have made one, written to it and had it rotated: it
// has an older file's name by now, and its lines come after those in the file `to`. The file that
// was to take the log's place was made a moment before.
function strays(log: string, l: Left, to: string, ours: (f: Rotated) => boolean): void {
  if (!l.isLog || l.fresh === undefined) return;
  const files = rotatedFiles(log);
  const at = files.find((f) => f.path === to);
  const own = [l.fresh, l.from?.path, to].map((p) => (p === undefined ? undefined : statOf(p)?.ino));
  const made = madeSince(log, existsSync(l.fresh) ? l.fresh : to).filter((f) => ours(f) && !own.includes(f.ino) && (at === undefined || later(at, f)));
  let n = Math.max(0, ...l.next.filter((p) => p.n < 1000).map((p) => p.n));
  for (const f of made.sort((a, b) => (later(a, b) ? 1 : -1))) {
    const path = pieceName(l.file, "next", ++n);
    renameSync(f.path, path);
    l.next.push({ path, had: 0, n });
  }
}

// The older files that didn't exist when `fresh` was made, and that aren't on record.
function madeSince(log: string, fresh: string): Rotated[] {
  const since = statOf(fresh)!.birthtimeNs;
  const known = new Set(olderFiles(log).map((f) => resolve(f)));
  return since === 0n ? [] : rotatedFiles(log).filter((f) => !f.path.endsWith(".gz") && BigInt(f.id.split(".")[1]!) >= since && !known.has(f.path));
}

function putBack(log: string, l: Left): string {
  const from = l.from!.path;
  if (l.isLog) {
    // What was written since and has an older file's name by now would come before it.
    if (existsSync(l.file)) notWritten(l.file, l.file);
    const since = statOf(from)!.ctimeNs;
    const known = new Set(olderFiles(log).map((f) => resolve(f)));
    const made = new Set((l.fresh === undefined ? [] : madeSince(log, l.fresh)).filter(surelyOurs).map((f) => f.path));
    const newer = rotatedFiles(log).filter((f) => f.mtime > since && !known.has(f.path) && !made.has(f.path) && readable(f.path).length > 0);
    if (newer.length > 0) {
      const { path } = newer[0]!;
      throw new WitnessLogError(EXIT.usage, `NOT DONE: an erasure was stopped at the one moment at which ${quoted(basename(l.file))} had no name, and the log was rotated since. What the file held then is in ${quoted(from)}, and ${quoted(basename(path))} goes on from it. Put the two together and run this again: ${path.endsWith(".gz") ? `gzip -c ${inCommand(from)} | cat - ${inCommand(path)}` : `cat ${inCommand(from)} ${inCommand(path)}`} > ${inCommand(`${path}.new`)} && mv ${inCommand(`${path}.new`)} ${inCommand(path)} && rm ${inCommand(from)}`);
    }
  }
  const to = place(from, l);
  rmSync(from, { force: true });
  return to;
}

// Adds what a file that lost its place holds beyond what the new one has, all of it, also lines
// that are the same as others. Can be stopped at any moment and be done again.
function add(p: Piece & { n?: number }, to: string, l: Left, packed: Buffer, mode: number): void {
  let { path, at } = p;
  let late = l.file.endsWith(".gz") ? Buffer.alloc(0) : readFileSync(path).subarray(p.had);
  if (late.length > 0) {
    const there = existsSync(to) ? readFileSync(to) : Buffer.alloc(0);
    if (at === undefined) {
      at = there.length;
      path = p.n === undefined ? pieceName(l.file, "from", p.had, at) : pieceName(l.file, "next", p.n, at);
      renameSync(p.path, path);
    }
    // A file of its own begins with a line of its own.
    if (p.n !== undefined && at > 0 && there[at - 1] !== 10) late = Buffer.concat([Buffer.from("\n"), late]);
    const elsewhere = packed.length > 0;
    append(to, late, (elsewhere ? packed : there).subarray(at), mode, elsewhere);
  }
  rmSync(path);
}

// `since`: what came to the file since these lines were begun to be added. A full disk can
// have cut them short. `elsewhere`: that file was packed, and they go into another one.
function append(to: string, late: Buffer, since: Buffer, mode: number, elsewhere: boolean): void {
  const nl = Buffer.from("\n");
  if (Buffer.concat([nl, since]).includes(Buffer.concat([nl, late]))) return;
  let had = elsewhere ? 0 : Math.min(late.length, since.length);
  while (had > 0 && !since.subarray(since.length - had).equals(late.subarray(0, had))) had--;
  appendFileSync(to, late.subarray(had), { mode, flush: true });
}
