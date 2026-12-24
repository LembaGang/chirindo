// Writes over erased entries where they stand, through one open file. Whatever other programs do at
// that moment, add lines, rename the file or pack it, no other byte changes, and no length, name or
// owner. A line in the middle of which a process can be stopped, and an older file's time, are noted
// in the private folder first, and whoever opens the log next finishes it.

import { closeSync, existsSync, fstatSync, fsyncSync, ftruncateSync, futimesSync, openSync, readFileSync, readSync, rmSync, statSync, writeSync } from "node:fs";
import { join } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { filler, isFiller } from "./erased.js";
import { fileId } from "./files.js";
import { quoted } from "./say.js";
import { EXIT, WitnessLogError, hashOf, replaceFile } from "./state.js";

// Where an entry stands in a file, and its bytes.
export interface Place {
  at: number;
  text: Buffer;
}

interface Writing {
  id: string; // the file's
  time?: [number, number] | undefined; // that an older file gets back
  // A packed file is written anew, from `repacked`. Until all of it is there its first byte is 0, so
  // that nobody takes a part of it for the whole.
  packed?: true;
  // Of each line that can be cut: where it begins, its length, and the hashes of its parts.
  lines?: [number, number, ...string[]][];
}
const NOTE = "writing.json";
const REPACKED = "repacked";

// A disk writes this much or nothing, and the system stops a process only between larger blocks.
const BLOCK = 512;
function partsOf(at: number, b: Buffer): Buffer[] {
  const out: Buffer[] = [];
  for (let i = 0; i < b.length; ) {
    const end = Math.min(b.length, i + BLOCK - ((at + i) % BLOCK));
    out.push(b.subarray(i, end));
    i = end;
  }
  return out;
}

function writeAll(fd: number, b: Buffer, at: number): void {
  for (let done = 0; done < b.length; ) done += writeSync(fd, b, done, b.length - done, at + done);
}

function bytesAt(fd: number, from: number, length: number): Buffer {
  const b = Buffer.alloc(length);
  return b.subarray(0, readSync(fd, b, 0, length, from));
}

// `older`: it isn't the log's current file, and rotation goes by its time. `plain`: what a packed
// file says, with the fillers in it.
export function overwrite(dir: string, path: string, id: string, places: readonly Place[], older: boolean, plain?: Buffer): void {
  const fd = openSync(path, "r+");
  try {
    const st = fstatSync(fd, { bigint: true });
    if (fileId(st) !== id) return; // another file has this name by now
    const time: Writing["time"] = older ? [Number(st.atimeNs) / 1e9, Number(st.mtimeNs) / 1e9] : undefined;
    const note = (w: Pick<Writing, "packed" | "lines">): void => replaceFile(dir, NOTE, JSON.stringify({ id, time, ...w } satisfies Writing) + "\n", true);
    if (plain !== undefined) {
      const packed = gzipSync(plain);
      replaceFile(dir, REPACKED, packed, true);
      note({ packed: true });
      try {
        putPacked(fd, packed);
      } catch (e) {
        if (bytesAt(fd, 0, 1)[0] !== 0) dropNote(dir);
        throw e;
      }
    } else {
      const cut = places.filter((p) => partsOf(p.at, p.text).length > 1);
      if (cut.length > 0 || older) note({ lines: cut.map((p) => [p.at, p.text.length, ...partsOf(p.at, p.text).map(hashOf)]) });
      for (const p of places) put(fd, p);
    }
    finish(fd, time);
  } finally {
    closeSync(fd);
  }
  dropNote(dir);
}

function finish(fd: number, time: Writing["time"]): void {
  fsyncSync(fd);
  if (time !== undefined) futimesSync(fd, ...time);
}

export function dropNote(dir: string): void {
  for (const f of [NOTE, REPACKED]) rmSync(join(dir, f), { force: true });
}

function putPacked(fd: number, packed: Buffer): void {
  const { size } = fstatSync(fd);
  writeAll(fd, Buffer.alloc(1), 0);
  try {
    writeAll(fd, packed.subarray(Math.max(1, size)), Math.max(1, size));
  } catch (e) {
    ftruncateSync(fd, size); // no room for a longer one: it stays as it was
    writeAll(fd, packed.subarray(0, 1), 0);
    throw e;
  }
  writeAll(fd, packed.subarray(1, size), 1);
  ftruncateSync(fd, packed.length);
  fsyncSync(fd);
  writeAll(fd, packed.subarray(0, 1), 0);
}

function put(fd: number, { at, text }: Place): void {
  const before = Math.min(at, 1);
  const end = before + text.length;
  const look = (): Buffer => bytesAt(fd, at - before, end + 1);
  const was = look();
  if (!was.subarray(before, end).equals(text)) return; // emptied or written anew since: the next look shows what is there
  writeAll(fd, filler(text.length), at);
  const now = look();
  if (now.subarray(0, before).equals(was.subarray(0, before)) && (was.length === end || now[end] === was[end])) return;
  // The file was emptied in this very moment, and this has made it long again, with zeros before it.
  // Blank lines are no entries, and what others write goes on behind them.
  let from = at;
  for (let b: Buffer; from > 0; from -= b.length) {
    b = bytesAt(fd, Math.max(0, from - 65_536), Math.min(from, 65_536));
    let zeros = 0;
    while (zeros < b.length && b[b.length - 1 - zeros] === 0) zeros++;
    writeAll(fd, Buffer.alloc(zeros, 10), from - zeros);
    if (zeros < b.length) break;
  }
  writeAll(fd, Buffer.alloc(text.length, 10), at);
}

// Whether a file is that packed one again, from a backup: it differs only where a filler was to stand.
function putBack(path: string, repacked: string): boolean {
  try {
    const lines = (f: string): string[] => gunzipSync(readFileSync(f)).toString("latin1").split("\n");
    const [has, wanted] = [lines(path), lines(repacked)];
    return has.length === wanted.length && has.every((l, i) => l === wanted[i] || (l.length === wanted[i]!.length && isFiller(Buffer.from(wanted[i]!.replace(/\r$/, "")))));
  } catch {
    return false; // not a packed file, or not there
  }
}

// Finishes what a stopped run was writing, when one of these is that file.
export function finishWriting(dir: string, paths: readonly string[]): void {
  if (!existsSync(join(dir, NOTE))) return;
  const w = JSON.parse(readFileSync(join(dir, NOTE), "utf8")) as Writing;
  const path = paths.find((p) => {
    const st = statSync(p, { bigint: true, throwIfNoEntry: false });
    return st !== undefined && fileId(st) === w.id;
  });
  if (path === undefined) {
    if (w.packed !== true) return;
    if (paths.some((p) => putBack(p, join(dir, REPACKED)))) return dropNote(dir);
    throw new WitnessLogError(EXIT.usage, `NOT DONE: an erasure was stopped while it wrote one of this log's packed files, and that one isn't beside the log any more. All it says is in ${quoted(join(dir, REPACKED))}, packed with gzip. Bring the file back, or name it: --rotated <file>.`);
  }
  let fd: number;
  try {
    fd = openSync(path, "r+");
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, `NOT DONE: an erasure was stopped while it wrote ${quoted(path)}, and that file can't be written here (${(e as NodeJS.ErrnoException).code}). Run the same erasure again as a user who may.`);
  }
  try {
    if (w.packed === true) {
      if (bytesAt(fd, 0, 1)[0] === 0) putPacked(fd, readFileSync(join(dir, REPACKED)));
    } else {
      for (const [at, length, ...hashes] of w.lines ?? []) {
        const empty = filler(length);
        const now = partsOf(at, bytesAt(fd, at, length));
        const wanted = partsOf(at, empty);
        const gone = (b: Buffer, i: number): boolean => b.equals(wanted[i]!);
        if (now.length === hashes.length && now.some(gone) && now.every((b, i) => gone(b, i) || hashOf(b) === hashes[i])) writeAll(fd, empty, at);
      }
    }
    finish(fd, w.time);
  } finally {
    closeSync(fd);
  }
  dropNote(dir);
}
