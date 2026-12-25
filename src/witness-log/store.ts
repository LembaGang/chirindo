// The hashes of a log's entries on disk, in the folder beside it, so that a log of a
// million entries can be gone on with without reading them all:
//
//   leaves  32 bytes per entry: SHA-256 of its bytes, or for an erased one its leaf, since
//           that hash would let a guess be tested. What the log's files are compared with,
//           and what `tree` is made from again when it is damaged.
//   tree    32 bytes per hash of the log's tree, in the order they come about: each
//           entry's leaf, followed by every complete subtree that it completes. A hash
//           never changes once it is written (as in Go's checksum database).
//
// `leaves` is written first. What a process stopped in the middle of a write leaves
// behind is cut off, and what is missing in `tree` is made from `leaves`.

import { closeSync, existsSync, fstatSync, fsyncSync, ftruncateSync, openSync, readSync, statSync, writeSync } from "node:fs";
import { dirname, join } from "node:path";
import { EXIT, WitnessLogError, belongTo, named, replaceFile } from "./state.js";
import { NONE, sealedLeaf, type Leaves, type SaltSource } from "./seal.js";
import { HASH, HashList, HashTree, nodeHash } from "./tree.js";

const LEAVES = "leaves";
const TREE = "tree";
const STEP = 4096; // entries at a time
const NEVER = Buffer.alloc(HASH);

// Long work stops every so often, so that whoever does it can let others go first.
export type Work<T> = Generator<void, T>;

const SLICE_MS = 10;

export async function inSlices<T>(work: Work<T>): Promise<T> {
  let from = performance.now();
  for (;;) {
    const r = work.next();
    if (r.done === true) return r.value;
    if (performance.now() - from < SLICE_MS) continue;
    await new Promise((go) => setImmediate(go));
    from = performance.now();
  }
}

export function atOnce<T>(work: Work<T>): T {
  for (;;) {
    const r = work.next();
    if (r.done === true) return r.value;
  }
}

// Where the root of the complete subtree `i` of 2^level leaves stands in `tree`.
export function placeOf(level: number, i: number): number {
  let n = i;
  for (let k = 0; k < level; k++) n = 2 * n + 1; // its last leaf
  let at = level;
  for (; n > 0; n = Math.floor(n / 2)) at += n;
  return at;
}

// How many hashes a tree of `size` leaves has.
const hashesOf = (size: number): number => placeOf(0, size);

function read(fd: number, at: number, count: number, name: string): Buffer {
  const b = Buffer.allocUnsafe(count * HASH);
  let got = 0;
  while (got < b.length) {
    const n = readSync(fd, b, got, b.length - got, at * HASH + got);
    if (n === 0) throw new WitnessLogError(EXIT.unreadable, `${name} is shorter than the entries on record.`);
    got += n;
  }
  return b;
}

export class LogStore extends HashTree {
  size = 0;
  private leaves: number;
  private readonly tree: number;
  // At each level the last complete subtree, while it has no right-hand neighbour yet.
  // The root of the whole is made from these, not from what is on disk by now.
  private readonly last: (Buffer | undefined)[] = [];

  // Holds nothing until resume() or remake().
  constructor(
    private readonly dir: string,
    private readonly salts: SaltSource,
    private readonly erased: Leaves = NONE,
  ) {
    super();
    this.leaves = open(join(dir, LEAVES));
    this.tree = open(join(dir, TREE));
    // What a power cut can leave at the end of a file: room for hashes never written.
    let kept = this.kept;
    while (kept > 0 && read(this.leaves, kept - 1, 1, LEAVES).equals(NEVER)) kept--;
    if (kept < this.kept) ftruncateSync(this.leaves, kept * HASH);
    this.blank();
  }

  // Puts the leaf of each erased entry where the hash of its content still stands.
  blank(): void {
    let some = false;
    for (const [n, { leaf }] of this.erased) {
      if (n > this.kept || read(this.leaves, n - 1, 1, LEAVES).equals(leaf)) continue;
      write(this.leaves, leaf, n - 1, join(this.dir, LEAVES));
      some = true;
    }
    if (some) fsyncSync(this.leaves);
  }

  // Entries that `leaves` has.
  get kept(): number {
    return Math.floor(fstatSync(this.leaves).size / HASH);
  }

  // Goes on after the first `size` entries, whose root must be `root`. Every hash that a
  // later root is made from is in that comparison. False when the files don't hold it.
  resume(size: number, root: string): boolean {
    if (this.kept < size || fstatSync(this.tree).size < hashesOf(size) * HASH) return false;
    this.size = size;
    this.last.length = 0;
    for (let k = 0, n = size; n > 0; k++, n = Math.floor(n / 2)) this.last[k] = n % 2 === 1 ? this.subtree(k, n - 1) : undefined;
    return size === 0 || this.root().toString("hex") === root;
  }

  // Takes the entries after `size` that `leaves` holds into the tree.
  *remake(): Work<void> {
    const kept = this.kept;
    ftruncateSync(this.leaves, kept * HASH);
    while (this.size < kept) {
      this.grow(this.contents(this.size, Math.min(kept, this.size + STEP)));
      yield;
    }
    ftruncateSync(this.tree, hashesOf(this.size) * HASH);
  }

  *add(fresh: HashList): Work<void> {
    if (fstatSync(this.leaves).size < this.size * HASH) throw new WitnessLogError(EXIT.unreadable, `${join(this.dir, LEAVES)} got shorter while in use.`);
    for (let i = 0; i < fresh.length; i += STEP) {
      const part = fresh.slice(i, Math.min(fresh.length, i + STEP));
      write(this.leaves, part.bytes, this.size, join(this.dir, LEAVES));
      this.grow(part);
      yield;
    }
  }

  private grow(part: HashList): void {
    const out = Buffer.allocUnsafe((hashesOf(this.size + part.length) - hashesOf(this.size)) * HASH);
    const at = hashesOf(this.size);
    let end = 0;
    let i = 0;
    for (const salt of this.salts.walk(this.size + 1, this.size + part.length)) {
      const own = part.at(i++);
      let h = salt === null ? own : sealedLeaf(salt, own); // null: erased, and it is the leaf
      let k = 0;
      end += h.copy(out, end);
      for (; this.last[k] !== undefined; k++) {
        h = nodeHash(this.last[k]!, h);
        this.last[k] = undefined;
        end += h.copy(out, end);
      }
      this.last[k] = h;
      this.size++;
    }
    write(this.tree, out, at, join(this.dir, TREE));
  }

  // Puts these entries in place of all that is kept.
  *replace(all: HashList): Work<void> {
    replaceFile(this.dir, LEAVES, all.bytes);
    closeSync(this.leaves);
    this.leaves = open(join(this.dir, LEAVES));
    this.resume(0, "");
    yield* this.remake();
  }

  // Before anything says that these entries are on record. `tree` can be made again.
  flush(): void {
    fsyncSync(this.leaves);
  }

  // SHA-256 of the entries from+1 to `to`.
  contents(from: number, to = this.size): HashList {
    return new HashList(read(this.leaves, from, to - from, join(this.dir, LEAVES)));
  }

  override root(size = this.size): Buffer {
    if (size !== this.size || size === 0) return super.root(size);
    return this.last.reduce<Buffer | undefined>((right, left) => (left === undefined ? right : right === undefined ? left : nodeHash(left, right)), undefined)!;
  }

  protected subtree(level: number, i: number): Buffer {
    return read(this.tree, placeOf(level, i), 1, join(this.dir, TREE));
  }

  close(): void {
    closeSync(this.leaves);
    closeSync(this.tree);
  }
}

function open(path: string): number {
  if (existsSync(path)) return openSync(path, "r+");
  const fd = openSync(path, "w+", 0o600);
  belongTo(fd, statSync(dirname(path)));
  return fd;
}

function write(fd: number, bytes: Buffer, at: number, path: string): void {
  let done = 0;
  while (done < bytes.length) done += named(path, () => writeSync(fd, bytes, done, bytes.length - done, at * HASH + done));
}

// The same files for a process that only looks. Another one may be writing them, or have
// left them damaged: compare what is made from this with a signed root.
export class StoreReader extends HashTree {
  private readonly tree: number;

  constructor(
    private readonly dir: string,
    readonly size = keptEntries(dir),
  ) {
    super();
    this.tree = openSync(join(dir, TREE), "r");
  }

  protected subtree(level: number, i: number): Buffer {
    return read(this.tree, placeOf(level, i), 1, join(this.dir, TREE));
  }

  close(): void {
    closeSync(this.tree);
  }
}

export function keptEntries(dir: string): number {
  return statSync(join(dir, LEAVES), { throwIfNoEntry: false }) === undefined ? 0 : Math.floor(statSync(join(dir, LEAVES)).size / HASH);
}

// SHA-256 of the entries from+1 to `to` as `leaves` has them now, or of all.
export function keptContents(dir: string, from = 0, to = keptEntries(dir)): HashList {
  if (to <= from) return new HashList();
  const fd = openSync(join(dir, LEAVES), "r");
  try {
    return new HashList(read(fd, from, to - from, join(dir, LEAVES)));
  } finally {
    closeSync(fd);
  }
}
