// The RFC 6962 section 2.1 Merkle tree over a log's entries, SHA-256
// (docs/spec/witness-log-1.md section 2). Kept as complete subtrees, so that adding an
// entry, taking the root at any earlier size and building an audit path cost O(log n)
// or a little more, however long the log is.

import crypto from "node:crypto";

export const HASH = 32;

// crypto.hash is faster for short inputs; Node 20.0 to 20.11 lack it.
const sha256: (b: Buffer) => Buffer = typeof crypto.hash === "function" ? (b) => crypto.hash("sha256", b, "buffer") : (b) => crypto.createHash("sha256").update(b).digest();

// RFC 6962's leaf over any bytes: what the witness's batches are made of.
export function leafHash(bytes: Buffer): Buffer {
  return sha256(Buffer.concat([Buffer.of(0), bytes]));
}

// SHA-256 of an entry's bytes: what is kept for each entry and what files are compared
// by.
export function contentHash(entry: Buffer): Buffer {
  return sha256(entry);
}

// The one place where an entry becomes a leaf of its log's tree. `index` counts from 0.
const leafInput = Buffer.alloc(1 + HASH);
export function leafAt(_index: number, content: Buffer): Buffer {
  content.copy(leafInput, 1);
  return sha256(leafInput);
}

const nodeInput = Buffer.alloc(1 + 2 * HASH, 1);
export function nodeHash(left: Buffer, right: Buffer): Buffer {
  left.copy(nodeInput, 1);
  right.copy(nodeInput, 1 + HASH);
  return sha256(nodeInput);
}

export function tagged(h: Buffer): string {
  return "sha256:" + h.toString("hex");
}

const TAGGED = /^sha256:[0-9a-f]{64}$/;

export function untag(s: unknown): Buffer | null {
  return typeof s === "string" && TAGGED.test(s) ? Buffer.from(s.slice(7), "hex") : null;
}

// Hashes end to end in one growing buffer: a million of them as objects would take
// several times the memory.
export class HashList {
  private buf: Buffer;
  length: number;

  constructor(hashes?: Buffer) {
    this.buf = hashes ?? Buffer.alloc(64 * HASH);
    this.length = hashes === undefined ? 0 : Math.floor(hashes.length / HASH);
  }

  push(h: Buffer): void {
    const end = this.length * HASH + h.length;
    if (end > this.buf.length) {
      const next = Buffer.alloc(Math.max(end, this.buf.length * 2, 64 * HASH));
      this.buf.copy(next);
      this.buf = next;
    }
    h.copy(this.buf, this.length * HASH); // one hash, or several end to end
    this.length = end / HASH;
  }

  // A copy: the caller may keep it.
  at(i: number): Buffer {
    return Buffer.from(this.buf.subarray(i * HASH, (i + 1) * HASH));
  }

  slice(from: number, to = this.length): HashList {
    return new HashList(this.buf.subarray(from * HASH, to * HASH));
  }

  get bytes(): Buffer {
    return this.buf.subarray(0, this.length * HASH);
  }

  // How many hashes at the start are the same in both.
  sameUpTo(o: HashList): number {
    const n = Math.min(this.length, o.length);
    const step = 1024;
    let i = 0;
    while (i < n && this.slice(i, Math.min(i + step, n)).bytes.equals(o.slice(i, Math.min(i + step, n)).bytes)) i += step;
    while (i < n && this.buf.compare(o.buf, i * HASH, (i + 1) * HASH, i * HASH, (i + 1) * HASH) === 0) i++;
    return Math.min(i, n);
  }
}

// What can be read from such a tree, wherever its hashes are kept.
export abstract class HashTree {
  abstract readonly size: number;

  // The root of the complete subtree number `i` (from 0) of 2^level leaves.
  protected abstract subtree(level: number, i: number): Buffer;

  leaf(index: number): Buffer {
    if (!Number.isInteger(index) || index < 0 || index >= this.size) throw new Error("leaf index out of range");
    return this.subtree(0, index);
  }

  // The root over the first `size` entries.
  root(size = this.size): Buffer {
    if (!Number.isInteger(size) || size < 1 || size > this.size) throw new Error("tree size out of range");
    return this.range(0, size);
  }

  // RFC 6962 section 2.1.1, for the entry at `index` (from 0) in a tree of `size`.
  path(index: number, size = this.size): Buffer[] {
    if (!Number.isInteger(size) || size < 1 || size > this.size) throw new Error("tree size out of range");
    if (!Number.isInteger(index) || index < 0 || index >= size) throw new Error("leaf index out of range");
    const out: Buffer[] = [];
    let lo = 0;
    let hi = size;
    while (hi - lo > 1) {
      const mid = lo + split(hi - lo);
      if (index < mid) {
        out.push(this.range(mid, hi));
        hi = mid;
      } else {
        out.push(this.range(lo, mid));
        lo = mid;
      }
    }
    return out.reverse();
  }

  // RFC 6962 section 2.1.2: shows that the first `from` entries are the beginning of
  // the first `size`. Needs 1 <= from < size.
  consistency(from: number, size = this.size): Buffer[] {
    if (!Number.isInteger(size) || size < 1 || size > this.size) throw new Error("tree size out of range");
    if (!Number.isInteger(from) || from < 1 || from >= size) throw new Error("earlier size out of range");
    const out: Buffer[] = [];
    let lo = 0;
    let hi = size;
    while (hi > from) {
      const mid = lo + split(hi - lo);
      if (from <= mid) {
        out.push(this.range(mid, hi));
        hi = mid;
      } else {
        out.push(this.range(lo, mid));
        lo = mid;
      }
    }
    if (lo > 0) out.push(this.range(lo, hi)); // else it is the earlier root itself, which the verifier has
    return out.reverse();
  }

  // The hash of entries lo to hi-1. Every range asked for starts at a multiple
  // of the smallest power of two that is not below its length, so a range whose
  // length is a power of two is a stored subtree.
  private range(lo: number, hi: number): Buffer {
    const n = hi - lo;
    const k = Math.log2(n);
    if (Number.isInteger(k)) return this.subtree(k, lo / n);
    const mid = lo + split(n);
    return nodeHash(this.range(lo, mid), this.range(mid, hi));
  }
}

// A tree in memory.
export class LogTree extends HashTree {
  private readonly levels: HashList[] = [new HashList()];

  get size(): number {
    return this.levels[0]!.length;
  }

  add(leaf: Buffer): void {
    if (leaf.length !== HASH) throw new Error("a leaf hash is 32 bytes");
    this.levels[0]!.push(leaf);
    for (let k = 0; this.levels[k]!.length % 2 === 0; k++) {
      const l = this.levels[k]!;
      if (this.levels[k + 1] === undefined) this.levels.push(new HashList());
      this.levels[k + 1]!.push(nodeHash(l.at(l.length - 2), l.at(l.length - 1)));
    }
  }

  // The next entry of a log.
  addEntry(content: Buffer): void {
    this.add(leafAt(this.size, content));
  }

  protected subtree(level: number, i: number): Buffer {
    return this.levels[level]!.at(i);
  }
}

// The largest power of two below n (n >= 2).
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

// RFC 9162 section 2.1.3.2: the root that `leaf` at `index` and `path` lead to in
// a tree of `size`, or null when the path has the wrong length for that place.
export function rootFromPath(leaf: Buffer, index: number, size: number, path: readonly Buffer[]): Buffer | null {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size) || index < 0 || index >= size) return null;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return null;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2);
        sn = Math.floor(sn / 2);
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 ? r : null;
}
