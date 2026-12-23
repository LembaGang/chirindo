// Checking only a rotated log's newer files (docs/spec/witness-log-1.md section 9). At
// each rotation the proof file notes the hashes of everything before the new file, so
// that the tree can start from there. Such a line is a hint and is not signed: it counts
// only when a receipt fits, and a receipt fits only the true hashes and true entries.

import type { WitnessReceipt } from "../witness.js";
import { MAX_COUNT, NONE, sealedLeaf, type Leaves, type SaltSource } from "./seal.js";
import { TAGGED, decimal, isObject } from "./signed.js";
import { nodeHash, tagged, untag, type HashTree } from "./tree.js";

export const FILE_TYPE = "witness.file/1";

export interface FileLine {
  type: typeof FILE_TYPE;
  first: string;
  before: string[];
  first_leaf: string;
  name: string;
}

function ones(n: number): number {
  let c = 0;
  for (; n > 0; n = Math.floor(n / 2)) c += n % 2;
  return c;
}

// The roots of the complete subtrees over entries 1 to first-1, left to right. They are
// what the audit path of entry `first` holds in a tree that ends there.
export function hashesBefore(tree: HashTree, first: number): Buffer[] {
  return tree.path(first - 1, first).reverse();
}

export function fileLine(tree: HashTree, first: number, name: string): FileLine {
  return { type: FILE_TYPE, first: String(first), before: hashesBefore(tree, first).map(tagged), first_leaf: tagged(tree.leaf(first - 1)), name };
}

export interface FileStart {
  first: number;
  before: Buffer[];
  firstLeaf: Buffer;
}

// Null for anything malformed: a hint that can't be read is no hint.
export function readFileLine(v: unknown): FileStart | null {
  if (!isObject(v) || v["type"] !== FILE_TYPE || !Array.isArray(v["before"])) return null;
  const first = decimal(v["first"], MAX_COUNT);
  const firstLeaf = untag(v["first_leaf"]);
  if (!(first >= 1) || firstLeaf === null || v["before"].length !== ones(first - 1) || !v["before"].every((x) => typeof x === "string" && TAGGED.test(x))) return null;
  return { first, before: v["before"].map((x) => untag(x)!), firstLeaf };
}

// A tree of which only the hashes on the way to the root are kept.
export class PartialTree {
  private readonly peaks: Buffer[];

  constructor(public size: number, before: readonly Buffer[]) {
    if (!Number.isSafeInteger(size) || size < 0 || before.length !== ones(size)) throw new Error("the hashes don't fit that many entries");
    this.peaks = [...before];
  }

  add(leaf: Buffer): void {
    let h = leaf;
    for (let n = this.size; n % 2 === 1; n = Math.floor(n / 2)) h = nodeHash(this.peaks.pop()!, h);
    this.peaks.push(h);
    this.size++;
  }

  root(): Buffer {
    if (this.peaks.length === 0) throw new Error("the tree is empty");
    return this.peaks.reduceRight((right, left) => nodeHash(left, right));
  }
}

export interface PartResult {
  first: number;
  // The last entry given that a receipt covers and that is unchanged; first-1 when none is.
  through: number;
  entries: number; // the number of the last entry given
  // The first receipt that the entries don't fit: something after `through` was changed.
  misfit?: WitnessReceipt;
  // How many entries the witness saw, when that is more than `entries`.
  sawMore?: number;
  // The first entry that no reading key was given for: from there on nothing was compared.
  noKey?: number;
}

// How many entries are put into trees for lines that turn out wrong, beside the log's own
// length twice over. Such a line costs its writer nothing.
const EXTRA = 50_000;

// Compares entries that start somewhere inside a log, given as their SHA-256, with the
// log's verified receipts. Entry 1 is always tried too. Files often begin with the same
// line, so more than one start can fit a receipt. The answer is the first that fits
// all of them, else one that no receipt contradicts, and of several the one under which most of
// the entries are unchanged. Null when none
// fits any: then nothing shows where the entries belong.
// `leaves` gives those that are known without the entry, once its number is. `stops` gives the
// number from which on nothing can be compared for another reason. Without `fromOne` entry 1 is
// left out: the caller has tried it.
export function comparePart(hashes: readonly Buffer[], salts: SaltSource, hints: readonly FileStart[], receipts: readonly WitnessReceipt[], leaves: (first: number) => Leaves = () => NONE, stops: (first: number) => number | undefined = () => undefined, fromOne = true): PartResult | null {
  const salted = (at: number): Buffer | null => {
    const salt = salts.salt(at);
    return leaves(at).get(at)?.leaf ?? (salt === null ? null : sealedLeaf(salt, hashes[0]!));
  };
  if (hashes.length === 0 || receipts.length === 0) return null;
  const sorted = [...receipts].sort((a, b) => Number(a["count"]) - Number(b["count"]));
  const top = Number(sorted.at(-1)!["count"]);
  const one = fromOne ? salted(1) : null;
  const told = new Map(hints.map((h) => [[h.first, h.firstLeaf.toString("hex"), ...h.before.map((b) => b.toString("hex"))].join(), h]));
  const starts = [...(one === null ? [] : [{ first: 1, before: [], firstLeaf: one }]), ...told.values()].sort((a, b) => a.first - b.first);
  const work = { left: 2 * hashes.length + EXTRA };
  const unchanged = (r: PartResult): number => r.through - r.first + 1;
  let best: PartResult | null = null;
  for (const start of starts) {
    if (work.left-- <= 0) break;
    if (salted(start.first)?.equals(start.firstLeaf) !== true) continue;
    const r = compareFrom(hashes, salts, start, sorted, leaves(start.first), start.first === 1 ? { left: Infinity } : work, stops(start.first));
    if (r?.through === top) return r;
    if (r === null) continue;
    const fine = r.misfit === undefined && r.through >= r.first;
    const had = best !== null && best.misfit === undefined && best.through >= best.first;
    if (best === null || (fine !== had ? fine : unchanged(r) > unchanged(best))) best = r;
  }
  return best;
}

function compareFrom(hashes: readonly Buffer[], salts: SaltSource, { first, before }: FileStart, sorted: readonly WitnessReceipt[], leaves: Leaves, work: { left: number }, stop?: number): PartResult | null {
  const tree = new PartialTree(first - 1, before);
  const entries = first - 1 + hashes.length;
  const out: PartResult = { first, through: first - 1, entries };
  let proven = false;
  let at = sorted.findIndex((r) => Number(r["count"]) >= Math.max(first - 1, 1));
  if (at < 0) return null;
  const fits = (): boolean => {
    for (; at < sorted.length && Number(sorted[at]!["count"]) === tree.size; at++) {
      if (sorted[at]!["last_entry_hash"] !== tagged(tree.root())) {
        out.misfit = sorted[at]!;
        return false;
      }
      proven = true;
      out.through = tree.size;
    }
    return true;
  };
  let ok = fits();
  if (ok) {
    let i = 0;
    for (const salt of salts.walk(first, entries)) {
      if (tree.size + 1 === stop) break;
      const known = leaves.get(tree.size + 1);
      if (salt === null && known === undefined) {
        out.noKey = tree.size + 1;
        break;
      }
      if (work.left-- <= 0) return null;
      tree.add(known?.leaf ?? sealedLeaf(salt!, hashes[i]!));
      i++;
      if (!(ok = fits())) break;
    }
  }
  if (!proven) return null;
  const top = Number(sorted.at(-1)!["count"]);
  if (top > entries) out.sawMore = top;
  return out;
}
