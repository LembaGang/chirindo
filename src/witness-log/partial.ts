// Checking only a rotated log's newer files (docs/spec/witness-log-1.md section 9). At
// each rotation the proof file notes the hashes of everything before the new file, so
// that the tree can start from there. Such a line is a hint and is not signed: it counts
// only when a receipt fits, and a receipt fits only the true hashes and true entries.

import type { WitnessReceipt } from "../witness.js";
import { Counted, type Counts } from "./files.js";
import { late, pause } from "./limit.js";
import { MAX_COUNT, sealedLeaf, type Leaves, type SaltSource } from "./seal.js";
import { TAGGED, decimal, isObject } from "./signed.js";
import { nodeHash, tagged, untag, type HashList, type HashTree } from "./tree.js";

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
  // The log's own folder says so, and no line of the proof file.
  own?: true;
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

  // What the lines of the proof file note of a file that begins after these.
  get before(): Buffer[] {
    return [...this.peaks];
  }

  root(): Buffer {
    if (this.peaks.length === 0) throw new Error("the tree is empty");
    return this.peaks.reduceRight((right, left) => nodeHash(left, right));
  }
}

// Leaves by the numbers of their entries.
export type LeafOf = Pick<Leaves, "get">;

// Entries as they were given. `leaves` gives those that are known without the entry, once the
// number of the first one is, and `stops` the number of the first that can't be read here.
export interface Given {
  hashes: HashList;
  // The last one has no line break: it counts only when a receipt covers exactly it.
  open: boolean;
  // After how many entries another file begins.
  seams: readonly number[];
  salts: SaltSource;
  // The first one's leaf, when it is known without the entry.
  opening(first: number): Buffer | undefined;
  leaves(first: number): LeafOf;
  stops(first: number): number | undefined;
  // The first one has a higher number than this: an announcement comes after what it is about.
  after?: number;
  // These are all of the log's files in the right order, by their names and by where the proof file
  // says that each begins and with what.
  whole?: boolean | undefined;
  // False: by the files' names, or by the order given, others come before it. Then it begins with entry 1
  // only when a receipt shows that.
  oldest?: boolean;
}

export interface Signed {
  // By their count, the smallest first.
  receipts: readonly WitnessReceipt[];
  // Those that contradict each other.
  contradictions: readonly (readonly [WitnessReceipt, WitnessReceipt])[];
}

// Hashes of the log's first entries, by how many they are for. No receipt is for that many, but
// one bears them out: it fits only with them.
export type Roots = Map<number, { root: string; at: string }>;

const count = (r: WitnessReceipt): number => Number(r["count"]);

// The count of the last of these receipts that is for no more than `through` entries.
function lastOf(receipts: readonly WitnessReceipt[], through: number): number | undefined {
  for (let i = receipts.length - 1; i >= 0; i--) if (count(receipts[i]!) <= through) return count(receipts[i]!);
  return undefined;
}

// How much a check may still compute: one for each entry that is put into a tree.
export class Work {
  // Whether something wasn't looked at for that reason, or because the check took too long (limit.ts).
  over = false;
  constructor(
    private left = Infinity,
    readonly read = new Counted(), // what was read of all the files so far
  ) {}

  // Takes back all that is counted from here on but for `but`: the files are read once more, because
  // somebody wrote to them.
  mark(): (but: Counts) => void {
    const { left, over } = this;
    const read = { ...this.read };
    return (but) => {
      Object.assign(this, { left, over });
      Object.assign(this.read, read);
      this.read.add(but);
    };
  }

  take(n = 1): boolean {
    if ((this.left -= n) >= 0 && !late()) return true;
    this.over = true;
    return false;
  }
}

// What the receipts say of the entries given when the first of them is number `first`.
export interface Reading {
  first: number;
  entries: number; // the number of the last entry given
  // Whether the last one counts, though it has no line break.
  closed: boolean;
  // Those that the entries fit, up to the first that they don't. One for the entries before
  // `first` shows only that these have the hashes that they were said to have.
  fits: WitnessReceipt[];
  // Its count and its time are all that there is to one of the `Roots`.
  misfit?: WitnessReceipt;
  // The first entry that there is no key for, or that can't be read here.
  noKey?: number;
  stops?: number;
  // Of every receipt that was reached, whether it fits.
  looked: ReadonlyMap<WitnessReceipt, boolean>;
  // Those that say nothing here: another one that contradicts them fits.
  voided: ReadonlySet<WitnessReceipt>;
  // Whether some of the `Roots` fits.
  like: boolean;
}

// Up to which entry the receipts for no more than `through` vouch.
export const upTo = (r: Reading, through = Infinity): number => lastOf(r.fits, through) ?? r.first - 1;
export const contradicted = (r: Reading, through = Infinity): boolean => r.misfit !== undefined && count(r.misfit) <= through;

export function readFrom(g: Given, { first, before }: Pick<FileStart, "first" | "before">, { receipts, contradictions }: Signed, work = new Work(), roots?: Roots): Reading {
  pause(1_000);
  const tree = new PartialTree(first - 1, before);
  const whole = g.hashes.length - (g.open ? 1 : 0);
  const out: Reading = { first, entries: first - 1 + whole, closed: false, fits: [], looked: new Map(), voided: new Set(), like: false };
  const looked = new Map<WitnessReceipt, boolean>();
  const both = new Set(contradictions.flat());
  let borne: WitnessReceipt | undefined;
  let at = 0;
  for (let to = receipts.length; at < to; ) {
    const mid = (at + to) >>> 1;
    if (count(receipts[mid]!) < Math.max(first - 1, 1)) at = mid + 1;
    else to = mid;
  }
  // False when nothing after this place can change what is known.
  const look = (): boolean => {
    let go = true;
    let root: string | undefined;
    for (; at < receipts.length && count(receipts[at]!) === tree.size; at++) {
      const r = receipts[at]!;
      const ok = r["last_entry_hash"] === (root ??= tagged(tree.root()));
      looked.set(r, ok);
      if (!ok && !both.has(r)) go = false;
    }
    const known = tree.size >= first ? roots?.get(tree.size) : undefined;
    if (known !== undefined && go) {
      if (known.root === (root ?? tagged(tree.root()))) out.like = true;
      else {
        borne = { count: String(tree.size), received_at: known.at };
        go = false;
      }
    }
    return go && at < receipts.length;
  };
  const stop = g.stops(first);
  if (look()) {
    const leaves = g.leaves(first);
    let i = 0;
    for (const salt of g.salts.walk(first, first - 1 + g.hashes.length)) {
      const n = first + i;
      const known = leaves.get(n);
      const last = i === whole;
      if (n === stop || (last && count(receipts[at]!) !== n && roots?.has(n) !== true)) break;
      if (salt === null && known === undefined) {
        out.noKey = n;
        break;
      }
      if (!work.take()) break;
      tree.add(known?.leaf ?? sealedLeaf(salt!, g.hashes.at(i)));
      i++;
      if (last) {
        out.closed = receipts.some((r) => count(r) === n && r["last_entry_hash"] === tagged(tree.root()));
        if (!out.closed) {
          if (roots?.get(n)?.root === tagged(tree.root())) out.like = true;
          break;
        }
        out.entries = n;
      }
      if (!look()) break;
    }
  }
  if (stop !== undefined && stop <= out.entries) out.stops = stop;
  out.looked = looked;
  // Of two that contradict each other, the one that these entries don't fit says nothing against
  // them when they fit the other.
  out.voided = new Set(contradictions.flatMap(([a, b]) => (looked.get(a) === true && looked.get(b) !== true ? [b] : looked.get(b) === true && looked.get(a) !== true ? [a] : [])));
  for (const [r, ok] of looked) {
    if (out.voided.has(r)) continue;
    if (!ok) return { ...out, misfit: r };
    out.fits.push(r);
  }
  return borne === undefined ? out : { ...out, misfit: borne };
}

export interface Place {
  // What the answer is about.
  at: Reading;
  // Wherever the entries can begin, a receipt contradicts them.
  changed: boolean;
  // What the receipts say when they begin with entry 1, when nothing certain shows that they don't.
  doubt?: Reading;
  // Where the proof file says that they begin, when nothing shows where they do.
  told?: Reading;
  // Whether something shows that they begin as the log does.
  likeTheLog: boolean;
  // A receipt behind the end that was asked for contradicts them here, and none does somewhere else,
  // or older files are missing: so they may not hold what the log has up to its last receipt.
  elsewhere?: true;
}

// What is known of where they begin. `at`: they begin there. Otherwise they come after a file
// that couldn't be read, and something has to show where they belong; `fromOne`: they can still be
// the log's first.
export type Apart = { at: Start } | { fromOne: boolean };
export type Start = Pick<FileStart, "first" | "before">;
const ONE: Start = { first: 1, before: [] };

// Where the entries given begin (spec section 9). They can begin with entry 1, or where a line of
// the proof file says that a file with this first entry does. Such a line is nobody's word that
// counts: only receipts choose. Each place is contradicted by one, or fits some, or can't be
// compared. An error of the owner's, or a line put there, can only make the answer worse. Null
// when nothing shows where entries after a gap belong.
export function place(g: Given, starts: readonly FileStart[], signed: Signed, through = Infinity, work = new Work(), apart?: Apart): Place | null {
  const { receipts } = signed;
  if (apart !== undefined && "at" in apart) {
    const at = readFrom(g, apart.at, signed, work);
    return { at, changed: contradicted(at, through), likeTheLog: at.first === 1 };
  }
  const top = lastOf(receipts, through) ?? 0;
  const kept = (r: Reading): number => upTo(r, through) - r.first + 1;
  let one = apart?.fromOne === false ? undefined : readFrom(g, ONE, signed, work);
  const files = 1 + g.seams.filter((x, i) => (g.seams[i + 1] ?? g.hashes.length) > x).length;
  // No more files can begin at such a place than the proof file knows of from there on.
  const lastFor = [...starts].map((s) => s.first).sort((a, b) => b - a)[files - 1] ?? 0;
  if (one !== undefined && !contradicted(one, through) && upTo(one, through) === top) {
    const elsewhere = one.misfit !== undefined && starts.some((s) => s.first > 1 && s.first <= lastFor && work.take(10) && begins(g, s) !== false && readFrom(g, s, signed, work).misfit === undefined);
    return { at: one, changed: false, likeTheLog: true, ...(elsewhere ? { elsewhere } : {}) };
  }

  const roots: Roots = new Map();
  const byCount = new Map(receipts.map((r) => [count(r), r]));
  const bears = (s: FileStart, whole: string, by: WitnessReceipt): void => {
    const half = largest(s.first - 1);
    for (const [n, root] of [[half, tagged(s.before[0]!)], [s.first - 1, whole]] as const) if (!byCount.has(n) && !roots.has(n)) roots.set(n, { root, at: by["received_at"]! });
  };
  const rest: Reading[] = [];
  const tried = new Set<string>();
  for (const s of starts) {
    if (s.first < 2) continue;
    if (!work.take(10)) break;
    const whole = tagged(new PartialTree(s.first - 1, s.before).root());
    const by = byCount.get(s.first - 1);
    if (by?.["last_entry_hash"] === whole) bears(s, whole, by);
    if (g.hashes.length === 0) continue;
    const is = begins(g, s);
    // Without a key for its first entry nobody can tell where a file belongs.
    if (is === false || (is === undefined && s.first > lastFor)) continue;
    const key = [s.first, whole, ...s.before.map((b) => b.toString("latin1"))].join();
    if (tried.has(key)) continue;
    tried.add(key);
    const r = readFrom(g, s, signed, work);
    if (r.fits.length > 0) bears(s, whole, r.fits.at(-1)!);
    rest.push(r);
  }
  // When all that fits at a place are erased entries, which look alike everywhere, nothing speaks for it.
  const empty = (r: Reading): boolean => {
    const leaves = g.leaves(r.first);
    for (let n = r.first, to = upTo(r, through); n <= to; n++) {
      pause();
      if (leaves.get(n) === undefined) return false;
    }
    return true;
  };
  if (g.whole === true && rest.every(empty)) rest.length = 0;
  if (one !== undefined && rest.length > 0 && roots.size > 0) one = readFrom(g, ONE, signed, work, roots);
  const likeTheLog = one !== undefined && (one.fits.length > 0 || one.like);
  const all = [...rest, ...(one === undefined ? [] : [one])];
  const alive = all.filter((r) => !contradicted(r, through));
  const shown = rest.filter((r) => r.fits.length > 0);
  const base = { likeTheLog };

  if (alive.length === 0) {
    if (all.length === 0 || (apart !== undefined && (likeTheLog || shown.length === 0))) return null;
    // Told of the place that explains most.
    const best = shown.filter((r) => one === undefined || (kept(r) > kept(one) || (kept(one) <= 0 && !likeTheLog)) && unreached(g, r) === undefined).sort((a, b) => kept(b) - kept(a))[0];
    return { ...base, at: best ?? one ?? shown[0] ?? rest[0]!, changed: true };
  }
  const reached = (r: Reading): boolean => upTo(r, through) === top;
  // One that a receipt contradicts behind `through` comes last: files that begin alike fit there, too, for a while.
  const later = (r: Reading): number => Number(r.misfit !== undefined);
  const other = alive.some((r) => later(r) === 0);
  const fit = alive.filter((r) => (kept(r) > 0 || (reached(r) && r.fits.length > 0)) && !(other && later(r) === 1 && empty(r))).sort((a, b) => later(a) - later(b) || Number(reached(b)) - Number(reached(a)) || (reached(a) ? 0 : kept(b) - kept(a)) || a.first - b.first)[0];
  // A receipt for what came right before them shows where they belong.
  if (fit === undefined && apart !== undefined && shown.length === 0) return null;
  const living = new Set(alive);
  const at = fit ?? (one !== undefined && living.has(one) && (apart === undefined || !shown.some((r) => living.has(r))) ? one : likeliest(alive)!);
  if (at === one || one === undefined) {
    const told = kept(at) > 0 ? undefined : (likeliest(rest.filter((r) => living.has(r))) ?? shown[0]);
    return { ...base, at, changed: false, ...(told === undefined ? {} : { told }) };
  }
  // Older files are missing, so a newer one may be, too.
  const elsewhere = at.misfit !== undefined;
  // The files could be all that there are, with a change in them that looks like this.
  const unread = !contradicted(one) && (one.noKey !== undefined || one.stops !== undefined);
  return { ...base, at, changed: false, ...(elsewhere ? { elsewhere } : {}), ...(likeTheLog || unread || kept(at) <= 0 ? { doubt: one } : {}) };
}

const likeliest = (some: readonly Reading[]): Reading | undefined => [...some].sort((a, b) => b.fits.length - a.fits.length || a.first - b.first)[0];

// With which number the first of the files begins that no receipt reaches.
export function unreached({ hashes, seams }: Pick<Given, "hashes" | "seams">, r: Reading): number | undefined {
  const reached = Math.max(r.first - 1, ...[...r.looked.keys()].slice(-1).map(count));
  return seams.map((s) => r.first + s).find((n, i) => (seams[i + 1] ?? hashes.length) > seams[i]! && n > reached);
}

const largest = (n: number): number => {
  let k = 1;
  while (k * 2 <= n) k *= 2;
  return k;
};

// Whether the first entry given is the one that such a line names. Undefined without a key.
export function begins(g: Pick<Given, "salts" | "hashes" | "opening">, { first, firstLeaf }: FileStart, salt = g.salts.salt(first)): boolean | undefined {
  if (salt !== null && sealedLeaf(salt, g.hashes.at(0)).equals(firstLeaf)) return true;
  const known = g.opening(first);
  return known === undefined && salt === null ? undefined : known?.equals(firstLeaf) === true;
}

// Where in the log each of these files belongs, when some are missing or were named in another
// order: at entry 1, or at a start that the proof file notes and that its first entry fits. No
// receipt speaks against any of them there, and none runs into the next one. Undefined when there
// is no such way. `full`: it ends right where the next one begins, given or not.
export function lay(files: readonly Given[], starts: readonly FileStart[], signed: Signed, through: number, work: Work, eachAtOne = false): { at: Start; full: boolean }[] | undefined {
  const at = [...new Map([ONE, ...starts].map((s) => [s.first, s])).values()].sort((a, b) => a.first - b.first) as (Start | FileStart)[];
  // The salt of each one's first entry, which takes ten times what comparing it with a file does.
  const saltOf = new Map<Start, Buffer | null>();
  const fits = (g: Given, s: FileStart): boolean => {
    if (!saltOf.has(s)) saltOf.set(s, work.take(10) ? g.salts.salt(s.first) : null);
    return begins(g, s, saltOf.get(s)) !== false;
  };
  const roomAt = (i: number): number => (at[i + 1]?.first ?? Infinity) - at[i]!.first;
  // First those where a receipt fits all of it, or where it leads to what is noted for the next file; last
  // those where it doesn't.
  type Ranks = [good: number[], full: number[], short: number[], odd: number[]];
  const placesOf = (g: Given, from: number, to = at.length): Ranks => {
    const [good, full, short, odd]: Ranks = [[], [], [], []];
    at.slice(0, to).forEach((s, i) => {
      pause();
      if (i < from) return;
      const next = at[i + 1];
      const room = roomAt(i);
      if (g.hashes.length > room || !work.take() || ("firstLeaf" in s && s.first > 1 && !fits(g, s))) return;
      const noted: Roots = new Map(next === undefined || g.hashes.length < room ? [] : [[next.first - 1, { root: tagged(new PartialTree(next.first - 1, next.before).root()), at: "" }]]);
      const here = noted.size === 0 ? g : { ...g, open: false };
      const r = readFrom(here, s, signed, work, noted);
      if (s.first === 1 && g.oldest === false && r.fits.length === 0 && !r.like) return;
      if (!contradicted(r, through)) (s.first <= (g.after ?? 0) ? odd : r.like || upTo(r, through) === s.first - 1 + g.hashes.length ? good : noted.size > 0 ? full : short).push(i);
      else if (noted.size > 0 && !contradicted(readFrom(here, s, signed, work), through)) odd.push(i);
    });
    return [good, full, short, odd];
  };
  // Nothing notes how entry 1 looks. So it is tried only for a file that fits nowhere else as it
  // should, and for the others when they don't go together so, or with `eachAtOne`.
  const can: number[][] = [];
  const open = new Set<number>();
  const sure = new Set<number>();
  for (const [f, g] of files.entries()) {
    const ranks = placesOf(g, 1);
    if (ranks[0].length > 0 && !eachAtOne) open.add(f);
    else placesOf(g, 0, 1).forEach((some, k) => ranks[k]!.unshift(...some));
    if (ranks[0].length > 0) sure.add(f);
    const mine = ranks.flat();
    if (mine.length === 0) return undefined;
    can.push(mine);
  }
  // Each to a start of its own.
  const taken = new Map<number, number>();
  const seat = (file: number): boolean => {
    const seats = new Map([...taken].map(([i, f]) => [f, i]));
    const wants = new Map<number, number>(); // which file got to this start first
    const some = [file];
    for (const f of some) {
      for (const i of can[f]!) {
        pause();
        if (wants.has(i)) continue;
        wants.set(i, f);
        const other = taken.get(i);
        if (other !== undefined) {
          some.push(other);
          continue;
        }
        // It is free. Whoever wanted it gives up its own start to the one that wanted that.
        for (let at: number | undefined = i; at !== undefined; ) {
          const by = wants.get(at)!;
          taken.set(at, by);
          at = seats.get(by);
        }
        return true;
      }
    }
    return false;
  };
  // Those with a place that is surely theirs choose first.
  for (const f of [...files.keys()].sort((a, b) => Number(sure.has(b)) - Number(sure.has(a)))) {
    if (seat(f)) continue;
    if (taken.has(0) || open.size === 0) return undefined;
    for (const o of open) can[o]!.push(...placesOf(files[o]!, 0, 1).flat());
    open.clear();
    if (!seat(f)) return undefined;
  }
  const out: { at: Start; full: boolean }[] = [];
  for (const [i, f] of taken) out[f] = { at: at[i]!, full: files[f]!.hashes.length === roomAt(i) };
  return out;
}
