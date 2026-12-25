import { relative } from "node:path";
import { Counted, MAX_ENTRIES, TooMuch, later, rotatedFiles, someOf, surelyOurs, type Entries, type Rotated } from "./files.js";
import { pause } from "./limit.js";
import { byAge } from "./rotation.js";
import { TooLong, hasState, loadIdentity, readPlace, realPath, startsOf, stateDirFor, type Identity } from "./state.js";
import { keptContents, keptEntries } from "./store.js";
import { HASH, HashList } from "./tree.js";

// The files beside a log can be anybody's, and as large as they like. So each is read a piece at a time,
// no further than it takes to tell which one it is, and nothing of it is kept.

export interface OlderPart {
  path: string;
  late: boolean; // lines were added to it when the entries after it were on record already
}
export interface OlderFiles {
  parts: OlderPart[]; // oldest first
  missing: number; // files on record that aren't there
  others: string[]; // files that could be the log's by their names, and nothing here says so
}
interface Reading {
  limits: boolean;
  all: Counted;
}

// Entries from+1 to `to` on record: those of one file, or the first of them.
interface Part {
  from: number;
  to: number;
}

class OnRecord {
  readonly kept: number;
  private readonly firsts = new Map<number, HashList>();

  constructor(
    private readonly dir: string,
    private readonly erased: Identity["erased"],
    private readonly how: Reading,
  ) {
    this.kept = keptEntries(dir);
  }

  // Which of these parts a file begins with, and whether it says more than that.
  async beginOf(path: string, parts: readonly Part[]): Promise<Map<Part, boolean>> {
    const ends = new Map<number, number>();
    for (const { from, to } of parts) if (to > from && to <= this.kept) ends.set(from, Math.max(to, ends.get(from) ?? 0));
    const same = new Map<number, number>(); // how many entries it has as they are on record from there on
    let n = 0;
    try {
      for await (const e of someOf(path, this.how.limits, this.how.all)) {
        for (const [from, to] of ends) {
          pause(8);
          const m = n === 0 && this.erased.size === 0 && !e.has(0, this.first(from).at(0)) ? 0 : e.kept(from + n + 1, this.erased).sameUpTo(keptContents(this.dir, from + n, Math.min(to, from + n + e.length)));
          same.set(from, n + m);
          if (m < e.length) ends.delete(from);
        }
        n += e.length;
        if (ends.size === 0) break;
      }
    } catch (e) {
      if (e instanceof TooMuch || e instanceof TooLong) throw e;
      return new Map(); // packed in another way, or not ours to read
    }
    return new Map(parts.filter(({ from, to }) => to > from && (same.get(from) ?? 0) >= to - from).map((p) => [p, n > p.to - p.from]));
  }

  // How many entries these have at their beginning as this part does.
  sameIn(e: Entries, { from, to }: Part): number {
    pause(8);
    if (e.length === 0 || (this.erased.size === 0 && !e.has(0, this.first(from).at(0)))) return 0;
    return e.kept(from + 1, this.erased).sameUpTo(keptContents(this.dir, from, Math.min(to, from + e.length)));
  }

  private first(from: number): HashList {
    let l = this.firsts.get(from);
    if (l === undefined) this.firsts.set(from, (l = keptContents(this.dir, from, from + 1)));
    return l;
  }
}

// The log's older files, as far as their names and contents still tell: one in which something was changed
// since is still that file.
export async function olderParts(path: string, how: Reading = { limits: false, all: new Counted() }): Promise<OlderFiles> {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return { parts: [], missing: 0, others: [] };
  const id = loadIdentity(dir);
  const place = readPlace(dir, id);
  const { start, file } = place;
  const on = new OnRecord(dir, id.erased, how);
  const starts = startsOf(place);
  const ids = place.read.filter((r) => r.to > r.from).map((r) => r.id);
  const parts: Part[] = starts.map((from, i) => ({ from, to: Math.max(from, starts[i + 1] ?? start) }));
  // Rotated since the last receipt: what is on record of the newest file is in an older one now.
  const newest: Part = { from: start, to: on.kept };
  const all: { f: Rotated; begins: Map<Part, boolean> }[] = [];
  for (const f of beside(path)) {
    // With more than a check reads, nothing says which file that is.
    const begins = await on.beginOf(f.path, [...parts, newest]).catch((e: unknown) => {
      if (e instanceof TooMuch) return new Map<Part, boolean>();
      throw e;
    });
    all.push({ f, begins });
  }
  const out = new Map<number, { f: Rotated; late: boolean }>();
  const take = (i: number, at: number, late = false): void => void out.set(i, { f: all.splice(at, 1)[0]!.f, late });
  if (newest.to > newest.from && (await on.beginOf(path, [{ from: start, to: start + 1 }])).size === 0) {
    const moved = only(all.filter((x) => x.begins.has(newest)), file);
    if (moved !== undefined) take(parts.length, all.indexOf(moved));
  }
  // From the newest on, each file once: two can say the same.
  for (const [i, part] of [...parts.entries()].reverse()) {
    pause(8);
    const more = all.map((x) => x.begins.get(part));
    const own = all.findIndex((x, k) => x.f.id === ids[i] && more[k] !== undefined);
    const at = own >= 0 ? own : more.includes(false) ? more.lastIndexOf(false) : more.reduce((last, m, k) => (m === true && all[k]!.f.id !== file ? k : last), -1);
    if (at >= 0) take(i, at, more[at]!);
  }
  const lost = [...parts.entries()].filter(([i, p]) => !out.has(i) && p.to > p.from && p.to <= on.kept);
  if (lost.length > 0 && all.length > 0) {
    const alike = await timesOf(all.map((x) => x.f.path), how);
    for (const [i, part] of lost) {
      const half = (part.to - part.from) / 2;
      if (!alike.some((a) => a.length >= half)) continue;
      const some = shared(alike, dir, part);
      const most = some.reduce((a, b) => Math.max(a, b), 0);
      if (most < half) continue;
      const at = some.indexOf(most);
      alike.splice(at, 1);
      take(i, at);
    }
  }
  const found = [...out].sort(([a], [b]) => a - b).map(([, x]) => x);
  const missing = parts.filter((p, i) => p.to > p.from && !out.has(i)).length;
  // Those that came after the last one on record.
  const last = out.get(newest.to > newest.from ? parts.length : parts.length - 1)?.f;
  const hows = new Set(found.map((x) => x.f.name.how));
  const apart = new Set(place.read.filter((r) => r.apart === true).map((r) => r.id));
  const others: string[] = [];
  for (const { f } of all) {
    if (apart.has(f.id) || !(surelyOurs(f) || hows.has(f.name.how))) continue;
    if (last !== undefined && later(f, last)) found.push({ f, late: false });
    else others.push(f.path);
  }
  const here = (p: string): string => relative(process.cwd(), p);
  return { parts: found.map((x) => ({ path: here(x.f.path), late: x.late })), missing, others: others.map(here) };
}

export const olderFiles = async (path: string, how?: Reading): Promise<string[]> => (await olderParts(path, how)).parts.map((p) => p.path);

// Files that rotation could have made of the log, oldest first. Of one and its packed copy the one that
// isn't packed.
function beside(log: string): Rotated[] {
  const all = rotatedFiles(log).sort(byAge);
  const paths = new Set(all.map((f) => f.path));
  return all.filter((f) => !(f.path.endsWith(".gz") && paths.has(f.path.slice(0, -3))));
}

// Of files that say the same, the one that was read last.
const only = <T extends { f: Rotated }>(some: readonly T[], file: string | null): T | undefined => (some.length === 1 ? some[0] : some.find((x) => x.f.id === file));

// How often each of these files says what. By the first six bytes of the hashes: enough to tell which file
// it was, and quick. Not for more entries than a check reads.
async function timesOf(paths: readonly string[], how: Reading): Promise<Times[]> {
  const out: Times[] = [];
  let n = 0;
  for (const path of paths) {
    const times = new Map<number, number>();
    const before = n;
    try {
      for await (const { bytes, length } of n > MAX_ENTRIES ? [] : someOf(path, how.limits, how.all)) {
        if ((n += length) > MAX_ENTRIES) break;
        for (let i = 0; i < bytes.length; i += HASH) {
          pause();
          const h = bytes.readUIntBE(i, 6);
          times.set(h, (times.get(h) ?? 0) + 1);
        }
      }
    } catch (e) {
      if (e instanceof TooLong) throw e;
    }
    out.push({ times, length: n - before });
  }
  return out;
}
interface Times {
  times: Map<number, number>;
  length: number;
}

// How many entries of each file are among those of this part.
function shared(files: readonly Times[], dir: string, { from, to }: Part): number[] {
  const out = files.map(() => 0);
  const met = new Set<number>();
  for (let at = from; at < to; at += STEP) {
    const { bytes } = keptContents(dir, at, Math.min(to, at + STEP));
    for (let i = 0; i < bytes.length; i += HASH) {
      pause();
      const h = bytes.readUIntBE(i, 6);
      if (met.has(h)) continue;
      files.forEach(({ times }, k) => {
        const n = times.get(h);
        if (n === undefined) return;
        out[k]! += n;
        met.add(h);
      });
    }
  }
  return out;
}
const STEP = 1 << 16;

// What the folder beside a log knows of files that aren't among those given: some that are on record, and lie
// beside the log. When the newest one on record is among them, the log was rotated since and nobody noted it
// yet. Then `rest` has the entries after the first `from` on record, up to the first one of the files given
// when these come after that file.
export interface Missing {
  from: number;
  rest?: HashList;
}
export async function missingOf(log: string, given: readonly { path: string; hashes: Entries }[], how: Reading): Promise<Missing | undefined> {
  const dir = stateDirFor(log);
  const id = loadIdentity(dir);
  const place = readPlace(dir, id);
  const on = new OnRecord(dir, id.erased, how);
  const parts = place.read.filter((r) => r.to > r.from && r.to <= on.kept).map(({ from, to, id: is }) => ({ from, to, is: is as string | null }));
  if (on.kept > place.start) parts.push({ from: place.start, to: on.kept, is: place.file });
  const newest = parts.at(-1);
  if (newest === undefined) return undefined;
  // From the newest on, each of those given counts for one: two can begin alike.
  const free = new Set(given.map((g) => g.hashes));
  const away = [...parts].reverse().filter((p) => {
    const those = [...free].filter((h) => on.sameIn(h, p) === p.to - p.from);
    const is = those.find((h) => h.length === p.to - p.from) ?? those[0];
    return is === undefined || !free.delete(is);
  });
  if (away.length === 0) return undefined;
  const named = new Set(given.map((g) => realPath(g.path)));
  const others = beside(log).filter((f) => !named.has(realPath(f.path)));
  const those: { f: Rotated }[] = [];
  let some = false;
  for (const f of others) {
    const begins = await on.beginOf(f.path, away);
    some ||= begins.size > 0;
    if (begins.has(newest)) those.push({ f });
  }
  if (!some) return undefined;
  const { from } = newest;
  const moved = only(those, newest.is)?.f;
  const [{ path, hashes }] = given as [(typeof given)[number]];
  const first = realPath(path);
  const next = rotatedFiles(log).find((f) => realPath(f.path) === first);
  // One that begins like the newest one on record can be that one, with something changed in it.
  if (moved === undefined || hashes.length === 0 || given.some((g) => on.sameIn(g.hashes, newest) > 0) || (next === undefined ? first !== realPath(log) : !later(next, moved))) return { from };
  const between = others.filter((f) => later(f, moved) && (next === undefined || later(next, f)));
  const rest = new HashList();
  for (const f of [moved, ...between]) for await (const e of someOf(f.path, how.limits, how.all)) rest.push(e.kept(from + rest.length + 1, id.erased).bytes);
  rest.push(hashes.at(0));
  return { from, rest };
}
