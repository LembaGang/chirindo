// Which of the files beside a log are parts of it that aren't on record yet, after a time in
// which nothing watched it. A file is taken in, or left out as on record, only when that is
// certain. Every way in which the files there can go on from the record is a `Reading`; when
// more than one is left, whoever runs the log has to say which.

import { dirname } from "node:path";
import { Entries, entriesOf, later, startsWith, surelyOurs, type Rotated } from "./files.js";
import type { ReadFile } from "./state.js";
import { atOnce, type Work } from "./store.js";
import { HashList } from "./tree.js";

// The entries on record, and where the files that held them began.
export interface OnRecord {
  size: number;
  start: number; // entries before the current file
  read: readonly ReadFile[]; // the files that were read to their end before it, oldest first
  here: boolean; // not a copy made elsewhere
  written: bigint | undefined; // when the current file was written last, before it was read
  alone: boolean; // and no older file at that same time
  contents(from: number, to: number): HashList;
  // A file's entries, of which the first is entry `first`; throws when they hold what this version can't read.
  canRead(e: Entries, first: number): HashList;
}

export interface Reading {
  // Files to take in, oldest first; the first goes on from the entries read last. None: the
  // file at the log's path does.
  fresh: Rotated[];
  // Files that are on record, oldest first.
  known: Rotated[];
  missing: number; // files on record that aren't there
  extra: number; // files there that are neither
  byId: boolean; // the first fresh one is known to be the file read last, whatever it says
}

interface Candidate {
  byId: boolean;
  turned: boolean; // the highest number is the newest file's
  against: boolean; // the files' times
  fresh: Rotated[];
  before: readonly Rotated[]; // the older files named like it
  others: readonly (readonly Rotated[])[]; // and those named in another way
}

// Not where a file system doesn't say when a file was made: its number may have been another's.
const isOwn = (f: Rotated, r: ReadFile): boolean => f.id === r.id && !f.id.endsWith(".0");

export const byAge = (a: Rotated, b: Rotated): number => (later(a, b) ? 1 : later(b, a) ? -1 : 0);

// The latest that a file can have been written, by its time: some packers and disks keep that
// to the millisecond, the second or two, and Node sets it a little beside that.
const US = 1_000n;
const near = (t: bigint, unit: bigint): boolean => (t + US) % unit <= 2n * US;
const latest = ({ mtime: t }: Rotated): bigint => t + US + (near(t, 1_000_000n * US) ? 2_000_000n * US : near(t, 1_000n * US) ? 1_000n * US : 0n);
const abs = (t: bigint): bigint => (t < 0n ? -t : t);
// The earliest: Node rounds to the nearest millisecond.
const earliest = ({ mtime: t }: Rotated): bigint => t - US - (near(t, 1_000n * US) ? 500n * US : 0n);

// Whether a file's time can say when its last line was written: a packer that doesn't keep
// that leaves the time at which it packed.
const timeKept = (f: Rotated): boolean => !f.path.endsWith(".gz") || f.id.endsWith(".0") || (near(f.mtime, 1_000n * US) ? earliest(f) : f.mtime) < BigInt(f.id.split(".")[1]!);

// Packed within a tick of the disk's clock after its last line: then it has one time for both.
const inATick = (f: Rotated): boolean => f.id.endsWith(`.${f.mtime}`);

// Whether that is the very time at which a file was written last, as gzip keeps it.
const isAt = (f: Rotated, t: bigint): boolean => !near(f.mtime, 1_000n * US) && abs(f.mtime - t) <= US;

// Whether the first is the newer one by its name and by its time.
export const wrongWay = (a: Rotated, b: Rotated): boolean => later(a, b) && a.mtime > latest(b);

const each = (l: HashList, to: (h: string) => void): void => {
  for (let i = 0; i < l.length; i++) to(l.at(i).toString("latin1"));
};

export class Beside {
  private readonly read = new Map<string, Entries | null>();
  private readonly parts: ReadFile[];
  private readonly current: HashList;
  readonly files: readonly Rotated[];
  // Packed files beside the ones that they were made from, as `gzip -k` leaves them, or a
  // packer that is still at work. The plain one stands for both, whatever their times: the
  // file that was read last is known by its number.
  private readonly twins = new Map<string, string>();
  private seenAt = 0n; // when the record was written last
  private readonly placed = new Map<string, ReadFile | null>();
  private heldParts: Set<ReadFile> | undefined;

  constructor(
    private readonly on: OnRecord,
    files: readonly Rotated[],
  ) {
    this.parts = on.read.filter((r) => r.to > r.from);
    this.current = on.contents(on.start, on.size);
    this.files = files;
    for (const f of files) {
      const plain = f.path.endsWith(".gz") ? files.find((g) => g.path === f.path.slice(0, -3)) : undefined;
      if (plain !== undefined && (this.entries(f) === null || this.entries(plain)?.sameUpTo(this.entries(f)!) === this.entries(f)!.length)) this.twins.set(f.path, plain.path);
    }
    this.files = files.filter((f) => !this.twins.has(f.path));
  }

  // The entries of a file that goes on from the older ones.
  private asNext(e: Entries): HashList {
    return this.on.canRead(e, this.on.start + 1);
  }

  // What is on record of this very file. It is known by its ID, or, packed or copied since, by its time and
  // by what it says: how it is named now, and how often the log says that, then doesn't matter.
  recordOf({ path }: Pick<Rotated, "path">): ReadFile | null {
    let is = this.placed.get(path);
    if (is !== undefined) return is;
    const f = this.files.find((g) => g.path === path);
    is = f === undefined ? null : ([...this.on.read].reverse().find((r) => isOwn(f, r) && this.beginsLike(f, r)) ?? this.byTime(f));
    this.placed.set(path, is);
    return is;
  }

  // Not one that has an ID, since that would be on record, nor by a time that a packer cut, or that the file
  // read last has too: two files that say the same can share that.
  private byTime(f: Rotated): ReadFile | null {
    const fits = (g: Rotated, r: ReadFile): boolean => isAt(g, BigInt(r.time)) && this.beginsLike(g, r);
    const own = this.parts.filter((r) => fits(f, r) && !this.files.some((g) => isOwn(g, r)));
    if (own.length === 0 || (this.on.written !== undefined && isAt(f, this.on.written)) || (this.on.here && !f.path.endsWith(".gz") && !f.id.endsWith(".0"))) return null;
    const alike = this.files.filter((g) => !this.on.read.some((r) => isOwn(g, r)) && own.some((r) => fits(g, r))).sort(byAge);
    return alike.length > own.length ? null : own[own.length - alike.length + alike.indexOf(f)]!;
  }

  private beginsLike(f: Pick<Rotated, "path">, { from, to }: ReadFile): boolean {
    const e = this.entries(f);
    return e !== null && e.length >= to - from && this.on.canRead(e, from + 1).sameUpTo(this.on.contents(from, to)) === to - from;
  }

  // Whether the file that a part was read from is there.
  private isHeld(i: number): boolean {
    this.heldParts ??= new Set(this.files.flatMap((f) => this.recordOf(f) ?? []));
    return this.heldParts.has(this.parts[i]!);
  }

  // The file that stands for this one.
  plain(path: string): string {
    return this.twins.get(path) ?? path;
  }

  // A file's entries, or null when it can't be read.
  entries(f: Pick<Rotated, "path">): Entries | null {
    if (!this.read.has(f.path)) {
      let e: Entries | null = null;
      try {
        e = atOnce(entriesOf(f.path, true)).hashes;
      } catch {
        /* packed in another way, or not ours to read */
      }
      this.read.set(f.path, e);
    }
    return this.read.get(f.path)!;
  }

  private empty(f: Pick<Rotated, "path">): boolean {
    return this.entries(f)?.length === 0;
  }

  isPart(f: Pick<Rotated, "path">, i: number): boolean {
    const e = this.entries(f);
    const { from, to } = this.parts[i]!;
    return e?.length === to - from && this.beginsLike(f, this.parts[i]!);
  }

  // Whether a file can be the one that was read last.
  begins(f: Pick<Rotated, "path">): boolean {
    if (this.current.length === 0) return !this.empty(f);
    return atOnce(startsWith(f.path, this.current, (e) => this.asNext(e))) !== null;
  }

  // Whether it is a part on record to which lines were added after it was read. Not when that
  // part is there as it was: then this file only begins like it.
  private isLate(f: Pick<Rotated, "path">, i: number): boolean {
    return this.beginsLike(f, this.parts[i]!) && !this.isPart(f, i) && !this.files.some((g) => g.path !== f.path && this.isPart(g, i));
  }

  // The newest part before number `end` that this file can be; -1 for none.
  private partOf(f: Pick<Rotated, "path">, end = this.parts.length): number {
    const own = this.recordOf(f);
    let i = end - 1;
    while (i >= 0 && (own !== null ? this.parts[i] !== own : this.isHeld(i) || (!this.isPart(f, i) && !this.isLate(f, i)))) i--;
    return i;
  }

  // Finds these files, oldest first, among the parts on record before number `end`. `odd`: one
  // that isn't there is newer than one that is.
  private find(files: readonly Rotated[], end: number): { known: Rotated[]; end: number; extra: number; odd: boolean } {
    const known: Rotated[] = [];
    let extra = 0;
    let odd = false;
    for (const f of [...files].reverse()) {
      if (this.empty(f)) continue;
      const i = this.entries(f) === null ? end - 1 : this.partOf(f, end);
      if (i < 0) {
        extra++;
        continue;
      }
      odd ||= extra > 0;
      if (this.isLate(f, i)) extra++;
      known.unshift(f);
      end = i;
    }
    return { known, end, extra, odd };
  }

  private readingOf({ fresh, before, others, byId, turned, against }: Candidate): Reading & { odd: boolean; turned: boolean; against: boolean } {
    const own = this.find(before, this.parts.length);
    const known = [...own.known];
    let { end } = own;
    for (const o of others) {
      const more = this.find(o, end);
      known.unshift(...more.known);
      if (more.known.length > 0) end = more.end;
    }
    return { fresh, known, missing: this.parts.length - known.length, extra: own.extra, odd: own.odd, byId, turned, against };
  }

  // Files whose names were made in the same way, in one folder, oldest first. Of two with one
  // number or date that say the same, one: `read`, the file that was read last, if it is one.
  private families(read: Rotated | undefined): Rotated[][] {
    const out = new Map<string, Rotated[]>();
    for (const f of this.files) {
      const key = `${dirname(f.path)}\n${f.name.how}`;
      const all = out.get(key) ?? [];
      const twin = all.find((g) => g.name.number === f.name.number && g.name.date === f.name.date);
      if (twin === undefined || !this.alike([twin], [f])) all.push(f);
      else if (f === read) all[all.indexOf(twin)] = f;
      out.set(key, all);
    }
    // Two names that were made in different ways don't say which file is older.
    return [...out.values()].map((l) => l.sort(byAge)).sort((a, b) => Number(surelyOurs(b[0]!)) - Number(surelyOurs(a[0]!)));
  }

  private alike(a: readonly Rotated[], b: readonly Rotated[]): boolean {
    return a.length === b.length && a.every((f, i) => f.path === b[i]!.path || this.same(f, b[i]!));
  }

  private same(f: Rotated, g: Rotated): boolean {
    const [a, b] = [this.entries(f), this.entries(g)];
    return a !== null && b !== null && a.length === b.length && a.bytes.equals(b.bytes);
  }

  // Whether all that a file says is on record. One that says more than an older file did can be a
  // new one that begins alike.
  private isKnown(f: Rotated): boolean {
    return this.onRecordAs(f.path)?.late === false;
  }

  // The same, in a log in which what it says stands nowhere else.
  private isSurelyKnown(f: Rotated): boolean {
    return this.isKnown(f) && !this.repeats(this.entries(f)!, new HashList(), [f]);
  }

  // Whether a file isn't on record, or more files say this than there are on record.
  isNew(f: Rotated): boolean {
    if (this.entries(f) === null || this.recordOf(f) !== null) return false;
    return !this.isKnown(f) || this.files.filter((g) => this.alike([f], [g])).length > this.parts.filter((_, i) => this.isPart(f, i)).length;
  }

  // Whether a file isn't on record though it was written since the record was, or can't be read.
  missed(f: Rotated): boolean {
    return this.wasSince(f) && (this.entries(f) === null || this.isNew(f));
  }

  // The file into which the one that was read last was packed, written last at `at`.
  packedAt(at: bigint): Rotated | undefined {
    return this.files.find((f) => f.path.endsWith(".gz") && isAt(f, at) && this.entries(f) !== null && this.asNext(this.entries(f)!).bytes.equals(this.current.bytes));
  }

  // The file that was read last, made at `born` (0 when that isn't known) and written last at `at`: `last`,
  // or what it was packed into. And whether another file came after it, by its name, or by its time where
  // the names run the other way. Its program can have written to it long after the next one was made.
  since(last: Rotated | undefined, at: bigint, born: bigint): { read: Rotated | undefined; missed: boolean } {
    // By its name also when the clock was set back in between. A number may count the other way, and
    // then a later one is an older file, on record.
    const named = (f: Rotated): boolean => last !== undefined && f.name.how === last.name.how && dirname(f.path) === dirname(last.path) && later(f, last) && (f.name.number < 0 || this.isNew(f));
    const fresh = this.files.filter((f) => f === last || ((latest(f) >= at || (born > 0n && earliest(f) >= born) || named(f)) && !this.empty(f) && this.recordOf(f) === null)).sort(byAge);
    const says = (f: Rotated): boolean => this.entries(f) !== null && this.asNext(this.entries(f)!).bytes.equals(this.current.bytes);
    const read = last ?? fresh.find(says);
    const how = (f: Rotated): string => `${dirname(f.path)}\n${f.name.how}`;
    // Where the first number is the newest file's, the one read last has that: then one that was packed in a
    // tick is an older file. Not when each file is packed at once and what it says is on record nowhere.
    const missed = fresh.some((f) => f !== read && (read === undefined || (how(f) === how(read) && (later(f, read) || timeKept(f) || (inATick(f) && (read.name.number > 1 ? !this.isSurelyKnown(f) : read.path.endsWith(".gz") && !this.isKnown(f)))))));
    return { read, missed };
  }

  // `now`: the entries of the file at the log's path, or null when that one was emptied, so
  // that it can't go on from the record. `sameFile`: it is the file that was read last. `last`
  // and `seen`: the IDs of that one, and of those seen after it. `since`: when the record was
  // written last. The likeliest first.
  *readings(now: Entries | null, sameFile: boolean, last: string | null, seen: readonly string[], since: bigint): Work<Reading[]> {
    this.seenAt = since;
    const seg = this.current;
    const rest = now === null ? new HashList() : this.asNext(now);
    const goesOn = now !== null && rest.sameUpTo(seg) === seg.length;
    // Where a file system doesn't say when a file was made, its number may have been another's.
    const byId = this.files.find((f) => f.id === last && (seg.length > 0 ? this.begins(f) : !f.id.endsWith(".0")));
    const families = this.families(byId);
    let all: Candidate[] = [];
    // Whether it takes in the files that were seen at the log's path after the last one.
    const hasSeen = ({ fresh }: Pick<Reading, "fresh">): boolean => seen.every((id) => !this.files.some((f) => f.id === id && !this.empty(f)) || fresh.some((f) => f.id === id));
    const [first = [], ...further] = families;
    if (byId === undefined && goesOn) for (const before of (first[0]?.name.number ?? -1) >= 0 ? [first, [...first].reverse()] : [first]) all.push({ fresh: [], before, others: further, byId: false, turned: before !== first, against: false });
    for (const f of families) {
      const others = families.filter((x) => x !== f);
      const from = (files: readonly Rotated[], turned: boolean, against: boolean): Candidate[] =>
        files.flatMap((x, at) => {
          if (byId === undefined ? this.recordOf(x) !== null || !this.begins(x) : x !== byId) return [];
          const fresh = files.slice(at).filter((y) => !this.empty(y) && (y === byId || this.recordOf(y) === null));
          return [{ fresh, before: files.slice(0, at), others, byId: byId !== undefined && fresh[0] === byId, turned, against }];
        });
      const usual = from(f, false, false);
      yield;
      // Some programs give the newest file the highest number. Then the times fall.
      const rise = f.every((x, i) => i === 0 || latest(x) >= f[i - 1]!.mtime);
      // So they do when one written since would have to be older than the record, or one to take
      // in wasn't written since.
      const late = usual.some((c) => c.before.some((x) => latest(x) >= since && !this.empty(x) && this.recordOf(x) === null && (!this.isKnown(x) || this.wasSince(x))) || c.fresh.some((x) => x !== f[c.before.length] && latest(x) < since));
      const turned = f.length > 1 && f[0]!.name.number >= 0 && (!rise || late || !usual.some(hasSeen) || usual.some((c) => c.fresh.some((x) => x !== f[c.before.length]))) ? from([...f].reverse(), true, rise && !late && !usual.some((c) => c.fresh.length > 1)).filter((c) => late || !usual.some(hasSeen) || c.fresh.length < 2 || c.fresh.every((x, i) => i === 0 || !wrongWay(c.fresh[i - 1]!, x))) : [];
      // Without any entry to go by, a name inside which a number stands may be another log's.
      if (byId === undefined && seg.length === 0 && !surelyOurs(f[0]!) && f[0]!.name.number >= 0 && !f.some((x) => latest(x) >= since) && !f.some((x) => this.parts.some((_, i) => this.isPart(x, i)))) continue;
      all.push(...usual, ...turned);
    }
    if (all.some(hasSeen)) all = all.filter(hasSeen);
    if (seg.length > 0 && all.every((c) => c.fresh.length === 0 || all.length === 1)) return all.slice(0, 1).map((c) => (c.fresh.length > 1 ? this.readingOf(c) : { fresh: c.fresh, known: [], missing: 0, extra: 0, byId: c.byId }));

    let left = all.map((c) => this.readingOf(c));
    const least = Math.min(...left.filter((r) => !r.against).map((r) => r.missing));
    left = left.filter((r) => !r.against || r.missing < least);
    if (seg.length === 0 && left.some((r) => !r.odd)) left = left.filter((r) => !r.odd);
    left = left.sort((a, b) => a.missing - b.missing || Number(a.turned) - Number(b.turned) || a.extra - b.extra).filter((r, i, l) => l.findIndex((q) => q.fresh.length === r.fresh.length && q.fresh.every((f, k) => f === r.fresh[k])) === i);
    // One for which every file on record is still there comes before those for which some are gone,
    // unless these take in what was written since: many rotations delete the oldest file. In a
    // copy made elsewhere the times say nothing.
    if (left[0]?.missing === 0) left = left.filter((r) => r.missing === 0 || (this.on.here && r.fresh.some((f) => f !== byId && (latest(f) >= since || (goesOn && !r.turned && this.asLast(f))))));
    // What is on record is new again, or stands in the file and in its copy, only in a log that
    // says things twice.
    const more = goesOn ? rest.slice(seg.length) : rest;
    const again = (r: Reading): boolean =>
      left.some((q) => {
        const f = r.fresh.find((x) => q.known.some((y) => y.path === x.path) && this.isKnown(x) && !this.wasSince(x));
        return f !== undefined && !this.repeats(this.entries(f)!, more, q.known);
      });
    const copy = (r: Reading): boolean => sameFile && goesOn && seg.length > 0 && r.fresh.length > 0 && !this.repeats(seg, more, this.files.filter((f) => rest.sameUpTo(this.entries(f) ?? seg) === this.entries(f)?.length));
    const some = left.filter((r) => !again(r) && !copy(r));
    if (some.length > 0) left = some;
    // Copies of one file: the one that was written last.
    return left.length > 1 && left.every((r) => r.fresh.length === 1 && this.alike(r.fresh, left[0]!.fresh)) ? [left.reduce((a, b) => (b.fresh[0]!.mtime > a.fresh[0]!.mtime ? b : a))] : left;
  }

  // Whether each of these entries that is on record stands twice there, in `further` and in the files
  // beside the log but for some.
  private repeats(these: HashList, further: HashList, but: readonly Pick<Rotated, "path">[]): boolean {
    const wanted = new Map<string, number>();
    const mine = new Set<string>();
    each(these, (h) => mine.add(h));
    const count = (h: string): void => void (wanted.has(h) && wanted.set(h, wanted.get(h)! + 1));
    each(this.on.contents(0, this.on.size), (h) => void (mine.has(h) && wanted.set(h, (wanted.get(h) ?? 0) + 1)));
    each(further, count);
    for (const f of this.files) if (!but.some((k) => k.path === f.path)) each(this.entries(f) === null ? new HashList() : this.asNext(this.entries(f)!), count);
    return [...wanted.values()].every((n) => n > 1);
  }

  // How many of these files, which somebody named oldest first and of which `recordOf` says nothing, are on
  // record: they are the last ones there whose own file isn't, and the next one goes on from the entries
  // read last. Undefined when none fits, null when it isn't certain.
  placeOf(paths: readonly string[], now: Entries | null): number | null | undefined {
    const { start } = this.on;
    const parts = this.parts.map((_, i) => i).filter((i) => !this.isHeld(i));
    const seg = this.current;
    const files = paths.map((path) => ({ path }));
    const goesOn = (e: Entries | null | undefined): boolean => e != null && this.asNext(e).sameUpTo(seg) === seg.length;
    const fit: number[] = [];
    for (let n = Math.min(files.length, parts.length); n >= 0; n--) {
      if (goesOn(n === files.length ? now : this.entries(files[n]!)) && files.slice(0, n).every((f, i) => this.isPart(f, parts[parts.length - n + i]!))) fit.push(n);
    }
    const most = fit[0];
    if (most === undefined) return undefined;
    const further = goesOn(now) ? now!.slice(seg.length) : (now ?? new HashList());
    const twice = (f: Pick<Rotated, "path">): boolean => this.repeats(this.entries(f)!, further, [f]);
    // One to take in that says what is on record, in a log that says nothing twice. The first
    // may say what an older file said at its start, and be the file read last all the same.
    const taken = (f: Pick<Rotated, "path">, i: number): boolean => {
      const on = this.onRecordAs(f.path);
      return on !== null && !(i === 0 && on.late && seg.length > on.to - on.from + 1) && !twice(f);
    };
    const fits = fit.filter((n) => this.inTime(paths, n));
    if (fit.length > 1 && fits.length === 1) return fits[0];
    if (files.slice(most).some(taken)) return null;
    // All files from entry 1 on, and more: only one place is left for each.
    if (fit.length === 1 || (most === parts.length && most < files.length && (this.parts[0]?.from ?? start) === 0)) return most;
    return files.slice(fit.at(-1), most).some(twice) ? null : most;
  }

  // Whether a file was written after the record was, as far as its time can say that.
  private wasSince(f: Rotated): boolean {
    return this.on.here && this.seenAt > 0n && (timeKept(f) || inATick(f)) && latest(f) >= this.seenAt;
  }

  // Whether a file was written last when the current one was, before the record was written.
  private asLast(f: Rotated): boolean {
    const { written } = this.on;
    return written !== undefined && earliest(f) <= written && latest(f) >= written;
  }

  // Whether the files' times allow that the first `n` of these are on record, and that the next one
  // is the file read last. False when they say nothing.
  private inTime(paths: readonly string[], n: number): boolean {
    const files = paths.map((p) => this.files.find((f) => f.path === p));
    return this.on.here && this.on.written !== undefined && files.every((f, i) => {
      if (f === undefined || !timeKept(f)) return false;
      const after = latest(f) >= this.seenAt;
      return i < n ? earliest(f) <= this.seenAt && !(this.on.alone && f.mtime === this.on.written) : i === n ? this.asLast(f) || after : after;
    });
  }

  // Which entries a file holds that is on record, with more behind them or without.
  onRecordAs(path: string): { from: number; to: number; late: boolean } | null {
    const part = this.recordOf({ path }) ?? this.parts[this.partOf({ path })];
    return part === undefined || part.apart === true ? null : { from: part.from + 1, to: part.to, late: this.entries({ path })!.length > part.to - part.from };
  }
}
