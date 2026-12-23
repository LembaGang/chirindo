// Which of the files beside a log are parts of it that aren't on record yet, after a time in
// which nothing watched it. A file is taken in, or left out as on record, only when that is
// certain. Every way in which the files there can go on from the record is a `Reading`; when
// more than one is left, whoever runs the log has to say which.

import { dirname } from "node:path";
import { Entries, entriesOf, later, startsWith, surelyOurs, type Rotated } from "./files.js";
import { atOnce, type Work } from "./store.js";
import { HashList } from "./tree.js";

// The entries on record, and where the files that held them began.
export interface OnRecord {
  logId: string;
  size: number;
  start: number; // entries before the current file
  starts: readonly number[]; // where the files before it began, oldest first
  contents(from: number, to: number): HashList;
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

export const byAge = (a: Rotated, b: Rotated): number => (later(a, b) ? 1 : later(b, a) ? -1 : 0);

// Whether the first is the newer one by its name and by its time.
export const wrongWay = (a: Rotated, b: Rotated): boolean => later(a, b) && a.mtime > b.mtime;

const each = (l: HashList, to: (h: string) => void): void => {
  for (let i = 0; i < l.length; i++) to(l.at(i).toString("latin1"));
};

export class Beside {
  private readonly read = new Map<string, Entries | null>();
  private readonly parts: { from: number; to: number }[];
  private readonly current: HashList;

  constructor(
    private readonly on: OnRecord,
    readonly files: readonly Rotated[],
  ) {
    const { starts, start } = on;
    this.parts = starts.map((from, i) => ({ from, to: starts[i + 1] ?? start }));
    this.current = on.contents(start, on.size);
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
    return e !== null && e.length === to - from && e.kept(from + 1, this.on.logId).bytes.equals(this.on.contents(from, to).bytes);
  }

  // Whether a file can be the one that was read last.
  begins(f: Pick<Rotated, "path">): boolean {
    if (this.current.length === 0) return !this.empty(f);
    return atOnce(startsWith(f.path, this.current, this.on.start + 1, this.on.logId)) !== null;
  }

  // Whether it is a part on record to which lines were added after it was read.
  private isLate(f: Pick<Rotated, "path">, i: number): boolean {
    const e = this.entries(f);
    const { from, to } = this.parts[i]!;
    return e !== null && e.length > to - from && e.kept(from + 1, this.on.logId).sameUpTo(this.on.contents(from, to)) === to - from;
  }

  // Finds these files, oldest first, among the parts on record before number `end`. `odd`: one
  // that isn't there is newer than one that is.
  private find(files: readonly Rotated[], end: number): { known: Rotated[]; end: number; extra: number; odd: boolean } {
    const known: Rotated[] = [];
    let extra = 0;
    let odd = false;
    for (const f of [...files].reverse()) {
      if (this.empty(f)) continue;
      let i = end - 1;
      while (i >= 0 && this.entries(f) !== null && !this.isPart(f, i) && !this.isLate(f, i)) i--;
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
  // number or date that say the same, as `gzip -k` leaves them, one.
  private families(): Rotated[][] {
    const out = new Map<string, Rotated[]>();
    for (const f of this.files) {
      const key = `${dirname(f.path)}\n${f.name.how}`;
      const all = out.get(key) ?? [];
      const twin = all.find((g) => g.name.number === f.name.number && g.name.date === f.name.date);
      if (twin === undefined || !this.alike([twin], [f])) all.push(f);
      out.set(key, all);
    }
    // Two names that were made in different ways don't say which file is older.
    return [...out.values()].map((l) => l.sort(byAge)).sort((a, b) => Number(surelyOurs(b[0]!)) - Number(surelyOurs(a[0]!)));
  }

  private alike(a: readonly Rotated[], b: readonly Rotated[]): boolean {
    return a.length === b.length && a.every((f, i) => f.path === b[i]!.path || (this.entries(f) !== null && this.entries(f)!.bytes.equals(this.entries(b[i]!)?.bytes ?? Buffer.alloc(1))));
  }

  // `now`: the entries of the file at the log's path, or null when that one was emptied, so
  // that it can't go on from the record. `sameFile`: it is the file that was read last. `last`
  // and `seen`: the IDs of that one, and of those seen after it. `since`: when the record was
  // written last. The likeliest first.
  *readings(now: Entries | null, sameFile: boolean, last: string | null, seen: readonly string[], since: bigint): Work<Reading[]> {
    const { start, logId } = this.on;
    const seg = this.current;
    const rest = now?.kept(start + 1, logId) ?? new HashList();
    const goesOn = now !== null && rest.sameUpTo(seg) === seg.length;
    const families = this.families();
    // Where a file system doesn't say when a file was made, its number may have been another's.
    const byId = this.files.find((f) => f.id === last && (seg.length > 0 ? this.begins(f) : !f.id.endsWith(".0")));
    const all: Candidate[] = [];
    const [first = [], ...further] = families;
    if (byId === undefined && goesOn) for (const before of (first[0]?.name.number ?? -1) >= 0 ? [first, [...first].reverse()] : [first]) all.push({ fresh: [], before, others: further, byId: false, turned: before !== first, against: false });
    for (const f of families) {
      const others = families.filter((x) => x !== f);
      const from = (files: readonly Rotated[], turned: boolean, against: boolean): Candidate[] =>
        files.flatMap((x, at) => {
          if (byId === undefined ? !this.begins(x) : x !== byId) return [];
          const fresh = files.slice(at).filter((y) => !this.empty(y));
          return [{ fresh, before: files.slice(0, at), others, byId: byId !== undefined && fresh[0] === byId, turned, against }];
        });
      const usual = from(f, false, false);
      yield;
      // Some programs give the newest file the highest number. Then the times fall.
      const rise = f.every((x, i) => i === 0 || x.mtime >= f[i - 1]!.mtime);
      // So they do when one written since would have to be older than the record, or one to take
      // in wasn't written since.
      const late = usual.some((c) => c.before.some((x) => x.mtime > since && !this.empty(x) && this.onRecordAs(x.path) === null) || c.fresh.some((x) => x !== f[c.before.length] && x.mtime < since));
      const turned = f.length > 1 && f[0]!.name.number >= 0 && (!rise || late || usual.some((c) => c.fresh.some((x) => x !== f[c.before.length]))) ? from([...f].reverse(), true, rise && !late && !usual.some((c) => c.fresh.length > 1)).filter((c) => late || c.fresh.length < 2 || c.fresh.every((x, i) => i === 0 || !wrongWay(c.fresh[i - 1]!, x))) : [];
      // Without any entry to go by, a name inside which a number stands may be another log's.
      if (byId === undefined && seg.length === 0 && !surelyOurs(f[0]!) && f[0]!.name.number >= 0 && !f.some((x) => x.mtime > since) && !f.some((x) => this.parts.some((_, i) => this.isPart(x, i)))) continue;
      all.push(...usual, ...turned);
    }
    if (seg.length > 0 && all.every((c) => c.fresh.length === 0 || all.length === 1)) return all.slice(0, 1).map((c) => (c.fresh.length > 1 ? this.readingOf(c) : { fresh: c.fresh, known: [], missing: 0, extra: 0, byId: c.byId }));

    let left = all.map((c) => this.readingOf(c));
    const least = Math.min(...left.filter((r) => !r.against).map((r) => r.missing));
    left = left.filter((r) => !r.against || r.missing < least);
    if (seg.length === 0 && left.some((r) => !r.odd)) left = left.filter((r) => !r.odd);
    left = left.filter((r) => seen.every((id) => !this.files.some((f) => f.id === id && !this.empty(f)) || r.fresh.some((f) => f.id === id)));
    left = left.sort((a, b) => a.missing - b.missing || Number(a.turned) - Number(b.turned) || a.extra - b.extra).filter((r, i, l) => l.findIndex((q) => q.fresh.length === r.fresh.length && q.fresh.every((f, k) => f === r.fresh[k])) === i);
    // One for which every file on record is still there comes before those for which some are gone.
    if (left[0]?.missing === 0) left = left.filter((r) => r.missing === 0);
    // What is on record is new again, or stands in the file and in its copy, only in a log that
    // says things twice.
    const more = goesOn ? rest.slice(seg.length) : rest;
    const again = (r: Reading): boolean =>
      left.some((q) => {
        const f = r.fresh.find((x) => q.known.some((y) => y.path === x.path));
        return f !== undefined && !this.repeats(this.entries(f)!, more, q.known);
      });
    const copy = (r: Reading): boolean => sameFile && goesOn && seg.length > 0 && r.fresh.length > 0 && !this.repeats(seg, more, this.files.filter((f) => rest.sameUpTo(this.entries(f) ?? seg) === this.entries(f)?.length));
    const some = left.filter((r) => !again(r) && !copy(r));
    if (some.length > 0) left = some;
    // Copies of one file.
    return left.length > 1 && left.every((r) => r.fresh.length === 1 && this.alike(r.fresh, left[0]!.fresh)) ? [left[0]!] : left;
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
    for (const f of this.files) if (!but.some((k) => k.path === f.path)) each(this.entries(f)?.kept(this.on.start + 1, this.on.logId) ?? new HashList(), count);
    return [...wanted.values()].every((n) => n > 1);
  }

  // How many of these files, which somebody named oldest first, are on record: they are the last
  // ones there, and the next one goes on from the entries read last. Undefined when none fits,
  // null when it isn't certain.
  placeOf(paths: readonly string[], now: Entries | null): number | null | undefined {
    const { start, starts, logId } = this.on;
    const seg = this.current;
    const files = paths.map((path) => ({ path }));
    const goesOn = (e: Entries | null | undefined): boolean => e != null && e.kept(start + 1, logId).sameUpTo(seg) === seg.length;
    const fit: number[] = [];
    for (let n = Math.min(files.length, this.parts.length); n >= 0; n--) {
      if (goesOn(n === files.length ? now : this.entries(files[n]!)) && files.slice(0, n).every((f, i) => this.isPart(f, this.parts.length - n + i))) fit.push(n);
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
    if (files.slice(most).some(taken)) return null;
    // All files from entry 1 on, and more: only one place is left for each.
    if (fit.length === 1 || (most === this.parts.length && most < files.length && (starts[0] ?? start) === 0)) return most;
    return files.slice(fit.at(-1), most).some(twice) ? null : most;
  }

  // Which entries a file holds that is on record, with more behind them or without.
  onRecordAs(path: string): { from: number; to: number; late: boolean } | null {
    let i = this.parts.length - 1;
    while (i >= 0 && !this.isPart({ path }, i) && !this.isLate({ path }, i)) i--;
    return i < 0 ? null : { from: this.parts[i]!.from + 1, to: this.parts[i]!.to, late: !this.isPart({ path }, i) };
  }
}
