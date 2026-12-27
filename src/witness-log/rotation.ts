// Which of the files beside a log are parts of it, after a time in which nothing watched it. Each is
// explained: it is on record, by its ID, by its time or by what it says; or it was set apart; or it is new.
// A way in which the files can go on from the record is a `Reading`. It counts only when it leaves none
// unexplained and puts nothing on record twice. When more than one does, whoever runs the log has to say
// which. What no reading explains is named, and never passed over.

import { createHash } from "node:crypto";
import { statSync, type Stats } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { Entries, entriesOf, fileId, firstLines, later, maybeOther, rotatedFiles, type Rotated } from "./files.js";
import { inCommand, quoted } from "./say.js";
import { hasState, loadIdentity, readPlace, stateDirFor, type Place, type ReadFile, type SetApart } from "./state.js";
import { atOnce, keptContents, keptEntries } from "./store.js";
import { HashList } from "./tree.js";
import { writerOf } from "./writers.js";

// The entries on record, and the files that held them.
export interface OnRecord extends Pick<Place, "start" | "file" | "next" | "read" | "apart" | "written"> {
  path: string;
  size: number;
  since: bigint; // no file written before this was missed; 0n when that isn't known
  contents(from: number, to: number): HashList;
}

// The file at the log's path, or another one that is being read.
export interface Newest {
  id: string;
  time: bigint;
  entries: HashList;
}

export interface Reading {
  // Files to take in, oldest first; the first goes on from the entries read last. None: the
  // file at the log's path does.
  fresh: Rotated[];
  // The same, and those among them that hold nothing yet: what they get is next as long as nothing after them is
  // on record.
  files: Rotated[];
  byId: boolean; // the first one is known to be the file read last, whatever it says
  gone?: boolean; // the file read last isn't here any more, and the first one came after it
  unsorted?: boolean; // nothing shows which of these is the oldest
}

// What a file holds that isn't on record.
export interface Left {
  file: Rotated;
  lines: number; // 0: it can't be read here
  after: number; // entries before them that are on record, or were set apart
  apart: boolean;
  as?: ReadFile | undefined; // what is on record and says the same, of a file that isn't there
}

export const byAge = (a: Rotated, b: Rotated): number => (later(a, b) ? 1 : later(b, a) ? -1 : 0);

// The latest that a file can have been written, by its time: some packers and disks keep that
// to the millisecond, the second or two, and Node sets it a little beside that.
const US = 1_000n;
const MS = 1_000n * US;
const BESIDE = 2n * US;
const near = (t: bigint, unit: bigint): boolean => (t + BESIDE) % unit <= 2n * BESIDE;
const latest = ({ mtime: t }: Rotated): bigint => t + BESIDE + (near(t, 1_000n * MS) ? 2_000n * MS : near(t, MS) ? MS : 0n);
// Whether that is the time of its last line, and not that of the packing. gzip keeps the first.
const keepsTime = (f: Rotated): boolean => !f.path.endsWith(".gz") || !isOwn(f.id) || f.mtime < bornAt(f.id);

// Whether that is the very time at which a file was written last, as gzip and `cp -p` keep it.
const isAt = (mtime: bigint, t: string | undefined): boolean => t !== undefined && !near(mtime, MS) && mtime - BigInt(t) <= BESIDE && BigInt(t) - mtime <= BESIDE;

// Whether the first is the newer one by its name and by its time.
export const wrongWay = (a: Rotated, b: Rotated): boolean => later(a, b) && a.mtime > latest(b);

// Where a file system doesn't say when a file was made, its number may have been another's.
const isOwn = (id: string): boolean => !id.endsWith(".0");
const bornAt = (id: string): bigint => BigInt(id.split(".")[1]!);
const unchanged = (f: Rotated, r: { id: string; time: string; size: number }): boolean => f.id === r.id && String(f.mtime) === r.time && f.size === r.size;
const sumOf = (e: HashList): string => createHash("sha256").update(e.bytes).digest("hex");
const beginsWith = (e: HashList, part: HashList): boolean => e.length >= part.length && e.sameUpTo(part) === part.length;
export const newest = <T>(of: readonly T[], is: (x: T) => boolean): T | undefined => [...of].reverse().find(is);
export const lengthOf = (r: ReadFile): number => r.to - r.from;

export class Beside {
  readonly files: Rotated[]; // of those with names of one kind the newest first
  readonly others: Rotated[]; // named like an older file, with a record of their own that is about them: other logs
  readonly stale: Rotated[]; // the same, and that record is about another file
  readonly disputed: Rotated[]; // the same, and it is this log's by its ID, or stands among files of this log by its name
  private readonly ours: ReadonlySet<string>; // the kinds of names that files of this log have, by their IDs
  private readonly families = new Map<string, Rotated[]>(); // the same, oldest first
  private readonly read = new Map<string, Entries | null>();
  // Packed files beside the ones that they were made from, as `gzip -k` leaves them, or a packer that is
  // still at work. The plain one stands for both.
  private readonly twins = new Map<Rotated, Rotated>();
  private readonly parts: ReadFile[];
  private readonly current: HashList;
  private readonly own = new Map<Rotated, ReadFile>(); // on record, by their IDs or their times
  private readonly held = new Set<ReadFile>();
  private readonly apart = new Map<Rotated, SetApart>();
  readonly lastSeen: Rotated | undefined; // by its ID the file read last, whatever it says
  private readonly last: Rotated | undefined; // the file read last, known in the same way
  private readonly atLast: boolean; // that one is at the log's path
  private readonly goesOn: boolean; // what is there begins with the entries read last
  private readonly rest: HashList; // and what it says beyond them
  private readonly open: Rotated[]; // the other files that hold something

  constructor(
    private readonly on: OnRecord,
    around: readonly Rotated[],
    private readonly now: Newest,
  ) {
    this.parts = on.read.filter((r) => lengthOf(r) > 0);
    this.current = on.contents(on.start, on.size);
    // agent.1.log beside agent.log, with a record of its own, is another agent's log. Somebody can have made
    // one for an older file of this log, too: that file is this one's by its ID.
    const isMine = (f: Rotated): boolean => isOwn(f.id) && (f.id === on.file || f.id === now.id || on.next.includes(f.id) || on.read.some((r) => r.id === f.id && lengthOf(r) > 0));
    const recorded = new Map(around.filter((f) => hasState(stateDirFor(f.path))).map((f) => [f, readPlace(stateDirFor(f.path)).file === f.id]));
    // Where rotation puts this log's files, it would write over another log's.
    this.ours = new Set(around.filter(isMine).map(this.family));
    const those = (is: (f: Rotated, itsOwn: boolean) => boolean): Rotated[] => [...recorded].flatMap(([f, itsOwn]) => (is(f, itsOwn) ? [f] : []));
    this.disputed = those((f, itsOwn) => itsOwn && f.id !== now.id && (isMine(f) ? !on.read.some((r) => r.id === f.id) : this.ours.has(this.family(f))));
    this.stale = those((f, itsOwn) => !itsOwn && !isMine(f));
    this.others = those((f, itsOwn) => itsOwn && !isMine(f) && !this.disputed.includes(f));
    const files = around.filter((f) => !recorded.has(f) || isMine(f));
    this.goesOn = beginsWith(now.entries, this.current);
    this.rest = now.entries.slice(this.goesOn ? this.current.length : 0);
    this.atLast = this.goesOn && isOwn(now.id) && now.id === on.file;
    this.lastSeen = files.find((f) => isOwn(f.id) && f.id === on.file);
    const self = files.find((f) => isOwn(f.id) && f.id === now.id);
    for (const f of files) {
      if (f === self) continue;
      const plain = f.path.endsWith(".gz") && ![...on.read, ...on.apart].some((r) => unchanged(f, r)) ? files.find((g) => g.path === f.path.slice(0, -3)) : undefined;
      if (plain !== undefined && (this.entries(f) === null || beginsWith(this.entries(plain) ?? new HashList(), this.entries(f)!))) this.twins.set(f, plain);
      else this.families.set(this.family(f), [...(this.families.get(this.family(f)) ?? []), f].sort(byAge));
    }
    this.files = [...this.families.values()].flatMap((l) => [...l].reverse());
    const hold = (f: Rotated, r: ReadFile | undefined): void => void (r !== undefined && (this.own.set(f, r), this.held.add(r)));
    for (const f of this.files) hold(f, newest(on.read, (r) => unchanged(f, r) || (isOwn(f.id) && f.id === r.id && this.begins(f, this.contents(r)))));
    const free = (): Rotated[] => this.files.filter((f) => !this.own.has(f) && f !== this.last && !this.apart.has(f) && f.size > 0);
    const met = new Set<SetApart>();
    const asApart = (by: (f: Rotated, a: SetApart) => boolean): void => {
      for (const f of free()) {
        const a = on.apart.find((x) => !met.has(x) && by(f, x));
        if (a !== undefined) this.apart.set(f, a), met.add(a);
      }
    };
    asApart(unchanged); // before anything goes by times: a packed copy has the time of the file it was made from
    // One that says more than what is on record of it was written later, but where that was seen: size 0.
    const isThen = (f: Rotated, r: ReadFile): boolean => !this.held.has(r) && isAt(f.mtime, r.time) && (r.size === 0 || this.entries(f)?.length === lengthOf(r)) && this.begins(f, this.contents(r));
    if (!this.atLast) {
      const same = this.current.length > 0 ? free().filter((f) => isAt(f.mtime, on.written) && this.begins(f, this.current)) : [];
      // Files that were written at the same time and say the same: when there's one for each, the newest is the last.
      const each = same.length > 0 && same.length === 1 + this.parts.filter((r) => same.every((f) => isThen(f, r))).length;
      this.last = this.files.find((f) => isOwn(f.id) && f.id === on.file && (f.size > 0 ? !this.own.has(f) && this.begins(f, this.current) : this.current.length === 0)) ?? (each ? same[0] : undefined);
    }
    for (const f of free()) if (!this.isNext(f)) hold(f, newest(this.parts, (r) => isThen(f, r)));
    asApart((f, a) => this.isApart(f, a));
    this.open = free().filter((f) => this.entries(f)?.length !== 0);
    // Known by what it says, where that can't have been said again. What can be the file read last, or a new one, is left to readings().
    for (const f of this.open.filter((x) => !this.isNext(x) && !this.maybeLast(x))) {
      const e = this.entries(f);
      const r = e === null ? undefined : newest(this.parts, (x) => !this.held.has(x) && this.canBe(f, x) && (e.length === lengthOf(x) || !this.isOther(f)) && this.tells(this.contents(x), { self: f, from: 1 }));
      if (r !== undefined) hold(f, r), this.open.splice(this.open.indexOf(f), 1);
    }
  }

  // Whether the file at the log's path is surely the one read last, or a copy of it: nothing was rotated.
  get isStill(): boolean {
    return this.atLast || (this.now.id === this.on.file && this.goesOn) || (this.goesOn && this.current.length > 0 && this.last === undefined && this.tells(this.current));
  }

  // Whether a file can be another log's: its name has a number in it, and isn't of a kind that this log's rotation gives.
  maybeOther = (f: Rotated): boolean => maybeOther(f) && !this.ours.has(this.family(f));

  // How a file's name was made, and in which folder beside the log.
  private family = (f: Rotated): string => `${relative(dirname(resolve(this.on.path)), dirname(f.path))}\n${f.name.how}`;

  // Whether it came after the file read last, and so isn't on record, whatever it says: it was seen then. Or it was
  // made and written since and its name says so, unless it says what only one on record can: some programs give the
  // newest file the highest number.
  private isNext = (f: Rotated): boolean => isOwn(f.id) && (this.on.next.includes(f.id) || this.isLater(f));
  private isLater(f: Rotated): boolean {
    const { lastSeen: g, on } = this;
    if (g === undefined || on.since === 0n || f.path.endsWith(".gz") || bornAt(f.id) < on.since || latest(f) < on.since || g.name.how !== f.name.how || !later(f, g)) return false;
    return !this.parts.some((r) => this.begins(f, this.contents(r)) && this.tells(this.contents(r), { self: f, from: 1 }));
  }

  private contents = (r: ReadFile): HashList => this.on.contents(r.from, r.to);

  // The file that stands for this one.
  plain(path: string): string {
    return [...this.twins].find(([f]) => f.path === path)?.[1].path ?? path;
  }

  // A file's entries, or null when it can't be read.
  entries({ path }: Pick<Rotated, "path">): Entries | null {
    if (!this.read.has(path)) {
      let e: Entries | null = null;
      try {
        e = atOnce(entriesOf(path, true)).hashes;
      } catch {
        /* packed in another way, or not ours to read */
      }
      this.read.set(path, e);
    }
    return this.read.get(path)!;
  }

  private begins(f: Pick<Rotated, "path">, part: HashList): boolean {
    const e = part.length === 0 ? null : this.entries(f);
    return part.length === 0 || (e !== null && beginsWith(e, part));
  }

  // Whether a file is one that was set apart, with more lines or, under another ID, without.
  private isApart(f: Rotated, a: SetApart): boolean {
    if (a.sum === "") return f.id === a.id || (f.size === a.size && String(f.mtime) === a.time);
    const e = this.entries(f);
    if (a.entries === 0) return e?.length === 0; // with lines it can be any file
    if (e === null || e.length < a.entries || sumOf(e.slice(0, a.entries)) !== a.sum) return false;
    return (isOwn(f.id) && f.id === a.id) || (e.length === a.entries && (this.on.since === 0n || latest(f) < this.on.since || isAt(f.mtime, a.time) || this.tells(e, { self: f, most: 0 })));
  }

  // What is on record of a file, for certain.
  recordOf(path: string): ReadFile | undefined {
    const f = this.files.find((g) => g.path === path);
    return f === undefined ? undefined : this.own.get(f);
  }

  // Whether nobody can have said this again: one of these entries, from number `from` on, stands no more than
  // `most` times in the record, in `rest` of the file at the log's path and in the others that nothing explains,
  // but for `self` and copies of that one.
  private tells(e: HashList, { self, most = 1, from = 0, rest = this.rest }: { self?: Rotated; most?: number; from?: number; rest?: HashList | readonly HashList[] } = {}): boolean {
    const times = new Map<string, number>();
    for (let i = from; i < e.length; i++) times.set(e.at(i).toString("latin1"), 0);
    const count = (l: HashList): void => {
      for (let i = 0; i < l.length; i++) {
        const h = l.at(i).toString("latin1");
        const n = times.get(h);
        if (n !== undefined) times.set(h, n + 1);
      }
    };
    count(this.on.contents(0, this.on.size));
    for (const l of [rest].flat() as readonly HashList[]) count(l);
    for (const f of this.open ?? this.files) if (f !== self && !this.own.has(f) && !beginsWith(this.now.entries, this.entries(f) ?? new HashList())) count(this.entries(f) ?? new HashList());
    return [...times.values()].some((n) => n <= most);
  }

  // Whether these entries stand on record from there on.
  private isIn(e: HashList, from: number): boolean {
    return from + e.length <= this.on.size && this.on.contents(from, from + e.length).bytes.equals(e.bytes);
  }

  // Whether a file can be the one read last, going by the same.
  private wasWritten = (f: Rotated): boolean => this.current.length > 0 && this.begins(f, this.current) && (this.on.written === undefined || latest(f) >= BigInt(this.on.written));

  // Before that, nothing can have been copied from the file read last.
  private get began(): bigint {
    const [born, written] = [bornAt(this.now.id), BigInt(this.on.written ?? 0)];
    return born < written ? born : written;
  }

  private maybeLast = (f: Rotated): boolean => this.last === undefined && !this.atLast && this.wasWritten(f);

  // Whether a file can be this part, going by what it says and by its time. In a copy of the private folder
  // times say nothing.
  private canBe(f: Rotated, r: ReadFile): boolean {
    const e = this.entries(f);
    if (e === null || !beginsWith(e, this.contents(r))) return false;
    if (this.on.since === 0n) return true;
    if (isOwn(f.id) && isOwn(r.id) && bornAt(f.id) < bornAt(r.id)) return false; // made before what it would be made from
    return !keepsTime(f) || (latest(f) >= BigInt(r.time) && (e.length > lengthOf(r) || f.mtime <= BigInt(r.time) + BESIDE));
  }

  // Whether an unexplained file is a copy: of the file at the log's path while that is still the same one, or of one
  // on record, by its time. In a copy of the log times say nothing: there only what nobody can have said again does.
  private isCopy(f: Rotated, e: HashList, stays: boolean, exact: (r: ReadFile) => boolean, late: (r: ReadFile) => boolean): boolean {
    const known = this.on.since > 0n;
    const told = this.tells(e, { self: f, from: 1, rest: new HashList() });
    if (this.atLast && stays && beginsWith(this.now.entries, e) && (told || (known && latest(f) >= this.began && bornAt(f.id) >= this.began && !this.parts.some(late)))) return true;
    const old = known ? latest(f) < this.on.since && !this.maybeLast(f) : told;
    return this.parts.some((r) => (known && exact(r)) || (old && e.length <= lengthOf(r) && this.isIn(e, r.from)));
  }

  // What the files are of which nothing else tells it, by what they say, when these are taken in.
  // `older`: by their names, those were rotated before the one read last. `known`: the part on record, or null
  // for a copy of what is.
  explain(fresh: readonly Rotated[], older: readonly Rotated[] = []): { known: Map<Rotated, ReadFile | null>; left: Left[] } {
    const known = new Map<Rotated, ReadFile | null>();
    const held = new Set(this.held);
    const take = (f: Rotated, is: (r: ReadFile) => boolean): ReadFile | undefined => {
      const r = newest(this.parts, (x) => !held.has(x) && is(x));
      if (r !== undefined) known.set(f, r), held.add(r);
      return r;
    };
    const more: Rotated[] = [];
    const exact = (f: Rotated, r: ReadFile): boolean => this.entries(f)?.length === lengthOf(r) && (this.canBe(f, r) || (older.includes(f) && this.begins(f, this.contents(r))));
    for (const f of this.open.filter((x) => !fresh.includes(x))) {
      const e = this.isNext(f) ? null : this.entries(f);
      if (e !== null && take(f, (r) => exact(f, r)) !== undefined) continue;
      if (e !== null && this.isCopy(f, e, fresh.length === 0, (r) => exact(f, r), (r) => !held.has(r) && this.canBe(f, r))) known.set(f, null);
      else more.push(f);
    }
    const left: Left[] = [];
    for (const f of more) {
      const e = this.entries(f);
      const r = this.isNext(f) ? undefined : take(f, (x) => e === null || (this.canBe(f, x) && (!this.isOther(f) || this.tells(this.contents(x), { self: f, from: 1 }))));
      const after = r === undefined ? 0 : lengthOf(r);
      const as = r !== undefined || e === null || this.isNext(f) ? undefined : newest(this.parts, (x) => !held.has(x) && lengthOf(x) > 0 && this.begins(f, this.contents(x)));
      if (e !== null) left.push({ file: f, lines: e.length - after, after, apart: false, as });
      else if (r === undefined) left.push({ file: f, lines: 0, after: 0, apart: false });
    }
    for (const [f, after, apart] of [...[...this.own].map(([f, r]) => [f, lengthOf(r), false] as const), ...[...this.apart].map(([f, a]) => [f, a.entries, true] as const)]) {
      if ([...this.on.read, ...this.on.apart].some((r) => unchanged(f, r))) continue;
      const lines = (this.entries(f)?.length ?? after) - after;
      if (lines > 0) left.push({ file: f, lines, after, apart });
    }
    return { known, left };
  }

  // Whether a file with more lines than a part is no older one that they were added to, unless it says what only that
  // one can: made and written since, and not by a packer.
  private isOther = (f: Rotated): boolean => this.on.since > 0n && !f.path.endsWith(".gz") && bornAt(f.id) >= this.on.since && this.isNew(f);

  // Whether a file can hold lines that aren't on record, all of them.
  private isNew = (f: Rotated): boolean => this.entries(f) !== null && (this.isNext(f) || latest(f) >= this.on.since);

  // The files that nothing explains for certain. The one read last is known by its ID then.
  get strangers(): Rotated[] {
    return [...this.open, ...(this.last !== undefined && this.last.size > 0 && this.last.id !== this.on.file ? [this.last] : [])];
  }

  // Whether the file read last is here, under an older file's name.
  get hasLast(): boolean {
    return this.last !== undefined && this.last.size > 0;
  }

  // The same, known by its ID.
  get theLast(): Rotated | undefined {
    return this.hasLast && this.last === this.lastSeen ? this.last : undefined;
  }

  cameSince = (f: Rotated): boolean => this.on.next.includes(f.id) || (isOwn(f.id) ? bornAt(f.id) : f.mtime) >= this.on.since;

  // The ways in which the files go on from the record. None: nothing here does.
  readings(): Reading[] {
    const all: (Reading & { left: Left[]; sure: boolean; next?: boolean })[] = [];
    const empty = this.current.length === 0;
    // One that is a copy of the file read last, or that file, emptied since.
    const canBeLast = (f: Rotated): boolean => (!this.atLast || (bornAt(f.id) >= this.on.since && (empty || !this.tells(this.current)))) && (empty ? this.isNew(f) : this.wasWritten(f));
    const { last } = this;
    if (this.goesOn && last === undefined) all.push({ fresh: [], files: [], byId: this.atLast, left: this.explain([]).left, sure: this.atLast || (!empty && this.tells(this.current)) });
    for (const up of this.families.values()) {
      // Some programs give the newest file the highest number.
      for (const files of up[0]!.name.number >= 0 && up.length > 1 ? [up, [...up].reverse()] : [up]) {
        for (const [i, x] of files.entries()) {
          if (x !== last && ((last !== undefined && !empty) || !this.open.includes(x) || this.entries(x) === null || !canBeLast(x))) continue;
          // By its ID it is the file read last, so what is on record came before it, whatever the names say: a clock
          // that was set back gives a file an earlier date than the one before it has.
          const after = files.slice(i + 1).filter((f) => !(x === last && x === this.lastSeen && this.own.has(f)));
          const fresh = [x, ...after.filter((f) => this.open.includes(f) || (f === last && f.size > 0))];
          // None of these is on record or was missed, and none that was seen after the one read last is left out.
          if (after.some((f) => this.own.has(f) && lengthOf(this.own.get(f)!) > 0) || fresh.slice(1).some((f) => f !== last && !this.isNew(f))) continue;
          if ([...this.open, ...(last !== undefined && last.size > 0 ? [last] : [])].some((f) => (f === last || this.on.next.includes(f.id)) && !fresh.includes(f))) continue;
          const older = files.slice(0, i);
          const { left } = this.explain(fresh, older);
          const sure = (x === last || older.some((f) => this.held.has(this.own.get(f)!)) || x.name.number < 0 || files.length === 1) && left.every((l) => older.includes(l.file));
          const same = all.find((r) => r.fresh.length === fresh.length && r.fresh.every((f, k) => f === fresh[k]));
          const next = this.isNextTo(files[i - 1], x);
          if (same === undefined) all.push({ next, fresh, files: [x, ...after.filter((f) => fresh.includes(f) || (f.size === 0 && !this.own.has(f)))], byId: x === last, left, sure });
          else (same.sure ||= sure), (same.next ||= next);
        }
      }
    }
    // Deleted, before anybody saw the files that came after it.
    // One that came after it can be empty, packed too: then that is what tells of the rotation.
    const came = (f: Rotated): boolean => this.open.includes(f) || (this.now.id !== this.on.file && this.entries(f)?.length === 0 && !this.own.has(f) && !this.apart.has(f) && bornAt(f.id) >= this.on.since);
    // The log can be a new one that begins the same. Empty files that came since show it, and else what it says must allow it.
    const again = all.length === 1 && all[0]!.fresh.length === 0 && !this.atLast && this.current.length > 0;
    const guess = again && this.guessed(all[0]!) === "ask";
    if ((again || (all.length === 0 && !this.goesOn)) && last === undefined && this.on.since > 0n) {
      for (const fresh of [...this.families.values()].map((up) => up.filter(came)).filter((l) => l.length > 0)) if (fresh.every(this.isNew) && (!again || guess || fresh.every((f) => this.entries(f)?.length === 0))) all.push({ ...this.oldestFirst(fresh), byId: false, gone: true, left: this.explain(fresh).left, sure: false });
    }
    // One that stands right behind the file before the last, by its number, is the one read last. No other can be.
    const known = all.filter((r) => r.next);
    if (known.length > 0) all.splice(0, all.length, ...known);
    const clean = all.filter((r) => r.left.every((l) => l.after > 0));
    const some = clean.length > 0 ? clean : all.filter((r) => r.sure);
    // Copies of one file: the one that was written last.
    const says = (r: Reading): Buffer | undefined => (r.fresh.length === 1 ? this.entries(r.fresh[0]!)!.bytes : undefined);
    if (some.length > 1 && some.every((r) => says(r)?.equals(says(some[0]!) ?? Buffer.alloc(0)))) return [some.reduce((a, b) => (b.fresh[0]!.mtime > a.fresh[0]!.mtime ? b : a))];
    return some;
  }

  private isBefore = (f: Rotated | undefined): boolean => f !== undefined && this.own.has(f) && lengthOf(this.own.get(f)!) > 0 && this.own.get(f)!.to === this.on.start;

  private isNextTo = (f: Rotated | undefined, x: Rotated): boolean => x.name.number >= 0 && this.isBefore(f) && Math.abs(f!.name.number - x.name.number) <= 1;

  // Whether the file that was read before the last one stands right beside this one, by their names: then
  // none came between the two, and this is the one read last. Numbers show a file that was deleted there, dates don't.
  follows(x: Rotated): boolean {
    const up = this.families.get(this.family(x))!;
    return [up, [...up].reverse()].some((l) => (x.name.number < 0 ? this.isBefore(l[l.indexOf(x) - 1]) : this.isNextTo(l[l.indexOf(x) - 1], x)));
  }

  // How sure it is that this reading goes on from the file read last, where only what that one said tells it, and the
  // file before it on record isn't there beside it. The one read last can be gone, and this one, which begins the
  // same, came after it: "ask", when it was made since and no packer did that, when all of these entries stand elsewhere too, or other files begin the same and
  // none shows where they begin to differ. "say", when nothing speaks for that.
  guessed({ fresh: [x], byId, gone }: Reading): "ask" | "say" | undefined {
    const { current, now } = this;
    if (byId || gone === true || this.atLast || this.last !== undefined || current.length === 0) return undefined;
    // In a copy of the private folder no time says anything. A log that was moved goes on, and that is said.
    if (this.on.since === 0n && x === undefined) return this.howSure(x) === "ask" ? "say" : undefined;
    // Never rotated, as far as anybody saw: a log that is written out whole each time. What it holds is on record then,
    // also when somebody deleted the one before it.
    if (x === undefined && this.on.start === 0 && this.on.read.length === 0 && this.files.length === 0) return this.tells(current, { rest: now.entries.slice(current.length) }) && this.isDated(this.on.path, current.length) ? undefined : "say";
    if (x === undefined) {
      const before = [...this.own.keys()].filter(this.isBefore);
      // A number shows that none came in between, or that one is missing. A date doesn't: there what the lines say decides.
      if (before.some((f) => f.name.number === 0 || f.name.number === 1)) return undefined;
      if (before.some((f) => f.name.number > 1)) return "ask";
    } else if (this.follows(x)) return x.name.number < 0 && this.howSure(x) === "ask" ? "say" : undefined;
    return this.howSure(x);
  }

  // Which of these numbered files is the oldest: those on record already have the higher numbers or the lower ones, or
  // their times don't speak against it. Most programs give the oldest the highest number, and some the newest.
  oldestFirst(files: Rotated[]): Pick<Reading, "fresh" | "files" | "unsorted"> {
    const up = { fresh: files, files };
    const down = { fresh: [...files].reverse(), files: [...files].reverse() };
    const full = files.filter((f) => this.entries(f)?.length !== 0);
    if (full.length < 2 || files[0]!.name.number < 0) return up;
    const before = [...this.own].flatMap(([f, r]) => (lengthOf(r) > 0 && this.family(f) === this.family(files[0]!) ? [f.name.number] : []));
    if (before.length > 0 && before.every((n) => files.every((f) => n > f.name.number))) return up;
    if (before.length > 0 && before.every((n) => files.every((f) => n < f.name.number))) return down;
    const timed = full.filter(keepsTime);
    const fits = (l: readonly Rotated[]): boolean => l.every((f, i) => i === 0 || l[i - 1]!.mtime <= latest(f));
    return fits(timed) && !fits([...timed].reverse()) ? up : { ...up, unsorted: true };
  }

  // The files that these readings take for newer ones than the one read last, and that can be older ones, on record
  // already, which were copied or packed anew.
  twice(readings: readonly Pick<Reading, "fresh" | "byId" | "gone">[]): Rotated[] {
    return [...new Set(readings.flatMap(({ fresh, byId, gone }) => (byId || (gone !== true && this.current.length > 0) ? fresh.slice(1) : fresh)))].filter(this.canBeOnRecord);
  }

  // Whether one can be the file that was read last, which isn't here under its own ID. When that one was empty: whether
  // its lines came before, so that they can have come again.
  canBeLast = (f: Rotated): boolean => !this.atLast && this.lastSeen === undefined && (this.current.length > 0 ? this.begins(f, this.current) : !this.tells(this.entries(f)!, { self: f }));

  // Whether a file says nothing but what is on record, as one of the older files does, and neither its ID nor its time
  // shows that it is another one: a rename keeps the ID, and gzip the time.
  private canBeOnRecord = (f: Rotated): boolean => {
    const { since } = this.on;
    const ids = [this.on.file, ...this.on.next, ...this.on.read.map((r) => r.id)];
    const keptIds = since > 0n && [this.now.id, ...this.files.map((g) => g.id)].some((id) => isOwn(id) && ids.includes(id));
    if (keptIds && (f.path.endsWith(".gz") ? isOwn(f.id) && f.mtime < bornAt(f.id) : (isOwn(f.id) ? bornAt(f.id) : f.mtime) >= since)) return false;
    const e = this.entries(f);
    return e !== null && e.length > 0 && this.parts.some((r) => this.begins(f, this.contents(r))) && !this.tells(e, { self: f, most: 0 });
  };

  // Whether no line of the file read last, which this one begins with, has a time, or a number that others of its kind
  // have otherwise. Such lines can come again word for word, also when they came just once until now. So can a few
  // with a number that starts again in each file: another file has the same one, or it is the line's place in its file.
  private canComeAgain(x: Rotated | undefined): boolean {
    const lines = firstLines(x?.path ?? this.on.path);
    const kind = (l: string): string => l.replace(/[0-9a-f]{8,}|\d+/gi, "#");
    const numbers = (l: string): string => (l.match(/\d+/g) ?? []).join(" ");
    const others = [this.on.path, ...this.files.map((f) => f.path)].filter((f) => f !== (x?.path ?? this.on.path)).flatMap(firstLines);
    const all = new Map<string, Set<string>>();
    for (const l of [...lines, ...others]) all.set(kind(l), (all.get(kind(l)) ?? new Set()).add(l));
    const { length } = this.current;
    const again = (l: string, i: number): boolean => length <= 10 && ((this.on.start > 0 && [String(i), String(i + 1)].includes(numbers(l))) || others.some((o) => o !== l && numbers(o) === numbers(l)));
    return !lines.slice(0, length).some((l, i) => /\d\d:\d\d|\d{10}/.test(l) || (all.get(kind(l))!.size > 1 && !again(l, i)));
  }

  // Whether most of the first `n` lines of a file have a date and a time, or a long number where another has another one.
  // Nothing less shows that they can't come again: a count can start again in each file, a time of day each day, and
  // the date of a program's build stands in the line that it begins every file with.
  private isDated(path: string, n: number): boolean {
    const lines = firstLines(path).slice(0, n);
    const long = (l: string): string[] => l.match(/\d{10,}/g) ?? [];
    const dated = lines.filter((l) => /\d{4}-\d\d-\d\d.\d\d:\d\d/.test(l) || (long(l).length > 0 && lines.some((o) => long(o).some((x) => !l.includes(x)))));
    return 2 * dated.length > lines.length;
  }

  private howSure(x: Rotated | undefined): "ask" | "say" {
    const { current, now } = this;
    if (x !== undefined && !x.path.endsWith(".gz") && isOwn(x.id) && this.on.since > 0n && now.id !== this.on.file && bornAt(x.id) >= this.on.since) return "ask"; // made since: not by a rename, nor by copying and emptying
    const more = (e: HashList): HashList => e.slice(current.length);
    if (!this.tells(current, x === undefined ? { rest: more(now.entries) } : { self: x, rest: [now.entries, more(this.entries(x)!)] })) return "ask";
    if (this.canComeAgain(x)) return "ask";
    const alike = [...this.parts.map(this.contents), ...(x === undefined ? [] : [now.entries]), ...this.open.filter((f) => f !== x).map((f) => this.entries(f) ?? new HashList())].filter((e) => e.sameUpTo(current) > 0);
    return alike.length > 0 && alike.every((e) => e.sameUpTo(current) === Math.min(e.length, current.length)) ? "ask" : "say";
  }

  // Whether the file at the log's path begins with lines that say a few things again and again, but for their numbers.
  get isDull(): boolean {
    return new Set(firstLines(this.on.path).slice(0, this.current.length).map((l) => l.replace(/\d+/g, "#"))).size <= 10;
  }

  // Whether that can't be told, so that any answer could leave lines out or put them on record twice.
  isUnclear(readings: readonly Reading[]): boolean {
    // Also when they take it for deleted: the file at the log's path can still be a copy of it.
    const copied: Reading = { fresh: [], files: [], byId: false };
    return readings.some((r) => this.guessed(r) === "ask" || (r.gone === true && this.goesOn && this.guessed(copied) === "ask"));
  }

  // The same for a file that somebody named as the first of those that aren't on record.
  isUnclearAs(path: string): boolean {
    const f = this.files.find((g) => g.path === path);
    if (f !== undefined) return f !== this.last && this.guessed({ fresh: [f], files: [f], byId: false }) === "ask";
    if (this.current.length === 0 || this.last !== undefined || !this.begins({ path }, this.current)) return false;
    return !this.tells(this.current, { rest: [this.now.entries, this.entries({ path })!.slice(this.current.length)] });
  }

  // How many of these files, which somebody named oldest first, are on record already, when `recordOf` says
  // nothing of any: the next one goes on from the entries read last. Undefined when none fits, null when
  // that isn't certain. Named as one of the readings, they are what that says, unless this is a copy of the
  // log: there no time says which of them are on record.
  named(paths: readonly string[], readings: readonly Reading[]): number | null | undefined {
    if (this.on.since > 0n && readings.some((r) => r.fresh.length === paths.length && r.fresh.every((f, i) => f.path === paths[i]))) return 0;
    const parts = this.parts.filter((r) => !this.held.has(r));
    const at = this.last === undefined || this.last.size === 0 ? -1 : paths.indexOf(this.last.path);
    const isPart = (path: string, r: ReadFile): boolean => this.entries({ path })?.length === lengthOf(r) && this.isIn(this.entries({ path })!, r.from);
    const canBeNew = (path: string): boolean => {
      const f = this.files.find((g) => g.path === path);
      return f === undefined || f === this.last || this.isNew(f);
    };
    const fit: number[] = [];
    for (let n = Math.min(paths.length, parts.length); n >= 0; n--) {
      const goesOn = n === paths.length ? this.goesOn : this.begins({ path: paths[n]! }, this.current);
      if ((at < 0 || at === n) && goesOn && paths.slice(0, n).every((p, i) => isPart(p, parts[parts.length - n + i]!)) && paths.slice(n + (this.current.length > 0 ? 1 : 0)).every(canBeNew)) fit.push(n);
    }
    // Who names files has one that is new.
    if (fit.length > 1 && fit[0] === paths.length) fit.shift();
    // All files from entry 1 on, and more: only one place is left for each.
    if (fit.length > 1 && fit[0] === parts.length && fit[0] < paths.length && (this.parts[0]?.from ?? this.on.start) === 0) return fit[0];
    return fit.length > 1 ? null : fit[0];
  }

  // The files here that these leave out, though they can hold lines that aren't on record.
  leftOut(fresh: readonly Rotated[]): Rotated[] {
    const { last } = this;
    return [...this.explain(fresh).left.filter((l) => l.after === 0).map((l) => l.file), ...(last !== undefined && last.size > 0 && !fresh.includes(last) ? [last] : [])].sort(byAge);
  }

  // Copies of the log's newest file that were made since. It can also have been emptied after that.
  get copies(): Rotated[] {
    return [...this.explain([]).known].flatMap(([f, r]) => (r === null && this.on.since > 0n && bornAt(f.id) >= this.on.since ? [f] : [])).sort(byAge);
  }

  // Which part of the record the file at the log's path is, when nothing of it is on record by its ID: one whose
  // own file is gone, such as after a rotation that somebody took back with a copy. Only its time or its ID shows
  // that: a line that came once so far can come again, as from a counter that starts anew in each file. So they are
  // new ones when the last run saw this very file there, empty: what was read before it was moved away or deleted, as
  // it is each day where older files go to an archive. With another file nothing shows which it is.
  cameBack(): { part: ReadFile; lines: number; as: "itself" | "unsure" | "new" } | undefined {
    const { entries: now, time, id } = this.now;
    if (this.current.length > 0 || now.length === 0) return undefined;
    let again: { part: ReadFile; lines: number } | undefined;
    // The log was rotated since when the empty file after that one, or one that nothing is known of, is among the older ones.
    const rotated = (this.lastSeen !== undefined && this.lastSeen.id !== id) || this.files.some((f) => !this.own.has(f) && !this.apart.has(f));
    for (const [i, r] of [...this.parts].reverse().entries()) {
      if (this.held.has(r) || this.open.some((f) => this.begins(f, this.contents(r)))) continue;
      const same = now.sameUpTo(this.contents(r));
      if (same < Math.min(now.length, lengthOf(r))) continue;
      if (same === lengthOf(r) && (isAt(time, r.time) || (isOwn(id) && id === r.id))) return { part: r, lines: same, as: "itself" };
      if (rotated) continue;
      // Programs begin each file with the same line.
      if (!this.tells(now.slice(0, same), { from: 1, rest: now.slice(same) }) && !(i === 0 && same === lengthOf(r) && r === this.on.read.at(-1))) continue;
      if (id !== this.on.file) return { part: r, lines: same, as: "unsure" };
      if (same === lengthOf(r)) again ??= { part: r, lines: same };
    }
    return again === undefined ? undefined : { ...again, as: "new" };
  }

  // The files that are taken for one on record only because they begin with the same lines: neither an ID nor
  // a time shows it, and nothing in the lines that they can't come again. In a copy of the private folder that is so
  // for all of them.
  get supposed(): { file: Rotated; as: ReadFile }[] {
    if (this.on.since === 0n) return [];
    return [...this.own, ...this.explain([]).known].flatMap(([file, as]) =>
      as === null || lengthOf(as) === 0 || file.id === as.id || isAt(file.mtime, as.time) || !this.isNew(file) || this.isDated(file.path, lengthOf(as)) ? [] : [{ file, as }],
    );
  }

  // What is known of each file now, to be kept: nothing has to be found out again as long as it stays so.
  settled(moved: boolean): Pick<Place, "read" | "apart"> {
    const { known } = this.explain([]);
    const read = new Map(this.on.read.map((r) => [r, r]));
    const apart = new Map(this.on.apart.map((a) => [a.id, a]));
    const more = (f: Rotated, than: number): boolean => (this.entries(f)?.length ?? than) > than;
    for (const [f, r] of [...this.own, ...known]) {
      if (r === null) {
        // The log was rotated while it was read: what came since is the older file by now, packed, as often as a copy.
        if (!moved) apart.set(f.id, setApart(f, this.entries(f)));
      }
      // One that holds more than what is on record of it is looked at again each time.
      else if (!unchanged(f, r)) read.set(r, { ...r, ...seenAs(f), ...(more(f, lengthOf(r)) ? { size: 0 } : {}) });
    }
    for (const [f, a] of this.apart) if (!unchanged(f, a)) apart.delete(a.id), apart.set(f.id, { ...a, ...seenAs(f), ...(more(f, a.entries) ? { size: 0 } : {}) });
    for (const [f, plain] of this.twins) if (this.entries(f) !== null && (this.own.has(plain) || known.has(plain) || this.apart.has(plain))) apart.set(f.id, setApart(f, this.entries(f)));
    // Empty ones that nobody saw at the log's path: what they still get came before what is next.
    const empty = this.files.filter((f) => f !== this.last && !this.own.has(f) && !this.apart.has(f) && !this.twins.has(f) && this.entries(f)?.length === 0).sort(byAge);
    return { read: [...read.values(), ...empty.map((f) => ({ ...seenAs(f), from: this.on.start, to: this.on.start }))], apart: [...apart.values()].slice(-1000) };
  }
}

const seenAs = (f: Rotated): Pick<ReadFile, "id" | "time" | "size"> => ({ id: f.id, time: String(f.mtime), size: f.size });
export const setApart = (f: Rotated, e: HashList | null): SetApart => ({ ...seenAs(f), entries: e?.length ?? 0, sum: e === null ? "" : sumOf(e) });

// Of lines that came to an older file when the entries after it were on record already.
export const lateText = (file: string, path: string, after?: number): string =>
  `Lines were still written to ${file} after the log had moved on. They have no receipts, and a check of all files reads CHANGED from there. Move them${after === undefined ? "" : `, all but the first ${after === 1 ? "line" : `${after} lines`} of that file,`} from there to the end of ${quoted(basename(path))}: then they get theirs. Make the program reopen its log at rotation.`;

const lines = (n: number): string => (n === 1 ? "1 line" : `${n} lines`);
function leftText({ file, lines: n, after, apart, as }: Left, path: string, was: boolean, other: boolean): string {
  const name = quoted(basename(file.path));
  const elsewhere = `If that file ${other ? `is another log, such as another agent's, give it its own record: chirindo witness ${inCommand(join(dirname(path), relative(dirname(resolve(path)), file.path)))}\nIf it isn't part of any log` : "isn't part of the log"}, move it to another folder.`;
  if (n === 0) return `${name} can't be read here, so nobody knows whether what it holds is on record. Unpack it, or pack it with gzip. ${elsewhere}`;
  if (after > 0 && !apart) return lateText(name, path, after);
  const part = as === undefined ? 0 : lengthOf(as);
  const from = (k: number): string => (k === 1 ? `entry ${as!.to}` : `entries ${as!.from + 1} to ${as!.to}`);
  if (as !== undefined && n > part) return `${name} holds ${lines(n - part)} that ${n - part === 1 ? "isn't" : "aren't"} on record, behind the first ${part === 1 ? "line" : lines(part)}: what stands there is on record as ${from(part)}, of a file that isn't there. If it is that file, move the rest from there to the end of ${quoted(basename(path))}. If ${part === 1 ? "that line" : "those lines"} came again, move all of them. ${elsewhere}`;
  if (as !== undefined) return `${name} says what is on record as ${from(n)}, of a file that isn't there, and has another time. If it is that file, move it to another folder: all of it is on record. If ${n === 1 ? "this line" : "these lines"} came again, move ${n === 1 ? "it" : "them"} from there to the end of ${quoted(basename(path))}.`;
  return `${name} holds ${lines(n)} that ${n === 1 ? "isn't" : "aren't"} on record${apart ? `, behind the first ${after === 1 ? "line" : lines(after)}: that file isn't part of the record, and ${n === 1 ? "this line came" : "these came"} since it began` : ""}.${was ? " It was on record with other lines: if it was changed since, put it back as it was." : ""} If ${n === 1 ? "it belongs" : "they belong"} to the log, move ${n === 1 ? "it" : "them"} from there to the end of ${quoted(basename(path))}. ${elsewhere}`;
}

// The only place that says whether everything is on record: every line in every file that by its name belongs
// to the log, but for what was set apart and is as it was. Empty when it is; else what isn't, file by file.
export function leftOver(path: string): string[] {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return [];
  const id = loadIdentity(dir);
  const place = readPlace(dir, id);
  if (place.file === null) return [];
  const now = statSync(path, { bigint: true, throwIfNoEntry: false });
  const size = keptEntries(dir);
  const contents = (from: number, to: number): HashList => keptContents(dir, from, to);
  const all = rotatedFiles(path);
  const older = all.find((f) => f.id === place.file);
  const files = all.filter((f) => f.ino !== now?.ino);
  const beside = new Beside({ ...place, path, size, since: BigInt(place.since), contents }, files, { id: place.file, time: 0n, entries: contents(place.start, size) });
  const { known, left } = beside.explain([]);
  // Newer files wait for the one that is still being read.
  const wait = now === undefined || fileId(now) !== place.file ? [...beside.strangers.filter((f) => (known.get(f) ?? null) === null && (older === undefined || later(f, older) || latest(f) >= BigInt(place.since))).map((f) => f.path), ...(now !== undefined && now.size > 0n ? [path] : [])] : [];
  return [
    ...left.filter((l) => !wait.includes(l.file.path)).map((l) => leftText(l, path, isOwn(l.file.id) && place.read.some((r) => r.id === l.file.id && lengthOf(r) > 0), beside.maybeOther(l.file))),
    ...(wait.length > 0 ? [`NOT ALL: the entries in ${wait.map((f) => quoted(basename(f))).join(", ")} aren't on record yet: ${between(older === undefined ? undefined : statSync(older.path, { throwIfNoEntry: false }))}. Run this again then.`] : []),
  ];
}

// Why the entries of a new file wait for the one before it.
export function between(older: Stats | undefined): string {
  const heldBy = older === undefined ? null : writerOf(older);
  return heldBy === null
    ? "the log was rotated a moment ago, and its program may still write to the older file. What stands in the new one goes on record after that"
    : `the log was rotated, and process ${heldBy} still has the older file open for writing. A line that it adds there comes before those in the new file, so none of these goes on record until it has reopened the log or ended`;
}
