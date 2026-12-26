// Which of the files beside a log are parts of it, after a time in which nothing watched it. Each is
// explained: it is on record, by its ID, by its time or by what it says; or it was set apart; or it is new.
// A way in which the files can go on from the record is a `Reading`. It counts only when it leaves none
// unexplained and puts nothing on record twice. When more than one does, whoever runs the log has to say
// which. What no reading explains is named, and never passed over.

import { createHash } from "node:crypto";
import { statSync, type Stats } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { Entries, entriesOf, fileId, later, rotatedFiles, surelyOurs, type Rotated } from "./files.js";
import { quoted } from "./say.js";
import { hasState, loadIdentity, readPlace, stateDirFor, type Place, type ReadFile, type SetApart } from "./state.js";
import { atOnce, keptContents, keptEntries } from "./store.js";
import { HashList } from "./tree.js";
import { writerOf } from "./writers.js";

// The entries on record, and the files that held them.
export interface OnRecord extends Pick<Place, "start" | "file" | "next" | "read" | "apart" | "names" | "written"> {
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
  readonly others: Rotated[]; // named like an older file, with a record of their own: other logs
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
  private readonly lastSeen: Rotated | undefined; // by its ID the file read last, whatever it says
  private readonly last: Rotated | undefined; // the file read last, known in the same way
  private readonly atLast: boolean; // that one is at the log's path
  private readonly goesOn: boolean; // what is there begins with the entries read last
  private readonly rest: HashList; // and what it says beyond them
  private readonly open: Rotated[]; // the other files that hold something
  private readonly ours: Set<string>;
  private readonly kinds: Set<string>; // the names that rotation gave this log's files

  constructor(
    private readonly on: OnRecord,
    around: readonly Rotated[],
    private readonly now: Newest,
  ) {
    this.parts = on.read.filter((r) => lengthOf(r) > 0);
    this.current = on.contents(on.start, on.size);
    // agent-1.log beside agent.log, with a record of its own, is another agent's log, unless rotation gives
    // this one's files such names: then somebody has made a record for an older file.
    const isMine = (f: Rotated): boolean => f.id === on.file || f.id === now.id || on.read.some((r) => r.id === f.id) || (this.current.length > 0 && isAt(f.mtime, on.written) && this.begins(f, this.current)) || this.parts.some((r) => isAt(f.mtime, r.time) && this.begins(f, this.contents(r)));
    this.kinds = new Set([...on.names, ...around.filter(isMine).map(this.family)]);
    this.others = around.filter((f) => this.maybeOther(f) && hasState(stateDirFor(f.path)));
    const files = around.filter((f) => !this.others.includes(f));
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
    // A name inside which a number stands may be another log's, unless a file of this one has such a name.
    const mine = [...this.own.keys(), ...[this.last, self].filter((f) => f !== undefined)];
    this.ours = new Set([...on.names, ...[...this.files.filter((f) => surelyOurs(f) || (this.current.length > 0 && this.open.includes(f) && this.begins(f, this.current))), ...mine].map(this.family)]);
  }

  // How a file's name was made, and in which folder beside the log.
  private family = (f: Rotated): string => `${relative(dirname(resolve(this.on.path)), dirname(f.path))}\n${f.name.how}`;

  // Whether a file can be another agent's log, going by its name: agent-1.log beside agent.log.
  maybeOther = (f: Rotated): boolean => !surelyOurs(f) && !f.path.endsWith(".gz") && !this.kinds.has(this.family(f));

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
    for (const f of this.open.filter((x) => !fresh.includes(x) && this.ours.has(this.family(x)))) {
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
      const as = r !== undefined || e === null || this.isNext(f) ? undefined : newest(this.parts, (x) => !held.has(x) && e.length === lengthOf(x) && this.begins(f, this.contents(x)));
      if (e !== null) left.push({ file: f, lines: e.length - after, after, apart: false, as });
      else if (r === undefined) left.push({ file: f, lines: 0, after: 0, apart: false });
    }
    for (const [f, after, apart] of [...[...this.own].map(([f, r]) => [f, lengthOf(r), false] as const), ...[...this.apart].map(([f, a]) => [f, a.entries, true] as const)]) {
      if (!this.ours.has(this.family(f)) || [...this.on.read, ...this.on.apart].some((r) => unchanged(f, r))) continue;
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
    return [...this.open, ...(this.last !== undefined && this.last.size > 0 && this.last.id !== this.on.file ? [this.last] : [])].filter((f) => this.ours.has(this.family(f)));
  }

  // Whether the file read last is here, under an older file's name.
  get hasLast(): boolean {
    return this.last !== undefined && this.last.size > 0;
  }

  // The ways in which the files go on from the record. None: nothing here does.
  readings(): Reading[] {
    const all: (Reading & { left: Left[]; sure: boolean })[] = [];
    const empty = this.current.length === 0;
    // One that is a copy of the file read last, or that file, emptied since.
    const canBeLast = (f: Rotated): boolean => (!this.atLast || (bornAt(f.id) >= this.on.since && (empty || !this.tells(this.current)))) && (empty ? this.isNew(f) : this.wasWritten(f));
    const { last } = this;
    if (this.goesOn && last === undefined) all.push({ fresh: [], files: [], byId: this.atLast, left: this.explain([]).left, sure: this.atLast || (!empty && this.tells(this.current)) });
    for (const [name, up] of this.families) {
      // Without any entry to go by, a name inside which a number stands may be another log's.
      if (!this.ours.has(name) && !up.some((f) => latest(f) >= this.on.since)) continue;
      // Some programs give the newest file the highest number.
      for (const files of up[0]!.name.number >= 0 && up.length > 1 ? [up, [...up].reverse()] : [up]) {
        for (const [i, x] of files.entries()) {
          if (x !== last && ((last !== undefined && !empty) || !this.open.includes(x) || this.entries(x) === null || !canBeLast(x))) continue;
          const after = files.slice(i + 1);
          const fresh = [x, ...after.filter((f) => this.open.includes(f) || (f === last && f.size > 0))];
          // None of these is on record or was missed, and none that was seen after the one read last is left out.
          if (after.some((f) => this.own.has(f) && lengthOf(this.own.get(f)!) > 0) || fresh.slice(1).some((f) => f !== last && !this.isNew(f))) continue;
          if ([...this.open, ...(last !== undefined && last.size > 0 ? [last] : [])].some((f) => (f === last || this.on.next.includes(f.id)) && !fresh.includes(f))) continue;
          const older = files.slice(0, i);
          const { left } = this.explain(fresh, older);
          const sure = (x === last || older.some((f) => this.held.has(this.own.get(f)!)) || x.name.number < 0 || files.length === 1) && left.every((l) => older.includes(l.file));
          const same = all.find((r) => r.fresh.length === fresh.length && r.fresh.every((f, k) => f === fresh[k]));
          if (same === undefined) all.push({ fresh, files: [x, ...after.filter((f) => fresh.includes(f) || (f.size === 0 && !this.own.has(f)))], byId: x === last, left, sure });
          else same.sure ||= sure;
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
      const after = [...this.families].map(([name, up]) => ({ name, fresh: up.filter(came) })).filter(({ fresh }) => fresh.length > 0);
      // Before any rotation was seen, a name inside which a number stands doesn't say whose file it is: then it is asked.
      const ours = after.filter(({ name }) => this.ours.has(name));
      for (const { fresh } of ours.length > 0 ? ours : after) if (fresh.every(this.isNew) && (!again || guess || fresh.every((f) => this.entries(f)?.length === 0))) all.push({ fresh, files: fresh, byId: false, gone: true, left: this.explain(fresh).left, sure: false });
    }
    const clean = all.filter((r) => r.left.every((l) => l.after > 0));
    const some = clean.length > 0 ? clean : all.filter((r) => r.sure);
    // Copies of one file: the one that was written last.
    const says = (r: Reading): Buffer | undefined => (r.fresh.length === 1 ? this.entries(r.fresh[0]!)!.bytes : undefined);
    if (some.length > 1 && some.every((r) => says(r)?.equals(says(some[0]!) ?? Buffer.alloc(0)))) return [some.reduce((a, b) => (b.fresh[0]!.mtime > a.fresh[0]!.mtime ? b : a))];
    return some;
  }

  // How sure it is that this reading goes on from the file read last, where only what that one said tells it, and the
  // file before it on record isn't there beside it. The one read last can be gone, and this one, which begins the
  // same, came after it: "ask", when it was made since and no packer did that, when all of these entries stand elsewhere too, or other files begin the same and
  // none shows where they begin to differ. "say", when nothing speaks for that.
  guessed({ fresh: [x], byId, gone }: Reading): "ask" | "say" | undefined {
    const { current, now } = this;
    if (byId || gone === true || this.atLast || this.last !== undefined || current.length === 0 || this.on.since === 0n) return undefined;
    const before = (f: Rotated | undefined): boolean => f !== undefined && this.own.has(f) && lengthOf(this.own.get(f)!) > 0 && this.own.get(f)!.to === this.on.start;
    const up = x === undefined ? [] : this.families.get(this.family(x))!;
    if (x === undefined ? [...this.own.keys()].some(before) : [up, [...up].reverse()].some((l) => before(l[l.indexOf(x) - 1]))) return undefined;
    if (x !== undefined && !x.path.endsWith(".gz") && isOwn(x.id) && now.id !== this.on.file && bornAt(x.id) >= this.on.since) return "ask"; // made since: not by a rename, nor by copying and emptying
    const more = (e: HashList): HashList => e.slice(current.length);
    if (!this.tells(current, x === undefined ? { rest: more(now.entries) } : { self: x, rest: [now.entries, more(this.entries(x)!)] })) return "ask";
    const alike = [...this.parts.map(this.contents), ...(x === undefined ? [] : [now.entries]), ...this.open.filter((f) => f !== x).map((f) => this.entries(f) ?? new HashList())].filter((e) => e.sameUpTo(current) > 0);
    return alike.length > 0 && alike.every((e) => e.sameUpTo(current) === Math.min(e.length, current.length)) ? "ask" : "say";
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
  // own file is gone, such as after a rotation that somebody took back with a copy. Null when it could also
  // be a new file that begins the same.
  cameBack(): ReadFile | null | undefined {
    const { entries: now, time, id } = this.now;
    if (this.current.length > 0 || now.length === 0) return undefined;
    // The log was rotated since when the empty file after that one, or one that nothing is known of, is among the older ones.
    const rotated = (this.lastSeen !== undefined && this.lastSeen.id !== id) || this.files.some((f) => !this.own.has(f) && !this.apart.has(f));
    for (const [i, r] of [...this.parts].reverse().entries()) {
      if (this.held.has(r) || this.open.some((f) => this.begins(f, this.contents(r)))) continue;
      const same = now.sameUpTo(this.contents(r));
      if (same < Math.min(now.length, lengthOf(r))) continue;
      if (isAt(time, r.time) && same === lengthOf(r)) return r;
      if (rotated) continue;
      // Programs begin each file with the same line.
      if (this.tells(now.slice(0, same), { from: 1, rest: now.slice(same) })) return r;
      if (i === 0 && same === lengthOf(r) && r === this.on.read.at(-1)) return null;
    }
    return undefined;
  }

  // What is known of each file now, to be kept: nothing has to be found out again as long as it stays so.
  settled(moved: boolean): Pick<Place, "read" | "apart" | "names"> {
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
    const empty = this.files.filter((f) => this.ours.has(this.family(f)) && f !== this.last && !this.own.has(f) && !this.apart.has(f) && !this.twins.has(f) && this.entries(f)?.length === 0).sort(byAge);
    return { read: [...read.values(), ...empty.map((f) => ({ ...seenAs(f), from: this.on.start, to: this.on.start }))], apart: [...apart.values()].slice(-1000), names: [...new Set([...this.on.names, ...[...this.own.keys(), ...[...known].flatMap(([f, r]) => (r === null ? [] : [f]))].map(this.family)])] };
  }
}

const seenAs = (f: Rotated): Pick<ReadFile, "id" | "time" | "size"> => ({ id: f.id, time: String(f.mtime), size: f.size });
export const setApart = (f: Rotated, e: HashList | null): SetApart => ({ ...seenAs(f), entries: e?.length ?? 0, sum: e === null ? "" : sumOf(e) });

// Of lines that came to an older file when the entries after it were on record already.
export const lateText = (file: string, path: string, after?: number): string =>
  `Lines were still written to ${file} after the log had moved on. They have no receipts, and a check of all files reads CHANGED from there. Move them${after === undefined ? "" : `, all but the first ${after === 1 ? "line" : `${after} lines`} of that file,`} from there to the end of ${quoted(basename(path))}: then they get theirs. Make the program reopen its log at rotation.`;

const lines = (n: number): string => (n === 1 ? "1 line" : `${n} lines`);
function leftText({ file, lines: n, after, apart, as }: Left, path: string, was: boolean): string {
  const name = quoted(basename(file.path));
  const elsewhere = "If that file isn't part of the log, move it to another folder.";
  if (n === 0) return `${name} can't be read here, so nobody knows whether what it holds is on record. Unpack it, or pack it with gzip. ${elsewhere}`;
  if (after > 0 && !apart) return lateText(name, path, after);
  if (as !== undefined) return `${name} says what is on record as ${n === 1 ? `entry ${as.to}` : `entries ${as.from + 1} to ${as.to}`}, of a file that isn't there, and has another time. If it is that file, move it to another folder: all of it is on record. If ${n === 1 ? "this line" : "these lines"} came again, move ${n === 1 ? "it" : "them"} from there to the end of ${quoted(basename(path))}.`;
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
    ...left.filter((l) => !wait.includes(l.file.path)).map((l) => leftText(l, path, isOwn(l.file.id) && place.read.some((r) => r.id === l.file.id && lengthOf(r) > 0))),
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
