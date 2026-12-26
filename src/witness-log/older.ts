import { relative } from "node:path";
import { firstOf, readable, rotatedFiles, type Entries } from "./files.js";
import { look, pause } from "./limit.js";
import { byAge } from "./rotation.js";
import { hasState, loadIdentity, readPlace, startsOf, stateDirFor } from "./state.js";
import { keptContents, keptEntries } from "./store.js";
import { HASH, type HashList } from "./tree.js";

export interface OlderPart {
  path: string;
  late: boolean; // lines were added to it when the entries after it were on record already
}
interface Older {
  path: string;
  id: string;
  hashes: Entries;
  times?: Map<number, number>; // how often it says each entry: see shared()
}
const olderBeside = (path: string): Older[] => rotatedFiles(path).sort(byAge).map((f) => ({ path: f.path, id: f.id, hashes: readable(f.path) }));

// The log's older files, oldest first, as far as their names and contents still tell: one in which
// something was changed since is still that file.
export function olderParts(path: string): OlderPart[] {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return [];
  const id = loadIdentity(dir);
  const place = readPlace(dir, id);
  const { start, file } = place;
  const starts = startsOf(place);
  const ids = place.read.filter((r) => r.to > r.from).map((r) => r.id);
  const all = olderBeside(path);
  const kept = keptEntries(dir); // fewer where that file was damaged: then nothing tells which file the others were
  const parts = starts.map((from, i) => ({ from, to: Math.max(from, starts[i + 1] ?? start) }));
  const erased = id.erased.size > 0;
  const out = new Map<number, OlderPart>();
  // Rotated since the last receipt: what is on record of the newest file is in an older one now.
  const moved = all.length === 0 ? undefined : movedFile(path, firstOf(path), all);
  if (moved !== undefined) out.set(parts.length, { path: take(all, all.findIndex((f) => f.path === moved.path)), late: false });
  // From the newest on, each file once: two can say the same.
  for (const [i, { from, to }] of [...parts.entries()].reverse()) {
    // Read only when one of them can say it: there can be a thousand parts, and one can be long.
    look();
    if (to > kept) continue;
    const first = to === from ? undefined : keptContents(dir, from, from + 1).at(0);
    if (!all.some((f) => f.hashes.length >= to - from && (first === undefined || erased || f.hashes.has(0, first)))) continue;
    const want = keptContents(dir, from, to);
    const says = all.map((f) => (f.hashes.kept(from + 1, id.erased).sameUpTo(want) === want.length ? f.hashes.length - want.length : -1));
    const own = all.findIndex((f, k) => f.id === ids[i] && says[k]! >= 0);
    const at = own >= 0 ? own : says.includes(0) ? says.lastIndexOf(0) : says.reduce((last, more, k) => (more > 0 && all[k]!.id !== file ? k : last), -1);
    if (at >= 0) out.set(i, { path: take(all, at), late: says[at]! > 0 });
  }
  for (const [i, { from, to }] of parts.entries()) {
    if (out.has(i) || to === from || to > kept || !all.some((f) => 2 * f.hashes.length >= to - from)) continue;
    const alike = shared(all, dir, from, to);
    const most = alike.reduce((a, b) => Math.max(a, b), 0);
    if (2 * most >= to - from) out.set(i, { path: take(all, alike.indexOf(most)), late: false });
  }
  return [...out].sort(([a], [b]) => a - b).map(([, p]) => ({ ...p, path: relative(process.cwd(), p.path) }));
}

export const olderFiles = (path: string): string[] => olderParts(path).map((p) => p.path);

const take = (all: Older[], at: number): string => all.splice(at, 1)[0]!.path;

// How many entries of each file are among those on record from `from` to `to`. By the first six bytes of
// their hashes: enough to tell which file it was, and quick.
function shared(all: readonly Older[], dir: string, from: number, to: number): number[] {
  const out = all.map(() => 0);
  const met = new Set<number>();
  for (let at = from; at < to; at += STEP) {
    const { bytes } = keptContents(dir, at, Math.min(to, at + STEP));
    for (let i = 0; i < bytes.length; i += HASH) {
      pause();
      const h = bytes.readUIntBE(i, 6);
      if (met.has(h)) continue;
      all.forEach((f, k) => {
        const n = (f.times ??= timesOf(f.hashes)).get(h);
        if (n === undefined) return;
        out[k]! += n;
        met.add(h);
      });
    }
  }
  return out;
}
const STEP = 1 << 16;

function timesOf({ bytes }: HashList): Map<number, number> {
  const out = new Map<number, number>();
  for (let i = 0; i < bytes.length; i += HASH) {
    pause();
    const h = bytes.readUIntBE(i, 6);
    out.set(h, (out.get(h) ?? 0) + 1);
  }
  return out;
}

// The file beside the log that begins with what is on record of its newest one, when the log itself
// says something else now, and after how many entries it begins. Nobody noted that rotation yet.
// `now`: the log's entries, or the first of them.
export function movedFile(path: string, now: Entries, beside = olderBeside(path)): { path: string; from: number; hashes: HashList } | undefined {
  const dir = stateDirFor(path);
  const id = loadIdentity(dir);
  const { start, file } = readPlace(dir, id);
  if (!beside.some((f) => f.hashes.length >= keptEntries(dir) - start)) return undefined;
  const want = keptContents(dir, start);
  if (want.length === 0 || now.kept(start + 1, id.erased).sameUpTo(want) > 0) return undefined;
  const was = beside.map((f) => ({ path: f.path, id: f.id, from: start, hashes: f.hashes.kept(start + 1, id.erased) })).filter((f) => f.hashes.sameUpTo(want) === want.length);
  return was.length === 1 ? was[0] : was.find((f) => f.id === file); // two can say the same
}
