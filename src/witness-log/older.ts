import { relative } from "node:path";
import { firstOf, readable, rotatedFiles, type Entries } from "./files.js";
import { byAge } from "./rotation.js";
import { hasState, loadIdentity, readPlace, startsOf, stateDirFor } from "./state.js";
import { keptContents } from "./store.js";
import type { HashList } from "./tree.js";

export interface OlderPart {
  path: string;
  late: boolean; // lines were added to it when the entries after it were on record already
}
interface Older {
  path: string;
  id: string;
  hashes: Entries;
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
  const parts = starts.map((from, i) => ({ from, want: keptContents(dir, from, starts[i + 1] ?? start) }));
  const out = new Map<number, OlderPart>();
  // Rotated since the last receipt: what is on record of the newest file is in an older one now.
  const moved = all.length === 0 ? undefined : movedFile(path, firstOf(path), all);
  if (moved !== undefined) out.set(parts.length, { path: take(all, all.findIndex((f) => f.path === moved.path)), late: false });
  // From the newest on, each file once: two can say the same.
  for (const [i, { from, want }] of [...parts.entries()].reverse()) {
    const says = all.map((f) => (f.hashes.kept(from + 1, id.erased).sameUpTo(want) === want.length ? f.hashes.length - want.length : -1));
    const own = all.findIndex((f, k) => f.id === ids[i] && says[k]! >= 0);
    const at = own >= 0 ? own : says.includes(0) ? says.lastIndexOf(0) : says.reduce((last, more, k) => (more > 0 && all[k]!.id !== file ? k : last), -1);
    if (at >= 0) out.set(i, { path: take(all, at), late: says[at]! > 0 });
  }
  for (const [i, { from, want }] of parts.entries()) {
    if (out.has(i) || want.length === 0) continue;
    const has = new Set(all.length === 0 ? [] : each(want));
    const alike = all.map((f) => each(f.hashes.kept(from + 1, id.erased)).filter((h) => has.has(h)).length);
    const most = alike.reduce((a, b) => Math.max(a, b), 0);
    if (2 * most >= want.length) out.set(i, { path: take(all, alike.indexOf(most)), late: false });
  }
  return [...out].sort(([a], [b]) => a - b).map(([, p]) => ({ ...p, path: relative(process.cwd(), p.path) }));
}

export const olderFiles = (path: string): string[] => olderParts(path).map((p) => p.path);

const take = (all: Older[], at: number): string => all.splice(at, 1)[0]!.path;
const each = (l: HashList): string[] => Array.from({ length: l.length }, (_, i) => l.at(i).toString("latin1"));

// The file beside the log that begins with what is on record of its newest one, when the log itself
// says something else now, and after how many entries it begins. Nobody noted that rotation yet.
// `now`: the log's entries, or the first of them.
export function movedFile(path: string, now: Entries, beside = olderBeside(path)): { path: string; from: number; hashes: HashList } | undefined {
  const dir = stateDirFor(path);
  const id = loadIdentity(dir);
  const { start, file } = readPlace(dir, id);
  const want = keptContents(dir, start);
  if (want.length === 0 || now.kept(start + 1, id.erased).sameUpTo(want) > 0) return undefined;
  const was = beside.map((f) => ({ path: f.path, id: f.id, from: start, hashes: f.hashes.kept(start + 1, id.erased) })).filter((f) => f.hashes.sameUpTo(want) === want.length);
  return was.length === 1 ? was[0] : was.find((f) => f.id === file); // two can say the same
}
