import { relative } from "node:path";
import { firstOf, readable, rotatedFiles, type Entries } from "./files.js";
import { byAge } from "./rotation.js";
import { hasState, loadIdentity, readPlace, stateDirFor } from "./state.js";
import { keptContents } from "./store.js";
import type { HashList } from "./tree.js";

interface Older {
  path: string;
  hashes: Entries;
}
const olderBeside = (path: string): Older[] => rotatedFiles(path).sort(byAge).map((f) => ({ path: f.path, hashes: readable(f.path) }));

// The log's older files, oldest first, as far as their names and contents still tell: one in which
// something was changed since is still that file.
export function olderFiles(path: string): string[] {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return [];
  const id = loadIdentity(dir);
  const { start, starts } = readPlace(dir, id);
  const all = olderBeside(path);
  const parts = starts.map((from, i) => ({ from, want: keptContents(dir, from, starts[i + 1] ?? start) }));
  const out = new Map<number, string>();
  // Rotated since the last receipt: what is on record of the newest file is in an older one now.
  const moved = all.length === 0 ? undefined : movedFile(path, firstOf(path), all);
  if (moved !== undefined) out.set(parts.length, take(all, all.findIndex((f) => f.path === moved.path)));
  // From the newest on, each file once: two can say the same.
  for (const [i, { from, want }] of [...parts.entries()].reverse()) {
    let at = all.length - 1;
    while (at >= 0 && !(all[at]!.hashes.length === want.length && all[at]!.hashes.kept(from + 1, id.erased).bytes.equals(want.bytes))) at--;
    if (at >= 0) out.set(i, take(all, at));
  }
  for (const [i, { from, want }] of parts.entries()) {
    if (out.has(i) || want.length === 0) continue;
    const has = new Set(all.length === 0 ? [] : each(want));
    const alike = all.map((f) => each(f.hashes.kept(from + 1, id.erased)).filter((h) => has.has(h)).length);
    const most = alike.reduce((a, b) => Math.max(a, b), 0);
    if (2 * most >= want.length) out.set(i, take(all, alike.indexOf(most)));
  }
  return [...out].sort(([a], [b]) => a - b).map(([, f]) => relative(process.cwd(), f));
}

const take = (all: Older[], at: number): string => all.splice(at, 1)[0]!.path;
const each = (l: HashList): string[] => Array.from({ length: l.length }, (_, i) => l.at(i).toString("latin1"));

// The file beside the log that begins with what is on record of its newest one, when the log itself
// says something else now, and after how many entries it begins. Nobody noted that rotation yet.
// `now`: the log's entries, or the first of them.
export function movedFile(path: string, now: Entries, beside = olderBeside(path)): { path: string; from: number; hashes: HashList } | undefined {
  const dir = stateDirFor(path);
  const id = loadIdentity(dir);
  const { start } = readPlace(dir, id);
  const want = keptContents(dir, start);
  if (want.length === 0 || now.kept(start + 1, id.erased).sameUpTo(want) > 0) return undefined;
  const was = beside.map((f) => ({ path: f.path, from: start, hashes: f.hashes.kept(start + 1, id.erased) })).filter((f) => f.hashes.sameUpTo(want) === want.length);
  return was.length === 1 ? was[0] : undefined;
}
