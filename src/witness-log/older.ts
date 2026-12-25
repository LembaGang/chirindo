import { relative } from "node:path";
import { readable, rotatedFiles } from "./files.js";
import { byAge } from "./rotation.js";
import { hasState, loadIdentity, readPlace, stateDirFor } from "./state.js";
import { keptContents } from "./store.js";

export interface OlderPart {
  path: string;
  late: boolean; // lines were added to it when the entries after it were on record already
}

// The log's older files, oldest first, as far as their names and contents still tell.
export function olderParts(path: string): OlderPart[] {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return [];
  const id = loadIdentity(dir);
  const { start, starts, file } = readPlace(dir, id);
  const all = starts.length === 0 ? [] : rotatedFiles(path).sort(byAge).map((f) => ({ path: f.path, id: f.id, hashes: readable(f.path) }));
  const out: OlderPart[] = [];
  // From the newest on, each file once: two can say the same.
  for (let i = starts.length - 1; i >= 0; i--) {
    const from = starts[i]!;
    const want = keptContents(dir, from, starts[i + 1] ?? start);
    const says = all.map((f) => (f.hashes.kept(from + 1, id.erased).sameUpTo(want) === want.length ? f.hashes.length - want.length : -1));
    const at = says.includes(0) ? says.lastIndexOf(0) : says.reduce((last, more, k) => (more > 0 && all[k]!.id !== file ? k : last), -1);
    if (at >= 0) out.unshift({ path: relative(process.cwd(), all.splice(at, 1)[0]!.path), late: says[at]! > 0 });
  }
  return out;
}

export const olderFiles = (path: string): string[] => olderParts(path).map((p) => p.path);
