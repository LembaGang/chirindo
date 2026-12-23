import { relative } from "node:path";
import { readable, rotatedFiles } from "./files.js";
import { byAge } from "./rotation.js";
import { hasState, loadIdentity, readPlace, stateDirFor } from "./state.js";
import { keptContents } from "./store.js";

// The log's older files, oldest first, as far as their names and contents still tell.
export function olderFiles(path: string): string[] {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return [];
  const id = loadIdentity(dir);
  const { logId } = id;
  const { start, starts } = readPlace(dir, id);
  const all = starts.length === 0 ? [] : rotatedFiles(path).sort(byAge).map((f) => ({ path: f.path, hashes: readable(f.path) }));
  const out: string[] = [];
  // From the newest on, each file once: two can say the same.
  for (let i = starts.length - 1; i >= 0; i--) {
    const from = starts[i]!;
    const want = keptContents(dir, from, starts[i + 1] ?? start);
    let at = all.length - 1;
    while (at >= 0 && !(all[at]!.hashes.length === want.length && all[at]!.hashes.kept(from + 1, logId).bytes.equals(want.bytes))) at--;
    if (at >= 0) out.unshift(relative(process.cwd(), all.splice(at, 1)[0]!.path));
  }
  return out;
}
