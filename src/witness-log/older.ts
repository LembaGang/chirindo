import { relative } from "node:path";
import { readable, rotatedFiles } from "./files.js";
import { hasState, loadIdentity, readPlace, stateDirFor } from "./state.js";
import { keptContents } from "./store.js";

// The log's older files, oldest first, as far as their names and contents still tell.
export function olderFiles(path: string): string[] {
  const dir = stateDirFor(path);
  if (!hasState(dir)) return [];
  const id = loadIdentity(dir);
  const { logId } = id;
  const { start, starts } = readPlace(dir, id);
  const all = starts.length === 0 ? [] : rotatedFiles(path).map((f) => ({ path: f.path, hashes: readable(f.path) }));
  return starts.flatMap((from, i) => {
    const want = keptContents(dir, from, starts[i + 1] ?? start);
    const f = all.find((x) => x.hashes.length === want.length && x.hashes.kept(from + 1, logId).bytes.equals(want.bytes));
    return f === undefined ? [] : [relative(process.cwd(), f.path)];
  });
}
