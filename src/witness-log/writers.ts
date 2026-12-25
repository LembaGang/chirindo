import { readFileSync, readdirSync, statSync, type Stats } from "node:fs";
import { quoted } from "./say.js";

// The files that processes have open for writing, as far as that can be seen.
function* openFiles(): Generator<{ pid: string; st: Stats }> {
  const list = (dir: string): string[] => {
    try {
      return readdirSync(dir);
    } catch {
      return []; // gone, not ours to look at, or not Linux
    }
  };
  for (const pid of list("/proc").filter((p) => /^\d+$/.test(p))) {
    for (const fd of list(`/proc/${pid}/fd`)) {
      try {
        const st = statSync(`/proc/${pid}/fd/${fd}`);
        if (!st.isFile()) continue;
        const how = Number.parseInt(/^flags:\s*(\d+)/m.exec(readFileSync(`/proc/${pid}/fdinfo/${fd}`, "utf8"))?.[1] ?? "0", 8) & 3;
        if (how !== 0) yield { pid, st };
      } catch {
        /* closed meanwhile */
      }
    }
  }
}

// Which process has this file open for writing: its number, and its name when that is known.
export function writerOf({ ino, dev }: Stats): string | null {
  for (const f of openFiles()) {
    if (f.st.ino !== ino || f.st.dev !== dev) continue;
    try {
      return `${f.pid} (${quoted(readFileSync(`/proc/${f.pid}/comm`, "utf8").trim())})`;
    } catch {
      return f.pid;
    }
  }
  return null;
}

// After a rename, programs go on writing to the old file until they reopen the log.
export const ROTATE_GRACE_MS = 5_000;

// Whether a program may still write to a file that isn't at the log's path any more: one has it
// open, or it was renamed or written to a moment ago.
export function stillWritten(path: string): boolean {
  const st = statSync(path, { throwIfNoEntry: false });
  if (st === undefined || path.endsWith(".gz")) return false;
  const ago = Date.now() - Math.max(st.ctimeMs, st.mtimeMs);
  return (ago >= 0 && ago < ROTATE_GRACE_MS) || writerOf(st) !== null;
}
