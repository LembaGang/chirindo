import { readFileSync, readdirSync, readlinkSync, statSync, type Stats } from "node:fs";
import { quoted } from "./say.js";

interface OpenFile {
  pid: string;
  st: Stats;
  path: string;
  reads: boolean;
  writes: boolean;
}

// The files that other processes have open, as far as that can be seen.
function* openFiles(): Generator<OpenFile> {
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
        yield { pid, st, path: readlinkSync(`/proc/${pid}/fd/${fd}`), reads: how !== 1, writes: how !== 0 };
      } catch {
        /* closed meanwhile */
      }
    }
  }
}

// Which process has this file open for writing: its number, and its name when that is known.
export function writerOf({ ino, dev }: Stats): string | null {
  for (const f of openFiles()) {
    if (!f.writes || f.st.ino !== ino || f.st.dev !== dev) continue;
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

// Which process reads one of the files with these inodes. `copies`: it also writes one whose name
// says that it is a copy; or it has read all of it, and still writes a packed one.
export function copierOf(inodes: ReadonlySet<number>, nameOf: (path: string) => "copy" | "packed" | null): { pid: string; copies: boolean } | null {
  const reading = new Set<string>();
  const copying = new Set<string>();
  for (const f of openFiles()) {
    if (Number(f.pid) === process.pid) continue;
    if (f.reads && inodes.has(f.st.ino)) reading.add(f.pid);
    const name = f.writes ? nameOf(f.path) : null;
    if (name === "packed") return { pid: f.pid, copies: true };
    if (name === "copy") copying.add(f.pid);
  }
  const pid = [...reading].find((p) => copying.has(p)) ?? [...reading][0];
  return pid === undefined ? null : { pid, copies: copying.has(pid) };
}
