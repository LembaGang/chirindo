import { readFileSync, readdirSync, statSync } from "node:fs";

// Which process has this file open for writing, as far as that can be seen.
export function writerOf(path: string): string | null {
  const st = statSync(path);
  let pids: string[];
  try {
    pids = readdirSync("/proc").filter((p) => /^\d+$/.test(p) && Number(p) !== process.pid);
  } catch {
    return null;
  }
  for (const pid of pids) {
    let fds: string[];
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue; // gone, or not ours to look at
    }
    for (const fd of fds) {
      try {
        const f = statSync(`/proc/${pid}/fd/${fd}`);
        if (f.ino !== st.ino || f.dev !== st.dev) continue;
        const flags = Number.parseInt(/^flags:\s*(\d+)/m.exec(readFileSync(`/proc/${pid}/fdinfo/${fd}`, "utf8"))?.[1] ?? "0", 8);
        if ((flags & 3) !== 0) return pid;
      } catch {
        /* closed meanwhile */
      }
    }
  }
  return null;
}
