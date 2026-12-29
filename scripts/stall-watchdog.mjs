// The test-run stall watchdog (L-16). A vitest reporter that runs in the
// main vitest process and watches every test file a worker has picked up.
//
// Why it exists: vitest's own per-test and per-hook timeouts are timers in
// the WORKER. A worker whose event loop is blocked (a synchronous wait such
// as spawnSync, or a loop that never yields) or that never reports back fires
// none of them, and the run goes silent until something outside kills it.
// On 20 Dec 2026 (chirindo CI run 50611197266) that silence lasted 25
// minutes and the log never named the file. This reporter's timer is in the
// main process, which stays responsive while a worker is stuck: a file that
// shows no progress within its budget is named, with the last test vitest
// heard about, and the run ends with exit code 1 (EXIT_STALL).
//
// Progress is any event vitest reports for the file: picked up, collected,
// started, a test ready, a test finished. A file's budget is 180 s without
// any event, plus however far its longest per-test timeout goes past
// vitest's 5 s default (once the file is collected and its tests are known):
// a test allowed 600 s is never called stalled at 180 s. Every hook is
// capped at 10 s (vitest.config.ts), well inside the 180 s.

import { spawnSync } from "node:child_process";

export const DEFAULT_STALL_MS = 180_000;
export const CHECK_EVERY_MS = 5_000;
export const EXIT_STALL = 1;
export const DEFAULT_TEST_TIMEOUT_MS = 5_000;
const ENV_STALL_MS = "CHIRINDO_TEST_STALL_MS";

// The stall budget: the env override when it is a whole number of ms of at
// least 1,000, else the default. Pure.
export function stallBudget(env = process.env) {
  const raw = env[ENV_STALL_MS];
  if (raw === undefined || raw === "") return DEFAULT_STALL_MS;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n >= 1_000 ? n : DEFAULT_STALL_MS;
}

// A file's budget: stallMs, plus how far its longest per-test timeout goes
// past vitest's default. `timeouts` lists the tests' own timeouts (undefined
// for a test on the default). Pure.
export function fileBudget(stallMs, timeouts = []) {
  let longest = DEFAULT_TEST_TIMEOUT_MS;
  for (const t of timeouts) if (typeof t === "number" && Number.isFinite(t) && t > longest) longest = t;
  return stallMs + (longest - DEFAULT_TEST_TIMEOUT_MS);
}

// The files with no progress for at least their budget, longest idle first.
// `inFlight` maps a file to { lastProgress, lastEvent, budgetMs }. Pure.
export function stalledFiles(inFlight, nowMs) {
  const out = [];
  for (const [file, s] of inFlight) {
    const idle = nowMs - s.lastProgress;
    if (idle >= s.budgetMs) out.push({ file, idleMs: idle, budgetMs: s.budgetMs, lastEvent: s.lastEvent });
  }
  return out.sort((a, b) => b.idleMs - a.idleMs);
}

// One line per stalled file, naming it and the last thing vitest heard from
// it. A worker sends its reports in batches, so a test that blocked at once
// may not have been reported as started: the last event is where to start
// looking, not proof of where it stopped. Pure.
export function stallMessage(stalled) {
  const lines = [`[stall-watchdog] ${stalled.length} test file(s) showed no progress within their budget; ending the run (exit ${EXIT_STALL}):`];
  for (const s of stalled) {
    lines.push(
      `[stall-watchdog]   STALLED ${s.file}: no progress for ${Math.round(s.idleMs / 1000)} s (budget ${Math.round(s.budgetMs / 1000)} s); last reported: ${s.lastEvent}`,
    );
  }
  return lines.join("\n");
}

// Every descendant of `rootPid` in a `ps -A -o pid=,ppid=` listing. Pure.
export function descendantsOf(rootPid, psOutput) {
  const kids = new Map();
  for (const line of psOutput.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s*$/.exec(line);
    if (m === null) continue;
    const pid = Number(m[1]);
    const ppid = Number(m[2]);
    if (!kids.has(ppid)) kids.set(ppid, []);
    kids.get(ppid).push(pid);
  }
  const out = [];
  const stack = [...(kids.get(rootPid) ?? [])];
  while (stack.length > 0) {
    const pid = stack.pop();
    if (out.includes(pid)) continue;
    out.push(pid);
    stack.push(...(kids.get(pid) ?? []));
  }
  return out;
}

// What the processes under this one were doing, for the log: whether a stuck one runs or waits,
// and on macOS, whose own tool for it is always there, where in the program.
export function whatTheyDid(rootPid) {
  const say = (cmd, args) => spawnSync(cmd, args, { encoding: "utf8", timeout: 20_000, maxBuffer: 1 << 26 }).stdout ?? "";
  const pids = descendantsOf(rootPid, say("ps", ["-A", "-o", "pid=,ppid="])).filter((pid) => !/^ps\b/.test(say("ps", ["-o", "args=", "-p", String(pid)])));
  if (pids.length === 0) return "";
  const out = ["[stall-watchdog] the processes under this run (pid, parent, state, % of a processor, time used, command):", say("ps", ["-o", "pid,ppid,state,pcpu,time,args", "-p", pids.join(",")]).split("\n").map((l) => l.slice(0, 200)).join("\n")];
  if (process.platform === "darwin") for (const pid of pids.slice(0, 8)) out.push(`[stall-watchdog] where ${pid} was:`, say("sample", [String(pid), "1", "-mayDie"]).split("\n").slice(0, 90).map((l) => l.slice(0, 200)).join("\n"));
  return out.join("\n");
}

// Ends the run. A stuck worker answers nothing, so vitest cannot close it:
// on Linux and macOS every process under this one (the workers and anything
// they started) is killed first, so nothing is left holding the CI step open.
// On Windows the run still exits 1; a stuck worker may outlive it there.
export function endRun(code) {
  if (process.platform !== "win32") {
    try {
      process.stderr.write(whatTheyDid(process.pid) + "\n");
    } catch {
      /* it only helps to find the cause */
    }
    try {
      const ps = spawnSync("ps", ["-A", "-o", "pid=,ppid="], { encoding: "utf8", timeout: 5_000 });
      for (const pid of descendantsOf(process.pid, ps.stdout ?? "")) {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          /* already gone */
        }
      }
    } catch {
      /* exit regardless */
    }
  }
  process.exit(code);
}

export class StallWatchdog {
  // deps are injectable for tests: now(), log(line), every(fn, ms) -> handle,
  // cancel(handle), stop(code) ends the run.
  constructor(opts = {}) {
    this.stallMs = opts.stallMs ?? stallBudget();
    this.now = opts.now ?? (() => performance.now());
    this.log = opts.log ?? ((l) => process.stderr.write(l + "\n"));
    this.every = opts.every ?? ((fn, ms) => setInterval(fn, ms).unref());
    this.cancel = opts.cancel ?? ((h) => clearInterval(h));
    this.stop = opts.stop ?? endRun;
    this.inFlight = new Map();
    this.ended = new Set();
    this.timer = null;
    this.fired = false;
  }

  onTestRunStart() {
    this.inFlight.clear();
    this.ended.clear();
    this.fired = false;
    if (this.timer === null) this.timer = this.every(() => this.check(), CHECK_EVERY_MS);
  }

  // vitest can report a test's result after the end of its file. Such a file has ended all the same: put back in
  // flight, it was named as stalled 180 s after it had passed (26 Dec 2026, runs 51914542624 and 51942268605).
  #touch(file, event, budgetMs) {
    if (this.ended.has(file)) return;
    const prev = this.inFlight.get(file);
    const budget = budgetMs ?? prev?.budgetMs ?? this.stallMs;
    this.inFlight.set(file, { lastEvent: event, lastProgress: this.now(), budgetMs: budget });
  }

  onTestModuleQueued(m) {
    this.ended.delete(m.relativeModuleId);
    this.#touch(m.relativeModuleId, "file picked up by a worker (not yet imported)");
  }
  onTestModuleCollected(m) {
    let timeouts = [];
    try {
      timeouts = [...m.children.allTests()].map((t) => t.options.timeout);
    } catch {
      /* the default budget */
    }
    this.#touch(m.relativeModuleId, "file imported and collected", fileBudget(this.stallMs, timeouts));
  }
  onTestModuleStart(m) {
    this.#touch(m.relativeModuleId, "file started");
  }
  onTestCaseReady(c) {
    this.#touch(c.module.relativeModuleId, `test started: "${c.fullName}"`);
  }
  onTestCaseResult(c) {
    this.#touch(c.module.relativeModuleId, `test finished: "${c.fullName}" (the next test or an afterAll hook is where it stopped)`);
  }
  onTestModuleEnd(m) {
    this.ended.add(m.relativeModuleId);
    this.inFlight.delete(m.relativeModuleId);
  }
  onTestRunEnd() {
    if (this.timer !== null) this.cancel(this.timer);
    this.timer = null;
    this.inFlight.clear();
  }

  // Returns the stalled files it reported (empty when none).
  check() {
    if (this.fired) return [];
    const t = this.now();
    const stalled = stalledFiles(this.inFlight, t);
    if (stalled.length === 0) return [];
    this.fired = true;
    this.log(stallMessage(stalled));
    this.stop(EXIT_STALL);
    return stalled;
  }
}

export default StallWatchdog;
