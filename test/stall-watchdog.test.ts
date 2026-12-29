// The test-run stall watchdog (scripts/stall-watchdog.mjs, L-16): a test file
// whose worker stops answering is named and the run ends with exit 1 in
// seconds, where vitest's own timeouts (timers in that worker) never fire;
// files that keep reporting, and long tests within their own timeout, are
// never called stalled; and waitFor cannot be frozen by a faked Date.

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ROOT, waitFor } from "./trial-helpers.js";
import { DEFAULT_STALL_MS, EXIT_STALL, StallWatchdog, descendantsOf, fileBudget, stallBudget, stalledFiles } from "../scripts/stall-watchdog.mjs";
import config from "../vitest.config.js";

type Stop = (code: number) => void;
const mod = (id: string, timeouts: (number | undefined)[] = []) => ({
  relativeModuleId: id,
  children: { allTests: () => timeouts.map((timeout) => ({ options: { timeout } })) },
});
const testCase = (id: string, fullName: string) => ({ module: { relativeModuleId: id }, fullName });

function harness(stallMs = 180_000) {
  let t = 0;
  const lines: string[] = [];
  const stops: number[] = [];
  const w = new StallWatchdog({
    stallMs,
    now: () => t,
    log: (l: string) => lines.push(l),
    every: () => 1,
    cancel: () => {},
    stop: ((code) => stops.push(code)) as Stop,
  });
  w.onTestRunStart();
  return { w, lines, stops, advance: (ms: number) => (t += ms) };
}

describe("stall watchdog: budgets", () => {
  it("180 s by default; CHIRINDO_TEST_STALL_MS overrides with a whole number of at least 1,000 ms", () => {
    expect(DEFAULT_STALL_MS).toBe(180_000);
    expect(stallBudget({})).toBe(180_000);
    expect(stallBudget({ CHIRINDO_TEST_STALL_MS: "3000" })).toBe(3_000);
    for (const bad of ["", "999", "1.5", "-5", "abc"]) expect(stallBudget({ CHIRINDO_TEST_STALL_MS: bad }), bad).toBe(180_000);
  });

  it("a file's budget grows by how far its longest test timeout passes the 5 s default", () => {
    expect(fileBudget(180_000, [])).toBe(180_000);
    expect(fileBudget(180_000, [undefined, 5_000])).toBe(180_000);
    expect(fileBudget(180_000, [30_000, 60_000, undefined])).toBe(235_000);
    expect(fileBudget(180_000, [600_000])).toBe(775_000);
  });
});

describe("stall watchdog: what counts as stalled", () => {
  it("a file silent for its budget is named with the last event; the run is stopped once, with exit 1", () => {
    const { w, lines, stops, advance } = harness();
    w.onTestModuleQueued(mod("test/a.test.ts"));
    w.onTestModuleCollected(mod("test/a.test.ts", [60_000]));
    w.onTestModuleStart(mod("test/a.test.ts"));
    w.onTestCaseReady(testCase("test/a.test.ts", "F1 > is cut back"));
    advance(234_999);
    expect(w.check()).toEqual([]);
    advance(1);
    const stalled = w.check();
    expect(stalled.map((s: { file: string }) => s.file)).toEqual(["test/a.test.ts"]);
    expect(stops).toEqual([EXIT_STALL]);
    expect(EXIT_STALL).toBe(1);
    expect(lines.join("\n")).toContain('STALLED test/a.test.ts: no progress for 235 s (budget 235 s); last reported: test started: "F1 > is cut back"');
    advance(60_000);
    expect(w.check()).toEqual([]);
    expect(stops).toHaveLength(1);
  });

  it("any event resets the clock; a finished file is forgotten; a file stuck before collection gets the plain budget", () => {
    const { w, stops, advance } = harness();
    w.onTestModuleQueued(mod("test/b.test.ts"));
    w.onTestModuleCollected(mod("test/b.test.ts"));
    for (let i = 0; i < 5; i++) {
      advance(170_000);
      w.onTestCaseResult(testCase("test/b.test.ts", `t${i}`));
      expect(w.check()).toEqual([]);
    }
    w.onTestModuleEnd(mod("test/b.test.ts"));
    advance(10_000_000);
    expect(w.check()).toEqual([]);
    w.onTestModuleQueued(mod("test/c.test.ts"));
    advance(180_000);
    expect(w.check().map((s: { file: string; lastEvent: string }) => [s.file, s.lastEvent])).toEqual([
      ["test/c.test.ts", "file picked up by a worker (not yet imported)"],
    ]);
    expect(stops).toEqual([1]);
  });

  it("a test's result that is reported after the end of its file doesn't put the file back in flight", () => {
    const { w, stops, advance } = harness();
    w.onTestModuleQueued(mod("test/d.test.ts"));
    w.onTestModuleEnd(mod("test/d.test.ts"));
    w.onTestCaseResult(testCase("test/d.test.ts", "the last one"));
    advance(10_000_000);
    expect(w.check()).toEqual([]);
    expect(stops).toEqual([]);
    // The same file in a run again.
    w.onTestModuleQueued(mod("test/d.test.ts"));
    advance(180_000);
    expect(w.check()).toHaveLength(1);
  });

  it("stalledFiles lists the longest idle first; the run's end stops the timer", () => {
    const m = new Map([
      ["x", { lastProgress: 100, lastEvent: "e", budgetMs: 10 }],
      ["y", { lastProgress: 0, lastEvent: "e", budgetMs: 10 }],
      ["z", { lastProgress: 195, lastEvent: "e", budgetMs: 10 }],
    ]);
    expect(stalledFiles(m, 200).map((s: { file: string }) => s.file)).toEqual(["y", "x"]);
    let cancelled = 0;
    const w = new StallWatchdog({ stallMs: 1_000, now: () => 0, log: () => {}, every: () => 7, cancel: (h: unknown) => (cancelled += h as number), stop: () => {} });
    w.onTestRunStart();
    w.onTestRunEnd();
    expect(cancelled).toBe(7);
  });

  it("descendantsOf walks the whole tree under a pid, from ps output", () => {
    const ps = ["  10     1", "  11    10", "  12    11", "  13    10", "  20     1", "garbage"].join("\n");
    expect(descendantsOf(10, ps).sort()).toEqual([11, 12, 13]);
    expect(descendantsOf(99, ps)).toEqual([]);
  });

  it("the suite's own vitest.config.ts runs it beside the default reporter, with hook and teardown timeouts of 10 s", () => {
    const test = (config as { test: { reporters: unknown[]; hookTimeout: number; teardownTimeout: number } }).test;
    expect(test.reporters[0]).toBe("default");
    expect(test.reporters.some((r) => r instanceof StallWatchdog)).toBe(true);
    expect([test.hookTimeout, test.teardownTimeout]).toEqual([10_000, 10_000]);
  });
});

describe("stall watchdog: end to end", () => {
  it("a worker blocked in a synchronous wait fails the run in seconds, naming its file, and leaves no process behind", async () => {
    const dir = join(ROOT, "test", "fixtures", "stall");
    const vitest = join(ROOT, "node_modules", "vitest", "vitest.mjs");
    const tag = randomBytes(8).toString("hex");
    const t0 = performance.now();
    const child = spawn(process.execPath, [vitest, "run", "--root", dir], {
      cwd: dir,
      env: { ...process.env, CHIRINDO_TEST_STALL_MS: "3000", CI: "1", STALL_FIXTURE_TAG: tag },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (c: Buffer) => (out += c.toString("utf8")));
    child.stderr.on("data", (c: Buffer) => (out += c.toString("utf8")));
    const code = await new Promise<number | null>((r) => child.on("close", (c) => r(c)));
    const seconds = (performance.now() - t0) / 1000;
    expect(code, out).toBe(1);
    expect(out).toMatch(/STALLED blocked\.stall\.ts: no progress for \d+ s \(budget 3 s\)/);
    expect(out).not.toMatch(/STALLED fine\.stall\.ts/);
    // Detection within one 5 s check of the budget, plus vitest's start-up.
    expect(seconds).toBeLessThan(45);
    if (process.platform !== "win32") {
      // The log says whether the stuck worker ran or waited; on a Mac also where.
      expect(out).toMatch(/the processes under this run [^]*\n\s*\d+\s+\d+\s+\S+\s+[\d.,]+\s+\S+\s+\S*node/);
      if (process.platform === "darwin") expect(out).toMatch(/where \d+ was:\n[^]*Call graph/);
      // A SIGKILL is delivered asynchronously: allow it a moment to land.
      const gone = () => !spawnSync("ps", ["-A", "-o", "args="], { encoding: "utf8" }).stdout.includes(`stall-fixture-${tag}`);
      expect(await waitFor(gone, 5_000, 100)).toBe(true);
    }
  }, 60_000);
});

describe("waitFor keeps its own clock", () => {
  afterEach(() => vi.useRealTimers());

  it("ends at its deadline while Date is faked and frozen", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-10-28T23:59:00.000Z"));
    const t0 = performance.now();
    expect(await waitFor(() => false, 200, 10)).toBe(false);
    expect(performance.now() - t0).toBeLessThan(5_000);
  }, 10_000);
});
