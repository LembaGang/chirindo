// Types for scripts/stall-watchdog.mjs (L-16), so vitest.config.ts and its
// test typecheck against it.

export declare const DEFAULT_STALL_MS: number;
export declare const CHECK_EVERY_MS: number;
export declare const EXIT_STALL: number;
export declare const DEFAULT_TEST_TIMEOUT_MS: number;

export interface InFlightFile {
  lastProgress: number;
  lastEvent: string;
  budgetMs: number;
}
export interface StalledFile {
  file: string;
  idleMs: number;
  budgetMs: number;
  lastEvent: string;
}

export declare function stallBudget(env?: Record<string, string | undefined>): number;
export declare function fileBudget(stallMs: number, timeouts?: (number | undefined)[]): number;
export declare function stalledFiles(inFlight: Map<string, InFlightFile>, nowMs: number): StalledFile[];
export declare function stallMessage(stalled: StalledFile[]): string;
export declare function descendantsOf(rootPid: number, psOutput: string): number[];
export declare function whatTheyDid(rootPid: number): string;
export declare function endRun(code: number): never;

interface ModuleLike {
  relativeModuleId: string;
  children?: { allTests(): Iterable<{ options: { timeout: number | undefined } }> };
}
interface CaseLike {
  module: { relativeModuleId: string };
  fullName: string;
}

export declare class StallWatchdog {
  constructor(opts?: {
    stallMs?: number;
    now?: () => number;
    log?: (line: string) => void;
    every?: (fn: () => void, ms: number) => unknown;
    cancel?: (handle: unknown) => void;
    stop?: (code: number) => void;
  });
  onTestRunStart(): void;
  onTestModuleQueued(m: ModuleLike): void;
  onTestModuleCollected(m: ModuleLike): void;
  onTestModuleStart(m: ModuleLike): void;
  onTestCaseReady(c: CaseLike): void;
  onTestCaseResult(c: CaseLike): void;
  onTestModuleEnd(m: ModuleLike): void;
  onTestRunEnd(): void;
  check(): StalledFile[];
}
export default StallWatchdog;
