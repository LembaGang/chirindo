// One run of a scheduled key-set history job. scripts/key-history-job.mjs is
// its command line. Not exported from the package: it is the runner a private
// scheduled job calls from a checkout of this repository.
//
// Save before sign. A job that keeps its history in a git repository must
// push the observations BEFORE a witness signs their head, so it runs in two
// phases with a push between them:
//
//   phase "observe": snapshot and observe each URL, write the records, and
//     send no checkpoint (the handle's budget is 0, so nothing can be sent).
//   (commit and push the history; if the push fails, the job stops here: no
//     head was signed, and the next run redoes the observations safely)
//   phase "witness": reopen the history, check the store on disk
//     (IssuerRecords.checkStore), and checkpoint every head no receipt covers
//     yet, including heads left by earlier runs, within the budget.
//   (commit and push the receipts; if this push fails, the heads are already
//     in the repository, so the next witness phase sends the same heads again
//     and the witness answers with the receipts it already stored: WITNESS_SPEC
//     v0.5 section 2, "200: The identity was already stored; the body is the
//     stored receipt", where the identity is (kid, session_id, count,
//     last_entry_hash) and ts and sig are not part of it.)
//
// Phase "both" (the default) observes and checkpoints in one process, as
// before. It is kept for a run whose history is not pushed anywhere. A
// scheduled job that pushes must not use it: if the push after it fails, the
// witness holds a receipt for a head the repository never received, the next
// run writes other entries at the same counts, and every later online check
// of that session reads as a fork.
//
// Limits, each enforced here, not left to the caller:
// - A URL is fetched at most 1 + retries times (retries <= 2), and only a
//   network failure or a 5xx is retried. Any other non-200, invalid JSON or a
//   key with a private member fails that URL at once.
// - The run sends at most checkpointBudget witness checkpoints (default 4);
//   phase "observe" sends none.
// - The identity must already exist in dir: a run never makes a new key.
// - Every phase first checks the store (checkStore) and refuses, sending
//   nothing and writing nothing, when it finds a problem.
// A failed URL never stops the others: what was observed is kept, and the
// run reports ok: false so the caller exits non-zero.

import { execFileSync } from "node:child_process";
import { relative, resolve } from "node:path";
import type { WitnessConfig } from "./adapter.js";
import { KeyHistoryError, REGISTERED_JWKS_PREFIX, openKeyHistory, registeredKeySet, snapshotKeySet, type FetchLike, type KeyHistory, type ObserveResult } from "./key-history.js";

export const JOB_MAX_RETRIES = 2;
export const JOB_RETRY_DELAYS_MS = [5_000, 15_000] as const;
export const JOB_CHECKPOINT_BUDGET = 4;

export const JOB_PHASES = ["observe", "witness", "both"] as const;
export type KeyHistoryJobPhase = (typeof JOB_PHASES)[number];

export interface KeyHistoryJobOptions {
  dir: string;
  // Default "both". See the header comment: a job that pushes its history
  // runs "observe", pushes, then runs "witness".
  phase?: KeyHistoryJobPhase;
  urls: string[]; // none for phase "witness"
  // L-18. Registered JWK Sets to record, each under registeredJwksUrl(iss):
  // the { iss, jwks } entries of a grant issuers file (grants/issuers.json).
  // None for phase "witness".
  registered?: { iss: string; jwks: unknown }[];
  witnesses: WitnessConfig[];
  observer?: string;
  retries?: number; // 0..2, default 2
  checkpointBudget?: number; // default 4
  fetch?: FetchLike;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
}

export interface KeyHistoryJobUrlResult {
  url: string;
  ok: boolean;
  attempts: number;
  written?: ObserveResult["written"];
  setHash?: string;
  added?: string[];
  removed?: string[];
  error?: { code: string; message: string; httpStatus?: number };
}

export interface KeyHistoryJobResult {
  phase: KeyHistoryJobPhase;
  // observe: every URL observed. witness: every head witnessed. both: both.
  ok: boolean;
  urls: KeyHistoryJobUrlResult[];
  witnesses: { name: string; covered: boolean; failures: number; unwitnessed: number }[];
}

function retryable(e: unknown): boolean {
  return e instanceof KeyHistoryError && (e.code === "fetch-failed" || (e.code === "http-status" && (e.httpStatus ?? 0) >= 500));
}

export async function runKeyHistoryJob(opts: KeyHistoryJobOptions): Promise<KeyHistoryJobResult> {
  const phase = opts.phase ?? "both";
  if (!(JOB_PHASES as readonly string[]).includes(phase)) {
    throw new KeyHistoryError("bad-option", `phase must be one of ${JOB_PHASES.join(", ")}`);
  }
  const retries = opts.retries ?? JOB_MAX_RETRIES;
  if (!Number.isSafeInteger(retries) || retries < 0 || retries > JOB_MAX_RETRIES) {
    throw new KeyHistoryError("bad-option", `retries must be 0 to ${JOB_MAX_RETRIES}`);
  }
  const registered = opts.registered ?? [];
  if (!Array.isArray(registered)) throw new KeyHistoryError("bad-option", "registered must be a list of { iss, jwks }");
  const regIss = registered.map((r) => (r !== null && typeof r === "object" ? r.iss : undefined));
  if (phase === "witness") {
    if (opts.urls.length !== 0 || registered.length !== 0) throw new KeyHistoryError("bad-option", "phase witness observes nothing: give no URL and no registered set");
  } else if (opts.urls.length + registered.length === 0 || new Set(opts.urls).size !== opts.urls.length) {
    throw new KeyHistoryError("bad-option", "give at least one URL or registered set, each URL once");
  } else if (regIss.some((i) => typeof i !== "string") || new Set(regIss).size !== regIss.length) {
    throw new KeyHistoryError("bad-option", "each registered set needs an iss, each iss once");
  }
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const h = openKeyHistory({
    dir: opts.dir,
    witnesses: opts.witnesses,
    requireIdentity: true,
    // One checkpoint round, at close().
    checkpointEvery: { records: 1_000_000, seconds: 86_400 },
    // Phase observe can send nothing at all: not at close(), and not when a
    // new UTC day closes the previous session.
    checkpointBudget: phase === "observe" ? 0 : (opts.checkpointBudget ?? JOB_CHECKPOINT_BUDGET),
    ...(opts.observer !== undefined ? { observer: opts.observer } : {}),
    ...(opts.now !== undefined ? { now: opts.now } : {}),
  });
  const store = h.checkStore();
  if (!store.ok) {
    await h.close({ checkpoint: false });
    throw new KeyHistoryError(
      "store-inconsistent",
      `refusing to ${phase === "witness" ? "checkpoint" : "observe into"} ${opts.dir}: ${store.problems.length} problem(s): ${store.problems.slice(0, 5).join("; ")}`,
    );
  }
  const results: KeyHistoryJobUrlResult[] = [];
  try {
    if (phase !== "witness") {
      await observeAll(h, opts, retries, sleep, results);
      observeRegistered(h, registered, opts.now, results);
    }
  } finally {
    await h.close({ checkpoint: phase !== "observe" });
  }
  const st = h.status();
  const witnesses = st.witnesses.map((w) => ({
    name: w.name,
    covered: w.unwitnessed.length === 0,
    failures: w.failures_total,
    unwitnessed: w.unwitnessed.reduce((n, s) => n + (s.to_count - s.from_count + 1), 0),
  }));
  const observed = results.every((r) => r.ok);
  const covered = witnesses.every((w) => w.covered);
  const ok = phase === "observe" ? observed : phase === "witness" ? covered : observed && covered;
  return { phase, ok, urls: results, witnesses };
}

async function observeAll(
  h: KeyHistory,
  opts: KeyHistoryJobOptions,
  retries: number,
  sleep: (ms: number) => Promise<void>,
  results: KeyHistoryJobUrlResult[],
): Promise<void> {
  for (const url of opts.urls) {
    let attempts = 0;
    for (;;) {
      attempts++;
      try {
        const snap = await snapshotKeySet({
          jwksUrl: url,
          ...(opts.fetch !== undefined ? { fetch: opts.fetch } : {}),
          ...(opts.now !== undefined ? { now: opts.now } : {}),
        });
        const o = h.observe(snap);
        results.push({ url, ok: true, attempts, written: o.written, setHash: o.setHash, added: o.added, removed: o.removed });
        break;
      } catch (e) {
        if (retryable(e) && attempts <= retries) {
          await sleep(JOB_RETRY_DELAYS_MS[attempts - 1] ?? 15_000);
          continue;
        }
        const err =
          e instanceof KeyHistoryError
            ? { code: e.code, message: e.message, ...(e.httpStatus !== undefined ? { httpStatus: e.httpStatus } : {}) }
            : { code: "error", message: (e as Error).message };
        results.push({ url, ok: false, attempts, error: err });
        break;
      }
    }
  }
}

// L-18. One observation of each registered set: no fetch, so no retry. A set
// that is refused (a private member, an iss that is not an https issuer
// identifier) fails that entry only.
function observeRegistered(h: KeyHistory, registered: { iss: string; jwks: unknown }[], now: (() => Date) | undefined, results: KeyHistoryJobUrlResult[]): void {
  for (const r of registered) {
    // The name the set is recorded under; an iss that cannot be one is named as given.
    const url = REGISTERED_JWKS_PREFIX + String(r.iss);
    try {
      const o = h.observe(registeredKeySet({ iss: r.iss, jwks: r.jwks, ...(now !== undefined ? { now } : {}) }));
      results.push({ url, ok: true, attempts: 1, written: o.written, setHash: o.setHash, added: o.added, removed: o.removed });
    } catch (e) {
      const err = e instanceof KeyHistoryError ? { code: e.code, message: e.message } : { code: "error", message: (e as Error).message };
      results.push({ url, ok: false, attempts: 1, error: err });
    }
  }
}

// For phase "witness" run from a git checkout: the history directory must be
// committed and its commit pushed, or a head could be signed that the
// repository never receives. Problems (empty when both hold):
// - dir is not inside a git work tree;
// - `git status --porcelain --untracked-files=all -- <dir>` lists anything
//   (observations not committed);
// - no remote-tracking branch contains HEAD (`git branch -r --contains HEAD`
//   is empty: the commit was not pushed, or the push failed). A successful
//   `git push` updates the local remote-tracking branch, so no network is used.
export function checkHistoryPushed(dir: string): string[] {
  const abs = resolve(dir);
  const git = (args: string[], cwd: string) => execFileSync("git", args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  let top: string;
  try {
    top = git(["rev-parse", "--show-toplevel"], abs).trim();
  } catch {
    return [`${abs} is not inside a git work tree`];
  }
  const problems: string[] = [];
  const rel = relative(top, abs) || ".";
  const dirty = git(["status", "--porcelain", "--untracked-files=all", "--", rel], top).trim();
  if (dirty.length > 0) {
    const n = dirty.split("\n").length;
    problems.push(`${n} path(s) under ${rel} are not committed (git status --porcelain)`);
  }
  let remote = "";
  try {
    remote = git(["branch", "-r", "--contains", "HEAD"], top).trim();
  } catch {
    remote = "";
  }
  if (remote.length === 0) problems.push("no remote-tracking branch contains HEAD: the history commit was not pushed");
  return problems;
}
