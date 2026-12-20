// One run of a scheduled key-set history job: snapshot each URL, observe it,
// checkpoint once, close. scripts/key-history-job.mjs is its command line. Not
// exported from the package: it is the runner a private scheduled job calls
// from a checkout of this repository.
//
// Limits, each enforced here, not left to the caller:
// - A URL is fetched at most 1 + retries times (retries <= 2), and only a
//   network failure or a 5xx is retried. Any other non-200, invalid JSON or a
//   key with a private member fails that URL at once.
// - The run sends at most checkpointBudget witness checkpoints (default 4).
// - The identity must already exist in dir: a run never makes a new key.
// A failed URL never stops the others: what was observed is kept, and the
// run reports ok: false so the caller exits non-zero.

import type { WitnessConfig } from "./adapter.js";
import { KeyHistoryError, openKeyHistory, snapshotKeySet, type FetchLike, type ObserveResult } from "./key-history.js";

export const JOB_MAX_RETRIES = 2;
export const JOB_RETRY_DELAYS_MS = [5_000, 15_000] as const;
export const JOB_CHECKPOINT_BUDGET = 4;

export interface KeyHistoryJobOptions {
  dir: string;
  urls: string[];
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
  ok: boolean;
  urls: KeyHistoryJobUrlResult[];
  witnesses: { name: string; covered: boolean; failures: number; unwitnessed: number }[];
}

function retryable(e: unknown): boolean {
  return e instanceof KeyHistoryError && (e.code === "fetch-failed" || (e.code === "http-status" && (e.httpStatus ?? 0) >= 500));
}

export async function runKeyHistoryJob(opts: KeyHistoryJobOptions): Promise<KeyHistoryJobResult> {
  const retries = opts.retries ?? JOB_MAX_RETRIES;
  if (!Number.isSafeInteger(retries) || retries < 0 || retries > JOB_MAX_RETRIES) {
    throw new KeyHistoryError("bad-option", `retries must be 0 to ${JOB_MAX_RETRIES}`);
  }
  if (opts.urls.length === 0 || new Set(opts.urls).size !== opts.urls.length) {
    throw new KeyHistoryError("bad-option", "give at least one URL, each once");
  }
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const h = openKeyHistory({
    dir: opts.dir,
    witnesses: opts.witnesses,
    requireIdentity: true,
    // One checkpoint round, at close().
    checkpointEvery: { records: 1_000_000, seconds: 86_400 },
    checkpointBudget: opts.checkpointBudget ?? JOB_CHECKPOINT_BUDGET,
    ...(opts.observer !== undefined ? { observer: opts.observer } : {}),
    ...(opts.now !== undefined ? { now: opts.now } : {}),
  });
  const results: KeyHistoryJobUrlResult[] = [];
  try {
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
  } finally {
    await h.close();
  }
  const st = h.status();
  const witnesses = st.witnesses.map((w) => ({
    name: w.name,
    covered: w.unwitnessed.length === 0,
    failures: w.failures_total,
    unwitnessed: w.unwitnessed.reduce((n, s) => n + (s.to_count - s.from_count + 1), 0),
  }));
  return { ok: results.every((r) => r.ok) && witnesses.every((w) => w.covered), urls: results, witnesses };
}
