// Keeps the witness's Bitcoin proofs beside the log, so that the whole log can still
// be checked when the witness is gone (docs/spec/witness-log-1.md section 4). One
// proof covers every entry up to its receipt's count, so a few a day are enough.

import type { WitnessReceipt } from "../witness.js";
import { checkAnchor, countOf, fetchAnchor, type AnchorCheck } from "./receipt.js";
import { appendRow, readProofState, readRows, writeProofState, type WitnessChoice } from "./state.js";

// A block takes hours. The first question comes after FIRST_MS, then one each
// AGAIN_MS while the witness says "not yet", or NONE_MS when it knows of no proofs.
const FIRST_MS = 3_600_000;
const AGAIN_MS = 1_800_000;
const NONE_MS = 6 * 3_600_000;
const LOOK_MS = 30_000;

export const PROOFS_FILE = "proofs.ndjson";

export interface SavedProof {
  receipt: WitnessReceipt;
  check: AnchorCheck;
}

// The proofs that hold and name a block, newest state of the log last. `wrong` says
// what is the matter with the first one that doesn't hold.
export function usableProofs(proofs: readonly unknown[], receipts: readonly WitnessReceipt[], w: WitnessChoice): { good: SavedProof[]; wrong?: string } {
  const good: SavedProof[] = [];
  let wrong: string | undefined;
  for (const p of proofs) {
    const own = (p as { receipt?: Record<string, unknown> } | null)?.receipt;
    const receipt = receipts.find((r) => r["signature"] === own?.["signature"]);
    try {
      if (receipt === undefined) throw new Error("it is for a receipt that isn't here");
      const check = checkAnchor(p, receipt, w);
      if (check.claims.length > 0) good.push({ receipt, check });
    } catch (e) {
      wrong ??= (e as Error).message;
    }
  }
  good.sort((a, b) => countOf(a.receipt) - countOf(b.receipt) || (a.receipt["received_at"]! < b.receipt["received_at"]! ? 1 : -1));
  return { good, ...(wrong === undefined ? {} : { wrong }) };
}

// Used only by the process that holds the log's lock. Never throws and never holds
// anything up: a proof that can't be had now is asked for later.
export class ProofKeeper {
  private readonly stop = new AbortController();
  private busy: Promise<void> | null = null;
  private lookAt = 0;
  private done: number;

  constructor(
    private readonly dir: string,
    private readonly witness: WitnessChoice,
    private readonly receipts: () => readonly WitnessReceipt[],
  ) {
    this.done = 0;
    try {
      for (const p of readRows(dir, PROOFS_FILE)) this.done = Math.max(this.done, countOf((p["receipt"] ?? {}) as WitnessReceipt));
    } catch {
      /* a damaged file is reported by whoever checks with it */
    }
  }

  tick(now = Date.now()): void {
    if (this.busy !== null || now < this.lookAt || this.stop.signal.aborted) return;
    this.lookAt = now + LOOK_MS;
    this.busy = this.step(now)
      .catch(() => {})
      .finally(() => (this.busy = null));
  }

  // Asks at most one question, and only when it is due.
  async step(now = Date.now(), timeoutMs = 10_000): Promise<void> {
    const due = readProofState(this.dir);
    const all = this.receipts();
    const wanted = due === null ? undefined : all.find((r) => r["signature"] === due.signature && countOf(r) > this.done);
    if (due === null || wanted === undefined) {
      const newest = all.reduce<WitnessReceipt | undefined>((a, r) => (r["fork"] === "false" && countOf(r) > (a === undefined ? this.done : countOf(a)) ? r : a), undefined);
      if (newest !== undefined) writeProofState(this.dir, { signature: newest["signature"]!, askAt: now + FIRST_MS });
      return;
    }
    if (now < due.askAt) return;
    const a = await fetchAnchor(this.witness, wanted, timeoutMs, this.stop.signal);
    if (this.stop.signal.aborted) return; // the log may belong to another process by now
    if (a.kind === "proof" && a.check.claims.length > 0) {
      appendRow(this.dir, PROOFS_FILE, a.proof);
      this.done = countOf(wanted);
      writeProofState(this.dir, null);
      this.lookAt = 0;
    } else writeProofState(this.dir, { signature: due.signature, askAt: now + (a.kind === "none" ? NONE_MS : AGAIN_MS) });
  }

  close(): void {
    this.stop.abort();
  }
}
