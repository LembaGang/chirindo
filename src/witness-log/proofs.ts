// Keeps the witness's Bitcoin proofs beside the log, so that the whole log can still
// be checked when the witness is gone (docs/spec/witness-log-1.md section 4). One
// proof covers every entry up to its receipt's count, so a few a day are enough.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { WitnessReceipt } from "../witness.js";
import { BatchMemory, type Signed } from "./batches.js";
import { checkAnchor, countOf, fetchAnchor, type AnchorCheck } from "./receipt.js";
import { appendRow, readProofState, writeProofState, type WitnessChoice } from "./state.js";

// A block takes hours. The first question comes after FIRST_MS, then one each
// AGAIN_MS while the witness says "not yet", or NONE_MS when it knows of no proofs.
const FIRST_MS = 3_600_000;
const AGAIN_MS = 1_800_000;
const NONE_MS = 6 * 3_600_000;
const LOOK_MS = 30_000;
// A receipt without a block after this long is given up for the newest one.
const GIVE_UP_MS = 48 * 3_600_000;

export const PROOFS_FILE = "proofs.ndjson";

// A damaged line costs that one proof and nothing else: proofs are extra.
export function readKeptProofs(dir: string): Record<string, unknown>[] {
  const path = join(dir, PROOFS_FILE);
  const out: Record<string, unknown>[] = [];
  try {
    if (!existsSync(path)) return out;
    for (const l of readFileSync(path, "utf8").split("\n")) {
      try {
        const v: unknown = JSON.parse(l);
        if (typeof v === "object" && v !== null && !Array.isArray(v)) out.push(v as Record<string, unknown>);
      } catch {
        /* cut short, or empty */
      }
    }
  } catch {
    /* can't be read */
  }
  return out;
}

export interface SavedProof {
  receipt: WitnessReceipt;
  check: AnchorCheck;
  statement: Signed; // of the batch it is in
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
      if (check.claims.length > 0) good.push({ receipt, check, statement: (p as { batch: Signed }).batch });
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
  private readonly batches: BatchMemory;
  private linkAt = 0;

  constructor(
    private readonly dir: string,
    private readonly witness: WitnessChoice,
    private readonly receipts: () => readonly WitnessReceipt[],
    // Whether this process still holds the log.
    private readonly mine: () => boolean = () => true,
    // Told when the witness shows two histories of its own batches.
    onTwoHistories?: (text: string) => void,
  ) {
    this.done = 0;
    const { good } = usableProofs(readKeptProofs(dir), receipts(), witness);
    for (const g of good) this.done = Math.max(this.done, countOf(g.receipt));
    this.batches = new BatchMemory(dir, witness, good.map((g) => g.statement), onTwoHistories);
  }

  tick(now = Date.now()): void {
    if (this.busy !== null || now < this.lookAt || this.stop.signal.aborted) return;
    this.lookAt = now + LOOK_MS;
    this.busy = this.step(now)
      .catch(() => {})
      .finally(() => (this.busy = null));
  }

  // Asks at most one question, and only when it is due: for a proof first, else for the
  // batches between the last one seen and the one before.
  async step(now = Date.now(), timeoutMs = 10_000): Promise<void> {
    if (await this.ask(now, timeoutMs)) return;
    if (!this.batches.behind || now < this.linkAt || !this.mine()) return;
    if (!(await this.batches.step(timeoutMs, this.stop.signal, this.mine))) this.linkAt = now + AGAIN_MS;
  }

  // True when it asked for a proof.
  private async ask(now: number, timeoutMs: number): Promise<boolean> {
    const due = readProofState(this.dir);
    const all = this.receipts();
    const wanted = due === null ? undefined : all.find((r) => r["signature"] === due.signature && countOf(r) > this.done);
    if (due === null || wanted === undefined) {
      const newest = all.reduce<WitnessReceipt | undefined>((a, r) => (r["fork"] === "false" && countOf(r) > (a === undefined ? this.done : countOf(a)) ? r : a), undefined);
      if (newest !== undefined) writeProofState(this.dir, { signature: newest["signature"]!, askAt: now + FIRST_MS });
      return false;
    }
    if (now < due.askAt && due.askAt - now <= NONE_MS) return false;
    const newest = all.reduce((a, r) => (r["fork"] === "false" && countOf(r) > countOf(a) ? r : a), wanted);
    if (newest !== wanted && now - Date.parse(wanted["received_at"]!) > GIVE_UP_MS) {
      writeProofState(this.dir, { signature: newest["signature"]!, askAt: now + FIRST_MS });
      return false;
    }
    // Before the question, so that a full disk or a process that ends soon can't repeat it.
    writeProofState(this.dir, { signature: due.signature, askAt: now + AGAIN_MS });
    const a = await fetchAnchor(this.witness, wanted, timeoutMs, this.stop.signal);
    if (this.stop.signal.aborted || !this.mine()) return true; // the log may belong to another process by now
    if (a.kind === "proof") this.batches.saw(a.proof["batch"] as Signed);
    if (a.kind === "proof" && a.check.claims.length > 0) {
      appendRow(this.dir, PROOFS_FILE, a.proof);
      this.done = countOf(wanted);
      writeProofState(this.dir, null);
      this.lookAt = 0;
    } else writeProofState(this.dir, { signature: due.signature, askAt: now + (a.kind === "none" ? NONE_MS : AGAIN_MS) });
    return true;
  }

  close(): void {
    this.stop.abort();
  }
}
