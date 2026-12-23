// The witness's own record: the numbered batch statements (witness.anchor/1) that tie
// its receipts to Bitcoin, each naming the one before (docs/spec/witness-log-1.md
// section 4). BatchChain checks a run of them, checkBatches the whole public list, and
// BatchMemory holds the witness to the statements that came with a log's own proofs.

import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { getJson } from "./fetch.js";
import type { KnownWitness } from "./known.js";
import { proofFileOf } from "./prooffile.js";
import { checkStatement } from "./receipt.js";
import { quoted } from "./say.js";
import { isTime, objectHash, type Strings } from "./signed.js";
import { EXIT } from "./state.js";

export const BATCHES_FILE = "batches.json";
const MAX_PAGE_BYTES = 1 << 20;

export type Signed = Strings;
export const statementHash = objectHash;

// Two statements that the witness signed and that can't both be in one record. The two
// together show it to anyone who has the witness's key.
export class TwoHistories extends Error {
  constructor(
    readonly one: Signed,
    readonly other: Signed,
    why: string,
  ) {
    super(why);
    this.name = "TwoHistories";
  }
}

// The same number must mean the same statement.
function same(one: Signed, other: Signed): void {
  if (statementHash(one) !== statementHash(other)) throw new TwoHistories(one, other, `the witness signed two different statements as batch ${one["batch"]}`);
}

// Two among these, which somebody kept, that can't both be in one record; or null. Those that
// the witness didn't sign show nothing.
export function twoAmong(statements: readonly Signed[], w: KnownWitness): TwoHistories | null {
  const byNumber = new Map<string, Signed>();
  try {
    for (const s of statements) {
      try {
        checkStatement(s, w);
      } catch {
        continue;
      }
      const n = Number(s["batch"]);
      const [have, before, after] = [n, n - 1, n + 1].map((k) => byNumber.get(String(k)));
      if (have !== undefined) same(have, s);
      for (const [a, b] of [[before, s], [s, after]] as const) {
        if (a !== undefined && b !== undefined && b["previous_batch_sha256"] !== statementHash(a)) throw new TwoHistories(a, b, `batch ${b["batch"]} doesn't name the batch ${a["batch"]} that the witness signed`);
      }
      byNumber.set(s["batch"]!, s);
    }
  } catch (e) {
    if (e instanceof TwoHistories) return e;
    throw e;
  }
  return null;
}

// Statements in order, each checked against the one before. Throws a plain sentence on
// any fault, TwoHistories when what the witness signed contradicts itself.
export class BatchChain {
  count = 0;
  receipts = 0;

  // `last` is where the chain goes on from; undefined for its beginning.
  constructor(
    private readonly w: KnownWitness,
    public last?: Signed,
  ) {}

  get at(): number {
    return this.last === undefined ? 0 : Number(this.last["batch"]);
  }

  add(v: unknown): Signed {
    const want = this.at + 1;
    let s;
    try {
      s = checkStatement(v, this.w);
    } catch (e) {
      throw new Error(`the statement listed after batch ${this.at} can't be used: ${(e as Error).message}`);
    }
    const signed = v as Signed;
    if (s.batch !== want) throw new Error(`batch ${want} is missing from the witness's list, which goes on with batch ${s.batch}`);
    const before = this.last === undefined ? "" : statementHash(this.last);
    if (signed["previous_batch_sha256"] !== before) {
      if (this.last === undefined) throw new Error("batch 1 names a batch before it");
      throw new TwoHistories(this.last, signed, `batch ${want} doesn't name the batch ${this.at} that the witness signed`);
    }
    if (!isTime(s.createdAt)) throw new Error(`the time of batch ${want} is malformed`);
    if (this.last !== undefined && Date.parse(s.createdAt) < Date.parse(this.last["created_at"]!)) throw new Error(`batch ${want} is dated ${s.createdAt}, before batch ${this.at} (${this.last["created_at"]})`);
    this.last = signed;
    this.count++;
    this.receipts += s.receipts;
    return signed;
  }
}

interface Listed {
  statement: unknown;
  sha256: unknown;
  heights: unknown;
}

type Page = { kind: "page"; rows: Listed[]; more: boolean } | { kind: "wait"; ms: number } | { kind: "none"; why: string };

// One page of the public list: the statements after batch `after`. Never throws.
async function fetchPage(w: KnownWitness, after: number, timeoutMs: number, stop?: AbortSignal): Promise<Page> {
  const got = await getJson(`${w.url}/v1/witness/anchors?after=${after}`, timeoutMs, MAX_PAGE_BYTES, stop);
  if (got.kind === "none") {
    if (got.status === 429 || (got.status === 503 && got.waitMs !== undefined)) return { kind: "wait", ms: Math.min(Math.max(got.waitMs || 60_000, 1_000), 120_000) };
    return { kind: "none", why: got.status === 404 ? "this witness publishes no batches" : got.why };
  }
  const { anchors, next_after: next } = got.body;
  if (!Array.isArray(anchors)) return { kind: "none", why: "the witness's list is malformed" };
  const rows = anchors.map((a) => {
    const o = (a ?? {}) as Record<string, unknown>;
    return { statement: o["batch"], sha256: o["sha256"], heights: o["bitcoin_heights"] };
  });
  return { kind: "page", rows, more: next !== undefined && rows.length > 0 };
}

// The statements after `from` up to number `through`, or as many as can be had, each checked
// against the one before.
export async function batchesAfter(w: KnownWitness, from: Signed, through: number): Promise<Signed[]> {
  const chain = new BatchChain(w, from);
  const out: Signed[] = [];
  try {
    while (chain.at < through) {
      const page = await fetchPage(w, chain.at, 15_000);
      if (page.kind !== "page" || page.rows.length === 0) break;
      for (const { statement } of page.rows) if (chain.at < through) out.push(chain.add(statement));
    }
  } catch {
    /* what comes after this one doesn't go on from it */
  }
  return out;
}

export interface BatchesResult {
  exit: number;
  verdict: "ONE CHAIN" | "BROKEN" | "NOT CHECKED" | "NO BATCHES";
  text: string;
  batches: number;
  receipts: number;
  // The newest statement's number and hash: two people who read the same were shown the
  // same history.
  head?: { batch: number; sha256: string; created_at: string };
  twoHistories?: [Signed, Signed];
}

const WAITS = 10; // in a row, without an answer in between

// Reads every statement the witness lists and checks that they form one chain. `known`:
// statements that somebody kept, each of which must be in it.
export async function checkBatches(w: KnownWitness, o: { known?: readonly Signed[]; onWait?: (ms: number, at: number) => void; sleep?: (ms: number) => Promise<void> } = {}): Promise<BatchesResult> {
  const chain = new BatchChain(w);
  const known = new Map<number, Signed>();
  let inBitcoin = 0;
  let first = "";
  const sum = (): Pick<BatchesResult, "batches" | "receipts"> => ({ batches: chain.count, receipts: chain.receipts });
  try {
    for (const s of o.known ?? []) {
      const n = Number(s["batch"]);
      if (known.has(n)) same(known.get(n)!, s);
      known.set(n, s);
    }
    let waits = 0;
    for (;;) {
      const page = await fetchPage(w, chain.at, 15_000);
      if (page.kind === "wait" && ++waits <= WAITS) {
        o.onWait?.(page.ms, chain.at);
        await (o.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))))(page.ms);
        continue;
      }
      if (page.kind !== "page") {
        const why = page.kind === "wait" ? "the witness keeps asking to wait" : page.why;
        return { ...sum(), exit: EXIT.unreachable, verdict: "NOT CHECKED", text: `NOT CHECKED: ${why}.${chain.at > 0 ? ` Batches 1 to ${chain.at} are in order; what comes after them is not known.` : ""}` };
      }
      waits = 0;
      for (const row of page.rows) {
        const s = chain.add(row.statement);
        if (row.sha256 !== statementHash(s)) throw new Error(`the hash listed beside batch ${chain.at} is not that statement's`);
        const kept = known.get(chain.at);
        if (kept !== undefined) same(kept, s);
        known.delete(chain.at);
        if (chain.at === 1) first = s["created_at"]!;
        if (Array.isArray(row.heights) && row.heights.length > 0) inBitcoin++;
      }
      if (!page.more) break;
    }
    const left = [...known.keys()].sort((a, b) => a - b)[0];
    if (left !== undefined) throw new Error(`batch ${left} was signed, and the witness's list ends at batch ${chain.at}`);
  } catch (e) {
    const two = e instanceof TwoHistories ? { twoHistories: [e.one, e.other] as [Signed, Signed] } : {};
    const text = e instanceof TwoHistories ? `BROKEN: TWO HISTORIES: ${e.message}. Both are signed under its key, so it kept to no single record. Keep the two statements: they show it to anyone.` : `BROKEN: ${(e as Error).message}. Ask the witness why.`;
    return { ...sum(), exit: EXIT.changed, verdict: "BROKEN", text: `${text}${chain.at > 0 ? ` Batches 1 to ${chain.at} are in order.` : ""}`, ...two };
  }
  if (chain.last === undefined) return { ...sum(), exit: EXIT.waiting, verdict: "NO BATCHES", text: "NO BATCHES: the witness lists none yet." };
  const head = { batch: chain.at, sha256: statementHash(chain.last), created_at: chain.last["created_at"]! };
  return {
    ...sum(),
    exit: EXIT.ok,
    verdict: "ONE CHAIN",
    head,
    text: [
      `ONE CHAIN: ${chain.count === 1 ? "batch 1" : `batches 1 to ${chain.at}`}, ${first} to ${head.created_at}, ${chain.receipts} receipt(s). No number is missing, each is signed by ${w.isHeadlessOracle ? w.name : quoted(w.name)}, names the one before and is not dated before it.`,
      `Newest: batch ${head.batch}, ${head.sha256}. Somebody who was shown another history reads another hash for that number: compare it with theirs.`,
      `${inBitcoin} of ${chain.count} are listed with a Bitcoin block. That is the witness's word here; checking a receipt with --bitcoin compares its block.`,
    ].join("\n"),
  };
}

// batches.json. `ahead`: statements seen that haven't been led back to `last` yet.
interface Kept {
  last: Signed;
  ahead: Signed[];
  two_histories?: { why: string; statements: [Signed, Signed] };
  // Why they couldn't be led back yet.
  open?: string;
}

function readKept(dir: string): Kept | null {
  try {
    const o = JSON.parse(readFileSync(join(dir, BATCHES_FILE), "utf8")) as Kept;
    return typeof o.last === "object" && o.last !== null && Array.isArray(o.ahead) ? o : null;
  } catch {
    return null;
  }
}

// What is worth saying about the witness's batches to whoever checks this log, or null.
export function batchWarning(dir: string): { text: string; twoHistories: boolean } | null {
  const k = readKept(dir);
  if (k?.two_histories !== undefined) {
    return { twoHistories: true, text: `WARNING, TWO HISTORIES: ${quoted(k.two_histories.why)}. This is about the witness and not about the log. Both signed statements are in ${basename(proofFileOf(dir))}, beside the log: keep that file, it shows this to anyone.` };
  }
  if (k?.open !== undefined) return { twoHistories: false, text: `The witness's batches could not be led back to the ones seen before yet: ${quoted(k.open)}. See: chirindo witness batches` };
  return null;
}

// Every statement remembered for a log, unchecked.
export function keptStatements(dir: string): Signed[] {
  const k = readKept(dir);
  return k === null ? [] : [k.last, ...k.ahead, ...(k.two_histories?.statements ?? [])];
}

// Remembers the last statement seen for this log and requires every later one to lead
// back to it. Asks for one page at a time, and only when it is given time to.
export class BatchMemory {
  // Every statement that came with a proof, by number.
  private readonly known = new Map<number, Signed>();
  private kept: Kept | null;

  constructor(
    private readonly dir: string,
    private readonly w: KnownWitness,
    proofs: readonly Signed[],
    private readonly onTwo?: (text: string, two: [Signed, Signed]) => void,
  ) {
    this.kept = readKept(dir);
    try {
      if (this.kept !== null) for (const s of [this.kept.last, ...this.kept.ahead]) checkStatement(s, w);
    } catch {
      this.kept = null; // damaged, or edited: start again from the proofs
    }
    // Without a memory the walk starts at the oldest of them.
    const all = [...(this.kept?.ahead ?? []), ...proofs].sort((a, b) => Number(a["batch"]) - Number(b["batch"]));
    if (this.kept === null && all[0] !== undefined) this.kept = { last: all[0], ahead: [] };
    for (const s of all) this.guard(() => this.learn(s));
  }

  private get at(): number {
    return this.kept === null ? 0 : Number(this.kept.last["batch"]);
  }

  private get newest(): number {
    let n = 0;
    for (const k of this.known.keys()) n = Math.max(n, k);
    return n;
  }

  private learn(s: Signed): void {
    const n = Number(s["batch"]);
    const have = this.known.get(n) ?? (n === this.at ? this.kept?.last : undefined);
    if (have !== undefined) same(have, s);
    this.known.set(n, s);
  }

  // A statement that came with a proof and was checked with it.
  saw(s: Signed): void {
    if (this.kept?.two_histories !== undefined) return;
    this.guard(() => {
      this.kept ??= { last: s, ahead: [] };
      this.learn(s);
      // An older one than expected: the walk starts again from it.
      if (Number(s["batch"]) < this.at) {
        this.known.set(this.at, this.kept.last);
        this.kept = { last: s, ahead: [] };
      }
      this.write();
    });
  }

  // True while a statement seen hasn't been led back to the last one yet.
  get behind(): boolean {
    return this.kept !== null && this.kept.two_histories === undefined && this.newest > this.at;
  }

  // One request for what is in between. False when it got no further.
  async step(timeoutMs: number, stop: AbortSignal, mine: () => boolean): Promise<boolean> {
    if (!this.behind || this.kept === null) return true;
    const page = await fetchPage(this.w, this.at, timeoutMs, stop);
    if (stop.aborted || !mine()) return false;
    return this.guard(() => {
      if (page.kind !== "page") throw new Error(page.kind === "wait" ? "the witness asks to wait" : page.why);
      const to = this.newest;
      const chain = new BatchChain(this.w, this.kept!.last);
      for (const { statement } of page.rows) {
        if (chain.at >= to) break;
        const s = chain.add(statement);
        this.learnt(s);
      }
      if (chain.count === 0 || (chain.at < to && !page.more)) throw new Error(`batch ${to} was signed, and the witness's list ends at batch ${chain.at}`);
      this.write();
    });
  }

  private learnt(s: Signed): void {
    const have = this.known.get(Number(s["batch"]));
    if (have !== undefined) same(have, s);
    this.kept = { last: s, ahead: [] };
  }

  private guard(f: () => void): boolean {
    try {
      f();
      return true;
    } catch (e) {
      if (this.kept === null) return false;
      const { last } = this.kept;
      if (e instanceof TwoHistories) this.kept = { last, ahead: [], two_histories: { why: e.message, statements: [e.one, e.other] } };
      else this.kept = { last, ahead: [], open: (e as Error).message };
      this.write();
      if (e instanceof TwoHistories) this.onTwo?.(batchWarning(this.dir)?.text ?? e.message, [e.one, e.other]);
      return false;
    }
  }

  private write(): void {
    const at = this.at;
    const doc = { ...this.kept!, ahead: [...this.known].filter(([n]) => n > at).map(([, s]) => s) };
    const tmp = join(this.dir, `${BATCHES_FILE}.${randomUUID()}`);
    try {
      writeFileSync(tmp, JSON.stringify(doc) + "\n", { mode: 0o600, flag: "wx" });
      renameSync(tmp, join(this.dir, BATCHES_FILE));
    } catch {
      rmSync(tmp, { force: true }); // a full disk costs this memory, never a receipt
    }
  }
}
