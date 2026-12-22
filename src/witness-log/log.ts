// A log whose every entry gets an outside receipt.
//
//   const log = await openWitnessedLog("agent.log");
//   const { receipt } = await log.record({ refund: "R-1042", amount: "49.00" });
//
// Entries stay in the log file. The witness gets a count, one hash, an id, a time,
// a public key and a signature. While one request is on its way, further entries
// wait and share the next one, so a busy log needs no more than one request at a
// time and every entry still gets its own receipt.

import { randomBytes } from "node:crypto";
import { closeSync, fstatSync, openSync, readSync, statSync, writeSync } from "node:fs";
import { buildCheckpointFromHead } from "../checkpoint.js";
import { publicKeyFromPrivate } from "../vendor/recorder/index.js";
import { WITNESS_POST_TIMEOUT_MS, collectReceiptsFromWitness, witnessCheckpoint, type WitnessReceipt } from "../witness.js";
import { buildActionReceipt, countOf, coveringReceipt, receiptFault, type ActionReceipt } from "./receipt.js";
import {
  EXIT,
  SECRET_ENV,
  WitnessLogError,
  appendLeaves,
  appendReceipt,
  chooseWitness,
  loadOrCreateIdentity,
  readLeaves,
  readReceipts,
  readSegmentStart,
  stateDirFor,
  takeLock,
  witnessPubOf,
  writeSegmentStart,
  type Identity,
  type WitnessOptions,
} from "./state.js";
import { LogTree, leafHash, tagged } from "./tree.js";

// How often a log may ask for a receipt. The free pool is shared by everyone, so
// one log takes at most 40 in a burst and then one every 3 minutes (480 a day).
// Each covers every entry written so far, however many.
export const BURST = 40;
export const REFILL_SECONDS = 180;
const RETRY_FIRST_MS = 5_000;
const RETRY_MAX_MS = 300_000;
const READ_CHUNK = 1 << 20;

// Splits bytes into entries as section 1 of the spec says.
export class EntrySplitter {
  private carry: Buffer = Buffer.alloc(0);

  push(chunk: Buffer): Buffer[] {
    const b = this.carry.length === 0 ? chunk : Buffer.concat([this.carry, chunk]);
    const out: Buffer[] = [];
    let at = 0;
    for (let nl = b.indexOf(10, at); nl >= 0; nl = b.indexOf(10, at)) {
      const end = nl > at && b[nl - 1] === 13 ? nl - 1 : nl;
      if (end > at) out.push(b.subarray(at, end));
      at = nl + 1;
    }
    this.carry = Buffer.from(b.subarray(at));
    return out;
  }

  // Bytes after the last newline: an entry still being written.
  get unfinished(): Buffer {
    return this.carry;
  }
}

export function readFrom(fd: number, offset: number, each: (chunk: Buffer) => void): number {
  let at = offset;
  for (;;) {
    const buf = Buffer.allocUnsafe(READ_CHUNK);
    const n = readSync(fd, buf, 0, READ_CHUNK, at);
    if (n === 0) return at;
    at += n;
    each(buf.subarray(0, n));
  }
}

export interface CoverResult {
  ok: boolean;
  error?: string;
}

// The writer's side of one log: reads the file, keeps the tree, asks for receipts.
export class LogWriter {
  readonly dir: string;
  readonly identity: Identity;
  readonly created: boolean;
  readonly tree = new LogTree();
  readonly receipts: WitnessReceipt[];
  // Entries covered by a receipt.
  covered = 0;
  private segmentStart = 0;
  private fd = -1;
  private ino = 0n;
  private offset = 0;
  private splitter = new EntrySplitter();
  private readonly unlock: () => void;

  private constructor(
    readonly path: string | null,
    dir: string,
    identity: Identity,
    created: boolean,
    unlock: () => void,
  ) {
    this.dir = dir;
    this.identity = identity;
    this.created = created;
    this.unlock = unlock;
    this.receipts = readReceipts(dir);
  }

  // `path` is the log file; with `input` the entries come from there instead
  // (standard input), and `dir` says where the state is kept.
  static async open(o: {
    path?: string | undefined;
    dir?: string | undefined;
    input?: Buffer | undefined;
    rotated?: boolean | undefined;
    witness?: WitnessOptions | undefined;
    secret?: string | undefined;
    lockWaitMs?: number | undefined;
  }): Promise<LogWriter> {
    const dir = o.dir ?? stateDirFor(o.path!);
    const unlock = await takeLock(dir, o.lockWaitMs ?? 15_000);
    let w: LogWriter | undefined;
    try {
      const { identity, created } = await loadOrCreateIdentity(dir, chooseWitness(o.witness), o.secret ?? process.env[SECRET_ENV], async (who) => {
        // This secret may have been used before, on a disk that is gone. What the
        // witness holds is what the log is compared with, as with kept receipts.
        const got = await collectReceiptsFromWitness(who.witness.url, who.kid, who.sessionId);
        if (!got.ok) throw new WitnessLogError(EXIT.unreachable, `The witness could not be asked whether this log exists already (${got.reason}). Nothing was started. It is safe to run this again.`);
        for (const r of got.receipts) {
          const fault = receiptFault(r, who, who.witness);
          if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `The witness returned a receipt that can't be used: ${fault}.`);
        }
        for (const r of got.receipts) appendReceipt(dir, r as WitnessReceipt);
        return got.receipts.length;
      });
      w = new LogWriter(o.input === undefined ? o.path! : null, dir, identity, created, unlock);
      w.load(o.input, o.rotated === true);
      return w;
    } catch (e) {
      if (w !== undefined) w.close();
      else unlock();
      throw e;
    }
  }

  get logId(): string {
    return `${this.identity.kid}/${this.identity.sessionId}`;
  }

  get unfinished(): boolean {
    return this.splitter.unfinished.length > 0;
  }

  private load(input: Buffer | undefined, rotated: boolean): void {
    const known = readLeaves(this.dir);
    this.segmentStart = readSegmentStart(this.dir);
    if (rotated) {
      this.segmentStart = known.length;
      writeSegmentStart(this.dir, this.segmentStart);
    }
    const now: Buffer[] = [];
    if (input !== undefined) for (const e of this.splitter.push(input)) now.push(leafHash(e));
    else {
      this.openFile();
      this.offset = readFrom(this.fd, 0, (c) => {
        for (const e of this.splitter.push(c)) now.push(leafHash(e));
      });
    }
    const hint = ` If the log was rotated or emptied on purpose, keep the old file and run once with --rotated.`;
    const overlap = Math.min(now.length, known.length - this.segmentStart);
    for (let i = 0; i < overlap; i++) {
      if (!now[i]!.equals(known[this.segmentStart + i]!)) {
        throw new WitnessLogError(EXIT.changed, `CHANGED: entry ${this.segmentStart + i + 1} is not what it was when it was first recorded. Nothing was sent: a new receipt would vouch for the changed log.${i === 0 ? hint : ""}`);
      }
    }
    if (this.segmentStart + now.length < known.length) {
      throw new WitnessLogError(EXIT.shorter, `SHORTER: ${known.length} entries were recorded and ${this.segmentStart + now.length} are left. Nothing was sent.${hint}`);
    }
    for (const l of known) this.tree.add(l);
    const fresh = now.slice(overlap);
    for (const l of fresh) this.tree.add(l);
    // The receipts kept here must fit the log before another is asked for. This
    // also catches a changed log when the leaves file was lost.
    for (const r of this.receipts) {
      const fault = receiptFault(r, this.identity, this.identity.witness);
      if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `A receipt kept in ${this.dir} can't be used: ${fault}.`);
      const n = countOf(r);
      if (n > this.tree.size) throw new WitnessLogError(EXIT.shorter, `SHORTER: the witness saw ${n} entries on ${r["received_at"]} and ${this.tree.size} are left. Nothing was sent.${hint}`);
      if (tagged(this.tree.root(n)) !== r["last_entry_hash"]) {
        throw new WitnessLogError(EXIT.changed, `CHANGED: entries 1 to ${n} are not what the witness saw on ${r["received_at"]}. Nothing was sent.`);
      }
      this.covered = Math.max(this.covered, n);
    }
    appendLeaves(this.dir, known.length, fresh);
  }

  private openFile(): void {
    try {
      this.fd = openSync(this.path!, "r");
    } catch (e) {
      throw new WitnessLogError(EXIT.usage, `Can't read ${this.path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
    }
    const st = fstatSync(this.fd, { bigint: true });
    if (!st.isFile()) throw new WitnessLogError(EXIT.usage, `${this.path} is not a file.`);
    this.ino = st.ino;
  }

  // Takes in what was added to the file since the last call. When the file was
  // replaced or emptied, what is left of the old one is read first and the new one
  // continues the same record. Returns the entry number at which that happened.
  readNew(): { continuedAt?: number } {
    if (this.path === null) return {};
    let st: { size: number; ino: bigint } | null = null;
    try {
      const s = statSync(this.path, { bigint: true });
      st = { size: Number(s.size), ino: s.ino };
    } catch {
      /* moved away and not made again yet */
    }
    this.take();
    if (st === null || (st.ino === this.ino && st.size >= this.offset)) return {};
    // Checked again on the open file: a file that grew past `offset` while it was
    // read above is not a shorter one.
    if (st.ino === this.ino && fstatSync(this.fd).size >= this.offset) return {};
    closeSync(this.fd);
    this.segmentStart = this.tree.size;
    writeSegmentStart(this.dir, this.segmentStart);
    this.splitter = new EntrySplitter();
    this.offset = 0;
    this.openFile();
    this.take();
    return { continuedAt: this.segmentStart + 1 };
  }

  private take(): void {
    const fresh: Buffer[] = [];
    this.offset = readFrom(this.fd, this.offset, (c) => {
      for (const e of this.splitter.push(c)) fresh.push(leafHash(e));
    });
    if (fresh.length === 0) return;
    appendLeaves(this.dir, this.tree.size, fresh);
    for (const l of fresh) this.tree.add(l);
  }

  // Adds one entry to the log file and returns its number.
  append(line: Buffer): number {
    if (line.includes(10) || line.includes(13)) throw new Error("an entry is one line");
    if (line.length === 0) throw new Error("an entry can't be empty");
    this.readNew();
    const fd = openSync(this.path!, "a");
    try {
      const bytes = Buffer.concat([Buffer.from(this.unfinished ? "\n" : ""), line, Buffer.from("\n")]);
      let at = 0;
      while (at < bytes.length) at += writeSync(fd, bytes, at);
    } finally {
      closeSync(fd);
    }
    const before = this.tree.size;
    const want = leafHash(line);
    this.readNew();
    // Another program may write to the same file, so its lines are skipped over.
    for (let i = this.tree.size - 1; i >= before; i--) if (this.tree.leaf(i).equals(want)) return i + 1;
    throw new Error("the entry was written but not found in the log afterwards");
  }

  // One receipt for everything recorded so far.
  async cover(timeoutMs = WITNESS_POST_TIMEOUT_MS, stop?: AbortSignal): Promise<CoverResult> {
    const count = this.tree.size;
    if (count === 0 || count === this.covered) return { ok: true };
    const w = this.identity.witness;
    const cp = buildCheckpointFromHead({ sessionId: this.identity.sessionId, count, lastEntryHash: tagged(this.tree.root(count)) }, this.identity);
    const out = await witnessCheckpoint(cp, publicKeyFromPrivate(this.identity.privateKey), { baseUrl: w.url, name: w.name, pinned: witnessPubOf(w) }, timeoutMs, stop);
    if (out.receipt === null) return { ok: false, error: out.error };
    appendReceipt(this.dir, out.receipt);
    this.receipts.push(out.receipt);
    this.covered = count;
    return { ok: true };
  }

  receiptFor(entry: number): ActionReceipt | null {
    if (!Number.isSafeInteger(entry) || entry < 1 || entry > this.tree.size) throw new WitnessLogError(EXIT.usage, `This log has ${this.tree.size} entries.`);
    const r = coveringReceipt(this.receipts, entry);
    return r === undefined ? null : buildActionReceipt(this.tree, this.identity, entry, r);
  }

  close(): void {
    if (this.fd >= 0) closeSync(this.fd);
    this.fd = -1;
    this.unlock();
  }
}

export function explain(error: string | undefined): string {
  switch (error) {
    case "witness_unreachable":
    case "witness_timeout":
      return "the witness could not be reached";
    case "witness_unavailable":
      return "the witness's free daily pool is used up or its store is down";
    case "RATE_LIMITED":
      return "too many requests from this network address in the last minute";
    case "witness_receipt_mismatch":
      return "the answer was not a receipt from the witness this log names. Check the witness's address, key and name";
    default:
      return `the witness refused (${error ?? "unknown"})`;
  }
}

export interface PumpOptions {
  burst?: number | undefined;
  refillSeconds?: number | undefined;
  onCovered?: ((count: number, receivedAt: string) => void) | undefined;
  onTrouble?: ((why: string, retryInMs: number) => void) | undefined;
}

// Keeps asking for receipts while entries wait for one, within the pacing above.
export class Pump {
  private tokens: number;
  private refilledAt = Date.now();
  private readonly burst: number;
  private readonly refillMs: number;
  private loop: Promise<void> | null = null;
  private closed = false;
  private wake: (() => void) | null = null;
  private readonly stop = new AbortController();
  private readonly waiters = new Set<{ entry: number; done: (ok: boolean) => void }>();
  lastError: string | undefined;

  constructor(
    private readonly log: LogWriter,
    private readonly o: PumpOptions = {},
  ) {
    this.burst = o.burst ?? BURST;
    this.refillMs = (o.refillSeconds ?? REFILL_SECONDS) * 1000;
    this.tokens = this.burst;
  }

  kick(): void {
    if (this.loop !== null || this.closed) return;
    this.loop = this.run().finally(() => {
      this.loop = null;
      // An entry may have come in between the loop's last look and its end.
      if (!this.closed && this.log.tree.size > this.log.covered) this.kick();
    });
  }

  // Resolves true when a receipt covers `entry`, false after `timeoutMs`.
  waitFor(entry: number, timeoutMs: number): Promise<boolean> {
    if (this.log.covered >= entry) return Promise.resolve(true);
    return new Promise((resolve) => {
      const w = {
        entry,
        done: (ok: boolean) => {
          clearTimeout(timer);
          this.waiters.delete(w);
          resolve(ok);
        },
      };
      const timer = setTimeout(() => w.done(false), timeoutMs);
      this.waiters.add(w);
      this.kick();
    });
  }

  private async run(): Promise<void> {
    let retry = RETRY_FIRST_MS;
    while (!this.closed && this.log.tree.size > this.log.covered) {
      const wait = this.takeToken();
      if (wait > 0) {
        this.lastError = "pacing";
        await this.sleep(wait);
        continue;
      }
      const r = await this.log.cover(WITNESS_POST_TIMEOUT_MS, this.stop.signal).catch((e: unknown): CoverResult => ({ ok: false, error: (e as Error).message }));
      if (r.ok) {
        retry = RETRY_FIRST_MS;
        this.lastError = undefined;
        this.o.onCovered?.(this.log.covered, this.log.receipts.at(-1)!["received_at"]!);
        for (const w of [...this.waiters]) if (w.entry <= this.log.covered) w.done(true);
        continue;
      }
      if (this.closed) return;
      this.lastError = r.error;
      this.o.onTrouble?.(explain(r.error), retry);
      await this.sleep(retry);
      retry = Math.min(retry * 2, RETRY_MAX_MS);
    }
  }

  // 0 when a request may go now, else how long until one may.
  private takeToken(): number {
    const now = Date.now();
    const gained = Math.floor((now - this.refilledAt) / this.refillMs);
    if (gained > 0) {
      this.tokens = Math.min(this.burst, this.tokens + gained);
      this.refilledAt += gained * this.refillMs;
    }
    if (this.tokens > 0) {
      if (this.tokens === this.burst) this.refilledAt = now;
      this.tokens--;
      return 0;
    }
    return this.refilledAt + this.refillMs - now;
  }

  // Never keeps the process alive by itself: close() is what waits.
  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      const timer = setTimeout(() => this.wake?.(), ms);
      timer.unref();
      this.wake = () => {
        clearTimeout(timer);
        this.wake = null;
        resolve();
      };
    });
  }

  // One last receipt, outside the pacing, then stops. True when nothing is left waiting.
  async close(timeoutMs = WITNESS_POST_TIMEOUT_MS): Promise<boolean> {
    this.closed = true;
    this.wake?.();
    const deadline = setTimeout(() => this.stop.abort(), timeoutMs);
    if (this.loop !== null) await this.loop;
    if (this.log.tree.size > this.log.covered && !this.stop.signal.aborted) {
      const r = await this.log.cover(timeoutMs, this.stop.signal).catch((e: unknown): CoverResult => ({ ok: false, error: (e as Error).message }));
      this.lastError = r.error;
    }
    clearTimeout(deadline);
    for (const w of [...this.waiters]) w.done(w.entry <= this.log.covered);
    return this.log.tree.size === this.log.covered;
  }
}

export interface Recorded {
  // The entry's number in the log, from 1.
  entry: number;
  // The exact line written, without its newline. The receipt is for these bytes.
  line: string;
  // The entry's own receipt, or null while it waits for one (`why` says why).
  receipt: ActionReceipt | null;
  why?: string;
}

export interface RecordOptions {
  // Reject instead of returning without a receipt. The entry stays in the log.
  // Use it before a step that must not happen unrecorded: no receipt, no refund.
  require?: boolean;
  timeoutMs?: number;
}

export interface OpenOptions {
  witness?: WitnessOptions;
  // At least 32 random characters. The same secret and log name give the same log ID
  // on any machine; without one the key is made at random and kept beside the log.
  secret?: string;
  // At most this many receipts in a burst, then one every `refillSeconds`.
  burst?: number;
  refillSeconds?: number;
}

export interface WitnessedLog {
  readonly logId: string;
  record(action: unknown, o?: RecordOptions): Promise<Recorded>;
  receipt(entry: number): ActionReceipt | null;
  // Waits up to 10 seconds for a last receipt and releases the log.
  close(): Promise<void>;
}

// Opens a log for this process and makes it if it isn't there. One process writes
// a log at a time.
export async function openWitnessedLog(path: string, o: OpenOptions = {}): Promise<WitnessedLog> {
  closeSync(openSync(path, "a", 0o600));
  const log = await LogWriter.open({ path, witness: o.witness, secret: o.secret });
  const pump = new Pump(log, { burst: o.burst, refillSeconds: o.refillSeconds });
  pump.kick(); // entries a stopped process left without a receipt
  let closed = false;
  return {
    logId: log.logId,
    async record(action, ro = {}) {
      if (closed) throw new Error("this log is closed");
      const line = entryLine(action);
      const entry = log.append(Buffer.from(line, "utf8"));
      const ok = await pump.waitFor(entry, ro.timeoutMs ?? 10_000);
      if (ok) return { entry, line, receipt: log.receiptFor(entry) };
      const why = pump.lastError === "pacing" ? "many receipts were asked for in a short time; the next one covers this entry too" : explain(pump.lastError ?? "witness_timeout");
      if (ro.require === true) throw new WitnessLogError(EXIT.waiting, `Entry ${entry} is in the log and has no outside receipt yet: ${why}.`);
      return { entry, line, receipt: null, why };
    },
    receipt: (entry) => log.receiptFor(entry),
    async close() {
      if (closed) return;
      closed = true;
      await pump.close();
      log.close();
    },
  };
}

// The line record() writes. The nonce keeps a neighbour's receipt from confirming
// a guess at what this entry says (spec section 3).
export function entryLine(action: unknown): string {
  const text = JSON.stringify({ time: new Date().toISOString(), action, nonce: randomBytes(12).toString("base64url") });
  if (JSON.stringify(action) === undefined) throw new Error("the action has no JSON form");
  return text;
}
