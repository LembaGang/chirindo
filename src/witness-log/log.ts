// A log whose every entry gets an outside receipt.
//
//   const log = await openWitnessedLog("agent.log");
//   const { receipt } = await log.record({ refund: "R-1042", amount: "49.00" });
//
// Entries stay in the log file. The witness gets a count, one hash, an id, a time,
// a public key and a signature. While one request is on its way, further entries
// wait and share the next one, so a busy log needs no more than one request at a
// time and every entry still gets its own receipt.
//
// Any number of processes may write the log. One of them asks for the receipts.

import { randomBytes } from "node:crypto";
import { closeSync, existsSync, fstatSync, fsyncSync, openSync, readSync, readdirSync, statSync, writeSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { buildCheckpointFromHead } from "../checkpoint.js";
import { publicKeyFromPrivate } from "../vendor/recorder/index.js";
import { WITNESS_POST_TIMEOUT_MS, collectReceiptsFromWitness, isWitnessAccountKey, witnessCheckpoint, type WitnessReceipt } from "../witness.js";
import { buildActionReceipt, countOf, coveringReceipt, receiptFault, type ActionReceipt } from "./receipt.js";
import {
  EXIT,
  SECRET_ENV,
  WitnessLogError,
  appendLeaves,
  appendReceipt,
  chooseWitness,
  loadIdentity,
  hasState,
  loadOrCreateIdentity,
  readLeaves,
  readReceipts,
  readSegmentStart,
  stateDirFor,
  takeLock,
  takeTurn,
  tryLock,
  witnessPubOf,
  writeSegmentStart,
  type Identity,
  type Lock,
  type WitnessOptions,
} from "./state.js";
import { LogTree, leafHash, tagged } from "./tree.js";

// How often a log may ask for a receipt. The free pool is shared by everyone, so
// one log takes at most 40 in a burst and then one every 3 minutes (480 a day).
// Each covers every entry written so far, however many. An Evidence plan key has a
// quota of its own: 200, then one every 110 seconds, stays inside the smallest one.
export const BURST = 40;
export const REFILL_SECONDS = 180;
const ACCOUNT_BURST = 200;
const ACCOUNT_REFILL_SECONDS = 110;
const ACCOUNT_KEY_ENV = "CHIRINDO_WITNESS_ACCOUNT_KEY";
const RETRY_FIRST_MS = 1_000;
const RETRY_MAX_MS = 300_000;
// A new entry may wake a waiting retry, at most this often.
const WAKE_AFTER_MS = 3_000;
export const POLL_MS = 200;
// After a rename, programs go on writing to the old file until they reopen the log.
// The new file's entries wait until the old one has been quiet for this long.
const ROTATE_GRACE_MS = 5_000;
const WATCH_OLD_MS = 600_000;
const READ_CHUNK = 1 << 20;
const TAIL = 64;
export const MAX_ENTRY = 1 << 20;

// Splits bytes into entries as section 1 of the spec says.
export class EntrySplitter {
  private carry: Buffer[] = [];

  push(chunk: Buffer): Buffer[] {
    const out: Buffer[] = [];
    let at = 0;
    for (let nl = chunk.indexOf(10); nl >= 0; nl = chunk.indexOf(10, at)) {
      const e = this.join(chunk.subarray(at, nl));
      const end = e.length > 0 && e[e.length - 1] === 13 ? e.length - 1 : e.length;
      if (end > 0) out.push(e.subarray(0, end));
      at = nl + 1;
    }
    if (at < chunk.length) this.carry.push(Buffer.from(chunk.subarray(at)));
    return out;
  }

  private join(rest: Buffer): Buffer {
    if (this.carry.length === 0) return rest;
    const e = Buffer.concat([...this.carry, rest]);
    this.carry = [];
    return e;
  }

  // Bytes after the last newline: an entry still being written.
  get unfinished(): Buffer {
    if (this.carry.length > 1) this.carry = [Buffer.concat(this.carry)];
    return this.carry[0] ?? Buffer.alloc(0);
  }

  // The end of a file that another file follows ends its last entry.
  end(): Buffer[] {
    const e = this.unfinished;
    this.carry = [];
    const n = e.length > 0 && e[e.length - 1] === 13 ? e.length - 1 : e.length;
    return n > 0 ? [e.subarray(0, n)] : [];
  }
}

export function readFrom(fd: number, offset: number, each: (chunk: Buffer) => void): number {
  let at = offset;
  const buf = Buffer.allocUnsafe(READ_CHUNK);
  for (;;) {
    const n = readSync(fd, buf, 0, READ_CHUNK, at);
    if (n === 0) return at;
    at += n;
    each(buf.subarray(0, n));
  }
}

// The leaf hashes of one file's entries. `closed` counts text after the last newline
// as an entry.
export function leavesOf(path: string, closed: boolean): { leaves: Buffer[]; unfinished: Buffer } {
  let fd: number;
  try {
    if (!statSync(path).isFile()) throw new Error("not a file");
    fd = openSync(path, "r");
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, `Can't read ${path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
  }
  const s = new EntrySplitter();
  const leaves: Buffer[] = [];
  try {
    readFrom(fd, 0, (c) => {
      for (const e of s.push(c)) leaves.push(leafHash(e));
    });
  } finally {
    closeSync(fd);
  }
  if (closed) for (const e of s.end()) leaves.push(leafHash(e));
  return { leaves, unfinished: s.unfinished };
}

function sameUpTo(a: readonly Buffer[], b: readonly Buffer[]): number {
  const n = Math.min(a.length, b.length);
  let i = 0;
  while (i < n && a[i]!.equals(b[i]!)) i++;
  return i;
}

// Whether `now` is the known entries edited, and not a new file: at least half of
// its entries, and at least two, were there before.
function looksEdited(known: readonly Buffer[], now: readonly Buffer[]): boolean {
  const had = new Set(known.map((l) => l.toString("latin1")));
  const kept = now.filter((l) => had.has(l.toString("latin1"))).length;
  return kept >= 2 && kept * 2 >= now.length;
}

export interface CoverResult {
  ok: boolean;
  error?: string;
}

const ROTATED_HINT = "If this is a new file after a rotation, run once with --rotated <the older file>.";

export interface OpenWriter {
  path: string;
  // Files that came before `path` and that nothing watched, oldest first.
  older?: readonly string[] | undefined;
  witness?: WitnessOptions | undefined;
  secret?: string | undefined;
  lock?: Lock | undefined;
  lockWaitMs?: number | undefined;
}

// The one process that asks for receipts: reads the file, keeps the tree.
export class LogWriter {
  readonly dir: string;
  readonly tree = new LogTree();
  readonly receipts: WitnessReceipt[];
  // Entries covered by a receipt.
  covered = 0;
  // Something to tell whoever runs this.
  onNotice: (text: string) => void = () => {};
  private segment: Buffer[] = []; // the leaves of the current file
  private fd = -1;
  private ino = 0n;
  private offset = 0;
  private tail: Buffer = Buffer.alloc(0); // the last bytes read before `offset`
  private readAt = 0n; // the file's mtime at the last read
  private splitter = new EntrySplitter();
  private movedAt = 0; // when a new file was first seen, 0 when none
  private old: { fd: number; offset: number; until: number; told: boolean } | null = null;

  private constructor(
    readonly path: string,
    dir: string,
    readonly identity: Identity,
    readonly created: boolean,
    private ask: boolean,
    private readonly lock: Lock,
  ) {
    this.dir = dir;
    this.receipts = readReceipts(dir);
  }

  static async open(o: OpenWriter): Promise<LogWriter> {
    const dir = stateDirFor(o.path);
    const lock = o.lock ?? (await takeLock(dir, o.lockWaitMs ?? 1_000));
    let w: LogWriter | undefined;
    try {
      const { identity, created, ask } = loadOrCreateIdentity(dir, chooseWitness(o.witness), o.secret ?? process.env[SECRET_ENV]);
      w = new LogWriter(o.path, dir, identity, created, ask, lock);
      w.load(o.older ?? []);
      if (ask) await w.askWitness();
      return w;
    } catch (e) {
      if (w !== undefined) w.close();
      else lock.release();
      throw e;
    }
  }

  get logId(): string {
    return `${this.identity.kid}/${this.identity.sessionId}`;
  }

  get unfinished(): boolean {
    return this.splitter.unfinished.length > 0;
  }

  private load(older: readonly string[]): void {
    const known = readLeaves(this.dir);
    for (const l of known) this.tree.add(l);
    const start = readSegmentStart(this.dir);
    const seg = known.slice(start);
    this.openFile();
    const now: Buffer[] = [];
    this.read((e) => now.push(leafHash(e)));
    const same = sameUpTo(seg, now);
    if (same === seg.length) {
      this.segment = seg;
      this.add(now.slice(seg.length));
    } else {
      // Not a continuation of what was read before: either the log was changed, or
      // it was rotated while nothing was watching.
      const files = older.length > 0 ? older : looksEdited(seg, now) ? [] : this.findOlder(seg);
      if (files.length === 0) {
        if (now.length < seg.length && same === now.length) {
          throw new WitnessLogError(EXIT.shorter, `SHORTER: ${known.length} entries were recorded and ${start + now.length} are left. Nothing was sent. ${ROTATED_HINT}`);
        }
        throw new WitnessLogError(EXIT.changed, `CHANGED: from entry ${start + same + 1} on, the log is not what was recorded. Nothing was sent: a new receipt would vouch for the changed log. ${ROTATED_HINT}`);
      }
      files.forEach((f, i) => {
        const { leaves } = leavesOf(f, true);
        const ok = i === 0 ? sameUpTo(seg, leaves) : 0;
        if (i === 0 && ok < seg.length) {
          throw new WitnessLogError(EXIT.changed, `CHANGED: ${f} should go on from entry ${start + 1}, and it differs from entry ${start + ok + 1} on. Nothing was sent.`);
        }
        this.segment = i === 0 ? seg : [];
        this.add(leaves.slice(ok));
      });
      this.startSegment();
      this.add(now);
    }
    // The receipts kept here must fit the log before another is asked for. This
    // also catches a changed log when the leaves file was lost.
    for (const r of this.receipts) {
      const fault = receiptFault(r, this.identity, this.identity.witness);
      if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `A receipt kept in ${this.dir} can't be used: ${fault}.`);
      this.fits(r);
    }
  }

  // Throws when the log no longer is what this receipt was signed for.
  private fits(r: WitnessReceipt): void {
    const n = countOf(r);
    if (r["fork"] === "true") throw new WitnessLogError(EXIT.changed, forked(n));
    if (n > this.tree.size) throw new WitnessLogError(EXIT.shorter, `SHORTER: the witness saw ${n} entries on ${r["received_at"]} and ${this.tree.size} are here. Nothing was sent. ${this.tree.size === 0 ? "If the log's disk is gone, bring back a copy of the log, or start a new log under another name." : ROTATED_HINT}`);
    if (tagged(this.tree.root(n)) !== r["last_entry_hash"]) throw new WitnessLogError(EXIT.changed, `CHANGED: at least one of entries 1 to ${n} is not what the witness saw on ${r["received_at"]}. Nothing was sent.`);
    this.covered = Math.max(this.covered, n);
  }

  // Takes in receipts that the witness holds and this folder doesn't. When the
  // witness can't be reached this is done before the first receipt instead.
  private async askWitness(): Promise<boolean> {
    const { identity: id } = this;
    const got = await collectReceiptsFromWitness(id.witness.url, id.kid, id.sessionId);
    if (!got.ok) return false;
    const have = new Set(this.receipts.map((r) => r["signature"]));
    for (const r of got.receipts) {
      const fault = receiptFault(r, id, id.witness);
      if (fault !== null) throw new WitnessLogError(EXIT.unreadable, `The witness returned a receipt that can't be used: ${fault}.`);
      const receipt = r as WitnessReceipt;
      if (have.has(receipt["signature"])) continue;
      this.fits(receipt);
      appendReceipt(this.dir, receipt);
      this.receipts.push(receipt);
    }
    this.ask = false;
    return true;
  }

  // A rotated file beside the log: named like it with a number or date behind, and
  // beginning with exactly the entries recorded before. More than one possible
  // answer is a question for a person.
  private findOlder(seg: readonly Buffer[]): string[] {
    if (seg.length === 0) return [];
    const full = resolve(this.path);
    const base = basename(full);
    const near = readdirSync(dirname(full))
      .filter((f) => f.startsWith(base) && /^[.-]\d[\d._-]*$/.test(f.slice(base.length)))
      .map((f) => join(dirname(full), f))
      .filter((f) => statSync(f).isFile());
    const fit = near.filter((f) => sameUpTo(seg, leavesOf(f, true).leaves) === seg.length);
    if (fit.length !== 1) return [];
    const at = statSync(fit[0]!).mtimeMs;
    if (near.some((f) => f !== fit[0] && statSync(f).mtimeMs > at)) return [];
    this.onNotice(`The log was rotated. ${basename(fit[0]!)} was read to its end first.`);
    return fit;
  }

  private openFile(): void {
    try {
      this.fd = openSync(this.path, "r");
    } catch (e) {
      throw new WitnessLogError(EXIT.usage, `Can't read ${this.path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
    }
    const st = fstatSync(this.fd, { bigint: true });
    if (!st.isFile()) throw new WitnessLogError(EXIT.usage, `${this.path} is not a file.`);
    this.ino = st.ino;
    this.offset = 0;
    this.tail = Buffer.alloc(0);
    this.splitter = new EntrySplitter();
  }

  // Reads what the open file has beyond `offset`.
  private read(each: (entry: Buffer) => void): void {
    this.offset = readFrom(this.fd, this.offset, (c) => {
      for (const e of this.splitter.push(c)) each(e);
      this.tail = Buffer.from(c.length >= TAIL ? c.subarray(c.length - TAIL) : Buffer.concat([this.tail, c]).subarray(-TAIL));
      this.lock.touch();
    });
    this.readAt = fstatSync(this.fd, { bigint: true }).mtimeNs;
  }

  private add(fresh: readonly Buffer[]): void {
    if (fresh.length === 0) return;
    appendLeaves(this.dir, this.tree.size, fresh);
    for (const l of fresh) {
      this.tree.add(l);
      this.segment.push(l);
    }
  }

  private startSegment(): void {
    writeSegmentStart(this.dir, this.tree.size);
    this.segment = [];
  }

  // Takes in what was added since the last call, through a rotation too. Throws
  // CHANGED or SHORTER when the file was rewritten: a rewritten log must not get
  // another receipt.
  readNew(graceMs = ROTATE_GRACE_MS): void {
    this.lateLines();
    let there: bigint | null = null;
    let size = 0;
    try {
      const s = statSync(this.path, { bigint: true });
      there = s.ino;
      size = Number(s.size);
    } catch {
      /* moved away and not made again yet */
    }
    if (there === null || there === this.ino) {
      const st = fstatSync(this.fd, { bigint: true });
      if (Number(st.size) < this.offset || !this.tailStands()) return this.replaced(true);
      // The same length and a new time: written over in place, or only touched.
      if (Number(st.size) === this.offset && st.mtimeNs !== this.readAt) this.compareAll();
      this.take();
      return;
    }
    const before = this.offset;
    this.take();
    if (this.movedAt === 0 || this.offset > before) this.movedAt = Date.now();
    if (size === 0 && graceMs > 0) return; // nothing to go on with yet
    if (Date.now() - this.movedAt < graceMs) return;
    this.movedAt = 0;
    this.replaced(false);
  }

  private take(): void {
    const fresh: Buffer[] = [];
    this.read((e) => fresh.push(leafHash(e)));
    this.add(fresh);
  }

  // False when the bytes before `offset` are no longer the ones read there: the file
  // was emptied and has already grown past where it was.
  private tailStands(): boolean {
    if (this.tail.length === 0) return true;
    const b = Buffer.alloc(this.tail.length);
    return readSync(this.fd, b, 0, b.length, this.offset - b.length) === b.length && b.equals(this.tail);
  }

  private compareAll(): void {
    const { leaves } = leavesOf(this.path, false);
    const same = sameUpTo(this.segment, leaves);
    if (same < this.segment.length) this.rewritten(same, leaves.length);
    this.readAt = fstatSync(this.fd, { bigint: true }).mtimeNs;
  }

  private rewritten(same: number, left: number): never {
    const first = this.tree.size - this.segment.length;
    if (same === left) throw new WitnessLogError(EXIT.shorter, `SHORTER: ${this.tree.size} entries were recorded and ${first + left} are left. Stopped: nothing more is sent for this log.`);
    throw new WitnessLogError(EXIT.changed, `CHANGED: from entry ${first + same + 1} on, the log is not what was recorded. Stopped: a new receipt would vouch for the changed log.`);
  }

  // The path names another file, or the same one was emptied (`inPlace`).
  private replaced(inPlace: boolean): void {
    const oldFd = this.fd;
    const oldOffset = this.offset;
    const ending = this.splitter.end().map(leafHash);
    this.openFile();
    const now: Buffer[] = [];
    this.read((e) => now.push(leafHash(e)));
    const same = sameUpTo(this.segment, now);
    if (this.segment.length > 0 && same === this.segment.length) {
      // The same entries in a new file, as some editors save: nothing was lost.
      closeSync(oldFd);
      this.add(now.slice(same));
      return;
    }
    if (looksEdited(this.segment, now)) {
      closeSync(oldFd);
      this.rewritten(same, now.length);
    }
    this.add(ending);
    this.startSegment();
    this.add(now);
    if (inPlace) closeSync(oldFd);
    else {
      if (this.old !== null) closeSync(this.old.fd);
      this.old = { fd: oldFd, offset: oldOffset, until: Date.now() + WATCH_OLD_MS, told: false };
    }
    this.onNotice(
      `The file was ${inPlace ? "emptied" : "replaced"}. The same record goes on from entry ${this.tree.size - now.length + 1}. Keep the older file: whoever checks the log needs both.` +
        (inPlace ? " Lines written just before it was emptied may be missing from the record; rotating by rename loses none." : ""),
    );
  }

  private lateLines(): void {
    const o = this.old;
    if (o === null) return;
    const size = fstatSync(o.fd).size;
    if (size > o.offset && !o.told) {
      o.told = true;
      this.onNotice("Lines were still written to the older file after the log had moved on. They have no receipts, and a check of both files will read CHANGED from there. Make the program reopen its log at rotation.");
    }
    if (Date.now() > o.until || o.told) {
      closeSync(o.fd);
      this.old = null;
    }
  }

  // Adds one entry to the log file and returns its number.
  append(line: Buffer): number {
    this.readNew(0);
    const before = this.tree.size;
    appendLine(this.path, line);
    this.readNew(0);
    // Another program may write to the same file, so its lines are skipped over.
    const want = leafHash(line);
    for (let i = this.tree.size - 1; i >= before; i--) if (this.tree.leaf(i).equals(want)) return i + 1;
    throw new Error("the entry was written but not found in the log afterwards");
  }

  // One receipt for everything recorded so far.
  async cover(timeoutMs = WITNESS_POST_TIMEOUT_MS, stop?: AbortSignal): Promise<CoverResult> {
    if (this.ask && !(await this.askWitness())) return { ok: false, error: "witness_unreachable" };
    const count = this.tree.size;
    if (count === 0 || count === this.covered) return { ok: true };
    const w = this.identity.witness;
    const accountKey = accountKeyOf();
    const cp = buildCheckpointFromHead({ sessionId: this.identity.sessionId, count, lastEntryHash: tagged(this.tree.root(count)) }, this.identity);
    const target = { baseUrl: w.url, name: w.name, pinned: witnessPubOf(w), ...(accountKey === undefined ? {} : { accountKey }) };
    const out = await witnessCheckpoint(cp, publicKeyFromPrivate(this.identity.privateKey), target, timeoutMs, stop);
    if (out.receipt === null) return { ok: false, error: out.error };
    if (receiptFault(out.receipt, this.identity, w) !== null) return { ok: false, error: "witness_receipt_mismatch" };
    appendReceipt(this.dir, out.receipt);
    this.receipts.push(out.receipt);
    if (out.receipt["fork"] === "true") throw new WitnessLogError(EXIT.changed, forked(count));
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
    if (this.old !== null) closeSync(this.old.fd);
    this.fd = -1;
    this.old = null;
    this.lock.release();
  }
}

function forked(n: number): string {
  return `FORKED: the witness already holds a different record of entries 1 to ${n} under this log's ID. Two copies of the log are being written, or its key was used elsewhere. Stopped: a log ID belongs to one log in one place.`;
}

export function accountKeyOf(): string | undefined {
  const k = process.env[ACCOUNT_KEY_ENV]?.trim();
  if (k === undefined || k === "") return undefined;
  if (!isWitnessAccountKey(k)) throw new WitnessLogError(EXIT.usage, `$${ACCOUNT_KEY_ENV} is not ho_live_ followed by 64 lowercase hex characters.`);
  return k;
}

// Written to the disk before it returns: the witness must not sign for a line that a
// power cut then takes away.
function appendLine(path: string, line: Buffer): void {
  if (line.includes(10) || line.includes(13)) throw new Error("an entry is one line");
  if (line.length === 0) throw new Error("an entry can't be empty");
  if (line.length > MAX_ENTRY) throw new Error(`an entry can hold at most ${MAX_ENTRY} bytes`);
  const fd = openSync(path, "a+");
  try {
    const size = fstatSync(fd).size;
    const last = Buffer.alloc(1);
    const open = size > 0 && readSync(fd, last, 0, 1, size - 1) === 1 && last[0] !== 10;
    const bytes = Buffer.concat([Buffer.from(open ? "\n" : ""), line, Buffer.from("\n")]);
    let at = 0;
    while (at < bytes.length) at += writeSync(fd, bytes, at);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function explain(error: string | undefined, url?: string): string {
  switch (error) {
    case "witness_unreachable":
    case "witness_timeout":
      return `the witness${url === undefined ? "" : ` at ${url}`} could not be reached`;
    case "witness_unavailable":
      return "the witness's free daily pool is used up or its store is down";
    case "quota_exceeded":
      return "the account's daily quota is used up";
    case "RATE_LIMITED":
      return "too many requests from this network address in the last minute";
    case "witness_receipt_mismatch":
      return "the answer was not a receipt from the witness this log names. Check the witness's address, key and name";
    case "pacing":
      return "this log asked for many receipts in a short time";
    default:
      return /^[A-Za-z0-9_]+$/.test(error ?? "") ? `the witness refused (${error})` : `the receipt could not be handled here (${error ?? "unknown"})`;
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
  private readonly burst: number;
  private readonly refillMs: number;
  private loop: Promise<void> | null = null;
  private closed = false;
  private wake: (() => void) | null = null;
  private pausedFor: "retry" | "pacing" | null = null;
  private pausedUntil = 0;
  private triedAt = 0;
  private readonly stop = new AbortController();
  private readonly waiters = new Set<{ entry: number; done: (ok: boolean) => void }>();
  lastError: string | undefined;
  // Set when the log must get no more receipts (it was changed, or is forked).
  fatal: Error | undefined;

  constructor(
    private readonly log: LogWriter,
    private readonly o: PumpOptions = {},
  ) {
    const own = accountKeyOf() !== undefined;
    this.burst = o.burst ?? (own ? ACCOUNT_BURST : BURST);
    this.refillMs = (o.refillSeconds ?? (own ? ACCOUNT_REFILL_SECONDS : REFILL_SECONDS)) * 1000;
  }

  kick(): void {
    if (this.loop !== null || this.closed || this.fatal !== undefined) return;
    this.loop = this.run().finally(() => {
      this.loop = null;
      // An entry may have come in between the loop's last look and its end.
      if (this.log.tree.size > this.log.covered) this.kick();
    });
  }

  fail(e: Error): void {
    this.fatal = e;
    this.wake?.();
    this.release();
  }

  // Resolves true when a receipt covers `entry`; false after `timeoutMs`, or sooner
  // when it is clear that none will come in that time.
  waitFor(entry: number, timeoutMs: number): Promise<boolean> {
    if (this.log.covered >= entry) return Promise.resolve(true);
    if (this.fatal !== undefined) return Promise.resolve(false);
    if (this.pausedFor === "pacing" && this.pausedUntil - Date.now() > timeoutMs) return Promise.resolve(false);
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
      if (this.pausedFor === "retry") {
        if (Date.now() - this.triedAt >= WAKE_AFTER_MS) this.wake?.();
        else if (this.pausedUntil - Date.now() > timeoutMs) w.done(false);
      }
      this.kick();
    });
  }

  private release(): void {
    for (const w of [...this.waiters]) w.done(w.entry <= this.log.covered);
  }

  private async run(): Promise<void> {
    let failures = 0;
    while (!this.closed && this.fatal === undefined && this.log.tree.size > this.log.covered) {
      const r = await this.once(WITNESS_POST_TIMEOUT_MS);
      if (r === null) return;
      if (typeof r === "number") {
        this.lastError = "pacing";
        this.release();
        await this.pause("pacing", r);
        continue;
      }
      if (r.ok) {
        failures = 0;
        this.lastError = undefined;
        this.o.onCovered?.(this.log.covered, this.log.receipts.at(-1)!["received_at"]!);
        for (const w of [...this.waiters]) if (w.entry <= this.log.covered) w.done(true);
        continue;
      }
      if (this.closed) return;
      this.lastError = r.error;
      const wait = Math.min(RETRY_FIRST_MS * 5 ** failures, RETRY_MAX_MS);
      failures++;
      // One quick second try, then whoever waits is told.
      if (failures > 1) {
        this.release();
        this.o.onTrouble?.(explain(r.error, this.log.identity.witness.url), wait);
      }
      await this.pause("retry", wait);
    }
  }

  // One request. A number: how long until one may go. Null: never again.
  private async once(timeoutMs: number): Promise<CoverResult | number | null> {
    try {
      const wait = takeTurn(this.log.dir, this.burst, this.refillMs);
      if (wait > 0) return wait;
      this.triedAt = Date.now();
      return await this.log.cover(timeoutMs, this.stop.signal);
    } catch (e) {
      if (e instanceof WitnessLogError) {
        this.fail(e);
        return null;
      }
      return { ok: false, error: (e as Error).message };
    }
  }

  // Never keeps the process alive by itself: close() is what waits.
  private pause(why: "retry" | "pacing", ms: number): Promise<void> {
    this.pausedFor = why;
    this.pausedUntil = Date.now() + ms;
    return new Promise((done) => {
      const timer = setTimeout(() => this.wake?.(), ms);
      timer.unref();
      this.wake = () => {
        clearTimeout(timer);
        this.wake = null;
        this.pausedFor = null;
        done();
      };
    });
  }

  // One last receipt if one may be asked for, then stops. True when nothing waits.
  async close(timeoutMs = WITNESS_POST_TIMEOUT_MS): Promise<boolean> {
    this.closed = true;
    this.wake?.();
    const deadline = setTimeout(() => this.stop.abort(), timeoutMs);
    if (this.loop !== null) await this.loop;
    if (this.fatal === undefined && this.log.tree.size > this.log.covered && !this.stop.signal.aborted) {
      const r = await this.once(timeoutMs);
      this.lastError = typeof r === "number" ? "pacing" : r?.error;
    }
    clearTimeout(deadline);
    this.release();
    return this.log.tree.size === this.log.covered;
  }
}

export interface Recorded {
  // The entry's number in the log, from 1. Null when it isn't known yet: another
  // process asks for this log's receipts and hasn't read the entry.
  entry: number | null;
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
  // It brings back the ID, not the log: use it for a log that can be written out
  // again whole, and in one place at a time.
  secret?: string;
  // At most this many receipts in a burst, then one every `refillSeconds`.
  burst?: number;
  refillSeconds?: number;
  // Told about rotations and other things worth knowing. Default: standard error.
  onNotice?: (text: string) => void;
}

export interface WitnessedLog {
  readonly logId: string;
  record(action: unknown, o?: RecordOptions): Promise<Recorded>;
  receipt(entry: number): ActionReceipt | null;
  // Waits up to 10 seconds for a last receipt and releases the log.
  close(): Promise<void>;
}

// Opens a log and makes it if it isn't there. Several processes may open the same
// log: the first asks for the receipts, the others write and wait for theirs, and
// one of them takes over when the first ends.
export async function openWitnessedLog(path: string, o: OpenOptions = {}): Promise<WitnessedLog & { recordLine(line: string, o?: RecordOptions): Promise<Recorded> }> {
  closeSync(openSync(path, "a", 0o600));
  const dir = stateDirFor(path);
  const notice = o.onNotice ?? ((t: string) => void process.stderr.write(`chirindo: ${t}\n`));
  let host: { log: LogWriter; pump: Pump; timer: NodeJS.Timeout } | null = null;
  let closed = false;

  const become = async (): Promise<boolean> => {
    if (host !== null) return true;
    const lock = tryLock(dir);
    if (lock === null) return false;
    const log = await LogWriter.open({ path, witness: o.witness, secret: o.secret, lock });
    log.onNotice = notice;
    const pump = new Pump(log, { burst: o.burst, refillSeconds: o.refillSeconds });
    // Other processes' entries, and a rotation, are noticed without a call here.
    const timer = setInterval(() => {
      try {
        log.readNew();
        if (log.tree.size > log.covered) pump.kick();
      } catch (e) {
        clearInterval(timer);
        pump.fail(e as Error);
        notice((e as Error).message);
      }
    }, POLL_MS);
    timer.unref();
    host = { log, pump, timer };
    pump.kick(); // entries a stopped process left without a receipt
    return true;
  };

  // The process that makes the log's key needs a moment before others can read it.
  for (let i = 0; !(await become()) && !hasState(dir); i++) {
    if (i === 100) throw new WitnessLogError(EXIT.unreadable, `Another process holds ${join(dir, "lock")} and has made no key.`);
    await sleep(50);
  }
  const logId = host !== null ? (host as { log: LogWriter }).log.logId : idText(dir);

  const asGuest = async (line: string, deadline: number): Promise<Recorded | null> => {
    const from = readLeaves(dir).length;
    const want = leafHash(Buffer.from(line, "utf8"));
    appendLine(path, Buffer.from(line, "utf8"));
    let entry: number | null = null;
    for (;;) {
      if (entry === null) {
        const now = readLeaves(dir);
        for (let i = now.length - 1; i >= from && entry === null; i--) if (now[i]!.equals(want)) entry = i + 1;
      }
      if (entry !== null) {
        const receipt = receiptFromDisk(dir, entry);
        if (receipt !== null) return { entry, line, receipt };
      }
      if (Date.now() >= deadline) return { entry, line, receipt: null, why: "the process that asks for this log's receipts has none for it yet" };
      await sleep(POLL_MS / 2);
      if (await become()) {
        // The other process ended: this one goes on in its place.
        const h = host!;
        h.log.readNew(0);
        for (let i = h.log.tree.size - 1; i >= from; i--) if (h.log.tree.leaf(i).equals(want)) return await asHost(h, i + 1, line, deadline - Date.now());
      }
    }
  };

  const asHost = async (h: { log: LogWriter; pump: Pump }, entry: number, line: string, timeoutMs: number): Promise<Recorded> => {
    if (await h.pump.waitFor(entry, Math.max(1, timeoutMs))) return { entry, line, receipt: h.log.receiptFor(entry) };
    if (h.pump.fatal !== undefined) throw h.pump.fatal;
    return { entry, line, receipt: null, why: explain(h.pump.lastError ?? "witness_timeout", h.log.identity.witness.url) };
  };

  const recordLine = async (line: string, ro: RecordOptions = {}): Promise<Recorded> => {
    if (closed) throw new Error("this log is closed");
    const timeoutMs = ro.timeoutMs ?? 10_000;
    await become();
    const h = host;
    let r: Recorded | null;
    if (h !== null) {
      if (h.pump.fatal !== undefined) throw h.pump.fatal;
      let entry: number;
      try {
        entry = h.log.append(Buffer.from(line, "utf8"));
      } catch (e) {
        if (e instanceof WitnessLogError) h.pump.fail(e);
        throw e;
      }
      r = await asHost(h, entry, line, timeoutMs);
    } else r = await asGuest(line, Date.now() + timeoutMs);
    if (r!.receipt === null && ro.require === true) {
      throw new WitnessLogError(EXIT.waiting, `The entry is in the log${r!.entry === null ? "" : ` (number ${r!.entry})`} and has no outside receipt yet: ${r!.why}.`);
    }
    return r!;
  };

  return {
    logId,
    record: (action, ro) => {
      let line: string;
      try {
        line = entryLine(JSON.stringify(action));
      } catch (e) {
        return Promise.reject(e as Error);
      }
      return recordLine(line, ro);
    },
    recordLine,
    receipt: (entry) => (host !== null ? host.log.receiptFor(entry) : receiptFromDisk(dir, entry)),
    async close() {
      if (closed) return;
      closed = true;
      if (host === null) return;
      const { log, pump, timer } = host;
      clearInterval(timer);
      try {
        if (pump.fatal === undefined) log.readNew();
      } catch (e) {
        pump.fail(e as Error);
      }
      await pump.close();
      log.close();
    },
  };
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function idText(dir: string): string {
  const id = loadIdentity(dir);
  return `${id.kid}/${id.sessionId}`;
}

// One entry's receipt from what is kept beside the log, whoever is running. Null
// while no receipt covers it.
export function receiptFromDisk(dir: string, entry: number): ActionReceipt | null {
  if (!existsSync(join(dir, "key.json"))) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
  const id = loadIdentity(dir);
  const leaves = readLeaves(dir);
  if (!Number.isSafeInteger(entry) || entry < 1 || entry > leaves.length) throw new WitnessLogError(EXIT.usage, `This log has ${leaves.length} entries on record.`);
  const r = coveringReceipt(readReceipts(dir), entry);
  if (r === undefined) return null;
  const tree = new LogTree();
  for (const l of leaves.slice(0, countOf(r))) tree.add(l);
  if (tree.size < countOf(r)) throw new WitnessLogError(EXIT.unreadable, `${join(dir, "leaves")} is shorter than the receipts beside it. Run once: chirindo witness <log>`);
  return buildActionReceipt(tree, id, entry, r);
}

// The line record() writes, around the action's JSON text exactly as given. The nonce
// keeps a neighbour's receipt from confirming a guess at what this entry says (spec
// section 3).
export function entryLine(json: string | undefined): string {
  if (json === undefined) throw new Error("the action has no JSON form");
  return `{"time":${JSON.stringify(new Date().toISOString())},"action":${json},"nonce":"${randomBytes(12).toString("base64url")}"}`;
}
