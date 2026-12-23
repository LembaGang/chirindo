// The proof file: <log>.witness beside the log, JSON lines, which its owner hands over
// together with the log (docs/spec/witness-log-1.md section 8). It is the only place where
// receipts are kept. The process that holds the log's lock adds to it (ProofFile), everyone
// else reads it.

import { appendFileSync, closeSync, existsSync, fstatSync, fsyncSync, openSync, readFileSync, readSync, truncateSync } from "node:fs";
import { createHash, type Hash } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
import { findDuplicateMember } from "../vendor/recorder/index.js";
import type { WitnessReceipt } from "../witness.js";
import { ERASED_TYPE, keyLines, readErased, type Erased } from "./erased.js";
import { FILE_TYPE, readFileLine, type FileStart } from "./partial.js";
import { inCommand, quoted } from "./quoted.js";
import { countOf } from "./receipt.js";
import { HEADER_TYPE, READING_KEY_TYPE, checkHeader, checkReadingKeyLine, logIdOf, type LogHeader, type SaltNode } from "./seal.js";
import { isObject, type Strings } from "./signed.js";
import { EXIT, WitnessLogError, hashOf, writeOver, type Identity, type Prefix } from "./state.js";

const ANCHOR = "witness.anchor/1";
const ANCHOR_PROOF = "witness.anchor-proof/1";
const HANDOVER = "witness.key-handover/1";
const RECEIPT = "witness.checkpoint/1";
type Row = Record<string, unknown>;

export const proofFileFor = (log: string): string => `${resolve(log)}.witness`;
// The same from the log's private folder.
export const proofFileOf = (dir: string): string => join(dirname(dirname(dir)), `${basename(dir)}.witness`);

// What a proof file holds. The receipts and proofs aren't checked yet; the reading keys are.
export interface Evidence {
  header?: LogHeader | undefined;
  receipts: WitnessReceipt[];
  proofs: Row[];
  handovers: Row[];
  // Two contradicting statements of the witness's own record.
  statements: Strings[];
  files: FileStart[];
  names: { first: number; name: string }[];
  keys: SaltNode[];
  // Entries whose key gave way to the owner's line that they were erased.
  erased: Map<number, Erased>;
  // The last entry that the keys and those lines reach.
  keysThrough: number;
}

const nothing = (): Evidence => ({ receipts: [], proofs: [], handovers: [], statements: [], files: [], names: [], keys: [], erased: new Map(), keysThrough: 0 });

// Reads a proof file, one that somebody handed over (`given`), or the one beside a log, which
// a program may be writing at this moment: there the last line may be half written.
export function readEvidence(path: string, given: boolean): Evidence {
  const out = nothing();
  const rows: { v: Row; line: number; text: string }[] = [];
  const text = readFileSync(path, "utf8");
  const lines = text.split("\n");
  lines.forEach((l, i) => {
    if (l.trim() === "") return;
    let v: unknown;
    try {
      v = JSON.parse(l);
    } catch {
      if (i === lines.length - 1 && !given) return;
      throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} line ${i + 1} is damaged${i === lines.length - 1 ? ": the file was cut short" : ""}. ${given ? "Ask for it again." : `If this is your own log, move the file away and run chirindo witness on the log: it is made again.`}`);
    }
    if (!isObject(v)) throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} line ${i + 1} is not JSON of the kind this file holds.`);
    const twice = findDuplicateMember(l);
    if (twice !== null) throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} line ${i + 1} names a member twice, so it could be read in two ways.`);
    rows.push({ v, line: i + 1, text: l });
  });
  const head = rows.find((r) => r.v["type"] === HEADER_TYPE);
  if (head !== undefined) {
    try {
      out.header = checkHeader(head.v);
    } catch (e) {
      throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} can't be used: ${(e as Error).message}.`);
    }
  }
  const have = new Set<unknown>();
  const take = (r: unknown): void => {
    const sig = (r as WitnessReceipt)["signature"];
    if (sig !== undefined && have.has(sig)) return;
    have.add(sig);
    out.receipts.push(r as WitnessReceipt);
  };
  for (const { v, line, text: l } of rows) {
    switch (v["type"]) {
      case RECEIPT:
        take(v);
        break;
      case ANCHOR_PROOF:
        if (!isObject(v["receipt"])) throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} line ${line} holds a Bitcoin proof without its receipt.`);
        out.proofs.push(v);
        take(v["receipt"]);
        break;
      case READING_KEY_TYPE:
        if (out.header === undefined) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${quoted(path)} holds a reading key without the header it belongs to. Ask the log's owner for the whole file.`);
        try {
          out.keys.push(...checkReadingKeyLine(v, out.header));
        } catch (e) {
          throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${quoted(path)} line ${line}: ${(e as Error).message}. Ask the log's owner for the file again.`);
        }
        out.keysThrough = Math.max(out.keysThrough, Number(v["through"]));
        break;
      case ERASED_TYPE: {
        const e = out.header === undefined ? null : readErased(Buffer.from(l), logIdOf(out.header));
        if (e === null) break;
        out.erased.set(e.entry, e);
        out.keysThrough = Math.max(out.keysThrough, e.entry);
        break;
      }
      case HANDOVER:
        out.handovers.push(v);
        break;
      case ANCHOR:
        out.statements.push(v as Strings);
        break;
      case FILE_TYPE: {
        const f = readFileLine(v);
        if (f !== null) out.files.push(f);
        if (f !== null && typeof v["name"] === "string") out.names.push({ first: f.first, name: v["name"] });
        break;
      }
      default: // a kind that this version doesn't know
    }
  }
  return out;
}

// The one beside a log. Null when there is none.
export function evidenceBeside(log: string): Evidence | null {
  const path = proofFileFor(log);
  return existsSync(path) ? readEvidence(path, false) : null;
}

// The log that a proof file belongs to, from its first line; undefined without a file.
export function proofFileLogId(path: string): string | undefined {
  if (!existsSync(path)) return undefined;
  const fd = openSync(path, "r");
  let first: string;
  try {
    const b = Buffer.alloc(4096);
    first = b.toString("utf8", 0, readSync(fd, b, 0, b.length, 0)).split("\n")[0]!;
  } finally {
    closeSync(fd);
  }
  if (first === "") return undefined;
  try {
    return logIdOf(checkHeader(JSON.parse(first)));
  } catch (e) {
    throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} doesn't begin with a log's header (${e instanceof SyntaxError ? "it is not JSON" : (e as Error).message}). It is this log's proof file: restore it, or move it away if it is something else.`);
  }
}

const KEY_RANGE = /"from":"(\d+)","through":"(\d+)"/;
const KEY_LINE = `{"type":"${READING_KEY_TYPE}"`;
const row = (o: object): string => JSON.stringify(o) + "\n";

// The proof file for the one process that adds to it. Receipts that were verified before,
// as `sealed` says, needn't be again.
export class ProofFile {
  readonly path: string;
  readonly receipts: WitnessReceipt[] = [];
  readonly proofs: Row[] = [];
  readonly handovers: Row[] = [];
  readonly verified: number;
  // The numbers of first entries of files that are noted.
  private readonly noted = new Set<number>();
  private readonly statements = new Set<unknown>();
  private keysThrough = 0;
  private hash: Hash;
  private bytes: number;
  private torn = false; // half a write may stand at the end
  private flushed = true;

  constructor(
    dir: string,
    private readonly id: Identity,
    sealed?: Prefix & { count: number },
  ) {
    this.path = proofFileOf(dir);
    let b = existsSync(this.path) ? readFileSync(this.path) : Buffer.alloc(0);
    // What a process stopped in the middle of a write left: the witness still holds it.
    const whole = b.lastIndexOf(10) + 1;
    if (whole < b.length) {
      truncateSync(this.path, whole);
      b = b.subarray(0, whole);
    }
    this.hash = createHash("sha256").update(b);
    this.bytes = b.length;
    if (b.length === 0) this.write(row(id.header));
    else {
      const other = proofFileLogId(this.path);
      if (other !== id.logId) throw new WitnessLogError(EXIT.unreadable, `${quoted(this.path)} belongs to another log, ${other}. This log is ${id.logId}. Move that file away, or bring this log's own back.`);
      this.read(b.toString("utf8"));
    }
    this.verified = sealed !== undefined && sealed.bytes <= b.length && hashOf(b.subarray(0, sealed.bytes)) === sealed.sha256 ? sealed.count : 0;
    this.dropErased();
  }

  // Takes the keys of erased entries out, wherever a line still holds one. This is the only
  // time that the file is written anew. Every other line stays as it is.
  dropErased(): void {
    const { header, salts, erased, privateKey } = this.id;
    if (erased.size === 0) return;
    let some = false;
    const text = readFileSync(this.path, "utf8")
      .split("\n")
      .map((l) => {
        if (!l.startsWith(KEY_LINE)) return l;
        const [, from, through] = KEY_RANGE.exec(l)!.map(Number) as [number, number, number];
        if (![...erased.keys()].some((n) => n >= from && n <= through)) return l;
        some = true;
        return keyLines(header, salts, erased, from, through, privateKey).join("\n");
      })
      .join("\n");
    if (!some) return;
    writeOver(this.path, Buffer.from(text));
    this.hash = createHash("sha256").update(text);
    this.bytes = Buffer.byteLength(text);
  }

  // The owner has the reading key itself, so of those lines only the reach matters.
  private read(text: string): void {
    text.split("\n").forEach((l, i) => {
      if (l === "") return;
      if (l.startsWith(KEY_LINE)) {
        this.keysThrough = Math.max(this.keysThrough, Number(/"through":"(\d+)"/.exec(l)?.[1] ?? 0));
        return;
      }
      let v: Row;
      try {
        v = JSON.parse(l);
      } catch {
        throw new WitnessLogError(EXIT.unreadable, `${quoted(this.path)} line ${i + 1} is damaged. Move the file away and run chirindo witness ${inCommand(basename(this.path).replace(/\.witness$/, ""))}: it is made again from the log's key and the witness's list.`);
      }
      const type = isObject(v) ? v["type"] : undefined;
      if (type === RECEIPT) this.receipts.push(v as WitnessReceipt);
      else if (type === ANCHOR_PROOF) this.proofs.push(v);
      else if (type === ERASED_TYPE) this.keysThrough = Math.max(this.keysThrough, Number(v["entry"]));
      else if (type === HANDOVER) this.handovers.push(v);
      else if (type === FILE_TYPE) this.noted.add(Number(v["first"]));
      else if (type === ANCHOR) this.statements.add(v["signature"]);
      else if (type === undefined) throw new WitnessLogError(EXIT.unreadable, `${quoted(this.path)} line ${i + 1} is not JSON of the kind this file holds.`);
    });
  }

  // All of it or nothing: half a line would spoil the file for whoever reads it.
  private write(text: string): void {
    if (this.torn) this.cut();
    this.torn = true;
    try {
      appendFileSync(this.path, text, { mode: 0o600 });
    } catch (e) {
      try {
        this.cut();
      } catch {
        /* tried again before the next write, and at the next start */
      }
      throw e;
    }
    this.torn = false;
    this.flushed = false;
    const b = Buffer.from(text, "utf8");
    this.hash.update(b);
    this.bytes += b.length;
  }

  private cut(): void {
    truncateSync(this.path, this.bytes);
    this.torn = false;
  }

  // Before anything says that this much of it was compared.
  flush(): void {
    if (this.flushed) return;
    const fd = openSync(this.path, "r+");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    this.flushed = true;
  }

  // The keys for exactly the entries that a receipt adds go in one write with it.
  addReceipt(r: WitnessReceipt): void {
    const through = countOf(r);
    const { header, salts, erased, privateKey } = this.id;
    const keys = keyLines(header, salts, erased, this.keysThrough + 1, through, privateKey).map((l) => l + "\n").join("");
    this.write(keys + row({ type: r["type"], ...r })); // `type` first, as lastReceipts looks for it
    this.keysThrough = Math.max(this.keysThrough, through);
    this.receipts.push(r);
  }

  addProof(p: Row): void {
    this.write(row(p));
    this.proofs.push(p);
  }

  addHandovers(h: readonly Strings[]): void {
    if (h.length === 0) return;
    this.write(h.map(row).join(""));
    this.handovers.push(...h);
  }

  // The two statements of the witness that contradict each other.
  addStatements(two: readonly Strings[]): void {
    const fresh = two.filter((s) => !this.statements.has(s["signature"]));
    if (fresh.length === 0) return;
    this.write(fresh.map(row).join(""));
    for (const s of fresh) this.statements.add(s["signature"]);
  }

  hasNoted(first: number): boolean {
    return this.noted.has(first);
  }

  note(line: { first: string }): void {
    this.write(row(line));
    this.noted.add(Number(line.first));
  }

  get seal(): Prefix & { count: number } {
    return { bytes: this.bytes, sha256: this.hash.copy().digest("hex"), count: this.receipts.length };
  }
}

// The receipts at the end of a proof file, back to the first one for fewer than `entry`
// entries: the file is only added to, and a busy log's holds tens of thousands.
export function lastReceipts(dir: string, entry: number): WitnessReceipt[] {
  const path = proofFileOf(dir);
  if (!existsSync(path)) return [];
  const fd = openSync(path, "r");
  try {
    const { size } = fstatSync(fd);
    for (let n = 1 << 16; ; n *= 8) {
      const b = Buffer.alloc(Math.min(n, size));
      const got = readSync(fd, b, 0, b.length, size - b.length);
      const from = n >= size ? 0 : b.indexOf(10) + 1;
      const rows: WitnessReceipt[] = [];
      if (from > 0 || n >= size) {
        for (const l of b.toString("utf8", from, got).split("\n")) {
          if (!l.startsWith(`{"type":"${RECEIPT}"`)) continue;
          try {
            rows.push(JSON.parse(l));
          } catch {
            /* being written at this moment */
          }
        }
      }
      if (n >= size || (rows.length > 0 && countOf(rows[0]!) < entry)) return rows;
    }
  } finally {
    closeSync(fd);
  }
}
