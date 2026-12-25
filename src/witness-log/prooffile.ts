// The proof file: <log>.witness beside the log, JSON lines, which its owner hands over
// together with the log (docs/spec/witness-log-1.md section 8). It is the only place where
// receipts are kept. The process that holds the log's lock adds to it (ProofFile), everyone
// else reads it.

import { appendFileSync, closeSync, existsSync, fstatSync, fsyncSync, openSync, readFileSync, readSync, statSync, truncateSync } from "node:fs";
import { createHash, type Hash } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
import type { WitnessReceipt } from "../witness.js";
import { NOTICE_TYPE, addTo, firstFrom, inOrder, keyLines, readNotice, type Erased } from "./erased.js";
import { Counted, TooMuch, chunksOf, openOrdinary } from "./files.js";
import { FILE_TYPE, readFileLine, type FileStart } from "./partial.js";
import { countOf } from "./receipt.js";
import { inCommand, quoted } from "./say.js";
import { HEADER_TYPE, READING_KEY_TYPE, checkHeader, checkReadingKeyLine, logIdOf, type LogHeader, type SaltNode } from "./seal.js";
import { allStrings, isObject, objectHash, readJson, type Strings } from "./signed.js";
import { EXIT, WitnessLogError, hashOf, makeFile, writeOver, type Identity, type Prefix } from "./state.js";

const ANCHOR = "witness.anchor/1";
const ANCHOR_PROOF = "witness.anchor-proof/1";
const HANDOVER = "witness.key-handover/1";
const RECEIPT = "witness.checkpoint/1";
type Row = Record<string, unknown>;
// How many signatures a line of each kind holds.
const SIGNATURES = new Map<unknown, number>([[RECEIPT, 1], [READING_KEY_TYPE, 1], [NOTICE_TYPE, 1], [ANCHOR, 1], [ANCHOR_PROOF, 2], [HANDOVER, 2]]);

export const proofFileFor = (log: string): string => `${resolve(log)}.witness`;
// The same from the log's private folder.
export const proofFileOf = (dir: string): string => join(dirname(dirname(dir)), `${basename(dir)}.witness`);

// A Bitcoin proof as it is read: of this shape, and checked where it is used (receipt.ts).
export interface AnchorProof extends Row {
  receipt: WitnessReceipt;
  batch: Strings;
}

// What a proof file holds. The receipts and proofs aren't checked yet; the reading keys are.
export interface Evidence {
  header?: LogHeader | undefined;
  receipts: WitnessReceipt[];
  proofs: AnchorProof[];
  handovers: Strings[];
  // Two contradicting statements of the witness's own record.
  statements: Strings[];
  files: FileStart[];
  keys: SaltNode[];
  signed: number; // how many signatures there are in it
  // The entries that the copies of notices name, which stand where a key was.
  erased: Map<number, Erased>;
  // The last entry that the keys and those copies reach.
  keysThrough: number;
}

const MAX_FILE = 256 << 20;
const MAX_LINE = 1 << 20;
const MAX_LINES = 1_000_000;
// Each signature takes time to check, about as much as fifteen entries.
export const MAX_SIGNED = 200_000;
// Lines, and receipts, whose signature is wrong.
export const MAX_FAULTS = 1_000;

// Told of a line that can't be used, or that the rest isn't read. Reading goes on when it returns.
type OnFault = (e: WitnessLogError) => void;
const stop: OnFault = (e) => {
  throw e;
};

// The lines of a file that somebody handed over, each with its number, and whether it ends
// with a newline. One at a time: many small lines take many times the file's size in memory.
function* linesOf(path: string, limits: boolean, bad: OnFault = stop, all = new Counted()): Generator<{ text: string; line: number; ended: boolean }> {
  const name = quoted(path);
  const fd = openOrdinary(path);
  try {
    let rest = Buffer.alloc(0);
    let line = 0;
    let over = false; // in a line that is too long, up to its end
    if (limits && all.proofBytes + fstatSync(fd).size > MAX_FILE) bad(new TooMuch(`${name} holds more than 256 MB${all.proofBytes > 0 ? ", with the others that were read" : ""}`));
    for (const c of chunksOf(fd)) {
      if ((all.proofBytes += c.length) > MAX_FILE && limits) return;
      const some = Buffer.concat([rest, c]);
      let at = 0;
      for (let nl = some.indexOf(10); nl >= 0; nl = some.indexOf(10, at)) {
        line++;
        if (++all.proofLines > MAX_LINES && limits) return bad(new TooMuch(`${name} holds more than a million lines${all.proofLines > line ? ", with the others that were read" : ""}`));
        if (limits && !over && nl - at > MAX_LINE) bad(new TooMuch(`${name} has more than 1 MB in line ${line}`));
        else if (!over) yield { text: some.toString("utf8", at, nl), line, ended: true };
        over = false;
        at = nl + 1;
      }
      rest = over ? Buffer.alloc(0) : some.subarray(at);
      if (limits && rest.length > MAX_LINE) {
        bad(new TooMuch(`${name} has more than 1 MB in line ${line + 1}`));
        over = true;
        rest = Buffer.alloc(0);
      }
    }
    if (rest.length > 0) yield { text: rest.toString("utf8"), line: line + 1, ended: false };
  } finally {
    closeSync(fd);
  }
}

// Whether a check stops at a proof file for its size, and at what.
export function proofFileLimit(path: string): TooMuch | null {
  try {
    for (const _ of linesOf(path, true));
    return null;
  } catch (e) {
    if (e instanceof TooMuch) return e;
    throw e;
  }
}

// Reads a proof file, one that somebody handed over (`given`), or the one beside a log, which
// a program may be writing at this moment: there the last line may be half written. `limits`:
// it may be a stranger's. A check gives `bad`: a line that can't be used is then told, and all
// the others count. `all`: what was read of other files so far.
export function readEvidence(path: string, given: boolean, limits = true, bad: OnFault = stop, all = new Counted()): Evidence {
  const out: Evidence = { receipts: [], proofs: [], handovers: [], statements: [], files: [], keys: [], signed: 0, erased: new Map(), keysThrough: 0 };
  const name = quoted(path);
  const unreadable = (line: number, why: string): WitnessLogError => new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${name} line ${line} ${why}.`);
  // Each once, though its proof holds it too. By all that it says: anybody can copy a signature.
  const have = new Set<string>();
  const take = (r: Strings): void => {
    const hash = objectHash(r);
    if (have.has(hash)) return;
    have.add(hash);
    out.receipts.push(r);
  };
  const read = (text: string, line: number, ended: boolean): void => {
    if (text.trim() === "") return;
    let v: unknown;
    try {
      v = readJson(text);
    } catch (e) {
      const { message: why } = e as Error;
      if (!ended && !given) return;
      if (why !== "is not JSON") throw unreadable(line, why);
      throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${name} line ${line} is damaged${ended ? "" : ": the file was cut short"}. ${given ? "Ask for it again." : `If this is your own log, move the file away and run chirindo witness on the log: it is made again.`}`);
    }
    if (!isObject(v)) throw unreadable(line, "is not JSON of the kind this file holds");
    const signatures = SIGNATURES.get(v["type"]) ?? 0;
    out.signed += signatures;
    if ((all.signed += signatures) > MAX_SIGNED && limits) throw new TooMuch(`there are more than ${MAX_SIGNED} signatures up to this place in ${name}`);
    // From here on a line has the shape of its kind, or it isn't used.
    const text1 = (o: unknown, what: string): Strings => {
      if (!allStrings(o)) throw unreadable(line, `holds ${what} with a member that isn't text`);
      return o;
    };
    switch (v["type"]) {
      case HEADER_TYPE:
        if (out.header !== undefined) break;
        try {
          out.header = checkHeader(v);
        } catch (e) {
          throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${name} can't be used: ${(e as Error).message}.`);
        }
        break;
      case RECEIPT:
        take(text1(v, "a receipt"));
        break;
      case ANCHOR_PROOF:
        if (!isObject(v["receipt"])) throw unreadable(line, "holds a Bitcoin proof without its receipt");
        take(text1(v["receipt"], "a receipt"));
        text1(v["batch"], "a batch");
        out.proofs.push(v as AnchorProof);
        break;
      case READING_KEY_TYPE:
        if (out.header === undefined) throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${name} holds a reading key without the header it belongs to before it. Ask the log's owner for the whole file.`);
        try {
          for (const k of checkReadingKeyLine(v, out.header)) out.keys.push(k);
        } catch (e) {
          throw new WitnessLogError(EXIT.readingKey, `NOT CHECKED: ${name} line ${line}: ${(e as Error).message}. Ask the log's owner for the file again.`);
        }
        out.keysThrough = Math.max(out.keysThrough, Number(v["through"]));
        break;
      case NOTICE_TYPE:
        if (out.header !== undefined) addTo(out.erased, readNotice(Buffer.from(text), logIdOf(out.header)) ?? []);
        break;
      case HANDOVER:
        out.handovers.push(text1(v, "a key change"));
        break;
      case ANCHOR:
        out.statements.push(text1(v, "a batch"));
        break;
      case FILE_TYPE: {
        const f = readFileLine(v);
        if (f !== null) out.files.push(f);
        break;
      }
      default: // a kind that this version doesn't know
    }
  };
  for (const { text, line, ended } of linesOf(path, limits, bad, all)) {
    if (limits && all.faults > MAX_FAULTS) return bad(new TooMuch(`${name} has more than ${MAX_FAULTS} lines that can't be used`)), out;
    try {
      read(text, line, ended);
    } catch (e) {
      if (e instanceof TooMuch) return bad(e), out;
      all.faults++;
      bad(e instanceof WitnessLogError ? e : new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${name} line ${line} can't be read (${quoted((e as Error).message)}).`));
    }
  }
  while (out.erased.has(out.keysThrough + 1)) out.keysThrough++;
  return out;
}

// The one beside a log. Null when there is none.
export function evidenceBeside(log: string, limits = false, bad?: OnFault, all?: Counted): Evidence | null {
  const path = proofFileFor(log);
  return existsSync(path) ? readEvidence(path, false, limits, bad, all) : null;
}

// The log that a proof file belongs to, from its first line; undefined without a file.
export function proofFileLogId(path: string): string | undefined {
  if (!existsSync(path)) return undefined;
  const fd = openOrdinary(path);
  let first: string;
  try {
    const b = Buffer.alloc(4096);
    first = b.toString("utf8", 0, readSync(fd, b, 0, b.length, 0)).split("\n")[0]!;
  } finally {
    closeSync(fd);
  }
  if (first === "") return undefined;
  try {
    return logIdOf(checkHeader(readJson(first)));
  } catch (e) {
    const { message: why } = e as Error;
    throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} doesn't begin with a log's header (${/^it |^the /.test(why) ? why : `it ${why}`}). It is this log's proof file: restore it, or move it away if it is something else.`);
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
  private readonly told = new Set<string>(); // the notices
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
    if (!existsSync(this.path)) makeFile(this.path, statSync(dir));
    let b = readFileSync(this.path);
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
    const gone = inOrder(erased);
    const text = readFileSync(this.path, "utf8")
      .split("\n")
      .map((l) => {
        if (!l.startsWith(KEY_LINE)) return l;
        const [, from, through] = KEY_RANGE.exec(l)!.map(Number) as [number, number, number];
        if (!(gone[firstFrom(gone, from)]! <= through)) return l;
        some = true;
        return keyLines(header, salts, erased, from, through, privateKey, this.told, gone);
      })
      .flat()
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
      else if (type === NOTICE_TYPE) this.told.add(l);
      else if (type === HANDOVER) this.handovers.push(v);
      else if (type === FILE_TYPE) this.noted.add(Number(v["first"]));
      else if (type === ANCHOR) this.statements.add(v["signature"]);
      else if (type === undefined) throw new WitnessLogError(EXIT.unreadable, `${quoted(this.path)} line ${i + 1} is not JSON of the kind this file holds.`);
    });
    while (this.told.has(this.id.erased.get(this.keysThrough + 1)?.line ?? "")) this.keysThrough++;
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
    const keys = this.keysThrough >= through ? "" : keyLines(header, salts, erased, this.keysThrough + 1, through, privateKey, this.told).map((l) => l + "\n").join("");
    this.write(keys + row({ type: r["type"], ...r })); // `type` first, as lastReceipts looks for it
    this.keysThrough = Math.max(this.keysThrough, through);
    this.receipts.push(r);
  }

  // A copy of a notice, before the first of its entries is written over: whoever has only older files
  // of the log needs it.
  addNotice(line: string): void {
    if (this.told.has(line)) return;
    this.write(line + "\n");
    this.told.add(line);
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
