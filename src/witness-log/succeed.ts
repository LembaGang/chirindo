// `chirindo witness successor`: ends a log and goes on in a new one that names it
// (docs/spec/witness-log-1.md section 7). Every step can be repeated: what a stopped run
// has done already is found and kept.

import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readFileSync, statSync, truncateSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { collectReceiptsFromWitness, type WitnessReceipt } from "../witness.js";
import { checkFiles, flagsFor } from "./check.js";
import { sleep } from "./clock.js";
import { entriesOf, isRotatedName, rotatedFiles } from "./files.js";
import { LogWriter, ONCE_MS, Pump, appendLine, awayText, explain, inTime, isOwnStart, lineLeftOpen, makeAgain, needKey, sentence, Stuck } from "./log.js";
import type { KeyObject } from "node:crypto";
import { HEADLESS_ORACLE } from "./pins.js";
import { evidenceBeside, type Evidence } from "./prooffile.js";
import { inCommand, quoted } from "./say.js";
import { countOf, receiptFault } from "./receipt.js";
import { KnownWitness } from "./known.js";
import { objectHash } from "./signed.js";
import { EXIT, WitnessLogError, belongTo, chooseWitness, hasState, loadIdentity, makeFile, mayWrite, mustAgree, readClosed, readPlace, readRecoveryKey, stateDirFor, statOrNull, takeLock, writeClosed, type Lock, type LogId, type WitnessOptions } from "./state.js";
import { atOnce } from "./store.js";
import { contentHash } from "./tree.js";
import { olderFiles } from "./older.js";
import { leftOver } from "./rotation.js";
import type { LogHeader } from "./seal.js";
import { writerOf } from "./writers.js";
import { predecessorLine, readPredecessor, readSuccessor, successorLine, type Predecessor } from "./successor.js";

export interface Succeed {
  old: string;
  next: string;
  how: Predecessor["reason"];
  witness: WitnessOptions;
  // The old log's recovery key. The new log gets the same one; when the old one has none, the
  // new one gets what this file holds, or a new one in it.
  recovery?: string | undefined;
  say(text: string): void;
  notice(text: string): void;
}

const PREDECESSOR_START = '{"entries":"';
const QUIET_MS = 1_500;
const OPTION: Record<Predecessor["reason"], string> = { closed: "", key_lost: "--lost-key", overtaken: "--overtaken" };
// Without what to do about it: this log has ended.
const whyOf = (e: Stuck): string => `${e.why.split(/,? so nothing was sent|\.? Nothing (?:was|more is) sent/)[0]!.replace(/\.$/, "")}.`;
const busy = (e: unknown): null => {
  if (e instanceof WitnessLogError) return null;
  throw e;
};

export async function succeed(o: Succeed): Promise<number> {
  const { old, next, how } = o;
  if (resolve(old) === resolve(next)) throw new WitnessLogError(EXIT.usage, "The new log needs a name of its own.");
  const dir = stateDirFor(old);
  needKey(dir, o.witness);
  if (!existsSync(old) && !hasState(dir)) throw new WitnessLogError(EXIT.usage, awayText(old));
  if (existsSync(old)) mayWrite(old);
  if (isRotatedName(old, next)) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(next)} is a name that rotation gives an older file of ${quoted(old)}. Choose another one.`);
  const there = existsSync(next) ? atOnce(entriesOf(next, false)) : undefined;
  const claim = there?.first === undefined ? null : readPredecessor(there.first);
  // Text without a newline is no entry yet, and would become entry 1. Only the start of the
  // line that a stopped run was writing may stand there.
  const half = there?.first === undefined && there?.unfinished.toString("utf8").startsWith(PREDECESSOR_START) === true;
  if (there !== undefined && claim === null && !half && statSync(next).size > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(next)} isn't empty${there.first === undefined ? "" : ": it has entries already"}. The first entry of the new log has to name the old one: choose a new file.`);
  const header = hasState(dir) ? loadIdentity(dir).header : evidenceBeside(old)?.header;
  const key = recoveryKeyOf(o, header);
  let lock = hasState(dir) ? await takeLock(dir, 1_000).catch(busy) : undefined;
  if (lock === null) throw new WitnessLogError(EXIT.usage, `NOT DONE: another process is getting receipts for ${quoted(old)}. Stop it first: an entry after the closing one would read CHANGED for ever.`);
  // From here on every program that uses this package writes nothing more to it. The wait in
  // nobodyWrites is long enough for one that was about to. Until something is written the note counts
  // only while this process is there.
  const closed = existsSync(dir) ? readClosed(dir) : null;
  const ended = closed !== null && closed.unfinished === undefined;
  const path = relative(dirname(resolve(old)), resolve(next));
  const note = { successor: "", path, entry: 0, unfinished: OPTION[how] };
  if (lock !== undefined && closed === null) writeClosed(dir, { ...note, looking: lock.text });
  let begun = false;
  const begin = (): void => {
    begun = true;
    if (lock !== undefined && closed === null) writeClosed(dir, note);
  };
  let last: WitnessReceipt;
  let reason: Predecessor["reason"] = how;
  let unfit: string | undefined; // why the log here can't be ended as it is
  let left = 0;
  let at = 0; // the closing line's number
  let late = 0; // entries behind it
  let begins = 1;
  let nextId: string;
  try {
    let gone: string | undefined; // the log's file isn't here
    if (lock !== undefined) {
      try {
        makeAgain(old, readPlace(dir), o.notice);
      } catch (e) {
        if (!(e instanceof Stuck) || how !== "closed") throw e;
        gone = whyOf(e);
      }
    }
    await nobodyWrites(old);
    if (hasState(dir)) mustAgree(dir, { witness: o.witness });
    if (how === "closed") {
      if (lock === undefined) throw new WitnessLogError(EXIT.usage, `${quoted(old)} has no private folder here, so its key can't sign the end of it. If the key is lost: chirindo witness successor --lost-key ${inCommand(old)} <new log>`);
      const id = (nextId = await idFor(o));
      const done = ended && closed.entry === 0 ? "it was ended like that before" : gone ?? await close(o, lock, id, key, begin, (entry) => void (ended || writeClosed(dir, { successor: id, path, entry, unfinished: "" })));
      if (typeof done !== "string") ({ last, at, late } = done);
      else {
        unfit = done;
        begins = readPlace(dir).start + 1;
        if (gone === undefined && (!ended || closed.entry > 0)) lock = await takeLock(dir, 1_000); // given back with the log that couldn't be opened
        const own = loadIdentity(dir);
        ({ last, reason } = await lastSigned(o, own, new KnownWitness(own.witness, evidenceOf(old)?.handovers), done, claim));
        begin();
      }
    } else {
      if (how === "key_lost" && lock !== undefined && header?.recovery_key_sha256 === "") throw new WitnessLogError(EXIT.usage, `NOT DONE: the key of ${quoted(old)} is still here (${quoted(dir)}), so the old log can name its successor itself: chirindo witness successor ${inCommand(old)} ${inCommand(next)}`);
      const f = await lastFit(o);
      if ("fit" in f) ({ fit: last, left, first: begins } = f);
      else {
        const signed = await lastSigned(o, f.id, f.witness, (unfit = f.why), claim);
        last = signed.last;
        if (how === "overtaken") reason = signed.reason; // a check would call it false when nobody got ahead
      }
      nextId = await idFor(o);
      begin();
      // After every receipt, since the log's own key is gone or in two hands: spec section 7.
      if ("fit" in f && key !== undefined && header !== undefined) signEnd(old, f.first, header, nextId, key);
    }
  } catch (e) {
    if (lock !== undefined && !begun && (closed === null || ended)) writeClosed(dir, closed);
    throw e;
  } finally {
    lock?.release();
  }

  const older = await olderFiles(old);
  const alone = loadIdentity(stateDirFor(next)).header.recovery_key_sha256 !== "" ? "" : `\nThe new log has no recovery key, and it can't get one any more. For one in the log after it, name a file somewhere else when you end this one: --recovery-key <file>.`;
  const line = predecessorLine(reason, last);
  if (claim !== null && !readFileSync(next).subarray(0, line.length).equals(Buffer.from(line))) throw new WitnessLogError(EXIT.usage, `${quoted(next)} names another log, or another state of ${quoted(old)}, as the one before it. Choose a new file.`);
  const log = await LogWriter.open({ path: next, make: true, witness: o.witness, expect: nextId, onNotice: o.notice });
  try {
    if (half) {
      if (!line.startsWith(there!.unfinished.toString("utf8"))) throw new WitnessLogError(EXIT.usage, `${quoted(next)} begins with something else than what this run writes there. Choose a new file.`);
      truncateSync(next);
    }
    if (claim === null) await inTime((last) => log.append(Buffer.from(line), last));
    await cover(log);
    if (existsSync(dir) && (at > 0 || !ended)) writeClosed(dir, { successor: nextId, path, entry: at });
  } finally {
    log.close();
  }
  o.say(
    `${unfit !== undefined ? `NOT CLOSED: ${quoted(old)} got no last entry with a receipt, since what is here isn't what its receipts are for. Its record ends with its last receipt, for ${countOf(last)} ${countOf(last) === 1 ? "entry" : "entries"}. Lines here that have no receipt are on no record: if they matter, add them to the new log. What was wrong: ${unfit}` : how === "closed" ? `CLOSED: ${quoted(old)} ends with its entry ${countOf(last)}, which names the new log and has its receipt.` : `${quoted(old)} ended at its entry ${countOf(last)}, the last that its receipts vouch for.${left > 0 ? ` ${left} later ${left === 1 ? "entry has" : "entries have"} no receipt of this log: if ${left === 1 ? "it matters, add it" : "they matter, add them"} to the new one.` : ""}`}\n` +
      `${quoted(next)} goes on from it: its entry 1 says so.${key !== undefined && unfit === undefined ? " The old log's last entry, signed with its recovery key, confirms that." : how === "closed" && unfit === undefined ? " The old log had no recovery key, so a check says that anybody with a copy of its key could have done this." : " Nothing signed by the old log confirms that, and a check says so."}\n` +
      `New log ID: ${nextId}\nGive it to everyone who has the old one, today. Write to ${quoted(next)} from now on, and keep both logs and both proof files.\n` +
      `If the old one has to go, delete all of it: ${[...older, old].map(quoted).join(", ")}, ${quoted(`${old}.witness`)} and the folder ${quoted(relative(process.cwd(), dir))}. A check of the new one then ends with 5 at best.\n` +
      `Check the two together with: chirindo witness check ${inCommand(next)} ${[...older, old].map((f) => `--before ${inCommand(f)}`).join(" ")}${flagsFor(log.witness)}` +
      (begins > 1 && older.length === 0 ? "\nName the old log's older files too, each with --before, oldest first and before that one." : "") +
      alone +
      (late === 0 ? "" : `\nNOT IN EITHER RECORD: ${late === 1 ? "1 entry" : `${late} entries`} at the end of ${quoted(old)}, written after its closing entry ${at}. ${late === 1 ? "It has" : "They have"} no receipt, and while ${late === 1 ? "it stands" : "they stand"} there a check reads CHANGED. Move ${late === 1 ? "that line" : "those lines"} to the end of ${quoted(next)}, and run this again.`),
  );
  return late === 0 && left === 0 && unfit === undefined ? EXIT.ok : EXIT.waiting;
}

// Where the record of a log ends that can't be ended as it is here: with the last receipt that is kept here and that
// the witness lists too, or else with the last that it lists. When it lists more, somebody got ahead of this log,
// or the log was changed.
async function lastSigned(o: Succeed, id: LogId, witness: KnownWitness, why: string, claim: Predecessor | null): Promise<{ last: WitnessReceipt; reason: Predecessor["reason"] }> {
  const got = await collectReceiptsFromWitness(witness.url, id.kid, id.sessionId, { onWait: waiting(o) });
  if (!got.ok) throw new WitnessLogError(EXIT.unreachable, `NOT DONE: the witness could not be asked for the last receipt of ${quoted(o.old)} (${got.reason}). Run this again when it can be reached. ${why}`);
  await witness.ask();
  const all = (got.receipts as WitnessReceipt[]).filter((r) => receiptFault(r, id, witness) === null && r["fork"] !== "true");
  const has = new Set((evidenceOf(o.old)?.receipts ?? []).map(objectHash));
  const newest = (of: readonly WitnessReceipt[]): WitnessReceipt | undefined => of.reduce<WitnessReceipt | undefined>((a, r) => (a !== undefined && countOf(a) > countOf(r) ? a : r), undefined);
  const top = newest(all);
  if (top === undefined) throw new WitnessLogError(EXIT.unreadable, `NOT DONE: ${quoted(o.old)} has no receipt yet, so there is nothing that a new log could go on from. Begin a new one under another name: chirindo witness <new log>. ${why}`);
  // What a stopped run wrote stays.
  const said = all.find((r) => objectHash(r) === claim?.receiptSha256);
  if (said !== undefined) return { last: said, reason: claim!.reason };
  const last = newest(all.filter((r) => has.has(objectHash(r)))) ?? top;
  return { last, reason: countOf(last) < countOf(top) ? "overtaken" : "closed" };
}
function evidenceOf(log: string): Evidence | null {
  try {
    return evidenceBeside(log);
  } catch {
    return null; // damaged: the witness has the receipts too
  }
}

// What root makes for the new log belongs to the user of the old one, whose program goes on with it.
function likeTheOld(old: string, next: string): void {
  if (process.geteuid?.() !== 0) return;
  const log = statOrNull(old) ?? statSync(stateDirFor(old));
  if (!existsSync(next)) {
    if (lstatSync(next, { throwIfNoEntry: false }) !== undefined) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(next)} is a link to a file that isn't there. Make that file first, empty and for the user who will write it.`);
    makeFile(next, log, log.isFile() ? log.mode & 0o777 : 0o600);
  }
  const [from, to] = [stateDirFor(old), stateDirFor(next)];
  for (const [a, b] of [[dirname(from), dirname(to)], [from, to]] as const) {
    if (existsSync(b)) continue;
    mkdirSync(b, { mode: 0o700 });
    const fd = openSync(b, constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      belongTo(fd, statOrNull(a) ?? log);
    } finally {
      closeSync(fd);
    }
  }
}

// Makes the new log's keys, or finds those that a stopped run has made.
async function idFor(o: Succeed): Promise<string> {
  const before = relative(dirname(resolve(o.next)), resolve(o.old));
  likeTheOld(o.old, o.next);
  if (hasState(stateDirFor(o.next)) && o.recovery !== undefined) mustAgree(stateDirFor(o.next), { recovery: o.recovery });
  const log = await LogWriter.open({ path: o.next, make: true, witness: o.witness, before, recovery: hasState(stateDirFor(o.next)) ? undefined : o.recovery, onNotice: o.notice });
  log.close();
  for (const t of log.news) o.notice(t);
  return log.logId;
}

// The key that has to sign the old log's end, when its header names one.
function recoveryKeyOf(o: Succeed, header: LogHeader | undefined): KeyObject | undefined {
  const wanted = header?.recovery_key_sha256 ?? "";
  if (wanted === "") return undefined;
  if (o.recovery === undefined) {
    if (o.how !== "closed") return undefined;
    throw new WitnessLogError(EXIT.usage, `NOT DONE: only this log's recovery key can sign the end of it. Bring its file: --recovery-key <file>. If it is lost, nothing can confirm the new log's claim: chirindo witness successor --lost-key ${inCommand(o.old)} ${inCommand(o.next)}`);
  }
  const { key, hash } = readRecoveryKey(o.recovery);
  if (hash !== wanted) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(o.recovery)} isn't the recovery key of ${quoted(o.old)}.`);
  return key;
}

// Writes the closing line behind everything else that the old file holds. `first`: the number
// of its first entry.
function signEnd(old: string, first: number, header: LogHeader, nextId: string, key: KeyObject): void {
  const { hashes, closing } = atOnce(entriesOf(old, true));
  for (const c of closing) {
    const to = readSuccessor(c.entry, first + c.at, header);
    if (to === nextId) return;
    if (to !== null) throw new WitnessLogError(EXIT.usage, `${quoted(old)} names another successor already, in its entry ${first + c.at}: ${to}.`);
  }
  appendLine(old, Buffer.from(successorLine(header, first + hashes.length, nextId, key)));
}

// Writes the closing line and gets its receipt. `begin` is called right before, and `noted` is told
// the line's number. Text: why the log here can't be gone on with, and so has no last entry.
async function close(o: Succeed, lock: Lock, nextId: string, recovery: KeyObject | undefined, begin: () => void, noted: (entry: number) => void): Promise<{ last: WitnessReceipt; at: number; late: number } | string> {
  const stuck = (e: unknown): string => {
    if (e instanceof Stuck) return whyOf(e);
    throw e;
  };
  const log = await LogWriter.open({ path: o.old, witness: o.witness, lock, ending: true, onNotice: o.notice }).catch(stuck);
  if (typeof log === "string") return log;
  try {
    const before = await inTime(() => log.enter()).catch(stuck); // what its program may still write to an older file comes first
    if (typeof before === "string") return before;
    const { header, privateKey } = log.identity;
    const start = log.fileStart;
    const { closing } = atOnce(entriesOf(o.old, false));
    const done = closing.map((c) => ({ n: start + c.at + 1, to: readSuccessor(c.entry, start + c.at + 1, header) })).find((c) => c.to !== null);
    if (done !== undefined && done.to !== nextId) throw new WitnessLogError(EXIT.usage, `${quoted(o.old)} names another successor already, in its entry ${done.n}: ${done.to}.`);
    const left = done !== undefined ? [] : leftOver(o.old);
    if (left.length > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${left.join("\n")} Then run this again.`);
    // First what is there: a copy can have got ahead, and then this log gets no last entry.
    const covered = done !== undefined ? undefined : await cover(log).catch(stuck);
    if (typeof covered === "string") return covered;
    begin();
    const at = done?.n ?? await end(log, (n) => successorLine(header, n, nextId, recovery ?? privateKey));
    if (at < log.tree.size) throw new WitnessLogError(EXIT.changed, `CHANGED: ${quoted(o.old)} went on after it was closed at its entry ${at}, and that is on record. It can't be taken back: start a new log, and give its ID to whoever has this one's.`);
    noted(at);
    const closed = await cover(log).catch(stuck);
    if (typeof closed === "string") return closed;
    const last = log.receipts.find((r) => countOf(r) === at)!;
    return { last, at, late: log.fileStart + atOnce(entriesOf(o.old, false)).hashes.length - log.tree.size };
  } finally {
    log.close();
  }
}

// A line that another program wrote at this very moment takes the number that the closing one is
// signed for. That one is then an entry like any other, and the next one closes the log.
async function end(log: LogWriter, line: (n: number) => string): Promise<number> {
  for (let i = 0; i < 10; i++) {
    const n = log.tree.size + 1;
    const bytes = Buffer.from(line(n));
    if ((await inTime((last) => log.append(bytes, last))) === null) await inTime(() => log.enter());
    if (log.tree.size >= n && log.tree.contents(n - 1, n).at(0).equals(contentHash(bytes))) return n;
  }
  throw new WitnessLogError(EXIT.usage, `NOT DONE: something is writing to ${quoted(log.path)} at this moment. Stop it first.`);
}

// The last receipt that the old log's file still fits, and how many entries come after it.
async function lastFit(o: Succeed): Promise<{ fit: WitnessReceipt; left: number; first: number } | { id: LogId; witness: KnownWitness; why: string }> {
  const dir = stateDirFor(o.old);
  const r = await checkFiles({ paths: [o.old], chosen: chooseWitness(o.witness) ?? (hasState(dir) ? loadIdentity(dir).witness : HEADLESS_ORACLE), onWait: waiting(o) });
  if (r.exit === EXIT.unreachable || r.incomplete === true) throw new WitnessLogError(r.exit, r.text);
  if (r.lastFit === undefined) return { id: r.id, witness: r.witness, why: r.text.split("\n")[0]! };
  const { lastFit: fit } = r;
  const further = Math.max(...(await listed(o, r)).map(countOf));
  if (o.how === "overtaken" && further <= countOf(fit)) throw new WitnessLogError(EXIT.usage, `NOT DONE: the record under the old ID has nothing after entry ${countOf(fit)}, so nobody got ahead of this log. To end it: chirindo witness successor ${inCommand(o.old)} ${inCommand(o.next)}`);
  return { fit, left: r.entries - countOf(fit) - (r.closing === undefined ? 0 : 1), first: r.first };
}

const waiting = (o: Succeed) => (ms: number): void => o.notice(`The witness asks to wait ${Math.ceil(ms / 1000)} s. Going on by itself.`);

async function listed(o: Succeed, r: Awaited<ReturnType<typeof checkFiles>>): Promise<WitnessReceipt[]> {
  const got = await collectReceiptsFromWitness(r.witness.url, r.id.kid, r.id.sessionId, { onWait: waiting(o) });
  if (got.ok) return got.receipts as WitnessReceipt[];
  if (o.how === "overtaken") throw new WitnessLogError(EXIT.unreachable, `NOT DONE: the witness could not be asked whether somebody got ahead of this log (${got.reason}).`);
  return evidenceBeside(o.old)?.receipts ?? [];
}

async function cover(log: LogWriter): Promise<void> {
  const pump = new Pump(log);
  if (await pump.close(ONCE_MS)) return;
  if (pump.fatal !== undefined) throw pump.fatal;
  throw new WitnessLogError(EXIT.waiting, `NOT FINISHED: ${quoted(basename(log.path))} has no receipt for its last entry yet: ${sentence(explain(pump.why, log.witness.url))} Run the same command again: it goes on where it stopped.`);
}

// Refuses while a program still has the log or an older file of it open for writing, or writes to
// it. The first can be seen on Linux only.
async function nobodyWrites(path: string): Promise<void> {
  const refuse = (why: string): never => {
    throw new WitnessLogError(EXIT.usage, `NOT DONE: ${why}`);
  };
  const files = [path, ...rotatedFiles(path).map((f) => f.path)];
  const sizes = files.map((f) => {
    const st = statOrNull(f);
    const writer = st === null ? null : writerOf(st);
    if (writer !== null) refuse(`process ${writer} has ${quoted(f)} open for writing. Stop it first, or make it write to the new log: an entry after the closing one would read CHANGED for ever.`);
    return st?.size;
  });
  await sleep(QUIET_MS);
  files.forEach((f, i) => void (statOrNull(f)?.size !== sizes[i] && refuse(`something is writing to ${quoted(f)} at this moment. Stop it first.`)));
  const end = existsSync(path) ? lineLeftOpen(path) : Buffer.alloc(0);
  if (end.length > 0 && !isOwnStart(end)) refuse(`the last line of ${quoted(path)} isn't finished, and a line put there now would cut it in two. If no program is writing it any more, end it and run this again: echo >> ${inCommand(path)}`);
}
