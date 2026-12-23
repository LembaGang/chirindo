// `chirindo witness successor`: ends a log and goes on in a new one that names it
// (docs/spec/witness-log-1.md section 7). Every step can be repeated: what a stopped run
// has done already is found and kept.

import { existsSync, readdirSync, readFileSync, statSync, truncateSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { collectReceiptsFromWitness, type WitnessReceipt } from "../witness.js";
import { checkFiles, flagsFor } from "./check.js";
import { entriesOf, isRotatedName } from "./files.js";
import { LogWriter, ONCE_MS, Pump, appendLine, explain, needKey, sentence } from "./log.js";
import type { KeyObject } from "node:crypto";
import { HEADLESS_ORACLE } from "./pins.js";
import { evidenceBeside } from "./prooffile.js";
import { inCommand, quoted } from "./say.js";
import { countOf } from "./receipt.js";
import { EXIT, WitnessLogError, chooseWitness, hasState, loadIdentity, mustAgree, readClosed, readRecoveryKey, stateDirFor, takeLock, writeClosed, type WitnessOptions } from "./state.js";
import { atOnce } from "./store.js";
import { olderFiles } from "./older.js";
import type { LogHeader } from "./seal.js";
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

export async function succeed(o: Succeed): Promise<number> {
  const { old, next, how } = o;
  if (resolve(old) === resolve(next)) throw new WitnessLogError(EXIT.usage, "The new log needs a name of its own.");
  if (!existsSync(old)) throw new WitnessLogError(EXIT.usage, `There is no file ${quoted(old)}.`);
  needKey(stateDirFor(old), o.witness);
  if (isRotatedName(old, next)) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(next)} is a name that rotation gives an older file of ${quoted(old)}. Choose another one.`);
  const there = existsSync(next) ? atOnce(entriesOf(next, false)) : undefined;
  const claim = there?.first === undefined ? null : readPredecessor(there.first);
  // Text without a newline is no entry yet, and would become entry 1. Only the start of the
  // line that a stopped run was writing may stand there.
  const half = there?.first === undefined && there?.unfinished.toString("utf8").startsWith(PREDECESSOR_START) === true;
  if (there !== undefined && claim === null && !half && statSync(next).size > 0) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(next)} isn't empty${there.first === undefined ? "" : ": it has entries already"}. The first entry of the new log has to name the old one: choose a new file.`);
  const header = hasState(stateDirFor(old)) ? loadIdentity(stateDirFor(old)).header : evidenceBeside(old)?.header;
  const key = recoveryKeyOf(o, header);
  await nobodyWrites(old);

  let last: WitnessReceipt;
  let left = 0;
  let begins = 1;
  let nextId: string;
  if (how === "closed") {
    if (!hasState(stateDirFor(old))) throw new WitnessLogError(EXIT.usage, `${quoted(old)} has no private folder here, so its key can't sign the end of it. If the key is lost: chirindo witness successor --lost-key ${inCommand(old)} <new log>`);
    nextId = await idFor(o);
    last = await close(o, nextId, key);
  } else {
    if (how === "key_lost" && hasState(stateDirFor(old)) && header?.recovery_key_sha256 === "") throw new WitnessLogError(EXIT.usage, `NOT DONE: the key of ${quoted(old)} is still here (${quoted(stateDirFor(old))}), so the old log can name its successor itself: chirindo witness successor ${inCommand(old)} ${inCommand(next)}`);
    const f = await lastFit(o);
    ({ fit: last, left, first: begins } = f);
    nextId = await idFor(o);
    // After every receipt, since the log's own key is gone or in two hands: spec section 7.
    if (key !== undefined && header !== undefined) signEnd(old, f.first, header, nextId, key);
  }

  const older = olderFiles(old);
  const alone = loadIdentity(stateDirFor(next)).header.recovery_key_sha256 !== "" ? "" : `\nThe new log has no recovery key, and it can't get one any more. For one in the log after it, name a file somewhere else when you end this one: --recovery-key <file>.`;
  const line = predecessorLine(how, last);
  if (claim !== null && !readFileSync(next).subarray(0, line.length).equals(Buffer.from(line))) throw new WitnessLogError(EXIT.usage, `${quoted(next)} names another log, or another state of ${quoted(old)}, as the one before it. Choose a new file.`);
  const log = await LogWriter.open({ path: next, make: true, witness: o.witness, expect: nextId, onNotice: o.notice });
  try {
    if (half) {
      if (!line.startsWith(there!.unfinished.toString("utf8"))) throw new WitnessLogError(EXIT.usage, `${quoted(next)} begins with something else than what this run writes there. Choose a new file.`);
      truncateSync(next);
    }
    if (claim === null) log.append(Buffer.from(line));
    if (existsSync(stateDirFor(old)) && readClosed(stateDirFor(old)) === null) writeClosed(stateDirFor(old), { successor: nextId, path: relative(dirname(resolve(old)), resolve(next)), entry: how === "closed" ? countOf(last) : 0 });
    await cover(log);
  } finally {
    log.close();
  }
  o.say(
    `${how === "closed" ? `CLOSED: ${quoted(old)} ends with its entry ${countOf(last)}, which names the new log and has its receipt.` : `${quoted(old)} ended at its entry ${countOf(last)}, the last that its receipts vouch for.${left > 0 ? ` ${left} later ${left === 1 ? "entry has" : "entries have"} no receipt of this log: if ${left === 1 ? "it matters, add it" : "they matter, add them"} to the new one.` : ""}`}\n` +
      `${quoted(next)} goes on from it: its entry 1 says so.${key !== undefined ? " The old log's last entry, signed with its recovery key, confirms that." : how === "closed" ? " The old log had no recovery key, so a check says that anybody with a copy of its key could have done this." : " Nothing signed by the old log confirms that, and a check says so."}\n` +
      `New log ID: ${nextId}\nGive it to everyone who has the old one, today. Write to ${quoted(next)} from now on, and keep both logs and both proof files.\n` +
      `Check the two together with: chirindo witness check ${inCommand(next)} ${[...older, old].map((f) => `--before ${inCommand(f)}`).join(" ")}${flagsFor(log.witness)}` +
      (begins > 1 && older.length === 0 ? "\nName the old log's older files too, each with --before, oldest first and before that one." : "") +
      alone,
  );
  return EXIT.ok;
}

// Makes the new log's keys, or finds those that a stopped run has made.
async function idFor(o: Succeed): Promise<string> {
  const before = relative(dirname(resolve(o.next)), resolve(o.old));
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

// Writes the closing line and gets its receipt.
async function close(o: Succeed, nextId: string, recovery: KeyObject | undefined): Promise<WitnessReceipt> {
  const lock = await takeLock(stateDirFor(o.old), 1_000).catch(() => null);
  if (lock === null) throw new WitnessLogError(EXIT.usage, `NOT DONE: another process is getting receipts for ${quoted(o.old)}. Stop it first: an entry after the closing one would read CHANGED for ever.`);
  const { closing, hashes } = atOnce(entriesOf(o.old, false));
  const log = await LogWriter.open({ path: o.old, witness: o.witness, lock, ending: true, onNotice: o.notice });
  try {
    const { header, privateKey } = log.identity;
    const start = log.fileStart;
    const done = closing.map((c) => ({ n: start + c.at + 1, to: readSuccessor(c.entry, start + c.at + 1, header) })).find((c) => c.to !== null);
    if (done === undefined) log.append(Buffer.from(successorLine(header, log.tree.size + 1, nextId, recovery ?? privateKey)));
    else if (done.to !== nextId) throw new WitnessLogError(EXIT.usage, `${quoted(o.old)} names another successor already, in its entry ${done.n}: ${done.to}.`);
    else if (done.n + hashes.notices(start + 1, log.logId).filter((x) => x.by > done.n).length < log.tree.size) throw new WitnessLogError(EXIT.changed, `CHANGED: ${quoted(o.old)} went on after it was closed at its entry ${done.n}.`);
    await cover(log);
    const ended = done === undefined ? undefined : log.receipts.find((r) => countOf(r) === done.n);
    return ended ?? log.receipts.reduce((a, b) => (countOf(b) >= countOf(a) ? b : a));
  } finally {
    log.close();
  }
}

// The last receipt that the old log's file still fits, and how many entries come after it.
async function lastFit(o: Succeed): Promise<{ fit: WitnessReceipt; left: number; first: number }> {
  const dir = stateDirFor(o.old);
  const r = await checkFiles({ paths: [o.old], chosen: chooseWitness(o.witness) ?? (hasState(dir) ? loadIdentity(dir).witness : HEADLESS_ORACLE), onWait: waiting(o) });
  if (r.exit === EXIT.unreachable || r.incomplete === true) throw new WitnessLogError(r.exit, r.text);
  if (r.lastFit === undefined) throw new WitnessLogError(worstOf(r.exit), `NOT DONE: no receipt fits ${quoted(o.old)} as it is here, so there is nothing to go on from.\n${r.text}`);
  const { lastFit: fit } = r;
  const further = Math.max(...(await listed(o, r)).map(countOf));
  if (o.how === "overtaken" && further <= countOf(fit)) throw new WitnessLogError(EXIT.usage, `NOT DONE: the record under the old ID has nothing after entry ${countOf(fit)}, so nobody got ahead of this log. To end it: chirindo witness successor ${inCommand(o.old)} ${inCommand(o.next)}`);
  return { fit, left: r.entries - countOf(fit) - (r.closing === undefined ? 0 : 1), first: r.first };
}

const worstOf = (exit: number): number => (exit === EXIT.ok ? EXIT.unreadable : exit);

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

// Refuses while a program still has the log open for writing, or writes to it. The first
// can be seen on Linux only.
export async function nobodyWrites(path: string, why = "or make it write to the new log: an entry after the closing one would read CHANGED for ever"): Promise<void> {
  const writer = writerOf(path);
  if (writer !== null) throw new WitnessLogError(EXIT.usage, `NOT DONE: process ${writer} has ${quoted(path)} open for writing. Stop it first, ${why}.`);
  const { size } = statSync(path);
  await new Promise((r) => setTimeout(r, QUIET_MS));
  if (statSync(path).size !== size) throw new WitnessLogError(EXIT.usage, `NOT DONE: something is writing to ${quoted(path)} at this moment. Stop it first.`);
}

// Which process has this file open for writing, as far as that can be seen.
export function writerOf(path: string): string | null {
  const st = statSync(path);
  let pids: string[];
  try {
    pids = readdirSync("/proc").filter((p) => /^\d+$/.test(p) && Number(p) !== process.pid);
  } catch {
    return null;
  }
  for (const pid of pids) {
    let fds: string[];
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue; // gone, or not ours to look at
    }
    for (const fd of fds) {
      try {
        const f = statSync(`/proc/${pid}/fd/${fd}`);
        if (f.ino !== st.ino || f.dev !== st.dev) continue;
        const flags = Number.parseInt(/^flags:\s*(\d+)/m.exec(readFileSync(`/proc/${pid}/fdinfo/${fd}`, "utf8"))?.[1] ?? "0", 8);
        if ((flags & 3) !== 0) return pid;
      } catch {
        /* closed meanwhile */
      }
    }
  }
  return null;
}
