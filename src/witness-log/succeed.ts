// `chirindo witness successor`: ends a log and goes on in a new one that names it
// (docs/spec/witness-log-1.md section 7). Every step can be repeated: what a stopped run
// has done already is found and kept.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, relative, resolve } from "node:path";
import { collectReceiptsFromWitness, type WitnessReceipt } from "../witness.js";
import { checkFiles } from "./check.js";
import { entriesOf } from "./files.js";
import { LogWriter, Pump, explain, needKey, sentence } from "./log.js";
import { evidenceBeside } from "./prooffile.js";
import { countOf } from "./receipt.js";
import { EXIT, WitnessLogError, hasState, readClosed, stateDirFor, takeLock, writeClosed, type WitnessOptions } from "./state.js";
import { atOnce } from "./store.js";
import { predecessorLine, readPredecessor, readSuccessor, successorLine, type Predecessor } from "./successor.js";

export interface Succeed {
  old: string;
  next: string;
  how: Predecessor["reason"];
  witness: WitnessOptions;
  say(text: string): void;
  notice(text: string): void;
}

const QUIET_MS = 1_500;
const COVER_MS = 60_000;

export async function succeed(o: Succeed): Promise<number> {
  const { old, next, how } = o;
  if (resolve(old) === resolve(next)) throw new WitnessLogError(EXIT.usage, "The new log needs a name of its own.");
  if (!existsSync(old)) throw new WitnessLogError(EXIT.usage, `There is no file ${old}.`);
  needKey(stateDirFor(old), o.witness);
  const first = existsSync(next) ? atOnce(entriesOf(next, false)).first : undefined;
  const claim = first === undefined ? null : readPredecessor(first);
  if (first !== undefined && claim === null) throw new WitnessLogError(EXIT.usage, `${next} has entries already. The first entry of the new log has to name the old one: choose a new file.`);
  await nobodyWrites(old);

  let last: WitnessReceipt;
  let left = 0;
  let nextId: string;
  if (how === "closed") {
    if (!hasState(stateDirFor(old))) throw new WitnessLogError(EXIT.usage, `${old} has no private folder here, so its key can't sign the end of it. If the key is lost: chirindo witness successor --lost-key ${old} <new log>`);
    nextId = await idFor(o);
    last = await close(o, nextId);
  } else {
    if (how === "key_lost" && hasState(stateDirFor(old))) throw new WitnessLogError(EXIT.usage, `NOT DONE: the key of ${old} is still here (${stateDirFor(old)}), so the old log can name its successor itself, which a check can confirm: chirindo witness successor ${old} ${next}`);
    ({ fit: last, left } = await lastFit(o));
    nextId = await idFor(o);
  }

  const line = predecessorLine(how, last);
  if (claim !== null && !readFileSync(next).subarray(0, line.length).equals(Buffer.from(line))) throw new WitnessLogError(EXIT.usage, `${next} names another log, or another state of ${old}, as the one before it. Choose a new file.`);
  const log = await LogWriter.open({ path: next, make: true, witness: o.witness, expect: nextId, onNotice: o.notice });
  try {
    if (claim === null) log.append(Buffer.from(line));
    if (existsSync(stateDirFor(old)) && readClosed(stateDirFor(old)) === null) writeClosed(stateDirFor(old), { successor: nextId, path: relative(dirname(resolve(old)), resolve(next)), entry: how === "closed" ? countOf(last) : 0 });
    await cover(log);
  } finally {
    log.close();
  }
  o.say(
    `${how === "closed" ? `CLOSED: ${old} ends with its entry ${countOf(last)}, which names the new log and has its receipt.` : `${old} ended at its entry ${countOf(last)}, the last that its receipts vouch for.${left > 0 ? ` ${left} later ${left === 1 ? "entry has" : "entries have"} no receipt of this log: if ${left === 1 ? "it matters, add it" : "they matter, add them"} to the new one.` : ""}`}\n` +
      `${next} goes on from it: its entry 1 says so.${how === "closed" ? "" : " Nothing signed by the old log confirms that, and a check says so."}\n` +
      `New log ID: ${nextId}\nGive it to everyone who has the old one, today. Write to ${next} from now on, and keep both logs and both proof files.\n` +
      `Check the two together with: chirindo witness check ${next} --before ${old}`,
  );
  return EXIT.ok;
}

// Makes the new log's keys, or finds those that a stopped run has made.
async function idFor(o: Succeed): Promise<string> {
  const before = relative(dirname(resolve(o.next)), resolve(o.old));
  const log = await LogWriter.open({ path: o.next, make: true, witness: o.witness, before, onNotice: o.notice });
  log.close();
  return log.logId;
}

// Writes the closing line and gets its receipt.
async function close(o: Succeed, nextId: string): Promise<WitnessReceipt> {
  const lock = await takeLock(stateDirFor(o.old), 1_000).catch(() => null);
  if (lock === null) throw new WitnessLogError(EXIT.usage, `NOT DONE: another process is getting receipts for ${o.old}. Stop it first: an entry after the closing one would read CHANGED for ever.`);
  const { closing, hashes } = atOnce(entriesOf(o.old, false));
  const log = await LogWriter.open({ path: o.old, witness: o.witness, lock, ending: true, onNotice: o.notice });
  try {
    const { header, privateKey } = log.identity;
    const start = log.fileStart;
    const done = closing.map((c) => ({ n: start + c.at + 1, to: readSuccessor(c.entry, start + c.at + 1, header) })).find((c) => c.to !== null);
    if (done === undefined) log.append(Buffer.from(successorLine(header, log.tree.size + 1, nextId, privateKey)));
    else if (done.to !== nextId) throw new WitnessLogError(EXIT.usage, `${o.old} names another successor already, in its entry ${done.n}: ${done.to}.`);
    else if (done.n + hashes.notices(start + 1, log.logId).filter((x) => x.by > done.n).length < log.tree.size) throw new WitnessLogError(EXIT.changed, `CHANGED: ${o.old} went on after it was closed at its entry ${done.n}.`);
    await cover(log);
    const ended = done === undefined ? undefined : log.receipts.find((r) => countOf(r) === done.n);
    return ended ?? log.receipts.reduce((a, b) => (countOf(b) >= countOf(a) ? b : a));
  } finally {
    log.close();
  }
}

// The last receipt that the old log's file still fits, and how many entries come after it.
async function lastFit(o: Succeed): Promise<{ fit: WitnessReceipt; left: number }> {
  const r = await checkFiles({ paths: [o.old], witness: o.witness });
  if (r.exit === EXIT.unreachable) throw new WitnessLogError(r.exit, r.text);
  if (r.lastFit === undefined) throw new WitnessLogError(worstOf(r.exit), `NOT DONE: no receipt fits ${o.old} as it is here, so there is nothing to go on from.\n${r.text}`);
  const { lastFit: fit } = r;
  const further = Math.max(...(await listed(o, r)).map(countOf));
  if (o.how === "overtaken" && further <= countOf(fit)) throw new WitnessLogError(EXIT.usage, `NOT DONE: the record under the old ID has nothing after entry ${countOf(fit)}, so nobody got ahead of this log. To end it: chirindo witness successor ${o.old} ${o.next}`);
  return { fit, left: r.entries - countOf(fit) };
}

const worstOf = (exit: number): number => (exit === EXIT.ok ? EXIT.unreadable : exit);

async function listed(o: Succeed, r: Awaited<ReturnType<typeof checkFiles>>): Promise<WitnessReceipt[]> {
  const got = await collectReceiptsFromWitness(r.witness.url, r.id.kid, r.id.sessionId, { onWait: () => {} });
  return got.ok ? (got.receipts as WitnessReceipt[]) : (evidenceBeside(o.old)?.receipts ?? []);
}

async function cover(log: LogWriter): Promise<void> {
  const pump = new Pump(log);
  if (await pump.close(COVER_MS)) return;
  if (pump.fatal !== undefined) throw pump.fatal;
  throw new WitnessLogError(EXIT.waiting, `NOT FINISHED: ${basename(log.path)} has no receipt for its last entry yet: ${sentence(explain(pump.why, log.witness.url))} Run the same command again: it goes on where it stopped.`);
}

// Refuses while a program still has the log open for writing, or writes to it. The first
// can be seen on Linux only.
export async function nobodyWrites(path: string, why = "or make it write to the new log: an entry after the closing one would read CHANGED for ever"): Promise<void> {
  const writer = writerOf(path);
  if (writer !== null) throw new WitnessLogError(EXIT.usage, `NOT DONE: process ${writer} has ${path} open for writing. Stop it first, ${why}.`);
  const { size } = statSync(path);
  await new Promise((r) => setTimeout(r, QUIET_MS));
  if (statSync(path).size !== size) throw new WitnessLogError(EXIT.usage, `NOT DONE: something is writing to ${path} at this moment. Stop it first.`);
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
