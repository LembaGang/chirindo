// `chirindo witness erase`: takes the content of entries out of a log, so that the rest can
// still be checked (docs/spec/witness-log-1.md section 8). In this order, each step such
// that a run that was stopped can be repeated: what is to be done is noted in the private
// folder, a new entry of the log announces it, the log's files get the lines that take the
// entries' place, and then the keys and hashes with which a guess could be tested go.

import { closeSync, existsSync, fstatSync, openSync, readFileSync, readdirSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { spans } from "./check.js";
import { erasedLine, hashOfLine, readNotice, type Erased } from "./erased.js";
import { exchange, settle, stillWritten } from "./exchange.js";
import { fileId, readable, rotatedFiles, withEntries } from "./files.js";
import { LogWriter, ONCE_MS, Pump, explain, sentence, type Part } from "./log.js";
import { byAge, contrary } from "./rotation.js";
import { EXIT, SECRET_ENV, WitnessLogError, hasState, loadIdentity, readErasing, stateDirFor, takeLock, writeErasing } from "./state.js";
import { inCommand, quoted } from "./say.js";
import { nobodyWrites } from "./succeed.js";
import { readPredecessor, readSuccessor } from "./successor.js";
import { contentHash } from "./tree.js";

export interface Erase {
  path: string;
  entries: readonly number[];
  reason?: string | undefined;
  // Older files that hold them, when they aren't beside the log.
  older: readonly string[];
  // Without it: only shows what would go.
  yes: boolean;
  say(text: string): void;
  notice(text: string): void;
}

const LATE_MS = 100;
const MAX_LATE_WAITS = 50;

interface Target {
  file: string;
  from: number;
  to: number;
  current: boolean;
  entries: number[];
  // Which file that was when its entries were looked at.
  id?: string;
}

const refuse = (why: string): never => {
  throw new WitnessLogError(EXIT.usage, `NOT DONE: ${why}`);
};

export async function erase(o: Erase): Promise<number> {
  const { path } = o;
  const dir = stateDirFor(path);
  if (!hasState(dir)) refuse(`${quoted(path)} has no private folder here. Only whoever holds the log's key can erase an entry so that the rest still checks.`);
  const { header, logId } = loadIdentity(dir);
  const lock = await takeLock(dir, 1_000).catch((e) => {
    if (e instanceof WitnessLogError) return null;
    throw e;
  });
  if (lock === null) return refuse(`another process gets this log's receipts (witness --follow, or a service that uses this package). Stop it, erase, and start it again.`);

  const chosen = new Set(o.entries);
  const announced = new Set<string>();
  let wanted: Map<number, Erased>;
  let begun: number[];
  try {
    settle(path, o.older);
    // Lines that are in the log's files already: a run that was stopped, or one on another
    // machine. They are taken over as they are.
    wanted = new Map(readErasing(dir, logId).map((e) => [e.entry, e]));
    begun = [...wanted.keys()];
    for (const f of [path, ...rotatedFiles(path).map((r) => r.path), ...o.older]) {
      const entries = readable(f);
      for (const e of entries.erasedLines(logId)) if (chosen.has(e.entry)) wanted.set(e.entry, e);
      for (const a of entries.notices(1, logId)) announced.add(a.lineSha256);
    }
    const other = [...wanted.values(), ...loadIdentity(dir).erased.values()].find((e) => chosen.has(e.entry) && o.reason !== undefined && e.reason !== o.reason);
    if (other !== undefined) refuse(`entry ${other.entry} was erased ${other.reason === undefined ? "without a reason" : `with the reason ${other.reason}`}, and that stands in its line for good. Leave out --reason for it.`);
    if (o.yes && wanted.size > begun.length) writeErasing(dir, [...wanted.values()]);
  } catch (e) {
    lock.release();
    throw e;
  }

  const log = await LogWriter.open({ path, lock, ending: true, onNotice: (t) => (t.startsWith("An erasure") ? undefined : o.notice(t)) });
  try {
    const { erased } = log.identity;
    const all = [...new Set([...begun, ...o.entries])].sort((a, b) => a - b);
    const named = new Set(all);
    const last = all.at(-1)!;
    if (last > log.tree.size) refuse(`this log has ${log.tree.size} entries, and no entry ${last}.`);
    if (last > log.covered) throw new WitnessLogError(EXIT.waiting, `NOT DONE: entry ${last} has no receipt yet, so nothing outside shows that it ever stood there. Get one first: chirindo witness ${inCommand(path)}`);
    const targets = targetsFor(log, all.filter((n) => !erased.has(n)), o.older);
    const idle = o.older.find((f) => !existsSync(f) || (!targets.some((t) => realpathSync(t.file) === realpathSync(f)) && !readable(f).erasedLines(logId).some((e) => named.has(e.entry))));
    if (idle !== undefined) refuse(existsSync(idle) ? `${quoted(idle)} holds none of ${spans(all)}. Leave it out.` : `there is no file ${quoted(idle)}.`);
    const shown: string[] = [];
    for (const t of targets) {
      const fd = openSync(t.file, "r");
      try {
        for (const [n, line] of read(t, fd).was) {
          const own = control(line, n);
          if (own !== null) refuse(`entry ${n} is ${own}. It holds nothing about anybody, and without it the log can't be checked as it should.`);
          const e = wanted.get(n);
          shown.push(e?.line === line.toString("utf8") ? `${n} (already gone from ${quoted(t.file)})` : `${n} in ${quoted(t.file)}: ${quoted(line.toString("utf8"))}`);
        }
      } finally {
        closeSync(fd);
      }
    }
    // What isn't part of the log is its owner's business, but they have to know.
    const copies = copiesOf(log, targets);
    const others = copies.length === 0 ? "" : `${copies.map(quoted).join(", ")} ${copies.length === 1 ? "isn't a file of this log and has" : "aren't files of this log and have"} some of this content too. Delete ${copies.length === 1 ? "it" : "them"} yourself.`;
    if (!o.yes) {
      o.say(targets.length === 0 ? `ALREADY ERASED: ${spans(all)}.` : `NOTHING ERASED YET. This would go, for good:\n${shown.map((l) => `  ${l}`).join("\n")}\n${others === "" ? "" : `${others}\n`}To do it, run the same again with --yes.`);
      return targets.length === 0 ? EXIT.ok : EXIT.usage;
    }

    const gone = targets.flatMap((t) => t.entries).map((n): Erased => wanted.get(n) ?? erasedLine(header, n, log.tree.leaf(n - 1), o.reason, log.identity.privateKey));
    let by: number[] = [];
    const links: string[] = [];
    if (gone.length > 0) {
      await Promise.all(targets.map((t) => nobodyWrites(t.file, "erase, and start it again")));
      const lines = new Map(gone.map((e) => [e.entry, e.line]));
      try {
        by = log.beginErasure(gone, gone.filter((e) => !announced.has(hashOfLine(e))));
        for (const t of targets) {
          if (statSync(t.file).nlink > 1) links.push(t.file);
          await putInto(t, lines);
        }
        const newest = targets.find((t) => t.current);
        if (newest !== undefined && idOf(newest.file) !== newest.id) throw moved(newest);
        // A packer or a rotation can have brought one back meanwhile, as it was.
        const back = targetsFor(log, [...new Set(targets.flatMap((t) => (t.current ? [] : t.entries)))].sort((a, b) => a - b), o.older).find((t) => says(log, t));
        if (back !== undefined) throw moved(back);
        log.endErasure(newest !== undefined);
      } catch (e) {
        // While the files are being exchanged nothing says that the log was changed: the next run
        // compares it anew.
        const { exit = EXIT.unreadable, message } = [EXIT.changed, EXIT.shorter].includes((e as WitnessLogError).exit as 10) ? moved({ file: path }) : (e as Partial<WitnessLogError> & Error);
        throw new WitnessLogError(exit, `BEGUN, NOT FINISHED: ${message.includes("\n") || message.includes("run this again: ") ? `${message}\n` : `${message.replace(/\.$/, "")}. `}When that is put right, run the same again: it goes on where it stopped.`);
      }
    } else writeErasing(dir, []);

    const pump = new Pump(log);
    const covered = await pump.close(ONCE_MS);
    o.say(
      [
        `${gone.length === 0 ? "ALREADY ERASED" : "ERASED"}: ${spans(all)}.${by.length === 0 ? "" : ` ${by.length === 1 ? "Entry" : "Entries"} ${spans(by).replace(/^entr(y|ies) /, "")} of the log ${by.length === 1 ? "announces" : "announce"} it.`}`,
        "A check of the log now begins with ERASED, names each erased entry and ends with exit 12. Every other entry can be checked as before.",
        "Still there: this content in backups and copies, the private folder's and the proof file's too, in receipts you gave out for these entries, and in what the disk keeps of deleted files. Whoever has an older proof file can still test guesses.",
        ...(links.length > 0 ? [`${links.map(quoted).join(", ")} had a second name (a hard link), and the content is still under that one.`] : []),
        ...(others === "" ? [] : [others]),
        ...(log.identity.secretName === undefined ? [] : [`This log's keys come from ${SECRET_ENV}. Whoever has that secret can make the erased keys again and test guesses at what was erased. To end that too, keep the private folder, stop using the secret and destroy it.`]),
      ].join("\n"),
    );
    if (covered) return EXIT.ok;
    o.notice(`The entry that announces it has no receipt yet: ${sentence(pump.fatal?.message ?? explain(pump.why, log.witness.url))} The log's next receipt covers it; running this again asks for one.`);
    return EXIT.waiting;
  } finally {
    log.close();
  }

  // A file as it would be with these lines in it, and what stands in their place now. Only
  // while it is the file it was: names go to other files when a log is rotated.
  function read(t: Target, fd: number, lines?: ReadonlyMap<number, string>): { was: Map<number, Buffer>; bytes: Buffer; size: number } {
    const id = fileId(fstatSync(fd, { bigint: true }));
    const raw = readFileSync(fd);
    const { was, bytes } = withEntries(t.file.endsWith(".gz") ? gunzipSync(raw) : raw, new Map(t.entries.map((n) => [n - t.from - 1, lines?.get(n) ?? ""])));
    const now = new Map([...was].map(([i, line]) => [t.from + 1 + i, line]));
    const stands = (n: number): boolean => {
      const line = now.get(n);
      return line !== undefined && (contentHash(line).equals(log.tree.contents(n - 1, n).at(0)) || wanted.get(n)?.line === line.toString("utf8"));
    };
    if ((t.id ??= id) !== id || !t.entries.every(stands)) throw moved(t);
    return { was: now, bytes, size: raw.length };
  }

  // Puts the lines into one file. What another program adds to the current one meanwhile, by
  // opening it for one line at a time, is taken over, by the next run if this one is stopped.
  async function putInto(t: Target, lines: ReadonlyMap<number, string>): Promise<void> {
    const file = realpathSync(t.file);
    const fd = openSync(file, "r"); // while it is open its number can't be given to another file
    try {
      const { was, bytes, size } = read(t, fd, lines);
      if ([...was].every(([n, line]) => lines.get(n) === line.toString("utf8"))) return; // a stopped run did it
      const now = exchange(path, file, t.id!, size, file.endsWith(".gz") ? gzipSync(bytes) : bytes, o.older);
      if (now === null) throw moved(t);
      t.id = now;
      let waits = 0;
      if (t.current) do await new Promise((r) => setTimeout(r, LATE_MS));
      while (stillWritten(path, file, o.older) && ++waits < MAX_LATE_WAITS);
    } finally {
      closeSync(fd);
    }
    settle(path, o.older);
  }

  // The package's own lines that a check needs.
  function control(line: Buffer, n: number): string | null {
    if (readSuccessor(line, n, header) !== null) return "the line that ends this log";
    if (n === 1 && readPredecessor(line) !== null) return "the line that says which log this one goes on from";
    return readNotice(line, logId) === null ? null : "a line that announces erasures";
  }
}

const moved = (t: Pick<Target, "file">): WitnessLogError => new WitnessLogError(EXIT.unreadable, `${quoted(t.file)} isn't the file any more that it was a moment ago: the log is being rotated.`);
const idOf = (file: string): string => fileId(statSync(file, { bigint: true }));

// The older files that are there, each once whatever it is called, and the parts of the log that
// each one's entries fit.
interface Fit {
  file: string;
  parts: Part[];
}
function fitting(log: LogWriter, older: readonly string[]): Fit[] {
  const all = [...older.map((f) => resolve(f)), ...rotatedFiles(log.path).map((f) => f.path)].filter((f) => existsSync(f));
  return [...new Map(all.map((f) => [realpathSync(f), f])).values()].map((file) => ({ file, parts: log.partsIn(file) })).filter((f) => f.parts.length > 0);
}

// The files that hold these entries, each one's copies too: whatever stands beside the log
// and has the same entries.
function targetsFor(log: LogWriter, entries: readonly number[], older: readonly string[]): Target[] {
  const out: Target[] = [];
  const fits = fitting(log, older);
  const chosen = new Set(entries);
  for (let i = 0; i < entries.length; ) {
    const n = entries[i]!;
    const at = log.fileOf(n);
    if (at === null) return refuse(`it isn't known any more which file held entry ${n}: the log was rotated more than 50 times since.`);
    const mine: number[] = [];
    while (i < entries.length && entries[i]! <= at.to) mine.push(entries[i++]!);
    if (at.current) {
      out.push({ file: log.path, from: at.from, to: at.to, current: true, entries: mine });
      continue;
    }
    const parts = log.alike(at);
    if (parts.length > 1) {
      const all = [...new Set(mine.flatMap((x) => parts.map((p) => x - at.from + p.from)))].sort((a, b) => a - b);
      const other = all.find((x) => !chosen.has(x));
      if (other !== undefined) refuse(`the file with ${spans(mine)} and the one with entry ${other} say exactly the same, so it isn't certain which is which. Erase it in both: chirindo witness erase ${inCommand(log.path)} ${all.join(" ")}`);
    }
    const files = parts.length > 1 ? oneOfSeveral(log, at.from, parts, fits, older) : fits.filter((f) => f.parts.some((p) => p.from === at.from)).map((f) => f.file);
    if (files.length === 0) return refuse(`the file with entry ${n} (entries ${at.from + 1} to ${at.to}) isn't beside the log. Name it: --rotated <file>. A compressed one has to end in .gz.`);
    for (const file of files) out.push({ file, from: at.from, to: at.to, current: false, entries: [...mine] });
  }
  return out;
}

// The files with one of several parts that say exactly the same: the oldest file has the first of
// them. A packed file and the one that it was made from count as one.
function oneOfSeveral(log: LogWriter, from: number, parts: readonly { from: number }[], fits: readonly Fit[], older: readonly string[]): string[] {
  const plain = (f: string): string => f.replace(/\.gz$/, "");
  const of = fits.filter((f) => f.parts.some((p) => parts.some((q) => q.from === p.from)));
  // Which one it is stands in a file already when a run was stopped.
  const known = new Map(of.flatMap((f) => f.parts.filter((p) => p.sure).map((p) => [plain(f.file), p.from])));
  const left = parts.filter((p) => ![...known.values()].includes(p.from));
  const open = [...new Set(of.map((f) => plain(f.file)))].filter((f) => !known.has(f));
  const named = [...new Set(older.map((f) => plain(resolve(f))))].filter((f) => open.includes(f));
  const beside = open.map((f) => rotatedFiles(log.path).find((b) => plain(b.path) === f)).filter((b) => b !== undefined).sort(byAge);
  const byName = beside.length === open.length && beside.every((a) => a.name.how === beside[0]!.name.how && beside.every((b) => !contrary(a, b)));
  const order = named.length === open.length ? named : byName ? beside.map((b) => plain(b.path)) : null;
  if (order === null || order.length !== left.length) {
    return refuse(`${parts.length} parts of the log say exactly the same, those that begin with ${spans(parts.map((p) => p.from + 1))}, and so ${open.length === 1 ? "does 1 file" : `do ${open.length} files`}${open.length > 0 ? `: ${open.map((f) => quoted(basename(f))).join(", ")}` : ""}. ${open.length === left.length ? "Which of them is older isn't certain. Name them all, the oldest first, once for each: --rotated <file>" : "Each part needs its own file beside the log, or named with --rotated, and no other file may say the same."}`);
  }
  order.forEach((f, i) => known.set(f, left[i]!.from));
  return of.map((f) => f.file).filter((f) => known.get(plain(f)) === from);
}

// Whether a file still has the text of an entry that was to go from it.
function says(log: LogWriter, t: Target): boolean {
  const now = readable(t.file);
  return t.entries.some((n) => now.length >= n - t.from && now.at(n - t.from - 1).equals(log.tree.contents(n - 1, n).at(0)));
}

// Files beside the log that are no part of it and have some of this content all the same: a
// backup, or what a copy that was stopped has left.
function copiesOf(log: LogWriter, targets: readonly Target[]): string[] {
  const gone = new Set(targets.flatMap((t) => t.entries).map((n) => log.tree.contents(n - 1, n).at(0).toString("hex")));
  const dir = dirname(resolve(log.path));
  const name = basename(log.path);
  const like = readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile() && e.name.startsWith(name) && e.name !== name && e.name !== `${name}.witness`).map((e) => join(dir, e.name));
  const others = [...new Set([...like, ...rotatedFiles(log.path).map((f) => f.path)])].filter((f) => log.partsIn(f).length === 0);
  return others.filter((f) => {
    const all = readable(f);
    return Array.from({ length: all.length }, (_, i) => i).some((i) => gone.has(all.at(i).toString("hex")));
  });
}
