// `chirindo witness erase`: takes the content of entries out of a log, so that the rest can
// still be checked (docs/spec/witness-log-1.md section 8). In this order, each step such
// that a run that was stopped can be repeated: what is to be done is noted in the private
// folder, a new entry of the log announces it, the log's files get the lines that take the
// entries' place, and then the keys and hashes with which a guess could be tested go.

import { closeSync, existsSync, fstatSync, linkSync, openSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { basename } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { spans } from "./check.js";
import { erasedLine, hashOfLine, readNotice, type Erased } from "./erased.js";
import { addLate, asideName, fileId, readable, rotatedFiles, withEntries } from "./files.js";
import { LogWriter, Pump, explain, sentence } from "./log.js";
import { EXIT, SECRET_ENV, WitnessLogError, hasState, loadIdentity, readErasing, stateDirFor, takeLock, writeErasing, writeOver } from "./state.js";
import { inCommand, quoted } from "./say.js";
import { nobodyWrites, writerOf } from "./succeed.js";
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

const COVER_MS = 60_000;
const LATE_MS = 100;
const MAX_LATE_WAITS = 50;

interface Target {
  file: string;
  from: number;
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

  // Lines that are in the log's files already: a run that was stopped, or one on another
  // machine. They are taken over as they are.
  const wanted = new Map(readErasing(dir, logId).map((e) => [e.entry, e]));
  const begun = [...wanted.keys()];
  const announced = new Set<string>();
  for (const f of [path, ...rotatedFiles(path).map((r) => r.path), ...o.older]) {
    const entries = readable(f);
    for (const e of entries.erasedLines(logId)) if (o.entries.includes(e.entry)) wanted.set(e.entry, e);
    for (const a of entries.notices(1, logId)) announced.add(a.lineSha256);
  }
  const other = [...wanted.values(), ...loadIdentity(dir).erased.values()].find((e) => o.entries.includes(e.entry) && o.reason !== undefined && e.reason !== o.reason);
  if (other !== undefined) refuse(`entry ${other.entry} was erased ${other.reason === undefined ? "without a reason" : `with the reason ${other.reason}`}, and that stands in its line for good. Leave out --reason for it.`);
  if (o.yes && wanted.size > begun.length) writeErasing(dir, [...wanted.values()]);

  const log = await LogWriter.open({ path, lock, ending: true, onNotice: (t) => (t.startsWith("An erasure") ? undefined : o.notice(t)) });
  try {
    const { erased } = log.identity;
    const all = [...new Set([...begun, ...o.entries])].sort((a, b) => a - b);
    const last = all.at(-1)!;
    if (last > log.tree.size) refuse(`this log has ${log.tree.size} entries, and no entry ${last}.`);
    if (last > log.covered) throw new WitnessLogError(EXIT.waiting, `NOT DONE: entry ${last} has no receipt yet, so nothing outside shows that it ever stood there. Get one first: chirindo witness ${inCommand(path)}`);
    const targets = targetsFor(log, all.filter((n) => !erased.has(n)), o);
    const idle = o.older.find((f) => !existsSync(f) || (!targets.some((t) => realpathSync(t.file) === realpathSync(f)) && !readable(f).erasedLines(logId).some((e) => all.includes(e.entry))));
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
    if (!o.yes) {
      o.say(targets.length === 0 ? `ALREADY ERASED: ${spans(all)}.` : `NOTHING ERASED YET. This would go, for good:\n${shown.map((l) => `  ${l}`).join("\n")}\nTo do it, run the same again with --yes.`);
      return targets.length === 0 ? EXIT.ok : EXIT.usage;
    }

    const gone = targets.flatMap((t) => t.entries).map((n): Erased => wanted.get(n) ?? erasedLine(header, n, log.tree.leaf(n - 1), o.reason, log.identity.privateKey));
    let by: number | null = null;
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
        log.endErasure(newest !== undefined);
      } catch (e) {
        const { exit = EXIT.unreadable, message } = e as Partial<WitnessLogError> & Error;
        throw new WitnessLogError(exit, `BEGUN, NOT FINISHED: ${message.replace(/\.$/, "")}. When that is put right, run the same again: it goes on where it stopped.`);
      }
    } else writeErasing(dir, []);

    const pump = new Pump(log);
    const covered = await pump.close(COVER_MS);
    o.say(
      [
        `${gone.length === 0 ? "ALREADY ERASED" : "ERASED"}: ${spans(all)}.${by === null ? "" : ` Entry ${by} of the log announces it.`}`,
        "A check of the log now begins with ERASED, names each erased entry and ends with exit 12. Every other entry can be checked as before.",
        "Still there: this content in backups and copies, the private folder's and the proof file's too, in receipts you gave out for these entries, and in what the disk keeps of deleted files. Whoever has an older proof file can still test guesses.",
        ...(links.length > 0 ? [`${links.map(quoted).join(", ")} had a second name (a hard link), and the content is still under that one.`] : []),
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
    const fd = openSync(file, "r");
    const held: number[] = []; // the log's files, open
    let aside: string | null = null;
    let named: number[] = [];
    let names = 0;
    const rotated = (): Error => {
      if (aside !== null) rmSync(aside);
      return moved(t);
    };
    try {
      for (const f of [path, ...rotatedFiles(path).map((r) => r.path)]) held.push(openSync(f, "r"));
      const { bytes, size } = read(t, fd, lines);
      writeOver(file, file.endsWith(".gz") ? gzipSync(bytes) : bytes, () => {
        named = held.filter((h) => fstatSync(h).nlink > 0);
        if (t.current) {
          try {
            linkSync(file, asideName(file, size, bytes.length));
            aside = asideName(file, size, bytes.length);
          } catch {
            /* a disk without second names */
          }
        }
        names = fstatSync(fd).nlink;
        if (idOf(file) !== t.id) throw rotated();
      });
      // Both, since not every disk counts names.
      if (fstatSync(fd).nlink === names && [path, ...rotatedFiles(path).map((r) => r.path)].some((f) => idOf(f) === t.id)) {
        // It was rotated just before it was replaced, and is whole under its new name. The
        // log's file that had come to this place comes back; if none had, the place is empty.
        const other = named.find((h) => fstatSync(h).nlink === 0);
        if (other !== undefined) writeOver(file, readFileSync(other));
        else if (!t.current) rmSync(file);
        throw rotated();
      }
      if (!t.current) return;
      t.id = idOf(file);
      let waits = 0;
      do await new Promise((r) => setTimeout(r, LATE_MS));
      while (aside !== null && writerOf(aside) !== null && ++waits < MAX_LATE_WAITS);
      addLate(file, readFileSync(fd), bytes.length); // from where it was read to
      if (aside !== null) rmSync(aside);
    } finally {
      [fd, ...held].forEach((f) => closeSync(f));
    }
  }

  // The package's own lines that a check needs.
  function control(line: Buffer, n: number): string | null {
    if (readSuccessor(line, n, header) !== null) return "the line that ends this log";
    if (n === 1 && readPredecessor(line) !== null) return "the line that says which log this one goes on from";
    return readNotice(line, logId) === null ? null : "a line that announces erasures";
  }
}

const moved = (t: Target): Error => new WitnessLogError(EXIT.unreadable, `${quoted(t.file)} isn't the file any more that it was a moment ago: the log is being rotated.`);
const idOf = (file: string): string => fileId(statSync(file, { bigint: true }));

// The files that hold these entries, each one's copies too: whatever stands beside the log
// and has the same entries.
function targetsFor(log: LogWriter, entries: readonly number[], o: Erase): Target[] {
  const out: Target[] = [];
  const beside = [...o.older, ...rotatedFiles(log.path).map((f) => f.path)];
  for (const n of entries) {
    if (out.some((t) => t.entries.includes(n))) continue;
    const at = log.fileOf(n);
    if (at === null) return refuse(`it isn't known any more which file held entry ${n}: the log was rotated more than 50 times since.`);
    const mine = entries.filter((x) => x > at.from && x <= at.to);
    if (at.current) out.push({ file: log.path, from: at.from, current: true, entries: mine });
    // Each file once, whatever it is called.
    const files = [...new Map(beside.filter((f) => log.isPart(f, at)).map((f) => [realpathSync(f), f])).values()];
    if (!at.current && files.length === 0) return refuse(`the file with entry ${n} (entries ${at.from + 1} to ${at.to}) isn't beside the log. Name it: --rotated <file>. A compressed one has to end in .gz.`);
    for (const file of files) out.push({ file, from: at.from, current: false, entries: mine });
  }
  return out;
}
