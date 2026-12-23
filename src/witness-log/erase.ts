// `chirindo witness erase`: takes the content of entries out of a log, so that the rest can
// still be checked (docs/spec/witness-log-1.md section 8). In this order, each step such
// that a run that was stopped can be repeated: what is to be done is noted in the private
// folder, a new entry of the log announces it, the log's files get the lines that take the
// entries' place, and then the keys and hashes with which a guess could be tested go.

import { closeSync, fstatSync, openSync, readFileSync, readSync, appendFileSync, realpathSync, statSync } from "node:fs";
import { basename } from "node:path";
import { gunzipSync, gzipSync } from "node:zlib";
import { spans } from "./check.js";
import { erasedLine, hashOfLine, readNotice, type Erased } from "./erased.js";
import { Entries, entriesOf, rotatedFiles, withEntries } from "./files.js";
import { LogWriter, Pump, explain, sentence } from "./log.js";
import { EXIT, SECRET_ENV, WitnessLogError, hasState, loadIdentity, readErasing, stateDirFor, takeLock, writeErasing, writeOver } from "./state.js";
import { atOnce } from "./store.js";
import { nobodyWrites } from "./succeed.js";
import { readPredecessor, readSuccessor } from "./successor.js";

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

interface Target {
  file: string;
  from: number;
  current: boolean;
  entries: number[];
}

const refuse = (why: string): never => {
  throw new WitnessLogError(EXIT.usage, `NOT DONE: ${why}`);
};

export async function erase(o: Erase): Promise<number> {
  const { path } = o;
  const dir = stateDirFor(path);
  if (!hasState(dir)) refuse(`${path} has no private folder here. Only whoever holds the log's key can erase an entry so that the rest still checks.`);
  const { header, logId } = loadIdentity(dir);
  const lock = await takeLock(dir, 1_000).catch(() => null);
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
  if (o.yes && wanted.size > begun.length) writeErasing(dir, [...wanted.values()]);

  const log = await LogWriter.open({ path, lock, ending: true, onNotice: (t) => (t.startsWith("An erasure") ? undefined : o.notice(t)) });
  try {
    const { erased } = log.identity;
    const all = [...new Set([...begun, ...o.entries])].sort((a, b) => a - b);
    const last = all.at(-1)!;
    if (last > log.tree.size) refuse(`this log has ${log.tree.size} entries, and no entry ${last}.`);
    if (last > log.covered) throw new WitnessLogError(EXIT.waiting, `NOT DONE: entry ${last} has no receipt yet, so nothing outside shows that it ever stood there. Get one first: chirindo witness ${path}`);
    const targets = targetsFor(log, all.filter((n) => !erased.has(n)), o);
    const shown: string[] = [];
    for (const t of targets) {
      const { was } = withEntries(contentOf(t.file), new Map(t.entries.map((n) => [n - t.from - 1, ""])));
      for (const n of t.entries) {
        const line = was.get(n - t.from - 1)!;
        const own = control(line, n);
        if (own !== null) refuse(`entry ${n} is ${own}. It holds nothing about anybody, and without it the log can't be checked as it should.`);
        const e = wanted.get(n);
        shown.push(e?.line === line.toString("utf8") ? `${n} (already gone from ${t.file})` : `${n} in ${t.file}: ${cut(line.toString("utf8"))}`);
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
      by = log.beginErasure(gone, gone.filter((e) => !announced.has(hashOfLine(e))));
      const lines = new Map(gone.map((e) => [e.entry, e.line]));
      for (const t of targets) {
        if (statSync(t.file).nlink > 1) links.push(t.file);
        await putInto(t, lines);
      }
      log.endErasure(targets.some((t) => t.current));
    } else writeErasing(dir, []);

    const pump = new Pump(log);
    const covered = await pump.close(COVER_MS);
    o.say(
      [
        `${gone.length === 0 ? "ALREADY ERASED" : "ERASED"}: ${spans(all)}.${by === null ? "" : ` Entry ${by} of the log announces it.`}`,
        "A check of the log now begins with ERASED, names each erased entry and ends with exit 12. Every other entry can be checked as before.",
        "Still there: this content in backups and copies, the private folder's and the proof file's too, in receipts you gave out for these entries, and in what the disk keeps of deleted files. Whoever has an older proof file can still test guesses.",
        ...(links.length > 0 ? [`${links.join(", ")} had a second name (a hard link), and the content is still under that one.`] : []),
        ...(log.identity.secretName === undefined ? [] : [`This log's keys come from ${SECRET_ENV}. Whoever has that secret can make the erased keys again and test guesses at what was erased. To end that too, keep the private folder, stop using the secret and destroy it.`]),
      ].join("\n"),
    );
    if (covered) return EXIT.ok;
    o.notice(`The entry that announces it has no receipt yet: ${sentence(pump.fatal?.message ?? explain(pump.why, log.witness.url))} The log's next receipt covers it; running this again asks for one.`);
    return EXIT.waiting;
  } finally {
    log.close();
  }

  // The package's own lines that a check needs.
  function control(line: Buffer, n: number): string | null {
    if (readSuccessor(line, n, header) !== null) return "the line that ends this log";
    if (n === 1 && readPredecessor(line) !== null) return "the line that says which log this one goes on from";
    return readNotice(line, logId) === null ? null : "a line that announces erasures";
  }
}

const cut = (t: string): string => (t.length > 200 ? `${t.slice(0, 200)}...` : t);

function readable(file: string): Entries {
  try {
    return atOnce(entriesOf(file, true)).hashes;
  } catch {
    return new Entries(); // said where it matters
  }
}

const contentOf = (file: string): Buffer => (file.endsWith(".gz") ? gunzipSync(readFileSync(file)) : readFileSync(file));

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
    const files = [...new Set(beside)].filter((f) => log.isPart(f, at));
    if (!at.current && files.length === 0) return refuse(`the file with entry ${n} (entries ${at.from + 1} to ${at.to}) isn't beside the log. Name it: --rotated <file>. A compressed one has to end in .gz.`);
    for (const file of files) out.push({ file, from: at.from, current: false, entries: mine });
  }
  return out;
}

// Puts the lines into one file. What another program adds to the current one meanwhile, by
// opening it for one line at a time, is taken over.
async function putInto(t: Target, lines: ReadonlyMap<number, string>): Promise<void> {
  const file = realpathSync(t.file);
  const fd = openSync(file, "r");
  try {
    const all = contentOf(file);
    const { bytes } = withEntries(all, new Map(t.entries.map((n) => [n - t.from - 1, lines.get(n)!])));
    writeOver(file, file.endsWith(".gz") ? gzipSync(bytes) : bytes);
    if (!t.current) return;
    await new Promise((r) => setTimeout(r, LATE_MS));
    const late = Buffer.alloc(fstatSync(fd).size - all.length);
    if (late.length > 0) appendFileSync(file, late.subarray(0, readSync(fd, late, 0, late.length, all.length)));
  } finally {
    closeSync(fd);
  }
}
