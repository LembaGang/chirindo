// `chirindo witness erase`: takes the content of entries out of a log, so that the rest can
// still be checked (docs/spec/witness-log-1.md section 8.1). In this order, each step such that a
// run that was stopped can be repeated: what is to be done is noted in the private folder, a new
// entry of the log announces it, the entries are written over in every file of the log that still
// has them, and then the keys and hashes with which a guess could be tested go.

import { accessSync, closeSync, constants, existsSync, openSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { spans } from "./check.js";
import { filler, firstFrom, readNotice } from "./erased.js";
import { fileId, hasOlderName, lookInto, readable, rotatedFiles, type Looked } from "./files.js";
import { LogWriter, ONCE_MS, Pump, ROTATE_GRACE_MS, explain, sentence, type Fit } from "./log.js";
import { finishWriting, overwrite } from "./overwrite.js";
import { proofFileFor } from "./prooffile.js";
import { inCommand, quoted } from "./say.js";
import { EXIT, SECRET_ENV, WitnessLogError, hasState, loadIdentity, readPlace, realPath, stateDirFor, takeLock } from "./state.js";
import { readPredecessor, readSuccessor } from "./successor.js";
import { copierOf } from "./writers.js";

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

const COPY_MS = 600_000; // as long as a packer may need
const READ_MS = 1_000;
const SETTLE_MS = 300;
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

// One of the log's files, and what has to go from it.
interface Found extends Looked, Fit {
  path: string;
  current: boolean;
  entries: number[]; // the number of each of `places`
}

const refuse = (why: string): never => {
  throw new WitnessLogError(EXIT.usage, `NOT DONE: ${why}`);
};

export async function erase(o: Erase): Promise<number> {
  const { path } = o;
  const dir = stateDirFor(path);
  const again = (n: readonly number[]): string => `chirindo witness erase ${inCommand(path)} ${n.join(" ")}`;
  if (!hasState(dir)) refuse(`${quoted(path)} has no private folder here. Only whoever holds the log's key can erase an entry so that the rest still checks.`);
  const lock = await takeLock(dir, 1_000).catch((e) => {
    if (e instanceof WitnessLogError) return null;
    throw e;
  });
  if (lock === null) return refuse(`another process gets this log's receipts (witness --follow, or a service that uses this package). Stop it, erase, and start it again.`);
  try {
    finishWriting(dir, [path, ...rotatedFiles(path).map((f) => f.path), ...o.older]);
    // Rotated a moment ago: its program may still write to the file before.
    const { file } = readPlace(dir, loadIdentity(dir));
    const isNew = (): boolean => {
      const st = statSync(path, { bigint: true, throwIfNoEntry: false });
      return st === undefined || (fileId(st) !== file && Date.now() - Number(st.birthtimeMs) < ROTATE_GRACE_MS);
    };
    for (let i = 0; i * SETTLE_MS < ROTATE_GRACE_MS && isNew(); i++) await sleep(SETTLE_MS);
  } catch (e) {
    lock.release();
    throw e;
  }

  const log = await LogWriter.open({ path, lock, ending: true, erasing: o.entries, holding: o.older, onNotice: o.notice });
  try {
    const { logId, begun } = log;
    const { header, erased } = log.identity;
    const all = [...new Set([...begun.keys(), ...o.entries])].sort((a, b) => a - b);
    const last = all.at(-1)!;
    if (last > log.tree.size) refuse(`this log has ${log.tree.size} entries, and no entry ${last}.`);
    if (last > log.covered) throw new WitnessLogError(EXIT.waiting, `NOT DONE: entry ${last} has no receipt yet, so nothing outside shows that it ever stood there. Get one first: chirindo witness ${inCommand(path)}`);
    // What was erased before goes too, where it is back.
    const toGo = new Set([...all, ...erased.keys()]);
    const wanted = [...toGo].sort((a, b) => a - b);
    const gone = new Map(all.filter((n) => !erased.has(n)).map((n) => [n, log.tree.contents(n - 1, n).at(0)]));
    let found = filesOf(log, wanted, toGo);

    // Whatever is wrong is said before anything is done.
    for (const n of gone.keys()) {
      const at = log.fileOf(n);
      if (at === null) refuse(`it isn't known any more which file held entry ${n}: the log was rotated more than 1,000 times since.`);
      if (!begun.has(n) && !found.some((f) => f.whole && f.starts.includes(at!.from))) refuse(`the file with entry ${n} (entries ${at!.from + 1} to ${at!.to}) isn't beside the log. Name it: --rotated <file>. A compressed one has to end in .gz.`);
    }
    const idle = log.tookHolding ? undefined : o.older.find((f) => !found.some((x) => x.id === idOf(f) && x.starts.some((s) => all.some((n) => n > s && n <= s + x.hashes.length))));
    if (idle !== undefined) refuse(existsSync(idle) ? `${quoted(idle)} holds none of ${spans(all)}. Leave it out.` : `there is no file ${quoted(idle)}.`);
    // Notices of an erasure that this folder knows nothing of: it was put back, or it was done elsewhere.
    const told = found.flatMap((f) => f.hashes.notices(1, logId)).filter((e) => gone.has(e.entry) && !begun.has(e.entry) && e.leaf.equals(log.tree.leaf(e.entry - 1)));
    const known = [...new Map([...told.reverse(), ...begun.values()].map((e) => [e.entry, e])).values()];
    const other = [...known, ...o.entries.flatMap((n) => erased.get(n) ?? [])].find((e) => o.reason !== undefined && e.reason !== o.reason && o.entries.includes(e.entry));
    if (other !== undefined) refuse(`entry ${other.entry} was erased ${other.reason === undefined ? "without a reason" : `with the reason ${other.reason}`}, and that stands in the log for good. Leave out --reason for it.`);
    const shown: [number, string][] = [];
    for (const f of found) {
      f.places.forEach(({ text }, i) => {
        const n = f.entries[i]!;
        const own = readSuccessor(text, n, header) !== null ? "the line that ends this log" : n === 1 && readPredecessor(text) !== null ? "the line that says which log this one goes on from" : readNotice(text, logId) !== null ? "a line that announces erasures" : null;
        if (own !== null) refuse(`entry ${n} is ${own}. It holds nothing about anybody, and without it the log can't be checked as it should.`);
        shown.push([n, `${n} in ${quoted(f.path)}: ${quoted(text.toString("utf8"))}`]);
      });
      if (f.places.length > 0) mustBeWritable(f.path);
    }
    for (const f of [path, proofFileFor(path), dirname(realPath(proofFileFor(path)))]) if (existsSync(f)) mustBeWritable(f);
    let others = copiesOf(log, found, [...gone.values()]);
    const back = found.filter((f) => f.entries.some((n) => erased.has(n))).map((f) => quoted(f.path));
    const nothing = gone.size === 0 && begun.size === 0 && back.length === 0;
    if (!o.yes) {
      o.say(nothing ? `ALREADY ERASED: ${spans(all)}.` : [`NOTHING ERASED YET. This would go, for good:`, ...shown.sort(([a], [b]) => a - b).map(([, l]) => `  ${l}`), ...others, "To do it, run the same again with --yes."].join("\n"));
      return nothing ? EXIT.ok : EXIT.usage;
    }

    let by: number[] = [];
    if (!nothing) {
      try {
        // Lines that a program still writes to a file that was rotated just now come before the notice.
        for (const until = Date.now() + ROTATE_GRACE_MS + 1_000; log.readNew(), (log.rotating || !existsSync(path)) && Date.now() < until; ) await sleep(SETTLE_MS);
        const named = new Set(known.map((e) => e.entry));
        const fresh = [...gone.keys()].filter((n) => !named.has(n)).map((entry) => ({ entry, leaf: log.tree.leaf(entry - 1), ...(o.reason === undefined ? {} : { reason: o.reason }) }));
        by = await log.beginErasure(fresh, known);
        // A packer that had read a file before still brings back what it said.
        const inodes = new Set<number>();
        do {
          for (const f of found) {
            inodes.add(f.ino);
            if (f.places.length > 0) writeOver(dir, f);
          }
          await nobodyCopies(inodes);
          log.readNew(); // a copy that was made just now has all of its lines on record, or it isn't known
          found = filesOf(log, wanted, toGo);
        } while (found.some((f) => f.places.length > 0));
        log.endErasure();
        others = copiesOf(log, found, [...gone.values()]);
      } catch (e) {
        // A log that is rotated at this moment can look changed: the next run compares it anew.
        const { exit = EXIT.unreadable, message } = e as Partial<WitnessLogError> & Error;
        const rotated = exit === EXIT.changed || exit === EXIT.shorter;
        throw new WitnessLogError(rotated ? EXIT.unreadable : exit, `BEGUN, NOT FINISHED: ${rotated ? "the log is being rotated. " : `${sentence(message.replace(/^NOT DONE: /, ""))}${message.includes("\n") ? "\n" : " "}`}When that is put right, run the same again: it goes on where it stopped.`);
      }
    }

    const pump = new Pump(log);
    const covered = await pump.close(ONCE_MS);
    const lost = [...gone.keys()].filter((n) => !found.some((f) => f.starts.some((s) => n > s && n <= s + f.hashes.length)));
    o.say(
      [
        `${nothing ? "ALREADY ERASED" : "ERASED"}: ${spans(all)}.${by.length === 0 ? "" : ` ${by.length === 1 ? "Entry" : "Entries"} ${spans(by).replace(/^entr(y|ies) /, "")} of the log ${by.length === 1 ? "announces" : "announce"} it.`}`,
        ...(back.length === 0 ? [] : [`What was erased before had come back in ${back.join(", ")}, and is gone from there again.`]),
        ...(lost.length === 0 ? [] : [`The file with ${spans(lost)} isn't beside the log any more, or it says something else now. If there is one somewhere, it still says what stood there: name it with --rotated.`]),
        "A check of the log now begins with ERASED, names each erased entry and ends with exit 12. Every other entry can be checked as before.",
        "Still there: how long each entry was, this content in backups and copies, the private folder's and the proof file's too, in receipts you gave out for these entries, and in what the disk keeps of what it held before. Whoever has an older proof file can still test guesses.",
        ...others,
        ...(log.identity.secretName === undefined ? [] : [`This log's keys come from ${SECRET_ENV}. Whoever has that secret can make the erased keys again and test guesses at what was erased. To end that too, keep the private folder, stop using the secret and destroy it.`]),
      ].join("\n"),
    );
    if (covered) return EXIT.ok;
    if (pump.fatal !== undefined) {
      o.notice(`The entry that announces it has no receipt: ${sentence(pump.fatal.message)}`);
      return pump.fatal instanceof WitnessLogError ? pump.fatal.exit : EXIT.unreadable;
    }
    o.notice(`The entry that announces it has no receipt yet: ${sentence(explain(pump.why, log.witness.url))} The log's next receipt covers it; running this again asks for one.`);
    return EXIT.waiting;
  } finally {
    log.close();
  }

  // The log's files, whatever they are called at this moment, each with what still has to go from it.
  function filesOf(log: LogWriter, wanted: readonly number[], toGo: ReadonlySet<number>): Found[] {
    for (let tries = 1; ; tries++) {
      const list = listOf();
      const found = [...list].flatMap(([id, file]) => {
        const f = whatIn(log, wanted, file);
        return f?.id === id ? [f] : [];
      });
      const now = listOf();
      if ([...now].some(([id, file]) => list.get(id) !== file) && tries < 50) continue; // rotated meanwhile
      for (const f of found) mustBeSure(log, f, found, toGo);
      return found;
    }
  }

  // Each once, whatever other names it has. A file with a private folder of its own is another log.
  function listOf(): Map<string, string> {
    const beside = rotatedFiles(path).map((f) => f.path).filter((f) => !hasState(stateDirFor(f)));
    const out = new Map<string, string>();
    for (const f of [path, ...beside, ...o.older.map((x) => resolve(x))]) {
      const id = idOf(f);
      if (id !== undefined && !out.has(id)) out.set(id, f);
    }
    return out;
  }

  function whatIn(log: LogWriter, wanted: readonly number[], file: string): Found | null {
    let fit: Fit | null = null;
    let entries: number[] = [];
    const looked = lookInto(file, (e, id) => {
      fit = log.fitOf(e, id);
      // Of parts that say the same any one tells the places, once all of them are to be erased.
      const at = new Set(fit?.starts.flatMap((s) => {
        const out: number[] = [];
        for (let i = firstFrom(wanted, s + 1); wanted[i]! <= s + e.length; i++) if (!e.isFiller(wanted[i]! - s - 1)) out.push(wanted[i]! - s - 1);
        return out;
      }));
      const places = [...at].sort((a, b) => a - b);
      entries = places.map((i) => i + 1 + (fit?.starts[0] ?? 0));
      return places;
    });
    return looked === null || fit === null ? null : { ...looked, ...(fit as Fit), path: file, current: looked.id === idOf(path), entries };
  }

  // Nothing is written over in a file that could be another one than it seems: a new one can begin
  // with the same lines as an older one.
  function mustBeSure(log: LogWriter, f: Found, found: readonly Found[], toGo: ReadonlySet<number>): void {
    if (f.places.length === 0) return;
    const [first = 0, ...more] = f.starts;
    const each = f.entries.flatMap((n) => [n, ...more.map((s) => n - first + s)]).sort((a, b) => a - b);
    const { erased } = log.identity;
    const named = o.older.some((x) => idOf(x) === f.id);
    const all = each.every((n) => toGo.has(n));
    if (f.whole && !all) refuse(`the parts of the log that begin with ${spans(f.starts.map((s) => s + 1))} say exactly the same, so it isn't certain which one ${quoted(f.path)} is. Erase it in all of them: ${again([...new Set([...o.entries, ...each])].sort((a, b) => a - b))}`);
    if (!f.whole && !(named && all)) return void Object.assign(f, { places: [], entries: [] }); // it is told as a copy
    // What an erased entry said isn't known here any more, so only the others can tell the file.
    if (f.sure || named) return;
    const alone = !found.some((x) => x.sure && x.whole && x.starts.includes(first));
    const seen = Array.from({ length: Math.min(f.hashes.length, log.tree.size - first) }, (_, i) => first + 1 + i).some((n) => !erased.has(n));
    if (!alone || !seen) refuse(`${quoted(f.path)} has something in the place of ${spans(f.entries)}, which ${f.entries.length === 1 ? "was" : "were"} erased before. If it is an older copy of the log's file, erase it there too: ${again(o.entries)} --rotated ${inCommand(f.path)}. If it isn't, move it to another folder.`);
  }

  // Waits while another process copies or packs one of these files, and a moment for one that only
  // reads one: it may be about to.
  async function nobodyCopies(inodes: ReadonlySet<number>): Promise<void> {
    const from = Date.now();
    for (let told = false; ; ) {
      await sleep(SETTLE_MS);
      const by = copierOf(inodes, (f) => (/\.(gz|bz2|xz|zst)\b/.test(basename(f)) && basename(f).startsWith(basename(path)) ? "packed" : hasOlderName(path, basename(f)) ? "copy" : null));
      const waited = Date.now() - from;
      if (by === null || (!by.copies && waited > READ_MS)) return;
      if (waited > COPY_MS) throw new WitnessLogError(EXIT.waiting, `process ${by.pid} is still copying or packing one of the log's files. Let it end.`);
      if (!told && waited > READ_MS) {
        told = true;
        o.notice(`Process ${by.pid} is copying or packing one of the log's files. Waiting for it, since its copy can still hold what is erased.`);
      }
    }
  }
}

const idOf = (file: string): string | undefined => {
  const st = statSync(file, { bigint: true, throwIfNoEntry: false });
  return st === undefined ? undefined : fileId(st);
};

function writeOver(dir: string, f: Found): void {
  let plain: Buffer | undefined;
  if (f.plain !== undefined) {
    plain = Buffer.from(f.plain);
    for (const { at, text } of f.places) filler(text.length).copy(plain, at);
  }
  try {
    overwrite(dir, f.path, f.id, f.places, !f.current, plain);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; // renamed just now
  }
}

function mustBeWritable(f: string): void {
  try {
    if (statSync(f).isFile()) closeSync(openSync(f, "r+"));
    else accessSync(f, constants.W_OK);
  } catch (e) {
    const { uid } = statSync(f);
    let owner = String(uid);
    try {
      owner = new RegExp(`^([^:\n]*):[^:]*:${uid}:`, "m").exec(readFileSync("/etc/passwd", "utf8"))?.[1] ?? owner;
    } catch {
      /* the number will do */
    }
    refuse(`${quoted(f)} can't be written here (${(e as NodeJS.ErrnoException).code}). It belongs to ${quoted(owner)}: run this as that user, or make it writable. Nothing was changed.`);
  }
}

// Files beside the log that are no part of it and have some of this content all the same, and
// packed ones that can't be looked into. They are their owner's business, but they have to know.
function copiesOf(log: LogWriter, found: readonly Found[], gone: readonly Buffer[]): string[] {
  const dir = dirname(resolve(log.path));
  const name = basename(log.path);
  const like = readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile() && e.name.startsWith(name) && e.name !== `${name}.witness`).map((e) => join(dir, e.name));
  const others = [...new Set([...like, ...rotatedFiles(log.path).map((f) => f.path)])].filter((f) => !found.some((x) => x.id === idOf(f) && (x.whole || x.places.length > 0)));
  const has = new Set(gone.map((h) => h.toString("hex")));
  const held = others.filter((f) => {
    const all = readable(f);
    return Array.from({ length: all.length }, (_, i) => i).some((i) => has.has(all.at(i).toString("hex")));
  });
  const packed = others.filter((f) => /\.(bz2|xz|zst)$/.test(f));
  return [
    ...(held.length === 0 ? [] : [`${held.map(quoted).join(", ")} ${held.length === 1 ? "isn't a file of this log and has" : "aren't files of this log and have"} some of this content too. Delete ${held.length === 1 ? "it" : "them"} yourself.`]),
    ...(packed.length === 0 ? [] : [`${packed.map(quoted).join(", ")} can't be looked into here: only gzip's packed files are. Unpack ${packed.length === 1 ? "it" : "them"}, or see for yourself.`]),
  ];
}
