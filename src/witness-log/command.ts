// `chirindo witness`: an outside receipt for every entry of any log.
// src/cli.ts dispatches here; the tests call runWitnessCli in the same process.

import { closeSync, existsSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { findDuplicateMember, strictJsonParse } from "../vendor/recorder/index.js";
import type { WitnessReceipt } from "../witness.js";
import { GATE_VERSION } from "../version.js";
import { batchWarning, batchesAfter, checkBatches, keptStatements } from "./batches.js";
import { OVERDUE_MS, checkFiles, checkSilence, unusable, type FilesResult } from "./check.js";
import { erase } from "./erase.js";
import { REASONS, keyLines, readErased } from "./erased.js";
import { findEntry, entriesOf, rotatedFiles } from "./files.js";
import { checkKeepers } from "./keepers.js";
import { KnownWitness } from "./known.js";
import { LogWriter, POLL_MS, Pump, Reopen, TakenOver, entryLine, explain, needKey, openWitnessedLog, receiptFromDisk, sentence, withEntry } from "./log.js";
import { runWitnessMcp } from "./mcp.js";
import { HEADLESS_ORACLE } from "./pins.js";
import { ProofFile, evidenceBeside, lastReceipts, proofFileFor, proofFileLogId, readEvidence } from "./prooffile.js";
import { ProofKeeper, usableProofs } from "./proofs.js";
import { inCommand, quoted } from "./quoted.js";
import { checkActionReceipt, checkStatement, countOf, fetchAnchor, readBlocks, receiptFault, type ActionReceipt, type AnchorCheck } from "./receipt.js";
import { sealedLeaf } from "./seal.js";
import type { Strings } from "./signed.js";
import { EXIT, SECRET_ENV, WitnessLogError, aboutRecovery, chooseWitness, hasState, loadIdentity, loadOrCreateIdentity, readPlace, readStopped, stateDirFor, takeLock, tryLock, worst, type Lock, type WitnessOptions } from "./state.js";
import { atOnce, keptContents, keptEntries } from "./store.js";
import { succeed } from "./succeed.js";
import { contentHash, tagged } from "./tree.js";

export const WITNESS_BOOLEAN_FLAGS = ["follow", "bitcoin", "offline", "sealed", "whole", "lost-key", "overtaken", "yes"] as const;

export const EXIT_TABLE = `Exit codes, for every command. When several apply, the first of 10, 11, 12, 4, 6, 3, 9, 5, 8, 7 counts:
   0  fine: every entry given is covered by a receipt and unchanged
   2  usage
   3  the witness (or with --bitcoin a block explorer) wasn't reached
   4  a file, a receipt or a key can't be used, a receipt is missing, or the witness contradicts itself
   5  unchanged as far as compared, but some entries have no receipt yet or weren't given
   6  the log's reading key is missing, isn't this log's, or ends before entries that were given and that the witness signed for
   7  --offline: fine, but the witness wasn't asked
   8  fine, but a Bitcoin proof is overdue (older than 48 hours)
   9  QUIET: check --max-age, and the newest receipt is older than that
  10  CHANGED (batches: the witness's own record is broken)
  11  SHORTER: entries are missing
  12  ERASED: the log's owner took the content of some entries out. The others are unchanged as far as compared
`;

export const WITNESS_USAGE = `chirindo witness: an outside, signed receipt for every entry of any log

  chirindo witness <log> --follow            watch the log; each new entry gets a receipt within seconds, or within about 3 minutes when the log is busy
  chirindo witness <log>                     one receipt that covers every entry so far
  chirindo witness id <log>                  the log ID, to give to a customer, insurer or auditor on the first day [--recovery-key <file elsewhere>]
  chirindo witness record <log> <entry>      add one entry (JSON or text, - reads it from standard input), get its receipt
  chirindo witness receipt <log> <number>    the receipt for one entry, with the entry in it, as a file to hand over [--out <file>] [--sealed]
  chirindo witness check <log>...            compare a log with what the witness saw [--id <log ID>] [--receipts <file>] [--offline] [--bitcoin]
  chirindo witness verify <receipt.json>     check a receipt for one entry [--entry <its line, or the log>] [--bitcoin] [--offline]
  chirindo witness evidence <log>            the log's proof file with the newest Bitcoin proof [--out <file>]
  chirindo witness successor <log> <new log> end a log and go on in a new one that names it [--lost-key | --overtaken] [--recovery-key <file>]
  chirindo witness erase <log> <number>...   take what these entries said out of the log; every other entry can still be checked [--reason <word>] [--yes]
  chirindo witness check --id <log ID> --max-age 24h   without the log: whether its receipts still come
  chirindo witness keepers <log>...          which entries two separate keepers vouch for: the witness, and TrustNotch [--trustnotch <proofs>]
  chirindo witness batches [<log>]           whether the witness's own record, which it ties to Bitcoin, is one unbroken chain [--json]
  chirindo witness mcp <log>                 the same as tools an agent can call (MCP, stdio)

A log is any file with one entry per line that is only added to. A database table works through an export: examples/witness-postgres.
Beside agent.log stands agent.log.witness, its proof file: receipts, Bitcoin proofs and what is needed to compare entries with them. Hand the two over together, with the log ID.
The folder .witness/ beside the log is private: it holds the log's keys. Back it up. Nobody else should get it.
Several programs may use one log at once. Rotated logs (rename, not copy and empty) carry on by themselves, or with --rotated <older file>, once for each, oldest first. When it isn't certain which files belong to the log, it asks.
What is sent to the witness: a count, one hash, an id, a time, a public key and a signature. Never the log. --bitcoin also asks two block explorers.
Another witness: --witness <url> --witness-key <hex|jwk-file> [--witness-name <name>] [--witness-next-key sha256:<hash>]

${EXIT_TABLE}`;

const RECOVERY_HELP = `  --recovery-key <file>   at the log's first use only: makes a key that can later say which log goes on from this one, also when this log's own key is stolen or lost, and writes it to this file. Not in the log's folder: best on a disk that no agent can read`;

// `chirindo witness <command> --help`. What isn't here is in WITNESS_USAGE.
const HELP: Record<string, string> = {
  "": `chirindo witness <log>
chirindo witness <log> --follow

Without --follow: one receipt that covers every entry so far, then it ends.
With it: stays, and gets each new entry a receipt. A second one on the same log waits and takes over when the first ends. To keep it running after a restart: examples/keep-running.

  --rotated <file>    an older file of the log that nothing watched; once for each, oldest first
  --id <log ID>       go on with this ID or not at all: never start another record
  --log-name <name>   with ${SECRET_ENV}: this log's name under the secret, when it isn't the file's own. Two logs need two names
${RECOVERY_HELP}`,
  record: `chirindo witness record <log> <entry>

Adds one entry to the log, waits for its receipt and prints both as JSON. The log is made if it isn't there. The entry is JSON, kept as given, or plain text; - reads it from standard input. A time and a random value are added.
Exit 5: the entry is in the log and has no receipt yet. Don't record it again; the next receipt covers it.

  --id, --log-name, --recovery-key   as for chirindo witness <log>`,
  receipt: `chirindo witness receipt <log> <number>

The receipt for one entry by its number, counted from 1: a file to hand to somebody, who checks it with: chirindo witness verify <file>
The entry itself is in it. It says nothing about the other entries but how many there are.

  --out <file>   write it there instead of printing it. An earlier receipt of this log there is replaced
  --sealed       leave the entry and its salt out: nobody can tell from it, or guess, what the entry says`,
  check: `chirindo witness check <log>...

Compares a log with what the witness saw. Name all of a rotated log's files, oldest first; the newer ones alone are checked by themselves, and it says which entries were not compared.
The log's proof file (<log>.witness) is found beside the last file.

  --id <log ID>          the ID you were handed. Without it, the one kept beside the log
  --receipts <file>      the proof file, when it is somewhere else
  --reading-key <key>    the log's reading key, or the file that id --reading-key printed
  --before <older log>   a log that this one goes on from, with its proof file beside it; once for each
  --offline              don't ask the witness: go by the proof file alone
  --max-age <24h>        QUIET (exit 9) when the newest receipt is older than that: minutes (90m), hours (24h) or days (7d). With --id and no log it asks the witness for the newest receipt alone, and says how many entries that one covers and when it came: what a timer needs
  --bitcoin              also compare the Bitcoin block with two block explorers
  --json                 the answer as JSON

${EXIT_TABLE}`,
  evidence: `chirindo witness evidence <log>

Brings the log's proof file up to date, with a Bitcoin proof for the newest receipt when there is one by now, and prints what to hand over and the command that checks it. With the log and this file, the log can be checked without the witness.

  --out <file>   leave the file beside the log as it is and write a copy there. An earlier one of this log there is replaced`,
  verify: `chirindo witness verify <receipt.json>

Checks one entry's receipt without the log. - reads it from standard input. It asks the witness only whether its signing key has been replaced since.

  --entry <line or file>   the entry itself, a file with it, or the log
  --receipts <file>        the log's proof file, for key changes of a witness that can't be asked
  --offline                ask nobody (exit 7 when all is fine)
  --bitcoin                also compare the Bitcoin block with two block explorers
  --json                   the answer as JSON`,
  successor: `chirindo witness successor <log> <new log>

Ends a log and goes on in a new one. The last entry of the old log names the new one, signed; the first entry of the new log names the old one. Stop every program that writes the old log first, and let it write the new one afterwards.

  --lost-key              the old log's private folder is gone, or the recovery key that would have to sign its end
  --overtaken             the witness signed for something else than this file says (FORKED, CHANGED, SHORTER): the new log goes on from the last receipt that still fits
  --recovery-key <file>   the old log's recovery key. It signs the end of the old log, and only that lets a check confirm the new one. The new log gets the same key. When the old log has none, the new one gets a new key in this file, which must be somewhere else

Without a recovery key a check can't tell the owner from somebody who has a copy of the old log's key, and says so.`,
  erase: `chirindo witness erase <log> <number>...

Takes what these entries said out of the log's files, and out of everything beside them that a guess could be tested with. Each entry's line then says that it was erased, signed with the log's key, and a new entry of the log announces it. A check names every erased entry and exits 12. All the others can still be checked.
First it shows what would go. It can't be undone.
Stop the program that writes the file, and witness --follow, before you run it. Older files of a rotated log are found beside it, compressed with gzip or not.
It can't reach copies, backups and receipts that somebody has already.

  --yes              do it
  --reason <word>    ${REASONS.join(", ")}. It stands in the line for good
  --rotated <file>   an older file of the log that isn't beside it; once for each`,
  keepers: `chirindo witness keepers <log>...

Which entries two separate keepers vouch for: the witness, and TrustNotch. Name all of a rotated log's files, oldest first.

  --trustnotch <file>         TrustNotch's proofs; those inside the log's own entries are used too
  --trustnotch-account <id>   count only receipts for this account
  --id, --receipts, --json    as for check`,
  batches: `chirindo witness batches [<log>]

Whether the witness's own record, which it ties to Bitcoin, is one unbroken chain. With a log, also whether it holds what was kept beside that log.

  --json   the answer as JSON`,
  id: `chirindo witness id <log>

Prints the log ID, and makes it when there is none: also for a log that isn't there yet. Give it to whoever may need to check the log later, on the first day.

  --log-name, --recovery-key   as for chirindo witness <log>
  --reading-key       print what is needed to compare the entries that have a receipt, and no others: two lines to put into a file, for check --reading-key
  --whole             with it: the reading key itself, for every entry, those still to come included`,
  mcp: `chirindo witness mcp <log>

An MCP server on standard input and output: tools with which an agent records its actions, gets their receipts, checks the log and makes the evidence file.

  --log-name, --recovery-key   as for chirindo witness <log>`,
};
const HELP_END = `
Another witness than Headless Oracle's: --witness <url> --witness-key <hex|jwk-file> [--witness-name <name>] [--witness-next-key sha256:<hash>]
All commands and the exit codes: chirindo witness --help
`;

export interface WitnessCliArgs {
  flags: Map<string, string | true>;
  positional: string[];
  // Flags given more than once.
  multi?: Map<string, string[]>;
}

export interface WitnessCliIo {
  out(text: string): void;
  err(text: string): void;
  stdin(): Buffer;
  // Resolves when a follower should stop (SIGINT, SIGTERM).
  stopped(): Promise<void>;
}

export const processIo: WitnessCliIo = {
  out: (t) => void process.stdout.write(t),
  err: (t) => void process.stderr.write(t),
  stdin: () => readFileSync(0),
  stopped: () =>
    new Promise((r) => {
      process.once("SIGINT", () => r());
      process.once("SIGTERM", () => r());
    }),
};

const ALLOWED: Record<string, readonly string[]> = {
  "": ["follow", "rotated", "id", "log-name", "recovery-key"],
  record: ["id", "log-name", "recovery-key"],
  receipt: ["out", "sealed"],
  check: ["id", "receipts", "reading-key", "before", "json", "bitcoin", "offline", "max-age"],
  erase: ["reason", "rotated", "yes"],
  evidence: ["out"],
  successor: ["lost-key", "overtaken", "recovery-key"],
  keepers: ["id", "receipts", "trustnotch", "trustnotch-account", "json"],
  verify: ["entry", "receipts", "json", "bitcoin", "offline"],
  batches: ["json"],
  id: ["reading-key", "whole", "log-name", "recovery-key"],
  mcp: ["log-name", "recovery-key"],
};

// Text from a log, a witness or a receipt can't move the cursor or reorder a line.
const ODD = /[\x00-\x09\x0b-\x1f\x7f-\x9f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g;
function plain(text: string): string {
  return text.replace(ODD, "?");
}

// JSON that says exactly the same without holding any of them.
function jsonText(v: unknown, indent?: number): string {
  return JSON.stringify(v, null, indent).replace(ODD, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`) + "\n";
}

export async function runWitnessCli(args: WitnessCliArgs, given: WitnessCliIo = processIo): Promise<number> {
  const io: WitnessCliIo = { ...given, out: (t) => given.out(plain(t)), err: (t) => given.err(plain(t)) };
  if (given === processIo) {
    // `chirindo witness check ... | head -1`
    process.stdout.on("error", (e: NodeJS.ErrnoException) => process.exit(e.code === "EPIPE" ? EXIT.ok : EXIT.unreadable));
  }
  try {
    return await run(args, io);
  } catch (e) {
    if (e instanceof WitnessLogError) {
      io.err(e.message + "\n");
      return e.exit;
    }
    const { code, path } = e as NodeJS.ErrnoException;
    io.err(typeof code === "string" && path !== undefined ? `Can't use ${quoted(path)}: ${code}.\n` : `chirindo witness: ${(e as Error).message}\n`);
    return EXIT.usage;
  }
}

interface Naming {
  name?: string | undefined;
  expect?: string | undefined;
  recovery?: string | undefined;
}

async function run(args: WitnessCliArgs, io: WitnessCliIo): Promise<number> {
  if (args.flags.has("version")) {
    io.out(`${GATE_VERSION}\n`);
    return EXIT.ok;
  }
  const help = args.flags.get("help") ?? (args.positional.slice(0, 2).includes("-h") ? true : undefined);
  if (help !== undefined) {
    const about = args.positional.find((p) => p !== "-h") ?? (help === true ? undefined : help);
    io.out(about === undefined ? WITNESS_USAGE : `${HELP[Object.hasOwn(HELP, about) ? about : ""]}\n${HELP_END}`);
    return EXIT.ok;
  }
  const first = args.positional[0];
  const sub = first !== undefined && first !== "" && Object.hasOwn(ALLOWED, first) ? first : "";
  const pos = sub === "" ? args.positional : args.positional.slice(1);
  const usage = (why: string): never => {
    throw new WitnessLogError(EXIT.usage, `chirindo witness: ${why.replace(/\?$/, "")}. See chirindo witness --help`);
  };
  for (const f of args.flags.keys()) {
    if (!ALLOWED[sub]!.includes(f) && !["witness", "witness-key", "witness-name", "witness-next-key"].includes(f)) usage(`--${f} doesn't go with ${sub === "" ? "this" : `'${sub}'`}`);
  }
  const str = (f: string): string | undefined => {
    const v = args.flags.get(f);
    if (v === true || v === "") usage(`--${f} takes a value`);
    return v as string | undefined;
  };
  const many = (f: string): string[] => (str(f) === undefined ? [] : (args.multi?.get(f) ?? [str(f)!]));
  const on = (f: string): boolean => args.flags.get(f) === true;
  const witness: WitnessOptions = { url: str("witness"), key: str("witness-key"), name: str("witness-name"), next: str("witness-next-key") };
  const json = on("json");
  const bitcoin = on("bitcoin");
  const offline = on("offline");

  switch (sub) {
    case "record":
      if (pos.length !== 2) usage("record takes a log and one entry");
      return await record(pos[0]!, pos[1] === "-" ? io.stdin().toString("utf8").trim() : pos[1]!, witness, { name: str("log-name"), expect: str("id"), recovery: str("recovery-key") }, io);
    case "receipt":
      if (pos.length !== 2 || !/^[1-9][0-9]{0,14}$/.test(pos[1]!)) usage("receipt takes a log and an entry number");
      return await receipt(pos[0]!, Number(pos[1]), str("out"), on("sealed"), io);
    case "check":
      if (str("max-age") !== undefined && offline) usage("--max-age asks the witness, so it doesn't go with --offline");
      if (pos.length === 0 && (str("max-age") === undefined || str("id") === undefined)) usage("check takes the log, or all its files with the oldest first. Without a log: --id <log ID> --max-age 24h");
      return await check(pos, { id: str("id"), maxAgeMs: str("max-age") === undefined ? undefined : ageOf(str("max-age")!), receipts: str("receipts"), readingKey: str("reading-key"), before: many("before"), json, bitcoin, offline }, witness, io);
    case "erase": {
      if (pos.length < 2 || !pos.slice(1).every((n) => /^[1-9][0-9]{0,11}$/.test(n))) usage("erase takes a log and the numbers of the entries");
      const reason = str("reason");
      if (reason !== undefined && !(REASONS as readonly string[]).includes(reason)) usage(`--reason is one of ${REASONS.join(", ")}`);
      return await erase({ path: pos[0]!, entries: pos.slice(1).map(Number), reason, older: many("rotated"), yes: on("yes"), say: (t) => io.out(t + "\n"), notice: (t) => io.err(t + "\n") });
    }
    case "evidence":
      if (pos.length !== 1) usage("evidence takes one log");
      return await evidence(pos[0]!, str("out"), io);
    case "successor":
      if (pos.length !== 2) usage("successor takes the old log and the new one");
      if (on("lost-key") && on("overtaken")) usage("choose one of --lost-key and --overtaken");
      return await succeed({ old: pos[0]!, next: pos[1]!, how: on("lost-key") ? "key_lost" : on("overtaken") ? "overtaken" : "closed", witness, recovery: str("recovery-key"), say: (t) => io.out(t + "\n"), notice: (t) => io.err(t + "\n") });
    case "keepers": {
      if (pos.length === 0) usage("keepers takes the log, or all its files with the oldest first");
      const { witness: seen, text, ...facts } = await checkKeepers({ paths: pos, id: str("id"), receipts: str("receipts"), witness, proofs: str("trustnotch"), account: str("trustnotch-account"), onWait: waiting(io) });
      io.out(json ? jsonText({ ...facts, witness_verdict: seen.verdict, text }) : text + "\n");
      return facts.exit;
    }
    case "verify":
      if (pos.length !== 1) usage("verify takes one receipt file");
      return await verify(pos[0]!, { entry: str("entry"), receipts: str("receipts"), json, bitcoin, offline }, witness, io);
    case "batches":
      if (pos.length > 1) usage("batches takes one log, or none");
      return await batches(pos[0], json, witness, io);
    case "id": {
      const key = args.flags.get("reading-key");
      const log = pos.length === 0 && typeof key === "string" ? key : pos[0]; // id --reading-key <log>
      if (log === undefined || pos.length > 1) usage("id takes one log");
      if (on("whole") && key === undefined) usage("--whole goes with --reading-key");
      return await printId(log!, key === undefined ? undefined : on("whole") ? "whole" : "covered", { name: str("log-name"), recovery: str("recovery-key") }, witness, io);
    }
    case "mcp":
      if (pos.length > 1) usage("mcp takes one log");
      return await runWitnessMcp(pos[0] || undefined, witness, undefined, undefined, str("log-name"), str("recovery-key"));
  }
  if (pos.length !== 1) usage(pos.length === 0 ? "name the log" : "one log at a time");
  const naming: Naming = { name: str("log-name"), expect: str("id"), recovery: str("recovery-key") };
  return on("follow") ? await follow(pos[0]!, many("rotated"), witness, naming, io) : await once(pos[0]!, many("rotated"), witness, naming, io);
}

function ageOf(t: string): number {
  const m = /^([1-9][0-9]{0,4})([mhd])$/.exec(t);
  if (m === null) throw new WitnessLogError(EXIT.usage, "--max-age takes a time like 90m, 24h or 7d.");
  return Number(m[1]) * { m: 60_000, h: 3_600_000, d: 86_400_000 }[m[2] as "m" | "h" | "d"];
}

const entriesText = (n: number): string => (n === 1 ? "1 entry" : `${n} entries`);
const all = (n: number): string => (n === 1 ? "the only entry" : `all ${n} entries`);

// The flags someone needs who checks with another witness than the pinned one.
function flagsFor(w: KnownWitness): string {
  return w.isHeadlessOracle && HEADLESS_ORACLE.keys.some((k) => k.hex === w.key) ? "" : ` --witness ${inCommand(w.url)} --witness-key ${w.key ?? "<its key>"} --witness-name ${inCommand(w.name)}${w.next === null ? "" : ` --witness-next-key ${w.next}`}`;
}

function idText(log: LogWriter, shown: string, first: boolean): string {
  const name = basename(shown);
  return (
    `Log ID: ${log.logId}\n` +
    (first
      ? `Give this ID to whoever may need to check the log (customer, insurer, auditor) today.\n` +
        `Keep ${quoted(`${name}.witness`)} with the log, and hand both over together. Whoever has them checks with:\n  npx -y @headlessoracle/chirindo witness check ${inCommand(name)} --id ${log.logId}${flagsFor(log.witness)}\n` +
        `Back up the folder ${quoted(relative(process.cwd(), log.dir) || log.dir)}: it holds the log's keys. Without it this record ends.\n`
      : "")
  );
}

// Long enough to wait as a busy witness asks, and then for its receipt.
const ONCE_MS = 200_000;
// Once a day, reading the witness's whole list for a log with many receipts.
const LIST_MS = 600_000;

async function once(path: string, older: readonly string[], witness: WitnessOptions, naming: Naming, io: WitnessCliIo): Promise<number> {
  needKey(stateDirFor(path), witness);
  const lock = await takeLock(stateDirFor(path), 1_000).catch((e: Error) => e);
  if (lock instanceof WitnessLogError) return beside(path, lock, io);
  if (lock instanceof Error) throw lock;
  const log = await LogWriter.open({ path, older, witness, ...naming, lock, daily: true, onNotice: (t) => io.err(t + "\n") });
  const pump = new Pump(log);
  try {
    for (const t of log.news) io.err(t + "\n");
    if (log.tree.size === 0) {
      io.out(`NOTHING TO WITNESS YET: there are no finished entries (an entry ends with a newline).\n${idText(log, path, true)}`);
      return EXIT.ok;
    }
    const { covered: before, first } = log;
    if (!(await pump.close(ONCE_MS))) {
      if (pump.fatal !== undefined) throw pump.fatal;
      const { why } = pump;
      const later = why.error === "pacing" || why.limit !== undefined || why.error === "quota_exceeded";
      throw new WitnessLogError(later ? EXIT.waiting : EXIT.unreachable, `NO RECEIPT: ${sentence(explain(why, log.witness.url))} The log is untouched. It is safe to run this again; one receipt then covers everything.`);
    }
    const last = log.receipts.reduce((a, b) => (countOf(b) >= countOf(a) ? b : a));
    io.out(
      (before === log.covered ? `ALREADY WITNESSED: ${all(log.covered)}, seen ${last["received_at"]}.\n` : `WITNESSED: ${entriesText(log.covered)}, seen ${last["received_at"]}.\n`) +
        idText(log, path, first) +
        (log.unfinished ? "The last line has no newline yet, so it isn't covered.\n" : "") +
        `Entries added after this need a new receipt: run this again, or leave it running with --follow.\n`,
    );
    await new ProofKeeper(log.dir, log.witness, log.kept, () => log.holdsLock(), (t) => io.err(t + "\n")).step(Date.now(), 5_000).catch(() => {});
    await log.lookThroughAll(AbortSignal.timeout(LIST_MS));
    return EXIT.ok;
  } finally {
    log.close();
  }
}

// What there is to say while another process gets this log's receipts.
function beside(path: string, why: Error, io: WitnessCliIo): number {
  const dir = stateDirFor(path);
  const stopped = readStopped(dir);
  if (stopped !== null) throw stopped;
  const entries = keptEntries(dir);
  if (!hasState(dir) || entries === 0) throw why;
  const last = lastReceipts(dir, entries).reduce<WitnessReceipt | undefined>((a, r) => (a === undefined || countOf(r) >= countOf(a) ? r : a), undefined);
  const covered = last === undefined ? 0 : countOf(last);
  if (covered < entries) throw new WitnessLogError(EXIT.waiting, `WAITING: ${entries - covered} of ${entries} entries on record have no receipt yet. Another process gets this log's receipts, so there is nothing to do here.`);
  io.out(`ALREADY WITNESSED: ${all(entries)} on record, seen ${last!["received_at"]}. Another process gets this log's receipts as entries come.\n`);
  return EXIT.ok;
}

// The log's ID, made when there is none; or what is needed to compare its entries.
async function printId(path: string, key: "covered" | "whole" | undefined, { name, recovery }: Naming, witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  if (!hasState(dir)) {
    if (key !== undefined) throw new WitnessLogError(EXIT.usage, "This log has no ID yet. Make it with: chirindo witness id <log>");
    const lock = await takeLock(dir, 1_000);
    try {
      const secret = process.env[SECRET_ENV];
      const { identity, created } = loadOrCreateIdentity({ dir, choice: chooseWitness(witness), secret, name, recovery, proofFor: proofFileLogId(proofFileFor(path)), hasReceipts: lastReceipts(dir, Infinity).length > 0 });
      const entries = existsSync(path) ? atOnce(entriesOf(path, false)).hashes.length : 0;
      if (created && secret === undefined && entries > 0) io.err(`NEW RECORD. ${entries === 1 ? "Entry 1 was" : `Entries 1 to ${entries} were`} written before it; nothing vouches for ${entries === 1 ? "it" : "them"} so far. An earlier ID for this log, if you gave one out, isn't continued.\n`);
      const about = created ? aboutRecovery(identity, recovery) : null;
      if (about !== null) io.err(`${about}\n`);
      io.out(`${identity.logId}\n`);
      return EXIT.ok;
    } finally {
      lock.release();
    }
  }
  const id = loadIdentity(dir);
  if (key === undefined) {
    io.out(`${id.logId}\n`);
    return EXIT.ok;
  }
  // The proof file goes around: what isn't signed in it, or is for more than the log has, says nothing.
  const known = witnessOf(path);
  const covered = Math.min(keptEntries(dir), lastReceipts(dir, Infinity).reduce((n, r) => (receiptFault(r, id, known) === null ? Math.max(n, countOf(r)) : n), 0));
  if (key === "covered" && covered === 0) throw new WitnessLogError(EXIT.waiting, `This log has no receipt yet, so there is nothing to compare. Run: chirindo witness ${inCommand(path)}`);
  io.out(jsonText(id.header) + keyLines(id.header, id.salts, id.erased, 1, key === "whole" ? 2 ** 40 : covered, id.privateKey).map((l) => l + "\n").join(""));
  io.err(key === "whole" ? "This is the reading key itself. Whoever has it can test guesses at every entry of this log, those still to come included.\n" : `For entries 1 to ${covered}, and no others. The same is in ${quoted(basename(proofFileFor(path)))} already.\n`);
  return EXIT.ok;
}

const TAKE_OVER_MS = 1_000;

async function follow(path: string, older: readonly string[], witness: WitnessOptions, naming: Naming, io: WitnessCliIo): Promise<number> {
  needKey(stateDirFor(path), witness);
  if (!existsSync(path) && !hasState(stateDirFor(path))) {
    closeSync(openSync(path, "a", 0o600));
    io.err(`${quoted(path)} wasn't there, so it was made. Is that the right name?\n`);
  }
  let stop = false;
  const stopped = io.stopped().then(() => void (stop = true));
  // One process at a time gets a log's receipts. A second one waits its turn, so that a
  // log can have a spare, and a restart may overlap.
  let missing = false;
  let trouble = ""; // what passing trouble, a full disk for example, was told last
  let ran = false;
  for (let looks = 0; ; looks++) {
    // Between two files of a rotation the program that writes the log makes the next one:
    // made here, it could belong to the wrong user.
    const there = existsSync(path);
    if (!there && !missing) io.err(`${quoted(path)} isn't there at the moment. Waiting for it.\n`);
    missing = !there;
    const lock = there ? tryLock(stateDirFor(path)) : null;
    if (lock !== null) {
      try {
        return await watch(path, older, witness, naming, lock, () => stop, io);
      } catch (e) {
        ran ||= e instanceof Reopen;
        if (existsSync(path) && (e instanceof WitnessLogError || !ran)) throw e;
        const { message } = e as Error;
        if (!(e instanceof TakenOver) && message !== trouble) io.err(`waiting: ${sentence((trouble = message))} Entries get no receipts until that is over.\n`);
        looks = 0;
      }
      older = []; // taken in by now
    }
    if (there && looks === 2) io.out("Another process gets this log's receipts. This one waits, and takes over when that one ends. Stop with Ctrl+C.\n");
    await Promise.race([stopped, new Promise((r) => setTimeout(r, TAKE_OVER_MS))]);
    if (stop) return EXIT.ok;
  }
}

async function watch(path: string, older: readonly string[], witness: WitnessOptions, naming: Naming, lock: Lock, stop: () => boolean, io: WitnessCliIo): Promise<number> {
  const log = await LogWriter.open({ path, older, witness, ...naming, lock, daily: true, onNotice: (t) => io.out(t + "\n") });
  let shown = log.covered;
  const pump = new Pump(log, {
    onCovered: (count, at) => {
      io.out(`${count === shown + 1 ? `entry ${count}` : `entries ${shown + 1} to ${count}`}: receipt signed ${at}\n`);
      shown = count;
    },
    onTrouble: (why, ms) => io.err(`waiting: ${sentence(why)} Trying again in ${Math.round(ms / 1000)} s. The next receipt covers everything written in between.\n`),
    onPaced: (ms) => {
      if (ms < 10_000) return;
      const first = log.covered + 1;
      io.out(`${log.tree.size === first ? `entry ${first} waits` : `entries ${first} to ${log.tree.size} wait`} for a receipt: this log is busy. The next one goes in ${Math.ceil(ms / 1000)} s and covers everything written until then.\n`);
    },
  });
  const proofs = new ProofKeeper(log.dir, log.witness, log.kept, () => log.holdsLock(), (t) => io.err(t + "\n"));
  try {
    for (const t of log.news) io.err(t + "\n");
    io.out(idText(log, path, log.first) + `Watching ${quoted(path)}. Every new entry gets a receipt. Stop with Ctrl+C.\n`);
    while (!stop() && pump.fatal === undefined) {
      log.readNew();
      if (log.tree.size > log.covered) pump.kick();
      proofs.tick();
      await new Promise((r) => setTimeout(r, POLL_MS));
    }
    if (pump.fatal !== undefined) throw pump.fatal;
    log.readNew();
    if (!(await pump.close())) io.err(`Stopped. ${log.tree.size - log.covered} entries have no receipt yet; the next run covers them.\n`);
    return log.tree.size === log.covered ? EXIT.ok : EXIT.waiting;
  } catch (e) {
    pump.fail(e as Error);
    throw e;
  } finally {
    proofs.close();
    log.close();
  }
}

// JSON is kept as it was given: parsing and writing it again would round large
// numbers and drop trailing zeros. Newlines in it can only be white space.
function lineFor(text: string): string {
  let valid = true;
  try {
    JSON.parse(text);
    valid = findDuplicateMember(text) === null;
  } catch {
    valid = false;
  }
  if (!valid) {
    if (/^\s*[[{]/.test(text)) throw new WitnessLogError(EXIT.usage, "NOT RECORDED: the entry looks like JSON and isn't valid, or names a member twice. Check the quotes; `record <log> -` reads it from standard input.");
    return entryLine(JSON.stringify(text));
  }
  return entryLine(text.trim().replace(/[\r\n]+/g, " "));
}

async function record(path: string, text: string, witness: WitnessOptions, naming: Naming, io: WitnessCliIo): Promise<number> {
  const line = lineFor(text);
  const isNew = !hasState(stateDirFor(path));
  const log = await openWitnessedLog(path, { witness, ...(naming.name === undefined ? {} : { name: naming.name }), ...(naming.expect === undefined ? {} : { id: naming.expect }), ...(naming.recovery === undefined ? {} : { recoveryKey: naming.recovery }), onNotice: (t) => io.err(t + "\n") });
  try {
    if (isNew) io.err(`Log ID: ${log.logId}\nGive this ID to whoever may need to check the log later, today. Keep ${quoted(`${basename(path)}.witness`)} with the log: they need both.\n`);
    const r = await log.recordLine(line);
    io.out(jsonText(r));
    if (r.receipt !== null) return EXIT.ok;
    io.err(`${r.entry === null ? "The entry" : `Entry ${r.entry}`} is in the log and has no receipt yet: ${sentence(r.why ?? "")} ${/next receipt/.test(r.why ?? "") ? "" : "The next receipt covers it. "}Don't record it again.\n`);
    return EXIT.waiting;
  } finally {
    await log.close();
  }
}

// Writes `text` to `out`, over an earlier file of the same log and over nothing else.
function writeOut(out: string, text: string, logId: string): void {
  if (existsSync(out)) {
    let same = false;
    try {
      const old = readFileSync(out, "utf8");
      same = old === "" || (old.startsWith('{"type":"witness.log/1"') ? proofFileLogId(out) === logId : (JSON.parse(old) as { log_id?: unknown }).log_id === logId);
    } catch {
      /* something else */
    }
    if (!same) throw new WitnessLogError(EXIT.usage, `${quoted(out)} exists already and holds something else. Choose another name.`);
  }
  writeFileSync(out, text);
}

// Reads only what is kept beside the log, so it works while --follow is running.
async function receipt(path: string, entry: number, out: string | undefined, sealed: boolean, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  const from = receiptFromDisk(dir, entry);
  if (from === null) throw new WitnessLogError(EXIT.waiting, `Entry ${entry} has no receipt yet. Run: chirindo witness ${inCommand(path)}`);
  const witness = witnessOf(path);
  const full = withEntry(path, from);
  const { salt: _salt, entry_text: _text, ...closed } = full;
  const doc: ActionReceipt = sealed ? closed : full;
  const a = await fetchAnchor(witness, doc.witness_receipt);
  if (a.kind === "proof") doc.anchor = a.proof;
  try {
    checkActionReceipt(doc, witness);
  } catch (e) {
    unusable(e);
  }
  const text = jsonText(doc, 2);
  if (out === undefined) io.out(text);
  else {
    writeOut(out, text, doc.log_id);
    io.out(`Receipt for entry ${entry} written to ${quoted(out)}. Check it with: chirindo witness verify ${inCommand(out)}${flagsFor(witness)}\n`);
  }
  if (sealed) io.err("Sealed: the entry isn't in it, and nobody can tell from it what the entry says.\n");
  else if (doc.salt === undefined) io.err(`Entry ${entry} was erased: this shows its place and its time, and nothing can show any more what it said.\n`);
  else if (doc.entry_text === undefined) io.err("The entry itself isn't in it: none of the log's files here has it as text. Hand over its line too: verify takes it with --entry.\n");
  if (a.kind === "none") io.err(`No Bitcoin proof in it: ${a.why}.\n`);
  else if (a.kind === "not_yet" || a.check.claims.length === 0) io.err("No Bitcoin block in it yet. Make it again tomorrow for one that has it.\n");
  return EXIT.ok;
}

// The witness that a log's own folder names, with the key changes on record.
function witnessOf(path: string): KnownWitness {
  return new KnownWitness(loadIdentity(stateDirFor(path)).witness, evidenceBeside(path)?.handovers);
}

// The log's older files, oldest first, as far as their names and contents still tell.
function olderFiles(path: string): string[] {
  const dir = stateDirFor(path);
  const id = loadIdentity(dir);
  const { logId } = id;
  const { start, starts } = readPlace(dir, id);
  const all = rotatedFiles(path);
  return starts.flatMap((from, i) => {
    const want = keptContents(dir, from, starts[i + 1] ?? start);
    const f = all.find((x) => {
      try {
        return atOnce(entriesOf(x.path, true)).hashes.kept(from + 1, logId).bytes.equals(want.bytes);
      } catch {
        return false;
      }
    });
    return f === undefined ? [] : [relative(process.cwd(), f.path)];
  });
}

const PROOF = "witness.anchor-proof/1";

// The proof file as it stands, with a Bitcoin proof for the newest receipt if there is one.
async function evidence(path: string, copy: string | undefined, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  const out = copy ?? proofFileFor(path);
  if (!hasState(dir) && !existsSync(proofFileFor(path))) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
  const { logId } = loadIdentity(dir);
  const witness = witnessOf(path);
  const ev = evidenceBeside(path);
  const [kid, sessionId] = logId.split("/") as [string, string];
  const receipts = (ev?.receipts ?? []).filter((r) => receiptFault(r, { kid, sessionId }, witness) === null);
  if (ev === null || receipts.length === 0) throw new WitnessLogError(EXIT.waiting, `This log has no receipt yet. Run: chirindo witness ${path}`);
  const last = receipts.reduce((a, b) => (countOf(b) > countOf(a) ? b : a));
  const a = await fetchAnchor(witness, last);
  const itself = resolve(out) === proofFileFor(path);
  const { good } = usableProofs(ev.proofs, receipts, witness);
  const has = good.some((g) => g.receipt["signature"] === last["signature"]);
  let fresh = a.kind === "proof" && a.check.claims.length > 0 ? a.proof : null;
  // The proof file itself belongs to the process that holds the log: it saves its own.
  if (itself && fresh !== null && !has) {
    const lock = tryLock(dir);
    if (lock === null) fresh = null;
    else {
      new ProofFile(dir, loadIdentity(dir)).addProof(fresh);
      lock.release();
    }
  }
  const through = fresh !== null ? countOf(last) : good.length > 0 ? countOf(good.at(-1)!.receipt) : 0;
  const raw = readFileSync(proofFileFor(path), "utf8");
  const text = raw.slice(0, raw.lastIndexOf("\n") + 1) + (fresh !== null && !has ? JSON.stringify({ type: PROOF, ...fresh }) + "\n" : "");
  if (ev.keysThrough < countOf(last)) throw new WitnessLogError(EXIT.unreadable, `${proofFileFor(path)} lacks reading keys for some of the entries it has receipts for. Move it away and run chirindo witness ${path}: it is then made again.`);
  if (!itself) writeOut(out, text, logId);
  const files = [...olderFiles(path), path];
  const { start, starts } = readPlace(dir, loadIdentity(dir));
  const gone = starts.length + 1 - files.length;
  io.err(
    `${receipts.length} receipt(s) for entries 1 to ${countOf(last)}. Bitcoin proofs cover ${through === 0 ? `none of them yet${itself ? ": run this again tomorrow" : ": make this file again tomorrow"}` : through < countOf(last) ? `entries 1 to ${through} so far` : "all of them"}.\n` +
      `Hand over together: ${[...files, itself ? `${path}.witness` : out].join(", ")}, and the log ID.${start > 0 && gone > 0 ? ` ${gone} older file(s) of the log weren't found here: name them first.` : ""}\n` +
      `Whoever has them checks with: chirindo witness check ${files.join(" ")} --id ${logId}${itself ? "" : ` --receipts ${out}`} --bitcoin${flagsFor(witness)}\nWithout the witness: add --offline (exit 7: no fault found).\n`,
  );
  return EXIT.ok;
}

const waiting = (io: WitnessCliIo) => (ms: number, got: number): void =>
  io.err(`The witness asks to wait ${Math.ceil(ms / 1000)} s before it lists more of this log's receipts. ${got} read so far; going on by itself.\n`);

interface CheckFlags {
  id: string | undefined;
  maxAgeMs: number | undefined;
  receipts: string | undefined;
  readingKey: string | undefined;
  before: readonly string[];
  json: boolean;
  bitcoin: boolean;
  offline: boolean;
}

// What a check found, for people and for programs.
export function checkFacts(r: FilesResult): Record<string, unknown> {
  const { text: _t, anchor, anchorFor, id, witness, keptList: _k, header: _h, lastFit: _l, closing, ...facts } = r;
  return {
    ...facts,
    log_id: `${id.kid}/${id.sessionId}`,
    witness: witness.name,
    witness_key: witness.key,
    ...(closing === undefined ? {} : { closed: { entry: closing.entry, successor: closing.successor, entries_after: closing.after } }),
    ...(anchor?.kind === "proof" ? { bitcoin_blocks: anchor.check.claims, bitcoin_through: anchorFor?.entries } : {}),
  };
}

async function check(paths: string[], o: CheckFlags, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const r = paths.length === 0 ? await checkSilence({ id: o.id!, maxAgeMs: o.maxAgeMs!, witness: w, onWait: waiting(io) }) : await checkFiles({ paths, id: o.id, maxAgeMs: o.maxAgeMs, receipts: o.receipts, readingKey: o.readingKey, before: o.before, offline: o.offline, witness: w, onWait: waiting(io) });
  const { text, anchor, anchorFor } = r;
  const fine = r.verdict === "UNCHANGED" || r.verdict === "ERASED";
  const btc = o.bitcoin && fine ? await compareWithBitcoin(anchor?.kind === "proof" ? anchor.check : undefined, anchorFor?.receivedAt ?? r.allSeen!, r.allSeen!) : undefined;
  if (btc?.exit === EXIT.ok && btc.confirmed && anchorFor !== undefined && anchorFor.entries < r.coveredThrough) {
    btc.text += ` That is for ${anchorFor.entries === 1 ? "entry 1" : `entries 1 to ${anchorFor.entries}`} ONLY: ${anchorFor.entries + 1 === r.coveredThrough ? `entry ${r.coveredThrough} rests` : `entries ${anchorFor.entries + 1} to ${r.coveredThrough} rest`} on the witness's signature.`;
    if (Date.now() - Date.parse(r.allSeen!) > OVERDUE_MS) btc.exit = EXIT.overdue;
  }
  const warning = o.id === undefined ? batchWarning(stateDirFor(paths.at(-1)!)) : null;
  const exit = worst(r.exit, btc?.exit ?? EXIT.ok, warning?.twoHistories === true ? EXIT.unreadable : EXIT.ok);
  if (o.json) {
    io.out(jsonText({ ...checkFacts(r), exit, text, ...(btc === undefined ? {} : { bitcoin: btc.text }), ...(warning === null ? {} : { batches: warning.text }) }));
    return exit;
  }
  io.out(text + "\n");
  if (btc !== undefined) io.out(btc.text + "\n");
  if (warning !== null) io.out(warning.text + "\n");
  if (fine && o.id === undefined) io.out("Checked under the ID kept beside the log. If you were given an ID earlier, check with --id.\n");
  return exit;
}

// The witness's own record. With a log, also whether it holds every statement that came
// with that log's proofs.
async function batches(path: string | undefined, json: boolean, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const dir = path === undefined ? undefined : stateDirFor(path);
  if (dir !== undefined && !hasState(dir)) throw new WitnessLogError(EXIT.usage, "This log has no witness yet, so nothing is kept beside it. Without a log: chirindo witness batches");
  const ev = path === undefined ? null : evidenceBeside(path);
  const witness = new KnownWitness(chooseWitness(w) ?? (dir === undefined ? HEADLESS_ORACLE : loadIdentity(dir).witness), ev?.handovers);
  void witness.history; // says so when there is no key to check with
  await witness.ask();
  const known: Strings[] = dir === undefined || ev === null ? [] : [...keptStatements(dir), ...ev.statements, ...usableProofs(ev.proofs, ev.receipts, witness).good.map((g) => g.statement)];
  for (const s of known) {
    try {
      checkStatement(s, witness);
    } catch (e) {
      throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: a statement kept beside the log can't be used: ${(e as Error).message}.`);
    }
  }
  const r = await checkBatches(witness, { known, onWait: (ms, at) => io.err(`The witness asks to wait ${Math.round(ms / 1000)} s. Checked up to batch ${at} so far.\n`) });
  const { text, twoHistories, ...facts } = r;
  if (json) io.out(jsonText({ ...facts, witness: witness.name, witness_key: witness.key, ...(twoHistories === undefined ? {} : { two_histories: twoHistories }), text }));
  else {
    io.out(text + "\n");
    if (known.length > 0 && r.exit === EXIT.ok) io.out("Every statement kept beside this log is in it.\n");
    if (twoHistories !== undefined) io.out(twoHistories.map((s) => jsonText(s)).join(""));
  }
  return r.exit;
}

// The entry's bytes: given as text, from a file that holds just it, or found in the
// log by what the receipt says of it (entry numbers run on across a log's files). Null when
// the log says that its owner erased that entry.
function entryFrom(given: string, doc: { leaf_hash?: unknown; salt?: unknown; log_id?: unknown } | null): Buffer | null {
  const isErased = (l: Buffer): boolean => typeof doc?.log_id === "string" && tagged(readErased(l, doc.log_id)?.leaf ?? Buffer.alloc(0)) === doc.leaf_hash;
  if (!existsSync(given)) {
    if (/^\s*[{["]/.test(given)) return isErased(Buffer.from(given)) ? null : Buffer.from(given, "utf8");
    throw new WitnessLogError(EXIT.usage, `There is no file ${given}. --entry takes the entry's own line, a file with it, or the log.`);
  }
  const { hashes, first } = atOnce(entriesOf(given, true));
  if (typeof doc?.log_id === "string" && hashes.erasedLines(doc.log_id).some((e) => tagged(e.leaf) === doc.leaf_hash)) return null;
  if (hashes.length === 1) return first!;
  const salt = typeof doc?.salt === "string" && /^[0-9a-f]{64}$/.test(doc.salt) ? Buffer.from(doc.salt, "hex") : undefined;
  if (salt === undefined) throw new WitnessLogError(EXIT.waiting, `NOT COMPARED: the receipt is sealed, so it can't be told which of the ${hashes.length} entries in ${given} it is for. Ask for one that isn't, or check the whole log: chirindo witness check.`);
  for (let i = 0; i < hashes.length; i++) if (tagged(sealedLeaf(salt, hashes.at(i))) === doc?.leaf_hash) return findEntry([given], hashes.at(i))!;
  throw new WitnessLogError(EXIT.unreadable, `NOT FOUND: none of the ${hashes.length} entries in ${given} is the one this receipt is for. It was changed or removed there, or it is in another of the log's files.`);
}

async function verify(path: string, o: { entry: string | undefined; receipts: string | undefined; json: boolean; bitcoin: boolean; offline: boolean }, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const text = path === "-" ? io.stdin().toString("utf8") : readFileSync(path, "utf8");
  let doc: unknown;
  try {
    doc = strictJsonParse(text);
  } catch {
    throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${path} is not JSON, or names a member twice.`);
  }
  // What `record` prints holds the receipt and the entry's own line.
  let entry: Buffer | undefined;
  const wrapped = doc as { receipt?: unknown; line?: unknown } | null;
  if (typeof wrapped === "object" && wrapped !== null && typeof wrapped.receipt === "object" && wrapped.receipt !== null) {
    if (typeof wrapped.line === "string") {
      if (/[\r\n]/.test(wrapped.line)) throw new WitnessLogError(EXIT.unreadable, "NOT VALID: the line in it is more than one line, so it is no entry.");
      entry = Buffer.from(wrapped.line, "utf8");
    }
    doc = wrapped.receipt;
  }
  const found = o.entry === undefined ? undefined : entryFrom(o.entry, doc as { leaf_hash?: unknown } | null);
  if (found) entry = found;
  const witness = new KnownWitness(chooseWitness(w) ?? HEADLESS_ORACLE, o.receipts === undefined ? [] : readEvidence(o.receipts, true).handovers);
  const says = (doc as { witness_receipt?: Record<string, unknown> } | null)?.witness_receipt?.["witness"];
  if (typeof says === "string" && says !== witness.name) {
    throw new WitnessLogError(EXIT.usage, `NOT CHECKED: this receipt names the witness ${says.slice(0, 100)}. If you know that witness and its key, add --witness <url> --witness-key <key> --witness-name <name>.`);
  }
  void witness.history;
  if (!o.offline) await witness.ask();
  // After a theft of the witness's key, the batches up to its last genuine one decide.
  const stolen = witness.history.eras.find((e) => e.end?.reason === "key_stolen")?.end;
  const batch = (doc as { anchor?: { batch?: Strings } } | null)?.anchor?.batch;
  const batches = stolen !== undefined && batch !== undefined && !o.offline ? await batchesAfter(witness, batch, stolen.lastBatch) : [];
  let r;
  try {
    r = checkActionReceipt(doc, witness, entry, batches);
  } catch (e) {
    return unusable(e);
  }
  const lines = r.entryChecked
    ? [`VALID: this entry was number ${r.entry} in log ${r.logId}. The witness signed for it on ${r.receivedAt}.`, `The entry: ${show(r.entry_text!)}`]
    : [`SEALED: the entry could not be compared, so this says neither that it is right nor that it is wrong. The receipt itself is signed by the witness: some entry was number ${r.entry} in log ${r.logId} by ${r.receivedAt}. ${entry === undefined ? "To check the entry, add --entry <its line, or the log>, or ask for a receipt that holds it." : "This receipt holds no salt, and without it an entry can't be compared: ask for one that holds the entry."}`];
  if (found === null) lines.push(`The log's owner has erased this entry in the log since${r.entryChecked ? ". This receipt still shows what it said" : ""}.`);
  let btc: BitcoinAnswer | undefined;
  if (o.bitcoin) {
    btc = await compareWithBitcoin(r.anchor, r.receivedAt, r.receivedAt);
    lines.push(btc.text);
  } else if (r.anchor !== undefined && r.anchor.claims.length > 0) {
    lines.push(`It also claims Bitcoin block ${r.anchor.claims[0]!.height}, merkle root ${r.anchor.claims[0]!.merkleRoot}. Add --bitcoin to compare, or look the block up yourself.`);
  } else lines.push("It holds no Bitcoin block yet, so it rests on the witness's signature.");
  const history =
    r.extends === undefined
      ? "One receipt can't show that no other version of this log was signed. To rule that out, check the whole log: chirindo witness check <log> --id <log ID>."
      : `${r.extends === 0 ? "It is the first receipt the witness signed for this log, and each later one must extend it" : `Before signing, the witness checked that these ${r.count} entries extend the ${r.extends} it had signed for before`}: one history, for whoever trusts the witness. A second version signed against that rule would show when the whole log is checked: chirindo witness check <log> --id <log ID>.`;
  lines.push(history);
  if (r.extends === 0 && r.count > 1) lines.push(`The first ${r.count} entries were first seen then; earlier changes wouldn't show.`);
  for (const h of witness.history.applied) lines.push(`The witness changed its signing key from ${h["from_key_id"]} to ${h["to_key_id"]} on ${h["effective_at"]} (${h["reason"]!.replace("_", " ")}); this receipt still counts.`);
  if (!witness.asked) lines.push(`Not asked whether the witness's signing key has been replaced since${o.offline ? "" : `: it could not be reached at ${witness.url}. To check without it: --offline`}.`);
  const exit = worst(r.entryChecked ? EXIT.ok : EXIT.waiting, btc?.exit ?? EXIT.ok, o.offline ? EXIT.offline : witness.asked ? EXIT.ok : EXIT.unreachable);
  if (o.json) {
    const { anchor, entry_text, ...facts } = r;
    io.out(jsonText({ verdict: r.entryChecked ? "VALID" : "SEALED", exit, ...facts, ...(entry_text === undefined ? {} : { entry_text }), ...(anchor === undefined ? {} : { bitcoin_blocks: anchor.claims }), text: lines.join(" ") }));
  } else io.out(lines.join("\n") + "\n");
  return exit;
}

function show(t: string): string {
  return t.length > 400 ? `${t.slice(0, 400)}... (${Buffer.byteLength(t)} bytes)` : t;
}

interface BitcoinAnswer {
  exit: number;
  text: string;
  confirmed?: boolean;
}

// A block this long after the receipt's own time doesn't support that time.
const LATE_MS = 48 * 3_600_000;
// A block can't be older than what it holds. Its miner sets its time, though: Bitcoin
// takes one up to two hours ahead of the network's clock, and any that is later than the
// median of the eleven blocks before, usually about an hour behind. So a time up to two
// hours too early proves nothing, and an earlier one means that a date is false.
const EARLY_MS = 2 * 3_600_000;

// `newest` is the time of the receipt that everything checked rests on.
async function compareWithBitcoin(a: AnchorCheck | undefined, receivedAt: string, newest: string): Promise<BitcoinAnswer> {
  if (a === undefined || a.claims.length === 0) {
    const late = Date.now() - Date.parse(newest) > OVERDUE_MS;
    return late
      ? { exit: EXIT.overdue, text: `Bitcoin: OVERDUE. The receipt is from ${newest}, more than 48 hours ago, and there is no block for it here. The receipt itself is not in doubt.` }
      : { exit: EXIT.ok, text: "There is nothing to compare yet with Bitcoin. A block confirms a receipt some hours later, within 48 hours; until then it rests on the witness's signature. That is normal." };
  }
  const wrong: number[] = [];
  let trouble = "";
  for (const claim of a.claims.slice(0, 4)) {
    let blocks;
    try {
      blocks = await readBlocks(claim.height);
    } catch (e) {
      trouble = `${(e as Error).message}. Block ${claim.height} must have the merkle root ${claim.merkleRoot}; any Bitcoin node or explorer shows it`;
      continue;
    }
    if (blocks.some((b) => b.root !== claim.merkleRoot)) {
      wrong.push(claim.height);
      continue;
    }
    const time = blocks[0]!.time;
    const from = blocks.map((b) => b.from).join(" and ");
    if (Date.parse(a.createdAt) - Date.parse(time) > EARLY_MS) {
      return { exit: EXIT.unreadable, text: `Bitcoin: REFUSED. Block ${claim.height} was mined on ${time}, before the witness says it made this batch (${a.createdAt}; the receipt says ${receivedAt}). A block can't hold what didn't exist yet, so one of these dates is false (read from ${from}).` };
    }
    if (Date.parse(time) - Date.parse(receivedAt) > LATE_MS) {
      return { exit: EXIT.unreadable, text: `Bitcoin: DOES NOT SUPPORT THE DATE. The receipt says ${receivedAt}, and Bitcoin shows only that it existed by ${time} (block ${claim.height}, read from ${from}).` };
    }
    return { exit: EXIT.ok, confirmed: true, text: `Bitcoin: confirmed. The receipt existed by ${time}, when block ${claim.height} was mined (read from ${from}).` };
  }
  if (trouble !== "") return { exit: EXIT.unreachable, text: `Bitcoin: NOT CHECKED (${trouble}).` };
  return { exit: EXIT.unreadable, text: `Bitcoin: DOES NOT MATCH. The proof names block ${wrong.join(", ")}, and that block has another merkle root. This says nothing against the log; the receipt rests on the witness's signature.` };
}
