// `chirindo witness`: an outside receipt for every entry of any log.
// src/cli.ts dispatches here; the tests call runWitnessCli in the same process.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, relative } from "node:path";
import { findDuplicateMember, strictJsonParse } from "../vendor/recorder/index.js";
import type { WitnessReceipt } from "../witness.js";
import { GATE_VERSION } from "../version.js";
import { batchesAfter, checkBatches, keptStatements } from "./batches.js";
import { compareWithBitcoin } from "./bitcoin.js";
import { checkFiles, checkSilence, flagsFor, tooMuchFor, unusable, witnessNamed, type FilesResult } from "./check.js";
import { Counted, EntrySplitter, FORMS, TooMuch, entriesOf, piecesOf, readLog, readOrdinary, rotatedFiles } from "./files.js";
import { checkKeepers } from "./keepers.js";
import { KnownWitness, keyUnknown } from "./known.js";
import { LogWriter, NOT_RECORDED, NotNow, ONCE_MS, POLL_MS, Pump, Reopen, TakenOver, awayText, entryLine, explain, makeLog, needKey, openWitnessedLog, receiptFromDisk, sentence, withEntry } from "./log.js";
import { pause, within } from "./limit.js";
import { runWitnessMcp } from "./mcp.js";
import { olderFiles, olderParts } from "./older.js";
import { ProofFile, evidenceBeside, lastReceipts, proofFileFor, proofFileLimit, proofFileLogId, readEvidence } from "./prooffile.js";
import { ProofKeeper, usableProofs } from "./proofs.js";
import { checkActionReceipt, checkStatement, countOf, fetchAnchor, receiptFault, type ActionReceipt } from "./receipt.js";
import { lateText, leftOver } from "./rotation.js";
import { aboutNames, conclude, errorText, inCommand, quoted, refusal, refused, type Finding } from "./say.js";
import { logIdOf, readingKeyLine, sealedLeaf } from "./seal.js";
import type { Strings } from "./signed.js";
import { EXIT, SECRET_ENV, WitnessLogError, aboutRecovery, chooseWitness, hasState, isPrivate, loadIdentity, loadOrCreateIdentity, mayGoOn, mayLookInto, mustAgree, mustBeALog, named, readPlace, realPath, recoveryElsewhere, readStopped, startsOf, stateDirFor, takeLock, tryLock, type Lock, type WitnessOptions } from "./state.js";
import { atOnce, keptEntries } from "./store.js";
import { succeed } from "./succeed.js";
import { readPredecessor } from "./successor.js";
import { tagged } from "./tree.js";

export const WITNESS_BOOLEAN_FLAGS = ["follow", "bitcoin", "offline", "sealed", "whole", "lost-key", "overtaken", "no-limits"] as const;

export const EXIT_TABLE = `Exit codes, for every command. When several apply, the first of 10, 11, 2, 4, 6, 3, 9, 12, 5, 8, 7 counts, and the first line of the answer is about that one. Erased entries (12) are named whatever the code is:
   0  fine: every entry given is covered by a receipt and unchanged, and the witness signed for no more
   2  usage: something given that can't be used as it is, or the files named in the wrong order
   3  the witness (or with --bitcoin a block explorer) wasn't reached, or didn't say whether its signing key was replaced
   4  a file, a receipt or a key can't be used, a receipt is missing, the witness contradicts itself, a Bitcoin block doesn't fit the receipt (--bitcoin), what entry 1 says of an earlier log is false, or --before names a log that this one doesn't go on from
   5  unchanged as far as compared, but some entries have no receipt yet, nothing confirms the earlier log that entry 1 names, or an entry that the log says was erased is still there
   6  the log's reading key is missing, isn't this log's, or ends before entries that were given and that the witness signed for
   7  --offline: fine, but the witness wasn't asked
   8  fine, but a Bitcoin proof is overdue (older than 48 hours)
   9  QUIET: check --max-age, and the newest receipt is older than that
  10  CHANGED (batches: the witness's own record is broken)
  11  SHORTER: the witness signed for entries that are not here, or nothing certain shows where those given begin
  12  ERASED: the log's owner took the content of some entries out. The others are unchanged, and none that a receipt covers was left uncompared
`;

export const WITNESS_USAGE = `chirindo witness: an outside, signed receipt for every entry of any log

  chirindo witness <log> --follow            watch the log; each new entry normally gets a receipt within seconds, or within about 3 minutes when the log is busy
  chirindo witness <log>                     one receipt that covers every entry so far
  chirindo witness id <log>                  the log ID, to give to a customer, insurer or auditor on the first day [--recovery-key <file elsewhere>]
  chirindo witness record <log> <entry>      add one entry (JSON or text, - reads it from standard input), get its receipt
  chirindo witness receipt <log> <number>    the receipt for one entry, with the entry in it, as a file to hand over [--out <file>] [--sealed]
  chirindo witness check <log>...            compare a log with what the witness saw [--id <log ID>] [--receipts <file>] [--from <number>] [--through <number>] [--offline] [--bitcoin]
  chirindo witness verify <receipt.json>     check a receipt for one entry [--entry <its line, or the log>] [--bitcoin] [--offline]
  chirindo witness evidence <log>            the log's proof file with the newest Bitcoin proof [--out <file>]
  chirindo witness successor <log> <new log> end a log and go on in a new one that names it [--lost-key | --overtaken] [--recovery-key <file>]
  chirindo witness check --id <log ID> --max-age 24h   without the log: whether its receipts still come
  chirindo witness keepers <log>...          which entries two separate keepers vouch for: the witness, and TrustNotch [--trustnotch <proofs>]
  chirindo witness batches [<log>]           whether the witness's own record, which it ties to Bitcoin, is one unbroken chain [--json]
  chirindo witness mcp <log>                 the same as tools an agent can call (MCP, stdio)

A log is any file with one entry per line that is only added to. Put a time into each entry, or a number that never starts again. A database table works through an export: examples/witness-postgres.
Beside agent.log stands agent.log.witness, its proof file: receipts, Bitcoin proofs and what is needed to compare entries with them. Hand the two over together, with the log ID.
The folder .witness/ beside the log is private: it holds the log's keys. Back it up. Nobody else should get it.
Several programs may use one log at once. Rotated logs (rename, not copy and empty) carry on by themselves when the older files are named like ${FORMS("agent.log")}, or packed with gzip as well. Under another form of name the command stops and says what to do. When it isn't certain which files belong to the log, it asks, and --rotated <older file> says it, once for each, oldest first. Keep the older files: a check needs them all.
What is sent to the witness: a count, one hash, an id, a time, a public key and a signature; from the second receipt on also a few hashes that show that the log only grew; and, as with any request, your network address. Never the log. --bitcoin also asks two block explorers.
With an Evidence plan, set its key in the environment: CHIRINDO_WITNESS_ACCOUNT_KEY=ho_live_... It goes only to Headless Oracle's address, or to a witness you name.
What it can't show: an action, or a whole run, that was never logged. Compare the numbers with a second source, such as your payment provider's list or your scheduler's. Nor that an entry is true: its times and names are its writer's word.
What stands in a log can't be taken out of it, so keep personal details out from the start. When something has to go all the same: chirindo witness successor --help
Another witness: --witness <url> --witness-key <hex|jwk-file> [--witness-name <name>] [--witness-next-key sha256:<hash>], or CHIRINDO_WITNESS_URL, _KEY, _NAME and _NEXT_KEY. check, verify, keepers and batches never take a witness from a file beside the log.

${EXIT_TABLE}`;

const REMOVE = `Keep personal details out of the log from the start: examples/witness-details shows how. When something has to go all the same, end the log with successor, and delete the old files, their proof file (<log>.witness) and their private folder (.witness/<log>/). The new log goes on; the old one's entries can't be compared any more, and its receipts still show that so many entries stood there by then.`;

const RECOVERY_HELP = `  --recovery-key <file>   at the log's first use only: makes a key that can later say which log goes on from this one, also when this log's own key is stolen or lost, and writes it to this file. Not in the log's folder: best on a disk that no agent can read`;

// `chirindo witness <command> --help`. What isn't here is in WITNESS_USAGE.
const HELP: Record<string, string> = {
  "": `chirindo witness <log>
chirindo witness <log> --follow

Without --follow: one receipt that covers every entry so far, then it ends. 0 means that every whole line in every file of the log is on record. A line that isn't, in an older file for example, is named, and the code is 5.
With it: stays, and gets each new entry a receipt. A second one on the same log waits and takes over when the first ends. To keep it running after a restart: examples/keep-running.

  --rotated <file>    an older file of the log that nothing watched and that isn't on record yet; once for each, oldest first. Rotate by rename: copying and emptying (copytruncate) can lose lines, also without a word, and a check of the honest log can then read CHANGED
  --id <log ID>       go on with this ID or not at all: never start another record
  --log-name <name>   with ${SECRET_ENV}: this log's name under the secret, when it isn't the file's own. Two logs need two names
${RECOVERY_HELP}`,
  record: `chirindo witness record <log> <entry>

Adds one entry to the log, waits for its receipt and prints both as JSON. The log is made if it isn't there. The entry is JSON, kept as given, or plain text; - reads it from standard input. A time and a random value are added.
Exit 5: the entry is in the log and has no receipt yet, or other lines of the log aren't on record, and the answer names them. Don't record it again; the next receipt covers it. A later record asks for that one, or a --follow that runs beside it. If neither comes, run chirindo witness <log> a few minutes later. A log gets 40 receipts at once and then one every three minutes: in between this answer comes at once.
NOT RECORDED in an answer: the entry isn't in the log.

  --id, --log-name, --recovery-key   as for chirindo witness <log>`,
  receipt: `chirindo witness receipt <log> <number>

The receipt for one entry by its number, counted from 1: a file to hand to somebody, who checks it with: chirindo witness verify <file>
The entry itself is in it. It says nothing about the other entries but how many there are.

  --out <file>   write it there instead of printing it. An earlier receipt of this log there is replaced, and nothing else
  --sealed       leave the entry and its salt out: nobody can tell from it, or guess, what the entry says`,
  check: `chirindo witness check <log>...

Compares a log with what the witness saw. Name all of a rotated log's files, oldest first. The newer ones alone are compared by themselves, and that reads SHORTER, exit 11, because entries are missing.
The log's proof file (<log>.witness) is found beside the last file.

  --id <log ID>          the ID you were handed. Without it, the one kept beside the log
  --receipts <file>      the proof file, when it is somewhere else
  --reading-key <key>    the file that id --reading-key printed, or the reading key itself; for a log with a recovery key that needs the proof file too
  --before <older log>   a log that this one goes on from, with its proof file beside it; once for each file, a rotated log's oldest first. What is wrong with it counts in full, also when this log doesn't go on from it, which is exit 4 by itself
  --from <number>        when you have only the newer files: don't count it that entries before this one aren't given. Those that you do give are compared all the same
  --through <number>     look only at the entries up to this one, and don't count it when the witness signed for more
  --offline              don't ask the witness: go by the proof file alone. Never ends with 0: with 7 when all is fine, or 8 when with --bitcoin a proof is overdue
  --no-limits            read files of any size. Without it one that would take too long is compared up to a limit, since it may be a stranger's: three million entries, a proof file of 256 MB, a million lines or 1 MB in one line, a log that unpacks to 1 GB, an entry of 64 MB, or 5 minutes of computing
  --max-age <24h>        QUIET (exit 9) when the newest receipt is older than that: minutes (90m), hours (24h) or days (7d). With --id and no log it asks the witness for the newest receipt alone, and says how many entries that one covers and when it came: what a timer needs
  --bitcoin              also compare the Bitcoin block with two block explorers
  --json                 the answer as JSON

${EXIT_TABLE}`,
  evidence: `chirindo witness evidence <log>

Brings the log's proof file up to date, with a Bitcoin proof for the newest receipt when there is one by now, and prints what to hand over and the command that checks it. With the log and this file, the log can be checked without the witness.

  --out <file>   leave the file beside the log as it is and write a copy there. An earlier one of this log there is replaced, and nothing else`,
  verify: `chirindo witness verify <receipt.json>

Checks one entry's receipt without the log. - reads it from standard input. It asks the witness only whether its signing key has been replaced since.

  --entry <line or file>   the entry itself, a file with it, or the log
  --receipts <file>        the log's proof file, for key changes of a witness that can't be asked
  --offline                ask nobody (exit 7 when all is fine, or 8 when with --bitcoin a proof is overdue)
  --no-limits              as for check
  --bitcoin                also compare the Bitcoin block with two block explorers
  --json                   the answer as JSON`,
  successor: `chirindo witness successor <log> <new log>

Ends a log and goes on in a new one. The last entry of the old log names the new one, signed; the first entry of the new log names the old one. The new log has to be a file that is new or empty. Stop every program that writes the old log first, and let it write the new one afterwards.

  --lost-key              the old log's private folder is gone, or the recovery key that would have to sign its end
  --overtaken             the witness signed for something else than this file says (FORKED, CHANGED, SHORTER): the new log goes on from the last receipt that still fits, or when none does from the last one
  --recovery-key <file>   the old log's recovery key. It signs the end of the old log, and only that lets a check confirm the new one. The new log gets the same key. When the old log has none, the new one gets a new key in this file, which must be somewhere else

Without a recovery key a check can't tell the owner from somebody who has a copy of the old log's key, and says so. After --lost-key and --overtaken a check with --before never ends with 0, also with one: the old log's last line can't have a receipt then.
This works whatever is wrong with the old log. One that doesn't fit its receipts can't get a last entry any more: then the answer begins with NOT CLOSED, the code is 5, the old record ends with its last receipt, and no check ever confirms the new log.
From the moment you run this nothing more is written to the old log by this package. If it doesn't get through, run the same command again: it goes on where it stopped.

${REMOVE}`,
  keepers: `chirindo witness keepers <log>...

Which entries two separate keepers vouch for: the witness, and TrustNotch. Name all of a rotated log's files, oldest first.

  --trustnotch <file>         TrustNotch's proofs; those inside the log's own entries are used too
  --trustnotch-account <id>   count only receipts for this account
  --id, --receipts, --no-limits, --json    as for check`,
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
  // What came after `--`.
  passthrough?: string[];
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
      process.stdout.on("error", (e: NodeJS.ErrnoException) => void (e.code === "EPIPE" && r())); // nobody reads it any more
    }),
};

// A reader that goes away, as `| head -1` does, changes nothing in the exit code. An answer that
// can't be written for another reason, on a full disk for example, never ends with 0, and that is said.
function keepExitCode(): void {
  let lost = false;
  for (const s of [process.stdout, process.stderr]) {
    s.on("error", (e: NodeJS.ErrnoException) => {
      if (lost || ["EPIPE", "ERR_STREAM_DESTROYED"].includes(e.code ?? "")) return;
      lost = true;
      if (s === process.stdout) process.stderr.write(`The output can't be written to where it should go (${e.code ?? e.message}), and is lost. What was done counts all the same: an entry that was recorded is in the log, so don't record it again.\n`);
    });
  }
  process.once("exit", () => {
    if (lost && !process.exitCode) process.exitCode = EXIT.unreadable;
  });
}

// Flags that take no value, and those that may be given more than once.
const BOOLEAN: readonly string[] = [...WITNESS_BOOLEAN_FLAGS, "json"];
const REPEATED = ["rotated", "before"];

const ALLOWED: Record<string, readonly string[]> = {
  "": ["follow", "rotated", "id", "log-name", "recovery-key"],
  record: ["id", "log-name", "recovery-key"],
  receipt: ["out", "sealed"],
  check: ["id", "receipts", "reading-key", "before", "from", "through", "no-limits", "json", "bitcoin", "offline", "max-age"],
  evidence: ["out"],
  successor: ["lost-key", "overtaken", "recovery-key"],
  keepers: ["id", "receipts", "trustnotch", "trustnotch-account", "no-limits", "json"],
  verify: ["entry", "receipts", "no-limits", "json", "bitcoin", "offline"],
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
export function jsonText(v: unknown, indent?: number): string {
  return JSON.stringify(v, null, indent).replace(ODD, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`) + "\n";
}

export async function runWitnessCli(args: WitnessCliArgs, given: WitnessCliIo = processIo): Promise<number> {
  let about: string | null = null;
  const say = (to: (t: string) => void) => (t: string): void => {
    about ??= aboutNames(t);
    to(plain(t));
  };
  const io: WitnessCliIo = { ...given, out: say(given.out), err: say(given.err) };
  if (given === processIo) keepExitCode();
  // A program that asked for JSON gets it also when there is nothing to report but this.
  const failed = (exit: number, why: string): number => {
    const text = ["check", "verify", "keepers", "batches"].includes(args.positional[0] ?? "") ? refusal(why) : why;
    if (args.flags.get("json") === true) io.out(jsonText({ verdict: /^NOT [A-Z]+/.exec(text)?.[0], exit, text }));
    io.err(text + "\n");
    return exit;
  };
  try {
    return await run(args, io);
  } catch (e) {
    if (e instanceof WitnessLogError) return failed(e.exit, e.message);
    return failed(EXIT.usage, wentWrong(e));
  } finally {
    if (about !== null) given.err(`${about}\n`);
  }
}

// Also for a disk that takes nothing.
function wentWrong(e: unknown): string {
  const { code, path } = e as NodeJS.ErrnoException;
  const where = path === undefined ? "a file" : quoted(path);
  if (code === "ENOSPC" || code === "EDQUOT") return `NOT DONE: there is no room on the disk for ${where} (${code}). Nothing of the log is lost. Make room, and run the same again.`;
  if (code === "EROFS") return `NOT DONE: ${where} is on a disk that can only be read here (EROFS). Nothing was changed or sent.`;
  return errorText(e);
}

const NO_ERASE = "NOT DONE: this version has no command to erase an entry. What to do instead: chirindo witness successor <log> <new log>, then delete the old log's files, its proof file and its private folder; chirindo witness successor --help says what that means.";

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
  if (args.positional[0] === "erase") throw new WitnessLogError(EXIT.usage, NO_ERASE);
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
  // Whatever is given is used, or it is refused.
  if ((args.passthrough ?? []).length > 0) usage(`nothing is read after --. Put ${quoted(args.passthrough![0])} before it`);
  for (const [f, v] of args.flags) {
    if (!ALLOWED[sub]!.includes(f) && !["witness", "witness-key", "witness-name", "witness-next-key"].includes(f)) usage(`${/^[a-z-]+$/.test(f) ? `--${f}` : quoted(`--${f}`)} doesn't go with ${sub === "" ? "this" : `'${sub}'`}`);
    const all = args.multi?.get(f) ?? [];
    if (BOOLEAN.includes(f) && v !== true) usage(`--${f} takes no value`);
    if (!BOOLEAN.includes(f) && !(sub === "id" && f === "reading-key") && (v === true || v === "" || all.includes(""))) usage(`--${f} takes a value`);
    if (all.length > 1 && !REPEATED.includes(f)) usage(`--${f} was given ${all.length} times, and only one can count`);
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
  const noLimits = on("no-limits");
  // Commands that go by the witness in the log's folder: another one named for them is an error.
  const ownWitness = (log: string): void => {
    mayLookInto(stateDirFor(log));
    if (Object.values(witness).some((v) => v !== undefined) && hasState(stateDirFor(log))) mustAgree(stateDirFor(log), { witness });
  };

  const recovery = str("recovery-key");
  if (recovery !== undefined && sub !== "successor" && pos[0] !== undefined) {
    const elsewhere = recoveryElsewhere(stateDirFor(pos[0]), recovery);
    if (elsewhere !== null) io.err(`${elsewhere}\n`);
  }

  switch (sub) {
    case "record":
      if (pos.length !== 2) usage("record takes a log and one entry");
      return await record(pos[0]!, pos[1] === "-" ? io.stdin().toString("utf8").trim() : pos[1]!, witness, { name: str("log-name"), expect: str("id"), recovery: str("recovery-key") }, io);
    case "receipt":
      if (pos.length !== 2 || !/^[1-9][0-9]{0,14}$/.test(pos[1]!)) usage("receipt takes a log and an entry number");
      ownWitness(pos[0]!);
      return await receipt(pos[0]!, Number(pos[1]), str("out"), on("sealed"), io);
    case "check": {
      if (str("max-age") !== undefined && offline) usage("--max-age asks the witness, so it doesn't go with --offline");
      if (pos.length === 0 && (str("max-age") === undefined || str("id") === undefined)) usage("check takes the log, or all its files with the oldest first. Without a log: --id <log ID> --max-age 24h");
      const idle = pos.length > 0 ? undefined : [...args.flags.keys()].find((f) => !["id", "max-age", "json"].includes(f) && !f.startsWith("witness"));
      if (idle !== undefined) usage(`--${idle} goes with a log. Without one only the newest receipt's date is looked at`);
      const [from, through] = ["from", "through"].map((f) => {
        const n = str(f);
        if (n !== undefined && !/^[1-9][0-9]{0,11}$/.test(n)) usage(`--${f} takes the number of an entry`);
        return n === undefined ? undefined : Number(n);
      });
      if (from !== undefined && through !== undefined && from > through) usage("--from is after --through");
      return await check(pos, { from, through, noLimits, id: str("id"), maxAgeMs: str("max-age") === undefined ? undefined : ageOf(str("max-age")!), receipts: str("receipts"), readingKey: str("reading-key"), before: many("before"), json, bitcoin, offline }, witness, io);
    }
    case "evidence":
      if (pos.length !== 1) usage("evidence takes one log");
      ownWitness(pos[0]!);
      return await evidence(pos[0]!, str("out"), io);
    case "successor":
      if (pos.length !== 2) usage("successor takes the old log and the new one");
      if (on("lost-key") && on("overtaken")) usage("choose one of --lost-key and --overtaken");
      return await succeed({ old: pos[0]!, next: pos[1]!, how: on("lost-key") ? "key_lost" : on("overtaken") ? "overtaken" : "closed", witness, recovery: str("recovery-key"), say: (t) => io.out(t + "\n"), notice: (t) => io.err(t + "\n") });
    case "keepers": {
      if (pos.length === 0) usage("keepers takes the log, or all its files with the oldest first");
      const { witness: seen, text, ...facts } = await checkKeepers({ paths: pos, id: str("id"), receipts: str("receipts"), witness, proofs: str("trustnotch"), account: str("trustnotch-account"), noLimits, onWait: waiting(io) });
      io.out(json ? jsonText({ ...facts, witness_verdict: seen.verdict, text }) : text + "\n");
      return facts.exit;
    }
    case "verify":
      if (pos.length !== 1) usage("verify takes one receipt file");
      return await within(!noLimits, () => verify(pos[0]!, { entry: str("entry"), receipts: str("receipts"), noLimits, json, bitcoin, offline }, witness, io));
    case "batches":
      if (pos.length > 1) usage("batches takes one log, or none");
      return await batches(pos[0], json, witness, io);
    case "id": {
      const key = args.flags.get("reading-key");
      const log = pos.length === 0 && typeof key === "string" ? key : pos[0]; // id --reading-key <log>
      if (log === undefined || pos.length > 1) usage("id takes one log");
      if (pos.length > 0 && typeof key === "string") usage("--reading-key takes no value with id");
      if (on("whole") && key === undefined) usage("--whole goes with --reading-key");
      return await printId(log!, key === undefined ? undefined : on("whole") ? "whole" : "covered", { name: str("log-name"), recovery: str("recovery-key") }, witness, io);
    }
    case "mcp":
      if (pos.length > 1) usage("mcp takes one log");
      if (pos.length === 0 && args.flags.size > 0) usage(`--${[...args.flags.keys()][0]} goes with a log, and none is named`);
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

// An ID may begin with a dash.
const idFlag = (logId: string): string => (logId.startsWith("-") ? `--id=${logId}` : `--id ${logId}`);

async function idText(log: LogWriter, shown: string, first: boolean): Promise<string> {
  const name = basename(shown);
  const files = [...(first ? await olderFiles(shown) : []).map((f) => basename(f)), name];
  return (
    `Log ID: ${log.logId}\n` +
    (first
      ? `Give this ID to whoever may need to check the log (customer, insurer, auditor) today.\n` +
        `Keep ${quoted(`${name}.witness`)} with the log, and hand both over together. Whoever has them checks with:\n  npx -y @headlessoracle/chirindo witness check ${files.map(inCommand).join(" ")} ${idFlag(log.logId)}${flagsFor(log.witness)}\n` +
        `Back up the folder ${quoted(relative(process.cwd(), log.dir) || log.dir)}: it holds the log's keys. Without it this record ends.\n`
      : "")
  );
}

// Once a day, reading the witness's whole list for a log with many receipts.
const LIST_MS = 600_000;

async function once(path: string, older: readonly string[], witness: WitnessOptions, naming: Naming, io: WitnessCliIo): Promise<number> {
  needKey(stateDirFor(path), witness);
  const lock = await takeLock(stateDirFor(path), 1_000).catch((e: Error) => e);
  if (lock instanceof WitnessLogError) {
    if (hasState(stateDirFor(path))) mustAgree(stateDirFor(path), { witness, ...naming });
    if (older.length > 0) throw new WitnessLogError(EXIT.usage, "NOT DONE: another process gets this log's receipts (witness --follow, or a service that uses this package), so --rotated can't be used. Stop that one, run this again, and start it again.");
    return beside(path, lock, io);
  }
  if (lock instanceof Error) throw lock;
  const log = await LogWriter.open({ path, older, witness, ...naming, lock, daily: true, onNotice: (t) => io.err(t + "\n") });
  const pump = new Pump(log);
  try {
    for (const t of log.news) io.err(t + "\n");
    if (log.tree.size === 0) {
      const left = leftOver(path);
      io.out(`${left.length === 0 ? "NOTHING TO WITNESS YET: there are no finished entries (an entry ends with a newline)" : "NOTHING WITNESSED YET"}.\n${await idText(log, path, true)}`);
      return notAll(path, io);
    }
    const { covered: before, first } = log;
    if (!(await pump.close(ONCE_MS))) {
      if (pump.fatal !== undefined) throw pump.fatal;
      const { why } = pump;
      const later = why.error === "pacing" || why.limit !== undefined || why.error === "quota_exceeded";
      throw new WitnessLogError(later ? EXIT.waiting : EXIT.unreachable, `NO RECEIPT: ${sentence(explain(why, log.witness.url))} The log is untouched. It is safe to run this again; one receipt then covers everything.`);
    }
    const last = log.receipts.reduce<WitnessReceipt | undefined>((a, b) => (a !== undefined && countOf(b) < countOf(a) ? a : b), undefined);
    if (last !== undefined) io.out(
      (before === log.covered ? `ALREADY WITNESSED: ${all(log.covered)}, seen ${last["received_at"]}.\n` : `WITNESSED: ${entriesText(log.covered)}, seen ${last["received_at"]}.\n`) +
        (await idText(log, path, first)) +
        (log.unfinished ? "The last line has no newline yet, so it isn't covered.\n" : "") +
        `Entries added after this need a new receipt: run this again, or leave it running with --follow.\n`,
    );
    await new ProofKeeper(log.dir, log.witness, log.kept, () => log.holdsLock(), (t) => io.err(t + "\n")).step(Date.now(), 5_000).catch(() => {});
    await log.lookThroughAll(AbortSignal.timeout(LIST_MS));
    return notAll(path, io);
  } finally {
    log.close();
  }
}

// Says what in the log's files isn't on record, but for what was `said`. The exit code is 0 only when that is nothing.
function notAll(path: string, io: WitnessCliIo, said?: ReadonlySet<string>): number {
  const left = leftOver(path);
  for (const t of left) if (said?.has(t) !== true) io.err(`${t}\n`);
  return left.length === 0 ? EXIT.ok : EXIT.waiting;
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
  return notAll(path, io);
}

// The log's ID, made when there is none; or what is needed to compare its entries.
async function printId(path: string, key: "covered" | "whole" | undefined, { name, recovery }: Naming, witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  mustBeALog(path);
  const dir = stateDirFor(path);
  mayLookInto(dir);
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
  mustAgree(dir, { witness, name, recovery });
  const id = loadIdentity(dir);
  if (key === undefined) {
    io.out(`${id.logId}\n`);
    return EXIT.ok;
  }
  mayGoOn(dir);
  // The proof file goes around: what isn't signed in it, or is for more than the log has, says nothing.
  const known = witnessOf(path);
  const covered = Math.min(keptEntries(dir), lastReceipts(dir, Infinity).reduce((n, r) => (receiptFault(r, id, known) === null ? Math.max(n, countOf(r)) : n), 0));
  if (key === "covered" && covered === 0) throw new WitnessLogError(EXIT.waiting, `This log has no receipt yet, so there is nothing to compare. Run: chirindo witness ${inCommand(path)}`);
  io.out(jsonText(id.header) + jsonText(readingKeyLine(id.header, id.salts, 1, key === "whole" ? 2 ** 40 : covered, id.privateKey)));
  io.err(key === "whole" ? "This is the reading key itself. Whoever has it can test guesses at every entry of this log, those still to come included.\n" : `For entries 1 to ${covered}, and no others. The same is in ${quoted(basename(proofFileFor(path)))} already.\n`);
  return EXIT.ok;
}

const TAKE_OVER_MS = 1_000;

function attempt<T>(f: () => T): T | Error {
  try {
    return f();
  } catch (e) {
    return e as Error;
  }
}

async function follow(path: string, older: readonly string[], witness: WitnessOptions, naming: Naming, io: WitnessCliIo): Promise<number> {
  needKey(stateDirFor(path), witness);
  if (!existsSync(path) && !hasState(stateDirFor(path))) {
    makeLog(path);
    io.err(`${quoted(path)} wasn't there, so it was made. Is that the right name?\n`);
  }
  let stop = false;
  const stopped = io.stopped().then(() => void (stop = true));
  // One process at a time gets a log's receipts. A second one waits its turn, so that a
  // log can have a spare, and a restart may overlap.
  let missing = false;
  let trouble = ""; // what passing trouble, a full disk for example, was told last
  let ran = false;
  const named = [...older]; // until they are taken in
  for (let looks = 0; ; looks++) {
    // Between two files of a rotation the program that writes the log makes the next one:
    // made here, it could belong to the wrong user.
    const there = existsSync(path);
    if (!there && !missing) io.err(`${quoted(path)} isn't there at the moment. Waiting for it.\n`);
    missing = !there;
    // A full disk can show here too: then it waits, like one that it meets later.
    const lock = attempt(() => (there ? tryLock(stateDirFor(path)) : null));
    if (there && lock === null && looks === 0 && hasState(stateDirFor(path))) mustAgree(stateDirFor(path), { witness, ...naming });
    if (there && lock === null && named.length > 0) throw new WitnessLogError(EXIT.usage, "NOT DONE: another process gets this log's receipts, so --rotated can't be used. Stop that one first.");
    if (lock !== null) {
      try {
        if (lock instanceof Error) throw lock;
        return await watch(path, named, witness, naming, lock, () => stop, io);
      } catch (e) {
        ran ||= e instanceof Reopen;
        if (existsSync(path) && !(e instanceof NotNow) && (e instanceof WitnessLogError || !ran)) throw e;
        const { message } = e as Error;
        if (!(e instanceof TakenOver) && message !== trouble) io.err(`waiting: ${sentence((trouble = message))} Entries get no receipts until that is over.\n`);
        looks = 0;
      }
    }
    if (there && looks === 2) io.out("Another process gets this log's receipts. This one waits, and takes over when that one ends. Stop with Ctrl+C.\n");
    await Promise.race([stopped, new Promise((r) => setTimeout(r, TAKE_OVER_MS))]);
    if (stop) return EXIT.ok;
  }
}

async function watch(path: string, older: string[], witness: WitnessOptions, naming: Naming, lock: Lock, stop: () => boolean, io: WitnessCliIo): Promise<number> {
  const log = await LogWriter.open({ path, older, witness, ...naming, lock, daily: true, onNotice: (t) => io.out(t + "\n") });
  older.length = 0;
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
    for (const t of [...log.news, ...leftOver(path)]) io.err(t + "\n");
    io.out((await idText(log, path, log.first)) + `Watching ${quoted(path)}. Every new entry gets a receipt. Stop with Ctrl+C.\n`);
    while (!stop() && pump.fatal === undefined) {
      log.readNew();
      if (log.tree.size > log.covered) pump.kick();
      proofs.tick();
      await new Promise((r) => setTimeout(r, POLL_MS));
    }
    if (pump.fatal !== undefined) throw pump.fatal;
    log.readNew();
    if (!(await pump.close())) io.err(`Stopped. ${log.tree.size - log.covered} entries have no receipt yet; the next run covers them.\n`);
    return log.tree.size === log.covered ? notAll(path, io) : EXIT.waiting;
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
  if (text.trim() === "") throw new WitnessLogError(EXIT.usage, "NOT RECORDED: the entry is empty.");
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
  const before = (e: unknown): never => {
    throw new WitnessLogError(e instanceof WitnessLogError ? e.exit : EXIT.usage, `${wentWrong(e)}\n${NOT_RECORDED}`);
  };
  const said = new Set<string>();
  const log = await openWitnessedLog(path, { witness, ...(naming.name === undefined ? {} : { name: naming.name }), ...(naming.expect === undefined ? {} : { id: naming.expect }), ...(naming.recovery === undefined ? {} : { recoveryKey: naming.recovery }), onNotice: (t) => (said.add(t), io.err(t + "\n")) }).catch(before);
  try {
    if (isNew) io.err(`Log ID: ${log.logId}\nGive this ID to whoever may need to check the log later, today. Keep ${quoted(`${basename(path)}.witness`)} with the log: they need both.\n`);
    const r = await log.recordLine(line);
    io.out(jsonText(r));
    if (r.receipt !== null) return notAll(path, io, said);
    io.err(`${r.entry === null ? "The entry" : `Entry ${r.entry}`} is in the log and has no receipt yet: ${sentence(r.why ?? "")} ${/next receipt/.test(r.why ?? "") ? "" : "The next receipt covers it. "}Don't record it again.\n`);
    return EXIT.waiting;
  } finally {
    await log.close();
  }
}

// Writes `text` to `out`, over an earlier file of the same kind and log and over nothing else.
function writeOut(out: string, text: string, logId: string, log: string): void {
  const refuse = (what: string): never => {
    throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(out)} ${what}. Choose another name.`);
  };
  const real = realPath(out);
  if (real === realPath(log)) refuse("is the log itself");
  if (real === realPath(proofFileFor(log))) refuse("is the log's proof file");
  if (isPrivate(out)) refuse("is in the private folder of a log");
  if (rotatedFiles(log).some((f) => real === realPath(f.path))) refuse("is an older file of the log, going by its name");
  if (existsSync(out)) {
    let same = false;
    try {
      const old = readFileSync(out, "utf8");
      const isProofs = (t: string): boolean => t.startsWith('{"type":"witness.log/1"');
      same = old === "" || (isProofs(old) === isProofs(text) && (isProofs(old) ? proofFileLogId(out) === logId : isReceipt(JSON.parse(old), logId)));
    } catch {
      /* something else */
    }
    if (!same) refuse("exists already and holds something else");
  }
  named(out, () => writeFileSync(out, text));
}
const isReceipt = (v: { type?: unknown; log_id?: unknown } | null, logId: string): boolean => v?.type === "witness.action/1" && v.log_id === logId;

// Reads only what is kept beside the log, so it works while --follow is running.
async function receipt(path: string, entry: number, out: string | undefined, sealed: boolean, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  mayGoOn(dir);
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
    writeOut(out, text, doc.log_id, path);
    io.out(`Receipt for entry ${entry} written to ${quoted(out)}. Check it with: chirindo witness verify ${inCommand(out)}${flagsFor(witness)}\n`);
  }
  if (sealed) io.err("Sealed: the entry isn't in it, and nobody can tell from it what the entry says.\n");
  else if (doc.entry_text === undefined) io.err("The entry itself isn't in it: none of the log's files here has it as one line of text. Hand over its line too: verify takes it with --entry.\n");
  if (a.kind === "none") io.err(`No Bitcoin proof in it: ${a.why}.\n`);
  else if (a.kind === "not_yet" || a.check.claims.length === 0) io.err("No Bitcoin block in it yet. Make it again tomorrow for one that has it.\n");
  return EXIT.ok;
}

// The witness that a log's own folder names, with the key changes on record.
function witnessOf(path: string): KnownWitness {
  return new KnownWitness(loadIdentity(stateDirFor(path)).witness, evidenceBeside(path)?.handovers);
}

const PROOF = "witness.anchor-proof/1";

// The proof file as it stands, with a Bitcoin proof for the newest receipt if there is one.
async function evidence(path: string, copy: string | undefined, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  const out = copy ?? proofFileFor(path);
  if (!hasState(dir) && !existsSync(proofFileFor(path))) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
  if (!existsSync(path)) throw new WitnessLogError(EXIT.usage, awayText(path));
  mayGoOn(dir);
  const { logId } = loadIdentity(dir);
  const witness = witnessOf(path);
  const ev = evidenceBeside(path);
  const [kid, sessionId] = logId.split("/") as [string, string];
  const receipts = (ev?.receipts ?? []).filter((r) => receiptFault(r, { kid, sessionId }, witness) === null);
  if (ev === null || receipts.length === 0) throw new WitnessLogError(EXIT.waiting, `This log has no receipt yet. Run: chirindo witness ${inCommand(path)}`);
  const last = receipts.reduce((a, b) => (countOf(b) > countOf(a) ? b : a));
  const a = await fetchAnchor(witness, last);
  const itself = realPath(out) === realPath(proofFileFor(path));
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
  if (ev.keysThrough < countOf(last)) throw new WitnessLogError(EXIT.unreadable, `${quoted(proofFileFor(path))} lacks reading keys for some of the entries it has receipts for. Move it away and run chirindo witness ${inCommand(path)}: it is then made again.`);
  if (!itself) writeOut(out, text, logId, path);
  const { parts, missing: gone, others } = await olderParts(path);
  const files = [...parts.map((p) => p.path), path];
  const place = readPlace(dir, loadIdentity(dir));
  const starts = startsOf(place);
  const known = (starts[0] ?? place.start) === 0; // where every older file begins
  const count = new Counted();
  const large = [proofFileLimit(itself ? proofFileFor(path) : out, count), tooMuchFor(countOf(last))];
  let begins: Buffer | undefined;
  for (const f of files) large.push(await readLog(f, false, true, count).then((l) => ((begins = f === files[0] ? l.first : begins), null), (e: unknown) => (e instanceof TooMuch ? e : null)));
  io.err(
    parts.filter((p) => p.late).map((p) => `${lateText(quoted(p.path), path)}\n`).join("") +
      (a.kind === "none" && !has ? `No Bitcoin proof for the newest receipt now: ${a.why}.\n` : "") +
      `${receipts.length} receipt(s) for entries 1 to ${countOf(last)}. Bitcoin proofs cover ${through === 0 ? `none of them yet${itself ? ": run this again tomorrow" : ": make this file again tomorrow"}` : through < countOf(last) ? `entries 1 to ${through} so far` : "all of them"}.\n` +
      `Hand over together: ${[...files, itself ? `${path}.witness` : out].map(inCommand).join(", ")}, and the log ID.${!known ? " Older files of the log are missing in this list: name them first." : gone > 0 ? ` ${gone} older file(s) of the log weren't found here: name them too, oldest first.` : ""}${mayBelong(others)}\n` +
      `Whoever has them checks with: chirindo witness check ${files.map(inCommand).join(" ")} ${idFlag(logId)}${itself ? "" : ` --receipts ${inCommand(out)}`} --bitcoin${flagsFor(witness)}\nWithout the witness: add --offline (exit 7: no fault found; exit 8: none either, but no Bitcoin proof yet after 48 hours).\n` +
      (begins === undefined || !known || readPredecessor(begins) === null ? "" : "This log goes on from another one: name that one's files too, each with --before, oldest first. Without them a check ends with 5 at best.\n") +
      large.map((l) => (l === null ? "" : `${l.what}. A check stops there unless whoever checks adds --no-limits: tell them so.\n`)).join(""),
  );
  return EXIT.ok;
}

const waiting = (io: WitnessCliIo) => (ms: number, got: number | null): void =>
  io.err(`The witness asks to wait ${Math.ceil(ms / 1000)} s before it ${got === null ? "says whether its key was replaced. Going" : `lists more of this log's receipts. ${got} read so far; going`} on by itself.\n`);

interface CheckFlags {
  from: number | undefined;
  through: number | undefined;
  noLimits: boolean;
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
  const { text: _t, anchor, anchorFor, id, witness, used: _u, lastFit: _l, closing, ...facts } = r;
  return {
    ...facts,
    log_id: `${id.kid}/${id.sessionId}`,
    witness: witness.name,
    witness_key: witness.key,
    ...(closing === undefined ? {} : { closed: { entry: closing.entry, successor: closing.successor, entries_after: closing.after } }),
    ...(anchor?.kind === "proof" ? { bitcoin_blocks: anchor.check.claims, bitcoin_through: anchorFor?.entries } : {}),
  };
}

// Files beside a log that have the names of older ones, and of which nothing here says that they are.
const mayBelong = (others: readonly string[]): string => (others.length === 0 ? "" : ` By ${others.length === 1 ? "its name" : "their names"} ${others.slice(0, 5).map((f) => quoted(basename(f))).join(", ")}${others.length > 5 ? ` and ${others.length - 5} more` : ""} may belong to it, too: if so, name ${others.length === 1 ? "it" : "them"} as well, all of them oldest first.`);

// How much may be computed for a hint: the private folder can be a stranger's too.
const HINT_MS = 20_000;

async function check(paths: string[], o: CheckFlags, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const { json, ...q } = o;
  const read = new Counted(); // one limit for the answer and the hint after it
  const r = paths.length === 0 ? await checkSilence({ id: o.id!, maxAgeMs: o.maxAgeMs!, witness: w, onWait: waiting(io) }) : await checkFiles({ ...q, paths, read, witness: w, onWait: waiting(io) });
  if (json) io.out(jsonText({ ...checkFacts(r), text: r.text }));
  else io.out(r.text + "\n" + ((r.verdict === "UNCHANGED" || r.verdict === "ERASED") && o.id === undefined ? "Checked under the ID kept beside the log. If you were given an ID earlier, check with --id.\n" : ""));
  if (r.exit === EXIT.ok || o.id !== undefined || o.from !== undefined || paths.length !== 1) return r.exit;
  try {
    const { parts, missing, others } = await within(true, () => olderParts(paths[0]!, { limits: !o.noLimits, all: read }), HINT_MS);
    const all = [...parts.map((p) => p.path), paths[0]!].map(inCommand).join(" ");
    const what = others.length > 0 ? "Those that its own folder knows" : missing > 0 ? "What is here of it" : "All of it";
    if (parts.length > 0) io.err(`This log was rotated, and its older files belong to it. ${what}: chirindo witness check ${all}${flagsFor(r.witness)}\n${mayBelong(others).trimStart()}${others.length > 0 ? "\n" : ""}`);
  } catch {
    /* only a hint, and the answer is out */
  }
  return r.exit;
}

// The witness's own record. With a log, also whether it holds every statement that came
// with that log's proofs.
async function batches(path: string | undefined, json: boolean, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const dir = path === undefined ? undefined : stateDirFor(path);
  if (dir !== undefined) mayLookInto(dir);
  if (dir !== undefined && !hasState(dir)) throw new WitnessLogError(EXIT.usage, "This log has no witness yet, so nothing is kept beside it. Without a log: chirindo witness batches");
  // What can't be used of what was kept is said, and the rest is looked for all the same.
  const found: Finding[] = [];
  const bad = (e: unknown): void => void (found.length > 0 || found.push(refused(e)));
  const ev = path === undefined ? null : evidenceBeside(path, false, bad);
  const witness = witnessNamed(w, dir === undefined ? undefined : loadIdentity(dir).witness);
  void witness.history; // says so when there is no key to check with
  await witness.ask(undefined, undefined, (ms) => waiting(io)(ms, null));
  const conflict = witness.learnGiven(ev?.handovers ?? []);
  if (conflict !== null) bad(conflict);
  const kept: Strings[] = dir === undefined || ev === null ? [] : [...keptStatements(dir), ...ev.statements, ...usableProofs(ev.proofs, ev.receipts, witness).good.map((g) => g.statement)];
  const known = kept.filter((s) => {
    try {
      checkStatement(s, witness);
      return true;
    } catch (e) {
      bad(new WitnessLogError(EXIT.unreadable, `NOT CHECKED: a statement kept beside the log can't be used: ${(e as Error).message}.`));
      return false;
    }
  });
  const r = await checkBatches(witness, { known, onWait: (ms, at) => io.err(`The witness asks to wait ${Math.round(ms / 1000)} s. Checked up to batch ${at} so far.\n`) });
  const { twoHistories, ...facts } = r;
  const { exit, verdict, text } = found.length === 0 ? r : conclude([{ exit: r.exit, verdict: r.verdict, first: r.text }, ...found]);
  if (json) io.out(jsonText({ ...facts, exit, verdict, witness: witness.name, witness_key: witness.key, ...(twoHistories === undefined ? {} : { two_histories: twoHistories }), text }));
  else {
    io.out(text + "\n");
    if (known.length > 0 && exit === EXIT.ok) io.out("Every statement kept beside this log is in it.\n");
    if (twoHistories !== undefined) io.out(twoHistories.map((s) => jsonText(s)).join(""));
  }
  return exit;
}

// The entry's bytes: given as text, from a file that holds just it, or found in the
// log by what the receipt says of it (entry numbers run on across a log's files). Null when
// the log says that its owner erased that entry.
async function entryFrom(given: string, doc: { entry?: unknown; leaf_hash?: unknown; salt?: unknown; log_id?: unknown } | null, limits: boolean, read: Counted): Promise<Buffer | null> {
  if (!existsSync(given)) {
    if (/^\s*[{["]/.test(given)) return Buffer.from(given, "utf8");
    throw new WitnessLogError(EXIT.usage, `NOT CHECKED: there is no file ${quoted(given)}. --entry takes the entry's own line, a file with it, or the log.`);
  }
  const { hashes, first } = await readLog(given, true, limits, read);
  if (hashes.length === 1) return first!;
  const logId = typeof doc?.log_id === "string" ? doc.log_id : "";
  const n = typeof doc?.entry === "number" ? doc.entry : 0;
  // What stands there is an erased entry only when it is the filler, and a later entry names it.
  const gone = hashes.erasedAt(n - 1, 1, logId);
  if (gone !== undefined && tagged(gone.leaf) === doc?.leaf_hash) return null;
  const salt = typeof doc?.salt === "string" && /^[0-9a-f]{64}$/.test(doc.salt) ? Buffer.from(doc.salt, "hex") : undefined;
  if (salt !== undefined) for (let i = 0; i < hashes.length; pause(), i++) if (tagged(sealedLeaf(salt, hashes.at(i))) === doc?.leaf_hash) return entryAt(given, i, limits);
  if (salt === undefined) throw new WitnessLogError(EXIT.waiting, `NOT COMPARED: the receipt is sealed, so it can't be told which of the ${hashes.length} entries in ${quoted(given)} it is for. Ask for one that isn't, or check the whole log: chirindo witness check.`);
  throw new WitnessLogError(EXIT.unreadable, `NOT FOUND: none of the ${hashes.length} entries in ${quoted(given)} is the one this receipt is for. It was changed or removed there, or it is in another of the log's files.${hashes.notices(1, logId).some((e) => e.entry === n) ? ` The log says that entry ${n} was erased: whether it was shows when the whole log is checked, with chirindo witness check.` : ""}`);
}

// The bytes of an entry of a file by its place from 0.
async function entryAt(path: string, i: number, limits: boolean): Promise<Buffer> {
  const s = new EntrySplitter();
  let left = i;
  for await (const c of piecesOf(path, limits)) {
    const some = s.push(c);
    if (left < some.length) return Buffer.from(some[left]!);
    left -= some.length;
  }
  return s.end()[left]!;
}

// Parsing it takes many times its size in memory.
const MAX_RECEIPT = 8 << 20;

async function verify(path: string, o: { entry: string | undefined; receipts: string | undefined; noLimits: boolean; json: boolean; bitcoin: boolean; offline: boolean }, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const text = path === "-" ? io.stdin().toString("utf8") : readOrdinary(path, !o.noLimits, MAX_RECEIPT).toString("utf8");
  let doc: unknown;
  try {
    doc = strictJsonParse(text);
  } catch {
    throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${quoted(path)} is not JSON, or names a member twice.`);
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
  const found: Finding[] = [];
  const read = new Counted();
  const inLog = o.entry === undefined ? undefined : await entryFrom(o.entry, doc as { leaf_hash?: unknown } | null, !o.noLimits, read).catch((e: unknown) => void found.push(refused(e)));
  if (inLog) entry = inLog;
  const witness = witnessNamed(w);
  const says = (doc as { witness_receipt?: Record<string, unknown> } | null)?.witness_receipt?.["witness"];
  if (typeof says === "string" && says !== witness.name) {
    throw new WitnessLogError(EXIT.usage, `NOT CHECKED: this receipt names the witness ${quoted(says)}. If you know that witness and its key, add --witness <url> --witness-key <key> --witness-name <name>.`);
  }
  void witness.history;
  if (!o.offline) await witness.ask(undefined, undefined, (ms) => waiting(io)(ms, null));
  if (o.receipts !== undefined) {
    const bad: unknown[] = [];
    const ev = readEvidence(o.receipts, true, !o.noLimits, (e) => void bad.push(e), read);
    const of = (doc as { log_id?: unknown } | null)?.log_id;
    if (ev.header === undefined || logIdOf(ev.header) !== of) bad.push(new WitnessLogError(EXIT.usage, `NOT CHECKED: ${quoted(o.receipts)} ${ev.header === undefined ? "is no log's proof file" : "is the proof file of another log than this receipt's"}. Leave out --receipts, or give the one of ${quoted(of)}.`));
    else {
      const conflict = witness.learnGiven(ev.handovers);
      if (conflict !== null) bad.push(conflict);
    }
    if (bad.length > 0) found.push(refused(bad.at(-1)));
  }
  // After a theft of the witness's key, the batches up to its last genuine one decide.
  const stolen = witness.history.eras.find((e) => e.end?.reason === "key_stolen")?.end;
  const batch = (doc as { anchor?: { batch?: Strings } } | null)?.anchor?.batch;
  const batches = stolen !== undefined && batch !== undefined && !o.offline ? await batchesAfter(witness, batch, stolen.lastBatch) : [];
  const say = (facts: object, notes: readonly string[] = []): number => {
    const { exit, verdict, text: all } = conclude(found, notes);
    io.out(o.json ? jsonText({ verdict, exit, ...facts, text: all }) : `${all}\n`);
    return exit;
  };
  let r;
  try {
    r = checkActionReceipt(doc, witness, entry, batches);
  } catch (e) {
    if (found.length === 0) return unusable(e);
    found.push({ exit: EXIT.unreadable, verdict: "NOT VALID", first: `NOT VALID: ${(e as Error).message}.` });
    return say({});
  }
  // The entry given couldn't be looked at, and this isn't about any other.
  if (inLog === undefined && o.entry !== undefined) return say({});
  const verdict = r.entryChecked ? "VALID" : "SEALED";
  const first = r.entryChecked
    ? `VALID: this entry was number ${r.entry} in log ${r.logId}. The witness signed for it on ${r.receivedAt}.`
    : `SEALED: the entry could not be compared, so this says neither that it is right nor that it is wrong. The receipt itself is signed by the witness: some entry was number ${r.entry} in log ${r.logId} by ${r.receivedAt}. ${(doc as { salt?: unknown }).salt === undefined ? `This receipt holds no salt, and without it ${inLog === null ? "nothing can be compared" : "an entry can't be compared: ask for a receipt that holds the entry"}.` : "To check the entry, add --entry <its line, or the log>."}`;
  let tail = "";
  const exits: number[] = [];
  const notes = r.entryChecked ? [`The entry, in its writer's words: ${quoted(r.entry_text)}`, "Compare the log ID with the one you were given: anybody can start a log."] : [];
  if (inLog === null) notes.push(`The log's owner has erased this entry in the log since${r.entryChecked ? ". This receipt still shows what it said" : ""}.`);
  if (o.bitcoin) {
    const btc = await compareWithBitcoin(r.anchor, r.receivedAt, r.receivedAt);
    if (btc.exit === EXIT.unreadable || btc.exit === EXIT.unreachable) found.push({ exit: btc.exit, verdict: "NOT CHECKED", first: `NOT CHECKED: ${btc.text}` });
    else notes.push(btc.text);
    if (btc.exit === EXIT.overdue) {
      exits.push(btc.exit);
      tail += " Its Bitcoin proof is OVERDUE.";
    }
  } else if (r.anchor !== undefined && r.anchor.claims.length > 0) {
    notes.push(`It also claims Bitcoin block ${r.anchor.claims[0]!.height}, merkle root ${r.anchor.claims[0]!.merkleRoot}. Add --bitcoin to compare, or look the block up yourself.`);
  } else notes.push("It holds no Bitcoin block yet, so it rests on the witness's signature.");
  notes.push(
    r.extends === undefined
      ? "One receipt can't show that no other version of this log was signed. To rule that out, check the whole log: chirindo witness check <log> --id <log ID>."
      : `${r.extends === 0 ? "It is the first receipt the witness signed for this log, and each later one must extend it" : `Before signing, the witness checked that these ${r.count} entries extend the ${r.extends} it had signed for before`}: one history, for whoever trusts the witness. A second version signed against that rule would show when the whole log is checked: chirindo witness check <log> --id <log ID>.`,
  );
  if (r.extends === 0 && r.count > 1) notes.push(`The first ${r.count} entries were first seen then; earlier changes wouldn't show.`);
  for (const h of witness.history.applied) notes.push(`The witness changed its signing key from ${h["from_key_id"]} to ${h["to_key_id"]} on ${h["effective_at"]} (${h["reason"]!.replace("_", " ")}); this receipt still counts.`);
  if (o.offline) {
    exits.push(EXIT.offline);
    tail += " The witness was NOT asked.";
    notes.push("Not asked whether the witness's signing key has been replaced since.");
  } else if (!witness.asked) found.push({ exit: EXIT.unreachable, verdict: "NOT CHECKED", first: `NOT CHECKED: ${keyUnknown(witness)}. To check without it: --offline.` });
  for (const exit of [...exits, r.entryChecked ? EXIT.ok : EXIT.waiting]) found.push({ exit, verdict, first: first + tail });
  const { anchor, entry_text, ...facts } = r;
  return say({ ...facts, ...(entry_text === undefined ? {} : { entry_text }), ...(anchor === undefined ? {} : { bitcoin_blocks: anchor.claims }) }, notes);
}
