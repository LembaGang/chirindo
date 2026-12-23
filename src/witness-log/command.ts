// `chirindo witness`: an outside receipt for every entry of any log.
// src/cli.ts dispatches here; the tests call runWitnessCli in the same process.

import { closeSync, existsSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { gunzipSync } from "node:zlib";
import { findDuplicateMember, strictJsonParse } from "../vendor/recorder/index.js";
import { GATE_VERSION } from "../version.js";
import { batchWarning, checkBatches, keptStatements } from "./batches.js";
import { checkFiles, unusable } from "./check.js";
import { ProofKeeper, readKeptProofs, usableProofs } from "./proofs.js";
import { checkKeepers } from "./keepers.js";
import { EntrySplitter } from "./files.js";
import { LogWriter, POLL_MS, Pump, TakenOver, entryLine, explain, openWitnessedLog, receiptFromDisk } from "./log.js";
import { runWitnessMcp } from "./mcp.js";
import type { WitnessReceipt } from "../witness.js";
import { checkActionReceipt, checkStatement, countOf, fetchAnchor, readBlocks, receiptFault, type AnchorCheck } from "./receipt.js";
import { EXIT, HO_WITNESS, WitnessLogError, chooseWitness, findIdentity, hasState, loadIdentity, lastReceipts, readPlace, readReceipts, readStopped, stateDirFor, takeLock, tryLock, type Lock, type WitnessChoice, type WitnessOptions } from "./state.js";
import { keptEntries } from "./store.js";
import { contentHash, leafAt, tagged } from "./tree.js";

export const WITNESS_BOOLEAN_FLAGS = ["follow", "bitcoin", "offline"] as const;

export const WITNESS_USAGE = `chirindo witness: an outside, signed receipt for every entry of any log

  chirindo witness <log> --follow            watch the log; each new entry gets a receipt within seconds, or within about 3 minutes when the log is busy
  chirindo witness <log>                     one receipt that covers every entry so far
  chirindo witness record <log> <entry>      add one entry (JSON or text, - reads it from standard input), get its receipt
  chirindo witness receipt <log> <number>    the receipt for one entry, as a file to hand over [--out <file>]
  chirindo witness check <log>...            compare a log with what the witness saw [--id <log ID>] [--receipts <file>] [--offline]
  chirindo witness evidence <log>            the receipts and Bitcoin proofs in one file, to check the log without the witness [--out <file>]
  chirindo witness verify <receipt.json>     check a receipt for one entry [--entry <its line, or the log>] [--bitcoin]
  chirindo witness keepers <log>...          which entries two separate keepers vouch for: the witness, and TrustNotch [--trustnotch <proofs>]
  chirindo witness batches [<log>]           whether the witness's own record, which it ties to Bitcoin, is one unbroken chain [--json]
  chirindo witness id <log>                  print the log ID to give to a customer, insurer or auditor
  chirindo witness mcp <log>                 the same as tools an agent can call (MCP, stdio)

A log is any file with one entry per line that is only added to. A database table works through an export: examples/witness-postgres.
Several programs may use one log at once. Rotated logs (rename, not copy and empty) carry on by themselves, or with --rotated <older file>, once for each, oldest first. When it isn't certain which files belong to the log, it asks. Give check every file, oldest first.
What is sent to the witness: a count, one hash, an id, a time, a public key and a signature. Never the log. --bitcoin also asks two block explorers.
Another witness: --witness <url> --witness-key <hex|jwk-file> [--witness-name <name>]
Exit: 0 fine, 5 in the log but no receipt yet, 10 CHANGED (batches: not one chain), 11 SHORTER; 2 usage, 3 witness not reached, 4 unusable file or receipt.
7 is check --offline that found no fault: the witness wasn't asked, so a receipt that was left out of the file would not show.
`;

// `chirindo witness <command> --help`. What isn't here is in WITNESS_USAGE.
const HELP: Record<string, string> = {
  "": `chirindo witness <log>
chirindo witness <log> --follow

Without --follow: one receipt that covers every entry so far, then it ends.
With it: stays, and gets each new entry a receipt. A second one on the same log waits and takes over when the first ends. To keep it running after a restart: examples/keep-running.

  --rotated <file>   an older file of the log that nothing watched; once for each, oldest first`,
  record: `chirindo witness record <log> <entry>

Adds one entry to the log, waits for its receipt and prints both as JSON. The log is made if it isn't there. The entry is JSON, kept as given, or plain text; - reads it from standard input. A time and a random value are added.
Exit 5: the entry is in the log and has no receipt yet. Don't record it again; the next receipt covers it.`,
  receipt: `chirindo witness receipt <log> <number>

The receipt for one entry by its number, counted from 1: a file to hand to somebody, who checks it with: chirindo witness verify <file> --entry <the entry's line>

  --out <file>   write it there instead of printing it`,
  check: `chirindo witness check <log>...

Compares a log with what the witness saw. Name all of a rotated log's files, oldest first.

  --id <log ID>       the ID you were handed. Without it, the one kept beside the log
  --receipts <file>   the receipts the log's owner kept (chirindo witness evidence)
  --offline           don't ask the witness: go by those receipts alone
  --bitcoin           also compare the Bitcoin block with two block explorers
  --json              the answer as JSON`,
  evidence: `chirindo witness evidence <log>

The receipts and Bitcoin proofs in one file, so that the log can be checked without the witness.

  --out <file>   write it there instead of printing it`,
  verify: `chirindo witness verify <receipt.json>

Checks one entry's receipt, without the log and without the network. - reads it from standard input.

  --entry <line or file>   the entry itself, a file with it, or the log
  --bitcoin                also compare the Bitcoin block with two block explorers
  --json                   the answer as JSON`,
  keepers: `chirindo witness keepers <log>...

Which entries two separate keepers vouch for: the witness, and TrustNotch. Name all of a rotated log's files, oldest first.

  --trustnotch <file>         TrustNotch's proofs; those inside the log's own entries are used too
  --trustnotch-account <id>   count only receipts for this account
  --id, --receipts, --json    as for check`,
  batches: `chirindo witness batches [<log>]

Whether the witness's own record, which it ties to Bitcoin, is one unbroken chain. With a log, also whether it holds what was kept beside that log.

  --json   the answer as JSON`,
  id: `chirindo witness id <log>

Prints the log ID. Give it to whoever may need to check the log later, on the first day.`,
  mcp: `chirindo witness mcp <log>

An MCP server on standard input and output: tools with which an agent records its actions and gets their receipts.`,
};
const HELP_END = `
Another witness than Headless Oracle's: --witness <url> --witness-key <hex|jwk-file> [--witness-name <name>]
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
  "": ["follow", "rotated"],
  record: [],
  receipt: ["out"],
  check: ["id", "receipts", "json", "bitcoin", "offline"],
  evidence: ["out"],
  keepers: ["id", "receipts", "trustnotch", "trustnotch-account", "json"],
  verify: ["entry", "json", "bitcoin"],
  batches: ["json"],
  id: [],
  mcp: [],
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
    io.err(typeof code === "string" && path !== undefined ? `Can't use ${path}: ${code}.\n` : `chirindo witness: ${(e as Error).message}\n`);
    return EXIT.usage;
  }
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
    if (!ALLOWED[sub]!.includes(f) && !["witness", "witness-key", "witness-name"].includes(f)) usage(`--${f} doesn't go with ${sub === "" ? "this" : `'${sub}'`}`);
  }
  const str = (f: string): string | undefined => {
    const v = args.flags.get(f);
    if (v === true || v === "") usage(`--${f} takes a value`);
    return v as string | undefined;
  };
  const witness: WitnessOptions = { url: str("witness"), key: str("witness-key"), name: str("witness-name") };
  const json = args.flags.get("json") === true;
  const bitcoin = args.flags.get("bitcoin") === true;

  switch (sub) {
    case "record":
      if (pos.length !== 2) usage("record takes a log and one entry");
      return await record(pos[0]!, pos[1] === "-" ? io.stdin().toString("utf8").trim() : pos[1]!, witness, io);
    case "receipt":
      if (pos.length !== 2 || !/^[1-9][0-9]{0,14}$/.test(pos[1]!)) usage("receipt takes a log and an entry number");
      return await receipt(pos[0]!, Number(pos[1]), str("out"), io);
    case "check":
      if (pos.length === 0) usage("check takes the log, or all its files with the oldest first");
      return await check(pos, { id: str("id"), receipts: str("receipts"), json, bitcoin, offline: args.flags.get("offline") === true }, witness, io);
    case "evidence":
      if (pos.length !== 1) usage("evidence takes one log");
      return await evidence(pos[0]!, str("out"), io);
    case "keepers": {
      if (pos.length === 0) usage("keepers takes the log, or all its files with the oldest first");
      const { witness: seen, text, ...facts } = await checkKeepers({ paths: pos, id: str("id"), receipts: str("receipts"), witness, proofs: str("trustnotch"), account: str("trustnotch-account"), onWait: waiting(io) });
      io.out(json ? jsonText({ ...facts, witness_verdict: seen.verdict, text }) : text + "\n");
      return facts.exit;
    }
    case "verify":
      if (pos.length !== 1) usage("verify takes one receipt file");
      return await verify(pos[0]!, str("entry"), { json, bitcoin }, witness, io);
    case "batches":
      if (pos.length > 1) usage("batches takes one log, or none");
      return await batches(pos[0], json, witness, io);
    case "id": {
      if (pos.length !== 1) usage("id takes one log");
      const id = findIdentity(stateDirFor(pos[0]!), chooseWitness(witness));
      if (id === undefined) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
      io.out(`${id.kid}/${id.sessionId}\n`);
      return EXIT.ok;
    }
    case "mcp":
      if (pos.length > 1) usage("mcp takes one log");
      return await runWitnessMcp(pos[0] || undefined, witness);
  }
  if (pos.length !== 1) usage(pos.length === 0 ? "name the log" : "one log at a time");
  str("rotated");
  const older = args.multi?.get("rotated") ?? (args.flags.has("rotated") ? [args.flags.get("rotated") as string] : []);
  if (args.flags.get("follow") === true) return await follow(pos[0]!, older, witness, io);
  return await once(pos[0]!, older, witness, io);
}

// The flags someone needs who checks with another witness than the pinned one.
function flagsFor(w: WitnessChoice): string {
  return w.keyHex === HO_WITNESS.keyHex && w.url === HO_WITNESS.url ? "" : ` --witness ${w.url} --witness-key ${w.keyHex} --witness-name ${w.name}`;
}

function idText(log: LogWriter, shown: string): string {
  return (
    `Log ID: ${log.logId}\n` +
    (log.created
      ? `Give this ID to whoever may need to check the log (customer, insurer, auditor) today. With it they can check it themselves, and nobody can quietly start a new record:\n  npx -y @headlessoracle/chirindo witness check ${basename(shown)} --id ${log.logId}${flagsFor(log.identity.witness)}\n`
      : "")
  );
}

// Long enough to wait as a busy witness asks, and then for its receipt.
const ONCE_MS = 200_000;
// Once a day, reading the witness's whole list for a log with many receipts.
const LIST_MS = 600_000;

async function once(path: string, older: readonly string[], witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const lock = await takeLock(stateDirFor(path), 1_000).catch((e: Error) => e);
  if (lock instanceof WitnessLogError) return beside(path, lock, io);
  if (lock instanceof Error) throw lock;
  const log = await LogWriter.open({ path, older, witness, lock, daily: true, onNotice: (t) => io.err(t + "\n") });
  const pump = new Pump(log);
  try {
    if (log.tree.size === 0) {
      io.out("NOTHING TO WITNESS YET: there are no finished entries (an entry ends with a newline).\n");
      return EXIT.ok;
    }
    const before = log.covered;
    if (!(await pump.close(ONCE_MS))) {
      if (pump.fatal !== undefined) throw pump.fatal;
      const paced = pump.lastError === "pacing";
      throw new WitnessLogError(paced ? EXIT.waiting : EXIT.unreachable, `NO RECEIPT: ${explain(pump.lastError, log.identity.witness.url)}. The log is untouched. It is safe to run this again${paced ? " in a few minutes; one receipt then covers everything" : ""}.`);
    }
    const last = log.receipts.reduce((a, b) => (countOf(b) >= countOf(a) ? b : a));
    io.out(
      (before === log.covered ? `ALREADY WITNESSED: all ${log.covered} entries, seen ${last["received_at"]}.\n` : `WITNESSED: ${log.covered} entries, seen ${last["received_at"]}.\n`) +
        idText(log, path) +
        (log.unfinished ? "The last line has no newline yet, so it isn't covered.\n" : "") +
        `Entries added after this need a new receipt: run this again, or leave it running with --follow.\n`,
    );
    await new ProofKeeper(log.dir, log.identity.witness, () => log.receipts, () => log.holdsLock(), (t) => io.err(t + "\n")).step(Date.now(), 5_000).catch(() => {});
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
  io.out(`ALREADY WITNESSED: all ${entries} entries on record, seen ${last!["received_at"]}. Another process gets this log's receipts as entries come.\n`);
  return EXIT.ok;
}

const TAKE_OVER_MS = 1_000;

async function follow(path: string, older: readonly string[], witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  if (!existsSync(path) && !hasState(stateDirFor(path))) {
    closeSync(openSync(path, "a", 0o600));
    io.err(`${path} wasn't there, so it was made. Is that the right name?\n`);
  }
  let stop = false;
  const stopped = io.stopped().then(() => void (stop = true));
  // One process at a time gets a log's receipts. A second one waits its turn, so that a
  // log can have a spare, and a restart may overlap.
  let missing = false;
  for (let looks = 0; ; looks++) {
    // Between two files of a rotation the program that writes the log makes the next one:
    // made here, it could belong to the wrong user.
    const there = existsSync(path);
    if (!there && !missing) io.err(`${path} isn't there at the moment. Waiting for it.\n`);
    missing = !there;
    const lock = there ? tryLock(stateDirFor(path)) : null;
    if (lock !== null) {
      try {
        return await watch(path, older, witness, lock, () => stop, io);
      } catch (e) {
        if (!(e instanceof TakenOver) && existsSync(path)) throw e;
        looks = 0;
      }
      older = []; // taken in by now
    }
    if (there && looks === 2) io.out("Another process gets this log's receipts. This one waits, and takes over when that one ends. Stop with Ctrl+C.\n");
    await Promise.race([stopped, new Promise((r) => setTimeout(r, TAKE_OVER_MS))]);
    if (stop) return EXIT.ok;
  }
}

async function watch(path: string, older: readonly string[], witness: WitnessOptions, lock: Lock, stop: () => boolean, io: WitnessCliIo): Promise<number> {
  const log = await LogWriter.open({ path, older, witness, lock, daily: true, onNotice: (t) => io.out(t + "\n") });
  let shown = log.covered;
  const pump = new Pump(log, {
    onCovered: (count, at) => {
      io.out(`${count === shown + 1 ? `entry ${count}` : `entries ${shown + 1} to ${count}`}: receipt signed ${at}\n`);
      shown = count;
    },
    onTrouble: (why, ms) => io.err(`waiting: ${why}. Trying again in ${Math.round(ms / 1000)} s. The next receipt covers everything written in between.\n`),
    onPaced: (ms) => {
      if (ms < 10_000) return;
      const first = log.covered + 1;
      io.out(`${log.tree.size === first ? `entry ${first} waits` : `entries ${first} to ${log.tree.size} wait`} for a receipt: this log is busy. The next one goes in ${Math.ceil(ms / 1000)} s and covers everything written until then.\n`);
    },
  });
  const proofs = new ProofKeeper(log.dir, log.identity.witness, () => log.receipts, () => log.holdsLock(), (t) => io.err(t + "\n"));
  try {
    io.out(idText(log, path) + `Watching ${path}. Every new entry gets a receipt. Stop with Ctrl+C.\n`);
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

async function record(path: string, text: string, witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const line = lineFor(text);
  const isNew = !hasState(stateDirFor(path));
  const log = await openWitnessedLog(path, { witness, onNotice: (t) => io.err(t + "\n") });
  try {
    if (isNew) io.err(`Log ID: ${log.logId}\nGive this ID to whoever may need to check the log later, today.\n`);
    const r = await log.recordLine(line);
    io.out(jsonText(r));
    if (r.receipt !== null) return EXIT.ok;
    io.err(`${r.entry === null ? "The entry" : `Entry ${r.entry}`} is in the log and has no receipt yet: ${r.why}. The next receipt covers it. Don't record it again.\n`);
    return EXIT.waiting;
  } finally {
    await log.close();
  }
}

// Reads only what is kept beside the log, so it works while --follow is running
// and after the entry's own file was archived.
async function receipt(path: string, entry: number, out: string | undefined, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  const doc = receiptFromDisk(dir, entry);
  if (doc === null) throw new WitnessLogError(EXIT.waiting, `Entry ${entry} has no receipt yet. Run: chirindo witness ${path}`);
  const { witness } = loadIdentity(dir);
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
    if (existsSync(out)) throw new WitnessLogError(EXIT.usage, `${out} exists already.`);
    writeFileSync(out, text);
    io.out(`Receipt for entry ${entry} written to ${out}. Check it with: chirindo witness verify ${out} --entry ${path}${flagsFor(witness)}\n`);
  }
  if (a.kind === "none") io.err(`No Bitcoin proof in it: ${a.why}.\n`);
  else if (a.kind === "not_yet" || a.check.claims.length === 0) io.err("No Bitcoin block in it yet. Make it again tomorrow for one that has it.\n");
  return EXIT.ok;
}

// Everything needed to check the log if the witness is gone. Reads what is kept
// beside the log and asks once for the Bitcoin proof of the newest receipt.
async function evidence(path: string, out: string | undefined, io: WitnessCliIo): Promise<number> {
  const dir = stateDirFor(path);
  const { witness, kid, sessionId } = loadIdentity(dir);
  const receipts = readReceipts(dir).filter((r) => receiptFault(r, { kid, sessionId }, witness) === null);
  if (receipts.length === 0) throw new WitnessLogError(EXIT.waiting, `This log has no receipt yet. Run: chirindo witness ${path}`);
  if (out !== undefined && existsSync(out)) throw new WitnessLogError(EXIT.usage, `${out} exists already.`);
  const last = receipts.reduce((a, b) => (countOf(b) > countOf(a) ? b : a));
  const a = await fetchAnchor(witness, last);
  const kept = readKeptProofs(dir);
  const { good } = usableProofs(kept, receipts, witness);
  const now = a.kind === "proof" && a.check.claims.length > 0;
  const signatureOf = (p: Record<string, unknown>): unknown => (p["receipt"] as WitnessReceipt | undefined)?.["signature"];
  const proofs = kept.filter((p) => good.some((g) => g.receipt["signature"] === signatureOf(p)) && !(now && signatureOf(p) === last["signature"]));
  if (a.kind === "proof" && now) proofs.push(a.proof);
  const through = now ? countOf(last) : good.length > 0 ? countOf(good.at(-1)!.receipt) : 0;
  const text = [...receipts, ...proofs].map((v) => jsonText(v)).join("");
  if (out === undefined) io.out(text);
  else writeFileSync(out, text);
  io.err(
    `${receipts.length} receipt(s) for entries 1 to ${countOf(last)}. Bitcoin proofs cover ${through === 0 ? "none of them yet: make this file again tomorrow" : through < countOf(last) ? `entries 1 to ${through} so far` : "all of them"}.\n` +
      `Hand it over with the log and its ID${readPlace(dir).start > 0 ? ", and with the log's older files: name them all, oldest first, before the log" : ""}. It checks without the witness: chirindo witness check ${readPlace(dir).start > 0 ? "<older files> " : ""}${path} --id ${kid}/${sessionId} --receipts ${out ?? "<file>"} --offline --bitcoin${flagsFor(witness)} (exit 7: no fault found)\n`,
  );
  return EXIT.ok;
}

const waiting = (io: WitnessCliIo) => (ms: number, got: number): void =>
  io.err(`The witness asks to wait ${Math.ceil(ms / 1000)} s before it lists more of this log's receipts. ${got} read so far; going on by itself.\n`);

async function check(paths: string[], o: { id: string | undefined; receipts: string | undefined; json: boolean; bitcoin: boolean; offline: boolean }, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const r = await checkFiles({ paths, id: o.id, receipts: o.receipts, offline: o.offline, witness: w, onWait: waiting(io) });
  const { text, anchor, anchorFor, id, witness, keptList, ...facts } = r;
  const fine = r.exit === EXIT.ok || r.exit === EXIT.offline;
  const btc = o.bitcoin && fine ? await compareWithBitcoin(anchor?.kind === "proof" ? anchor.check : undefined, anchorFor?.receivedAt ?? r.allSeen!) : undefined;
  if (btc?.exit === EXIT.ok && anchorFor !== undefined && anchorFor.entries < r.coveredThrough) {
    btc.exit = EXIT.waiting;
    btc.text += ` That is for entries 1 to ${anchorFor.entries} ONLY: entries ${anchorFor.entries + 1} to ${r.coveredThrough} rest on the witness's signature.`;
  }
  const warning = o.id === undefined ? batchWarning(stateDirFor(paths.at(-1)!)) : null;
  let exit = btc !== undefined && btc.exit !== EXIT.ok ? btc.exit : r.exit;
  if (fine && exit === r.exit && warning?.twoHistories === true) exit = EXIT.unreadable;
  if (o.json) {
    io.out(jsonText({ ...facts, exit, log_id: `${id.kid}/${id.sessionId}`, witness: witness.name, witness_key: witness.keyHex, text, ...(anchor?.kind === "proof" ? { bitcoin_blocks: anchor.check.claims, bitcoin_through: anchorFor?.entries } : {}), ...(btc === undefined ? {} : { bitcoin: btc.text }), ...(warning === null ? {} : { batches: warning.text }) }));
    return exit;
  }
  io.out(text + "\n");
  if (btc !== undefined) io.out(btc.text + "\n");
  if (warning !== null) io.out(warning.text + "\n");
  if (fine && o.id === undefined) io.out("Checked under the ID kept beside the log. If you were given an ID earlier, check with --id.\n");
  if (fine && !keptList) io.out("This relies on the witness listing every receipt it signed. To rule out a gap, ask the log's owner for the receipts file and add --receipts <file>.\n");
  return exit;
}

// The witness's own record. With a log, also whether it holds every statement that came
// with that log's proofs.
async function batches(path: string | undefined, json: boolean, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const dir = path === undefined ? undefined : stateDirFor(path);
  if (dir !== undefined && !hasState(dir)) throw new WitnessLogError(EXIT.usage, "This log has no witness yet, so nothing is kept beside it. Without a log: chirindo witness batches");
  const own = dir === undefined ? undefined : loadIdentity(dir).witness;
  const witness = chooseWitness(w) ?? own ?? HO_WITNESS;
  const known = dir === undefined ? [] : [...keptStatements(dir), ...usableProofs(readKeptProofs(dir), readReceipts(dir), witness).good.map((g) => g.statement)];
  for (const s of known) {
    try {
      checkStatement(s, witness);
    } catch (e) {
      throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: a statement kept beside the log can't be used: ${(e as Error).message}.`);
    }
  }
  const r = await checkBatches(witness, { known, onWait: (ms, at) => io.err(`The witness asks to wait ${Math.round(ms / 1000)} s. Checked up to batch ${at} so far.\n`) });
  const { text, twoHistories, ...facts } = r;
  if (json) io.out(jsonText({ ...facts, witness: witness.name, witness_key: witness.keyHex, ...(twoHistories === undefined ? {} : { two_histories: twoHistories }), text }));
  else {
    io.out(text + "\n");
    if (known.length > 0 && r.exit === EXIT.ok) io.out("Every statement kept beside this log is in it.\n");
    if (twoHistories !== undefined) io.out(twoHistories.map((s) => jsonText(s)).join(""));
  }
  return r.exit;
}

// The entry's bytes: given as text, from a file that holds just it, or found in the
// log by what the receipt says of it (entry numbers run on across a log's files).
function entryFrom(given: string, doc: { leaf_hash?: unknown; entry?: unknown } | null): Buffer {
  if (!existsSync(given)) {
    if (/^\s*[{["]/.test(given)) return Buffer.from(given, "utf8");
    throw new WitnessLogError(EXIT.usage, `There is no file ${given}. --entry takes the entry's own line, a file with it, or the log.`);
  }
  const s = new EntrySplitter();
  const found: Buffer[] = s.push(given.endsWith(".gz") ? gunzipSync(readFileSync(given)) : readFileSync(given));
  for (const e of s.end()) found.push(e);
  if (found.length === 1) return found[0]!;
  const e = found.find((x) => tagged(leafAt(Number(doc?.entry) - 1, contentHash(x))) === doc?.leaf_hash);
  if (e === undefined) throw new WitnessLogError(EXIT.unreadable, `NOT FOUND: none of the ${found.length} entries in ${given} is the one this receipt is for. It was changed or removed there, or it is in another of the log's files.`);
  return e;
}

async function verify(path: string, entryFile: string | undefined, o: { json: boolean; bitcoin: boolean }, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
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
  if (entryFile !== undefined) entry = entryFrom(entryFile, doc as { leaf_hash?: unknown } | null);
  const choice = chooseWitness(w) ?? HO_WITNESS;
  const says = (doc as { witness_receipt?: Record<string, unknown> } | null)?.witness_receipt?.["witness"];
  if (typeof says === "string" && says !== choice.name) {
    throw new WitnessLogError(EXIT.usage, `NOT CHECKED: this receipt names the witness ${says.slice(0, 100)}. If you know that witness and its key, add --witness <url> --witness-key <key> --witness-name <name>.`);
  }
  let r;
  try {
    r = checkActionReceipt(doc, choice, entry);
  } catch (e) {
    return unusable(e);
  }
  const lines =
    entry === undefined
      ? [`VALID for an entry you haven't given: some entry with this hash was number ${r.entry} in log ${r.logId}, signed for on ${r.receivedAt}. Add --entry <the entry's line, or the log> to check the entry itself.`]
      : [`VALID: this entry was number ${r.entry} in log ${r.logId}. The witness signed for it on ${r.receivedAt}.`, `The entry: ${show(entry)}`];
  let exit: number = EXIT.ok;
  if (o.bitcoin) {
    const b = await compareWithBitcoin(r.anchor, r.receivedAt);
    lines.push(b.text);
    exit = b.exit;
  } else if (r.anchor !== undefined && r.anchor.claims.length > 0) {
    lines.push(`It also claims Bitcoin block ${r.anchor.claims[0]!.height}, merkle root ${r.anchor.claims[0]!.merkleRoot}. Add --bitcoin to compare, or look the block up yourself.`);
  } else lines.push("It holds no Bitcoin block yet, so it rests on the witness's signature.");
  lines.push(
    r.extends === undefined
      ? "One receipt can't show that no other version of this log was signed. To rule that out, check the whole log: chirindo witness check <log> --id <log ID>."
      : `${r.extends === 0 ? "It is the first receipt the witness signed for this log, and each later one must extend it" : `Before signing, the witness checked that these ${r.count} entries extend the ${r.extends} it had signed for before`}: one history, for whoever trusts the witness. That the witness itself signed no second version shows only when the whole log is checked: chirindo witness check <log> --id <log ID>.`,
  );
  if (o.json) {
    const { anchor, ...facts } = r;
    io.out(jsonText({ verdict: "VALID", exit, ...facts, ...(anchor === undefined ? {} : { bitcoin_blocks: anchor.claims }), text: lines.join(" ") }));
  } else io.out(lines.join("\n") + "\n");
  return exit;
}

function show(entry: Buffer): string {
  const t = entry.toString("utf8");
  return t.length > 400 ? `${t.slice(0, 400)}... (${entry.length} bytes)` : t;
}

interface BitcoinAnswer {
  exit: number;
  text: string;
}

// A block this long after the receipt's own time doesn't support that time.
const LATE_MS = 48 * 3_600_000;
// A block can't be older than what it holds. Its miner sets its time, though: Bitcoin
// takes one up to two hours ahead of the network's clock, and any that is later than the
// median of the eleven blocks before, usually about an hour behind. So a time up to two
// hours too early proves nothing, and an earlier one means that a date is false.
const EARLY_MS = 2 * 3_600_000;

async function compareWithBitcoin(a: AnchorCheck | undefined, receivedAt: string): Promise<BitcoinAnswer> {
  if (a === undefined || a.claims.length === 0) return { exit: EXIT.unreachable, text: "Bitcoin: NOT CHECKED. There is no confirmed block for this receipt yet." };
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
    return { exit: EXIT.ok, text: `Bitcoin: confirmed. The receipt existed by ${time}, when block ${claim.height} was mined (read from ${from}).` };
  }
  if (trouble !== "") return { exit: EXIT.unreachable, text: `Bitcoin: NOT CHECKED (${trouble}).` };
  return { exit: EXIT.unreadable, text: `Bitcoin: DOES NOT MATCH. The proof names block ${wrong.join(", ")}, and that block has another merkle root. This says nothing against the log; the receipt rests on the witness's signature.` };
}
