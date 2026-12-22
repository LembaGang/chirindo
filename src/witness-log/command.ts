// `chirindo witness`: an outside receipt for every entry of any log.
// src/cli.ts dispatches here; the tests call runWitnessCli in the same process.

import { closeSync, existsSync, openSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import type { WitnessReceipt } from "../witness.js";
import { checkLog, unusable } from "./check.js";
import { EntrySplitter, LogWriter, Pump, entryLine, explain, readFrom } from "./log.js";
import { runWitnessMcp } from "./mcp.js";
import { blockMerkleRoots, buildActionReceipt, checkActionReceipt, countOf, coveringReceipt, fetchAnchor, type AnchorCheck } from "./receipt.js";
import {
  EXIT,
  HO_WITNESS,
  WitnessLogError,
  chooseWitness,
  findIdentity,
  hasState,
  loadIdentity,
  parseLogId,
  parseReceipts,
  readLeaves,
  readReceipts,
  readSegmentStart,
  stateDirFor,
  type WitnessOptions,
} from "./state.js";
import { LogTree, leafHash } from "./tree.js";

export const WITNESS_BOOLEAN_FLAGS = ["follow", "stdin", "rotated", "bitcoin"] as const;
const POLL_MS = 200;

export const WITNESS_USAGE = `chirindo witness: an outside, signed receipt for every entry of any log

  chirindo witness <log> --follow            watch the log; each new entry gets a receipt, normally within seconds
  chirindo witness <log>                     one receipt that covers every entry so far
  chirindo witness record <log> <entry>      add one entry, get its receipt (exit 0 only with a receipt)
  chirindo witness receipt <log> <number>    the receipt for one entry, as a file to hand over [--out <file>]
  chirindo witness check <log>...            compare a log with what the witness saw [--id <log ID>] [--receipts <file>]
  chirindo witness verify <receipt.json>     check a receipt for one entry [--entry <file>] [--bitcoin]
  chirindo witness id <log>                  print the log ID to give to a customer, insurer or auditor
  chirindo witness mcp <log>                 the same as tools an agent can call (MCP, stdio)

A log is any file with one entry per line that is only added to. Rows from a database work too (examples/witness-postgres):
  psql -Atc "select row_to_json(t) from (select id, at, action from audit_log order by id) t" | chirindo witness --stdin --name audit_log
No lasting disk (containers, serverless): set CHIRINDO_LOG_SECRET to 32 or more random characters, and the log keeps its ID anywhere.
Rotated logs: --follow carries on by itself; otherwise run once with --rotated. Give all files to check, oldest first.
What is sent: a count, one hash, an id, a time, a public key and a signature. Never the log.
Another witness: --witness <url> --witness-key <hex|jwk-file> [--witness-name <name>]
Exit: 0 fine, 5 recorded but no receipt yet, 10 CHANGED, 11 SHORTER; 2 usage, 3 witness not reached, 4 unusable file or receipt.
`;

export interface WitnessCliArgs {
  flags: Map<string, string | true>;
  positional: string[];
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
  "": ["follow", "stdin", "name", "rotated"],
  record: [],
  receipt: ["out", "stdin", "name"],
  check: ["id", "receipts", "stdin", "name", "json", "bitcoin"],
  verify: ["entry", "json", "bitcoin"],
  id: ["stdin", "name"],
  mcp: [],
};

export async function runWitnessCli(args: WitnessCliArgs, io: WitnessCliIo = processIo): Promise<number> {
  try {
    return await run(args, io);
  } catch (e) {
    if (e instanceof WitnessLogError) {
      io.err(e.message + "\n");
      return e.exit;
    }
    throw e;
  }
}

async function run(args: WitnessCliArgs, io: WitnessCliIo): Promise<number> {
  const first = args.positional[0];
  const sub = first !== undefined && first !== "" && Object.hasOwn(ALLOWED, first) ? first : "";
  const pos = sub === "" ? args.positional : args.positional.slice(1);
  const usage = (why: string): never => {
    throw new WitnessLogError(EXIT.usage, `chirindo witness: ${why}\n\n${WITNESS_USAGE}`);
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
  const useStdin = args.flags.get("stdin") === true;
  const name = str("name");
  if (useStdin !== (name !== undefined)) usage("--stdin and --name <a name for this log> go together");
  if (name !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(name)) usage("--name takes letters, digits, dot, dash and underscore");
  const dirOfName = (): string => join(resolve(".witness"), name!);

  if (sub === "" ) {
    if (pos.length !== (useStdin ? 0 : 1)) usage(pos.length === 0 ? "which log?" : "one log at a time");
    if (args.flags.get("follow") === true) {
      if (useStdin) usage("--follow needs a file");
      if (args.flags.get("rotated") === true) usage("--follow notices a rotation by itself; run once with --rotated first if it happened while nothing was watching");
      return await follow(pos[0]!, witness, io);
    }
    return await once(useStdin ? { dir: dirOfName(), input: io.stdin() } : { path: pos[0]! }, args.flags.get("rotated") === true, witness, io, useStdin ? `--stdin --name ${name}` : pos[0]!);
  }
  if (sub === "record") {
    if (pos.length !== 2) usage("record takes a log and one entry (JSON or text, or - to read it from standard input)");
    return await record(pos[0]!, pos[1] === "-" ? io.stdin().toString("utf8").trim() : pos[1]!, witness, io);
  }
  if (sub === "receipt") {
    const n = pos.at(-1);
    if (pos.length !== (useStdin ? 1 : 2) || !/^[1-9][0-9]{0,14}$/.test(n!)) usage("receipt takes a log and an entry number");
    return await receipt(useStdin ? dirOfName() : stateDirFor(pos[0]!), useStdin ? `--stdin --name ${name}` : pos[0]!, Number(n), str("out"), io);
  }
  if (sub === "check") {
    if (useStdin ? pos.length > 0 : pos.length === 0) usage("check takes the log, or all its files with the oldest first");
    return await check(pos, useStdin ? dirOfName() : undefined, { id: str("id"), receipts: str("receipts"), json: args.flags.get("json") === true, bitcoin: args.flags.get("bitcoin") === true }, witness, io);
  }
  if (sub === "verify") {
    if (pos.length !== 1) usage("verify takes one receipt file");
    return await verify(pos[0]!, str("entry"), { json: args.flags.get("json") === true, bitcoin: args.flags.get("bitcoin") === true }, witness, io);
  }
  if (sub === "id") {
    if (pos.length !== (useStdin ? 0 : 1)) usage("id takes one log");
    const dir = useStdin ? dirOfName() : stateDirFor(pos[0]!);
    const id = findIdentity(dir, chooseWitness(witness));
    if (id === undefined) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
    io.out(`${id.kid}/${id.sessionId}\n`);
    return EXIT.ok;
  }
  if (pos.length !== 1) usage("mcp takes one log");
  return await runWitnessMcp(pos[0]!, witness);
}

function idText(log: LogWriter, shown: string): string {
  return (
    `Log ID: ${log.logId}\n` +
    (log.created
      ? `Give this ID to whoever may need to check the log (customer, insurer, auditor) today. With it they can check it themselves, and nobody can quietly start a new record:\n  npx -y @headlessoracle/chirindo witness check ${basename(shown)} --id ${log.logId}\n`
      : "")
  );
}

async function once(from: { path?: string; dir?: string; input?: Buffer }, rotated: boolean, witness: WitnessOptions, io: WitnessCliIo, shown: string): Promise<number> {
  if (from.path !== undefined && !existsSync(from.path)) throw new WitnessLogError(EXIT.usage, `There is no file ${from.path}.`);
  const log = await LogWriter.open({ ...from, rotated, witness });
  try {
    if (log.tree.size === 0) throw new WitnessLogError(EXIT.usage, "There are no finished entries yet (an entry ends with a newline).");
    const before = log.covered;
    const r = await log.cover();
    if (!r.ok) throw new WitnessLogError(EXIT.unreachable, `NO RECEIPT: ${explain(r.error)}. The log is untouched. It is safe to run this again.`);
    const last = log.receipts.reduce((a, b) => (countOf(b) >= countOf(a) ? b : a));
    io.out(
      (before === log.covered ? `ALREADY WITNESSED: all ${log.covered} entries, seen ${last["received_at"]}.\n` : `WITNESSED: ${log.covered} entries, seen ${last["received_at"]}.\n`) +
        idText(log, shown) +
        (log.unfinished ? "The last line has no newline yet, so it isn't covered.\n" : "") +
        `Entries added after this need a new receipt: run this again, or leave it running with --follow.\n`,
    );
    return EXIT.ok;
  } finally {
    log.close();
  }
}

async function follow(path: string, witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  if (!existsSync(path)) closeSync(openSync(path, "a", 0o600));
  const log = await LogWriter.open({ path, witness });
  let shown = log.covered;
  let failed = false;
  const pump = new Pump(log, {
    onCovered: (count, at) => {
      io.out(`${count === shown + 1 ? `entry ${count}` : `entries ${shown + 1} to ${count}`}: receipt signed ${at}\n`);
      shown = count;
    },
    onTrouble: (why, ms) => io.err(`waiting: ${why}. Trying again in ${Math.round(ms / 1000)} s. The next receipt covers everything written in between.\n`),
  });
  try {
    io.out(idText(log, path) + `Watching ${path}. Every new entry gets a receipt. Stop with Ctrl+C.\n`);
    if (log.tree.size > log.covered) pump.kick();
    let stop = false;
    void io.stopped().then(() => (stop = true));
    while (!stop) {
      const { continuedAt } = log.readNew();
      if (continuedAt !== undefined) io.out(`The file was replaced or emptied. The same record goes on from entry ${continuedAt}. Keep the older file: whoever checks the log needs both.\n`);
      if (log.tree.size > log.covered) pump.kick();
      await new Promise((r) => setTimeout(r, POLL_MS));
    }
    log.readNew();
  } catch (e) {
    failed = true;
    throw e;
  } finally {
    const all = await pump.close();
    if (!all && !failed) io.err(`Stopped. ${log.tree.size - log.covered} entries have no receipt yet; the next run covers them.\n`);
    log.close();
  }
  return log.tree.size === log.covered ? EXIT.ok : EXIT.waiting;
}

async function record(path: string, text: string, witness: WitnessOptions, io: WitnessCliIo): Promise<number> {
  let action: unknown = text;
  try {
    action = JSON.parse(text);
  } catch {
    /* plain text */
  }
  closeSync(openSync(path, "a", 0o600));
  const log = await LogWriter.open({ path, witness });
  try {
    const line = entryLine(action);
    const entry = log.append(Buffer.from(line, "utf8"));
    const r = await log.cover();
    if (log.created) io.err(idText(log, path));
    io.out(JSON.stringify({ entry, line, receipt: log.receiptFor(entry), ...(r.ok ? {} : { why: explain(r.error) }) }) + "\n");
    if (!r.ok) io.err(`Entry ${entry} is in the log and has no receipt yet: ${explain(r.error)}. The next receipt covers it.\n`);
    return r.ok ? EXIT.ok : EXIT.waiting;
  } finally {
    log.close();
  }
}

// Reads only what is kept beside the log, so it works while --follow is running
// and after the entry's own file was archived.
async function receipt(dir: string, path: string, entry: number, out: string | undefined, io: WitnessCliIo): Promise<number> {
  if (!hasState(dir)) throw new WitnessLogError(EXIT.usage, "This log has no witness yet. Start with: chirindo witness <log>");
  const id = loadIdentity(dir);
  const leaves = readLeaves(dir);
  if (entry > leaves.length) throw new WitnessLogError(EXIT.usage, `${leaves.length} entries have been recorded; there is no entry ${entry}.`);
  const r = coveringReceipt(readReceipts(dir), entry);
  if (r === undefined) throw new WitnessLogError(EXIT.waiting, `Entry ${entry} has no receipt yet. Run: chirindo witness ${path}`);
  const tree = new LogTree();
  for (const l of leaves.slice(0, countOf(r))) tree.add(l);
  if (tree.size < countOf(r)) throw new WitnessLogError(EXIT.unreadable, `${join(dir, "leaves")} is shorter than the receipts beside it. Run once: chirindo witness ${path}`);
  const a = await fetchAnchor(id.witness, r);
  const doc = buildActionReceipt(tree, id, entry, r, a.kind === "proof" ? a.proof : undefined);
  try {
    checkActionReceipt(doc, id.witness);
  } catch (e) {
    unusable(e);
  }
  const text = JSON.stringify(doc, null, 2) + "\n";
  if (out === undefined) io.out(text);
  else {
    if (existsSync(out)) throw new WitnessLogError(EXIT.usage, `${out} exists already.`);
    writeFileSync(out, text);
    io.out(`Receipt for entry ${entry} written to ${out}. Check it with: chirindo witness verify ${out}\n`);
  }
  const confirmed = a.kind === "proof" && a.check.claims.length > 0;
  if (!confirmed) io.err("No Bitcoin block in it yet. Make it again tomorrow for one that has it.\n");
  return EXIT.ok;
}

function readLog(paths: readonly string[], input: Buffer | undefined): { leaves: Buffer[]; unfinished: Buffer } {
  const leaves: Buffer[] = [];
  let unfinished: Buffer = Buffer.alloc(0);
  const each = (feed: (s: EntrySplitter) => void): void => {
    const s = new EntrySplitter();
    feed(s);
    unfinished = s.unfinished;
  };
  if (input !== undefined) each((s) => s.push(input).forEach((e) => leaves.push(leafHash(e))));
  for (const p of paths) {
    let fd: number;
    try {
      if (!statSync(p).isFile()) throw new Error("not a file");
      fd = openSync(p, "r");
    } catch (e) {
      throw new WitnessLogError(EXIT.usage, `Can't read ${p}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}.`);
    }
    try {
      each((s) => void readFrom(fd, 0, (c) => s.push(c).forEach((e) => leaves.push(leafHash(e)))));
    } finally {
      closeSync(fd);
    }
  }
  return { leaves, unfinished };
}

async function check(paths: string[], stdinDir: string | undefined, o: { id: string | undefined; receipts: string | undefined; json: boolean; bitcoin: boolean }, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  const choice = chooseWitness(w);
  let { leaves, unfinished } = readLog(paths, stdinDir === undefined ? undefined : io.stdin());
  let kept: WitnessReceipt[] | undefined = o.receipts === undefined ? undefined : parseReceipts(o.receipts);
  if (o.receipts !== undefined && kept!.length === 0) throw new WitnessLogError(EXIT.usage, `${o.receipts} holds no receipts.`);
  let knownLeaves: Buffer[] | undefined;
  let notInFiles = 0;
  let id;
  let witness = choice ?? HO_WITNESS;
  if (o.id !== undefined) id = parseLogId(o.id);
  else {
    const dir = stdinDir ?? stateDirFor(paths.at(-1)!);
    const own = findIdentity(dir, choice);
    if (own === undefined) {
      throw new WitnessLogError(EXIT.usage, "NOT CHECKED: no log ID is known for this file. Give the ID you were handed: --id <log ID>. Don't witness this file to get past this: that would start a new record of whatever it says now.");
    }
    id = { kid: own.kid, sessionId: own.sessionId };
    witness = choice ?? own.witness;
    kept ??= readReceipts(dir);
    knownLeaves = readLeaves(dir);
    const start = readSegmentStart(dir);
    if (start > 0 && start <= knownLeaves.length && paths.length === 1) {
      notInFiles = start;
      leaves = [...knownLeaves.slice(0, start), ...leaves];
    }
  }
  const r = await checkLog({ id, witness, leaves, unfinished, notInFiles, ...(kept === undefined ? {} : { kept }), ...(knownLeaves === undefined ? {} : { knownLeaves }) });
  let btc: BitcoinAnswer | undefined;
  if (o.bitcoin && r.exit === EXIT.ok) btc = await compareWithBitcoin(r.anchor?.kind === "proof" ? r.anchor.check : undefined);
  const exit = btc !== undefined && r.exit === EXIT.ok ? btc.exit : r.exit;
  if (o.json) {
    const { text, anchor, ...facts } = r;
    io.out(JSON.stringify({ ...facts, exit, log_id: `${id.kid}/${id.sessionId}`, text, ...(anchor?.kind === "proof" ? { bitcoin_blocks: anchor.check.claims } : {}), ...(btc === undefined ? {} : { bitcoin: btc.text }) }) + "\n");
  } else {
    io.out(r.text + "\n");
    if (btc !== undefined) io.out(btc.text + "\n");
    if (r.exit === EXIT.ok && o.id === undefined) io.out("Checked under the ID kept beside the log. If you were given an ID earlier, check with --id.\n");
    if (r.exit === EXIT.ok && o.id !== undefined && kept === undefined) io.out("This relies on the witness listing every receipt it signed. To rule out a gap, ask the log's owner for the receipts file and add --receipts <file>.\n");
  }
  return exit;
}

async function verify(path: string, entryFile: string | undefined, o: { json: boolean; bitcoin: boolean }, w: WitnessOptions, io: WitnessCliIo): Promise<number> {
  let doc: unknown;
  try {
    doc = JSON.parse(path === "-" ? io.stdin().toString("utf8") : readFileSync(path, "utf8"));
  } catch (e) {
    throw new WitnessLogError(EXIT.unreadable, `NOT VALID: ${path} can't be read (${(e as Error).message}).`);
  }
  // What `record` prints holds the receipt and the entry's own line.
  let entry: Buffer | undefined;
  const wrapped = doc as { receipt?: unknown; line?: unknown } | null;
  if (typeof wrapped === "object" && wrapped !== null && typeof wrapped.receipt === "object" && wrapped.receipt !== null) {
    if (typeof wrapped.line === "string") entry = Buffer.from(wrapped.line, "utf8");
    doc = wrapped.receipt;
  }
  if (entryFile !== undefined) {
    const s = new EntrySplitter();
    const found = s.push(readFileSync(entryFile));
    if (s.unfinished.length > 0) found.push(s.unfinished);
    if (found.length !== 1) throw new WitnessLogError(EXIT.usage, `${entryFile} must hold exactly one entry; it holds ${found.length}.`);
    entry = found[0]!;
  }
  let r;
  try {
    r = checkActionReceipt(doc, chooseWitness(w) ?? HO_WITNESS, entry);
  } catch (e) {
    if (e instanceof WitnessLogError) throw e;
    return unusable(e);
  }
  const lines = [
    r.entryChecked
      ? `VALID: this entry was number ${r.entry} in log ${r.logId}. The witness signed for it on ${r.receivedAt}.`
      : `VALID for an entry you haven't given: some entry with this hash was number ${r.entry} in log ${r.logId}, signed for on ${r.receivedAt}. Add --entry <file with the entry's line> to check the entry itself.`,
  ];
  let exit: number = EXIT.ok;
  if (o.bitcoin) {
    const b = await compareWithBitcoin(r.anchor);
    lines.push(b.text);
    exit = b.exit;
  } else if (r.anchor !== undefined && r.anchor.claims.length > 0) {
    lines.push(`It also claims Bitcoin block ${r.anchor.claims[0]!.height}, merkle root ${r.anchor.claims[0]!.merkleRoot}. Add --bitcoin to compare, or look the block up yourself.`);
  } else lines.push("It holds no Bitcoin block yet, so it rests on the witness's signature.");
  if (o.json) {
    const { anchor, ...facts } = r;
    io.out(JSON.stringify({ verdict: "VALID", exit, ...facts, ...(anchor === undefined ? {} : { bitcoin_blocks: anchor.claims }), text: lines.join(" ") }) + "\n");
  } else io.out(lines.join("\n") + "\n");
  return exit;
}

interface BitcoinAnswer {
  exit: number;
  text: string;
}

async function compareWithBitcoin(a: AnchorCheck | undefined): Promise<BitcoinAnswer> {
  const claim = a?.claims[0];
  if (claim === undefined) return { exit: EXIT.unreachable, text: "Bitcoin: NOT CHECKED. There is no confirmed block for this receipt yet." };
  let roots: { from: string; root: string }[];
  try {
    roots = await blockMerkleRoots(claim.height);
  } catch (e) {
    return { exit: EXIT.unreachable, text: `Bitcoin: NOT CHECKED (${(e as Error).message}). Block ${claim.height} must have the merkle root ${claim.merkleRoot}; any Bitcoin node or explorer shows it.` };
  }
  const wrong = roots.filter((r) => r.root !== claim.merkleRoot);
  if (wrong.length > 0) return { exit: EXIT.changed, text: `Bitcoin: DOES NOT MATCH. Block ${claim.height} has another merkle root according to ${wrong.map((r) => r.from).join(" and ")}.` };
  return { exit: EXIT.ok, text: `Bitcoin: confirmed. The receipt existed before block ${claim.height} was mined (block's merkle root read from ${roots.map((r) => r.from).join(" and ")}).` };
}
