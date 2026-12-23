// What a witnessed log keeps beside itself, in <folder of the log>/.witness/<log name>/:
//
//   key.json         the log's own signing key and its witness. Private (0600).
//   leaves, tree     the hashes of the log's entries: see store.ts.
//   receipts.ndjson  every signed witness receipt, one per line.
//   state.json       which file is the log's current one, at which entry it starts, and
//                    how far everything here was compared: see Place.
//   stopped.json     why this log gets no more receipts, while that is so.
//   pace.json        how many receipts this log may still ask for right now.
//   quota.json       how many a day the account's plan allows, as the witness says.
//   lock             held by the one process that asks for receipts.
//
// Losing `leaves` (and `tree`, which is made from it) costs the receipts of single entries that are no longer in the
// log file. Losing key.json ends the log ID: receipts already given still verify.

import { createHash, createHmac, createPrivateKey, generateKeyPairSync, randomUUID, type Hash, type KeyObject } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  existsSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { hostname } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import {
  rfc7638Thumbprint,
  publicKeyFromPrivate,
} from "../vendor/recorder/index.js";
import { OTEL_WITNESS_PINNED_HEX } from "../otel/checkpointer.js";
import {
  DEFAULT_WITNESS_KEY_ID,
  DEFAULT_WITNESS_NAME,
  checkWitnessBaseUrl,
  parseWitnessKeyArg,
  witnessPubFromRaw,
  type WitnessPub,
  type WitnessReceipt,
} from "../witness.js";

export const SESSION_PREFIX = "wl1-";
export const HO_WITNESS_URL = "https://api.headlessoracle.com";
// key_2026_v1, as served at /v5/keys. Pinned in one place.
export { OTEL_WITNESS_PINNED_HEX as HO_WITNESS_KEY_HEX };
export const URL_ENV = "CHIRINDO_WITNESS_URL";
export const KEY_ENV = "CHIRINDO_WITNESS_KEY";
export const NAME_ENV = "CHIRINDO_WITNESS_NAME";
export const SECRET_ENV = "CHIRINDO_LOG_SECRET";

// Every failure a person has to act on. `exit` is the command's exit code.
export class WitnessLogError extends Error {
  constructor(
    readonly exit: number,
    message: string,
  ) {
    super(message);
    this.name = "WitnessLogError";
  }
}

// `offline`: a check that found no fault but didn't ask the witness, so a receipt that
// was left out would not show. 6 is taken for the log's reading key.
export const EXIT = { ok: 0, usage: 2, unreachable: 3, unreadable: 4, waiting: 5, offline: 7, changed: 10, shorter: 11 } as const;

export interface WitnessChoice {
  url: string;
  keyHex: string;
  keyId: string;
  name: string;
}

export interface WitnessOptions {
  url?: string | undefined;
  key?: string | undefined; // 64 hex characters or a JWK file
  name?: string | undefined;
}

export const HO_WITNESS: WitnessChoice = {
  url: HO_WITNESS_URL,
  keyHex: OTEL_WITNESS_PINNED_HEX,
  keyId: DEFAULT_WITNESS_KEY_ID,
  name: DEFAULT_WITNESS_NAME,
};

// Headless Oracle's witness with its key pinned, unless another is named. Another
// witness always needs its key: without one, any server could vouch for a changed log.
export function chooseWitness(o: WitnessOptions = {}, env: NodeJS.ProcessEnv = process.env): WitnessChoice | undefined {
  const url = o.url ?? env[URL_ENV];
  const key = o.key ?? env[KEY_ENV];
  const name = o.name ?? env[NAME_ENV];
  if (url === undefined && key === undefined && name === undefined) return undefined;
  if (url === undefined) throw new WitnessLogError(EXIT.usage, "A witness key or name was given without the witness's address (--witness <url>).");
  if (key === undefined) throw new WitnessLogError(EXIT.usage, "Another witness needs its public key: --witness-key <64 hex characters or a JWK file>.");
  try {
    const parsed = parseWitnessKeyArg(key);
    const base = checkWitnessBaseUrl(url);
    return { url: base, keyHex: parsed.raw.toString("hex"), keyId: parsed.jwkKid ?? DEFAULT_WITNESS_KEY_ID, name: name ?? DEFAULT_WITNESS_NAME };
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, (e as Error).message);
  }
}

export function witnessPubOf(w: WitnessChoice): WitnessPub {
  return { pubObj: witnessPubFromRaw(Buffer.from(w.keyHex, "hex")), hex: w.keyHex, id: w.keyId };
}

export interface LogId {
  kid: string;
  sessionId: string;
}

export function parseLogId(s: string): LogId {
  const m = /^([A-Za-z0-9_-]{43})\/(wl1-[A-Za-z0-9_-]{1,120})$/.exec(s.trim());
  if (m === null) throw new WitnessLogError(EXIT.usage, "That is not a log ID. It looks like <43 characters>/wl1-<letters and digits>.");
  return { kid: m[1]!, sessionId: m[2]! };
}

export interface Identity extends LogId {
  privateKey: KeyObject;
  witness: WitnessChoice;
}

export function stateDirFor(logPath: string): string {
  const p = resolve(logPath);
  return join(dirname(p), ".witness", basename(p));
}

const file = (dir: string, name: string) => join(dir, name);

function readJson(path: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(readFileSync(path, "utf8"));
  } catch (e) {
    throw new WitnessLogError(EXIT.unreadable, `${path} can't be read (${(e as Error).message}). Restore it from a backup; a new one would start a new record.`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new WitnessLogError(EXIT.unreadable, `${path} is damaged. Restore it from a backup.`);
  return v as Record<string, unknown>;
}

export function hasState(dir: string): boolean {
  return existsSync(file(dir, "key.json"));
}

export function loadIdentity(dir: string): Identity {
  const path = file(dir, "key.json");
  const o = readJson(path);
  const w = o["witness"] as Record<string, unknown> | undefined;
  try {
    const privateKey = createPrivateKey({ key: o["jwk"] as never, format: "jwk" });
    const kid = rfc7638Thumbprint(publicKeyFromPrivate(privateKey));
    const { sessionId } = parseLogId(`${kid}/${String(o["session_id"])}`);
    if (typeof w !== "object" || w === null || !/^[0-9a-f]{64}$/.test(String(w["key"]))) throw new Error("no witness");
    const witness = { url: checkWitnessBaseUrl(String(w["url"])), keyHex: String(w["key"]), keyId: String(w["key_id"]), name: String(w["name"]) };
    return { kid, sessionId, privateKey, witness };
  } catch {
    throw new WitnessLogError(EXIT.unreadable, `${path} is damaged. Restore it from a backup; a new one would start a new record.`);
  }
}

// A log's key and session from a secret kept elsewhere (an environment variable, a
// secret store), so that a container without a lasting disk goes on with the same
// log after a restart. The name keeps two logs under one secret apart.
function fromSecret(secret: string, name: string): { privateKey: KeyObject; sessionId: string } {
  if (Buffer.byteLength(secret, "utf8") < 32) throw new WitnessLogError(EXIT.usage, `${SECRET_ENV} must be at least 32 random characters. Make one with: openssl rand -hex 32`);
  const derive = (what: string) => createHmac("sha256", secret).update(`witness-log/1 ${what}\0${name}`, "utf8").digest();
  // RFC 8410: the fixed PKCS#8 prefix of an Ed25519 key, then its 32-byte seed.
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), derive("key")]);
  const h = derive("session").toString("hex");
  const uuid = `${h.slice(0, 8)}-${h.slice(8, 12)}-8${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
  return { privateKey: createPrivateKey({ key: der, format: "der", type: "pkcs8" }), sessionId: SESSION_PREFIX + uuid };
}

// The identity kept in `dir`, or the one the secret in the environment gives.
export function findIdentity(dir: string, choice?: WitnessChoice): Identity | undefined {
  if (hasState(dir)) return loadIdentity(dir);
  const secret = process.env[SECRET_ENV];
  if (secret === undefined) return undefined;
  const { privateKey, sessionId } = fromSecret(secret, basename(dir));
  return { kid: rfc7638Thumbprint(publicKeyFromPrivate(privateKey)), sessionId, privateKey, witness: choice ?? HO_WITNESS };
}

// The log's key, made on first use. A folder that holds receipts or leaves but no
// key is refused: a new key would quietly start a new record.
export function loadOrCreateIdentity(dir: string, choice: WitnessChoice | undefined, secret: string | undefined): { identity: Identity; created: boolean } {
  const derived = secret === undefined ? undefined : fromSecret(secret, basename(dir));
  if (!hasState(dir)) {
    if (derived === undefined && (existsSync(file(dir, "receipts.ndjson")) || existsSync(file(dir, "leaves")))) {
      throw new WitnessLogError(EXIT.unreadable, `${dir} has receipts but no key.json. Restore key.json; a new key would start a new record.`);
    }
    const { privateKey, sessionId } = derived ?? { privateKey: generateKeyPairSync("ed25519").privateKey, sessionId: SESSION_PREFIX + randomUUID() };
    writeIdentity(dir, privateKey, sessionId, choice ?? HO_WITNESS);
    // Keeps the key out of a commit made with `git add .`.
    const ignore = join(dirname(dir), ".gitignore");
    if (!existsSync(ignore)) writeFileSync(ignore, "*\n");
    return { identity: loadIdentity(dir), created: true };
  }
  const identity = loadIdentity(dir);
  if (derived !== undefined && derived.sessionId !== identity.sessionId) {
    throw new WitnessLogError(EXIT.usage, `${file(dir, "key.json")} was not made from ${SECRET_ENV}. Unset it for this log, or go back to the secret this log began with.`);
  }
  const none = readReceipts(dir).length === 0;
  if (choice !== undefined && (choice.url !== identity.witness.url || choice.keyHex !== identity.witness.keyHex || choice.name !== identity.witness.name)) {
    if (!none) throw new WitnessLogError(EXIT.usage, `This log already has receipts from the witness ${identity.witness.name} at ${identity.witness.url}. A log keeps its witness.`);
    writeIdentity(dir, identity.privateKey, identity.sessionId, choice);
    return { identity: loadIdentity(dir), created: true };
  }
  return { identity, created: false };
}

function writeIdentity(dir: string, privateKey: KeyObject, sessionId: string, w: WitnessChoice): void {
  const doc = {
    note: "Private. Whoever holds this file can put a false state of this log on record. Keep it out of git and out of anything you hand over.",
    session_id: sessionId,
    jwk: privateKey.export({ format: "jwk" }),
    witness: { url: w.url, key: w.keyHex, key_id: w.keyId, name: w.name },
    created_at: new Date().toISOString(),
  };
  replaceFile(dir, "key.json", JSON.stringify(doc, null, 2) + "\n");
}

// Written beside and renamed, so a stopped process never leaves half a file. The
// name is new each time and the file must not exist, so a planted link isn't followed.
// `flush`: on the disk before it returns.
export function replaceFile(dir: string, name: string, text: string | Buffer, flush = false): void {
  const tmp = file(dir, `${name}.${randomUUID()}`);
  try {
    writeFileSync(tmp, text, { mode: 0o600, flag: "wx", flush });
    renameSync(tmp, file(dir, name));
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

export function readReceipts(dir: string): WitnessReceipt[] {
  return parseRows(file(dir, "receipts.ndjson")) as WitnessReceipt[];
}

// The receipts at the end of the file, back to the first one for fewer than `entry`
// entries: the file is only added to, and a busy log's holds tens of thousands.
export function lastReceipts(dir: string, entry: number): WitnessReceipt[] {
  const path = file(dir, "receipts.ndjson");
  if (!existsSync(path)) return [];
  const fd = openSync(path, "r");
  try {
    const { size } = fstatSync(fd);
    for (let n = 1 << 16; ; n *= 8) {
      const b = Buffer.alloc(Math.min(n, size));
      const got = readSync(fd, b, 0, b.length, size - b.length);
      const from = n >= size ? 0 : b.indexOf(10) + 1;
      const rows = from === 0 && n < size ? [] : (parseRows(path, false, b.toString("utf8", from, got)) as WitnessReceipt[]);
      if (n >= size || Number(rows[0]?.["count"]) < entry) return rows;
    }
  } finally {
    closeSync(fd);
  }
}

// How much of a file was compared or verified: its first `bytes` bytes, by their hash.
export interface Prefix {
  bytes: number;
  sha256: string;
}

export function hashOf(b: Buffer): string {
  return createHash("sha256").update(b).digest("hex");
}

// receipts.ndjson for the process that adds to it. Receipts that were verified before,
// as `sealed` says, needn't be again.
export class ReceiptFile {
  readonly all: WitnessReceipt[];
  readonly verified: number;
  private readonly hash: Hash;
  private bytes: number;

  constructor(
    private readonly dir: string,
    sealed?: Prefix & { count: number },
  ) {
    const path = file(dir, "receipts.ndjson");
    const b = existsSync(path) ? readFileSync(path) : Buffer.alloc(0);
    this.all = parseRows(path, false, b.toString("utf8")) as WitnessReceipt[];
    this.hash = createHash("sha256").update(b);
    this.bytes = b.length;
    this.verified = sealed !== undefined && sealed.bytes <= b.length && hashOf(b.subarray(0, sealed.bytes)) === sealed.sha256 ? sealed.count : 0;
  }

  add(r: WitnessReceipt): void {
    const text = Buffer.from(appendRow(this.dir, "receipts.ndjson", r), "utf8");
    this.hash.update(text);
    this.bytes += text.length;
    this.all.push(r);
  }

  get seal(): Prefix & { count: number } {
    return { bytes: this.bytes, sha256: this.hash.copy().digest("hex"), count: this.all.length };
  }
}

export function readRows(dir: string, name: string): Record<string, unknown>[] {
  return parseRows(file(dir, name));
}

// What a log's owner handed over: receipts, and Bitcoin proofs, each of which holds
// its receipt too.
export function parseEvidence(path: string): { receipts: WitnessReceipt[]; proofs: Record<string, unknown>[] } {
  const receipts: WitnessReceipt[] = [];
  const proofs: Record<string, unknown>[] = [];
  const have = new Set<unknown>();
  for (const v of parseRows(path, true)) {
    const proof = v["type"] === "witness.anchor-proof/1";
    if (proof) proofs.push(v);
    const r = proof ? v["receipt"] : v;
    if (typeof r !== "object" || r === null || Array.isArray(r)) throw new WitnessLogError(EXIT.unreadable, `${path} holds a Bitcoin proof without its receipt.`);
    const sig = (r as WitnessReceipt)["signature"];
    if (sig !== undefined && have.has(sig)) continue;
    have.add(sig);
    receipts.push(r as WitnessReceipt);
  }
  return { receipts, proofs };
}

function parseRows(path: string, whole = false, text?: string): Record<string, unknown>[] {
  if (text === undefined && !existsSync(path)) return [];
  const lines = (text ?? readFileSync(path, "utf8")).split("\n");
  const out: Record<string, unknown>[] = [];
  lines.forEach((l, i) => {
    if (l.trim() === "") return;
    let v: unknown;
    try {
      v = JSON.parse(l);
    } catch {
      // The last line of a file a process was stopped while writing: the witness
      // still holds that receipt.
      if (i === lines.length - 1 && !whole) return;
      throw new WitnessLogError(EXIT.unreadable, `${path} line ${i + 1} is damaged. Remove that line or restore the file; the witness still holds its own copy.`);
    }
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new WitnessLogError(EXIT.unreadable, `${path} line ${i + 1} is not a receipt.`);
    out.push(v as Record<string, unknown>);
  });
  return out;
}

// Returns what was written.
export function appendRow(dir: string, name: string, r: object): string {
  const path = file(dir, name);
  let lead = "";
  if (existsSync(path)) {
    const fd = openSync(path, "r");
    try {
      const size = fstatSync(fd).size;
      const last = Buffer.alloc(1);
      if (size > 0 && readSync(fd, last, 0, 1, size - 1) === 1 && last[0] !== 10) lead = "\n";
    } finally {
      closeSync(fd);
    }
  }
  const text = lead + JSON.stringify(r) + "\n";
  appendFileSync(path, text, { mode: 0o600 });
  return text;
}

// Where a log stands. Files are known by fileId, so that a rotation is told apart from a
// rewritten log.
export interface Place {
  // The current file, and the number of entries before it.
  start: number;
  file: string | null;
  // Files seen at the log's path since, oldest first: the current one isn't read to its
  // end yet.
  next: string[];
  // Where the files before the current one start, oldest first; the last 50.
  starts: number[];
  // How far the log, the receipts and the hashes beside them were found to agree. It
  // counts only with a MAC under the log's own key: whoever edits the log and this file
  // without that key makes the whole log be compared again.
  sealed?: Sealed | undefined;
  // When everything the witness holds was last asked for, and when the log, its hashes
  // and its receipts were last compared from their first byte.
  askedAll: number;
  comparedAll: number;
}

export interface Sealed {
  entries: number;
  root: string;
  read: Prefix; // the current file, up to its last newline
  receipts: Prefix & { count: number };
}

export function readPlace(dir: string, id?: Identity): Place {
  const path = file(dir, "state.json");
  if (!existsSync(path)) return { start: 0, file: null, next: [], starts: [], askedAll: 0, comparedAll: 0 };
  const { mac, ...o } = readJson(path);
  const n = o["segment_start"];
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new WitnessLogError(EXIT.unreadable, `${path} is damaged.`);
  const place = { start: n, file: typeof o["file"] === "string" ? o["file"] : null };
  if (id === undefined || mac !== macOf(id, o)) return { ...place, next: [], starts: [], askedAll: 0, comparedAll: 0 };
  return { ...place, next: o["next"] as string[], starts: o["starts"] as number[], sealed: o["sealed"] as Sealed | undefined, askedAll: o["asked_all"] as number, comparedAll: o["compared_all"] as number };
}

export function writePlace(dir: string, id: Identity, p: Place): void {
  const o = { segment_start: p.start, file: p.file, next: p.next, starts: p.starts.slice(-50), sealed: p.sealed, asked_all: p.askedAll, compared_all: p.comparedAll };
  replaceFile(dir, "state.json", JSON.stringify({ ...o, mac: macOf(id, o) }) + "\n", true);
}

function macOf(id: Identity, o: object): string {
  const key = createHmac("sha256", id.privateKey.export({ format: "der", type: "pkcs8" })).update("witness-log/1 state").digest();
  return createHmac("sha256", key).update(JSON.stringify(o)).digest("hex");
}

// Which receipt's Bitcoin proof is wanted next, and when to ask. Losing it costs
// nothing but time.
export interface ProofState {
  signature: string;
  askAt: number;
}

export function readProofState(dir: string): ProofState | null {
  try {
    const o = JSON.parse(readFileSync(file(dir, "proof-wanted.json"), "utf8")) as Record<string, unknown>;
    return typeof o["signature"] === "string" && typeof o["ask_at"] === "number" ? { signature: o["signature"], askAt: o["ask_at"] } : null;
  } catch {
    return null;
  }
}

export function writeProofState(dir: string, s: ProofState | null): void {
  if (s === null) rmSync(file(dir, "proof-wanted.json"), { force: true });
  else replaceFile(dir, "proof-wanted.json", JSON.stringify({ signature: s.signature, ask_at: s.askAt }) + "\n");
}

// Tells other processes using the log why the one that asks for receipts stopped.
export function writeStopped(dir: string, e: WitnessLogError | null): void {
  if (e === null) rmSync(file(dir, "stopped.json"), { force: true });
  else replaceFile(dir, "stopped.json", JSON.stringify({ exit: e.exit, message: e.message }) + "\n");
}

export function readStopped(dir: string): WitnessLogError | null {
  try {
    const o = JSON.parse(readFileSync(file(dir, "stopped.json"), "utf8")) as { exit: number; message: string };
    return new WitnessLogError(o.exit, o.message);
  } catch {
    return null;
  }
}

// How often a log may ask, kept on disk so that every process using the log shares
// it. Returns 0 and takes a turn when a request may go now, else the wait in ms.
export function takeTurn(dir: string, burst: number, refillMs: number, now = Date.now()): number {
  let turns = burst;
  let at = now;
  try {
    const o = JSON.parse(readFileSync(file(dir, "pace.json"), "utf8")) as Record<string, unknown>;
    if (typeof o["turns"] === "number" && typeof o["at"] === "number" && o["at"] <= now) {
      const gained = Math.floor((now - o["at"]) / refillMs);
      turns = Math.min(burst, o["turns"] + gained);
      at = turns === burst ? now : o["at"] + gained * refillMs;
    }
  } catch {
    /* none yet, or damaged: start full */
  }
  if (turns < 1) return at + refillMs - now;
  replaceFile(dir, "pace.json", JSON.stringify({ turns: turns - 1, at }) + "\n");
  return 0;
}

// Gives a turn back: the request it was for stored nothing.
export function returnTurn(dir: string, burst: number): void {
  try {
    const o = JSON.parse(readFileSync(file(dir, "pace.json"), "utf8")) as { turns: number; at: number };
    replaceFile(dir, "pace.json", JSON.stringify({ turns: Math.min(burst, o.turns + 1), at: o.at }) + "\n");
  } catch {
    /* none kept */
  }
}

// What the witness said the account's plan allows a day, for a day. Null when it isn't
// known for this key.
export function readQuota(dir: string, key: string, now = Date.now()): number | null {
  try {
    const o = JSON.parse(readFileSync(file(dir, "quota.json"), "utf8")) as { key: string; quota: number; at: number };
    return o.key === hashOf(Buffer.from(key)).slice(0, 16) && o.at <= now && now - o.at < 86_400_000 && Number.isSafeInteger(o.quota) && o.quota > 0 ? o.quota : null;
  } catch {
    return null;
  }
}

export function writeQuota(dir: string, key: string, quota: number): void {
  replaceFile(dir, "quota.json", JSON.stringify({ key: hashOf(Buffer.from(key)).slice(0, 16), quota, at: Date.now() }) + "\n");
}

// One process at a time asks for receipts. The lock names its process. A process on
// the same machine is looked up; one elsewhere (another container on the same
// volume) is taken for gone when it hasn't touched the lock for STALE_MS.
const TOUCH_MS = 2_000;
const STALE_MS = 10_000;
// Shared by every copy of this module in the process.
const HELD = Symbol.for("chirindo.witness-log.held");
const mineNow: Set<string> = ((globalThis as Record<symbol, unknown>)[HELD] ??= new Set<string>()) as Set<string>;

function here(): string {
  let ns = "";
  try {
    ns = readlinkSync("/proc/self/ns/pid"); // containers of one pod share a host name, not this
  } catch {
    /* not Linux */
  }
  return `${hostname()}/${ns}`.replace(/\s/g, "_");
}

function startOf(pid: number): string {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19] ?? "";
  } catch {
    return "";
  }
}

function abandoned(held: string, touchedAt: number): boolean {
  const [pidText, token, host, start] = held.split(" ");
  const pid = Number(pidText);
  if (host !== here() || !Number.isInteger(pid) || pid < 1) return Date.now() - touchedAt > STALE_MS;
  if (pid === process.pid && mineNow.has(token!)) return false;
  try {
    process.kill(pid, 0);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "EPERM") return true;
  }
  const now = startOf(pid);
  if (now !== "" && start) return now !== start; // the number was used again
  // This process's own number, not taken by this thread, on a system that doesn't
  // tell start times: another thread, or an earlier process.
  return pid === process.pid && Date.now() - touchedAt > STALE_MS;
}

export interface Lock {
  touch(): void;
  // False once another process has taken over, after this one stood still too long.
  mine(): boolean;
  release(): void;
}

// The lock, or null while another process holds it.
export function tryLock(dir: string): Lock | null {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = file(dir, "lock");
  const token = randomUUID();
  const mine = `${process.pid} ${token} ${here()} ${startOf(process.pid)}`;
  for (let i = 0; i < 20; i++) {
    try {
      writeFileSync(path, mine, { flag: "wx", mode: 0o600 });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      let held: string;
      let touchedAt: number;
      try {
        held = readFileSync(path, "utf8");
        touchedAt = statSync(path).mtimeMs;
      } catch {
        continue; // released in between
      }
      if (!abandoned(held, touchedAt)) return null;
      // Moved aside first, so that only one process removes it. If it turns out to be
      // someone's new lock, it goes back unless a third one was faster.
      const aside = `${path}.${randomUUID()}`;
      try {
        renameSync(path, aside);
        if (readFileSync(aside, "utf8") !== held) linkSync(aside, path);
      } catch {
        /* another process was first */
      }
      rmSync(aside, { force: true });
      continue;
    }
    mineNow.add(token);
    const touch = (): void => {
      try {
        const t = new Date();
        utimesSync(path, t, t);
      } catch {
        /* gone */
      }
    };
    const timer = setInterval(touch, TOUCH_MS);
    timer.unref();
    return {
      touch,
      mine: () => {
        try {
          return readFileSync(path, "utf8") === mine;
        } catch {
          return false;
        }
      },
      release: () => {
        clearInterval(timer);
        mineNow.delete(token);
        try {
          if (readFileSync(path, "utf8") === mine) rmSync(path);
        } catch {
          /* already gone */
        }
      },
    };
  }
  return null;
}

export async function takeLock(dir: string, waitMs: number): Promise<Lock> {
  const deadline = Date.now() + waitMs;
  for (;;) {
    const l = tryLock(dir);
    if (l !== null) return l;
    if (Date.now() >= deadline) throw new WitnessLogError(EXIT.waiting, "Another process is already getting receipts for this log (for example `witness --follow`, or your service). It covers new entries by itself, so there is nothing to do here.");
    await new Promise((r) => setTimeout(r, 50));
  }
}
