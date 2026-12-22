// What a witnessed log keeps beside itself, in <folder of the log>/.witness/<log name>/:
//
//   key.json         the log's own signing key and its witness. Private (0600).
//   leaves           32 bytes per entry: its leaf hash. No log content.
//   receipts.ndjson  every signed witness receipt, one per line.
//   state.json       at which entry the current log file starts (rotation).
//   lock             held by the one process that writes.
//
// Losing `leaves` costs the receipts of single entries that are no longer in the
// log file. Losing key.json ends the log ID: receipts already given still verify.

import { createHmac, createPrivateKey, generateKeyPairSync, randomUUID, type KeyObject } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  existsSync,
  fstatSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
  writeSync,
} from "node:fs";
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

export const EXIT = { ok: 0, usage: 2, unreachable: 3, unreadable: 4, waiting: 5, changed: 10, shorter: 11 } as const;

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
// key.json is written last, after `restore` put back the receipts of a log that this
// secret already has, so a process stopped in between starts over.
export async function loadOrCreateIdentity(
  dir: string,
  choice: WitnessChoice | undefined,
  secret: string | undefined,
  restore: (identity: Identity) => Promise<number>,
): Promise<{ identity: Identity; created: boolean }> {
  const derived = secret === undefined ? undefined : fromSecret(secret, basename(dir));
  if (!hasState(dir)) {
    if (derived === undefined && (existsSync(file(dir, "receipts.ndjson")) || existsSync(file(dir, "leaves")))) {
      throw new WitnessLogError(EXIT.unreadable, `${dir} has receipts but no key.json. Restore key.json; a new key would start a new record.`);
    }
    const w = choice ?? HO_WITNESS;
    const { privateKey, sessionId } = derived ?? { privateKey: generateKeyPairSync("ed25519").privateKey, sessionId: SESSION_PREFIX + randomUUID() };
    const doc = {
      note: "Private. Whoever holds this file can put a false state of this log on record. Keep it out of git and out of anything you hand over.",
      session_id: sessionId,
      jwk: privateKey.export({ format: "jwk" }),
      witness: { url: w.url, key: w.keyHex, key_id: w.keyId, name: w.name },
      created_at: new Date().toISOString(),
    };
    let held = 0;
    if (derived !== undefined) {
      rmSync(file(dir, "receipts.ndjson"), { force: true });
      held = await restore({ kid: rfc7638Thumbprint(publicKeyFromPrivate(privateKey)), sessionId, privateKey, witness: w });
    }
    writeFileSync(file(dir, "key.json"), JSON.stringify(doc, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    // Keeps the key out of a commit made with `git add .`.
    const ignore = join(dirname(dir), ".gitignore");
    if (!existsSync(ignore)) writeFileSync(ignore, "*\n");
    return { identity: loadIdentity(dir), created: held === 0 };
  }
  const identity = loadIdentity(dir);
  if (derived !== undefined && derived.sessionId !== identity.sessionId) {
    throw new WitnessLogError(EXIT.usage, `${file(dir, "key.json")} was not made from ${SECRET_ENV}. Unset it for this log, or go back to the secret this log began with.`);
  }
  if (choice !== undefined && (choice.url !== identity.witness.url || choice.keyHex !== identity.witness.keyHex || choice.name !== identity.witness.name)) {
    throw new WitnessLogError(EXIT.usage, `This log already uses the witness ${identity.witness.name} at ${identity.witness.url}. A log keeps its witness.`);
  }
  return { identity, created: false };
}

export function readLeaves(dir: string): Buffer[] {
  const path = file(dir, "leaves");
  if (!existsSync(path)) return [];
  const b = readFileSync(path);
  // A process stopped in the middle of a write leaves part of a hash: it is
  // dropped here and cut off by the next append.
  const out: Buffer[] = [];
  for (let at = 0; at + 32 <= b.length; at += 32) out.push(b.subarray(at, at + 32));
  return out;
}

export function appendLeaves(dir: string, known: number, leaves: readonly Buffer[]): void {
  if (leaves.length === 0) return;
  const fd = openSync(file(dir, "leaves"), existsSync(file(dir, "leaves")) ? "r+" : "w+", 0o600);
  try {
    const size = fstatSync(fd).size;
    if (size < known * 32) throw new WitnessLogError(EXIT.unreadable, `${file(dir, "leaves")} got shorter while in use.`);
    if (size > known * 32) ftruncateSync(fd, known * 32);
    writeSync(fd, Buffer.concat(leaves), 0, leaves.length * 32, known * 32);
  } finally {
    closeSync(fd);
  }
}

export function readReceipts(dir: string): WitnessReceipt[] {
  return parseReceipts(file(dir, "receipts.ndjson"));
}

export function parseReceipts(path: string): WitnessReceipt[] {
  if (!existsSync(path)) return [];
  const lines = readFileSync(path, "utf8").split("\n");
  const out: WitnessReceipt[] = [];
  lines.forEach((l, i) => {
    if (l.trim() === "") return;
    let v: unknown;
    try {
      v = JSON.parse(l);
    } catch {
      // The last line of a file a process was stopped while writing: the witness
      // still holds that receipt.
      if (i === lines.length - 1) return;
      throw new WitnessLogError(EXIT.unreadable, `${path} line ${i + 1} is damaged. Remove that line or restore the file; the witness still holds its own copy.`);
    }
    if (typeof v !== "object" || v === null || Array.isArray(v)) throw new WitnessLogError(EXIT.unreadable, `${path} line ${i + 1} is not a receipt.`);
    out.push(v as WitnessReceipt);
  });
  return out;
}

export function appendReceipt(dir: string, r: WitnessReceipt): void {
  const path = file(dir, "receipts.ndjson");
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
  appendFileSync(path, lead + JSON.stringify(r) + "\n", { mode: 0o600 });
}

export function readSegmentStart(dir: string): number {
  const path = file(dir, "state.json");
  if (!existsSync(path)) return 0;
  const n = readJson(path)["segment_start"];
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) throw new WitnessLogError(EXIT.unreadable, `${path} is damaged.`);
  return n;
}

export function writeSegmentStart(dir: string, n: number): void {
  const tmp = file(dir, "state.json.tmp");
  writeFileSync(tmp, JSON.stringify({ segment_start: n }) + "\n", { mode: 0o600 });
  renameSync(tmp, file(dir, "state.json"));
}

// One writer per log. The lock names its process, so one left behind by a
// process that has ended is taken over.
export async function takeLock(dir: string, waitMs: number): Promise<() => void> {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = file(dir, "lock");
  const mine = `${process.pid} ${randomUUID()}`;
  const deadline = Date.now() + waitMs;
  for (;;) {
    try {
      writeFileSync(path, mine, { flag: "wx", mode: 0o600 });
      return () => {
        try {
          if (readFileSync(path, "utf8") === mine) rmSync(path);
        } catch {
          /* already gone */
        }
      };
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    }
    let held = "";
    try {
      held = readFileSync(path, "utf8");
    } catch {
      continue; // released in between
    }
    const pid = Number(held.split(" ")[0]);
    if (Number.isInteger(pid) && pid > 0 && !alive(pid)) {
      // Moved aside first, so two processes can't both remove a lock and one of
      // them remove the other's new one.
      const aside = `${path}.${randomUUID()}`;
      try {
        renameSync(path, aside);
        if (readFileSync(aside, "utf8") !== held) renameSync(aside, path);
        else rmSync(aside);
      } catch {
        /* another process was first */
      }
      continue;
    }
    if (Date.now() >= deadline) {
      throw new WitnessLogError(EXIT.unreadable, `Another process (${held.split(" ")[0] || "unknown"}) is writing receipts for this log. If none is running, delete ${path}.`);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

function alive(pid: number): boolean {
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}
