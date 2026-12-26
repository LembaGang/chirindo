// What a witnessed log keeps beside itself, in <folder of the log>/.witness/<log name>/:
//
//   key.json         the log's own signing key, its reading key and its witness. Private (0600).
//   leaves, tree     the hashes of the log's entries: see store.ts.
//   state.json       which file is the log's current one, at which entry it starts, and
//                    how far everything here was compared: see Place.
//   stopped.json     why this log gets no more receipts, while that is so.
//   closed.json      the log that this one goes on in.
//   pace.json        how many receipts this log may still ask for right now.
//   quota.json       how many a day the account's plan allows, as the witness says.
//   lock             held by the one process that asks for receipts.
//
// The receipts are in the proof file, <log name>.witness beside the log: see prooffile.ts.
//
// Losing `leaves` (and `tree`, which is made from it) costs the receipts of single entries that are no longer in the
// log file. Losing key.json ends the log ID: receipts already given still verify.

import { createHash, createHmac, createPrivateKey, generateKeyPairSync, randomBytes, randomUUID, type KeyObject } from "node:crypto";
import {
  accessSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fchownSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { hostname, userInfo } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { checkWitnessBaseUrl, parseWitnessKeyArg } from "../witness.js";
import { clock, longAgo, sleep } from "./clock.js";
import { pause } from "./limit.js";
import { HEADLESS_ORACLE, type PinnedWitness } from "./pins.js";
import { addTo, readKeyLines, readNotice, type Erased } from "./erased.js";
import { inCommand, quoted, quotedTo } from "./say.js";
import { SESSION_ID, SaltSource, checkHeader, checkLogName, keysFromSecret, logIdOf, makeHeader, readingKeyHash, sessionIdOf, wholeTree, type LogHeader } from "./seal.js";
import { HEX32, TAGGED, keyHash, keyHex, thumbprint } from "./signed.js";

export const URL_ENV = "CHIRINDO_WITNESS_URL";
export const KEY_ENV = "CHIRINDO_WITNESS_KEY";
export const NAME_ENV = "CHIRINDO_WITNESS_NAME";
export const NEXT_ENV = "CHIRINDO_WITNESS_NEXT_KEY";
export const SECRET_ENV = "CHIRINDO_LOG_SECRET";
export const LOG_NAME_ENV = "CHIRINDO_LOG_NAME";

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

// See limit.ts.
export class TooLong extends WitnessLogError {
  constructor(seconds: number) {
    super(EXIT.unreadable, `NOT CHECKED to the end: this takes more than ${seconds} seconds of computing. A check stops there, so that a stranger's files can't keep it busy. If you expect these, check them on the command line with: --no-limits.`);
  }
}

// Opens a file that somebody named, or that lies where one is looked for: a pipe or a device
// would keep whoever reads it waiting, or never end.
export function openOrdinary(path: string): number {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK);
  if (fstatSync(fd).isFile()) return fd;
  closeSync(fd);
  throw new WitnessLogError(EXIT.usage, `Can't read ${quoted(path)}: it is no ordinary file. Only those are read.`);
}

// What a file in a log's private folder says. The folder can have come with a log from somewhere else.
const MAX_KEPT = 1 << 25;
export function readKept(path: string, most = MAX_KEPT): string {
  const fd = openOrdinary(path);
  try {
    if (fstatSync(fd).size > most) throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} holds more than ${most >> 20} MB, and no file that this package made there does.`);
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

// This user may not do with a log's files what the command needs. Not a WitnessLogError, which can
// also say that the log itself is in use.
export class NotOurs extends Error {
  constructor(path: string, what: string) {
    const { uid } = statOrNull(path) ?? {};
    const me = process.geteuid?.() ?? 0;
    // Its owner, or root, is refused for another reason than whose it is.
    const marked = uid !== undefined && (uid === me || me === 0);
    super(
      marked
        ? `NOT DONE: ${quoted(path)} can't be used like that (EPERM), though this runs as ${userName(me)}. It or its folder may be marked so that nobody changes it: lsattr shows an i then, and chattr -i takes that away. Nothing was changed or sent.`
        : `NOT DONE: ${quoted(path)} ${uid === undefined ? "is in a folder that this user may not look into" : `belongs to the user ${userName(uid)}, and this runs as ${userName(me)}, who ${what}`}. Nothing was changed or sent. ` +
            `Run it as the user that the log's files belong to${uid === undefined ? "" : `, for example with: sudo -u ${uid === 0 ? "root" : (nameOf(uid) ?? `'#${uid}'`)} chirindo witness ...`}. When the log and its private folder belong to different users, run it as root.`,
    );
  }
}

export function statOrNull(path: string): Stats | null {
  try {
    return statSync(path);
  } catch {
    return null;
  }
}

function nameOf(uid: number): string | undefined {
  try {
    if (uid === process.geteuid?.()) return userInfo().username;
    return readFileSync("/etc/passwd", "utf8").split("\n").map((l) => l.split(":")).find((f) => f[2] === String(uid))?.[0];
  } catch {
    return undefined;
  }
}
const userName = (uid: number): string => (nameOf(uid) === undefined ? `number ${uid}` : `${quoted(nameOf(uid))} (${uid})`);

// One table: usage texts, README and spec say the same.
export const EXIT = { ok: 0, usage: 2, unreachable: 3, unreadable: 4, waiting: 5, readingKey: 6, offline: 7, overdue: 8, quiet: 9, changed: 10, shorter: 11, erased: 12 } as const;

const WORST_FIRST = [EXIT.changed, EXIT.shorter, EXIT.usage, EXIT.unreadable, EXIT.readingKey, EXIT.unreachable, EXIT.quiet, EXIT.erased, EXIT.waiting, EXIT.overdue, EXIT.offline] as const;
export const worst = (...exits: readonly number[]): number => WORST_FIRST.find((e) => exits.includes(e)) ?? EXIT.ok;

// A witness by its address and its keys.
export type WitnessChoice = PinnedWitness;

export interface WitnessOptions {
  url?: string | undefined;
  key?: string | undefined; // 64 hex characters or a JWK file
  name?: string | undefined;
  // "sha256:" and the hash of the key it will use after this one.
  next?: string | undefined;
}

const NAME = /^[^\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,200}$/u;

// Headless Oracle's witness with its keys pinned (undefined), unless another is named.
// Another witness always needs its key: without one, any server could vouch for a changed log.
export function chooseWitness(o: WitnessOptions = {}, env: NodeJS.ProcessEnv = process.env): WitnessChoice | undefined {
  const url = o.url ?? env[URL_ENV];
  const key = o.key ?? env[KEY_ENV];
  const name = o.name ?? env[NAME_ENV];
  const next = o.next ?? env[NEXT_ENV];
  if (url === undefined && key === undefined && name === undefined && next === undefined) return undefined;
  if (url === undefined) throw new WitnessLogError(EXIT.usage, "A witness key or name was given without the witness's address (--witness <url>).");
  if (key === undefined) throw new WitnessLogError(EXIT.usage, "Another witness needs its public key: --witness-key <64 hex characters or a JWK file>.");
  if (name !== undefined && !NAME.test(name)) throw new WitnessLogError(EXIT.usage, "--witness-name takes 1 to 200 characters without control characters.");
  if (next !== undefined && !TAGGED.test(next)) throw new WitnessLogError(EXIT.usage, "--witness-next-key takes sha256: and 64 hex characters, as the witness published it.");
  try {
    if (!/^[0-9a-f]{64}$/i.test(key) && statSync(key, { throwIfNoEntry: false })?.isFile() === false) throw new Error("--witness-key names no ordinary file");
    const parsed = parseWitnessKeyArg(key);
    return { name: name ?? HEADLESS_ORACLE.name, url: checkWitnessBaseUrl(url), keys: [{ id: parsed.jwkKid ?? "", hex: parsed.raw.toString("hex") }], next: next ?? null };
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, `The witness you named can't be used: ${quotedTo(400, (e as Error).message)}.`);
  }
}

export interface LogId {
  kid: string;
  sessionId: string;
}

export function parseLogId(s: string): LogId {
  const m = /^([A-Za-z0-9_-]{43})\/([A-Za-z0-9_-]{1,128})$/.exec(s.trim());
  if (m === null || !SESSION_ID.test(m[2]!)) throw new WitnessLogError(EXIT.usage, "That is not a log ID. It looks like <43 characters>/wl1-<43 characters>.");
  return { kid: m[1]!, sessionId: m[2]! };
}

export interface Identity extends LogId {
  logId: string;
  header: LogHeader;
  privateKey: KeyObject;
  // Its reading key, or once a later version has erased an entry what is left of it: the keys of all others.
  salts: SaltSource;
  erased: Map<number, Erased>;
  // Its name under the secret in the environment, when it was made from one.
  secretName?: string;
  // The log that it goes on from, by its path.
  before?: string;
  witness: WitnessChoice;
}

export function stateDirFor(logPath: string): string {
  const p = resolve(logPath);
  return join(dirname(p), ".witness", basename(p));
}

const file = (dir: string, name: string) => join(dir, name);

// A path as it is on the disk, also when only its folder is there yet.
export function realPath(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    try {
      return join(realpathSync(dirname(resolve(path))), basename(path));
    } catch {
      return resolve(path);
    }
  }
}

// Whether a path leads into a log's private folder.
export const isPrivate = (path: string): boolean => realPath(path).split(sep).includes(".witness");

// Nothing may write a log's entries into the files that this package keeps for one.
export function mustBeALog(path: string): void {
  const real = realPath(path);
  const of = real.slice(0, -".witness".length);
  let proofs = real.endsWith(".witness") && (existsSync(of) || hasState(stateDirFor(of)));
  if (!proofs && real.endsWith(".witness") && statSync(real, { throwIfNoEntry: false })?.isFile() === true) {
    const fd = openSync(real, "r");
    const b = Buffer.alloc(24);
    proofs = b.subarray(0, readSync(fd, b, 0, 24, 0)).toString("latin1") === '{"type":"witness.log/1",';
    closeSync(fd);
  }
  if (proofs || isPrivate(path)) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(path)} is ${proofs ? "a log's proof file" : "in the private folder of a log"}, and no log.`);
}

const wayOut = (path: string): string =>
  basename(path) === "closed.json" ? "It said that this log has ended, or is being ended. Move it away, and run chirindo witness successor again with the logs and options that you gave: it finds what was done." : "Restore it from a backup; a new one would start a new record.";

function readJson(path: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(readKept(path));
  } catch (e) {
    if (denied(e)) throw new NotOurs(path, "may not read it");
    if (e instanceof WitnessLogError) throw e;
    throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} can't be read (${e instanceof SyntaxError ? "it is not JSON" : (e as NodeJS.ErrnoException).code ?? (e as Error).message}). ${wayOut(path)}`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} is damaged. ${wayOut(path)}`);
  return v as Record<string, unknown>;
}

// A later version of the package has erased entries of a log, and this one would spoil what that did.
export const tooOld = (what: string, more: string): WitnessLogError =>
  new WitnessLogError(EXIT.unreadable, `UPDATE THE PACKAGE: ${what}. This version can check such a log, and not go on with it: npx -y @headlessoracle/chirindo@latest. ${more}`);

// Before anything is written.
export function mayGoOn(dir: string): void {
  if (hasState(dir) && (loadIdentity(dir).erased.size > 0 || existsSync(file(dir, "erasing.json")))) throw tooOld("a later version of it has erased entries of this log", "Nothing was written or sent.");
}

export function hasState(dir: string): boolean {
  return existsSync(file(dir, "key.json"));
}

// Refuses when another user keeps the log's private folder to itself: without this it would look
// as if there were none.
export function mayLookInto(dir: string): void {
  try {
    statSync(file(dir, "key.json"));
  } catch (e) {
    if (denied(e)) throw new NotOurs(statOrNull(dir) === null ? dirname(dir) : dir, "may not look into it");
  }
}

// For the system names no file when there is no room for one that is open already.
export function named<T>(path: string, act: () => T): T {
  try {
    return act();
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    if (typeof err.code === "string") err.path ??= path;
    throw e;
  }
}

const denied = (e: unknown): boolean => ["EACCES", "EPERM"].includes((e as NodeJS.ErrnoException).code ?? "");

function mayUse(path: string, how: number): void {
  try {
    accessSync(path, how);
  } catch (e) {
    if (denied(e)) throw new NotOurs(path, (how & constants.W_OK) !== 0 ? "may not write it" : "may not read it");
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
}
export const mayWrite = (path: string): void => mayUse(path, constants.W_OK);

// Gives a file that was just made the owner of the one whose place it takes, or of the folder
// it is in, whoever runs the command: root with sudo, for example. The log's own program has
// to go on with it. Throws when that can't be done.
export function belongTo(fd: number, like: Stats): void {
  const st = fstatSync(fd);
  if (process.geteuid === undefined || (st.uid === like.uid && st.gid === like.gid)) return;
  try {
    fchownSync(fd, like.uid, like.gid);
  } catch (e) {
    if (st.uid !== like.uid) throw e; // its group alone costs nobody a file
  }
}

// Makes a file for whoever `like` belongs to. Never through a link that somebody put there.
export function makeFile(path: string, like: Stats | null, mode = 0o600): void {
  const fd = openSync(path, "wx", mode);
  try {
    fchmodSync(fd, mode);
    if (like !== null) belongTo(fd, like);
  } catch (e) {
    rmSync(path, { force: true });
    throw e;
  } finally {
    closeSync(fd);
  }
}

// A log's private folder, for the user that the log belongs to, or the folder it is in: root may run the
// first command for it.
function makeDir(dir: string): void {
  const folder = dirname(dirname(dir));
  const log = lstatSync(join(folder, basename(dir)), { throwIfNoEntry: false });
  for (const d of [dirname(dir), dir]) {
    if (existsSync(d)) continue;
    mkdirSync(d, { recursive: true, mode: 0o700 });
    if (process.geteuid?.() !== 0) continue;
    const fd = openSync(d, constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      belongTo(fd, log?.isFile() === true ? log : statSync(folder));
    } finally {
      closeSync(fd);
    }
  }
}

export function loadIdentity(dir: string): Identity {
  const path = file(dir, "key.json");
  const o = readJson(path);
  try {
    const header = checkHeader(o["header"]);
    const privateKey = createPrivateKey({ key: o["jwk"] as never, format: "jwk" });
    const readingKey = Buffer.from(String(o["reading_key"]), "hex");
    const whole = o["reading_keys"] === undefined;
    if (thumbprint(keyHex(privateKey)) !== header.kid || (whole && (!HEX32.test(String(o["reading_key"])) || readingKeyHash(readingKey) !== header.reading_key_sha256))) throw new Error("its keys aren't the header's");
    const witness = readWitness(o["witness"]);
    return {
      kid: header.kid, sessionId: sessionIdOf(header), logId: logIdOf(header), header, privateKey, witness,
      ...(whole ? { salts: new SaltSource([wholeTree(readingKey)]), erased: new Map<number, Erased>() } : readKeyLines(o["reading_keys"], header)),
      ...(typeof o["secret_name"] === "string" ? { secretName: o["secret_name"] } : {}),
      ...(typeof o["before"] === "string" ? { before: o["before"] } : {}),
    };
  } catch (e) {
    if (e instanceof TooLong) throw e;
    throw new WitnessLogError(EXIT.unreadable, `${quoted(path)} is damaged. Restore it from a backup; a new one would start a new record.`);
  }
}

// Headless Oracle's keys are never kept beside a log: those of the version in use count.
function readWitness(v: unknown): WitnessChoice {
  const w = v as { name: string; url: string; keys?: { id: string; hex: string }[]; next?: string | null };
  if (w.keys === undefined && w.name === HEADLESS_ORACLE.name && w.url === HEADLESS_ORACLE.url) return HEADLESS_ORACLE;
  if (typeof w.name !== "string" || !NAME.test(w.name) || !Array.isArray(w.keys) || w.keys.length === 0 || !w.keys.every((k) => typeof k.id === "string" && HEX32.test(k.hex))) throw new Error("no witness");
  return { name: w.name, url: checkWitnessBaseUrl(w.url), keys: w.keys, next: w.next ?? null };
}

const samePlace = (a: WitnessChoice, b: WitnessChoice): boolean => a.url === b.url && a.name === b.name;

// A log keeps its witness. The key and the pledge that somebody names for it have to be those
// it began with, or ones that a change in its proof file led to.
function keepsWitness(dir: string, had: WitnessChoice, named: WitnessChoice): void {
  if (!samePlace(named, had)) throw new WitnessLogError(EXIT.usage, `NOT DONE: this log's witness is ${quoted(had.name)} at ${quoted(had.url)}, and you named ${quoted(named.name)} at ${quoted(named.url)}. A log keeps its witness.`);
  const proofs = join(dirname(dirname(dir)), `${basename(dir)}.witness`);
  const changes = existsSync(proofs) ? readKept(proofs, Infinity) : "";
  const { hex } = named.keys[0]!;
  if (!had.keys.some((k) => k.hex === hex) && !changes.includes(`"to_key":"${hex}"`)) throw new WitnessLogError(EXIT.usage, `NOT DONE: this log's witness signs under the key ${had.keys.at(-1)?.hex}, and you named ${hex}. A log keeps the key that it began with, and follows the changes that the witness itself signs. Leave --witness-key and ${KEY_ENV} as they were.`);
  if (named.next !== null && named.next !== had.next && !changes.includes(`"next_key_sha256":"${named.next}"`)) throw new WitnessLogError(EXIT.usage, `NOT DONE: this log began ${had.next === null ? "without the hash of its witness's next key" : `with ${had.next} for its witness's next key`}, and that can't be changed. Leave --witness-next-key and ${NEXT_ENV} as they were.`);
}

export interface Named {
  witness?: WitnessOptions | undefined;
  expect?: string | undefined;
  name?: string | undefined;
  recovery?: string | undefined;
  secret?: string | undefined;
}

// What somebody names for a log that has begun must be what it has: nothing given is left out
// of account without a word.
export function mustAgree(dir: string, o: Named): void {
  const id = loadIdentity(dir);
  expected(id.logId, o.expect);
  if (o.recovery !== undefined) keepsRecovery(id, o.recovery);
  const secret = o.secret ?? process.env[SECRET_ENV];
  if (o.name !== undefined) {
    if (secret === undefined) throw new WitnessLogError(EXIT.usage, NAME_ALONE);
    if (fromSecret(secret, o.name, { hash: id.header.recovery_key_sha256 }).logId !== id.logId) throw new WitnessLogError(EXIT.usage, `NOT DONE: this log ${id.secretName === undefined ? `wasn't made from ${SECRET_ENV}` : `began under the name ${JSON.stringify(id.secretName)}`}, so --log-name ${JSON.stringify(o.name)} isn't its name.`);
  }
  const choice = chooseWitness(o.witness);
  if (choice !== undefined) keepsWitness(dir, id.witness, choice);
}
const NAME_ALONE = `--log-name goes with ${SECRET_ENV}: without that secret a log's keys are made at random and need no name.`;

export interface Start {
  dir: string;
  choice?: WitnessChoice | undefined;
  secret?: string | undefined;
  // The log's name under the secret, when it isn't the file's own.
  name?: string | undefined;
  // The only log ID that this may go on with or start.
  expect?: string | undefined;
  before?: string | undefined;
  // The file for its recovery key: written when the log's keys are made, never later.
  recovery?: string | undefined;
  // Whether receipts are kept for it, and the ID that its proof file names, if there is one.
  hasReceipts: boolean;
  proofFor?: string | undefined;
}

// The log's keys, made on first use. Where there are receipts or hashes but no key it is
// refused: a new key would quietly start a new record.
export function loadOrCreateIdentity(o: Start): { identity: Identity; created: boolean } {
  const { dir, choice } = o;
  const name = o.name ?? process.env[LOG_NAME_ENV];
  if (o.name !== undefined && o.secret === undefined) throw new WitnessLogError(EXIT.usage, NAME_ALONE);
  let id = hasState(dir) ? loadIdentity(dir) : undefined;
  if (id !== undefined && o.recovery !== undefined) keepsRecovery(id, o.recovery);
  const recovery = id === undefined ? recoveryFor(dir, o.recovery) : { hash: id.header.recovery_key_sha256 };
  if (o.secret !== undefined) {
    const own = fromSecret(o.secret, name ?? id?.secretName ?? basename(dir), recovery);
    if (id === undefined || (id.logId !== own.logId && id.secretName !== undefined && !o.hasReceipts)) return make(o, own);
    if (id.logId !== own.logId) {
      throw new WitnessLogError(EXIT.usage, id.secretName !== undefined && name !== undefined && name !== id.secretName
        ? `This log began under the name ${JSON.stringify(id.secretName)} and keeps it. Leave out --log-name and ${LOG_NAME_ENV}, or give that name.`
        : `${quoted(file(dir, "key.json"))} was not made from ${SECRET_ENV}. Unset it for this log, or go back to the secret this log began with.`);
    }
  }
  if (id === undefined) return make(o, { privateKey: generateKeyPairSync("ed25519").privateKey, readingKey: randomBytes(32), recovery });
  expected(id.logId, o.expect);
  if (choice === undefined) return { identity: id, created: false };
  if (o.hasReceipts) keepsWitness(dir, id.witness, choice);
  if (o.hasReceipts || JSON.stringify(choice) === JSON.stringify(id.witness)) return { identity: id, created: false };
  id = { ...id, witness: choice };
  writeIdentity(dir, id);
  return { identity: id, created: false };
}

function expected(logId: string, expect: string | undefined): void {
  if (expect !== undefined && logId !== expect.trim()) throw new WitnessLogError(EXIT.unreadable, `NOT DONE: this log's ID here is ${logId}, and --id says ${quoted(expect)}. Nothing was started or sent.`);
}

export interface RecoveryKey {
  hash: string; // as the header names it; "" for none
  key?: KeyObject;
  // Where a key that was just made goes.
  file?: string;
}

// The recovery key in a file that --recovery-key made.
export function readRecoveryKey(path: string): RecoveryKey & { key: KeyObject } {
  try {
    if (!statSync(path).isFile()) throw new Error("no ordinary file");
    const key = createPrivateKey({ key: (JSON.parse(readFileSync(path, "utf8")) as { jwk: never }).jwk, format: "jwk" });
    if (key.asymmetricKeyType !== "ed25519") throw new Error("another kind of key");
    return { key, hash: keyHash(keyHex(key)) };
  } catch (e) {
    throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(path)} holds no recovery key (${(e as NodeJS.ErrnoException).code ?? "it isn't a file that --recovery-key made"}).`);
  }
}

// For a new log. A file that is there already is used: of another log of this owner, or of a
// run that was stopped.
function recoveryFor(dir: string, path: string | undefined): RecoveryKey {
  if (path === undefined) return { hash: "" };
  let real: string;
  try {
    real = existsSync(path) ? realpathSync(path) : join(realpathSync(dirname(resolve(path))), basename(path));
  } catch {
    throw new WitnessLogError(EXIT.usage, `NOT DONE: the folder for ${quoted(path)} isn't there.`);
  }
  const from = relative(realpathSync(dirname(dirname(dir))), real);
  const inside = from !== ".." && !from.startsWith(`..${sep}`) && !isAbsolute(from);
  if (inside || real.split(sep).includes(".witness")) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(path)} is in the log's own folder. Whoever copies that folder must not get the recovery key too, so name a file somewhere else, best on a disk that no agent can read. Nothing was started.`);
  if (existsSync(path)) return readRecoveryKey(path);
  const key = generateKeyPairSync("ed25519").privateKey;
  return { key, hash: keyHash(keyHex(key)), file: real };
}

// What to say when the file named for a log's recovery key isn't there any more, as it should be.
export function recoveryElsewhere(dir: string, path: string | undefined): string | null {
  return path === undefined || !hasState(dir) || existsSync(path) || loadIdentity(dir).header.recovery_key_sha256 === "" ? null : `There is no file ${quoted(path)}. This log has had its recovery key since it began, so none was made: --recovery-key does nothing here.`;
}

// A log that has begun keeps the recovery key it has, or has none. The file itself may be, and
// should be, somewhere else by now.
function keepsRecovery(id: Identity, path: string): void {
  const { recovery_key_sha256: had } = id.header;
  if (had === "") throw new WitnessLogError(EXIT.usage, `NOT DONE: this log began without a recovery key, and one can only be made at a log's first use. Leave out --recovery-key, or go on in a new log that has one: chirindo witness successor <log> <new log> --recovery-key ${inCommand(path)}`);
  if (existsSync(path) && readRecoveryKey(path).hash !== had) throw new WitnessLogError(EXIT.usage, `NOT DONE: ${quoted(path)} isn't this log's recovery key.`);
}

// What to say of it when a log's keys were just made.
export function aboutRecovery(id: Identity, path: string | undefined): string | null {
  if (path !== undefined) return `This log's recovery key is in ${quoted(path)}. Move it to where no agent can read it. Only that key can say which log goes on from this one, should this log's own key be stolen or lost.${id.secretName === undefined ? "" : ` Wherever the log's folder is made again from ${SECRET_ENV}, this file is needed too: without it the log gets another ID.`}`;
  if (id.secretName !== undefined || id.before !== undefined || id.header.recovery_key_sha256 !== "") return null;
  return "This log has no recovery key, and it can only get one at its first use, which is now: begin again under another name with --recovery-key <a file in another place>, before you give out the ID. Without one nobody can prove which log goes on from this one if its key is stolen or lost.";
}

interface NewKeys {
  privateKey: KeyObject;
  readingKey: Buffer;
  recovery: RecoveryKey;
  secretName?: string;
  logId?: string;
}

function fromSecret(secret: string, name: string, recovery: RecoveryKey): NewKeys & { logId: string } {
  try {
    const { privateKey, readingKey } = keysFromSecret(secret, checkLogName(name));
    return { privateKey, readingKey, recovery, secretName: name, logId: logIdOf(makeHeader(thumbprint(keyHex(privateKey)), readingKey, recovery.hash)) };
  } catch (e) {
    const why = (e as Error).message;
    throw new WitnessLogError(EXIT.usage, why.startsWith("the secret") ? `${SECRET_ENV}: ${why}` : `${why[0]!.toUpperCase()}${why.slice(1)}.`);
  }
}

function make(o: Start, k: NewKeys): { identity: Identity; created: boolean } {
  const { dir } = o;
  const header = makeHeader(thumbprint(keyHex(k.privateKey)), k.readingKey, k.recovery.hash);
  const logId = logIdOf(header);
  const proof = `${basename(dir)}.witness`;
  if (o.proofFor !== undefined && o.proofFor !== logId && (o.hasReceipts || k.secretName === undefined)) {
    throw new WitnessLogError(EXIT.unreadable, `NOT DONE: this log has the ID ${o.proofFor} (${quoted(proof)} says so), and its private folder ${quoted(dir)} is gone or holds another key. A new key would start a new record. Bring the folder back.${k.secretName === undefined ? "" : " If the log has a recovery key, name its file too: --recovery-key <file>."} If it is lost for good, go on in a new log that names this one: chirindo witness successor --lost-key ${inCommand(join(dirname(dirname(dir)), basename(dir)))} <new log>`);
  }
  if (k.secretName === undefined && existsSync(file(dir, "leaves"))) {
    throw new WitnessLogError(EXIT.unreadable, `${quoted(dir)} holds a log's hashes but no key.json. Restore key.json; a new key would start a new record.`);
  }
  if (o.expect !== undefined && logId !== o.expect.trim()) {
    throw new WitnessLogError(EXIT.unreadable, `NOT DONE: --id says ${quoted(o.expect)}, and ${quoted(dir)}, which held that log's key, isn't there. Going on would start another record. Bring the folder back.`);
  }
  const id: Identity = { kid: header.kid, sessionId: sessionIdOf(header), logId, header, privateKey: k.privateKey, salts: new SaltSource([wholeTree(k.readingKey)]), erased: new Map(), witness: o.choice ?? HEADLESS_ORACLE, ...(k.secretName === undefined ? {} : { secretName: k.secretName }), ...(o.before === undefined ? {} : { before: o.before }) };
  makeDir(dir);
  const { key, file: to } = k.recovery;
  if (key !== undefined && to !== undefined) {
    const doc = { note: "A recovery key of witnessed logs. Whoever holds it can say which log goes on from them. Keep it away from the logs and from every agent.", made_for: logId, jwk: key.export({ format: "jwk" }) };
    writeFileSync(to, JSON.stringify(doc, null, 2) + "\n", { mode: 0o600, flag: "wx", flush: true });
  }
  writeIdentity(dir, id);
  // Keeps the key out of a commit made with `git add .`.
  const ignore = join(dirname(dir), ".gitignore");
  if (!existsSync(ignore)) {
    makeFile(ignore, statSync(dirname(dir)), 0o644);
    writeFileSync(ignore, "*\n");
  }
  return { identity: id, created: true };
}

function writeIdentity(dir: string, id: Identity): void {
  const { witness: w } = id;
  const doc = {
    note: "Private. Whoever holds this file can put a false state of this log on record, and can test guesses at its entries. Keep it out of git and out of anything you hand over.",
    header: id.header,
    jwk: id.privateKey.export({ format: "jwk" }),
    reading_key: id.salts.whole!.toString("hex"),
    ...(id.secretName === undefined ? {} : { secret_name: id.secretName }),
    ...(id.before === undefined ? {} : { before: id.before }),
    witness: w === HEADLESS_ORACLE ? { name: w.name, url: w.url } : w,
    created_at: new Date().toISOString(),
  };
  replaceFile(dir, "key.json", JSON.stringify(doc, null, 2) + "\n", true);
}

// What an erasure by a later version has begun and not finished: a check of this log mentions it.
export function readErasing(dir: string, logId: string): Map<number, Erased> {
  if (!existsSync(file(dir, "erasing.json"))) return new Map();
  const { entries, notices } = readJson(file(dir, "erasing.json")) as unknown as { entries: number[]; notices: string[] };
  const named = notices.reduce((all, l) => (pause(16), addTo(all, readNotice(Buffer.from(l), logId) ?? [])), new Map<number, Erased>());
  return new Map(entries.flatMap((n) => (named.has(n) ? [[n, named.get(n)!]] : [])));
}

// Written beside and renamed, so a stopped process never leaves half a file. The
// name is new each time and the file must not exist, so a planted link isn't followed.
// It keeps the owner and the mode of the one before it.
// `flush`: on the disk before it returns. `stands` is asked once it is written: when it says no, nothing is replaced.
export function replaceFile(dir: string, name: string, text: string | Buffer, flush = false, stands = (): boolean => true): boolean {
  const tmp = file(dir, `${name}.${randomUUID()}`);
  try {
    const was = lstatSync(file(dir, name), { throwIfNoEntry: false });
    const mine = was?.isFile() === true ? was : undefined;
    const fd = openSync(tmp, "wx", 0o600);
    try {
      named(file(dir, name), () => writeFileSync(fd, text));
      if (mine !== undefined) fchmodSync(fd, mine.mode & 0o777);
      belongTo(fd, mine ?? statSync(dir));
      if (flush) fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    const right = stands();
    if (right) renameSync(tmp, file(dir, name));
    else rmSync(tmp);
    return right;
  } catch (e) {
    rmSync(tmp, { force: true });
    throw e;
  }
}

// Removes what a process that was stopped in replaceFile left. Only for whoever holds the log's lock,
// since nobody else writes these files.
const LEFT = /^(?:(?:key|state|stopped|closed|pace|quota|proof-wanted|batches)\.json|leaves)\.[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
function sweep(dir: string): void {
  for (const name of readdirSync(dir)) if (LEFT.test(name)) rmSync(file(dir, name), { force: true });
}

// How much of a file was compared or verified: its first `bytes` bytes, by their hash.
export interface Prefix {
  bytes: number;
  sha256: string;
}

export function hashOf(b: Buffer): string {
  return createHash("sha256").update(b).digest("hex");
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
  // The files that were read to their end before the current one, oldest first; the last thousand.
  read: ReadFile[];
  // Files beside the log that hold nothing for the record: they stood there when it began, or are copies.
  apart: SetApart[];
  // How the names of its older files were made (see rotation.ts): a number inside a name can be another log's.
  names: string[];
  // How far the log, the receipts and the hashes beside them were found to agree. It
  // counts only with a MAC under the log's own key: whoever edits the log and this file
  // without that key makes the whole log be compared again.
  sealed?: Sealed | undefined;
  // When everything the witness holds was last asked for, and when the log, its hashes
  // and its receipts were last compared from their first byte.
  askedAll: number;
  comparedAll: number;
  // No file written before this, in nanoseconds, was missed. "0" when that isn't known, as in a copy of the
  // private folder, whose files can all look newer than the record.
  since: string;
  written?: string | undefined; // the current file's time when this was written
}

// What is on record of a file that isn't the current one any more.
export interface ReadFile {
  id: string;
  time: string; // when it was written last, in nanoseconds
  size: number; // in bytes, as it was read
  from: number; // the entries before it, and up to its end: as many when it was empty
  to: number;
}

// The same of a file whose entries aren't part of the record: how many it held, and their hash. "" for one
// that can't be read here.
export interface SetApart {
  id: string;
  time: string;
  size: number;
  entries: number;
  sum: string;
}

const isSeen = (r: { id: string; time: string } | null, ...n: unknown[]): boolean => typeof r?.id === "string" && /^\d+\.\d+$/.test(r.id) && /^-?\d{1,20}$/.test(r.time) && n.every((x) => Number.isSafeInteger(x) && (x as number) >= 0);
const isReadFile = (r: ReadFile | null): boolean => isSeen(r, r?.size, r?.from, r?.to);
const isSetApart = (r: SetApart | null): boolean => isSeen(r, r?.size, r?.entries) && typeof r?.sum === "string";

// Where the files before the current one begin.
export const startsOf = ({ read }: Pick<Place, "read">): number[] => read.filter((r) => r.to > r.from).map((r) => r.from);

export interface Sealed {
  entries: number;
  root: string;
  read: Prefix; // the current file, up to its last newline
  receipts: Prefix & { count: number };
}

export function readPlace(dir: string, id?: Identity): Place {
  const none = { start: 0, file: null, next: [], read: [], apart: [], names: [], askedAll: 0, comparedAll: 0, since: "0" };
  const path = file(dir, "state.json");
  if (!existsSync(path)) return none;
  let all: Record<string, unknown>;
  try {
    all = readJson(path);
  } catch (e) {
    if (e instanceof WitnessLogError) return none; // damaged: what it said is found out from the log's files, as when it is lost
    throw e;
  }
  const { mac, ...o } = all;
  const n = o["segment_start"];
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) return none;
  const place = { start: n, file: typeof o["file"] === "string" ? o["file"] : null };
  // Whoever hands over this folder has the key for the MAC too.
  if (id === undefined || mac !== macOf(id, o) || !Array.isArray(o["next"]) || !Array.isArray(o["read"]) || !o["read"].every(isReadFile) || !Array.isArray(o["names"]) || !o["names"].every((n) => typeof n === "string") || !Array.isArray(o["apart"]) || !o["apart"].every(isSetApart)) return { ...none, ...place };
  const since = o["folder"] !== folderId(dir) ? "0" : ((o["since"] as string | undefined) ?? String(statSync(path, { bigint: true }).mtimeNs));
  return { ...place, next: o["next"] as string[], read: o["read"] as ReadFile[], apart: o["apart"] as SetApart[], names: o["names"] as string[], sealed: o["sealed"] as Sealed | undefined, askedAll: o["asked_all"] as number, comparedAll: o["compared_all"] as number, since, written: o["written"] as string | undefined };
}

// `whole`: whether the log's file is still the one that this is about. Then nothing was rotated before this was
// written, and its own time is the new `since`. Else a file can have been missed after the old one.
export function writePlace(dir: string, id: Identity, p: Place, whole: () => boolean): void {
  const put = (more: object, stands?: () => boolean): boolean => {
    const o = { segment_start: p.start, file: p.file, next: p.next, read: p.read.slice(-1000), apart: p.apart, names: p.names, sealed: p.sealed, asked_all: p.askedAll, compared_all: p.comparedAll, folder: folderId(dir), written: p.written, ...more };
    return replaceFile(dir, "state.json", JSON.stringify({ ...o, mac: macOf(id, o) }) + "\n", true, stands);
  };
  if (put({}, whole)) p.since = String(statSync(file(dir, "state.json"), { bigint: true }).mtimeNs);
  else put({ since: p.since });
}

function folderId(dir: string): string {
  const { ino, birthtimeNs } = statSync(dir, { bigint: true });
  return `${ino}.${birthtimeNs}`;
}

function macOf(id: Identity, o: object): string {
  const key = createHmac("sha256", id.privateKey.export({ format: "der", type: "pkcs8" })).update("witness-log/1 state").digest();
  return createHmac("sha256", key).update(JSON.stringify(o)).digest("hex");
}

// The log that this one goes on in, once it was closed or overtaken.
export interface Closed {
  successor: string; // "" until it has one
  path: string;
  entry: number; // the closing line's own number; 0 when there is none
  // While that is under way: the option that `successor` was given, or "".
  unfinished?: string;
  // Until its first line is written: what stands in the lock of the process that looks whether the log
  // can be ended. When that one is gone, nothing was ended.
  looking?: string;
}

// Nothing may be written to a log that has ended, or put on record for it.
export class ClosedLog extends WitnessLogError {
  constructor(what: string, then: string) {
    super(EXIT.usage, `CLOSED: ${what}. Nothing more is sent for this log. ${then}`);
  }
}

export function refuseClosed(log: string): void {
  const c = readClosed(stateDirFor(log));
  if (c === null) return;
  if (c.unfinished === undefined) throw new ClosedLog(`this log ended${c.entry > 0 ? ` with its entry ${c.entry}` : ""} and goes on in ${quoted(c.path)} (${quoted(c.successor)})`, "Write to that one.");
  throw new ClosedLog(`this log is being ended, and that isn't finished`, `Finish it, with the options that you gave: chirindo witness successor ${c.unfinished === "" ? "" : `${c.unfinished} `}${inCommand(log)} ${inCommand(join(dirname(log), c.path))}`);
}

export function writeClosed(dir: string, c: Closed | null): void {
  if (c === null) rmSync(file(dir, "closed.json"), { force: true });
  else replaceFile(dir, "closed.json", JSON.stringify(c) + "\n", true);
}

export function readClosed(dir: string): Closed | null {
  if (!existsSync(file(dir, "closed.json"))) return null;
  const c = readJson(file(dir, "closed.json")) as unknown as Closed;
  return c.looking === undefined || holds(dir, c.looking) ? c : null;
}

// Which receipt's Bitcoin proof is wanted next, and when to ask. Losing it costs
// nothing but time.
export interface ProofState {
  signature: string;
  askAt: number;
}

export function readProofState(dir: string): ProofState | null {
  try {
    const o = JSON.parse(readKept(file(dir, "proof-wanted.json"))) as Record<string, unknown>;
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
    const o = JSON.parse(readKept(file(dir, "stopped.json"))) as { exit: number; message: string };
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
    const o = JSON.parse(readKept(file(dir, "pace.json"))) as Record<string, unknown>;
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
    const o = JSON.parse(readKept(file(dir, "pace.json"))) as { turns: number; at: number };
    replaceFile(dir, "pace.json", JSON.stringify({ turns: Math.min(burst, o.turns + 1), at: o.at }) + "\n");
  } catch {
    /* none kept */
  }
}

// What the witness said the account's plan allows a day, for a day. Null when it isn't
// known for this key.
export function readQuota(dir: string, key: string, now = Date.now()): number | null {
  try {
    const o = JSON.parse(readKept(file(dir, "quota.json"))) as { key: string; quota: number; at: number };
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
// Its process was stopped between making the lock and writing its name there, which takes no time.
const EMPTY_MS = 500;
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
  if (held === "") return longAgo(touchedAt, EMPTY_MS);
  const [pidText, token, host, start] = held.split(" ");
  const pid = Number(pidText);
  if (host !== here() || !Number.isInteger(pid) || pid < 1) return longAgo(touchedAt, STALE_MS);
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
  return pid === process.pid && longAgo(touchedAt, STALE_MS);
}

// Whether the process that wrote this into the lock is still there and has it.
function holds(dir: string, text: string): boolean {
  try {
    return readFileSync(file(dir, "lock"), "utf8") === text && !abandoned(text, statSync(file(dir, "lock")).mtimeMs);
  } catch {
    return false;
  }
}

export interface Lock {
  // What stands in it.
  text: string;
  touch(): void;
  // False once another process has taken over, after this one stood still too long.
  mine(): boolean;
  release(): void;
}

// Before anything is changed: whether this user may use every file kept for the log, and can
// leave each to the user it belongs to. `fd`: a file that it has just made there.
function keepsOwners(dir: string, fd: number): void {
  const proofs = `${join(dirname(dirname(dir)), basename(dir))}.witness`;
  const { uid } = fstatSync(fd);
  for (const f of [dir, ...readdirSync(dir).filter((n) => n !== "lock").map((n) => file(dir, n)), proofs]) {
    const st = statSync(f, { throwIfNoEntry: false });
    if (st === undefined) continue; // gone in between, or not made yet
    // Every other file is put in the place of the one before it.
    mayUse(f, constants.R_OK | (f === proofs || ["leaves", "tree"].includes(basename(f)) ? constants.W_OK : 0));
    try {
      if (st.uid !== uid) fchownSync(fd, st.uid, st.gid);
    } catch {
      throw new NotOurs(f, "would leave files there that the other can't use any more");
    }
  }
  belongTo(fd, statSync(dir));
}

// Records are kept on Linux and Mac only: Windows refuses to replace a file that is open, and no version of this has
// been seen to work there. Checking a log needs none of that.
export function mustRecordHere(): void {
  if (process.platform === "win32") throw new WitnessLogError(EXIT.usage, "NOT DONE: on Windows this version checks logs (check, verify) but can't keep a record of one. Keep the log in WSL or in a Linux container, and run it there. Nothing was written and nothing was sent.");
}

// The lock, or null while another process holds it.
export function tryLock(dir: string): Lock | null {
  mustRecordHere();
  makeDir(dir);
  const path = file(dir, "lock");
  const token = randomUUID();
  const mine = `${process.pid} ${token} ${here()} ${startOf(process.pid)}`;
  for (let i = 0; i < 20; i++) {
    let made = false;
    try {
      const fd = openSync(path, "wx", 0o600);
      made = true;
      try {
        keepsOwners(dir, fd);
        named(path, () => writeFileSync(fd, mine));
      } finally {
        closeSync(fd);
      }
    } catch (e) {
      if (made) rmSync(path); // a full disk: an empty lock would pass for another process's
      if (denied(e)) throw new NotOurs(statOrNull(dir) === null ? dirname(dir) : dir, "may not write there");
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
    try {
      sweep(dir);
    } catch {
      /* the next one tries again */
    }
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
      text: mine,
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
  const deadline = clock() + waitMs;
  for (;;) {
    const l = tryLock(dir);
    if (l !== null) return l;
    if (clock() >= deadline) throw new WitnessLogError(EXIT.waiting, "Another process is already getting receipts for this log (for example `witness --follow`, or your service). It covers new entries by itself, so there is nothing to do here.");
    await sleep(50);
  }
}
