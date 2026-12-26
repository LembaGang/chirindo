// Sealed entries (docs/spec/witness-log-1.md section 2): the header that a log is born
// with, the ID made from it, and the salt that keeps each entry from being guessed.
// Whoever is handed keys for some entries learns the salts of those and of no others.

import { createHmac, type KeyObject } from "node:crypto";
import { ed25519PrivateKeyFromSeed, jcsBytes } from "../vendor/recorder/index.js";
import { HEX32, TAGGED, allStrings, decimal, isObject, keyHex, sha256, signatureHolds, signatureOver, thumbprint } from "./signed.js";
import { tagged, type HashList, type LogTree } from "./tree.js";

export const HEADER_TYPE = "witness.log/1";
export const READING_KEY_TYPE = "witness.reading-key/1";
export const SALT_LEVELS = 40;
const ALL = 2 ** SALT_LEVELS;
// What a consistency proof of 40 hashes reaches, and so what a witness signs for.
export const MAX_COUNT = 2 ** 39;
// Any range of entries needs at most this many keys.
export const MAX_KEYS = 2 * (SALT_LEVELS - 1);
const ZERO = Buffer.from([0]);

// 43 characters hold two bits more than 32 bytes: the last one is limited so that a log
// has one ID and not four.
export const SESSION_ID = /^wl1-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

// "unknown": a rule this version doesn't know. It must be refused, not read as another.
export function sessionRule(sessionId: string): "wl1" | "unknown" | "none" {
  return SESSION_ID.test(sessionId) ? "wl1" : /^wl[0-9]+-/.test(sessionId) ? "unknown" : "none";
}

export interface LogHeader {
  type: typeof HEADER_TYPE;
  kid: string;
  reading_key_sha256: string;
  recovery_key_sha256: string;
}

export const readingKeyHash = (readingKey: Buffer): string => tagged(sha256("witness-log/1 reading key", ZERO, readingKey));

export function makeHeader(kid: string, readingKey: Buffer, recoveryKeySha256 = ""): LogHeader {
  if (readingKey.length !== 32) throw new Error("a reading key is 32 bytes");
  return checkHeader({ type: HEADER_TYPE, kid, reading_key_sha256: readingKeyHash(readingKey), recovery_key_sha256: recoveryKeySha256 });
}

// Throws a plain sentence unless `v` is a header this version understands in full.
export function checkHeader(v: unknown): LogHeader {
  if (!allStrings(v) || v["type"] !== HEADER_TYPE) throw new Error("it is not the header of a log");
  if (Object.keys(v).sort().join() !== "kid,reading_key_sha256,recovery_key_sha256,type") throw new Error("the log's header holds something this version doesn't know: update the package");
  if (!/^[A-Za-z0-9_-]{43}$/.test(v["kid"]!) || !TAGGED.test(v["reading_key_sha256"]!) || !(v["recovery_key_sha256"] === "" || TAGGED.test(v["recovery_key_sha256"]!))) throw new Error("the log's header is malformed");
  return v as unknown as LogHeader;
}

export const sessionIdOf = (h: LogHeader): string => `wl1-${sha256(jcsBytes(h)).toString("base64url")}`;
export const logIdOf = (h: LogHeader): string => `${h.kid}/${sessionIdOf(h)}`;

const PREFIX = Buffer.concat([Buffer.from("witness-log/1 salt"), ZERO]);
const SIDE = [Buffer.concat([PREFIX, Buffer.from([0])]), Buffer.concat([PREFIX, Buffer.from([1])])] as const;
const child = (key: Buffer, side: number): Buffer => createHmac("sha256", key).update(SIDE[side]!).digest();

// A key of the salt tree and the entries whose salts it gives. `entries` is a power of
// two and `from - 1` a multiple of it.
export interface SaltNode {
  from: number;
  entries: number;
  key: Buffer;
}

export const wholeTree = (readingKey: Buffer): SaltNode => ({ from: 1, entries: ALL, key: readingKey });

function below(n: SaltNode, from: number, entries: number): Buffer {
  let key = n.key;
  let lo = n.from;
  for (let size = n.entries; size > entries; ) {
    size /= 2;
    const right = from >= lo + size;
    if (right) lo += size;
    key = child(key, right ? 1 : 0);
  }
  return key;
}

// The fewest keys that give the salts of entries `from` to `through` and of no others.
export function keysFor(source: Buffer | SaltSource, from: number, through: number): SaltNode[] {
  if (!Number.isSafeInteger(from) || !Number.isSafeInteger(through) || from < 1 || through < from || through > ALL) throw new Error("no such entries");
  const out: SaltNode[] = [];
  const go = (n: SaltNode): void => {
    if (n.from > through || n.from + n.entries <= from) return;
    if (n.from >= from && n.from + n.entries - 1 <= through) return void out.push(n);
    const half = n.entries / 2;
    go({ from: n.from, entries: half, key: child(n.key, 0) });
    go({ from: n.from + half, entries: half, key: child(n.key, 1) });
  };
  for (const n of source instanceof SaltSource ? source.nodes : [wholeTree(source)]) go(n);
  return out;
}

// The salts that a set of keys gives, from one owner's reading key or from the many
// ranges that a proof file holds.
export class SaltSource {
  // In order and apart from each other.
  readonly nodes: SaltNode[] = [];

  // `pause`: called while they are compared. A stranger's file can hold a great many.
  constructor(nodes: Iterable<SaltNode>, bad: (e: Error) => void = (e) => { throw e; }, pause: (n: number) => void = () => {}) {
    // The keys above the last one that was compared, the widest first: the next one needs few others.
    let above: SaltNode[] = [];
    for (const n of [...nodes].sort((a, b) => a.from - b.from || b.entries - a.entries)) {
      const last = this.nodes.at(-1);
      if (last === undefined || n.from >= last.from + last.entries) {
        pause(1);
        this.nodes.push(n);
        above = [n];
        continue;
      }
      while (above.at(-1)!.entries < n.entries || n.from >= above.at(-1)!.from + above.at(-1)!.entries) above.pop();
      for (let at = above.at(-1)!; at.entries > n.entries; ) {
        pause(4);
        const entries = at.entries / 2;
        const right = n.from >= at.from + entries;
        above.push((at = { from: right ? at.from + entries : at.from, entries, key: child(at.key, right ? 1 : 0) }));
      }
      if (!above.at(-1)!.key.equals(n.key)) bad(new Error(`the reading keys given for entry ${n.from} contradict each other`));
    }
  }

  // The reading key itself, when this holds it.
  get whole(): Buffer | undefined {
    return this.nodes[0]?.entries === ALL ? this.nodes[0].key : undefined;
  }

  // The last node that begins at `entry` or before it; -1 when there is none.
  private place(entry: number): number {
    let lo = 0;
    let hi = this.nodes.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.nodes[mid]!.from <= entry) lo = mid + 1;
      else hi = mid;
    }
    return lo - 1;
  }

  private find(entry: number): SaltNode | undefined {
    const n = this.nodes[this.place(entry)];
    return n !== undefined && entry < n.from + n.entries ? n : undefined;
  }

  // Null when no key was given for the entry.
  salt(entry: number): Buffer | null {
    const n = this.find(entry);
    return n === undefined ? null : below(n, entry, 1);
  }

  // The same for each entry in order, at about two hashes each and not forty.
  *walk(from: number, through: number): Generator<Buffer | null> {
    for (let i = from; i <= through; ) {
      const n = this.find(i);
      if (n === undefined) {
        yield null;
        i++;
        continue;
      }
      // path[k] is the key above entry i that gives 2^k entries.
      const top = Math.log2(n.entries);
      const path: Buffer[] = [];
      path[top] = n.key;
      const end = Math.min(through, n.from + n.entries - 1);
      for (let level = top; i <= end; i++) {
        const at = i - n.from;
        for (; level > 0; level--) path[level - 1] = child(path[level]!, Math.floor(at / 2 ** (level - 1)) % 2);
        yield path[0]!;
        // The lowest key that the next entry shares with this one.
        for (let next = at + 1; next % 2 === 0 && level < top; next /= 2) level++;
        level = Math.min(level + 1, top);
      }
    }
  }
}

// The leaves of entries that were erased, by the entry's number.
export type Leaves = ReadonlyMap<number, { leaf: Buffer }>;
export const NONE: Leaves = new Map();

export const entryHash = (entry: Buffer): Buffer => sha256(entry);
export const sealedLeaf = (salt: Buffer, hashOfEntry: Buffer): Buffer => sha256(ZERO, salt, hashOfEntry);

// Adds the entries after `tree.size`, given as SHA-256 of their bytes, up to the first one
// that no key was given for: its number, or null when there is none. The leaf of an entry
// that was erased is known as it is. Stops now and then.
export function* sealInto(tree: LogTree, contents: HashList, salts: SaltSource, erased: Leaves = NONE): Generator<void, number | null> {
  for (const salt of salts.walk(tree.size + 1, contents.length)) {
    const known = erased.get(tree.size + 1);
    if (salt === null && known === undefined) return tree.size + 1;
    tree.add(known?.leaf ?? sealedLeaf(salt!, contents.at(tree.size)));
    if (tree.size % 4096 === 0) yield;
  }
  return null;
}

export interface ReadingKeyLine {
  type: typeof READING_KEY_TYPE;
  log_id: string;
  from: string;
  through: string;
  keys: { from: string; entries: string; key: string }[];
  public_key: string;
  signature: string;
}

// What an owner hands over so that entries `from` to `through` can be compared. With
// `through` 2^40 it holds the reading key itself, and so every future entry.
export function readingKeyLine(h: LogHeader, readingKey: Buffer | SaltSource, from: number, through: number, key: KeyObject): ReadingKeyLine {
  const o = {
    type: READING_KEY_TYPE as typeof READING_KEY_TYPE,
    log_id: logIdOf(h),
    from: String(from),
    through: String(through),
    keys: keysFor(readingKey, from, through).map((n) => ({ from: String(n.from), entries: String(n.entries), key: n.key.toString("hex") })),
    public_key: keyHex(key),
  };
  return { ...o, signature: signatureOver(o, key) };
}

// The keys in a line, when the log's own key signed exactly this line for this log.
// Throws a plain sentence otherwise.
export function checkReadingKeyLine(v: unknown, h: LogHeader): SaltNode[] {
  if (!isObject(v) || v["type"] !== READING_KEY_TYPE) throw new Error("it is not a reading key");
  const { keys, ...rest } = v;
  if (!allStrings(rest) || !Array.isArray(keys) || keys.length < 1 || keys.length > MAX_KEYS || !keys.every(allStrings)) throw new Error("the reading key is malformed");
  if (rest["log_id"] !== logIdOf(h)) throw new Error("the reading key is for another log");
  if (!HEX32.test(rest["public_key"] ?? "") || thumbprint(rest["public_key"]!) !== h.kid || !signatureHolds(v, rest["public_key"]!)) throw new Error("the reading key wasn't signed by this log's key");
  let next = decimal(rest["from"], ALL);
  const through = decimal(rest["through"], ALL);
  const out: SaltNode[] = [];
  // In one piece of their own: each alone would keep the 8 KB that Node cut it from.
  const bytes = Buffer.alloc(32 * keys.length);
  for (const [i, k] of keys.entries()) {
    const entries = decimal(k["entries"], ALL);
    if (!(next >= 1) || decimal(k["from"], ALL) !== next || !(entries >= 1) || !Number.isInteger(Math.log2(entries)) || (next - 1) % entries !== 0 || !HEX32.test(k["key"] ?? "")) throw new Error("the reading key is malformed");
    bytes.write(k["key"]!, 32 * i, "hex");
    out.push({ from: next, entries, key: bytes.subarray(32 * i, 32 * i + 32) });
    next += entries;
  }
  if (next !== through + 1) throw new Error("the reading key is malformed");
  if (out[0]!.entries === ALL && readingKeyHash(out[0]!.key) !== h.reading_key_sha256) throw new Error("the reading key isn't the one this log was started with");
  return out;
}

// A log's name under a shared secret: what was given, else the file's own name. Its
// bytes are used as they are.
export function checkLogName(name: string): string {
  const bytes = Buffer.from(name, "utf8");
  if (bytes.length < 1 || bytes.length > 200 || bytes.toString("utf8") !== name || /[\u0000-\u001f\u007f-\u009f]/.test(name)) throw new Error("a log's name is 1 to 200 bytes of text without control characters");
  return name;
}

// The signing key and the reading key of the log `name`, from a secret kept elsewhere.
export function keysFromSecret(secret: string, name: string): { privateKey: KeyObject; readingKey: Buffer } {
  if (!/^[A-Za-z0-9_-]{43,}$/.test(secret)) throw new Error("the secret must be random: 64 hex characters, or at least 43 base64url characters. Make one with: openssl rand -hex 32");
  checkLogName(name);
  const derive = (what: string): Buffer => createHmac("sha256", secret).update(`witness-log/1 ${what}\0${name}`, "utf8").digest();
  return { privateKey: ed25519PrivateKeyFromSeed(derive("signing key")), readingKey: derive("reading key") };
}
