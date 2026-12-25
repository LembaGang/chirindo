// The flat signed objects of docs/spec/witness-log-1.md: Ed25519 over the JCS bytes of
// every member but the signature, as 128 lowercase hex characters.

import { createHash, createPublicKey, sign as edSign, verify as edVerify, type KeyObject } from "node:crypto";
import { base64UrlNoPad, findDuplicateMember, jcsBytes } from "../vendor/recorder/index.js";
import { witnessPubFromRaw } from "../witness.js";
import { tagged } from "./tree.js";

export type Strings = Record<string, string>;

export const sha256 = (...parts: (Buffer | string)[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

// "sha256:" and the SHA-256 of an object's JCS bytes, its signature included.
export const objectHash = (o: object): string => tagged(sha256(jcsBytes(o)));

export const HEX32 = /^[0-9a-f]{64}$/;
export const TAGGED = /^sha256:[0-9a-f]{64}$/;
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/;

// Date.parse takes 30 February for 2 March, and 24:00 for the next day.
export const isTime = (s: unknown): s is string => typeof s === "string" && TIME.test(s) && Number.isFinite(Date.parse(s)) && new Date(s).toISOString().slice(0, 19) === s.slice(0, 19);

// A decimal number written in one way only, up to `max`; NaN for anything else.
export function decimal(s: unknown, max = Number.MAX_SAFE_INTEGER): number {
  return typeof s === "string" && /^(0|[1-9][0-9]{0,15})$/.test(s) && Number(s) <= max ? Number(s) : NaN;
}

export function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// Half a surrogate pair is no text: RFC 8785 has no bytes for it.
export const HALF = /[\ud800-\udfff]/u;

export function allStrings(v: unknown): v is Strings {
  return isObject(v) && Object.entries(v).every(([k, x]) => typeof x === "string" && !HALF.test(x) && !HALF.test(k));
}

// Deeper than any object of this format, and than any that a later version may make (spec section 0).
const MAX_DEPTH = 16;

// JSON that somebody else wrote comes in here and nowhere else, before anything is done with it: what
// this returns can be hashed, walked, sorted and printed. Throws a few words on why it can't be used.
export function readJson(text: string): unknown {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new Error("is not JSON");
  }
  if (findDuplicateMember(text) !== null) throw new Error("names a member twice, so it could be read in two ways");
  const look = (x: unknown, depth: number): void => {
    if (typeof x === "string" && HALF.test(x)) throw new Error("holds half of a character");
    if (typeof x === "number" && !Number.isSafeInteger(x)) throw new Error("holds a number that isn't a whole one, or is too large to be kept exactly");
    if (typeof x !== "object" || x === null) return;
    if (depth === MAX_DEPTH) throw new Error(`holds more than ${MAX_DEPTH} levels`);
    if (!Array.isArray(x)) for (const k in x) if (HALF.test(k)) throw new Error("holds half of a character");
    for (const y of Array.isArray(x) ? x : Object.values(x)) look(y, depth + 1);
  };
  look(v, 0);
  return v;
}

// An entry that is a JSON object of this type, or of any that begins with it when it ends in
// a dot. Null for every other entry, and for one that can't be used.
export function readLine(entry: Buffer, type: string): Record<string, unknown> | null {
  if (!entry.includes(type)) return null;
  try {
    const v = readJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(entry));
    if (!isObject(v) || typeof v["type"] !== "string") return null;
    return v["type"] === type || (type.endsWith(".") && v["type"].startsWith(type)) ? v : null;
  } catch {
    return null;
  }
}

export function keyHex(key: KeyObject): string {
  const pub = key.type === "private" ? createPublicKey(key) : key;
  return Buffer.from((pub.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex");
}

// RFC 7638 for an Ed25519 key: a log's `kid`.
export function thumbprint(hex: string): string {
  return base64UrlNoPad(sha256(`{"crv":"Ed25519","kty":"OKP","x":"${Buffer.from(hex, "hex").toString("base64url")}"}`));
}

// "sha256:" and the SHA-256 of the key's 32 bytes: how a key is named before it is shown.
export const keyHash = (hex: string): string => tagged(sha256(Buffer.from(hex, "hex")));

function unsigned(o: object, without: readonly string[]): Buffer {
  return jcsBytes(Object.fromEntries(Object.entries(o).filter(([k]) => !without.includes(k))));
}

export function signatureOver(o: object, key: KeyObject, without: readonly string[] = ["signature"]): string {
  return edSign(null, unsigned(o, without), key).toString("hex");
}

// Signatures that were found good, by what was signed, by whom and how. Each receipt is
// looked at in several steps, and a long log has tens of thousands of them.
const good = new Set<string>();
const MANY = 250_000;
let last: { hex: string; key: KeyObject } | undefined; // a log's lines are all under one key

export function signatureHolds(o: Record<string, unknown>, hex: string, member = "signature", without: readonly string[] = [member]): boolean {
  const s = o[member];
  if (typeof s !== "string" || !/^[0-9a-f]{128}$/.test(s) || !HEX32.test(hex)) return false;
  try {
    const bytes = unsigned(o, without);
    const known = sha256(Buffer.concat([sha256(bytes), Buffer.from(hex + s)])).toString("base64");
    if (good.has(known)) return true;
    if (hex !== last?.hex) last = { hex, key: witnessPubFromRaw(Buffer.from(hex, "hex")) };
    if (!edVerify(null, bytes, last.key, Buffer.from(s, "hex"))) return false;
    if (good.size >= MANY) good.clear();
    good.add(known);
    return true;
  } catch {
    return false;
  }
}
