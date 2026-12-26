// Whether two separate keepers vouch for the entries of one log: the witness this
// package uses, and TrustNotch (trustnotch.com), whose proofs anyone can check.
//
// This is an independent reading of TrustNotch's published proof format 1 (its
// OpenAPI file and its Apache-2.0 verifier, read on 22 December 2026). No code of
// theirs is in it, and TrustNotch has no part in it. What their receipt says: an
// Ed25519 signature over the RFC 6962 leaf hash of
// {"account_id","content_hash","created_at","id"}. Their batch root is not signed, so
// it is the signature that vouches; the batch only leads to Bitcoin.

import { findDuplicateMember } from "../vendor/recorder/index.js";
import { createHash, verify as cryptoVerify } from "node:crypto";
import { witnessPubFromRaw } from "../witness.js";
import { checkFiles, spans, withoutProofFile, type CheckRequest, type FilesResult } from "./check.js";
import { Counted, EntrySplitter, MAX_SIGNED, TooMuch, limitsOf, piecesOf, readOrdinary, withoutCr, type Joined } from "./files.js";
import { pause, within } from "./limit.js";
import { readOts } from "./ots.js";
import { countOf } from "./receipt.js";
import { conclude, quoted, refused, type Finding } from "./say.js";
import { EXIT, WitnessLogError } from "./state.js";
import { contentHash, leafHash, rootFromPath } from "./tree.js";

// As served at https://api.trustnotch.com/v1/keys and as shipped in their package.
export const TRUSTNOTCH_KEYS: Readonly<Record<number, string>> = {
  1: Buffer.from("DaR65DciMzcLewoQ+kEwCTz11fiws0HlulWiBzDF0xI=", "base64").toString("hex"),
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HASH = /^[0-9a-f]{64}$/;
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/;

export interface TrustNotchProof {
  id: string;
  account?: string | undefined;
  contentHash: string;
  createdAt: string;
  signature: string; // hex
  keyId: number;
  // Only in a full proof, once the entry is in a batch.
  batch?: { index: number; size: number; root: string; path: string[]; ots: string | null } | undefined;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

// Their service sends text and numbers in these places. Anything else can't be used.
const word = (x: unknown): string => (typeof x === "string" || typeof x === "number" ? String(x) : "");

// A full proof (GET /v1/logs/{id}/proof) or the answer to POST /v1/logs. Undefined
// when it is neither.
export function readTrustNotch(v: unknown): TrustNotchProof | undefined {
  if (!isObj(v)) return undefined;
  if (typeof v["receipt_signature"] === "string" && typeof v["content_hash"] === "string") {
    return {
      id: word(v["id"]), account: typeof v["account_id"] === "string" ? v["account_id"] : undefined, contentHash: v["content_hash"], createdAt: word(v["created_at"]),
      signature: Buffer.from(v["receipt_signature"], "base64").toString("hex"), keyId: Number(v["receipt_key_id"]),
    };
  }
  const { entry: e, receipt: r, version } = v;
  if (!isObj(e) || !isObj(r) || !isObj(version) || typeof e["content_hash"] !== "string") return undefined;
  if (version["proof_format"] !== 1 || version["leaf_format"] !== 1) throw new WitnessLogError(EXIT.unreadable, "NOT CHECKED: a TrustNotch proof is in a format this version doesn't know (it knows format 1).");
  const i = v["inclusion"];
  const a = v["anchor"];
  return {
    id: word(e["id"]), account: word(e["account_id"]), contentHash: e["content_hash"], createdAt: word(e["created_at"]), signature: word(r["signature"]), keyId: Number(r["key_id"]),
    batch: isObj(i) && Array.isArray(i["audit_path"])
      ? { index: Number(i["leaf_index"]), size: Number(i["tree_size"]), root: word(i["merkle_root"]), path: i["audit_path"].map(word), ots: isObj(a) && typeof a["ots_proof"] === "string" ? a["ots_proof"] : null }
      : undefined,
  };
}

export function trustNotchLeaf(p: { id: string; account: string; contentHash: string; createdAt: string }): Buffer {
  return leafHash(Buffer.from(JSON.stringify({ account_id: p.account, content_hash: p.contentHash, created_at: p.createdAt, id: p.id }), "utf8"));
}

// Two clocks that are both right may differ by this much.
const CLOCK_MS = 5 * 60_000;

// Why TrustNotch's receipt can't be relied on, or null when it verifies.
export function trustNotchFault(p: TrustNotchProof, keys: Readonly<Record<number, string>> = TRUSTNOTCH_KEYS, now = Date.now()): string | null {
  if (p.account === undefined) return "it doesn't name the TrustNotch account; add --trustnotch-account <id>";
  if (!UUID.test(p.id) || !UUID.test(p.account) || !HASH.test(p.contentHash) || !TIME.test(p.createdAt)) return "it is malformed";
  const key = keys[p.keyId];
  if (key === undefined) return `it was signed under TrustNotch key ${p.keyId}, which this version doesn't know`;
  const leaf = trustNotchLeaf({ ...p, account: p.account });
  if (!/^[0-9a-f]{128}$/.test(p.signature) || !cryptoVerify(null, leaf, witnessPubFromRaw(Buffer.from(key, "hex")), Buffer.from(p.signature, "hex"))) return "its signature does not verify";
  if (!(Date.parse(p.createdAt) <= now + CLOCK_MS)) return `it is dated ${p.createdAt}, which is in the future by this computer's clock`;
  if (p.batch !== undefined) {
    const { index, size, root, path } = p.batch;
    if (!HASH.test(root) || path.length > 64 || !path.every((x) => HASH.test(x))) return "its batch part is malformed";
    const got = rootFromPath(leaf, index, size, path.map((x) => Buffer.from(x, "hex")));
    if (got === null || got.toString("hex") !== root) return "it is not in the batch it names";
  }
  return null;
}

// The Bitcoin block a proof's timestamp claims, or null while there is none.
export function trustNotchBlock(p: TrustNotchProof): { height: number; merkleRoot: string } | null {
  if (p.batch === undefined || p.batch.ots === null || !/^([0-9a-f]{2})+$/.test(p.batch.ots)) return null;
  const r = readOts(Buffer.from(p.batch.ots, "hex"));
  if (r.digest !== p.batch.root) throw new Error("it is for something else");
  return r.bitcoin[0] ?? null;
}

// SHA-256 of the JSON their service writes for a payload: Python's json.dumps with
// sorted keys, no spaces and ensure_ascii=False. Undefined where Python and
// JavaScript write numbers differently (fractions, exponents), since a guess could be
// wrong.
export function trustNotchPayloadHash(json: string): string | undefined {
  if (hasFraction(json)) return undefined;
  let bad = false;
  const write = (v: unknown): string => {
    if (typeof v === "number" && !Number.isSafeInteger(v)) bad = true;
    if (Array.isArray(v)) return `[${v.map(write).join(",")}]`;
    if (isObj(v)) return `{${sorted(Object.keys(v)).map((k) => `${JSON.stringify(k)}:${write(v[k])}`).join(",")}}`;
    return JSON.stringify(v);
  };
  const text = write(JSON.parse(json));
  return bad ? undefined : createHash("sha256").update(text, "utf8").digest("hex");
}

// By code point, as Python does. JavaScript's own order is another only for halves of a character.
function sorted(names: string[]): string[] {
  if (!names.some((n) => /[\ud800-\udfff]/.test(n))) return names.sort();
  return names.map((n) => ({ n, b: Buffer.from(n, "utf8") })).sort((x, y) => Buffer.compare(x.b, y.b)).map((x) => x.n);
}

// As one document it takes many times its size in memory.
const MAX_DOCUMENT = 1 << 25;

// Proofs from a file: one JSON document, a list, or one to a line.
export function* readProofs(path: string, limits = true): Generator<TrustNotchProof> {
  const bytes = readOrdinary(path, limits);
  const proof = (d: unknown, i: number): TrustNotchProof => {
    const p = readTrustNotch(d);
    if (p === undefined) throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: number ${i + 1} in ${quoted(path)} is not a TrustNotch proof.`);
    return p;
  };
  let docs: unknown[] | undefined;
  try {
    if (limits && bytes.length > MAX_DOCUMENT) throw new Error("read line by line");
    const one: unknown = JSON.parse(bytes.toString("utf8"));
    docs = Array.isArray(one) ? one : [one];
  } catch {
    /* one to a line */
  }
  if (docs !== undefined) {
    for (const [i, d] of docs.entries()) yield proof(d, i);
    return;
  }
  let i = 0;
  for (let at = 0; at < bytes.length; ) {
    pause();
    const nl = bytes.indexOf(10, at);
    const line = bytes.subarray(at, nl < 0 ? bytes.length : nl);
    at += line.length + 1;
    const text = limits && line.length > MAX_COMPARED ? "null" : line.length === 0 ? "" : line.toString("utf8");
    if (text.trim() === "") continue;
    let d: unknown;
    try {
      d = JSON.parse(text);
    } catch {
      throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: ${quoted(path)} holds no JSON proofs.`);
    }
    yield proof(d, i++);
  }
}

// True when a number in this JSON has a fraction or an exponent.
function hasFraction(json: string): boolean {
  let inside = false;
  for (let i = 0; i < json.length; i++) {
    const c = json[i];
    if (inside) {
      if (c === "\\") i++;
      else if (c === '"') inside = false;
    } else if (c === '"') inside = true;
    else if (c === "." || ((c === "e" || c === "E") && json[i - 1]! >= "0" && json[i - 1]! <= "9")) return true;
  }
  return false;
}

// A member that TrustNotch never saw, by its name; or one that looks like TrustNotch's own answer. When
// that verifies, only what it holds beside its format was never seen, and otherwise all of it.
type Unseen = string | { name: string; answer: TrustNotchProof; extra: string[] };

// What an entry may have been sent to TrustNotch as.
interface Sent {
  hash: string;
  // The members of the entry that were not in it.
  unseen: () => Unseen[];
  // When that content says it was made, if it says.
  time?: string | undefined;
}

// An entry that is a JSON object.
function parsed(line: Buffer): { text: string; entry: Obj } | undefined {
  if (line.length > MAX_COMPARED) return undefined;
  const text = line.toString("utf8");
  try {
    const entry: unknown = JSON.parse(text);
    return isObj(entry) && findDuplicateMember(text) === null ? { text, entry } : undefined;
  } catch {
    return undefined;
  }
}

// Whether an entry can hold one of TrustNotch's answers: by the names of its members, or by letters
// that are written as escapes, which can spell any name.
const mayHold = (line: Buffer): boolean => (line.includes("content_hash") && (line.includes("receipt_signature") || line.includes("leaf_format"))) || (line.includes("\\u00") && /\\u00(5f|[67][0-9a-f])/i.test(line.toString("latin1")));

// Those that it holds.
function heldBy(line: Buffer): TrustNotchProof[] {
  const held: TrustNotchProof[] = [];
  const entry = mayHold(line) ? parsed(line)?.entry : undefined;
  const walk = (x: unknown, depth: number): void => {
    if (!isObj(x) || depth > 4) return;
    try {
      const p = readTrustNotch(x);
      if (p !== undefined) return void held.push(p);
    } catch {
      return; // a format this version doesn't know
    }
    for (const y of Object.values(x)) walk(y, depth + 1);
  };
  walk(entry, 0);
  return held;
}

// The whole line, the whole entry written out as a payload, or its whole `payload` or
// `action`; the first of them says most. Nothing smaller: a receipt for "ok" says
// nothing about an amount beside it.
function sentAs(line: Buffer): Sent[] {
  const timeOf = (x: unknown): string | undefined => (isObj(x) && typeof x["time"] === "string" ? x["time"] : undefined);
  const v = parsed(line);
  const sent: Sent[] = [{ hash: createHash("sha256").update(line).digest("hex"), unseen: () => [], time: timeOf(v?.entry) }];
  if (v === undefined || hasFraction(v.text)) return sent;
  const { entry } = v;
  const beside = (o: Obj, seen: string, prefix = ""): Unseen[] => Object.keys(o).filter((k) => k !== seen).flatMap((k) => unsigned(o[k], prefix + k));
  const add = (m: unknown, unseen: () => Unseen[]): void => {
    if (m === undefined) return;
    try {
      const hash = trustNotchPayloadHash(JSON.stringify(m));
      if (hash !== undefined) sent.push({ hash, unseen, time: timeOf(m) });
    } catch {
      /* nested too deep to write out */
    }
  };
  const action = entry["action"];
  add(entry, () => []);
  add(entry["payload"], () => beside(entry, "payload"));
  add(action, () => beside(entry, "action"));
  if (isObj(action)) add(action["payload"], () => [...beside(entry, "action"), ...beside(action, "payload", "action.")]);
  return sent;
}

// The members of TrustNotch's own answer and proof, and what stands in those that no signature
// covers. Anything else in one was put there by someone else.
const isHash = (v: unknown): boolean => v === null || (typeof v === "string" && HASH.test(v));
const isNumber = (v: unknown): boolean => v === null || typeof v === "number";
const known = (): boolean => true;
const THEIRS = new Map<string, (v: unknown) => boolean>([
  ...["id", "account_id", "content_hash", "created_at", "receipt_signature", "receipt_key_id"].map((k) => [k, known] as const),
  ...["entry.id", "entry.account_id", "entry.content_hash", "entry.created_at", "receipt.signature", "receipt.key_id"].map((k) => [k, known] as const),
  ...["version", "entry", "receipt", "inclusion", "anchor"].map((k) => [k, isObj] as const),
  ...["version.proof_format", "version.leaf_format", "inclusion.leaf_index", "inclusion.tree_size", "anchor.bitcoin_block_height", "anchor.confirmations"].map((k) => [k, isNumber] as const),
  ...["leaf_hash", "inclusion.merkle_root", "anchor.bitcoin_block_hash", "anchor.bitcoin_tx_id"].map((k) => [k, isHash] as const),
  ["inclusion.audit_path", (v) => Array.isArray(v) && v.every(isHash)],
  ["anchor.ots_status", (v) => typeof v === "string" && /^[a-z_]{1,16}$/.test(v)],
  ["anchor.ots_proof", (v) => v === null || (typeof v === "string" && /^[0-9a-f]*$/.test(v))],
]);

// What a member adds to the entry that TrustNotch never saw.
function unsigned(v: unknown, name: string): Unseen[] {
  let answer: TrustNotchProof | undefined;
  try {
    answer = readTrustNotch(v);
  } catch {
    /* a format this version doesn't know */
  }
  if (!isObj(v) || answer === undefined) return [name];
  const extra = (o: Obj, at: string): string[] =>
    Object.keys(o).flatMap((k) => (THEIRS.get(at + k)?.(o[k]) !== true ? [`${name}.${at}${k}`] : isObj(o[k]) && at === "" ? extra(o[k], `${k}.`) : []));
  return [{ name, answer, extra: extra(v, "") }];
}
const MAX_COMPARED = 1 << 20;
// What they were sent as is written out anew for each of them.
const MAX_WRITTEN = 1 << 27;

export interface KeepersRequest extends CheckRequest {
  // Files of TrustNotch proofs. Answers held in the log's own entries are used too.
  proofs?: string | undefined;
  // Only receipts for this account count.
  account?: string | undefined;
  keys?: Readonly<Record<number, string>> | undefined;
}

export interface KeepersResult {
  exit: number;
  verdict: string;
  text: string;
  both: number[];
  witnessOnly: number[];
  trustNotchOnly: number[];
  neither: number[];
  // The witness covers the entry and it holds a good TrustNotch receipt, but what that
  // receipt was given isn't in the entry, so it isn't counted as two keepers.
  unmatched: number[];
  // The witness covers the entry, and TrustNotch saw only part of it: `unseen` names
  // the members it never saw. Not counted as two keepers.
  payloadOnly: { entry: number; unseen: string[] }[];
  // TrustNotch's receipt is older than the entry can be. Not counted either.
  misdated: number[];
  // The owner took out what they said.
  erased: number[];
  // Entries in older files that weren't given.
  notGiven: number;
  // Good TrustNotch receipts for content that no entry here has.
  strays: string[];
  witness: FilesResult;
}

export const checkKeepers = (given: KeepersRequest): Promise<KeepersResult> => within(given.noLimits !== true, () => bothKeepers(given));

async function bothKeepers(given: KeepersRequest): Promise<KeepersResult> {
  const q = withoutProofFile(given);
  let read: Joined | undefined;
  const w = await checkFiles({ ...q, onRead: (all) => (read = all) });
  // What the log's own check found stands, whatever is wrong with TrustNotch's part.
  try {
    return await besides(q, w, read!);
  } catch (e) {
    const found: Finding[] = [{ ...refused(e), more: ["", `The witness: ${w.text}`] }];
    if (w.exit !== EXIT.ok) found.push({ exit: w.exit, verdict: w.verdict, first: w.text.split("\n")[0]! });
    return { ...conclude(found), both: [], witnessOnly: [], trustNotchOnly: [], neither: [], unmatched: [], payloadOnly: [], misdated: [], erased: (w.erased ?? []).map((x) => x.entry), notGiven: w.first - 1, strays: [], witness: w };
  }
}

// `read`: the entries that the witness's part is about. Whoever writes to the files now changes nothing.
async function besides(q: KeepersRequest, w: FilesResult, read: Joined): Promise<KeepersResult> {
  const keys = q.keys ?? TRUSTNOTCH_KEYS;
  const bad: string[] = [];
  const good = new Map<string, TrustNotchProof>(); // by TrustNotch's id
  const byHash = new Map<string, string[]>();
  let account = q.account;
  let tried = 0;
  const take = (given: TrustNotchProof): string | null => {
    pause(32);
    if (good.has(given.id)) return good.get(given.id)!.contentHash === given.contentHash ? given.id : null;
    if (++tried > MAX_SIGNED && q.noLimits !== true) throw new TooMuch(`there are more than ${MAX_SIGNED} TrustNotch receipts`);
    const p = { ...given, account: given.account ?? account };
    let fault = trustNotchFault(p, keys);
    if (fault === null && account !== undefined && p.account !== account) fault = `it is for another TrustNotch account (${p.account})`;
    if (fault === null) {
      try {
        trustNotchBlock(p);
      } catch (e) {
        fault = `its timestamp can't be used: ${(e as Error).message}`;
      }
    }
    if (fault !== null) {
      bad.push(`${UUID.test(p.id) ? p.id : "one proof"}: ${fault}`);
      return null;
    }
    account ??= p.account;
    good.set(p.id, p);
    const same = byHash.get(p.contentHash);
    if (same === undefined) byHash.set(p.contentHash, [p.id]);
    else same.push(p.id);
    return p.id;
  };
  if (q.proofs !== undefined) {
    let none = true;
    for (const p of readProofs(q.proofs, q.noLimits !== true)) {
      none = false;
      take(p);
    }
    if (none) bad.push(`there is none in ${quoted(q.proofs)}`);
  }

  const changed = (): WitnessLogError => new WitnessLogError(EXIT.unreadable, "NOT CHECKED: the log's files were changed while they were read. Check again when only new entries come to them.");
  // What is written out or parsed of the entries, all together.
  let bytes = 0;
  const count = (e: Buffer): void => {
    if ((bytes += e.length) > MAX_WRITTEN && q.noLimits !== true) throw new TooMuch("there are more than 128 MB of entries to compare with TrustNotch's receipts");
  };
  // Nothing of them is kept: there can be millions.
  const entries = async (each: (e: Buffer, i: number) => void): Promise<number> => {
    let n = 0;
    const next = (e: Buffer, hash: Buffer | undefined): void => {
      pause(4);
      if (hash === undefined) return; // came since
      if (!contentHash(e).equals(hash)) throw changed();
      each(e, n++);
    };
    const counted = new Counted();
    for (const [i, path] of q.paths.entries()) {
      const s = new EntrySplitter();
      const before = n;
      const fits = limitsOf(path, q.noLimits !== true, counted);
      for await (const c of piecesOf(path, q.noLimits !== true, counted)) {
        for (const e of s.push(c)) next(e, n < read.hashes.length ? read.hashes.at(n) : undefined);
        fits(n - before, s.waiting);
      }
      if (i < q.paths.length - 1) for (const e of s.end()) next(e, n < read.hashes.length ? read.hashes.at(n) : undefined);
      else if (w.coveredThrough === w.first + n) for (const e of s.end()) next(e, contentHash(withoutCr(read.unfinished)));
    }
    if (n < read.hashes.length) throw changed();
    return n;
  };
  await entries((e) => {
    if (!mayHold(e)) return;
    count(e);
    heldBy(e).forEach(take);
  });
  bytes = 0;

  // Entries whose older files weren't given are left out of the comparison.
  const from = w.first - 1;
  const covered = w.exit === EXIT.changed ? 0 : w.coveredThrough;
  const erased = (w.erased ?? []).map((e) => e.entry);
  const gone = new Set(erased);
  const unseenIn = (s: Sent): string[] => s.unseen().flatMap((u) => (typeof u === "string" ? [u] : isGood(u.answer) ? u.extra : [u.name]));
  const isGood = (p: TrustNotchProof): boolean => {
    const g = good.get(p.id);
    return g !== undefined && (["contentHash", "createdAt", "signature", "keyId"] as const).every((k) => g[k] === p[k]) && (p.account ?? g.account) === g.account;
  };
  const groups = { both: [] as number[], witnessOnly: [] as number[], trustNotchOnly: [] as number[], neither: [] as number[], unmatched: [] as number[], payloadOnly: [] as { entry: number; unseen: string[] }[], misdated: [] as number[] };
  const used = new Set<string>();
  const early: string[] = [];
  const before = seenBefore(w);
  const total = from + await entries((e, i) => {
    const n = from + i + 1;
    if (gone.has(n)) return; // nobody can vouch any more for what it said
    const alone = n <= covered ? groups.witnessOnly : groups.neither;
    if (good.size === used.size) return void alone.push(n);
    count(e);
    // One receipt stands for one entry; the one the entry holds comes first.
    const own = heldBy(e).filter((p) => good.has(p.id) && !used.has(p.id)).map((p) => p.id);
    let match: { id: string; s: Sent; why: string | null } | undefined;
    for (const s of sentAs(e)) {
      const ids = (byHash.get(s.hash) ?? []).filter((x) => (pause(), !used.has(x))).sort((a, b) => Number(own.includes(b)) - Number(own.includes(a)));
      for (const id of ids) {
        if (match?.why === null) break;
        const why = tooEarly(good.get(id)!, s, before(n));
        if (match === undefined || why === null) match = { id, s, why };
      }
    }
    if (match !== undefined) {
      used.add(match.id);
      if (match.why !== null) {
        groups.misdated.push(n);
        early.push(`entry ${n}: ${match.why}`);
        return;
      }
      const unseen = unseenIn(match.s);
      if (n > covered) groups.trustNotchOnly.push(n);
      else if (unseen.length > 0) groups.payloadOnly.push({ entry: n, unseen });
      else groups.both.push(n);
      return;
    }
    if (own[0] !== undefined) used.add(own[0]);
    (own[0] !== undefined ? groups.unmatched : alone).push(n);
  });
  const strays = [...good.keys()].filter((id) => !used.has(id));

  const open = w.notCovered > 0 && total > from && w.entries === total && w.coveredThrough === w.entries; // text after the last newline
  const known = w.witness.isHeadlessOracle;
  const wName = known ? "Headless Oracle's witness" : `the witness ${quoted(w.witness.name)}`;
  const all = total > 0 && groups.both.length === total && !open;
  const part = groups.payloadOnly;
  const partSpans = spans(part.map((p) => p.entry));
  let first: string;
  if (all) first = `TWO KEEPERS: ${wName} and TrustNotch both vouch for ${total === 1 ? "the one entry" : `all ${total} entries`}.${known ? " They are separate companies." : " Whether the two are separate is for you to judge."}`;
  else if (groups.both.length > 0) first = `TWO KEEPERS FOR SOME: ${wName} and TrustNotch both vouch for ${spans(groups.both)}${groups.both.length < total ? `, not for all ${total}` : ""}.`;
  else if (part.length > 0) first = `PAYLOAD ONLY: ${wName} vouches for ${partSpans} whole, TrustNotch only for part of ${part.length === 1 ? "it" : "each"}.`;
  else first = "NOT TWO KEEPERS: no entry is vouched for by both.";
  const lines: string[] = [];
  if (from > 0) lines.push(`NOT CHECKED: ${from === 1 ? "entry 1 is" : `entries 1 to ${from} are`} in older files that were not given. Give those files first.`);
  if (part.length > 0) {
    lines.push(`Payload only: ${partSpans}. TrustNotch never saw ${part.slice(0, 5).map((p) => `${names(p.unseen)} (entry ${p.entry})`).join("; ")}${part.length > 5 ? "; ..." : ""}. To have two keepers for all of an entry, send TrustNotch the whole line.`);
  }
  if (groups.witnessOnly.length > 0) lines.push(`Only ${wName}: ${spans(groups.witnessOnly)}.`);
  if (groups.trustNotchOnly.length > 0) lines.push(`Only TrustNotch, for all or part of it: ${spans(groups.trustNotchOnly)}.`);
  if (groups.unmatched.length > 0) lines.push(`A TrustNotch receipt is in the entry, but not for anything the entry says as a whole, so it doesn't count: ${spans(groups.unmatched)}. Keep the exact payload you sent beside it, as "payload".`);
  if (erased.length > 0) lines.push(`Erased by the log's owner, so neither counts for what it said: ${spans(erased)}.`);
  if (groups.neither.length > 0) lines.push(`Nobody outside: ${spans(groups.neither)}.`);
  for (const e of early.slice(0, 5)) lines.push(`TrustNotch's date DOESN'T FIT, so its receipt doesn't count: ${e}.`);
  if (early.length > 5) lines.push(`${early.length - 5} more dates don't fit.`);
  if (open) lines.push("There is more text after the last entry; nobody outside vouches for it.");
  if (strays.length > 0) lines.push(`TrustNotch vouches for ${strays.length} entr${strays.length === 1 ? "y" : "ies"} that ${strays.length === 1 ? "is" : "are"} not in this log (${strays.slice(0, 3).join(", ")}${strays.length > 3 ? ", ..." : ""}). They may belong to another log of the same account, or were left out or changed here.`);
  for (const b of bad.slice(0, 5)) lines.push(`TrustNotch receipt NOT USED: ${b}.`);
  if (bad.length > 5) lines.push(`${bad.length - 5} more TrustNotch receipts were not used.`);
  if (good.size > 0) {
    const dates = [...good.values()].map((p) => p.createdAt).sort();
    lines.push(`TrustNotch account: ${account}. Its receipts verify under TrustNotch's published key. ${dates.length === 1 ? `Its date: ${dates[0]}.` : `Their dates: ${dates[0]} to ${dates.at(-1)}.`}`);
  }
  const blocks = [...good.values()].map((p) => (pause(32), trustNotchBlock(p))).filter((b) => b !== null);
  if (blocks.length > 0) lines.push(`${blocks.length} of ${good.size} TrustNotch proofs claim a Bitcoin block (first: ${blocks[0]!.height}, merkle root ${blocks[0]!.merkleRoot}). Compare it with any block explorer.`);
  lines.push("", `${wName}: ${w.text}`, "", "What each one shows: TrustNotch's receipt is for one entry by itself. The witness's is for the whole log so far, so it also shows each entry's place, and an entry taken out after its receipt.");
  const fine = all && strays.length === 0 && bad.length === 0;
  const found: Finding[] = [{ exit: fine ? EXIT.ok : EXIT.waiting, verdict: first.slice(0, first.indexOf(":")), first, more: lines }];
  if (w.exit !== EXIT.ok) found.push({ exit: w.exit, verdict: w.verdict, first: w.text.split("\n")[0]! });
  return { ...conclude(found), ...groups, erased, notGiven: from, strays, witness: w };
}

// A program may ask TrustNotch first and write its entry afterwards, or export its log
// now and then. More than this is another occasion with the same content.
const WRITTEN_LATE_MS = 3_600_000;

interface Seen {
  count: number;
  at: string;
}

// Why a TrustNotch receipt is older than the entry it is offered for, or null.
function tooEarly(p: TrustNotchProof, s: Sent, before: Seen | undefined): string | null {
  const at = Date.parse(p.createdAt);
  if (s.time !== undefined && Date.parse(s.time) - at > CLOCK_MS) return `TrustNotch signed on ${p.createdAt}, and what it signed for says it was made on ${quoted(s.time)}`;
  if (before !== undefined && Date.parse(before.at) - at > WRITTEN_LATE_MS) return `TrustNotch signed on ${p.createdAt}, and on ${before.at} the log had ${before.count === 1 ? "1 entry" : `${before.count} entries`} and not this one, so that receipt is for an earlier entry that said the same`;
  return null;
}

// For each entry, the last receipt from before it was in the log. Entries are asked for
// in order.
function seenBefore(w: FilesResult): (n: number) => Seen | undefined {
  const seen = (w.used ?? []).map((r) => ({ count: countOf(r), at: r["received_at"]! })).sort((a, b) => a.count - b.count);
  let i = 0;
  return (n) => {
    while (i < seen.length && seen[i]!.count < n) i++;
    return seen[i - 1];
  };
}

function names(n: readonly string[]): string {
  return n.slice(0, 6).map(quoted).join(", ") + (n.length > 6 ? ` and ${n.length - 6} more` : "");
}
