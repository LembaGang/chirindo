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
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { collectReceiptsFromWitness, witnessPubFromRaw, type WitnessReceipt } from "../witness.js";
import { checkFiles, type CheckRequest, type CheckResult } from "./check.js";
import { EXIT_NOT_ASKED } from "./exit.js";
import { EntrySplitter } from "./log.js";
import { readOts } from "./ots.js";
import { countOf, receiptFault } from "./receipt.js";
import { EXIT, HO_WITNESS, WitnessLogError, parseEvidence, readReceipts, stateDirFor } from "./state.js";
import { leafHash, rootFromPath } from "./tree.js";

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

// A full proof (GET /v1/logs/{id}/proof) or the answer to POST /v1/logs. Undefined
// when it is neither.
export function readTrustNotch(v: unknown): TrustNotchProof | undefined {
  if (!isObj(v)) return undefined;
  if (typeof v["receipt_signature"] === "string" && typeof v["content_hash"] === "string") {
    return {
      id: String(v["id"]), account: typeof v["account_id"] === "string" ? v["account_id"] : undefined, contentHash: v["content_hash"], createdAt: String(v["created_at"]),
      signature: Buffer.from(v["receipt_signature"], "base64").toString("hex"), keyId: Number(v["receipt_key_id"]),
    };
  }
  const { entry: e, receipt: r, version } = v;
  if (!isObj(e) || !isObj(r) || !isObj(version) || typeof e["content_hash"] !== "string") return undefined;
  if (version["proof_format"] !== 1 || version["leaf_format"] !== 1) throw new WitnessLogError(EXIT.unreadable, "A TrustNotch proof is in a format this version doesn't know (it knows format 1).");
  const i = v["inclusion"];
  const a = v["anchor"];
  return {
    id: String(e["id"]), account: String(e["account_id"]), contentHash: e["content_hash"], createdAt: String(e["created_at"]), signature: String(r["signature"]), keyId: Number(r["key_id"]),
    batch: isObj(i) && Array.isArray(i["audit_path"])
      ? { index: Number(i["leaf_index"]), size: Number(i["tree_size"]), root: String(i["merkle_root"]), path: i["audit_path"].map(String), ots: isObj(a) && typeof a["ots_proof"] === "string" ? a["ots_proof"] : null }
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
    if (isObj(v)) return `{${Object.keys(v).sort(byCodePoint).map((k) => `${JSON.stringify(k)}:${write(v[k])}`).join(",")}}`;
    return JSON.stringify(v);
  };
  const text = write(JSON.parse(json));
  return bad ? undefined : createHash("sha256").update(text, "utf8").digest("hex");
}

function byCodePoint(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

// Proofs from a file: one JSON document, a list, or one to a line.
export function readProofs(path: string): TrustNotchProof[] {
  const text = readFileSync(path, "utf8");
  let docs: unknown[];
  try {
    const one: unknown = JSON.parse(text);
    docs = Array.isArray(one) ? one : [one];
  } catch {
    try {
      docs = text.split("\n").filter((l) => l.trim() !== "").map((l) => JSON.parse(l) as unknown);
    } catch {
      throw new WitnessLogError(EXIT.unreadable, `${path} holds no JSON proofs.`);
    }
  }
  return docs.map((d, i) => {
    const p = readTrustNotch(d);
    if (p === undefined) throw new WitnessLogError(EXIT.unreadable, `Number ${i + 1} in ${path} is not a TrustNotch proof.`);
    return p;
  });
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

// What an entry may have been sent to TrustNotch as.
interface Sent {
  hash: string;
  // The members of the entry that were not in it.
  unseen: string[];
  // When that content says it was made, if it says.
  time?: string | undefined;
}

// The whole line, the whole entry written out as a payload, or its whole `payload` or
// `action`; the first of them says most. Nothing smaller: a receipt for "ok" says
// nothing about an amount beside it. And the answers that the entry holds.
function readEntry(line: Buffer): { sent: Sent[]; held: TrustNotchProof[] } {
  const sent: Sent[] = [{ hash: createHash("sha256").update(line).digest("hex"), unseen: [] }];
  const held: TrustNotchProof[] = [];
  if (line.length > MAX_COMPARED) return { sent, held };
  const text = line.toString("utf8");
  let v: unknown;
  try {
    v = JSON.parse(text);
    if (!isObj(v) || findDuplicateMember(text) !== null) return { sent, held };
  } catch {
    return { sent, held };
  }
  const entry = v;
  const timeOf = (x: unknown): string | undefined => (isObj(x) && typeof x["time"] === "string" ? x["time"] : undefined);
  sent[0]!.time = timeOf(entry);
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
  if (hasFraction(text)) return { sent, held };
  const beside = (o: Obj, seen: string, prefix = ""): string[] => Object.keys(o).filter((k) => k !== seen).flatMap((k) => unsigned(o[k], prefix + k));
  const add = (m: unknown, unseen: () => string[]): void => {
    if (m === undefined) return;
    try {
      const hash = trustNotchPayloadHash(JSON.stringify(m));
      if (hash !== undefined) sent.push({ hash, unseen: unseen(), time: timeOf(m) });
    } catch {
      /* nested too deep to write out */
    }
  };
  const action = entry["action"];
  add(entry, () => []);
  add(entry["payload"], () => beside(entry, "payload"));
  add(action, () => beside(entry, "action"));
  if (isObj(action)) add(action["payload"], () => [...beside(entry, "action"), ...beside(action, "payload", "action.")]);
  return { sent, held };
}

// The members of TrustNotch's own answer and proof. Anything else in one was put there
// by someone else.
const THEIRS = new Set([
  "id", "account_id", "content_hash", "created_at", "receipt_signature", "receipt_key_id",
  ...["version", "version.proof_format", "version.leaf_format", "entry", "entry.id", "entry.account_id", "entry.content_hash", "entry.created_at", "leaf_hash"],
  ...["receipt", "receipt.signature", "receipt.key_id", "inclusion", "inclusion.leaf_index", "inclusion.tree_size", "inclusion.merkle_root", "inclusion.audit_path"],
  ...["anchor", "anchor.ots_status", "anchor.bitcoin_block_height", "anchor.bitcoin_block_hash", "anchor.bitcoin_tx_id", "anchor.confirmations", "anchor.ots_proof"],
]);

// What a member adds to the entry that TrustNotch never saw: all of it, or, when it is
// TrustNotch's own answer, whatever that holds beside its format.
function unsigned(v: unknown, name: string): string[] {
  try {
    if (!isObj(v) || readTrustNotch(v) === undefined) return [name];
  } catch {
    return [name];
  }
  const extra = (o: Obj, at: string): string[] =>
    Object.keys(o).flatMap((k) => (!THEIRS.has(at + k) ? [`${name}.${at}${k}`] : isObj(o[k]) ? extra(o[k], `${at}${k}.`) : []));
  return extra(v, "");
}
const MAX_COMPARED = 1 << 20;

export interface KeepersRequest extends CheckRequest {
  // Files of TrustNotch proofs. Answers held in the log's own entries are used too.
  proofs?: string | undefined;
  // Only receipts for this account count.
  account?: string | undefined;
  keys?: Readonly<Record<number, string>> | undefined;
}

export interface KeepersResult {
  exit: number;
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
  // Entries in older files that weren't given.
  notGiven: number;
  // Good TrustNotch receipts for content that no entry here has.
  strays: string[];
  witness: CheckResult;
}

export async function checkKeepers(q: KeepersRequest): Promise<KeepersResult> {
  const w = await checkFiles(q);
  const keys = q.keys ?? TRUSTNOTCH_KEYS;
  const bad: string[] = [];
  const good = new Map<string, TrustNotchProof>(); // by TrustNotch's id
  const byHash = new Map<string, string[]>();
  let account = q.account;
  const take = (given: TrustNotchProof): string | null => {
    if (good.has(given.id)) return good.get(given.id)!.contentHash === given.contentHash ? given.id : null;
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
  if (q.proofs !== undefined) for (const p of readProofs(q.proofs)) take(p);

  const entries: Buffer[] = [];
  q.paths.forEach((path, i) => {
    const s = new EntrySplitter();
    for (const e of s.push(path.endsWith(".gz") ? gunzipSync(readFileSync(path)) : readFileSync(path))) entries.push(Buffer.from(e));
    if (i < q.paths.length - 1 || w.coveredThrough === entries.length + 1) for (const e of s.end()) entries.push(e);
  });
  const read = entries.map(readEntry);
  for (const r of read) for (const p of r.held) take(p);

  // Entries whose older files weren't given are left out of the comparison.
  const from = q.id === undefined && w.entries > entries.length ? w.entries - entries.length : 0;
  const covered = w.verdict === "UNCHANGED" ? w.coveredThrough : 0;
  const groups = { both: [] as number[], witnessOnly: [] as number[], trustNotchOnly: [] as number[], neither: [] as number[], unmatched: [] as number[], payloadOnly: [] as { entry: number; unseen: string[] }[], misdated: [] as number[] };
  const used = new Set<string>();
  const early: string[] = [];
  const before = good.size === 0 ? null : await seenBefore(q, w);
  read.forEach(({ sent, held }, i) => {
    const n = from + i + 1;
    // One receipt stands for one entry; the one the entry holds comes first.
    const own = held.filter((p) => good.has(p.id) && !used.has(p.id)).map((p) => p.id);
    let match: { id: string; s: Sent; why: string | null } | undefined;
    for (const s of sent) {
      const ids = (byHash.get(s.hash) ?? []).filter((x) => !used.has(x)).sort((a, b) => Number(own.includes(b)) - Number(own.includes(a)));
      for (const id of ids) {
        if (match?.why === null) break;
        const why = tooEarly(good.get(id)!, s, before?.(n));
        if (match === undefined || why === null) match = { id, s, why };
      }
    }
    if (match !== undefined) {
      used.add(match.id);
      if (match.why !== null) {
        groups.misdated.push(n);
        early.push(`entry ${n}: ${match.why}`);
      } else if (n > covered) groups.trustNotchOnly.push(n);
      else if (match.s.unseen.length > 0) groups.payloadOnly.push({ entry: n, unseen: match.s.unseen });
      else groups.both.push(n);
      return;
    }
    if (own[0] !== undefined) used.add(own[0]);
    (own[0] !== undefined ? groups.unmatched : n <= covered ? groups.witnessOnly : groups.neither).push(n);
  });
  const strays = [...good.keys()].filter((id) => !used.has(id));

  const total = from + entries.length;
  const open = w.notCovered > 0 && entries.length > 0 && w.entries === total && w.coveredThrough === w.entries; // text after the last newline
  const known = w.witness.keyHex === HO_WITNESS.keyHex && w.witness.url === HO_WITNESS.url;
  const wName = known ? "Headless Oracle's witness" : `the witness ${w.witness.name}`;
  const all = total > 0 && groups.both.length === total && !open;
  const part = groups.payloadOnly;
  const partSpans = spans(part.map((p) => p.entry));
  const lines: string[] = [];
  if (all) lines.push(`TWO KEEPERS: ${wName} and TrustNotch both vouch for ${total === 1 ? "the one entry" : `all ${total} entries`}.${known ? " They are separate companies." : " Whether the two are separate is for you to judge."}`);
  else if (groups.both.length > 0) lines.push(`TWO KEEPERS FOR SOME: ${wName} and TrustNotch both vouch for ${spans(groups.both)}${groups.both.length < total ? `, not for all ${total}` : ""}.`);
  else if (part.length > 0) lines.push(`PAYLOAD ONLY: ${wName} vouches for ${partSpans} whole, TrustNotch only for part of ${part.length === 1 ? "it" : "each"}.`);
  else lines.push("NOT TWO KEEPERS: no entry is vouched for by both.");
  if (from > 0) lines.push(`NOT CHECKED: ${from === 1 ? "entry 1 is" : `entries 1 to ${from} are`} in older files that were not given. Give those files first.`);
  if (part.length > 0) {
    lines.push(`Payload only: ${partSpans}. TrustNotch never saw ${part.slice(0, 5).map((p) => `${names(p.unseen)} (entry ${p.entry})`).join("; ")}${part.length > 5 ? "; ..." : ""}. To have two keepers for all of an entry, send TrustNotch the whole line.`);
  }
  if (groups.witnessOnly.length > 0) lines.push(`Only ${wName}: ${spans(groups.witnessOnly)}.`);
  if (groups.trustNotchOnly.length > 0) lines.push(`Only TrustNotch, for all or part of it: ${spans(groups.trustNotchOnly)}.`);
  if (groups.unmatched.length > 0) lines.push(`A TrustNotch receipt is in the entry, but not for anything the entry says as a whole, so it doesn't count: ${spans(groups.unmatched)}. Keep the exact payload you sent beside it, as "payload".`);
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
    if (before === null) lines.push("TrustNotch's dates were NOT COMPARED with the log's receipts, which could not be read again.");
  }
  const blocks = [...good.values()].map(trustNotchBlock).filter((b) => b !== null);
  if (blocks.length > 0) lines.push(`${blocks.length} of ${good.size} TrustNotch proofs claim a Bitcoin block (first: ${blocks[0]!.height}, merkle root ${blocks[0]!.merkleRoot}). Compare it with any block explorer.`);
  lines.push("", `${wName}: ${w.text}`, "", "What each one shows: TrustNotch's receipt is for one entry by itself. The witness's is for the whole log so far, so it also shows each entry's place, and an entry taken out after its receipt.");
  const fine = all && strays.length === 0 && bad.length === 0 && before !== null;
  const exit = w.exit === EXIT.changed || w.exit === EXIT.shorter ? w.exit : !fine ? EXIT.waiting : w.offline === true ? EXIT_NOT_ASKED : EXIT.ok;
  return { exit, text: lines.join("\n"), ...groups, notGiven: from, strays, witness: w };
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
  if (s.time !== undefined && Date.parse(s.time) - at > CLOCK_MS) return `TrustNotch signed on ${p.createdAt}, and what it signed for says it was made on ${s.time}`;
  if (before !== undefined && Date.parse(before.at) - at > WRITTEN_LATE_MS) return `TrustNotch signed on ${p.createdAt}, and on ${before.at} the log had ${before.count === 1 ? "1 entry" : `${before.count} entries`} and not this one, so that receipt is for an earlier entry that said the same`;
  return null;
}

// For each entry, the last receipt from before it was in the log. Entries are asked for
// in order. Null when the receipts can't be had.
async function seenBefore(q: KeepersRequest, w: Awaited<ReturnType<typeof checkFiles>>): Promise<((n: number) => Seen | undefined) | null> {
  let rows: readonly unknown[] = q.receipts !== undefined ? parseEvidence(q.receipts).receipts : q.id === undefined ? readReceipts(stateDirFor(q.paths.at(-1)!)) : [];
  if (rows.length === 0 && q.offline !== true) {
    const got = await collectReceiptsFromWitness(w.witness.url, w.id.kid, w.id.sessionId);
    if (!got.ok) return null;
    rows = got.receipts;
  }
  const seen = (rows.filter((r) => receiptFault(r, w.id, w.witness) === null) as WitnessReceipt[]).map((r) => ({ count: countOf(r), at: r["received_at"]! })).sort((a, b) => a.count - b.count);
  let i = 0;
  return (n) => {
    while (i < seen.length && seen[i]!.count < n) i++;
    return seen[i - 1];
  };
}

function names(n: readonly string[]): string {
  const shown = n.slice(0, 6).map((x) => JSON.stringify(x.length > 60 ? `${x.slice(0, 57)}...` : x));
  return shown.join(", ") + (n.length > 6 ? ` and ${n.length - 6} more` : "");
}

// "entries 1 to 3, 7"
function spans(n: readonly number[]): string {
  const out: string[] = [];
  for (let i = 0; i < n.length; ) {
    let j = i;
    while (j + 1 < n.length && n[j + 1] === n[j]! + 1) j++;
    out.push(i === j ? String(n[i]) : `${n[i]} to ${n[j]}`);
    i = j + 1;
  }
  const shown = out.length > 12 ? [...out.slice(0, 12), "..."] : out;
  return `${n.length === 1 ? "entry" : "entries"} ${shown.join(", ")}`;
}
