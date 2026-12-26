// The receipt for one entry, witness.action/1, and the proof that ties a witness
// receipt to Bitcoin, witness.anchor-proof/1 (docs/spec/witness-log-1.md
// sections 3 and 4). Building and checking; the network calls are fetchAnchor
// and blockMerkleRoots only.

import { createHash } from "node:crypto";
import { jcsBytes } from "../vendor/recorder/index.js";
import { WITNESS_RECEIPT_TYPE, type WitnessReceipt } from "../witness.js";
import { ask } from "../ask.js";
import { getJson } from "./fetch.js";
import { batchKeyFault, judgeReceipts, type InBatch } from "./handover.js";
import { extendsIn } from "./history.js";
import type { KnownWitness } from "./known.js";
import { readOts, type BitcoinClaim } from "./ots.js";
import { quoted } from "./say.js";
import { MAX_COUNT, sealedLeaf } from "./seal.js";
import { HALF, HEX32, allStrings, decimal, isObject, isTime, objectHash, type Strings } from "./signed.js";
import { parseLogId, type LogId } from "./state.js";
import { contentHash, leafHash, rootFromPath, tagged, untag, type HashTree } from "./tree.js";

export const ACTION_RECEIPT_TYPE = "witness.action/1";
export const ANCHOR_TYPE = "witness.anchor/1";
export const ANCHOR_PROOF_TYPE = "witness.anchor-proof/1";
const MAX_PATH = 64;

export interface ActionReceipt {
  type: typeof ACTION_RECEIPT_TYPE;
  log_id: string;
  entry: number;
  leaf_hash: string;
  path: string[];
  // Without it nobody can tell from this receipt what the entry says, or test a guess.
  salt?: string;
  entry_text?: string;
  witness_receipt: WitnessReceipt;
  anchor?: Record<string, unknown>;
  // For people: what the receipt can't show.
  note?: string;
}

export function countOf(r: WitnessReceipt): number {
  return decimal(r["count"], MAX_COUNT) || 0;
}

// What a log's first receipt can't show, when it came after more than one entry.
export function firstSeenNote(r: WitnessReceipt): string | undefined {
  const n = countOf(r);
  return r["extends_count"] === "0" && n > 1 ? `The first ${n} entries were first seen on ${r["received_at"]}; earlier changes wouldn't show.` : undefined;
}

// Why a witness receipt can't be relied on for this log, or null when it can. Whether one
// under a key that was replaced still counts is for judgeReceipts.
export function receiptFault(r: unknown, id: LogId, w: KnownWitness): string | null {
  if (!allStrings(r)) return "it is not a receipt";
  if (r["type"] !== WITNESS_RECEIPT_TYPE) return "it is not a witness receipt";
  if (r["witness"] !== w.name) return `it names another witness (expected ${quoted(w.name)})`;
  const key = w.keyFault(r);
  if (key !== null) return key;
  if (r["kid"] !== id.kid || r["session_id"] !== id.sessionId) return "it belongs to another log";
  if (countOf(r) === 0) return "its entry count is malformed";
  if (untag(r["last_entry_hash"]) === null) return "its hash is malformed";
  if (!isTime(r["received_at"])) return "its time is malformed";
  if (r["fork"] !== "true" && r["fork"] !== "false") return "it doesn't say whether it is a fork";
  if (extendsIn(r) === null) return "what it says it extends is malformed";
  return null;
}

// The earliest witness receipt that covers `entry` (from 1), or undefined.
export function coveringReceipt(receipts: readonly WitnessReceipt[], entry: number): WitnessReceipt | undefined {
  let best: WitnessReceipt | undefined;
  for (const r of receipts) if (r["fork"] === "false" && countOf(r) >= entry && (best === undefined || countOf(r) < countOf(best))) best = r;
  return best;
}

// Whether a receipt's path leads to what the witness signed.
export function holdsTogether(a: ActionReceipt): boolean {
  const root = rootFromPath(untag(a.leaf_hash)!, a.entry - 1, countOf(a.witness_receipt), a.path.map((h) => untag(h)!));
  return root !== null && tagged(root) === a.witness_receipt["last_entry_hash"];
}

const ERASED_NOTE = "The log's owner erased this entry: its number and its time stand, and what it said isn't kept.";

export function buildActionReceipt(tree: HashTree, id: LogId, entry: number, r: WitnessReceipt, salt: Buffer | null): ActionReceipt {
  const note = salt === null ? ERASED_NOTE : firstSeenNote(r);
  return {
    type: ACTION_RECEIPT_TYPE,
    log_id: `${id.kid}/${id.sessionId}`,
    entry,
    leaf_hash: tagged(tree.leaf(entry - 1)),
    path: tree.path(entry - 1, countOf(r)).map(tagged),
    ...(salt === null ? {} : { salt: salt.toString("hex") }),
    witness_receipt: r,
    ...(note !== undefined && entry <= countOf(r) ? { note } : {}),
  };
}

// The entry in the receipt itself, when it is text.
export function withText(a: ActionReceipt, bytes: Buffer): ActionReceipt {
  const text = bytes.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(bytes)) return a;
  const { witness_receipt, note, ...rest } = a;
  return { ...rest, entry_text: text, witness_receipt, ...(note === undefined ? {} : { note }) };
}

export interface AnchorCheck {
  batch: number;
  createdAt: string;
  status: "pending" | "complete" | "failed";
  claims: BitcoinClaim[]; // what the proof itself ends in; empty until confirmed
}

function pathOf(v: unknown): Buffer[] | null {
  if (!Array.isArray(v) || v.length > MAX_PATH) return null;
  const out = v.map(untag);
  return out.every((x): x is Buffer => x !== null) ? out : null;
}

export interface Statement {
  batch: number;
  receipts: number;
  root: Buffer;
  createdAt: string;
}

// Checks one batch statement, witness.anchor/1, by itself. Throws on any fault.
export function checkStatement(b: unknown, w: KnownWitness): Statement {
  if (!allStrings(b)) throw new Error("its batch statement is malformed");
  if (b["type"] !== ANCHOR_TYPE || b["tree"] !== "rfc6962-sha256" || b["witness"] !== w.name) throw new Error("its batch statement is of another kind or from another witness");
  const root = untag(b["root"]);
  if (!/^[1-9][0-9]{0,8}$/.test(String(b["receipts"])) || !/^[1-9][0-9]{0,14}$/.test(String(b["batch"])) || root === null) throw new Error("its batch statement is malformed");
  w.recognise(b);
  const key = batchKeyFault(w.history, b);
  if (key !== null) throw new Error(key);
  return { batch: Number(b["batch"]), receipts: Number(b["receipts"]), root, createdAt: String(b["created_at"]) };
}

// Checks that a witness.anchor-proof/1 shows exactly this receipt in the batch that it names. Throws
// on any fault. What it says of Bitcoin isn't looked at.
export function checkInBatch(proof: unknown, receipt: WitnessReceipt, w: KnownWitness): Pick<AnchorCheck, "batch" | "createdAt"> {
  const p = proof as Record<string, unknown> | null;
  if (typeof p !== "object" || p === null || p["type"] !== ANCHOR_PROOF_TYPE) throw new Error("it is not a proof for a witness receipt");
  const bytes = jcsBytes(receipt);
  if (typeof p["receipt"] !== "object" || p["receipt"] === null || !jcsBytes(p["receipt"]).equals(bytes)) throw new Error("it is for another receipt");
  const b = p["batch"] as Record<string, unknown>;
  const { batch, receipts: size, root, createdAt } = checkStatement(b, w);
  const path = pathOf(p["path"]);
  const index = p["leaf_index"];
  if (path === null || typeof index !== "number") throw new Error("it is malformed");
  const got = rootFromPath(leafHash(bytes), index, size, path);
  if (got === null || !got.equals(root)) throw new Error("the receipt is not in the batch it names");
  return { batch, createdAt };
}

// Checks all of it.
export function checkAnchor(proof: unknown, receipt: WitnessReceipt, w: KnownWitness): AnchorCheck {
  const base = checkInBatch(proof, receipt, w);
  const { createdAt } = base;
  const p = proof as Record<string, unknown>;
  const ots = p["ots"] as Record<string, unknown> | null;
  if (typeof ots !== "object" || ots === null || Array.isArray(ots)) throw new Error("it has no timestamp part");
  if (!isTime(createdAt)) throw new Error("its batch has a malformed time");
  if (!(Date.parse(createdAt) >= Date.parse(receipt["received_at"]!))) throw new Error("its batch is dated before the receipt");
  if (ots["proof_base64"] === null || ots["proof_base64"] === undefined) return { ...base, status: "failed", claims: [] };
  if (typeof ots["proof_base64"] !== "string") throw new Error("its timestamp part is malformed");
  const file = Buffer.from(ots["proof_base64"], "base64");
  if (file.toString("base64") !== ots["proof_base64"]) throw new Error("its timestamp part is malformed");
  const read = readOts(file);
  if (read.digest !== createHash("sha256").update(jcsBytes(p["batch"])).digest("hex")) throw new Error("its timestamp is for something else");
  // What the proof ends in decides, not the status the witness reports.
  return { ...base, status: read.bitcoin.length > 0 ? "complete" : "pending", claims: read.bitcoin };
}

export interface ActionCheck {
  logId: string;
  entry: number;
  receivedAt: string;
  count: number;
  // How many entries the receipt before this one was for. Undefined when the witness
  // doesn't say, and then it didn't check one history.
  extends?: number;
  // The entry's own bytes and its salt were there, and match.
  entryChecked: boolean;
  entry_text?: string;
  anchor?: AnchorCheck;
}

// Checks a witness.action/1 receipt, with the entry's bytes when they are given or in it.
// Throws a plain sentence on any fault.
export function checkActionReceipt(o: unknown, w: KnownWitness, given?: Buffer, batches: readonly Strings[] = []): ActionCheck {
  if (!isObject(o) || o["type"] !== ACTION_RECEIPT_TYPE) throw new Error("this is not a receipt for a log entry");
  if (typeof o["log_id"] !== "string") throw new Error("it names no log");
  let id: LogId;
  try {
    id = parseLogId(o["log_id"]);
  } catch {
    throw new Error("its log ID is malformed");
  }
  const fault = receiptFault(o["witness_receipt"], id, w);
  if (fault !== null) throw new Error(`the witness receipt in it can't be used: ${fault}`);
  const r = o["witness_receipt"] as WitnessReceipt;
  if (r["fork"] === "true") throw new Error("the witness marked it as a second, different record of the same entries");
  const entry = o["entry"];
  const count = countOf(r);
  if (typeof entry !== "number" || !Number.isSafeInteger(entry) || entry < 1 || entry > count) throw new Error("its entry number is outside what the witness saw");
  const leaf = untag(o["leaf_hash"]);
  const path = pathOf(o["path"]);
  if (leaf === null || path === null) throw new Error("its proof is malformed");
  const root = rootFromPath(leaf, entry - 1, count, path);
  if (root === null || tagged(root) !== r["last_entry_hash"]) throw new Error("its proof does not lead to what the witness signed");
  const { salt, entry_text: text } = o;
  if (salt !== undefined && (typeof salt !== "string" || !HEX32.test(salt))) throw new Error("its salt is malformed");
  if (text !== undefined && (typeof text !== "string" || text === "" || HALF.test(text) || /[\r\n]/.test(text))) throw new Error("the entry in it is not one line of text");
  const inside = text === undefined ? undefined : Buffer.from(text, "utf8");
  const fits = (e: Buffer): boolean => sealedLeaf(Buffer.from(salt as string, "hex"), contentHash(e)).equals(leaf);
  if (salt !== undefined && inside !== undefined && !fits(inside)) throw new Error("the entry in it is not the one this receipt is for");
  if (salt !== undefined && given !== undefined && !fits(given)) throw new Error("the entry given is not the one this receipt is for");
  const bytes = given ?? inside;
  const out: ActionCheck = { logId: o["log_id"], entry, receivedAt: r["received_at"]!, count, entryChecked: salt !== undefined && bytes !== undefined };
  if (out.entryChecked) out.entry_text = bytes!.toString("utf8");
  const before = extendsIn(r);
  if (before) out.extends = before.count;
  const proofs: InBatch[] = [];
  if (o["anchor"] !== undefined) {
    try {
      out.anchor = checkAnchor(o["anchor"], r, w);
      proofs.push({ receipt: objectHash(r), batch: (o["anchor"] as { batch: Strings }).batch });
    } catch (e) {
      throw new Error(`its Bitcoin part can't be used: ${(e as Error).message}`);
    }
  }
  const aside = judgeReceipts(w.history, [r], proofs, batches).setAside[0];
  if (aside !== undefined) throw new Error(`the witness receipt in it no longer counts: ${aside.why}`);
  return out;
}

const MAX_PROOF_BYTES = 262_144;

export type AnchorAnswer = { kind: "proof"; proof: Record<string, unknown>; check: AnchorCheck } | { kind: "not_yet" } | { kind: "none"; why: string };

// Asks the witness for a receipt's Bitcoin proof. Never throws: a witness without
// this service, or one that can't be reached, only means there is no proof to show.
export async function fetchAnchor(w: KnownWitness, r: WitnessReceipt, timeoutMs = 10_000, stop?: AbortSignal): Promise<AnchorAnswer> {
  const q = new URLSearchParams({ kid: r["kid"]!, session_id: r["session_id"]!, count: r["count"]!, last_entry_hash: r["last_entry_hash"]! });
  const got = await getJson(`${w.url}/v1/witness/anchor?${q.toString()}`, timeoutMs, MAX_PROOF_BYTES, stop);
  if (got.status === 202) return { kind: "not_yet" };
  if (got.kind === "none") return { kind: "none", why: got.status === 404 ? "this witness has no Bitcoin proof for it" : got.why };
  const p = got.body;
  try {
    const check = checkAnchor(p, r, w);
    const ots = p["ots"] as Record<string, unknown>;
    // Only the members that were checked are kept.
    return { kind: "proof", proof: { type: p["type"], receipt: p["receipt"], leaf_index: p["leaf_index"], path: p["path"], batch: p["batch"], ots: { status: check.status, proof_base64: ots["proof_base64"] ?? null } }, check };
  } catch (e) {
    return { kind: "none", why: (e as Error).message };
  }
}

// Two explorers run by different people. A block's merkle root is asked of both,
// and it counts only when they agree. Whoever runs a Bitcoin node can compare the
// printed root with `bitcoin-cli getblockheader` and needs neither.
const EXPLORERS = ["https://blockstream.info/api", "https://mempool.space/api"];

export interface Block {
  from: string;
  root: string;
  time: string; // ISO 8601, to the second
}

export async function readBlocks(height: number, explorers: readonly string[] = EXPLORERS): Promise<Block[]> {
  return Promise.all(
    explorers.map(async (base) => {
      const get = async (path: string): Promise<string> => {
        const { status, text } = await ask(base + path, { timeoutMs: 15_000, maxBytes: MAX_PROOF_BYTES });
        if (status !== 200) throw new Error(`${base} answered ${status}`);
        return text.trim();
      };
      const hash = await get(`/block-height/${height}`);
      if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${base} gave no block at height ${height}`);
      const text = await get(`/block/${hash}`);
      let b: Record<string, unknown>;
      try {
        b = JSON.parse(text);
      } catch {
        throw new Error(`${base} did not answer with JSON`);
      }
      const { merkle_root: root, timestamp } = b;
      if (typeof root !== "string" || !/^[0-9a-f]{64}$/.test(root) || !Number.isSafeInteger(timestamp)) throw new Error(`${base} gave no merkle root and time`);
      return { from: new URL(base).hostname, root, time: new Date((timestamp as number) * 1000).toISOString() };
    }),
  );
}
