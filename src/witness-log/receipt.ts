// The receipt for one entry, witness.action/1, and the proof that ties a witness
// receipt to Bitcoin, witness.anchor-proof/1 (docs/spec/witness-log-1.md
// sections 3 and 4). Building and checking; the network calls are fetchAnchor
// and blockMerkleRoots only.

import { createHash } from "node:crypto";
import { jcsBytes } from "../vendor/recorder/index.js";
import { WITNESS_RECEIPT_TYPE, verifyWitnessSignature, type WitnessReceipt } from "../witness.js";
import { readOts, type BitcoinClaim } from "./ots.js";
import { SESSION_PREFIX, parseLogId, witnessPubOf, type LogId, type WitnessChoice } from "./state.js";
import { contentHash, leafAt, leafHash, rootFromPath, tagged, untag, type HashTree } from "./tree.js";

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
  witness_receipt: WitnessReceipt;
  anchor?: Record<string, unknown>;
}

export function countOf(r: WitnessReceipt): number {
  const c = r["count"];
  return typeof c === "string" && /^[1-9][0-9]{0,15}$/.test(c) && Number.isSafeInteger(Number(c)) ? Number(c) : 0;
}

// How many entries the receipt before this one was for (0: it is the log's first), when
// the witness checked that this one extends it (spec section 2.1). Undefined when the
// receipt doesn't say, NaN when what it says is malformed.
export function extendsOf(r: WitnessReceipt): number | undefined {
  const c = r["extends_count"];
  if (c === undefined) return undefined;
  return /^(0|[1-9][0-9]{0,15})$/.test(c) ? Number(c) : NaN;
}

// Why a witness receipt can't be relied on for this log, or null when it can.
export function receiptFault(r: unknown, id: LogId, w: WitnessChoice): string | null {
  if (typeof r !== "object" || r === null || Array.isArray(r)) return "it is not a receipt";
  const o = r as Record<string, unknown>;
  if (!Object.values(o).every((v) => typeof v === "string")) return "it is not a receipt";
  if (o["type"] !== WITNESS_RECEIPT_TYPE) return "it is not a witness receipt";
  if (o["witness"] !== w.name) return `it names another witness (expected ${w.name})`;
  if (o["public_key_id"] !== w.keyId) return `it was signed under another key (expected ${w.keyId})`;
  if (!verifyWitnessSignature(o, witnessPubOf(w).pubObj)) return "its signature does not verify";
  if (o["kid"] !== id.kid || o["session_id"] !== id.sessionId) return "it belongs to another log";
  if (countOf(o as WitnessReceipt) === 0) return "its entry count is malformed";
  if (untag(o["last_entry_hash"]) === null) return "its hash is malformed";
  if (!/^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(String(o["received_at"]))) return "its time is malformed";
  if (o["fork"] !== "true" && o["fork"] !== "false") return "it doesn't say whether it is a fork";
  if (Object.hasOwn(o, "extends_count") && !(extendsOf(o as WitnessReceipt)! < countOf(o as WitnessReceipt))) return "what it says it extends is malformed";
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

export function buildActionReceipt(tree: HashTree, id: LogId, entry: number, r: WitnessReceipt, anchor?: Record<string, unknown>): ActionReceipt {
  const size = countOf(r);
  return {
    type: ACTION_RECEIPT_TYPE,
    log_id: `${id.kid}/${id.sessionId}`,
    entry,
    leaf_hash: tagged(tree.leaf(entry - 1)),
    path: tree.path(entry - 1, size).map(tagged),
    witness_receipt: r,
    ...(anchor === undefined ? {} : { anchor }),
  };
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
export function checkStatement(v: unknown, w: WitnessChoice): Statement {
  const b = v as Record<string, unknown> | null;
  if (typeof b !== "object" || b === null || !Object.values(b).every((x) => typeof x === "string")) throw new Error("its batch statement is malformed");
  if (b["type"] !== ANCHOR_TYPE || b["tree"] !== "rfc6962-sha256" || b["witness"] !== w.name || b["public_key_id"] !== w.keyId) throw new Error("its batch statement is of another kind or from another witness");
  if (!verifyWitnessSignature(b, witnessPubOf(w).pubObj)) throw new Error("the signature on its batch statement does not verify");
  const root = untag(b["root"]);
  if (!/^[1-9][0-9]{0,8}$/.test(String(b["receipts"])) || !/^[1-9][0-9]{0,14}$/.test(String(b["batch"])) || root === null) throw new Error("its batch statement is malformed");
  return { batch: Number(b["batch"]), receipts: Number(b["receipts"]), root, createdAt: String(b["created_at"]) };
}

// Checks a witness.anchor-proof/1 for exactly this receipt. Throws on any fault.
export function checkAnchor(proof: unknown, receipt: WitnessReceipt, w: WitnessChoice): AnchorCheck {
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
  const ots = p["ots"] as Record<string, unknown> | null;
  if (typeof ots !== "object" || ots === null) throw new Error("it has no timestamp part");
  const base = { batch, createdAt };
  if (!(Date.parse(base.createdAt) >= Date.parse(receipt["received_at"]!))) throw new Error("its batch is dated before the receipt");
  if (ots["proof_base64"] === null || ots["proof_base64"] === undefined) return { ...base, status: "failed", claims: [] };
  if (typeof ots["proof_base64"] !== "string") throw new Error("its timestamp part is malformed");
  const read = readOts(Buffer.from(ots["proof_base64"], "base64"));
  if (read.digest !== createHash("sha256").update(jcsBytes(b)).digest("hex")) throw new Error("its timestamp is for something else");
  // What the proof ends in decides, not the status the witness reports.
  return { ...base, status: read.bitcoin.length > 0 ? "complete" : "pending", claims: read.bitcoin };
}

export interface ActionCheck {
  logId: string;
  entry: number;
  receivedAt: string;
  count: number;
  // extendsOf the witness receipt.
  extends?: number;
  entryChecked: boolean; // the entry's own bytes were given and match
  anchor?: AnchorCheck;
}

// Checks a witness.action/1 receipt, with the entry's bytes when given. Throws a
// plain sentence on any fault.
export function checkActionReceipt(v: unknown, w: WitnessChoice, entryBytes?: Buffer): ActionCheck {
  const o = v as Record<string, unknown> | null;
  if (typeof o !== "object" || o === null || o["type"] !== ACTION_RECEIPT_TYPE) throw new Error("this is not a receipt for a log entry");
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
  if (!r["session_id"]!.startsWith(SESSION_PREFIX)) throw new Error("the witness receipt was made under another rule");
  const entry = o["entry"];
  const count = countOf(r);
  if (typeof entry !== "number" || !Number.isSafeInteger(entry) || entry < 1 || entry > count) throw new Error("its entry number is outside what the witness saw");
  const leaf = untag(o["leaf_hash"]);
  const path = pathOf(o["path"]);
  if (leaf === null || path === null) throw new Error("its proof is malformed");
  const root = rootFromPath(leaf, entry - 1, count, path);
  if (root === null || tagged(root) !== r["last_entry_hash"]) throw new Error("its proof does not lead to what the witness signed");
  if (entryBytes !== undefined && !leafAt(entry - 1, contentHash(entryBytes)).equals(leaf)) throw new Error("the entry given is not the one this receipt is for");
  const out: ActionCheck = { logId: o["log_id"], entry, receivedAt: r["received_at"]!, count, entryChecked: entryBytes !== undefined };
  const before = extendsOf(r);
  if (before !== undefined) out.extends = before;
  if (o["anchor"] !== undefined) {
    try {
      out.anchor = checkAnchor(o["anchor"], r, w);
    } catch (e) {
      throw new Error(`its Bitcoin part can't be used: ${(e as Error).message}`);
    }
  }
  return out;
}

const MAX_PROOF_BYTES = 262_144;

async function readUpTo(res: Response, max: number): Promise<string> {
  const parts: Uint8Array[] = [];
  let size = 0;
  for await (const c of (res.body ?? []) as AsyncIterable<Uint8Array>) {
    if ((size += c.length) > max) throw new Error("the witness's answer was too long");
    parts.push(c);
  }
  return Buffer.concat(parts).toString("utf8");
}

export type AnchorAnswer = { kind: "proof"; proof: Record<string, unknown>; check: AnchorCheck } | { kind: "not_yet" } | { kind: "none"; why: string };

// Asks the witness for a receipt's Bitcoin proof. Never throws: a witness without
// this service, or one that can't be reached, only means there is no proof to show.
export async function fetchAnchor(w: WitnessChoice, r: WitnessReceipt, timeoutMs = 10_000, stop?: AbortSignal): Promise<AnchorAnswer> {
  const q = new URLSearchParams({ kid: r["kid"]!, session_id: r["session_id"]!, count: r["count"]!, last_entry_hash: r["last_entry_hash"]! });
  // Not AbortSignal.any: Node 20.0 to 20.2 lack it.
  const ends = new AbortController();
  const timer = setTimeout(() => ends.abort(new DOMException("timeout", "TimeoutError")), timeoutMs);
  const onStop = (): void => ends.abort(new Error("stopped"));
  if (stop?.aborted) onStop();
  else stop?.addEventListener("abort", onStop, { once: true });
  try {
    const res = await fetch(`${w.url}/v1/witness/anchor?${q.toString()}`, { redirect: "error", headers: { connection: "close" }, signal: ends.signal });
    const text = await readUpTo(res, MAX_PROOF_BYTES);
    if (res.status === 202) return { kind: "not_yet" };
    if (res.status !== 200) return { kind: "none", why: res.status === 404 ? "this witness has no Bitcoin proof for it" : `the witness answered ${res.status}` };
    const p = JSON.parse(text) as Record<string, unknown>;
    const check = checkAnchor(p, r, w);
    const ots = p["ots"] as Record<string, unknown>;
    // Only the members that were checked are kept.
    const proof = { type: p["type"], receipt: p["receipt"], leaf_index: p["leaf_index"], path: p["path"], batch: p["batch"], ots: { status: check.status, proof_base64: ots["proof_base64"] ?? null } };
    return { kind: "proof", proof, check };
  } catch (e) {
    return { kind: "none", why: (e as Error).name === "TimeoutError" ? "the witness took too long" : e instanceof SyntaxError ? "the witness's answer was not JSON" : (e as Error).message };
  } finally {
    clearTimeout(timer);
    stop?.removeEventListener("abort", onStop);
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
        const res = await fetch(base + path, { redirect: "error", headers: { connection: "close" }, signal: AbortSignal.timeout(15_000) });
        if (res.status !== 200) throw new Error(`${base} answered ${res.status}`);
        return (await res.text()).trim();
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
