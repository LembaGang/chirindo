// What a downstream's answer to an allowed tools/call reports about an x402
// payment (B-525; docs/spec/proxy-payment-evidence.md sections 5 and 6).
//
// The proxy calls deriveAnswerEvidence once per answer (an L4 line, section 7)
// inside one try, before it deletes the pending entry, so no throw here can
// leave a forwarded call without a receipt. Everything is read from
// strictJsonParse(line): a line with a duplicate member or an unsafe integer
// anywhere yields no label and no error_hash, because the gate and a client
// could read different values from it.
//
// Every label names what the answer SAYS, never what happened to money: the
// seller writes the answer, and the gate checks no transaction.

import type { X402Status } from "./vendor/recorder/record.js";
import { StrictJsonParseError, strictJsonParse } from "./vendor/recorder/index.js";
import { MAX_VALUE_DEPTH, exceedsDepth, hasNonFiniteNumber, isPlainObject } from "./rpc.js";

// The runtime list of the four labels. appendReceipt's boundary guard reads it
// (src/receipt.ts), so a mock of deriveAnswerEvidence must keep it.
export const X402_STATUS_LABELS: readonly X402Status[] = [
  "payment_required",
  "settle_reported_success",
  "settle_reported_failure",
  "indeterminate",
];

export function isX402Status(v: unknown): v is X402Status {
  return typeof v === "string" && (X402_STATUS_LABELS as readonly string[]).includes(v);
}

export interface AnswerEvidence {
  // Absent when no x402 signal is recognised or the strict parse failed.
  x402Status?: X402Status;
  // Set for an error answer only. `value` (the error member, for error_hash)
  // is present only when the strict parse succeeded and the error holds no
  // non-finite number and does not nest past MAX_VALUE_DEPTH.
  downstreamError?: { kind: "jsonrpc_error"; value?: unknown };
  // Why a label or error_hash is missing, for the proxy's stderr line.
  note?: string;
}

const own = (o: Record<string, unknown>, k: string): boolean =>
  Object.prototype.hasOwnProperty.call(o, k);

// PR(v): the structural PaymentRequired test (own x402Version and an own
// accepts that is an array). Looser than the x402 client's schema parse.
function isPaymentRequired(v: unknown): boolean {
  return isPlainObject(v) && own(v, "x402Version") && own(v, "accepts") && Array.isArray(v["accepts"]);
}

// PR in a JSON-RPC error: a string message and either code 402 with PR(data),
// or code -32042 with PR(data) or PR(data.x402).
function paymentRequiredInError(error: Record<string, unknown>): boolean {
  if (typeof error["message"] !== "string") return false;
  const data = error["data"];
  if (error["code"] === 402) return isPaymentRequired(data);
  if (error["code"] === -32042) {
    return isPaymentRequired(data) || (isPlainObject(data) && own(data, "x402") && isPaymentRequired(data["x402"]));
  }
  return false;
}

// PR in a result: isError true, and PR(structuredContent) or a first content
// item of type "text" whose text strict-parses to PR. A text that does not
// parse gives no signal.
function paymentRequiredInResult(result: Record<string, unknown>): boolean {
  if (result["isError"] !== true) return false;
  if (own(result, "structuredContent") && isPaymentRequired(result["structuredContent"])) return true;
  const content = result["content"];
  if (!Array.isArray(content) || content.length === 0) return false;
  const first: unknown = content[0];
  if (!isPlainObject(first) || first["type"] !== "text" || typeof first["text"] !== "string") return false;
  try {
    return isPaymentRequired(strictJsonParse(first["text"]));
  } catch {
    return false;
  }
}

const isWellFormedSettle = (v: unknown): boolean =>
  isPlainObject(v) && own(v, "success") && typeof v["success"] === "boolean";

// Section 6.3 for a result answer (steps 3 to 10).
function statusOfResult(result: unknown, paid: boolean): X402Status | undefined {
  if (!isPlainObject(result)) return undefined; // step 3
  const present: unknown[] = [];
  let m: unknown;
  let hasM = false;
  const meta = result["_meta"];
  if (isPlainObject(meta) && own(meta, "x402/payment-response")) {
    hasM = true;
    m = meta["x402/payment-response"];
    present.push(m);
  }
  const sc = result["structuredContent"];
  if (result["isError"] === true && isPlainObject(sc) && own(sc, "x402/payment-response")) {
    present.push(sc["x402/payment-response"]);
  }
  if (present.length > 0) {
    // step 4
    if (present.some((p) => !isWellFormedSettle(p))) return "indeterminate";
    const successes = present.map((p) => (p as Record<string, unknown>)["success"]);
    if (successes.length === 2 && successes[0] !== successes[1]) return "indeterminate";
    if (!paid) return "indeterminate"; // step 5
    if (successes.includes(false)) return "settle_reported_failure"; // step 6
    if (result["isError"] === true) return "indeterminate"; // step 7
    if (hasM && (m as Record<string, unknown>)["success"] === true) return "settle_reported_success"; // step 8
  }
  if (paymentRequiredInResult(result)) return "payment_required"; // step 9
  return undefined; // step 10
}

// The evidence a receipt carries for one L4 answer. `kind` is which of
// result or error the line carries as an own member (the proxy's lenient
// read); `paid` is whether the pending call carries a payment_hash.
export function deriveAnswerEvidence(line: string, kind: "result" | "error", paid: boolean): AnswerEvidence {
  let strict: unknown;
  try {
    strict = strictJsonParse(line);
  } catch (e) {
    const why = e instanceof StrictJsonParseError ? e.message : (e as Error).message;
    const note = `the answer failed the strict parse (${why}): no x402_status${kind === "error" ? ", no error_hash" : ""}`;
    return kind === "error" ? { downstreamError: { kind: "jsonrpc_error" }, note } : { note };
  }
  // step 1 passed. The strict value has the same member set as the lenient
  // one (no duplicates), so the kind still holds.
  const msg = strict as Record<string, unknown>;
  if (kind === "error") {
    const error = msg["error"] as Record<string, unknown>;
    const out: AnswerEvidence = { downstreamError: { kind: "jsonrpc_error" } };
    if (paymentRequiredInError(error)) out.x402Status = "payment_required"; // step 2
    if (hasNonFiniteNumber(error)) {
      out.note = "the error holds a number too large for a double: no error_hash";
    } else if (exceedsDepth(error)) {
      out.note = `the error nests more than ${MAX_VALUE_DEPTH} levels deep: no error_hash`;
    } else {
      out.downstreamError = { kind: "jsonrpc_error", value: error };
    }
    return out;
  }
  const status = statusOfResult(msg["result"], paid);
  return status !== undefined ? { x402Status: status } : {};
}
