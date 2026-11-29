// Receipts — signed evidence records emitted by the gate.
//
// Uses the recorder's primitives as the single source of truth for
// canonicalization, hashing, signing, and chain linkage. The spike does
// NOT reimplement any of these. The only thing the spike does that the
// recorder library doesn't (yet) is populate the `gate` block: every
// receipt this gate writes carries:
//
//   gate.request_commitment == record.request_commitment   (continuity invariant)
//   gate.gate_receipt       == hash taken while it held "self"; NOT the entry_hash
//   gate.gate_family        == "permit"                     (policy permit family)
//   gate.result             == "act" | "halt"               (allow / deny)
//
// The chain file is JSONL with the same shape `recorder verify` consumes,
// so produced receipts cross-verify without any modification to the
// verifier.

import {
  RECORD_VERSION,
  appendRecordLine,
  argsHash,
  contentOf,
  defaultIssuer,
  entryHashOfCanonical,
  genesisPrevHash,
  isPaymentRefFormat,
  jcsBytes,
  readChainFileOrEmpty,
  requestCommitment,
  resultHash,
  rfc7638Thumbprint,
  sha256Hex,
  signEd25519,
  type LoadedFullIdentity,
  type McpCallEvent,
  type Outcome,
  type RecordContent,
  type SignedRecord,
} from "./vendor/recorder/index.js";
import type { X402Status } from "./vendor/recorder/record.js";
import type { PurchaseCheckMember } from "./purchase/member.js";
import { GATE_VERSION } from "./version.js";
import { isX402Status } from "./x402-status.js";

export interface GateDecisionAllow {
  kind: "allow";
}
export interface GateDecisionDeny {
  kind: "deny";
  reason: string;
}
export type GateDecision = GateDecisionAllow | GateDecisionDeny;

export interface ReceiptInputs {
  chainPath: string;
  sessionId: string;
  identity: LoadedFullIdentity;
  server: string;
  toolName: string;
  // Tool-call arguments as the structured value the client sent (already
  // parsed from JSON-RPC `params.arguments`). Hashed via the recorder's
  // `argsHash` helper, which canonicalizes with RFC 8785 JCS — see that
  // function's doc for why this changed from JSON.stringify.
  toolArgs: unknown;
  // The MCP tool result — the `result` field of the JSON-RPC response from
  // the downstream (typically `{ content, isError }`). Hashed via the
  // recorder's `resultHash` helper (RFC 8785 JCS over the value) so an
  // independent verifier given the same result derives byte-identical
  // bytes — recomputability, same as args_hash. Undefined on the deny
  // path (no downstream response was generated), and on an allowed proxy
  // call the downstream answered with a JSON-RPC error or with a line the
  // gate could not accept (`downstreamError` below says which). An absent
  // toolResult never by itself makes the outcome "errored": the purchase
  // check and the trial recorder write allow with no result as "executed".
  toolResult?: unknown;
  // OPTIONAL (B-525) — set ONLY by src/proxy.ts for an allowed call whose
  // downstream answer was a JSON-RPC error (`jsonrpc_error`; `value` is the
  // error member, present only where the strict rules allow, and gives
  // error_hash) or a line the gate could not accept as a JSON-RPC response
  // (`unusable`). Either makes the outcome "errored": the downstream
  // answered with an error, or with an answer the gate could not accept; the
  // gate does not know whether the tool ran.
  downstreamError?: { kind: "jsonrpc_error"; value?: unknown } | { kind: "unusable" };
  // OPTIONAL (B-525) — "sha256:" + hex(SHA-256(JCS(value of
  // params._meta["x402/payment"]))) for an allowed proxy call whose request
  // carried that member. Omitted => not a member, bytes unchanged.
  paymentHash?: string;
  // OPTIONAL (B-525) — the gate's reading of the downstream's answer
  // (src/x402-status.ts). Omitted => not a member, bytes unchanged.
  x402Status?: X402Status;
  // OPTIONAL (B-525) — called after the record is canonicalized and signed
  // and before it is appended, with its seq and entry_hash. The proxy writes
  // the payment-preimage sidecar line here, so the line exists before the
  // receipt does; a throw here means no receipt is appended.
  beforeAppend?: (w: { seq: number; entryHash: string }) => void;
  // OPTIONAL HTTPS URL where this gate's JWKS is published. When set, every
  // emitted receipt carries it in `jwks_uri` inside the signed bytes —
  // committing the signer to the location where verifiers can fetch this
  // receipt's signing key, with no Headless Oracle / Chirindo-hosted JWKS
  // in the trust path. Omitted ⇒ existing fallback behavior (verifier uses
  // its configured JWKS URL or local identity).
  jwksUri?: string;
  // OPTIONAL issuer identifier for the v1 `iss` field. When omitted it defaults
  // to the origin of `jwksUri` (the operator's own domain), falling back to a
  // key-scoped URN. Explicit override lets an operator name a stable issuer
  // identity independent of where the JWKS happens to be hosted.
  iss?: string;
  // OPTIONAL x402 delivery-proof commitment — "sha256:" + hex(sha256(JCS(
  // payment_ref_subset))) per docs/spec/delivery-proof.md §2/§3. Set it ONLY
  // from the registry-gated producers (`paymentRefFromArtifacts` /
  // `paymentRefFromJsonStrings`), which refuse to emit for any
  // (scheme, network, facilitator) without a VERIFIED §3.4 row. Omitted ⇒ the
  // receipt makes no payment claim and its bytes are unchanged (§7).
  //
  // Pairing note: the delivery verdict is PROVEN only when the same record
  // also carries `event.result_hash` (i.e. `toolResult` was supplied). A
  // payment ref on a deny-path receipt (no result) is, correctly, an
  // `unproven` delivery — settled, nothing committed about what was delivered.
  x402PaymentRef?: string;
  decision: GateDecision;
  ts?: string;
  // OPTIONAL chain head the caller already holds: the seq of the entry to
  // write and the previous entry's hash (genesisPrevHash for seq 0). When
  // given, the chain file is not re-read, so an append costs the same at any
  // chain length (the trial recorder keeps its head in memory). Omitted =>
  // the head is read from the chain file, as before; the bytes written are
  // the same either way.
  head?: { seq: number; prevHash: string };
  // OPTIONAL — the purchase check's decision (src/purchase/member.ts), the
  // top-level `check` member. Only createPurchaseCheck sets it. Omitted ⇒ the
  // key is not a member and the bytes are those of a receipt written before
  // it existed (test/purchase-receipts-vector.test.ts holds this to an 84b52d7
  // vector, test/fixtures/purchase-check-84b52d7.ts).
  check?: PurchaseCheckMember;
}

// `agent` in every receipt this gate writes: the vendor and the version of
// the package that wrote it (src/version.ts reads it from package.json).
// Receipts written before 0.5.3 carry the constant version "0.0.1".
export const GATE_AGENT = {
  vendor: "chirindo",
  version: GATE_VERSION,
} as const;

// Build the mcp_call event matching the recorder's adapter shape. Outcome
// is derived from the gate decision and the explicit downstreamError input:
// allow with downstreamError → errored, allow without → executed, deny →
// denied. "errored" is never inferred from an absent toolResult.
//
// args_hash is computed via the recorder's `argsHash` (RFC 8785 JCS over the
// arguments value). Any recorder/verifier given the same `toolArgs` will
// derive byte-identical bytes — the recomputability property.
export function buildEvent(inputs: ReceiptInputs): McpCallEvent {
  const outcome: Outcome =
    inputs.decision.kind === "allow"
      ? inputs.downstreamError !== undefined
        ? "errored"
        : "executed"
      : "denied";
  const event: McpCallEvent = {
    type: "mcp_call",
    outcome,
    server: inputs.server,
    tool_name: inputs.toolName,
    args_hash: argsHash(inputs.toolArgs),
    decision: inputs.decision.kind === "allow" ? "allow" : "deny",
    decision_source: "config",
  };
  if (inputs.toolResult !== undefined) {
    event.result_hash = resultHash(inputs.toolResult);
  }
  // B-525 members, each assigned only when set, as result_hash above, so a
  // receipt without them has its pre-B-525 bytes.
  if (inputs.paymentHash !== undefined) event.payment_hash = inputs.paymentHash;
  if (inputs.x402Status !== undefined) event.x402_status = inputs.x402Status;
  const de = inputs.downstreamError;
  if (de !== undefined && de.kind === "jsonrpc_error" && Object.prototype.hasOwnProperty.call(de, "value")) {
    event.error_hash = "sha256:" + sha256Hex(jcsBytes(de.value));
  }
  return event;
}

// Append one signed receipt to the chain file. Returns the record so
// callers can use record.sig / record's entry_hash for follow-up logs.
export function appendReceipt(inputs: ReceiptInputs): SignedRecord {
  // Boundary guard: a payment ref that did not come from the registry-gated
  // producer cannot be a free-form string inside signed bytes. This is a shape
  // check, not the trust gate — the trust gate is the VERIFIED-row requirement
  // in payment-ref.ts, which is the only conformant way to obtain this value.
  if (
    inputs.x402PaymentRef !== undefined &&
    !isPaymentRefFormat(inputs.x402PaymentRef)
  ) {
    throw new Error(
      `x402_payment_ref must be "sha256:" + 64 lowercase hex chars, got: ${inputs.x402PaymentRef}`,
    );
  }
  // B-525 boundary guards, in the same pattern: a derivation bug becomes a
  // refused receipt (and, through the proxy's writeReceiptSafely, a withheld
  // result), never a false signed label.
  guardB525(inputs);
  let seq: number;
  let prev_hash: string;
  if (inputs.head !== undefined) {
    if (
      !Number.isSafeInteger(inputs.head.seq) ||
      inputs.head.seq < 0 ||
      !/^sha256:[0-9a-f]{64}$/.test(inputs.head.prevHash)
    ) {
      throw new Error('head must be { seq: a non-negative safe integer, prevHash: "sha256:" + 64 lowercase hex chars }');
    }
    seq = inputs.head.seq;
    prev_hash = inputs.head.prevHash;
  } else {
    const file = readChainFileOrEmpty(inputs.chainPath);
    seq = file.records.length;
    prev_hash =
      seq === 0
        ? genesisPrevHash(inputs.sessionId)
        : entryHashOfCanonical(jcsBytes(contentOf(file.records[seq - 1]!)));
  }

  const event = buildEvent(inputs);
  const commitment = requestCommitment(event);
  const ts = inputs.ts ?? new Date().toISOString();

  // v1 key binding (evidence.action/1). The RFC 7638 thumbprint of THIS
  // gate's signing key goes into the signed bytes so a verifier can bind the
  // resolved key to this receipt's declared key identity BEFORE checking the
  // signature. `iss` names the issuer — the operator's jwks_uri origin by
  // default (never Headless Oracle), so the receipt is self-describing and
  // neutral. Both fields are stamped unconditionally because RECORD_VERSION
  // is v1; a v1 receipt without them is malformed.
  const keyThumbprint = rfc7638Thumbprint(inputs.identity.publicKey);
  const iss = inputs.iss ?? defaultIssuer(keyThumbprint, inputs.jwksUri);

  // We build the gate block such that:
  //   gate.request_commitment == record.request_commitment
  // (the continuity invariant). gate_receipt is the hash taken while it held
  // "self"; it is NOT the entry_hash (see the two-pass note below).
  // Productization: gate_receipt becomes a hash of an external pre-action
  // attestation bundle (resolved via the JWKS path), not the record itself.
  //
  // jwks_uri is added conditionally via spread — NOT as `jwks_uri: undefined`.
  // The canonicalize lib elides undefined properties at runtime, but spreading
  // an absent key keeps the produced object byte-identical to a pre-jwks_uri
  // receipt under JCS (the key simply doesn't appear in the canonical form).
  // That's the backward-compatibility guarantee: a verifier given an old
  // receipt and a new verifier given the same old receipt compute the same
  // canonical bytes, so signatures keep verifying.
  // `check` is typed outside src/vendor/ (RecordContent is closed there), so
  // the content here is RecordContent and, when set, `check`.
  const partial: RecordContent & { check?: PurchaseCheckMember } = {
    v: RECORD_VERSION,
    seq,
    session_id: inputs.sessionId,
    ts,
    agent: GATE_AGENT,
    event,
    request_commitment: commitment,
    gate: {
      request_commitment: commitment,
      gate_receipt: "self", // placeholder; rewritten below (not to the entry_hash)
      gate_family: "permit",
      result: inputs.decision.kind === "allow" ? "act" : "halt",
    },
    ...(inputs.jwksUri !== undefined ? { jwks_uri: inputs.jwksUri } : {}),
    key_thumbprint: keyThumbprint,
    iss,
    // Same conditional-spread contract as jwks_uri above: absent ⇒ the key is
    // not a member under JCS ⇒ byte-identical to a pre-feature receipt.
    ...(inputs.x402PaymentRef !== undefined
      ? { x402_payment_ref: inputs.x402PaymentRef }
      : {}),
    // Same contract again: absent ⇒ not a member ⇒ the pre-B-432 bytes.
    ...(inputs.check !== undefined ? { check: inputs.check } : {}),
    prev_hash,
    kid: inputs.identity.kid,
  };

  // Two-pass: hash the record with gate_receipt "self", write that hash into
  // gate_receipt, then re-canonicalize + sign. That rewrite changes the bytes,
  // so the entry_hash is entryHashOfCanonical(jcsBytes(content)), not this.
  const provisionalEntryHash = entryHashOfCanonical(jcsBytes(partial));
  const content: RecordContent & { check?: PurchaseCheckMember } = {
    ...partial,
    gate: { ...partial.gate!, gate_receipt: provisionalEntryHash },
  };
  const canon = jcsBytes(content);
  const sig = signEd25519(inputs.identity.privateKey, canon);
  const record: SignedRecord = { ...content, sig };
  // Before the append: a throw here leaves no receipt (B-525 sidecar order).
  inputs.beforeAppend?.({ seq, entryHash: entryHashOfCanonical(canon) });
  appendRecordLine(inputs.chainPath, record);
  return record;
}

// The B-525 boundary guards (docs/spec/proxy-payment-evidence.md section 5.1).
function guardB525(inputs: ReceiptInputs): void {
  const de = inputs.downstreamError;
  const status = inputs.x402Status;
  const allow = inputs.decision.kind === "allow";
  const hasResult = inputs.toolResult !== undefined;
  const fail = (m: string): never => {
    throw new Error(`receipt refused: ${m}`);
  };
  if (de !== undefined) {
    if (!allow) fail("downstreamError on a deny receipt");
    if (hasResult) fail("downstreamError together with a toolResult");
    if (de.kind === "unusable") {
      if (Object.prototype.hasOwnProperty.call(de, "value")) fail('downstreamError "unusable" with a value');
      if (status !== undefined) fail('downstreamError "unusable" with an x402Status');
    } else if (de.kind !== "jsonrpc_error") {
      fail("downstreamError of an unknown kind");
    }
  }
  if (inputs.paymentHash !== undefined) {
    if (!/^sha256:[0-9a-f]{64}$/.test(inputs.paymentHash)) {
      fail(`payment_hash must be "sha256:" + 64 lowercase hex chars, got: ${inputs.paymentHash}`);
    }
    if (!allow) fail("payment_hash on a deny receipt");
  }
  if (status === undefined) return;
  if (!isX402Status(status)) fail(`x402_status outside the four labels: ${String(status)}`);
  // A label reports what a forwarded call's answer said; a deny receipt is
  // for a call that was never forwarded, with or without a toolResult.
  if (!allow) fail("x402_status on a deny receipt");
  if (de?.kind === "jsonrpc_error" && status !== "payment_required") {
    fail(`x402_status ${status} on a JSON-RPC error answer`);
  }
  const settle = status === "settle_reported_success" || status === "settle_reported_failure";
  if (settle && inputs.paymentHash === undefined) fail(`x402_status ${status} with no payment_hash`);
  if (!hasResult && de?.kind !== "jsonrpc_error") {
    fail(`x402_status ${status} with no answer (neither a toolResult nor a JSON-RPC error)`);
  }
  if (settle && !hasResult) fail(`x402_status ${status} with no toolResult`);
}
