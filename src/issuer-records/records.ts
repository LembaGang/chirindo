// The records an issuer keeps, and the commitment that stands in for each one
// in the chain.
//
// draft-skyfire-oauth-kyapay-token-04, Section 5 ("Issuer Records"), read
// 2026-12-20 at https://www.ietf.org/archive/id/draft-skyfire-oauth-kyapay-token-04.txt:
//
//   "An issuer vouches for the identities it has verified for the initiator
//    of each token it issues.  To stand behind that after the fact, an issuer
//    MUST keep the following records."
//
//   Verification Records: "For each verification whose result a token
//    asserts, of the human principal, the agent platform, the agent or a
//    payment method: the methods used, the time of each step and who
//    performed it, and references to the evidence examined.  The verifier
//    and verification_id sub-claims, where present, together identify this
//    record.  Where a separate verifier performed the verification, the
//    issuer keeps the verifier's identity, the verification_id and the
//    result, and the verifier keeps the rest of the record."
//
//   Authorization Records: "For each disclosure that requires the
//    principal's authorization, such as a directly identifying sub-claim or
//    verification_id: which sub-claims were authorized, for which Target, who
//    authorized them, when, and how (Section 7)."
//
//   Issuance Records: "For each token issued: its iss, jti, iat and exp; its
//    sub, aud and tsi; the hid.id, apd.id and aid.id it carries; and the
//    verification and authorization records it relied on."
//
//   "They support audit, dispute resolution, and the issuer's response to
//    reports about a token [...]. This specification does not define an
//    interface for querying them."
//
//   "The records contain personal data.  An issuer MUST protect them against
//    unauthorized access."
//
// Section 5 asks for no signature, tamper evidence or outside check. This
// module adds one without moving a record off the issuer's machine: the chain
// entry for a record carries only a salted commitment to it.
//
// "charge" is NOT a Section 5 record. It is chirindo's addition, so a dispute
// about what was charged against a token can be answered from the same chain.

import { createHash, randomBytes } from "node:crypto";
import { base64UrlNoPad, jcsBytes, sha256Hex, strictJsonParse } from "../vendor/recorder/index.js";

export const RECORD_TYPES = ["verification", "authorization", "issuance", "charge"] as const;
export type IssuerRecordType = (typeof RECORD_TYPES)[number];
// "link" is written by the adapter itself, never by a caller: the first record
// of each session names the previous session's last head. "keyset" and
// "keyset-unchanged" are written only by the key-set history (key-history.ts)
// and are chirindo's addition, not part of any draft.
export const KEY_HISTORY_RECORD_TYPES = ["keyset", "keyset-unchanged"] as const;
export type KeyHistoryRecordType = (typeof KEY_HISTORY_RECORD_TYPES)[number];
// Written only by the key-set history when its observer key changes
// (key-history.ts, "Changing the observer key"); chirindo's addition.
export const KEY_CHANGE_RECORD_TYPES = ["key-commitment", "key-handover"] as const;
export type KeyChangeRecordType = (typeof KEY_CHANGE_RECORD_TYPES)[number];
export type StoredRecordType = IssuerRecordType | "link" | KeyHistoryRecordType | KeyChangeRecordType;

// The chain entry's tool_name is this prefix plus the record type, so the type
// is visible in the chain (it is not secret) while the content is not.
export const TOOL_NAME_PREFIX = "kyapay.issuer_record.";

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export interface VerificationRecord {
  type: "verification";
  verifier: string;
  verification_id: string;
  subject: "human_principal" | "agent_platform" | "agent" | "payment_method";
  result: string;
  [k: string]: Json;
}

export interface AuthorizationRecord {
  type: "authorization";
  sub_claims: string[];
  target: string;
  authorized_by: string;
  authorized_at: string;
  how: string;
  [k: string]: Json;
}

export interface IssuanceRecord {
  type: "issuance";
  iss: string;
  jti: string;
  iat: number;
  exp: number;
  sub: string;
  aud: string;
  tsi: string | null;
  hid_id: string | null;
  apd_id: string | null;
  aid_id: string | null;
  // The commitments (as append() returned them) of the verification and
  // authorization records this token relied on.
  relied_on: string[];
  [k: string]: Json;
}

// chirindo's addition, not in Section 5.
export interface ChargeRecord {
  type: "charge";
  iss: string;
  jti: string;
  amount: string; // a decimal string, never a float
  currency: string;
  at: string;
  [k: string]: Json;
}

export interface LinkRecord {
  type: "link";
  prev_session_id: string;
  prev_count: number;
  prev_last_entry_hash: string;
  // Key-set history only, member next_kid: the RFC 7638 thumbprint of the
  // observer's committed next key, restated in each new session while a
  // commitment is in force, so the commitment in force at any head is always
  // inside that head's session. Absent when there is no commitment (and
  // always in issuer-records).
  [k: string]: Json;
}

// chirindo's addition, not in any draft. Signed by the current observer key:
// the RFC 7638 thumbprint of the key that may take over from it. The last one
// the key signed is the one in force.
export interface KeyCommitmentRecord {
  type: "key-commitment";
  next_kid: string;
  [k: string]: Json;
}

// chirindo's addition, not in any draft. The last record the current observer
// key signs before a planned hand-over: it names the key that takes over.
export interface KeyHandoverRecord {
  type: "key-handover";
  next_kid: string;
  [k: string]: Json;
}

// chirindo's addition, not in any draft: the key set a JWKS URL served, written
// only when it differs from the last one observed for that URL. added and
// removed are RFC 7638 thumbprints.
export interface KeysetRecord {
  type: "keyset";
  url: string;
  fetchedAt: string;
  setHash: string;
  added: string[];
  removed: string[];
  [k: string]: Json;
}

// chirindo's addition, not in any draft: at most one per URL per UTC day, when
// the set is unchanged, so a reviewer can see the URL was observed that day.
export interface KeysetUnchangedRecord {
  type: "keyset-unchanged";
  url: string;
  fetchedAt: string;
  setHash: string;
  [k: string]: Json;
}

export type IssuerRecord = VerificationRecord | AuthorizationRecord | IssuanceRecord | ChargeRecord;
export type KeyHistoryRecord = KeysetRecord | KeysetUnchangedRecord;
export type KeyChangeRecord = KeyCommitmentRecord | KeyHandoverRecord;
export type StoredRecord = IssuerRecord | LinkRecord | KeyHistoryRecord | KeyChangeRecord;

export class IssuerRecordError extends Error {
  constructor(
    public readonly code: "bad-record" | "wrong-issuer" | "unknown-token" | "store-inconsistent" | "bad-option",
    message: string,
  ) {
    super(message);
    this.name = "IssuerRecordError";
  }
}

const COMMITMENT_RE = /^sha256:[0-9a-f]{64}$/;
const DECIMAL_RE = /^(0|[1-9][0-9]*)(\.[0-9]+)?$/;
const SUBJECTS = new Set(["human_principal", "agent_platform", "agent", "payment_method"]);

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(o: Record<string, unknown>, k: string, t: string): string {
  const v = o[k];
  if (typeof v !== "string" || v.length === 0) throw new IssuerRecordError("bad-record", `${t} record: ${k} must be a non-empty string`);
  return v;
}

function strOrNull(o: Record<string, unknown>, k: string, t: string): void {
  if (!(k in o)) throw new IssuerRecordError("bad-record", `${t} record: ${k} is required (null when the token carries none)`);
  const v = o[k];
  if (v !== null && (typeof v !== "string" || v.length === 0)) {
    throw new IssuerRecordError("bad-record", `${t} record: ${k} must be a non-empty string or null`);
  }
}

function safeInt(o: Record<string, unknown>, k: string, t: string): void {
  const v = o[k];
  if (typeof v !== "number" || !Number.isSafeInteger(v)) throw new IssuerRecordError("bad-record", `${t} record: ${k} must be an integer`);
}

function strArray(o: Record<string, unknown>, k: string, t: string, re?: RegExp): void {
  const v = o[k];
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string" || (re !== undefined && !re.test(x)))) {
    throw new IssuerRecordError("bad-record", `${t} record: ${k} must be a list of ${re ? "commitments (sha256:<64 hex>)" : "strings"}`);
  }
}

// Checks a record at the boundary and returns its canonical form: the value a
// re-parse of its JCS bytes gives, so what is stored is exactly what is
// committed. Throws IssuerRecordError on anything else.
export function normalizeRecord(input: unknown, allowLink = false): StoredRecord {
  if (!isObj(input)) throw new IssuerRecordError("bad-record", "a record must be a JSON object");
  const t = input["type"];
  if (typeof t !== "string" || !(RECORD_TYPES as readonly string[]).includes(t)) {
    if (!(allowLink && t === "link")) {
      throw new IssuerRecordError("bad-record", `record type must be one of ${RECORD_TYPES.join(", ")}`);
    }
  }
  switch (t) {
    case "verification":
      str(input, "verifier", t);
      str(input, "verification_id", t);
      str(input, "result", t);
      if (!SUBJECTS.has(String(input["subject"]))) {
        throw new IssuerRecordError("bad-record", `verification record: subject must be one of ${[...SUBJECTS].join(", ")}`);
      }
      break;
    case "authorization":
      strArray(input, "sub_claims", t);
      str(input, "target", t);
      str(input, "authorized_by", t);
      str(input, "authorized_at", t);
      str(input, "how", t);
      break;
    case "issuance":
      str(input, "iss", t);
      str(input, "jti", t);
      safeInt(input, "iat", t);
      safeInt(input, "exp", t);
      str(input, "sub", t);
      str(input, "aud", t);
      for (const k of ["tsi", "hid_id", "apd_id", "aid_id"]) strOrNull(input, k, t);
      strArray(input, "relied_on", t, COMMITMENT_RE);
      break;
    case "charge":
      str(input, "iss", t);
      str(input, "jti", t);
      if (typeof input["amount"] !== "string" || !DECIMAL_RE.test(input["amount"])) {
        throw new IssuerRecordError("bad-record", "charge record: amount must be a decimal string such as \"10.00\"");
      }
      str(input, "currency", t);
      str(input, "at", t);
      break;
    case "link":
      str(input, "prev_session_id", t);
      safeInt(input, "prev_count", t);
      str(input, "prev_last_entry_hash", t);
      break;
  }
  // jti, when present on any type, must be a string: it selects the token tag.
  if ("jti" in input && (typeof input["jti"] !== "string" || input["jti"].length === 0)) {
    throw new IssuerRecordError("bad-record", `${t} record: jti must be a non-empty string`);
  }
  let canonical: Buffer;
  try {
    canonical = jcsBytes(input);
    return strictJsonParse(canonical.toString("utf8")) as StoredRecord;
  } catch (e) {
    throw new IssuerRecordError("bad-record", `record is not canonical JSON: ${(e as Error).message}`);
  }
}

export function newSalt(): string {
  return base64UrlNoPad(randomBytes(32));
}

// DEMO ONLY: values derived from a public label, so the demo's made-up
// issuers have the same key and token salts on every run. Anyone who knows
// the label can recompute them, so they give no privacy and no security: the
// adapter takes them only with demoDeterministic: true, and nothing outside
// examples/kyapay-issuer-records/demo.mjs may set that.
function demoDerive(purpose: string, parts: string[]): Buffer {
  return createHash("sha256")
    .update(jcsBytes(["chirindo issuer-records demo-only derivation", purpose, ...parts]))
    .digest();
}

// The 32-byte Ed25519 seed of a demo issuer's key.
export function demoKeySeed(label: string): Buffer {
  return demoDerive("issuer key seed", [label]);
}

// A demo issuer's token salt for one token.
export function demoTokenSalt(label: string, iss: string, jti: string): string {
  return base64UrlNoPad(demoDerive("token_salt", [label, iss, jti]));
}

// sha256 over the JCS bytes of {salt, record}. The salt is 32 random bytes,
// fresh per record, so a commitment says nothing about a record to anyone who
// does not hold the salt, even when the record's fields are guessable.
export function commitmentOf(salt: string, record: unknown): string {
  return "sha256:" + sha256Hex(jcsBytes({ salt, record }));
}

// The token tag: one value shared by every chain entry of one token, so a
// verifier given the token's salt can find every entry of that token in a
// window (and so catch a record left out of a proof). Without the salt it is a
// random-looking value: jti is never in the chain in the clear, because a
// proof's window carries other tokens' entries.
export function tokenTagOf(iss: string, jti: string, tokenSalt: string): string {
  return "sha256:" + sha256Hex(jcsBytes({ iss, jti, token_salt: tokenSalt }));
}
