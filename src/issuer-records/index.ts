// @headlessoracle/chirindo/issuer-records: makes the records a KYAPay token
// issuer keeps under draft-skyfire-oauth-kyapay-token-04 Section 5 ("Issuer
// Records") tamper-evident to outsiders, with no record leaving the issuer.
// Not to be confused with issuer-pack (src/issuer/), which answers a card
// issuer's written request about one customer.

export {
  AGENT,
  DEFAULT_CHECKPOINT_RECORDS,
  DEFAULT_CHECKPOINT_SECONDS,
  IssuerRecords,
  openIssuerRecords,
} from "./adapter.js";
export type {
  AppendResult,
  IssuerRecordsOptions,
  IssuerRecordsStatus,
  UnwitnessedSpan,
  WitnessConfig,
  WitnessFailure,
  WitnessStatus,
} from "./adapter.js";
export {
  IssuerRecordError,
  RECORD_TYPES,
  TOOL_NAME_PREFIX,
  commitmentOf,
  normalizeRecord,
  tokenTagOf,
} from "./records.js";
export type {
  AuthorizationRecord,
  ChargeRecord,
  IssuanceRecord,
  IssuerRecord,
  IssuerRecordType,
  LinkRecord,
  StoredRecord,
  VerificationRecord,
} from "./records.js";
export {
  PROOF_VERSION,
  PROOF_VERSION_V1,
  RESULT_VERSION,
  formatIssuerProofResult,
  verifyIssuerProof,
} from "./proof.js";
export type {
  CheckId,
  CheckState,
  IssuerProofBundle,
  IssuerProofResult,
  ProofCheck,
  ProofSegment,
  ProofWitnessKey,
  Verdict,
  VerifyIssuerProofOptions,
} from "./proof.js";
