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

// Key-set history: a witnessed record of the keys a JWKS URL served over time
// (key-history.ts, key-proof.ts). Its record types are chirindo's addition,
// not part of any draft.
export { KEY_CHANGE_RECORD_TYPES, KEY_HISTORY_RECORD_TYPES } from "./records.js";
export type {
  KeyChangeRecord,
  KeyCommitmentRecord,
  KeyHandoverRecord,
  KeyHistoryRecord,
  KeysetRecord,
  KeysetUnchangedRecord,
} from "./records.js";
export {
  DEFAULT_OBSERVER,
  KeyHistory,
  KeyHistoryError,
  OBSERVER_KEYS_FILENAME,
  PRIVATE_MEMBERS,
  PUBLIC_MEMBERS,
  REGISTERED_JWKS_PREFIX,
  generateObserverKey,
  grantIssuerJwksUrls,
  jwkThumbprint,
  jwksUrlProblem,
  observerKidOf,
  openKeyHistory,
  publicKeySet,
  registeredIssuerOf,
  registeredJwksUrl,
  registeredKeySet,
  setHashOf,
  snapshotKeySet,
  takeOverKeyHistory,
  urlTagOf,
} from "./key-history.js";
export type {
  FetchLike,
  HandoverKind,
  KeyHistoryErrorCode,
  KeyHistoryOptions,
  KeySetSnapshot,
  ObserveResult,
  ObserverKeyLine,
  PublicJwk,
  TakeOverOptions,
  TakeOverResult,
} from "./key-history.js";
export {
  KEY_PROOF_SCOPE,
  KEY_PROOF_VERSION,
  KEY_PROOF_VERSION_2,
  KEY_RESULT_VERSION,
  formatKeyProofResult,
  verifyKeyProof,
} from "./key-proof.js";
export type {
  KeyCheck,
  KeyCheckId,
  KeyObservation,
  KeyProofBundle,
  KeyProofHandover,
  KeyProofResult,
  VerifyKeyProofOptions,
} from "./key-proof.js";
