// `@headlessoracle/chirindo/purchase-check`: the package entry of the purchase
// check (B-432). ESM only, as the package is.

export { createPurchaseCheck } from "./check.js";
export type { CheckInput, CheckResult, PurchaseCheck, PurchaseCheckOptions, PurchaseGrantOptions } from "./check.js";
export type { AwaitWitnessOptions, WitnessStatus, WitnessedCheckResult } from "./check.js";
export { evaluatePurchase } from "./limits.js";
export type { CardLimitRow, Evaluation, LimitResult, PurchaseOptions } from "./limits.js";
export { signInstruction } from "./m6.js";
export {
  CURRENCY_EXPONENTS,
  MapperError,
  mapBasisTheoryAllowance,
  mapCrossmintOrderIntent,
  mapPravaMandate,
  mapNeverminedCardDelegation,
  mapReapMandate,
  mapSkyfirePayToken,
  mapStripeSharedPaymentIssuedToken,
  merchantIdOf,
  toMinorUnits,
  toZ,
} from "./mappers.js";
export type { MapOptions, MapperErrorCode, NeverminedMapOptions, ReapMapOptions } from "./mappers.js";
export { PURCHASE_CHECK_VERSION } from "./member.js";
export type { AnyPurchaseCheckMember, PurchaseCheckMember, PurchaseCheckMemberGrant, PurchaseGrantMember } from "./member.js";
export { PURCHASE_REASON_PATTERNS, reasonPatterns } from "./reasons.js";
export type { GrantReasonPattern, ReasonPattern, ReasonSuffix } from "./reasons.js";
// WAG-01: types only. The runtime export list of this entry is pinned by
// test/purchase-export.test.ts and is unchanged; adding the grant reader to it
// is a separate decision.
export type { VerifiedGrant, VerifyWagOptions, VerifyWagResult, WagIssuer, WagProblem } from "../wag/verify.js";
export { createPurchaseServer } from "./http.js";
export type { PurchaseServer, PurchaseServerOptions } from "./http.js";
