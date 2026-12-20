// The `check` member of a purchase-check receipt (B-432, design §5): one new
// top-level member, added by the conditional-spread contract of
// src/receipt.ts, so a receipt without it is byte-identical to one written
// before it existed. Typed here, outside src/vendor/ (T0 ruling 1).

// The version of the member and of the reason vocabulary it carries
// (src/purchase/reasons.ts). A change to either is a change of this value.
export const PURCHASE_CHECK_VERSION = "purchase-check/0.1";

// WAG-01: the version written when grant checking is on. Its `reasons` are
// purchase-check/0.1's, unchanged; it adds `grant` and `grant_reasons`, whose
// vocabulary is GRANT_REASON_PATTERNS (src/purchase/reasons.ts). A check
// without the grant option writes purchase-check/0.1, byte for byte as before.
export const PURCHASE_CHECK_VERSION_GRANT = "purchase-check/0.2";

export interface PurchaseCheckMember {
  v: typeof PURCHASE_CHECK_VERSION;
  // The M6 digest on an allow; on a deny, the JCS SHA-256 of the
  // strict-parsed instruction (denied_instruction_sha256).
  instruction_sha256: string;
  // The JCS SHA-256 of the order.
  order_sha256: string;
  // The repeat key's parts besides the instruction digest (design §4.3).
  merchant_id: string;
  merchant_order_id: string | null;
  checkout_ref: string | null;
  // The gate clock's time of the decision; also the receipt's ts.
  at: string;
  reasons: string[];
  // The verifier's names for what the order exceeds.
  exceeded: string[];
}

// The grant the agent held, as the gate verified it: present whenever the
// grant's signature verified under a configured issuer's key and its required
// claims are well typed (so also on a deny for its time, audience or scope);
// null when no grant was given or it did not verify that far.
export interface PurchaseGrantMember {
  iss: string;
  sub: string;
  // agentKey({ iss, sub }) (src/wag/verify.ts): the agent is the pair.
  agent: string;
  aud: string;
  jti: string;
  iat: number;
  exp: number;
  scope: string[] | null;
  // "sha256:" + hex over the grant's exact bytes; the grant itself is kept
  // under purchase-grants/, never in the receipt.
  sha256: string;
}

export interface PurchaseCheckMemberGrant extends Omit<PurchaseCheckMember, "v"> {
  v: typeof PURCHASE_CHECK_VERSION_GRANT;
  grant: PurchaseGrantMember | null;
  // The grant's own reasons, beside `reasons`, never merged with them. The
  // decision is allow only when both lists are empty.
  grant_reasons: string[];
}

export type AnyPurchaseCheckMember = PurchaseCheckMember | PurchaseCheckMemberGrant;
