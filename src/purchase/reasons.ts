// The frozen reason vocabulary of purchase-check/0.1 (B-432, T1 ruling 3).
// Every reason the check gives matches exactly one of these patterns. A change
// to a pattern, or to a word list, is a change of check.v (PURCHASE_CHECK_VERSION).
// docs/purchase-check-reasons.md publishes the same list.

import { CARD_LIMITS, UNSUPPORTED_LIMITS } from "./m6.js";
import { PURCHASE_CHECK_VERSION } from "./member.js";
import { WAG_PROBLEMS } from "../wag/verify.js";

export type ReasonSuffix = "none" | "word" | "card-limit" | "json-pointer";

export interface ReasonPattern {
  // The reason itself when suffix is "none"; otherwise what precedes the suffix.
  prefix: string;
  suffix: ReasonSuffix;
  // The allowed suffixes when suffix is "word" or "card-limit".
  words: readonly string[];
  // The step of design §4.2 that gives it.
  step: 1 | 2 | "2b" | 3 | 5;
}

// instruction-invalid:<word>: the instruction problems with no pointer.
export const INSTRUCTION_PROBLEMS = [
  "not-a-string",
  "too-large",
  "syntax",
  "bom",
  "lone-surrogate",
  "duplicate-member",
  "non-integer-number",
  "nesting-too-deep",
  "unsafe-integer",
  "not-an-object",
  "wrong-profile",
  "kid-not-thumbprint",
  "card-missing",
  "card-limits-empty",
  "window-reversed",
  "time-not-z",
  "time-not-calendar",
  "bad-signature",
  "not-canonical",
] as const;

// A JSON Pointer as src/trial/rules.ts `pointer` writes one: "/" and segments
// that are member names of [A-Za-z0-9_-]{1,64}, array indexes, or
// "~invalid-key" for any other member name (so a pointer never carries the
// caller's text), cut at 128 characters.
export const POINTER_RE_SOURCE = "/[A-Za-z0-9_~/-]{0,127}";

const p = (prefix: string, suffix: ReasonSuffix, step: ReasonPattern["step"], words: readonly string[] = []): ReasonPattern => ({ prefix, suffix, words, step });

export const PURCHASE_REASON_PATTERNS: readonly ReasonPattern[] = [
  p("instruction-invalid:", "word", 1, INSTRUCTION_PROBLEMS),
  p("instruction-invalid:not-an-object:", "json-pointer", 2),
  p("instruction-invalid:missing-member:", "json-pointer", 2),
  p("instruction-invalid:extra-member:", "json-pointer", 2),
  p("instruction-invalid:bad-value:", "json-pointer", 2),
  p("order-invalid:", "json-pointer", 1),
  p("unsupported-limit:", "word", 2, UNSUPPORTED_LIMITS),
  p("order-ref-reused", "none", "2b"),
  p("not-yet-valid", "none", 3),
  p("expired", "none", 3),
  p("agent-not-named", "none", 3),
  p("uses-exhausted", "none", 3),
  p("limit-exceeded:", "card-limit", 3, CARD_LIMITS),
  p("order-field-missing:", "card-limit", 3, CARD_LIMITS),
  p("record-failed", "none", 5),
];

// WAG-01: the vocabulary of check.grant_reasons, a list of its own beside
// check.reasons, written only by purchase-check/0.2 (grant checking on). The
// fifteen patterns above are unchanged and still the whole vocabulary of
// check.reasons. Every grant reason matches exactly one of these patterns.
// The grant's time gets its own reasons (grant-expired, grant-not-yet-valid),
// so they are never read as the instruction's expired or not-yet-valid.
export const GRANT_INVALID_PROBLEMS = WAG_PROBLEMS.filter((p) => p !== "expired" && p !== "not-yet-valid");

export interface GrantReasonPattern {
  prefix: string;
  suffix: "none" | "word";
  words: readonly string[];
}

export const GRANT_REASON_PATTERNS: readonly GrantReasonPattern[] = [
  { prefix: "grant-missing", suffix: "none", words: [] },
  { prefix: "grant-invalid:", suffix: "word", words: GRANT_INVALID_PROBLEMS },
  { prefix: "grant-expired", suffix: "none", words: [] },
  { prefix: "grant-not-yet-valid", suffix: "none", words: [] },
];

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

const GRANT_COMPILED = GRANT_REASON_PATTERNS.map((pt) => ({
  pt,
  re: new RegExp(`^${escape(pt.prefix)}${pt.suffix === "none" ? "" : `(?:${pt.words.map(escape).join("|")})`}$`),
}));

// The grant patterns a reason matches: exactly one for every grant reason.
export function grantReasonPatterns(reason: string): GrantReasonPattern[] {
  return GRANT_COMPILED.filter((c) => c.re.test(reason)).map((c) => c.pt);
}

export function patternRegExp(pt: ReasonPattern): RegExp {
  const tail =
    pt.suffix === "none" ? "" : pt.suffix === "json-pointer" ? POINTER_RE_SOURCE : `(?:${pt.words.map(escape).join("|")})`;
  return new RegExp(`^${escape(pt.prefix)}${tail}$`);
}

const COMPILED = PURCHASE_REASON_PATTERNS.map((pt) => ({ pt, re: patternRegExp(pt) }));

// The patterns a reason matches: exactly one for every reason the check gives.
export function reasonPatterns(reason: string): ReasonPattern[] {
  return COMPILED.filter((c) => c.re.test(reason)).map((c) => c.pt);
}

export { PURCHASE_CHECK_VERSION };
