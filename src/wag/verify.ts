// Reading and verifying a WIMSE Workload Authorization Grant (WAG), offline.
//
// Source: draft-carleton-workload-authz-grant-02 (2 November 2026, individual
// submission, Intended status Informational), read from
// https://www.ietf.org/archive/id/draft-carleton-workload-authz-grant-02.txt,
// 35701 bytes, sha256 8a05663789346baa250503bb01fc3ec0bae4772d689a91a900897a9399154f4d.
// Every quote below is copied from that text.
//
// What a grant is, Section 5.1: "The typ JOSE Header Parameter ([RFC7515],
// Section 4.1.9) of the JWT MUST be oauth-wag+jwt"; the claims iss, sub, aud,
// exp, iat and jti are REQUIRED, scope and nickname OPTIONAL. No alg is
// mandated; this reader allows ES256 and EdDSA (ALLOWED_ALGS) and refuses
// every other, none and HS* among them.
//
// Who the agent is, Section 4: "The Agent Identifier is opaque and
// immutable; it MUST be unique among all Agent Identifiers issued under the
// same Workload Identity Provider, MUST NOT be reassigned to a different
// Agent, and is compared as a case-sensitive string". And: "An Authorization
// Server MUST associate records for an Agent with its Workload Identity
// Provider and sub value, never on its sub value alone." So the agent is the
// pair (iss, sub), never sub alone: agentKey().
//
// How typ is compared, Section 6.1: "The Authorization Server MUST reject an
// assertion whose typ header is not oauth-wag+jwt (Section 5.1), comparing as
// described in [RFC7515], Section 4.1.9". RFC 7515 Section 4.1.9: "Per RFC
// 2045 [RFC2045], all media type values, subtype values, and parameter names
// are case insensitive." and "A recipient using the media type value MUST
// treat it as if "application/" were prepended to any "typ" value not
// containing a '/'." So typOk() accepts oauth-wag+jwt and
// application/oauth-wag+jwt in any ASCII case, and nothing else: no
// parameters, no whitespace. Case is folded for A-Z only, as media types are
// ASCII; no Unicode code point lower-cases into this value in any case, so
// the narrower fold changes no result today and keeps the rule plain.
//
// Whose keys, Section 6.1: the Authorization Server "MUST verify the
// signature only under a key configured or retrieved for the matched
// registration's issuer identifier - never under key material or key
// locations carried in the assertion". This reader takes no network: the
// keys are the JWK Set the caller configured for that issuer, and a header
// carrying jwk, jku, x5u, x5c (or crit, which this reader does not
// understand) is refused before any key is chosen.
//
// What this reader does not check, because -02 does not define it:
// - Revocation. The words revocation, revoke, audit and introspection do not
//   appear in -02. A grant that verifies here may have been withdrawn by its
//   platform; nothing in the grant or the draft can show that.
// - Replay. Section 9 lists it as open: "Replay: whether an Authorization
//   Server is required to reject a jti it has already accepted while the
//   assertion is still valid, or whether that stays optional as in
//   [RFC7523], Section 3." Callers may count jti reuse; this reader does not
//   refuse it.
// - Proof of possession. Section 9: "the grant is a bearer assertion and no
//   client authentication is required". Section 10: "The assertion is a
//   bearer credential". The raw grant is therefore never logged or put in an
//   error by this module.
//
// nickname is never read. Section 10: "It MUST NOT be used in an
// authorization decision or as an identifier".

import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { isPlainObject, jcs, parseStrictJson } from "../purchase/m6.js";

export const WAG_TYP = "oauth-wag+jwt";
const WAG_MEDIA_TYPE = `application/${WAG_TYP}`;

/** typ compared as a media type (RFC 7515 Section 4.1.9): ASCII case folded, "application/" implied. */
export function typOk(typ: unknown): boolean {
  if (typeof typ !== "string") return false;
  const folded = typ.replace(/[A-Z]/g, (c) => c.toLowerCase());
  return (folded.includes("/") ? folded : `application/${folded}`) === WAG_MEDIA_TYPE;
}
export const ALLOWED_ALGS = ["ES256", "EdDSA"] as const;
export type WagAlg = (typeof ALLOWED_ALGS)[number];
// Far above any grant the draft's example suggests; a larger input is refused
// before it is decoded.
export const MAX_WAG_BYTES = 16_384;

// Every problem verifyWag gives, each its own word, in the order the checks run.
export const WAG_PROBLEMS = [
  "not-a-string",
  "too-large",
  "not-three-parts",
  "header-not-strict-json",
  "wrong-typ",
  "alg-not-allowed",
  "key-in-header",
  "crit-present",
  "payload-not-strict-json",
  "iss-malformed",
  "iss-unknown",
  "kid-missing",
  "kid-unknown",
  "key-alg-mismatch",
  "bad-signature",
  "claim-missing",
  "claim-wrong-type",
  "aud-not-single",
  "aud-unknown",
  "exp-not-after-iat",
  "not-yet-valid",
  "expired",
  "scope-missing",
] as const;
export type WagProblem = (typeof WAG_PROBLEMS)[number];

export interface WagIssuer {
  // The Workload Identity Provider's issuer identifier, compared with iss by
  // simple string comparison (Section 6.1).
  iss: string;
  // Its JWK Set: { keys: [...] }, public keys only.
  jwks: unknown;
}

export interface VerifyWagOptions {
  issuers: readonly WagIssuer[];
  // The authorization server identifiers this verifier accepts as aud.
  audiences: readonly string[];
  // The decision time, an ISO 8601 UTC instant ending in Z.
  at: string;
  // A scope token the grant's scope must carry.
  requiredScope?: string;
}

export interface VerifiedGrant {
  iss: string;
  sub: string;
  aud: string;
  jti: string;
  iat: number;
  exp: number;
  scope: string[] | null;
  // "sha256:" + hex over the exact JWT bytes as received (UTF-8).
  sha256: string;
  // The RFC 7638 thumbprint of the key the signature verified under.
  key_thumbprint: string;
}

export type VerifyWagResult =
  | { ok: true; grant: VerifiedGrant }
  // `grant` is present when the signature verified under the issuer's key and
  // the required claims are well typed, so the agent is known even though the
  // grant is refused (wrong audience, outside its time, scope missing).
  | { ok: false; problem: WagProblem; grant?: VerifiedGrant };

const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const ISO_Z_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const HEADER_KEY_MEMBERS = ["jwk", "jku", "x5u", "x5c"];

// "sha256:" + hex of SHA-256 over bytes.
export function sha256Of(bytes: Uint8Array | string): string {
  return "sha256:" + createHash("sha256").update(bytes).digest("hex");
}

// The agent named by a grant: SHA-256 over the JCS form of { iss, sub }. Two
// grants name one agent exactly when their iss and their sub are both equal.
export function agentKey(grant: { iss: string; sub: string }): string {
  return sha256Of(jcs({ iss: grant.iss, sub: grant.sub }));
}

// An issuer identifier as Section 5.1 states it: "a URL using the https
// scheme with no query or fragment component".
export function issuerIdentifierOk(iss: unknown): iss is string {
  if (typeof iss !== "string" || iss.length === 0) return false;
  if (iss.includes("?") || iss.includes("#")) return false;
  let u: URL;
  try {
    u = new URL(iss);
  } catch {
    return false;
  }
  return u.protocol === "https:" && u.username === "" && u.password === "";
}

function canonicalB64url(s: string): Buffer | null {
  if (!B64URL_RE.test(s)) return null;
  const b = Buffer.from(s, "base64url");
  return b.toString("base64url") === s ? b : null;
}

// ---- keys ------------------------------------------------------------------------

export interface WagKey {
  kid: string | null;
  alg: WagAlg;
  key: KeyObject;
  thumbprint: string;
}

// The RFC 7638 thumbprint of an EC P-256 or OKP Ed25519 public JWK.
export function jwkThumbprint(jwk: Record<string, unknown>): string {
  const members =
    jwk["kty"] === "EC" ? { crv: jwk["crv"], kty: "EC", x: jwk["x"], y: jwk["y"] } : { crv: jwk["crv"], kty: "OKP", x: jwk["x"] };
  return createHash("sha256").update(JSON.stringify(members), "utf8").digest("base64url");
}

// Reads one public JWK: EC P-256 (ES256) or OKP Ed25519 (EdDSA). Throws on
// anything else, a private member included.
function readKey(jwk: unknown, at: string): WagKey {
  if (!isPlainObject(jwk)) throw new TypeError(`${at} is not a JSON object`);
  for (const m of ["d", "p", "q", "dp", "dq", "qi", "k"]) if (m in jwk) throw new TypeError(`${at} carries the private member ${m}`);
  if (jwk["use"] !== undefined && jwk["use"] !== "sig") throw new TypeError(`${at}.use is not "sig"`);
  const kid = jwk["kid"];
  if (kid !== undefined && (typeof kid !== "string" || kid.length === 0)) throw new TypeError(`${at}.kid is not a non-empty string`);
  let alg: WagAlg;
  let size: number[];
  if (jwk["kty"] === "EC" && jwk["crv"] === "P-256") {
    alg = "ES256";
    size = [32, 32];
  } else if (jwk["kty"] === "OKP" && jwk["crv"] === "Ed25519") {
    alg = "EdDSA";
    size = [32];
  } else throw new TypeError(`${at} is neither an EC P-256 nor an OKP Ed25519 key`);
  if (jwk["alg"] !== undefined && jwk["alg"] !== alg) throw new TypeError(`${at}.alg is not ${alg}`);
  const coords = alg === "ES256" ? [jwk["x"], jwk["y"]] : [jwk["x"]];
  coords.forEach((c, i) => {
    const b = typeof c === "string" ? canonicalB64url(c) : null;
    if (b === null || b.length !== size[i]) throw new TypeError(`${at} has a malformed coordinate`);
  });
  const members = alg === "ES256" ? { kty: "EC", crv: "P-256", x: jwk["x"], y: jwk["y"] } : { kty: "OKP", crv: "Ed25519", x: jwk["x"] };
  let key: KeyObject;
  try {
    key = createPublicKey({ key: members as never, format: "jwk" });
  } catch {
    throw new TypeError(`${at} is not a key Node can load (a point off the curve?)`);
  }
  return { kid: (kid as string | undefined) ?? null, alg, key, thumbprint: jwkThumbprint(jwk) };
}

export interface ReadIssuer {
  iss: string;
  keys: WagKey[];
}

// Validates a list of { iss, jwks }: each iss an https issuer identifier,
// listed once; each JWK Set { keys: [...] } of one or more public keys, with
// distinct kids. Throws a TypeError naming the fault.
export function readIssuers(issuers: unknown): ReadIssuer[] {
  if (!Array.isArray(issuers) || issuers.length === 0) throw new TypeError("issuers must be a non-empty list of { iss, jwks }");
  const seen = new Set<string>();
  return issuers.map((e: unknown, i) => {
    const at = `issuers[${i}]`;
    if (!isPlainObject(e)) throw new TypeError(`${at} is not an object`);
    const iss = e["iss"];
    if (!issuerIdentifierOk(iss)) throw new TypeError(`${at}.iss is not an https URL without query or fragment`);
    if (seen.has(iss)) throw new TypeError(`${at}.iss is listed twice`);
    seen.add(iss);
    const jwks = e["jwks"];
    if (!isPlainObject(jwks) || !Array.isArray(jwks["keys"]) || jwks["keys"].length === 0) throw new TypeError(`${at}.jwks is not a JWK Set with one or more keys`);
    const keys = (jwks["keys"] as unknown[]).map((k, j) => readKey(k, `${at}.jwks.keys[${j}]`));
    const kids = keys.map((k) => k.kid).filter((k) => k !== null);
    if (new Set(kids).size !== kids.length) throw new TypeError(`${at}.jwks names one kid twice`);
    return { iss, keys };
  });
}

function checkOptions(o: VerifyWagOptions): { issuers: ReadIssuer[]; atMs: number } {
  if (!isPlainObject(o)) throw new TypeError("options must be an object");
  const issuers = readIssuers(o.issuers);
  if (!Array.isArray(o.audiences) || o.audiences.length === 0 || !o.audiences.every((a) => typeof a === "string" && a.length > 0)) {
    throw new TypeError("audiences must be a non-empty list of non-empty strings");
  }
  if (typeof o.at !== "string" || !ISO_Z_RE.test(o.at) || !Number.isFinite(Date.parse(o.at))) throw new TypeError("at must be an ISO 8601 UTC instant ending in Z");
  if (o.requiredScope !== undefined && (typeof o.requiredScope !== "string" || !SCOPE_TOKEN_RE.test(o.requiredScope))) {
    throw new TypeError("requiredScope must be one scope token");
  }
  return { issuers, atMs: Date.parse(o.at) };
}

// ---- the grant ---------------------------------------------------------------------

const isNumericDate = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

// Verifies one grant, offline. Throws a TypeError only for invalid options;
// any grant, however malformed, gives a result. Neither the result nor a
// thrown error carries the grant's text.
export function verifyWag(jwtText: unknown, options: VerifyWagOptions): VerifyWagResult {
  const { issuers, atMs } = checkOptions(options);
  const no = (problem: WagProblem, grant?: VerifiedGrant): VerifyWagResult => (grant === undefined ? { ok: false, problem } : { ok: false, problem, grant });

  if (typeof jwtText !== "string") return no("not-a-string");
  if (Buffer.byteLength(jwtText, "utf8") > MAX_WAG_BYTES) return no("too-large");
  const parts = jwtText.split(".");
  if (parts.length !== 3) return no("not-three-parts");
  // The signature part may be empty here (an alg none token has none), so
  // that such a token is refused as alg-not-allowed; it never verifies.
  const raw = parts.map((p, i) => (i === 2 && p === "" ? Buffer.alloc(0) : canonicalB64url(p)));
  if (raw.some((b, i) => b === null || (i < 2 && b.length === 0))) return no("not-three-parts");
  const [hBytes, pBytes, sig] = raw as [Buffer, Buffer, Buffer];

  const decode = (b: Buffer): Record<string, unknown> | null => {
    let text: string;
    try {
      text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(b);
    } catch {
      return null;
    }
    const p = parseStrictJson(text);
    return p.ok && isPlainObject(p.value) ? p.value : null;
  };
  const header = decode(hBytes);
  if (header === null) return no("header-not-strict-json");
  if (!typOk(header["typ"])) return no("wrong-typ");
  const alg = header["alg"];
  if (typeof alg !== "string" || !(ALLOWED_ALGS as readonly string[]).includes(alg)) return no("alg-not-allowed");
  if (HEADER_KEY_MEMBERS.some((m) => m in header)) return no("key-in-header");
  if ("crit" in header) return no("crit-present");
  const payload = decode(pBytes);
  if (payload === null) return no("payload-not-strict-json");

  const iss = payload["iss"];
  if (iss === undefined) return no("claim-missing");
  if (!issuerIdentifierOk(iss)) return no("iss-malformed");
  const issuer = issuers.find((i) => i.iss === iss);
  if (issuer === undefined) return no("iss-unknown");

  const kid = header["kid"];
  let key: WagKey | undefined;
  if (kid === undefined) {
    if (issuer.keys.length !== 1) return no("kid-missing");
    key = issuer.keys[0];
  } else {
    key = typeof kid === "string" ? issuer.keys.find((k) => k.kid === kid) : undefined;
    if (key === undefined) return no("kid-unknown");
  }
  if (key!.alg !== alg) return no("key-alg-mismatch");
  const signingInput = Buffer.from(`${parts[0]}.${parts[1]}`, "ascii");
  let good = false;
  try {
    good =
      sig.length === 64 &&
      (alg === "ES256" ? cryptoVerify("sha256", signingInput, { key: key!.key, dsaEncoding: "ieee-p1363" }, sig) : cryptoVerify(null, signingInput, key!.key, sig));
  } catch {
    good = false;
  }
  if (!good) return no("bad-signature");

  // The signature is the issuer's: the claims are now its statements.
  for (const c of ["sub", "aud", "exp", "iat", "jti"]) if (payload[c] === undefined) return no("claim-missing");
  const { sub, aud, exp, iat, jti, scope } = payload;
  if (typeof sub !== "string" || sub.length === 0 || typeof jti !== "string" || jti.length === 0) return no("claim-wrong-type");
  if (!isNumericDate(exp) || !isNumericDate(iat)) return no("claim-wrong-type");
  let scopes: string[] | null = null;
  if (scope !== undefined) {
    if (typeof scope !== "string") return no("claim-wrong-type");
    scopes = scope.split(" ");
    if (!scopes.every((s) => SCOPE_TOKEN_RE.test(s))) return no("claim-wrong-type");
  }
  if (Array.isArray(aud)) return no("aud-not-single");
  if (typeof aud !== "string" || aud.length === 0) return no("claim-wrong-type");

  const grant: VerifiedGrant = { iss, sub, aud, jti, iat, exp, scope: scopes, sha256: sha256Of(jwtText), key_thumbprint: key!.thumbprint };
  if (!options.audiences.includes(aud)) return no("aud-unknown", grant);
  if (exp <= iat) return no("exp-not-after-iat", grant);
  if (atMs < iat * 1000) return no("not-yet-valid", grant);
  if (atMs >= exp * 1000) return no("expired", grant);
  if (options.requiredScope !== undefined && (scopes === null || !scopes.includes(options.requiredScope))) return no("scope-missing", grant);
  return { ok: true, grant };
}
