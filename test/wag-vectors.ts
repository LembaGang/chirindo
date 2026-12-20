// The WAG test vectors (WAG-01), built in memory when the tests run. No token
// is written to the repository: every key is made up here, fresh on each run,
// and lives only in this process. (Committed .jwt vectors set off the gitleaks
// jwt rule on every branch; an ES256 signature is random, so committed bytes
// were never reproducible anyway.) No real platform is named: the issuers are
// https://wip.example and https://wip2.example (RFC 2606 names).
//
// The positive grant copies the claims of the non-normative example in
// draft-carleton-workload-authz-grant-02, Section 5.1, except iss, which is
// the made-up Workload Identity Provider https://wip.example. The draft's
// example, verbatim:
//
//   {
//     "typ": "oauth-wag+jwt",
//     "alg": "ES256",
//     "kid": "key-2026-10"
//   }
//   .
//   {
//     "iss": "https://acme.agents.platform.example",
//     "sub": "agent/7f3d9as3",
//     "nickname": "Database Migration helper",
//     "roles": ["databases-team"],
//     "aud": "https://as.saas.example",
//     "exp": 1785271980,
//     "iat": 1785271680,
//     "jti": "7d0f5a2b-93c8-4f0e-9c33-1b6a0e6d5f10",
//     "scope": "tickets:read comments:write"
//   }

import { createHmac, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import type { WagIssuer } from "../src/wag/verify.js";

const b64 = (v: unknown) => Buffer.from(typeof v === "string" ? v : JSON.stringify(v), "utf8").toString("base64url");

export interface WagCase {
  name: string;
  jwt: string;
  at: string;
  expect: string;
  requiredScope?: string;
}

/** A fresh set of vectors: made-up keys, the grants they sign, and what each should give. */
export function wagVectors(): { issuers: WagIssuer[]; audiences: string[]; cases: WagCase[]; identity: { name: string; jwt: string }[]; identityAt: string } {
  const ISS = "https://wip.example";
  const ISS2 = "https://wip2.example";
  const AUD = "https://as.saas.example";
  const IAT = 1785271680;
  const EXP = 1785271980;
  const iso = (s: number) => new Date(s * 1000).toISOString();
  const AT = iso(IAT + 60);

  const ec = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
  const ed = () => generateKeyPairSync("ed25519");
  const pubJwk = (k: { publicKey: KeyObject }, kid: string) => ({ ...k.publicKey.export({ format: "jwk" }), kid, use: "sig" });

  const es = ec();
  const eds = ed();
  const other = ec(); // the second issuer's key
  const attacker = ec();

  const issuers = [
    { iss: ISS, jwks: { keys: [pubJwk(es, "key-2026-10"), pubJwk(eds, "key-2026-10-ed")] } },
    { iss: ISS2, jwks: { keys: [pubJwk(other, "key-2026-10")] } },
  ];

  const EXAMPLE = {
    iss: ISS,
    sub: "agent/7f3d9as3",
    nickname: "Database Migration helper",
    roles: ["databases-team"],
    aud: AUD,
    exp: EXP,
    iat: IAT,
    jti: "7d0f5a2b-93c8-4f0e-9c33-1b6a0e6d5f10",
    scope: "tickets:read comments:write",
  };
  const HEADER = { typ: "oauth-wag+jwt", alg: "ES256", kid: "key-2026-10" };

  // A JWT from a header and a payload, each an object or exact JSON text.
  function jwt(header: object | string, payload: object | string, key: KeyObject = es.privateKey): string {
    const input = `${b64(header)}.${b64(payload)}`;
    const alg = (typeof header === "string" ? JSON.parse(header) : header).alg as string;
    const sig = alg === "EdDSA" ? sign(null, Buffer.from(input), key) : sign("sha256", Buffer.from(input), { key, dsaEncoding: "ieee-p1363" });
    return `${input}.${sig.toString("base64url")}`;
  }

  const pos = jwt(HEADER, EXAMPLE);
  const posEd = jwt({ ...HEADER, alg: "EdDSA", kid: "key-2026-10-ed" }, EXAMPLE, eds.privateKey);

  // HS256 with the issuer's public key bytes as the HMAC secret: the classic
  // algorithm confusion attack, which a verifier that takes alg from the token
  // would accept.
  const hsInput = `${b64({ ...HEADER, alg: "HS256" })}.${b64(EXAMPLE)}`;
  const hsSecret = es.publicKey.export({ format: "pem", type: "spki" });
  const hs = `${hsInput}.${createHmac("sha256", hsSecret).update(hsInput).digest("base64url")}`;

  const { jti: _jti, ...noJti } = EXAMPLE;
  const dupSub = JSON.stringify(EXAMPLE).replace('"sub":"agent/7f3d9as3",', '"sub":"agent/7f3d9as3","sub":"agent/someone-else",');

  // name, jwt, decision time, expected problem ("ok" verifies), options.
  const cases: [name: string, jwt: string, at: string, expect: string, extra?: { requiredScope: string }][] = [
    ["positive-es256", pos, AT, "ok"],
    ["positive-eddsa", posEd, AT, "ok"],
    ["typ-jwt", jwt({ ...HEADER, typ: "JWT" }, EXAMPLE), AT, "wrong-typ"],
    ["typ-at-jwt", jwt({ ...HEADER, typ: "at+jwt" }, EXAMPLE), AT, "wrong-typ"],
    // typ is compared as a media type (Section 6.1, RFC 7515 Section 4.1.9):
    // the "application/" prefix may be present, case is not significant, and a
    // parameter or a different subtype is not the same type.
    ["positive-typ-application", jwt({ ...HEADER, typ: "application/oauth-wag+jwt" }, EXAMPLE), AT, "ok"],
    ["typ-application-jwt", jwt({ ...HEADER, typ: "application/jwt" }, EXAMPLE), AT, "wrong-typ"],
    ["typ-with-parameter", jwt({ ...HEADER, typ: "oauth-wag+jwt; extra" }, EXAMPLE), AT, "wrong-typ"],
    ["alg-none", `${b64({ typ: "oauth-wag+jwt", alg: "none" })}.${b64(EXAMPLE)}.`, AT, "alg-not-allowed"],
    ["alg-hs256-public-key-secret", hs, AT, "alg-not-allowed"],
    ["header-jwk-attacker-key", jwt({ ...HEADER, kid: undefined, jwk: pubJwk(attacker, "attacker") }, EXAMPLE, attacker.privateKey), AT, "key-in-header"],
    ["header-jku", jwt({ ...HEADER, jku: "https://attacker.example/jwks.json" }, EXAMPLE), AT, "key-in-header"],
    ["crit-present", jwt({ ...HEADER, crit: ["exp"] }, EXAMPLE), AT, "crit-present"],
    ["second-issuer-key-under-first-iss", jwt(HEADER, EXAMPLE, other.privateKey), AT, "bad-signature"],
    ["iss-with-query", jwt(HEADER, { ...EXAMPLE, iss: `${ISS}?tenant=1` }), AT, "iss-malformed"],
    ["iss-trailing-slash", jwt(HEADER, { ...EXAMPLE, iss: `${ISS}/` }), AT, "iss-unknown"],
    ["aud-two-member-array", jwt(HEADER, { ...EXAMPLE, aud: [AUD, "https://as.other.example"] }), AT, "aud-not-single"],
    ["aud-other-as", jwt(HEADER, { ...EXAMPLE, aud: "https://as.other.example" }), AT, "aud-unknown"],
    ["missing-jti", jwt(HEADER, noJti), AT, "claim-missing"],
    ["exp-before-iat", jwt(HEADER, { ...EXAMPLE, exp: IAT - 1 }), AT, "exp-not-after-iat"],
    ["at-1s-before-iat", pos, iso(IAT - 1), "not-yet-valid"],
    ["at-exactly-exp", pos, iso(EXP), "expired"],
    ["duplicate-sub", jwt(HEADER, dupSub), AT, "payload-not-strict-json"],
    ["scope-lacks-required", pos, AT, "scope-missing", { requiredScope: "tickets:write" }],
    // Beyond the list in the prompt.
    ["kid-absent-two-keys", jwt({ typ: "oauth-wag+jwt", alg: "ES256" }, EXAMPLE), AT, "kid-missing"],
    ["kid-unknown", jwt({ ...HEADER, kid: "key-2025-01" }, EXAMPLE), AT, "kid-unknown"],
    ["kid-of-eddsa-key-alg-es256", jwt({ ...HEADER, kid: "key-2026-10-ed" }, EXAMPLE), AT, "key-alg-mismatch"],
    ["two-parts", pos.split(".").slice(0, 2).join("."), AT, "not-three-parts"],
  ];

  // Identity: one nickname, two subs; one sub, two issuers.
  const identity: [name: string, jwt: string][] = [
    ["same-nickname-a", jwt(HEADER, { ...EXAMPLE, sub: "agent/a1", jti: "id-1" })],
    ["same-nickname-b", jwt(HEADER, { ...EXAMPLE, sub: "agent/b2", jti: "id-2" })],
    ["same-sub-issuer-1", jwt(HEADER, { ...EXAMPLE, jti: "id-3" })],
    ["same-sub-issuer-2", jwt({ ...HEADER, kid: "key-2026-10" }, { ...EXAMPLE, iss: ISS2, jti: "id-4" }, other.privateKey)],
  ];

  return {
    issuers: issuers as unknown as WagIssuer[],
    audiences: [AUD],
    cases: cases.map(([name, token, at, expect, extra]) => ({ name, jwt: token, at, expect, ...(extra ?? {}) })),
    identity: identity.map(([name, token]) => ({ name, jwt: token })),
    identityAt: AT,
  };
}
