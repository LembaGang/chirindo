# Purchase check grant reasons: `purchase-check/0.2`

A purchase check opened with the `grant` option requires a WIMSE Workload Authorization Grant (draft-carleton-workload-authz-grant-02) beside the signed instruction. Its receipts carry `check.v` `purchase-check/0.2`. The instruction's reasons are still in `check.reasons`, with exactly the vocabulary of `purchase-check/0.1` ([purchase-check-reasons.md](purchase-check-reasons.md)). The grant's reasons are in a list of their own, `check.grant_reasons`, and in `CheckResult.grant_reasons`. The two lists are never merged: the decision is allow only when both are empty.

Every grant reason matches exactly one pattern below. The same list is exported as `GRANT_REASON_PATTERNS` (`src/purchase/reasons.ts`), and `test/purchase-grant.test.ts` holds this file to it.

| Prefix | Suffix | Meaning |
|---|---|---|
| `grant-missing` | none | No grant was given. |
| `grant-invalid:` | word: see "Grant problems" below | The grant does not verify. |
| `grant-expired` | none | The decision's time is at or after the grant's `exp`. |
| `grant-not-yet-valid` | none | The decision's time is before the grant's `iat`. |

The grant is judged at the decision's own time (the receipt's `ts`). `grant-expired` and `grant-not-yet-valid` are the grant's own reasons. They are never the instruction's `expired` or `not-yet-valid`.

## What a receipt records

`check.grant` is the grant the agent held, as the gate verified it: `iss`, `sub`, `agent` (SHA-256 over the JCS form of `{iss, sub}`), `aud`, `jti`, `iat`, `exp`, `scope` (a list, or null when the grant has none) and `sha256` (over the grant's exact bytes). The agent is the pair `iss` and `sub`, never `sub` alone. It is set whenever the grant's signature verified under a configured issuer's key and its required claims are well typed, so a deny for the grant's time, audience or scope still names the agent. Otherwise it is null.

The grant itself is a bearer credential. It is stored under `purchase-grants/<session_id>/<sha256 hex>.jwt` and never in a receipt, its arguments, a log line or an error. The receipt's arguments carry `grant_sha256`: the digest of the grant as presented, or null when none was given or it was not text.

`CheckResult.grant_jti_prior_decisions` counts the earlier decisions in the session whose receipts cited a grant with the same `iss` and `jti`. Reuse is reported and not denied, because the draft leaves replay open (Section 9).

## Grant problems

| Word | Meaning |
|---|---|
| `not-a-string` | The grant is not text. |
| `too-large` | The grant is over 16384 bytes. |
| `not-three-parts` | The grant is not three base64url parts. |
| `header-not-strict-json` | The header is not a strict JSON object. |
| `wrong-typ` | The header's `typ` is not `oauth-wag+jwt` compared as a media type (RFC 7515 Section 4.1.9): `oauth-wag+jwt` and `application/oauth-wag+jwt`, in any ASCII case, pass; anything else, a parameter or added space included, is refused. |
| `alg-not-allowed` | The header's `alg` is neither `ES256` nor `EdDSA` (so `none` and every `HS*` are refused). |
| `key-in-header` | The header carries `jwk`, `jku`, `x5u` or `x5c`. Keys and key locations are never taken from a grant. |
| `crit-present` | The header carries `crit`. |
| `payload-not-strict-json` | The claims are not a strict JSON object: a member named twice, a lone surrogate, or a number with a fraction or an exponent. |
| `iss-malformed` | `iss` is not an https URL without query or fragment. |
| `iss-unknown` | `iss` is no configured issuer, by simple string comparison. |
| `kid-missing` | The header names no `kid` and the issuer's JWK Set has more than one key. |
| `kid-unknown` | The `kid` names no key of the issuer. |
| `key-alg-mismatch` | The key named is not of the header's `alg`. |
| `bad-signature` | The signature does not verify under the issuer's key. |
| `claim-missing` | A required claim (`iss`, `sub`, `aud`, `exp`, `iat`, `jti`) is absent. |
| `claim-wrong-type` | A claim has the wrong type. |
| `aud-not-single` | `aud` is a list, not a single value. |
| `aud-unknown` | `aud` is not one of the configured audiences. |
| `exp-not-after-iat` | `exp` is not after `iat`. |
| `scope-missing` | The configured required scope is not in `scope`. |
