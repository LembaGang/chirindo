# Conformance Vector Verification — Chirindo v0.2.0

**Fixture (frozen v1):** `conformance/vectors-v1.json` — promoted 2026-07-05 from `vectors-v1.candidate.json` after three-way verification below.
**Fixture author:** Fable (external model), by reasoning about RFC 8785, RFC 8032, RFC 7638 — **not** by executing Chirindo code. The receipt-chain `entry_hash` fields were subsequently rederived at fixture-build time from Chirindo's own code path; see §4a.
**Verification harness:** `conformance/verify-harness/` (dev-only, `private: true`, not in the parent package's `files` list).

---

## Top-line verdict

**PROMOTED (2026-07-05).** All canonicalization vectors + RFC 7638 thumbprint three-way confirmed. Chain is self-consistent under Chirindo's (correct) sig-stripped `entry_hash` convention, with all three `entry_hash` values reproducing three-way (Chirindo JCS + `@truestamp/canonify` + fixture-claimed). F1 resolved in favor of the implementation. F2/F3/F4 remain open as hardening items for the next sprint. The fixture is frozen at `conformance/vectors-v1.json`.

- **JCS PRODUCE (V1–V7b, V10):** three-way byte-and-hash agreement between Chirindo (via `canonicalize`), `@truestamp/canonify` (independent RFC 8785 reference), and the fixture. ✔
- **RFC 7638 thumbprint:** two independent JCS paths produce the same canonical input string AND the same b64url thumbprint; matches `jwks.keys[0].kid`. ✔
- **Receipt chain:** `entry_hashes`, `receipts[i].prev_hash`, `checkpoint_example.head_hash`, and `negative[N1].receipt.prev_hash` are DERIVED at fixture-build time from Chirindo's own `canonicalize.ts` + `hash.ts` + `record.ts` (via `dist/`). All three `entry_hash` values also recompute byte-for-byte through the independent RFC 8785 reference (`@truestamp/canonify`) applied to a harness-side sig-strip — three-way agreement matches the assurance already held by the canonicalization vectors. ✔
- **`entry_hash` convention (F1) — resolved in code's favor.** Chirindo defines `entry_hash = sha256(jcs(contentOf(record)))` (sig field REMOVED). This is deliberate: it makes `entry_hash` insensitive to Ed25519 signature malleability (the exact issue N2 describes). Hashing over the sig would break cross-verifier recomputability at the moment malleability makes verifiability hard. The candidate fixture now matches this convention. See §4.
- **Non-blocking findings still open** (do not affect corpus math; belong in the hardening sprint under proper test coverage): F2 `makeKid` is proprietary, not RFC 7638; F3 no unsafe-integer rejection at input-parse boundary; F4 no duplicate-key detection at input-parse boundary. See §5.
- **Explicitly NOT verified in this task:** signature authenticity for any of the three receipts (Fable had public key only; sigs are illustrative). N1, N2, N4 remain "structurally described, pending real-verifier unit tests in a later sprint." Unchanged.

---

## 1. Reference library and self-test

**Chosen reference:** [`@truestamp/canonify`](https://www.npmjs.com/package/@truestamp/canonify) v2.1.0 (MIT, Truestamp Inc.).

**Why this one, and not `canonicalize`:** Chirindo's own `src/vendor/recorder/canonicalize.ts` is a thin wrapper around the `canonicalize` npm package. Using `canonicalize` as the "independent" reference would be circular — it is our own code by another name. `@truestamp/canonify` is:
- a genuinely independent implementation (different author, ~80 lines of code, auditable end-to-end),
- has zero runtime dependencies (the harness verifies at load time that `@truestamp/canonify` does not itself pull in `canonicalize`),
- authored by a data-integrity/timestamping company with real production motivation to get RFC 8785 right.

**RFC 8785 self-test result:** PASS.

The self-test (`conformance/verify-harness/ref-self-test.mjs`) uses the input, expected canonical string, and expected UTF-8 byte sequence from **RFC 8785 Appendix B (Section 3.2.2 and 3.2.4)** — copied verbatim from the RFC. The reference reproduces the RFC's own bytes:

```
sha256 of RFC 8785 Appendix B canonical output:
  2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb
```

Both the reference library's output and the RFC's expected bytes hash to this value.

---

## 2. JCS PRODUCE vectors V1–V7b, V10 — three-way check

Command: `node conformance/verify-harness/check-vectors.mjs`

| Vector | ours vs reference vs Fable — sha256 | Result |
|---|---|---|
| V1_key_sort_basic | `d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772` | **AGREE** |
| V2_key_sort_utf16_astral | `501631a3d68d335e9ca61c0720b3988667790e9d652bf96d17447c9da55cbf79` | **AGREE** |
| V3_numbers_es6 | `d3aa46361dfb2ea302843fddece7db83e39cd81a68e0a5d284fc738b8e47a047` | **AGREE** |
| V4_string_escaping | `747441799963b228b9e14f10dd0b56b139203b7cac754bd95a06c43a02c93f67` | **AGREE** |
| V5a_null_present | `d091f9c83c091f79652fe8786375b3fe4ce0861a56f5bfbafedbe431877ff0e8` | **AGREE** |
| V5b_absent | `44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a` | **AGREE** |
| V6_nested | `4ce0510fa54b280364fe5bb9e01963d05104f7aa97651b14047305f04003fb30` | **AGREE** |
| V7a_nfc | `0ca09f1dffb485d259fc791100d48ad7ae9c17f52a2bb07b608c0e28fbca34a1` | **AGREE** |
| V7b_nfd | `4cb477ab754099c91e4c79f77deaab085090978b8abbc981c8eefde872575da8` | **AGREE** |
| V10_empty_containers | `12db860d7676bcec84a4ea9fa9a3e39e8931c41b10d064b23ced53f06e15caae` | **AGREE** |

Every column (Chirindo, `@truestamp/canonify`, Fable's claim) produced the same UTF-8 canonical bytes AND the same SHA-256 for every PRODUCE vector.

Focused sub-checks (see `check-vectors.mjs` output):

- **V2 UTF-16 sort with astral 💩.** Input keys `U+20AC €`, `U+1F4A9 💩`, `U+FB01 ﬁ`. Chirindo emits them in the order `U+20AC, U+1F4A9, U+FB01`. That matches UTF-16 code-unit order (the astral pair leads with the low surrogate `D83D`, which sorts between `U+20AC` and `U+FB01`). It does **not** match code-point order, which would put `ﬁ U+FB01` before `💩 U+1F4A9`. RFC 8785 mandates UTF-16 code-unit sort — confirmed.
- **V3 numbers.** Every one of the ten values renders per ECMAScript `Number::toString` shortest form: `-0` → `0`, `1e-7` → `1e-7` (exponential), `1e+21` → `1e+21` (exponential), `1e20` → `100000000000000000000` (integer, 21 digits), `9007199254740992` (=2^53) → integer. Chirindo and reference agree per-value.
- **V7a vs V7b.** NFC `é` (`C3 A9`, 2 bytes) and NFD `é` (`65 CC 81`, 3 bytes) produce different UTF-8 bytes AND different SHA-256 under both Chirindo and reference. JCS applies **no** Unicode normalization — confirmed. This is the single most important vector: it prevents a class of substitution attacks where visually identical strings would otherwise collide.
- **V5a vs V5b.** `{"a":null}` and `{}` produce distinct canonical forms and distinct SHA-256. Absent is not null — confirmed.

### 2a. REJECT vectors — findings

| Vector | Fable's claim | Chirindo's behavior | Status |
|---|---|---|---|
| V8_unsafe_integer_REJECT | Gate MUST reject numbers outside `[-(2^53-1), 2^53-1]` | JCS canonicalizes silently (JS Number has already truncated `9007199254740993` to `9007199254740992` before JCS runs). Same for the reference lib. | **FINDING** — Chirindo does not enforce this at any input-parse boundary. Mitigation belongs upstream of JCS (strict JSON parser that rejects unsafe numbers). |
| V9_duplicate_keys_REJECT | Gate MUST reject duplicate member names pre-canonicalization | `JSON.parse` silently keeps the last occurrence — JCS never sees the collision. | **FINDING** — Chirindo has no duplicate-key detection at parse time. Mitigation belongs at the parse boundary. |

Neither is a hash-math error and neither invalidates the vector as a **normative requirement**. They are pre-existing gaps in Chirindo's `argsHash` / payload ingest pipeline.

---

## 3. RFC 7638 thumbprint

Command: `node conformance/verify-harness/check-thumbprint.mjs`

- **JCS-canonical thumbprint input string** (from `{"crv":"Ed25519","kty":"OKP","x":"..."}`):

  ```
  {"crv":"Ed25519","kty":"OKP","x":"-_bzJTHbOeC2OM10w11xq81-MHi_XuREpEqtKDxkvMg"}
  ```

  Confirmed byte-identical when computed with Chirindo's JCS AND with `@truestamp/canonify`. Members in lexicographic order (`crv, kty, x`), no whitespace, no non-required members — a valid RFC 7638 preimage.

- **Thumbprint** (`base64url-nopad(sha256(input))`):

  ```
  NvrZE4rGdm3rW7l4aFU_Y4r_KGtb8s-b6BAxEdC-vT0
  ```

  Computed independently two ways (Chirindo JCS + `@truestamp/canonify` JCS, both feeding a SHA-256 → b64url). Both agree with Fable's claim AND with `jwks.keys[0].kid` in the fixture.

- **FINDING — `makeKid` does not produce RFC 7638 thumbprint.** Chirindo's `makeKid()` in `src/vendor/recorder/identity.ts` produces `ed25519/<12-char-b64url-of-sha256(raw-pubkey)>`, a proprietary scheme. The vector's rule "`kid` MUST equal the RFC 7638 thumbprint" is currently aspirational for Chirindo. This is a real gap: consumers of a Chirindo receipt cannot compute the JWK thumbprint from the receipt's `kid` and cross-check against the JWKS entry.

---

## 4. Receipt chain — STRUCTURE only (signatures NOT authenticable)

Command: `node conformance/verify-harness/check-chain.mjs`

Important limitation acknowledged upfront: the `sig` fields were fabricated with the **public key only**. They will not verify under any real Ed25519 key and MUST NOT be treated as authentic. Signature authenticity is not tested in this task. The fixture carries a top-level `_note` on `receipt_chain` documenting this.

### 4a. **F1 resolved — Chirindo's sig-stripped `entry_hash` convention retained; fixture regenerated**

Chirindo's implementation is intentional:

```
entry_hash = "sha256:" + hex(sha256(jcs(contentOf(record))))
                                        ^^^^^^^^^^^^^^^^^^^
                                        sig field REMOVED before canonicalization
```

References: `src/vendor/recorder/chain.ts` (lines 48, 89), `src/vendor/recorder/hash.ts` (line 72), `src/vendor/recorder/cli/verify.ts` (line 191), `src/vendor/recorder/record.ts` (line 181, `contentOf`).

**Why this convention is load-bearing:** it makes `entry_hash` insensitive to Ed25519 signature malleability. Vector N2 describes exactly this risk — a high-S or non-canonical Ed25519 encoding produces a different byte sequence for the same underlying signature. If `entry_hash` folded the sig into its preimage, a re-encoded receipt (same content, malleated sig) would produce a different `entry_hash` and break cross-verifier recomputability at the exact point where malleability makes verifiability hard. Chirindo's convention keeps `entry_hash` a stable commitment to the CONTENT, with sig verification a separate, independent check against a resolved key.

**Fixture change (this pass):** the receipt-chain block was regenerated. `entry_hashes`, `receipts[i].prev_hash`, `checkpoint_example.head_hash`, and `negative[N1].receipt.prev_hash` are now DERIVED at fixture-build time by importing Chirindo's own `jcsBytes`, `contentOf`, and `entryHashOfCanonical` from the built `dist/`. The candidate fixture is therefore self-consistent by construction under the sig-stripped convention. See `conformance/verify-harness/build-fixture.mjs`.

Recomputed `entry_hash` values under the sig-stripped convention:

| seq | `entry_hash` — Chirindo JCS | `entry_hash` — reference (`@truestamp/canonify`) | three-way |
|---|---|---|---|
| 0 | `sha256:6b8f2464ff5a5200b77bf1ffc9e80aa0dedad74a71005922cd00976436d0d2f4` | `sha256:6b8f2464ff5a5200b77bf1ffc9e80aa0dedad74a71005922cd00976436d0d2f4` | **AGREE** |
| 1 | `sha256:82f8c644d1d347f75a5961de93331e6400fd8c3ba5e8459b0289efff6d3852d3` | `sha256:82f8c644d1d347f75a5961de93331e6400fd8c3ba5e8459b0289efff6d3852d3` | **AGREE** |
| 2 | `sha256:37cf65da9b5230ba5b664a4e73c5fa6a2710da4cd7e83e6ee917ed90258a6080` | `sha256:37cf65da9b5230ba5b664a4e73c5fa6a2710da4cd7e83e6ee917ed90258a6080` | **AGREE** |

**Chain entry_hashes independently confirmed via `@truestamp/canonify` (sig-stripped content), three-way agreement.** The check-chain harness also verifies that Chirindo's `contentOf(record)` produces a byte-identical content object to an independent `{sig, ...rest}` destructure — so the sig-strip step itself agrees between the two independent paths, and the matching hashes are not an artifact of feeding the same object to both canonicalizers.

`checkpoint_example.head_hash = entry_hashes[2]`. `N1.receipt.prev_hash = entry_hashes[0]` (the tampered receipt is a mutation of seq=1, so it links to entry_hash of seq=0). Verifiers reject N1 via `INVALID_SIGNATURE` after sig verification, not via linkage break.

The fixture also carries `receipt_chain.verification_algorithm` (rewritten this pass) documenting the sig-stripped rule explicitly, and a top-level `receipt_chain._note` documenting the illustrative-sig limitation.

### 4b. Structural checks under Chirindo's (correct) convention

| Check | Result |
|---|---|
| genesis `prev_hash` = all-zero sentinel and equals `receipts[0].prev_hash` | **OK** |
| `entry_hashes[0]` == `receipts[1].prev_hash` | **OK** |
| `entry_hashes[1]` == `receipts[2].prev_hash` | **OK** |
| `entry_hashes[2]` == `checkpoint_example.head_hash` | **OK** |
| `N1.receipt.prev_hash` == `entry_hashes[0]` | **OK** |
| `seq` strictly `[0, 1, 2]` | **OK** |
| `iat` non-decreasing (`09:00:00Z` → `09:00:02Z` → `09:00:05Z`) | **OK** |
| N3 (drop seq=1): breaks both linkage AND seq contiguity, as designed | **OK** |
| N4 (thumbprint check ordering before signature verify) | **VERIFIED (2026-08-27)** — real-verifier test, red-proofed: `test/conformance-negatives.test.ts` → "N4 — substituted key → INVALID_KEY_BINDING, checked BEFORE signature". See the v0.4.x section. |

### 4c. NOT verified in this task — and what has since been verified

- **Signature authenticity for any of the three receipts.** Fable had the public key only; the sigs were fabricated. This remains **NOT verified from the corpus itself**, by design: the corpus sigs are illustrative and cannot verify under any real key. The negatives are instead RECONSTRUCTED with a real Ed25519 key in the unit suite, which asserts the corpus's own declared `expected` string so code and corpus cannot drift.
- **N1 (tampered decision → INVALID_SIGNATURE).** **VERIFIED (2026-08-27), real verifier, red-proofed** — `test/conformance-negatives.test.ts` → "N1 — tampered decision → INVALID_SIGNATURE".
- **N2 (high-S malleability → REJECTED per RFC 8032 §5.1.7).** **VERIFIED (2026-08-27), real verifier + crypto layer, red-proofed** — `test/conformance-negatives.test.ts` → "N2 — high-S (S+L) malleation is rejected (RFC 8032 §5.1.7)".
- **N4 (thumbprint precedes signature verify).** **VERIFIED (2026-08-27), real verifier, red-proofed** — `test/conformance-negatives.test.ts` → "N4 — substituted key → INVALID_KEY_BINDING, checked BEFORE signature".

Status for N1, N2, N4: **discharged by real-verifier unit tests** — see "N1 / N2 / N4 — real-verifier tests, red-proofed" in the v0.4.x re-verification section for the reason codes and the break that turns each one red. (The tests predate this pass; 2026-08-27 is the date each was shown able to fail.)

---

## 5. Findings summary

| # | Finding | Where | Status |
|---|---|---|---|
| F1 | `entry_hash` convention divergence between authored fixture and code. | `src/vendor/recorder/chain.ts:48,89`, `src/vendor/recorder/hash.ts:72`, `src/vendor/recorder/cli/verify.ts:191` | **RESOLVED** — code's sig-stripped convention retained (deliberately protects against N2 malleability); fixture regenerated to match. See §4a. |
| F2 | `makeKid` produces proprietary `ed25519/<12-char>`, not RFC 7638 thumbprint. Consumers cannot cross-check `kid` against JWK thumbprint by construction. | `src/vendor/recorder/identity.ts:55` (`makeKid`) | **RESOLVED (2026-07-06)** — `kid` = bare RFC 7638 thumbprint; legacy scheme accepted read-only via `kidMatchesKey`. See `.claude/rules/10_decisions.md` D3. |
| F3 | No unsafe-integer rejection at the input-parse boundary. JS `Number` silently truncates `2^53+1` to `2^53`; JCS canonicalizes the truncated value with no protest. Reference lib has the same limitation. | `argsHashFromJsonString`, `resultHashFromJsonString`, any caller feeding raw JSON strings | **RESOLVED (2026-07-08, Phase 2b).** Strict pre-parse gate `strictJsonParse` (`src/vendor/recorder/strict-json.ts`) rejects integer tokens outside `[-(2^53-1), 2^53-1]` with `StrictJsonParseError("unsafe_number")` before any hash is produced; wired above `argsHashFromJsonString`/`resultHashFromJsonString` and the verifier's `parseChainJsonl`. Covered by `test/strict-json.test.ts`, corpus vector `SP1_unsafe_integer_REJECT`, and the strict-ingest check in `check-vectors.mjs`. See D7. |
| F4 | No duplicate-key detection at parse time. `JSON.parse` silently keeps last occurrence before JCS sees the collision. | Same call sites as F3 | **RESOLVED (2026-07-08, Phase 2b).** Same gate rejects duplicate member names at ANY depth with `StrictJsonParseError("duplicate_member")` pre-canonicalization. Covered by `test/strict-json.test.ts`, corpus vector `SP2_duplicate_member_REJECT`, and `check-vectors.mjs`. See D7. |

F3/F4 were pre-existing implementation gaps in Chirindo v0.2.0 surfaced by the fixture; both are now closed (Phase 2b, 2026-07-08) under full test coverage — the fix is additive (valid inputs hash to identical bytes; existing receipts, `/0` and `/1` genesis, and the frozen corpus math are unchanged — the strict layer only rejects the two non-recomputable classes). F2 is tracked separately and was resolved 2026-07-06 (see `.claude/rules/10_decisions.md` D3).

---

## 6. Verification commands

```
# From the repo root:
npm run build

# From conformance/verify-harness/:
npm install
node ref-self-test.mjs      # RFC 8785 Appendix B self-test
node check-vectors.mjs      # V1–V10 three-way check + strict_parse (SP1/SP2) reject check
node check-thumbprint.mjs   # RFC 7638 two-way check
node check-chain.mjs        # chain structure check (surfaces F1)
```

---

## 7. Promotion + hardening-sprint items (all resolved)

`conformance/vectors-v1.candidate.json` → `conformance/vectors-v1.json`. Frozen. The fixture generator (`conformance/verify-harness/build-fixture.mjs`) is deterministic — anyone can rebuild from source and confirm byte-equality against the frozen file.

The items this corpus surfaced have all since been resolved, each under test coverage (none ever affected the frozen corpus math). Recorded here as history, pointing to the deciding entry:

1. **F2 — `makeKid` → RFC 7638. RESOLVED (2026-07-06) — see `.claude/rules/10_decisions.md` D3.** Chirindo's `kid` is now the bare RFC 7638 thumbprint, so a consumer cross-checks `kid` against the JWK thumbprint by construction. The legacy `ed25519/<12-char>` scheme is accepted read-only via `kidMatchesKey`, so a chain spanning the migration still verifies — this is the migration plan, not a deferral.
2. **F3 / F4 — strict JSON parse layer. RESOLVED (2026-07-08, Phase 2b) — see D7.** Pre-canonicalization rejection with structured errors (`unsafe_number`, `duplicate_member`) lives in `src/vendor/recorder/strict-json.ts` and is wired at `argsHashFromJsonString`, `resultHashFromJsonString`, and the verifier's `parseChainJsonl`. Two executable reject vectors (`SP1`, `SP2`) were added to the frozen corpus via the `.candidate` → promotion cycle, and `check-vectors.mjs` drives them through the gate.
3. **N1 / N2 / N4 — real-verifier unit tests. RESOLVED — see `test/conformance-negatives.test.ts`.** The suite reconstructs each case with a real Ed25519 key and asserts the corpus's own declared expectation, so code and corpus cannot drift:
   - Signs each of the three receipt payloads with a real Ed25519 key, then confirms N1's tampered version returns `INVALID_SIGNATURE`.
   - Feeds a hand-crafted high-S signature at N2 and confirms the verifier rejects per RFC 8032 §5.1.7.
   - Runs the N4 flow (JWKS serves a different key under the same `kid`) and confirms `INVALID_KEY_BINDING` fires BEFORE any Ed25519 verify attempt.

Future changes to the corpus itself go through a new `.candidate` → promotion cycle — do not edit `vectors-v1.json` in place.

---

## v0.4.x re-verification — 2026-08-27

Re-run of the full harness at commit `ba181f2` (package version 0.4.0), plus a
red-proof pass over the tests that discharge F2/F3/F4. Nothing in this section
edits the frozen corpus (`conformance/vectors-v1.json` is untouched) and no
signing/verification logic was changed — the temporary breaks described below
were reverted and each source file confirmed byte-identical to HEAD afterwards.

### Document state on entry (recorded, not silently fixed)

This report was internally inconsistent before this section was appended, and
that is worth stating plainly rather than smoothing over: §5 (findings table)
and §7 (hardening items) already carried F2/F3/F4 and N1/N2/N4 as **RESOLVED**
with dates, while the Top-line verdict, §2a, §3, and §4c still described the
same items as **open / pending**. The stale text is the earlier prose; the
resolutions in §5/§7 are correct. This section supersedes the open/pending
language wherever the two disagree. The individual stale sentences are left in
place as history — see "Not closed by this pass" below.

### Harness results — all four entry points, exit 0

Run from `conformance/verify-harness/` after `npm run build` at the repo root
(Node v24.13.0, Windows):

| Entry point | Result | Exit |
|---|---|---|
| `ref-self-test.mjs` | SELF-TEST PASSED — `@truestamp/canonify` reproduces RFC 8785 Appendix B byte-for-byte (sha256 `2d5e01a318d0f0879ab568c4be289c8b1f64ef8921a53c6277d5e069978baacb`) | **0** |
| `check-vectors.mjs` | ALL PRODUCE VECTORS: three-way byte-and-hash agreement (V1–V7b, V10). ALL STRICT-INGEST VECTORS: gate failed closed with the expected reason (SP1 `unsafe_number`, SP2 `duplicate_member`) | **0** |
| `check-thumbprint.mjs` | THUMBPRINT VERIFIED — two-way agreement on canonical input and thumbprint value; `kid == thumbprint` | **0** |
| `check-chain.mjs` | CHAIN STRUCTURE VERIFIED under the sig-stripped `entry_hash` convention; all three `entry_hash` values reproduce three-way | **0** |

Every sha256 in §2, §3 and §4a reproduced unchanged at this commit.

### F2 — CLOSED

**Claim discharged:** `kid` equals the RFC 7638 thumbprint, so a consumer can
cross-check `kid` against the JWK by construction.

| | |
|---|---|
| Tests | `test/conformance-key-binding.test.ts` — "F2 — kid is the RFC 7638 thumbprint (external known answer)" (6 cases, **new in this pass**), and the pre-existing `test/kid-scheme.test.ts` — "kid = RFC 7638 thumbprint (spec G)" (5 cases) |
| Code | `src/vendor/recorder/identity.ts` — `makeKid` → `rfc7638Thumbprint`; `kidMatchesKey` accepts the legacy scheme read-only |

**Why a new test was needed.** `test/kid-scheme.test.ts` asserts
`identity.kid === rfc7638Thumbprint(publicKey)`. Because `makeKid` *calls*
`rfc7638Thumbprint`, that assertion is self-referential: it pins the two to each
other and cannot observe our thumbprint routine drifting away from RFC 7638.
The new file anchors both against the frozen corpus's independently authored
`key_binding` block (§3 — authored by reasoning about the RFC, not by running
Chirindo): the JWK is imported as a real `KeyObject`, and the JCS preimage,
the thumbprint, and `makeKid`'s output are each compared to the corpus literal.

**Red-proof (two breaks, both reverted).**

1. `makeKid` reverted to `legacyKid` (i.e. the F2 finding reintroduced) →
   **3 failures**: the new "makeKid emits that same thumbprint" case plus 2 in
   `kid-scheme.test.ts` (`expected 'ed25519/wogSqhk0kByo' to be
   'NvrZE4rGdm3rW7l4aFU_Y4r_KGtb8s-b6BAxEdC-vT0'`).
2. `rfc7638Thumbprint` given a non-required JWK member (`use: "sig"` added to
   the JCS input — a genuine drift from RFC 7638's required-members-only rule) →
   **3 failures, all in the new file**, while `test/kid-scheme.test.ts` stayed
   **5/5 green**.

Break 2 is the load-bearing observation: the pre-existing test could not have
caught a thumbprint that stopped being an RFC 7638 thumbprint. F2 is closed by
the external anchor, not by the self-consistency check.

### F3 — CLOSED

**Claim discharged:** integer tokens outside `[-(2^53-1), 2^53-1]` are rejected
at the JSON-string ingest boundary, before any hash is produced.

| | |
|---|---|
| Tests | `test/strict-json.test.ts` — "strictJsonParse — unsafe_number" (9 cases) and "wired call sites fail closed …" → "argsHashFromJsonString THROWS on an unsafe integer"; `test/conformance-strict-parse.test.ts` — "SP1_unsafe_integer_REJECT -> REJECT (unsafe_number)", driven straight from the frozen corpus |
| Code | `src/vendor/recorder/strict-json.ts` (`isUnsafeIntegerToken` / `validate`), wired at `hash.ts` `argsHashFromJsonString` / `resultHashFromJsonString` and `io.ts` `parseChainJsonl` |

**Red-proof (reverted).** `isUnsafeIntegerToken` forced to `return false` →
**7 failures**, spanning all three layers: the unit cases, the wired call site
(`argsHashFromJsonString`), and the corpus vector SP1.

### F4 — CLOSED

**Claim discharged:** a repeated object member name at any depth is rejected
pre-canonicalization.

| | |
|---|---|
| Tests | `test/strict-json.test.ts` — "strictJsonParse — duplicate_member" (5 cases) and "resultHashFromJsonString THROWS on a duplicate member"; `test/conformance-strict-parse.test.ts` — "SP2_duplicate_member_REJECT -> REJECT (duplicate_member)" |
| Code | Same gate — the `top.keys.has(value)` check in `validate()` |

**Red-proof (reverted).** The duplicate check short-circuited to `false` →
**5 failures**, again spanning unit cases, the wired call site
(`resultHashFromJsonString`), and the corpus vector SP2.

### N1 / N2 / N4 — real-verifier tests, red-proofed

All three run against the REAL verifier entry point (`runVerify`) with real
Ed25519 keys, not against fixtures. They already existed at this commit
(`test/conformance-negatives.test.ts`, specs K + L); what this pass adds is the
red-proof — each guard was removed in turn and the test observed to fail, so
none of them is a check that cannot fail. Each test also asserts the corpus's
own `negative[].expected` string, so the corpus and the code cannot drift apart
silently.

| Case | Test name | Verifier outcome asserted | Break applied | Observed failure |
|---|---|---|---|---|
| N1 | "N1 — tampered decision → INVALID_SIGNATURE" | `tampered` / `signature invalid` — `decision` is outside `request_descriptor`, so the tamper surfaces purely as a broken signature, not a `request_commitment` mismatch | record signature check in `cli/verify.ts` short-circuited | `expected 'valid' to be 'tampered'` — the tampered chain verifies clean |
| N2 | "N2 — high-S (S+L) malleation is rejected (RFC 8032 §5.1.7)" | crypto layer: original sig verifies, `S+L` form does NOT; chain layer: `tampered` / `signature invalid` | `verifyEd25519` made non-strict — S reduced mod L before verifying, i.e. a backend that NORMALISES instead of rejecting | `expected true to be false` — the malleated signature is accepted |
| N4 | "N4 — substituted key → INVALID_KEY_BINDING, checked BEFORE signature" | `invalid` / `key_binding_mismatch` — the reason code is what proves ordering; a verify-then-bind implementation reports `signature invalid` instead | the `key_thumbprint` binding gate in `cli/verify.ts` removed | `expected 'tampered' to be 'invalid'` — the substituted key is mis-reported as a signature failure |

N4's red-proof is the sharpest of the three: removing the gate does not make the
chain verify, it makes it fail for the WRONG reason. The test is pinned to the
reason code precisely so that ordering — not merely refusal — is what gets
checked. All three breaks were reverted; `cli/verify.ts` and `sign.ts` were
confirmed byte-identical to HEAD afterwards.

### Not closed by this pass — stated plainly

1. **Exponent-form overflow is still uncovered.** `strictJsonParse` rejects
   integer-form tokens only. A token like `1e400` parses to `Infinity`, which
   has no JSON representation — an adjacent recomputability hole with no test
   and no corpus vector. This is the standing gap recorded under D7 and is
   NOT closed here.
2. **Harness prose is stale in two places** (flagged, deliberately not edited —
   outside this task's scope, and the harness is dev-only and unshipped):
   `check-thumbprint.mjs` still prints a `FINDING` saying `makeKid()` uses the
   proprietary scheme, and `check-chain.mjs` still prints "pending real-verifier
   unit tests (later sprint)" for N1/N2. Both statements are false at this
   commit. They are console prose, not assertions — neither affects any exit
   code — but a reader of harness output would be misled.
3. **Corpus signature authenticity remains untested by the corpus itself**
   (§4c) — unchanged and by design; the negatives are reconstructed with real
   keys in the unit suite instead (see the N1/N2/N4 section below).
4. **Registry/prose drift check** — the x402 scheme registry exists in both
   prose and code with no automated drift check between them (D9 standing gap).
   Untouched by this pass.


## B-525 proxy receipts — 2026-11-29

`vectors-v1.json` gains one top-level member, `b525_proxy_receipts`, through
the candidate->promote cycle (`build-fixture.mjs vectors-v1.candidate.json`,
check, copy over the frozen file). Two receipts in one chain (session
`b525-vector`): seq 0 a JSON-RPC error answer (outcome `errored`,
`error_hash`), seq 1 a paid call whose answer reported settlement success
(`payment_hash`, `x402_status` `settle_reported_success`, `result_hash`).

- **Signatures are AUTHENTIC**, unlike `receipt_chain` (§4): Ed25519 by the key
  derived from the public test seed of 32 bytes of 0x07, whose public JWK the
  section names. That key must never sign a real chain.
- **Every other top-level member is unchanged**: `jcs_canonicalization`,
  `key_binding`, `receipt_chain`, `negative` and `strict_parse` are deep-equal
  and byte-equal in serialized form to the a885f850 file, and the promoted file
  without the new member serializes to the a885f850 bytes exactly.
- **Bare `node build-fixture.mjs` reproduces the promoted file byte for byte**
  (agent pinned to version 0.0.0; RFC 8032 signatures are deterministic).
- **`check-vectors.mjs`** now takes an optional input path (default
  `vectors-v1.json`) and checks the section: for each record, JCS of the record
  without `sig` by `@truestamp/canonify` 2.1.0 and by chirindo's `jcs` both
  equal the frozen text, `entry_hash` recomputes, `prev_hash` links (seq 0 to
  `genesisPrevHash("b525-vector")`), `request_commitment` recomputes with
  canonify, and the signature verifies with `node:crypto` against the
  section's JWK over the recomputed canonical bytes. Exit 0 on the candidate
  and on the promoted file, with a PASS line for each record. Red case: the
  same file with records[1].event.x402_status changed exits 2 with three FAIL
  lines (both JCS checks and the signature).
- `check-chain.mjs`, `check-thumbprint.mjs` and `ref-self-test.mjs` exit 0.
- `export-b525-chain.mjs <outdir>` writes the section as `chain.jsonl` plus an
  `identity.json`; `chirindo verify` reports it VALID with delivery "none"
  (proxy receipts carry no `x402_payment_ref`).

What this pass does NOT cover: the receipts are synthetic (no live x402 MCP
capture), stdio only, and buyer-side single-party; nothing here checks a
seller's signature or an on-chain transaction.
