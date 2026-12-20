# Which keys had the agent's platform published when the gate decided?

A purchase check that takes a WIMSE Workload Authorization Grant
(draft-carleton-workload-authz-grant-02) verifies the grant under keys the
provider configured for the agent's platform, and the issuer pack carries
those keys as `grants/issuers.json`. Months later, in a dispute, that file is
the provider's own statement: nothing in it shows that the platform had
published the key that signed the grant at the time of the decision, or that
the provider did not add the key afterwards.

This example closes that gap with the key-set history already used for
KYAPay token issuers (`examples/kyapay-key-history/`). An observer records the
platform's key set on a schedule and sends the head of its record chain to a
witness. The provider's pack then carries, for each decision that cites a
grant, a proof of the platform's set at the decision time, and
`issuer-pack-check` says whether the key the grant verified under was in it.

Everything in the demo is made up and made on each run. No key, grant or
proof is committed in this folder.

## Run it

```
npm run build
node examples/wag-grant-key-history/demo.mjs [--out <dir>]
```

It serves a made-up platform's key set (keys A and B) on 127.0.0.1, records it
at 06:00 on 5 November, rotates A out the next morning and records it again,
and sends each head to a reference witness running in the same process (no
network). A provider decides three purchases at about 12:00 on 5 November on a
grant signed by key A. Its grant issuers file gives the platform's `jwks_url`
as that local URL, which is what ties the recorded history to the platform.
It then builds four packs and checks each. The packs and
the checker output go to `--out` (default: a new temporary folder):

| Pack | Built with | Checked | Verdict |
| --- | --- | --- | --- |
| `pack-before.zip` | no key history | witness asked, observer pinned | issuer-pack/2, `VERDICT OK`; each decision `NOTE ... NO HISTORY` |
| `pack-after.zip` | `grantKeyProofsDir` | witness asked, observer pinned | issuer-pack/3, `VERDICT OK`; each decision `OK ... IN HISTORY` |
| `pack-offline.zip` | `grantKeyProofsDir` | witness not asked | issuer-pack/3, `VERDICT NOT-VERIFIED` (receipt-completeness) |
| `pack-tampered.zip` | proofs whose stored key set was edited | witness asked, observer pinned | issuer-pack/3, `VERDICT FAIL`; each decision `PROOF FAILS` |

The shape of one `IN HISTORY` line (keys, hashes and ports differ each run):

```
OK "chains/<session>.jsonl" seq 0: grant key <thumbprint of A> (issuer https://agents.platform.example)
  IN HISTORY: in the set served at http://127.0.0.1:<port>/.well-known/jwks.json, the jwks_url
  grants/issuers.json gives for the issuer (tied to the issuer by: the provider's statement in
  grants/issuers.json) at the observation of 2026-11-05T06:00:00.000Z,
  the last at or before the decision time 2026-11-05T12:00:00.000Z; the next observation,
  2026-11-06T06:00:00.000Z, shows it NOT IN the set ("grants/key-history/<entry hash>.json";
  observer key <observer thumbprint>, pinned; the witness was asked for every receipt)
```

## For an operator

### 1. Record the platform's key set

A platform that publishes its keys at a URL is recorded exactly as a KYAPay
issuer is, with `scripts/key-history-job.mjs --url <jwks-url>` on a schedule
(see `examples/kyapay-key-history/README.md`, "Running it on a schedule").
Give that platform's entry in the grant issuers file the same URL as
`jwks_url`, character for character:

```json
[{ "iss": "https://agents.platform.example", "jwks": { "keys": ["..."] },
   "jwks_url": "https://agents.platform.example/.well-known/jwks.json" }]
```

`jwks_url` is `https`, with no credentials, query or fragment (`http` only
for host `127.0.0.1` or `localhost`). It is the only thing that ties a
history of a URL to the platform: the builder carries a history of a URL only
when it is that issuer's `jwks_url`, compared as an exact string (the
recorder stores the URL as given, with no normalisation), and the checker
says what the tie rests on.

A platform whose keys the provider holds as configuration (draft -02, Section
6.1: the key is "configured or retrieved for the matched registration's
issuer identifier") has no URL to fetch. The job records the provider's
registered set from the same grant issuers file the purchase check and
`issuer-pack --grant-issuers` read:

```sh
node scripts/key-history-job.mjs --phase observe --dir history \
  --grant-issuers grant-issuers.json --witness-key <key_2026_v1 from GET /v5/keys>
# commit and push history/, then the witness phase as for any history
```

Each `{ iss, jwks }` is recorded under `urn:chirindo:registered-jwks:<iss>`
(library: `registeredKeySet({ iss, jwks })`). A proof of such a set shows what
the provider had configured, witnessed at the time; it does not show what the
platform published, and the checker says "the provider's registered set" for
it, never "served at".

### 2. Make the proofs for a pack

Whoever holds the observer key makes one proof per decision citing a grant:
the grant's verifying key thumbprint at the decision's gate time (the
receipt's `ts`).

```js
const proof = history.proveKey({ url, thumbprint, at: receipt.ts });
writeFileSync(join(proofsDir, `${name}.json`), JSON.stringify(proof, null, 2));
```

### 3. Build and check the pack

```sh
chirindo issuer-pack ... --grant-issuers grant-issuers.json --grant-key-proofs <proofsDir>
chirindo issuer-pack-check pack.zip \
  --expect-key-history-observer <observer thumbprint> \
  --key-history-witness-key <hex|jwk-file> --key-history-witness-name <name> \
  --key-history-witness <witness base URL>
```

The builder carries, for each decision, the proof in `<proofsDir>` whose
`thumbprint` is the key the grant verified under and whose `at` is the
decision's gate time; it carries a proof of a URL only when that URL is the
issuer's `jwks_url`, prefers it to one of a registered set, and never
carries another issuer's registered set. It does not verify the
proofs. A pack that carries any is `issuer-pack/3`.

The checker's answer for each decision citing a grant:

| Answer | State | When |
| --- | --- | --- |
| IN HISTORY | PASS | the history verifies online with the observer pinned, and the key was in the set at the last observation at or before the decision; for a URL, the line names the tie: "same origin as the issuer identifier" when the `jwks_url`'s scheme, host and port are the issuer's, otherwise "the provider's statement in grants/issuers.json" |
| IN HISTORY | NOT-VERIFIED | the same, but the observer is not pinned or the witness was not asked (named in the line) |
| NOT IN HISTORY | FAIL | the key was not in that set, nor in the next one shown |
| NOT IN HISTORY | NOT-VERIFIED | not in that set, but in the next observation's set: it may have been added in between |
| NO HISTORY | NOTE | the pack carries no history for the decision (FAIL with `--require-grant-key-history`) |
| PROOF FAILS | FAIL | the history does not verify, or is about another key, another time, or another issuer's registered set, or is of a URL other than the issuer's `jwks_url` in `grants/issuers.json` |
| NOT CHECKED | NOT-VERIFIED | no witness key: the pack carries none and none was given; or a history of a URL whose issuer has no `jwks_url` in `grants/issuers.json`, so it cannot be tied to the issuer |

Without `--key-history-witness-key` the checker uses the pack's own witness key
(`witness/witness-key.json`), offline, so a history never reads PASS that way.

## What this does not show

- **That the platform controlled the key.** As for any key history: it shows
  what the URL served when observed (or what the provider had registered).
- **That the URL is the platform's.** Draft -02 names no discovery document
  for the issuer's keys. The checker ties a history of a URL to the platform
  only through the `jwks_url` in `grants/issuers.json`, and prints what that
  tie rests on: the issuer's own origin when the URL shares it, otherwise
  only the provider's statement (as in this demo, whose keys are served on
  127.0.0.1).
- **Anything between two observations.** A key added and removed between two
  snapshots is never seen; a key added after the last observation before the
  decision reads NOT IN HISTORY, NOT-VERIFIED when the next observation shows
  it.
- **Revocation.** Draft -02 defines none. A key in the set at the decision is
  evidence about the set, not a verdict that the grant was still honoured.
- **That the observer is independent of the provider.** Pin the observer key
  you expect; who runs the observer is outside the proof.
