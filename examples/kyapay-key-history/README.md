# Which keys did the issuer publish, and when?

A payment token kept for a dispute is checked months later against the
issuer's signing key. By then the issuer may have rotated that key out of its
published key set (its JWKS), and nothing outside the issuer shows which keys
it published at the time the token was signed.

This example keeps a witnessed history of one issuer's key set. An observer
fetches the JWKS on a schedule, records the set when it changes (and once a
day when it does not), and sends the head of its record chain to an outside
witness, which signs a receipt saying when it saw it. Later, anyone can be
handed a small proof that key K was, or was not, in the set the URL served at
a given time, and check it with the open verifier in this repository.

The issuer in this demo is made up. Its keys are generated on each run and
served from a local address that is gone when the demo ends. No real issuer
has reviewed or endorsed this.

## Why the specs leave a gap

draft-skyfire-oauth-using-kyapay-tokens-03, Section 8.10 ("Key Management"),
read on 20 December 2026:

> If an issuer or platform rotates a signing key, tokens signed with the old
> key may fail validation prematurely. Issuers SHOULD retain superseded
> verification keys in their JWK Set for at least the maximum token lifetime
> after rotation.

On the IETF OAuth list on 15 November 2026, "KYAPay: verifying a retained
token later" (Francesco Marinoni Moretto,
https://mailarchive.ietf.org/arch/msg/oauth/Rkn-L9TK6x2wtWhLhcA3H9CHr9Y/)
points out that this "does not ensure that the key is still published when a
chargeback arrives months later." There was no reply on the list as of
20 December 2026.

Verifiable Intent v0.1-draft, spec/security-model.md
(github.com/agent-intent/verifiable-intent), read on 20 December 2026:

> The JWKS endpoint is the root of trust for all L1 verification.

> Issuers SHOULD monitor their JWKS endpoints for unauthorized key additions.

Section 3.2 says "removing the key from JWKS is the VI-layer revocation
mechanism", and Section 6.1 says "VI v0.1 does not define a credential-layer
revocation protocol." Section 3.2 also says issuers "MUST maintain retired
signing keys in their JWKS endpoint for at least the maximum L1 `exp`
duration after rotation."

So in both specs the published key set is what a verifier trusts, the issuer
is the only party that keeps its history, and nothing defines how long after
a token's lifetime a key stays visible.

## What the demo does

```
node examples/kyapay-key-history/demo.mjs     # after npm run build
```

1. Pins the witness key `key_2026_v1` from `GET /v5/keys` on
   https://api.headlessoracle.com and https://headlessoracle.com (they must
   agree).
2. Serves the made-up issuer's JWKS with keys A and B on 127.0.0.1.
3. Snapshots it: the observer writes a `keyset` record (A and B added).
4. The issuer rotates: A out, C in. A second snapshot writes a `keyset`
   record (C added, A removed).
5. Sends one checkpoint to the live witness (the run's budget is one).
6. Writes two proofs about key A and checks each with
   `chirindo key-history-check`.

Outputs, all written by the script:

| File | What it is |
| --- | --- |
| `setup-output.txt` | the pinned witness key, the observer's key thumbprint, both observations |
| `jwks-before.json`, `jwks-after.json` | the public key sets as stored (public members only) |
| `proof-before.json` | key A at a time between the two observations |
| `proof-after.json` | key A at a time after the rotation |
| `check-before.txt` | `VERDICT OK`: A IN SET at the first observation, NOT IN SET at the next |
| `check-after.txt` | `VERDICT OK`: A NOT IN SET at the last observation, no later one shown |
| `check-offline.txt` | the same proof with `--offline`: `VERDICT NOT-VERIFIED` (the witness was not asked) |
| `check-tampered.txt` | the rotation record edited to say A was never removed: `VERDICT FAIL` |

## What a proof carries

A proof (`key-history-proof/1`) for a URL, a key thumbprint and a time `at`
holds:

- the last observation of the URL at or before `at`, and the next one after
  it when there is one, each with its salt and its full public key set;
- the observer's signed chain entries from the first of these to a head the
  witness signed, across days when needed, with the link record that opens
  each later day;
- the witness receipts for that range.

The verifier recomputes each observation's commitment and key-set hash, checks
that no other observation of that URL sits between the two (each observation
carries a tag of its URL, so one left out is found), that each day links to
the one before, that every entry is signed by the observer key you pin with
`--expect-thumbprint`, and that the witness receipts match the chain. Online,
it also asks the witness for every receipt it holds for those sessions, so a
rewritten history shows up as a fork. It prints `BEFORE` and `AFTER` lines
with IN SET or NOT IN SET, and a `SCOPE` line saying what it does not prove.
`VERDICT OK` (exit 0) needs every check to pass, online.

## Using it

```js
import { openKeyHistory, snapshotKeySet } from "@headlessoracle/chirindo/issuer-records";

const history = openKeyHistory({
  dir: "/var/lib/key-history",
  witnesses: [{
    baseUrl: "https://api.headlessoracle.com",
    name: "headlessoracle.com",
    pinnedKey: "<key_2026_v1 from GET /v5/keys>",
    accountKeyFile: "/etc/key-history/account-key",
  }],
  requireIdentity: true,
});
history.observe(await snapshotKeySet({ jwksUrl: "https://issuer.example/.well-known/jwks.json" }));
await history.close();

// later
const proof = history.proveKey({ url, thumbprint, at: "2027-03-01T00:00:00Z" });
```

`snapshotKeySet` keeps only `kty, crv, x, y, n, e, kid, alg, use` from each
key, sorts the keys by RFC 7638 thumbprint, and hashes the JCS bytes of the
sorted list. It refuses the whole set if any key carries a private member
(`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, or an `oct` key's `k`), naming the
member and never its value, and it fails on any status but 200 and on invalid
JSON. It does not retry; a scheduled job decides that.

The record types `keyset` and `keyset-unchanged` are this project's addition.
They are not part of any draft.

## Running it on a schedule

`scripts/key-history-job.mjs` is one run of a scheduled job. When the job
keeps its history in a git repository, it runs in two phases with a push
between them:

```sh
# 1. Fetch and record. Sends nothing to the witness and needs no account key.
node scripts/key-history-job.mjs --phase observe --dir history \
  --url https://issuer.example/.well-known/jwks.json \
  --witness-key <key_2026_v1 from GET /v5/keys>
# 2. Commit and push history/. If this push fails, stop: nothing was signed.
# 3. Send every head that has no receipt yet, including heads left by
#    earlier runs. Refuses unless history/ is committed and pushed.
node scripts/key-history-job.mjs --phase witness --dir history \
  --witness-key <key_2026_v1 from GET /v5/keys> \
  --account-key-file /etc/key-history/account-key
# 4. Commit and push history/ again (the new receipts).
```

Why the push comes first. The witness keeps every head it signs. If the
records reached the witness but never reached the repository, the next run
would start from the last pushed state and write different records at the
same places in the chain. The witness would then hold a receipt for a chain
that no longer exists, and every later online check of that day's records
would read as a fork. With the push first, a failed push loses only records
nobody signed, and the next run records them again. If the second push
fails, the records are already in the repository, so the next witness phase
sends the same heads again and the witness returns the receipts it already
stored (WITNESS_SPEC v0.5, section 2, response 200). Nothing is lost and
nothing forks.

Both phases first check the history on disk: every chain verifies under the
observer key, every stored record matches its chain entry, every stored
receipt matches the chain at its count, and each day links to the one before.
A phase that finds a problem sends nothing, writes nothing, and exits 2.

Without `--phase`, the script observes and sends checkpoints in one process,
as before. That is fine for a history that is not pushed anywhere, and wrong
for one that is.

## What this does not show

- **That the issuer controlled the key.** A proof shows what the URL served
  when it was observed. If the URL or its DNS was taken over, the history
  faithfully records the attacker's key.
- **Anything between two observations.** A key added and removed between two
  snapshots is never seen. With a daily schedule, that is up to a day.
- **That a token is valid.** Under Verifiable Intent, removing a key from the
  JWKS is how a key is revoked. "Key A was published at the time the token
  was signed" is evidence about the key set, not a verdict that the token
  should still be honoured.
- **The exact time of an observation.** `fetchedAt` is the observer's own
  clock. The witness's `received_at` bounds it from above, so an observation
  shown at T existed no later than the receipt's time; an observer could
  still have fetched earlier and recorded later.
- **That the observer is independent of the issuer.** The proof is signed by
  the observer's key. Who runs the observer, and whether you trust them to
  have fetched honestly, is outside the proof. Pin the observer key you
  expect.
- **Gaps in the witness.** WITNESS_SPEC v0.5, section 6: nothing here lets a
  verifier detect the witness omitting receipts from a query, signing a false
  `received_at`, losing stored rows, or the theft of its signing key.
- **A live issuer.** The demo issuer is made up and served from 127.0.0.1. The
  proof URLs point at an address that no longer exists.
