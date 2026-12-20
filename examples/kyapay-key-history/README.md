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

## Changing the observer key

Every entry in the history is signed by the observer key, and a verifier pins
that key. If the key has to change (a planned rotation) or is lost, a history
that simply restarted under a new key would show a break with nothing signed
across it. So the history carries a signed hand-over instead.

It works with three keys at any time: the current key, which the scheduled job
uses; the next key, which is kept offline and never goes near the job; and,
once a hand-over happens, a following key that becomes the new offline key.

- The current key signs a commitment to the next key: a `key-commitment`
  record holding the next key's RFC 7638 thumbprint (a SHA-256 digest of its
  public key). The last commitment it signed is the one in force, and each
  new day's link record repeats it.
- Planned hand-over: the current key signs a `key-handover` record naming the
  next key, as its last record. The next key's first session opens with the
  usual link record, naming that last entry, then commits to the following
  key.
- Recovery: the current key is lost and signs nothing more. The committed next
  key takes over on the strength of the commitment alone: its first session
  links to the old key's last entry and commits to the following key.

The commands are in `scripts/key-history-keys.mjs`. Each one that writes to
the history sends nothing to the witness. As with an observation, commit and
push the history, then run the job's witness phase.

### (a) Make the next key and commit to it

On the machine that will keep the next key offline:

```sh
node scripts/key-history-keys.mjs new-key --out /offline/next-key
```

It prints the new key's `kid`. Keep both files in that directory offline and
back them up somewhere separate. Only the `kid` leaves the machine. Then, where
the current key is (the scheduled job's environment), with the history checked
out:

```sh
node scripts/key-history-keys.mjs commit --dir history \
  --next-kid <next kid> --witness-key <key_2026_v1 from GET /v5/keys>
```

Commit and push `history/`, then run the witness phase. The commitment counts
for a recovery only once a witness receipt covers it. To replace the offline
key later, make a new one and commit to it the same way: the newer commitment
replaces the older one. Where the current key and the next key may be on one
machine, `commit --dir history --next-dir <dir>` makes the key pair in `<dir>`
and commits to it in one step.

### (b) A planned hand-over

1. Where the current key is, sign the hand-over to the committed key, then
   push and run the witness phase with the current key:

   ```sh
   node scripts/key-history-keys.mjs handover --dir history \
     --next-kid <next kid> --witness-key <key_2026_v1>
   ```

   From here the current key writes nothing more, so the job's observe phase
   fails until step 3. Pause the schedule if you do not want those failures.
2. On the machine that holds the next key, with the pushed history checked
   out, make the following key and take over:

   ```sh
   node scripts/key-history-keys.mjs new-key --out /offline/following-key
   node scripts/key-history-keys.mjs takeover --dir history \
     --key-dir /offline/next-key --following-kid <following kid> \
     --witness-key <key_2026_v1>
   ```

   It refuses unless a witness receipt in the history covers the hand-over.
   It writes the new key's first session, adds `observer-keys.jsonl` (every
   key the history has used), and replaces `history/identity.json` with the
   new key's public identity. Commit and push `history/`.
3. Replace the job's observer private key (its secret) with
   `/offline/next-key/private-key.pem`, run the witness phase, and resume the
   schedule. The job itself is unchanged. The next key is now the current key,
   and the following key is the new offline key.

### (c) A recovery, when the current key is lost

1. Stop the schedule. Be sure the key is lost, not just out of reach: a
   recovery is for a key nobody can use any more.
2. On the machine that holds the next key, with the history checked out:

   ```sh
   node scripts/key-history-keys.mjs new-key --out /offline/following-key
   node scripts/key-history-keys.mjs takeover --dir history --recovery \
     --key-dir /offline/next-key --following-kid <following kid> \
     --witness-key <key_2026_v1>
   ```

   It refuses unless the commitment in force at the old key's last entry
   names this key and a witness receipt in the history covers that
   commitment. Without `--recovery` it refuses too, so a planned hand-over
   that was not finished is never taken for a recovery by mistake.
3. Commit and push `history/`, replace the job's secret as in (b) step 3, run
   the witness phase, and resume the schedule.

### What a verifier sees

A proof whose range spans a change of key is `key-history-proof/2`. It carries
each key that took over, and `chirindo key-history-check` adds a `handover`
line saying which kind it was:

- planned: PASS when the old key's last record, signed by the old key, names
  the new key, and the new key's first session links to it;
- recovery: PASS when the commitment in force at the old key's last entry
  names the new key, and a pinned witness received a head covering that
  commitment before any head of the new key's session.

It reads FAIL for a take-over by a key no commitment names, a hand-over record
not signed by the old key, and a commitment no pinned witness received before
the take-over. Each of those means the proof shows no authority for the new
key, which is a failed check, not one that could not run. Offline, the proof
reads NOT-VERIFIED as any other proof does, because the witness was not asked.
Pin the key the proof starts under with `--expect-thumbprint`. Trust reaches
the later keys only through the `handover` check. A proof that spans no
change of key is `key-history-proof/1` and is checked exactly as before.

### What the hand-over does not protect against

- **Losing the next key too.** If the offline next key is lost as well as the
  current key, no key can take over. The history ends there, and a new one
  starts with a break that verifiers will see. Keep the offline key backed up
  apart from the job.
- **Theft of the next key.** A recovery needs nothing but the committed key,
  so whoever steals it can take over the history. If you suspect it, commit
  to a fresh next key at once, while the current key is still yours.
- **Theft of the current key.** The thief can sign observations, and can sign
  a new commitment or a hand-over to a key of its own. The commitment protects
  against the current key being lost, not stolen. Hand over to a fresh key as
  soon as you suspect theft. Your proofs then show your hand-over, but the
  thief's records can exist beside them, and a verifier given one proof sees
  only one of the two.
- **A planned hand-over to another key.** The tool refuses to hand over to a
  key other than the committed one, but the verifier accepts any hand-over
  the old key signed. It rests on the old key's signature alone.
- **Records that never reached the repository.** The new key links to the old
  key's last entry in the history. Records the old key wrote that were never
  pushed are lost with it.
- **Older verifiers.** A verifier from before this change reads a proof that
  spans a hand-over as FAIL.

### Checking the kept backup key

A backup key nobody has opened since the pledge may be corrupted or mixed up
with another, and that would only show when a take-over fails. Check it from
time to time, offline, with nothing written and nothing sent:

```
node scripts/key-history-keys.mjs check-key --key-dir <backup-key-dir> --dir <history-dir>
```

It prints the kid the kept private key yields, the kid in its identity.json
and the kid the current key last pledged to, and exits 0 only when all three
are the same. For a copy kept in a password manager, write it to a temporary
file and pass `--key-file <file>` instead of `--key-dir`, then delete the file.
`--pledged-kid <kid>` replaces `--dir` when the history is not at hand. It
never prints the key.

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
