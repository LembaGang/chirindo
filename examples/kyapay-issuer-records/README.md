# KYAPay issuer records, made tamper-evident

Every record that a KYAPay token issuer keeps under Section 5 of
draft-skyfire-oauth-kyapay-token-04 becomes tamper-evident to a bank,
merchant or court, with no record leaving the issuer.

The issuer's adapter writes a salted fingerprint (a commitment) of each record
into a signed hash chain on the issuer's own machine. It also sends the chain's
latest head to an outside witness, which signs a receipt saying when it saw that
head. In a dispute about one token, the issuer hands over a proof for that
token: its records, their place in the chain, and the witness receipts. Anyone
can check the proof with the open verifier in this repository.

Skyfire has not reviewed or endorsed this. The demo plays the issuer with
made-up keys. This is not issuer-pack (`chirindo issuer-pack`), which answers
a card issuer's written request about one customer's purchases.

## What Section 5 asks for

Draft -04, Section 5 ("Issuer Records"), read on 20 December 2026: an issuer
"MUST keep" Verification Records, Authorization Records and Issuance Records.
An Issuance Record holds, "For each token issued: its iss, jti, iat and exp;
its sub, aud and tsi; the hid.id, apd.id and aid.id it carries; and the
verification and authorization records it relied on." The records "support
audit, dispute resolution, and the issuer's response to reports about a
token", "The records contain personal data. An issuer MUST protect them
against unauthorized access", and the draft "does not define an interface for
querying them". It does not ask for signatures, tamper evidence or any outside
check. This adds one, without changing what Section 5 asks the issuer to keep.

## Switching it on

```js
import { openIssuerRecords } from "@headlessoracle/chirindo/issuer-records";

const records = openIssuerRecords({
  dir: "/var/lib/kyapay-issuer-records",
  issuer: "https://example.net/pay_token_issuer",
  witnesses: [{
    baseUrl: "https://api.headlessoracle.com",
    name: "headlessoracle.com",
    pinnedKey: "03dc27993a2c90856cdeb45e228ac065f18f69f0933c917b2336c1e75712f178",
  }],
});

// Wherever you already write a Section 5 record, also:
records.append({ type: "issuance", iss, jti, iat, exp, sub, aud, tsi, hid_id, apd_id, aid_id, relied_on });
```

That is 12 lines (cost-output.txt counts them from `snippet.mjs`, which the
demo checks this page carries word for word). `type` is `verification`,
`authorization`, `issuance` or `charge`. `charge` is our addition, not part of
Section 5, so a dispute about what was charged can be answered from the same
chain. `append` returns a `commitment` for each record; an issuance record
lists the commitments of the verification and authorization records it relied
on in `relied_on`. `hid_id`, `apd_id` and `aid_id` are `null` when the token
carries none. The pinned key is the witness key `key_2026_v1`, read from
`GET /v5/keys` on both https://api.headlessoracle.com and
https://headlessoracle.com, which returned the same key on 20 December 2026.

How it works, in brief:

- **Nothing leaves the issuer but checkpoints.** Each chain entry carries only
  sha256 over `{salt, record}` with a fresh 32-byte random salt, the record
  type, the issuer and a salted per-token tag. The jti is not in the chain in
  plain text, because a proof shows other tokens' entries. Records, salts and
  receipts stay in the issuer's store under `dir`. The reference version keeps
  them in local files; a production issuer keeps the same rows in its own
  database. `append` writes to local disk and never waits for the network.
- **Checkpoints** go to every witness every 1,000 records or every 300
  seconds, whichever comes first, and only when the chain has grown. At 100
  million records a year that is at most 562 a day per witness, inside the
  smaller Evidence plan's 1,000 a day, and while the witness answers, a record
  waits at most about 5 minutes or 1,000 records for its next checkpoint
  (cost-output.txt). A witness failure never loses
  a record; the head is sent again next time. `status()` lists, per witness,
  the last witnessed count, any records not yet witnessed (count and time
  range) and recent failures.
- **A new session every UTC day.** Anyone who knows an issuer key and session
  id can read that session's checkpoint counts and times from the witness, and
  a proof hands both to its reader. One long-lived session would show every
  dispute reviewer the issuer's whole volume history; a daily session shows one
  day. The first record of each day is a link record naming the previous
  day's session and last head, so continuity can still be checked
  (`checkContinuity()`). The trade-off: a proof for a token whose records span
  several days carries at least one window per day, and a reviewer of a single
  proof cannot see that the days link up (the link records stay with the
  issuer).
- **One window per record.** A proof carries, for each record of the token,
  the stretch of chain from that record to the first head after it that the
  witnesses signed; stretches that overlap or touch are merged. At the
  defaults a window is at most about 1,000 entries (or 300 seconds of
  records), however busy the issuer is, so a proof stays small and shows only
  a little of the issuer's other activity. The cost is stated under "What
  this does not show".

## Questions an issuer will ask

**"Why not sign and chain it ourselves?"** Because you hold the key, you can
change a record and re-sign the whole chain, and your own checks will still
pass. In the demo the issuer changes a 10.00 USD charge to 1.00 USD and
re-signs: its own checks pass, but the online check reads FAIL with "fork at
count 11", because the witness still holds the head it saw before the rewrite
(rewrite-output.txt).

**"What does it cost to switch on?"** Twelve lines of code, and on this laptop
an append took 0.72 ms at the median and 1.28 ms at the 99th percentile over
1,000 appends, written to local disk only. Each checkpoint sends 491 bytes of
JSON to each witness. cost-output.txt has the projections for 10 and 100
million records a year.

**"What about our data?"** The witness receives only the checkpoint (`v`,
`type`, `session_id`, `count`, `last_entry_hash`, `ts`, `kid`, `sig`) and the
issuer's public key; witness-wire.jsonl is every byte the demo sent, and a
scan of it for every salt, jti and text field the demo's issuers hold found
nothing. A proof for one token carries that token's records and, for the other
records in the same stretch of the chain, only their type, time and salted
fingerprints: a scan of proof-example.json for the 50 unrelated records found
nothing (data-output.txt). A proof made now carries only the windows around
the token's own records (see "One window per record" above).

**"What if you disappear?"** If you stop using Headless Oracle, past proofs
keep checking in full, because reading receipts is public and free; Demo 1
reads them with no account. If Headless Oracle is unreachable, the records,
chain and receipts still check offline with the open verifier and the receipts
you kept; only the check that no contradicting receipt exists needs a witness
online, so the verdict is NOT-VERIFIED, never OK (exit-output.txt).

**"What if you are wrong or compromised?"** The adapter can send to several
witnesses and the verifier can require k of them (`require`, `--require`).
With two required, one witness alone cannot make a proof pass, and a rewrite
is caught if either witness still holds the old head. This demo uses one
witness; requiring two needs a second witness that serves the same spec, run
by someone else.

## How a dispute reviewer checks a proof

From a fresh clone, once this example is on the main branch, with Node 20 or
later:

```
git clone https://github.com/LembaGang/chirindo
cd chirindo
npm ci
npm run build
node dist/cli.js issuer-proof-check examples/kyapay-issuer-records/proof-example.json \
  --expect-thumbprint fD7jsjd4oNyev_Yi70Q4KHJKWDNvEaoyDR5x7OahwxY \
  --witness-key 03dc27993a2c90856cdeb45e228ac065f18f69f0933c917b2336c1e75712f178
```

Expected last line: `VERDICT OK`. The thumbprint pins the issuer's key: a
real reviewer takes it from the issuer, not from the proof. The witness key is
pinned from `GET /v5/keys` as above. Add `--offline` to check without the
network (the verdict is then NOT-VERIFIED). Offline checking relies on the
receipts the proof carries, so it is only as good as the copies of those
receipts; copies held by more than one party (the issuer, the merchant, the
reviewer) make it harder to hide one. `--json` prints the result as one JSON
object.

The checks, in order: `records` (each record recomputes to its commitment,
and no entry of this token is left out within the windows shown), `chain` (the entries link and are
signed by the issuer key), `issuer-key` (it is the pinned key), `coverage`
(enough witnesses signed a head at or after the token's last record),
`receipt-consistency` (every receipt in the proof matches the chain),
`receipt-completeness` (every receipt each witness holds for that day matches
the chain; one that does not is a fork), and `unwitnessed` (records after the
last covered head, stated as a fact). OK only if every check ran and passed.

## What this does not show

- The witness proves when it saw a chain head, not that any record is true.
  An issuer can write a false record on day one, and the proof will show that
  false record unchanged since day one.
- Headless Oracle runs the witness and also publishes this software. The
  witness is independent of the issuer, not of Headless Oracle, which is why
  more than one witness can be required.
- Nothing here detects a wrong witness. The witness spec says: "nothing here
  lets a verifier detect Headless Oracle omitting receipts from a query,
  signing a false received_at, losing stored rows, or the theft of its signing
  key; receipts are not kept in a public append-only log with consistency
  proofs."
- Records written before the adapter was switched on are not covered. Records
  written after the last witnessed head (about 5 minutes or 1,000 records at
  the defaults while the witness answers, longer while it does not) can still
  be cut off or rewritten without detection.
- A proof covers the days it carries. If an issuer leaves out a whole day that
  holds a record of the token, the reviewer cannot tell from the proof.
- Between two windows of a proof the reviewer cannot see the chain. The
  check that no entry of this token is left out holds within the windows
  shown only: an issuer could leave a whole record of the token out of a
  proof if no window covers it, and the reviewer could not tell from the
  proof. Its PASS line says "within the windows shown" for that reason. What
  would close this, as future work and not a promise: a Merkle inclusion
  proof against each witnessed head, or a per-token index committed at each
  head.
- A proof shows, for each window, how many records the issuer wrote in it and
  when. Its size grows with the token's own records, not with the stretch of
  the day they span. Measured on a full day's chain generated locally with a
  stub witness (not the live witness), for a token with 5 records spread
  across the day, each placed so its window runs a whole checkpoint period
  (the largest case): at 10 million records a year the proof is 0.43 MB, where
  build 2 estimated about 25 MB; at 100 million a year, 4.28 MB, where build 2
  estimated about 245 MB (compact JSON; windows-output.txt, which also
  measures build 2's shape on the same chains: 19.85 MB and 197.41 MB for
  records from 10% to 90% of the day). The committed proofs below were made
  by build 2, as one stretch per day; the verifier reads both versions.
- Demo 2 adds rows to the live witness on purpose: one honest head and one
  rewritten head. The rewriter adds one record before its fresh checkpoint, so
  that checkpoint lands on a count the witness has not seen; at a count it has
  seen, the witness marks the receipt as a fork and even the offline check
  reads FAIL.

Free alternatives exist, and each does something well:

- **An RFC 3161 timestamp authority** signs a timestamp over a hash you send,
  proving the data existed before that time. It would catch a later edit to a
  record whose stamped hash the reviewer holds. A request "does not identify
  the requester" (RFC 3161), so there is no list of everything an issuer
  stamped: an issuer that stamps two versions can show only one.
- **OpenTimestamps** anchors hashes in the Bitcoin blockchain through free
  calendar servers, proving that data "existed prior to some point in time"
  without trusting a single operator. Like a timestamp authority, it has no
  list of everything an issuer anchored, so it shows when a version existed,
  not that no other version did.
- **The public Sigstore Rekor log** is a transparency log that auditors can
  check stays append-only, and its entries can be looked up by public key. It
  catches what this witness cannot: the log operator dropping or changing
  entries. It is built for software supply-chain metadata, and its entries
  are public.

## Regenerating the outputs

`demo.mjs` talks to the live witness, so a rerun needs
https://api.headlessoracle.com to be reachable and adds rows to it (Demo 2 on
purpose). The two made-up issuers' keys and token salts come from fixed
public labels in `demo.mjs`, through the adapter's `demoDeterministic` and
`demoLabel` options, so every rerun prints the same thumbprints and token
salts. The committed outputs were written before that option existed, so the
first rerun changes those values once: the `.gitleaks.toml` entries for the
two demo issuers' thumbprints and token salts must then be updated once to
the new values, and stay valid on later reruns. Session ids and record salts
are new on every run.

`demoDeterministic` is for this demo only and must never be used anywhere
else: anyone who knows the label can recompute the issuer's signing key. The
adapter refuses `demoLabel` unless `demoDeterministic: true` is also set, and
draws a fresh random key and token salts by default.

## Files

- `demo.mjs` writes every file below; run it from the repository root after
  `npm run build` with `node examples/kyapay-issuer-records/demo.mjs`. It
  stops if the witness key cannot be pinned from both hosts, if the witness is
  unreachable, or if it refuses a checkpoint.
- `setup-output.txt`: what was written, the pinned key, and how many rows the
  run added to the live witness.
- `check-output.txt` (Demo 1), `rewrite-output.txt` (Demo 2),
  `cost-output.txt` (Demo 3), `data-output.txt` and `witness-wire.jsonl`
  (Demo 4), `exit-output.txt` (Demo 5).
- `proof-example.json`: the proof for the example token's jti.
  `proof-rewrite.json`: the rewritten issuer's proof from Demo 2. Both were
  made by build 2 (`kyapay-issuer-proof/1`, one stretch per day); `prove()`
  now writes `kyapay-issuer-proof/2` (one window per record), and the
  verifier checks both.
- `windows-output.txt`: proof sizes with one window per record, measured by
  `scripts/measure-issuer-proof-windows.ts` (`npx tsx
  scripts/measure-issuer-proof-windows.ts`) on chains generated locally with a
  stub witness, next to build 2's shape on the same chains.
- `snippet.mjs`: the integration code shown above.

The example token is Skyfire's documented Example PAY Token
(https://docs.skyfire.xyz/docs/example-pay-token, page updated 8 October 2026,
read 20 December 2026). The demo copies only the fields a Section 5 record
needs; the card values in its `sti` claim are not written anywhere. The page
names the service id `ssi`; draft -04 calls it `tsi`.
