# witness-log/1: an outside receipt for every entry of any log

Status: draft, 22 December 2026. Built on [WITNESS_SPEC v0.5](../WITNESS_SPEC_v0.5.md). For the
checkpoints of a plain log it adds one member to the request and one to the receipt (section 2.1);
every other checkpoint, and every existing chain and receipt, is as before.

It says three things, so that every tool that witnesses a plain log does it the same way:

1. how a log becomes one hash (sections 1 and 2), and how a witness makes sure that each hash
   extends the one before (section 2.1),
2. what the receipt for a single entry looks like (section 3),
3. how a witness ties its own receipts to Bitcoin (section 4).

## 1. Entries

A log is a sequence of bytes. An **entry** is the bytes between newlines (0x0A). One carriage
return (0x0D) directly before the newline is not part of the entry. Empty lines are not entries.
Bytes after the last newline are an unfinished entry and are not counted. Entries are numbered
from 1. A log kept in several files (rotation) is the entries of those files, oldest file first; the
end of a file that another one follows also ends its last entry. A checker may count an unfinished
last entry when a receipt covers exactly it, since copying can drop a final newline.

## 2. The hash

The RFC 6962 section 2.1 Merkle tree over the SHA-256 hashes of the entries, with SHA-256:

```
leaf(e)    = SHA-256(0x00 || SHA-256(e))
node(l, r) = SHA-256(0x01 || l || r)
```

A checkpoint of the first N entries is an ordinary `SignedCheckpoint` (WITNESS_SPEC section 1) with

- `count` = N, the number of entries,
- `last_entry_hash` = `"sha256:"` + lowercase hex of the tree's root over entries 1 to N,
- `session_id` = `"wl1-"` + a random UUID. The prefix marks this rule; the session id is inside
  both signatures, so a receipt can't be read under another rule.

The witness never sees the entries, so it can't know what the hash was made from. The **log ID** is
`<kid>/<session_id>`. It is given to whoever may need to check the log, on the first day.

### 2.1 One history

A witness signs a new checkpoint of a log only if it extends the last one it signed for that log ID.
This holds for every `session_id` that starts with `wl1-`, from the first release on, and for no other.

**The request.** The first checkpoint of a log is sent as always. Each later one carries a third member
beside `checkpoint` and `public_key_jwk`. It is not signed; it proves itself:

```
"consistency": {
  "from_count": 8,                    the count of the last checkpoint the witness signed for this log
  "path": ["sha256:<hex>", ...]       RFC 6962 section 2.1.2 consistency proof from there to `count`,
}                                     1 to 40 hashes, enough for 2^39 entries
```

**The check.** The witness verifies the path as RFC 9162 section 2.1.4.2 sets out, between the hash it
stored for `from_count` and the new `last_entry_hash`. Comparing with the last checkpoint and storing the
new one must be one step, so that two versions that arrive at once can't both be stored. A repeat of
any stored checkpoint is answered with its stored receipt, with or without `consistency`.

**The receipt** has one more signed member:

- `extends_count`: the count of the checkpoint this one was shown to extend, as a decimal string, or
  `"0"` for the first the witness signed for this log. It is always smaller than `count`.

**A refusal** is `409` with `{ "error", "message", "latest" }`, where `latest` is the last receipt the
witness signed for the log, or null when it holds none. Nothing is stored or counted against an allowance.

| `error` | |
|---|---|
| `consistency_proof_required` | there is an earlier checkpoint and no `consistency` was sent |
| `consistency_from_count_mismatch` | `from_count` isn't the last checkpoint's count |
| `consistency_proof_invalid` | the path doesn't lead from the last hash to the new one: another version of the log |
| `count_behind_latest` | the last checkpoint is for more entries: a rollback, or a copy that is behind |
| `other_log_at_count` | the last checkpoint is for as many entries and another hash |

A `consistency` that is malformed is `400 { "error": "bad_consistency" }`.

**The writer** verifies `latest` like any receipt and compares it with its own tree. If it fits, an answer
was lost: the writer keeps that receipt and sends a new proof from its count. If it doesn't, the writer
stops. Then two versions of the log are being written, or its key was used elsewhere.

**An older witness** refuses a third member with `400 bad_request` and gives receipts without
`extends_count`. A writer sends a proof only once the last receipt for the log has `extends_count`, or
after a `409`. With an older witness it goes on without one and says that this isn't covered.

**What it shows.** Whoever trusts the witness can take a receipt with `extends_count` alone, offline,
as part of one history: the witness signed no version of this log that leaves out, changes or
reorders entries that it had signed for in another such receipt. **What it doesn't show:** that the
witness kept to this. One that signs two versions can still show each to someone else. Comparing the
whole log with all receipts for its ID, the kept ones included, is the check for that. And a receipt
without `extends_count`, from before the witness had this rule, says nothing about it.

## 3. The receipt for one entry: `witness.action/1`

```
{
  "type": "witness.action/1",
  "log_id": "<kid>/<session_id>",
  "entry": 12,                      the entry's number, from 1
  "leaf_hash": "sha256:<hex>",      leaf(entry)
  "path": ["sha256:<hex>", ...],    RFC 6962 audit path for index entry-1 in a tree of size count
  "witness_receipt": { ... },       a witness.checkpoint/1 receipt with count >= entry
  "anchor": { ... }                 optional: section 4's witness.anchor-proof/1 for that receipt
}
```

The outer object is not signed; everything in it is checked against the signed `witness_receipt`.
A verifier must:

1. verify `witness_receipt` under the witness's pinned key, and require its `kid`, `session_id`
   and `type` to match `log_id` and `witness.checkpoint/1`, and its `fork` to be `"false"`: `"true"` is
   the witness saying that it already held a different record of the same entries. `extends_count`, when
   present, must be a decimal number below `count`;
2. require `session_id` to start with `wl1-` and `1 <= entry <= count`;
3. recompute the root from `leaf_hash`, `entry - 1`, `count` and `path` as RFC 6962 (RFC 9162
   section 2.1.3.2) sets out, and require it to equal `last_entry_hash`;
4. if it has the entry's bytes, require `leaf(bytes) = leaf_hash`. Without them, say so: the
   receipt then shows only that some entry with that hash was number `entry`.

It shows: the witness was shown, by `received_at`, a state of this log in which this exact entry was
number `entry`. With `extends_count` in the receipt it also shows that the witness checked this state
against the one before (section 2.1). It does not show that the entry is true, that the log is the only
one its owner keeps, or that the witness signed no other version: without `extends_count`, whoever holds
the log's key can have two signed at different counts. Checking the whole log against every receipt for
its ID rules that out for the receipts compared, because only one version can fit them all.

**Neighbours.** A path contains the leaf hashes of other entries. Someone who can guess a whole
neighbouring entry byte for byte can confirm the guess. Entries written by this package carry a
random `nonce`, which prevents that. Add one to entries you write yourself if they are guessable. The
same goes for a log of one entry: its root is made from that entry alone, and anyone with the log ID can read it.

## 4. Tying the witness's receipts to Bitcoin

At intervals the witness builds one RFC 6962 tree over the receipts it has issued since the last
batch and signs a statement about it. Leaf bytes are the JCS (RFC 8785) bytes of the full receipt,
`signature` included. All members are strings:

```
{
  "type": "witness.anchor/1",
  "witness": "headlessoracle.com",
  "batch": "7",                             numbered from 1 with no gaps
  "tree": "rfc6962-sha256",
  "receipts": "14",                         leaves in this batch, at least 1
  "root": "sha256:<hex>",
  "previous_batch_sha256": "sha256:<hex>",  SHA-256 of the previous statement's bytes; "" for batch 1
  "created_at": "<ISO 8601 UTC>",
  "public_key_id": "key_2026_v1",
  "signature": "<hex>"                      Ed25519 over the JCS bytes without signature, as for a receipt
}
```

The **statement bytes** are the JCS bytes of that object with `signature`. Their SHA-256 is what is
submitted to the OpenTimestamps calendars, so the stock `ots verify` works on the file.

Routes, public and without a key:

- `GET /v1/witness/anchor?kid=&session_id=&count=&last_entry_hash=` returns the proof for one receipt:
  `200 { "type": "witness.anchor-proof/1", "receipt": {...}, "leaf_index": 3, "path": ["sha256:<hex>", ...],
  "batch": {...}, "ots": { "status": "pending" | "complete" | "failed", "bitcoin_heights": [n], "proof_base64": "<.ots file>" | null } }`;
  `202 { "status": "not_anchored_yet", "retry_after_seconds": n }` when the receipt has no batch yet;
  `404 { "error": "no_receipt" }` when the witness holds no such receipt.
- `GET /v1/witness/anchors?after=<batch>` lists statements in order, at most 100, as
  `{ "anchors": [{ "batch": {...}, "sha256": "sha256:<hex>", "ots_status": "...", "bitcoin_heights": [n] }], "next_after"?: n }`.
- `GET /v1/witness/anchors/<batch>.json` returns the statement bytes, exactly.
- `GET /v1/witness/anchors/<batch>.ots` returns the OpenTimestamps proof for them.
- `GET /v1/witness/anchors/<batch>/leaves` returns `{ "batch": n, "leaves": ["sha256:<hex>", ...] }`.

A verifier must verify the receipt and the statement under the pinned key, recompute `root` from the
receipt, `leaf_index`, `receipts` and `path`, check that the `.ots` file commits to the SHA-256 of
the statement bytes, and only then report the block height. It must refuse a statement whose
`created_at` is earlier than the receipt's `received_at`. **It reaches Bitcoin only when the merkle
root the proof ends in is compared with that block's header.** Until then it says "claims block N".
A verifier must then also refuse a block whose own time is more than two hours before the statement's
`created_at`: a block can't hold what didn't exist yet, so one of the dates is false. Two hours, because the
miner sets a block's time: Bitcoin takes one up to two hours ahead of the network's clock, and any that is
later than the median of the eleven blocks before, which is usually about an hour behind.
`pending` rests on the calendars' word. `failed` means that no calendar holds the batch yet; the
witness submits it again, so read it as "try later".

**One chain.** The statements are the witness's own record, and `previous_batch_sha256` makes it a chain. A
checker of the whole list requires: numbers from 1 with no gaps, `""` in batch 1 and the SHA-256 of the
statement before in every other, a signature that verifies on each, and no `created_at` earlier than the one
before. Two statements that the witness signed and that contradict each other, because they have the same number
and differ, or because one names another statement as the one before, show two histories to anyone who holds
both. A client that keeps proofs should remember the last statement it saw and require every later one to lead
back to it, asking only for those in between. This must never hold up a receipt. It shows a second history only
to somebody who saw the first: two people compare the number and hash of the newest statement each was shown.

Other answers: `404 { "error": "no_batch" }` for a batch number that doesn't exist, and
`404 { "error": "no_proof" }` on `.ots` before any calendar holds the batch. Outside a statement,
batch numbers are JSON numbers.

What it adds: a receipt covered by a confirmed batch existed before that block was mined, whoever
holds the witness's key today. It says nothing about a `received_at` much earlier than the block, so a
verifier compares the two and says so when they are more than 48 hours apart. With that, the witness
can't invent an old receipt later, and a proof saved
by the log's owner still checks if the witness is gone. It does not show that the witness returned
every receipt it issued, or that `received_at` is right to the second.

**An evidence file** holds everything needed to check a whole log without the witness: JSON lines, each a
witness receipt for the log or a `witness.anchor-proof/1` (which holds its receipt). A verifier checks every
receipt in it as in section 3 step 1, compares the log with each, and may report a Bitcoin block for the
entries up to the count of the receipt that the proof is for. It must say that the witness was not asked
and that a receipt left out of the file would not show (one from the middle does, when the next one's
`extends_count` names it), and it must not do this unless told to: when
the witness can't be reached, the answer is "not checked". A program that reports by exit code gives this result
one of its own, not the one for a check with the witness (this package: 7).

## 5. What stays uncovered

- Whatever the agent did and never wrote to the log.
- An entry between the moment it is written and the witness's next receipt. A tool must be able to
  report which entries are still waiting.
- Changes made before an entry's first receipt.
- A second log, or a log started again under a new ID. That is why the ID is handed over on day one.
- A stolen log key. Whoever holds it can put a false head on record. The witness then refuses the honest
  log, or, with an older witness, the honest log reads as changed. It can't make a changed log read as
  unchanged.
- A witness that signs two versions of a log against its own rule (section 2.1).
