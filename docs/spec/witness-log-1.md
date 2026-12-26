# witness-log/1: an outside receipt for every entry of any log

Status: 23 December 2026, for the first release. Built on [WITNESS_SPEC v0.5](../WITNESS_SPEC_v0.5.md): this
document adds to it only for sessions whose ID starts with `wl1-`. Every other session, chain and receipt is as
before.

A log's owner sends one hash of the log to a witness, again and again. The witness signs each one if it extends the
one before. From these receipts anybody who has the log can see whether an entry was changed, removed, added or
moved after the witness saw it. The witness never sees an entry.

"Must" is a requirement. A check that fails a "must" ends without a good result.

## 0. Conventions

- **JSON.** All objects are JSON in UTF-8. A verifier must refuse an object that names a member twice.
- **JCS** is RFC 8785. For an object whose values are all strings it is: members sorted by name, no spaces, strings
  escaped as `JSON.stringify` does.
- **Hash** always means SHA-256. In JSON it is written `"sha256:"` and 64 lowercase hex characters.
- **The hash of an object** is the hash of its JCS bytes, its signature or signatures included.
- **Signatures** are Ed25519 (RFC 8032). A member `signature` is 128 lowercase hex characters over the JCS bytes of the
  object without `signature`. The one exception is `sig` in a checkpoint (section 2.1).
- **Public keys** are their 32 bytes as 64 lowercase hex characters, unless a member is said to be a JWK's `x`.
- **Numbers inside signed objects are strings**: decimal, no sign, no leading zero. A number elsewhere that isn't an integer up to
  2^53 - 1 makes the object unreadable, and so does anything nested more than 16 deep, a member named twice, or half of a
  surrogate pair. A reader checks all that, and that the object has the members of its type in their form, before it does anything else with it.
- **Times** are `YYYY-MM-DDThh:mm:ss.sssZ`, in UTC, on a date that exists. A verifier may accept another number of digits after the point.
- `||` joins bytes. `0x00` is one byte. A name in quotes stands for its ASCII bytes.
- **Unknown members.** A verifier accepts members that it doesn't know in a receipt, a batch statement, a handover, a
  reading-key line and a closing line, if they are strings, and includes them in the signature check. A change that an
  old verifier must not overlook gets a new `type`. The header of a log (section 2) is the exception: it has exactly
  the members listed.
- **Reserved types.** `type` values that start with `witness.` are reserved, also inside a log. Such an entry has an
  effect only as sections 7 and 8.1 say: with a valid signature, or as entry 1. Any other is an entry like all the rest. So is one whose `type`
  is spelled with escapes (`witness.successor\/1`).
- **Lines of a later version.** An entry that is a JSON object with a `type` that starts with `witness.` and that isn't in this
  document, whose `log_id` is this log's, whose `entry` is its own number, and that this log's key signed (`public_key` and
  `signature` as in section 7), was made by a later version, or by somebody with the log's key. A writer must stop and ask for an update. A
  verifier must compare every entry before it with the receipts for no more than those, and say what that gave: a change found there is "changed", and an entry missing
  before it is "shorter". Without such a finding the answer is "not checked", never "unchanged". It says nothing about what comes after that line, and a
  check up to an entry before it isn't about it.

## 1. Entries

A log is a sequence of bytes. An **entry** is the bytes between newlines (0x0A). One carriage return (0x0D) directly
before the newline is not part of the entry. An entry that is then empty is not an entry. Bytes after the last newline
are an unfinished entry and are not counted. Entries are numbered from 1.

A log kept in several files (rotation) is the entries of those files, oldest file first. The end of a file that another
one follows also ends its last entry. A checker may count an unfinished last entry when a receipt covers exactly it,
since copying can drop a final newline.

So a result is about entries and not about bytes. Blank lines and line endings aren't covered, and entry 12 isn't always
line 12. A file with content and no newline has no finished entry: a tool must warn about it.

## 2. The log and its hash

**The header.** A log is born with a header, made once and never changed. It has exactly these members, all strings:

```
{ "type": "witness.log/1",
  "kid": "<43 characters>",                  the log's own signing key
  "reading_key_sha256": "sha256:<hex>",      the hash of "witness-log/1 reading key" || 0x00 || R
  "recovery_key_sha256": "" }                empty, or the hash of an Ed25519 public key's 32 bytes
```

- `kid` is the RFC 7638 thumbprint of the log's Ed25519 public key: base64url without padding of the hash of
  `{"crv":"Ed25519","kty":"OKP","x":"<the key's 32 bytes, base64url without padding>"}`.
- `R`, the **reading key**, is 32 random bytes. It is secret.
- `recovery_key_sha256` names a key kept elsewhere. When it isn't empty, only that key can name the log's successor
  (section 7). It is part of the ID, so it can't be added later. A tool must not write that key beside the log, and must say at a
  log's first use that this is the only moment for it.

The header holds no secret. A checker that finds other members in it must stop and ask for a newer version.

**The IDs.** `session_id` is `"wl1-"` and base64url without padding of the hash of the header's JCS bytes. The **log ID**
is `<kid>/<session_id>`. It is given to whoever may need to check the log, on the first day. A checker recomputes the ID
from the header and compares the two **as strings**. A `session_id` must match

```
^wl1-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$
```

(43 characters hold two bits more than a hash, so without the last class one log would have four names.) A session ID
that starts with `wl`, digits and `-` in any other form belongs to a rule that isn't this one: a witness and a verifier
must refuse it. Entries are hashed under `wl1-` in one way only. Any change to the splitting, the hash, the tree or the
sealing is a new number.

**The salts.** Without them, whoever knows the log ID could guess at an entry and confirm the guess from public hashes.
They come from a binary tree of keys, 40 levels deep:

```
the key at the top              = R
the child of key k on side b    = HMAC-SHA256(key: k, message: "witness-log/1 salt" || 0x00 || b)     b is one byte, 0 or 1
salt(i)                         = the key reached from the top by the 40 bits of i-1, highest bit first
```

**The leaf** of entry number `i` with the bytes `e`:

```
leaf(i, e) = SHA-256(0x00 || salt(i) || SHA-256(e))
```

**The tree** is the one of RFC 6962 section 2.1 over these leaves, with `node(l, r) = SHA-256(0x01 || l || r)`: a tree of n
entries, n > 1, is `node` of the tree of the first k and the tree of the rest, where k is the largest power of two below n.

**Handing over salts.** Whoever holds R can test guesses at every future entry from public hashes. So R stays with the
owner. For the entries `from` to `through` there are keys in the salt tree, at most 78, that give their salts and no
others. A key that gives `entries` salts, a power of two, starts at an entry number that is 1 more than a multiple of
`entries`; it leads to `salt(i)` by the lowest log2(`entries`) bits of i-1, highest first. They are handed over as

```
{ "type": "witness.reading-key/1",
  "log_id": "<log ID>",
  "from": "2", "through": "3",
  "keys": [ { "from": "2", "entries": "1", "key": "<64 hex>" }, { "from": "3", "entries": "1", "key": "<64 hex>" } ],
  "public_key": "<the log's public key, 64 hex>",
  "signature": "<by that key>" }
```

A checker must require that the thumbprint of `public_key` is the log's `kid`, that the signature verifies, and that `keys`
cover `from` to `through` in order, without a gap, an overlap or an entry outside. `through` is at most 2^40; a single key
for all 2^40 entries is R itself, and must then fit `reading_key_sha256`. Several such lines may stand for one range, when an
entry between them was erased (section 8.1). R by itself, without the header, can be fitted to a log ID only when
`recovery_key_sha256` is empty. An owner's tool gives out R only when told to
in so many words, and says that it covers every future entry.

If signed keys don't lead to what the witness signed, either the log was changed or the proof file doesn't belong to these entries.
Either way the owner has to explain it, and the result is "changed". If keys are missing, or are another log's, entries can't be
compared: that is a result of its own, never "changed" and never "unchanged". Counts, times and receipts can still be shown.

### 2.1 One history

**The checkpoint** of the first N entries is signed by the log's own key:

```
{ "v": "evidence.action/1", "type": "checkpoint",
  "session_id": "<session ID>",
  "count": N,                          a JSON number, 1 to 2^39
  "last_entry_hash": "sha256:<hex>",   the tree's root over entries 1 to N
  "ts": "<time>",
  "kid": "<kid>",
  "sig": "<86 characters>" }           base64url without padding, over the JCS bytes without `sig`
```

**The request** is `POST /v1/witness/checkpoints` with `{ "checkpoint", "public_key_jwk", "consistency" }`, where
`public_key_jwk` is `{"kty":"OKP","crv":"Ed25519","x":"..."}`. The first checkpoint of a log is sent without `consistency`.
Each later one carries it. It is not signed; it proves itself:

```
"consistency": {
  "from_count": 8,                    the count of the last checkpoint the witness signed for this log
  "path": ["sha256:<hex>", ...] }     RFC 6962 section 2.1.2 consistency proof from there to `count`, 1 to 40 hashes
```

**The rule.** A witness signs a new checkpoint of a log only if it extends the last one it signed for that log ID. It
verifies the path as RFC 9162 section 2.1.4.2 sets out, between the hash it stored for `from_count` and the new
`last_entry_hash`. Comparing with the last checkpoint and storing the new one must be one step, so that two versions that
arrive at once can't both be stored. A repeat of any stored checkpoint is answered with its stored receipt, with or
without `consistency`. A receipt is never signed again. This holds for every `wl1-` session from the first release on.

**The receipt.** All members are strings:

| member | |
|---|---|
| `type` | `witness.checkpoint/1` |
| `witness` | the witness's name |
| `received_at` | when the witness stored the checkpoint. Never earlier than in the receipt it extends |
| `kid`, `session_id`, `count`, `last_entry_hash` | the checkpoint's; `count` as a decimal string |
| `checkpoint_ts` | the checkpoint's `ts`: the sender's own time. The witness checks its form and nothing else |
| `checkpoint_sha256` | the hash of the checkpoint, `sig` included |
| `fork` | `"false"` |
| `public_key_id` | the ID of the witness's key that signed this |
| `extends_count` | the count of the receipt this one extends, below `count`; `"0"` for the first of this log |
| `extends_receipt_sha256` | the hash of that receipt, its `signature` included; `""` for the first of this log |
| `signature` | by the witness's key |

`extends_count` and `extends_receipt_sha256` are both present or both absent. Without them the witness did not check one
history (an older one may not), and a verifier must say so.

**Verifying a receipt.** Look up `public_key_id` among the keys that are pinned for this witness, or that follow from them
(section 6). Never take a key from the receipt, from the log's owner or from an unsigned answer of the witness. Then check
`type`, `witness`, the signature, `kid` and `session_id` against the log ID, `count` (1 to 2^39), the form of
`last_entry_hash` and `received_at`, that `fork` is `"false"` (`"true"` says that the witness held another record of the
same entries), and the two `extends` members.

**A refusal** is `{ "error", "message", "latest" }`, where `latest` is the last receipt the witness signed for the log, or
null when it holds none. Nothing is stored or counted against an allowance.

| status | `error` | |
|---|---|---|
| 409 | `consistency_proof_required` | there is an earlier checkpoint and no `consistency` was sent |
| 409 | `consistency_from_count_mismatch` | `from_count` isn't the last checkpoint's count |
| 409 | `count_behind_latest` | the last checkpoint is for more entries: a rollback, or a copy that is behind |
| 409 | `other_log_at_count` | the last checkpoint is for as many entries and another hash |
| 422 | `consistency_proof_invalid` | the path doesn't lead from the last hash to the new one: another version of the log |
| 400 | `bad_consistency` | `consistency` is malformed |
| 400 | `unknown_log_version` | the session ID starts with `wl`, digits and `-` and isn't a `wl1-` one |

**The writer** must refuse a receipt that names another receipt before it than the one it holds or, when an answer was lost, finds in the
witness's list. Such a receipt must not count for any entry, in a later run either. It is kept, since it shows the witness's fault. After a 409 or 422 it
verifies `latest` like any receipt, after asking for changes of the witness's key if it doesn't know the one that signed it, and compares it with its own tree. If it fits, an answer was lost: the writer keeps that
receipt and sends a new proof from its count. If it doesn't, the writer stops: two versions of the log are being written, or
its key was used elsewhere. Section 7 has the way out (`overtaken`).

**The list** of a log's receipts is public: `GET /v1/witness/checkpoints?kid=&session_id=[&after=<count>:<last_entry_hash>]`
returns `{ "receipts": [...], "next_after"? }`, ordered by count. While `next_after` is there, more follow. An answer of 429 or
503 means wait and ask again, never "no receipts".

Whoever asks a witness, or a block explorer, must put one time limit on the whole of each answer, its last byte included, and one on its size.

With `latest=1` in place of `after` the answer has the newest receipt only, or none. A witness that doesn't know `latest` answers with
the list from its start: then the last receipt of its last page is the newest.

## 3. The receipt for one entry: `witness.action/1`

```
{ "type": "witness.action/1",
  "log_id": "<kid>/<session_id>",
  "entry": 12,                      the entry's number, a JSON number from 1
  "leaf_hash": "sha256:<hex>",      leaf(entry, bytes)
  "path": ["sha256:<hex>", ...],    RFC 6962 section 2.1.1 audit path for index entry-1 in a tree of `count`
  "salt": "<64 hex>",               optional: salt(entry)
  "entry_text": "...",              optional: the entry itself, when it is valid UTF-8
  "witness_receipt": { ... },       a receipt (section 2.1) with count >= entry
  "anchor": { ... },                optional: section 4's witness.anchor-proof/1 for that receipt
  "note": "..." }                   optional: a sentence for people, not checked. A verifier must not rely on it
```

The outer object is not signed; everything in it is checked against the signed `witness_receipt`. A verifier must:

1. verify `witness_receipt` as in section 2.1, for this `log_id`;
2. require `1 <= entry <= count`;
3. recompute the root from `leaf_hash`, `entry - 1`, `count` and `path` as RFC 9162 section 2.1.3.2 sets out, and require it
   to equal `last_entry_hash`;
4. if it has `salt` and the entry's bytes, from `entry_text` or from elsewhere, require
   `SHA-256(0x00 || salt || SHA-256(bytes))` to equal `leaf_hash`.

If only step 4 can't be done, the answer is "sealed: the entry could not be compared". That is neither valid nor invalid for an
entry: the receipt then shows only that some entry was number `entry`. A checker that has the reading key must also
require `salt` to be `salt(entry)`. A receipt from a file that holds the wrong `salt` or text is invalid.

It shows: the witness was shown, by `received_at`, a state of this log in which this exact entry was number `entry`; and,
with the `extends` members, that the witness checked this state against the one before. It does not show that the entry is
true, or that the log is the only one its owner keeps.

**Leaving the entry out.** Whoever gets `salt` without the entry can test guesses at it. To hand over a receipt that gives
nothing away, leave out both `salt` and `entry_text`.

## 4. Tying the witness's receipts to Bitcoin

At intervals the witness builds one RFC 6962 tree over the receipts it has issued since the last batch and signs a
statement about it. A leaf is `SHA-256(0x00 || the JCS bytes of the full receipt, signature included)`. All members of the
statement are strings:

```
{ "type": "witness.anchor/1",
  "witness": "headlessoracle.com",
  "batch": "7",                             numbered from 1 with no gaps
  "tree": "rfc6962-sha256",
  "receipts": "14",                         leaves in this batch, at least 1
  "root": "sha256:<hex>",
  "previous_batch_sha256": "sha256:<hex>",  the hash of the statement before; "" for batch 1
  "created_at": "<time>",
  "public_key_id": "witness_2026_v1",
  "signature": "<by that key>" }
```

The **statement bytes** are its JCS bytes. Their hash is what is submitted to the OpenTimestamps calendars, so the stock
`ots verify` works on the file.

**The delay.** Every receipt is in a batch within 24 hours of its `received_at`. One that isn't is a fault of the witness.

Routes, public and without a key:

- `GET /v1/witness/anchor?kid=&session_id=&count=&last_entry_hash=` returns the proof for one receipt:
  `200 { "type": "witness.anchor-proof/1", "receipt": {...}, "leaf_index": 3, "path": ["sha256:<hex>", ...],
  "batch": {...}, "ots": { "status": "pending" | "complete" | "failed", "bitcoin_heights": [n], "proof_base64": "<.ots file>" | null } }`;
  `202 { "status": "not_anchored_yet", "retry_after_seconds": n }` when the receipt has no batch yet;
  `404 { "error": "no_receipt" }` when the witness holds no such receipt.
- `GET /v1/witness/anchors?after=<batch>` lists statements in order, at most 100, as
  `{ "anchors": [{ "batch": {...}, "sha256": "sha256:<hex>", "ots_status": "...", "bitcoin_heights": [n] }], "next_after"?: n }`.
- `GET /v1/witness/anchors/<batch>.json` returns the statement bytes, exactly, and `<batch>.ots` the OpenTimestamps proof.
- `GET /v1/witness/anchors/<batch>/leaves` returns `{ "batch": n, "leaves": ["sha256:<hex>", ...] }`.

Other answers: `404 { "error": "no_batch" }` for a number that doesn't exist, `404 { "error": "no_proof" }` before any calendar
holds the batch. Outside a statement, batch numbers are JSON numbers.

A verifier must verify the receipt and the statement, each under the key that its `public_key_id` names and that section 6
allows, recompute `root` from the receipt, `leaf_index`, `receipts` and `path`, check that the `.ots` file commits to the hash of
the statement, and only then report the block height. It must refuse a statement whose `created_at` is earlier than the
receipt's `received_at`. **It reaches Bitcoin only when the merkle root the proof ends in is compared with that block's
header.** Until then it says "claims block N". It must then also refuse a block whose own time is more than two hours before
`created_at`: a block can't hold what didn't exist yet, so one of the dates is false. Two hours, because the miner sets a
block's time: Bitcoin takes one up to two hours ahead of the network's clock, and any that is later than the median of the
eleven blocks before, which is usually about an hour behind. `pending` rests on the calendars' word. `failed` means that no
calendar holds the batch yet; the witness submits it again. No proof within 48 hours of a receipt is normal.

**One chain.** The statements are the witness's own record, and `previous_batch_sha256` makes it a chain. A checker of the
whole list requires: numbers from 1 with no gaps, `""` in batch 1 and the hash of the statement before in every other, a
signature that verifies on each, and no `created_at` earlier than the one before. Two statements that the witness signed and
that contradict each other, because they have the same number and differ, or because one names another statement as the one
before, show two histories to anyone who holds both. A client that keeps proofs should remember the last statement it saw and
require every later one to lead back to it. This must never hold up a receipt.

**Names for other witnesses.** So that public witnesses can sign these logs too, two names are fixed: the origin of a `wl1-`
log is its log ID, and the origin of the batch log is `headlessoracle.com/witness/batches`. Its leaf data are the statement
bytes, in order, from batch 1.

What a batch adds: a receipt in a confirmed batch existed before that block was mined, whoever holds the witness's key today.
It says nothing about a `received_at` much earlier than the block, so a verifier compares the two and says so when they are more
than 48 hours apart. It does not show that the witness returned every receipt it issued, or that `received_at` is right to the
second.

## 5. The receipts of one log, together

Each receipt names the one before it by count and by hash. So a set of verified receipts for one log ID can be checked without
the log. Leave out exact copies, sort by `count`, and look at each receipt B and the one before it in the set, A:

| what is seen | what it means |
|---|---|
| A and B have the same `count` | **the witness's fault**: it signed twice. With another `last_entry_hash` it signed two versions of the log |
| B's `extends_count` is below A's `count` | **the witness's fault**: B was signed as if A didn't exist |
| B's `extends_count` is A's `count`, and B's `extends_receipt_sha256` isn't the hash of any receipt there | **the witness's fault**: B follows another version |
| both fit, and B's `received_at` is earlier than A's | **the witness's fault** |
| both fit | B follows A |
| B's `extends_count` is above A's `count`, or B is the first in the set and its `extends_count` isn't `"0"` | **a receipt is missing**: the one for `extends_count` entries, with exactly the hash that B names |

Two receipts that show a fault prove it to anyone who has the witness's key. Keep both. The receipts are **one history** when
nothing is missing, no fault is seen and each has the `extends` members. The newest receipt then fixes all the earlier ones.
Nothing in a set shows that a newer receipt than its last one exists: only the witness can be asked for that.

## 6. The witness's keys

A witness signs `wl1-` receipts and batch statements with a key that it uses for nothing else. A verifier comes with **pins**: the
witness's name and address, every key it has used so far, oldest first, each with its ID, and the **pledge**: the hash of the next
key's 32 bytes. The next key is kept offline. A release must not be published without a key or without a pledge.

A change of key is one signed statement. `GET /v1/witness/keys` returns `{ "keys": [...], "handovers": [...] }`; `handovers` holds every
statement from the first one on, oldest first. `keys` is for reading only and must not be used to verify anything.

```
{ "type": "witness.key-handover/1",
  "witness": "headlessoracle.com",
  "sequence": "1",                          from 1, no gaps: one for each change, also for one that needed a new release
  "previous_handover_sha256": "",           the hash of the statement before; "" for the first
  "from_key_id": "...", "from_key": "<64 hex>",
  "to_key_id": "...", "to_key": "<64 hex>",
  "algorithm": "ed25519",
  "reason": "planned" | "key_lost" | "key_stolen",
  "effective_at": "<time>",                 later than in the statement before; with milliseconds, as 2027-03-10T00:00:00.000Z
  "last_batch": "412",                      the newest batch when the key was changed, whichever key signed it
  "last_batch_sha256": "sha256:<hex>",      its hash; "0" and "" when there was no batch at all
  "next_key_sha256": "sha256:<hex>",        the pledge for the key after `to_key`
  "from_signature": "<hex>",                by from_key, over the JCS bytes without both signatures; "" unless "planned"
  "signature": "<hex>" }                    by to_key, over the JCS bytes without itself, from_signature included
```

Key IDs match `^[A-Za-z0-9_.-]{1,64}$`.

**Which statements apply.** Start from the last pinned key and the pledge. A statement applies if it is well formed, its signatures
verify, `sequence` is the number of keys known so far, `from_key` and `from_key_id` are the last known key's, the hash of `to_key` is the
pledge, neither `to_key` nor `to_key_id` was used before, `next_key_sha256` isn't the hash of a key that is or was in use, and `previous_handover_sha256`, `effective_at` and `last_batch` go on from the
statement before. (test/fixtures/witness-handover-vectors.json of the repository holds 62 cases with their answers.) Then `to_key` is the last known key and `next_key_sha256` the pledge. Go on until none applies. Statements that don't
apply have no effect.

**Conflict.** If two different statements apply at the same place, accept neither. Stop, say "two conflicting key changes: update the
package", and keep both as proof.

**Pinned keys win.** Between two pinned keys no pledge is needed, and a statement that leads anywhere else has no effect. A statement
that leads from one to the next still says when and why the earlier one ended. When there is a statement after it, only the one that it names
as `previous_handover_sha256` counts. When there is none and two of them differ, that is a conflict too. A pinned key on whose end no statement was seen
has no end, and a verifier should say so.

**Old receipts.** After `planned` or `key_lost`, a receipt under the old key counts if its `received_at` is before `effective_at`. After
`key_stolen` the date shows nothing, since the thief chooses it. Then a receipt under the old key counts only if one of these holds:

- it is in a batch of the chain that ends at `last_batch_sha256`, shown by the statements in between;
- it is in a batch signed by a later key;
- a receipt that counts names it in `extends_receipt_sha256`.

Each of the three also helps a receipt that was signed under the old key a moment after `effective_at`. A receipt that doesn't count is
**set aside and listed, and the check goes on without it**. So is a receipt under the new key that is dated before `effective_at`. A
batch signed by the old key counts in the same way: before `effective_at` after `planned` or `key_lost`, only in the chain that ends at
`last_batch_sha256` after `key_stolen`.

**Making a change.** Before a planned one, put every receipt in a batch. Pick the key for a receipt by comparing `received_at` with
`effective_at`. The next batch, signed by the new key, has `last_batch_sha256` as its `previous_batch_sha256`. Destroy the old key: a
theft that is found after a planned change can't be stated any more. Release a version with the new pins at once (see below).

**When to ask.** Ask for the handovers on every check that is online, and not only when an unknown key turns up. Otherwise somebody who
was handed a receipt forged with a stolen key never learns of the theft. Offline, say "not asked whether this key has been replaced
since". A handover from an evidence file is checked like any other, and the text says that it came from the log's owner. Keep every
statement seen, and use it in later checks: that is how a second, conflicting one shows.

**What this doesn't cover.** Whoever steals the key in use after a change can also sign that change anew, with a pledge of their own. A
verifier whose pins end before that change, and that is shown only the thief's statements, follows them. Newer pins, or the true
statement seen once, stop it.

## 7. A log's successor

A log ends when its key is lost, when a copy or a thief got ahead of it, when its file isn't what was recorded any more, or when its owner closes it. The new log says where it comes
from, and the old one, if it can, where it goes on.

**The closing line** is the old log's last entry:

```
{ "type": "witness.successor/1", "log_id": "<old>", "entry": "<its own number>", "successor": "<new>",
  "public_key": "<64 hex>", "signature": "<by that key>" }
```

It is signed by the old log's key, or, when the header's `recovery_key_sha256` isn't empty, by that key and by no other. A checker requires
that the thumbprint of `public_key` is the log's `kid`, or that its hash is `recovery_key_sha256`. Without a valid signature, or with
another entry number or log ID, it is an ordinary entry and a checker says nothing about it: anybody whose text reaches a log can write
such a line. One in an unfinished last line counts: its signature shows that it is whole. If entries follow a valid closing line, a checker must report that the log went on after it was closed. The witness can't
enforce the close. An owner's tool must write nothing behind such a line but the notices of section 8.1, and ask for no receipt for anything else that stands there. It should note that the log is
being ended before it writes the line, so that no other program of the owner's writes at that moment.

**The opening line** is the new log's entry 1:

```
{ "type": "witness.predecessor/1", "log_id": "<old>", "reason": "closed" | "key_lost" | "overtaken",
  "entries": "n", "root": "sha256:<hex>", "receipt_sha256": "sha256:<hex>" }
```

`entries`, `root` and `receipt_sha256` are the `count`, the `last_entry_hash` and the hash of the old log's last receipt that its owner's file
fits. For `closed` that receipt covers the closing line, so the closing line gets its receipt before the new log begins. When the old log
can't get one any more, because its file isn't what its receipts are for, the opening line names its last receipt all the same: a log always has a way
on. No closing line confirms that claim, and a checker says so.

The opening line is always a claim by the new log. A checker asks the witness for the old log's receipts, requires the one named, and
says if there are later ones. The claim is **confirmed** only when the old log's file is at hand, its header names a recovery key, and a
closing line signed by that key names exactly this log, with nothing after it but notices of section 8.1:

- for `closed`: as its entry `entries`;
- for the others: after entry `entries`. (Such a line can have no receipt, since the log's own key is gone or in two hands. An owner's tool
  writes it as the last line of the old file.)

"Confirmed" means: whoever holds the recovery key says that the log goes on here. Without a recovery key a closing line signed by the log's
own key shows only that somebody with that key wrote it, and whoever had a copy of it could have: the answer is "not confirmed", exit 5.
A claim that the witness or the old log contradicts is **false**, exit 4: the witness holds no such receipt, the old log names another
successor or was closed at another entry, or nobody got ahead of it. When the old log's file is given, whatever is wrong with that log counts
in full for this answer. For `overtaken` a checker says: the record under the old ID goes on after entry n with a version that isn't this log. Either a copy
or a thief got ahead, or this log was changed after entry n. The witness can't tell which.

If two old logs name one successor, its entry 1 names only one of them, and the other reads "not confirmed". A checker that follows logs
from one to the next visits none twice and at most 100.

## 8. The proof file

Beside the log `agent.log` its owner keeps `agent.log.witness`, and hands both over together. It is JSON, one object to a line, and only
grows, with one exception: an erasure takes keys out of it (section 8.1). It holds no secret beyond the salts of the entries that it covers. Its lines:

- the header (section 2), first. A checker that finds other lines before it takes them for lines that can't be used, and all the rest counts;
- for each new receipt, in one write: a `witness.reading-key/1` line with the keys for exactly the entries that this receipt adds, then the
  receipt. Never R, and never keys for entries without a receipt;
- `witness.anchor-proof/1` (section 4), which holds its receipt too;
- `witness.key-handover/1` (section 6), when one is learned;
- batch statements (`witness.anchor/1`) that show two histories, both of them;
- `witness.file/1` (section 9), at each rotation;
- `witness.erasure/1` (section 8.1), a copy of an entry of the log that names erased entries. It is added before they are erased. Afterwards it stands where the keys of
  these entries were.

A reader skips a line of a type that it doesn't know. A last line without a newline may be cut off: the owner's own tool cuts it away before it
writes the next one, a checker that finds the file beside the log skips it, and a checker that was handed the file by name says that it was cut
short. Any other line that can't be read, or that names a member twice, is an error: a writer stops, and a checker says so (exit 4), leaves that line out and goes
on with all the others. Receipts are the same only when every member is: anybody can copy a signature.

**Checking a log** with its files, its ID and this file:

1. Recompute the log ID from the header. Another ID: the file belongs to another log.
2. Get the witness's list, unless told to work offline. Add the receipts in the file. Verify each (sections 2.1 and 6). A receipt in the
   file that the witness doesn't list is the witness's fault to explain.
3. Check that they are one history (section 5).
4. Compute the salts from the reading-key lines, the leaves of the entries given, and the root at the count of every receipt. Each must equal
   its `last_entry_hash`.
5. If all fit, the entries up to the highest count are **unchanged** since the `received_at` of the first receipt that covers them. Entries after
   that have no receipt: say how many. If the witness signed for more entries than are given, the log is **shorter**, whatever the keys at
   hand cover: say up to which entry it is unchanged, how many the witness signed for, and when. An older copy, one whose end was cut off, and one
   whose owner somebody with a copy of the key got ahead of look the same, so name all three. The same causes, and an older or cut proof file, leave
   entries that no key at hand reaches (exit 6). When only newer files of the log are given (section 9), it is shorter too. Only the checker's own user may ask for a part alone: for entries 1 to N, or for those from N on. The
   owner's tool names all files in what it prints, oldest first, and says so when it can't find them. If a root doesn't fit, an entry
   after the last count that fits and up to this one was **changed**, removed, added or moved, or stood in another order. Name that range and the
   time of both receipts. Whoever holds a receipt for one of these entries, with the entry in it, can still show what it said (section 3).
   Files of a rotated log that are missing, or that were named in another order, look the same. So before anything is called changed, the files are looked at one by
   one (section 9, "Several files"). When nothing noted explains it and the proof file knows of more files than were given, or another file begins where the entries stop fitting, name a missing file
   first and ask whether all files are there, before anybody has to explain anything. The same goes when the owner's own folder has more files on record than were given, or when a file beside the log that wasn't given holds what is on record. The exit code stays 10.
6. If the first receipt covers n entries, n > 1, say that they were first seen then and that earlier changes wouldn't show. Of the groups of two or more
   entries that one receipt was the first for, name the largest and the one that came longest after the receipt before it, each with that time: a change in
   between wouldn't show either.
7. Name every erased entry, whatever the answer is (section 8.1).

**What an answer may rest on.** The entries, the ID and the witness's own answers. The proof file, a private folder, an older log and everything
else that was handed over with the log may make the answer worse or name a cause. They never make it better, with the one exception that
section 9 describes. So:

- the witness that is asked, its address and its key come from the checker's own pins or from its user, never from a file beside the log. A folder that names
  another witness than the pinned one is said, and nobody is asked;
- the witness is asked before the files are read, so that a log that is being written isn't taken for a short one;
- a statement in the proof file that doesn't apply (section 6) takes the place of none that does, however many there are;
- if the witness doesn't say whether its key was replaced, the answer is "not checked", exit 3;
- if the witness can't be reached, or its list ends early, the receipts at hand are compared all the same. A log that contradicts one is "changed" or "shorter", with "not checked" beside it. When none does, the answer
  is "not checked", exit 3, and nothing in it sounds like a pass, or like an erasure and no more.

**Nothing ends a check early.** Once there is a log ID, whatever goes wrong with one thing that was handed over or asked for (a line of the proof file, a reading key, a file of the log,
an older log, a key change, a batch, a Bitcoin proof, a limit) is one more finding. What the other parts show is still looked for and said, and the worst decides. Of a file that can't be read to its end
the entries before that place are compared, and nothing is said of how many there are. The files after it, up to the next such file, are compared as a part of their own by the rule of section 9, and
what a receipt shows against them counts in full. A packed file that ends too early still gives what stands before that place, and a change in it is a change. Zeros up to the end of a packed
file are padding. Anything else behind its end, another packed part behind a zero too, counts as something that was put there: what can be unpacked of it is compared with the rest, and the file as one that can't be read to its end. What
was unpacked of a part that its own checksum or its unpacker shows to be damaged can't be relied on: when it doesn't fit, that may be the damage, so that the answer is "not checked", exit 4, and names both.

**What an answer looks like.** Its first words are the verdict, and the first line, the exit code and the verdict in JSON are about the same finding: the
worst one. The others follow. Any text from outside, such as a file name, an entry, a name of a witness or its error, stands in quotes on one line, with
control characters and marks that reorder text shown as escapes, and cut at 200 characters. A list of entries ends after 1,000 ranges with how many there are in all; JSON has each. So does the reason in a notice. No file name stands in a command that is printed to be copied when a shell could take a character in it for more than text, or when one doesn't print:
the tool then says which file to rename.

**Limits.** So that a small file can't stop a check, each of these holds for everything together that was handed over for one check, the files of earlier logs and those that are only found beside the log too, however many orders are tried: 3,000,000 entries; 16 GB
of files; packed files that hold or unpack to more than 1 GB; 250,000 signatures, a line of this format's own kinds in a log counted as one; 64 MB of such lines in the logs and of erasure notices in proof files; proof files and reading keys of 256 MB, 1,000,000 lines, or 1,000 lines or receipts that can't
be used; as much work as putting about 3,000,000 entries into a tree; and 5 minutes of computing, in which waiting for a witness or a disk doesn't count. And for one thing alone: an entry over 64 MB; a line of a proof file over 1 MB; a packed file that unpacks to more entries than 1,000,000 and one for each packed byte; a
file in the log's private folder over 32 MB, but for the list of hashes; a receipt for one entry over 8 MB; a list from the witness that is longer than its newest count allows. An entry over 1 MB is never a line of this format's own, whatever it says. Only ordinary files are read, in the log's private folder too: a pipe or a device can keep a reader for ever.
A check always ends: every loop over what was handed over looks at the time that was computed. When that is up, the answer is "not checked to the end", exit 4, and a change or missing entries that were found by then come first (exit 10 or 11). But several files that aren't known to be all of the log's in their order can still fit in another order, or each by itself: until that was
looked at, and until it is known where the owner's own folder says that they begin, a contradiction is no more than named beside the exit 4. The other
limits are such that an honest log within them stays far from it.
A file is read a piece at a time, and no more of it is kept than the hashes of its entries and the lines of this format's own kinds. One that is only found beside the log is read no further than it takes to tell which one it is. Nothing is read or verified twice. What comes before the limit is compared; the rest is "not checked", exit 4, with the reason. The limits on files protect whoever checks a stranger's; only the checker's own user can lift them, and the owner's tool
says when a log is over one.

**Exit codes** of `chirindo witness`, and of any tool that wants to be used in its place. When several apply, the first of 10, 11, 2, 4, 6,
3, 9, 12, 5, 8, 7 counts. Whoever accepts erasures can so accept 12: nothing worse was found. Erased entries are named in the text and in JSON whatever the code is:

| exit | |
|---|---|
| 0 | every entry given is covered by a receipt and unchanged, and the witness signed for no more |
| 2 | usage: something given that can't be used as it is, or the files named in the wrong order |
| 3 | the witness (or a block explorer, when one was to be asked) wasn't reached, or didn't say whether its signing key was replaced |
| 4 | a file, a receipt or a key can't be used; a receipt is missing; the witness contradicts itself; a Bitcoin block doesn't fit the receipt; what entry 1 says of an earlier log is false; an earlier log was named that this one doesn't go on from |
| 5 | unchanged as far as compared, but some entries have no receipt yet, nothing confirms the earlier log that entry 1 names, or an entry that the log says was erased is still there |
| 6 | the log's reading key is missing, isn't this log's, or ends before entries that were given and that the witness signed for |
| 7 | offline: fine, but the witness wasn't asked |
| 8 | fine, but a Bitcoin proof is overdue (older than 48 hours) |
| 9 | quiet: the newest receipt is older than the caller allows |
| 10 | changed |
| 11 | shorter: the witness signed for entries that are not here, or nothing certain shows where those given begin |
| 12 | erased: the log's owner took the content of some entries out. The others are unchanged, and none that a receipt covers was left uncompared |

What its user gives a tool, an option, a file or a number, is used, or the tool says that it isn't, with an exit code other than 0. An earlier log that entry 1
doesn't lead to is such a thing, exit 4. A proof file among the log's own files, as a shell's `agent.log*` has it, is used as the proof file; a second one is refused, exit 2. Each earlier log that is named stands by itself: what is wrong with one, or with its files, says nothing about the others, and one that was changed or is shorter counts in full, whether entry 1 leads to it or not. A reader that closes the pipe early doesn't change the exit code.

Offline, the answer must say that the witness was not asked, and that newer receipts than the last one in the file would not show. A tool must
not work offline unless told to: when the witness can't be reached, the answer is "not checked".

**Silence.** A tool may be told how old the newest receipt may be, with the log or with the log ID alone (`latest=1` is enough for that). When it is older, the answer is
"quiet". That shows that no new entry came on record since. It doesn't show why: an idle log, a program that stopped, and one that gets no receipt because a limit is used up or it can't reach the witness look the same. The first of these is ruled out when
something writes an entry now and then. A witness that held a receipt back would be read as silence, which is the safe side.
When the newest receipt is dated later than the checker's own clock by more than some minutes, one of the clocks is wrong, and the answer is "not checked", exit 4.

### 8.1 Erased entries

An owner can take the content of an entry out of the log so that every other entry can still be checked. Three things change.

No command of the package's version 0.8 does this. The rule for checkers stands all the same, so that a log in which it was done is read rightly. A writer that doesn't know how to keep such a log must write nothing to it and send nothing for it: when
a valid notice is among the log's entries or in its proof file, or the private folder says that an entry was erased.

**The notice.** First an entry is added to the log that names what is about to be erased, exactly its JCS bytes:

```
{ "type": "witness.erasure/1", "log_id": "<log ID>",
  "erased": [ { "entry": "12",
                "leaf_hash": "sha256:<the leaf that this entry has>",
                "reason": "request" } ],     optional: one word, ^[a-z-]{1,32}$
  "public_key": "<the log's public key, 64 hex>", "signature": "<by that key>" }
```

It names 1 to 5,000 entries. More of them take more notices. An entry of this kind counts as a notice when its bytes are exactly the JCS bytes of the object, its signature
verifies, the thumbprint of its `public_key` is the log's `kid`, and it has this log's ID. Any other is text, whoever wrote it.
It gets a receipt like any entry. So the announcement, and between which two receipts it came on record, rest on the witness and not on the owner's word. The
notice holds no date for that reason. **It dates the announcement and not the erasure**: the content can have gone at any time after it, and an owner can announce first and erase much later.

**The filler.** Then the entry's bytes are written over where they stand, with as many others:

| bytes in the entry | what stands there afterwards |
|---|---|
| 15 or more | `{"erased":true}`, and spaces up to the same length |
| 2 to 14 | `{}`, and spaces up to the same length |
| 1 | `0` |

Its line break stays, and no other byte of the file moves. **How long the entry was stays visible.** In a file packed with gzip the same is done to what it says.

An entry whose bytes are exactly the filler of their length, and that a notice names, has the leaf that the notice states. The notice must have a higher number than the entry, or
stand in the proof file. When several name the entry, one in the proof file counts, and otherwise the first. Every other entry has the leaf of section 2, one that says `{}` and that no notice names too. This one rule holds
wherever a leaf is needed: in a checker, in the owner's tool, and for the first entry of a file (section 9).

**The keys.** In the proof file, a copy of the notice stands in place of the key of the entry, and the reading-key line that covered it is replaced by the lines for the entries before and after it.
The owner's own R is replaced by the keys beside the entry's path in the salt tree, at most 40, so that
the log goes on and nothing here gives that salt any more. A plain hash of the entry that the owner kept goes too. The proof file is written
beside and renamed, so that a reader gets the old one or the new one.

**A checker** must

1. use the stated leaf as said above, and give an entry erased in this way the result "erased", exit 12 when nothing worse is found, never "unchanged" for the whole. An owner could
   erase what they'd rather not show, so a script must not take it for a pass;
2. count and name the erased entries, first of all when nothing else is wrong. It has nothing to compare their number with;
3. look in the log for the notice: an entry with a higher number that states the same leaf, the first of them if there are several. Name it, and give times only when the notice was itself compared with a receipt and
   fits: the first receipt that covers it, and the one before that. A notice in an unfinished last line counts too: its signature shows that it is whole. For a notice without a receipt yet, one that comes after a change, or one behind the end that the checker asked for, say that nothing shows when. When there is
   one in the proof file only, though all entries up to the last receipt are there and could be read, the result is "changed", also when the keys for some of them are missing. When later entries are missing or weren't looked at, the entry is still "erased": say
   that nothing in the files given announces it. The same holds when a receipt behind the end that was asked for contradicts the files where they were taken to begin, and none does at another candidate or older files are missing (section 9);
4. when the proof file says that an entry was erased and the log given has anything else there, and no key for it is at hand, answer "changed": the log is older than
   the erasure, or a line was put there. When entries don't fit and one of them reads `{"erased":true}` without a notice, say so: the newer files may be missing;
5. when a notice names an entry that is here with its content, say so in the first line, "not erased as announced", exit 5: the content could still go at any time, and the notice would then look older than the erasure. When the
   entry isn't in the files given, note that. In JSON these are `announcedNotErased` and `announcedNotGiven`;
6. of an erased entry that no receipt covers, say that nothing shows that anything stood there;
7. after a closing line (section 7), count no valid notice as going on, whatever entries it names, and look no further than the end that was asked for.

**An owner's tool** must refuse an entry that has no receipt yet, the log's valid closing line, its opening line and a notice. It must not take a filler in the place of an entry whose content it still has on
record, unless its own user asked for that erasure: otherwise a thief of the key could make the owner's tool throw
away what shows the theft. In a log that has ended, notices may follow the closing line, and that is no going on.
Lines that other programs add meanwhile must all stay, and a file that the log is rotated to or packed into must lose the entry too. The tool writes over a file only when it is certain which entries it holds.

**Stopped halfway.** A tool that is stopped leaves entries that are announced and still there (exit 5), or erased (exit 12). Two moments are different. An entry that crosses the edge of a disk block can be half
written over: it then reads "changed", and the checker says that a stopped erasure looks the same. And a packed file can't be read while its new content is being written: its first byte is 0 until all of it is there. The
tool must note both beforehand, and finish them the next time it opens the log.

What each of them can still do:

| who | what |
|---|---|
| the owner | can erase anything, and it is named, with the receipts that its announcement falls between. Can announce an erasure and do it later: until then a check says that the content is still there, and after that nobody can tell. Can't make the announcement look older than it is, can't give an entry another leaf or place, and can't erase an entry that has a receipt quietly. The content itself is not looked at: an entry that said `{}` can be announced too |
| a thief of the log's key | can do what the owner can. "Erased by the log's owner" means whoever holds the key. The owner's own tool stops and says that it didn't do this |
| somebody whose text reaches the log | nothing. A copied or made-up notice is text, and so is a filler that nobody announces |
| an auditor with an older copy | has the entry, the older proof file its key: they can still show what it said |
| whoever has only an older proof file | can test guesses at the entry against its leaf |
| anybody who sees the log | can see how long the entry was |
| whoever has a receipt for the entry | has what is in it. It still verifies |
| whoever has the secret of section 10 | can make R again, and with it test guesses |

An erased closing line can't be told from any other erased entry: a new log that names the old one then reads "not confirmed", and whether the old log went on after its end isn't seen.
Whoever has only the older files, from before an announcement that has no receipt yet, reads "changed" when the last receipt ends with those files: nobody outside knows of the announcement.

## 9. Only the newer files of a rotated log

At each rotation the owner's tool adds a line that lets a checker start in the middle:

```
{ "type": "witness.file/1", "name": "agent.log",
  "first": "501",                       the number of the new file's first entry
  "before": ["sha256:<hex>", ...],      the hashes of the complete subtrees over entries 1 to first-1, left to right
  "first_leaf": "sha256:<hex>" }        that entry's leaf
```

The complete subtrees over m entries have the sizes of the one-bits of m, largest first. For 500 entries they are 256, 128, 64, 32, 16 and 4, so
`before` has 6 hashes. They equal the audit path of entry `first` in a tree of `first` entries, in reverse.

**Which files belong to the log.** The owner's tool knows older files by their names: a number, or a date that begins with the year and has every part in full, behind the log's name or before its ending
(README, "Rotation"). By its ID it knows the file that was read last under any name: when that has another form, or a file that came since looks like one under such a name, it stops before anything of
the next file goes on record. After a rotation that the owner's tool didn't watch, it takes a file for the log's next one, or leaves it out as one on record, only
when the files at hand allow one reading: every file on record is there, or the one that was read last is, its entries are the recorded ones, and the others follow it in the order that their
names or their times give. When two readings are possible, for example because a new file says exactly what an older one says, nothing is sent and the owner is asked,
with one command for each reading. Entries that the log says more than once, such as a first line that every file has, don't show which file is the one that was read last. When nothing else does, nothing is sent and no answer is asked for: only a new log goes on. A file that the owner names and that is on record already changes nothing. A file and its packed copy beside it are one file. A
file's time can be cut to a millisecond, a second or two seconds, so times that close count as equal. A file whose time shows that it was written after the record was isn't
taken for one on record without asking, also when the oldest files are gone.

There is one case in which the tool can't always see that something is missing: a log that is rotated by copying and emptying it while nothing watches. When the lines written
afterwards begin like the ones before, the file looks as if it had only grown. The entries of the copy are then not on record, sometimes without a word, and all the log's files
together read CHANGED though nobody changed them. So a log should be rotated by rename.

**Use.** The entries given can begin at entry 1, with nothing before it, or at each such line whose `first_leaf` equals the leaf of the first entry given at number
`first`. These are the candidates. Without a key for that leaf the line stays one, when it leaves room for as many files as were given. For the owner, the own folder's record of the newest file is one more; and when an older file beside
the log holds what is on record of the newest one, isn't among those given, and none of these begins with the same entry, the place right behind that file and those that came between it and the first one given. When several files are given, in the order of their names, and they begin exactly at the numbers in these lines,
at all of them and nowhere else, none with another entry than its line says, and none holds only what another one begins with, they are all of the log's files. Entry 1 is then the only candidate, unless a receipt fits what is here at another one, by
more than erased entries. For each, start the tree from `before`, add the leaves
of the entries given, and compare it with every receipt whose count is `first`-1 or more, in order, up to the first that doesn't fit. Each candidate is then one of three:

- **contradicted**: a receipt doesn't fit. A candidate that some receipt fits is right about `before`. So it also shows the hashes of the log's first `first`-1 entries and of the largest
  complete subtree at their beginning. Entries that begin at entry 1 have to fit those as well;
- **fits** the receipts up to some count;
- **can't be compared**: no receipt is for an entry among them, or a key is missing.

A line is unsigned and only names a candidate. Receipts decide:

1. Entry 1 fits every receipt that was asked for: that is the answer, whatever the lines say.
2. Every candidate is contradicted: **changed**, exit 10. Tell of the one that fits most.
3. A candidate other than entry 1 fits, entry 1 is contradicted, and nothing shows that the entries begin as the log does: the log is **shorter**, exit 11: "entries 501 to 900 are unchanged.
   Entries 1 to 500 are not in the files you gave." With the user's word that the entries before those don't count, it is unchanged.
4. Otherwise the entries could be the newer ones, or all that there are with a change in them, and nothing signed tells the two apart: a receipt or one of those hashes fits from entry 1 on, as with lines that repeat, or nothing can
   be compared where the line has them begin. Then the answer is exit 11, "where these entries begin isn't certain", and it says what holds in both cases. It is never a pass, whatever part was asked for.
5. Only entry 1 is left and not all receipts reach: shorter, or not covered, as in section 8. When a line names another start, say what it would mean and that nothing signed shows it.

When several candidates are left, one that a receipt behind the end that was asked for contradicts comes last: files that begin alike fit there for a while, too. Any filler fits at any erased entry's number, so such a candidate
that only erased entries fit isn't one while another is left.

So a wrong or a false line can make an answer worse, and can turn "changed" into "where these entries begin isn't certain". It never makes one pass.

**Several files.** When the files together are contradicted, or some of them are behind the last receipt though older entries are missing, each is looked at by itself: at entry 1, and at each line that its first entry fits, with no receipt
against it and no more entries than up to where the next line begins. Of files that begin alike, one belongs first where it leads to the `before` of the next line. A file with a notice in it belongs behind what the notice names (section 8.1). A notice in any of the files
given counts for all of them, once the places of the files show that it stands behind what it names. When each file has such a place of its own:

- they follow each other from entry 1 on, and receipts reach into every one but the newest: they were named in the wrong order, "not checked", exit 2, with the right order. When no receipt reaches one of the others, the answer is
  exit 4, with that order and with what is wrong with the one given;
- there are gaps: a file is missing, exit 11. Name the entries that aren't there, those that are unchanged, and what would be changed if these were all of the log's files;
- a file that holds nothing but what another one begins with is an older copy of it. Name it, and look at the others.

One that no receipt reaches and no line notes is placed at entry 1 only when it is the oldest by the files' names, or, when these don't tell, when a receipt contradicts the order given. Elsewhere it is one more file
without a receipt behind the others: older files are asked for, and no gap or other order is named.

Files that are all of the log's, as above, stand where they are.

A file with a change in it that a receipt shows has no place, and the answer stays "changed". Without such lines, another order counts only when it has no contradiction, when receipts reach every file up to the newest, and when it ends with the file that the proof
file is named after. It is looked at without regard to the part that was asked for. When something was changed or is missing in the right order, that comes first (exit 10 or 11), and the order after it; erased entries are named after the order. The part that was asked for is one of the order given, so in another one everything counts. When a receipt contradicts
every order, one in which they are all of the log's files, as above, is the right one all the same: what was changed there comes first. No order is named that wasn't itself looked at
in this way. An order that no receipt contradicts and that isn't an answer for one of these reasons is a further line beside "changed": a file with a change in it can pass for one that comes later.

**Why the line needs no signature.** A receipt fixes the root, and with it, unless two inputs with one SHA-256 are found, both children of
every node down to the leaves. So a root fits only with the true `before` and the true leaves. A false line can hide a good result. It can't make one.
What it can do: when an entry says the same as an earlier one, a line can point to the later one, and a change after the earlier one is then among
the entries that aren't in the files given. The first line says which those are, and the exit code is no pass.

## 10. Several logs from one secret

A service without a lasting disk can derive a log's keys from one secret and the log's name:

```
the seed of the signing key = HMAC-SHA256(key: secret, message: "witness-log/1 signing key" || 0x00 || name)
R                           = HMAC-SHA256(key: secret, message: "witness-log/1 reading key" || 0x00 || name)
```

`secret` is used as its ASCII characters and is not decoded. It is 64 hex characters or at least 43 base64url characters, from a random source: the
log's public key is public, so a weak secret can be guessed. `name` is 1 to 200 bytes of UTF-8 without control characters, used as it stands. Two logs
under one secret need two names. Before the first receipt from a new place, ask the witness for this ID. If it holds a receipt that this file
doesn't extend, send nothing.

## 11. What stays visible

Whoever knows a log ID can read from the public list how many entries the log had, when, and how often it got a receipt. The ID is in every receipt, so
whoever is given one receipt can go on watching this. A receipt's `path` holds hashes of other entries, but without their salts no guess at them can be
confirmed. The witness knows the same and the address that the requests came from. The batches show how many receipts the witness signs, and not for whom.

## 12. What it doesn't show

- **An action, or a whole run, that was never written to the log.** The log still reads as unchanged. Only a count from a second source shows it, such as the
  payment provider's list or the scheduler's.
- Whether an entry is true. The times and names in it are its writer's word.
- An entry between the moment it is written and the witness's next receipt. A tool must be able to say which entries still wait.
- Changes made before an entry's first receipt.
- A second log, or a log started again under a new ID. That is why the ID is handed over on day one.
- **Who wrote a line.** All programs that write one log share its key. If it matters which of several agents wrote an entry, give each agent a log of
  its own.
- **What an erased entry said**, and whether it was erased for a good reason. How long it was stays visible. Copies that somebody has already aren't reached (section 8.1). Better is to keep personal
  details elsewhere, and to put into the log only a hash of them together with a random value that is kept with them. Once both are erased, the hash says nothing, and
  the log reads as before.
- Blank lines, line endings, and everything else about the file that isn't an entry.
- A stolen log key. Whoever holds it can put a false head on record. The witness then refuses the honest log (section 7, `overtaken`). Without a recovery key the thief can also
  end the log and name another. It can't make a
  changed log read as unchanged.
- By one receipt alone: a witness that signs two versions of a log against its own rule. Two receipts from the two versions show it (section 5), and so
  does the whole log.
- What another witness signed under the same ID.
- That a log is still being written: a receipt is no sign of life. A check can say how old the newest one is (section 8, "Silence").
- That the witness lists every receipt that it signed, unless a later one names it.

## 13. Test vectors

The private keys are Ed25519 seeds of 32 equal bytes: 0x01 for the log, 0x02 for the witness, 0x03 for its next key. 0x04 is the key after that. R is the bytes
0x00 to 0x1f. None of them protects anything.

`id` is a header with the `kid` of RFC 8037, appendix A.3. All the others belong to the log with key 0x01 and three entries, of which the witness signed for
the first and then for all three. `reading_key` is for entries 2 and 3, `action` is the receipt for entry 2, `closing` would be its entry 4. `erasure` announces, as
entry 4, that entry 2 is erased, and `proof_lines_after` is what `reading_key` becomes. In `from_secret` the
secret is described, not given.

```json
{
 "id": {
  "header": {
   "type": "witness.log/1",
   "kid": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
   "reading_key_sha256": "sha256:995b397ce060604c2f36329806b2610d55886a29c26592f9aabcc1061fa38f26",
   "recovery_key_sha256": ""
  },
  "log_id": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k/wl1-Btwt3j7JM4BqLRK6UrdwgBXPM9rqdTGXeUz20lDpz38",
  "salt(1)": "f26a57142a32dd40e17d7c7b907cddf81affea53c087453763b409650789f0f0",
  "salt(2)": "9b0d31e4843a56cea5ccc8fc07e17c15ed39a5f90fff3f205744aea975aeb93b",
  "leaf(1, \"a\")": "sha256:1f2e0789137062f8425b972c3995d77ba07e3051775f45f1788dffe85ae385f8"
 },
 "log": {
  "public_key": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
  "header": {
   "type": "witness.log/1",
   "kid": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4",
   "reading_key_sha256": "sha256:995b397ce060604c2f36329806b2610d55886a29c26592f9aabcc1061fa38f26",
   "recovery_key_sha256": ""
  },
  "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "entries": [
   "{\"action\":\"refund\",\"amount\":\"49.00\"}",
   "{\"action\":\"email\",\"to\":\"René\"}",
   "a plain line"
  ],
  "salts": [
   "f26a57142a32dd40e17d7c7b907cddf81affea53c087453763b409650789f0f0",
   "9b0d31e4843a56cea5ccc8fc07e17c15ed39a5f90fff3f205744aea975aeb93b",
   "6e34705fb76aed296cd89992be8a47278fab5bbf3cef8533045a0569276f778b"
  ],
  "leaves": [
   "sha256:d13ed4dba8c62056a266e234742a27dad79ab28d57fdc8a8adb7d15762c9f912",
   "sha256:58285916a1c1ef98cae1f5e80a035d9d8ab541dd846d7aaef11753a3843d80b7",
   "sha256:d3ffdc6078fb362e4d366d499ba3a777f33e487e2bf2d42833ac19ed0ef0aeb0"
  ],
  "root(1)": "sha256:d13ed4dba8c62056a266e234742a27dad79ab28d57fdc8a8adb7d15762c9f912",
  "root(3)": "sha256:f07ad4d69a250f9b8f6adce6c2ed1fe9c9643953cafc82db3b35f2f4d4882705"
 },
 "witness": {
  "name": "witness.example",
  "public_key_id": "witness_test_1",
  "public_key": "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
  "pledge": "sha256:b62e867fa2f33afe62d5d6b1642e1621d543307846b2a57b897e710919b76709"
 },
 "consistency": {
  "from_count": 1,
  "path": [
   "sha256:58285916a1c1ef98cae1f5e80a035d9d8ab541dd846d7aaef11753a3843d80b7",
   "sha256:d3ffdc6078fb362e4d366d499ba3a777f33e487e2bf2d42833ac19ed0ef0aeb0"
  ]
 },
 "checkpoint": {
  "v": "evidence.action/1",
  "type": "checkpoint",
  "session_id": "wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "count": 3,
  "last_entry_hash": "sha256:f07ad4d69a250f9b8f6adce6c2ed1fe9c9643953cafc82db3b35f2f4d4882705",
  "ts": "2027-01-05T10:05:00.000Z",
  "kid": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4",
  "sig": "G3J9rSUyBCHORyuO6ZXsHe3ymbTj0w7sxMqU5Mva73Tj1lUR7iSLZe91sMCITntXQT-4omk8OR7KvGAWkvkMBg"
 },
 "receipts": [
  {
   "type": "witness.checkpoint/1",
   "witness": "witness.example",
   "received_at": "2027-01-05T10:00:01.000Z",
   "kid": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4",
   "session_id": "wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
   "count": "1",
   "last_entry_hash": "sha256:d13ed4dba8c62056a266e234742a27dad79ab28d57fdc8a8adb7d15762c9f912",
   "checkpoint_ts": "2027-01-05T10:00:00.000Z",
   "checkpoint_sha256": "sha256:a250bb2c4659fbe469fe24f6a33e07ff07aa845d72d882eca0d70f91bf7e3531",
   "fork": "false",
   "public_key_id": "witness_test_1",
   "extends_count": "0",
   "extends_receipt_sha256": "",
   "signature": "0a433d7e23253f9058c6755fd59394bc9066d8e52103c3db95158e249fef403d3269c26c14ca955cfa4e64f6251a807035d5c719b5fabcac37e1405d37d9230d"
  },
  {
   "type": "witness.checkpoint/1",
   "witness": "witness.example",
   "received_at": "2027-01-05T10:05:01.000Z",
   "kid": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4",
   "session_id": "wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
   "count": "3",
   "last_entry_hash": "sha256:f07ad4d69a250f9b8f6adce6c2ed1fe9c9643953cafc82db3b35f2f4d4882705",
   "checkpoint_ts": "2027-01-05T10:05:00.000Z",
   "checkpoint_sha256": "sha256:f35de52e3a026db1b069aabaf02cbc145e44c1d03ab1013903db91a9e39c8fb4",
   "fork": "false",
   "public_key_id": "witness_test_1",
   "extends_count": "1",
   "extends_receipt_sha256": "sha256:0c4b3b5955f5b6e1647948d5748861efde64afed864c11f4babb0b77fb16cafa",
   "signature": "4fff615bf62370b3716395d6dc79fb277c8a1170d3fa3177c4d65e92ce0a111105938547db929557561cbc022458cdc20afbc7f3ebf45031f75ace4dcac9b208"
  }
 ],
 "action": {
  "type": "witness.action/1",
  "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "entry": 2,
  "leaf_hash": "sha256:58285916a1c1ef98cae1f5e80a035d9d8ab541dd846d7aaef11753a3843d80b7",
  "path": [
   "sha256:d13ed4dba8c62056a266e234742a27dad79ab28d57fdc8a8adb7d15762c9f912",
   "sha256:d3ffdc6078fb362e4d366d499ba3a777f33e487e2bf2d42833ac19ed0ef0aeb0"
  ],
  "salt": "9b0d31e4843a56cea5ccc8fc07e17c15ed39a5f90fff3f205744aea975aeb93b",
  "entry_text": "{\"action\":\"email\",\"to\":\"René\"}",
  "witness_receipt": {
   "type": "witness.checkpoint/1",
   "witness": "witness.example",
   "received_at": "2027-01-05T10:05:01.000Z",
   "kid": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4",
   "session_id": "wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
   "count": "3",
   "last_entry_hash": "sha256:f07ad4d69a250f9b8f6adce6c2ed1fe9c9643953cafc82db3b35f2f4d4882705",
   "checkpoint_ts": "2027-01-05T10:05:00.000Z",
   "checkpoint_sha256": "sha256:f35de52e3a026db1b069aabaf02cbc145e44c1d03ab1013903db91a9e39c8fb4",
   "fork": "false",
   "public_key_id": "witness_test_1",
   "extends_count": "1",
   "extends_receipt_sha256": "sha256:0c4b3b5955f5b6e1647948d5748861efde64afed864c11f4babb0b77fb16cafa",
   "signature": "4fff615bf62370b3716395d6dc79fb277c8a1170d3fa3177c4d65e92ce0a111105938547db929557561cbc022458cdc20afbc7f3ebf45031f75ace4dcac9b208"
  }
 },
 "reading_key": {
  "type": "witness.reading-key/1",
  "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "from": "2",
  "through": "3",
  "keys": [
   {
    "from": "2",
    "entries": "1",
    "key": "9b0d31e4843a56cea5ccc8fc07e17c15ed39a5f90fff3f205744aea975aeb93b"
   },
   {
    "from": "3",
    "entries": "1",
    "key": "6e34705fb76aed296cd89992be8a47278fab5bbf3cef8533045a0569276f778b"
   }
  ],
  "public_key": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
  "signature": "2097958ec2685ac0b266e5351395e8349a98efeeb20820d6536cac94c9da6d93645df914b9d357b38f74c4fe981c01fb091f6db4c95047f79d532d7171c39100"
 },
 "file": {
  "type": "witness.file/1",
  "first": "3",
  "before": [
   "sha256:48b8195a14b8061cc50af277abe0b96bd6004911f420260a0225beb9ab307137"
  ],
  "first_leaf": "sha256:d3ffdc6078fb362e4d366d499ba3a777f33e487e2bf2d42833ac19ed0ef0aeb0",
  "name": "agent.log"
 },
 "erasure": {
  "erased": [
   {
    "entry": "2",
    "leaf_hash": "sha256:58285916a1c1ef98cae1f5e80a035d9d8ab541dd846d7aaef11753a3843d80b7",
    "reason": "request"
   }
  ],
  "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "public_key": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
  "signature": "3ad8d1fd6ce27328221b02b1db1deb46944de4edf3c0fa30e5776bbc6a7fbe3c5d1cfafb408ca2958bd98c6f4aa6844bef8f3fc67824d0bd4e98c10555f9f302",
  "type": "witness.erasure/1"
 },
 "proof_lines_after": [
  {
   "erased": [
    {
     "entry": "2",
     "leaf_hash": "sha256:58285916a1c1ef98cae1f5e80a035d9d8ab541dd846d7aaef11753a3843d80b7",
     "reason": "request"
    }
   ],
   "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
   "public_key": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
   "signature": "3ad8d1fd6ce27328221b02b1db1deb46944de4edf3c0fa30e5776bbc6a7fbe3c5d1cfafb408ca2958bd98c6f4aa6844bef8f3fc67824d0bd4e98c10555f9f302",
   "type": "witness.erasure/1"
  },
  {
   "type": "witness.reading-key/1",
   "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
   "from": "3",
   "through": "3",
   "keys": [
    {
     "from": "3",
     "entries": "1",
     "key": "6e34705fb76aed296cd89992be8a47278fab5bbf3cef8533045a0569276f778b"
    }
   ],
   "public_key": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
   "signature": "819f64de0a94045d203a56ad1921ace742c3ee4a04c3f3f07d539bcb81044ae62baebbd23efe37fda3a0100329093bb5c9dd369b33aea6a9f589ddf409039808"
  }
 ],
 "closing": {
  "entry": "4",
  "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "public_key": "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c",
  "signature": "f33fc97ef494f9299df3cc0c535076e3a3fb9aa13a9c96bd1ef30ad141cdeac038f2b8d0cb74084429c0d58749d49c6bb3dfcfca15c0de695312ce848306a40c",
  "successor": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k/wl1-Btwt3j7JM4BqLRK6UrdwgBXPM9rqdTGXeUz20lDpz38",
  "type": "witness.successor/1"
 },
 "opening": {
  "entries": "3",
  "log_id": "UDDReOZl1ipXAfp9wYsm13sDBMK5og--QWdBjzuf6o4/wl1-GOO1gpJ4t9MNrh7ySsMy-H2ERamxl9byafrcojApRqw",
  "reason": "overtaken",
  "receipt_sha256": "sha256:626f5c181d57134821b70653bd3cd4710633d329d4cf473de4fe87f52a9fc872",
  "root": "sha256:f07ad4d69a250f9b8f6adce6c2ed1fe9c9643953cafc82db3b35f2f4d4882705",
  "type": "witness.predecessor/1"
 },
 "handover": {
  "type": "witness.key-handover/1",
  "witness": "witness.example",
  "sequence": "1",
  "previous_handover_sha256": "",
  "from_key_id": "witness_test_1",
  "from_key": "8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394",
  "to_key_id": "witness_test_2",
  "to_key": "ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1",
  "algorithm": "ed25519",
  "reason": "planned",
  "effective_at": "2027-03-10T00:00:00.000Z",
  "last_batch": "0",
  "last_batch_sha256": "",
  "next_key_sha256": "sha256:c5b940ed3f65c391965de8295fc5d25f474fa57b48d36eb10ad363b8539c1b79",
  "from_signature": "e1a93fead9d0e87f821ba6be2a30419a1c1913ee6afd1732e5fdb11701bb445ddea41e1f134ec39086b37ba7128c05798f9a84ddaf57f956e5f9c9d7638a7000",
  "signature": "7a58eecd31e14e94b22e765ebfd621073275a83101d2c346c4f04395ab323f8e5a8339384d7255e1a36bd1212720386bfdb1808fe7a9d72b8eb1862376ead60e"
 },
 "from_secret": {
  "secret": "the character \"0\", 64 times",
  "name": "agent.log",
  "log_id": "ojiWHiduNg7yiRuxzFTzvyp8oxuMSIcsGzyumz3Igds/wl1-LK_wJAVNw9_B16HWmehrk-1BnSIiE9boXZYTmcAfrUc"
 }
}
```
