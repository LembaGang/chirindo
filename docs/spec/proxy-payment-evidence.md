# Proxy payment evidence: what the gate records about an x402 paid tool call (B-525)

Status: implemented on the stdio proxy (`src/proxy.ts`). Applies to receipts
written by `chirindo proxy` only. Streamable HTTP and SSE proxying are not
covered (stdio only). The evidence below was built and tested from synthetic
fixtures shaped after the x402 MCP payment wrapper and transport spec, not from
a live capture.

## 1. What a proxy receipt is

The gate runs on the client's host and signs with the identity in its `--dir`.
In an x402 MCP call the downstream server is the seller. A proxy receipt is a
**buyer-side commitment** and is **single-party**: the gate signs it, and the
seller signs nothing in it. It records what the buyer's gate forwarded and what
came back to it. No field claims settlement, delivery or correctness.

## 2. New members of an `mcp_call` event

Each is OPTIONAL and is a member only when set, so a receipt without them has
the bytes it had before B-525.

| Member | On | Value |
|---|---|---|
| `payment_hash` | allowed calls whose request carried an own `params._meta["x402/payment"]` | `"sha256:"` + hex(SHA-256(UTF-8 of `jcs(v)`)), `v` the member's value, whatever it is (null included) |
| `x402_status` | allowed calls whose answer matched a row of section 6 | one of `payment_required`, `settle_reported_success`, `settle_reported_failure`, `indeterminate` |
| `error_hash` | allowed calls answered with a JSON-RPC error, where section 5 allows | `"sha256:"` + hex(SHA-256(JCS of the `error` member)) |

`payment_hash` and `x402_status` are kept out of `request_commitment`, which
still covers `{class, server, tool, args_hash}` only: a paid and an unpaid call
with the same server, tool and arguments have the same commitment.

## 3. Outcomes on a proxy receipt

- **"executed"**: allowed, forwarded, and answered with a JSON-RPC `result`. It
  does not mean the tool ran: an `isError` result, including a PaymentRequired
  answer that the seller returns before its handler runs, is "executed".
- **"errored"**: **the downstream answered with a JSON-RPC error, or with an
  answer the gate could not accept; the gate does not know whether the tool
  ran.** A -32601 or -32602 error, or an x402 402 / -32042 challenge, means the
  tool did not run; an answer the gate could not accept says nothing reliable
  either way. This is narrower than the recorder's own wording for "errored"
  ("the action ran and threw"), and the vendored record type carries a fork
  note saying so.
- **"denied"**: refused by policy or by the gate's line rules; never forwarded.

"errored" is set only from an explicit input written by the proxy, never from
an absent result: the purchase check and the trial recorder still write allow
receipts with no result as "executed".

An "errored" receipt with no `error_hash` is one of: an unusable-answer close
(section 7 L5), or a JSON-RPC error whose line failed the strict parse, or whose
`error` holds a non-finite number or nests past 128 levels. The receipt bytes do
not say which; the gate's stderr line does.

## 4. `payment_hash`

Computed before the call is forwarded, from the value that passed the gate's
whole-line duplicate-member, unsafe-integer, non-finite and depth checks. A
payment value that cannot be canonicalized makes the gate refuse the call with
-32600 ("Invalid Request: the x402 payment in _meta cannot be canonicalized for
its receipt"), never forward it.

Only allowed receipts carry it, including unusable-answer closes. Policy-deny
and refusal receipts never do, because the gate stores no preimage for a call it
did not forward (a stored, never-sent authorization would be one more copy of a
still-submittable payment). So **the absence of `payment_hash` does not mean no
payment was offered**: deny and refusal receipts never carry it.

The gate's stderr `ALLOW` line carries `payment_hash=<hash>` for every forwarded
paid call, so a call that never gets an answer can still be reconciled from the
log.

## 5. `error_hash`

Present only for a JSON-RPC error answer whose line passes the strict parse (no
duplicate member anywhere, no integer outside the safe range), whose `error`
holds no non-finite number, and whose `error` does not nest past 128 levels.
There is no raw-bytes fallback. `error_hash` is not an output commitment: the
delivery verdict keys on `result_hash` only, and `error_hash` never stands in for
it (docs/spec/delivery-proof.md sections 4 and 5).

## 6. `x402_status`

### 6.1 Labels

Each names what the downstream's answer **reported**, never what happened to
money. "Paid" below means the request carried an own `_meta["x402/payment"]`
member, any value.

- `payment_required`: the answer carried a PaymentRequired-shaped object and no
  settle response.
- `settle_reported_success`: a non-error result whose
  `result._meta["x402/payment-response"]` reports `success: true`, on a paid call.
- `settle_reported_failure`: a settle response reporting `success: false`, on a
  paid call.
- `indeterminate`: settle signals the bytes cannot resolve to one of the above
  without a false statement.
- Absent: no x402 signal recognised, the answer failed the strict parse, the
  derivation threw (caught; one stderr line), or the call was closed as unusable.

### 6.2 Tests (all on the strict parse of the answer line)

- **PR(v)**: `v` is a plain object with own `x402Version` and an own `accepts`
  that is an array.
- **PR in a result**: `result.isError === true` and PR(`result.structuredContent`),
  or `result.content[0]` is a text item whose `text` strict-parses to PR (a text
  that does not parse gives no signal).
- **PR in a JSON-RPC error**: `error.message` is a string and either `code` 402
  with PR(`error.data`), or `code` -32042 with PR(`error.data`) or
  PR(`error.data.x402`).
- **Settle members**: M = own `result._meta["x402/payment-response"]` when `_meta`
  is a plain object; S = own `result.structuredContent["x402/payment-response"]`
  only when `result.isError === true`. Well-formed: a plain object with an own
  boolean `success`.

### 6.3 Precedence (first match wins)

1. The strict parse threw: absent.
2. A JSON-RPC error answer: `payment_required` if PR in the error, else absent.
3. `result` is not a plain object: absent.
4. M or S present, and any present one not well-formed, or both present with
   different `success`: `indeterminate`.
5. M or S present and not paid: `indeterminate`.
6. A present settle member has `success === false`: `settle_reported_failure`.
7. A present settle member has `success === true` and `result.isError === true`:
   `indeterminate`.
8. M has `success === true`: `settle_reported_success`.
9. PR in the result: `payment_required`.
10. Otherwise absent.

### 6.4 The table

| Row | Answer shape | paid | x402_status | outcome | error_hash |
|---|---|---|---|---|---|
| T1 | result, isError not true, no M | no | absent | executed | absent |
| T2 | result, isError not true, no M | yes | absent | executed | absent |
| T3 | result, isError not true, M well-formed, success true | yes | settle_reported_success | executed | absent |
| T4 | result with M or S, well-formed | no | indeterminate | executed | absent |
| T5 | result, isError true, PR, no M or S | no | payment_required | executed | absent |
| T6 | as T5 | yes | payment_required | executed | absent |
| T7 | result, isError true, S or M well-formed with success false | yes | settle_reported_failure | executed | absent |
| T8 | as T7 | no | indeterminate | executed | absent |
| T9 | result, isError true, M (or S) well-formed, success true | yes | indeterminate | executed | absent |
| T10 | M or S not well-formed, or M and S disagree | either | indeterminate | executed | absent |
| T11 | result, isError true, no PR, no M or S | either | absent | executed | absent |
| T12 | JSON-RPC error, PR in the error | either | payment_required | errored | present |
| T13 | JSON-RPC error, no PR | either | absent | errored | present |
| T14 | result answer whose line fails the strict parse | either | absent | executed | absent |
| T15 | error answer whose line fails the strict parse | either | absent | errored | absent |
| T16 | JSON-RPC error whose `error` holds a non-finite number or nests past 128 levels | either | per step 2 | errored | absent |

`result_hash` is over the whole `result` value for every result answer, as before
B-525 (and still over the lenient parse of the line, section 9).

### 6.5 Reading `payment_hash` with `x402_status`

- `payment_required` without `payment_hash`: the seller asked for payment.
- `payment_required` with `payment_hash`: the seller answered a request that
  carried a payment member with PaymentRequired. Causes include a value that is
  not a payment payload, an invalid or unmatched payment, a hook block and a
  failed settlement; the bytes do not tell which. It does not say no money moved.
- `settle_reported_failure`: the seller reported `success: false`. It does not
  say no money moved: an abort after settlement keeps the on-chain transaction,
  and an escrow flow can take a deposit before the handler.
- `settle_reported_success`: the seller reported `success: true` on a non-error
  result. The gate does not check the transaction, which is inside `result_hash`.
- `indeterminate`: rows T4, T8, T9, T10.
- `payment_hash` with no `x402_status`: the gate recognised no x402 signal, the
  answer failed the strict parse, the derivation threw, or the call was closed as
  unusable (stderr says which). It does not mean the seller reported nothing: one
  duplicate member anywhere in the line, tool content included, removes the label.

## 7. Response-line rules

Applied to each downstream line, in order. "Own member" tests use the lenient
JSON.parse of the line.

- **L1.** The line is not JSON to JSON.parse: relayed as is.
- **L2.** No pending call has its id, and it is not an L8 drop (a JSON array line
  included): relayed as is.
- **L3. Downstream request.** A pending id, an own `method`, and neither `result`
  nor `error`: a request from the server (sampling, say). Relayed; the call stays
  pending; no receipt at this line.
- **L4. The answer.** A pending id, no own `method`, exactly one of `result` or
  `error`, and an `error` that is a plain object. The call is closed with its
  ALLOW receipt (section 6) and the line is relayed.
- **L5. An answer the gate could not accept.** A pending id and neither L3 nor
  L4: `method` with `result` or `error`; both `result` and `error` (including
  `"error": null`); neither (with no `method`); or a non-object `error`. The call
  was forwarded and may have run and been paid for, so it is closed fail-closed:
  an ALLOW receipt with outcome "errored", no `result_hash`, no `error_hash`, no
  `x402_status`, and `payment_hash` with its sidecar line when paid. The line is
  **not** relayed; the client gets the withheld answer below; the id enters the
  closed-id set (L8).
- **L6.** For L4 only, the evidence (section 6, and `error_hash` eligibility) is
  derived in one guarded call before the pending entry is deleted; a throw there
  leaves the receipt without `x402_status` (and, for an error, without
  `error_hash`), never without a receipt.
- **L7. Receipt failure.** If the receipt for an L4 answer cannot be written
  (including a sidecar write failure), the line is not relayed and the client
  gets the withheld answer with the reason "gate receipt could not be written".

**The withheld answer** is a JSON-RPC `result` with `isError: true` and one text
item:

```
[gate withheld] this call was forwarded to the server and may have run and may have been paid for; do not assume it did not run. <reason>; result withheld (fail-closed)
```

with `<reason>` one of "the server's answer was not a JSON-RPC response" (L5,
receipt written), "the server's answer was not a JSON-RPC response and the gate
receipt could not be written" (L5, receipt not written), and "gate receipt could
not be written" (L4, receipt not written). It never says "[gate denied]": an agent
that reads "denied" as "did not run" may call again, and an x402 client then
probes unpaid and pays a second time. A policy deny, which is never forwarded,
still answers "[gate denied] ...".

- **L8. Closed ids.** The gate keeps the ids it closed under L5, with the time of
  each close: at most **1024** ids (oldest evicted first) and each for **15
  minutes** after its close, measured on a monotonic clock and applied lazily on
  every lookup and insert. While an id is held:
  - a downstream line under it is relayed only if it is a downstream request (own
    `method`, neither `result` nor `error`); every other line, `method` plus
    `result` and `method` plus `error` included, is dropped: not relayed, no
    receipt, one stderr line naming the id, the shape and how long after the close
    it came;
  - a client `tools/call` reusing it is refused with -32600 and a DENY receipt,
    not forwarded; any other client request reusing it gets -32600 with no
    receipt; a client response (no `method`) is not affected. MCP forbids reusing
    a request id within a session, so a client that follows MCP never meets this.
  After age-out or eviction a late line falls back to L2 and is relayed raw.

## 8. The payment-preimage sidecar

- Path: `x402-preimages/` beside the chain file (created with mode 0700), file
  `<chain file name>.x402.ndjson` (appended with mode 0600). Modes apply only
  where the OS honours them (not on Windows) and only at creation.
- One line per allowed receipt that carries `payment_hash`:
  `{"format":"chirindo-x402-preimage/1","seq":<n>,"entry_hash":"sha256:...","session_id":"...","payment_hash":"sha256:...","payment_jcs":"<jcs(v)>"}`.
- **Order.** The line is written after the receipt is signed and before it is
  appended. If the append then fails, or the process dies, the line is an orphan:
  its `entry_hash` matches no record, and the next receipt reuses its `seq`.
- **Newline guard.** Neither file is fsynced. Before each append, if the
  sidecar's last byte is not "\n", one "\n" is appended first (and one stderr line
  says so); no byte is ever removed. A torn fragment then stands as its own line,
  which readers skip; a complete line that lost only its "\n" stays a matching
  line.
- **Failure.** Any sidecar error means no receipt is appended; the result is
  withheld (section 7 L7) and the stderr line names the sidecar path, the errno and
  `payment_hash`.
- **Reader rule.** Skip every line that does not parse as a JSON object. For a
  record with `event.payment_hash`, the matching lines are those with its `seq`
  and `entry_hash == sha256(JCS(record without sig))`. Every matching line must
  give the same `payment_jcs`; `"sha256:" + hex(sha256(UTF-8 of payment_jcs))`
  must equal the record's `payment_hash`; and `jcs(JSON.parse(payment_jcs))` must
  equal `payment_jcs`. An orphan and its retry can be byte-identical; both match.
- **Never leaves the machine.** The witness POST carries only the checkpoint and
  the gate's public key; no code reads the sidecar.

## 9. Honest limits

1. Proxy receipts are buyer-side commitments and single-party. They carry no
   `x402_payment_ref` in this build, so `chirindo verify` reports delivery "none"
   for them.
2. `payment_hash` commits to the value of `_meta["x402/payment"]`, valid payment
   or not.
3. `_meta` is not checked for case variants or `"__proto__"`, so a payment under
   another key is not hashed.
4. `x402_status` is the gate's reading of the answer under section 6, not proof;
   read it with section 6.5.
5. "executed" means allowed, forwarded and answered with a `result`, not that the
   tool ran.
6. "errored" means the downstream answered with a JSON-RPC error, or with an
   answer the gate could not accept; the gate does not know whether the tool ran.
7. `result_hash` commits to what came back, not to its correctness, and is still
   over the lenient JSON.parse of the line (duplicate members can give the client
   one value and the gate another).
8. The sidecar holds the full value of `_meta["x402/payment"]` for each allowed
   call that carried it and whose receipt was written. For the `exact` EVM scheme
   that is a signed EIP-3009 authorization with `validBefore`: anyone who reads
   the file can submit it before then, including for a payment the seller rejected
   or failed to settle. The file is a store of still-submittable payment
   authorizations and is the operator's to protect.
9. A lone-surrogate string passes JSON.parse and is canonicalized as a `\uXXXX`
   escape (`jcs("\ud800")` is the 8-character text `"\ud800"`); a strict I-JSON
   verifier in another language may reject such a value. This applies to
   `args_hash`, `payment_hash` and `error_hash`.
10. Only calls through the stdio proxy are recorded; HTTP payments a tool makes
    inside its handler appear only inside `result_hash`.
11. The new members are not in draft-msebenzi-evidence-action-00.
12. **What the seller (the downstream) can make the gate do.** It controls its
    answers, so it can:
    - close any call as "errored" with no `result_hash` and no `error_hash`, and
      have the result withheld from the agent, by sending an L5 line; the receipt
      is still written, with `payment_hash` and its sidecar line when paid. A
      server that always puts a second member beside `result` (for example
      `"error": null`) would have every call closed this way: the evidence stays
      correct, and the server becomes unusable behind the gate;
    - remove `x402_status` from any answer, and `error_hash` from any error
      answer, with one duplicate member or unsafe integer anywhere in the line, or
      a non-finite number or deep nesting in `error`;
    - choose which label appears, since every label reports what the answer says;
    - leave a forwarded call with no receipt and no sidecar line by never
      answering, exiting, answering inside a JSON array, or answering under
      another id;
    - send a line JSON.parse rejects but a lenient client parser reads as an
      answer (a `NaN` literal, say); it is relayed raw with no receipt and the call
      stays pending;
    - after an L5 close, send the real answer under the closed id, with or without
      an added `method`: the gate drops it within 15 minutes of the close and while
      the id is among the last 1024 closed; after that it is relayed raw with no
      receipt;
    - by closing calls, make the gate refuse a client request that reuses a closed
      id until the id ages out or is evicted;
    - after an L4 close, send a second answer under the same id: it is relayed raw
      with no receipt;
    - make `result_hash`'s preimage differ from what the client parses, through
      duplicate members.
    None of these makes a label or hash false; each removes evidence, withholds a
    result or relays bytes without a receipt, and the stderr line says which rule
    fired where one did.
13. A forwarded call that never gets a receipt leaves its `payment_hash` in the
    `ALLOW` stderr line only, and its value only in memory and with the
    downstream. Such a call stays pending until the proxy exits; pending calls
    have no cap or age-out.

## 10. Conformance

`conformance/vectors-v1.json` section `b525_proxy_receipts` holds two authentic
receipts (a T13 error answer and a T3 paid call), signed with a key derived from a
public test seed; `conformance/verify-harness/check-vectors.mjs` checks them and
`export-b525-chain.mjs` writes them as a chain `chirindo verify` reads.
