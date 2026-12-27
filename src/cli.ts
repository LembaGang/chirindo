#!/usr/bin/env node
// chirindo — fail-closed cryptographic gate at the MCP tools/call boundary.
//
// Subcommands:
//   chirindo init [--dir <path>]
//       Generate the gate's signing identity (reuses recorder's runInit).
//
//   chirindo proxy --policy <file> --server-label <name> \
//                  [--allow-nonstandard-tool-names] \
//                  -- <downstream-command> [<args>...]
//       Launch the proxy: spawn the downstream MCP server, mediate every
//       JSON-RPC frame, enforce policy at tools/call. Run by the MCP client
//       (e.g. Claude Desktop) as its configured MCP server.
//
//   chirindo checkpoint <chain-file> [--dir <path>] [--witness <base-url>]
//                       [--witness-account-key-file <path>]
//       Sign a checkpoint over the chain head into <chain>.witness.ndjson and
//       optionally have a witness countersign it (WITNESS_SPEC v0.5).
//
//   chirindo verify <chain-file> [--key <identity.json> | --jwks <url>]
//                                [--max-skew-ms <ms>]
//                                [--witness <base-url> | --witness-file <f>]
//       Independently verify a chain file. Re-exports the recorder's
//       verifier — same engine, same VALID/TAMPERED/UNRESOLVED output,
//       same exit codes. Lets a stranger close the loop with ONLY chirindo
//       installed.
//
//   chirindo witness <log> [--follow] | id | record | receipt | check | verify | evidence |
//                    successor | keepers | batches | mcp
//       An outside signed receipt for every entry of any log file or database
//       table (src/witness-log, docs/spec/witness-log-1.md).
//
//   chirindo witness-serve [--port <n>] [--host <addr>] [--data <dir>]
//                          [--name <witness-name>] [--key-id <id>]
//       Run the reference witness (src/reference-witness): a checkpoint
//       witness anyone can run, so an issuer can require two witnesses run by
//       different parties. Prints its key id and public key.
//
//   chirindo trial-recorder --dir <path> --server-label <name> [--port <n>]
//                           [--host 127.0.0.1|::1] [--token-file <file>] ...
//       The trial recorder as a loopback HTTP endpoint (src/trial/http.ts).
//
//   chirindo trial-erase --dir <path> (--args-hash <h> | --order-ref <ref>)
//       Remove retained arguments; chains and sidecars are never touched.
//
//   chirindo purchase-check --dir <path> --token-file <file> [--port <n>]
//                           [--host 127.0.0.1|::1] ...
//       The purchase check as a loopback HTTP endpoint (src/purchase/http.ts).
//
// Identity defaults to ./.gate/identity.json + ./.gate/private-key.pem.
// Chain receipts default to ./.gate/sessions/<session-id>.jsonl.

import { randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import {
  DEFAULT_JWKS_URL,
  IDENTITY_FILENAME,
  JWKS_URL_ENV_VAR,
  PRIVATE_KEY_FILENAME,
  buildJwk,
  buildJwks,
  formatVerifyResult,
  loadFullIdentity,
  readChainFile,
  readIdentityFile,
  runInit,
  runVerify,
  strictJsonParse,
} from "./vendor/recorder/index.js";
import { PolicyLoadError, loadPolicy } from "./policy.js";
import {
  checkPolicyDigestsOfChain,
  formatPolicyDigestReport,
  type SuppliedPolicy,
} from "./policy-digest.js";
import { runProxy, spawnRealDownstream, type DownstreamProcess } from "./proxy.js";
import { appendSidecarLine, buildCheckpoint } from "./checkpoint.js";
import {
  DEFAULT_WITNESS_KEY_ID,
  DEFAULT_WITNESS_NAME,
  checkWitnessBaseUrl,
  isWitnessAccountKey,
  upgradeHintLine,
  parseWitnessKeyArg,
  readSidecar,
  sidecarPathFor,
  verifyAgainstWitness,
  witnessCheckpoint,
  witnessPubFromRaw,
  type WitnessPub,
  type WitnessTarget,
} from "./witness.js";
import { openTrialRecorder } from "./trial/recorder.js";
import { createTrialServer } from "./trial/http.js";
import { eraseRetained, sha256Tagged } from "./trial/files.js";
import { PRINTABLE_256 } from "./trial/rules.js";
import { openPurchaseCheck } from "./purchase/check.js";
import { createPurchaseServer } from "./purchase/http.js";
import { OTEL_RECEIVER_FLAGS, runOtelReceiverCli } from "./otel/command.js";
import { DEFAULT_PAYMENT_KEYS_URL, verifyPaymentAttestation, type PaymentKey } from "./payment.js";
import { buildIssuerPack, checkIssuerPack, type Selection, type WitnessMode } from "./issuer/pack.js";
import { formatIssuerProofResult, verifyIssuerProof, type ProofWitnessKey } from "./issuer-records/proof.js";
import { DEFAULT_REFERENCE_NAME, startReferenceWitness } from "./reference-witness/node.js";
import { formatKeyProofResult, verifyKeyProof } from "./issuer-records/key-proof.js";
import { GATE_VERSION } from "./version.js";
import { WITNESS_BOOLEAN_FLAGS, WITNESS_USAGE, runWitnessCli } from "./witness-log/command.js";

// The Evidence plan key for the witness (v0.5) may come from this variable;
// --witness-account-key-file takes precedence over it.
const WITNESS_ACCOUNT_KEY_ENV = "CHIRINDO_WITNESS_ACCOUNT_KEY";

// Clean shutdown waits at most this long for the final witness POST.
const SHUTDOWN_WITNESS_WAIT_MS = 5_000;
const DATA_DIR = ".gate";
const TRIAL_DEFAULT_PORT = 7419;
const PURCHASE_DEFAULT_PORT = 7420;

function helpText(): string {
  return `chirindo: an outside witness for any log, and a fail-closed gate for MCP tool calls

A witness for any log (one entry per line):
  chirindo witness <log> --follow            watch the log; each new entry gets a signed receipt from a third party
  chirindo witness <log>                     one receipt that covers every entry so far
  chirindo witness check <log> --id <ID>     compare a log with what the witness saw
  chirindo witness mcp <log>                 the same as tools an agent can call
  All its commands: chirindo witness --help. One of them: chirindo witness check --help
  It can't see an action, or a whole run, that was never logged. Compare the numbers with a second source, such as your payment provider's list.

Everything else, one command: chirindo <command> --help. The version: chirindo --version

Usage:
  chirindo init        [--dir <path>]
  chirindo export-jwks [--dir <path>] [--out <file>]
  chirindo proxy       --policy <file> --server-label <name>
                       [--dir <path>] [--chain <file>] [--session-id <id>]
                       [--jwks-uri <https-url>]
                       [--checkpoint-every <N>] [--witness <base-url>]
                       [--witness-key <hex|jwk-file>] [--witness-name <name>]
                       [--witness-account-key-file <path>]
                       [--allow-nonstandard-tool-names]
                       -- <downstream-command> [<args>...]
  chirindo checkpoint  <chain-file> [--dir <path>] [--witness <base-url>]
                       [--witness-key <hex|jwk-file>] [--witness-name <name>]
                       [--witness-account-key-file <path>]
  chirindo verify      <chain-file> [--key <identity.json> | --jwks [<url>]]
                       [--expect-thumbprint <tp>]... [--trust-file <file>]
                       [--max-skew-ms <ms>] [--allow-unproven-delivery]
                       [--witness <base-url> | --witness-file <sidecar>]
                       [--witness-key <hex|jwk-file>] [--witness-key-id <id>]
                       [--witness-name <name>] [--policy <policy.json>]...
  chirindo trial-recorder --server-label <name> [--dir <path>]
                       [--port <n>] [--host 127.0.0.1|::1] [--token-file <file>]
                       [--jwks-uri <https-url>] [--witness <base-url>]
                       [--witness-key <hex|jwk-file>] [--witness-name <name>]
                       [--witness-account-key-file <path>]
  chirindo otel-receiver [--dir <path>] [--port <n>] [--token-file <file>]
                       [--forward <http(s)-url>] [--no-retain]
                       [--no-witness | --witness <base-url> --witness-key <hex|jwk-file>
                        [--witness-name <name>]] [--account-key-file <path>]
                       [--checkpoint-interval <seconds>]
  chirindo trial-erase [--dir <path>] (--args-hash <sha256:hex> | --order-ref <ref>)
  chirindo purchase-check --token-file <file> [--dir <path>]
                       [--port <n>] [--host 127.0.0.1|::1] [--server-label <name>]
                       [--jwks-uri <https-url>] [--witness <base-url>]
                       [--witness-key <hex|jwk-file>] [--witness-name <name>]
                       [--witness-account-key-file <path>]
  chirindo issuer-pack --dir <purchase-check-dir> --out <pack.zip>
                       (--from <Z-instant> --to <Z-instant> | --order-ref <merchant>:<order_ref>
                        | --instruction <sha256:hex>)
                       --instructions-dir <dir> --request-file <request.json>
                       --consent-file <consent.json> [--consent-missing-ok]
                       --provider-key <pkcs8-pem> [--charge-file <stated-charge.json>]
                       [--key <identity.json> | --jwks <https-url>]
                       [--witness <base-url> --witness-key <hex|jwk-file> --witness-name <name>
                        | --witness-file-only --witness-key <hex|jwk-file> [--witness-name <name>]]
                       [--now <Z-instant>] [--allow-failed] [--same-party]
                       [--grant-issuers <issuers.json>] [--grant-required-scope <scope>]
                       [--grant-key-proofs <dir>]
  chirindo issuer-pack-check <pack.zip> [--expect-thumbprint <thumbprint>]...
                       [--expect-grant-issuer-thumbprint <thumbprint>]...
                       [--expect-key-history-observer <thumbprint>]...
                       [--key-history-witness-key <hex|jwk-file>
                        [--key-history-witness-name <name>] [--key-history-witness <base-url>]]
                       [--require-grant-key-history] [--json]
  chirindo issuer-proof-check <bundle.json> [--expect-thumbprint <tp>]
                       [--witness-key <hex|jwk-file>]... [--witness <base-url>]...
                       [--witness-name <name>]... [--require <k>] [--offline] [--json]
  chirindo witness-serve [--port <n>] [--host <addr>] [--data <dir>]
                       [--name <witness-name>] [--key-id <id>]
  chirindo key-history-check <proof.json> [--expect-thumbprint <observer-tp>]
                       [--witness-key <hex|jwk-file>]... [--witness <base-url>]...
                       [--witness-name <name>]... [--require <k>] [--offline] [--json]
  chirindo payment verify <attestation.json> --rpc <url> [--rpc <url2>]
                       --pay-to <0x-address> [--receipt <file>]
                       [--keys <file|https-url>] [--json]

Defaults:
  data dir = ./${DATA_DIR}/
  identity = <data-dir>/${IDENTITY_FILENAME}
  chain    = <data-dir>/sessions/<session-id>.jsonl
  session-id = random UUID v4
  --key    = <data-dir>/${IDENTITY_FILENAME}
  --jwks   = $${JWKS_URL_ENV_VAR} or ${DEFAULT_JWKS_URL}
  --out    (export-jwks) = <data-dir>/jwks.json
  --port   (trial-recorder) = ${TRIAL_DEFAULT_PORT}, on --host 127.0.0.1
  --port   (purchase-check) = ${PURCHASE_DEFAULT_PORT}, on --host 127.0.0.1

Every command:
  chirindo <command> --help (or -h) prints that command's usage and exits 0;
  it reads, writes, binds and sends nothing. A flag the command does not read,
  an argument beyond the ones its usage names (verify takes one <chain-file>:
  a policy goes in --policy <file>), and any argument after -- are refused
  with exit 2, naming it, before anything else is done. Only proxy takes
  arguments after --: its downstream command.

Trial recorder:
  trial-recorder records agent carts over POST /record, /await and /gap on a
  loopback address (GET /health); it prints {"listening":"<url>"} once bound.
  Call http://127.0.0.1:<port>, not localhost: the Host header must name the
  bound address and port. Without --token-file any process on this host can
  call it. trial-erase removes the retained arguments for an args_hash or an
  order reference and prints one JSON line per file removed, then
  {"removed_count": N}.

OpenTelemetry receiver:
  otel-receiver takes OTLP/HTTP exports (protobuf or JSON, optional gzip) on
  POST /v1/traces at 127.0.0.1, and at ::1 when this machine has it, port
  4318 by default, and writes one signed tool_call record (decision
  observed) per span to <data-dir>/otel/chains/<session>.jsonl, which
  chirindo verify reads. Point the SDK at http://localhost:4318 with
  OTEL_EXPORTER_OTLP_PROTOCOL=http/protobuf (it serves OTLP/HTTP, not gRPC).
  /v1/metrics and /v1/logs are answered and discarded, or sent on unchanged
  with --forward. Beside the chain, <session>.retained.ndjson keeps each
  span whole, in plain text, with every attribute the SDK recorded (tool
  arguments included), so each args_hash can be recomputed; --no-retain keeps
  hashes only. Refused requests go to <data-dir>/otel/gaps.ndjson. Requests
  from web pages (an Origin header) are refused; without --token-file any
  process on this host can add records. It creates the signing key on first
  start.
  It sends checkpoints of the chain head to a witness, by default Headless
  Oracle (https://api.headlessoracle.com, its key key_2026_v1 pinned): the
  head hash, the record count, a timestamp and the session id, with the
  receiver's key id, public key and signature; never a record's content.
  At most one every 120 s while records arrive with an account key
  (--account-key-file; --checkpoint-interval 40 to 900), every 900 s
  without one; 10 s after the records stop, but never sooner than one
  interval after the last; and one at shutdown (10 s at most). A refusal
  for the key, plan, payment, quota or capacity stops sending until 00:00
  UTC; nothing is paid. Outcomes go to <session>.jsonl.witness.ndjson
  (chirindo verify --witness-file). --no-witness sends nothing.

Checking a paid checkpoint:
  payment verify checks a witness payment attestation
  (witness-payment-attestation/0.1) against the chain itself: the Ed25519
  signature against the witness key set (--keys, default
  ${DEFAULT_PAYMENT_KEYS_URL}), the binding to --receipt when given, then
  the named transaction on Base by plain JSON-RPC from every --rpc node:
  success, a Transfer of the attested asset to --pay-to of at least the
  attested amount. Exit 0 VERIFIED, 1 CONTRADICTED, 2 UNESTABLISHED (bad
  input, no key, a node unreachable or on another chain, or nodes that
  disagree). It does not prove who paid, proves nothing about the
  checkpoint's content, and trusts the nodes you chose: give two run by
  different operators.

Issuer pack:
  issuer-pack answers a written request about one customer's purchases: one
  zip (MANIFEST.json signed by --provider-key, summary.pdf, pack.json, the
  chain whole, the selected receipts' arguments, the instruction, the
  consent reference, verifier output, LIMITS.txt). It reads --dir and never
  writes there. It prints {"out", "manifest_sha256", "members"} on success;
  a refusal writes no zip, prints one JSON line {"refusal", "message"} and
  exits 2 invalid-input, 3 chain-broken, 4 decision-without-instruction or
  decision-without-args, 5 no-records, 6 consent-missing, 7 shared-chain or
  several-instructions (one customer per pack), 4 decision-without-grant
  (a receipt cites a grant whose bytes are not under purchase-grants/), 8
  grant-unexpired (a carried grant is still in force at the pack's
  created_at: an unexpired bearer credential never leaves the provider).
  A pack whose chains hold purchase-check/0.2 receipts (grant checking on)
  is issuer-pack/2: it carries each cited grant under grants/, the
  --grant-issuers file as grants/issuers.json (required then), and each
  chain's policy digest state. --grant-key-proofs <dir> (L-18) carries, for
  each decision citing a grant, the key history proof in <dir> (made by
  KeyHistory.proveKey) of the grant issuer's key set at the decision time,
  about the key the grant verified under (a proof of a URL only when it is
  the jwks_url the --grant-issuers entry gives for that issuer); a pack
  carrying any is issuer-pack/3. issuer-pack-check checks a
  pack offline from its members alone and ends with VERDICT OK, FAIL or
  NOT-VERIFIED: exit 0 only for OK, 1 for FAIL or NOT-VERIFIED.
  --expect-thumbprint (repeatable) pins the gate key;
  --expect-grant-issuer-thumbprint (repeatable) pins the grant issuer keys;
  for each decision citing a grant it reports the grant key IN HISTORY, NOT
  IN HISTORY, NO HISTORY (a NOTE; FAIL with --require-grant-key-history) or
  PROOF FAILS (NOT CHECKED when a history of a URL cannot be tied to the
  issuer: grants/issuers.json gives it no jwks_url). A history reads OK
  only with its observer pinned
  (--expect-key-history-observer, repeatable) and its witness asked
  (--key-history-witness-key with --key-history-witness); otherwise it is
  checked under the pack's own witness key, offline, and reads NOT-VERIFIED;
  --json prints one JSON object (v issuer-pack-check-result/1) instead of
  the lines.

Issuer records proof (KYAPay Section 5; not issuer-pack):
  issuer-proof-check checks a proof bundle made by the issuer-records adapter
  (@headlessoracle/chirindo/issuer-records) for one token: records recompute
  to their commitments, the chain links and is signed by the issuer key,
  --require <k> (default 1) witnesses signed a head at or after the last
  record, every receipt in the bundle matches the chain, and (unless
  --offline) every receipt each witness holds for the session matches it
  too; one that does not is a fork. --witness-key is repeatable; the i-th
  --witness and --witness-name go with the i-th key. With one key and no
  --witness, the witness is https://api.headlessoracle.com, named
  headlessoracle.com. Ends with VERDICT OK, FAIL or NOT-VERIFIED: exit 0 only
  for OK. --offline never reads the network and never gives OK. --json prints
  one JSON object (v issuer-proof-check-result/1).

Reference witness (run your own):
  witness-serve runs a checkpoint witness that speaks the same protocol as
  Headless Oracle's (POST and GET /v1/witness/checkpoints, GET /v5/keys), so
  an issuer can add it as a second witness and require both (require: 2,
  --require 2). On first start it makes a signing key in --data (default
  ./witness-data, port 8787, host 127.0.0.1) and fixes the witness name
  (--name, default ${DEFAULT_REFERENCE_NAME}; use a name you control). It
  prints one JSON line {"listening", "witness", "key_id", "public_key",
  "public_key_jwk"}; give issuers and verifiers the public key file it names.
  Clients accept http only on loopback: put it behind https to serve others.
  It stops on SIGINT or SIGTERM.
Key-set history proof (chirindo's addition, not part of any draft):
  key-history-check checks a proof made by KeyHistory.proveKey()
  (@headlessoracle/chirindo/issuer-records) that a key was, or was not, in
  the set a JWKS URL served at a time: the observation at or before it and
  the next one after it recompute to their commitments and key-set hashes,
  no observation of that URL between them is left out, each later session
  links to the one before, the chain is signed by the observer key, and the
  witness checks are those of issuer-proof-check. It proves what the URL
  served when observed, not that the issuer controlled the key, and nothing
  between two observations. --expect-thumbprint pins the OBSERVER's key.
  A proof that spans a change of observer key (key-history-proof/2) adds a
  handover check: a planned hand-over signed by the old key, or a recovery
  by the key the old key committed to, witnessed before the take-over.
  --expect-thumbprint then pins the key the proof starts under.
  Same flags, verdicts and exit codes as issuer-proof-check; --json prints
  one JSON object (v key-history-check-result/1).

Purchase check:
  purchase-check serves POST /v1/check ({ "instruction": "<JSON text>",
  "order": {...} }) on a loopback address and prints {"listening":"<url>"}
  once bound. --token-file is required: each POST needs Authorization:
  Bearer <token>. Call http://127.0.0.1:<port>: the Host header must name the
  bound address and port. 200 is a decided answer (allow, a deny with a
  receipt, or a repeat), 422 a refused input (no receipt), 503 record-failed.

Tool names:
  By default \`proxy\` refuses a tools/call whose name is outside MCP's rule
  for tool names (1 to 128 characters, each an ASCII letter, a digit, _, -
  or .): a JSON-RPC error -32602 and a DENY receipt. A downstream could read
  another name into it (NFKC, dropped invisible or combining characters).
  --allow-nonstandard-tool-names forwards such names instead and prints a
  warning at start; deny rules then compare them without regard to case only.

Self-describing receipts:
  --jwks-uri <https-url> on \`proxy\` stamps the operator's published JWKS
  location into every receipt's signed bytes. Verifiers given the chain
  resolve the key from that URL — Headless Oracle is not in the trust
  path. Use \`chirindo export-jwks\` to produce the file you host there.

verify key resolution (spec F precedence, highest first):
  --key <file>                            local identity, no network
  --jwks <url>                            explicit URL, overrides embedded jwks_uri
  receipt jwks_uri                        the self-describing URL (signed bytes)
  $${JWKS_URL_ENV_VAR}                   operator env override
  published default                       ${DEFAULT_JWKS_URL}
  Fallback only when the higher source is ABSENT. A receipt whose jwks_uri is
  present but cannot be fetched is UNVERIFIABLE — it never silently drops to a
  default. Use --key for the offline path (there is no implicit local default).

Trust / pinning (what VALID means):
  --expect-thumbprint <tp>   Accept only these RFC 7638 key thumbprints
                             (repeatable). Resolved key not in the set -> INVALID
                             (untrusted_key).
  --trust-file <file>        JSON of accepted thumbprints: a bare array, or
                             { "thumbprints": [ ... ] }. Merged with the flags.

  verify output ALWAYS names the verifying key:
    "verified under key <thumbprint> resolved from <source> (<origin>)"
  WITHOUT a pin (--expect-thumbprint / --trust-file), VALID means the chain is
  INTERNALLY CONSISTENT under the presented key — NOT that it was signed by
  Headless Oracle or anyone in particular. Pin a thumbprint to assert WHO.

Delivery proof (x402):
  A receipt MAY carry x402_payment_ref — a signed commitment to a payment,
  read together with the event's result_hash to answer "was anything actually
  delivered for that payment?". verify reports one of three delivery states:

    (no suffix)                  no payment claim — ordinary receipt
    DELIVERY PROVEN              payment ref + output hash both committed
    DELIVERY UNPROVEN            payment referenced, no output commitment

  DELIVERY UNPROVEN exits NON-ZERO by default: settled-but-nothing-delivered
  is the one outcome this must never wave through. --allow-unproven-delivery
  relaxes the EXIT CODE only — the verdict is still printed, and no flag ever
  turns UNPROVEN into PROVEN.

  PROVEN is an attestation of COMMITMENT, not of correctness: it proves the
  operator committed, in bytes it cannot alter, to a payment reference and to
  the hash of an output. It does NOT prove the output was correct, useful, or
  what the consumer actually received — that needs receiver-side signing.

Policy digest (gate.policy_digest):
  Every receipt of a decision the proxy's --policy file made signs the
  policy's digest, "sha256:" + hex(SHA-256(JCS(the policy as parsed))): the
  receipt names the policy text that decided. Once the chain verifies, verify
  adds one line:

    POLICY DIGEST MATCHED              every entry that carries one names the
                                       digest of a --policy file
    POLICY DIGEST MISMATCH             an entry names another digest: exit 1
    POLICY DIGEST PRESENT, UNCHECKED   no --policy given: nothing compared
    POLICY DIGEST ABSENT               no entry carries one (receipts written
                                       before policy digests, or not decided
                                       by a policy file); verifies as before

  --policy is repeatable (the proxy re-reads its policy on each call, so one
  session can span several). Without --policy a digest is never reported as
  checked. A digest does not show what the policy says: keep the file.

Witness (checkpoints):
  Checkpoints go to <chain-file>.witness.ndjson, never into the chain file.
  --witness <base-url> POSTs each checkpoint to a witness (https, or http for
  loopback only); --witness-name is the expected receipt "witness" member
  (default ${DEFAULT_WITNESS_NAME}). On the proxy a witness failure is logged
  and the call is permitted. verify --witness / --witness-file compares the
  chain with witnessed checkpoints: a cut-off tail, or a rewrite by the key
  holder, of history up to the last witnessed checkpoint reads TAMPERED.
  --witness-file trusts the sidecar the operator supplied; only querying the
  witness is independent of the operator.
  --witness-key is the WITNESS's public key (to verify its receipts).

Witness account key (WITNESS_SPEC v0.5, Evidence plans; optional):
  Without one, checkpoints go to the witness's shared anonymous pool. With
  one, proxy and checkpoint send "Authorization: Bearer <key>" on the
  checkpoint POST only (GETs are public and never carry it), and new
  checkpoints count against that key's own daily quota.
    --witness-account-key-file <path>   file holding the key (whitespace trimmed)
    $${WITNESS_ACCOUNT_KEY_ENV}       the key itself
  Precedence: --witness-account-key-file wins; the environment variable is
  read only when the flag is absent and --witness is given. The key is never
  accepted as a command-line value. It must be ho_live_ followed by 64 lowercase hex characters,
  checked before any request (exit 2 otherwise). It is never written to the
  sidecar or printed. A refused key (invalid_key, payment_required,
  witness_plan_required) or a used-up quota (quota_exceeded) is recorded as
  witness_error like any witness failure: the proxy permits the call.

Exit codes:
  0  proxy ran to clean shutdown / init / export-jwks / checkpoint succeeded /
     VALID (and, in witness mode, WITNESSED under a pinned witness key)
  1  proxy startup error / TAMPERED / INVALID / UNVERIFIABLE /
     VALID with DELIVERY UNPROVEN (unless --allow-unproven-delivery) /
     POLICY DIGEST MISMATCH /
     NO WITNESS / witness key fetched but not pinned /
     checkpoint refused or witness failure
  2  usage error (a flag the command does not read, an extra argument or
     an argument after -- included)
`;
}

// L-21. The flags each command reads, checked in main() before the command
// runs: `--help` or `-h` prints the command's usage and exits 0 with nothing
// written, bound or sent; any other flag is refused with exit 2, naming it and
// the valid flags. Before this, an unread flag was silently ignored, so
// `verify --polcy other.json` (a typo) printed VALID and `witness-serve --help`
// started a witness and wrote a private key into the current folder. A
// command missing from this table is an unknown command (fail-closed).
interface CommandSpec {
  flags: readonly string[];
  // The arguments that are not flags, in order, as the Usage block names them
  // (L-21). One more is refused with exit 2, naming it. A command checks for a
  // missing one itself, with its own usage message, as before.
  positionals: readonly string[];
  // Only proxy: everything after `--` is its downstream command. For every
  // other command an argument after `--` is refused with exit 2 (L-21).
  passthrough?: true;
  // verify: a stray argument that looks like a file is most likely a policy
  // given without its flag, so the refusal names the flag to use.
  strayFileFlag?: string;
  // Read only to be refused with the command's own message (exit 2); not listed.
  refusedByCommand?: readonly string[];
  // issuer-pack reports usage errors as one JSON refusal line on stdout.
  jsonRefusal?: boolean;
  // Only witness: its commands each have their own flags and arguments, and an
  // entry may begin with a dash. src/witness-log/command.ts has the table of
  // them, prints the help, and refuses with exit 2, before it reads or sends
  // anything, whatever a command does not read: a flag, one more argument, or
  // an argument after `--`.
  ownTable?: true;
}
const WITNESS_TARGET_FLAGS = ["witness", "witness-key", "witness-name", "witness-account-key-file"] as const;
const PROOF_CHECK_FLAGS = ["expect-thumbprint", "witness-key", "witness", "witness-name", "require", "offline", "json"] as const;
const COMMANDS = new Map<string, CommandSpec>([
  ["init", { flags: ["dir"], positionals: [] }],
  ["export-jwks", { flags: ["dir", "out"], positionals: [] }],
  ["proxy", {
    flags: ["policy", "server-label", "dir", "chain", "session-id", "jwks-uri", "checkpoint-every", ...WITNESS_TARGET_FLAGS, "allow-nonstandard-tool-names"],
    positionals: [],
    passthrough: true,
    refusedByCommand: ["witness-account-key"],
  }],
  ["checkpoint", { flags: ["dir", ...WITNESS_TARGET_FLAGS], positionals: ["<chain-file>"], refusedByCommand: ["witness-account-key"] }],
  ["verify", {
    flags: ["key", "jwks", "expect-thumbprint", "trust-file", "max-skew-ms", "allow-unproven-delivery", "witness", "witness-file", "witness-key", "witness-key-id", "witness-name", "policy"],
    positionals: ["<chain-file>"],
    strayFileFlag: "policy",
    refusedByCommand: ["witness-account-key-file", "witness-account-key"],
  }],
  ["trial-recorder", {
    flags: ["server-label", "dir", "port", "host", "token-file", "jwks-uri", ...WITNESS_TARGET_FLAGS],
    positionals: [],
    refusedByCommand: ["witness-account-key"],
  }],
  ["otel-receiver", { flags: OTEL_RECEIVER_FLAGS, positionals: [] }],
  ["trial-erase", { flags: ["dir", "args-hash", "order-ref"], positionals: [] }],
  ["purchase-check", {
    flags: ["token-file", "dir", "port", "host", "server-label", "jwks-uri", ...WITNESS_TARGET_FLAGS],
    positionals: [],
    refusedByCommand: ["witness-account-key"],
  }],
  ["payment", { flags: ["rpc", "pay-to", "receipt", "keys", "json"], positionals: ["verify", "<attestation.json>"] }],
  ["issuer-pack", {
    flags: ["dir", "out", "from", "to", "order-ref", "instruction", "instructions-dir", "request-file", "consent-file", "consent-missing-ok", "provider-key", "charge-file", "key", "jwks", "witness", "witness-key", "witness-name", "witness-file-only", "now", "allow-failed", "same-party", "grant-issuers", "grant-required-scope", "grant-key-proofs"],
    positionals: [],
    jsonRefusal: true,
  }],
  ["issuer-pack-check", {
    flags: ["expect-thumbprint", "expect-grant-issuer-thumbprint", "expect-key-history-observer", "key-history-witness-key", "key-history-witness-name", "key-history-witness", "require-grant-key-history", "json"],
    positionals: ["<pack.zip>"],
  }],
  ["issuer-proof-check", { flags: PROOF_CHECK_FLAGS, positionals: ["<bundle.json>"] }],
  ["witness", { flags: [], positionals: [], ownTable: true }],
  ["witness-serve", { flags: ["port", "host", "data", "name", "key-id"], positionals: [] }],
  ["key-history-check", { flags: PROOF_CHECK_FLAGS, positionals: ["<proof.json>"] }],
]);

// The command's lines of the Usage block in helpText(), so the two never differ.
function commandUsage(command: string): string {
  const text = helpText();
  const head = "\nUsage:\n";
  const start = text.indexOf(head) + head.length;
  const lines: string[] = [];
  let mine = false;
  for (const line of text.slice(start, text.indexOf("\n\n", start)).split("\n")) {
    const m = /^ {2}chirindo (\S+)/.exec(line);
    if (m !== null) mine = m[1] === command;
    if (mine) lines.push(line);
  }
  return `Usage:\n${lines.join("\n")}\n\nRun 'chirindo --help' for the defaults, what each option does and the exit codes.\n`;
}

// The first flag the command does not read: a --name it has no use for, or a
// single-dash token (-x), which no command takes. Undefined when all are known.
function unknownFlagOf(args: ParsedArgs, spec: CommandSpec): string | undefined {
  for (const name of args.flags.keys()) {
    if (!spec.flags.includes(name) && !(spec.refusedByCommand ?? []).includes(name)) return `--${name}`;
  }
  return args.positional.find((p) => /^-[^-]/.test(p));
}

// L-21. The first argument the command has no place for, as the message to
// refuse it with: one beyond the arguments its usage names (`verify chain.jsonl
// policy.json`, the --policy forgotten, used to print VALID with the policy
// never compared), or one after `--` on any command but proxy (`verify
// chain.jsonl -- --policy x` printed VALID too). Undefined when there is none.
// A bare `--` with nothing after it is not refused: there is nothing to misread.
function strayArgumentOf(command: string, args: ParsedArgs, spec: CommandSpec): string | undefined {
  const takes =
    spec.positionals.length === 0
      ? `${command} takes no argument besides its flags${spec.passthrough === true ? "; its downstream command goes after --" : ""}`
      : `${command} takes ${["", "one argument", "two arguments"][spec.positionals.length] ?? `${spec.positionals.length} arguments`}, ${spec.positionals.join(" ")}`;
  const extra = args.positional[spec.positionals.length];
  if (extra !== undefined) {
    const hint =
      spec.strayFileFlag !== undefined && looksLikePath(extra)
        ? `; if ${extra} is a ${spec.strayFileFlag} file, pass it as --${spec.strayFileFlag} ${extra}`
        : "";
    return `unexpected argument ${extra} (${takes}${hint}; --help prints the usage)`;
  }
  const tail = args.passthrough[0];
  if (tail !== undefined && spec.passthrough !== true) {
    return `unexpected argument after --: ${tail} (${command} reads nothing after --, so its flags go before it; only proxy takes arguments after --)`;
  }
  return undefined;
}

// A file name or path, as a person types one: it has a slash, or ends in an
// extension (policy.json, ./p, C:\p.json). Only used to word a refusal.
function looksLikePath(a: string): boolean {
  return /[\/\\]/.test(a) || /\.[A-Za-z0-9]{1,10}$/.test(a);
}

interface ParsedArgs {
  command: string | undefined;
  flags: Map<string, string | true>;
  // All string values seen for each flag, in order — supports repeatable
  // flags (e.g. --expect-thumbprint a --expect-thumbprint b). `flags` still
  // holds the LAST value for single-valued flags; `multi` is additive and does
  // not change any existing single-value consumer.
  multi: Map<string, string[]>;
  positional: string[];
  passthrough: string[]; // everything after `--`
}

// Flags that NEVER take a value. Without this, `--allow-unproven-delivery
// <chain>` would swallow the chain path as the flag's value and the command
// would fail with a confusing usage error — the flag must work in any
// position, because a scripted caller will not be careful about ordering.
const BOOLEAN_FLAGS = new Set(["offline", "allow-unproven-delivery", "allow-nonstandard-tool-names", "json", "consent-missing-ok", "allow-failed", "witness-file-only", "same-party", "no-retain", "no-witness", "require-grant-key-history", ...WITNESS_BOOLEAN_FLAGS]);

function parseArgs(argv: string[]): ParsedArgs {
  const command = argv[0];
  const flags = new Map<string, string | true>();
  const multi = new Map<string, string[]>();
  const positional: string[] = [];
  const passthrough: string[] = [];
  const setFlag = (name: string, value: string) => {
    flags.set(name, value);
    const seen = multi.get(name);
    if (seen) seen.push(value);
    else multi.set(name, [value]);
  };
  let sawSep = false;
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (sawSep) {
      passthrough.push(a);
      continue;
    }
    if (a === "--") {
      sawSep = true;
      continue;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        setFlag(a.slice(2, eq), a.slice(eq + 1));
      } else if (BOOLEAN_FLAGS.has(a.slice(2))) {
        flags.set(a.slice(2), true);
      } else {
        const next = argv[i + 1];
        // One log ID in 4,096 begins with two dashes.
        if (next === undefined || (next.startsWith("--") && !/^[\w-]{43}\/wl1-[\w-]{43}$/.test(next))) {
          flags.set(a.slice(2), true);
        } else {
          setFlag(a.slice(2), next);
          i++;
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { command, flags, multi, positional, passthrough };
}

// Resolve a user-supplied path to an absolute path. Absolute inputs are
// returned unchanged (so `--dir C:/...` is independent of process.cwd()).
// Relative inputs are anchored to cwd — that anchor is the only sensible
// default for a relative input, but cwd under a host (Cursor, Claude
// Desktop) is generally NOT the user's project. We log the resolved path
// at boot so the divergence is visible instead of silent.
function resolvePath(p: string): string {
  return isAbsolute(p) ? p : resolve(process.cwd(), p);
}

// Boot-time self-check: confirm we can write to the chain directory before
// we accept any tools/call. Fail-closed surfaces here as a clear fatal at
// startup, not as an opaque per-call "receipt could not be written" deny.
function probeChainDirOrFatal(chainPath: string): void {
  const chainDir = dirname(chainPath);
  try {
    mkdirSync(chainDir, { recursive: true });
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    process.stderr.write(
      `[chirindo] FATAL: cannot create chain directory ${chainDir} ` +
        `(code=${err.code ?? "?"} syscall=${err.syscall ?? "?"}): ${err.message}\n`,
    );
    process.exit(1);
  }
  const probePath = join(chainDir, `.probe-${process.pid}-${Date.now()}`);
  try {
    writeFileSync(probePath, "ok", "utf8");
    rmSync(probePath, { force: true });
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    process.stderr.write(
      `[chirindo] FATAL: chain directory ${chainDir} is not writable ` +
        `(code=${err.code ?? "?"} syscall=${err.syscall ?? "?"} ` +
        `path=${err.path ?? probePath}): ${err.message}\n`,
    );
    process.exit(1);
  }
}

// `chirindo export-jwks` — write a hostable jwks.json from the local
// gate identity. The output is exactly what an adopter uploads to their
// own HTTPS-served URL so that `chirindo verify --jwks <their-url>` (or
// the embedded-jwks_uri path) can resolve the signing key. The JWK
// shape mirrors the format Headless Oracle's own JWKS serves — same
// kty/crv/use/alg, same kid string — so adopter-hosted and HO-hosted
// JWKS documents are interchangeable from the verifier's perspective.
function cmdExportJwks(args: ParsedArgs): number {
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const identityPath = join(dir, IDENTITY_FILENAME);
  let identity;
  try {
    identity = readIdentityFile(identityPath);
  } catch (e) {
    process.stderr.write(
      `[chirindo] cannot read identity at ${identityPath}: ${(e as Error).message}\n` +
        `[chirindo] run 'chirindo init' first.\n`,
    );
    return 1;
  }
  const jwks = buildJwks([
    buildJwk({
      kid: identity.kid,
      publicKeyBase64Url: identity.public_key_b64url,
    }),
  ]);
  const outFlag = args.flags.get("out");
  const outPath =
    typeof outFlag === "string" ? resolvePath(outFlag) : join(dir, "jwks.json");
  try {
    mkdirSync(dirname(outPath), { recursive: true });
    // Pretty-print with newline: a hosted jwks.json is meant to be read by
    // humans and edge proxies; nothing here is byte-sensitive (the verifier
    // re-parses the JSON anyway). Trailing newline by convention.
    writeFileSync(outPath, JSON.stringify(jwks, null, 2) + "\n", "utf8");
  } catch (e) {
    const err = e as NodeJS.ErrnoException;
    process.stderr.write(
      `[chirindo] cannot write JWKS to ${outPath} ` +
        `(code=${err.code ?? "?"} syscall=${err.syscall ?? "?"}): ${err.message}\n`,
    );
    return 1;
  }
  process.stdout.write(
    `exported chirindo JWKS\n` +
      `  kid:  ${identity.kid}\n` +
      `  file: ${outPath}\n` +
      `\n` +
      `Host this file at an https:// URL you control, then pass that URL\n` +
      `to 'chirindo proxy --jwks-uri <url>' so every receipt names where\n` +
      `verifiers should fetch its signing key.\n`,
  );
  return 0;
}

function cmdInit(args: ParsedArgs): number {
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const result = runInit({ dir });
  if (result.kind === "exists") {
    process.stderr.write(
      `refusing to overwrite existing identity at ${result.identityPath}\n`,
    );
    return 1;
  }
  process.stdout.write(
    `initialized chirindo at ${result.dir}\n` +
      `  kid:          ${result.identity.kid}\n` +
      `  identity:     ${result.identityPath}\n` +
      `  private key:  ${result.privateKeyPath}\n`,
  );
  return 0;
}

function cmdProxy(args: ParsedArgs): number {
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const policyPath = args.flags.get("policy");
  const serverLabel = args.flags.get("server-label");
  if (typeof policyPath !== "string" || typeof serverLabel !== "string") {
    process.stderr.write(
      "usage: chirindo proxy --policy <file> --server-label <name> -- <cmd> [args...]\n",
    );
    return 2;
  }
  if (args.passthrough.length === 0) {
    process.stderr.write(
      "missing downstream command after `--` separator\n",
    );
    return 2;
  }
  const sessionId =
    (args.flags.get("session-id") as string | undefined) ?? randomUUID();
  const chainPath =
    (args.flags.get("chain") as string | undefined) !== undefined
      ? resolvePath(args.flags.get("chain") as string)
      : join(dir, "sessions", `${sessionId}.jsonl`);

  // --jwks-uri stamps the operator's published-JWKS URL into every emitted
  // receipt's signed bytes. Verifiers given the chain see where to fetch
  // this gate's public key — no Headless Oracle hosting required. We
  // refuse non-HTTPS to keep the trust-root property explicit at the
  // signing side (the verifier also enforces this, but failing early at
  // the gate avoids producing receipts that name an insecure publication
  // URL the verifier will then refuse).
  const jwksUriFlag = args.flags.get("jwks-uri");
  let jwksUri: string | undefined;
  if (typeof jwksUriFlag === "string") {
    try {
      const u = new URL(jwksUriFlag);
      if (u.protocol !== "https:") {
        process.stderr.write(
          `[chirindo] --jwks-uri must be an https:// URL (got ${u.protocol}//...)\n`,
        );
        return 2;
      }
      jwksUri = jwksUriFlag;
    } catch {
      process.stderr.write(
        `[chirindo] --jwks-uri is not a valid URL: ${jwksUriFlag}\n`,
      );
      return 2;
    }
  }

  const everyFlag = args.flags.get("checkpoint-every");
  let checkpointEvery: number | undefined;
  if (everyFlag !== undefined) {
    if (
      typeof everyFlag !== "string" ||
      !/^[1-9][0-9]*$/.test(everyFlag) ||
      !Number.isSafeInteger(Number(everyFlag))
    ) {
      process.stderr.write("[chirindo] --checkpoint-every must be a positive integer\n");
      return 2;
    }
    checkpointEvery = Number(everyFlag);
  }
  const witness = parseWitnessTarget(args, "proxy");
  if (witness === null) return 2;

  // --allow-nonstandard-tool-names takes no value.
  const nonstandardFlag = args.flags.get("allow-nonstandard-tool-names");
  if (nonstandardFlag !== undefined && nonstandardFlag !== true) {
    process.stderr.write("[chirindo] --allow-nonstandard-tool-names takes no value\n");
    return 2;
  }
  const allowNonstandardToolNames = nonstandardFlag === true;

  // Log the resolved absolute paths and the cwd we were spawned with. This
  // is the single most useful diagnostic when a host (Cursor / Claude
  // Desktop) launches us from an unexpected directory.
  process.stderr.write(
    `[chirindo] boot: cwd=${process.cwd()} dir=${dir} chain=${chainPath}\n`,
  );

  // Self-check: prove we can actually write to the chain dir. If not, fail
  // loudly at boot rather than denying every tools/call with an opaque
  // "receipt could not be written".
  probeChainDirOrFatal(chainPath);

  let identity;
  try {
    identity = loadFullIdentity(
      join(dir, IDENTITY_FILENAME),
      join(dir, PRIVATE_KEY_FILENAME),
    );
  } catch (e) {
    process.stderr.write(
      `[chirindo] cannot load identity from ${dir}: ${(e as Error).message}\n` +
        `[chirindo] run 'chirindo init' first.\n`,
    );
    return 1;
  }

  // Fail-closed at boot: if the policy file cannot be loaded, refuse to
  // start. The alternative (start and deny everything) would still be
  // safe, but a hard exit is clearer to the operator.
  const resolvedPolicyPath = resolvePath(policyPath);
  try {
    loadPolicy(resolvedPolicyPath);
  } catch (e) {
    process.stderr.write(
      `[chirindo] policy load failed at boot: ${(e as Error).message}\n`,
    );
    return 1;
  }

  const [downstreamCmd, ...downstreamArgs] = args.passthrough;
  let downstream: DownstreamProcess | undefined;
  const handle = runProxy({
    clientIn: process.stdin,
    clientOut: process.stdout,
    spawnDownstream: () => (downstream = spawnRealDownstream(downstreamCmd!, downstreamArgs)),
    loadPolicy: () => {
      try {
        return loadPolicy(resolvedPolicyPath);
      } catch (e) {
        process.stderr.write(
          `[chirindo] policy reload failed: ${(e as Error).message}\n`,
        );
        return null;
      }
    },
    identity,
    sessionId,
    serverLabel,
    chainPath,
    ...(jwksUri !== undefined ? { jwksUri } : {}),
    ...(checkpointEvery !== undefined ? { checkpointEvery } : {}),
    ...(witness !== undefined ? { witness } : {}),
    ...(allowNonstandardToolNames ? { allowNonstandardToolNames: true } : {}),
    log: (m) => process.stderr.write(m + "\n"),
  });

  process.stderr.write(
    `[chirindo] proxy up: server-label='${serverLabel}' session=${sessionId} ` +
      `chain=${chainPath}` +
      (jwksUri !== undefined ? ` jwks_uri=${jwksUri}` : "") +
      `\n`,
  );
  if (witness?.accountKey !== undefined) {
    process.stderr.write(
      `[chirindo] witness ${witness.baseUrl}: account key from ` +
        (accountKeySource === "file" ? "--witness-account-key-file" : `$${WITNESS_ACCOUNT_KEY_ENV}`) +
        ` (not shown)\n`,
    );
  }

  // The shutdown checkpoint (and its witness POST, capped at 5 s) must finish
  // BEFORE the process ends, or the head of every session would go unwitnessed.
  // Then the process ends on its own, never by process.exit(): once a witness
  // request has been made, process.exit() can trip a libuv assertion on
  // Windows (Node 24) while fetch's handles are closing, as it did for
  // scripts/release-gate.mjs. So nothing may keep it running: the client's
  // stdin is closed and the downstream, already ended and killed by runProxy,
  // is let go; each witness request leaves nothing open (src/witness.ts).
  handle.done.then(async () => {
    try {
      await handle.finalCheckpoint(SHUTDOWN_WITNESS_WAIT_MS);
    } catch (e) {
      process.stderr.write(`[chirindo] shutdown checkpoint failed: ${(e as Error).message}\n`);
    }
    process.stderr.write(
      `[chirindo] proxy exiting (${handle.receiptCount()} receipts written)\n`,
    );
    process.exitCode = 0;
    process.stdin.destroy();
    downstream?.release?.();
  });

  // Keep the event loop alive — Node would otherwise exit once stdin/stdout
  // are piped but no top-level await is keeping us here.
  return 0;
}

// The pinned witness key. Its id is --witness-key-id if given, else the JWK
// file's kid, else DEFAULT_WITNESS_KEY_ID (spec section 5 step 4). Returns null
// after writing a diagnostic: an unreadable pin is a usage error, never "no pin".
function loadPinnedWitnessKey(
  arg: string,
  idFlag: string | undefined,
  cmd: string,
): WitnessPub | null {
  try {
    const parsed = parseWitnessKeyArg(arg);
    return {
      pubObj: witnessPubFromRaw(parsed.raw),
      hex: parsed.raw.toString("hex"),
      id: idFlag ?? parsed.jwkKid ?? DEFAULT_WITNESS_KEY_ID,
    };
  } catch (e) {
    process.stderr.write(`chirindo ${cmd}: ${(e as Error).message}\n`);
    return null;
  }
}

// Where the account key came from, for the proxy's boot line (never the key).
let accountKeySource: "file" | "env" | undefined;

// The witness account key (v0.5) for `proxy` and `checkpoint`:
// --witness-account-key-file <path> if given, else $CHIRINDO_WITNESS_ACCOUNT_KEY.
// Returns undefined when neither is set and null after writing a usage error.
// No message here ever contains the key: only the flag, path or variable name.
function loadWitnessAccountKey(
  args: ParsedArgs,
  cmd: string,
): { key: string; source: "file" | "env" } | undefined | null {
  const fileFlag = args.flags.get("witness-account-key-file");
  if (fileFlag === true) {
    process.stderr.write(`chirindo ${cmd}: --witness-account-key-file takes a path\n`);
    return null;
  }
  if (typeof fileFlag === "string") {
    // A key typed where the path belongs would otherwise be echoed in the
    // "cannot read" message below.
    if (/ho_live_[0-9a-f]{16}/.test(fileFlag)) {
      process.stderr.write(
        `chirindo ${cmd}: --witness-account-key-file takes the path of a file holding the key, not the key itself\n`,
      );
      return null;
    }
    const path = resolvePath(fileFlag);
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code ?? "unreadable";
      process.stderr.write(`chirindo ${cmd}: cannot read --witness-account-key-file ${path} (${code})\n`);
      return null;
    }
    const key = text.trim();
    if (!isWitnessAccountKey(key)) {
      process.stderr.write(
        `chirindo ${cmd}: the account key in --witness-account-key-file ${path} is not ho_live_ followed by 64 lowercase hex characters\n`,
      );
      return null;
    }
    return { key, source: "file" };
  }
  const env = process.env[WITNESS_ACCOUNT_KEY_ENV];
  if (env === undefined || env.trim() === "") return undefined;
  const key = env.trim();
  if (!isWitnessAccountKey(key)) {
    process.stderr.write(
      `chirindo ${cmd}: $${WITNESS_ACCOUNT_KEY_ENV} is not ho_live_ followed by 64 lowercase hex characters\n`,
    );
    return null;
  }
  return { key, source: "env" };
}

// --witness / --witness-key / --witness-name / the account key, for `proxy`
// and `checkpoint`. undefined = no --witness; null = usage error already written.
function parseWitnessTarget(
  args: ParsedArgs,
  cmd: string,
): WitnessTarget | undefined | null {
  const url = args.flags.get("witness");
  const pinArg = args.flags.get("witness-key");
  const name = args.flags.get("witness-name");
  const keyFile = args.flags.get("witness-account-key-file");
  if (args.flags.has("witness-account-key")) {
    process.stderr.write(
      `chirindo ${cmd}: the account key is never accepted on the command line; ` +
        `use --witness-account-key-file <path> or $${WITNESS_ACCOUNT_KEY_ENV}\n`,
    );
    return null;
  }
  if (url === undefined) {
    if (pinArg !== undefined || name !== undefined || keyFile !== undefined) {
      process.stderr.write(
        `chirindo ${cmd}: --witness-key, --witness-name and --witness-account-key-file need --witness <base-url>\n`,
      );
      return null;
    }
    // $CHIRINDO_WITNESS_ACCOUNT_KEY alone is ignored: there is nothing to send it to.
    return undefined;
  }
  if (typeof url !== "string" || pinArg === true || name === true) {
    process.stderr.write(`chirindo ${cmd}: --witness, --witness-key and --witness-name take a value\n`);
    return null;
  }
  let baseUrl: string;
  try {
    baseUrl = checkWitnessBaseUrl(url);
  } catch (e) {
    process.stderr.write(`chirindo ${cmd}: ${(e as Error).message}\n`);
    return null;
  }
  const target: WitnessTarget = { baseUrl, name: name ?? DEFAULT_WITNESS_NAME };
  if (typeof pinArg === "string") {
    const pinned = loadPinnedWitnessKey(pinArg, undefined, cmd);
    if (pinned === null) return null;
    target.pinned = pinned;
  }
  const account = loadWitnessAccountKey(args, cmd);
  if (account === null) return null;
  if (account !== undefined) {
    target.accountKey = account.key;
    accountKeySource = account.source;
  }
  return target;
}


// `chirindo checkpoint` — sign a checkpoint over the chain head into the
// sidecar, optionally witnessed. Refuses (exit 1, nothing written) unless the
// chain verifies VALID under this identity's key and that key is the one that
// signed it, so a checkpoint can only ever vouch for a chain we can stand behind.
async function cmdCheckpoint(args: ParsedArgs): Promise<number> {
  const chainArg = args.positional[0];
  if (chainArg === undefined) {
    process.stderr.write(
      "usage: chirindo checkpoint <chain-file> [--dir <path>] [--witness <base-url>] " +
        "[--witness-key <hex|jwk-file>] [--witness-name <name>] [--witness-account-key-file <path>]\n",
    );
    return 2;
  }
  const witness = parseWitnessTarget(args, "checkpoint");
  if (witness === null) return 2;
  const chainPath = resolvePath(chainArg);
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const identityPath = join(dir, IDENTITY_FILENAME);
  let identity;
  try {
    identity = loadFullIdentity(identityPath, join(dir, PRIVATE_KEY_FILENAME));
  } catch (e) {
    process.stderr.write(
      `chirindo checkpoint: cannot load identity from ${dir}: ${(e as Error).message}\n`,
    );
    return 1;
  }
  const refuse = (why: string): number => {
    process.stderr.write(`chirindo checkpoint: refused, nothing written: ${why}\n`);
    return 1;
  };

  let verdict;
  try {
    verdict = runVerify({ chainPath, identityPath });
  } catch (e) {
    return refuse(`cannot read chain ${chainPath}: ${(e as Error).message}`);
  }
  if (verdict.kind !== "valid") {
    const line = formatVerifyResult(verdict).line.split("\n")[0];
    return refuse(`chain does not verify VALID under the identity's key (${line})`);
  }
  const { records } = readChainFile(chainPath);
  if (records[0]!.kid !== identity.kid) {
    return refuse(`identity kid ${identity.kid} differs from the chain's kid ${records[0]!.kid}`);
  }
  if (identity.kid.startsWith("ed25519/")) {
    return refuse(`legacy kid ${identity.kid} cannot be witnessed; the witness accepts RFC 7638 thumbprint kids only`);
  }

  const cp = buildCheckpoint(records, identity);
  const sidecar = sidecarPathFor(chainPath);
  let existing: ReturnType<typeof readSidecar> = [];
  if (existsSync(sidecar)) {
    try {
      existing = readSidecar(sidecar);
    } catch (e) {
      return refuse((e as Error).message);
    }
  }
  const sameHead = existing.filter(
    (l) =>
      l.checkpoint.count === cp.count &&
      l.checkpoint.last_entry_hash === cp.last_entry_hash,
  );
  if (
    sameHead.some((l) => l.witness_receipt !== null) ||
    (witness === undefined && sameHead.length > 0)
  ) {
    process.stdout.write(`head already checkpointed at count ${cp.count}\n`);
    return 0;
  }

  if (witness === undefined) {
    appendSidecarLine(sidecar, { checkpoint: cp, witness_receipt: null, witness_error: null });
    process.stdout.write(`checkpoint at count ${cp.count} written to ${sidecar} (not witnessed)\n`);
    return 0;
  }
  const outcome = await witnessCheckpoint(cp, identity.publicKey, witness);
  appendSidecarLine(sidecar, {
    checkpoint: cp,
    witness_receipt: outcome.receipt,
    witness_error: outcome.error,
  });
  if (outcome.error !== null) {
    process.stderr.write(
      `chirindo checkpoint: witness failed for count ${cp.count}: ${outcome.error} (recorded in ${sidecar})\n`,
    );
    if (outcome.upgrade !== undefined) {
      process.stderr.write(upgradeHintLine(outcome.error, outcome.upgrade) + "\n");
    }
    return 1;
  }
  process.stdout.write(
    `checkpoint at count ${cp.count} witnessed, received_at ${outcome.receipt.received_at}, written to ${sidecar}\n`,
  );
  return 0;
}

// `chirindo verify` — independently verify a chain file. Pure wiring around
// the recorder's exported runVerify + formatVerifyResult. The crypto, the
// JWKS fetcher, and the VALID / TAMPERED / UNRESOLVED vocabulary all come
// from the recorder library — chirindo just dispatches argv. Same
// alternatives, same exit codes, same default JWKS URL fallback. This is
// what lets a stranger run the full getting-started loop with ONLY
// chirindo installed.
async function cmdVerify(args: ParsedArgs): Promise<number> {
  const chainArg = args.positional[0];
  if (chainArg === undefined) {
    process.stderr.write(
      "usage: chirindo verify <chain-file> [--key <identity.json> | --jwks <url>]\n",
    );
    return 2;
  }
  const chainPath = resolvePath(chainArg);
  const keyFlag = args.flags.get("key");
  const jwksFlag = args.flags.get("jwks");
  if (typeof keyFlag === "string" && typeof jwksFlag === "string") {
    process.stderr.write(
      "chirindo verify: --key and --jwks are alternative key sources; pass at most one\n",
    );
    return 2;
  }
  // Witness mode (spec section 5). Usage errors exit 2 before any work.
  // verify only reads (GET is public), so it takes no account key.
  if (args.flags.has("witness-account-key-file") || args.flags.has("witness-account-key")) {
    process.stderr.write(
      "chirindo verify: verify only reads from the witness, which is public; it takes no account key\n",
    );
    return 2;
  }
  const witnessUrlFlag = args.flags.get("witness");
  const witnessFileFlag = args.flags.get("witness-file");
  const witnessPinFlag = args.flags.get("witness-key");
  const witnessIdFlag = args.flags.get("witness-key-id");
  const witnessNameFlag = args.flags.get("witness-name");
  const witnessMode = witnessUrlFlag !== undefined || witnessFileFlag !== undefined;
  if (witnessUrlFlag !== undefined && witnessFileFlag !== undefined) {
    process.stderr.write(
      "chirindo verify: --witness and --witness-file are alternatives; pass at most one\n",
    );
    return 2;
  }
  if (
    !witnessMode &&
    (witnessPinFlag !== undefined || witnessIdFlag !== undefined || witnessNameFlag !== undefined)
  ) {
    process.stderr.write(
      "chirindo verify: --witness-key, --witness-key-id and --witness-name need --witness or --witness-file\n",
    );
    return 2;
  }
  if (witnessFileFlag !== undefined && witnessPinFlag === undefined) {
    process.stderr.write(
      "chirindo verify: --witness-file requires --witness-key (a sidecar carries no key to trust)\n",
    );
    return 2;
  }
  if ([witnessUrlFlag, witnessFileFlag, witnessPinFlag, witnessIdFlag, witnessNameFlag].includes(true)) {
    process.stderr.write("chirindo verify: witness options take a value\n");
    return 2;
  }
  let witnessBase: string | undefined;
  if (typeof witnessUrlFlag === "string") {
    try {
      witnessBase = checkWitnessBaseUrl(witnessUrlFlag);
    } catch (e) {
      process.stderr.write(`chirindo verify: ${(e as Error).message}\n`);
      return 2;
    }
  }
  let witnessPinned: WitnessPub | undefined;
  if (typeof witnessPinFlag === "string") {
    const pinned = loadPinnedWitnessKey(
      witnessPinFlag,
      typeof witnessIdFlag === "string" ? witnessIdFlag : undefined,
      "verify",
    );
    if (pinned === null) return 2;
    witnessPinned = pinned;
  }

  // --policy (L-08), repeatable: each file is loaded exactly as the proxy
  // loads it, and its digest is what a receipt's gate.policy_digest must
  // name. A file that is not a loadable policy is a usage error (exit 2).
  if (args.flags.get("policy") === true) {
    process.stderr.write("chirindo verify: --policy takes a file\n");
    return 2;
  }
  const suppliedPolicies: SuppliedPolicy[] = [];
  for (const p of args.multi.get("policy") ?? []) {
    try {
      const loaded = loadPolicy(resolvePath(p));
      suppliedPolicies.push({ path: p, digest: loaded.digest! });
    } catch (e) {
      process.stderr.write(
        `chirindo verify: --policy ${p}: ${e instanceof PolicyLoadError ? e.message : (e as Error).message}\n`,
      );
      return 2;
    }
  }

  const maxSkewFlag = args.flags.get("max-skew-ms");
  const skewOpt =
    typeof maxSkewFlag === "string"
      ? { maxSkewMs: Number.parseInt(maxSkewFlag, 10) }
      : {};

  // Pinning surface (spec C). --expect-thumbprint is repeatable; --trust-file
  // is a JSON file of accepted thumbprints. The two merge. Fail-closed: a
  // trust file that is named but unreadable/malformed is an error, NOT an
  // empty (= "trust everything") set — silently dropping a pin is exactly the
  // failure a trust anchor must never have.
  const expectThumbprints = args.multi.get("expect-thumbprint") ?? [];
  const trustFileFlag = args.flags.get("trust-file");
  if (typeof trustFileFlag === "string") {
    const loaded = loadTrustFile(resolvePath(trustFileFlag));
    if (loaded === null) return 2; // message already written
    expectThumbprints.push(...loaded);
  }

  // Key-source resolution precedence (spec F), highest first:
  //
  //   --key <file>            explicit local identity, no network (flag)
  //   --jwks <url>            explicit URL, overrides embedded jwks_uri (flag)
  //   receipt jwks_uri        the self-describing URL in the signed bytes
  //   $RECORDER_JWKS_URL      operator env override
  //   published default       DEFAULT_JWKS_URL
  //
  // Fallback happens ONLY when the higher source is ABSENT — never when it is
  // present-but-down. In particular, if a receipt carries a jwks_uri and that
  // fetch fails, the verdict is UNVERIFIABLE (from runVerify); we do NOT drop
  // to env or the published default, because silently verifying a
  // self-describing receipt under a DIFFERENT key would defeat the whole
  // point. The published default is reachable only for a legacy receipt with
  // no embedded jwks_uri (and no flag/env). There is no implicit local-
  // identity default — use --key for the offline path.
  //
  // The embedded URL is read from the FIRST record's `jwks_uri` field, which is
  // inside the signed bytes: a post-sign mutation breaks the signature, so a
  // verifier following it trusts the signer's committed location, not a
  // rewritable hint.
  let embeddedJwksUri: string | undefined;
  try {
    const chainFile = readChainFile(chainPath);
    embeddedJwksUri = chainFile.records[0]?.jwks_uri;
  } catch {
    // Reading errors are surfaced by runVerify with a richer reason; we just
    // skip the peek and let the normal path report.
  }
  const envJwksUrl = process.env[JWKS_URL_ENV_VAR];
  const useLocalKey = typeof keyFlag === "string";
  let result;
  if (useLocalKey) {
    const identityPath = resolvePath(keyFlag as string);
    result = runVerify({
      chainPath,
      identityPath,
      expectThumbprints,
      keySource: "flag",
      keyOrigin: identityPath,
      ...skewOpt,
    });
  } else {
    // No --key ⇒ a JWKS source is always chosen; the published default is the
    // terminal fallback. Classify precisely so the output names the source.
    let jwksUrl: string;
    let keySource: "flag" | "receipt-jwks" | "env" | "default";
    if (typeof jwksFlag === "string") {
      jwksUrl = jwksFlag;
      keySource = "flag";
    } else if (embeddedJwksUri !== undefined) {
      jwksUrl = embeddedJwksUri;
      keySource = "receipt-jwks";
    } else if (envJwksUrl !== undefined) {
      jwksUrl = envJwksUrl;
      keySource = "env";
    } else {
      jwksUrl = DEFAULT_JWKS_URL;
      keySource = "default";
    }
    result = await runVerify({
      chainPath,
      jwksUrl,
      expectThumbprints,
      keySource,
      keyOrigin: jwksUrl,
      ...skewOpt,
    });
  }

  // Delivery gate (delivery-proof spec §5.2). `delivery: "unproven"` — a
  // referenced payment with no committed output — exits non-zero by DEFAULT:
  // it is precisely the "settled, delivered nothing" case this feature exists
  // to expose, and a caller gating on `$?` must not read it as success.
  // --allow-unproven-delivery relaxes the exit gate ONLY; the verdict stays on
  // the output line either way.
  const formatted = formatVerifyResult(result, {
    allowUnprovenDelivery: args.flags.get("allow-unproven-delivery") === true,
  });
  // Anything but VALID is reported unchanged: the policy digest and the
  // witness layer are read only from a chain whose signatures verify.
  if (result.kind !== "valid") {
    process.stdout.write(formatted.line + "\n");
    return formatted.exitCode;
  }

  // The policy digest (L-08). A mismatch leads the output, so no reader of
  // the first line takes the chain for one decided under the policy given,
  // and the verdict fails before any witness lookup.
  let policy: { line: string; fails: boolean };
  try {
    policy = formatPolicyDigestReport(checkPolicyDigestsOfChain(chainPath, suppliedPolicies));
  } catch (e) {
    policy = { line: `POLICY DIGEST UNREADABLE — ${(e as Error).message}`, fails: true };
  }
  if (policy.fails) {
    process.stdout.write(policy.line + "\n" + formatted.line + "\n");
    return 1;
  }
  if (!witnessMode) {
    process.stdout.write(formatted.line + "\n" + policy.line + "\n");
    return formatted.exitCode;
  }
  const witnessed = await verifyAgainstWitness({
    chainPath,
    validText: formatted.line,
    validExit: formatted.exitCode,
    witnessName: typeof witnessNameFlag === "string" ? witnessNameFlag : DEFAULT_WITNESS_NAME,
    ...(witnessBase !== undefined ? { baseUrl: witnessBase } : {}),
    ...(typeof witnessFileFlag === "string" ? { sidecarPath: resolvePath(witnessFileFlag) } : {}),
    ...(witnessPinned !== undefined ? { pinned: witnessPinned } : {}),
  });
  process.stdout.write(witnessed.text + "\n" + policy.line + "\n");
  return witnessed.code;
}

// Load a JSON trust file of accepted RFC 7638 thumbprints. Accepts either a
// bare array of strings or an object with a `thumbprints` string array.
// Returns null (after writing a diagnostic) on any read/parse/shape error —
// the caller treats null as a fail-closed usage error, never as "no pins."
function loadTrustFile(path: string): string[] | null {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    process.stderr.write(
      `chirindo verify: cannot read --trust-file ${path}: ${(e as Error).message}\n`,
    );
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    process.stderr.write(
      `chirindo verify: --trust-file ${path} is not valid JSON: ${(e as Error).message}\n`,
    );
    return null;
  }
  const list = Array.isArray(parsed)
    ? parsed
    : typeof parsed === "object" &&
        parsed !== null &&
        Array.isArray((parsed as { thumbprints?: unknown }).thumbprints)
      ? (parsed as { thumbprints: unknown[] }).thumbprints
      : null;
  if (list === null || !list.every((t) => typeof t === "string" && t.length > 0)) {
    process.stderr.write(
      `chirindo verify: --trust-file ${path} must be a JSON array of thumbprint strings ` +
        `or an object { "thumbprints": [ ... ] }\n`,
    );
    return null;
  }
  return list as string[];
}

// `chirindo trial-recorder` — the trial recorder behind a loopback endpoint.
// Usage errors exit 2 and a start failure exits 1, both before listening.
// It ends on SIGINT or SIGTERM by closing the server and the recorder (final
// checkpoint, at most 5 s), never by process.exit() (see cmdProxy).
async function cmdTrialRecorder(args: ParsedArgs): Promise<number> {
  const cmd = "trial-recorder";
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const serverLabel = args.flags.get("server-label");
  if (typeof serverLabel !== "string" || serverLabel === "") {
    process.stderr.write(`usage: chirindo ${cmd} --server-label <name> [--dir <path>] [--port <n>] [--host 127.0.0.1|::1] [--token-file <file>]\n`);
    return 2;
  }
  const host = args.flags.get("host") ?? "127.0.0.1";
  if (host !== "127.0.0.1" && host !== "::1") {
    process.stderr.write(`chirindo ${cmd}: --host must be 127.0.0.1 or ::1\n`);
    return 2;
  }
  const portFlag = args.flags.get("port") ?? String(TRIAL_DEFAULT_PORT);
  if (typeof portFlag !== "string" || !/^(0|[1-9][0-9]{0,4})$/.test(portFlag) || Number(portFlag) > 65_535) {
    process.stderr.write(`chirindo ${cmd}: --port must be an integer from 0 to 65535\n`);
    return 2;
  }
  // The same check as proxy --jwks-uri.
  const jwksUriFlag = args.flags.get("jwks-uri");
  let jwksUri: string | undefined;
  if (jwksUriFlag !== undefined) {
    let u: URL | undefined;
    try {
      u = typeof jwksUriFlag === "string" ? new URL(jwksUriFlag) : undefined;
    } catch {
      u = undefined;
    }
    if (u === undefined || u.protocol !== "https:") {
      process.stderr.write(`[chirindo] --jwks-uri must be a valid https:// URL\n`);
      return 2;
    }
    jwksUri = jwksUriFlag as string;
  }
  const witness = parseWitnessTarget(args, cmd);
  if (witness === null) return 2;
  const tokenFlag = args.flags.get("token-file");
  let token: string | undefined;
  if (tokenFlag !== undefined) {
    if (typeof tokenFlag !== "string") {
      process.stderr.write(`chirindo ${cmd}: --token-file takes a path\n`);
      return 2;
    }
    try {
      token = readFileSync(resolvePath(tokenFlag), "utf8").trim();
    } catch (e) {
      process.stderr.write(`chirindo ${cmd}: cannot read --token-file ${tokenFlag} (${(e as NodeJS.ErrnoException).code ?? "unreadable"})\n`);
      return 2;
    }
    if (token === "") {
      process.stderr.write(`chirindo ${cmd}: --token-file ${tokenFlag} is empty\n`);
      return 2;
    }
  }

  let recorder;
  try {
    recorder = openTrialRecorder({
      dir,
      serverLabel,
      ...(jwksUri !== undefined ? { jwksUri } : {}),
      ...(witness !== undefined ? { witness } : {}),
      log: (m) => process.stderr.write(m + "\n"),
      now: () => new Date().toISOString(),
    });
  } catch (e) {
    process.stderr.write(`[chirindo] ${cmd}: cannot start: ${(e as Error).message}\n[chirindo] run 'chirindo init --dir ${dir}' first if the identity is missing.\n`);
    return 1;
  }
  const server = createTrialServer({ recorder, host, port: Number(portFlag), ...(token !== undefined ? { token } : {}) });
  let bound: { port: number; url: string };
  try {
    bound = await server.listen();
  } catch (e) {
    process.stderr.write(`[chirindo] ${cmd}: cannot listen on ${host}:${portFlag} (${(e as NodeJS.ErrnoException).code ?? "error"})\n`);
    await recorder.close(SHUTDOWN_WITNESS_WAIT_MS);
    return 1;
  }
  process.stdout.write(JSON.stringify({ listening: bound.url }) + "\n");
  process.stderr.write(
    `[chirindo] ${cmd} up: session=${recorder.session_id} dir=${dir}` +
      (witness !== undefined ? ` witness=${witness.baseUrl}` : "") +
      (token !== undefined ? " token=required" : " token=none (any local process can call it)") +
      `\n`,
  );
  const shutdown = async () => {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    await server.close();
    await recorder.close(SHUTDOWN_WITNESS_WAIT_MS);
    process.stderr.write(`[chirindo] ${cmd} exiting\n`);
    process.exitCode = 0;
  };
  const onSignal = () => void shutdown();
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  return 0;
}

// `chirindo purchase-check` — the purchase check behind a loopback endpoint.
// Usage errors exit 2 and a start failure exits 1, both before listening. A
// token is required (T0 ruling 7). It ends on SIGINT or SIGTERM by closing
// the server and the check (final witness checkpoint, at most 5 s; the lock
// is released), never by process.exit().
async function cmdPurchaseCheck(args: ParsedArgs): Promise<number> {
  const cmd = "purchase-check";
  const usage = `usage: chirindo ${cmd} --token-file <file> [--dir <path>] [--port <n>] [--host 127.0.0.1|::1] [--server-label <name>]\n`;
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const tokenFlag = args.flags.get("token-file");
  if (typeof tokenFlag !== "string") {
    process.stderr.write(`chirindo ${cmd}: --token-file <file> is required\n` + usage);
    return 2;
  }
  let token: string;
  try {
    token = readFileSync(resolvePath(tokenFlag), "utf8").trim();
  } catch (e) {
    process.stderr.write(`chirindo ${cmd}: cannot read --token-file ${tokenFlag} (${(e as NodeJS.ErrnoException).code ?? "unreadable"})\n`);
    return 2;
  }
  if (token === "") {
    process.stderr.write(`chirindo ${cmd}: --token-file ${tokenFlag} is empty\n`);
    return 2;
  }
  const host = args.flags.get("host") ?? "127.0.0.1";
  if (host !== "127.0.0.1" && host !== "::1") {
    process.stderr.write(`chirindo ${cmd}: --host must be 127.0.0.1 or ::1\n`);
    return 2;
  }
  const portFlag = args.flags.get("port") ?? String(PURCHASE_DEFAULT_PORT);
  if (typeof portFlag !== "string" || !/^(0|[1-9][0-9]{0,4})$/.test(portFlag) || Number(portFlag) > 65_535) {
    process.stderr.write(`chirindo ${cmd}: --port must be an integer from 0 to 65535\n`);
    return 2;
  }
  const labelFlag = args.flags.get("server-label") ?? "purchase-check";
  if (typeof labelFlag !== "string" || labelFlag === "") {
    process.stderr.write(`chirindo ${cmd}: --server-label takes a non-empty name\n`);
    return 2;
  }
  // The same check as proxy --jwks-uri.
  const jwksUriFlag = args.flags.get("jwks-uri");
  let jwksUri: string | undefined;
  if (jwksUriFlag !== undefined) {
    let u: URL | undefined;
    try {
      u = typeof jwksUriFlag === "string" ? new URL(jwksUriFlag) : undefined;
    } catch {
      u = undefined;
    }
    if (u === undefined || u.protocol !== "https:") {
      process.stderr.write(`[chirindo] --jwks-uri must be a valid https:// URL\n`);
      return 2;
    }
    jwksUri = jwksUriFlag as string;
  }
  const witness = parseWitnessTarget(args, cmd);
  if (witness === null) return 2;

  let check;
  try {
    check = openPurchaseCheck({
      dir,
      serverLabel: labelFlag,
      ...(jwksUri !== undefined ? { jwksUri } : {}),
      ...(witness !== undefined ? { witness } : {}),
      now: () => new Date().toISOString(),
      log: (m) => process.stderr.write(m + "\n"),
    });
  } catch (e) {
    process.stderr.write(`[chirindo] ${cmd}: cannot start: ${(e as Error).message}\n`);
    return 1;
  }
  const server = createPurchaseServer({ check, host, port: Number(portFlag), token });
  let bound: { port: number; url: string };
  try {
    bound = await server.listen();
  } catch (e) {
    process.stderr.write(`[chirindo] ${cmd}: cannot listen on ${host}:${portFlag} (${(e as NodeJS.ErrnoException).code ?? "error"})\n`);
    await check.close();
    return 1;
  }
  process.stdout.write(JSON.stringify({ listening: bound.url }) + "\n");
  process.stderr.write(`[chirindo] ${cmd} up: session=${check.session_id} dir=${dir}` + (witness !== undefined ? ` witness=${witness.baseUrl}` : "") + " token=required\n");
  const shutdown = async () => {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    await server.close();
    await check.close();
    process.stderr.write(`[chirindo] ${cmd} exiting\n`);
    process.exitCode = 0;
  };
  const onSignal = () => void shutdown();
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  return 0;
}

// `chirindo trial-erase` — remove the retained arguments for one args_hash or
// one order reference. Exit 0 when every file could be read, 1 when some
// could not (an erasure that may be incomplete), 2 on a usage error.
function cmdTrialErase(args: ParsedArgs): number {
  const dir = resolvePath((args.flags.get("dir") as string) ?? DATA_DIR);
  const ah = args.flags.get("args-hash");
  const ref = args.flags.get("order-ref");
  const usage = "usage: chirindo trial-erase [--dir <path>] (--args-hash <sha256:hex> | --order-ref <ref>)\n";
  if ((ah === undefined) === (ref === undefined) || ah === true || ref === true) {
    process.stderr.write(usage);
    return 2;
  }
  if (typeof ah === "string" && !/^sha256:[0-9a-f]{64}$/.test(ah)) {
    process.stderr.write("chirindo trial-erase: --args-hash must be sha256: followed by 64 lowercase hex characters\n");
    return 2;
  }
  if (typeof ref === "string" && !PRINTABLE_256.test(ref)) {
    process.stderr.write("chirindo trial-erase: --order-ref must be 1 to 256 printable ASCII characters\n");
    return 2;
  }
  const r = eraseRetained(dir, typeof ah === "string" ? { argsHash: ah } : { orderRefSha256: sha256Tagged(ref as string) });
  for (const p of r.removed) process.stdout.write(JSON.stringify({ removed: p }) + "\n");
  process.stdout.write(JSON.stringify(r.unreadable > 0 ? { removed_count: r.removed.length, unreadable: r.unreadable } : { removed_count: r.removed.length }) + "\n");
  if (r.unreadable > 0) process.stderr.write(`chirindo trial-erase: ${r.unreadable} retained files could not be read; the erasure may be incomplete\n`);
  return r.unreadable > 0 ? 1 : 0;
}

// `chirindo payment verify` (B-464): a witness payment attestation against the
// chain. Exit 0 VERIFIED, 1 CONTRADICTED, 2 UNESTABLISHED or a usage error.
async function cmdPayment(args: ParsedArgs): Promise<number> {
  const usage = "usage: chirindo payment verify <attestation.json> --rpc <url> [--rpc <url2>] --pay-to <0x-address> [--receipt <file>] [--keys <file|https-url>] [--json]\n";
  const [sub, attPath] = args.positional;
  if (sub !== "verify" || attPath === undefined || args.positional.length !== 2) {
    process.stderr.write(usage);
    return 2;
  }
  const read = (p: string, what: string): string | null => {
    try {
      return readFileSync(resolvePath(p), "utf8");
    } catch (e) {
      process.stderr.write(`chirindo payment verify: cannot read ${what} ${p} (${(e as NodeJS.ErrnoException).code ?? "unreadable"})\n`);
      return null;
    }
  };
  const rpcs = args.multi.get("rpc") ?? [];
  const payTo = args.flags.get("pay-to");
  if (rpcs.length === 0 || typeof payTo !== "string") {
    process.stderr.write("chirindo payment verify: --rpc <url> and --pay-to <0x-address> are required\n" + usage);
    return 2;
  }
  const attText = read(attPath, "the attestation");
  if (attText === null) return 2;
  let receipt: string | undefined;
  const receiptFlag = args.flags.get("receipt");
  if (receiptFlag !== undefined) {
    if (typeof receiptFlag !== "string") { process.stderr.write(usage); return 2; }
    const t = read(receiptFlag, "the receipt");
    if (t === null) return 2;
    receipt = t;
  }
  let keys: PaymentKey[] | undefined;
  let keysUrl: string | undefined;
  const keysFlag = args.flags.get("keys");
  if (keysFlag !== undefined) {
    if (typeof keysFlag !== "string") { process.stderr.write(usage); return 2; }
    if (/^https?:\/\//.test(keysFlag)) {
      keysUrl = keysFlag;
    } else {
      const t = read(keysFlag, "the key set");
      if (t === null) return 2;
      try {
        const body = JSON.parse(t) as { keys?: unknown };
        if (!Array.isArray(body.keys)) throw new Error("no keys[] array");
        keys = body.keys as PaymentKey[];
      } catch (e) {
        process.stderr.write(`chirindo payment verify: --keys ${keysFlag} is not a key set (${(e as Error).message})\n`);
        return 2;
      }
    }
  }
  const v = await verifyPaymentAttestation(attText, { rpcUrl: rpcs, payTo, receipt, keys, keysUrl });
  if (args.flags.get("json") === true) {
    process.stdout.write(JSON.stringify(v) + "\n");
    return v.exit_code;
  }
  for (const c of v.checks) process.stdout.write(`${c.result.toUpperCase().padEnd(7)} ${c.name}: ${c.detail}\n`);
  for (const n of v.nodes) {
    for (const c of n.checks) process.stdout.write(`${c.result.toUpperCase().padEnd(7)} ${c.name} [${n.rpc}]: ${c.detail}\n`);
  }
  process.stdout.write(`${v.verdict} — ${v.summary}\n`);
  process.stdout.write("Limits:\n" + v.limits.map((l) => `  - ${l}\n`).join(""));
  return v.exit_code;
}

// `chirindo issuer-pack` (B-439): the CLI over src/issuer/pack.ts.
async function cmdIssuerPack(args: ParsedArgs): Promise<number> {
  const out = (o: unknown) => process.stdout.write(JSON.stringify(o) + "\n");
  const usage = (message: string): number => {
    out({ refusal: "invalid-input", message });
    return 2;
  };
  const str = (name: string): string | undefined => {
    const v = args.flags.get(name);
    return typeof v === "string" ? v : undefined;
  };
  for (const name of ["dir", "out", "instructions-dir", "request-file", "consent-file", "provider-key", "from", "to", "order-ref", "instruction", "charge-file", "key", "jwks", "witness", "witness-key", "witness-name", "now", "grant-issuers", "grant-required-scope", "grant-key-proofs"]) {
    if (args.flags.get(name) === true) return usage(`--${name} takes a value`);
  }
  for (const name of ["dir", "out", "instructions-dir", "request-file", "consent-file", "provider-key"]) {
    if (str(name) === undefined) return usage(`--${name} is required`);
  }
  const outPath = resolvePath(str("out")!);
  if (existsSync(outPath)) return usage(`--out ${outPath} exists; the pack is never written over a file`);
  const picks = [str("from") !== undefined || str("to") !== undefined, str("order-ref") !== undefined, str("instruction") !== undefined].filter(Boolean).length;
  if (picks !== 1) return usage("give exactly one selection: --from with --to, --order-ref, or --instruction");
  let selection: Selection;
  if (str("instruction") !== undefined) selection = { kind: "instruction", sha256: str("instruction")! };
  else if (str("order-ref") !== undefined) {
    // Split at the last colon: a merchant id is an origin (https://host or https://host:port).
    const ref = str("order-ref")!;
    const k = ref.lastIndexOf(":");
    if (k <= 0 || k === ref.length - 1) return usage("--order-ref must be <merchant>:<order_ref>");
    selection = { kind: "order", merchant: ref.slice(0, k), orderRef: ref.slice(k + 1) };
  } else {
    if (str("from") === undefined || str("to") === undefined) return usage("--from and --to go together");
    selection = { kind: "range", from: str("from")!, to: str("to")! };
  }
  if (str("key") !== undefined && str("jwks") !== undefined) return usage("--key and --jwks are alternatives; pass at most one");
  const jwks = str("jwks");
  if (jwks !== undefined && !jwks.startsWith("https://")) return usage("--jwks must be an https:// URL");
  let witness: WitnessMode | undefined;
  const fileOnly = args.flags.get("witness-file-only") === true;
  if (str("witness") !== undefined && fileOnly) return usage("--witness and --witness-file-only are alternatives");
  if (str("witness") !== undefined || fileOnly) {
    if (str("witness-key") === undefined) return usage("a witness check needs --witness-key (the pinned witness key)");
    const pinned = loadPinnedWitnessKey(str("witness-key")!, undefined, "issuer-pack");
    if (pinned === null) return 2;
    const name = str("witness-name") ?? (fileOnly ? DEFAULT_WITNESS_NAME : undefined);
    if (name === undefined) return usage("--witness needs --witness-name");
    if (fileOnly) witness = { mode: "sidecar", pinned, name };
    else {
      let baseUrl: string;
      try {
        baseUrl = checkWitnessBaseUrl(str("witness")!);
      } catch (e) {
        return usage((e as Error).message);
      }
      witness = { mode: "online", baseUrl, pinned, name };
    }
  } else if (str("witness-key") !== undefined || str("witness-name") !== undefined) {
    return usage("--witness-key and --witness-name need --witness or --witness-file-only");
  }
  const r = await buildIssuerPack({
    dir: resolvePath(str("dir")!),
    selection,
    instructionsDir: resolvePath(str("instructions-dir")!),
    requestFile: resolvePath(str("request-file")!),
    consentFile: resolvePath(str("consent-file")!),
    consentMissingOk: args.flags.get("consent-missing-ok") === true,
    providerKeyFile: resolvePath(str("provider-key")!),
    allowFailed: args.flags.get("allow-failed") === true,
    sameParty: args.flags.get("same-party") === true,
    ...(str("charge-file") !== undefined ? { chargeFile: resolvePath(str("charge-file")!) } : {}),
    ...(str("key") !== undefined ? { keyFile: resolvePath(str("key")!) } : {}),
    ...(jwks !== undefined ? { jwksUrl: jwks } : {}),
    ...(witness !== undefined ? { witness } : {}),
    ...(str("now") !== undefined ? { now: str("now")! } : {}),
    ...(str("grant-issuers") !== undefined ? { grantIssuersFile: resolvePath(str("grant-issuers")!) } : {}),
    ...(str("grant-required-scope") !== undefined ? { grantRequiredScope: str("grant-required-scope")! } : {}),
    ...(str("grant-key-proofs") !== undefined ? { grantKeyProofsDir: resolvePath(str("grant-key-proofs")!) } : {}),
  });
  if (!r.ok) {
    out({ refusal: r.refusal, message: r.message });
    return r.exit;
  }
  try {
    writeFileSync(outPath, r.zip, { flag: "wx" });
  } catch (e) {
    return usage(`cannot write --out ${outPath} (${(e as NodeJS.ErrnoException).code ?? "error"})`);
  }
  out({ out: outPath, manifest_sha256: r.manifestSha256, members: r.members.length + 2, failure: r.failure });
  return 0;
}

async function cmdIssuerPackCheck(args: ParsedArgs): Promise<number> {
  const usageLine =
    "usage: chirindo issuer-pack-check <pack.zip> [--expect-thumbprint <thumbprint>]... [--expect-grant-issuer-thumbprint <thumbprint>]... [--expect-key-history-observer <thumbprint>]... [--key-history-witness-key <hex|jwk-file> [--key-history-witness-name <name>] [--key-history-witness <base-url>]] [--require-grant-key-history] [--json]\n";
  const p = args.positional[0];
  if (p === undefined) {
    process.stderr.write(usageLine);
    return 2;
  }
  // A pin given with no value is a usage error, never an unpinned check; so is
  // --json given a value (--json=1), which takes none.
  const json = args.flags.get("json");
  const requireKh = args.flags.get("require-grant-key-history");
  const valued = ["expect-thumbprint", "expect-grant-issuer-thumbprint", "expect-key-history-observer", "key-history-witness-key", "key-history-witness-name", "key-history-witness"];
  if (valued.some((n) => args.flags.get(n) === true) || (json !== undefined && json !== true) || (requireKh !== undefined && requireKh !== true)) {
    process.stderr.write(usageLine);
    return 2;
  }
  const expectThumbprints = args.multi.get("expect-thumbprint") ?? [];
  const expectGrantIssuerThumbprints = args.multi.get("expect-grant-issuer-thumbprint") ?? [];
  const expectKeyHistoryObserverThumbprints = args.multi.get("expect-key-history-observer") ?? [];
  const khKeys = args.multi.get("key-history-witness-key") ?? [];
  const khNames = args.multi.get("key-history-witness-name") ?? [];
  const khUrls = args.multi.get("key-history-witness") ?? [];
  if (khKeys.length > 1 || khNames.length > 1 || khUrls.length > 1 || ((khNames.length > 0 || khUrls.length > 0) && khKeys.length === 0)) {
    process.stderr.write("chirindo issuer-pack-check: give --key-history-witness-key once, and --key-history-witness-name and --key-history-witness only with it\n");
    process.stderr.write(usageLine);
    return 2;
  }
  let keyHistoryWitnessKeys: ProofWitnessKey[] | undefined;
  if (khKeys.length === 1) {
    const pinned = loadPinnedWitnessKey(khKeys[0]!, undefined, "issuer-pack-check");
    if (pinned === null) return 2;
    let baseUrl: string | undefined;
    if (khUrls.length === 1) {
      try {
        baseUrl = checkWitnessBaseUrl(khUrls[0]!);
      } catch (e) {
        process.stderr.write(`chirindo issuer-pack-check: ${(e as Error).message}\n`);
        return 2;
      }
    }
    keyHistoryWitnessKeys = [{ name: khNames[0] ?? DEFAULT_WITNESS_NAME, publicKeyHex: pinned.hex, keyId: pinned.id, ...(baseUrl !== undefined ? { baseUrl } : {}) }];
  }
  let bytes: Buffer;
  try {
    bytes = readFileSync(resolvePath(p));
  } catch (e) {
    process.stderr.write(`chirindo issuer-pack-check: cannot read ${p} (${(e as NodeJS.ErrnoException).code ?? "error"})\n`);
    return 2;
  }
  const c = await checkIssuerPack(bytes, {
    expectThumbprints,
    expectGrantIssuerThumbprints,
    expectKeyHistoryObserverThumbprints,
    ...(keyHistoryWitnessKeys !== undefined ? { keyHistoryWitnessKeys } : {}),
    requireGrantKeyHistory: requireKh === true,
  });
  if (json === true) {
    const v23 = c.pack_version === "issuer-pack/2" || c.pack_version === "issuer-pack/3";
    process.stdout.write(
      JSON.stringify({
        v: "issuer-pack-check-result/1",
        verdict: c.verdict,
        provider_thumbprint: c.provider_thumbprint,
        gate_thumbprint: c.gate_thumbprint,
        gate_pinned: c.gate_pinned,
        // issuer-pack/2 and /3 only, so the result for an issuer-pack/1 pack is as before.
        ...(v23 ? { pack_version: c.pack_version, grant_issuer_pinned: c.grant_issuer_pinned, policy_digests: c.policy_digests } : {}),
        // L-18: issuer-pack/3, or any pack checked with --require-grant-key-history.
        ...(c.pack_version === "issuer-pack/3" || requireKh === true ? { grant_key_history: c.grant_key_history } : {}),
        checks: c.checks.map((k) => ({ id: k.id, state: k.state, message: k.message })),
      }) + "\n",
    );
  } else process.stdout.write(c.lines.join("\n") + "\n");
  return c.ok ? 0 : 1;
}

// The arguments `chirindo issuer-proof-check` and `chirindo key-history-check`
// share. Returns the exit code (2) on a usage error, after printing it.
interface ProofCheckArgs {
  path: string;
  json: boolean;
  offline: boolean;
  require: number;
  witnessKeys: ProofWitnessKey[];
  expectThumbprint?: string;
}
function parseProofCheckArgs(args: ParsedArgs, cmd: string, usageLine: string, tpWhat: string): ProofCheckArgs | number {
  const usage = (why?: string): number => {
    if (why !== undefined) process.stderr.write(`chirindo ${cmd}: ${why}\n`);
    process.stderr.write(usageLine);
    return 2;
  };
  const p = args.positional[0];
  if (p === undefined || args.positional.length > 1) return usage();
  for (const name of ["expect-thumbprint", "witness-key", "witness", "witness-name", "require"]) {
    if (args.flags.get(name) === true) return usage(`--${name} takes a value`);
  }
  const json = args.flags.get("json");
  const offline = args.flags.get("offline");
  if ((json !== undefined && json !== true) || (offline !== undefined && offline !== true)) return usage();
  const tps = args.multi.get("expect-thumbprint") ?? [];
  if (tps.length > 1) return usage(`--expect-thumbprint names the one ${tpWhat} key; give it once`);
  const keys = args.multi.get("witness-key") ?? [];
  const urls = args.multi.get("witness") ?? [];
  const names = args.multi.get("witness-name") ?? [];
  if (keys.length > 1 && (urls.length !== keys.length || names.length !== keys.length)) {
    return usage("with more than one --witness-key, give one --witness and one --witness-name per key, in the same order");
  }
  if (urls.length > keys.length || names.length > keys.length) return usage("--witness and --witness-name each go with a --witness-key");
  let require = 1;
  const reqFlag = args.flags.get("require");
  if (typeof reqFlag === "string") {
    if (!/^[1-9][0-9]{0,3}$/.test(reqFlag)) return usage("--require must be a whole number from 1");
    require = Number(reqFlag);
  }
  const witnessKeys: ProofWitnessKey[] = [];
  for (const [i, k] of keys.entries()) {
    const pinned = loadPinnedWitnessKey(k, undefined, cmd);
    if (pinned === null) return 2;
    let baseUrl: string;
    try {
      baseUrl = checkWitnessBaseUrl(urls[i] ?? "https://api.headlessoracle.com");
    } catch (e) {
      return usage((e as Error).message);
    }
    const name = names[i] ?? DEFAULT_WITNESS_NAME;
    if (witnessKeys.some((w) => w.name === name)) return usage(`two witness keys are named ${name}`);
    witnessKeys.push({ name, publicKeyHex: pinned.hex, keyId: pinned.id, baseUrl });
  }
  return { path: p, json: json === true, offline: offline === true, require, witnessKeys, ...(tps[0] !== undefined ? { expectThumbprint: tps[0] } : {}) };
}

// Reads a proof file. A file that is not JSON gives null, which the verifier
// reports as a malformed bundle (FAIL); a file that cannot be read is exit 2.
function readProofFile(p: string, cmd: string): { ok: true; bundle: unknown } | { ok: false } {
  try {
    return { ok: true, bundle: strictJsonParse(readFileSync(resolvePath(p), "utf8")) };
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code !== undefined) {
      process.stderr.write(`chirindo ${cmd}: cannot read ${p} (${code})\n`);
      return { ok: false };
    }
    return { ok: true, bundle: null };
  }
}

// `chirindo issuer-proof-check`: the CLI over src/issuer-records/proof.ts.
async function cmdIssuerProofCheck(args: ParsedArgs): Promise<number> {
  const a = parseProofCheckArgs(
    args,
    "issuer-proof-check",
    "usage: chirindo issuer-proof-check <bundle.json> [--expect-thumbprint <tp>] [--witness-key <hex|jwk-file>]... [--witness <base-url>]... [--witness-name <name>]... [--require <k>] [--offline] [--json]\n",
    "issuer",
  );
  if (typeof a === "number") return a;
  const f = readProofFile(a.path, "issuer-proof-check");
  if (!f.ok) return 2;
  const r = await verifyIssuerProof(f.bundle, {
    witnessKeys: a.witnessKeys,
    require: a.require,
    online: !a.offline,
    ...(a.expectThumbprint !== undefined ? { issuerKeyThumbprint: a.expectThumbprint } : {}),
  });
  if (a.json) process.stdout.write(JSON.stringify(r) + "\n");
  else process.stdout.write(formatIssuerProofResult(r).join("\n") + "\n");
  return r.verdict === "OK" ? 0 : 1;
}

// `chirindo witness-serve`: the reference witness on node:http. Usage errors
// exit 2 and a start failure exits 1, both before listening. It ends on
// SIGINT or SIGTERM by closing the server, never by process.exit().
async function cmdWitnessServe(args: ParsedArgs): Promise<number> {
  const cmd = "witness-serve";
  const usage = (why: string): number => {
    process.stderr.write(
      `chirindo ${cmd}: ${why}\nusage: chirindo ${cmd} [--port <n>] [--host <addr>] [--data <dir>] [--name <witness-name>] [--key-id <id>]\n`,
    );
    return 2;
  };
  for (const f of ["port", "host", "data", "name", "key-id"]) {
    if (args.flags.get(f) === true) return usage(`--${f} takes a value`);
  }
  if (args.positional.length > 0) return usage(`unexpected argument ${args.positional[0]}`);
  const portFlag = (args.flags.get("port") as string | undefined) ?? "8787";
  if (!/^(0|[1-9][0-9]{0,4})$/.test(portFlag) || Number(portFlag) > 65_535) return usage("--port must be an integer from 0 to 65535");
  const host = (args.flags.get("host") as string | undefined) ?? "127.0.0.1";
  const dir = resolvePath((args.flags.get("data") as string | undefined) ?? "witness-data");
  const name = args.flags.get("name") as string | undefined;
  if (name !== undefined && !/^[\x21-\x7e]{1,253}$/.test(name)) return usage("--name must be 1 to 253 printable ASCII characters, no spaces");
  const keyId = args.flags.get("key-id") as string | undefined;
  if (keyId !== undefined && !/^[A-Za-z0-9._-]{1,64}$/.test(keyId)) return usage("--key-id must be 1 to 64 of A-Z a-z 0-9 . _ -");
  let w;
  try {
    w = await startReferenceWitness({
      dir,
      port: Number(portFlag),
      host,
      ...(name !== undefined ? { name } : {}),
      ...(keyId !== undefined ? { keyId } : {}),
    });
  } catch (e) {
    process.stderr.write(`[chirindo] ${cmd}: cannot start: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}\n`);
    return 1;
  }
  process.stdout.write(
    JSON.stringify({ listening: w.url, witness: w.name, key_id: w.keyId, public_key: w.publicKeyHex, public_key_jwk: w.publicKeyPath }) + "\n",
  );
  process.stderr.write(
    `[chirindo] ${cmd} up: witness=${w.name} key_id=${w.keyId} public_key=${w.publicKeyHex} data=${dir}\n` +
      (host === "127.0.0.1" || host === "::1" || host === "localhost"
        ? ""
        : `[chirindo] ${cmd}: listening on ${host} over plain http; clients accept http only on loopback, so serve it to others behind https\n`),
  );
  const shutdown = async () => {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    await w.close();
    process.stderr.write(`[chirindo] ${cmd} exiting\n`);
    process.exitCode = 0;
  };
  const onSignal = () => void shutdown();
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);
  return 0;
}

// `chirindo key-history-check`: the CLI over src/issuer-records/key-proof.ts.
async function cmdKeyHistoryCheck(args: ParsedArgs): Promise<number> {
  const a = parseProofCheckArgs(
    args,
    "key-history-check",
    "usage: chirindo key-history-check <proof.json> [--expect-thumbprint <observer-tp>] [--witness-key <hex|jwk-file>]... [--witness <base-url>]... [--witness-name <name>]... [--require <k>] [--offline] [--json]\n",
    "observer",
  );
  if (typeof a === "number") return a;
  const f = readProofFile(a.path, "key-history-check");
  if (!f.ok) return 2;
  const r = await verifyKeyProof(f.bundle, {
    witnessKeys: a.witnessKeys,
    require: a.require,
    online: !a.offline,
    ...(a.expectThumbprint !== undefined ? { observerKeyThumbprint: a.expectThumbprint } : {}),
  });
  if (a.json) process.stdout.write(JSON.stringify(r) + "\n");
  else process.stdout.write(formatKeyProofResult(r).join("\n") + "\n");
  return r.verdict === "OK" ? 0 : 1;
}

async function main(argv: string[]): Promise<number> {
  const args = parseArgs(argv);
  if (args.command === "--version" || args.command === "-v" || args.command === "version") {
    process.stdout.write(`${GATE_VERSION}\n`);
    return 0;
  }
  if (
    args.command === undefined ||
    args.command === "-h" ||
    args.command === "--help" ||
    args.command === "help"
  ) {
    process.stdout.write(helpText());
    return args.command === undefined ? 2 : 0;
  }
  const spec = COMMANDS.get(args.command);
  if (spec === undefined) {
    process.stderr.write(`unknown command: ${args.command}\n`);
    process.stderr.write(helpText());
    return 2;
  }
  if (spec.ownTable === true) {
    if (args.positional.length === 0 && args.flags.size === 0 && args.passthrough.length === 0) {
      process.stdout.write(WITNESS_USAGE);
      return 2;
    }
    return await runWitnessCli(args);
  }
  // L-21: help, unknown flags and stray arguments are settled here, before the
  // command reads a file, writes one, binds a port or sends a request.
  // Arguments after `--` belong to proxy's downstream command and are never
  // read as help or flags; on any other command they are refused.
  if (args.flags.has("help") || args.positional.includes("-h")) {
    process.stdout.write(commandUsage(args.command));
    return 0;
  }
  const unknown = unknownFlagOf(args, spec);
  if (unknown !== undefined) {
    const message = `unknown flag ${unknown} (valid flags: ${spec.flags.map((f) => `--${f}`).join(", ")}; --help prints the usage)`;
    if (spec.jsonRefusal === true) process.stdout.write(JSON.stringify({ refusal: "invalid-input", message }) + "\n");
    else process.stderr.write(`chirindo ${args.command}: ${message}\n`);
    return 2;
  }
  const stray = strayArgumentOf(args.command, args, spec);
  if (stray !== undefined) {
    if (spec.jsonRefusal === true) process.stdout.write(JSON.stringify({ refusal: "invalid-input", message: stray }) + "\n");
    else process.stderr.write(`chirindo ${args.command}: ${stray}\n`);
    return 2;
  }
  switch (args.command) {
    case "init":
      return cmdInit(args);
    case "export-jwks":
      return cmdExportJwks(args);
    case "proxy":
      return cmdProxy(args);
    case "checkpoint":
      return await cmdCheckpoint(args);
    case "verify":
      return await cmdVerify(args);
    case "trial-recorder":
      return await cmdTrialRecorder(args);
    case "otel-receiver":
      return await runOtelReceiverCli(args);
    case "trial-erase":
      return cmdTrialErase(args);
    case "purchase-check":
      return await cmdPurchaseCheck(args);
    case "payment":
      return await cmdPayment(args);
    case "issuer-pack":
      return await cmdIssuerPack(args);
    case "issuer-pack-check":
      return await cmdIssuerPackCheck(args);
    case "issuer-proof-check":
      return await cmdIssuerProofCheck(args);
    case "witness-serve":
      return await cmdWitnessServe(args);
    case "key-history-check":
      return await cmdKeyHistoryCheck(args);
    default:
      process.stderr.write(`unknown command: ${args.command}\n`);
      process.stderr.write(helpText());
      return 2;
  }
}

// A command that waits for something that never comes ends with nothing said, and for Node that
// is success. For a check it would be a pass.
const silent = (): void => {
  process.stderr.write("NOT DONE: this stopped before it had an answer. That is a fault of this program, and says nothing about the log. Please report it.\n");
  process.exitCode = 4;
};
if (process.argv[2] === "witness") process.once("beforeExit", silent);

main(process.argv.slice(2)).finally(() => process.off("beforeExit", silent)).then(
  (code) => {
    process.exitCode = code;
  },
  (e) => {
    process.stderr.write(`fatal: ${(e as Error).message}\n`);
    process.exitCode = 1;
  },
);
