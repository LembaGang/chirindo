// createPurchaseCheck: the before-purchase instruction check with its record
// (B-432, design rev 3 §4 and §5 with the T0 and T1 rulings). A provider's
// code calls check() before it mints a credential or charges. The answer is
// allow or deny with the reasons, and each decision made on a well-formed
// request is a signed, hash-chained receipt (appendReceipt's format, so
// `chirindo verify` reads it) written BEFORE the answer is returned.
//
// Files under the data directory:
//   purchase-chains/.lock                       the pid of the process holding the dir
//   purchase-chains/<session_id>.jsonl          one chain per process session
//   purchase-chains/<session_id>.jsonl.witness.ndjson   its witness sidecar
//   purchase-args/<session_id>/<seq>-<32 hex>.json      each receipt's arguments, as JCS bytes
//   purchase-grants/<session_id>/<64 hex>.jwt            with the grant option: each grant a
//                                                        receipt names in check.grant, its exact
//                                                        bytes, named by their sha256
// Never dir/chains or dir/args, which are the trial recorder's.

import { randomBytes } from "node:crypto";
import { closeSync, openSync, readdirSync, readFileSync, rmSync, statSync, truncateSync, writeFileSync, writeSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { ProxyCheckpointer, type Recorded } from "../checkpoint.js";
import { appendReceipt } from "../receipt.js";
import { ensureDir, ensureFile, lockIsLive } from "../trial/files.js";
import type { TrialWitnessOptions } from "../trial/types.js";
import {
  DEFAULT_WITNESS_KEY_ID,
  checkWitnessBaseUrl,
  isWitnessAccountKey,
  parseWitnessKeyArg,
  witnessPubFromRaw,
  type WitnessReceipt,
  type WitnessTarget,
} from "../witness.js";
import {
  IDENTITY_FILENAME,
  PRIVATE_KEY_FILENAME,
  argsHash,
  contentOf,
  entryHashOfCanonical,
  formatVerifyResult,
  genesisPrevHash,
  jcsBytes,
  loadFullIdentity,
  readChainFile,
  rfc7638Thumbprint,
  runVerify,
  type LoadedFullIdentity,
  type SignedRecord,
} from "../vendor/recorder/index.js";
import { cardLimitsOf, checkOptions, judgeInput, judgeLimits, type CardLimitRow, type Prepared } from "./limits.js";
import { isPlainObject, jcsSha256 } from "./m6.js";
import {
  PURCHASE_CHECK_VERSION,
  PURCHASE_CHECK_VERSION_GRANT,
  type AnyPurchaseCheckMember,
  type PurchaseCheckMember,
  type PurchaseGrantMember,
} from "./member.js";
import { agentKey, readIssuers, sha256Of, verifyWag, type WagIssuer } from "../wag/verify.js";
import { compareInstants } from "./time.js";

const TOOL_NAME = "check";
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
// The verifier's timestamp rule (cli/verify.ts): a record more than 5 s
// earlier than one before it is a regression, so it is never written.
const MAX_SKEW_MS = 5_000;
const CLOSE_WITNESS_WAIT_MS = 5_000;
// The trial recorder's MAX_AWAIT_MS (src/trial/recorder.ts). The recorder
// clamps a larger value; checkWitnessed refuses it at construction instead,
// so a caller never waits less than it asked for without knowing.
const MAX_WITNESS_WAIT_MS = 3_500;

export interface AwaitWitnessOptions {
  // How long checkWitnessed waits for this decision's own witness receipt:
  // a positive integer of at most 3,500 ms.
  timeoutMs: number;
}

export interface PurchaseCheckOptions {
  // The data directory; `chirindo init --dir <dir>` creates its identity.
  dir: string;
  // The `server` member of every receipt. Default "purchase-check".
  serverLabel?: string;
  // https URL of the operator's published JWKS, stamped into every receipt.
  jwksUri?: string;
  // Checkpoints of the chain head go to this witness, asynchronously; a
  // witness failure is a sidecar line and never changes an answer.
  witness?: TrialWitnessOptions;
  // Off by default. When set, checkWitnessed waits up to timeoutMs for the
  // witness receipt of the decision's own record. It needs `witness` with a
  // pinnedKey. check() is unchanged by it.
  awaitWitness?: AwaitWitnessOptions;
  // The gate clock, for tests. A clock that throws or answers no ISO UTC
  // calendar instant makes every answer deny record-failed (T0 ruling 4).
  now?: () => string;
  // Off by default (WAG-01). When set, every check also requires a WIMSE
  // Workload Authorization Grant (draft-carleton-workload-authz-grant-02) in
  // CheckInput.grant, verified offline at the decision's own time under the
  // issuers given here; its findings go in check.grant and
  // check.grant_reasons, never in check.reasons, and receipts carry check.v
  // purchase-check/0.2. Unset, the check and its receipts are exactly those
  // of purchase-check/0.1.
  grant?: PurchaseGrantOptions;
}

export interface PurchaseGrantOptions {
  // The Workload Identity Providers the provider trusts, each with its JWK
  // Set; keys are never taken from a grant (Section 6.1).
  issuers: WagIssuer[];
  // The identifiers accepted as the grant's aud.
  audiences: string[];
  // A scope token every grant must carry.
  requiredScope?: string;
  // The only mode: a check without a grant that verifies is denied.
  mode: "require";
}

export interface CheckInput {
  // The instruction's JSON text, so duplicate members are detectable.
  instruction: string;
  order: unknown;
  // With the grant option: the grant, a JWT, exactly as the agent presented
  // it. A bearer credential: it is kept under purchase-grants/ and never
  // written to a receipt, its arguments, a log line or an error.
  grant?: string;
}

export interface CheckResult {
  decision: "allow" | "deny";
  reasons: string[];
  exceeded: string[];
  card_limits: CardLimitRow[];
  // The M6 digest; the JCS digest of the parsed instruction on a step 2 deny;
  // null when the input was refused at step 1 or no decision could be made.
  instruction_sha256: string | null;
  // The time of the decision; for a repeat, the time of the allow it returns;
  // null when the gate clock failed.
  at: string | null;
  // The receipt of this decision (for a repeat, the earlier allow's); null
  // when nothing was written (step 1, record-failed).
  receipt: { seq: number; entry_hash: string } | null;
  // True when this is an earlier allow returned again: not a second purchase.
  repeat: boolean;
  // Only with the grant option. The grant's reasons, beside `reasons`; the
  // decision is allow only when both are empty.
  grant_reasons?: string[];
  // Only with the grant option: check.grant as recorded, or null.
  grant?: PurchaseGrantMember | null;
  // Only with the grant option: how many earlier decisions in this session
  // (receipts written) cited a grant with the same iss and jti. Reuse is
  // reported, not denied: draft -02 Section 9 leaves replay open.
  grant_jti_prior_decisions?: number;
}

// What checkWitnessed learned about the witness for this decision's record.
export type WitnessStatus =
  // The receipt the witness client accepted for this record's own checkpoint,
  // every member as received. If the sidecar write failed, the sidecar line
  // lacks it, so the caller should keep the receipt from this answer.
  | { status: "witnessed"; receipt: WitnessReceipt }
  | {
      status: "unwitnessed";
      reason: "timeout" | "error" | "refused" | "mismatch" | "fork" | "closed" | "repeat";
      // When the reason came from one: the witness client's error string or, on
      // a non-2xx answer, the witness server's own error string passed through
      // verbatim. It is text from the witness, not a fixed list.
      code?: string;
    }
  // The answer wrote no record (a step 1 refusal or record-failed).
  | { status: "no-record" };

export interface WitnessedCheckResult extends CheckResult {
  witness: WitnessStatus;
}

export interface PurchaseCheck {
  readonly session_id: string;
  readonly dir: string;
  // Synchronous; never throws.
  check(input: CheckInput): CheckResult;
  // The same decision and record as check(), then a wait of up to
  // awaitWitness.timeoutMs for the witness receipt of that record. Rejects
  // when the awaitWitness option is not set. The decision never depends on
  // the witness.
  checkWitnessed(input: CheckInput): Promise<WitnessedCheckResult>;
  // Final witness checkpoint (at most 5 s), then the lock is released.
  close(): Promise<void>;
}

// Internal: options after validation, with the tests' fault injection.
export interface ResolvedPurchaseOptions {
  dir: string;
  serverLabel: string;
  jwksUri?: string;
  witness?: WitnessTarget;
  // Set only by a valid awaitWitness option.
  awaitWitnessMs?: number;
  // Set only by a valid grant option.
  grant?: { issuers: WagIssuer[]; audiences: string[]; requiredScope?: string };
  now: () => string;
  log: (line: string) => void;
  appendEntry?: typeof appendReceipt;
  writeArgs?: (path: string, bytes: Buffer) => void;
  truncateChain?: (path: string, length: number) => void;
}

function fail(msg: string): never {
  throw new Error(`createPurchaseCheck: ${msg}`);
}

// Validates the options and opens the check. Throws on invalid options, a
// missing or legacy identity, a held or stale lock, or a chain that does not
// verify; nothing after it throws.
export function createPurchaseCheck(options: PurchaseCheckOptions): PurchaseCheck {
  if (typeof options !== "object" || options === null) fail("options must be an object");
  const { dir, serverLabel = "purchase-check", jwksUri, witness, awaitWitness, now, grant } = options;
  if (typeof dir !== "string" || dir === "") fail("dir must be a non-empty string");
  if (typeof serverLabel !== "string" || serverLabel === "") fail("serverLabel must be a non-empty string");
  if (jwksUri !== undefined) {
    let u: URL;
    try {
      u = new URL(jwksUri);
    } catch {
      fail("jwksUri is not a valid URL");
    }
    if (u.protocol !== "https:") fail("jwksUri must be an https:// URL");
  }
  if (now !== undefined && typeof now !== "function") fail("now must be a function");
  const awaitWitnessMs = awaitWitness !== undefined ? awaitWitnessMsOf(awaitWitness, witness) : undefined;
  const grantOptions = grant !== undefined ? grantOptionsOf(grant) : undefined;
  return openPurchaseCheck({
    dir: isAbsolute(dir) ? dir : resolve(process.cwd(), dir),
    serverLabel,
    ...(jwksUri !== undefined ? { jwksUri } : {}),
    ...(witness !== undefined ? { witness: witnessTarget(witness) } : {}),
    ...(awaitWitnessMs !== undefined ? { awaitWitnessMs } : {}),
    ...(grantOptions !== undefined ? { grant: grantOptions } : {}),
    now: now ?? (() => new Date().toISOString()),
    log: (l) => process.stderr.write(l + "\n"),
  });
}

// The awaitWitness option. A wait is only worth the receipt it returns, so it
// needs a witness whose key is pinned: without a pin the client takes the key
// from the same host that signs the receipt (src/witness.ts fetchWitnessKey).
function awaitWitnessMsOf(a: AwaitWitnessOptions, witness: TrialWitnessOptions | undefined): number {
  if (typeof a !== "object" || a === null) fail("awaitWitness must be an object { timeoutMs }");
  if (witness === undefined) fail("awaitWitness needs a witness: set the witness option too");
  if (typeof witness === "object" && witness !== null && witness.pinnedKey === undefined) {
    fail("awaitWitness needs witness.pinnedKey: a witness receipt is only checked against a pinned witness key");
  }
  const ms = a.timeoutMs;
  if (!Number.isSafeInteger(ms) || ms <= 0 || ms > MAX_WITNESS_WAIT_MS) {
    fail(`awaitWitness.timeoutMs must be a positive integer of at most ${MAX_WITNESS_WAIT_MS} ms (a larger value is refused, not reduced)`);
  }
  return ms;
}

// The grant option, validated and copied, so a later change to the caller's
// objects does not reach the check.
function grantOptionsOf(g: PurchaseGrantOptions): NonNullable<ResolvedPurchaseOptions["grant"]> {
  if (typeof g !== "object" || g === null) fail("grant must be an object { issuers, audiences, requiredScope?, mode }");
  if (g.mode !== "require") fail('grant.mode must be "require"');
  let issuers: WagIssuer[];
  try {
    issuers = structuredClone(g.issuers);
    readIssuers(issuers);
  } catch (e) {
    fail(`grant.issuers: ${(e as Error).message}`);
  }
  if (!Array.isArray(g.audiences) || g.audiences.length === 0 || !g.audiences.every((a) => typeof a === "string" && a.length > 0)) {
    fail("grant.audiences must be a non-empty list of non-empty strings");
  }
  if (g.requiredScope !== undefined && (typeof g.requiredScope !== "string" || !/^[\x21\x23-\x5B\x5D-\x7E]+$/.test(g.requiredScope))) {
    fail("grant.requiredScope must be one scope token");
  }
  return { issuers, audiences: [...g.audiences], ...(g.requiredScope !== undefined ? { requiredScope: g.requiredScope } : {}) };
}

// What the gate learned about the grant of one check.
interface GrantJudgement {
  reasons: string[];
  member: PurchaseGrantMember | null;
  // The sha256 of the grant as presented, when it was a string; null otherwise.
  presented: string | null;
  // The grant's text, kept only to be stored when member is set.
  text: string | null;
}

// Judges the grant at the decision's own time. Never throws.
export function judgeGrant(text: unknown, at: string, g: NonNullable<ResolvedPurchaseOptions["grant"]>): GrantJudgement {
  if (text === undefined) return { reasons: ["grant-missing"], member: null, presented: null, text: null };
  const presented = typeof text === "string" ? sha256Of(text) : null;
  const r = verifyWag(text, { issuers: g.issuers, audiences: g.audiences, at, ...(g.requiredScope !== undefined ? { requiredScope: g.requiredScope } : {}) });
  const v = r.ok ? r.grant : r.grant;
  const member: PurchaseGrantMember | null =
    v === undefined ? null : { iss: v.iss, sub: v.sub, agent: agentKey(v), aud: v.aud, jti: v.jti, iat: v.iat, exp: v.exp, scope: v.scope, sha256: v.sha256 };
  const reasons = r.ok ? [] : r.problem === "expired" ? ["grant-expired"] : r.problem === "not-yet-valid" ? ["grant-not-yet-valid"] : [`grant-invalid:${r.problem}`];
  return { reasons, member, presented, text: member !== null ? (text as string) : null };
}

// The trial recorder's witness options, read the same way.
function witnessTarget(w: TrialWitnessOptions): WitnessTarget {
  if (typeof w !== "object" || w === null) fail("witness must be an object");
  if (typeof w.name !== "string" || w.name === "") fail("witness.name must be a non-empty string");
  let baseUrl: string;
  try {
    baseUrl = checkWitnessBaseUrl(String(w.baseUrl));
  } catch (e) {
    fail(`witness.baseUrl: ${(e as Error).message}`);
  }
  const target: WitnessTarget = { baseUrl, name: w.name };
  if (w.pinnedKey !== undefined) {
    try {
      const parsed = parseWitnessKeyArg(String(w.pinnedKey));
      target.pinned = { pubObj: witnessPubFromRaw(parsed.raw), hex: parsed.raw.toString("hex"), id: parsed.jwkKid ?? DEFAULT_WITNESS_KEY_ID };
    } catch (e) {
      fail(`witness.pinnedKey: ${(e as Error).message.replace(/^--witness-key /, "")}`);
    }
  }
  if (w.accountKeyFile !== undefined) {
    const path = String(w.accountKeyFile);
    if (/ho_live_[0-9a-f]{16}/.test(path)) fail("witness.accountKeyFile takes the path of a file holding the key, not the key itself");
    let key: string;
    try {
      key = readFileSync(path, "utf8").trim();
    } catch (e) {
      fail(`cannot read witness.accountKeyFile ${path} (${(e as NodeJS.ErrnoException).code ?? "unreadable"})`);
    }
    if (!isWitnessAccountKey(key)) fail(`witness.accountKeyFile ${path} does not hold ho_live_ followed by 64 lowercase hex characters`);
    target.accountKey = key;
  }
  return target;
}

// The exclusive lock: created with "wx", or refused, naming the pid and the
// path. A stale lock is never reclaimed (T0 ruling 5): the operator removes it
// after checking that no process holds the dir.
function takeLock(dir: string, lockPath: string): void {
  let fd: number;
  try {
    fd = openSync(lockPath, "wx", 0o600);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code ?? "error";
    if (code !== "EEXIST") fail(`cannot create lock ${lockPath} (${code})`);
    let held = "";
    try {
      held = readFileSync(lockPath, "utf8").trim();
    } catch {
      /* named as unreadable below */
    }
    if (!/^[1-9][0-9]{0,9}$/.test(held)) {
      fail(`lock ${lockPath} holds no process id; check that no process holds ${dir}, then remove the file`);
    }
    if (lockIsLive(lockPath)) fail(`${dir} is in use: lock ${lockPath} names process ${held}, which is running`);
    fail(`stale lock ${lockPath} names process ${held}, which is not running; check that no process holds ${dir}, then remove the file`);
  }
  try {
    writeSync(fd, String(process.pid));
  } catch (e) {
    closeSync(fd);
    rmSync(lockPath, { force: true });
    fail(`cannot write lock ${lockPath} (${(e as NodeJS.ErrnoException).code ?? "error"})`);
  }
  closeSync(fd);
}

interface Allowed {
  order_sha256: string;
  seq: number;
  entry_hash: string;
  at: string;
}

const keyOf = (digest: string, order: Obj): string =>
  JSON.stringify([digest, order["merchant_id"], order["merchant_order_id"] ?? null, order["checkout_ref"] ?? null]);

type Obj = Record<string, unknown>;
const isStr = (v: unknown): v is string => typeof v === "string";
const nullOrStr = (v: unknown) => v === null || isStr(v);
const strList = (v: unknown) => Array.isArray(v) && v.every(isStr);
const MEMBER_KEYS = ["v", "instruction_sha256", "order_sha256", "merchant_id", "merchant_order_id", "checkout_ref", "at", "reasons", "exceeded"];
// purchase-check/0.2: exactly MEMBER_KEYS plus grant and grant_reasons.
const GRANT_MEMBER_KEYS = [...MEMBER_KEYS, "grant", "grant_reasons"];
const GRANT_KEYS = ["iss", "sub", "agent", "aud", "jti", "iat", "exp", "scope", "sha256"];
const isNumericDate = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

// Why check.grant is malformed, or null.
function grantMemberProblem(g: unknown): string | null {
  if (g === null) return null;
  if (!isPlainObject(g)) return "check.grant is neither null nor an object";
  const keys = Object.keys(g);
  if (keys.length !== GRANT_KEYS.length || !GRANT_KEYS.every((k) => keys.includes(k))) return "check.grant does not have exactly its members";
  if (!isStr(g["iss"]) || !isStr(g["sub"]) || !isStr(g["aud"]) || !isStr(g["jti"])) return "check.grant's names are malformed";
  if (g["agent"] !== agentKey({ iss: g["iss"], sub: g["sub"] })) return "check.grant.agent is not the agent key of its iss and sub";
  if (!isNumericDate(g["iat"]) || !isNumericDate(g["exp"])) return "check.grant's times are malformed";
  if (g["scope"] !== null && !strList(g["scope"])) return "check.grant.scope is neither null nor a list of strings";
  if (!isStr(g["sha256"]) || !SHA256_RE.test(g["sha256"])) return "check.grant.sha256 is malformed";
  return null;
}

// What makes a verified record unusable for the rebuild, or null.
function recordProblem(r: SignedRecord, sessionId: string): string | null {
  if (r.session_id !== sessionId) return "session_id is not the file's";
  const e = r.event as unknown as Obj;
  if (e["type"] !== "mcp_call" || e["tool_name"] !== TOOL_NAME) return "not a purchase-check record";
  if (e["decision"] !== "allow" && e["decision"] !== "deny") return "event.decision is neither allow nor deny";
  const c = (r as unknown as Obj)["check"];
  if (!isPlainObject(c)) return "no check member";
  // purchase-check/0.1 is read exactly as before WAG-01; purchase-check/0.2
  // has exactly two members more.
  const v = c["v"];
  const expected = v === PURCHASE_CHECK_VERSION ? MEMBER_KEYS : v === PURCHASE_CHECK_VERSION_GRANT ? GRANT_MEMBER_KEYS : null;
  if (expected === null) return `check.v is neither ${PURCHASE_CHECK_VERSION} nor ${PURCHASE_CHECK_VERSION_GRANT}`;
  const keys = Object.keys(c);
  if (keys.length !== expected.length || !expected.every((k) => keys.includes(k))) return "check does not have exactly its members";
  if (!isStr(c["instruction_sha256"]) || !SHA256_RE.test(c["instruction_sha256"])) return "check.instruction_sha256 is malformed";
  if (!isStr(c["order_sha256"]) || !SHA256_RE.test(c["order_sha256"])) return "check.order_sha256 is malformed";
  if (!isStr(c["merchant_id"]) || !nullOrStr(c["merchant_order_id"]) || !nullOrStr(c["checkout_ref"])) return "check's key parts are malformed";
  if (c["at"] !== r.ts) return "check.at is not the receipt's ts";
  if (!strList(c["reasons"]) || !strList(c["exceeded"])) return "check.reasons or check.exceeded is not a list of strings";
  if (v === PURCHASE_CHECK_VERSION) {
    if ((e["decision"] === "allow") !== ((c["reasons"] as string[]).length === 0)) return "the decision and check.reasons disagree";
    return null;
  }
  const gp = grantMemberProblem(c["grant"]);
  if (gp !== null) return gp;
  if (!strList(c["grant_reasons"])) return "check.grant_reasons is not a list of strings";
  const clear = (c["reasons"] as string[]).length === 0 && (c["grant_reasons"] as string[]).length === 0;
  if ((e["decision"] === "allow") !== clear) return "the decision and check.reasons with check.grant_reasons disagree";
  if (e["decision"] === "allow" && c["grant"] === null) return "an allow names no grant";
  return null;
}

// Internal (not a package export): whether a witness receipt is for this
// record's own checkpoint. `seq` and `entryHash` are the answer's receipt.
// The count is compared as the exact string String(seq + 1): never converted
// to a number, so "03", "3.0" or a later count never match. A receipt for a
// later checkpoint covers this record but is not this record's.
export function receiptIsForRecord(receipt: Record<string, unknown>, seq: number, entryHash: string): boolean {
  const count = receipt["count"];
  return receipt["last_entry_hash"] === entryHash && typeof count === "string" && count === String(seq + 1);
}

// Internal (not a package export): the WitnessStatus of a recorded outcome for
// this record's checkpoint. The reason is mapped from the witness client's
// error string alone: a witness may itself send a code that reads like one of
// the client's own (witness_timeout, witness_receipt_mismatch), and it is then
// labelled as that string says. Every such answer is unwitnessed either way.
export function witnessStatusOf(outcome: Recorded, seq: number, entryHash: string): WitnessStatus {
  if (outcome.receipt !== null) {
    if (!receiptIsForRecord(outcome.receipt, seq, entryHash)) return { status: "unwitnessed", reason: "mismatch" };
    // The witness saw another hash at this count: not a receipt for this record alone.
    if (outcome.receipt["fork"] === "true") return { status: "unwitnessed", reason: "fork" };
    return { status: "witnessed", receipt: outcome.receipt };
  }
  const code = outcome.error;
  // No receipt and no error happens only without a witness, which awaitWitness refuses.
  if (code === null) return { status: "unwitnessed", reason: "error" };
  if (code === "witness_timeout" || code === "witness_unreachable") return { status: "unwitnessed", reason: "error", code };
  if (code === "witness_receipt_mismatch") return { status: "unwitnessed", reason: "mismatch", code };
  return { status: "unwitnessed", reason: "refused", code };
}

export interface WitnessWait {
  seq: number;
  entryHash: string;
  timer: NodeJS.Timeout;
  finish: (s: WitnessStatus) => void;
}

// Internal (not a package export): answers the pending waits with the outcome
// of one checkpoint. Only a wait whose own record is that checkpoint (its
// entry hash at count seq + 1) is answered. The set is copied first, because
// `finish` deletes from it.
export function deliverWitnessOutcome(waits: Iterable<WitnessWait>, cp: { count: number; last_entry_hash: string }, outcome: Recorded): void {
  for (const w of [...waits]) {
    if (w.entryHash !== cp.last_entry_hash || w.seq + 1 !== cp.count) continue;
    w.finish(witnessStatusOf(outcome, w.seq, w.entryHash));
  }
}

// Internal: opens a check from validated options.
export function openPurchaseCheck(o: ResolvedPurchaseOptions): PurchaseCheck {
  const identityPath = join(o.dir, IDENTITY_FILENAME);
  let identity: LoadedFullIdentity;
  try {
    identity = loadFullIdentity(identityPath, join(o.dir, PRIVATE_KEY_FILENAME));
  } catch (e) {
    fail(`cannot load the identity in ${o.dir} (${(e as Error).message}); run 'chirindo init --dir ${o.dir}' first`);
  }
  // A legacy kid, or a kid that is not its key's thumbprint, is refused: the
  // instruction's agent_kid and the bundle's M2 take thumbprint kids only.
  if (identity.kid !== rfc7638Thumbprint(identity.publicKey)) {
    fail(`kid ${identity.kid} is not the RFC 7638 thumbprint of the identity's key; a legacy kid cannot run the purchase check`);
  }
  const chainsDir = join(o.dir, "purchase-chains");
  const argsRoot = join(o.dir, "purchase-args");
  const grantsRoot = join(o.dir, "purchase-grants");
  const lockPath = join(chainsDir, ".lock");
  ensureDir(chainsDir);
  ensureDir(argsRoot);
  takeLock(o.dir, lockPath);

  const appendEntry = o.appendEntry ?? appendReceipt;
  const truncateChain = o.truncateChain ?? truncateSync;
  const writeArgs = o.writeArgs ?? ((path: string, bytes: Buffer) => writeFileSync(path, bytes, { mode: 0o600, flag: "w" }));

  // The rebuild (design §4.3), from the signed bytes of every chain here.
  const uses = new Map<string, number>();
  const allowed = new Map<string, Allowed>();
  try {
    for (const name of readdirSync(chainsDir).sort()) {
      const m = /^([0-9a-f]{32})\.jsonl$/.exec(name);
      if (m === null) continue;
      const path = join(chainsDir, name);
      // A torn final line is an append that did not complete; no answer was
      // returned on it (an answer follows its append), so it is cut off.
      const bytes = readFileSync(path);
      if (bytes.length > 0 && bytes[bytes.length - 1] !== 0x0a) {
        const keep = bytes.lastIndexOf(0x0a) + 1;
        truncateChain(path, keep);
        o.log(`[chirindo] purchase-check: ${path}: cut a torn final line of ${bytes.length - keep} bytes (an append that did not complete; no answer was given on it)`);
      }
      if (statSync(path).size === 0) continue;
      let verdict;
      try {
        verdict = runVerify({ chainPath: path, identityPath });
      } catch (e) {
        fail(`chain ${path} does not read: ${(e as Error).message}`);
      }
      if (verdict.kind !== "valid") fail(`chain ${path} does not verify: ${formatVerifyResult(verdict).line.split("\n")[0]}`);
      const file = readChainFile(path);
      if (file.checkpoint !== null) fail(`chain ${path} holds an in-file checkpoint, which the purchase check never writes`);
      for (const r of file.records) {
        const problem = recordProblem(r, m[1]!);
        if (problem !== null) fail(`chain ${path} record ${r.seq}: ${problem}`);
        if (r.event.type !== "mcp_call" || r.event.decision !== "allow") continue;
        const c = (r as unknown as { check: AnyPurchaseCheckMember }).check;
        uses.set(c.instruction_sha256, (uses.get(c.instruction_sha256) ?? 0) + 1);
        const key = JSON.stringify([c.instruction_sha256, c.merchant_id, c.merchant_order_id, c.checkout_ref]);
        if (!allowed.has(key)) {
          allowed.set(key, { order_sha256: c.order_sha256, seq: r.seq, entry_hash: entryHashOfCanonical(jcsBytes(contentOf(r))), at: c.at });
        }
      }
    }
  } catch (e) {
    rmSync(lockPath, { force: true });
    throw e;
  }

  const sessionId = randomBytes(16).toString("hex");
  const chainPath = join(chainsDir, `${sessionId}.jsonl`);
  const argsDir = join(argsRoot, sessionId);
  const grantsDir = join(grantsRoot, sessionId);
  // Decisions with a receipt in this session per grant (iss, jti): the jti
  // is the issuer's, so it is read within its issuer (Section 6.1).
  const jtiSeen = new Map<string, number>();
  const jtiKey = (m: PurchaseGrantMember) => JSON.stringify([m.iss, m.jti]);
  const grantFields = (g: GrantJudgement | null): Partial<CheckResult> =>
    g === null ? {} : { grant_reasons: g.reasons, grant: g.member, grant_jti_prior_decisions: g.member === null ? 0 : (jtiSeen.get(jtiKey(g.member)) ?? 0) };
  let head = { seq: 0, prevHash: genesisPrevHash(sessionId) };
  let chainCreated = false;
  let chainBytes = 0;
  let chainBroken = false;
  let lastTsMs: number | null = null;
  let closing: Promise<void> | null = null;
  let closed = false;
  // checkWitnessed's pending waits. Each is answered only by the outcome of
  // its own record's checkpoint (that entry hash at count seq + 1).
  const waits = new Set<WitnessWait>();
  const onOutcome = (cp: { count: number; last_entry_hash: string }, outcome: Recorded): void => deliverWitnessOutcome(waits, cp, outcome);
  const checkpointer =
    o.witness !== undefined
      ? new ProxyCheckpointer({
          chainPath,
          identity,
          every: 1,
          witness: o.witness,
          log: o.log,
          now: () => new Date().toISOString(),
          // Signed from the in-memory head, never by re-reading the chain (T2 ruling 3).
          head: () => ({ sessionId, count: head.seq, lastEntryHash: head.prevHash }),
          // Only with awaitWitness, so check() without it runs exactly as before.
          ...(o.awaitWitnessMs !== undefined ? { onOutcome } : {}),
        })
      : null;

  const answer = (fields: Partial<CheckResult> & Pick<CheckResult, "decision" | "reasons">): CheckResult => ({
    exceeded: [],
    card_limits: [],
    instruction_sha256: null,
    at: null,
    receipt: null,
    repeat: false,
    ...fields,
  });
  const recordFailed = (at: string | null, more: Partial<CheckResult> = {}): CheckResult =>
    answer({ decision: "deny", ...more, reasons: [...(more.reasons ?? []), "record-failed"], at, receipt: null, repeat: false });

  // A member of the input, read without running a getter or a trap that throws.
  const own = (input: unknown, key: string): unknown => {
    if (typeof input !== "object" || input === null) return undefined;
    try {
      const d = Object.getOwnPropertyDescriptor(input, key);
      return d !== undefined && "value" in d ? d.value : undefined;
    } catch {
      return undefined;
    }
  };

  // Design §4.2 step 5: the receipt, then the answer. Allow is returned only
  // after its append has completed; any failure is deny record-failed with
  // nothing written.
  const write = (
    decision: "allow" | "deny",
    reasons: string[],
    exceeded: string[],
    card_limits: CardLimitRow[],
    digest: string,
    order: Obj,
    at: string,
    g: GrantJudgement | null,
  ): CheckResult => {
    const decided = { exceeded, card_limits, instruction_sha256: digest, ...grantFields(g) };
    if (chainBroken) return recordFailed(at, { reasons, ...decided });
    const base = decision === "allow" ? { order, instruction_sha256: digest } : { order, denied_instruction_sha256: digest };
    // Only with the grant option, so the arguments without it are as before.
    const args = g === null ? base : { ...base, grant_sha256: g.presented };
    const ah = argsHash(args);
    const seq = head.seq;
    const argsPath = join(argsDir, `${seq}-${ah.slice("sha256:".length, "sha256:".length + 32)}.json`);
    try {
      ensureDir(argsDir);
      writeArgs(argsPath, jcsBytes(args));
    } catch {
      try {
        rmSync(argsPath, { force: true });
      } catch {
        /* an orphan: no receipt names it */
      }
      return recordFailed(at, { reasons, ...decided });
    }
    // The grant's bytes, before the receipt that names them, as the arguments
    // are. Content-addressed: a grant already stored is left as it is.
    let grantPath: string | null = null;
    let grantCreated = false;
    if (g !== null && g.member !== null) {
      grantPath = join(grantsDir, `${g.member.sha256.slice("sha256:".length)}.jwt`);
      try {
        ensureDir(grantsDir);
        let same = false;
        try {
          same = sha256Of(readFileSync(grantPath)) === g.member.sha256;
        } catch {
          same = false;
        }
        if (!same) {
          writeArgs(grantPath, Buffer.from(g.text!, "utf8"));
          grantCreated = true;
        }
      } catch {
        for (const p of [argsPath, ...(grantCreated ? [grantPath] : [])]) {
          try {
            rmSync(p, { force: true });
          } catch {
            /* an orphan: no receipt names it */
          }
        }
        return recordFailed(at, { reasons, ...decided });
      }
    }
    const base01: PurchaseCheckMember = {
      v: PURCHASE_CHECK_VERSION,
      instruction_sha256: digest,
      order_sha256: jcsSha256(order),
      merchant_id: order["merchant_id"] as string,
      merchant_order_id: (order["merchant_order_id"] as string | undefined) ?? null,
      checkout_ref: (order["checkout_ref"] as string | undefined) ?? null,
      at,
      reasons,
      exceeded,
    };
    const member: AnyPurchaseCheckMember = g === null ? base01 : { ...base01, v: PURCHASE_CHECK_VERSION_GRANT, grant: g.member, grant_reasons: g.reasons };
    let entry: SignedRecord;
    try {
      if (!chainCreated) {
        ensureFile(chainPath);
        chainBytes = statSync(chainPath).size;
        chainCreated = true;
      }
      entry = appendEntry({
        chainPath,
        sessionId,
        identity,
        server: o.serverLabel,
        toolName: TOOL_NAME,
        toolArgs: args,
        decision: decision === "allow" ? { kind: "allow" } : { kind: "deny", reason: [...reasons, ...(g?.reasons ?? [])].join(" ") },
        ...(o.jwksUri !== undefined ? { jwksUri: o.jwksUri } : {}),
        ts: at,
        head: { seq, prevHash: head.prevHash },
        check: member,
      });
    } catch {
      for (const p of [argsPath, ...(grantCreated && grantPath !== null ? [grantPath] : [])]) {
        try {
          rmSync(p, { force: true });
        } catch {
          /* an orphan: no receipt names it */
        }
      }
      if (chainCreated) {
        try {
          truncateChain(chainPath, chainBytes);
        } catch {
          chainBroken = true;
          o.log(`[chirindo] purchase-check: a failed append could not be cut back; chain ${sessionId} is broken and every later check is denied record-failed`);
        }
      }
      return recordFailed(at, { reasons, ...decided });
    }
    // appendRecordLine writes exactly this line.
    chainBytes += Buffer.byteLength(JSON.stringify(entry) + "\n", "utf8");
    const entryHash = entryHashOfCanonical(jcsBytes(contentOf(entry)));
    head = { seq: seq + 1, prevHash: entryHash };
    lastTsMs = Math.max(lastTsMs ?? -Infinity, Date.parse(at));
    if (g !== null && g.member !== null) jtiSeen.set(jtiKey(g.member), (jtiSeen.get(jtiKey(g.member)) ?? 0) + 1);
    if (decision === "allow") {
      uses.set(digest, (uses.get(digest) ?? 0) + 1);
      allowed.set(keyOf(digest, order), { order_sha256: member.order_sha256, seq, entry_hash: entryHash, at });
    }
    try {
      checkpointer?.afterReceipt(head.seq);
    } catch {
      /* the witness never changes an answer */
    }
    return answer({ decision, reasons, ...decided, at, receipt: { seq, entry_hash: entryHash } });
  };

  const run = (input: unknown): CheckResult => {
    if (closed || closing !== null) return recordFailed(null);
    // The gate clock fails closed (T0 ruling 4).
    let at: string;
    try {
      at = o.now();
      checkOptions({ kid: identity.kid, at, usesSoFar: 0 });
    } catch {
      return recordFailed(null);
    }
    if (lastTsMs !== null && Date.parse(at) + MAX_SKEW_MS < lastTsMs) return recordFailed(at);

    // The grant, judged at the decision's own time, beside the instruction.
    const g = o.grant !== undefined ? judgeGrant(own(input, "grant"), at, o.grant) : null;
    const grantClear = g === null || g.reasons.length === 0;

    // Steps 1 and 2.
    const r = judgeInput(own(input, "instruction"), own(input, "order"));
    if (!r.ok) {
      const j = r.judgement;
      if (j.step === 1) return answer({ decision: "deny", reasons: j.reasons, at, ...grantFields(g) });
      return write("deny", j.reasons, [], [], j.instruction_sha256!, j.order!, at, g);
    }
    const p: Prepared = r.prepared;

    // Step 2b: the repeat lookup. A repeat is returned only when the grant
    // (if required) verifies now; otherwise the check is decided afresh.
    const prior = allowed.get(keyOf(p.digest, p.order));
    if (prior !== undefined) {
      if (prior.order_sha256 !== jcsSha256(p.order)) return write("deny", ["order-ref-reused"], [], [], p.digest, p.order, at, g);
      const validUntil = (p.instruction["constraints"] as Obj)["valid_until"] as string;
      if (grantClear && compareInstants(at, validUntil) <= 0) {
        // The card limits depend on the instruction and the order alone, so
        // they are the earlier allow's.
        const { card_limits } = cardLimitsOf(p.instruction, p.order, { kid: identity.kid, authorizedAt: at }, 1);
        return answer({ decision: "allow", reasons: [], card_limits, instruction_sha256: p.digest, at: prior.at, receipt: { seq: prior.seq, entry_hash: prior.entry_hash }, repeat: true, ...grantFields(g) });
      }
    }

    // Steps 3 and 4, then 5.
    const j = judgeLimits(p, { kid: identity.kid, at, usesSoFar: uses.get(p.digest) ?? 0 });
    return write(j.reasons.length === 0 && grantClear ? "allow" : "deny", j.reasons, j.exceeded, j.card_limits, p.digest, p.order, at, g);
  };

  const checkOnce = (input: CheckInput): CheckResult => {
    try {
      return run(input);
    } catch {
      return recordFailed(null);
    }
  };

  return {
    session_id: sessionId,
    dir: o.dir,
    check(input) {
      return checkOnce(input);
    },
    async checkWitnessed(input) {
      const ms = o.awaitWitnessMs;
      if (ms === undefined) throw new Error("checkWitnessed: the awaitWitness option is not set; pass awaitWitness: { timeoutMs } (with a pinned witness key) to createPurchaseCheck");
      // The same decision and record as check(), through the same path.
      const r = checkOnce(input);
      if (r.receipt === null) return { ...r, witness: { status: "no-record" } };
      // A repeat wrote nothing new; its receipt is the earlier allow's.
      if (r.repeat) return { ...r, witness: { status: "unwitnessed", reason: "repeat" } };
      const { seq, entry_hash } = r.receipt;
      // Registered in this synchronous turn, before any await: the POST starts
      // only after setImmediate, so no outcome can arrive before this wait.
      return await new Promise<WitnessedCheckResult>((done) => {
        const w: WitnessWait = {
          seq,
          entryHash: entry_hash,
          timer: setTimeout(() => w.finish({ status: "unwitnessed", reason: "timeout" }), ms),
          finish: (s) => {
            clearTimeout(w.timer);
            waits.delete(w);
            done({ ...r, witness: s });
          },
        };
        waits.add(w);
      });
    },
    close() {
      if (closing !== null) return closing;
      // Pending waits read closed, before the shutdown below can record a
      // witness_timeout for their checkpoints; no timer is left open.
      for (const w of [...waits]) w.finish({ status: "unwitnessed", reason: "closed" });
      closing = (async () => {
        try {
          await checkpointer?.shutdown(head.seq, CLOSE_WITNESS_WAIT_MS);
        } catch {
          /* the witness never blocks a close */
        } finally {
          closed = true;
          try {
            rmSync(lockPath, { force: true });
          } catch {
            /* the directory may be gone */
          }
        }
      })();
      return closing;
    },
  };
}
