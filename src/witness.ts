// Witness client — the client side of WITNESS_SPEC v0.5 (sections 2 to 5;
// docs/WITNESS_SPEC_v0.5.md). v0.5 adds an OPTIONAL account key for the
// Evidence plans, sent only on POST /v1/witness/checkpoints; GET of
// checkpoints and of /v5/keys are public and never carry it.
//
// A witness is an independent party that records signed checkpoints and signs
// a receipt saying when it saw each one. The chain alone cannot detect a cut-off
// tail (the verifier has no expected length) or a rewrite by the key holder
// (they can re-sign); comparing the chain with witnessed checkpoints can, for
// history up to the last witnessed checkpoint. This module builds nothing
// cryptographic of its own: JCS, hashing and signing come from the vendored
// recorder; the witness receipt signature is plain Ed25519 over the JCS bytes of
// the receipt minus `signature` (for a flat all-string object JCS equals the
// worker's sorted-keys JSON.stringify, spec section 4).

import {
  createPublicKey,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import {
  base64UrlDecode,
  base64UrlNoPad,
  contentOf,
  entryHashOfCanonical,
  jcsBytes,
  publicKeyBase64Url,
  readChainFile,
  strictJsonParse,
  type SignedCheckpoint,
} from "./vendor/recorder/index.js";

export const WITNESS_RECEIPT_TYPE = "witness.checkpoint/1";
export const DEFAULT_WITNESS_NAME = "headlessoracle.com";
// Spec section 5 step 4: the key id assumed for a pinned key that names none.
export const DEFAULT_WITNESS_KEY_ID = "key_2026_v1";
export const WITNESS_POST_TIMEOUT_MS = 10_000;
const WITNESS_GET_TIMEOUT_MS = 10_000;
// A witness that keeps returning next_after forever must not hang a verifier.
const MAX_GET_PAGES = 10_000;

// The sidecar is NOT `.jsonl`: examples/observe-only-agent/verify-latest.mjs
// takes the last sorted `*.jsonl` in the sessions dir as the chain.
export function sidecarPathFor(chainPath: string): string {
  return chainPath + ".witness.ndjson";
}

export type WitnessReceipt = Record<string, string>;

export interface SidecarLine {
  checkpoint: SignedCheckpoint;
  witness_receipt: WitnessReceipt | null;
  witness_error: string | null;
}

// A witness signing key as the verifier holds it.
export interface WitnessPub {
  pubObj: KeyObject;
  hex: string; // lowercase hex of the raw 32-byte key
  id: string; // the key id receipts must name in public_key_id
}

// Where and how to witness a checkpoint (checkpoint command and proxy).
export interface WitnessTarget {
  baseUrl: string;
  name: string; // expected `witness` member of every receipt
  pinned?: WitnessPub; // absent => fetch from <base>/v5/keys per receipt
  // Evidence plan key (v0.5). When set it is sent as `authorization: Bearer
  // <key>` on the checkpoint POST and nowhere else. It must never reach the
  // sidecar, stdout/stderr, an error string or a thrown error.
  accountKey?: string;
  // Decides about a receipt's key and signature in place of `pinned`: for a witness whose
  // key can change (docs/spec/witness-log-1.md section 6).
  verify?: (receipt: WitnessReceipt) => boolean;
}

// The only key shape the witness accepts (spec section 2, check 1.5). Checked
// by the CLI before any network call; a key that fails it is never sent.
export const WITNESS_ACCOUNT_KEY_RE = /^ho_live_[0-9a-f]{64}$/;

export function isWitnessAccountKey(s: string): boolean {
  return WITNESS_ACCOUNT_KEY_RE.test(s);
}

// True when `text` carries any 16-character window of `key`. Used to refuse
// to copy server-supplied text that echoes the key into evidence files or logs.
function echoesKey(text: string, key: string | undefined): boolean {
  if (key === undefined) return false;
  for (let i = 0; i + 16 <= key.length; i++) {
    if (text.includes(key.slice(i, i + 16))) return true;
  }
  return false;
}

// Where to upgrade, from the `upgrade` object the witness sends with 429
// quota_exceeded and with the anonymous-cap 503 (spec section 2, "upgrade"):
// its `pricing` URL, else its `checkout.url`. Only a plain https URL with no
// query or fragment is accepted, so a hostile body cannot put arbitrary text
// on the operator's terminal. Prices are never hardcoded here.
const UPGRADE_URL_RE = /^https:\/\/[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?(\/[A-Za-z0-9._~%\/-]{0,200})?$/;

export function upgradeUrlFrom(body: Record<string, unknown> | null, key?: string): string | undefined {
  const up = body?.["upgrade"];
  if (typeof up !== "object" || up === null || Array.isArray(up)) return undefined;
  const u = up as Record<string, unknown>;
  const checkout = u["checkout"];
  const candidates = [
    u["pricing"],
    typeof checkout === "object" && checkout !== null ? (checkout as Record<string, unknown>)["url"] : undefined,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && UPGRADE_URL_RE.test(c) && !echoesKey(c, key)) return c;
  }
  return undefined;
}

// The one stderr hint printed when a witness pool is used up: 429
// quota_exceeded (this account key's quota) or 503 witness_unavailable with an
// upgrade object (the shared anonymous cap). Both reset at 00:00 UTC.
export function upgradeHintLine(code: string, url: string): string {
  const why =
    code === "quota_exceeded"
      ? "this account key's daily checkpoint quota is used (it resets at 00:00 UTC)"
      : "the witness's shared anonymous daily cap is reached (it resets at 00:00 UTC); an Evidence plan key has its own quota";
  return `[chirindo] witness ${code}: ${why}. Plans: ${url}`;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function witnessPubFromRaw(raw: Buffer): KeyObject {
  if (raw.length !== 32) throw new Error(`Ed25519 key must be 32 bytes, got ${raw.length}`);
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

// `--witness-key <hex|jwk-file>`: 64 hex chars is the raw key; anything else is
// a path to a JWK file ({kty:"OKP", crv:"Ed25519", x, kid?}). Throws on any
// malformed input — a pin that cannot be read must never degrade to "no pin".
export function parseWitnessKeyArg(arg: string): { raw: Buffer; jwkKid?: string } {
  if (/^[0-9a-fA-F]{64}$/.test(arg)) {
    return { raw: Buffer.from(arg, "hex") };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(arg, "utf8"));
  } catch (e) {
    throw new Error(
      `--witness-key is neither 64 hex chars nor a readable JWK file (${(e as Error).message})`,
    );
  }
  if (typeof parsed !== "object" || parsed === null) {
    throw new Error("--witness-key JWK file is not a JSON object");
  }
  const jwk = parsed as Record<string, unknown>;
  const x = jwk["x"];
  if (
    jwk["kty"] !== "OKP" ||
    jwk["crv"] !== "Ed25519" ||
    typeof x !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(x)
  ) {
    throw new Error('--witness-key JWK must be {"kty":"OKP","crv":"Ed25519","x":<43 base64url chars>}');
  }
  const raw = base64UrlDecode(x);
  if (raw.length !== 32 || base64UrlNoPad(raw) !== x) {
    throw new Error("--witness-key JWK x is not a canonical 32-byte base64url value");
  }
  const kid = jwk["kid"];
  return typeof kid === "string" ? { raw, jwkKid: kid } : { raw };
}

// http is allowed only for loopback hosts (spec section 5 step 3); everything
// else must be https. Returns the address as it was understood (parsing drops line breaks, for
// example), with trailing slashes removed.
export function checkWitnessBaseUrl(base: string): string {
  let u: URL;
  try {
    u = new URL(base);
  } catch {
    throw new Error(`witness URL is not a valid URL: ${base}`);
  }
  const loopback =
    u.hostname === "localhost" ||
    u.hostname === "[::1]" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(u.hostname);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loopback)) {
    throw new Error(`witness URL must be https:// (http only for loopback): ${base}`);
  }
  return u.href.replace(/\/+$/, "");
}

function errMessage(e: unknown): string {
  const err = e as { name?: string; message?: string; cause?: { message?: string } };
  if (err?.name === "TimeoutError" || err?.name === "AbortError") return "timeout";
  return err?.cause?.message ?? err?.message ?? String(e);
}

// One witness request, which leaves nothing open once it settles: it asks for
// connection: close, reads the whole body, and clears its own timer (in place
// of AbortSignal.timeout's, which outlives the request). `stop`, when given,
// ends it early (the proxy's shutdown deadline). A process that has made one
// therefore ends on its own, which src/cli.ts relies on: it never calls
// process.exit() once a witness request has been made.
async function witnessRequest(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  timeoutMs: number,
  stop?: AbortSignal,
): Promise<{ status: number; text: string; retryAfter: string | null }> {
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(new DOMException("The operation was aborted due to timeout", "TimeoutError")),
    timeoutMs,
  );
  const onStop = () => controller.abort(stop?.reason);
  if (stop?.aborted) onStop();
  else stop?.addEventListener("abort", onStop, { once: true });
  try {
    const res = await fetch(url, {
      ...init,
      headers: { ...(init.headers ?? {}), connection: "close" },
      redirect: "error",
      signal: controller.signal,
    });
    return { status: res.status, text: await res.text(), retryAfter: res.headers.get("retry-after") };
  } finally {
    clearTimeout(timer);
    stop?.removeEventListener("abort", onStop);
  }
}

// How long a 429 or 503 asks to wait: Retry-After in seconds or as a date, or the body's
// retry_after_seconds. Undefined when it is another answer or doesn't say.
function askedWait(res: { status: number; text: string; retryAfter: string | null }): number | undefined {
  if (res.status !== 429 && res.status !== 503) return undefined;
  let s = NaN;
  if (res.retryAfter !== null) s = /^\s*\d+\s*$/.test(res.retryAfter) ? Number(res.retryAfter) : (Date.parse(res.retryAfter) - Date.now()) / 1000;
  if (!Number.isFinite(s)) {
    try {
      s = Number((JSON.parse(res.text) as { retry_after_seconds?: unknown } | null)?.retry_after_seconds ?? NaN);
    } catch {
      /* not JSON */
    }
  }
  return Number.isFinite(s) ? Math.max(1, s) * 1000 : undefined;
}

// Ed25519 over the JCS bytes of the receipt without `signature`; the signature
// is lowercase hex, 128 chars (spec section 4).
export function verifyWitnessSignature(receipt: Record<string, unknown>, pubObj: KeyObject): boolean {
  const sig = receipt["signature"];
  if (typeof sig !== "string" || !/^[0-9a-f]{128}$/.test(sig)) return false;
  const { signature: _sig, ...unsigned } = receipt;
  try {
    return cryptoVerify(null, jcsBytes(unsigned), pubObj, Buffer.from(sig, "hex"));
  } catch {
    return false;
  }
}

// GET <base>/v5/keys and return the raw key whose key_id equals `keyId`.
// Public: no account key is ever sent here.
export async function fetchWitnessKey(
  baseUrl: string,
  keyId: string,
  stop?: AbortSignal,
): Promise<{ ok: true; raw: Buffer; url: string } | { ok: false; reason: string }> {
  const url = `${baseUrl}/v5/keys`;
  let body: unknown;
  try {
    const res = await witnessRequest(url, {}, WITNESS_GET_TIMEOUT_MS, stop);
    if (res.status !== 200) return { ok: false, reason: `GET ${url} returned ${res.status}` };
    body = JSON.parse(res.text);
  } catch (e) {
    return { ok: false, reason: `GET ${url} failed: ${errMessage(e)}` };
  }
  const list =
    typeof body === "object" && body !== null ? (body as Record<string, unknown>)["keys"] : undefined;
  if (!Array.isArray(list)) return { ok: false, reason: `${url} has no keys[] array` };
  const matches = list.filter(
    (k) => typeof k === "object" && k !== null && (k as Record<string, unknown>)["key_id"] === keyId,
  ) as Record<string, unknown>[];
  if (matches.length !== 1) {
    return { ok: false, reason: `${url} has ${matches.length} entries for key_id ${keyId}` };
  }
  const hex = matches[0]!["public_key"];
  if (typeof hex !== "string" || !/^[0-9a-fA-F]{64}$/.test(hex)) {
    return { ok: false, reason: `${url} key ${keyId} public_key is not 32 bytes of hex` };
  }
  return { ok: true, raw: Buffer.from(hex, "hex"), url };
}

// ---------------------------------------------------------------------------
// Submitting a checkpoint (spec section 2; acceptance per the client handoff)
// ---------------------------------------------------------------------------

export type WitnessOutcome =
  | { receipt: WitnessReceipt; error: null }
  // `upgrade` is set only when the witness refused for a used-up pool and its
  // reply named a usable upgrade URL. It is never written to the sidecar.
  // `latest` is set only when the witness refused a witness log's checkpoint (409, 422):
  // the last receipt it holds for that log, unchecked, or null when it holds none.
  // `waitMs` is set when a 429 or 503 said how long to wait, `limit` when it said which
  // allowance is used up.
  | { receipt: null; error: string; upgrade?: string; latest?: unknown; waitMs?: number; limit?: string };

// docs/spec/witness-log-1.md section 2.1: shows that a log's checkpoint extends the
// one for its first `from_count` entries. Sent beside the checkpoint, not signed.
export interface ConsistencyProof {
  from_count: number;
  path: string[];
}

function allStrings(o: Record<string, unknown>): o is Record<string, string> {
  return Object.values(o).every((v) => typeof v === "string");
}

// POST the checkpoint and accept the reply only if (a) the status is 200/201,
// (b) the signature verifies under the witness key, and (c) it is a
// witness.checkpoint/1 receipt from the expected witness for exactly this
// checkpoint's (kid, session_id, count, last_entry_hash). On a 200 the witness
// returns the FIRST receipt it stored for this head, so checkpoint_ts and
// checkpoint_sha256 may differ from the request; that is accepted. Anything
// else becomes an error code, never a receipt.
export async function witnessCheckpoint(
  cp: SignedCheckpoint,
  gatePub: KeyObject,
  target: WitnessTarget,
  timeoutMs = WITNESS_POST_TIMEOUT_MS,
  stop?: AbortSignal,
  consistency?: ConsistencyProof,
): Promise<WitnessOutcome> {
  const url = `${target.baseUrl}/v1/witness/checkpoints`;
  const body = JSON.stringify({
    checkpoint: cp,
    public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(gatePub) },
    ...(consistency === undefined ? {} : { consistency }),
  });
  const headers: Record<string, string> = { "content-type": "application/json" };
  // redirect: "error" below also means the key is never re-sent to a host the
  // witness redirects to.
  if (target.accountKey !== undefined) headers["authorization"] = `Bearer ${target.accountKey}`;
  let status: number;
  let text: string;
  let waitMs: number | undefined;
  try {
    const res = await witnessRequest(url, { method: "POST", headers, body }, timeoutMs, stop);
    status = res.status;
    text = res.text;
    waitMs = askedWait(res);
  } catch (e) {
    return { receipt: null, error: errMessage(e) === "timeout" ? "witness_timeout" : "witness_unreachable" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = undefined;
  }
  const obj =
    typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  if (status !== 200 && status !== 201) {
    // The server's `error` member is its code (spec section 2). Only a short
    // identifier is copied into the sidecar, so a hostile body cannot inject
    // arbitrary text into evidence files or logs, nor echo the account key.
    // v0.5 codes include invalid_key (401), payment_required (402),
    // witness_plan_required (403), quota_exceeded and RATE_LIMITED (429) and
    // witness_unavailable (503); all are recorded, never retried here.
    const code = obj?.["error"];
    const error =
      typeof code === "string" && /^[A-Za-z0-9_]{1,64}$/.test(code) && !echoesKey(code, target.accountKey)
        ? code
        : `http_${status}`;
    const upgrade =
      error === "quota_exceeded" || error === "witness_unavailable"
        ? upgradeUrlFrom(obj, target.accountKey)
        : undefined;
    const limit = obj?.["limit"];
    if ((status === 409 || status === 422) && obj !== null && Object.hasOwn(obj, "latest")) return { receipt: null, error, latest: obj["latest"] };
    return { receipt: null, error, ...(upgrade === undefined ? {} : { upgrade }), ...(waitMs === undefined ? {} : { waitMs }), ...(typeof limit === "string" && /^[a-z_]{1,40}$/.test(limit) ? { limit } : {}) };
  }
  if (obj === null || !allStrings(obj)) return { receipt: null, error: "bad_witness_response" };

  let signed: boolean;
  if (target.verify !== undefined) signed = target.verify(obj);
  else if (target.pinned !== undefined) signed = verifyWitnessSignature(obj, target.pinned.pubObj);
  else {
    const fetched = await fetchWitnessKey(target.baseUrl, obj["public_key_id"] ?? "", stop);
    if (!fetched.ok) return { receipt: null, error: "witness_key_unavailable" };
    signed = verifyWitnessSignature(obj, witnessPubFromRaw(fetched.raw));
  }
  if (!signed) return { receipt: null, error: "bad_witness_signature" };
  if (
    obj["type"] !== WITNESS_RECEIPT_TYPE ||
    obj["witness"] !== target.name ||
    obj["kid"] !== cp.kid ||
    obj["session_id"] !== cp.session_id ||
    obj["last_entry_hash"] !== cp.last_entry_hash ||
    obj["count"] !== String(cp.count)
  ) {
    return { receipt: null, error: "witness_receipt_mismatch" };
  }
  return { receipt: obj, error: null };
}

// How many new checkpoints a day the plan of this account key allows, as the witness
// states it at /v5/account. Null when it doesn't.
export async function fetchWitnessQuota(baseUrl: string, accountKey: string, stop?: AbortSignal): Promise<number | null> {
  try {
    const res = await witnessRequest(baseUrl + "/v5/account", { headers: { "x-oracle-key": accountKey } }, WITNESS_GET_TIMEOUT_MS, stop);
    if (res.status !== 200) return null;
    const { witness } = JSON.parse(res.text) as { witness?: { receipts_per_day?: unknown } };
    const n = witness?.receipts_per_day;
    return typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Collecting receipts (spec section 5 step 3). GET is public (spec section 3):
// no account key is ever sent.
// ---------------------------------------------------------------------------

export type Collected = { ok: true; receipts: unknown[] } | { ok: false; reason: string };

// Why the witness's list can't be had. `waitMs`: it asked to wait this long, and longer or more
// often than is waited for.
export class NoList extends Error {
  constructor(why: string, readonly waitMs?: number) {
    super(why);
  }
}

export interface ListOptions {
  stop?: AbortSignal | undefined;
  // Only receipts after this place in the list: "<count>:<last_entry_hash>".
  after?: string | undefined;
  // Only the newest receipt. A witness that doesn't know this gives its whole list instead,
  // whose last receipt is the newest.
  latest?: boolean | undefined;
  // Told before each wait, with the number of receipts listed so far. When it is given, a
  // 429 or 503 is waited out as the witness asks, and the same page is asked for again.
  onWait?: ((ms: number, got: number) => void) | undefined;
}

// A longer wait than this is given up at once, and so is a page after three of them.
export const MAX_WAIT_MS = 120_000;
export const MAX_WAITS = 3;

// The witness's receipts for one log or chain, a page at a time. Throws NoList.
export async function* receiptPages(baseUrl: string, kid: string, sessionId: string, o: ListOptions = {}): AsyncGenerator<unknown[], void> {
  let { after } = o;
  let got = 0;
  for (let page = 0; page < MAX_GET_PAGES; page++) {
    const q = new URLSearchParams({ kid, session_id: sessionId });
    if (after !== undefined) q.set("after", after);
    else if (o.latest === true) q.set("latest", "1");
    const url = `${baseUrl}/v1/witness/checkpoints?${q.toString()}`;
    let body: unknown;
    for (let waits = 0; ; waits++) {
      let res;
      try {
        res = await witnessRequest(url, {}, WITNESS_GET_TIMEOUT_MS, o.stop);
        if (res.status === 200) {
          body = JSON.parse(res.text);
          break;
        }
      } catch (e) {
        throw new NoList(`GET ${url} failed: ${errMessage(e)}`);
      }
      const busy = res.status === 429 || res.status === 503;
      const ms = askedWait(res) ?? 1_000 * 2 ** waits;
      if (!busy || o.onWait === undefined || waits === MAX_WAITS || ms > MAX_WAIT_MS) throw new NoList(`GET ${url} returned ${res.status}`, busy ? ms : undefined);
      o.onWait(ms, got);
      const from = Date.now();
      await rest(ms, o.stop);
      if (o.stop?.aborted) throw new NoList(`GET ${url} returned ${res.status}`, Math.max(1_000, ms - (Date.now() - from)));
    }
    if (typeof body !== "object" || body === null) throw new NoList(`GET ${url} did not return a JSON object`);
    const b = body as Record<string, unknown>;
    if (!Array.isArray(b["receipts"])) throw new NoList(`GET ${url} has no receipts[] array`);
    got += b["receipts"].length;
    yield b["receipts"] as unknown[];
    const next = b["next_after"];
    if (next === undefined) return;
    if (typeof next !== "string" || !/^\d+:sha256:[0-9a-f]{64}$/.test(next) || next === after) throw new NoList(`GET ${url} returned a malformed next_after`);
    after = next;
  }
  throw new NoList(`more than ${MAX_GET_PAGES} pages of receipts`);
}

// Ends early when `stop` does; the next request then fails at once.
function rest(ms: number, stop?: AbortSignal): Promise<void> {
  return new Promise((go) => {
    const done = (): void => {
      clearTimeout(timer);
      stop?.removeEventListener("abort", done);
      go();
    };
    const timer = setTimeout(done, ms);
    if (stop?.aborted) done();
    else stop?.addEventListener("abort", done);
  });
}

export async function collectReceiptsFromWitness(baseUrl: string, kid: string, sessionId: string, o: ListOptions = {}): Promise<Collected> {
  const receipts: unknown[] = [];
  try {
    // Not spread: a very long list would overflow the stack.
    for await (const page of receiptPages(baseUrl, kid, sessionId, o)) for (const r of page) receipts.push(r);
    return { ok: true, receipts };
  } catch (e) {
    if (e instanceof NoList) return { ok: false, reason: e.message };
    throw e;
  }
}

// Parse a sidecar. Throws on a malformed line: callers fail closed on it.
export function readSidecar(path: string): SidecarLine[] {
  const lines: SidecarLine[] = [];
  const text = readFileSync(path, "utf8").split(/\r?\n/);
  for (let i = 0; i < text.length; i++) {
    const t = text[i]!.trim();
    if (t.length === 0) continue;
    let parsed: unknown;
    try {
      parsed = strictJsonParse(t);
    } catch (e) {
      throw new Error(`sidecar line ${i + 1}: ${(e as Error).message}`);
    }
    const o = parsed as Record<string, unknown> | null;
    if (
      typeof o !== "object" ||
      o === null ||
      typeof o["checkpoint"] !== "object" ||
      o["checkpoint"] === null ||
      !("witness_receipt" in o) ||
      (o["witness_receipt"] !== null && typeof o["witness_receipt"] !== "object") ||
      !("witness_error" in o) ||
      (o["witness_error"] !== null && typeof o["witness_error"] !== "string")
    ) {
      throw new Error(`sidecar line ${i + 1}: not a {checkpoint, witness_receipt, witness_error} object`);
    }
    lines.push(o as unknown as SidecarLine);
  }
  return lines;
}

export function collectReceiptsFromSidecar(path: string): Collected {
  if (!existsSync(path)) return { ok: false, reason: `sidecar ${path} not found` };
  try {
    return {
      ok: true,
      receipts: readSidecar(path)
        .map((l) => l.witness_receipt)
        .filter((r) => r !== null),
    };
  } catch (e) {
    return { ok: false, reason: `sidecar ${path} is malformed: ${(e as Error).message}` };
  }
}

// ---------------------------------------------------------------------------
// Checking receipts against the chain (spec section 5 steps 5 to 8)
// ---------------------------------------------------------------------------

export type WitnessCheck =
  | { kind: "pass"; throughCount: number; receivedAt: string; unprotected: number }
  | { kind: "none" }
  | { kind: "tampered"; line: string }
  | { kind: "unverifiable"; line: string };

export interface ChainHead {
  kid: string;
  sessionId: string;
  // entryHashes[i] is the entry_hash of record i.
  entryHashes: string[];
}

export function checkReceipts(
  receiptsIn: unknown[],
  chain: ChainHead,
  wk: WitnessPub,
  witnessName: string,
): WitnessCheck {
  if (receiptsIn.length === 0) return { kind: "none" };
  const receipts: { r: Record<string, unknown>; count: number; hash: string }[] = [];
  for (const r of receiptsIn) {
    if (typeof r !== "object" || r === null || Array.isArray(r)) {
      return { kind: "unverifiable", line: "UNVERIFIABLE — witness receipts unavailable: a receipt is not a JSON object" };
    }
    const o = r as Record<string, unknown>;
    const c = o["count"];
    if (typeof c !== "string" || !/^(0|[1-9][0-9]*)$/.test(c) || !Number.isSafeInteger(Number(c))) {
      return { kind: "unverifiable", line: "UNVERIFIABLE — witness receipts unavailable: a receipt has no decimal count" };
    }
    receipts.push({ r: o, count: Number(c), hash: String(o["last_entry_hash"]) });
  }
  receipts.sort((a, b) => a.count - b.count || (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0));

  // Step 5: every receipt must be authentic before any is compared with the
  // chain. The key-id check comes before the signature, so a receipt signed
  // under a key we were not given reads UNVERIFIABLE, not TAMPERED.
  for (const { r, count } of receipts) {
    if (r["public_key_id"] !== wk.id) {
      return { kind: "unverifiable", line: `UNVERIFIABLE — witness key mismatch at count ${count}` };
    }
    if (
      !verifyWitnessSignature(r, wk.pubObj) ||
      r["kid"] !== chain.kid ||
      r["session_id"] !== chain.sessionId ||
      r["type"] !== WITNESS_RECEIPT_TYPE ||
      r["witness"] !== witnessName ||
      (r["fork"] !== "true" && r["fork"] !== "false")
    ) {
      return { kind: "tampered", line: `TAMPERED — witness receipt at count ${count} invalid` };
    }
  }

  // Step 6, ascending count: fork, then shortfall, then hash mismatch. The
  // first failure is the lowest failing count.
  let i = 0;
  while (i < receipts.length) {
    const count = receipts[i]!.count;
    const group = [];
    while (i < receipts.length && receipts[i]!.count === count) group.push(receipts[i++]!);
    if (new Set(group.map((g) => g.hash)).size > 1 || group.some((g) => g.r["fork"] === "true")) {
      return { kind: "tampered", line: `TAMPERED — witnessed count ${count}: fork` };
    }
    if (count > chain.entryHashes.length) {
      return {
        kind: "tampered",
        line: `TAMPERED — witnessed count ${count} is beyond the chain (${chain.entryHashes.length} records)`,
      };
    }
    if (count < 1 || chain.entryHashes[count - 1] !== group[0]!.hash) {
      return { kind: "tampered", line: `TAMPERED — witnessed count ${count}: last_entry_hash mismatch` };
    }
  }

  const last = receipts[receipts.length - 1]!;
  const first = receipts.find((x) => x.count === last.count)!;
  return {
    kind: "pass",
    throughCount: last.count,
    receivedAt: String(first.r["received_at"]),
    unprotected: chain.entryHashes.length - last.count,
  };
}

// ---------------------------------------------------------------------------
// Checking receipts against a WINDOW of a chain (issuer-records proofs).
//
// checkReceipts needs every entry hash from record 1. A proof carries only the
// entries from one record to a later head, so this variant checks the receipts
// whose count falls inside the window and reports the others as out of scope:
// `below` (before the window: nothing in the proof can confirm or contradict
// them) and `beyond` (after its last entry). Authenticity is checked for every
// receipt first, exactly as checkReceipts does, so a forged receipt outside the
// window still fails.
// ---------------------------------------------------------------------------

export interface ChainWindow {
  kid: string;
  sessionId: string;
  // The count of the first entry in entryHashes (>= 1).
  startCount: number;
  // entryHashes[i] is the entry_hash of the record at count startCount + i.
  entryHashes: string[];
}

export type WindowCheck =
  | {
      kind: "pass";
      // Distinct counts inside the window whose receipts all match it.
      matched: number[];
      below: number; // receipts with count < startCount
      beyond: number; // receipts with count > the window's last count
    }
  | {
      kind: "tampered";
      count: number;
      // fork: the witness signed two heads at this count, or flagged one.
      // mismatch: a receipt's head differs from the window's entry at its count.
      // invalid: a receipt fails its signature or names another chain.
      reason: "fork" | "mismatch" | "invalid";
      witnessHash?: string; // the receipt's last_entry_hash (mismatch only)
      line: string;
    }
  | { kind: "unverifiable"; line: string };

export function checkReceiptsWindow(
  receiptsIn: unknown[],
  win: ChainWindow,
  wk: WitnessPub,
  witnessName: string,
): WindowCheck {
  const receipts: { r: Record<string, unknown>; count: number; hash: string }[] = [];
  for (const r of receiptsIn) {
    if (typeof r !== "object" || r === null || Array.isArray(r)) {
      return { kind: "unverifiable", line: "a receipt is not a JSON object" };
    }
    const o = r as Record<string, unknown>;
    const c = o["count"];
    if (typeof c !== "string" || !/^(0|[1-9][0-9]*)$/.test(c) || !Number.isSafeInteger(Number(c))) {
      return { kind: "unverifiable", line: "a receipt has no decimal count" };
    }
    receipts.push({ r: o, count: Number(c), hash: String(o["last_entry_hash"]) });
  }
  receipts.sort((a, b) => a.count - b.count || (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0));

  for (const { r, count } of receipts) {
    if (r["public_key_id"] !== wk.id) {
      return { kind: "unverifiable", line: `witness key mismatch at count ${count}` };
    }
    if (
      !verifyWitnessSignature(r, wk.pubObj) ||
      r["kid"] !== win.kid ||
      r["session_id"] !== win.sessionId ||
      r["type"] !== WITNESS_RECEIPT_TYPE ||
      r["witness"] !== witnessName ||
      (r["fork"] !== "true" && r["fork"] !== "false")
    ) {
      return { kind: "tampered", count, reason: "invalid", line: `witness receipt at count ${count} invalid` };
    }
  }

  const lastCount = win.startCount + win.entryHashes.length - 1;
  const matched: number[] = [];
  let below = 0;
  let beyond = 0;
  let i = 0;
  while (i < receipts.length) {
    const count = receipts[i]!.count;
    const group = [];
    while (i < receipts.length && receipts[i]!.count === count) group.push(receipts[i++]!);
    if (count < win.startCount) {
      below += group.length;
      continue;
    }
    if (count > lastCount) {
      beyond += group.length;
      continue;
    }
    if (new Set(group.map((g) => g.hash)).size > 1 || group.some((g) => g.r["fork"] === "true")) {
      return { kind: "tampered", count, reason: "fork", line: `witnessed count ${count}: fork` };
    }
    const ours = win.entryHashes[count - win.startCount];
    if (ours !== group[0]!.hash) {
      return {
        kind: "tampered",
        count,
        reason: "mismatch",
        witnessHash: group[0]!.hash,
        line: `witnessed count ${count}: the witness holds ${group[0]!.hash}, the chain has ${ours}`,
      };
    }
    matched.push(count);
  }
  return { kind: "pass", matched, below, beyond };
}

// ---------------------------------------------------------------------------
// The whole witness layer of `chirindo verify` (spec section 5 steps 2 to 8),
// run only after the existing verifier returned VALID (step 1, in the CLI).
// ---------------------------------------------------------------------------

export interface WitnessVerifyInput {
  chainPath: string;
  validText: string; // the existing verifier's VALID output, printed unchanged
  validExit: number; // and its exit code (1 for DELIVERY UNPROVEN)
  witnessName: string;
  baseUrl?: string; // --witness
  sidecarPath?: string; // --witness-file
  // Receipts already read from a file (the issuer-pack checker's
  // witness/<session>.receipts.json), checked exactly as a sidecar's are.
  // Requires `pinned`.
  receipts?: unknown[];
  receiptsLabel?: string; // printed where a sidecar prints "sidecar supplied by the operator"
  pinned?: WitnessPub; // --witness-key (required with --witness-file and with receipts)
}

export async function verifyAgainstWitness(
  input: WitnessVerifyInput,
): Promise<{ text: string; code: number }> {
  const { records } = readChainFile(input.chainPath);
  const kid = records[0]!.kid;
  const sessionId = records[0]!.session_id;
  const entryHashes = records.map((r) => entryHashOfCanonical(jcsBytes(contentOf(r))));
  const fromReceipts = input.receipts !== undefined;
  const fromSidecar = !fromReceipts && input.baseUrl === undefined;
  const noWitness = `NO WITNESS: chain VALID, no witness receipts for kid ${kid} session ${sessionId}`;

  const collected: Collected = fromReceipts
    ? { ok: true, receipts: input.receipts! }
    : fromSidecar
      ? collectReceiptsFromSidecar(input.sidecarPath!)
      : await collectReceiptsFromWitness(input.baseUrl!, kid, sessionId);
  if (!collected.ok) {
    return { text: `UNVERIFIABLE — witness receipts unavailable: ${collected.reason}`, code: 1 };
  }
  if (collected.receipts.length === 0) return { text: noWitness, code: 1 };

  // Step 4: an unpinned key is fetched for the receipts' public_key_id and
  // used, but the result can never exit 0 — the fetch is trust in transport.
  let wk = input.pinned;
  let unpinnedNote: string | undefined;
  if (wk === undefined) {
    // Only a witness URL can supply a key; receipts from a file need a pin.
    if (input.baseUrl === undefined) {
      return { text: "UNVERIFIABLE — witness receipts unavailable: no witness key given", code: 1 };
    }
    const keyId = collected.receipts
      .map((r) =>
        typeof r === "object" && r !== null ? (r as Record<string, unknown>)["public_key_id"] : undefined,
      )
      .find((v): v is string => typeof v === "string");
    if (keyId === undefined) {
      return {
        text: "UNVERIFIABLE — witness receipts unavailable: no receipt names a public_key_id",
        code: 1,
      };
    }
    const fetched = await fetchWitnessKey(input.baseUrl!, keyId);
    if (!fetched.ok) {
      return { text: `UNVERIFIABLE — witness receipts unavailable: ${fetched.reason}`, code: 1 };
    }
    wk = { pubObj: witnessPubFromRaw(fetched.raw), hex: fetched.raw.toString("hex"), id: keyId };
    unpinnedNote = `witness key ${wk.hex} fetched from ${fetched.url}, NOT pinned`;
  }

  const check = checkReceipts(collected.receipts, { kid, sessionId, entryHashes }, wk, input.witnessName);
  const out: string[] = [];
  let code: number;
  if (check.kind === "pass") {
    out.push(
      input.validText,
      `WITNESSED through count ${check.throughCount}, received_at ${check.receivedAt}, witness key ${wk.hex}`,
      `${check.unprotected} records after the last witnessed checkpoint are not witness-protected` +
        (fromSidecar ? " (sidecar supplied by the operator)" : fromReceipts ? ` (${input.receiptsLabel ?? "receipts supplied from a file"})` : ""),
    );
    code = input.validExit;
  } else if (check.kind === "none") {
    out.push(noWitness);
    code = 1;
  } else {
    out.push(check.line);
    code = 1;
  }
  if (unpinnedNote !== undefined) {
    out.push(unpinnedNote);
    code = 1;
  }
  return { text: out.join("\n"), code };
}
