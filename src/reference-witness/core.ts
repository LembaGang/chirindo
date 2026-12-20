// The reference witness: a small checkpoint witness anyone can run, so that an
// issuer can require two witnesses run by different parties (`require: 2` in
// the issuer-records adapter) instead of depending on one operator.
//
// It speaks the wire format the chirindo witness client already uses
// (src/witness.ts; docs/WITNESS_SPEC_v0.5.md sections 2 to 4):
//
//   POST /v1/witness/checkpoints   verify the issuer's signed checkpoint,
//                                  countersign it, store it, return the receipt
//   GET  /v1/witness/checkpoints   the public listing, paged by next_after
//   GET  /v5/keys                  this witness's public key, by key id
//   GET  /v1/witness/spec          what this witness is and how it differs
//
// This file is runtime-neutral on purpose: it uses only WebCrypto
// (globalThis.crypto.subtle) and the Fetch API's Request and Response, so the
// same code runs under Node 20 (src/reference-witness/node.ts) and in a
// Cloudflare Worker (examples/reference-witness-worker/). Storage is behind
// the WitnessStore interface; this file holds an in-memory store.
//
// Deliberate differences from Headless Oracle's hosted witness:
//   - No accounts, quotas, daily cap or rate limit. A request that carries an
//     Authorization header is refused 401 invalid_key, so an Evidence plan key
//     configured for another witness is never accepted here by mistake.
//   - Ed25519 verification is the platform's (WebCrypto). It may accept a
//     small-order public key that strict RFC 8032 verification rejects. The
//     kid is the key's own thumbprint, so such a key can only ever sign for a
//     kid nobody else holds.

export const RECEIPT_TYPE = "witness.checkpoint/1";
export const SPEC_VERSION = "witness-spec/0.5";
// The key id the chirindo client assumes for a pinned key that names none
// (src/witness.ts DEFAULT_WITNESS_KEY_ID, spec section 5 step 4). Using it as
// the default means a second witness can be pinned by its hex key alone.
export const DEFAULT_REFERENCE_KEY_ID = "key_2026_v1";
export const MAX_BODY_BYTES = 4096;
export const PAGE_SIZE = 500;

export type Receipt = Record<string, string>;

// A checkpoint's identity (spec section 2): ts and sig are not part of it.
export interface CheckpointIdentity {
  kid: string;
  session_id: string;
  count: number;
  last_entry_hash: string;
}

export interface WitnessStore {
  // The receipt stored for exactly this identity, or null.
  get(id: CheckpointIdentity): Promise<Receipt | null>;
  // True when a receipt is stored for the same (kid, session_id, count) with
  // a different last_entry_hash: the new head is a fork.
  hasOtherHead(id: CheckpointIdentity): Promise<boolean>;
  // Store the receipt unless its identity is already stored (INSERT OR
  // IGNORE). Returns the receipt now stored for the identity: the new one
  // (created true) or the one stored earlier (created false). Rows are never
  // updated or deleted.
  insert(receipt: Receipt): Promise<{ receipt: Receipt; created: boolean }>;
  // Receipts of (kid, session_id) ordered by count, then last_entry_hash,
  // strictly after `after` when given, at most `limit` of them.
  list(
    kid: string,
    sessionId: string,
    after: { count: number; hash: string } | null,
    limit: number,
  ): Promise<Receipt[]>;
}

export function identityOf(r: Receipt): CheckpointIdentity {
  return {
    kid: r["kid"]!,
    session_id: r["session_id"]!,
    count: Number(r["count"]),
    last_entry_hash: r["last_entry_hash"]!,
  };
}

export function identityKey(id: CheckpointIdentity): string {
  return `${id.kid}\n${id.session_id}\n${id.count}\n${id.last_entry_hash}`;
}

// Ordering used by every store: count, then last_entry_hash (byte order; the
// hashes are lowercase ASCII, so string order equals SQL BINARY order).
export function compareReceipts(a: Receipt, b: Receipt): number {
  const ca = Number(a["count"]);
  const cb = Number(b["count"]);
  if (ca !== cb) return ca - cb;
  const ha = a["last_entry_hash"]!;
  const hb = b["last_entry_hash"]!;
  return ha < hb ? -1 : ha > hb ? 1 : 0;
}

export function isAfter(r: Receipt, after: { count: number; hash: string } | null): boolean {
  if (after === null) return true;
  const c = Number(r["count"]);
  return c > after.count || (c === after.count && r["last_entry_hash"]! > after.hash);
}

// The simplest store: everything in memory, gone when the process ends.
export class MemoryWitnessStore implements WitnessStore {
  protected readonly byId = new Map<string, Receipt>();
  protected readonly bySession = new Map<string, Receipt[]>();
  // (kid, session_id, count) -> the hashes stored at that count
  protected readonly byCount = new Map<string, Set<string>>();

  async get(id: CheckpointIdentity): Promise<Receipt | null> {
    return this.byId.get(identityKey(id)) ?? null;
  }

  async hasOtherHead(id: CheckpointIdentity): Promise<boolean> {
    const hashes = this.byCount.get(`${id.kid}\n${id.session_id}\n${id.count}`);
    if (hashes === undefined) return false;
    for (const h of hashes) if (h !== id.last_entry_hash) return true;
    return false;
  }

  async insert(receipt: Receipt): Promise<{ receipt: Receipt; created: boolean }> {
    const existing = this.byId.get(identityKey(identityOf(receipt)));
    if (existing !== undefined) return { receipt: existing, created: false };
    this.persist(receipt);
    this.remember(receipt);
    return { receipt, created: true };
  }

  async list(kid: string, sessionId: string, after: { count: number; hash: string } | null, limit: number): Promise<Receipt[]> {
    const all = this.bySession.get(`${kid}\n${sessionId}`) ?? [];
    return all.filter((r) => isAfter(r, after)).sort(compareReceipts).slice(0, limit);
  }

  // Durable stores write the receipt here before it is remembered; a throw
  // means nothing was stored.
  protected persist(_receipt: Receipt): void {}

  protected remember(r: Receipt): void {
    const id = identityOf(r);
    this.byId.set(identityKey(id), r);
    const sk = `${id.kid}\n${id.session_id}`;
    const list = this.bySession.get(sk);
    if (list === undefined) this.bySession.set(sk, [r]);
    else list.push(r);
    const ck = `${sk}\n${id.count}`;
    const set = this.byCount.get(ck);
    if (set === undefined) this.byCount.set(ck, new Set([id.last_entry_hash]));
    else set.add(id.last_entry_hash);
  }
}

// ---------------------------------------------------------------------------
// Bytes, encodings and canonical JSON
// ---------------------------------------------------------------------------

const enc = new TextEncoder();

export function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fromHex(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

export function base64UrlEncode(b: Uint8Array): string {
  let out = "";
  let i = 0;
  for (; i + 3 <= b.length; i += 3) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8) | b[i + 2]!;
    out += B64URL[(n >> 18) & 63]! + B64URL[(n >> 12) & 63]! + B64URL[(n >> 6) & 63]! + B64URL[n & 63]!;
  }
  const rest = b.length - i;
  if (rest === 1) {
    const n = b[i]! << 16;
    out += B64URL[(n >> 18) & 63]! + B64URL[(n >> 12) & 63]!;
  } else if (rest === 2) {
    const n = (b[i]! << 16) | (b[i + 1]! << 8);
    out += B64URL[(n >> 18) & 63]! + B64URL[(n >> 12) & 63]! + B64URL[(n >> 6) & 63]!;
  }
  return out;
}

// Decodes unpadded base64url; null on any character outside the alphabet or
// an impossible length. Callers also check the value re-encodes to itself.
export function base64UrlDecode(s: string): Uint8Array | null {
  if (s.length % 4 === 1) return null;
  const out: number[] = [];
  let buf = 0;
  let bits = 0;
  for (const ch of s) {
    const v = B64URL.indexOf(ch);
    if (v < 0) return null;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buf >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

// RFC 8785 (JCS) for the only shapes this witness signs or hashes: a flat
// object whose values are strings or safe integers (a validated checkpoint, a
// receipt). For those, JCS is the members sorted by UTF-16 code units, each
// key and string written by JSON.stringify, and integers in decimal; nested
// values are refused rather than guessed at.
export function flatJcs(o: Record<string, unknown>): string {
  const keys = Object.keys(o).sort();
  const parts: string[] = [];
  for (const k of keys) {
    const v = o[k];
    if (typeof v === "string" || (typeof v === "number" && Number.isSafeInteger(v))) {
      parts.push(`${JSON.stringify(k)}:${JSON.stringify(v)}`);
    } else {
      throw new Error(`flatJcs: member ${k} is not a string or a safe integer`);
    }
  }
  return `{${parts.join(",")}}`;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

// ---------------------------------------------------------------------------
// The witness's own signing key
// ---------------------------------------------------------------------------

export interface WitnessPrivateJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  d: string;
  kid?: string;
}

// The WebCrypto key type, named without the DOM lib (Node and Workers both
// provide globalThis.crypto.subtle).
export type WebCryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

export interface WitnessKey {
  privateKey: WebCryptoKey;
  publicKeyHex: string; // 64 lowercase hex chars, as /v5/keys serves it
  x: string; // the same key as base64url, as a JWK carries it
  keyId: string;
}

// A fresh Ed25519 key, as a private JWK the caller keeps secret.
export async function generateWitnessJwk(keyId = DEFAULT_REFERENCE_KEY_ID): Promise<WitnessPrivateJwk> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as unknown as {
    privateKey: WebCryptoKey;
  };
  const jwk = (await crypto.subtle.exportKey("jwk", kp.privateKey)) as { x?: string; d?: string };
  if (typeof jwk.x !== "string" || typeof jwk.d !== "string") throw new Error("Ed25519 key export gave no x or d");
  return { kty: "OKP", crv: "Ed25519", x: jwk.x, d: jwk.d, kid: keyId };
}

// Load a private JWK. Throws on anything that is not an Ed25519 private JWK.
export async function importWitnessKey(jwk: unknown, keyId?: string): Promise<WitnessKey> {
  const j = jwk as Partial<WitnessPrivateJwk> | null;
  if (
    typeof j !== "object" ||
    j === null ||
    j.kty !== "OKP" ||
    j.crv !== "Ed25519" ||
    typeof j.x !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(j.x) ||
    typeof j.d !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(j.d)
  ) {
    throw new Error('the witness key must be a private JWK {"kty":"OKP","crv":"Ed25519","x":...,"d":...}');
  }
  const raw = base64UrlDecode(j.x);
  if (raw === null || raw.length !== 32 || base64UrlEncode(raw) !== j.x) throw new Error("the witness key's x is not 32 bytes");
  let privateKey: WebCryptoKey;
  try {
    privateKey = await crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: j.x, d: j.d }, { name: "Ed25519" }, false, ["sign"]);
  } catch {
    // Node refuses a d that does not belong to x here; other runtimes may not.
    throw new Error("the witness key's d does not match its x, or is not an Ed25519 key");
  }
  // A d that does not belong to x would sign receipts no one can verify.
  const probe = enc.encode("reference-witness key check");
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, probe));
  if (!(await verifyEd25519(raw, sig, probe))) throw new Error("the witness key's d does not match its x");
  const id = keyId ?? (typeof j.kid === "string" && j.kid.length > 0 ? j.kid : DEFAULT_REFERENCE_KEY_ID);
  return { privateKey, publicKeyHex: toHex(raw), x: j.x, keyId: id };
}

async function verifyEd25519(rawPub: Uint8Array, sig: Uint8Array, msg: Uint8Array): Promise<boolean> {
  try {
    const pub = await crypto.subtle.importKey("raw", rawPub, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, pub, sig, msg);
  } catch {
    return false;
  }
}

// Ed25519 over the JCS bytes of every member but `signature`, lowercase hex
// (spec section 4).
export async function signReceipt(fields: Receipt, key: WitnessKey): Promise<Receipt> {
  const { signature: _drop, ...unsigned } = fields;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, key.privateKey, enc.encode(flatJcs(unsigned))));
  return { ...unsigned, signature: toHex(sig) };
}

export async function verifyReceipt(r: Receipt, publicKeyHex: string): Promise<boolean> {
  const sig = r["signature"];
  if (typeof sig !== "string" || !/^[0-9a-f]{128}$/.test(sig) || !/^[0-9a-f]{64}$/.test(publicKeyHex)) return false;
  const { signature: _s, ...unsigned } = r;
  return verifyEd25519(fromHex(publicKeyHex), fromHex(sig), enc.encode(flatJcs(unsigned)));
}

// ---------------------------------------------------------------------------
// The submission checks (spec section 2, orders 1 to 6)
// ---------------------------------------------------------------------------

const CP_MEMBERS = "count,kid,last_entry_hash,session_id,sig,ts,type,v";
const JWK_MEMBERS = "crv,kty,x";

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function members(o: object): string {
  return Object.getOwnPropertyNames(o).sort().join(",");
}

export interface Checkpoint {
  v: string;
  type: string;
  session_id: string;
  count: number;
  last_entry_hash: string;
  ts: string;
  kid: string;
  sig: string;
}

// Check 1: content type, size, JSON object with exactly the two members.
export function checkEnvelope(contentType: string | null, body: Uint8Array): { error: string } | { body: Record<string, unknown> } {
  if (!(contentType ?? "").toLowerCase().startsWith("application/json") || body.length > MAX_BODY_BYTES) {
    return { error: "bad_request" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return { error: "bad_request" };
  }
  if (!isObj(parsed) || members(parsed) !== "checkpoint,public_key_jwk") return { error: "bad_request" };
  return { body: parsed };
}

// Checks 2 to 6, in order. Returns the error code or the checkpoint.
export async function checkSubmission(body: Record<string, unknown>): Promise<{ error: string } | { cp: Checkpoint }> {
  const cp = body["checkpoint"];
  if (!isObj(cp) || members(cp) !== CP_MEMBERS) return { error: "bad_checkpoint_shape" };
  const { v, type, count, last_entry_hash, ts, session_id, kid, sig } = cp;
  if (
    v !== "evidence.action/1" ||
    type !== "checkpoint" ||
    typeof count !== "number" ||
    !Number.isSafeInteger(count) ||
    count < 1 ||
    typeof last_entry_hash !== "string" ||
    !/^sha256:[0-9a-f]{64}$/.test(last_entry_hash) ||
    typeof ts !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/.test(ts) ||
    !Number.isFinite(Date.parse(ts)) ||
    typeof session_id !== "string" ||
    session_id.length < 1 ||
    session_id.length > 128 ||
    typeof kid !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(kid) ||
    typeof sig !== "string" ||
    !/^[A-Za-z0-9_-]{86}$/.test(sig)
  ) {
    return { error: "bad_checkpoint_field" };
  }
  const jwk = body["public_key_jwk"];
  if (!isObj(jwk) || members(jwk) !== JWK_MEMBERS || jwk["kty"] !== "OKP" || jwk["crv"] !== "Ed25519") {
    return { error: "bad_jwk" };
  }
  const x = jwk["x"];
  if (typeof x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(x)) return { error: "bad_jwk" };
  const rawX = base64UrlDecode(x);
  if (rawX === null || rawX.length !== 32 || base64UrlEncode(rawX) !== x) return { error: "bad_jwk" };
  // Check 5: the kid is the RFC 7638 thumbprint of this key.
  const tp = base64UrlEncode(await sha256(enc.encode(`{"crv":"Ed25519","kty":"OKP","x":"${x}"}`)));
  if (tp !== kid) return { error: "kid_mismatch" };
  // Check 6: the signature, base64url (never hex), over JCS without sig.
  const rawSig = base64UrlDecode(sig);
  if (rawSig === null || rawSig.length !== 64 || base64UrlEncode(rawSig) !== sig) return { error: "bad_signature" };
  const { sig: _s, ...unsigned } = cp;
  if (!(await verifyEd25519(rawX, rawSig, enc.encode(flatJcs(unsigned))))) return { error: "bad_signature" };
  return { cp: cp as unknown as Checkpoint };
}

// ---------------------------------------------------------------------------
// The HTTP handler
// ---------------------------------------------------------------------------

export interface ReferenceWitnessOptions {
  // The `witness` member of every receipt. Verifiers pass it as the witness
  // name (issuer-records WitnessConfig.name, --witness-name). Choose a name
  // you control, such as your domain.
  name: string;
  key: WitnessKey;
  store: WitnessStore;
  // When received_at is read. Default: the system clock.
  now?: () => Date;
  pageSize?: number;
}

export type WitnessHandler = (req: Request) => Promise<Response>;

function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "access-control-allow-origin": "*", "cache-control": "no-store", ...extra },
  });
}

export function createReferenceWitness(opts: ReferenceWitnessOptions): WitnessHandler {
  if (typeof opts.name !== "string" || opts.name.length === 0 || opts.name.length > 253) {
    throw new Error("the witness name must be 1 to 253 characters");
  }
  const { name, key, store } = opts;
  const now = opts.now ?? (() => new Date());
  const pageSize = opts.pageSize ?? PAGE_SIZE;

  const fail = (status: number, error: string, origin: string) =>
    json(status, status >= 400 && status < 500 ? { error, docs: `${origin}/v1/witness/spec` } : { error });

  const post = async (req: Request, origin: string): Promise<Response> => {
    // Check 1. A declared length over the limit is refused before reading.
    const declared = Number(req.headers.get("content-length") ?? "0");
    if (Number.isFinite(declared) && declared > MAX_BODY_BYTES) return fail(400, "bad_request", origin);
    const raw = new Uint8Array(await req.arrayBuffer());
    const env = checkEnvelope(req.headers.get("content-type"), raw);
    if ("error" in env) return fail(400, env.error, origin);
    // Check 1.5: this witness has no accounts.
    if (req.headers.get("authorization") !== null) return fail(401, "invalid_key", origin);
    const checked = await checkSubmission(env.body);
    if ("error" in checked) return fail(400, checked.error, origin);
    const cp = checked.cp;
    const id: CheckpointIdentity = { kid: cp.kid, session_id: cp.session_id, count: cp.count, last_entry_hash: cp.last_entry_hash };
    try {
      const existing = await store.get(id);
      if (existing !== null) return json(200, existing);
      const fork = await store.hasOtherHead(id);
      const receipt = await signReceipt(
        {
          type: RECEIPT_TYPE,
          witness: name,
          received_at: now().toISOString(),
          kid: cp.kid,
          session_id: cp.session_id,
          count: String(cp.count),
          last_entry_hash: cp.last_entry_hash,
          checkpoint_ts: cp.ts,
          checkpoint_sha256: "sha256:" + toHex(await sha256(enc.encode(flatJcs(cp as unknown as Record<string, unknown>)))),
          fork: fork ? "true" : "false",
          public_key_id: key.keyId,
        },
        key,
      );
      // A concurrent POST of the same head may have stored first: its
      // receipt is the one returned, so every caller sees one receipt per head.
      const stored = await store.insert(receipt);
      return json(stored.created ? 201 : 200, stored.receipt);
    } catch {
      // No receipt is ever returned for a checkpoint that was not stored.
      return fail(503, "witness_unavailable", origin);
    }
  };

  const get = async (u: URL, origin: string): Promise<Response> => {
    const kid = u.searchParams.get("kid");
    const sid = u.searchParams.get("session_id");
    const after = u.searchParams.get("after");
    if (
      kid === null ||
      sid === null ||
      !/^[A-Za-z0-9_-]{43}$/.test(kid) ||
      sid.length < 1 ||
      sid.length > 128 ||
      (after !== null && !/^\d+:sha256:[0-9a-f]{64}$/.test(after))
    ) {
      return fail(400, "bad_request", origin);
    }
    let a: { count: number; hash: string } | null = null;
    if (after !== null) {
      const i = after.indexOf(":");
      const c = Number(after.slice(0, i));
      if (!Number.isSafeInteger(c)) return fail(400, "bad_request", origin);
      a = { count: c, hash: after.slice(i + 1) };
    }
    let rows: Receipt[];
    try {
      rows = await store.list(kid, sid, a, pageSize + 1);
    } catch {
      return fail(503, "witness_unavailable", origin);
    }
    const page = rows.slice(0, pageSize);
    const out: Record<string, unknown> = { kid, session_id: sid, receipts: page };
    if (rows.length > pageSize) {
      const last = page[page.length - 1]!;
      out["next_after"] = `${last["count"]}:${last["last_entry_hash"]}`;
    }
    return json(200, out);
  };

  const spec = (origin: string) => ({
    name: "Chirindo reference witness",
    version: SPEC_VERSION,
    witness: name,
    base_url: origin,
    public_key_id: key.keyId,
    public_key: key.publicKeyHex,
    public_key_jwk: { kty: "OKP", crv: "Ed25519", x: key.x, kid: key.keyId },
    endpoints: {
      submit: "POST /v1/witness/checkpoints",
      read: "GET /v1/witness/checkpoints?kid=<thumbprint>&session_id=<id>[&after=<count>:<last_entry_hash>]",
      keys: "GET /v5/keys",
    },
    attests:
      "At received_at this witness received this checkpoint, validly signed by the key with this thumbprint. It does not attest who owns the key, nor that the records are true.",
    differences_from_headless_oracle: [
      "No accounts, quotas, daily cap or rate limit; a request with an Authorization header is refused 401 invalid_key.",
      "Ed25519 verification is the platform's WebCrypto, which may accept small-order public keys.",
    ],
    source: "https://github.com/LembaGang/chirindo (src/reference-witness)",
  });

  return async (req: Request): Promise<Response> => {
    const u = new URL(req.url);
    const origin = u.origin;
    if (req.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers": "content-type",
        },
      });
    }
    switch (u.pathname) {
      case "/v1/witness/checkpoints":
        if (req.method === "POST") return post(req, origin);
        if (req.method === "GET") return get(u, origin);
        return fail(405, "method_not_allowed", origin);
      case "/v5/keys":
        if (req.method !== "GET") return fail(405, "method_not_allowed", origin);
        return json(200, { keys: [{ key_id: key.keyId, public_key: key.publicKeyHex, algorithm: "Ed25519" }] });
      case "/":
      case "/v1/witness/spec":
        if (req.method !== "GET") return fail(405, "method_not_allowed", origin);
        return json(200, spec(origin));
      default:
        return fail(404, "not_found", origin);
    }
  };
}
