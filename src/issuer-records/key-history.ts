// A witnessed history of the key set an issuer publishes at a JWKS URL.
//
// Why. A token kept for a dispute is verified months later against the
// issuer's key, and nothing outside the issuer shows which keys it published
// when. Two open specs leave this to the issuer:
//
//   draft-skyfire-oauth-using-kyapay-tokens-03, Section 8.10 ("Key
//   Management"), read 2026-12-20 at
//   https://www.ietf.org/archive/id/draft-skyfire-oauth-using-kyapay-tokens-03.txt:
//     "Issuers SHOULD retain superseded verification keys in their JWK Set
//      for at least the maximum token lifetime after rotation."
//   On the IETF OAuth list, 15 Nov 2026, "KYAPay: verifying a retained token
//   later" (https://mailarchive.ietf.org/arch/msg/oauth/Rkn-L9TK6x2wtWhLhcA3H9CHr9Y/)
//   points out that this "does not ensure that the key is still published
//   when a chargeback arrives months later." No reply on the list as of
//   2026-12-20.
//
//   Verifiable Intent v0.1-draft, spec/security-model.md
//   (github.com/agent-intent/verifiable-intent), read 2026-12-20:
//     Section 3.1: "The JWKS endpoint is the root of trust for all L1
//      verification." and "Issuers SHOULD monitor their JWKS endpoints for
//      unauthorized key additions."
//     Section 3.2: "removing the key from JWKS is the VI-layer revocation
//      mechanism"
//     Section 6.1: "VI v0.1 does not define a credential-layer revocation
//      protocol."
//
// What this module does. snapshotKeySet() fetches a JWKS and reduces it to its
// public keys in a fixed order, with one hash over the set. KeyHistory writes
// an observation into the issuer-records chain (adapter.ts) when the set
// changes, and at most one "unchanged" heartbeat per URL per UTC day, and
// checkpoints the chain to witnesses. proveKey() builds a proof that a key was,
// or was not, in the set the URL served at the last observation at or before a
// given time, with the next observation after it; key-proof.ts checks it.
//
// What it does not do. It records what the URL served when observed, not that
// the issuer controlled the key, and says nothing about the set between two
// observations. Under Verifiable Intent a key's removal IS revocation, so "the
// key was published at T" is not "a credential signed with it is still
// valid". The observer's fetchedAt is its own clock; the witness's received_at
// only bounds it from above.
//
// The record types "keyset" and "keyset-unchanged" (records.ts) are chirindo's
// addition, not part of any draft.

import { createHash, createPublicKey, type KeyObject } from "node:crypto";
import { appendFileSync, existsSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  IDENTITY_FILENAME,
  PRIVATE_KEY_FILENAME,
  base64UrlDecode,
  base64UrlNoPad,
  buildIdentityFile,
  jcsBytes,
  loadFullIdentity,
  loadIdentity,
  publicKeyBase64Url,
  publicKeyFromPrivate,
  readChainFileOrEmpty,
  rfc7638Thumbprint,
  runInit,
  sha256Hex,
  strictJsonParse,
  type SignedRecord,
} from "../vendor/recorder/index.js";
import {
  IssuerRecords,
  readJsonl,
  type AppendResult,
  type IssuerRecordsOptions,
  type ReceiptLine,
  type SessionLine,
  type StoreLine,
} from "./adapter.js";
import { KEY_PROOF_VERSION, KEY_PROOF_VERSION_2, type KeyProofBundle, type KeyProofHandover } from "./key-proof.js";
import type { ProofSegment } from "./proof.js";
import type { IssuerProofBundle } from "./proof.js";
import type {
  IssuerRecord,
  KeyCommitmentRecord,
  KeyHandoverRecord,
  KeyHistoryRecord,
  KeysetRecord,
  KeysetUnchangedRecord,
  LinkRecord,
} from "./records.js";

export const DEFAULT_OBSERVER = "urn:chirindo:key-history";
export const SNAPSHOT_TIMEOUT_MS = 15_000;
export const SNAPSHOT_MAX_BYTES = 1_048_576;

// The members kept from each key. Everything else (x5c, key_ops, ...) is
// dropped, so a change in metadata the verifier does not use is not a change
// of the set.
export const PUBLIC_MEMBERS = ["kty", "crv", "x", "y", "n", "e", "kid", "alg", "use"] as const;
// RFC 7518 section 6 private members, and "k", the secret of an "oct" key.
export const PRIVATE_MEMBERS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;
// RFC 7638 section 3.2 (EC, RSA) and RFC 8037 section 2 (OKP).
const THUMBPRINT_MEMBERS: Record<string, readonly string[]> = {
  EC: ["crv", "kty", "x", "y"],
  RSA: ["e", "kty", "n"],
  OKP: ["crv", "kty", "x"],
};
const THUMBPRINT_RE = /^[A-Za-z0-9_-]{43}$/;

export type PublicJwk = { kty: string } & Record<string, string>;

export interface KeySetSnapshot {
  url: string;
  fetchedAt: string;
  httpStatus: number;
  keys: PublicJwk[]; // sorted by RFC 7638 thumbprint
  setHash: string; // sha256:<hex> over the JCS bytes of `keys`
}

export type KeyHistoryErrorCode =
  | "bad-url"
  | "fetch-failed"
  | "http-status"
  | "too-large"
  | "bad-json"
  | "bad-jwks"
  | "private-member"
  | "unsupported-key"
  | "out-of-order"
  | "no-observation"
  | "store-inconsistent"
  | "bad-option";

export class KeyHistoryError extends Error {
  constructor(
    public readonly code: KeyHistoryErrorCode,
    message: string,
    public readonly httpStatus?: number,
  ) {
    super(message);
    this.name = "KeyHistoryError";
  }
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// RFC 7638: base64url(SHA-256(JSON of the required members, sorted, no
// whitespace)). For all-string members that JSON is their JCS form.
export function jwkThumbprint(jwk: Record<string, unknown>): string {
  const kty = jwk["kty"];
  const req = typeof kty === "string" ? THUMBPRINT_MEMBERS[kty] : undefined;
  if (req === undefined) throw new KeyHistoryError("unsupported-key", `kty ${JSON.stringify(kty)} is not EC, RSA or OKP`);
  const o: Record<string, string> = {};
  for (const m of req) {
    const v = jwk[m];
    if (typeof v !== "string" || v.length === 0) throw new KeyHistoryError("bad-jwks", `a ${String(kty)} key has no ${m}`);
    o[m] = v;
  }
  return base64UrlNoPad(createHash("sha256").update(jcsBytes(o)).digest());
}

export function setHashOf(keys: PublicJwk[]): string {
  return "sha256:" + sha256Hex(jcsBytes(keys));
}

// The tag in result_hash of every observation of one URL, so a verifier can
// find each observation of that URL in a window and catch one left out of a
// proof. Unsalted: the URLs are public.
export function urlTagOf(url: string): string {
  return "sha256:" + sha256Hex(jcsBytes({ keyset_url: url }));
}

// Reduces a JWKS `keys` member to its public keys in thumbprint order. Refuses
// the whole set if any key carries a private member: such a key is never
// stored, hashed or written anywhere. The message names the member, never its
// value.
export function publicKeySet(rawKeys: unknown): { keys: PublicJwk[]; setHash: string; thumbprints: string[] } {
  if (!Array.isArray(rawKeys)) throw new KeyHistoryError("bad-jwks", "the JWKS has no keys array");
  const withTp: { tp: string; key: PublicJwk; jcs: string }[] = [];
  for (const [i, k] of rawKeys.entries()) {
    if (!isObj(k)) throw new KeyHistoryError("bad-jwks", `key ${i} is not a JSON object`);
    const priv = PRIVATE_MEMBERS.filter((m) => m in k);
    if (priv.length > 0) {
      const kid = typeof k["kid"] === "string" && k["kid"].length <= 128 ? ` (kid ${JSON.stringify(k["kid"])})` : "";
      throw new KeyHistoryError(
        "private-member",
        `key ${i}${kid} carries private member(s) ${priv.join(", ")}; the set is refused and nothing from it is kept`,
      );
    }
    const pub: Record<string, string> = {};
    for (const m of PUBLIC_MEMBERS) {
      if (!(m in k)) continue;
      const v = k[m];
      if (typeof v !== "string") throw new KeyHistoryError("bad-jwks", `key ${i}: ${m} is not a string`);
      pub[m] = v;
    }
    const key = pub as PublicJwk;
    const tp = jwkThumbprint(key);
    withTp.push({ tp, key, jcs: jcsBytes(key).toString("utf8") });
  }
  // Thumbprint order; two entries for one key (another kid or alg) by their
  // JCS bytes, so the order never depends on the server's.
  withTp.sort((a, b) => (a.tp < b.tp ? -1 : a.tp > b.tp ? 1 : a.jcs < b.jcs ? -1 : a.jcs > b.jcs ? 1 : 0));
  const keys = withTp.map((x) => x.key);
  return { keys, setHash: setHashOf(keys), thumbprints: [...new Set(withTp.map((x) => x.tp))] };
}

// L-18. A JWK Set that an authorization server holds as configuration for an
// issuer, rather than one fetched from a URL: draft-carleton-workload-authz-
// grant-02 Section 6.1 lets the key be "configured or retrieved for the
// matched registration's issuer identifier". Such a set is recorded under
// this name, the prefix followed by the issuer identifier, so a proof can
// never be read as "the URL served it": it shows what the holder of the
// configuration gave the observer, not what the issuer published.
export const REGISTERED_JWKS_PREFIX = "urn:chirindo:registered-jwks:";

// The https issuer identifier a registered-set name carries, or null when
// `url` is not one: the prefix, then an https URL with no credentials, query
// or fragment.
export function registeredIssuerOf(url: string): string | null {
  if (!url.startsWith(REGISTERED_JWKS_PREFIX)) return null;
  const iss = url.slice(REGISTERED_JWKS_PREFIX.length);
  if (iss.includes("?") || iss.includes("#")) return null;
  let u: URL;
  try {
    u = new URL(iss);
  } catch {
    return null;
  }
  return u.protocol === "https:" && u.username === "" && u.password === "" ? iss : null;
}

// The name a registered set of issuer `iss` is recorded under.
export function registeredJwksUrl(iss: string): string {
  const url = REGISTERED_JWKS_PREFIX + iss;
  if (registeredIssuerOf(url) === null) throw new KeyHistoryError("bad-url", `${iss}: an issuer identifier must be an https URL with no credentials, query or fragment`);
  return url;
}

// L-18b. A grant issuers file entry (grants/issuers.json, { iss, jwks }) may
// carry `jwks_url`: where the provider says that issuer publishes its keys.
// It is what ties a key history of a URL to the grant's issuer: a history of
// any other URL is not a history of that issuer's keys. A JWKS URL here is
// https, with no credentials, query or fragment, and no whitespace or control
// character; http only for host 127.0.0.1 or localhost (a local demo or test).
// The recorder stores the URL string exactly as given (no normalisation), so
// the tie is an exact string match, and this check never rewrites the value.
// The problem with `v` as a jwks_url, or null when it is one.
export function jwksUrlProblem(v: unknown): string | null {
  if (typeof v !== "string" || v.length === 0) return "not a non-empty string";
  if (/[\s\x00-\x1f\x7f]/.test(v)) return "it holds whitespace or a control character";
  if (v.includes("?") || v.includes("#")) return "it has a query or a fragment";
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return "not a URL";
  }
  if (u.username !== "" || u.password !== "") return "it carries credentials";
  if (u.protocol === "https:") return null;
  if (u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) return null;
  return "not https (http only for host 127.0.0.1 or localhost)";
}

// Each entry's jwks_url, by iss, for the entries of a grant issuers file that
// carry one. Throws a TypeError naming the entry whose jwks_url is not a JWKS
// URL. Reads only iss and jwks_url; the rest of the entry is readIssuers'
// (src/wag/verify.ts) to check, which ignores jwks_url.
export function grantIssuerJwksUrls(issuers: unknown): Map<string, string> {
  const out = new Map<string, string>();
  if (!Array.isArray(issuers)) throw new TypeError("issuers must be a list of { iss, jwks }");
  issuers.forEach((e: unknown, i) => {
    if (!isObj(e) || !Object.prototype.hasOwnProperty.call(e, "jwks_url")) return;
    const problem = jwksUrlProblem(e["jwks_url"]);
    if (problem !== null) throw new TypeError(`issuers[${i}].jwks_url is not a JWKS URL (${problem})`);
    if (typeof e["iss"] === "string") out.set(e["iss"], e["jwks_url"] as string);
  });
  return out;
}

function checkJwksUrl(url: string): void {
  if (registeredIssuerOf(url) !== null) return;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new KeyHistoryError("bad-url", `${url} is not a URL`);
  }
  const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  if (!(u.protocol === "https:" || (u.protocol === "http:" && loopback))) {
    throw new KeyHistoryError("bad-url", `${url}: a JWKS URL must be https (http only on a loopback address)`);
  }
  if (u.username !== "" || u.password !== "") throw new KeyHistoryError("bad-url", `${url}: no credentials in the URL`);
}

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

// One GET, no retry, no redirect followed. Any status but 200, a body over
// maxBytes, text that is not strict JSON, or a key with a private member
// throws KeyHistoryError. A caller that retries decides how often.
export async function snapshotKeySet(opts: {
  jwksUrl: string;
  fetch?: FetchLike;
  now?: () => Date;
  timeoutMs?: number;
  maxBytes?: number;
}): Promise<KeySetSnapshot> {
  const url = opts.jwksUrl;
  checkJwksUrl(url);
  const f: FetchLike = opts.fetch ?? ((u, init) => fetch(u, init));
  const maxBytes = opts.maxBytes ?? SNAPSHOT_MAX_BYTES;
  let res: Response;
  let text: string;
  try {
    res = await f(url, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(opts.timeoutMs ?? SNAPSHOT_TIMEOUT_MS),
    });
  } catch (e) {
    throw new KeyHistoryError("fetch-failed", `GET ${url} failed: ${(e as Error).name === "TimeoutError" ? "timeout" : (e as Error).message}`);
  }
  if (res.status !== 200) {
    await res.body?.cancel().catch(() => {});
    throw new KeyHistoryError("http-status", `GET ${url} returned ${res.status}, not 200`, res.status);
  }
  try {
    text = await res.text();
  } catch (e) {
    throw new KeyHistoryError("fetch-failed", `GET ${url}: reading the body failed: ${(e as Error).message}`);
  }
  const fetchedAt = (opts.now ?? (() => new Date()))().toISOString();
  if (Buffer.byteLength(text, "utf8") > maxBytes) throw new KeyHistoryError("too-large", `GET ${url}: body over ${maxBytes} bytes`);
  let body: unknown;
  try {
    body = strictJsonParse(text);
  } catch (e) {
    throw new KeyHistoryError("bad-json", `GET ${url}: the body is not valid JSON (${(e as Error).message})`);
  }
  if (!isObj(body)) throw new KeyHistoryError("bad-jwks", `GET ${url}: the body is not a JSON object`);
  const { keys, setHash } = publicKeySet(body["keys"]);
  return { url, fetchedAt, httpStatus: 200, keys, setHash };
}

// L-18. A snapshot of a registered JWK Set (see REGISTERED_JWKS_PREFIX): the
// same reduction as snapshotKeySet (public members only, thumbprint order, a
// private member refuses the whole set), with no network. httpStatus is 200
// by convention, as observe() takes only a set that was read whole.
// fetchedAt is when the observer read the configuration.
export function registeredKeySet(opts: { iss: string; jwks: unknown; now?: () => Date }): KeySetSnapshot {
  const url = registeredJwksUrl(opts.iss);
  if (!isObj(opts.jwks)) throw new KeyHistoryError("bad-jwks", `the registered JWK Set of ${opts.iss} is not a JSON object`);
  const { keys, setHash } = publicKeySet(opts.jwks["keys"]);
  return { url, fetchedAt: (opts.now ?? (() => new Date()))().toISOString(), httpStatus: 200, keys, setHash };
}

// ---------------------------------------------------------------------------
// The history
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Changing the observer key
//
// The observer key signs every chain entry. If it must change (rotation) or is
// lost, a history that simply restarted under a new key would show a verifier
// a break with nothing signed across it. Three records close that gap; all
// are chirindo's addition, not part of any draft:
//
//   key-commitment {next_kid}: signed by the current key, the RFC 7638
//     thumbprint (a SHA-256 digest) of the NEXT key, whose private key is kept
//     offline, not in the scheduled job. The last one the key signed is in
//     force, and each new session's link record restates it (next_kid), so
//     the commitment in force at any head lies inside that head's session.
//   key-handover {next_kid}: a planned hand-over. The last record the current
//     key signs; it names the key that takes over.
//   the new key's first session: a link record naming the old key's last
//     head (the same link that opens every session), then a key-commitment to
//     the FOLLOWING key, signed by the new key.
//
// A recovery (the current key lost) has no key-handover: the committed key
// takes over on the strength of the commitment alone. key-proof.ts accepts it
// only when the old key's last head links to the new session, the commitment
// in force there names the new key, and a witness receipt covering that
// commitment was received before any receipt of the new key's session.
//
// observer-keys.jsonl, written at each take-over, lists every key the history
// has used ({kid, x, took_over}), so old sessions stay checkable and provable.
// A history whose key never changed has no such file and behaves as before.
// ---------------------------------------------------------------------------

export const OBSERVER_KEYS_FILENAME = "observer-keys.jsonl";

export type HandoverKind = "planned" | "recovery";

export interface ObserverKeyLine {
  kid: string;
  x: string; // the Ed25519 public key, base64url
  // How this key came in; null for the history's first key.
  took_over: { kind: HandoverKind; from_kid: string; from_session_id: string } | null;
}

// Set by takeOverKeyHistory() for the one constructor call it makes: the old
// key, so the new handle can check and prove the old key's sessions.
let pendingTakeover: { oldKid: string; oldX: string } | null = null;

function ed25519FromX(x: unknown): KeyObject | null {
  if (typeof x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(x)) return null;
  const raw = base64UrlDecode(x);
  if (raw.length !== 32 || base64UrlNoPad(raw) !== x) return null;
  try {
    return createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]), format: "der", type: "spki" });
  } catch {
    return null;
  }
}

function checkKid(kid: unknown, what: string): string {
  if (typeof kid !== "string" || !THUMBPRINT_RE.test(kid)) throw new KeyHistoryError("bad-option", `${what} must be an RFC 7638 thumbprint (43 base64url characters)`);
  return kid;
}

// Makes a new observer key pair in `dir` (identity.json and private-key.pem,
// as `chirindo init` writes them) and returns its kid. Refuses a directory
// that already holds either file. Meant for the NEXT key: run it on the
// machine that will keep the key offline, never in the scheduled job.
export function generateObserverKey(dir: string): string {
  const r = runInit({ dir });
  if (r.kind !== "created") throw new KeyHistoryError("bad-option", `${dir} already holds an identity; a next key needs a directory of its own`);
  return r.identity.kid;
}

// The kid in an identity.json (public only), checked against its key.
export function observerKidOf(identityPath: string): string {
  const id = loadIdentity(identityPath);
  if (rfc7638Thumbprint(id.publicKey) !== id.kid) throw new KeyHistoryError("bad-option", `${identityPath}: kid is not the RFC 7638 thumbprint of its key`);
  return id.kid;
}

export interface KeyHistoryOptions extends Omit<IssuerRecordsOptions, "issuer"> {
  // The iss of every chain entry: who observed. Default urn:chirindo:key-history.
  observer?: string;
  // Refuse to open when dir holds no identity, instead of making a new key. A
  // job that runs from a fresh checkout sets this: a new key each run would
  // start a new, unlinked history.
  requireIdentity?: boolean;
}

export interface ObserveResult {
  written: "keyset" | "keyset-unchanged" | null;
  setHash: string;
  added: string[];
  removed: string[];
  append: AppendResult | null;
}

interface UrlState {
  setHash: string;
  fetchedAt: string;
  day: string;
}

interface KeysetLine {
  setHash: string;
  keys: PublicJwk[];
}

const OBS_TYPES = new Set(["keyset", "keyset-unchanged"]);

export class KeyHistory extends IssuerRecords {
  private readonly keysetsPath: string;
  private readonly keysets = new Map<string, PublicJwk[]>();
  private readonly byUrl = new Map<string, UrlState>();
  // Every earlier observer key, by kid (observer-keys.jsonl).
  private readonly observerKeys = new Map<string, { line: ObserverKeyLine; publicKey: KeyObject }>();
  // This key's commitment in force, and the key it handed over to.
  private nextKid: string | null = null;
  private handedOverTo: string | null = null;

  constructor(opts: KeyHistoryOptions) {
    if (opts.requireIdentity === true && !existsSync(join(opts.dir, IDENTITY_FILENAME))) {
      throw new KeyHistoryError("bad-option", `${join(opts.dir, IDENTITY_FILENAME)} does not exist and requireIdentity is set`);
    }
    const { observer, requireIdentity: _r, ...rest } = opts;
    super({ ...rest, issuer: observer ?? DEFAULT_OBSERVER });
    this.keysetsPath = join(opts.dir, "keysets.jsonl");
    for (const l of readJsonl<KeysetLine>(this.keysetsPath)) {
      if (setHashOf(l.keys) !== l.setHash) throw new KeyHistoryError("store-inconsistent", `keysets.jsonl: a set does not hash to ${l.setHash}`);
      this.keysets.set(l.setHash, l.keys);
    }
    for (const l of readJsonl<StoreLine>(this.paths.records)) {
      if (!OBS_TYPES.has(l.record.type)) continue;
      const r = l.record as KeyHistoryRecord;
      if (!this.keysets.has(r.setHash)) throw new KeyHistoryError("store-inconsistent", `keysets.jsonl has no set ${r.setHash}`);
      this.byUrl.set(r.url, { setHash: r.setHash, fetchedAt: r.fetchedAt, day: r.fetchedAt.slice(0, 10) });
    }

    // Earlier observer keys, and this key's own state.
    for (const l of readJsonl<ObserverKeyLine>(join(opts.dir, OBSERVER_KEYS_FILENAME))) {
      const pub = ed25519FromX(l.x);
      if (pub === null || rfc7638Thumbprint(pub) !== l.kid) throw new KeyHistoryError("store-inconsistent", `${OBSERVER_KEYS_FILENAME}: key ${String(l.kid)} is not an Ed25519 key with that thumbprint`);
      this.observerKeys.set(l.kid, { line: l, publicKey: pub });
    }
    const pending = pendingTakeover;
    if (pending !== null && !this.observerKeys.has(pending.oldKid)) {
      this.observerKeys.set(pending.oldKid, { line: { kid: pending.oldKid, x: pending.oldX, took_over: null }, publicKey: ed25519FromX(pending.oldX)! });
    }
    const opened = readJsonl<SessionLine>(this.paths.sessions)
      .filter((s) => s.event === "open")
      .map((s) => s.session_id);
    let newestKid: string | null = null;
    for (let i = opened.length - 1; i >= 0 && newestKid === null; i--) newestKid = this.sessionKid(opened[i]!);
    if (newestKid !== null && newestKid !== this.kid && pending === null) {
      throw new KeyHistoryError(
        "bad-option",
        `the history's newest session is signed by key ${newestKid}, not this handle's key ${this.kid}; a new key starts only through takeOverKeyHistory()`,
      );
    }
    if (pending === null) {
      // This key's sessions: those after the session it took over from (all,
      // for the history's first key).
      const from = this.observerKeys.get(this.kid)?.line.took_over?.from_session_id;
      const own = new Set(opened.slice(from === undefined ? 0 : opened.indexOf(from) + 1));
      for (const l of readJsonl<StoreLine>(this.paths.records)) {
        if (!own.has(l.session_id)) continue;
        const r = l.record as { type: string; next_kid?: unknown };
        if (r.type === "key-commitment" && typeof r.next_kid === "string") this.nextKid = r.next_kid;
        else if (r.type === "link" && typeof r.next_kid === "string") this.nextKid = r.next_kid;
        else if (r.type === "key-handover" && typeof r.next_kid === "string") this.handedOverTo = r.next_kid;
      }
    }
  }

  // The kid this key has committed to as its next key, or null.
  get nextKeyCommitment(): string | null {
    return this.nextKid;
  }

  // The kid this key handed over to, or null.
  get handedOver(): string | null {
    return this.handedOverTo;
  }

  protected override linkExtras(): Record<string, string> {
    return this.nextKid === null ? {} : { next_kid: this.nextKid };
  }

  protected override sessionKey(kid: string | null): { kid: string; publicKey: KeyObject } | null {
    if (kid === null || kid === this.kid) return { kid: this.kid, publicKey: this.publicKey };
    const k = this.observerKeys.get(kid);
    return k === undefined ? null : { kid, publicKey: k.publicKey };
  }

  private refuseAfterHandover(): void {
    if (this.handedOverTo !== null) {
      throw new KeyHistoryError("bad-option", `key ${this.kid} handed over to key ${this.handedOverTo}: it writes nothing more; that key takes over next`);
    }
  }

  // Appends a key-commitment record, signed by this key, naming the key that
  // may take over from it: the RFC 7638 thumbprint of a key whose private key
  // is kept offline (generateObserverKey). Replaces any earlier commitment.
  // Sends nothing: the next checkpoint covers it.
  commitNextKey(nextKid: string): AppendResult {
    this.refuseAfterHandover();
    checkKid(nextKid, "the next key");
    if (nextKid === this.kid) throw new KeyHistoryError("bad-option", "the next key must be another key than the current one");
    const record: KeyCommitmentRecord = { type: "key-commitment", next_kid: nextKid };
    const r = this.appendStored(strictJsonParse(jcsBytes(record).toString("utf8")) as KeyCommitmentRecord);
    this.nextKid = nextKid;
    return r;
  }

  // A planned hand-over: appends a key-handover record, signed by this key,
  // naming the key that takes over. It is the last record this key writes.
  // The new key must be the committed one; with no commitment yet, one is
  // written first. Sends nothing: the next checkpoint (by this key) covers it,
  // and takeOverKeyHistory() refuses until a witness receipt does.
  handOver(nextKid: string): AppendResult {
    this.refuseAfterHandover();
    checkKid(nextKid, "the next key");
    if (this.nextKid === null) this.commitNextKey(nextKid);
    else if (this.nextKid !== nextKid) {
      throw new KeyHistoryError("bad-option", `the committed next key is ${this.nextKid}, not ${nextKid}; commit ${nextKid} first if it is the key meant to take over`);
    }
    const record: KeyHandoverRecord = { type: "key-handover", next_kid: nextKid };
    const r = this.appendStored(strictJsonParse(jcsBytes(record).toString("utf8")) as KeyHandoverRecord);
    this.handedOverTo = nextKid;
    return r;
  }

  // The public key (base64url x) of a kid this history has used.
  private keyX(kid: string): string {
    if (kid === this.kid) return publicKeyBase64Url(this.publicKey);
    const k = this.observerKeys.get(kid);
    if (k === undefined) throw new KeyHistoryError("store-inconsistent", `${OBSERVER_KEYS_FILENAME} does not list key ${kid}`);
    return k.line.x;
  }

  // A key-set history holds observations only.
  override append(_input: IssuerRecord): AppendResult {
    throw new KeyHistoryError("bad-option", "a key-set history is written with observe(), not append()");
  }
  override prove(_q: { iss: string; jti: string }): IssuerProofBundle {
    throw new KeyHistoryError("bad-option", "a key-set history is proved with proveKey(), not prove()");
  }

  // Writes a "keyset" record when the set differs from the last one observed
  // for the URL (or the URL is new), a "keyset-unchanged" record when it does
  // not and nothing was written for the URL on the snapshot's UTC day, and
  // nothing otherwise. The snapshot is checked again here: its keys must be
  // public and hash to its setHash.
  observe(snap: KeySetSnapshot): ObserveResult {
    if (!isObj(snap) || typeof snap.url !== "string") throw new KeyHistoryError("bad-option", "observe() takes a snapshot from snapshotKeySet()");
    checkJwksUrl(snap.url);
    if (snap.httpStatus !== 200) throw new KeyHistoryError("http-status", `the snapshot of ${snap.url} has status ${snap.httpStatus}`, snap.httpStatus);
    this.refuseAfterHandover();
    if (typeof snap.fetchedAt !== "string" || Number.isNaN(Date.parse(snap.fetchedAt)) || new Date(snap.fetchedAt).toISOString() !== snap.fetchedAt) {
      throw new KeyHistoryError("bad-option", "fetchedAt must be an ISO instant as toISOString() writes it");
    }
    const { keys, setHash } = publicKeySet(snap.keys);
    if (setHash !== snap.setHash) throw new KeyHistoryError("bad-option", `the snapshot's keys hash to ${setHash}, not its setHash ${snap.setHash}`);
    const prev = this.byUrl.get(snap.url);
    if (prev !== undefined && Date.parse(snap.fetchedAt) < Date.parse(prev.fetchedAt)) {
      throw new KeyHistoryError("out-of-order", `fetchedAt ${snap.fetchedAt} is before the last observation of ${snap.url} (${prev.fetchedAt})`);
    }
    const day = snap.fetchedAt.slice(0, 10);
    let record: KeyHistoryRecord;
    let added: string[] = [];
    let removed: string[] = [];
    if (prev === undefined || prev.setHash !== setHash) {
      const before = new Set(prev === undefined ? [] : this.keysOf(prev.setHash).map((k) => jwkThumbprint(k)));
      const now = new Set(keys.map((k) => jwkThumbprint(k)));
      added = [...now].filter((t) => !before.has(t));
      removed = [...before].filter((t) => !now.has(t));
      record = { type: "keyset", url: snap.url, fetchedAt: snap.fetchedAt, setHash, added, removed } satisfies KeysetRecord;
    } else if (prev.day !== day) {
      record = { type: "keyset-unchanged", url: snap.url, fetchedAt: snap.fetchedAt, setHash } satisfies KeysetUnchangedRecord;
    } else {
      return { written: null, setHash, added, removed, append: null };
    }
    // The keys go to disk before the chain entry that names their hash.
    if (!this.keysets.has(setHash)) {
      appendFileSync(this.keysetsPath, JSON.stringify({ setHash, keys } satisfies KeysetLine) + "\n", "utf8");
      this.keysets.set(setHash, keys);
    }
    const canonical = strictJsonParse(jcsBytes(record).toString("utf8")) as KeyHistoryRecord;
    const append = this.appendStored(canonical, urlTagOf(snap.url));
    this.byUrl.set(snap.url, { setHash, fetchedAt: snap.fetchedAt, day });
    return { written: record.type, setHash, added, removed, append };
  }

  private keysOf(setHash: string): PublicJwk[] {
    const k = this.keysets.get(setHash);
    if (k === undefined) throw new KeyHistoryError("store-inconsistent", `keysets.jsonl has no set ${setHash}`);
    return k;
  }

  // The proof that `thumbprint` was, or was not, in the set `url` served at
  // the last observation at or before `at`, with the next observation after
  // it (when there is one). It carries those two records with their salts and
  // key sets, every session's chain entries from the first of them to a head
  // covered by `require` witnesses, the link record that opens each later
  // session, and the stored receipts in that range. Other records in the
  // range appear only as chain entries.
  proveKey(q: { url: string; thumbprint: string; at: string | Date }): KeyProofBundle {
    if (!THUMBPRINT_RE.test(q.thumbprint)) throw new KeyHistoryError("bad-option", "thumbprint must be an RFC 7638 thumbprint (43 base64url characters)");
    const atMs = q.at instanceof Date ? q.at.getTime() : Date.parse(q.at);
    if (Number.isNaN(atMs)) throw new KeyHistoryError("bad-option", "at is not a time");
    const at = new Date(atMs).toISOString();
    const lines = readJsonl<StoreLine>(this.paths.records);
    const obs = lines.filter((l) => OBS_TYPES.has(l.record.type) && (l.record as KeyHistoryRecord).url === q.url);
    let bi = -1;
    for (let i = 0; i < obs.length; i++) if (Date.parse((obs[i]!.record as KeyHistoryRecord).fetchedAt) <= atMs) bi = i;
    if (bi === -1) throw new KeyHistoryError("no-observation", `no observation of ${q.url} at or before ${at}`);
    const before = obs[bi]!;
    const after = obs[bi + 1];

    const order = readJsonl<SessionLine>(this.paths.sessions)
      .filter((s) => s.event === "open")
      .map((s) => s.session_id);
    const from = order.indexOf(before.session_id);
    const to = order.indexOf(after?.session_id ?? before.session_id);
    if (from === -1 || to === -1 || to < from) throw new KeyHistoryError("store-inconsistent", "sessions.jsonl does not list the observations' sessions in order");
    // The key of each session in the range. Where it changes, the old key's
    // last session also shows its evidence for the change: the key-handover
    // record (planned), or the commitment in force (recovery). The first
    // segment starts early enough to hold it.
    const kids: string[] = [];
    for (let i = from; i <= to; i++) kids.push(this.sessionKid(order[i]!) ?? this.kid);
    const evidence = new Map<string, number>();
    let firstStart = before.count;
    const handovers: KeyProofHandover[] = [];
    for (let i = from + 1; i <= to; i++) {
      const kid = kids[i - from]!;
      if (kid === kids[i - from - 1]) continue;
      const c = handoverEvidence(lines, order[i - 1]!);
      evidence.set(order[i - 1]!, c);
      if (i - 1 === from) firstStart = Math.min(firstStart, c);
      handovers.push({ segment: i - from, kid, observer_key: { kty: "OKP", crv: "Ed25519", x: this.keyX(kid) } });
    }
    const receipts = readJsonl<ReceiptLine>(this.paths.receipts);
    const segments: ProofSegment[] = [];
    for (let i = from; i <= to; i++) {
      const sid = order[i]!;
      const sessionKid = kids[i - from]!;
      const entriesAll = readChainFileOrEmpty(this.chainPath(sid)).records;
      const start = i === from ? firstStart : 1;
      const shown = lines.filter(
        (l) =>
          l.session_id === sid &&
          ((l.session_id === before.session_id && l.count === before.count) ||
            (after !== undefined && l.session_id === after.session_id && l.count === after.count) ||
            (i !== from && l.count === 1) ||
            evidence.get(sid) === l.count),
      );
      if (i !== from && shown.every((l) => l.count !== 1 || l.record.type !== "link")) {
        throw new KeyHistoryError("store-inconsistent", `session ${sid} does not start with a link record`);
      }
      const last = Math.max(...shown.map((l) => l.count));
      const sessionReceipts = receipts.filter((r) => r.receipt["session_id"] === sid && r.receipt["kid"] === sessionKid);
      let end = entriesAll.length;
      if (i === to) {
        const firstCovering: number[] = [];
        for (const t of this.targets) {
          const counts = sessionReceipts
            .filter((r) => r.witness === t.config.name)
            .map((r) => Number(r.receipt["count"]))
            .filter((c) => c >= last && c <= entriesAll.length);
          if (counts.length > 0) firstCovering.push(Math.min(...counts));
        }
        firstCovering.sort((a, b) => a - b);
        if (firstCovering.length >= this.require) end = firstCovering[this.require - 1]!;
      }
      segments.push({
        session_id: sid,
        start_count: start,
        end_count: end,
        records: shown.sort((a, b) => a.count - b.count).map((l) => ({ count: l.count, salt: l.salt, record: l.record })),
        entries: entriesAll.slice(start - 1, end) as SignedRecord[],
        receipts: sessionReceipts.map((r) => r.receipt).filter((r) => Number(r["count"]) >= start && Number(r["count"]) <= end),
      });
    }
    const bRec = before.record as KeyHistoryRecord;
    const aRec = after?.record as KeyHistoryRecord | undefined;
    const keysets: Record<string, PublicJwk[]> = { [bRec.setHash]: this.keysOf(bRec.setHash) };
    if (aRec !== undefined) keysets[aRec.setHash] = this.keysOf(aRec.setHash);
    // A proof that spans no change of key is key-history-proof/1, exactly as
    // before; one that does is /2, with the keys that take over.
    return {
      v: handovers.length === 0 ? KEY_PROOF_VERSION : KEY_PROOF_VERSION_2,
      url: q.url,
      thumbprint: q.thumbprint,
      at,
      observer: this.issuer,
      kid: kids[0]!,
      observer_key: { kty: "OKP", crv: "Ed25519", x: this.keyX(kids[0]!) },
      made_at: this.clock().toISOString(),
      before: { session_id: before.session_id, count: before.count },
      after: after === undefined ? null : { session_id: after.session_id, count: after.count },
      keysets,
      segments,
      ...(handovers.length === 0 ? {} : { handovers }),
    };
  }
}

// The count, in the old key's last session `sid`, of its evidence for the
// key change after it: its last record when that is a key-handover, else the
// commitment in force at its head (its last key-commitment record, or the
// link record at count 1 when that restates one).
function handoverEvidence(lines: StoreLine[], sid: string): number {
  const mine = lines.filter((l) => l.session_id === sid).sort((a, b) => a.count - b.count);
  const last = mine[mine.length - 1];
  if (last?.record.type === "key-handover") return last.count;
  for (let i = mine.length - 1; i >= 0; i--) {
    const r = mine[i]!.record as { type: string; next_kid?: unknown };
    if (r.type === "key-commitment" || (r.type === "link" && mine[i]!.count === 1 && typeof r.next_kid === "string")) return mine[i]!.count;
  }
  throw new KeyHistoryError("store-inconsistent", `session ${sid} ends a key's sessions with neither a hand-over nor a commitment`);
}

export function openKeyHistory(opts: KeyHistoryOptions): KeyHistory {
  return new KeyHistory(opts);
}

export interface TakeOverOptions extends Omit<KeyHistoryOptions, "keyDir" | "requireIdentity"> {
  // The new key's directory: identity.json and private-key.pem (from
  // generateObserverKey). The private key is read from here and never copied
  // into dir; dir's identity.json becomes the new key's public identity.
  keyDir: string;
  // The key the new key commits to at once, as its own next key.
  followingKid: string;
  // Must be true when the old key did not hand over (its private key is
  // lost), and must not be set when it did.
  recovery?: boolean;
}

export interface TakeOverResult {
  kind: HandoverKind;
  from_kid: string;
  kid: string;
  // The old key's last session, which the new key's first session links to.
  from_session_id: string;
  // The new key's commitment to the following key (count 2 of its first
  // session, after the link record).
  commitment: AppendResult;
}

// The new observer key takes over the history in `dir`. Planned: the old
// key's last record is a key-handover naming this key. Recovery (recovery:
// true): the old key wrote no hand-over, and the commitment in force at its
// last head names this key. Either way the old key's evidence (the hand-over
// or the commitment) must be covered by a witness receipt in the store, so a
// proof spanning the change can verify; and the store must pass checkStore().
// Then: observer-keys.jsonl gains the new key, the new key opens a session
// whose link record names the old key's last head, commits to followingKid,
// and dir/identity.json becomes the new key's. Sends at most checkpointBudget
// checkpoints (default 0: a history kept in git is pushed first, then the
// job's witness phase sends the head, as for an observation).
export async function takeOverKeyHistory(opts: TakeOverOptions): Promise<TakeOverResult> {
  const { keyDir, followingKid, recovery, ...rest } = opts;
  const id = loadFullIdentity(join(keyDir, IDENTITY_FILENAME), join(keyDir, PRIVATE_KEY_FILENAME));
  const newPub = publicKeyFromPrivate(id.privateKey);
  const kid = rfc7638Thumbprint(newPub);
  if (id.kid !== kid) throw new KeyHistoryError("bad-option", `${keyDir}: the identity's kid is not the thumbprint of its private key`);
  checkKid(followingKid, "followingKid");
  if (followingKid === kid) throw new KeyHistoryError("bad-option", "followingKid must be another key than the one taking over");

  const dir = opts.dir;
  const sessions = readJsonl<SessionLine>(join(dir, "sessions.jsonl"))
    .filter((s) => s.event === "open")
    .map((s) => s.session_id);
  const chainKid = (sid: string) => readChainFileOrEmpty(join(dir, "chains", `${sid}.jsonl`)).records[0]?.kid ?? null;
  let last: string | undefined;
  for (let i = sessions.length - 1; i >= 0 && last === undefined; i--) if (chainKid(sessions[i]!) !== null) last = sessions[i]!;
  if (last === undefined) throw new KeyHistoryError("bad-option", `${dir} holds no history to take over`);
  const fromKid = chainKid(last)!;
  if (fromKid === kid) throw new KeyHistoryError("bad-option", `key ${kid} already signs the history's newest session`);

  const lines = readJsonl<StoreLine>(join(dir, "records.jsonl"));
  const evCount = handoverEvidence(lines, last);
  const ev = lines.find((l) => l.session_id === last && l.count === evCount)!.record as { type: string; next_kid?: unknown };
  const kind: HandoverKind = ev.type === "key-handover" ? "planned" : "recovery";
  if (ev.next_kid !== kid) {
    throw new KeyHistoryError(
      "bad-option",
      kind === "planned"
        ? `key ${fromKid} handed over to key ${String(ev.next_kid)}, not ${kid}`
        : `the commitment in force for key ${fromKid} names key ${String(ev.next_kid)}, not ${kid}: only the committed key can take over`,
    );
  }
  if (kind === "recovery" && recovery !== true) {
    throw new KeyHistoryError("bad-option", `key ${fromKid} did not hand over: a take-over without it is a recovery, and needs recovery: true, or --recovery (only when its private key is lost)`);
  }
  if (kind === "planned" && recovery === true) {
    throw new KeyHistoryError("bad-option", `key ${fromKid} handed over to this key: this is a planned take-over, not a recovery`);
  }
  const covered = readJsonl<ReceiptLine>(join(dir, "receipts.jsonl")).some(
    (r) => r.receipt["kid"] === fromKid && r.receipt["session_id"] === last && Number(r.receipt["count"]) >= evCount,
  );
  if (!covered) {
    throw new KeyHistoryError(
      "bad-option",
      `no witness receipt in the store covers key ${fromKid}'s ${kind === "planned" ? "hand-over" : "commitment"} (session ${last} count ${evCount}); ` +
        (kind === "planned" ? "run the witness phase with the old key first" : "a commitment never witnessed cannot authorize a recovery"),
    );
  }

  // The old key's public key: already listed, or the identity in dir.
  const keysPath = join(dir, OBSERVER_KEYS_FILENAME);
  const listed = readJsonl<ObserverKeyLine>(keysPath);
  let fromX = listed.find((l) => l.kid === fromKid)?.x;
  if (fromX === undefined) {
    const old = loadIdentity(join(dir, IDENTITY_FILENAME));
    if (old.kid !== fromKid || rfc7638Thumbprint(old.publicKey) !== fromKid) {
      throw new KeyHistoryError("bad-option", `${join(dir, IDENTITY_FILENAME)} is not key ${fromKid}'s identity, and ${OBSERVER_KEYS_FILENAME} does not list it`);
    }
    fromX = publicKeyBase64Url(old.publicKey);
  }

  pendingTakeover = { oldKid: fromKid, oldX: fromX };
  let h: KeyHistory;
  try {
    h = new KeyHistory({ ...rest, keyDir, checkpointBudget: rest.checkpointBudget ?? 0 });
  } finally {
    pendingTakeover = null;
  }
  try {
    const store = h.checkStore();
    if (!store.ok) throw new KeyHistoryError("store-inconsistent", `refusing to take over ${dir}: ${store.problems.slice(0, 5).join("; ")}`);
    if (listed.length === 0) appendFileSync(keysPath, JSON.stringify({ kid: fromKid, x: fromX, took_over: null } satisfies ObserverKeyLine) + "\n", "utf8");
    if (!listed.some((l) => l.kid === kid)) {
      const line: ObserverKeyLine = { kid, x: publicKeyBase64Url(newPub), took_over: { kind, from_kid: fromKid, from_session_id: last } };
      appendFileSync(keysPath, JSON.stringify(line) + "\n", "utf8");
    }
    // The first append under the new key opens a new session (adapter.ts:
    // a session signed by another key is never appended to), whose link
    // record names the old key's last head.
    const commitment = h.commitNextKey(followingKid);
    writeFileSync(join(dir, IDENTITY_FILENAME), JSON.stringify(buildIdentityFile(newPub), null, 2) + "\n", "utf8");
    return { kind, from_kid: fromKid, kid, from_session_id: last, commitment };
  } finally {
    await h.close();
  }
}
