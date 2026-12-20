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

import { createHash } from "node:crypto";
import { appendFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import {
  IDENTITY_FILENAME,
  base64UrlNoPad,
  jcsBytes,
  publicKeyBase64Url,
  readChainFileOrEmpty,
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
import { KEY_PROOF_VERSION, type KeyProofBundle } from "./key-proof.js";
import type { ProofSegment } from "./proof.js";
import type { IssuerProofBundle } from "./proof.js";
import type { IssuerRecord, KeyHistoryRecord, KeysetRecord, KeysetUnchangedRecord } from "./records.js";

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

function checkJwksUrl(url: string): void {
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

// ---------------------------------------------------------------------------
// The history
// ---------------------------------------------------------------------------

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
    const receipts = readJsonl<ReceiptLine>(this.paths.receipts);
    const segments: ProofSegment[] = [];
    for (let i = from; i <= to; i++) {
      const sid = order[i]!;
      const entriesAll = readChainFileOrEmpty(this.chainPath(sid)).records;
      const start = i === from ? before.count : 1;
      const shown = lines.filter(
        (l) =>
          l.session_id === sid &&
          ((l.session_id === before.session_id && l.count === before.count) ||
            (after !== undefined && l.session_id === after.session_id && l.count === after.count) ||
            (i !== from && l.count === 1)),
      );
      if (i !== from && shown.every((l) => l.count !== 1 || l.record.type !== "link")) {
        throw new KeyHistoryError("store-inconsistent", `session ${sid} does not start with a link record`);
      }
      const last = Math.max(...shown.map((l) => l.count));
      const sessionReceipts = receipts.filter((r) => r.receipt["session_id"] === sid && r.receipt["kid"] === this.kid);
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
    return {
      v: KEY_PROOF_VERSION,
      url: q.url,
      thumbprint: q.thumbprint,
      at,
      observer: this.issuer,
      kid: this.kid,
      observer_key: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(this.publicKey) },
      made_at: this.clock().toISOString(),
      before: { session_id: before.session_id, count: before.count },
      after: after === undefined ? null : { session_id: after.session_id, count: after.count },
      keysets,
      segments,
    };
  }
}

export function openKeyHistory(opts: KeyHistoryOptions): KeyHistory {
  return new KeyHistory(opts);
}
