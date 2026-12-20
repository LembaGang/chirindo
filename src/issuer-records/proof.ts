// The proof bundle for one KYAPay token and its verifier.
//
// A bundle carries the token's records (and the records its issuance relied
// on) with their salts, and for each of them a window of the signed chain: the
// entries from that record to the first head after it covered by witnesses,
// with the witness receipts the issuer stored for that range. Windows in the
// same session that overlap or touch are merged into one. Other records in a
// window appear only as chain entries: a salted commitment, the record type, a
// salted per-token tag, and the entry's time. Their contents and salts are
// never in a bundle.
//
// Two versions are read:
//   kyapay-issuer-proof/2 (what prove() writes now): one segment per window,
//     so a session can carry several segments, in count order and apart.
//   kyapay-issuer-proof/1 (build 2): one segment per session, from the
//     session's first record of the token to a head covered after its last.
//     Verified exactly as before, with the same lines.
//
// The trade-off of windows (version 2), stated plainly: between two windows
// the reviewer cannot see the chain. The "records" check, that no entry of this
// token is left out of the proof, holds within each window only. An issuer
// could leave a whole record of the token out of a version 2 proof if no window
// covers it, and the reviewer could not tell from the proof. What would close
// this (future work, not built): a Merkle inclusion proof against each covered
// head, or a commitment to a per-token index of the token's entries signed at
// each head. Version 1 has the same gap between sessions (days), not inside
// one.
//
// verifyIssuerProof never throws and names every check. Its verdict is OK only
// when every check ran and passed, FAIL when any check failed, and
// NOT-VERIFIED otherwise (a check that could not run, or was skipped).
//
// What it cannot see (WITNESS_SPEC v0.5, section 6, "A wrong witness"):
// "nothing here lets a verifier detect Headless Oracle omitting receipts from
// a query, signing a false received_at, losing stored rows, or the theft of
// its signing key; receipts are not kept in a public append-only log with
// consistency proofs." Requiring more than one witness narrows that; it does
// not remove it.

import { createPublicKey, type KeyObject } from "node:crypto";
import {
  RECORD_VERSION_V1,
  base64UrlDecode,
  base64UrlNoPad,
  contentOf,
  entryHashOfCanonical,
  genesisPrevHash,
  jcsBytes,
  requestCommitment,
  rfc7638Thumbprint,
  verifyEd25519,
  type SignedRecord,
} from "../vendor/recorder/index.js";
import {
  DEFAULT_WITNESS_KEY_ID,
  checkReceiptsWindow,
  collectReceiptsFromWitness,
  witnessPubFromRaw,
  type WitnessPub,
  type WitnessReceipt,
} from "../witness.js";
import { TOOL_NAME_PREFIX, commitmentOf, tokenTagOf, type StoredRecord } from "./records.js";

// The version prove() writes: one segment per window.
export const PROOF_VERSION = "kyapay-issuer-proof/2" as const;
// Build 2's version, still read: one segment per session.
export const PROOF_VERSION_V1 = "kyapay-issuer-proof/1" as const;
export const RESULT_VERSION = "issuer-proof-check-result/1" as const;

// One stretch of one session's chain. In version 2 it is one window: from a
// record of the token to the first head after it covered by the required
// witnesses (or the session's head when none covers it yet), merged with any
// window it overlaps or touches. In version 1 it is the session's whole span.
export interface ProofSegment {
  session_id: string;
  start_count: number;
  end_count: number;
  records: { count: number; salt: string; record: StoredRecord }[];
  entries: SignedRecord[]; // counts start_count .. end_count
  receipts: WitnessReceipt[];
}

export interface IssuerProofBundle {
  v: typeof PROOF_VERSION | typeof PROOF_VERSION_V1;
  iss: string;
  jti: string;
  kid: string;
  issuer_key: { kty: "OKP"; crv: "Ed25519"; x: string };
  token_salt: string;
  made_at: string;
  segments: ProofSegment[];
}

export interface ProofWitnessKey {
  name: string; // the receipts' `witness` member
  publicKeyHex: string; // 64 hex chars: the pinned witness key
  keyId?: string; // default key_2026_v1
  baseUrl?: string; // where to read receipts (online completeness)
}

export interface VerifyIssuerProofOptions {
  witnessKeys: ProofWitnessKey[];
  require?: number; // default 1
  online?: boolean; // default true
  issuerKeyThumbprint?: string;
}

export type CheckId =
  | "bundle"
  | "records"
  | "chain"
  | "issuer-key"
  | "coverage"
  | "receipt-consistency"
  | "receipt-completeness"
  | "unwitnessed";

// info: a fact reported for the reader; it never changes the verdict.
export type CheckState = "pass" | "fail" | "not-verified" | "skipped" | "info";

export interface ProofCheck {
  id: CheckId;
  state: CheckState;
  detail: string;
}

export type Verdict = "OK" | "FAIL" | "NOT-VERIFIED";

export interface IssuerProofResult {
  v: typeof RESULT_VERSION;
  verdict: Verdict;
  iss: string | null;
  jti: string | null;
  issuer_thumbprint: string | null;
  checks: ProofCheck[];
}

const COMMIT_RE = /^sha256:[0-9a-f]{64}$/;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function entryHash(e: SignedRecord): string {
  return entryHashOfCanonical(jcsBytes(contentOf(e)));
}

// Shape of the bundle; returns a reason, or null when it is well formed.
function shapeProblem(b: unknown): string | null {
  if (!isObj(b)) return "the bundle is not a JSON object";
  if (b["v"] !== PROOF_VERSION && b["v"] !== PROOF_VERSION_V1) return `v is not ${PROOF_VERSION} or ${PROOF_VERSION_V1}`;
  const windowed = b["v"] === PROOF_VERSION;
  for (const k of ["iss", "jti", "kid", "token_salt", "made_at"]) {
    if (typeof b[k] !== "string" || (b[k] as string).length === 0) return `${k} is not a non-empty string`;
  }
  const key = b["issuer_key"];
  if (!isObj(key) || key["kty"] !== "OKP" || key["crv"] !== "Ed25519" || typeof key["x"] !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(key["x"])) {
    return "issuer_key is not an Ed25519 JWK";
  }
  const segs = b["segments"];
  if (!Array.isArray(segs) || segs.length === 0) return "segments is not a non-empty list";
  // session -> end_count of its last segment so far
  const seen = new Map<string, number>();
  for (const [i, s] of segs.entries()) {
    if (!isObj(s)) return `segment ${i} is not an object`;
    if (typeof s["session_id"] !== "string") return `segment ${i}: session_id is not a string`;
    const st = s["start_count"];
    const en = s["end_count"];
    if (typeof st !== "number" || !Number.isSafeInteger(st) || st < 1 || typeof en !== "number" || !Number.isSafeInteger(en) || en < st) {
      return `segment ${i}: start_count and end_count are not counts with start <= end`;
    }
    const prevEnd = seen.get(s["session_id"]);
    if (prevEnd !== undefined) {
      if (!windowed) return `two segments for session ${s["session_id"]}`;
      // Version 2: a session's windows come in count order and never overlap
      // (prove() merges windows that overlap or touch).
      if (st <= prevEnd) return `segment ${i}: a window of session ${s["session_id"]} that does not start after the one before it`;
    }
    seen.set(s["session_id"], en);
    if (!Array.isArray(s["records"]) || !Array.isArray(s["entries"]) || !Array.isArray(s["receipts"])) {
      return `segment ${i}: records, entries and receipts must be lists`;
    }
    if (windowed && s["records"].length === 0) return `segment ${i}: a window with no record`;
    for (const r of s["records"] as unknown[]) {
      if (!isObj(r) || typeof r["count"] !== "number" || typeof r["salt"] !== "string" || !isObj(r["record"])) {
        return `segment ${i}: a record is not {count, salt, record}`;
      }
    }
    for (const e of s["entries"] as unknown[]) {
      if (!isObj(e) || !isObj(e["event"]) || typeof e["sig"] !== "string") return `segment ${i}: an entry is not a signed record`;
    }
  }
  return null;
}

export async function verifyIssuerProof(bundleIn: unknown, opts: VerifyIssuerProofOptions): Promise<IssuerProofResult> {
  const checks: ProofCheck[] = [];
  const add = (id: CheckId, state: CheckState, detail: string) => checks.push({ id, state, detail });
  const require = opts.require ?? 1;
  const online = opts.online ?? true;
  const done = (iss: string | null, jti: string | null, tp: string | null): IssuerProofResult => {
    const counted = checks.filter((c) => c.state !== "info");
    const verdict: Verdict = counted.some((c) => c.state === "fail")
      ? "FAIL"
      : counted.every((c) => c.state === "pass")
        ? "OK"
        : "NOT-VERIFIED";
    return { v: RESULT_VERSION, verdict, iss, jti, issuer_thumbprint: tp, checks };
  };

  const problem = shapeProblem(bundleIn);
  if (problem !== null) {
    add("bundle", "fail", problem);
    for (const id of ["records", "chain", "issuer-key", "coverage", "receipt-consistency", "receipt-completeness"] as const) {
      add(id, "skipped", "the bundle is malformed");
    }
    return done(null, null, null);
  }
  const b = bundleIn as IssuerProofBundle;
  const windowed = b.v === PROOF_VERSION;
  // How a segment is named in a line. Version 1 keeps build 2's wording (one
  // segment per session); version 2 adds the window's counts.
  const seg = (s: ProofSegment) => (windowed ? `session ${s.session_id} counts ${s.start_count}..${s.end_count}` : `session ${s.session_id}`);
  add(
    "bundle",
    "pass",
    windowed
      ? `${b.segments.length} window(s) in ${new Set(b.segments.map((s) => s.session_id)).size} session(s) for iss ${b.iss} jti ${b.jti}`
      : `${b.segments.length} segment(s) for iss ${b.iss} jti ${b.jti}`,
  );

  // The issuer key as the bundle states it, and its thumbprint.
  let issuerPub: KeyObject;
  const raw = base64UrlDecode(b.issuer_key.x);
  try {
    if (raw.length !== 32 || base64UrlNoPad(raw) !== b.issuer_key.x) throw new Error("not 32 bytes");
    issuerPub = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
  } catch {
    add("records", "skipped", "no usable issuer key");
    add("chain", "fail", "issuer_key.x is not a canonical 32-byte Ed25519 key");
    return done(b.iss, b.jti, null);
  }
  const tp = rfc7638Thumbprint(issuerPub);

  // ---- records -----------------------------------------------------------
  const tag = tokenTagOf(b.iss, b.jti, b.token_salt);
  const recProblems: string[] = [];
  let recCount = 0;
  const allCommitments = new Set<string>();
  const relied = new Set<string>();
  let issuances = 0;
  for (const s of b.segments) {
    const byCount = new Map<number, SignedRecord>();
    s.entries.forEach((e, i) => byCount.set(s.start_count + i, e));
    const counts = new Set<number>();
    for (const r of s.records) {
      recCount++;
      if (counts.has(r.count)) recProblems.push(`session ${s.session_id}: two records at count ${r.count}`);
      counts.add(r.count);
      const e = byCount.get(r.count);
      const c = commitmentOf(r.salt, r.record);
      allCommitments.add(c);
      const ev = e?.event as { tool_name?: string; args_hash?: string; result_hash?: string } | undefined;
      if (ev === undefined) {
        recProblems.push(`session ${s.session_id}: record at count ${r.count} is outside the segment's entries`);
        continue;
      }
      if (ev.args_hash !== c) {
        recProblems.push(`session ${s.session_id} count ${r.count}: the record does not recompute to the chain's commitment`);
        continue;
      }
      if (ev.tool_name !== TOOL_NAME_PREFIX + r.record.type) {
        recProblems.push(`session ${s.session_id} count ${r.count}: record type ${r.record.type} but the entry says ${ev.tool_name}`);
      }
      const rec = r.record as { iss?: unknown; jti?: unknown; relied_on?: unknown };
      if (rec.iss !== undefined && rec.iss !== b.iss) recProblems.push(`count ${r.count}: record iss differs from the bundle's`);
      if (rec.jti !== undefined) {
        if (rec.jti !== b.jti) recProblems.push(`session ${s.session_id} count ${r.count}: a record of another token (jti ${String(rec.jti)})`);
        else if (ev.result_hash !== tag) recProblems.push(`session ${s.session_id} count ${r.count}: the entry's token tag is not this token's`);
      }
      if (r.record.type === "issuance") {
        issuances++;
        if (Array.isArray(rec.relied_on)) for (const x of rec.relied_on) relied.add(String(x));
      }
    }
    // Every entry carrying this token's tag must have its record in the bundle:
    // a record left out of the proof is caught here.
    s.entries.forEach((e, i) => {
      const count = s.start_count + i;
      if ((e.event as { result_hash?: string }).result_hash === tag && !counts.has(count)) {
        recProblems.push(`session ${s.session_id} count ${count}: an entry of this token whose record the bundle leaves out`);
      }
    });
  }
  if (issuances !== 1) recProblems.push(`the bundle holds ${issuances} issuance records for this token, not 1`);
  for (const c of relied) if (!allCommitments.has(c)) recProblems.push(`the issuance relied on ${c}, which the bundle does not carry`);
  for (const s of b.segments) {
    for (const r of s.records) {
      const rec = r.record as { jti?: unknown };
      if (rec.jti === undefined && !relied.has(commitmentOf(r.salt, r.record))) {
        recProblems.push(`session ${s.session_id} count ${r.count}: a ${r.record.type} record the issuance did not rely on`);
      }
    }
  }
  add(
    "records",
    recProblems.length === 0 ? "pass" : "fail",
    recProblems.length === 0
      ? `${recCount} record(s) recompute to their commitments; no entry of this token is left out` +
          // Version 2 can see the chain only inside its windows (see the top of
          // this file): the claim is no wider than that.
          (windowed ? " within the windows shown" : "")
      : recProblems.join("; "),
  );

  // ---- chain -------------------------------------------------------------
  const { problems: chainProblems, windows } = checkChainSegments(b.segments, issuerPub, tp, b.iss);
  if (b.kid !== tp) chainProblems.unshift(`kid ${b.kid} is not the thumbprint ${tp} of issuer_key`);
  add(
    "chain",
    chainProblems.length === 0 ? "pass" : "fail",
    chainProblems.length === 0
      ? `${b.segments.map((s) => `session ${s.session_id} counts ${s.start_count}..${s.end_count}`).join("; ")}: linked and signed under key ${tp}`
      : chainProblems.join("; "),
  );

  // ---- issuer-key --------------------------------------------------------
  if (opts.issuerKeyThumbprint === undefined) {
    add("issuer-key", "not-verified", `issuer key ${tp} is not pinned (pass --expect-thumbprint with the issuer's published thumbprint)`);
  } else if (opts.issuerKeyThumbprint === tp) {
    add("issuer-key", "pass", `issuer key ${tp} is the pinned key`);
  } else {
    add("issuer-key", "fail", `issuer key ${tp} is not the pinned key ${opts.issuerKeyThumbprint}`);
  }

  // ---- witness keys, coverage, receipts ----------------------------------
  const wk = parseProofWitnessKeys(opts.witnessKeys);
  if (!wk.ok) {
    add("coverage", "not-verified", wk.detail);
    add("receipt-consistency", "skipped", "a witness key is unusable");
    add("receipt-completeness", "skipped", "a witness key is unusable");
    return done(b.iss, b.jti, tp);
  }
  const w = await checkWitnessing(b.segments, windows, wk.keys, tp, require, online, windowed);
  checks.push(...w.checks);
  const unwitnessed = w.unwitnessed;

  add("unwitnessed", "info", unwitnessed.length === 0 ? "no record of this token comes after the last covered head" : unwitnessed.join("; "));
  return done(b.iss, b.jti, tp);
}

// The lines `chirindo issuer-proof-check` prints.
export function formatIssuerProofResult(r: IssuerProofResult): string[] {
  const label: Record<CheckState, string> = { pass: "PASS", fail: "FAIL", "not-verified": "NOT-VERIFIED", skipped: "SKIPPED", info: "INFO" };
  return [...r.checks.map((c) => `${label[c.state].padEnd(12)} ${c.id}: ${c.detail}`), `VERDICT ${r.verdict}`];
}

// ---------------------------------------------------------------------------
// Shared with key-proof.ts. Moved out of verifyIssuerProof unchanged, so both
// verifiers check a chain window and its witness receipts the same way.
// ---------------------------------------------------------------------------

// Each segment's entries: version, seq, session, signing key, iss, gate,
// issuer-record shape, request commitment, signature and prev_hash link (from
// genesis when the segment starts at count 1). Returns the problems and, per
// session, the entry hashes of the window.
export function checkChainSegments(
  segments: ProofSegment[],
  issuerPub: KeyObject,
  tp: string,
  iss: string,
): { problems: string[]; windows: Map<ProofSegment, string[]> } {
  const chainProblems: string[] = [];
  const windows = new Map<ProofSegment, string[]>(); // segment -> entry hashes
  for (const s of segments) {
    const hashes: string[] = [];
    if (s.entries.length !== s.end_count - s.start_count + 1) {
      chainProblems.push(`session ${s.session_id}: ${s.entries.length} entries for counts ${s.start_count}..${s.end_count}`);
    }
    let prev: string | undefined = s.start_count === 1 ? genesisPrevHash(s.session_id) : undefined;
    for (const [i, e] of s.entries.entries()) {
      const count = s.start_count + i;
      const where = `session ${s.session_id} count ${count}`;
      const ev = e.event as unknown as Record<string, unknown>;
      let ok = true;
      const bad = (why: string) => {
        chainProblems.push(`${where}: ${why}`);
        ok = false;
      };
      if (e.v !== RECORD_VERSION_V1) bad(`v is not ${RECORD_VERSION_V1}`);
      if (e.seq !== count - 1) bad(`seq ${e.seq}, expected ${count - 1}`);
      if (e.session_id !== s.session_id) bad("another session's entry");
      if (e.kid !== tp || e.key_thumbprint !== tp) bad("signed under another key");
      if (e.iss !== iss) bad(`iss ${String(e.iss)} is not ${iss}`);
      if (e.gate !== null) bad("gate is not null");
      if (ev["type"] !== "tool_call" || typeof ev["tool_name"] !== "string" || !String(ev["tool_name"]).startsWith(TOOL_NAME_PREFIX)) {
        bad("not an issuer-record entry");
      }
      if (typeof ev["args_hash"] !== "string" || !COMMIT_RE.test(String(ev["args_hash"]))) bad("no commitment");
      try {
        if (e.request_commitment !== requestCommitment(e.event)) bad("request_commitment mismatch");
        if (!verifyEd25519(issuerPub, jcsBytes(contentOf(e)), e.sig)) bad("signature does not verify under issuer_key");
      } catch {
        bad("entry cannot be canonicalized");
      }
      if (prev !== undefined && e.prev_hash !== prev) bad("prev_hash does not link to the entry before it");
      const h = (() => {
        try {
          return entryHash(e);
        } catch {
          return "unhashable";
        }
      })();
      hashes.push(h);
      prev = h;
      if (!ok) break;
    }
    windows.set(s, hashes);
  }
  return { problems: chainProblems, windows };
}

export interface ParsedWitnessKey {
  name: string;
  pub: WitnessPub;
  baseUrl?: string;
}

export function parseProofWitnessKeys(keys: ProofWitnessKey[]): { ok: true; keys: ParsedWitnessKey[] } | { ok: false; detail: string } {
  const wks: ParsedWitnessKey[] = [];
  for (const k of keys) {
    try {
      const raw = Buffer.from(k.publicKeyHex, "hex");
      if (!/^[0-9a-fA-F]{64}$/.test(k.publicKeyHex)) throw new Error("bad hex");
      wks.push({
        name: k.name,
        pub: { pubObj: witnessPubFromRaw(raw), hex: k.publicKeyHex.toLowerCase(), id: k.keyId ?? DEFAULT_WITNESS_KEY_ID },
        ...(k.baseUrl !== undefined ? { baseUrl: k.baseUrl } : {}),
      });
    } catch {
      return { ok: false, detail: `witness key for ${k.name} is not 64 hex characters` };
    }
  }
  return { ok: true, keys: wks };
}

// The coverage, receipt-consistency and receipt-completeness checks, in that
// order, and the unwitnessed notes (records after the last covered head).
export async function checkWitnessing(
  segments: ProofSegment[],
  windows: Map<ProofSegment, string[]>,
  wks: ParsedWitnessKey[],
  // The key every segment is signed under, or (a key-history proof spanning a
  // change of observer key) the key of each segment.
  tpOf: string | ((s: ProofSegment) => string),
  require: number,
  online: boolean,
  // Version 2 proofs (several windows per session) name each window by its
  // counts; otherwise a segment is named by its session alone.
  windowed = false,
): Promise<{ checks: ProofCheck[]; unwitnessed: string[] }> {
  const seg = (s: ProofSegment) => (windowed ? `session ${s.session_id} counts ${s.start_count}..${s.end_count}` : `session ${s.session_id}`);
  const keyOf = (s: ProofSegment) => (typeof tpOf === "string" ? tpOf : tpOf(s));
  const checks: ProofCheck[] = [];
  const add = (id: CheckId, state: CheckState, detail: string) => checks.push({ id, state, detail });
  const consProblems: string[] = [];
  const consNotes: string[] = [];
  let consUnverifiable = false;
  const covProblems: string[] = [];
  const covNotes: string[] = [];
  const unwitnessed: string[] = [];
  for (const s of segments) {
    const hashes = windows.get(s) ?? [];
    const lastRecord = Math.max(...s.records.map((r) => r.count));
    const unknown = s.receipts.filter((r) => !wks.some((w) => w.name === r["witness"]));
    if (unknown.length > 0) consNotes.push(`${seg(s)}: ${unknown.length} receipt(s) from witnesses with no pinned key, not counted`);
    const covering = new Set<string>();
    let lastCovered = 0;
    for (const w of wks) {
      const mine = s.receipts.filter((r) => r["witness"] === w.name);
      if (mine.length === 0) continue;
      const c = checkReceiptsWindow(mine, { kid: keyOf(s), sessionId: s.session_id, startCount: s.start_count, entryHashes: hashes }, w.pub, w.name);
      if (c.kind === "tampered") {
        consProblems.push(`${seg(s)}, ${w.name}: ${c.line}`);
        continue;
      }
      if (c.kind === "unverifiable") {
        consNotes.push(`${seg(s)}, ${w.name}: ${c.line}`);
        consUnverifiable = true;
        continue;
      }
      if (c.below + c.beyond > 0) consNotes.push(`${seg(s)}, ${w.name}: ${c.below + c.beyond} receipt(s) outside the window, out of scope`);
      const top = c.matched.filter((n) => n >= lastRecord);
      if (top.length > 0) {
        covering.add(w.name);
        lastCovered = Math.max(lastCovered, Math.min(...top));
      }
    }
    if (covering.size >= require) {
      covNotes.push(`${seg(s)}: head at count ${s.end_count} covered by ${[...covering].join(", ")}`);
    } else {
      covProblems.push(
        `${seg(s)}: ${covering.size} of the ${require} required witness(es) signed a head at or after the last record (count ${lastRecord})`,
      );
    }
    const coveredTo = covering.size > 0 ? lastCovered : 0;
    const after = s.records.filter((r) => r.count > coveredTo).map((r) => r.count);
    if (after.length > 0) {
      unwitnessed.push(
        covering.size === 0
          ? `${seg(s)}: no head in this segment is signed by a pinned witness, so record(s) at count ${after.join(", ")} are unwitnessed in this check`
          : `${seg(s)}: record(s) at count ${after.join(", ")} come after the last covered head`,
      );
    }
  }
  if (wks.length === 0) {
    add("coverage", "not-verified", "no witness key given, so no receipt can be checked");
  } else if (covProblems.length > 0) {
    add("coverage", "not-verified", covProblems.join("; "));
  } else {
    add("coverage", "pass", covNotes.join("; "));
  }
  if (consProblems.length > 0) add("receipt-consistency", "fail", consProblems.join("; "));
  else if (wks.length === 0) add("receipt-consistency", "not-verified", "no witness key given");
  else if (consUnverifiable) {
    add("receipt-consistency", "not-verified", consNotes.join("; "));
  } else {
    add("receipt-consistency", "pass", ["every receipt in the bundle matches the chain at its count", ...consNotes].join("; "));
  }

  if (!online) {
    add(
      "receipt-completeness",
      "skipped",
      "offline: only the receipts the bundle carries were checked; whether the witness holds a receipt that contradicts this chain needs the witness online",
    );
  } else if (wks.length === 0) {
    add("receipt-completeness", "not-verified", "no witness key given");
  } else {
    const forks: string[] = [];
    const notes: string[] = [];
    let unread = false;
    for (const w of wks) {
      if (w.baseUrl === undefined) {
        notes.push(`${w.name}: no URL to read receipts from`);
        unread = true;
        continue;
      }
      // One read per session, however many windows it has.
      const read = new Map<string, Awaited<ReturnType<typeof collectReceiptsFromWitness>>>();
      for (const s of segments) {
        let got = read.get(s.session_id);
        if (got === undefined) {
          got = await collectReceiptsFromWitness(w.baseUrl, keyOf(s), s.session_id);
          read.set(s.session_id, got);
        }
        if (!got.ok) {
          notes.push(`${w.name}: ${got.reason}`);
          unread = true;
          continue;
        }
        const hashes = windows.get(s) ?? [];
        const c = checkReceiptsWindow(got.receipts, { kid: keyOf(s), sessionId: s.session_id, startCount: s.start_count, entryHashes: hashes }, w.pub, w.name);
        if (c.kind === "tampered") {
          forks.push(
            c.reason === "mismatch"
              ? `fork at count ${c.count} in session ${s.session_id}: ${w.name} holds a receipt for head ${c.witnessHash}, the proof's chain has ${hashes[c.count - s.start_count]}`
              : `fork at count ${c.count} in session ${s.session_id}: ${w.name}: ${c.line}`,
          );
          continue;
        }
        if (c.kind === "unverifiable") {
          notes.push(`${w.name}: ${c.line}`);
          unread = true;
          continue;
        }
        // A receipt the bundle carries must be among those the witness returns.
        const held = new Set(got.receipts.map((r) => `${(r as WitnessReceipt)["count"]}:${(r as WitnessReceipt)["last_entry_hash"]}`));
        const missing = s.receipts.filter((r) => r["witness"] === w.name && !held.has(`${r["count"]}:${r["last_entry_hash"]}`));
        if (missing.length > 0) {
          notes.push(`${w.name} did not return ${missing.length} receipt(s) the bundle carries for ${seg(s)}`);
          unread = true;
        }
        notes.push(
          `${w.name}, ${seg(s)}: ${got.receipts.length} receipt(s) read, ${c.matched.length} count(s) in the window match` +
            (c.below + c.beyond > 0 ? `, ${c.below} below and ${c.beyond} beyond the window (out of scope)` : ""),
        );
      }
    }
    if (forks.length > 0) add("receipt-completeness", "fail", forks.join("; "));
    else if (unread) add("receipt-completeness", "not-verified", notes.join("; "));
    else add("receipt-completeness", "pass", notes.join("; "));
  }
  return { checks, unwitnessed };
}
