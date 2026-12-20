// The proof that a key was, or was not, in the key set a JWKS URL served at a
// given time, and its verifier. The proof is made by KeyHistory.proveKey()
// (key-history.ts); the chain and witness checks are verifyIssuerProof's own
// (proof.ts: checkChainSegments, checkWitnessing).
//
// What a passing proof shows: a chain signed by the observer key holds an
// observation of the URL (its key set recomputes to the committed hash) at or
// before `at`, and the next observation after `at` when there is one, with no
// observation of that URL between them left out; and witnesses signed a head
// covering them. What it does not show, stated in every result: that the
// issuer controlled the key (it shows what the URL served when observed), and
// anything about the set between two observations. The observer's fetchedAt is
// its own clock; a witness's received_at only bounds it from above.
//
// A proof that spans a change of observer key (key-history-proof/2) also
// carries the keys that took over, and the "handover" check (only in such a
// proof) says which kind each change was and why it is accepted:
//   planned: the old key's last record, signed by it, is a key-handover
//     naming the new key, and the new key's first session links to it;
//   recovery: the old key wrote no hand-over; the commitment in force at its
//     last head (its last key-commitment record, or the next_kid its session's
//     link record restates) names the new key, and a pinned witness received a
//     head covering that commitment before any head of the new key's session.
// A take-over by a key no commitment names, a hand-over record the old key
// did not sign, and a commitment no pinned witness received before the
// take-over are each FAIL: in each case the proof shows no authority for the
// new key, which is not a check that could not run. Only with no usable
// witness key does a recovery read NOT-VERIFIED (nothing can be checked).
// --expect-thumbprint pins the key the proof starts under; trust reaches the
// later keys only through the handover check.
//
// The record types are chirindo's addition, not part of any draft.

import { createPublicKey, type KeyObject } from "node:crypto";
import { base64UrlDecode, base64UrlNoPad, contentOf, entryHashOfCanonical, jcsBytes, rfc7638Thumbprint } from "../vendor/recorder/index.js";
import {
  checkChainSegments,
  checkWitnessing,
  parseProofWitnessKeys,
  type CheckState,
  type ProofSegment,
  type ProofWitnessKey,
  type Verdict,
} from "./proof.js";
import { TOOL_NAME_PREFIX, commitmentOf, type KeyChangeRecord, type KeyHistoryRecord, type LinkRecord } from "./records.js";
import { checkReceiptsWindow } from "../witness.js";
// key-history.ts imports KEY_PROOF_VERSION from here and this module imports
// its functions: the cycle is safe because neither uses the other at load.
import { KeyHistoryError, jwkThumbprint, publicKeySet, urlTagOf, type PublicJwk } from "./key-history.js";

export const KEY_PROOF_VERSION = "key-history-proof/1" as const;
// A proof that spans a change of observer key: /1 plus `handovers`.
export const KEY_PROOF_VERSION_2 = "key-history-proof/2" as const;
export const KEY_RESULT_VERSION = "key-history-check-result/1" as const;

export const KEY_PROOF_SCOPE =
  "This proves what the URL served when it was observed, not that the issuer controlled the key, and nothing about the set between two observations.";

// From segment index `segment` on (until the next hand-over), the segments are
// signed by this key.
export interface KeyProofHandover {
  segment: number;
  kid: string;
  observer_key: { kty: "OKP"; crv: "Ed25519"; x: string };
}

export interface KeyProofBundle {
  v: typeof KEY_PROOF_VERSION | typeof KEY_PROOF_VERSION_2;
  url: string;
  thumbprint: string;
  at: string;
  observer: string; // the iss of every chain entry
  kid: string;
  observer_key: { kty: "OKP"; crv: "Ed25519"; x: string };
  made_at: string;
  before: { session_id: string; count: number };
  after: { session_id: string; count: number } | null;
  keysets: Record<string, PublicJwk[]>;
  segments: ProofSegment[];
  handovers?: KeyProofHandover[]; // key-history-proof/2 only
}

export interface VerifyKeyProofOptions {
  witnessKeys: ProofWitnessKey[];
  require?: number; // default 1
  online?: boolean; // default true
  observerKeyThumbprint?: string;
}

export type KeyCheckId =
  | "bundle"
  | "records"
  | "chain"
  | "continuity"
  | "handover"
  | "observations"
  | "observer-key"
  | "coverage"
  | "receipt-consistency"
  | "receipt-completeness"
  | "timing"
  | "unwitnessed";

export interface KeyCheck {
  id: KeyCheckId;
  state: CheckState;
  detail: string;
}

export interface KeyObservation {
  fetched_at: string;
  set_hash: string;
  in_set: boolean;
}

export interface KeyProofResult {
  v: typeof KEY_RESULT_VERSION;
  verdict: Verdict;
  url: string | null;
  thumbprint: string | null;
  at: string | null;
  observer_thumbprint: string | null;
  before: KeyObservation | null;
  after: KeyObservation | null;
  scope: string;
  checks: KeyCheck[];
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const TP_RE = /^[A-Za-z0-9_-]{43}$/;

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isPos(v: unknown): v is { session_id: string; count: number } {
  return isObj(v) && typeof v["session_id"] === "string" && typeof v["count"] === "number" && Number.isSafeInteger(v["count"]) && v["count"] >= 1;
}
function isInstant(v: unknown): v is string {
  return typeof v === "string" && !Number.isNaN(Date.parse(v)) && new Date(v).toISOString() === v;
}

function isEdJwk(key: unknown): boolean {
  return isObj(key) && key["kty"] === "OKP" && key["crv"] === "Ed25519" && typeof key["x"] === "string" && /^[A-Za-z0-9_-]{43}$/.test(key["x"]);
}

function shapeProblem(b: unknown): string | null {
  if (!isObj(b)) return "the bundle is not a JSON object";
  if (b["v"] !== KEY_PROOF_VERSION && b["v"] !== KEY_PROOF_VERSION_2) return `v is not ${KEY_PROOF_VERSION}`;
  for (const k of ["url", "observer", "kid", "made_at"]) {
    if (typeof b[k] !== "string" || (b[k] as string).length === 0) return `${k} is not a non-empty string`;
  }
  if (typeof b["thumbprint"] !== "string" || !TP_RE.test(b["thumbprint"])) return "thumbprint is not an RFC 7638 thumbprint";
  if (!isInstant(b["at"])) return "at is not an ISO instant";
  const key = b["observer_key"];
  if (!isObj(key) || key["kty"] !== "OKP" || key["crv"] !== "Ed25519" || typeof key["x"] !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(key["x"])) {
    return "observer_key is not an Ed25519 JWK";
  }
  if (!isPos(b["before"])) return "before is not {session_id, count}";
  if (b["after"] !== null && !isPos(b["after"])) return "after is not {session_id, count} or null";
  const ks = b["keysets"];
  if (!isObj(ks) || Object.values(ks).some((v) => !Array.isArray(v))) return "keysets is not a map of key lists";
  const segs = b["segments"];
  if (!Array.isArray(segs) || segs.length === 0) return "segments is not a non-empty list";
  const seen = new Set<string>();
  for (const [i, s] of segs.entries()) {
    if (!isObj(s)) return `segment ${i} is not an object`;
    if (typeof s["session_id"] !== "string") return `segment ${i}: session_id is not a string`;
    if (seen.has(s["session_id"])) return `two segments for session ${s["session_id"]}`;
    seen.add(s["session_id"]);
    const st = s["start_count"];
    const en = s["end_count"];
    if (typeof st !== "number" || !Number.isSafeInteger(st) || st < 1 || typeof en !== "number" || !Number.isSafeInteger(en) || en < st) {
      return `segment ${i}: start_count and end_count are not counts with start <= end`;
    }
    if (!Array.isArray(s["records"]) || !Array.isArray(s["entries"]) || !Array.isArray(s["receipts"])) {
      return `segment ${i}: records, entries and receipts must be lists`;
    }
    if ((s["records"] as unknown[]).length === 0) return `segment ${i}: no record`;
    for (const r of s["records"] as unknown[]) {
      if (!isObj(r) || typeof r["count"] !== "number" || typeof r["salt"] !== "string" || !isObj(r["record"])) {
        return `segment ${i}: a record is not {count, salt, record}`;
      }
    }
    for (const e of s["entries"] as unknown[]) {
      if (!isObj(e) || !isObj(e["event"]) || typeof e["sig"] !== "string") return `segment ${i}: an entry is not a signed record`;
    }
  }
  if (b["v"] === KEY_PROOF_VERSION_2) {
    const hs = b["handovers"];
    if (!Array.isArray(hs) || hs.length === 0) return "handovers is not a non-empty list";
    let prev = 0;
    for (const [i, h] of hs.entries()) {
      if (!isObj(h)) return `handover ${i} is not an object`;
      const sg = h["segment"];
      if (typeof sg !== "number" || !Number.isSafeInteger(sg) || sg <= prev || sg >= segs.length) return `handover ${i}: segment is not a later segment's index, in order`;
      prev = sg;
      if (typeof h["kid"] !== "string" || !TP_RE.test(h["kid"])) return `handover ${i}: kid is not an RFC 7638 thumbprint`;
      if (!isEdJwk(h["observer_key"])) return `handover ${i}: observer_key is not an Ed25519 JWK`;
    }
  }
  return null;
}

function pubFromX(x: string): KeyObject | null {
  const raw = base64UrlDecode(x);
  if (raw.length !== 32 || base64UrlNoPad(raw) !== x) return null;
  try {
    return createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
  } catch {
    return null;
  }
}

export async function verifyKeyProof(bundleIn: unknown, opts: VerifyKeyProofOptions): Promise<KeyProofResult> {
  const checks: KeyCheck[] = [];
  const add = (id: KeyCheckId, state: CheckState, detail: string) => checks.push({ id, state, detail });
  const require = opts.require ?? 1;
  const online = opts.online ?? true;
  let beforeObs: KeyObservation | null = null;
  let afterObs: KeyObservation | null = null;
  const done = (b: KeyProofBundle | null, tp: string | null): KeyProofResult => {
    const counted = checks.filter((c) => c.state !== "info");
    const verdict: Verdict = counted.some((c) => c.state === "fail") ? "FAIL" : counted.every((c) => c.state === "pass") ? "OK" : "NOT-VERIFIED";
    return {
      v: KEY_RESULT_VERSION,
      verdict,
      url: b?.url ?? null,
      thumbprint: b?.thumbprint ?? null,
      at: b?.at ?? null,
      observer_thumbprint: tp,
      before: verdict === "FAIL" ? null : beforeObs,
      after: verdict === "FAIL" ? null : afterObs,
      scope: KEY_PROOF_SCOPE,
      checks,
    };
  };
  const SKIP_ALL = ["records", "chain", "continuity", "observations", "observer-key", "coverage", "receipt-consistency", "receipt-completeness"] as const;

  const problem = shapeProblem(bundleIn);
  if (problem !== null) {
    add("bundle", "fail", problem);
    for (const id of SKIP_ALL) add(id, "skipped", "the bundle is malformed");
    return done(null, null);
  }
  const b = bundleIn as KeyProofBundle;
  add("bundle", "pass", `${b.segments.length} segment(s) for key ${b.thumbprint} at ${b.url}, at ${b.at}`);

  let observerPub: KeyObject;
  const raw = base64UrlDecode(b.observer_key.x);
  try {
    if (raw.length !== 32 || base64UrlNoPad(raw) !== b.observer_key.x) throw new Error("not 32 bytes");
    observerPub = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
  } catch {
    add("records", "skipped", "no usable observer key");
    add("chain", "fail", "observer_key.x is not a canonical 32-byte Ed25519 key");
    return done(b, null);
  }
  const tp = rfc7638Thumbprint(observerPub);

  // key-history-proof/2: the key of each segment. The first key, then each
  // hand-over's key from its segment on.
  const v2 = b.v === KEY_PROOF_VERSION_2;
  const hos = v2 ? b.handovers! : [];
  const keyProblems: string[] = [];
  const hoKeys = hos.map((h, i) => {
    const pub = pubFromX(h.observer_key.x);
    if (pub === null) {
      keyProblems.push(`handover ${i}: observer_key.x is not a canonical 32-byte Ed25519 key`);
      return null;
    }
    const t = rfc7638Thumbprint(pub);
    if (t !== h.kid) keyProblems.push(`handover ${i}: kid ${h.kid} is not the thumbprint ${t} of its observer_key`);
    return { pub, tp: t };
  });
  const segKey: { pub: KeyObject; tp: string }[] = [];
  let curKey = { pub: observerPub, tp };
  b.segments.forEach((_, i) => {
    const k = hos.findIndex((h) => h.segment === i);
    if (k !== -1 && hoKeys[k] !== null) curKey = hoKeys[k]!;
    segKey.push(curKey);
  });
  const toolOf = (e: { event: unknown }) => (e.event as { tool_name?: string }).tool_name;
  // For each hand-over, the count in the segment before it of the old key's
  // evidence: its last entry when that is a key-handover, else its last
  // key-commitment entry, else the link record at count 1 (which restates the
  // commitment in force). null when the segment shows none of these.
  const evidenceAt = hos.map((h): number | null => {
    const p = b.segments[h.segment - 1]!;
    const last = p.entries[p.entries.length - 1];
    if (last !== undefined && toolOf(last) === TOOL_NAME_PREFIX + "key-handover") return p.end_count;
    for (let j = p.entries.length - 1; j >= 0; j--) if (toolOf(p.entries[j]!) === TOOL_NAME_PREFIX + "key-commitment") return p.start_count + j;
    return p.start_count === 1 ? 1 : null;
  });
  const isEvidence = (si: number, count: number) => hos.some((h, k) => h.segment - 1 === si && evidenceAt[k] === count);

  // Positions in proof order: segment index, then count.
  const segIndex = new Map(b.segments.map((s, i) => [s.session_id, i]));
  const posOf = (p: { session_id: string; count: number }): number | undefined => {
    const i = segIndex.get(p.session_id);
    return i === undefined ? undefined : i * 2 ** 32 + p.count;
  };
  const tag = urlTagOf(b.url);

  // ---- records -----------------------------------------------------------
  const recProblems: string[] = [];
  const shown = new Map<string, KeyHistoryRecord | LinkRecord | KeyChangeRecord>(); // "sid#count" -> record
  let recCount = 0;
  for (const [si, s] of b.segments.entries()) {
    const byCount = new Map(s.entries.map((e, i) => [s.start_count + i, e]));
    for (const r of s.records) {
      recCount++;
      const where = `session ${s.session_id} count ${r.count}`;
      if (shown.has(`${s.session_id}#${r.count}`)) recProblems.push(`${where}: two records`);
      const ev = byCount.get(r.count)?.event as { tool_name?: string; args_hash?: string; result_hash?: string } | undefined;
      if (ev === undefined) {
        recProblems.push(`${where}: the record is outside the segment's entries`);
        continue;
      }
      if (ev.args_hash !== commitmentOf(r.salt, r.record)) {
        recProblems.push(`${where}: the record does not recompute to the chain's commitment`);
        continue;
      }
      if (ev.tool_name !== TOOL_NAME_PREFIX + r.record.type) recProblems.push(`${where}: record type ${r.record.type} but the entry says ${ev.tool_name}`);
      const isBefore = s.session_id === b.before.session_id && r.count === b.before.count;
      const isAfter = b.after !== null && s.session_id === b.after.session_id && r.count === b.after.count;
      if (r.record.type === "keyset" || r.record.type === "keyset-unchanged") {
        const kr = r.record as KeyHistoryRecord;
        if (!isBefore && !isAfter) recProblems.push(`${where}: an observation that is neither before nor after`);
        if (kr.url !== b.url) recProblems.push(`${where}: an observation of ${kr.url}, not ${b.url}`);
        if (ev.result_hash !== tag) recProblems.push(`${where}: the entry's URL tag is not this URL's`);
      } else if (r.record.type === "link") {
        if ((si === 0 || r.count !== 1) && !isEvidence(si, r.count)) recProblems.push(`${where}: a link record that does not open a later segment`);
      } else if ((r.record.type === "key-commitment" || r.record.type === "key-handover") && isEvidence(si, r.count)) {
        // The old key's evidence for a hand-over: the handover check reads it.
      } else {
        recProblems.push(`${where}: a ${r.record.type} record has no place in a key proof`);
      }
      shown.set(`${s.session_id}#${r.count}`, r.record as KeyHistoryRecord | LinkRecord | KeyChangeRecord);
    }
  }
  // Every entry tagged with this URL between the two observations (or after
  // `before`, when there is no `after`) must be one of them: an observation
  // left out of the proof is caught here.
  const bPos = posOf(b.before);
  const aPos = b.after === null ? undefined : posOf(b.after);
  if (bPos === undefined) recProblems.push(`before names session ${b.before.session_id}, which no segment holds`);
  if (b.after !== null && aPos === undefined) recProblems.push(`after names session ${b.after.session_id}, which no segment holds`);
  if (bPos !== undefined && aPos !== undefined && aPos <= bPos) recProblems.push("after does not come after before in the chain");
  for (const [si, s] of b.segments.entries()) {
    s.entries.forEach((e, i) => {
      const count = s.start_count + i;
      const pos = si * 2 ** 32 + count;
      if ((e.event as { result_hash?: string }).result_hash !== tag) return;
      if (pos === bPos || pos === aPos) return;
      if (bPos !== undefined && pos > bPos && (aPos === undefined || pos < aPos)) {
        recProblems.push(`session ${s.session_id} count ${count}: an observation of this URL ${aPos === undefined ? "after before" : "between before and after"} that the proof leaves out`);
      }
    });
  }
  if (!shown.has(`${b.before.session_id}#${b.before.count}`)) recProblems.push("the bundle does not carry the before record");
  if (b.after !== null && !shown.has(`${b.after.session_id}#${b.after.count}`)) recProblems.push("the bundle does not carry the after record");
  add(
    "records",
    recProblems.length === 0 ? "pass" : "fail",
    recProblems.length === 0 ? `${recCount} record(s) recompute to their commitments; no observation of this URL between them is left out` : recProblems.join("; "),
  );

  // ---- chain -------------------------------------------------------------
  let chainProblems: string[];
  let windows: Map<ProofSegment, string[]>;
  if (!v2) {
    ({ problems: chainProblems, windows } = checkChainSegments(b.segments, observerPub, tp, b.observer));
  } else {
    // Each segment under its own key.
    chainProblems = [...keyProblems];
    windows = new Map();
    b.segments.forEach((s, i) => {
      const r = checkChainSegments([s], segKey[i]!.pub, segKey[i]!.tp, b.observer);
      chainProblems.push(...r.problems);
      windows.set(s, r.windows.get(s) ?? []);
    });
  }
  if (b.kid !== tp) chainProblems.unshift(`kid ${b.kid} is not the thumbprint ${tp} of observer_key`);
  add(
    "chain",
    chainProblems.length === 0 ? "pass" : "fail",
    chainProblems.length === 0
      ? `${b.segments.map((s) => `session ${s.session_id} counts ${s.start_count}..${s.end_count}`).join("; ")}: linked and signed under key ${tp}` +
          hos.map((h) => `, then from session ${b.segments[h.segment]!.session_id} under key ${h.kid}`).join("")
      : chainProblems.join("; "),
  );

  // ---- continuity --------------------------------------------------------
  // Each later segment starts at count 1 with a link record naming the
  // previous segment's last entry, so no session between them is left out and
  // no entry at the end of a session is cut off.
  const contProblems: string[] = [];
  // A /2 proof's first segment may start earlier, at the old key's
  // evidence for a hand-over right after it.
  if (b.segments[0]!.session_id !== b.before.session_id || (v2 ? b.segments[0]!.start_count > b.before.count : b.segments[0]!.start_count !== b.before.count)) {
    contProblems.push("the first segment does not start at the before record");
  }
  const lastSeg = b.segments[b.segments.length - 1]!;
  const endsAt = b.after ?? b.before;
  if (lastSeg.session_id !== endsAt.session_id) contProblems.push(`the last segment is not the ${b.after ? "after" : "before"} record's session`);
  for (let i = 1; i < b.segments.length; i++) {
    const s = b.segments[i]!;
    const p = b.segments[i - 1]!;
    const link = shown.get(`${s.session_id}#1`);
    const ph = windows.get(p) ?? [];
    if (s.start_count !== 1 || link === undefined || link.type !== "link") {
      contProblems.push(`session ${s.session_id} does not open with its link record`);
    } else if (link.prev_session_id !== p.session_id || link.prev_count !== p.end_count || link.prev_last_entry_hash !== ph[ph.length - 1]) {
      contProblems.push(`session ${s.session_id}: its link record does not name session ${p.session_id}'s last entry (count ${p.end_count})`);
    }
  }
  add(
    "continuity",
    contProblems.length === 0 ? "pass" : "fail",
    contProblems.length === 0
      ? b.segments.length === 1
        ? "one session"
        : `${b.segments.length} sessions, each later one linked to the last entry of the one before`
      : contProblems.join("; "),
  );

  // ---- handover (key-history-proof/2 only) --------------------------------
  const wk = parseProofWitnessKeys(opts.witnessKeys);
  if (v2) {
    const fails: string[] = [];
    const unverified: string[] = [];
    const passes: string[] = [];
    // The earliest received_at of a pinned witness's receipt in segment `s`
    // (signed under key `kidTp`) at a count >= minCount, among receipts that
    // verify and match the chain. null when there is none.
    const earliest = (s: ProofSegment, kidTp: string, minCount: number): string | null => {
      if (!wk.ok) return null;
      let best: string | null = null;
      for (const w of wk.keys) {
        const mine = s.receipts.filter((r) => r["witness"] === w.name);
        if (mine.length === 0) continue;
        const c = checkReceiptsWindow(mine, { kid: kidTp, sessionId: s.session_id, startCount: s.start_count, entryHashes: windows.get(s) ?? [] }, w.pub, w.name);
        if (c.kind !== "pass") continue;
        for (const r of mine) {
          const n = Number(r["count"]);
          const at = r["received_at"];
          if (n >= minCount && c.matched.includes(n) && isInstant(at) && (best === null || Date.parse(at) < Date.parse(best))) best = at;
        }
      }
      return best;
    };
    hos.forEach((h, k) => {
      const p = b.segments[h.segment - 1]!;
      const s = b.segments[h.segment]!;
      const oldTp = segKey[h.segment - 1]!.tp;
      const newTp = segKey[h.segment]!.tp;
      const at = `session ${s.session_id}`;
      if (oldTp === newTp) {
        fails.push(`${at}: the hand-over names key ${newTp}, which already signs the session before it`);
        return;
      }
      const c = evidenceAt[k]!;
      const handoverEntries = p.entries.map((e, j) => [p.start_count + j, toolOf(e)] as const).filter(([, t]) => t === TOOL_NAME_PREFIX + "key-handover");
      if (handoverEntries.some(([n]) => n !== p.end_count)) {
        fails.push(`${at}: key ${oldTp} wrote after its hand-over record`);
        return;
      }
      if (c === null) {
        fails.push(`${at}: the proof shows no hand-over or commitment by key ${oldTp} in session ${p.session_id}, so nothing authorizes key ${newTp}`);
        return;
      }
      const rec = shown.get(`${p.session_id}#${c}`) as { type?: string; next_kid?: unknown } | undefined;
      if (rec === undefined) {
        fails.push(`${at}: the bundle does not carry key ${oldTp}'s record at session ${p.session_id} count ${c}`);
        return;
      }
      if (rec.type === "key-handover") {
        if (rec.next_kid !== newTp) fails.push(`${at}: key ${oldTp} handed over to key ${String(rec.next_kid)}, not to key ${newTp}`);
        else passes.push(`planned hand-over: key ${oldTp} signed a hand-over to key ${newTp} as its last record (session ${p.session_id} count ${c}), and ${at} links to it`);
        return;
      }
      // Recovery: the commitment in force at the old key's last head.
      if (rec.next_kid !== newTp) {
        fails.push(
          `${at}: a take-over by key ${newTp}, which was not committed: the commitment in force at key ${oldTp}'s last head (session ${p.session_id} count ${c}) names ${typeof rec.next_kid === "string" ? `key ${rec.next_kid}` : "no key"}`,
        );
        return;
      }
      if (!wk.ok || wk.keys.length === 0) {
        unverified.push(`${at}: recovery take-over by the committed key ${newTp}, but with no usable witness key nothing shows the commitment was witnessed before it`);
        return;
      }
      const tc = earliest(p, oldTp, c);
      const tt = earliest(s, newTp, 1);
      if (tc === null) {
        fails.push(`${at}: no pinned witness receipt in the proof covers key ${oldTp}'s commitment (session ${p.session_id} count ${c}): a commitment never witnessed cannot authorize a take-over`);
      } else if (tt === null) {
        unverified.push(`${at}: the commitment was witnessed at ${tc}, but no pinned witness receipt in the proof covers the new key's session, so the order cannot be checked`);
      } else if (Date.parse(tc) >= Date.parse(tt)) {
        fails.push(`${at}: key ${oldTp}'s commitment was first witnessed at ${tc}, not before the new key's session (${tt})`);
      } else {
        passes.push(
          `recovery take-over: key ${oldTp} wrote no hand-over; the commitment in force at its last head (session ${p.session_id} count ${c}) names key ${newTp}, a witness received it at ${tc}, before the new key's first witnessed head (${tt}), and ${at} links to that head`,
        );
      }
    });
    add(
      "handover",
      fails.length > 0 ? "fail" : unverified.length > 0 ? "not-verified" : "pass",
      [...fails, ...unverified, ...passes].join("; "),
    );
  }

  // ---- observations ------------------------------------------------------
  const obsProblems: string[] = [];
  const atMs = Date.parse(b.at);
  const observe = (which: "before" | "after", p: { session_id: string; count: number }): KeyObservation | null => {
    const r = shown.get(`${p.session_id}#${p.count}`);
    if (r === undefined || (r.type !== "keyset" && r.type !== "keyset-unchanged")) {
      obsProblems.push(`the ${which} record is not an observation`);
      return null;
    }
    const kr = r as KeyHistoryRecord;
    if (!isInstant(kr.fetchedAt)) {
      obsProblems.push(`the ${which} record's fetchedAt is not an ISO instant`);
      return null;
    }
    const f = Date.parse(kr.fetchedAt);
    if (which === "before" && f > atMs) obsProblems.push(`the before observation (${kr.fetchedAt}) is after at (${b.at})`);
    if (which === "after" && f <= atMs) obsProblems.push(`the after observation (${kr.fetchedAt}) is not after at (${b.at})`);
    const seg = b.segments[segIndex.get(p.session_id) ?? -1];
    const entry = seg?.entries[p.count - seg.start_count];
    if (entry !== undefined && Date.parse(entry.ts) < f) obsProblems.push(`the ${which} observation's fetchedAt is later than its chain entry's ts`);
    const keys = b.keysets[kr.setHash];
    if (keys === undefined) {
      obsProblems.push(`the bundle carries no key set for the ${which} record's setHash`);
      return null;
    }
    let tps: string[];
    try {
      const set = publicKeySet(keys);
      if (set.setHash !== kr.setHash || JSON.stringify(set.keys) !== JSON.stringify(keys)) {
        obsProblems.push(`the ${which} key set does not hash to the committed ${kr.setHash}`);
        return null;
      }
      tps = keys.map((k) => jwkThumbprint(k));
    } catch (e) {
      obsProblems.push(`the ${which} key set: ${e instanceof KeyHistoryError ? e.message : "unreadable"}`);
      return null;
    }
    return { fetched_at: kr.fetchedAt, set_hash: kr.setHash, in_set: tps.includes(b.thumbprint) };
  };
  beforeObs = observe("before", b.before);
  afterObs = b.after === null ? null : observe("after", b.after);
  const say = (o: KeyObservation) => `at ${o.fetched_at} the URL served a set that ${o.in_set ? "INCLUDED" : "did NOT include"} key ${b.thumbprint}`;
  add(
    "observations",
    obsProblems.length === 0 ? "pass" : "fail",
    obsProblems.length === 0
      ? [
          beforeObs !== null ? say(beforeObs) : "",
          afterObs !== null ? say(afterObs) : "no later observation is in the proof, so nothing after the before observation is shown",
        ].join("; ")
      : obsProblems.join("; "),
  );

  // ---- observer-key ------------------------------------------------------
  if (opts.observerKeyThumbprint === undefined) {
    add("observer-key", "not-verified", `observer key ${tp} is not pinned (pass --expect-thumbprint with the observer's published thumbprint)`);
  } else if (opts.observerKeyThumbprint === tp) {
    add("observer-key", "pass", `observer key ${tp} is the pinned key`);
  } else {
    add("observer-key", "fail", `observer key ${tp} is not the pinned key ${opts.observerKeyThumbprint}`);
  }

  // ---- witnesses ---------------------------------------------------------
  if (!wk.ok) {
    add("coverage", "not-verified", wk.detail);
    add("receipt-consistency", "skipped", "a witness key is unusable");
    add("receipt-completeness", "skipped", "a witness key is unusable");
    return done(b, tp);
  }
  const w = await checkWitnessing(b.segments, windows, wk.keys, v2 ? (s) => segKey[b.segments.indexOf(s)]!.tp : tp, require, online);
  // checkWitnessing adds only coverage and receipt-* checks, all KeyCheckIds.
  checks.push(...(w.checks as KeyCheck[]));

  // ---- timing (info) -----------------------------------------------------
  // The earliest received_at among pinned witnesses' receipts covering each
  // observation: the witness saw a head holding it by then.
  const pinned = new Set(wk.keys.map((k) => k.name));
  const seenBy = (p: { session_id: string; count: number }): string | null => {
    const seg = b.segments[segIndex.get(p.session_id) ?? -1];
    const t = (seg?.receipts ?? [])
      .filter((r) => pinned.has(r["witness"] ?? "") && Number(r["count"]) >= p.count && typeof r["received_at"] === "string")
      .map((r) => r["received_at"]!)
      .sort();
    return t[0] ?? null;
  };
  const timing: string[] = [];
  for (const [which, p, o] of [["before", b.before, beforeObs], ["after", b.after, afterObs]] as const) {
    if (p === null || o === null) continue;
    const s = seenBy(p);
    timing.push(`${which}: fetchedAt ${o.fetched_at} is the observer's clock; ${s === null ? "no pinned witness receipt in the bundle covers it" : `a witness received a head covering it at ${s}`}`);
  }
  add("timing", "info", timing.length > 0 ? timing.join("; ") : "no observation to time");
  add("unwitnessed", "info", w.unwitnessed.length === 0 ? "every record in the proof is at or before a covered head" : w.unwitnessed.join("; "));
  return done(b, tp);
}

// The lines `chirindo key-history-check` prints.
export function formatKeyProofResult(r: KeyProofResult): string[] {
  const label: Record<CheckState, string> = { pass: "PASS", fail: "FAIL", "not-verified": "NOT-VERIFIED", skipped: "SKIPPED", info: "INFO" };
  const obs = (which: string, o: KeyObservation | null) =>
    o === null ? [] : [`${which.padEnd(12)} ${o.fetched_at}: key ${r.thumbprint} ${o.in_set ? "IN SET" : "NOT IN SET"}`];
  return [
    ...r.checks.map((c) => `${label[c.state].padEnd(12)} ${c.id}: ${c.detail}`),
    ...obs("BEFORE", r.before),
    ...obs("AFTER", r.after),
    `SCOPE        ${r.scope}`,
    `VERDICT ${r.verdict}`,
  ];
}
