// How a witness changes its signing key, and which receipts under an old key still
// count (docs/spec/witness-log-1.md section 6). Pure: from the pinned keys and the
// statements that were served, remembered or handed over.

import type { KeyObject } from "node:crypto";
import type { WitnessReceipt } from "../witness.js";
import { pause } from "./limit.js";
import { KEY_ID, type PinnedKey, type PinnedWitness } from "./pins.js";
import { quoted } from "./say.js";
import { HEX32, TAGGED, allStrings, decimal, isTime, keyHash, keyHex, objectHash, signatureHolds, signatureOver, type Strings } from "./signed.js";

export const HANDOVER_TYPE = "witness.key-handover/1";
const REASONS = ["planned", "key_lost", "key_stolen"] as const;
export type HandoverReason = (typeof REASONS)[number];
const BOTH = ["from_signature", "signature"];

// What is wrong with a statement by itself, or null. Whether it applies depends on the
// keys that are known: followHandovers.
export function handoverFault(v: unknown, witness: string): string | null {
  if (!allStrings(v) || v["type"] !== HANDOVER_TYPE) return "it is not a key change";
  if (v["witness"] !== witness) return "it is another witness's";
  const n = decimal(v["sequence"]);
  const batch = decimal(v["last_batch"]);
  const is = (name: string, re: RegExp): boolean => re.test(v[name] ?? "");
  if (
    !(n >= 1) || !(n === 1 ? v["previous_handover_sha256"] === "" : is("previous_handover_sha256", TAGGED)) ||
    !is("from_key_id", KEY_ID) || !is("to_key_id", KEY_ID) || !is("from_key", HEX32) || !is("to_key", HEX32) || v["algorithm"] !== "ed25519" ||
    !REASONS.includes(v["reason"] as HandoverReason) || !isTime(v["effective_at"]) || new Date(v["effective_at"]).toISOString() !== v["effective_at"] ||
    !(batch === 0 ? v["last_batch_sha256"] === "" : batch > 0 && is("last_batch_sha256", TAGGED)) || !is("next_key_sha256", TAGGED)
  ) return "it is malformed";
  if ([v["from_key"]!, v["to_key"]!].some((k) => keyHash(k) === v["next_key_sha256"])) return "it pledges a key that is or was in use";
  if (v["reason"] === "planned" ? !signatureHolds(v, v["from_key"]!, "from_signature", BOTH) : v["from_signature"] !== "") return "the old key's signature on it doesn't fit its reason";
  if (!signatureHolds(v, v["to_key"]!)) return "the new key's signature on it does not verify";
  return null;
}

export interface NewHandover {
  witness: string;
  previous: Strings | null; // the handover before this one
  from: PinnedKey;
  toId: string;
  reason: HandoverReason;
  effectiveAt: string;
  // The newest batch of the witness's chain, whichever key signed it; null when there is none.
  lastBatch: Strings | null;
  next: string; // keyHash of the key after `to`
}

// Makes a statement. `fromKey` signs it too when the change is planned.
export function makeHandover(o: NewHandover, toKey: KeyObject, fromKey?: KeyObject): Strings {
  const body: Strings = {
    type: HANDOVER_TYPE,
    witness: o.witness,
    sequence: String(o.previous === null ? 1 : Number(o.previous["sequence"]) + 1),
    previous_handover_sha256: o.previous === null ? "" : objectHash(o.previous),
    from_key_id: o.from.id,
    from_key: o.from.hex,
    to_key_id: o.toId,
    to_key: keyHex(toKey),
    algorithm: "ed25519",
    reason: o.reason,
    effective_at: o.effectiveAt,
    last_batch: o.lastBatch?.["batch"] ?? "0",
    last_batch_sha256: o.lastBatch === null ? "" : objectHash(o.lastBatch),
    next_key_sha256: o.next,
  };
  body["from_signature"] = o.reason === "planned" && fromKey !== undefined ? signatureOver(body, fromKey) : "";
  body["signature"] = signatureOver(body, toKey);
  const fault = handoverFault(body, o.witness);
  if (fault !== null) throw new Error(`the key change can't be used: ${fault}`);
  return body;
}

// One key and the time it was in use.
export interface Era extends PinnedKey {
  from: string; // "" for the first key, and when no statement was seen
  end?: { at: string; reason: HandoverReason; lastBatch: number; lastBatchSha256: string };
}

export interface KeyHistory {
  witness: string;
  // Oldest first; the last one is in use. An earlier one without `end` is pinned in this
  // version, and no statement was seen that says when and why it was replaced.
  eras: Era[];
  next: string | null;
  // The statements that made it, in order.
  applied: Strings[];
  // Those that had no part in it, with the reason.
  unused: { statement: unknown; why: string }[];
  // Two valid statements that contradict each other. Neither is used, and nothing the
  // witness signed can be relied on until a newer release pins the right key.
  conflict?: { why: string; statements: [Strings, Strings] };
}

const endOf = (s: Strings): NonNullable<Era["end"]> => ({ at: s["effective_at"]!, reason: s["reason"] as HandoverReason, lastBatch: Number(s["last_batch"]), lastBatchSha256: s["last_batch_sha256"]! });
const isKey = (s: Strings, side: "from" | "to", k: PinnedKey): boolean => s[`${side}_key`] === k.hex && s[`${side}_key_id`] === k.id;

function outOfOrder(s: Strings, before: Era["end"]): boolean {
  if (before === undefined) return false;
  const e = endOf(s);
  return Date.parse(e.at) <= Date.parse(before.at) || e.lastBatch < before.lastBatch || (e.lastBatch === before.lastBatch && e.lastBatchSha256 !== before.lastBatchSha256);
}

// The keys of a witness, from those that are pinned and from every statement at hand.
export function followHandovers(pins: PinnedWitness, statements: readonly unknown[]): KeyHistory {
  if (pins.keys.length === 0) throw new Error(`this version has no key for the witness ${quoted(pins.name)}`);
  const h: KeyHistory = { witness: pins.name, eras: pins.keys.map((k) => ({ id: k.id, hex: k.hex, from: "" })), next: pins.next, applied: [], unused: [] };
  const byHash = new Map<string, Strings>();
  for (const v of statements) {
    const why = handoverFault(v, pins.name);
    if (why !== null) h.unused.push({ statement: v, why });
    else byHash.set(objectHash(v as Strings), v as Strings);
  }
  const clash = (two: Strings[]): KeyHistory => {
    h.conflict = { why: `the witness's key ${two[0]!["from_key_id"]} was replaced in two conflicting ways`, statements: [two[0]!, two[1]!] };
    return h;
  };
  const take = (s: Strings): void => void byHash.delete(objectHash(s));

  // Past the pinned keys each step needs the key that the step before pledged.
  const later: Strings[] = [];
  for (;;) {
    const last = h.eras.at(-1)!;
    const before = later.at(-1);
    const fits = [...byHash.values()].filter(
      (s) =>
        Number(s["sequence"]) === h.eras.length && isKey(s, "from", last) && keyHash(s["to_key"]!) === h.next &&
        !h.eras.some((e) => e.hex === s["to_key"] || e.id === s["to_key_id"] || keyHash(e.hex) === s["next_key_sha256"]) &&
        (before === undefined || s["previous_handover_sha256"] === objectHash(before)) && !outOfOrder(s, h.eras.at(-2)?.end),
    );
    if (fits.length > 1) return clash(fits);
    const s = fits[0];
    if (s === undefined) break;
    take(s);
    later.push(s);
    last.end = endOf(s);
    h.eras.push({ id: s["to_key_id"]!, hex: s["to_key"]!, from: s["effective_at"]! });
    h.next = s["next_key_sha256"]!;
  }

  // For a pinned key a statement only tells when and why it was replaced. The later one
  // names the earlier: it wins over any other that the replaced keys could sign.
  const pinned: Strings[] = [];
  let named = later[0]?.["previous_handover_sha256"];
  for (let i = pins.keys.length - 1; i >= 1; i--) {
    const fits = [...byHash].filter(([hash, s]) => Number(s["sequence"]) === i && isKey(s, "from", pins.keys[i - 1]!) && isKey(s, "to", pins.keys[i]!) && (named === undefined || named === hash));
    if (fits.length > 1) return clash(fits.map(([, s]) => s));
    const s = fits[0]?.[1];
    named = s?.["previous_handover_sha256"];
    if (s === undefined) continue;
    take(s);
    pinned.unshift(s);
    h.eras[i - 1]!.end = endOf(s);
    h.eras[i]!.from = s["effective_at"]!;
  }
  h.applied = [...pinned, ...later];
  for (const s of byHash.values()) h.unused.push({ statement: s, why: "it doesn't follow from the keys that this version knows" });
  return h;
}

// The key that a receipt made at `time` is signed with.
export function keyAt(h: KeyHistory, time: string): Era {
  return [...h.eras].reverse().find((e) => e.from === "" || Date.parse(e.from) <= Date.parse(time))!;
}

// What is wrong with the key under a batch statement, or null. A handover fixes which
// batch was the old key's last, so each number belongs to one key.
export function batchKeyFault(h: KeyHistory, s: Strings): string | null {
  const n = Number(s["batch"]);
  const at = h.eras.findIndex((e) => e.end === undefined || n <= e.end.lastBatch);
  // From a replaced key on whose last batch nobody stated, any of the keys may be right.
  const open = at < h.eras.length - 1 && h.eras[at]!.end === undefined;
  const era = open ? h.eras.slice(at).find((e) => e.id === s["public_key_id"]) : h.eras[at]!;
  if (era === undefined || era.id !== s["public_key_id"]) return `batch ${n} was signed under ${quoted(s["public_key_id"])}, not under the witness's key for it`;
  if (!signatureHolds(s, era.hex)) return `the signature on batch ${n} does not verify`;
  if (era.end?.lastBatch === n && era.end.lastBatchSha256 !== objectHash(s)) return `batch ${n} is not the one that the witness named as the last under ${era.id}`;
  return null;
}

// That a receipt is in a batch: its objectHash, and the statement whose root the
// receipt's path was already checked against.
export interface InBatch {
  receipt: string;
  batch: Strings;
}

export interface Judged {
  good: WitnessReceipt[];
  // Signed under a key of this witness, but at a time or in a way that no longer counts.
  // They are listed, and the check goes on without them.
  setAside: { receipt: WitnessReceipt; why: string }[];
  // Not signed by a key that is known for this witness.
  unusable: { receipt: WitnessReceipt; why: string }[];
}

// Which receipts still count after every key change. `batches` are statements of the
// witness's list; they are needed only for receipts under a stolen key.
export function judgeReceipts(h: KeyHistory, receipts: readonly WitnessReceipt[], proofs: readonly InBatch[] = [], batches: readonly Strings[] = []): Judged {
  if (h.conflict !== undefined) throw new Error(h.conflict.why);
  // Every batch that a handover names as the last, and those before it by their hashes.
  const statements = new Map([...batches, ...proofs.map((p) => p.batch)].map((s) => [objectHash(s), s]));
  const genuine = new Set<string>();
  for (const e of h.eras) {
    for (let at = e.end?.lastBatchSha256; at !== undefined && at !== "" && !genuine.has(at); at = statements.get(at)?.["previous_batch_sha256"]) genuine.add(at);
  }
  const inTime = (e: Era, time: string): boolean => e.end === undefined || (e.end.reason !== "key_stolen" && Date.parse(time) < Date.parse(e.end.at));
  const batchCounts = (s: Strings): boolean => {
    pause(16);
    if (genuine.has(objectHash(s))) return true;
    const e = h.eras.find((x) => x.id === s["public_key_id"]);
    return e !== undefined && s["type"] === "witness.anchor/1" && s["witness"] === h.witness && signatureHolds(s, e.hex) && inTime(e, s["created_at"] ?? "");
  };
  const batched = new Set(proofs.filter((p) => batchCounts(p.batch)).map((p) => p.receipt));

  const out: Judged = { good: [], setAside: [], unusable: [] };
  const waiting = new Map<string, { receipt: WitnessReceipt; era: Era }>();
  const accept: WitnessReceipt[] = [];
  for (const r of new Map(receipts.map((x) => [objectHash(x), x])).values()) {
    pause(16);
    const era = h.eras.find((e) => e.id === r["public_key_id"]);
    if (era === undefined) out.unusable.push({ receipt: r, why: `it was signed under a key that isn't known here (${quoted(r["public_key_id"])})` });
    else if (r["type"] !== "witness.checkpoint/1" || r["witness"] !== h.witness || !isTime(r["received_at"])) out.unusable.push({ receipt: r, why: "it is not a receipt of this witness" });
    else if (!signatureHolds(r, era.hex)) out.unusable.push({ receipt: r, why: "its signature does not verify" });
    else if (era.from !== "" && Date.parse(r["received_at"]) < Date.parse(era.from)) out.setAside.push({ receipt: r, why: `it is dated before ${era.id} was in use` });
    else if (inTime(era, r["received_at"]) || batched.has(objectHash(r))) accept.push(r);
    else waiting.set(objectHash(r), { receipt: r, era });
  }
  // A receipt that counts vouches for the one that it names as the one before.
  while (accept.length > 0) {
    const r = accept.pop()!;
    out.good.push(r);
    const before = r["extends_receipt_sha256"];
    const w = before === undefined ? undefined : waiting.get(before);
    if (w === undefined) continue;
    waiting.delete(before!);
    accept.push(w.receipt);
  }
  for (const { receipt, era } of waiting.values()) {
    const why = era.end!.reason === "key_stolen" ? `${era.id}, which signed it, was stolen, and neither a batch nor a later receipt vouches for it` : `it was signed under ${era.id} after ${era.end!.at}, when another key had taken over`;
    out.setAside.push({ receipt, why });
  }
  return out;
}
