// A sealed log and an honest witness in memory, for the tests of the pure modules. Keys
// are made per run.

import { generateKeyPairSync, randomBytes, type KeyObject } from "node:crypto";
import { Work, place, upTo, type FileStart } from "../src/witness-log/partial.js";
import { NONE, SaltSource, entryHash, logIdOf, makeHeader, sealedLeaf, wholeTree, type Leaves, type LogHeader } from "../src/witness-log/seal.js";
import { keyHex, objectHash, signatureOver, thumbprint, type Strings } from "../src/witness-log/signed.js";
import { HashList, LogTree, tagged } from "../src/witness-log/tree.js";
import type { WitnessReceipt } from "../src/witness.js";

export const WITNESS = "witness.test";
export const newKey = (): KeyObject => generateKeyPairSync("ed25519").privateKey;
export const rnd = (n: number): number => Math.floor(Math.random() * n);
export const at = (minute: number): string => new Date(Date.UTC(2027, 0, 1) + minute * 60_000).toISOString();

export interface Signer {
  id: string;
  key: KeyObject;
}

export class SealedLog {
  readonly key = newKey();
  readonly readingKey = randomBytes(32);
  readonly header: LogHeader;
  readonly id: string;
  readonly salts: SaltSource;
  readonly tree = new LogTree();
  readonly entries: Buffer[] = [];

  constructor(recovery = "") {
    this.header = makeHeader(thumbprint(keyHex(this.key)), this.readingKey, recovery);
    this.id = logIdOf(this.header);
    this.salts = new SaltSource([wholeTree(this.readingKey)]);
  }

  add(...texts: (string | Buffer)[]): this {
    for (const t of texts) {
      const e = Buffer.from(t as string);
      this.entries.push(e);
      this.tree.add(sealedLeaf(this.salts.salt(this.entries.length)!, entryHash(e)));
    }
    return this;
  }
}

// Signs whatever it is told to: the tests decide what an honest witness would do.
export function receipt(log: SealedLog, count: number, before: WitnessReceipt | null, signer: Signer, time: string, over: Strings = {}): WitnessReceipt {
  const [kid, session] = log.id.split("/");
  const { signature: _none, ...body } = {
    type: "witness.checkpoint/1",
    witness: WITNESS,
    received_at: time,
    kid: kid!,
    session_id: session!,
    count: String(count),
    last_entry_hash: count <= log.tree.size ? tagged(log.tree.root(count)) : tagged(randomBytes(32)),
    checkpoint_ts: time,
    checkpoint_sha256: tagged(randomBytes(32)),
    fork: "false",
    public_key_id: signer.id,
    extends_count: before?.["count"] ?? "0",
    extends_receipt_sha256: before === null ? "" : objectHash(before),
    ...over,
  } as Strings;
  return { ...body, signature: signatureOver(body, signer.key) };
}

// One receipt per count, each extending the one before.
export function receipts(log: SealedLog, counts: readonly number[], signer: Signer): WitnessReceipt[] {
  const out: WitnessReceipt[] = [];
  counts.forEach((n, i) => out.push(receipt(log, n, out.at(-1) ?? null, signer, at(i))));
  return out;
}

export function resign<T extends object>(o: T, key: KeyObject): T {
  return { ...o, signature: signatureOver(o, key) };
}

// Every way to change one character of one string member.
export function* mutations(o: Record<string, unknown>): Generator<{ what: string; v: Record<string, unknown> }> {
  for (const k of Object.keys(o)) {
    const { [k]: value, ...rest } = o;
    yield { what: `${k} left out`, v: rest };
    if (typeof value !== "string") continue;
    const i = value.length === 0 ? 0 : rnd(value.length);
    const c = value[i] === "1" ? "2" : "1";
    yield { what: `${k} changed at ${i}`, v: { ...o, [k]: value.slice(0, i) + c + value.slice(i + 1) } };
    yield { what: `${k} is a number`, v: { ...o, [k]: 1 } };
  }
  yield { what: "a member added", v: { ...o, note: "x" } };
}

export interface PartResult {
  first: number;
  through: number;
  entries: number;
  misfit?: WitnessReceipt;
  sawMore?: number;
  noKey?: number;
}

// The place that the checker takes for these entries, in short; null when no receipt fits them
// there. `fromOne`: they could be the log's first.
export function comparePart(hashes: readonly Buffer[], salts: SaltSource, hints: readonly FileStart[], rs: readonly WitnessReceipt[], leaves: (first: number) => Leaves = () => NONE, stops: (first: number) => number | undefined = () => undefined, fromOne = true, work = new Work()): PartResult | null {
  const list = new HashList();
  for (const h of hashes) list.push(h);
  if (list.length === 0 || rs.length === 0) return null;
  const receipts = [...rs].sort((a, b) => Number(a["count"]) - Number(b["count"]));
  const p = place({ hashes: list, open: false, seams: [], salts, leaves, stops, opening: (n) => leaves(n).get(n)?.leaf }, hints, { receipts, contradictions: [] }, Infinity, work, fromOne ? undefined : { fromOne });
  const at = p === null || p.at.fits.length > 0 ? p?.at : p.told;
  if (at === undefined || at.fits.length === 0) return null;
  const top = Number(receipts.at(-1)!["count"]);
  return { first: at.first, through: upTo(at), entries: at.entries, ...(at.misfit === undefined ? {} : { misfit: at.misfit }), ...(at.noKey === undefined ? {} : { noKey: at.noKey }), ...(top > at.entries ? { sawMore: top } : {}) };
}
