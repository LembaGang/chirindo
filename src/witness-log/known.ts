// A witness as this machine knows it: the keys it is pinned with, and every change of them
// that was seen (docs/spec/witness-log-1.md section 6).

import { followHandovers, handoverFault, keyAt, type KeyHistory } from "./handover.js";
import { HEADLESS_ORACLE, KEY_ID, type PinnedWitness } from "./pins.js";
import { objectHash, signatureHolds, type Strings } from "./signed.js";
import { EXIT, WitnessLogError } from "./state.js";
import { getJson } from "./fetch.js";

const MAX_STATEMENTS = 1_000;

export class KnownWitness {
  private pins: PinnedWitness;
  private readonly seen = new Map<string, Strings>();
  private made: KeyHistory | undefined;
  // Whether the witness was asked for its key changes, and answered.
  asked = false;

  constructor(pins: PinnedWitness, statements: readonly unknown[] = []) {
    this.pins = pins;
    this.learn(statements);
  }

  get name(): string {
    return this.pins.name;
  }

  get url(): string {
    return this.pins.url;
  }

  // The last pinned key: what a user names a witness by.
  get key(): string | undefined {
    return this.pins.keys.at(-1)?.hex;
  }

  get next(): string | null {
    return this.pins.next;
  }

  get isHeadlessOracle(): boolean {
    return this.name === HEADLESS_ORACLE.name && this.url === HEADLESS_ORACLE.url;
  }

  // Throws when there is no key to check with, or when two key changes contradict each other.
  get history(): KeyHistory {
    if (this.pins.keys.length === 0) throw new WitnessLogError(EXIT.unreadable, noKey(this.pins));
    this.made ??= followHandovers(this.pins, [...this.seen.values()]);
    const { conflict } = this.made;
    if (conflict !== undefined) {
      throw new WitnessLogError(EXIT.unreadable, `NOT CHECKED: two conflicting key changes of the witness: update the package. ${conflict.why}, so nothing it signed can be relied on until a newer version knows the right key. Keep both statements:\n${conflict.statements.map((s) => JSON.stringify(s)).join("\n")}`);
    }
    return this.made;
  }

  // Takes in key changes. Returns those that count and weren't known.
  learn(statements: readonly unknown[]): Strings[] {
    const fresh: Strings[] = [];
    for (const v of statements) {
      if (this.seen.size >= MAX_STATEMENTS || handoverFault(v, this.pins.name) !== null) continue;
      const s = v as Strings;
      const hash = objectHash(s);
      if (this.seen.has(hash)) continue;
      this.seen.set(hash, s);
      fresh.push(s);
      if (s["from_key"] === this.pins.keys[0]?.hex) this.nameKey(s["from_key_id"]!);
    }
    if (fresh.length === 0 || this.pins.keys.length === 0) return [];
    this.made = followHandovers(this.pins, [...this.seen.values()]);
    const { applied, conflict } = this.made;
    const count = new Set([...applied, ...(conflict?.statements ?? [])]);
    return fresh.filter((s) => count.has(s));
  }

  // A key given without its ID gets the one that it signs under.
  private nameKey(id: string): void {
    const [first, ...more] = this.pins.keys;
    if (first === undefined || first.id !== "" || !KEY_ID.test(id)) return;
    this.pins = { ...this.pins, keys: [{ id, hex: first.hex }, ...more] };
    this.made = undefined;
  }

  // Something that the pinned key signed tells its ID, when it was pinned without one.
  recognise(o: Record<string, string>): void {
    const [first] = this.pins.keys;
    if (first?.id === "" && signatureHolds(o, first.hex)) this.nameKey(o["public_key_id"] ?? "");
  }

  // What is wrong with the key and the signature under a receipt, or null. Whether one
  // under a replaced key still counts is for judgeReceipts.
  keyFault(o: Record<string, string>): string | null {
    this.recognise(o);
    const h = this.history;
    const era = h.eras.find((e) => e.id === o["public_key_id"]);
    if (era === undefined) return this.pins.keys[0]!.id === "" ? "its signature does not verify" : `it was signed under a key that isn't known here (${o["public_key_id"]})`;
    if (!signatureHolds(o, era.hex)) return "its signature does not verify";
    if (era.from !== "" && Date.parse(o["received_at"] ?? "") < Date.parse(era.from)) return `it is dated before ${era.id} was in use`;
    return null;
  }

  // Whether a receipt that came just now is under the key for its time.
  isCurrent(r: Record<string, string>): boolean {
    return keyAt(this.history, r["received_at"]!).id === r["public_key_id"];
  }

  // Asks the witness for every change of its key. Returns those that are new.
  async ask(timeoutMs = 10_000, stop?: AbortSignal): Promise<Strings[]> {
    const got = await getJson(`${this.url}/v1/witness/keys`, timeoutMs, 1 << 20, stop);
    // A witness without this route has never changed its key, as far as it says.
    if (got.kind !== "ok" && got.status !== 404) return [];
    this.asked = true;
    const list = got.kind === "ok" ? got.body["handovers"] : undefined;
    return Array.isArray(list) ? this.learn(list) : [];
  }
}

export function noKey(p: { name: string }): string {
  return p.name === HEADLESS_ORACLE.name
    ? "This version holds no key for Headless Oracle's witness yet, so it can't use or check that witness. Update the package, or name another witness: --witness <url> --witness-key <key>."
    : `No key is known for the witness ${p.name}. Name it: --witness <url> --witness-key <key>.`;
}
