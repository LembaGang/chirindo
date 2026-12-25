// A witness as this machine knows it: the keys it is pinned with, and every change of them
// that was seen (docs/spec/witness-log-1.md section 6).

import { followHandovers, handoverFault, keyAt, type KeyHistory } from "./handover.js";
import { pause } from "./limit.js";
import { HEADLESS_ORACLE, KEY_ID, type PinnedWitness } from "./pins.js";
import { escaped, quoted } from "./say.js";
import { allStrings, keyHash, objectHash, signatureHolds, type Strings } from "./signed.js";
import { EXIT, WitnessLogError } from "./state.js";
import { getJson } from "./fetch.js";
import { MAX_WAITS, MAX_WAIT_MS } from "../witness.js";

export class KnownWitness {
  private pins: PinnedWitness;
  private seen = new Map<string, Strings>();
  // Every key that was pinned or pledged: a change to any other can't apply.
  private pledged = new Set<string>();
  private readonly unnamed: boolean;
  private made: KeyHistory | undefined;
  // Whether the witness was asked for its key changes, and answered.
  asked = false;
  // Why it didn't, in words of our own.
  why = "its answer holds no list";

  constructor(pins: PinnedWitness, statements: readonly unknown[] = []) {
    this.pins = pins;
    this.unnamed = pins.keys[0]?.id === "";
    for (const h of [...pins.keys.map((k) => keyHash(k.hex)), pins.next]) if (h !== null) this.pledged.add(h);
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
    if (conflict !== undefined) throw conflictOf(conflict);
    return this.made;
  }

  // Takes in key changes that go on from a known key to one that was pinned or pledged, and
  // no others: anybody can write one that leads elsewhere. Returns those that count and
  // weren't known.
  learn(statements: readonly unknown[]): Strings[] {
    const from = new Map<string, Strings[]>();
    for (const s of statements) {
      pause();
      if (!allStrings(s)) continue;
      const of = from.get(s["from_key"] ?? "");
      if (of === undefined) from.set(s["from_key"] ?? "", [s]);
      else of.push(s);
    }
    const fresh: Strings[] = [];
    const keys = [...this.pins.keys.map((k) => k.hex), ...[...this.seen.values()].map((s) => s["to_key"]!)];
    for (const key of keys) {
      const rows = from.get(key) ?? [];
      from.delete(key);
      for (const s of rows) {
        pause(16);
        if (!this.pledged.has(keyHash(s["to_key"] ?? ""))) continue;
        const hash = objectHash(s);
        if (this.seen.has(hash) || handoverFault(s, this.pins.name) !== null) continue;
        this.seen.set(hash, s);
        this.pledged.add(s["next_key_sha256"]!);
        keys.push(s["to_key"]!);
        fresh.push(s);
        if (this.unnamed && key === this.pins.keys[0]!.hex) this.nameFirst(s["from_key_id"]!);
      }
    }
    if (fresh.length === 0) return [];
    this.made = followHandovers(this.pins, [...this.seen.values()]);
    const { applied, conflict } = this.made;
    const count = new Set([...applied, ...(conflict?.statements ?? [])]);
    return fresh.filter((s) => count.has(s));
  }

  // The same for changes that came with a log. When they contradict what is known, the
  // witness's own answers stand, and the contradiction is returned: nothing handed over may keep
  // those from being used.
  learnGiven(statements: readonly unknown[]): WitnessLogError | null {
    const { pins, seen, pledged, made } = this;
    [this.seen, this.pledged] = [new Map(seen), new Set(pledged)];
    try {
      this.learn(statements);
    } catch (e) {
      Object.assign(this, { pins, seen, pledged, made });
      throw e;
    }
    if (this.made?.conflict === undefined || made?.conflict !== undefined) return null;
    const { conflict } = this.made;
    Object.assign(this, { pins, seen, pledged, made });
    return conflictOf(conflict);
  }

  // A key given without its ID gets the one that it signs under.
  private nameFirst(id: string): void {
    const [first, ...more] = this.pins.keys;
    if (!KEY_ID.test(id)) return;
    this.pins = { ...this.pins, keys: [{ id, hex: first!.hex }, ...more] };
    this.made = undefined;
  }

  // Something that the pinned key signed tells its ID, when it was pinned without one.
  recognise(o: Record<string, string>): void {
    const [first] = this.pins.keys;
    if (first?.id === "" && signatureHolds(o, first.hex)) this.nameFirst(o["public_key_id"] ?? "");
  }

  // What is wrong with the key and the signature under a receipt, or null. Whether one
  // under a replaced key still counts is for judgeReceipts.
  keyFault(o: Record<string, string>): string | null {
    this.recognise(o);
    const h = this.history;
    const era = h.eras.find((e) => e.id === o["public_key_id"]);
    if (era === undefined) return this.pins.keys[0]!.id === "" ? "its signature does not verify" : `it was signed under a key that isn't known here (${quoted(o["public_key_id"])})`;
    if (!signatureHolds(o, era.hex)) return "its signature does not verify";
    if (era.from !== "" && Date.parse(o["received_at"] ?? "") < Date.parse(era.from)) return `it is dated before ${era.id} was in use`;
    return null;
  }

  // Whether a receipt that came just now is under the key for its time.
  isCurrent(r: Record<string, string>): boolean {
    return keyAt(this.history, r["received_at"]!).id === r["public_key_id"];
  }

  // Asks the witness for every change of its key. Returns those that are new. With onWait it
  // waits when the witness asks for that, as the list of receipts does: both share one limit.
  async ask(timeoutMs = 10_000, stop?: AbortSignal, onWait?: (ms: number) => void): Promise<Strings[]> {
    let got = await getJson(`${this.url}/v1/witness/keys`, timeoutMs, 1 << 20, stop);
    for (let waits = 0; onWait !== undefined && waits < MAX_WAITS && (got.status === 429 || got.status === 503); waits++) {
      const ms = (got.kind === "none" ? got.waitMs : undefined) ?? 1_000 * 2 ** waits;
      if (ms > MAX_WAIT_MS) break;
      onWait(ms);
      await new Promise((go) => setTimeout(go, ms));
      got = await getJson(`${this.url}/v1/witness/keys`, timeoutMs, 1 << 20, stop);
    }
    if (got.kind === "none") this.why = got.why;
    const list = got.kind === "ok" ? got.body["handovers"] : undefined;
    // Another witness may do without this route: then it has never changed its key, as far as
    // it says. No other answer than a list says so.
    this.asked = Array.isArray(list) || (got.status === 404 && !this.isHeadlessOracle);
    return Array.isArray(list) ? this.learn(list) : [];
  }
}

const conflictOf = (c: NonNullable<KeyHistory["conflict"]>): WitnessLogError =>
  new WitnessLogError(EXIT.unreadable, `NOT CHECKED: two conflicting key changes of the witness: update the package. ${c.why}, so nothing it signed can be relied on until a newer version knows the right key. Keep both statements:\n${c.statements.map((s) => escaped(JSON.stringify(s))).join("\n")}`);

export const keyUnknown = (w: KnownWitness): string => `it isn't known whether the witness's signing key has been replaced since: the witness at ${quoted(w.url)} gave no answer to that (${w.why})`;

export function noKey(p: { name: string }): string {
  return p.name === HEADLESS_ORACLE.name
    ? "This version holds no key for Headless Oracle's witness yet, so it can't use or check that witness. Update the package, or name another witness: --witness <url> --witness-key <key>."
    : `No key is known for the witness ${quoted(p.name)}. Name it: --witness <url> --witness-key <key>.`;
}
