// The issuer-side adapter: openIssuerRecords() writes each Section 5 record
// (see records.ts) as a salted commitment into a signed evidence.action/1
// chain, checkpoints the chain head to one or more witnesses, and builds a
// proof for one token on request.
//
// This is NOT issuer-pack (src/issuer/, B-439), which answers a card issuer's
// written request about one customer's purchases. Here the KYAPay token
// issuer itself is the operator.
//
// What stays on the issuer's machine: every record and its salt
// (records.jsonl), the per-token salts (tokens.jsonl), the chains
// (chains/<session_id>.jsonl), the signing key, and a copy of every witness
// receipt (receipts.jsonl). What reaches a witness: only checkpoints
// {v, type, session_id, count, last_entry_hash, ts, kid, sig} and the public
// key (WITNESS_SPEC v0.5 section 2). This reference implementation keeps the
// store in local JSONL files and scans them to build a proof; a production
// issuer keeps the same rows in its own database, indexed by (iss, jti).
//
// Sessions rotate every UTC day with a fresh random session_id: anyone who
// knows a (kid, session_id) pair can read that session's checkpoint counts and
// times from the witness (spec section 6), and a proof hands its reader the
// pair, so one long-lived session would expose the issuer's whole volume
// history to every dispute reviewer. The vendored Chain's genesis comes from
// its session_id, so each day is a new chain; the first record of a day is a
// "link" record committing to the previous day's session_id and last head,
// which keeps continuity checkable (checkContinuity) without changing Chain.

import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import {
  Chain,
  IDENTITY_FILENAME,
  PRIVATE_KEY_FILENAME,
  appendRecordLine,
  contentOf,
  entryHashOfCanonical,
  jcsBytes,
  ed25519PrivateKeyFromSeed,
  loadFullIdentity,
  publicKeyBase64Url,
  publicKeyFromPrivate,
  readChainFileOrEmpty,
  rfc7638Thumbprint,
  runInit,
  strictJsonParse,
  writeIdentity,
  type SignedRecord,
} from "../vendor/recorder/index.js";
import {
  DEFAULT_WITNESS_KEY_ID,
  checkWitnessBaseUrl,
  isWitnessAccountKey,
  parseWitnessKeyArg,
  witnessCheckpoint,
  witnessPubFromRaw,
  type WitnessPub,
  type WitnessReceipt,
  type WitnessTarget,
} from "../witness.js";
import {
  IssuerRecordError,
  TOOL_NAME_PREFIX,
  commitmentOf,
  demoKeySeed,
  demoTokenSalt,
  newSalt,
  normalizeRecord,
  tokenTagOf,
  type IssuerRecord,
  type LinkRecord,
  type StoredRecord,
} from "./records.js";
import { PROOF_VERSION, type IssuerProofBundle, type ProofSegment } from "./proof.js";

export const AGENT = { vendor: "chirindo/issuer-records", version: "1" } as const;

// Defaults, justified in examples/kyapay-issuer-records/README.md from the
// measurements in cost-output.txt: a checkpoint every 1,000 records or every
// 300 s, whichever comes first, and only when the head has moved. At 100M
// records a year that is at most 274 + 288 = 562 checkpoints a day per
// witness, inside the smaller Evidence plan's 1,000 a day; an idle issuer
// sends none. A record is unwitnessed for at most 300 s or 1,000 records.
export const DEFAULT_CHECKPOINT_RECORDS = 1000;
export const DEFAULT_CHECKPOINT_SECONDS = 300;

export interface WitnessConfig {
  baseUrl: string;
  name: string;
  // The witness's public key: 64 hex chars, or the path of a JWK file.
  pinnedKey: string;
  keyId?: string; // default key_2026_v1, or the JWK's kid
  // A file holding an Evidence plan key; sent only on checkpoint POSTs.
  accountKeyFile?: string;
}

export interface IssuerRecordsOptions {
  dir: string;
  issuer: string; // the token issuer's iss, e.g. "https://example.net/pay_token_issuer"
  witnesses: WitnessConfig[];
  require?: number; // distinct witnesses that must cover a head (default 1)
  checkpointEvery?: { records?: number; seconds?: number };
  sessionPeriod?: "utc-day";
  // Injected clock, for tests. Default: the system clock.
  now?: () => Date;
  // DEMO ONLY. Never set these outside examples/kyapay-issuer-records/demo.mjs.
  // With both set, the issuer key (when `dir` holds none yet) and every token
  // salt are derived from demoLabel instead of drawn at random, so the demo's
  // made-up issuers show the same thumbprints and token salts on every run.
  // Anyone who knows the label can recompute the key and the salts: a real
  // issuer using this would publish its signing key. Record salts and session
  // ids stay random. demoLabel without demoDeterministic: true is refused.
  demoDeterministic?: boolean;
  demoLabel?: string;
}

export interface AppendResult {
  entryHash: string;
  count: number;
  session_id: string;
  // The commitment that stands for this record in the chain. An issuance
  // record names the verification and authorization records it relied on by
  // these values (relied_on).
  commitment: string;
}

export interface UnwitnessedSpan {
  session_id: string;
  from_count: number;
  to_count: number;
  from_ts: string;
  to_ts: string;
}

export interface WitnessFailure {
  at: string;
  session_id: string;
  count: number;
  error: string;
}

export interface WitnessStatus {
  name: string;
  base_url: string;
  last_witnessed: { session_id: string; count: number; received_at: string } | null;
  unwitnessed: UnwitnessedSpan[];
  failures: WitnessFailure[]; // the most recent 20 since open
  failures_total: number;
}

export interface IssuerRecordsStatus {
  session_id: string | null;
  count: number;
  kid: string;
  witnesses: WitnessStatus[];
}

interface StoreLine {
  session_id: string;
  count: number;
  entry_hash: string;
  commitment: string;
  salt: string;
  token_tag?: string;
  record: StoredRecord;
}

interface ReceiptLine {
  witness: string;
  receipt: WitnessReceipt;
}

interface SessionLine {
  event: "open" | "close";
  session_id: string;
  period?: string;
  at: string;
  count?: number;
  last_entry_hash?: string;
}

interface Target {
  config: WitnessConfig;
  target: WitnessTarget;
  failures: WitnessFailure[];
  failuresTotal: number;
}

function readJsonl<T>(path: string): T[] {
  if (!existsSync(path)) return [];
  const out: T[] = [];
  const lines = readFileSync(path, "utf8").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i]!.trim();
    if (t.length === 0) continue;
    try {
      out.push(strictJsonParse(t) as T);
    } catch (e) {
      throw new IssuerRecordError("store-inconsistent", `${path} line ${i + 1}: ${(e as Error).message}`);
    }
  }
  return out;
}

function appendJsonl(path: string, value: unknown): void {
  appendFileSync(path, JSON.stringify(value) + "\n", "utf8");
}

function utcDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function loadWitnessPub(c: WitnessConfig): WitnessPub {
  const parsed = parseWitnessKeyArg(c.pinnedKey);
  return {
    pubObj: witnessPubFromRaw(parsed.raw),
    hex: parsed.raw.toString("hex"),
    id: c.keyId ?? parsed.jwkKid ?? DEFAULT_WITNESS_KEY_ID,
  };
}

export class IssuerRecords {
  readonly dir: string;
  readonly issuer: string;
  readonly kid: string;
  readonly publicKey: KeyObject;
  private readonly privateKey: KeyObject;
  private readonly require: number;
  private readonly everyRecords: number;
  private readonly everySeconds: number;
  private readonly clock: () => Date;
  private readonly targets: Target[];
  private readonly paths: { records: string; receipts: string; tokens: string; sessions: string; chains: string; errors: string };

  private session: { id: string; period: string; chain: Chain } | null = null;
  // Closed sessions some witness has not yet covered to their last head.
  private readonly closed = new Map<string, { count: number; chain?: Chain }>();
  // witness name -> session_id -> highest witnessed count (and its received_at)
  private readonly witnessed = new Map<string, Map<string, { count: number; received_at: string }>>();
  private lastWitnessedAny = new Map<string, { session_id: string; count: number; received_at: string }>();
  private readonly tokenSalts = new Map<string, string>();
  // Set only in the demo (demoDeterministic): the label keys and salts come from.
  private readonly demoLabel: string | null;
  private sinceCheckpoint = 0;
  private inflight: Promise<void> | null = null;
  private again = false;
  private timer: NodeJS.Timeout | null = null;
  private closedHandle = false;

  constructor(opts: IssuerRecordsOptions) {
    if (typeof opts.issuer !== "string" || opts.issuer.length === 0) {
      throw new IssuerRecordError("bad-option", "issuer must be a non-empty string");
    }
    if (opts.sessionPeriod !== undefined && opts.sessionPeriod !== "utc-day") {
      throw new IssuerRecordError("bad-option", 'sessionPeriod must be "utc-day"');
    }
    const req = opts.require ?? 1;
    if (!Number.isSafeInteger(req) || req < 1) throw new IssuerRecordError("bad-option", "require must be an integer >= 1");
    if (!Array.isArray(opts.witnesses)) throw new IssuerRecordError("bad-option", "witnesses must be a list");
    if (req > opts.witnesses.length) {
      throw new IssuerRecordError("bad-option", `require is ${req} but only ${opts.witnesses.length} witnesses are configured`);
    }
    const names = new Set<string>();
    this.targets = opts.witnesses.map((c) => {
      if (names.has(c.name)) throw new IssuerRecordError("bad-option", `two witnesses are named ${c.name}`);
      names.add(c.name);
      const target: WitnessTarget = { baseUrl: checkWitnessBaseUrl(c.baseUrl), name: c.name, pinned: loadWitnessPub(c) };
      if (c.accountKeyFile !== undefined) {
        const key = readFileSync(c.accountKeyFile, "utf8").trim();
        // Never echo the key: only the file and the rule.
        if (!isWitnessAccountKey(key)) {
          throw new IssuerRecordError("bad-option", `${c.accountKeyFile} does not hold a key of the form ho_live_<64 hex>`);
        }
        target.accountKey = key;
      }
      return { config: c, target, failures: [], failuresTotal: 0 };
    });
    this.require = req;
    this.everyRecords = opts.checkpointEvery?.records ?? DEFAULT_CHECKPOINT_RECORDS;
    this.everySeconds = opts.checkpointEvery?.seconds ?? DEFAULT_CHECKPOINT_SECONDS;
    if (!Number.isSafeInteger(this.everyRecords) || this.everyRecords < 1) {
      throw new IssuerRecordError("bad-option", "checkpointEvery.records must be an integer >= 1");
    }
    if (!(this.everySeconds > 0)) throw new IssuerRecordError("bad-option", "checkpointEvery.seconds must be > 0");
    this.clock = opts.now ?? (() => new Date());
    this.dir = opts.dir;
    this.issuer = opts.issuer;

    if (opts.demoDeterministic !== undefined && opts.demoDeterministic !== true && opts.demoDeterministic !== false) {
      throw new IssuerRecordError("bad-option", "demoDeterministic must be true or false");
    }
    if (opts.demoLabel !== undefined && opts.demoDeterministic !== true) {
      throw new IssuerRecordError("bad-option", "demoLabel is demo-only and is refused unless demoDeterministic is true");
    }
    if (opts.demoDeterministic === true && (typeof opts.demoLabel !== "string" || opts.demoLabel.length === 0)) {
      throw new IssuerRecordError("bad-option", "demoDeterministic needs a non-empty demoLabel");
    }
    this.demoLabel = opts.demoDeterministic === true ? opts.demoLabel! : null;

    // The issuer's own identity, as `chirindo init` writes it (in the demo,
    // the same files from the label's derived key).
    if (!existsSync(join(opts.dir, IDENTITY_FILENAME)) && !existsSync(join(opts.dir, PRIVATE_KEY_FILENAME))) {
      if (this.demoLabel !== null) {
        const priv = ed25519PrivateKeyFromSeed(demoKeySeed(this.demoLabel));
        writeIdentity(opts.dir, priv, publicKeyFromPrivate(priv));
      } else {
        runInit({ dir: opts.dir });
      }
    }
    const id = loadFullIdentity(join(opts.dir, IDENTITY_FILENAME));
    this.privateKey = id.privateKey;
    this.publicKey = publicKeyFromPrivate(id.privateKey);
    if (id.kid !== rfc7638Thumbprint(this.publicKey)) {
      throw new IssuerRecordError("bad-option", "the identity's kid is not the RFC 7638 thumbprint of its key (a legacy identity cannot be witnessed)");
    }
    this.kid = id.kid;
    if (this.demoLabel !== null) {
      const want = rfc7638Thumbprint(publicKeyFromPrivate(ed25519PrivateKeyFromSeed(demoKeySeed(this.demoLabel))));
      if (want !== this.kid) {
        throw new IssuerRecordError("bad-option", `${opts.dir} holds key ${this.kid}, not the key demoLabel derives (${want})`);
      }
    }

    this.paths = {
      records: join(opts.dir, "records.jsonl"),
      receipts: join(opts.dir, "receipts.jsonl"),
      tokens: join(opts.dir, "tokens.jsonl"),
      sessions: join(opts.dir, "sessions.jsonl"),
      chains: join(opts.dir, "chains"),
      errors: join(opts.dir, "witness-errors.jsonl"),
    };
    mkdirSync(this.paths.chains, { recursive: true });
    this.load();

    this.timer = setInterval(() => {
      if (this.lagging().length > 0) void this.checkpointNow();
    }, this.everySeconds * 1000);
    this.timer.unref();
  }

  private chainPath(sessionId: string): string {
    return join(this.paths.chains, `${sessionId}.jsonl`);
  }

  private chainFor(sessionId: string): Chain {
    const { records } = readChainFileOrEmpty(this.chainPath(sessionId));
    return Chain.fromRecords(records, this.chainOptions(sessionId));
  }

  private chainOptions(sessionId: string) {
    return {
      sessionId,
      agent: { ...AGENT },
      kid: this.kid,
      privateKey: this.privateKey,
      iss: this.issuer,
      now: () => this.clock().toISOString(),
    };
  }

  private load(): void {
    for (const t of readJsonl<{ iss: string; jti: string; token_salt: string }>(this.paths.tokens)) {
      this.tokenSalts.set(`${t.iss}\n${t.jti}`, t.token_salt);
    }
    for (const r of readJsonl<ReceiptLine>(this.paths.receipts)) this.noteReceipt(r.witness, r.receipt);

    const sessions = readJsonl<SessionLine>(this.paths.sessions);
    const closedHeads = new Map<string, number>();
    let open: SessionLine | undefined;
    for (const s of sessions) {
      if (s.event === "open") open = s;
      else {
        closedHeads.set(s.session_id, s.count ?? 0);
        if (open?.session_id === s.session_id) open = undefined;
      }
    }
    for (const [sid, count] of closedHeads) {
      if (this.targets.some((t) => this.witnessedCount(t.config.name, sid) < count)) this.closed.set(sid, { count });
    }
    if (open !== undefined) {
      const chain = this.chainFor(open.session_id);
      // A crash between the store line and the chain line leaves a stored
      // record with no chain entry. Refuse to go on rather than reuse its count.
      const beyond = readJsonl<StoreLine>(this.paths.records).filter(
        (l) => l.session_id === open!.session_id && l.count > chain.length,
      );
      if (beyond.length > 0) {
        throw new IssuerRecordError(
          "store-inconsistent",
          `records.jsonl holds ${beyond.length} record(s) of session ${open.session_id} beyond its chain (${chain.length} entries); resolve before appending`,
        );
      }
      this.session = { id: open.session_id, period: open.period ?? "", chain };
    }
  }

  private noteReceipt(witness: string, r: WitnessReceipt): void {
    let m = this.witnessed.get(witness);
    if (m === undefined) this.witnessed.set(witness, (m = new Map()));
    const count = Number(r["count"]);
    const sid = String(r["session_id"]);
    const prev = m.get(sid);
    if (prev === undefined || count > prev.count) m.set(sid, { count, received_at: String(r["received_at"]) });
    this.lastWitnessedAny.set(witness, { session_id: sid, count, received_at: String(r["received_at"]) });
  }

  private witnessedCount(witness: string, sessionId: string): number {
    return this.witnessed.get(witness)?.get(sessionId)?.count ?? 0;
  }

  // Sessions with a head some witness has not covered: [session_id, head count].
  private lagging(): [string, number][] {
    const out: [string, number][] = [];
    for (const [sid, c] of this.closed) {
      if (this.targets.some((t) => this.witnessedCount(t.config.name, sid) < c.count)) out.push([sid, c.count]);
    }
    if (this.session !== null && this.session.chain.length > 0) {
      const { id, chain } = this.session;
      if (this.targets.some((t) => this.witnessedCount(t.config.name, id) < chain.length)) out.push([id, chain.length]);
    }
    return out;
  }

  private openSession(now: Date): void {
    const prev = this.session;
    if (prev !== null && prev.chain.length > 0) {
      const head = entryHashOfCanonical(jcsBytes(contentOf(prev.chain.last!)));
      appendJsonl(this.paths.sessions, {
        event: "close",
        session_id: prev.id,
        at: now.toISOString(),
        count: prev.chain.length,
        last_entry_hash: head,
      } satisfies SessionLine);
      this.closed.set(prev.id, { count: prev.chain.length, chain: prev.chain });
    }
    const id = randomUUID();
    const period = utcDay(now);
    appendJsonl(this.paths.sessions, { event: "open", session_id: id, period, at: now.toISOString() } satisfies SessionLine);
    this.session = { id, period, chain: new Chain(this.chainOptions(id)) };
    if (prev !== null && prev.chain.length > 0) {
      // The previous day's last head goes to the witnesses now, not at the
      // next timer tick. Started before the link record is written, so this
      // round sends only the closed session (the new one is still empty).
      void this.checkpointNow();
      const link: LinkRecord = {
        type: "link",
        prev_session_id: prev.id,
        prev_count: prev.chain.length,
        prev_last_entry_hash: entryHashOfCanonical(jcsBytes(contentOf(prev.chain.last!))),
      };
      this.write(link, now);
    }
  }

  private write(record: StoredRecord, now: Date): AppendResult {
    const s = this.session!;
    const salt = newSalt();
    const commitment = commitmentOf(salt, record);
    let tokenTag: string | undefined;
    const jti = (record as { jti?: unknown }).jti;
    if (typeof jti === "string") {
      const iss = this.issuer;
      const k = `${iss}\n${jti}`;
      let ts = this.tokenSalts.get(k);
      if (ts === undefined) {
        ts = this.demoLabel !== null ? demoTokenSalt(this.demoLabel, iss, jti) : newSalt();
        appendJsonl(this.paths.tokens, { iss, jti, token_salt: ts });
        this.tokenSalts.set(k, ts);
      }
      tokenTag = tokenTagOf(iss, jti, ts);
    }
    const signed = s.chain.append(
      {
        type: "tool_call",
        outcome: "executed",
        tool_name: TOOL_NAME_PREFIX + record.type,
        args_hash: commitment,
        ...(tokenTag !== undefined ? { result_hash: tokenTag } : {}),
      },
      now.toISOString(),
    );
    const entryHash = entryHashOfCanonical(jcsBytes(contentOf(signed)));
    const line: StoreLine = {
      session_id: s.id,
      count: s.chain.length,
      entry_hash: entryHash,
      commitment,
      salt,
      ...(tokenTag !== undefined ? { token_tag: tokenTag } : {}),
      record,
    };
    // Store first, then chain: a crash between the two never loses a record
    // (load() refuses to continue until it is resolved).
    appendJsonl(this.paths.records, line);
    appendRecordLine(this.chainPath(s.id), signed);
    return { entryHash, count: s.chain.length, session_id: s.id, commitment };
  }

  // Writes one record to local disk and returns. Never waits on the network:
  // checkpoints run in the background, and a witness failure never loses a
  // record (it is retried on the next checkpoint).
  append(input: IssuerRecord): AppendResult {
    if (this.closedHandle) throw new IssuerRecordError("bad-option", "this handle is closed");
    const record = normalizeRecord(input);
    const iss = (record as { iss?: unknown }).iss;
    if (iss !== undefined && iss !== this.issuer) {
      throw new IssuerRecordError("wrong-issuer", `record iss ${String(iss)} is not this adapter's issuer ${this.issuer}`);
    }
    const now = this.clock();
    if (this.session === null || this.session.period !== utcDay(now)) this.openSession(now);
    const r = this.write(record, now);
    if (++this.sinceCheckpoint >= this.everyRecords) void this.checkpointNow();
    return r;
  }

  // Sends the head of every session some witness has not covered to every
  // witness that lags on it. Resolves when the round (and any round asked for
  // while it ran) is done. Never rejects.
  checkpointNow(): Promise<void> {
    if (this.inflight !== null) {
      this.again = true;
      return this.inflight;
    }
    this.inflight = (async () => {
      do {
        this.again = false;
        this.sinceCheckpoint = 0;
        await this.round();
      } while (this.again);
    })().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  private async round(): Promise<void> {
    for (const [sid, count] of this.lagging()) {
      let chain: Chain;
      if (this.session?.id === sid) chain = this.session.chain;
      else {
        const c = this.closed.get(sid)!;
        chain = c.chain ?? (c.chain = this.chainFor(sid));
      }
      if (chain.length < count) continue;
      // Sign once per session per round over the head as it is now: the same
      // checkpoint goes to every witness that lags on it.
      const cp = chain.checkpoint(this.clock().toISOString());
      await Promise.all(
        this.targets
          .filter((t) => this.witnessedCount(t.config.name, sid) < cp.count)
          .map(async (t) => {
            const fail = (error: string) => {
              const f: WitnessFailure = { at: this.clock().toISOString(), session_id: sid, count: cp.count, error };
              t.failures.push(f);
              if (t.failures.length > 20) t.failures.shift();
              t.failuresTotal++;
              try {
                appendJsonl(this.paths.errors, { witness: t.config.name, ...f });
              } catch {
                /* the failure is still in status() */
              }
            };
            const out = await witnessCheckpoint(cp, this.publicKey, t.target);
            if (out.receipt === null) return fail(out.error);
            // A receipt counts only once the issuer holds its own copy: if the
            // write fails, the head stays unwitnessed and is sent again.
            try {
              appendJsonl(this.paths.receipts, { witness: t.config.name, receipt: out.receipt } satisfies ReceiptLine);
            } catch {
              return fail("receipt_store_failed");
            }
            this.noteReceipt(t.config.name, out.receipt);
          }),
      );
      const c = this.closed.get(sid);
      if (c !== undefined && !this.targets.some((t) => this.witnessedCount(t.config.name, sid) < c.count)) {
        this.closed.delete(sid);
      }
    }
  }

  status(): IssuerRecordsStatus {
    const spans = (name: string): UnwitnessedSpan[] => {
      const out: UnwitnessedSpan[] = [];
      const add = (sid: string, chain: Chain) => {
        const w = this.witnessedCount(name, sid);
        if (w >= chain.length) return;
        const all = chain.all();
        out.push({
          session_id: sid,
          from_count: w + 1,
          to_count: chain.length,
          from_ts: all[w]!.ts,
          to_ts: all[chain.length - 1]!.ts,
        });
      };
      for (const [sid, c] of this.closed) add(sid, c.chain ?? (c.chain = this.chainFor(sid)));
      if (this.session !== null) add(this.session.id, this.session.chain);
      return out;
    };
    return {
      session_id: this.session?.id ?? null,
      count: this.session?.chain.length ?? 0,
      kid: this.kid,
      witnesses: this.targets.map((t) => ({
        name: t.config.name,
        base_url: t.target.baseUrl,
        last_witnessed: this.lastWitnessedAny.get(t.config.name) ?? null,
        unwitnessed: spans(t.config.name),
        failures: [...t.failures],
        failures_total: t.failuresTotal,
      })),
    };
  }

  // Builds the proof bundle for one token: each of its records with its salt,
  // the records its issuance relied on, and for each such record a window of
  // its session's chain, from the record to the first head after it covered by
  // `require` witnesses (or to the session's current head when no such head
  // exists yet), with every stored receipt in that window. Windows in one
  // session that overlap or touch are merged. Never includes another record's
  // content or salt.
  //
  // At the default checkpoint settings a window is at most about 1,000
  // entries (or 300 s of records), whatever the issuer's volume, so a proof's
  // size grows with the token's own records, not with the stretch of the day
  // they span. The cost, stated in proof.ts: between windows the reviewer sees
  // no chain, so "no entry of this token is left out" holds within the
  // windows shown only.
  prove(q: { iss: string; jti: string }): IssuerProofBundle {
    if (q.iss !== this.issuer) throw new IssuerRecordError("unknown-token", `this adapter keeps records for iss ${this.issuer}, not ${q.iss}`);
    const lines = readJsonl<StoreLine>(this.paths.records);
    const mine = lines.filter((l) => (l.record as { jti?: unknown }).jti === q.jti);
    const issuance = mine.filter((l) => l.record.type === "issuance");
    if (issuance.length === 0) throw new IssuerRecordError("unknown-token", `no issuance record for iss ${q.iss} jti ${q.jti}`);
    const relied = new Set(issuance.flatMap((l) => (l.record as { relied_on: string[] }).relied_on));
    const picked = new Map<string, StoreLine>();
    for (const l of mine) picked.set(`${l.session_id}#${l.count}`, l);
    for (const l of lines) if (relied.has(l.commitment)) picked.set(`${l.session_id}#${l.count}`, l);
    const tokenSalt = this.tokenSalts.get(`${q.iss}\n${q.jti}`);
    if (tokenSalt === undefined) throw new IssuerRecordError("store-inconsistent", `tokens.jsonl has no salt for jti ${q.jti}`);

    const receipts = readJsonl<ReceiptLine>(this.paths.receipts);
    const bySession = new Map<string, StoreLine[]>();
    for (const l of picked.values()) {
      const a = bySession.get(l.session_id) ?? [];
      a.push(l);
      bySession.set(l.session_id, a);
    }
    const segments: ProofSegment[] = [];
    for (const [sid, ls] of bySession) {
      ls.sort((a, b) => a.count - b.count);
      const entriesAll = readChainFileOrEmpty(this.chainPath(sid)).records;
      const head = entriesAll.length;
      const sessionReceipts = receipts.filter((r) => r.receipt["session_id"] === sid && r.receipt["kid"] === this.kid);
      // Per witness, the counts it holds a receipt for, ascending.
      const held = this.targets.map((t) =>
        sessionReceipts
          .filter((r) => r.witness === t.config.name)
          .map((r) => Number(r.receipt["count"]))
          .filter((c) => c >= 1 && c <= head)
          .sort((a, b) => a - b),
      );
      // A record's window ends at the require-th smallest, over the witnesses,
      // of each witness's first receipt at or after the record.
      const endFor = (count: number): number => {
        const firsts: number[] = [];
        for (const counts of held) {
          const c = counts.find((x) => x >= count);
          if (c !== undefined) firsts.push(c);
        }
        firsts.sort((a, b) => a - b);
        return firsts.length >= this.require ? firsts[this.require - 1]! : head;
      };
      // One window per record, merged where they overlap or touch.
      const wins: { start: number; end: number; lines: StoreLine[] }[] = [];
      for (const l of ls) {
        const end = Math.max(endFor(l.count), l.count);
        const last = wins[wins.length - 1];
        if (last !== undefined && l.count <= last.end + 1) {
          last.end = Math.max(last.end, end);
          last.lines.push(l);
        } else {
          wins.push({ start: l.count, end, lines: [l] });
        }
      }
      for (const w of wins) {
        segments.push({
          session_id: sid,
          start_count: w.start,
          end_count: w.end,
          records: w.lines.map((l) => ({ count: l.count, salt: l.salt, record: l.record })),
          entries: entriesAll.slice(w.start - 1, w.end) as SignedRecord[],
          receipts: sessionReceipts
            .map((r) => r.receipt)
            .filter((r) => Number(r["count"]) >= w.start && Number(r["count"]) <= w.end),
        });
      }
    }
    segments.sort(
      (a, b) =>
        (a.entries[0]?.ts ?? "").localeCompare(b.entries[0]?.ts ?? "") ||
        a.session_id.localeCompare(b.session_id) ||
        a.start_count - b.start_count,
    );
    return {
      v: PROOF_VERSION,
      iss: q.iss,
      jti: q.jti,
      kid: this.kid,
      issuer_key: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(this.publicKey) },
      token_salt: tokenSalt,
      made_at: this.clock().toISOString(),
      segments,
    };
  }

  // For the issuer or an auditor it lets in: every session after the first
  // starts with a link record naming the previous session's last head, and
  // that link's commitment is the one in the chain.
  checkContinuity(): { ok: boolean; sessions: number; breaks: string[] } {
    const sessions = readJsonl<SessionLine>(this.paths.sessions).filter((s) => s.event === "open");
    const lines = readJsonl<StoreLine>(this.paths.records);
    const breaks: string[] = [];
    for (let i = 1; i < sessions.length; i++) {
      const prevId = sessions[i - 1]!.session_id;
      const id = sessions[i]!.session_id;
      const prev = readChainFileOrEmpty(this.chainPath(prevId)).records;
      const cur = readChainFileOrEmpty(this.chainPath(id)).records;
      if (prev.length === 0) continue;
      const first = cur[0];
      const store = lines.find((l) => l.session_id === id && l.count === 1);
      if (first === undefined || store === undefined || store.record.type !== "link") {
        breaks.push(`session ${id} does not start with a link record`);
        continue;
      }
      const link = store.record as LinkRecord;
      const head = entryHashOfCanonical(jcsBytes(contentOf(prev[prev.length - 1]!)));
      if (
        link.prev_session_id !== prevId ||
        link.prev_count !== prev.length ||
        link.prev_last_entry_hash !== head ||
        (first.event as { args_hash?: string }).args_hash !== commitmentOf(store.salt, link)
      ) {
        breaks.push(`session ${id}: its link record does not name ${prevId}'s last head`);
      }
    }
    return { ok: breaks.length === 0, sessions: sessions.length, breaks };
  }

  // Stops the timer and sends a last checkpoint. Records written before close
  // are kept whatever the witnesses answer.
  async close(): Promise<void> {
    this.closedHandle = true;
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
    await this.checkpointNow();
  }
}

export function openIssuerRecords(opts: IssuerRecordsOptions): IssuerRecords {
  return new IssuerRecords(opts);
}
