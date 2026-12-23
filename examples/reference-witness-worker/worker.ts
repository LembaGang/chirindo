// The reference witness as a Cloudflare Worker, storing receipts in D1.
//
// The witness logic is the same library `chirindo witness-serve` runs
// (src/reference-witness/core.ts); only the store differs. Inside this
// repository the library is imported by relative path. In your own project,
// install @headlessoracle/chirindo and import from
// "@headlessoracle/chirindo/reference-witness" instead.
//
// Bindings (see wrangler.toml.example):
//   DB                   a D1 database created from schema.sql
//   WITNESS_NAME         the receipts' `witness` member, e.g. your domain
//   WITNESS_PRIVATE_JWK  secret: the private JWK `chirindo witness-serve`
//                        writes to <data>/witness-key.private.jwk
//   WITNESS_HANDOVERS    optional: a JSON list of the changes of that key so far
//
// Nothing here has been deployed by this repository; it is a template.

import {
  createReferenceWitness,
  identityOf,
  importWitnessKey,
  isAfter,
  type CheckpointIdentity,
  type Receipt,
  type WitnessHandler,
  type WitnessStore,
} from "../../src/reference-witness/core.js";

// The parts of the D1 binding this file uses, so it needs no Workers types.
export interface D1Result<T> {
  results: T[];
}
export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run(): Promise<{ meta: { changes: number } }>;
}
export interface D1Database {
  prepare(sql: string): D1PreparedStatement;
}

export interface Env {
  DB: D1Database;
  WITNESS_NAME: string;
  WITNESS_PRIVATE_JWK: string;
  WITNESS_HANDOVERS?: string;
}

// The statements, exported so a test can check each one is bound as intended.
export const SQL = {
  get: "SELECT receipt FROM receipts WHERE kid = ?1 AND session_id = ?2 AND count = ?3 AND last_entry_hash = ?4",
  otherHead:
    "SELECT 1 AS x FROM receipts WHERE kid = ?1 AND session_id = ?2 AND count = ?3 AND last_entry_hash <> ?4 LIMIT 1",
  insert:
    "INSERT OR IGNORE INTO receipts (kid, session_id, count, last_entry_hash, receipt) VALUES (?1, ?2, ?3, ?4, ?5)",
  latest:
    "SELECT receipt FROM receipts WHERE kid = ?1 AND session_id = ?2 ORDER BY count DESC, last_entry_hash DESC LIMIT 1",
  // One statement, so that two versions of a witness log can't both be stored.
  insertAfter:
    "INSERT OR IGNORE INTO receipts (kid, session_id, count, last_entry_hash, receipt) SELECT ?1, ?2, ?3, ?4, ?5 WHERE COALESCE((SELECT MAX(count) FROM receipts WHERE kid = ?1 AND session_id = ?2), 0) = ?6",
  list:
    "SELECT receipt FROM receipts WHERE kid = ?1 AND session_id = ?2 AND (count > ?3 OR (count = ?3 AND last_entry_hash > ?4)) ORDER BY count, last_entry_hash LIMIT ?5",
} as const;

export class D1WitnessStore implements WitnessStore {
  constructor(private readonly db: D1Database) {}

  async get(id: CheckpointIdentity): Promise<Receipt | null> {
    const row = await this.db.prepare(SQL.get).bind(id.kid, id.session_id, id.count, id.last_entry_hash).first<{ receipt: string }>();
    return row === null ? null : (JSON.parse(row.receipt) as Receipt);
  }

  async hasOtherHead(id: CheckpointIdentity): Promise<boolean> {
    const row = await this.db.prepare(SQL.otherHead).bind(id.kid, id.session_id, id.count, id.last_entry_hash).first();
    return row !== null;
  }

  async insert(receipt: Receipt): Promise<{ receipt: Receipt; created: boolean }> {
    const id = identityOf(receipt);
    const res = await this.db
      .prepare(SQL.insert)
      .bind(id.kid, id.session_id, id.count, id.last_entry_hash, JSON.stringify(receipt))
      .run();
    if (res.meta.changes === 1) return { receipt, created: true };
    const stored = await this.get(id);
    if (stored === null) throw new Error("insert ignored but no row found");
    return { receipt: stored, created: false };
  }

  async latest(kid: string, sessionId: string): Promise<Receipt | null> {
    const row = await this.db.prepare(SQL.latest).bind(kid, sessionId).first<{ receipt: string }>();
    return row === null ? null : (JSON.parse(row.receipt) as Receipt);
  }

  async insertAfter(receipt: Receipt, after: number): Promise<{ receipt: Receipt; created: boolean } | null> {
    const id = identityOf(receipt);
    const res = await this.db
      .prepare(SQL.insertAfter)
      .bind(id.kid, id.session_id, id.count, id.last_entry_hash, JSON.stringify(receipt), after)
      .run();
    if (res.meta.changes === 1) return { receipt, created: true };
    const stored = await this.get(id);
    return stored === null ? null : { receipt: stored, created: false };
  }

  async list(kid: string, sessionId: string, after: { count: number; hash: string } | null, limit: number): Promise<Receipt[]> {
    const { results } = await this.db
      .prepare(SQL.list)
      .bind(kid, sessionId, after?.count ?? -1, after?.hash ?? "", limit)
      .all<{ receipt: string }>();
    // The query already orders and filters; isAfter guards a store that
    // compares strings differently from the library.
    return results.map((r) => JSON.parse(r.receipt) as Receipt).filter((r) => isAfter(r, after));
  }
}

// The key is imported once per isolate, not on every request.
let cached: { secret: string; name: string; handovers: string; handler: WitnessHandler } | null = null;

async function handlerFor(env: Env): Promise<WitnessHandler> {
  const handovers = env.WITNESS_HANDOVERS ?? "[]";
  if (cached !== null && cached.secret === env.WITNESS_PRIVATE_JWK && cached.name === env.WITNESS_NAME && cached.handovers === handovers) return cached.handler;
  const key = await importWitnessKey(JSON.parse(env.WITNESS_PRIVATE_JWK));
  const handler = createReferenceWitness({ name: env.WITNESS_NAME, key, store: new D1WitnessStore(env.DB), handovers: JSON.parse(handovers) as Receipt[] });
  cached = { secret: env.WITNESS_PRIVATE_JWK, name: env.WITNESS_NAME, handovers, handler };
  return handler;
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    let handler: WitnessHandler;
    try {
      handler = await handlerFor(env);
    } catch {
      // A missing or broken key or name: never a receipt, never the reason.
      return new Response(JSON.stringify({ error: "witness_unavailable" }), {
        status: 503,
        headers: { "content-type": "application/json" },
      });
    }
    return handler(req);
  },
};
