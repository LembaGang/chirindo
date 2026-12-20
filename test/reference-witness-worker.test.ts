// examples/reference-witness-worker: the Worker's fetch handler with its D1
// store, served on loopback and driven by the existing witness client and
// issuer-records adapter. D1 is replaced by a small in-memory fake that
// answers exactly the four statements the worker exports (SQL), so a changed
// statement fails here rather than at deploy time. No Cloudflare account,
// no network beyond 127.0.0.1, nothing deployed.

import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import worker, { SQL, type D1Database, type D1PreparedStatement, type Env } from "../examples/reference-witness-worker/worker.js";
import { generateWitnessJwk, importWitnessKey } from "../src/reference-witness/core.js";
import { serveHandler, startReferenceWitness } from "../src/reference-witness/node.js";
import { openIssuerRecords, verifyIssuerProof } from "../src/issuer-records/index.js";
import { collectReceiptsFromWitness } from "../src/witness.js";
import { rfc7638Thumbprint } from "../src/vendor/recorder/index.js";
import { cleanupTmpDir, makeTmpDir } from "./helpers.js";
import { ISS, testClock, writeToken } from "./issuer-records-helpers.js";

interface Row {
  kid: string;
  session_id: string;
  count: number;
  last_entry_hash: string;
  receipt: string;
}

// Answers the worker's four statements over an array, with SQLite's
// semantics for them (primary key, INSERT OR IGNORE, ORDER BY, LIMIT).
class FakeD1 implements D1Database {
  rows: Row[] = [];
  seen: string[] = [];
  prepare(sql: string): D1PreparedStatement {
    this.seen.push(sql);
    let args: unknown[] = [];
    const rows = this.rows;
    const same = (r: Row, a: unknown[]) => r.kid === a[0] && r.session_id === a[1] && r.count === a[2];
    const stmt: D1PreparedStatement = {
      bind: (...values: unknown[]) => {
        args = values;
        return stmt;
      },
      first: async <T,>() => {
        if (sql === SQL.get) {
          const r = rows.find((x) => same(x, args) && x.last_entry_hash === args[3]);
          return (r === undefined ? null : { receipt: r.receipt }) as T | null;
        }
        if (sql === SQL.otherHead) {
          return (rows.some((x) => same(x, args) && x.last_entry_hash !== args[3]) ? { x: 1 } : null) as T | null;
        }
        throw new Error(`unexpected first(): ${sql}`);
      },
      all: async <T,>() => {
        if (sql !== SQL.list) throw new Error(`unexpected all(): ${sql}`);
        const [kid, sid, c, h, limit] = args as [string, string, number, string, number];
        const results = rows
          .filter((r) => r.kid === kid && r.session_id === sid && (r.count > c || (r.count === c && r.last_entry_hash > h)))
          .sort((x, y) => x.count - y.count || (x.last_entry_hash < y.last_entry_hash ? -1 : x.last_entry_hash > y.last_entry_hash ? 1 : 0))
          .slice(0, limit)
          .map((r) => ({ receipt: r.receipt }));
        return { results: results as T[] };
      },
      run: async () => {
        if (sql !== SQL.insert) throw new Error(`unexpected run(): ${sql}`);
        const [kid, session_id, count, last_entry_hash, receipt] = args as [string, string, number, string, string];
        if (typeof count !== "number") throw new Error("count must be bound as a number");
        if (rows.some((r) => r.kid === kid && r.session_id === session_id && r.count === count && r.last_entry_hash === last_entry_hash)) {
          return { meta: { changes: 0 } };
        }
        rows.push({ kid, session_id, count, last_entry_hash, receipt });
        return { meta: { changes: 1 } };
      },
    };
    return stmt;
  }
}

const dirs: string[] = [];
const closers: (() => Promise<void>)[] = [];
afterEach(async () => {
  for (const c of closers.splice(0)) await c().catch(() => {});
  for (const d of dirs.splice(0)) cleanupTmpDir(d);
});

async function serveWorker(env: Env) {
  const served = await serveHandler((req) => worker.fetch(req, env));
  closers.push(served.close);
  return served;
}

describe("reference witness Worker (D1)", () => {
  it("countersigns into D1 and, beside a Node reference witness, carries an issuer to a require 2 proof that verifies OK", async () => {
    const jwk = await generateWitnessJwk();
    const db = new FakeD1();
    const served = await serveWorker({ DB: db, WITNESS_NAME: "worker.example", WITNESS_PRIVATE_JWK: JSON.stringify(jwk) });
    const key = await importWitnessKey(jwk);
    const node = await startReferenceWitness({ name: "node.example" });
    closers.push(node.close);

    const dir = makeTmpDir("ref-witness-worker-");
    dirs.push(dir);
    const h = openIssuerRecords({
      dir,
      issuer: ISS,
      witnesses: [
        { baseUrl: node.url, name: node.name, pinnedKey: node.publicKeyHex },
        { baseUrl: served.url, name: "worker.example", pinnedKey: key.publicKeyHex },
      ],
      require: 2,
      checkpointEvery: { records: 1_000_000, seconds: 3600 },
      now: testClock().now,
    });
    closers.push(() => h.close());
    writeToken(h, "jti-w", ["3.00"]);
    await h.checkpointNow();
    await h.checkpointNow(); // nothing new: no second row anywhere
    expect(db.rows).toHaveLength(1);
    expect(db.rows[0]!.count).toBe(4);
    expect(new Set(db.seen)).toEqual(new Set([SQL.get, SQL.otherHead, SQL.insert]));

    const r = await verifyIssuerProof(h.prove({ iss: ISS, jti: "jti-w" }), {
      witnessKeys: [
        { name: node.name, publicKeyHex: node.publicKeyHex, baseUrl: node.url },
        { name: "worker.example", publicKeyHex: key.publicKeyHex, baseUrl: served.url },
      ],
      require: 2,
      issuerKeyThumbprint: rfc7638Thumbprint(h.publicKey),
    });
    expect(r.verdict, JSON.stringify(r.checks, null, 1)).toBe("OK");
    expect(db.seen).toContain(SQL.list);
  });

  it("a resubmitted head is one row; a second head is a fork row; the listing reads them back in order", async () => {
    const jwk = await generateWitnessJwk("key_worker_v1");
    const db = new FakeD1();
    const served = await serveWorker({ DB: db, WITNESS_NAME: "worker.example", WITNESS_PRIVATE_JWK: JSON.stringify(jwk) });
    const { generateKeyPair, jcsBytes, publicKeyBase64Url, signEd25519, RECORD_VERSION } = await import("../src/vendor/recorder/index.js");
    const { privateKey, publicKey } = generateKeyPair();
    const kid = rfc7638Thumbprint(publicKey);
    const send = async (hash: string) => {
      const c = { v: RECORD_VERSION, type: "checkpoint", session_id: "s", count: 2, last_entry_hash: hash, ts: "2026-12-20T10:00:00.000Z", kid };
      const res = await fetch(`${served.url}/v1/witness/checkpoints`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ checkpoint: { ...c, sig: signEd25519(privateKey, jcsBytes(c)) }, public_key_jwk: { kty: "OKP", crv: "Ed25519", x: publicKeyBase64Url(publicKey) } }),
      });
      return { status: res.status, body: (await res.json()) as Record<string, string> };
    };
    const a = await send("sha256:" + "b".repeat(64));
    const again = await send("sha256:" + "b".repeat(64));
    const fork = await send("sha256:" + "a".repeat(64));
    expect([a.status, again.status, fork.status]).toEqual([201, 200, 201]);
    expect(again.body).toEqual(a.body);
    expect([a.body["fork"], fork.body["fork"], a.body["public_key_id"]]).toEqual(["false", "true", "key_worker_v1"]);
    expect(db.rows).toHaveLength(2);
    const listed = await collectReceiptsFromWitness(served.url, kid, "s");
    expect(listed.ok && listed.receipts.map((r) => (r as Record<string, string>)["last_entry_hash"]!.slice(7, 8))).toEqual(["a", "b"]);
  });

  it("a missing or broken key answers 503 and signs nothing", async () => {
    const served = await serveWorker({ DB: new FakeD1(), WITNESS_NAME: "worker.example", WITNESS_PRIVATE_JWK: "{}" });
    const res = await fetch(`${served.url}/v5/keys`);
    expect([res.status, await res.json()]).toEqual([503, { error: "witness_unavailable" }]);
  });
});

describe("reference witness Worker: bundling", () => {
  it("bundles for a neutral (non-Node) platform with no node: import, as wrangler would need", async () => {
    // esbuild is the bundler wrangler uses; it is installed here through tsx.
    const { buildSync } = await import("esbuild");
    const out = buildSync({
      entryPoints: [fileURLToPath(new URL("../examples/reference-witness-worker/worker.ts", import.meta.url))],
      bundle: true,
      format: "esm",
      platform: "neutral",
      write: false,
      logLevel: "silent",
    });
    const text = out.outputFiles[0]!.text;
    expect(text).toContain("witness.checkpoint/1");
    expect(text).not.toMatch(/["']node:/);
  });
});
