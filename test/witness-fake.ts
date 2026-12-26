// A small witness for tests of what the command does with its answers: pages of any size,
// waits it asks for, accounts and what was asked. It signs like an older witness (no
// extends_count) and checks nothing. Its key is made per run.

import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { jcsBytes } from "../src/vendor/recorder/index.js";
import type { WitnessReceipt } from "../src/witness.js";

export interface Asked {
  method: string;
  path: string;
  after: string | null;
  auth: string | undefined;
  at: number;
}

export interface FakeWitness {
  url: string;
  opts: { url: string; key: string; name: string };
  rows: WitnessReceipt[];
  asked: Asked[];
  pageSize: number;
  // Answers a request in the witness's place.
  instead: ((q: Asked) => { status: number; body: unknown; headers?: Record<string, string> } | undefined) | undefined;
  sign(kid: string, session: string, count: number, root: string, at?: string): WitnessReceipt;
  // Any receipt under the witness's key, one that no honest witness would sign too.
  signed(r: Record<string, string>): WitnessReceipt;
  // The receipt lists asked for since the last call.
  lists(): (string | null)[];
  close(): void;
}

export async function startFakeWitness(name = "headlessoracle.com"): Promise<FakeWitness> {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const key = Buffer.from((publicKey.export({ format: "jwk" }) as { x: string }).x, "base64url").toString("hex");
  let seen = 0;
  const server = createServer((q, a) => {
    const chunks: Buffer[] = [];
    q.on("data", (c) => chunks.push(c));
    q.on("end", () => {
      const u = new URL(q.url!, "http://x");
      const p = u.searchParams;
      const ask: Asked = { method: q.method!, path: u.pathname, after: p.get("after"), auth: q.headers.authorization ?? (q.headers["x-oracle-key"] as string | undefined), at: Date.now() };
      w.asked.push(ask);
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        a.writeHead(status, { "content-type": "application/json", ...headers });
        a.end(JSON.stringify(body));
      };
      const other = w.instead?.(ask);
      if (other !== undefined) return send(other.status, other.body, other.headers);
      const mine = (kid: string, session: string) => w.rows.filter((r) => r["kid"] === kid && r["session_id"] === session);
      if (q.method === "GET" && u.pathname === "/v1/witness/checkpoints") {
        const [count, hash] = [/^\d+/.exec(ask.after ?? "0:")![0], (ask.after ?? "0:").replace(/^\d+:/, "")];
        const rest = mine(p.get("kid")!, p.get("session_id")!)
          .sort((x, y) => Number(x["count"]) - Number(y["count"]) || (x["last_entry_hash"]! < y["last_entry_hash"]! ? -1 : 1))
          .filter((r) => Number(r["count"]) > Number(count) || (r["count"] === count && r["last_entry_hash"]! > hash));
        const page = rest.slice(0, w.pageSize);
        return send(200, { receipts: page, ...(rest.length > page.length ? { next_after: `${page.at(-1)!["count"]}:${page.at(-1)!["last_entry_hash"]}` } : {}) });
      }
      if (q.method !== "POST") return send(404, { error: "none" });
      const { checkpoint: c } = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      const old = mine(c.kid, c.session_id).find((r) => r["count"] === String(c.count) && r["last_entry_hash"] === c.last_entry_hash);
      if (old !== undefined) return send(200, old);
      const r = w.sign(c.kid, c.session_id, c.count, c.last_entry_hash);
      w.rows.push(r);
      send(201, r);
    });
  });
  const w: FakeWitness = {
    url: "",
    opts: { url: "", key, name },
    rows: [],
    asked: [],
    pageSize: 500,
    instead: undefined,
    sign(kid, session, count, root, at = new Date().toISOString()) {
      const r = { type: "witness.checkpoint/1", witness: name, received_at: at, kid, session_id: session, count: String(count), last_entry_hash: root, checkpoint_ts: at, checkpoint_sha256: `sha256:${createHash("sha256").update(root).digest("hex")}`, fork: "false", public_key_id: "key_2026_v1" };
      return w.signed(r);
    },
    signed(r) {
      return { ...r, signature: sign(null, jcsBytes(r), privateKey).toString("hex") };
    },
    lists() {
      const all = w.asked.filter((q) => q.method === "GET" && q.path === "/v1/witness/checkpoints").map((q) => q.after);
      const fresh = all.slice(seen);
      seen = all.length;
      return fresh;
    },
    close() {
      server.closeAllConnections();
      server.close();
    },
  };
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  w.url = w.opts.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return w;
}
