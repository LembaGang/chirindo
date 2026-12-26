// The reference witness under Node: a file-backed store, a key kept in the
// data directory, and a node:http server around the runtime-neutral handler
// in ./core.ts. `chirindo witness-serve` is a thin CLI over startReferenceWitness.
//
// The data directory holds three files:
//   witness-key.private.jwk  the signing key (mode 0600). Never share it.
//   witness-key.jwk          the public key with its kid, to hand to issuers
//                            and verifiers (it pins the key and its key id).
//   witness.json             the witness name, key id and public key, fixed
//                            at first start so receipts never change name.
//   receipts.ndjson          every receipt, one line each, append-only.

import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { join, resolve } from "node:path";
import {
  DEFAULT_REFERENCE_KEY_ID,
  MAX_BODY_BYTES,
  MemoryWitnessStore,
  createReferenceWitness,
  generateWitnessJwk,
  identityKey,
  identityOf,
  importWitnessKey,
  type Receipt,
  type WitnessHandler,
  type WitnessKey,
  type WitnessStore,
} from "./core.js";

export const PRIVATE_KEY_FILE = "witness-key.private.jwk";
export const PUBLIC_KEY_FILE = "witness-key.jwk";
export const CONFIG_FILE = "witness.json";
export const RECEIPTS_FILE = "receipts.ndjson";
const HANDOVERS_FILE = "handovers.json";
export const DEFAULT_REFERENCE_NAME = "reference-witness.invalid";

const HOP_HEADERS = new Set(["host", "connection", "keep-alive", "transfer-encoding", "content-length", "upgrade", "expect"]);

// A witness log's receipts carry these as well.
const LOG_MEMBERS = ["extends_count", "extends_receipt_sha256"];
const RECEIPT_MEMBERS =
  "checkpoint_sha256,checkpoint_ts,count,fork,kid,last_entry_hash,public_key_id,received_at,session_id,signature,type,witness";

// Receipts kept in one append-only NDJSON file and indexed in memory. Each
// receipt is written to disk before it is answered, so a receipt a client
// holds is always on disk. One process per data directory.
export class FileWitnessStore extends MemoryWitnessStore implements WitnessStore {
  readonly path: string;

  constructor(path: string) {
    super();
    this.path = path;
    if (!existsSync(path)) return;
    const lines = readFileSync(path, "utf8").split("\n");
    for (let i = 0; i < lines.length; i++) {
      const t = lines[i]!.trim();
      if (t.length === 0) continue;
      let r: unknown;
      try {
        r = JSON.parse(t);
      } catch (e) {
        throw new Error(`${path} line ${i + 1} is not JSON (${(e as Error).message}); refusing to start rather than lose receipts`);
      }
      if (
        typeof r !== "object" ||
        r === null ||
        Array.isArray(r) ||
        Object.keys(r).filter((k) => !LOG_MEMBERS.includes(k)).sort().join(",") !== RECEIPT_MEMBERS ||
        !Object.values(r).every((v) => typeof v === "string")
      ) {
        throw new Error(`${path} line ${i + 1} is not a witness receipt; refusing to start`);
      }
      const receipt = r as Receipt;
      // A line written twice (it cannot be, but a hand edit could) is kept once.
      if (this.byId.has(identityKey(identityOf(receipt)))) continue;
      this.remember(receipt);
    }
  }

  protected override persist(receipt: Receipt): void {
    appendFileSync(this.path, JSON.stringify(receipt) + "\n", "utf8");
  }
}

export interface WitnessIdentityFiles {
  key: WitnessKey;
  name: string;
  privateKeyPath: string;
  publicKeyPath: string;
  created: boolean;
}

// Load the witness's key and name from `dir`, creating them on first use.
// A name or key id that differs from the one fixed at first start is refused:
// receipts already issued carry the old one.
export async function loadOrCreateWitnessIdentity(
  dir: string,
  opts: { name?: string; keyId?: string } = {},
): Promise<WitnessIdentityFiles> {
  mkdirSync(dir, { recursive: true });
  const privPath = join(dir, PRIVATE_KEY_FILE);
  const pubPath = join(dir, PUBLIC_KEY_FILE);
  const cfgPath = join(dir, CONFIG_FILE);
  let created = false;
  if (!existsSync(privPath)) {
    if (existsSync(join(dir, RECEIPTS_FILE))) {
      throw new Error(`${dir} holds receipts but no ${PRIVATE_KEY_FILE}; refusing to sign new receipts under a new key`);
    }
    const jwk = await generateWitnessJwk(opts.keyId ?? DEFAULT_REFERENCE_KEY_ID);
    writeFileSync(privPath, JSON.stringify(jwk, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
    try {
      chmodSync(privPath, 0o600);
    } catch {
      /* not supported on every filesystem */
    }
    created = true;
  }
  let priv: unknown;
  try {
    priv = JSON.parse(readFileSync(privPath, "utf8"));
  } catch (e) {
    throw new Error(`${privPath} is not readable JSON (${(e as Error).message})`);
  }
  const fixedKid = (priv as { kid?: unknown }).kid;
  if (opts.keyId !== undefined && typeof fixedKid === "string" && fixedKid !== opts.keyId) {
    throw new Error(`the key in ${privPath} has key id ${fixedKid}, not ${opts.keyId}`);
  }
  const key = await importWitnessKey(priv);

  let name = opts.name;
  if (existsSync(cfgPath)) {
    let cfg: { name?: unknown };
    try {
      cfg = JSON.parse(readFileSync(cfgPath, "utf8")) as { name?: unknown };
    } catch (e) {
      throw new Error(`${cfgPath} is not readable JSON (${(e as Error).message})`);
    }
    if (typeof cfg.name !== "string" || cfg.name.length === 0) throw new Error(`${cfgPath} has no name`);
    if (name !== undefined && name !== cfg.name) {
      throw new Error(`this witness is named ${cfg.name} (fixed in ${cfgPath} at first start), not ${name}`);
    }
    name = cfg.name;
  } else {
    name = name ?? DEFAULT_REFERENCE_NAME;
    writeFileSync(
      cfgPath,
      JSON.stringify({ name, key_id: key.keyId, public_key: key.publicKeyHex, created_at: new Date().toISOString() }, null, 2) + "\n",
      "utf8",
    );
  }
  writeFileSync(pubPath, JSON.stringify({ kty: "OKP", crv: "Ed25519", x: key.x, kid: key.keyId }) + "\n", "utf8");
  return { key, name, privateKeyPath: privPath, publicKeyPath: pubPath, created };
}

// Serve a Fetch-style handler on node:http. Bodies over `maxBodyBytes` are
// refused 400 bad_request without reading the rest.
export async function serveHandler(
  handler: WitnessHandler,
  opts: { port?: number; host?: string; maxBodyBytes?: number } = {},
): Promise<{ url: string; server: Server; close: () => Promise<void> }> {
  const host = opts.host ?? "127.0.0.1";
  const limit = opts.maxBodyBytes ?? MAX_BODY_BYTES;
  const tooLarge = (res: ServerResponse, req: IncomingMessage) => {
    res.writeHead(400, { "content-type": "application/json", "access-control-allow-origin": "*", connection: "close" });
    res.end(JSON.stringify({ error: "bad_request" }), () => req.socket.destroy());
  };
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let refused = false;
    req.on("data", (c: Buffer) => {
      if (refused) return;
      size += c.length;
      if (size > limit) {
        refused = true;
        tooLarge(res, req);
        return;
      }
      chunks.push(c);
    });
    req.on("error", () => {
      /* a client that hangs up needs no answer */
    });
    req.on("end", () => {
      if (refused) return;
      const hostHeader = req.headers.host ?? `${host}:${(server.address() as AddressInfo).port}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        // Hop-by-hop and framing headers describe the node:http connection,
        // not the request the handler sees; the body is already whole.
        if (HOP_HEADERS.has(k)) continue;
        if (typeof v === "string") headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(", "));
      }
      const method = req.method ?? "GET";
      const body = method === "GET" || method === "HEAD" ? null : Buffer.concat(chunks);
      let request: Request;
      try {
        request = new Request(`http://${hostHeader}${req.url ?? "/"}`, { method, headers, body });
      } catch {
        res.writeHead(400, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "bad_request" }));
        return;
      }
      handler(request).then(
        async (response) => {
          const out = Buffer.from(await response.arrayBuffer());
          const h: Record<string, string> = {};
          response.headers.forEach((v, k) => (h[k] = v));
          res.writeHead(response.status, h);
          res.end(out);
        },
        () => {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "internal_error" }));
        },
      );
    });
  });
  await new Promise<void>((ok, fail) => {
    server.once("error", fail);
    server.listen(opts.port ?? 0, host, () => {
      server.off("error", fail);
      ok();
    });
  });
  const port = (server.address() as AddressInfo).port;
  const shownHost = host.includes(":") ? `[${host}]` : host === "0.0.0.0" ? "127.0.0.1" : host;
  return {
    url: `http://${shownHost}:${port}`,
    server,
    close: () =>
      new Promise<void>((r) => {
        server.closeAllConnections();
        server.close(() => r());
      }),
  };
}

export interface RunningWitness {
  url: string;
  name: string;
  keyId: string;
  publicKeyHex: string;
  publicKeyPath: string | null; // null when no data directory is used
  store: WitnessStore;
  close: () => Promise<void>;
}

export interface StartReferenceWitnessOptions {
  // Data directory for the key, name and receipts. Without it, the key is
  // generated for this process only and receipts are kept in memory.
  dir?: string;
  name?: string;
  keyId?: string;
  port?: number;
  host?: string;
  now?: () => Date;
  // Changes of the key, oldest first. With `dir` they are read from <dir>/handovers.json.
  handovers?: readonly Receipt[];
}

// The key changes in a data directory. createReferenceWitness refuses them when the key
// beside them isn't the one that the last of them names.
function readHandovers(dir: string): Receipt[] {
  const path = join(dir, HANDOVERS_FILE);
  if (!existsSync(path)) return [];
  const v: unknown = JSON.parse(readFileSync(path, "utf8"));
  if (!Array.isArray(v) || !v.every((h) => typeof h === "object" && h !== null && h.type === "witness.key-handover/1")) throw new Error(`${path} is not a list of key changes`);
  return v as Receipt[];
}

export async function startReferenceWitness(opts: StartReferenceWitnessOptions = {}): Promise<RunningWitness> {
  let key: WitnessKey;
  let name: string;
  let store: WitnessStore;
  let publicKeyPath: string | null = null;
  let handovers = opts.handovers ?? [];
  if (opts.dir !== undefined) {
    const dir = resolve(opts.dir);
    const id = await loadOrCreateWitnessIdentity(dir, {
      ...(opts.name !== undefined ? { name: opts.name } : {}),
      ...(opts.keyId !== undefined ? { keyId: opts.keyId } : {}),
    });
    key = id.key;
    name = id.name;
    publicKeyPath = id.publicKeyPath;
    store = new FileWitnessStore(join(dir, RECEIPTS_FILE));
    if (opts.handovers === undefined) handovers = readHandovers(dir);
  } else {
    key = await importWitnessKey(await generateWitnessJwk(opts.keyId ?? DEFAULT_REFERENCE_KEY_ID));
    name = opts.name ?? DEFAULT_REFERENCE_NAME;
    store = new MemoryWitnessStore();
  }
  const handler = createReferenceWitness({ name, key, store, handovers, ...(opts.now !== undefined ? { now: opts.now } : {}) });
  const served = await serveHandler(handler, {
    ...(opts.port !== undefined ? { port: opts.port } : {}),
    ...(opts.host !== undefined ? { host: opts.host } : {}),
  });
  return { url: served.url, name, keyId: key.keyId, publicKeyHex: key.publicKeyHex, publicKeyPath, store, close: served.close };
}
