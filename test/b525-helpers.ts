// Shared harness for the B-525 tests: the proxy in memory against a fake
// downstream that answers only when the test tells it to, so each test
// chooses the exact downstream line(s) under a pending id.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import type { PassThrough } from "node:stream";
import { contentOf, jcs, jcsBytes, parseChainJsonl, type SignedRecord } from "../src/vendor/recorder/index.js";
import { loadPolicy, type Policy } from "../src/policy.js";
import { runProxy, type ProxyDeps, type ProxyHandle } from "../src/proxy.js";
import { sidecarPath } from "../src/payment-sidecar.js";
import { initIdentity, makeClientPipes, makeFakeDownstream, writePolicy } from "./helpers.js";

export const FIXTURE_DIR = join(import.meta.dirname, "fixtures", "x402-mcp");

export interface X402Fixture {
  name: string;
  row: string;
  description: string;
  paid: boolean;
  client: { jsonrpc: "2.0"; id: number; method: "tools/call"; params: Record<string, unknown> };
  downstream: string;
  kind: "result" | "error";
  expect: {
    x402_status: string | null;
    outcome: string;
    payment_hash: string | null;
    payment_jcs: string | null;
    result_hash: string | null;
    error_hash: string | null;
  };
}

export function loadFixtures(): X402Fixture[] {
  return readdirSync(FIXTURE_DIR)
    .filter((f) => f.endsWith(".json"))
    .sort()
    .map((f) => JSON.parse(readFileSync(join(FIXTURE_DIR, f), "utf8")) as X402Fixture);
}

export function loadFixture(name: string): X402Fixture {
  return JSON.parse(readFileSync(join(FIXTURE_DIR, `${name}.json`), "utf8")) as X402Fixture;
}

export interface B525Gate {
  clientIn: PassThrough;
  clientOut: PassThrough;
  handle: ProxyHandle;
  chainPath: string;
  forwarded: string[]; // every line the downstream received
  toClient: string[]; // every line the client received, raw
  logs: string[];
  send: (msg: unknown) => void; // a client line (object or raw string)
  answer: (line: string) => void; // a downstream line, raw
  receipts: () => SignedRecord[];
  sidecarLines: () => string[];
  settle: () => Promise<void>;
  stop: () => Promise<void>;
}

export async function startB525(
  tmp: string,
  opts: { policy?: Policy; extra?: Partial<ProxyDeps>; identityDir?: string } = {},
): Promise<B525Gate> {
  const identity = await initIdentity(opts.identityDir ?? tmp);
  const policyPath = writePolicy(tmp, opts.policy ?? { deny: [] });
  const chainPath = join(tmp, "chain.jsonl");
  const { clientIn, clientOut } = makeClientPipes();
  const downstream = makeFakeDownstream();
  const forwarded: string[] = [];
  const toClient: string[] = [];
  let dbuf = "";
  downstream.fromClient.on("data", (c: Buffer | string) => {
    dbuf += c.toString("utf8");
    const parts = dbuf.split("\n");
    dbuf = parts.pop() ?? "";
    for (const l of parts) if (l.length > 0) forwarded.push(l);
  });
  let cbuf = "";
  clientOut.on("data", (c: Buffer | string) => {
    cbuf += c.toString("utf8");
    const parts = cbuf.split("\n");
    cbuf = parts.pop() ?? "";
    for (const l of parts) if (l.length > 0) toClient.push(l);
  });
  const logs: string[] = [];
  const handle = runProxy({
    clientIn,
    clientOut,
    spawnDownstream: () => downstream.downstream,
    loadPolicy: () => {
      try {
        return loadPolicy(policyPath);
      } catch {
        return null;
      }
    },
    identity,
    sessionId: "sess-b525",
    serverLabel: "fake",
    chainPath,
    log: (m) => logs.push(m),
    ...opts.extra,
  });
  // PassThrough delivers on the next tick; two macrotask turns let a line
  // cross client -> proxy -> downstream (or back) and be collected.
  const settle = () => new Promise<void>((r) => setTimeout(r, 15));
  return {
    clientIn,
    clientOut,
    handle,
    chainPath,
    forwarded,
    toClient,
    logs,
    send: (msg) => clientIn.write((typeof msg === "string" ? msg : JSON.stringify(msg)) + "\n"),
    answer: (line) => downstream.toClient.write(line + "\n"),
    receipts: () => (existsSync(chainPath) ? parseChainJsonl(readFileSync(chainPath, "utf8")).records : []),
    sidecarLines: () => {
      const p = sidecarPath(chainPath);
      if (!existsSync(p)) return [];
      return readFileSync(p, "utf8").split("\n").filter((l) => l.length > 0);
    },
    settle,
    stop: async () => {
      downstream.exit(0);
      await handle.done;
    },
  };
}

export function toolsCall(id: number | string, opts: { payment?: unknown; name?: string; args?: unknown } = {}): unknown {
  return {
    jsonrpc: "2.0",
    id,
    method: "tools/call",
    params: {
      name: opts.name ?? "get_weather",
      arguments: opts.args ?? { city: "Harare" },
      ...(Object.prototype.hasOwnProperty.call(opts, "payment") ? { _meta: { "x402/payment": opts.payment } } : {}),
    },
  };
}

export const WITHHELD_PREFIX =
  "[gate withheld] this call was forwarded to the server and may have run and may have been paid for; do not assume it did not run.";

export function textOf(line: string): string | undefined {
  const m = JSON.parse(line) as { result?: { content?: { text?: string }[] } };
  return m.result?.content?.[0]?.text;
}

export const event = (r: SignedRecord) => r.event as unknown as Record<string, unknown>;

const sha = (b: Buffer | string) => "sha256:" + createHash("sha256").update(b).digest("hex");

// The section 8.2 reader rule: skip unparseable lines; for each record with a
// payment_hash, the lines with its seq and entry_hash must agree on
// payment_jcs and recompute the hash.
export function recompute(records: SignedRecord[], lines: string[]): Array<{ seq: number; matched: number[] }> {
  const parsed = lines.map((l) => {
    try {
      const v = JSON.parse(l) as unknown;
      return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
    } catch {
      return null;
    }
  });
  const out: Array<{ seq: number; matched: number[] }> = [];
  for (const r of records) {
    const ph = (r.event as unknown as Record<string, unknown>)["payment_hash"];
    if (ph === undefined) continue;
    const eh = sha(jcsBytes(contentOf(r)));
    const matched = parsed.flatMap((p, i) => (p !== null && p["seq"] === r.seq && p["entry_hash"] === eh ? [i] : []));
    if (matched.length === 0) throw new Error(`record ${r.seq} has no sidecar line`);
    const jcsTexts = new Set(matched.map((i) => parsed[i]!["payment_jcs"] as string));
    if (jcsTexts.size !== 1) throw new Error(`record ${r.seq}: matching lines disagree`);
    const pj = [...jcsTexts][0]!;
    if (sha(pj) !== ph) throw new Error(`record ${r.seq}: payment_jcs does not recompute payment_hash`);
    if (jcs(JSON.parse(pj)) !== pj) throw new Error(`record ${r.seq}: payment_jcs is not JCS`);
    out.push({ seq: r.seq, matched });
  }
  return out;
}
