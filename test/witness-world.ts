// What an owner can hand over and what a witness can answer, for the tests of the checker:
// logs whose owner signs anything, and a witness on loopback that says what the test sets.
// Keys are made per run.

import { createServer, type IncomingMessage } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { runWitnessCli } from "../src/witness-log/command.js";
import { filler, type Erased } from "../src/witness-log/erased.js";
import { keyLines, noticeLine } from "./witness-erasing.js";
import { keyHex } from "../src/witness-log/signed.js";
import type { WitnessReceipt } from "../src/witness.js";
import { WITNESS, type SealedLog, type Signer } from "./witness-sealed-helpers.js";

export const jsonl = (rows: readonly (object | string)[]): string => rows.map((r) => (typeof r === "string" ? r : JSON.stringify(r)) + "\n").join("");

// The proof file that an honest owner has after these receipts.
export function proofRows(log: SealedLog, receipts: readonly WitnessReceipt[], erased: ReadonlyMap<number, Erased> = new Map()): object[] {
  const rows: object[] = [log.header];
  let n = 0;
  for (const r of receipts) {
    const c = Number(r["count"]);
    if (c > n) rows.push(...keyLines(log.header, log.salts, erased, n + 1, c, log.key).map((l) => JSON.parse(l) as object));
    n = Math.max(n, c);
    rows.push(r);
  }
  return rows;
}

// What the log says, with the filler in the place of the erased entries.
export const textOf = (log: SealedLog, erased: ReadonlyMap<number, unknown> = new Map()): string => log.entries.map((e, i) => (erased.has(i + 1) ? filler(e.length) : e).toString("utf8") + "\n").join("");

// Adds the notice that these entries were erased, as an entry, and says what it names.
export function announce(log: SealedLog, entries: readonly number[], reason?: string, leafOf = (n: number): Buffer => log.tree.leaf(n - 1)): Map<number, Erased> {
  const rows = entries.map((entry) => ({ entry, leaf: leafOf(entry), ...(reason === undefined ? {} : { reason }) }));
  const line = noticeLine(log.header, rows, log.key);
  log.add(line);
  return new Map(rows.map((r) => [r.entry, { ...r, line }]));
}

export function put(dir: string, name: string, text: string, rows?: readonly (object | string)[]): string {
  mkdirSync(dir, { recursive: true });
  const p = join(dir, name);
  writeFileSync(p, text);
  if (rows !== undefined) writeFileSync(`${p}.witness`, jsonl(rows));
  return p;
}

interface Answer {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

export interface World {
  url: string;
  rows: unknown[];
  handovers: unknown[];
  anchors: unknown[];
  // Answers a request in the witness's place.
  hook: ((path: string, q: URLSearchParams, req: IncomingMessage) => Answer | undefined | Promise<Answer | undefined>) | undefined;
  asked: string[];
  close(): void;
}

export async function world(): Promise<World> {
  const w: World = { url: "", rows: [], handovers: [], anchors: [], hook: undefined, asked: [], close: () => void (server.closeAllConnections(), server.close()) };
  const server = createServer(async (req, res) => {
    const u = new URL(req.url!, "http://x");
    const p = u.searchParams;
    w.asked.push(u.pathname);
    const mine = (r: unknown): boolean => (r as WitnessReceipt | null)?.["kid"] === undefined || ((r as WitnessReceipt)["kid"] === p.get("kid") && (r as WitnessReceipt)["session_id"] === p.get("session_id"));
    const a = (await w.hook?.(u.pathname, p, req)) ?? {
      status: ["/v1/witness/checkpoints", "/v1/witness/keys", "/v1/witness/anchors"].includes(u.pathname) ? 200 : 404,
      body: u.pathname.endsWith("checkpoints") ? { receipts: w.rows.filter(mine) } : u.pathname.endsWith("keys") ? { keys: [], handovers: w.handovers } : u.pathname.endsWith("anchors") ? { anchors: p.get("after") === "0" ? w.anchors : [] } : { error: "no_receipt" },
    };
    res.writeHead(a.status, { "content-type": "application/json", ...a.headers });
    res.end(typeof a.body === "string" ? a.body : JSON.stringify(a.body));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  w.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return w;
}

export interface Ran {
  code: number;
  out: string;
  err: string;
  first: string;
}

export async function cli(positional: string[], flags: Record<string, string | true>, w?: World, signer?: Signer): Promise<Ran> {
  let out = "";
  let err = "";
  const named: Record<string, string | true> = w === undefined ? {} : { witness: w.url, "witness-key": keyHex(signer!.key), "witness-name": WITNESS };
  const code = await runWitnessCli({ positional, flags: new Map(Object.entries({ ...named, ...flags })) }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
  return { code, out, err, first: (out || err).split("\n")[0]! };
}
