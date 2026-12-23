// `chirindo witness mcp <log>`: the witnessed log as tools an agent can call, over
// MCP's stdio transport (one JSON-RPC message per line; stderr is for logging).
//
// Two kinds of client: from revision 2026-07-28 on, each request names its version in
// `_meta` and there is no handshake; the older ones begin with `initialize`.

import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { GATE_VERSION } from "../version.js";
import { batchWarning } from "./batches.js";
import { checkFiles } from "./check.js";
import { openWitnessedLog, type WitnessedLog } from "./log.js";
import { stateDirFor, type WitnessOptions } from "./state.js";

const MAX_ACTION = 65_536;
const MODERN = "2026-07-28";
const PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const META = "io.modelcontextprotocol/";
const SERVER = { name: "chirindo-witness", version: GATE_VERSION };
const INSTRUCTIONS = "Call record_action for every action you take or refuse. Each call returns an outside party's signed receipt for that entry, so a later change to the log shows.";
// The tools change only with a new version of this package.
const CACHE = { ttlMs: 3_600_000, cacheScope: "public" };
const NO_LOG =
  "No log is set, so nothing was recorded or checked. Whoever set up this MCP server has to name the log file at the end of its command: npx -y @headlessoracle/chirindo witness mcp /full/path/to/agent.log (the file is made if it isn't there; its folder must exist).";

const TOOLS = [
  {
    name: "record_action",
    title: "Record an action",
    annotations: { title: "Record an action", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    description:
      "Write one action to the log and get an outside party's signed receipt for exactly that entry: its number, its hash and the time it was seen. Call it for every action, refusals included, and before any step that must not happen unrecorded. The action's content stays on this machine: the witness gets a count and a hash.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: ["object", "string"], description: "What was done or is about to be done: who, what, how much, which rule allowed it, and any reference such as a refund ID." },
      },
      required: ["action"],
      additionalProperties: false,
    },
  },
  {
    name: "check_log",
    title: "Check the log",
    annotations: { title: "Check the log", readOnlyHint: true, openWorldHint: true },
    description: "Compare the whole log with what the outside witness saw. Answers UNCHANGED, CHANGED (and from where), SHORTER or NOT CHECKED.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_receipt",
    title: "Get an entry's receipt",
    annotations: { title: "Get an entry's receipt", readOnlyHint: true, openWorldHint: true },
    description: "The receipt for one entry by its number, to hand to a customer, insurer or auditor. They can check it with: npx -y @headlessoracle/chirindo witness verify <file>",
    inputSchema: { type: "object", properties: { entry: { type: "integer", minimum: 1, description: "The entry's number in the log, counted from 1, as record_action gave it." } }, required: ["entry"], additionalProperties: false },
  },
  {
    name: "get_log_id",
    title: "Get the log's ID",
    annotations: { title: "Get the log's ID", readOnlyHint: true, openWorldHint: false },
    description: "The log's ID. Give it to whoever may need to check the log later, on the first day: with it they can check the log themselves.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
] as const;

// Without a path it still starts and lists its tools, so that a directory or a client can
// look at it; each call then says what to set.
export async function runWitnessMcp(path: string | undefined, witness: WitnessOptions, input: Readable = process.stdin, output: Writable = process.stdout): Promise<number> {
  const log = path === undefined ? null : await openWitnessedLog(path, { witness });
  const send = (m: Record<string, unknown>): void => void output.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
  const running = new Set<Promise<void>>();
  const asked = new Set<unknown>();
  const lines = createInterface({ input, crlfDelay: Infinity });
  for await (const line of lines) {
    if (line.trim() === "") continue;
    let m: { id?: unknown; method?: unknown; params?: Record<string, unknown> };
    try {
      m = JSON.parse(line);
    } catch {
      send({ id: null, error: { code: -32700, message: "Parse error" } });
      continue;
    }
    if (typeof m !== "object" || m === null || typeof m.method !== "string") {
      send({ id: null, error: { code: -32600, message: "Invalid request" } });
      continue;
    }
    const params = isObj(m.params) ? m.params : {};
    if (m.id === undefined || m.id === null) {
      // Nothing more may be sent for a cancelled request. What it wrote stays in the log.
      if (m.method === "notifications/cancelled") asked.delete(params["requestId"]);
      continue;
    }
    const id = m.id;
    asked.add(id);
    const reply = (r: Record<string, unknown>): void => {
      if (asked.delete(id)) send({ id, ...r });
    };
    const job = answer(m.method, params, log, path, witness).then(
      (result) => reply({ result }),
      (e: unknown) => reply({ error: e instanceof Refused ? { code: e.code, message: e.message, ...(e.data === undefined ? {} : { data: e.data }) } : { code: -32602, message: (e as Error).message } }),
    );
    running.add(job);
    void job.finally(() => running.delete(job));
  }
  await Promise.all(running);
  await log?.close();
  return 0;
}

class Refused extends Error {
  constructor(
    readonly code: number,
    message: string,
    readonly data?: unknown,
  ) {
    super(message);
  }
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

async function answer(method: string, params: Record<string, unknown>, log: WitnessedLog | null, path: string | undefined, witness: WitnessOptions): Promise<unknown> {
  const meta = isObj(params["_meta"]) ? params["_meta"] : {};
  const version = meta[`${META}protocolVersion`];
  if (version !== undefined && version !== MODERN && !PROTOCOLS.includes(version as string)) {
    throw new Refused(-32022, "Unsupported protocol version", { supported: [MODERN, ...PROTOCOLS], requested: version });
  }
  if (version !== MODERN) {
    if (method === "server/discover") throw new Refused(-32602, `server/discover needs _meta["${META}protocolVersion"]`);
    return older(method, params, log, path, witness);
  }
  if (!isObj(meta[`${META}clientCapabilities`])) throw new Refused(-32602, `_meta["${META}clientCapabilities"] is missing`);
  const done = (o: Record<string, unknown>): Record<string, unknown> => ({ resultType: "complete", ...o, _meta: { [`${META}serverInfo`]: SERVER } });
  if (method === "server/discover") return done({ supportedVersions: [MODERN, ...PROTOCOLS], capabilities: { tools: {} }, instructions: INSTRUCTIONS, ...CACHE });
  if (method === "tools/list") return done({ tools: TOOLS, ...CACHE });
  if (method === "tools/call") return done(await callTool(params, log, path, witness));
  throw new Refused(-32601, `Method not found: ${method}`);
}

async function older(method: string, params: Record<string, unknown>, log: WitnessedLog | null, path: string | undefined, witness: WitnessOptions): Promise<unknown> {
  switch (method) {
    case "initialize": {
      const wanted = params["protocolVersion"];
      return { protocolVersion: typeof wanted === "string" && PROTOCOLS.includes(wanted) ? wanted : PROTOCOLS[0], capabilities: { tools: {} }, serverInfo: SERVER, instructions: INSTRUCTIONS };
    }
    case "ping":
      return {};
    case "tools/list":
      return { tools: TOOLS };
    case "tools/call":
      return callTool(params, log, path, witness);
    default:
      throw new Refused(-32601, `Method not found: ${method}`);
  }
}

async function callTool(params: Record<string, unknown>, log: WitnessedLog | null, path: string | undefined, witness: WitnessOptions): Promise<Record<string, unknown>> {
  const name = params["name"];
  const args = isObj(params["arguments"]) ? params["arguments"] : {};
  if (!TOOLS.some((t) => t.name === name)) throw new Error(`Unknown tool: ${String(name)}`);
  try {
    if (log === null || path === undefined) throw new Error(NO_LOG);
    const { text, data, bad } = await call(name as string, args, log, path, witness);
    return { content: [{ type: "text", text }], structuredContent: data, ...(bad ? { isError: true } : {}) };
  } catch (e) {
    return { content: [{ type: "text", text: (e as Error).message }], isError: true };
  }
}

async function call(name: string, args: Record<string, unknown>, log: WitnessedLog, path: string, witness: WitnessOptions): Promise<{ text: string; data: Record<string, unknown>; bad?: boolean }> {
  if (name === "record_action") {
    const action = args["action"];
    if (typeof action !== "string" && (typeof action !== "object" || action === null)) throw new Error("action must be an object or a string");
    if (JSON.stringify(action).length > MAX_ACTION) throw new Error(`action can hold at most ${MAX_ACTION} characters. Record a reference or a hash of anything larger.`);
    if (rounded(action)) throw new Error("action holds a number too large for JSON to keep exactly. Give it as a string.");
    const r = await log.record(action);
    const text = r.receipt === null
      ? `${r.entry === null ? "The entry" : `Entry ${r.entry}`} is in the log and has NO outside receipt yet: ${r.why}. The next receipt covers it. If this step must not happen unrecorded, ask get_receipt for it in a moment. Do not record it again.`
      : `Entry ${r.entry} is in the log, and the witness signed for it on ${r.receipt.witness_receipt["received_at"]}.`;
    return { text, data: { ...r }, bad: r.receipt === null };
  }
  if (name === "get_log_id") return { text: log.logId, data: { log_id: log.logId } };
  if (name === "get_receipt") {
    if (!Number.isSafeInteger(args["entry"]) || (args["entry"] as number) < 1) throw new Error("entry must be the entry's number in the log, a whole number from 1");
    const r = await log.waitFor(args["entry"] as number, 5_000);
    if (r === null) return { text: `Entry ${String(args["entry"])} has no receipt yet.`, data: { receipt: null }, bad: true };
    return { text: JSON.stringify(r), data: { receipt: r } };
  }
  const r = await checkFiles({ paths: [path], witness });
  const { anchor: _a, anchorFor: _f, id: _i, witness: _w, ...data } = r;
  const warning = batchWarning(stateDirFor(path));
  return { text: warning === null ? r.text : `${r.text}\n${warning.text}`, data: { ...data, ...(warning === null ? {} : { batches: warning.text }) }, bad: r.exit !== 0 || warning?.twoHistories === true };
}

// JSON.parse has already rounded a whole number this large, so what the log would say
// is not what the agent said.
function rounded(v: unknown): boolean {
  if (typeof v === "number") return !Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v));
  return typeof v === "object" && v !== null && Object.values(v).some(rounded);
}
