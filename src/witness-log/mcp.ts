// `chirindo witness mcp <log>`: the witnessed log as tools an agent can call, over
// MCP's stdio transport (one JSON-RPC message per line; stderr is for logging).

import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { GATE_VERSION } from "../version.js";
import { checkFiles } from "./check.js";
import { openWitnessedLog, type WitnessedLog } from "./log.js";
import type { WitnessOptions } from "./state.js";

const MAX_ACTION = 65_536;
const PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const TOOLS = [
  {
    name: "record_action",
    description:
      "Write one action to the log and get an outside party's signed receipt for exactly that entry: its number, its hash and the time it was seen. Call it for every action, refusals included, and before any step that must not happen unrecorded. The action's content stays on this machine; only a count and a hash are sent.",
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
    description: "Compare the whole log with what the outside witness saw. Answers UNCHANGED, CHANGED (and from where), SHORTER or NOT CHECKED.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_receipt",
    description: "The receipt for one entry by its number, to hand to a customer, insurer or auditor. They can check it with: npx -y @headlessoracle/chirindo witness verify <file>",
    inputSchema: { type: "object", properties: { entry: { type: "integer", minimum: 1 } }, required: ["entry"], additionalProperties: false },
  },
  {
    name: "get_log_id",
    description: "The log's ID. Give it to whoever may need to check the log later, on the first day: with it they can check the log themselves.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
] as const;

export async function runWitnessMcp(path: string, witness: WitnessOptions, input: Readable = process.stdin, output: Writable = process.stdout): Promise<number> {
  const log = await openWitnessedLog(path, { witness });
  const send = (m: Record<string, unknown>): void => void output.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
  const running = new Set<Promise<void>>();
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
    if (m.id === undefined || m.id === null) continue; // a notification
    const id = m.id;
    const job = answer(m.method, m.params ?? {}, log, path, witness).then(
      (result) => send({ id, result }),
      (e: unknown) => send({ id, error: { code: e instanceof UnknownMethod ? -32601 : -32602, message: (e as Error).message } }),
    );
    running.add(job);
    void job.finally(() => running.delete(job));
  }
  await Promise.all(running);
  await log.close();
  return 0;
}

class UnknownMethod extends Error {}

async function answer(method: string, params: Record<string, unknown>, log: WitnessedLog, path: string, witness: WitnessOptions): Promise<unknown> {
  switch (method) {
    case "initialize": {
      const asked = params["protocolVersion"];
      return {
        protocolVersion: typeof asked === "string" && PROTOCOLS.includes(asked) ? asked : PROTOCOLS[0],
        capabilities: { tools: {} },
        serverInfo: { name: "chirindo-witness", version: GATE_VERSION },
        instructions: "Call record_action for every action you take or refuse. Each call returns an outside party's signed receipt for that entry.",
      };
    }
    case "ping":
      return {};
    case "tools/list":
      return { tools: TOOLS };
    case "tools/call": {
      const name = params["name"];
      const args = (params["arguments"] ?? {}) as Record<string, unknown>;
      if (!TOOLS.some((t) => t.name === name)) throw new Error(`Unknown tool: ${String(name)}`);
      try {
        const { text, data, bad } = await call(name as string, args, log, path, witness);
        return { content: [{ type: "text", text }], structuredContent: data, ...(bad ? { isError: true } : {}) };
      } catch (e) {
        return { content: [{ type: "text", text: (e as Error).message }], isError: true };
      }
    }
    default:
      throw new UnknownMethod(`Method not found: ${method}`);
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
    const r = await log.waitFor(args["entry"] as number, 5_000);
    if (r === null) return { text: `Entry ${String(args["entry"])} has no receipt yet.`, data: { receipt: null }, bad: true };
    return { text: JSON.stringify(r), data: { receipt: r } };
  }
  const r = await checkFiles({ paths: [path], witness });
  const { anchor: _a, anchorFor: _f, id: _i, witness: _w, ...data } = r;
  return { text: r.text, data, bad: r.exit !== 0 };
}

// JSON.parse has already rounded a whole number this large, so what the log would say
// is not what the agent said.
function rounded(v: unknown): boolean {
  if (typeof v === "number") return !Number.isFinite(v) || (Number.isInteger(v) && !Number.isSafeInteger(v));
  return typeof v === "object" && v !== null && Object.values(v).some(rounded);
}
