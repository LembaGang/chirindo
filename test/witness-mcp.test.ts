// `chirindo witness mcp` as MCP clients meet it: the 2026-07-28 revision, the older
// ones, and a start without a log. What each tool does with a log is in
// witness-log.test.ts.

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";

let root: string;
let rw: RunningWitness;
let opts: { url: string; key: string; name: string };
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), "wm-"));
  rw = await startReferenceWitness({ port: 0, dir: join(root, "w"), name: "witness.test" });
  const j = (await (await fetch(`${rw.url}/v5/keys`)).json()) as { keys: { public_key: string }[] };
  opts = { url: rw.url, key: j.keys[0]!.public_key, name: "witness.test" };
});
afterAll(async () => {
  await rw.close();
  rmSync(root, { recursive: true, force: true });
});

type Reply = Record<string, any>;
function start(log?: string) {
  const input = new PassThrough();
  const output = new PassThrough();
  const replies: Reply[] = [];
  let buf = "";
  output.on("data", (c) => {
    buf += c;
    for (let i = buf.indexOf("\n"); i >= 0; i = buf.indexOf("\n")) {
      replies.push(JSON.parse(buf.slice(0, i)));
      buf = buf.slice(i + 1);
    }
  });
  const done = runWitnessMcp(log, opts, input, output);
  const write = (m: Reply) => void input.write(JSON.stringify({ jsonrpc: "2.0", ...m }) + "\n");
  let id = 0;
  const ask = async (method: string, params: Reply = {}): Promise<Reply> => {
    const mine = ++id;
    write({ id: mine, method, params });
    return expect.poll(() => replies.find((r) => r["id"] === mine), { timeout: 5000 }).toBeDefined().then(() => replies.find((r) => r["id"] === mine)!);
  };
  const end = () => (input.end(), done);
  return { ask, write, replies, end };
}
const P = "io.modelcontextprotocol/";
const meta = (version = "2026-07-28") => ({ _meta: { [`${P}protocolVersion`]: version, [`${P}clientInfo`]: { name: "t", version: "1" }, [`${P}clientCapabilities`]: {} } });

describe("MCP 2026-07-28", () => {
  it("answers server/discover and carries what that revision requires on every result", async () => {
    const s = start(join(root, "a.log"));
    const d = (await s.ask("server/discover", meta())).result;
    expect(d).toMatchObject({ resultType: "complete", capabilities: { tools: {} }, cacheScope: "public" });
    expect(d.supportedVersions).toContain("2026-07-28");
    expect(d.ttlMs).toBeGreaterThan(0);
    const l = (await s.ask("tools/list", meta())).result;
    expect(l).toMatchObject({ resultType: "complete", cacheScope: "public" });
    const c = (await s.ask("tools/call", { ...meta(), name: "record_action", arguments: { action: "x" } })).result;
    expect(c).toMatchObject({ resultType: "complete", structuredContent: { entry: 1 } });
    for (const r of [d, l, c]) expect(r._meta[`${P}serverInfo`]).toEqual({ name: "chirindo-witness", version: JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version });
    // Gone in that revision.
    for (const m of ["ping", "initialize"]) expect((await s.ask(m, meta())).error.code).toBe(-32601);
    expect(await s.end()).toBe(0);
  });
  it("refuses a version it doesn't know by naming those it does, and a request without its capabilities", async () => {
    const s = start();
    expect((await s.ask("tools/list", meta("1900-01-01"))).error).toMatchObject({ code: -32022, data: { requested: "1900-01-01", supported: expect.arrayContaining(["2026-07-28", "2025-11-25"]) } });
    const { _meta: m } = meta();
    delete (m as Reply)[`${P}clientCapabilities`];
    expect((await s.ask("tools/list", { _meta: m })).error.code).toBe(-32602);
    expect((await s.ask("server/discover")).error.code).toBe(-32602);
    await s.end();
  });
  it("sends nothing more for a request that was cancelled", async () => {
    const s = start(join(root, "c.log"));
    s.write({ id: "gone", method: "tools/call", params: { ...meta(), name: "record_action", arguments: { action: "x" } } });
    s.write({ method: "notifications/cancelled", params: { requestId: "gone" } });
    await s.ask("tools/list", meta());
    await s.end();
    expect(s.replies.map((r) => r["id"])).toEqual([1]);
    expect(readFileSync(join(root, "c.log"), "utf8")).toContain('"action":"x"');
  });
  it("older clients get what they got: a handshake, and no field they don't know", async () => {
    const s = start();
    expect((await s.ask("initialize", { protocolVersion: "2025-06-18" })).result.protocolVersion).toBe("2025-06-18");
    expect(Object.keys((await s.ask("tools/list")).result)).toEqual(["tools"]);
    expect((await s.ask("ping")).result).toEqual({});
    await s.end();
  });
});

describe("the tools", () => {
  it("each has a title, a description, true hints and a description for every argument", async () => {
    const s = start();
    const { tools } = (await s.ask("tools/list")).result as { tools: Reply[] };
    for (const t of tools) {
      expect(t["title"]).toBe(t["annotations"].title);
      expect(t["description"].length).toBeGreaterThan(40);
      expect(t["inputSchema"].additionalProperties).toBe(false);
      for (const a of Object.values(t["inputSchema"].properties) as Reply[]) expect(a["description"].length).toBeGreaterThan(20);
    }
    // record_action only adds, and each call adds again. make_evidence brings the proof file up to date.
    expect(tools.filter((t) => t["annotations"].readOnlyHint !== true).map((t) => [t["name"], t["annotations"].destructiveHint, t["annotations"].idempotentHint])).toEqual([
      ["record_action", false, false],
      ["make_evidence", false, true],
    ]);
    await s.end();
  });
  it("without a log it starts and lists its tools, and every call says what to set", async () => {
    const s = start();
    const { tools } = (await s.ask("tools/list")).result as { tools: Reply[] };
    expect(tools).toHaveLength(5);
    for (const t of tools) {
      const r = (await s.ask("tools/call", { name: t["name"], arguments: {} })).result;
      expect(r.isError).toBe(true);
      expect(r.content[0].text).toContain("No log is set, so nothing was recorded or checked.");
      expect(r.content[0].text).toContain("witness mcp /full/path/to/agent.log");
    }
    expect(await s.end()).toBe(0);
  });
  it("a check sent right behind a record waits for it", async () => {
    const s = start(join(root, "order.log"));
    const [, , c] = await Promise.all([1, 2, 0].map((n) => (n > 0 ? s.ask("tools/call", { name: "record_action", arguments: { action: `step ${n}` } }) : s.ask("tools/call", { name: "check_log", arguments: {} }))));
    expect(c!.result.content[0].text).toMatch(/^UNCHANGED: entries 1 to 2 /);
    expect(c!.result.isError).toBeUndefined();
    await s.end();
  });
  it("get_receipt without a number says what it needs", async () => {
    const s = start(join(root, "n.log"));
    for (const entry of [undefined, 0, "1", 1.5]) {
      expect((await s.ask("tools/call", { name: "get_receipt", arguments: { entry } })).result).toMatchObject({ isError: true, content: [{ text: expect.stringContaining("a whole number from 1") }] });
    }
    await s.end();
  });
});
