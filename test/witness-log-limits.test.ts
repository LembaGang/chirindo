// Long logs, busy witnesses and account keys: what is asked, sent and compared, and when.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync, closeSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, truncateSync, utimesSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { runWitnessCli } from "../src/witness-log/command.js";
import { LogWriter, Pump, openWitnessedLog, paceFor } from "../src/witness-log/log.js";
import { checkActionReceipt } from "../src/witness-log/receipt.js";
import { KnownWitness } from "../src/witness-log/known.js";
import { HEADLESS_ORACLE } from "../src/witness-log/pins.js";
import { chooseWitness, loadIdentity, readQuota, stateDirFor, takeTurn, writeQuota } from "../src/witness-log/state.js";
import { CLI_ENTRY, TSX_LOADER_URL } from "./helpers.js";
import { startFakeWitness, type FakeWitness } from "./witness-fake.js";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";

let root: string;
let w: FakeWitness;
let dir: string;
let log: string;
beforeAll(() => void (root = mkdtempSync(join(tmpdir(), "wll-"))));
afterAll(() => rmSync(root, { recursive: true, force: true }));
beforeEach(async () => {
  dir = mkdtempSync(join(root, "t-"));
  log = join(dir, "agent.log");
  w = await startFakeWitness();
});
afterEach(() => {
  w.close();
  delete process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"];
});

async function run(positional: string[], flags: Record<string, string | true> = {}, more: { named?: boolean; stopped?: Promise<void>; onOut?: (t: string) => void } = {}) {
  let out = "";
  let err = "";
  const own = more.named === false ? {} : { witness: w.url, "witness-key": w.opts.key };
  const code = await runWitnessCli({ positional, flags: new Map(Object.entries({ ...own, ...flags })) }, { out: (t) => { out += t; more.onOut?.(t); }, err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => more.stopped ?? new Promise(() => {}) });
  return { code, out, err };
}
const lines = (n: number, from = 1) => Array.from({ length: n }, (_, i) => `{"n":${from + i},"amount":"49.00"}\n`).join("");
const state = (name: string) => join(stateDirFor(log), name);
// One receipt for each of the first n entries.
async function receipts(n: number): Promise<string> {
  const l = await LogWriter.open({ path: log, witness: w.opts, make: true });
  for (let i = 1; i <= n; i++) {
    appendFileSync(log, lines(1, i));
    l.readNew(0);
    expect(await l.cover()).toEqual({ ok: true });
  }
  l.close();
  return l.logId;
}
const LIMITED = { status: 429, body: { error: "RATE_LIMITED", retry_after_seconds: 1 } };

describe("a witness that asks to wait", () => {
  it("is waited for, and the same page is asked for again: an auditor's check goes through", async () => {
    const id = await receipts(9);
    w.pageSize = 2;
    w.lists();
    let n = 0;
    w.instead = (q) => (q.path !== "/v1/witness/checkpoints" || ++n % 3 !== 0 ? undefined : n === 3 ? { ...LIMITED, headers: { "retry-after": "1" } } : { ...LIMITED, status: 503 });
    const from = Date.now();
    const r = await run(["check", log], { id });
    expect(r).toMatchObject({ code: 0, out: expect.stringContaining("entries 1 to 9 ") });
    expect(Date.now() - from).toBeGreaterThan(1900);
    expect(r.err).toContain("The witness asks to wait 1 s before it lists more of this log's receipts. 4 read so far; going on by itself.");
    const asked = w.lists().map((a) => a?.split(":")[0]);
    expect(asked).toEqual([undefined, "2", "4", "4", "6", "8", "8"]);
  }, 15_000);
  it("too long, or again and again, ends in exit 3, for both", async () => {
    const id = await receipts(1);
    w.instead = (q) => (q.method === "GET" ? { ...LIMITED, headers: { "retry-after": "3600" } } : undefined);
    const from = Date.now();
    expect(await run(["check", log], { id })).toMatchObject({ code: 3 });
    appendFileSync(log, lines(1, 2));
    expect(await run([log])).toMatchObject({ code: 3, err: expect.stringContaining("NO RECEIPT") });
    expect(Date.now() - from).toBeLessThan(2000);
    w.instead = (q) => (q.method === "GET" ? LIMITED : undefined);
    w.lists();
    expect((await run(["check", log], { id })).code).toBe(3);
    expect(w.lists()).toHaveLength(4);
  }, 20_000);
  it("the owner's own request waits as told too, and isn't sent again before", async () => {
    let refuse = true;
    w.instead = (q) => (q.method === "POST" && refuse ? { status: 429, body: { error: "RATE_LIMITED" }, headers: { "retry-after": "3" } } : undefined);
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    const r = await l.record("a", { timeoutMs: 2_000 });
    expect(r).toMatchObject({ entry: 1, receipt: null, why: expect.stringContaining("too many requests") });
    refuse = false;
    expect(await l.waitFor(1, 6_000)).not.toBeNull();
    const posts = w.asked.filter((q) => q.method === "POST").map((q) => q.at);
    expect(posts).toHaveLength(2);
    expect(posts[1]! - posts[0]!).toBeGreaterThan(2_900);
    await l.close();
  }, 15_000);
  it("the owner asks only for what is new, and once a day for everything", async () => {
    await receipts(5);
    w.lists();
    for (let i = 6; i < 9; i++) {
      appendFileSync(log, lines(1, i));
      expect((await run([log])).code).toBe(0);
    }
    expect(w.lists().map((a) => a?.split(":")[0])).toEqual(["4", "5", "6"]);
    // The day is over: once everything, and then again only what is new.
    const now = Date.now;
    try {
      Date.now = () => now() + 25 * 3_600_000;
      for (let i = 9; i < 11; i++) {
        appendFileSync(log, lines(1, i));
        expect((await run([log])).code).toBe(0);
      }
    } finally {
      Date.now = now;
    }
    expect(w.lists().map((a) => a?.split(":")[0])).toEqual([undefined, "8"]);
  });
  it("another version of the log that the witness signed shows at the last count at once, and further back within a day", async () => {
    const [kid, session] = (await receipts(4)).split("/") as [string, string];
    const other = `sha256:${"0".repeat(64)}`; // sorts before any other hash of that count
    appendFileSync(log, lines(1, 5));
    w.rows.push(w.sign(kid, session, 4, other));
    expect(await run([log])).toMatchObject({ code: 10, err: expect.stringContaining("FORKED") });
    w.rows.pop();
    w.rows.push(w.sign(kid, session, 2, other));
    expect((await run([log])).code).toBe(0);
    appendFileSync(log, lines(1, 6));
    const place = JSON.parse(readFileSync(state("state.json"), "utf8"));
    writeFileSync(state("state.json"), JSON.stringify({ ...place, asked_all: 0 })); // no longer under its MAC: not known when
    expect(await run([log])).toMatchObject({ code: 10, err: expect.stringContaining("FORKED") });
  });
  it("a witness that goes on asking to wait is said to do so by every command, and not to be out of reach", async () => {
    await receipts(3);
    const next = `${log}.next`;
    for (const [args, flags, code] of [
      [["erase", log, "2"], { yes: true }, 5],
      [[log], {}, 3],
      [["successor", log, next], {}, 5],
      [["successor", log, `${log}.other`], { overtaken: true }, 3],
    ] as [string[], Record<string, true>, number][]) {
      writeFileSync(state("state.json"), JSON.stringify({ ...JSON.parse(readFileSync(state("state.json"), "utf8")), asked_all: 0 }));
      w.instead = (q) => (q.path === "/v1/witness/checkpoints" && q.method === "GET" ? { status: 429, body: { error: "RATE_LIMITED" }, headers: { "retry-after": "300" } } : undefined);
      const r = await run(args, flags, { named: args[0] !== "erase" });
      expect(r, args[0]).toMatchObject({ code, err: expect.stringMatching(/asked to wait|returned 429/) });
      expect(r.err, args[0]).not.toContain("could not be reached");
      w.instead = () => undefined;
    }
    expect((await run(["successor", log, next])).code).toBe(0);
  }, 60_000);
  it("the owner's own read of the list waits as told, says so, and goes on", async () => {
    await receipts(2);
    appendFileSync(log, lines(1, 3));
    let busy = true;
    w.instead = (q) => {
      if (q.method !== "GET" || q.path !== "/v1/witness/checkpoints" || !busy) return undefined;
      busy = false;
      return LIMITED;
    };
    const said: string[] = [];
    const l = await LogWriter.open({ path: log, witness: w.opts, onNotice: (t) => void said.push(t) });
    try {
      expect(await l.cover()).toEqual({ ok: true });
      expect(said.join()).toContain("The witness asks to wait 1 s before it lists more of this log's receipts.");
    } finally {
      l.close();
    }
  });
  it("with 500 receipts and more, a second version further back shows within a day, beside the receipts", async () => {
    const [kid, session] = (await receipts(501)).split("/") as [string, string];
    const now = Date.now;
    const l = await LogWriter.open({ path: log, witness: w.opts });
    try {
      await l.lookThroughAll(AbortSignal.timeout(20_000)); // the day has just begun
      w.lists();
      await l.lookThroughAll(AbortSignal.timeout(20_000));
      expect(w.lists()).toEqual([]);
      w.rows.push(w.sign(kid, session, 2, `sha256:${"0".repeat(64)}`));
      Date.now = () => now() + 25 * 3_600_000;
      await expect(l.lookThroughAll(AbortSignal.timeout(20_000))).rejects.toThrow(/^FORKED/);
    } finally {
      Date.now = now;
      l.close();
    }
  }, 60_000);
});

describe("a long log", () => {
  const N = 25_000; // beyond what is compared from its first byte each time
  async function long(): Promise<void> {
    writeFileSync(log, lines(N));
    expect((await run([log])).out).toContain(`WITNESSED: ${N} entries`);
  }
  const edit = (n: number, to = '"94.00"') => {
    const at = readFileSync(log).indexOf(`{"n":${n},`) + `{"n":${n},"amount":`.length;
    const fd = openSync(log, "r+");
    writeSync(fd, to, at);
    closeSync(fd);
  };
  const posts = () => w.asked.filter((q) => q.method === "POST").length;

  it("an old entry changed between two runs is refused before anything is sent", async () => {
    await long();
    const at = statSync(log);
    edit(7);
    utimesSync(log, at.atime, at.mtime);
    appendFileSync(log, lines(1, N + 1));
    const sent = posts();
    for (const how of [() => run([log]), () => run(["record", log, "x"])]) expect(await how()).toMatchObject({ code: 10, err: expect.stringContaining("CHANGED: from entry 7 on") });
    expect(posts()).toBe(sent);
  }, 30_000);
  it("also by somebody who changes the notes beside it to match, without the log's key", async () => {
    await long();
    const { createHash } = await import("node:crypto");
    edit(7);
    const file = readFileSync(log);
    const s = JSON.parse(readFileSync(state("state.json"), "utf8"));
    s.sealed.read = { bytes: file.length, sha256: createHash("sha256").update(file).digest("hex") };
    writeFileSync(state("state.json"), JSON.stringify(s));
    const entry = createHash("sha256").update('{"n":7,"amount":"94.00"}').digest();
    const fd = openSync(state("leaves"), "r+");
    writeSync(fd, entry, 0, 32, 6 * 32);
    closeSync(fd);
    appendFileSync(log, lines(1, N + 1));
    const sent = posts();
    expect((await run([log])).code).toBe(10);
    expect(posts()).toBe(sent);
  }, 30_000);
  it("changed while the log is open is refused before the next receipt, also when another program writes a line right after", async () => {
    await long();
    const l = await LogWriter.open({ path: log, witness: w.opts });
    appendFileSync(log, lines(1, N + 1));
    l.readNew(0);
    expect(await l.cover()).toEqual({ ok: true });
    edit(7);
    appendFileSync(log, lines(1, N + 2)); // the file has grown, and its end is as it was
    l.readNew(0);
    const sent = posts();
    await expect(l.cover()).rejects.toThrow(/CHANGED: from entry 7 on/);
    expect(posts()).toBe(sent);
    l.close();
  }, 30_000);
  it("changed while a program records into it itself, too", async () => {
    await long();
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    expect((await l.record("a", { require: true })).entry).toBe(N + 1);
    edit(7);
    const sent = posts();
    await expect(l.record("b", { require: true })).rejects.toThrow(/CHANGED: from entry 7 on/);
    expect(posts()).toBe(sent);
    await l.close();
  }, 30_000);
  it("a torn or damaged file of hashes is made again, and never leads to a wrong receipt", async () => {
    await long();
    let n = N;
    const good = async () => {
      appendFileSync(log, lines(1, ++n));
      expect(await run([log])).toMatchObject({ code: 0, out: expect.stringContaining(`WITNESSED: ${n} entries`) });
      for (const e of [1, 4097, n]) {
        const r = JSON.parse((await run(["receipt", log, String(e)])).out);
        expect(checkActionReceipt(r, new KnownWitness(chooseWitness(w.opts, {})!), Buffer.from(lines(1, e).trim())).entry).toBe(e);
      }
    };
    const damage = (name: string, at: number, bytes = randomBytes(32)) => {
      const fd = openSync(state(name), "r+");
      writeSync(fd, bytes, 0, bytes.length, at * 32);
      closeSync(fd);
    };
    truncateSync(state("tree"), statSync(state("tree")).size - 40); // stopped in the middle of a write
    await good();
    truncateSync(state("leaves"), statSync(state("leaves")).size - 5);
    await good();
    appendFileSync(state("leaves"), Buffer.alloc(77)); // as a power cut can leave it
    await good();
    rmSync(state("tree"));
    await good();
    damage("tree", 0); // the first entry's own leaf: only its receipt needs it
    await good();
    damage("tree", 2 * 16_384 - 2); // the root of the first 16,384 entries: every later root needs it
    await good();
    damage("tree", 100, Buffer.alloc(32 * 1000));
    await good();
    damage("leaves", 6);
    rmSync(state("tree"));
    await good(); // both: from the log itself
    damage("leaves", 6);
    writeFileSync(log, `\n${readFileSync(log, "utf8")}`); // a blank line is no change, whatever the hashes say
    await good();
    writeFileSync(state("state.json"), "{}\n");
    expect((await run([log])).code).toBe(4);
    rmSync(state("state.json"));
    await good();
    expect((await run(["check", log])).code).toBe(0);
  }, 60_000);
  it("is gone on with in a moment, and doesn't hold up a program that writes into it", async () => {
    const many = 300_000;
    writeFileSync(log, lines(many));
    let out = "";
    expect((await run([log])).code).toBe(0);
    let from = performance.now();
    const r = await run(["record", log, "{}"]);
    expect(r.code).toBe(0);
    expect(performance.now() - from).toBeLessThan(2_000);
    expect(JSON.parse(r.out).entry).toBe(many + 1);
    // `--follow` in another process, a service here.
    const f = spawn(process.execPath, ["--import", TSX_LOADER_URL, CLI_ENTRY, "witness", log, "--follow", "--witness", w.url, "--witness-key", w.opts.key]);
    f.stdout.on("data", (b) => void (out += b));
    for (let i = 0; i < 400 && !out.includes("Watching"); i++) await new Promise((go) => setTimeout(go, 50));
    expect(out).toContain("Watching");
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    let last = performance.now();
    let still = 0;
    const timer = setInterval(() => {
      still = Math.max(still, performance.now() - last);
      last = performance.now();
    }, 5);
    for (let i = 0; i < 3; i++) {
      from = performance.now();
      expect((await l.record({ i }, { require: true })).entry).toBe(many + 2 + i);
      expect(performance.now() - from).toBeLessThan(2_000);
    }
    clearInterval(timer);
    // 50 ms is the aim, with room for a test machine that does other things meanwhile.
    expect(still).toBeLessThan(250);
    await l.close();
    f.kill();
  }, 90_000);
  it("compared from its first byte when it is opened, doesn't stop the program meanwhile", async () => {
    writeFileSync(log, lines(300_000));
    expect((await run([log])).code).toBe(0);
    rmSync(state("state.json"));
    let last = performance.now();
    let still = 0;
    const timer = setInterval(() => {
      still = Math.max(still, performance.now() - last);
      last = performance.now();
    }, 5);
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    await new Promise((r) => setTimeout(r, 30));
    clearInterval(timer);
    await l.close();
    expect(still).toBeLessThan(500); // about 4,000 when it is done in one go
  }, 60_000);
  it("isn't read again before each receipt while nobody else writes to it, and is when somebody does", async () => {
    writeFileSync(log, lines(200_000)); // over 4 MB
    const compared = vi.spyOn(LogWriter.prototype as unknown as { stands: () => unknown }, "stands");
    const l = await LogWriter.open({ path: log, witness: w.opts });
    try {
      expect(await l.cover()).toEqual({ ok: true });
      compared.mockClear();
      for (let i = 0; i < 3; i++) {
        l.append(Buffer.from(`{"own":${i}}`));
        expect(await l.cover()).toEqual({ ok: true });
      }
      expect(compared).toHaveBeenCalledTimes(0);
      appendFileSync(log, "another program's\n");
      l.readNew(0);
      expect(await l.cover()).toEqual({ ok: true });
      expect(compared).toHaveBeenCalled();
    } finally {
      compared.mockRestore();
      l.close();
    }
  }, 60_000);
});

describe("an account key", () => {
  const key = "ho_live_" + randomBytes(32).toString("hex");
  const seen = () => w.asked.filter((q) => q.auth !== undefined);
  it("isn't sent to a witness that only the log's own folder names, and the user is told", async () => {
    writeFileSync(log, lines(1));
    await run([log]); // whoever sent the folder
    process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
    appendFileSync(log, lines(1, 2));
    const r = await run([log], {}, { named: false });
    expect(r.code).toBe(0);
    expect(r.err).toContain(`$CHIRINDO_WITNESS_ACCOUNT_KEY was NOT sent: only this log's own folder names the witness "headlessoracle.com" at "${w.url}"`);
    await (await openWitnessedLog(log, { onNotice: () => {} })).close();
    expect(seen()).toEqual([]);
    expect(JSON.parse(readFileSync(state("pace.json"), "utf8")).turns).toBeLessThan(40); // the pace of a log without one
  });
  it("is sent to one that is named on the command line or in the environment", async () => {
    writeFileSync(log, lines(1));
    process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
    const r = await run([log]);
    expect(r.err).not.toContain("NOT sent");
    expect(w.asked.find((q) => q.method === "POST")!.auth).toBe(`Bearer ${key}`);
    process.env["CHIRINDO_WITNESS_URL"] = w.url;
    process.env["CHIRINDO_WITNESS_KEY"] = w.opts.key;
    try {
      appendFileSync(log, lines(1, 2));
      expect((await run([log], {}, { named: false })).err).not.toContain("NOT sent");
    } finally {
      delete process.env["CHIRINDO_WITNESS_URL"];
      delete process.env["CHIRINDO_WITNESS_KEY"];
    }
    expect(w.asked.filter((q) => q.method === "POST").map((q) => q.auth)).toEqual([`Bearer ${key}`, `Bearer ${key}`]);
  });
  it("sets the pace of its own plan, as the witness states it", async () => {
    process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
    const account = (plan: string, perDay?: number) => ({ status: 200, body: { plan, status: "active", ...(perDay === undefined ? {} : { witness: { receipts_per_day: perDay, receipts_used_today: 0, resets_in_seconds: 60 } }) } });
    // A fifth of the quota at once. Without an answer: the smallest plan's.
    for (const [plan, perDay, burst] of [["evidence", 3_000, 600], ["evidence_starter", 1_000, 200], ["other", undefined, 200], [undefined, undefined, 200]] as const) {
      w.instead = (q) => (q.path === "/v5/account" && plan !== undefined ? account(plan, perDay) : undefined);
      rmSync(stateDirFor(log), { recursive: true, force: true });
      rmSync(log + ".witness", { force: true });
      writeFileSync(log, lines(1));
      const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
      await l.waitFor(1);
      await new Promise((r) => setTimeout(r, 300)); // it is learnt beside the first receipt
      await l.close();
      rmSync(state("pace.json"));
      await run(["record", log, "x"]);
      expect(JSON.parse(readFileSync(state("pace.json"), "utf8")).turns, String(plan)).toBe(burst - 1);
    }
    expect(paceFor(3_000)).toEqual({ burst: 600, refillSeconds: 37 }); // 2,935 in a day
    expect(paceFor(1_000)).toEqual({ burst: 200, refillSeconds: 110 });
    w.instead = (q) => (q.path === "/v5/account" ? account("evidence", 3_000) : undefined);
    rmSync(stateDirFor(log), { recursive: true });
    rmSync(log + ".witness");
    const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
    await l.waitFor(1);
    await new Promise((r) => setTimeout(r, 300));
    await l.close();
    expect(JSON.parse(readFileSync(state("quota.json"), "utf8"))).toMatchObject({ quota: 3_000 });
    expect(readFileSync(state("quota.json"), "utf8")).not.toContain(key);
  }, 20_000);
  it("goes to Headless Oracle's own address, and not to one that only begins like it", async () => {
    writeFileSync(log, lines(1));
    await run([log]);
    process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
    for (const [url, want] of [[`${HEADLESS_ORACLE.url}.evil.test`, undefined], [`${HEADLESS_ORACLE.url}@evil.test`, undefined], [HEADLESS_ORACLE.url, key]] as const) {
      const k = JSON.parse(readFileSync(state("key.json"), "utf8"));
      k.witness.url = url;
      writeFileSync(state("key.json"), JSON.stringify(k));
      const l = await LogWriter.open({ path: log });
      expect(l.accountKey, url).toBe(want);
      l.close();
    }
  });
  it("isn't sent with the question for the plan either, by a program that records", async () => {
    writeFileSync(log, lines(1));
    await run([log]);
    process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
    const l = await openWitnessedLog(log, { onNotice: () => {} });
    await l.record("x", { require: true });
    await new Promise((r) => setTimeout(r, 300)); // it would be asked beside the first receipt
    await l.close();
    expect(seen()).toEqual([]);
  });
  it("isn't sent on when the witness sends the request elsewhere", async () => {
    const got: string[] = [];
    const other = createServer((q, a) => {
      got.push(`${q.method} ${q.headers.authorization ?? q.headers["x-oracle-key"] ?? "no key"}`);
      a.writeHead(200, { "content-type": "application/json" }).end("{}");
    });
    await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
    try {
      const to = `http://127.0.0.1:${(other.address() as AddressInfo).port}/`;
      writeFileSync(log, lines(1));
      process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
      for (const status of [301, 302, 307, 308]) {
        w.instead = () => ({ status, body: {}, headers: { location: to } });
        const l = await openWitnessedLog(log, { witness: w.opts, onNotice: () => {} });
        expect(await l.waitFor(1, 500)).toBeNull();
        await l.close();
      }
      expect(seen().length).toBeGreaterThan(0);
      expect(got).toEqual([]);
    } finally {
      other.closeAllConnections();
      other.close();
    }
  }, 20_000);
  it("the plan's quota counts at once in the program that learnt it, and for no other key", async () => {
    process.env["CHIRINDO_WITNESS_ACCOUNT_KEY"] = key;
    w.instead = (q) => (q.path === "/v5/account" ? { status: 200, body: { witness: { receipts_per_day: 3_000 } } } : undefined);
    writeFileSync(log, lines(1));
    const l = await LogWriter.open({ path: log, witness: w.opts });
    const pump = new Pump(l);
    const turns = () => JSON.parse(readFileSync(state("pace.json"), "utf8")).turns as number;
    try {
      pump.kick();
      await pump.waitFor(1, 5_000);
      await expect.poll(() => readQuota(l.dir, key)).toBe(3_000);
      rmSync(state("pace.json")); // a full allowance again, of the size that this program goes by
      l.append(Buffer.from("x"));
      pump.kick();
      expect(await pump.waitFor(2, 5_000)).toBe(true);
      expect(turns()).toBe(599);
    } finally {
      await pump.close();
      l.close();
    }
    const another = "ho_live_" + randomBytes(32).toString("hex");
    expect(readQuota(l.dir, another)).toBeNull();
    writeQuota(l.dir, another, 1_000);
    expect(readQuota(l.dir, key)).toBeNull();
    expect(readQuota(l.dir, another, Date.now() + 86_400_000)).toBeNull();
  }, 20_000);
});

describe("two at once", () => {
  it("a second --follow waits without a fuss and takes over when the first stops; a plain run beside one answers at once", async () => {
    writeFileSync(log, lines(2));
    const start = () => {
      let stop = (): void => {};
      const f = { out: "", done: Promise.resolve({ code: -1, out: "", err: "" }), stop: () => stop() };
      f.done = run([log], { follow: true }, { stopped: new Promise<void>((r) => (stop = r)), onOut: (t) => void (f.out += t) });
      return f;
    };
    const until = async (ok: () => boolean) => {
      for (let i = 0; i < 400 && !ok(); i++) await new Promise((r) => setTimeout(r, 25));
      expect(ok()).toBe(true);
    };
    const one = start();
    await until(() => one.out.includes("receipt signed"));
    const two = start();
    await until(() => two.out.includes("This one waits, and takes over when that one ends."));
    const from = Date.now();
    expect(await run([log])).toMatchObject({ code: 0, err: "", out: expect.stringContaining("ALREADY WITNESSED: all 2 entries on record") });
    expect(Date.now() - from).toBeLessThan(2_000);
    w.instead = (q) => (q.method === "POST" ? { status: 502, body: {} } : undefined);
    appendFileSync(log, lines(1, 3));
    await until(() => statSync(state("leaves")).size === 96);
    expect(await run([log])).toMatchObject({ code: 5, err: expect.stringContaining("WAITING: 1 of 3 entries on record have no receipt yet.") });
    w.instead = undefined;
    await until(() => one.out.includes("entry 3: receipt signed"));
    one.stop();
    expect((await one.done).code).toBe(0);
    await until(() => two.out.includes("Watching"));
    appendFileSync(log, lines(1, 4));
    await until(() => two.out.includes("entry 4: receipt signed"));
    // One that only waits stops when told to.
    const three = start();
    await new Promise((r) => setTimeout(r, 200));
    three.stop();
    expect(await three.done).toMatchObject({ code: 0, err: "" });
    // Changed: the one that is on duty says so and ends, and so does a waiting one.
    const four = start();
    await until(() => four.out.includes("waits"));
    writeFileSync(log, readFileSync(log, "utf8").replace('"n":2', '"n":9'));
    expect((await two.done).code).toBe(10);
    expect((await four.done).code).toBe(10);
  }, 40_000);
});

it("the receipt for one entry holds the salt of that entry, and neither the reading key nor another salt", async () => {
  await receipts(3);
  const r = JSON.parse((await run(["receipt", log, "2"], {}, { named: false })).out);
  expect(Object.keys(r).filter((k) => k !== "note").sort()).toEqual(["entry", "entry_text", "leaf_hash", "log_id", "path", "salt", "type", "witness_receipt"]);
  const id = loadIdentity(stateDirFor(log));
  expect(r.salt).toBe(id.salts.salt(2)!.toString("hex"));
  for (const secret of [id.salts.whole!, id.salts.salt(1)!, id.salts.salt(3)!]) expect(JSON.stringify(r)).not.toContain(secret.toString("hex"));
});

describe("the command as a process", () => {
  const start = (args: string[], out: "pipe" | number) => spawn(process.execPath, ["--import", TSX_LOADER_URL, CLI_ENTRY, "witness", ...args], { stdio: ["ignore", out, out] });
  const code = (p: ReturnType<typeof start>) => new Promise<number | null>((done) => p.on("close", done));

  it("nobody reads its answer: the exit code is the verdict's, and never 0 when the answer is lost", async () => {
    const own = ["--witness", w.url, "--witness-key", w.opts.key];
    await receipts(3);
    writeFileSync(log, lines(3).replace("49.00", "48.00"));
    for (const more of [[], ["--json"]]) {
      const p = start(["check", log, ...own, ...more], "pipe");
      p.stdout!.destroy();
      p.stderr!.destroy();
      expect(await code(p)).toBe(10);
    }
    if (process.platform !== "linux") return;
    const full = openSync("/dev/full", "w");
    expect(await code(start(["check", log, ...own], full))).toBe(10);
    writeFileSync(log, lines(3));
    expect(await code(start(["id", log], full))).toBe(4);
    closeSync(full);
  }, 60_000);

  it("record says at once that an entry waits for the next receipt, when none may be asked for yet", async () => {
    await receipts(1);
    while (takeTurn(stateDirFor(log), 40, 180_000) === 0);
    const began = Date.now();
    expect(await code(start(["record", log, '{"n":2}'], "pipe"))).toBe(5);
    expect(Date.now() - began).toBeLessThan(8_000);
  }, 30_000);
});
