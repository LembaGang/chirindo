// examples/witness-postgres against a real Postgres, when this machine has one: rows are
// written and read by sessions whose settings differ, as applications' do. The server is
// made for this test, listens on no port and is gone after it.

import { execFileSync, spawn, spawnSync } from "node:child_process";
import { chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";

const EXAMPLE = resolve(import.meta.dirname, "..", "examples", "witness-postgres");
const BASE = "/usr/lib/postgresql";
const bin = existsSync(BASE) ? readdirSync(BASE).map((v) => join(BASE, v, "bin")).filter((b) => existsSync(join(b, "initdb"))).at(-1) : undefined;
// Postgres refuses to run as root.
const as = process.getuid?.() === 0 ? { uid: 65534, gid: 65534 } : {};

describe.skipIf(bin === undefined)("examples/witness-postgres", () => {
  let dir: string;
  let url: string;
  let rw: RunningWitness;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "wpg-"));
    chmodSync(dir, 0o755);
    const data = join(dir, "pg");
    mkdirSync(data);
    if (as.uid !== undefined) chownSync(data, as.uid, as.gid!);
    execFileSync(join(bin!, "initdb"), ["-D", join(data, "db"), "-A", "trust", "-U", "postgres", "--no-sync"], { ...as, stdio: "ignore", cwd: data });
    execFileSync(join(bin!, "pg_ctl"), ["-D", join(data, "db"), "-o", `-c listen_addresses= -k ${data}`, "-l", join(data, "log"), "-w", "start"], { ...as, stdio: "ignore", cwd: data });
    url = `postgresql://postgres@/postgres?host=${encodeURIComponent(data)}`;
    rw = await startReferenceWitness({ name: "witness.test" });
  }, 60_000);
  afterAll(async () => {
    spawnSync(join(bin!, "pg_ctl"), ["-D", join(dir, "pg", "db"), "-m", "immediate", "stop"], { ...as, stdio: "ignore", cwd: join(dir, "pg") });
    await rw.close();
    rmSync(dir, { recursive: true, force: true });
  }, 60_000);

  // Runs SQL in a session of its own with these settings.
  const sql = (text: string, set: Record<string, string> = {}): string =>
    execFileSync("psql", [url, "-Xqtc", `${Object.entries(set).map(([k, v]) => (k === "search_path" ? `set ${k} = ${v};` : `set ${k} = '${v}';`)).join(" ")} ${text}`, "-A", "-v", "ON_ERROR_STOP=1"], { encoding: "utf8" }).trim();
  const file = (name: string, text = readFileSync(join(EXAMPLE, name), "utf8")): void => void execFileSync("psql", [url, "-Xq", "-1", "-v", "ON_ERROR_STOP=1", "-f", "-"], { input: text });

  const SESSIONS: Record<string, string>[] = [
    {},
    { timezone: "Asia/Kolkata" },
    { timezone: "America/New_York", datestyle: "German, DMY" },
    { intervalstyle: "iso_8601", extra_float_digits: "0" },
    { bytea_output: "escape", lc_monetary: "C.UTF-8", extra_float_digits: "-3" },
    { search_path: "pg_catalog, public", intervalstyle: "sql_standard", datestyle: "SQL, MDY", timezone: "Africa/Accra" },
  ];
  // One column of every kind whose text depends on a setting of the session.
  const VALUES = "'2026-12-23 10:00:00.123456+02', '2026-12-23 10:00:00', '2026-12-23', '1 year 2 days 03:04:05.6', 0.1::float8 + 0.2, 1.1::real / 3, '\\x00ff5c', '1234.50', '[2026-12-23 10:00+00, 2026-12-24 10:00+00)', array['2026-12-23 10:00:00+00'::timestamptz], 'payouts'";

  it("sessions with other settings read no difference where there is none, and the one that there is", () => {
    sql("create table payouts (id bigint generated always as identity primary key, at timestamptz, local timestamp, day date, took interval, rate float8, small real, raw bytea, price money, during tstzrange, times timestamptz[], what regclass, note text)");
    for (const s of SESSIONS) sql(`insert into payouts (at, local, day, took, rate, small, raw, price, during, times, what) values (${VALUES})`, s);
    file("agent_log.sql");
    file("existing_table.sql");
    for (const s of SESSIONS) {
      sql(`insert into payouts (at, local, day, took, rate, small, raw, price, during, times, what) values (${VALUES})`, s);
      sql("update payouts set note = 'seen' where id = (select max(id) from payouts)", s);
    }
    sql("delete from payouts where id = 2", SESSIONS[1]);
    for (const s of SESSIONS) expect(sql("select id, in_log, in_table from agent_log_differs", s), JSON.stringify(s)).toBe("");
    expect(sql("select * from public.agent_log_differs", { search_path: "pg_catalog" })).toBe("");
    expect(sql("select count(distinct (action->'row') - 'id'::text) from agent_log where action->>'op' = 'insert'")).toBe("1");

    sql("alter table payouts disable trigger agent_log_row; update payouts set rate = rate + 1e-16 where id = 7; update payouts set rate = 0.31 where id = 3; delete from payouts where id = 4; alter table payouts enable trigger agent_log_row");
    for (const s of SESSIONS) expect(sql("select id from agent_log_differs order by id", s), JSON.stringify(s)).toBe("3\n4\n7");
  }, 60_000);

  it("its export is the same bytes in every session, and an edited row reads CHANGED", async () => {
    const out = join(dir, "agent_log.ndjson");
    const made = (env: Record<string, string>): string => {
      execFileSync("sh", [join(EXAMPLE, "export.sh"), out], { env: { ...process.env, DATABASE_URL: url, ...env } });
      return readFileSync(out, "utf8");
    };
    const first = made({});
    expect(first.trim().split("\n").length).toBeGreaterThan(15);
    sql("alter role postgres set timezone = 'Asia/Kolkata'; alter role postgres set datestyle = 'German, DMY'; alter role postgres set extra_float_digits = 0");
    expect(made({ PGTZ: "America/New_York", PGDATESTYLE: "SQL" })).toBe(first);
    const run = (positional: string[]) => runWitnessCli({ positional, flags: new Map<string, string | true>([["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", "witness.test"]]) }, { out: () => {}, err: () => {}, stdin: () => Buffer.alloc(0), stopped: () => new Promise(() => {}) });
    expect(await run([out])).toBe(0);
    expect(await run(["check", out])).toBe(0);
    expect(spawnSync("psql", [url, "-Xqc", "update agent_log set action = '{}' where seq = 7"], { encoding: "utf8" }).stderr).toContain("agent_log is only added to");
    sql("alter table agent_log disable trigger all; update agent_log set action = '{}' where seq = 7; alter table agent_log enable trigger all");
    made({});
    expect(await run([out])).toBe(10);
  }, 60_000);

  it("20 connections at once, each with its settings: every entry checks and nothing differs", async () => {
    sql("create schema busy; set search_path = busy; create table payouts (id bigint generated always as identity primary key, at timestamptz default now(), took interval default '90 minutes', amount float8); insert into payouts (amount) select n / 7.0 from generate_series(1, 50) n");
    const own = (name: string): string => `set search_path = busy;\n${readFileSync(join(EXAMPLE, name), "utf8")}`;
    file("", own("agent_log.sql"));
    file("", own("existing_table.sql"));
    const one = (c: number): Promise<number> => new Promise((done) => {
      const set = Object.entries(SESSIONS[c % SESSIONS.length]!).filter(([k]) => k !== "search_path").map(([k, v]) => `set ${k} = '${v}';`).join("\n");
      const p = spawn("psql", [url, "-Xq", "-v", "ON_ERROR_STOP=1"], { stdio: ["pipe", "ignore", "inherit"] });
      p.stdin.end(`${set}\nset search_path = busy;\n${`insert into payouts (amount) values (${c} / 7.0);\nupdate payouts set amount = amount + 1.1 where id = ${c + 1};\n`.repeat(5)}`);
      p.on("close", done);
    });
    expect(await Promise.all(Array.from({ length: 20 }, (_, c) => one(c)))).toEqual(Array(20).fill(0));
    expect(sql("set search_path = busy; select count(*), max(seq) from agent_log")).toBe("250|250");
    for (const s of SESSIONS) expect(sql("set search_path = busy; select * from agent_log_differs", s), JSON.stringify(s)).toBe("");
  }, 60_000);

  it("works for a table whose key is a time or a word", () => {
    sql("create schema other; set search_path = other; create table payouts (id timestamptz primary key, n int)");
    sql("insert into other.payouts values ('2026-12-23 10:00+00', 1)", { timezone: "Asia/Kolkata" });
    const own = (name: string): string => `set search_path = other;\n${readFileSync(join(EXAMPLE, name), "utf8")}`;
    file("", own("agent_log.sql"));
    file("", own("existing_table.sql"));
    for (const s of [{}, { timezone: "America/New_York" }]) {
      sql("set search_path = other; update payouts set n = n + 1", s);
      for (const r of [{}, { timezone: "Africa/Accra" }]) expect(sql("set search_path = other; select * from agent_log_differs", r)).toBe("");
    }
  }, 60_000);
});
