// The skill in skills/ and the files beside it that tell agents and directories about the
// package: every command in the skill is run as it stands there, and what it says of the
// answers is what the commands say. What npm packs is named file by file.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { TOOLS } from "../src/witness-log/mcp.js";
import { EXIT } from "../src/witness-log/state.js";
import { ROOT } from "./trial-helpers.js";

const read = (f: string): string => readFileSync(join(ROOT, f), "utf8").replace(/\r\n/g, "\n");
const skill = read("skills/prove-agent-log/SKILL.md");
const { name, version } = JSON.parse(read("package.json")) as { name: string; version: string };
// The commands name one published version, no newer than this one: while a new version waits
// for its approval on npm, whoever reads the skill on GitHub can still run every line.
const named = [...new Set([...skill.matchAll(/chirindo@(\d+\.\d+\.\d+)/g)].map((m) => m[1]!))];
const start = `npx -y ${name}@${named[0]} witness `;

describe("the skill", () => {
  let dir: string;
  let rw: RunningWitness;
  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "sk-"));
    rw = await startReferenceWitness({ dir: join(dir, "witness"), name: "witness.test" });
  });
  afterAll(async () => {
    await rw.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it("names one version, and none newer than this package", () => {
    expect(named).toHaveLength(1);
    const [n, v] = [named[0]!, version].map((x) => x.split(".").map(Number)) as [number[], number[]];
    expect(n[0]! - v[0]! || n[1]! - v[1]! || n[2]! - v[2]!).toBeLessThanOrEqual(0);
    expect(n[0]! || n[1]! - 9).toBeGreaterThanOrEqual(0); // the skill's commands came with 0.9.0
  });

  it("every command in it does what it says, in the order in which they stand there", async () => {
    const commands = [...skill.matchAll(/^npx .*$/gm)].map((m) => m[0]);
    expect(commands.filter((c) => !c.startsWith(start))).toEqual([]);
    let id = "";
    const run = async (line: string): Promise<{ code: number; out: string }> => {
      const args = line.slice(start.length).replace("<log ID>", id).replace("/full/path/to/", "").match(/'[^']*'|\S+/g)!.map((a) => a.replace(/^'|'$/g, "").replace(/^(agent\.log|r1\.json)$/, join(dir, "$1")));
      const flags = new Map<string, string | true>([["witness", rw.url], ["witness-key", rw.publicKeyHex], ["witness-name", "witness.test"]]);
      const positional: string[] = [];
      for (let i = 0; i < args.length; i++) {
        if (!args[i]!.startsWith("--")) positional.push(args[i]!);
        else flags.set(args[i]!.slice(2), args[i] === "--follow" ? true : args[++i]!);
      }
      if (positional[0] === "receipt") for (const f of ["witness", "witness-key", "witness-name"]) flags.delete(f);
      let out = "";
      const code = await runWitnessCli({ positional, flags }, { out: (t) => void (out += t), err: (t) => void (positional[0] === "id" || (out += t)), stdin: () => Buffer.alloc(0), stopped: () => Promise.resolve() });
      if (positional[0] === "id") id = out.trim();
      return { code, out };
    };
    const got: [string, number, string][] = [];
    for (const c of commands) {
      if (c.includes(" witness mcp ")) continue; // its tools are looked at below
      const { code, out } = await run(c);
      got.push([c.slice(start.length).split(" ").filter((w) => !w.startsWith("{") && !w.startsWith("'")).join(" "), code, out.split("\n")[0]!]);
      if (c.includes(" record ")) expect((await run(c)).code).toBe(0); // a second entry, for the later commands
    }
    expect(got).toEqual([
      ["id agent.log", 0, id],
      ["record agent.log", 0, expect.any(String)],
      ["agent.log --follow", 0, expect.any(String)],
      ["evidence agent.log", 0, expect.any(String)],
      ["receipt agent.log 1 --out r1.json", 0, expect.any(String)],
      ["verify r1.json", 0, expect.stringMatching(/^VALID/)],
      ["check agent.log --id <log ID>", 0, expect.stringMatching(/^UNCHANGED/)],
      ["check --id <log ID> --max-age 24h", 0, expect.stringMatching(/^NOT QUIET/)],
    ]);
    expect((await run(`${start}check --id <log ID> --max-age 1m`)).code).toBe(0);
  }, 30_000);

  it("names the tools that the MCP server has, and the exit codes that the commands have", () => {
    expect([...skill.matchAll(/^\| `(\w+_\w+)` \|/gm)].map((m) => m[1]).sort()).toEqual(TOOLS.map((t) => t.name).sort());
    const code = (first: string): string | undefined => new RegExp(`^\\| \`${first}\` \\| ([^|]+) \\|`, "m").exec(skill)?.[1];
    expect([code("UNCHANGED"), code("CHANGED"), code("SHORTER"), code("ERASED")]).toEqual([EXIT.ok, EXIT.changed, EXIT.shorter, EXIT.erased].map(String));
    expect(code("UNCHANGED through entry 3 of 5")).toBe(String(EXIT.waiting));
    expect(code("NOT CHECKED")).toBe(`${EXIT.usage}, ${EXIT.unreachable}, ${EXIT.unreadable}, ${EXIT.waiting} or ${EXIT.readingKey}`);
    expect(skill).toContain(`\`QUIET\`, exit ${EXIT.quiet}:`);
  });
});

it("npm packs the build, the skill, the spec and the examples that the README sends a user to, and nothing else", () => {
  const [pack] = JSON.parse(execFileSync("npm", ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: ROOT, encoding: "utf8", shell: process.platform === "win32" })) as { files: { path: string }[] }[];
  expect(pack!.files.map((f) => f.path).filter((p) => !p.startsWith("dist/")).sort()).toEqual([
    "LICENSE", "NOTICE", "README.md", "package.json", "docs/spec/witness-log-1.md", "skills/prove-agent-log/SKILL.md",
    "examples/keep-running/Dockerfile", "examples/keep-running/README.md", "examples/keep-running/chirindo-witness.service", "examples/keep-running/compose.yaml",
    "examples/witness-details/README.md", "examples/witness-details/details.mjs",
    "examples/witness-postgres/README.md", "examples/witness-postgres/agent_log.sql", "examples/witness-postgres/existing_table.sql", "examples/witness-postgres/export.sh",
  ].sort());
}, 60_000);
