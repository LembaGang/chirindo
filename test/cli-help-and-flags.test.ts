// L-21. Every chirindo command: `--help` and `-h` print its usage, exit 0 and
// leave no trace (no file or folder, no key, no listening socket, no outbound
// connection); a flag the command does not read is refused with exit 2 before
// the command does anything, and so is an argument beyond the ones its usage
// names or any argument after `--` (proxy alone takes those: its downstream
// command). Before L-21, `verify --polcy other.json` (a typo of --policy),
// `verify chain.jsonl policy.json` and `verify chain.jsonl -- --policy x` all
// printed VALID, and `witness-serve --help` started a witness on
// 127.0.0.1:8787 and wrote ./witness-data with a private key.
//
// Each run happens in a new, empty working folder, with a guard module loaded
// into the CLI process that reports (never blocks) every listen, outbound
// connect, UDP bind and fetch on stderr, so "nothing was bound or sent" is
// observed, not assumed. Fixtures live in a separate folder whose listing is
// compared before and after each refused run.

import { spawn } from "node:child_process";
import { readdirSync, statSync, writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { loadPolicy } from "../src/policy.js";
import { runProxy } from "../src/proxy.js";
import {
  CLI_E2E_TIMEOUT_MS,
  CLI_ENTRY,
  TSX_LOADER_URL,
  cleanupTmpDir,
  collectJsonLines,
  initIdentity,
  makeClientPipes,
  makeFakeDownstream,
  makeTmpDir,
  writeLine,
  writePolicy,
} from "./helpers.js";

// Every command the CLI dispatches. The first test proves this list equals the
// commands named in `chirindo --help`, so a new command cannot skip these tests.
const COMMANDS = [
  "init",
  "export-jwks",
  "proxy",
  "checkpoint",
  "verify",
  "trial-recorder",
  "otel-receiver",
  "trial-erase",
  "purchase-check",
  "payment",
  "issuer-pack",
  "issuer-pack-check",
  "issuer-proof-check",
  "witness-serve",
  "key-history-check",
] as const;
type Command = (typeof COMMANDS)[number];

const NET_MARK = "[cli-net-guard]";
const SPAWN_MS = 15_000;

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

let guardDir: string;
let guardUrl: string;

// The CLI as one process (tsx registered with --import, as runCliAsync does),
// in `cwd`, with the guard loaded. Rejects if the child is still running after
// SPAWN_MS (it is then killed): a --help that starts a server fails here.
function launch(args: string[], cwd: string): Promise<Run> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, ["--import", TSX_LOADER_URL, "--import", guardUrl, CLI_ENTRY, ...args], {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, CHIRINDO_WITNESS_ACCOUNT_KEY: "" },
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    child.stdout.setEncoding("utf8").on("data", (c: string) => (stdout += c));
    child.stderr.setEncoding("utf8").on("data", (c: string) => (stderr += c));
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      fail(new Error(`\`chirindo ${args.join(" ")}\` was still running after ${SPAWN_MS} ms (killed); stdout: ${stdout.slice(0, 300)} stderr: ${stderr.slice(0, 300)}`));
    }, SPAWN_MS);
    child.on("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fail(e);
    });
    child.on("close", (status) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      done({ status, stdout, stderr });
    });
  });
}

// Every path under `dir`, folders marked with a trailing slash, sorted.
function listing(dir: string, base = ""): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir).sort()) {
    const p = join(dir, e);
    if (statSync(p).isDirectory()) out.push(base + e + "/", ...listing(p, base + e + "/"));
    else out.push(base + e);
  }
  return out;
}

const cwds: string[] = [];
function emptyCwd(): string {
  const d = makeTmpDir("chirindo-l21-cwd-");
  cwds.push(d);
  return d;
}

beforeAll(() => {
  guardDir = makeTmpDir("chirindo-l21-guard-");
  const guard = join(guardDir, "net-guard.mjs");
  writeFileSync(
    guard,
    [
      'import net from "node:net";',
      'import dgram from "node:dgram";',
      `const say = (what) => process.stderr.write(${JSON.stringify(NET_MARK)} + " " + what + "\\n");`,
      "const listen = net.Server.prototype.listen;",
      'net.Server.prototype.listen = function (...a) { say("listen"); return listen.apply(this, a); };',
      "const connect = net.Socket.prototype.connect;",
      'net.Socket.prototype.connect = function (...a) { say("connect"); return connect.apply(this, a); };',
      "const bind = dgram.Socket.prototype.bind;",
      'dgram.Socket.prototype.bind = function (...a) { say("udp-bind"); return bind.apply(this, a); };',
      'if (typeof globalThis.fetch === "function") { const f = globalThis.fetch; globalThis.fetch = function (...a) { say("fetch"); return f.apply(this, a); }; }',
      "",
    ].join("\n"),
  );
  guardUrl = pathToFileURL(guard).href;
});

afterAll(() => {
  cleanupTmpDir(guardDir);
  for (const d of cwds) cleanupTmpDir(d);
});

describe("L-21: the command list", () => {
  it("covers every command `chirindo --help` names", async () => {
    const r = await launch(["--help"], emptyCwd());
    expect(r.status).toBe(0);
    const usage = r.stdout.slice(r.stdout.indexOf("\nUsage:\n"), r.stdout.indexOf("\n\n", r.stdout.indexOf("\nUsage:\n") + 1));
    const named = [...usage.matchAll(/^ {2}chirindo (\S+)/gm)].map((m) => m[1]);
    expect([...named].sort()).toEqual([...COMMANDS].sort());
  }, CLI_E2E_TIMEOUT_MS);
});

describe("L-21: --help and -h print usage, exit 0, and leave no trace", () => {
  for (const cmd of COMMANDS) {
    for (const flag of ["--help", "-h"]) {
      it(`${cmd} ${flag}`, async () => {
        const cwd = emptyCwd();
        const r = await launch([cmd, flag], cwd);
        expect(r.status, r.stderr).toBe(0);
        expect(r.stdout.startsWith("Usage:\n")).toBe(true);
        expect(r.stdout).toContain(`  chirindo ${cmd}`);
        // Its own usage, not the whole manual.
        expect(r.stdout).not.toContain("Exit codes:");
        expect(r.stderr).not.toContain(NET_MARK);
        expect(listing(cwd)).toEqual([]);
      }, CLI_E2E_TIMEOUT_MS);
    }
  }

  // --help wins wherever it stands, even after flags that would make the
  // command write: here a --dir / --data inside the working folder.
  const after: Array<[Command, string[]]> = [
    ["init", ["--dir", "made-by-init"]],
    ["witness-serve", ["--port", "0", "--data", "made-by-witness"]],
    ["payment", ["verify"]],
    ["otel-receiver", ["--port", "0", "--dir", "made-by-otel", "--no-witness"]],
  ];
  for (const [cmd, pre] of after) {
    for (const flag of ["--help", "-h"]) {
      it(`${cmd} ${pre.join(" ")} ${flag}`, async () => {
        const cwd = emptyCwd();
        const r = await launch([cmd, ...pre, flag], cwd);
        expect(r.status, r.stderr).toBe(0);
        expect(r.stdout).toContain(`  chirindo ${cmd}`);
        expect(r.stderr).not.toContain(NET_MARK);
        expect(listing(cwd)).toEqual([]);
      }, CLI_E2E_TIMEOUT_MS);
    }
  }

  it("proxy: a --help after `--` belongs to the downstream command, so it is not proxy's help", async () => {
    const cwd = emptyCwd();
    // No --policy: proxy's own usage error (exit 2), not its help (exit 0).
    const r = await launch(["proxy", "--", "some-server", "--help"], cwd);
    expect(r.status).toBe(2);
    expect(r.stdout).toBe("");
    expect(listing(cwd)).toEqual([]);
  }, CLI_E2E_TIMEOUT_MS);
});

// `chirindo witness` has commands of its own, with their flags in
// src/witness-log/command.ts, and an entry may begin with a dash. The general
// help names it above the Usage block. The rule is the same.
describe("L-21: chirindo witness <command> keeps the same rule by its own table", () => {
  const LOG = '{"at":"2026-12-27T10:00:00Z","n":1}\n';
  // Arguments that each command would otherwise run with.
  const usable: Record<string, string[]> = {
    "": ["a.log"], id: ["a.log"], record: ["a.log", "{}"], receipt: ["a.log", "1"], check: ["a.log"], verify: ["r.json"], evidence: ["a.log"],
    successor: ["a.log", "b.log"], keepers: ["a.log"], batches: ["a.log"], mcp: ["a.log"],
  };
  const inFolder = async (args: string[]): Promise<Run & { left: string[] }> => {
    const cwd = emptyCwd();
    writeFileSync(join(cwd, "a.log"), LOG);
    const r = await launch(["witness", ...args], cwd);
    expect(readFileSync(join(cwd, "a.log"), "utf8")).toBe(LOG);
    return { ...r, left: listing(cwd) };
  };

  it("covers every command that chirindo witness --help names", async () => {
    const r = await launch(["witness", "--help"], emptyCwd());
    const named = [...r.stdout.matchAll(/^ {2}chirindo witness (?:([a-z]+)|<log>)/gm)].map((m) => m[1] ?? "");
    expect([...new Set(named)].sort()).toEqual(Object.keys(usable).sort());
    expect((await launch(["--help"], emptyCwd())).stdout).toContain("chirindo witness --help");
  }, CLI_E2E_TIMEOUT_MS);

  for (const [sub, args] of Object.entries(usable)) {
    const at = sub === "" ? [] : [sub];
    const name = `witness ${sub || "<log>"}`;
    it(`${name}: --help and -h print its help and leave no trace`, async () => {
      for (const a of [[...at, "--help"], [...at, "-h"], [...at, ...args, "--help"]]) {
        const r = await inFolder(a);
        expect(r.status, a.join(" ") + r.stderr).toBe(0);
        expect(r.stdout).toContain(`chirindo witness ${sub || "<log>"}`);
        expect(r.stderr).not.toContain(NET_MARK);
        expect(r.left).toEqual(["a.log"]);
      }
    }, 3 * CLI_E2E_TIMEOUT_MS);
    it(`${name}: a flag, one more argument, or an argument after -- that it doesn't read is refused before anything is done`, async () => {
      const more: Array<[string[], RegExp]> = [[["--no-such-flag"], /--no-such-flag doesn't go with/], [["--", "tail"], /nothing is read after --\. Put "tail" before it/]];
      // check and keepers take any number of files: one that isn't there is refused by its name.
      more.push([["extra"], ["check", "keepers"].includes(sub) ? /"extra"/ : /takes|one log at a time/]);
      for (const [extra, said] of more) {
        const r = await inFolder([...at, ...args, ...extra]);
        expect(r.status, extra.join(" ") + r.stdout + r.stderr).toBe(2);
        expect(r.stdout).toBe("");
        expect(r.stderr).toMatch(said);
        expect(r.stderr).not.toContain(NET_MARK);
        expect(r.left).toEqual(["a.log"]);
      }
    }, 3 * CLI_E2E_TIMEOUT_MS);
  }

  it("an entry may begin with a dash", async () => {
    const cwd = emptyCwd();
    const r = await launch(["witness", "record", "a.log", "-5 degrees", "--witness", "http://127.0.0.1:9", "--witness-key", "ab".repeat(32)], cwd);
    expect(r.status, r.stderr).not.toBe(2);
    expect(readFileSync(join(cwd, "a.log"), "utf8")).toContain("-5 degrees");
  }, CLI_E2E_TIMEOUT_MS);
});

// A chain made by the proxy under a policy, as test/cli-verify-e2e.test.ts
// makes one: its receipts sign gate.policy_digest.
async function buildChain(dir: string): Promise<{ chainPath: string; identityPath: string; policyPath: string }> {
  const identity = await initIdentity(dir);
  const policyPath = writePolicy(dir, { deny: [] });
  const chainPath = join(dir, "chain.jsonl");
  const { clientIn, clientOut } = makeClientPipes();
  const downstream = makeFakeDownstream();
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
    sessionId: "sess-l21",
    serverLabel: "fake",
    chainPath,
    log: () => {},
  });
  downstream.fromClient.on("data", (chunk: Buffer | string) => {
    for (const line of chunk.toString("utf8").split("\n").filter((l) => l.trim())) {
      const req = JSON.parse(line) as { id: number; method: string };
      if (req.method === "tools/call") {
        downstream.toClient.write(JSON.stringify({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: "ok" }], isError: false } }) + "\n");
      }
    }
  });
  const collector = collectJsonLines(clientOut, (m) => typeof m === "object" && m !== null && (m as { id?: unknown }).id === 1);
  writeLine(clientIn, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", arguments: { text: "hi" } } });
  await collector;
  downstream.exit(0);
  await handle.done;
  return { chainPath, identityPath: join(dir, "identity.json"), policyPath };
}

describe("L-21: a flag the command does not read is refused (exit 2) before anything is done", () => {
  let fx: string;
  let chain: { chainPath: string; identityPath: string; policyPath: string };
  let otherPolicy: string;
  const usable = {} as Record<Command, string[]>;

  beforeAll(async () => {
    fx = makeTmpDir("chirindo-l21-fx-");
    chain = await buildChain(join(fx, "gate"));
    otherPolicy = join(fx, "other-policy.json");
    writeFileSync(otherPolicy, JSON.stringify({ deny: [{ tool: "something_else" }] }));
    for (const d of ["trial", "purchase"]) await initIdentity(join(fx, d));
    for (const d of ["out", "wd", "otel", "ip", "init-target"]) mkdirSync(join(fx, d), { recursive: true });
    // Made at run time, never committed (CONTRIBUTING.md).
    writeFileSync(join(fx, "token"), `l21-${process.pid}-${Date.now()}\n`, { mode: 0o600 });
    writeFileSync(join(fx, "att.json"), "{}");
    writeFileSync(join(fx, "junk.zip"), "not a zip");
    writeFileSync(join(fx, "junk.json"), "{}");
    // Arguments each command would otherwise run with (on origin/main the
    // unknown flag is ignored and these run: init writes a key, checkpoint
    // writes a sidecar, the servers start listening, verify prints VALID).
    Object.assign(usable, {
      init: ["--dir", join(fx, "init-target", "g")],
      "export-jwks": ["--dir", join(fx, "gate"), "--out", join(fx, "out", "jwks.json")],
      proxy: ["--policy", chain.policyPath, "--server-label", "t", "--dir", join(fx, "gate"), "--chain", join(fx, "proxy-chain.jsonl")],
      checkpoint: [chain.chainPath, "--dir", join(fx, "gate")],
      verify: [chain.chainPath, "--key", chain.identityPath],
      "trial-recorder": ["--server-label", "t", "--dir", join(fx, "trial"), "--port", "0"],
      "otel-receiver": ["--dir", join(fx, "otel"), "--port", "0", "--no-witness"],
      "trial-erase": ["--dir", join(fx, "trial"), "--args-hash", "sha256:" + "0".repeat(64)],
      "purchase-check": ["--token-file", join(fx, "token"), "--dir", join(fx, "purchase"), "--port", "0"],
      payment: ["verify", join(fx, "att.json"), "--rpc", "http://127.0.0.1:9", "--pay-to", "0x" + "0".repeat(40)],
      "issuer-pack": ["--dir", join(fx, "purchase"), "--out", join(fx, "ip", "p.zip"), "--from", "2026-01-01T00:00:00Z", "--to", "2026-01-02T00:00:00Z", "--instructions-dir", join(fx, "ip"), "--request-file", join(fx, "junk.json"), "--consent-file", join(fx, "junk.json"), "--provider-key", join(fx, "junk.json")],
      "issuer-pack-check": [join(fx, "junk.zip")],
      "issuer-proof-check": [join(fx, "junk.json"), "--offline"],
      "witness-serve": ["--port", "0", "--data", join(fx, "wd", "d")],
      "key-history-check": [join(fx, "junk.json"), "--offline"],
    } satisfies Record<Command, string[]>);
  });

  afterAll(() => cleanupTmpDir(fx));

  for (const cmd of COMMANDS) {
    it(`${cmd} --no-such-flag`, async () => {
      const cwd = emptyCwd();
      const before = listing(fx);
      // proxy takes its downstream command after `--`; the unknown flag goes before it.
      const argv = cmd === "proxy" ? [cmd, ...usable[cmd], "--no-such-flag", "--", process.execPath, "-e", ""] : [cmd, ...usable[cmd], "--no-such-flag"];
      const r = await launch(argv, cwd);
      expect(r.status, r.stdout + r.stderr).toBe(2);
      // issuer-pack reports usage errors as its one JSON refusal line on stdout.
      const said = cmd === "issuer-pack" ? (JSON.parse(r.stdout) as { refusal: string; message: string }).message : r.stderr;
      if (cmd === "issuer-pack") expect(JSON.parse(r.stdout).refusal).toBe("invalid-input");
      expect(said).toContain("unknown flag --no-such-flag");
      expect(r.stderr).not.toContain(NET_MARK);
      expect(listing(cwd)).toEqual([]);
      expect(listing(fx)).toEqual(before);
    }, CLI_E2E_TIMEOUT_MS);
  }

  it("a single-dash token is refused as a flag (init -x writes no key)", async () => {
    const cwd = emptyCwd();
    const r = await launch(["init", "-x"], cwd);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("unknown flag -x");
    expect(listing(cwd)).toEqual([]);
  }, CLI_E2E_TIMEOUT_MS);

  describe("verify: a mistyped --policy can no longer read VALID", () => {
    it("control: the chain verifies VALID, and --policy with another policy is a MISMATCH (exit 1)", async () => {
      const ok = await launch(["verify", ...usable.verify], emptyCwd());
      expect(ok.status).toBe(0);
      expect(ok.stdout).toMatch(/^VALID — /);
      const other = await launch(["verify", ...usable.verify, "--policy", otherPolicy], emptyCwd());
      expect(other.status).toBe(1);
      expect(other.stdout).toContain("POLICY DIGEST MISMATCH");
    }, CLI_E2E_TIMEOUT_MS);

    for (const typo of [["--polcy", "<other>"], ["--polcy=<other>"], ["--Policy", "<other>"], ["-p", "<other>"], ["--no-such-flag", "x"]]) {
      it(`verify ... ${typo.join(" ")}: exit 2, no verdict, names the flag and the valid flags`, async () => {
        const argv = typo.map((a) => a.replace("<other>", otherPolicy));
        const r = await launch(["verify", ...usable.verify, ...argv], emptyCwd());
        expect(r.status).toBe(2);
        expect(r.stdout).toBe("");
        const name = argv[0]!.split("=")[0]!;
        expect(r.stderr).toContain(`chirindo verify: unknown flag ${name}`);
        for (const f of ["--key", "--jwks", "--expect-thumbprint", "--trust-file", "--max-skew-ms", "--allow-unproven-delivery", "--witness", "--witness-file", "--witness-key", "--witness-key-id", "--witness-name", "--policy"]) {
          expect(r.stderr).toContain(f);
        }
      }, CLI_E2E_TIMEOUT_MS);
    }

    it("the account-key flags keep verify's own refusal", async () => {
      const r = await launch(["verify", ...usable.verify, "--witness-account-key-file", join(fx, "token")], emptyCwd());
      expect(r.status).toBe(2);
      expect(r.stderr).toContain("it takes no account key");
    }, CLI_E2E_TIMEOUT_MS);
  });

  // L-21, second part. An argument the command has no place for is refused
  // the same way: one beyond the arguments its usage names, and anything after
  // `--` on every command but proxy (whose downstream command goes there). On
  // f7cf170 both were ignored, so `verify chain.jsonl policy.json` (the
  // --policy forgotten) and `verify chain.jsonl -- --policy x` printed VALID.
  describe("an argument the command has no place for is refused (exit 2) before anything is done", () => {
    const refusalText = (cmd: Command, r: Run): string => {
      if (cmd !== "issuer-pack") return r.stderr;
      const j = JSON.parse(r.stdout) as { refusal: string; message: string };
      expect(j.refusal).toBe("invalid-input");
      return j.message;
    };

    for (const cmd of COMMANDS) {
      it(`${cmd} with one argument more than its usage names`, async () => {
        const cwd = emptyCwd();
        const before = listing(fx);
        const stray = "extra-arg.json";
        const argv = cmd === "proxy" ? [cmd, ...usable[cmd], stray, "--", process.execPath, "-e", ""] : [cmd, ...usable[cmd], stray];
        const r = await launch(argv, cwd);
        expect(r.status, r.stdout + r.stderr).toBe(2);
        expect(refusalText(cmd, r)).toContain(stray);
        expect(r.stderr).not.toContain(NET_MARK);
        expect(listing(cwd)).toEqual([]);
        expect(listing(fx)).toEqual(before);
      }, CLI_E2E_TIMEOUT_MS);
    }

    for (const cmd of COMMANDS.filter((c) => c !== "proxy")) {
      it(`${cmd} with an argument after --`, async () => {
        const cwd = emptyCwd();
        const before = listing(fx);
        const r = await launch([cmd, ...usable[cmd], "--", "extra-tail"], cwd);
        expect(r.status, r.stdout + r.stderr).toBe(2);
        expect(refusalText(cmd, r)).toContain("extra-tail");
        expect(r.stderr).not.toContain(NET_MARK);
        expect(listing(cwd)).toEqual([]);
        expect(listing(fx)).toEqual(before);
      }, CLI_E2E_TIMEOUT_MS);
    }

    it("proxy (the documented pass-through): its downstream command after -- still runs, exit 0", async () => {
      const own = emptyCwd();
      const argv = ["proxy", "--policy", chain.policyPath, "--server-label", "t", "--dir", join(fx, "gate"), "--chain", join(own, "c.jsonl"), "--", process.execPath, "-e", ""];
      const r = await launch(argv, emptyCwd());
      expect(r.status, r.stderr).toBe(0);
    }, CLI_E2E_TIMEOUT_MS);

    it("verify <chain> <policy file>: exit 2, no verdict, names the argument and suggests --policy", async () => {
      const r = await launch(["verify", ...usable.verify, otherPolicy], emptyCwd());
      expect(r.status).toBe(2);
      expect(r.stdout).toBe("");
      expect(r.stderr).toContain(`chirindo verify: unexpected argument ${otherPolicy}`);
      expect(r.stderr).toContain(`--policy ${otherPolicy}`);
    }, CLI_E2E_TIMEOUT_MS);

    it("verify <chain> <word>: exit 2, no verdict; no --policy hint for what is not a file name", async () => {
      const r = await launch(["verify", ...usable.verify, "stray"], emptyCwd());
      expect(r.status).toBe(2);
      expect(r.stdout).toBe("");
      expect(r.stderr).toContain("chirindo verify: unexpected argument stray");
      expect(r.stderr).not.toContain("--policy stray");
    }, CLI_E2E_TIMEOUT_MS);

    for (const tail of [["x"], ["--policy", "<other>"]]) {
      it(`verify <chain> -- ${tail.join(" ")}: exit 2, no verdict`, async () => {
        const argv = tail.map((a) => a.replace("<other>", otherPolicy));
        const r = await launch(["verify", ...usable.verify, "--", ...argv], emptyCwd());
        expect(r.status).toBe(2);
        expect(r.stdout).toBe("");
        expect(r.stderr).toContain(`chirindo verify: unexpected argument after --: ${argv[0]}`);
      }, CLI_E2E_TIMEOUT_MS);
    }

    it("control: a bare -- with nothing after it is not refused (VALID)", async () => {
      const r = await launch(["verify", ...usable.verify, "--"], emptyCwd());
      expect(r.status).toBe(0);
      expect(r.stdout).toMatch(/^VALID — /);
    }, CLI_E2E_TIMEOUT_MS);

    it("--help still wins over a stray argument, and leaves no trace", async () => {
      const cwd = emptyCwd();
      const r = await launch(["verify", "chain.jsonl", "policy.json", "--help"], cwd);
      expect(r.status).toBe(0);
      expect(r.stdout.startsWith("Usage:\n")).toBe(true);
      expect(r.stderr).not.toContain(NET_MARK);
      expect(listing(cwd)).toEqual([]);
    }, CLI_E2E_TIMEOUT_MS);
  });

  it("the chain fixture is untouched by every refused run", () => {
    expect(readFileSync(chain.chainPath, "utf8").trim().split("\n")).toHaveLength(1);
    expect(listing(join(fx, "gate"))).toEqual(["chain.jsonl", "identity.json", "policy.json", "private-key.pem"]);
  });
});
