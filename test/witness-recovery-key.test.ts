// The recovery key (docs/spec/witness-log-1.md sections 2 and 7): made at a log's first use,
// kept somewhere else, and the only key that can then name the log that goes on from it.

import { randomBytes } from "node:crypto";
import { appendFileSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { startReferenceWitness, type RunningWitness } from "../src/reference-witness/node.js";
import { runWitnessCli } from "../src/witness-log/command.js";
import { openWitnessedLog } from "../src/witness-log/log.js";
import { runWitnessMcp } from "../src/witness-log/mcp.js";
import { proofFileFor } from "../src/witness-log/prooffile.js";
import { loadIdentity, readRecoveryKey, stateDirFor } from "../src/witness-log/state.js";
import { readSuccessor, successorLine } from "../src/witness-log/successor.js";

let root: string;
let away: string; // another place than the log's folder
let log: string;
let next: string;
let key: string;
let rw: RunningWitness;
let w: { url: string; key: string; name: string };
beforeEach(async () => {
  root = mkdtempSync(join(tmpdir(), "wrk-"));
  mkdirSync(join(root, "logs"));
  mkdirSync((away = join(root, "away")));
  log = join(root, "logs", "agent.log");
  next = join(root, "logs", "agent-2.log");
  key = join(away, "agent.recovery.json");
  rw = await startReferenceWitness({ name: "witness.test" });
  w = { url: rw.url, key: rw.publicKeyHex, name: "witness.test" };
});
afterEach(async () => {
  delete process.env["CHIRINDO_LOG_SECRET"];
  await rw.close();
  rmSync(root, { recursive: true, force: true });
});

async function run(positional: string[], flags: Record<string, string | true> = {}) {
  let out = "";
  let err = "";
  const code = await runWitnessCli({ positional, flags: new Map<string, string | true>([["witness", w.url], ["witness-key", w.key], ["witness-name", w.name], ...Object.entries(flags)]), multi: new Map(Object.entries(flags).filter(([, v]) => v !== true).map(([k, v]) => [k, [v as string]])) }, { out: (t) => void (out += t), err: (t) => void (err += t), stdin: () => Buffer.alloc(0), stopped: () => Promise.resolve() });
  return { code, out, err };
}
const hashOf = (p = log) => loadIdentity(stateDirFor(p)).header.recovery_key_sha256;
const linesOf = (p: string) => readFileSync(p, "utf8").trim().split("\n");
const linked = async () => JSON.parse((await run(["check", next], { before: log, json: true })).out).predecessor as { confirmed: boolean };

describe("at a log's first use", () => {
  it("every way to begin a log makes the key, in a file that only its owner can read", async () => {
    writeFileSync(log, "a\n");
    const ways: Record<string, (file: string) => Promise<unknown>> = {
      witness: (f) => run([log], { "recovery-key": f }),
      follow: (f) => run([log], { "recovery-key": f, follow: true }),
      id: (f) => run(["id", log], { "recovery-key": f }),
      record: (f) => run(["record", log, "x"], { "recovery-key": f }),
      library: async (f) => (await openWitnessedLog(log, { witness: w, recoveryKey: f, onNotice: () => {} })).close(),
      mcp: (f) => {
        const input = new PassThrough();
        input.end();
        return runWitnessMcp(log, w, input, new PassThrough(), undefined, f);
      },
    };
    for (const [way, begin] of Object.entries(ways)) {
      const file = join(away, `${way}.json`);
      await begin(file);
      expect(readRecoveryKey(file).hash, way).toBe(hashOf());
      if (process.platform !== "win32") expect(statSync(file).mode & 0o777, way).toBe(0o600);
      // The log's own folder holds nothing of it.
      const { d } = (JSON.parse(readFileSync(file, "utf8")) as { jwk: { d: string } }).jwk;
      for (const f of [join(stateDirFor(log), "key.json"), proofFileFor(log)]) if (existsSync(f)) expect(readFileSync(f, "utf8"), way).not.toContain(d);
      rmSync(stateDirFor(log), { recursive: true });
      rmSync(proofFileFor(log), { force: true });
    }
  });

  it("without it one line says that this is the only moment, and only then", async () => {
    writeFileSync(log, "a\n");
    const first = await run([log]);
    expect(first.err).toMatch(/^NEW RECORD.*\nThis log has no recovery key, and it can only get one at its first use, which is now: .*--recovery-key.*\n$/);
    expect(hashOf()).toBe("");
    appendFileSync(log, "b\n");
    expect((await run([log])).err).toBe("");
    const with_ = await run(["id", next], { "recovery-key": key });
    expect(with_.err).toMatch(/^This log's recovery key is in ".*agent\.recovery\.json"\. Move it to where no agent can read it\..*\n$/);
    expect(with_.out).toBe(`${loadIdentity(stateDirFor(next)).logId}\n`);
  });

  it("a file in the log's own folder is refused, by whatever way it leads there, and nothing is made", async () => {
    writeFileSync(log, "a\n");
    mkdirSync(join(root, "logs", "keys"));
    symlinkSync(join(root, "logs"), join(away, "link"));
    mkdirSync(join(away, ".witness"));
    for (const f of [join(root, "logs", "r.json"), join(root, "logs", "keys", "r.json"), join(root, "logs", ".witness", "r.json"), join(away, "..", "logs", "r.json"), join(away, "link", "r.json"), join(away, ".witness", "r.json"), join(root, "nowhere", "r.json")]) {
      expect(await run([log], { "recovery-key": f }), f).toMatchObject({ code: 2, err: expect.stringMatching(/^NOT DONE: /) });
      expect(existsSync(f), f).toBe(false);
      expect(existsSync(join(stateDirFor(log), "key.json")), f).toBe(false);
    }
    // A link that is there and points into the folder.
    writeFileSync(join(root, "logs", "real.json"), "{}");
    symlinkSync(join(root, "logs", "real.json"), join(away, "r.json"));
    expect((await run([log], { "recovery-key": join(away, "r.json") })).code).toBe(2);
    // Something else is there: it is left alone.
    writeFileSync(join(away, "notes.json"), "{}");
    expect(await run([log], { "recovery-key": join(away, "notes.json") })).toMatchObject({ code: 2, err: expect.stringContaining("holds no recovery key") });
    expect(readFileSync(join(away, "notes.json"), "utf8")).toBe("{}");
  });

  it("can't be added later; a log that has one goes on when the file was moved away, and refuses another's", async () => {
    writeFileSync(log, "a\n");
    await run([log]);
    expect(await run([log], { "recovery-key": key })).toMatchObject({ code: 2, err: expect.stringContaining("one can only be made at a log's first use") });
    expect(existsSync(key)).toBe(false);
    writeFileSync(next, "a\n");
    expect((await run([next], { "recovery-key": key })).code).toBe(0);
    expect((await run([next], { "recovery-key": key })).code).toBe(0);
    renameSync(key, join(away, "moved.json"));
    expect((await run([next], { "recovery-key": key })).code).toBe(0);
    expect(existsSync(key)).toBe(false);
    await run(["id", join(root, "logs", "third.log")], { "recovery-key": key });
    expect(await run([next], { "recovery-key": key })).toMatchObject({ code: 2, err: expect.stringContaining("isn't this log's recovery key") });
    // One key may serve several logs of one owner.
    const four = join(root, "logs", "four.log");
    await run(["id", four], { "recovery-key": key });
    expect(hashOf(four)).toBe(readRecoveryKey(key).hash);
  });

  it("a log from CHIRINDO_LOG_SECRET has none and says nothing, unless the file is given; then the file is part of its ID", async () => {
    process.env["CHIRINDO_LOG_SECRET"] = randomBytes(32).toString("hex");
    writeFileSync(log, "a\n");
    const again = (): void => (rmSync(stateDirFor(log), { recursive: true }), rmSync(proofFileFor(log), { force: true }));
    const plain = await run(["id", log]);
    expect(plain.err).toBe("");
    expect(hashOf()).toBe("");
    again();
    const one = await run([log], { "recovery-key": key });
    expect(one.code).toBe(0);
    expect(one.err).toContain("this file is needed too");
    const { logId } = loadIdentity(stateDirFor(log));
    expect(logId).not.toBe(plain.out.trim());
    expect((await run([log])).code).toBe(0); // the folder is there: it knows
    again();
    expect((await run(["id", log], { "recovery-key": key })).out).toBe(`${logId}\n`);
    // The folder is gone and the proof file isn't: without the key's file it is refused, not begun anew.
    again();
    await run([log], { "recovery-key": key });
    rmSync(stateDirFor(log), { recursive: true });
    expect(await run([log])).toMatchObject({ code: 4, err: expect.stringContaining("name its file too: --recovery-key <file>") });
    expect(await run([log], { "recovery-key": key })).toMatchObject({ code: 0, out: expect.stringContaining(logId) });
  });
});

describe("chirindo witness successor", () => {
  const begin = async (): Promise<void> => {
    writeFileSync(log, "a\nb\n");
    expect((await run([log], { "recovery-key": key })).code).toBe(0);
  };

  it("signs the end with the recovery key, and the new log gets the same one", async () => {
    await begin();
    expect(await run(["successor", log, next])).toMatchObject({ code: 2, err: expect.stringContaining("only this log's recovery key can sign the end of it") });
    const other = join(away, "other.json");
    await run(["id", join(root, "logs", "other.log")], { "recovery-key": other });
    expect(await run(["successor", log, next], { "recovery-key": other })).toMatchObject({ code: 2, err: expect.stringContaining("isn't the recovery key of") });
    expect(await run(["successor", log, next], { "recovery-key": join(away, "none.json") })).toMatchObject({ code: 2, err: expect.stringContaining("holds no recovery key (ENOENT)") });
    expect(linesOf(log)).toEqual(["a", "b"]);
    expect(existsSync(next)).toBe(false);
    const r = await run(["successor", log, next], { "recovery-key": key });
    expect(r).toMatchObject({ code: 0, out: expect.stringContaining("signed with its recovery key, confirms that") });
    const { header } = loadIdentity(stateDirFor(log));
    expect(readSuccessor(Buffer.from(linesOf(log)[2]!), 3, header)).toBe(loadIdentity(stateDirFor(next)).logId);
    expect(hashOf(next)).toBe(readRecoveryKey(key).hash);
    expect((await linked()).confirmed).toBe(true);
    const before = readFileSync(log, "utf8");
    expect((await run(["successor", log, next], { "recovery-key": key })).code).toBe(0);
    expect(readFileSync(log, "utf8")).toBe(before);
  }, 30_000);

  it("whoever has a copy of the whole folder can't end the log", async () => {
    await begin();
    const thief = join(root, "thief");
    cpSync(join(root, "logs"), thief, { recursive: true });
    const theirs = join(thief, "agent.log");
    expect((await run(["successor", theirs, join(thief, "mine.log")])).code).toBe(2);
    const { header, privateKey } = loadIdentity(stateDirFor(theirs));
    expect(() => successorLine(header, 3, header.kid + "/wl1-" + "A".repeat(43), privateKey)).toThrow("can't name a successor");
    expect((await run(["successor", log, next], { "recovery-key": key })).code).toBe(0);
  });

  for (const how of ["lost-key", "overtaken"] as const) {
    it(`--${how}: the recovery key signs the end behind the last receipt, once, and that confirms the new log`, async () => {
      await begin();
      if (how === "lost-key") rmSync(stateDirFor(log), { recursive: true });
      else {
        const thief = join(root, "thief");
        cpSync(join(root, "logs"), thief, { recursive: true });
        appendFileSync(join(thief, "agent.log"), "stolen\n");
        expect((await run([join(thief, "agent.log")])).code).toBe(0);
      }
      appendFileSync(log, "c\nd"); // and a last line without its end
      const flags = { [how]: true as const, "recovery-key": key };
      const half = await run(["successor", log, next], flags);
      expect(half).toMatchObject({ code: 2, err: expect.stringContaining(`isn't finished, and a line put there now would cut it in two. If no program is writing it any more, end it and run this again: echo >> ${log}`) });
      appendFileSync(log, "\n");
      const r = await run(["successor", log, next], flags);
      // 5: two entries have no receipt.
      expect(r).toMatchObject({ code: 5, out: expect.stringContaining("signed with its recovery key, confirms that") });
      expect(linesOf(log).slice(0, 4)).toEqual(["a", "b", "c", "d"]);
      expect(linesOf(log)).toHaveLength(5);
      expect((await linked()).confirmed).toBe(true);
      expect((await run(["successor", log, next], flags)).code).toBe(5);
      expect(linesOf(log)).toHaveLength(5);
      expect(await run(["successor", log, join(root, "logs", "agent-3.log")], flags)).toMatchObject({ code: 2, err: expect.stringContaining("names another successor already") });
    }, 20_000); // three runs, and each looks for 1.5 s whether something still writes the old log
  }

  it("without the recovery key the log can still go on, and nothing confirms it", async () => {
    await begin();
    const r = await run(["successor", log, next], { "lost-key": true }); // its own key is there, and can't sign the end
    expect(r).toMatchObject({ code: 0, out: expect.stringContaining("Nothing signed by the old log confirms that") });
    expect(linesOf(log)).toEqual(["a", "b"]);
    expect((await linked()).confirmed).toBe(false);
  });

  it("gives the new log a recovery key when the old one has none", async () => {
    writeFileSync(log, "a\n");
    await run([log]);
    const r = await run(["successor", log, next], { "recovery-key": key });
    expect(r).toMatchObject({ code: 0, err: expect.stringContaining("This log's recovery key is in"), out: expect.stringContaining("anybody with a copy of its key could have done this") });
    expect(hashOf(next)).toBe(readRecoveryKey(key).hash);
  });
});

it("a copy of the file is enough", async () => {
  writeFileSync(log, "a\n");
  await run([log], { "recovery-key": key });
  copyFileSync(key, join(away, "copy.json"));
  rmSync(key);
  expect((await run(["successor", log, next], { "recovery-key": join(away, "copy.json") })).code).toBe(0);
});
