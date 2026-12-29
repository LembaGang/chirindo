// scripts/witness-reserve-words.mjs: the reserve key as 24 words, from the making to the 64 characters that the service takes.
import { describe, expect, it } from "vitest";
import { createHash, createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
// @ts-expect-error a script without types
import * as m from "../scripts/witness-reserve-words.mjs";

const SCRIPT = join(__dirname, "..", "scripts", "witness-reserve-words.mjs");
type Entered = string | (number | "?")[];
const { WORDS, wordsOf, readWord, split, find, pledgeOf, publicOf } = m as {
  WORDS: string[]; wordsOf: (k: Buffer) => string[]; readWord: (t: string) => number | "?" | null; split: (l: string) => string[];
  find: (e: Entered, pledge: string) => { key: Buffer; fix: string | null } | null; pledgeOf: (k: Buffer) => string; publicOf: (k: Buffer) => string;
};
const put = <T,>(list: T[], at: number, value: T): T[] => list.map((v, i) => (i === at ? value : v));
const numbers = (words: string[]) => words.map((w) => readWord(w)!);
const env: NodeJS.ProcessEnv = { ...process.env, TERM_PROGRAM: "" };
for (const name of Object.keys(env)) if (/^(CLAUDE|CODEX|CURSOR|GEMINI|AI_AGENT)/.test(name)) delete env[name];

/** Runs the script in a terminal and types into it. `piped`: its standard output is a pipe, as with "recover". */
const DRIVER = String.raw`
import json, os, pty, re, select, subprocess, sys, time
job = json.loads(sys.argv[1]); up, down = pty.openpty()
p = subprocess.Popen(job["cmd"], stdin=down, stderr=down, stdout=subprocess.PIPE if job["piped"] else down, start_new_session=True)
os.close(down); seen = b""; words = {}; at = 0
def read(until, limit=20):
    global seen, at
    end = time.time() + limit
    while time.time() < end:
        m = re.search(until, seen[at:])
        if m: at += m.end(); return
        if select.select([up], [], [], 0.1)[0]:
            try: seen += os.read(up, 65536)
            except OSError: break
    raise SystemExit("never came: %r after %r" % (until, seen[at:]))
for until, answer in job["steps"]:
    read(until.encode())
    for n, w in re.findall(rb"(\d+)\. ([a-z]+)", seen): words[int(n)] = w.decode()
    answer = re.sub(r"<(\d+)>", lambda x: words[int(x[1])], answer)
    answer = re.sub(r"<(\d+):4>", lambda x: words[int(x[1])][:4], answer)
    os.write(up, answer.encode())
out = p.stdout.read().decode() if job["piped"] else ""
while True:
    try:
        b = os.read(up, 65536)
        if not b: break
        seen += b
    except OSError: break
print(json.dumps({"code": p.wait(10), "screen": seen.decode(), "out": out, "words": [words.get(i) for i in range(1, 25)]}))
`;
function terminal(args: string[], steps: [string, string][], piped = false) {
  const r = spawnSync("python3", ["-c", DRIVER, JSON.stringify({ cmd: [process.execPath, SCRIPT, ...args], steps, piped })], { encoding: "utf8", env, timeout: 60_000 });
  if (r.status !== 0) throw new Error(r.stderr);
  return JSON.parse(r.stdout) as { code: number; screen: string; out: string; words: string[] };
}
/** What is left in the window afterwards: everything outside the screen of its own. */
const left = (screen: string) => screen.replace(/\x1b\[\?1049h[^]*?\x1b\[\?1049l/g, "");
const typed = (words: string[]): [string, string][] => words.map((w, i) => [`Word ${i + 1} of 24: `, `${w}\r`]);

describe("the reserve key as 24 words", () => {
  it("is BIP-39's own way of writing 32 bytes, with its own examples", () => {
    // github.com/trezor/python-mnemonic, vectors.json: the entropy and the words.
    for (const [hex, words] of [
      ["00".repeat(32), `${"abandon ".repeat(23)}art`],
      ["7f".repeat(32), "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"],
      ["80".repeat(32), "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"],
      ["ff".repeat(32), `${"zoo ".repeat(23)}vote`],
      ["f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f", "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"],
    ] as const) {
      expect(wordsOf(Buffer.from(hex, "hex")).join(" ")).toBe(words);
      const pledge = pledgeOf(Buffer.from(hex, "hex"));
      expect(find(numbers(words.split(" ")) as number[], pledge)!.key.toString("hex")).toBe(hex);
    }
    expect(new Set(WORDS.map((w) => w.slice(0, 4))).size).toBe(2048);
  });

  it("the pledge is the hash of the public key that node itself makes from the 32 bytes", () => {
    const jwk = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 7)]), format: "der", type: "pkcs8" });
    const x = Buffer.from(createPublicKey(jwk).export({ format: "jwk" }).x!, "base64url");
    expect(pledgeOf(Buffer.alloc(32, 7))).toBe(`sha256:${createHash("sha256").update(x).digest("hex")}`);
  });

  it("finds one mistake, says which, and never gives out a key with another pledge", () => {
    for (let round = 0; round < 4; round++) {
      const key = randomBytes(32), words = wordsOf(key), right = numbers(words) as number[], pledge = pledgeOf(key);
      expect(find(right, pledge)).toEqual({ key, fix: null });
      for (const i of [0, 11, 23]) {
        const wrong = put(right, i, (right[i]! + 1 + round * 400) % 2048);
        expect(find(wrong, pledge)).toEqual({ key, fix: `word ${i + 1} is "${words[i]}"` });
        expect(find(put<number | "?">(right, i, "?"), pledge)).toEqual({ key, fix: `word ${i + 1} is "${words[i]}"` });
      }
      const swapped = put(put(right, 4, right[19]!), 19, right[4]!);
      if (right[4] !== right[19]) expect(find(swapped, pledge)).toEqual({ key, fix: "words 5 and 20 have changed places" });
      const hex = key.toString("hex");
      expect(find(hex, pledge)).toEqual({ key, fix: null });
      const c = hex[40] === "a" ? "b" : "a";
      expect(find(hex.slice(0, 40) + c + hex.slice(41), pledge)).toEqual({ key, fix: `character 41 is ${hex[40]}` });
      // Two mistakes, two unreadable words, or a whole other key: nothing.
      expect(find(put(put(right, 0, (right[0]! + 5) % 2048), 9, (right[9]! + 7) % 2048), pledge)).toBeNull();
      expect(find(put(put<number | "?">(right, 0, "?"), 1, "?"), pledge)).toBeNull();
      expect(find(numbers(wordsOf(randomBytes(32))) as number[], pledge)).toBeNull();
      expect(find(randomBytes(32).toString("hex"), pledge)).toBeNull();
    }
  }, 60_000);

  it("reads words as people type them", () => {
    expect(["abou", "ABOUT", "about", "about.", "abouts"].map(readWord)).toEqual(Array(5).fill(WORDS.indexOf("about")));
    expect(readWord("act")).toBe(WORDS.indexOf("act"));
    expect(readWord("acti")).toBe(WORDS.indexOf("action"));
    expect(["abo", "abuot", "", "7", "acts", "ab?ut"].map(readWord)).toEqual(Array(6).fill(null));
    expect(split("  1. abandon 2) ability,3: Able; 4 about ")).toEqual(["abandon", "ability", "Able", "about"]);
  });

  it("refuses without a keyboard and a window, inside an AI session, and with other words behind it", () => {
    const line = `sha256:${"a".repeat(64)}`;
    const run = (args: string[], more = {}) => spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8", env: { ...env, ...more }, input: "" });
    for (const args of [["new"], ["check", line], ["recover", line]]) {
      expect(run(args)).toMatchObject({ status: 2, stdout: "" });
      expect(run(args).stderr).toContain("needs a window with a keyboard");
      for (const more of [{ CLAUDECODE: "1" }, { CODEX_SANDBOX: "x" }, { GEMINI_CLI: "1" }, { CURSOR_AGENT: "1" }, { TERM_PROGRAM: "vscode" }]) expect(run(args, more).stderr).toContain("must not run inside an AI session");
    }
    for (const args of [[], ["new", "x"], ["check"], ["recover", "sha256:abc"], ["show"]]) expect(run(args)).toMatchObject({ status: 2, stdout: "", stderr: expect.stringContaining("Usage:") });
  });

  describe.skipIf(process.platform === "win32")("in a terminal", () => {
    const all = Array.from({ length: 24 }, (_, i) => `<${i + 1}${i % 2 ? ":4" : ""}>`);
    const start: [string, string] = ['type "ready" and press Enter\\. ', "ready\r"], enter = "on the paper, press Enter\\. ";

    it("makes a key, checks the paper, and hands over the 64 characters for exactly that pledge", () => {
      const made = terminal(["new"], [start, [enter, "\r"], ...typed(all)]);
      expect(made.code).toBe(0);
      const pledge = /^sha256:[0-9a-f]{64}(?=\r?$)/m.exec(left(made.screen))![0];
      const key = find(numbers(made.words) as number[], pledge)!.key;
      expect(pledgeOf(key)).toBe(pledge);
      // Nothing of the key outside the screen that is gone: what is left is this text and no more. (Looking for each
      // word in it finds "witness" now and then: that is one of the 2,048.)
      expect(left(made.screen).replaceAll("\r", "")).toBe(`The words on the paper are right. Two things are left:

1. Write this on the same paper: HO witness reserve key, ${new Date().toISOString().slice(0, 10)}, ${pledge.slice(7, 15)}. No crypto wallet.
2. Send this line to Claude. It is not secret:

${pledge}

Then close this window. The words can't be shown again. If you run this again, it makes another key,
and this paper is worth nothing for that one.
`);
      expect(made.screen).not.toContain(key.toString("hex"));

      const checked = terminal(["check", pledge], typed(made.words));
      expect(checked.code).toBe(0);
      expect(left(checked.screen)).toContain("Right: this is the key");

      const back = terminal(["recover", pledge], typed(made.words), true);
      expect(back).toMatchObject({ code: 0, out: key.toString("hex") });
      expect(back.screen).not.toContain(key.toString("hex"));
      expect(left(back.screen)).toMatch(new RegExp(`stored only if[^]*Success! Uploaded secret[^]*\r\n${publicOf(key)}\r\n`));
      expect(terminal(["recover", pledge], [["Word 1 of 24: ", `${key.toString("hex")}\r`]], true).out).toBe(key.toString("hex"));
    }, 60_000);

    it("a word that the paper has wrong is refused at once, and the words can be seen again", () => {
      const made = terminal(["new"], [start, [enter, "\r"], ["Word 1 of 24: ", "<1>\r"], ["Word 2 of 24: ", "zzzz\r"], ["That isn't word 2\\.", ""], ["Word 2 of 24: ", "show\r"], [enter, "\r"], ...typed(all)]);
      expect(made.code).toBe(0);
      expect(left(made.screen)).toMatch(/^sha256:/m);
    }, 60_000);

    it("finds one mistyped word, turns down a wrong key, and Ctrl+C ends it without a trace", () => {
      const key = randomBytes(32), words = wordsOf(key), pledge = pledgeOf(key);
      const wrong = put(words, 6, WORDS[(WORDS.indexOf(words[6]!) + 9) % 2048]!);
      const fixed = terminal(["recover", pledge], [...typed(wrong), [`word 7 is "${words[6]}"(?s:.)*Then type word 7 from there: `, `${wrong[6]}\r`], ["That isn't .*(?s:.)*Then type word 7 from there: ", `${words[6]}\r`]], true);
      expect(fixed).toMatchObject({ code: 0, out: key.toString("hex") });
      expect(left(fixed.screen)).toContain("after one correction");
      const foreign = randomBytes(32);
      expect(terminal(["check", pledge], [...typed(wordsOf(foreign)), [`another key: ${pledgeOf(foreign)}`, ""], ["Ctrl\\+C to stop\\. ", "\x03"]]).code).toBe(2);

      const other = terminal(["recover", pledge], [...typed(wordsOf(randomBytes(32))), ["Ctrl\\+C to stop\\. ", "\x03"]], true);
      expect(other).toMatchObject({ code: 2, out: "" });
      expect(left(other.screen)).toContain("Stopped. Nothing was kept.");

      const early = terminal(["new"], [[start[0], "\r"], [start[0], "yes\r"], [start[0], "\x03"]]);
      expect(early).toMatchObject({ code: 2, words: Array(24).fill(null) });
      const halted = terminal(["new"], [start, [enter, "\x03"]]);
      expect(halted.code).toBe(2);
      expect(left(halted.screen)).not.toMatch(/sha256|\d+\. [a-z]+/);
      // Not a word of the list, all on one line, and with numbers.
      const once = terminal(["check", pledge], [["Word 1 of 24: ", "nosuchword\r"], ["no such word", ""], ["Word 1 of 24: ", `${words.map((w, i) => `${i + 1}. ${w}`).join(" ")}\r`]]);
      expect(once.code).toBe(0);
    }, 60_000);

    it("never shows the key when nothing takes it", () => {
      const r = terminal(["recover", `sha256:${"a".repeat(64)}`], []);
      expect(r).toMatchObject({ code: 2 });
      expect(r.screen).toContain("send it on with a pipe");
      const file = join(mkdtempSync(join(tmpdir(), "reserve-")), "key");
      const f = spawnSync("python3", ["-c", `import pty,sys,os\nsys.exit(os.waitstatus_to_exitcode(pty.spawn(["sh","-c",sys.argv[1]])))`, `'${process.execPath}' '${SCRIPT}' recover sha256:${"a".repeat(64)} > '${file}'`], { encoding: "utf8", env, input: "" });
      expect(f.stdout).toContain("writes it to a file");
      expect(readFileSync(file, "utf8")).toBe("");
    });
  });
});
