// How a check's answer is put together: what comes from outside is printed by `quoted`
// alone, and `conclude` alone chooses the first line, the verdict and the exit code.

import { EXIT, NotOurs, WitnessLogError, worst } from "./state.js";

// Control and format characters, what breaks a line or turns its direction, half a pair.
const ODD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu;
const SHORT: Record<string, string> = { "\n": "\\n", "\r": "\\r", "\t": "\\t" };
const units = (c: string): string => SHORT[c] ?? Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`).join("");
export const escaped = (text: string): string => text.replace(ODD, units);

// Text that somebody else chose, a name, an address or an entry, so that it can't look like
// the tool's own words: on one line, in quotes that it can't end, and cut.
export const quoted = (v: unknown): string => quotedTo(200, v);
export function quotedTo(most: number, v: unknown): string {
  // What isn't text or a number may not even say what it is as text.
  const all = typeof v === "object" && v !== null ? "(no text)" : String(v);
  const text = escaped(all.slice(0, most));
  const cut = all.length > most ? `... (${all.length} characters)` : "";
  if (!text.includes('"')) return `"${text}"${cut}`;
  return text.includes("'") ? `"${text.replace(/["\\]/g, "\\$&")}"${cut}` : `'${text}'${cut}`;
}

// A file's name in a command that is printed to be copied. Every character in it is one that a shell
// can only take for text; it is quoted when it holds a space. For any other name stands a word that
// starts nothing and finds no file, and aboutNames says what to do.
const NAME_OF = "NAME-OF_";
export const aboutNames = (text: string): string | null =>
  text.includes(NAME_OF) ? `${NAME_OF}... in a command stands for a file whose own name holds characters that a shell can take for more than text. Type that name in its place, quoted as your shell needs it.` : null;
export function inCommand(name: string): string {
  if (!plainName(name)) return `${NAME_OF}${name.replace(/[^\w.-]/g, "_").slice(0, 80)}`;
  const n = /^[-=]/.test(name) ? `./${name}` : name; // zsh looks for a program behind =
  return BARE.test(n) ? n : WIN ? `"${n}"` : `'${n}'`;
}
const WIN = process.platform === "win32";
const BARE = /^[\w@%+=:,./-]+$/;
export const plainName = (name: string): boolean => (WIN ? /^[\p{L}\p{M}\p{N} _@+=:,./#~()\\-]+$/u : /^[\p{L}\p{M}\p{N} _@%+=:,./#~()-]+$/u).test(name);

// The same for what is no file: an address, or a name that whoever checks gave.
export function wordInCommand(text: string): string {
  if (BARE.test(text) && !text.startsWith("=")) return text;
  return escaped(text) === text ? `'${text.replace(/'/g, `'\\''`)}'` : "LEFT-OUT";
}

// What an answer that ended early begins with, when it doesn't say so itself.
export const refusal = (text: string): string => (/^NOT [A-Z]/.test(text) ? text : `NOT CHECKED: ${text}`);

// The words for an error, also for one of the file system.
export function errorText(e: unknown): string {
  if (e instanceof WitnessLogError || e instanceof NotOurs) return e.message;
  const { code, path, message } = e as NodeJS.ErrnoException;
  if (typeof code !== "string" || path === undefined) return `chirindo witness: ${message}`;
  return `Can't use ${quoted(path)}: ${code}.${code === "EACCES" ? " This user may not read it or write there. To follow a log that another user writes, link it into a folder of your own (ln -s <log> .) and name the link: the key and the proof file then stand there." : ""}`;
}

// An error as a finding, so that it ends one part of an answer and not what else there is to say.
export function refused(e: unknown): Finding {
  const first = refusal(errorText(e));
  return { exit: e instanceof WitnessLogError ? e.exit : EXIT.usage, verdict: /^NOT [A-Z]+/.exec(first)![0], first };
}

export interface Finding<V extends string = string> {
  exit: number;
  verdict: V;
  // What the answer begins with when nothing worse was found. It begins with the verdict.
  first: string;
  more?: readonly string[];
}

// The worst finding gives the first line, the verdict and the exit code; the others follow it
// in order, then the notes. Of two that weigh the same the earlier one counts.
export function conclude<V extends string>(found: readonly Finding<V>[], notes: readonly string[] = []): { exit: number; verdict: V; text: string } {
  const order = [...found].sort((a, b) => (a.exit === b.exit ? 0 : worst(a.exit, b.exit) === a.exit ? -1 : 1));
  const lines: string[] = [];
  const said = new Set<string>();
  for (const [i, f] of order.entries()) {
    if (!said.has(f.first)) lines.push(i === 0 ? f.first : `Apart from that: ${f.first}`);
    said.add(f.first);
    for (const m of f.more ?? []) lines.push(m);
  }
  const { exit, verdict } = order[0]!;
  return { exit, verdict, text: [...lines, ...notes].join("\n") };
}
