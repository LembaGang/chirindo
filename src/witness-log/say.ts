// How a check's answer is put together: what comes from outside is printed by `quoted`
// alone, and `conclude` alone chooses the first line, the verdict and the exit code.

import { worst } from "./state.js";

// Control characters, line breaks, and marks that reorder a line or join it to nothing.
export const ODD = /[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]|[\ud800-\udfff]/gu;
const escape = (c: string): string => (c === "\n" ? "\\n" : c === "\r" ? "\\r" : c === "\t" ? "\\t" : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
export const escaped = (text: string): string => text.replace(ODD, escape);

// Text that somebody else chose, a name, an address or an entry, so that it can't look like
// the tool's own words: on one line, in quotes that it can't end, and cut.
export const quoted = (v: unknown): string => quotedTo(200, v);
export function quotedTo(most: number, v: unknown): string {
  const all = String(v);
  const text = escaped(all.slice(0, most));
  const cut = all.length > most ? `... (${all.length} characters)` : "";
  if (!text.includes('"')) return `"${text}"${cut}`;
  return text.includes("'") ? `"${text.replaceAll('"', '\\"')}"${cut}` : `'${text}'${cut}`;
}

// The same in a command to copy: a plain name stays as it is.
export const word = (v: string): string => (/^[A-Za-z0-9_./:@%+=,~-]{1,200}$/.test(v) ? v : quoted(v));

// What an answer that ended early begins with, when it doesn't say so itself.
export const refusal = (text: string): string => (/^NOT [A-Z]/.test(text) ? text : `NOT CHECKED: ${text}`);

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
  for (const [i, f] of order.entries()) {
    if (i === 0) lines.push(f.first);
    else if (order.findIndex((g) => g.first === f.first) === i) lines.push(`Apart from that: ${f.first}`);
    lines.push(...(f.more ?? []));
  }
  const { exit, verdict } = order[0]!;
  return { exit, verdict, text: [...lines, ...notes].join("\n") };
}
