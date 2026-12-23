// How text that somebody else may have written (a file's name, a reason, an address, an
// entry) goes into what a command prints: never as something that the command itself says.

const MOST = 200;
// Control and format characters, and what breaks a line or turns its direction.
const ODD = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

// On one line, in quotes, those characters as escapes, cut after 200 characters.
export function quoted(text: string): string {
  const units = (c: string): string => Array.from({ length: c.length }, (_, i) => `\\u${c.charCodeAt(i).toString(16).padStart(4, "0")}`).join("");
  return JSON.stringify(text.length > MOST ? `${text.slice(0, MOST)}...` : text).replace(ODD, units);
}

// A file's name in a command that is printed to be copied: as it is when a shell takes it as
// one plain word, else in quotes that a shell doesn't look into.
export function inCommand(path: string): string {
  if (/^[\w@%+=:,./][\w@%+=:,./-]*$/.test(path)) return path;
  const bare = JSON.stringify(path).slice(1, -1).replace(ODD, "\\");
  return bare === path.replace(/"/g, '\\"') ? `'${path.replace(/'/g, `'\\''`)}'` : quoted(path);
}
