// A deterministic zip (B-439 spec §4: "equal inputs, equal bytes"). Members
// are STORED (method 0, no compression), in the order given, with one fixed
// DOS time, no extra fields and no comments, so the bytes depend only on the
// paths, the contents and that time. The reader takes only what the writer
// makes and refuses anything else; it is for checking a pack, not a general
// unzip.

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export interface ZipMember {
  path: string;
  data: Buffer;
}

// A DOS date and time (2-second resolution, read as UTC). Zip cannot hold a
// year before 1980; such a time is refused.
function dosTime(d: Date): { time: number; date: number } {
  const y = d.getUTCFullYear();
  if (y < 1980 || y > 2107) throw new Error(`zip: a member time must lie in 1980 to 2107 (got ${d.toISOString()})`);
  return {
    time: (d.getUTCHours() << 11) | (d.getUTCMinutes() << 5) | Math.floor(d.getUTCSeconds() / 2),
    date: ((y - 1980) << 9) | ((d.getUTCMonth() + 1) << 5) | d.getUTCDate(),
  };
}

const PATH_RE = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;

export function writeZip(members: ZipMember[], at: Date): Buffer {
  const { time, date } = dosTime(at);
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  const seen = new Set<string>();
  let offset = 0;
  for (const m of members) {
    if (!PATH_RE.test(m.path) || m.path.split("/").some((s) => s === "." || s === "..")) throw new Error(`zip: path not allowed: ${m.path}`);
    if (seen.has(m.path)) throw new Error(`zip: duplicate path ${m.path}`);
    seen.add(m.path);
    if (m.data.length > 0xfffffffe) throw new Error(`zip: member too large: ${m.path}`);
    const name = Buffer.from(m.path, "utf8");
    const crc = crc32(m.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0x0800, 6); // UTF-8 names
    local.writeUInt16LE(0, 8); // stored
    local.writeUInt16LE(time, 10);
    local.writeUInt16LE(date, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(m.data.length, 18);
    local.writeUInt32LE(m.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, m.data);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(time, 12);
    central.writeUInt16LE(date, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(m.data.length, 20);
    central.writeUInt32LE(m.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);
    offset += 30 + name.length + m.data.length;
  }
  if (members.length > 0xffff) throw new Error("zip: too many members");
  const cd = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(members.length, 8);
  end.writeUInt16LE(members.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

// The characters a name taken from a pack may not hold, and that no checker
// message may carry raw: C0 controls, DEL, C1 controls, U+2028, U+2029 and
// every character with Unicode's Bidi_Control property. Each can forge a line
// or reorder what a terminal shows. Written with \u escapes so the source stays ASCII.
export const REFUSED_CHARS = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
const REFUSED_CHARS_ALL = new RegExp(REFUSED_CHARS.source, "g");

const hex4 = (c: string): string => c.charCodeAt(0).toString(16).padStart(4, "0");

// Internal (not a package export): a name as the checker prints it. JSON
// quoting, with every refused character JSON.stringify leaves raw (DEL, C1,
// U+2028, U+2029, bidi controls) written as its \uXXXX escape, so the result
// is a valid JSON string literal holding no refused character.
export function quoteName(name: string): string {
  return JSON.stringify(name).replace(REFUSED_CHARS_ALL, (c) => `\\u${hex4(c)}`);
}

// A member name readZip refuses. The name is kept raw here; every message
// prints it through quoteName, so no refused character reaches a terminal.
export class UnsafeMemberNameError extends Error {
  constructor(
    readonly member: string,
    readonly reason: string,
  ) {
    super(`zip: unsafe member name ${quoteName(member)}: ${reason}`);
  }
}

// Why a name read from a zip may not be used as a path, or null. Applied on
// read whatever wrote the zip: a pack comes from a third party. The first four
// rules come first so their reasons stay as they were.
export function unsafeNameReason(name: string): string | null {
  if (name.startsWith("/")) return "is absolute";
  if (/^[A-Za-z]:/.test(name)) return "has a drive letter";
  if (name.split("/").some((s) => s === "..")) return "contains a .. segment";
  if (name.includes("\\")) return "contains a backslash";
  const bad = REFUSED_CHARS.exec(name);
  if (bad !== null) return `contains the character U+${hex4(bad[0]).toUpperCase()}`;
  if (name === "") return "is empty";
  const segments = name.split("/");
  if (segments.some((s) => s === "")) return "has an empty segment";
  if (segments.some((s) => s === ".")) return "contains a . segment";
  if (segments.some((s) => Buffer.byteLength(s, "utf8") > 255)) return "has a segment longer than 255 bytes";
  if (Buffer.byteLength(name, "utf8") > 1024) return "is longer than 1024 bytes";
  return null;
}

// Names that one file system may take for the same file: case, NFC against
// NFD, and an NTFS ::$DATA stream suffix all fold to one key. Lower case comes
// first, so the small sharp s (U+00DF) and the capital (U+1E9E) fold together.
// Internal (not a package export): the checker's folder test uses it too.
export function aliasKey(name: string): string {
  return name.replace(/::\$DATA$/i, "").normalize("NFC").toLowerCase().toUpperCase().toLowerCase();
}

// Reads a zip this module wrote: stored members only, each local header
// agreeing with the central directory, each CRC matching, no name that
// unsafeNameReason refuses, no two names with one alias key and no name that
// is also a folder of another. Throws otherwise.
export function readZip(buf: Buffer): Map<string, Buffer> {
  if (buf.length < 22) throw new Error("zip: too short");
  const endAt = buf.length - 22;
  if (buf.readUInt32LE(endAt) !== 0x06054b50) throw new Error("zip: no end record where this writer puts it (a comment or another writer?)");
  const count = buf.readUInt16LE(endAt + 10);
  const cdSize = buf.readUInt32LE(endAt + 12);
  const cdAt = buf.readUInt32LE(endAt + 16);
  if (cdAt + cdSize !== endAt) throw new Error("zip: central directory is not directly before the end record");
  const out = new Map<string, Buffer>();
  const aliases = new Map<string, string>();
  let p = cdAt;
  let expectLocal = 0;
  for (let i = 0; i < count; i++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error("zip: bad central directory entry");
    const method = buf.readUInt16LE(p + 10);
    const crc = buf.readUInt32LE(p + 16);
    const size = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const localAt = buf.readUInt32LE(p + 42);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString("utf8");
    const unsafe = unsafeNameReason(name);
    if (unsafe !== null) throw new UnsafeMemberNameError(name, unsafe);
    const q = quoteName(name);
    if (method !== 0 || extraLen !== 0 || commentLen !== 0) throw new Error(`zip: ${q}: not a stored member without extras`);
    if (localAt !== expectLocal) throw new Error(`zip: ${q}: members are not contiguous`);
    if (buf.readUInt32LE(localAt) !== 0x04034b50) throw new Error(`zip: ${q}: bad local header`);
    const lNameLen = buf.readUInt16LE(localAt + 26);
    const lExtra = buf.readUInt16LE(localAt + 28);
    if (lNameLen !== nameLen || lExtra !== 0 || buf.subarray(localAt + 30, localAt + 30 + nameLen).toString("utf8") !== name) {
      throw new Error(`zip: ${q}: local header disagrees with the central directory`);
    }
    if (buf.readUInt32LE(localAt + 14) !== crc || buf.readUInt32LE(localAt + 18) !== size || buf.readUInt32LE(localAt + 22) !== size) {
      throw new Error(`zip: ${q}: local sizes or CRC disagree with the central directory`);
    }
    const dataAt = localAt + 30 + nameLen;
    const data = buf.subarray(dataAt, dataAt + size);
    if (data.length !== size || crc32(data) !== crc) throw new Error(`zip: ${q}: CRC mismatch`);
    if (out.has(name)) throw new Error(`zip: duplicate member ${q}`);
    const first = aliases.get(aliasKey(name));
    if (first !== undefined) throw new UnsafeMemberNameError(name, `differs from ${quoteName(first)} only by case, Unicode normalization or a ::$DATA suffix`);
    aliases.set(aliasKey(name), name);
    out.set(name, Buffer.from(data));
    expectLocal = dataAt + size;
    p += 46 + nameLen;
  }
  if (expectLocal !== cdAt) throw new Error("zip: bytes between the last member and the central directory");
  // A name that is also a folder of another (a and a/b) cannot be written as both.
  for (const name of out.keys()) {
    const segments = name.split("/");
    for (let i = 1; i < segments.length; i++) {
      const file = aliases.get(aliasKey(segments.slice(0, i).join("/")));
      if (file !== undefined) throw new UnsafeMemberNameError(file, `is a file and also the folder of ${quoteName(name)}`);
    }
  }
  return out;
}
