// Reads an OpenTimestamps proof (.ots): the digest it is for, and where its
// paths end. Only what a check needs; nothing here talks to the network or
// writes a proof. Format as python-opentimestamps reads it.

import { createHash } from "node:crypto";

const MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const OP_SHA256 = 0x08;
const TAG_PENDING = "83dfe30d2ef90c8e";
const TAG_BITCOIN = "0588960d73d71901";
const MAX_MSG = 4096;
const MAX_PAYLOAD = 8192;
const MAX_DEPTH = 256;
const MAX_ITEMS = 10_000;

export interface BitcoinClaim {
  height: number;
  // The merkle root the block must have, as block explorers print it.
  merkleRoot: string;
}

export interface OtsProof {
  digest: string; // hex
  bitcoin: BitcoinClaim[];
  pending: string[]; // calendars that have not answered with a block yet
}

class Reader {
  private at = 0;
  constructor(private readonly b: Buffer) {}
  bytes(n: number): Buffer {
    if (this.at + n > this.b.length) throw new Error("the proof is cut short");
    const out = this.b.subarray(this.at, this.at + n);
    this.at += n;
    return out;
  }
  byte(): number {
    return this.bytes(1)[0]!;
  }
  varuint(): number {
    let n = 0;
    let scale = 1;
    for (;;) {
      const b = this.byte();
      n += (b & 0x7f) * scale;
      if ((b & 0x80) === 0) return n;
      scale *= 128;
      if (scale > 2 ** 42) throw new Error("a number in the proof is too long");
    }
  }
  varbytes(max: number, min = 0): Buffer {
    const n = this.varuint();
    if (n < min || n > max) throw new Error("a length in the proof is out of range");
    return this.bytes(n);
  }
  done(): boolean {
    return this.at === this.b.length;
  }
}

function apply(op: number, arg: Buffer | null, msg: Buffer): Buffer {
  let out: Buffer;
  switch (op) {
    case 0xf0:
      out = Buffer.concat([msg, arg!]);
      break;
    case 0xf1:
      out = Buffer.concat([arg!, msg]);
      break;
    case 0xf2:
      out = Buffer.from(msg).reverse();
      break;
    case 0xf3:
      out = Buffer.from(msg.toString("hex"), "ascii");
      break;
    case 0x02:
      out = createHash("sha1").update(msg).digest();
      break;
    case 0x03:
      out = createHash("ripemd160").update(msg).digest();
      break;
    case OP_SHA256:
      out = createHash("sha256").update(msg).digest();
      break;
    default:
      throw new Error(`the proof uses an operation this reader does not know (0x${op.toString(16)})`);
  }
  if (out.length > MAX_MSG) throw new Error("a value in the proof is too long");
  return out;
}

export function readOts(bytes: Buffer): OtsProof {
  const r = new Reader(bytes);
  if (!r.bytes(MAGIC.length).equals(MAGIC)) throw new Error("this is not an OpenTimestamps proof");
  if (r.varuint() !== 1) throw new Error("the proof has a version this reader does not know");
  if (r.byte() !== OP_SHA256) throw new Error("the proof is not for a SHA-256 hash");
  const digest = Buffer.from(r.bytes(32));
  const bitcoin: BitcoinClaim[] = [];
  const pending: string[] = [];
  let items = 0;

  const node = (msg: Buffer, depth: number): void => {
    if (depth > MAX_DEPTH) throw new Error("the proof is nested too deeply");
    const item = (tag: number): void => {
      if (++items > MAX_ITEMS) throw new Error("the proof has too many steps");
      if (tag === 0x00) {
        const kind = r.bytes(8).toString("hex");
        const payload = new Reader(r.varbytes(MAX_PAYLOAD));
        if (kind === TAG_BITCOIN) {
          const height = payload.varuint();
          if (!payload.done()) throw new Error("a Bitcoin claim in the proof is malformed");
          if (msg.length !== 32) throw new Error("a Bitcoin claim in the proof does not end in a merkle root");
          bitcoin.push({ height, merkleRoot: Buffer.from(msg).reverse().toString("hex") });
        } else if (kind === TAG_PENDING) {
          const uri = payload.varbytes(1000).toString("latin1");
          pending.push(/^[A-Za-z0-9.\-_/:]+$/.test(uri) ? uri : "(unreadable address)");
        }
        return;
      }
      const arg = tag === 0xf0 || tag === 0xf1 ? r.varbytes(MAX_MSG, 1) : null;
      node(apply(tag, arg, msg), depth + 1);
    };
    let tag = r.byte();
    while (tag === 0xff) {
      item(r.byte());
      tag = r.byte();
    }
    item(tag);
  };
  node(digest, 0);
  if (!r.done()) throw new Error("the proof has extra bytes at its end");
  bitcoin.sort((a, b) => a.height - b.height);
  return { digest: digest.toString("hex"), bitcoin, pending };
}
