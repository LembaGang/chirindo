// The one place where a witness's keys are pinned (docs/spec/witness-log-1.md section 6).

import { OTEL_WITNESS_PINNED_HEX } from "../otel/checkpointer.js";
import { HEX32, TAGGED, keyHash } from "./signed.js";

export interface PinnedKey {
  id: string;
  hex: string; // the 32 bytes of an Ed25519 public key
}

export interface PinnedWitness {
  name: string;
  url: string;
  // Every key it has signed with, oldest first; the last one is in use.
  keys: readonly PinnedKey[];
  // "sha256:" and the SHA-256 of the key that comes next, which is kept offline.
  next: string | null;
}

// The key was made on 30 December 2026 by headless-oracle-v5's workflow "Make the witness signing key"
// and is served at https://api.headlessoracle.com/v1/witness/keys. `next` is the hash of the reserve key,
// which is kept on paper (scripts/witness-reserve-words.mjs). The release gate refuses a package without them.
export const HEADLESS_ORACLE: PinnedWitness = {
  name: "headlessoracle.com",
  url: "https://api.headlessoracle.com",
  keys: [{ id: "witness_2026_v1", hex: "57ccc6c2caab2698c2fa402606ec1522780c46c5bd2f791a3941cdaff1f01ddc" }],
  next: "sha256:556958ff1d86d66ff888965e9c6c28e28682fe943a8f7aa41c6280935141a3b8",
};

// The key that signs Headless Oracle's other answers. A leak through any of them would
// be a leak of the witness, so it is never the witness's own.
const SHARED: PinnedKey = { id: "key_2026_v1", hex: OTEL_WITNESS_PINNED_HEX };

export const KEY_ID = /^[A-Za-z0-9_.-]{1,64}$/;

// Why these pins can't be published, one line each.
export function pinFaults(p: PinnedWitness): string[] {
  const out: string[] = [];
  if (p.keys.length === 0) out.push(`no key is pinned for ${p.name}: nobody could check its receipts. Add the witness's own public key to src/witness-log/pins.ts`);
  if (p.next === null) out.push(`no next key is pledged for ${p.name}: a lost or stolen key could then never be replaced in the copies people have. Run node scripts/witness-next-key.mjs and put the hash it prints into src/witness-log/pins.ts`);
  else if (!TAGGED.test(p.next)) out.push("the pledge is not sha256: and 64 hex characters");
  for (const k of p.keys) {
    if (!KEY_ID.test(k.id) || !HEX32.test(k.hex)) out.push(`the pinned key ${JSON.stringify(k.id)} is malformed`);
    else if (keyHash(k.hex) === p.next) out.push(`the pledged next key is ${k.id}, which is already in use`);
    else if (k.id === SHARED.id || k.hex === SHARED.hex) out.push(`${k.id} also signs Headless Oracle's other answers: the witness needs a key used for nothing else`);
  }
  if (new Set(p.keys.map((k) => k.id)).size < p.keys.length || new Set(p.keys.map((k) => k.hex)).size < p.keys.length) out.push("a key or its ID is pinned twice");
  return out;
}
