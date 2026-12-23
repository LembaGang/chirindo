#!/usr/bin/env python3
"""Checks one witness.action/1 receipt, following docs/spec/witness-log-1.md sections 2.1, 3 and 8.

It shares no code with the chirindo package. Python 3.9 or later. The signature needs the
"cryptography" package; without it everything else is checked and the answer says so.

  verify_receipt.py receipt.json --witness NAME --key-id ID --key HEX [--entry FILE]

Get the witness's name, key ID and key from somewhere you trust, not from the receipt.
--entry holds the entry's bytes, in place of the receipt's own entry_text, or the line that
now stands at its place in the log: that may say that the log's owner erased the entry.
Exit 0: valid for this entry. 1: invalid. 3: no fault found, but something could not be checked.
"""

import argparse
import base64
import hashlib
import json
import re
import sys

HASH = re.compile(r"sha256:([0-9a-f]{64})")
LOG_ID = re.compile(r"([A-Za-z0-9_-]{43})/(wl1-[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048])")
NUMBER = re.compile(r"0|[1-9][0-9]{0,15}")
TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z")
MAX_COUNT = 2**39


class Invalid(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Invalid(why)


def sha256(data):
    return hashlib.sha256(data).digest()


def read_hash(value, what):
    match = HASH.fullmatch(value) if isinstance(value, str) else None
    need(match, f"{what} is malformed")
    return bytes.fromhex(match.group(1))


def read_number(value, what, low, high):
    need(isinstance(value, str) and NUMBER.fullmatch(value) and low <= int(value) <= high, f"{what} is malformed")
    return int(value)


def jcs_strings(obj):
    """RFC 8785 for an object whose values are all strings."""
    names = sorted(obj, key=lambda name: name.encode("utf-16-be", "surrogatepass"))
    return json.dumps({name: obj[name] for name in names}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def no_duplicates(pairs):
    need(len({name for name, _ in pairs}) == len(pairs), "it names a member twice")
    return dict(pairs)


def signature_holds(receipt, key):
    """True, False, or None when there is nothing to check it with."""
    signature = receipt.get("signature", "")
    if not re.fullmatch(r"[0-9a-f]{128}", signature):
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    signed = jcs_strings({name: value for name, value in receipt.items() if name != "signature"})
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(signature), signed)
        return True
    except InvalidSignature:
        return False


def check_witness_receipt(r, kid, session_id, witness, key_id, key):
    """Section 2.1. Returns count, root, whether the signature was checked, and whether one history was."""
    need(isinstance(r, dict) and all(isinstance(v, str) for v in r.values()), "the witness receipt is malformed")
    need(r.get("type") == "witness.checkpoint/1", "it holds no witness receipt")
    need(r.get("witness") == witness, "it is from another witness")
    need(r.get("public_key_id") == key_id, "it was signed under another key")
    signed = signature_holds(r, key)
    need(signed is not False, "the witness's signature does not verify")
    need(r.get("kid") == kid and r.get("session_id") == session_id, "the witness receipt is for another log")
    count = read_number(r.get("count"), "the count", 1, MAX_COUNT)
    root = read_hash(r.get("last_entry_hash"), "the witness's hash")
    need(TIME.fullmatch(r.get("received_at", "")), "the time is malformed")
    need(r.get("fork") == "false", "the witness marked it as a second record of the same entries")
    before, before_hash = r.get("extends_count"), r.get("extends_receipt_sha256")
    need((before is None) == (before_hash is None), "what it says it extends is malformed")
    if before is not None:
        if read_number(before, "what it says it extends", 0, count - 1) == 0:
            need(before_hash == "", "what it says it extends is malformed")
        else:
            read_hash(before_hash, "what it says it extends")
    return count, root, signed is True, before is not None


def erased_leaf(line, log_id, entry):
    """Section 8: the leaf that a line states for an entry which the log's owner erased, or None
    for any other line. The second value says whether its signature was checked."""
    try:
        v = json.loads(line.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError, Invalid):
        return None, False
    if not isinstance(v, dict) or not all(isinstance(x, str) for x in v.values()) or jcs_strings(v) != line:
        return None, False
    if v.get("type") != "witness.erased/1" or v.get("log_id") != log_id or v.get("entry") != str(entry):
        return None, False
    leaf, key = HASH.fullmatch(v.get("leaf_hash", "")), v.get("public_key", "")
    if not leaf or not re.fullmatch(r"[a-z-]{1,32}", v.get("reason", "x")) or not re.fullmatch(r"[0-9a-f]{64}", key):
        return None, False
    x = base64.urlsafe_b64encode(bytes.fromhex(key)).rstrip(b"=")
    kid = base64.urlsafe_b64encode(sha256(b'{"crv":"Ed25519","kty":"OKP","x":"' + x + b'"}')).rstrip(b"=")
    signed = signature_holds(v, bytes.fromhex(key))
    if kid.decode() != log_id.split("/")[0] or signed is False:
        return None, False
    return bytes.fromhex(leaf.group(1)), signed is True


def root_from_path(leaf, index, size, path):
    """RFC 9162 section 2.1.3.2."""
    fn, sn, r = index, size - 1, leaf
    for p in path:
        need(sn != 0, "the path is too long")
        if fn & 1 or fn == sn:
            r = sha256(b"\x01" + p + r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = sha256(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1
    need(sn == 0, "the path is too short")
    return r


def check(text, witness, key_id, key, entry_bytes=None):
    """Returns the facts and a list of what could not be checked. Raises Invalid."""
    try:
        doc = json.loads(text, object_pairs_hook=no_duplicates)
    except (ValueError, RecursionError):
        raise Invalid("it is not JSON") from None
    need(isinstance(doc, dict) and doc.get("type") == "witness.action/1", "it is not a receipt for a log entry")
    log = LOG_ID.fullmatch(doc["log_id"]) if isinstance(doc.get("log_id"), str) else None
    need(log, "its log ID is malformed, or belongs to a rule that this program doesn't know")
    receipt = doc.get("witness_receipt")
    count, root, signed, one_history = check_witness_receipt(receipt, log.group(1), log.group(2), witness, key_id, key)

    entry, path = doc.get("entry"), doc.get("path")
    need(type(entry) is int and 1 <= entry <= count, "its entry number is outside what the witness saw")
    leaf = read_hash(doc.get("leaf_hash"), "its leaf")
    need(isinstance(path, list), "its path is malformed")
    need(root_from_path(leaf, entry - 1, count, [read_hash(p, "its path") for p in path]) == root, "its proof does not lead to what the witness signed")

    open_points = []
    if not signed:
        open_points.append('the signature was NOT checked: install the "cryptography" package')
    if not one_history:
        open_points.append("the witness did not check that this extends its last receipt for the log")
    erased = False
    if entry_bytes is not None:
        stated, sure = erased_leaf(entry_bytes, doc["log_id"], entry)
        if stated is not None:
            need(stated == leaf, "the line given says that another entry was erased here")
            erased, entry_bytes = True, None
            if not sure:
                open_points.append("the line that says that this entry was erased: its signature was NOT checked")
    salt, own = doc.get("salt"), doc.get("entry_text")
    need(salt is None or (isinstance(salt, str) and re.fullmatch(r"[0-9a-f]{64}", salt)), "its salt is malformed")
    need(own is None or isinstance(own, str), "its entry is malformed")
    candidates = [b for b in (own.encode("utf-8", "surrogatepass") if own is not None else None, entry_bytes) if b is not None]
    if salt is None or not candidates:
        open_points.append("sealed: the entry could not be compared")
    else:
        for data in candidates:
            need(sha256(b"\x00" + bytes.fromhex(salt) + sha256(data)) == leaf, "the entry is not the one this receipt is for")
    return {"log_id": doc["log_id"], "entry": entry, "count": count, "received_at": receipt["received_at"], "erased": erased}, open_points


def main():
    args = argparse.ArgumentParser(description="Check one witness.action/1 receipt.")
    args.add_argument("receipt")
    args.add_argument("--witness", required=True)
    args.add_argument("--key-id", required=True)
    args.add_argument("--key", required=True)
    args.add_argument("--entry")
    a = args.parse_args()
    if not re.fullmatch(r"[0-9a-f]{64}", a.key):
        args.error("--key is 64 lowercase hex characters")
    try:
        with open(a.receipt, "rb") as f:
            text = f.read().decode("utf-8")
        entry = None
        if a.entry:
            with open(a.entry, "rb") as f:
                entry = f.read()
            entry = re.sub(rb"\r?\n\Z", b"", entry)
    except (OSError, UnicodeDecodeError) as e:
        args.error(str(e))
    try:
        facts, open_points = check(text, a.witness, a.key_id, bytes.fromhex(a.key), entry)
    except Invalid as e:
        print(f"INVALID: {e}")
        return 1
    if facts["erased"]:
        print("ERASED: the log's owner has taken what this entry said out of the log since.")
    where = f"entry {facts['entry']} of log {facts['log_id']}, seen by {a.witness} by {facts['received_at']}"
    if open_points:
        print(f"NO FAULT FOUND for {where}, but:")
        for p in open_points:
            print(f"- {p}")
        return 3
    print(f"VALID: {where}. The witness had then seen {facts['count']} entries.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
