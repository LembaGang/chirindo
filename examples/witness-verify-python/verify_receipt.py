#!/usr/bin/env python3
"""Checks one witness.action/1 receipt, following docs/spec/witness-log-1.md sections 2.1, 3, 4 and 8.

It shares no code with the chirindo package. Python 3.9 or later. The signatures need the
"cryptography" package; without it everything else is checked and the answer says so.
It asks nobody: whether the witness's key was replaced since, and whether the Bitcoin block
that a proof names has that merkle root, is for you to find out.

  verify_receipt.py receipt.json --witness NAME --key-id ID --key HEX [--entry FILE]

Get the witness's name, key ID and key from somewhere you trust, not from the receipt.
--entry holds the entry's bytes, in place of the receipt's own entry_text, or a later line of
the log that says that its owner erased the entry (its type is witness.erasure/1).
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
TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z")
HALF = re.compile("[\ud800-\udfff]")  # half a surrogate pair is no text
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


def read_time(value, what):
    """Section 0. Returns something to compare times by."""
    match = TIME.fullmatch(value) if isinstance(value, str) else None
    need(match, f"{what} is malformed")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    need(1 <= month <= 12 and 1 <= day <= days[month - 1] and hour < 24 and minute < 60 and second < 60, f"{what} is malformed")
    return value[:19], (match.group(7) or "").ljust(9, "0")[:3]


def whole(value):
    """A JSON number without a fraction: 2, 2.0 and 2e0 are one number."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return value if type(value) is int and abs(value) < 2**53 else None


def all_strings(obj):
    return isinstance(obj, dict) and all(isinstance(v, str) and not HALF.search(v) and not HALF.search(k) for k, v in obj.items())


def jcs_strings(obj):
    """RFC 8785 for an object whose values are strings, or lists of such objects."""
    def in_order(value):
        if isinstance(value, list):
            return [in_order(v) for v in value]
        if isinstance(value, dict):
            return {name: in_order(value[name]) for name in sorted(value, key=lambda name: name.encode("utf-16-be", "surrogatepass"))}
        return value
    return json.dumps(in_order(obj), ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def no_constant(name):
    raise Invalid("it is not JSON")  # NaN and Infinity


def exact(digits):
    """A whole number that many JSON readers would round is refused."""
    need(len(digits) < 18 and abs(int(digits)) < 2**53, "it holds a number too large to be read exactly")
    return int(digits)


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
    need(all_strings(r), "the witness receipt is malformed")
    need(r.get("type") == "witness.checkpoint/1", "it holds no witness receipt")
    need(r.get("witness") == witness, "it is from another witness")
    need(r.get("public_key_id") == key_id, "it was signed under another key")
    signed = signature_holds(r, key)
    need(signed is not False, "the witness's signature does not verify")
    need(r.get("kid") == kid and r.get("session_id") == session_id, "the witness receipt is for another log")
    count = read_number(r.get("count"), "the count", 1, MAX_COUNT)
    root = read_hash(r.get("last_entry_hash"), "the witness's hash")
    read_time(r.get("received_at"), "the time")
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
    """Section 8.1: the leaf that a notice states for this entry, or None when the line is no
    notice of this log that names it. The second value says whether its signature was checked."""
    try:
        v = json.loads(line.decode("utf-8"), object_pairs_hook=no_duplicates, parse_constant=no_constant, parse_int=exact)
    except (ValueError, RecursionError, Invalid):
        return None, False
    rows = v.get("erased") if isinstance(v, dict) else None
    if not isinstance(rows, list) or not 0 < len(rows) <= 5000 or not all(all_strings(o) for o in [{**v, "erased": ""}, *rows]) or jcs_strings(v) != line:
        return None, False
    if v.get("type") != "witness.erasure/1" or v.get("log_id") != log_id:
        return None, False
    if not all(HASH.fullmatch(o.get("leaf_hash", "")) and re.fullmatch(r"[a-z-]{1,32}", o.get("reason", "x")) and NUMBER.fullmatch(o.get("entry", "")) and 1 <= int(o["entry"]) <= 2**40 for o in rows):
        return None, False
    key = v.get("public_key", "")
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        return None, False
    x = base64.urlsafe_b64encode(bytes.fromhex(key)).rstrip(b"=")
    kid = base64.urlsafe_b64encode(sha256(b'{"crv":"Ed25519","kty":"OKP","x":"' + x + b'"}')).rstrip(b"=")
    signed = signature_holds(v, bytes.fromhex(key))
    named = [o for o in rows if o["entry"] == str(entry)]
    if kid.decode() != log_id.split("/")[0] or signed is False or not named:
        return None, False
    return bytes.fromhex(named[0]["leaf_hash"][7:]), signed is True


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


class Proof:
    """Reads an OpenTimestamps file as python-opentimestamps does: what it is for, and the
    Bitcoin blocks that its paths end in, each with the merkle root that the block must have."""

    MAGIC = bytes.fromhex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294")
    BITCOIN = bytes.fromhex("0588960d73d71901")

    def __init__(self, data):
        self.data, self.at, self.steps, self.blocks = data, 0, 0, []
        need(self.take(len(self.MAGIC)) == self.MAGIC and self.number() == 1 and self.take(1) == b"\x08", "its timestamp part is malformed")
        self.digest = self.take(32)
        self.follow(self.digest, 0)
        need(self.at == len(data), "its timestamp part is malformed")

    def take(self, n):
        need(self.at + n <= len(self.data), "its timestamp part is cut short")
        self.at += n
        return self.data[self.at - n:self.at]

    def number(self):
        n = shift = 0
        while True:
            byte = self.take(1)[0]
            n |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return n
            shift += 7
            need(shift <= 42, "its timestamp part is malformed")

    def chunk(self, low, high):
        n = self.number()
        need(low <= n <= high, "its timestamp part is malformed")
        return self.take(n)

    def follow(self, value, depth):
        need(depth <= 256, "its timestamp part is nested too deeply")
        more = True
        while more:
            tag = self.take(1)[0]
            more = tag == 0xFF
            self.step(self.take(1)[0] if more else tag, value, depth)

    def step(self, tag, value, depth):
        self.steps += 1
        need(self.steps <= 10_000, "its timestamp part has too many steps")
        if tag == 0x00:
            kind, payload = self.take(8), self.chunk(0, 8192)
            if kind == self.BITCOIN:
                inner = Proof.__new__(Proof)
                inner.data, inner.at = payload, 0
                height = inner.number()
                need(inner.at == len(payload) and len(value) == 32, "its timestamp part is malformed")
                self.blocks.append((height, value[::-1].hex()))
            return
        if tag in (0xF0, 0xF1):
            arg = self.chunk(1, 4096)
            value = value + arg if tag == 0xF0 else arg + value
        elif tag == 0xF2:
            value = value[::-1]
        elif tag == 0xF3:
            value = value.hex().encode()
        elif tag == 0x08:
            value = sha256(value)
        elif tag == 0x02:
            value = hashlib.sha1(value).digest()
        elif tag == 0x03:
            value = hashlib.new("ripemd160", value).digest()
        else:
            raise Invalid("its timestamp part has a step that this program doesn't know")
        need(len(value) <= 4096, "its timestamp part is malformed")
        self.follow(value, depth + 1)


def check_anchor(proof, receipt, witness, key_id, key):
    """Section 4. Returns the Bitcoin blocks it claims, and what could not be checked."""
    need(isinstance(proof, dict) and proof.get("type") == "witness.anchor-proof/1", "its Bitcoin part is no proof for a receipt")
    need(all_strings(proof.get("receipt")) and jcs_strings(proof["receipt"]) == jcs_strings(receipt), "its Bitcoin part is for another receipt")
    b, path, index, ots = proof.get("batch"), proof.get("path"), whole(proof.get("leaf_index")), proof.get("ots")
    need(all_strings(b) and b.get("type") == "witness.anchor/1" and b.get("tree") == "rfc6962-sha256" and b.get("witness") == witness, "its batch statement is malformed")
    size, _ = read_number(b.get("receipts"), "its batch statement", 1, 999_999_999), read_number(b.get("batch"), "its batch statement", 1, 10**15 - 1)
    root = read_hash(b.get("root"), "its batch statement")
    need(isinstance(path, list) and len(path) <= 64 and index is not None and 0 <= index < size and isinstance(ots, dict), "its Bitcoin part is malformed")
    open_points = []
    if b.get("public_key_id") != key_id:
        open_points.append("its batch was signed under another key of the witness")
    else:
        signed = signature_holds(b, key)
        need(signed is not False, "the signature on its batch does not verify")
        if signed is None:
            open_points.append("the signature on its batch was NOT checked")
    need(root_from_path(sha256(b"\x00" + jcs_strings(receipt)), index, size, [read_hash(p, "its Bitcoin part") for p in path]) == root, "the receipt is not in the batch it names")
    need(read_time(b.get("created_at"), "the time of its batch") >= read_time(receipt["received_at"], "the time"), "its batch is dated before the receipt")
    if ots.get("proof_base64") is None:
        return [], open_points
    try:
        data = base64.b64decode(ots["proof_base64"], validate=True)
        need(base64.b64encode(data).decode() == ots["proof_base64"], "its timestamp part is malformed")
    except (ValueError, TypeError):
        raise Invalid("its timestamp part is malformed") from None
    try:
        read = Proof(data)
    except ValueError:  # this Python has no RIPEMD-160
        return [], open_points + ["its timestamp part uses a hash that this Python doesn't have"]
    need(read.digest == sha256(jcs_strings(b)), "its timestamp is for something else")
    return sorted(read.blocks), open_points


def check(text, witness, key_id, key, entry_bytes=None):
    """Returns the facts and a list of what could not be checked. Raises Invalid."""
    try:
        doc = json.loads(text, object_pairs_hook=no_duplicates, parse_constant=no_constant, parse_int=exact)
    except (ValueError, RecursionError):
        raise Invalid("it is not JSON") from None
    need(isinstance(doc, dict) and doc.get("type") == "witness.action/1", "it is not a receipt for a log entry")
    log = LOG_ID.fullmatch(doc["log_id"]) if isinstance(doc.get("log_id"), str) else None
    need(log, "its log ID is malformed, or belongs to a rule that this program doesn't know")
    receipt = doc.get("witness_receipt")
    count, root, signed, one_history = check_witness_receipt(receipt, log.group(1), log.group(2), witness, key_id, key)

    entry, path = whole(doc.get("entry")), doc.get("path")
    need(entry is not None and 1 <= entry <= count, "its entry number is outside what the witness saw")
    leaf = read_hash(doc.get("leaf_hash"), "its leaf")
    need(isinstance(path, list) and len(path) <= 64, "its path is malformed")
    need(root_from_path(leaf, entry - 1, count, [read_hash(p, "its path") for p in path]) == root, "its proof does not lead to what the witness signed")

    open_points = []
    if not signed:
        open_points.append('the signature was NOT checked: install the "cryptography" package')
    blocks = []
    if "anchor" in doc:
        blocks, unread = check_anchor(doc["anchor"], receipt, witness, key_id, key)
        open_points += unread
    erased = False
    if entry_bytes is not None:
        stated, sure = erased_leaf(entry_bytes, doc["log_id"], entry)
        if stated is not None:
            need(stated == leaf, "the line given names this entry with another leaf")
            erased, entry_bytes = True, None
            if not sure:
                open_points.append("the line that says that this entry was erased: its signature was NOT checked")
    salt, own = doc.get("salt"), doc.get("entry_text")
    need("salt" not in doc or (isinstance(salt, str) and re.fullmatch(r"[0-9a-f]{64}", salt)), "its salt is malformed")
    need("entry_text" not in doc or (isinstance(own, str) and re.fullmatch(r"[^\r\n]+", own) and not HALF.search(own)), "the entry in it is not one line of text")
    candidates = [b for b in (own.encode("utf-8", "surrogatepass") if own is not None else None, entry_bytes) if b is not None]
    if salt is None or not candidates:
        open_points.append("sealed: the entry could not be compared")
    else:
        for data in candidates:
            need(sha256(b"\x00" + bytes.fromhex(salt) + sha256(data)) == leaf, "the entry is not the one this receipt is for")
    return {"log_id": doc["log_id"], "entry": entry, "count": count, "received_at": receipt["received_at"], "erased": erased, "one_history": one_history, "blocks": blocks}, open_points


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
            if not entry or b"\n" in entry:
                args.error("--entry takes a file with one entry")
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
    print(f"VALID: {where}. The witness had then signed for a log of {facts['count']} entries.")
    if not facts["one_history"]:
        print("The witness did not say that it checked this against its last receipt for the log.")
    if facts["blocks"]:
        print("It claims Bitcoin block %d, merkle root %s. Compare that with the block." % facts["blocks"][0])
    print("Nobody was asked whether the witness's key has been replaced since.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
