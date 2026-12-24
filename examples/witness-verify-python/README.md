# Check one Witness receipt in Python

`verify_receipt.py` checks a `witness.action/1` receipt with nothing from this package. It follows
[the specification](../../docs/spec/witness-log-1.md), sections 2.1, 3, 4 and 8, and shares no code with the package.
On one receipt it and `chirindo witness verify` give the same answer: a test compares them on a shared set of cases.

```
pip install cryptography
python3 verify_receipt.py receipt.json --witness <name> --key-id <ID> --key <64 hex characters>
```

Take the name, the ID and the key from somewhere you trust, not from whoever sent you the receipt.

It ends with 0 (VALID), 1 (INVALID) or 3 (no fault found, but something could not be checked: it says what). Without
`cryptography` that is the signature; for a receipt made with `--sealed` it is the entry. When the log's owner has erased the
entry since, give the line of the log that says so, a later one of the type `witness.erasure/1`, with `--entry`: the answer then begins with ERASED, and a receipt that
holds the entry still shows what it said. It checks one receipt under one
key, and the Bitcoin part when there is one, up to the block that it names. It asks nobody: not the witness whether its key has been
replaced, and no block explorer. It doesn't follow a change of the witness's key, doesn't compare a whole log, and calls a file with
thousands of nested brackets no JSON.
