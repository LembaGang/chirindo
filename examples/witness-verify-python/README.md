# Check one Witness receipt in Python

`verify_receipt.py` checks a `witness.action/1` receipt with nothing from this package. It follows
[the specification](../../docs/spec/witness-log-1.md), sections 2.1, 3 and 8, and shares no code with the package.

```
pip install cryptography
python3 verify_receipt.py receipt.json --witness <name> --key-id <ID> --key <64 hex characters>
```

Take the name, the ID and the key from somewhere you trust, not from whoever sent you the receipt.

It ends with 0 (VALID), 1 (INVALID) or 3 (no fault found, but something could not be checked: it says what). Without
`cryptography` that is the signature; for a receipt made with `--sealed` it is the entry. When the log's owner has erased the
entry since, give the line that stands at its place now with `--entry`: the answer then begins with ERASED, and a receipt that
holds the entry still shows what it said. It checks one receipt under one
key. It doesn't ask the witness anything, doesn't follow a change of the witness's key, and doesn't compare a whole log.
