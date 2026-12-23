# Check one Witness receipt in Python

`verify_receipt.py` checks a `witness.action/1` receipt with nothing from this package. It follows
[the specification](../../docs/spec/witness-log-1.md), sections 2.1 and 3, and shares no code with the package.

```
pip install cryptography
python3 verify_receipt.py receipt.json --witness <name> --key-id <ID> --key <64 hex characters>
```

Take the name, the ID and the key from somewhere you trust, not from whoever sent you the receipt.

Without `cryptography` it checks everything but the signature, says so, and ends with 3 and not with 0. It checks one receipt under one
key. It doesn't ask the witness anything, doesn't follow a change of the witness's key, and doesn't compare a whole log.
