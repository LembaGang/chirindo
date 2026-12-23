# Personal details beside the log, not in it

An entry can be erased from a witnessed log, and every check says so from then on (exit 12). Whoever plans ahead needs no
erasure: keep names, addresses and messages in a side file, and put only a hash of them into the log, made together with a
random value that is kept with the details.

`details.mjs` does this in Node without other packages.

```
node details.mjs add details.ndjson '{"refund":"R-1042","amount":"49.00"}' '{"name":"Jane Doe"}' | chirindo witness record agent.log -
node details.mjs check details.ndjson agent.log
node details.mjs forget details.ndjson <id>
```

- `add` keeps the details and prints the entry for the log: your entry, an ID and the hash.
- `check` says for each such entry RIGHT, WRONG (somebody changed the details, exit 1) or FORGOTTEN. For the log itself use
  `chirindo witness check`.
- `forget` takes one line out of the side file. The log stays as it is and still reads UNCHANGED, exit 0.

**Why the random value.** A hash of a name alone can be found by trying names. With 32 random bytes in it nobody can try,
once those bytes are gone. So they stand in the side file only: never in the log, never in a message.

**What it doesn't do.** The log still says that there were details, when, and which entries share an ID. Backups and copies
of the side file keep what they have. If you hand details to somebody so that they can check them, they have them.
