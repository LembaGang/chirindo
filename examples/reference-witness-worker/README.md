# Reference witness as a Cloudflare Worker

The same reference witness `chirindo witness-serve` runs, with its receipts in
a D1 database instead of a file. Use it when the second witness should run on
Cloudflare rather than on a server you keep up yourself. It has not been
deployed from this repository; it is a template.

## Files

- `worker.ts`: the Worker. The witness logic is the library in
  `src/reference-witness/core.ts`; this file adds only the D1 store and reads
  its settings from bindings.
- `schema.sql`: the one table.
- `wrangler.toml.example`: copy to `wrangler.toml` and replace the placeholders.

## Set it up

1. Make the signing key once, on your own machine:

   ```
   npx -y @headlessoracle/chirindo witness-serve --data ./witness-data --name witness.example.org
   ```

   This command needs version 0.8.0 or later.

   Stop it with Ctrl-C. `witness-data/witness-key.private.jwk` is the private
   key; `witness-data/witness-key.jwk` is the public key you hand to issuers.

2. Create the database and its table:

   ```
   npx wrangler d1 create reference-witness
   npx wrangler d1 execute reference-witness --remote --file schema.sql
   ```

   Put the database id it prints into `wrangler.toml`.

3. Store the key as a secret, then deploy:

   ```
   npx wrangler secret put WITNESS_PRIVATE_JWK < witness-data/witness-key.private.jwk
   npx wrangler deploy
   ```

4. Check it: `GET https://<your-worker>/v1/witness/spec` names the witness and
   its public key, and `GET /v5/keys` serves the key under its key id.

**Changing the key.** Logs that are witnessed here follow a change of the key only by a signed statement
(`witness.key-handover/1`, `docs/spec/witness-log-1.md` section 6). Put the list of them, oldest first, into the
variable `WITNESS_HANDOVERS` as JSON, together with the new key as the secret. The Worker refuses to answer when
the last of them doesn't name the key it holds. `GET /v1/witness/keys` serves the list.

Inside this repository `worker.ts` imports the library by relative path. In
your own project, install `@headlessoracle/chirindo` and import from
`@headlessoracle/chirindo/reference-witness` instead.

## What it does not do

No accounts, quotas or rate limits: put Cloudflare's own rate limiting in
front of it if strangers can reach it. Two first submissions of different
heads at the same count that arrive at the same moment can both be stored
with `fork` "false"; verifiers detect forks by comparing receipts, not from
the flag, exactly as with Headless Oracle's witness. A witness log (`wl1-` session) is the
exception: only a checkpoint that extends the last one is stored, in one
statement, so two versions can't both be (`docs/spec/witness-log-1.md` section 2.1).
