# Chirindo

**Prove that an AI agent's log wasn't changed.** One command makes an audit log tamper-evident: a third
party, the witness, signs a receipt for the entries as they are written. If one is later changed, removed or
moved, a check of the log shows it, and whoever checks relies on the witness and not on you: the check asks the
witness itself for the receipts. The log never leaves your machine. No account, no key to set up.

```
npx -y @headlessoracle/chirindo witness agent.log --follow
```

It prints the log's ID. Give that to a customer, an insurer or an auditor on the first day. Later, hand over the log
and the file `agent.log.witness` that stands beside it, and they check both themselves. The first line of what a
check prints, for a log of three refunds, and again after somebody edited the amount in the second:

```
$ npx -y @headlessoracle/chirindo witness check agent.log --id <log ID>
UNCHANGED: entries 1 to 3 are what the witness saw.

$ npx -y @headlessoracle/chirindo witness check agent.log --id <log ID>
CHANGED: Entry 1 fits the receipt of 2026-12-23T04:51:06.104Z. Something in entry 2 was changed, removed, added or moved after 2026-12-23T04:51:06.111Z. Or the proof file doesn't belong to these entries. Either way the owner has to explain it.
```

**Do you use a log service already?** This can go beside it as a [second keeper](#two-keepers), run by another company. It
doesn't connect to that service: it watches a log file of your own, with one entry per line, and `witness check` is how
it is checked. (`witness keepers` compares it with TrustNotch's proofs, and with no other service's.)

**It can't see an action, or a whole run, that was never logged.** Compare the numbers with a second source, such as your
payment provider's list or your scheduler's. Nor does it show that an entry is true. As an MCP server the same log gives an agent five
tools, `record_action`, `check_log`, `get_receipt`, `get_log_id` and `make_evidence`:

```json
{ "mcpServers": { "audit-log": { "command": "npx", "args": ["-y", "@headlessoracle/chirindo", "witness", "mcp", "/full/path/to/agent.log"] } } }
```

What the witness adds is a neutral party's dated history of the log: it signs a new version only if that extends the
last one it signed.

Two tools are in this package. Chirindo is Shona for "watchtower"; it is made by Headless Oracle.

- **The witness**: outside receipts for any log. [All of it](#a-receipt-for-every-action).
- **The gate**: a proxy in front of an MCP server that denies tool calls by policy, and denies them too when it
  can't decide, with a signed receipt for each. [All of it](#the-gate).

## A receipt for every action

For any program that keeps a log of what it did: an agent that sends refunds, changes records or
buys things. While the program runs, each entry normally gets a receipt signed by an outside witness within seconds, or within about
three minutes when the log is busy. There are [daily limits](#running-it). Put a time into each entry, or a number that never starts again. If the log is rotated, use [one of the names for older files that the program knows](#rotation). Needs version 0.9.0 or later.

### Quick start

1. **Get the log's ID**, before the first entry if you like, and give it to whoever may need to check the log one day.

   ```
   chirindo witness id agent.log
   ```

   If you have a place that no agent can read, a USB stick for example, add `--recovery-key <a file there>`. It is [for the day when the
   log's own key is stolen or lost](#the-recovery-key), and it can only be made now, at the log's first use.

2. **Write entries.** Any program may add lines to the file; this command then gets them receipts until you stop it:

   ```
   chirindo witness agent.log --follow
   ```

   Or add one entry and wait for its receipt:

   ```
   chirindo witness record agent.log '{"refund":"R-1042","amount":"49.00"}'
   ```

3. **Check it**, as they will, with the log and `agent.log.witness` side by side:

   ```
   chirindo witness check agent.log --id <log ID>
   ```

4. **Hand over a single entry**, without the rest of the log:

   ```
   chirindo witness receipt agent.log 1 --out r1.json
   chirindo witness verify r1.json
   ```

`chirindo` stands for `npx -y @headlessoracle/chirindo`, or install it with `npm install -g @headlessoracle/chirindo`. Tested on Linux, and with fewer tests on a Mac. On Windows it checks logs (`check`, `verify`), but can't keep a
record of one yet: run it in WSL or a Linux container there.

| You have | Do this |
|---|---|
| a log file (one entry per line) | `chirindo witness agent.log --follow` |
| a table in Postgres, new or already in use | [`examples/witness-postgres`](examples/witness-postgres/): the numbering, the export, one command |
| Node | `openWitnessedLog(path).record(action)` |
| another language | `chirindo witness record agent.log '{"refund":"R-1042"}'`: exit 0 means it has its receipt. To give the entry on standard input: `record agent.log -` |
| an agent that calls tools | `chirindo witness mcp /full/path/to/agent.log`: an MCP server. Without a path it starts and lists its tools, and each call says what to set |

They can be used on the same log at the same time, by several processes on one machine or one shared
disk: one asks for the receipts, the others write and wait for theirs, and another takes over when it
ends.

From code, before a step that must not happen unrecorded:

```ts
import { openWitnessedLog } from "@headlessoracle/chirindo/witness-log"; // ES module

const log = await openWitnessedLog("agent.log"); // the folder must exist
await log.record({ step: "refund approved", id: "R-1042", amount: "49.00" }, { require: true });
const refund = await stripe.refunds.create(/* ... */); // not reached without a receipt
await log.record({ step: "refund sent", id: "R-1042", stripe: refund.id }).catch(report); // the money has moved
```

`record` gives back `{ entry, line, receipt }`. With `require` it rejects with a `NoReceiptError` when there
is no receipt within ten seconds (`timeoutMs`), or sooner when it is clear that none will come. **The
entry is in the log then too, so don't record it again:** keep `error.recorded.entry` and ask with
`log.waitFor(entry)`, which gives the receipt as soon as there is one. `error.recorded.why` says why there is none, and
`waitMs` how long that lasts when it is known. The entry is written whatever
happens to receipts. If the log was changed, `record` rejects from then on, and it takes the original
file and a restart to go on. The message also names the way on [in a new log](#when-a-log-cant-go-on).

### What stands beside the log

| | |
|---|---|
| `agent.log.witness` | **The proof file.** Hand it over with the log. Every receipt, the Bitcoin proofs, changes of the witness's key, and the keys with which the entries that have a receipt can be compared. It only grows. `check` finds it by itself |
| `.witness/agent.log/` | **Private.** The log's signing key and reading key, and the hashes of its entries. Back it up. It ignores itself in git |

See that a rotation or clean-up rule such as `agent.log*` leaves `agent.log.witness` alone.

All these files stay with the user they belong to, and keep their modes, whoever runs a command, root with `sudo` for example. A user who may not write them is told whose they are, and nothing is changed.

If the private folder is lost, the log ends there: the program says so and starts no other record. `chirindo witness
successor --lost-key agent.log agent-2.log` goes on in a new log that names the old one, and what the old one has can
still be checked. With a [recovery key](#the-recovery-key) you can also show that the new log is yours. If both are lost, a new record begins. The program then says `NEW RECORD.`, and that nothing vouches for what was
written before. `--id <log ID>` refuses that: it goes on with this ID or not at all.

### What a check says

`check` reads the log and compares it with every receipt. A copy, the ID and the proof file are enough. These are the
exit codes of every command. When several apply, the first of 10, 11, 2, 4, 6, 3, 9, 12, 5, 8, 7 counts, and the first line is about that one. Erased entries (12) are named whatever the code is:

| exit | |
|---|---|
| 0 | fine: every entry given is covered by a receipt and unchanged, and the witness signed for no more |
| 2 | usage: something given that can't be used as it is, or the files named in the wrong order |
| 3 | the witness (or with `--bitcoin` a block explorer) wasn't reached, or didn't say whether its signing key was replaced |
| 4 | a file, a receipt or a key can't be used, a receipt is missing, the witness contradicts itself, a Bitcoin block doesn't fit the receipt (`--bitcoin`), what entry 1 says of an earlier log is false, or `--before` names a log that this one doesn't go on from |
| 5 | unchanged as far as compared, but some entries have no receipt yet, nothing confirms the earlier log that entry 1 names, or an entry that the log says was erased is still there |
| 6 | the log's reading key is missing, isn't this log's, or ends before entries that were given and that the witness signed for |
| 7 | `--offline`: fine, but the witness wasn't asked |
| 8 | fine, but a Bitcoin proof is overdue (older than 48 hours) |
| 9 | QUIET: `check --max-age`, and the newest receipt is older than that |
| 10 | CHANGED (`batches`: the witness's own record is broken) |
| 11 | SHORTER: the witness signed for entries that are not here, or nothing certain shows where those given begin |
| 12 | ERASED: the log's owner took the content of some entries out. The others are unchanged, and none that a receipt covers was left uncompared |

- **CHANGED** names the first range that no longer fits: `Entries 1 to 11 fit the receipt of 09:14. Something in entries 12
  to 13 was changed, removed, added or moved after 09:21.` Whoever holds a receipt for one of those entries can show what it said. When a file of a rotated
  log may be missing or in the wrong place, it says that first: ask for all the files before you ask for an explanation.
- **SHORTER**: `entries 1 to 3 are unchanged, and the witness signed for 5, the last on 09:21.` An older copy and one whose end was cut
  off look the same, and so does a log whose key somebody else has used: ask the owner for the rest. `--through 3` looks at entries 1 to 3 alone, if that is what you want to know.
- **NOT COVERED**: `UNCHANGED through entry 3 of 60. 57 entries NOT COVERED: nobody outside vouches for them.`
- **Only the newer files of a rotated log**: `SHORTER: entries 501 to 900 are unchanged. Entries 1 to 500 are not in the files you gave.` Name all of its
  files, oldest first; what `evidence` prints does. If you have no more than those, `--from 501` doesn't count it that entries 1 to 500 are missing. Entries that you do give are
  compared all the same, also ones before 501.
- **First seen together**: entries that got their receipt together could have been changed until then. The largest such group is named, and the one that waited
  longest after the receipt before it.
- **ERASED** counts and names the entries whose content the log's owner took out, and says when that was announced, if a receipt shows it. The content can have gone later than
  the announcement. `UNCHANGED, but NOT ERASED AS ANNOUNCED` (exit 5) means that it is still there.
- **NOT CHECKED** gives no verdict on the entries that weren't compared. Read the line all the same: whatever couldn't be read or asked, the rest is compared, and a change that this shows comes
  first. `NOT CHECKED: A FALSE CLAIM` means that entry 1 says that this log goes on from another one, and that the witness or the other log says otherwise: the owner has to explain it.

What was handed over with the log can make the answer worse, or name a cause, and not better. `check` asks Headless Oracle's witness, or the
one that you name yourself, and never one that a file beside the log names. With `--id` the private folder isn't read at all. Names, entries and
other text from outside stand in quotes. A file so large that a check would take very long (more than three million entries; a proof file over 256 MB, over a million lines or with a line over 1 MB; a log that unpacks to more than 1 GB; an entry over 64 MB; altogether more than 5 minutes of computing; files that only lie beside the log count, too)
is compared up to that limit and reads NOT CHECKED. If you expect it: `--no-limits`. `evidence` tells the log's owner when that is needed.

`--json` gives the same as fields.

### Noticing that the receipts stopped

A check of a log says nothing when the log simply stops. For that, whoever relies on the log lets a timer of their own ask the
witness, with the log ID alone:

```
# crontab: every six hours, and a mail when it isn't 0
0 */6 * * * npx -y @headlessoracle/chirindo witness check --id <log ID> --max-age 24h > /tmp/quiet.txt || mail -s "agent log" you@example.com < /tmp/quiet.txt
```

`QUIET: no new entry was put on record for 31 hours` is exit 9; exit 3 means that the witness couldn't be asked. It can't tell an agent that had nothing to do from
one that is dead, from a stopped `--follow`, or from one that got no receipt because a free limit was used up or it couldn't reach the witness. So let something write an entry now and then, for example `chirindo witness record agent.log
'{"heartbeat":true}'` once a day. Without the log it asks the witness for the newest receipt alone, and says only how many
entries that one covers and when it came. We send no alerts.

### When something has to go

Keep personal details out of the log from the start: [`examples/witness-details`](examples/witness-details/) puts them in a side file and only a salted hash of them
in the log. When something has to go all the same: end the log with `successor`, and delete the old files, their proof file and private folder. The new log goes on; the old one's entries can't be compared any more, and its receipts still show that so many entries stood there by then.

```
chirindo witness successor agent.log agent-2.log     # every program that writes the log goes on in agent-2.log
rm agent.log agent.log.1 agent.log.2.gz              # every file of the old log
rm -r agent.log.witness .witness/agent.log
```

From then on every check of the new log says `UNCHANGED, but where it comes from is NOT CONFIRMED` and ends with 5, also with a recovery key: what could confirm it
was in the old log. This doesn't reach backups and copies, or receipts that you gave out: those still show what their entry said.

### One entry's receipt

`chirindo witness receipt agent.log 12 --out r12.json` holds the entry, its number, and the witness's receipt. It says nothing about
the other entries but how many there are, and the number means that a missing entry leaves a visible hole. With `--sealed`
the entry and its salt are left out: then nobody can tell from the file, or confirm a guess at, what the entry says, and `verify`
answers SEALED (exit 5). To show the entry later, hand over a receipt that isn't sealed. `verify` asks the witness only whether its signing key was
replaced since; `--offline` asks nobody, and ends with 7 and not 0 when all is fine.

### What is sent to the witness

A count, one hash (the root of an RFC 6962 tree over the entries), an id, a time, a public key and a signature; from the second receipt
on also a few hashes that show that the log only grew; and, as with any request, your network address. Never the log. Every entry is sealed with a salt of its own before it is hashed, so nobody can test
guesses at an entry from what the witness publishes. The salts come from the log's reading key. The proof file holds them for the
entries that have a receipt and for no others; `chirindo witness id agent.log --reading-key` prints the same, and `--whole` with
it prints the reading key itself, which covers every entry still to come. With `--bitcoin`, two block explorers
(blockstream.info and mempool.space) are asked about a block. Whoever has the log ID can see how many entries the log has and when it
got receipts.

### How far it goes

**One history.** The witness signs a new receipt only if the log extends the last version it signed for.
The program proves that with a few hashes (an RFC 6962 consistency proof, sent by itself each time), and
each signed receipt names the one before it by its hash. So nobody, the log's owner included, can have a second version
signed under the same log ID, not even at another length, and a receipt that was left out shows: `A RECEIPT IS MISSING`. The
limit: it is the witness that promises it. If it ever signs against its rule, any two such receipts show it, and `check` then says
that the witness contradicts itself and prints both. A witness from before this rule still works, and the program says
that this isn't covered.

<a id="when-a-log-cant-go-on"></a>**When a log can't go on.** The program stops, and asks for no more receipts, when a copy or a thief got ahead under the log's ID (`FORKED`), when
the file isn't what was recorded any more (`CHANGED`, `SHORTER`), or when nothing here shows which files belong to the log (`NOT DONE`). It says which file, why, and what to do first. Put the right file back if you can, and run the same command again: when the witness's receipts fit it, the log goes on.

If you can't, run `chirindo witness successor agent.log agent-2.log`. That works whatever is wrong with the old log, and needs none of its older files. An old log that doesn't fit its receipts can't get a last entry any more. Then the command says `NOT CLOSED` and ends with 5, the old record ends with its last receipt, and a check of the new log
reads NOT CONFIRMED (exit 5) for good, because an owner who changed the old log would get the same. With `--overtaken` the new log goes on from the last receipt that the old file still fits. Either way, give the new ID to whoever has the old one.

**Ending a log.** `chirindo witness successor agent.log agent-2.log` writes a last entry that names the new log, signed, and a
first entry in the new one that names the old. The new log has to be a file that is new or empty. Stop every program that writes the old log first. `chirindo witness check
agent-2.log --before agent.log` follows the two; what is wrong with the old log counts in full. The link reads NOT CONFIRMED (exit 5) unless the old log was
closed with its recovery key: whoever had a copy of the log's own key could have closed it too. An entry added after the end reads CHANGED. If the old log was rotated, name each
of its files with `--before`, oldest first.

If the program that writes the log can't be given another name, let the new log take the old one's, while nothing writes to either:

```
mkdir -p old/.witness
mv agent.log* old/                          # the old log, its older files and its proof file
mv .witness/agent.log old/.witness/
mv agent-2.log agent.log
mv agent-2.log.witness agent.log.witness
mv .witness/agent-2.log .witness/agent.log
```

The new log goes on under its own ID, and `chirindo witness check agent.log --before old/agent.log` follows the two.

From the moment you run it no command, and no program that uses this package, writes to the old log any more: `record` answers `CLOSED` and `NOT RECORDED`. If it doesn't get through, because the witness can't be reached for example, run the same
command again: it goes on where it stopped. A line that some other program added behind the end gets no receipt. It is named, with what to do about it.

**After a lost or a stolen key** (`--lost-key`, `--overtaken`) a check with `--before` never ends with 0, also when the recovery key confirms the new log: the old log's own key is gone or in two hands, so its last line can't have a receipt. It ends
with 5 or 6. Whether the new log is the right one is in the line `Confirmed by the old log's last entry`.

<a id="the-recovery-key"></a>**The recovery key.** Whoever gets a copy of the folder `.witness/` has the log's key. They can't change what has a receipt, but they can get ahead of
you, or end the log and point to one of their own. So a check takes a new log for the old one's successor only when the old log's **recovery key** says so. `--recovery-key <file>`
at the log's first use makes that key and writes it to a file, which must not be in the log's folder. Move it to where no agent can read it. You need it for one thing:
`chirindo witness successor agent.log agent-2.log --recovery-key <file>`, also with `--lost-key` or `--overtaken`. The new log gets the same key. When the old log has none, give the option all the same, with a new file in another place: a check
still says that nothing confirms the new log, but the new log then has a key for its own end. A recovery key can't be added to a log that has begun, and
isn't made by itself: a key that lies on the same machine would promise more than is true. A log from `CHIRINDO_LOG_SECRET` with a recovery key needs that file wherever its folder is made again.
In code it is `openWitnessedLog(path, { recoveryKey: "<file>" })`.

**When the witness changes its key.** This package knows the witness's key and the hash of its next one. A change is one signed
statement that has to fit that hash. The program fetches such statements by itself, keeps them in the proof file, and says when a key was
replaced, why, and which receipts no longer count because of it; the rest of the log goes on. For a witness that you name yourself, give the hash with
`--witness-next-key`; without it a change of its key needs the new key from you.

**Bitcoin.** The witness ties its own receipts to Bitcoin in batches through OpenTimestamps. `check` and `verify` then name the
block and, with `--bitcoin`, compare it and its time. That shows the receipt existed by then, whoever holds the witness's key now or
later. A block takes some hours, up to 48; until then a receipt rests on the witness's signature, and the exit code is as without it. A block
more than two hours older than the witness's own date is refused, since one of the two dates is then false.

**The witness's own record.** Each batch is numbered and names the one before, so the witness can't quietly
change what it published. `chirindo witness batches` reads all of them and checks that they form one chain:
`ONE CHAIN` (exit 0) or `BROKEN` (10). While it saves proofs, the program also remembers the last batch it saw,
and requires every later one to lead back to it. If the witness ever shows a second history, `check` says so and
the proof file keeps both signed statements. Somebody who was only ever shown one history can't see that there is another, so
compare the hash of the newest batch with somebody else's.

**If the witness is ever gone.** The proof file is enough. While `--follow`, `mcp` or `openWitnessedLog` runs, Bitcoin proofs are
added to it, about one every few hours; each covers every entry up to its number. `evidence` adds the newest, says what to
hand over and prints the command for whoever checks:

```
chirindo witness evidence agent.log
chirindo witness check agent.log --id <log ID> --offline --bitcoin
```

`--offline` never happens by itself, because it is weaker: it goes by the receipts in the
file, so a newer one that the owner left out would not show, nor that the witness's key was replaced since. That is why it never ends with
0. When it finds no fault it ends with 7, or with `--bitcoin` with 8 when the file holds no Bitcoin proof for its newest receipt and that one is more than 48 hours old: a script that takes these for a yes has decided to rely on the owner's file. While the witness can be reached,
check with it.

**What it doesn't show.** An action, or a whole run, that was never written to the log: compare the number of entries or runs
with a second source, such as the payment provider's list or the scheduler's. That an entry is true. Changes made before an entry had its
receipt: `--follow` and `check` say which entries have none. A log its owner started again under a new ID, which is why the ID is
handed over on day one. That the witness lists every receipt it signed, unless a later one names it.

- **Which of several agents wrote a line.** All programs that write one log share its key. If it matters, give each agent a log of its own.
- **What an erased entry said**, or whether there was a good reason to erase it.

### Running it

**Long logs and busy witnesses.** The hashes of a log's entries are kept beside it, so a log of a million
entries is gone on with in under a second (0.4 s and 85 MB on our test machine; `check` reads and compares everything, and took
14 s). Before each receipt the current file is compared with what was read from it, and so is each file that was
just rotated: an old entry that was changed meanwhile stops the log before anything new is signed. Once a day, when it starts, the
program compares everything. When the witness asks to wait (429 or 503), the program waits as told, says so, and goes on from the same
place; after three waits in a row, or one of more than two minutes, a command gives up and says that it was asked to wait.

**How many receipts.** Any number of entries is free: a receipt covers everything written until then. One
log asks for at most 40 receipts at once and then one every three minutes. Headless Oracle's witness
gives each log an allowance of its own for that, 600 new receipts a day, without an account. All logs behind one network address share 1,200 a day. There are also limits for logs that are new that
day and a safety limit for all free callers together, 5,000 a day. A log
that is busier still gets every entry covered, but an entry can wait up to three minutes, and
`require` refuses in the meantime. `record` doesn't hold the agent up for that: it answers at once that the entry is in the log and that the next receipt covers it (exit 5).
Somebody has to ask for that one: a later `record`, or a `--follow` that runs beside it. `record` leaves nothing running, so if neither comes, run `chirindo witness agent.log` a few minutes later. The addresses of one network share a limit too (IPv6), and logs that the witness has known for a week or more keep a part of the day's total. When a limit is used up, the program says which, until when, and that the entry is safe in the log: the next receipt
covers it. If your agent must not stop for that, don't use `require`.

**With an [Evidence plan](#witness-accounts-v05-optional)** set its key in the environment of whatever asks for the receipts (`--follow`, `record`, `mcp` or your own program): `CHIRINDO_WITNESS_ACCOUNT_KEY=ho_live_...`.
That is all there is to set. It
has a quota of its own, and the pace follows it: a fifth of the day's quota at once and the rest over the day. The key
is sent only to Headless Oracle's address, or to a witness that you name on the command line, in the environment or
in code. If only a log's folder names another witness, the key is held back and the program says so.

**A full disk.** Nothing half written stays in the proof file. A program that uses `openWitnessedLog`, and `--follow`, say so once and go on by themselves when there is room; an entry that was
written meanwhile gets its receipt then. When it is their own output that can't be written, they say that once on standard error, and an entry that was recorded stays recorded. In the log itself part of a line can be left when the disk fills up in the middle of it. The program doesn't cut it off, since other programs may
have written behind it: `record` says that the entry was not recorded, and the part stays as an entry of its own.

**Lines that aren't finished.** `record` never writes into the middle of another program's line: it waits up to five seconds for the end of it, and then says NOT RECORDED. So let programs write whole lines (`jq --unbuffered`, `grep --line-buffered`,
`stdbuf -oL`). When the program that began a line is gone, end the line yourself: `echo >> agent.log`.

<a id="rotation"></a>**Rotation.** Supported is what logrotate and many logging libraries do: the log is renamed and a new file is made at its old place. It doesn't matter whether the program that writes reopens its log late, or whether anything watches. The older files can stand beside the log or in a folder there, and be packed with gzip at once or, better, one rotation later. Their names have to be of one of these forms, for a log named `agent.log`:

| Older files are named | By |
|---|---|
| `agent.log.1`, `agent.1.log` | logrotate, Python's `RotatingFileHandler`, and others that number files |
| `agent.log-20261231`, `agent-20261231.log`, also with the hour or the seconds since 1970: `agent.log-2026123123`, `agent.log-20261231-1798675200` | logrotate with `dateext` |
| `agent.log.2026-12-31`, `agent.log.2026-12-31_23-59-59` | Python's `TimedRotatingFileHandler` |
| `agent-2026-12-31T23-59-59.123.log`, `agent.2026-12-31_23-59-59_123456.log`, `agent.log.20261231-235959`, `agent-2026-12-31T23-59-59.123Z.log` | lumberjack (Go), loguru, Kubernetes, Node's `toISOString()` |

So: a number, or a date that begins with the year and has every part in full, with or without a time, behind the name or before its ending, each also with `.gz`. One form for all files of a log. When the log was renamed to anything else, the program stops with 2 before anything of the next file goes on record, `--follow` too, and prints an `mv` for each file that gives it such a name. It prints none when that file and the log share a line, as they do after an editor or `sed -i.bak` left a backup beside the log: then it can't tell an edit or a copy from a rotation, and says what to do for a backup. Keep backups in another folder. Set the rotation to one of these forms, best before the first entry. Known to fall outside: day or month first (`31-12-2026`), a date with a file number (`2026-12-31-1`, `2026-12-31.1`, the usual pattern of Log4j 2 and Logback), a plain number behind a hyphen (`agent-1.log`), an offset such as `+0200`, the defaults of rotating-file-stream and pm2-logrotate (which also copies and empties), and `agent.log.old`. Libraries that never rename but start a file with a new name each time, such as winston's daily files, pino-roll or Apache's rotatelogs, don't fit a record of one path: let them write one file and rotate that one with logrotate.

**Keep every older file for as long as somebody may have to check the log.** Once one is deleted, its entries can't be compared any more, and a check of the whole log reads SHORTER (11) though nobody did anything wrong. Never let a rotation delete a file that the program hasn't read to its end. When the file that was read last is gone, the program stops and asks which files came after it. When no newer one is there either, a deleted file looks like a replaced one, and the answer is CHANGED or SHORTER. It says so, and that a copy of the deleted file, such as one from a backup, tells the two apart.

The renamed file is read on until it has been quiet for five seconds and no process is seen that has it open for writing. Until then nothing in the new file gets a receipt: one receipt can't cover its lines and leave out later ones of the old file. A command waits for that, up to 12 seconds, or 25 with `record`. Then it says what it waits for, and
ends with 5. `--follow` goes on waiting. A program of another user or in another container isn't seen, and on a Mac no program is: there the five seconds have to do. Have logrotate pack a file one rotation later (`compress` with `delaycompress`): what a program still writes to a file that is packed already is in no file any more. It goes on no record, and `--follow` says that lines were lost.

0 means that every whole line in every file of the log is on record, once. A line that isn't is named, with its file, and the command ends with 5 until it is dealt with, for example when a program wrote to an older file after the log had moved on: move such a line to the end of the log. A check of all files reads CHANGED until then. Files that stood beside the log at its first run aren't part of the record, and lines that they get later are named too. A file that has a log's name and can't be read here is named as well: only gzip's packed files (`.gz`) are read.

When more than one rotation went by unseen, the program asks once which files came in between: it stops, sends nothing, and prints the command for each way it can have been. Run the one that is true. `--rotated <file>` names the files that hold what isn't on record yet, once for each, oldest first; the first can be the one that was read last. Files kept in another folder are given the same way, whatever they are called. A file that isn't part of the log goes to another folder, not one in the log's own folder: rotated files are looked for there too. What was named with `--rotated` stays on the record: a wrong file can't be taken off it again.

Two agents can keep their logs in one folder, such as `agent.log` and `agent-1.log`, or `bot` and `bot-1`. Don't give one a name that rotation gives the other's older files, such as `agent.1.log` beside `agent.log`: rotation can write over it. Give each log its own record before the first rotation. A file with a record of its own is never taken into another log's. If it could be an older file of that log all the same, the program stops and says so.

Not supported: a copy that is written over an older file, a rotation that somebody takes back, a backup put in the place of the log or of its older files. Put a backup of the private folder back only when the folder is lost, while nothing writes to the log, and then check the log: after an older backup entries can stand on the record twice. The program goes on when the files, their times and the receipts show just one way to read them. When it sees that they don't, it says so and records nothing, and [`successor`](#when-a-log-cant-go-on) goes on in a new log. After several such changes together, a line can be missing from the record, or stand in it twice, without a word.

Let every entry differ, by a time, or by a number that never starts again: a count that begins with 1 in each file doesn't help. Where every file of the log begins with the same line, the log says one line again and again, or its lines have neither a time nor such a number, the content doesn't show which file was read last. As long as that file is still there under any name, the program knows it by its ID, by its time, or by the file before it, and nothing is lost. One exception: when every line is the same and two files got their last line within a few thousandths of a second, it can take one for the other without a word. When it is gone, or was packed after it got more lines, and the content can't tell, the program mostly stops, or goes on and says which file it took for which, and what is missing from the record, or on it twice, if that is wrong. Not always: when the older file is gone before any run saw the rotation, and the new file begins with everything that the older one held, it can go on without a word, and those first lines of the new file are missing from the record. When it stops it asks nothing, because a natural answer could leave lines out, and only [a new log](#when-a-log-cant-go-on) goes on. An older file that was packed or copied without its time, and says nothing but what is on record already, can't be told from a newer one: the program names it and asks you to move it away if it is an older one. A log that is written out whole each time and was never rotated goes on whatever its lines say. `record`, which gives each entry a time and a random value, avoids all this, and so does a `--follow` that keeps running, or a run between any two rotations with files that are packed one rotation later.

A check of the whole log needs all its files, oldest first. If a rotation made no new file and the program hasn't written since, `chirindo witness agent.log`, `record` and `successor` make an empty
one, for the same user and with the same mode as the last.

**Don't rotate by copying and emptying** (`copytruncate`). Lines written between the copy and the emptying are lost, and no program can tell. When nothing watched the
log at that moment, entries can also be missing from the record, and a check of the honest log then reads CHANGED. The program asks, or says that it took a file for a copy, where it can
see that two readings are possible. Rename loses none.

**Keep it running.** [`examples/keep-running`](examples/keep-running/) has a systemd unit and a container recipe. A
second `--follow` on the same log waits and takes over when the first one ends.

**Containers.** Keep the log, `agent.log.witness` and the `.witness/` folder on a disk that lasts. If only the
folder can be lost, because the log is written out whole each time (a database export), set
`CHIRINDO_LOG_SECRET` (`openssl rand -hex 32`): the same secret and log name give the same log ID on
any machine. The log's name is its file name; two logs under one secret need two names, so give one of them `--log-name`. Before its first
receipt from a new place the program asks the witness for that ID, and sends nothing when the file doesn't go on from what the witness saw.
One log, one place. Several jobs may export the same table when its rows are numbered in
the order they commit, as in the Postgres example, since they then write the same log.

To move a log, move its folder with `mv`, or copy it with `cp -a`. Where lines
repeat, only the files' exact times tell them apart, and `cp -r` or a `tar` archive doesn't keep those.

<a id="two-keepers"></a>**Two keepers.** A witness is one company with one key, ours included. When a log matters, let two
keepers that have nothing to do with each other vouch for it: then neither can be leaned on, fail or
disappear alone. If you use [TrustNotch](https://trustnotch.com), append what it answers to a file and
witness that file, or witness the log you have. Keep the payload you sent beside each answer, for
example `{"payload": {...}, "trustnotch": <their answer>}`:

```
chirindo witness trustnotch.log --follow
chirindo witness keepers trustnotch.log --trustnotch-account <your account id>
```

`keepers` checks both sides. `TWO KEEPERS` (exit 0) means that both vouch for everything in every entry given,
and that no older file is missing. `PAYLOAD ONLY` (exit 5) means that TrustNotch saw only part of an entry, and it
names the members that TrustNotch never saw: a receipt for `{"step":"refund approved"}` says nothing about an
`amount` beside it. `record` adds a time and a nonce, so for a log written that way send TrustNotch the whole line.
It prints TrustNotch's dates and doesn't count a receipt dated in the future, before the time that the entry gives,
or more than an hour before the log held that entry. It also says whether TrustNotch vouches for an entry that
isn't in the log. TrustNotch's receipt is for one entry by itself; the witness's is for the whole log, so it also
shows an entry taken out of the log after its receipt. The entry is matched by the hash TrustNotch was given:
SHA-256 of the whole line, or of its whole `payload` or `action`; one receipt counts for one entry. This is our own
reading of their published format 1, tested with a key of our own because no whole real proof is
published; TrustNotch has no part in it.

The format is [`docs/spec/witness-log-1.md`](docs/spec/witness-log-1.md), with test vectors, and
[`examples/witness-verify-python`](https://github.com/LembaGang/chirindo/tree/main/examples/witness-verify-python) checks receipts without this package. Another witness, for example
[your own](#run-your-own-witness): `--witness <url> --witness-key <key>`, or `CHIRINDO_WITNESS_URL` and `CHIRINDO_WITNESS_KEY`.

## The gate

**A fail-closed cryptographic gate for the MCP tool-call boundary — the
watchtower for your AI agents. By Headless Oracle.**

A stdio MCP proxy that intercepts `tools/call` requests from a real MCP
client (Claude Desktop, Cursor), evaluates a policy, and either forwards
the call to the real downstream server (ALLOW) or returns a tool-failure
response WITHOUT forwarding (DENY) — emitting a signed receipt in
either case.

Chirindo emits **calibrated evidence**: a verifying party can prove that
the gate fired for a given call and that the chain is recomputable from
the signed records. The receipts do **not** prove an action was "safe" —
only that the gate's decision is captured, signed, and tamper-evident
(not tamper-proof: an edit, a reorder, or a deletion other than cutting off
the tail breaks the hash chain and is caught by `recorder verify`; cutting
off the tail, and a rewrite by the key holder, are caught only against
witnessed checkpoints, see [Witness](#witness)).
The receipt format and signing reuse the existing
[`recorder`](src/vendor/recorder) engine — no reimplementation of JCS, hashing,
or Ed25519.

Chirindo is an **operator-run** gate that signs its receipts
**operator-side**. Anyone holding a receipt can recompute it against the
gate's **published** key, so a receipt is a recomputable, tamper-evident
record of what this operator's gate decided — not a neutral third party's
attestation, and not proof that the underlying action was "safe."

## Posture: fail-closed (the opposite of the recorder)

The recorder is observe-only: it never blocks the agent, even when its
own signer crashes. The gate is the inverse: when it cannot evaluate
policy, **it denies**. When it cannot write a receipt for an action that
already ran, it withholds the result from the client (the action's
side effect already happened; we cannot un-do it, but we can prevent the
agent from acting on an un-receipted result).

| Failure mode | Recorder | Gate |
|---|---|---|
| Signer throws | log + permit | DENY |
| Policy missing / invalid | n/a | DENY |
| Receipt write fails | log + permit | DENY result back to client |
| Witness unreachable or receipt invalid | n/a | log + permit (availability; the session is then protected by the chain alone) |

## Architecture

```
MCP client (Claude Desktop)
        │
        ▼ stdio (JSON-RPC 2.0, newline-delimited)
   chirindo proxy   ◀── policy.json (deny rules)
        │
        ▼ stdio
  downstream MCP server (the real one)
```

The client launches `chirindo proxy` as its MCP server. The proxy spawns
the real downstream MCP server as a child process. Every JSON-RPC frame
in either direction passes through the proxy. `tools/call` requests are
evaluated against the loaded policy:

- **ALLOW** → forward to downstream; on the response, write an ALLOW
  receipt and pass the response back to the client.
- **DENY** → synthesize a tool-execution-error response
  (`{result: {content:[...], isError: true}}`) per
  [MCP spec § Error Handling](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#error-handling),
  send it to the client, write a DENY receipt. The downstream NEVER
  sees the call.
- **FAIL-CLOSED** → if the policy can't be loaded or the evaluator
  throws, DENY the call.

All other frames (`initialize`, `tools/list`, responses,
notifications) pass through unmodified, with these exceptions. A
`tools/call` is recognised by its method alone, whatever its `id` or
`jsonrpc` members say, and these client lines are refused, never
forwarded:

- a `tools/call` with no `id`: a DENY receipt and no reply (a message
  without an id is a notification);
- a `tools/call` whose `id` is `null`, or is not a string or an integer:
  a DENY receipt and a JSON-RPC error `-32600` with `id: null`;
- a JSON-RPC batch (a JSON array): a DENY receipt for each `tools/call`
  in it and one `-32600` error (MCP removed batching in its 2025-06-18
  revision);
- a line that is not JSON (`-32700`), or that has a carriage return
  inside it (`-32600`);
- a message that names a member twice in one object, or whose top-level
  members include `jsonrpc`, `id`, `method` or `params` in another case
  (`"Method"`, or `"paramſ"` with U+017F), or that has two members
  differing only in case at the top level or in `params`; and a
  `tools/call` whose `params` holds `name`, `arguments` or `_meta` in
  another case: `-32600` with the request's id. A decoder that matches
  member names without regard to case, as Go's `encoding/json` does for a
  struct, could read these differently from the gate;
- a message with a member named `__proto__` at the top level or in
  `params`: `-32600` with the request's id, and a DENY receipt when the
  method of the message or of that member can be read as a `tools/call`.
  `JSON.parse` keeps `__proto__` as an inert data member, so the gate
  reads no method or name from it; but a downstream that copies the
  message into a fresh object (`Object.assign({}, msg)`, a `for...in`
  loop) sets that object's prototype from the member, so a method and
  `params` carried inside it read as the message's own;
- a message whose `method` is not a string (an array such as
  `["tools/call"]`, an object, a number, `true`, `false` or `null`), or is
  `tools/call` only after trimming white space or folding case
  (`"TOOLS/CALL"`, `"tools/call "`), or holds a control or format
  character: `-32600` with the request's id, and a DENY receipt when it
  can be read as a `tools/call`. A downstream that trims or folds the
  method, or that turns a method that is not a string into text
  (`String(method)`, or a lookup in a table of handlers keyed by method),
  could otherwise run a call the gate never checked;
- a `tools/call` with an integer outside JavaScript's safe range (beyond
  2^53 - 1), or a number too large for a double (such as `1e400`),
  anywhere in it: `-32600` with the request's id. The gate forwards an
  allowed call re-encoded from its parsed value, which would change such
  a number (`1e400` would become `null`);
- a `tools/call` nested more than 128 levels deep, too deep to
  canonicalize for a receipt: `-32600` with the request's id, and a DENY
  receipt whose `args_hash` is over the empty object. The gate computes a
  call's `args_hash` and `request_commitment` before forwarding it, so a
  call it could not record never reaches the downstream; a call at or
  within the limit runs as before;
- a `tools/call` with the `id` of a `tools/call` still waiting for its
  result: `-32600` with the request's id;
- a `tools/call` whose `params` is not an object, or whose `params.name`
  is not a non-empty string: `-32602` with the request's id; its DENY
  receipt names the tool `""`;
- a `tools/call` whose `params.name` begins or ends with white space, or
  holds a control or format character (Unicode categories Cc and Cf, such
  as NUL or a zero-width space) anywhere: `-32602` with the request's id.
  A downstream that trims names, or drops such characters, could read the
  name of a tool that a deny rule names;
- unless the proxy runs with `--allow-nonstandard-tool-names`, a
  `tools/call` whose `params.name` is outside MCP's rule for tool names:
  `-32602` with the request's id. MCP's
  [tools page](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
  (revision 2026-07-28, "Tool Names") says tool names SHOULD be 1 to 128
  characters long, and "The following SHOULD be the only allowed
  characters": ASCII letters, digits, underscore (`_`), hyphen (`-`) and
  dot (`.`). A downstream may normalize a name outside that rule into
  the name of a tool a deny rule names (NFKC turns the fullwidth
  `ｍｏｃｋ＿ｓｗａｐ` into `mock_swap`; invisible and combining characters
  can be dropped). With the flag such names are forwarded, deny rules
  compare them without regard to case only, and the proxy prints a
  warning to stderr at start.

"The request's id" is the message's `id` when the message is a request
(it has a `method` member, in any case), has one member named exactly
`id`, and that id is a string or an integer within JavaScript's safe
range; otherwise the error has `id: null`. A client's response to a
request from the server is answered with `id: null`, since its id is the
server's.

Each refusal writes one line to stderr. Every refused line that is a
`tools/call`, or that a downstream could read as one (matching member
names without regard to case, trimming, folding the case of or dropping
control and format characters from the method, reading a method that is
not a string as text, or reading a `__proto__` member as the message's
own members), gets one DENY receipt (a batch, one per such element);
lines that are not JSON or have a carriage return inside get none, nor
does a `tools/call` whose arguments hold a number too large for a
double, which no receipt can hash (its stderr line says so). A
`tools/call` refused for nesting too deep gets a DENY receipt over the
empty object. A refusal's DENY receipt reads like a policy denial
(`decision: "deny"`, `decision_source: "config"`): the reason is in the
stderr line only. Member names inside `params.arguments` and
`params._meta` are not checked for case or for a `__proto__` member; the
receipt's `args_hash` covers the arguments as the gate parsed them,
which is what it forwards.

## The signed receipt

Each intercepted `tools/call` produces a single line appended to a
per-session JSONL chain file. The receipt is an `evidence.action/1`
record from the recorder schema, with the `gate` block populated. The
example below is real signer output from a throwaway key, verbatim — it
verifies with `chirindo verify`:

```json
{
  "v": "evidence.action/1",
  "seq": 0,
  "session_id": "11111111-2222-4333-8444-555555555555",
  "ts": "2026-07-08T09:00:00.000Z",
  "agent": {
    "vendor": "chirindo",
    "version": "0.0.1"
  },
  "event": {
    "type": "mcp_call",
    "outcome": "executed",
    "server": "everything",
    "tool_name": "echo",
    "args_hash": "sha256:cbbbdcd27692344de5dbab3abcaba413fb0f45307267de7081401576df1cb176",
    "decision": "allow",
    "decision_source": "config",
    "result_hash": "sha256:493466351f6341d054cec14e973f001dc7d66e5bb4a4177d42014725b2f7cb6b"
  },
  "request_commitment": "sha256:55e4964e7b22557513889732c7998697d40eaeb3cf4996686a638ce9d64c8ccf",
  "gate": {
    "request_commitment": "sha256:55e4964e7b22557513889732c7998697d40eaeb3cf4996686a638ce9d64c8ccf",
    "gate_receipt": "sha256:6cbf1406bf3a0c6a2d6a123697ea72c990f2f8e0f50fdbfc5c568109d1e654dc",
    "gate_family": "permit",
    "result": "act"
  },
  "jwks_uri": "https://gate.example.com/.well-known/jwks.json",
  "key_thumbprint": "DEHVOBA-vd8KledaxgxgPHkpGS4TES9CTQcMTVHcwYo",
  "iss": "https://gate.example.com",
  "prev_hash": "sha256:5a8534e71ecae904f1a9b2945b77bcc9bc3035b08c3968d0fe1ce199189cc345",
  "kid": "DEHVOBA-vd8KledaxgxgPHkpGS4TES9CTQcMTVHcwYo",
  "sig": "E_BIbjouxmMZClFqU2sVw8xkhZDhI8o4ZKjYmTJzHby0nBxJTvSs1-Gu7EZyrQS0E1etqpe9wekeHxzOVjgvCw"
}
```

Field notes:

- **`v`** is `evidence.action/1`. A v1 receipt binds the signer *inside*
  the signed bytes with two fields: **`key_thumbprint`** — the RFC 7638
  JWK thumbprint of the gate's signing key, which the verifier recomputes
  from the resolved key and checks *before* the signature, so a key
  substituted at the `jwks_uri` can't pass by verifying under itself — and
  **`iss`**, the issuer identity, defaulting to the origin of `jwks_uri`
  (the operator's own domain, never Headless Oracle). For a v1 receipt
  `kid == key_thumbprint`: one key identity, reconcilable from the receipt
  alone.
- **`agent`** names the gate software that wrote the receipt: `vendor` is
  `chirindo` and, from 0.5.3, `version` is the version of the package that
  wrote it. Receipts written by 0.5.2 and earlier, like the example above,
  carry `"version": "0.0.1"` whatever the package version was.
- **`event`**: this is an ALLOW receipt (`outcome: "executed"`,
  `decision: "allow"`, `gate.result: "act"`). A DENY receipt instead reads
  `denied` / `deny` / `halt` and omits `result_hash` — there was no
  downstream response to hash. `args_hash` and `result_hash` are RFC 8785
  JCS + SHA-256 over the argument and result values (recomputable by any
  verifier, not `JSON.stringify`).
- **`gate.request_commitment`** MUST equal the top-level
  `request_commitment` (the continuity invariant); **`gate.gate_receipt`**
  is the hash of the receipt computed while `gate_receipt` still held the
  placeholder `"self"`; it is not the receipt's entry hash. The entry hash
  is computed from the signed record without `sig`,
  `"sha256:" + hex(SHA-256(JCS(record without "sig")))` (the value the next
  record's `prev_hash` carries), and that computed value is what ordering
  evidence should carry. An outside time for the receipt comes from a
  witnessed checkpoint whose `count` covers that entry (see
  [Showing a gate ran before an action](#showing-a-gate-ran-before-an-action)).
- **`jwks_uri`** (optional) names where this receipt's signing key is
  published; it is inside the signed bytes, so the operator commits to it.
- **`gate.policy_digest`** (added after 0.7.0; not in the example above) is
  `"sha256:" + hex(SHA-256(JCS(policy)))` over the `--policy` file as parsed,
  for every decision that policy made: the receipt names the policy text
  that decided. JCS makes it independent of the file's white space and
  member order; any other change to the policy changes it. `chirindo verify
  --policy <file>` recomputes it and fails on a mismatch; without `--policy`
  it is reported present and unchecked. A receipt with no `policy_digest`
  (written by 0.7.0 or earlier, or a fail-closed deny or refusal that no
  policy decided) verifies as before and is reported `POLICY DIGEST ABSENT`.
  The digest shows which policy decided, not what it says: keep the policy
  file.

The chain verifies via the recorder's verify engine — same hash chain,
same signature scheme, same canonical bytes — which is exactly what
`chirindo verify` runs. Cross-tool interop is the point: the gate's
output is evidence the recorder's verifier already understands.

## Commands

```
chirindo init   [--dir <path>]
chirindo proxy  --policy <file> --server-label <name>
                [--dir <path>] [--chain <file>] [--session-id <id>]
                [--checkpoint-every <N>] [--witness <base-url>]
                [--witness-key <hex|jwk-file>] [--witness-name <name>]
                [--witness-account-key-file <path>]
                [--allow-nonstandard-tool-names]
                -- <downstream-command> [<args>...]
chirindo checkpoint <chain-file> [--dir <path>] [--witness <base-url>]
                [--witness-key <hex|jwk-file>] [--witness-name <name>]
                [--witness-account-key-file <path>]
chirindo verify <chain-file> [--key <identity.json> | --jwks <url>]
                [--expect-thumbprint <tp>]... [--trust-file <file>]
                [--max-skew-ms <ms>]
                [--witness <base-url> | --witness-file <sidecar>]
                [--witness-key <hex|jwk-file>] [--witness-key-id <id>]
                [--witness-name <name>]
```

Defaults: `--dir = ./.gate/`, identity at `<dir>/identity.json`, chain
at `<dir>/sessions/<session-id>.jsonl`.

**verify key resolution (precedence, highest first):** `--key <file>` >
`--jwks <url>` > the receipt's own `jwks_uri` > `$RECORDER_JWKS_URL` >
the published default. Fallback happens **only when the higher source is
absent** — a receipt whose `jwks_uri` is present but unreachable is
`UNVERIFIABLE`, never silently re-resolved to a default key. There is no
implicit local-identity default; pass `--key` for the offline path.

**Hardened fetch.** Every `jwks_uri` fetch is `https://` + port 443 only,
rejects IP-literal hosts and any hostname that resolves to a
private/loopback/link-local address (checked after DNS, so a rebind can't
slip through), follows at most one same-origin redirect, caps the body at
64 KiB, times out at 5 s, and requires a JSON content-type. A receipt that
names an `http://` `jwks_uri` is malformed → `INVALID`.

### Policy file format

```json
{
  "deny": [
    { "tool": "delete", "reason": "destructive: blocked by policy" },
    { "tool": "shell_exec", "server": "everything" }
  ]
}
```

A rule matches if `tool` is the call's `name` without regard to case,
AND `server` (if present) is the proxy's `--server-label` exactly.
Without regard to case means under Unicode case folding and under the
full case mappings of upper and lower case: a rule for `delete_file`
also matches `DELETE_FILE`, `Delete_File` and `delete_ﬁle` (with the
ligature U+FB01), which a downstream that looks tools up without
regard to case could run as `delete_file`. Up to 0.5.2 the match was
exact. By default a name outside MCP's rule for tool names is refused
before any rule is applied (see the refusals above). Anything not matched by
a deny rule is allowed. The shipped `policy.json` is `{"deny": []}` —
records everything, blocks nothing, **observe-only by default**.
Enforcement is opt-in (see step 6 below). **Fail-closed**: an
unreadable or malformed policy file still denies all calls.

## Witness

A hash chain signed by the operator lets anyone detect edits, reordering,
and deletions other than cutting off the tail, made by someone who does not
hold the signing key. It cannot detect the tail being cut off (a verifier
given only the file has no expected length), nor the key holder rewriting
history and re-signing it. A **witness** narrows both: the gate sends signed
checkpoints `{count, last_entry_hash, ...}` to an independent party, which
records each one and signs a receipt saying when it saw it. The wire
contract is [WITNESS_SPEC v0.5](docs/WITNESS_SPEC_v0.5.md), a public edition
of the spec the witness serves at https://api.headlessoracle.com/v1/witness/spec
(the served spec is authoritative; v0.5 adds optional accounts to
[v0.4](docs/WITNESS_SPEC_v0.4.md) and changes nothing a verifier checks).
Both `https://api.headlessoracle.com` and `https://headlessoracle.com` serve
the witness paths (checked 9 Oct 2026, below); the spec names
`https://api.headlessoracle.com` as the base URL.

**What has been exercised, and what has not.** This client is tested against
a local stub of the spec (`test/witness-stub.ts`), and was run by hand on
7 Oct 2026 against the witness's own source served locally (`wrangler dev`):
anonymous and account-key checkpoints, `verify --witness` with a pinned key,
402 `payment_required`, 403 `witness_plan_required`, the anonymous-cap 503 and
the account 429 `quota_exceeded`.

On 9 Oct 2026 the 0.5.0 client code (packed from this repository and
installed in a clean directory) was run against production, anonymously,
with no account key:

- Two one-receipt chains were made with `chirindo proxy` around the mock MCP
  server in `examples/observe-only-agent/`. `chirindo checkpoint` sent one
  to `https://api.headlessoracle.com` and the other to
  `https://headlessoracle.com`; each POST was accepted and returned a signed
  receipt (`witness.checkpoint/1`, `public_key_id` `key_2026_v1`), written
  to the sidecar.
- The witness key was taken from `GET /v5/keys` (both hosts returned the
  same key) and pinned. `chirindo verify --key ... --witness <host>
  --witness-key <pinned>` read `VALID` and `WITNESSED through count 1` for
  both chains against both hosts, each host returning the receipt the other
  host stored, so the two hosts read one store.
- One byte of a chain changed (one hex digit of `event.args_hash`): verify
  read `TAMPERED — entry 0: request_commitment mismatch`, exit 1. That edit
  is caught by the chain itself; the run did not exercise a witness-only
  detection (a cut-off tail or a re-signed rewrite) against production.
  With a wrong pinned witness key, verify read `TAMPERED — witness receipt
  at count 1 invalid`, exit 1.
- `GET /v1/witness/checkpoints?kid=...&session_id=...` returned the stored
  receipt on both hosts.

Not exercised against production: account keys, the 402 paid path, the
403 and 401 key refusals, the anonymous daily cap (503) and the account
quota (429), rate limits, fork receipts, multi-page `next_after` reads,
checkpoints from a long-running proxy (`--checkpoint-every`, the shutdown
checkpoint), and a key rotation.

```
# checkpoint the head of a chain, optionally witnessed
chirindo checkpoint <chain> --witness https://api.headlessoracle.com

# or let the proxy do it: every N receipts, and once more on clean shutdown
chirindo proxy ... --checkpoint-every 50 --witness https://api.headlessoracle.com -- <cmd>

# verify the chain against the witness (pin the witness key: hex or JWK file)
chirindo verify <chain> --key <identity.json> \
  --witness https://api.headlessoracle.com --witness-key <hex>
```

- Checkpoints are written to the sidecar `<chain>.witness.ndjson`, one line
  `{checkpoint, witness_receipt, witness_error}` each, **never** into the
  chain file (a checkpoint inside the live chain would make every later
  receipt write fail). `chirindo checkpoint` refuses (exit 1, nothing
  written) unless the chain verifies VALID under the identity's key, that key
  signed the chain, and its kid is an RFC 7638 thumbprint (not a legacy
  `ed25519/...` kid).
- A witness failure on the proxy is one sidecar line with `witness_error`
  and one stderr line; the tool call is never delayed, altered or denied
  (see the fail-closed table). On clean shutdown the proxy checkpoints the
  head and waits at most 5 s for the witness before exiting. **A killed
  process writes no final checkpoint**: everything after its last witnessed
  checkpoint is protected by the chain alone.
- **What is sent to the witness:** the checkpoint's `kid`, `session_id`,
  `count`, `last_entry_hash`, `ts`, `sig`, the constant `v` and `type`
  fields, and the gate's public key; plus, as with any HTTPS request, the
  sender's IP address. Never arguments, results or records.
- A `--session-id` longer than 128 characters cannot be witnessed.
- `verify --witness <url>` queries the witness (following `next_after`
  pages); `verify --witness-file <sidecar> --witness-key <key>` reads the
  receipts from the sidecar, offline. **`--witness-file` trusts the sidecar
  the operator supplied; only querying the witness is independent of the
  operator.** Output on success is the usual VALID lines, then
  `WITNESSED through count N, received_at T, witness key <hex>` and
  `M records after the last witnessed checkpoint are not witness-protected`.
  A cut-off tail, a rewrite, or a fork reads `TAMPERED` naming the lowest
  failing count; no receipts reads `NO WITNESS: ...` (exit 1); a witness key
  fetched from `/v5/keys` instead of pinned is named and exits 1.
  `--witness-name` sets the expected receipt `witness` member (default
  `headlessoracle.com`).

Receipt signature verification needs no Headless Oracle service when you
verify with `--key`, with `--jwks <your URL>`, or through the receipt's own
`jwks_uri`. Without `--key` or a `--jwks` URL, a receipt with no `jwks_uri`,
and with `$RECORDER_JWKS_URL` unset, is checked against keys fetched from
https://headlessoracle.com/.well-known/jwks.json; pinning a thumbprint
(`--expect-thumbprint`) removes the need to trust that fetch. Evidence from
Headless Oracle's witness relies on Headless Oracle, and only for truncation
and rewrite detection.

A runnable demonstration against a local stub witness (not Headless
Oracle's) is in [`examples/e015-4-kit/`](examples/e015-4-kit/).

### Witness accounts (v0.5, optional)

Without an account, each log has a free daily allowance of its own (from the witness
release that serves spec 0.7; before it, one pool shared by everyone). An Evidence
plan key gives the operator a larger quota for all its logs together:

```
# from a file (preferred; whitespace around the key is trimmed)
chirindo proxy ... --witness https://api.headlessoracle.com \
  --witness-account-key-file ~/.config/chirindo/witness.key -- <cmd>

# or from the environment
CHIRINDO_WITNESS_ACCOUNT_KEY=ho_live_... chirindo checkpoint <chain> \
  --witness https://api.headlessoracle.com
```

- **Precedence:** `--witness-account-key-file` wins; `CHIRINDO_WITNESS_ACCOUNT_KEY`
  is read only when the flag is absent, and only when `--witness` is given.
  The key is never accepted as a command-line value (`--witness-account-key`
  is refused), so it does not land in shell history or process listings.
  `--witness-key` is unrelated: it is the witness's *public* key.
- The key must be `ho_live_` followed by 64 lowercase hex characters; anything
  else exits 2 before any request is made, with a message that never echoes it.
- It is sent as `Authorization: Bearer <key>` on the checkpoint POST only.
  Reading receipts (`GET /v1/witness/checkpoints`, `GET /v5/keys`) is public
  and never carries it. Redirects are refused, so it is never re-sent to
  another host. It is never written to the sidecar or printed.
- A refused key (401 `invalid_key`, 402 `payment_required`, 403
  `witness_plan_required`) or a used-up quota (429 `quota_exceeded`) is a
  witness failure like any other: one sidecar line with `witness_error`, and
  on the proxy the tool call is permitted unchanged. A 401 is never answered
  from the anonymous pool instead. When the reply carries the spec's `upgrade`
  object (429 `quota_exceeded`, or the anonymous-cap 503), chirindo prints at
  most one stderr line naming its pricing URL; it does not retry.

Limits, as the spec states them (all best effort):

| | anonymous (no key) | Evidence plan key |
|---|---|---|
| new checkpoints per UTC day | 600 for each log key and 1,200 for each client address, then 429 `quota_exceeded`; and 5,000 over all anonymous callers together, then 503 `witness_unavailable` (before spec 0.7: 2,000 shared by all) | `evidence_starter` 1,000, `evidence` 3,000, then 429 `quota_exceeded` with `Retry-After` to 00:00 UTC |
| requests per minute | about 60 per client address, POST and GET counted separately | about 600 per client address and about 600 per account |

Only a POST that stores a new checkpoint counts; repeating an already-stored
checkpoint is free. Account checkpoints do not count against the anonymous
cap, and that cap being reached does not block an account, so an account key
closes the "anyone can use up the daily cap" gap below for that operator (not
the rate limit per address). Receipts are identical either way; nothing in
a receipt says which allowance it used. Prices are not in this README: the
witness returns them in its `upgrade` object and at
https://headlessoracle.com/v5/pricing.

### Honest limits

A witness receipt is Headless Oracle's signed statement that at
`received_at` it was shown a checkpoint signed by the key with that
thumbprint. It is only as reliable as Headless Oracle and its signing key,
except that once its batch is confirmed in Bitcoin it is also shown to have
existed before that block. It does not prove who controls the key, that the
records are true, that every action was recorded, or that they were written
at the times they carry.

**What it adds to the chain alone:** a cut-off tail, or a rewrite by the key
holder (edit, delete or reorder, then re-sign and re-link), of any history
up to the last witnessed checkpoint, made after that checkpoint was
witnessed, is detected when the chain is compared with the witness's
receipts. Edits, reordering, and deletions other than cutting off the tail,
made by anyone without the signing key, are already detected by the chain
and its signatures, with no witness. Cutting off the tail is not detected by
the chain alone, whoever does it.

**What it does not detect:**

- an action, or a whole run, that was never written to the log: compare the
  number of records with a second source, such as the payment provider's list
  or the scheduler's;
- records after the last witnessed checkpoint, which can be cut off or
  rewritten undetectably;
- a history rewritten before it was first witnessed (compare `received_at`
  with the records' `ts`: that gap is the exposure window);
- a session the operator never presents, because the verifier looks up only
  the `session_id` of the chain it was given, and a rewrite under a new
  `session_id` or a new key starts with no receipts;
- unwitnessed periods: a failed checkpoint never blocks a tool call, a
  killed process writes no final checkpoint, and because the witness accepts
  checkpoints from anyone without an account, anyone can use up the rate
  limit, or, with checkpoints under enough different keys, the safety limit
  over all anonymous callers, and leave other operators' checkpoints
  unwitnessed until it resets. The free allowance of a log key can be used up
  only by checkpoints that key signed;
- a wrong witness, in these ways. Nothing here lets a verifier detect
  Headless Oracle omitting receipts from a query or never batching one. A
  false `received_at` is not detected if it is off by no more than the time
  between the receipt and its batch, normally minutes; a larger backdating
  shows only as a batch made long after the `received_at` it holds, which is
  also what an outage looks like, and every receipt issued before batch 1.
  Losing stored rows shows only to someone who kept the receipt, a later one
  of the same witness log, its proof or its batch's leaves. A receipt that is
  not yet in a confirmed batch rests on Headless Oracle's word, and whoever
  steals its signing key can sign new receipts, but cannot fit one into a
  batch already confirmed. The batches are chained and public, but there is no
  independent copy of them, so save the ones you rely on.

**Two honest cases verify TAMPERED:**

- A chain file exported before its session ended verifies TAMPERED once
  later checkpoints are witnessed, because it looks truncated; verify the
  complete session file.
- Two chains written under the same key and `session_id` (for example a
  reused `--session-id` with a new chain file) are a fork to the witness and
  verify TAMPERED.

Verifying against a sidecar file trusts the operator who supplied it. Only
querying the witness is independent of the operator.

Receipts are individually signed but the list is not: a mirror, proxy or
modified client can drop receipts, hiding a cut-off tail or rewrite after
the last receipt it returns. Pinning the witness key does not detect a
dropped receipt; query https://api.headlessoracle.com directly.

The witness's own key changes by a signed handover, and `/v1/witness/keys`
keeps every earlier one. For the Headless Oracle key, which signs the receipts
of other sessions, `/v5/keys` lists only the newest after a rotation; receipts
signed under an earlier one verify only against a copy pinned before.

The witness is operated by Headless Oracle, which also publishes the gate
software. It is independent of the operator, not of Headless Oracle. Anyone
who knows a (`kid`, `session_id`) pair can read that session's checkpoint
counts and times. No arguments, results or records are ever sent to the
witness.

### Showing a gate ran before an action

A receipt's `gate_receipt` (in its `gate` object) is the hash of the receipt
computed while `gate_receipt` still held the placeholder `"self"`; it is not
the receipt's entry hash. The entry hash is computed from the signed record
without `sig`, `"sha256:" + hex(SHA-256(JCS(record without "sig")))`, and that
computed value is what ordering evidence should carry. Outside evidence about
a receipt says these things and no more:

1. **A witness receipt.** A witnessed checkpoint whose `count` covers the
   gate receipt's entry is the witness's signed statement that it received
   that checkpoint at `received_at`, on the witness's clock. It says nothing
   about whether the gate's contents are true or whether the action was
   authorized.
2. **The transaction itself.** Where the action is an on-chain transaction,
   the strongest ordering evidence is to carry the gate receipt's entry
   hash, computed as above, in the transaction itself, so the blockchain
   orders them without trusting any clock.
3. **Refusals.** A witness also records refusals (DENY receipts, once a
   checkpoint covers them), which leave nothing on-chain.

The served spec's `honest_limits` member
(https://api.headlessoracle.com/v1/witness/spec) states what a witness
receipt does and does not attest.

A worked example of all three, run against production with an offline
checker, is in [`examples/ordering-evidence/`](examples/ordering-evidence/).

### Checking a paid checkpoint

A checkpoint paid by x402 (witness-spec/0.6.1) comes with a payment
attestation, `witness-payment-attestation/0.1`: Headless Oracle's signed
statement that a named transaction paid for the checkpoint whose receipt
hashes to `receipt_sha256`. It is served beside the receipt and at
`GET https://api.headlessoracle.com/v1/witness/checkpoints/<checkpoint_id>/payment`.
`chirindo payment verify` checks that statement against the chain, so you do
not have to take Headless Oracle's word for it. It ships from 0.7.0:
`npm install @headlessoracle/chirindo@0.7.0`.

```bash
chirindo payment verify attestation.json --receipt receipt.json \
  --pay-to 0x26D4Ffe98017D2f160E2dAaE9d119e3d8b860AD3 \
  --rpc https://mainnet.base.org --rpc https://base.drpc.org
```

It checks, in order, and prints each check by name: the type; the Ed25519
signature against the witness key set (`--keys <file|https-url>`, default
https://api.headlessoracle.com/v5/keys); with `--receipt`, that the receipt
hashes to `receipt_sha256` and its identity gives `checkpoint_id`; then, from
every `--rpc` node by plain JSON-RPC, that the node is on Base mainnet, the
transaction exists and succeeded, and it carries a Transfer of the attested
asset to `--pay-to` of at least the attested amount. For a settlement the
attestation calls `failed`, only a successful matching transfer on chain is a
contradiction. Nothing reaches the chain unless the signature verifies.

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | `VERIFIED` | the signed statement holds and every node agrees |
| 1 | `CONTRADICTED` | the signature, the receipt binding or the chain contradicts it |
| 2 | `UNESTABLISHED` | bad input, no key for `public_key_id`, a node unreachable or on another chain, the nodes disagree, or a network other than Base |

`--json` prints the whole verdict, every check with its result. The same
check is `verifyPaymentAttestation` from `@headlessoracle/chirindo/payment-verify`;
it never throws.

**What it proves, and its limits:**

- It proves a transfer happened on chain and that Headless Oracle's signed
  statement names it. It does not prove who paid: the sender is whoever
  signed the transfer.
- It proves nothing about the checkpoint's content, only that the statement
  is bound to that receipt when you pass `--receipt`.
- It cannot tell whether the same transaction is also named by another
  attestation. One transaction could be named by more than one; only
  Headless Oracle's own records prevent that reuse, and this check cannot see
  them.
- It trusts the RPC nodes you chose to report the chain truthfully. Give two,
  run by different operators; if they disagree the verdict is `UNESTABLISHED`.
- The attestation does not carry the payee. `--pay-to` is yours to supply:
  take it from the 402 challenge you paid, or from
  https://headlessoracle.com/.well-known/x402.json.

## Chirindo trial recorder

The trial recorder lets a merchant's checkout service record each agent cart
as a signed, hash-chained entry and have the witness countersign checkpoints
of that chain. It is the recording and witnessing half of the gate, with
nothing blocked: `record()` is synchronous, never throws and returns a plain
object; every call that makes no entry is recorded in `gaps.ndjson`, or, if
that file cannot be written, in one stderr line; the recorder never fails
your checkout.

### What it does not show

These are limits of the evidence an entry can support, copied verbatim from
the evidence verifier (`examples/evidence-bundle/lib/limits.mjs`):

- **L1.** A gate entry is the operator's own signed statement of what its gate saw and decided. The bundle does not show that a decision was wise, that the agent read the instruction correctly, or that any member's contents are true.
- **L3.** The witness receipt is Headless Oracle's signed statement that at received_at it was shown a checkpoint signed by the key with that thumbprint; it is only as reliable as Headless Oracle and its signing key. The witness is operated by Headless Oracle, which also publishes the gate software: it is independent of an operator other than Headless Oracle, not of Headless Oracle.
- **L5.** This version checks instructions only in the minimal profile of Annex A. Verifiable Intent and AP2 members are carried with their digests and marked PRESENT, not verified.
- **L7.** Times on the principal's, the issuer's, the operator's and Headless Oracle's clocks are those parties' statements, and the block timestamp is set by the block producer within the chain's rules. Only the orderings that need no clock rest on signatures and hashes alone.
- **L24.** v0.10. For a card payment, the payment proof is the card network's authorization record, which the issuer holds; this bundle neither carries nor verifies it. What this verdict shows is whether the decision and the order the gate recorded were witnessed before the charge's authorization time as stated, and whether that order matches the stated charge: the stated charge and its time are the statements of the person running the verifier, taken from the processor's records.
- **L25.** v0.10. The committed order is the agent's statement at decision time, as the gate recorded it: its merchant, items, prices, refundability, dates and places are what the agent's call named. The bundle does not show that the merchant fulfilled that order, that the charge was for it beyond the fields compared, or that an item's attributes are true.

### What it records, and where

Each `record()` that passes its checks writes one entry. Its tool name is
`record_agent_cart`, its decision `allow`, and its arguments are exactly
`{ "order": <order> }`, plus `"agent_context": <agent_context>` when given:
the place where spec v0.10 section 4.3, "The committed order", reads the
order. Entries are the format the proxy writes, so
`chirindo verify <chain> --key <dir>/identity.json` reads them unchanged.
The chain holds only hashes; the arguments are kept beside it, one file per
entry, because the evidence format needs them.

Under the data directory (`chirindo init --dir <dir>` creates its identity;
the recorder never creates keys):

| path | holds |
|---|---|
| `chains/<session_id>.jsonl` | this process's chain |
| `chains/<session_id>.jsonl.witness.ndjson` | its witness sidecar |
| `chains/<session_id>.lock` | the process id, while the recorder runs |
| `args/<session_id>/<floor(count/1000)>/<count>-<32 hex>.json` | retained arguments `{ args_hash, order_ref_sha256, call_seq, arguments }` |
| `gaps.ndjson` | one line per call that made no entry |
| `witness-timing.ndjson` | one line per witness POST and per `awaitWitness` |

The 32 hex characters are the start of `args_hash` after `sha256:`; no file
name holds a colon. Directories are created 0700 and files 0600 where the OS
honours modes. Each recorder process writes its own chain under
`<dir>/chains/`, so finding an order means looking across all of them.

`record({ order_ref, order, agent_context?, call_seq? })` returns
`{ ok: true, entry_hash, args_hash, count, session_id }`, or
`{ ok: false, reason, paths, session_id }`, where `paths` holds RFC 6901
pointers of the members that decided it. Member names that are plain
identifiers (`[A-Za-z0-9_-]`, at most 64) are written into `paths` as they
are, any other name as `~invalid-key`; values never are. The input is
checked, then copied once into a snapshot that every later check and the
write use. The checks run in this order, and the first failure decides:

| reason | when |
|---|---|
| `invalid-input` | not a plain object of JSON values within 256 KB (integers within the safe range) |
| `refused-field` | a member outside the allow-list below, at any depth |
| `invalid-order`, `invalid-input` | a screened free-text field is longer than 256 characters: an item's `name`, `location` or `category` (`invalid-order`), or `agent_name` (`invalid-input`); checked before it is screened |
| `refused-value` | a free-text field holds a card-number-like or e-mail-like token (below) |
| `invalid-input` | `order_ref` is not 1 to 256 printable ASCII characters, `call_seq` not a non-negative integer, or an `agent_context` value is outside its format |
| `invalid-order` | the order is not the committed order of spec section 4.3 |
| `write-failed` | the retained file or the entry could not be written (a retained file is removed when its entry could not be, and a part-written line is cut from the chain), or the chain is broken (below) |
| `internal` | anything else, including a call after `close()` |

If a part-written line cannot be cut from the chain, the chain is broken:
one gap line with reason `chain-broken` says so, and every later `record()`
in that process is refused with `write-failed`. That chain's file then ends
in the part-written line, so `chirindo verify` rejects it.

Allowed members: `order_ref`, `order`, `agent_context`, `call_seq`. In
`agent_context`: `channel` (`acp`, `ucp`, `ap2`, `mcp`,
`stripe-approval-hook` or `other`); `platform_signature` (`header_name`,
`value`, optional `key_id` and `alg`, each at most 4,096 characters);
`payment_token_limits` (`currency`, three upper-case letters;
`max_amount_minor`, a decimal string with no sign and no leading zero;
optional `expires_at`, an RFC 3339 UTC time naming a real instant, so
`2026-02-30T00:00:00Z` and `24:00:00` are refused); `agent_name` (at most 256
characters); `mandate` (`format` `ap2`, `vi` or `other`; `value` at most
65,536 characters). In the order, the members of spec section 4.3, with an
item `name` of at most 256 characters.

Screening reads only the free-text fields: an item's `name`, `location` and
`category`, and `agent_context.agent_name`. A card-number-like token is 13 to
19 contiguous digits, or digit groups of 3 to 6 digits joined by one kind of
separator throughout (single spaces or single hyphens), 13 to 19 digits in
all, whose first digit is 2 to 6 and which passes the Luhn check, standing
alone (not touching a letter or digit). In an item's `name`, `location` and
`category` an e-mail-like token (`local@domain.tld`) is refused too.
Identifiers, references, SKUs, amounts, dates and the other `agent_context`
fields are your own values and are never screened. Screening is a guard
against a mistake, not a data-protection control: do not put personal data
in an order.

### When to call it

Each time your code creates or changes the agent's cart, and once more just
before your code calls your payment processor. Inside a payment platform's
approval hook, pass the cart only, and keep any witness wait inside that
hook's own time limit.

Pass `call_seq`, a counter your code increments for every call, so that the
numbers that never arrived can be found: `call_seq` is kept with each entry
(in its retained file) and with each failure (in its gap line). Your counter
restarts when your process restarts, so the numbers repeat across restarts.

`awaitWitness(entry_hash, maxMs)` resolves, never rejects, with
`{ ok: true, received_at, covering_count }` once a verified witness receipt
covers the entry, or `{ ok: false, reason }` with `timeout` (at `maxMs`,
capped at 3,500), `no-witness`, `unknown-entry` (not one of this process's
last 10,000 entries), `stopped`, `closed` or `internal`. At most one witness POST is in
flight; a new head waits while one is, and the later checkpoint covers the
heads in between. So the record made just before the charge can wait up to
one witness round trip more than its own POST: allow for that in your wait
limit. On `quota_exceeded`, `payment_required`, `invalid_key` or
`witness_plan_required` the recorder stops sending until 00:00 UTC or a
restart, and says so once in the log.

`close(timeoutMs)` (default 5,000) sends a final checkpoint of the head
unless it is already witnessed or in flight, and waits at most that long; a
POST still unanswered is recorded as `witness_timeout`, and a head never
sent because sending was stopped as `witness_stopped`.

After a restart, the recorder looks at up to 10 earlier chains in the data
directory, signed by this identity, that no running recorder holds and that
have not changed for 10 minutes, and sends one checkpoint for each head that
no receipt covers; after each of its own POSTs, one such head goes before
its next own head. It reads only a chain's first line and last complete
line (a torn last line is ignored): it does not verify the lines between.
Such a checkpoint's receipt carries a late `received_at`, and shows that the
head existed by then; it does not show that the chain verifies. A stale lock
left by a crashed process can make that session look live if its process
id has been reused; such a chain is then skipped.

### What reaches the witness

Each checkpoint POST carries the checkpoint members `v`, `type`,
`session_id`, `count`, `last_entry_hash`, `ts`, `kid` and `sig`, and the
gate's public key; the account key, when one is configured, as
`Authorization: Bearer` on that POST only; and, as with any HTTPS request,
your server's IP address. Never an order, an argument or an entry. The
timing file holds counts, hashes, times and outcomes only, never a key, a
signature or an error body.

### Gaps

Every `record()` that makes no entry appends a line to `gaps.ndjson`:
`{ ts, session_id, order_ref_sha256, call_seq, reason, paths }`. Some
failures the recorder never sees: your own timeout, the recorder
unreachable, your process restarting. Count your own failed calls and report
each with `reportGap({ order_ref, call_seq?, reason })` (or `POST /gap`),
where `reason` is `caller-timeout`, `unreachable` or `other`. If a gap line
cannot be written, the call still returns, and one stderr line says so.

### Erasure

```
chirindo trial-erase --dir <dir> --args-hash <sha256:hex>
chirindo trial-erase --dir <dir> --order-ref <order_ref>
```

Removes every retained file for that `args_hash`, or for that order
reference (matched by its SHA-256), and prints one JSON line per file, then
`{"removed_count": N}`. It never touches a chain, a sidecar, `gaps.ndjson`
or `witness-timing.ndjson`, and empty retained-file directories may remain.
After erasure:

- the chain still shows that an entry existed, and its hashes;
- a hash of short or guessable content can itself identify that content;
- a gap line still holds the SHA-256 of an order reference and its
  `call_seq`;
- the witness's receipts (count, session id, head hash, times) are kept by
  Headless Oracle;
- the evidence format can no longer be completed for that record.

A retained file whose entry was never appended (the process stopped between
the two writes) is an orphan: no entry names its hash, so it is evidence of
nothing.

### The loopback endpoint

```
chirindo trial-recorder --dir <dir> --server-label <name> [--port 7419] \
  [--host 127.0.0.1|::1] [--token-file <file>] [--jwks-uri <https-url>] \
  [--witness <base-url> --witness-key <hex|jwk-file> --witness-name <name>] \
  [--witness-account-key-file <path>]
```

It prints `{"listening":"http://127.0.0.1:<port>"}` once bound and serves
`POST /record`, `POST /await` (`{ "entry_hash", "max_ms" }`), `POST /gap`
and `GET /health`. Call `http://127.0.0.1:<port>`, not `localhost`: the
`Host` header must name the bound address and port. Each POST needs
`Content-Type: application/json`; bodies are capped at 256 KB and a
duplicate member is refused. A reply is 200 only when its `ok` is true; a
refused input is 422, an `awaitWitness` timeout 504, and a failure on the
recorder's side 503, each with the result object. **Without `--token-file`,
any process on this host can call it**; with one, each POST needs
`Authorization: Bearer <token>`. `GET /health` needs no token and shows the
session id.

A web page in a browser on the same machine cannot use it. A request that
carries an `Origin` header, or a `Sec-Fetch-Site` header other than `none`,
is refused `403` `{"error":"cross-origin"}` on every route, before any token
is read, and the connection is closed. `OPTIONS` is answered `405`, and no
answer ever carries an `Access-Control-*` header, so a browser preflight never
succeeds; a body sent as `text/plain`, a form or multipart is refused `415`.
Your service, `curl` and other non-browser callers send neither header and
are not affected. Every local server chirindo ships follows this rule, and
one test starts each of them and checks it
(`test/loopback-conformance.test.ts`).

### In your service

The trial recorder ships from 0.6.0:
`npm install @headlessoracle/chirindo@0.6.0`.

Create one recorder per process. The package is ESM only:

```js
import { createTrialRecorder } from "@headlessoracle/chirindo/trial-recorder";

const recorder = createTrialRecorder({
  dir: "/var/lib/chirindo",
  serverLabel: "checkout",
  witness: { baseUrl: "https://api.headlessoracle.com", name: "headlessoracle.com", pinnedKey: "<hex>" },
});
const r = recorder.record({ order_ref: "R-1001", order, call_seq: n++ });
// ... on shutdown
await recorder.close();
```

From CommonJS, load it with
`const { createTrialRecorder } = await import("@headlessoracle/chirindo/trial-recorder")`.
`createTrialRecorder` throws on invalid options or a missing identity;
nothing after it throws. The package now has an `exports` map, so deep
imports such as `@headlessoracle/chirindo/dist/...` no longer resolve; only
`@headlessoracle/chirindo/trial-recorder`,
`@headlessoracle/chirindo/purchase-check` and
`@headlessoracle/chirindo/package.json` do. The `chirindo` command is
unchanged.

## Purchase check (before you charge)

The purchase check is for a payment provider whose agents buy for its customers. Before minting a credential or charging, the provider's code sends the instruction it signed for its customer and the order to Chirindo. Chirindo answers allow or deny with the reasons, and writes each decision it makes on a well-formed request as a signed, hash-chained receipt before it answers.

The purchase check ships from 0.6.0: `npm install @headlessoracle/chirindo@0.6.0`.

### What it claims, and its limits

> Before you charge, Chirindo checks each purchase against the instruction you signed for your customer, refuses one outside it, and keeps a signed, chained record of each decision it makes and its reason.

That claim holds only with these five limits:

- **Limit 1.** It checks only purchases the provider sends through it. A purchase made around it is not checked, and a deny binds only if the provider obeys it. A repeat allow is not a second purchase.
- **Limit 2.** The instruction is signed by the provider, stating what its customer approved. Chirindo does not see or verify the customer's approval. The provider also holds the gate key. The record is the provider's own signed, chained record, with checkpoints sent to Headless Oracle's witness.
- **Limit 4.** Spend is not summed across purchases. Each purchase is checked against the cap and uses are counted, so an instruction allows up to max_uses purchases, each up to the cap. Counts are shared only within one directory and one process.
- **Limit 5.** The order is what the caller states. The cap is judged on its stated total, and Chirindo does not see the charge. Only an after-the-fact comparison with the charge shows a mismatch (L24).
- **Limit 6.** These leave no receipt: input refused at step 1, record-failed, and a repeat (it returns the earlier receipt). `evaluatePurchase` is a dry run, not a record.

The full list:

1. It checks only purchases the provider sends through it. A purchase made around it is not checked, and a deny binds only if the provider obeys it. A repeat allow is not a second purchase.
2. The instruction is signed by the provider, stating what its customer approved. Chirindo does not see or verify the customer's approval. The provider also holds the gate key. The record is the provider's own signed, chained record, with checkpoints sent to Headless Oracle's witness.
3. The description is carried and signed over, not checked. The v0.1 mappers set no item or category limits.
4. Spend is not summed across purchases. Each purchase is checked against the cap and uses are counted, so an instruction allows up to max_uses purchases, each up to the cap. Counts are shared only within one directory and one process.
   - Start-up re-reads every chain in `purchase-chains/` to rebuild the counts, so start-up time grows with history.
5. The order is what the caller states. The cap is judged on its stated total, and Chirindo does not see the charge. Only an after-the-fact comparison with the charge shows a mismatch (L24).
6. These leave no receipt: input refused at step 1, record-failed, and a repeat (it returns the earlier receipt). `evaluatePurchase` is a dry run, not a record.
7. Today's evidence-bundle verifier does not read `check`. In a bundle a deny shows only as a record that cites no instruction; its reason is read from the receipt itself. A verifier that reads it is planned.
8. The witness is Headless Oracle's own, not independent (L3).
9. The MCP gate does not check purchases (v0.2).
10. A later evidence bundle judges the instruction's time window at the charge's authorization time, as the processor states it, not at the time of the check. A charge authorized after valid_until shows as outside the instruction, even when the check allowed it in time.

### The API

The package is ESM only. Create one check per data directory and process:

```js
import { createPurchaseCheck } from "@headlessoracle/chirindo/purchase-check";

const pc = createPurchaseCheck({ dir: "/var/lib/chirindo" }); // after `chirindo init --dir /var/lib/chirindo`
const r = pc.check({ instruction: instructionJsonText, order });
if (r.decision === "allow") {
  // charge: r.receipt is the signed receipt of this decision, already written
}
// ... on shutdown
await pc.close();
```

**`createPurchaseCheck({ dir, serverLabel?, jwksUri?, witness?, now? })`**
- It loads the identity `chirindo init` made, and refuses a kid that is not the RFC 7638 thumbprint of its key.
- It takes an exclusive lock on the directory.
- It verifies every chain in `<dir>/purchase-chains/`.
- It throws on invalid options, a held or stale lock, or a chain that does not verify. Nothing after it throws.

**`check({ instruction, order })`** is synchronous and never throws.
- `instruction` is the instruction's JSON text, so that a duplicate member can be detected. It is an Annex A.3 `signed-instruction-ed25519/0.3` instruction with card limits only.
- `order` is the committed order of spec 4.3.
- It returns `{ decision, reasons, exceeded, card_limits, instruction_sha256, at, receipt, repeat }`.
- An allow is returned only after its receipt is written. Any failure to write gives deny `record-failed`: alone on what would have been an allow, after the deny's own reasons on a deny.
- An identical order checked again under the same instruction, merchant and order reference returns the earlier allow, with `repeat: true`. It writes nothing and uses nothing.

**The receipt.** It is an ordinary chirindo receipt, so `chirindo verify` reads it. It has `tool_name` "check" and a top-level `check` member holding the decision, its reasons and the order's digest. On an allow, `event.outcome` is "executed", which on a purchase-check receipt means "the check allowed". The arguments of each receipt are kept in `<dir>/purchase-args/`.

**`evaluatePurchase(instruction, order, { kid, at, usesSoFar })`** is the same judge as a dry run. It writes nothing and consumes no use. Its answer is neither a decision nor a record, and a provider must not charge on it.

**`signInstruction(body, privateKey)`** signs an instruction body with the provider's Ed25519 key, as principal.

### Waiting for the witness

`check()` answers before the witness has seen anything. Its record's checkpoint is sent to the witness after the answer, and a witness failure never changes it. A provider that charges as soon as `check()` answers may charge before the witness stores the checkpoint, or the witness may never store it. For a decision made through `check()`, "recorded before the charge" cannot be shown.

`checkWitnessed` is an opt-in method for that. It needs version 0.8.0 or later.

```js
const pc = createPurchaseCheck({
  dir: "/var/lib/chirindo",
  witness: { baseUrl, name, pinnedKey }, // pinnedKey is required for the wait
  awaitWitness: { timeoutMs: 2000 },
});
const r = await pc.checkWitnessed({ instruction: instructionJsonText, order });
// r is check()'s answer plus r.witness
```

- It makes the same decision and writes the same record as `check()`, then waits up to `timeoutMs` for the witness receipt of that record. The decision never depends on the witness.
- `r.witness` is one of `{ status: "witnessed", receipt }`, `{ status: "unwitnessed", reason, code? }` (reason `timeout`, `error`, `refused`, `mismatch`, `fork`, `closed` or `repeat`; `code` is the witness client's error string or, on a non-2xx answer, the witness server's own error string passed through verbatim, so it is text from the witness, not a fixed list) or `{ status: "no-record" }` for an answer that writes no record.
- Only a receipt for the decision's own record counts: its `last_entry_hash` must be the answer's `receipt.entry_hash` and its `count` the string of `receipt.seq + 1`. A receipt for a later checkpoint, which also covers this record, does not mark it witnessed. A receipt the witness marks as a fork does not either.
- `awaitWitness` is refused at construction without a witness, without `witness.pinnedKey`, or with a `timeoutMs` that is not a positive integer of at most 3,500. A larger value is refused, not reduced. Without the option, `checkWitnessed` rejects.
- This option is not the trial recorder's `awaitWitness` method: that one is answered by any non-fork receipt at the entry's count or later and reduces a larger wait to 3,500 ms.
- Waiting adds up to `timeoutMs` to every purchase checked this way. The witness's daily limits described under "Witness" still apply.
- Checkpoints go to the witness one at a time, and the wait is capped at 3,500 ms, so under load many answers will come back `timeout` even when the witness is working.
- The wait is in the library only. `POST /v1/check` does not wait.

When "recorded before the charge" can be shown: only for a decision made through `checkWitnessed` whose answer came back `witnessed`, where the provider charged after receiving that answer. The answer carries the witness receipt itself. Even then it is a comparison of two clocks: the receipt's `received_at` (Headless Oracle's clock) against the authorization time the processor states. The witness is run by Headless Oracle; it is separate from the provider, not from Headless Oracle. For an `unwitnessed` answer, as for `check()`, the record may be witnessed after the charge or never. An evidence bundle reads `RECORDED-BEFORE-CHARGE` only in an `--online` run.

### The HTTP form

```
chirindo purchase-check --dir <dir> --token-file <file> [--port 7420] \
  [--host 127.0.0.1|::1] [--server-label <name>] [--jwks-uri <https-url>] \
  [--witness <base-url> --witness-key <hex|jwk-file> --witness-name <name>]
```

It prints `{"listening":"http://127.0.0.1:<port>"}` once bound, and serves `POST /v1/check` with the body `{ "instruction": "<JSON text>", "order": { ... } }`.

**Requests:**
- The token is required: each request needs `Authorization: Bearer <token>`.
- Call `http://127.0.0.1:<port>`, not `localhost`: the `Host` header must name the bound address and port.
- The body needs `Content-Type: application/json`. It is capped at 256 KB, read as UTF-8 that must be valid, and parsed strictly.
- A web page cannot call it. A request that carries an `Origin` header, or a `Sec-Fetch-Site` header other than `none`, is refused `403` `{"error":"cross-origin"}` before the token is read, and the connection is closed. A provider's backend sends neither header.
- No CORS (`Access-Control-*`) header is ever sent, and `OPTIONS` is answered `405`, so a browser preflight never succeeds.

**Status codes:**

| Code | Meaning |
|---|---|
| 200 | A decided answer: an allow, a deny with a receipt, or a repeat. |
| 422 | A refused input, with no receipt. |
| 503 | `record-failed`. |
| 400 | Invalid UTF-8 or JSON. |
| 401 | No token, or a wrong one. |
| 403 | The Host header is wrong (`host-not-allowed`), or a web page made the request (`cross-origin`). |
| 404 | Any path other than `/v1/check`. |
| 405 | Any method other than POST, `OPTIONS` included. |
| 413 | The body is over 256 KB. |
| 415 | The body is not `application/json`. |

The CLI and the library cannot run on one directory at once, because of the lock.

### A stale lock

If a process holding the directory ends without closing (a crash, a kill), `<dir>/purchase-chains/.lock` remains. The next start refuses and names the lock's pid and path. Check that no process holds the directory, then remove that file. The lock is never removed automatically.

### Reasons

Every reason matches exactly one pattern of the frozen vocabulary of `purchase-check/0.1`, published in [docs/purchase-check-reasons.md](docs/purchase-check-reasons.md) and exported as `PURCHASE_REASON_PATTERNS`. A change to the vocabulary is a new `check.v`.

### The agent's grant (opt-in)

The instruction answers "was the amount within what the customer allowed". It does not say which outside agent asked. With the `grant` option, the check also requires a WIMSE Workload Authorization Grant, as defined in draft-carleton-workload-authz-grant-02 (2 November 2026, an individual Internet-Draft, Intended status Informational). The grant answers "which outside agent was this, and did its platform vouch for it at that moment". The two answers are kept apart and never folded into one.

```js
const pc = createPurchaseCheck({
  dir: "./chirindo-data",
  grant: {
    issuers: [{ iss: "https://wip.example", jwks: { keys: [/* the platform's public keys */] } }],
    audiences: ["https://as.provider.example"],
    requiredScope: "purchase", // optional
    mode: "require",
  },
});
const r = pc.check({ instruction, order, grant: jwtText });
// r.reasons: the instruction's reasons; r.grant_reasons: the grant's
```

- **What is checked.** The grant is verified offline at the decision's own time, under the keys configured for its issuer. The draft says the server "MUST verify the signature only under a key configured or retrieved for the matched registration's issuer identifier - never under key material or key locations carried in the assertion". So a header carrying `jwk`, `jku`, `x5u`, `x5c` or `crit` is refused. Only `ES256` and `EdDSA` are accepted; `none` and every `HS*` are refused. `typ` must be `oauth-wag+jwt` compared as a media type, as Section 6.1 says ("comparing as described in [RFC7515], Section 4.1.9"): `oauth-wag+jwt` and `application/oauth-wag+jwt` pass in any ASCII case, and anything else, a parameter included, is refused; `iss` must match a configured issuer by simple string comparison, and `aud` must be a single value that is one of the configured audiences.
- **Who the agent is.** The draft says "The Agent Identifier is opaque and immutable;" and that it "MUST NOT be reassigned to a different Agent". Records for an agent are kept "with its Workload Identity Provider and sub value, never on its sub value alone". So the receipt names the agent as the pair `iss` and `sub`, and as `check.grant.agent`, the SHA-256 of that pair. The grant's `nickname` is never read: the draft says it "MUST NOT be used in an authorization decision or as an identifier".
- **What the receipt records.** Receipts carry `check.v` `purchase-check/0.2`, the grant's `iss`, `sub`, `agent`, `aud`, `jti`, `iat`, `exp`, `scope` and the SHA-256 of its exact bytes in `check.grant`, and the grant's reasons in `check.grant_reasons`, beside `check.reasons`. A decision is allow only when both lists are empty. The grant's reasons are published in [docs/purchase-check-grant-reasons.md](docs/purchase-check-grant-reasons.md). Without the option, the check and its receipts are `purchase-check/0.1`, byte for byte as before.
- **The grant itself.** "The assertion is a bearer credential", so the grant is kept under `purchase-grants/<session_id>/<sha256>.jwt` and never written to a receipt, its arguments, a log line or an error.
- **Replay.** The draft lists replay as an open issue: "whether an Authorization Server is required to reject a jti it has already accepted while the assertion is still valid". The check reports, in `grant_jti_prior_decisions`, how many earlier decisions in the session cited the same `iss` and `jti`. It does not refuse reuse.
- **What it does not show.** The draft defines no revocation, so a grant that verifies may have been withdrawn by its platform. A grant shows that a platform's key vouched for an agent identifier at that time. It does not show that the agent's owner or the customer consented to the purchase: the instruction carries that. The scope is what the platform asserted, not what any authorization server granted. The draft says "This document covers workloads acting on their own behalf." A grant whose `iat` or `exp` is not a whole number, which RFC 7519 allows for a NumericDate, is refused as `payload-not-strict-json`. The time check allows no clock skew between the platform and the gate: a decision one second before `iat` is not yet valid, and one at `exp` is expired.

### Mappers

The mappers follow each provider's public documentation as read on 30 Oct 2026; no provider has reviewed or endorsed them.

The Reap and Skyfire mappers follow those providers' public documentation as read on 4 Nov 2026; neither provider has reviewed or endorsed them.

The Stripe and Nevermined mappers follow those providers' public documentation as read on 9 Nov 2026; neither provider has reviewed or endorsed them.

They build an instruction body from a provider's own approval object. The provider then signs it as principal, with `signInstruction`. The functions:
- `mapCrossmintOrderIntent` takes an order intent.
- `mapBasisTheoryAllowance` takes an allowance.
- `mapPravaMandate` takes a mandate together with the session that set it up.
- `mapReapMandate` takes a mandate as `GET /agentic/mandates/:id` returns it. Reap's documentation marks mandates as not yet released.
- `mapSkyfirePayToken` takes the decoded payload of a PAY or KYA-PAY token. It does not verify the token's signature.
- `mapStripeSharedPaymentIssuedToken` takes a Stripe Shared Payment Issued Token object.
- `mapNeverminedCardDelegation` takes a Nevermined card delegation.

Each takes `{ principalKey, agentKids, maxUses, approvedAt, iat? }`. `mapReapMandate` also requires `validUntil`, because a Reap mandate states no end. `mapNeverminedCardDelegation` also requires `createdAt`, because a delegation's `durationSecs` runs from it.

**What a mapper sets:**
- An amount becomes minor units by a fixed currency table (`CURRENCY_EXPONENTS`). An unknown currency refuses. Precision finer than the minor unit is floored, so the cap is never above what was approved.
- A merchant becomes the origin of its URL (`merchantIdOf`), and the provider must build `order.merchant_id` with the same function.
- Times become Z instants.

**What a mapper refuses:** each refusal is a `MapperError` with a stable code. Among them: an unknown currency, a URL with userinfo or a scheme other than http or https, a time that does not parse, and a Prava session with more than one merchant entry.

**For Reap:** only an `ACTIVE` mandate maps. `amount` is the ceiling for each charge, `maxUses` may not exceed `maxCharges`, and `frequency` is not checked.

**For Skyfire:** `amt` with `cur` is the cap, a total for the token. `aud`, the seller agent account id, is the one merchant, so `order.merchant_id` is that id, not a URL origin. `exp` is `valid_until`. When `sps` is `pay_per_use`, `maxUses` may not exceed `mnr`. The mapper reads both Skyfire's docs names (`sps`, `ssi`) and those of draft-skyfire-oauth-kyapay-token-04 (`tps`, `tsi`), and refuses a payload whose two names for the same claim disagree. A token that carries `mnr` but no scheme under either name is still capped at `mnr`, `mnr` does not cap under the other three schemes -04 names (`subscription`, `pay_per_mb`, `custom`), and a token that carries `mnr` with a scheme value -04 does not name is refused with `bad-field`.

**For Stripe:** only an `active` token with no `deactivated_at` maps. `usage_limits.max_amount` is an integer in the currency's minor unit and a total for the token; what `usage_details` says is already captured comes off it, and a captured amount that cannot be read refuses. `usage_limits.expires_at` is `valid_until`. The one merchant is `seller_details.network_business_profile`, the seller platform, so `order.merchant_id` is that profile id; `seller_details.external_id` is not checked. The currency is Stripe's lowercase code: a two-decimal currency maps, and of the zero-decimal ones only JPY, the one Stripe's currencies page names in its text; KRW refuses.

**For Nevermined:** `spendingLimitCents` is the lifetime cap in cents, a total, so only a two-decimal currency maps. `valid_until` is `createdAt` plus `durationSecs`. `maxUses` may not exceed `maxTransactions` when it is present. The delegation names no merchant, so no merchant limit is set: an order at any merchant passes the merchant check.

**For Prava:** `valid_until` is the earlier of the mandate's `validUntil` and the approval time plus the session's `effective_until_minutes` (default 15). For a recurring mandate, that can make an instruction valid for minutes, narrower than the mandate itself. A caller may sign a fresh instruction for each charge.

## Getting started

The goal of this section: take you from "I use Cursor or Claude Code
with my own MCP server" to "Chirindo is observing it, and I can
independently verify a receipt." Six steps, all done locally except
the verify hop which contacts a public JWKS endpoint.

### 1. Install

<!-- INSTALL: TBD at publish — clone-and-run vs npm install. Until the
     install mechanism lands, assume you have a local checkout of
     Chirindo built (`npm install && npm run build`) and a working
     absolute path to its `dist/cli.js`. The steps below write that
     path as `<ABSOLUTE-PATH-TO-CHIRINDO>`. -->

For now: `git clone` Chirindo, `npm install && npm run build`. Note the
absolute path to the repo — the next step uses it.

Generate the gate's signing identity:

```
node <ABSOLUTE-PATH-TO-CHIRINDO>/dist/cli.js init --dir <ABSOLUTE-PATH-TO-CHIRINDO>/.gate
# -> initialized chirindo at <abs path>
#    kid:          <rfc7638-thumbprint>
```

### 2. Configure your client

Copy the template that matches your MCP client into the right place:

- **Cursor**: `config-examples/cursor-mcp.json` → `<your-project>/.cursor/mcp.json` (or `~/.cursor/mcp.json`)
- **Claude Desktop**: `config-examples/claude_desktop_config.json` → `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) or `%APPDATA%\Claude\claude_desktop_config.json` (Windows)

Then edit two things — see [`config-examples/README.md`](config-examples/README.md):

1. Replace every `<ABSOLUTE-PATH-TO-CHIRINDO>` with the absolute path to
   your Chirindo checkout.
2. Replace the line after `"--"` with **your real downstream MCP
   server's command** (the template ships with
   `npx -y @your-org/your-mcp-server` as a deliberately-invalid
   placeholder so a forgotten edit fails loudly). The documented
   default is `npx`-form on every platform; a `node` + absolute-path
   fallback is documented for clients whose `PATH` does not include
   `npx`.

Restart your client. You should see `my-server-gated` in its MCP
indicator. Chirindo is now wrapping your server.

### 3. Run

Use your agent as you normally would — anything that calls a tool on
your downstream server is being observed.

### 4. Observe

Each MCP session writes a chain file:

```
ls <ABSOLUTE-PATH-TO-CHIRINDO>/.gate/sessions/
```

One JSONL line per `tools/call`. Each line is a signed receipt covering
the request and its outcome. Inspect one:

```
head -n 1 <ABSOLUTE-PATH-TO-CHIRINDO>/.gate/sessions/<session-id>.jsonl
```

You'll see `event.type:"mcp_call"`, `event.decision:"allow"`,
`gate.result:"act"`, and an Ed25519 signature in `sig`.

### 5. Verify (the payoff)

```
node <ABSOLUTE-PATH-TO-CHIRINDO>/dist/cli.js verify \
  <ABSOLUTE-PATH-TO-CHIRINDO>/.gate/sessions/<session-id>.jsonl \
  --jwks
```

The bare `--jwks` form resolves the gate's public key from the
recorder's published JWKS document over HTTPS, then verifies every
record's signature and the hash-chain linkage. Expected output:

```
VALID — N entries, chain intact, all signatures verified, session <id>
verified under key <thumbprint> resolved from <source> (<origin>)
```

The second line is not decoration. It names **which** key verified the
chain and **where** that key came from (`flag`, `receipt-jwks`, `env`,
or `default`). Read it carefully, because:

> **Without a pin, `VALID` means the chain is *internally consistent
> under the key that was presented* — NOT that it was signed by Headless
> Oracle or anyone in particular.** A self-describing receipt tells the
> verifier where to fetch a key; on its own that only proves the chain
> agrees with *that* key.

To assert **who** signed, pin the key's RFC 7638 thumbprint:

```
chirindo verify <chain> --jwks --expect-thumbprint <tp>
# or a JSON trust file: --trust-file trusted-keys.json
#   ["<tp1>", "<tp2>"]   |   { "thumbprints": ["<tp1>"] }
```

`--expect-thumbprint` is repeatable. If the resolved key's thumbprint is
not in your pinned set, verification is `INVALID — untrusted_key` (exit
1) even when every signature checks out — the chain is consistent, but
not with a key you trust. The key binding is enforced *before* the
signature: every v1 receipt carries the signer's thumbprint in its
signed bytes, and the verifier compares the thumbprint of the key it
resolved to that committed value first, so a substituted key at the
`jwks_uri` cannot pass by verifying under itself.

You just verified, against a public key over the internet, what your
gate recorded — no trust in this repo, no trust in the binary you ran,
no trust in the client you used. The receipts **prove the gate fired
for each call and that the chain is recomputable from the signed
records**. They do **not** prove the action was "safe," only that the
decision is captured, signed, and **tamper-evident** (not tamper-proof:
an edit, a reorder, or a deletion other than cutting off the tail breaks
the hash chain and is caught by `chirindo verify`; cutting off the tail,
and a rewrite by the key holder, are caught only against witnessed
checkpoints, see [Witness](#witness)).

Offline alternative (no network): `--key <ABSOLUTE-PATH-TO-CHIRINDO>/.gate/identity.json`.

### 6. Enforce (opt-in)

Enforcement is one line in `policy.json`. Add a deny rule for a tool
on your downstream server that you'd rather never have happen:

```json
{
  "deny": [
    { "tool": "shell_exec", "reason": "blocked by policy" }
  ]
}
```

Restart your client. Ask the agent to call `shell_exec`. The downstream
**never receives the call**; the agent sees `isError: true`; a DENY
receipt with `event.decision:"deny"` and `gate.result:"halt"` is
appended to the chain. Run `chirindo verify` again — still VALID.

That's the observe→enforce transition: same gate, same receipts, one
extra line in `policy.json`.

## Answering an issuer's written request

`chirindo issuer-pack` builds one zip for a payment provider to send when an issuer or acquirer asks in writing about one customer's purchases. It reads a purchase-check directory and never writes to it. The pack carries the customer's instruction, the provider's consent reference, every decision selected with its reasons, the chain that holds them whole, the arguments of the selected receipts, the verifier's output, a PDF summary and the limits below.

Not reviewed or endorsed by any card network. The rule requires the provider to supply this information on written request; it does not name this format.

### The command

```
chirindo issuer-pack --dir <purchase-check-dir> --out <pack.zip> \
  (--from <Z-instant> --to <Z-instant> | --order-ref <merchant>:<order_ref> | --instruction <sha256:hex>) \
  --instructions-dir <dir> --request-file <request.json> --consent-file <consent.json> [--consent-missing-ok] \
  --provider-key <pkcs8-pem> [--charge-file <stated-charge.json>] \
  [--key <identity.json> | --jwks <https-url>] \
  [--witness <base-url> --witness-key <hex|jwk-file> --witness-name <name> | --witness-file-only --witness-key <hex|jwk-file>] \
  [--now <Z-instant>] [--allow-failed] [--same-party] \
  [--grant-issuers <issuers.json>] [--grant-required-scope <scope>]
```

- **Selection.** A gate-clock range (start inclusive, end exclusive), one order by merchant and order reference (split at the last colon), or every decision under one instruction.
- **One customer per pack.** The selected decisions must all cite one instruction, and every chain that holds one of them must hold only decisions under that instruction. So run one purchase-check chain per customer instruction. A shared chain is refused, because carrying it whole would hand over other customers' hashes, counts and times.
- **`--instructions-dir`.** The purchase check keeps each decision's arguments, not the instruction's text, so the provider supplies the texts: every `*.json` file there is read as an instruction, and the decision's `instruction_sha256` picks it.
- **`--request-file`.** `{"requester": "...", "reference": "...", "received": "..."}`, as the provider states them. Carried, not checked.
- **`--consent-file`.** `{"sha256:<hex>": {"reference": "...", "app_login_id": "..."}}`, one entry per instruction. `app_login_id` is optional and is carried as the provider's statement.
- **`--provider-key`.** The provider's Ed25519 private key, which signs `MANIFEST.json`. It must be the instruction's principal key.
- **`--charge-file`.** Carried in `charge/` as supplied. This package has no evidence-bundle verifier, so no bundle verdict is computed, and `pack.json` says so.
- **`--now`.** Sets the manifest's creation time and the member times: equal inputs and an equal `--now` give byte-identical zips.
- **`--same-party`.** Prints L14, for a pack where one party runs both the gate and the witness.
- **`--grant-issuers`.** Required when a carried decision cites an agent's grant (a `purchase-check/0.2` receipt with `check.grant`): a JSON list of `{"iss", "jwks"}`, the provider's statement of the platforms it trusts. It is carried as `grants/issuers.json` and must verify every cited grant's signature. An entry may also carry `"jwks_url"` (L-18b): where the provider says that platform publishes its keys, an `https` URL with no credentials, query or fragment (`http` only for host `127.0.0.1` or `localhost`). It is what ties a key history of a URL to the platform (see `issuer-pack/3` below); the grant check itself ignores it.
- **`--grant-required-scope`.** The scope the provider states its gate required. The checker then reports it present or absent for each grant; without it, "not stated".

On success it prints `{"out", "manifest_sha256", "members", "failure"}`. The manifest cannot list its own hash, so quote the printed one.

### Refusals

A refusal writes no zip and prints one JSON line, `{"refusal", "message"}`:

| Exit | Refusal | When |
|---|---|---|
| 2 | `invalid-input` | bad flags or files, or a provider key that is not the instruction's principal key |
| 3 | `chain-broken` | a chain holding a selected decision fails `chirindo verify`, or the witness shows TAMPERED (a longer history or a fork) |
| 4 | `decision-without-instruction` | the instruction's text is not in `--instructions-dir` |
| 4 | `decision-without-args` | a selected receipt's retained arguments are missing or do not hash to its `args_hash` |
| 5 | `no-records` | the selection matches no decision |
| 6 | `consent-missing` | the instruction has no consent entry; `--consent-missing-ok` builds the pack and prints CONSENT NOT SUPPLIED first |
| 7 | `shared-chain` | a carried chain also holds another instruction's decisions |
| 7 | `several-instructions` | the selection spans more than one instruction |
| 4 | `decision-without-grant` | a carried receipt cites a grant whose bytes are not under `purchase-grants/`, or do not hash to its `check.grant.sha256` |
| 8 | `grant-unexpired` | a carried grant's `exp` is after the pack's creation time: an unexpired bearer credential never leaves the provider, so build the pack after it expires |

`--allow-failed` builds a pack whose chain fails, with the failure as the first line of the PDF and of `pack.json`, so that a dated request can still be answered truthfully.

### The pack

| Member | Holds |
|---|---|
| `MANIFEST.json` | version, generator, creation time and its clock, selection, and every other member's path, sha256 and bytes (JCS) |
| `MANIFEST.sig` | Ed25519 over the bytes of `MANIFEST.json`, by the provider's key |
| `summary.pdf` | A4 text: the notices, the first-screen limits, the request, the selection, the instruction, each chain's verification, one row per decision, the mapping table, every limit |
| `pack.json` | the same, machine-readable |
| `instructions/<hex>.json` | the instruction's text as supplied |
| `consent/<hex>.json` | the provider's consent reference |
| `chains/<session>.jsonl` | each chain holding a selected decision, whole |
| `args/<entry-hash-hex>.json` | the arguments of the selected receipts only |
| `witness/` | the witness sidecar of each chain, any receipts read online, and the pinned witness key |
| `keys/` | the gate's public identity and JWKS, and the provider's public key |
| `verify/<session>.txt`, `.json` | the verifier's output and command line, labelled online, sidecar or chain only, and the offline command |
| `request/`, `charge/` | as supplied |
| `LIMITS.txt` | the limits below, verbatim |

A pack whose chains hold `purchase-check/0.2` receipts (grant checking on), or a chain whose policy digest state is not absent, is `issuer-pack/2`. A pack with neither is `issuer-pack/1`, byte for byte as before. An `issuer-pack/2` pack also carries:

| Member | Holds |
|---|---|
| `grants/<sha256-hex>.jwt` | each grant a carried receipt cites, its exact bytes |
| `grants/issuers.json` | the `--grant-issuers` file: the provider's statement of the platforms it trusts and their keys |
| `chains/issuer-pack-2.txt` | a fixed text. An `issuer-pack/1` checker fails any member under `chains/` that is not a chain, so it can never print `VERDICT OK` on a pack whose grants it does not read |

Its `pack.json` adds, for each decision, `check_version`, `grant` and `grant_reasons`, and for each chain `policy_digest`, the state of the policy digest report recomputed from the chain. The summary prints the instruction's reasons and the grant's reasons apart, so a decision denied only for its grant never reads "no reasons".

**`issuer-pack/3` (L-18).** With `--grant-key-proofs <dir>`, the pack carries, for each decision citing a grant, the key history proof in `<dir>` (made by `KeyHistory.proveKey()`, `key-history-proof/1` or `/2`) of the grant issuer's key set at the decision's gate time, about the key the grant verified under. A pack that carries any is `issuer-pack/3`: an `issuer-pack/2` pack plus

| Member | Holds |
|---|---|
| `grants/key-history/<entry-hash-hex>.json` | the proof for the decision with that entry hash, its exact bytes as found in `<dir>` |
| `chains/issuer-pack-3.txt` | a fixed text, in place of `chains/issuer-pack-2.txt`, so a checker of `issuer-pack/1` fails the pack |

and `pack.json` `grants.key_history` and `decisions[].grant_key_history`. A proof of a URL is carried only when its `url` is exactly (as a string, with no normalisation, as the recorder stores it) the `jwks_url` the `--grant-issuers` entry gives for the grant's issuer, and is then preferred to one of a registered set; another issuer's registered set is never carried. With `--grant-key-proofs`, a `jwks_url` that is not such a URL refuses the build (`invalid-input`). The builder does not verify the proofs. Without `--grant-key-proofs`, or when no proof matches, the pack is `issuer-pack/2` as before. How an operator records a platform's key set and makes the proofs: [`examples/wag-grant-key-history/`](examples/wag-grant-key-history/README.md).

### Checking a pack

```
chirindo issuer-pack-check <pack.zip> [--expect-thumbprint <thumbprint>]... \
  [--expect-grant-issuer-thumbprint <thumbprint>]... \
  [--expect-key-history-observer <thumbprint>]... \
  [--key-history-witness-key <hex|jwk-file> [--key-history-witness-name <name>] [--key-history-witness <base-url>]] \
  [--require-grant-key-history] [--json]
```

It checks a pack from its members alone, offline. Each check is OK, FAIL or NOT-VERIFIED, and the last line is `VERDICT OK`, `VERDICT FAIL` or `VERDICT NOT-VERIFIED`. It exits 0 only for OK, 1 for FAIL or NOT-VERIFIED, and 2 for a usage or read error.

What it shows when the verdict is OK:
- Every member in the zip, other than `MANIFEST.json` and `MANIFEST.sig`, is listed in the manifest with its sha256 and size, no path is listed twice, and every listed member is in the zip; no two member names differ only by case, Unicode normalization or a `::$DATA` suffix; and no member is under a folder that differs from `chains/`, `witness/`, `instructions/` or `keys/` only by case or Unicode normalization. `MANIFEST.sig` verifies over `MANIFEST.json` under `keys/provider-jwk.json`. It prints that key's RFC 7638 thumbprint, computed from the key itself, and fails if the key file, `signed_by.kid` in the manifest or the kid in `MANIFEST.sig` states another one.
- The pack's instruction verifies under its own principal, and that principal is the key that signed the manifest.
- The pack carries at least one chain, and every member under `chains/` is named `chains/<32 lower-case hex>.jsonl`. Each chain is verified from that member's own bytes under the gate key in `keys/gate-identity.json`, whose thumbprint it also computes and prints. A member under `witness/` that belongs to no chain carried in the pack fails the pack. Each piece of a chain's witness evidence in the pack, its sidecar (`witness/<session>.witness.ndjson`) and the receipts the pack's builder collected from the witness (`witness/<session>.receipts.json`), is checked on its own against the chain under the witness key the pack carries, as `chirindo verify` checks a sidecar: every receipt is signed by that key, names it, the chain's kid and session and the witness, and its count and `last_entry_hash` match the chain. A receipts file that does not read as JSON, is not a list, is an empty list or holds any receipt that fails fails the pack; one that passes does not cover for the other. `witness/witness-key.json` and `witness/witness-key.jwk` must name one key: `public_key_hex` is the JWK's key, `public_key_id` is its `kid`, and `witness_name` is a name; otherwise the pack fails and no witness evidence is checked. If either key file is missing, the witness evidence is not checked, a chain that verifies reads NOT-VERIFIED with a line that says so, and the verdict is not OK. With `--expect-thumbprint` (repeatable), the gate key must be one of the given thumbprints; without it a `NOTE` line says the chains were verified under the gate key carried in the pack.

What NOT-VERIFIED means: a check could not be completed. Either the pack's instruction does not verify under its principal, so it does not say who signed it, and the principal is not compared with the signing key (a pack built from decisions refused for a bad instruction, for example `instruction-invalid:bad-signature`, reads this way), or a chain's witness sidecar or receipts file is in the pack without the witness key, so it was not checked. Its verdict is never OK. A pack with no instruction fails.

What it does not show: that the provider key belongs to the provider. Compare the printed thumbprint with one you obtained from the provider directly, not from the pack. Without `--expect-thumbprint`, the gate key is the one the pack carries. The witness key is also taken from the pack.

Before it writes anything to disk, the checker refuses a pack whose member names are absolute, carry a drive letter, contain a `..` segment or a backslash, hold a control, line or paragraph separator, or bidi character, are empty or contain an empty or `.` segment, are longer than 1024 bytes or have a segment longer than 255 bytes, name a file that is also the folder of another member, or would land outside its temp folder. Such a pack fails as a whole. Every member name the checker prints is JSON-quoted, with any such character written as an escape.

With `--json` it prints one JSON object on one line instead of the lines: `{"v":"issuer-pack-check-result/1","verdict","provider_thumbprint","gate_thumbprint","gate_pinned","checks":[{"id","state","message"}]}`, with the same exit codes. For an `issuer-pack/2` or `issuer-pack/3` pack the object also has `pack_version`, `grant_issuer_pinned` and `policy_digests`; for an `issuer-pack/3` pack, or with `--require-grant-key-history`, also `grant_key_history`.

**`issuer-pack/2`.** The checker reads the version from the signed `MANIFEST.json` first. `issuer-pack/1` is checked as above, and fails if it carries anything under `grants/` or a receipt that cites a grant. `issuer-pack/2` must carry `chains/issuer-pack-2.txt` with its fixed text, may carry only the top-level files and folders listed above, and fails on any other member. A version that is neither fails (`pack-version`). It then reports, apart from the instruction's checks:
- `grant-issuers`: `grants/issuers.json` reads as a list of issuers and their keys, with each key's RFC 7638 thumbprint computed here. With `--expect-grant-issuer-thumbprint` (repeatable), a key outside the pins fails; without it a `NOTE` line says the grant issuer keys came from the pack itself.
- `grant`: one line per decision that cites a grant. It states the issuer and the computed thumbprint of the key the grant verified under, the agent as the pair (`iss`, `sub`), whether the grant was in force at the decision's time (yes or no), and whether the stated required scope was present, absent or not stated. A grant that does not verify under `grants/issuers.json` is NOT-VERIFIED, never OK. An allow whose grant was not in force, or lacked the stated scope, fails. The line also prints the grant's `aud`. The pack does not carry the audiences the gate accepted, so the checker reads `aud` as stated, not as checked against the provider's own authorization server.
- `grant-binding`: each grant file's sha256 equals the `check.grant.sha256` of the verified receipt that cites it. A mismatch fails, a cited grant the pack lacks fails, and a grant file no decision cites fails.
- The policy digest of each chain is recomputed from the chain and must equal `pack.json`. For purchase-check chains it reads absent, because purchase-check receipts carry no `gate.policy_digest`. Absent is printed as a `NOTE` and is not a pass.
- `grant-key-history` (L-18): for each verified decision citing a grant, whether the key the grant verified under was in the issuer's key set at the decision's time, as the carried key history shows it, checked as `chirindo key-history-check` checks a proof. IN HISTORY is OK only when the history's observer key is pinned (`--expect-key-history-observer`, repeatable) and its witness is asked for every receipt (`--key-history-witness-key` with `--key-history-witness`); otherwise it reads NOT-VERIFIED and names why. Without `--key-history-witness-key` the pack's own witness key is used, offline. NOT IN HISTORY fails, unless the next observation shows the key (NOT-VERIFIED: it may have been added in between). NO HISTORY, on any `issuer-pack/2` or `/3` pack, is a `NOTE`, and fails with `--require-grant-key-history`. PROOF FAILS (a history that does not verify, or is about another key, another time or another issuer's registered set, or is of a URL other than the `jwks_url` `grants/issuers.json` gives for the issuer) fails, and so does a history no decision names. A history of a URL is tied to the issuer only through that `jwks_url` (L-18b): when the issuer's entry has none, the history is NOT CHECKED (NOT-VERIFIED: "grants/issuers.json does not say where <iss> publishes its keys, so this history cannot be tied to the issuer"); when it is the history's URL, the line names the tie, "same origin as the issuer identifier" when the URL's scheme, host and port are the issuer identifier's, otherwise "the provider's statement in grants/issuers.json". A `jwks_url` in `grants/issuers.json` that is not a JWKS URL fails. `issuer-pack/3` must carry `chains/issuer-pack-3.txt`, and `issuer-pack/2` fails on anything under `grants/key-history/`.

### What the pack carries for each category

| Category as named | Source | Pack carries | State | Limit |
|---|---|---|---|---|
| "2 previous Transactions that the Issuer did not report as Fraud Activity", "more than 120 calendar days before the Dispute was submitted" | Table 11-28, ID# 0030254 | earlier decisions under the same instruction | NOT CARRIED | Decisions are not Transactions; no processing record or fraud report. |
| "A detailed description of the merchandise or services purchased" | Table 11-28, ID# 0030254 | committed order items | CARRIED WITH LIMIT | Purchase-check limit 3: "The description is carried and signed over, not checked." L25. |
| "Purchase order number the Cardholder was sent" | Table 11-28, ID# 0030254 | merchant order id | CARRIED WITH LIMIT | Does not show it was sent to the Cardholder. |
| "Customer account or login ID used to authenticate the Cardholder at the time of the Transaction. This also includes login IDs for an Agentic Payment Provider" | Table 11-28, ID# 0030254 | the APP login ID when the provider supplies one, else nothing | CARRIED WITH LIMIT when supplied, else NOT CARRIED | The provider's statement, carried as supplied; the gate holds a principal key bound to no person, account or payer (L12). |
| "Full delivery address" | Table 11-28, ID# 0030254 | nothing | NOT CARRIED | Not in the committed order. |
| "Device ID", "device fingerprint", "Cardholder’s public IP address" | Table 11-28, ID# 0030254 | nothing | NOT CARRIED | The gate sees the provider's server, not the Cardholder's device. |
| 4.1.24.3 instruction and "expiration date" | 4.1.24.3, ID# 0031169 | instruction text, valid_until | CARRIED WITH LIMIT | Limit 2: "The instruction is signed by the provider". |
| 4.1.24.3 consent and acknowledgement | 4.1.24.3, ID# 0031169 | consent reference | CARRIED WITH LIMIT | The provider's statement, unverified. |
| 4.1.24.3 identity verification | 4.1.24.3, ID# 0031169 | nothing | NOT CARRIED | Not seen by the gate. |
| 4.1.24.4 "Use only the Cardholder-defined criteria" | 4.1.24.4, ID# 0031170 | each decision and reason | CARRIED WITH LIMIT | Limit 1: only purchases "the provider sends through it". |
| 4.1.24.6 refund-policy consent | 4.1.24.6, ID#0031172 | refundable-only result | CARRIED WITH LIMIT | Shows the instruction's limit applied, not a separate consent. |
| 4.1.24.8 order confirmation | 4.1.24.8, ID# 0031174 | nothing | NOT CARRIED | The provider's own record. |
| Settlement (cards) | L24 | nothing | NOT CARRIED | L24: "the payment proof is the card network's authorization record, which the issuer holds; this bundle neither carries nor verifies it." |
| Card authorization (cards) | L24 | nothing | NOT CARRIED | The pack carries no authorization record; any stated charge is the provider's statement (charge/). |
| Mastercard First-Party Trust data elements | none read | none | NOT MAPPED | Not mapped in v1: no Mastercard source was readable when this version was written. |

The rule quotes are from the "Visa Core Rules and Visa Product and Service Rules" of 18 April 2026. The pack quotes 4.1.24.3, ID# 0031169: "The Agentic Payment Provider must retain this information for the duration of the agreement and provide it to the Cardholder or Issuer upon written request." Each decision is the provider's gate's decision on a purchase it was sent. It is not the Cardholder's consent.

### The limits the pack prints

- **Purchase-check limits 1 to 8 and 10**, as in the full list above.
- **The evidence-bundle limits L1, L3, L7, L8, L9, L12, L24 and L25**, and L14 with `--same-party`:
  - L1: A gate entry is the operator's own signed statement of what its gate saw and decided. The bundle does not show that a decision was wise, that the agent read the instruction correctly, or that any member's contents are true.
  - L3: The witness receipt is Headless Oracle's signed statement that at received_at it was shown a checkpoint signed by the key with that thumbprint; it is only as reliable as Headless Oracle and its signing key. The witness is operated by Headless Oracle, which also publishes the gate software: it is independent of an operator other than Headless Oracle, not of Headless Oracle.
  - L7: Times on the principal's, the issuer's, the operator's and Headless Oracle's clocks are those parties' statements, and the block timestamp is set by the block producer within the chain's rules. Only the orderings that need no clock rest on signatures and hashes alone.
  - L8: This bundle is named in none of the card network rules read for this specification (scope: the pages its sources list; the dispute chapters of the Visa Core Rules and the body of the Mastercard Chargeback Guide could not be read). It is evidence a decider may weigh within the existing reason codes.
  - L9: The bundle carries what its assembler chose to put in. A verifier can show that the pieces present bind; it cannot show that a piece which would contradict them was left out, except where the witness's receipts show a longer history than the log carried (TRUNCATED) or a different one (FAIL).
  - L12: The principal key in a minimal instruction is bound to no person, account or payer; the bundle shows that the holder of that key signed the instruction.
  - L14: Headless Oracle operates both the gate whose key signed this log and the witness, so the log and the witness receipt are statements by one party.
  - L24: v0.10. For a card payment, the payment proof is the card network's authorization record, which the issuer holds; this bundle neither carries nor verifies it. What this verdict shows is whether the decision and the order the gate recorded were witnessed before the charge's authorization time as stated, and whether that order matches the stated charge: the stated charge and its time are the statements of the person running the verifier, taken from the processor's records.
  - L25: v0.10. The committed order is the agent's statement at decision time, as the gate recorded it: its merchant, items, prices, refundability, dates and places are what the agent's call named. The bundle does not show that the merchant fulfilled that order, that the charge was for it beyond the fields compared, or that an item's attributes are true.
- **And:** The request, the consent references and any stated charge are the provider's statements, carried as supplied.
- **An `issuer-pack/2` pack adds:**
  - grant 1: A grant shows that a platform's key vouched for an agent identifier at that time. It does not show that the agent's owner or the customer consented to the purchase: the instruction carries that.
  - grant 2: Draft -02 of the Workload Authorization Grant defines no revocation. The pack cannot show that the platform had not withdrawn the agent when the gate decided.
  - grant 3: A grant's scope is what the platform asserted in it. It is not what any authorization server granted.
  - grant 4: Who controls an issuer key is the provider's statement in grants/issuers.json, unless the person checking the pack pins the key's thumbprint with --expect-grant-issuer-thumbprint.
  - grant 5: Replay is an open issue in draft -02. The gate counts a grant's reuse within a session but does not refuse it, so one grant can stand behind several decisions.
  - grant 6: The agent is the pair of the grant's iss and sub, never sub alone. The grant's nickname is never read.
  - grant 7: A provider holds the key that signs the pack, so it could take the grants out and label the pack issuer-pack/1. The receipts in the chain still name each grant, so this checker fails such a pack; a checker built from earlier code does not look, and could read it as OK.
  - grant 8: The refusal to pack an unexpired grant reads the pack's creation time, which is the generator's clock or the --now the person building the pack gives. It protects the provider from handing out a live credential by mistake; it is not a check a reader of the pack can rely on.
  - policy digest: Each chain's policy digest state is recomputed from the chain. Purchase-check receipts carry no gate.policy_digest, so for them the state reads absent. Absent is not a pass: it shows only that no receipt names a policy.
- **An `issuer-pack/3` pack adds, after grant 8:**
  - grant 9: A key history shows which keys an observer saw at the grant issuer's key location (or in the provider's registered set for that issuer) when it looked, signed by the observer's key and sent to a witness. It does not show that the platform controlled a key, or anything between two observations. That the location is the platform's rests on grants/issuers.json: the checker ties a history of a URL to the issuer only when it is the jwks_url that file gives for the issuer, and that is the provider's statement unless the URL has the same origin as the issuer identifier. The checker reads the observer's key as carried unless the person checking pins it with --expect-key-history-observer, and asks the witness for every receipt only with --key-history-witness.

The PDF's first screen holds purchase-check limits 2, 1, 6 and 7, then L1, L9, L3 and that last sentence; an `issuer-pack/2` pack's also holds grant 1 and grant 2, and an `issuer-pack/3` pack's grant 9 after them.

## Issuer records (KYAPay Section 5)

Draft-skyfire-oauth-kyapay-token-04 Section 5 says a KYAPay token issuer
"MUST keep" verification, authorization and issuance records, to "support
audit, dispute resolution"; it asks for no tamper evidence. The
`@headlessoracle/chirindo/issuer-records` export makes those records
tamper-evident to a bank, merchant or court with no record leaving the
issuer: each record goes into a signed hash chain on the issuer's machine as
a salted commitment, the chain head is checkpointed to one or more witnesses,
and `prove({ iss, jti })` builds a proof for one token that
`chirindo issuer-proof-check` checks (VERDICT OK, FAIL or NOT-VERIFIED).
This is not issuer-pack above, which answers a card issuer's request about
one customer. A runnable demo against the live witness, with its measured
output and its limits, is in
[`examples/kyapay-issuer-records/`](examples/kyapay-issuer-records/README.md).
Skyfire has not reviewed or endorsed it.

## Run your own witness

Every witness receipt so far comes from one operator: Headless Oracle's
hosted witness at `api.headlessoracle.com`. An issuer who uses it alone
depends on Headless Oracle being honest and available. `chirindo
witness-serve` removes that dependence: it is a small reference witness,
open source in this repository (`src/reference-witness/`), that anyone can
run. It speaks the same protocol the chirindo witness client already uses
(`POST` and `GET /v1/witness/checkpoints`, `GET /v5/keys`, WITNESS_SPEC v0.5
sections 2 to 4, and for witness logs the one-history rule and the list of key changes of
[`witness-log-1.md`](docs/spec/witness-log-1.md) sections 2.1 and 6, but no Bitcoin batches), so a second party, such as the issuer's bank or its
auditor, can run one and the issuer can require both.

Run it with one command:

```
npx -y @headlessoracle/chirindo witness-serve --port 8787 --data ./witness-data --name witness.yourbank.example
```

This command needs version 0.8.0 or later.

On first start it makes its own Ed25519 signing key in `./witness-data`,
fixes its name, and prints one line naming its URL, key id and public key.
`witness-data/witness-key.jwk` is the public key with its key id: that file
is what the witness operator hands to issuers and verifiers.
`witness-data/witness-key.private.jwk` never leaves the machine. Receipts are
kept in `witness-data/receipts.ndjson`, append-only. After a change of its key
`witness-data/handovers.json` holds the signed statements
(`witness.key-handover/1`), a JSON list, oldest first; it won't start with a key
that the last of them doesn't name. It listens on
127.0.0.1; to serve other parties, put it behind https (clients accept plain
http only on loopback). A Cloudflare Worker version with a D1 store is in
[`examples/reference-witness-worker/`](examples/reference-witness-worker/README.md).

The issuer adds it as a second witness and requires both:

```js
import { openIssuerRecords } from "@headlessoracle/chirindo/issuer-records";

const records = openIssuerRecords({
  dir: "./issuer-records",
  issuer: "https://issuer.example/pay_token_issuer",
  witnesses: [
    { baseUrl: "https://api.headlessoracle.com", name: "headlessoracle.com", pinnedKey: "<Headless Oracle key hex>" },
    { baseUrl: "https://witness.yourbank.example", name: "witness.yourbank.example", pinnedKey: "./witness-key.jwk" },
  ],
  require: 2,
});
```

Every checkpoint then goes to both witnesses, and a proof reads OK only when
both signed a head at or after the token's last record. A verifier checks it
the same way:

```
chirindo issuer-proof-check proof.json --require 2 \
  --witness-key <Headless Oracle key> --witness https://api.headlessoracle.com --witness-name headlessoracle.com \
  --witness-key ./witness-key.jwk --witness https://witness.yourbank.example --witness-name witness.yourbank.example
```

If one witness is down when a checkpoint is sent, the proof for records
after its last receipt reads NOT-VERIFIED, naming how many of the required
witnesses covered them, until that witness is back and the next checkpoint
reaches it. `test/reference-witness-interop.test.ts` runs exactly this with
two reference witnesses and the unchanged adapter and verifier.

What a second witness protects against: with two witnesses required, no
single witness operator, Headless Oracle included, decides the result alone.
If one drops receipts from a query, loses stored rows, goes offline or has
its signing key stolen, the other's own signed receipts still have to cover
the chain, and the verifier reads both witnesses online, so a receipt either
one holds for a different head shows as a fork. To rewrite history, or cut
off its tail, after a checkpoint without being caught, the issuer would need
both witnesses to go along.

What it does not protect against: a witness only ever sees the checkpoints
an issuer sends it, so it cannot see records the issuer never wrote, never
checkpointed, or wrote under a session or key it never presents. Two
witnesses run by the same party, or a second witness that shares its key or
its store with the first, add nothing. And like Headless Oracle's witness, a
reference witness attests only that it received a checkpoint signed by a key
at a time; it does not attest who owns the key or that the records are true.

This reference witness has no accounts, quotas or rate limits (a request
with an `Authorization` header is refused, so a key meant for another
witness is never accepted by mistake), and it verifies Ed25519 with the
platform's WebCrypto, which may accept a small-order public key that strict
RFC 8032 verification refuses. `GET /v1/witness/spec` on a running witness
lists these differences.

## Issuer key-set history

A token kept for a dispute is verified months later against the issuer's
key. draft-skyfire-oauth-using-kyapay-tokens-03 Section 8.10 says only that
issuers "SHOULD retain superseded verification keys in their JWK Set for at
least the maximum token lifetime after rotation", and Verifiable Intent
v0.1-draft calls the issuer's JWKS endpoint "the root of trust for all L1
verification". Nothing outside the issuer shows which keys it published
when. The same export's `snapshotKeySet()` and `openKeyHistory()` record a
JWKS URL's public key set into the same witnessed chain when it changes (and
once a day when it does not), and `proveKey({ url, thumbprint, at })` builds
a proof that `chirindo key-history-check` checks: the key was, or was not, in
the set the URL served at the last observation at or before `at`, with the
next observation after it. It proves what the URL served when observed, not
that the issuer controlled the key, and nothing between two observations.
It shows publication, not validity: under Mastercard's Verifiable Intent,
removing a key from the JWKS revokes it, so "the key was published at time
T" does not mean "a token signed with that key is still valid". The record
types are this project's addition, not part of any draft. A demo with a
made-up issuer against the live witness is in
[`examples/kyapay-key-history/`](examples/kyapay-key-history/README.md).

Running it on a schedule: `scripts/key-history-job.mjs --phase observe`
records and sends nothing; the job then commits and pushes the history;
`--phase witness` then sends the heads to the witness, and the job pushes
the receipts. The push comes before the witness signs, so a failed push
never leaves the witness holding a head the repository does not have. The
example's README says why in full.

## Honesty about what `isError: true` does and doesn't do

MCP's spec describes tool execution errors this way:
> Tool Execution Errors contain actionable feedback that language models
> can use to self-correct and retry with adjusted parameters.

So `isError: true` blocks the *action* (we never forward to the
downstream) but does NOT block the *agent* — the LLM may retry. Each
retry is independently evaluated by the gate and will be denied again
if it matches policy. The destructive side-effect is prevented; the
agent's attempt count is not capped. Productization may want a stronger
"this conversation cannot perform this action" mechanism than per-call
denial (e.g. a session-scoped lockout, or a protocol-error escalation
after N denials).

## What the harness proves and what it does NOT

### Proves (from the test suite)

- The proxy correctly parses and mediates newline-delimited JSON-RPC
  per [MCP stdio transport spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio).
- On DENY, the downstream server **never receives the call** — proven by
  the in-memory test asserting a flag set on the fake downstream's
  data handler stays false, AND by the spawn test asserting the fake
  server's "DESTRUCTIVE delete tool ran" stderr line never appears.
- ALLOW + DENY + FAIL-CLOSED each emit a receipt with `gate` populated
  per the schema, including the continuity invariant
  `gate.request_commitment == record.request_commitment`.
- The recorder's `verify` accepts every produced chain unchanged, and
  catches a tampered receipt with the legible `request_commitment
  mismatch` reason.
- The OS-pipe path works (spawn integration test).
- `chirindo verify` (CLI e2e test) reports VALID on a fresh chain,
  TAMPERED on a mutated chain, and exit 2 on conflicting `--key` +
  `--jwks` — same vocabulary the recorder uses, because it is the
  recorder's verify engine wired into the chirindo binary.
- The strict-ingest gate fails closed at the JSON parse boundary: an
  integer token outside the IEEE-754 safe range (`unsafe_number`) or a
  repeated object member at any depth (`duplicate_member`) is rejected
  *before* it is hashed, so a non-recomputable input can never enter a
  receipt or pass verification. The gate sits on both the receipt-writing
  hash path and `chirindo verify`'s chain parse
  (`strict-json.test.ts`, `conformance-strict-parse.test.ts`).

### Also verified (beyond the unit suite)

- **Conformance corpus, three-way and enforced.** The canonicalization
  (RFC 8785 / JCS) and RFC 7638 key-binding vectors are verified
  byte-for-byte across three implementations — Chirindo's own, an
  independent RFC 8785 library (`@truestamp/canonify`), and the external
  vector author — and the strict-ingest reject vectors fail closed with
  the expected reason. The binary enforces the *same* canonicalization
  and strict-ingest the vectors check; it is not a separate reference
  implementation. (Harness: `conformance/verify-harness/`.) This is
  deliberately **not** the claim that a published package "passes a
  conformance suite". That claim requires a re-verification run against
  the published artifact, and no such run has been made. Published
  versions and their dates are listed on npm
  (https://www.npmjs.com/package/@headlessoracle/chirindo?activeTab=versions).
  From 0.5.1 on, each release is published from its tag, and the release
  notes record a file-by-file comparison of the published tarball with that
  tag. Everything above was verified against the source tree, not against
  the tarball the registry serves.
- **Live fetch/verify, end-to-end.** The verify path was exercised by
  hand against the live published JWKS over HTTPS, and all three verdicts
  behaved as specified: a well-formed chain resolved its key and returned
  `VALID`; a receipt whose committed `key_thumbprint` was altered returned
  `INVALID (key_binding_mismatch)`, rejected *before* the signature check;
  and a chain signed by a key the JWKS does not publish returned
  `UNVERIFIABLE (issuer_key_unresolvable)` with no silent fallback to a
  default key.

### Does NOT prove

- **The real client honors `isError: true` as a block in the agent
  loop** — for clients other than the ones already tested. Cursor's
  agent halts cleanly on a deny-shaped result (proven live, see
  `SPIKE_RESULT.md`); whether Claude Desktop and other MCP clients
  surface it the same way to the LLM must be confirmed per client.
- **COSE output mode.** Receipts are currently JSON/Ed25519/base64url.
  A COSE_Sign1 variant is the productization step for ecosystem
  interop.
- **Argument-level policy.** The current policy matches on tool name
  (+ optional server label) only. Production needs argument matchers
  (e.g. "deny `shell_exec` whose `command` starts with `rm`").
- **Per-action UI** — the proxy emits stderr logs and writes JSONL;
  Claude Desktop / Cursor will not surface "this action was gated" in
  any operator-visible way without further integration.

## License

Apache-2.0. See `LICENSE`, and `NOTICE` for the copyright notices.
