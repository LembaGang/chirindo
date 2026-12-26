# Keeping `witness --follow` running

`chirindo witness agent.log --follow` gives each new entry a receipt for as long as it runs. After a stop it
goes on where it was: the next receipt covers everything written in between.

**You may not need it.** A service that calls `openWitnessedLog`, or an agent that uses `chirindo witness mcp`,
gets the receipts itself.

## systemd

1. `npm install --global @headlessoracle/chirindo` (0.8.0 or later), and check with `which chirindo` that the path in
   [`chirindo-witness.service`](chirindo-witness.service) is right.
2. Put in the log's path, twice, and the user that writes the log. If your agents run as that user, they can read the log's key. To keep
   it from them, take a user of its own that may read the log: make it a folder of mode 700, put a link there
   (`ln -s /var/log/agent/agent.log agent.log`), and put in the link's path and that folder. In this set-up `record` and `successor`
   work as root only, since the user of the link may not write the log. Every file stays with the user it belongs to.
   Older files have to be named by hand in the command for whoever checks.
3. With an Evidence plan, put `CHIRINDO_WITNESS_ACCOUNT_KEY=<your key>` into a file that only this user can read, and add `EnvironmentFile=<that file>` to the unit.
4. `sudo cp chirindo-witness.service /etc/systemd/system/ && sudo systemctl enable --now chirindo-witness`
5. `journalctl -u chirindo-witness`, or `chirindo witness id <log>`, shows the log ID. Give it to whoever may need to check the log, today.

Let logrotate rename and not copy (`copytruncate` can lose lines, also without a word, and a check of the honest log can then read CHANGED), and see that its pattern leaves `agent.log.witness`
alone: `/var/log/agent/agent.log`, not `/var/log/agent/*`.

It starts again after a crash or a reboot. It does **not** start again when the log reads CHANGED or SHORTER, or
when it isn't certain which rotated files belong to it: then a person has to look. Set an alert on a failed unit
(`OnFailure=`), as for any service.

## Containers

[`Dockerfile`](Dockerfile) and [`compose.yaml`](compose.yaml): a container beside the agent's, on the same volume.

- The volume must last. It holds the log, its proof file `agent.log.witness` and, in `.witness/`, the log's key. If the
  volume is lost, the record can't go on under the same ID.
- Mount the folder and not the files one by one: a file that is mounted by itself can't be rotated, and its proof file and private folder stay in the container.
- One container doesn't see the other's processes. After a rotation let the agent reopen its log within five seconds: a line that it still writes to the old file later gets no receipt by itself.
- Both containers run under the same user number, and that user must own the volume's folder.
- Compose starts the container again whatever it says. Watch for `exited with code 10` or `11`: CHANGED and SHORTER.

## Two at once

A second `--follow` on the same log waits and takes over when the first one ends, so a restart may overlap and a
spare may stand by. On one machine that takes about a second; from another container or machine on the same
volume about ten, because it can't see whether the first is still alive.
`chirindo witness agent.log` beside a running one answers at once with what is covered.

## What was tried

On 23 December 2026, with the package built from this repository. Under systemd 255: the unit started, came back
after `kill -9` and gave the entry written meanwhile its receipt, stopped cleanly, and stayed down with exit 10
after an old entry was edited. On Docker 29: the image was built from this `Dockerfile`, one container took over
from another that was killed in 11 seconds, and ended with exit 10 after an edit. `compose.yaml` was only read by
`docker compose config`.
