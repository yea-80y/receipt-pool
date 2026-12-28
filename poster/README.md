# Poster: what an operator must run

```
npm install
npm start -- <config.json>        # node --import tsx src/main.ts <config.json>
```

Beside the program, three things are the operator's:

- **A supervisor that restarts it at once.** A tick cut at its deadline that has not ended 2 s later ends the
  program with exit code 1 and the line `a cut tick did not end within 2000 ms: exiting; ...`. So does a write to the
  journal that failed (`the journal could not be written, ...: exiting; ...`): a post's cancel is written before it is
  sent, so the program could cancel nothing more. Alarm on that line: with the disk full, every restart ends the same
  way. Nothing is sent while it is down; a restart replays the journal and starts with the clock's cancels. Exit code 0 is a stop
  (SIGINT or SIGTERM). Exit code 2 is a refused start, its line on stderr beginning `refused to start:`: its
  configuration or key files, its journal against the chain (a gas key that has sent what the journal does not
  hold), a journal with a record of a kind it does not know (a newer program wrote it), an inbox port another program holds, or a send operator that shows its pool. The same start is refused
  again, so it must not be restarted: a person must look. What the send operator answers at the start never ends
  it (below). Restart on every other exit. With systemd:
  `Restart=on-failure`, `RestartSec=0`, `RestartForceExitStatus=SIGHUP` (one sent in the first moments of a start ends
  the program, and systemd takes that for a clean stop) and `RestartPreventExitStatus=2`, and `StartLimitIntervalSec=0` under
  `[Unit]`, or it gives up after 5 starts in 10 s. The code is the main process's: `npm start` passes it on.
- **A watchdog outside the process.** Every timer of the program, the tick's deadline included, runs on its one
  thread: a thread held (a hung disk, a paused machine) holds the deadline too, so nothing inside the program cuts
  that tick. It says so only afterwards (`slow: the program's one thread was held for ... ms`). While it ticks it
  prints `last minute: ...` once a minute: alarm when that line is late.
- **The send operator up first.** The start asks only the send operator: that it does not show its pool, then the
  gas keys' nonces. Until it answers them, the program asks again each tick and opens no inbox, printing `start:
  ...: no answer from the send operator ...; asking again`, or, when the operator answered with an error of its own
  (its rate limit, a node behind), `start: ...: the send operator answered: <its words>; asking again`. Neither ends
  the program. The reading operators are first asked by the first tick.

## On-sales and rushes

- **Main and standby take the same** `schedule`, `levels`, `tills`, `spareToTills` and `inbox.bookedPlacesPerTicket`
  (default 3). With different ones the two sets come to different levels, or post different numbers for one booking.
- **A till books an on-sale with both sets**, well over an hour ahead (`POST /v1/booking`,
  `{"start": <unix seconds>, "supply": <tickets>, "ref": "<the till's own name for it>"}`), and sends it again until each
  answers 200: the same ref with the same start and supply is the same booking, however late it is sent again. An entry
  too goes to both sets until each has it: one that reached a single set can hold that set's level up alone.
- **`highestLevel`** (default 2) is the most the poster speeds up by itself: 1, 8, 64 or 512 batches a window for 0 to 3.
  Level 3 has run for an hour on Base Sepolia with one set, not yet with a main and a standby. The setting is read
  again from the configuration on SIGHUP, and is the only one that is: lowered, the level comes down with the next tick.
  Change it on both sets.
- **Keys: twelve a set for level 3.** Twelve land 2.0 to 2.35 batches a second, eight 1.3 to 1.6 (Base Sepolia, and a local
  chain given Base's block times). A turn begins only once the safe block is in the window, 1 to 4 minutes late, so 512
  batches must fit in what is left: twelve keys sent all 512 in each of six windows in a row, eight missed one window in
  six. With an operator two blocks behind twelve landed 2.15 a second and all 512, eight half as many as without.
  `schedule.perSecond` (default 2) is the pace of booked and level batches together; above what the keys land, batches
  only wait for a key. Those runs of twelve keys had it at 4, so that the keys set the pace: at 2, a turn that begins
  4 minutes late has reckoned room for all 512 with half a minute to spare, not yet measured. A key can't be added for an event that is already running, so list the keys you may want in the
  event's terms from the start.
- **A machine to itself at level 3.** Short of memory or beside heavy work the same twelve keys fell to 1.2 a second.
- **Money.** Every batch costs, full or not, and a level is held for six hours. Once a minute the program reads what the
  gas keys hold and prints `gas key low: ...` (`alarms.gasKeyLowWei`, default 200 posts at the fee ceiling) and
  `spend: ...` for the last 24 hours (`alarms.daySpendWei`, default 0.005 ETH). It never stops by itself. It reads
  balances at the safe block, so a key topped up in the last few minutes still shows what it held before.
- **A restart in a rush** loses no entry. Posts landed but not yet at the safe block when it starts get a cancel once
  their margin has passed, and so do later posts of the same keys: at most a few posts a key go out again.
- **Other lines to alarm on:** `level: from ... to ...`, `level short: ...` (a window whose batches did not all go out),
  `journal: ...` (a restart will take half a minute or more). None says how much is waiting.
