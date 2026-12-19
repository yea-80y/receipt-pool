# Poster: what an operator must run

```
npm install
npm start -- <config.json>        # node --import tsx src/main.ts <config.json>
```

Beside the program, three things are the operator's:

- **A supervisor that restarts it at once.** A tick cut at its deadline that has not ended 2 s later ends the
  program with exit code 1 and the line `a cut tick did not end within 2000 ms: exiting; ...`. Nothing is sent
  while it is down; a restart replays the journal and starts with the clock's cancels. Exit code 0 is a stop
  (SIGINT or SIGTERM); restart on every other exit. With systemd: `Restart=on-failure` and `RestartSec=0`, and
  `StartLimitIntervalSec=0` under `[Unit]`, or it gives up after 5 starts in 10 s.
- **A watchdog outside the process.** Every timer of the program, the tick's deadline included, runs on its one
  thread: a thread held (a hung disk, a paused machine) holds the deadline too, so nothing inside the program cuts
  that tick. It says so only afterwards (`slow: the program's one thread was held for ... ms`). While it ticks it
  prints `last minute: ...` once a minute: alarm when that line is late.
- **The send operator up first.** The start asks only the send operator: that it does not show its pool, then the
  gas keys' nonces. Until it answers, the program prints `start: ...: no answer from the send operator ...; asking
  again` each tick and opens no inbox. The reading operators are first asked by the first tick.
