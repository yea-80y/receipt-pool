# Contributing

Receipt Pool is pre-release, and this is the best time to disagree with it: nothing is frozen yet. Questions count. If
something in the spec took you three readings, that is worth an issue too.

## What helps most right now

- **Breaking the privacy.** Can you link an entry to an event, a buyer or another entry from public data? The claims
  are in [SPEC.md §12](SPEC.md#12-privacy---who-learns-what-informative).
- **Breaking the reader rule (§6).** Find a stream that two honest readers would judge differently, or a ticket that
  should be refused and isn't.
- **Reading the contracts**, above all `SeatBook.sol`, the newest and the only one still a draft. A deployed contract
  can't be changed, so a mistake is cheap to fix now and not later.
- **A reader in another language.** Start from `test/vectors.test.ts` and `vectors/`. Tell us where the spec was not
  enough on its own.

If what you found could let someone in without a ticket, take or block someone's ticket, or link a ticket to a person
or an event, please report it privately: see [SECURITY.md](SECURITY.md).

## Sending a change

1. For anything bigger than a small fix, open an issue first, so nobody writes something that can't be merged.
2. Add a test that fails without your change.
3. Run `npm run check` and `npm test`. For the contracts, `npm run contracts:test:osaka`; for the poster, `npm run check`
   and `npm test` in `poster/`.
4. The bytes are pinned. If a vector file or a contract's bytecode changes, say in the pull request why it has to.

The library has two runtime dependencies, `@noble/hashes` and `@noble/curves`, and we'd like to keep it that way.

By contributing, you agree that your work is under the [MIT license](LICENSE).
