# Code map

What each part of the repository does, file by file. For what the project is and how to try it, start with the
[README](../README.md).

The library reads two schemas. [SPEC.md](../SPEC.md) specifies schema 2: classes, a hidden first claim found only with
the event's claim key, and seats sold through a seat book. The library also still reads schema 1 (an event's slots
opened from a root the organiser publishes), which was never deployed; a schema 2 reader reads it as unsupported, and
its specification is in this repository's history (`git show ad6cb68:SPEC.md`).

The readers evaluate the batches they are given: which of them are final is the caller's business. The chain readers
(`src/chain/`) read at a finalised block (schema 1 can be asked for the latest one instead).

## `src/` - the library

TypeScript; runtime dependencies `@noble/hashes` and `@noble/curves` only.

**Formats**

| File | What it does |
|---|---|
| `slots.ts` | event key, slot secrets, slot tree and paths |
| `tags.ts` | holder and organiser tags |
| `entry.ts` | 160-byte entries (synthetic IV, keystream) |
| `eip712.ts`, `sig.ts` | signed types, strict EIP-2098 |
| `batch.ts` | 4,000-byte batches as Swarm chunks (BMT) |
| `stream.ts`, `records.ts` | the `acc` fingerprint; batch records and record pages |
| `stamp.ts` | timestamps |
| `qr.ts`, `base45.ts` | the ticket QR payload and its text form |
| `refuse.ts` | a signed refusal as bytes and QR text (PROVISIONAL) |

**Schema 2**

| File | What it does |
|---|---|
| `terms-v2.ts` | TermsV2 and its validity |
| `classes.ts` | the class table and its root |
| `claim.ts` | the hidden first claim, with `elligator.ts` and `x25519.ts` |
| `seatbook.ts`, `seat-sale.ts` | the seat book's bytes; a seat sale as a reader sees it |
| `reader-v2.ts` | the reader rule: hidden claims, seat sales, fetch by poster; resumable from a checkpoint |
| `checkpoint-v2.ts` | a door's checkpoint as bytes, sealed (AES-256-GCM under a key from a device-only secret and the claim secret), and the door file a door reopens from without the network (PROVISIONAL) |
| `door-v2.ts` | scanner checks for one lead device; `scanAndKeep` writes an admission before green is shown |

**The buyer's device**

| File | What it does |
|---|---|
| `witnessed.ts` | checks what a payment witness answered against the order and the terms |
| `order.ts` | pads an order with decoys, so its size shows only to within a step |

**Schema 1:** `terms.ts`, `reader.ts`, `checkpoint.ts` and `door.ts`.

**`chain/`** (entry point `receipt-pool/chain`) reads one event at one finalised block from two RPC operators, which must
agree byte for byte. Records and payloads may come from either, or any other source: they are checked against the head
and the roots. On schema 1 it resumes from a checkpoint.

On schema 2 (`seat-sync.ts`) it reads the batches of the keys the reader asks for, each key's records proven against
its own head, and a seat book's sales, proven against the book's head of the event's sales: only that head must agree
between the operators. It resumes from a checkpoint: each key's records from its own head there, the sales from the
head of sales there. One it cannot carry on from is read from the start (and says why); one the chain contradicts
fails.

## `poster/` - the posting service

Its own package; dependency `viem`. What an operator must run beside it is in [its README](../poster/README.md).

- **Taking entries.** From tills and, through an open endpoint, from holders. A till signs each request with its own key
  (the poster holds no till secret) and is sure of its share of each batch, so one till's flood holds no other back.
- **Posting.** A batch each timetable window and each booked slot, from keys in rotation, at times, fees and keys that
  never depend on what is queued but through the rate level (`schedule.ts`).
- **Rate levels** (`level.ts`, the rule as a pure function; `settleLevel` in `engine.ts`, what is counted). At a
  window's end, when more waits than the bookings and the present level clear in an hour, both sets go to 8, 64 or 512
  batches a window, full or not, and come down one level at a time after six hours.
- **Money** (`money.ts`). The gas keys' balances, read once a minute: a key running low and the last day's spend are
  alarms. Nothing stops by itself.
- **Losing nothing.** Every entry and every signed transaction is on disk (an fsynced journal) before it is
  acknowledged or sent. An entry leaves only when its batch is final, and goes back only when nothing can bring its
  batch back.
- **Standby mode.** Main and standby take turns decided from block times (SPEC §9): the main poster every window's
  first half, and the second half once its own batch landed in the first; the standby only the second half of a window
  with no main batch in it. So no window holds a batch of each. Each reads the batches of the two poster sets' keys and
  no others: an entry a batch of either set carries is not placed again, and a batch of any other key settles nothing.
- **Mirror mode.** Stores every final batch, junk included, on Swarm as the chunk it already is (`POST /chunks`, span
  and payload), and checks the address the Bee gives back against the stream's root. It never skips a batch whose
  payload it could not get. Record pages are not written yet.

## `contracts/` - Solidity, Foundry

The stream, the registry, the key store and the seat book (`SeatBook.sol`, DRAFT; `src/seatbook.ts` is its mirror).
Immutable, no admin. Terms and notes are kept as contract code.

- The build is pinned (`foundry.toml`, no metadata hash) and deployed by CREATE2, so the addresses follow from the build
  alone. `test/Build.t.sol` and `test/SeatBookBuild.t.sol` fail if the bytecode moves.
- The tests read `vectors/` and a fixture made by this library (`scripts/gen-contract-fixtures.ts`).
- The seat book's tests need the P-256 check at `0x100` and run under the `osaka` profile. Under the default one they
  are skipped, and say so.
- `test/SeatBookGas.t.sol` measures what its calls cost a sender (`npm run contracts:gas`).

## `vectors/`, `py/` and `scripts/`

- `vectors/` - test vectors (JSON), pinned by `npm run vectors:check`. A format marked PROVISIONAL in the spec may still
  change, and its vectors with it. Every key in them is a TEST key derived from a public label.
- `py/` - a second reader in Python, standard library only, written from the format text and the vectors without this
  library's code: schema 1 (`read.py`) and schema 2 with seat sales (`read_v2.py`).
- `scripts/gen-vectors.ts` - regenerates the vectors; refuses to write a reader or door case whose result differs from
  its hand-written expectation (`scripts/lib/*-cases.ts`).
- `scripts/differential.ts` - random streams read by both readers; every output must agree.
  `scripts/differential-v2.ts` does the same on schema 2, holds each kind of verdict to a minimum count, and checks that
  a read never changes its mind: a stream cut at an earlier block judges every sale as the whole does.
- `scripts/bee-check.ts` - stores the vectors' chunks on a local test Bee and compares addresses (run against a Bee
  with API 7.3.0 on an fdp-play cluster: all four addresses match and read back; `npm test` checks the same addresses
  against Swarm's own JavaScript library).

## Every check

```
npm run check              # types
npm test                   # cross-checks (viem, Swarm BMT), properties, vector runner, freshness
npm run example            # one ticket's life, in memory
npm run vectors:check      # the vector files match the generator
npm run test:python        # the Python reader against the vectors
npm run differential -- --streams 300 --seed 1
npm run differential:v2    # schema 2: 300 streams, both readers, with seat sales
npm run fixtures:contracts:check   # the contracts' fixtures match the generator
npm run bee-check -- --bee http://127.0.0.1:11633 --batch <batch id>   # local test cluster only
npm run contracts:test     # the contracts; the seat book's tests are skipped here, and say so
npm run contracts:test:osaka  # the same under the osaka EVM, which has the P-256 check: includes the seat book
npm run contracts:gas      # what each seat book call costs a sender, one transaction at a time
npm run test:chain         # the chain reader against local anvil chains (needs anvil and forge)
cd poster && npm install && npm run check && npm test && npm run test:chain   # the poster, alone and against anvil
```

The tests need Node 22 or later. The library itself runs on 20.19. The contracts were measured and pinned with Foundry
1.5.1.

## Deploying the contracts

To a test chain only, for now: nothing here is audited, and a deployed contract cannot be changed.

```
cd contracts
forge script script/Deploy.s.sol --rpc-url <rpc>                         # a simulation: says what is missing
forge script script/Deploy.s.sol --rpc-url <rpc> --broadcast --account <a forge keystore account>
forge script script/Deploy.s.sol --rpc-url <rpc>                         # the check: all four "already there, skipped"
```

The chain needs the CREATE2 factory at `0x4e59b44847b379578588920cA78FbF26c0B4956C`, an EVM of Prague's level and, for
the seat book, the P-256 check at `0x100`. Use the default profile, which is the pinned build; `osaka` and `gas` are
for tests. The addresses follow from the build and the salt, so they are the same on every such chain. The script
sends only what is missing, and refuses before sending anything if other code is at one of the four addresses. Its own
final checks run in forge's simulation: the third command is the one that reads the chain.
