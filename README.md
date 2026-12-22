# Receipt Pool

A privacy pool for tickets: a shared public stream of sealed, fixed-size entries in which a
ticket's sale, gift, return, void and reissue are recorded without revealing which event an entry
is for, whether it is real, or how many tickets were sold. Supply is fixed in public when an event
is created. The holder keeps the ticket; the chain keeps fingerprints. No proof system, no trusted
setup, no pairing curve: keccak-256, secp256k1 signatures, X25519 key agreement (schema 2's claim key),
P-256 signatures (a seat buyer's key, checked by the chain's P-256 precompile) and domain-separated hashing.

This repository is the reference library and the test vectors. Status: pre-release, not audited, nothing frozen.
[SPEC.md](SPEC.md) specifies schema 2: classes, a hidden first claim found only with the event's claim key, and
seats sold through a seat book. The library also still reads schema 1 (an event's slots opened from a root the
organiser publishes), which was never deployed; a schema 2 reader reads it as unsupported, and its specification is
in this repository's history (`git show ad6cb68:SPEC.md`). The contracts are in
`contracts/` and run on local and test chains only. The readers evaluate the batches they are given: which of
them are final is the caller's business; the chain readers (`src/chain/`) read at a finalised block (schema 1
can be asked for the latest one instead).

## Layout

- `SPEC.md` - the schema 2 specification: formats, contracts (the seat book a DRAFT), the reader rule with seat
  sales and checkpoints, the door
- `src/` - the library (TypeScript, runtime dependencies `@noble/hashes` and `@noble/curves` only)
  - `slots.ts` event key, slot secrets, slot tree and paths · `tags.ts` holder and organiser tags
  - `entry.ts` 160-byte entries (synthetic IV, keystream) · `eip712.ts`, `sig.ts` signed types, strict EIP-2098
  - `terms.ts` TermsV1 canonical encoding, schema from raw bytes, validity
  - `batch.ts` 4,000-byte batches as Swarm chunks (BMT) · `stream.ts` the `acc` fingerprint · `stamp.ts` timestamps
  - `qr.ts` the ticket QR payload, `base45.ts` its text form · `records.ts` batch records and record pages
  - `reader.ts` the reader rule, resumable · `checkpoint.ts` a reader's state as bytes · `door.ts` scanner checks
    for one lead device
  - schema 2: `terms-v2.ts` TermsV2 and its validity · `classes.ts` the class table and its root ·
    `claim.ts` the hidden first claim, with `elligator.ts` and `x25519.ts` · `seatbook.ts` the seat book's bytes ·
    `seat-sale.ts` a seat sale as a reader sees it · `reader-v2.ts` the reader rule (hidden claims, seat sales,
    fetch by poster; resumable from a checkpoint) · `checkpoint-v2.ts` a door's checkpoint as bytes, sealed
    (AES-256-GCM under a key from a device-only secret and the claim secret), and the door file a door reopens from
    without the network (PROVISIONAL) · `door-v2.ts` scanner checks for one lead device; `scanAndKeep` writes an
    admission before green is shown · `refuse.ts` a signed refusal as bytes and QR text (PROVISIONAL)
  - the buyer's device: `witnessed.ts` checks what a payment witness answered against the order and the terms ·
    `order.ts` pads an order with decoys, so its size shows only to within a step
  - `chain/` (entry point `receipt-pool/chain`) reads one event at one finalised block from two RPC operators,
    which must agree byte for byte; records and payloads from either, or any other source, checked against the
    head and the roots; resumes from a checkpoint (schema 1). On schema 2 (`seat-sync.ts`) it reads the batches of
    the keys the reader asks for, each key's records proven against its own head, and a seat book's sales, proven
    against the book's head of the event's sales: only that head must agree between the operators. It resumes
    from a checkpoint: each key's records from its own head there, the sales from the head of sales there; one it
    cannot carry on from is read from the start (and says why), one the chain contradicts fails
- `poster/` - a poster (its own package; dependency `viem`). Takes entries from tills and, through an open
  endpoint, from holders; a till signs each request with its own key (the poster holds no till secret) and
  is sure of its share of each batch, so one till's flood holds no other back; posts a batch each timetable window and each booked slot, from keys in rotation, at
  times, fees and keys that never depend on what is queued. Every entry and every signed transaction is on disk
  (an fsynced journal) before it is acknowledged or sent; an entry leaves only when its batch is final, and goes
  back only when nothing can bring its batch back. A standby mode posts in turns decided from block times (§9): the
  main poster every window's first half, and the second half once its own batch landed in the first; the standby
  only the second half of a window with no main batch in it, so no window holds a batch of each. Each reads the
  batches of the two poster sets' keys and no others: an entry a batch of either set carries is not placed again,
  and a batch of any other key settles nothing. A mirror mode stores every final batch, junk included,
  on Swarm as the chunk it already is (`POST /chunks`, span and payload) and checks the address the Bee gives back
  against the stream's root; it never skips a batch whose payload it could not get. Record pages are not written yet.
- `contracts/` - the stream, the registry and the key store (Solidity, Foundry; immutable, no admin). Terms and
  notes are kept as contract code. A pinned build (`foundry.toml`, no metadata hash) and a CREATE2 deploy script,
  so the addresses follow from the build alone; `test/Build.t.sol` fails if the bytecode moves. The tests read
  `vectors/` and a fixture made by this library (`scripts/gen-contract-fixtures.ts`). Also the seat book
  (`SeatBook.sol`, DRAFT; `src/seatbook.ts` is its mirror), whose tests need the P-256 check at 0x100 and run under
  the `osaka` profile; `test/SeatBookBuild.t.sol` pins its build under both. `test/SeatBookGas.t.sol` measures what
  its calls cost a sender (`npm run contracts:gas`).
- `vectors/` - test vectors (JSON), pinned by `npm run vectors:check`; a format marked PROVISIONAL in the spec may
  still change, and its vectors with it. Every key in them is a TEST key derived from a public label.
- `scripts/gen-vectors.ts` - regenerates the vectors; refuses to write a reader or door case whose
  result differs from its hand-written expectation (`scripts/lib/*-cases.ts`).
- `py/` - a second reader in Python, standard library only, written from the format text and the vectors
  without this library's code: schema 1 (`read.py`) and schema 2 with seat sales (`read_v2.py`).
- `scripts/differential.ts` - random streams read by both readers; every output must agree.
  `scripts/differential-v2.ts` does the same on schema 2, holds each kind of verdict to a minimum count, and
  checks that a read never changes its mind: a stream cut at an earlier block judges every sale as the whole does.
- `scripts/bee-check.ts` - stores the vectors' chunks on a local test Bee and compares addresses (run against a
  Bee with API 7.3.0 on an fdp-play cluster: all four addresses match and read back; `npm test` checks the same
  addresses against Swarm's own JavaScript library).

## Use

Node 20.11 or later; the contracts need [Foundry](https://getfoundry.sh) (measured and pinned with 1.5.1).

```
git submodule update --init   # forge-std, for the contracts' tests: a plain clone leaves its folder empty
npm install
npm test                   # cross-checks (viem, Swarm BMT), properties, vector runner, freshness
npm run vectors:check      # the vector files match the generator
npm run test:python        # the Python reader against the vectors
npm run differential -- --streams 300 --seed 1
npm run differential:v2    # schema 2: 300 streams, both readers, with seat sales
npm run fixtures:contracts:check   # the contracts' fixtures match the generator
npm run bee-check -- --bee http://127.0.0.1:11633 --batch <batch id>   # local test cluster only
npm run contracts:test     # the contracts (Foundry); the seat book's tests are skipped here, and say so
npm run contracts:test:osaka  # the same under the osaka EVM, which has the P-256 check: includes the seat book
npm run contracts:gas      # what each seat book call costs a sender, one transaction at a time
npm run test:chain         # the chain reader against local anvil chains (needs anvil and forge)
cd poster && npm install && npm test && npm run test:chain   # the poster, alone and against anvil
```

Writing another implementation: start from `test/vectors.test.ts`, which reads only `vectors/`;
`vectors/README.md` describes the files.

### Deploying the contracts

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

## Security

See [SECURITY.md](SECURITY.md).

## License

MIT - see [LICENSE](LICENSE).
