# Receipt Pool

A privacy pool for tickets: a shared public stream of sealed, fixed-size entries in which a
ticket's sale, gift, return, void and reissue are recorded without revealing which event an entry
is for, whether it is real, or how many tickets were sold. Supply is fixed in public when an event
is created. The holder keeps the ticket; the chain keeps fingerprints. No proof system, no trusted
setup, no pairing curve: keccak-256, secp256k1 signatures and domain-separated hashing only.

This repository is the reference library and the frozen test vectors for v1. Status: pre-release.
Formats are firm in shape and freeze with these vectors. The specification is [SPEC.md](SPEC.md).
Not audited; there are no contracts yet. The reader takes slot openings already checked against the event's
root and evaluates the batches it is given: which of them are final is the caller's business.

## Layout

- `SPEC.md` - the v1 specification: formats, contracts, the reader rule, the door
- `src/` - the library (TypeScript, runtime dependencies `@noble/hashes` and `@noble/curves` only)
  - `slots.ts` event key, slot secrets, slot tree and paths · `tags.ts` holder and organiser tags
  - `entry.ts` 160-byte entries (synthetic IV, keystream) · `eip712.ts`, `sig.ts` signed types, strict EIP-2098
  - `terms.ts` TermsV1 canonical encoding, schema from raw bytes, validity
  - `batch.ts` 4,000-byte batches as Swarm chunks (BMT) · `stream.ts` the `acc` fingerprint · `stamp.ts` timestamps
  - `qr.ts` the ticket QR payload, `base45.ts` its text form · `records.ts` batch records and record pages
  - `reader.ts` the reader rule, resumable · `checkpoint.ts` a reader's state as bytes · `door.ts` scanner checks
    for one lead device
  - `chain/` (entry point `receipt-pool/chain`) reads one event at one finalised block from two RPC operators,
    which must agree byte for byte; records and payloads from either, or any other source, checked against the
    head and the roots; resumes from a checkpoint
- `poster/` - a poster (its own package; dependency `viem`). Takes entries from tills and, through an open
  endpoint, from holders; a till signs each request with its own key (the poster holds no till secret) and
  is sure of its share of each batch, so one till's flood holds no other back; posts a batch each timetable window and each booked slot, from keys in rotation, at
  times, fees and keys that never depend on what is queued. Every entry and every signed transaction is on disk
  (an fsynced journal) before it is acknowledged or sent; an entry leaves only when its batch is final, and goes
  back only when nothing can bring its batch back. A standby mode takes over when the main poster's keys fall
  silent (§9), with the same handover rule on both sides. A mirror mode stores every final batch, junk included,
  on Swarm as the chunk it already is (`POST /chunks`, span and payload) and checks the address the Bee gives back
  against the stream's root; it never skips a batch whose payload it could not get. Record pages are not written yet.
- `contracts/` - the stream, the registry and the key store (Solidity, Foundry; immutable, no admin). Terms and
  notes are kept as contract code. A pinned build (`foundry.toml`, no metadata hash) and a CREATE2 deploy script,
  so the addresses follow from the build alone; `test/Build.t.sol` fails if the bytecode moves. The tests read
  `vectors/` and a fixture made by this library (`scripts/gen-contract-fixtures.ts`). Also the seat book
  (`SeatBook.sol`, DRAFT: not in the deploy script yet; `src/seatbook.ts` is its mirror), whose tests need the
  P-256 check at 0x100 and run under the `osaka` profile; `test/SeatBookBuild.t.sol` pins its build under both.
- `vectors/` - frozen test vectors (JSON). Every key in them is a TEST key derived from a public label.
- `scripts/gen-vectors.ts` - regenerates the vectors; refuses to write a reader or door case whose
  result differs from its hand-written expectation (`scripts/lib/*-cases.ts`).
- `py/` - a second reader in Python, standard library only, written from the format text and the vectors
  without this library's code.
- `scripts/differential.ts` - random streams read by both readers; every output must agree.
- `scripts/bee-check.ts` - stores the vectors' chunks on a local test Bee and compares addresses (run against a
  Bee with API 7.3.0 on an fdp-play cluster: all four addresses match and read back; `npm test` checks the same
  addresses against Swarm's own JavaScript library).

## Use

```
npm install
npm test                   # cross-checks (viem, Swarm BMT), properties, vector runner, freshness
npm run vectors:check      # the vector files match the generator
npm run test:python        # the Python reader against the vectors
npm run differential -- --streams 300 --seed 1
npm run bee-check -- --bee http://127.0.0.1:11633 --batch <batch id>   # local test cluster only
npm run contracts:test     # the contracts (Foundry); the seat book's tests are skipped here, and say so
npm run contracts:test:osaka  # the same under the osaka EVM, which has the P-256 check: includes the seat book
npm run test:chain         # the chain reader against local anvil chains (needs anvil and forge)
cd poster && npm install && npm test && npm run test:chain   # the poster, alone and against anvil
```

Writing another implementation: start from `test/vectors.test.ts`, which reads only `vectors/`;
`vectors/README.md` describes the files.

## License

MIT - see [LICENSE](LICENSE).
