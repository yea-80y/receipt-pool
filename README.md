# Receipt Pool

[![tests](https://github.com/yea-80y/receipt-pool/actions/workflows/tests.yml/badge.svg)](https://github.com/yea-80y/receipt-pool/actions/workflows/tests.yml)

**A privacy pool for tickets.** Tickets live on a public chain, so a door can check one without asking anybody's
server. The personal part is sealed, so the public can't see who bought a ticket or who they passed it on to.

> **Pre-release, not audited.** Nothing is frozen and the contracts are for test chains only. Please don't use it for
> real tickets yet. We'd love you to read it, run it and [tell us what's wrong](CONTRIBUTING.md).

## The problem

Selling tickets today means trusting one company's database: it decides who gets in, and it knows everyone who
bought. Putting tickets on a chain fixes the first part and makes the second worse: now everybody can watch each sale,
each transfer and each wallet.

Receipt Pool keeps the good half of both:

| | A ticket company | Ordinary tickets on a chain | Receipt Pool |
|---|---|---|---|
| Who bought a ticket | the company knows | anyone can see the wallet | hidden from the public |
| Who it was passed on to | the company knows | anyone can see the wallet | hidden from the public |
| How many have sold | the company knows | anyone can count them | hidden from the public, except for seated events |
| What the door relies on | the company's server | the chain | the chain |

The organiser still sees their own event, and whoever takes a payment still sees that sale.
[Who can see what](#who-can-see-what) has the detail.

## How it works

```mermaid
flowchart LR
  O[Organiser] -- "PUBLIC: event and total tickets" --> R[(Registry)]
  B[Buyer's phone] -- "order, with a random-looking tag" --> W[Payment witness]
  W -- "signs: paid, slot 42" --> B
  B -- "SEALED: the sale" --> P[Poster]
  P -- "SEALED: 25 entries a batch, real and filler" --> S[(Stream)]
  B -- "QR code" --> D[Door phone]
  S --> D
  R --> D
```

Anyone can see that an event exists and how many tickets it has in total. The public can't see who bought them or,
unless the event is seated, how many have sold.

1. **The organiser registers an event** with a fixed number of tickets. The supply is public and can never grow, so an
   event can't be oversold.
2. **The buyer's phone makes the ticket's secret.** Whoever takes the payment signs "paid" for one numbered slot. They
   never learn the secret, so they can't follow the ticket afterwards.
3. **The sale becomes a sealed 160-byte entry.** A gift, return, void or reissue is one too, and they all look alike.
4. **A poster sends entries to the chain in batches of 25** on a timetable, filling the empty places with random
   bytes. Without an event's key, nobody can tell an entry from filler.
5. **The door reads the chain and decides for itself.** It holds the event's key, so it finds the event's own entries.
   Once it has synced it works offline.

There is no zero-knowledge proof system, trusted setup or token. It is built from hashes, ordinary signatures and one
key agreement: keccak-256, secp256k1, P-256 and X25519.

**Seated events are different.** Their seats are sold through a contract that checks each sale itself, so the public
can see which seats are sold and when, but not who bought them or where they go next.

## Try it

You need Node 22 or later. Nothing here touches a real chain.

```
git clone https://github.com/yea-80y/receipt-pool.git
cd receipt-pool
npm install
npm run example
```

That runs one ticket's life in memory, from sale to door to gift ([`examples/one-ticket.ts`](examples/one-ticket.ts)):

```
Alice, before her entry is on the stream         admit (by-promise)
Alice, once it is                                admit (on-chain)
the same code again                              refuse (already-in)
a code Bob made up                               refuse (another-owner)
after the gift: Alice's old code                 refuse (another-owner)
after the gift: Bob's code                       admit (on-chain)
```

The heart of it, from that file. The buyer's phone seals the sale, and the door reads the stream and scans the code:

```ts
import { DoorV2, buildDoorViewV2, sealClaim, startClaim } from "receipt-pool";

// On the buyer's phone: a fresh secret. Only the tag is sent with the order.
const claim = startClaim();
// ...the witness signs `paid` for that tag, and the phone checks it with checkWitnessed...
const sealed = sealClaim(ctx, claimKey.public, claim.secret, paid, paidSignature);
// sealed.entry goes to a poster. sealed.ticketSecret stays on the phone.

// On the door phone: what the chain said at one block, read with the event's claim key.
const door = new DoorV2(buildDoorViewV2(pins, sync, claimKey.secret));
const verdict = door.scan(qrBytes, deviceTime); // { result: "admit", reason: "on-chain", slot: 42, ... }
```

A real door uses `scanAndKeep`, which saves the admission before it shows green. The package isn't on npm yet.

## What works today

| | |
|---|---|
| Specification | Written: [SPEC.md](SPEC.md). Numbers marked (P) and formats marked PROVISIONAL may still change |
| TypeScript library | Built: sealing, reading, the door, and syncing from two chain operators that must agree |
| Second reader, in Python | Built separately from the spec; both readers must agree on every test vector and on random streams |
| Contracts | Built: stream, registry, key store. The seat book is a draft. All immutable, with no admin and no funds held |
| Poster | Built: main, standby and mirror modes |
| Rushes (bookings and rate levels) | Built: the poster speeds up in public steps of eight. Run on Base Sepolia, an hour of it at the top level; **not yet on Base** |
| Hiding who sends (passes) | Designed, **not built** |
| Several door phones for one event | Sketched, **not built**. Today one phone scans |
| Buyer and door apps | Not in this repository |
| Audit | **None yet** |

## Who can see what

| Who | Can see | Can't see |
|---|---|---|
| The public | that an event exists and its supply; that batches are posted | which entries are real, how many tickets sold (unseated events), who bought, who gave one to whom |
| The public, seated events | also which seats are sold, and when | who bought them, or any later transfer |
| Whoever takes the payment | the sales it signs | where a ticket goes afterwards |
| The poster | sealed entries as they arrive | what is in them; it can't forge, change or take a ticket |
| The organiser and its door | everything about their own event, by address | any other event |

This is the short version. [SPEC.md §12](SPEC.md#12-privacy---who-learns-what-informative) has the full table and says
plainly where the limits are.

## Find your way around

| Path | What's there |
|---|---|
| [`SPEC.md`](SPEC.md) | the specification; start with §1 and §2 |
| [`examples/`](examples/) | the example above |
| [`src/`](src/) | the TypeScript library; `receipt-pool/chain` is the part that reads a chain |
| [`contracts/`](contracts/) | the Solidity contracts and their tests (Foundry) |
| [`poster/`](poster/) | the posting service, with its [operator's guide](poster/README.md) |
| [`vectors/`](vectors/) | the test vectors, described in [their own README](vectors/README.md) |
| [`py/`](py/) | the Python reader, standard library only |
| [`docs/CODE_MAP.md`](docs/CODE_MAP.md) | what each file does, in detail |

**Writing it in another language?** Start from [`test/vectors.test.ts`](test/vectors.test.ts), which reads only
`vectors/`. If your version agrees with every vector, it reads tickets the way this one does.

## Run the tests

```
npm test                      # the library: vectors, properties, cross-checks against viem and Swarm's own library
npm run test:python           # the Python reader against the same vectors
npm run differential:v2       # random streams through both readers, which must agree
```

The contracts and the chain tests also need [Foundry](https://getfoundry.sh) 1.5.1:

```
git submodule update --init   # forge-std
npm run contracts:test:osaka  # every contract test, the seat book's included
npm run test:chain            # the chain reader against local chains
cd poster && npm install && npm test && npm run test:chain
```

The full suites take several minutes. The [tests workflow](.github/workflows/tests.yml) runs them on every push and
pull request. [docs/CODE_MAP.md](docs/CODE_MAP.md) lists the other checks and how to deploy to a test chain.

## Help us find what's wrong

- **A question, an idea or a bug:** [open an issue](https://github.com/yea-80y/receipt-pool/issues). See
  [CONTRIBUTING.md](CONTRIBUTING.md) for what helps most right now.
- **A security problem:** please report it privately, as [SECURITY.md](SECURITY.md) explains.

## License

[MIT](LICENSE)
