# Receipt Pool - a privacy pool for tickets

Status: draft, pre-release, not audited. This text specifies terms schema 2. Schema 1 was never deployed, and a
schema 2 reader reads a schema 1 version as unsupported (§4.15); its text is in this repository's history
(`git show ad6cb68:SPEC.md`). The formats (§4), the contracts (§5) and the reader rule (§6) are firm in shape.
Numbers marked (P) are proposed and freeze with the test vectors in this repository; the contracts freeze at their
first deployment to a main network (immutable, no admin); one on a test chain may still be replaced by another build.
The seat book (§5.4) is a DRAFT: specified as built, it freezes after review.
Sections marked *informative* describe practice; the rest is normative. Practice marked *(not yet built)* has no
implementation in this repository.

## 1. What it is

One shared public stream of sealed, fixed-size entries. Every ticket sale, gift, return, void and reissue is a
160-byte entry, posted in 4,000-byte batches and mixed with filler. Without an event's keys nobody can tell which
event an entry is for, whether it is real, or when anything sold. Supply is fixed in public when an event is created
(N numbered slots and their classes), so overselling is impossible.

The buyer's device makes each ticket's secret; nobody hands it out. A witness signs "paid" for one slot and learns
nothing that lets it follow the ticket afterwards. The event's claim key finds the first claim of every slot, so the
organiser and its door devices read the whole event and nobody else does. Seated tickets are sold through a seat
book contract that checks every reservation and purchase itself; the pool then carries their gifts, returns, voids
and reissues like any other ticket.

There is no proof system, no trusted setup and no pairing curve: keccak-256, secp256k1 signatures, X25519 key
agreement written with Elligator 2, P-256 signatures (a seat buyer's one-time key, checked by the chain's P-256
check) and domain-separated hashing. Tickets are one profile; the formats fit any capped set of objects.

What stays visible, said plainly: a witness sees the sales it signs, and a seated event's seat map is public.

## 2. Principles

1. Unlink, don't shield. No per-event state on chain beyond the registry, the event's seat book record (if any) and
   its key store notes.
2. Supply = N numbered slots, fixed at creation. A ticket is a slot. A slot's class is fixed at creation (the class
   root).
3. Every ticket is checked by hashes and signatures. A proof may gate money or a move, never existence.
4. Keccak-256 with domain separation, and the event key in every per-event hash.
5. The stream runs at a published rate; it never fits the load. Filler is uniform random bytes, the same for every
   app.
6. Everything the reader rule reads is in chain state: the registry, the stream's records and payloads, and the seat
   book's sale records.
7. Contracts: no admin, no pause, no upgrade, no signatures in the registry. Anyone may post.
8. The door reads the chain: one signature checked against state the door worked out itself, one admission per
   slot. Nothing a third party sends a door can admit anyone; it can only make the door refuse.
9. Owners are plain keys. Readers use `ecrecover` only; a contract named as owner can never move or enter.
10. No service holds an owner key, an event's root secret or a ticket's secret. The buyer's device makes each
    ticket's secret.
11. One sale route per class. A class names the one route that can make its first claims (its pay mode); a first
    claim by any other route is ignored.
12. Which batches count for an event is the event's own rule (its posters, its issuer key, its ticket owners). The
    stream itself stays open to anyone.
13. A reader skips what it does not know and a door refuses what it cannot judge. An unknown terms schema, pay mode,
    claim-key type or poster kind makes the event or the class unsupported; a reader never guesses.
14. An operator can stop and nothing sold is lost: sold tickets still enter, and waiting entries can still be
    posted by whoever holds them.

## 3. Actors and keys

| Actor | Key | Holds / does |
|---|---|---|
| Account (organiser) | any address acting as `msg.sender` | registers, updates and cancels events; sets its issuer key; registers seat events |
| Issuer key | one per account (`setKey`, history kept) | may sign `Paid`, voids, reissues, promises and refusals; its batches always count for its own events |
| Claim key | per event, X25519, from k_E; public half in the terms | finds and opens first claims; derives every ticket secret of the event |
| Witness | per-event key named in the terms with a slot range | signs `Paid` for a slot of its range once, promises (epoch 0), refusals of its own promises; holds no ticket secret |
| Delegate | per-event key with VOID and/or REISSUE; notAfter read as at most version time + 400 days | refunds (void), returns and repairs (reissue); promises (epoch >= 1) and refusals |
| Buyer's device | a fresh X25519 key per ticket; the ticket's owner key | makes the hidden tag and the claim, derives the ticket secret b |
| Holder | a plain key, recommended one per ticket | b, the slot, the signed claim and the promise |
| Poster | a plain key named in the event's terms | signs or sends batches; holds nothing secret |
| Relayer | any plain key | sends a poster's signed batch and pays for it; no authority |
| Seat book witnesses | a pay witness and a pass witness per seat event, never the same key | pay: signs "this key has paid for these seats"; pass: rations reservations |
| Seat book controller | the organiser's account named at seat registration, or nobody | closes sales at once; replaces the witnesses after a notice |
| Lead door device | the organiser's own device, holding the claim secret | reads the chain, decides admissions |

## 4. Formats

### 4.1 Notation and domains

`H(...) = keccak256(abi.encode(...))` over 32-byte words: unsigned integers big-endian and right-aligned, addresses
right-aligned, bytes32 as they are. `DOM_x = keccak256("receipt-pool/v1/x")`; the prefix stays `v1` in every schema.
`chainId` is a uint256; `pool` is the stream contract's address; `registry` the registry's; a slot `i`, `n` and `v`
are uint32. A stream is named by chain id AND address: one build has one address on every chain, so every per-event
hash and every signature names both.

Domain names: `event-key`, `tag`, `org-tag`, `body-key`, `body-iv`, `body-ks`, `stamp-tag`, `stamp-key`, `stamp-ks`,
`class-root`, `claim-key`, `hc-key`, `hc-ks`, `hc-mac`, `hc-secret`, `sb-secret`, and the seat book's `sb-reserve`,
`sb-buy`. Schema 1's `slot-secret`, `slot-hash`, `leaf`, `pad` and `node`, and the seat book's `sb-pass` and `sb-paid`
(its witnesses' messages before they became typed data, §5.4), are not used and are never given another meaning.
Vectors: `constants.json` (every name above, with schema 2's pay modes, claim-key type, poster kind and the allowance
A of §6.4).

### 4.2 Event key and k_E

`eventKey = H(DOM_event-key, chainId, registry, account, salt)`, salt bytes32. The seat book computes the same key
from the registry's address (§5.4).

k_E is 32 random bytes made on the organiser's device. It yields the claim key only. Whoever holds k_E or the claim
secret can read the event's whole record, for good; neither can take or admit a ticket.

### 4.3 Class table and class root

A class's range is (id uint32, firstSlot uint32, slotCount uint32). The class table is the classes in ascending
id, each as three words (96 bytes). It is well-formed for N when ids strictly ascend, every slotCount >= 1, every
firstSlot + slotCount <= N (computed without wrap-around), and no two ranges overlap. The registry's `R_E` is the
class root:
```
R_E = H(DOM_class-root, eventKey, uint32 N, address seatBook, id_0, firstSlot_0, slotCount_0, id_1, ...)
```
`seatBook` is the event's seat book, zero when it has none. A slot's class is the class whose range holds it; a slot
in no range has no class and no valid first claim, entry or sale. For a seated class the seat number is the slot
number. Vectors: `classes.json`.

### 4.4 Claim key

`claimSecret = H(DOM_claim-key, eventKey, k_E)`, used as an X25519 secret key (RFC 7748, clamped as X25519 clamps);
`claimPublic` is its public key. In the terms as `claimKey = type (1) || key`: **type 0x01 = a 32-byte X25519 public
key** (33 bytes in all). Other types are for later specs.

**Small order.** A 32-byte X25519 key is of small order when its u (the bytes as a little-endian number, bit 255
cleared, reduced mod p = 2^255 - 19) is one of 0, 1, p - 1,
325606250916557431795983626356110631294008115727848805560023387167927233504 or
39382357235489614581723060781553021112529911719440698176882885853963445705823. X25519 with such a key gives zero
whatever the other key.

### 4.5 Hidden tag

A first claim's tag carries the buyer's fresh X25519 public key in a form that looks like uniform random bytes.
- The buyer draws a secret x. The point is clamp(x)·G + T, T one of the eight points of order dividing 8, chosen
  uniformly; it gives the same shared secret as clamp(x)·G, a clamped scalar being a multiple of 8. Let u be its
  u-coordinate.
- Its representative r is taken for a uniformly random choice of the point's sign: r² = -u / (2(u + A)) for one
  sign, r² = -(u + A) / (2u) for the other (mod p, A = 486662), r the root in [0, (p-1)/2]. There is none when u is 0
  or -A, or when -2u(u + A) is not a square: draw again (about two tries a tag).
- `tag` = r as 32 bytes little-endian, with bits 254 and 255 set uniformly at random.

**reveal(tag)** (RFC 9380 `map_to_curve_elligator2_curve25519`, Z = 2, u only): r = the 32 bytes little-endian with
bits 254 and 255 cleared; t = 1 + 2r² mod p; x1 = -A / t; g = x1³ + A·x1² + x1; u = x1 when g is a square mod p (zero
counts as one), else -x1 - A. The result is u as 32 bytes little-endian. Any 32 bytes reveal some u.

A key always of prime order, or a representative with a fixed sign or fixed top bits, leaves a pattern a reader of
many tags can test for: each random choice above is required. Vectors: `claims.json`.

### 4.6 First claim (hidden claim)

160 bytes = `tag (32) || mac (6) || ct (122)`.
- `S = X25519(x, claimPublic)` (buyer) `= X25519(claimSecret, reveal(tag))` (reader). S all zero: not a claim.
- `K = H(DOM_hc-key, chainId, pool, eventKey, S, tag)`. One key per entry, so no IV.
- `pt` (122) = `slot (uint32, big-endian) || kind (1) = 1 || flags (1) || owner (20) || ref (32) || sig (64)`.
- `ks` = first 122 bytes of `H(DOM_hc-ks, K, uint256(0)) || ... || H(DOM_hc-ks, K, uint256(3))`; `ct = pt XOR ks`.
- `mac` = first 6 bytes of `H(DOM_hc-mac, K, keccak256(ct))`. It only filters a search; validity rests on `sig`.
- `sig`: compact signature (§4.10) over `Paid(eventKey, slot, tag, flags, owner, ref)`.

Opening, for a reader holding the claim secret: reveal the tag; S (all zero: stop); K; the mac must match; decrypt;
the kind byte must be 1; parse; recover the Paid signer (none when the signature breaks the rule of §4.10). Anything
that stops here is not a claim of this event. Whether an opened claim counts is §6.6. A witness signs at most one
`Paid` per slot and never the same tag twice.

### 4.7 Ticket secret and tags

From its first claim on, a ticket has a secret b:
- made by a hidden claim: `b = H(DOM_hc-secret, chainId, pool, eventKey, S, tag, uint32 slot)`;
- made by a seat sale (§6.7): `b = H(DOM_sb-secret, chainId, pool, eventKey, address book, S, keyPart, uint32 slot)`
  with `S = X25519(claimSecret, keyPart)` (the buyer: X25519 of its one-time secret and claimPublic). The key part is
  hashed as recorded, also with its top bit set. S all zero: no secret, and the sale is no ticket.

b names its claim: one X25519 secret has many tags that give the same S, and one purchase of several seats has one key
part. Tags:
```
tag(n, v)  = H(DOM_tag,     chainId, pool, eventKey, b, uint32 n, uint32 v)       holder tag
orgTag(n)  = H(DOM_org-tag, chainId, pool, eventKey, b, uint32 n)                 organiser tag
```
Vectors: `claims.json`, `seat-secret.json`, `derivations.json` (the two tag formulas).

### 4.8 Entry (move, void, reissue)

160 bytes = `tag (32) || iv (10) || ct (118)`.
- `pt` (118) = `kind (1) || flags (1) || owner (20) || ref (32) || sig (64)`.
- `K = H(DOM_body-key, chainId, pool, b, tag)`.
- `iv` = first 10 bytes of `H(DOM_body-iv, K, keccak256(pt))`.
- `ks` = first 118 bytes of `H(DOM_body-ks, K, ivPad, uint256(0)) || ... || H(..., uint256(3))`, where `ivPad` is
  the bytes32 of iv right-padded with zeros.
- `ct = pt XOR ks`. Reader: decrypt, recompute iv from pt, ignore the entry on mismatch, then parse, then recover.
- `kind` (P): 1 claim, 2 move, 3 void, 4 reissue. Kind 1 in an entry has no meaning in schema 2 (a first claim is a
  hidden claim, §4.6). `flags`: bit 0 = locked; other bits must be 0.
- `owner`: a plain key's address; RETURN only in a move to RETURN; zero only in a void.
- `ref`: 32 opaque bytes, non-zero except in a void. A profile may make `ref` a commitment to its own receipt.
- `sig`: compact signature over `Entry(eventKey, tag, kind, flags, owner, ref)`.
- **Filler:** 160 uniform random bytes. No app may use any other filler.

Vectors: `entries.json`.

### 4.9 RETURN

`RETURN = address(uint160(uint256(keccak256("receipt-pool/v1/return"))))` =
0x97737585ff200596a8d1118c78388eee918db445. Nobody holds its key.

### 4.10 Signatures and typed data

EIP-712 domain `{name "Receipt Pool", version "1", chainId, verifyingContract = pool}`; digest =
`keccak256(0x1901 || domainSeparator || hashStruct)`. Types, all in that one domain, so no signature of one type can
stand in for another:
```
Entry(bytes32 eventKey,bytes32 tag,uint8 kind,uint8 flags,address owner,bytes32 ref)
        a move: the owner key. A void or reissue: the issuer key or a delegate.
Paid(bytes32 eventKey,uint32 slot,bytes32 tag,uint8 flags,address owner,bytes32 ref)
        a first claim: a witness, or the issuer key.
Promise(bytes32 eventKey,uint32 slot,uint32 epoch,address owner,bytes32 ref,uint64 expiresAt)
        a witness (epoch 0 only), the issuer key, or (epoch >= 1) a delegate with REISSUE. epoch = 0 for a first
        sale, otherwise the epoch the reissue will produce. expiresAt = the door-close time, capped by notAfter.
DoorPass(bytes32 eventKey,uint32 slot,address owner)                 the owner key: a static code.
DoorPassLive(bytes32 eventKey,uint32 slot,address owner,uint64 at)
        the owner key at unix time `at`, again every few seconds on the holder's device: a live code.
Refuse(bytes32 eventKey,uint32 slot,uint32 epoch)
        the issuer key, a delegate with VOID, or the witness that signed the promise. A door may take it from any
        channel; it can only refuse.
Post(bytes32 root,uint48 deadline,uint48 seq)                        a poster (§5.1).
```
The seat book's witnesses sign `SeatPass` and `SeatPaid` under the same name and version with verifyingContract = the
book (§5.4); the contract checks those, under its own rule.

**Signature rule** for every signature a reader or a door checks: EIP-2098 compact, 64 bytes `r || yParityAndS`;
s = yParityAndS with bit 255 cleared, yParity = bit 255. Valid only if 1 <= r <= n - 1, 1 <= s <= floor(n / 2)
(n = the secp256k1 group order) and the recovered address is non-zero. Vectors: `signatures.json`,
`typed-data.json`.

### 4.11 Ticket QR payload

94 bytes; 202 with a promise; 102 as a live code; 210 as a live code with a promise. Every ticket should carry its
promise.
```
0        version = 1
1        parts: bit 0 = promise present; bit 1 = live code; other bits 0
2-5      first 4 bytes of eventKey (picks the event on a multi-event scanner; not trusted)
6-9      slot (uint32, big-endian)
10-29    owner
30-93    the owner's signature (compact): DoorPass, or DoorPassLive when bit 1 is set
-- if promise present --
94-97    epoch (uint32, big-endian)
98-129   ref
130-137  expiresAt (uint64, big-endian)
138-201  Promise signature (compact)
-- if live code (always last) --
+0-7     at (uint64, big-endian): the time the owner signed this code
```
A QR carries the payload as base45 text (RFC 9285) in QR alphanumeric mode (P): a scanner that hands back text keeps
every byte. The text can hold spaces, so nothing between camera and decoder may change it in any way; a ticket's text
begins with V, W, X or Y and never ends with a space. A static code works for as long as the ticket does; a live code
is the owner key's fresh signature over its own time, so a copy stops working once the door's tolerance has passed
(§7.7). Vectors: `qr.json`.

### 4.12 Batch

25 entries = 4,000 bytes, **tags last**. Bytes 0-3199 hold the 25 bodies (an entry's bytes 32-159, 128 bytes each):
the body of place i is bytes 128i .. 128i + 127 = segments 4i .. 4i + 3. Bytes 3200-3999 hold the 25 tags: the tag of
place i is segment 100 + i. `entry_i = tag_i || body_i`; the 160 bytes that are signed, sealed and submitted are
those of §4.6 and §4.8.

`root = keccak256(span || bmtRoot)`, span = 4000 as 8-byte little-endian, bmtRoot = the binary Merkle tree over the
payload zero-padded to 4,096 bytes (128 segments of 32 bytes, pairwise keccak256; segments 125-127 are zero): Swarm's
content-addressed chunk address. A segment is proved inside a batch by a BMT path of depth 7; verifiers refuse any
other depth. A whole entry is proved by its five segments; the tag segment alone proves only that the tag is there.
All 25 tags are proved together by three nodes: over segments 96-99, over 64-95 and over 0-63. Swarm copies go
through `POST /chunks` (span || payload), never `/bytes`. Vectors: `batch.json`.

### 4.13 Batch records and fingerprints

**Batch record** (64 bytes) = `root (32) || poster (20) || time (uint48, big-endian) || blockNumber (uint48,
big-endian)`: what the stream stores for a batch, as its views return it. A **record page** holds exactly the records
of batches 64k to 64k + 63 in order: 4,096 bytes, one Swarm chunk (span 4,096), the bytes `records(64k, 64)` returns.
A page is written once, when its last batch is final, and never replaced. Vectors: `records.json`.

**Stream fingerprint.** `acc` starts at zero; for each batch, `acc = keccak256(abi.encode(acc, root, poster, uint48
time, uint48 blockNumber))`. Vectors: `acc.json`.

**Poster fingerprint.** A poster's (count, accOf) starts at (0, 26 zero bytes). For each of its batches, in stream
order: `accOf = first 26 bytes of keccak256(accOf || 6 zero bytes || uint256(index) || the 64-byte record)` (128 bytes
hashed), count + 1. Its word is `accOf (26) || count (uint48)`. Covered by `contracts/test/fixtures/stream.json` and
`test/chain-own.test.ts`.

### 4.14 Terms

Terms = the canonical ABI encoding of (P):
```
TermsV2 {
  uint16 schema;            // 2
  Class[] classes;          // Class { uint32 id; uint8 moveMode; uint16 maxMoves; uint8 payMode;
                            //         uint32 firstSlot; uint32 slotCount; }
  uint64 transferCutoff;    // unix seconds
  Witness[] witnesses;      // Witness { address key; uint64 notAfter; uint32 firstSlot; uint32 slotCount; }
  Delegate[] delegates;     // Delegate { address key; uint8 scopes; uint64 notAfter; }
  Poster[] posters;         // Poster { uint8 kind; address key; }      kind 0 = a plain key
  bytes claimKey;           // type || key (§4.4), or empty
  address seatBook;         // the seat book of the event's pay mode 2 classes, or 0
  address[] modules;        // for later sale modules; read by no schema 2 rule
  bytes orderKey;           // the key orders are sealed to; read by no rule; may be empty
  bytes32 metaRef;          // display data (name, prices, sale times, door time, seat plan); read by no rule
}
moveMode: 0 locked, 1 exchangeOnly, 2 gift.   scopes: bit 0 VOID, bit 1 REISSUE.
payMode:  1 = hidden claim: a witness or the issuer key attests payment (§6.6).
          2 = seat book: the book's sale record is the first claim (§6.7).
          0 and every other value: unsupported by a schema 2 reader.
```
Terms are the bytes of `abi.encode(t)` for ONE argument t of type TermsV2, so they begin with the offset word 0x20.
**Schema** of a version, read from its raw bytes without decoding: if the bytes are at least 64 long and the first
32-byte word equals 0x20, the schema is the second 32-byte word as a uint256; otherwise 0.

**Verdict** of a version, for the event's N, eventKey and R_E: the first of these that applies, in this order.
```
1. schema not 2                                                                     -> UNSUPPORTED
2. the bytes do not decode as TermsV2, or differ from the re-encoding of their own decoding  -> INVALID
3. claimKey not empty and its first byte not 0x01                                   -> UNSUPPORTED
4. a poster whose kind is not 0                                                     -> UNSUPPORTED
5. any of: class ids not strictly ascending; a moveMode above 2; the class table not well-formed for N (§4.3);
   its class root with this version's seatBook not R_E; a witness with slotCount 0 or firstSlot + slotCount > N;
   a delegate with scopes & 0xFC != 0; one poster key listed twice; claimKey not empty and not 33 bytes; claimKey
   33 bytes with a key of small order; claimKey empty while a class has payMode 1 or 2; seatBook zero while a class
   has payMode 2                                                                    -> INVALID
6. otherwise                                                                        -> VALID
```
A claim key of a known type is well formed in every version that has one, whether or not a class uses it: a reader
never keeps a malformed key on the chance that no class needs it. A VALID version's classes whose payMode
is not 1 or 2 are unsupported classes (§4.15). Nothing in metaRef, modules or orderKey is read by the reader rule.
Fields the registry holds (eventKey, N, R_E) are never repeated in the terms. Because every VALID version's class
table and seat book must give R_E, no version can move a slot to another class or name another seat book.
Vectors: `terms-v2.json`.

### 4.15 Extension rule

```
The stream and the registry never decode entries or terms; register and update store any bytes up to 8,192.
Later specs may add terms schemas, pay modes, claim-key types, poster kinds, entry kinds, flag bits, off-chain
signed types, secret domains and module contracts on the same stream and registry, within two limits:
  1. A later spec gives meaning only to what a schema 2 reader reads as unsupported. It never changes the result
     of an entry or a sale in a class a schema 2 reader supports.
  2. A schema 2 reader reads as UNSUPPORTED, from that point on whatever later versions say:
       the whole event, from the fromBatch of the first version, in list order, whose verdict is UNSUPPORTED
       (schema not 2, an unknown claim-key type, an unknown poster kind);
       a class, from the fromBatch of the first VALID version, in list order and over all versions, that gives it
       a payMode other than 1 or 2.
     Unsupported shows no state as current. A door answers "cannot confirm" for it: never "no ticket", never the
     last state it knew.
Every terms schema keeps its number in the second 32-byte word of the bytes. Schema 1 is unsupported.
An INVALID version is different: no entry or claim is valid while it is in force, every reader agrees, and state
continues from the next valid version. A seat sale is judged under the last VALID version in force (§6.7).
```
Rooms left on purpose: the claim-key type byte (a stronger key form), the pay mode (a group of witnesses, a contract
as witness, sale modules), the poster kind (a poster contract that says who counts), the entry kind byte and the
reserved flag bits.

## 5. Contracts (immutable; no admin)

All four are built with solc 0.8.33, EVM prague, optimizer 200 runs, no via-IR and no metadata hash, so the bytes
follow from the source alone; `contracts/test/Build.t.sol` and `contracts/test/SeatBookBuild.t.sol` fail if the
creation code moves.

### 5.1 Stream

```
post(bytes payload, uint48 deadline)                                        poster = msg.sender
postFor(bytes payload, address poster, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs)
both, in this order:
  msg.sender == tx.origin and msg.sender has no code                                 else NotPlainKey
  the call data is exactly: selector || the head words (post 2, postFor 6) || uint256(4000) || payload (4,000),
  with the payload's offset word = 32 x the head words: 4,100 bytes for post, 4,228 for postFor   else BadPayload
  block.timestamp <= deadline                                                        else Expired
postFor only, then:
  s = vs with bit 255 cleared; s <= floor(n / 2)                                     else BadSignature
  signer = ecrecover(EIP-712 digest of Post(root, deadline, seq), 27 + (vs >> 255), r, s)
  signer != 0 and signer == poster                                                   else BadSignature
  seq == the poster's count of batches so far                                        else BadSeq
append:
  root  = keccak256(span(4000) || bmtRoot(payload zero-padded to 4096))             (§4.12)
  index = count; record[index] = root || poster || uint48(block.timestamp) || uint48(block.number)
  acc   = keccak256(abi.encode(acc, root, poster, time, blockNumber))
  the poster's list gains index; its (count, accOf) folds the record (§4.13)
  count = index + 1
  emit Posted(uint256 indexed index, address indexed poster, bytes32 root, bytes32 acc)
views (each refuses a range past the end with OutOfRange):
  count();  head() -> (count, acc);  batch(index) -> (root, poster, time, blockNumber)
  records(from, n) -> bytes                         the n records from `from`, in order
  recordsAt(uint256[] indexes) -> bytes             the records of those batches, in the order asked
  headOf(address) -> (uint48 count, bytes26 accOf)
  headsOf(address[]) -> bytes32[]                   each accOf (26) || count (uint48)
  indexesOf(address poster, uint48 from, uint48 n) -> uint48[]        its batches from .. from + n - 1
  ownRecords(address poster, uint48 from, uint48 n) -> (uint48[] indexes, bytes records)
```
No cap, no fee, no branching on content. The payload stays in that transaction's input: that is the record. Rules
for readers and relayers that follow from the contract:
- The payload is the LAST 4,000 bytes of the call's data for both entry points; a reader takes it from there and
  checks it against the root. For `postFor` the record's poster is not the transaction's sender. Never assume one
  batch a transaction.
- **Order by index only.** Several blocks may share one timestamp and several batches one block: time orders
  nothing.
- `acc` commits to every batch in order: a reader that trusts one (count, acc) pair may take every record from any
  source and rebuild `acc` over them. A poster's accOf commits to that poster's records whole: a reader folds accOf
  over (index, the 64 bytes as served) and takes no field on trust. A page proves nothing alone: records count only
  when the fold from a pair the reader already trusts (the start, or a checkpoint's) reaches the (count, accOf) it
  holds from the chain. A reader asks only for the batches of the keys it reads.
- `post` names no number: a poster's own post takes the next number whenever it lands, and stops a signed batch
  with that number only when it lands first. To replace a signed batch, sign another with the same seq (the first to
  land counts), or wait past its deadline. A signed post lands at most once, in the order its poster signed.
- A refused call pays its whole calldata cost, like one that lands, and its payload is public in the refused
  transaction. A poster therefore never lets a post be refused: one unlanded post a key, a cancel at the margin, and
  a batch that did not land goes out again, if at all, as the same bytes (§9). One case it cannot close: a third
  party that holds a signed post lands it first while the poster's own copy is on its way; that copy is refused
  BadSeq with the same payload as the batch that landed, which shows nothing more. Outside normal running: a poster
  stopped, or unable to reach its send operator, for longer than the margin while a post is pending, or a reorg of
  the unsafe head puts a landed post back inside its margin or past its deadline, and it is mined before the poster's
  next tick has replaced it (or, with a later post of its key behind it, before the send operator or a read answers:
  §9). That post can be mined after its deadline, and a later one behind it be refused; their payloads are then
  public, and with them which of their entries the other set has also posted.
- A relayer simulates every send and re-send just before it, on the operator it sends to, at the latest block both
  operators show (pinned by its hash): a refused simulation's nonce goes to a transaction that posts nothing, and
  one with no answer sends nothing. It never sends two copies, and sends only while the later of the latest block's
  time and its own clock, plus the margin (P: 30 s), is at or before the deadline. A post still pending past that
  point it replaces with a transaction that posts nothing, a step that needs no read of the stream. A poster that
  sends its own batches is a relayer for them.
- On a chain that takes transactions as deposits from another chain, a deposit's sender may be a contract there,
  arriving under an address with no code; a reader takes the payload from that transaction's input as from any
  other. A poster key never signs an EIP-7702 authorisation on any chain: code delegated to it elsewhere could post
  as that key through such a deposit.

### 5.2 Registry

`constructor(stream)`; no signatures; the account is `msg.sender`. So on a chain that takes deposits from another chain
(§5.1), code the account delegated to there acts as the account here: an organiser's account is a contract on this chain
(a Safe), or a key that never signs an EIP-7702 authorisation on any chain.
```
setKey(address key)                  key != 0 (ZeroKey); appends {key, fromBatch: stream.count()} to keys[account]
register(bytes32 salt, uint32 N, bytes32 R_E, bytes terms) -> eventKey
                                     the account has a key (NoKey); N >= 1 (ZeroSlots); terms <= 8,192 bytes
                                     (TermsTooLong); eventKey (§4.2) new (EventExists). Stores {account, N, R_E};
                                     appends version {terms, fromBatch: stream.count(), time: block.timestamp}
update(bytes32 eventKey, bytes terms)
                                     the account only (NotAccount); not cancelled (EventCancelled); terms <= 8,192
                                     bytes; appends a version the same way
cancel(bytes32 eventKey)             the account only; not cancelled; stores cancelled = true and
                                     cancelledFromBatch = stream.count(); irreversible
views (each refuses an index past the end with OutOfRange):
  stream()
  eventOf(eventKey)     -> (account, N, R_E, cancelled, cancelledFromBatch, versionCount)
  version(eventKey, k)  -> (terms, fromBatch, time)                  k from 0
  keyCount(account);  keyAt(account, k) -> (key, fromBatch)          k from 0
events: KeySet(account indexed, key, fromBatch), Registered(eventKey indexed, account indexed, N, root),
        TermsAdded(eventKey indexed, version indexed, fromBatch), Cancelled(eventKey indexed, fromBatch)
```
fromBatch and time are kept as uint48. Each terms version is kept as contract code (`0x00 || terms`) with a pointer in
storage; the views return the bytes. One `setKey` moves every event of the account; an old key can still sign until
`setKey` lands, and the new key can undo what it signed. An entry, claim or promise counts only while its signer is
in force, so before a `setKey` the organiser lands every waiting entry the old key signed (§8, removing a signer).

### 5.3 Key store

`constructor(registry)`. An append-only list of notes per event, never read by the reader rule or a module.
```
keep(bytes32 eventKey, bytes note)   the caller is registry.eventOf(eventKey).account (NotAccount); 1 <= note length
                                     <= 2,048 (BadNote); kept as contract code with its time; an event's first note
                                     adds the event to the account's list; emit Kept(eventKey indexed, account
                                     indexed, index). Open also after the event is cancelled
views: eventCount(account); eventAt(account, k) -> eventKey; noteCount(eventKey); noteAt(eventKey, k) -> (note, time)
```
What a note holds is a profile's choice: for example a sealed copy of k_E and the class table (the opening of the
class root). It lets an organiser find every event of its account from chain state alone.

### 5.4 Seat book (DRAFT)

Allocated seats for an event. A seat is reserved or bought only by a call that the contract itself checks: the seats
are free (or under the calling key's own live reservation), the event's witness has signed for the buyer's fresh P-256
key (a pass for each seat reserved, one payment for the whole list of seats bought), and that key signs what it asks
for. All of a group or none. A refused call leaves no
trace, and anyone can simulate a call to learn its fate first. The witness signs for a key it can see, so it knows
which seat a buyer took; it cannot move, take or resell one.

**Requirement.** The book checks P-256 signatures through the precompile at address 0x100 (RIP-7212):
`staticcall(0x100, digest || r || s || x || y)` must return 32 bytes equal to 1. On a chain without it every
`reserve` and `buy` fails with BadSignature.

**Constants.** `MIN_NOTICE` = 900 seconds. Labels: `DOM_sb-reserve` =
0x295cad4374853f8e42b010018e20fbec5cf328242234a117509f650be9902c2d, `DOM_sb-buy` =
0x81a05d31f5d1d73874fc9686dc021eb0e28bb48c47c3fdbe8cd43a735390b2d7. The witnesses' EIP-712 domain is
`{name "Receipt Pool", version "1", chainId, verifyingContract = the book}`, chainId = `block.chainid` at the call
(the separator is built at each call, never cached, so a signature for one chain works on no other, also after a fork
that keeps the book's address); digest = `keccak256(0x1901 || domainSeparator || hashStruct)` (§4.10). Types:
```
SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)
         typehash 0x4efe645c688a117a662513bcc97858a21d5298c9269c9e98823c210c4bc7c997
SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)
         typehash 0x1d1c64677a2fbf5d4e9100070c0ebd08c6b416307de9b8de0996600095524315
```
Vectors: `constants.json` (`eip712.seatBook`), `contracts/test/fixtures/seat-sales.json`.

**Keys.** A buyer's key is (x, y), a P-256 public key; `keyId = keccak256(abi.encode(x, y))`; its holder is the low
160 bits of keyId. A call carries `Key = (x, y, r, s)`: the key and its signature. The key signs the preimages below
with ECDSA over SHA-256 (as WebCrypto does); the book checks `sha256(preimage)`.

**Stored state.**
```
event      payWitness, passWitness, controller (zero = nobody), seats (uint32), reserveWindow (uint32, seconds),
           replaceNotice (uint32, seconds), maxGroup (uint8), closed
seat       0 = free; holder (160 bits) << 48 | until (48 bits) = a reservation, live while until > block.timestamp;
           1 << 255 | index (48 bits) << 48 | block (48 bits) = a sale
key        per (eventKey, keyId): 0; 1 after a reservation; 2 after a purchase
sales      per event, the head of sales: fingerprint (26 bytes) || count (uint48)
proposal   per event: payWitness, from (uint48; 0 = none), passWitness
```
**Head of sales.** It starts at zero. Each sale, in purchase order and in the order the purchase lists its seats:
`fingerprint = first 26 bytes of keccak256(abi.encode(fingerprint || 6 zero bytes as a word, uint48 index, uint32
seat, address owner, bytes32 ref, bytes32 keyPart, uint48 block.number))`, index = the count before it; count + 1.
Covered by `contracts/test/fixtures/seat-sales.json`.

**Digests.**
```
pass     the typed-data digest of SeatPass(eventKey, keyId, place = i, passesUntil) in the book's domain
         i = the place in the group; a 65-byte (r, s, v) secp256k1 signature by passWitness
paid     the typed-data digest of SeatPaid(eventKey, keyId, seats, paidUntil) in the book's domain
         seats = the purchase's whole list, in its order; EIP-712 encodes it as keccak256(seats) below
         one 65-byte (r, s, v) secp256k1 signature by payWitness for the purchase
reserve  preimage abi.encode(DOM_sb-reserve, uint256 chainId, book, eventKey, keccak256(seats))
buy      preimage abi.encode(DOM_sb-buy, uint256 chainId, book, eventKey, keccak256(seats), keccak256(owners),
                  keccak256(refs), keyPart)
         keccak256 of a list = of its items each padded to a 32-byte word (abi.encodePacked of the array)
```
A witness signature is checked with plain `ecrecover(digest, v, r, s) == witness` on exactly 65 bytes; no other rule
applies to it. Every witness signature carries the time it stops working (`passesUntil`, `paidUntil`); the book sets no
upper limit to it. Until then it works whenever its signer is the event's witness, also one that was replaced and is
named again. A pass names the key and a place in the group, not a seat: it fits any seats that key asks for (but see
Buyer's client below). A payment names its exact list: it buys neither a part of the list, nor any seat together with another
payment's. A key buys once, so of all the lists the pay witness signs for one key id at most one is ever bought.

**Functions.** Each check refuses the call with the error named; the order decides only which error is reported.
```
constructor(address registry)        only the address is kept; the book never calls the registry
register(bytes32 salt, address payWitness, address passWitness, address controller, uint32 seats,
         uint32 reserveWindow, uint32 replaceNotice, uint8 maxGroup) -> eventKey
  eventKey = H(DOM_event-key, chainId, registry, msg.sender, salt): the pool event's key for that account and salt,
  so only that account can register it. Refused (BadEvent): the key already registered here; a witness zero or the
  two equal; the controller equal to either; seats = 0; maxGroup = 0; reserveWindow = 0; replaceNotice <
  reserveWindow + MIN_NOTICE.
  emit Registered(eventKey indexed, payWitness, passWitness, controller, seats, reserveWindow, replaceNotice, maxGroup)

reserve(bytes32 eventKey, uint32[] seats, Key k, bytes[] passes, uint48 passesUntil)
  1. event not registered                                                      BadEvent
  2. sales closed                                                              Closed
  3. no seats, more than maxGroup, or not one pass a seat                      BadGroup
  4. block.timestamp > passesUntil                                             Expired
  5. the key has reserved or bought for this event                             KeyUsed
  6. each seat in order: not below the event's seats, or not above the seat before   BadSeat(seat)
                         sold, or under a live reservation                     SeatTaken(seat)
  7. each pass i: by passWitness over the pass digest with place i             BadToken
  8. k's signature over the reserve preimage                                   BadSignature
  then each seat is reserved to the key until block.timestamp + reserveWindow; the key is marked 1;
  emit Reserved(eventKey indexed, keyId, uint32[] seats, uint64 until)

buy(bytes32 eventKey, Purchase p, Key k)
  Purchase = (uint32[] seats, bytes paid, address[] owners, bytes32[] refs, bytes32 keyPart, uint48 paidUntil);
  seats strictly ascending; one owner and ref a seat; paid = the pay witness's one signature over the list; keyPart =
  the buyer's X25519 public key, one a purchase
  1. event not registered                                                      BadEvent
  2. no seats, more than maxGroup, or owners or refs not one a seat            BadGroup
  3. block.timestamp > paidUntil                                               Expired
  4. keyPart with bit 255 cleared equal to one of the seven 32-byte keys below 2^255 of small order:
     the five of §4.4 as little-endian bytes, and p and p + 1                  BadKeyPart
  5. the key has bought for this event                                         KeyUsed
  6. each seat in order: not below the event's seats, or not above the seat before   BadSeat(seat)
                         sold                                                  SeatTaken(seat)
                         under a live reservation of another key               SeatTaken(seat)
                         under no live reservation while sales are closed      Closed
  7. each seat in order: owner zero or RETURN, or ref zero                     BadGroup
  8. paid by payWitness over the paid digest of the whole list                 BadToken
  9. k's signature over the buy preimage                                       BadSignature
  then seat k of the list is sale firstIndex + k of the event (firstIndex = the head's count before), each seat
  stores its index and block.number, the head folds every sale, the key is marked 2;
  emit Sold(eventKey indexed, keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs,
            bytes32 keyPart)          topic 0x83c78198148d15f36569380467683179a6b8818d13f3856da3defbfe9a8c7fbf
            keyId is not under the head: who acts on it reads the log from a node it trusts
```
**Controller.** The controller, if named, has two powers over its own event and no other; with none, nobody has them.
Neither changes a sold seat or ends a live reservation. A call by anyone else fails NotController.
```
closeSales(eventKey)                 closed = true at once; emit SalesClosed(eventKey indexed). Any pending proposal
                                     is deleted (emit ProposalWithdrawn(eventKey indexed)), so sales open again only
                                     through one made after the close. While closed: no reservation; a purchase only of
                                     seats under the buyer key's own live reservation. Sold seats stay sold.
proposeWitnesses(eventKey, payWitness, passWitness)
                                     both non-zero, different, and neither the controller (BadEvent); the proposal =
                                     (payWitness, block.timestamp + replaceNotice, passWitness), replacing any earlier one (the
                                     notice starts again); emit WitnessesProposed(eventKey indexed, payWitness,
                                     passWitness, from). The present witnesses go on signing meanwhile.
withdrawProposal(eventKey)           none (NoProposal); deletes it; emit ProposalWithdrawn(eventKey indexed)
replaceWitnesses(eventKey)           ANYONE may send it. none (NoProposal); block.timestamp <= from (TooEarly); sets
                                     both witnesses, closed = false, deletes the proposal; emit
                                     WitnessesReplaced(eventKey indexed, payWitness, passWitness). Signatures of a
                                     witness that is replaced stop working here, unless its key is named again
                                     while they still run.
```
The notice is fixed at registration and is at least a reservation plus 900 seconds, so nobody can shorten it and a
buyer holding a signature has the whole notice to use it, the second `from` included. A seat reserved late in the
notice may still be reserved after it, and is then bought with the new pay witness's signature. A proposal does not
lapse: until it is used, withdrawn or replaced, or sales are closed, anyone may put it into force after its `from`.

**Views.**
```
events(eventKey)            -> (payWitness, seats, reserveWindow, maxGroup, closed, passWitness, replaceNotice, controller)
proposals(eventKey)         -> (payWitness, from, passWitness)
seatMap(eventKey, uint32 from, uint32 count) -> bytes        per seat: 0 free, 1 reserved now, 2 sold
soldBlocks(eventKey, uint32 from, uint32 count) -> (uint48[] blocks, uint48[] indexes)
                            per seat: the block of its sale and the sale's index; 0, 0 when not sold
keyState(eventKey, keyId)   -> uint8                          0 nothing, 1 has reserved (live or not), 2 has bought
headOf(eventKey)            -> (uint48 count, bytes26 fingerprint)
headsOf(bytes32[] eventKeys) -> bytes32[]                    each fingerprint (26) || count (uint48)
registry(); MIN_NOTICE()
```
A seat number at or above the event's `seats`, or any seat of an event not registered here, reads as free.

**Reading the sales** (what a reader's input requires, §6.7). A sale's record (owner, ref, key part) is in the Sold
log only. The sales of an event from a head the reader trusts (the start, or a checkpoint's) to the event's head are
proven only by their fold: take the head at a finalised block from a trusted source; take Sold logs of the event from
any source (`soldBlocks` says which blocks hold them; it is only a pointer); order the purchases by firstIndex; they
must run without gap or overlap from the starting count, each in a block not earlier than the one before, and fold
exactly to the head. Anything else proves nothing. A log the node marks removed is never a sale.

**Rules the book relies on.** The contract does not check these.
- **Pay witness: signing.** One payment, one key id, and a list the payment covers in full. It writes down each list and
  its `paidUntil`, to survive a crash, before the signature leaves it. After a lost race it may sign another list for
  the same payment, only under the same key id: the book sells that key at most one of them. Two payments never share a
  key id, and once a payment is given back nothing more is signed for its key id. It should sign only for seats the key
  has reserved, as read at a finalised block, with `paidUntil` earlier than the reservation's `until`: a payment works in
  its last second, a reservation has ended in the second `until`, and a payment for a seat nobody holds can still
  lose it to another buyer's reservation. (A key reserves once, so another list after a lost race is either within that
  reservation or bought with none, at that risk.)
- **Pay witness: refunds.** A payment is given back only when nothing signed for its key id, by any pay witness the event
  has had, can buy any more. This is read in the state of a finalised block of the book's chain, never from a clock or a
  newer block. In that state the key has bought nothing (`keyState` is not 2), and either the block's timestamp is later
  than every `paidUntil` signed for the key id, or every list signed for the key id holds a seat that is sold. Closed
  sales alone are no reason: if they open again under the same pay witness, the same signature buys again. A payment
  whose key did buy is never given back under this rule: it is a sale. When readers give that sale a final verdict that
  is not a ticket (§6.7), the buyer has no ticket, and the organiser pays the money back as the refund of a sale.
- **Pass witness.** It keeps `passesUntil` to minutes: until then anyone can send a lost reservation again once its
  seats are free. It limits the passes a person gets: a live reservation costs nothing and keeps others out.
- **Ending a sale.** The controller closes sales and makes no proposal after it.
- **Leaked witness key.** Close first, then propose: a proposal made before the close is gone, and so is one made after
  it if `closeSales` is sent again. For a leaked pass key the remedy is the same, and stops honest sales for the notice
  as well; seats it has reserved stay held until those reservations run out, at most one `reserveWindow` after the
  close. A leaked key is never named again, for either role: what it signed may run for ever. If a proposed key is in
  doubt, close: `withdrawProposal` can be beaten by anyone who puts a ripe proposal into force first, a close cannot.
- **Replacement.** Once a proposal is made, the old pay witness signs no `paidUntil` later than its `from`, and the new
  one re-signs under the same key id for anyone caught. The record of the payments, of what was signed for them and of
  what was given back goes to the new witness with the role. The new one signs nothing before the replacement is in a
  finalised block and it has that record: a signature made earlier buys from the replacement on, and the old one cannot
  count it. The old one gives nothing back once it has handed the record over. A replacement always opens sales, and
  anyone may choose its moment: to have them closed after it, the controller sends `closeSales` on its own, never in
  one transaction behind `replaceWitnesses`, which fails as a whole if anyone sends the replacement first.
- **Controller.** It cannot change, and should be the organiser's Safe, never a hot key. A controller that is a plain
  key never signs an EIP-7702 authorisation on any chain (§5.2). If it is lost while a pay key has
  leaked, or none was named, the book cannot stop that key: the fallback is a VALID terms version that puts the class on pay mode 1: its
  sales from the block of the stream's next batch on read `not-seated` (§6.7). An INVALID version changes nothing for
  sales, and any other pay mode makes the class unsupported for good.
- **Deployment.** (a) `block.number` is the chain's own block number (true on OP Stack, not on Arbitrum). (b) 0x100 is
  checked with one valid and one invalid known P-256 answer (other code answering 1 would fail open). (c) `registry()`
  is read back.
- **Buyer's client.** It reads the book before concluding its call failed: anyone may send a copy first, and its own
  then reverts KeyUsed. Its key signs one reserve message: with two, anyone may choose which one lands while any passes
  for that key run, passes signed later included, so other seats are asked for with a new key and new passes. It signs another buy message only for another list the pay
  witness signed for the same payment, and then takes whichever lands.

An event is fixed to the book it names in its class root. A book with another kind of witness or signature is
another contract, for later events.

## 6. Reader rule

The reader rule is a pure function of its input: the same input gives the same result on every reader. Vectors:
`reader-v2.json` (cases, refused inputs, resumed reads and refused resumes; `vectors/README.md`).

### 6.1 Order, finality, input

```
Order.      Batches by contract index; inside a batch, places 0 .. 24. Nothing else orders the stream. A seat sale
            is placed among the batches by its block (§6.7).
Final.      Final up to the last batch in a finalised block; later state is provisional. On a rollup, a finalised
            block is one whose data is in a finalised block of the chain it settles to.
Input.      event       chainId, pool, eventKey, N, root (R_E), cancelled, cancelledFromBatch;
                        versions: (terms, fromBatch, time) in registry order; keys: the account's (key, fromBatch)
            count       the stream's count
            atBlock     the block the snapshot, the count and any sales were read at
            batches     (index, root, poster, time, blockNumber, payload or none), from the records
            covered     none (every batch from `from` on is given), or the keys whose batches are all given
            claimSecret 32 bytes
            hints       none, or a set of tags to try as first claims
            seats       none, or (book, versionBlocks, sales) (§6.7)
At batch b: T(b)    = the last version, in list order, with fromBatch <= b
            key(b)  = the last account key with fromBatch <= b; none if there is none
            time(b) = batch b's time
            start   = versions[0].fromBatch. State starts there; a batch below it is never judged.
            A later update never changes how an earlier batch was evaluated.
```

### 6.2 Refused input

An input that is not what its type says is refused, never read some other way, so two readers cannot differ on it.
A batch number (count, cancelledFromBatch, a version's or a key's fromBatch, a batch's index; the same fields of a
state, §6.11) is a whole number from 0 to 2^53 - 1: the most a JSON number holds exactly in JavaScript, and the
checkpoint's own limit (§7.8). The registry keeps a fromBatch as a uint48, so no real stream comes near it. A state's
other batch numbers (an unsupported class's from, a ticket's claimBatch and lastTouch) must be below its count.
A block number (atBlock, a batch's blockNumber, a versionBlock, a sale's block; the same fields of a state, §6.11) is a
whole number from 0 to 2^64 - 1: the checkpoint holds a block as a u64 (§7.8). Every other block number must be at or
below atBlock.
Refused: pool not 20 bytes; eventKey, root or claimSecret not 32; count not a batch number; no version; a
version's or a key's fromBatch not a batch number, or below the one before it; an account key not 20 bytes; a
hint not a 32-byte tag; atBlock not a block number; a batch's time, or a version's time, not a whole number from
0 to 2^256 - 1 (also when nothing in the read would encode it). A batch whose index is not a batch number, not above
the index before it or not below count; whose root is not 32 bytes or poster not 20; with no blockNumber, or one that
is not a block number, is below the blockNumber of the batch before it (equal is allowed) or is above atBlock. A
covered key not 20 bytes. With covered none: the batches with index >= `from` (§6.10) not exactly `from` .. count - 1
(batches below `from` may be given and are not judged). With `seats`, the refusals of §6.7. A resumed read adds the
refusals of §6.11 check 2. The event's own fields: chainId not a whole number below 2^256; N not a whole number from
1 to 2^32 - 1 (refused even when no version's class table is checked against it); cancelled not true or false;
cancelledFromBatch not a batch number. Vectors: `reader-v2.json` `refused`.

### 6.3 Versions: verdicts, stops, unsupported

```
Verdicts.   Every version's verdict as §4.14, for the event's N, eventKey and root.
Unsupported. eventUnsupportedFrom = the fromBatch of the first version, in list order, that is UNSUPPORTED.
Claim key.  A version's claim key is known when the version is not VALID, or its claimKey is empty, or it is
            0x01 || claimPublic. claimKeyUnknownFrom = the fromBatch of the first version whose claim key is not
            known: claims sealed to another key cannot be found, so nothing after it is settled.
Stop.       The stop version = the first version, in list order, that is UNSUPPORTED or whose claim key is not
            known. stopAt = the least of count and its fromBatch. No batch at or after stopAt is judged, also when a
            VALID version with the same fromBatch follows the stop version in the list.
Classes.    classUnsupportedFrom(c) = the fromBatch of the first VALID version, in list order and over ALL versions
            (also past the stop), whose class c has a payMode other than 1 or 2. Class c is unsupported at batch b
            when that is <= b. The result lists every such class (id, from), by id.
```

### 6.4 Posters and Counts

```
Posters.    posters(g) = the keys in T(g).posters, plus key(g): the issuer key always counts for its own events.
Counts.     Each batch g given, in index order, after the sales placed before it (§6.7):
              g < start: not judged.  g >= stopAt: the read ends.
              T(g) not VALID: nothing can apply, so the batch counts for nothing and its payload is not needed.
              (a) g's recorded poster P is in posters(g): all 25 places are read (§6.5).
              (b) otherwise, the tickets P owns as g begins (status owned, owner = P), in slot order, that have a
                  class in T(g) supported at g, misses < A, and could still be moved at g: v < 2^32 - 1, the class's
                  moveMode not locked, the locked bit clear, time(g) <= T(g).transferCutoff. With none, the batch
                  counts for nothing: only its record's poster was looked at, and its payload is not needed.
Missing.    A batch that counts needs its 4,000 bytes, checked against its root. Missing, not 4,000 bytes long, or
            not of chunk address root: the read stops there (missingFrom = its index). Every state from it on reads
            "unverified". A reader never skips a batch that counts.
Allowance.  A = 2 (P).
```
**Under (a)**, each place in order: if its tag is a tag awaited at that moment (a ticket claimed or moved at an
earlier place of the same batch awaits its new tags already), the entry is judged under that tag's family (§6.8) and
is never tried as a claim. Otherwise, with hints given and the tag not among them, the place is skipped; else it is
tried as a first claim (§6.6) and counted in `tried`.

**Under (b)**, for each of those tickets in slot order: its holder tag as the batch began. Every place carrying that
tag is judged under Move (§6.8), in place order, until one applies; one tag moves a ticket once. When none applies
(also when no place carries the tag), the ticket's misses go up by one. Nothing else in the batch is read for the
event: no claim is tried and no other tag is looked at. The entries applied are reported in place order. "Owns" is
the owner at that point of the stream: a batch that moves the ticket ends its poster's ownership for every later
batch.

### 6.5 State and awaited tags

```
State.      Per slot: (n, v, status, owner, flags), status unclaimed | owned | returned | void.
            Start (0, 0, unclaimed, 0, 0).
Ticket.     A slot with a first claim. It also has: its secret b; its class id (its class at the claim); claimTag
            (the hidden tag, or the sale's key part); claimBatch and claimPlace (a hidden claim) or saleBlock (a seat
            sale); ref (of its first claim); lastTouch; misses.
Awaited.    A slot with no first claim awaits no tag: its first claim is found by the claim key or the seat book.
            A ticket awaits its holder tag tag(n, v + 1) when owned and v < 2^32 - 1, and its organiser tag
            orgTag(n + 1) when n < 2^32 - 1, whatever its status. Each change of state replaces both.
Changes.    Every change of state sets misses to 0. A claim, a seat sale, a move to an owner other than RETURN and a
            reissue make the new owner a needed key (§6.9).
lastTouch.  The batch of the last entry at one of the ticket's awaited tags that was judged, applied or not, also
            when its class failed at that batch; none at a claim or a sale.
Misses.     How many batches under (b) read the ticket (as listed in §6.4 (b)) and applied nothing to it, since its
            last change of state. It never exceeds A.
```

### 6.6 First claim, pay mode 1

A place tried as a claim at batch g opens as §4.6 or is not a claim. It is the first claim of slot i (the slot in its
plaintext) when all hold:
- the slot has no first claim yet: the first valid claim of a slot in stream order wins, any later one is ignored;
- the slot has a class in T(g) with payMode 1, not unsupported at g;
- the Paid signer is key(g), or a witness in T(g) with time(g) <= notAfter and firstSlot <= i < firstSlot + slotCount;
- owner not 0 and not RETURN; ref not 0; flags & 0xFE = 0.

-> owned(owner, flags), n = 0, v = 0; b as §4.7; claimTag = the tag; claimBatch = g; claimPlace = the place; misses 0.
A claim that fails any check changes nothing and does not stop a later valid claim of the slot. A hidden claim of a
slot whose class has payMode 2, and a seat sale of a slot whose class has payMode 1, are ignored.

### 6.7 Seat sales, the full rule

Pay mode 2. The seat book's sale record of seat i is the first claim of slot i: owner and ref from the record, b from
the record's key part and the claim key.
```
Input.      seats = none, or:
              book          the seat book the sales were read from (20 bytes)
              versionBlocks one per version, in order: the blockNumber of the batch with index fromBatch (the
                            version's first batch); none when fromBatch >= count (that batch is not posted yet)
              sales         (index, slot, block, owner, ref, keyPart): every sale of the event in that book up to
                            atBlock, in the book's order (index = the book's count before the sale)
            The reader does not check the sales against the book's head: whoever fetched them does (§5.4). keyPart
            is taken as the 32 bytes recorded, also with its top bit set.
Refused.    book not 20 bytes; versionBlocks not one per version; a value given where none belongs, or none where
            one belongs; a value not a block number (§6.2), below the value of an earlier version, or above atBlock;
            a value that does not fit a batch given (the batch with index fromBatch must have exactly that
            blockNumber, a batch with a lower index must not have a higher one, a batch with a higher index must not
            have a lower one). A sale whose slot is not a whole number 0 .. 2^32 - 1; whose block is not a block
            number or is above atBlock; whose owner is not 20 bytes, or ref or keyPart not 32; whose index is not its
            place in the list (the first has index k0, the next k0 + 1, and so on; k0 = 0, or §6.11's); in an earlier
            block than the sale before it (the same block is allowed, and within a block the slots need not ascend); a
            slot in two sales.
In force.   The first version, in list order, is in force for every sale. A later version j is in force for a sale
            of block B when versionBlocks(j) is given and <= B: its first batch is in the sale's block or an
            earlier one. A version whose first batch is not posted yet is in force for no sale, whenever it was
            registered. The versions in force for a sale are the first k of the list, for some k >= 1: versionBlocks
            never go back, and every version with none comes after every version with one.
T.          A sale is judged under T = the last VALID version, in list order, in force for it. By verdict (§4.14,
            §6.3), a version in force for the sale is:
              UNSUPPORTED, or VALID with a claim key not known: it is the stop version or comes after it, so the
                                 stop version is in force and the verdict is not-read (below), before T is asked;
              INVALID:           passed over: never T, whatever its fields;
              VALID:             a candidate; the last one is T.
            What the verdict takes from T is its seatBook and class ranges, which the class root fixes alike for
            every VALID version (§4.14), and the class's payMode, which can differ between them.
Place.      A sale of block B is judged after every batch given with blockNumber <= B and before the first batch
            given with blockNumber > B, before anything is decided about that batch, including whether it counts.
            Sales of one block are judged in index order. "Batch given" is every batch of the input, also one
            below start or one that does not count. Sales left after the last batch given are judged at the end.
            When the read stops at a missing batch, sales not yet judged are not judged. When start > count, no
            sale is judged.
Judging.    Each sale is judged once. Its verdict is the first of these that holds:
              not-read           the stop version (§6.3) is in force for the sale; or the sale was not judged
              version-invalid    no version in force for the sale is VALID (there is no T)
              other-book         T.seatBook is not `book`
              no-class           the slot is in no class range of T
              class-unsupported  the slot's class has a classUnsupportedFrom version, and that version is in force
                                 for the sale
              not-seated         the slot's class has a payMode other than 2 in T
              slot-claimed       the slot already has a first claim
              bad-owner          owner is zero or RETURN
              bad-ref            ref is zero
              no-secret          X25519(claimSecret, keyPart) is all zero (§4.7)
              ticket             owned(owner, flags 0), n = 0, v = 0, class id = its class in T, b as §4.7,
                                 claimTag = keyPart, saleBlock = the sale's block, no claimBatch or claimPlace
            Every verdict but ticket and not-read is final: the slot stays unclaimed by that sale.
```
A read never changes its mind. A version is in force for a sale by the block of its FIRST batch. When a version is
registered its first batch does not exist, so every sale up to then keeps its version, and the version takes hold for
sales from the block of the next batch on the stream (anyone's). A new version therefore does not reach seat sales
until the next batch lands: it is not the lever for stopping sales; the seat book's `closeSales` is, and it works at
once. An INVALID version (a mistake in the terms) does not reach a sale: a sale made while it is the last version in
force is judged under the last VALID version before it, so the seats the book sells meanwhile are not lost (unlike a
hidden claim, a sale cannot be posted again once a corrected version lands). This gives the organiser nothing new:
every VALID version names the same book and class ranges, and what T decides beyond them, the class's payMode, a
VALID version could have decided anyway. Only a sale with no VALID version in force at all (the event's versions in
force for it are all INVALID) is version-invalid, and that is no claim for good.

A ticket made by a sale is in no `applied` list, does not change `tried`, has lastTouch none at the sale, and reports
its class's unsupportedFrom as any ticket does. Its owner is needed from the batch after the last batch given that
stands before the sale (§6.9). Vectors: `reader-v2.json` (`seat/` cases, `refuse/seat-*`), `seat-secret.json`.

### 6.8 Move, void, reissue

An entry at a ticket's awaited tag, at batch g: the slot's class in T(g) must exist and be supported at g, else the
entry is ignored. Open it with b (§4.8; an iv mismatch is ignored), recover the Entry signer S (none: ignored). Then
exactly one, by the tag's family:
```
Move     holder tag. status owned; kind 2; S = the owner at that place; the locked bit clear in the state;
         moveMode: locked -> never, exchangeOnly -> the new owner must be RETURN, gift -> any; new owner not 0;
         ref not 0; flags & 0xFE = 0; time(g) <= transferCutoff; if the new owner is not RETURN then v + 1 <= maxMoves.
                       -> v + 1; new owner RETURN -> returned(RETURN, flags); else owned(owner, flags).
Void     organiser tag. kind 3; owner = 0, ref = 0, flags = 0; S = key(g), or a delegate in T(g) with VOID and
         time(g) <= its limit. Any status.               -> n + 1, v = 0, void (owner 0, flags 0).
Reissue  organiser tag. kind 4; owner not 0 and not RETURN; ref not 0; flags & 0xFE = 0; S = key(g) (any status), or
         a delegate in T(g) with REISSUE and time(g) <= its limit (status void or returned only).
                                                         -> n + 1, v = 0, owned(owner, flags).
Anything else: no change; the tag stays awaited. The same bytes may be posted again later.
Delegates.  A delegate's limit = min(notAfter, the time of T(g) + 400 days (34,560,000 s)). A delegate carried into a
            later version gets that version's limit.
Bounds.     "<=" everywhere; no zero means "none". maxMoves counts per epoch n; returns are exempt and raise v.
            transferCutoff binds returns too.
Cancel.     Changes no state; readers keep evaluating. The door reads cancelled and cancelledFromBatch.
```

### 6.9 Coverage, needed keys, settled

```
Covered.    covered = none: every batch from `from` to count - 1 is given, and nothing is needed. covered = a list:
            every batch of those keys is given (and maybe others); a batch not given is simply not read.
Needed.     With covered a list, a key is needed from batch f:
              every account key, from its fromBatch;
              every poster of every VALID version, from that version's fromBatch (an invalid version's are not);
              the owner a claim, move or reissue at batch g makes, from g + 1;
              the owner of a ticket a sale makes, from the batch after the last batch given that stands before the
              sale (from `from` when none);
              a resumed read: the owner of every ticket owned in the state, from the state's count.
            needPosters = the needed keys not in covered, sorted; uncoveredFrom = the least of max(f, from) over
            them, none when there is none. A missing KEY is reported, never a missing batch.
Book.       needSeatBook = the seatBook of the first version, in list order and before the stop version, that is
            VALID, has a class with payMode 2, and whose seatBook is not `seats.book` (always so when seats is
            none); none otherwise. Sales of another book are no claim and say nothing of what the named book sold.
Settled.    A read is settled when hints are none, missingFrom is none, claimKeyUnknownFrom is none, needPosters is
            empty and needSeatBook is none. (eventUnsupportedFrom does not unsettle it; sales given but not read do
            not by themselves: the stop or the missing batch already does.) Only a read that tries every entry of
            every batch that counts settles a slot: a read with hints is provisional.
```
A reader that learns a new owner key asks the stream for that key's batches (`headsOf` first: most owners have none)
and reads again; the rounds are as many as the longest chain of owners.

### 6.10 Result

```
start, from         versions[0].fromBatch; the first batch this read judged (start, or a resumed read's state count)
evaluatedTo         missingFrom if set, else stopAt (exclusive)
eventUnsupportedFrom, missingFrom, claimKeyUnknownFrom, needPosters, uncoveredFrom, needSeatBook, settled
unsupportedClasses  (id, from) for every class with a classUnsupportedFrom, by id
cancelled, cancelledFromBatch      the event's
tickets             by slot: slot, classId, secret, claimTag, claimBatch, claimPlace, saleBlock, ref, state,
                    unsupportedFrom (its class's classUnsupportedFrom), lastTouch, misses
sales               one (slot, block, verdict) per sale given, in the order given; a resumed read lists the state's
                    sales first
applied, tried      the entries of batches that changed a state (batch, place, slot, rule, signer, state after),
                    in stream order; the places tried as claims
resume              the state §6.11 writes, or none
```
`applied` and `tried` are this library's output conventions: an implementation may report them differently. Every
other field is the rule. A start beyond count is not an error: nothing is read.

### 6.11 Checkpoint and resume

Part of the reader rule: a door may run on another implementation than the one that wrote its checkpoint's content.
The bytes and their sealing are each implementation's own (§7.8 is this library's); a door that cannot read another
maker's file reads from the start, which costs time, never correctness. A resumed read gives exactly what a full read
of the whole input gives, except `applied` (its own batches only), `tried` (its own count), `from`, and the coverage
fields `needPosters` and `uncoveredFrom`, which can be tighter (see Then, below).
```
State.      Written as `resume` only by a read that is settled, has evaluatedTo = count, has start <= count, and has
            no sale with verdict not-read. Fields:
              chainId, pool, eventKey, N, root   the read's event
              claimKey      the X25519 public key of the read's claimSecret (32 bytes)
              count, atBlock                    the read's
              versions      one per version, in order: pin = H(keccak256(terms), uint256 fromBatch, uint256 time),
                            fromBatch, verdict, block. For fromBatch < count: verdict = the version's (valid or
                            invalid) and block = versionBlocks(j) when seats was given, else none. For
                            fromBatch >= count: verdict none, block none.
              keys          the read's account keys (key, fromBatch), in order
              cancelled, cancelledFromBatch     the read's
              unsupportedClasses  the result's entries (id, from) with from < count, by id
              book          seats.book, or none when seats was not given
              sales         the result's sales (slot, block, verdict), in order
              tickets       the result's tickets without unsupportedFrom
            Not in the state: applied, tried, hints, payloads, the registry's address (the device's file binds it),
            each ticket's unsupportedFrom (recomputed from all versions at every read).
Input.      read(input, state). The input is as for a full read, at the same or a later block, except: batches holds
            only batches with index >= the state's count; seats.sales holds only the sales with index >= k0 = the
            number of the state's sales when seats.book is the state's book (another book's sales are that book's own,
            from index 0, as a full read takes them; check 4 then finds the book differs). With covered none, batches
            is every batch from the state's count to count. hints none.
Checks, in this order. The first that fails decides the outcome.
 1. A STATE NO READER WRITES -> contradiction. Any of: chainId not a whole number below 2^256 (as an input's, §6.2;
    the checkpoint holds 32 bytes, §7.8); pool not 20 bytes; eventKey, root or claimKey not 32; N not a whole number
    0 .. 2^32 - 1; count not a batch number (§6.2); atBlock not a block number (§6.2); book given and not 20 bytes.
    No version. A version whose pin is not 32 bytes, whose fromBatch is not a batch number or is below the fromBatch
    of the version before it; whose verdict is not valid or invalid when fromBatch < count, or not none when
    fromBatch >= count; whose block, when book is given and fromBatch < count, is not a block number, is below the
    block of an earlier such version, or is above atBlock; whose block is not none otherwise. The first version's
    fromBatch above count. A key not 20 bytes, or whose fromBatch is not a batch number or is below the one before it.
    cancelled not true or false; cancelledFromBatch not a batch number. An
    unsupportedClasses entry whose id is not a whole number 0 .. 2^32 - 1 or not above the id before it, or whose
    from is not a whole number >= 0 or is >= count. A sale when book is none. A sale whose slot is not a whole
    number 0 .. 2^32 - 1 or is the slot of an earlier sale; whose block is not a block number, is below the block of
    the sale before it or is above atBlock; whose verdict is not-read or not a verdict. A ticket whose slot
    is not a whole number below N or not above the slot of the ticket before it; whose classId is not a whole number
    0 .. 2^32 - 1; whose secret, claimTag or ref is not 32 bytes; whose ref is zero; whose secret is the secret of an
    earlier ticket (b hashes in its slot, §4.7, so two tickets never share one). A ticket with no saleBlock (a
    hidden claim) whose claimBatch is not a whole number from the first version's fromBatch to count - 1, whose
    claimPlace is not a whole number 0 .. 24, or whose slot has a sale with verdict ticket. A ticket with a saleBlock
    whose claimBatch or claimPlace is given, or for which no sale of its slot has verdict ticket and block =
    saleBlock. A ticket state whose n or v is not a whole number 0 .. 2^32 - 1, whose owner is not 20 bytes, whose
    flags are not a whole number 0 .. 255, or that does not fit its status: owned = owner neither zero nor RETURN and
    flags & 0xFE = 0; returned = owner RETURN and flags & 0xFE = 0; void = owner zero, v = 0, flags = 0; any other
    status does not fit. A lastTouch that is given and not a whole number from 0 to count - 1. misses not a whole
    number 0 .. A, or above 0 for a ticket that is not owned. A sale with verdict ticket and no ticket of its slot.
    Check 1 is about shape and fit, not truth: a held verdict other than `ticket` is taken as written; a state's
    truth rests on its writer (the seal, §7.8).
 2. THE INPUT ITSELF -> refused, as a full read refuses it (§6.2, §6.7), and also: a batch with index below the
    state's count; with seats.book the state's book, a sale whose index is not k0 + its place in the list; with
    covered none, batches that are not every batch from the state's count to count; hints given, also an empty set
    (a state holds what the full search found below its count, which a read with hints does not make).
 3. CONTRADICTION (the chain as read now is not the history the state was read from: shown, never silently
    replaced). Any of: chainId, pool, eventKey, N or root not the state's; the X25519 public key of claimSecret not
    the state's claimKey; count below the state's count; atBlock below the state's atBlock; atBlock equal to the
    state's atBlock and count above the state's count (a block has one count). The state's versions not
    a prefix of the input's: fewer versions than the state's, or a held version whose fromBatch or pin differs from
    the input's version at the same place; or a further version with fromBatch below the state's count. The same for
    keys (key and fromBatch). The cancel: the state cancelled and the input not, or cancelled from another batch;
    the state not cancelled and the input cancelled with cancelledFromBatch below the state's count. A batch given
    with blockNumber <= the state's atBlock. With seats: a version whose block the state holds and the input gives
    otherwise; a version with fromBatch >= the state's count whose versionBlock is given and is <= the state's
    atBlock. With seats and the state's book equal to seats.book: a sale with block <= the state's atBlock; a sale
    of a slot the state has a sale of. Last, a held version with fromBatch below the state's count that the state
    holds as valid, whose terms this reader also reads as VALID and name a claim key (not empty) other than
    0x01 || the state's claimKey: a read with that claim key would have stopped there, so no reader writes this
    state, and the pins alone cannot show it.
 4. NOT RESUMABLE (read from the start instead; not an alarm). Any of: a held version with fromBatch below the
    state's count whose verdict on this reader differs from the held one (also unsupported here); this reader's
    unsupported classes with from below the state's count (by id) differ from the state's; the book differs (the
    state's none and seats given, the state's given and seats none, or two different books).
Then.       As a full read, with: every ticket and every sale of the state loaded first (the owner of every owned
            ticket indexed; its awaited tags from its secret and state); batches judged from the state's count; the
            batch before the first one judged = the state's count - 1 (for placing sales and for a sale's needed
            key); needed keys only from the state's count (an account key or a valid version's poster from
            max(fromBatch, the state's count); the owner of every ticket owned in the state from the state's count).
            A resumed read can need fewer keys, and from later, than a full read given the same covered list: the
            full read must still read the batches below the state's count.
```
In JSON a state's block numbers (atBlock, a version's block, a sale's block, saleBlock) and chainId are decimal
strings. Vectors: `reader-v2.json` `resumed` and `resumeRefused` (only the outcome of a refusal is pinned).

## 7. The door

This text specifies one lead device. Several door phones paired to a lead device are later work (informative note at
the end of §7.7).

### 7.1 The lead device and its pass

The lead device is a reader (§6): it holds the claim secret, reads the chain itself and always reads with no hints
(only the full search settles which claim of a slot is first). The pass pins chainId, pool, registry, eventKey,
account, N, R_E, the terms versions (each by its pin, §6.11) and the key history ((key, fromBatch) in order), at
least one version. A pin list is compared with the chain's list as a prefix. Its secret authenticates what the
organiser gives the device; the checkpoint is sealed under a secret of the device's own (§7.8).

### 7.2 Sync

Everything at one finalised block that two RPC operators both show, by number and hash. The two must agree byte for
byte on the registry's answers (the registry's stream is the pinned pool; the event is registered to the pinned
account), the stream's count, the heads of the keys the read asks for (`headsOf`), the records of each version's
first batch (`recordsAt`, for versionBlocks) and the seat book's head of sales (`headOf`). Everything else (a key's
records, payloads, the book's seat count, `soldBlocks`, Sold logs) may come from either operator or any other source,
and counts only when proven: a key's records by their fold to its head (§5.1), payloads by their roots, sales by
their fold to the head of sales (§5.4). The device reads, fetches what each read names (the keys in needPosters, the
book in needSeatBook) and reads again, until neither read names anything. Batches below the event's start are never
fetched for it. Two RPC operators agreeing is never enough to add or remove a signer (§7.4).

**A device never replaces its view by one read at a lower block.** A finalised block that both operators show can be
below one they showed before (their backends lag by different amounts); a read there is true but older, and shows a
ticket voided or moved since as it was. The device keeps the view it has and syncs again later.

### 7.3 What a read says of one slot

In this order:
```
unsupported   the event is unsupported (eventUnsupportedFrom), or the slot's class is in unsupportedClasses.
unverified    missingFrom or claimKeyUnknownFrom is set; or a key in needPosters is an account key or a poster of a
              VALID version; or a sale of this slot was given and not read; or needSeatBook is set and the slot's
              class has payMode 2 in some VALID version; or the slot is owned by a key in needPosters.
state         otherwise: its state (unclaimed when it has no ticket), with
                touch     = lastTouch when it is after claimBatch, else claimBatch (none for a seat sale untouched);
                sold      = the ticket was made by a seat sale;
                deadSeat  = a sale of the slot has a final verdict other than ticket and other-book: the book sells a
                            seat once, so nothing can still land for it.
```
`other-book` is left out because it says something about the input, not the seat. Every VALID version names the
event's one book (the class root fixes it), so a sale judged other-book came from another book's list, and the
event's own book may still sell that seat.

### 7.4 Changes the pass does not pin

A terms version or account key that the pass does not pin is not used until the organiser accepts it on the lead
device, which then pins it. The device makes two reads at each sync: the **pinned** read, under the pinned prefix of
the chain's versions and keys, which alone admits; and the **shown** read, under everything the chain shows, which is
used only to answer "cannot confirm". When the chain shows nothing more they are one read.
- `unpinnedFrom` = the least of: the fromBatch of the chain's first version past the pinned prefix, the fromBatch of
  its first key past it, and the first batch (0) when the pass pins a version or key the chain does not show
  (**hidden**: the sync is older than the pass). Until it is none, every verdict carries the note "event changed".
- The account's current key under a read is its last key; when the pass pins a key the chain does not show, the
  pinned read's current key is the last key the pass pins.
- A slot is **touched** when unpinnedFrom is set and any of: its touch is at or after unpinnedFrom; it was sold by a
  seat sale and the change is hidden; the shown read's view of it is not a state, or another state, or another
  deadSeat (a seat sale has no batch to compare by).
- A version the device has not accepted that makes the event or the slot's class unsupported makes the ticket
  "cannot confirm" now, so accepting a change never turns an admission into anything else.
- Unpinned data never admits. The "list not final" note reads the later transferCutoff of the pinned terms and the
  shown terms.

### 7.5 Freshness, as facts of the sync

If, at sync, the finalised block's time was more than 30 minutes from the device clock, every verdict from that sync
carries the note "cannot confirm this is current". Every verdict also says how long ago the device synced, by its own
clock: a door that synced and then went offline keeps working, and says how old its view is. At sync the device also
compares its clock with the latest block's time from both operators (the lower of the two) and warns when they
differ by more than 30 seconds ("check this device's clock"). It never takes its time from an RPC. Every verdict
carries the note "list not final" until the finalised block of its last sync is after transferCutoff; the note stays
while the pinned terms in force are not VALID, while the change is hidden, or while an unpinned change is shown and
the shown terms in force are not VALID.

### 7.6 Scanner checks

The terms in force under a read are its latest version's, when VALID; their time is that version's time. Checks in
order; every failure names its reason.
```
1. Shape: version 1, no unknown parts bits, and the length the parts give (94, 202, 102 or 210)     else "unreadable"
2. The QR's 4 eventKey bytes are the pass's                                                     else "other-event"
   slot < N                                                                                     else "no-ticket"
   the event not cancelled                                                                      else "event-cancelled"
3. The owner's signature recovers `owner`: DoorPass for a static code, DoorPassLive over the code's own `at` for a
   live one; a promise's signature recovers a signer. Both follow §4.10.                        else "bad-signature"
   So grey and amber are only ever shown for a code that the key it names signed.
4. Pinned read: the slot unsupported -> grey "unsupported". Shown read: unsupported -> grey "unsupported". Pinned
   read: unverified -> grey "unverified".
5. Owned with owner = the QR's owner: a counting refusal for (slot, n) -> red "refused by the organiser"; touched ->
   grey "event changed"; an unpinned change under which a refusal counts in the shown read -> grey "event changed";
   otherwise admit "on chain" (or red "already in" when the slot was admitted).
6. Touched: a counting refusal for (slot, the promise's epoch) -> red "refused by the organiser"; otherwise grey
   "event changed".
7. With a promise: a counting refusal for (slot, its epoch) -> red "refused by the organiser". The promise is live
   (device time <= expiresAt) and fills the slot: (unclaimed, n = 0, epoch 0, not a dead seat) or (returned or void,
   epoch = n + 1). Its signer holds under terms t when t is VALID, the slot is in a class of t, and: epoch 0 - the
   current key for a class whose payMode is not 2 (the key cannot sell a seat in the book), or a witness in t with
   device time <= notAfter and the slot in its range; epoch >= 1 - the current key, or a delegate in t with REISSUE
   and device time <= its limit. Live and filling: with no unpinned change, it holds under the pinned terms -> admit
   "by promise" (or "already in"); with one, the change is hidden or it holds under the pinned or the shown terms ->
   grey "event changed".
8. Otherwise: owned -> red "another owner"; a hidden change -> grey "event changed"; else red "no ticket".
9. One admission per slot: the device writes the admission (event, slot, device time, "on chain" or "by promise") to
   its own store **before** it shows green, and a store write that fails shows no green. A door reopened after it was
   closed reads its stored admissions back before its first scan (`DoorV2`, `scanAndKeep`).
   Refusals (§7.7) are kept the same way: the device stores one before it says it has it, and reads them back before
   its first scan. Left out, a refused ticket is green again.
   One door at a time holds an event's admissions on a device. A sync changes that door's view, never the door: a
   second one read from the store while a write is pending would admit the same ticket again.
10. Live codes (door policy, §7.7): when the policy asks for live codes, a code that is static ("live code needed"),
   or live with `at` more than the tolerance from the device clock either way ("code out of date"), is held back
   (amber, "show the code again") wherever it would be admitted or grey. An amber answer is not an admission attempt.
   The policy never turns a refusal into anything else, and with live codes not required, a live code of any age
   counts as a static code.
```
A live promise never outranks an owner, and a counting refusal always refuses. A seat the book sold as no ticket is
"no ticket", also with a promise.

### 7.7 Door policy and refusals

**Door policy.** Set by the organiser in the pass and changeable on the lead device: whether only live codes are
admitted, and the tolerance (90 seconds (P), to be measured). A copied live code works for the tolerance plus however
far the holder's clock is ahead of the door's: at most twice the tolerance. A tolerance under about 60 seconds needs a
tighter clock warning too. Every ticket keeps a static code, so it can always be admitted where the organiser
chooses: a help desk that checks the holder, or live codes switched off on the lead device. Nothing the policy does
needs an operator. On "code out of date" the device shows how far the code's time is from its clock, so staff can
tell a wrong phone clock from a copy. A live code proves that the owner key signed at about that time; it does not
stop a holder who passes on the key itself or who signs codes ahead of time. A copied code still admits only once.

**A refusal for (slot, e) counts** under a read when its Refuse signature (§4.10) recovers the read's current key, a
delegate with VOID in the terms in force with device time <= its limit, or the key that signed this QR's promise when
e is that promise's epoch. A refusal by a witness therefore counts only through the promise in the QR shown: to stop a
ticket that is already owned on chain, the refusal must come from the issuer key or a delegate with VOID.

**A refusal as bytes** (PROVISIONAL), for a file or a QR (base45 text, as a ticket): 106 bytes = `0x52 || version 1 ||
eventKey (32) || slot (uint32) || epoch (uint32) || the compact Refuse signature (64)`, integers big-endian. A decoder
refuses another length, format or version; whether the signer counts is judged at each scan as above. Vectors: `refuse.json`.

The scanner should be installable, work with no network, and have its build pinned by hash.

*Informative - several phones (later).* The lead device decides; other phones are paired to it in person and send each
scan to it, sealed and signed, with a claim id. The lead answers `admitted` to the first claim on a slot and
`already-in` to every other, signed. No signed answer within a few seconds: grey "couldn't confirm", never green.
Messages may go through any relay, which can drop or delay but never read or forge. One phone alone is its own lead.

### 7.8 This library's checkpoint file

Normative for this library's door only (§6.11): another door keeps its own format and reads this one from the start.

**What it holds**, as one set of bytes under one seal: the pinned read's state; the shown read's state when it is
another read; each key's own head at that block (key, count, accOf), strictly ascending by key; and, exactly when the
pinned state has a book, the event's head of sales there (count, fingerprint). No stream head: a schema 2 door never
reads the stream's records, only each key's own. Both states are of one event, one claim key, one count, one atBlock
and one book.

**When written.** After a sync whose pinned read wrote `resume` and, when the shown read is another read, whose shown
read wrote one too. Otherwise the device keeps the file it had. A key's head not refreshed by this sync is carried
forward from the file. Admissions are not in it: the device keeps them itself.

**How used.** The sync resumes both reads from it: the shown read from the shown state (the pinned one when there is
none). When the pins cover everything the chain shows, the pinned read is the shown read and resumes from the shown
state too, also when the pinned state would fit the pins: only the shown state holds what the device was shown, so
only it can be contradicted by the chain. Otherwise the pinned read resumes from whichever state the pins continue
(the pinned one, or the shown one when the organiser has since accepted everything the file showed). The shown read
runs first: what the chain shows is what can contradict the file. When the pins continue
neither state (the organiser accepted part of it), or the reader finds the file not resumable, the event is read from
the start and the sync says why. A contradiction fails the sync ("checkpoint contradicted"): shown, never silently
replaced. A finalised block of the sync below the file's atBlock is an operator lagging, not a contradiction: the
sync fails before anything else is read ("behind checkpoint"), and the device keeps its view and its file and syncs
again later. The file does not guard the view in use, which can be newer than it (§7.2): the device hands the sync
that view's block (`notBelow`), and a lower one fails the same way; `DoorV2` refuses an older view when it is set.
Each key's records are fetched from its head in the file, the sales from the head of sales in the file when the book
is the state's; a head below the file's fails the sync ("head below checkpoint"), and records or sales that
do not fold from the file's point to the chain's head fail it ("own records do not reach head", "sales not proven").

**Bytes.** Integers are unsigned big-endian: u8, u32, u64; chainId 32 bytes. `maybe X` is one byte 0 (none) or 1 then
X; any other byte is refused. A list is a u32 count then its items. A batch number is a u64 no larger than 2^53 - 1;
block numbers are u64.
```
state (0x21)   0x21, chainId (32), pool (20), eventKey (32), N u32, root (32), claimKey (32), count u64, atBlock u64,
               u32 #versions, each: pin (32), fromBatch u64, verdict u8 (0 none, 1 valid, 2 invalid), maybe block u64,
               u32 #keys, each: key (20), fromBatch u64,
               cancelled u8 (0 or 1), cancelledFromBatch u64,
               u32 #unsupportedClasses, each: id u32, from u64,
               maybe book (20),
               u32 #sales, each: slot u32, block u64, verdict u8 (0 version-invalid, 1 other-book, 2 no-class,
                              3 class-unsupported, 4 not-seated, 5 slot-claimed, 6 bad-owner, 7 bad-ref,
                              8 no-secret, 9 ticket),
               u32 #tickets, each: slot u32, classId u32, secret (32), claimTag (32), maybe claimBatch u64,
                              maybe claimPlace u32, maybe saleBlock u64, ref (32), n u32, v u32,
                              status u8 (0 unclaimed, 1 owned, 2 returned, 3 void), owner (20), flags u8,
                              maybe lastTouch u64, misses u8
checkpoint (0x22)
               0x22, u32 #keys, each: key (20), count u64, accOf (26),
               maybe (sales count u64, fingerprint (26)), the pinned state, maybe the shown state
```
A decoder refuses another format byte, a count larger than the bytes left, bytes left over, and a checkpoint whose two
states are not one read, whose sales head does not go with a book, whose sales head counts other than the pinned
state's sales, whose shown state holds another number of sales than the pinned one, or whose keys do not strictly
ascend. The encoder refuses to write the same.

**Seal (0x23).** AES-256-GCM under a key from a secret of the device's own (never the pass secret, which the organiser
and every door hold) and the event's claim secret:
```
salt       32 random bytes, fresh for every file
(key, iv)  HKDF-SHA256(IKM = the device secret (>= 32 bytes, or a non-extractable key), salt,
                       info = "receipt-pool/door-checkpoint/v2" || 0x00 || claimSecret, L = 44):
           the first 32 bytes the AES-256 key, the last 12 the GCM IV
header     0x23 || salt || count u64 || atBlock u64                      49 bytes, in the clear
binding    chainId (32) || pool (20) || registry (20) || eventKey (32) || N u32 || root (32)    from the pass
file       header || AES-256-GCM(key, iv, plaintext = the checkpoint bytes, AAD = header || binding)  (16-byte tag)
```
A fresh salt gives a fresh key per file, so an IV never repeats under a key. The count and block stand in the clear,
so a device can tell which of two files is later without opening either. They are authenticated only when the file
opens: a device steered by changed header bytes picks a file that does not open, or the older of two, which costs a
read from the start (or again from the older point), never a wrong answer. Opening fails, and the device reads from
the start, on any failure: another format, another event or registry, another device or claim secret, bytes changed,
or content whose pinned state is not of the binding's event or whose count or atBlock differ from the header's.
Covered by `test/checkpoint-v2.test.ts`; no vector file pins these bytes.

**Door file (0x24, sealed 0x25)** (PROVISIONAL). For a door reopened without the network: the checkpoint and the kept
data of the sync that wrote it, under one seal. The kept data is what a view needs beyond the states: each version's
terms and time (the states hold only their pins), and the sync's times.
```
door file (0x24)
               0x24, u32 length, the checkpoint bytes (0x22 ...), u32 #versions (one per version of the shown state,
               the pinned one when there is none), each: u32 length, terms, time u64,
               syncTime u64, deviceTimeAtSync u64, maybe latestBlockTime u64
sealed (0x25)  as 0x23 with header 0x25 || salt || count u64 || atBlock u64 and
               info = "receipt-pool/door-file/v2" || 0x00 || claimSecret
```
A decoder refuses what a checkpoint decoder refuses, and a version whose `versionPin(terms, fromBatch, time)` is not
the state's pin. `doorViewAtCheckpoint(pins, checkpoint, kept, claimSecret)` rebuilds the registry snapshot from the
states and the kept versions and resumes both reads at the checkpoint's own count and block, with no batch or sale
after it: under the same pins every code gets the verdict it got under the view the sync returned. Under pins that
accept part of what the checkpoint showed it throws `CheckpointNotResumable`: the door syncs before it scans. A
device reopened writes nothing new into the file; its admissions and refusals it keeps itself (§7.6 step 9).

A door reopened from its file stands at the last sync that left one, which can be older than the view it had when it
closed (a sync that leaves no checkpoint leaves no file): it syncs before it scans when it can, and its verdicts say
the sync's age. An older file put back in the device's storage opens too; no seal can tell. These bytes never leave
the device that sealed them, so no two makers need to agree on them: a device may keep the same data another way, and
a change here costs one sync. Covered by `test/door-file.test.ts`.

## 8. Flows (informative)

- **Create.** On the organiser's device: k_E, the claim key, the class table and its root; copies of k_E kept where
  the organiser can recover them without any operator. The terms name the witnesses (range = the allocation each
  attests), the posting services, the seat book for seated classes, and any delegate. The account sends `setKey`
  (once), then `register`, and for seated classes the seat book's `register` with the same salt.
- **Sale, unseated.** The buyer's device makes x and the hidden tag per ticket and sends (tag, owner, ref) with the
  order. After payment the witness picks a free slot **at random** in its range (never in index order: i would be the
  count), signs `Paid` and a `Promise` (epoch 0, live until the doors close) and returns them. The device checks both
  against the terms in force before it seals (`checkWitnessed`): the `Paid` names the ticket it ordered, its slot is in
  the class it ordered, of pay mode 1, its signer is a witness listed for that slot in its time, and the promise names
  the same slot, owner and ref at epoch 0, by such a witness, not run out. It refuses an order whose answers name one
  slot twice: only one of the two could be a ticket. The device then seals each claim to the claim key, pads the
  order and submits it to the posting services. The ticket works from that moment by its promise.
  The order sealed to the organiser carries, per ticket, slot and tag (the sale log).
- **Sale, seated.** Pick seats -> reserve (pass witness) -> pay -> buy (pay witness). The purchase is final when the
  book records it; nothing waits for a batch. The pay witness also signs a `Promise` (epoch 0) for each seat and is
  listed in the terms as a witness for the seat range, so a door that has not yet read the sale in a finalised block
  admits by promise as for an unseated ticket. Gifts, returns, voids and reissues then run in the pool.
- **Holders without an app** (a ticket delivered by email): the claim sets the locked flag; the QR is the owner key's
  DoorPass signature plus the promise. The ticket's owner key and b travel in the fragment of a link, never sent to a
  server.
- **Gift** (gift class): the holder signs a move to the friend's key; one waiting entry per slot.
- **Return listing** (exchangeOnly, the default against touting). The holder signs a move to RETURN and hands it to
  the seller, which does not post it. When the class sells again the seller prefers listed slots, oldest listing
  first: it lands the return and, once that is final, reissues the slot to the new buyer (a delegate with REISSUE, or
  the organiser's device). Unsold by transferCutoff: the return is never landed and the holder keeps the ticket.
- **Refund.** The organiser's device (or a delegate) posts a void; until it lands, a signed `Refuse` reaches the door
  by any channel.
- **Cancel.** The account cancels; refunds go through the sale's own channel.
- **Holder key rotation.** Gift class: self-moves. Locked or exchangeOnly: a holder-signed request, then a void and a
  reissue to the new key.
- **Removing a signer.** An entry, claim or promise counts only while its signer is in force. Before a terms update
  that removes a witness, the organiser posts every waiting claim that witness signed (it holds them, sealed with the
  orders) and waits until they are final. In an emergency it sends the update at once and afterwards reissues those
  tickets itself and gives each buyer a new QR. The same holds for what an issuer key signed before a `setKey`. To
  retire a witness entirely: that step, then the terms update removing it; its unsold slots stay unclaimed and can be
  sold later through another witness.

## 9. Posting (informative)

- **Anyone can post** from a plain key: a key with no code and no delegation. Which batches an event's readers read
  is §6.4. A posting service keeps the timetable below. The mirror stores each batch on Swarm through `/chunks` once
  it is in a finalised block; a batch that is not final is never uploaded.
- **Who pays.** A poster signs `Post`; any relayer sends it (§5.1). A relayer pays for every batch of a poster it
  serves, or none: never for chosen batches. Posters hold no funds; gas keys hold no authority.
- **Poster sets.** The main poster and the standby are each a published set of keys (a poster set). A batch of any
  key of the set is that poster's batch. Each key has its own gas key, used for nothing else, and its own count.
- **Window.** The window length L is an even number of seconds (P: 600). Windows start at multiples of L in unix
  time. The first half of the window starting at W is W .. W + L/2 - 1, the second W + L/2 .. W + L - 1. One batch a
  window at the base rate. When a batch falls due is read from the latest block's time, never the machine's clock.
- **Sending.** A refused post is a transaction in a block with its whole payload in its input (§5.1); a post that
  dies unlanded was seen by the operator it was sent to and by the sequencer. Either can be set beside the batch its
  entries go out in later: the 160-byte strings in both are the real entries, the rest filler. So:
  - **A sent payload is frozen.** Once a batch has been shown to any operator (sent, or simulated: a simulation
    shows it as much), its entries go out again only as the same 4,000 bytes, under a new `Post` signature (a new
    deadline and, if needed, a new seq). A pending post is replaced at the same gas nonce only by the same batch
    with both fee fields raised (P: 25%), at most twice; its first price leaves room for both raises under the fee
    ceiling, and a post still pending after them waits for its margin. A batch is taken apart into its entries again
    only once it is dead and one of its entries stands in another batch of either poster set, final or as of the safe
    block; what that shows, it shows only to whoever saw the dead batch. An entry of it seen in such a batch at the
    latest block alone holds the dead batch where it is, neither sent again nor taken apart: a reorg may take that
    other batch away, and its bytes then go out again (Bound entries, below) until they stand at the safe block. A batch is dead when a safe block (Turns) is timed past every
    deadline it was signed with and its root is in no batch of either poster set as of that block (a batch of any
    other key keeps none alive). A dead batch is taken apart only once its key's nonce at the safe block has passed
    every transaction it was sent in, and only if none of them carried it on chain. A batch is public for good once
    the poster has seen its bytes in a block (a read showing it at any block, or its own post mined and refused or
    landed), in a block kept or since replaced: it is never taken apart, and goes out again, if at all, only as the
    same 4,000 bytes: once none of its real entries is still waiting, and no entry the poster holds is bound to its
    bytes, it is retired and never sent again (Bound entries, below). Its entries are bound to those bytes in both
    sets (Bound entries, below), so the other set never places them in a payload of its own once a read of it has
    shown the batch with its bytes. A post of its own still pending when a read shows another batch of either set sharing a real entry with it is replaced at that read
    (Nothing pending past its margin, below): only its operator holds its bytes yet. The poster sees only what its
    reads show. A post mined in a block that was replaced before any read of the poster showed it, refused or landed,
    leaves nothing to find: the poster takes its batch apart like any other dead one, and whoever kept the replaced
    block can set it beside the batch its entries land in. The same holds for a set that placed an entry before any
    read of it showed a batch of the other set carrying it, when its post was in a block before a read showed that
    batch, or a third party landed it after the replacement went out. A batch not yet final that a read shows without
    its bytes (no source gave them, or the poster has not asked for them yet) binds nothing. While a read shows it so,
    the poster's batches carry filler only, and it keeps the batch's root and raises an alarm on every tick until a
    read shows the batch with its bytes, or the poster takes it in as final, which needs its bytes too: a batch final
    without them stays noted. If the batch leaves the chain first, nothing holds its entries:
    the poster may place one in a new payload, and whoever kept the replaced block can set the two side by side.
    Signing the same batch again with the same seq needs no such wait: of two posts with one seq only one can land.
  - **One unlanded post a poster key.** No `Post` is signed for a key while an earlier one of that key has neither
    landed (its root in a batch of either poster set at the latest block both operators show) nor died, or while a
    transaction of its gas key is unmined. A key whose previous batch was landed by someone else's transaction
    posts again only once that landing is at the safe block: nothing ties that landing to the key's own nonces, so
    a reorg could drop it from under the next post. A seq then never goes stale in normal running. More throughput
    is more poster keys, never a deeper queue on one key.
  - **Nothing pending past its margin.** A post still pending is replaced at the same gas nonce by a zero-value
    transfer to its sender once the later of the latest agreed block's time and the poster's own clock, plus the
    margin, is past its deadline, so it cannot land late as a public refusal. The clock can replace a post or hold a
    send; it never gives a turn or a deadline. This step needs no read of the stream and is taken first in every
    tick, from the poster's own record and its clock alone (a replacement for a post already mined only fails; a post the
    poster itself saw landed by its own transaction, its batch then at the safe block, needs none). With
    no read it cannot tell whether the post it replaces landed, so every later post of the same key is replaced with
    it: a later post mined behind the replacement would be refused BadSeq. The price is a later post replaced that
    would have landed. Every replacement already in the record goes out again in this step on every tick, whatever its
    batch became since, so a lost request or a pool that dropped it cannot leave a post to be mined past its deadline
    while the reads fail. One exception: later posts of the key signed since, behind a replaced one that had landed,
    have no replacement of their own. The send operator is then asked first which nonces are used in a block. At a
    used nonce nothing goes. Among the free ones (a reorg took a landing), the first such post behind a replaced one
    is replaced too, with every post after it, before that one. No answer: no replacement goes at or below the
    last such post, with an alarm, until an answer or a read comes, since a post behind a free nonce is not
    mined. One case stays open: the reorg puts the landed post back, it passes its deadline with still no answer and
    no read, and it is mined refused, its payload public before, with the post behind it.
    Replacements go out highest nonce first: none below one the operator did not take, so no
    later post is mined behind the one that dooms it, and none below one it answers as already spent, since nonces are
    spent in order. Once the reads answer, the same tick also replaces a post behind a replaced one that did not land
    (it would be refused BadSeq) and the poster's own copy of a post a third party landed first. A post whose batch
    shares a real entry with another batch a read shows in a block is replaced, with every later post of its key, by
    the same walk from that read, also when the latest read then fails.
  - **Sent to one operator, never one that shows its pool** (serves `txpool_*` to the public). The poster asks it
    `txpool_status`, `txpool_content` and `txpool_inspect`, each on its own, and does not start on any answer
    unless the operator is the poster's own.
- **Turns.** A main and a standby poster set take turns, decided from block timestamps only, never a machine clock.
  A poster's right to post comes from a block it will not see replaced: the safe block both operators show (the
  lower of the two, the other showing the same hash and time), never the latest one. On an OP-stack chain a safe
  block is derived from data already on the base layer, so the sequencer alone cannot replace it; a finalised block,
  minutes older, would leave the standby no turn in the window it reads.
  - The main may sign for window W once such a block is timed in W: with deadline W + L/2 - 1, or with deadline
    W + L - 1 once it has read there a batch of its own set timed in the first half. A main holds a window by
    landing a batch in its first half; the standby is then shut out of it.
  - The standby may sign for W, with deadline W + L - 1, from ONE such block timed W + L/2 or later, with every main
    batch as of that block, and only when none of them is timed inside W.
  - Whether there is still time comes from the latest block both operators show (the lower one): a post is signed,
    sent or sent again only while that block's time plus the margin (P: 30 s) is at or before its deadline, and
    nothing is sent unless the machine's clock is within (P) 10 s of that block's time. The clock never decides
    whose turn it is; it can only stop a send. A latest block in a later window than the right's block gives no
    turn; a safe block more than about L/2 minus the margin behind the latest gives neither poster one (both fail
    closed).
  - So no window holds a batch of each. A standby batch in W follows its snapshot block, timed W + L/2 or later. A
    main batch in W with the first deadline is timed before that block; one with the second is signed only after a
    batch of its set timed in W's first half, which is also before that block. Either way the snapshot shows a main
    batch in W, and the standby stays out.
  - The stream has no "not before": after a reorg a post can land in a rebuilt block of an earlier window, beside
    the other set's batch there. Rights read at a safe block are the poster's answer.
  - A key of a poster set is never driven by anything that does not keep these rules (an old build, a hand-made
    `post`), and poster keys hold no funds: one main batch that lands after the standby's snapshot puts both in one
    window, and no rule on the standby can prevent it.
- **Places.** Place 0 is the stamp place (a stamp list or filler, never a ticket); places 1-24 shuffled. This is
  posting practice, not a reader rule: a reader reads place 0 like any other.
- **Never the same bytes twice in the batches of one poster set,** but a batch's own bytes again. A poster drops an
  entry whose own bytes are final in a batch of its own set or of the other set; a tag final under other bytes
  settles nothing, so the poster still posts the entry once.
- **Bound entries.** Every batch of either set that a read of the poster shows in a block (finalised, safe or
  latest) is journaled with its 4,000 bytes (a batch of its own by its root alone: its record holds them). Each of
  its places not yet final is bound to those bytes until a batch carrying it is final: a reorg that takes the batch
  out of the chain takes it from no one who kept the block, so a bound entry goes out in no other payload, also one
  handed in later. A place that two such batches carry is bound to the first a read showed with its bytes; a later
  one never moves it. A place of a batch of the poster's own that it will never send again (retired: no real entry of it
  still waiting, and no entry the poster holds bound to its bytes) is dropped when handed in, since nothing else could
  carry it. While the batch stands in a block at the poster's latest read, its own landing carries the entry and
  nothing more is sent. Once it stands in none, a poster of either set holding an entry bound to it, queued or in a
  dead batch of its own that waits to be taken apart and of which no post can be mined any more (as for taking one
  apart, above), posts those same bytes again under its own key in its next base slot or level's slot (a batch of its
  own set goes out again as itself instead, on these same terms when none of its own entries is still waiting), once no
  other batch a read shows carries the entry (that one may yet be final) and no payload is missing (below). In the stream twice, the bytes count once (an entry that applied moved its ticket's awaited tags on, §6.5; a slot's
  first claim wins, §6.6). Its own set may be dead, or may never have seen it. Batches of any other key are not read
  for this and settle nothing: a copy of a waiting entry in a stranger's batch never makes the posters drop it. Before
  any batch carries entries, the poster has read every batch of both sets up to the latest block both operators show,
  through their own records (`headsOf`, `ownRecords`), each with its payload; while a payload is missing, a batch
  carries filler only. Every batch the other set could land in the window before is timed before that block, so its
  entries are dropped. Queue length and landing position are never reported.
  An entry its sender also posts by another route can show twice. A holder who posts a move themselves and also
  hands it in shows which of the posters' places matched: only the holder can cause it, and a device that posts for
  itself does not also hand the entry in. After an outage of both posters in which the organiser posted waiting
  claims from its issuer key, the posters, back, still post those claims, and anyone can count how many places of
  the organiser's batch were real; that batch already named the organiser and the time.
- **Passes** *(not yet built)*. One pass = one place in one period (P: a day): a blind signature (RFC 9474) by the
  issuer's key for that period over a random value the client chose. An order of q tickets gets `pad(q)` passes for
  its entries and one more for each ticket (its first move); any pass may be exchanged once at the issuer for a pass
  of the current period, so a ticket can move once a period with no account and no request that names it. Sales and
  moves use the same passes: a poster cannot tell a sale from a gift or a decoy. At least 18 places a batch go to
  entries with a pass; at most 6 to an open, pass-less route (rate-limited, at most two different entries a tag).
- **Padding**. `pad(q)` = the smallest of (P) 2, 4, 8, 12 that is >= q; an order holds at most (P) 10 tickets. The
  device submits exactly `pad(q)` entries: its claims, and uniform random 160-byte decoys for the rest, in uniformly
  random order, no two alike (`padOrder`). It makes the set once and keeps it before the first send: a retry sends the
  same bytes, since fresh decoys would show which entries stayed (the claims).
- **Filler.** The poster fills every place that has no entry with 160 uniform random bytes.
- **Booking.** An announced on-sale books `ceil(3S / 18)` extra batches ((P) 3 places a ticket, the same in both sets;
  S = its announced supply, N if none), posted evenly through its first hour; booked at least an hour ahead from public
  facts only; never extended, cut or reshaped; never by the count left. A ticket sold alone is padded to two entries, so
  two places a ticket carry a sell-out in single tickets with none over, and every place that goes out while the first
  buyers still pay is lost: a third over leaves room for that. The till names each booking itself: the same name sent
  again is the same booking, and another under it is refused. A poster that was down until less than an hour before the
  on-sale refuses the booking, so a till books well ahead, and tries each set until it answers. Batches beside the
  windows' own go out at most at the pace the poster's keys were measured to land; a booking too large for its hour runs
  on at that pace, and the late bookings of several tills take turns at it.
- **Rate levels.** Level k (0 to (P) 3) posts `8^k` batches every window: the window's own and `8^k - 1` more, at times
  fixed by the window and the level alone, each built as the window's own batch is, full or not. One not posted by its
  window's end is not made up. Booked batches keep their own times and go first.

  At each window's end the poster reckons, for each till with a share: `waiting` = its entries that no batch in a block
  carries and that are in no batch of this poster still standing; `booked` = 18 x the batches still to post of that
  till's bookings whose start has passed, however late they run (a booking not yet started counts nothing, nor a batch
  that was the other set's to post); `rest` = waiting - booked, not below 0. Open entries and a till without a share
  count nothing. `R` = the sum of the rests. `I` = the same sum over the entries handed in during the last (P) 6
  windows, less 18 x the booked batches due in them.

  Up: to the lowest k with `R <= 6 x 18 x 8^k`, when above the present level; never above the highest level the operator
  uses, never above the fee ceiling, never while a payload of the read is unknown (it reckons again at the next tick
  that knows). Down: one level, when (P) 36 windows have passed since the level last changed and
  `R + I <= 6 x 18 x 8^(k-1)`. Windows count by block time, whoever held the turn and whatever the gas price. The level
  and the window it changed at are written down before the first batch at that level is made. A window's end the poster
  did not run at is not reckoned later.

  Each set reckons the level at every window's end, with the turn or without. A set whose turn follows the other's posts
  takes the higher of its own level and the level the other showed: the highest k with (its batches in a window - the
  booked ones among them) >= `8^k / 2`, over the last two windows the other can have posted in, since it may have died in
  the last. The booked ones among them: those due in that window, and those late from the windows before, counted on from
  the taker's own last batch, as many as the window's batches less one can be. If the level shown is above its own, the
  taker holds it from the window the other first showed it in, so the 36 windows go on and never begin again. A level
  last shown more than 36 windows ago counts nothing. A set that was down through the rise, and reads only windows the
  other held for a short time, can take one level too low, and come down early by it. A set that lacks a booking the
  other has takes its batches for a level.

  Levels and their changes are public; the queue is not. (Where spare places are not given to tills, each till is
  measured alone: `rest <= 6 x share x 8^k`.) The operator can lower the highest level at any time; the level then comes
  down at once.
- **Fee ceiling.** Above a published gas price the poster skips windows until the price falls back, but never posts
  fewer than one batch an hour. The ceiling bounds the chain's own gas price alone; the fee the base layer charges
  for a batch's bytes is not yet counted.
- **Mirror.** Every batch from every poster goes to Swarm, junk included, as the chunk it already is, once it is in a
  finalised block; anyone checks it against the stored root. A poster does not upload its own batches separately:
  a batch uploaded before it is final could be replaced by a reorg and stay on Swarm beside the batch that replaced
  it, for as long as its postage lasts. No reader needs a batch's Swarm copy before it is final. The mirror also
  stores each record page (§4.13) through `/chunks`, once the last batch of the page is final.
- **If the posters stop.** With the main and standby gone, the issuer key may post (it counts by rule), and a holder
  may post a move of their own ticket (§6.4 (b)), paying or through any relayer. The time of such a post shows. A
  first claim not yet in the stream rests on its promise until the doors close.
- **Every poster:** an entry is stored before the sender gets an acknowledgement, and stays queued until its batch is
  in a finalised block. When a batch is sent, its fee and the key used never depend on what it holds.
- The poster is a liveness and privacy role, never a trust role: it cannot forge, change or take a ticket.

## 10. Timestamps

Stamp entry at place 0: `tag = H(DOM_stamp-tag, chainId, pool, listRoot)`; `stampKey = H(DOM_stamp-key, chainId,
pool, listRoot)`; `body` = first 128 bytes of `H(DOM_stamp-ks, stampKey, uint256(0)) || ... || H(..., uint256(3))`;
listRoot = the Swarm address of a list chunk of up to 128 item addresses. Proof = item -> list chunk (BMT path) ->
the stamp's tag segment in the batch (segment 100) -> `batch(index).time` (one `eth_call`). It proves "existed by",
not authorship. Precision: one window. The collector can leave an item out, never fake a time. Vectors: `stamps.json`.

## 11. Extensions (informative)

Schema 2 freezes the pay modes 1 and 2 and the extension rule (§4.15). Sale modules are later specs on the same
stream and registry, for example: a crypto payment as a new pay mode (the claim format needs no secret-holder, so
"paid" can come from a contract or from a group of signers); a draw for very large on-sales; an auction with one price
for everyone; loyalty, where a holder shows a past ticket to a verifier of their choice; a stronger claim key under a
new type byte; a poster contract that says who counts, as a new poster kind. None changes how a schema 2 reader reads
a class it supports.

## 12. Privacy - who learns what (informative)

| Party | Learns | Never learns |
|---|---|---|
| Public | events, N, the class table, terms (witness ranges, posters), bookings, the rate level and when it changed, each batch's poster and gas payer | which entries are real, sales counts or timing, buyers, moves |
| Public, seated event | which seats are reserved or sold and when; the buyer's one-time keys | who; any later move |
| A witness (card service) | each sale it signs: event, slot, tag, owner address, payment; it can pick its own claims out of the stream | the ticket's secret b; any later move |
| A seat book witness | who bought which seat at the sale | later moves |
| A posting service | per window, how many passes were used; each order's padded size | which event, how many tickets inside a step, sale or gift |
| Pass issuer | that a pass was exchanged, and when | for which ticket or event |
| Organiser, lead door device | everything about their own event, by pseudonymous addresses | other events |
| Holder / ex-holder / anyone shown b | that ticket's past and future moves | anything else |
| Public, when a holder posts their own move | that an unknown key posted at that time; its gas payer | which event or ticket |
| Mirror storage | the mirror's upload counts per window, never per event | content |
| Chain RPC | which keys' batches a reader asks for | which slots matter |
| Sequencer, and the operator a post is sent to | each post's bytes before it lands; for a batch that dies and is taken apart (§9), which of its places were real | which entries are real in a batch that lands, or goes out again as the same bytes |

Limits, for technical readers:
- First hour of an announced on-sale: its booked batches go out by the timetable whatever is sold, and the level does not
  rise on its account while the booked places still to come cover its entries still waiting. So the stream shows nothing
  of an on-sale that sells nothing, or that sells at or ahead of its timetable. It can show one that sells late: the
  level rises when the booked places that went out before its entries came exceed the booking's spare places (booked
  places less entries handed in) by more than 108. With 3 places booked a ticket, a sell-out in single tickets shows
  only after about 20 minutes with nothing sold. Two cases more can show one that sells on time: the turn passes from one
  set to the other while a booking runs late (what was due by the first set's last batch is not posted again, so the
  entries it would have carried wait), and a booking only one of the sets was given.
- An on-sale after its first hour, or never announced, shows whenever more than 108 entries wait. A rise shows that the
  entries waiting beyond the bookings, over every event on those posters together, passed 108, 864 or 6,912, within one
  window of when; with one event selling, that points at it. A level that stays after its 36 windows shows, window by
  window, that what waits and what came in over the last hour, beyond the bookings, is still above 108, 864 or 6,912;
  the window it drops in shows when that ended. So a level bounds the sales of all the posters' events together from
  below, by these three steps; it never gives a count, an event or a buyer.
- A poster's own log says how much waits. It is the operator's, and private.
- A buyer learns from how long their own entry waited roughly how many were ahead of it.
- The X25519 claim key is not safe against a future quantum computer. With one, an old event's entries could be told
  from filler and its tickets' moves followed by address.
- A gas payer who is not a relayer for whole timetables is tied to the batch it paid for.
- Contracts and third parties cannot check a ticket unless its holder reveals b, and with b they see its moves; an
  organiser can claim its own slots; the reader rule lives in client software; the organiser's void and reissue power
  is explicit.

## 13. Failure handling (informative)

| Situation | Bound |
|---|---|
| More tickets than N | Impossible: one first claim per slot, slots < N, claims need a witness, issuer or seat book signature |
| A witness signs one slot twice | The first in the stream wins. The other buyer holds the witness's signature on their own tag: proof. Another slot or a refund |
| A witness signs an unpaid claim | Only its own range; the organiser reconciles claims against its payments; void |
| Witness key leaked | Unsold slots of its range; a terms update removes it, then the organiser voids |
| Seat book witness key leaked | The controller closes sales at once and replaces the witnesses after the notice; sold seats stay sold |
| A delegate key misused | Can void any ticket whose b it knows and reissue it to itself, until its limit (at most 400 days): stated, not hidden |
| k_E or the claim secret exposed | That event's counts and moves visible to whoever has it; no ticket can be taken (every change needs a signature) |
| Old issuer key | Can sign until `setKey` lands; the new key undoes it; registry actions need the account |
| Junk batches | A reader asks the stream for its own posters' batches only: junk costs it nothing |
| A hostile ticket holder posts junk | At most A batches per ticket and state are read by that event's readers. Doors that need the holder's key still fetch all of them (§14): a cost, and past the sync's limit a sync that fails, never a wrong answer |
| A stuck or late batch | Dies at its deadline. Entries are kept by the device, the posters and the organiser's sealed order; a batch that was sent goes out again in a later turn as the same bytes (§9, Sending) |
| A relayer holds a signed post back | Until its deadline at most; any other relayer can send the same bytes |
| A post dies unlanded | Its operator and the sequencer saw its bytes. It goes out again as the same bytes, which shows them nothing more; only if it is taken apart (§9) can they set it beside what its entries land in later and tell its real places from filler. The public cannot, unless it was sent to an operator that shows its pool: never use one |
| Poster key leaked | Junk under a listed name, read by readers (no ticket made, moved or read); a terms update removes the key |
| A sequencer leaves a post out | The poster sends it through the base layer with a deadline far enough ahead for a deposit's delay, and sends nothing else under that key meanwhile, or its seq goes stale |
| Copied tag with a different body | Fails the mac, the iv or the signature; ignored |
| The witness's operator gone for good | Sold tickets still enter: QR with promise + a lead device with the claim secret + a scanner installed in advance + any two RPCs. No new sales through that witness |
| An RPC gives false answers | Signers come only from what the pass pins or the organiser accepted on the lead device. ONE operator alone holds the view back: the sync reads at the lower of the two finalised blocks (§7.2), so an operator that lags, or names an older finalised block, hides every batch and sale since. A door that has read a later block keeps that view (§7.2). One that has not (its first sync, or an operator that stays behind) answers from the older block, never "cannot confirm" for it: a ticket moved or voided since admits its old holder (a stale admit), its new holder reads "another owner" and a ticket claimed since "no ticket" (a promise in the code still admits, §7.6). Only the notes flag it: "cannot confirm this is current" once the block is more than 30 minutes from the device clock, and "list not final" before transferCutoff (§7.5). Two operators together can also show a false change or a false cancel: a false change can only make the door answer "cannot confirm" or "event changed" (unpinned data never admits, §7.4), a false cancel "event cancelled" |
| A refund while nothing can be posted | A signed refusal reaches the door by any channel |
| A copied door code | Admits once; the real holder then reads "already in". With live codes required, a copy works for at most twice the tolerance |
| Nodes stop serving old blocks | The Swarm mirror and the record pages, checked against stored roots and fingerprints |
| Reorg | Finality as in §6.1; the door uses promises |
| A large quantum computer, later | §12. Signatures would need a new format version |

## 14. Sizes and costs (informative)

- Entry 160 bytes; batch 25 entries = 4,000 bytes; `post` calldata 4,100 bytes and `postFor` 4,228, the same for every
  batch.
- At one batch per 10 minutes: 144 batches a day, 52,560 a year; 24 ticket places a batch = 3,456 a day.
- A reader of the whole stream downloads 576 KB a day at that rate; a Swarm mirror stores about 215 MB a year. A door
  downloads only its own posters' batches and its owners' own batches, never the rest of the stream. The rule reads
  at most A batches per ticket and state from an owner, but the sync fetches every batch of that owner since the
  point it last read (each record, to prove the fold to the owner's head, §5.1, and each payload from the event's
  first batch on), so an owner who
  posts many batches makes every door that needs that owner fetch them all. This library's sync refuses a key with
  more than `maxOwnBatches` (100,000 unless set) past that point ("too many own batches").
- All 25 tags of a batch prove with three hashes (896 bytes with the tags).
- Terms: at most 8,192 bytes a version. A key store note: at most 2,048 bytes.
- Booking: `ceil(3S / 18)` batches: 50 for 300 tickets.
- Rate levels: 1, 8, 64 or 512 batches a window. Level 1 clears up to 864 waiting entries in an hour, level 2 up to 6,912,
  level 3 up to 55,296, if the poster's keys land that many: twelve keys did on a test network, eight fell short in one
  window of six.
- A poster's list keeps five batch numbers to a storage word, so one batch in five of a poster writes a new word.
- Gas is not specified here. The contracts' tests measure it (`npm run contracts:gas` for the seat book);
  the figures are to be re-measured on a test network before anything freezes.

## 15. Conformance

An implementation conforms when it reproduces every schema 2 vector in `vectors/` (see `vectors/README.md`): the
formats, the QR payloads with their base45 text, the batch layout and proofs, the batch records and pages, the class
tables and roots, TermsV2 verdicts, hidden claims, seat secrets and the typed data. `terms.json`, `reader.json`,
`door.json` and the slot tree in `derivations.json` are schema 1's; its event key and tags hold in schema 2 too. For
the reader, every case in `reader-v2.json` must match, every refused input must be refused, every resumed read must
give its output and every refused resume its outcome; `applied` and `tried` are this library's output conventions (§6.10). The door (§7) has one
implementation and no vector file: its tests are `test/door-v2.test.ts`, and §7.8 is this library's own format.
This repository also carries:
- a second reader written in another language (`py/`) by an author who had the format text and the vectors but not
  this library's code, passing every schema 2 reader vector (`npm run test:python`);
- a differential test that reads random streams with both readers, with seat sales and resumes, and requires the same
  results (`npm run differential:v2`);
- statistical tests of real, stamp and filler entries against uniform random bytes;
- a check of the batch chunks' Swarm addresses against a local test Bee (`npm run bee-check`), which also agree with
  Swarm's own JavaScript library in `npm test`;
- the contracts' tests (Foundry), which replay fixtures made by this library (`npm run fixtures:contracts:check`);
  the seat book's need the P-256 check (`npm run contracts:test:osaka`).
