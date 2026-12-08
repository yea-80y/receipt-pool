# Receipt Pool v1 - a privacy pool for tickets

Status: draft, pre-release. The formats (§4), the contracts (§5) and the reader rule (§6) are firm in shape. Numbers
marked (P) are proposed and freeze with the test vectors in this repository; the contracts freeze at their first
deployment (immutable, no admin). Everything else - posting practice, door devices, numbers measured on a testnet -
may still change. Sections marked *informative* describe practice; the rest is normative.

## 1. What it is

One shared public stream of sealed, fixed-size entries. Every ticket sale, gift, return, void and reissue is a
160-byte entry, posted in fixed-size batches on a fixed timetable and mixed with filler. Without a ticket's secret
nobody can tell which event an entry is for, whether it is real, or when anything sold. Supply is fixed in public
when an event is created, so overselling is impossible. The holder keeps the ticket; the chain keeps fingerprints.

There is no proof system, no trusted setup and no pairing curve: keccak-256, secp256k1 signatures and
domain-separated hashing only. Tickets are one profile; the formats fit any capped set of objects.

The trade-off, stated plainly: instant sale, organiser offline, count hidden - any two.

## 2. Principles

1. Unlink, don't shield. No per-event state on chain beyond the registry and an event's own sale modules.
2. Supply is a public slot tree fixed at creation (N and root, immutable). A ticket is a slot.
3. Every ticket is checked by opening hashes and signatures. A proof may gate money or a move, never existence.
4. Keccak-256 with domain separation, and the event key in every per-event hash. No proof at mint.
5. Constant-rate stream; filler is uniform random bytes, the same for every app; batch size never reacts to load.
6. Everything the reader rule reads is in chain state, on one line of batch indexes.
7. Contracts: no admin, no pause, no upgrade, no signatures in the registry. Anyone may post.
8. The door reads the chain: one signature checked against state the door worked out itself, one admission per
   slot. Nothing a third party sends a door can admit anyone; it can only make the door refuse.
9. Owners are plain keys. Readers use `ecrecover` only; a contract named as owner can never move or enter.
10. An operator can stop and nothing sold is lost: sold tickets still enter, and waiting entries can still be
    posted by whoever holds them.

## 3. Actors and keys

| Actor | Key | Holds / does |
|---|---|---|
| Account (organiser) | any address acting as `msg.sender` (typically a smart account) | registers, updates and cancels events; sets its issuer key |
| Issuer key | one per account (`setKey`, history kept) | signs entries (claims, voids, reissues), promises and refusals |
| Till | per-event key named in the terms with a slot range | the slot secrets of its range only, never k_E; signs claims, promises (epoch 0) and refusals of its own promises |
| Delegate | per-event key with VOID and/or REISSUE; notAfter read as at most version time + 400 days | refunds (void), returns and repairs (reissue); promises (epoch >= 1) and refusals |
| Holder | a plain key, recommended one per ticket | s_i, i, path, the signed entry and the promise |
| Poster | any plain key | posts batches; holds nothing secret |
| Lead door device | the organiser's own device, holding k_E | reads the chain, decides admissions |

## 4. Formats

`H(...) = keccak256(abi.encode(...))` over fixed-width types. `DOM_x = keccak256("receipt-pool/v1/x")`. `chainId` is
a uint256; `pool` is the stream contract's address; `registry` is the registry's address; `i`, `n`, `v` are uint32.

Domain names used by v1: `event-key`, `slot-secret`, `slot-hash`, `leaf`, `pad`, `node`, `tag`, `org-tag`,
`body-key`, `body-iv`, `body-ks`, `stamp-tag`, `stamp-key`, `stamp-ks`. Later specs add their own names; none of
these change.

**Event key.** `eventKey = H(DOM_event-key, chainId, registry, account, salt)`, salt bytes32.

**Slot secrets.** s_i is 32 secret bytes, unique per slot. Recommended derivation (used by the test vectors, not
frozen): k_E = 32 random bytes made on the organiser's device; `s_i = H(DOM_slot-secret, eventKey, k_E, i)`. Whoever
holds k_E can read the event's whole record, for good. A till receives the slot secrets of its range, never k_E.

**Slot tree.** `slotHash_i = H(DOM_slot-hash, s_i)`. `attrs_i` (bytes32): bytes 0-3 = class id (uint32, big-endian),
bytes 4-31 opaque to the standard (a profile may use them, for example for a seat index).
`leaf_i = H(DOM_leaf, eventKey, i, attrs_i, slotHash_i)`. Depth `d = max(1, ceil(log2 N))`, from N in the registry.
Pad leaf for N <= i < 2^d: `H(DOM_pad, eventKey, i)`. `node = H(DOM_node, left, right)`. Path rule: bit j of i
(lowest first) = 1 means the node at level j is the right child. Root `R_E`. Readers refuse i >= N. The leaf list
may be published (`leafListRef`); it reveals no tags. Its content: 64 bytes a slot, `attrs_i || slotHash_i`, in
slot order.

**Tags.** `tag(i, n, v) = H(DOM_tag, chainId, pool, eventKey, s_i, n, v)`;
`orgTag(i, n) = H(DOM_org-tag, chainId, pool, eventKey, s_i, n)`.

**Entry (160 bytes)** = `tag (32) || iv (10) || ct (118)`.
- `pt` (118) = `kind (1) || flags (1) || owner (20) || ref (32) || sig (64)`.
- `K = H(DOM_body-key, chainId, pool, s_i, tag)`.
- `iv` = first 10 bytes of `H(DOM_body-iv, K, keccak256(pt))`.
- `ks` = first 118 bytes of `H(DOM_body-ks, K, ivPad, uint256(0)) || ... || H(..., uint256(3))`, where `ivPad` is
  the bytes32 of iv right-padded with zeros.
- `ct = pt XOR ks`. Reader: decrypt, recompute iv from pt, ignore the entry on mismatch, then parse, then recover.
- `kind` (P): 1 claim, 2 move, 3 void, 4 reissue. `flags`: bit 0 = locked; other bits must be 0.
- `owner`: a plain key's address; RETURN only in a move to RETURN; zero only in a void.
- `ref`: 32 opaque bytes, non-zero except in a void. A profile may make `ref` a commitment to its own receipt: a
  receipt then counts when its commitment equals the `ref` of the slot's current state, and reads "replaced" when it
  equals an earlier entry's `ref`. Otherwise a random non-zero value.
- `sig`: EIP-2098 compact. Valid only if r is in [1, n-1], s is in [1, n/2] after masking the parity bit, and the
  recovered address is non-zero. EIP-712 domain `{name "Receipt Pool", version "1", chainId, verifyingContract =
  pool}`, type `Entry(bytes32 eventKey,bytes32 tag,uint8 kind,uint8 flags,address owner,bytes32 ref)`.
- **Filler:** 160 uniform random bytes. No app may use any other filler.

**RETURN** = `address(uint160(uint256(keccak256("receipt-pool/v1/return"))))`. Nobody holds its key.

**Off-chain signed types** (same EIP-712 domain):
```
Promise(bytes32 eventKey,uint32 slot,uint32 epoch,address owner,bytes32 ref,uint64 expiresAt)
        signed by a till (epoch 0 only), the account's key, or (epoch >= 1) a delegate with REISSUE. epoch = 0 for
        a first sale, otherwise the epoch the reissue will produce. expiresAt = the door-close time, capped by
        notAfter.
DoorPass(bytes32 eventKey,uint32 slot,address owner)            signed by the owner key: a static code.
DoorPassLive(bytes32 eventKey,uint32 slot,address owner,uint64 at)
        signed by the owner key at unix time `at`, again every few seconds on the holder's device: a live code.
Refuse(bytes32 eventKey,uint32 slot,uint32 epoch)               signed by the account's key, a delegate with VOID,
        or the till that signed the promise. A door may take it from any channel; it can only refuse.
```

**Ticket QR payload** (94 bytes; 202 with a promise; 102 as a live code; 210 as a live code with a promise; every
ticket should carry its promise):
```
0        version = 1
1        parts: bit 0 = promise present; bit 1 = live code; other bits 0
2-5      first 4 bytes of eventKey (picks the event on a multi-event scanner; not trusted)
6-9      slot (uint32, big-endian)
10-29    owner
30-93    the owner's signature (EIP-2098): DoorPass, or DoorPassLive when bit 1 is set
-- if promise present --
94-97    epoch (uint32, big-endian)
98-129   ref
130-137  expiresAt (uint64, big-endian)
138-201  Promise signature (EIP-2098)
-- if live code (always last) --
+0-7     at (uint64, big-endian): the time the owner signed this code
```
A QR carries the payload as base45 text (RFC 9285) in QR alphanumeric mode (P): a scanner that hands back text keeps
every byte. (Proposed; to be confirmed by the scan test from screens and paper.) The text can hold spaces, so nothing
between camera and decoder may change it in any way; a ticket's text begins with V, W, X or Y and never ends with a
space. A static code works for as long as the ticket does; a live code is the owner key's fresh signature over its
own time, so a copy of it stops working once the door's tolerance has passed (§7).

**Batch.** 25 entries = 4,000 bytes. `root = keccak256(span || bmtRoot)`, span = 4000 as 8-byte little-endian,
bmtRoot over the payload zero-padded to 4,096 bytes, 32-byte segments, pairwise keccak256: Swarm's content-addressed
chunk address. One 32-byte segment is proved inside a batch by a BMT path of depth 7; verifiers refuse any other
depth. A stamp is proved by its tag segment (segment 5 x offset). A ticket entry is proved by its five segments: the
tag segment alone proves only that the tag is there. Swarm copies go through `POST /chunks` (span + payload), never
`/bytes`.

**Batch record** (64 bytes) = `root (32) || poster (20) || time (uint48, big-endian) || blockNumber (uint48,
big-endian)`: what the stream stores for a batch, as its `records` view returns it and a mirror publishes it. A
**record page** holds exactly the records of batches 64k to 64k + 63 in order: 4,096 bytes, one Swarm chunk
(span 4,096), the bytes `records(64k, 64)` returns. A page is written once, when its last batch is final, and never
replaced; the tail after the last full page (at most 63 records) is read from `records` at the block of the head.
Records are never trusted for their source: a reader rebuilds `acc` over them from a pair (count, acc) it trusts and
compares with `head()`.

**Terms** = the canonical ABI encoding of (P):
```
TermsV1 {
  uint16 schema;                         // 1
  Class[] classes;                       // Class { uint32 id; uint8 moveMode; uint16 maxMoves; uint8 payMode; }
  uint64 transferCutoff;                 // unix seconds
  Till[] tills;                          // Till { address key; uint64 notAfter; uint32 firstSlot; uint32 slotCount; }
  Delegate[] delegates;                  // Delegate { address key; uint8 scopes; uint64 notAfter; }
  address[] modules;                     // later sale modules; empty in v1
  bytes orderKey;                        // later sale modules; may be empty
  bytes32 leafListRef;                   // Swarm reference, display and convenience only
  bytes32 metaRef;                       // Swarm reference: name, prices, sale times, door time, seat-plan digest
}
moveMode: 0 locked, 1 exchangeOnly, 2 gift.  payMode: 0 = the till attests payment (the only value a v1 reader
accepts).  scopes: bit 0 VOID, bit 1 REISSUE.
```
Nothing in `metaRef` is read by the reader rule. Fields the registry holds (eventKey, N, R_E) are never repeated
here.
```
Terms are the bytes of abi.encode(t) for ONE argument t of type TermsV1 (so they begin with the offset word 0x20).
Schema of a version, read from its raw bytes without decoding: if the bytes are at least 64 long and the first
32-byte word equals 0x20, the schema is the second 32-byte word as a uint256; otherwise the schema is 0.
A version whose schema is not 1 makes the whole event UNSUPPORTED from its fromBatch, for good (extension rule).
A schema-1 version is VALID only if all hold; otherwise no entry is valid while it is in force:
  the bytes decode as TermsV1 and equal the re-encoding of their own decoding;
  class ids strictly ascending; every moveMode <= 2;
  every till: slotCount >= 1 and firstSlot + slotCount <= N, computed without wrap-around;
  every delegate: scopes & 0xFC = 0.
payMode is read only from VALID versions.
```

**Extension rule.**
```
The stream and the registry never decode entries or terms; register and update store any bytes up to 8 KB.
Later specs may add terms schemas, payMode values, entry kinds, off-chain signed types, leaf and secret domains
and module contracts on the same stream and registry, within two limits:
  1. A later spec gives meaning only to what a v1 reader reads as unsupported. It never changes the result of
     an entry in a class a v1 reader supports.
  2. A v1 reader reads as UNSUPPORTED, from that point on whatever later versions say:
       the whole event, from the fromBatch of a version whose schema is not 1;
       a slot, from the fromBatch of a version in which its class has payMode other than 0.
     Unsupported shows no state as current. A v1 door answers "cannot confirm" for it: never "no ticket",
     never the last state it knew.
Every terms schema keeps its number in the second 32-byte word of the bytes.
A schema-1 version that fails another validity rule is different: no entry is valid while it is in force,
every reader agrees, and state continues from the next valid version.
modules[] and orderKey have no effect on a class with payMode 0. Other payMode values are assigned by later specs.
```

## 5. Contracts (immutable; no admin)

**Stream.**
```
post(bytes payload)
  require(msg.sender == tx.origin && msg.sender.code.length == 0)          // a top-level call by a plain key
  require(msg.data.length == 4068 && calldataload(4) == 0x20 && calldataload(36) == 4000)
  root = keccak256(span(4000) || bmtRoot(payload zero-padded to 4096))
  batches.push({ root, poster: msg.sender, time: uint48(block.timestamp), blockNumber: uint48(block.number) })
  acc = keccak256(abi.encode(acc, root, msg.sender, uint48(block.timestamp), uint48(block.number)))   // starts 0
  emit Posted(index, root, acc)
views: count(), head() -> (count, acc), batch(index) -> (root, poster, time, blockNumber),
       records(from, n) -> bytes                                   n batch records (§4), from + n <= count
```
No cap, no fee, no branching on content. The payload stays in that transaction's input: that is the record. A batch
may also reach the stream through a deposit from the base layer, where caller and origin are the same address: a
reader takes the payload from that transaction's input as from any other. So "a plain key" holds only for
transactions sent on the chain itself: a deposit's sender may be a contract on the base layer, arriving under an
address with no code.
**Stream fingerprint `acc`** commits to every batch in order. A reader that trusts one (count, acc) pair may take
every root, time and payload from any source; so a mirror also publishes the batch records, in full record pages
(§4). `records` gives the tail, and lets a reader with no mirror take many records in one call.

**Registry** (`constructor(stream)`; no signatures; the account is `msg.sender`):
```
setKey(address key)                  key != 0; appends {key, fromBatch: stream.count()} to keys[account]
register(salt, uint32 N, R_E, bytes terms)   account has a key; N >= 1; eventKey new; terms <= 8 KB
                                     stores {account, N, R_E}; appends {terms, fromBatch: stream.count(), time}
update(eventKey, bytes terms)        account only; not cancelled; terms <= 8 KB; appends the same triple
cancel(eventKey)                     account only; not cancelled; stores cancelled = true and
                                     cancelledFromBatch = stream.count(); irreversible
views (frozen with the contract; modules and light readers call them):
  stream()
  eventOf(eventKey)     -> (account, N, R_E, cancelled, cancelledFromBatch, versionCount)
  version(eventKey, k)  -> (terms, fromBatch, time)                  k from 0
  keyCount(account);  keyAt(account, k) -> (key, fromBatch)          k from 0
```
One `setKey` moves every event of the account; an old key can still sign entries until `setKey` lands, and the new
key can undo them. An entry or promise counts only while its signer is in force, so before a `setKey` the organiser
lands every waiting entry the old key signed (§8, removing a signer).

A deployment may keep each terms version as contract code with a pointer in storage (cheaper to write and read,
equally permanent); the views do not change.

**Key store** (optional, defined by a profile; never read by the reader rule or a module). An append-only list of
notes per event, writable only by the event's account (`registry.eventOf(eventKey).account == msg.sender`), for
example a sealed copy of k_E and the event's public class table (runs of class id, first slot, count). It also lets
an organiser find every event of its account from chain state alone.

## 6. Reader rule

```
Order.      Batches by contract index; inside a batch, entries by offset. Nothing else orders the stream.
Missing.    A reader that cannot get the 4,000 bytes of batch b (checked against batch(b).root) stops there.
            Every state from b on reads "unverified". It never skips a batch.
Final.      Final up to the last batch in a finalised block; later state is provisional.
Inputs for event E at batch b, all from chain state:
            T(b)    = the last terms version with fromBatch <= b. Schema not 1 -> the event is unsupported from
                      that version's fromBatch, for good (section 4). Schema 1 but not VALID -> no entry is
                      valid at b.
            key(b)  = the last key of E's account with fromBatch <= b.
            time(b) = batch(b).time.
            A later update never changes how an earlier batch was evaluated. State starts at version 1's fromBatch.
State.      Per slot: (n, v, status, owner, flags); status = unclaimed | owned | returned | void. Start (0,0,unclaimed).
            Two slots with the same slotHash are one slot.
Awaited.    Holder tag: tag(i,0,0) if unclaimed and n = 0; tag(i,n,v+1) if owned; none if returned or void.
            Organiser tag: orgTag(i,n+1), always.
For each entry, in order, whose tag is awaited at that moment: check iv, parse, recover signer S. Then exactly one:
  Claim    holder tag, unclaimed. kind 1; S = key(b), or a till in T(b) with time(b) <= notAfter and
           firstSlot <= i < firstSlot + slotCount; owner not 0 and not RETURN; ref not 0; flags & 0xFE = 0.
                                                                            -> owned(owner, flags), v = 0.
  Move     holder tag, owned. kind 2; S = owner; locked bit clear in the state; moveMode: locked -> never,
           exchangeOnly -> new owner must be RETURN, gift -> any; new owner not 0; ref not 0; flags & 0xFE = 0;
           time(b) <= transferCutoff; if new owner != RETURN then v+1 <= maxMoves.
                                     -> v = v+1; new owner RETURN -> returned; else owned(owner, flags).
  Void     organiser tag. kind 3; owner = 0, ref = 0, flags = 0; S = key(b), or a delegate in T(b) with VOID and
           time(b) <= notAfter.                                             -> n = n+1, v = 0, void.
  Reissue  organiser tag. kind 4; owner not 0 and not RETURN; ref not 0; flags & 0xFE = 0; S = key(b) (any status),
           or a delegate with REISSUE and time(b) <= notAfter (status void or returned only).
                                                                            -> n = n+1, v = 0, owned(owner, flags).
  Anything else: no change; the tag stays awaited. The same bytes may be posted again later.
Cancel.     Changes no slot state; readers keep evaluating. The door (and later a money module) reads cancelled and
            cancelledFromBatch.
Class.      A slot whose class id is not in T(b) has no valid entries at b. A slot whose class has payMode other
            than 0 in T(b), or had it in any earlier version, is unsupported (section 4, extension rule).
Delegates.  notAfter above (version time + 400 days) is read as that limit.
Bounds.     "<=" everywhere; no zero means "none". maxMoves counts per epoch; returns are exempt and raise v.
```

On a rollup, "a finalised block" means one whose data is in a finalised block of the chain it settles to.

Readings the test vectors fix where the text above needs one:
- Two slots with the same slotHash are read through the lowest index among all of the event's slots with that
  slotHash: its class and its place in a till's range decide. A reader holding only some openings cannot see a lower
  index it does not hold: it checks the leaf list for its slotHash, and where none is published the lead door
  device's reading counts. Software that creates an event refuses a tree with a repeated slotHash.
- After a claim, move or reissue the state's owner and flags are the entry's (a return: owner RETURN and the return
  entry's flags); after a void both are 0.
- A payload that is not 4,000 bytes counts as missing.
- `transferCutoff` binds returns too; only `maxMoves` exempts them.
- The extension rule counts every version: one shadowed by another with the same `fromBatch`, and one at
  `fromBatch` = count with no batch after it yet.
- The 400-day limit counts from the time of the version in force at b, so a delegate carried into a later version
  gets that version's limit.
- A class missing from T(b), or a T(b) that is not VALID, blocks all four kinds, voids and reissues included.
- A move's "S = owner" is the owner at that offset.
- State starts at `versions[0].fromBatch`; an unsupported slot's tags stay awaited (they are not consumed).

## 7. The door

v1 specifies one lead device. Several door phones paired to a lead device are later work (informative note below).

The lead device is a reader: it holds k_E, starts from a checkpoint the organiser encrypted and authenticated under
the door pass's secret, and applies §6 itself. The pass pins chainId, stream, registry, eventKey, account, N, R_E
and hashes of the terms versions and of the key history.
- **Checkpoints.** A checkpoint is a reader's state after batches 0..c-1, with the pair (c, acc) and the versions
  and keys it was read under, all from one finalised block. It is trusted state: it is authenticated only under the
  pass's secret or another secret of the organiser, never under a key derived from k_E (every lead device holds k_E,
  and k_E admits nothing). Resuming from it must give exactly what a full read gives. A sync continues `acc` from
  the checkpoint's pair over the new records and compares it with `head()`; it refuses a head with a lower count;
  if the chain shows a version or key with fromBatch below c that the checkpoint did not know, the checkpoint is
  discarded and the device reads from the start. A failed check is shown, never silently replaced. The device
  keeps one checkpoint for the read under its accepted versions and keys and, when they differ, one for the read
  under what the chain shows, both at the same count and together with (c, acc) in one set of bytes under one
  authentication. When the organiser accepts everything the chain showed, the second becomes the first; accepting
  only part of it means a read from the start, which is not a failed check. Admissions are not in a checkpoint:
  the device keeps them itself.
- A terms version or account key that the pass does not pin is not used until the organiser accepts it on the lead
  device, which then pins it. Until then the device says that the event changed after the pass was made, and
  answers "cannot confirm" for any ticket whose state or promise depends on a batch at or after that version's or
  key's fromBatch (f). Two RPC operators agreeing is never enough to add or remove a signer.
  - A ticket's state depends on a batch at or after f when any such batch holds an entry at a tag the slot awaited,
    as the device reads the stream under the versions and keys it has accepted, whether or not the entry was
    applied. A counting refusal still refuses.
  - A promise that is live and fills the slot is refused on its signer or its slot's class only if it fails both
    under the accepted versions and keys and under the latest the chain shows; otherwise it is "cannot confirm".
  - A version the device has not accepted that makes the event or the slot's class unsupported makes the ticket
    "cannot confirm" now, so accepting a change never turns an admission into anything else.
  - A refusal that counts only under a key or delegate the device has not accepted makes a ticket that would
    otherwise be admitted "cannot confirm".
  - If the pass pins a version or key the chain does not show, the sync is older than the pass: f is the first
    batch, the last key the pass pins is the account's current key, and a promise that is live and fills the slot
    is never refused on its signer or its slot's class. A version the chain does not show may make the event or a
    class unsupported, so no ticket is answered "no ticket": whatever passes checks 1-3 and meets no counting
    refusal is "cannot confirm".
  - Unpinned data never admits. The "list not final" note reads the later transferCutoff of the accepted terms and
    the latest the chain shows.
- It reads the stream's `head()` and the registry at one finalised block from two RPC operators, which must agree.
  Bytes may come from anywhere (either RPC, a mirror by root): they are checked against the roots.
- **Freshness, as facts of the sync.** If, at sync, the finalised block's time was more than 30 minutes from the
  device clock, every verdict from that sync carries the note "cannot confirm this is current". Every verdict also
  says how long ago the device synced, by its own clock: a door that synced and then went offline keeps working, and
  says how old its view is. At sync the device also compares its clock with the latest block's time from both
  operators and warns when they differ by more than 30 seconds ("check this device's clock"). It never takes its
  time from an RPC. Until its last sync is after transferCutoff plus finality, every verdict
  carries the note "list not final". There is no cut-off to read, so the note stays, while the terms in force are not
  VALID, while an unaccepted version the chain shows is not VALID, or while the pass pins a version the chain does
  not show.
- A live promise never outranks an owner. It fills a slot that is unclaimed (epoch 0), or returned or void (epoch
  n + 1), and nothing else. A counting refusal always refuses.

**Scanner checks, in order; every failure names its reason.**
1. Version 1, no unknown parts bits, and the length the parts give: 94, 202 (promise), 102 (live) or 210 (both).
2. Event matches the pass; slot < N; event not cancelled.
3. The owner's signature recovers `owner`: DoorPass for a static code, DoorPassLive over the code's own `at` for a
   live one; it and the Promise signature follow the signature rules of entries (§4). Then the slot's class is
   supported, under the accepted versions and under every version the chain shows (unsupported is grey "cannot
   confirm", never "no ticket"), and its state verified. So grey and amber are only ever shown for a code that the
   key it names signed.
4. State `owned` with owner_s = owner: refuse if a counting refusal exists for (slot, the state's n); otherwise
   admit ("on chain").
5. Otherwise, with a promise: no counting refusal for (slot, the promise's epoch); the terms in force are VALID and
   hold the slot's class; its signer is the account's current key, or (epoch 0 only) a till in the terms in force
   with device time <= notAfter and the slot in its range, or (epoch >= 1 only) a delegate with REISSUE and device
   time <= notAfter; device time <= expiresAt; and
   (unclaimed, n = 0, epoch = 0) or (returned or void, epoch = n + 1): admit ("by promise"). Otherwise refuse
   ("refused by the organiser" / "another owner" / "no ticket").
6. One admission per slot.
7. Not synced past transferCutoff plus finality: "list not final".
8. **Live codes** (door policy, below): when the policy asks for live codes, a code that is static ("live code
   needed"), or live with `at` more than the tolerance from the device clock either way ("code out of date"), is
   held back (amber, "show the code again") wherever it would be admitted or grey: grey goes to people, who should
   only ever see a live code. An amber answer is not an admission attempt. The policy never turns a refusal into
   anything else, and with live codes not required, a live code of any age counts as a static code (it proves no
   less).

**Door policy.** Set by the organiser in the pass and changeable on the lead device: whether only live codes are
admitted, and the tolerance (proposed: 90 seconds, to be measured). A copied live code works for the tolerance
plus however far the holder's clock is ahead of the door's: at most twice the tolerance. A tolerance under about
60 seconds needs a tighter clock warning too. Every ticket keeps a static code, so it can always be admitted where
the organiser chooses: a help desk that checks the holder, or switching live codes off on the lead device. Nothing
the policy does needs an operator. On "code out of date" the device shows how far the code's time is from its
clock, so staff can tell a wrong phone clock from a copy. A live code proves that the owner key signed at about
that time; it does not stop a holder who passes on the key itself (a ticket link that carries it) or who signs codes
ahead of time. A copied code still admits only once.

**A refusal for (slot, e) counts** if signed by the account's current key, by a delegate with VOID in the terms in
force with device time <= notAfter, or by the key that signed this QR's promise when e is that promise's epoch.
A refusal by a till therefore counts only through the promise in the QR shown: to stop a ticket that is already
owned on chain, the refusal must come from the account's key or a delegate with VOID.

The scanner should be installable, work with no network, and have its build pinned by hash.

*Informative - several phones (later).* The lead device decides; other phones are paired to it in person and send
each scan to it, sealed and signed, with a claim id. The lead answers `admitted` to the first claim on a slot and
`already-in` to every other, signed. No signed answer within a few seconds: grey "couldn't confirm", never green.
Messages may go through any relay, which can drop or delay but never read or forge. One phone alone is its own lead
and works offline.

## 8. Flows (informative)

- **Create.** On the organiser's device: k_E, slot secrets, the tree, the leaf list; copies of k_E kept where the
  organiser can recover them without any operator. The terms name the till (range = the allocation it sells) and
  any delegate. The account sends `setKey` (once), then `register`.
- **Sale through a till.** The till picks a free slot **at random** in its range (never in index order: i would be
  the count), signs the claim (owner = the holder's key), signs a Promise (epoch 0, live until the doors close),
  queues the entry and delivers the ticket at once. The holder gets (s_i, i, path), the signed entry and the
  Promise; the ticket's QR carries the Promise. The same entry and Promise go to the organiser, sealed, so the
  organiser can post them if the till cannot. A till never sells a slot again while a refusal for it stands and its
  void has not landed.
- **Holders without an app** (for example a ticket delivered by email): the claim sets the locked flag; the QR is
  the owner key's DoorPass signature plus the promise.
- **Gift** (gift class): the holder signs a move to the friend's key; one waiting entry per slot.
- **Return listing** (exchangeOnly, the default against touting). The holder signs a move to RETURN and hands it to
  the till, which does not post it. When the till sells that class it prefers listed slots, oldest listing first:
  it lands the return and, once that is final, reissues the slot to the new buyer (delegate REISSUE). Unsold by
  transferCutoff: the return is never landed and the holder keeps the ticket. Rules: the till stops matching
  listings one hour before transferCutoff; the original payer is refunded only when the return is final and the
  reissue is queued; at the cut-off every slot still `returned` is reissued (to the promised buyer if there is one,
  otherwise back to its last holder); a withdrawal is complete when the till returns a signed acknowledgement; a
  void or reissue on a listed slot ends the listing.
- **Refund.** A delegate's void; while nothing can be posted, or with no delegate named, a signed `Refuse` reaches
  the door by any channel.
- **Cancel.** The account cancels; refunds go through the sale's own channel.
- **Holder key rotation.** Gift class: self-moves. Locked or exchangeOnly: a holder-signed request, then a
  delegate's void and reissue to the new key.
- **Removing a signer.** An entry or promise counts only while its signer is in force. Before a terms update that
  removes a till, the organiser posts every waiting entry that till signed (it holds them, sealed with the orders)
  and waits until they are final. In an emergency it sends the update at once and afterwards reissues those tickets
  itself and gives each buyer a new QR. The same holds for entries and promises signed by an issuer key before a
  `setKey`. To retire a till entirely: that step, then the terms update removing it, then void the unsold slots of
  its range (the old till still knows their secrets); the organiser can sell them later by reissue.

## 9. Posting (informative)

- **Anyone can post** from a plain key: a key with no code and no delegation (an EIP-7702 delegated key cannot
  post). A disciplined poster keeps a timetable: one batch per 10-minute window, the same bytes to a Swarm mirror
  through `/chunks` in the same minute.
- **Places in a batch:** offset 0 is the stamp place (a stamp list or filler, never a ticket); at most 6 places for
  open submissions; tills use any free place; places 1-24 shuffled. This is posting practice, not a reader rule: a
  reader evaluates offset 0 like any other place.
- **Never** the same bytes twice in the stream: exact duplicates dropped, and an entry is settled only when its own
  bytes are final. A tag final under other bytes settles nothing (the reader keeps it awaited past an entry that
  fails), so a poster still posts the entry once. A till never has two entries for one tag waiting; the open
  endpoint keeps at most two different entries a tag. Queue length and landing position never reported.
- **Booking.** An announced on-sale books ceil(S / 18) extra batches (S = the supply announced for it, N if none),
  posted evenly through its first hour. Booked at least an hour ahead; never extended, cut or reshaped once the
  on-sale has started; never by the count left. Posted from several published poster keys, so one stuck transaction
  cannot stop an on-sale.
- **Rate and fee ceiling.** The base rate changes at most once a month, by a published rule. Above a published gas
  price the poster skips windows until the price falls back, but never posts fewer than one batch an hour.
- **Mirror.** Every batch from every poster goes to Swarm, junk included. It keeps history readable if nodes stop
  serving old blocks; anyone checks it against the stored root.
- **Holder submissions.** Exactly 160 bytes in, the same answer whatever happens, no log beyond the rate limit.
- **If the poster stops.** No batch from any of its published keys for 7 windows (while the gas price is above the
  ceiling, for two of its hourly batches: 13 windows): a standby poster takes over; the organiser may post its
  waiting entries from a plain key funded from anywhere but its registry account; a holder may post their own. An
  entry not landed 24 hours after signing may be posted by whoever holds it. The time of such a post shows.
- **Standby poster.** The same program on other infrastructure, with its own key and funds. It is fed directly, not
  through the main poster: a till submits every entry to both, and both take open submissions. Each keeps its own
  queue and drops every entry already in the stream before each batch. It decides the trigger from two RPC
  operators that agree, and checks again before each batch. The same bytes twice would mark an entry as real, so:
  a poster that sees a batch from the other since its own last one posts filler only in its next batch, and real
  entries only after a set number of blocks with no batch from the other, having dropped what the other landed. The
  standby stops at the first batch from the main poster's key.
- **Every poster:** an entry is stored before the sender gets an acknowledgement, and stays queued until its batch
  is in a finalised block (a batch lost in a reorg queues its entries again; one posted and not yet final counts
  as queued, so it is never sent twice). When a batch is sent, its fee and the key used never depend on what it
  holds.
- The poster is a liveness and privacy role, never a trust role: it cannot forge, change or take a ticket.

## 10. Timestamps

Stamp entry at offset 0: `tag = H(DOM_stamp-tag, chainId, pool, listRoot)`; `stampKey = H(DOM_stamp-key, chainId,
pool, listRoot)`; `body = first 128 bytes of H(DOM_stamp-ks, stampKey, uint256(0)) || ... || H(..., uint256(3))`;
listRoot = the Swarm address of a list chunk of up to 128 item addresses.
Proof = item -> list chunk (BMT path) -> entry in batch -> `batch(index).time` (one `eth_call`). It proves "existed
by", not authorship. Precision: one window. The collector can leave an item out, never fake a time.

## 11. Extensions (informative)

v1 freezes only the class field `payMode` (0 = the till attests payment) and the extension rule (§4). Sale modules
are later specs on the same stream and registry, for example: a direct sale (the buyer's own transaction pays a
module and takes a slot; the buyer makes the slot secret and seals it to the event's `orderKey`); a hold for seated
sales with an automatic refund when the seller does not deliver; a draw for very large on-sales; an auction with one
price for everyone; loyalty, where a holder shows a past ticket to a verifier of their choice. None changes how a v1
reader reads a v1 class.

## 12. Privacy - who learns what

| Party | Learns | Never learns |
|---|---|---|
| Public | events, N, terms (tills' ranges = the split of N), creation, update and cancel times, posters, batch times, bookings | sales counts or timing, buyers, moves |
| A till's operator | the sales it makes; every slot secret of its range, so the whole event when it sells all of it; moves on those slots | identities behind one-off owner keys unless told |
| Organiser | everything about its own event, by pseudonymous keys | other events |
| Holder, ex-holder, anyone shown s_i | that ticket's past and future moves | anything else |
| A submitter of open entries | the delay of its own entry; under unannounced demand above the base rate, that delay shows the backlog | which entries are real |
| Mirror storage | the mirror's upload counts per window, never per event | content |
| Chain RPC | nothing, if readers fetch whole batches (never single tags) | - |
| Lead door device | everything k_E shows for that event, for good | other events; it can take or admit nothing by k_E |
| RPC used by a door | which event that door reads | which slots matter |
| Public, during a poster outage | batches from other keys: how many entries were waiting (to the nearest 24) and when, per posting key | which event, unless the key is tied to its organiser |

Known costs: contracts and third parties cannot check a ticket unless its holder reveals s_i, and with s_i they see
its moves; an opened "sold" sample proves "claimed", not "sold to someone else" (an organiser can claim its own
slots); the reader rule lives in client software; N and creation time are public; the organiser's void and reissue
power is explicit.

## 13. Failure handling

| Situation | Bound |
|---|---|
| More tickets than N | Impossible: one valid first claim per slot, claims need a till or issuer signature, i < N |
| A till promises one slot twice | Two signed promises prove it; one lands, the other buyer gets another slot or a refund |
| A till key misused | Only unsold slots in its range, by claims or by promises (a promise leaves no trace on chain until shown at a door); terms update and void, then reissue |
| A delegate key misused | Can void any ticket whose slot secret it knows and reissue it to itself, until notAfter (at most 400 days): stated, not hidden |
| k_E exposed | That event's counts and moves visible to whoever has it; no ticket can be taken (every change needs a signature) |
| Old issuer key | Can sign entries until `setKey` lands; the new key undoes them; registry actions need the account |
| Signed, unlanded entry | Never expires: lands until another entry takes its tag or the cut-off passes (moves); a till's claim also dies at the till's notAfter or when the till leaves the terms |
| Copied tag with a different body | Fails iv or signature; ignored |
| Poster leaves entries out | Whoever holds the entry posts it 24 hours after signing (the timing shows) |
| The till's operator gone for good | Sold tickets still enter: QR with promise + a lead device with k_E + a scanner installed in advance + any two RPCs. No new sales through that till |
| An RPC gives false answers | Signers come only from what the pass pins or the organiser accepted on the lead device. Two operators together can hide recent batches, or show a false change or a false cancel; the first two can only make the door answer "cannot confirm", the last "event cancelled" |
| A refund while nothing can be posted | A signed refusal reaches the door by any channel |
| A copied door code | Admits once; the real holder then reads "already in". With live codes required, a copy works for at most twice the tolerance; a holder who passes on the key itself is not stopped |
| Junk batches | Bounded by the sender's gas. Readers read their own posters first. Exit: new events name a new stream |
| Nodes stop serving old blocks | The Swarm mirror, checked against stored roots |
| Reorg | Finality as in §6; the door uses promises |
| A large quantum computer, later | Hidden data stays hidden (hashes); secp256k1 signatures would need a format version 2 (a larger entry) |

## 14. Sizes

- Entry 160 bytes; batch 25 entries = 4,000 bytes; `post` calldata 4,068 bytes, the same for every batch.
- At one batch per 10 minutes: 52,560 batches a year; 24 ticket places a batch = 3,456 a day.
- A full reader downloads 576 KB a day at the base rate; a Swarm mirror stores about 215 MB a year.
- Terms: at most 8 KB a version.
- Gas is to be measured on a testnet: a batch's execution, `acc` included, is expected to fit under the EIP-7623
  calldata floor, so every batch costs the same whatever it holds.

## 15. Conformance

An implementation conforms when it reproduces every vector in `vectors/` (see `vectors/README.md`), the QR payloads
with their base45 text and the batch records and pages included. For the reader,
every slot state in `reader.json` must match; `group`, `lastTouch`, `applied` and the order in which views take
precedence are this library's output conventions, not rules of the format. `door.json` is this library's reference
behaviour for one lead device, with one implementation; the door is not frozen with the formats. This repository
also carries:
- a second reader written in another language (`py/`) by an author who had the format text and the vectors but
  not this library's code, passing every reader vector;
- a differential test that reads random streams with both readers and requires the same states
  (`npm run differential`);
- statistical tests of real, stamp and filler entries against uniform random bytes;
- a check of the batch chunks' Swarm addresses against a local test Bee (`npm run bee-check`): run against a Bee
  with API 7.3.0, where all four addresses match and read back (they also agree with Swarm's own JavaScript library
  in `npm test`).
