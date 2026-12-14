"""The reader rule for schema 2 events, written from the rule text alone (standard library only).

A slot has no secret until it is claimed: its first claim is hidden (claim.py) and found by trying entries with the
event's claim key; the claim gives the ticket its secret b, and every later entry is found by the tags b gives.
Batches come from posters. A batch by one of the event's posters is read whole; a batch by anyone else counts only
for the tickets that poster owns, and only their move tags in it are read.
"""

from dataclasses import dataclass, field

from .batch import PAYLOAD, PLACES, entry_at, tag_at
from .claim import try_open_claim
from .reader import (DELEGATE_MAX_SECONDS, FLAG_LOCKED, KIND_MOVE, KIND_REISSUE, KIND_VOID, MOVE_EXCHANGE_ONLY,
                     MOVE_LOCKED, OWNED, RETURN, RETURNED, SCOPE_REISSUE, SCOPE_VOID, VOID, ZERO20, ZERO32, H,
                     addr_word, chunk_address, dom, domain_separator, entry_digest, open_entry, org_tag, parse_body, tag,
                     u256)
from .secp256k1 import recover_compact
from .terms_v2 import check_terms_v2, decode_terms_v2_canonical
from .x25519 import public_key, x25519

U32_MAX = 2**32 - 1
PAY_HIDDEN_CLAIM = 1
PAY_SEAT_BOOK = 2
DOM_SB_SECRET = dom("sb-secret")
CLAIM_KEY_X25519 = 0x01
MISS_ALLOWANCE = 2
HOLDER, ORGANISER = "holder", "organiser"


class InputError(ValueError):
    """The input is not one the rule reads: a caller's mistake, never a verdict on the stream."""


class SeatInputError(InputError):
    """An input refused for a reason about batch block numbers or the seat sales (counted apart in the stats)."""


def sale_secret(chain_id: int, pool: bytes, event_key: bytes, book: bytes, claim_secret: bytes, key_part: bytes,
                slot: int):
    """The ticket secret of a sold seat, or None when the key part gives no shared secret (all zero)."""
    s = x25519(claim_secret, key_part)
    if s == bytes(32):
        return None
    return H(DOM_SB_SECRET, u256(chain_id), addr_word(pool), event_key, addr_word(book), s, key_part, u256(slot))


@dataclass(frozen=True)
class State:
    n: int
    v: int
    status: str
    owner: bytes
    flags: int

    def to_json(self):
        return {"n": self.n, "v": self.v, "status": self.status, "owner": _h(self.owner), "flags": self.flags}


@dataclass
class Version:
    from_batch: int
    time: int
    verdict: str  # "valid", "unsupported" or "invalid"
    terms: object = None  # the decoded TermsV2 when valid
    position: int = 0  # place in the list


@dataclass
class Ticket:
    slot: int
    class_id: int
    secret: bytes
    claim_tag: bytes
    claim_batch: int
    claim_place: int
    ref: bytes
    state: State
    unsupported_from: object
    last_touch: object = None
    sale_block: object = None  # the block of the sale that made the ticket, none for a hidden claim
    misses: int = 0
    awaited: dict = field(default_factory=dict)  # tag -> family


@dataclass(frozen=True)
class Sale:
    index: int
    slot: int
    block: int
    owner: bytes
    ref: bytes
    key_part: bytes


@dataclass
class Batch:
    index: int
    root: bytes
    poster: bytes
    time: int
    payload: object  # bytes or None
    block: int = 0  # blockNumber


def _h(b: bytes) -> str:
    return "0x" + b.hex()


def _b(s: str) -> bytes:
    if not isinstance(s, str):
        raise InputError("bytes are 0x-prefixed hex strings")
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def _whole(x, what: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or x < 0:
        raise InputError(f"{what} is not a whole number >= 0")
    return x


def _uint(x, what: str) -> int:
    """A whole number >= 0 that may be too wide for a JSON number, so written as a decimal string or a number."""
    if isinstance(x, str) and x.isdigit():
        return int(x)
    return _whole(x, what)


def _seat_uint(x, what: str) -> int:
    try:
        return _uint(x, what)
    except InputError as e:
        raise SeatInputError(str(e)) from None


def _sized(s, size: int, what: str) -> bytes:
    """Bytes of the size the input's type gives (an address is 20, a bytes32 is 32): anything else is not that type."""
    b = _b(s)
    if len(b) != size:
        raise InputError(f"{what} is {len(b)} bytes, not {size}")
    return b


def _last_from(items, g):
    """The last item whose from_batch <= g, in list order (items are in non-decreasing from_batch order)."""
    found = None
    for from_batch, item in items:
        if from_batch <= g:
            found = item
        else:
            break
    return found


class _Read:
    def __init__(self, inp: dict):
        ev = inp["event"]
        self.chain_id = _uint(ev["chainId"], "chainId")
        self.pool = _sized(ev["pool"], 20, "pool")
        self.event_key = _sized(ev["eventKey"], 32, "eventKey")
        self.n_slots = _whole(ev["N"], "N")
        self.root = _sized(ev["root"], 32, "the class root")
        self.cancelled = bool(ev["cancelled"])
        self.cancelled_from_batch = _whole(ev["cancelledFromBatch"], "cancelledFromBatch")
        self.separator = domain_separator(self.chain_id, self.pool)
        self.count = _whole(inp["count"], "count")
        if not ev["versions"]:
            raise InputError("an event has at least one terms version")

        self.versions = []
        for v in ev["versions"]:
            raw = _b(v["terms"])
            verdict = check_terms_v2(raw, self.n_slots, self.event_key, self.root)["verdict"]
            terms = decode_terms_v2_canonical(raw) if verdict == "valid" else None
            self.versions.append(Version(_whole(v["fromBatch"], "fromBatch"), _uint(v["time"], "version time"), verdict,
                                         terms, len(self.versions)))
        self.keys = [(_whole(k["fromBatch"], "fromBatch"), _sized(k["key"], 20, "account key")) for k in ev["keys"]]
        for seq, what in ((self.versions, "versions"), (self.keys, "account keys")):
            froms = [x.from_batch if isinstance(x, Version) else x[0] for x in seq]
            if any(a > b for a, b in zip(froms, froms[1:])):
                raise InputError(f"{what} not in non-decreasing fromBatch order")
        self.start = self.versions[0].from_batch

        self.batches = []
        for b in inp["batches"]:
            payload = b.get("payload")
            # A batch index is a batch number, like count and fromBatch: a whole number >= 0.
            if "blockNumber" not in b:
                raise SeatInputError("a batch carries its blockNumber")
            self.batches.append(Batch(_whole(b["index"], "batch index"), _sized(b["root"], 32, "batch root"),
                                      _sized(b["poster"], 20, "batch poster"), _uint(b["time"], "batch time"),
                                      None if payload is None else _b(payload),
                                      _seat_uint(b["blockNumber"], "batch blockNumber")))
        indexes = [b.index for b in self.batches]
        if any(a >= b for a, b in zip(indexes, indexes[1:])):
            raise InputError("batches not strictly ascending by index")
        if any(i >= self.count for i in indexes):
            raise InputError("a batch index is not below count")
        blocks = [b.block for b in self.batches]
        if any(a > b for a, b in zip(blocks, blocks[1:])):
            raise SeatInputError("a batch has a lower blockNumber than the batch before it")

        covered = inp.get("covered")
        self.covered = None if covered is None else {_sized(k, 20, "covered key") for k in covered}
        if self.covered is None:
            from_start = [i for i in indexes if i >= self.start]
            if from_start != list(range(self.start, self.count)):
                raise InputError(f"need every batch {self.start}..{self.count - 1}")
        hints = inp.get("hints")
        self.hints = None if hints is None else {_sized(t, 32, "hint") for t in hints}
        self.claim_secret = _sized(inp["claimSecret"], 32, "the claim secret")
        self.book = None
        self.at_block = None
        self.version_blocks = [None] * len(self.versions)
        self.sales = []
        if inp.get("seats") is not None:
            self.read_seats(inp["seats"])

        # The event is unsupported from the first version this reader cannot judge, in list order.
        self.event_unsupported_from = next((v.from_batch for v in self.versions if v.verdict == "unsupported"), None)
        # A claim key that is not ours: claims sealed to it cannot be found here, so nothing after it is settled.
        own = bytes([CLAIM_KEY_X25519]) + public_key(self.claim_secret)
        self.claim_key_unknown_from = next(
            (v.from_batch for v in self.versions
             if v.verdict == "valid" and v.terms.claim_key and v.terms.claim_key != own), None)
        # The version the read stops at: the first in list order that is unsupported or names a claim key not ours.
        own_key = own
        self.stop_version = next((v for v in self.versions
                                  if v.verdict == "unsupported"
                                  or (v.verdict == "valid" and v.terms.claim_key and v.terms.claim_key != own_key)),
                                 None)
        # A class leaves this build for good at the first valid version that gives it a payMode other than 1 or 2.
        self.class_unsupported_from = {}
        self.class_unsupported_version = {}
        for v in self.versions:
            if v.verdict != "valid":
                continue
            for c in v.terms.classes:
                if c[3] not in (PAY_HIDDEN_CLAIM, PAY_SEAT_BOOK) and c[0] not in self.class_unsupported_from:
                    self.class_unsupported_from[c[0]] = v.from_batch
                    self.class_unsupported_version[c[0]] = v

        self.stop = min(x for x in (self.count, self.event_unsupported_from, self.claim_key_unknown_from)
                        if x is not None)
        self.tickets = {}  # slot -> Ticket
        self.awaited = {}  # tag -> (Ticket, family)
        self.applied = []
        self.tried = 0
        self.stats = None
        self.missing_from = None
        self.needed = []  # (key, from)
        self.verdicts = [None] * len(self.sales)
        self.next_sale = 0
        self.prev_batches = []  # the batches given that have been passed, in list order

    # ------------------------------------------------------------ seat sales: input

    def read_seats(self, seats: dict):
        """Reads and checks the seat book's side of the input (the "Refused" paragraph); sets book, at_block,
        version_blocks and sales."""
        self.book = _sized(seats["book"], 20, "seat book")
        at = self.at_block = _seat_uint(seats["atBlock"], "atBlock")
        if any(b.block > at for b in self.batches):
            raise SeatInputError("a batch has a blockNumber above atBlock")

        given = seats["versionBlocks"]
        if not isinstance(given, list) or len(given) != len(self.versions):
            raise SeatInputError("versionBlocks is not one per version")
        top = None  # the highest value of an earlier version
        for ver, x in zip(self.versions, given):
            belongs = ver.from_batch < self.count
            if x is None:
                if belongs:
                    raise SeatInputError("a version that has a batch before it has no versionBlock")
                continue
            if not belongs:
                raise SeatInputError("a version with no batch before it has a versionBlock")
            v = _seat_uint(x, "versionBlock")
            if top is not None and v < top:
                raise SeatInputError("a versionBlock is below that of an earlier version")
            if v > at:
                raise SeatInputError("a versionBlock is above atBlock")
            for b in self.batches:
                if b.index == ver.from_batch:
                    ok = b.block == v
                elif b.index < ver.from_batch:
                    ok = b.block <= v
                else:
                    ok = b.block >= v
                if not ok:
                    raise SeatInputError("a versionBlock does not fit a batch given")
            top = v
            self.version_blocks[ver.position] = v

        previous = None
        slots = set()
        for k, s in enumerate(seats["sales"]):
            slot = s["slot"]
            if isinstance(slot, bool) or not isinstance(slot, int) or not 0 <= slot <= U32_MAX:
                raise SeatInputError("a sale's slot is not a whole number 0 .. 2^32 - 1")
            block = _seat_uint(s["block"], "sale block")
            if block > at:
                raise SeatInputError("a sale's block is above atBlock")
            try:
                owner = _sized(s["owner"], 20, "sale owner")
                ref = _sized(s["ref"], 32, "sale ref")
                key_part = _sized(s["keyPart"], 32, "sale keyPart")
            except InputError as e:
                raise SeatInputError(str(e)) from None
            if s["index"] != k or isinstance(s["index"], bool):
                raise SeatInputError("a sale's index is not its place in the list")
            if previous is not None and block < previous:
                raise SeatInputError("a sale is in an earlier block than the sale before it")
            if slot in slots:
                raise SeatInputError("a slot is in two sales")
            previous = block
            slots.add(slot)
            self.sales.append(Sale(k, slot, block, owner, ref, key_part))

    # ------------------------------------------------------------ seat sales: judging

    def in_force(self, ver: Version, block: int) -> bool:
        """Is the version in force for a sale of that block?"""
        if ver.position == 0:
            return True  # the first version is in force for every sale
        x = self.version_blocks[ver.position]
        return x is not None and x <= block

    def judge_sale(self, s: "Sale") -> str:
        """The verdict of one sale judged in its place; a ticket is made as a side effect."""
        if self.stop_version is not None and self.in_force(self.stop_version, s.block):
            return "not-read"
        forced = [v for v in self.versions if self.in_force(v, s.block)]
        t_ver = forced[-1]  # the first version is always in force
        if t_ver.verdict != "valid":
            return "version-invalid"
        if t_ver.terms.seat_book != self.book:
            return "other-book"
        cls = self.class_of(t_ver, s.slot)
        if cls is None:
            return "no-class"
        gone = self.class_unsupported_version.get(cls[0])
        if gone is not None and self.in_force(gone, s.block):
            return "class-unsupported"
        if cls[3] != PAY_SEAT_BOOK:
            return "not-seated"
        if s.slot in self.tickets:
            return "slot-claimed"
        if s.owner == ZERO20 or s.owner == RETURN:
            return "bad-owner"
        if s.ref == ZERO32:
            return "bad-ref"
        secret = sale_secret(self.chain_id, self.pool, self.event_key, self.book, self.claim_secret, s.key_part, s.slot)
        if secret is None:
            return "no-secret"
        state = State(0, 0, OWNED, s.owner, 0)
        t = Ticket(s.slot, cls[0], secret, s.key_part, None, None, s.ref, state,
                   self.class_unsupported_from.get(cls[0]), sale_block=s.block)
        self.tickets[s.slot] = t
        self.refresh(t)
        return "ticket"

    def judge_sales_before(self, block):
        """Judges, in the book's order, every sale not yet judged whose block is below `block` (all when none)."""
        while self.next_sale < len(self.sales) and (block is None or self.sales[self.next_sale].block < block):
            s = self.sales[self.next_sale]
            self.next_sale += 1
            verdict = self.judge_sale(s)
            self.verdicts[s.index] = verdict
            self.note("sale." + verdict)
            self.note_placement(s)
            if verdict == "ticket":
                last = self.prev_batches[-1].index if self.prev_batches else None
                self.needed.append((s.owner, max(self.start, 0 if last is None else last + 1)))

    def note_placement(self, s: "Sale"):
        passed = self.prev_batches
        nxt = self.batches[len(passed)] if len(passed) < len(self.batches) else None
        if not passed:
            self.note("place.noBatches" if nxt is None else "place.beforeFirst")
        elif nxt is None:
            self.note("place.afterLast")
        elif passed[-1].block == s.block:
            self.note("place.afterTwoBatchesOneBlock" if len(passed) > 1 and passed[-2].block == s.block
                      else "place.sameBlockAsBatch")
        else:
            self.note("place.between")

    # ------------------------------------------------------------ lookups

    def version_at(self, g: int) -> Version:
        return _last_from([(v.from_batch, v) for v in self.versions], g)

    def key_at(self, g: int):
        return _last_from(self.keys, g)

    def unsupported_at(self, class_id: int, g: int) -> bool:
        f = self.class_unsupported_from.get(class_id)
        return f is not None and f <= g

    @staticmethod
    def class_of(ver: Version, slot: int):
        """The class tuple (id, moveMode, maxMoves, payMode, firstSlot, slotCount) whose range holds the slot."""
        for c in ver.terms.classes:
            if c[4] <= slot < c[4] + c[5]:
                return c
        return None

    def posters_of(self, ver: Version, key):
        keys = {k for _, k in ver.terms.posters}
        if key is not None:
            keys.add(key)
        return keys

    # ------------------------------------------------------------ tickets

    def refresh(self, t: Ticket):
        for old in t.awaited:
            del self.awaited[old]
        t.awaited = {}
        st = t.state
        if st.status == OWNED and st.v < U32_MAX:
            t.awaited[tag(self.chain_id, self.pool, self.event_key, t.secret, st.n, st.v + 1)] = HOLDER
        if st.n < U32_MAX:
            t.awaited[org_tag(self.chain_id, self.pool, self.event_key, t.secret, st.n + 1)] = ORGANISER
        for x, family in t.awaited.items():
            self.awaited[x] = (t, family)

    def holder_tag_of(self, t: Ticket):
        return next((x for x, family in t.awaited.items() if family == HOLDER), None)

    def note_owner(self, owner: bytes, g: int):
        self.needed.append((owner, g + 1))

    def apply(self, t: Ticket, g: int, place: int, rule: str, signer: bytes, state: State):
        t.state = state
        t.misses = 0
        self.refresh(t)
        if rule in ("move", "reissue") and state.owner != RETURN:
            self.note_owner(state.owner, g)
        return {"batch": g, "place": place, "slot": t.slot, "rule": rule, "signer": _h(signer),
                "after": state.to_json()}

    # ------------------------------------------------------------ judging

    def delegate_may(self, ver: Version, signer: bytes, scope: int, time: int) -> bool:
        cap = ver.time + DELEGATE_MAX_SECONDS
        return any(k == signer and scopes & scope and time <= min(not_after, cap)
                   for k, scopes, not_after in ver.terms.delegates)

    def judge(self, t: Ticket, family: str, entry: bytes, ver: Version, key, time: int, g: int):
        """(rule, signer, state after) when the entry changes the ticket, else None."""
        cls = self.class_of(ver, t.slot)
        if cls is None or self.unsupported_at(cls[0], g):
            return self.note("judge.classUnsupported")
        pt = open_entry(self.chain_id, self.pool, t.secret, entry)
        if pt is None:
            return self.note("judge.doesNotOpen")
        body = parse_body(pt)
        signer = recover_compact(entry_digest(self.separator, self.event_key, entry[:32], body), body.sig)
        if signer is None:
            return self.note("judge.badSignature")
        st = t.state
        _, move_mode, max_moves, _, _, _ = cls
        to_return = body.owner == RETURN
        clean_flags = not body.flags & 0xFE

        if family == HOLDER:
            fail = _first_failure([
                ("status", st.status == OWNED),
                ("kind", body.kind == KIND_MOVE),
                ("signer", signer == st.owner),
                ("lockedBit", not st.flags & FLAG_LOCKED),
                ("lockedClass", move_mode != MOVE_LOCKED),
                ("exchangeOnly", move_mode != MOVE_EXCHANGE_ONLY or to_return),
                ("ownerZero", body.owner != ZERO20),
                ("refZero", body.ref != ZERO32),
                ("flags", clean_flags),
                ("cutoff", time <= ver.terms.transfer_cutoff),
                ("maxMoves", to_return or st.v + 1 <= max_moves),
            ])
            if fail:
                return self.note("move.fails." + fail)
            self.note("move.toReturn" if to_return else "move.toOwner")
            return "move", signer, State(st.n, st.v + 1, RETURNED if to_return else OWNED, body.owner, body.flags)

        if body.kind == KIND_VOID:
            if body.owner != ZERO20 or body.ref != ZERO32 or body.flags != 0:
                return self.note("void.fails.fields")
            if signer == key:
                self.note("void.byKey")
            elif self.delegate_may(ver, signer, SCOPE_VOID, time):
                self.note("void.byDelegate")
            else:
                return self.note("void.fails.signer")
            return "void", signer, State(st.n + 1, 0, VOID, ZERO20, 0)

        if body.kind == KIND_REISSUE:
            fail = _first_failure([("ownerZero", body.owner != ZERO20), ("ownerReturn", body.owner != RETURN),
                                   ("refZero", body.ref != ZERO32), ("flags", clean_flags)])
            if fail:
                return self.note("reissue.fails." + fail)
            if signer == key:
                self.note("reissue.byKey")
            elif st.status in (VOID, RETURNED) and self.delegate_may(ver, signer, SCOPE_REISSUE, time):
                self.note("reissue.byDelegate")
            else:
                return self.note("reissue.fails.signer" if st.status in (VOID, RETURNED) else "reissue.fails.delegateOnOwned")
            return "reissue", signer, State(st.n + 1, 0, OWNED, body.owner, body.flags)

        return self.note("organiser.otherKind")

    def try_claim(self, entry: bytes, place: int, ver: Version, key, time: int, g: int):
        found = try_open_claim(self.chain_id, self.pool, self.event_key, self.claim_secret, entry)
        if found is None:
            return self.note("claim.doesNotOpen")
        if found.signer is None:
            return self.note("claim.badSignature")
        i = found.slot
        cls = self.class_of(ver, i)
        signer = found.signer
        by_witness = any(k == signer and time <= not_after and first <= i < first + count
                         for k, not_after, first, count in ver.terms.witnesses)
        fail = _first_failure([
            ("taken", i not in self.tickets),
            ("noClass", cls is not None),
            ("payMode", cls is not None and cls[3] == PAY_HIDDEN_CLAIM),
            ("classUnsupported", cls is not None and not self.unsupported_at(cls[0], g)),
            ("signer", signer == key or by_witness),
            ("ownerZero", found.owner != ZERO20),
            ("ownerReturn", found.owner != RETURN),
            ("refZero", found.ref != ZERO32),
            ("flags", not found.flags & 0xFE),
        ])
        if fail:
            return self.note("claim.fails." + fail)
        self.note("claim.byKey" if signer == key else "claim.byWitness")
        state = State(0, 0, OWNED, found.owner, found.flags)
        t = Ticket(i, cls[0], found.ticket_secret, found.tag, g, place, found.ref, state,
                   self.class_unsupported_from.get(cls[0]))
        self.tickets[i] = t
        self.refresh(t)
        self.note_owner(found.owner, g)
        self.applied.append({"batch": g, "place": place, "slot": i, "rule": "claim", "signer": _h(signer),
                             "after": state.to_json()})

    # ------------------------------------------------------------ batches

    def mine(self, owner: bytes, ver: Version, g: int, time: int):
        """The tickets an owner's batch counts for, as the batch begins, in ascending slot order."""
        out = []
        for slot in sorted(self.tickets):
            t = self.tickets[slot]
            st = t.state
            if st.status != OWNED or st.owner != owner:
                continue
            cls = self.class_of(ver, slot)
            fail = _first_failure([
                ("noClass", cls is not None),
                ("classUnsupported", cls is not None and not self.unsupported_at(cls[0], g)),
                ("allowance", t.misses < MISS_ALLOWANCE),
                ("vMax", st.v < U32_MAX),
                ("lockedClass", cls is not None and cls[1] != MOVE_LOCKED),
                ("lockedBit", not st.flags & FLAG_LOCKED),
                ("cutoff", time <= ver.terms.transfer_cutoff),
            ])
            if fail:
                self.note("owner.skips." + fail)
            else:
                out.append(t)
        return out

    def poster_batch(self, b: Batch, ver: Version, key):
        g = b.index
        for place in range(PLACES):
            entry = entry_at(b.payload, place)
            hit = self.awaited.get(entry[:32])
            if hit is not None:
                t, family = hit
                t.last_touch = g
                result = self.judge(t, family, entry, ver, key, b.time, g)
                if result is not None:
                    self.applied.append(self.apply(t, g, place, *result))
                continue
            if self.hints is not None and entry[:32] not in self.hints:
                continue
            self.tried += 1
            self.try_claim(entry, place, ver, key, b.time, g)

    def owner_batch(self, b: Batch, ver: Version, key, mine):
        g = b.index
        places = {}
        for place in range(PLACES):
            places.setdefault(tag_at(b.payload, place), []).append(place)
        wanted = [(t, self.holder_tag_of(t)) for t in mine]  # the holder tags as the batch began
        here = []
        for t, holder in wanted:
            done = False
            for place in ([] if holder is None else places.get(holder, [])):
                t.last_touch = g
                result = self.judge(t, HOLDER, entry_at(b.payload, place), ver, key, b.time, g)
                if result is not None:
                    self.note("owner.applied")
                    here.append((place, self.apply(t, g, place, *result)))
                    done = True
                    break
            if not done:
                t.misses += 1
                self.note("owner.miss" if t.misses < MISS_ALLOWANCE else "owner.allowanceUsedUp")
        self.applied.extend(a for _, a in sorted(here, key=lambda x: x[0]))

    def run(self):
        self.read_batches()
        if self.start > self.count:
            self.note("sale.noneJudged")  # nothing is read, so no sale is judged
        elif self.missing_from is None:
            self.judge_sales_before(None)  # the sales after the last batch (or all, when the read stopped at a version)
        for s in self.sales:
            if self.verdicts[s.index] is None:
                self.verdicts[s.index] = "not-read"
                self.note("sale.not-read")
                self.note("place.notJudged")

    def read_batches(self):
        judging = self.start <= self.count
        for b in self.batches:
            g = b.index
            if judging:
                self.judge_sales_before(b.block)  # a sale goes before anything is decided about the batch after it
            self.prev_batches.append(b)
            if g < self.start:
                self.note("batch.beforeStart")
                continue
            if g >= self.stop:
                break
            ver = self.version_at(g)
            if ver.verdict != "valid":
                self.note("batch.versionNotValid")
                continue  # an invalid version is in force: no batch counts, and its payload is not needed
            key = self.key_at(g)
            mine = None
            if b.poster not in self.posters_of(ver, key):
                mine = self.mine(b.poster, ver, g, b.time)
                if not mine:
                    self.note("batch.doesNotCount" + ("" if b.payload is not None else ".withoutPayload"))
                    continue
            if b.payload is None or len(b.payload) != PAYLOAD or chunk_address(b.payload) != b.root:
                self.note("batch.missing." + ("poster" if mine is None else "owner"))
                self.missing_from = g
                break
            if mine is None:
                self.note("batch.poster.byKey" if b.poster == key else "batch.poster.listed")
                self.poster_batch(b, ver, key)
            else:
                self.note("batch.owner")
                self.owner_batch(b, ver, key, mine)

    def note(self, name: str):
        """Counts one event for the differential's coverage report; never changes a result. Returns None."""
        if self.stats is not None:
            self.stats[name] = self.stats.get(name, 0) + 1

    # ------------------------------------------------------------ result

    def coverage(self):
        if self.covered is None:
            return [], None
        needed = [(k, f) for f, k in self.keys]
        for v in self.versions:
            if v.verdict == "valid":
                needed += [(k, v.from_batch) for _, k in v.terms.posters]
        needed += self.needed
        missing = [(k, f) for k, f in needed if k not in self.covered]
        if not missing:
            return [], None
        return sorted({k for k, _ in missing}), min(max(f, self.start) for _, f in missing)

    def need_seat_book(self):
        """The seat book of the first version before the stop, valid, with a seat-book class, that is not the book given."""
        for v in self.versions:
            if v is self.stop_version:
                break
            if (v.verdict == "valid" and any(c[3] == PAY_SEAT_BOOK for c in v.terms.classes)
                    and v.terms.seat_book != self.book):
                return v.terms.seat_book
        return None

    def result(self) -> dict:
        need_posters, uncovered_from = self.coverage()
        evaluated_to = self.missing_from if self.missing_from is not None else self.stop
        tickets = []
        for slot in sorted(self.tickets):
            t = self.tickets[slot]
            tickets.append({"slot": t.slot, "classId": t.class_id, "secret": _h(t.secret), "claimTag": _h(t.claim_tag),
                            "claimBatch": t.claim_batch, "claimPlace": t.claim_place, "ref": _h(t.ref),
                            "saleBlock": None if t.sale_block is None else str(t.sale_block),
                            "state": t.state.to_json(), "unsupportedFrom": t.unsupported_from,
                            "lastTouch": t.last_touch})
        need_book = self.need_seat_book()
        return {
            "start": self.start,
            "evaluatedTo": evaluated_to,
            "eventUnsupportedFrom": self.event_unsupported_from,
            "missingFrom": self.missing_from,
            "claimKeyUnknownFrom": self.claim_key_unknown_from,
            "needPosters": [_h(k) for k in need_posters],
            "uncoveredFrom": uncovered_from,
            "unsupportedClasses": [{"id": c, "from": f} for c, f in sorted(self.class_unsupported_from.items())],
            "cancelled": self.cancelled,
            "cancelledFromBatch": self.cancelled_from_batch,
            "tickets": tickets,
            "applied": self.applied,
            "tried": self.tried,
            "sales": [{"slot": s.slot, "block": str(s.block), "verdict": self.verdicts[s.index]} for s in self.sales],
            "needSeatBook": None if need_book is None else _h(need_book),
            "settled": (self.hints is None and self.missing_from is None and self.claim_key_unknown_from is None
                        and not need_posters and need_book is None),
        }


def _first_failure(checks):
    """The name of the first test that fails, in the order given, or None when all pass."""
    for name, ok in checks:
        if not ok:
            return name
    return None


def read_v2(inp: dict, stats: dict = None) -> dict:
    """One schema 2 event: the registry snapshot, count, batches, claim secret, hints and covered -> its result.

    `stats`, when given, collects counts of which tests ran and how they ended (for coverage reports only).
    """
    r = _Read(inp)
    r.stats = stats
    r.run()
    return r.result()
