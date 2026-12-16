"""The reader rule for schema 2 events, written from the rule text alone (standard library only).

A slot has no secret until it is claimed: its first claim is hidden (claim.py) and found by trying entries with the
event's claim key; the claim gives the ticket its secret b, and every later entry is found by the tags b gives.
Batches come from posters. A batch by one of the event's posters is read whole; a batch by anyone else counts only
for the tickets that poster owns, and only their move tags in it are read.

A settled read that reached the count leaves a checkpoint (`resume`), and a later read can resume from it, given only
the batches and sales after it. Resume is part of the rule because a door may run on another implementation than the
one that wrote its checkpoint: a resumed read gives what a full read of the whole input gives.
"""

import re
from dataclasses import dataclass, field, replace

from .batch import PAYLOAD, PLACES, entry_at, tag_at
from .claim import try_open_claim
from .keccak import keccak256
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


SALE_VERDICTS = ("not-read", "version-invalid", "other-book", "no-class", "class-unsupported", "not-seated",
                 "slot-claimed", "bad-owner", "bad-ref", "no-secret", "ticket")


class InputError(ValueError):
    """The input is not one the rule reads: a caller's mistake, never a verdict on the stream."""
    outcome = "refused"


class SeatInputError(InputError):
    """An input refused for a reason about block numbers or the seat sales (counted apart in the stats)."""


class Contradiction(Exception):
    """A resume whose state the input contradicts (the chain as read now is not the history the state was read from),
    or whose state no reader writes: a failed check to show, never silently replaced by a read from the start.

    Not a ValueError, so that a caller catching refusals cannot take a contradiction for one."""
    outcome = "contradiction"


class BadState(Contradiction):
    """A state no reader writes (the resume's first check): the outcome of a contradiction, counted apart."""


class NotResumable(Exception):
    """A state read under another reading than this reader's (a version's verdict, the classes it cannot read, the
    book): read from the start instead. Not an alarm."""
    outcome = "not-resumable"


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
    terms_hash: bytes = ZERO32  # keccak256 of the terms bytes

    def pin(self) -> bytes:
        """H(keccak256(terms), fromBatch, time): what a checkpoint holds of the version."""
        return H(self.terms_hash, u256(self.from_batch), u256(self.time))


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


@dataclass(frozen=True)
class HeldVersion:
    pin: bytes
    from_batch: int
    verdict: object  # "valid" or "invalid" below the state's count, None from it on
    block: object  # below the state's count with a book: the block of its first batch; None otherwise


@dataclass(frozen=True)
class Checkpoint:
    """A state as loaded and checked. Nothing in it is shared with the JSON it came from; its tickets are copied again
    by every read that loads them, so one checkpoint can be resumed from any number of times."""
    chain_id: int
    pool: bytes
    event_key: bytes
    n_slots: int
    root: bytes
    claim_key: bytes
    count: int
    at_block: int
    versions: tuple  # HeldVersion
    keys: tuple  # (fromBatch, key), as _Read.keys
    cancelled: bool
    cancelled_from_batch: int
    unsupported_classes: tuple  # (id, from), ids ascending
    book: object  # bytes or None
    sales: tuple  # (slot, block, verdict), in the book's order
    tickets: tuple  # Ticket, ascending slot, unsupported_from None (every read recomputes it)


def _h(b: bytes) -> str:
    return "0x" + b.hex()


def _dec(n) -> object:
    """A block number as the JSON writes it (a decimal string), or None."""
    return None if n is None else str(n)


def _b(s: str) -> bytes:
    if not isinstance(s, str):
        raise InputError("bytes are 0x-prefixed hex strings")
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def _whole(x, what: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or x < 0:
        raise InputError(f"{what} is not a whole number >= 0")
    return x


BATCH_MAX = (1 << 53) - 1


def _batch(x, what: str) -> int:
    """A batch number: a whole number from 0 to 2^53 - 1, the most a JSON number holds exactly in JavaScript and the
    checkpoint's own limit (SPEC 7.8). Refused above it, so the two readers never read one value two ways."""
    n = _whole(x, what)
    if n > BATCH_MAX:
        raise InputError(f"{what} is not a batch number")
    return n


# The one decimal-string form, in an input and in a state: no sign, no leading zero, at most 78 digits (2^256 - 1 has
# 78). It is the only form a writer makes (Python's str, JavaScript's BigInt toString), and the TypeScript reader takes
# no other. [0-9] and fullmatch, not isdigit or $: those also take other scripts' digits and a trailing newline. Past
# 78 digits no field's value fits, and int() stops at 4,300 digits: refused here, before any conversion.
_DECIMAL = re.compile(r"0|[1-9][0-9]{0,77}")


def _digits(x):
    """The whole number a decimal string in the one form writes, or None for anything else."""
    return int(x) if isinstance(x, str) and _DECIMAL.fullmatch(x) else None


def _uint(x, what: str) -> int:
    """chainId, a time or a block number: a whole number >= 0 the JSON form writes as a decimal string, and read only
    as one. A JSON number is refused, as the TypeScript reader's JSON form refuses it: above 2^53 the two languages
    would read one number two ways."""
    n = _digits(x)
    if n is None:
        raise InputError(f"{what} is not a decimal string")
    return n


def _u256(x, what: str) -> int:
    """A time: a uint256 wherever it is signed or hashed (a version's pin holds it as one). Refused here, so a value
    too wide never reaches an encoder (which would stop the read with an OverflowError, not refuse it)."""
    n = _uint(x, what)
    if n >= 1 << 256:
        raise InputError(f"{what} is not a whole number from 0 to 2^256 - 1")
    return n


BLOCK_MAX = (1 << 64) - 1


def _block(n: int, what: str) -> int:
    """A block number, in an input or a state: a whole number from 0 to 2^64 - 1 (SPEC 6.2). The checkpoint holds a
    block as a u64 (SPEC 7.8): a reader of any wider block would write a state no file holds. n comes from a decimal
    string in the one form, so it is never below 0."""
    if n > BLOCK_MAX:
        raise InputError(f"{what} is not a block number")
    return n


def _seat_block(x, what: str) -> int:
    try:
        return _block(_uint(x, what), what)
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


# ---------------------------------------------------------------- checkpoint: check 1, a state no reader writes


def load_checkpoint(state) -> Checkpoint:
    """The state checked field by field as the rule's check 1 lists them; BadState (a contradiction) when no reader
    writes it. It is checked before the input is looked at, so a bad state is never reported as a refused input."""
    try:
        return _load_checkpoint(state)
    except (ValueError, KeyError, TypeError) as e:  # a malformed field (an InputError is a ValueError) or a missing one
        raise BadState(f"a state no reader writes: {e}") from None


def _bad(why: str):
    raise BadState("a state no reader writes: " + why)


def _u32(x, what: str) -> int:
    if _whole(x, what) > U32_MAX:
        _bad(f"{what} is above 2^32 - 1")
    return x


def _decimal(x, what: str) -> int:
    """A chain or block number in a state: a decimal string, the only way a reader writes one (never a JSON number,
    which a state's reader does not write and another JSON reader may not read exactly), in the one form."""
    n = _digits(x)
    if n is None:
        _bad(f"{what} is not a decimal string")
    return n


def _listed(x, what: str) -> list:
    if not isinstance(x, list):
        _bad(f"{what} is not a list")
    return x


def _load_checkpoint(st) -> Checkpoint:
    if not isinstance(st, dict):
        _bad("not an object")
    chain_id = _decimal(st["chainId"], "chainId")
    if chain_id >= 1 << 256:  # as an input's (SPEC 6.2): else a reader refuses the input at check 2 instead
        _bad("chainId is not a whole number below 2^256")
    pool = _sized(st["pool"], 20, "pool")
    event_key = _sized(st["eventKey"], 32, "eventKey")
    root = _sized(st["root"], 32, "root")
    claim_key = _sized(st["claimKey"], 32, "claimKey")
    n_slots = _u32(st["N"], "N")
    # A state's batch numbers are bounded as an input's (SPEC 6.2), or the two readers would hold one state two ways
    # above 2^53 - 1. Its other ones (an unsupported class's from, claimBatch, lastTouch) must be below count: bounded.
    count = _batch(st["count"], "count")
    at_block = _block(_decimal(st["atBlock"], "atBlock"), "atBlock")
    book = None if st["book"] is None else _sized(st["book"], 20, "book")

    versions = []
    top = None  # the block of the last version that has one
    for x in _listed(st["versions"], "versions"):
        pin = _sized(x["pin"], 32, "a version's pin")
        f = _batch(x["fromBatch"], "a version's fromBatch")
        if versions and f < versions[-1].from_batch:
            _bad("a version's fromBatch is below the one before it")
        verdict, block = x["verdict"], x["block"]
        # An unsupported verdict below the count would have stopped the read there: no checkpoint holds one.
        if f < count and verdict not in ("valid", "invalid"):
            _bad("a version below the count with no verdict valid or invalid")
        if f >= count and verdict is not None:
            _bad("a verdict for a version from the count on")
        # Read wherever it is given, so a block where none belongs is the block number it says, not an unread value.
        if block is not None:
            block = _block(_decimal(block, "a version's block"), "a version's block")
        if book is not None and f < count:
            if block is None:
                _bad("no block for a version below the count")
            if top is not None and block < top:
                _bad("a version's block is below an earlier version's")
            if block > at_block:
                _bad("a version's block is above atBlock")
            top = block
        elif block is not None:
            _bad("a block for a version that has none")
        versions.append(HeldVersion(pin, f, verdict, block))
    if not versions:
        _bad("no version")
    if versions[0].from_batch > count:
        _bad("the first version starts after the count")

    keys = []
    for x in _listed(st["keys"], "keys"):
        key = _sized(x["key"], 20, "a key")
        f = _batch(x["fromBatch"], "a key's fromBatch")
        if keys and f < keys[-1][0]:
            _bad("a key's fromBatch is below the one before it")
        keys.append((f, key))

    cancelled = st["cancelled"]
    if not isinstance(cancelled, bool):
        _bad("cancelled is not true or false")
    cancelled_from = _batch(st["cancelledFromBatch"], "cancelledFromBatch")

    unsupported = []
    for x in _listed(st["unsupportedClasses"], "unsupportedClasses"):
        class_id = _u32(x["id"], "an unsupported class's id")
        f = _whole(x["from"], "an unsupported class's from")
        if unsupported and class_id <= unsupported[-1][0]:
            _bad("unsupported classes not in ascending id order")
        if f >= count:
            _bad("an unsupported class from the count on")
        unsupported.append((class_id, f))

    sales = []
    sold = {}  # slot -> the block of its sale when the verdict is ticket, else None
    for x in _listed(st["sales"], "sales"):
        if book is None:
            _bad("a sale with no book")
        slot = _u32(x["slot"], "a sale's slot")
        if slot in sold:
            _bad("two sales of one slot")
        block = _block(_decimal(x["block"], "a sale's block"), "a sale's block")
        if sales and block < sales[-1][1]:
            _bad("a sale in an earlier block than the sale before it")
        if block > at_block:
            _bad("a sale's block is above atBlock")
        verdict = x["verdict"]
        # A sale not read is never judged by a resume (it starts after it), so no checkpoint holds one.
        if verdict == "not-read" or verdict not in SALE_VERDICTS:
            _bad("a sale's verdict is not-read or no verdict")
        sales.append((slot, block, verdict))
        sold[slot] = block if verdict == "ticket" else None

    tickets = []
    secrets = set()
    for x in _listed(st["tickets"], "tickets"):
        slot = _whole(x["slot"], "a ticket's slot")
        if slot >= n_slots:
            _bad("a ticket's slot is not below N")
        if tickets and slot <= tickets[-1].slot:
            _bad("tickets not in ascending slot order")
        class_id = _u32(x["classId"], "a ticket's classId")
        secret = _sized(x["secret"], 32, "a ticket's secret")
        # A secret hashes in its slot, so no read gives two tickets one: they would await the same tags.
        if secret in secrets:
            _bad("a ticket's secret is the secret of an earlier ticket")
        secrets.add(secret)
        claim_tag = _sized(x["claimTag"], 32, "a ticket's claimTag")
        ref = _sized(x["ref"], 32, "a ticket's ref")
        if ref == ZERO32:
            _bad("a ticket's ref is zero")
        claim_batch, claim_place, sale_block = x["claimBatch"], x["claimPlace"], x["saleBlock"]
        if sale_block is None:  # a hidden claim
            if not versions[0].from_batch <= _whole(claim_batch, "a ticket's claimBatch") < count:
                _bad("a hidden claim's batch is outside the versions' first batch .. count - 1")
            if _whole(claim_place, "a ticket's claimPlace") >= PLACES:
                _bad("a hidden claim's place is above 24")
            if sold.get(slot) is not None:
                _bad("a hidden claim of a slot sold as a ticket")
        else:
            if claim_batch is not None or claim_place is not None:
                _bad("a sold ticket with a claim batch or place")
            sale_block = _decimal(sale_block, "a ticket's saleBlock")
            if sold.get(slot) != sale_block:
                _bad("a sold ticket with no ticket sale of its slot in its block")
        s = x["state"]
        n, v = _u32(s["n"], "a ticket's n"), _u32(s["v"], "a ticket's v")
        owner = _sized(s["owner"], 20, "a ticket's owner")
        flags = _whole(s["flags"], "a ticket's flags")
        if flags > 0xFF:
            _bad("a ticket's flags are above 255")
        status = s["status"]
        if status == OWNED:
            fits = owner != ZERO20 and owner != RETURN and not flags & 0xFE
        elif status == RETURNED:
            fits = owner == RETURN and not flags & 0xFE
        elif status == VOID:
            fits = owner == ZERO20 and v == 0 and flags == 0
        else:
            fits = False
        if not fits:
            _bad("a ticket's state does not fit its status")
        last_touch = x["lastTouch"]
        if last_touch is not None and _whole(last_touch, "a ticket's lastTouch") >= count:
            _bad("a ticket's lastTouch is not below the count")
        misses = _whole(x["misses"], "a ticket's misses")
        if misses > MISS_ALLOWANCE:
            _bad("a ticket's misses are above the allowance")
        if misses and status != OWNED:
            _bad("misses on a ticket that is not owned")
        tickets.append(Ticket(slot, class_id, secret, claim_tag, claim_batch, claim_place, ref,
                              State(n, v, status, owner, flags), None, last_touch, sale_block, misses))
    held = {t.slot for t in tickets}
    if any(verdict == "ticket" and slot not in held for slot, _, verdict in sales):
        _bad("a ticket sale with no ticket of its slot")

    return Checkpoint(chain_id, pool, event_key, n_slots, root, claim_key, count, at_block, tuple(versions),
                      tuple(keys), cancelled, cancelled_from, tuple(unsupported), book, tuple(sales), tuple(tickets))


class _Read:
    def __init__(self, inp: dict, cp: Checkpoint = None):
        """Reads and checks the input (refusing what the rule refuses). With a checkpoint `cp`, the input is the one a
        resume takes: batches from the state's count, sales after the state's (the resume's check 2)."""
        ev = inp["event"]
        self.chain_id = _uint(ev["chainId"], "chainId")
        if self.chain_id >= 1 << 256:
            raise InputError("chainId is not a whole number below 2^256")
        self.pool = _sized(ev["pool"], 20, "pool")
        self.event_key = _sized(ev["eventKey"], 32, "eventKey")
        self.n_slots = _whole(ev["N"], "N")
        if not 1 <= self.n_slots <= 0xFFFFFFFF:
            raise InputError("N is not a whole number from 1 to 2^32 - 1")
        self.root = _sized(ev["root"], 32, "the class root")
        if not isinstance(ev["cancelled"], bool):
            raise InputError("cancelled is not true or false")
        self.cancelled = ev["cancelled"]
        self.cancelled_from_batch = _batch(ev["cancelledFromBatch"], "cancelledFromBatch")
        self.separator = domain_separator(self.chain_id, self.pool)
        self.count = _batch(inp["count"], "count")
        # The block the snapshot, the count and any sales were read at: required with or without sales, because a
        # checkpoint is a point on the chain whether or not the event sells through a seat book.
        if "atBlock" not in inp:
            raise SeatInputError("a read carries atBlock")
        self.at_block = _seat_block(inp["atBlock"], "atBlock")
        if not ev["versions"]:
            raise InputError("an event has at least one terms version")

        self.versions = []
        for v in ev["versions"]:
            raw = _b(v["terms"])
            verdict = check_terms_v2(raw, self.n_slots, self.event_key, self.root)["verdict"]
            terms = decode_terms_v2_canonical(raw) if verdict == "valid" else None
            self.versions.append(Version(_batch(v["fromBatch"], "fromBatch"), _u256(v["time"], "version time"), verdict,
                                         terms, len(self.versions), keccak256(raw)))
        self.keys = [(_batch(k["fromBatch"], "fromBatch"), _sized(k["key"], 20, "account key")) for k in ev["keys"]]
        for seq, what in ((self.versions, "versions"), (self.keys, "account keys")):
            froms = [x.from_batch if isinstance(x, Version) else x[0] for x in seq]
            if any(a > b for a, b in zip(froms, froms[1:])):
                raise InputError(f"{what} not in non-decreasing fromBatch order")
        self.start = self.versions[0].from_batch
        self.from_batch = self.start if cp is None else cp.count  # the first batch this read judges

        self.batches = []
        for b in inp["batches"]:
            payload = b.get("payload")
            # A batch index is a batch number, like count and fromBatch: a whole number from 0 to 2^53 - 1.
            if "blockNumber" not in b:
                raise SeatInputError("a batch carries its blockNumber")
            self.batches.append(Batch(_batch(b["index"], "batch index"), _sized(b["root"], 32, "batch root"),
                                      _sized(b["poster"], 20, "batch poster"), _u256(b["time"], "batch time"),
                                      None if payload is None else _b(payload),
                                      _seat_block(b["blockNumber"], "batch blockNumber")))
        indexes = [b.index for b in self.batches]
        if any(a >= b for a, b in zip(indexes, indexes[1:])):
            raise InputError("batches not strictly ascending by index")
        if any(i >= self.count for i in indexes):
            raise InputError("a batch index is not below count")
        if cp is not None and any(i < cp.count for i in indexes):
            raise InputError("a resumed read is given a batch below the state's count")
        blocks = [b.block for b in self.batches]
        if any(a > b for a, b in zip(blocks, blocks[1:])):
            raise SeatInputError("a batch has a lower blockNumber than the batch before it")
        if any(b > self.at_block for b in blocks):
            raise SeatInputError("a batch has a blockNumber above atBlock")

        covered = inp.get("covered")
        self.covered = None if covered is None else {_sized(k, 20, "covered key") for k in covered}
        if self.covered is None:
            first = self.from_batch
            # Counted, never built as a list of count's size: a count far past the batches given is refused here, not
            # a MemoryError. The indexes are strictly ascending and below count (checked above), so exactly
            # count - first of them at or above first are the batches first .. count - 1.
            if sum(1 for i in indexes if i >= first) != max(0, self.count - first):
                raise InputError(f"need every batch {first}..{self.count - 1}")
        hints = inp.get("hints")
        self.hints = None if hints is None else {_sized(t, 32, "hint") for t in hints}
        # A state holds what the full search found below its count; a read with hints does not search in full, so its
        # resume would give what no full read with those hints gives.
        if cp is not None and self.hints is not None:
            raise InputError("a resumed read takes no hints")
        self.claim_secret = _sized(inp["claimSecret"], 32, "the claim secret")
        self.book = None
        self.version_blocks = [None] * len(self.versions)
        self.sales = []
        if inp.get("seats") is not None:
            self.read_seats(inp["seats"], cp)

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
        self.verdicts = [None] * len(self.sales)  # by place in self.sales
        self.next_sale = 0
        self.prev_batches = []  # the batches given that have been passed, in list order
        self.before_first = None  # the batch before the first one judged, when it is not among the batches given
        self.held_sales = ()  # a resume's sales of the state: (slot, block, verdict)
        self.held_owners = []  # a resume's owners of tickets owned in the state

    # ------------------------------------------------------------ seat sales: input

    def read_seats(self, seats: dict, cp: Checkpoint = None):
        """Reads and checks the seat book's side of the input (the "Refused" paragraph); sets book, version_blocks and
        sales."""
        self.book = _sized(seats["book"], 20, "seat book")
        at = self.at_block
        # A resume is given the sales after the state's, so the state's book goes on from its k0th sale. Another
        # book's sales are that book's own, from its first, as a full read takes them (check 4 then refuses the book).
        k0 = len(cp.sales) if cp is not None and cp.book == self.book else 0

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
            v = _seat_block(x, "versionBlock")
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
            block = _seat_block(s["block"], "sale block")
            if block > at:
                raise SeatInputError("a sale's block is above atBlock")
            try:
                owner = _sized(s["owner"], 20, "sale owner")
                ref = _sized(s["ref"], 32, "sale ref")
                key_part = _sized(s["keyPart"], 32, "sale keyPart")
            except InputError as e:
                raise SeatInputError(str(e)) from None
            index = s["index"]
            if isinstance(index, bool) or not isinstance(index, int) or index != k0 + k:
                raise SeatInputError("a sale's index is not its place in the book")
            if previous is not None and block < previous:
                raise SeatInputError("a sale is in an earlier block than the sale before it")
            if slot in slots:
                raise SeatInputError("a slot is in two sales")
            previous = block
            slots.add(slot)
            self.sales.append(Sale(index, slot, block, owner, ref, key_part))

    # ------------------------------------------------------------ resume: checks 3 and 4, then the state loaded

    def contradict(self, name: str, why: str):
        self.note("resume.contradiction." + name)
        raise Contradiction(why)

    def check_contradiction(self, cp: Checkpoint):
        """Check 3: the chain as read now must be the history the state was read from, grown only at its end. Anything
        the registry or the book records is stamped with the count or block it was recorded at, so a fact from before
        the state's point that the state does not hold means another chain or a lying source: shown, never merged."""
        if (self.chain_id, self.pool, self.event_key, self.n_slots, self.root) != (
                cp.chain_id, cp.pool, cp.event_key, cp.n_slots, cp.root):
            self.contradict("event", "the state is of another event")
        if public_key(self.claim_secret) != cp.claim_key:
            self.contradict("claimKey", "the claim secret's public key is not the state's")
        if self.count < cp.count:
            self.contradict("count", "count is below the state's")
        if self.at_block < cp.at_block:
            self.contradict("atBlock", "atBlock is below the state's")
        if self.at_block == cp.at_block and self.count > cp.count:
            self.contradict("countAtBlock", "count is above the state's at the state's own block")  # a block has one count

        if len(self.versions) < len(cp.versions):
            self.contradict("versions", "a version the state holds is not in the input")
        for held, ver in zip(cp.versions, self.versions):
            if held.from_batch != ver.from_batch or held.pin != ver.pin():
                self.contradict("versions", "a version the state holds differs from the input's")
        if any(v.from_batch < cp.count for v in self.versions[len(cp.versions):]):
            self.contradict("versions", "a version the state does not hold, from below its count")
        if len(self.keys) < len(cp.keys) or any(held != key for held, key in zip(cp.keys, self.keys)):
            self.contradict("keys", "a key the state holds is not the input's")
        if any(f < cp.count for f, _ in self.keys[len(cp.keys):]):
            self.contradict("keys", "a key the state does not hold, from below its count")

        if cp.cancelled:
            if not self.cancelled or self.cancelled_from_batch != cp.cancelled_from_batch:
                self.contradict("cancel", "the state's cancel is not the input's")
        elif self.cancelled and self.cancelled_from_batch < cp.count:
            self.contradict("cancel", "a cancel from below the state's count that the state does not hold")

        if any(b.block <= cp.at_block for b in self.batches):
            self.contradict("batchBlock", "a batch after the state's count in a block at or before its atBlock")
        if self.book is not None:  # seats given
            self.check_seats_contradiction(cp)

        # Only the terms show this one: the state's pins match, but a read under that claim key would have stopped at
        # the version (claims sealed to another key cannot be found), so no reader writes this state.
        own = bytes([CLAIM_KEY_X25519]) + cp.claim_key
        for held, ver in zip(cp.versions, self.versions):
            if (held.from_batch < cp.count and held.verdict == "valid" and ver.verdict == "valid"
                    and ver.terms.claim_key and ver.terms.claim_key != own):
                self.contradict("versionClaimKey", "a held version names a claim key other than the state's")

    def check_seats_contradiction(self, cp: Checkpoint):
        """Check 3's clauses about the seat book's side, when seats are given."""
        for held, block in zip(cp.versions, self.version_blocks):
            if held.block is not None and block != held.block:
                self.contradict("versionBlock", "a version's block the state holds, given otherwise")
        for ver in self.versions:
            block = self.version_blocks[ver.position]
            if ver.from_batch >= cp.count and block is not None and block <= cp.at_block:
                self.contradict("versionBlock", "a version's first batch after the state's count, in a block at "
                                                "or before its atBlock")
        # Another book's sales say nothing of what the state read: that is check 4's (not resumable), not this one.
        if cp.book == self.book:
            if any(s.block <= cp.at_block for s in self.sales):
                self.contradict("saleBlock", "a sale after the state's in a block at or before its atBlock")
            held_slots = {slot for slot, _, _ in cp.sales}
            if any(s.slot in held_slots for s in self.sales):
                self.contradict("saleSlot", "a seat the state has a sale of, sold again")

    def check_resumable(self, cp: Checkpoint):
        """Check 4: the state must have been read under the readings this reader makes. What a reader can read (a
        terms schema, a pay mode) decided which entries the state's reader judged and which sales it could judge, and
        the state does not say what a reader that reads more would have found: read from the start instead."""
        for held, ver in zip(cp.versions, self.versions):
            if held.from_batch < cp.count and ver.verdict != held.verdict:
                self.note("resume.notResumable.verdict")
                raise NotResumable("a version below the state's count has another verdict on this reader")
        mine = tuple((i, f) for i, f in sorted(self.class_unsupported_from.items()) if f < cp.count)
        if mine != cp.unsupported_classes:
            self.note("resume.notResumable.classes")
            raise NotResumable("the classes this reader cannot read below the state's count are not the state's")
        if cp.book != self.book:
            self.note("resume.notResumable.book")
            raise NotResumable("the sales are not from the book the state read (or one of the two read none)")

    def load(self, cp: Checkpoint):
        """The rule's "Then.": the state's tickets and sales come first, as a full read would have left them at the
        state's count; batches are judged from there."""
        self.before_first = cp.count - 1
        self.held_sales = cp.sales
        for held in cp.tickets:
            # A copy: the checkpoint stays as it was loaded. unsupportedFrom is never held: the versions give it.
            t = replace(held, unsupported_from=self.class_unsupported_from.get(held.class_id), awaited={})
            self.tickets[t.slot] = t
            self.refresh(t)
            if t.state.status == OWNED:
                self.held_owners.append(t.state.owner)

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
        # T is the last VALID version in force; an INVALID one is passed over. (In force is a prefix of the list and the
        # stop version is not in it here, so every version in force is valid or invalid.)
        forced = [v for v in self.versions if v.verdict == "valid" and self.in_force(v, s.block)]
        if not forced:
            return "version-invalid"
        t_ver = forced[-1]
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
            verdict = self.verdicts[self.next_sale] = self.judge_sale(s)
            self.next_sale += 1
            self.note("sale." + verdict)
            self.note_placement(s)
            if verdict == "ticket":
                # A resume has passed no batch of its own yet when its first sales are judged: the batch before them
                # is the last one of the state (its count - 1), not "none".
                last = self.prev_batches[-1].index if self.prev_batches else self.before_first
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
        for k, verdict in enumerate(self.verdicts):
            if verdict is None:
                self.verdicts[k] = "not-read"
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
        # A resume needs each held ticket's owner from the state's count: its batches from there may move the ticket.
        # A former owner's batches count for nothing, so a resume needs fewer keys than a full read.
        needed += [(k, self.from_batch) for k in self.held_owners]
        needed += self.needed
        missing = [(k, f) for k, f in needed if k not in self.covered]
        if not missing:
            return [], None
        # Nothing below the first batch judged is read: a key is needed from there at the earliest (a full read: start;
        # a resume: the state's count, whose batches below it are in the state).
        return sorted({k for k, _ in missing}), min(max(f, self.from_batch) for _, f in missing)

    def need_seat_book(self):
        """The seat book of the first version before the stop, valid, with a seat-book class, that is not the book given."""
        for v in self.versions:
            if v is self.stop_version:
                break
            if (v.verdict == "valid" and any(c[3] == PAY_SEAT_BOOK for c in v.terms.classes)
                    and v.terms.seat_book != self.book):
                return v.terms.seat_book
        return None

    @staticmethod
    def ticket_json(t: Ticket, with_unsupported: bool) -> dict:
        out = {"slot": t.slot, "classId": t.class_id, "secret": _h(t.secret), "claimTag": _h(t.claim_tag),
               "claimBatch": t.claim_batch, "claimPlace": t.claim_place, "ref": _h(t.ref),
               "saleBlock": _dec(t.sale_block), "state": t.state.to_json()}
        if with_unsupported:
            out["unsupportedFrom"] = t.unsupported_from
        out["lastTouch"] = t.last_touch
        out["misses"] = t.misses
        return out

    def sales_json(self) -> list:
        """Every sale of the event: a resume's held ones first (they are the book's first k0), then those given."""
        held = [{"slot": slot, "block": str(block), "verdict": verdict} for slot, block, verdict in self.held_sales]
        return held + [{"slot": s.slot, "block": str(s.block), "verdict": verdict}
                       for s, verdict in zip(self.sales, self.verdicts)]

    def checkpoint(self) -> dict:
        """The state this read leaves (the rule's "State." paragraph), built afresh: it shares nothing with the
        result."""
        c = self.count
        return {
            "chainId": str(self.chain_id), "pool": _h(self.pool), "eventKey": _h(self.event_key), "N": self.n_slots,
            "root": _h(self.root), "claimKey": _h(public_key(self.claim_secret)),
            "count": c, "atBlock": str(self.at_block),
            # A version's block is given exactly when seats are and its first batch is below the count (the input
            # refuses anything else), so the list as given is the state's.
            "versions": [{"pin": _h(v.pin()), "fromBatch": v.from_batch,
                          "verdict": v.verdict if v.from_batch < c else None,
                          "block": _dec(self.version_blocks[v.position])}
                         for v in self.versions],
            "keys": [{"key": _h(k), "fromBatch": f} for f, k in self.keys],
            "cancelled": self.cancelled, "cancelledFromBatch": self.cancelled_from_batch,
            "unsupportedClasses": [{"id": i, "from": f}
                                   for i, f in sorted(self.class_unsupported_from.items()) if f < c],
            "book": None if self.book is None else _h(self.book),
            "sales": self.sales_json(),
            "tickets": [self.ticket_json(self.tickets[slot], False) for slot in sorted(self.tickets)],
        }

    def result(self) -> dict:
        need_posters, uncovered_from = self.coverage()
        evaluated_to = self.missing_from if self.missing_from is not None else self.stop
        tickets = [self.ticket_json(self.tickets[slot], True) for slot in sorted(self.tickets)]
        need_book = self.need_seat_book()
        sales = self.sales_json()
        settled = (self.hints is None and self.missing_from is None and self.claim_key_unknown_from is None
                   and not need_posters and need_book is None)
        # Only a read with nothing left open below the count can be read on from: settled, every batch up to the
        # count judged, and every sale judged (a resume starts after the state's sales, so it never judges one again).
        writes = (settled and evaluated_to == self.count and self.start <= self.count
                  and all(s["verdict"] != "not-read" for s in sales))
        return {
            "start": self.start,
            "from": self.from_batch,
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
            "sales": sales,
            "needSeatBook": None if need_book is None else _h(need_book),
            "settled": settled,
            "resume": self.checkpoint() if writes else None,
        }


def _first_failure(checks):
    """The name of the first test that fails, in the order given, or None when all pass."""
    for name, ok in checks:
        if not ok:
            return name
    return None


_FULL_READ = object()  # no state given: None is not this, it is a state no reader writes


def read_v2(inp: dict, state=_FULL_READ, *, stats: dict = None) -> dict:
    """One schema 2 event: the registry snapshot, count, atBlock, batches, claim secret, hints, covered and seats ->
    its result.

    With `state` (a checkpoint as a result's `resume` gives it), the read resumes from it: `inp` holds only the
    batches from the state's count and the sales after its sales. The checks run in the rule's order and the first
    that fails decides: BadState (a Contradiction) for a state no reader writes, InputError for an input the rule
    refuses, Contradiction when the input contradicts the state, NotResumable when this reader must read from the
    start. The state is not changed, and the result shares nothing with it.

    `stats`, when given, collects counts of which tests ran and how they ended (for coverage reports only).
    """
    if state is _FULL_READ:
        r = _Read(inp)
        r.stats = stats
    else:
        cp = load_checkpoint(state)
        r = _Read(inp, cp)
        r.stats = stats
        r.check_contradiction(cp)
        r.check_resumable(cp)
        r.load(cp)
    r.run()
    return r.result()
