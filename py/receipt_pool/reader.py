"""Receipt Pool v1 reader rule (spec section 6) and the formats it reads (section 4)."""

from dataclasses import dataclass, field

from .batch import entry_at
from .keccak import keccak256
from .secp256k1 import recover_compact

# ---------------------------------------------------------------- hashing


def u256(n: int) -> bytes:
    return n.to_bytes(32, "big")


def addr_word(a: bytes) -> bytes:
    assert len(a) == 20
    return bytes(12) + a


def H(*words: bytes) -> bytes:
    """keccak256(abi.encode(...)) of fixed-width values, each already one 32-byte word."""
    for w in words:
        assert len(w) == 32
    return keccak256(b"".join(words))


def dom(name: str) -> bytes:
    return keccak256(("receipt-pool/v1/" + name).encode())


DOM_SLOT_HASH = dom("slot-hash")
DOM_TAG = dom("tag")
DOM_ORG_TAG = dom("org-tag")
DOM_BODY_KEY = dom("body-key")
DOM_BODY_IV = dom("body-iv")
DOM_BODY_KS = dom("body-ks")

RETURN = keccak256(b"receipt-pool/v1/return")[12:]
ZERO20 = bytes(20)
ZERO32 = bytes(32)

KIND_CLAIM, KIND_MOVE, KIND_VOID, KIND_REISSUE = 1, 2, 3, 4
FLAG_LOCKED = 0x01
MOVE_LOCKED, MOVE_EXCHANGE_ONLY, MOVE_GIFT = 0, 1, 2
SCOPE_VOID, SCOPE_REISSUE = 0x01, 0x02
DELEGATE_MAX_SECONDS = 400 * 24 * 3600

ENTRY_SIZE = 160
BATCH_ENTRIES = 25
BATCH_SIZE = ENTRY_SIZE * BATCH_ENTRIES
CHUNK_SIZE = 4096

# ---------------------------------------------------------------- tags and entries


def slot_hash(secret: bytes) -> bytes:
    return H(DOM_SLOT_HASH, secret)


def tag(chain_id: int, pool: bytes, event_key: bytes, secret: bytes, n: int, v: int) -> bytes:
    return H(DOM_TAG, u256(chain_id), addr_word(pool), event_key, secret, u256(n), u256(v))


def org_tag(chain_id: int, pool: bytes, event_key: bytes, secret: bytes, n: int) -> bytes:
    return H(DOM_ORG_TAG, u256(chain_id), addr_word(pool), event_key, secret, u256(n))


def open_entry(chain_id: int, pool: bytes, secret: bytes, entry: bytes):
    """The 118-byte plaintext of an entry, or None when its iv does not match."""
    t, iv, ct = entry[:32], entry[32:42], entry[42:160]
    k = H(DOM_BODY_KEY, u256(chain_id), addr_word(pool), secret, t)
    iv_pad = iv + bytes(22)
    ks = b"".join(H(DOM_BODY_KS, k, iv_pad, u256(j)) for j in range(4))[:118]
    pt = bytes(a ^ b for a, b in zip(ct, ks))
    if H(DOM_BODY_IV, k, keccak256(pt))[:10] != iv:
        return None
    return pt


@dataclass
class Body:
    kind: int
    flags: int
    owner: bytes
    ref: bytes
    sig: bytes


def parse_body(pt: bytes) -> Body:
    return Body(kind=pt[0], flags=pt[1], owner=pt[2:22], ref=pt[22:54], sig=pt[54:118])


DOMAIN_TYPEHASH = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
ENTRY_TYPEHASH = keccak256(b"Entry(bytes32 eventKey,bytes32 tag,uint8 kind,uint8 flags,address owner,bytes32 ref)")


def domain_separator(chain_id: int, pool: bytes) -> bytes:
    return H(DOMAIN_TYPEHASH, keccak256(b"Receipt Pool"), keccak256(b"1"), u256(chain_id), addr_word(pool))


def entry_digest(separator: bytes, event_key: bytes, t: bytes, body: Body) -> bytes:
    struct_hash = H(ENTRY_TYPEHASH, event_key, t, u256(body.kind), u256(body.flags), addr_word(body.owner), body.ref)
    return keccak256(b"\x19\x01" + separator + struct_hash)


# ---------------------------------------------------------------- batches


def chunk_address(payload: bytes) -> bytes:
    """Content-addressed chunk address: keccak256(span || BMT root over the payload zero-padded to 4,096)."""
    data = payload + bytes(CHUNK_SIZE - len(payload))
    level = [data[i:i + 32] for i in range(0, CHUNK_SIZE, 32)]
    while len(level) > 1:
        level = [keccak256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return keccak256(len(payload).to_bytes(8, "little") + level[0])


# ---------------------------------------------------------------- terms


@dataclass
class Class:
    id: int
    move_mode: int
    max_moves: int
    pay_mode: int


@dataclass
class Till:
    key: bytes
    not_after: int
    first_slot: int
    slot_count: int


@dataclass
class Delegate:
    key: bytes
    scopes: int
    not_after: int


@dataclass
class TermsV1:
    schema: int
    classes: list
    transfer_cutoff: int
    tills: list
    delegates: list
    modules: list
    order_key: bytes
    leaf_list_ref: bytes
    meta_ref: bytes


def raw_schema(raw: bytes) -> int:
    if len(raw) >= 64 and int.from_bytes(raw[:32], "big") == 0x20:
        return int.from_bytes(raw[32:64], "big")
    return 0


class _Malformed(Exception):
    pass


class _Decoder:
    def __init__(self, b: bytes):
        self.b = b

    def word(self, pos: int) -> int:
        if pos < 0 or pos + 32 > len(self.b):
            raise _Malformed()
        return int.from_bytes(self.b[pos:pos + 32], "big")

    def uint(self, pos: int, bits: int) -> int:
        w = self.word(pos)
        if w >> bits:
            raise _Malformed()  # a strict ABI decoder refuses dirty high bits
        return w

    def address(self, pos: int) -> bytes:
        return self.uint(pos, 160).to_bytes(20, "big")

    def array(self, pos: int, elem_words: int):
        """(length, position of element 0); refuses a length the bytes cannot hold."""
        length = self.word(pos)
        if pos + 32 + length * elem_words * 32 > len(self.b):
            raise _Malformed()
        return length, pos + 32


def _decode_terms(raw: bytes) -> TermsV1:
    d = _Decoder(raw)
    base = d.word(0)
    head = [base + 32 * k for k in range(9)]
    schema = d.uint(head[0], 16)

    n, p = d.array(base + d.word(head[1]), 4)
    classes = [Class(d.uint(p + 128 * k, 32), d.uint(p + 128 * k + 32, 8), d.uint(p + 128 * k + 64, 16),
                     d.uint(p + 128 * k + 96, 8)) for k in range(n)]
    transfer_cutoff = d.uint(head[2], 64)

    n, p = d.array(base + d.word(head[3]), 4)
    tills = [Till(d.address(p + 128 * k), d.uint(p + 128 * k + 32, 64), d.uint(p + 128 * k + 64, 32),
                  d.uint(p + 128 * k + 96, 32)) for k in range(n)]

    n, p = d.array(base + d.word(head[4]), 3)
    delegates = [Delegate(d.address(p + 96 * k), d.uint(p + 96 * k + 32, 8), d.uint(p + 96 * k + 64, 64))
                 for k in range(n)]

    n, p = d.array(base + d.word(head[5]), 1)
    modules = [d.address(p + 32 * k) for k in range(n)]

    p = base + d.word(head[6])
    n = d.word(p)
    if p + 32 + n > len(raw):
        raise _Malformed()
    order_key = raw[p + 32:p + 32 + n]

    d.word(head[7])
    d.word(head[8])
    return TermsV1(schema, classes, transfer_cutoff, tills, delegates, modules, order_key,
                   raw[head[7]:head[7] + 32], raw[head[8]:head[8] + 32])


def encode_terms(t: TermsV1) -> bytes:
    """Canonical abi.encode(t) for one TermsV1 argument."""
    tails = [
        u256(len(t.classes)) + b"".join(u256(c.id) + u256(c.move_mode) + u256(c.max_moves) + u256(c.pay_mode)
                                        for c in t.classes),
        u256(len(t.tills)) + b"".join(addr_word(x.key) + u256(x.not_after) + u256(x.first_slot) + u256(x.slot_count)
                                      for x in t.tills),
        u256(len(t.delegates)) + b"".join(addr_word(x.key) + u256(x.scopes) + u256(x.not_after)
                                          for x in t.delegates),
        u256(len(t.modules)) + b"".join(addr_word(m) for m in t.modules),
        u256(len(t.order_key)) + t.order_key + bytes((-len(t.order_key)) % 32),
    ]
    offsets, pos = [], 9 * 32
    for tail in tails:
        offsets.append(pos)
        pos += len(tail)
    head = (u256(t.schema) + u256(offsets[0]) + u256(t.transfer_cutoff) + u256(offsets[1]) + u256(offsets[2])
            + u256(offsets[3]) + u256(offsets[4]) + t.leaf_list_ref + t.meta_ref)
    return u256(0x20) + head + b"".join(tails)


def decode_valid_terms(raw: bytes, n_slots: int):
    """The decoded terms of a schema-1 version if it is VALID (section 4), else None."""
    if raw_schema(raw) != 1:
        return None
    try:
        t = _decode_terms(raw)
    except _Malformed:
        return None
    if encode_terms(t) != raw:
        return None
    ids = [c.id for c in t.classes]
    if any(a >= b for a, b in zip(ids, ids[1:])):
        return None
    if any(c.move_mode > 2 for c in t.classes):
        return None
    if any(x.slot_count < 1 or x.first_slot + x.slot_count > n_slots for x in t.tills):
        return None  # Python integers do not wrap
    if any(x.scopes & 0xFC for x in t.delegates):
        return None
    return t


def terms_valid_bytes(raw: bytes, n_slots: int) -> bool:
    return decode_valid_terms(raw, n_slots) is not None


# ---------------------------------------------------------------- reader rule

UNCLAIMED, OWNED, RETURNED, VOID = "unclaimed", "owned", "returned", "void"
HOLDER, ORGANISER = "holder", "organiser"


@dataclass(frozen=True)
class State:
    n: int = 0
    v: int = 0
    status: str = UNCLAIMED
    owner: bytes = ZERO20
    flags: int = 0

    def to_json(self):
        return {"n": self.n, "v": self.v, "status": self.status, "owner": "0x" + self.owner.hex(),
                "flags": self.flags}


@dataclass
class Version:
    from_batch: int
    time: int
    schema: int
    terms: object  # TermsV1 when schema 1 and VALID, else None
    classes: dict = field(default_factory=dict)


@dataclass
class Group:
    """One slot: every opening with the same slotHash, read through its lowest index."""
    index: int
    secret: bytes
    class_id: int
    unsupported_from: object = None
    state: State = field(default_factory=State)
    last_touch: object = None
    tags: dict = field(default_factory=dict)


def _hex(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def _last_from(items, b):
    """The last item with from_batch <= b (items ascending), or None."""
    found = None
    for it in items:
        if it[0] <= b:
            found = it
        else:
            break
    return found


class _Event:
    def __init__(self, ev: dict):
        self.chain_id = int(ev["chainId"])
        self.pool = _hex(ev["pool"])
        self.event_key = _hex(ev["eventKey"])
        self.n_slots = int(ev["N"])
        self.separator = domain_separator(self.chain_id, self.pool)
        self.versions = []
        for v in ev["versions"]:
            raw = _hex(v["terms"])
            terms = decode_valid_terms(raw, self.n_slots)
            ver = Version(int(v["fromBatch"]), int(v["time"]), raw_schema(raw), terms)
            if terms is not None:
                ver.classes = {c.id: c for c in terms.classes}
            self.versions.append(ver)
        self.keys = [(int(k["fromBatch"]), _hex(k["key"])) for k in ev["keys"]]

    def terms_at(self, b: int) -> Version:
        found = _last_from([(v.from_batch, v) for v in self.versions], b)
        return found[1] if found else None

    def key_at(self, b: int):
        found = _last_from(self.keys, b)
        return found[1] if found else None

    def awaited(self, g: Group) -> dict:
        st, s = g.state, g.secret
        tags = {}
        if st.status == UNCLAIMED and st.n == 0:
            tags[tag(self.chain_id, self.pool, self.event_key, s, 0, 0)] = HOLDER
        elif st.status == OWNED:
            tags[tag(self.chain_id, self.pool, self.event_key, s, st.n, st.v + 1)] = HOLDER
        tags[org_tag(self.chain_id, self.pool, self.event_key, s, st.n + 1)] = ORGANISER
        return tags


def _delegate_may(ver: Version, signer: bytes, scope: int, time: int) -> bool:
    cap = ver.time + DELEGATE_MAX_SECONDS
    return any(d.key == signer and d.scopes & scope and time <= min(d.not_after, cap) for d in ver.terms.delegates)


def _till_may(ver: Version, signer: bytes, slot: int, time: int) -> bool:
    return any(t.key == signer and time <= t.not_after and t.first_slot <= slot < t.first_slot + t.slot_count
               for t in ver.terms.tills)


def _evaluate(ev: _Event, g: Group, role: str, entry: bytes, ver: Version, key, time: int):
    """(rule, signer, new state) when the entry changes the slot, else None."""
    if ver.terms is None:
        return None  # schema 1 but not VALID: no entry is valid while it is in force
    cls = ver.classes.get(g.class_id)
    if cls is None:
        return None
    pt = open_entry(ev.chain_id, ev.pool, g.secret, entry)
    if pt is None:
        return None
    body = parse_body(pt)
    signer = recover_compact(entry_digest(ev.separator, ev.event_key, entry[:32], body), body.sig)
    if signer is None:
        return None
    st = g.state
    holder_fields_ok = body.owner not in (ZERO20, RETURN) and body.ref != ZERO32 and not body.flags & 0xFE

    if role == HOLDER and st.status == UNCLAIMED:
        if body.kind != KIND_CLAIM or not holder_fields_ok:
            return None
        if not (signer == key or _till_may(ver, signer, g.index, time)):
            return None
        return "claim", signer, State(st.n, 0, OWNED, body.owner, body.flags)

    if role == HOLDER and st.status == OWNED:
        if body.kind != KIND_MOVE or signer != st.owner or st.flags & FLAG_LOCKED:
            return None
        if cls.move_mode == MOVE_LOCKED or (cls.move_mode == MOVE_EXCHANGE_ONLY and body.owner != RETURN):
            return None
        if body.owner == ZERO20 or body.ref == ZERO32 or body.flags & 0xFE:
            return None
        if time > ver.terms.transfer_cutoff:
            return None
        if body.owner != RETURN and st.v + 1 > cls.max_moves:
            return None
        status = RETURNED if body.owner == RETURN else OWNED
        return "move", signer, State(st.n, st.v + 1, status, body.owner, body.flags)

    if role == ORGANISER and body.kind == KIND_VOID:
        if body.owner != ZERO20 or body.ref != ZERO32 or body.flags != 0:
            return None
        if not (signer == key or _delegate_may(ver, signer, SCOPE_VOID, time)):
            return None
        return "void", signer, State(st.n + 1, 0, VOID, ZERO20, 0)

    if role == ORGANISER and body.kind == KIND_REISSUE:
        if not holder_fields_ok:
            return None
        if not (signer == key or (st.status in (VOID, RETURNED) and _delegate_may(ver, signer, SCOPE_REISSUE, time))):
            return None
        return "reissue", signer, State(st.n + 1, 0, OWNED, body.owner, body.flags)

    return None


def read(inp: dict) -> dict:
    ev = _Event(inp["event"])
    count = int(inp["count"])
    start = ev.versions[0].from_batch
    unsupported = [v.from_batch for v in ev.versions if v.schema != 1]
    event_unsupported_from = min(unsupported) if unsupported else None
    end = count if event_unsupported_from is None else min(count, event_unsupported_from)

    openings = sorted(inp["slots"], key=lambda o: int(o["index"]))
    groups, by_hash, group_of = [], {}, {}
    for o in openings:
        secret = _hex(o["secret"])
        h = slot_hash(secret)
        g = by_hash.get(h)
        if g is None:
            g = Group(int(o["index"]), secret, int.from_bytes(_hex(o["attrs"])[:4], "big"))
            paying = [v.from_batch for v in ev.versions
                      if v.terms is not None and g.class_id in v.classes and v.classes[g.class_id].pay_mode != 0]
            g.unsupported_from = min(paying) if paying else None
            by_hash[h] = g
            groups.append(g)
        group_of[int(o["index"])] = g

    awaited = {}
    for g in groups:
        g.tags = ev.awaited(g)
        for t, role in g.tags.items():
            awaited[t] = (g, role)

    batches = {int(b["index"]): b for b in inp["batches"]}
    applied = []
    missing_from = None
    for b in range(start, end):
        batch = batches.get(b)
        payload = _hex(batch["payload"]) if batch and batch.get("payload") is not None else None
        if payload is None or len(payload) != BATCH_SIZE or chunk_address(payload) != _hex(batch["root"]):
            missing_from = b
            break
        ver = ev.terms_at(b)
        key = ev.key_at(b)
        time = int(batch["time"])
        for off in range(BATCH_ENTRIES):
            entry = entry_at(payload, off)
            hit = awaited.get(entry[:32])
            if hit is None:
                continue
            g, role = hit
            g.last_touch = b
            if g.unsupported_from is not None and b >= g.unsupported_from:
                continue  # its tags stay awaited (they follow from the state), but no entry is applied
            result = _evaluate(ev, g, role, entry, ver, key, time)
            if result is None:
                continue
            rule, signer, state = result
            g.state = state
            for t in g.tags:
                del awaited[t]
            g.tags = ev.awaited(g)
            for t, r in g.tags.items():
                awaited[t] = (g, r)
            applied.append({"batch": b, "offset": off, "slot": g.index, "rule": rule,
                            "signer": "0x" + signer.hex(), "after": state.to_json()})

    slots_out = []
    for o in openings:
        g = group_of[int(o["index"])]
        if event_unsupported_from is not None:
            view = {"kind": "unsupported", "from": event_unsupported_from}
        elif g.unsupported_from is not None:
            view = {"kind": "unsupported", "from": g.unsupported_from}
        elif missing_from is not None:
            view = {"kind": "unverified", "from": missing_from}
        else:
            view = {"kind": "state", "state": g.state.to_json()}
        slots_out.append({"index": int(o["index"]), "group": g.index, "view": view, "lastTouch": g.last_touch})

    return {
        "start": start,
        "evaluatedTo": missing_from if missing_from is not None else end,
        "eventUnsupportedFrom": event_unsupported_from,
        "missingFrom": missing_from,
        "slots": slots_out,
        "applied": applied,
    }
