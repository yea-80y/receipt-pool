"""TermsV2 (schema 2): its canonical ABI encoding and the verdict on one version, from the format text.

A version is canonical when it decodes and the encoder gives back exactly its bytes. The checks run in the order
the format fixes; each rule looks at its whole list before the next rule starts.
"""

from dataclasses import dataclass

from .classes import check_class_table, class_root
from .reader import _Decoder, _Malformed, addr_word, raw_schema, u256

P = 2**255 - 19
# u-coordinates that X25519 sends to zero (RFC 7748 section 6.1), as integers mod p.
SMALL_ORDER_U = {
    0,
    1,
    P - 1,
    325606250916557431795983626356110631294008115727848805560023387167927233504,
    39382357235489614581723060781553021112529911719440698176882885853963445705823,
}


def is_small_order_x25519(key: bytes) -> bool:
    if len(key) != 32:
        raise ValueError("an X25519 key is 32 bytes")
    u = int.from_bytes(key, "little") & ((1 << 255) - 1)  # bit 255 is ignored, as X25519 ignores it
    return u % P in SMALL_ORDER_U


@dataclass
class TermsV2:
    schema: int
    classes: list  # (id, move_mode, max_moves, pay_mode, first_slot, slot_count)
    transfer_cutoff: int
    witnesses: list  # (key, not_after, first_slot, slot_count)
    delegates: list  # (key, scopes, not_after)
    posters: list  # (kind, key)
    claim_key: bytes
    seat_book: bytes
    modules: list
    order_key: bytes
    meta_ref: bytes


def _bytes_tail(b: bytes) -> bytes:
    return u256(len(b)) + b + bytes((-len(b)) % 32)


def encode_terms_v2(t: TermsV2) -> bytes:
    tails = [
        u256(len(t.classes)) + b"".join(b"".join(u256(x) for x in c) for c in t.classes),
        u256(len(t.witnesses)) + b"".join(addr_word(k) + u256(na) + u256(f) + u256(n) for k, na, f, n in t.witnesses),
        u256(len(t.delegates)) + b"".join(addr_word(k) + u256(s) + u256(na) for k, s, na in t.delegates),
        u256(len(t.posters)) + b"".join(u256(kind) + addr_word(k) for kind, k in t.posters),
        _bytes_tail(t.claim_key),
        u256(len(t.modules)) + b"".join(addr_word(m) for m in t.modules),
        _bytes_tail(t.order_key),
    ]
    at, offsets = 11 * 32, []
    for tail in tails:
        offsets.append(at)
        at += len(tail)
    head = [u256(t.schema), u256(offsets[0]), u256(t.transfer_cutoff), u256(offsets[1]), u256(offsets[2]),
            u256(offsets[3]), u256(offsets[4]), addr_word(t.seat_book), u256(offsets[5]), u256(offsets[6]),
            t.meta_ref]
    return u256(0x20) + b"".join(head) + b"".join(tails)


def _decode(raw: bytes) -> TermsV2:
    """Reads the fields wherever the offsets point; canonical form is judged afterwards, by re-encoding."""
    d = _Decoder(raw)
    base = d.word(0)
    head = [base + 32 * k for k in range(11)]

    def array(word, widths):
        n, p = d.array(base + d.word(head[word]), len(widths))
        out = []
        for k in range(n):
            row = p + 32 * len(widths) * k
            out.append(tuple(d.address(row + 32 * j) if w == "a" else d.uint(row + 32 * j, w)
                             for j, w in enumerate(widths)))
        return out

    def dynamic_bytes(word):
        p = base + d.word(head[word])
        n = d.word(p)
        if p + 32 + n > len(raw):
            raise _Malformed()
        return raw[p + 32:p + 32 + n]

    d.word(head[10])
    return TermsV2(
        schema=d.uint(head[0], 16),
        classes=array(1, (32, 8, 16, 8, 32, 32)),
        transfer_cutoff=d.uint(head[2], 64),
        witnesses=array(3, ("a", 64, 32, 32)),
        delegates=array(4, ("a", 8, 64)),
        posters=array(5, (8, "a")),
        claim_key=dynamic_bytes(6),
        seat_book=d.address(head[7]),
        modules=[m for (m,) in array(8, ("a",))],
        order_key=dynamic_bytes(9),
        meta_ref=raw[head[10]:head[10] + 32],
    )


def decode_terms_v2_canonical(raw: bytes):
    try:
        t = _decode(raw)
    except _Malformed:
        return None
    return t if encode_terms_v2(t) == raw else None


def check_terms_v2(raw: bytes, n: int, event_key: bytes, root: bytes) -> dict:
    """{"schema", "verdict", and "reason" or "unsupportedClasses"} as the vectors write it."""
    schema = raw_schema(raw)

    def out(verdict, reason):
        return {"schema": str(schema), "verdict": verdict, "reason": reason}

    if schema != 2:
        return out("unsupported", "schema is not 2")
    t = decode_terms_v2_canonical(raw)
    if t is None:
        return out("invalid", "not the canonical TermsV2 encoding")
    if t.claim_key and t.claim_key[0] != 0x01:
        return out("unsupported", "claim key type")
    if any(kind != 0 for kind, _ in t.posters):
        return out("unsupported", "poster kind")

    ids = [c[0] for c in t.classes]
    if sorted(set(ids)) != ids:
        return out("invalid", "class ids not ascending")
    if any(c[1] > 2 for c in t.classes):
        return out("invalid", "moveMode above 2")
    table = [(c[0], c[4], c[5]) for c in t.classes]
    reason = check_class_table(table, n)
    if reason is not None:
        return out("invalid", reason)
    if class_root(event_key, n, t.seat_book, table) != root:
        return out("invalid", "class root")
    if any(count == 0 for _, _, _, count in t.witnesses):
        return out("invalid", "witness slotCount is 0")
    if any(first + count > n for _, _, first, count in t.witnesses):
        return out("invalid", "witness range past N")
    if any(scopes & 0xFC for _, scopes, _ in t.delegates):
        return out("invalid", "delegate scopes reserved bits")
    keys = [k for _, k in t.posters]
    if len(set(keys)) != len(keys):
        return out("invalid", "poster key repeated")
    if t.claim_key and len(t.claim_key) != 33:
        return out("invalid", "claim key length")
    if t.claim_key and is_small_order_x25519(t.claim_key[1:]):
        return out("invalid", "claim key of small order")
    pay_modes = {c[3] for c in t.classes}
    if not t.claim_key and pay_modes & {1, 2}:
        return out("invalid", "no claim key")
    if t.seat_book == bytes(20) and 2 in pay_modes:
        return out("invalid", "no seat book")
    return {"schema": str(schema), "verdict": "valid",
            "unsupportedClasses": [c[0] for c in t.classes if c[3] not in (1, 2)]}
