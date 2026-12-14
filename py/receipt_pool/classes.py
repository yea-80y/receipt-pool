"""The class table and its root, from the format text.

A class is (id, firstSlot, slotCount), each a uint32 written as one 32-byte word; the table is the classes in the
order given. The registry holds R_E = H(DOM_class-root, eventKey, N, seatBook, table words). A slot's class is the class
whose range holds it.
"""

from .reader import H, addr_word, dom, u256

DOM_CLASS_ROOT = dom("class-root")
U32 = 1 << 32


def _check_n(n: int):
    if not isinstance(n, int) or not 1 <= n < U32:
        raise ValueError(f"N out of range: {n}")


def encode_class_table(classes) -> bytes:
    """classes: (id, first_slot, slot_count) triples."""
    return b"".join(u256(x) for c in classes for x in c)


def decode_class_table(raw: bytes):
    """The triples, or None unless the length is a multiple of 96 and every word is below 2^32."""
    if len(raw) % 96:
        return None
    words = [int.from_bytes(raw[k:k + 32], "big") for k in range(0, len(raw), 32)]
    if any(w >= U32 for w in words):
        return None
    return [tuple(words[k:k + 3]) for k in range(0, len(words), 3)]


def check_class_table(classes, n: int):
    """None when valid, else the reason of the first rule that fails anywhere in the table."""
    _check_n(n)
    ids = [c[0] for c in classes]
    if any(a >= b for a, b in zip(ids, ids[1:])):
        return "class ids not ascending"
    if any(count == 0 for _, _, count in classes):
        return "class slotCount is 0"
    if any(first + count > n for _, first, count in classes):
        return "class range past N"
    # Two half-open ranges share a slot exactly when the later start is before the earlier end.
    for a in range(len(classes)):
        for b in range(a):
            (_, fa, ca), (_, fb, cb) = classes[a], classes[b]
            if max(fa, fb) < min(fa + ca, fb + cb):
                return "class ranges overlap"
    return None


def class_root(event_key: bytes, n: int, seat_book: bytes, classes) -> bytes:
    _check_n(n)
    return H(DOM_CLASS_ROOT, event_key, u256(n), addr_word(seat_book), *(u256(x) for c in classes for x in c))


def class_of_slot(classes, slot: int):
    for c in classes:
        if c[1] <= slot < c[1] + c[2]:
            return c
    return None
