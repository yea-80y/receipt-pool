"""The ticket QR payload, its base45 text (RFC 9285) and batch records, from the format text (SPEC.md section 4), and
a signed Refuse as bytes (SPEC.md 7.7)."""

from .reader import H, addr_word, chunk_address, u256

B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"


def base45_encode(b: bytes) -> str:
    out = []
    for i in range(0, len(b) - 1, 2):
        n = b[i] * 256 + b[i + 1]
        out += [B45[n % 45], B45[n // 45 % 45], B45[n // 2025]]
    if len(b) % 2:
        out += [B45[b[-1] % 45], B45[b[-1] // 45]]
    return "".join(out)


def base45_decode(s: str):
    if len(s) % 3 == 1 or any(c not in B45 for c in s):
        return None
    v = [B45.index(c) for c in s]
    out = bytearray()
    for i in range(0, len(v), 3):
        if len(v) - i >= 3:
            n = v[i] + v[i + 1] * 45 + v[i + 2] * 2025
            if n > 0xFFFF:
                return None
            out += n.to_bytes(2, "big")
        else:
            n = v[i] + v[i + 1] * 45
            if n > 0xFF:
                return None
            out.append(n)
    return bytes(out)


def decode_qr(b: bytes):
    """Check (1) and the fields, or None."""
    if len(b) < 2 or b[0] != 1 or b[1] & ~0b11:
        return None
    promise, live = bool(b[1] & 1), bool(b[1] & 2)
    if len(b) != 94 + (108 if promise else 0) + (8 if live else 0):
        return None
    q = {
        "eventKeyPrefix": b[2:6],
        "slot": int.from_bytes(b[6:10], "big"),
        "owner": b[10:30],
        "sig": b[30:94],
        "promise": None,
        "liveAt": int.from_bytes(b[-8:], "big") if live else None,
    }
    if promise:
        q["promise"] = {
            "epoch": int.from_bytes(b[94:98], "big"),
            "ref": b[98:130],
            "expiresAt": int.from_bytes(b[130:138], "big"),
            "sig": b[138:202],
        }
    return q


# A signed Refuse as bytes (SPEC.md 7.7, PROVISIONAL): 0x52 || version 1 || eventKey (32) || slot (uint32) ||
# epoch (uint32) || the compact Refuse signature (64). 106 bytes; carried in a QR as base45 text, as a ticket is.
REFUSE_FORMAT = 0x52
REFUSE_VERSION = 1
REFUSE_SIZE = 106


def encode_signed_refuse(event_key: bytes, slot: int, epoch: int, sig: bytes) -> bytes:
    if len(event_key) != 32 or len(sig) != 64:
        raise ValueError("eventKey is 32 bytes and the signature 64")
    if not 0 <= slot < 2**32 or not 0 <= epoch < 2**32:
        raise ValueError("slot and epoch are uint32")
    return bytes([REFUSE_FORMAT, REFUSE_VERSION]) + event_key + slot.to_bytes(4, "big") + epoch.to_bytes(4, "big") + sig


def decode_signed_refuse(b: bytes):
    """Strict: exactly 106 bytes of format 0x52, version 1; None otherwise. The signature is not judged here."""
    if len(b) != REFUSE_SIZE or b[0] != REFUSE_FORMAT or b[1] != REFUSE_VERSION:
        return None
    return {
        "eventKey": b[2:34],
        "slot": int.from_bytes(b[34:38], "big"),
        "epoch": int.from_bytes(b[38:42], "big"),
        "sig": b[42:106],
    }


def encode_record(root: bytes, poster: bytes, time: int, block_number: int) -> bytes:
    return root + poster + time.to_bytes(6, "big") + block_number.to_bytes(6, "big")


def acc_next(acc: bytes, root: bytes, poster: bytes, time: int, block_number: int) -> bytes:
    return H(acc, root, addr_word(poster), u256(time), u256(block_number))


def record_page_address(page: bytes) -> bytes:
    if len(page) != 4096:
        raise ValueError("not a record page: exactly 64 records")
    return chunk_address(page)
