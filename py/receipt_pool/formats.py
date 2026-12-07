"""The ticket QR payload, its base45 text (RFC 9285) and batch records, from the format text (SPEC.md section 4)."""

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


def encode_record(root: bytes, poster: bytes, time: int, block_number: int) -> bytes:
    return root + poster + time.to_bytes(6, "big") + block_number.to_bytes(6, "big")


def acc_next(acc: bytes, root: bytes, poster: bytes, time: int, block_number: int) -> bytes:
    return H(acc, root, addr_word(poster), u256(time), u256(block_number))


def record_page_address(page: bytes) -> bytes:
    if not page or len(page) % 64 or len(page) > 4096:
        raise ValueError("not a record page")
    return chunk_address(page)
