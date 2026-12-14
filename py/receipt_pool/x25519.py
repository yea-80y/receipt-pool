"""X25519 (RFC 7748 section 5): the Montgomery ladder over Curve25519, u-coordinates only.

Written from the RFC text with Python integers, so nothing here is shared with the TypeScript library's curve code.
"""

P = 2**255 - 19
A24 = 121665  # (486662 - 2) / 4, the ladder constant RFC 7748 gives for Curve25519
BASE_U = (9).to_bytes(32, "little")


def decode_scalar(k: bytes) -> int:
    """decodeScalar25519: clear the three low bits and bit 255, set bit 254."""
    if len(k) != 32:
        raise ValueError("an X25519 scalar is 32 bytes")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def decode_u(u: bytes) -> int:
    """decodeUCoordinate: little-endian with bit 255 ignored; values from p up are taken mod p, as the RFC allows."""
    if len(u) != 32:
        raise ValueError("an X25519 u-coordinate is 32 bytes")
    return (int.from_bytes(u, "little") & ((1 << 255) - 1)) % P


def x25519(k: bytes, u: bytes) -> bytes:
    scalar = decode_scalar(k)
    x1 = decode_u(u)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) * (da + cb) % P
        z3 = x1 * (da - cb) * (da - cb) % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public_key(k: bytes) -> bytes:
    return x25519(k, BASE_U)


def shared_secret(k: bytes, u: bytes):
    """X25519(k, u), or None when it is all zero: u is then a point of small order and agrees no secret."""
    s = x25519(k, u)
    return None if s == bytes(32) else s
