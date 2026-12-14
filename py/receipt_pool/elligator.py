"""Elligator 2 for Curve25519: the hidden form of an X25519 public key that a first claim's tag carries.

The reader needs one direction only: reveal_public, RFC 9380 map_to_curve_elligator2_curve25519 (J = 486662, K = 1,
Z = 2), u-coordinate only, applied to the tag's low 254 bits. Every 32 bytes decode to some point.

The buyer's direction (hidden_key_pair and its parts) is here so the vectors' hidden keys can be rebuilt from their
random draws: an X25519 key whose point is clamp(x)*G plus a small-order point, written as its representative.
"""

from .x25519 import P

A = 486662
HALF = (P - 1) // 2
SQRT_M1 = pow(2, (P - 1) // 4, P)


def is_square(a: int) -> bool:
    """Euler's criterion; 0 counts as a square, as RFC 9380's is_square does."""
    a %= P
    return a == 0 or pow(a, HALF, P) == 1


def sqrt(a: int):
    """A square root mod p (p = 5 mod 8), or None."""
    a %= P
    r = pow(a, (P + 3) // 8, P)
    if r * r % P == a:
        return r
    r = r * SQRT_M1 % P
    return r if r * r % P == a else None


def map_to_u(r: int) -> int:
    """RFC 9380 section 6.7.1 with Z = 2: x1 = -A / (1 + 2 r^2); x1 if g(x1) is a square, else -x1 - A."""
    r %= P
    # 1 + 2 r^2 is never 0: that would make -1/2 a square mod p, and it is not.
    x1 = -A * pow(1 + 2 * r * r, P - 2, P) % P
    gx1 = (x1 * x1 * x1 + A * x1 * x1 + x1) % P
    return x1 if is_square(gx1) else (-x1 - A) % P


def reveal_public(hidden: bytes) -> bytes:
    """Hidden form -> X25519 public key bytes. The top two bits are random padding and are dropped."""
    if len(hidden) != 32:
        raise ValueError("a hidden key is 32 bytes")
    r = int.from_bytes(hidden, "little") & ((1 << 254) - 1)
    return map_to_u(r).to_bytes(32, "little")


# ---------------------------------------------------------------- the buyer's direction (vector checks only)


def u_to_representative(u: int, high: bool):
    """The root in [0, (p-1)/2] of r^2 = -(u+A)/(2u) (high) or -u/(2(u+A)), or None when u has no representative."""
    u %= P
    if u == 0 or u == (-A) % P:
        return None
    if not is_square(-2 * u * (u + A)):
        return None
    q = -(u + A) * pow(2 * u, P - 2, P) if high else -u * pow(2 * (u + A), P - 2, P)
    r = sqrt(q)
    if r is None:
        return None
    return P - r if r > HALF else r


# Edwards25519, -x^2 + y^2 = 1 + d x^2 y^2, in extended coordinates (X, Y, Z, T) with x = X/Z, y = Y/Z, xy = T/Z.
D = -121665 * pow(121666, P - 2, P) % P
L = 2**252 + 27742317777372353535851937790883648493


def _ed_add(p, q):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % P
    b = (y1 + x1) * (y2 + x2) % P
    c = 2 * D * t1 * t2 % P
    d = 2 * z1 * z2 % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _ed_mul(k: int, p):
    acc = (0, 1, 1, 0)
    while k:
        if k & 1:
            acc = _ed_add(acc, p)
        p = _ed_add(p, p)
        k >>= 1
    return acc


def _ed_affine(p):
    x, y, z, _ = p
    zi = pow(z, P - 2, P)
    return x * zi % P, y * zi % P


def ed_decode(enc: bytes):
    """An ed25519 point encoding (RFC 8032 section 5.1.3) as extended coordinates, or None."""
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    sign = enc[31] >> 7
    if y >= P:
        return None
    x = sqrt((y * y - 1) * pow(D * y * y + 1, P - 2, P))
    if x is None or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


def ed_encode(p) -> bytes:
    x, y = _ed_affine(p)
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed_equal(p, q) -> bool:
    return _ed_affine(p) == _ed_affine(q)


def ed_order_dividing_8(p) -> int:
    """The order of a point of the small subgroup (1, 2, 4 or 8), or 0 when 8P is not the identity."""
    ident = (0, 1, 1, 0)
    for order in (1, 2, 4, 8):
        if ed_equal(_ed_mul(order, p), ident):
            return order
    return 0


_BY = 4 * pow(5, P - 2, P) % P
BASE = ed_decode(_BY.to_bytes(32, "little"))  # y = 4/5, x even

# The small-order point the vectors' generator numbers 1; point k is k times it. Its ed25519 encoding is the
# generator's convention (it is the order-8 point the vectors' smallOrderPoint shows for a tweak with bits 0-2 = 1).
TORSION_1 = ed_decode(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))


def torsion(k: int):
    return _ed_mul(k & 7, TORSION_1)


def clamped_scalar(secret: bytes) -> int:
    b = bytearray(secret)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def dirty_public_u(secret: bytes, small_point) -> int:
    """u of clamp(x)*G + T. Clamped scalars are multiples of 8, so X25519 with it gives the same secrets as clamp(x)*G."""
    pt = _ed_add(_ed_mul(clamped_scalar(secret) % L, BASE), small_point)
    _, y = _ed_affine(pt)
    return (1 + y) * pow(1 - y, P - 2, P) % P


def hidden_from(secret: bytes, tweak: int):
    """The hidden form for one secret and tweak, or None when that point has no representative."""
    r = u_to_representative(dirty_public_u(secret, torsion(tweak & 7)), bool(tweak & 8))
    if r is None:
        return None
    out = bytearray(r.to_bytes(32, "little"))
    out[31] |= tweak & 0xC0  # r < 2^254, so the top two bits are free
    return bytes(out)


def hidden_key_pair(random):
    """(secret, hidden, tweak, tries): draw 32 bytes then 1 byte, again until the point has a representative."""
    tries = 0
    while True:
        secret = random(32)
        tweak = random(1)[0]
        tries += 1
        hidden = hidden_from(secret, tweak)
        if hidden is not None:
            return secret, hidden, tweak, tries
