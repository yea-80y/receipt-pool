"""secp256k1 public-key recovery, with the strict signature rule of the spec (EIP-2098 compact form)."""

from .keccak import keccak256

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HALF_N = N // 2  # n is odd, so "s <= n/2" is "s <= floor(n/2)"
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

# Points in Jacobian coordinates (X, Y, Z); None is the point at infinity.


def _to_jac(p):
    return (p[0], p[1], 1)


def _double(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    yy = y * y % P
    s = 4 * x * yy % P
    m = 3 * x * x % P  # curve a = 0
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * yy * yy) % P
    z3 = 2 * y * z % P
    return (x3, y3, z3)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1 = z1 * z1 % P
    z2z2 = z2 * z2 % P
    u1 = x1 * z2z2 % P
    u2 = x2 * z1z1 % P
    s1 = y1 * z2 * z2z2 % P
    s2 = y2 * z1 * z1z1 % P
    if u1 == u2:
        return _double(p) if s1 == s2 else None
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    z3 = h * z1 * z2 % P
    return (x3, y3, z3)


def _affine(p):
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _mul2(a, p, b, q):
    """a*p + b*q (Shamir's trick)."""
    pq = _add(p, q)
    acc = None
    for i in range(max(a.bit_length(), b.bit_length()) - 1, -1, -1):
        acc = _double(acc)
        bits = ((a >> i) & 1, (b >> i) & 1)
        if bits == (1, 1):
            acc = _add(acc, pq)
        elif bits == (1, 0):
            acc = _add(acc, p)
        elif bits == (0, 1):
            acc = _add(acc, q)
    return acc


def recover(digest: bytes, r: int, s: int, y_parity: int):
    """20-byte address that signed `digest`, or None when the signature is refused."""
    if not (1 <= r <= N - 1 and 1 <= s <= HALF_N and y_parity in (0, 1)):
        return None
    alpha = (pow(r, 3, P) + 7) % P
    beta = pow(alpha, (P + 1) // 4, P)  # p = 3 mod 4
    if beta * beta % P != alpha:
        return None  # r is not the x of a curve point
    y = beta if (beta & 1) == y_parity else P - beta
    e = int.from_bytes(digest, "big") % N
    r_inv = pow(r, -1, N)
    u1 = (-e * r_inv) % N
    u2 = (s * r_inv) % N
    q = _affine(_mul2(u1, _to_jac(G), u2, (r, y, 1)))
    if q is None:
        return None
    addr = keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[12:]
    if addr == bytes(20):
        return None
    return addr


def address_of(private_key: bytes) -> bytes:
    """The address of a private key: the vectors name each test key's address, and this checks it."""
    k = int.from_bytes(private_key, "big")
    if not 1 <= k < N:
        raise ValueError("not a secp256k1 private key")
    q = _affine(_mul2(k, _to_jac(G), 0, None))
    return keccak256(q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big"))[12:]


def recover_compact(digest: bytes, sig: bytes):
    """EIP-2098: r (32) || yParity in the top bit of byte 32, s in the remaining 255 bits."""
    if len(sig) != 64:
        return None
    r = int.from_bytes(sig[:32], "big")
    vs = int.from_bytes(sig[32:], "big")
    return recover(digest, r, vs & ((1 << 255) - 1), vs >> 255)
