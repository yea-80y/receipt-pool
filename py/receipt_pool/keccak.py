"""Keccak-256 with the original Keccak padding (0x01), as EIP-712 uses it; not SHA3-256's (0x06)."""

import struct

_MASK = (1 << 64) - 1
_RATE = 136  # bytes: 1600 - 2 * 256 bits


def _round_constants():
    # The LFSR x^8 + x^6 + x^5 + x^4 + 1 of the Keccak reference, so no constant is typed by hand.
    out, reg = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if reg & 1:
                rc |= 1 << ((1 << j) - 1)
            reg = ((reg << 1) ^ (0x71 if reg & 0x80 else 0)) & 0xFF
        out.append(rc)
    return out


def _rho_pi():
    # (source lane, destination lane, rotation); lane (x, y) lives at index x + 5y.
    rot = {(0, 0): 0}
    x, y = 1, 0
    for t in range(24):
        rot[(x, y)] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return [(x + 5 * y, y + 5 * ((2 * x + 3 * y) % 5), rot[(x, y)]) for x in range(5) for y in range(5)]


_RC = _round_constants()
_RHO_PI = _rho_pi()
_CHI = [(i, (i % 5 + 1) % 5 + 5 * (i // 5), (i % 5 + 2) % 5 + 5 * (i // 5)) for i in range(25)]


def _permute(a):
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ (((c[(x + 1) % 5] << 1) | (c[(x + 1) % 5] >> 63)) & _MASK) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for src, dst, r in _RHO_PI:
            v = a[src]
            b[dst] = (((v << r) | (v >> (64 - r))) & _MASK) if r else v
        a = [b[i] ^ (~b[j] & b[k]) for i, j, k in _CHI]
        a[0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    buf = bytearray(data)
    buf.append(0x01)
    buf += bytes((-len(buf)) % _RATE)
    buf[-1] |= 0x80
    state = [0] * 25
    for off in range(0, len(buf), _RATE):
        lanes = struct.unpack_from("<17Q", buf, off)
        for i in range(17):
            state[i] ^= lanes[i]
        state = _permute(state)
    return struct.pack("<4Q", *state[:4])


assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
