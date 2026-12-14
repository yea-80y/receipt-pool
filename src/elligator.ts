// Elligator 2 for Curve25519: an X25519 public key written as 32 bytes that look uniformly random, so a
// first claim's tag cannot be told apart from filler or from a hash tag.
// The map is RFC 9380 map_to_curve_elligator2_curve25519 (Z = 2), u-coordinate only: any 32 bytes decode to a point.
// A hidden key is the point clamp(x)*G plus a uniformly chosen point of order 1, 2, 4 or 8, written as its
// representative in [0, (p-1)/2] for a random choice of the point's sign, with the two top bits random. Each of these
// matters: a key that is always of prime order, or a representative with a fixed sign or fixed top bits, leaves a
// pattern that a reader of many tags can test for.

import { ED25519_TORSION_SUBGROUP, ed25519, x25519 } from "@noble/curves/ed25519.js";

export const P = 2n ** 255n - 19n;
const A = 486662n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const HALF = (P - 1n) / 2n;
const SQRT_M1 = modPow(2n, (P - 1n) / 4n);

export function mod(a: bigint): bigint {
  const r = a % P;
  return r >= 0n ? r : r + P;
}

function modPow(base: bigint, e: bigint): bigint {
  let r = 1n;
  let b = ((base % P) + P) % P;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return r;
}

const inv = (a: bigint) => modPow(a, P - 2n);

export function isSquare(a: bigint): boolean {
  const x = mod(a);
  return x === 0n || modPow(x, HALF) === 1n;
}

/** A square root mod p (p = 5 mod 8), or null. */
export function sqrt(a: bigint): bigint | null {
  const x = mod(a);
  let r = modPow(x, (P + 3n) / 8n);
  if (mod(r * r) === x) return r;
  r = mod(r * SQRT_M1);
  return mod(r * r) === x ? r : null;
}

export function leToBig(b: Uint8Array): bigint {
  let x = 0n;
  for (let i = b.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(b[i]!);
  return x;
}

export function bigToLe(x: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** Representative r -> the u-coordinate of a curve point. Every r gives a point. */
export function mapToU(r: bigint): bigint {
  const rr = mod(r);
  const t = mod(1n + 2n * rr * rr); // never 0: -1/2 is not a square
  const x1 = mod(-A * inv(t));
  const gx1 = mod(x1 * x1 * x1 + A * x1 * x1 + x1);
  return isSquare(gx1) ? x1 : mod(-x1 - A);
}

/**
 * u -> its representative in [0, (p-1)/2], or null when u has none (about half of all points).
 * `high` picks which of the point's two y-signs is meant: the caller passes a random bit.
 */
export function uToRepresentative(u: bigint, high: boolean): bigint | null {
  const uu = mod(u);
  if (uu === 0n || uu === mod(-A)) return null;
  if (!isSquare(mod(-2n * uu * (uu + A)))) return null;
  const q = high ? mod(-(uu + A) * inv(2n * uu)) : mod(-uu * inv(2n * (uu + A)));
  const r = sqrt(q);
  if (r === null) return null;
  return r > HALF ? P - r : r;
}

function clampedScalar(sk: Uint8Array): bigint {
  const k = sk.slice();
  k[0]! &= 248;
  k[31]! &= 127;
  k[31]! |= 64;
  return leToBig(k);
}

const TORSION = ED25519_TORSION_SUBGROUP.map((h) => ed25519.Point.fromHex(h, true));

/** u of (clamp(sk) * G + T_k): the same shared secret as the plain X25519 key, since clamped scalars are multiples of 8. */
export function dirtyPublicU(sk: Uint8Array, k: number): bigint {
  const pt = ed25519.Point.BASE.multiply(clampedScalar(sk) % L).add(TORSION[k & 7]!);
  const { y } = pt.toAffine();
  return mod((1n + y) * inv(1n - y));
}

export interface HiddenKey {
  /** X25519 secret key (32 bytes). */
  secret: Uint8Array;
  /** 32 bytes that look random and decode to the public key. */
  hidden: Uint8Array;
}

/** A fresh X25519 key whose public half has a hidden form. About two tries on average. */
export function hiddenKeyPair(random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n))): HiddenKey {
  for (;;) {
    const secret = random(32);
    const tweak = random(1)[0]!;
    const r = uToRepresentative(dirtyPublicU(secret, tweak & 7), (tweak & 8) !== 0);
    if (r === null) continue;
    const hidden = bigToLe(r);
    hidden[31]! |= tweak & 0xc0; // r < 2^254: the two top bits are free and must be random
    return { secret, hidden };
  }
}

/** Hidden form -> X25519 public key bytes. Never fails: any 32 bytes decode to some point. */
export function revealPublic(hidden: Uint8Array): Uint8Array {
  if (hidden.length !== 32) throw new Error("hidden key is 32 bytes");
  const r = leToBig(hidden) & ((1n << 254n) - 1n);
  return bigToLe(mapToU(r));
}

/** X25519, or null for a point of small order (noble refuses the all-zero secret). */
export function sharedSecret(secret: Uint8Array, publicKey: Uint8Array): Uint8Array | null {
  try {
    return x25519.getSharedSecret(secret, publicKey);
  } catch {
    return null;
  }
}

// ---- Reader fast path. The inputs here are public (a tag off the chain), so variable time is fine. ----

/** Inverse mod p by the extended Euclid algorithm (several times faster than a power in BigInt). */
export function invFast(a: bigint): bigint {
  let r0 = P, r1 = mod(a), s0 = 0n, s1 = 1n;
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0);
}

/** Is a a square mod p, by the Jacobi symbol (0 counts as a square, as in isSquare). */
export function isSquareFast(a: bigint): boolean {
  let x = mod(a), n = P, t = 1;
  while (x !== 0n) {
    while ((x & 1n) === 0n) {
      x >>= 1n;
      const r = n & 7n;
      if (r === 3n || r === 5n) t = -t;
    }
    [x, n] = [n, x];
    if ((x & 3n) === 3n && (n & 3n) === 3n) t = -t;
    x %= n;
  }
  return t === 1;
}

/** mapToU with the fast inverse and square test: the same answer for every input. */
export function mapToUFast(r: bigint): bigint {
  const rr = mod(r);
  const x1 = mod(-A * invFast(1n + 2n * rr * rr));
  const gx1 = mod(x1 * x1 * x1 + A * x1 * x1 + x1);
  return isSquareFast(gx1) ? x1 : mod(-x1 - A);
}

export function revealPublicFast(hidden: Uint8Array): Uint8Array {
  if (hidden.length !== 32) throw new Error("hidden key is 32 bytes");
  return bigToLe(mapToUFast(leToBig(hidden) & ((1n << 254n) - 1n)));
}
