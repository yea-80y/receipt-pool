// The small-order rule for X25519 keys, proved three ways:
// 1. against @noble/curves: the function says "small order" exactly when the library refuses the key or gives an
//    all-zero secret, for every listed value and its other encodings and for hundreds of other keys;
// 2. against the RFC 7748 ladder written out here, because the library refuses these keys by its own copy of the
//    same list before running its ladder, which on its own would only show that two copies agree;
// 3. by counting: every u of small order is a root of a few small polynomials, and those have exactly five roots.

import { test } from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import { X25519_SMALL_ORDER_U, isSmallOrderX25519, keccakString, x25519U } from "../src/index.ts";

const P = (1n << 255n) - 19n;
const A = 486662n;
const BIT255 = 1n << 255n;

const mod = (x: bigint) => ((x % P) + P) % P;
function pow(b: bigint, e: bigint): bigint {
  let r = 1n;
  b = mod(b);
  for (; e > 0n; e >>= 1n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
  }
  return r;
}

/** 32 bytes, little-endian, as X25519 reads them. */
function le(u: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let k = 0; k < 32; k++) out[k] = Number((u >> BigInt(8 * k)) & 0xffn);
  return out;
}
const fromLe = (b: Uint8Array) => b.reduceRight((acc, x) => (acc << 8n) | BigInt(x), 0n);

/** RFC 7748 section 5: clamp k, decode u (bit 255 masked, mod p), run the Montgomery ladder, return x2 / z2. */
function ladder(k: Uint8Array, u: Uint8Array): bigint {
  const kc = k.slice();
  kc[0] = kc[0]! & 248;
  kc[31] = (kc[31]! & 127) | 64;
  const scalar = fromLe(kc);
  const x1 = mod(fromLe(u) & (BIT255 - 1n));
  let [x2, z2, x3, z3] = [1n, 0n, x1, 1n];
  let swap = 0n;
  for (let t = 254n; t >= 0n; t--) {
    const kt = (scalar >> t) & 1n;
    if (swap ^ kt) [x2, x3, z2, z3] = [x3, x2, z3, z2];
    swap = kt;
    const a = mod(x2 + z2);
    const aa = mod(a * a);
    const b = mod(x2 - z2);
    const bb = mod(b * b);
    const e = mod(aa - bb);
    const c = mod(x3 + z3);
    const d = mod(x3 - z3);
    const da = mod(d * a);
    const cb = mod(c * b);
    x3 = mod((da + cb) ** 2n);
    z3 = mod(x1 * mod((da - cb) ** 2n));
    x2 = mod(aa * bb);
    z2 = mod(e * (aa + 121665n * e));
  }
  if (swap) [x2, z2] = [x3, z3];
  return mod(x2 * pow(z2, P - 2n));
}

/** "The shared secret is all zero or the library refuses it." */
function libraryRefuses(k: Uint8Array, u: Uint8Array): boolean {
  try {
    return x25519.getSharedSecret(k, u).every((x) => x === 0);
  } catch {
    return true;
  }
}

const SCALARS = [0, 1, 2].map((k) => keccakString(`receipt-pool/test-x25519/scalar/${k}`));

/** A listed u, u + p while that still fits in 255 bits, and each of those with bit 255 set. */
function encodings(u: bigint): bigint[] {
  const out = [u];
  if (u + P < BIT255) out.push(u + P);
  return [...out, ...out.map((x) => x | BIT255)];
}

test("x25519: the five listed values in every encoding are of small order, by the function, the library and the ladder", () => {
  let n = 0;
  for (const u of X25519_SMALL_ORDER_U) {
    for (const e of encodings(u)) {
      const key = le(e);
      assert.equal(isSmallOrderX25519(key), true, `u = ${e}`);
      for (const k of SCALARS) {
        assert.equal(libraryRefuses(k, key), true, `library, u = ${e}`);
        assert.equal(ladder(k, key), 0n, `ladder, u = ${e}`);
      }
      n++;
    }
  }
  // 0 and 1 have u + p below 2^255; p - 1 and the order-8 values do not: 4 + 4 + 2 + 2 + 2 encodings.
  assert.equal(n, 14);
});

test("x25519: on 256 random keys and every u near the edges, the function agrees with the library", () => {
  const keys: Uint8Array[] = [];
  for (let k = 0; k < 256; k++) keys.push(keccakString(`receipt-pool/test-x25519/key/${k}`));
  const near: bigint[] = [];
  for (let d = 0n; d < 40n; d++) near.push(d, P - 1n - d, P + d < BIT255 ? P + d : d, BIT255 - 1n - d);
  for (const u of X25519_SMALL_ORDER_U) near.push(mod(u + 1n), mod(u - 1n), mod(u + 2n));
  for (const u of [...near]) near.push(u | BIT255);
  for (const u of near) keys.push(le(u));
  let small = 0;
  keys.forEach((key, i) => {
    const k = SCALARS[0]!;
    const refused = libraryRefuses(k, key);
    assert.equal(isSmallOrderX25519(key), refused, `key ${Buffer.from(key).toString("hex")}`);
    if (refused) small++;
    // The ladder above computes what the library computes (checked on a sample: it is slow), so its zeros in the
    // first test are the arithmetic's own, not a list's.
    else if (i < 64) assert.equal(ladder(k, key), fromLe(x25519.getSharedSecret(k, key)));
  });
  assert.ok(small > 0 && small < keys.length - 200, `${small} small-order keys`);
});

// Polynomials over F_p, lowest degree first.
type Poly = bigint[];
const trim = (a: Poly) => {
  const x = a.slice();
  while (x.length > 0 && x[x.length - 1] === 0n) x.pop();
  return x;
};
function polyMod(a: Poly, f: Poly): Poly {
  let r = trim(a.map(mod));
  const lead = pow(f[f.length - 1]!, P - 2n);
  while (r.length >= f.length) {
    const c = mod(r[r.length - 1]! * lead);
    const shift = r.length - f.length;
    for (let k = 0; k < f.length; k++) r[shift + k] = mod(r[shift + k]! - c * f[k]!);
    r = trim(r);
  }
  return r;
}
function polyMulMod(a: Poly, b: Poly, f: Poly): Poly {
  const out: Poly = new Array(Math.max(a.length + b.length - 1, 0)).fill(0n);
  a.forEach((x, i) => b.forEach((y, j) => (out[i + j] = mod(out[i + j]! + x * y))));
  return polyMod(out, f);
}
function polyGcd(a: Poly, b: Poly): Poly {
  let [x, y] = [trim(a), trim(b)];
  while (y.length > 0) [x, y] = [y, polyMod(x, y)];
  return x;
}
/** The number of distinct roots of f in F_p: the degree of gcd(f, x^p - x). */
function rootsInFp(f: Poly): number {
  let r: Poly = [1n];
  let base: Poly = [0n, 1n];
  for (let e = P; e > 0n; e >>= 1n) {
    if (e & 1n) r = polyMulMod(r, base, f);
    base = polyMulMod(base, base, f);
  }
  const xpMinusX = trim([...r, 0n, 0n].map((c, k) => (k === 1 ? mod(c - 1n) : c)));
  return polyGcd(f, xpMinusX).length - 1;
}
const evalAt = (f: Poly, x: bigint) => f.reduceRight((acc, c) => mod(acc * x + c), 0n);

test("x25519: the list is complete, by counting roots", () => {
  // X25519 clamps k to a multiple of 8 below both prime-order subgroups (of the curve and of its twist), so its
  // output is zero exactly when 8Q is the identity. In u alone, doubling maps u to (u^2 - 1)^2 / 4u(u^2 + Au + 1):
  // 2Q is the identity only for u = 0 (u^2 + Au + 1 has no root in F_p), 2Q has u = 0 only for u = +-1, and
  // 4Q has u = 0 exactly when 2Q has u = +-1, i.e. when (u^2 - 1)^2 -+ 4u(u^2 + Au + 1) = 0.
  assert.equal(pow(A * A - 4n, (P - 1n) / 2n), P - 1n, "A^2 - 4 is not a square: no order-2 point but u = 0");
  const fPlus: Poly = [1n, -4n, -2n - 4n * A, -4n, 1n].map(mod); // 2Q has u = 1 (on the curve)
  const fMinus: Poly = [1n, 4n, -2n + 4n * A, 4n, 1n].map(mod); // 2Q has u = -1 (on the twist)
  assert.equal(rootsInFp(fPlus), 2);
  assert.equal(rootsInFp(fMinus), 0);
  const [, , , o8a, o8b] = X25519_SMALL_ORDER_U;
  assert.equal(evalAt(fPlus, o8a!), 0n);
  assert.equal(evalAt(fPlus, o8b!), 0n);
  // So the values are 0, 1, p - 1 and the two roots of fPlus: five, all distinct, all listed.
  assert.equal(new Set(X25519_SMALL_ORDER_U).size, 5);
  assert.deepEqual([...X25519_SMALL_ORDER_U].slice(0, 3), [0n, 1n, P - 1n]);
});

test("x25519: u is read as X25519 reads it; a key is exactly 32 bytes", () => {
  assert.equal(x25519U(le(P)), 0n);
  assert.equal(x25519U(le(P + 18n)), 18n);
  assert.equal(x25519U(le(BIT255 | 5n)), 5n);
  assert.equal(x25519U(le(BIT255 - 1n)), 18n);
  assert.throws(() => isSmallOrderX25519(new Uint8Array(31)));
  assert.throws(() => isSmallOrderX25519(new Uint8Array(33)));
});
