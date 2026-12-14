import { test } from "node:test";
import assert from "node:assert/strict";
import { ED25519_TORSION_SUBGROUP, _map_to_curve_elligator2_curve25519, ed25519, x25519 } from "@noble/curves/ed25519.js";
import {
  P,
  bigToLe,
  dirtyPublicU,
  hiddenKeyPair,
  invFast,
  isSquare,
  isSquareFast,
  leToBig,
  mapToU,
  mapToUFast,
  mod,
  revealPublic,
  sharedSecret,
  uToRepresentative,
} from "../src/elligator.ts";

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const inv = (a: bigint) => {
  let r = 1n, b = mod(a), e = P - 2n;
  while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; }
  return r;
};

test("forward map agrees with noble's RFC 9380 map on random inputs", () => {
  for (let i = 0; i < 200; i++) {
    const r = leToBig(rand(32)) % P;
    const m = _map_to_curve_elligator2_curve25519(r);
    assert.equal(mapToU(r), mod(m.xMn * inv(m.xMd)));
  }
});

test("a representative maps back to its point, for both y-signs", () => {
  let found = 0;
  for (let i = 0; i < 200; i++) {
    const u = dirtyPublicU(rand(32), i);
    for (const high of [false, true]) {
      const r = uToRepresentative(u, high);
      if (r === null) continue;
      found++;
      assert.ok(r <= (P - 1n) / 2n);
      assert.equal(mapToU(r), u);
    }
  }
  assert.ok(found > 120 && found < 280, `about half of points have a hidden form, got ${found}/400`);
});

test("the hidden key gives the same shared secret as plain X25519", () => {
  for (let i = 0; i < 100; i++) {
    const other = x25519.keygen();
    const k = hiddenKeyPair();
    const viaHidden = sharedSecret(other.secretKey, revealPublic(k.hidden));
    assert.deepEqual(viaHidden, x25519.getSharedSecret(k.secret, other.publicKey));
  }
});

test("the two top bits are ignored on decode", () => {
  const k = hiddenKeyPair();
  for (const bits of [0x00, 0x40, 0x80, 0xc0]) {
    const h = k.hidden.slice();
    h[31] = (h[31]! & 0x3f) | bits;
    assert.deepEqual(revealPublic(h), revealPublic(k.hidden));
  }
});

// The tells that have exposed other uses of this method: a key that is always of prime order, and bits that are
// not balanced (a fixed sign or fixed top bits).
function torsionFree(hidden: Uint8Array): boolean {
  const u = leToBig(revealPublic(hidden));
  const y = bigToLe(mod((u - 1n) * inv(u + 1n)));
  return ed25519.Point.fromBytes(y, true).isTorsionFree();
}

test("hidden keys and random bytes decode to the same mix of points (1 in 8 prime-order)", () => {
  const n = 1600;
  let hidden = 0, filler = 0;
  for (let i = 0; i < n; i++) {
    if (torsionFree(hiddenKeyPair().hidden)) hidden++;
    if (torsionFree(rand(32))) filler++;
  }
  // expected n/8 = 200, sd ~13.2: both inside 5 sd. A prime-order-only key would give 1600.
  assert.ok(Math.abs(hidden - 200) < 66, `hidden prime-order count ${hidden}`);
  assert.ok(Math.abs(filler - 200) < 66, `filler prime-order count ${filler}`);
});

test("every bit of a hidden key is balanced", () => {
  const n = 4000;
  const ones = new Array<number>(256).fill(0);
  for (let i = 0; i < n; i++) {
    const h = hiddenKeyPair().hidden;
    for (let b = 0; b < 256; b++) if (h[b >> 3]! & (1 << (b & 7))) ones[b]!++;
  }
  // sd = sqrt(n)/2 ~ 31.6; 256 bits tested, so allow 5 sd.
  for (let b = 0; b < 256; b++) assert.ok(Math.abs(ones[b]! - n / 2) < 160, `bit ${b}: ${ones[b]} of ${n}`);
});

test("small-order points give no shared secret", () => {
  const sk = rand(32);
  for (const h of ED25519_TORSION_SUBGROUP) {
    const { y } = ed25519.Point.fromHex(h, true).toAffine();
    if (y === 1n) continue; // the identity has no u
    const u = mod((1n + y) * inv(1n - y));
    assert.equal(sharedSecret(sk, bigToLe(u)), null);
  }
  assert.equal(sharedSecret(sk, revealPublic(new Uint8Array(32))), null, "the all-zero tag decodes to a small-order point");
});

test("the fast map gives the same answer as the plain one", () => {
  for (let i = 0; i < 2000; i++) {
    const r = leToBig(rand(32)) % P;
    assert.equal(mapToUFast(r), mapToU(r));
    assert.equal(isSquareFast(r), isSquare(r));
    if (r !== 0n) assert.equal(mod(invFast(r) * r), 1n);
  }
  for (const r of [0n, 1n, 2n, P - 1n, (P - 1n) / 2n]) assert.equal(mapToUFast(r), mapToU(r));
});
