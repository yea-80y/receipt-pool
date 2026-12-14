// X25519 public keys of small order. RFC 7748 section 6.1: a key is of small order exactly when X25519 with it
// gives the all-zero output, for every private key. Decided here by arithmetic alone, with no curve library, so
// that a second implementation can repeat it in a few lines: decode the u-coordinate as X25519 does, then compare
// it with the five values whose points (on the curve or its twist) have an order dividing the cofactor.

import { assertLength, type Bytes } from "./bytes.ts";

const P = (1n << 255n) - 19n;

/**
 * The u-coordinates, reduced mod p, that X25519 sends to zero: 0 (order 2), 1 (order 4), p - 1 (order 4 on the
 * twist) and the two points of order 8.
 */
export const X25519_SMALL_ORDER_U: readonly bigint[] = [
  0n,
  1n,
  P - 1n,
  325606250916557431795983626356110631294008115727848805560023387167927233504n,
  39382357235489614581723060781553021112529911719440698176882885853963445705823n,
];

/** The 32 bytes as a little-endian integer with bit 255 cleared, reduced mod p = 2^255 - 19 (RFC 7748 decodeUCoordinate). */
export function x25519U(key: Bytes): bigint {
  assertLength(key, 32, "X25519 public key");
  let u = 0n;
  for (let k = 31; k >= 0; k--) u = (u << 8n) | BigInt(k === 31 ? key[k]! & 0x7f : key[k]!);
  return u % P;
}

export function isSmallOrderX25519(key: Bytes): boolean {
  const u = x25519U(key);
  return X25519_SMALL_ORDER_U.includes(u);
}
