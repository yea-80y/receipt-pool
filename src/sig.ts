// secp256k1 signatures in EIP-2098 compact form (64 bytes: r || yParityAndS).
// Valid only if r in [1, n-1], s in [1, n/2] after masking the parity bit, and the recovered
// address is non-zero. The same rule for entries, promises, door passes and refusals.

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { assertLength, bytesToBigInt, concat, uintBE, type Bytes } from "./bytes.ts";
import { keccak256 } from "./hash.ts";

export const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export const SECP256K1_HALF_N = SECP256K1_N >> 1n;
const PARITY_BIT = 1n << 255n;

export function addressFromPublicKey(uncompressed: Bytes): Bytes {
  assertLength(uncompressed, 65, "uncompressed public key");
  return keccak256(uncompressed.slice(1)).slice(12);
}

export function addressOf(privateKey: Bytes): Bytes {
  assertLength(privateKey, 32, "private key");
  return addressFromPublicKey(secp256k1.getPublicKey(privateKey, false));
}

/** Signs a 32-byte digest; returns the 64-byte EIP-2098 compact signature (always low-s). */
export function signDigest(privateKey: Bytes, digest: Bytes): Bytes {
  assertLength(digest, 32, "digest");
  // noble's 'recovered' layout is [recovery, r, s].
  const sig = secp256k1.sign(digest, privateKey, { prehash: false, format: "recovered", lowS: true });
  const recovery = sig[0]!;
  if (recovery > 1) throw new Error("recovery id above 1 (r >= n): this key cannot sign this digest in compact form");
  const r = sig.slice(1, 33);
  const s = bytesToBigInt(sig.slice(33, 65));
  const vs = recovery === 1 ? s | PARITY_BIT : s;
  return concat(r, uintBE(vs, 32));
}

export interface CompactParts {
  r: bigint;
  s: bigint;
  yParity: 0 | 1;
}

/** Splits a compact signature and applies the range rules; null if it breaks one. */
export function parseCompact(sig: Bytes): CompactParts | null {
  if (!(sig instanceof Uint8Array) || sig.length !== 64) return null;
  const r = bytesToBigInt(sig.slice(0, 32));
  const vs = bytesToBigInt(sig.slice(32, 64));
  const yParity = (vs & PARITY_BIT) === 0n ? 0 : 1;
  const s = vs & (PARITY_BIT - 1n);
  if (r < 1n || r > SECP256K1_N - 1n) return null;
  if (s < 1n || s > SECP256K1_HALF_N) return null;
  return { r, s, yParity };
}

/** Recovers the signer of a digest under the strict rule; null when the signature is not valid. */
export function recoverDigest(digest: Bytes, sig: Bytes): Bytes | null {
  assertLength(digest, 32, "digest");
  const parts = parseCompact(sig);
  if (!parts) return null;
  try {
    const point = new secp256k1.Signature(parts.r, parts.s, parts.yParity).recoverPublicKey(digest);
    const address = addressFromPublicKey(point.toBytes(false));
    if (address.every((x) => x === 0)) return null;
    return address;
  } catch {
    // r is not the x-coordinate of a curve point, or recovery hits infinity: not a valid signature.
    return null;
  }
}
