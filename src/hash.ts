// H(...) = keccak256(abi.encode(...)) over fixed-width types. Every fixed-width ABI value
// is one 32-byte word, so H is keccak256 of the concatenated words. Callers build each word
// with the helper that names its ABI type, so the encoding is visible at every call site.

import { keccak_256 } from "@noble/hashes/sha3.js";
import { assertLength, concat, uintBE, utf8, type Bytes } from "./bytes.ts";

export function keccak256(data: Bytes): Bytes {
  return keccak_256(data);
}

/** bytes32 word. */
export function b32(v: Bytes): Bytes {
  assertLength(v, 32, "bytes32");
  return v;
}

/** uintN word (N <= 256), left-padded. Throws if the value does not fit in `bits`. */
export function uint(v: number | bigint, bits = 256): Bytes {
  const x = BigInt(v);
  if (x < 0n || x >= 1n << BigInt(bits)) throw new Error(`uint${bits} out of range: ${x}`);
  return uintBE(x, 32);
}

export const u8 = (v: number | bigint) => uint(v, 8);
export const u16 = (v: number | bigint) => uint(v, 16);
export const u32 = (v: number | bigint) => uint(v, 32);
export const u48 = (v: number | bigint) => uint(v, 48);
export const u64 = (v: number | bigint) => uint(v, 64);
export const u256 = (v: number | bigint) => uint(v, 256);

/** address word: 20 bytes left-padded with 12 zero bytes. */
export function addr(a: Bytes): Bytes {
  assertLength(a, 20, "address");
  const out = new Uint8Array(32);
  out.set(a, 12);
  return out;
}

/** H(w1, w2, ...) where every argument is already one ABI word. */
export function H(...words: Bytes[]): Bytes {
  for (const w of words) assertLength(w, 32, "ABI word");
  return keccak256(concat(...words));
}

/** keccak256 of a UTF-8 string, as Solidity's keccak256("...") on a string literal. */
export function keccakString(s: string): Bytes {
  return keccak256(utf8(s));
}
