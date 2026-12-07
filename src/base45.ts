// Base45 (RFC 9285): bytes as text in the QR alphanumeric character set. Two bytes become three
// characters, a last single byte two. A scanner library that hands back text keeps every byte this
// way; raw bytes above 0x7f may not survive one.

import type { Bytes } from "./bytes.ts";

const ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
const VALUE = new Map<string, number>([...ALPHABET].map((c, k) => [c, k]));

export function base45Encode(b: Bytes): string {
  let out = "";
  for (let k = 0; k + 1 < b.length; k += 2) {
    let n = b[k]! * 256 + b[k + 1]!;
    const c = n % 45;
    n = (n - c) / 45;
    const d = n % 45;
    const e = (n - d) / 45;
    out += ALPHABET[c]! + ALPHABET[d]! + ALPHABET[e]!;
  }
  if (b.length % 2 === 1) {
    const n = b[b.length - 1]!;
    out += ALPHABET[n % 45]! + ALPHABET[Math.floor(n / 45)]!;
  }
  return out;
}

/** Strict: refuses a character outside the set, a length of 1 mod 3, and any group above its byte range. */
export function base45Decode(s: string): Bytes | null {
  if (typeof s !== "string" || s.length % 3 === 1) return null;
  const vals: number[] = [];
  for (const ch of s) {
    const v = VALUE.get(ch);
    if (v === undefined) return null;
    vals.push(v);
  }
  const out = new Uint8Array(Math.floor(vals.length / 3) * 2 + (vals.length % 3 === 2 ? 1 : 0));
  let o = 0;
  let k = 0;
  for (; k + 2 < vals.length; k += 3) {
    const n = vals[k]! + vals[k + 1]! * 45 + vals[k + 2]! * 45 * 45;
    if (n > 0xffff) return null;
    out[o++] = n >> 8;
    out[o++] = n & 0xff;
  }
  if (k < vals.length) {
    const n = vals[k]! + vals[k + 1]! * 45;
    if (n > 0xff) return null;
    out[o++] = n;
  }
  return out;
}
