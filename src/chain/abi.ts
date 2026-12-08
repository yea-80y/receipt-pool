// Calls to the stream and registry views, and strict decoders of their answers: only the canonical ABI encoding
// is accepted (exact length, zero padding, no dirty high bits, the expected offsets), so two operators that agree
// byte for byte agree on the values, and a malformed answer is refused rather than read some other way.

import { assertLength, concat, isZero, type Bytes } from "../bytes.ts";
import { keccakString, u256 } from "../hash.ts";

const sel = (sig: string) => keccakString(sig).slice(0, 4);
const word = (b: Bytes) => {
  const w = new Uint8Array(32);
  w.set(b, 32 - b.length);
  return w;
};

export const CALLS = {
  head: () => sel("head()"),
  records: (from: number, n: number) => concat(sel("records(uint256,uint256)"), u256(from), u256(n)),
  stream: () => sel("stream()"),
  eventOf: (eventKey: Bytes) => {
    assertLength(eventKey, 32, "eventKey");
    return concat(sel("eventOf(bytes32)"), eventKey);
  },
  version: (eventKey: Bytes, k: number) => concat(sel("version(bytes32,uint256)"), eventKey, u256(k)),
  keyCount: (account: Bytes) => {
    assertLength(account, 20, "account");
    return concat(sel("keyCount(address)"), word(account));
  },
  keyAt: (account: Bytes, k: number) => concat(sel("keyAt(address,uint256)"), word(account), u256(k)),
};

export class AbiError extends Error {
  constructor(what: string) {
    super(`malformed answer: ${what}`);
    this.name = "AbiError";
  }
}

function words(b: Bytes, n: number, what: string): Bytes[] {
  if (b.length !== 32 * n) throw new AbiError(`${what}: ${b.length} bytes, expected ${32 * n}`);
  return Array.from({ length: n }, (_, k) => b.slice(32 * k, 32 * k + 32));
}

/** An unsigned value of at most `bits` bits; as a number when it fits exactly. */
function uint(w: Bytes, bits: number, what: string): bigint {
  let v = 0n;
  for (const x of w) v = (v << 8n) | BigInt(x);
  if (v >> BigInt(bits) !== 0n) throw new AbiError(`${what} wider than ${bits} bits`);
  return v;
}

function num(w: Bytes, bits: number, what: string): number {
  const v = uint(w, bits, what);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new AbiError(`${what} too large`);
  return Number(v);
}

function address(w: Bytes, what: string): Bytes {
  if (!isZero(w.slice(0, 12))) throw new AbiError(`${what}: dirty address`);
  return w.slice(12);
}

function bool(w: Bytes, what: string): boolean {
  const v = uint(w, 1, what);
  return v === 1n;
}

/** A dynamic `bytes` value whose head offset is `at` and that ends the answer exactly. */
function dynBytes(b: Bytes, offsetWord: Bytes, at: number, max: number, what: string): Bytes {
  if (num(offsetWord, 64, `${what} offset`) !== at) throw new AbiError(`${what}: non-canonical offset`);
  if (b.length < at + 32) throw new AbiError(`${what}: short`);
  const len = num(b.slice(at, at + 32), 64, `${what} length`);
  if (len > max) throw new AbiError(`${what}: longer than ${max}`);
  const padded = Math.ceil(len / 32) * 32;
  if (b.length !== at + 32 + padded) throw new AbiError(`${what}: ${b.length} bytes, expected ${at + 32 + padded}`);
  if (!isZero(b.slice(at + 32 + len))) throw new AbiError(`${what}: dirty padding`);
  return b.slice(at + 32, at + 32 + len);
}

export const DECODE = {
  head(b: Bytes): { count: number; acc: Bytes } {
    const [c, a] = words(b, 2, "head");
    return { count: num(c!, 64, "count"), acc: a! };
  },
  records(b: Bytes, n: number): Bytes {
    if (b.length < 64) throw new AbiError("records: short");
    const out = dynBytes(b, b.slice(0, 32), 32, 64 * n, "records");
    if (out.length !== 64 * n) throw new AbiError(`records: ${out.length} bytes, expected ${64 * n}`);
    return out;
  },
  stream(b: Bytes): Bytes {
    return address(words(b, 1, "stream")[0]!, "stream");
  },
  eventOf(b: Bytes) {
    const w = words(b, 6, "eventOf");
    return {
      account: address(w[0]!, "account"),
      N: num(w[1]!, 32, "N"),
      root: w[2]!,
      cancelled: bool(w[3]!, "cancelled"),
      cancelledFromBatch: num(w[4]!, 48, "cancelledFromBatch"),
      versionCount: num(w[5]!, 32, "versionCount"),
    };
  },
  version(b: Bytes): { terms: Bytes; fromBatch: number; time: bigint } {
    if (b.length < 96) throw new AbiError("version: short");
    const terms = dynBytes(b, b.slice(0, 32), 96, 8192, "terms");
    return { terms, fromBatch: num(b.slice(32, 64), 48, "fromBatch"), time: uint(b.slice(64, 96), 48, "time") };
  },
  keyCount(b: Bytes): number {
    return num(words(b, 1, "keyCount")[0]!, 32, "keyCount");
  },
  keyAt(b: Bytes): { key: Bytes; fromBatch: number } {
    const [k, f] = words(b, 2, "keyAt");
    return { key: address(k!, "key"), fromBatch: num(f!, 48, "fromBatch") };
  },
};
