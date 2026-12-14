// Calls to the stream and registry views, and strict decoders of their answers: only the canonical ABI encoding
// is accepted (exact length, zero padding, no dirty high bits, the expected offsets), so two operators that agree
// byte for byte agree on the values, and a malformed answer is refused rather than read some other way.
// Also the stream's two posting calls, encoded, and the one rule for finding a batch's payload in call data.

import { assertLength, concat, isZero, type Bytes } from "../bytes.ts";
import { keccakString, u256, u48 } from "../hash.ts";

const sel = (sig: string) => keccakString(sig).slice(0, 4);
const word = (b: Bytes) => {
  const w = new Uint8Array(32);
  w.set(b, 32 - b.length);
  return w;
};
const addressWord = (a: Bytes, what: string) => {
  assertLength(a, 20, what);
  return word(a);
};

/** A batch's payload: the 4,000 bytes the stream takes, and the last 4,000 bytes of either posting call. */
export const PAYLOAD_SIZE = 4000;
/** The size of a poster's fingerprint: the first 26 bytes of a hash, so that it shares one word with a count. */
export const OWN_FINGERPRINT_SIZE = 26;

/** Posted(uint256 indexed index, address indexed poster, bytes32 root, bytes32 acc). */
export const POSTED_TOPIC = keccakString("Posted(uint256,address,bytes32,bytes32)");

export const CALLS = {
  head: () => sel("head()"),
  records: (from: number, n: number) => concat(sel("records(uint256,uint256)"), u256(from), u256(n)),
  recordsAt: (indexes: readonly number[]) =>
    concat(sel("recordsAt(uint256[])"), u256(32), u256(indexes.length), ...indexes.map((i) => u256(i))),
  headOf: (who: Bytes) => concat(sel("headOf(address)"), addressWord(who, "poster")),
  headsOf: (who: readonly Bytes[]) =>
    concat(sel("headsOf(address[])"), u256(32), u256(who.length), ...who.map((w) => addressWord(w, "poster"))),
  indexesOf: (who: Bytes, from: number, n: number) =>
    concat(sel("indexesOf(address,uint48,uint48)"), addressWord(who, "poster"), u48(from), u48(n)),
  ownRecords: (who: Bytes, from: number, n: number) =>
    concat(sel("ownRecords(address,uint48,uint48)"), addressWord(who, "poster"), u48(from), u48(n)),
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

/** The words of a dynamic array of exactly `n` one-word values whose head offset is `at`. */
function dynWords(b: Bytes, offsetWord: Bytes, at: number, n: number, what: string): Bytes[] {
  if (num(offsetWord, 64, `${what} offset`) !== at) throw new AbiError(`${what}: non-canonical offset`);
  if (b.length < at + 32) throw new AbiError(`${what}: short`);
  if (num(b.slice(at, at + 32), 64, `${what} length`) !== n) throw new AbiError(`${what}: not ${n} values`);
  if (b.length < at + 32 + 32 * n) throw new AbiError(`${what}: short`);
  return Array.from({ length: n }, (_, k) => b.slice(at + 32 + 32 * k, at + 64 + 32 * k));
}

/** One headsOf word: the fingerprint (26 bytes) then the count (uint48). Every value of the word is meaningful. */
function ownHead(w: Bytes): { count: number; fingerprint: Bytes } {
  return { count: num(w.slice(OWN_FINGERPRINT_SIZE), 48, "count"), fingerprint: w.slice(0, OWN_FINGERPRINT_SIZE) };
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
  /** The answer to recordsAt for `n` indexes: the same shape as records. */
  recordsAt(b: Bytes, n: number): Bytes {
    return DECODE.records(b, n);
  },
  headOf(b: Bytes): { count: number; fingerprint: Bytes } {
    const [c, f] = words(b, 2, "headOf");
    if (!isZero(f!.slice(OWN_FINGERPRINT_SIZE))) throw new AbiError("headOf: dirty fingerprint");
    return { count: num(c!, 48, "count"), fingerprint: f!.slice(0, OWN_FINGERPRINT_SIZE) };
  },
  /** The answer to headsOf for `n` posters, in the order asked. */
  headsOf(b: Bytes, n: number): { count: number; fingerprint: Bytes }[] {
    if (b.length !== 64 + 32 * n) throw new AbiError(`headsOf: ${b.length} bytes, expected ${64 + 32 * n}`);
    return dynWords(b, b.slice(0, 32), 32, n, "headsOf").map(ownHead);
  },
  /** The answer to indexesOf(who, from, n). */
  indexesOf(b: Bytes, n: number): number[] {
    if (b.length !== 64 + 32 * n) throw new AbiError(`indexesOf: ${b.length} bytes, expected ${64 + 32 * n}`);
    return dynWords(b, b.slice(0, 32), 32, n, "indexesOf").map((w) => num(w, 48, "index"));
  },
  /** The answer to ownRecords(who, from, n): n indexes, then their n records of 64 bytes. */
  ownRecords(b: Bytes, n: number): { indexes: number[]; records: Bytes } {
    const recordsAt = 64 + 32 + 32 * n;
    if (b.length !== recordsAt + 32 + 64 * n) throw new AbiError(`ownRecords: ${b.length} bytes, expected ${recordsAt + 32 + 64 * n}`);
    const indexes = dynWords(b, b.slice(0, 32), 64, n, "ownRecords indexes").map((w) => num(w, 48, "index"));
    const records = dynBytes(b, b.slice(32, 64), recordsAt, 64 * n, "ownRecords records");
    if (records.length !== 64 * n) throw new AbiError(`ownRecords: ${records.length} record bytes, expected ${64 * n}`);
    return { indexes, records };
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

/**
 * post(bytes payload, uint48 deadline), the only shape the stream takes: the payload's offset (past the two head
 * words), the deadline, the payload's length, the payload. The sender is the batch's poster.
 */
export function postCalldata(payload: Bytes, deadline: bigint | number): Bytes {
  assertLength(payload, PAYLOAD_SIZE, "payload");
  return concat(sel("post(bytes,uint48)"), u256(64), u48(deadline), u256(PAYLOAD_SIZE), payload);
}

/**
 * postFor(bytes payload, address poster, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs), the only shape the
 * stream takes. `signature` is the poster's 64-byte compact signature of Post(root, deadline, seq), split into its
 * two words; anyone may send the call, and the batch is the signer's.
 */
export function postForCalldata(payload: Bytes, poster: Bytes, deadline: bigint | number, seq: bigint | number, signature: Bytes): Bytes {
  assertLength(payload, PAYLOAD_SIZE, "payload");
  assertLength(signature, 64, "signature");
  return concat(
    sel("postFor(bytes,address,uint48,uint48,bytes32,bytes32)"),
    u256(6 * 32),
    addressWord(poster, "poster"),
    u48(deadline),
    u48(seq),
    signature.slice(0, 32),
    signature.slice(32, 64),
    u256(PAYLOAD_SIZE),
    payload,
  );
}

/**
 * The payload a posting call carries: the last 4,000 bytes of its input, for either entry point (each ends with
 * the payload, a whole number of words, so no padding follows it); null when the input is shorter. Nothing else in
 * the input is read, so the payload is found the same way whatever the call's head holds. The bytes count only when
 * their chunk address is the batch's root, which the caller checks.
 */
export function payloadOfCalldata(input: Bytes): Bytes | null {
  return input.length < PAYLOAD_SIZE ? null : input.slice(input.length - PAYLOAD_SIZE);
}
