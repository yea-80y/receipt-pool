// The stream's fingerprint: acc = keccak256(abi.encode(acc, root, poster, uint48 time, uint48 blockNumber)),
// starting at zero. A reader that trusts one (count, acc) pair may take every batch's root, poster,
// time and block number from any source, and check them against it.

import { assertLength, equal, type Bytes } from "./bytes.ts";
import { H, addr, b32, u48 } from "./hash.ts";

export interface BatchRecord {
  root: Bytes;
  poster: Bytes;
  time: bigint;
  blockNumber: bigint;
}

export const ACC_ZERO: Bytes = new Uint8Array(32);

export function accNext(acc: Bytes, b: BatchRecord): Bytes {
  assertLength(acc, 32, "acc");
  return H(b32(acc), b32(b.root), addr(b.poster), u48(b.time), u48(b.blockNumber));
}

/** acc after every batch, in index order: result[k] = acc once batch k is posted. */
export function accChain(batches: BatchRecord[]): Bytes[] {
  const out: Bytes[] = [];
  let acc = ACC_ZERO;
  for (const b of batches) {
    acc = accNext(acc, b);
    out.push(acc);
  }
  return out;
}

/** Checks a list of batch records (indexes 0..count-1) against a trusted head (count, acc). */
export function verifyAgainstHead(batches: BatchRecord[], head: { count: number; acc: Bytes }): boolean {
  if (batches.length !== head.count) return false;
  const chain = accChain(batches);
  const last = chain.length === 0 ? ACC_ZERO : chain[chain.length - 1]!;
  return equal(last, head.acc);
}
