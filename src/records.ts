// Batch records: what the stream stores for each batch, as the 64 bytes its `records(from, n)` view returns
// and a mirror publishes: root (32) || poster (20) || time (uint48, big-endian) || blockNumber (uint48,
// big-endian). A record page holds the records of batches 64k .. 64k+63: exactly 4,096 bytes, one Swarm chunk.
// Records are untrusted wherever they come from: a reader checks them against the stream's head (count, acc).

import { assertLength, concat, equal, readUintBE, uintBE, type Bytes } from "./bytes.ts";
import { chunkAddress } from "./batch.ts";
import { accNext, type BatchRecord } from "./stream.ts";

export const RECORD_SIZE = 64;
export const RECORDS_PER_PAGE = 64;
const UINT48_MAX = (1n << 48n) - 1n;

export function encodeRecord(r: BatchRecord): Bytes {
  assertLength(r.root, 32, "root");
  assertLength(r.poster, 20, "poster");
  if (r.time < 0n || r.time > UINT48_MAX) throw new Error("time out of uint48 range");
  if (r.blockNumber < 0n || r.blockNumber > UINT48_MAX) throw new Error("blockNumber out of uint48 range");
  return concat(r.root, r.poster, uintBE(r.time, 6), uintBE(r.blockNumber, 6));
}

export function decodeRecords(b: Bytes): BatchRecord[] | null {
  if (!(b instanceof Uint8Array) || b.length % RECORD_SIZE !== 0) return null;
  const out: BatchRecord[] = [];
  for (let o = 0; o < b.length; o += RECORD_SIZE) {
    out.push({
      root: b.slice(o, o + 32),
      poster: b.slice(o + 32, o + 52),
      time: readUintBE(b, o + 52, 6),
      blockNumber: readUintBE(b, o + 58, 6),
    });
  }
  return out;
}

/**
 * Page k: the records of batches 64k .. 64k + 63, exactly 64 of them, equal to `records(64k, 64)`. A page is
 * written once and never replaced; the tail after the last full page is read from the stream's `records` view.
 */
export function encodeRecordPage(records: BatchRecord[]): Bytes {
  if (records.length !== RECORDS_PER_PAGE) throw new Error("a page holds exactly 64 records");
  return concat(...records.map(encodeRecord));
}

/** A page's Swarm chunk address: one 4,096-byte chunk, span 4,096. */
export function recordPageAddress(page: Bytes): Bytes {
  if (page.length !== RECORD_SIZE * RECORDS_PER_PAGE) throw new Error("not a record page");
  return chunkAddress(page);
}

/**
 * Continues the fingerprint from a trusted (count, acc) over the records of batches count, count+1, ...,
 * and checks the result against a trusted head. A reader that starts from a checkpoint passes the
 * checkpoint's pair; from the start, (0, ACC_ZERO).
 */
export function verifyRecordsFrom(
  from: { count: number; acc: Bytes },
  records: BatchRecord[],
  head: { count: number; acc: Bytes },
): boolean {
  assertLength(from.acc, 32, "acc");
  // A wrong starting fingerprint (at count 0 anything but zero) cannot reach the head's.
  if (!Number.isInteger(from.count) || !Number.isInteger(head.count)) return false;
  if (from.count < 0 || head.count < from.count) return false;
  if (records.length !== head.count - from.count) return false;
  let acc = from.acc;
  for (const r of records) acc = accNext(acc, r);
  return equal(acc, head.acc);
}
