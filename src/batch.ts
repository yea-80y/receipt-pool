// Batches: 25 entries = 4,000 bytes. A batch's root is its Swarm content-addressed chunk
// address: keccak256(span || bmtRoot), span = 4000 as 8-byte little-endian, bmtRoot over the
// payload zero-padded to 4,096 bytes in 32-byte segments, hashed pairwise with keccak256.

import { assertLength, concat, equal, type Bytes } from "./bytes.ts";
import { keccak256 } from "./hash.ts";
import { ENTRY_SIZE } from "./entry.ts";

export const BATCH_ENTRIES = 25;
export const BATCH_SIZE = BATCH_ENTRIES * ENTRY_SIZE; // 4000
export const CHUNK_SIZE = 4096;
export const SEGMENT_SIZE = 32;
export const SEGMENTS = CHUNK_SIZE / SEGMENT_SIZE; // 128
export const BMT_DEPTH = 7;
/** The stamp place in a batch (a posting rule, not a reader rule). */
export const STAMP_OFFSET = 0;

export function spanLE(length: number): Bytes {
  if (!Number.isInteger(length) || length < 0) throw new Error("span must be a non-negative integer");
  const out = new Uint8Array(8);
  let v = BigInt(length);
  for (let i = 0; i < 8; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function padTo4096(payload: Bytes): Bytes {
  if (payload.length > CHUNK_SIZE) throw new Error("payload larger than a chunk");
  const out = new Uint8Array(CHUNK_SIZE);
  out.set(payload, 0);
  return out;
}

function bmtLevels(payload: Bytes): Bytes[][] {
  const data = padTo4096(payload);
  let level: Bytes[] = [];
  for (let k = 0; k < SEGMENTS; k++) level.push(data.slice(k * SEGMENT_SIZE, (k + 1) * SEGMENT_SIZE));
  const levels = [level];
  while (level.length > 1) {
    const next: Bytes[] = [];
    for (let k = 0; k < level.length; k += 2) next.push(keccak256(concat(level[k]!, level[k + 1]!)));
    levels.push(next);
    level = next;
  }
  return levels;
}

export function bmtRoot(payload: Bytes): Bytes {
  const levels = bmtLevels(payload);
  return levels[levels.length - 1]![0]!;
}

/** Swarm content-addressed chunk address of a payload of at most 4,096 bytes. */
export function chunkAddress(payload: Bytes): Bytes {
  return keccak256(concat(spanLE(payload.length), bmtRoot(payload)));
}

/** The root the stream stores for a 4,000-byte batch payload. */
export function batchRoot(payload: Bytes): Bytes {
  assertLength(payload, BATCH_SIZE, "batch payload");
  return chunkAddress(payload);
}

/** The body Swarm's POST /chunks takes: span (8 bytes LE) || payload. */
export function chunkUploadBody(payload: Bytes): Bytes {
  assertLength(payload, BATCH_SIZE, "batch payload");
  return concat(spanLE(BATCH_SIZE), payload);
}

export function buildBatch(entries: Bytes[]): Bytes {
  if (entries.length !== BATCH_ENTRIES) throw new Error(`a batch holds exactly ${BATCH_ENTRIES} entries`);
  for (const e of entries) assertLength(e, ENTRY_SIZE, "entry");
  return concat(...entries);
}

export function entryAt(payload: Bytes, offset: number): Bytes {
  assertLength(payload, BATCH_SIZE, "batch payload");
  if (!Number.isInteger(offset) || offset < 0 || offset >= BATCH_ENTRIES) throw new Error("entry offset out of range");
  return payload.slice(offset * ENTRY_SIZE, (offset + 1) * ENTRY_SIZE);
}

/** BMT inclusion path for one 32-byte segment: 7 siblings from the bottom up. */
export function segmentProof(payload: Bytes, segmentIndex: number): Bytes[] {
  if (!Number.isInteger(segmentIndex) || segmentIndex < 0 || segmentIndex >= SEGMENTS) {
    throw new Error("segment index out of range");
  }
  const levels = bmtLevels(payload);
  const path: Bytes[] = [];
  let idx = segmentIndex;
  for (let j = 0; j < BMT_DEPTH; j++) {
    path.push(levels[j]![idx ^ 1]!);
    idx >>>= 1;
  }
  return path;
}

const is32 = (x: unknown): x is Bytes => x instanceof Uint8Array && x.length === 32;

/**
 * Checks a segment against a chunk address; refuses any path that is not depth 7. Proofs come from outside:
 * any malformed input is refused (false), never thrown.
 */
export function verifySegmentProof(
  address: Bytes,
  span: number,
  segmentIndex: number,
  segment: Bytes,
  path: Bytes[],
): boolean {
  if (!is32(address)) return false;
  if (!Array.isArray(path) || path.length !== BMT_DEPTH) return false;
  if (!Number.isInteger(segmentIndex) || segmentIndex < 0 || segmentIndex >= SEGMENTS) return false;
  if (!Number.isInteger(span) || span < 0 || span > 2 ** 53 - 1) return false;
  if (!is32(segment)) return false;
  let h = segment;
  let idx = segmentIndex;
  for (let j = 0; j < BMT_DEPTH; j++) {
    const sib = path[j];
    if (!is32(sib)) return false;
    h = (idx & 1) === 1 ? keccak256(concat(sib, h)) : keccak256(concat(h, sib));
    idx >>>= 1;
  }
  return equal(keccak256(concat(spanLE(span), h)), address);
}

/**
 * Segment index of an entry's tag: offset * 5. A stamp is proved by this one segment (its body follows from its
 * tag). A ticket entry is proved by its five segments, offset * 5 to offset * 5 + 4: the tag segment alone proves
 * only that the tag is there, and a copied tag can carry another body.
 */
export function entryTagSegmentIndex(offset: number): number {
  if (!Number.isInteger(offset) || offset < 0 || offset >= BATCH_ENTRIES) throw new Error("entry offset out of range");
  return (offset * ENTRY_SIZE) / SEGMENT_SIZE;
}

const ENTRY_SEGMENTS = ENTRY_SIZE / SEGMENT_SIZE; // 5

/** The five BMT paths that prove a whole entry inside a batch. */
export function entryProof(payload: Bytes, offset: number): Bytes[][] {
  const first = entryTagSegmentIndex(offset);
  return Array.from({ length: ENTRY_SEGMENTS }, (_, k) => segmentProof(payload, first + k));
}

/** Checks a whole 160-byte entry at `offset` against a batch root: one depth-7 path per segment. */
export function verifyEntryProof(root: Bytes, offset: number, entry: Bytes, paths: Bytes[][]): boolean {
  if (!(entry instanceof Uint8Array) || entry.length !== ENTRY_SIZE) return false;
  if (!Number.isInteger(offset) || offset < 0 || offset >= BATCH_ENTRIES) return false;
  if (!Array.isArray(paths) || paths.length !== ENTRY_SEGMENTS) return false;
  const first = entryTagSegmentIndex(offset);
  // An indexed loop, not paths.every: every() skips the holes of a sparse array, which would pass unchecked.
  for (let k = 0; k < ENTRY_SEGMENTS; k++) {
    const segment = entry.slice(k * SEGMENT_SIZE, (k + 1) * SEGMENT_SIZE);
    if (!verifySegmentProof(root, BATCH_SIZE, first + k, segment, paths[k]!)) return false;
  }
  return true;
}
