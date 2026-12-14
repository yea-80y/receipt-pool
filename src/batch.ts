// Batches: 25 entries = 4,000 bytes. A batch's root is its Swarm content-addressed chunk
// address: keccak256(span || bmtRoot), span = 4000 as 8-byte little-endian, bmtRoot over the
// payload zero-padded to 4,096 bytes in 32-byte segments, hashed pairwise with keccak256.
//
// Layout, tags last: an entry is tag (32) || body (128), and the payload holds the 25 bodies first, then the 25
// tags. Body of place i = segments 4i .. 4i + 3 (bytes 128i ..); tag of place i = segment 100 + i (bytes 3200 +
// 32i ..); segments 125-127 are the chunk's zero padding. The tags then fill one corner of the BMT, so a reader
// that only scans tags proves all 25 of them with three hashes instead of fetching the whole batch.

import { assertLength, concat, equal, type Bytes } from "./bytes.ts";
import { keccak256 } from "./hash.ts";
import { ENTRY_SIZE, TAG_SIZE } from "./entry.ts";

export const BATCH_ENTRIES = 25;
export const BATCH_SIZE = BATCH_ENTRIES * ENTRY_SIZE; // 4000
export const CHUNK_SIZE = 4096;
export const SEGMENT_SIZE = 32;
export const SEGMENTS = CHUNK_SIZE / SEGMENT_SIZE; // 128
export const BMT_DEPTH = 7;
/** The stamp place in a batch (a posting rule, not a reader rule). */
export const STAMP_OFFSET = 0;

/** Bytes of an entry after its tag. */
export const BODY_SIZE = ENTRY_SIZE - TAG_SIZE; // 128
/** Where the tags start in a payload: after the 25 bodies. */
export const TAGS_OFFSET = BATCH_ENTRIES * BODY_SIZE; // 3200
const BODY_SEGMENTS = BODY_SIZE / SEGMENT_SIZE; // 4
const FIRST_TAG_SEGMENT = TAGS_OFFSET / SEGMENT_SIZE; // 100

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

function assertPlace(place: number): void {
  if (!Number.isInteger(place) || place < 0 || place >= BATCH_ENTRIES) throw new Error("entry place out of range");
}

/** The payload of 25 entries (each tag || body), in place order: the 25 bodies, then the 25 tags. */
export function buildBatch(entries: Bytes[]): Bytes {
  if (!Array.isArray(entries) || entries.length !== BATCH_ENTRIES) {
    throw new Error(`a batch holds exactly ${BATCH_ENTRIES} entries`);
  }
  const out = new Uint8Array(BATCH_SIZE);
  for (let i = 0; i < BATCH_ENTRIES; i++) {
    const e = entries[i]!;
    assertLength(e, ENTRY_SIZE, "entry");
    out.set(e.subarray(TAG_SIZE), i * BODY_SIZE);
    out.set(e.subarray(0, TAG_SIZE), TAGS_OFFSET + i * TAG_SIZE);
  }
  return out;
}

/** The tag of place i (32 bytes). */
export function tagAt(payload: Bytes, place: number): Bytes {
  assertLength(payload, BATCH_SIZE, "batch payload");
  assertPlace(place);
  return payload.slice(TAGS_OFFSET + place * TAG_SIZE, TAGS_OFFSET + (place + 1) * TAG_SIZE);
}

/** The entry at place i: tag_i || body_i, the same 160 bytes that went into buildBatch. */
export function entryAt(payload: Bytes, place: number): Bytes {
  assertLength(payload, BATCH_SIZE, "batch payload");
  assertPlace(place);
  return concat(tagAt(payload, place), payload.slice(place * BODY_SIZE, (place + 1) * BODY_SIZE));
}

/** The 25 tags of a batch, in place order. */
export function tagsOf(payload: Bytes): Bytes[] {
  assertLength(payload, BATCH_SIZE, "batch payload");
  return Array.from({ length: BATCH_ENTRIES }, (_, i) => tagAt(payload, i));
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
 * Segment index of the tag of place i: 100 + i. A stamp is proved by this one segment (its body follows from its
 * tag). A ticket entry is proved by its five segments (entryProof): the tag segment alone proves only that the tag
 * is there, and a copied tag can carry another body.
 */
export function entryTagSegmentIndex(place: number): number {
  assertPlace(place);
  return FIRST_TAG_SEGMENT + place;
}

/** Segment index of the first of the four body segments of place i: 4i. */
export function entryBodySegmentIndex(place: number): number {
  assertPlace(place);
  return place * BODY_SEGMENTS;
}

const ENTRY_SEGMENTS = ENTRY_SIZE / SEGMENT_SIZE; // 5

/** The segments of place i in entry byte order: the tag's, then the four of the body. */
function entrySegmentIndexes(place: number): number[] {
  const body = entryBodySegmentIndex(place);
  return [entryTagSegmentIndex(place), body, body + 1, body + 2, body + 3];
}

/** The five BMT paths that prove a whole entry inside a batch, in entry byte order: tag segment, then the body's four. */
export function entryProof(payload: Bytes, place: number): Bytes[][] {
  return entrySegmentIndexes(place).map((s) => segmentProof(payload, s));
}

/** Checks a whole 160-byte entry at place i against a batch root: one depth-7 path per segment, in entry byte order. */
export function verifyEntryProof(root: Bytes, place: number, entry: Bytes, paths: Bytes[][]): boolean {
  if (!(entry instanceof Uint8Array) || entry.length !== ENTRY_SIZE) return false;
  if (!Number.isInteger(place) || place < 0 || place >= BATCH_ENTRIES) return false;
  if (!Array.isArray(paths) || paths.length !== ENTRY_SEGMENTS) return false;
  const segments = entrySegmentIndexes(place);
  // An indexed loop, not paths.every: every() skips the holes of a sparse array, which would pass unchecked.
  for (let k = 0; k < ENTRY_SEGMENTS; k++) {
    const segment = entry.slice(k * SEGMENT_SIZE, (k + 1) * SEGMENT_SIZE);
    if (!verifySegmentProof(root, BATCH_SIZE, segments[k]!, segment, paths[k]!)) return false;
  }
  return true;
}

const TAGS_PROOF_NODES = 3;
const ZERO_SEGMENT = new Uint8Array(SEGMENT_SIZE);

/**
 * The three BMT nodes that, with the 25 tags, rebuild a batch's root: the node over segments 96-99, the node over
 * segments 64-95, the node over segments 0-63. Segments 100-127 are the tags and the zero padding, so these three
 * are every sibling the climb from that corner needs.
 */
export function tagsProof(payload: Bytes): Bytes[] {
  assertLength(payload, BATCH_SIZE, "batch payload");
  const levels = bmtLevels(payload);
  // A node at level j covers 2^j segments: 96-99 is level 2 node 24, 64-95 is level 5 node 2, 0-63 level 6 node 0.
  return [levels[2]![24]!, levels[5]![2]!, levels[6]![0]!];
}

/**
 * Checks the 25 tags of a batch against its root with the three nodes of tagsProof. Tags and proofs come from
 * outside: any malformed input is refused (false), never thrown.
 */
export function verifyTagsProof(root: Bytes, tags: Bytes[], proof: Bytes[]): boolean {
  if (!is32(root)) return false;
  if (!Array.isArray(tags) || tags.length !== BATCH_ENTRIES) return false;
  if (!Array.isArray(proof) || proof.length !== TAGS_PROOF_NODES) return false;
  // Indexed loops, so the holes of a sparse array are read (as undefined) and refused.
  for (let i = 0; i < BATCH_ENTRIES; i++) if (!is32(tags[i])) return false;
  for (let k = 0; k < TAGS_PROOF_NODES; k++) if (!is32(proof[k])) return false;
  const pair = (level: Bytes[]) => {
    const next: Bytes[] = [];
    for (let k = 0; k < level.length; k += 2) next.push(keccak256(concat(level[k]!, level[k + 1]!)));
    return next;
  };
  // Segments 100-127 (28) -> level 1 nodes 50-63 -> level 2 nodes 25-31; with node 24 given, levels 3 to 5.
  let level: Bytes[] = [...tags, ZERO_SEGMENT, ZERO_SEGMENT, ZERO_SEGMENT];
  level = pair(pair(level));
  level = pair(pair(pair([proof[0]!, ...level])));
  const over64to127 = keccak256(concat(proof[1]!, level[0]!));
  const bmt = keccak256(concat(proof[2]!, over64to127));
  return equal(keccak256(concat(spanLE(BATCH_SIZE), bmt)), root);
}
