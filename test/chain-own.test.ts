// A poster's own records without a chain: the fingerprint fold and the page checks against the contract fixture
// (whose posters' fingerprints and signed batch are computed with viem from the contract's formulas, not with this
// library), the posting call data, and the strict decoders of the views that serve a poster's records.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { encodeAbiParameters, encodeFunctionData, parseAbi, type Hex } from "viem";
import {
  H,
  accNext,
  b32,
  chunkAddress,
  concat,
  encodeRecord,
  fromHex,
  postDigest,
  recoverPost,
  signPost,
  toHex,
  u256,
  type BatchRecord,
  type Bytes,
} from "../src/index.ts";
import { AbiError, CALLS, DECODE, payloadOfCalldata, postCalldata, postForCalldata } from "../src/chain/abi.ts";
import { OWN_START, SyncError, checkOwnPage, foldOwn, type OwnFold } from "../src/chain/sync.ts";

const FIXTURE = join(dirname(fileURLToPath(import.meta.url)), "..", "contracts", "test", "fixtures", "stream.json");
const fx = JSON.parse(readFileSync(FIXTURE, "utf8"));
const seed = fromHex(fx.seed);
const payload = (k: number) => concat(...Array.from({ length: 125 }, (_, j) => H(b32(seed), u256(k), u256(j))));

interface OwnBatch {
  payloadK: number;
  poster: Hex;
  time: number;
  blockNumber: number;
  root: Hex;
  acc: Hex;
  ownCount: number;
  ownFingerprint: Hex;
}
interface OwnPoster {
  poster: Hex;
  count: number;
  indexes: number[];
  fingerprints: Hex[];
  records: Hex;
  headWord: Hex;
}
const ownBatches = fx.ownStream.batches as OwnBatch[];
const ownPosters = fx.ownStream.posters as OwnPoster[];
const STREAM_COUNT = ownBatches.length;
const recordOf = (b: OwnBatch): BatchRecord => ({
  root: chunkAddress(payload(b.payloadK)),
  poster: fromHex(b.poster),
  time: BigInt(b.time),
  blockNumber: BigInt(b.blockNumber),
});

const isKind = (kind: string) => (e: unknown) => e instanceof SyncError && e.kind === kind;
const start = (): OwnFold => ({ ...OWN_START, last: -1 });
const pageOf = (p: OwnPoster, from: number, n: number) => ({
  indexes: p.indexes.slice(from, from + n),
  records: fromHex(p.records).slice(64 * from, 64 * (from + n)),
});
const setByte = (b: Bytes, at: number, v: number) => {
  const c = b.slice();
  c[at] = v;
  return c;
};

test("own fingerprints: the library's fold gives the fixture's, batch by batch and poster by poster", () => {
  assert.ok(ownPosters.some((p) => p.count >= 7) && ownPosters.length >= 2);
  const fp = new Map<string, Bytes>();
  const count = new Map<string, number>();
  let acc: Bytes = new Uint8Array(32);
  ownBatches.forEach((b, index) => {
    const r = recordOf(b);
    assert.equal(toHex(r.root), b.root);
    acc = accNext(acc, r);
    assert.equal(toHex(acc), b.acc, `acc after batch ${index}`);
    const next = foldOwn(fp.get(b.poster) ?? OWN_START.fingerprint, index, encodeRecord(r));
    fp.set(b.poster, next);
    count.set(b.poster, (count.get(b.poster) ?? 0) + 1);
    assert.equal(toHex(next), b.ownFingerprint, `fingerprint after batch ${index}`);
    assert.equal(count.get(b.poster), b.ownCount);
  });
  for (const p of ownPosters) {
    const mine = ownBatches.map((b, i) => [b, i] as const).filter(([b]) => b.poster === p.poster);
    assert.deepEqual(mine.map(([, i]) => i), p.indexes);
    assert.deepEqual(fromHex(p.records), concat(...mine.map(([b]) => encodeRecord(recordOf(b)))));
    let f = OWN_START.fingerprint;
    p.indexes.forEach((index, k) => {
      f = foldOwn(f, BigInt(index), fromHex(p.records).slice(64 * k, 64 * k + 64));
      assert.equal(toHex(f), p.fingerprints[k]);
    });
    // headsOf's word for the poster: fingerprint then count.
    const [head] = DECODE.headsOf(fromHex(encodeAbiParameters([{ type: "bytes32[]" }], [[p.headWord]])), 1);
    assert.equal(head!.count, p.count);
    assert.equal(toHex(head!.fingerprint), p.fingerprints.at(-1));
  }
  const r = fromHex(ownPosters[0]!.records).slice(0, 64);
  assert.throws(() => foldOwn(new Uint8Array(32), 0, r));
  assert.throws(() => foldOwn(OWN_START.fingerprint, 0, r.slice(1)));
});

test("own pages: any split of a poster's records folds to its fingerprint; each batch takes the index listed with it", () => {
  for (const p of ownPosters) {
    for (const size of [1, 2, 3, 5, p.count]) {
      let at = start();
      const indexes: number[] = [];
      for (let i = 0; i < p.count; i += size) {
        const r = checkOwnPage(fromHex(p.poster), STREAM_COUNT, at, pageOf(p, i, size));
        at = r.at;
        indexes.push(...r.batches.map((b) => b.index));
        for (const b of r.batches) assert.deepEqual(b.poster, fromHex(p.poster));
      }
      assert.deepEqual(indexes, p.indexes);
      assert.equal(at.count, p.count);
      assert.equal(toHex(at.fingerprint), p.fingerprints.at(-1));
      assert.equal(at.last, p.indexes.at(-1));
    }
    // From a checkpoint (count, fingerprint) partway: the rest folds to the same end.
    const mid = Math.floor(p.count / 2);
    const from: OwnFold = { count: mid, fingerprint: mid ? fromHex(p.fingerprints[mid - 1]!) : OWN_START.fingerprint, last: -1 };
    const r = checkOwnPage(fromHex(p.poster), STREAM_COUNT, from, pageOf(p, mid, p.count - mid));
    assert.equal(toHex(r.at.fingerprint), p.fingerprints.at(-1));
  }
  const empty = checkOwnPage(fromHex(ownPosters[0]!.poster), STREAM_COUNT, start(), { indexes: [], records: new Uint8Array(0) });
  assert.deepEqual(empty, { at: start(), batches: [] });
});

test("own pages: a record out of place is refused; a page that is whole but not the poster's does not fold to it", () => {
  const p = ownPosters[0]!;
  const who = fromHex(p.poster);
  const page = pageOf(p, 0, p.count);
  const check = (pg: { indexes: number[]; records: Bytes }, at = start(), streamCount = STREAM_COUNT) => checkOwnPage(who, streamCount, at, pg);
  // Another poster's field in one record.
  const other = fromHex(ownPosters[1]!.poster);
  const swapped = page.records.slice();
  swapped.set(other, 64 * 3 + 32);
  assert.throws(() => check({ ...page, records: swapped }), isKind("own-record-out-of-place"));
  // Indexes not strictly increasing: repeated, or going back.
  const repeat = [...page.indexes];
  repeat[2] = repeat[1]!;
  assert.throws(() => check({ ...page, indexes: repeat }), isKind("own-record-out-of-place"));
  const back = [...page.indexes];
  [back[2], back[3]] = [back[3]!, back[2]!];
  assert.throws(() => check({ ...page, indexes: back }), isKind("own-record-out-of-place"));
  // Not after the last index of the page before.
  const first = check(pageOf(p, 0, 3));
  assert.throws(() => check({ indexes: [first.at.last, ...p.indexes.slice(4, 6)], records: pageOf(p, 3, 3).records }, first.at), isKind("own-record-out-of-place"));
  // At or past the stream's count at the read's block.
  assert.throws(() => check(page, start(), p.indexes.at(-1)!), isKind("own-record-out-of-place"));
  assert.doesNotThrow(() => check(page, start(), p.indexes.at(-1)! + 1));
  // Not one record per index.
  assert.throws(() => check({ ...page, records: page.records.slice(0, -64) }), isKind("own-record-out-of-place"));
  assert.throws(() => check({ ...page, indexes: page.indexes.slice(0, -1) }), isKind("own-record-out-of-place"));
  assert.throws(() => check({ ...page, records: page.records.slice(0, -1) }), isKind("own-record-out-of-place"));
  // Whole pages that keep every rule but are not the poster's batches: only the fold tells, and it does.
  const end = p.fingerprints.at(-1);
  const dropped = { indexes: [...page.indexes.slice(0, 2), ...page.indexes.slice(3)], records: concat(page.records.slice(0, 128), page.records.slice(192)) };
  assert.notEqual(toHex(check(dropped).at.fingerprint), end);
  const shifted = [...page.indexes];
  shifted[2] = shifted[2]! + 1; // 3 -> 4, still between its neighbours
  assert.ok(shifted[2]! < shifted[3]!);
  assert.notEqual(toHex(check({ ...page, indexes: shifted }).at.fingerprint), end);
  const later = setByte(page.records, 64 * 4 + 57, page.records[64 * 4 + 57]! ^ 1); // one bit of a time
  assert.notEqual(toHex(check({ ...page, records: later }).at.fingerprint), end);
  assert.equal(toHex(check(page).at.fingerprint), end);
});

test("signed post: the library's digest, signature and postFor call data are the fixture's", () => {
  const s = fx.signedPost;
  const ctx = { chainId: BigInt(s.chainId), pool: fromHex(s.stream) };
  const p = payload(s.payloadK);
  const m = { root: chunkAddress(p), deadline: BigInt(s.deadline), seq: BigInt(s.seq) };
  assert.equal(toHex(m.root), s.root);
  assert.equal(toHex(postDigest(ctx, m)), s.digest);
  const sig = signPost(ctx, fromHex(s.signerKey), m);
  assert.equal(toHex(sig), s.signature);
  assert.equal(toHex(sig.slice(0, 32)), s.r);
  assert.equal(toHex(sig.slice(32)), s.vs);
  assert.equal(toHex(recoverPost(ctx, m, sig)!), s.poster);
  const data = postForCalldata(p, fromHex(s.poster), m.deadline, m.seq, sig);
  assert.equal(toHex(data), s.calldata);
  assert.deepEqual(payloadOfCalldata(data), p);
  // Another chain is another domain: the signature is not the poster's there.
  const elsewhere = recoverPost({ ...ctx, chainId: 8453n }, m, sig);
  assert.ok(elsewhere === null || toHex(elsewhere) !== s.poster);
});

test("posting call data: the library's encoding is the ABI's, and the payload is the last 4,000 bytes of either", () => {
  const abi = parseAbi([
    "function post(bytes payload, uint48 deadline)",
    "function postFor(bytes payload, address poster, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs)",
  ]);
  const p = payload(7);
  const who = fromHex(ownPosters[1]!.poster);
  const sig = fromHex(fx.signedPost.signature);
  for (const deadline of [0, 1_800_000_600, 2 ** 48 - 1]) {
    const post = postCalldata(p, deadline);
    assert.equal(toHex(post), encodeFunctionData({ abi, functionName: "post", args: [toHex(p), deadline] }));
    assert.equal(post.length, 4 + 3 * 32 + 4000);
    assert.deepEqual(payloadOfCalldata(post), p);
    const signed = postForCalldata(p, who, deadline, 5, sig);
    const args = [toHex(p), toHex(who), deadline, 5, toHex(sig.slice(0, 32)), toHex(sig.slice(32))] as const;
    assert.equal(toHex(signed), encodeFunctionData({ abi, functionName: "postFor", args }));
    assert.equal(signed.length, 4 + 7 * 32 + 4000);
    assert.deepEqual(payloadOfCalldata(signed), p);
  }
  assert.throws(() => postCalldata(p, 2 ** 48));
  assert.throws(() => postCalldata(p.slice(1), 0));
  assert.throws(() => postForCalldata(p, who, 0, 0, sig.slice(1)));
  assert.equal(payloadOfCalldata(new Uint8Array(3999)), null);
  assert.deepEqual(payloadOfCalldata(concat(new Uint8Array(9), p)), p);
});

const enc = (types: { type: string }[], values: unknown[]) =>
  fromHex(encodeAbiParameters(types, values.map((v) => (v instanceof Uint8Array ? toHex(v) : v)) as never));
const refused = (f: () => unknown) => assert.throws(f, AbiError);
const A = ("0x" + "ab".repeat(20)) as Hex;
const B = ("0x" + "cd".repeat(20)) as Hex;

test("abi: a poster's views and their calls, canonical only", () => {
  const views = parseAbi([
    "function headOf(address) view returns (uint48, bytes26)",
    "function headsOf(address[]) view returns (bytes32[])",
    "function indexesOf(address, uint48, uint48) view returns (uint48[])",
    "function ownRecords(address, uint48, uint48) view returns (uint48[], bytes)",
    "function recordsAt(uint256[]) view returns (bytes)",
  ]);
  assert.equal(toHex(CALLS.headOf(fromHex(A))), encodeFunctionData({ abi: views, functionName: "headOf", args: [A] }));
  for (const who of [[], [A], [A, B, A]] as Hex[][]) {
    assert.equal(toHex(CALLS.headsOf(who.map((w) => fromHex(w)))), encodeFunctionData({ abi: views, functionName: "headsOf", args: [who] }));
  }
  assert.equal(toHex(CALLS.indexesOf(fromHex(A), 3, 256)), encodeFunctionData({ abi: views, functionName: "indexesOf", args: [A, 3, 256] }));
  assert.equal(toHex(CALLS.ownRecords(fromHex(B), 0, 7)), encodeFunctionData({ abi: views, functionName: "ownRecords", args: [B, 0, 7] }));
  assert.equal(toHex(CALLS.recordsAt([0, 9, 2 ** 40])), encodeFunctionData({ abi: views, functionName: "recordsAt", args: [[0n, 9n, 2n ** 40n]] }));
  assert.throws(() => CALLS.headOf(new Uint8Array(32)));
  assert.throws(() => CALLS.ownRecords(fromHex(A), 2 ** 48, 1));

  // headOf: (uint48, bytes26).
  const fp = ("0x" + "11".repeat(26)) as Hex;
  const ho = enc([{ type: "uint48" }, { type: "bytes26" }], [5, fp]);
  assert.deepEqual(DECODE.headOf(ho), { count: 5, fingerprint: fromHex(fp) });
  refused(() => DECODE.headOf(setByte(ho, 25, 1))); // count wider than 48 bits
  refused(() => DECODE.headOf(setByte(ho, 63, 1))); // dirty fingerprint padding
  refused(() => DECODE.headOf(ho.slice(0, 63)));

  // headsOf: one word per poster, fingerprint then count.
  const word = ("0x" + "22".repeat(26) + "000000000102") as Hex;
  const hs = enc([{ type: "bytes32[]" }], [[word, ("0x" + "00".repeat(32)) as Hex]]);
  assert.deepEqual(DECODE.headsOf(hs, 2), [
    { count: 0x102, fingerprint: fromHex(("0x" + "22".repeat(26)) as Hex) },
    { count: 0, fingerprint: new Uint8Array(26) },
  ]);
  refused(() => DECODE.headsOf(hs, 1)); // fewer asked than given
  refused(() => DECODE.headsOf(hs, 3));
  refused(() => DECODE.headsOf(setByte(hs, 31, 0x40), 2)); // offset
  refused(() => DECODE.headsOf(setByte(hs, 63, 1), 2)); // length says 1, the answer holds 2
  refused(() => DECODE.headsOf(new Uint8Array([...hs, ...new Uint8Array(32)]), 2));
  assert.deepEqual(DECODE.headsOf(enc([{ type: "bytes32[]" }], [[]]), 0), []);

  // indexesOf: uint48 each.
  const io = enc([{ type: "uint48[]" }], [[1, 4, 2 ** 48 - 1]]);
  assert.deepEqual(DECODE.indexesOf(io, 3), [1, 4, 2 ** 48 - 1]);
  refused(() => DECODE.indexesOf(setByte(io, 64 + 32 + 25, 1), 3)); // an index wider than 48 bits
  refused(() => DECODE.indexesOf(io, 2));
  refused(() => DECODE.indexesOf(io.slice(0, -32), 3));

  // ownRecords: (uint48[], bytes), the records exactly 64 per index.
  const recs = new Uint8Array(128).map((_, i) => (i * 5 + 3) & 0xff);
  const or = enc([{ type: "uint48[]" }, { type: "bytes" }], [[2, 9], recs]);
  assert.deepEqual(DECODE.ownRecords(or, 2), { indexes: [2, 9], records: recs });
  const none = enc([{ type: "uint48[]" }, { type: "bytes" }], [[], new Uint8Array(0)]);
  assert.deepEqual(DECODE.ownRecords(none, 0), { indexes: [], records: new Uint8Array(0) });
  refused(() => DECODE.ownRecords(or, 1));
  refused(() => DECODE.ownRecords(or, 3));
  refused(() => DECODE.ownRecords(setByte(or, 31, 0x60), 2)); // indexes offset
  refused(() => DECODE.ownRecords(setByte(or, 63, 0xc0), 2)); // records offset
  refused(() => DECODE.ownRecords(setByte(or, 64 + 32 + 25, 1), 2)); // an index wider than 48 bits
  refused(() => DECODE.ownRecords(enc([{ type: "uint48[]" }, { type: "bytes" }], [[2, 9], recs.slice(0, 64)]), 2)); // a record short
  refused(() => DECODE.ownRecords(enc([{ type: "uint48[]" }, { type: "bytes" }], [[2], recs]), 2)); // an index short
  // The records in front of the indexes: another layout of the same values, not the canonical one.
  const swappedLayout = concat(u256(0x40 + 32 + 128), u256(0x40), u256(128), recs, u256(2), u256(2), u256(9));
  refused(() => DECODE.ownRecords(swappedLayout, 2));

  // recordsAt: the same shape as records.
  const ra = enc([{ type: "bytes" }], [recs]);
  assert.deepEqual(DECODE.recordsAt(ra, 2), recs);
  refused(() => DECODE.recordsAt(ra, 1));
});
