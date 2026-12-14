import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_SIZE,
  batchRoot,
  bmtRoot,
  buildBatch,
  concat,
  entryAt,
  entryBodySegmentIndex,
  entryProof,
  entryTagSegmentIndex,
  keccak256,
  tagsOf,
  tagsProof,
  verifyEntryProof,
  verifySegmentProof,
  verifyTagsProof,
  type Bytes,
} from "../src/index.ts";
import { fillerFor } from "../scripts/lib/fixtures.ts";

const entries = Array.from({ length: 25 }, (_, i) => fillerFor(`batch-test/${i}`));
const payload = buildBatch(entries);
const root = batchRoot(payload);

/** BMT node over segments [first, first + 2^level) of a payload, from the bytes alone. */
function node(p: Bytes, level: number, first: number): Bytes {
  const data = concat(p, new Uint8Array(4096 - p.length));
  if (level === 0) return data.slice(first * 32, first * 32 + 32);
  const half = 2 ** (level - 1);
  return keccak256(concat(node(p, level - 1, first), node(p, level - 1, first + half)));
}

test("layout: the 25 bodies, then the 25 tags; entryAt gives back each entry", () => {
  assert.equal(payload.length, 4000);
  for (let i = 0; i < 25; i++) {
    const e = entries[i]!;
    assert.deepEqual(payload.slice(128 * i, 128 * i + 128), e.slice(32), `body ${i}`);
    assert.deepEqual(payload.slice(3200 + 32 * i, 3200 + 32 * i + 32), e.slice(0, 32), `tag ${i}`);
    assert.deepEqual(entryAt(payload, i), e, `entry ${i}`);
    assert.deepEqual(tagsOf(payload)[i], e.slice(0, 32));
  }
  // Segments 125-127 lie past the 4,000 bytes: the chunk's zero padding.
  for (const s of [125, 126, 127]) assert.deepEqual(node(payload, 0, s), new Uint8Array(32));
  assert.deepEqual(keccak256(concat(new Uint8Array([0xa0, 0x0f, 0, 0, 0, 0, 0, 0]), node(payload, 7, 0))), root);
  assert.deepEqual(bmtRoot(payload), node(payload, 7, 0));
});

test("layout: only 25 entries of 160 bytes make a batch; places are 0 .. 24", () => {
  assert.throws(() => buildBatch(entries.slice(0, 24)));
  assert.throws(() => buildBatch([...entries, entries[0]!]));
  assert.throws(() => buildBatch(entries.map((e, i) => (i === 3 ? e.slice(0, 159) : e))));
  assert.throws(() => buildBatch(new Array(25)));
  for (const bad of [-1, 25, 1.5, Number.NaN]) {
    assert.throws(() => entryAt(payload, bad), `entryAt ${bad}`);
    assert.throws(() => entryTagSegmentIndex(bad), `tag segment ${bad}`);
    assert.throws(() => entryBodySegmentIndex(bad), `body segment ${bad}`);
    assert.throws(() => entryProof(payload, bad), `entryProof ${bad}`);
  }
  assert.throws(() => entryAt(payload.slice(0, 3999), 0));
  assert.throws(() => tagsOf(concat(payload, new Uint8Array(1))));
  assert.throws(() => tagsProof(payload.slice(1)));
});

test("index helpers: the tag of place i is segment 100 + i, its body segments 4i .. 4i + 3", () => {
  for (let i = 0; i < 25; i++) {
    assert.equal(entryTagSegmentIndex(i), 100 + i);
    assert.equal(entryBodySegmentIndex(i), 4 * i);
    assert.deepEqual(node(payload, 0, entryTagSegmentIndex(i)), entries[i]!.slice(0, 32));
    for (let k = 0; k < 4; k++) assert.deepEqual(node(payload, 0, entryBodySegmentIndex(i) + k), entries[i]!.slice(32 + 32 * k, 64 + 32 * k));
  }
});

test("entry proof: five paths in entry byte order, for every place", () => {
  for (let i = 0; i < 25; i++) {
    const paths = entryProof(payload, i);
    assert.equal(paths.length, 5);
    assert.ok(verifyEntryProof(root, i, entries[i]!, paths), `place ${i}`);
    // Path 0 is the tag's; paths 1-4 the body's, each a plain segment proof.
    assert.ok(verifySegmentProof(root, BATCH_SIZE, 100 + i, entries[i]!.slice(0, 32), paths[0]!));
    for (let k = 0; k < 4; k++) assert.ok(verifySegmentProof(root, BATCH_SIZE, 4 * i + k, entries[i]!.slice(32 + 32 * k, 64 + 32 * k), paths[k + 1]!));
    // Another place's entry or paths do not prove this one.
    const j = (i + 1) % 25;
    assert.ok(!verifyEntryProof(root, i, entries[j]!, paths));
    assert.ok(!verifyEntryProof(root, j, entries[i]!, paths));
    assert.ok(!verifyEntryProof(root, i, entries[i]!, entryProof(payload, j)));
  }
});

test("entry proof: every byte of the entry is bound; malformed proofs are refused, never thrown", () => {
  const i = 11;
  const e = entries[i]!;
  const paths = entryProof(payload, i);
  for (let byte = 0; byte < 160; byte += 7) {
    const m = e.slice();
    m[byte] = m[byte]! ^ 1;
    assert.ok(!verifyEntryProof(root, i, m, paths), `byte ${byte}`);
  }
  const holed = paths.slice();
  delete holed[2];
  const bad: [string, unknown, unknown, unknown, unknown][] = [
    ["four paths", root, i, e, paths.slice(0, 4)],
    ["six paths", root, i, e, [...paths, paths[0]]],
    ["a hole", root, i, e, holed],
    ["five holes", root, i, e, new Array(5)],
    ["the tag path last", root, i, e, [...paths.slice(1), paths[0]]],
    ["a path of six", root, i, e, paths.map((p, k) => (k === 3 ? p.slice(1) : p))],
    ["a 31-byte sibling", root, i, e, paths.map((p, k) => (k === 4 ? p.map((s, j) => (j === 6 ? s.slice(1) : s)) : p))],
    ["a null sibling", root, i, e, paths.map((p, k) => (k === 0 ? p.map((s, j) => (j === 0 ? null : s)) : p))],
    ["paths not an array", root, i, e, "paths"],
    ["entry not bytes", root, i, Array.from(e), paths],
    ["a 161-byte entry", root, i, concat(e, new Uint8Array(1)), paths],
    ["a root that is not bytes", null, i, e, paths],
    ["a 33-byte root", concat(root, new Uint8Array(1)), i, e, paths],
    ["place 25", root, 25, e, paths],
    ["place 1.5", root, 1.5, e, paths],
    ["place as a string", root, "11", e, paths],
  ];
  for (const [name, r, place, entry, ps] of bad) {
    assert.equal(verifyEntryProof(r as Bytes, place as number, entry as Bytes, ps as Bytes[][]), false, name);
  }
});

test("tags proof: three nodes, over segments 96-99, 64-95 and 0-63", () => {
  const proof = tagsProof(payload);
  assert.deepEqual(proof, [node(payload, 2, 96), node(payload, 5, 64), node(payload, 6, 0)]);
  assert.ok(verifyTagsProof(root, tagsOf(payload), proof));
  // The zero batch, and batches that differ only outside the tags (the proof changes, the tags do not).
  const zero = new Uint8Array(BATCH_SIZE);
  assert.ok(verifyTagsProof(batchRoot(zero), tagsOf(zero), tagsProof(zero)));
  const otherBodies = buildBatch(entries.map((e, i) => concat(e.slice(0, 32), fillerFor(`batch-test/other-body/${i}`).slice(0, 128))));
  assert.deepEqual(tagsOf(otherBodies), tagsOf(payload));
  assert.ok(verifyTagsProof(batchRoot(otherBodies), tagsOf(payload), tagsProof(otherBodies)));
  assert.ok(!verifyTagsProof(batchRoot(otherBodies), tagsOf(payload), proof), "this batch's bodies under the other's root");
});

test("tags proof: every tag and every proof node is bound; malformed input is refused, never thrown", () => {
  const tags = tagsOf(payload);
  const proof = tagsProof(payload);
  for (let i = 0; i < 25; i++) {
    for (const byte of [0, 17, 31]) {
      const t = tags.map((x) => x.slice());
      t[i]![byte] = t[i]![byte]! ^ 1;
      assert.ok(!verifyTagsProof(root, t, proof), `tag ${i} byte ${byte}`);
    }
  }
  for (let k = 0; k < 3; k++) {
    const p = proof.map((x) => x.slice());
    p[k]![5] = p[k]![5]! ^ 0x10;
    assert.ok(!verifyTagsProof(root, tags, p), `proof node ${k}`);
  }
  const holedTags = tags.slice();
  delete holedTags[24];
  const holedProof = proof.slice();
  delete holedProof[1];
  const bad: [string, unknown, unknown, unknown][] = [
    ["tags 1 and 2 swapped", root, [tags[0], tags[2], tags[1], ...tags.slice(3)], proof],
    ["24 tags", root, tags.slice(0, 24), proof],
    ["26 tags, the last a zero segment", root, [...tags, new Uint8Array(32)], proof],
    ["a hole among the tags", root, holedTags, proof],
    ["25 holes", root, new Array(25), proof],
    ["a 31-byte tag", root, tags.map((t, i) => (i === 9 ? t.slice(1) : t)), proof],
    ["a tag that is not bytes", root, tags.map((t, i) => (i === 9 ? Array.from(t) : t)), proof],
    ["tags not an array", root, payload, proof],
    ["proof reversed", root, tags, proof.slice().reverse()],
    ["two nodes", root, tags, proof.slice(0, 2)],
    ["four nodes", root, tags, [...proof, proof[0]]],
    ["a hole in the proof", root, tags, holedProof],
    ["a null node", root, tags, [proof[0], null, proof[2]]],
    ["a 33-byte node", root, tags, [proof[0], proof[1], concat(proof[2]!, new Uint8Array(1))]],
    ["proof not an array", root, tags, proof[0]],
    ["a root that is not bytes", "root", tags, proof],
    ["a 31-byte root", root.slice(1), tags, proof],
    ["the BMT root in place of the chunk address", bmtRoot(payload), tags, proof],
  ];
  for (const [name, r, t, p] of bad) assert.equal(verifyTagsProof(r as Bytes, t as Bytes[], p as Bytes[]), false, name);
});
