import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DOM,
  H,
  addr,
  b32,
  checkClassTable,
  classOfSlot,
  classRoot,
  concat,
  decodeClassTable,
  encodeClassTable,
  u32,
  type ClassRange,
} from "../src/index.ts";
import { testAddress, testBytes32 } from "../scripts/lib/fixtures.ts";

const R = (id: number, firstSlot: number, slotCount: number): ClassRange => ({ id, firstSlot, slotCount });
const MAX = 0xffffffff;
const ek = testBytes32("classes-test/event");
const BOOK = testAddress("classes-test/seat-book");
const OTHER_BOOK = testAddress("classes-test/seat-book-2");
const NO_BOOK = new Uint8Array(20);

test("class table: three words a class, in the order given; decode is its exact inverse", () => {
  const table = [R(1, 0, 60), R(2, 60, 30), R(MAX, 95, 5)];
  const bytes = encodeClassTable(table);
  assert.equal(bytes.length, 3 * 96);
  assert.deepEqual(bytes, concat(...table.flatMap((c) => [u32(c.id), u32(c.firstSlot), u32(c.slotCount)])));
  assert.deepEqual(decodeClassTable(bytes), table);
  assert.deepEqual(encodeClassTable([]), new Uint8Array(0));
  assert.deepEqual(decodeClassTable(new Uint8Array(0)), []);
  // Encoding refuses values that are not uint32 instead of truncating them.
  assert.throws(() => encodeClassTable([R(2 ** 32, 0, 1)]));
  assert.throws(() => encodeClassTable([R(1, -1, 1)]));
});

test("class table decode: null unless every word is a clean uint32 and the length is whole classes", () => {
  const bytes = encodeClassTable([R(1, 0, 60), R(2, 60, 30)]);
  for (const len of [1, 32, 95, 97, 160, 191, 193]) {
    const b = new Uint8Array(len);
    assert.equal(decodeClassTable(b), null, `length ${len}`);
  }
  assert.equal(decodeClassTable(concat(bytes, new Uint8Array(32))), null, "a trailing word");
  // Every bit above the low 32 of every word, one at a time.
  for (let word = 0; word < 6; word++) {
    for (let byte = 0; byte < 28; byte++) {
      const b = bytes.slice();
      b[word * 32 + byte] = 1;
      assert.equal(decodeClassTable(b), null, `word ${word} byte ${byte}`);
    }
    const low = bytes.slice();
    low[word * 32 + 28] = 0xff;
    assert.notEqual(decodeClassTable(low), null, `word ${word}: the top byte of the uint32 is allowed`);
  }
  // No other rule: a table that breaks every check still decodes.
  assert.deepEqual(decodeClassTable(encodeClassTable([R(2, 5, 0), R(1, 0, MAX)])), [R(2, 5, 0), R(1, 0, MAX)]);
});

test("check: each rule passes and fails", () => {
  const ok = (classes: ClassRange[], N = 100) => assert.equal(checkClassTable(classes, N), null, JSON.stringify(classes));
  const bad = (classes: ClassRange[], reason: string, N = 100) => assert.equal(checkClassTable(classes, N), reason, JSON.stringify(classes));
  ok([]);
  ok([R(1, 0, 100)]);
  ok([R(1, 0, 50), R(2, 50, 50)], 100); // adjacent ranges share no slot
  ok([R(1, 50, 50), R(2, 0, 50)]); // ranges need not follow id order
  ok([R(1, 10, 10), R(9, 80, 1)]); // slots in no range are allowed
  ok([R(0, 0, 1), R(MAX, 1, MAX - 1)], MAX);
  bad([R(1, 0, 10), R(1, 10, 10)], "class ids not ascending");
  bad([R(2, 0, 10), R(1, 10, 10)], "class ids not ascending");
  bad([R(1, 0, 10), R(3, 10, 10), R(2, 20, 10)], "class ids not ascending");
  bad([R(1, 0, 0)], "class slotCount is 0");
  bad([R(1, 50, 51)], "class range past N");
  ok([R(1, 50, 50)]);
  bad([R(1, MAX, 2)], "class range past N"); // no wrap at 2^32
  bad([R(1, MAX, 1)], "class range past N", MAX);
  bad([R(1, 0, 10), R(2, 9, 5)], "class ranges overlap");
  bad([R(1, 50, 10), R(2, 0, 51)], "class ranges overlap");
  bad([R(1, 0, 10), R(2, 0, 10)], "class ranges overlap");
  bad([R(1, 0, 100), R(2, 10, 5)], "class ranges overlap");
  bad([R(1, 0, 10), R(2, 20, 10), R(3, 25, 1)], "class ranges overlap");
  bad([R(1, 30, 10), R(2, 0, 10), R(3, 39, 2)], "class ranges overlap");
});

test("check: the rules run in order, each over the whole table before the next", () => {
  // Every pair of rules, with the later rule broken by an EARLIER class than the earlier rule.
  assert.equal(checkClassTable([R(5, 0, 0), R(4, 10, 1)], 100), "class ids not ascending");
  assert.equal(checkClassTable([R(5, 99, 2), R(4, 0, 1)], 100), "class ids not ascending");
  assert.equal(checkClassTable([R(5, 0, 10), R(6, 5, 10), R(4, 50, 1)], 100), "class ids not ascending");
  assert.equal(checkClassTable([R(1, 99, 2), R(2, 0, 0)], 100), "class slotCount is 0");
  assert.equal(checkClassTable([R(1, 0, 10), R(2, 5, 10), R(3, 20, 0)], 100), "class slotCount is 0");
  assert.equal(checkClassTable([R(1, 0, 10), R(2, 5, 10), R(3, 95, 10)], 100), "class range past N");
});

test("check and root: N is 1 .. 2^32 - 1; anything else is a caller's error", () => {
  for (const N of [0, -1, 1.5, 2 ** 32, Number.NaN]) {
    assert.throws(() => checkClassTable([], N), /N out of range/, `N = ${N}`);
    assert.throws(() => classRoot(ek, N, BOOK, []), /N out of range/, `N = ${N}`);
  }
  assert.doesNotThrow(() => classRoot(ek, 1, BOOK, []));
  assert.doesNotThrow(() => classRoot(ek, MAX, BOOK, []));
  assert.throws(() => checkClassTable([R(1.5, 0, 1)], 10));
  assert.throws(() => checkClassTable([R(1, -1, 1)], 10));
});

test("root: H over DOM_class-root, eventKey, N, the seat book's word and the table's words; every input moves it", () => {
  const table = [R(1, 0, 60), R(2, 60, 30)];
  const words = table.flatMap((c) => [u32(c.id), u32(c.firstSlot), u32(c.slotCount)]);
  const want = H(DOM.classRoot, b32(ek), u32(100), addr(BOOK), ...words);
  assert.deepEqual(classRoot(ek, 100, BOOK, table), want);
  assert.deepEqual(classRoot(ek, 100, BOOK, []), H(DOM.classRoot, b32(ek), u32(100), addr(BOOK)));
  assert.deepEqual(classRoot(ek, 100, NO_BOOK, table), H(DOM.classRoot, b32(ek), u32(100), new Uint8Array(32), ...words));
  const roots = [
    classRoot(ek, 100, BOOK, table),
    classRoot(ek, 100, OTHER_BOOK, table),
    classRoot(ek, 100, NO_BOOK, table),
    classRoot(ek, 101, BOOK, table),
    classRoot(testBytes32("classes-test/other"), 100, BOOK, table),
    classRoot(ek, 100, BOOK, [R(1, 0, 60), R(2, 60, 31)]),
    classRoot(ek, 100, BOOK, [R(1, 0, 60), R(3, 60, 30)]),
    classRoot(ek, 100, BOOK, [R(1, 1, 59), R(2, 60, 30)]),
    classRoot(ek, 100, BOOK, table.slice().reverse()),
    classRoot(ek, 100, BOOK, table.slice(0, 1)),
    classRoot(ek, 100, BOOK, []),
  ];
  assert.equal(new Set(roots.map((r) => Buffer.from(r).toString("hex"))).size, roots.length);
  assert.throws(() => classRoot(new Uint8Array(31), 100, BOOK, table));
  for (const bad of [0, 19, 21, 32]) assert.throws(() => classRoot(ek, 100, new Uint8Array(bad), table), /seatBook/, `${bad} bytes`);
});

test("class of a slot: the range that holds it, or none", () => {
  const table = [R(1, 0, 60), R(2, 60, 30), R(7, 95, 5)];
  const id = (slot: number) => classOfSlot(table, slot)?.id ?? null;
  assert.equal(id(0), 1);
  assert.equal(id(59), 1);
  assert.equal(id(60), 2);
  assert.equal(id(89), 2);
  assert.equal(id(90), null);
  assert.equal(id(94), null);
  assert.equal(id(95), 7);
  assert.equal(id(99), 7);
  assert.equal(id(100), null);
  assert.equal(classOfSlot([], 0), undefined);
  assert.equal(classOfSlot([R(1, MAX - 1, 1)], MAX - 1)?.id, 1);
  assert.equal(classOfSlot([R(1, MAX - 1, 1)], MAX), undefined);
});
