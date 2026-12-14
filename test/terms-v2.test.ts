import { test } from "node:test";
import assert from "node:assert/strict";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  CLAIM_KEY_X25519,
  PAY_MODE,
  POSTER_KIND_PLAIN,
  X25519_SMALL_ORDER_U,
  bytesToBigInt,
  checkTermsV2,
  classRoot,
  classTableOf,
  concat,
  decodeTermsV2Canonical,
  emptyTermsV2,
  encodeTerms,
  encodeTermsV2,
  uintBE,
  type Bytes,
  type TermsV2,
  type TermsV2Class,
} from "../src/index.ts";
import { testAddress, testBytes32, testKey } from "../scripts/lib/fixtures.ts";
import { baseTerms } from "../scripts/lib/build.ts";

const N = 100;
const ek = testBytes32("terms-v2-test/event");
const U64 = (1n << 64n) - 1n;
const claimPublic = x25519.getPublicKey(testBytes32("terms-v2-test/claim-secret"));
const claimKey = concat(new Uint8Array([CLAIM_KEY_X25519]), claimPublic);
const cls = (id: number, payMode: number, firstSlot: number, slotCount: number, moveMode = 2, maxMoves = 3): TermsV2Class => ({
  id,
  moveMode,
  maxMoves,
  payMode,
  firstSlot,
  slotCount,
});
const addr = (label: string) => testAddress(`terms-v2-test/${label}`);
const witness = (label: string, firstSlot: number, slotCount: number, notAfter = 1n) => ({ key: testKey(label).addr, notAfter, firstSlot, slotCount });
const poster = (label: string, kind = POSTER_KIND_PLAIN) => ({ kind, key: addr(`poster/${label}`) });
const delegate = (scopes: number) => ({ key: testKey("delegate").addr, scopes, notAfter: 1n });

const typical: TermsV2 = {
  schema: 2,
  classes: [cls(1, 1, 0, 60), cls(2, 1, 60, 30, 1, 0), cls(3, 2, 90, 10, 0, 0)],
  transferCutoff: 1_800_000_000n,
  witnesses: [witness("witness", 0, 90)],
  delegates: [delegate(3)],
  posters: [poster("a")],
  claimKey,
  seatBook: addr("seat-book"),
  modules: [],
  orderKey: new Uint8Array(0),
  metaRef: testBytes32("terms-v2-test/meta"),
};
const full: TermsV2 = {
  ...typical,
  classes: [cls(1, 1, 0, 40, 2, 65535), cls(7, 2, 40, 40, 1, 0), cls(0xffffffff, 255, 80, 20, 0, 0)],
  transferCutoff: U64,
  witnesses: [witness("witness", 0, 60, U64), witness("witness-2", 60, 40, 0n)],
  delegates: [delegate(1), { key: testKey("delegate-2").addr, scopes: 2, notAfter: U64 }],
  posters: [poster("a"), poster("b"), poster("c")],
  modules: [addr("module-1"), addr("module-2")],
  orderKey: concat(testBytes32("terms-v2-test/order-key"), new Uint8Array([0xab])),
};

const rootOf = (t: TermsV2, seatBook = t.seatBook) => classRoot(ek, N, seatBook, classTableOf(t));
/** [verdict, reason] or ["valid", unsupportedClasses], against the terms' own class root unless one is given. */
function judge(t: TermsV2 | Bytes, root?: Bytes): [string, string | number[]] {
  const bytes = t instanceof Uint8Array ? t : encodeTermsV2(t);
  const r = checkTermsV2(bytes, N, ek, root ?? (t instanceof Uint8Array ? rootOf(typical) : rootOf(t)));
  return r.verdict === "valid" ? [r.verdict, r.unsupportedClasses] : [r.verdict, r.reason];
}
const NC = ["invalid", "not the canonical TermsV2 encoding"];

/** Byte position of head word w (byte `byte` of it). */
const head = (w: number, byte = 0) => 32 + 32 * w + byte;
/** Byte position of the tail head word w points at (its length word). */
const tail = (b: Bytes, w: number) => 32 + Number(bytesToBigInt(b.slice(head(w), head(w) + 32)));
function addToWord(b: Bytes, pos: number, delta: bigint): Bytes {
  const x = b.slice();
  x.set(uintBE(bytesToBigInt(x.slice(pos, pos + 32)) + delta, 32), pos);
  return x;
}
function setByte(b: Bytes, pos: number, v: number): Bytes {
  const x = b.slice();
  x[pos] = v;
  return x;
}

test("encode: one argument (offset word 0x20), an 11-word head, the tails in field order with no gaps", () => {
  const b = encodeTermsV2(full);
  assert.equal(bytesToBigInt(b.slice(0, 32)), 0x20n);
  assert.equal(bytesToBigInt(b.slice(head(0), head(0) + 32)), 2n);
  const tails = [1, 3, 4, 5, 6, 8, 9].map((w) => tail(b, w));
  assert.equal(tails[0], 32 + 11 * 32, "classes start right after the head");
  for (let k = 1; k < tails.length; k++) assert.ok(tails[k]! > tails[k - 1]!, "tails in field order");
  // classes: 3 x 6 words; witnesses: 2 x 4; delegates: 2 x 3; posters: 3 x 2; claimKey: 33 bytes in 2 words;
  // modules: 2 words; orderKey: 33 bytes in 2 words. Each with its length word.
  const sizes = [1 + 18, 1 + 8, 1 + 6, 1 + 6, 1 + 2, 1 + 2, 1 + 2].map((w) => w * 32);
  for (let k = 1; k < tails.length; k++) assert.equal(tails[k]! - tails[k - 1]!, sizes[k - 1], `tail ${k}`);
  assert.equal(b.length - tails[6]!, sizes[6]);
  assert.deepEqual(b.slice(head(7) + 12, head(7) + 32), full.seatBook);
  assert.deepEqual(b.slice(head(10), head(10) + 32), full.metaRef);
});

test("round trips: decode(encode(t)) = t and encode(decode(b)) = b", () => {
  for (const t of [typical, full, emptyTermsV2(), { ...full, claimKey: new Uint8Array(0), orderKey: testBytes32("x") }]) {
    const b = encodeTermsV2(t);
    const back = decodeTermsV2Canonical(b);
    assert.deepEqual(back, t);
    assert.deepEqual(encodeTermsV2(back!), b);
  }
  // A claim key of any length round trips; whether it is VALID is checkTermsV2's business.
  for (const len of [0, 1, 31, 32, 33, 34, 64, 65]) {
    const t = { ...typical, claimKey: new Uint8Array(len).fill(1) };
    assert.deepEqual(decodeTermsV2Canonical(encodeTermsV2(t)), t, `claim key of ${len} bytes`);
  }
});

test("encode refuses values that do not fit their ABI type", () => {
  const bad: Partial<TermsV2>[] = [
    { schema: 65536 },
    { transferCutoff: 1n << 64n },
    { classes: [cls(2 ** 32, 1, 0, 1)] },
    { classes: [cls(1, 256, 0, 1)] },
    { classes: [cls(1, 1, 0, 1, 256)] },
    { classes: [cls(1, 1, 0, 1, 2, 65536)] },
    { witnesses: [{ ...witness("witness", 0, 1), notAfter: -1n }] },
    { posters: [{ kind: 256, key: addr("p") }] },
    { posters: [{ kind: 0, key: new Uint8Array(19) }] },
    { seatBook: new Uint8Array(32) },
    { metaRef: new Uint8Array(20) },
    { modules: [new Uint8Array(21)] },
  ];
  for (const over of bad) assert.throws(() => encodeTermsV2({ ...typical, ...over }), JSON.stringify(Object.keys(over)));
});

test("strict decode: each kind of non-canonical detail is refused", () => {
  const b = encodeTermsV2(full);
  const cases: [string, Bytes][] = [
    ["empty", new Uint8Array(0)],
    ["the head only", b.slice(0, 32 + 11 * 32)],
    ["shorter than the head", b.slice(0, 32 + 10 * 32)],
    ["first word 0x40", setByte(b, 31, 0x40)],
    ["first word 0x20 plus 2^255", setByte(b, 0, 0x80)],
    ["a trailing byte", concat(b, new Uint8Array(1))],
    ["a trailing word", concat(b, new Uint8Array(32))],
    ["a byte short", b.slice(0, b.length - 1)],
    ["a word short", b.slice(0, b.length - 32)],
  ];
  // Offsets: every dynamic field, one word on, one word back, one byte on.
  for (const w of [1, 3, 4, 5, 6, 8, 9]) {
    cases.push([`offset ${w} + 32`, addToWord(b, head(w), 32n)]);
    cases.push([`offset ${w} - 32`, addToWord(b, head(w), -32n)]);
    cases.push([`offset ${w} + 1`, addToWord(b, head(w), 1n)]);
    cases.push([`offset ${w} high byte`, setByte(b, head(w), 1)]);
  }
  // Dirty high bits: one bit above each static field's type.
  const c0 = tail(b, 1) + 32;
  const w0 = tail(b, 3) + 32;
  const d0 = tail(b, 4) + 32;
  const p0 = tail(b, 5) + 32;
  const highBits: [string, number][] = [
    ["schema bit 16", head(0, 29)],
    ["transferCutoff bit 64", head(2, 23)],
    ["seatBook high byte", head(7, 11)],
    ["class id bit 32", c0 + 27],
    ["class moveMode bit 8", c0 + 32 + 30],
    ["class maxMoves bit 16", c0 + 64 + 29],
    ["class payMode bit 8", c0 + 96 + 30],
    ["class firstSlot bit 32", c0 + 128 + 27],
    ["class slotCount bit 32", c0 + 160 + 27],
    ["last class slotCount bit 32", c0 + 2 * 192 + 160 + 27],
    ["witness key high byte", w0 + 11],
    ["witness notAfter bit 64", w0 + 32 + 23],
    ["witness firstSlot bit 32", w0 + 64 + 27],
    ["witness slotCount bit 32", w0 + 96 + 27],
    ["delegate key high byte", d0 + 0],
    ["delegate scopes bit 8", d0 + 32 + 30],
    ["delegate notAfter bit 64", d0 + 64 + 23],
    ["poster kind bit 8", p0 + 30],
    ["poster key high byte", p0 + 32 + 11],
    ["module high byte", tail(b, 8) + 32 + 5],
  ];
  for (const [name, pos] of highBits) cases.push([name, setByte(b, pos, b[pos]! | 1)]);
  // Padding of the two byte strings (each holds 33 bytes in 64).
  cases.push(["claimKey dirty padding (first byte)", setByte(b, tail(b, 6) + 32 + 33, 1)]);
  cases.push(["claimKey dirty padding (last byte)", setByte(b, tail(b, 6) + 32 + 63, 1)]);
  cases.push(["orderKey dirty padding", setByte(b, b.length - 1, 1)]);
  // Length words.
  cases.push(["claimKey length - 1 (a key byte lands in the padding)", addToWord(b, tail(b, 6), -1n)]);
  cases.push(["claimKey length + 32", addToWord(b, tail(b, 6), 32n)]);
  cases.push(["claimKey length 2^255", setByte(b, tail(b, 6), 0x80)]);
  cases.push(["orderKey length + 32", addToWord(b, tail(b, 9), 32n)]);
  cases.push(["orderKey length - 1", addToWord(b, tail(b, 9), -1n)]);
  for (const w of [1, 3, 4, 5, 8]) {
    cases.push([`array ${w} length + 1`, addToWord(b, tail(b, w), 1n)]);
    cases.push([`array ${w} length - 1`, addToWord(b, tail(b, w), -1n)]);
    cases.push([`array ${w} length 2^200`, setByte(b, tail(b, w) + 6, 1)]);
  }
  for (const [name, bytes] of cases) assert.equal(decodeTermsV2Canonical(bytes), null, name);
  // The schema word's high bits make the schema another number: unsupported, not malformed.
  assert.deepEqual(judge(setByte(b, head(0, 29), 1)), ["unsupported", "schema is not 2"]);
});

test("strict decode: any one changed byte either is refused or is exactly the canonical encoding of what it decodes to", () => {
  const b = encodeTermsV2(full);
  let refused = 0;
  let decoded = 0;
  for (let i = 0; i < b.length; i++) {
    for (const mask of [0x01, 0x80]) {
      const m = setByte(b, i, b[i]! ^ mask);
      const t = decodeTermsV2Canonical(m);
      if (t === null) refused++;
      else {
        decoded++;
        assert.deepEqual(encodeTermsV2(t), m, `byte ${i} mask ${mask}`);
      }
    }
  }
  assert.ok(refused > 500 && decoded > 500, `refused ${refused}, decoded ${decoded}`);
});

test("check: valid, and which classes a schema-2 reader does not support", () => {
  assert.deepEqual(judge(typical), ["valid", []]);
  assert.deepEqual(judge(full), ["valid", [0xffffffff]]);
  assert.deepEqual(judge(emptyTermsV2()), ["valid", []]);
  const mixed = { ...typical, classes: [cls(1, 0, 0, 10), cls(2, 1, 10, 10), cls(3, 2, 20, 10), cls(4, 3, 30, 10), cls(9, 255, 40, 1)] };
  assert.deepEqual(judge(mixed), ["valid", [1, 4, 9]]);
  // Each paying-class requirement holds only when such a class exists.
  assert.deepEqual(judge({ ...typical, classes: [cls(1, 0, 0, 10)], claimKey: new Uint8Array(0), seatBook: new Uint8Array(20) }), ["valid", [1]]);
  assert.deepEqual(judge({ ...typical, classes: [cls(1, 1, 0, 10)], seatBook: new Uint8Array(20) }), ["valid", []]);
  assert.deepEqual(judge({ ...typical, posters: [] }), ["valid", []]);
  assert.deepEqual(judge({ ...typical, witnesses: [witness("witness", 0, 100), witness("witness-2", 50, 50)] }), ["valid", []]);
  assert.deepEqual(judge({ ...typical, delegates: [delegate(0), delegate(3)] }), ["valid", []]);
  const verdict = checkTermsV2(encodeTermsV2(typical), N, ek, rootOf(typical));
  assert.equal(verdict.verdict, "valid");
  if (verdict.verdict === "valid") assert.deepEqual(verdict.terms, typical);
  assert.equal(verdict.schema, 2n);
});

test("check: every unsupported reason", () => {
  assert.deepEqual(judge({ ...typical, schema: 1 }), ["unsupported", "schema is not 2"]);
  assert.deepEqual(judge({ ...typical, schema: 3 }), ["unsupported", "schema is not 2"]);
  assert.deepEqual(judge(encodeTerms(baseTerms(N))), ["unsupported", "schema is not 2"]);
  assert.deepEqual(judge(new Uint8Array(0)), ["unsupported", "schema is not 2"]);
  for (const type of [0x00, 0x02, 0xff]) {
    assert.deepEqual(judge({ ...typical, claimKey: concat(new Uint8Array([type]), claimPublic) }), ["unsupported", "claim key type"]);
    assert.deepEqual(judge({ ...typical, claimKey: new Uint8Array([type]) }), ["unsupported", "claim key type"]);
  }
  assert.deepEqual(judge({ ...typical, posters: [poster("a", 1)] }), ["unsupported", "poster kind"]);
  assert.deepEqual(judge({ ...typical, posters: [poster("a"), poster("b", 255)] }), ["unsupported", "poster kind"]);
});

test("check: every invalid reason, each failing alone", () => {
  const small = (u: bigint) => {
    const key = new Uint8Array(32);
    for (let k = 0; k < 32; k++) key[k] = Number((u >> BigInt(8 * k)) & 0xffn);
    return { ...typical, claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), key) };
  };
  const cases: [string, TermsV2 | Bytes, Bytes | undefined, string][] = [
    ["truncated", encodeTermsV2(typical).slice(0, -32), undefined, NC[1]!],
    ["ids equal", { ...typical, classes: [cls(1, 1, 0, 10), cls(1, 1, 10, 10)] }, undefined, "class ids not ascending"],
    ["ids descending", { ...typical, classes: [cls(2, 1, 0, 10), cls(1, 1, 10, 10)] }, undefined, "class ids not ascending"],
    ["moveMode 3", { ...typical, classes: [cls(1, 1, 0, 10, 3)] }, undefined, "moveMode above 2"],
    ["class slotCount 0", { ...typical, classes: [cls(1, 1, 0, 0)] }, undefined, "class slotCount is 0"],
    ["class past N", { ...typical, classes: [cls(1, 1, 50, 51)] }, undefined, "class range past N"],
    ["classes overlap", { ...typical, classes: [cls(1, 1, 0, 10), cls(2, 1, 9, 10)] }, undefined, "class ranges overlap"],
    ["root of another table", { ...typical, classes: [cls(1, 1, 0, 61), cls(2, 1, 61, 29), cls(3, 2, 90, 10)] }, rootOf(typical), "class root"],
    ["root of another event", typical, classRoot(testBytes32("terms-v2-test/other"), N, typical.seatBook, classTableOf(typical)), "class root"],
    ["root of another N", typical, classRoot(ek, N + 1, typical.seatBook, classTableOf(typical)), "class root"],
    ["root of another seat book", typical, rootOf(typical, addr("other-seat-book")), "class root"],
    ["root made with no seat book", typical, rootOf(typical, new Uint8Array(20)), "class root"],
    ["root made with a seat book, version names none", { ...typical, classes: [cls(1, 1, 0, 100)], seatBook: new Uint8Array(20) }, rootOf(typical), "class root"],
    ["root 31 bytes", typical, rootOf(typical).slice(0, 31), "class root"],
    ["witness slotCount 0", { ...typical, witnesses: [witness("witness", 0, 0)] }, undefined, "witness slotCount is 0"],
    ["witness past N", { ...typical, witnesses: [witness("witness", 50, 51)] }, undefined, "witness range past N"],
    ["witness wraps", { ...typical, witnesses: [witness("witness", 0xffffffff, 2)] }, undefined, "witness range past N"],
    ["delegate bit 2", { ...typical, delegates: [delegate(4)] }, undefined, "delegate scopes reserved bits"],
    ["delegate bit 7", { ...typical, delegates: [delegate(0x80)] }, undefined, "delegate scopes reserved bits"],
    ["poster repeated", { ...typical, posters: [poster("a"), poster("b"), poster("a")] }, undefined, "poster key repeated"],
    ["claim key 1 byte", { ...typical, claimKey: new Uint8Array([1]) }, undefined, "claim key length"],
    ["claim key 32 bytes", { ...typical, claimKey: claimKey.slice(0, 32) }, undefined, "claim key length"],
    ["claim key 34 bytes", { ...typical, claimKey: concat(claimKey, new Uint8Array(1)) }, undefined, "claim key length"],
    ["no claim key, payMode 1", { ...typical, claimKey: new Uint8Array(0), classes: [cls(1, 1, 0, 10)] }, undefined, "no claim key"],
    ["no claim key, payMode 2", { ...typical, claimKey: new Uint8Array(0), classes: [cls(1, 2, 0, 10)] }, undefined, "no claim key"],
    ["no seat book", { ...typical, seatBook: new Uint8Array(20) }, undefined, "no seat book"],
  ];
  for (const u of X25519_SMALL_ORDER_U) cases.push([`small order u = ${u}`, small(u), undefined, "claim key of small order"]);
  cases.push(["small order, u = p + 1", small((1n << 255n) - 18n), undefined, "claim key of small order"]);
  cases.push(["small order, bit 255 set", small(X25519_SMALL_ORDER_U[4]! | (1n << 255n)), undefined, "claim key of small order"]);
  for (const [name, t, root, reason] of cases) assert.deepEqual(judge(t, root), ["invalid", reason], name);
  // Each of those rules passes on the terms it was broken from.
  assert.deepEqual(judge(typical), ["valid", []]);
});

test("check: the order of the checks is part of the rule", () => {
  const ids = [cls(2, 1, 0, 10), cls(1, 1, 10, 10)];
  // Unsupported beats invalid, and the schema beats the encoding.
  assert.deepEqual(judge(concat(encodeTermsV2({ ...typical, schema: 1 }), new Uint8Array(1))), ["unsupported", "schema is not 2"]);
  assert.deepEqual(judge({ ...typical, schema: 3, classes: ids }), ["unsupported", "schema is not 2"]);
  assert.deepEqual(judge({ ...typical, claimKey: new Uint8Array([2]), classes: ids }), ["unsupported", "claim key type"]);
  assert.deepEqual(judge({ ...typical, posters: [poster("a", 1)], classes: ids }), ["unsupported", "poster kind"]);
  assert.deepEqual(judge({ ...typical, posters: [poster("a", 1), poster("a")] }), ["unsupported", "poster kind"]);
  assert.deepEqual(judge({ ...typical, posters: [poster("a", 1)] }, new Uint8Array(32)), ["unsupported", "poster kind"]);
  assert.deepEqual(judge({ ...typical, claimKey: new Uint8Array([2]), posters: [poster("a", 1)] }), ["unsupported", "claim key type"]);
  // Of two invalid rules, the earlier one; each pair of neighbours in the list.
  const pairs: [string, TermsV2, Bytes | undefined, string][] = [
    ["ids before moveMode", { ...typical, classes: [cls(2, 1, 0, 10, 3), cls(1, 1, 10, 10)] }, undefined, "class ids not ascending"],
    ["moveMode before the table", { ...typical, classes: [cls(1, 1, 0, 0, 3)] }, undefined, "moveMode above 2"],
    ["the table before the root", { ...typical, classes: [cls(1, 1, 0, 0)] }, rootOf(typical), "class slotCount is 0"],
    ["the root before witnesses", { ...typical, witnesses: [witness("witness", 0, 0)] }, new Uint8Array(32), "class root"],
    ["witness count before witness range", { ...typical, witnesses: [witness("witness", 99, 2), witness("witness-2", 0, 0)] }, undefined, "witness slotCount is 0"],
    ["witness range before delegates", { ...typical, witnesses: [witness("witness", 99, 2)], delegates: [delegate(4)] }, undefined, "witness range past N"],
    ["delegates before posters", { ...typical, delegates: [delegate(4)], posters: [poster("a"), poster("a")] }, undefined, "delegate scopes reserved bits"],
    ["posters before claim key length", { ...typical, posters: [poster("a"), poster("a")], claimKey: new Uint8Array([1]) }, undefined, "poster key repeated"],
    ["claim key length before no seat book", { ...typical, claimKey: new Uint8Array([1]), seatBook: new Uint8Array(20) }, undefined, "claim key length"],
    ["small order before no seat book", { ...typical, claimKey: concat(new Uint8Array([1]), new Uint8Array(32)), seatBook: new Uint8Array(20) }, undefined, "claim key of small order"],
    ["no claim key before no seat book", { ...typical, claimKey: new Uint8Array(0), seatBook: new Uint8Array(20) }, undefined, "no claim key"],
  ];
  for (const [name, t, root, reason] of pairs) assert.deepEqual(judge(t, root), ["invalid", reason], name);
});

test("check: a class's payMode decides support for its slots, never validity", () => {
  for (const payMode of [0, 3, 4, 128, 255]) {
    const t = { ...typical, classes: [cls(1, PAY_MODE.HIDDEN_CLAIM, 0, 10), cls(2, payMode, 10, 10)] };
    assert.deepEqual(judge(t), ["valid", [2]], `payMode ${payMode}`);
  }
  assert.deepEqual(judge({ ...typical, classes: [cls(1, PAY_MODE.SEAT_BOOK, 0, 10)] }), ["valid", []]);
});
