// The seat book's bytes (src/seatbook.ts) against a second implementation written here with viem straight from the
// contract's formulas (the witnesses' messages through viem's own EIP-712), and against the two fixtures the contract
// test replays. Plus the proof that the contract's
// seven constants are exactly the 32-byte keys X25519 reads as a small-order u.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  domainSeparator as viemDomainSeparator,
  encodeAbiParameters,
  encodePacked,
  hashStruct as viemHashStruct,
  hashTypedData,
  keccak256 as viemKeccak,
  sha256 as viemSha256,
  slice,
  toBytes,
  type Hex,
} from "viem";
import {
  RETURN_ADDRESS,
  SALES_FINGERPRINT_SIZE,
  SALES_START,
  SEAT_BOOK_LABELS,
  SEAT_BOOK_TYPEHASH,
  SEAT_BOOK_TYPES,
  DOM_SEAT_BOOK,
  SEAT_BOOK_SMALL_ORDER_KEYS,
  X25519_SMALL_ORDER_U,
  domainSeparator,
  eventKey as deriveEventKey,
  foldSale,
  foldSales,
  fromHex,
  isSeatBookRefusedKeyPart,
  isSmallOrderX25519,
  keccakString,
  salesHeadOfWord,
  salesHeadWord,
  seatBookDomainSeparator,
  seatBuyDigest,
  seatBuyPreimage,
  seatKeyId,
  seatPaidDigest,
  seatPaidStructHash,
  seatPassDigest,
  seatPassStructHash,
  seatReserveDigest,
  seatReservePreimage,
  toHex,
  x25519U,
  type Bytes,
  type SeatSale,
} from "../src/index.ts";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "contracts", "test", "fixtures");
const sales = JSON.parse(readFileSync(join(FIXTURES, "seat-sales.json"), "utf8"));
const keyParts = JSON.parse(readFileSync(join(FIXTURES, "seat-key-parts.json"), "utf8"));

const P = (1n << 255n) - 19n;
const TOP = 1n << 255n;
const le = (v: bigint): Bytes => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((v >> BigInt(8 * i)) & 0xffn);
  return out;
};
const withTop = (k: Bytes): Bytes => {
  const out = k.slice();
  out[31] = out[31]! | 0x80;
  return out;
};
const label = (s: string): Bytes => keccakString(`receipt-pool/test/seatbook-unit/${s}`);

// ---------- labels and types ----------

test("seat book: the buyer's two labels, and the witnesses' two types", () => {
  assert.deepEqual(SEAT_BOOK_LABELS, {
    reserve: "receipt-pool/v1/sb-reserve",
    buy: "receipt-pool/v1/sb-buy",
  });
  for (const name of ["reserve", "buy"] as const) {
    assert.equal(toHex(DOM_SEAT_BOOK[name]), viemKeccak(toBytes(SEAT_BOOK_LABELS[name])));
  }
  assert.notEqual(toHex(DOM_SEAT_BOOK.reserve), toHex(DOM_SEAT_BOOK.buy));
  assert.deepEqual(SEAT_BOOK_TYPES, {
    SeatPass: "SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)",
    SeatPaid: "SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)",
  });
  for (const name of ["SeatPass", "SeatPaid"] as const) {
    assert.equal(toHex(SEAT_BOOK_TYPEHASH[name]), viemKeccak(toBytes(SEAT_BOOK_TYPES[name])));
  }
});

// ---------- the seven small-order encodings ----------

test("seat book: the seven encodings are exactly the keys below 2^255 that X25519 reads as small order", () => {
  // The five residues are below p and distinct: each is its own one encoding below p.
  assert.equal(X25519_SMALL_ORDER_U.length, 5);
  assert.equal(new Set(X25519_SMALL_ORDER_U).size, 5);
  for (const u of X25519_SMALL_ORDER_U) assert.ok(u >= 0n && u < P);
  // A number u below p is its own residue (x25519U reads it back unchanged), so below p the small-order keys are
  // exactly the five. Checked at the edges and at the five themselves.
  for (const u of [0n, 1n, 2n, 18n, 19n, P - 2n, P - 1n, ...X25519_SMALL_ORDER_U]) assert.equal(x25519U(le(u)), u);
  // From p up there are 19 numbers below 2^255: every one of them, decided by the full decoding.
  const fromP: bigint[] = [];
  for (let u = P; u < TOP; u++) fromP.push(u);
  assert.equal(fromP.length, 19);
  const smallFromP = fromP.filter((u) => isSmallOrderX25519(le(u)));
  assert.deepEqual(smallFromP, [P, P + 1n]);
  // So the small-order keys below 2^255 are the five and p, p + 1: the seven, in the contract's order.
  const seven = SEAT_BOOK_SMALL_ORDER_KEYS.map(toHex);
  assert.deepEqual(seven, [...X25519_SMALL_ORDER_U, P, P + 1n].map((u) => toHex(le(u))));
  assert.equal(new Set(seven).size, 7);
  for (const k of SEAT_BOOK_SMALL_ORDER_KEYS) {
    assert.equal(k[31]! & 0x80, 0, "bit 255 clear");
    assert.ok(isSmallOrderX25519(k));
    assert.ok(isSmallOrderX25519(withTop(k)));
    assert.ok(isSeatBookRefusedKeyPart(k));
    assert.ok(isSeatBookRefusedKeyPart(withTop(k)));
  }
  assert.deepEqual(keyParts.smallOrderKeys, seven);
  assert.deepEqual(keyParts.smallOrderU, X25519_SMALL_ORDER_U.map((u) => u.toString()));
});

test("seat book: the contract's test agrees with the full decoding on the fixture and on random and near keys", () => {
  const keys = (keyParts.keys as Hex[]).map((k) => fromHex(k, 32));
  assert.ok(keys.length >= 1000);
  keys.forEach((k, i) => {
    assert.equal(keyParts.refused[i], isSmallOrderX25519(k), `fixture verdict ${i}`);
    assert.equal(isSeatBookRefusedKeyPart(k), keyParts.refused[i], `key ${toHex(k)}`);
  });
  for (let i = 0; i < 2000; i++) {
    const k = label(`random/${i}`);
    if (i % 2 === 1) k[31] = k[31]! | 0x80;
    assert.equal(isSeatBookRefusedKeyPart(k), isSmallOrderX25519(k));
  }
  // Every key that differs from a small-order key in one or two bits.
  for (const s of SEAT_BOOK_SMALL_ORDER_KEYS) {
    for (let a = 0; a < 256; a++) {
      for (let b = a; b < 256; b += 17) {
        const k = s.slice();
        k[a >> 3] = k[a >> 3]! ^ (1 << (a & 7));
        if (b !== a) k[b >> 3] = k[b >> 3]! ^ (1 << (b & 7));
        assert.equal(isSeatBookRefusedKeyPart(k), isSmallOrderX25519(k), `${toHex(k)}`);
      }
    }
  }
  assert.throws(() => isSeatBookRefusedKeyPart(new Uint8Array(31)));
});

// ---------- digests and preimages, against viem ----------

const book = label("book").slice(12);
const ev = label("event");
const keyX = label("x");
const keyY = label("y");
const keyId = seatKeyId(keyX, keyY);

/** The witnesses' typed data, written here for viem from the contract's type strings. */
const SB_TYPES = {
  SeatPass: [
    { name: "eventKey", type: "bytes32" },
    { name: "keyId", type: "bytes32" },
    { name: "place", type: "uint256" },
    { name: "passesUntil", type: "uint48" },
  ],
  SeatPaid: [
    { name: "eventKey", type: "bytes32" },
    { name: "keyId", type: "bytes32" },
    { name: "seats", type: "uint32[]" },
    { name: "paidUntil", type: "uint48" },
  ],
} as const;
const sbDomain = (chainId: bigint, at: Bytes) => ({ name: "Receipt Pool", version: "1", chainId, verifyingContract: toHex(at) as Hex });
const viemPass = (chainId: bigint, at: Bytes, e: Bytes, k: Bytes, place: number, until: bigint): Hex =>
  hashTypedData({
    domain: sbDomain(chainId, at),
    types: SB_TYPES,
    primaryType: "SeatPass",
    message: { eventKey: toHex(e) as Hex, keyId: toHex(k) as Hex, place: BigInt(place), passesUntil: Number(until) },
  });
const viemPaid = (chainId: bigint, at: Bytes, e: Bytes, k: Bytes, seats: readonly number[], until: bigint): Hex =>
  hashTypedData({
    domain: sbDomain(chainId, at),
    types: SB_TYPES,
    primaryType: "SeatPaid",
    message: { eventKey: toHex(e) as Hex, keyId: toHex(k) as Hex, seats, paidUntil: Number(until) },
  });

test("seat book: key id, and the pass and paid typed-data digests, against viem's EIP-712", () => {
  assert.equal(toHex(keyId), viemKeccak(encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [toHex(keyX), toHex(keyY)])));
  for (const chainId of [1n, 8453n, 31337n, (1n << 64n) + 7n]) {
    assert.equal(toHex(seatBookDomainSeparator(chainId, book)), viemDomainSeparator({ domain: sbDomain(chainId, book) }));
    // place is a uint256 in the type, though a group (maxGroup is a uint8) never passes place 254. The mirror takes a
    // JavaScript number, exact to 2^53 - 1: checked up to there, not over the type's whole range.
    for (const [place, until] of [[0, 0n], [3, 1_800_000_000n], [255, (1n << 48n) - 1n], [2 ** 32, 7n], [Number.MAX_SAFE_INTEGER, 7n]] as const) {
      assert.equal(toHex(seatPassDigest(chainId, book, ev, keyId, place, until)), viemPass(chainId, book, ev, keyId, place, until));
    }
    const run = Array.from({ length: 255 }, (_, i) => 1000 + i);
    for (const [seats, until] of [[[0], 1n], [[7, 9], 1_800_000_000n], [run, 7n], [[0, 2 ** 32 - 1], (1n << 48n) - 1n]] as const) {
      assert.equal(toHex(seatPaidDigest(chainId, book, ev, keyId, seats, until)), viemPaid(chainId, book, ev, keyId, seats, until));
    }
  }
  const msg = { eventKey: toHex(ev) as Hex, keyId: toHex(keyId) as Hex };
  assert.equal(
    toHex(seatPassStructHash(ev, keyId, 3, 9n)),
    viemHashStruct({ types: SB_TYPES, primaryType: "SeatPass", data: { ...msg, place: 3n, passesUntil: 9 } }),
  );
  assert.equal(
    toHex(seatPaidStructHash(ev, keyId, [3, 4], 9n)),
    viemHashStruct({ types: SB_TYPES, primaryType: "SeatPaid", data: { ...msg, seats: [3, 4], paidUntil: 9 } }),
  );
  // A payment names one list: a part of it, more than it, or another list is another message.
  const lists = [[3], [4], [3, 4], [3, 4, 5], [3, 5]];
  assert.equal(new Set(lists.map((q) => toHex(seatPaidDigest(8453n, book, ev, keyId, q, 9n)))).size, lists.length);
  // No purchase could name these, so no payment is made for them.
  for (const q of [[], [4, 3], [3, 3], [3, 4, 4]]) assert.throws(() => seatPaidDigest(8453n, book, ev, keyId, q, 9n));
  // The two witnesses' messages never share a digest for the same numbers: other types.
  assert.notEqual(toHex(seatPassDigest(8453n, book, ev, keyId, 5, 9n)), toHex(seatPaidDigest(8453n, book, ev, keyId, [5], 9n)));
  // The book's domain is the pool's domain with the book as verifyingContract: one stream and one book never share it.
  assert.equal(toHex(seatBookDomainSeparator(8453n, book)), toHex(domainSeparator({ chainId: 8453n, pool: book })));
  // Neither is the raw digest the book took before (DOM_sb-pass / DOM_sb-paid, no chain id): those are refused now.
  const rawPass = viemKeccak(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "uint48" }],
      [viemKeccak(toBytes("receipt-pool/v1/sb-pass")), toHex(book), toHex(ev), toHex(keyId), 5n, 9],
    ),
  );
  const rawPaid = viemKeccak(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "address" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint32" }, { type: "uint48" }],
      [viemKeccak(toBytes("receipt-pool/v1/sb-paid")), toHex(book), toHex(ev), toHex(keyId), 5, 9],
    ),
  );
  assert.notEqual(toHex(seatPassDigest(31337n, book, ev, keyId, 5, 9n)), rawPass);
  assert.notEqual(toHex(seatPaidDigest(31337n, book, ev, keyId, [5], 9n)), rawPaid);
  assert.throws(() => seatPaidDigest(1n, book, ev, keyId, [2 ** 32], 1n));
  assert.throws(() => seatPassDigest(1n, book, ev, keyId, 0, 1n << 48n));
  assert.throws(() => seatPaidDigest(1n, book, ev, keyId, [0], 1n << 48n));
  assert.throws(() => seatPassDigest(1n, book.slice(1), ev, keyId, 0, 1n));
  assert.throws(() => seatPassDigest(1n << 256n, book, ev, keyId, 0, 1n));
});

test("seat book: the two P-256 preimages and their SHA-256, as the contract builds them", () => {
  const seats = [3, 4, 17];
  const owners = [label("o0").slice(12), label("o1").slice(12), label("o2").slice(12)];
  const refs = [label("r0"), label("r1"), label("r2")];
  const keyPart = label("eph");
  const chainId = 8453n;
  const reserve = encodeAbiParameters(
    [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "bytes32" }, { type: "bytes32" }],
    [toHex(DOM_SEAT_BOOK.reserve), chainId, toHex(book), toHex(ev), viemKeccak(encodePacked(["uint32[]"], [seats]))],
  );
  assert.equal(toHex(seatReservePreimage(chainId, book, ev, seats)), reserve);
  assert.equal(seatReservePreimage(chainId, book, ev, seats).length, 160);
  assert.equal(toHex(seatReserveDigest(chainId, book, ev, seats)), viemSha256(reserve));
  const buy = encodeAbiParameters(
    [
      { type: "bytes32" },
      { type: "uint256" },
      { type: "address" },
      { type: "bytes32" },
      { type: "bytes32" },
      { type: "bytes32" },
      { type: "bytes32" },
      { type: "bytes32" },
    ],
    [
      toHex(DOM_SEAT_BOOK.buy),
      chainId,
      toHex(book),
      toHex(ev),
      viemKeccak(encodePacked(["uint32[]"], [seats])),
      viemKeccak(encodePacked(["address[]"], [owners.map(toHex)])),
      viemKeccak(encodePacked(["bytes32[]"], [refs.map(toHex)])),
      toHex(keyPart),
    ],
  );
  assert.equal(toHex(seatBuyPreimage(chainId, book, ev, seats, owners, refs, keyPart)), buy);
  assert.equal(seatBuyPreimage(chainId, book, ev, seats, owners, refs, keyPart).length, 256);
  assert.equal(toHex(seatBuyDigest(chainId, book, ev, seats, owners, refs, keyPart)), viemSha256(buy));
  // A list's hash takes each item as a full word: seats [1, 2] are not the two words of one uint64.
  assert.notEqual(toHex(seatReservePreimage(chainId, book, ev, [1, 2])), toHex(seatReservePreimage(chainId, book, ev, [2, 1])));
  assert.throws(() => seatBuyPreimage(chainId, book, ev, seats, owners.slice(1), refs, keyPart));
  assert.throws(() => seatBuyPreimage(chainId, book, ev, seats, owners, refs.slice(1), keyPart));
  assert.throws(() => seatBuyPreimage(chainId, book, ev, seats, owners, refs, keyPart.slice(1)));
});

// ---------- the head of sales ----------

/** The fold as the contract writes it, with viem: fingerprint' = keccak256(abi.encode(...))[0:26]. */
function viemFold(fingerprint: Hex, s: { index: number; slot: number; owner: Hex; ref: Hex; keyPart: Hex; block: bigint }): Hex {
  return slice(
    viemKeccak(
      encodeAbiParameters(
        [
          { type: "bytes32" },
          { type: "uint256" },
          { type: "uint256" },
          { type: "address" },
          { type: "bytes32" },
          { type: "bytes32" },
          { type: "uint256" },
        ],
        [(fingerprint + "000000000000") as Hex, BigInt(s.index), BigInt(s.slot), s.owner, s.ref, s.keyPart, s.block],
      ),
    ),
    0,
    26,
  );
}

function someSales(n: number, from = 0): SeatSale[] {
  return Array.from({ length: n }, (_, k) => ({
    slot: (k * 37 + 5) % 1000,
    owner: label(`owner/${k}`).slice(12),
    ref: label(`ref/${k}`),
    keyPart: label(`key part/${Math.floor(k / 3)}`),
    block: 40_000_000n + BigInt(Math.floor(k / 4)),
    index: from + k,
  }));
}

test("seat book: the head of sales folds as the contract does, from zero, one sale at a time", () => {
  assert.equal(SALES_START.count, 0);
  assert.deepEqual(SALES_START.fingerprint, new Uint8Array(SALES_FINGERPRINT_SIZE));
  const list = someSales(9);
  let head = { ...SALES_START };
  let want = toHex(SALES_START.fingerprint);
  for (const s of list) {
    head = foldSales(head, [s]);
    want = viemFold(want, { ...s, owner: toHex(s.owner), ref: toHex(s.ref), keyPart: toHex(s.keyPart) });
    assert.equal(toHex(head.fingerprint), want);
    assert.equal(head.count, s.index + 1);
  }
  // Folding all at once or in parts gives the same head.
  assert.deepEqual(foldSales(SALES_START, list), head);
  assert.deepEqual(foldSales(foldSales(SALES_START, list.slice(0, 4)), list.slice(4)), head);
  // The word headsOf returns, and back.
  const word = salesHeadWord(head);
  assert.equal(word.length, 32);
  assert.equal(toHex(word), toHex(head.fingerprint) + (9).toString(16).padStart(12, "0"));
  assert.deepEqual(salesHeadOfWord(word), head);
  assert.deepEqual(salesHeadOfWord(new Uint8Array(32)), SALES_START);
  assert.throws(() => salesHeadOfWord(word.slice(1)));
  assert.throws(() => foldSale(new Uint8Array(32), list[0]!));
});

test("seat book: every field of a sale is in its fold, and the list must come in index order", () => {
  const [s] = someSales(1);
  const base = toHex(foldSale(SALES_START.fingerprint, s!));
  const changed: SeatSale[] = [
    { ...s!, index: 1 },
    { ...s!, slot: s!.slot + 1 },
    { ...s!, owner: RETURN_ADDRESS },
    { ...s!, ref: label("other ref") },
    { ...s!, keyPart: withTop(s!.keyPart) },
    { ...s!, block: s!.block + 1n },
  ];
  for (const c of changed) assert.notEqual(toHex(foldSale(SALES_START.fingerprint, c)), base);
  const before = new Uint8Array(SALES_FINGERPRINT_SIZE);
  before[25] = 1;
  assert.notEqual(toHex(foldSale(before, s!)), base);
  const list = someSales(3);
  assert.throws(() => foldSales(SALES_START, [list[1]!]), /index 1/);
  assert.throws(() => foldSales(SALES_START, [list[0]!, list[0]!]));
  assert.throws(() => foldSales(SALES_START, [list[0]!, list[2]!]));
  assert.throws(() => foldSales(SALES_START, [list[1]!, list[0]!]));
  assert.throws(() => foldSale(SALES_START.fingerprint, { ...s!, block: 1n << 48n }));
  assert.throws(() => foldSale(SALES_START.fingerprint, { ...s!, slot: 2 ** 32 }));
});

// ---------- the sales fixture, checked by viem ----------

test("seat book: the sales fixture's event key, digests, preimages and heads agree with viem", () => {
  const chainId = BigInt(sales.chainId);
  const bookAt = fromHex(sales.book, 20);
  const eventKey = fromHex(sales.eventKey, 32);
  // The registry's formula for the account and salt.
  assert.equal(
    sales.eventKey,
    viemKeccak(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "address" }, { type: "bytes32" }],
        [viemKeccak(toBytes("receipt-pool/v1/event-key")), chainId, sales.registry, sales.account, sales.salt],
      ),
    ),
  );
  assert.deepEqual(eventKey, deriveEventKey(chainId, fromHex(sales.registry), fromHex(sales.account), fromHex(sales.salt)));
  assert.equal(sales.domainSeparator, viemDomainSeparator({ domain: sbDomain(chainId, bookAt) }));
  assert.deepEqual(sales.typehashes, {
    SeatPass: viemKeccak(toBytes("SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)")),
    SeatPaid: viemKeccak(toBytes("SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)")),
  });
  let fingerprint = toHex(SALES_START.fingerprint);
  let count = 0;
  let groups = 0;
  for (const p of sales.purchases) {
    const keyIdHere = fromHex(p.buyer.keyId, 32);
    assert.deepEqual(keyIdHere, seatKeyId(fromHex(p.buyer.x), fromHex(p.buyer.y)));
    p.passDigests.forEach((d: Hex, i: number) => assert.equal(viemPass(chainId, bookAt, eventKey, keyIdHere, i, BigInt(p.passesUntil)), d));
    assert.equal(viemPaid(chainId, bookAt, eventKey, keyIdHere, p.seats, BigInt(p.paidUntil)), p.paidDigest);
    assert.equal(p.reserveDigest, viemSha256(p.reservePreimage));
    assert.equal(p.buyDigest, viemSha256(p.buyPreimage));
    assert.equal(p.firstIndex, count);
    if (p.seats.length > 1) groups++;
    p.sales.forEach((s: { seat: number; owner: Hex; ref: Hex; index: number; fingerprint: Hex }, k: number) => {
      assert.equal(s.index, count);
      assert.equal(s.seat, p.seats[k]);
      fingerprint = viemFold(fingerprint, { ...s, slot: s.seat, keyPart: p.keyPart, block: BigInt(p.block) });
      assert.equal(s.fingerprint, fingerprint);
      count++;
    });
    assert.equal(p.head.count, count);
    assert.equal(p.head.fingerprint, fingerprint);
    assert.equal(p.head.word, fingerprint + count.toString(16).padStart(12, "0"));
  }
  assert.ok(groups >= 3 && sales.purchases.length >= 5);
});
