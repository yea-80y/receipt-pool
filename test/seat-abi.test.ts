// The seat book as a chain reader meets it (src/chain/seat-abi.ts): the calls and the answers are made here with
// viem (an independent ABI encoder), and the sales are the fixture's, whose heads the contract test replays.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { encodeAbiParameters, encodeFunctionData, parseAbi, toEventSelector, type Hex } from "viem";
import { SALES_START, fromHex, toHex, type SalesHead, type SeatSale } from "../src/index.ts";
import { AbiError } from "../src/chain/abi.ts";
import {
  SEAT_CALLS,
  SEAT_DECODE,
  SOLD_TOPIC,
  SalesProofError,
  blocksOfSales,
  decodeSold,
  salesFromLogs,
  type SoldLogAt,
} from "../src/chain/seat-abi.ts";

const ABI = parseAbi([
  "function headOf(bytes32 eventKey) view returns (uint48 count, bytes26 fingerprint)",
  "function soldBlocks(bytes32 eventKey, uint32 from, uint32 count) view returns (uint48[] blocks, uint48[] indexes)",
  "function events(bytes32) view returns (address payWitness, uint32 seats, uint32 reserveWindow, uint8 maxGroup, bool closed, address passWitness, uint32 replaceNotice, address controller)",
  "event Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart)",
]);
const SOLD_TYPES = [
  { type: "bytes32" },
  { type: "uint48" },
  { type: "uint32[]" },
  { type: "address[]" },
  { type: "bytes32[]" },
  { type: "bytes32" },
];

interface FixturePurchase {
  block: number;
  firstIndex: number;
  seats: number[];
  owners: Hex[];
  refs: Hex[];
  keyPart: Hex;
  sales: { seat: number; owner: Hex; ref: Hex; index: number; fingerprint: Hex }[];
  head: { count: number; fingerprint: Hex };
}
const FIX = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "../contracts/test/fixtures/seat-sales.json"), "utf8"),
) as { eventKey: Hex; purchases: FixturePurchase[] };
const P = FIX.purchases;
const KEY_ID = ("0x" + "5a".repeat(32)) as Hex;
const EV = fromHex(FIX.eventKey);

const soldData = (p: Pick<FixturePurchase, "firstIndex" | "seats" | "owners" | "refs" | "keyPart">) =>
  fromHex(encodeAbiParameters(SOLD_TYPES, [KEY_ID, p.firstIndex, p.seats, p.owners, p.refs, p.keyPart] as never));
const logOf = (p: FixturePurchase): SoldLogAt => ({ block: BigInt(p.block), data: soldData(p) });
const headOf = (p: FixturePurchase): SalesHead => ({ count: p.head.count, fingerprint: fromHex(p.head.fingerprint) });
const expected = (from = 0): SeatSale[] =>
  P.flatMap((p) =>
    p.sales.map((s) => ({
      index: s.index,
      slot: s.seat,
      block: BigInt(p.block),
      owner: fromHex(s.owner),
      ref: fromHex(s.ref),
      keyPart: fromHex(p.keyPart),
    })),
  ).filter((s) => s.index >= from);
const LOGS = P.map(logOf);
const END = headOf(P.at(-1)!);
const notProven = (f: () => unknown, what: RegExp) =>
  assert.throws(f, (e) => e instanceof SalesProofError && what.test(e.message), `expected a SalesProofError matching ${what}`);
const refused = (f: () => unknown) => assert.throws(f, AbiError);
const word = (b: Uint8Array, k: number, f: (w: Uint8Array) => void) => {
  const c = b.slice();
  f(c.subarray(32 * k, 32 * k + 32));
  return c;
};

test("the fixture is the kind this test needs: several purchases, two in one block, a group", () => {
  assert.ok(P.length >= 5);
  assert.ok(P.some((p, k) => k > 0 && p.block === P[k - 1]!.block));
  assert.ok(P.some((p) => p.seats.length >= 3));
  assert.equal(END.count, P.reduce((n, p) => n + p.seats.length, 0));
});

test("calls and topic are the contract's", () => {
  const call = (functionName: "headOf" | "soldBlocks" | "events", args: unknown[]) =>
    fromHex(encodeFunctionData({ abi: ABI, functionName, args } as never));
  assert.deepEqual(SEAT_CALLS.headOf(EV), call("headOf", [FIX.eventKey]));
  assert.deepEqual(SEAT_CALLS.soldBlocks(EV, 7, 1000), call("soldBlocks", [FIX.eventKey, 7, 1000]));
  assert.deepEqual(SEAT_CALLS.events(EV), call("events", [FIX.eventKey]));
  assert.equal(toHex(SOLD_TOPIC), toEventSelector(ABI[3]));
  assert.throws(() => SEAT_CALLS.headOf(EV.slice(1)));
  assert.throws(() => SEAT_CALLS.soldBlocks(EV, 2 ** 32, 1));
});

test("headOf, soldBlocks and events decode, and only in the canonical form", () => {
  const fp = ("0x" + "c1".repeat(26)) as Hex;
  const head = fromHex(encodeAbiParameters([{ type: "uint48" }, { type: "bytes26" }], [9, fp]));
  assert.deepEqual(SEAT_DECODE.headOf(head), { count: 9, fingerprint: fromHex(fp) });
  refused(() => SEAT_DECODE.headOf(head.slice(1)));
  refused(() => SEAT_DECODE.headOf(word(head, 0, (w) => (w[25] = 1)))); // a count wider than 48 bits
  refused(() => SEAT_DECODE.headOf(word(head, 1, (w) => (w[26] = 1)))); // bytes after the 26 of the fingerprint
  refused(() => SEAT_DECODE.headOf(new Uint8Array(96)));

  // seats 4..8: free, sold first of all (index 0), free, sold, sold
  const blocks = [0, 40_000_000, 0, 2 ** 40 + 5, 40_000_007];
  const indexes = [0, 0, 0, 2 ** 47 + 1, 3];
  const sb = fromHex(encodeAbiParameters([{ type: "uint48[]" }, { type: "uint48[]" }], [blocks, indexes] as never));
  const sold = SEAT_DECODE.soldBlocks(sb, 5);
  assert.deepEqual(sold, [null, { block: 40_000_000n, index: 0 }, null, { block: BigInt(2 ** 40 + 5), index: 2 ** 47 + 1 }, { block: 40_000_007n, index: 3 }]);
  assert.deepEqual(SEAT_DECODE.soldBlocks(fromHex(encodeAbiParameters([{ type: "uint48[]" }, { type: "uint48[]" }], [[], []])), 0), []);
  refused(() => SEAT_DECODE.soldBlocks(sb, 4));
  refused(() => SEAT_DECODE.soldBlocks(sb, 6));
  refused(() => SEAT_DECODE.soldBlocks(sb.slice(0, sb.length - 32), 5));
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 0, (w) => (w[31] = 96)), 5)); // the first offset moved
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 1, (w) => (w[31] = w[31]! ^ 32)), 5)); // the second offset moved
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 2, (w) => (w[31] = 4)), 5)); // the first array's length
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 3 + 5, (w) => (w[31] = 6)), 5)); // the second array's length
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 3, (w) => (w[25] = 1)), 5)); // a block wider than 48 bits
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 4 + 5 + 4, (w) => (w[25] = 1)), 5)); // an index wider than 48 bits
  refused(() => SEAT_DECODE.soldBlocks(word(sb, 4 + 5, (w) => (w[31] = 1)), 5)); // seat 4: an index and no block

  const A = (n: string) => ("0x" + n.repeat(20)) as Hex;
  const ev = fromHex(
    encodeAbiParameters(
      [{ type: "address" }, { type: "uint32" }, { type: "uint32" }, { type: "uint8" }, { type: "bool" }, { type: "address" }, { type: "uint32" }, { type: "address" }],
      [A("11"), 1234, 600, 4, false, A("22"), 1500, A("33")],
    ),
  );
  assert.equal(SEAT_DECODE.eventSeats(ev), 1234);
  assert.equal(SEAT_DECODE.eventSeats(new Uint8Array(256)), 0);
  refused(() => SEAT_DECODE.eventSeats(ev.slice(0, 224)));
  refused(() => SEAT_DECODE.eventSeats(word(ev, 1, (w) => (w[27] = 1)))); // seats wider than 32 bits
});

test("a Sold log decodes to the purchase, and only in the canonical form", () => {
  for (const p of P) {
    const d = decodeSold(soldData(p));
    assert.deepEqual(d, {
      keyId: fromHex(KEY_ID),
      firstIndex: p.firstIndex,
      seats: p.seats,
      owners: p.owners.map((o) => fromHex(o)),
      refs: p.refs.map((r) => fromHex(r)),
      keyPart: fromHex(p.keyPart),
    });
  }
  const three = P.find((p) => p.seats.length === 3)!;
  const data = soldData(three); // 6 head words, then 3 arrays of 1 + 3 words
  assert.equal(data.length, 32 * 18);
  refused(() => decodeSold(data.slice(0, data.length - 32)));
  refused(() => decodeSold(data.slice(0, data.length - 1)));
  refused(() => decodeSold(new Uint8Array([...data, ...new Uint8Array(32)])));
  refused(() => decodeSold(word(data, 1, (w) => (w[25] = 1)))); // firstIndex wider than 48 bits
  for (const k of [2, 3, 4]) refused(() => decodeSold(word(data, k, (w) => (w[31] = w[31]! ^ 32)))); // an offset moved
  for (const k of [6, 10, 14]) refused(() => decodeSold(word(data, k, (w) => (w[31] = 2)))); // an array's length
  refused(() => decodeSold(word(data, 7, (w) => (w[27] = 1)))); // a seat wider than 32 bits
  refused(() => decodeSold(word(data, 11, (w) => (w[11] = 1)))); // an owner with a dirty high byte
  // No seats, and more than the book can sell in one purchase.
  const none = fromHex(encodeAbiParameters(SOLD_TYPES, [KEY_ID, 0, [], [], [], three.keyPart] as never));
  refused(() => decodeSold(none));
  const many = (n: number) =>
    fromHex(
      encodeAbiParameters(SOLD_TYPES, [KEY_ID, 0, Array.from({ length: n }, (_, k) => k), Array(n).fill(three.owners[0]), Array(n).fill(three.refs[0]), three.keyPart] as never),
    );
  assert.equal(decodeSold(many(255)).seats.length, 255);
  refused(() => decodeSold(many(256)));
  // Arrays of unlike lengths that add up to a whole purchase's size.
  const uneven = fromHex(encodeAbiParameters(SOLD_TYPES, [KEY_ID, 0, [1, 2, 3, 4], three.owners, three.refs.slice(0, 2), three.keyPart] as never));
  assert.equal(uneven.length, data.length);
  refused(() => decodeSold(uneven));
});

test("the logs prove the sales: from the start, in any order, the head is reached", () => {
  assert.deepEqual(salesFromLogs(SALES_START, END, LOGS), expected());
  assert.deepEqual(salesFromLogs(SALES_START, END, LOGS.slice().reverse()), expected());
  assert.deepEqual(salesFromLogs(SALES_START, SALES_START, []), []);
  // Up to a head in between, with only the logs up to it.
  for (let k = 0; k < P.length; k++) {
    assert.deepEqual(salesFromLogs(SALES_START, headOf(P[k]!), LOGS.slice(0, k + 1)), expected().slice(0, P[k]!.head.count));
  }
});

test("the logs prove the sales from a head already read; earlier purchases are dropped", () => {
  for (let k = 0; k < P.length; k++) {
    const from = headOf(P[k]!);
    assert.deepEqual(salesFromLogs(from, END, LOGS), expected(from.count));
    assert.deepEqual(salesFromLogs(from, END, LOGS.slice(k + 1)), expected(from.count));
  }
  assert.deepEqual(salesFromLogs(END, END, LOGS), []);
  assert.deepEqual(salesFromLogs(END, END, []), []);
  // A starting head that is not the book's at that count does not prove.
  const wrong = { count: P[0]!.head.count, fingerprint: headOf(P[1]!).fingerprint };
  notProven(() => salesFromLogs(wrong, END, LOGS), /fold to/);
  // A starting count inside a purchase: that purchase cannot be laid from there.
  const group = P.find((p) => p.seats.length >= 3)!;
  const inside = { count: group.firstIndex + 1, fingerprint: fromHex(group.sales[0]!.fingerprint) };
  notProven(() => salesFromLogs(inside, END, LOGS), /two purchases hold sale/);
});

test("what does not prove: a missing, repeated, extra or altered purchase", () => {
  for (let k = 0; k < P.length; k++) {
    const without = LOGS.filter((_, j) => j !== k);
    notProven(() => salesFromLogs(SALES_START, END, without), k === P.length - 1 ? /sales found, the head shows/ : /no purchase holds sale/);
  }
  notProven(() => salesFromLogs(SALES_START, END, [...LOGS, LOGS[2]!]), /two purchases hold sale/);
  notProven(() => salesFromLogs(SALES_START, headOf(P[2]!), LOGS), /sales found, the head shows/);
  notProven(() => salesFromLogs(END, headOf(P[0]!), LOGS), /fewer than/);
  notProven(() => salesFromLogs(SALES_START, { count: END.count, fingerprint: headOf(P[0]!).fingerprint }, LOGS), /fold to/);

  // Every field the head covers, changed in one purchase: seat, owner, ref, key part, block.
  const k = P.findIndex((p) => p.seats.length >= 3);
  const p = P[k]!;
  const altered = (change: Partial<FixturePurchase>): SoldLogAt[] => LOGS.map((l, j) => (j === k ? logOf({ ...p, ...change }) : l));
  const other = ("0x" + "77".repeat(32)) as Hex;
  notProven(() => salesFromLogs(SALES_START, END, altered({ seats: p.seats.map((s, i) => (i === 1 ? s + 1 : s)) })), /fold to/);
  notProven(() => salesFromLogs(SALES_START, END, altered({ seats: [p.seats[1]!, p.seats[0]!, ...p.seats.slice(2)] })), /fold to/);
  notProven(() => salesFromLogs(SALES_START, END, altered({ owners: [p.owners[1]!, p.owners[0]!, ...p.owners.slice(2)] })), /fold to/);
  notProven(() => salesFromLogs(SALES_START, END, altered({ refs: [other, ...p.refs.slice(1)] })), /fold to/);
  notProven(() => salesFromLogs(SALES_START, END, altered({ keyPart: other })), /fold to/);
  // The block: one later (still in order) is caught by the fold; one before the purchase before it, by the order.
  const last = P.length - 1;
  const lateLast = LOGS.map((l, j) => (j === last ? { ...l, block: l.block + 1n } : l));
  notProven(() => salesFromLogs(SALES_START, END, lateLast), /fold to/);
  const early = LOGS.map((l, j) => (j === last ? { ...l, block: BigInt(P[last - 1]!.block) - 1n } : l));
  notProven(() => salesFromLogs(SALES_START, END, early), /earlier block/);
  // A log that is not a purchase at all is refused as malformed, whatever else is given.
  refused(() => salesFromLogs(SALES_START, END, [...LOGS, { block: 1n, data: new Uint8Array(64) }]));
  // A head of the wrong size is a caller's mistake, not a failed proof.
  assert.throws(() => salesFromLogs(SALES_START, { count: 0, fingerprint: new Uint8Array(32) }, []), (e) => !(e instanceof SalesProofError));
});

test("the blocks to fetch: those of the sales from an index on, ascending, each once", () => {
  const sold = [null, { block: 9n, index: 4 }, { block: 5n, index: 0 }, null, { block: 9n, index: 3 }, { block: 7n, index: 2 }, { block: 5n, index: 1 }];
  assert.deepEqual(blocksOfSales(sold, 0), [5n, 7n, 9n]);
  assert.deepEqual(blocksOfSales(sold, 1), [5n, 7n, 9n]);
  assert.deepEqual(blocksOfSales(sold, 2), [7n, 9n]);
  assert.deepEqual(blocksOfSales(sold, 3), [9n]);
  assert.deepEqual(blocksOfSales(sold, 4), [9n]);
  assert.deepEqual(blocksOfSales(sold, 5), []);
  assert.deepEqual(blocksOfSales([], 0), []);
  // Blocks past 2^32 still sort by value.
  assert.deepEqual(blocksOfSales([{ block: 2n ** 40n, index: 1 }, { block: 3n, index: 0 }], 0), [3n, 2n ** 40n]);
});
