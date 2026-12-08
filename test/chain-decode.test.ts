// The chain module's strict decoders and JSON-RPC envelope: one canonical form accepted, everything else refused.
// The answers themselves are made with viem (an independent ABI encoder).

import { test } from "node:test";
import assert from "node:assert/strict";
import { encodeAbiParameters, type Hex } from "viem";
import { fromHex, toHex } from "../src/index.ts";
import { AbiError, DECODE } from "../src/chain/abi.ts";
import { RpcError, batch, data, quantity } from "../src/chain/rpc.ts";

const enc = (types: { type: string }[], values: unknown[]) =>
  fromHex(encodeAbiParameters(types, values.map((v) => (v instanceof Uint8Array ? toHex(v) : v)) as never));
const A = ("0x" + "ab".repeat(20)) as Hex;
const W = ("0x" + "cd".repeat(32)) as Hex;
const refused = (f: () => unknown) => assert.throws(f, AbiError);
const set = (b: Uint8Array, at: number, v: number) => {
  const c = b.slice();
  c[at] = v;
  return c;
};

test("abi: the canonical answers decode", () => {
  assert.deepEqual(DECODE.head(enc([{ type: "uint256" }, { type: "bytes32" }], [7n, W])), { count: 7, acc: fromHex(W) });
  assert.deepEqual(DECODE.stream(enc([{ type: "address" }], [A])), fromHex(A));
  const ev = DECODE.eventOf(
    enc(
      [{ type: "address" }, { type: "uint32" }, { type: "bytes32" }, { type: "bool" }, { type: "uint256" }, { type: "uint256" }],
      [A, 3, W, true, 9n, 2n],
    ),
  );
  assert.deepEqual(ev, { account: fromHex(A), N: 3, root: fromHex(W), cancelled: true, cancelledFromBatch: 9, versionCount: 2 });
  for (const len of [0, 1, 31, 32, 33, 100, 8192]) {
    const terms = new Uint8Array(len).map((_, i) => (i * 7 + 1) & 0xff);
    const v = DECODE.version(enc([{ type: "bytes" }, { type: "uint256" }, { type: "uint256" }], [terms, 5n, 1_800_000_000n]));
    assert.deepEqual(v, { terms, fromBatch: 5, time: 1_800_000_000n });
  }
  assert.equal(DECODE.keyCount(enc([{ type: "uint256" }], [4n])), 4);
  assert.deepEqual(DECODE.keyAt(enc([{ type: "address" }, { type: "uint256" }], [A, 12n])), { key: fromHex(A), fromBatch: 12 });
  const recs = new Uint8Array(128).map((_, i) => i);
  assert.deepEqual(DECODE.records(enc([{ type: "bytes" }], [recs]), 2), recs);
  assert.deepEqual(DECODE.records(enc([{ type: "bytes" }], [new Uint8Array(0)]), 0), new Uint8Array(0));
});

test("abi: anything but the canonical form is refused", () => {
  const head = enc([{ type: "uint256" }, { type: "bytes32" }], [7n, W]);
  refused(() => DECODE.head(head.slice(0, 63)));
  refused(() => DECODE.head(new Uint8Array([...head, 0])));
  refused(() => DECODE.head(set(head, 0, 1))); // count wider than 64 bits
  const addr = enc([{ type: "address" }], [A]);
  refused(() => DECODE.stream(set(addr, 0, 1))); // dirty address
  const ev = enc(
    [{ type: "address" }, { type: "uint32" }, { type: "bytes32" }, { type: "bool" }, { type: "uint256" }, { type: "uint256" }],
    [A, 3, W, false, 0n, 1n],
  );
  refused(() => DECODE.eventOf(set(ev, 32 + 27, 1))); // N wider than 32 bits
  refused(() => DECODE.eventOf(set(ev, 96 + 31, 2))); // bool neither 0 nor 1
  refused(() => DECODE.eventOf(set(ev, 128 + 25, 1))); // cancelledFromBatch wider than 48 bits
  const terms = new Uint8Array(33).fill(9);
  const v = enc([{ type: "bytes" }, { type: "uint256" }, { type: "uint256" }], [terms, 5n, 1n]);
  refused(() => DECODE.version(set(v, 31, 0x80))); // offset not 0x60
  refused(() => DECODE.version(set(v, v.length - 1, 1))); // dirty padding
  refused(() => DECODE.version(v.slice(0, -32))); // short
  refused(() => DECODE.version(new Uint8Array([...v, ...new Uint8Array(32)]))); // trailing word
  refused(() => DECODE.version(set(v, 96 + 31, 65))); // length past the data
  refused(() => DECODE.version(set(v, 96 + 31, 32))); // length short of the data: a whole word of "padding"
  refused(() => DECODE.version(set(v, 32 + 25, 1))); // fromBatch wider than 48 bits
  refused(() => DECODE.version(enc([{ type: "bytes" }, { type: "uint256" }, { type: "uint256" }], [new Uint8Array(8193), 0n, 0n])));
  const recs = enc([{ type: "bytes" }], [new Uint8Array(128)]);
  refused(() => DECODE.records(recs, 1)); // more records than asked
  refused(() => DECODE.records(recs, 3)); // fewer
  refused(() => DECODE.records(set(recs, 31, 0x40), 2));
  const key = enc([{ type: "address" }, { type: "uint256" }], [A, 1n]);
  refused(() => DECODE.keyAt(set(key, 11, 1)));
  refused(() => DECODE.keyCount(set(enc([{ type: "uint256" }], [1n]), 27, 1)));
});

test("rpc: strict hex, quantities and batch envelopes", async () => {
  assert.deepEqual(data("0x", "x"), new Uint8Array(0));
  assert.deepEqual(data("0xAbCd", "x"), new Uint8Array([0xab, 0xcd]));
  for (const bad of ["0xabc", "abcd", "0xzz", 7, null]) assert.throws(() => data(bad, "x"), RpcError);
  assert.equal(quantity("0x0", "q"), 0n);
  assert.equal(quantity("0x1f", "q"), 31n);
  for (const bad of ["0x", "0x01", "1f", "0xg", 31]) assert.throws(() => quantity(bad, "q"), RpcError);

  const calls = [
    { method: "m0", params: [] },
    { method: "m1", params: [] },
  ];
  const answering = (answer: unknown) => ({ send: async () => answer });
  // Out of order is fine; results come back in call order.
  assert.deepEqual(
    await batch(answering([{ jsonrpc: "2.0", id: 1, result: "b" }, { jsonrpc: "2.0", id: 0, result: "a" }]), calls),
    ["a", "b"],
  );
  const bad: unknown[] = [
    [{ jsonrpc: "2.0", id: 0, result: "a" }], // one missing
    [{ jsonrpc: "2.0", id: 0, result: "a" }, { jsonrpc: "2.0", id: 0, result: "b" }], // repeated id
    [{ jsonrpc: "2.0", id: 0, result: "a" }, { jsonrpc: "2.0", id: 2, result: "b" }], // unknown id
    [{ jsonrpc: "2.0", id: 0, result: "a" }, { jsonrpc: "2.0", id: 1, error: { message: "no" } }], // an error
    [{ jsonrpc: "2.0", id: 0, result: "a" }, { jsonrpc: "2.0", id: 1 }], // no result
    [{ jsonrpc: "1.0", id: 0, result: "a" }, { jsonrpc: "2.0", id: 1, result: "b" }], // wrong version
    [{ jsonrpc: "2.0", id: "0", result: "a" }, { jsonrpc: "2.0", id: 1, result: "b" }], // id not a number
    { jsonrpc: "2.0", id: 0, result: "a" }, // not a batch
    [null, { jsonrpc: "2.0", id: 1, result: "b" }],
  ];
  for (const answer of bad) await assert.rejects(batch(answering(answer), calls), RpcError);
  // An operator's error is passed on with its call.
  await assert.rejects(
    batch(answering([{ jsonrpc: "2.0", id: 0, result: "a" }, { jsonrpc: "2.0", id: 1, error: { message: "rate limit" } }]), calls),
    /m1: rate limit/,
  );
});
