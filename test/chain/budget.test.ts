// A read's payload budget: at most `max` batches' payloads are asked of the operators, the oldest or the newest first;
// payloads the caller's sources give are not counted; records are never cut. Needs anvil and a forge build.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { buildBatch, toHex, type Bytes } from "../../src/index.ts";
import { httpTransport, syncPosters, syncStream, type Operator } from "../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { LOCAL } from "./operators.ts";

let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const POSTERS = [testAddress("budget/poster 0"), testAddress("budget/poster 1")];

test("a payload budget: the oldest or the newest first, sources free, every record kept", async () => {
  const payloads: Bytes[] = [];
  for (let i = 0; i < 9; i++) {
    const p = buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160))));
    payloads.push(p);
    await post(a, POSTERS[i % 2]!, p);
  }
  await a.finalise();
  const t = httpTransport(a.url, LOCAL);
  const ops: [Operator, Operator] = [
    { name: "a", transport: t },
    { name: "b", transport: t },
  ];
  const target = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
  const have = (bs: { index: number; payload: Bytes | null }[]) => bs.filter((b) => b.payload).map((b) => b.index);

  const all = await syncStream(ops, target);
  assert.deepEqual([have(all.batches).length, all.payloadsAsked, all.payloadsLeft], [9, 9, 0], "no budget: every payload");
  const oldest = await syncStream(ops, target, { payloadBudget: { max: 3 } });
  assert.deepEqual([oldest.batches.length, have(oldest.batches), oldest.payloadsAsked, oldest.payloadsLeft], [9, [0, 1, 2], 3, 6]);
  for (const b of oldest.batches) if (b.payload) assert.equal(toHex(b.payload), toHex(payloads[b.index]!));
  const newest = await syncStream(ops, target, { payloadBudget: { max: 2, first: "newest" } });
  assert.deepEqual([have(newest.batches), newest.payloadsAsked, newest.payloadsLeft], [[7, 8], 2, 7]);
  // A source's payloads come first and cost nothing: the budget goes to the rest.
  const cached = new Map([0, 1, 2, 3].map((i) => [i, payloads[i]!]));
  const source = async (i: number) => cached.get(i) ?? null;
  const fromCache = await syncStream(ops, target, { payloadBudget: { max: 2 }, payloadSources: [source] });
  assert.deepEqual([have(fromCache.batches), fromCache.payloadsAsked, fromCache.payloadsLeft], [[0, 1, 2, 3, 4, 5], 2, 3]);
  const none = await syncStream(ops, target, { payloadBudget: { max: 0 } });
  assert.deepEqual([none.batches.length, have(none.batches), none.payloadsAsked, none.payloadsLeft], [9, [], 0, 9]);

  // The posters' read: one budget over every poster's batches, by stream index.
  const posters = await syncPosters(ops, target, POSTERS, [], { payloadBudget: { max: 4 } });
  const got = posters.posters.flatMap((p) => p.batches);
  assert.deepEqual([got.length, have(got).sort((x, y) => x - y), posters.payloadsAsked, posters.payloadsLeft], [9, [0, 1, 2, 3], 4, 5]);
  const late = await syncPosters(ops, target, POSTERS, [], { payloadBudget: { max: 3, first: "newest" } });
  assert.deepEqual(have(late.posters.flatMap((p) => p.batches)).sort((x, y) => x - y), [6, 7, 8]);

  for (const bad of [{ max: -1 }, { max: 1.5 }, { max: 2, first: "middle" }]) {
    await assert.rejects(syncStream(ops, target, { payloadBudget: bad as never }), /payloadBudget/);
  }
});
