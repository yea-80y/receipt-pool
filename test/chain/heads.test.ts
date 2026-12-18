// agreedHeads and a read given its heads, on a local anvil: the three tags' blocks as the node names them, a read at
// them the same as a read that asks for its own block, and asking the operators for no block. Needs anvil and a forge
// build (npm run test:chain).

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { concat, keccakString, toHex } from "../../src/index.ts";
import { SyncError, agreedHeads, syncPosters, type BlockTag, type PostersSync } from "../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { counting, operators, type Req } from "./operators.ts";

let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const TARGET = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
const [A, B] = [testAddress("heads/A"), testAddress("heads/B")];
const TAGS: readonly BlockTag[] = ["finalized", "safe", "latest"];
const payload = (label: string) => concat(...Array.from({ length: 125 }, (_, j) => keccakString(`receipt-pool/test-heads/${label}/${j}`)));
/** A read without what differs from one read to the next by the clock alone. */
const shown = (s: PostersSync) => ({ ...s, headsAgeMs: undefined });
/** Whether a request asks an operator which block to read at. */
const forBlock = (r: Req) => r.method === "eth_chainId" || (r.method === "eth_getBlockByNumber" && r.params[1] === false);

test("on a node: the three tags' blocks as it names them, and a read at them is the read that asks for its own block, with no block asked for", async () => {
  // One batch final, one more safe, one more only in the latest block (the node's safe block is one below its
  // latest, its finalised one two below).
  await post(a, A, payload("0"));
  await a.finalise();
  await post(a, B, payload("1"));
  await post(a, A, payload("2"));

  const seen: Req[] = [];
  const ops = operators(a.url, counting(a.url, seen), counting(a.url, seen));
  const heads = await agreedHeads(ops, TEST_CHAIN_ID);
  assert.deepEqual(seen.map((r) => (r.method === "eth_chainId" ? "chainId" : r.params[0])), ["chainId", "finalized", "safe", "latest", "chainId", "finalized", "safe", "latest"]);
  assert.deepEqual(heads.failed, {});
  const named = new Map<BlockTag, { number: string; hash: string; timestamp: string; baseFeePerGas: string }>();
  for (const t of TAGS) named.set(t, await a.rpc("eth_getBlockByNumber", [t, false]));
  for (const t of TAGS) {
    const at = heads.blocks[t]!.at;
    assert.deepEqual([at.number, toHex(at.hash), at.time], [BigInt(named.get(t)!.number), named.get(t)!.hash, BigInt(named.get(t)!.timestamp)], t);
  }
  assert.ok(heads.blocks.finalized!.at.number < heads.blocks.safe!.at.number && heads.blocks.safe!.at.number < heads.blocks.latest!.at.number, "three different blocks");
  assert.equal(heads.baseFee, BigInt(named.get("latest")!.baseFeePerGas));

  const counts: number[][] = [];
  for (const t of TAGS) {
    const own = await syncPosters(operators(a.url), TARGET, [A, B], [], { blockTag: t });
    seen.length = 0;
    const held = await syncPosters(ops, TARGET, [A, B], [], { blockTag: t, heads });
    assert.deepEqual(shown(held), shown(own), t);
    assert.deepEqual(seen.filter(forBlock), [], `${t}: no block asked for`);
    assert.ok(seen.length > 0, `${t}: the stream was read`);
    counts.push(held.posters.map((p) => p.count));
  }
  assert.deepEqual(counts, [[1, 0], [1, 1], [2, 1]], "each tag's read is at its own block");
});

test("a read at heads is at the block they hold, however the chain has moved since, and says how long ago they were seen", async () => {
  await post(a, A, payload("0"));
  const ops = operators(a.url);
  const heads = await agreedHeads(ops, TEST_CHAIN_ID);
  await post(a, A, payload("1"));
  await new Promise((r) => setTimeout(r, 300));
  const held = await syncPosters(ops, TARGET, [A], [], { blockTag: "latest", heads });
  const own = await syncPosters(ops, TARGET, [A], [], { blockTag: "latest" });
  assert.deepEqual([held.posters[0]!.count, own.posters[0]!.count], [1, 2]);
  assert.equal(held.block.number, heads.blocks.latest!.at.number);
  assert.equal(own.block.number, held.block.number + 1n);
  assert.ok(held.headsAgeMs! >= 300 && held.headsAgeMs! < 5_000, `counted from when the heads were seen: ${held.headsAgeMs}`);
  assert.ok(own.headsAgeMs! < 250, `a read's own block is as old as the read: ${own.headsAgeMs}`);
  assert.deepEqual(held.latestBlockTimes, heads.blocks.latest!.latest);
});

test("a read at heads below the block its points were read at is behind, and one stopped is stopped: neither asks anything", async () => {
  await post(a, A, payload("0"));
  const seen: Req[] = [];
  const ops = operators(a.url, counting(a.url, seen), counting(a.url, seen));
  const heads = await agreedHeads(ops, TEST_CHAIN_ID);
  seen.length = 0;
  const at = heads.blocks.latest!.at.number;
  await assert.rejects(
    syncPosters(ops, TARGET, [A], [], { blockTag: "latest", heads, fromBlock: at + 1n }),
    (e) => e instanceof SyncError && e.kind === "behind-checkpoint" && e.message.includes(`is ${at}, the points were read at ${at + 1n}`),
  );
  const stopped = new AbortController();
  stopped.abort(new Error("stop"));
  await assert.rejects(syncPosters(ops, TARGET, [A], [], { blockTag: "latest", heads, signal: stopped.signal }), { name: "Stopped" });
  assert.deepEqual(seen, []);
  // At the points' own block the read goes on.
  assert.equal((await syncPosters(ops, TARGET, [A], [], { blockTag: "latest", heads, fromBlock: at })).posters[0]!.count, 1);
});
