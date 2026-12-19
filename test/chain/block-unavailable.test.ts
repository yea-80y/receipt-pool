// An operator's own answer to a call pinned to the read's block by hash, saying it cannot find that block (as a
// load-balanced public operator's backend does when it lags the one that showed the block): "block-unavailable",
// only when no operator gave the answer and the read has no other failure; any other wording, a call not pinned by
// hash, or no answer at all stays "rpc". Needs anvil and a forge build.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { buildBatch } from "../../src/index.ts";
import { RpcError, SyncError, httpTransport, syncPosters, syncStream, type Transport } from "../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { LOCAL, isCall, operators, type Req } from "./operators.ts";

let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const TARGET = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
const [A, B] = [testAddress("unavailable/A"), testAddress("unavailable/B")];
const batch = () => buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160))));
const NOT_FOUND = { code: -32000, message: "block not found: canonical hash 0x5f39cb6d8e8f043964d75c06b3761d3fa7521043369220f19592d4d9e3b5da33" };
const kindOf = (e: unknown) => (e instanceof SyncError ? e.kind : String(e));

type Answer = { error: { code: number; message: string } } | { result: unknown };
/**
 * An operator over the node whose answers to the calls `match` picks are replaced (after `ms`), or whose whole request
 * fails when `answer` is an Error.
 */
function answering(match: (r: Req) => boolean, answer: Answer | Error, ms = 0): Transport {
  const inner = httpTransport(a.url, LOCAL);
  return {
    async send(body, signal) {
      const reqs = body as Req[];
      if (!reqs.some(match)) return inner.send(body, signal);
      if (ms) await new Promise((r) => setTimeout(r, ms));
      if (answer instanceof Error) throw answer;
      const real = (await inner.send(body, signal)) as { id: number }[];
      return real.map((res) => (match(reqs.find((r) => r.id === res.id)!) ? { jsonrpc: "2.0", id: res.id, ...answer } : res));
    },
  };
}
const head = (r: Req) => isCall(r, "head()");
const records = (r: Req) => isCall(r, "records(uint256,uint256)");
const own = (r: Req) => isCall(r, "ownRecords(address,uint48,uint48)");
const notFound: Answer = { error: NOT_FOUND };

async function landed(): Promise<void> {
  for (const p of [A, B, A]) await post(a, p, batch());
  await a.finalise();
}

test("both operators asked alike (the head): one not finding the block is block-unavailable; another failure of the read is shown instead, whichever comes first", async () => {
  await landed();
  const fine = httpTransport(a.url, LOCAL);
  for (const which of [0, 1]) {
    const t = answering(head, notFound);
    const read = syncStream(which === 0 ? operators(a.url, t, fine) : operators(a.url, fine, t), TARGET);
    await assert.rejects(read, (e: unknown) => kindOf(e) === "block-unavailable" && /block not found/.test((e as Error).message));
  }
  await assert.rejects(syncStream(operators(a.url, answering(head, notFound), answering(head, notFound)), TARGET), (e: unknown) => kindOf(e) === "block-unavailable");
  // The other operator's own failure, arriving before or after: that one is thrown.
  for (const [early, late] of [
    [0, 150],
    [150, 0],
  ]) {
    const other = answering(head, { error: { code: 3, message: "execution reverted" } }, late);
    await assert.rejects(syncStream(operators(a.url, answering(head, notFound, early), other), TARGET), (e: unknown) => kindOf(e) === "rpc" && /execution reverted/.test((e as Error).message));
    const down = answering(head, new RpcError("HTTP 503"), late);
    await assert.rejects(syncStream(operators(a.url, down, answering(head, notFound, early)), TARGET), (e: unknown) => kindOf(e) === "rpc" && /HTTP 503/.test((e as Error).message));
  }
  // Operators that disagree are never hidden by one that later cannot find the block: both answered, so it is not
  // reached; and one that cannot find it with the other answering is not a disagreement.
  const lying = answering(head, { result: "0x" + "00".repeat(64) });
  await assert.rejects(syncStream(operators(a.url, lying, fine), TARGET), (e: unknown) => kindOf(e) === "operators-disagree");
});

test("only the operator's own answer, to a call pinned by hash, saying the block was not found: anything else is rpc", async () => {
  await landed();
  const fine = httpTransport(a.url, LOCAL);
  // Other wording, though it means much the same.
  for (const message of ["header not found", "unknown block", "missing trie node"]) {
    await assert.rejects(syncStream(operators(a.url, answering(head, { error: { code: -32000, message } }), fine), TARGET), (e: unknown) => kindOf(e) === "rpc");
  }
  // No answer: the request failed with those words in it.
  await assert.rejects(syncStream(operators(a.url, answering(head, new RpcError("block not found: canonical hash")), fine), TARGET), (e: unknown) => kindOf(e) === "rpc");
  // Refused for the rate limit with those words.
  await assert.rejects(syncStream(operators(a.url, answering(head, { error: { code: -32005, message: "block not found" } }), fine), TARGET), (e: unknown) => kindOf(e) === "rpc");
  // A call not pinned by hash: the tagged block itself.
  const tagged = (r: Req) => r.method === "eth_getBlockByNumber" && r.params[0] === "finalized";
  await assert.rejects(syncStream(operators(a.url, answering(tagged, notFound), fine), TARGET), (e: unknown) => kindOf(e) === "rpc");
});

test("records from either operator: one not finding the block is passed over; both not finding it is block-unavailable; the other's broken records are shown instead", async () => {
  await landed();
  const fine = httpTransport(a.url, LOCAL);
  const honest = await syncStream(operators(a.url), TARGET, { recordsOnly: true });
  for (const which of [0, 1]) {
    const t = answering(records, notFound);
    const got = await syncStream(which === 0 ? operators(a.url, t, fine) : operators(a.url, fine, t), TARGET, { recordsOnly: true });
    assert.deepEqual(got.batches, honest.batches);
  }
  await assert.rejects(syncStream(operators(a.url, answering(records, notFound), answering(records, notFound)), TARGET, { recordsOnly: true }), (e: unknown) => kindOf(e) === "block-unavailable");
  // The other gives records that do not reach the head (cut short), or no records at all: that is the failure.
  for (const bad of [{ result: "0x" }, { error: { code: 3, message: "execution reverted" } }] as Answer[]) {
    for (const order of [0, 1]) {
      const ts = [answering(records, notFound), answering(records, bad)];
      const [x, y] = order === 0 ? ts : [ts[1]!, ts[0]!];
      await assert.rejects(syncStream(operators(a.url, x, y), TARGET, { recordsOnly: true }), (e: unknown) => kindOf(e) === "records-do-not-reach-head");
    }
  }
});

test("a poster's records from either operator: the same rules, and a broken record rule is never hidden", async () => {
  await landed();
  const fine = httpTransport(a.url, LOCAL);
  const honest = await syncPosters(operators(a.url), TARGET, [A, B], [], { recordsOnly: true });
  for (const which of [0, 1]) {
    const t = answering(own, notFound);
    const got = await syncPosters(which === 0 ? operators(a.url, t, fine) : operators(a.url, fine, t), TARGET, [A, B], [], { recordsOnly: true });
    assert.deepEqual(got.posters, honest.posters);
  }
  await assert.rejects(syncPosters(operators(a.url, answering(own, notFound), answering(own, notFound)), TARGET, [A, B], [], { recordsOnly: true }), (e: unknown) => kindOf(e) === "block-unavailable" && (e as Error).message.includes("poster"));
  // The other's records name another poster: a broken rule, shown whichever operator broke it.
  const misnaming: Transport = {
    async send(body, signal) {
      const real = (await httpTransport(a.url, LOCAL).send(body, signal)) as { id: number; result?: string }[];
      const reqs = body as Req[];
      return real.map((res) => {
        const r = reqs.find((q) => q.id === res.id)!;
        if (!own(r) || typeof res.result !== "string") return res;
        const who = String(r.params[0].data).slice(2 + 8 + 24, 2 + 8 + 64);
        return { ...res, result: res.result.split(who).join("22".repeat(20)) };
      });
    },
  };
  for (const order of [0, 1]) {
    const ts = [answering(own, notFound), misnaming];
    const [x, y] = order === 0 ? ts : [ts[1]!, ts[0]!];
    await assert.rejects(syncPosters(operators(a.url, x, y), TARGET, [A, B], [], { recordsOnly: true }), (e: unknown) => kindOf(e) === "own-record-out-of-place");
  }
  // Records that do not fold at the other: that failure, not the block's.
  await assert.rejects(
    syncPosters(operators(a.url, answering(own, notFound), answering(own, { result: "0x" })), TARGET, [A, B], [], { recordsOnly: true }),
    (e: unknown) => kindOf(e) === "own-records-do-not-reach-head",
  );
});
