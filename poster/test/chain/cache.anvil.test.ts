// The real chain port on a local anvil: a batch's bytes are asked for once, however often the reads show it and
// however many batches there are; and `shows` says whether a block still stands. Needs anvil and a forge build.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { randomBytes } from "node:crypto";
import { chunkAddress, concat, equal, keccakString, toHex, type Bytes } from "../../../src/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain } from "../../src/chain.ts";

type Hex = `0x${string}`;
type Msg = { id: number; method: string; params: unknown[] };

let a: Anvil;
const closing: (() => void)[] = [];
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => {
  for (const close of closing.splice(0)) close();
  a?.stop();
});

/** An operator in front of anvil that counts the requests carrying payloads, and can hide the newest block. */
async function operator() {
  const op = { url: "", payloadAsks: 0, noBlock: false };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const list = [JSON.parse(body) as Msg | Msg[]].flat();
      op.payloadAsks += list.filter((m) => m.method === "eth_getLogs" || (m.method === "eth_getBlockByNumber" && m.params[1] === true)).length;
      const got = (await (await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(list) })).json()) as { id: number }[];
      const out = got.map((r) => (op.noBlock && list.find((m) => m.id === r.id)!.method === "eth_getBlockByNumber" ? { jsonrpc: "2.0", id: r.id, result: null } : r));
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(body.startsWith("[") ? out : out[0]));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  closing.push(() => server.close());
  op.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return op;
}

const POSTER = testAddress("poster-a");
const payload = (k: number): Bytes => concat(...Array.from({ length: 125 }, (_, j) => keccakString(`cache/${k}/${j}`)));

async function setup() {
  const [x, y] = [await operator(), await operator()];
  const secret = () => [toHex(new Uint8Array(randomBytes(32))) as Hex];
  const chain = new RpcChain(
    {
      chainId: TEST_CHAIN_ID,
      stream: toHex(TEST_POOL) as Hex,
      operators: [
        { name: "a", url: x.url },
        { name: "b", url: y.url },
      ],
      sendUrl: x.url,
      rpc: { callsPerSecond: Infinity },
    },
    { poster: secret(), gas: secret() },
  );
  const inside = chain as unknown as { cache: Map<string, Bytes>; cacheMax: number };
  const read = async (tag: "safe" | "latest" = "latest") => (await chain.posters(tag, [toHex(POSTER) as Hex], [], null)).posters[0]!.batches;
  return { chain, x, y, inside, read, asked: () => x.payloadAsks + y.payloadAsks };
}

test("a batch's bytes are asked for once: every later read of it takes them from memory, the same bytes", async () => {
  const p = await setup();
  for (let k = 0; k < 3; k++) await post(a, POSTER, payload(k));
  const first = await p.read();
  assert.ok(first.every((b, k) => equal(b.payload!, payload(k))));
  const asks = p.asked();
  assert.ok(asks > 0);
  const again = await p.read();
  assert.ok(again.every((b, k) => equal(b.payload!, payload(k))));
  assert.equal(p.asked(), asks, "no request for bytes");
  await post(a, POSTER, payload(3));
  assert.ok(equal((await p.read())[3]!.payload!, payload(3)));
  assert.ok(p.asked() > asks, "a new batch's are asked for");
});

test("bytes the journal holds are asked of no operator, unless they are not the batch's", async () => {
  const p = await setup();
  for (let k = 0; k < 3; k++) await post(a, POSTER, payload(k));
  const journal = new Map([0, 1, 2].map((k) => [toHex(chunkAddress(payload(k))), payload(k)]));
  p.chain.held = (root) => journal.get(root) ?? null;
  assert.ok((await p.read()).every((b, k) => equal(b.payload!, payload(k))));
  assert.equal(p.asked(), 0);
  const q = await setup();
  q.chain.held = () => payload(7);
  assert.ok((await q.read()).every((b, k) => equal(b.payload!, payload(k))), "the operators' instead");
  assert.ok(q.asked() > 0);
});

test("past its size the memory drops what no read shows any more, never a batch still shown", async () => {
  const p = await setup();
  for (let k = 0; k < 3; k++) await post(a, POSTER, payload(k));
  await p.read();
  const stale = Array.from({ length: 4100 }, (_, k) => `0x${k.toString(16).padStart(64, "0")}`);
  for (const root of stale) p.inside.cache.set(root, new Uint8Array(0));
  const asks = p.asked();
  // The three were put in before all the others: the read that shows them again makes them the newest.
  assert.ok((await p.read()).every((b) => b.payload !== null));
  await p.read();
  assert.equal(p.asked(), asks);
  assert.equal(p.inside.cache.size, 4096);
  assert.equal(p.inside.cache.has(stale[0]!), false, "the longest unseen went");
  assert.equal(p.inside.cache.has(stale.at(-1)!), true);
});

test("shows: true while both operators have the block, false once it is replaced, no answer from an operator without it", async () => {
  const p = await setup();
  const block = async () => {
    const b = (await a.rpc("eth_getBlockByNumber", ["latest", false])) as { number: Hex; hash: Hex };
    return { number: BigInt(b.number), hash: Uint8Array.from(Buffer.from(b.hash.slice(2), "hex")) };
  };
  const before = await a.rpc("evm_snapshot", []);
  await post(a, POSTER, payload(0));
  const at = await block();
  assert.equal(await p.chain.shows(at), true);
  await post(a, POSTER, payload(1));
  assert.equal(await p.chain.shows(at), true, "and under later blocks");
  p.y.noBlock = true;
  await assert.rejects(p.chain.shows(at), /no block/);
  p.y.noBlock = false;
  await a.rpc("evm_revert", [before]);
  await assert.rejects(p.chain.shows(at), /no block/, "the chain is shorter: nothing known");
  await post(a, POSTER, payload(2));
  assert.equal((await block()).number, at.number);
  assert.equal(await p.chain.shows(at), false, "another block stands there");
});
