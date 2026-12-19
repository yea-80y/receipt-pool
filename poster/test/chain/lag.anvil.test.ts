// One of the two operators showing an older finalised block than the other, as a load-balanced public operator does
// when a request lands on a lagging backend: the mirror and the poster read it as behind and wait, through the real
// readers over HTTP to a local anvil. Needs anvil and a forge build: npm run test:chain.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { chunkAddress, toHex, type Bytes } from "../../../src/index.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain, finalStream } from "../../src/chain.ts";
import { Mirror } from "../../src/mirror.ts";
import { Engine, ROLE_DEFAULTS, type EngineConfig } from "../../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../../src/schedule.ts";
import { Store } from "../../src/store.ts";
import { TILLS } from "../fake-chain.ts";

const LOCAL = { callsPerSecond: Infinity };
type Hex = `0x${string}`;
type Msg = { jsonrpc: string; id: number; method: string; params: unknown[] };

let a: Anvil;
let dir: string;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
  await a.finalise();
  dir = mkdtempSync(join(tmpdir(), "rp-lag-anvil-"));
});
afterEach(() => {
  a?.stop();
  rmSync(dir, { recursive: true, force: true });
});

/** An operator in front of anvil whose finalised block can be set back to an older one. */
async function lagging() {
  const mode = { finalizedAt: null as bigint | null };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const parsed = JSON.parse(body) as Msg | Msg[];
      for (const m of Array.isArray(parsed) ? parsed : [parsed]) {
        if (mode.finalizedAt !== null && m.method === "eth_getBlockByNumber" && m.params[0] === "finalized") {
          m.params = [`0x${mode.finalizedAt.toString(16)}`, ...m.params.slice(1)];
        }
      }
      const got = await (await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(parsed) })).text();
      res.writeHead(200, { "content-type": "application/json" });
      res.end(got);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, mode, close: () => server.close() };
}

const blockNumber = async () => BigInt(await a.rpc("eth_blockNumber", []));
const pointOf = (d: string) => JSON.parse(readFileSync(join(d, "mirror-point.json"), "utf8")) as { count: number; page: number; block: string };

test("the mirror: one operator's finalised block stepping back below the mirror's is waiting, on the page read and the batch read, whichever operator it is", async () => {
  const before = await blockNumber();
  const from = new Uint8Array(20).fill(0x42);
  for (let i = 0; i < 64; i++) await post(a, from, new Uint8Array(randomBytes(4000)));
  await a.finalise();
  const op = await lagging();
  try {
    const swarm = {
      async put(c: Bytes) {
        return chunkAddress(c.slice(8));
      },
    };
    const mirrors = [0, 1].map((k) => {
      const d = join(dir, `m${k}`);
      mkdirSync(d);
      const urls = k === 0 ? [op.url, a.url] : [a.url, op.url];
      const reader = finalStream({ chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: urls[0]! }, { name: "b", url: urls[1]! }], rpc: LOCAL });
      return { d, mirror: Mirror.open(d, reader, swarm, { maxPerTick: 100 }) };
    });
    const tick = async () => Promise.all(mirrors.map(async ({ mirror }) => mirror.tick()));
    for (const r of await tick()) assert.deepEqual([r.stored, r.paged, r.noRead], [64, 0, null]);
    const kept = mirrors.map(({ d }) => pointOf(d));
    for (const p of kept) assert.equal(p.count, 64);

    // Page 0 is due: its read is the first to meet the older block.
    await post(a, from, new Uint8Array(randomBytes(4000)));
    await a.finalise();
    op.mode.finalizedAt = before;
    for (const r of await tick()) assert.deepEqual([r.stored, r.paged, r.noRead], [0, 0, "behind"]);
    mirrors.forEach(({ d }, k) => assert.deepEqual(pointOf(d), kept[k], "nothing moved while behind"));
    op.mode.finalizedAt = null;
    for (const r of await tick()) assert.deepEqual([r.stored, r.paged, r.noRead], [1, 1, null]);

    // No page due: the batch read meets it.
    await post(a, from, new Uint8Array(randomBytes(4000)));
    await a.finalise();
    const at = mirrors.map(({ d }) => pointOf(d));
    op.mode.finalizedAt = before;
    for (const r of await tick()) assert.deepEqual([r.stored, r.paged, r.noRead], [0, 0, "behind"]);
    mirrors.forEach(({ d }, k) => assert.deepEqual(pointOf(d), at[k]));
    op.mode.finalizedAt = null;
    for (const r of await tick()) assert.deepEqual([r.stored, r.noRead, r.count], [1, null, 66]);
  } finally {
    op.close();
  }
});

// The poster: the same read through RpcChain, for each operator in turn.
const L = 60n;
const CFG: EngineConfig = {
  schedule: { ...DEFAULT_SCHEDULE, windowSeconds: Number(L), feeCeilingWei: 10n ** 18n },
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  marginSeconds: 10,
  freshnessSeconds: 10,
  stuckSeconds: 1000,
  resendSeconds: 1,
  ...ROLE_DEFAULTS,
  tills: TILLS,
};
const clock = { t: 0 };
async function settled(): Promise<void> {
  for (let k = 0; k < 200; k++) {
    const s = await a.rpc("txpool_status", []);
    if (BigInt(s.pending) + BigInt(s.queued) === 0n) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("anvil's pool did not drain");
}
async function blocksAt(...times: bigint[]): Promise<void> {
  await settled();
  for (const t of times) {
    await a.rpc("anvil_setNextBlockTimestamp", [Number(t)]);
    await a.rpc("evm_mine", []);
  }
  clock.t = Number(await a.time()) * 1000 + 100;
}
async function finalise(): Promise<void> {
  await settled();
  await a.finalise();
  clock.t = Number(await a.time()) * 1000 + 100;
}

for (const slow of [0, 1]) {
  test(`the poster: operator ${slow === 0 ? "a" : "b"}'s finalised block stepping back below its points' block is behind, never a contradiction`, async () => {
    const W0 = ((await a.time()) / L + 2n) * L;
    await blocksAt(W0 + 1n, W0 + 2n);
    const op = await lagging();
    try {
      const other = new Uint8Array(randomBytes(20));
      const set = { poster: [toHex(new Uint8Array(randomBytes(32))) as Hex], gas: [toHex(new Uint8Array(randomBytes(32))) as Hex] };
      await a.fund(Buffer.from(privateKeyToAccount(set.gas[0]!).address.slice(2), "hex"));
      const urls = slow === 0 ? [op.url, a.url] : [a.url, op.url];
      const chain = new RpcChain(
        { chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: urls[0]! }, { name: "b", url: urls[1]! }], sendUrl: a.url, rpc: LOCAL },
        set,
      );
      const store = Store.open(dir);
      const engine = new Engine(store, chain, { ...CFG, otherKeys: [toHex(other) as Hex] }, () => clock.t);
      await engine.init();
      const before = await blockNumber();
      await a.rpc("anvil_setNextBlockTimestamp", [Number(W0 + 3n)]);
      await post(a, other, new Uint8Array(randomBytes(4000)));
      await finalise();
      const taken = await engine.tick();
      assert.deepEqual(taken.behind, []);
      assert.equal(store.pointOf(toHex(other) as Hex).count, 1);
      op.mode.finalizedAt = before;
      const lagged = await engine.tick();
      assert.deepEqual([lagged.behind, lagged.finalised], [["finalized"], 0]);
      assert.equal(store.pointOf(toHex(other) as Hex).count, 1);
      op.mode.finalizedAt = null;
      assert.deepEqual((await engine.tick()).behind, []);
      assert.equal(store.pointOf(toHex(other) as Hex).count, 1);
    } finally {
      op.close();
    }
  });
}
