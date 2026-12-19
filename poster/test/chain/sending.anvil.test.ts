// The sending path on a real node (anvil), through RpcChain: postFor under the poster key paid by its gas key, a
// raised post landing once, a post past its margin cancelled and never refused on chain, a restart mid-flight, a
// cancelled post a third party lands before its deadline, and the send operator check. The engine's clock follows
// the chain's latest block here, as on a live chain. Needs anvil and a forge build: npm run test:chain.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { parseTransaction } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { entryAt, equal, fromHex, toHex, type Bytes } from "../../../src/index.ts";
import { httpTransport, syncStream } from "../../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, startAnvil, type Anvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain, type ChainConfig } from "../../src/chain.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, type EngineConfig } from "../../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../../src/schedule.ts";
import { Store } from "../../src/store.ts";

// A local node sets no rate limit: the tests do not pace their calls.
const LOCAL = { callsPerSecond: Infinity };
import { TILL, TILLS } from "../fake-chain.ts";

type Hex = `0x${string}`;
let a: Anvil;
let dir: string;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
  await a.finalise();
  // Chain time at the start of a window, its first second safe: the main's turn (SPEC §9, Turns).
  await blocksAt(null, ((await a.time()) / 600n + 1n) * 600n + 1n);
  dir = mkdtempSync(join(tmpdir(), "rp-send-anvil-"));
});
afterEach(() => {
  a?.stop();
  rmSync(dir, { recursive: true, force: true });
});

const CFG: EngineConfig = {
  schedule: { ...DEFAULT_SCHEDULE, windowSeconds: 600, feeCeilingWei: 10n ** 18n },
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  ...SEND_DEFAULTS,
  marginSeconds: 30,
  stuckSeconds: 2,
  ...ROLE_DEFAULTS,
  tills: TILLS,
};
const fresh = () => toHex(new Uint8Array(randomBytes(32))) as Hex;
const entry = () => new Uint8Array(randomBytes(160));
const addr = (k: Hex) => privateKeyToAccount(k).address.toLowerCase() as Hex;

async function poster(sub = "p", set = { poster: [fresh()], gas: [fresh()] }) {
  for (const k of set.gas) await a.fund(fromHex(addr(k), 20));
  const cfg: ChainConfig = { chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: a.url }, { name: "b", url: a.url }], sendUrl: a.url, sendPrivate: true, rpc: LOCAL };
  const chain = new RpcChain(cfg, set);
  await chain.checkSendOperator();
  const clock = { t: 0 };
  await follow(clock);
  const store = Store.open(join(dir, sub));
  const engine = new Engine(store, chain, CFG, () => clock.t);
  await engine.init();
  return { chain, store, engine, clock, set };
}

/** The machine's clock as the chain's latest block has it (a live poster's clock, roughly). */
async function follow(clock: { t: number }): Promise<void> {
  clock.t = Number(await a.time()) * 1000 + 100;
}
/**
 * Under automine, anvil answers eth_sendRawTransaction before its miner seals the block: waits until the pool is
 * empty, so a block whose time a test sets next never carries a transaction sent before it.
 */
async function settled(): Promise<void> {
  if (!(await a.rpc("anvil_getAutomine", []))) return;
  for (let k = 0; k < 200; k++) {
    const s = await a.rpc("txpool_status", []);
    if (BigInt(s.pending) + BigInt(s.queued) === 0n) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("anvil's pool did not drain under automine");
}
/**
 * Blocks at chain times t and t + 1 (anvil_setNextBlockTimestamp): with one slot an epoch the first is then the safe
 * block, the second the latest.
 */
async function blocksAt(clock: { t: number } | null, t: bigint): Promise<void> {
  await settled();
  for (const s of [t, t + 1n]) {
    await a.rpc("anvil_setNextBlockTimestamp", [Number(s)]);
    await a.rpc("evm_mine", []);
  }
  if (clock) await follow(clock);
}
/** Chain time moves on by `s` seconds: its safe block there, the latest a second later. */
async function step(clock: { t: number }, s: number | bigint): Promise<void> {
  await blocksAt(clock, (await a.time()) + BigInt(s));
}

async function stream(tag: "latest" | "finalized" = "latest") {
  await settled();
  const t = httpTransport(a.url, LOCAL);
  return (await syncStream([{ name: "a", transport: t }, { name: "b", transport: t }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { blockTag: tag })).batches;
}

/** Every transaction mined so far, with its receipt: none may have reverted. */
async function receipts(): Promise<{ from: string; to: string | null; status: string; nonce: number }[]> {
  await settled();
  const head = Number(BigInt(await a.rpc("eth_blockNumber", [])));
  const out = [];
  for (let n = 0; n <= head; n++) {
    const b = await a.rpc("eth_getBlockByNumber", [`0x${n.toString(16)}`, true]);
    for (const tx of b.transactions) {
      const r = await a.rpc("eth_getTransactionReceipt", [tx.hash]);
      out.push({ from: tx.from.toLowerCase(), to: tx.to?.toLowerCase() ?? null, status: r.status, nonce: Number(BigInt(tx.nonce)) });
    }
  }
  return out;
}

/**
 * A post that does not get into a block. Anvil drops from its pool what cannot pay the next base fee (measured:
 * a post priced at twice a 1 gwei base fee is gone after one 1,000 gwei block), so a stuck post is a dropped one here.
 */
async function lose(): Promise<void> {
  await a.rpc("anvil_dropAllTransactions", []);
}

/** Our gas key's transactions in blocks, at each nonce. */
async function mined(gas: Hex): Promise<{ nonce: number; hash: string }[]> {
  await settled();
  const head = Number(BigInt(await a.rpc("eth_blockNumber", [])));
  const out = [];
  for (let n = 0; n <= head; n++) {
    for (const tx of (await a.rpc("eth_getBlockByNumber", [`0x${n.toString(16)}`, true])).transactions) {
      if (tx.from.toLowerCase() === gas) out.push({ nonce: Number(BigInt(tx.nonce)), hash: tx.hash as string });
    }
  }
  return out;
}

test("postFor lands under the poster key, sent and paid by its gas key; the poster key never sends", async () => {
  const p = await poster();
  const es = Array.from({ length: 3 }, entry);
  for (const e of es) p.store.add(e, TILL, p.clock.t);
  assert.deepEqual((await p.engine.tick()).posted.length, 1);
  const [b] = await stream();
  assert.equal(toHex(b!.poster), addr(p.set.poster[0]!), "the batch is the poster key's");
  assert.equal(Array.from({ length: 25 }, (_, k) => entryAt(b!.payload!, k)).filter((x) => es.some((e) => equal(e, x))).length, 3);
  const txs = (await receipts()).filter((r) => r.to === toHex(TEST_POOL));
  assert.deepEqual(txs.map((r) => [r.from, r.status]), [[addr(p.set.gas[0]!), "0x1"]], "sent by the gas key");
  assert.equal(await a.rpc("eth_getTransactionCount", [addr(p.set.poster[0]!), "latest"]), "0x0");
  assert.equal(await a.rpc("eth_getBalance", [addr(p.set.poster[0]!), "latest"]), "0x0", "the poster key holds nothing");
  // A second batch takes seq 1 from the stream.
  await step(p.clock, 600);
  const second = await p.engine.tick();
  assert.equal(second.posted.length, 1, JSON.stringify({ ...second, latest: await a.time() }, (_, v) => (typeof v === "bigint" ? String(v) : v)));
  assert.equal((await stream()).filter((x) => toHex(x.poster) === addr(p.set.poster[0]!)).length, 2);
  assert.ok((await receipts()).every((r) => r.status === "0x1"));
});

test("a stuck post is raised at its nonce as the same call and lands once; one past its margin is cancelled, never refused", async () => {
  const p = await poster();
  p.store.add(entry(), TILL, p.clock.t);
  await a.rpc("evm_setAutomine", [false]);
  await p.engine.tick();
  for (let k = 0; k < 2; k++) {
    await lose();
    await step(p.clock, 2);
    assert.equal((await p.engine.tick()).raised.length, 1);
  }
  const [x] = p.store.openBatches();
  const versions = x!.attempts[0]!.txs;
  assert.equal(versions.length, 3);
  assert.equal(new Set(versions.map((v) => parseTransaction(v.raw).data)).size, 1, "the same call each time");
  await a.rpc("evm_mine", []);
  // The earlier prices, sent again by anyone who kept them, can no longer be mined: their nonce is spent.
  for (const v of versions.slice(0, 2)) await assert.rejects(a.rpc("eth_sendRawTransaction", [v.raw]), /nonce too low/i);
  await a.rpc("evm_mine", []);
  assert.equal((await stream()).filter((b) => toHex(b.root) === x!.root).length, 1, "landed once");
  assert.deepEqual(await mined(addr(p.set.gas[0]!)), [{ nonce: 0, hash: versions[2]!.hash }], "one transaction at the nonce: the last raise");

  // A second batch, never in a block until past its margin: cancelled at its nonce, never refused on chain.
  p.store.add(entry(), TILL, p.clock.t);
  await step(p.clock, 600);
  await p.engine.tick();
  const y = p.store.openBatches().find((b) => b.root !== x!.root)!;
  await lose();
  // The latest block 29 s before its turn's deadline: the margin (30 s) is gone.
  await blocksAt(p.clock, y.attempts[0]!.deadline - 30n);
  const r = await p.engine.tick();
  assert.deepEqual(r.cancelled, [y.root]);
  await a.rpc("evm_mine", []);
  await a.rpc("evm_setAutomine", [true]);
  await step(p.clock, 100);
  await a.finalise();
  await follow(p.clock);
  const dead = await p.engine.tick();
  assert.deepEqual([dead.dead, dead.resigned, dead.turn], [[y.root], [], null], "dead in the window's second half: no turn");
  // The key's next turn: the next window's first half.
  await blocksAt(p.clock, (y.attempts[0]!.deadline / 600n + 1n) * 600n + 1n);
  assert.deepEqual((await p.engine.tick()).resigned, [y.root]);
  assert.equal((await stream()).filter((b) => toHex(b.root) === y.root).length, 1, "dead, then the same bytes again under a new Post");
  const all = await receipts();
  assert.equal(all.filter((t) => t.status !== "0x1").length, 0, "no transaction reverted: nothing refused on chain");
  assert.ok(all.some((t) => t.from === addr(p.set.gas[0]!) && t.to === addr(p.set.gas[0]!)), "the cancel: the gas key to itself");
});

test("restart mid-flight: the journaled post is sent again as the same transaction and lands once", async () => {
  const p = await poster("r");
  const e = entry();
  p.store.add(e, TILL, p.clock.t);
  await a.rpc("evm_setAutomine", [false]);
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const hash = x!.attempts[0]!.txs[0]!.hash;
  await a.rpc("anvil_dropAllTransactions", []);
  p.store.close();
  const again = await poster("r", p.set);
  assert.equal(again.store.openBatches().length, 1);
  await step(again.clock, 1);
  await again.engine.tick();
  await a.rpc("evm_mine", []);
  assert.equal((await a.rpc("eth_getTransactionReceipt", [hash])).status, "0x1", "the same signed transaction");
  assert.equal((await stream()).filter((b) => toHex(b.root) === x!.root).length, 1);
  await a.rpc("evm_setAutomine", [true]);
  await step(again.clock, 600);
  await again.engine.tick();
  assert.equal((await stream()).length, 2, "the next batch at nonce 1");
});

test("a cancelled post a third party lands after the cancel is final, before its deadline: once, and its entries never again", async () => {
  const p = await poster();
  const es = Array.from({ length: 3 }, entry);
  for (const e of es) p.store.add(e, TILL, p.clock.t);
  await a.rpc("evm_setAutomine", [false]);
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const call = parseTransaction(x!.attempts[0]!.txs.at(-1)!.raw).data!;
  await lose();
  await blocksAt(p.clock, x!.attempts[0]!.deadline - 30n);
  assert.equal((await p.engine.tick()).cancelled.length, 1);
  await a.rpc("evm_setAutomine", [true]);
  await a.finalise(); // the cancel is final
  await follow(p.clock);
  const before = await p.engine.tick();
  assert.deepEqual([before.dead, before.requeued, before.resigned], [[], [], []]);
  const other = new Uint8Array(randomBytes(20));
  await a.fund(other);
  await a.mined(await a.submit(other, TEST_POOL, call, 1_000_000n), "third party");
  await step(p.clock, 100);
  await a.finalise();
  await follow(p.clock);
  const after = await p.engine.tick();
  assert.deepEqual([after.dead, after.requeued, after.resigned], [[], [], []]);
  await step(p.clock, 600);
  await p.engine.tick();
  await a.finalise();
  await follow(p.clock);
  await p.engine.tick();
  const landed = await stream("finalized");
  assert.equal(landed.filter((b) => toHex(b.root) === x!.root).length, 1);
  assert.equal(toHex(landed.find((b) => toHex(b.root) === x!.root)!.poster), addr(p.set.poster[0]!));
  for (const e of es) assert.equal(landed.flatMap((b) => Array.from({ length: 25 }, (_, k) => entryAt(b.payload!, k))).filter((y) => equal(y, e)).length, 1);
  assert.equal((await receipts()).filter((t) => t.status !== "0x1").length, 0);
});

test("the send operator: one that answers txpool_status, txpool_content or txpool_inspect is refused unless it is the poster's own; simulation reads the stream's refusals", async () => {
  const set = { poster: [fresh()], gas: [fresh()] };
  const base = { chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: a.url }, { name: "b", url: a.url }] as ChainConfig["operators"], rpc: LOCAL };
  await assert.rejects(new RpcChain({ ...base, sendUrl: a.url }, set).checkSendOperator(), /answers txpool_status, so it shows its pool/);
  await new RpcChain({ ...base, sendUrl: a.url, sendPrivate: true }, set).checkSendOperator();
  // Anvil in front of a gate that passes one txpool method (or none) and answers the others as unknown.
  let only: string | null = null;
  const gate = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const method = (JSON.parse(body) as { method: string }[])[0]!.method;
      res.writeHead(200, { "content-type": "application/json" });
      if (method.startsWith("txpool_") && method !== only) {
        res.end(JSON.stringify([{ jsonrpc: "2.0", id: 0, error: { code: -32601, message: `the method ${method} does not exist/is not available` } }]));
        return;
      }
      res.end(await (await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body })).text());
    });
  });
  await new Promise<void>((r) => gate.listen(0, "127.0.0.1", r));
  try {
    const gated = new RpcChain({ ...base, sendUrl: `http://127.0.0.1:${(gate.address() as AddressInfo).port}` }, set);
    await gated.checkSendOperator();
    for (const m of ["txpool_status", "txpool_content", "txpool_inspect"]) {
      only = m;
      await assert.rejects(gated.checkSendOperator(), new RegExp(`answers ${m}, so it shows its pool`));
    }
  } finally {
    gate.close();
  }
  const chain = new RpcChain({ ...base, sendUrl: a.url, sendPrivate: true }, set);
  await a.fund(fromHex(chain.gasAddress(0), 20));
  const head = await a.rpc("eth_getBlockByNumber", ["latest", false]);
  const at = { number: BigInt(head.number), hash: fromHex(head.hash, 32) };
  const payload = new Uint8Array(randomBytes(4000));
  const now = BigInt(head.timestamp);
  const call = async (seq: number, deadline: bigint, sigFor = deadline) => ({
    payload,
    seq,
    deadline,
    sig: await chain.signPost(0, (await import("../../../src/index.ts")).chunkAddress(payload), sigFor, seq),
  });
  assert.equal(await chain.simulate(0, await call(0, now + 600n), at, 250_000n), null);
  assert.equal(await chain.simulate(0, await call(1, now + 600n), at, 250_000n), "BadSeq");
  assert.equal(await chain.simulate(0, await call(0, now - 1n), at, 250_000n), "Expired");
  assert.equal(await chain.simulate(0, await call(0, now + 600n, now + 601n), at, 250_000n), "BadSignature");
  // At the gas the transaction carries: below the calldata floor there is no answer, and nothing is sent.
  await assert.rejects(chain.simulate(0, await call(0, now + 600n), at, 120_000n), /intrinsic gas/);
});
