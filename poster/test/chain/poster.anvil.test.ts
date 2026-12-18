// The poster against a local anvil, through the real RpcChain: signed transactions, the library's two-operator
// reader, the stream contract at the fixtures' address. Windows of 60 s, block times set with
// anvil_setNextBlockTimestamp (one slot an epoch: the safe block is the one before the latest); the fee ceiling is
// lifted (anvil's base fee is far above Base's). Needs anvil and a forge build: npm run test:chain.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { chunkAddress, concat, entryAt, equal, fromHex, spanLE, toHex, type Bytes } from "../../../src/index.ts";
import { STREAM_START, syncStream, httpTransport } from "../../../src/chain/index.ts";
import { CALLS, DECODE } from "../../../src/chain/abi.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain, finalStream } from "../../src/chain.ts";
import { Mirror } from "../../src/mirror.ts";
import { Engine, ROLE_DEFAULTS, type EngineConfig } from "../../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../../src/schedule.ts";
import { Store } from "../../src/store.ts";
import { TILL, TILLS } from "../fake-chain.ts";

// A local node sets no rate limit: the tests do not pace their calls.
const LOCAL = { callsPerSecond: Infinity };

type Hex = `0x${string}`;
let a: Anvil;
let dir: string;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
  await a.finalise(); // the contracts exist at the finalised block, as on any real chain
  dir = mkdtempSync(join(tmpdir(), "rp-poster-anvil-"));
});
afterEach(() => {
  a?.stop();
  rmSync(dir, { recursive: true, force: true });
});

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

/** The poster's clock, following the chain's latest block. */
const clock = { t: 0 };
/**
 * Anvil answers eth_sendRawTransaction before its miner seals the block: waits until the pool is empty, so a block
 * whose time a test sets next never carries a transaction sent before it.
 */
async function settled(): Promise<void> {
  for (let k = 0; k < 200; k++) {
    const s = await a.rpc("txpool_status", []);
    if (BigInt(s.pending) + BigInt(s.queued) === 0n) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error("anvil's pool did not drain");
}
/** Blocks at these chain times; the poster's clock then reads the last. */
async function blocksAt(...times: bigint[]): Promise<void> {
  await settled();
  for (const t of times) {
    await a.rpc("anvil_setNextBlockTimestamp", [Number(t)]);
    await a.rpc("evm_mine", []);
  }
  clock.t = Number(await a.time()) * 1000 + 100;
}
/** The next block (a transaction's, under automine) at chain time t. */
async function nextAt(t: bigint): Promise<void> {
  await a.rpc("anvil_setNextBlockTimestamp", [Number(t)]);
}
/** Three blocks, a second apart: what was latest is final. */
async function finalise(): Promise<void> {
  await settled();
  await a.finalise();
  clock.t = Number(await a.time()) * 1000 + 100;
}
/** The start of a window at least a minute ahead of the chain. */
async function aWindow(): Promise<bigint> {
  return ((await a.time()) / L + 2n) * L;
}

/** A poster set of `keys` key pairs, and its poster keys' addresses (what the other set is told). */
function keySet(keys: number) {
  const fresh = () => Array.from({ length: keys }, () => toHex(new Uint8Array(randomBytes(32))) as Hex);
  const set = { poster: fresh(), gas: fresh() };
  return { set, addresses: set.poster.map((k) => privateKeyToAccount(k).address.toLowerCase() as Hex) };
}

async function poster(keys = 2, cfg: EngineConfig = CFG, sub = "", set = keySet(keys).set, readUrl = a.url) {
  // Only the gas keys are funded: a poster key holds nothing and never sends.
  for (const k of set.gas) await a.fund(Buffer.from(privateKeyToAccount(k).address.slice(2), "hex"));
  const chain = new RpcChain(
    { chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: readUrl }, { name: "b", url: readUrl }], sendUrl: a.url, rpc: LOCAL },
    set,
  );
  const store = Store.open(join(dir, sub));
  const engine = new Engine(store, chain, cfg, () => clock.t);
  await engine.init();
  return { chain, store, engine };
}

type Msg = { jsonrpc: string; id: number; method: string; params: unknown[] };
/**
 * An operator in front of anvil that can show an older finalised block (an operator lagging), or stop giving payloads
 * (no logs, no blocks with their transactions) as one that keeps only recent history does.
 */
async function operatorProxy() {
  const mode = { finalizedAt: null as bigint | null, noPayloads: false };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const parsed = JSON.parse(body) as Msg | Msg[];
      const local: unknown[] = [];
      const forward: Msg[] = [];
      for (const m of Array.isArray(parsed) ? parsed : [parsed]) {
        if (mode.noPayloads && (m.method === "eth_getLogs" || (m.method === "eth_getBlockByNumber" && m.params[1] === true))) {
          local.push({ jsonrpc: "2.0", id: m.id, error: { code: -32000, message: "history not kept" } });
          continue;
        }
        if (mode.finalizedAt !== null && m.method === "eth_getBlockByNumber" && m.params[0] === "finalized") {
          m.params = [`0x${mode.finalizedAt.toString(16)}`, ...m.params.slice(1)];
        }
        forward.push(m);
      }
      const got = forward.length ? ((await (await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(forward) })).json()) as unknown[]) : [];
      const all = [...got, ...local];
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(Array.isArray(parsed) ? all : all[0]));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, mode, close: () => server.close() };
}

const entry = () => new Uint8Array(randomBytes(160));
async function streamEntries(): Promise<Bytes[][]> {
  await settled();
  const t = httpTransport(a.url, LOCAL);
  const s = await syncStream([{ name: "a", transport: t }, { name: "b", transport: t }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { blockTag: "latest" });
  return s.batches.map((b) => Array.from({ length: 25 }, (_, k) => entryAt(b.payload!, k)));
}
const count = (all: Bytes[][], e: Bytes) => all.flat().filter((x) => equal(x, e)).length;

/** Every transaction mined so far that reverted. */
async function reverted(): Promise<string[]> {
  await settled();
  const head = Number(BigInt(await a.rpc("eth_blockNumber", [])));
  const out: string[] = [];
  for (let n = 0; n <= head; n++) {
    for (const tx of (await a.rpc("eth_getBlockByNumber", [`0x${n.toString(16)}`, true])).transactions) {
      if ((await a.rpc("eth_getTransactionReceipt", [tx.hash])).status !== "0x1") out.push(tx.hash);
    }
  }
  return out;
}

test("real transactions: batches land from rotating keys in their turns, entries go out once and leave when final", async () => {
  const W0 = await aWindow();
  await blocksAt(W0 + 1n, W0 + 2n);
  const { store, engine } = await poster();
  const es = Array.from({ length: 30 }, entry);
  for (const e of es) store.add(e, TILL, clock.t);
  await nextAt(W0 + 3n);
  const r0 = await engine.tick();
  assert.deepEqual([r0.posted.length, r0.turn], [1, { window: W0, deadline: W0 + L / 2n - 1n }]);
  await blocksAt(W0 + L + 1n, W0 + L + 2n);
  await nextAt(W0 + L + 3n);
  const r1 = await engine.tick();
  assert.deepEqual([r1.posted.length, r1.finalised], [1, 1], "the first is final a window on");
  await finalise();
  assert.equal((await engine.tick()).finalised, 1);
  assert.equal(store.entries.size, 0);
  const all = await streamEntries();
  assert.equal(all.length, 2);
  for (const e of es) assert.equal(count(all, e), 1);
  const posters = (await syncStream([{ name: "a", transport: httpTransport(a.url, LOCAL) }, { name: "b", transport: httpTransport(a.url, LOCAL) }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { recordsOnly: true })).batches.map((b) => toHex(b.poster));
  assert.notEqual(posters[0], posters[1], "two windows, two keys");
});

test("main and standby on a real node, in turns from block times: the standby takes the window the main missed; each entry once, nothing reverted", async () => {
  const W0 = await aWindow();
  const [W1, W2, HALF] = [W0 + L, W0 + 2n * L, L / 2n];
  const m = keySet(2);
  const s = keySet(1);
  await blocksAt(W0 + 1n, W0 + 2n);
  const main = await poster(2, { ...CFG, role: "main", otherKeys: s.addresses }, "main", m.set);
  const sb = await poster(1, { ...CFG, role: "standby", otherKeys: m.addresses }, "standby", s.set);
  const both = (e: Bytes) => {
    main.store.add(e, TILL, clock.t);
    sb.store.add(e, TILL, clock.t);
  };
  const es = Array.from({ length: 6 }, entry);
  es.forEach(both);
  const turn = (w: bigint, last: bigint) => ({ window: w, deadline: w + last });

  // W0, first half: the main's turn; the standby has none.
  await nextAt(W0 + 3n);
  const m0 = await main.engine.tick();
  assert.deepEqual([m0.posted.length, m0.turn], [1, turn(W0, HALF - 1n)]);
  assert.deepEqual((await sb.engine.tick()).turn, null);
  // W0, second half: the main holds it (its batch is in the first half, as of the safe block); the standby stays out.
  await blocksAt(W0 + HALF + 1n, W0 + HALF + 2n);
  assert.deepEqual((await main.engine.tick()).turn, turn(W0, L - 1n));
  assert.deepEqual((await sb.engine.tick()).turn, null);
  await finalise();
  await main.engine.tick();
  await sb.engine.tick();
  assert.equal(sb.store.entries.size, 0, "the standby dropped what the main's final batch carries");

  // W1: the main is gone. First half: nobody posts. Second half: the standby's turn, its batch carrying the rest.
  const late = Array.from({ length: 3 }, entry);
  late.forEach(both);
  await blocksAt(W1 + 1n, W1 + 2n);
  assert.deepEqual((await sb.engine.tick()).turn, null);
  await blocksAt(W1 + HALF + 1n, W1 + HALF + 2n);
  await nextAt(W1 + HALF + 3n);
  const s1 = await sb.engine.tick();
  assert.deepEqual([s1.posted.length, s1.filler, s1.turn], [1, false, turn(W1, L - 1n)]);
  // The main back too late for W1: no batch of its own in the first half, so no turn.
  const late1 = await main.engine.tick();
  assert.deepEqual([late1.turn, late1.posted], [null, []]);
  await finalise();

  // W2: the main again; the standby's batch is final, so its entries leave the main's queue.
  await blocksAt(W2 + 1n, W2 + 2n);
  await nextAt(W2 + 3n);
  const m2 = await main.engine.tick();
  assert.deepEqual([m2.posted.length, m2.turn], [1, turn(W2, HALF - 1n)]);
  assert.equal(main.store.entries.size, 0);
  assert.deepEqual((await sb.engine.tick()).turn, null);
  await finalise();
  await main.engine.tick();
  await sb.engine.tick();

  const t = httpTransport(a.url, LOCAL);
  const batches = (await syncStream([{ name: "a", transport: t }, { name: "b", transport: t }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { blockTag: "finalized" })).batches;
  const of = (addrs: Hex[]) => batches.filter((b) => addrs.includes(toHex(b.poster) as Hex)).map((b) => [b.time / L, b.time % L < HALF]);
  assert.deepEqual(of(m.addresses), [[W0 / L, true], [W2 / L, true]]);
  assert.deepEqual(of(s.addresses), [[W1 / L, false]]);
  const all = batches.map((b) => Array.from({ length: 25 }, (_, k) => entryAt(b.payload!, k)));
  for (const e of [...es, ...late]) assert.equal(count(all, e), 1);
  assert.equal(main.store.entries.size + sb.store.entries.size, 0);
  assert.deepEqual(await reverted(), []);
});

test("through operators that lag or forget: a finalised block below the points' block is behind, never a contradiction; a payload read once stays known", async () => {
  const W0 = await aWindow();
  await blocksAt(W0 + 1n, W0 + 2n);
  const op = await operatorProxy();
  try {
    const other = new Uint8Array(randomBytes(20)); // a key of the other poster set
    const { store, engine } = await poster(1, { ...CFG, otherKeys: [toHex(other) as Hex] }, "", keySet(1).set, op.url);
    const before = BigInt(await a.rpc("eth_blockNumber", []));
    await nextAt(W0 + 3n);
    await post(a, other, new Uint8Array(randomBytes(4000)));
    await blocksAt(W0 + 4n); // its block is the safe one, not yet final
    await nextAt(W0 + 5n);
    const seen = await engine.tick();
    assert.deepEqual([seen.filler, seen.finalised, seen.posted.length], [false, 0, 1], "read at the safe block with its payload");
    // The operators keep no history from here: the next read finds that payload in no log and no block.
    op.mode.noPayloads = true;
    await finalise();
    const taken = await engine.tick();
    assert.deepEqual([taken.filler, taken.finalised], [false, 2], "both final, the other set's payload kept from the earlier read");
    assert.equal(store.pointOf(toHex(other) as Hex).count, 1);
    // Both operators' finalised block below the one the points were read at, and below the other set's batch.
    op.mode.noPayloads = false;
    op.mode.finalizedAt = before;
    const lagged = await engine.tick();
    assert.deepEqual([lagged.behind, lagged.finalised], [["finalized"], 0]);
    op.mode.finalizedAt = null;
    assert.deepEqual((await engine.tick()).behind, []);
    assert.deepEqual(await reverted(), []);
  } finally {
    op.close();
  }
});

test("a read on a real node keeps to the payload budget it is given: the newest batch's bytes first, the rest shown without theirs until a later read", async () => {
  const W0 = await aWindow();
  await blocksAt(W0 + 1n, W0 + 2n);
  const other = new Uint8Array(randomBytes(20));
  const key = toHex(other) as Hex;
  const { chain, store } = await poster(1, { ...CFG, otherKeys: [key] });
  await nextAt(W0 + 3n);
  await post(a, other, new Uint8Array(randomBytes(4000)));
  await nextAt(W0 + 4n);
  await post(a, other, new Uint8Array(randomBytes(4000)));
  await blocksAt(W0 + 5n);
  const read = async (payloadBudget?: { max: number; first: "oldest" | "newest" }) => {
    const got = await chain.posters("latest", [key], [store.pointOf(key)], store.finalAt, payloadBudget ? { payloadBudget } : {});
    return { bytes: got.posters[0]!.batches.map((b) => b.payload !== null), asked: got.payloadsAsked, left: got.payloadsLeft };
  };
  assert.deepEqual(await read({ max: 0, first: "newest" }), { bytes: [false, false], asked: 0, left: 2 });
  assert.deepEqual(await read({ max: 1, first: "newest" }), { bytes: [false, true], asked: 1, left: 1 });
  // What a read got stays known: the next budget goes to the other.
  assert.deepEqual(await read({ max: 1, first: "newest" }), { bytes: [true, true], asked: 1, left: 0 });
  assert.deepEqual(await read(), { bytes: [true, true], asked: 0, left: 0 });
});

test("poster mode, the program, for a minute on a real node: the minute's line gives the ticks' times, the longest without a look, the clock's distance from the chain at both ends, and how long the thread was held", async () => {
  const set = keySet(1).set;
  for (const k of set.gas) await a.fund(Buffer.from(privateKeyToAccount(k).address.slice(2), "hex"));
  const files = { poster: join(dir, "poster-keys.json"), gas: join(dir, "gas-keys.json") };
  writeFileSync(files.poster, JSON.stringify(set.poster), { mode: 0o600 });
  writeFileSync(files.gas, JSON.stringify(set.gas), { mode: 0o600 });
  const config = join(dir, "poster.json");
  writeFileSync(
    config,
    JSON.stringify({
      mode: "poster",
      chainId: String(TEST_CHAIN_ID),
      stream: toHex(TEST_POOL),
      operators: [
        { name: "a", url: a.url },
        { name: "b", url: a.url },
      ],
      sendUrl: a.url,
      // Anvil shows its pool; here it is the poster's own node.
      sendPrivate: true,
      posterKeysFile: files.poster,
      gasKeysFile: files.gas,
      tills: [],
      dataDir: join(dir, "program"),
      marginSeconds: 30,
      tickSeconds: 2,
      schedule: { feeCeilingWei: String(10n ** 18n) },
      inbox: { host: "127.0.0.1", port: 0, openPerMinute: 10 },
      rpc: { callsPerSecond: 1000 },
    }),
  );
  const program = spawn(process.execPath, ["--import", "tsx", "src/main.ts", config], { cwd: fileURLToPath(new URL("../..", import.meta.url)) });
  let out = "";
  program.stdout.on("data", (d: Buffer) => (out += d.toString()));
  program.stderr.on("data", (d: Buffer) => (out += d.toString()));
  try {
    for (let k = 0; k < 750 && !out.includes(" last minute: "); k++) await new Promise((r) => setTimeout(r, 100));
    const line = /last minute: tick (\d+)\.\.(\d+) ms, longest without a look (\d+)\.\.(\d+) ms, clock less chain (-?\d+)\.\.(-?\d+) s, thread held (\d+)\.\.(\d+) ms\n/.exec(out);
    assert.ok(line, out);
    const [tickLo, tickHi, lookLo, lookHi, offLo, offHi, heldLo, heldHi] = line.slice(1).map(Number) as [number, number, number, number, number, number, number, number];
    assert.ok(tickLo <= tickHi && lookLo <= lookHi && lookHi <= tickHi + 1 && heldLo <= heldHi, line[0]);
    // No block is mined while it runs, so the chain's time stands still and the clock goes on: both ends are there.
    assert.ok(offHi - offLo >= 30, line[0]);
    assert.doesNotMatch(out, /tick failed|tick cut/);
  } finally {
    program.kill();
  }
});

test("the mirror on a real node: page 0 is the stream's records(0, 64) byte for byte, once batch 63 is final", async () => {
  const from = new Uint8Array(20).fill(0x42);
  for (let i = 0; i < 63; i++) await post(a, from, new Uint8Array(randomBytes(4000)));
  await a.finalise();
  const chunks: Bytes[] = [];
  const swarm = {
    async put(c: Bytes) {
      chunks.push(c);
      return chunkAddress(c.slice(8));
    },
  };
  const reader = finalStream({ chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: a.url }, { name: "b", url: a.url }], rpc: LOCAL });
  const mirror = Mirror.open(dir, reader, swarm, { maxPerTick: 100 });
  const run = async () => {
    const r = await mirror.tick();
    return [r.stored, r.paged];
  };
  assert.deepEqual(await run(), [63, 0]);
  await post(a, from, new Uint8Array(randomBytes(4000)));
  assert.deepEqual([await run(), await run()], [[0, 0], [0, 0]], "batch 63 has landed, not yet final");
  await a.finalise();
  assert.deepEqual([await run(), await run(), await run()], [[1, 0], [0, 1], [0, 0]]);
  const view = await a.rpc("eth_call", [{ to: toHex(TEST_POOL), data: toHex(CALLS.records(0, 64)) }, "finalized"]);
  const page = DECODE.records(fromHex(view), 64);
  assert.deepEqual(chunks.filter((c) => c.length === 8 + 4096).map(toHex), [toHex(concat(spanLE(4096), page))]);
  // The mirror's reader leaves the payloads out when asked to, and only then.
  assert.ok((await reader.stream("finalized", STREAM_START, { recordsOnly: true })).batches.every((b) => b.payload === null));
  assert.ok((await reader.stream("finalized", STREAM_START)).batches.every((b) => b.payload !== null));
});

test("mirror mode, the program: 64 batches, then page 0, through a Bee over HTTP, each tick logged", async () => {
  const from = new Uint8Array(20).fill(0x43);
  for (let i = 0; i < 64; i++) await post(a, from, new Uint8Array(randomBytes(4000)));
  await a.finalise();
  const bodies: Buffer[] = [];
  const bee = createServer((req, res) => {
    const parts: Buffer[] = [];
    req.on("data", (d: Buffer) => parts.push(d));
    req.on("end", () => {
      const body = Buffer.concat(parts);
      bodies.push(body);
      res.writeHead(201, { "content-type": "application/json" });
      res.end(JSON.stringify({ reference: toHex(chunkAddress(new Uint8Array(body.subarray(8)))).slice(2) }));
    });
  });
  await new Promise<void>((r) => bee.listen(0, "127.0.0.1", r));
  const config = join(dir, "mirror.json");
  writeFileSync(
    config,
    JSON.stringify({
      mode: "mirror",
      bee: { url: `http://127.0.0.1:${(bee.address() as AddressInfo).port}`, batchId: "ab".repeat(32) },
      mirror: { maxPerTick: 100 },
      chainId: String(TEST_CHAIN_ID),
      stream: toHex(TEST_POOL),
      operators: [
        { name: "a", url: a.url },
        { name: "b", url: a.url },
      ],
      dataDir: join(dir, "mirror"),
      tickSeconds: 1,
      // A local node sets no rate limit (JSON carries no Infinity).
      rpc: { callsPerSecond: 1000 },
    }),
  );
  const program = spawn(process.execPath, ["--import", "tsx", "src/main.ts", config], { cwd: fileURLToPath(new URL("../..", import.meta.url)) });
  let out = "";
  program.stdout.on("data", (d: Buffer) => (out += d.toString()));
  program.stderr.on("data", (d: Buffer) => (out += d.toString()));
  try {
    for (let k = 0; k < 300 && !out.includes("pages 1, next 1"); k++) await new Promise((r) => setTimeout(r, 100));
    assert.match(out, /stored 64, mirrored 64 of 64; pages 0, next 0\n.*stored 0, mirrored 64 of 64; pages 1, next 1\n/);
    assert.equal(bodies.length, 65);
    const view = await a.rpc("eth_call", [{ to: toHex(TEST_POOL), data: toHex(CALLS.records(0, 64)) }, "finalized"]);
    assert.equal(toHex(new Uint8Array(bodies[64]!)), toHex(concat(spanLE(4096), DECODE.records(fromHex(view), 64))));
  } finally {
    program.kill();
    bee.close();
  }
});
