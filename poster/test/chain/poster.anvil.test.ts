// The poster against a local anvil, through the real RpcChain: signed transactions, the library's two-operator
// reader, the stream contract at the fixtures' address. Windows of 2 s; the fee ceiling is lifted (anvil's base
// fee is far above Base's). Needs anvil and a forge build: npm run test:chain.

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

const CFG: EngineConfig = {
  schedule: { ...DEFAULT_SCHEDULE, windowSeconds: 2, feeCeilingWei: 10n ** 18n },
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  deadlineSeconds: 600,
  landTimeoutSeconds: 3,
  resendSeconds: 1,
  ...ROLE_DEFAULTS,
  tills: TILLS,
};

async function poster(keys = 2, cfg: EngineConfig = CFG, sub = "", clock = { t: Math.floor(Date.now() / 2000) * 2000 + 100 }) {
  // (The clock starts at a window's start, so the half-second steps below never cross into another one.)
  const fresh = () => Array.from({ length: keys }, () => toHex(new Uint8Array(randomBytes(32))) as Hex);
  const set = { poster: fresh(), gas: fresh() };
  // Only the gas keys are funded: a poster key holds nothing and never sends.
  for (const k of set.gas) await a.fund(Buffer.from(privateKeyToAccount(k).address.slice(2), "hex"));
  const chain = new RpcChain(
    { chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: a.url }, { name: "b", url: a.url }], sendUrl: a.url },
    set,
  );
  const store = Store.open(join(dir, sub));
  const engine = new Engine(store, chain, cfg, () => clock.t);
  await engine.init();
  return { chain, store, engine, clock };
}

const entry = () => new Uint8Array(randomBytes(160));
async function streamEntries(): Promise<Bytes[][]> {
  const t = httpTransport(a.url);
  const s = await syncStream([{ name: "a", transport: t }, { name: "b", transport: t }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { blockTag: "latest" });
  return s.batches.map((b) => Array.from({ length: 25 }, (_, k) => entryAt(b.payload!, k)));
}
const count = (all: Bytes[][], e: Bytes) => all.flat().filter((x) => equal(x, e)).length;

test("real transactions: batches land from rotating keys, entries go out once and leave when final", async () => {
  const { store, engine, clock } = await poster();
  const es = Array.from({ length: 30 }, entry);
  for (const e of es) store.add(e, TILL, clock.t);
  assert.equal((await engine.tick()).posted.length, 1);
  clock.t += 2000;
  assert.equal((await engine.tick()).posted.length, 1);
  await a.finalise();
  clock.t += 500;
  const r = await engine.tick();
  assert.equal(r.finalised, 2);
  assert.equal(store.entries.size, 0);
  const all = await streamEntries();
  assert.equal(all.length, 2);
  for (const e of es) assert.equal(count(all, e), 1);
  const posters = (await syncStream([{ name: "a", transport: httpTransport(a.url) }, { name: "b", transport: httpTransport(a.url) }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { recordsOnly: true })).batches.map((b) => toHex(b.poster));
  assert.notEqual(posters[0], posters[1], "two windows, two keys");
});

test("a standby on a real node: idle while the main posts, takes over on chain time, filler first, each entry once", async () => {
  // Windows of 2 s; the standby takes over after 2 silent windows; 2 quiet blocks.
  const roles = { handoverQuietBlocks: 2n, standbyWindows: { under: 2, over: 2 } };
  const clock = { t: Math.floor(Date.now() / 2000) * 2000 + 100 };
  const main = await poster(2, { ...CFG, ...roles, role: "main", otherKeys: [] }, "main", clock);
  const sb = await poster(1, { ...CFG, ...roles, role: "standby", otherKeys: main.chain.addresses }, "standby", clock);
  const es = Array.from({ length: 6 }, entry);
  for (const e of es) {
    main.store.add(e, TILL, clock.t);
    sb.store.add(e, TILL, clock.t);
  }
  assert.equal((await main.engine.tick()).posted.length, 1);
  assert.equal((await sb.engine.tick()).standby, "idle");
  await a.finalise();
  // The main is gone. Chain time moves 3 windows on; the standby sees 2 silent windows and takes over.
  const late = Array.from({ length: 3 }, entry);
  for (const e of late) sb.store.add(e, TILL, clock.t);
  await a.rpc("evm_increaseTime", [7]);
  await a.rpc("evm_mine", []);
  clock.t += 7000;
  const first = await sb.engine.tick();
  assert.equal(first.standby, "active");
  assert.equal(first.filler, true);
  assert.equal(first.posted.length, 1);
  clock.t += 2000;
  await a.rpc("evm_increaseTime", [2]);
  await a.rpc("anvil_mine", ["0x3"]);
  const second = await sb.engine.tick();
  assert.equal(second.filler, false);
  assert.equal(second.posted.length, 1);
  await a.finalise();
  clock.t += 500;
  await sb.engine.tick();
  const all = await streamEntries();
  assert.equal(all.length, 3);
  for (const e of [...es, ...late]) assert.equal(count(all, e), 1);
  assert.equal(sb.store.entries.size, 0);
});

test("a lost post is replaced at its nonce on a real node; its entries then go out once", async () => {
  const { store, engine, clock } = await poster();
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) store.add(e, TILL, clock.t);
  await a.rpc("evm_setAutomine", [false]);
  await engine.tick();
  await a.rpc("anvil_dropAllTransactions", []);
  await a.rpc("evm_mine", []);
  clock.t += 4000;
  const r = await engine.tick();
  assert.equal(r.cancelled.length, 1);
  await a.rpc("evm_mine", []);
  await a.rpc("evm_setAutomine", [true]);
  clock.t += 500;
  assert.equal((await engine.tick()).requeued.length, 0, "the cancel is mined, not final");
  await a.finalise();
  assert.equal((await engine.tick()).requeued.length, 1);
  assert.equal(store.queued().length, 4);
  clock.t += 2000;
  await engine.tick();
  await a.finalise();
  clock.t += 500;
  await engine.tick();
  const all = await streamEntries();
  for (const e of es) assert.equal(count(all, e), 1);
  assert.equal(store.entries.size, 0);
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
  const reader = finalStream({ chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: a.url }, { name: "b", url: a.url }] });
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
