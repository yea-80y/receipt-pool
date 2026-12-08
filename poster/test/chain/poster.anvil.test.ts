// The poster against a local anvil, through the real RpcChain: signed transactions, the library's two-operator
// reader, the stream contract at the fixtures' address. Windows of 2 s; the fee ceiling is lifted (anvil's base
// fee is far above Base's). Needs anvil and a forge build: npm run test:chain.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { entryAt, equal, toHex, type Bytes } from "../../../src/index.ts";
import { syncStream, httpTransport } from "../../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, startAnvil, type Anvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain } from "../../src/chain.ts";
import { Engine, ROLE_DEFAULTS, type EngineConfig } from "../../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../../src/schedule.ts";
import { Store } from "../../src/store.ts";
import { SELLER, SELLERS } from "../fake-chain.ts";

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
  landTimeoutSeconds: 3,
  resendSeconds: 1,
  ...ROLE_DEFAULTS,
  sellers: SELLERS,
};

async function poster(keys = 2, cfg: EngineConfig = CFG, sub = "", clock = { t: Math.floor(Date.now() / 2000) * 2000 + 100 }) {
  // (The clock starts at a window's start, so the half-second steps below never cross into another one.)
  const priv = Array.from({ length: keys }, () => toHex(new Uint8Array(randomBytes(32))) as Hex);
  for (const k of priv) await a.fund(Buffer.from(privateKeyToAccount(k).address.slice(2), "hex"));
  const chain = new RpcChain(
    { chainId: TEST_CHAIN_ID, stream: toHex(TEST_POOL) as Hex, operators: [{ name: "a", url: a.url }, { name: "b", url: a.url }] },
    priv,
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
  for (const e of es) store.add(e, SELLER, clock.t);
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
    main.store.add(e, SELLER, clock.t);
    sb.store.add(e, SELLER, clock.t);
  }
  assert.equal((await main.engine.tick()).posted.length, 1);
  assert.equal((await sb.engine.tick()).standby, "idle");
  await a.finalise();
  // The main is gone. Chain time moves 3 windows on; the standby sees 2 silent windows and takes over.
  const late = Array.from({ length: 3 }, entry);
  for (const e of late) sb.store.add(e, SELLER, clock.t);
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
  for (const e of es) store.add(e, SELLER, clock.t);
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
