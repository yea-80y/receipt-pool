// A tick's reads share one request for their blocks: the real chain port on a local anvil, each operator behind a
// proxy that writes down what it is asked and can fail, delay or change an answer. What is held and for how long,
// what a failure leaves, where the base fee comes from, and what a read under no tick's signal does. Needs anvil and
// a forge build.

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
import { toHex } from "../../../src/index.ts";
import { SyncError, type BlockTag } from "../../../src/chain/index.ts";
import { CALLS } from "../../../src/chain/abi.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, startAnvil, type Anvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain } from "../../src/chain.ts";
import { Engine, ROLE_DEFAULTS, type EngineConfig } from "../../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../../src/schedule.ts";
import { Store } from "../../src/store.ts";
import { TILLS } from "../fake-chain.ts";

type Hex = `0x${string}`;
type Msg = { jsonrpc: string; id: number; method: string; params: unknown[] };
type Res = { jsonrpc: string; id: number; result?: unknown; error?: unknown };

let a: Anvil;
let dir: string;
const closing: (() => void)[] = [];
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
  await a.finalise();
  dir = mkdtempSync(join(tmpdir(), "rp-heads-anvil-"));
});
afterEach(() => {
  for (const close of closing.splice(0)) close();
  a?.stop();
  rmSync(dir, { recursive: true, force: true });
});

const TAGS: readonly BlockTag[] = ["finalized", "safe", "latest"];
const FIRST = ["chainId", "finalized", "safe", "latest"];
const pause = (ms: number) => new Promise((r) => setTimeout(r, ms));
const isHead = (m: Msg) => m.method === "eth_call" && (m.params[0] as { data: string }).data === toHex(CALLS.head());

/** An operator in front of anvil that writes down each request and can refuse one, hold one back, or change a result. */
async function proxy() {
  const requests: Msg[][] = [];
  const mode = {
    down: null as ((batch: Msg[]) => boolean) | null,
    delay: null as ((batch: Msg[]) => number) | null,
    change: null as ((m: Msg, result: unknown) => unknown) | null,
  };
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      const parsed = JSON.parse(body) as Msg | Msg[];
      const batch = Array.isArray(parsed) ? parsed : [parsed];
      requests.push(batch);
      if (mode.down?.(batch)) {
        res.writeHead(503);
        return void res.end("down");
      }
      const wait = mode.delay?.(batch) ?? 0;
      if (wait) await pause(wait);
      let got: Res[];
      try {
        got = (await (await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(batch) })).json()) as Res[];
      } catch {
        // The node is gone: the test is over, and whoever still asks is told so.
        res.writeHead(502);
        return void res.end("no node");
      }
      const out = got.map((r) => {
        const m = batch.find((x) => x.id === r.id)!;
        return mode.change && "result" in r ? { ...r, result: mode.change(m, r.result) } : r;
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(Array.isArray(parsed) ? out : out[0]));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  closing.push(() => server.close());
  return {
    url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    requests,
    mode,
    /** The requests that asked which blocks to read at, each as the list of what it asked for. */
    blocks: () =>
      requests
        .filter((b) => b.some((m) => m.method === "eth_chainId"))
        .map((b) => b.map((m) => (m.method === "eth_chainId" ? "chainId" : String(m.params[0])))),
    /** The requests that read the stream (a read's first is its head), and the ones that asked for blocks, in order. */
    order: () => requests.flatMap((b) => (b.some((m) => m.method === "eth_chainId") ? ["blocks"] : b.some(isHead) ? ["read"] : [])),
  };
}
type Proxy = Awaited<ReturnType<typeof proxy>>;

async function setup(headsHeldMs?: number) {
  const [x, y, send] = [await proxy(), await proxy(), await proxy()];
  const fresh = () => [toHex(new Uint8Array(randomBytes(32))) as Hex];
  const set = { poster: fresh(), gas: fresh() };
  for (const k of set.gas) await a.fund(Buffer.from(privateKeyToAccount(k).address.slice(2), "hex"));
  const chain = new RpcChain(
    {
      chainId: TEST_CHAIN_ID,
      stream: toHex(TEST_POOL) as Hex,
      operators: [
        { name: "a", url: x.url },
        { name: "b", url: y.url },
      ],
      sendUrl: send.url,
      rpc: { callsPerSecond: Infinity },
      ...(headsHeldMs === undefined ? {} : { headsHeldMs }),
    },
    set,
  );
  const read = (tag: BlockTag, signal?: AbortSignal) => chain.posters(tag, chain.addresses, [], null, signal ? { signal } : {});
  /** A new tick, named to the chain: its signal. */
  const tick = () => {
    const ctl = new AbortController();
    chain.oneTick(ctl.signal);
    return ctl;
  };
  const forget = () => [x, y, send].forEach((p) => (p.requests.length = 0));
  return { x, y, send, chain, set, read, tick, forget };
}

const named = async (tag: string) => (await a.rpc("eth_getBlockByNumber", [tag, false])) as { number: string; hash: string; timestamp: string; baseFeePerGas: string };
const own = (tag: BlockTag) => ["chainId", tag, "latest"];
/** What the send operator was asked for a block. */
const sendBlocks = (p: Proxy) => p.requests.flat().filter((m) => m.method === "eth_getBlockByNumber").length;
const isSync = (kind: string, text: RegExp) => (e: unknown) => e instanceof SyncError && e.kind === kind && text.test(e.message);

test("a tick's three reads ask each operator once for their blocks, and its base fee is the latest block's: the send operator is not asked", async () => {
  const p = await setup();
  const t = p.tick().signal;
  for (const tag of TAGS) {
    const got = await p.read(tag, t);
    const block = await named(tag);
    assert.deepEqual([got.block.number, toHex(got.block.hash)], [BigInt(block.number), block.hash], tag);
  }
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST], [FIRST]]);
  assert.deepEqual(p.x.order(), ["blocks", "read", "read", "read"]);
  assert.equal(await p.chain.baseFee(t), BigInt((await named("latest")).baseFeePerGas));
  assert.equal(sendBlocks(p.send), 0);
  // The next tick asks again, once.
  const next = p.tick().signal;
  for (const tag of TAGS) await p.read(tag, next);
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST, FIRST], [FIRST, FIRST]]);
});

test("a read under no signal, under one no tick was named with, or under an earlier tick's asks for its own block, and the base fee then comes from the send operator", async () => {
  const p = await setup();
  const fee = BigInt((await named("latest")).baseFeePerGas);
  const stop = new AbortController(); // as the program's stop signal: it is never named
  const earlier = p.tick().signal;
  p.tick();
  for (const [what, signal] of [["no signal", undefined], ["a signal never named", stop.signal], ["an earlier tick's signal", earlier]] as const) {
    p.forget();
    for (const tag of TAGS) await p.read(tag, signal);
    assert.deepEqual([p.x.blocks(), p.y.blocks()], [TAGS.map(own), TAGS.map(own)], what);
    assert.equal(await p.chain.baseFee(signal), fee, what);
    assert.equal(sendBlocks(p.send), 1, what);
  }
  // In a tick, before its latest read: nothing agreed to take it from yet.
  const t = p.tick().signal;
  await p.read("finalized", t);
  await p.read("safe", t);
  p.forget();
  assert.equal(await p.chain.baseFee(t), fee);
  assert.equal(sendBlocks(p.send), 1);
  // And the latest read of the tick before says nothing of this one.
  await p.read("latest", t);
  p.forget();
  assert.equal(await p.chain.baseFee(p.tick().signal), fee);
  assert.equal(sendBlocks(p.send), 1);
});

test("only an answer is held: a request for the blocks that fails is that read's failure, and the next read asks again", async () => {
  const p = await setup();
  const t = p.tick().signal;
  let fail = 1;
  p.y.mode.down = () => fail-- > 0;
  await assert.rejects(p.read("finalized", t), isSync("rpc", /^rpc: b: HTTP 503$/));
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST], [FIRST]], "asked once: the read does not try again itself");
  assert.equal(p.x.order().filter((o) => o === "read").length, 0, "and reads nothing");
  await p.read("safe", t);
  await p.read("latest", t);
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST, FIRST], [FIRST, FIRST]], "the safe read asked again, the latest read used its answer");
  assert.equal(await p.chain.baseFee(t), BigInt((await named("latest")).baseFeePerGas));
});

test("a tag the operators do not agree a block for: the other tags' reads go on at the blocks held, that tag's read asks once more and fails as its own would", async () => {
  const p = await setup();
  // Operator b shows another block as the safe one, whenever asked.
  p.y.mode.change = (m, r) => (m.method === "eth_getBlockByNumber" && m.params[0] === "safe" ? { ...(r as object), hash: `0x${"5a".repeat(32)}` } : r);
  const t = p.tick().signal;
  await p.read("finalized", t);
  assert.deepEqual(p.x.blocks(), [FIRST]);
  await assert.rejects(p.read("safe", t), isSync("operators-disagree", /safe block \d+$/));
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST, FIRST], [FIRST, FIRST]], "once more, in one request, not again and again");
  await p.read("latest", t);
  assert.deepEqual(p.x.blocks(), [FIRST, FIRST], "the latest read is at the blocks the safe read's request agreed");
  assert.deepEqual(p.x.order(), ["blocks", "read", "blocks", "read"]);
  // The read that asks for the blocks and finds its own tag failed does not ask again.
  p.y.mode.change = (m, r) => (m.method === "eth_getBlockByNumber" && m.params[0] === "finalized" ? { ...(r as object), hash: `0x${"5b".repeat(32)}` } : r);
  p.forget();
  const next = p.tick().signal;
  await assert.rejects(p.read("finalized", next), isSync("operators-disagree", /finalised block \d+$/));
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST], [FIRST]]);
  await p.read("safe", next);
  await p.read("latest", next);
  assert.deepEqual(p.x.blocks(), [FIRST], "the other tags were agreed in that one request");
});

test("blocks are held only while young: a read that finds them older asks for new ones, and one that finds them young reads at them though the chain has moved", async () => {
  const p = await setup(2_000);
  const t = p.tick().signal;
  const first = await p.read("latest", t);
  await a.rpc("evm_mine", []);
  await pause(300);
  const young = await p.read("latest", t);
  assert.equal(young.block.number, first.block.number, "still at the block held");
  assert.deepEqual(p.x.blocks(), [FIRST]);
  assert.ok(young.headsAgeMs! >= 300 && young.headsAgeMs! < 2_000, `the read says how old its block's answers are: ${young.headsAgeMs}`);
  assert.ok(first.headsAgeMs! < 250, `${first.headsAgeMs}`);
  await pause(1_800);
  const old = await p.read("latest", t);
  assert.equal(old.block.number, first.block.number + 1n, "at the block now latest");
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST, FIRST], [FIRST, FIRST]]);
  assert.ok(old.headsAgeMs! < 250, `${old.headsAgeMs}`);
  // The new ones are held in their turn.
  await p.read("safe", t);
  assert.deepEqual(p.x.blocks(), [FIRST, FIRST]);
  // Held for no time at all: every read asks.
  const none = await setup(0);
  const s = none.tick().signal;
  for (const tag of TAGS) await none.read(tag, s);
  assert.deepEqual(none.x.blocks(), [FIRST, FIRST, FIRST]);
  // With no time given: five seconds, half the freshness window the engine has when none is given.
  const usual = await setup();
  const u = usual.tick().signal;
  await usual.read("latest", u);
  await pause(4_000);
  await usual.read("safe", u);
  assert.deepEqual(usual.x.blocks(), [FIRST]);
  await pause(1_100);
  await usual.read("latest", u);
  assert.deepEqual(usual.x.blocks(), [FIRST, FIRST]);
});

test("operators that show the agreed latest block with different base fees give no base fee: an error, and the send operator is not asked instead", async () => {
  const p = await setup();
  p.y.mode.change = (m, r) => (m.method === "eth_getBlockByNumber" && m.params[0] === "latest" ? { ...(r as object), baseFeePerGas: "0x1" } : r);
  const t = p.tick().signal;
  for (const tag of TAGS) await p.read(tag, t);
  await assert.rejects(p.chain.baseFee(t), /do not show one base fee/);
  assert.equal(sendBlocks(p.send), 0);
  // A tick stopped has no base fee either, only the stop.
  p.y.mode.change = null;
  const ctl = p.tick();
  for (const tag of TAGS) await p.read(tag, ctl.signal);
  ctl.abort(new Error("stop"));
  await assert.rejects(p.chain.baseFee(ctl.signal), { name: "Stopped" });
  p.forget();
  await assert.rejects(p.read("latest", ctl.signal), { name: "Stopped" });
  assert.deepEqual([p.x.requests.length, p.y.requests.length], [0, 0]);
  // Nor is a stopped tick's first read asked its blocks.
  const early = p.tick();
  early.abort(new Error("stop"));
  await assert.rejects(p.read("finalized", early.signal), { name: "Stopped" });
  assert.deepEqual([p.x.requests.length, p.y.requests.length], [0, 0]);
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

test("the engine on a real node, its ticks named: a batch lands from one request for the blocks and no question to the send operator about the base fee; the clock is compared with the chain as of that request; no base fee, no send; the veto as before", async () => {
  const p = await setup();
  // The engine's clock: the chain's latest time when set, moving on with the machine's.
  const clock = { base: 0, since: 0 };
  const now = () => clock.base + (performance.now() - clock.since);
  const blocksAt = async (...times: bigint[]) => {
    for (const t of times) {
      await a.rpc("anvil_setNextBlockTimestamp", [Number(t)]);
      await a.rpc("evm_mine", []);
    }
    clock.base = Number(await a.time()) * 1000 + 100;
    clock.since = performance.now();
  };
  const engine = new Engine(Store.open(join(dir, "engine")), p.chain, CFG, now);
  await engine.init();
  const tick = () => engine.tick({ signal: p.tick().signal });
  const W0 = ((await a.time()) / L + 2n) * L;
  await blocksAt(W0 + 1n, W0 + 2n);

  // The stream's reads are slow, so the latest read returns well over a second after the blocks were named.
  p.x.mode.delay = (b) => (b.some(isHead) ? 500 : 0);
  p.forget();
  const first = await tick();
  assert.deepEqual([first.posted.length, first.failed, first.vetoed], [1, [], false]);
  assert.deepEqual([p.x.blocks(), p.y.blocks()], [[FIRST], [FIRST]]);
  assert.equal(sendBlocks(p.send), 0, "the base fee came with the blocks");
  assert.equal(first.clockOffset, 0, "the clock as the blocks were named, not as the last read returned 1.5 s later");
  p.x.mode.delay = null;

  // The operators show the latest block with different base fees: nothing can be priced, so nothing is sent.
  await blocksAt(W0 + L + 1n, W0 + L + 2n);
  p.y.mode.change = (m, r) => (m.method === "eth_getBlockByNumber" && m.params[0] === "latest" ? { ...(r as object), baseFeePerGas: "0x1" } : r);
  p.forget();
  const unpriced = await tick();
  assert.deepEqual([unpriced.posted.length, unpriced.vetoed], [0, false]);
  assert.equal(unpriced.failed.length, 1);
  assert.match(unpriced.failed[0]!, /^the base fee: the reading operators do not show one base fee/);
  assert.equal(sendBlocks(p.send), 0);
  p.y.mode.change = null;
  assert.deepEqual([(await tick()).posted.length], [1], "priced again, the window's batch goes out");

  // The machine's clock 11 s from the latest block: the veto, whatever the blocks' age.
  await blocksAt(W0 + 2n * L + 1n, W0 + 2n * L + 2n);
  clock.base += 11_000;
  const vetoed = await tick();
  assert.deepEqual([vetoed.vetoed, vetoed.posted.length], [true, 0]);
});

test("the freshness veto on a tick whose first blocks aged past the hold: its later reads ask again, and the tick judges the block now latest, not the one held", async () => {
  // Held 1 s, half a 2 s freshness window, as the program sets it.
  const p = await setup(1_000);
  const clock = { base: 0, since: 0 };
  const now = () => clock.base + (performance.now() - clock.since);
  const mineAt = async (t: bigint) => {
    await a.rpc("anvil_setNextBlockTimestamp", [Number(t)]);
    await a.rpc("evm_mine", []);
  };
  const W0 = ((await a.time()) / L + 2n) * L;
  await mineAt(W0 + 1n);
  clock.base = Number(await a.time()) * 1000 + 100;
  clock.since = performance.now();
  const engine = new Engine(Store.open(join(dir, "engine")), p.chain, { ...CFG, freshnessSeconds: 2 }, now);
  await engine.init();
  // The finalised read is slow: 2.5 s after the tick's blocks were named, a block 2 s later than the one named has come.
  let slowed = false;
  p.x.mode.delay = (b) => (b.some(isHead) && !slowed ? ((slowed = true), 2_500) : 0);
  const mined = pause(1_000).then(() => mineAt(W0 + 3n));
  p.forget();
  const r = await engine.tick({ signal: p.tick().signal });
  await mined;
  // The block judged is the new one, about 0.6 s from the clock, not the one held, 2.6 s from it: named once at the
  // start and once more after the hold.
  assert.equal(r.vetoed, false);
  assert.deepEqual(p.x.blocks(), [FIRST, FIRST]);
});

test("the program names each tick: one request for the blocks a tick, held for half the freshness window and no longer", async () => {
  const run = async (freshnessSeconds: number | undefined, sub: string, slow: number): Promise<string[]> => {
    const [x, y] = [await proxy(), await proxy()];
    x.mode.delay = (b) => (b.some(isHead) ? slow : 0);
    const fresh = () => [toHex(new Uint8Array(randomBytes(32))) as Hex];
    const set = { poster: fresh(), gas: fresh() };
    for (const k of set.gas) await a.fund(Buffer.from(privateKeyToAccount(k).address.slice(2), "hex"));
    const files = { poster: join(dir, `${sub}-poster-keys.json`), gas: join(dir, `${sub}-gas-keys.json`) };
    writeFileSync(files.poster, JSON.stringify(set.poster), { mode: 0o600 });
    writeFileSync(files.gas, JSON.stringify(set.gas), { mode: 0o600 });
    const config = join(dir, `${sub}.json`);
    writeFileSync(
      config,
      JSON.stringify({
        mode: "poster",
        chainId: String(TEST_CHAIN_ID),
        stream: toHex(TEST_POOL),
        operators: [
          { name: "a", url: x.url },
          { name: "b", url: y.url },
        ],
        sendUrl: a.url,
        sendPrivate: true,
        posterKeysFile: files.poster,
        gasKeysFile: files.gas,
        tills: [],
        dataDir: join(dir, sub),
        marginSeconds: 30,
        ...(freshnessSeconds === undefined ? {} : { freshnessSeconds }),
        tickSeconds: 1,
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
      // Three ticks' reads, and the fourth tick's blocks.
      for (let k = 0; k < 300 && x.order().filter((o) => o === "read").length < 10; k++) await pause(100);
      assert.doesNotMatch(out, /tick failed|tick cut/);
      assert.deepEqual([...new Set(x.blocks().map((b) => b.join(" ")))], [FIRST.join(" ")], out);
      assert.deepEqual([...new Set(y.blocks().map((b) => b.join(" ")))], [FIRST.join(" ")], out);
      return x.order().slice(0, 12);
    } finally {
      program.kill();
    }
  };
  const tick = ["blocks", "read", "read", "read"];
  // A tick whose reads take 0.1 s each, under the default window of 10 s: its blocks stay young.
  assert.deepEqual((await run(undefined, "young", 100)).slice(0, 8), [...tick, ...tick]);
  // A window of 2 s holds blocks for 1 s; reads of 0.6 s each: the third finds them older and asks again.
  const again = ["blocks", "read", "read", "blocks", "read"];
  assert.deepEqual((await run(2, "old", 600)).slice(0, 10), [...again, ...again]);
});
