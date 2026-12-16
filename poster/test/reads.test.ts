// What the poster reads (SPEC §9, D19; Fable's round-2 F4): the batches of its own set's keys and the other set's,
// each key's through its own chain, and nobody else's. A batch of any other key settles nothing; a batch of either
// set whose payload no source gives makes every batch filler only; a read below the block the points were read at is
// an operator's lag, tried again, and at or past it a key with fewer batches than its point is a contradiction.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { buildBatch, chunkAddress, entryAt, equal, toHex, type Bytes } from "../../src/index.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, type EngineConfig } from "../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { FakeChain, STRANGER, TILL, TILLS, posterAddress } from "./fake-chain.ts";

type Hex = `0x${string}`;
const W = 600;
const T0 = 1000 * W * 1000 + 1000;
const OTHER = posterAddress(9);
const CFG: EngineConfig = {
  schedule: DEFAULT_SCHEDULE,
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  ...SEND_DEFAULTS,
  marginSeconds: 30,
  ...ROLE_DEFAULTS,
  otherKeys: [toHex(OTHER) as Hex],
  tills: TILLS,
};

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function setup(keys = 1) {
  const d = mkdtempSync(join(tmpdir(), "rp-reads-"));
  dirs.push(d);
  const clock = { t: T0 };
  const chain = new FakeChain(keys, () => clock.t);
  let store = Store.open(d);
  let engine = new Engine(store, chain, CFG, () => clock.t);
  await engine.init();
  return {
    dir: d,
    chain,
    advance: (s: number) => (clock.t += s * 1000),
    restart: async () => {
      store.close();
      store = Store.open(d);
      engine = new Engine(store, chain, CFG, () => clock.t);
      await engine.init();
    },
    get store() {
      return store;
    },
    get engine() {
      return engine;
    },
  };
}

const entry = () => new Uint8Array(randomBytes(160));
const carrying = (...es: Bytes[]) => buildBatch(Array.from({ length: 25 }, (_, k) => es[k] ?? new Uint8Array(randomBytes(160))));
const rootOf = (b: Bytes) => toHex(chunkAddress(b)) as Hex;
/** How often `e` is in batches of the given posters. */
const inBatchesOf = (chain: FakeChain, e: Bytes, posters: Bytes[]) =>
  chain.landed
    .filter((b) => posters.some((p) => equal(p, b.poster)))
    .reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);

test("a stranger's final batch holding a waiting entry settles nothing: never read, and the entry goes out once in our set's batches", async () => {
  const p = await setup(2);
  const e = entry();
  p.store.add(e, TILL, T0);
  p.chain.external(carrying(e), STRANGER);
  p.chain.finalise();
  const r = await p.engine.tick();
  assert.deepEqual([r.finalised, r.held, r.filler, r.posted], [0, 0, false, ["w:1000"]], "taken in nowhere, holding nothing back");
  assert.equal(p.store.add(e, TILL, T0), "duplicate", "still waiting, never final");
  p.chain.mine();
  p.chain.finalise();
  assert.equal((await p.engine.tick()).finalised, 1);
  const sets = [posterAddress(0), posterAddress(1), OTHER];
  assert.equal(inBatchesOf(p.chain, e, sets), 1, "once in the batches of the two poster sets");
  assert.equal(p.store.entries.size, 0);
  assert.equal(p.store.add(e, TILL, T0), "in-stream", "final in our own batch");
  assert.deepEqual(new Set(p.chain.asked), new Set(sets.map((a) => toHex(a))), "the two sets' keys and nobody else's");
});

test("a batch of the other set whose payload no source gives: every batch filler only until it is read, then its entries never again", async () => {
  const p = await setup(1);
  const es = [entry(), entry(), entry()];
  for (const e of es) p.store.add(e, TILL, T0);
  const theirs = carrying(es[0]!);
  p.chain.external(theirs, OTHER);
  p.chain.hidden.add(rootOf(theirs));
  p.chain.finalise();
  const first = await p.engine.tick();
  assert.deepEqual([first.filler, first.posted, first.finalised], [true, ["w:1000"], 0]);
  p.chain.mine();
  p.chain.finalise();
  assert.equal((await p.engine.tick()).finalised, 1, "our own batch final, theirs not taken in while unknown");
  p.advance(W);
  p.chain.makeSafe();
  const second = await p.engine.tick();
  assert.deepEqual([second.filler, second.posted], [true, ["w:1001"]], "final but unknown: still filler only");
  p.chain.mine();
  p.chain.finalise();
  for (const e of es) assert.equal(inBatchesOf(p.chain, e, [posterAddress(0)]), 0, "nothing went out beside it");
  // Its payload is found: taken in, its entry final, the others go out.
  p.chain.hidden.clear();
  p.advance(W);
  p.chain.makeSafe();
  const third = await p.engine.tick();
  assert.deepEqual([third.filler, third.finalised], [false, 2]);
  assert.equal(p.store.add(es[0]!, TILL, T0), "in-stream");
  p.chain.mine();
  p.chain.finalise();
  await p.engine.tick();
  for (const e of es) assert.equal(inBatchesOf(p.chain, e, [posterAddress(0), OTHER]), 1);
  assert.equal(p.store.entries.size, 0);
});

test("a key's final batches are taken in up to its first unknown payload and no further: the rest wait, held, until it is found", async () => {
  const p = await setup(1);
  const es = [entry(), entry()];
  for (const e of es) p.store.add(e, TILL, T0);
  const first = carrying(es[0]!);
  p.chain.external(first, OTHER);
  p.chain.hidden.add(rootOf(first));
  p.chain.external(carrying(es[1]!), OTHER);
  p.chain.finalise();
  const r = await p.engine.tick();
  assert.deepEqual([r.finalised, r.filler, r.held], [0, true, 1], "neither taken in; the second's entry held");
  assert.equal(p.store.pointOf(toHex(OTHER) as Hex).count, 0, "the point stays before the unknown one");
  p.chain.hidden.clear();
  p.chain.mine();
  p.chain.finalise();
  p.advance(1);
  const s = await p.engine.tick();
  assert.equal(s.filler, false);
  assert.equal(p.store.pointOf(toHex(OTHER) as Hex).count, 2);
  for (const e of es) assert.equal(p.store.add(e, TILL, T0), "in-stream");
});

test("the store keys a final batch's point by its lowercase address, whatever case it is handed in, across a restart", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-reads-"));
  dirs.push(d);
  const upper = `0x${"AB".repeat(20)}` as Hex;
  const lowerHex = upper.toLowerCase() as Hex;
  let store = Store.open(d);
  store.final({ poster: upper, index: 3, root: `0x${"11".repeat(32)}`, ids: [], count: 1, fingerprint: `0x${"22".repeat(26)}`, block: 5n, time: 9n, at: 7n });
  for (const s of [store, ((store.close(), (store = Store.open(d))))]) {
    assert.equal(s.pointOf(lowerHex).count, 1);
    assert.equal(s.pointOf(upper).count, 1);
    assert.deepEqual([...s.finals.keys()], [lowerHex]);
  }
  store.close();
});

test("an unknown payload in our own set's batch, or no safe read at all, is filler only too", async () => {
  const p = await setup(1);
  const e = entry();
  p.store.add(e, TILL, T0);
  p.chain.external(carrying(), posterAddress(0));
  p.chain.hidden.add(rootOf(p.chain.landed[0]!.payload));
  const r = await p.engine.tick();
  assert.deepEqual([r.filler, r.posted], [true, ["w:1000"]]);
  p.chain.hidden.clear();
  p.chain.lag.safe = 1_000;
  p.chain.mine();
  p.chain.finalise();
  p.advance(W);
  const s = await p.engine.tick();
  assert.deepEqual([s.behind, s.filler], [["safe"], true]);
  // A new window's first half by the latest block: still no turn, the right comes from the safe block only.
  assert.deepEqual([s.turn, s.posted], [null, []]);
});

test("a read below the block the points were read at is a lag: nothing judged, tried again; after a restart too", async () => {
  const p = await setup(1);
  const e = entry();
  p.store.add(e, TILL, T0);
  await p.engine.tick();
  p.chain.mine();
  p.chain.finalise();
  assert.equal((await p.engine.tick()).finalised, 1);
  const at = p.store.finalAt;
  assert.equal(at, p.chain.finalBlock, "the point carries the block it was read at");
  // Every operator's finalised block below it: a lag, not a contradiction, whatever the key now seems to hold.
  p.chain.lag.finalized = 1_000;
  p.advance(1);
  const lagged = await p.engine.tick();
  assert.deepEqual([lagged.behind, lagged.finalised], [["finalized"], 0]);
  await p.restart();
  assert.equal(p.store.finalAt, at, "the block is in the journal");
  assert.deepEqual((await p.engine.tick()).behind, ["finalized"]);
  // A latest read below it: nothing sent, nothing judged.
  delete p.chain.lag.finalized;
  p.chain.lag.latest = 1_000;
  p.advance(W);
  p.chain.makeSafe();
  const sent = p.chain.sent.length;
  const blind = await p.engine.tick();
  assert.deepEqual([blind.behind, blind.posted, p.chain.sent.length], [["latest"], [], sent]);
  delete p.chain.lag.latest;
  assert.deepEqual((await p.engine.tick()).posted, ["w:1001"], "the next tick tries again");
});

test("at or past the block a point was read at, a key with fewer batches than its point is a contradiction: loud", async () => {
  const p = await setup(1);
  await p.engine.tick();
  p.chain.mine();
  p.chain.finalise();
  await p.engine.tick();
  p.chain.landed.splice(0, 1);
  p.chain.finalCount = 0;
  p.advance(1);
  // Every read contradicts the points: each is reported, and nothing that needs one is done.
  const r = await p.engine.tick();
  assert.deepEqual(r.failed.map((f) => f.split(":")[0]), ["finalized", "safe", "latest"]);
  assert.ok(r.failed.every((f) => /head-below-checkpoint/.test(f)));
  assert.deepEqual([r.finalised, r.dead, r.turn, r.posted], [0, [], null, []]);
});

test("a journal from a poster that took in every key's batches as one stream is refused, never carried over", async () => {
  const p = await setup(1);
  p.store.close();
  appendFileSync(
    join(p.dir, "journal"),
    JSON.stringify({ t: "fin", index: 0, root: "0x00", ids: [], acc: "0x00", poster: toHex(STRANGER), block: "1", time: "1" }) + "\n",
  );
  assert.throws(() => Store.open(p.dir), /without its poster's point/);
});
