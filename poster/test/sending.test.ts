// The sending rules (SPEC §9, Sending), one at a time on the fake chain: seq from the stream, one unlanded post a
// key, a sent payload frozen until it is dead and one of its entries landed in another batch of either poster set,
// a cancel at the margin, a simulation before every send, the freshness veto, and a restart at any point. Every
// post goes out under a turn (§9, Turns): a main's first in a window has deadline W + L/2 - 1, here 298 s after T0.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { buildBatch, chunkAddress, entryAt, equal, fromHex, toHex, type Bytes } from "../../src/index.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, alarms, noAnswer, payloadIds, raise, type EngineConfig } from "../src/engine.ts";
import { DEFAULT_SCHEDULE, makeBooking, slotId, type Booking } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { FakeChain, STRANGER, TILL, TILLS, posterAddress } from "./fake-chain.ts";

type Hex = `0x${string}`;
const W = 600;
const T0 = 1000 * W * 1000 + 1000; // 1 s into window 1000
const T0S = BigInt(T0 / 1000);
const OTHER = posterAddress(9); // a key of the other poster set
const OTHER_HEX = toHex(OTHER) as Hex;
const CFG: EngineConfig = { schedule: DEFAULT_SCHEDULE, priorityFeeWei: 1_000_000n, gasLimit: 250_000n, ...SEND_DEFAULTS, marginSeconds: 30, ...ROLE_DEFAULTS, tills: TILLS };

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function setup(keys = 1, cfg: Partial<EngineConfig> = {}) {
  const d = mkdtempSync(join(tmpdir(), "rp-send-"));
  dirs.push(d);
  const clock = { t: T0 };
  const chain = new FakeChain(keys, () => clock.t);
  const full = { ...CFG, ...cfg };
  let store = Store.open(d);
  let engine = new Engine(store, chain, full, () => clock.t);
  await engine.init();
  const advance = (s: number) => (clock.t += s * 1000);
  /** The clock at `s` seconds into window 1000 + w. */
  const at = (w: number, s: number) => (clock.t = ((1000 + w) * W + s) * 1000);
  const restart = async () => {
    store.close();
    store = Store.open(d);
    engine = new Engine(store, chain, full, () => clock.t);
    await engine.init();
  };
  return {
    chain,
    clock,
    advance,
    at,
    restart,
    get store() {
      return store;
    },
    get engine() {
      return engine;
    },
  };
}

const entry = () => new Uint8Array(randomBytes(160));
const filler = () => new Uint8Array(randomBytes(160));
const occurrences = (chain: FakeChain, e: Bytes) =>
  chain.landed.reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);
const carrying = (e: Bytes) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? e : filler())));
const hexOf = (e: Bytes) => toHex(e) as Hex;
/** A booking made an hour before `start`, of `items` booked batches; returns the slot ids of its items. */
function book(store: Store, start: bigint, items: number): string[] {
  const b = makeBooking(Number(start) - 3600, Number(start), 18 * items, TILL, `at-${start}`, 1) as Booking;
  store.addBooking(b, T0);
  return Array.from({ length: items }, (_, item) => slotId({ kind: "booked", booking: b.id, item, dueAt: 0 }));
}

test("the settings are refused unless whole seconds, a margin under half a window, a role with the keys it needs", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-send-"));
  dirs.push(d);
  const store = Store.open(d);
  const chain = new FakeChain(1, () => T0);
  const make = (cfg: Partial<EngineConfig>) => () => new Engine(store, chain, { ...CFG, ...cfg });
  assert.throws(make({ marginSeconds: undefined as unknown as number }), /marginSeconds: required/);
  assert.throws(make({ marginSeconds: 0 }), /marginSeconds: required/);
  assert.throws(make({ marginSeconds: 1.5 }), /marginSeconds: required/);
  assert.throws(make({ marginSeconds: 300 }), /below half the window/, "each half keeps a second to send in");
  assert.doesNotThrow(make({ marginSeconds: 299 }));
  assert.throws(make({ schedule: { ...DEFAULT_SCHEDULE, windowSeconds: 601 } }), /positive even/);
  assert.doesNotThrow(make({ marginSeconds: 1, freshnessSeconds: 0, stuckSeconds: 1, resendSeconds: 1 }));
  assert.throws(make({ freshnessSeconds: -1 }), /freshnessSeconds/);
  assert.throws(make({ stuckSeconds: 0 }), /stuckSeconds/);
  assert.throws(make({ resendSeconds: 0 }), /resendSeconds/);
  assert.throws(make({ blockSeconds: 0 }), /blockSeconds/);
  assert.throws(make({ blockSeconds: 1.5 }), /blockSeconds/);
  for (const perSecond of [0, -1, NaN, "x" as unknown as number]) assert.throws(make({ schedule: { ...DEFAULT_SCHEDULE, perSecond } }), /schedule.perSecond/);
  assert.throws(make({ role: "backup" as "main" }), /role backup/);
  assert.throws(make({ role: "standby" }), /a standby takes its turns from the main's batches/);
  assert.doesNotThrow(make({ role: "standby", otherKeys: [OTHER_HEX] }));
  assert.throws(make({ otherKeys: [toHex(posterAddress(0)) as Hex] }), /share no key/, "one of our own");
  assert.throws(make({ otherKeys: [OTHER_HEX, OTHER_HEX.replace("0a", "0A") as Hex] }), /share no key/, "listed twice, in any case");
  assert.throws(make({ otherKeys: ["0x12"] }), /not an address/);
  store.close();
});

test("seq is the poster key's count in the stream; no second Post is signed for a key while its post is unlanded", async () => {
  const p = await setup(1);
  const [item] = book(p.store, T0S + 2n, 1);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, ["w:1000"]);
  p.at(0, 3);
  const busy = await p.engine.tick();
  assert.deepEqual(busy.skipped, [item], "the only key has a post neither landed nor dead");
  assert.equal(p.chain.shown.size, 1, "no second batch was even shown to the operator");
  p.chain.censorPosts = false;
  p.chain.mine(); // landed at the latest block, not final
  p.at(0, 4);
  assert.deepEqual((await p.engine.tick()).posted, [item], "landed: the key is free again before finality");
  const [a, b] = [...p.store.batches.values()];
  assert.deepEqual([a!.attempts[0]!.seq, b!.attempts[0]!.seq], [0, 1]);
  p.chain.mine();
  p.chain.finalise();
  p.at(1, 1);
  p.chain.makeSafe();
  await p.engine.tick();
  p.chain.mine();
  assert.deepEqual(p.chain.landed.map((l) => p.chain.countOf(0, l.blockNumber)), [1, 2, 3]);
  assert.deepEqual(p.chain.refused, []);
});

test("a dead batch is taken apart only once one of its entries landed in a batch of either poster set", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  assert.equal((await p.engine.tick()).cancelled.length, 1);
  p.chain.mine();
  // The other set lands one of its entries while it is not yet dead (the deadline not past at a safe block).
  p.chain.external(carrying(es[0]!), OTHER);
  p.chain.makeSafe();
  const early = await p.engine.tick();
  assert.deepEqual([early.dead, early.requeued], [[], []]);
  assert.equal(x!.elsewhere !== null, true, "seen, and remembered");
  p.at(0, 300);
  p.chain.makeSafe();
  const dead = await p.engine.tick();
  assert.deepEqual([dead.dead, dead.requeued, dead.resigned], [[x!.root], [x!.root], []]);
  assert.deepEqual(new Set(p.store.queued().map((q) => q.hex)), new Set(es.map(hexOf)), "its entries wait again");
  assert.equal(dead.held, 1, "the one the other set carries is held for its batch");
  // Out again in new batches with new filler.
  p.chain.censorPosts = false;
  for (let w = 1; w <= 4; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
    p.chain.finalise();
  }
  await p.engine.tick();
  for (const e of es) assert.equal(occurrences(p.chain, e), 1);
  assert.equal(p.store.entries.size, 0);
  assert.deepEqual(p.chain.refused, []);
});

/** A dead batch of four entries, the first of them then seen in the other set's batch `theirs` at the latest block only. */
async function seenAtLatest(keys = 1) {
  const p = await setup(keys, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(0, 300);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).dead, [x!.root]);
  p.at(0, 310);
  const theirs = carrying(es[0]!);
  p.chain.external(theirs, OTHER);
  for (let i = 0; i < 2; i++) assert.deepEqual((await p.engine.tick()).requeued, [], "at the latest block only: not taken apart");
  assert.equal(x!.elsewhere !== null, true);
  p.chain.censorPosts = false;
  return { p, es, x: x!, theirs };
}

test("a dead batch waits for the batch that carries its entry to be at the safe block, and is taken apart then", async () => {
  const { p, es, x } = await seenAtLatest();
  p.at(0, 320);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).requeued, [x.root]);
  assert.deepEqual(new Set(p.store.queued().map((q) => q.hex)), new Set(es.map(hexOf)));
});

test("the batch that carried a dead one's entry reorged away: its bytes go out again under our key, and only once they are at the safe block are the other entries placed anew", async () => {
  for (const restart of [false, true]) {
    const { p, es, x, theirs } = await seenAtLatest();
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
    p.chain.mine(); // the rebuilt block takes the dropped one's time
    if (restart) await p.restart();
    const mine = new Set(payloadIds(fromHex(x.payload!)));
    const root = toHex(chunkAddress(theirs));
    p.at(1, 1);
    p.chain.makeSafe();
    const first = await p.engine.tick();
    assert.deepEqual([first.posted, first.requeued, first.resigned], [["w:1001"], [], []]);
    p.chain.mine();
    assert.deepEqual(p.chain.landed.map((b) => toHex(b.root)), [root], "the other set's bytes, and nothing beside our dead batch");
    assert.deepEqual((await p.engine.tick()).requeued, [], "at the latest block only, again");
    for (let w = 2; w <= 4; w++) {
      p.at(w, 1);
      p.chain.makeSafe();
      await p.engine.tick();
      p.chain.mine();
      p.chain.finalise();
    }
    await p.engine.tick();
    for (const e of es) assert.equal(occurrences(p.chain, e), 1, "every entry once");
    assert.equal(p.store.entries.size, 0);
    // The other three went out only after that batch was at the safe block.
    const beside = p.chain.landed.filter((b) => payloadIds(b.payload).some((i) => mine.has(i)));
    assert.equal(toHex(beside[0]!.root), root);
    assert.deepEqual(p.chain.refused, []);
  }
});

test("at a level, the other batch reorged away while ours is not yet dead: a later batch of the same window does not carry its bytes, since ours could still land beside them", async () => {
  const p = await setup(4, { otherKeys: [OTHER_HEX] });
  p.store.setLevel({ level: 1, since: 1000 });
  const e = entry();
  p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const x = p.store.openBatches().find((b) => b.entries.length > 0)!;
  const theirs = carrying(e);
  const root = toHex(chunkAddress(theirs)) as Hex;
  p.at(0, 20);
  p.chain.makeSafe();
  p.at(0, 30);
  p.chain.external(theirs, OTHER);
  await p.engine.tick();
  assert.equal(x.elsewhere !== null, true);
  p.chain.reorgUnsafe(1, false);
  p.chain.mine();
  const posted: string[] = [];
  for (const s of [80, 160, 240]) {
    p.at(0, s);
    p.chain.makeSafe();
    posted.push(...(await p.engine.tick()).posted);
  }
  assert.ok(posted.some((s) => s.startsWith("l:1000:")), "a level's batch went out meanwhile");
  assert.equal(x.dead, 0);
  assert.equal(p.store.batches.has(root), false, "not while ours could still land");
  p.at(0, 300);
  p.chain.censorPosts = false;
  for (let w = 1; w <= 2; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
  }
  assert.equal(p.store.batches.has(root), true, "dead: they go out");
});

test("the other batch reorged away while a post of our dead one can still be mined: its bytes wait, and an entry never stands in two payloads of ours", async () => {
  const p = await setup(2, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 3 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorKeys.add(0);
  // Key 0's cancels never reach the pool: the operator answers, and does not take them.
  p.chain.lose = (tx) => (tx.key === 0 && tx.kind === "cancel" ? "rejected" : null);
  await p.engine.tick();
  const x = p.store.openBatches().find((b) => b.entries.length > 0)!;
  assert.equal(x.key, 0);
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(0, 300);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).dead, [x.root]);
  p.at(0, 310);
  const theirs = carrying(es[0]!);
  p.chain.external(theirs, OTHER);
  await p.engine.tick();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  p.chain.mine();
  p.at(1, 1);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual([r.posted, r.unspent], [["w:1001"], [x.root]]);
  assert.equal(p.store.batches.has(toHex(chunkAddress(theirs)) as Hex), false);
  p.chain.mine();
  // Key 0's post is mined at last, past its deadline: refused, its bytes on chain. It goes out whole, and alone.
  p.chain.censorKeys.delete(0);
  p.chain.mine();
  assert.deepEqual(p.chain.refused.map((f) => f.reason), ["Expired"]);
  p.chain.lose = null;
  for (let w = 2; w <= 5; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
    p.chain.finalise();
  }
  await p.engine.tick();
  for (const e of es) assert.equal(occurrences(p.chain, e), 1);
  assert.equal(p.store.entries.size, 0);
});

test("an entry on a batch whose own bytes are public waits for no other batch: that one goes out as itself", async () => {
  const p = await setup();
  const e = entry();
  p.store.add(e, TILL, T0);
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const theirs = carrying(e);
  const root = toHex(chunkAddress(theirs)) as Hex;
  p.store.bind(root, toHex(theirs) as Hex);
  assert.deepEqual(p.store.awaited(root).map((w) => w.hex), [hexOf(e)]);
  p.store.public(x!.root);
  assert.deepEqual(p.store.awaited(root), []);
});

/**
 * Two keys. Our batch X (b, c) on key 0 dies with its post still minable; the other set's batch (a, b) is seen at the
 * latest block and reorged away. `a`, handed in, sends those bytes on key 1; then it goes final in a third batch and
 * our copy dies: only b, on X, still waits for the copy.
 */
async function keptCopy() {
  const p = await setup(2, { otherKeys: [OTHER_HEX] });
  const [a, b, c] = [entry(), entry(), entry()];
  const theirs = buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? a : k === 5 ? b : filler())));
  const root = toHex(chunkAddress(theirs)) as Hex;
  for (const e of [b, c]) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  p.chain.lose = (tx) => (tx.key === 0 && tx.kind === "cancel" ? "rejected" : null);
  await p.engine.tick();
  const x = p.store.openBatches().find((o) => o.entries.length > 0)!;
  assert.equal(x.key, 0);
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(0, 300);
  p.chain.makeSafe();
  await p.engine.tick();
  p.at(0, 310);
  p.chain.external(theirs, OTHER);
  await p.engine.tick();
  p.chain.reorgUnsafe(1, false);
  p.chain.mine();
  p.store.add(a, TILL, p.clock.t);
  p.at(1, 1);
  p.chain.makeSafe();
  await p.engine.tick();
  assert.deepEqual([p.store.batches.get(root)?.key, p.store.batches.get(root)?.entries], [1, [hexOf(a)]]);
  p.chain.external(carrying(a), OTHER);
  p.at(1, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(1, 310);
  p.chain.finalise();
  await p.engine.tick();
  p.chain.censorPosts = false;
  p.chain.censorKeys.add(0);
  return { p, b, c, x, root };
}

test("a copy kept only for an entry on a dead batch of ours is not signed again while that batch's own post can still be mined", async () => {
  const { p, b, c, x, root } = await keptCopy();
  p.at(2, 1);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual([r.resigned, r.retired, r.unspent], [[], [], [x.root]]);
  assert.equal(p.store.batches.get(root)!.outcome, "open", "kept all the same");
  // X's post is mined at last, past its deadline: public, it goes out whole, and nothing needs the copy any more.
  p.chain.censorKeys.delete(0);
  p.chain.mine();
  p.chain.lose = null;
  for (let w = 3; w <= 6; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
    p.chain.finalise();
  }
  await p.engine.tick();
  assert.deepEqual([occurrences(p.chain, b), occurrences(p.chain, c), p.store.entries.size], [1, 1, 0]);
  assert.equal(p.store.batches.get(root)!.outcome, "apart");
});

test("a copy kept for an entry another batch carries is not signed again beside that one, and is once a reorg takes it away", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const [a, b] = [entry(), entry()];
  const theirs = buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? a : k === 5 ? b : filler())));
  const root = toHex(chunkAddress(theirs)) as Hex;
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(0, 300);
  p.chain.makeSafe();
  await p.engine.tick();
  p.at(0, 310);
  p.chain.external(theirs, OTHER);
  await p.engine.tick();
  p.chain.reorgUnsafe(1, false);
  p.chain.mine();
  for (const e of [a, b]) p.store.add(e, TILL, p.clock.t);
  // b stands in another batch, so our copy goes out for a alone, and never lands; a goes final in a third.
  p.at(1, 0);
  p.chain.makeSafe();
  p.at(1, 1);
  p.chain.external(carrying(b), OTHER);
  await p.engine.tick();
  assert.deepEqual(p.store.batches.get(root)?.entries, [hexOf(a)]);
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  p.chain.mine();
  p.chain.external(carrying(a), OTHER);
  p.at(1, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(1, 310);
  p.chain.finalise();
  await p.engine.tick();
  assert.equal(p.store.batches.get(root)!.outcome, "open");
  p.chain.censorPosts = false;
  // Another batch carries b again, at the latest block only.
  p.at(2, 0);
  p.chain.makeSafe();
  p.at(2, 1);
  p.chain.external(carrying(b), OTHER);
  assert.deepEqual((await p.engine.tick()).resigned, []);
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  p.chain.mine();
  p.at(3, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [root]);
  p.chain.mine();
  p.chain.finalise();
  p.at(4, 1);
  await p.engine.tick();
  assert.deepEqual([occurrences(p.chain, b), p.store.entries.size], [1, 0]);
});

test("an entry queued sends the bytes it is bound to at once, though another of their places is on a dead batch that can still be mined: nothing else may carry it", async () => {
  const p = await setup(2, { otherKeys: [OTHER_HEX] });
  const [a, b, c] = [entry(), entry(), entry()];
  const theirs = buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? a : k === 5 ? b : filler())));
  for (const e of [b, c]) p.store.add(e, TILL, T0);
  p.chain.censorKeys.add(0);
  p.chain.lose = (tx) => (tx.key === 0 && tx.kind === "cancel" ? "rejected" : null);
  await p.engine.tick();
  p.at(0, 300);
  p.chain.makeSafe();
  await p.engine.tick();
  p.at(0, 310);
  p.chain.external(theirs, OTHER);
  await p.engine.tick();
  p.chain.reorgUnsafe(1, false);
  p.chain.mine();
  p.store.add(a, TILL, p.clock.t);
  p.at(1, 1);
  p.chain.makeSafe();
  assert.equal((await p.engine.tick()).unspent.length, 1);
  assert.deepEqual(p.store.batches.get(toHex(chunkAddress(theirs)) as Hex)?.entries, [hexOf(a)]);
  p.chain.mine();
  // Mined at last, the dead batch is public and goes out whole: b stands twice, whichever of the two went first.
  p.chain.censorKeys.delete(0);
  p.chain.mine();
  p.chain.lose = null;
  for (let w = 2; w <= 7; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
    p.chain.finalise();
  }
  await p.engine.tick();
  assert.deepEqual([a, b, c].map((e) => occurrences(p.chain, e)), [1, 2, 1]);
  assert.equal(p.store.entries.size, 0);
});

test("another batch's bytes sent by us stay ours to send while an entry held elsewhere is bound to them: queued, or on a dead batch that waits", async () => {
  for (const where of ["queued", "on a dead batch"] as const) {
    const p = await setup(1, { otherKeys: [OTHER_HEX] });
    const [a, b, c] = [entry(), entry(), entry()];
    const theirs = buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? a : k === 5 ? b : filler())));
    p.chain.censorPosts = true;
    if (where === "on a dead batch") for (const e of [b, c]) p.store.add(e, TILL, T0);
    await p.engine.tick();
    p.at(0, 270);
    await p.engine.tick();
    p.chain.mine();
    p.at(0, 300);
    p.chain.makeSafe();
    await p.engine.tick();
    p.at(0, 310);
    p.chain.external(theirs, OTHER);
    await p.engine.tick(); // bound
    p.chain.reorgUnsafe(1, false);
    p.chain.mine();
    p.store.add(a, TILL, p.clock.t);
    if (where === "queued") for (const e of [b, c]) p.store.add(e, TILL, p.clock.t);
    // The other set carries b in another batch, at the latest block only: our copy goes out for a alone.
    p.at(1, 0);
    p.chain.makeSafe();
    p.at(1, 1);
    p.chain.external(carrying(b), OTHER);
    await p.engine.tick();
    const copy = p.store.batches.get(toHex(chunkAddress(theirs)) as Hex)!;
    assert.deepEqual(copy.entries, [hexOf(a)], where);
    // That batch is reorged away, and a goes final in a third while our copy dies: b still needs the copy.
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
    p.chain.mine();
    p.chain.external(carrying(a), OTHER);
    p.at(1, 270);
    await p.engine.tick();
    p.chain.mine();
    p.at(1, 310);
    p.chain.finalise();
    for (let i = 0; i < 2; i++) assert.deepEqual((await p.engine.tick()).retired, [], where);
    p.chain.censorPosts = false;
    for (let w = 2; w <= 6; w++) {
      p.at(w, 1);
      p.chain.makeSafe();
      await p.engine.tick();
      p.chain.mine();
      p.chain.finalise();
    }
    await p.engine.tick();
    assert.deepEqual([occurrences(p.chain, b), occurrences(p.chain, c), p.store.entries.size], [1, 1, 0], where);
    assert.deepEqual(p.store.openBatches().filter((o) => o.root === copy.root), [], "and nothing keeps it after that");
  }
});

test("our post still out, another batch a read shows sharing a real entry with it: cancelled at that read, before its margin, and never lands beside it", async () => {
  for (const shownAt of ["latest", "safe, the latest read failing"] as const) {
    const p = await setup(1, { otherKeys: [OTHER_HEX] });
    const es = Array.from({ length: 4 }, entry);
    for (const e of es) p.store.add(e, TILL, T0);
    p.chain.censorPosts = true;
    await p.engine.tick();
    const [x] = p.store.openBatches();
    p.at(0, 100); // well before its margin
    p.chain.external(carrying(es[0]!), OTHER);
    if (shownAt !== "latest") {
      p.chain.makeSafe();
      p.chain.failReads.add("latest");
    }
    const sentBefore = p.chain.sent.length;
    const r = await p.engine.tick();
    p.chain.failReads.clear();
    assert.deepEqual(r.cancelled, [x!.root], shownAt);
    assert.deepEqual(p.chain.sent.slice(sentBefore).map((s) => [s.kind, s.nonce]), [["cancel", 0]], `${shownAt}: sent at that read`);
    assert.equal(x!.elsewhere !== null, true, `${shownAt}: to be taken apart once dead`);
    // Its posts let through again: the cancel is mined first, and the batch never lands.
    p.chain.censorPosts = false;
    p.chain.mine();
    p.at(0, 300);
    p.chain.makeSafe();
    const dead = await p.engine.tick();
    assert.deepEqual([dead.dead, dead.requeued], [[x!.root], [x!.root]], shownAt);
    for (let w = 1; w <= 4; w++) {
      p.at(w, 1);
      p.chain.makeSafe();
      await p.engine.tick();
      p.chain.mine();
      p.chain.finalise();
    }
    await p.engine.tick();
    for (const e of es) assert.equal(occurrences(p.chain, e), 1, shownAt);
    assert.equal(p.chain.landed.some((b) => toHex(b.root) === x!.root), false, shownAt);
    assert.deepEqual(p.chain.refused, [], shownAt);
  }
});

test("our post still out, another batch sharing an entry with it shown by the finalised read alone (behind a payload no source gives): cancelled at that read", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 100);
  const unknown = carrying(entry());
  p.chain.external(unknown, OTHER);
  p.chain.hidden.add(toHex(chunkAddress(unknown)) as Hex);
  p.chain.external(carrying(es[0]!), OTHER);
  p.chain.finalise();
  p.chain.failReads.add("safe");
  p.chain.failReads.add("latest");
  const sentBefore = p.chain.sent.length;
  const r = await p.engine.tick();
  assert.equal(r.finalised, 0, "neither taken in: the first has no payload");
  assert.deepEqual(r.cancelled, [x!.root]);
  assert.deepEqual(p.chain.sent.slice(sentBefore).map((s) => [s.kind, s.nonce]), [["cancel", 0]]);
});

test("our batch a read showed in a block is public: another batch the same read shows sharing an entry with it cancels nothing", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.chain.mine(); // ours lands
  p.advance(1);
  await p.engine.tick();
  assert.deepEqual([x!.public, x!.elsewhere], [true, null], "its own landing is not elsewhere");
  p.chain.external(carrying(es[0]!), OTHER); // then the other set's, sharing an entry
  p.advance(1);
  const sentBefore = p.chain.sent.length;
  const r = await p.engine.tick();
  assert.deepEqual(r.cancelled, [], "its landing is what it is: a cancel would only take its key's later posts with it");
  assert.equal(p.chain.sent.slice(sentBefore).some((s) => s.kind === "cancel"), false);
});

test("our batch final at the same read that first shows another batch sharing its entry: nothing to cancel", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  await p.engine.tick();
  const [x] = p.store.openBatches();
  // The other set's batch lands first, then ours; every read but the finalised one fails until both are final.
  p.chain.external(carrying(es[0]!), OTHER);
  p.chain.mine();
  p.chain.finalise();
  p.chain.failReads.add("safe");
  p.chain.failReads.add("latest");
  p.advance(1);
  const sentBefore = p.chain.sent.length;
  const r = await p.engine.tick();
  assert.equal(x!.outcome, "final");
  assert.deepEqual(r.cancelled, []);
  assert.equal(p.chain.sent.slice(sentBefore).some((s) => s.kind === "cancel"), false);
});

test("a post cancelled at the read, the other batch still shown at the next: its journaled cancel goes by the clock's step and the upkeep, not again from the read", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  p.chain.censorCancels = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 100);
  p.chain.external(carrying(es[0]!), OTHER);
  assert.deepEqual((await p.engine.tick()).cancelled, [x!.root]);
  const asked: number[] = [];
  p.chain.lose = (tx) => {
    if (tx.kind === "cancel") asked.push(tx.nonce);
    return null;
  };
  p.advance(1);
  const r = await p.engine.tick();
  assert.deepEqual(r.cancelled, [], "already cancelled");
  assert.deepEqual(asked, [0, 0], "the clock's step, then the upkeep's: never a third from the read");
});

test("a FILLER place of a dead batch landed in the other set's batch takes nothing apart: only one of its real entries does", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const payload = fromHex(x!.payload!);
  const real = new Set(es.map(hexOf));
  const fillerPlace = Array.from({ length: 25 }, (_, k) => entryAt(payload, k)).find((e) => !real.has(hexOf(e)))!;
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  // Whoever saw the pending batch hands one of its filler places to the other set's open inbox, and it lands there.
  p.chain.external(carrying(fillerPlace), OTHER);
  p.at(0, 300);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual([r.dead, r.requeued, x!.elsewhere], [[x!.root], [], null]);
  assert.equal(p.store.queued().length, 0, "its entries stay on it: it goes out again as the same bytes");
  p.at(1, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [x!.root]);
});

test("no place of an open batch, filler included, is taken in as a new entry: it could go out again in another batch of the set", async () => {
  const p = await setup(1);
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const payload = fromHex(x!.payload!);
  for (let k = 0; k < 25; k++) {
    for (const source of ["open", TILL] as const) assert.equal(p.store.add(entryAt(payload, k), source, T0), "duplicate", `place ${k}, from ${source}`);
  }
  // Once the batch is final its places are in the stream, and are refused as such.
  p.chain.censorPosts = false;
  p.chain.mine();
  p.chain.finalise();
  p.advance(1);
  await p.engine.tick();
  assert.equal(x!.outcome, "final");
  assert.equal(p.store.add(entryAt(payload, 7), "open", T0), "in-stream");
});

test("an entry of a dead batch final in the other set's batch, never seen at a safe block first, takes it apart all the same", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  // Between two ticks the other set lands one of its entries and that batch goes final: the next read takes it in
  // as final, and the safe read, past the points, no longer holds it.
  p.chain.external(carrying(es[0]!), OTHER);
  p.chain.finalise();
  p.at(0, 300);
  p.chain.makeSafe();
  const dead = await p.engine.tick();
  assert.deepEqual([dead.finalised, dead.dead, dead.requeued], [1, [x!.root], [x!.root]]);
  p.chain.censorPosts = false;
  for (let w = 1; w <= 4; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
    p.chain.finalise();
  }
  await p.engine.tick();
  for (const e of es) assert.equal(occurrences(p.chain, e), 1, "once in the batches of the two sets");
  assert.equal(p.store.entries.size, 0);
});

test("a dead batch waits to be taken apart while a transaction of it can still be mined; mined refused, its bytes are public: never apart", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const post = p.chain.pooledPosts()[0]!;
  p.at(0, 270);
  await p.engine.tick();
  // The cancel is stuck in the pool; meanwhile the other set lands one of the batch's entries.
  p.chain.censorCancels = true;
  p.chain.mine();
  p.chain.external(carrying(es[0]!), OTHER);
  p.at(0, 300);
  p.chain.makeSafe();
  const dead = await p.engine.tick();
  assert.deepEqual([dead.dead, dead.requeued, dead.unspent], [[x!.root], [], [x!.root]], "its nonce not yet spent at the safe block: held");
  assert.deepEqual(alarms(dead), [`dead, not taken apart: ${x!.root} has a transaction not yet spent at the safe block`]);
  p.advance(1);
  assert.deepEqual((await p.engine.tick()).unspent, [x!.root], "every tick it holds");
  assert.equal(p.store.queued().length, 0, "its entries stay on it");
  // The sequencer drops the cancel and mines the post someone kept: refused, its bytes now in a block.
  const cancel = p.chain.pooled(0, 0)!.hash;
  p.chain.forget(cancel);
  assert.equal(await p.chain.broadcast(post.raw), null);
  p.chain.censorPosts = false;
  p.chain.mine();
  assert.deepEqual(p.chain.refused.map((r) => r.reason), ["Expired"]);
  p.chain.makeSafe();
  const pub = await p.engine.tick();
  assert.deepEqual([pub.requeued, pub.unspent, pub.public, x!.public], [[], [], [x!.root], true]);
  assert.deepEqual(alarms(pub), [`public: ${x!.root} was mined and has not landed; it goes out again as the same bytes, never apart`]);
  // Its key's next turn: out again as the same bytes, although one of its entries is in the other set's batch.
  p.chain.censorCancels = false;
  p.at(1, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [x!.root]);
  p.chain.mine();
  assert.equal(p.chain.shown.size, 1, "only ever these 4,000 bytes");
  assert.equal(p.chain.landed.at(-1)!.root.length, 32);
  assert.ok(equal(p.chain.landed.at(-1)!.payload, fromHex(x!.payload!)));
  // Recorded: a restart keeps it.
  await p.restart();
  assert.equal(p.store.batches.get(x!.root)!.public, true);
});

test("a batch sent at two nonces waits to be taken apart until the safe block's nonce has passed the later one", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine(); // the cancel takes nonce 0
  p.at(1, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [x!.root], "dead, out again as the same bytes at nonce 1");
  p.at(1, 270);
  await p.engine.tick();
  p.chain.censorCancels = true; // the second cancel stays in the pool
  p.chain.mine();
  p.chain.external(carrying(es[0]!), OTHER);
  p.at(2, 1);
  p.chain.makeSafe();
  const dead = await p.engine.tick();
  assert.deepEqual([dead.dead, dead.requeued, dead.unspent], [[x!.root], [], [x!.root]], "nonce 1 not spent at the safe block: its post can still be mined");
});

test("a batch sent at two nonces, its first post mined refused while receipts gave no answer: the check at its death asks every attempt's, so never apart", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const post = p.chain.pooledPosts()[0]!;
  p.at(0, 270);
  await p.engine.tick();
  // The sequencer drops the cancel and mines the post after its deadline: refused, its bytes in a block. No receipt
  // answers from here on, so the upkeep never learns it.
  p.chain.receiptsFail = true;
  p.chain.forget(p.chain.pooled(0, 0)!.hash);
  assert.equal(await p.chain.broadcast(post.raw), null);
  p.chain.censorPosts = false;
  p.at(0, 300);
  p.chain.mine();
  assert.deepEqual(p.chain.refused.map((r) => r.reason), ["Expired"]);
  p.chain.censorPosts = true;
  p.at(1, 1);
  p.chain.makeSafe();
  const again = await p.engine.tick();
  assert.deepEqual([again.resigned, x!.public], [[x!.root], false], "dead, out again as the same bytes at nonce 1, not known public");
  p.at(1, 270);
  await p.engine.tick();
  p.chain.mine(); // the second cancel takes nonce 1: that post is never mined
  p.chain.external(carrying(es[0]!), OTHER);
  p.at(2, 1);
  p.chain.makeSafe();
  assert.equal(x!.public, false, "receipts never answered while the batch was alive");
  p.chain.receiptsFail = false;
  const r = await p.engine.tick();
  assert.deepEqual([r.requeued, r.public, x!.public], [[], [x!.root], true], "the first post's receipt, read at its death: public, never apart");
});

test("a dead batch held from being taken apart is never signed again meanwhile: its key posts other batches", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.censorCancels = true;
  p.chain.mine();
  p.chain.external(carrying(es[0]!), OTHER);
  p.at(1, 1);
  p.chain.makeSafe(); // past the deadline, the cancel not yet mined
  p.chain.censorCancels = false;
  p.chain.mine(); // the cancel, at an unsafe block: every nonce spent at the latest block, not at the safe one
  p.at(1, 2);
  const r = await p.engine.tick();
  assert.deepEqual([r.dead, r.unspent, r.resigned, r.posted], [[x!.root], [x!.root], [], ["w:1001"]]);
});

test("a batch whose nonce a cancel took is asked for receipts once a tick, for its bytes; the key's free read is only for a landed batch", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine(); // the cancel takes nonce 0: every nonce spent, the batch landed nowhere
  p.chain.receiptsFail = true;
  p.at(0, 271);
  const r = await p.engine.tick();
  assert.deepEqual(r.failed.map((l) => l.split(":")[0]), [`receipts of ${x!.root}`]);
});

test("receipts are asked for only once the latest block has passed a nonce the batch was sent at", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.chain.receiptsFail = true;
  p.at(0, 2);
  assert.deepEqual((await p.engine.tick()).failed, [], "pending at its nonce: nothing of it can be in a block");
});

test("bytes once in a block stay public although the block is replaced: mined refused, or landed, then the cancel takes the nonce", async () => {
  for (const how of ["refused", "landed"] as const) {
    const p = await setup(1, { otherKeys: [OTHER_HEX] });
    const es = Array.from({ length: 4 }, entry);
    for (const e of es) p.store.add(e, TILL, T0);
    if (how === "refused") p.chain.censorPosts = true;
    await p.engine.tick();
    const [x] = p.store.openBatches();
    if (how === "refused") {
      // Its cancel is lost and the post kept by someone is mined after its deadline: refused, at an unsafe block.
      const post = p.chain.pooledPosts()[0]!;
      p.at(0, 270);
      await p.engine.tick();
      p.chain.forget(p.chain.pooled(0, 0)!.hash);
      await p.chain.broadcast(post.raw);
      p.chain.censorPosts = false;
      p.at(0, 300);
      p.chain.mine();
      assert.deepEqual(p.chain.refused.map((r) => r.reason), ["Expired"]);
    } else p.chain.mine(); // landed, at an unsafe block
    p.advance(1);
    const seen = await p.engine.tick();
    assert.equal(x!.public, true, `${how}: recorded the first time it shows`);
    assert.deepEqual(seen.public, how === "refused" ? [x!.root] : [], "a landing is recorded without a word");
    // That block is replaced; the cancel takes the nonce in the new chain (the clock's cancel, for the landed one).
    p.chain.censorPosts = true;
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
    assert.equal(await p.chain.mined(x!.attempts[0]!.txs.map((t) => t.hash)), false, "no receipt left to find");
    if (how === "landed") p.at(0, 270);
    else p.advance(1);
    await p.engine.tick();
    p.chain.mine();
    assert.deepEqual([p.chain.pooled(0, 0), p.chain.landed.length], [null, 0], "the cancel mined, nothing landed");
    // One of its entries lands in the other set's batch; dead at a safe block past its deadline.
    p.chain.external(carrying(es[0]!), OTHER);
    p.at(0, 305);
    p.chain.makeSafe();
    const dead = await p.engine.tick();
    assert.deepEqual([dead.dead, dead.requeued, p.store.queued().length], [[x!.root], [], 0], `${how}: never taken apart`);
    p.chain.censorPosts = false;
    p.at(1, 1);
    p.chain.makeSafe();
    assert.deepEqual((await p.engine.tick()).resigned, [x!.root], `${how}: out again as the same bytes`);
    await p.restart();
    assert.equal(p.store.batches.get(x!.root)!.public, true, "kept across a restart");
  }
});

test("our batch a read showed in a block at the safe block alone, landed by a third party, is public from that read: reorged away, never taken apart", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  // A third party lands our signed Post; the next tick reads it at the safe block while the latest read fails.
  p.chain.frontRun(x!.attempts[0]!.txs[0]!.raw);
  p.chain.makeSafe();
  p.chain.failReads.add("latest");
  p.advance(1);
  await p.engine.tick();
  p.chain.failReads.clear();
  assert.equal(x!.public, true, "public at the read that showed it");
  // That landing leaves the chain; no receipt of ours exists; the cancel at the margin takes the nonce.
  p.chain.reorg(1);
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  assert.deepEqual([p.chain.pooled(0, 0), p.chain.landed.length], [null, 0], "the cancel mined, nothing landed");
  // One of its entries lands in the other set's batch; dead at a safe block past its deadline.
  p.chain.external(carrying(es[0]!), OTHER);
  p.at(0, 305);
  p.chain.makeSafe();
  const dead = await p.engine.tick();
  assert.deepEqual([dead.dead, dead.requeued, p.store.queued().length], [[x!.root], [], 0], "never taken apart");
  p.chain.censorPosts = false;
  p.at(1, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [x!.root], "out again as the same bytes");
});

test("a place of a batch of ours, public and retired, handed in later is a duplicate: bound to bytes we never send again, it would wait for good", async () => {
  // The read that shows it may carry no payload: our own record has its bytes.
  for (const payloads of ["given", "withheld"] as const) {
    const p = await setup(1);
    await p.engine.tick(); // nothing queued: filler only
    const [x] = p.store.openBatches();
    p.chain.mine();
    p.advance(1);
    p.chain.hidePayloads = payloads === "withheld";
    await p.engine.tick();
    p.chain.hidePayloads = false;
    assert.equal(x!.public, true, payloads);
    // A reorg drops it; dead at a safe block past its deadline with no entry waiting: retired.
    p.chain.reorg(1);
    p.at(0, 305);
    p.chain.makeSafe();
    assert.deepEqual((await p.engine.tick()).retired, [x!.root], payloads);
    // Whoever saw it hands one of its places in.
    assert.equal(p.store.add(entryAt(fromHex(x!.payload!), 5), "open", p.clock.t), "duplicate", payloads);
    assert.equal(p.store.queued().length, 0, payloads);
  }
});

test("a receipt or nonce read that fails takes nothing apart that tick, and says so", async () => {
  for (const fault of ["receipts", "nonce"] as const) {
    const p = await setup(1, { otherKeys: [OTHER_HEX] });
    const es = Array.from({ length: 4 }, entry);
    for (const e of es) p.store.add(e, TILL, T0);
    p.chain.censorPosts = true;
    await p.engine.tick();
    const [x] = p.store.openBatches();
    p.at(0, 270);
    await p.engine.tick();
    p.chain.mine(); // the cancel is mined: the post can no longer be
    p.chain.external(carrying(es[0]!), OTHER);
    p.at(0, 300);
    p.chain.makeSafe();
    p.chain.mineEmpty(1); // the latest block past the safe one
    if (fault === "receipts") p.chain.receiptsFail = true;
    else p.chain.nonceFailsAt = p.chain.safeBlock;
    const r = await p.engine.tick();
    assert.deepEqual([r.dead, r.requeued, x!.public], [[x!.root], [], false], fault);
    assert.ok(r.failed.some((f) => f.startsWith(`taking ${x!.root} apart: `)), fault);
    assert.ok(alarms(r).some((l) => l.startsWith(`read failed: taking ${x!.root} apart: `)), fault);
    // The upkeep looks for its receipts every tick too (its nonce is spent at the latest block), and says so.
    assert.equal(r.failed.some((f) => f.startsWith(`receipts of ${x!.root}: `)), fault === "receipts", fault);
    p.chain.receiptsFail = false;
    p.chain.nonceFailsAt = null;
    p.advance(1);
    assert.deepEqual((await p.engine.tick()).requeued, [x!.root], `${fault}: the next tick, once it answers`);
  }
});

test("an entry of a dead batch landed by a poster outside both sets takes nothing apart: the same bytes go out again at the key's next turn", async () => {
  const p = await setup(1);
  const es = Array.from({ length: 4 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  p.chain.external(carrying(es[0]!), STRANGER);
  p.at(0, 300);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual([r.dead, r.requeued, r.resigned, r.turn], [[x!.root], [], [], null], "dead in a second half the main does not hold: no turn");
  assert.equal(x!.elsewhere, null);
  p.at(1, 1);
  p.chain.makeSafe();
  const next = await p.engine.tick();
  assert.deepEqual([next.resigned, next.posted, next.skipped], [[x!.root], [], ["w:1001"]], "its key's next turn, before the window's own slot");
  assert.equal(x!.attempts[1]!.deadline, T0S + 600n + 298n, "the turn's deadline");
  assert.equal(p.chain.shown.size, 1, "only ever these 4,000 bytes");
});

test("a cancelled post landed by a third party after its cancel is final, before its deadline: it lands once, its entries never go out again", async () => {
  const p = await setup(1);
  const es = Array.from({ length: 5 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const signed = x!.attempts[0]!.txs[0]!.raw;
  p.at(0, 270);
  assert.equal((await p.engine.tick()).cancelled.length, 1);
  p.chain.mine();
  p.chain.finalise(); // the cancel is final: gas nonce 0 spent, the root not in the stream
  p.at(0, 275);
  const before = await p.engine.tick();
  assert.deepEqual([before.dead, before.requeued, before.resigned, before.retired], [[], [], [], []], "a spent nonce revokes nothing: the signed post is good until its deadline");
  assert.equal(p.store.queued().length, 0);
  p.chain.frontRun(signed); // anyone who saw it sends it, still before the deadline
  p.chain.finalise();
  p.at(0, 375);
  p.chain.finalise();
  const after = await p.engine.tick();
  assert.deepEqual([after.dead, after.requeued, after.resigned], [[], [], []]);
  p.at(1, 1);
  p.chain.makeSafe();
  await p.engine.tick();
  p.chain.mine();
  p.chain.finalise();
  await p.engine.tick();
  assert.equal(p.chain.landed.filter((l) => toHex(l.root) === x!.root).length, 1, "landed once");
  assert.ok(equal(p.chain.landed.find((l) => toHex(l.root) === x!.root)!.poster, posterAddress(0)), "under the poster key");
  for (const e of es) assert.equal(occurrences(p.chain, e), 1, "never requeued or posted again");
  assert.deepEqual(p.chain.refused, []);
});

test("a third party lands our pending post first: ours is replaced by a cancel, nothing is refused on chain", async () => {
  for (const final of [false, true]) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    p.chain.censorPosts = true;
    await p.engine.tick();
    const [x] = p.store.openBatches();
    p.chain.frontRun(x!.attempts[0]!.txs[0]!.raw);
    if (final) p.chain.finalise(); // taken in as final this tick: no longer in the latest read
    p.at(0, 2);
    const r = await p.engine.tick();
    assert.deepEqual(r.cancelled, [x!.root], "our copy would be refused BadSeq: replaced at once, not at the margin");
    if (!final) {
      // Landed at the latest block only, the cancel unmined: the key is not free whatever the receipts say, so none
      // are asked for.
      p.chain.receiptsFail = true;
      p.at(0, 3);
      assert.deepEqual((await p.engine.tick()).failed, []);
      p.chain.receiptsFail = false;
    }
    p.at(1, 1);
    p.chain.makeSafe();
    const held = await p.engine.tick();
    assert.deepEqual([held.posted, held.skipped], [[], ["w:1001"]], "its batch landed, but no new post queues behind an unmined cancel");
    p.chain.censorPosts = false;
    p.chain.mine();
    assert.deepEqual(p.chain.refused, []);
    p.at(1, 2);
    assert.deepEqual((await p.engine.tick()).posted, ["w:1001"]);
  }
});

test("a post behind a cancel that a reorg unlanded is cancelled too: it would follow it into BadSeq", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const [first, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine(); // the base batch lands in the first half: the main holds the window
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  assert.deepEqual((await p.engine.tick()).posted, [first]);
  p.chain.makeSafe();
  p.chain.mine(); // our own post lands it, at an unsafe block
  const x1 = [...p.store.batches.values()][1]!;
  p.at(0, 270);
  assert.ok((await p.engine.tick()).cancelled.includes(x1.root), "at its margin, from the journal alone: answered nonce too low");
  p.at(0, 280);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, [second], "landed by our own post: the key is free at the latest block");
  const x2 = [...p.store.batches.values()][2]!;
  assert.equal(x2.attempts[0]!.seq, 2);
  // Every block since the safe one is replaced: the first post is back in the pool, its cancel due to go again.
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), true);
  p.chain.simulateFails = true; // cancelled by the rule, not by a simulation's BadSeq
  const r = await p.engine.tick();
  p.chain.simulateFails = false;
  assert.deepEqual(r.cancelled, [x2.root]);
  p.chain.censorPosts = false;
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
  assert.equal(p.chain.landed.length, 1, "only the base batch");
});

/**
 * A key's first post landed at an unsafe block, its cancel journaled at the margin ("nonce too low"), and a second post
 * signed behind it since: the second has no cancel, though the first has.
 */
async function behindACancel(cfg: Partial<EngineConfig> = {}) {
  const p = await setup(1, cfg);
  p.store.add(entry(), TILL, T0);
  const [first, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine(); // the base batch lands in the first half: the main holds the window
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  assert.deepEqual((await p.engine.tick()).posted, [first]);
  p.chain.makeSafe();
  p.chain.mine();
  p.at(0, 270);
  await p.engine.tick();
  p.at(0, 280);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, [second]);
  const [, x1, x2] = [...p.store.batches.values()];
  assert.deepEqual([x1!.attempts[0]!.cancel !== null, x2!.attempts[0]!.cancel], [true, null]);
  return { p, x1: x1!, x2: x2! };
}

const failReads = (chain: FakeChain) => {
  for (const tag of ["finalized", "safe", "latest"] as const) chain.failReads.add(tag);
};
/** Every cancel's nonce the operator is asked to take from here on, taken or not; `lost` says which it gives no answer for. */
const cancelsAsked = (chain: FakeChain, lost: (nonce: number) => string | null = () => null): number[] => {
  const asked: number[] = [];
  chain.lose = (tx) => (tx.kind === "cancel" ? (asked.push(tx.nonce), lost(tx.nonce)) : null);
  return asked;
};
/** The question which nonces are spent, answered as `how` says for its nth time asked (true: answered). Counts it. */
const spentNonces = (chain: FakeChain, how: (n: number) => boolean) => {
  const nonce = chain.nonce.bind(chain);
  const count = { asked: 0 };
  chain.nonce = async (k, at) => {
    if (at === "latest" && !how(count.asked++)) throw new Error("no answer");
    return nonce(k, at);
  };
  return count;
};

/** Behind the two of `behindACancel`, the second landed too (unsafe, no cancel), a third post pending at nonce 3. */
async function thirdPosted() {
  const { p, x1, x2 } = await behindACancel({ otherKeys: [OTHER_HEX] });
  book(p.store, T0S + 282n, 720); // one due every 5 s from here
  p.chain.censorPosts = false;
  p.chain.mine();
  const e = entry();
  p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  const next = async () => {
    for (let s = Math.floor(p.clock.t / 1000) % W; s < 300; s++) {
      p.at(0, s);
      if ((await p.engine.tick()).posted.length) return [...p.store.batches.values()].at(-1)!;
    }
    return assert.fail("no post");
  };
  const x3 = await next();
  assert.ok(x3.entries.includes(hexOf(e)));
  return { p, x1, x2, x3, e, next };
}

/** The same, another batch then showing an entry of the third's: its cancel is journaled at that read, lost on the way. */
async function thirdCancelled() {
  const { p, x1, x2, x3, e, next } = await thirdPosted();
  p.chain.external(carrying(e), OTHER);
  p.chain.lose = (tx) => (tx.kind === "cancel" ? "connection reset" : null);
  assert.deepEqual((await p.engine.tick()).cancelled, [x3.root]);
  p.chain.lose = null;
  assert.deepEqual([x1, x2, x3].map((x) => [x.attempts[0]!.nonce, x.attempts[0]!.cancel !== null]), [[1, true], [2, false], [3, true]]);
  return { p, x2, x3, next };
}

test("two posts behind cancelled ones on one key, a reorg taking only the later landing: the later post is cancelled, the earlier left as it landed", async () => {
  const { p, x2, x3, next } = await thirdCancelled();
  p.chain.censorPosts = false;
  p.chain.mine(); // the third's own post lands all the same
  const { root, blockNumber } = p.chain.landed.at(-1)!;
  assert.equal(toHex(root), x3.root);
  p.chain.censorPosts = true;
  const x4 = await next();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - blockNumber) + 1, false);
  failReads(p.chain);
  const sent = p.chain.sent.length;
  const r = await p.engine.tick();
  p.chain.censorPosts = false;
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
  assert.deepEqual(r.cancelled, [x4.root]);
  assert.deepEqual(p.chain.sent.slice(sent).map((s) => [s.kind, s.nonce]), [["cancel", 4], ["cancel", 3]]);
  assert.equal(x2.attempts[0]!.cancel, null);
});

test("the spent nonces not known: a cancel above the last live post behind a cancelled one goes all the same, those below are held and it is said", async () => {
  const { p } = await thirdCancelled();
  failReads(p.chain);
  const asked = cancelsAsked(p.chain);
  const q = spentNonces(p.chain, () => false);
  const r = await p.engine.tick();
  assert.deepEqual([...new Set(asked)], [3], "never the first's");
  assert.equal(p.chain.pooled(0, 3)!.kind, "cancel");
  assert.ok(q.asked > 1, "asked again at the later looks");
  assert.equal(alarms(r).filter((l) => l.includes("which nonces of gas key 0 are spent, its cancels held till known: no answer")).length, 1, "said once a tick");
});

test("the spent nonces not known, a post due its first cancel above: that one is signed and sent at once, the held one below is not", async () => {
  const { p, x3 } = await thirdCancelled();
  // As a tick cut between the read and its cancel leaves it: due by the journal, no cancel yet.
  x3.attempts[0]!.cancel = null;
  failReads(p.chain);
  const asked = cancelsAsked(p.chain);
  spentNonces(p.chain, () => false);
  assert.deepEqual((await p.engine.tick()).cancelled, [x3.root]);
  assert.deepEqual([...new Set(asked)], [3]);
});

test("a post due its first cancel at a nonce the operator says is spent: journaled, so it is not due again, and nothing is sent", async () => {
  const { p, x3 } = await thirdCancelled();
  x3.attempts[0]!.cancel = null;
  p.chain.censorPosts = false;
  p.chain.mine();
  failReads(p.chain);
  const asked = cancelsAsked(p.chain);
  assert.deepEqual((await p.engine.tick()).cancelled, [x3.root]);
  assert.deepEqual((await p.engine.tick()).cancelled, []);
  assert.deepEqual(asked, []);
});

test("the spent nonces not known, two posts behind cancelled ones: the cancel between them is held too, or it would doom the later", async () => {
  const { p, x3, next } = await thirdCancelled();
  p.chain.censorPosts = false;
  p.chain.mine();
  const { root, blockNumber } = p.chain.landed.at(-1)!;
  assert.equal(toHex(root), x3.root);
  p.chain.censorPosts = true;
  const x4 = await next();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - blockNumber) + 1, false);
  failReads(p.chain);
  const asked = cancelsAsked(p.chain);
  spentNonces(p.chain, () => false);
  assert.deepEqual((await p.engine.tick()).cancelled, []);
  assert.deepEqual([asked, x4.attempts[0]!.cancel], [[], null]);
});

test("two posts in a row behind a cancelled one, a reorg taking every landing: both are cancelled, the latest first, before the first's cancel goes", async () => {
  const { p, x2, x3 } = await thirdPosted();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  failReads(p.chain);
  const sent = p.chain.sent.length;
  assert.deepEqual((await p.engine.tick()).cancelled, [x3.root, x2.root]);
  assert.deepEqual(p.chain.sent.slice(sent).map((s) => [s.kind, s.nonce]), [["cancel", 3], ["cancel", 2], ["cancel", 1]]);
  p.chain.censorPosts = false;
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
});

test("a post past its margin behind a cancelled one, the spent nonces not known: it is cancelled at once and nothing is asked", async () => {
  const { p, x2 } = await behindACancel();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  failReads(p.chain);
  p.clock.t = (Number(x2.attempts[0]!.deadline) - 10) * 1000;
  const asked = cancelsAsked(p.chain);
  const q = spentNonces(p.chain, () => false);
  assert.deepEqual((await p.engine.tick()).cancelled, [x2.root]);
  assert.deepEqual([asked, q.asked], [[2, 1, 0], 0], "the base batch's too, its landing gone as well");
});

test("a cancel sent with no answer is said unsent until it goes, though the spent nonces stay unknown", async () => {
  const { p, x3 } = await thirdCancelled();
  failReads(p.chain);
  cancelsAsked(p.chain, () => noAnswer("no answer within 2500 ms"));
  spentNonces(p.chain, () => false);
  const r = await p.engine.tick();
  assert.deepEqual(r.silentCancels.map((c) => c.root), [x3.root]);
  assert.notEqual(r.sendSilentSeconds, null);
  // Taken at a later look of the next tick: said no more, the question still without its answer.
  let sends = 0;
  const asked = cancelsAsked(p.chain, () => (++sends <= 2 ? noAnswer("no answer within 2500 ms") : null));
  assert.deepEqual((await p.engine.tick()).silentCancels, []);
  assert.deepEqual(asked.slice(0, 3), [3, 3, 3]);
});

/**
 * The first's cancel sent with no answer and still unsent, then a look that holds it back: the later post, cancelled in
 * the look before, is put back in the journal as if signed since. No answer to which nonces are spent after the first,
 * until `held` (run at the look that holds it) or a later look's answer `spent` ends that. All in one tick.
 */
async function heldUnsent(spent: number | null = null, held: (h: Pick<Awaited<ReturnType<typeof behindACancel>>, "p" | "x2">) => void = () => {}) {
  const { p, x1, x2 } = await behindACancel();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  failReads(p.chain);
  let lost = 0;
  const asked = cancelsAsked(p.chain, (n) => {
    if (n !== 1 || lost === 2) return null;
    if (++lost === 2) x2.attempts[0]!.cancel = null;
    return noAnswer("no answer within 2500 ms");
  });
  const nonce = p.chain.nonce.bind(p.chain);
  let questions = 0;
  p.chain.nonce = async (k, at) => {
    if (at !== "latest" || ++questions === 1) return nonce(k, at);
    if (questions > 2 && spent !== null) return spent;
    if (questions === 2) held({ p, x2 });
    throw new Error("no answer");
  };
  const r = await p.engine.tick();
  assert.deepEqual(asked.slice(0, 3), [2, 1, 1], "the first look sent; the next held the first's cancel");
  return { p, x1, x2, r, questions, after: asked.slice(3) };
}

test("a held cancel a look before got no answer for is said unsent, though the look that holds it sends nothing", async () => {
  const { p, x1, r, after } = await heldUnsent();
  assert.deepEqual([r.silentCancels.map((c) => c.root), after], [[x1.root], []]);
  // The next tick sends it at no look: said as held, the key named, for as long as the question has no answer.
  assert.ok(alarms(await p.engine.tick()).some((l) => l.includes("which nonces of gas key 0 are spent, its cancels held till known")));
});

test("a held cancel said unsent is said no more once the operator says its nonce is spent", async () => {
  const { r, questions, after } = await heldUnsent(2);
  assert.ok(questions > 2);
  assert.deepEqual([r.silentCancels, after], [[], []]);
});

test("a held cancel said unsent is said no more once it goes, nothing left to ask about", async () => {
  // The later post comes past its margin as the question is out: the next look cancels it and the first's goes with it.
  const { r, after } = await heldUnsent(null, ({ p, x2 }) => (p.clock.t = (Number(x2.attempts[0]!.deadline) - 10) * 1000));
  assert.deepEqual([r.silentCancels, after.slice(0, 2)], [[], [2, 1]]);
});

test("the question which nonces are spent, unanswered at a tick's first look and answered at the next: both cancels go in that tick", async () => {
  const { p, x2 } = await behindACancel();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  failReads(p.chain);
  const asked = cancelsAsked(p.chain);
  spentNonces(p.chain, (n) => n > 0);
  assert.deepEqual((await p.engine.tick()).cancelled, [x2.root]);
  assert.deepEqual(asked, [2, 1]);
});

test("a cancelled post's landing stands: its cancel is not sent again beside the question; at the safe block nothing is asked", async () => {
  const { p } = await behindACancel();
  const asked = cancelsAsked(p.chain);
  const q = spentNonces(p.chain, () => true);
  await p.engine.tick();
  assert.deepEqual([asked, q.asked], [[], 1], "sent, it could take the nonce a reorg frees just after the answer");
  p.chain.makeSafe();
  await p.engine.tick(); // takes the safe block in after its first look
  const before = q.asked;
  await p.engine.tick();
  assert.equal(q.asked, before);
});

test("a post signed behind a cancelled one that had landed, a reorg then taking that landing while every read fails: cancelled too, before the cancel it would follow into BadSeq", async () => {
  for (const reinject of [false, true]) {
    const { p, x2 } = await behindACancel();
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), reinject);
    for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
    const sent = p.chain.sent.length;
    const r = await p.engine.tick();
    p.chain.censorPosts = false;
    p.chain.mine();
    assert.deepEqual(p.chain.refused, []);
    assert.deepEqual(r.cancelled, [x2.root]);
    assert.deepEqual(p.chain.sent.slice(sent).map((s) => [s.kind, s.key, s.nonce]), [["cancel", 0, 2], ["cancel", 0, 1]], "the later first");
  }
});

test("a post signed behind a cancelled one whose landing stands is left to land, whether or not the reads answer", async () => {
  for (const fail of [false, true]) {
    const { p, x2 } = await behindACancel();
    if (fail) for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
    for (let i = 0; i < 2; i++) assert.deepEqual((await p.engine.tick()).cancelled, []);
    p.chain.censorPosts = false;
    p.chain.mine();
    assert.deepEqual([p.chain.landed.map((b) => toHex(b.root)).at(-1), p.chain.refused], [x2.root, []]);
  }
});

test("a post signed behind a cancelled one, its landing taken by a reorg and the spent nonces not known: neither cancel goes until they are, so nothing dooms it", async () => {
  const { p, x2 } = await behindACancel();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false);
  for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
  const nonce = p.chain.nonce.bind(p.chain);
  p.chain.nonce = async (k, at) => {
    if (at === "latest") throw new Error("no answer");
    return nonce(k, at);
  };
  const sent = p.chain.sent.length;
  assert.deepEqual((await p.engine.tick()).cancelled, []);
  p.chain.censorPosts = false;
  p.chain.mine();
  assert.deepEqual([p.chain.sent.length, p.chain.refused], [sent, []], "nothing sent, and the later post waits behind the free nonce");
  p.chain.nonce = nonce;
  assert.deepEqual((await p.engine.tick()).cancelled, [x2.root]);
  p.chain.mine();
  assert.deepEqual(p.chain.sent.slice(sent).map((s) => [s.kind, s.nonce]), [["cancel", 2], ["cancel", 1]]);
  assert.deepEqual(p.chain.refused, []);
});

test("rule 3: after its post is cancelled, a key takes no new batch until that batch is dead (its Post is good till then)", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  // 13 booked items an hour: the first 2 s after the window's base slot, the second 276 s after that.
  const [first, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine(); // the window's base batch lands in its first half: the main holds the window
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, [first]);
  const [base, x] = [...p.store.batches.values()];
  p.at(0, 270);
  // The landed base batch's post gets a cancel too, at its spent nonce (from the journal alone, landed or not).
  assert.deepEqual((await p.engine.tick()).cancelled, [x!.root, base!.root]);
  p.chain.mine();
  p.at(0, 280);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual([r.turn?.deadline, r.posted, r.skipped], [T0S + 598n, [], [second]], "a new Post at the same seq could be refused BadSeq if the old one lands");
  p.at(0, 300);
  p.chain.makeSafe();
  const d = await p.engine.tick();
  assert.deepEqual([d.dead, d.resigned, d.posted], [[x!.root], [x!.root], []], "dead: the same bytes first, in the second half the main holds");
});

/** A main that holds window 1000, its first booked post `x` cancelled at its margin, that cancel mined and safe. */
async function cancelledAtMargin() {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  // 13 booked items an hour: the first 2 s after the window's base slot, the second 276 s after that.
  const [first, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine();
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, [first]);
  const x = [...p.store.batches.values()][1]!;
  p.at(0, 270);
  assert.ok((await p.engine.tick()).cancelled.includes(x.root));
  p.chain.mine();
  p.chain.makeSafe();
  p.chain.censorPosts = false;
  return { p, x, second: second! };
}

test("a key whose batch a third party landed posts again only once that landing is safe: a reorg that drops it refuses nothing", async () => {
  for (const reorg of [true, false]) {
    const { p, x, second } = await cancelledAtMargin();
    p.chain.frontRun(x.attempts[0]!.txs[0]!.raw); // after our cancel, before its deadline
    p.at(0, 280);
    const r = await p.engine.tick();
    assert.deepEqual([r.posted, r.skipped], [[], [second]], "landed at the latest block, by a transaction not ours: nothing ties it to our nonces");
    if (reorg) {
      p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), false); // the third party's block is gone
      p.at(0, 281);
      await p.engine.tick();
      p.chain.mine();
      assert.deepEqual(p.chain.refused, []);
      assert.equal(p.chain.landed.length, 1, "only the base batch");
    } else {
      p.chain.makeSafe();
      p.at(0, 281);
      const s = await p.engine.tick();
      assert.deepEqual(s.posted, [second], "the landing is safe: the key is free");
      p.chain.mine();
      assert.deepEqual(p.chain.refused, []);
      assert.equal(p.chain.landed.length, 3);
    }
  }
});

test("a third party lands our pending post first: the key posts again only once that landing is safe, our own landing at once", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const [, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine();
  p.chain.makeSafe();
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const x = [...p.store.batches.values()][1]!;
  p.chain.frontRun(x.attempts[0]!.txs[0]!.raw);
  p.at(0, 4);
  assert.deepEqual((await p.engine.tick()).cancelled, [x.root]);
  p.chain.censorPosts = false;
  p.chain.mine(); // our cancel
  p.at(0, 280);
  const r = await p.engine.tick();
  assert.deepEqual([r.posted, r.skipped], [[], [second]], "its own copy never landed it");
  p.chain.makeSafe();
  p.at(0, 281);
  assert.deepEqual((await p.engine.tick()).posted, [second]);
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
  // Our own landing frees the key at the latest block, the safe block still behind it.
  p.store.add(entry(), TILL, T0);
  p.at(1, 1);
  p.chain.makeSafe();
  assert.equal((await p.engine.tick()).posted.length, 1);
  p.chain.mine();
  assert.ok(p.chain.landed.at(-1)!.blockNumber > p.chain.safeBlock);
  p.at(1, 3);
  const own = await p.engine.tick();
  assert.equal(own.posted.length, 1, "landed by our own post: free at once");
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
});

test("a third party lands our pending post first and our own copy is mined refused: a receipt, not ours landing it, so the key waits", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const [, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine();
  p.chain.makeSafe();
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const x = [...p.store.batches.values()][1]!;
  p.chain.frontRun(x.attempts[0]!.txs[0]!.raw);
  p.chain.censorPosts = false;
  p.chain.mine(); // our copy, refused BadSeq with the same payload: its nonce spent
  assert.deepEqual(p.chain.refused.map((r) => r.reason), ["BadSeq"]);
  p.at(0, 280);
  const r = await p.engine.tick();
  assert.deepEqual([r.posted, r.skipped], [[], [second]]);
});

test("a receipt read that fails frees no key whose batch landed unsafe: it waits, and says so", async () => {
  const { p, x, second } = await cancelledAtMargin();
  p.chain.frontRun(x.attempts[0]!.txs[0]!.raw);
  p.chain.receiptsFail = true;
  p.at(0, 280);
  const r = await p.engine.tick();
  assert.deepEqual([r.posted, r.skipped], [[], [second]]);
  assert.ok(r.failed.some((f) => f.startsWith(`receipts of ${x.root}:`)), JSON.stringify(r.failed));
});

test("dead only once a safe block is timed past every deadline the batch was signed with: one at the deadline is not enough", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  assert.equal(x!.attempts[0]!.deadline, T0S + 298n, "W + L/2 - 1");
  p.at(0, 270);
  assert.equal((await p.engine.tick()).cancelled.length, 1);
  p.chain.mine();
  p.at(0, 299);
  p.chain.makeSafe();
  assert.equal(p.chain.asOf("safe").block.time, T0S + 298n);
  assert.deepEqual((await p.engine.tick()).dead, [], "a block timed at the deadline may still carry it");
  p.at(0, 300);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).dead, [x!.root]);
  p.at(1, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [x!.root]);
  p.at(1, 2);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).dead, [], "its first deadline is past, its second is not");
});

test("the margin's edge: a post is kept while the latest block's time plus the margin is at its deadline, cancelled a second later, its cancel sent every tick", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.at(0, 269);
  assert.deepEqual((await p.engine.tick()).cancelled, []);
  assert.equal(p.chain.pooled(0, 0)!.kind, "post");
  p.chain.dropBroadcasts = true; // the cancel is lost on the way
  p.at(0, 270);
  assert.equal((await p.engine.tick()).cancelled.length, 1);
  assert.equal(p.chain.pooled(0, 0)!.kind, "post");
  p.chain.dropBroadcasts = false;
  p.at(0, 271);
  await p.engine.tick();
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel", "a cancel goes again every tick, not every resend period");
});

test("a finalised or safe read that fails skips only what needs it: the post pending past its margin is cancelled all the same", async () => {
  for (const tag of ["finalized", "safe"] as const) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    p.chain.censorPosts = true;
    assert.deepEqual((await p.engine.tick()).posted, ["w:1000"]);
    const [x] = p.store.openBatches();
    // One of the two reading operators stops answering that read; the send operator and the latest read are fine.
    p.chain.failReads.add(tag);
    const reports = [];
    for (let s = 268; s <= 298; s += 5) {
      p.at(0, s);
      reports.push(await p.engine.tick());
    }
    assert.ok(reports.every((r) => r.failed.length === 1 && r.failed[0]!.startsWith(`${tag}: `)), "reported every tick");
    if (tag === "safe") assert.ok(reports.every((r) => r.turn === null && r.dead.length === 0), "no turn, no death without the safe read");
    assert.equal(p.chain.pooled(0, 0)!.kind, "cancel", `replaced while the ${tag} read fails`);
    p.at(0, 300);
    p.chain.censorPosts = false;
    p.chain.mine();
    assert.deepEqual([p.chain.refused, p.chain.landed.length], [[], 0]);
    // Back: found dead, and the same bytes go out at the key's next turn.
    p.chain.failReads.clear();
    p.at(1, 1);
    p.chain.makeSafe();
    const back = await p.engine.tick();
    assert.deepEqual([back.failed, back.dead, back.resigned], [[], [x!.root], [x!.root]]);
  }
});

test("with every read failing, the machine's clock alone cancels a post at its margin, from the journal", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
  p.at(0, 269);
  const before = await p.engine.tick();
  assert.deepEqual([before.cancelled, before.failed.length], [[], 3], "clock + margin at the deadline: kept");
  p.at(0, 270);
  const r = await p.engine.tick();
  assert.equal(r.cancelled.length, 1);
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel");
  p.chain.censorPosts = false;
  p.at(0, 300);
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
});

test("with every read failing past the margin, the clock's step sends the journal's cancel again every tick: a lost request, a pool that dropped it, a restart", async () => {
  for (const how of ["lost", "dropped", "lost, then a restart"] as const) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    p.chain.censorPosts = true;
    await p.engine.tick();
    const post = p.chain.pooledPosts()[0]!;
    for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
    p.at(0, 270);
    // Lost on every look of the tick that signs it.
    if (how !== "dropped") p.chain.lose = (tx) => (tx.kind === "cancel" ? "connection reset" : null);
    assert.equal((await p.engine.tick()).cancelled.length, 1, "the clock's cancel is signed");
    p.chain.lose = null;
    if (how === "dropped") {
      // A node restart, or an eviction: the cancel is gone and the post (which the sequencer also held) is back.
      p.chain.forget(p.chain.pooled(0, 0)!.hash);
      assert.equal(await p.chain.broadcast(post.raw), null);
    }
    assert.equal(p.chain.pooled(0, 0)!.kind, "post", how);
    if (how === "lost, then a restart") await p.restart();
    p.at(0, 275);
    const r = await p.engine.tick();
    assert.deepEqual([r.cancelled, r.failed.length, p.chain.pooled(0, 0)?.kind], [[], 3, "cancel"], `${how}: the journal's cancel, sent again with no read`);
    for (const s of [280, 285, 290, 295]) {
      p.at(0, s);
      await p.engine.tick();
    }
    p.chain.censorPosts = false;
    p.at(0, 300);
    p.chain.mine();
    assert.deepEqual(p.chain.refused, [], how);
  }
});

test("the clock's step cancels every later post of the key with a due one, the latest first: with no read it cannot tell the due one landed", async () => {
  for (const latestFails of [true, false]) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    const [a] = book(p.store, T0S + 2n, 1);
    const [b] = book(p.store, T0S + 4n, 1);
    // P0: the window's base batch, landed and made safe later on, so the main holds the window.
    await p.engine.tick();
    p.chain.mine();
    const p0Block = p.chain.latestBlock;
    // P1: the first deadline (the hold is not at the safe block yet), landed by our own transaction at an unsafe block.
    p.store.add(entry(), TILL, T0);
    p.at(0, 3);
    assert.deepEqual((await p.engine.tick()).posted, [a]);
    p.chain.mine();
    p.chain.makeSafe(p0Block);
    // P2: the key is free at once (our own landing), and the turn now has the second deadline.
    p.store.add(entry(), TILL, T0);
    p.at(0, 5);
    p.chain.censorPosts = true;
    assert.deepEqual((await p.engine.tick()).posted, [b]);
    const [, x1, x2] = p.store.openBatches();
    assert.deepEqual([x1!.attempts[0]!.deadline, x2!.attempts[0]!.deadline, x2!.attempts[0]!.nonce], [T0S + 298n, T0S + 598n, 2]);
    // The block that carried P1 is replaced, its transaction gone from every pool; P2 is still pooled.
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p0Block), false);
    p.chain.forget(x1!.attempts[0]!.txs[0]!.hash);
    p.at(0, 270); // P1 past its margin by the clock, P2 not
    if (latestFails) p.chain.failReads.add("latest");
    const sentBefore = p.chain.sent.length;
    const r = await p.engine.tick();
    p.chain.failReads.clear();
    const sent = p.chain.sent.slice(sentBefore).map((s) => [s.kind, s.nonce]);
    assert.deepEqual(sent, [["cancel", 2], ["cancel", 1]], `latest ${latestFails ? "failing" : "answering"}: the later post's cancel first, from the clock's step`);
    assert.ok(r.cancelled.includes(x1!.root) && r.cancelled.includes(x2!.root));
    p.chain.censorPosts = false;
    p.chain.mine();
    assert.deepEqual(p.chain.refused, [], "no later post is mined behind the cancel that dooms it");
  }
});

test("the clock's step walks the journal's cancels down to the first spent nonce: one request a key a tick in normal running, however long the journal", async () => {
  const p = await setup(1);
  for (let w = 0; w < 3; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    p.store.add(entry(), TILL, p.clock.t);
    assert.deepEqual((await p.engine.tick()).posted, [`w:${1000 + w}`]);
    p.chain.mine(); // landed
    p.at(w, 270);
    assert.equal((await p.engine.tick()).cancelled.length, 1, "a landed post's cancel at its margin, answered nonce too low");
    p.chain.finalise();
  }
  assert.deepEqual(p.store.lane(0).map((a) => a.cancel !== null), [true, true, true]);
  const asked: number[] = [];
  p.chain.lose = (tx) => {
    if (tx.kind === "cancel") asked.push(tx.nonce);
    return null;
  };
  for (const how of ["reads answering", "reads failing", "after a restart, reads failing"] as const) {
    if (how === "reads failing") for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
    if (how !== "reads answering" && how !== "reads failing") await p.restart();
    p.advance(5);
    asked.length = 0;
    await p.engine.tick();
    assert.deepEqual(asked, [2], `${how}: the newest cancel only, answered nonce too low`);
  }
  // A post pending past its margin: its cancel in the pool goes twice a tick (the clock's step, then the upkeep's every
  // tick until mined), and the walk stops at the spent nonce below it.
  p.chain.failReads.clear();
  p.at(3, 1);
  p.chain.makeSafe();
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, ["w:1003"]);
  p.at(3, 270);
  await p.engine.tick();
  assert.equal(p.chain.pooled(0, 3)!.kind, "cancel");
  for (const [reads, want] of [["answering", [3, 2, 3]], ["failing", [3, 2]]] as const) {
    if (reads === "failing") p.chain.failReads.add("latest");
    p.advance(5);
    asked.length = 0;
    await p.engine.tick();
    assert.deepEqual(asked, want, `reads ${reads}`);
  }
});

test("two landed posts at their margin in one tick: the higher cancel is sent and answered spent, the lower journaled unsent, so neither dooms a later post", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const [first, second] = book(p.store, T0S + 2n, 13);
  await p.engine.tick();
  p.chain.mine(); // the base batch lands in the first half: the main holds the window
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  assert.deepEqual((await p.engine.tick()).posted, [first]);
  p.chain.makeSafe();
  p.chain.mine(); // landed by our own post, at an unsafe block
  const asked: number[] = [];
  p.chain.lose = (tx) => {
    if (tx.kind === "cancel") asked.push(tx.nonce);
    return null;
  };
  p.at(0, 270);
  const r = await p.engine.tick();
  assert.deepEqual([r.cancelled.length, asked], [2, [1]], "both journaled; the lower not sent, its nonce below a spent one");
  p.at(0, 280);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, [second]);
  p.at(0, 285);
  const later = await p.engine.tick();
  assert.deepEqual([later.cancelled, p.chain.pooled(0, 2)?.kind], [[], "post"], "the later post is live: nothing due below it dooms it");
});

test("blocks stop with a post pending: the clock cancels it at its margin, so the first block after the halt mines the cancel", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.chain.stalled = true; // the latest block's time stands still at T0
  p.at(0, 270);
  const r = await p.engine.tick();
  assert.deepEqual([r.vetoed, r.cancelled.length], [true, 1], "under the freshness veto, a cancel still goes");
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel");
  // The sequencer comes back with a block timed past the deadline, carrying its pool.
  p.chain.stalled = false;
  p.chain.censorPosts = false;
  p.at(0, 400);
  p.chain.mine();
  assert.deepEqual([p.chain.refused, p.chain.landed.length], [[], 0]);
});

test("the clock holds a send it would cancel at once: nothing is signed or frozen, the entries wait for the next turn", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.at(0, 264);
  p.chain.mineEmpty(1); // the latest block at T0 + 263: with the margin T0 + 293, inside the turn's deadline T0 + 298
  p.chain.stalled = true;
  p.at(0, 270); // the clock 6 s on: within the freshness veto, but with the margin T0 + 299, past the deadline
  const held = await p.engine.tick();
  assert.deepEqual([held.vetoed, held.turn?.deadline, held.posted, held.skipped], [false, T0S + 298n, [], ["w:1000"]]);
  assert.deepEqual([p.store.batches.size, p.chain.shown.size, p.store.queued().length], [0, 0, 1], "nothing frozen, nothing shown");
  p.chain.stalled = false;
  p.at(1, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).posted, ["w:1001"], "the window's slot passed; its entry goes in the next");
});

test("the clock's hold at its edge: a send whose clock time plus the margin is at the deadline goes out", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.at(0, 264);
  p.chain.mineEmpty(1);
  p.chain.stalled = true;
  p.at(0, 269); // the clock plus the margin is T0 + 298, the deadline itself
  assert.deepEqual((await p.engine.tick()).posted, ["w:1000"]);
});

test("the clock holds a dead batch's re-sign as it holds a new send: nothing signed until a turn it can keep", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  assert.deepEqual((await p.engine.tick()).cancelled, [x!.root]);
  p.chain.mine(); // the cancel
  p.at(1, 264);
  p.chain.mineEmpty(1);
  p.chain.makeSafe(); // timed in window 1001, past the batch's deadline
  p.chain.stalled = true;
  p.at(1, 270); // the clock 6 s on: within the freshness veto, but with the margin past the turn's deadline T0 + 898
  const held = await p.engine.tick();
  assert.deepEqual([held.vetoed, held.dead, held.resigned, held.posted], [false, [x!.root], [], []]);
  assert.equal(p.store.batches.get(x!.root)!.attempts.length, 1, "nothing signed");
  p.chain.stalled = false;
  p.chain.censorPosts = false;
  p.at(2, 1);
  p.chain.makeSafe();
  assert.deepEqual((await p.engine.tick()).resigned, [x!.root]);
});

test("a batch final before its margin is never cancelled: the clock cancels only posts of open batches", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  await p.engine.tick();
  p.chain.mine();
  p.chain.finalise();
  p.at(0, 2);
  await p.engine.tick();
  assert.equal(p.store.openBatches().length, 0, "final");
  p.at(0, 280);
  const r = await p.engine.tick();
  assert.deepEqual([r.cancelled, p.chain.sent.filter((s) => s.kind === "cancel").length], [[], 0]);
});

test("a batch our own post landed, at the safe block by its margin, is never cancelled; one another sender landed is", async () => {
  for (const by of ["our own post", "another sender"] as const) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    p.chain.censorPosts = by === "another sender";
    await p.engine.tick();
    const [x] = p.store.openBatches();
    if (by === "another sender") p.chain.frontRun(x!.attempts[0]!.txs[0]!.raw);
    p.chain.mine();
    p.at(0, 5);
    const seen = await p.engine.tick(); // seen landed at the latest block
    p.chain.makeSafe();
    p.at(0, 10);
    await p.engine.tick(); // and at the safe block
    assert.equal(x!.outcome, "open", "not final");
    p.at(0, 280);
    const late = await p.engine.tick();
    const cancels = [...seen.cancelled, ...late.cancelled];
    assert.deepEqual(cancels, by === "our own post" ? [] : [x!.root], by);
    if (by === "our own post") {
      // Nor after a restart with no read to tell it: the journal does.
      await p.restart();
      for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
      assert.deepEqual((await p.engine.tick()).cancelled, [], "after a restart");
    }
  }
});

test("a landed post's cancel answered \"nonce too low\" is sent again once a reorg puts the post back in the pool", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  await p.engine.tick();
  p.chain.mine(); // landed, at an unsafe block
  const [x] = p.store.openBatches();
  p.at(0, 270);
  const late = await p.engine.tick();
  assert.deepEqual(late.cancelled, [x!.root], "a cancel at its spent nonce, refused nonce too low");
  assert.equal(p.chain.pending(), 0);
  // Every unsafe block is replaced: the post is back in the pool, and the rebuilt head lags the clock.
  p.chain.censorPosts = true;
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), true);
  assert.equal(p.chain.pooled(0, 0)!.kind, "post");
  p.at(0, 272);
  const r = await p.engine.tick();
  assert.deepEqual(r.cancelled, [], "no new cancel: the journal's is sent again");
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel");
  p.chain.censorPosts = false;
  p.at(0, 300);
  p.chain.mine();
  assert.deepEqual([p.chain.refused, p.chain.landed.length], [[], 0]);
  p.at(1, 1);
  p.chain.makeSafe();
  const d = await p.engine.tick();
  assert.deepEqual([d.dead, d.resigned], [[x!.root], [x!.root]], "dead after all: the same bytes again");
});

// The poster's side of a put-back refusal: put back past its deadline, the post is refused only if a block comes before
// the poster's next tick. A tick in between, reads failing or not, puts the journal's cancel in its place (with the
// reads failing, step 0 alone can).
test("a landed post put back by a reorg past its deadline: the next tick, its reads answering or failing, replaces it with the journal's cancel, and it is never mined", async () => {
  for (const reads of ["answering", "failing"] as const) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    await p.engine.tick();
    p.chain.mine(); // landed, at an unsafe block
    const [x] = p.store.openBatches();
    p.at(0, 270);
    assert.deepEqual((await p.engine.tick()).cancelled, [x!.root], `${reads}: a cancel at its margin, answered nonce too low`);
    p.at(0, 300); // past its deadline (298)
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), true);
    assert.equal(p.chain.pooled(0, 0)!.kind, "post", reads);
    if (reads === "failing") for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
    await p.engine.tick();
    assert.equal(p.chain.pooled(0, 0)!.kind, "cancel", `${reads}: the cancel in its place`);
    p.chain.failReads.clear();
    p.chain.mine();
    assert.deepEqual([p.chain.refused, p.chain.landed.length], [[], 0], reads);
  }
});

test("every send is simulated first: a refused simulation is never broadcast and its nonce is cancelled; no answer sends nothing", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const real = p.chain.simulate.bind(p.chain);
  let calls = 0;
  p.chain.simulate = async (...args) => {
    calls++;
    return calls === 1 ? "BadSeq" : real(...args);
  };
  const r = await p.engine.tick();
  assert.equal(calls, 1);
  assert.deepEqual(r.cancelled, [r.posted.length ? [...p.store.batches.keys()][0]! : ""]);
  assert.deepEqual(p.chain.sent.map((s) => s.kind), ["cancel"], "the post itself never went to the pool");
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
  // No answer: nothing sent; the next tick simulates again and sends.
  const q = await setup(1);
  q.store.add(entry(), TILL, T0);
  q.chain.simulateFails = true;
  const quiet = await q.engine.tick();
  assert.equal(quiet.unsimulated, 1);
  assert.equal(q.chain.pending(), 0);
  q.chain.simulateFails = false;
  q.advance(1);
  await q.engine.tick();
  assert.equal(q.chain.pending(), 1);
  q.chain.mine();
  assert.equal(q.chain.landed.length, 1);
});

test("a pending post whose simulation is refused when sent again is cancelled, with every post of its key behind it", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  book(p.store, T0S + 2n, 1);
  await p.engine.tick();
  p.chain.mine(); // the first lands at the latest block
  p.at(0, 3);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x1, x2] = p.store.openBatches();
  // The block that carried the first is replaced; it is back in the pool, so the key has two posts pending.
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1, true);
  p.chain.simulate = async () => "BadSeq"; // stands for any refusal the stream would give it now
  p.at(0, 40); // the first is due to be sent again
  const r = await p.engine.tick();
  assert.deepEqual(r.cancelled, [x2!.root, x1!.root]);
  assert.deepEqual([p.chain.pooled(0, 0)!.kind, p.chain.pooled(0, 1)!.kind], ["cancel", "cancel"]);
});

/** A booking whose 100 items are all due already: every free key has a post to make on every tick. */
const allDue = (store: Store) => store.addBooking({ id: `${TILL}-due`, start: T0 / 1000 - 3600, supply: 600, count: 100, till: TILL }, T0);

/** Receipts of landings asked for, and questions whether a block still stands, over one tick. */
async function asked(p: Awaited<ReturnType<typeof setup>>): Promise<{ receipts: number; shows: number; report: Awaited<ReturnType<Engine["tick"]>> }> {
  const { landedOwn, shows } = p.chain;
  const n = { receipts: 0, shows: 0 };
  p.chain.landedOwn = (h) => (n.receipts++, landedOwn.call(p.chain, h));
  p.chain.shows = (at) => (n.shows++, shows.call(p.chain, at));
  try {
    const report = await p.engine.tick();
    return { ...n, report };
  } finally {
    p.chain.landedOwn = landedOwn;
    p.chain.shows = shows;
  }
}

test("a landing is asked for once: after that one question a tick, whether the block it was seen by still stands, however many landed", async () => {
  const p = await setup(2);
  allDue(p.store);
  let posts = 0;
  for (let i = 0; i < 12; i++) {
    const { receipts, shows, report } = await asked(p);
    posts += report.posted.length;
    // Only the posts of the tick before are new.
    assert.ok(receipts <= 2, `tick ${i}: ${receipts} receipts`);
    assert.ok(shows <= 1, `tick ${i}: ${shows} questions`);
    assert.equal(report.posted.length, 2, `tick ${i}: each key posts again as soon as its last landed`);
    p.chain.mine();
    p.advance(5);
  }
  assert.equal(posts, 24);
  assert.deepEqual([p.chain.refused, p.store.openBatches().length], [[], 24], "none safe yet, so all were remembered");
});

test("a landing remembered is forgotten when its block is replaced: the key waits for its own receipts again", async () => {
  // Our post lands, is remembered, and its block is replaced by one where a third party landed the same Post: the
  // batch stands at the same place, but not by our transaction, so nothing ties the next post to it.
  const p = await setup(1);
  p.chain.mineEmpty(3);
  await p.engine.tick();
  p.chain.mine();
  p.advance(3);
  const [x] = p.store.openBatches();
  await p.engine.tick(); // seen landed by its receipt, nothing due
  const roots = () => [...(p.engine as unknown as { landings: { roots: Set<Hex> } }).landings.roots];
  assert.deepEqual(roots(), [x!.root]);
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1, true);
  p.chain.frontRun(x!.attempts[0]!.txs[0]!.raw);
  p.chain.mine(); // ours is mined behind it, refused
  p.chain.mineEmpty(3);
  p.advance(3);
  allDue(p.store);
  assert.deepEqual([p.chain.landed.length, p.chain.landed[0]!.third, p.chain.refused.length], [1, true, 1], "it stands, by another's transaction");
  for (const tick of ["the tick that finds the block gone", "the next"]) {
    const r = await asked(p);
    assert.deepEqual(r.report.posted, [], `${tick}: nothing new on the strength of a landing that is no longer ours`);
    assert.ok(r.report.skipped.length > 0, `${tick}: though posts are due`);
    assert.deepEqual(roots(), [], tick);
    p.chain.mineEmpty(1);
    p.advance(3);
  }
  p.chain.makeSafe();
  assert.equal((await p.engine.tick()).posted.length, 1, "at the safe block whose transaction landed it no longer matters");
});

/** The block holding our first landing is replaced, and a third party lands the same batch in the new chain. */
function replacedByAnother(p: Awaited<ReturnType<typeof setup>>, root: Hex) {
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1, true);
  p.chain.frontRun(p.store.batches.get(root)!.attempts[0]!.txs[0]!.raw);
}
const noNonce = (p: Awaited<ReturnType<typeof setup>>) => {
  p.chain.nonce = async () => {
    throw new Error("eth_getTransactionCount: no answer");
  };
};

test("a read at an older block than the landings were seen by takes nothing back: their block, not that one, must still stand", async () => {
  const p = await setup(1);
  p.chain.mineEmpty(3);
  await p.engine.tick();
  p.chain.mine();
  p.advance(3);
  await p.engine.tick(); // seen landed
  const [x] = p.store.openBatches();
  // The agreed latest block falls back to the one before the landing, on the same chain.
  p.chain.heartbeat = false;
  p.chain.lag.latest = Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1;
  p.advance(1);
  await p.engine.tick();
  p.chain.lag.latest = 0;
  p.chain.heartbeat = true;
  replacedByAnother(p, x!.root);
  p.chain.mine(); // ours is mined behind it, refused
  p.chain.mineEmpty(3);
  p.advance(3);
  allDue(p.store);
  const r = await p.engine.tick();
  assert.deepEqual([r.posted, r.skipped.length > 0], [[], true], "the landing is another's now");
});

test("a post whose nonce is not known spent is cancelled at its margin by the clock, though its batch stands at the safe block", async () => {
  // Two ways our post can still be pending under a landed batch, with nobody left to say so (its nonce unanswered):
  // another sender landed it first, or did once the block of our own landing was replaced.
  for (const how of ["landed by another", "ours replaced, then landed by another"] as const) {
    const p = await setup(1);
    p.chain.mineEmpty(3);
    p.chain.censorPosts = how === "landed by another";
    await p.engine.tick();
    const [x] = p.store.openBatches();
    if (how === "landed by another") p.chain.frontRun(x!.attempts[0]!.txs[0]!.raw);
    else {
      p.chain.mine();
      p.advance(3);
      await p.engine.tick(); // our own landing, seen
      p.chain.censorPosts = true;
      replacedByAnother(p, x!.root);
      p.chain.shows = async () => {
        throw new Error("eth_getBlockByNumber: no answer");
      };
    }
    p.chain.mineEmpty(3);
    p.chain.makeSafe();
    noNonce(p);
    p.at(0, 20);
    assert.deepEqual((await p.engine.tick()).cancelled, [], how);
    assert.equal(p.chain.pooled(0, 0)!.kind, "post", `${how}: ours still pending`);
    p.at(0, 280);
    assert.deepEqual((await p.engine.tick()).cancelled, [x!.root], how);
    assert.equal(p.chain.pooled(0, 0)!.kind, "cancel", how);
  }
});

test("a restart keeps which landings stood at the safe block: no cancel is signed for them, nor for a post in flight behind them", async () => {
  const p = await setup(1);
  p.chain.mineEmpty(3);
  await p.engine.tick();
  p.chain.mine();
  p.advance(3);
  await p.engine.tick(); // our own landing, seen
  p.chain.makeSafe();
  p.advance(3);
  await p.engine.tick(); // at the safe block, not final
  const [x] = p.store.openBatches();
  assert.deepEqual([...p.store.spentRoots], [x!.root]);
  p.at(0, 302); // the second half, past the first post's margin
  p.chain.mineEmpty(1);
  p.chain.makeSafe();
  allDue(p.store);
  p.chain.censorPosts = true;
  assert.equal((await p.engine.tick()).posted.length, 1, "in flight, its deadline the window's end");
  await p.restart();
  p.advance(3);
  const r = await p.engine.tick();
  assert.deepEqual([r.cancelled, p.chain.pooled(0, 1)!.kind], [[], "post"]);
  p.chain.censorPosts = false;
  p.chain.mine();
  p.chain.finalise();
  p.advance(3);
  await p.engine.tick();
  assert.equal(p.store.spentRoots.size, 0, "final: forgotten");
});

test("the chain is given the bytes the journal holds: a batch of ours until it is final, and any batch a read showed", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  const held = (root: string) => (p.chain as { held?: (r: Hex) => Bytes | null }).held!(root as Hex);
  const theirs = carrying(entry());
  p.chain.external(theirs, OTHER);
  await p.engine.tick();
  p.chain.mine();
  await p.restart();
  const [x] = p.store.openBatches();
  assert.equal(toHex(held(x!.root)!), x!.payload);
  assert.deepEqual(held(toHex(chunkAddress(theirs))), theirs);
  assert.equal(held(`0x${"77".repeat(32)}`), null);
});

test("whether the block still stands is not known: the key waits that tick, and goes on with no receipt asked once it is", async () => {
  const p = await setup(1);
  p.chain.mineEmpty(1);
  await p.engine.tick();
  p.chain.mine();
  p.advance(3);
  await p.engine.tick(); // seen landed by its receipt, nothing due
  allDue(p.store);
  p.chain.mineEmpty(1);
  p.advance(2);
  const { shows } = p.chain;
  p.chain.shows = async () => {
    throw new Error("eth_getBlockByNumber: no answer");
  };
  const silent = await p.engine.tick();
  p.chain.shows = shows;
  assert.deepEqual(silent.posted, []);
  assert.ok(silent.failed.some((f) => f.startsWith("whether the landings seen still stand")), silent.failed.join("\n"));
  const r = await asked(p);
  assert.deepEqual([r.receipts, r.shows, r.report.posted.length], [0, 1, 1]);
});

test("a slow tick is not a stuck post: the time to a raise runs from when the post went out", async () => {
  const p = await setup(1);
  const { simulate } = p.chain;
  // The simulation takes 7 s: the post goes out well after the block the tick had read.
  p.chain.simulate = async (...a) => {
    const v = await simulate.apply(p.chain, a);
    p.advance(7);
    return v;
  };
  p.chain.censorPosts = true;
  const slow = p.chain.simulate;
  await p.engine.tick();
  p.chain.simulate = simulate;
  p.advance(3);
  assert.deepEqual((await p.engine.tick()).raised, [], "out for 3 s");
  p.advance(3);
  p.chain.simulate = slow;
  assert.equal((await p.engine.tick()).raised.length, 1, "out for 6 s");
  p.chain.simulate = simulate;
  p.advance(3);
  assert.deepEqual((await p.engine.tick()).raised, [], "raised 3 s ago, by a slow tick again");
  p.advance(3);
  assert.equal((await p.engine.tick()).raised.length, 1, "6 s ago");
});

test("a final batch keeps its root, its nonces and its hashes in memory and none of its bytes, in the run and after a restart", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  await p.engine.tick();
  p.chain.mine();
  p.chain.makeSafe();
  p.advance(3);
  await p.engine.tick();
  const root = p.store.openBatches()[0]!.root;
  assert.equal(p.store.batches.get(root)!.payload!.length, 8002, "safe is not final: its bytes stay");
  assert.ok(p.store.batches.get(root)!.attempts[0]!.txs[0]!.raw.length > 8002);
  p.chain.finalise();
  p.advance(3);
  await p.engine.tick();
  for (const when of ["in the run", "after a restart"]) {
    const x = p.store.batches.get(root)!;
    assert.deepEqual([x.outcome, x.payload, x.entries, x.attempts[0]!.nonce, x.attempts[0]!.txs[0]!.raw, x.attempts[0]!.txs[0]!.hash.length], ["final", null, [], 0, "0x", 66], when);
    await p.restart();
  }
});

test("the freshness veto: nothing is sent while the machine's clock is more than 10 s from the latest block; the deadline is the chain's", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.stalled = true;
  p.advance(11);
  const r = await p.engine.tick();
  assert.equal(r.vetoed, true);
  assert.deepEqual(r.skipped, ["w:1000"]);
  assert.equal(p.chain.shown.size, 0, "not even simulated");
  p.advance(-1); // 10 s off: within the veto
  const ok = await p.engine.tick();
  assert.deepEqual(ok.posted, ["w:1000"]);
  const [x] = p.store.openBatches();
  assert.equal(x!.attempts[0]!.deadline, T0S + 298n, "the turn's, from the blocks' times, not the clock's");
});

test("the freshness veto either way: a clock 11 s behind the latest block sends nothing either", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.advance(30);
  p.chain.mineEmpty(1);
  p.advance(-11);
  const r = await p.engine.tick();
  assert.equal(r.vetoed, true);
  assert.deepEqual(r.skipped, ["w:1000"]);
  assert.equal(p.chain.shown.size, 0);
});

// (margin - block) / 2: a clock behind by d leaves the clock's cancel (margin - d) to be taken in, and it needs a
// block; the alarm sounds at half that slack, long before the clock alone would cancel late. Never above the
// freshness limit: a send the clock holds is always an alarm too.
test("the clock's distance from the latest block is an alarm past the lower of (margin - block time) / 2 and the freshness limit, either way; it changes nothing sent", async () => {
  const offBy = async (s: number, cfg: Partial<EngineConfig> = {}) => {
    const p = await setup(1, cfg);
    p.store.add(entry(), TILL, T0);
    p.advance(60);
    p.chain.mineEmpty(1);
    p.chain.heartbeat = false;
    p.advance(s);
    const r = await p.engine.tick();
    return { r, line: alarms(r).find((l) => l.startsWith("clock: ")) ?? null };
  };
  const at10 = await offBy(10);
  assert.deepEqual([at10.r.clockOffset, at10.r.clockAlarmAt, at10.line, at10.r.vetoed], [10, 10, null, false], "the defaults: 10 s is within, nothing held");
  // Ahead by 11-14 s: under (30 - 2) / 2, but past the freshness limit, so every send is held: alarmed.
  for (const s of [11, 14]) {
    const ahead = await offBy(s);
    assert.equal(ahead.r.vetoed, true);
    assert.match(ahead.line ?? "", new RegExp(`^clock: the machine's clock is ${s} s from the latest block's time \\(alarm past 10 s ahead, 3 s behind\\)`));
  }
  const behind = await offBy(-11);
  assert.deepEqual([behind.r.clockOffset, behind.r.vetoed], [-11, true]);
  assert.match(behind.line ?? "", /clock is -11 s from/);
  // Behind is the side that costs margin (the clock alone cancels late), so its alarm is close: past 3 s, where
  // nothing is held yet.
  const [in3, past3] = [await offBy(-3), await offBy(-4)];
  assert.deepEqual([(await offBy(0)).line, in3.line], [null, null]);
  assert.match(past3.line ?? "", /clock is -4 s from the latest block's time \(alarm past 10 s ahead, 3 s behind\)/);
  assert.equal(past3.r.vetoed, false, "an alarm only: sends go on");
  const roomy = { freshnessSeconds: 20 };
  assert.deepEqual([(await offBy(14, roomy)).line, (await offBy(14, roomy)).r.clockAlarmAt], [null, 14], "a looser veto: (30 - 2) / 2 is the lower");
  assert.match((await offBy(15, roomy)).line ?? "", /alarm past 14 s/);
  assert.match((await offBy(11, { ...roomy, blockSeconds: 10 })).line ?? "", /alarm past 10 s/, "slower blocks: (30 - 10) / 2");
  // Only an alarm: a run offset past it but within the veto sends what one in step would.
  const [near, far] = [await offBy(9, { marginSeconds: 10, freshnessSeconds: 10 }), await offBy(0, { marginSeconds: 10, freshnessSeconds: 10 })];
  assert.match(near.line ?? "", /alarm past 4 s/);
  assert.deepEqual([near.r.vetoed, near.r.posted], [far.r.vetoed, far.r.posted]);
  const p = await setup(1);
  p.chain.failReads.add("latest");
  const failed = await p.engine.tick();
  assert.deepEqual([failed.clockOffset, alarms(failed).some((l) => l.startsWith("clock: "))], [null, false], "no latest read, no offset");
});

test("under the freshness veto nothing is raised, sent again or signed again; a cancel at the margin still goes", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const orig = p.chain.pooled(0, 0)!.fees;
  /** The chain runs `s` seconds on; the machine's clock follows, 11 s behind it. */
  const ahead = (s: number) => {
    p.advance(s + 11);
    p.chain.mineEmpty(1);
    p.advance(-11);
  };
  ahead(20); // a raise and a re-send are both due by the chain's clock
  const held = await p.engine.tick();
  assert.deepEqual([held.vetoed, held.raised, held.unsimulated], [true, [], 0]);
  assert.deepEqual(p.chain.pooled(0, 0)!.fees, orig);
  assert.equal(p.chain.sent.length, 1);
  ahead(240); // the latest block at T0 + 271: past the margin
  assert.deepEqual((await p.engine.tick()).cancelled, [x!.root]);
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel");
  p.chain.mine();
  ahead(30);
  p.chain.makeSafe(); // safe at T0 + 301, past the deadline
  const dead = await p.engine.tick();
  assert.deepEqual([dead.vetoed, dead.dead, dead.resigned], [true, [x!.root], []], "dead, but no new Post under the veto");
  // The next window's first half: a turn, the key free, the clock 11 s behind the chain. Still no new Post.
  p.at(1, 12);
  p.chain.mineEmpty(1);
  p.chain.makeSafe();
  p.advance(-11);
  const turned = await p.engine.tick();
  assert.deepEqual([turned.vetoed, turned.turn?.deadline, turned.resigned, turned.posted], [true, T0S + 600n + 298n, [], []]);
  assert.equal(p.chain.shown.get(x!.root)!.deadlines.length, 2, "the first Post's simulation and broadcast only");
  p.at(1, 13);
  p.chain.makeSafe();
  const after = await p.engine.tick();
  assert.deepEqual([after.vetoed, after.dead, after.resigned], [false, [], [x!.root]], "found dead once");
});

test("a dead batch with no entry left waiting is retired: never sent again", async () => {
  const p = await setup(1);
  p.chain.censorPosts = true;
  await p.engine.tick(); // filler only: the queue is empty
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  p.at(0, 300);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual([r.dead, r.retired, r.resigned], [[x!.root], [x!.root], []]);
  assert.equal(x!.outcome, "apart");
});

test("fees: the first price stops where two 25% raises still fit under the ceiling; above the ceiling, what lands in the latest block", async () => {
  assert.deepEqual([raise(100n), raise(3n)], [126n, 4n], "25% more, and at least one more");
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  p.chain.baseFeeWei = 20_000_000n; // twice it plus the tip is over the cap
  await p.engine.tick();
  assert.equal(p.chain.pooled(0, 0)!.fees.maxFeePerGas, 31_999_999n);
  for (let k = 0; k < 2; k++) {
    p.advance(6);
    await p.engine.tick();
  }
  assert.equal(p.chain.pooled(0, 0)!.fees.maxFeePerGas, 49_999_999n, "under the 50,000,000 ceiling, two raises later");
  const q = await setup(1);
  q.store.add(entry(), TILL, T0);
  q.chain.baseFeeWei = 60_000_000n;
  assert.deepEqual((await q.engine.tick()).posted, ["w:1000"]);
  assert.equal(q.chain.sent[0]!.maxFeePerGas, 61_000_000n, "the base fee plus the tip, over the ceiling");
  q.chain.mine();
  assert.equal(q.chain.landed.length, 1);
});

test("raises count from when a price first went out, not from each re-send", async () => {
  const p = await setup(1, { resendSeconds: 2 });
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  for (let k = 0; k < 2; k++) {
    p.advance(2);
    assert.deepEqual((await p.engine.tick()).raised, []);
  }
  const [x] = p.store.openBatches();
  assert.equal(p.chain.shown.get(x!.root)!.deadlines.length, 6, "simulated and sent again every 2 s");
  p.advance(2);
  assert.equal((await p.engine.tick()).raised.length, 1, "6 s after the price first went out");
});

test("a raise with no simulation answer is not sent; it goes out at that price once one comes, never raised again unsent", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const orig = p.chain.pooled(0, 0)!.fees;
  p.advance(6);
  p.chain.simulateFails = true;
  const r = await p.engine.tick();
  assert.deepEqual([r.raised.length, r.unsimulated], [1, 1]);
  assert.deepEqual(p.chain.pooled(0, 0)!.fees, orig, "not sent unsimulated");
  p.chain.simulateFails = false;
  p.advance(6);
  assert.deepEqual((await p.engine.tick()).raised, []);
  assert.equal(p.chain.pooled(0, 0)!.fees.maxFeePerGas, raise(orig.maxFeePerGas), "the first raise, sent now");
});

test("a gas key that sends what the journal never held, mid-run: the next tick refuses", async () => {
  const p = await setup(1);
  await p.engine.tick();
  p.chain.mine();
  const foreign = await p.chain.signCancel(0, 1, { maxFeePerGas: 10n ** 9n, maxPriorityFeePerGas: 1n, gas: 21_000n });
  assert.equal(await p.chain.broadcast(foreign.raw), null);
  p.chain.mine();
  p.advance(1);
  await assert.rejects(p.engine.tick(), /gas key 0 has sent 2 transactions, the journal holds 1/);
});

test("the journal refuses: an attempt off the key's next nonce or on a batch not open, taking apart one not dead, a root frozen twice, a key the configuration lacks", async () => {
  const p = await setup(2);
  p.store.add(entry(), TILL, T0);
  await p.engine.tick();
  const [x] = p.store.openBatches();
  const tx = x!.attempts[0]!.txs[0]!;
  const payload = x!.payload!;
  assert.throws(() => p.store.attempt(x!.root, { seq: 0, deadline: 1n, sig: "0x00", nonce: 0 }, tx), /nonce 0 is not key 0's next \(1\)/);
  assert.throws(() => p.store.apart(x!.root), /is not dead/);
  assert.throws(() => p.store.freeze({ root: x!.root, slot: "w:1", payload, entries: [], key: 0, at: 0 }), /already frozen/);
  p.chain.mine();
  p.chain.finalise();
  p.at(1, 1);
  p.chain.makeSafe();
  await p.engine.tick(); // w:1001, on key 1
  assert.equal(x!.outcome, "final");
  assert.equal(p.store.openBatchWith(payloadIds(fromHex(payload))[0]!), null, "a final batch's places are closed");
  assert.throws(() => p.store.attempt(x!.root, { seq: 1, deadline: 1n, sig: "0x00", nonce: 1 }, tx), /is not open/);
  const fewer = new Engine(p.store, new FakeChain(1, () => p.clock.t), CFG, () => p.clock.t);
  await assert.rejects(fewer.init(), /the journal holds batches of poster key 1; the configuration has 1/);
});

test("a dead booked batch taken apart gives its slot back: a booking is never dropped", async () => {
  const p = await setup(4, { otherKeys: [OTHER_HEX] });
  const now = Math.floor(T0 / 1000);
  const b = makeBooking(now, now + 3600, 18, TILL, "a", 1) as Booking;
  p.store.addBooking(b, T0);
  await p.engine.tick();
  p.chain.mine();
  p.chain.finalise();
  p.at(6, 1);
  const es = Array.from({ length: 30 }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  p.chain.makeSafe();
  assert.ok((await p.engine.tick()).posted.includes(`b:${b.id}:0`));
  const y = [...p.store.batches.values()].find((x) => x.slot === `b:${b.id}:0`)!;
  p.at(6, 270);
  assert.equal((await p.engine.tick()).cancelled.length, 2);
  p.chain.mine();
  p.chain.external(carrying(fromHex(y.entries[0]!)), OTHER);
  p.at(6, 300);
  p.chain.makeSafe();
  const r = await p.engine.tick();
  assert.deepEqual(r.requeued, [y.root]);
  assert.equal(p.store.bookedCount.get(b.id), 0, "its slot given back");
  assert.equal(p.store.placedSlots.has(y.slot), false);
  // Here the other set posted after the slot was due, so the slot was its to post; the entries go out in our base
  // batches.
  p.chain.censorPosts = false;
  for (let w = 7; w <= 9; w++) {
    p.at(w, 1);
    p.chain.makeSafe();
    await p.engine.tick();
    p.chain.mine();
    p.chain.finalise();
  }
  await p.engine.tick();
  for (const e of es) assert.equal(occurrences(p.chain, e), 1);
  assert.deepEqual(p.chain.refused, []);
});

test("a reorg of the unsafe head unlands a post with a later one of its key behind it: re-sent in time, or both cancelled, the later first", async () => {
  for (const late of [false, true]) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    const [item] = book(p.store, T0S + 2n, 1);
    await p.engine.tick();
    p.chain.mine(); // the first lands at the latest block
    p.store.add(entry(), TILL, T0);
    p.at(0, 3);
    p.chain.censorPosts = true;
    assert.deepEqual((await p.engine.tick()).posted, [item], "the key is free: its post landed");
    const [x1, x2] = p.store.openBatches();
    assert.equal(x2!.attempts[0]!.seq, 1);
    // The block that carried the first is replaced, the post gone from every pool.
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1, false);
    p.chain.forget(x1!.attempts[0]!.txs[0]!.hash);
    p.at(0, late ? 270 : 40); // late: the first is past its margin (deadline T0 + 298); else due to be sent again
    p.chain.censorPosts = false;
    // No simulation answers this tick: the later post is cancelled by the rule, not by a simulation's BadSeq.
    if (late) p.chain.simulateFails = true;
    const sentBefore = p.chain.sent.length;
    const r = await p.engine.tick();
    p.chain.simulateFails = false;
    if (late) {
      assert.deepEqual(r.cancelled, [x2!.root, x1!.root], "the later post first: it must never be mined behind the cancel that dooms it");
      assert.deepEqual(p.chain.sent.slice(sentBefore).map((s) => [s.kind, s.nonce]), [["cancel", 1], ["cancel", 0]]);
    } else {
      assert.deepEqual(r.cancelled, []);
    }
    p.chain.mine();
    assert.deepEqual(p.chain.refused, [], late ? "both cancelled" : "both land, in order");
    assert.equal(p.chain.landed.length, late ? 0 : 2);
    if (late) {
      p.at(1, 1); // past both deadlines
      p.chain.makeSafe();
      const d = await p.engine.tick();
      assert.deepEqual([d.dead, d.resigned], [[x1!.root, x2!.root], [x1!.root]], "both dead: the older goes out again first");
    }
  }
});

test("cancels go highest nonce first and stop at the first broadcast not taken: a lower cancel only once every cancel above it is in the pool", async () => {
  // The higher cancel's request fails once ("connection reset"), or its nonce is already spent ("nonce too low", in
  // the words a public Base Sepolia send operator used, which counts as taken: the cancel below it goes on).
  // A send with no answer is not taken either, whatever the words of the failure happen to hold.
  const spent = "nonce too low: next nonce 17, tx nonce 16";
  for (const answer of ["connection reset", "no answer: eth_sendRawTransaction: no answer in 2500 ms", "no answer: eth_sendRawTransaction: 502 from a proxy: nonce too low", spent]) {
    const p = await setup(1);
    p.store.add(entry(), TILL, T0);
    const [item] = book(p.store, T0S + 2n, 1);
    await p.engine.tick();
    p.chain.mine(); // the first lands at the latest block
    p.store.add(entry(), TILL, T0);
    p.at(0, 3);
    p.chain.censorPosts = true;
    assert.deepEqual((await p.engine.tick()).posted, [item]);
    const [x1, x2] = p.store.openBatches();
    // The block that carried the first is replaced and its post gone from every pool: two posts pending on the key.
    p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1, false);
    p.chain.forget(x1!.attempts[0]!.txs[0]!.hash);
    p.at(0, 270); // both past the margin (deadline T0 + 298)
    p.chain.simulateFails = true;
    p.chain.lose = (tx) => (tx.kind === "cancel" && tx.nonce === 1 ? answer : null);
    const r = await p.engine.tick();
    p.chain.lose = null;
    p.chain.simulateFails = false;
    if (answer === spent) {
      assert.deepEqual(r.cancelled, [x2!.root, x1!.root]);
      assert.equal(p.chain.pooled(0, 0)?.kind, "cancel");
      continue;
    }
    assert.deepEqual(r.cancelled, [x2!.root], "the lower is not even signed while the higher is not in the pool");
    assert.deepEqual([p.chain.pooled(0, 0), p.chain.pooled(0, 1)?.kind], [null, "post"]);
    p.chain.censorPosts = false;
    p.chain.mine(); // before the next tick: nothing at nonce 0, so the later post cannot be mined either
    assert.deepEqual(p.chain.refused, []);
    p.at(0, 271);
    // Every read fails: the clock's step alone sends the higher cancel again before it signs the lower.
    for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
    assert.deepEqual((await p.engine.tick()).cancelled, [x1!.root]);
    p.chain.failReads.clear();
    assert.deepEqual([p.chain.pooled(0, 0)?.kind, p.chain.pooled(0, 1)?.kind], ["cancel", "cancel"]);
    p.chain.mine();
    assert.deepEqual([p.chain.refused, p.chain.landed.length], [[], 0], "no later post mined behind the cancel that dooms it");
  }
});

test("a post past its margin by the clock, not yet by the latest block, is never sent again when the clock's step stopped short of it", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const [item] = book(p.store, T0S + 2n, 1);
  await p.engine.tick();
  p.chain.mine();
  p.store.add(entry(), TILL, T0);
  p.at(0, 3);
  p.chain.censorPosts = true;
  assert.deepEqual((await p.engine.tick()).posted, [item]);
  const [x1, x2] = p.store.openBatches();
  // The block that carried the first is replaced: two posts pending on the key, the latest block at T0 + 263.
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.landed[0]!.blockNumber) + 1, false);
  p.at(0, 264);
  p.chain.mineEmpty(2);
  p.chain.stalled = true;
  p.chain.lose = (tx) => (tx.kind === "cancel" && tx.nonce === 1 ? "connection reset" : null);
  // The clock 6 s on: with the margin past both deadlines (T0 + 298), by the latest block not yet.
  p.at(0, 270);
  for (const tag of ["finalized", "safe", "latest"] as const) p.chain.failReads.add(tag);
  assert.deepEqual((await p.engine.tick()).cancelled, [x2!.root], "the clock's step: the higher cancel not taken, so the lower is not signed");
  p.chain.failReads.clear();
  const before = p.chain.sent.length;
  const r = await p.engine.tick();
  assert.equal(r.vetoed, false);
  assert.deepEqual(p.chain.sent.slice(before).filter((s) => s.kind === "post"), [], "the lower post is past its margin: never sent again");
  assert.equal(x1!.attempts.length, 1);
});

test("while filler only, a dead batch holding real entries waits; its key posts filler meanwhile, and signs it again after", async () => {
  const p = await setup(1, { otherKeys: [OTHER_HEX] });
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  const [x] = p.store.openBatches();
  p.at(0, 270);
  await p.engine.tick();
  p.chain.mine();
  // A batch of the other set whose payload no source gives: it may carry the dead batch's entries.
  const theirs = carrying(filler());
  p.chain.external(theirs, OTHER);
  p.chain.hidden.add(toHex(chunkAddress(theirs)) as Hex);
  p.at(0, 300);
  p.chain.makeSafe();
  const d = await p.engine.tick();
  assert.deepEqual([d.filler, d.dead, d.resigned], [true, [x!.root], []]);
  p.chain.censorPosts = false;
  p.at(1, 1);
  p.chain.makeSafe();
  const f = await p.engine.tick();
  assert.deepEqual([f.posted, f.resigned], [["w:1001"], []], "the key is not held by the dead batch");
  const y = p.store.openBatches().find((b) => b.root !== x!.root)!;
  assert.deepEqual(y.entries, [], "filler only");
  p.chain.mine();
  p.chain.hidden.clear();
  p.at(1, 2);
  const after = await p.engine.tick();
  assert.deepEqual([after.filler, after.resigned], [false, [x!.root]]);
});

test("a cancel pays at least the configured tip, even over a post signed under a lower one before a restart", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.at(0, 272);
  const higher = new Engine(p.store, p.chain, { ...CFG, priorityFeeWei: 5_000_000n }, () => p.clock.t);
  await higher.init();
  assert.equal((await higher.tick()).cancelled.length, 1);
  assert.equal(p.chain.pooled(0, 0)!.fees.maxPriorityFeePerGas, 5_000_000n);
});

test("a cancel the market passed is re-priced; a frozen batch never sent before a crash goes out as the same bytes", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.at(0, 270);
  await p.engine.tick();
  const first = p.chain.pooled(0, 0)!;
  assert.equal(first.kind, "cancel");
  assert.equal(first.fees.gas, 21_000n, "a plain transfer");
  p.chain.baseFeeWei = first.fees.maxFeePerGas - 1_000_000n; // the tip still fits on top of the base fee
  p.advance(1);
  await p.engine.tick();
  assert.equal(p.chain.pooled(0, 0)!.hash, first.hash, "not re-priced while it pays its tip");
  p.chain.baseFeeWei = first.fees.maxFeePerGas * 2n; // more than a 25% raise would cover
  p.advance(1);
  await p.engine.tick();
  const second = p.chain.pooled(0, 0)!;
  assert.equal(second.kind, "cancel");
  assert.ok(second.fees.maxFeePerGas >= p.chain.baseFeeWei + 1_000_000n);
  const tipless = p.chain.baseFeeWei = second.fees.maxFeePerGas - 999_999n; // minable, but short of the tip
  p.advance(1);
  await p.engine.tick();
  assert.ok(p.chain.pooled(0, 0)!.fees.maxFeePerGas >= tipless + 1_000_000n, "re-priced once it cannot pay its tip");
  p.chain.mine();
  assert.equal(p.chain.landed.length, 0);
  // A crash between freezing a batch and signing it: on restart it is signed as the same bytes, never rebuilt.
  const q = await setup(1);
  const e = entry();
  q.store.add(e, TILL, T0);
  const payload = carrying(e);
  q.store.freeze({ root: toHex(chunkAddress(payload)) as Hex, slot: "w:1000", payload: toHex(payload) as Hex, entries: [hexOf(e)], key: 0, at: T0 });
  await q.restart();
  const r = await q.engine.tick();
  assert.deepEqual(r.resigned, [toHex(chunkAddress(payload))]);
  assert.deepEqual(r.posted, [], "the window's slot was the frozen batch's");
  q.chain.mine();
  assert.ok(equal(q.chain.landed[0]!.payload, payload));
});

test("restart: a cancel journaled but lost is sent again; a gas key that sent what the journal lacks refuses to start", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  p.chain.censorPosts = true;
  await p.engine.tick();
  p.at(0, 270);
  p.chain.dropBroadcasts = true;
  assert.equal((await p.engine.tick()).cancelled.length, 1);
  p.chain.dropBroadcasts = false;
  assert.equal(p.chain.pooled(0, 0)!.kind, "post");
  await p.restart();
  p.advance(1);
  await p.engine.tick();
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel", "the journal's cancel, sent again after the restart");
  p.chain.mine();
  assert.deepEqual(p.chain.refused, []);
  // Another journal (lost, or another process) for the same keys: the chain has a nonce this one never held.
  const d = mkdtempSync(join(tmpdir(), "rp-send-"));
  dirs.push(d);
  const other = new Engine(Store.open(d), p.chain, CFG, () => p.clock.t);
  await assert.rejects(other.init(), /gas key 0 has sent 1 transactions, the journal holds 0/);
});
