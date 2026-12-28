import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, appendFileSync, closeSync, openSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { buildBatch, chunkAddress, entryAt, equal, fromHex, keccak256, toHex, type Bytes } from "../../src/index.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, raise, type EngineConfig } from "../src/engine.ts";
import { DEFAULT_SCHEDULE, makeBooking, type Booking } from "../src/schedule.ts";
import { Store, type FinalBatch } from "../src/store.ts";
import { FakeChain, TILL, TILLS, posterAddress } from "./fake-chain.ts";

const CFG: EngineConfig = { schedule: DEFAULT_SCHEDULE, priorityFeeWei: 1_000_000n, gasLimit: 250_000n, ...SEND_DEFAULTS, marginSeconds: 30, ...ROLE_DEFAULTS, tills: TILLS };
/** A key of the other poster set, and a main that reads it. */
const OTHER_SET = posterAddress(9);
const SIDES: EngineConfig = { ...CFG, otherKeys: [toHex(OTHER_SET) as `0x${string}`] };
const book = (now: number, start: number, supply: number) => makeBooking(now, start, supply, TILL, "a", 1);
const W = 600;
const T0 = 1000 * W * 1000 + 1000; // 1 s into window 1000, in ms

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function setup(keys = 4, cfg = CFG, dir?: string) {
  const d = dir ?? mkdtempSync(join(tmpdir(), "rp-poster-"));
  if (!dir) dirs.push(d);
  const clock = { t: T0 };
  const chain = new FakeChain(keys, () => clock.t);
  const store = Store.open(d);
  const engine = new Engine(store, chain, cfg, () => clock.t);
  await engine.init();
  const advance = (s: number) => (clock.t += s * 1000);
  /** The clock at `s` seconds into window 1000 + w, and a safe block there: the main's turn in a first half. */
  const at = (w: number, s: number) => {
    clock.t = ((1000 + w) * W + s) * 1000;
    chain.makeSafe();
  };
  return { dir: d, chain, store, engine, clock, advance, at };
}

const entry = () => new Uint8Array(randomBytes(160));
const occurrences = (chain: FakeChain, e: Bytes) =>
  chain.landed.reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);

test("a batch a window from keys in rotation; entries land once and leave when final; an empty queue posts too", async () => {
  const { chain, store, engine, advance, at } = await setup();
  const es = Array.from({ length: 30 }, entry);
  for (const e of es) assert.equal(store.add(e, TILL, T0), "stored");
  assert.deepEqual((await engine.tick()).posted, ["w:1000"]);
  chain.mine();
  assert.deepEqual((await engine.tick()).posted, []);
  advance(400);
  // Past its margin the landed post gets a cancel, from the journal alone: refused "nonce too low", it changes nothing.
  const [x] = store.openBatches();
  const late = await engine.tick();
  assert.deepEqual([late.cancelled, late.dead, late.resigned, late.requeued], [[x!.root], [], [], []]);
  assert.deepEqual([chain.pending(), chain.sent.length], [0, 1], "nothing in the pool, nothing sent again");
  assert.deepEqual((await engine.tick()).cancelled, [], "once: a journaled cancel at a spent nonce is not sent again");
  chain.finalise();
  assert.equal((await engine.tick()).finalised, 1, "a landed post waits for finality, however long");
  assert.equal(x!.outcome, "final");
  assert.equal(store.entries.size, 6, "the till's 18 places, then the 6 the holders left free");
  at(1, 1);
  assert.deepEqual((await engine.tick()).posted, ["w:1001"]);
  chain.mine();
  chain.finalise();
  await engine.tick();
  assert.equal(store.entries.size, 0);
  at(2, 1);
  assert.deepEqual((await engine.tick()).posted, ["w:1002"]);
  chain.mine();
  assert.deepEqual(chain.sent.map((s) => s.key), [0, 1, 2]);
  assert.deepEqual(chain.sent.map((s) => s.nonce), [0, 0, 0]);
  for (const e of es) assert.equal(occurrences(chain, e), 1);
  assert.ok(chain.sent.every((s) => s.gas === 250_000n));
});

test("when, from which key and at what fee never depend on the queue", async () => {
  const runs: FakeChain[] = [];
  for (const busy of [false, true]) {
    const { chain, store, engine, advance } = await setup(4);
    chain.autoSafe = true;
    const booking = book(Math.floor(T0 / 1000), Math.floor(T0 / 1000) + 3660, 200);
    assert.equal(typeof booking, "object");
    store.addBooking(booking as Booking, T0);
    for (let w = 0; w < 14; w++) {
      chain.baseFeeWei = w % 5 === 3 ? 80_000_000n : 5_000_000n + BigInt(w) * 1000n;
      if (busy) for (let k = 0; k < 7 + w; k++) store.add(entry(), w % 2 ? "open" : TILL, T0);
      for (let s = 0; s < W; s += 60) {
        await engine.tick();
        if (s % 120 === 0) chain.mine();
        if (s === 300) chain.finalise();
        advance(60);
      }
    }
    runs.push(chain);
  }
  assert.ok(runs[0]!.sent.length > 14);
  assert.deepEqual(runs[1]!.sent, runs[0]!.sent);
});

test("a post that never lands: cancelled at its margin, dead once a safe block passes its deadline, then the same bytes under a new Post", async () => {
  const { chain, store, engine, advance, at } = await setup();
  const es = Array.from({ length: 5 }, entry);
  for (const e of es) store.add(e, TILL, T0);
  chain.censorPosts = true; // the operator keeps it, nobody includes it
  await engine.tick();
  const [x] = store.openBatches();
  const first = x!.attempts[0]!;
  assert.equal(first.deadline, BigInt(1000 * W + W / 2 - 1), "the turn's: the last second of the window's first half");
  advance(298 - 30 - 1); // latest + margin = deadline - 1: still in time
  chain.mine();
  assert.deepEqual((await engine.tick()).cancelled, []);
  advance(2);
  const r = await engine.tick();
  assert.deepEqual(r.cancelled, [x!.root], "past the margin: replaced at its nonce by a transfer that posts nothing");
  const cancel = chain.sent.at(-1)!;
  assert.deepEqual([cancel.kind, cancel.nonce, cancel.gas], ["cancel", 0, 21_000n]);
  chain.mine();
  assert.equal(store.queued().length, 0, "a cancel gives nothing back");
  advance(60);
  chain.mine();
  const late = await engine.tick();
  assert.deepEqual([late.dead, late.resigned, late.requeued], [[], [], []], "past its deadline at the latest block, not at a safe one: not dead");
  chain.makeSafe();
  const dead = await engine.tick();
  assert.deepEqual(dead.dead, [x!.root]);
  assert.deepEqual(dead.requeued, [], "none of its entries landed elsewhere: never taken apart");
  assert.deepEqual([dead.resigned, dead.turn], [[], null], "the window's second half is not the main's: it never landed in the first");
  at(1, 1);
  assert.deepEqual((await engine.tick()).resigned, [x!.root], "the same bytes again, on the same key, under a new Post at its next turn");
  const again = x!.attempts[1]!;
  assert.deepEqual([again.seq, again.nonce], [0, 1]);
  assert.ok(again.deadline > first.deadline);
  chain.censorPosts = false;
  chain.mine();
  assert.equal(chain.landed.filter((l) => toHex(l.payload) === x!.payload).length, 1, "what lands is the frozen payload");
  chain.finalise();
  await engine.tick();
  for (const e of es) assert.equal(occurrences(chain, e), 1);
  assert.equal(store.entries.size, 0);
  assert.deepEqual(chain.refused, []);
});

test("a reorg that drops the cancel and brings the post back: the entries land once, never twice", async () => {
  const { chain, store, engine, advance, at } = await setup();
  const es = Array.from({ length: 5 }, entry);
  for (const e of es) store.add(e, TILL, T0);
  chain.dropBroadcasts = true;
  await engine.tick();
  chain.dropBroadcasts = false;
  advance(298 - 29);
  assert.equal((await engine.tick()).cancelled.length, 1);
  chain.mine(); // the cancel takes nonce 0
  assert.deepEqual((await engine.tick()).requeued, []);
  chain.undoBlock(); // ...until a reorg takes it away, and a node that kept the post includes it instead
  const [post] = store.openBatches();
  await chain.broadcast(post!.attempts[0]!.txs[0]!.raw);
  chain.mine();
  chain.finalise();
  // Final, but its payload not yet to hand: the nonce is spent and the batch not taken in, yet its root is final.
  chain.hidePayloads = true;
  const hidden = await engine.tick();
  assert.equal(hidden.finalised, 0);
  assert.deepEqual(hidden.requeued, [], "a final root is never mistaken for a lost post");
  chain.hidePayloads = false;
  const r = await engine.tick();
  assert.deepEqual(r.requeued, []);
  assert.equal(r.finalised, 1);
  at(1, 1);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  for (const e of es) assert.equal(occurrences(chain, e), 1);
  assert.equal(store.entries.size, 0);
});

test("a dead booked batch goes out again as the same bytes, its slot not due again", async () => {
  const { chain, store, engine, advance, at } = await setup(4);
  const now = Math.floor(T0 / 1000);
  const b = book(now, now + 3600, 18) as Booking;
  store.addBooking(b, T0);
  await engine.tick(); // the base window
  chain.mine();
  at(6, 1);
  assert.equal(store.activeBookings(), 1);
  for (let k = 0; k < 60; k++) store.add(entry(), TILL, T0);
  chain.censorPosts = true;
  const first = await engine.tick();
  assert.ok(first.posted.includes(`b:${b.id}:0`));
  const booked = [...store.batches.values()].find((x) => x.slot === `b:${b.id}:0`)!;
  assert.equal(store.bookedCount.get(b.id), 1);
  assert.equal(store.activeBookings(), 0, "every item placed: it no longer counts against the cap");
  advance(269);
  assert.equal((await engine.tick()).cancelled.length, 2, "the window's base batch and the booked one, at their margin");
  chain.mine();
  advance(30);
  chain.finalise();
  assert.equal((await engine.tick()).dead.length, 2, "both dead, in a second half that is not the main's");
  at(7, 1);
  const again = await engine.tick();
  assert.equal(again.resigned.length, 2, "neither taken apart: the same bytes again at their keys' next turn");
  assert.ok(!again.posted.includes(`b:${b.id}:0`), "the booked slot was posted once and is not due again");
  assert.equal(store.bookedCount.get(b.id), 1);
  assert.equal(booked.attempts.length, 2);
  chain.censorPosts = false;
  chain.mine();
  assert.equal(chain.landed.filter((l) => toHex(l.payload) === booked.payload).length, 1);
  assert.deepEqual(chain.refused, []);
});

const A = "0x00000000000000000000000000000000000000a1" as const;
const B = "0x00000000000000000000000000000000000000b2" as const;
const hexOf = (e: Bytes) => `0x${Buffer.from(e).toString("hex")}`;

for (const spare of [true, false]) {
  test(`two tills: a flood from one holds back neither the other nor the holders (spare places to tills: ${spare})`, async () => {
    const { chain, store, engine } = await setup(4, { ...CFG, tills: new Map([[A, 12], [B, 6]]), spareToTills: spare });
    const flood = Array.from({ length: 100 }, entry);
    for (const e of flood) store.add(e, A, T0);
    const b = [entry(), entry()];
    for (const e of b) store.add(e, B, T0);
    const open = entry();
    store.add(open, "open", T0);
    assert.deepEqual((await engine.tick()).posted, ["w:1000"]);
    chain.mine();
    assert.equal(chain.landed.length, 1);
    for (const e of [...b, open]) assert.equal(occurrences(chain, e), 1);
    // Its share of 12; then, when spare places go to tills, the 9 that B and the holders left free.
    assert.equal(flood.filter((e) => occurrences(chain, e) === 1).length, spare ? 21 : 12);
  });
}

test("a booked batch carries the booking till's entries only", async () => {
  const { chain, store, engine, at } = await setup(4, { ...CFG, tills: new Map([[A, 9], [B, 9]]), spareToTills: false });
  const now = Math.floor(T0 / 1000);
  const bk = makeBooking(now, now + 3600, 18, B, "a", 1) as Booking;
  store.addBooking(bk, T0);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  at(6, 1);
  const fromA = Array.from({ length: 30 }, entry);
  const fromB = Array.from({ length: 30 }, entry);
  for (const e of fromA) store.add(e, A, T0);
  for (const e of fromB) store.add(e, B, T0);
  const r = await engine.tick();
  assert.deepEqual([...r.posted].sort(), ["w:1006", `b:${bk.id}:0`].sort());
  const of = (slot: string) => new Set([...store.batches.values()].find((x) => x.slot === slot)!.entries);
  const booked = of(`b:${bk.id}:0`);
  const base = of("w:1006");
  assert.equal(fromB.filter((e) => booked.has(hexOf(e) as `0x${string}`)).length, 18);
  assert.equal(fromA.filter((e) => booked.has(hexOf(e) as `0x${string}`)).length, 0, "none of another till's");
  assert.equal(fromA.filter((e) => base.has(hexOf(e) as `0x${string}`)).length, 9);
  assert.equal(fromB.filter((e) => base.has(hexOf(e) as `0x${string}`)).length, 9);
});

test("a booked batch: spare places go to its till too, never to another", async () => {
  const { store, engine, at, chain } = await setup(4, { ...CFG, tills: new Map([[A, 9], [B, 9]]) });
  const now = Math.floor(T0 / 1000);
  const bk = makeBooking(now, now + 3600, 18, B, "a", 1) as Booking;
  store.addBooking(bk, T0);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  at(6, 1);
  const fromA = Array.from({ length: 60 }, entry);
  const fromB = Array.from({ length: 60 }, entry);
  for (const e of fromA) store.add(e, A, T0);
  for (const e of fromB) store.add(e, B, T0);
  await engine.tick();
  const booked = new Set([...store.batches.values()].find((x) => x.slot === `b:${bk.id}:0`)!.entries);
  assert.equal(fromB.filter((e) => booked.has(hexOf(e) as `0x${string}`)).length, 24);
  assert.equal(fromA.filter((e) => booked.has(hexOf(e) as `0x${string}`)).length, 0);
});

test("a post stuck in the mempool: the same call raised 25% on both fees, twice; then the cancel outbids it at the margin", async () => {
  const { chain, store, engine, advance } = await setup();
  store.add(entry(), TILL, T0);
  chain.censorPosts = true;
  await engine.tick();
  assert.equal(chain.pending(), 1);
  const [x] = store.openBatches();
  const a = x!.attempts[0]!;
  const orig = chain.pooled(0, 0)!.fees;
  advance(5);
  assert.deepEqual((await engine.tick()).raised, [], "not before stuckSeconds");
  advance(1);
  assert.deepEqual((await engine.tick()).raised, [x!.root]);
  advance(6);
  assert.deepEqual((await engine.tick()).raised, [x!.root]);
  advance(60);
  assert.deepEqual((await engine.tick()).raised, [], "two raises at most: a third failure is the cancel at the margin");
  const pooled = chain.pooled(0, 0)!;
  assert.equal(pooled.kind, "post");
  assert.equal(pooled.fees.maxFeePerGas, raise(raise(orig.maxFeePerGas)));
  assert.equal(pooled.fees.maxPriorityFeePerGas, raise(raise(orig.maxPriorityFeePerGas)));
  assert.equal(a.txs.length, 3);
  assert.equal(new Set(chain.sent.filter((s) => s.kind === "post").map((s) => `${s.seq}:${s.deadline}`)).size, 1, "the same signed call every time");
  assert.ok(pooled.fees.maxFeePerGas <= DEFAULT_SCHEDULE.feeCeilingWei, "two raises fit under the ceiling");
  advance(298 - 72 - 29);
  assert.equal((await engine.tick()).cancelled.length, 1);
  const cancel = chain.pooled(0, 0)!;
  assert.equal(cancel.kind, "cancel", "the node took the replacement");
  assert.ok(cancel.fees.maxFeePerGas * 10n >= pooled.fees.maxFeePerGas * 11n && cancel.fees.maxPriorityFeePerGas * 10n >= pooled.fees.maxPriorityFeePerGas * 11n);
  advance(10);
  assert.deepEqual((await engine.tick()).cancelled, [], "one cancel per post");
  chain.mine();
  assert.equal(chain.landed.length, 0);
  assert.deepEqual(chain.refused, []);
});

test("a broadcast the operator did not take is sent again on the next tick, never after a resend period, and lands without a cancel", async () => {
  // Refused in the operator's words, or with no answer at all: either way it holds nothing of ours.
  for (const how of ["dropped", "no answer: eth_sendRawTransaction: no answer in 2500 ms"]) {
    const { chain, store, engine, advance } = await setup(4, { ...CFG, stuckSeconds: 1e6 });
    store.add(entry(), TILL, T0);
    chain.lose = () => how;
    await engine.tick();
    let asked = 0;
    chain.lose = () => (asked++, null);
    advance(5);
    await engine.tick();
    assert.deepEqual([asked, chain.pending()], [1, 1], `${how}: on the next tick, well inside resendSeconds`);
    advance(20);
    await engine.tick();
    assert.equal(asked, 1, "taken: not again before resendSeconds");
    advance(11);
    await engine.tick();
    assert.equal(asked, 2, "and again once a resend period has passed");
    chain.mine();
    assert.equal(chain.landed.length, 1);
    assert.ok(chain.sent.every((s) => s.kind === "post"));
  }
});

test("a re-send the operator did not take goes again on the next tick", async () => {
  const { chain, store, engine, advance } = await setup(1, { ...CFG, stuckSeconds: 1e6 });
  store.add(entry(), TILL, T0);
  chain.censorPosts = true;
  await engine.tick();
  assert.equal(chain.pending(), 1);
  // Its resend period over, the re-send is lost on the way.
  advance(31);
  chain.lose = () => "no answer: eth_sendRawTransaction: fetch failed";
  await engine.tick();
  let asked = 0;
  chain.lose = () => (asked++, null);
  advance(5);
  await engine.tick();
  assert.equal(asked, 1, "five seconds on, not a resend period");
  advance(5);
  await engine.tick();
  assert.equal(asked, 1, "taken: now it waits a resend period");
});

test("a held entry: the other set's batch carrying it holds it; that batch replaced by another, final between ticks, sends it out", async () => {
  const { chain, store, engine, at } = await setup(4, SIDES);
  const e = entry();
  store.add(e, TILL, T0);
  const other = (x: Bytes | null) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 7 && x ? x : new Uint8Array(randomBytes(160)))));
  chain.external(other(e), OTHER_SET);
  assert.equal((await engine.tick()).held, 1, "our window batch goes out without it");
  chain.mine();
  // Between two ticks the batch at index 0 is replaced and becomes final.
  chain.replaceAt(0, other(null));
  chain.finalise();
  at(1, 1);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  assert.equal(occurrences(chain, e), 1);
  assert.equal(store.entries.size, 0);
});

test("the store: matched by bytes; a till one entry a tag, open entries two a tag; the 160-byte rule", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-store-"));
  dirs.push(d);
  const s = Store.open(d);
  const e = entry();
  const sameTag = (k: number) => {
    const x = new Uint8Array(e);
    x[100 + k] = x[100 + k]! ^ 1;
    return x;
  };
  const OTHER = "0x00000000000000000000000000000000000000bb" as const;
  assert.equal(s.add(e, TILL, 0), "stored");
  assert.equal(s.add(e, "open", 0), "duplicate");
  assert.equal(s.add(sameTag(1), TILL, 0), "tag-waiting", "the same till, other bytes, one tag");
  assert.equal(s.add(sameTag(2), OTHER, 0), "stored", "another till is not held to the first one's entry");
  const fresh = entry();
  const freshTwin = new Uint8Array(fresh);
  freshTwin[159] = freshTwin[159]! ^ 1;
  const freshThird = new Uint8Array(fresh);
  freshThird[158] = freshThird[158]! ^ 1;
  assert.equal(s.add(fresh, "open", 0), "stored");
  assert.equal(s.add(freshTwin, "open", 0), "stored", "a second, different open entry at a waiting tag is kept");
  assert.equal(s.add(freshThird, "open", 0), "tag-full", "a third is not");
  assert.equal(s.add(sameTag(3), "open", 0), "tag-full", "two waiting from tills fill the tag for open entries too");
  assert.throws(() => s.add(new Uint8Array(161), TILL, 0));
  const fin: FinalBatch = { poster: OTHER, index: 1, root: "0x00", ids: [], count: 1, fingerprint: "0x00", block: 9n, time: 0n, at: 9n };
  assert.throws(() => s.final({ ...fin, count: 2 }), /out of order/, "a key's batches one at a time");
  s.final(fin);
  assert.throws(() => s.final({ ...fin, count: 2 }), /out of order/, "each at a later index");
  assert.throws(() => s.final({ ...fin, count: 2, index: 2, at: 8n }), /below 9/, "never from a read below the last one's block");
  assert.deepEqual(s.pointOf(OTHER.toUpperCase().replace("0X", "0x") as typeof OTHER), { count: 1, fingerprint: new Uint8Array([0]) });
  s.close();
  const again = Store.open(d);
  assert.equal(again.add(sameTag(1), TILL, 0), "tag-waiting", "after a restart too");
  assert.equal(again.add(freshThird, "open", 0), "tag-full", "after a restart too");
  again.close();
});

test("a torn last line is cut back to the last whole line before anything is appended: what follows is kept; an earlier bad line refuses", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-store-"));
  dirs.push(d);
  const file = join(d, "journal");
  let s = Store.open(d);
  assert.equal(s.add(entry(), TILL, 1), "stored");
  s.close();
  const whole = readFileSync(file);
  // Each way a crash mid-write can leave the last line: the next record cut at every byte, the whole record with its
  // newline missing included (its write never returned, so nothing acted on it); garbage with its newline.
  const record = JSON.stringify({ t: "add", e: toHex(entry()), src: TILL, at: 2 });
  const cuts = Array.from({ length: record.length + 1 }, (_, n) => record.slice(0, n)).filter((c) => c !== "");
  for (const torn of [...cuts, "\u0000\u0000\u0000\n"]) {
    writeFileSync(file, Buffer.concat([whole, Buffer.from(torn)]));
    s = Store.open(d);
    assert.equal(s.entries.size, 1, "the torn line never took effect");
    assert.deepEqual(readFileSync(file), whole, "cut back to the end of the last whole line");
    assert.equal(s.add(entry(), TILL, 3), "stored", "acknowledged");
    s.close();
    s = Store.open(d);
    assert.equal(s.entries.size, 2, "the acknowledged entry is there after a restart");
    assert.equal(s.add(entry(), TILL, 4), "stored");
    s.close();
    s = Store.open(d);
    assert.equal(s.entries.size, 3, "and the journal still opens with more after it");
    s.close();
    writeFileSync(file, whole);
  }
  writeFileSync(file, Buffer.concat([whole, Buffer.from(record + "\n")]));
  s = Store.open(d);
  assert.equal(s.entries.size, 2, "with its newline the record is whole");
  s.close();
  // Only the last line can be torn: a bad line anywhere before it (also before a torn last one) refuses to start.
  writeFileSync(file, Buffer.concat([Buffer.from('{"t":"add"\n'), whole]));
  assert.throws(() => Store.open(d), /journal line 1 does not parse/);
  writeFileSync(file, Buffer.concat([whole, Buffer.from('{"t":"add"\n{"t":"ad')]));
  assert.throws(() => Store.open(d), /journal line 2 does not parse/);
});

test("junk at a ticket's tag, final in the other set's batch, neither stands in for the real entry nor keeps it out", async () => {
  const { chain, store, engine, advance } = await setup(4, SIDES);
  chain.autoSafe = true;
  const real = entry();
  const junk = new Uint8Array(real);
  for (let k = 32; k < 160; k++) junk[k] = junk[k]! ^ 0x5a; // same tag, other body
  const other = (x: Bytes) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 3 ? x : new Uint8Array(randomBytes(160)))));
  // The junk lands first, in the other set's batch, and goes final.
  chain.external(other(junk), OTHER_SET);
  chain.finalise();
  await engine.tick();
  assert.equal(store.add(real, TILL, T0), "stored", "a tag final under other bytes refuses nothing");
  assert.equal(store.add(junk, "open", T0), "in-stream", "the junk's own bytes are final: never posted again");
  advance(W);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  assert.equal(occurrences(chain, real), 1, "the real entry went out once");
  assert.equal(store.entries.size, 0);
  // And the other order: the real entry waits while junk at its tag goes final elsewhere; the real one is kept.
  const real2 = entry();
  const junk2 = new Uint8Array(real2);
  junk2[50] = junk2[50]! ^ 1;
  assert.equal(store.add(real2, TILL, T0), "stored");
  chain.external(other(junk2), OTHER_SET);
  chain.finalise();
  advance(1);
  await engine.tick();
  assert.equal(store.entries.has(`0x${Buffer.from(real2).toString("hex")}`), true, "not forgotten for another entry's bytes");
  advance(W);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  assert.equal(occurrences(chain, real2), 1);
  // Two open entries at one tag go out; the tag is free again for a third (a real move after two junk ones).
  const a = entry();
  const [b, c] = [1, 2].map((k) => {
    const x = new Uint8Array(a);
    x[60 + k] = x[60 + k]! ^ 1;
    return x;
  });
  assert.equal(store.add(a, "open", T0), "stored");
  assert.equal(store.add(b!, "open", T0), "stored");
  advance(W);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  assert.equal(store.entries.size, 0);
  assert.equal(store.add(c!, "open", T0), "stored", "nothing waits at the tag any more");
  advance(W);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  const idx = store as unknown as { byTag: Map<string, unknown>; byId: Map<string, unknown> };
  assert.equal(idx.byTag.size + idx.byId.size, 0, "nothing left in the indexes once every entry is final");
});

test("a key with a post in flight is passed over; with every key busy the slot waits", async () => {
  /** A booking of 12 items, made an hour before it starts, the first due 2 s after T0. */
  const booked = (store: Store) => {
    const start = Math.floor(T0 / 1000) + 2;
    const b = makeBooking(start - 3600, start, 18 * 12, TILL, "a", 1) as Booking;
    store.addBooking(b, T0);
    return `b:${b.id}:0`;
  };
  const two = await setup(2);
  const item = booked(two.store);
  two.chain.dropBroadcasts = true;
  assert.deepEqual((await two.engine.tick()).posted, ["w:1000"]); // key 0, lost
  two.chain.dropBroadcasts = false;
  two.advance(2);
  assert.deepEqual((await two.engine.tick()).posted, [item]);
  assert.deepEqual(two.chain.sent.map((s) => [s.key, s.nonce]), [[0, 0], [1, 0]], "key 0 sends its lost post again and takes no other; the slot goes to key 1");
  const one = await setup(1);
  const only = booked(one.store);
  one.chain.dropBroadcasts = true;
  await one.engine.tick();
  one.advance(2);
  assert.deepEqual((await one.engine.tick()).skipped, [only]);
});

test("a main holding a window keeps it once its batches there are final: every final batch of its set in the window counts, not only a key's last", async () => {
  const p = await setup(1);
  const start = 1000 * W + 100;
  p.store.addBooking(book(start - 3600, start, 18 * 18) as Booking, T0); // items 200 s apart: 100, 300, 500 s in
  const turns: (bigint | undefined)[] = [];
  const posted: string[][] = [];
  for (const s of [1, 101, 301, 501]) {
    p.at(0, s);
    const r = await p.engine.tick();
    turns.push(r.turn?.deadline);
    posted.push(r.posted);
    p.chain.mine();
    p.chain.finalise();
  }
  const w = BigInt(1000 * W);
  assert.deepEqual(turns, [w + 299n, w + 599n, w + 599n, w + 599n], "held from the tick after its first batch landed");
  assert.deepEqual(posted.map((x) => x.length), [1, 1, 1, 1], "the base batch, then each booked item");
  assert.equal(p.store.finals.get(toHex(posterAddress(0)) as `0x${string}`)!.times.length, 3, "the hold read from final batches only");
  assert.ok(p.chain.landed.every((b) => b.time / BigInt(W) === 1000n));
});

test("booked items due between two ticks go out at perSecond per second of chain time between them", async () => {
  const p = await setup(10);
  const start = 1000 * W + 10;
  p.store.addBooking(book(start - 3600, start, 18 * 36) as Booking, T0); // items 100 s apart from 10 s in
  assert.deepEqual((await p.engine.tick()).posted, ["w:1000"]);
  p.chain.mine();
  p.at(0, 521);
  const r = await p.engine.tick();
  assert.equal(r.posted.length, 6, "six due (10 .. 510 s); 520 s of chain time allows 4 a second");
});

test("what is due is read at the latest block's time, never the machine's clock", async () => {
  const p = await setup(1);
  const start = 1000 * W + 100;
  p.store.addBooking(book(start - 3600, start, 18 * 18) as Booking, T0); // the first item due 100 s in
  assert.deepEqual((await p.engine.tick()).posted, ["w:1000"]);
  p.chain.mine();
  p.chain.heartbeat = false;
  p.clock.t = (1000 * W + 95) * 1000;
  p.chain.mine(); // the latest block at 95 s
  p.chain.makeSafe();
  p.advance(8); // the clock at 103 s: fresh, and past the item by itself
  const early = await p.engine.tick();
  assert.deepEqual([early.vetoed, early.turn === null, early.posted, early.skipped], [false, false, [], []]);
  p.chain.mine(); // a block at 103 s
  assert.equal((await p.engine.tick()).posted.length, 1);
});

test("an entry the other set's batch carries waits for it: gone when that batch is final, back if it is reorged away", async () => {
  const { chain, store, engine, advance } = await setup(4, SIDES);
  chain.autoSafe = true;
  const [e, f, g] = [entry(), entry(), entry()];
  store.add(e, TILL, T0);
  store.add(f, TILL, T0);
  const other = (x: Bytes) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 3 ? x : new Uint8Array(randomBytes(160)))));
  chain.external(other(e), OTHER_SET);
  chain.external(other(f), OTHER_SET);
  assert.equal((await engine.tick()).held, 2, "both held back, a batch without them goes out");
  chain.mine();
  assert.equal(occurrences(chain, e), 1);
  assert.equal(occurrences(chain, f), 1);
  // The batch carrying f disappears; e's is final.
  chain.landed.splice(1, 1);
  chain.finaliseTo(1);
  advance(W);
  await engine.tick();
  assert.equal(store.entries.has(`0x${Buffer.from(e).toString("hex")}`), false, "e left with its final batch");
  chain.mine();
  advance(W);
  await engine.tick();
  chain.mine();
  chain.finalise();
  await engine.tick();
  assert.equal(occurrences(chain, f), 1, "f went out once, after its other batch was gone");
  assert.equal(store.entries.size, 0);
  // An entry whose bytes are final in the other set's batch is refused at the door.
  chain.external(other(g), OTHER_SET);
  chain.finalise();
  await engine.tick();
  assert.equal(store.add(g, TILL, T0), "in-stream");
});

/** The other set's batch carrying `e` at place 3, and whether a landed batch carries `e` anywhere. */
const otherCarrying = (e: Bytes) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 3 ? e : new Uint8Array(randomBytes(160)))));
const carries = (payload: Bytes, e: Bytes) => Array.from({ length: 25 }, (_, k) => k).some((k) => equal(entryAt(payload, k), e));
const OURS = new Set(Array.from({ length: 4 }, (_, k) => toHex(posterAddress(k))));

/**
 * The other set's batch carrying an entry lands and our read shows it; then it leaves the chain. `restart` reopens our
 * journal in between; `late` hands the entry in only after it left. Returns every landed batch that carries the entry.
 */
async function boundAway(how: { restart?: boolean; late?: boolean }) {
  const s = await setup(4, SIDES);
  s.chain.autoSafe = true;
  const e = entry();
  if (!how.late) s.store.add(e, TILL, T0);
  const x = otherCarrying(e);
  s.chain.external(x, OTHER_SET);
  assert.equal((await s.engine.tick()).held, how.late ? 0 : 1, "held while it stands");
  s.chain.mine();
  let store = s.store;
  let engine = s.engine;
  if (how.restart) {
    store.close();
    store = Store.open(s.dir);
    engine = new Engine(store, s.chain, SIDES, () => s.clock.t);
    await engine.init();
  }
  // A reorg takes it out of the chain: whoever kept the replaced block keeps its bytes.
  s.chain.landed.splice(s.chain.landed.findIndex((b) => equal(b.root, chunkAddress(x))), 1);
  if (how.late) assert.equal(store.add(e, TILL, s.clock.t), "stored");
  s.advance(W);
  await engine.tick();
  assert.equal(store.batches.get(toHex(chunkAddress(x)) as `0x${string}`)?.public, true, "our copy of those bytes is public from its freeze");
  s.chain.mine();
  s.chain.finalise();
  await engine.tick();
  return { root: toHex(chunkAddress(x)), carriers: s.chain.landed.filter((b) => carries(b.payload, e)), store };
}

test("an entry a read showed in the other set's batch stays bound to those bytes: reorged away, it goes out again in them alone, under our key", async () => {
  for (const how of [{}, { restart: true }, { late: true }]) {
    const { root, carriers, store } = await boundAway(how);
    assert.deepEqual(
      carriers.map((b) => [toHex(b.root), OURS.has(toHex(b.poster))]),
      [[root, true]],
      `${JSON.stringify(how)}: those bytes again, never a new payload`,
    );
    assert.deepEqual([store.entries.size, store.bindings.size], [0, 0], "final, gone from the queue, and every binding ended");
  }
});

test("while a bound batch stands in no block, a booked slot due meanwhile places a new payload without the bound entry; the next base slot carries those bytes", async () => {
  const s = await setup(4, SIDES);
  s.chain.autoSafe = true;
  const e = entry();
  const f = entry();
  s.store.add(e, TILL, T0);
  // Due 100 s into window 1006, after that window's base batch.
  s.store.addBooking(book(Math.floor(T0 / 1000), 1006 * W + 100, 18) as Booking, T0);
  const x = otherCarrying(e);
  s.chain.external(x, OTHER_SET);
  await s.engine.tick(); // window 1000's base batch; e held for x
  s.chain.mine();
  s.at(6, 1);
  assert.deepEqual((await s.engine.tick()).posted, ["w:1006"], "x still stands: e held");
  s.chain.mine();
  s.chain.landed.splice(s.chain.landed.findIndex((b) => equal(b.root, chunkAddress(x))), 1);
  s.store.add(f, TILL, s.clock.t);
  s.at(6, 100);
  const r = await s.engine.tick();
  assert.equal(r.posted.length, 1, "the booked item");
  const booked = s.store.batches.get(s.store.openBatches().find((y) => y.slot === r.posted[0])!.root)!;
  assert.notEqual(booked.root, toHex(chunkAddress(x)), "a booked slot never carries bound bytes");
  assert.equal(carries(fromHex(booked.payload!), e), false, "nor the bound entry in a new payload");
  assert.equal(carries(fromHex(booked.payload!), f), true);
  s.chain.mine();
  s.at(7, 1);
  await s.engine.tick();
  s.chain.mine();
  assert.deepEqual(
    s.chain.landed.filter((b) => carries(b.payload, e)).map((b) => [toHex(b.root), OURS.has(toHex(b.poster))]),
    [[toHex(chunkAddress(x)), true]],
  );
});

test("a bound batch out of the chain is not sent again while another batch carrying its entry stands: that one may yet be final", async () => {
  const s = await setup(4, SIDES);
  s.chain.autoSafe = true;
  const e = entry();
  s.store.add(e, TILL, T0);
  const w = otherCarrying(e);
  s.chain.external(w, OTHER_SET);
  await s.engine.tick();
  s.chain.mine();
  // A reorg takes W out; the other set, which never saw it in a block, sends the entry in other bytes.
  s.chain.landed.splice(s.chain.landed.findIndex((b) => equal(b.root, chunkAddress(w))), 1);
  const x = otherCarrying(e);
  s.chain.external(x, OTHER_SET);
  s.advance(W);
  await s.engine.tick();
  s.chain.mine();
  assert.deepEqual(
    s.chain.landed.filter((b) => carries(b.payload, e)).map((b) => toHex(b.root)),
    [toHex(chunkAddress(x))],
    "W's bytes wait: X carries the entry",
  );
  s.chain.finalise();
  s.advance(W);
  await s.engine.tick();
  s.chain.mine();
  assert.equal(occurrences(s.chain, e), 1, "final in X: never sent again");
  assert.equal(s.store.entries.size, 0);
});

test("a bound batch out of the chain waits while a batch a read shows has no payload from any source: that one may carry its entry", async () => {
  const s = await setup(4, SIDES);
  s.chain.autoSafe = true;
  const e = entry();
  s.store.add(e, TILL, T0);
  const w = otherCarrying(e);
  s.chain.external(w, OTHER_SET);
  await s.engine.tick();
  s.chain.mine();
  s.chain.landed.splice(s.chain.landed.findIndex((b) => equal(b.root, chunkAddress(w))), 1);
  const u = otherCarrying(entry());
  s.chain.external(u, OTHER_SET);
  s.chain.hidden.add(toHex(chunkAddress(u)) as `0x${string}`);
  s.advance(W);
  const r = await s.engine.tick();
  assert.equal(r.filler, true);
  s.chain.mine();
  assert.equal(occurrences(s.chain, e), 0, "W's bytes wait");
  // U's payload known, and not carrying the entry: W's bytes go out.
  s.chain.hidden.clear();
  s.advance(W);
  await s.engine.tick();
  s.chain.mine();
  assert.deepEqual(
    s.chain.landed.filter((b) => carries(b.payload, e)).map((b) => [toHex(b.root), OURS.has(toHex(b.poster))]),
    [[toHex(chunkAddress(w)), true]],
  );
});

test("a bound batch carrying nothing we hold is never posted by us: its bytes again would carry nothing of ours", async () => {
  const s = await setup(4, SIDES);
  s.chain.autoSafe = true;
  const x = otherCarrying(entry());
  s.chain.external(x, OTHER_SET);
  await s.engine.tick();
  s.chain.mine();
  assert.equal(s.store.bindings.has(toHex(chunkAddress(x)) as `0x${string}`), true);
  s.chain.landed.splice(s.chain.landed.findIndex((b) => equal(b.root, chunkAddress(x))), 1);
  s.advance(W);
  await s.engine.tick();
  s.chain.mine();
  assert.equal(s.chain.landed.some((b) => equal(b.root, chunkAddress(x))), false);
});

test("a bound batch that still stands is never posted again: its own set's landing carries the entry, and the binding ends when it is final", async () => {
  const { chain, store, engine, advance } = await setup(4, SIDES);
  chain.autoSafe = true;
  const e = entry();
  store.add(e, TILL, T0);
  const x = otherCarrying(e);
  chain.external(x, OTHER_SET);
  for (let w = 0; w < 3; w++) {
    await engine.tick();
    chain.mine();
    advance(W);
  }
  assert.equal(chain.landed.filter((b) => equal(b.root, chunkAddress(x))).length, 1, "no copy while it stands");
  assert.equal(occurrences(chain, e), 1);
  assert.equal(store.bindings.has(toHex(chunkAddress(x)) as `0x${string}`), true);
  chain.finalise();
  await engine.tick();
  assert.deepEqual([store.entries.size, store.bindings.size], [0, 0]);
});

test("a binding of our own batch is journaled without its bytes, which its freeze record holds: after a restart it binds the same", async () => {
  const s = await setup(1, SIDES);
  const e = entry();
  s.store.add(e, TILL, T0);
  const theirs = otherCarrying(entry());
  s.chain.external(theirs, OTHER_SET);
  await s.engine.tick();
  s.chain.mine();
  s.advance(1);
  await s.engine.tick();
  const [ours] = s.store.openBatches();
  const binds = readFileSync(join(s.dir, "journal"), "utf8")
    .split("\n")
    .filter((l) => l.includes('"t":"bind"'))
    .map((l) => JSON.parse(l) as { root: string; payload?: string });
  assert.deepEqual(
    binds.map((b) => [b.root, b.payload]),
    [
      [toHex(chunkAddress(theirs)), toHex(theirs)],
      [ours!.root, undefined],
    ],
  );
  s.store.close();
  const store = Store.open(s.dir);
  assert.deepEqual(store.bindings.get(ours!.root)?.payload, ours!.payload);
  assert.equal(store.boundRoot(toHex(keccak256(e)) as `0x${string}`), ours!.root, "its entry bound to it");
  store.close();
});

test("a full batch of the other set replaced by one with the same entries in another order: both bindings end when the second is final, and a final place is never bound again", async () => {
  const s = await setup(1, SIDES);
  s.chain.autoSafe = true;
  const es = Array.from({ length: 25 }, entry);
  const id = (e: Bytes) => toHex(keccak256(e)) as `0x${string}`;
  const w = buildBatch(es);
  const x = buildBatch([...es].reverse());
  const wRoot = toHex(chunkAddress(w)) as `0x${string}`;
  const xRoot = toHex(chunkAddress(x)) as `0x${string}`;
  s.chain.external(w, OTHER_SET);
  await s.engine.tick();
  assert.equal(s.store.boundRoot(id(es[0]!)), wRoot);
  // A reorg takes it out; the replacement carries every one of its entries, so none is bound to the replacement.
  s.chain.landed.splice(s.chain.landed.findIndex((b) => equal(b.root, chunkAddress(w))), 1);
  s.chain.external(x, OTHER_SET);
  s.advance(1);
  await s.engine.tick();
  assert.deepEqual([s.store.bindings.has(wRoot), s.store.bindings.has(xRoot), s.store.boundRoot(id(es[0]!))], [true, true, wRoot]);
  s.chain.finalise();
  s.advance(1);
  await s.engine.tick();
  assert.equal(s.store.bindings.size, 0, "every place final: neither binding is left");
  assert.equal(s.store.boundRoot(id(es[0]!)), null);
  // W's bytes again, every place final, and a batch carrying one final entry among its fillers.
  const v = otherCarrying(es[0]!);
  s.chain.external(w, OTHER_SET);
  s.chain.external(v, OTHER_SET);
  s.advance(1);
  await s.engine.tick();
  assert.equal(s.store.boundRoot(id(es[0]!)), null, "a final place is bound to nothing");
  const binds = readFileSync(join(s.dir, "journal"), "utf8")
    .split("\n")
    .filter((l) => l.includes('"t":"bind"'))
    .map((l) => (JSON.parse(l) as { root: string }).root);
  assert.deepEqual(binds, [wRoot, xRoot, toHex(chunkAddress(v))], "W's bytes again bind nothing: no record");
});

test("a journal longer than the piece it is read in: every record is kept, a torn end cut off, a broken line inside refused with its number", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-long-"));
  dirs.push(d);
  const file = join(d, "journal");
  // 13 MB of records of uneven length, so lines fall across the pieces' edges at every offset.
  const line = (k: number) => JSON.stringify({ t: "add", e: `0x${k.toString(16).padStart(320, "0")}`, src: TILL, at: k, pad: "x".repeat((k * 37) % 900) });
  const lines = Array.from({ length: 15_000 }, (_, k) => line(k));
  const whole = lines.join("\n") + "\n";
  assert.ok(whole.length > 3 * (1 << 22));
  writeFileSync(file, whole);
  let s = Store.open(d);
  assert.deepEqual([s.entries.size, s.journalBytes], [15_000, whole.length]);
  s.add(entry(), TILL, 1);
  const grown = s.journalBytes;
  s.close();
  assert.equal(statSync(file).size, grown);
  appendFileSync(file, line(20_000).slice(0, 200));
  s = Store.open(d);
  assert.deepEqual([s.entries.size, s.journalBytes, statSync(file).size], [15_001, grown, grown], "the torn end is gone");
  s.close();
  lines[14_000] = lines[14_000]!.slice(1);
  writeFileSync(file, lines.join("\n") + "\n");
  assert.throws(() => Store.open(d), /journal line 14001 does not parse/);
});

test("records written together are one line: all of them after a restart, or, torn anywhere, none", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-group-"));
  dirs.push(d);
  const file = join(d, "journal");
  let s = Store.open(d);
  s.add(entry(), TILL, 1);
  const before = readFileSync(file);
  const id = () => toHex(randomBytes(32)) as `0x${string}`;
  const poster = posterAddress(9);
  // Longer than the piece the journal is read in (4 MB).
  const fins = Array.from({ length: 2600 }, (_, k): FinalBatch => ({ poster: toHex(poster) as `0x${string}`, index: k, root: id(), ids: Array.from({ length: 25 }, id), count: k + 1, fingerprint: `0x${"22".repeat(26)}`, block: 5n, time: BigInt(k), at: 9n }));
  s.together(() => {
    for (const f of fins) s.final(f);
    assert.equal(s.finalIds.has(fins[0]!.ids[0]!), true, "each counts for the next at once");
    assert.equal(readFileSync(file).length, before.length, "nothing down yet");
  });
  const state = () => [s.entries.size, s.finalIds.size, s.finalAt, [...s.finals]];
  const after = state();
  const whole = readFileSync(file);
  assert.ok(whole.length - before.length > 1 << 22);
  assert.equal(whole.subarray(before.length).filter((b) => b === 0x0a).length, 1, "one line");
  assert.equal(s.journalBytes, whole.length);
  s.close();
  s = Store.open(d);
  assert.deepEqual(state(), after, "a restart holds them all");
  s.close();
  for (const cut of [before.length + 1, before.length + (1 << 22), whole.length - 1]) {
    writeFileSync(file, whole.subarray(0, cut));
    s = Store.open(d);
    assert.deepEqual([s.entries.size, s.finalIds.size, s.finals.size, statSync(file).size], [1, 0, 0, before.length], "none of them");
    s.close();
  }
  // An error in the middle: what was made before it stands, on disk too.
  s = Store.open(d);
  assert.throws(() => s.together(() => (s.final(fins[0]!), s.final(fins[0]!))), /out of order/);
  s.close();
  s = Store.open(d);
  assert.equal(s.finalIds.size, 25);
  s.close();
});

test("a journal with a record of an unknown kind is refused, alone or in a group: skipped, what it says would be lost unsaid", () => {
  for (const rec of [{ t: "later-kind" }, { t: "group", of: [{ t: "later-kind" }] }]) {
    const d = mkdtempSync(join(tmpdir(), "rp-kind-"));
    dirs.push(d);
    writeFileSync(join(d, "journal"), JSON.stringify(rec) + "\n");
    assert.throws(() => Store.open(d), /a kind this program does not know: later-kind/);
  }
});

test("a write that failed is the store's last: nothing is appended behind what it may have left", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-failed-"));
  dirs.push(d);
  let s = Store.open(d);
  s.add(entry(), TILL, 1);
  const inside = s as unknown as { fd: number };
  const good = inside.fd;
  inside.fd = openSync(join(d, "journal"), "r"); // cannot be written
  assert.throws(() => s.add(entry(), TILL, 2), /could not be written/);
  assert.equal(s.entries.size, 1, "it took no effect");
  assert.match(s.broken!.message, /could not be written/);
  closeSync(inside.fd);
  inside.fd = good;
  assert.throws(() => s.add(entry(), TILL, 3), /could not be written/, "nor does a later one, though the disk is back");
  assert.throws(() => s.together(() => s.add(entry(), TILL, 4)), /could not be written/);
  assert.equal(s.entries.size, 1);
  s.close();
  s = Store.open(d);
  assert.equal(s.add(entry(), TILL, 5), "stored", "a restart takes it up again");
  s.close();
});

test("batches gone final together are taken in with one write", async () => {
  const { dir, chain, store, engine } = await setup(1, SIDES);
  chain.autoSafe = true;
  for (let i = 0; i < 40; i++) chain.external(buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160)))), OTHER_SET);
  chain.finalise();
  const lines = () => readFileSync(join(dir, "journal"), "utf8").split("\n").filter((l) => l.includes('"t":"fin"'));
  const report = await engine.tick();
  assert.equal(report.finalised, 40);
  assert.equal(lines().length, 1);
  assert.equal(store.finalIds.size, 1000);
});

test("a crash after signing: the journal holds the transaction, and a restart sends it", async () => {
  const a = await setup(1);
  const e = entry();
  a.store.add(e, TILL, T0);
  a.chain.dropBroadcasts = true;
  await a.engine.tick();
  a.store.close();
  // The same directory, a new process: the chain is the same chain.
  const store = Store.open(a.dir);
  assert.equal(store.openBatches().length, 1);
  a.chain.dropBroadcasts = false;
  const engine = new Engine(store, a.chain, CFG, () => a.clock.t);
  await engine.init();
  assert.equal(a.chain.pending(), 0, "starting sends nothing: the first tick does, through every check");
  a.advance(1);
  await engine.tick();
  a.chain.mine();
  assert.equal(occurrences(a.chain, e), 1);
  assert.equal(a.chain.landed[0]!.root.length, 32);
  // The node had never seen nonce 0 when the restart asked it; the journal had. The next post takes nonce 1.
  a.at(1, 1);
  await engine.tick();
  a.chain.mine();
  assert.equal(a.chain.landed.length, 2);
  // A torn last line (a crash mid-write) is ignored; the state before it stands.
  appendFileSync(join(a.dir, "journal"), '{"t":"add","e":"0x12');
  store.close();
  const again = Store.open(a.dir);
  assert.equal(again.openBatches().length, 2);
  again.close();
});
