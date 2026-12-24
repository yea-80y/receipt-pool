// A main poster set and a standby set on one chain, in turns from block times (SPEC §9, Turns): the main every
// window's first half, and the second half of a window it holds (its own batch landed in the first); the standby only
// the second half of a window with no main batch in it, as of a safe block timed past the main's first deadline.
// Tills hand every entry to both. No window holds a batch of each set; no entry lands twice in their batches.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { entryAt, equal, fromHex, toHex, type Bytes } from "../../src/index.ts";
import { SyncError } from "../../src/chain/index.ts";
import { Engine, SEND_DEFAULTS, payloadIds, type ChainPort, type EngineConfig, type TickReport } from "../src/engine.ts";
import { DEFAULT_SCHEDULE, makeBooking, type Booking } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { FakeChain, TILL, TILLS, type Landed } from "./fake-chain.ts";

const W = 600;
const T0 = 1000 * W * 1000 + 1000; // 1 s into window 1000
const BASE: Omit<EngineConfig, "role" | "otherKeys"> = {
  schedule: DEFAULT_SCHEDULE,
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  ...SEND_DEFAULTS,
  marginSeconds: 30,
  tills: TILLS,
};
const book = (now: number, start: number, supply: number) => makeBooking(now, start, supply, TILL, "a", 1);
const MAIN_KEYS = [0, 1, 2, 3];

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** `mainVia` wraps the main's port: its own reading operators, say, apart from the standby's. */
async function pair(mainVia: (port: ChainPort) => ChainPort = (port) => port) {
  const clock = { t: T0 };
  const chain = new FakeChain(7, () => clock.t);
  chain.autoSafe = true;
  const mainPort = mainVia(chain.view(0, 4));
  const standbyPort = chain.view(4, 3);
  const open = () => {
    const d = mkdtempSync(join(tmpdir(), "rp-standby-"));
    dirs.push(d);
    return Store.open(d);
  };
  const ms = open();
  const ss = open();
  const main = new Engine(ms, mainPort, { ...BASE, role: "main", otherKeys: standbyPort.addresses }, () => clock.t);
  const standby = new Engine(ss, standbyPort, { ...BASE, role: "standby", otherKeys: mainPort.addresses }, () => clock.t);
  await main.init();
  await standby.init();
  const both = (e: Bytes) => {
    ms.add(e, TILL, clock.t);
    ss.add(e, TILL, clock.t);
  };
  const mainAddrs = new Set<string>(mainPort.addresses);
  const standbyAddrs = new Set<string>(standbyPort.addresses);
  const byMain = () => chain.landed.filter((b) => mainAddrs.has(toHex(b.poster)));
  const byStandby = () => chain.landed.filter((b) => standbyAddrs.has(toHex(b.poster)));
  /** Windows that hold a batch of each set: never any. */
  const shared = () => {
    const m = new Set(byMain().map(windowOf));
    return [...new Set(byStandby().map(windowOf))].filter((w) => m.has(w));
  };
  // One minute of chain: the given posters tick, the chain mines, a few empty blocks follow.
  const minute = async (who: Engine[]) => {
    const reports: TickReport[] = [];
    for (const e of who) reports.push(await e.tick());
    chain.mine();
    chain.mineEmpty(4);
    clock.t += 60_000;
    return reports;
  };
  return { chain, clock, ms, ss, main, standby, both, byMain, byStandby, shared, minute };
}

const windowOf = (b: Landed) => Number(b.time / BigInt(W));
const offsetOf = (b: Landed) => Number(b.time % BigInt(W));
const entry = () => new Uint8Array(randomBytes(160));
const occurrences = (chain: FakeChain, e: Bytes) =>
  chain.landed.reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);

test("a healthy main: the standby never posts, its copy of the queue drains as the main's batches go final", async () => {
  const p = await pair();
  const es = Array.from({ length: 40 }, entry);
  for (const e of es) p.both(e);
  for (let m = 0; m < 20 * 10; m++) {
    const [mr, sr] = await p.minute([p.main, p.standby]);
    assert.deepEqual([sr!.turn, sr!.posted], [null, []], "every window has a main batch in its first half");
    // From the tick after its batch landed, the whole window is the main's, second half included.
    const w = BigInt(1000 + Math.floor(m / 10)) * BigInt(W);
    assert.deepEqual(mr!.turn, m % 10 === 0 ? { window: w, deadline: w + BigInt(W / 2 - 1) } : { window: w, deadline: w + BigInt(W - 1) });
    if (m % 10 === 5) p.chain.finalise();
  }
  assert.equal(p.byStandby().length, 0);
  for (const e of es) assert.equal(occurrences(p.chain, e), 1);
  assert.equal(p.ms.entries.size, 0);
  assert.equal(p.ss.entries.size, 0, "the standby dropped every entry the main landed");
});

/** Window 1000 with the main's posts stuck: the standby takes its second half. */
async function stuckMain() {
  const p = await pair();
  const es = Array.from({ length: 10 }, entry);
  for (const e of es) p.both(e);
  for (const k of MAIN_KEYS) p.chain.censorKeys.add(k);
  const reports: TickReport[][] = [];
  for (let m = 0; m < 10; m++) reports.push(await p.minute([p.main, p.standby]));
  return { ...p, es, reports };
}

test("a stuck main post is dead past W + L/2 - 1, and the standby posts once, in that window's second half", async () => {
  const p = await stuckMain();
  const [x] = [...p.ms.batches.values()];
  assert.equal(x!.attempts[0]!.deadline, BigInt(1000 * W + W / 2 - 1));
  const mainDead = p.reports.findIndex(([mr]) => mr!.dead.length > 0);
  assert.equal(mainDead, 5, "found dead at the first safe block of the second half");
  assert.deepEqual(p.reports.map(([, sr]) => sr!.posted.length), [0, 0, 0, 0, 0, 1, 0, 0, 0, 0], "once: its base batch for the window");
  assert.ok(p.reports.slice(0, 5).every(([, sr]) => sr!.turn === null), "never in the first half");
  assert.equal(p.reports[5]![1]!.turn!.deadline, BigInt(1000 * W + W - 1));
  const [s] = p.byStandby();
  assert.deepEqual([windowOf(s!), offsetOf(s!) >= W / 2], [1000, true]);
  assert.deepEqual([p.byMain().length, p.shared()], [0, []]);
  for (const e of p.es) assert.equal(occurrences(p.chain, e), 1, "carried by the standby's batch");
  // The main's signed post can no longer land: a third party sending it now is refused Expired.
  p.chain.frontRun(x!.attempts[0]!.txs[0]!.raw);
  assert.deepEqual(p.chain.refused.map((r) => r.reason), ["Expired"]);
  assert.equal(p.byMain().length, 0);
});

test("a main gone with its post pending: no standby turn while the safe block is before W + L/2, so a rebuilt block landing that post leaves W to the main", async () => {
  const p = await pair();
  p.chain.autoSafe = false;
  for (const e of Array.from({ length: 3 }, entry)) p.both(e);
  for (const k of MAIN_KEYS) p.chain.censorKeys.add(k);
  const blockAt = (s: number) => {
    p.clock.t = (1000 * W + s) * 1000;
    p.chain.mine();
  };
  blockAt(1);
  p.chain.makeSafe();
  assert.deepEqual((await p.main.tick()).posted, ["w:1000"]);
  // The main is gone from here, so nothing cancels its post. The safe block stops at 285 s; the latest runs on.
  blockAt(285);
  p.chain.makeSafe();
  blockAt(290);
  blockAt(320);
  const s = await p.standby.tick();
  assert.deepEqual([s.vetoed, s.turn, s.posted], [false, null, []], "a latest block timed past W + L/2 gives it no right");
  // The unsafe blocks are rebuilt; the first, at 290 s, carries the pool.
  p.chain.censorKeys.clear();
  p.chain.reorgUnsafe(Number(p.chain.latestBlock - p.chain.safeBlock), true);
  p.chain.mine();
  assert.deepEqual(p.byMain().map((b) => [windowOf(b), offsetOf(b)]), [[1000, 290]], "the main's post landed in W's first half");
  assert.deepEqual(p.shared(), []);
});

test("the standby's own batches in a window never shut it out: each item booked in that second half goes out in it", async () => {
  const p = await pair();
  for (const k of MAIN_KEYS) p.chain.censorKeys.add(k);
  const start = 1000 * W + 302;
  const b = book(start - 3600, start, 18 * 18) as Booking; // items 200 s apart: 302 s and 502 s into window 1000
  p.ms.addBooking(b, T0);
  p.ss.addBooking(b, T0);
  for (let m = 0; m < 10; m++) await p.minute([p.main, p.standby]);
  const inW = p.byStandby().filter((x) => windowOf(x) === 1000);
  assert.equal(inW.length, 3, "its base batch, then both booked items");
  assert.ok(inW.every((x) => offsetOf(x) >= W / 2));
  assert.deepEqual([p.byMain(), p.shared()], [[], []]);
});

test("the main back the next window drops the standby's entries: each lands once, and the standby stands down", async () => {
  const p = await stuckMain();
  p.chain.censorKeys.clear();
  const reports: TickReport[][] = [];
  for (let m = 0; m < 30; m++) {
    reports.push(await p.minute([p.main, p.standby]));
    if (m % 10 === 5) p.chain.finalise();
  }
  assert.ok(reports.every(([, sr]) => sr!.posted.length === 0), "the main holds every window from 1001");
  assert.ok(reports[0]![0]!.posted.length > 0, "the main posts at its next turn");
  const main1001 = p.byMain().filter((b) => windowOf(b) === 1001);
  assert.ok(main1001.length > 0);
  for (const e of p.es) assert.equal(occurrences(p.chain, e), 1, "once in the batches of the two sets");
  assert.deepEqual(p.shared(), []);
  assert.equal(p.ms.entries.size, 0);
  assert.equal(p.ss.entries.size, 0);
  assert.deepEqual(p.chain.refused, [], "nothing of either set refused: not even an Expired post of the main's");
});

test("the main's reads fail past its margin and its one cancel is lost while the standby lands the window's entries: the cancel goes again every tick, so the main's post is never mined beside the standby's batch", async () => {
  // The main's own reading operators stop answering (the standby reads through its own): no upkeep runs for it.
  let blind = false;
  const p = await pair((port) => ({ ...port, posters: (...a) => (blind ? Promise.reject(new SyncError("rpc", "the main's operators: no answer")) : port.posters(...a)) }));
  const es = Array.from({ length: 5 }, entry);
  for (const e of es) p.both(e);
  // The main's posts stay in the pool, unmined (a price the base fee passed, a sequencer leaving them out).
  for (const k of MAIN_KEYS) p.chain.censorKeys.add(k);
  assert.deepEqual((await p.main.tick()).posted, ["w:1000"]);
  const [x] = [...p.ms.batches.values()];
  assert.equal(x!.attempts[0]!.deadline, BigInt(1000 * W + W / 2 - 1));
  blind = true;
  let once = true;
  p.chain.lose = (tx) => (tx.kind === "cancel" && tx.key === 0 && once ? ((once = false), "connection reset") : null);
  for (let s = 270; s <= 330; s += 5) {
    p.clock.t = (1000 * W + s) * 1000;
    await p.main.tick();
    await p.standby.tick();
    p.chain.mine();
  }
  const ys = p.byStandby();
  assert.equal(ys.length, 1, "the standby took the window's second half");
  for (const e of es) assert.equal(occurrences(p.chain, e), 1, "the main's entries, in the standby's batch");
  // The main's post is let through, past its deadline.
  p.chain.censorKeys.clear();
  p.chain.mine();
  // Refused, its calldata is public beside the standby's batch: the same entries at other places among other filler,
  // so the places the two share are the real ones.
  const xIds = new Set(payloadIds(fromHex(x!.payload!)));
  const shared = payloadIds(ys[0]!.payload).filter((id) => xIds.has(id)).length;
  assert.deepEqual(
    p.chain.refused.map((r) => [r.reason, r.key, r.root]),
    [],
    `the main's post refused while the standby's batch, sharing ${shared} of its places, landed: those places show as real`,
  );
});

test("a main whose first-half batch landed takes the second half too, with deadline W + L - 1; one whose did not, does not", async () => {
  for (const landed of [true, false]) {
    const p = await pair();
    // Booked items through window 1001: one at 2 s, one at 278 s (too late for the first half's margin), one at 554 s.
    const start = 1001 * W + 2;
    const b = book(start - 3600, start, 13 * 18) as Booking;
    p.ms.addBooking(b, T0);
    for (let m = 0; m < 10; m++) await p.minute([p.main, p.standby]); // window 1000, the main's
    if (!landed) for (const k of MAIN_KEYS) p.chain.censorKeys.add(k);
    const reports: TickReport[][] = [];
    for (let m = 0; m < 10; m++) reports.push(await p.minute([p.main, p.standby]));
    const secondHalf = reports.slice(5);
    const item1 = [...p.ms.batches.values()].find((x) => x.slot === `b:${b.id}:1`);
    if (landed) {
      assert.ok(secondHalf.every(([mr]) => mr!.turn?.deadline === BigInt(1001 * W + W - 1)));
      assert.equal(item1!.attempts[0]!.deadline, BigInt(1001 * W + W - 1));
      const lands = p.chain.landed.find((l) => toHex(l.root) === item1!.root)!;
      assert.deepEqual([windowOf(lands), offsetOf(lands) >= W / 2], [1001, true], "landed in the second half");
      assert.ok(secondHalf.every(([, sr]) => sr!.posted.length === 0));
    } else {
      assert.ok(secondHalf.every(([mr]) => mr!.turn === null && mr!.posted.length === 0), "no second deadline without a batch of its own in the first half");
      assert.equal(item1, undefined);
      assert.equal(p.byStandby().filter((x) => windowOf(x) === 1001).length, 1, "the standby took the second half");
    }
    assert.deepEqual(p.shared(), []);
  }
});

test("a main that never posts: the standby posts in each window's second half, never in a first half", async () => {
  const p = await pair();
  for (let m = 0; m < 30; m++) await p.minute([p.standby]);
  const s = p.byStandby();
  assert.deepEqual(s.map(windowOf), [1000, 1001, 1002]);
  assert.ok(s.every((b) => offsetOf(b) >= W / 2));
});

test("a standby's posts, keys and fees never depend on its queue", async () => {
  const runs: FakeChain[] = [];
  for (const busy of [false, true]) {
    const p = await pair();
    const now = Math.floor(T0 / 1000);
    const b = book(now, now + 4 * W, 400) as Booking;
    p.ss.addBooking(b, T0);
    p.ms.addBooking(b, T0);
    await p.minute([p.main, p.standby]);
    for (let m = 1; m < 14 * 10; m++) {
      if (busy) for (let k = 0; k < 3; k++) p.both(entry());
      p.chain.baseFeeWei = m % 37 === 3 ? 90_000_000n : 5_000_000n;
      await p.minute([p.standby]);
      if (m % 10 === 5) p.chain.finalise();
    }
    runs.push(p.chain);
  }
  assert.ok(runs[0]!.sent.length > 5);
  assert.deepEqual(runs[1]!.sent, runs[0]!.sent);
});

test("a takeover mid-booking: the standby posts the booked items due after the main's last batch, none before", async () => {
  const p = await pair();
  const now = Math.floor(T0 / 1000);
  const b = book(now, now + 3600, 18 * 18) as Booking; // 18 items, one every 200 s
  p.ms.addBooking(b, T0);
  p.ss.addBooking(b, T0);
  // The main runs into the booking hour and dies 20 minutes in.
  for (let m = 0; m < 80; m++) {
    await p.minute([p.main, p.standby]);
    if (m % 10 === 5) p.chain.finalise();
  }
  const mainBooked = [...p.ms.placedSlots].filter((s) => s.startsWith("b:")).length;
  assert.ok(mainBooked > 0 && mainBooked < 18);
  for (let m = 0; m < 15 * 10; m++) {
    await p.minute([p.standby]);
    if (m % 10 === 5) p.chain.finalise();
  }
  const standbyBooked = [...p.ss.placedSlots].filter((s) => s.startsWith("b:"));
  assert.equal(mainBooked + standbyBooked.length, 18, "every item once between them");
  const mainSet = new Set([...p.ms.placedSlots].filter((s) => s.startsWith("b:")));
  assert.ok(standbyBooked.every((s) => !mainSet.has(s)));
  assert.deepEqual(p.shared(), []);
});
