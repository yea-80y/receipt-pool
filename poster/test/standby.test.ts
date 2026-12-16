// A main poster and a standby on one chain (spec §9): tills hand every entry to both; the standby takes over only
// after the main's keys have been silent long enough; whoever sees the other's batch posts filler until the other has
// been quiet; no entry ever lands twice.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { entryAt, equal, toHex, type Bytes } from "../../src/index.ts";
import { Engine, ROLE_DEFAULTS, type EngineConfig, type TickReport } from "../src/engine.ts";
import { DEFAULT_SCHEDULE, makeBooking, type Booking } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { FakeChain, TILL, TILLS } from "./fake-chain.ts";

const W = 600;
const T0 = 1000 * W * 1000 + 1000;
const BLOCKS_PER_WINDOW = 3000; // 0.2-second blocks
const BASE: Omit<EngineConfig, "role" | "otherKeys"> = {
  schedule: DEFAULT_SCHEDULE,
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  deadlineSeconds: 600,
  landTimeoutSeconds: 120,
  resendSeconds: 30,
  handoverQuietBlocks: ROLE_DEFAULTS.handoverQuietBlocks,
  standbyWindows: ROLE_DEFAULTS.standbyWindows,
  tills: TILLS,
};
const book = (now: number, start: number, supply: number) => makeBooking(now, start, supply, TILL);

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function pair() {
  const clock = { t: T0 };
  const chain = new FakeChain(7, () => clock.t);
  const mainPort = chain.view(0, 4);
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
  const standbyAddrs = new Set<string>(standbyPort.addresses);
  const byStandby = () => chain.landed.filter((b) => standbyAddrs.has(toHex(b.poster)));
  // One minute of chain: the given posters tick, the chain mines, 300 empty blocks follow.
  const minute = async (who: Engine[]) => {
    const reports: TickReport[] = [];
    for (const e of who) reports.push(await e.tick());
    chain.mine();
    chain.mineEmpty(BLOCKS_PER_WINDOW / 10 - 1);
    clock.t += 60_000;
    return reports;
  };
  return { chain, clock, ms, ss, main, standby, both, byStandby, minute };
}

const entry = () => new Uint8Array(randomBytes(160));
const occurrences = (chain: FakeChain, e: Bytes) =>
  chain.landed.reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);
const isFiller = (chain: FakeChain, k: number, known: Bytes[]) => known.every((e) => Array.from({ length: 25 }, (_, j) => j).every((j) => !equal(entryAt(chain.landed[k]!.payload, j), e)));

test("a healthy main: the standby never posts, and its copy of the queue drains as the main's batches go final", async () => {
  const p = await pair();
  const es = Array.from({ length: 40 }, entry);
  for (const e of es) p.both(e);
  for (let m = 0; m < 20 * 10; m++) {
    const [, s] = await p.minute([p.main, p.standby]);
    assert.equal(s!.standby, "idle");
    if (m % 10 === 5) p.chain.finalise();
  }
  assert.equal(p.byStandby().length, 0);
  for (const e of es) assert.equal(occurrences(p.chain, e), 1);
  assert.equal(p.ms.entries.size, 0);
  assert.equal(p.ss.entries.size, 0, "the standby dropped every entry the main landed");
});

test("the main stops: after 7 silent windows the standby takes over, filler first, then each entry once", async () => {
  const p = await pair();
  const before = Array.from({ length: 10 }, entry);
  for (const e of before) p.both(e);
  await p.minute([p.main, p.standby]); // window 1000: the main posts, then dies
  p.chain.finalise();
  const after = Array.from({ length: 10 }, entry);
  for (const e of after) p.both(e);
  let firstWindow: number | null = null;
  for (let m = 1; m < 12 * 10; m++) {
    const [s] = await p.minute([p.standby]);
    if (s!.posted.length && firstWindow === null) {
      firstWindow = Math.floor((p.clock.t - 60_000) / 1000 / W);
      assert.equal(s!.filler, true, "its first batch is filler only");
    }
    if (m % 10 === 5) p.chain.finalise();
  }
  assert.equal(firstWindow, 1008, "main last in 1000; 1001-1007 silent");
  const sIdx = p.chain.landed.map((b, k) => [b, k] as const).filter(([b]) => p.byStandby().includes(b)).map(([, k]) => k);
  assert.ok(isFiller(p.chain, sIdx[0]!, [...before, ...after]));
  for (const e of [...before, ...after]) assert.equal(occurrences(p.chain, e), 1);
  assert.equal(p.ss.entries.size, 0);
});

test("above the fee ceiling the standby waits 13 windows, not 7", async () => {
  const p = await pair();
  p.chain.baseFeeWei = 80_000_000n;
  await p.minute([p.main, p.standby]); // window 1000: the first batch goes out whatever the price
  const states: [number, string][] = [];
  for (let m = 1; m < 16 * 10; m++) {
    const [s] = await p.minute([p.standby]);
    states.push([Math.floor((p.clock.t - 60_000) / 1000 / W), s!.standby!]);
  }
  assert.ok(states.filter(([w]) => w <= 1013).every(([, st]) => st === "idle"));
  assert.ok(states.filter(([w]) => w >= 1014).every(([, st]) => st === "active"));
});

test("a standby that has never seen a batch from the main does not take over", async () => {
  const p = await pair();
  for (let m = 0; m < 10 * 10; m++) {
    const [s] = await p.minute([p.standby]);
    assert.equal(s!.standby, "idle");
  }
  assert.equal(p.chain.sent.length, 0);
});

test("the main comes back: filler only, the standby stops at its batch, real entries only after the quiet blocks", async () => {
  const p = await pair();
  await p.minute([p.main, p.standby]);
  p.chain.finalise();
  for (let m = 1; m < 10 * 10; m++) {
    await p.minute([p.standby]);
    if (m % 10 === 5) p.chain.finalise();
  }
  const standbyBefore = p.byStandby().length;
  assert.ok(standbyBefore >= 2, "the standby has taken over");
  const during = Array.from({ length: 30 }, entry);
  for (const e of during) p.both(e);
  // The main is back. Its first batch must be filler, and the standby goes idle at once.
  const reports: TickReport[][] = [];
  for (let m = 0; m < 6 * 10; m++) {
    reports.push(await p.minute([p.main, p.standby]));
    if (m % 10 === 5) p.chain.finalise();
  }
  const firstMain = reports.find(([mr]) => mr!.posted.length)![0]!;
  assert.equal(firstMain.filler, true);
  const afterMainFirst = reports.slice(reports.findIndex(([mr]) => mr!.posted.length) + 1);
  assert.ok(afterMainFirst.every(([, sr]) => sr!.standby === "idle" && sr!.posted.length === 0), "the standby stopped");
  // Real entries from the main only once handoverQuietBlocks have passed since the standby's last batch.
  const quietFrom = reports.findIndex(([mr]) => mr!.posted.length && !mr!.filler);
  assert.ok(quietFrom > 0);
  const firstFiller = reports.findIndex(([mr]) => mr!.posted.length);
  assert.ok(quietFrom - firstFiller >= 10, "at least the quiet blocks (one window) between");
  for (let m = 0; m < 20; m++) {
    await p.minute([p.main, p.standby]);
    if (m % 10 === 5) p.chain.finalise();
  }
  for (const e of during) assert.equal(occurrences(p.chain, e), 1);
  assert.equal(p.ms.entries.size, 0);
  assert.equal(p.ss.entries.size, 0);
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

test("the main back during a booking: its booked batches wait until the standby has been quiet for the set blocks", async () => {
  const p = await pair();
  await p.minute([p.main, p.standby]);
  p.chain.finalise();
  // The standby posts at the start of windows 1008 and 1009; the main comes back 3 minutes into 1009, so 900 blocks
  // after the standby's last batch: well inside the 3,000 quiet blocks.
  for (let m = 1; m < 9 * 10 + 3; m++) {
    await p.minute([p.standby]);
    if (m % 10 === 5) p.chain.finalise();
  }
  // A booking whose hour starts as the main comes back: items every 100 s.
  const now = Math.floor(p.clock.t / 1000);
  const b = book(now - 3600, now, 36 * 18) as Booking;
  p.ms.bookings.push(b); // made an hour ago (the journal path is tested elsewhere)
  p.ss.bookings.push(b);
  // The main's first batch lands in a block of its own, after the standby's last: from then on only the quiet
  // blocks hold the main's booked batches back (the "other since our last" rule no longer does).
  await p.minute([p.main]);
  for (let m = 0; m < 4 * 10; m++) {
    await p.minute([p.main, p.standby]);
    if (m % 10 === 5) p.chain.finalise();
  }
  const blockOf = (root: string) => p.chain.landed.find((x) => toHex(x.root) === root)?.blockNumber;
  const lastStandby = p.byStandby().at(-1)!.blockNumber;
  const mainBooked = [...p.ms.batches.values()].filter((x) => x.slot.startsWith("b:")).map((x) => blockOf(x.root)).filter((x) => x !== undefined);
  assert.ok(mainBooked.length > 0, "the main posted booked batches once quiet");
  assert.ok(mainBooked.every((n) => n! - lastStandby >= ROLE_DEFAULTS.handoverQuietBlocks), "none within the quiet blocks");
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
  let fillerTicks = 0;
  for (let m = 0; m < 15 * 10; m++) {
    const [r] = await p.minute([p.standby]);
    if (r!.filler && r!.posted.length) {
      fillerTicks++;
      assert.ok(r!.posted.every((s) => s.startsWith("w:")), "a filler tick posts its base batch only; booked slots wait");
    }
    if (m % 10 === 5) p.chain.finalise();
  }
  assert.ok(fillerTicks >= 1);
  const standbyBooked = [...p.ss.placedSlots].filter((s) => s.startsWith("b:"));
  assert.equal(mainBooked + standbyBooked.length, 18, "every item once between them");
  const mainSet = new Set([...p.ms.placedSlots].filter((s) => s.startsWith("b:")));
  assert.ok(standbyBooked.every((s) => !mainSet.has(s)));
});
