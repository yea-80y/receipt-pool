// Rate levels through the engine (SPEC §9, Rate levels): what is counted at a window's end, the level written down
// before its first batch, its batches at their times whatever waits, and the level as the turn passes between the sets.
// The rule on counts alone is level.test.ts's.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { BATCH_ENTRIES, buildBatch, chunkAddress, entryAt, equal, fromHex, toHex } from "../../src/index.ts";
import { Engine, SEND_DEFAULTS, alarms, type EngineConfig, type TickReport } from "../src/engine.ts";
import { DEFAULT_SCHEDULE, levelDueAt, type Booking } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { FakeChain, TILL, TILLS } from "./fake-chain.ts";

const W = 600;
const FIRST = 1000;
const BASE: Omit<EngineConfig, "role" | "otherKeys"> = {
  schedule: DEFAULT_SCHEDULE,
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  ...SEND_DEFAULTS,
  marginSeconds: 30,
  tills: TILLS,
};
const TILL_B = "0x00000000000000000000000000000000000000bb" as const;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const entry = () => new Uint8Array(randomBytes(160));
const entries = (n: number) => Array.from({ length: n }, entry);

interface Set_ {
  dir: string;
  store: Store;
  engine: Engine;
}

/** A main of eight keys and a standby of eight, ten seconds a step, from one second into window 1000. */
async function world(cfg: Partial<EngineConfig> = {}) {
  const clock = { t: (FIRST * W + 1) * 1000 };
  const chain = new FakeChain(16, () => clock.t);
  chain.autoSafe = true;
  const ports = { main: chain.view(0, 8), standby: chain.view(8, 8) };
  const open = async (role: "main" | "standby", dir = mkdtempSync(join(tmpdir(), "rp-levels-"))): Promise<Set_> => {
    if (!dirs.includes(dir)) dirs.push(dir);
    const store = Store.open(dir);
    const engine = new Engine(store, ports[role], { ...BASE, ...cfg, role, otherKeys: ports[role === "main" ? "standby" : "main"].addresses }, () => clock.t);
    await engine.init();
    return { dir, store, engine };
  };
  const main = await open("main");
  const standby = await open("standby");
  /** Steps up to `s` seconds into window 1000 + w, the sets given ticking each time; each report with its window. */
  const to = async (w: number, s: number, who: readonly Set_[] = [main]) => {
    const seen: { window: number; second: number; of: Set_; r: TickReport }[] = [];
    while (clock.t < ((FIRST + w) * W + s) * 1000) {
      const t = Math.floor(clock.t / 1000);
      for (const of of who) seen.push({ window: Math.floor(t / W) - FIRST, second: t % W, of, r: await of.engine.tick() });
      chain.mine();
      clock.t += 10_000;
    }
    return seen;
  };
  const add = (n: number, who: readonly Set_[] = [main], till: `0x${string}` | "open" = TILL) => {
    for (const e of entries(n)) for (const { store } of who) assert.equal(store.add(e, till, clock.t), "stored");
  };
  /** Batches of a set in window 1000 + w. */
  const landed = (role: "main" | "standby", w: number) =>
    chain.landed.filter((b) => ports[role].addresses.includes(toHex(b.poster) as `0x${string}`) && Number(b.time / BigInt(W)) === FIRST + w).length;
  return { clock, chain, ports, open, main, standby, to, add, landed };
}
const slots = (seen: { r: TickReport }[]) => seen.flatMap(({ r }) => r.posted);
const booking = (start: number, count: number, till: `0x${string}` = TILL): Booking => ({ id: `${till}-${start}`, start, supply: count * 6, count, till });

test("what waits at a window's end raises the level from the next window on, never before; it is written down before its first batch, and its batches keep their times when nothing waits any more", async () => {
  const p = await world();
  await p.to(0, 30);
  p.add(200);
  const first = await p.to(1, 0);
  assert.deepEqual([slots(first), p.landed("main", 0)], [[], 1], "nothing more in the window they came in");
  const second = await p.to(2, 0);
  assert.deepEqual(p.main.store.level, { level: 1, since: FIRST + 1 });
  assert.deepEqual(second.filter(({ r }) => r.levelWas !== null).map(({ second, r }) => [second, r.levelWas, r.level]), [[1, 0, 1]]);
  assert.deepEqual(slots(second), [`w:${FIRST + 1}`, ...Array.from({ length: 7 }, (_, k) => `l:${FIRST + 1}:${k + 1}`)]);
  for (const { window, second: at, r } of second) {
    for (const s of r.posted) if (s.startsWith("l:")) assert.ok((FIRST + window) * W + at >= levelDueAt(FIRST + 1, Number(s.split(":")[2]), 8, W), "never early");
  }
  assert.equal(p.main.store.queued().length, 200 - 8 * 24);
  const lines = readFileSync(join(p.main.dir, "journal"), "utf8").split("\n");
  const at = (what: string) => lines.findIndex((l) => l.includes(what));
  assert.ok(at('"t":"level"') > 0 && at('"t":"level"') < at(`"slot":"l:${FIRST + 1}:1"`));
  // An hour on, the queue long empty: eight a window all the same, all filler.
  await p.to(8, 0);
  for (let w = 2; w < 8; w++) assert.equal(p.landed("main", w), 8, `window ${w}`);
});

test("only what no booking will carry counts, for a till with a share: not open entries, another till's, or what a started booking still has to post; a booking not started counts nothing", async () => {
  const raised = async (fill: (p: Awaited<ReturnType<typeof world>>) => void) => {
    const p = await world();
    await p.to(0, 30);
    fill(p);
    await p.to(1, 20);
    return p.main.store.level.level;
  };
  const S = FIRST * W;
  assert.equal(await raised((p) => p.add(200)), 1);
  assert.equal(await raised((p) => p.add(200, [p.main], "open")), 0);
  assert.equal(await raised((p) => p.add(200, [p.main], TILL_B)), 0, "a till without a share");
  // 200 entries, all but 20 covered by the ten batches still to come of a booking an hour long.
  assert.equal(await raised((p) => (p.add(200), p.main.store.addBooking(booking(S + 300, 12), p.clock.t))), 0);
  assert.equal(await raised((p) => (p.add(200), p.main.store.addBooking(booking(S + W + 5, 600), p.clock.t))), 1, "not started at the window's end");
  assert.equal(await raised((p) => (p.add(200), p.main.store.addBooking(booking(S + 300, 12, TILL_B), p.clock.t))), 1, "another till's");
});

test("the level's batches missed by a window's end are not made up, and booked ones come first", async () => {
  const p = await world();
  await p.to(0, 30);
  p.add(200);
  await p.to(1, 200);
  p.clock.t = ((FIRST + 1) * W + 590) * 1000; // the machine asleep
  p.chain.mine();
  const third = await p.to(3, 0);
  assert.ok(p.landed("main", 1) < 8);
  assert.deepEqual(slots(third).filter((s) => s.startsWith(`l:${FIRST + 1}:`)), []);
  assert.equal(slots(third).length, 8);

  const q = await world();
  await q.to(0, 30);
  q.add(2_000);
  await q.to(1, 0);
  // Late booked items enough for every key at once: the level's wait for them.
  q.main.store.addBooking(booking((FIRST + 1) * W - 3600, 40), q.clock.t);
  const order = slots(await q.to(1, 300)).map((s) => s[0]);
  assert.equal(q.main.store.level.level, 2);
  assert.equal(order.lastIndexOf("b"), 40, "the window's own, then forty booked, then the level's");
  assert.ok(order.length > 41);
});

test("above the fee ceiling the level never rises and none of its batches go out; it comes down by the hold all the same", async () => {
  const p = await world({ levels: { targetWindows: 6, holdWindows: 2 } });
  await p.to(0, 30);
  p.add(200);
  p.chain.baseFeeWei = 100_000_000n;
  await p.to(1, 60);
  assert.equal(p.main.store.level.level, 0);
  p.chain.baseFeeWei = 5_000_000n;
  await p.to(2, 60);
  assert.equal(p.main.store.level.level, 1);
  p.chain.baseFeeWei = 100_000_000n;
  p.add(1_000);
  assert.deepEqual(slots(await p.to(3, 0)).filter((s) => s.startsWith("l:")), []);
  await p.to(3, 60);
  assert.equal(p.main.store.level.level, 1, "no higher");
});

test("with a payload unknown the level does not rise, and does as soon as it is known, in the same window", async () => {
  const p = await world();
  await p.to(0, 30);
  p.add(200);
  await p.to(0, 560);
  p.chain.external(buildBatch(entries(BATCH_ENTRIES)), fromHex(p.ports.standby.addresses[0]!));
  p.chain.hidePayloads = true;
  const blind = await p.to(1, 60);
  assert.ok(blind.filter(({ window }) => window === 1).every(({ r }) => r.filler && r.level === 0));
  p.chain.hidePayloads = false;
  await p.to(1, 120);
  assert.equal(p.main.store.level.level, 1);
});

test("a restart keeps the level and its hold; the operator's highest brings it down at the next tick, and no rise passes it", async () => {
  const p = await world({ highestLevel: 1 });
  await p.to(0, 30);
  p.add(2_000);
  await p.to(1, 100);
  assert.deepEqual(p.main.store.level, { level: 1, since: FIRST + 1 }, "2,000 waiting asks for level 2");
  p.main.store.close();
  const again = await p.open("main", p.main.dir);
  assert.deepEqual(again.store.level, { level: 1, since: FIRST + 1 });
  await p.to(2, 100, [again]);
  assert.deepEqual(again.store.level, { level: 1, since: FIRST + 1 });
  assert.throws(() => (again.engine.highestLevel = 4), /highestLevel/);
  again.engine.highestLevel = 0;
  const r = await again.engine.tick();
  assert.deepEqual([r.levelWas, r.level, again.store.level], [1, 0, { level: 0, since: FIRST + 2 }]);
  await p.to(3, 100, [again]);
  assert.equal(again.store.level.level, 0);
  again.engine.highestLevel = 2;
  await p.to(4, 100, [again]);
  assert.equal(again.store.level.level, 2);
});

test("a restart in a window reckons nothing until the next one begins: what came in since shows no sooner for it", async () => {
  const p = await world();
  await p.to(0, 30);
  p.add(200);
  p.main.store.close();
  const again = await p.open("main", p.main.dir);
  await p.to(1, 0, [again]);
  assert.equal(again.store.level.level, 0);
  await p.to(1, 60, [again]);
  assert.equal(again.store.level.level, 1);
});

test("the way down counts what was handed in during the windows before, wherever it is by now, and nothing of the present one", async () => {
  // Down after one window, when the last window's intake fits one batch of 18.
  const p = await world({ levels: { targetWindows: 1, holdWindows: 1 }, highestLevel: 1 });
  await p.to(0, 30);
  p.add(100);
  await p.to(1, 300);
  assert.equal(p.main.store.level.level, 1);
  p.add(19);
  await p.to(2, 60);
  assert.equal(p.main.store.queued().length, 0);
  assert.equal(p.main.store.level.level, 1, "nineteen came in");
  p.add(12);
  await p.to(3, 0);
  p.add(5); // 1 s into the window, before its first tick
  await p.to(3, 60);
  assert.equal(p.main.store.level.level, 0, "twelve, and five waiting: the five are not counted as handed in too");
  // Counted by when they were taken, from the journal too.
  const at = (w: number) => (FIRST + w) * W * 1000;
  const again = Store.open(p.main.dir);
  assert.deepEqual([again.intake(TILL, at(0), at(1)), again.intake(TILL, at(1), at(2)), again.intake(TILL, at(2), at(3)), again.intake(TILL, at(2), at(4))], [100, 19, 12, 17]);
  assert.equal(again.intake(TILL_B, at(2), at(4)), 0);
  again.close();
});

test("a window whose level was not all posted is told of once, at the next, by how much, and never what waits", async () => {
  const p = await world();
  await p.to(0, 30);
  p.add(200);
  const whole = await p.to(2, 60);
  assert.deepEqual(whole.filter(({ r }) => r.short !== null), []);
  p.clock.t = ((FIRST + 2) * W + 590) * 1000; // asleep for most of it
  p.chain.mine();
  const seen = await p.to(4, 60);
  const told = seen.filter(({ r }) => r.short !== null);
  assert.deepEqual(told.map(({ window, r }) => [window, r.short!.window, r.short!.of]), [[3, FIRST + 2, 8]]);
  assert.ok(told[0]!.r.short!.posted < 8);
  assert.match(alarms(told[0]!.r).join(), /^level short: \d of the 8 batches of window 1002/);
});

test("both sets reckon it, the standby without the turn too: when the main dies the standby goes on at the level, and the main, back, does the same", async () => {
  const p = await world();
  const both = [p.main, p.standby];
  await p.to(0, 30, both);
  p.add(300, both);
  await p.to(2, 0, both);
  assert.deepEqual([p.main.store.level, p.standby.store.level], [{ level: 1, since: FIRST + 1 }, { level: 1, since: FIRST + 1 }]);
  assert.equal(p.landed("standby", 1), 0);
  const alone = await p.to(4, 0, [p.standby]);
  assert.ok(alone.every(({ r }) => r.short === null), "window 1 was the main's: not a short one of the standby's");
  for (const w of [2, 3]) assert.deepEqual([p.landed("main", w), p.landed("standby", w)], [0, 8], `window ${w}: every batch of the level, in its second half`);
  await p.to(5, 0, both);
  assert.deepEqual([p.landed("main", 4), p.landed("standby", 4)], [8, 0]);
  assert.deepEqual([p.main.store.level, p.standby.store.level], [{ level: 1, since: FIRST + 1 }, { level: 1, since: FIRST + 1 }], "one hold, never begun again");
});

test("a set that missed the rise takes the level the other showed, with its first turn after the other's posts and not before", async () => {
  const p = await world();
  await p.to(0, 30);
  p.add(300);
  await p.to(2, 200);
  assert.equal(p.main.store.level.level, 1);
  // A standby that was down, its inbox empty; the main dies in the window, its last window a short one.
  const seen = await p.to(3, 0, [p.standby]);
  assert.deepEqual([slots(seen), p.standby.store.level.level], [[], 0], "the main's window: no turn, no level taken");
  await p.to(4, 0, [p.standby]);
  assert.deepEqual(p.standby.store.level, { level: 1, since: FIRST + 1 }, "its hold runs from when the main first showed it");
  assert.equal(p.landed("standby", 3), 8);
  // The main, back, holds its own: the standby's is no higher.
  await p.to(5, 0, [p.main, p.standby]);
  assert.deepEqual(p.main.store.level, { level: 1, since: FIRST + 1 });
});

test("a booking that runs past its hour is no level to the set that takes over: nothing waits, so none is shown and none taken", async () => {
  // 150 a window due, some 110 at this pace.
  const p = await world({ schedule: { ...DEFAULT_SCHEDULE, perSecond: 0.2 } });
  const both = [p.main, p.standby];
  for (const s of both) s.store.addBooking(booking(FIRST * W + 5, 900), p.clock.t);
  await p.to(7, 0, both);
  assert.ok(p.landed("main", 6) > 64, "late booked batches, in a window none was due in");
  await p.to(9, 0, [p.standby]);
  assert.deepEqual([p.main.store.level.level, p.standby.store.level.level], [0, 0]);
  assert.deepEqual([p.main.store.activeBookings(), p.standby.store.activeBookings()], [1, 0], "the main has some left; the standby none, the main having posted past the hour");
  assert.deepEqual([p.landed("standby", 7), p.landed("standby", 8)], [1, 1]);
});

test("a level taken over ends when the other's would have, and is not taken again from windows before one's own posts", async () => {
  const p = await world({ levels: { targetWindows: 6, holdWindows: 3 } });
  await p.to(0, 30);
  p.add(200);
  await p.to(3, 0);
  await p.to(4, 0, [p.standby]);
  assert.deepEqual(p.standby.store.level, { level: 1, since: FIRST + 1 });
  await p.to(5, 0, [p.standby]);
  assert.deepEqual([p.landed("standby", 3), p.landed("standby", 4), p.standby.store.level], [8, 1, { level: 0, since: FIRST + 4 }]);
});

test("booked batches that were the other set's to post carry nothing of what waits here", async () => {
  const p = await world();
  const both = [p.main, p.standby];
  // Ten a window. At window 3 half are the main's, posted: thirty left carry 540 of the 700, all sixty would carry all.
  for (const s of both) s.store.addBooking(booking(FIRST * W + 5, 60), p.clock.t);
  await p.to(2, 550, both);
  p.add(700, [p.standby]);
  await p.to(3, 20, both);
  assert.deepEqual([p.main.store.level.level, p.standby.store.level.level], [0, 1]);
});

test("the level the other set showed is read from after one's own last batch: booked ones due before it were one's own to post", async () => {
  const p = await world();
  // Ten booked batches a window. The main posts its own for two windows, then dies.
  for (const s of [p.main, p.standby]) s.store.addBooking(booking(FIRST * W + 5, 60), p.clock.t);
  await p.to(2, 0, [p.main, p.standby]);
  p.standby.store.setLevel({ level: 1, since: FIRST + 2 });
  await p.to(4, 0, [p.standby]);
  assert.equal(p.main.store.level.level, 0);
  await p.to(4, 100, [p.main, p.standby]);
  assert.deepEqual(p.main.store.level, { level: 1, since: FIRST + 2 });
});

test("a booking whose hour the two sets shared is over for each once it has posted its own part", async () => {
  const p = await world();
  const both = [p.main, p.standby];
  for (const s of both) s.store.addBooking(booking(FIRST * W + 5, 60), p.clock.t);
  await p.to(2, 300, both);
  assert.deepEqual([p.main.store.activeBookings(), p.standby.store.activeBookings()], [1, 1]);
  await p.to(7, 0, [p.standby]); // the main gone half way: the rest is the standby's
  const placed = p.standby.store.bookedCount.get(`${TILL}-${FIRST * W + 5}`)!;
  assert.ok(placed > 0 && placed < 60);
  assert.equal(p.standby.store.activeBookings(), 0);
  await p.to(8, 0, both);
  assert.equal(p.main.store.activeBookings(), 0, "the main, back, sees the standby posted past the hour");
});

test("above the fee ceiling the hour's one batch at a level is no short window", async () => {
  const p = await world({ schedule: { ...DEFAULT_SCHEDULE, hourlyWindows: 1 } });
  await p.to(0, 30);
  p.add(200);
  await p.to(2, 0);
  p.chain.baseFeeWei = 100_000_000n;
  const seen = await p.to(4, 60);
  assert.deepEqual([p.main.store.level.level, p.landed("main", 2)], [1, 1]);
  assert.ok(seen.every(({ r }) => r.short === null));
});

test("bytes bound to a batch no longer in any block go out again in a level's batch too, each such batch once", async () => {
  const p = await world();
  const both = [p.main, p.standby];
  await p.to(0, 30, both);
  p.add(300, both);
  await p.to(1, 20, both);
  assert.equal(p.main.store.level.level, 1);
  // Two batches of the other set seen in a block and gone with it: what they carried is bound to their bytes.
  const queued = p.main.store.queued().slice(0, 4).map((x) => x.entry);
  const payloads = [queued.slice(0, 2), queued.slice(2)].map((es) => buildBatch([...entries(3), ...es, ...entries(BATCH_ENTRIES - 5)]));
  for (const x of payloads) p.main.store.bind(toHex(chunkAddress(x)) as `0x${string}`, toHex(x) as `0x${string}`);
  await p.to(2, 0, both);
  for (const x of payloads) assert.equal(p.chain.landed.filter((b) => toHex(b.payload) === toHex(x)).length, 1);
  for (const e of queued) assert.equal(p.chain.landed.filter((b) => Array.from({ length: BATCH_ENTRIES }, (_, k) => k).some((k) => equal(entryAt(b.payload, k), e))).length, 1);
});
