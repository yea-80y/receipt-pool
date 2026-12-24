// The level rule on counts alone (level.ts): each threshold on both sides, the hold, the way down, and what a set that
// takes over reads from the chain.

import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFAULT_LEVELS, batchesAt, checkLevels, limited, reckon, shownLevel, shownOver, takenOver, type LevelState, type Reckoning, type TillCount } from "../src/level.ts";

const W = 5_000;
const OK: Reckoning = { highest: 3, underCeiling: true, known: true, spareToTills: true };
const till = (over: Partial<TillCount> = {}): TillCount => ({ share: 18, waiting: 0, bookedLeft: 0, intake: 0, bookedDue: 0, ...over });
const at = (level: number, since: number | null = W): LevelState => ({ level, since });
const up = (waiting: number, from = at(0, null), r: Partial<Reckoning> = {}) => reckon(from, W, [till({ waiting })], { ...OK, ...r }).level;

test("up: to the lowest level that clears what waits in six windows, past 108, 864 and 6,912 entries", () => {
  assert.deepEqual([0, 108, 109, 864, 865, 6_912, 6_913, 55_296, 1_000_000].map((n) => up(n)), [0, 0, 1, 1, 2, 2, 3, 3, 3]);
  assert.deepEqual(reckon(at(0, null), W, [till({ waiting: 109 })], OK), { level: 1, since: W });
});

test("up: from any level straight to the one that clears, the hold no matter; never above the highest in use, over the ceiling or with a payload unknown", () => {
  assert.equal(up(7_000, at(1, W - 1)), 3);
  assert.equal(up(7_000, at(1, W - 1), { highest: 2 }), 2);
  assert.equal(up(7_000, at(0, null), { highest: 0 }), 0);
  assert.equal(up(7_000, at(1), { underCeiling: false }), 1);
  assert.equal(up(7_000, at(1), { known: false }), 1);
});

test("what waits is what the bookings will not carry, each till's own: another till's booked places carry nothing of it", () => {
  const level = (...tills: TillCount[]) => reckon(at(0, null), W, tills, OK).level;
  assert.equal(level(till({ waiting: 1_000, bookedLeft: 50 })), 0, "900 of them booked");
  assert.equal(level(till({ waiting: 1_009, bookedLeft: 50 })), 1);
  assert.equal(level(till({ share: 9, waiting: 1_000 }), till({ share: 9, bookedLeft: 500 })), 2, "the other's 9,000 places are not its own");
  // The rests of all tills together, since each takes the places another leaves.
  assert.equal(level(till({ share: 9, waiting: 60 }), till({ share: 9, waiting: 60 })), 1);
  assert.equal(level(till({ share: 9, waiting: 54 }), till({ share: 9, waiting: 54 })), 0);
});

test("where spare places stay filler, each till is measured against its own share", () => {
  const level = (...tills: TillCount[]) => reckon(at(0, null), W, tills, { ...OK, spareToTills: false }).level;
  assert.equal(level(till({ share: 9, waiting: 54 }), till({ share: 9, waiting: 54 })), 0);
  assert.equal(level(till({ share: 9, waiting: 55 }), till({ share: 9, waiting: 0 })), 1);
  assert.equal(level(till({ share: 2, waiting: 97 }), till({ share: 16, waiting: 0 })), 2, "six windows of 2 places at 8 a window are 96");
});

test("down: one level, 36 windows after the last change and not 35, when the level below carries what waits and the last hour's intake", () => {
  const down = (from: LevelState, t: Partial<TillCount> = {}, r: Partial<Reckoning> = {}) => reckon(from, W, [till(t)], { ...OK, ...r });
  assert.deepEqual(down(at(3, W - 36)), { level: 2, since: W }, "one, never two");
  assert.deepEqual(down(at(3, W - 35)), at(3, W - 35));
  assert.deepEqual(down(at(1, W - 36)), { level: 0, since: W });
  assert.deepEqual(down(at(0, W - 36)), at(0, W - 36));
  assert.equal(down(at(1, W - 36), { waiting: 50, intake: 58 }).level, 0);
  assert.equal(down(at(1, W - 36), { waiting: 50, intake: 59 }).level, 1, "together past 108");
  assert.equal(down(at(3, W - 36), { waiting: 1, intake: 6_911 }).level, 2, "a queue not empty does not keep it up");
  assert.equal(down(at(3, W - 36), { intake: 6_913 }).level, 3);
  assert.equal(down(at(1, W - 36), { intake: 1_000, bookedDue: 50 }).level, 0, "what the bookings took in is not intake");
  // Neither the gas price nor an unknown payload keeps it up: two sets would else count different windows.
  assert.equal(down(at(1, W - 36), {}, { underCeiling: false, known: false }).level, 0);
});

test("nothing changed is the same state, so nothing is written down", () => {
  const s = at(2, W - 3);
  assert.equal(reckon(s, W, [till({ waiting: 100 })], OK), s);
  assert.equal(limited(s, W, 2), s);
  assert.equal(takenOver(s, W, 2, 3), s);
  assert.equal(takenOver(s, W, 1, 3), s);
});

test("the operator's highest level brings a level down at once, and a rise stops at it", () => {
  assert.deepEqual(limited(at(3, W - 1), W, 1), { level: 1, since: W });
  assert.deepEqual(reckon(at(3, W - 1), W, [till({ waiting: 50_000 })], { ...OK, highest: 1 }), { level: 1, since: W });
  assert.deepEqual(takenOver(at(0, null), W, 3, 2), { level: 2, since: W });
});

test("the level a set showed: half a level's batches, the booked ones due left out", () => {
  assert.deepEqual([0, 1, 3, 4, 8, 31, 32, 64, 255, 256, 512, 5_000].map((n) => shownLevel(n, 0)), [0, 0, 0, 1, 1, 1, 2, 2, 2, 3, 3, 3]);
  assert.equal(shownLevel(600, 592), 1);
  assert.equal(shownLevel(100, 200), 0);
});

test("over a run of windows: late booked batches are never a level, a real one shows through them, and it began where it was first shown", () => {
  const run = (...w: [number, number][]) => shownOver(w.map(([batches, bookedDue]) => ({ batches, bookedDue })));
  assert.deepEqual(run(), { level: 0, from: 0 });
  assert.deepEqual(run([1, 0], [8, 0], [8, 0], [3, 0]), { level: 1, from: 1 }, "died in the last; two windows of it");
  assert.deepEqual(run([1, 0], [8, 0], [64, 0]), { level: 2, from: 2 });
  assert.deepEqual(run([64, 0], [8, 0], [8, 0]), { level: 1, from: 0 }, "at least that level since then");
  assert.deepEqual(run([64, 0], [1, 0], [1, 0]).level, 0, "only the last two windows say");
  // 3,000 booked in the hour, 456 a window landed: 264 are left after it, then none.
  const hour = Array.from({ length: 6 }, (): [number, number] => [456, 500]);
  assert.equal(run(...hour, [265, 0]).level, 0);
  assert.equal(run(...hour, [265, 0], [1, 0]).level, 0);
  assert.deepEqual(run(...hour, [265 + 63, 0]), { level: 2, from: 6 }, "264 of the booking, 63 of level 2");
  assert.deepEqual(run(...hour, [265, 0], [64, 0]), { level: 2, from: 7 }, "nothing late is left to explain these");
});

/** A run of windows: entries come in, each window carries what its level and the booking give; returns the levels. */
function run(windows: number, intake: (w: number) => number, booking: { from: number; batches: number } | null = null, highest = 3): { levels: number[]; left: number; batches: number } {
  let s: LevelState = { level: 0, since: null };
  let waiting = 0;
  let batches = 0;
  const levels: number[] = [];
  const dueIn = (w: number) => (booking && w >= booking.from && w < booking.from + 6 ? booking.batches / 6 : 0);
  const over = (a: number, b: number, f: (w: number) => number) => Array.from({ length: Math.max(0, b - a) }, (_, i) => f(a + i)).reduce((x, y) => x + y, 0);
  for (let w = 0; w < windows; w++) {
    const bookedLeft = booking && w >= booking.from ? over(w, booking.from + 6, dueIn) : 0;
    s = reckon(s, w, [till({ waiting, bookedLeft, intake: over(w - 6, w, (x) => (x < 0 ? 0 : intake(x))), bookedDue: over(w - 6, w, dueIn) })], { ...OK, highest });
    levels.push(s.level);
    waiting += intake(w);
    const out = batchesAt(s.level) + dueIn(w);
    batches += batchesAt(s.level);
    waiting = Math.max(0, waiting - 18 * out);
  }
  return { levels, left: waiting, batches };
}
const rises = (levels: number[]) => levels.filter((l, i) => i > 0 && l > levels[i - 1]!).length;

test("a surprise rush of 10,000 tickets clears within the hour, and every level is held six hours on the way down", () => {
  const rush = run(200, (w) => (w === 10 ? 20_000 : 0));
  assert.deepEqual(rush.levels.slice(9, 12), [0, 0, 3]);
  assert.equal(run(17, (w) => (w === 10 ? 20_000 : 0)).left, 0, "six windows after it was seen");
  for (const k of [3, 2, 1]) assert.equal(rush.levels.filter((l) => l === k).length, 36, `level ${k}`);
  assert.equal(rush.levels.at(-1), 0);
});

test("steady sales after a rush let the level down to the one that carries them, with no rise on the way", () => {
  const steady = run(1_008, (w) => (w === 10 ? 20_000 : 200)); // ten tickets a minute for a week
  assert.equal(steady.levels.at(-1), 2);
  assert.equal(rises(steady.levels), 2, "level 2 for the sales, level 3 for the rush");
  assert.equal(run(1_008, (w) => (w === 10 ? 20_000 : 100)).levels.at(-1), 1);
});

test("a booked on-sale that sells out in single tickets shows no level: at its start, a window late, not two", () => {
  // 2,000 tickets: 4,000 entries, 334 batches booked at three places a ticket.
  const sale = (late: number) => run(60, (w) => (w === 10 + late ? 4_000 : 0), { from: 10, batches: 336 }).levels;
  assert.ok(sale(0).every((l) => l === 0));
  assert.ok(sale(1).every((l) => l === 0));
  assert.ok(sale(3).some((l) => l > 0), "half an hour with nothing sold shows");
});

test("the settings are refused unless whole and in range", () => {
  assert.throws(() => checkLevels({ ...DEFAULT_LEVELS, holdWindows: 0 }, 2), /holdWindows/);
  assert.throws(() => checkLevels({ ...DEFAULT_LEVELS, targetWindows: 1.5 }, 2), /targetWindows/);
  assert.throws(() => checkLevels(DEFAULT_LEVELS, 4), /highestLevel/);
  assert.throws(() => checkLevels(DEFAULT_LEVELS, -1), /highestLevel/);
  assert.doesNotThrow(() => checkLevels(DEFAULT_LEVELS, 3));
});
