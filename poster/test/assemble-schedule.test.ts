import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { entryAt, equal } from "../../src/index.ts";
import { OPEN_PLACES, TICKET_PLACES, assemble, checkShares, systemRandom, type Waiting } from "../src/assemble.ts";
import { TILL, TILLS } from "./fake-chain.ts";
import { BOOKED_PLACES_PER_TICKET, DEFAULT_SCHEDULE, MAX_BOOKING_AHEAD_SECONDS, MAX_BOOKING_SUPPLY, bookedDueAt, bookingCount, due, makeBooking, slotId, type Booking } from "../src/schedule.ts";

const book = (now: number, start: number, supply: number) => makeBooking(now, start, supply, TILL, "a", 1);
const entry = () => new Uint8Array(randomBytes(160));
const places = (payload: Uint8Array, e: Uint8Array) => Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(payload, k), e));

test("assemble: oldest first, never offset 0, at most 6 open, every entry once, the rest filler", () => {
  const q: Waiting[] = [];
  for (let k = 0; k < 10; k++) q.push({ entry: entry(), source: "open" });
  for (let k = 0; k < 30; k++) q.push({ entry: entry(), source: TILL });
  const a = assemble(q, TILLS);
  assert.equal(a.payload.length, 4000);
  assert.equal(a.placed.length, TICKET_PLACES);
  const open = a.placed.filter((e) => q.find((w) => w.entry === e)!.source === "open");
  assert.equal(open.length, OPEN_PLACES);
  assert.deepEqual(a.placed, [...q.slice(0, 6), ...q.slice(10, 28)].map((w) => w.entry));
  for (const e of a.placed) {
    const at = places(a.payload, e);
    assert.equal(at.length, 1);
    assert.ok(at[0]! >= 1 && at[0]! <= 24);
  }
  for (const w of q.slice(28)) assert.equal(places(a.payload, w.entry).length, 0);

  const few = assemble(q.slice(0, 8).concat(q.slice(10, 12)), TILLS);
  assert.equal(few.placed.length, 8);
  const empty = assemble([], TILLS);
  assert.equal(empty.placed.length, 0);
  assert.notDeepEqual(empty.payload, assemble([], TILLS).payload, "filler is random");
  assert.throws(() => assemble([{ entry: new Uint8Array(159), source: TILL }], TILLS));
});

test("assemble: each till first its share, a flood holds back no one else; spare places to tills, or filler", () => {
  const A = "0x00000000000000000000000000000000000000a1";
  const B = "0x00000000000000000000000000000000000000b2";
  const C = "0x00000000000000000000000000000000000000c3"; // not a till here
  const shares = new Map([
    [A, 12],
    [B, 6],
  ]);
  const q: Waiting[] = [];
  for (let k = 0; k < 40; k++) q.push({ entry: entry(), source: A });
  const b = Array.from({ length: 3 }, () => ({ entry: entry(), source: B }) as Waiting);
  const c = { entry: entry(), source: C } as Waiting;
  q.push(...b, c, { entry: entry(), source: "open" });
  const shareOnly = [...q.slice(0, 12).map((w) => w.entry), ...b.map((w) => w.entry), q.at(-1)!.entry];
  const strict = assemble(q, shares, systemRandom, false);
  assert.deepEqual(strict.placed, shareOnly);
  // Default: the 8 places left free go to A's next entries, oldest first.
  const a = assemble(q, shares);
  assert.deepEqual(a.placed, [...shareOnly, ...q.slice(12, 20).map((w) => w.entry)]);
  for (const x of [a, strict]) assert.equal(places(x.payload, c.entry).length, 0, "a till with no share gets no place, spare or not");
  // Only A waiting: 12, the other 12 places filler; or all 24 A's (never an open place's worth beyond them).
  assert.equal(assemble(q.slice(0, 40), shares, systemRandom, false).placed.length, 12);
  assert.equal(assemble(q.slice(0, 40), shares).placed.length, 24);
  const opens = Array.from({ length: 10 }, () => ({ entry: entry(), source: "open" }) as Waiting);
  assert.equal(assemble([...opens, ...q.slice(0, 2)], shares).placed.length, 8, "spare places never lift the open cap");
  assert.throws(() => checkShares(new Map([[A, 19]])), /at most 18/);
  assert.throws(() => checkShares(new Map([[A, 10], [B, 9]])), /at most 18/);
  assert.throws(() => checkShares(new Map([[A.toUpperCase().replace("0X", "0x"), 1]])), /lowercase/);
  assert.throws(() => checkShares(new Map([[A, 1.5]])), /whole number/);
  assert.throws(() => assemble([], new Map([[A, 19]])), "assemble refuses shares past 18 too");
});

test("assemble: a lone entry's place is uniform over 1-24", () => {
  const counts = new Array(25).fill(0);
  const runs = 4800;
  for (let k = 0; k < runs; k++) {
    const e = entry();
    counts[places(assemble([{ entry: e, source: TILL }], TILLS).payload, e)[0]!]++;
  }
  assert.equal(counts[0], 0);
  // 200 expected per place; 5 standard deviations is about +-70.
  for (let p = 1; p <= 24; p++) assert.ok(counts[p] > 130 && counts[p] < 270, `place ${p}: ${counts[p]}`);
});

/** A pace of the tests' own: they count what one call gives. */
const cfg = { ...DEFAULT_SCHEDULE, perSecond: 1.2 };
const W = cfg.windowSeconds;
const under = 10_000_000n;
const over = 60_000_000n;

test("the default pace sends the top level's 512 batches in what a late turn leaves of the window", () => {
  // The latest seen on Base Sepolia: a turn begun 222 s in, stopped for 39 s at the half, ending 30 s before the window.
  const w = 5_000;
  const sent = (perSecond: number) => {
    const placed = new Set<string>();
    for (let s = 225; s < 570; s += 5) {
      if (s >= 300 && s < 340) continue;
      for (const slot of due(w * W + s, under, { ...DEFAULT_SCHEDULE, perSecond }, { lastBaseWindow: w, placed }, [], 5, 512)) placed.add(slotId(slot));
    }
    return placed.size;
  };
  assert.equal(sent(DEFAULT_SCHEDULE.perSecond), 511, "all but the window's own");
  assert.ok(sent(1.2) < 511, "the pace before was too slow for it");
});

test("schedule: one base batch per window; above the ceiling only every 6 windows; never by the queue", () => {
  const t = 1_000 * W + 5;
  assert.deepEqual(due(t, under, cfg, { lastBaseWindow: null, placed: new Set() }, []), [{ kind: "base", window: 1000 }]);
  assert.deepEqual(due(t, under, cfg, { lastBaseWindow: 1000, placed: new Set() }, []), []);
  assert.deepEqual(due(t + W, under, cfg, { lastBaseWindow: 1000, placed: new Set() }, []), [{ kind: "base", window: 1001 }]);
  // The first batch ever goes out whatever the price.
  assert.deepEqual(due(t, over, cfg, { lastBaseWindow: null, placed: new Set() }, []), [{ kind: "base", window: 1000 }]);
  for (let k = 1; k < 6; k++) assert.deepEqual(due(t + k * W, over, cfg, { lastBaseWindow: 1000, placed: new Set() }, []), []);
  assert.deepEqual(due(t + 6 * W, over, cfg, { lastBaseWindow: 1000, placed: new Set() }, []), [{ kind: "base", window: 1006 }]);
});

test("a booking gives each ticket three till places: 50 batches for 300 tickets; named by the till, never by what it holds", () => {
  const now = 2_000_000;
  const of = (supply: number, ref = "a", places = BOOKED_PLACES_PER_TICKET) => makeBooking(now, now + 3600, supply, TILL, ref, places) as Booking;
  assert.deepEqual([1, 6, 7, 300, 100_000].map((s) => of(s).count), [1, 1, 2, 50, 16_667]);
  assert.equal(of(300, "a", 4).count, 67);
  assert.deepEqual(of(300), { id: `${TILL}-a`, start: now + 3600, supply: 300, count: 50, till: TILL });
  assert.notEqual(of(300, "a").id, of(300, "b").id, "two alike stay two");
  for (const ref of ["", "a b", "a:1", "x".repeat(65), 7 as unknown as string]) assert.match(of(300, ref) as unknown as string, /^ref is/);
  assert.match(of(300, "a", 1.5) as unknown as string, /placesPerTicket/);
  assert.match(of(300, "a", 0) as unknown as string, /placesPerTicket/);
});

test("a level's batches: due by the window and the level alone, paced with the booked ones and after them, gone with the window", () => {
  const w = 5_000;
  const none = { lastBaseWindow: w, placed: new Set<string>() };
  const items = (second: number, per: number, posted: Parameters<typeof due>[3] = none, gas = under, bookings: Booking[] = [], elapsed = 1_000) =>
    due(w * W + second, gas, cfg, posted, bookings, elapsed, per).map(slotId);
  assert.deepEqual(items(599, 1), []);
  assert.deepEqual([0, 66, 67, 134, 135, 471, 472, 599].map((s) => items(s, 8).length), [0, 0, 1, 1, 2, 6, 7, 7]);
  assert.deepEqual(items(135, 8), [`l:${w}:1`, `l:${w}:2`]);
  assert.deepEqual(items(135, 8, { ...none, placed: new Set([`l:${w}:1`, `l:${w - 1}:2`]) }), [`l:${w}:2`]);
  assert.deepEqual([64, 512].map((n) => items(540, n).length), [63, 511], "all due a tenth of the window before its end");
  assert.deepEqual(items(599, 8, none, over), []);
  assert.equal(items(599, 512, none, under, [], 5).length, 6);
  const b = makeBooking(w * W - 7200, w * W - 3600, 18 * 4, TILL, "a", 1) as Booking;
  assert.deepEqual(items(599, 8, none, under, [b], 5).map((s) => s[0]), ["b", "b", "b", "b", "l", "l"]);
});

test("late bookings of several tills share the pace: one large one holds up no other's", () => {
  const start = 3_000_000;
  const of = (till: `0x${string}`, count: number, at = start): Booking => ({ id: `${till}-a`, start: at, supply: count * 6, count, till });
  const [a, b, c] = ["0xaa", "0xbb", "0xcc"].map((t) => t.padEnd(42, "0") as `0x${string}`);
  const bookings = [of(a!, 16_000), of(b!, 3, start + 1800), of(c!, 3_600, start + 1800)];
  const at = start + 3000;
  const posted = { lastBaseWindow: Math.floor(at / W), placed: new Set<string>() };
  const got = due(at, under, cfg, posted, bookings, 10).map((s) => (s as { booking: string }).booking.slice(0, 4));
  assert.deepEqual([a, b, c].map((t) => got.filter((x) => x === t!.slice(0, 4)).length).sort(), [2, 5, 5], "the second till has two due");
  assert.equal(got.filter((x) => x === "0xbb").length, 2);
  // Room for one a call: over a while each till is served.
  const firsts = Array.from({ length: 30 }, (_, k) => (due(at + 5 * k, under, cfg, posted, bookings, 1)[0] as { booking: string }).booking);
  assert.equal(new Set(firsts).size, 3);
});

test("with room for one a call, late tills take turns whatever the block times have in common", () => {
  const cfg = { ...DEFAULT_SCHEDULE, perSecond: 0.2 };
  for (const n of [2, 3, 4]) {
    const tills = Array.from({ length: n }, (_, k) => `0x${"0".repeat(38)}b${k}` as `0x${string}`);
    const bookings = tills.map((till): Booking => ({ id: `${till}-a`, start: 0, supply: 1_800, count: 300, till }));
    const placed = new Set<string>();
    const got = tills.map(() => 0);
    // Base's block times are all even: a tick every 5 s reads one 4 or 6 on.
    for (let k = 0, t = 1_000_000; k < 300; k++, t += k % 2 ? 4 : 6) {
      for (const s of due(t, 1n, cfg, { lastBaseWindow: Math.floor(t / 600), placed }, bookings, 5)) {
        if (s.kind !== "booked") continue;
        placed.add(slotId(s));
        got[bookings.findIndex((b) => b.id === s.booking)]!++;
      }
    }
    assert.ok(got.every((g) => g > 200 / n), `${got}`);
  }
});

test("bookings: an hour ahead, evenly through the first hour, wait above the ceiling, never dropped", () => {
  const now = 2_000_000;
  assert.equal(typeof book(now, now + 3599, 100), "string");
  assert.equal(typeof book(now, now + 3600, 0), "string");
  assert.match(makeBooking(now, now + 3600, 100, "0x00000000000000000000000000000000000000AA", "a", 1) as string, /lowercase address/);
  assert.match(makeBooking(now, now + 3600, 100, "0xaa", "a", 1) as string, /lowercase address/);
  const b = book(now, now + 3600, 1000) as Booking;
  assert.equal(b.count, 56);
  assert.equal(bookingCount(18, 1), 1);
  assert.equal(bookingCount(19, 1), 2);
  assert.equal(bookedDueAt(b, 0), b.start);
  assert.equal(bookedDueAt(b, 28), b.start + 1800);
  assert.ok(bookedDueAt(b, 55) < b.start + 3600);
  const posted = { lastBaseWindow: Math.floor((b.start + 1800) / W), placed: new Set<string>() };
  const at = b.start + 1800;
  const booked = (slots: ReturnType<typeof due>) => slots.filter((s) => s.kind === "booked");
  // Half the hour gone at once (a restart): 29 items due, paced 1.2 a second, at least one a call.
  assert.deepEqual([1, 5, 10, 25].map((s) => booked(due(at, under, cfg, posted, [b], s)).length), [1, 6, 12, 29]);
  // Above the ceiling nothing booked goes out; once it falls, all of them are still there.
  assert.equal(booked(due(at, over, cfg, posted, [b], 100)).length, 0);
  assert.equal(booked(due(at + 7200, under, cfg, posted, [b], 100)).length, 56);
  const some = new Set(booked(due(at, under, cfg, posted, [b], 100)).map(slotId));
  assert.equal(booked(due(at, under, cfg, { ...posted, placed: some }, [b], 100)).length, 0);
  assert.equal(booked(due(b.start - 1, under, cfg, posted, [b], 100)).length, 0);
});

test("bookings are bounded: supply, how far ahead, and a finished one is not walked; another poster's items skipped", () => {
  const now = 2_000_000;
  assert.match(book(now, now + 3600, MAX_BOOKING_SUPPLY + 1) as string, /at most/);
  assert.equal(typeof book(now, now + 3600, MAX_BOOKING_SUPPLY), "object");
  assert.match(book(now, now + MAX_BOOKING_AHEAD_SECONDS + 1, 100) as string, /90 days/);
  assert.equal(typeof book(now, now + MAX_BOOKING_AHEAD_SECONDS, 100), "object");
  const b = book(now, now + 3600, 180) as Booking; // 10 items
  const later = b.start + 7200;
  const base = { lastBaseWindow: Math.floor(later / W), placed: new Set<string>() };
  const items = (p: Parameters<typeof due>[3]) => due(later, under, cfg, p, [b], 100).filter((s) => s.kind === "booked");
  assert.equal(items(base).length, 10);
  assert.equal(items({ ...base, bookedCount: new Map([[b.id, 10]]) }).length, 0, "all placed: skipped without a walk");
  assert.equal(items({ ...base, bookedCount: new Map([[b.id, 9]]) }).length, 10, "the set still decides which");
  // Items due at or before another poster's last batch were its to post.
  assert.equal(items({ ...base, bookedFrom: bookedDueAt(b, 4) }).length, 5);
});
