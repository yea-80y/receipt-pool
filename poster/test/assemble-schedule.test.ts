import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { entryAt, equal } from "../../src/index.ts";
import { OPEN_PLACES, TICKET_PLACES, assemble, checkShares, systemRandom, type Waiting } from "../src/assemble.ts";
import { SELLER, SELLERS } from "./fake-chain.ts";
import { DEFAULT_SCHEDULE, MAX_BOOKING_AHEAD_SECONDS, MAX_BOOKING_SUPPLY, bookedDueAt, bookingCount, due, makeBooking, slotId, type Booking } from "../src/schedule.ts";

const book = (now: number, start: number, supply: number) => makeBooking(now, start, supply, SELLER);
const entry = () => new Uint8Array(randomBytes(160));
const places = (payload: Uint8Array, e: Uint8Array) => Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(payload, k), e));

test("assemble: oldest first, never offset 0, at most 6 open, every entry once, the rest filler", () => {
  const q: Waiting[] = [];
  for (let k = 0; k < 10; k++) q.push({ entry: entry(), source: "open" });
  for (let k = 0; k < 30; k++) q.push({ entry: entry(), source: SELLER });
  const a = assemble(q, SELLERS);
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

  const few = assemble(q.slice(0, 8).concat(q.slice(10, 12)), SELLERS);
  assert.equal(few.placed.length, 8);
  const empty = assemble([], SELLERS);
  assert.equal(empty.placed.length, 0);
  assert.notDeepEqual(empty.payload, assemble([], SELLERS).payload, "filler is random");
  assert.throws(() => assemble([{ entry: new Uint8Array(159), source: SELLER }], SELLERS));
});

test("assemble: each seller first its share, a flood holds back no one else; spare places to sellers, or filler", () => {
  const A = "0x00000000000000000000000000000000000000a1";
  const B = "0x00000000000000000000000000000000000000b2";
  const C = "0x00000000000000000000000000000000000000c3"; // not a seller here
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
  for (const x of [a, strict]) assert.equal(places(x.payload, c.entry).length, 0, "a seller with no share gets no place, spare or not");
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
    counts[places(assemble([{ entry: e, source: SELLER }], SELLERS).payload, e)[0]!]++;
  }
  assert.equal(counts[0], 0);
  // 200 expected per place; 5 standard deviations is about +-70.
  for (let p = 1; p <= 24; p++) assert.ok(counts[p] > 130 && counts[p] < 270, `place ${p}: ${counts[p]}`);
});

const cfg = DEFAULT_SCHEDULE;
const W = cfg.windowSeconds;
const under = 10_000_000n;
const over = 60_000_000n;

test("schedule: one base batch per window; above the ceiling only every 6 windows; never by the queue", () => {
  const t = 1_000 * W + 5;
  assert.deepEqual(due(t, under, cfg, { lastBaseWindow: null, booked: new Set() }, []), [{ kind: "base", window: 1000 }]);
  assert.deepEqual(due(t, under, cfg, { lastBaseWindow: 1000, booked: new Set() }, []), []);
  assert.deepEqual(due(t + W, under, cfg, { lastBaseWindow: 1000, booked: new Set() }, []), [{ kind: "base", window: 1001 }]);
  // The first batch ever goes out whatever the price.
  assert.deepEqual(due(t, over, cfg, { lastBaseWindow: null, booked: new Set() }, []), [{ kind: "base", window: 1000 }]);
  for (let k = 1; k < 6; k++) assert.deepEqual(due(t + k * W, over, cfg, { lastBaseWindow: 1000, booked: new Set() }, []), []);
  assert.deepEqual(due(t + 6 * W, over, cfg, { lastBaseWindow: 1000, booked: new Set() }, []), [{ kind: "base", window: 1006 }]);
});

test("bookings: an hour ahead, ceil(S/18), evenly through the first hour, wait above the ceiling, never dropped", () => {
  const now = 2_000_000;
  assert.equal(typeof book(now, now + 3599, 100), "string");
  assert.equal(typeof book(now, now + 3600, 0), "string");
  assert.match(makeBooking(now, now + 3600, 100, "0x00000000000000000000000000000000000000AA") as string, /lowercase address/);
  assert.match(makeBooking(now, now + 3600, 100, "0xaa") as string, /lowercase address/);
  const b = book(now, now + 3600, 1000) as Booking;
  assert.equal(b.count, 56);
  assert.equal(bookingCount(18), 1);
  assert.equal(bookingCount(19), 2);
  assert.equal(bookedDueAt(b, 0), b.start);
  assert.equal(bookedDueAt(b, 28), b.start + 1800);
  assert.ok(bookedDueAt(b, 55) < b.start + 3600);
  const posted = { lastBaseWindow: Math.floor((b.start + 1800) / W), booked: new Set<string>() };
  const at = b.start + 1800;
  const booked = (slots: ReturnType<typeof due>) => slots.filter((s) => s.kind === "booked");
  // Half the hour gone at once (a restart): 29 items due, paced 4 a second.
  assert.equal(booked(due(at, under, cfg, posted, [b], 1)).length, 4);
  assert.equal(booked(due(at, under, cfg, posted, [b], 10)).length, 29);
  // Above the ceiling nothing booked goes out; once it falls, all of them are still there.
  assert.equal(booked(due(at, over, cfg, posted, [b], 10)).length, 0);
  assert.equal(booked(due(at + 7200, under, cfg, posted, [b], 100)).length, 56);
  const some = new Set(booked(due(at, under, cfg, posted, [b], 10)).map(slotId));
  assert.equal(booked(due(at, under, cfg, { ...posted, booked: some }, [b], 10)).length, 0);
  assert.equal(booked(due(b.start - 1, under, cfg, posted, [b], 10)).length, 0);
});

test("bookings are bounded: supply, how far ahead, and a finished one is not walked; another poster's items skipped", () => {
  const now = 2_000_000;
  assert.match(book(now, now + 3600, MAX_BOOKING_SUPPLY + 1) as string, /at most/);
  assert.equal(typeof book(now, now + 3600, MAX_BOOKING_SUPPLY), "object");
  assert.match(book(now, now + MAX_BOOKING_AHEAD_SECONDS + 1, 100) as string, /90 days/);
  assert.equal(typeof book(now, now + MAX_BOOKING_AHEAD_SECONDS, 100), "object");
  const b = book(now, now + 3600, 180) as Booking; // 10 items
  const later = b.start + 7200;
  const base = { lastBaseWindow: Math.floor(later / W), booked: new Set<string>() };
  const items = (p: Parameters<typeof due>[3]) => due(later, under, cfg, p, [b], 100).filter((s) => s.kind === "booked");
  assert.equal(items(base).length, 10);
  assert.equal(items({ ...base, bookedCount: new Map([[b.id, 10]]) }).length, 0, "all placed: skipped without a walk");
  assert.equal(items({ ...base, bookedCount: new Map([[b.id, 9]]) }).length, 10, "the set still decides which");
  // Items due at or before another poster's last batch were its to post.
  assert.equal(items({ ...base, bookedFrom: bookedDueAt(b, 4) }).length, 5);
});
