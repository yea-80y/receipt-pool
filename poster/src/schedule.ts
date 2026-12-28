// The timetable (spec §9), as a pure function of a block time, the gas price, the rate level and what was already
// posted. Nothing in it reads the queue: when a batch goes out depends on what is waiting only through the level, set
// at a window's end (level.ts). Which poster set may post at that time is the turn's (turn.ts), never the timetable's.

export interface ScheduleConfig {
  /** One base batch per window. */
  windowSeconds: number;
  /** Above the fee ceiling, a base batch still goes out once this many windows have passed since the last. */
  hourlyWindows: number;
  /** A published gas price; above it base windows are skipped (down to the hourly minimum) and bookings wait. */
  feeCeilingWei: bigint;
  /**
   * At most this many batches in one second beside the window's own, booked and the level's together (a booking larger
   * than the hour allows runs on at this rate). No more than the keys were measured to land: past that they only wait.
   */
  perSecond: number;
}

/**
 * What twelve keys land: 2.0 to 2.35 batches a second on Base Sepolia and on a local chain (test/load/rate.ts), eight 1.3 to
 * 1.6. The top level needs it: a turn begins only once the safe block is in the window, up to four minutes late, and
 * the batches that fell due meanwhile are caught up at this pace.
 */
export const DEFAULT_SCHEDULE: ScheduleConfig = {
  windowSeconds: 600,
  hourlyWindows: 6,
  feeCeilingWei: 50_000_000n,
  perSecond: 2,
};

/** Till places booked a ticket. */
export const BOOKED_PLACES_PER_TICKET = 3;

/** Extra batches for an announced on-sale, spread evenly through its first hour (`bookingCount`). */
export interface Booking {
  /** The till and its own name for the booking (`bookingId`). */
  id: string;
  /** Unix seconds: the on-sale's start. */
  start: number;
  /** The tickets on sale, as announced. */
  supply: number;
  /** The batches booked for them. */
  count: number;
  /** The till that booked it: its batches carry that till's entries (and open ones) only. */
  till: `0x${string}`;
}

export type Slot =
  | { kind: "base"; window: number }
  | { kind: "booked"; booking: string; item: number; dueAt: number }
  /** One of the batches a rate level adds to a window (level.ts): item 1 on, the window's own being the first. */
  | { kind: "level"; window: number; item: number };

export const slotId = (s: Slot) => (s.kind === "base" ? `w:${s.window}` : s.kind === "level" ? `l:${s.window}:${s.item}` : `b:${s.booking}:${s.item}`);

export interface PostedSoFar {
  /** The highest window a base batch was placed for, or null. */
  lastBaseWindow: number | null;
  /** Ids (slotId) of the slots already placed. */
  placed: ReadonlySet<string>;
  /** Per booking id, how many of its items are placed: a booking with all of them placed is not walked again. */
  bookedCount?: ReadonlyMap<string, number>;
  /**
   * Booked items due at or before this (unix seconds: the other poster set's last batch) were that set's to post: it
   * held the turns while they fell due (§9, Turns).
   */
  bookedFrom?: number;
}

export const BOOKING_LEAD_SECONDS = 3600;
export const TILL_PLACES = 18;
/** Limits on what a till can make the poster spend: one booking's supply, and how far ahead it may start. */
export const MAX_BOOKING_SUPPLY = 100_000;
export const MAX_BOOKING_AHEAD_SECONDS = 90 * 86_400;

/**
 * The batches that give each ticket of a supply so many till places. Two carry a sell-out in single tickets exactly (one
 * ticket is padded to two entries), with nothing over for the places that go out while the first buyers still pay:
 * such a sell-out would show as a raised level. Three leave a third over.
 */
export function bookingCount(supply: number, placesPerTicket: number): number {
  if (!Number.isSafeInteger(supply) || supply < 1) throw new Error("supply is a positive integer");
  if (supply > MAX_BOOKING_SUPPLY) throw new Error(`supply is at most ${MAX_BOOKING_SUPPLY} per booking`);
  if (!Number.isSafeInteger(placesPerTicket) || placesPerTicket < 1) throw new Error("placesPerTicket is a positive integer");
  return Math.ceil((supply * placesPerTicket) / TILL_PLACES);
}

/**
 * A booking is made at least an hour ahead and never changed after; anything else is refused with the reason. `ref` is
 * the till's own name for it, one a booking: two on-sales alike in everything else stay two, and one sent again is
 * known for the same. Both poster sets are given the same `placesPerTicket`, or they would post different numbers.
 */
export function makeBooking(nowSeconds: number, start: number, supply: number, till: `0x${string}`, ref: string, placesPerTicket: number): Booking | string {
  if (!/^0x[0-9a-f]{40}$/.test(till)) return "a booking's till is a lowercase address";
  if (typeof ref !== "string" || !/^[0-9A-Za-z_-]{1,64}$/.test(ref)) return "ref is 1 to 64 letters, digits, - or _";
  if (!Number.isSafeInteger(start)) return "start is unix seconds";
  if (start < nowSeconds + BOOKING_LEAD_SECONDS) return "a booking is made at least an hour before the on-sale";
  if (start > nowSeconds + MAX_BOOKING_AHEAD_SECONDS) return "a booking starts at most 90 days ahead";
  let count: number;
  try {
    count = bookingCount(supply, placesPerTicket);
  } catch (e) {
    return (e as Error).message;
  }
  return { id: bookingId(till, ref), start, supply, count, till };
}

export const bookingId = (till: `0x${string}`, ref: string) => `${till}-${ref}`;

/** When booked item j of a booking is due: evenly through the first hour. */
export function bookedDueAt(b: Booking, item: number): number {
  return b.start + Math.floor((item * 3600) / b.count);
}

/**
 * When a level's batch falls due: evenly through the window's first nine tenths, by the window and the level alone.
 * The last tenth is left for those the turn's start or the pace held up.
 */
export function levelDueAt(window: number, item: number, batches: number, windowSeconds: number): number {
  return window * windowSeconds + Math.floor((item * windowSeconds * 9) / (10 * batches));
}

/** The items of a booking due in [from, to) (unix seconds), whoever posted them. */
export function bookedDueIn(b: Booking, from: number, to: number): number {
  if (to <= b.start || from >= b.start + 3600) return 0;
  let n = 0;
  for (let j = 0; j < b.count; j++) {
    const at = bookedDueAt(b, j);
    if (at >= to) break;
    if (at >= from) n++;
  }
  return n;
}

/** The items of a booking this set still has to post, however late: all but those placed and the other set's. */
export function bookedLeft(b: Booking, posted: PostedSoFar): number {
  if (nothingLeft(b, posted)) return 0;
  let n = 0;
  for (let j = 0; j < b.count; j++) if (toPost(b, j, posted)) n++;
  return n;
}

/** Every item placed, or due by the other set's last batch: seen without a walk of its items. */
const nothingLeft = (b: Booking, posted: PostedSoFar) =>
  (posted.bookedCount?.get(b.id) ?? 0) >= b.count || (posted.bookedFrom !== undefined && posted.bookedFrom >= b.start + 3600);

/** Whether this set still has an item of the booking to post, however late: the walk ends at the first. */
export function anyLeft(b: Booking, posted: PostedSoFar): boolean {
  if (nothingLeft(b, posted)) return false;
  for (let j = 0; j < b.count; j++) if (toPost(b, j, posted)) return true;
  return false;
}

const toPost = (b: Booking, item: number, posted: PostedSoFar) =>
  (posted.bookedFrom === undefined || bookedDueAt(b, item) > posted.bookedFrom) && !posted.placed.has(slotId({ kind: "booked", booking: b.id, item, dueAt: 0 }));

/**
 * What is due now. A base batch for the current window when it has none yet: at or below the ceiling always,
 * above it only once `hourlyWindows` windows have passed since the last. Then, only at or below the ceiling and at
 * most `perSecond` per second of `elapsedSeconds` since the last call: booked items whose time has come (above the
 * ceiling they wait; they are never dropped), each till's oldest first and the tills in turn, so one till's large
 * booking running late holds up no other's; then, with what is left, the level's batches due in this window. One of
 * those not posted by its window's end is not made up. Booked first, at their own times: the other set takes every
 * item due before this one's last batch for posted.
 */
export function due(
  nowSeconds: number,
  gasWei: bigint,
  cfg: ScheduleConfig,
  posted: PostedSoFar,
  bookings: readonly Booking[],
  elapsedSeconds = 1,
  /** Batches a window at the present level, the window's own among them. */
  windowBatches = 1,
): Slot[] {
  const out: Slot[] = [];
  const window = Math.floor(nowSeconds / cfg.windowSeconds);
  const under = gasWei <= cfg.feeCeilingWei;
  const last = posted.lastBaseWindow;
  if (last === null || window > last) {
    if (under || last === null || window - last >= cfg.hourlyWindows) out.push({ kind: "base", window });
  }
  if (!under) return out;
  const allow = Math.max(1, Math.floor(cfg.perSecond * Math.max(1, elapsedSeconds)));
  type Booked = Extract<Slot, { kind: "booked" }>;
  const byTill = new Map<string, Booked[]>();
  for (const b of bookings) {
    if (nothingLeft(b, posted)) continue;
    for (let j = 0; j < b.count; j++) {
      const dueAt = bookedDueAt(b, j);
      if (dueAt > nowSeconds) break;
      if (!toPost(b, j, posted)) continue;
      const of = byTill.get(b.till);
      const s: Booked = { kind: "booked", booking: b.id, item: j, dueAt };
      if (of) of.push(s);
      else byTill.set(b.till, [s]);
    }
  }
  const tills = [...byTill.values()].map((s) => s.sort((x, y) => x.dueAt - y.dueAt));
  // Which till is first moves with the time, or the same ones would wait whenever a call has room for fewer than all.
  // By the product's high bits: block times are all even or all odd, and the low bits would keep that.
  const first = tills.length ? (Math.imul(nowSeconds, 0x9e3779b1) >>> 16) % tills.length : 0;
  const more: Slot[] = [];
  for (let k = 0; more.length < allow && tills.some((s) => k < s.length); k++) {
    for (let t = 0; t < tills.length && more.length < allow; t++) {
      const s = tills[(first + t) % tills.length]![k];
      if (s) more.push(s);
    }
  }
  for (let item = 1; item < windowBatches && more.length < allow; item++) {
    if (levelDueAt(window, item, windowBatches, cfg.windowSeconds) > nowSeconds) break;
    const s: Slot = { kind: "level", window, item };
    if (!posted.placed.has(slotId(s))) more.push(s);
  }
  return out.concat(more);
}
