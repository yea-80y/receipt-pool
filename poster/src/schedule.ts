// The timetable (spec §9), as a pure function of the clock, the gas price and what was already posted. Nothing in
// it reads the queue: when a batch goes out never depends on what is waiting.

export interface ScheduleConfig {
  /** One base batch per window. */
  windowSeconds: number;
  /** Above the fee ceiling, a base batch still goes out once this many windows have passed since the last. */
  hourlyWindows: number;
  /** A published gas price; above it base windows are skipped (down to the hourly minimum) and bookings wait. */
  feeCeilingWei: bigint;
  /** At most this many booked batches in one second (a booking larger than the hour allows runs on at this rate). */
  bookedPerSecond: number;
}

export const DEFAULT_SCHEDULE: ScheduleConfig = {
  windowSeconds: 600,
  hourlyWindows: 6,
  feeCeilingWei: 50_000_000n,
  bookedPerSecond: 4,
};

/** Extra batches for an announced on-sale: ceil(S / 18), spread evenly through its first hour. */
export interface Booking {
  id: string;
  /** Unix seconds: the on-sale's start. */
  start: number;
  count: number;
}

export type Slot =
  | { kind: "base"; window: number }
  | { kind: "booked"; booking: string; item: number; dueAt: number };

export const slotId = (s: Slot) => (s.kind === "base" ? `w:${s.window}` : `b:${s.booking}:${s.item}`);

export interface PostedSoFar {
  /** The highest window a base batch was placed for, or null. */
  lastBaseWindow: number | null;
  /** Ids (slotId) of booked items already placed. */
  booked: ReadonlySet<string>;
}

export const BOOKING_LEAD_SECONDS = 3600;
export const TILL_PLACES = 18;

export function bookingCount(supply: number): number {
  if (!Number.isSafeInteger(supply) || supply < 1) throw new Error("supply is a positive integer");
  return Math.ceil(supply / TILL_PLACES);
}

/** A booking is made at least an hour ahead and never changed after; anything else is refused with the reason. */
export function makeBooking(nowSeconds: number, start: number, supply: number): Booking | string {
  if (!Number.isSafeInteger(start)) return "start is unix seconds";
  if (start < nowSeconds + BOOKING_LEAD_SECONDS) return "a booking is made at least an hour before the on-sale";
  let count: number;
  try {
    count = bookingCount(supply);
  } catch (e) {
    return (e as Error).message;
  }
  return { id: `${start}-${count}`, start, count };
}

/** When booked item j of a booking is due: evenly through the first hour. */
export function bookedDueAt(b: Booking, item: number): number {
  return b.start + Math.floor((item * 3600) / b.count);
}

/**
 * What is due now. A base batch for the current window when it has none yet: at or below the ceiling always,
 * above it only once `hourlyWindows` windows have passed since the last. Booked items whose time has come, oldest
 * first, only at or below the ceiling (above it they wait; they are never dropped), at most `bookedPerSecond` per
 * second of `elapsedSeconds` since the last call.
 */
export function due(
  nowSeconds: number,
  gasWei: bigint,
  cfg: ScheduleConfig,
  posted: PostedSoFar,
  bookings: readonly Booking[],
  elapsedSeconds = 1,
): Slot[] {
  const out: Slot[] = [];
  const window = Math.floor(nowSeconds / cfg.windowSeconds);
  const under = gasWei <= cfg.feeCeilingWei;
  const last = posted.lastBaseWindow;
  if (last === null || window > last) {
    if (under || last === null || window - last >= cfg.hourlyWindows) out.push({ kind: "base", window });
  }
  if (!under) return out;
  const booked: Slot[] = [];
  for (const b of bookings) {
    for (let j = 0; j < b.count; j++) {
      const dueAt = bookedDueAt(b, j);
      if (dueAt > nowSeconds) break;
      const s: Slot = { kind: "booked", booking: b.id, item: j, dueAt };
      if (!posted.booked.has(slotId(s))) booked.push(s);
    }
  }
  booked.sort((x, y) => (x as { dueAt: number }).dueAt - (y as { dueAt: number }).dueAt);
  const allow = Math.max(1, Math.floor(cfg.bookedPerSecond * Math.max(1, elapsedSeconds)));
  return out.concat(booked.slice(0, allow));
}
