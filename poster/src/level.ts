// The rate level (SPEC §9, "Rate levels"), as a pure function of counts at a window's end. Level k posts 8^k batches a
// window. It rises when more entries wait than the bookings will carry and the present level clears in the target, and
// comes down one level at a time, after a hold, once the level below would carry what waits and what still comes in.
// Levels are public and the counts are not: whatever a level shows of them, it shows a window at a time, in steps of
// eight, and only past the first step. No clock and no reads here: the engine counts, this decides.

import { TILL_PLACES } from "./schedule.ts";

export interface LevelConfig {
  /** A level rises until what waits would be cleared in this many windows. */
  targetWindows: number;
  /** Windows a level is held before it comes down by one, counted by block time whatever else happened in them. */
  holdWindows: number;
}

export const DEFAULT_LEVELS: LevelConfig = { targetWindows: 6, holdWindows: 36 };

/** The highest level there is: 512 batches a window. */
export const TOP_LEVEL = 3;

/** The highest level a poster uses unless its operator says so: the one above has not yet run on a real chain. */
export const DEFAULT_HIGHEST_LEVEL = 2;

export interface LevelState {
  level: number;
  /** The window (its number, unix time / window length) this level began with; null before any change. */
  since: number | null;
}

/** What one till with a share has, at a window's end. */
export interface TillCount {
  /** Its places in a window's batch. */
  share: number;
  /** Its entries no batch in a block carries, and in no batch of this poster still standing. */
  waiting: number;
  /** Batches still to post of its bookings that have started, less those that were the other set's to post. */
  bookedLeft: number;
  /** Entries it handed in during the last `targetWindows` windows. */
  intake: number;
  /** Its booked batches due in those windows. */
  bookedDue: number;
}

export interface Reckoning {
  /** The highest level in use now. */
  highest: number;
  /** The gas price is at or under the ceiling. */
  underCeiling: boolean;
  /** Every batch the reads showed came with its bytes: what waits is known. */
  known: boolean;
  /** Places a till leaves free go to other tills' entries; else each till has its share and no more. */
  spareToTills: boolean;
}

/** Batches a window at a level. */
export const batchesAt = (level: number) => 8 ** level;

/**
 * The level from window `window` on, reckoned at the end of the one before it. The same object when nothing changes.
 */
export function reckon(state: LevelState, window: number, tills: readonly TillCount[], r: Reckoning, cfg: LevelConfig = DEFAULT_LEVELS): LevelState {
  const at = limited(state, window, r.highest);
  const rest = tills.map((t) => Math.max(0, t.waiting - TILL_PLACES * t.bookedLeft));
  const more = tills.map((t) => Math.max(0, t.intake - TILL_PLACES * t.bookedDue));
  /** Whether level k would post, in the target, places for these counts. */
  const carries = (k: number, counts: readonly number[]) => {
    const places = (share: number) => cfg.targetWindows * share * batchesAt(k);
    return r.spareToTills ? sum(counts) <= places(TILL_PLACES) : counts.every((n, i) => n <= places(tills[i]!.share));
  };
  if (r.underCeiling && r.known) {
    let k = at.level;
    while (k < r.highest && !carries(k, rest)) k++;
    if (k > at.level) return { level: k, since: window };
  }
  if (at.level > 0 && held(at, window, cfg) && carries(at.level - 1, rest.map((n, i) => n + more[i]!))) return { level: at.level - 1, since: window };
  return at;
}

const sum = (ns: readonly number[]) => ns.reduce((a, b) => a + b, 0);
const held = (s: LevelState, window: number, cfg: LevelConfig) => s.since === null || window - s.since >= cfg.holdWindows;

/** The state brought down to the highest level in use, at once: the operator's own hand, not the queue's. */
export function limited(state: LevelState, window: number, highest: number): LevelState {
  return state.level > highest ? { level: highest, since: window } : state;
}

/**
 * The level a poster set showed in a window: the highest whose half its batches reach, the booked ones left out. Half, since a turn seldom lasts the whole window; a set that had only a short one can show a level too low.
 */
export function shownLevel(batches: number, booked: number): number {
  let level = 0;
  while (level < TOP_LEVEL && batches - booked >= batchesAt(level + 1) / 2) level++;
  return level;
}

/**
 * The level a set showed over a run of windows it posted in, the last of them last, and the place in the run where it
 * began. Booked batches are taken out first: those due in each window and those late from the ones before, since a
 * booking larger than the pace or the keys carry runs on past its hour. The higher of the last two windows, since the
 * set may have died in the last.
 */
export function shownOver(run: readonly { batches: number; bookedDue: number }[]): { level: number; from: number } {
  let late = 0;
  const levels = run.map(({ batches, bookedDue }) => {
    const owed = late + bookedDue;
    // One of its batches is the window's own.
    const booked = Math.min(owed, Math.max(0, batches - 1));
    late = owed - booked;
    return shownLevel(batches, booked);
  });
  const last = levels.length - 1;
  if (last < 0) return { level: 0, from: 0 };
  let from = last > 0 && levels[last - 1]! > levels[last]! ? last - 1 : last;
  const level = levels[from]!;
  while (from > 0 && levels[from - 1]! >= level) from--;
  return { level, from };
}

/**
 * A set that posts after the other: the higher of its own level and the one the other showed, `since` the window the
 * other first showed it in. The hold goes on, never begun again: else a level passed to and fro would never end.
 */
export function takenOver(state: LevelState, since: number, shown: number, highest: number): LevelState {
  const level = Math.min(shown, highest);
  return level > state.level ? { level, since } : state;
}

export function checkLevels(cfg: LevelConfig, highest: number): void {
  for (const [name, v] of [["targetWindows", cfg.targetWindows], ["holdWindows", cfg.holdWindows]] as const) {
    if (!Number.isSafeInteger(v) || v < 1) throw new Error(`levels.${name}: a positive whole number`);
  }
  checkHighest(highest);
}

export function checkHighest(highest: number): void {
  if (!Number.isSafeInteger(highest) || highest < 0 || highest > TOP_LEVEL) throw new Error(`highestLevel: 0 to ${TOP_LEVEL}`);
}
