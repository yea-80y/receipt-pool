// One tick at a time, each under a deadline that runs from the last time the tick looked at the clock's cancels. When
// that long passes without a look, or the program is stopping, the tick's signal aborts: every request in flight ends
// and the tick writes and sends nothing more. The next tick starts only once the last has ended, so two never run at
// once, and it starts with the clock's cancels.

import { Stopped, systemClock, type Clock } from "../../src/chain/index.ts";

export interface TickRun<R> {
  /** The tick's result, or the error it ended with: a cut tick ends with a Stopped. */
  result?: R;
  error?: unknown;
  /** Its deadline or a stop cut it. */
  cut: boolean;
  /** From its start to its end, in ms. */
  ms: number;
}

export interface TickLimits {
  /** The longest a tick may go without a look at the clock's cancels, in ms. */
  deadlineMs: number;
  /**
   * How long a cut tick may take to end, in ms. Every await in a tick is a request (ended by the signal), local
   * signing, or a sleep that ends on the signal, so a tick still running past this is stuck: `onStuck` is called (the
   * poster exits, and a restart replays its journal and starts with the clock's cancels).
   */
  settleMs: number;
  onStuck: () => void;
  clock?: Clock;
}

/** What a tick is given: its signal, and the call that tells the loop it has just looked at the clock's cancels. */
export interface TickHandle {
  signal: AbortSignal;
  onLook: () => void;
}

/** Runs `tick` under its deadline and `stop`; resolves only once the tick itself has ended. */
export async function runTick<R>(tick: (h: TickHandle) => Promise<R>, stop: AbortSignal, o: TickLimits): Promise<TickRun<R>> {
  const clock = o.clock ?? systemClock;
  const ctl = new AbortController();
  const ended = new AbortController();
  const start = clock.now();
  const cut = (why: string) => {
    if (ctl.signal.aborted) return;
    ctl.abort(new Stopped(why));
    clock.sleep(o.settleMs, ended.signal).then(o.onStuck, () => {});
  };
  let armed = new AbortController();
  const arm = () => {
    armed.abort();
    armed = new AbortController();
    clock.sleep(o.deadlineMs, AbortSignal.any([armed.signal, ended.signal])).then(
      () => cut("deadline"),
      () => {},
    );
  };
  const onStop = () => cut("stop");
  if (stop.aborted) onStop();
  else stop.addEventListener("abort", onStop, { once: true });
  arm();
  try {
    const result = await tick({ signal: ctl.signal, onLook: arm });
    return { result, cut: ctl.signal.aborted, ms: clock.now() - start };
  } catch (error) {
    return { error, cut: ctl.signal.aborted, ms: clock.now() - start };
  } finally {
    ended.abort();
    stop.removeEventListener("abort", onStop);
  }
}

/** A clock up to this far behind the chain raises no alarm that can be counted on, so the timing must carry it (s). */
export const CLOCK_ALLOWANCE_SECONDS = 10;

/** The longest a tick may go without a look at the clock's cancels before it is cut, by default (s). */
export const TICK_DEADLINE_SECONDS = 8;

/**
 * How long a cut tick may take to end before the program calls it stuck and exits (ms): what the program runs with,
 * and what the bound allows for a cut tick's ending, so `checkTiming` passes only a timing the program fits.
 */
export const SETTLE_MS = 2_000;

export interface Timing {
  tickSeconds: number;
  deadlineSeconds: number;
  sendTimeoutMs: number;
  marginSeconds: number;
  blockSeconds: number;
}

/**
 * Cancels of the same key a look may have to send before the due one. None in normal running (a key has one post
 * out); one when a reorg puts a landed post back under a later post of its key.
 */
const CANCELS_AHEAD = 1;

/**
 * The longest the sends one look's walk of a key's cancels needs can take, in s, at worst: the cancels ahead of the
 * due one, the due one, and one of them once more if it got no answer, each to the send time limit. It is not the
 * whole walk: a key that has cancelled before has its walk go on to the next cancel in the journal, of a nonce
 * already spent, whose answer ends the sending. That send is not counted (see `checkTiming`). Nor is the question which
 * nonces are spent, asked first when a live post stands behind a cancelled one: no post past its margin by the clock
 * waits for it, and a walk it makes too long is cut after the cancel that must go first, the next tick starting with
 * the walk again.
 */
export function walkBound(t: Pick<Timing, "sendTimeoutMs">): number {
  return ((CANCELS_AHEAD + 2) * t.sendTimeoutMs) / 1000;
}

/**
 * How late the clock's cancel of a post can reach the send operator, in s, at worst. The post's cancel point falls
 * just after a look. The next look comes within the deadline (a tick that looks no more is cut, and the next tick
 * starts with one) or, when a tick ended sooner, at the next tick's start: `max(tick, deadline)` plus the cut tick
 * ending (SETTLE_MS: one that takes longer ends the program). That look's walk then sends the cancel (`walkBound`):
 * the bound holds through one lost request, and an operator that answers none is the alarm's case.
 */
export function stepZeroBound(t: Timing): number {
  return Math.max(t.tickSeconds, t.deadlineSeconds) + SETTLE_MS / 1000 + walkBound(t);
}

/**
 * What the margin leaves for that delay: the cancel must be with the sequencer a block before the deadline, and the
 * clock may be behind the chain by the allowance without an alarm.
 */
export function stepZeroBudget(t: Timing): number {
  return t.marginSeconds - t.blockSeconds - CLOCK_ALLOWANCE_SECONDS;
}

/**
 * Refuses a configuration whose clock's cancel could be later than the margin allows, or in which the sends one look's
 * walk of cancels needs (`walkBound`) do not fit inside the deadline the look gives it. The deadline would cut such a
 * walk part way on every tick before an operator that answers slowly, the same cancels first each time, so a lower
 * nonce's cancel could never be sent and its post be mined past its deadline.
 *
 * What a timing it passes holds, through one lost request: every send the walk needs is answered inside the deadline.
 * The walk's last send, to a nonce already spent, can still be cut by it (at the defaults, a lost send, two answered
 * at 2.4 s, and that one out at 7.3 s of 8). That cut costs the tick its reads and upkeep and nothing more: no cancel
 * the walk needed is unsent, and the next tick starts at once with the clock's cancels. The rule cannot count that
 * send too and still fit the margin: the deadline would have to pass four send limits (10 s at the default limit),
 * and the clock's cancel bound would then pass its budget (over 10 + 2 + 7.5 s, against 18 s at the SPEC's 30 s
 * margin).
 */
export function checkTiming(t: Timing): void {
  for (const [name, v] of Object.entries(t)) if (!(typeof v === "number" && v > 0 && Number.isFinite(v))) throw new Error(`${name}: a number above 0`);
  const bound = stepZeroBound(t);
  const budget = stepZeroBudget(t);
  if (bound > budget) {
    throw new Error(
      `the clock's cancel could be ${bound} s late (max(tickSeconds ${t.tickSeconds}, tickDeadlineSeconds ${t.deadlineSeconds}) + ${SETTLE_MS / 1000} s for a cut tick to end + ${CANCELS_AHEAD + 2} x sendTimeoutMs ${t.sendTimeoutMs} ms), more than the ${budget} s the margin leaves (marginSeconds ${t.marginSeconds} - blockSeconds ${t.blockSeconds} - ${CLOCK_ALLOWANCE_SECONDS} s for the clock): shorten the tick, its deadline or the send timeout, or raise the margin`,
    );
  }
  const walk = walkBound(t);
  if (walk >= t.deadlineSeconds) {
    throw new Error(
      `a look's walk of cancels could take ${walk} s (${CANCELS_AHEAD + 2} x sendTimeoutMs ${t.sendTimeoutMs} ms), not less than the tickDeadlineSeconds ${t.deadlineSeconds} the look gives it: cut part way on every tick, a lower nonce's cancel could never be sent: raise the deadline or shorten the send timeout`,
    );
  }
}

/** Sleeps `ms`, ending early (without an error) when `stop` aborts. */
export async function pause(ms: number, stop: AbortSignal, clock: Clock = systemClock): Promise<void> {
  if (ms <= 0 || stop.aborted) return;
  await clock.sleep(ms, stop).catch(() => {});
}

/** The lowest and highest of the numbers given since the last `take`; for the minute's line. */
export class Range {
  private lo = Infinity;
  private hi = -Infinity;
  add(v: number): void {
    if (v < this.lo) this.lo = v;
    if (v > this.hi) this.hi = v;
  }
  /** "lo..hi", or "-" when nothing was added; then starts over. */
  take(): string {
    const out = this.hi === -Infinity ? "-" : `${this.lo}..${this.hi}`;
    this.lo = Infinity;
    this.hi = -Infinity;
    return out;
  }
}
