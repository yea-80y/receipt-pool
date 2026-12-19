// The loop around a tick (loop.ts): its deadline runs from the tick's last look at the clock's cancels, a stop cuts
// at once, a cut tick that will not end is stuck, and the start refuses a timing whose cancel could come too late.
// On a clock the test moves by hand.

import { test } from "node:test";
import assert from "node:assert/strict";
import { getEventListeners } from "node:events";
import { CLOCK_ALLOWANCE_SECONDS, Range, checkTiming, pause, runTick, stepZeroBound, stepZeroBudget, walkBound, type TickHandle } from "../src/loop.ts";

class HandClock {
  t = 0;
  private waits: { at: number; done: () => void }[] = [];
  now = (): number => this.t;
  sleep = (ms: number, signal: AbortSignal): Promise<void> =>
    new Promise((resolve, reject) => {
      if (signal.aborted) return reject(signal.reason);
      const w = { at: this.t + ms, done: resolve };
      this.waits.push(w);
      signal.addEventListener("abort", () => ((this.waits = this.waits.filter((x) => x !== w)), reject(signal.reason)), { once: true });
    });
  /** Sleeps not yet over or ended. */
  get waiting(): number {
    return this.waits.length;
  }
  /** Moves the clock on, ending each sleep at its own time, and lets everything that follows from it run. */
  async advance(ms: number): Promise<void> {
    const to = this.t + ms;
    for (;;) {
      await settle();
      const next = this.waits.filter((w) => w.at <= to).sort((a, b) => a.at - b.at)[0];
      if (!next) break;
      this.t = next.at;
      this.waits = this.waits.filter((w) => w !== next);
      next.done();
    }
    this.t = to;
    await settle();
  }
}
const settle = () => new Promise((r) => setImmediate(r));

/** A tick that ends only when its signal aborts, with the signal's reason. */
const untilCut = (h: TickHandle) => new Promise<never>((_, reject) => h.signal.addEventListener("abort", () => reject(h.signal.reason), { once: true }));

function harness(deadlineMs = 8_000, settleMs = 2_000) {
  const clock = new HandClock();
  const stop = new AbortController();
  let stuck = 0;
  const limits = { deadlineMs, settleMs, onStuck: () => void stuck++, clock };
  return { clock, stop, limits, stuck: () => stuck };
}

test("a tick that looks no more is cut when its deadline has passed, and not a moment before", async () => {
  const h = harness();
  let ended = false;
  const run = runTick(untilCut, h.stop.signal, h.limits).then((r) => ((ended = true), r));
  await h.clock.advance(7_999);
  assert.equal(ended, false);
  await h.clock.advance(1);
  const r = await run;
  assert.deepEqual([r.cut, r.ms, (r.error as Error).name, (r.error as Error).message, r.result], [true, 8_000, "Stopped", "deadline", undefined]);
  // It ended at once, so it was not stuck; and it leaves no timer behind.
  await h.clock.advance(10_000);
  assert.deepEqual([h.stuck(), h.clock.waiting], [0, 0]);
});

test("each look gives the tick its deadline again: a long tick that keeps looking is not cut; one that stops looking is, that long after its last look", async () => {
  const h = harness();
  const looking = async (t: TickHandle) => {
    for (let k = 0; k < 3; k++) {
      await h.clock.sleep(5_000, t.signal);
      t.onLook();
    }
    await h.clock.sleep(5_000, t.signal);
    return "done";
  };
  const run = runTick(looking, h.stop.signal, h.limits);
  await h.clock.advance(20_000);
  assert.deepEqual(await run, { result: "done", cut: false, ms: 20_000 });
  assert.equal(h.clock.waiting, 0, "the deadline's timer went with the tick");

  const once = async (t: TickHandle) => {
    await h.clock.sleep(5_000, t.signal);
    t.onLook();
    return untilCut(t);
  };
  let ended = false;
  const cut = runTick(once, h.stop.signal, h.limits).then((r) => ((ended = true), r));
  await h.clock.advance(12_999);
  assert.equal(ended, false, "8 s from the look at 5 s, not from the start");
  await h.clock.advance(1);
  assert.deepEqual([(await cut).cut, (await cut).ms], [true, 13_000]);
});

test("a stop cuts the tick at once; a tick started after the stop is cut before it asks anything", async () => {
  const h = harness();
  const run = runTick(untilCut, h.stop.signal, h.limits);
  await h.clock.advance(3_000);
  h.stop.abort();
  const r = await run;
  assert.deepEqual([r.cut, r.ms, (r.error as Error).message], [true, 3_000, "stop"]);
  let aborted: boolean | null = null;
  const late = await runTick(async (t) => ((aborted = t.signal.aborted), "ran"), h.stop.signal, h.limits);
  assert.deepEqual([aborted, late.cut], [true, true]);
  assert.equal(h.clock.waiting, 0);
});

test("the next tick waits for the cut one to end; one still running when its time to end is up is stuck, said once", async () => {
  const h = harness();
  let end: (v: string) => void = () => {};
  let ended = false;
  const deaf = () => new Promise<string>((r) => (end = r));
  const run = runTick(deaf, h.stop.signal, h.limits).then((r) => ((ended = true), r));
  await h.clock.advance(8_000);
  assert.deepEqual([ended, h.stuck()], [false, 0], "cut, and not over: nothing else may start");
  await h.clock.advance(1_999);
  assert.equal(h.stuck(), 0);
  await h.clock.advance(1);
  assert.deepEqual([ended, h.stuck()], [false, 1]);
  end("late");
  const r = await run;
  assert.deepEqual([r.result, r.cut], ["late", true], "what it returned is the caller's to ignore: it was cut");
  await h.clock.advance(60_000);
  assert.equal(h.stuck(), 1);
  // Cut by its deadline and then stopped too: cut once, by the first, and stuck once.
  const twice = harness();
  const never = runTick(() => new Promise<string>(() => {}), twice.stop.signal, twice.limits);
  void never;
  await twice.clock.advance(8_500);
  twice.stop.abort();
  await twice.clock.advance(60_000);
  assert.equal(twice.stuck(), 1);
  // One that ends inside its time is not stuck.
  const g = harness();
  const slow = (t: TickHandle) => new Promise<string>((r) => t.signal.addEventListener("abort", () => void g.clock.sleep(1_500, new AbortController().signal).then(() => r("ended")), { once: true }));
  const second = runTick(slow, g.stop.signal, g.limits);
  await g.clock.advance(9_500);
  assert.deepEqual([(await second).result, (await second).ms, g.stuck()], ["ended", 9_500, 0]);
  await g.clock.advance(5_000);
  assert.equal(g.stuck(), 0);
});

test("a tick that fails is no cut: its error comes back, and the stop is no longer listened for", async () => {
  const h = harness();
  const r = await runTick(async () => Promise.reject(new Error("gas key 0 has sent 3 transactions")), h.stop.signal, h.limits);
  assert.deepEqual([r.cut, (r.error as Error).message, h.clock.waiting], [false, "gas key 0 has sent 3 transactions", 0]);
  // A poster runs for months, a tick every few seconds: none may leave anything on the one stop signal.
  for (let k = 0; k < 20; k++) await runTick(async () => "done", h.stop.signal, h.limits);
  assert.equal(getEventListeners(h.stop.signal, "abort").length, 0);
  h.stop.abort();
  await h.clock.advance(60_000);
  assert.equal(h.stuck(), 0);
});

test("the start refuses a tick, a deadline, a send limit or a margin with which the clock's cancel could come too late", () => {
  const ok = { tickSeconds: 5, deadlineSeconds: 8, sendTimeoutMs: 2_500, marginSeconds: 30, blockSeconds: 2 };
  // The defaults: at worst 8 s to the next look, the 2 s the program gives a cut tick to end before it exits, three
  // sends of 2.5 s (one cancel ahead, the cancel, and one sent again), against a margin less a block less the 10 s a
  // clock may be behind with no alarm to count on.
  assert.deepEqual([stepZeroBound(ok), stepZeroBudget(ok), CLOCK_ALLOWANCE_SECONDS], [17.5, 18, 10]);
  assert.doesNotThrow(() => checkTiming(ok));
  // A deadline that fits if a cut tick ended in half a second, as the bound once allowed, but not in the 2 s the
  // program waits for it.
  assert.throws(() => checkTiming({ ...ok, deadlineSeconds: 10 }), /could be 19.5 s late \(max\(tickSeconds 5, tickDeadlineSeconds 10\) \+ 2 s for a cut tick to end \+ 3 x sendTimeoutMs 2500 ms\)/);
  // Each term on its own, at the edge and one step past it.
  assert.doesNotThrow(() => checkTiming({ ...ok, deadlineSeconds: 8.5 }));
  assert.throws(() => checkTiming({ ...ok, deadlineSeconds: 9 }), /could be 18.5 s late .* more than the 18 s the margin leaves/);
  assert.doesNotThrow(() => checkTiming({ ...ok, tickSeconds: 8.5 }));
  assert.throws(() => checkTiming({ ...ok, tickSeconds: 9 }), /could be 18.5 s late \(max\(tickSeconds 9, tickDeadlineSeconds 8\) \+ 2 s for a cut tick to end \+ 3 x sendTimeoutMs 2500 ms\)/);
  assert.doesNotThrow(() => checkTiming({ ...ok, sendTimeoutMs: 2_600 }));
  assert.throws(() => checkTiming({ ...ok, sendTimeoutMs: 3_000 }), /could be 19 s late/);
  assert.doesNotThrow(() => checkTiming({ ...ok, marginSeconds: 29.5 }));
  assert.throws(() => checkTiming({ ...ok, marginSeconds: 29 }), /more than the 17 s the margin leaves \(marginSeconds 29 - blockSeconds 2 - 10 s for the clock\)/);
  assert.throws(() => checkTiming({ ...ok, blockSeconds: 3 }), /more than the 17 s/);
  for (const bad of [0, -1, Number.NaN, Infinity]) assert.throws(() => checkTiming({ ...ok, deadlineSeconds: bad }), /deadlineSeconds: a number above 0/);
});

test("the start refuses a deadline one look's walk of cancels does not fit inside, though the margin would allow it", () => {
  const ok = { tickSeconds: 5, deadlineSeconds: 8, sendTimeoutMs: 2_500, marginSeconds: 30, blockSeconds: 2 };
  // The defaults: three sends of 2.5 s inside the 8 s a look gives.
  assert.deepEqual([walkBound(ok), stepZeroBound(ok) <= stepZeroBudget(ok)], [7.5, true]);
  // A 4 s deadline and 3 s sends: well inside the margin (16 of 18 s), but a walk of 9 s.
  const short = { ...ok, deadlineSeconds: 4, sendTimeoutMs: 3_000 };
  assert.ok(stepZeroBound(short) <= stepZeroBudget(short));
  assert.throws(
    () => checkTiming(short),
    /^Error: a look's walk of cancels could take 9 s \(3 x sendTimeoutMs 3000 ms\), not less than the tickDeadlineSeconds 4 the look gives it: cut part way on every tick, a lower nonce's cancel could never be sent: raise the deadline or shorten the send timeout$/,
  );
  // At the edge and one step past it, by each term, with a margin wide enough that the walk alone decides: a walk
  // exactly as long as the deadline is refused too.
  const wide = { ...ok, marginSeconds: 40 };
  assert.doesNotThrow(() => checkTiming({ ...wide, deadlineSeconds: 7.6 }));
  assert.throws(() => checkTiming({ ...wide, deadlineSeconds: 7.5 }), /walk of cancels could take 7.5 s .* not less than the tickDeadlineSeconds 7.5/);
  assert.doesNotThrow(() => checkTiming({ ...wide, sendTimeoutMs: 2_666 }));
  assert.throws(() => checkTiming({ ...wide, sendTimeoutMs: 2_667 }), /walk of cancels could take 8.001 s \(3 x sendTimeoutMs 2667 ms\), not less than the tickDeadlineSeconds 8/);
});

test("a pause ends when its time is up or at the stop, whichever is first, and never throws", async () => {
  const clock = new HandClock();
  const stop = new AbortController();
  let over = 0;
  void pause(1_000, stop.signal, clock).then(() => over++);
  await clock.advance(999);
  assert.equal(over, 0);
  await clock.advance(1);
  assert.equal(over, 1);
  void pause(1_000, stop.signal, clock).then(() => over++);
  await clock.advance(10);
  stop.abort();
  await settle();
  assert.equal(over, 2, "the stop ended it");
  await pause(1_000, stop.signal, clock);
  await pause(-5, new AbortController().signal, clock);
  assert.equal(clock.waiting, 0, "no time asked for, or stopped already: no sleep at all");
});

test("the minute's line gives the lowest and the highest since it was last taken", () => {
  const r = new Range();
  assert.equal(r.take(), "-");
  for (const v of [40, 12, 97]) r.add(v);
  assert.equal(r.take(), "12..97");
  assert.equal(r.take(), "-");
  r.add(-3);
  assert.equal(r.take(), "-3..-3");
});
