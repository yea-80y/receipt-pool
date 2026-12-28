// The sending rules and the turns as a seeded property: a main poster set and a standby set (several keys each) on
// one chain, under random schedules of send outages and single lost broadcasts, stuck posts (a stuck main among
// them), a killed main, raised base fees, reorgs of the unsafe head, stale views, reads that fail (no answer, or
// operators that disagree), late landings, restarts, a third party that lands any signed, unexpired Post the operator
// was shown (most of all one the poster gave up on, and ahead of a post just sent at the same key and seq: a pool
// watched, stronger than the private send a poster uses), simulations with no answer, strangers posting copies of
// entries and of whole payloads, and filler places of shown batches handed to either set's open inbox. Long spells
// too: one set's reads, or both sets', failing for longer than the margin, with sends lost, pools dropping what they
// hold, and posts left out of blocks. Rate limits as the transport leaves them after its re-tries: spells where each
// call (a read, a nonce, a receipt, the base fee, a simulation, a send) is refused on its own, and short ones where
// every call is. An operator that hangs for a spell (a read operator, or the send operator), one set's or one both
// use: its requests (all, or some) answer only at their timeout, or not at all until the tick is cut; ticks run as
// main.ts runs them, under runTick on the schedule's clock with the deadline as built, so a tick waits on a hung
// request while the chain moves on and the other set ticks, and a cut tick is followed at once. Tills hand every
// entry to both sets, but a till's link to the standby fails for spells, so a standby batch can carry some of a main
// batch's entries and not all. One booking keeps keys posting several batches a window. Two profiles: "fast", short
// windows and a safe block close behind the head; "base", the real window and the safe and finalised blocks as far
// behind as Base's were measured. Judged from chain facts only, never an engine's state (a tick that throws is no
// problem by itself):
//   - within one set, no two DIFFERENT payloads the operator was ever shown share a place, unless the first was dead
//     when the second was first shown (every deadline it was shown with before the safe block's time, its root not
//     among its key's batches as of that block) and one of its ENTRIES (bytes a till handed in) had landed in another
//     batch of either poster set as of that block;
//   - of two DIFFERENT public payloads of either set sharing an entry, in either order, the set of the later one
//     never placed it after a read of that set showed the earlier in a block, nor left its own post out once a read
//     did (the cases its reads could not see are counted apart, below): a payload is public once it was in a block
//     (landed, by us or a third party, or our own post mined and refused), the block kept or replaced, but for a
//     refusal counted apart below;
//   - no postFor of either set is ever mined refused, but for kinds counted apart: our copy's BadSeq after a third
//     party landed the same signed Post (root, seq and deadline) in that block's chain; a post expiring while its
//     set sent nothing for it from its cancel point on (down, or that broadcast lost each tick); a post a reorg put
//     back past its cancel point, mined before its set's next tick sent anything for it (SPEC 5.1);
//   - no window holds a batch of each set;
//   - no entry twice in the batches of one set (nor, as the turns also give, a till's entry in the batches of the two);
//   - no Post lands a place a batch of either set already carried, safe, when the operator first saw that Post;
//   - after a calm spell every entry is final in a batch of one of the sets (none buried by a stranger's batch), and
//     both queues are empty.
// And the tick loop, from what each set was seen to do:
//   - while a tick of a set runs, and from a tick of it that was cut to the next, no more than the deadline (and half
//     a second: a cut tick here ends at once) passes between the starts of two runs of the clock's step;
//   - a cut tick asks nothing of the chain and writes nothing to its journal from its cut to its end.
// A control swaps one rule for a rejected alternative; each must fail the oracle (property.test.ts).
// The runner lives here, out of the test glob, so one seed can be run again with a trace (`trace` below).

import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildBatch, chunkAddress, entryAt, toHex, type Bytes } from "../../src/index.ts";
import { RpcError, Stopped, SyncError, type BlockTag, type Clock, type PostersSync } from "../../src/chain/index.ts";
import { stoppedBy } from "../../src/chain/rpc.ts";
import { RPC_DEFAULTS } from "../src/chain.ts";
import { Engine, alarms, noAnswer, payloadIds, type ChainPort, type EngineConfig, type LaneState, type PostCall, type TickReport } from "../src/engine.ts";
import { SETTLE_MS, TICK_DEADLINE_SECONDS, runTick, type TickRun } from "../src/loop.ts";
import { DEFAULT_SCHEDULE, TILL_PLACES, makeBooking, type Booking } from "../src/schedule.ts";
import { Store, entryId } from "../src/store.ts";
import { mainHeldTurn, windowOf, type Turn } from "../src/turn.ts";
import { FakeChain, STRANGER, TILL, TILLS, type Refused } from "./fake-chain.ts";

type Hex = `0x${string}`;
/**
 * The fewest items of the till's booking an hour (up to twice as many): enough that a key is due a new batch while an
 * earlier one may still land, which rule 3 is for. At 30 a schedule never showed what breaking it costs.
 */
const BOOKED = 60;
const MAIN_KEYS = 3;
const STANDBY_KEYS = 2;
/** A set's first key on the chain: its view's operators and keys start there. */
const viewOf = (set: SetName) => (set === "main" ? 0 : MAIN_KEYS);
/**
 * The program's loop as main.ts runs it, by its defaults: the deadline, the time a cut tick has to end, and the time
 * between ticks. The schedule's steps stand in for the pause between ticks, but a tick that took that long, or was
 * cut, is followed at once, as there.
 */
const TICK_DEADLINE_MS = TICK_DEADLINE_SECONDS * 1000;
const TICK_MS = 5_000;
/** A request given up at its timeout, as RpcChain's transport gives it up: a read operator's, the send operator's. */
const READ_TIMEOUT_MS = RPC_DEFAULTS.readTimeoutMs;
const SEND_TIMEOUT_MS = RPC_DEFAULTS.sendTimeoutMs;
/**
 * The longest a set may go from the start of one run of the clock's step (a look at its cancels) to the start of the
 * next, while a tick of it runs or from a tick of it that was cut to the next: the deadline, which each look re-arms
 * before the step's own sends (so they fall inside it), then the cut tick's ending: the program allows SETTLE_MS, but
 * here a cut tick ends at once, so half a second is all the slack kept, tighter than the first part of loop.ts's
 * stepZeroBound, max(tick, deadline) + SETTLE_MS, the tick being the shorter. Not judged here: its last part, the
 * next step's own sends, and the pause after a tick that ended in time (the schedule's own pacing).
 */
const LOOK_BOUND_MS = TICK_DEADLINE_MS + 500;

/** One turn of the event loop: every promise a tick can settle without the clock has settled by then. */
const settle = () => new Promise<void>((resolve) => setImmediate(resolve));

/**
 * The schedule's clock, in ms: the chain's and the engines', and the one runTick's deadline and a hung operator's
 * requests wait on. Time moves only by `advance`, which wakes every wait due on the way at its own time, in order,
 * each run until it waits again; `onMove` hears each time it reaches before anything due then wakes.
 */
export class ModelClock implements Clock {
  private waits: { at: number; n: number; tag: string | null; wake: () => void }[] = [];
  private made = 0;
  onMove: ((t: number) => void) | null = null;
  constructor(public t: number) {}
  now(): number {
    return this.t;
  }
  sleep(ms: number, signal?: AbortSignal): Promise<void> {
    return this.wait(ms, signal, null);
  }
  /** A wait that `drop` can take away with its tag: a program gone, whose waits never end. */
  wait(ms: number, signal: AbortSignal | undefined, tag: string | null): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      if (signal?.aborted) return reject(stoppedBy(signal));
      const w = { at: this.t + Math.max(0, ms), n: this.made++, tag, wake: () => (signal?.removeEventListener("abort", onAbort), resolve()) };
      const onAbort = () => {
        this.waits = this.waits.filter((x) => x !== w);
        reject(stoppedBy(signal!));
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      this.waits.push(w);
    });
  }
  drop(tag: string): void {
    this.waits = this.waits.filter((w) => w.tag !== tag);
  }
  waiting(tag: string): boolean {
    return this.waits.some((w) => w.tag === tag);
  }
  async advance(ms: number): Promise<void> {
    const to = this.t + ms;
    for (;;) {
      const next = this.waits.reduce<(typeof this.waits)[number] | null>((a, w) => (a === null || w.at < a.at || (w.at === a.at && w.n < a.n) ? w : a), null);
      if (next === null || next.at > to) break;
      this.waits = this.waits.filter((w) => w !== next);
      this.t = Math.max(this.t, next.at);
      this.onMove?.(this.t);
      next.wake();
      await settle();
    }
    this.t = Math.max(this.t, to);
    this.onMove?.(this.t);
  }
}
const MARGIN = 30;
const configFor = (W: number): Omit<EngineConfig, "role" | "otherKeys"> => ({
  // Above the fee ceiling a base batch every second window, so a dear spell does not empty a short schedule.
  schedule: { ...DEFAULT_SCHEDULE, windowSeconds: W, hourlyWindows: 2 },
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  marginSeconds: MARGIN,
  freshnessSeconds: 10,
  stuckSeconds: 6,
  resendSeconds: 8,
  tills: TILLS,
  // Rate levels short enough for a schedule of some twenty windows to go up and come down again.
  levels: LEVELS,
});
const LEVELS = { targetWindows: 1, holdWindows: 3 };
/** A till that books and hands nothing in. */
const OTHER_TILL = "0x00000000000000000000000000000000000000bb" as const;

/**
 * Base mainnet, read once a minute at two public operators from 2026-12-16 (341 reads): how far the agreed safe and
 * finalised blocks (the lower of the two) trailed the agreed latest block, in seconds, at every fifth percentile.
 * Safe: p50 82, p95 104, max 117. Finalised: p50 1,232, p95 1,553.
 */
const BASE_SAFE_LAG = [56, 64, 67, 69, 71, 73, 76, 77, 79, 81, 82, 85, 87, 89, 91, 93, 94, 97, 100, 104, 117];
const BASE_FINAL_LAG = [861, 993, 1041, 1078, 1106, 1124, 1150, 1172, 1197, 1218, 1232, 1258, 1285, 1298, 1322, 1349, 1372, 1414, 1444, 1553, 2586];
/** The table's value at quantile u (0..1), between its points. */
const quantile = (table: readonly number[], u: number): number => {
  const x = u * (table.length - 1);
  const i = Math.min(table.length - 2, Math.floor(x));
  return table[i]! + (table[i + 1]! - table[i]!) * (x - i);
};

export interface Options {
  /**
   * "fast" (the default): 120 s windows, the safe block 0-4 blocks behind the head on half the steps (6.4 s on
   * average). "base": the real 600 s window, entries handed in a fifth as often a second, and the safe and finalised
   * heads moving as Base's do: in jumps, each to a lag from the low tenth of the measured ones, the next jump once the
   * lag reaches one from the high tenth, so the lag a read sees runs over the measured range.
   */
  profile?: "fast" | "base";
  /** Set false: no read ever fails and no view goes stale, to measure what normal running costs. */
  readFailures?: boolean;
  /** How often rate-limit spells start, as a scale of their rates (0, never); by default the seed's (rateScale). */
  rateLimits?: number;
  /** How often hung operator spells start, as a scale of their rate (0, never); by default 1. */
  hangs?: number;
  /** Set false: a put-back refusal (SPEC 5.1) fails like any other, to show the schedules reach one. */
  excusePutBacks?: boolean;
  /** Steps driven by hand in place of the seeded ones, before the calm spell and the oracle: an interleaving too rare to wait for. */
  scene?: (s: Scene) => Promise<void>;
}

export type Verdict = "placed" | "uncancelled" | "unseen" | "landedFirst" | "lostRace" | "bare";

/** A pair judged both ways (first shown together) takes the worse verdict: an entry placed, first. */
export function worstOf(verdicts: readonly Verdict[]): Verdict {
  const order: Verdict[] = ["placed", "uncancelled", "lostRace", "landedFirst", "bare", "unseen"];
  return order.find((v) => verdicts.includes(v))!;
}

/** What the judge of two public payloads sharing an entry reads: the schedule's chain and its own record. */
export interface JudgeInputs {
  setOfRoot: (root: Hex) => SetName;
  /** The tick that first signed each payload. */
  frozenIn: ReadonlyMap<Hex, number>;
  sightings: ReadonlyMap<SetName, ReadonlyMap<Hex, readonly Sighting[]>>;
  /** When a read of the set first showed the root in a block: its place in the chain's events, and the clock. */
  seenBy: (root: Hex, set: SetName) => { seal: number; t: number } | undefined;
  firstShownAt: (root: Hex) => number;
  inBlockAt: (root: Hex) => number;
  postsOf: (root: Hex) => readonly { key: number; nonce: number }[];
  cancelsSent: readonly { side: SetName; key: number; nonce: number; t: number }[];
  /** Told of every "bare" verdict, to check the poster's record of it. */
  bare: (set: SetName, earlier: Hex, later: Hex, frozenAt: number) => void;
}

/**
 * Judged by the set that made the later payload (SPEC 9): from what it was shown, by the boundary first, else by when
 * its reads first showed the earlier one in a block.
 */
export function judging(x: JudgeInputs): { judge: (earlier: Hex, later: Hex) => Verdict; worst: (a: Hex, b: Hex) => Verdict } {
  const judge = (earlier: Hex, later: Hex): Verdict => {
    const set = x.setOfRoot(later);
    const frozenAt = x.frozenIn.get(later);
    const bound = frozenAt === undefined ? null : boundary(x.setOfRoot(earlier) === set, x.sightings.get(set)?.get(earlier) ?? [], frozenAt);
    if (bound === "bare") x.bare(set, earlier, later, frozenAt!);
    if (bound !== null) return bound;
    const seen = x.seenBy(earlier, set);
    if (seen === undefined) return "unseen";
    if (seen.seal <= x.firstShownAt(later)) return "placed";
    if (x.inBlockAt(later) <= seen.seal) return "landedFirst";
    const posts = x.postsOf(later);
    return x.cancelsSent.some((c) => c.side === set && c.t <= seen.t && posts.some((p) => p.key === c.key && p.nonce === c.nonce)) ? "lostRace" : "uncancelled";
  };
  const worst = (a: Hex, b: Hex): Verdict => {
    const [sa, sb] = [x.firstShownAt(a), x.firstShownAt(b)];
    return worstOf(sa === sb ? [judge(a, b), judge(b, a)] : [sa < sb ? judge(a, b) : judge(b, a)]);
  };
  return { judge, worst };
}

/**
 * The scale of the rate-limit spells a seed runs at, in turn by seed: none (the schedules as they were without them,
 * so every control keeps its full power); 0.3, a stress still far above what was measured (two refusals an hour); 1, a
 * heavy one, where ticks cut short and filler-only ticks seldom reach a control's harm.
 */
export const rateScale = (seed: number): number => [0, 0.3, 1][seed % 3]!;

/** What a scene drives: the schedule's own chain, sets, rate limits and ticks. */
export interface Scene {
  chain: FakeChain;
  clock: { t: number };
  main: Side;
  standby: Side;
  limits: RateLimits;
  tick: (s: Side) => Promise<void>;
  /** Stops the set's program and starts it again from its journal. */
  restart: (s: Side) => Promise<void>;
  /** Hands a till's entry to both sets. */
  hand: (e: Bytes) => Hex;
  /** Ticks run so far: the index the next tick gets. */
  ticks: () => number;
  /** The tick that first signed each payload of either set. */
  frozenIn: ReadonlyMap<Hex, number>;
  madeBy: (root: Hex) => SetName | null;
  log: (s: string) => void;
}

/**
 * The rule each control breaks: "latest-main", the main's right read at the latest block;
 * "latest-both", both sets'; "no-gate", rule M's second deadline without its own batch read in the first
 * half; "stranger-settles", the main reading a stranger's key as the other set's, so its batches settle;
 * "refill", a dead batch signed again with new filler (the frozen payload); "never-cancel", no cancel ever sent (no
 * refusal on chain); "free-when-spent", a key free once its nonces are spent although a cancelled Post can still land
 * (rule 3); "step0-once", the clock's step as it was before it sent its cancels again (each cancel sent once, at its
 * margin); "no-clock-cancel", no clock's step at all; "bare-dropped", a batch of the other set a read shows without its
 * bytes left out of what the tick judges, as if not there (filler only while one is shown so; run in its own scene,
 * the seeded schedules seldom reach it); "unread-in-memory", the note of a batch shown without its bytes kept in memory
 * only, lost at a restart; "unread-quiet-when-gone", its alarm said only while a read still shows the batch (both in
 * the same scene). A take-apart without its gates is no control here: with entries
 * bound to every batch a read shows, no schedule reached a pair it would make (the unit tests hold those gates).
 * The tick loop's own, under a hung operator: "no-deadline", a tick never cut; "swallowed-cut", a cut that ends the
 * requests but that the tick takes for failed reads and runs on past (its own checks never see it); "tick-overlap",
 * the next tick started at the cut, before the cut one ended; "step0-skipped", the looks before the reads re-arm the
 * deadline and send nothing, so the clock's step runs only at a tick's start. A look that does not re-arm the deadline
 * and a request never given up, only cut, are no controls here: the first only cuts sooner, the second only waits for
 * the cut, and neither does harm these oracles see (the loop and transport tests pin both). "silent-alarm-dropped":
 * each tick's report handed back without the cancels its walks got no answer for, so no "cancel not sent" alarm.
 * "never-asks", the clock's step without its question which nonces are spent (run in its own scene).
 */
export type Control =
  | "none"
  | "latest-main"
  | "latest-both"
  | "no-gate"
  | "stranger-settles"
  | "refill"
  | "never-cancel"
  | "free-when-spent"
  | "step0-once"
  | "no-clock-cancel"
  | "bare-dropped"
  | "unread-in-memory"
  | "unread-quiet-when-gone"
  | "no-deadline"
  | "swallowed-cut"
  | "tick-overlap"
  | "step0-skipped"
  | "silent-alarm-dropped"
  // The clock's step sends a journaled cancel again without asking whether a reorg freed its nonce under a later post.
  | "never-asks"
  // Rate levels: one that comes down before its hold is over; one never written down before its batches.
  | "short-hold"
  | "level-unwritten";

/**
 * An operator hung for a spell, one set's own (`who`) or one both sets use: one of the two read operators, or the send
 * operator. Each of its calls (every one, or each at `share`) answers only at its timeout, or, `never`, not at all
 * until the tick is cut.
 */
export interface Hang {
  op: "read" | "send";
  who: SetName | "both";
  share: number;
  never: boolean;
  until: number;
}

/**
 * A set's requests with one of its operators hung, as RpcChain meets it. A read operator: the batches, a nonce at a
 * block and the receipts that free a key need both, so each fails once the hung one is given up; a receipt either may
 * show comes from the other then. The send operator: a simulation or a pending nonce fails; a send has no answer, and
 * reached the pool or not (each half the time), the operator shown its payload either way. Each request ends on the
 * signal it was given, as a request does. Only a tick's requests hang; the start-up's never do.
 */
export function hanging(
  port: ChainPort,
  chain: FakeChain,
  offset: number,
  clock: ModelClock,
  owner: string,
  now: { hang: () => Hang | null; tick: () => AbortSignal | null; sendHung: (raw: Hex) => void; sendWaited: () => void },
  draw: () => number,
  control: Control,
): ChainPort {
  const hung = (op: Hang["op"]): Hang | null => {
    const h = now.tick() ? now.hang() : null;
    return h && h.op === op && (h.share >= 1 || draw() < h.share) ? h : null;
  };
  const wait = async (h: Hang, signal: AbortSignal | undefined): Promise<void> => {
    stats.hungCalls++;
    if (h.op === "send") now.sendWaited();
    const ms = h.never ? Infinity : h.op === "read" ? READ_TIMEOUT_MS : SEND_TIMEOUT_MS;
    if (control !== "swallowed-cut") return clock.wait(ms, signal, owner);
    // The control: the cut ends the request, and a catch takes its Stopped for a failed read.
    return clock.wait(ms, now.tick() ?? undefined, owner).catch(() => {
      throw new Error("no answer: the request was ended");
    });
  };
  const timedOut = (method: string, ms: number = READ_TIMEOUT_MS) => new RpcError(`${method}: no answer within ${ms} ms`);
  return {
    ...port,
    nonce: async (k, at, signal) => {
      const h = hung(typeof at === "string" ? "send" : "read");
      if (!h) return port.nonce(k, at, signal);
      await wait(h, signal);
      throw timedOut("eth_getTransactionCount", h.op === "read" ? READ_TIMEOUT_MS : SEND_TIMEOUT_MS);
    },
    posters: async (tag, keys, from, fromBlock, opts) => {
      const h = hung("read");
      if (!h) return port.posters(tag, keys, from, fromBlock, opts);
      await wait(h, opts?.signal);
      throw new SyncError("rpc", `operator a: no answer within ${READ_TIMEOUT_MS} ms at ${tag}`);
    },
    mined: async (hashes, signal) => {
      const h = hung("read");
      if (!h) return port.mined(hashes, signal);
      await wait(h, signal);
      if (await port.mined(hashes, signal)) return true;
      throw timedOut("eth_getTransactionReceipt");
    },
    landedOwn: async (hashes, signal) => {
      const h = hung("read");
      if (!h) return port.landedOwn(hashes, signal);
      await wait(h, signal);
      throw timedOut("eth_getTransactionReceipt");
    },
    shows: async (at, signal) => {
      const h = hung("read");
      if (!h) return port.shows(at, signal);
      await wait(h, signal);
      throw timedOut("eth_getBlockByNumber");
    },
    simulate: async (k, call, at, gas, signal) => {
      const h = hung("send");
      if (!h) return port.simulate(k, call, at, gas, signal);
      chain["show"](offset + k, call);
      await wait(h, signal);
      throw timedOut("eth_call", SEND_TIMEOUT_MS);
    },
    broadcast: async (raw, signal) => {
      const h = hung("send");
      if (!h) return port.broadcast(raw, signal);
      // This send is as good as lost, and with it every lower nonce of its key, which a walk (highest first) does not
      // reach behind it. The tick's other keys lose nothing by it: their sends go at once and on their own.
      now.sendHung(raw);
      if (draw() < 0.5) await port.broadcast(raw, signal);
      else {
        const tx = chain["byRaw"].get(raw);
        if (tx?.call) chain["show"](tx.key, tx.call);
      }
      await wait(h, signal);
      return noAnswer(timedOut("eth_sendRawTransaction", SEND_TIMEOUT_MS).message);
    },
  };
}

type EngineClass = new (...a: ConstructorParameters<typeof Engine>) => Engine;

/** The clock's step before it sent its cancels again: a key's journaled cancels go only beside a newly due one. */
class StepZeroOnce extends Engine {
  protected override async clockCancels(report: TickReport): Promise<void> {
    const [store, chain, cfg] = [this["store"], this["chain"], this["cfg"]];
    const t = this["now"](null) + BigInt(cfg.marginSeconds);
    for (let k = 0; k < chain.keyCount; k++) {
      const lane = store.lane(k).filter((a) => store.batches.get(a.root)!.outcome === "open");
      const due = lane.filter((a) => a.cancel === null && t > a.deadline);
      if (due.length === 0) continue;
      const lowest = Math.min(...due.map((a) => a.nonce));
      const go = store.lane(k).filter((a) => a.nonce >= lowest && (a.cancel !== null || due.includes(a)));
      for (const a of go.sort((x, y) => y.nonce - x.nonce)) {
        if (a.cancel === null) {
          store.cancel(a, await chain.signCancel(k, a.nonce, this["cancelFees"](a.txs[a.txs.length - 1]!, 0n)));
          report.cancelled.push(a.root);
        }
        const answer = await chain.broadcast(a.cancel!.raw);
        if (!(answer === null || /nonce too low/i.test(answer))) break;
      }
    }
  }
}

/** The "cancel not sent" alarm suppressed: every tick hands back its report without the cancels it got no answer for. */
class SilentAlarmDropped extends Engine {
  override async tick(opts?: Parameters<Engine["tick"]>[0]): Promise<TickReport> {
    const report = await super.tick(opts);
    report.silentCancels = [];
    return report;
  }
}

/** The clock's step before it asked: its journaled cancels go again whatever stands behind them. */
class NeverAsks extends Engine {
  protected override liveBehindCancel(): null {
    return null;
  }
}

/** No clock's step: a post is cancelled only by a tick whose reads answer. */
class NoClockCancel extends Engine {
  protected override async clockCancels(): Promise<void> {}
}

/** The right to post read at the latest block instead of the safe one. */
class RightAtLatest extends Engine {
  protected override turnFor(_safe: PostersSync, lat: PostersSync): Turn | null {
    return super.turnFor(lat, lat);
  }
}

/** Rule M's second deadline whether or not a batch of its own was read in the window's first half. */
class NoGate extends Engine {
  protected override turnFor(safe: PostersSync, lat: PostersSync): Turn | null {
    const window = windowOf(this.rule, safe.block.time);
    return mainHeldTurn(this.rule, { blockTime: safe.block.time, mainBatchTimes: [window] }, lat.block.time);
  }
}

/** A key free for a new batch once every nonce of it is spent, a cancelled Post still able to land or not. */
class FreeWhenSpent extends Engine {
  protected override lane(k: number, spentAll: boolean, settled: ReadonlySet<Hex>): LaneState {
    const real = super.lane(k, spentAll, settled);
    if (spentAll && !real.free) stats.planted++;
    return { ...real, free: spentAll };
  }
}

/** A port that signs a batch again (a new deadline for a root already signed) with its filler places drawn anew. */
function refilling(port: ChainPort, real: (id: Hex) => boolean, rnd: (n: number) => Bytes): ChainPort {
  const first = new Map<Hex, bigint>();
  const again = new Map<string, PostCall>();
  return {
    ...port,
    signPostFor: async (k, nonce, call, fees) => {
      const root = toHex(chunkAddress(call.payload)) as Hex;
      const d = first.get(root);
      if (d === undefined) first.set(root, call.deadline);
      if (d === undefined || d === call.deadline) return port.signPostFor(k, nonce, call, fees);
      const id = `${root}:${call.deadline}`;
      let c = again.get(id);
      if (!c) {
        const payload = buildBatch(Array.from({ length: 25 }, (_, i) => entryAt(call.payload, i)).map((e) => (real(entryId(e)) ? e : rnd(160))));
        c = { payload, seq: call.seq, deadline: call.deadline, sig: await port.signPost(k, chunkAddress(payload), call.deadline, call.seq) };
        again.set(id, c);
      }
      return port.signPostFor(k, nonce, c, fees);
    },
  };
}

/** A port that answers every cancel's broadcast as taken and sends none. */
function cancelling(port: ChainPort, isCancel: (raw: Hex) => boolean): ChainPort {
  return { ...port, broadcast: async (raw) => (isCancel(raw) ? null : port.broadcast(raw)) };
}

/**
 * The operators' rate limits at a step: each call's chance of a refusal (a spell of "some"), every call ("all"), and a
 * payload's own chance (the logs and blocks a payload is read from are the heaviest requests, refused first).
 */
export interface RateLimits {
  some: number;
  all: boolean;
  payloads: number;
}

/**
 * A set's operators under rate limits, as the transport leaves them after its re-tries run out. A refused read,
 * nonce, receipt, base fee or simulation fails as the library fails it; a refused send is not taken, and has no
 * answer, as RpcChain says it. A read that is answered can still lack some payloads: the requests for them were refused, the records'
 * were not. A payload once given is kept, as RpcChain keeps it. A simulation or a send refused for the rate still
 * reached the operator, so its payload counts as shown. `seen` hears of every batch a read answered, with its bytes
 * or without; `refusedSend` of every send refused, for the record of what the schedule failed.
 */
export function rateLimited(
  port: ChainPort,
  chain: FakeChain,
  offset: number,
  limits: RateLimits,
  draw: () => number,
  hooks: { seen: (root: Hex, bytes: boolean, tag: BlockTag) => void; refusedSend: (tx: { key: number; nonce: number }) => void; isOwn: (root: Hex) => boolean },
  control: Control,
): ChainPort {
  const refused = (chance = limits.some) => {
    if (!limits.all && !(chance > 0 && draw() < chance)) return false;
    stats.rateLimited++;
    return true;
  };
  const no = (method: string) => new RpcError(`${method}: HTTP 429`, { rateLimited: true });
  const kept = new Set<Hex>();
  return {
    ...port,
    baseFee: async (...a) => {
      if (refused()) throw no("eth_getBlockByNumber");
      return port.baseFee(...a);
    },
    nonce: async (...a) => {
      if (refused()) throw no("eth_getTransactionCount");
      return port.nonce(...a);
    },
    posters: async (...a) => {
      const tag = a[0];
      if (refused()) throw new SyncError("rpc", `operator a: HTTP 429 at ${tag}`);
      const sync = await port.posters(...a);
      const posters = sync.posters.map((p) => ({
        ...p,
        batches: p.batches.flatMap((b) => {
          const root = toHex(b.root) as Hex;
          const bare = b.payload === null || (!kept.has(root) && refused(Math.max(limits.some, limits.payloads)));
          if (!bare) kept.add(root);
          if (bare) stats.barePayloads++;
          hooks.seen(root, !bare, tag);
          if (!bare) return [b];
          // The control: a batch shown without its bytes left out of what the tick judges (its final read aside, which
          // folds every record), as if it were not there.
          if (control === "bare-dropped" && tag !== "finalized" && !hooks.isOwn(root)) return [];
          return [{ ...b, payload: null }];
        }),
      }));
      return { ...sync, posters };
    },
    simulate: async (...a) => {
      if (!refused()) return port.simulate(...a);
      const [k, call] = a;
      chain["show"](offset + k, call);
      throw no("eth_call");
    },
    broadcast: async (...a) => {
      if (!refused()) return port.broadcast(...a);
      const tx = chain["byRaw"].get(a[0]);
      if (tx?.call) chain["show"](tx.key, tx.call);
      if (tx) hooks.refusedSend(tx);
      // As RpcChain says a send refused for the rate: no answer, so nothing known of what the operator did.
      return noAnswer(no("eth_sendRawTransaction").message);
    },
    mined: async (...a) => {
      if (refused()) throw no("eth_getTransactionReceipt");
      return port.mined(...a);
    },
    landedOwn: async (...a) => {
      if (refused()) throw no("eth_getTransactionReceipt");
      return port.landedOwn(...a);
    },
    shows: async (...a) => {
      if (refused()) throw no("eth_getBlockByNumber");
      return port.shows(...a);
    },
  };
}

/** After one tick of a set: the batches its store holds noted unread; whether its alarms said so (null: the tick threw). */
interface Evidence {
  tick: number;
  unread: Set<Hex>;
  alarmed: boolean | null;
}

/** One sighting of a batch by a set's read: the tick it was in (a restart's read between two: halfway), with its bytes or not. */
export interface Sighting {
  tick: number;
  bytes: boolean;
  /** The read's block tag: a batch the finalised read shows is final, and needs no note when shown without bytes. */
  tag?: BlockTag;
}

/**
 * How a set's reads up to the tick that froze its later payload (N) bound it to an earlier payload sharing an entry,
 * from the sightings of that earlier batch alone: "placed" when they did (the later payload is the set's doing),
 * "bare" for the one case no read could bind (SPEC 9: a batch of the other set every read up to N showed without its
 * bytes, none of tick N's reads showing it at all), null when no read up to N showed it, for the rule that judges
 * later sightings. A set's own batch binds from its root alone: its bytes are in its own record.
 */
export function boundary(own: boolean, sightings: readonly Sighting[], frozenAt: number): "placed" | "bare" | null {
  const upTo = sightings.filter((s) => s.tick <= frozenAt);
  if (upTo.length === 0) return null;
  if (own || upTo.some((s) => s.bytes || s.tick === frozenAt)) return "placed";
  return "bare";
}

/** mulberry32: a small seeded generator, so a failing schedule can be run again by its seed. */
function prng(seed: number) {
  let s = seed >>> 0;
  const next = () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    chance: (p: number) => next() < p,
    int: (n: number) => Math.floor(next() * n),
    bytes: (n: number) => Uint8Array.from({ length: n }, () => Math.floor(next() * 256)),
  };
}

export type SetName = "main" | "standby";

interface Shown {
  root: Hex;
  ids: Set<Hex>;
  poster: Hex;
  set: SetName;
}

export interface Side {
  name: SetName;
  port: ChainPort;
  dir: string;
  cfg: EngineConfig;
  store: Store;
  engine: Engine;
  alive: boolean;
  skipped: boolean;
  /** Its start-up was refused for the rate: it tries again before its next tick, and ticks only once started. */
  starting?: boolean;
  /** Its program's loop while in a tick (null between ticks), the signal of that tick, and the program's stop. */
  running: Promise<void> | null;
  signal: AbortSignal | null;
  stop: AbortController;
  /** The tick of it that was cut and has not yet ended (its index), if any. */
  cutOpen: number | null;
  /** The clock at its last look at the clock's cancels, while a look is owed within the bound; else null. */
  owed: number | null;
  /** In the clock's step now; since the last look, a hung send, and one the clock's step itself sent. */
  inLook: boolean;
  sendsHung: boolean;
  lookSendsHung: boolean;
  /** Its batches found dead since it last posted anything: they have had no turn to go out again in. */
  idleSince: Set<Hex>;
}

/**
 * Whether a refusal is our copy's BadSeq after a third party landed the same signed Post (root, seq and deadline) in
 * a block of the refused one's own chain: the one refusal no poster can prevent, and it shows nothing more.
 */
export function frontRunExcused(chain: FakeChain, x: Refused): boolean {
  return (
    x.reason === "BadSeq" &&
    x.hash !== null &&
    chain.thirdLanded.some((b) => b.root === x.root && b.seq === x.seq && b.deadline === x.deadline && b.hash !== null && chain.inChainOf(b.hash, x.hash!))
  );
}

/** The excuse as it was: any BadSeq of a root the third party ever landed first, whatever Post, whatever chain. */
export function frontRunExcusedByRoot(chain: FakeChain, x: Refused): boolean {
  return x.reason === "BadSeq" && chain.thirdLanded.some((b) => b.root === x.root && b.seal <= x.seal);
}

/**
 * A tick as the schedule ran it: its set, its clock, its place in the chain's event order, and what of its sending
 * the schedule failed: every broadcast, in an outage (`dropped`); single ones, by key and nonce (`lost`); and, by key,
 * the highest nonce a send of it hung at (`hung`), see `hungSend`.
 */
export interface TickRecord {
  side: SetName;
  t: number;
  order: number;
  dropped: boolean;
  lost: Set<string>;
  hung: Map<number, number>;
}

/**
 * A walk's send of a cancel as the schedule saw it, and whether it got no answer (null: not yet, or ended by a cut);
 * `out` once a later send of the upkeep's for the same nonce was taken.
 */
interface WalkSend {
  raw: Hex;
  nonce: number;
  silent: boolean | null;
  out: boolean;
  /** The key's question which nonces are spent got no answer since this send. */
  unknown: boolean;
  /** An earlier walk's send with no answer, below this one, that such a question holds back: still unsent. */
  held: WalkSend | null;
}

/**
 * A send of the tick that its operator held (hung): lost for its own key at that nonce and every nonce below it, as a
 * walk of cancels runs highest nonce first and stops at a send with no answer. Never for the tick's other keys: their
 * sends go at once and on their own, so a hung send on one costs another nothing (found in review).
 */
export function hungSend(record: TickRecord, tx: { key: number; nonce: number }): void {
  record.hung.set(tx.key, Math.max(record.hung.get(tx.key) ?? -1, tx.nonce));
}

/**
 * No tick of the set that `counts` and came before refusal x sent x's own key and nonce: each dropped it, lost it, or
 * (`withHung`) held a send of its key at that nonce or above.
 */
function silentFor(ticks: readonly TickRecord[], side: SetName, x: Refused, counts: (m: TickRecord) => boolean, withHung = true): boolean {
  const held = (m: TickRecord) => withHung && x.nonce !== null && (m.hung.get(x.key) ?? -1) >= x.nonce;
  return ticks.every((m) => m.side !== side || !counts(m) || m.order > x.order || m.dropped || m.lost.has(`${x.key}:${x.nonce}`) || held(m));
}

/** The first clock millisecond whose second, plus the margin, is past the deadline: where a cancel is due. */
const cancelPoint = (deadline: bigint, margin: bigint) => Number((deadline - margin + 1n) * 1000n);

/**
 * A post expiring while its set sent nothing for it from its cancel point on (down, or that broadcast lost or held each
 * tick); `withHung` false, the same without the held sends.
 */
export function unattended(ticks: readonly TickRecord[], side: SetName, x: Refused, margin: bigint, withHung = true): boolean {
  return x.reason === "Expired" && silentFor(ticks, side, x, (m) => m.t >= cancelPoint(x.deadline, margin), withHung);
}

/** The excuse as it was: every tick from the cancel point lost some broadcast, whichever. */
function unattendedByAnyLoss(ticks: readonly TickRecord[], side: SetName, x: Refused, margin: bigint): boolean {
  return x.reason === "Expired" && ticks.every((m) => m.side !== side || m.t < cancelPoint(x.deadline, margin) || m.order > x.order || m.dropped || m.lost.size > 0 || m.hung.size > 0);
}

/**
 * SPEC 5.1's case: a reorg put the landed post back in the pool past its cancel point (its cancel had been answered
 * "nonce too low"), and a block mined it before any tick of its set sent anything for it. Judged from the reorg's
 * record and the ticks' alone, in event order: a tick in the same clock millisecond before the reorg does not count.
 */
export function putBackLate(chain: FakeChain, ticks: readonly TickRecord[], side: SetName, x: Refused, margin: bigint): boolean {
  return (
    x.reason === "Expired" &&
    chain.putBack.some(
      (p) => p.key === x.key && p.nonce === x.nonce && p.root === x.root && p.order < x.order && p.at >= cancelPoint(x.deadline, margin) && silentFor(ticks, side, x, (m) => m.order > p.order),
    )
  );
}

export async function runSchedule(seed: number, steps: number, trace: ((line: string) => void) | null = null, control: Control = "none", opts: Options = {}): Promise<string[]> {
  const r = prng(seed);
  const problems: string[] = [];
  const dirs: string[] = [];
  const log = (s: string) => trace?.(s);
  const base = opts.profile === "base";
  const readsFail = opts.readFailures ?? true;
  const spells = opts.rateLimits ?? rateScale(seed);
  const W = base ? 600 : 120;
  const BASE = configFor(W);
  try {
    const clock = new ModelClock(1000 * W * 1000 + 1000);
    const chain = new FakeChain(MAIN_KEYS + STANDBY_KEYS, () => clock.t);
    const views = [chain.view(0, MAIN_KEYS), chain.view(MAIN_KEYS, STANDBY_KEYS)] as const;
    const setOf = new Map<string, SetName>([...views[0].addresses.map((a) => [a, "main"] as const), ...views[1].addresses.map((a) => [a, "standby"] as const)]);
    const rnd = (n: number) => r.bytes(n);
    /** The ids of every entry a till handed in. */
    const handed = new Set<Hex>();
    const bySide = new Map<SetName, Side>();
    /** The sides whose tick has not yet read anything: the clock's step, before any read. */
    const inStep0 = new Set<SetName>();
    /** Every cancel a set signed: its key, nonce and the clock. */
    const cancelsSent: { side: SetName; key: number; nonce: number; t: number }[] = [];
    // Rate limits draw from a generator of their own, so the rest of a schedule draws as it did without them.
    const limits: RateLimits = { some: 0, all: false, payloads: 0 };
    const rl = prng((seed * 2654435761 + 1) >>> 0);
    // Hung operators: spells drawn from a generator of their own too.
    const hg = prng((seed * 2246822519 + 3) >>> 0);
    // Rushes on every other seed, from a generator of their own; there the booking is another till's, whose places
    // carry nothing of the rush, so the level has to.
    const bu = prng((seed * 3266489917 + 5) >>> 0);
    const rushes = seed % 2 === 0;
    // Lost broadcasts, one draw a send, from a generator of their own: an engine that sends one more or one fewer
    // meets the same schedule otherwise.
    const ls = prng((seed * 1597334677 + 7) >>> 0);
    const hangScale = !readsFail ? 0 : (opts.hangs ?? 1);
    let hang: Hang | null = null;
    /**
     * Per set, the tick of it running (its index in `ticks`; between two, the index halfway), its record, and what of
     * its sending the schedule failed. A tick can wait on a hung request while the other set's run.
     */
    const now = new Map<SetName, { tick: number; lost: Set<string> | null; record: TickRecord | null; walks: Map<number, WalkSend> | null }>([
      ["main", { tick: -0.5, lost: null, record: null, walks: null }],
      ["standby", { tick: -0.5, lost: null, record: null, walks: null }],
    ]);
    /** Per set, every sighting of each batch by its reads; and the tick that first signed each payload of ours. */
    const sightings = new Map<SetName, Map<Hex, Sighting[]>>([
      ["main", new Map()],
      ["standby", new Map()],
    ]);
    const frozenIn = new Map<Hex, number>();
    /** Per set, after each of its ticks: the batches its store holds noted unread, and whether its alarms said so. */
    const evidence = new Map<SetName, Evidence[]>([
      ["main", []],
      ["standby", []],
    ]);
    const madeBy = (root: Hex): SetName | null => {
      const s = chain.shown.get(root);
      return s === undefined ? null : (setOf.get(chain.addresses[s.key]!) ?? null);
    };
    const limited = (v: ChainPort, name: SetName) =>
      rateLimited(
        v,
        chain,
        viewOf(name),
        limits,
        rl.next,
        {
          seen: (root, bytes, tag) => {
            const of = sightings.get(name)!;
            of.set(root, [...(of.get(root) ?? []), { tick: now.get(name)!.tick, bytes, tag }]);
          },
          refusedSend: (tx) => now.get(name)!.lost?.add(`${tx.key}:${tx.nonce}`),
          isOwn: (root) => madeBy(root) === name,
        },
        control,
      );
    const hungFor = (name: SetName) => ({
      hang: () => (hang !== null && (hang.who === "both" || hang.who === name) ? hang : null),
      tick: () => bySide.get(name)?.signal ?? null,
      sendHung: (raw: Hex) => {
        const record = now.get(name)!.record;
        const tx = chain.txOf(raw);
        if (record && tx) hungSend(record, tx);
      },
      sendWaited: () => {
        stats.hungSends++;
        const s = bySide.get(name);
        if (!s) return;
        s.sendsHung = true;
        if (s.inLook) {
          s.lookSendsHung = true;
          stats.stepZeroHungSends++;
        }
      },
    });
    const [mainPort, standbyPort] = views.map((view, i) => {
      const name = i === 0 ? "main" : "standby";
      const v = limited(hanging(view, chain, viewOf(name), clock, name, hungFor(name), hg.next, control), name);
      const port = watching(control === "refill" ? refilling(v, (id) => handed.has(id), rnd) : control === "never-cancel" ? cancelling(v, (raw) => chain.isCancel(raw)) : v, name);
      return cutWatched(port, name);
    }) as [ChainPort, ChainPort];
    /** Every request and journal write of a set while a tick of it is cut and not yet ended: a cut tick does none. */
    const afterCut = (name: SetName, what: string) => {
      const s = bySide.get(name);
      if (!s || s.cutOpen === null || cutReported.has(s.cutOpen)) return;
      cutReported.add(s.cutOpen);
      problems.push(`seed ${seed}: ${name} ${what} after its tick ${s.cutOpen} was cut, before that tick ended`);
    };
    const cutReported = new Set<number>();
    function cutWatched(port: ChainPort, name: SetName): ChainPort {
      const ask =
        <A extends unknown[], R>(what: string, f: (...a: A) => R) =>
        (...a: A): R => {
          afterCut(name, `asked the chain (${what})`);
          return f(...a);
        };
      return {
        ...port,
        baseFee: ask("baseFee", port.baseFee),
        nonce: ask("nonce", port.nonce),
        posters: ask("posters", port.posters),
        signPost: ask("signPost", port.signPost),
        signPostFor: ask("signPostFor", port.signPostFor),
        signCancel: ask("signCancel", port.signCancel),
        simulate: ask("simulate", port.simulate),
        broadcast: ask("broadcast", port.broadcast),
        mined: ask("mined", port.mined),
        landedOwn: ask("landedOwn", port.landedOwn),
        shows: ask("shows", port.shows),
      };
    }
    /** The store's every journal write passes the same check. */
    const writesWatched = (s: Side) => {
      const store = s.store as unknown as { write: (rec: unknown) => void };
      const write = store.write.bind(store);
      store.write = (rec) => {
        afterCut(s.name, "wrote its journal");
        write(rec);
      };
      if (control === "level-unwritten") s.store.setLevel = (l) => void (s.store.level = l);
    };
    /**
     * Counts the cancels the clock's step signs for a post not itself past its margin (every later post of a key with
     * a due one), and of those the ones not needed: every post of the key from the lowest due one up to it landed by
     * our own transaction in the chain as it stands, and its own not yet mined, so it was live and nothing doomed it.
     */
    function watching(port: ChainPort, name: SetName): ChainPort {
      return {
        ...port,
        posters: (...a) => {
          inStep0.delete(name);
          return port.posters(...a);
        },
        signPost: (k, root, deadline, seq) => {
          const r = toHex(root) as Hex;
          if (!frozenIn.has(r)) frozenIn.set(r, now.get(name)!.tick);
          return port.signPost(k, root, deadline, seq);
        },
        broadcast: (raw, signal) => {
          // An outage that began while a tick waited on a hung request drops its later sends: each lost, as one alone.
          const tx = chain["byRaw"].get(raw);
          if (chain.dropBroadcasts && tx) now.get(name)!.lost?.add(`${tx.key}:${tx.nonce}`);
          const answer = port.broadcast(raw, signal);
          // A send of a cancel in a walk (the looks, or the cancels at the read): each key's last is the one its walk
          // ended on. The upkeep's sends are no walk's, and come after every walk of the tick: one taken for the nonce
          // the key's walk ended on puts that cancel out. Its answer is read beside the tick, never in its way: the
          // tick awaits the very promise returned, so the schedule runs as it did without this record.
          const walks = now.get(name)!.walks;
          const s = bySide.get(name);
          const silent = (a: string | null) => a !== null && a.startsWith(noAnswer(""));
          if (walks && s && tx?.kind === "cancel" && (s.inLook || s.engine["stepName"] === "cancelling at the read")) {
            const was = walks.get(tx.key - viewOf(name));
            const held = was?.held ?? (was?.unknown && was.silent ? was : null);
            const send: WalkSend = { raw, nonce: tx.nonce, silent: null, out: false, unknown: false, held: held && held.nonce < tx.nonce ? held : null };
            walks.set(tx.key - viewOf(name), send);
            answer.then(
              (a) => void (send.silent = silent(a)),
              () => {},
            );
          } else if (walks && s && tx?.kind === "cancel" && s.engine["stepName"] === "the upkeep") {
            const last = walks.get(tx.key - viewOf(name));
            const walked = [last, last?.held].find((w) => w?.nonce === tx.nonce);
            answer.then(
              (a) => void (walked && (a === null || (!silent(a) && /nonce too low/i.test(a))) && (walked.out = true)),
              () => {},
            );
          }
          return answer;
        },
        nonce: (k, at, signal) => {
          const answer = port.nonce(k, at, signal);
          const walks = now.get(name)!.walks;
          if (at !== "latest" || !walks) return answer;
          // Answered, a send with no answer at a nonce it says is spent owes nothing; not, that send stays unsent.
          answer.then(
            (next) => {
              const w = walks.get(k);
              if (w && w.nonce < next) walks.delete(k);
              else if (w) Object.assign(w, { unknown: false, held: null });
            },
            () => {
              const w = walks.get(k);
              if (w) w.unknown = true;
            },
          );
          return answer;
        },
        signCancel: async (k, nonce, fees) => {
          cancelsSent.push({ side: name, key: viewOf(name) + k, nonce, t: clock.t });
          const side = bySide.get(name);
          if (side && inStep0.has(name)) {
            const t = BigInt(Math.floor(clock.t / 1000)) + BigInt(MARGIN);
            const lane = side.store.lane(k);
            const due = (x: (typeof lane)[number]) => x.cancel === null && t > x.deadline && side.store.batches.get(x.root)!.outcome === "open";
            const a = lane.find((x) => x.nonce === nonce)!;
            if (!due(a)) {
              stats.laterCancels++;
              const lowest = Math.min(...lane.filter(due).map((x) => x.nonce));
              const below = lane.filter((x) => x.nonce >= lowest && x.nonce < nonce);
              const hashes = (x: (typeof lane)[number]) => x.txs.map((tx) => tx.hash);
              let landed = below.length > 0;
              for (const x of below) landed &&= await chain.landedOwn(hashes(x));
              if (landed && !(await chain.mined(hashes(a)))) {
                stats.laterCancelsUnneeded++;
                log(`  ${name} key ${k}: the clock's step cancels live post ${nonce}, every post below it to ${lowest} landed`);
              }
            }
          } else if (side) {
            const a = side.store.lane(k).find((x) => x.nonce === nonce);
            const x = a && side.store.batches.get(a.root);
            const t = BigInt(Math.floor(clock.t / 1000)) + BigInt(MARGIN);
            if (a && x && a.cancel === null && x.elsewhere !== null && t <= a.deadline) {
              stats.carriedCancels++;
              log(`  ${name} key ${k}: cancels post ${nonce} of ${short(x.root)} before its margin, an entry of it shown in another batch`);
            }
          }
          return port.signCancel(k, nonce, fees);
        },
      };
    }
    const engineFor = (name: SetName, store: Store, port: ChainPort, cfg: EngineConfig): Engine => {
      const K =
        control === "latest-both" || (control === "latest-main" && name === "main")
          ? RightAtLatest
          : control === "no-gate" && name === "main"
            ? NoGate
            : control === "free-when-spent"
              ? FreeWhenSpent
              : control === "step0-once"
                ? StepZeroOnce
                : control === "no-clock-cancel"
                  ? NoClockCancel
                  : control === "silent-alarm-dropped"
                    ? SilentAlarmDropped
                    : control === "never-asks"
                      ? NeverAsks
                      : Engine;
      // Every engine tells the schedule when its clock's step runs; the control's looks below that send nothing.
      const Told = class extends (K as EngineClass) {
        protected override async clockCancels(report: TickReport, again = false): Promise<void> {
          const s = bySide.get(name)!;
          looked(s);
          s.inLook = true;
          try {
            return await super.clockCancels(report, again);
          } finally {
            s.inLook = false;
          }
        }
        protected override liveBehindCancel(k: number, from: number, lowest: number): { first: number; last: number } | null {
          const live = super.liveBehindCancel(k, from, lowest);
          // From nonce 0 before the question, from its answer after it (an answer of 0 is counted as another question).
          if (live && from === 0) stats.spentAsked++;
          else if (live) stats.doomedFound++;
          return live;
        }
      };
      const L =
        control === "step0-skipped"
          ? class extends Told {
              protected override async clockCancels(report: TickReport, again = false): Promise<void> {
                if (!again) return super.clockCancels(report, again);
              }
            }
          : Told;
      return new L(store, port, cfg, () => clock.t, rnd);
    };
    /** A look at the clock's cancels: none owed later than the bound since the last. */
    const looked = (s: Side) => {
      lookDue(s, clock.t);
      Object.assign(s, { owed: clock.t, sendsHung: false, lookSendsHung: false });
    };
    const lookLate = new Set<SetName>();
    /** The time since the set's last look, at `t`: within the bound, and the widest seen. */
    const lookDue = (s: Side, t: number) => {
      if (s.owed === null) return;
      const gap = t - s.owed;
      stats.lookGap = Math.max(stats.lookGap, gap);
      if (s.sendsHung) stats.lookGapHungSends = Math.max(stats.lookGapHungSends, gap);
      if (s.lookSendsHung) stats.lookGapStepZeroHungSends = Math.max(stats.lookGapStepZeroHungSends, gap);
      if (gap <= LOOK_BOUND_MS || lookLate.has(s.name)) return;
      lookLate.add(s.name);
      problems.push(
        `seed ${seed}: ${s.name} went ${gap / 1000} s without a look at the clock's cancels while a tick of it ran or after one was cut (bound ${LOOK_BOUND_MS / 1000} s)`,
      );
    };
    clock.onMove = (t) => {
      for (const s of bySide.values()) lookDue(s, t);
    };
    const make = (name: SetName, port: ChainPort, otherKeys: readonly Hex[]): Side => {
      const dir = mkdtempSync(join(tmpdir(), "rp-prop-"));
      dirs.push(dir);
      const extra = control === "stranger-settles" && name === "main" ? [toHex(STRANGER) as Hex] : [];
      const cfg: EngineConfig = { ...BASE, role: name, otherKeys: [...otherKeys, ...extra], ...(control === "short-hold" ? { levels: { ...LEVELS, holdWindows: 1 } } : {}) };
      const store = Store.open(dir);
      const s: Side = { name, port, dir, cfg, store, engine: engineFor(name, store, port, cfg), alive: true, skipped: false, running: null, signal: null, stop: new AbortController(), cutOpen: null, owed: null, inLook: false, sendsHung: false, lookSendsHung: false, idleSince: new Set() };
      writesWatched(s);
      return s;
    };
    const main = make("main", mainPort, standbyPort.addresses);
    const standby = make("standby", standbyPort, mainPort.addresses);
    const sides = [main, standby];
    for (const s of sides) bySide.set(s.name, s);
    for (const s of sides) await s.engine.init();
    // A till's booking, with both sets, on sale a minute in: its items through the hour give a window more than one
    // batch, so a key can be due a new batch while a cancelled Post of it can still land.
    const start = Math.floor(clock.t / 1000) + 60;
    const booking = makeBooking(start - 3600, start, TILL_PLACES * (BOOKED + r.int(BOOKED)), rushes ? OTHER_TILL : TILL, "a", 1) as Booking;
    for (const s of sides) s.store.addBooking(booking, clock.t);
    /** Stops the set's program wherever it is: a tick in flight is cut, and whatever of it does not end is gone. */
    const halt = async (s: Side, why: string) => {
      s.stop.abort(new Stopped(why));
      await settle();
      clock.drop(s.name);
      Object.assign(s, { running: null, signal: null, cutOpen: null, owed: null, inLook: false, stop: new AbortController() });
    };
    const restart = async (s: Side) => {
      await halt(s, "restart");
      s.store.close();
      s.store = Store.open(s.dir);
      writesWatched(s);
      if (control === "unread-in-memory") s.store.unread.clear();
      s.engine = engineFor(s.name, s.store, s.port, s.cfg);
      await startUp(s);
    };
    /** A start-up refused for the rate is tried again when the set's next tick comes, as the program tries again. */
    const startUp = async (s: Side) => {
      try {
        await s.engine.init();
        s.starting = false;
      } catch (e) {
        s.starting = e instanceof RpcError && e.rateLimited;
        if (s.starting) log(`  ${s.name} start-up refused for the rate: ${(e as Error).message}`);
        else problems.push(`seed ${seed}: ${s.name} restart refused ${(e as Error).message}`);
      }
    };
    const added: Bytes[] = [];
    /** The ids of filler places handed to an open inbox. */
    const inboxed = new Set<Hex>();

    // The privacy oracle, run the moment the operator is first shown a payload, within the set that showed it.
    const shown: Shown[] = [];
    chain.onFirstShown = (root, payload, key) => {
      const poster = chain.addresses[key]!;
      const set = setOf.get(poster)!;
      const ids = new Set(payloadIds(payload));
      const safe = chain.asOf("safe");
      for (const p of shown) {
        // A place handed to an open inbox is whoever handed it's entry, a filler place they saw included: shared, it
        // shows nothing of which places were entries. Were it taken in while its batch could still go out again, the
        // two would land in one set's batches, which is judged below.
        if (p.set !== set || ![...p.ids].some((id) => ids.has(id) && !inboxed.has(id))) continue;
        const deadlines = chain.shown.get(p.root)!.deadlines;
        const dead = deadlines.every((d) => d < safe.block.time) && !safe.batches.some((b) => toHex(b.root) === p.root && toHex(b.poster) === p.poster);
        // One of its ENTRIES (bytes a till handed in), never a filler place: anyone who saw it can hand one of those in.
        const elsewhere = safe.batches.some((b) => toHex(b.root) !== p.root && setOf.has(toHex(b.poster)) && payloadIds(b.payload).some((id) => p.ids.has(id) && handed.has(id)));
        if (!dead || !elsewhere) problems.push(`seed ${seed}: ${set} ${root} shares a place with ${p.root} (dead ${dead}, landed elsewhere ${elsewhere})`);
        else stats.sharedPairs++;
      }
      shown.push({ root: root as Hex, ids, poster, set });
    };

    const short = (h: string) => h.slice(2, 8);
    // The schedule's own record of every tick: when it ran, its place among the chain's refusals and put-backs, and
    // which of its broadcasts the schedule made fail (all, in an outage; or one, by key and nonce). The excused
    // refusals are judged from this alone, never from what an engine reports.
    const ticks: TickRecord[] = [];
    /** The share of broadcasts lost one at a time: 1%, half during a long spell. */
    let loseRate = 0.01;
    chain.lose = (tx) => {
      if (!ls.chance(loseRate)) return null;
      now.get(tx.key < MAIN_KEYS ? "main" : "standby")!.lost?.add(`${tx.key}:${tx.nonce}`);
      stats.lostBroadcasts++;
      return "connection reset";
    };
    /**
     * main.ts's loop for a set, on the schedule's clock: a tick at a time under runTick with the deadline as built, the
     * next only once the last has ended; one that was cut, or took a whole tick, followed at once. The steps stand in
     * for the pause between ticks, so a set's turn can find its loop still in a tick that waits on a hung request.
     */
    const loop = async (s: Side): Promise<void> => {
      for (;;) {
        const run = await oneTick(s);
        if (!s.alive || s.stop.signal.aborted) return;
        // The control started the next one at the cut.
        if (control === "tick-overlap" && run.cut) return;
        if (!run.cut && run.ms < TICK_MS) return;
        stats.followed++;
      }
    };
    const launch = (s: Side) => {
      const p: Promise<void> = loop(s).finally(() => {
        if (s.running === p) s.running = null;
      });
      s.running = p;
    };
    /** A cut tick that has not ended in time: the program exits, and starts again from its journal at once. */
    const stuck = (s: Side) => {
      stats.stuck++;
      log(`  ${s.name}: a cut tick did not end within ${SETTLE_MS} ms: the program exits and starts again from its journal`);
      clock.drop(s.name);
      Object.assign(s, { running: null, signal: null, cutOpen: null });
      void restart(s).then(() => {
        if (s.alive && !s.starting && !s.running) launch(s);
      });
    };
    /**
     * A completed tick's "cancel not sent" alarms, from the schedule's own record of its sends: one for each key whose
     * last send in a walk got no answer, naming that cancel's post (a later walk of the key always sends again, so the
     * last send says how the last walk ended, but for one it held back: `held`), unless the upkeep's send of a cancel at
     * that nonce was taken after it, or the operator said since that the nonce is spent; none for any other key. The post is found by the nonce, as an upkeep's re-price replaces the cancel journaled.
     * A bug found in review lived where the model hung sends and judged no alarm.
     */
    const unalarmed = new Set<SetName>();
    const silentAlarms = (s: Side, index: number, walks: ReadonlyMap<number, WalkSend>, said: readonly string[]) => {
      const unsent = [...walks].map(([k, w]) => [k, w.silent === true ? w : w.held] as const).filter((x): x is readonly [number, WalkSend] => x[1] !== null);
      stats.silentOutInUpkeep += unsent.filter(([, w]) => w.out).length;
      const owed = unsent.filter(([, w]) => !w.out).map(([k, w]) => s.store.lane(k).find((a) => a.nonce === w.nonce));
      stats.silentWalks += owed.length;
      const lines = said.filter((l) => l.startsWith("cancel not sent:"));
      const missing = owed.filter((a) => !a || !lines.some((l) => l.includes(`of ${a.root} (deadline ${a.deadline})`))).length;
      if ((missing === 0 && lines.length === owed.length) || unalarmed.has(s.name)) return;
      unalarmed.add(s.name);
      problems.push(
        missing > 0
          ? `seed ${seed}: ${s.name} tick ${index}: ${missing} of its ${owed.length} walks that ended on a cancel the send operator gave no answer for got no "cancel not sent" alarm`
          : `seed ${seed}: ${s.name} tick ${index}: ${lines.length} "cancel not sent" alarms for ${owed.length} walks that ended on a send with no answer`,
      );
    };
    const oneTick = async (s: Side): Promise<TickRun<TickReport>> => {
      const record: TickRecord = { side: s.name, t: clock.t, order: chain.nextEvent(), dropped: chain.dropBroadcasts, lost: new Set(), hung: new Map() };
      ticks.push(record);
      const index = ticks.length - 1;
      const at = now.get(s.name)!;
      const walks = new Map<number, WalkSend>();
      Object.assign(at, { tick: index, lost: record.lost, record, walks });
      inStep0.add(s.name);
      const kept: Evidence = { tick: index, unread: new Set(), alarmed: null };
      const engine = s.engine;
      let mine: AbortSignal | null = null;
      const run = await runTick(
        (h) => {
          s.signal = mine = h.signal;
          h.signal.addEventListener(
            "abort",
            () => {
              s.cutOpen = index;
              // The control: the next tick started at the cut, the cut one not yet ended.
              if (control === "tick-overlap" && s.alive && !s.stop.signal.aborted) {
                stats.followed++;
                launch(s);
              }
            },
            { once: true },
          );
          // The control: the engine never told of the cut, so it runs on.
          if (control === "swallowed-cut") return engine.tick({ signal: new AbortController().signal, onLook: h.onLook });
          return engine.tick(h);
        },
        s.stop.signal,
        { deadlineMs: control === "no-deadline" ? Infinity : TICK_DEADLINE_MS, settleMs: SETTLE_MS, onStuck: () => stuck(s), clock },
      );
      if (s.cutOpen === index) s.cutOpen = null;
      if (s.signal === mine) s.signal = null;
      if (run.cut) stats.cuts += s.stop.signal.aborted ? 0 : 1;
      else {
        // Ended in time or not: the look owed is the next tick's, at its start.
        lookDue(s, clock.t);
        s.owed = null;
      }
      try {
        if (run.error !== undefined) throw run.error;
        const rep = run.result!;
        const said = control === "unread-quiet-when-gone" && rep.unread.gone === rep.unread.count ? alarms(rep).filter((l) => !l.startsWith("unread:")) : alarms(rep);
        kept.alarmed = said.some((l) => l.startsWith("unread:"));
        // The control "step0-once" stands in its own clock's step, which keeps no such record: not judged by it.
        if (control !== "step0-once") silentAlarms(s, index, walks, said);
        if (rep.turn) stats.turns[s.name]++;
        for (const root of rep.dead) s.idleSince.add(root);
        if (rep.posted.length || rep.resigned.length) s.idleSince.clear();
        if (rep.failed.length) stats.readFailures++;
        stats.requeued += rep.requeued.length;
        stats.retired += rep.retired.length;
        if (trace) {
          const parts = (["posted", "resigned", "raised", "cancelled", "dead", "requeued", "retired"] as const)
            .filter((k) => rep[k].length)
            .map((k) => `${k} ${rep[k].map((x) => (x.startsWith("0x") ? short(x) : x)).join(",")}`);
          const turn = rep.turn ? ` turn ${rep.turn.window / BigInt(W)}..${rep.turn.deadline % BigInt(W)}` : "";
          if (parts.length || rep.vetoed || rep.filler || rep.behind.length || rep.failed.length) {
            log(
              `  ${s.name}${turn}: ${parts.join("; ")}${rep.vetoed ? " VETO" : ""}${rep.filler ? " filler" : ""}${rep.behind.length ? ` behind ${rep.behind}` : ""}${rep.failed.length ? ` failed ${rep.failed.join(" | ")}` : ""}`,
            );
          }
        }
      } catch (e) {
        // Judged by what it leads to, not by itself.
        stats.threw++;
        log(`  ${s.name} tick ${index} ${run.cut ? "cut" : "threw"} after ${run.ms} ms: ${(e as Error).message}`);
      } finally {
        // The store on every tick, the alarm only where the tick gave a report.
        kept.unread = new Set(s.store.unread);
        evidence.get(s.name)!.push(kept);
        if (at.tick === index) Object.assign(at, { tick: ticks.length - 0.5, lost: null, record: null, walks: null });
        inStep0.delete(s.name);
      }
      return run;
    };
    /**
     * The set's turn: its loop ticks unless it is still in a tick (main.ts awaits it). A tick runs until it ends or
     * waits on the clock for a hung request, and the schedule goes on meanwhile.
     */
    const tick = async (s: Side) => {
      if (s.running) {
        stats.busyTurns++;
        return;
      }
      if (s.starting) await startUp(s);
      if (s.starting) return;
      launch(s);
      await settle();
      if (s.running && !clock.waiting(s.name)) problems.push(`seed ${seed}: ${s.name}'s tick waits on something other than the schedule's clock`);
    };
    /** A set killed: its program stopped, a tick in flight cut. */
    const kill = async (s: Side) => {
      s.alive = false;
      await halt(s, "killed");
    };
    const refusedBefore = { n: 0 };
    let outageUntil = 0;
    const mainKeys = Array.from({ length: MAIN_KEYS }, (_, k) => k);
    /** A till whose link to the standby is down: what it hands in meanwhile reaches the main alone. */
    let standbyLinkDown = false;
    /**
     * A long spell: reads failing (one set's operators, or every operator) until readsBackAt, longer than the margin,
     * with half of sends lost and pools dropping what they hold; posts, a third party's too, left out of blocks until
     * postsBackAt, which may come first, so a post can be mined while its poster still cannot read.
     */
    let spell: { readsBackAt: number; postsBackAt: number; who: "both" | SetName } | null = null;
    /** Base profile: the lag at which the safe and finalised heads next jump. */
    let safeJumpAt = 0n;
    let finalJumpAt = 0n;

    const hand = (e: Bytes) => {
      const id = entryId(e);
      handed.add(id);
      if (main.store.add(e, TILL, clock.t) === "stored") added.push(e);
      standby.store.add(e, TILL, clock.t);
      return id;
    };
    if (opts.scene) await opts.scene({ chain, clock, main, standby, limits, tick, restart, hand, ticks: () => ticks.length, frozenIn, madeBy, log });
    else for (let s = 0; s < steps && problems.length === 0; s++) {
      await clock.advance((1 + r.int(4)) * 1000);
      if (trace) {
        log(`step ${s} t=${clock.t / 1000} head=${chain.latestBlock}@${chain.asOf("latest").block.time} safe=${chain.safeBlock}@${chain.asOf("safe").block.time} pool=${chain.pending()}`);
        for (const x of chain.refused.slice(refusedBefore.n)) log(`  REFUSED ${x.reason} key ${x.key} nonce ${x.nonce} ${short(x.root)} at ${x.time} deadline ${x.deadline}`);
        refusedBefore.n = chain.refused.length;
      }
      // A rush, now and then: more at once than a window's own batch carries.
      if (bu.chance(rushes ? 0.006 : 0)) {
        const n = 60 + bu.int(200);
        log(`  a rush: ${n} entries`);
        for (let k = 0; k < n; k++) {
          const e = bu.bytes(160);
          handed.add(entryId(e));
          if (main.store.add(e, TILL, clock.t) === "stored") added.push(e);
          if (!standbyLinkDown) standby.store.add(e, TILL, clock.t);
        }
      }
      if (r.chance(standbyLinkDown ? 0.1 : 0.02)) log(`  till link to the standby down ${(standbyLinkDown = !standbyLinkDown)}`);
      if (r.chance(base ? 0.06 : 0.3)) for (let k = r.int(4); k > 0; k--) {
        const e = r.bytes(160);
        handed.add(entryId(e));
        if (main.store.add(e, TILL, clock.t) === "stored") added.push(e);
        if (!standbyLinkDown) standby.store.add(e, TILL, clock.t);
      }
      if (spell) {
        if (spell.readsBackAt <= clock.t && spell.readsBackAt > 0) {
          chain.failReads.clear();
          chain.blind.clear();
          loseRate = 0.01;
          spell.readsBackAt = 0;
          log(`  long spell: reads back`);
        }
        if (spell.postsBackAt <= clock.t && spell.postsBackAt > 0) {
          chain.censorPosts = false;
          spell.postsBackAt = 0;
          log(`  long spell: posts back`);
        }
        if (spell.readsBackAt === 0 && spell.postsBackAt === 0) spell = null;
        else if (spell.readsBackAt > 0 && r.chance(0.05)) {
          const pool = chain.pooledAll();
          if (pool.length) {
            const x = pool[r.int(pool.length)]!;
            chain.forget(x.hash);
            log(`  long spell: the pool drops ${x.kind} ${short(x.hash)}`);
          }
        }
      }
      // Faults come in spells: rare to start, short once started.
      if (!spell && r.chance(chain.censorPosts ? 0.1 : 0.01)) log(`  stuck ${(chain.censorPosts = !chain.censorPosts)}`);
      // A stuck main: its posts stay in the pool, the standby's land.
      const mainStuck = chain.censorKeys.size > 0;
      if (r.chance(mainStuck ? 0.08 : 0.02)) {
        for (const k of mainKeys) mainStuck ? chain.censorKeys.delete(k) : chain.censorKeys.add(k);
        log(`  main stuck ${!mainStuck}`);
      }
      // A killed main: no ticks until it comes back, from its journal. A post of its own still pending past its
      // margin then has no one to cancel it.
      if (r.chance(main.alive ? 0.005 : 0.05)) {
        if (main.alive) await kill(main);
        else {
          main.alive = true;
          await restart(main);
        }
        log(`  main alive ${main.alive}`);
      }
      // A send outage: every broadcast lost, for up to 4 s. The margin (30 s) is the poster's whole budget for a
      // cancel to reach a block: two tick gaps (14 s), an outage, a block's latency (3 s). More than that can end in
      // a refusal with any poster: outside normal running, and reported as such.
      if (chain.dropBroadcasts && clock.t >= outageUntil) log(`  outage over ${(chain.dropBroadcasts = false)}`);
      if (!chain.dropBroadcasts && r.chance(0.04)) {
        chain.dropBroadcasts = true;
        outageUntil = clock.t + (1 + r.int(4)) * 1000;
        log(`  send outage until ${outageUntil / 1000}`);
      }
      if (r.chance(chain.simulateFails ? 0.1 : 0.01)) log(`  simulate fails ${(chain.simulateFails = !chain.simulateFails)}`);
      if (r.chance(chain.baseFeeWei === 5_000_000n ? 0.02 : 0.08)) log(`  base fee ${(chain.baseFeeWei = chain.baseFeeWei === 5_000_000n ? 80_000_000n : 5_000_000n)}`);
      // Rate limits: spells where each call is refused on its own, rare to start and short once started; now and then a
      // step where every call is. Started at these rates times the seed's scale (rateScale).
      if (readsFail) {
        if (limits.all) log(`  rate limited: every call, over ${(limits.all = false)}`);
        else if (rl.chance(0.01 * spells)) {
          limits.all = true;
          stats.rateLimitSpells++;
          log(`  rate limited: every call`);
        }
        if (rl.chance(limits.some ? 0.15 : 0.03 * spells)) {
          limits.some = limits.some ? 0 : 0.2 + 0.3 * rl.next();
          if (limits.some) stats.rateLimitSpells++;
          log(`  rate limited: ${limits.some ? `each call at ${limits.some.toFixed(2)}` : "over"}`);
        }
        if (rl.chance(limits.payloads ? 0.1 : 0.02 * spells)) {
          limits.payloads = limits.payloads ? 0 : 0.5 + 0.4 * rl.next();
          if (limits.payloads) stats.rateLimitSpells++;
          log(`  payloads rate limited: ${limits.payloads ? `each at ${limits.payloads.toFixed(2)}` : "over"}`);
        }
      }
      // An operator hung for a spell, one set's or one both use; a read operator three times in four, else the send
      // operator: a tick waits on it while the chain moves on and the other set ticks, until the timeout gives the
      // request up, or the deadline cuts the tick.
      if (hang !== null && clock.t >= hang.until) {
        log(`  hung ${hang.op} operator: over`);
        hang = null;
      } else if (hang === null && hg.chance(0.01 * hangScale)) {
        const op = hg.chance(0.75) ? "read" : "send";
        const who = (["main", "standby", "both"] as const)[hg.int(3)]!;
        hang = { op, who, share: hg.chance(0.5) ? 1 : 0.3 + 0.5 * hg.next(), never: hg.chance(0.5), until: clock.t + (10 + hg.int(81)) * 1000 };
        stats.hangSpells++;
        log(`  hung ${op} operator: ${who}'s, ${hang.share >= 1 ? "every call" : `each call at ${hang.share.toFixed(2)}`} ${hang.never ? "never answered" : "given up at its timeout"}, until ${hang.until / 1000}`);
      }
      // Reads that fail for a spell: an operator with no answer at a tag, or two that disagree.
      if (readsFail && !spell && r.chance(chain.failReads.size ? 0.2 : 0.02)) {
        if (chain.failReads.size) chain.failReads.clear();
        else chain.failReads.add((["finalized", "safe", "latest"] as const)[r.int(3)]!);
        log(`  reads failing ${[...chain.failReads].join(" ") || "none"}`);
      }
      if (r.chance(0.03)) {
        const pool = chain.pooledPosts();
        if (pool.length) {
          const x = pool[r.int(pool.length)]!;
          chain.forget(x.hash);
          log(`  lost from the pool ${short(x.hash)}`);
        }
      }
      // A third party lands any signed Post it was shown, cancelled or not, while unexpired; one the poster replaced (or
      // lost) and that never landed, the likeliest: it lands what the poster gave up on.
      // Not while a long spell keeps posts out of blocks: a third party's postFor is a post too.
      const postsHeld = spell !== null && spell.postsBackAt > 0;
      const stranded = postsHeld ? [] : chain.strandedPosts();
      if (stranded.length && r.chance(0.2)) {
        const p = stranded[r.int(stranded.length)]!;
        chain.thirdLands(p.key, p.call);
        stats.thirdLandings++;
        log(`  third party lands ${short(toHex(chunkAddress(p.call.payload)))} seq ${p.call.seq}, given up on, block ${chain.latestBlock}`);
      } else if (!postsHeld && r.chance(0.05)) {
        const seen = chain.signedPosts();
        if (seen.length) {
          const p = seen[r.int(seen.length)]!;
          chain.thirdLands(p.key, p.call);
          stats.thirdLandings++;
          log(`  third party lands ${short(toHex(chunkAddress(p.call.payload)))} seq ${p.call.seq}, block ${chain.latestBlock}`);
        }
      }
      // Whoever saw a payload hands one of its filler places to either set's open inbox.
      if (r.chance(0.03) && shown.length) {
        const p = shown[r.int(shown.length)]!;
        const payload = chain.shown.get(p.root)!.payload;
        const fillers = Array.from({ length: 25 }, (_, k) => entryAt(payload, k)).filter((e) => !handed.has(entryId(e)));
        const side = r.chance(0.5) ? main : standby;
        if (fillers.length && side.alive) {
          const e = fillers[r.int(fillers.length)]!;
          inboxed.add(entryId(e));
          stats.inboxed++;
          log(`  a filler place of ${short(p.root)} handed to the ${side.name}'s inbox: ${side.store.add(e, "open", clock.t)}`);
        }
      }
      // Strangers post copies: of an entry either set holds, among bytes of their own; or of a whole payload shown.
      if (r.chance(0.04)) {
        const known = [...main.store.entries.values()];
        if (r.chance(0.5) && known.length) {
          const carried = known[r.int(known.length)]!;
          chain.external(buildBatch(Array.from({ length: 25 }, (_, k) => (k === 0 ? carried.entry : r.bytes(160)))), STRANGER);
          stats.strangerCopies++;
          log(`  a stranger lands ${short(carried.id)} (${carried.state}), block ${chain.latestBlock}`);
        } else if (shown.length) {
          const p = shown[r.int(shown.length)]!;
          chain.external(chain.shown.get(p.root)!.payload, STRANGER);
          stats.strangerCopies++;
          log(`  a stranger lands a copy of ${short(p.root)}, block ${chain.latestBlock}`);
        }
      }
      // A reorg of the unsafe head, likelier while it reaches back across a window's start: there a right read from
      // a replaced block puts a batch in the window before the one it was signed for.
      // In the base profile, five times as many steps a window and the unsafe head some 40 blocks long: rarer.
      const across = chain.asOf("safe").block.time / BigInt(W) < chain.asOf("latest").block.time / BigInt(W);
      if (r.chance(across ? (base ? 0.1 : 0.4) : base ? 0.01 : 0.05)) {
        const unsafe = Number(chain.latestBlock - chain.safeBlock);
        const depth = r.chance(0.5) ? unsafe : Math.min(1 + r.int(4), unsafe);
        if (depth > 0) {
          const reinject = r.chance(0.5);
          chain.reorgUnsafe(depth, reinject);
          stats.reorgs++;
          log(`  reorg ${depth} blocks, reinject ${reinject}, head ${chain.latestBlock}`);
          // Mostly the sequencer's first rebuilt block, at the first replaced block's time, carries the pool.
          if (r.chance(0.7)) {
            const before = chain.landed.length;
            chain.mine();
            log(`  rebuilt block ${chain.latestBlock}: ${chain.landed.slice(before).map((b) => `${short(toHex(b.root))}@${b.time % BigInt(W)}`).join(",")}`);
          }
        }
      }
      // A stale view: the operators answer a tag some blocks back, for a while.
      if (!readsFail) {
        // None.
      } else if (r.chance(0.05)) {
        const tag = (["finalized", "safe", "latest"] as const)[r.int(3)]!;
        chain.lag[tag] = 1 + r.int(3);
        log(`  stale ${tag} ${chain.lag[tag]}`);
      } else if (r.chance(0.2)) for (const tag of ["finalized", "safe", "latest"] as const) delete chain.lag[tag];
      // A slow poster: a tick missed now and then, never two in a row. Either set may tick first.
      for (const side of r.chance(0.5) ? sides : [standby, main]) {
        if (!side.alive) continue;
        if (side.skipped || r.chance(0.9)) {
          await tick(side);
          side.skipped = false;
        } else side.skipped = true;
      }
      // A long spell starts between a send and the block that may carry it, likelier while a post of ours is in the pool:
      // then the post can outlive its margin with no read to judge it by.
      if (readsFail && !spell) {
        const ours = chain.pooledAll().filter((x) => x.kind === "post" && x.key < MAIN_KEYS + STANDBY_KEYS);
        if (r.chance(ours.length ? (base ? 0.01 : 0.03) : base ? 0.001 : 0.003)) {
          const of: SetName = ours.length ? (ours[r.int(ours.length)]!.key < MAIN_KEYS ? "main" : "standby") : r.chance(0.5) ? "main" : "standby";
          spell = { readsBackAt: clock.t + (35 + r.int(41)) * 1000, postsBackAt: clock.t + (20 + r.int(56)) * 1000, who: r.chance(0.5) ? "both" : of };
          stats.longSpells++;
          if (spell.who === "both") for (const tag of ["finalized", "safe", "latest"] as const) chain.failReads.add(tag);
          else chain.blind.add(spell.who === "main" ? 0 : MAIN_KEYS);
          chain.censorPosts = true;
          loseRate = 0.5;
          log(`  long spell: ${spell.who} reads failing until ${spell.readsBackAt / 1000}, posts stuck until ${spell.postsBackAt / 1000}`);
        }
      }
      // Time passes between a send and the block that may carry it. A third party watching the pool lands first a Post
      // it was shown, given up on, at the key and seq of one just sent.
      if (r.chance(0.3)) await clock.advance(r.int(4) * 1000);
      const rivals = spell !== null && spell.postsBackAt > 0 ? [] : chain.rivalPosts();
      if (rivals.length && r.chance(0.5)) {
        const p = rivals[r.int(rivals.length)]!;
        chain.thirdLands(p.key, p.call);
        stats.thirdLandings++;
        log(`  third party lands ${short(toHex(chunkAddress(p.call.payload)))} seq ${p.call.seq} ahead of a pending post, block ${chain.latestBlock}`);
      }
      if (r.chance(0.6)) {
        const before = chain.landed.length;
        chain.mine();
        if (chain.landed.length > before) log(`  mined block ${chain.latestBlock}: ${chain.landed.slice(before).map((b) => `${short(toHex(b.root))}@${b.time % BigInt(W)}`).join(",")}`);
      }
      if (!base) {
        if (r.chance(0.5)) {
          const to = chain.latestBlock - BigInt(r.int(5));
          if (to >= chain.safeBlock) chain.makeSafe(to);
        }
        if (r.chance(0.08)) chain.finaliseAt(chain.safeBlock);
      } else {
        const head = chain.asOf("latest").block.time;
        if (head - chain.asOf("safe").block.time >= safeJumpAt) {
          const to = chain.blockAtOrBefore(head - BigInt(Math.round(quantile(BASE_SAFE_LAG, r.next() * 0.1))));
          if (to > chain.safeBlock) chain.makeSafe(to);
          safeJumpAt = BigInt(Math.round(quantile(BASE_SAFE_LAG, 0.9 + r.next() * 0.1)));
        }
        if (head - chain.asOf("finalized").block.time >= finalJumpAt) {
          const to = chain.blockAtOrBefore(head - BigInt(Math.round(quantile(BASE_FINAL_LAG, r.next() * 0.1))));
          if (to > chain.finalBlock && to <= chain.safeBlock) chain.finaliseAt(to);
          finalJumpAt = BigInt(Math.round(quantile(BASE_FINAL_LAG, 0.9 + r.next() * 0.1)));
        }
      }
      stats.safeLags.push(Number(chain.asOf("latest").block.time - chain.asOf("safe").block.time));
      for (const side of sides) {
        if (side.alive && r.chance(0.02)) {
          log(`  restart ${side.name}`);
          await restart(side);
        }
      }
    }

    // A calm spell: no faults, both sets tick, blocks come and go safe and final.
    Object.assign(chain, { censorPosts: false, dropBroadcasts: false, simulateFails: false, baseFeeWei: 5_000_000n, lose: null });
    Object.assign(limits, { some: 0, all: false, payloads: 0 });
    chain.censorKeys.clear();
    chain.failReads.clear();
    chain.blind.clear();
    hang = null;
    for (const tag of ["finalized", "safe", "latest"] as const) delete chain.lag[tag];
    if (!main.alive) {
      main.alive = true;
      await restart(main);
    }
    // Until both queues are empty and both sets' levels down, then two windows more; at most 4,000 steps (a base batch a window drains about 25
    // entries of a backlog).
    let quietFor = 0;
    for (let s = 0; s < 4000 && quietFor < W && problems.length === 0; s++) {
      await clock.advance(2000);
      for (const side of sides) await tick(side);
      chain.mine();
      if (s % 3 === 2) chain.finalise();
      quietFor = sides.every((x) => x.store.entries.size === 0 && x.store.level.level === 0) ? quietFor + 1 : 0;
    }
    for (const side of sides) await halt(side, "the schedule's end");

    // D10a accepts one refusal: a third party lands our signed post first and our own copy, not yet replaced, is
    // refused BadSeq with the same payload as the batch the third party landed (it shows nothing): the same signed
    // Post, landed in the refused block's own chain. Outside normal running, counted apart: a post that expires while
    // its set sent nothing for it from its cancel point to the refusal (it ran no tick, or each tick's broadcast for
    // it failed); and SPEC 5.1's put-back, a post a reorg put back in the pool past its cancel point and mined before
    // its set's next tick sent anything for it. All are judged from the schedule's own record of what it did, never
    // from what an engine reports. Every other one is a failure, a post put back sooner included: a tick after the
    // reorg sends the journal's cancel in its place.
    const margin = BigInt(BASE.marginSeconds);
    type Refusal = (typeof chain.refused)[number];
    const sideOf = (x: Refusal): SetName => (x.key < MAIN_KEYS ? "main" : "standby");
    const refused: Refusal[] = [];
    /** Refusals of ours outside normal running: their payloads are public by it, and judged apart below. */
    const outside = new Set<Refusal>();
    chain.refused.forEach((x) => {
      if (x.nonce === null) return;
      if (chain.putBack.some((p) => p.key === x.key && p.nonce === x.nonce && p.root === x.root)) stats.putBackRefusals++;
      const tight = frontRunExcused(chain, x);
      if (frontRunExcusedByRoot(chain, x) && !tight) stats.frontRunByRootOnly++;
      if (tight) stats.frontRunRefusals++;
      else if (unattended(ticks, sideOf(x), x, margin)) {
        stats.downRefusals++;
        if (!unattended(ticks, sideOf(x), x, margin, false)) stats.downByHungSend++;
        outside.add(x);
      } else {
        if (unattendedByAnyLoss(ticks, sideOf(x), x, margin)) stats.downByAnyLossOnly++;
        const late = putBackLate(chain, ticks, sideOf(x), x, margin);
        if (late) stats.putBackLate++;
        if (late && (opts.excusePutBacks ?? true)) outside.add(x);
        else refused.push(x);
      }
    });

    // Public payloads, across both sets and in either order: any two different ones that share a till's entry show
    // which of their places were entries. Public: landed, by us or a third party with our signed Post, or our own post
    // mined and refused; in a block kept or since replaced. A payload public only by refusals outside normal running
    // is that case's (SPEC 5.1), counted apart. A third party's refused landing is not ours: whoever saw a payload can
    // show it, and the take-apart rule shows it only to them.
    const publicRoots = [...chain.inBlockAt.keys()].filter((root) => chain.everLanded.has(root) || chain.refused.some((x) => x.root === root && x.nonce !== null));
    const onlyOutside = (root: Hex) => !chain.everLanded.has(root) && chain.refused.filter((x) => x.root === root && x.nonce !== null).every((x) => outside.has(x));
    const entriesOf = new Map(publicRoots.map((root) => [root, new Set(payloadIds(chain.shown.get(root)!.payload).filter((id) => handed.has(id)))]));
    const standing = new Set(chain.landed.map((b) => toHex(b.root) as Hex));
    /** How a payload is public, for the report: landed and standing, landed only in blocks since replaced, refused. */
    const setOfRoot = (root: Hex) => setOf.get(chain.addresses[chain.shown.get(root)!.key]!)!;
    const how = (root: Hex) => (standing.has(root) ? "landed" : chain.everLanded.has(root) ? "landed in a replaced block" : "refused");
    // Judged by the set that made the later payload (SPEC 9). It never places an entry a read of it showed in a block in
    // other bytes; a payload of its own still out when a read shows another carrying one of its entries is cancelled
    // at that read, while only its operator holds its bytes. Excused, and counted apart: no read of that set ever
    // showed the earlier one in a block; the later one was already in a block when one did; or its cancel went out by
    // then and a third party landed it all the same (the cancel lost the race).
    // A batch of the other set that every read of the set up to the tick that froze the later payload showed without
    // its bytes, and none of that tick's reads showed at all, bound nothing (SPEC 9): counted apart as "bare". The SPEC
    // has the poster keep that root and alarm on every tick from the first such read to the end, so the excuse holds
    // only with that record; this says what of it is missing. The record starts at the first tick whose safe or latest
    // read showed it without bytes and whose finalised read did not show it (a final batch needs no note), and runs
    // through every later tick of the set up to N, restarts included: the store's note on each, and the alarm on each
    // that gave a report.
    const bareUnalarmed = (set: SetName, root: Hex, frozenAt: number): string | null => {
      const seen = sightings.get(set)!.get(root) ?? [];
      const finalAt = new Set(seen.filter((x) => x.tag === "finalized").map((x) => x.tick));
      const from = seen.find((x) => x.tick <= frozenAt && x.tag !== "finalized" && !x.bytes && !finalAt.has(x.tick))?.tick;
      if (from === undefined) return null;
      const window = evidence.get(set)!.filter((e) => e.tick >= from && e.tick <= frozenAt);
      stats.bareChecked++;
      const gaps = window.flatMap((e) => [
        ...(e.unread.has(root) ? [] : [`tick ${e.tick}: not noted unread`]),
        ...(e.alarmed === false ? [`tick ${e.tick}: no unread alarm`] : []),
      ]);
      return gaps.length === 0 ? null : `ticks ${from}..${frozenAt}: ${gaps.slice(0, 4).join("; ")}${gaps.length > 4 ? ` (and ${gaps.length - 4} more)` : ""}`;
    };
    const { worst } = judging({
      setOfRoot,
      frozenIn,
      sightings,
      seenBy: (root, set) => chain.seenBy.get(root)?.get(viewOf(set)),
      firstShownAt: (root) => chain.firstShownAt.get(root)!,
      inBlockAt: (root) => chain.inBlockAt.get(root)!,
      postsOf: (root) => chain.postsOf(root),
      cancelsSent,
      bare: (set, earlier, later, frozenAt) => {
        const gap = bareUnalarmed(set, earlier, frozenAt);
        if (gap) problems.push(`seed ${seed}: ${set} placed an entry of ${short(earlier)}, shown it without bytes, in ${short(later)}: ${gap}`);
      },
    });
    // A refusal outside normal running is that case's, but its own set can still find it: a receipt of its own post, in
    // a block that still stands. A payload of that set first shown after it, sharing an entry, is the set's doing.
    const ownRefusalFound = (earlier: Hex, later: Hex) =>
      setOfRoot(earlier) === setOfRoot(later) &&
      chain.refused.some((x) => x.root === earlier && x.nonce !== null && x.hash !== null && chain.stands(x.hash) && x.seal <= chain.firstShownAt.get(later)!);
    for (const [i, a] of publicRoots.entries()) {
      for (const b of publicRoots.slice(i + 1)) {
        const shared = [...entriesOf.get(a)!].filter((id) => entriesOf.get(b)!.has(id)).length;
        if (shared === 0) continue;
        if (onlyOutside(a) || onlyOutside(b)) {
          const [x, y] = onlyOutside(a) ? [a, b] : [b, a];
          if (ownRefusalFound(x, y)) problems.push(`seed ${seed}: ${short(y)} (${setOfRoot(y)}) shares an entry (${shared}) with ${short(x)}, refused outside normal running, whose receipt stood when it was first shown`);
          else stats.publicPairsOutside++;
        } else {
          const verdict = worst(a, b);
          const where = setOfRoot(a) === setOfRoot(b) ? `within the ${setOfRoot(a)} set` : `across the sets (${setOfRoot(a)}, ${setOfRoot(b)})`;
          if (verdict === "bare") stats.publicPairsBare++;
          else if (verdict === "unseen") stats.publicPairsUnseen++;
          else if (verdict === "landedFirst") stats.publicPairsLandedFirst++;
          else if (verdict === "lostRace") stats.publicPairsLostRace++;
          else if (verdict === "placed") problems.push(`seed ${seed}: public payloads ${short(a)} (${how(a)}) and ${short(b)} (${how(b)}) ${where} share an entry (${shared})`);
          else problems.push(`seed ${seed}: public payloads ${short(a)} (${how(a)}) and ${short(b)} (${how(b)}) ${where} share an entry (${shared}): the later still out, never cancelled, when a read of its set showed the other`);
        }
      }
    }
    if (refused.length) problems.push(`seed ${seed}: ${refused.length} posts mined refused (${refused.map((x) => `${x.reason} key ${x.key} nonce ${x.nonce}`).join(", ")})`);

    const setBatches = (name: SetName) => chain.landed.filter((b) => setOf.get(toHex(b.poster)) === name);
    const windows = (name: SetName) => new Set(setBatches(name).map((b) => b.time / BigInt(W)));
    const mainWindows = windows("main");
    const standbyWindows = windows("standby");
    const both = [...standbyWindows].filter((w) => mainWindows.has(w));
    if (both.length) problems.push(`seed ${seed}: windows ${both.join(",")} hold a batch of each set`);
    // A batch whose bytes were already in a block (landed or refused, in a block kept or replaced) when this Post of it
    // was first shown: the same bytes again, by either set, in the stream twice, which readers take once. Nothing new
    // is shown. The rest of a set's batches never carry one place twice.
    const publicAgain = (b: (typeof chain.landed)[number]) => (chain.inBlockAt.get(toHex(b.root) as Hex) ?? Infinity) <= chain.shownAt.get(`${toHex(b.root)}:${b.deadline}`)!;
    for (const name of ["main", "standby"] as const) {
      const where = new Map<Hex, Hex>();
      for (const b of setBatches(name).filter((x) => !publicAgain(x))) {
        const root = toHex(b.root) as Hex;
        for (const id of payloadIds(b.payload)) {
          const first = where.get(id);
          if (first !== undefined) problems.push(`seed ${seed}: a place landed twice in the ${name} set's batches (${short(first)}, ${short(root)})`);
          where.set(id, root);
        }
      }
    }
    // A filler place handed to the other set's inbox while its batch was still pending can land in both: the other set
    // could not know it for a place of a batch of ours. A till's entry, never, but in a public batch's same bytes.
    const setIds = chain.landed.filter((b) => setOf.has(toHex(b.poster)) && !publicAgain(b)).flatMap((b) => payloadIds(b.payload).filter((id) => !inboxed.has(id)));
    if (problems.length === 0 && new Set(setIds).size !== setIds.length) problems.push(`seed ${seed}: a place landed in a batch of each set`);
    // A Post lands a place that was already in another batch of either set, safe, when the operator first saw that
    // Post: the same bytes went out again after one of them had landed elsewhere (the race of a post already out is
    // allowed; signing again after the poster could know is not, but for a public batch, or for an inboxed filler place).
    chain.landed.forEach((b, i) => {
      if (!setOf.has(toHex(b.poster)) || publicAgain(b)) return;
      const safeAt = chain.safeCountAtPost.get(`${toHex(b.root)}:${b.deadline}`)!;
      const ids = new Set(payloadIds(b.payload).filter((id) => !inboxed.has(id)));
      const before = chain.landed.slice(0, Math.min(i, safeAt)).find((o) => setOf.has(toHex(o.poster)) && payloadIds(o.payload).some((id) => ids.has(id)));
      if (before) problems.push(`seed ${seed}: ${short(toHex(b.root))} signed after ${short(toHex(before.root))}, which carries one of its places, was safe`);
    });
    const finalIds = new Set(chain.landed.slice(0, chain.finalCount).filter((b) => setOf.has(toHex(b.poster))).flatMap((b) => payloadIds(b.payload)));
    const missing = added.filter((e) => !finalIds.has(entryId(e)));
    if (missing.length) problems.push(`seed ${seed}: ${missing.length} of ${added.length} entries never reached a final batch of either set`);
    if (trace) {
      for (const e of missing) {
        const id = entryId(e);
        const where = chain.landed.map((b, i) => [b, i] as const).filter(([b]) => payloadIds(b.payload).includes(id));
        const at = (s: Side) => s.store.entries.get(toHex(e) as Hex);
        log(`missing ${short(id)}: ${sides.map((s) => `${s.name} ${at(s)?.state ?? "-"} ${short(at(s)?.root ?? "0x")}`).join(", ")}; landed in ${where.map(([b, i]) => `#${i} ${setOf.get(toHex(b.poster)) ?? "stranger"} ${short(toHex(b.root))}`).join(" ") || "nothing"}`);
      }
      for (const s of sides) for (const x of s.store.openBatches()) log(`open ${s.name} ${short(x.root)} key ${x.key} dead ${x.dead}/${x.attempts.length} elsewhere ${x.elsewhere} deadlines ${x.attempts.map((a) => a.deadline % BigInt(W)).join(",")}`);
      for (const s of sides) {
        for (const [hex, w] of s.store.entries) {
          const landedIn = chain.landed.map((b, i) => [b, i] as const).filter(([b]) => payloadIds(b.payload).includes(w.id));
          log(`waiting ${s.name} ${short(w.id)} ${w.state} ${w.source}${inboxed.has(w.id) ? " (an inboxed filler place)" : ""} ${short(w.root ?? "0x")}; landed in ${landedIn.map(([b, i]) => `#${i} ${setOf.get(toHex(b.poster)) ?? "stranger"} ${short(toHex(b.root))}${i < chain.finalCount ? " final" : ""}`).join(" ") || "nothing"} (${short(hex)})`);
        }
      }
    }
    // A place handed to the standby's inbox alone waits for a window the main leaves empty, which a calm spell never
    // has; unless a batch of either set carries it final, when it should be gone. So does one placed in a batch of the
    // standby's that died and that it has posted nothing since: it goes out again only in the standby's turn (a till's
    // entry beside it is held to the rule above: final in a batch of one of the sets).
    const waitsForTurn = (side: Side, w: { id: Hex; state: string; root?: Hex | null }): boolean => {
      if (side.name === "main" || !inboxed.has(w.id) || finalIds.has(w.id)) return false;
      if (w.state === "queued") return true;
      const x = w.root ? side.store.batches.get(w.root) : undefined;
      return x !== undefined && x.outcome === "open" && side.idleSince.has(x.root);
    };
    const left = (side: Side) => [...side.store.entries.values()].filter((w) => !waitsForTurn(side, w)).length;
    for (const side of sides) if (left(side) !== 0) problems.push(`seed ${seed}: ${left(side)} entries still waiting at the ${side.name} after the calm spell`);

    // Rate levels, from each set's journal as it was written, restarts and deaths and all: no batch past the level
    // written down before it, each up within the levels in use, each down by one and never inside a hold.
    for (const side of sides) {
      let at = { level: 0, since: -Infinity };
      for (const line of readFileSync(join(side.dir, "journal"), "utf8").split("\n").filter(Boolean)) {
        const x = JSON.parse(line) as { t: string; slot?: string; level?: number; since?: number };
        if (x.t === "level") {
          const next = { level: x.level!, since: x.since! };
          if (next.level > 2) problems.push(`seed ${seed}: ${side.name} went to level ${next.level}, past the highest in use`);
          if (next.level < at.level && (next.level !== at.level - 1 || next.since - at.since < LEVELS.holdWindows)) {
            problems.push(`seed ${seed}: ${side.name} came down from level ${at.level} (since ${at.since}) to ${next.level} at ${next.since}: one at a time, after ${LEVELS.holdWindows} windows`);
          }
          stats[next.level > at.level ? "levelUps" : "levelDowns"]++;
          at = next;
        } else if (x.t === "freeze" && x.slot!.startsWith("l:")) {
          const [, window, item] = x.slot!.split(":").map(Number);
          stats.levelBatches++;
          if (item! >= 8 ** at.level || window! < at.since) problems.push(`seed ${seed}: ${side.name} made batch ${item} of window ${window} at level ${at.level}, since ${at.since}`);
        }
      }
      if (at.level !== 0) problems.push(`seed ${seed}: ${side.name} is still at level ${at.level} after the calm spell`);
    }

    for (const side of sides) stats.batches += side.store.batches.size;
    for (const side of sides) side.store.close();
    stats.shown += shown.length;
    stats.landed += chain.landed.length;
    stats.mainWindows += mainWindows.size;
    stats.standbyWindows += standbyWindows.size;
    stats.strangerBatches += chain.landed.filter((b) => !setOf.has(toHex(b.poster))).length;
    stats.early += chain.landed.filter((b) => setOf.has(toHex(b.poster)) && b.time / BigInt(W) < b.deadline! / BigInt(W)).length;
    return problems;
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
}

/** Totals over every schedule run in this process, for the report. */
export const stats = {
  shown: 0,
  landed: 0,
  /** Our copies refused BadSeq after the third party landed the same signed Post in the refused block's chain. */
  frontRunRefusals: 0,
  /** Refusals the excuse as it was (the root alone, any chain) let through and this one does not. */
  frontRunByRootOnly: 0,
  /** Refused posts a reorg had put back in the pool after they were mined (the reorg record). */
  putBackRefusals: 0,
  /** Of those, SPEC 5.1's case: put back past the cancel point and mined before a tick of its set sent for it. */
  putBackLate: 0,
  /** Batches frozen by either set; dead batches taken apart (entries back in the queue) and retired (none waiting). */
  batches: 0,
  /** Rate levels written down, up and down, and batches made for them. */
  levelUps: 0,
  levelDowns: 0,
  levelBatches: 0,
  requeued: 0,
  retired: 0,
  /** Pairs of one set's shown payloads sharing a place, allowed (the first dead, an entry of it landed elsewhere). */
  sharedPairs: 0,
  /** Pairs of public payloads sharing an entry where one is public only by a refusal outside normal running. */
  publicPairsOutside: 0,
  /**
   * The same, judged by the set that made the later payload: no read of it ever showed the earlier one in a block; the
   * later was in a block before one did; its cancel was out by then and it landed all the same.
   */
  publicPairsUnseen: 0,
  publicPairsLandedFirst: 0,
  publicPairsLostRace: 0,
  /** The same, where every read of that set up to the tick that froze the later one showed the earlier without bytes. */
  publicPairsBare: 0,
  /** Bare verdicts whose record (the store's note, the alarm) was checked over a window of the set's ticks. */
  bareChecked: 0,
  /** Rate-limit spells started; calls refused for the rate; batches a read answered without bytes. */
  rateLimitSpells: 0,
  rateLimited: 0,
  barePayloads: 0,
  /** Long spells started. */
  longSpells: 0,
  /**
   * Hung operator spells started; requests that hung; ticks cut; ticks followed at once (cut, or a whole tick long);
   * turns that found the set's loop still in a tick; cut ticks that did not end in time (the program exits).
   */
  hangSpells: 0,
  hungCalls: 0,
  cuts: 0,
  followed: 0,
  busyTurns: 0,
  stuck: 0,
  /** Of the hung requests, sends; and those the clock's step itself sent. */
  hungSends: 0,
  stepZeroHungSends: 0,
  /**
   * Walks of a completed tick that ended on a send with no answer: each judged for its "cancel not sent" alarm; and,
   * not among them, those whose cancel the upkeep's send at that nonce then put out, judged to have none.
   */
  silentWalks: 0,
  silentOutInUpkeep: 0,
  /** Walks that asked which nonces are spent, a live post standing behind a cancelled one; those a reorg had doomed. */
  spentAsked: 0,
  doomedFound: 0,
  /**
   * The widest time between two looks of a set at the clock's cancels, as judged (ms): any; any with a hung send in
   * it; any with a hung send of the clock's step itself in it (it starts at that step's look, so its sends are in it).
   */
  lookGap: 0,
  lookGapHungSends: 0,
  lookGapStepZeroHungSends: 0,
  /** Cancels the clock's step signed for a post not past its own margin; of those, for a live post nothing doomed. */
  laterCancels: 0,
  laterCancelsUnneeded: 0,
  /** Cancels, outside the clock's step, of a post before its margin whose batch has an entry a read showed elsewhere. */
  carriedCancels: 0,
  /** The safe block's lag behind the head, seconds, after each step. */
  safeLags: [] as number[],
  /** Posts that expired while their poster sent nothing from their cancel point on; of those, excused only by a held send. */
  downRefusals: 0,
  downByHungSend: 0,
  /** Refusals the excuse as it was (a tick silent on any lost broadcast) let through and this one does not. */
  downByAnyLossOnly: 0,
  /** Posts the third party landed (signed, shown, unexpired; cancelled or not). */
  thirdLandings: 0,
  /** Ticks that reported a failed read; ticks that threw. */
  readFailures: 0,
  threw: 0,
  /** Single broadcasts the schedule dropped; filler places handed to an open inbox. */
  lostBroadcasts: 0,
  inboxed: 0,
  /** Ticks where a control's rule gave another verdict than the real one. */
  planted: 0,
  mainWindows: 0,
  standbyWindows: 0,
  strangerCopies: 0,
  strangerBatches: 0,
  reorgs: 0,
  /** Batches of either set that landed in a window before the one they were signed for (a rebuilt block). */
  early: 0,
  turns: { main: 0, standby: 0 },
};
