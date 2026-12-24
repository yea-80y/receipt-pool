// What a tick does about time: it looks at the clock's cancels between its steps, sends a cancel again when no answer
// came, says so when none comes at all, asks the keys' questions at once, keeps to one budget of payloads, and takes
// what a read showed from the journal when the tick that read it never got to act. On the fake chain, behind a port
// that can be slow, silent or wrong in one call at a time.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { buildBatch, chunkAddress, entryAt, equal, fromHex, toHex, type Bytes } from "../../src/index.ts";
import { Stopped, SyncError, type BlockTag, type Clock } from "../../src/chain/index.ts";
import { RPC_DEFAULTS } from "../src/chain.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, TickCut, alarms, noAnswer, type ChainPort, type EngineConfig, type TickReport } from "../src/engine.ts";
import { SETTLE_MS, TICK_DEADLINE_SECONDS, checkTiming, runTick, type TickHandle } from "../src/loop.ts";
import { DEFAULT_SCHEDULE, makeBooking, type Booking } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { FakeChain, TILL, TILLS, posterAddress } from "./fake-chain.ts";

type Hex = `0x${string}`;
const W = 600;
const T0 = 1000 * W * 1000 + 1000;
const OTHER = posterAddress(9);
const CFG: EngineConfig = { schedule: DEFAULT_SCHEDULE, priorityFeeWei: 1_000_000n, gasLimit: 250_000n, ...SEND_DEFAULTS, marginSeconds: 30, ...ROLE_DEFAULTS, tills: TILLS, otherKeys: [toHex(OTHER) as Hex] };
const TAGS = ["finalized", "safe", "latest"] as const;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

type Call = (...args: never[]) => Promise<unknown>;
/** What a test does around one call of the port: `go` makes the call itself. */
type Around = (name: string, args: unknown[], go: () => Promise<unknown>) => Promise<unknown>;

/** The fake chain as the engine's port, every call passing through `around`. */
function port(chain: FakeChain, around: Around): ChainPort {
  const names = ["baseFee", "nonce", "posters", "signPost", "signPostFor", "signCancel", "simulate", "broadcast", "mined", "landedOwn", "shows"] as const;
  const out: Record<string, unknown> = { keyCount: chain.keyCount, addresses: chain.addresses };
  for (const name of names) out[name] = (...args: unknown[]) => around(name, args, () => (chain[name] as unknown as Call).apply(chain, args as never[]));
  return out as unknown as ChainPort;
}

async function setup(keys = 1, cfg: Partial<EngineConfig> = {}) {
  const d = mkdtempSync(join(tmpdir(), "rp-tick-"));
  dirs.push(d);
  const clock = { t: T0 };
  const chain = new FakeChain(keys, () => clock.t);
  const full = { ...CFG, ...cfg };
  /** Every call the engine makes, by name (a read with its tag), in order. */
  const calls: string[] = [];
  const hooks: { around: Around | null } = { around: null };
  const through = port(chain, (name, args, go) => {
    calls.push(name === "posters" ? `posters ${String(args[0])}` : name);
    return hooks.around ? hooks.around(name, args, go) : go();
  });
  let store = Store.open(d);
  let engine = new Engine(store, through, full, () => clock.t);
  await engine.init();
  calls.length = 0;
  return {
    dir: d,
    chain,
    clock,
    calls,
    hooks,
    advance: (s: number) => (clock.t += s * 1000),
    at: (w: number, s: number) => (clock.t = ((1000 + w) * W + s) * 1000),
    /** One tick; returns its report with the calls it made. */
    tick: async (onLook?: () => void) => {
      calls.length = 0;
      const r = await engine.tick(onLook ? { onLook } : {});
      return { r, calls: [...calls] };
    },
    restart: async () => {
      store.close();
      store = Store.open(d);
      engine = new Engine(store, through, full, () => clock.t);
      await engine.init();
    },
    get store() {
      return store;
    },
    get engine() {
      return engine;
    },
  };
}
type P = Awaited<ReturnType<typeof setup>>;

const entry = () => new Uint8Array(randomBytes(160));
const carrying = (e: Bytes) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? e : entry())));
const occurrences = (chain: FakeChain, e: Bytes) =>
  chain.landed.reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);
const until = (calls: string[], name: string) => calls.slice(0, calls.indexOf(name));
const cancelNotSent = (r: TickReport) => alarms(r).filter((l) => l.startsWith("cancel not sent"));
/** The report a tick that was cut or failed hands back with its error: what it had found so far. */
const reportOf = (e: unknown): TickReport => {
  const r = (e as { report?: TickReport } | null)?.report;
  assert.ok(r, `no report with ${String(e)}`);
  return r;
};
/** How a tick ended: its report, or the error it ended with. */
const ending = (tick: Promise<TickReport>) =>
  tick.then(
    () => null,
    (e: unknown) => e,
  );

/** The program's tick deadline, and how long the send operator's every call may take (RpcLimits), by default. */
const DEADLINE_MS = TICK_DEADLINE_SECONDS * 1000;
const SEND_LIMIT_MS = RPC_DEFAULTS.sendTimeoutMs;

/**
 * A clock the test moves over the engine's own (`p.clock`): the tick's deadline (runTick) and a hung operator's calls
 * wait on it, so a tick of half a minute takes none.
 */
class HandClock implements Clock {
  private waits: { at: number; n: number; wake: () => void }[] = [];
  private made = 0;
  constructor(private readonly c: { t: number }) {}
  now = (): number => this.c.t;
  sleep = (ms: number, signal?: AbortSignal): Promise<void> =>
    new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(signal.reason);
      const w = { at: this.c.t + ms, n: this.made++, wake: () => (signal?.removeEventListener("abort", onAbort), resolve()) };
      const onAbort = () => ((this.waits = this.waits.filter((x) => x !== w)), reject(signal!.reason));
      signal?.addEventListener("abort", onAbort, { once: true });
      this.waits.push(w);
    });
  /** Moves the clock from one wait to the next, each run until it waits again, until `p` has ended. */
  async run<T>(p: Promise<T>): Promise<T> {
    let ended = false;
    p.then(
      () => (ended = true),
      () => (ended = true),
    );
    for (;;) {
      await new Promise((r) => setImmediate(r));
      if (ended) return p;
      const next = this.waits.reduce<(typeof this.waits)[number] | null>((a, w) => (a === null || w.at < a.at || (w.at === a.at && w.n < a.n) ? w : a), null);
      if (next === null) throw new Error("not ended, and nothing left to wait for");
      this.waits = this.waits.filter((w) => w !== next);
      this.c.t = Math.max(this.c.t, next.at);
      next.wake();
    }
  }
}

/** A send operator that hangs: every send and simulation waits out its whole time limit and gets no answer. */
const hangingSends =
  (hand: HandClock): Around =>
  async (name, _args, go) => {
    if (name === "broadcast") {
      await hand.sleep(SEND_LIMIT_MS);
      return noAnswer(`eth_sendRawTransaction: no answer in ${SEND_LIMIT_MS} ms`);
    }
    if (name === "simulate") {
      await hand.sleep(SEND_LIMIT_MS);
      throw new Error(`eth_call: no answer in ${SEND_LIMIT_MS} ms`);
    }
    return go();
  };

/** One tick of `p` under runTick at the program's deadline, on the hand clock. */
async function underDeadline(p: P, hand: HandClock) {
  p.calls.length = 0;
  const run = await hand.run(runTick((h) => p.engine.tick(h), new AbortController().signal, { deadlineMs: DEADLINE_MS, settleMs: SETTLE_MS, onStuck: () => assert.fail("stuck"), clock: hand }));
  return { run, calls: [...p.calls] };
}

/** One entry posted into a pool that mines no post; returns the entry. */
async function pending(p: P, n = 1): Promise<Bytes[]> {
  const es = Array.from({ length: n }, entry);
  for (const e of es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.tick();
  return es;
}

test("a tick looks at the clock's cancels at its start, before the safe read, before the latest read, before the upkeep and before the new posts, and tells its caller each time", async () => {
  const p = await setup(1);
  p.store.add(entry(), TILL, T0);
  const order: string[] = [];
  p.hooks.around = (name, args, go) => (order.push(name === "posters" ? String(args[0]) : name), go());
  await p.tick(() => order.push("look"));
  assert.deepEqual(until(order, "nonce"), ["look", "finalized", "look", "safe", "look", "latest", "look", "baseFee"]);
  assert.deepEqual(order.slice(order.indexOf("nonce")), ["nonce", "look", "signPost", "signPostFor", "simulate", "broadcast"], "and no more after it: the sending is the tick's last step");
  assert.equal(order.filter((x) => x === "look").length, 5);
});

test("a post that comes due while a read is slow is cancelled at the tick's next look, though every later read fails", async () => {
  const p = await setup(1);
  await pending(p);
  const [x] = p.store.openBatches();
  p.at(0, 262); // 6 s inside its margin
  p.hooks.around = async (name, args, go) => {
    if (name !== "posters") return go();
    if (args[0] !== "finalized") throw new SyncError("rpc", "operator b: no answer");
    const got = await go();
    p.clock.t += 8_000; // the finalised read took 8 s
    return got;
  };
  const { r, calls } = await p.tick();
  assert.deepEqual(calls, ["posters finalized", "signCancel", "broadcast", "posters safe", "posters latest"]);
  assert.deepEqual([r.cancelled, p.chain.pooled(0, 0)!.kind], [[x!.root], "cancel"]);
  // The longest it went without a look, and what it was doing: the loop's alarm reads this.
  assert.deepEqual(r.stretch, { ms: 8_000, step: "the finalised read" });
});

test("a look gives the tick its deadline again before it sends its cancels: a cancel due after a read of most of the deadline is sent to its end, not cut half way", async () => {
  const p = await setup(1);
  await pending(p);
  const [x] = p.store.openBatches();
  p.at(0, 262); // 6 s inside its margin
  const order: string[] = [];
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
  let slow = true;
  p.hooks.around = async (name, args, go) => {
    if (name === "posters" && args[0] === "finalized") {
      const got = await go();
      await wait(1_200); // most of the 2 s deadline
      p.clock.t += 8_000; // and the post has come due meanwhile
      return got;
    }
    if (name === "broadcast" && slow) {
      slow = false;
      order.push("cancel sent");
      await wait(1_500); // more than the read left of the deadline, less than a whole one
    }
    return go();
  };
  const tick = (h: TickHandle) => p.engine.tick({ signal: h.signal, onLook: () => (order.push("look"), h.onLook()) });
  const run = await runTick(tick, new AbortController().signal, { deadlineMs: 2_000, settleMs: 10_000, onStuck: () => assert.fail("stuck") });
  assert.deepEqual([run.cut, run.error ?? null], [false, null]);
  assert.deepEqual(order.slice(0, 3), ["look", "look", "cancel sent"], "told before the cancel goes");
  assert.deepEqual([run.result!.cancelled, p.chain.pooled(0, 0)!.kind], [[x!.root], "cancel"]);
});

test("a later look sends only what is owed: a journaled cancel goes once a tick, and one the operator refused goes again at each look until it is taken", async () => {
  const p = await setup(1);
  await pending(p);
  p.at(0, 270);
  let refuse = 2;
  p.hooks.around = async (name, _args, go) => (name === "broadcast" && refuse-- > 0 ? "txpool is full" : go());
  const first = await p.tick();
  assert.deepEqual(until(first.calls, "baseFee"), ["signCancel", "broadcast", "posters finalized", "broadcast", "posters safe", "broadcast", "posters latest"], "refused twice, taken at the third look, not sent at the fourth");
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel");
  p.advance(5);
  const next = await p.tick();
  assert.deepEqual(until(next.calls, "baseFee"), ["broadcast", "posters finalized", "posters safe", "posters latest"], "the journal's cancel once, at the tick's start");
});

test("a cancel whose send got no answer is sent once more at once; one the operator answered is not, and its refusal is never taken for silence", async () => {
  const NO = "no answer: eth_sendRawTransaction: no answer in 2500 ms";
  const REFUSED = "replacement transaction underpriced";
  // The answer, how many sends get it, the sends before the tick's first read, and why the tick ends with no alarm.
  for (const [answer, lost, sends, why] of [
    [NO, 1, 2, "taken at the second send"],
    [NO, 2, 2, "lost twice at the first look and taken at the next: the alarm is for a cancel still unanswered"],
    [REFUSED, 1, 1, "taken at the next look"],
    [REFUSED, Infinity, 1, "never taken, and answered every time: the operator's own words are not its silence"],
  ] as const) {
    const p = await setup(1);
    await pending(p);
    p.at(0, 270);
    let left: number = lost;
    p.hooks.around = async (name, _args, go) => (name === "broadcast" && left-- > 0 ? answer : go());
    const { r, calls } = await p.tick();
    assert.deepEqual(until(calls, "posters finalized"), ["signCancel", ...Array<string>(sends).fill("broadcast")], `${answer}, ${lost} times`);
    assert.deepEqual([r.silentCancels, alarms(r).some((l) => l.startsWith("cancel not sent"))], [[], false], why);
  }
});

test("a due cancel the send operator gives no answer for is an alarm of its own on every tick, with how long it has answered nothing", async () => {
  const p = await setup(2);
  await pending(p);
  const [x] = p.store.openBatches();
  p.at(0, 270);
  let silent = true;
  p.hooks.around = async (name, _args, go) => (silent && (name === "broadcast" || name === "simulate") ? (name === "broadcast" ? "no answer: eth_sendRawTransaction: fetch failed" : Promise.reject(new Error("no answer"))) : go());
  const deadline = x!.attempts[0]!.deadline;
  const line = (s: number) => `cancel not sent: the send operator gave no answer for the cancel of ${x!.root} (deadline ${deadline}); it has answered no send for ${s} s, and no other operator is asked`;
  const first = await p.tick();
  // Twice at each of the four looks; the upkeep does not send again what the last look got no answer for.
  assert.equal(first.calls.filter((c) => c === "broadcast").length, 8, first.calls.join(" "));
  assert.deepEqual([first.r.silentCancels, alarms(first.r).filter((l) => l.startsWith("cancel not sent"))], [[{ root: x!.root, deadline }], [line(0)]]);
  p.advance(5);
  // With every read failing too, it is still said: the alarm comes from the clock's step alone.
  for (const tag of TAGS) p.chain.failReads.add(tag);
  const second = await p.tick();
  assert.deepEqual(alarms(second.r).filter((l) => l.startsWith("cancel not sent")), [line(5)]);
  p.chain.failReads.clear();
  // An answer ends it, a refusal as much as a yes.
  silent = false;
  p.advance(5);
  const third = await p.tick();
  assert.deepEqual([third.r.silentCancels, third.r.sendSilentSeconds, alarms(third.r).some((l) => l.startsWith("cancel not sent"))], [[], null, false]);
  assert.equal(p.chain.pooled(0, 0)!.kind, "cancel");
});

/** The alarm for a due cancel the send operator gave no answer for. */
const unsent = (root: Hex, deadline: bigint, s: number) =>
  `cancel not sent: the send operator gave no answer for the cancel of ${root} (deadline ${deadline}); it has answered no send for ${s} s, and no other operator is asked`;

test("a send operator that hangs, two keys with a cancel due: every look sends both cancels, the upkeep sends neither again, and the tick ends inside its deadline with the alarm for each", async () => {
  const p = await twoDue();
  const lines = p.store.openBatches().map((x) => unsent(x.root, x.attempts[0]!.deadline, 17));
  const hand = new HandClock(p.clock);
  p.hooks.around = hangingSends(hand);
  const { run, calls } = await underDeadline(p, hand);
  assert.deepEqual([run.cut, run.error ?? null], [false, null], String(run.error));
  // Four looks, each sending both keys' cancels at once, each twice: 5 s a look. Nothing more after the last.
  assert.deepEqual([run.ms, calls.filter((c) => c === "broadcast").length, calls.slice(calls.indexOf("baseFee")).includes("broadcast")], [20_000, 16, false]);
  // Silent since the first send's time limit ran out, 2.5 s into the tick, to the last look's end.
  assert.deepEqual(cancelNotSent(run.result!).sort(), lines.sort());
});

test("a send operator that hangs, one key with a cancel due and the other taking the window's new post: the post's simulation fits the deadline beside the cancels, and the tick ends with the alarm", async () => {
  const p = await setup(2);
  await pending(p); // key 0: the first window's batch, left pending
  const [x] = p.store.openBatches();
  p.at(1, 2); // the next window: key 0's post is past its margin, and the window's batch is due on key 1
  p.chain.makeSafe(); // its turn comes from a safe block in it
  const hand = new HandClock(p.clock);
  p.hooks.around = hangingSends(hand);
  const { run, calls } = await underDeadline(p, hand);
  assert.deepEqual([run.cut, run.error ?? null], [false, null], String(run.error));
  // Five looks of 5 s, then the new post's simulation: 2.5 s of the 8 s the last look gave.
  assert.deepEqual([run.ms, calls.filter((c) => c === "broadcast").length, calls.filter((c) => c === "simulate").length], [27_500, 10, 1]);
  assert.deepEqual([run.result!.posted, run.result!.unsimulated], [["w:1001"], 1]);
  assert.deepEqual(cancelNotSent(run.result!), [unsent(x!.root, x!.attempts[0]!.deadline, 22)]);
});

/**
 * Two posts of key 0 out at once, nonces 0 and 1, as a reorg that puts a landed post back under a later one leaves
 * them: written as the engine writes them and shown to the operator, both past their margin by now.
 */
async function twoOnOneKey(): Promise<{ p: P; roots: Hex[] }> {
  const p = await setup(1);
  const deadline = BigInt(Math.floor(p.clock.t / 1000)) + 60n;
  const roots: Hex[] = [];
  for (const nonce of [0, 1]) {
    const payload = buildBatch(Array.from({ length: 25 }, entry));
    const root = toHex(chunkAddress(payload)) as Hex;
    p.store.freeze({ root, slot: `w:${1000 + nonce}`, payload: toHex(payload) as Hex, entries: [], key: 0, at: p.clock.t });
    const sig = await p.chain.signPost(0, chunkAddress(payload), deadline, nonce);
    const tx = await p.chain.signPostFor(0, nonce, { payload, seq: nonce, deadline, sig }, { maxFeePerGas: 11_000_000n, maxPriorityFeePerGas: 1_000_000n, gas: 250_000n });
    p.store.attempt(root, { seq: nonce, deadline, sig: toHex(sig) as Hex, nonce }, tx);
    assert.equal(await p.chain.broadcast(tx.raw), null);
    roots.push(root);
  }
  p.advance(120);
  return { p, roots };
}

test("a send operator that answers slowly cuts every walk part way when the walk does not fit the deadline, as the start refuses: the lower nonce's cancel never goes, and its post is mined refused", async () => {
  // A request the cut comes before is given up, its transaction not taken: the case the deadline must never decide.
  const slow =
    (hand: HandClock, answerMs: number): Around =>
    async (name, args, go) => {
      if (name === "broadcast") await hand.sleep(answerMs, args[1] as AbortSignal | undefined);
      return go();
    };
  const run = async (deadlineMs: number, answerMs: number, ticks: number) => {
    const { p } = await twoOnOneKey();
    const hand = new HandClock(p.clock);
    p.hooks.around = slow(hand, answerMs);
    const ends: string[] = [];
    for (let k = 0; k < ticks; k++) {
      const t = await hand.run(runTick((h) => p.engine.tick(h), new AbortController().signal, { deadlineMs, settleMs: SETTLE_MS, onStuck: () => assert.fail("stuck"), clock: hand }));
      ends.push(t.cut ? (t.error as Error).message : "whole");
      p.advance(5);
    }
    p.hooks.around = null;
    const pooled = [p.chain.pooled(0, 0)!.kind, p.chain.pooled(0, 1)!.kind];
    p.chain.mine();
    return { ends, pooled, refused: p.chain.refused.map((r) => [r.nonce, r.reason]) };
  };
  // A 4 s deadline and sends of up to 3 s, answered at 2.9 s (the start refuses it: a walk of 9 s): each tick's walk
  // sends nonce 1's cancel, and is cut while nonce 0's is out.
  assert.throws(() => checkTiming({ tickSeconds: 5, deadlineSeconds: 4, sendTimeoutMs: 3_000, marginSeconds: 30, blockSeconds: 2 }), /walk of cancels/);
  assert.deepEqual(await run(4_000, 2_900, 3), {
    ends: Array<string>(3).fill("cut at the clock's cancels: deadline"),
    pooled: ["post", "cancel"],
    refused: [[0, "Expired"]],
  });
  // The defaults, the same operator answering at 2.4 s: the walk ends inside the deadline, both cancels in the pool.
  assert.doesNotThrow(() => checkTiming({ tickSeconds: 5, deadlineSeconds: 8, sendTimeoutMs: 2_500, marginSeconds: 30, blockSeconds: 2 }));
  assert.deepEqual(await run(8_000, 2_400, 1), { ends: ["whole"], pooled: ["cancel", "cancel"], refused: [] });
});

/** A market above every cancel's price by the upkeep, so the upkeep re-prices each cancel it sends. */
const MARKET = 10n ** 12n;

/**
 * One tick in which the operator gives no answer for nonce `silentNonce`'s cancel at every look and the market passes
 * every cancel's price before the upkeep. The upkeep's send of that nonce's re-price gets `upkeep` (taken by default);
 * every other send is answered. What was sent, at the look or the upkeep, as the silent cancel, a re-price or a first
 * cancel; whether each nonce's journaled cancel is the one in the pool, at the market; and the tick's alarm.
 */
async function afterSilentWalk(p: P, silentNonce: number, upkeep: string | null = null) {
  let looking = true;
  const sent: { at: "look" | "upkeep"; nonce: number; raw: Hex }[] = [];
  p.hooks.around = async (name, args, go) => {
    if (name === "baseFee") {
      looking = false; // the tick's last look is over: its next sends are the upkeep's
      p.chain.baseFeeWei = MARKET;
    }
    if (name !== "broadcast") return go();
    const raw = args[0] as Hex;
    const { nonce } = p.chain.txOf(raw)!;
    sent.push({ at: looking ? "look" : "upkeep", nonce, raw });
    if (nonce !== silentNonce) return go();
    if (looking) return noAnswer("eth_sendRawTransaction: fetch failed");
    return upkeep ?? go();
  };
  const { r } = await p.tick();
  p.hooks.around = null;
  const cancel = (n: number) => p.store.lane(0).find((a) => a.nonce === n)!.cancel!;
  const silentRaw = sent.find((s) => s.nonce === silentNonce)!.raw;
  return {
    sent: sent.map((s) => [s.at, s.nonce, s.raw === silentRaw ? "silent" : s.raw === cancel(s.nonce).raw ? "re-priced" : "first"]),
    pooled: [0, 1].filter((n) => p.chain.pooled(0, n) !== null).map((n) => [p.chain.pooled(0, n)!.hash === cancel(n).hash, cancel(n).maxFeePerGas >= MARKET]),
    alarm: [r.silentCancels.map((c) => c.root), r.sendSilentSeconds, cancelNotSent(r).length],
  };
}

/** One post of key 0 past its margin. */
async function onePastMargin(): Promise<{ p: P; root: Hex }> {
  const p = await setup(1);
  await pending(p);
  p.at(0, 270);
  return { p, root: p.store.openBatches()[0]!.root };
}

test("the upkeep still sends a cancel it signs anew for a key whose walk got no answer this tick: the re-price of the silent one, and before it the re-price of one above it; once taken, the tick says no cancel unsent", async () => {
  // The market passes every cancel's price by the upkeep, and the operator, silent at every look for one nonce's
  // cancel, answers by then: what the upkeep re-prices is another transaction, and goes. It is in the pool when the
  // tick ends, so the tick does not page for it.
  // One post past its margin: its cancel twice at each of the four looks, no answer; in the upkeep its re-price.
  const { p: one } = await onePastMargin();
  assert.deepEqual(await afterSilentWalk(one, 0), {
    sent: [...Array.from({ length: 8 }, () => ["look", 0, "silent"]), ["upkeep", 0, "re-priced"]],
    pooled: [[true, true]],
    alarm: [[], null, 0],
  });
  // Two: nonce 1's cancel taken at every look, nonce 0's then twice with no answer; in the upkeep both re-priced and
  // sent, highest first.
  const { p: two } = await twoOnOneKey();
  assert.deepEqual(await afterSilentWalk(two, 0), {
    sent: [...Array.from({ length: 4 }, () => [["look", 1, "first"], ["look", 0, "silent"], ["look", 0, "silent"]]).flat(), ["upkeep", 1, "re-priced"], ["upkeep", 0, "re-priced"]],
    pooled: [
      [true, true],
      [true, true],
    ],
    alarm: [[], null, 0],
  });
});

test("the alarm for a cancel the looks got no answer for stands unless the upkeep's send of that cancel is taken: not when it is refused or unanswered, nor when only a cancel above it is taken", async () => {
  for (const [upkeep, why] of [
    ["replacement transaction underpriced", "refused: not in the pool"],
    [noAnswer("eth_sendRawTransaction: fetch failed"), "no answer again"],
  ] as const) {
    const { p, root } = await onePastMargin();
    const got = await afterSilentWalk(p, 0, upkeep);
    assert.deepEqual([got.sent.at(-1), got.pooled, got.alarm], [["upkeep", 0, "re-priced"], [[false, true]], [[root], 0, 1]], why);
  }
  // The cancel above it re-priced and taken, its own re-price with no answer: the alarm is the silent one's still.
  const { p, roots } = await twoOnOneKey();
  const got = await afterSilentWalk(p, 0, noAnswer("eth_sendRawTransaction: fetch failed"));
  assert.deepEqual([got.sent.slice(-2), got.alarm], [[["upkeep", 1, "re-priced"], ["upkeep", 0, "re-priced"]], [[roots[0]], 0, 1]]);
});

test("a tick cut or failed after its clock's step got no answer for a cancel hands back its report so far, the alarm in it", async () => {
  for (const how of ["cut", "failed"] as const) {
    const p = await setup(1);
    await pending(p);
    const [x] = p.store.openBatches();
    p.at(0, 270);
    const ctl = new AbortController();
    p.hooks.around = async (name, args, go) => {
      if (name === "broadcast") return noAnswer("eth_sendRawTransaction: fetch failed");
      if (how === "cut" && name === "posters" && args[0] === "latest") {
        ctl.abort(new Stopped("deadline"));
        return new Promise(() => {});
      }
      if (how === "failed" && name === "nonce" && args[1] !== "pending") return 7;
      return go();
    };
    const e = await ending(p.engine.tick({ signal: ctl.signal }));
    if (how === "cut") assert.deepEqual([e instanceof TickCut, (e as TickCut).step], [true, "the latest read"], String(e));
    else assert.match((e as Error).message, /^gas key 0 has sent 7 transactions, the journal holds 1$/);
    assert.deepEqual(cancelNotSent(reportOf(e)), [unsent(x!.root, x!.attempts[0]!.deadline, 0)], how);
  }
});

test("a cancel is said unsent from its first send with no answer: a walk cut while the send again is out hands back the alarm, and an answer to the send again takes it back, a refusal as much as a yes", async () => {
  // The answer to the send again; the tick is cut there when it is still out, else at its first read.
  for (const [again, said] of [
    ["out at the cut", true],
    ["taken", false],
    ["replacement transaction underpriced", false],
  ] as const) {
    const p = await setup(1);
    await pending(p);
    const [x] = p.store.openBatches();
    p.at(0, 270);
    const ctl = new AbortController();
    const cut = () => (ctl.abort(new Stopped("deadline")), new Promise<never>(() => {}));
    let sends = 0;
    p.hooks.around = async (name, args, go) => {
      if (name === "broadcast" && ++sends === 1) return noAnswer("eth_sendRawTransaction: no answer in 2500 ms");
      if (name === "broadcast") return again === "out at the cut" ? cut() : again === "taken" ? go() : again;
      if (name === "posters" && args[0] === "finalized") return cut();
      return go();
    };
    const e = await ending(p.engine.tick({ signal: ctl.signal }));
    assert.deepEqual([(e as TickCut).step, sends], [again === "out at the cut" ? "the clock's cancels" : "the finalised read", 2], again);
    assert.deepEqual(cancelNotSent(reportOf(e)), said ? [unsent(x!.root, x!.attempts[0]!.deadline, 0)] : [], again);
  }
});

test("the keys' cancels go at once, one key's slow send never holding another's; so do the keys' nonces and receipts, the base fee beside them", async () => {
  const p = await setup(2);
  // A post out on each key: the window's batch, then a booked one two seconds on.
  const start = Math.floor(T0 / 1000) + 2;
  p.store.addBooking(makeBooking(start - 3600, start, 18 * 12, TILL, "a", 1) as Booking, T0);
  await pending(p);
  p.advance(2);
  await p.tick();
  assert.deepEqual(p.store.openBatches().map((x) => x.key).sort(), [0, 1]);
  p.at(0, 270);
  let flying = 0;
  const most: Record<string, number> = {};
  p.hooks.around = async (name, _args, go) => {
    const kind = name === "broadcast" ? "sends" : name === "nonce" || name === "baseFee" ? "asks" : null;
    if (kind === null) return go();
    most[kind] = Math.max(most[kind] ?? 0, ++flying);
    // Held until every call started in the same turn of the loop is in flight with it.
    await new Promise((r) => setImmediate(r));
    flying--;
    return go();
  };
  const { r, calls } = await p.tick();
  assert.deepEqual(r.cancelled.length, 2, "both were past their margin");
  assert.deepEqual(until(calls, "posters finalized"), ["signCancel", "signCancel", "broadcast", "broadcast"]);
  assert.deepEqual(most, { sends: 2, asks: 3 }, "both cancels in flight together; both nonces and the base fee together");
});

test("a key whose nonce gets no answer is left as it is for the tick, and says so; the other keys go on, and the new post takes one of them", async () => {
  const p = await setup(2);
  p.store.add(entry(), TILL, T0);
  p.hooks.around = async (name, args, go) => (name === "nonce" && args[0] === 0 ? Promise.reject(new Error("eth_getTransactionCount: rate limit exceeded")) : go());
  const { r } = await p.tick();
  assert.deepEqual([r.failed, r.posted, p.chain.sent.map((s) => s.key)], [["the nonce of gas key 0: eth_getTransactionCount: rate limit exceeded"], ["w:1000"], [1]]);
  assert.deepEqual(alarms(r), ["read failed: the nonce of gas key 0: eth_getTransactionCount: rate limit exceeded"]);
  // The key with a post out and no nonce this tick: nothing of it is sent again, raised or cancelled by the upkeep.
  p.chain.censorPosts = true;
  p.hooks.around = async (name, args, go) => (name === "nonce" && args[0] === 1 ? Promise.reject(new Error("no answer")) : go());
  p.advance(31); // a re-send is due
  const again = await p.tick();
  assert.deepEqual([again.r.failed.length, again.calls.includes("broadcast"), again.r.skipped.length], [1, false, 0]);
  p.hooks.around = null;
  p.advance(1);
  assert.equal((await p.tick()).calls.filter((c) => c === "broadcast").length, 1, "its nonce known again: the re-send goes");
});

test("with no base fee nothing can be priced: the tick sends nothing more and says so, its reads, its cancels and its other alarms all done", async () => {
  const p = await setup(1);
  await pending(p);
  const [x] = p.store.openBatches();
  p.at(0, 270);
  p.hooks.around = async (name, _args, go) => (name === "baseFee" ? Promise.reject(new Error("eth_getBlockByNumber: no answer in 2500 ms")) : go());
  const { r, calls } = await p.tick();
  assert.deepEqual(r.failed, ["the base fee: eth_getBlockByNumber: no answer in 2500 ms"]);
  assert.deepEqual([r.cancelled, p.chain.pooled(0, 0)!.kind], [[x!.root], "cancel"], "the clock's cancel went before");
  assert.deepEqual(calls.slice(calls.indexOf("baseFee")), ["baseFee", "nonce"], "nothing after the questions");
  assert.equal(typeof r.clockOffset, "number", "the report is whole");
  // A gas key that has sent what the journal never held is no failed question: the tick still refuses.
  p.hooks.around = async (name, args, go) => (name === "nonce" && args[1] !== "pending" ? 7 : go());
  await assert.rejects(p.tick(), /gas key 0 has sent 7 transactions, the journal holds 1/);
});

/** Two keys, each with a post out and past its margin. */
async function twoDue(): Promise<P> {
  const p = await setup(2);
  const start = Math.floor(T0 / 1000) + 2;
  p.store.addBooking(makeBooking(start - 3600, start, 18 * 12, TILL, "a", 1) as Booking, T0);
  await pending(p);
  p.advance(2);
  await p.tick();
  assert.deepEqual(p.store.openBatches().map((x) => x.key).sort(), [0, 1]);
  p.at(0, 270);
  return p;
}

test("calls made at once have all ended when the tick ends, whichever failed first; a cut among them ends the tick as cut, whatever failed beside it", async () => {
  // One key's signing fails at once while the other key's send is still out.
  const p = await twoDue();
  let out = 0;
  let failed = false;
  p.hooks.around = async (name, _args, go) => {
    if (name === "signCancel" && !failed) {
      failed = true;
      throw new Error("the signer failed");
    }
    if (name !== "broadcast") return go();
    out++;
    for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
    out--;
    return go();
  };
  await assert.rejects(p.tick(), /the signer failed/);
  assert.equal(out, 0, "nothing of the tick still running behind its error");
  // The same failure, and the tick cut while the other key's send is out.
  const q = await twoDue();
  const ctl = new AbortController();
  failed = false;
  q.hooks.around = async (name, _args, go) => {
    if (name === "signCancel" && !failed) {
      failed = true;
      throw new Error("the signer failed");
    }
    if (name === "broadcast") ctl.abort(new Stopped("deadline"));
    return go();
  };
  const e = await q.engine.tick({ signal: ctl.signal }).then(
    () => null,
    (e: unknown) => e,
  );
  assert.ok(e instanceof TickCut, String(e));
  assert.equal(e.step, "the clock's cancels");
});

test("a request the port never ends is ended by the cut all the same: the tick ends there and names its step", async () => {
  const p = await setup(1);
  const ctl = new AbortController();
  // A port that does not watch the signal, in front of an operator that never answers.
  p.hooks.around = (name, args, go) => (name === "posters" && args[0] === "safe" ? new Promise(() => {}) : go());
  const tick = p.engine.tick({ signal: ctl.signal }).then(
    () => "ended whole",
    (e: unknown) => e,
  );
  await new Promise((r) => setTimeout(r, 20));
  ctl.abort(new Stopped("deadline"));
  const got = await Promise.race([tick, new Promise((r) => setTimeout(() => r("still waiting 500 ms after the cut"), 500))]);
  assert.ok(got instanceof TickCut, String(got));
  assert.equal(got.step, "the safe read");
});

test("the longest a tick went without a look is named by the step its time went in, not the step it ended in", async () => {
  const p = await setup(1);
  p.hooks.around = async (name, args, go) => {
    const got = await go();
    if (name === "posters" && args[0] === "latest") p.clock.t += 6_000;
    return got;
  };
  // Between the look before the latest read and the next: that read, then the cancels the read calls for.
  assert.deepEqual((await p.tick()).r.stretch, { ms: 6_000, step: "the latest read" });
});

test("a tick asks for one budget of payloads: half for the finalised read, oldest first, then what is left for the safe and the latest, newest first", async () => {
  /** The budgets of the last of `lefts.length` ticks, each tick's reads leaving so many batches unasked. */
  const run = async (cfg: Partial<EngineConfig>, asked: Record<BlockTag, number>, lefts: Partial<Record<BlockTag, number>>[] = [{}]) => {
    const p = await setup(1, cfg);
    let seen: [string, unknown][] = [];
    let left: Partial<Record<BlockTag, number>> = {};
    p.hooks.around = async (name, args, go) => {
      if (name !== "posters") return go();
      const tag = args[0] as BlockTag;
      seen.push([tag, (args[4] as { payloadBudget?: unknown } | undefined)?.payloadBudget]);
      return { ...((await go()) as object), payloadsAsked: asked[tag], payloadsLeft: left[tag] ?? 0 };
    };
    for (left of lefts) {
      seen = [];
      await p.tick();
      p.advance(3);
    }
    return seen;
  };
  assert.deepEqual(await run({}, { finalized: 0, safe: 0, latest: 0 }), [
    ["finalized", { max: 8, first: "oldest" }],
    ["safe", { max: 8, first: "newest" }],
    ["latest", { max: 16, first: "newest" }],
  ]);
  assert.deepEqual(await run({}, { finalized: 8, safe: 4, latest: 4 }), [
    ["finalized", { max: 8, first: "oldest" }],
    ["safe", { max: 4, first: "newest" }],
    ["latest", { max: 4, first: "newest" }],
  ]);
  assert.deepEqual(await run({}, { finalized: 2, safe: 4, latest: 0 }), [
    ["finalized", { max: 8, first: "oldest" }],
    ["safe", { max: 7, first: "newest" }],
    ["latest", { max: 10, first: "newest" }],
  ]);
  const none = { finalized: 0, safe: 0, latest: 0 };
  const first = async (cfg: Partial<EngineConfig>, lefts: Partial<Record<BlockTag, number>>[]) => ((await run(cfg, none, lefts))[2]![1] as { max: number }).max;
  for (const tag of ["finalized", "safe", "latest"] as const) assert.equal(await first({}, [{ [tag]: 1 }, {}]), 40, `behind after a ${tag} read cut short`);
  assert.equal(await first({}, [{ latest: 1 }, {}, {}]), 16, "caught up");
  assert.equal(await first({ payloadsPerTick: 3 }, [{ latest: 1 }, {}]), 3, "the configuration's budget holds behind too");
  assert.deepEqual(
    (await run({ payloadsPerTick: 3 }, { finalized: 2, safe: 1, latest: 0 })).map(([, b]) => (b as { max: number }).max),
    [2, 1, 0],
    "a budget from the configuration: the larger half is the finalised read's",
  );
});

test("a read shows another batch carrying an entry of our post and the tick ends before its cancel: the next tick's first step cancels from the journal, with no read", async () => {
  for (const restarted of [false, true]) {
    const p = await setup(1);
    const es = await pending(p, 4);
    const [x] = p.store.openBatches();
    p.at(0, 100); // far from its margin
    p.chain.external(carrying(es[0]!), OTHER);
    // The tick dies as it goes to cancel: the read is in the journal, the cancel is not.
    p.hooks.around = async (name, _args, go) => (name === "signCancel" ? Promise.reject(new Error("the process stopped here")) : go());
    await assert.rejects(p.tick(), /the process stopped here/);
    p.hooks.around = null;
    assert.deepEqual([x!.elsewhere !== null, x!.attempts[0]!.cancel, p.chain.pooled(0, 0)!.kind], [true, null, "post"]);
    if (restarted) await p.restart();
    for (const tag of TAGS) p.chain.failReads.add(tag);
    p.advance(1);
    const { r, calls } = await p.tick();
    assert.deepEqual([calls.slice(0, 2), r.cancelled, p.chain.pooled(0, 0)!.kind], [["signCancel", "broadcast"], [x!.root], "cancel"], `restarted ${restarted}: still ${298 - 101} s before its deadline`);
    // And it never lands beside the other batch.
    p.chain.failReads.clear();
    p.chain.censorPosts = false;
    p.chain.mine();
    assert.equal(occurrences(p.chain, es[0]!), 1);
    assert.deepEqual(p.chain.refused, []);
    p.store.close();
  }
});

test("our post in a block is public and never due a cancel for what another batch carries: only the margin cancels it", async () => {
  const p = await setup(1);
  const es = await pending(p, 4);
  const [x] = p.store.openBatches();
  p.chain.censorPosts = false;
  p.chain.mine();
  p.at(0, 100);
  p.chain.external(carrying(es[0]!), OTHER);
  await p.tick();
  assert.deepEqual([x!.public, x!.elsewhere !== null], [true, true]);
  p.advance(5);
  for (const tag of TAGS) p.chain.failReads.add(tag);
  assert.deepEqual((await p.tick()).r.cancelled, [], "landed first, its bytes public: left as it is");
});

test("a batch a read shows without its bytes: its root is journaled and alarmed on every tick until its bytes come, though it leaves the chain; nothing is held back for it", async () => {
  const p = await setup(1);
  const e = entry();
  p.store.add(e, TILL, T0);
  const payload = carrying(e);
  const root = toHex(chunkAddress(payload)) as Hex;
  p.chain.hidden.add(root);
  p.chain.external(payload, OTHER);
  const unread = (r: { unread: unknown }, line: string | null) => assert.deepEqual([alarms(r as never).find((l) => l.startsWith("unread: ")) ?? null], [line]);
  const says = (gone: string) => `unread: 1 batch(es) a read showed in a block without their bytes${gone} (first ${root}): an entry one carries could go out in another payload`;
  const shown = await p.tick();
  unread(shown.r, says(", 0 of them in no block now"));
  assert.deepEqual([shown.r.filler, [...p.store.unread]], [true, [root]], "while a read shows it so, filler only; and its root is kept");
  p.advance(2);
  unread((await p.tick()).r, says(", 0 of them in no block now"));
  const notes = readFileSync(join(p.dir, "journal"), "utf8").split("\n").filter((l) => l.includes('"t":"unread"'));
  assert.equal(notes.length, 1, "written once, however many reads show it so");
  // The block that held it is replaced: no read shows it now, and nothing but the journal knows it stood there.
  p.chain.reorg(1);
  p.advance(2);
  await p.restart();
  const gone = await p.tick();
  unread(gone.r, says(", 1 of them in no block now"));
  assert.deepEqual([gone.r.filler, gone.r.held], [false, 0], "no hold: a set that never returns must not stop the other");
  // With no latest read the tick cannot say where it stands, and still says it is there.
  p.chain.failReads.add("latest");
  p.advance(2);
  unread((await p.tick()).r, says(""));
  p.chain.failReads.clear();
  // It comes back with its bytes: bound, and the note ends; kept so by the journal.
  p.chain.hidden.clear();
  p.chain.external(payload, OTHER);
  p.advance(2);
  const back = await p.tick();
  unread(back.r, null);
  assert.deepEqual([...p.store.unread], []);
  await p.restart();
  assert.deepEqual([...p.store.unread], []);
});

test("a tick cut before its latest read still says what is unread: what the journal held at its start, and what a read of its own noted", async () => {
  const shownWithout = async (safe: boolean) => {
    const p = await setup(1);
    const e = entry();
    p.store.add(e, TILL, T0);
    const payload = carrying(e);
    const root = toHex(chunkAddress(payload)) as Hex;
    p.chain.hidden.add(root);
    p.chain.external(payload, OTHER);
    if (safe) p.chain.makeSafe();
    return { p, root };
  };
  /** One tick, cut at the read of `at` (a tag), or at the base fee's question. */
  const cutAt = async (p: P, at: BlockTag | "baseFee") => {
    const ctl = new AbortController();
    p.hooks.around = async (name, args, go) => ((at === "baseFee" ? name === at : name === "posters" && args[0] === at) ? (ctl.abort(new Stopped("deadline")), new Promise<never>(() => {})) : go());
    const e = await ending(p.engine.tick({ signal: ctl.signal }));
    p.hooks.around = null;
    return e as TickCut;
  };
  const says = (root: Hex, gone = "") => `unread: 1 batch(es) a read showed in a block without their bytes${gone} (first ${root}): an entry one carries could go out in another payload`;
  const unreadLines = (e: TickCut) => alarms(reportOf(e)).filter((l) => l.startsWith("unread: "));
  // Noted by an earlier tick; this one cut at its first read: the journal's note, where it stands unknown.
  const held = await shownWithout(false);
  await held.p.tick();
  held.p.advance(2);
  const first = await cutAt(held.p, "finalized");
  assert.deepEqual([first.step, unreadLines(first)], ["the finalised read", [says(held.root)]]);
  // Noted by this tick's own safe read, then cut at its latest: said too.
  const fresh = await shownWithout(true);
  const latest = await cutAt(fresh.p, "latest");
  assert.deepEqual([latest.step, [...fresh.p.store.unread], unreadLines(latest)], ["the latest read", [fresh.root], [says(fresh.root)]]);
  // Cut after its latest read judged them: that judgement stands, where they stand included.
  const judged = await shownWithout(false);
  await judged.p.tick();
  judged.p.advance(2);
  const upkeep = await cutAt(judged.p, "baseFee");
  assert.deepEqual([upkeep.step, unreadLines(upkeep)], ["the keys' nonces and receipts", [says(judged.root, ", 0 of them in no block now")]]);
});

test("a batch without its bytes is not noted when it is final already, or one of ours; taken in as final, a note ends", async () => {
  // Final already: it cannot leave the chain, and the finalised read holds everything behind it anyway.
  const p = await setup(1);
  const payload = carrying(entry());
  const root = toHex(chunkAddress(payload)) as Hex;
  p.chain.hidden.add(root);
  p.chain.external(payload, OTHER);
  p.chain.finalise();
  const fin = await p.tick();
  assert.deepEqual([[...p.store.unread], fin.r.filler, alarms(fin.r).some((l) => l.startsWith("unread"))], [[], true, false]);
  // One of ours: the journal has its bytes, whatever the read gives.
  const q = await setup(1);
  q.store.add(entry(), TILL, T0);
  await q.tick();
  q.chain.mine();
  q.chain.hidePayloads = true;
  q.advance(1);
  await q.tick();
  assert.deepEqual([[...q.store.unread], q.store.openBatches()[0]!.public], [[], true]);
  // Noted while unsafe, then final and read with its bytes: taken in, and the note is gone.
  const s = await setup(1);
  s.chain.hidden.add(root);
  s.chain.external(payload, OTHER);
  await s.tick();
  assert.deepEqual([...s.store.unread], [root]);
  s.chain.hidden.clear();
  s.chain.finalise();
  s.advance(1);
  const taken = await s.tick();
  assert.deepEqual([taken.r.finalised, [...s.store.unread]], [1, []]);
  // Its bytes bound from an earlier read: a later read that shows it without them takes nothing away.
  const b = await setup(1);
  b.chain.external(payload, OTHER);
  await b.tick();
  b.chain.hidden.add(root);
  b.advance(1);
  const hid = await b.tick();
  assert.deepEqual([[...b.store.unread], alarms(hid.r).some((l) => l.startsWith("unread"))], [[], false]);
  // Every place it carries final in another batch by the time its bytes are read: nothing is left to bind, and the
  // note ends all the same, in the journal too.
  const f = await setup(1);
  const es = Array.from({ length: 25 }, entry);
  const again = buildBatch([...es].reverse());
  const noted = toHex(chunkAddress(again)) as Hex;
  f.chain.external(buildBatch(es), OTHER);
  f.chain.finalise();
  f.chain.hidden.add(noted);
  f.chain.external(again, OTHER);
  await f.tick();
  assert.deepEqual([...f.store.unread], [noted]);
  f.chain.hidden.clear();
  f.advance(1);
  await f.tick();
  assert.deepEqual([...f.store.unread], []);
  await f.restart();
  assert.deepEqual([...f.store.unread], []);
});

test("a place of a batch of ours, retired and in no block, handed in again: said once, on the next tick; nothing when the batch stands in a block, ours or the other set's", async () => {
  for (const how of ["in no block", "posted by the other set", "still open"] as const) {
    const p = await setup(1);
    await p.tick(); // nothing queued: filler only
    const [x] = p.store.openBatches();
    p.chain.mine();
    p.advance(1);
    await p.tick();
    assert.equal(x!.public, true);
    if (how !== "still open") {
      // A reorg drops it; dead at a safe block past its deadline with no entry waiting: retired.
      p.chain.reorg(1);
      p.at(0, 305);
      p.chain.makeSafe();
      assert.deepEqual((await p.tick()).r.retired, [x!.root]);
    }
    // The same bytes in a block again, from the other set: the place lands with them.
    if (how === "posted by the other set") p.chain.external(fromHex(x!.payload!), OTHER);
    assert.equal(p.store.add(entryAt(fromHex(x!.payload!), 5), "open", p.clock.t), "duplicate");
    p.advance(1);
    const line = `duplicate not kept: an entry handed in is bound to ${x!.root}, a batch of ours retired and in no block; it lands only if the other set posts those bytes`;
    assert.deepEqual(alarms((await p.tick()).r).filter((l) => l.startsWith("duplicate")), how === "in no block" ? [line] : [], how);
    p.advance(1);
    assert.deepEqual(alarms((await p.tick()).r).filter((l) => l.startsWith("duplicate")), [], "once");
  }
});

test("the duplicate line is in the report a tick cut or failed after it hands back, and is not said again", async () => {
  for (const how of ["cut", "failed"] as const) {
    const p = await setup(1);
    await p.tick(); // nothing queued: filler only
    const [x] = p.store.openBatches();
    p.chain.mine();
    p.advance(1);
    await p.tick();
    p.chain.reorg(1);
    p.at(0, 305);
    p.chain.makeSafe();
    assert.deepEqual((await p.tick()).r.retired, [x!.root]);
    assert.equal(p.store.add(entryAt(fromHex(x!.payload!), 5), "open", p.clock.t), "duplicate");
    p.advance(1);
    // Ended at the keys' questions, after the line was taken from the store.
    const ctl = new AbortController();
    p.hooks.around = async (name, args, go) => {
      if (how === "cut" && name === "baseFee") {
        ctl.abort(new Stopped("deadline"));
        return new Promise(() => {});
      }
      if (how === "failed" && name === "nonce" && args[1] !== "pending") return 7;
      return go();
    };
    const e = await ending(p.engine.tick({ signal: ctl.signal }));
    if (how === "cut") assert.deepEqual([e instanceof TickCut, (e as TickCut).step], [true, "the keys' nonces and receipts"], String(e));
    else assert.match((e as Error).message, /^gas key 0 has sent 7 transactions/);
    const line = `duplicate not kept: an entry handed in is bound to ${x!.root}, a batch of ours retired and in no block; it lands only if the other set posts those bytes`;
    assert.deepEqual(alarms(reportOf(e)).filter((l) => l.startsWith("duplicate")), [line], how);
    p.hooks.around = null;
    p.advance(1);
    assert.deepEqual(alarms((await p.tick()).r).filter((l) => l.startsWith("duplicate")), [], `${how}: once`);
  }
});

test("the clock's distance from the chain is taken as the latest block was named, not after a slow read: a clock behind is not hidden by it", async () => {
  const slow = async (clockOff: number, readSeconds: number, age: number | undefined) => {
    const p = await setup(1);
    p.advance(60);
    p.chain.mineEmpty(1);
    p.chain.heartbeat = false;
    p.advance(clockOff);
    p.hooks.around = async (name, args, go) => {
      if (name !== "posters" || args[0] !== "latest") return go();
      const got = (await go()) as object;
      p.clock.t += readSeconds * 1000;
      return age === undefined ? got : { ...got, headsAgeMs: age * 1000 };
    };
    const { r } = await p.tick();
    return { offset: r.clockOffset, line: alarms(r).find((l) => l.startsWith("clock: ")) ?? null, vetoed: r.vetoed };
  };
  // Five seconds behind, and the read's records and payloads took five: the heads were named five seconds ago.
  const behind = await slow(-5, 5, 5);
  assert.deepEqual([behind.offset, behind.vetoed], [-5, false]);
  assert.match(behind.line ?? "", /clock is -5 s from the latest block's time \(alarm past 10 s ahead, 3 s behind\)/);
  // In step, and a slow read: no alarm for the read's own time. But nothing is sent on a block named 12 s ago: the
  // veto is judged by the clock now, past the 10 s freshness.
  assert.deepEqual(await slow(0, 12, 12), { offset: 0, line: null, vetoed: true });
  // A port that does not say when the heads came is taken at its return, as before.
  assert.equal((await slow(0, 4, undefined)).offset, 4);
});

test("the freshness veto at its edges, to the millisecond: a latest block exactly the window from the clock is fresh, one millisecond more is not, the clock ahead or behind", async () => {
  const vetoedAt = async (fromBlockMs: number) => {
    const p = await setup(1);
    p.advance(60);
    p.chain.mineEmpty(1);
    p.chain.heartbeat = false;
    p.clock.t = Number(p.chain["head"].time) * 1000 + fromBlockMs;
    const { r } = await p.tick();
    return r.vetoed;
  };
  const F = CFG.freshnessSeconds * 1000;
  const edges = [0, F, F + 1, -F, -F - 1];
  const got: boolean[] = [];
  for (const ms of edges) got.push(await vetoedAt(ms));
  assert.deepEqual(got, [false, false, true, false, true]);
});

test("a read whose block an operator no longer serves is quiet, as one behind the points is; either is an alarm once its tag has given no read for too long", async () => {
  for (const kind of ["block-unavailable", "behind-checkpoint"] as const) {
    const p = await setup(1);
    await p.tick();
    let bad: readonly BlockTag[] = ["latest"];
    let loud = false;
    p.hooks.around = async (name, args, go) => {
      if (name !== "posters" || !bad.includes(args[0] as BlockTag)) return go();
      throw loud ? new SyncError("rpc", "operator b: no answer") : new SyncError(kind, `the ${String(args[0])} block gave no answer at its hash`);
    };
    const quiet = (r: { behind: BlockTag[]; unavailable: BlockTag[] }) => (kind === "behind-checkpoint" ? r.behind : r.unavailable);
    p.advance(60);
    const at60 = await p.tick();
    assert.deepEqual([quiet(at60.r), at60.r.failed, alarms(at60.r)], [["latest"], [], []], `${kind}: a state, not a failure, and within 60 s no alarm`);
    p.advance(1);
    const at61 = await p.tick();
    assert.deepEqual(alarms(at61.r), [`no latest read for 61 s (alarm past 60 s): ${kind}: the latest block gave no answer at its hash`], kind);
    // A read that fails outright in between is its own loud line, and does not start the count again.
    loud = true;
    p.advance(9);
    assert.deepEqual(alarms((await p.tick()).r), ["read failed: latest: rpc: operator b: no answer"]);
    loud = false;
    p.advance(1);
    assert.deepEqual((await p.tick()).r.noRead.map((n) => [n.tag, n.seconds]), [["latest", 71]]);
    // A read that answers ends it.
    bad = [];
    p.advance(1);
    assert.deepEqual(alarms((await p.tick()).r), []);
    bad = ["latest"];
    p.advance(60);
    assert.deepEqual(alarms((await p.tick()).r), [], "counted from the last read that answered");
    // The finalised tag moves in minutes: its bound is half an hour.
    bad = ["finalized", "safe"];
    p.advance(61);
    assert.deepEqual((await p.tick()).r.noRead.map((n) => n.tag), ["safe"]);
    p.advance(1740);
    assert.deepEqual((await p.tick()).r.noRead.map((n) => [n.tag, n.seconds]), [["finalized", 1801], ["safe", 1801]]);
    // A tag that has given no read since the poster started is counted from its first try.
    const q = await setup(1);
    q.hooks.around = async (name, args, go) => (name === "posters" && args[0] === "safe" ? Promise.reject(new SyncError(kind, "no answer at its hash")) : go());
    assert.deepEqual((await q.tick()).r.noRead, []);
    q.advance(61);
    assert.deepEqual((await q.tick()).r.noRead.map((n) => [n.tag, n.seconds]), [["safe", 61]]);
  }
});
