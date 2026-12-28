// The sending rules and the turns as a seeded property (the runner and the oracle are in property-schedule.ts).
// PROP_RUNS (default 20) schedules of PROP_STEPS (default 600) steps, from seed PROP_SEED (default 1); set them higher
// for a sweep. A failure names its seed: test/property-schedule.ts runs one again with a trace. Each control breaks one
// rule the design settled and must fail the same oracle within the same schedules (CONTROL_SEEDS, default PROP_RUNS):
// a control that needs more schedules than the property runs would show the runs too few to guard that rule. Three
// run in scenes of their own instead, driven by hand on the real Engine, since the schedules reach their harm too
// seldom: "bare-dropped", "never-asks", and "no-clock-cancel" (about one schedule in ten at every rate-limit scale, so
// 20 caught it only about 88% of the time). An excuse no schedule has needed is a tripwire (TRIPWIRES): a sweep that reaches one fails.

import { test } from "node:test";
import assert from "node:assert/strict";
import { buildBatch, chunkAddress, keccakString, toHex } from "../../src/index.ts";
import { RpcError } from "../../src/chain/index.ts";
import { RpcChain } from "../src/chain.ts";
import { payloadIds } from "../src/engine.ts";
import { FakeChain } from "./fake-chain.ts";
import {
  boundary,
  frontRunExcused,
  frontRunExcusedByRoot,
  hungSend,
  judging,
  putBackLate,
  rateLimited,
  rateScale,
  runSchedule,
  stats,
  unattended,
  worstOf,
  type Control,
  type JudgeInputs,
  type Scene,
  type SetName,
  type Sighting,
  type TickRecord,
  type Verdict,
} from "./property-schedule.ts";

const RUNS = Number(process.env.PROP_RUNS ?? 20);
const STEPS = Number(process.env.PROP_STEPS ?? 600);
const FIRST = Number(process.env.PROP_SEED ?? 1);
const CONTROL_SEEDS = Number(process.env.CONTROL_SEEDS ?? RUNS);
// PROP_PROFILE=base, by hand: the real window and Base's measured safe and finalised lags (slower; see Options).
const PROFILE = process.env.PROP_PROFILE ?? "fast";
if (PROFILE !== "fast" && PROFILE !== "base") throw new Error(`PROP_PROFILE: "fast" or "base", not "${PROFILE}"`);
// Each seed runs the rate limits at its own scale (rateScale: none, 0.3, 1 in turn); PROP_RATE_LIMITS sets one scale
// for every seed, for a sweep by hand.
const RATE = process.env.PROP_RATE_LIMITS;
if (RATE !== undefined && !(Number(RATE) >= 0)) throw new Error(`PROP_RATE_LIMITS: a scale of 0 or more, not "${RATE}"`);
const OPTS = { profile: PROFILE, ...(RATE === undefined ? {} : { rateLimits: Number(RATE) }) } as const;
const scaleOf = (seed: number) => (RATE === undefined ? rateScale(seed) : Number(RATE));

/**
 * The excuses no schedule here has needed (all found in review): a refusal mined after a reorg put its post back late;
 * a pair whose later payload's cancel lost the race; a bare sighting; a refusal excused only by a send its operator
 * held; and a "cancel not sent" alarm owed by no one, the upkeep's send at that nonce having
 * been taken. Each is a tripwire, not an excuse: the first schedule that needs one fails, with its seed, and a person
 * judges that case before it is allowed.
 */
const TRIPWIRES = ["putBackLate", "publicPairsLostRace", "publicPairsBare", "downByHungSend", "silentOutInUpkeep"] as const;

test(`privacy, turns and no refusal on chain, over ${RUNS} seeded schedules of ${STEPS} steps (${PROFILE})`, async (t) => {
  const problems: string[] = [];
  const fired: string[] = [];
  const byScale = new Map<number, { seeds: number; problems: number; bare: number; rateLimited: number }>();
  for (let seed = FIRST; seed < FIRST + RUNS; seed++) {
    const [bare, limited] = [stats.publicPairsBare, stats.rateLimited];
    const wires = TRIPWIRES.map((k) => stats[k]);
    const got = await runSchedule(seed, STEPS, null, "none", OPTS);
    problems.push(...got);
    TRIPWIRES.forEach((k, i) => stats[k] > wires[i]! && fired.push(`${k} at seed ${seed}`));
    const row = byScale.get(scaleOf(seed)) ?? { seeds: 0, problems: 0, bare: 0, rateLimited: 0 };
    byScale.set(scaleOf(seed), { seeds: row.seeds + 1, problems: row.problems + got.length, bare: row.bare + stats.publicPairsBare - bare, rateLimited: row.rateLimited + stats.rateLimited - limited });
  }
  for (const [scale, row] of [...byScale].sort(([a], [b]) => a - b)) t.diagnostic(`rate limits at ${scale}: ${JSON.stringify(row)}`);
  assert.deepEqual(problems, []);
  assert.deepEqual(fired, [], "an excuse no schedule needed before fired: run that seed with a trace and judge it before allowing it");
  // The schedules do exercise it: payloads shown and batches landed, both sets posting, strangers' copies, every
  // fault the model injects, long spells of failing reads, and batches taken apart with their places shown again.
  const { safeLags, ...counts } = stats;
  const s = JSON.stringify(counts);
  assert.ok(stats.shown > RUNS * 15 && stats.landed > RUNS * 20, s);
  assert.ok(stats.mainWindows > RUNS * 5 && stats.standbyWindows > RUNS * 2 && stats.strangerBatches > RUNS * 5, s);
  assert.ok(stats.thirdLandings > RUNS * 5 && stats.readFailures > RUNS * 20 && stats.lostBroadcasts > 0 && stats.inboxed > RUNS * 5, s);
  assert.ok(stats.longSpells > RUNS && stats.requeued > 0 && stats.sharedPairs > 0, s);
  assert.ok(stats.levelUps > RUNS / 2 && stats.levelDowns > RUNS / 2 && stats.levelBatches > RUNS * 3, s);
  assert.equal(stats.early, 0, "no batch lands in a window before the one it was signed for");
  if ([...byScale.keys()].some((k) => k > 0)) assert.ok(stats.rateLimitSpells > RUNS / 3 && stats.rateLimited > RUNS * 20 && stats.barePayloads > RUNS / 3, s);
  // Hung operators: ticks cut and followed at once, turns that found a set still in a tick, hung sends (some of them
  // the clock's step's own); never a cut tick that did not end.
  assert.ok(stats.hangSpells > RUNS && stats.hungCalls > RUNS * 10 && stats.cuts > RUNS && stats.busyTurns > RUNS, s);
  assert.ok(stats.hungSends > RUNS && stats.stepZeroHungSends > 0, s);
  // Walks that ended on a send with no answer, each judged for its alarm.
  assert.ok(stats.silentWalks > RUNS, s);
  assert.equal(stats.stuck, 0, "every cut tick ended at once");
  t.diagnostic(s);
  t.diagnostic(`tripwires, none fired: ${TRIPWIRES.join(", ")}; the bare verdict ran only in the boundary table test and its scene`);
  t.diagnostic("controls in scenes of their own, not in these schedules: bare-dropped, no-clock-cancel, never-asks");
});

test("the boundary between a placed entry and a bare sighting, from the sightings alone", () => {
  const N = 10;
  const cases: [string, boolean, Sighting[], ReturnType<typeof boundary>][] = [
    ["own batch shown without bytes, placed later", true, [{ tick: 4, bytes: false }], "placed"],
    ["other set's, with bytes at a tick before N", false, [{ tick: 4, bytes: false }, { tick: 7, bytes: true }], "placed"],
    ["other set's, with bytes at tick N itself", false, [{ tick: N, bytes: true }], "placed"],
    ["other set's, without bytes at tick N itself", false, [{ tick: 6, bytes: false }, { tick: N, bytes: false }], "placed"],
    ["other set's, without bytes at N - 1 and absent at N", false, [{ tick: N - 1, bytes: false }], "bare"],
    ["the same, its bytes first shown after N", false, [{ tick: N - 1, bytes: false }, { tick: N + 1, bytes: true }], "bare"],
    ["the same, read again between ticks (a restart) before N", false, [{ tick: N - 1, bytes: false }, { tick: N - 0.5, bytes: false }], "bare"],
    ["never shown up to N: judged by what came after", false, [{ tick: N + 1, bytes: true }], null],
    ["never shown at all", false, [], null],
  ];
  for (const [what, own, sightings, verdict] of cases) assert.equal(boundary(own, sightings, N), verdict, what);
});

/**
 * Seeds until the first whose problems show the harm the broken rule lets through; every failure met on the way. A
 * control can fail sooner in another way (a key never cancelling also stops posting): that alone would not show the
 * oracle sees the harm itself.
 */
async function firstCatch(control: Control, harm: RegExp): Promise<{ seed: number | null; failures: string[] }> {
  const failures: string[] = [];
  for (let seed = FIRST; seed < FIRST + CONTROL_SEEDS; seed++) {
    const problems = await runSchedule(seed, STEPS, null, control, OPTS);
    if (harm.test(problems.join("\n"))) return { seed, failures };
    if (problems.length) failures.push(...problems);
  }
  return { seed: null, failures };
}

for (const [control, expect] of [
  ["latest-main", /hold a batch of each set/],
  ["latest-both", /hold a batch of each set/],
  ["no-gate", /hold a batch of each set/],
  ["stranger-settles", /never reached a final batch of either set|still waiting/],
  ["refill", /shares a place with/],
  ["never-cancel", /posts mined refused \(Expired/],
  ["free-when-spent", /posts mined refused \(BadSeq/],
  // The clock's step as it was: each cancel sent once. In a long spell a lost cancel leaves the post to be mined past
  // its deadline.
  ["step0-once", /posts mined refused \(Expired/],
  // The tick loop's own, under a hung operator. A tick never cut waits on a request that never answers; a cut tick that
  // runs on asks and writes after its cut; a tick started at the cut runs beside the cut one, which takes its signal
  // and deadline with it as it ends; looks that send nothing leave the clock's step to the next tick.
  ["no-deadline", /without a look at the clock's cancels/],
  ["swallowed-cut", /after its tick \d+ was cut/],
  ["tick-overlap", /after its tick \d+ was cut|without a look at the clock's cancels/],
  ["step0-skipped", /without a look at the clock's cancels/],
  // The alarm a walk that ended on a send with no answer owes, not said.
  ["silent-alarm-dropped", /got no "cancel not sent" alarm/],
  ["short-hold", /came down from level/],
  ["level-unwritten", /made batch \d+ of window \d+ at level 0/],
] as const) {
  test(`control ${control}: the oracle catches it`, async (t) => {
    const caught = await firstCatch(control, expect);
    assert.ok(caught.seed !== null, `not caught in ${CONTROL_SEEDS} schedules; other failures: ${caught.failures.join("\n")}`);
    t.diagnostic(`caught at seed ${caught.seed}, rate limits at ${scaleOf(caught.seed!)}`);
  });
}

// The front-run excuse, on a chain built by hand: no schedule reaches its edges often enough to stand for them. Our
// post refused BadSeq is excused only when a third party landed the same signed Post (root, seq and deadline) in the
// refused block's own chain; the excuse as it was took any landing of the root, in any chain.
test("the front-run excuse: the same signed Post, landed by a third party in the refused block's own chain", async () => {
  const fees = { maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1_000_000n, gas: 250_000n };
  const cases = [
    ["the same Post, its landing standing", "same", true],
    ["the same Post, its landing replaced, another Post of the key at that seq landed in the new chain", "replaced", false],
    ["the same bytes under another deadline", "deadline", false],
  ] as const;
  for (const [what, how, excused] of cases) {
    const clock = { t: 1_000_000_000 };
    const chain = new FakeChain(1, () => clock.t);
    const deadline = BigInt(clock.t / 1000) + 100n;
    const post = async (payload: Uint8Array, d: bigint) => ({ payload, seq: 0, deadline: d, sig: await chain.signPost(0, chunkAddress(payload), d, 0) });
    const random = () => buildBatch(Array.from({ length: 25 }, () => crypto.getRandomValues(new Uint8Array(160))));
    const ours = await post(random(), deadline);
    assert.equal(await chain.broadcast((await chain.signPostFor(0, 0, ours, fees)).raw), null);
    if (how === "same") chain.thirdLands(0, ours);
    if (how === "replaced") {
      chain.thirdLands(0, ours);
      chain.reorgUnsafe(1, false);
      chain.thirdLands(0, await post(random(), deadline));
    }
    if (how === "deadline") chain.thirdLands(0, await post(ours.payload, deadline + 1n));
    clock.t += 1000;
    chain.mine();
    const [x] = chain.refused;
    assert.deepEqual([x?.reason, x?.root], ["BadSeq", toHex(chunkAddress(ours.payload))], what);
    assert.equal(frontRunExcused(chain, x!), excused, what);
    assert.equal(frontRunExcusedByRoot(chain, x!), true, `${what}: the old excuse took it`);
  }
});

// The refusals counted apart because the poster could not act, on a chain built by hand. SPEC 5.1's put-back is
// judged in event order (a tick in the same millisecond before the reorg does not count). A tick is silent for a
// refusal only if the schedule failed that refusal's own broadcast, or every broadcast, or held a send of its key at
// its nonce or above.
test("the put-back and unattended excuses: in event order, and silent only for the refused post's own broadcast", async () => {
  const fees = { maxFeePerGas: 1_000_000_000n, maxPriorityFeePerGas: 1_000_000n, gas: 250_000n };
  const margin = 30n;
  const scene = async (how: "put back" | "never mined", reorgAt: number, before: (tick: Tick) => void, after: (tick: Tick) => void) => {
    const clock = { t: 1_000_000_000 };
    const chain = new FakeChain(1, () => clock.t);
    const ticks: TickRecord[] = [];
    const tick: Tick = (side, t, f = {}) => {
      const record: TickRecord = { side, t, order: chain.nextEvent(), dropped: f.dropped ?? false, lost: new Set(f.lost ?? []), hung: new Map() };
      for (const [key, nonce] of f.hung ?? []) hungSend(record, { key, nonce });
      ticks.push(record);
    };
    const deadline = BigInt(clock.t / 1000) + 100n;
    const payload = buildBatch(Array.from({ length: 25 }, () => crypto.getRandomValues(new Uint8Array(160))));
    const call = { payload, seq: 0, deadline, sig: await chain.signPost(0, chunkAddress(payload), deadline, 0) };
    assert.equal(await chain.broadcast((await chain.signPostFor(0, 0, call, fees)).raw), null);
    if (how === "put back") chain.mine(); // landed in time
    clock.t = reorgAt;
    before(tick);
    if (how === "put back") {
      chain.reorgUnsafe(1, true);
      // The first block rebuilt keeps its old time: the post waits for the next one, past its deadline.
      chain.censorPosts = true;
      chain.mine();
      chain.censorPosts = false;
    }
    after(tick);
    clock.t = Number(deadline + 2n) * 1000;
    chain.mine();
    const [x] = chain.refused;
    assert.equal(x?.reason, "Expired", how);
    return { chain, ticks, x: x!, past: Number(deadline + 1n) * 1000, due: Number(deadline - margin + 1n) * 1000 };
  };
  const none = () => {};
  const pastDeadline = 1_000_101_000;
  const cases: [string, number, (tick: Tick) => void, (tick: Tick) => void, boolean][] = [
    ["no tick after it", pastDeadline, none, none, true],
    ["a tick in the same millisecond, before the reorg", pastDeadline, (k) => k("main", pastDeadline), none, true],
    ["a tick after it, its broadcasts out", pastDeadline, none, (k) => k("main", pastDeadline), false],
    ["a tick after it that lost this post's own broadcast", pastDeadline, none, (k) => k("main", pastDeadline, { lost: ["0:0"] }), true],
    ["a tick after it that lost another broadcast", pastDeadline, none, (k) => k("main", pastDeadline, { lost: ["0:1"] }), false],
    ["a tick after it in a send outage", pastDeadline, none, (k) => k("main", pastDeadline, { dropped: true }), true],
    ["a tick of the other set after it", pastDeadline, none, (k) => k("standby", pastDeadline), true],
    ["put back before its cancel point, no tick after", 1_000_060_000, none, none, false],
  ];
  for (const [what, at, before, after, excused] of cases) {
    const s = await scene("put back", at, before, after);
    assert.equal(putBackLate(s.chain, s.ticks, "main", s.x, margin), excused, `put back, ${what}`);
  }
  const quiet: [string, (tick: Tick, due: number) => void, boolean][] = [
    ["no tick from its cancel point", (k, due) => k("main", due - 1), true],
    ["a tick that lost its own broadcast", (k, due) => k("main", due, { lost: ["0:0"] }), true],
    ["a tick that lost another broadcast", (k, due) => k("main", due, { lost: ["0:1"] }), false],
    ["a tick, its broadcasts out", (k, due) => k("main", due), false],
  ];
  for (const [what, act, excused] of quiet) {
    const s = await scene("never mined", 1_000_000_000, none, (k) => act(k, 1_000_071_000));
    assert.equal(s.due, 1_000_071_000);
    assert.equal(unattended(s.ticks, "main", s.x, margin), excused, `never mined, ${what}`);
    assert.equal(putBackLate(s.chain, s.ticks, "main", s.x, margin), false, `never mined, ${what}: no put-back`);
  }
  // A send its operator held excuses its own key at that nonce and below (a walk runs highest nonce first and stops
  // there), never the tick's other keys, and never a higher nonce of its key. The refusal is key 0's at nonce 0, and
  // the same refusal read as nonce 1 for the nonce below it.
  const held: [string, [number, number][], number, boolean][] = [
    ["its own send held", [[0, 0]], 0, true],
    ["a send of a higher nonce of its key held", [[0, 2]], 0, true],
    ["a send of another key held, at its nonce", [[1, 0]], 0, false],
    ["a send of another key held, at a higher nonce", [[1, 5]], 0, false],
    ["a send of a lower nonce of its key held", [[0, 0]], 1, false],
    ["a send of a lower nonce of its key and of another key held", [[0, 0], [1, 1]], 1, false],
  ];
  for (const [what, hung, nonce, excused] of held) {
    const s = await scene("never mined", 1_000_000_000, none, (k) => k("main", 1_000_071_000, { hung }));
    const x = { ...s.x, nonce };
    assert.equal(unattended(s.ticks, "main", x, margin), excused, `never mined, ${what}`);
    assert.equal(unattended(s.ticks, "main", x, margin, false), false, `never mined, ${what}: nothing but the held send`);
  }
});

// The judge of two public payloads sharing an entry, from inputs written by hand: the paths no engine of ours takes
// today are the ones the oracle must still call right.
test("the judge: the boundary first, an own batch never bare, then when the set first saw it", () => {
  type H = `0x${string}`;
  const other: H = "0xa1";
  const own: H = "0xb1";
  const later: H = "0xb2";
  const laterToo: H = "0xb3";
  const base = (over: Partial<JudgeInputs> = {}) => {
    const bares: string[] = [];
    const inputs: JudgeInputs = {
      setOfRoot: (root) => (root === other ? "standby" : "main"),
      frozenIn: new Map([[later, 10]]),
      sightings: new Map(),
      seenBy: () => undefined,
      firstShownAt: () => 100,
      inBlockAt: () => 200,
      postsOf: () => [{ key: 0, nonce: 7 }],
      cancelsSent: [],
      bare: (set, earlier, l, frozenAt) => bares.push(`${set} ${earlier} ${l} ${frozenAt}`),
      ...over,
    };
    return { ...judging(inputs), bares };
  };
  const shown = (root: H, ...s: Sighting[]) => new Map([["main" as SetName, new Map([[root, s]])]]);
  const cases: [string, Partial<JudgeInputs>, H, Verdict, number][] = [
    ["the other set's, shown bare before N only", { sightings: shown(other, { tick: 9, bytes: false }) }, other, "bare", 1],
    ["the other set's, shown bare at N", { sightings: shown(other, { tick: 10, bytes: false }) }, other, "placed", 0],
    ["the set's own, shown bare before N only", { sightings: shown(own, { tick: 9, bytes: false }) }, own, "placed", 0],
    ["not shown up to N, never seen in a block", { sightings: shown(other, { tick: 11, bytes: true }) }, other, "unseen", 0],
    ["no tick froze it, seen before it was shown", { frozenIn: new Map(), seenBy: () => ({ seal: 100, t: 5 }) }, other, "placed", 0],
    ["no tick froze it, in a block before it was seen", { frozenIn: new Map(), seenBy: () => ({ seal: 250, t: 5 }) }, other, "landedFirst", 0],
    ["no tick froze it, seen in the same event it went into a block", { frozenIn: new Map(), seenBy: () => ({ seal: 200, t: 5 }) }, other, "landedFirst", 0],
    ["seen while it was out, never cancelled", { frozenIn: new Map(), seenBy: () => ({ seal: 150, t: 5 }) }, other, "uncancelled", 0],
    [
      "seen while it was out, its cancel sent by then",
      { frozenIn: new Map(), seenBy: () => ({ seal: 150, t: 5 }), cancelsSent: [{ side: "main", key: 0, nonce: 7, t: 5 }] },
      other,
      "lostRace",
      0,
    ],
    [
      "seen while it was out, the other set's cancel",
      { frozenIn: new Map(), seenBy: () => ({ seal: 150, t: 5 }), cancelsSent: [{ side: "standby", key: 0, nonce: 7, t: 5 }] },
      other,
      "uncancelled",
      0,
    ],
  ];
  for (const [what, over, earlier, verdict, bares] of cases) {
    const j = base(over);
    assert.equal(j.judge(earlier, later), verdict, what);
    assert.equal(j.bares.length, bares, `${what}: told of the bare verdict`);
  }
  assert.deepEqual(base({ sightings: shown(other, { tick: 9, bytes: false }) }).bares, [], "told only when judged");

  // Both ways when first shown together, the worse verdict; else only the later one is judged.
  const both = base({
    frozenIn: new Map([[later, 10], [laterToo, 10]]),
    setOfRoot: (root) => (root === laterToo ? "standby" : "main"),
    sightings: new Map([
      ["main", new Map([[laterToo, [{ tick: 9, bytes: false }]]])],
      ["standby", new Map([[later, [{ tick: 10, bytes: false }]]])],
    ]),
  });
  assert.equal(both.judge(laterToo, later), "bare");
  assert.equal(both.judge(later, laterToo), "placed");
  assert.equal(both.worst(laterToo, later), "placed", "judged both ways: placed over bare");
  assert.equal(both.worst(later, laterToo), "placed", "judged both ways, whichever is named first");
  const apart = base({
    frozenIn: new Map([[later, 10], [laterToo, 10]]),
    firstShownAt: (root) => (root === laterToo ? 90 : 100),
    setOfRoot: (root) => (root === laterToo ? "standby" : "main"),
    sightings: new Map([
      ["main", new Map([[laterToo, [{ tick: 9, bytes: false }]]])],
      ["standby", new Map([[later, [{ tick: 10, bytes: false }]]])],
    ]),
  });
  assert.equal(apart.worst(laterToo, later), "bare", "first shown apart: only the later payload's set is judged");
});

// The model answers as RpcChain does: a send refused for the rate may have reached the operator, so the engine must
// read it as no answer (watched, its cancel sent again), never as the operator's refusal.
test("a send the wrapper refuses for the rate has no answer, as RpcChain's own; a read refused so throws", async () => {
  const keyOf = (label: string) => toHex(keccakString(`receipt-pool poster test: ${label}`)) as `0x${string}`;
  const real = new RpcChain(
    { chainId: 31337n, stream: `0x${"22".repeat(20)}`, operators: [{ name: "a", url: "http://127.0.0.1:9" }, { name: "b", url: "http://127.0.0.1:9" }], sendUrl: "http://127.0.0.1:9" },
    { poster: [keyOf("poster 0")], gas: [keyOf("gas 0")] },
  );
  (real as unknown as { one: () => Promise<never> }).one = async () => {
    throw new RpcError("eth_sendRawTransaction: HTTP 429", { rateLimited: true });
  };
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  const hooks = { seen: () => {}, refusedSend: () => {}, isOwn: () => false };
  const port = rateLimited(chain.view(0, 1), chain, 0, { some: 0, all: true, payloads: 0 }, () => 0, hooks, "none");
  assert.equal(await port.broadcast("0x01"), await real.broadcast("0x01"));
  assert.match((await port.broadcast("0x01")) ?? "", /^no answer: /);
  await assert.rejects(port.nonce(0, "pending"), (e: unknown) => e instanceof RpcError && e.rateLimited);
});

test("the worse verdict of a pair judged both ways, by precedence", () => {
  const order: Verdict[] = ["placed", "uncancelled", "lostRace", "landedFirst", "bare", "unseen"];
  for (const [i, a] of order.entries()) {
    assert.equal(worstOf([a]), a);
    for (const b of order.slice(i + 1)) {
      assert.equal(worstOf([a, b]), a, `${a} over ${b}`);
      assert.equal(worstOf([b, a]), a, `${a} over ${b}, either way round`);
    }
  }
});

// A batch of the other set shown without its bytes, on the real Engine, driven by hand: the seeded schedules seldom
// line up a standby batch, a read of it with no bytes and the main's own turn. Shown so at N - 1 and taken out by a
// reorg before the main places its entries at N: "bare", which SPEC 9 allows only with the poster's record of it.
// Shown so at N itself: filler only; with the control (such a batch left out of what the tick judges), the oracle
// finds the entries it shares with the main's.
test("a batch of the other set shown without its bytes: bare before the tick that places, filler only at it", async () => {
  type Seen = { batch?: string; bareAt?: number; placedAt?: number; signedWhileBare: string[] };
  const scene = (half: "reorged" | "at N", seen: Seen) => async (s: Scene) => {
    const ids = new Set(Array.from({ length: 5 }, (_, k) => s.hand(new Uint8Array(160).map((_, i) => (i * 7 + k * 31 + 1) & 255))));
    const carries = (root: string) => payloadIds(s.chain.shown.get(root as `0x${string}`)!.payload).some((id) => ids.has(id));
    const landed = (root: string) => s.chain.landed.some((b) => toHex(b.root) === root);
    // The standby alone, until a batch of it carrying the entries is in the head block, unsafe.
    for (let i = 0; i < 300 && seen.batch === undefined; i++) {
      s.clock.t += 2000;
      s.chain.makeSafe(s.chain.latestBlock);
      if (i % 10 === 0) s.chain.finaliseAt(s.chain.safeBlock);
      await s.tick(s.standby);
      s.chain.mine();
      seen.batch = [...s.chain.shown.keys()].find((r) => s.madeBy(r) === "standby" && carries(r) && landed(r));
    }
    s.limits.payloads = 1;
    if (half === "reorged") {
      s.clock.t += 2000;
      seen.bareAt = s.ticks();
      await s.tick(s.main);
      s.limits.payloads = 0;
      s.chain.reorgUnsafe(Number(s.chain.latestBlock - s.chain.safeBlock), false);
      // The main's note of it outlives a restart: from its journal.
      await s.restart(s.main);
    }
    const before = new Set(s.frozenIn.keys());
    for (let i = 0; i < 80 && seen.placedAt === undefined; i++) {
      s.clock.t += 2000;
      await s.tick(s.main);
      s.chain.mine();
      s.chain.makeSafe(s.chain.latestBlock);
      const placed = [...s.frozenIn.keys()].find((r) => s.madeBy(r) === "main" && carries(r));
      if (placed !== undefined) seen.placedAt = s.frozenIn.get(placed);
    }
    seen.signedWhileBare = [...s.frozenIn.keys()].filter((r) => !before.has(r) && s.madeBy(r) === "main");
    // Then the main's post lands before the calm spell.
    s.clock.t += 2000;
    await s.tick(s.main);
    s.chain.mine();
  };

  const [bare, checked] = [stats.publicPairsBare, stats.bareChecked];
  const reorged: Seen = { signedWhileBare: [] };
  assert.deepEqual(await runSchedule(1, 0, null, "none", { scene: scene("reorged", reorged) }), []);
  assert.ok(reorged.batch !== undefined && reorged.bareAt !== undefined && reorged.placedAt! > reorged.bareAt, JSON.stringify(reorged));
  assert.equal(stats.publicPairsBare - bare, 1, "the standby's batch and the main's, judged bare");
  assert.equal(stats.bareChecked - checked, 1, "and the main's record of it checked, from the tick it was shown bare to the tick that placed");
  // The record broken two ways: the note lost at the restart; the alarm quiet once no read shows the batch.
  for (const [control, gap] of [
    ["unread-in-memory", /: ticks \d+\.\.\d+: tick \d+: not noted unread/],
    ["unread-quiet-when-gone", /: ticks \d+\.\.\d+: tick \d+: no unread alarm/],
  ] as const) {
    const broken: Seen = { signedWhileBare: [] };
    const problems = await runSchedule(1, 0, null, control, { scene: scene("reorged", broken) });
    assert.ok(problems.some((p) => /main placed an entry of .*, shown it without bytes, in /.test(p) && gap.test(p)), `${control}: ${problems.join("\n")}`);
  }

  const atN: Seen = { signedWhileBare: [] };
  assert.deepEqual(await runSchedule(1, 0, null, "none", { scene: scene("at N", atN) }), []);
  assert.ok(atN.batch !== undefined && atN.placedAt === undefined, JSON.stringify(atN));
  assert.ok(atN.signedWhileBare.length > 0, "the main had a turn while the batch was shown bare, and posted filler only");

  const dropped: Seen = { signedWhileBare: [] };
  const problems = await runSchedule(1, 0, null, "bare-dropped", { scene: scene("at N", dropped) });
  assert.ok(dropped.placedAt !== undefined, JSON.stringify(dropped));
  assert.ok(problems.some((p) => /public payloads .* across the sets \(standby, main\) share an entry/.test(p)), problems.join("\n"));
});

// The clock's cancel, on the real Engine, driven by hand: a post of the main goes out, then a long spell where no read
// answers and posts are left out of blocks holds it past its margin and its deadline. The clock's step cancels it at
// its margin without a read; with no clock's step (the control), it is mined once posts are back, past its deadline.
test("the clock's cancel: a post held past its margin while no read answers is cancelled, never mined late", async () => {
  type Spell = { held: boolean; before?: Map<`0x${string}`, number>; frozenIn?: ReadonlyMap<`0x${string}`, number>; chain?: FakeChain };
  const scene = (spell: Spell) => async (s: Scene) => {
    for (let k = 0; k < 5; k++) s.hand(new Uint8Array(160).map((_, i) => (i * 11 + k * 37 + 3) & 255));
    const pending = () => s.chain.pooledAll().some((x) => x.kind === "post" && s.main.port.addresses.includes(s.chain.addresses[x.key]!));
    for (let i = 0; i < 300 && !pending(); i++) {
      s.clock.t += 2000;
      s.chain.makeSafe(s.chain.latestBlock);
      if (i % 10 === 0) s.chain.finaliseAt(s.chain.safeBlock);
      await s.tick(s.main);
    }
    spell.held = pending();
    [spell.before, spell.frozenIn, spell.chain] = [new Map(s.frozenIn), s.frozenIn, s.chain];
    for (const tag of ["finalized", "safe", "latest"] as const) s.chain.failReads.add(tag);
    s.chain.censorPosts = true;
    // Two windows: past any deadline the post can have.
    for (let i = 0; i < 120; i++) {
      s.clock.t += 2000;
      await s.tick(s.main);
      s.chain.mine();
    }
    s.chain.failReads.clear();
    s.chain.censorPosts = false;
    s.chain.mine();
  };
  const clock: Spell = { held: false };
  assert.deepEqual(await runSchedule(1, 0, null, "none", { scene: scene(clock) }), []);
  assert.ok(clock.held, "a post of the main was out when the spell began");
  // What a payload binds was decided where it was first signed: one sent again under a new deadline keeps that tick.
  const again = [...clock.before!.keys()].filter((r) => new Set(clock.chain!.postsOf(r).map((p) => p.nonce)).size > 1);
  assert.ok(again.length > 0, "a payload signed before the spell went out again after it");
  for (const [r, t] of clock.before!) assert.equal(clock.frozenIn!.get(r), t, `${r}: frozen at its first signing`);
  const none: Spell = { held: false };
  const problems = await runSchedule(1, 0, null, "no-clock-cancel", { scene: scene(none) });
  assert.ok(none.held && problems.some((p) => /posts mined refused \(Expired/.test(p)), problems.join("\n"));
});

// The clock's step asking which nonces are spent, on the real Engine, driven by hand: a post of the main lands and gets
// its cancel at its margin, the key's next post goes out behind it, and a reorg takes the landing while no read answers.
// The step cancels the later post first; one that never asks (the control) sends the first's cancel into the freed nonce,
// and the later post is mined refused. The seeded schedules reach the state about once in sixty and its harm less often.
test("the clock's step asks which nonces are spent: a post behind a cancelled one a reorg unlands is cancelled first, never refused", async () => {
  type Reached = { nonces: [number, number] | null };
  const scene = (at: Reached) => async (s: Scene) => {
    const { store } = s.main;
    let n = 0;
    for (let i = 0; i < 600 && at.nonces === null; i++) {
      s.clock.t += 2000;
      for (let k = 0; k < 4; k++, n++) s.hand(new Uint8Array(160).map((_, j) => (j < 4 ? n >> (8 * j) : j * 13 + n * 7) & 255));
      // The safe block 50 s behind, so a landed post is still not safe at its margin; the queue raises the level, so a
      // key's next post goes out before then.
      if (s.chain.latestBlock > s.chain.safeBlock + 25n) s.chain.makeSafe(s.chain.latestBlock - 25n);
      if (i % 10 === 0) s.chain.finaliseAt(s.chain.safeBlock);
      await s.tick(s.main);
      for (let k = 0; k < s.main.port.keyCount; k++) {
        const out = store.lane(k).filter((a) => store.batches.get(a.root)!.outcome === "open" && !store.spentRoots.has(a.root));
        const last = out.at(-1);
        const cancelled = out.find((a) => a.cancel !== null);
        if (last && cancelled && last.cancel === null && s.chain.pooled(k, last.nonce)?.kind === "post" && s.chain.pooled(k, cancelled.nonce) === null) at.nonces = [cancelled.nonce, last.nonce];
      }
      if (at.nonces === null) s.chain.mine();
    }
    s.chain.reorgUnsafe(Number(s.chain.latestBlock - s.chain.safeBlock), false);
    for (const tag of ["finalized", "safe", "latest"] as const) s.chain.failReads.add(tag);
    s.clock.t += 2000;
    await s.tick(s.main);
    s.chain.mine();
    s.chain.failReads.clear();
  };
  const found = stats.doomedFound;
  const asks: Reached = { nonces: null };
  assert.deepEqual(await runSchedule(2, 0, null, "none", { scene: scene(asks) }), []);
  assert.ok(asks.nonces !== null && stats.doomedFound > found, JSON.stringify(asks));
  const never: Reached = { nonces: null };
  const problems = await runSchedule(2, 0, null, "never-asks", { scene: scene(never) });
  assert.ok(never.nonces !== null && problems.some((p) => /posts mined refused \(BadSeq/.test(p)), problems.join("\n"));
});

type Tick = (side: SetName, t: number, f?: { dropped?: boolean; lost?: string[]; hung?: [number, number][] }) => void;
