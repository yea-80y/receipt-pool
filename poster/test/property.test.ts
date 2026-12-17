// The sending rules and the turns as a seeded property (the runner and the oracle are in property-schedule.ts).
// PROP_RUNS (default 20) schedules of PROP_STEPS (default 600) steps, from seed PROP_SEED (default 1); set them higher
// for a sweep. A failure names its seed: test/property-schedule.ts runs one again with a trace. Each control breaks one
// rule the decisions settled and must fail the same oracle within the same schedules (CONTROL_SEEDS, default PROP_RUNS):
// a control that needs more schedules than the property runs would show the runs too few to guard that rule.

import { test } from "node:test";
import assert from "node:assert/strict";
import { buildBatch, chunkAddress, toHex } from "../../src/index.ts";
import { FakeChain } from "./fake-chain.ts";
import { frontRunExcused, frontRunExcusedByRoot, runSchedule, stats, type Control } from "./property-schedule.ts";

const RUNS = Number(process.env.PROP_RUNS ?? 20);
const STEPS = Number(process.env.PROP_STEPS ?? 600);
const FIRST = Number(process.env.PROP_SEED ?? 1);
const CONTROL_SEEDS = Number(process.env.CONTROL_SEEDS ?? RUNS);

test(`privacy, turns and no refusal on chain, over ${RUNS} seeded schedules of ${STEPS} steps`, async (t) => {
  const problems: string[] = [];
  for (let seed = FIRST; seed < FIRST + RUNS; seed++) problems.push(...(await runSchedule(seed, STEPS)));
  assert.deepEqual(problems, []);
  // The schedules do exercise it: payloads shown and batches landed, both sets posting, strangers' copies, every
  // fault the model injects, long spells of failing reads, and batches taken apart with their places shown again.
  const { safeLags, ...counts } = stats;
  const s = JSON.stringify(counts);
  assert.ok(stats.shown > RUNS * 15 && stats.landed > RUNS * 20, s);
  assert.ok(stats.mainWindows > RUNS * 5 && stats.standbyWindows > RUNS * 2 && stats.strangerBatches > RUNS * 5, s);
  assert.ok(stats.thirdLandings > RUNS * 5 && stats.readFailures > RUNS * 20 && stats.lostBroadcasts > 0 && stats.inboxed > RUNS * 5, s);
  assert.ok(stats.longSpells > RUNS && stats.requeued > 0 && stats.sharedPairs > 0, s);
  assert.equal(stats.early, 0, "no batch lands in a window before the one it was signed for");
  t.diagnostic(s);
});

/**
 * Seeds until the first whose problems show the harm the broken rule lets through; every failure met on the way. A
 * control can fail sooner in another way (a key never cancelling also stops posting): that alone would not show the
 * oracle sees the harm itself.
 */
async function firstCatch(control: Control, harm: RegExp): Promise<{ seed: number | null; failures: string[] }> {
  const failures: string[] = [];
  for (let seed = FIRST; seed < FIRST + CONTROL_SEEDS; seed++) {
    const problems = await runSchedule(seed, STEPS, null, control);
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
  ["no-clock-cancel", /posts mined refused \(Expired/],
] as const) {
  test(`control ${control}: the oracle catches it`, async (t) => {
    const caught = await firstCatch(control, expect);
    assert.ok(caught.seed !== null, `not caught in ${CONTROL_SEEDS} schedules; other failures: ${caught.failures.join("\n")}`);
    t.diagnostic(`caught at seed ${caught.seed}`);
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
