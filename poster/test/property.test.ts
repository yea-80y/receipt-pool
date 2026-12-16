// The sending rules and the turns as a seeded property (the runner and the oracle are in property-schedule.ts).
// PROP_RUNS (default 20) schedules of PROP_STEPS (default 600) steps, from seed PROP_SEED (default 1); set them higher
// for a sweep. A failure names its seed: test/property-schedule.ts runs one again with a trace. Each control breaks one
// rule the decisions settled and must fail the same oracle within the same schedules (CONTROL_SEEDS, default PROP_RUNS):
// a control that needs more schedules than the property runs would show the runs too few to guard that rule.

import { test } from "node:test";
import assert from "node:assert/strict";
import { runSchedule, stats, type Control } from "./property-schedule.ts";

const RUNS = Number(process.env.PROP_RUNS ?? 20);
const STEPS = Number(process.env.PROP_STEPS ?? 600);
const FIRST = Number(process.env.PROP_SEED ?? 1);
const CONTROL_SEEDS = Number(process.env.CONTROL_SEEDS ?? RUNS);

test(`privacy, turns and no refusal on chain, over ${RUNS} seeded schedules of ${STEPS} steps`, async () => {
  const problems: string[] = [];
  for (let seed = FIRST; seed < FIRST + RUNS; seed++) problems.push(...(await runSchedule(seed, STEPS)));
  assert.deepEqual(problems, []);
  // The schedules do exercise it: payloads shown and batches landed, both sets posting, strangers' copies, and every
  // fault the model injects.
  const s = JSON.stringify(stats);
  assert.ok(stats.shown > RUNS * 15 && stats.landed > RUNS * 20, s);
  assert.ok(stats.mainWindows > RUNS * 5 && stats.standbyWindows > RUNS * 2 && stats.strangerBatches > RUNS * 5, s);
  assert.ok(stats.thirdLandings > RUNS * 5 && stats.readFailures > RUNS * 20 && stats.lostBroadcasts > 0 && stats.inboxed > RUNS * 5, s);
  assert.equal(stats.early, 0, "no batch lands in a window before the one it was signed for");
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
] as const) {
  test(`control ${control}: the oracle catches it`, async (t) => {
    const caught = await firstCatch(control, expect);
    assert.ok(caught.seed !== null, `not caught in ${CONTROL_SEEDS} schedules; other failures: ${caught.failures.join("\n")}`);
    t.diagnostic(`caught at seed ${caught.seed}`);
  });
}
