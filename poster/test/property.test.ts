// The sending rules and the turns as a seeded property (the runner and the oracle are in property-schedule.ts).
// PROP_RUNS (default 20, about 35 s) schedules of PROP_STEPS (default 600) steps, from seed PROP_SEED (default 1);
// set them higher for a sweep. A failure names its seed: test/property-schedule.ts runs one again with a trace. Each
// control breaks one rule the decisions settled and must fail the same oracle within CONTROL_SEEDS (default 60)
// schedules.

import { test } from "node:test";
import assert from "node:assert/strict";
import { runSchedule, stats, type Control } from "./property-schedule.ts";

const RUNS = Number(process.env.PROP_RUNS ?? 20);
const STEPS = Number(process.env.PROP_STEPS ?? 600);
const FIRST = Number(process.env.PROP_SEED ?? 1);
const CONTROL_SEEDS = Number(process.env.CONTROL_SEEDS ?? 60);

test(`privacy, turns and no refusal on chain, over ${RUNS} seeded schedules of ${STEPS} steps`, async () => {
  const problems: string[] = [];
  for (let seed = FIRST; seed < FIRST + RUNS; seed++) problems.push(...(await runSchedule(seed, STEPS)));
  assert.deepEqual(problems, []);
  // The schedules do exercise it: payloads shown and batches landed, both sets posting, strangers' copies.
  const s = JSON.stringify(stats);
  assert.ok(stats.shown > RUNS * 15 && stats.landed > RUNS * 20, s);
  assert.ok(stats.mainWindows > RUNS * 5 && stats.standbyWindows > RUNS * 2 && stats.strangerBatches > RUNS * 5, s);
  assert.equal(stats.early, 0, "no batch lands in a window before the one it was signed for");
});

/** Seeds until the first that fails, and its problems. */
async function firstFailure(control: Control): Promise<{ seed: number; problems: string[] } | null> {
  for (let seed = FIRST; seed < FIRST + CONTROL_SEEDS; seed++) {
    const problems = await runSchedule(seed, STEPS, null, control);
    if (problems.length) return { seed, problems };
  }
  return null;
}

for (const [control, expect] of [
  ["latest-main", /hold a batch of each set/],
  ["latest-both", /hold a batch of each set/],
  ["no-gate", /hold a batch of each set/],
  ["stranger-settles", /never reached a final batch of either set|still waiting/],
] as const) {
  test(`control ${control}: the oracle catches it`, async () => {
    const failed = await firstFailure(control);
    assert.ok(failed, `no failure in ${CONTROL_SEEDS} schedules`);
    assert.match(failed.problems.join("\n"), expect, failed.problems.join("\n"));
  });
}
