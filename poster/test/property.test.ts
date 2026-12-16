// The sending rules as a seeded property (the runner and the oracle are in property-schedule.ts). PROP_RUNS (default
// 20, about 30 s) schedules of PROP_STEPS (default 400) steps, from seed PROP_SEED (default 1); set them higher for a
// sweep. A failure names its seed: test/property-schedule.ts runs one again with a trace.

import { test } from "node:test";
import assert from "node:assert/strict";
import { runSchedule, stats } from "./property-schedule.ts";

const RUNS = Number(process.env.PROP_RUNS ?? 20);
const STEPS = Number(process.env.PROP_STEPS ?? 400);
const FIRST = Number(process.env.PROP_SEED ?? 1);

test(`privacy and no refusal on chain, over ${RUNS} seeded schedules of ${STEPS} steps`, async () => {
  const problems: string[] = [];
  for (let seed = FIRST; seed < FIRST + RUNS; seed++) problems.push(...(await runSchedule(seed, STEPS)));
  assert.deepEqual(problems, []);
  // The schedules do exercise it: many payloads shown, many batches landed.
  assert.ok(stats.shown > RUNS * 20 && stats.landed > RUNS * 20, JSON.stringify(stats));
});
