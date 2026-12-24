import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Money, ether } from "../src/money.ts";

const HOUR = 3_600_000;
const T = 500_000 * HOUR + 10;
const CFG = { keyLowWei: 100n, daySpendWei: 1_000n };
const dirs: string[] = [];
const dir = () => {
  const d = mkdtempSync(join(tmpdir(), "rp-money-"));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});
const held = (a: bigint, b: bigint) => new Map([["0xa", a], ["0xb", b]]);

test("the day's spend is what every key's balance went down by, a top-up taking nothing back, forgotten after 24 hours", () => {
  const m = new Money(dir(), CFG);
  m.take(held(5_000n, 5_000n), T);
  assert.equal(m.daySpend(T), 0n, "a first reading says nothing of what came before");
  m.take(held(4_600n, 4_700n), T + 60_000);
  assert.equal(m.daySpend(T + 60_000), 700n);
  m.take(held(9_000n, 4_500n), T + HOUR);
  assert.equal(m.daySpend(T + HOUR), 900n);
  assert.deepEqual(m.alarms(T + HOUR), []);
  m.take(held(8_899n, 4_500n), T + 2 * HOUR);
  assert.match(m.alarms(T + 2 * HOUR).join(), /^spend: /, "1,001 of 1,000");
  assert.equal(m.daySpend(T + 23 * HOUR), 1_001n);
  assert.equal(m.daySpend(T + 24 * HOUR), 301n, "the first hour's 700 gone");
  assert.equal(m.daySpend(T + 27 * HOUR), 0n);
  assert.deepEqual(m.alarms(T + 27 * HOUR), []);
});

test("a key under the limit is named, each one, and no longer once topped up", () => {
  const m = new Money(dir(), CFG);
  assert.deepEqual(m.alarms(T), []);
  m.take(held(99n, 100n), T);
  assert.equal(m.alarms(T).length, 1);
  assert.match(m.alarms(T)[0]!, /gas key low: key 0 /);
  m.take(held(100n, 0n), T);
  assert.match(m.alarms(T)[0]!, /gas key low: key 1 /);
  m.take(held(100n, 100n), T);
  assert.deepEqual(m.alarms(T), []);
});

test("kept across a restart, what was spent while it was down included; a file that does not read is begun again", () => {
  const d = dir();
  const a = new Money(d, CFG);
  a.take(held(5_000n, 5_000n), T);
  a.take(held(4_000n, 5_000n), T);
  assert.equal(statSync(join(d, "money.json")).mode & 0o777, 0o600);
  const b = new Money(d, CFG);
  assert.equal(b.daySpend(T), 1_000n);
  assert.deepEqual(b.alarms(T), [], "no key is called low before a reading of this start");
  b.take(held(3_999n, 5_000n), T + HOUR);
  assert.equal(b.daySpend(T + HOUR), 1_001n);
  writeFileSync(join(d, "money.json"), "{");
  const c = new Money(d, CFG);
  assert.equal(c.daySpend(T), 0n);
});

test("wei as ether", () => {
  assert.deepEqual([0n, 1n, 1_500_000_000_000_000n, 12_000_000_000_000_000_000n].map(ether), ["0.000000", "0.000000", "0.001500", "12.000000"]);
});
