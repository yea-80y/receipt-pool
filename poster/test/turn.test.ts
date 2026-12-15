// The turn rule (spec v1.2 §8, "Window" and "Turns") on block times only. The stream takes a post while
// block.timestamp <= deadline (Stream.sol `post`, `postFor`), and on Base about five blocks share each second, so
// every boundary is tested on both sides and with several blocks at one second.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  TurnRule,
  mainDeadline,
  mainPostedIn,
  mainTurn,
  standbyDeadline,
  standbyTurn,
  windowOf,
  type Snapshot,
  type Turn,
} from "../src/turn.ts";

const W = 1_800_000_000n; // a window start for every L used here (a multiple of 3600)
const R600 = new TurnRule(600, 0);
// The stream's own check: a post lands at any block timed at or before its deadline.
const lands = (blockTime: bigint, deadline: bigint) => blockTime <= deadline;
const snap = (blockTime: bigint, mainBatchTimes: bigint[] = []): Snapshot => ({ blockTime, mainBatchTimes });
const turn = (window: bigint, deadline: bigint): Turn => ({ window, deadline });
const WINDOW_ERR = /^Error: the window is/;
const MARGIN_ERR = /^Error: the margin is/;

test("a rule: the window a positive even whole number, the margin whole, at least 0 and below half the window", () => {
  for (const [L, m] of [[600, 0], [600, 299], [2, 0], [3600, 30]] as const) {
    const r = new TurnRule(L, m);
    assert.deepEqual([r.window, r.half, r.margin], [BigInt(L), BigInt(L / 2), BigInt(m)]);
  }
  // The message is checked: with the window's check gone, a bad window can still trip the margin's.
  for (const L of [0, -600, 601, 1, 600.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 54]) {
    assert.throws(() => new TurnRule(L, 0), (e) => WINDOW_ERR.test(String(e)), `window ${L}`);
  }
  for (const m of [-1, 0.5, 300, 301, Number.NaN, Number.POSITIVE_INFINITY, undefined]) {
    assert.throws(() => new TurnRule(600, m as number), (e) => MARGIN_ERR.test(String(e)), `margin ${m}`);
  }
  assert.throws(() => new TurnRule(2, 1), (e) => MARGIN_ERR.test(String(e)));
});

test("windows start at multiples of L in unix time", () => {
  const cases: [bigint, bigint][] = [
    [W - 1n, W - 600n],
    [W, W],
    [W + 1n, W],
    [W + 299n, W],
    [W + 300n, W],
    [W + 599n, W],
    [W + 600n, W + 600n],
    [0n, 0n],
    [599n, 0n],
  ];
  for (const [t, w] of cases) assert.equal(windowOf(R600, t), w, `t = W + ${t - W}`);
  const r10 = new TurnRule(10, 0);
  assert.deepEqual([W - 1n, W, W + 9n, W + 10n].map((t) => windowOf(r10, t)), [W - 10n, W, W, W + 10n]);
});

test("deadlines: the main's is the last second of the first half, the standby's the last second of the window", () => {
  assert.deepEqual([mainDeadline(R600, W), standbyDeadline(R600, W)], [W + 299n, W + 599n]);
  const r2 = new TurnRule(2, 0);
  assert.deepEqual([mainDeadline(r2, W), standbyDeadline(r2, W)], [W, W + 1n]);
  const r3600 = new TurnRule(3600, 0);
  assert.deepEqual([mainDeadline(r3600, W), standbyDeadline(r3600, W)], [W + 1799n, W + 3599n]);
});

test("the main's turn: W to W + L/2 - 1 with deadline W + L/2 - 1; none in the second half", () => {
  const cases: [bigint, Turn | null][] = [
    [W - 1n, null],
    [W, turn(W, W + 299n)],
    [W + 1n, turn(W, W + 299n)],
    [W + 298n, turn(W, W + 299n)],
    [W + 299n, turn(W, W + 299n)],
    [W + 300n, null],
    [W + 301n, null],
    [W + 599n, null],
    [W + 600n, turn(W + 600n, W + 899n)],
  ];
  for (const [t, want] of cases) assert.deepEqual(mainTurn(R600, t), want, `t = W + ${t - W}`);
});

test("the standby's turn, no main batch: W + L/2 to W + L - 1 with deadline W + L - 1; none in the first half", () => {
  const cases: [bigint, Turn | null][] = [
    [W - 1n, turn(W - 600n, W - 1n)],
    [W, null],
    [W + 1n, null],
    [W + 299n, null],
    [W + 300n, turn(W, W + 599n)],
    [W + 301n, turn(W, W + 599n)],
    [W + 599n, turn(W, W + 599n)],
    [W + 600n, null],
  ];
  for (const [t, want] of cases) assert.deepEqual(standbyTurn(R600, snap(t)), want, `t = W + ${t - W}`);
});

test("five blocks at each edge second: the same answer in each, and a post lands up to its deadline's last block", () => {
  // [second, the main's turn, the standby's turn with no main batch]
  const edges: [bigint, Turn | null, Turn | null][] = [
    [W - 1n, null, turn(W - 600n, W - 1n)],
    [W, turn(W, W + 299n), null],
    [W + 1n, turn(W, W + 299n), null],
    [W + 299n, turn(W, W + 299n), null],
    [W + 300n, null, turn(W, W + 599n)],
    [W + 599n, null, turn(W, W + 599n)],
    [W + 600n, turn(W + 600n, W + 899n), null],
  ];
  for (const [t, m, s] of edges.flatMap((e) => [e, e, e, e, e])) {
    assert.deepEqual(mainTurn(R600, t), m, `main, t = W + ${t - W}`);
    assert.deepEqual(standbyTurn(R600, snap(t)), s, `standby, t = W + ${t - W}`);
  }
  const blocks = edges.flatMap(([t]) => [t, t, t, t, t]);
  // The main sends on the first block timed W + 299: any of the five blocks at W + 299 takes it, none at W + 300.
  const m = mainTurn(R600, W + 299n)!;
  assert.deepEqual(blocks.filter((t) => t >= W + 299n && lands(t, m.deadline)), [W + 299n, W + 299n, W + 299n, W + 299n, W + 299n]);
  // The standby sends on the first block timed W + 599: the same at the window's end.
  const s = standbyTurn(R600, snap(W + 599n))!;
  assert.deepEqual(blocks.filter((t) => t >= W + 599n && lands(t, s.deadline)), [W + 599n, W + 599n, W + 599n, W + 599n, W + 599n]);
  // A main batch in the LAST block timed W + 299 is in every snapshot the standby could act on.
  const chain = [W + 299n, W + 299n, W + 299n, W + 299n, W + 299n, W + 300n, W + 300n, W + 300n, W + 300n, W + 300n];
  for (const [mainAt, from] of [[4, 5], [null, 5]] as const) {
    for (let k = 0; k < chain.length; k++) {
      const seen = mainAt !== null && mainAt <= k ? [chain[mainAt]!] : [];
      const want = mainAt === null && k >= from ? turn(W, W + 599n) : null;
      assert.deepEqual(standbyTurn(R600, snap(chain[k]!, seen)), want, `main batch at ${mainAt}, block ${k}`);
    }
  }
});

test("the margin: a poster sends only while latest block time + margin <= deadline; the turn keeps the deadline", () => {
  const r30 = new TurnRule(600, 30);
  const main: [bigint, Turn | null][] = [
    [W, turn(W, W + 299n)],
    [W + 269n, turn(W, W + 299n)],
    [W + 270n, null],
    [W + 299n, null],
  ];
  for (const [t, want] of main) assert.deepEqual(mainTurn(r30, t), want, `main, t = W + ${t - W}`);
  const standby: [bigint, Turn | null][] = [
    [W + 300n, turn(W, W + 599n)],
    [W + 569n, turn(W, W + 599n)],
    [W + 570n, null],
    [W + 599n, null],
  ];
  for (const [t, want] of standby) assert.deepEqual(standbyTurn(r30, snap(t)), want, `standby, t = W + ${t - W}`);
  // The largest margin leaves each poster the first second of its half.
  const r299 = new TurnRule(600, 299);
  assert.deepEqual([W, W + 1n].map((t) => mainTurn(r299, t)), [turn(W, W + 299n), null]);
  assert.deepEqual([W + 300n, W + 301n].map((t) => standbyTurn(r299, snap(t))), [turn(W, W + 599n), null]);
});

test("a main batch timed in this window shuts the standby out; one from an earlier window does not count", () => {
  const cases: [bigint, bigint[], Turn | null][] = [
    [W + 300n, [W], null],
    [W + 300n, [W + 299n], null],
    [W + 599n, [W + 299n], null],
    [W + 500n, [W + 450n], null], // a main-key batch in the second half (by any route) counts too
    [W + 599n, [W + 599n], null],
    [W + 300n, [W - 600n, W], null], // one in the window is enough
    [W + 300n, [W - 1n], turn(W, W + 599n)],
    [W + 300n, [W - 300n], turn(W, W + 599n)],
    [W + 300n, [W - 600n], turn(W, W + 599n)],
    [W + 599n, [W - 600n, W - 1n], turn(W, W + 599n)],
  ];
  for (const [t, seen, want] of cases) assert.deepEqual(standbyTurn(R600, snap(t, seen)), want, `t = W + ${t - W}, main at ${seen.map((s) => s - W)}`);
  // [W, W + L - 1] exactly.
  const inW: [bigint[], boolean][] = [[[], false], [[W - 1n], false], [[W], true], [[W + 599n], true], [[W + 600n], false]];
  for (const [times, want] of inW) assert.equal(mainPostedIn(R600, W, times), want, `main at ${times.map((s) => s - W)}`);
});

test("a lagging snapshot: below W + L/2 the standby never acts, whatever it saw", () => {
  for (const m of [0, 30, 299]) {
    const r = new TurnRule(600, m);
    for (const t of [W, W + 1n, W + 150n, W + 298n, W + 299n]) {
      for (const seen of [[], [W - 1n], [W - 600n], [W - 600n, W - 1n]]) {
        assert.equal(standbyTurn(r, snap(t, seen)), null, `margin ${m}, t = W + ${t - W}, main at ${seen.map((s) => s - W)}`);
      }
    }
  }
});

test("other window lengths: 2, 10 and 3600 seconds", () => {
  const r2 = new TurnRule(2, 0);
  assert.deepEqual([W, W + 1n, W + 2n].map((t) => mainTurn(r2, t)), [turn(W, W), null, turn(W + 2n, W + 2n)]);
  assert.deepEqual([W, W + 1n, W + 2n].map((t) => standbyTurn(r2, snap(t))), [null, turn(W, W + 1n), null]);
  assert.equal(standbyTurn(r2, snap(W + 1n, [W])), null);
  const r10 = new TurnRule(10, 4);
  assert.deepEqual([W, W + 1n, W + 5n].map((t) => mainTurn(r10, t)), [turn(W, W + 4n), null, null]);
  assert.deepEqual([W + 4n, W + 5n, W + 6n].map((t) => standbyTurn(r10, snap(t))), [null, turn(W, W + 9n), null]);
  const r3600 = new TurnRule(3600, 30);
  assert.deepEqual([W + 1769n, W + 1770n].map((t) => mainTurn(r3600, t)), [turn(W, W + 1799n), null]);
  assert.deepEqual([W + 1799n, W + 1800n, W + 3569n, W + 3570n].map((t) => standbyTurn(r3600, snap(t))), [null, turn(W, W + 3599n), turn(W, W + 3599n), null]);
  assert.equal(standbyTurn(r3600, snap(W + 1800n, [W + 1799n])), null);
});

test("no machine clock: the source names no clock and imports nothing (a clock could come in through an import)", () => {
  const src = readFileSync(fileURLToPath(new URL("../src/turn.ts", import.meta.url)), "utf8");
  assert.doesNotMatch(src, /\b(Date|performance|hrtime|uptime|Temporal|process|setTimeout|setInterval|setImmediate)\b/);
  assert.doesNotMatch(src, /^\s*import\b|\brequire\s*\(|\bimport\s*\(/m);
});

// Seeded, so a failing case replays alone: rng(SEED + case).
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Non-decreasing block times from near a window edge: mostly repeats (Base: five blocks a second), some stalls. */
function blockTimes(r: () => number, L: number): bigint[] {
  const n = 50 + Math.floor(r() * 250);
  const edges = [0, L / 2 - 1, L / 2, L - 1];
  let t = W + BigInt(r() < 0.5 ? Math.floor(r() * L) : edges[Math.floor(r() * edges.length)]!) - 2n;
  const out: bigint[] = [];
  for (let i = 0; i < n; i++) {
    out.push(t);
    const x = r();
    t += x < 0.75 ? 0n : x < 0.95 ? 1n : BigInt(1 + Math.floor(r() * L));
  }
  return out;
}

test("property: every main batch that lands in a window is in each snapshot the standby could act on there, so the two are never live in one window", (ctx) => {
  const SEED = 20261215;
  const CASES = 4000;
  const counts = { mainLanded: 0, standbyLanded: 0, stayedOut: 0, tornActs: 0 };
  for (let c = 0; c < CASES; c++) {
    const where = `case ${c}, replay with rng(${SEED} + ${c})`;
    const r = rng(SEED + c);
    const L = [2, 4, 10, 60, 600][Math.floor(r() * 5)]!;
    const rule = new TurnRule(L, Math.floor((r() * L) / 2));
    const times = blockTimes(r, L);
    const n = times.length;
    const later = (i: number) => i + 1 + Math.floor(r() * 40); // a post lands some blocks after the one it was sent on

    // The main, on whatever block it last saw (lag is the gap to the block it lands in).
    const main: { block: number; time: bigint; window: bigint }[] = [];
    for (let i = 0; i < n; i++) {
      if (r() >= 0.3) continue;
      const t = mainTurn(rule, times[i]!);
      if (!t) continue;
      assert.ok(times[i]! + rule.margin <= t.deadline, where);
      const j = later(i);
      if (j < n && lands(times[j]!, t.deadline)) {
        assert.equal(windowOf(rule, times[j]!), t.window, `${where}: a main batch lands in its own window`);
        assert.ok(times[j]! <= mainDeadline(rule, t.window), where);
        main.push({ block: j, time: times[j]!, window: t.window });
      }
    }
    main.sort((a, b) => a.block - b.block);
    counts.mainLanded += main.length;

    // The standby, each decision from one snapshot read at block s.
    const standbyWindows = new Set<bigint>();
    for (let s = 0; s < n; s++) {
      if (r() >= 0.3) continue;
      const seen = main.filter((b) => b.block <= s).map((b) => b.time);
      const w = windowOf(rule, times[s]!);
      const mainInW = main.filter((b) => b.window === w);
      if (times[s]! > mainDeadline(rule, w)) {
        // What the rule rests on: past the main's deadline, every main batch of the window landed before block s.
        for (const b of mainInW) assert.ok(b.block < s, `${where}: main batch at block ${b.block} not in the snapshot at ${s}`);
        if (mainInW.length > 0) counts.stayedOut++;
      }
      const t = standbyTurn(rule, { blockTime: times[s]!, mainBatchTimes: seen });
      if (t) {
        assert.equal(mainInW.length, 0, `${where}: the standby acts in window ${t.window} beside a main batch`);
        assert.ok(times[s]! + rule.margin <= t.deadline, where);
        const m = later(s);
        if (m < n && lands(times[m]!, t.deadline)) {
          assert.equal(windowOf(rule, times[m]!), t.window, `${where}: a standby batch lands in its own window`);
          assert.ok(times[m]! > mainDeadline(rule, t.window), where);
          standbyWindows.add(t.window);
          counts.standbyLanded++;
        }
      }
      // Control: a torn read (a later block's time beside this block's batches) is what one snapshot rules out.
      const k = s + 1 + Math.floor(r() * 10);
      if (k < n) {
        const torn = standbyTurn(rule, { blockTime: times[k]!, mainBatchTimes: seen });
        if (torn && main.some((b) => b.window === torn.window)) counts.tornActs++;
      }
    }
    for (const b of main) assert.ok(!standbyWindows.has(b.window), `${where}: both posters landed in window ${b.window}`);
  }
  ctx.diagnostic(JSON.stringify(counts));
  // Not vacuous: both post often, the standby often stays out because of a main batch, and the torn read does break.
  assert.ok(counts.mainLanded > 1000 && counts.standbyLanded > 1000 && counts.stayedOut > 1000 && counts.tornActs > 0, JSON.stringify(counts));
});
