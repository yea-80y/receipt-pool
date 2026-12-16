// The turn rule (SPEC §9, "Window" and "Turns") on block times only. The stream takes a post while
// block.timestamp <= deadline (Stream.sol `post`, `postFor`), and on Base about five blocks share each second, so
// every boundary is tested on both sides and with several blocks at one second. A right comes from the safe block
// and the margin from the latest, so each is also tested with the other held still.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  TurnRule,
  mainDeadline,
  mainHeldTurn,
  mainHolds,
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
const at = (t: bigint) => `W + ${t - W}`;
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
  for (const [t, w] of cases) assert.equal(windowOf(R600, t), w, `t = ${at(t)}`);
  const r10 = new TurnRule(10, 0);
  assert.deepEqual([W - 1n, W, W + 9n, W + 10n].map((t) => windowOf(r10, t)), [W - 10n, W, W, W + 10n]);
});

test("deadlines: the main's first is the last second of the first half; the standby's and the main's second, of the window", () => {
  assert.deepEqual([mainDeadline(R600, W), standbyDeadline(R600, W)], [W + 299n, W + 599n]);
  const r2 = new TurnRule(2, 0);
  assert.deepEqual([mainDeadline(r2, W), standbyDeadline(r2, W)], [W, W + 1n]);
  const r3600 = new TurnRule(3600, 0);
  assert.deepEqual([mainDeadline(r3600, W), standbyDeadline(r3600, W)], [W + 1799n, W + 3599n]);
});

test("the main's turn, safe and latest at one block: W to W + L/2 - 1 with deadline W + L/2 - 1; none in the second half", () => {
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
  for (const [t, want] of cases) assert.deepEqual(mainTurn(R600, t, t), want, `t = ${at(t)}`);
});

test("the main's turn: the right from the safe block, whether there is still time from the latest", () => {
  const r30 = new TurnRule(600, 30);
  // [safe, latest, rule, turn]
  const cases: [bigint, bigint, TurnRule, Turn | null][] = [
    [W + 10n, W + 10n, r30, turn(W, W + 299n)],
    [W + 10n, W + 269n, r30, turn(W, W + 299n)],
    [W + 10n, W + 270n, r30, null], // the margin, from the latest
    [W + 10n, W + 299n, R600, turn(W, W + 299n)],
    [W + 10n, W + 300n, R600, null],
    [W, W + 299n, R600, turn(W, W + 299n)],
    // The latest in W gives no right while the safe block is still in the window before: that window's first
    // deadline is long past.
    [W - 1n, W, R600, null],
    [W - 1n, W + 10n, R600, null],
    [W - 301n, W, R600, null],
    [W - 300n, W - 300n, R600, null],
    [W - 301n, W - 301n, R600, turn(W - 600n, W - 301n)],
    // A latest block in a later window than the safe one: no turn, with any margin.
    [W - 600n, W, R600, null],
    [W + 299n, W + 600n, R600, null],
    // A latest block timed before the safe one is not a view of the safe block's chain: no turn.
    [W + 10n, W + 9n, R600, null],
    [W + 10n, W - 1n, R600, null],
    [W + 10n, W + 10n, R600, turn(W, W + 299n)],
  ];
  for (const [s, l, r, want] of cases) assert.deepEqual(mainTurn(r, s, l), want, `safe ${at(s)}, latest ${at(l)}, margin ${r.margin}`);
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
  for (const [t, want] of cases) assert.deepEqual(standbyTurn(R600, snap(t), t), want, `t = ${at(t)}`);
});

test("the standby's turn: the right from the snapshot at the safe block, whether there is still time from the latest", () => {
  const r30 = new TurnRule(600, 30);
  const cases: [Snapshot, bigint, TurnRule, Turn | null][] = [
    [snap(W + 300n), W + 300n, r30, turn(W, W + 599n)],
    [snap(W + 300n), W + 569n, r30, turn(W, W + 599n)],
    [snap(W + 300n), W + 570n, r30, null],
    [snap(W + 300n), W + 599n, R600, turn(W, W + 599n)],
    // A latest block in the second half gives no right while the snapshot is still in the first.
    [snap(W + 299n), W + 300n, R600, null],
    [snap(W + 299n), W + 450n, R600, null],
    [snap(W + 10n), W + 599n, R600, null],
    // A latest block in a later window: no turn.
    [snap(W + 300n), W + 600n, R600, null],
    [snap(W + 599n), W + 600n, R600, null],
    [snap(W + 599n), W + 900n, R600, null],
    // A latest block timed before the snapshot: no turn.
    [snap(W + 400n), W + 399n, R600, null],
    [snap(W + 400n), W + 400n, R600, turn(W, W + 599n)],
    // A main batch in the snapshot keeps the standby out whatever the latest block shows.
    [snap(W + 400n, [W + 100n]), W + 400n, R600, null],
  ];
  for (const [s, l, r, want] of cases) {
    assert.deepEqual(standbyTurn(r, s, l), want, `snapshot ${at(s.blockTime)}, main at ${s.mainBatchTimes.map(at)}, latest ${at(l)}, margin ${r.margin}`);
  }
});

test("the main holds a window with a batch of its own set timed in the first half, [W, W + L/2 - 1], and no other", () => {
  const cases: [bigint[], boolean][] = [
    [[], false],
    [[W - 1n], false],
    [[W - 600n], false],
    [[W], true],
    [[W + 299n], true],
    [[W + 300n], false],
    [[W + 599n], false],
    [[W + 600n], false],
    [[W - 600n, W + 300n, W + 599n], false],
    [[W - 600n, W + 450n, W + 150n], true], // batches of several keys of the set: one in the first half is enough
  ];
  for (const [times, want] of cases) assert.equal(mainHolds(R600, W, times), want, `main at ${times.map(at)}`);
  const r2 = new TurnRule(2, 0);
  assert.deepEqual([[W - 1n], [W], [W + 1n], [W + 2n]].map((t) => mainHolds(r2, W, t)), [false, true, false, false]);
});

test("rule M's second deadline: W + L - 1, only once a safe snapshot shows a batch of the main's own set in the first half", () => {
  const r30 = new TurnRule(600, 30);
  const cases: [Snapshot, bigint, TurnRule, Turn | null][] = [
    // Held: the second deadline, in the second half and in the first.
    [snap(W + 400n, [W + 299n]), W + 400n, R600, turn(W, W + 599n)],
    [snap(W + 400n, [W]), W + 599n, R600, turn(W, W + 599n)],
    [snap(W + 10n, [W + 5n]), W + 10n, R600, turn(W, W + 599n)],
    [snap(W + 299n, [W + 299n]), W + 299n, R600, turn(W, W + 599n)],
    // Not held: no batch, or none in this window's first half.
    [snap(W + 400n), W + 400n, R600, null],
    [snap(W + 400n, [W + 300n]), W + 400n, R600, null],
    [snap(W + 599n, [W + 599n]), W + 599n, R600, null],
    [snap(W + 400n, [W - 1n]), W + 400n, R600, null],
    [snap(W + 400n, [W - 600n]), W + 400n, R600, null],
    // A batch held in W says nothing about the window after it.
    [snap(W + 600n, [W + 100n]), W + 600n, R600, null],
    [snap(W + 900n, [W + 100n]), W + 900n, R600, null],
    // The margin from the latest.
    [snap(W + 400n, [W + 100n]), W + 569n, r30, turn(W, W + 599n)],
    [snap(W + 400n, [W + 100n]), W + 570n, r30, null],
    [snap(W + 400n, [W + 100n]), W + 599n, R600, turn(W, W + 599n)],
    // A latest block in a later window, or timed before the snapshot: no turn.
    [snap(W + 400n, [W + 100n]), W + 600n, R600, null],
    [snap(W + 400n, [W + 100n]), W + 399n, R600, null],
  ];
  for (const [s, l, r, want] of cases) {
    assert.deepEqual(mainHeldTurn(r, s, l), want, `snapshot ${at(s.blockTime)}, main at ${s.mainBatchTimes.map(at)}, latest ${at(l)}, margin ${r.margin}`);
  }
  // The window is the snapshot block's, never the latest's: even a torn snapshot, holding a batch timed after its
  // own block, opens no later window.
  assert.equal(mainHeldTurn(R600, snap(W + 400n, [W + 700n]), W + 700n), null);
  // From one snapshot the main's second deadline and the standby's turn are never both given.
  for (const t of [W, W + 299n, W + 300n, W + 599n]) {
    for (const seen of [[], [W], [W + 299n], [W + 300n], [W - 1n]]) {
      const s = snap(t, seen);
      assert.ok(!(mainHeldTurn(R600, s, t) && standbyTurn(R600, s, t)), `snapshot ${at(t)}, main at ${seen.map(at)}`);
    }
  }
});

test("five blocks at each edge second: the same answer in each, and a post lands up to its deadline's last block", () => {
  // [second, the main's first turn, the standby's turn with no main batch, the main's second with a batch at W]
  const edges: [bigint, Turn | null, Turn | null, Turn | null][] = [
    [W - 1n, null, turn(W - 600n, W - 1n), null],
    [W, turn(W, W + 299n), null, turn(W, W + 599n)],
    [W + 1n, turn(W, W + 299n), null, turn(W, W + 599n)],
    [W + 299n, turn(W, W + 299n), null, turn(W, W + 599n)],
    [W + 300n, null, turn(W, W + 599n), turn(W, W + 599n)],
    [W + 599n, null, turn(W, W + 599n), turn(W, W + 599n)],
    [W + 600n, turn(W + 600n, W + 899n), null, null],
  ];
  for (const [t, m, s, h] of edges.flatMap((e) => [e, e, e, e, e])) {
    assert.deepEqual(mainTurn(R600, t, t), m, `main, t = ${at(t)}`);
    assert.deepEqual(standbyTurn(R600, snap(t), t), s, `standby, t = ${at(t)}`);
    assert.deepEqual(mainHeldTurn(R600, snap(t, t >= W ? [W] : []), t), h, `main held, t = ${at(t)}`);
  }
  const blocks = edges.flatMap(([t]) => [t, t, t, t, t]);
  // The main sends on the first block timed W + 299: any of the five blocks at W + 299 takes it, none at W + 300.
  const m = mainTurn(R600, W + 299n, W + 299n)!;
  assert.deepEqual(blocks.filter((t) => t >= W + 299n && lands(t, m.deadline)), [W + 299n, W + 299n, W + 299n, W + 299n, W + 299n]);
  // The standby, and the main with its second deadline, send on the first block timed W + 599: the same at the end.
  for (const s of [standbyTurn(R600, snap(W + 599n), W + 599n)!, mainHeldTurn(R600, snap(W + 599n, [W]), W + 599n)!]) {
    assert.deepEqual(blocks.filter((t) => t >= W + 599n && lands(t, s.deadline)), [W + 599n, W + 599n, W + 599n, W + 599n, W + 599n]);
  }
  // A main batch in the LAST block timed W + 299 is in every snapshot the standby could act on.
  const chain = [W + 299n, W + 299n, W + 299n, W + 299n, W + 299n, W + 300n, W + 300n, W + 300n, W + 300n, W + 300n];
  for (const [mainAt, from] of [[4, 5], [null, 5]] as const) {
    for (let k = 0; k < chain.length; k++) {
      const seen = mainAt !== null && mainAt <= k ? [chain[mainAt]!] : [];
      const want = mainAt === null && k >= from ? turn(W, W + 599n) : null;
      assert.deepEqual(standbyTurn(R600, snap(chain[k]!, seen), chain[k]!), want, `main batch at ${mainAt}, block ${k}`);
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
  for (const [t, want] of main) assert.deepEqual(mainTurn(r30, t, t), want, `main, t = ${at(t)}`);
  const standby: [bigint, Turn | null][] = [
    [W + 300n, turn(W, W + 599n)],
    [W + 569n, turn(W, W + 599n)],
    [W + 570n, null],
    [W + 599n, null],
  ];
  for (const [t, want] of standby) assert.deepEqual(standbyTurn(r30, snap(t), t), want, `standby, t = ${at(t)}`);
  // The largest margin leaves each poster the first second of its half.
  const r299 = new TurnRule(600, 299);
  assert.deepEqual([W, W + 1n].map((t) => mainTurn(r299, t, t)), [turn(W, W + 299n), null]);
  assert.deepEqual([W + 300n, W + 301n].map((t) => standbyTurn(r299, snap(t), t)), [turn(W, W + 599n), null]);
  assert.deepEqual([W + 300n, W + 301n].map((t) => mainHeldTurn(r299, snap(t, [W]), t)), [turn(W, W + 599n), null]);
});

test("a main batch timed in this window shuts the standby out; one from an earlier window does not count", () => {
  const cases: [bigint, bigint[], Turn | null][] = [
    [W + 300n, [W], null],
    [W + 300n, [W + 299n], null],
    [W + 599n, [W + 299n], null],
    [W + 500n, [W + 450n], null], // a main-set batch in the second half (by any route) counts too
    [W + 599n, [W + 599n], null],
    [W + 300n, [W - 600n, W], null], // one in the window is enough
    [W + 300n, [W - 1n], turn(W, W + 599n)],
    [W + 300n, [W - 300n], turn(W, W + 599n)],
    [W + 300n, [W - 600n], turn(W, W + 599n)],
    [W + 599n, [W - 600n, W - 1n], turn(W, W + 599n)],
  ];
  for (const [t, seen, want] of cases) assert.deepEqual(standbyTurn(R600, snap(t, seen), t), want, `t = ${at(t)}, main at ${seen.map(at)}`);
  // [W, W + L - 1] exactly.
  const inW: [bigint[], boolean][] = [[[], false], [[W - 1n], false], [[W], true], [[W + 599n], true], [[W + 600n], false]];
  for (const [times, want] of inW) assert.equal(mainPostedIn(R600, W, times), want, `main at ${times.map(at)}`);
});

test("a lagging snapshot: below W + L/2 the standby never acts, whatever it saw and whatever the latest block shows", () => {
  for (const m of [0, 30, 299]) {
    const r = new TurnRule(600, m);
    for (const t of [W, W + 1n, W + 150n, W + 298n, W + 299n]) {
      for (const seen of [[], [W - 1n], [W - 600n], [W - 600n, W - 1n]]) {
        for (const latest of [t, W + 299n, W + 300n, W + 450n, W + 599n - BigInt(m)]) {
          assert.equal(standbyTurn(r, snap(t, seen), latest), null, `margin ${m}, t = ${at(t)}, main at ${seen.map(at)}, latest ${at(latest)}`);
        }
      }
    }
  }
});

test("other window lengths: 2, 10 and 3600 seconds", () => {
  const r2 = new TurnRule(2, 0);
  assert.deepEqual([W, W + 1n, W + 2n].map((t) => mainTurn(r2, t, t)), [turn(W, W), null, turn(W + 2n, W + 2n)]);
  assert.deepEqual([W, W + 1n, W + 2n].map((t) => standbyTurn(r2, snap(t), t)), [null, turn(W, W + 1n), null]);
  assert.equal(standbyTurn(r2, snap(W + 1n, [W]), W + 1n), null);
  assert.deepEqual([W, W + 1n].map((t) => mainHeldTurn(r2, snap(t, [W]), t)), [turn(W, W + 1n), turn(W, W + 1n)]);
  assert.equal(mainTurn(r2, W, W + 1n), null);
  const r10 = new TurnRule(10, 4);
  assert.deepEqual([W, W + 1n, W + 5n].map((t) => mainTurn(r10, t, t)), [turn(W, W + 4n), null, null]);
  assert.deepEqual([W + 4n, W + 5n, W + 6n].map((t) => standbyTurn(r10, snap(t), t)), [null, turn(W, W + 9n), null]);
  assert.deepEqual([W + 5n, W + 6n].map((t) => mainHeldTurn(r10, snap(t, [W + 4n]), t)), [turn(W, W + 9n), null]);
  const r3600 = new TurnRule(3600, 30);
  assert.deepEqual([W + 1769n, W + 1770n].map((t) => mainTurn(r3600, t, t)), [turn(W, W + 1799n), null]);
  assert.deepEqual([W + 1799n, W + 1800n, W + 3569n, W + 3570n].map((t) => standbyTurn(r3600, snap(t), t)), [null, turn(W, W + 3599n), turn(W, W + 3599n), null]);
  assert.equal(standbyTurn(r3600, snap(W + 1800n, [W + 1799n]), W + 1800n), null);
  assert.deepEqual([W + 1799n, W + 1800n].map((t) => mainHeldTurn(r3600, snap(W + 1800n, [t]), W + 1800n)), [turn(W, W + 3599n), null]);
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

test("property, no reorg: every main batch that lands in a window is in each snapshot the standby could act on there, so the two are never live in one window", (ctx) => {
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
    // A right is read at a block some way behind the head (the safe block); the margin at the head.
    const safe = (i: number) => Math.max(0, i - Math.floor(r() * 20));

    const main: { block: number; time: bigint; window: bigint }[] = [];
    for (let i = 0; i < n; i++) {
      if (r() >= 0.3) continue;
      const t = mainTurn(rule, times[safe(i)]!, times[i]!);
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

    // The standby, each decision from one snapshot read at block s, behind the head h.
    const standbyWindows = new Set<bigint>();
    for (let h = 0; h < n; h++) {
      if (r() >= 0.3) continue;
      const s = safe(h);
      const seen = main.filter((b) => b.block <= s).map((b) => b.time);
      const w = windowOf(rule, times[s]!);
      const mainInW = main.filter((b) => b.window === w);
      if (times[s]! > mainDeadline(rule, w)) {
        // What the rule rests on: past the main's deadline, every main batch of the window landed before block s.
        for (const b of mainInW) assert.ok(b.block < s, `${where}: main batch at block ${b.block} not in the snapshot at ${s}`);
        if (mainInW.length > 0) counts.stayedOut++;
      }
      const t = standbyTurn(rule, { blockTime: times[s]!, mainBatchTimes: seen }, times[h]!);
      if (t) {
        assert.equal(mainInW.length, 0, `${where}: the standby acts in window ${t.window} beside a main batch`);
        assert.ok(times[h]! + rule.margin <= t.deadline, where);
        const m = later(h);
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
        const torn = standbyTurn(rule, { blockTime: times[k]!, mainBatchTimes: seen }, times[Math.max(k, h)]!);
        if (torn && main.some((b) => b.window === torn.window)) counts.tornActs++;
      }
    }
    for (const b of main) assert.ok(!standbyWindows.has(b.window), `${where}: both posters landed in window ${b.window}`);
  }
  ctx.diagnostic(JSON.stringify(counts));
  // Not vacuous: both post often, the standby often stays out because of a main batch, and the torn read does break.
  assert.ok(counts.mainLanded > 1000 && counts.standbyLanded > 1000 && counts.stayedOut > 1000 && counts.tornActs > 0, JSON.stringify(counts));
});

// The reviewer's model of the turn rule (decision D12, the table under it), driving these functions. Block n is
// timed T0 + floor(n / 5) (five blocks a second, as on Base). A post lands at a block an adversary picks after the
// one it was sent on, and counts only while that block's time <= its deadline (Stream.sol). Up to three times a
// run the head is replaced up to REORG_DEPTH blocks back, never below a block that was that far behind a head
// already seen; posts in the replaced blocks, and pending ones, may then land anywhere from the fork on, in rebuilt
// blocks timed EARLIER than the blocks they were sent after (the stream has no "not before"). A right read at
// "safe" is at least REORG_DEPTH blocks behind the head, so no reorg replaces it; at "latest", 0 to 3 behind.
interface ModelCase {
  name: string;
  reorgs: boolean;
  mainRight: "safe" | "latest";
  standbyRight: "safe" | "latest";
  /** Rule M's second deadline: off; on with its gate; on with the gate taken away. */
  second: "off" | "gated" | "ungated";
}
const REORG_DEPTH = 30;
const ML = 20; // seconds: a short window keeps the search dense; the rule is the same for any even L

interface ModelCounts {
  overlaps: number;
  mainLanded: number;
  mainSecondLanded: number;
  standbyLanded: number;
  standbyShutOut: number;
  landedOutsideWindow: number;
}

function modelRun(seed: number, c: ModelCase, margin: number, k: ModelCounts): void {
  const r = rng(seed);
  const rule = new TurnRule(ML, margin);
  const T0 = 1_800_000_000n + BigInt(Math.floor(r() * ML));
  const END = 6 * ML * 5;
  const LAST = END + 2 * REORG_DEPTH + 3 * ML * 5; // past the last block any post can be put in
  const T = Array.from({ length: LAST + 1 }, (_, n) => T0 + BigInt(Math.floor(n / 5)));
  const firstBlockOf = (t: bigint) => Math.max(0, Number(t - T0) * 5);
  type Post = { who: "main" | "standby"; window: bigint; deadline: bigint; second: boolean };
  const chain = new Map<number, Post[]>();
  const mainAt = new Uint16Array(LAST + 1); // block -> main batches landed there
  let pending = new Map<number, Post[]>(); // block an adversary will put a post in -> those posts
  const put = (p: Post, at: number) => pending.set(at, [...(pending.get(at) ?? []), p]);
  // The main set's batches as of block v; those of windows before v's are left out (Snapshot allows it).
  const snapAt = (v: number): Snapshot => {
    const out: bigint[] = [];
    for (let b = firstBlockOf(windowOf(rule, T[v]!)); b <= v; b++) for (let j = 0; j < mainAt[b]!; j++) out.push(T[b]!);
    return { blockTime: T[v]!, mainBatchTimes: out };
  };
  let reorgsLeft = c.reorgs ? 3 : 0;
  let top = 0;
  for (let n = 0; n <= END; n++) {
    top = Math.max(top, n);
    for (const p of pending.get(n) ?? []) {
      if (T[n]! > p.deadline) continue;
      chain.set(n, [...(chain.get(n) ?? []), p]);
      if (p.who === "main") mainAt[n]!++;
    }
    pending.delete(n);
    const delay = () => (r() < 0.7 ? Math.floor(r() * 6) : Math.floor(r() * 3 * ML * 5));
    const latest = Math.max(0, n - Math.floor(r() * 4));
    const safe = Math.max(0, n - REORG_DEPTH - Math.floor(r() * 10));
    if (r() < 0.25) {
      const v = c.mainRight === "safe" ? safe : latest;
      const first = mainTurn(rule, T[v]!, T[latest]!);
      let second: Turn | null = null;
      if (c.second === "gated") second = mainHeldTurn(rule, snapAt(v), T[latest]!);
      // Without the gate: a batch timed at the window's start is handed in as if read, so the second deadline opens.
      if (c.second === "ungated") second = mainHeldTurn(rule, { blockTime: T[v]!, mainBatchTimes: [windowOf(rule, T[v]!)] }, T[latest]!);
      const t = first && second ? (r() < 0.5 ? first : second) : (first ?? second);
      if (t) put({ who: "main", window: t.window, deadline: t.deadline, second: t === second }, n + 1 + delay());
    }
    if (r() < 0.25) {
      const s = snapAt(c.standbyRight === "safe" ? safe : latest);
      const w = windowOf(rule, s.blockTime);
      if (s.blockTime > mainDeadline(rule, w) && mainPostedIn(rule, w, s.mainBatchTimes)) k.standbyShutOut++;
      const t = standbyTurn(rule, s, T[latest]!);
      if (t) put({ who: "standby", window: t.window, deadline: t.deadline, second: false }, n + 1 + delay());
    }
    if (reorgsLeft > 0 && r() < 0.01 && n > REORG_DEPTH) {
      reorgsLeft--;
      const d = 1 + Math.floor(r() * REORG_DEPTH);
      const fork = Math.max(n - d, top - REORG_DEPTH);
      if (fork >= n) continue;
      const again = () => fork + 1 + Math.floor(r() * 2 * d);
      const before = pending;
      pending = new Map();
      for (let b = fork + 1; b <= n; b++) {
        for (const p of chain.get(b) ?? []) put(p, again());
        chain.delete(b);
        mainAt[b] = 0;
      }
      for (const [at, posts] of before) for (const p of posts) put(p, r() < 0.5 ? again() : at);
      n = fork;
    }
  }
  const byWindow = new Map<bigint, Set<string>>();
  for (const [n, posts] of chain) {
    for (const p of posts) {
      const w = windowOf(rule, T[n]!);
      if (w !== p.window) k.landedOutsideWindow++;
      byWindow.set(w, (byWindow.get(w) ?? new Set()).add(p.who));
      if (p.who === "standby") k.standbyLanded++;
      else if (p.second && T[n]! > mainDeadline(rule, w)) k.mainSecondLanded++;
      else k.mainLanded++;
    }
  }
  for (const s of byWindow.values()) if (s.size === 2) k.overlaps++;
}

test("property, the reviewer's model with reorgs: with both rights and rule M's gate read at a block no reorg replaces, no window holds a batch of each; the controls show the model can find one", (ctx) => {
  // A run for each seed and margin (0 and 2 seconds). TURN_MODEL_SEEDS=4000 gives the reviewer's 8,000 runs a case.
  const SEEDS = Number(process.env.TURN_MODEL_SEEDS ?? 500);
  const cases: [ModelCase, "none" | "some"][] = [
    [{ name: "no reorg, every right at latest, rule M whole", reorgs: false, mainRight: "latest", standbyRight: "latest", second: "gated" }, "none"],
    [{ name: "reorgs, both rights at safe, the main's first deadline only", reorgs: true, mainRight: "safe", standbyRight: "safe", second: "off" }, "none"],
    [{ name: "reorgs, both rights and the gate at safe, rule M whole", reorgs: true, mainRight: "safe", standbyRight: "safe", second: "gated" }, "none"],
    [{ name: "CONTROL reorgs, the main's rights and gate at latest", reorgs: true, mainRight: "latest", standbyRight: "safe", second: "gated" }, "some"],
    [{ name: "CONTROL reorgs, the standby's snapshot at latest", reorgs: true, mainRight: "safe", standbyRight: "latest", second: "gated" }, "some"],
    [{ name: "CONTROL reorgs, rights at safe, the gate taken away", reorgs: true, mainRight: "safe", standbyRight: "safe", second: "ungated" }, "some"],
  ];
  for (const [c, want] of cases) {
    const k: ModelCounts = { overlaps: 0, mainLanded: 0, mainSecondLanded: 0, standbyLanded: 0, standbyShutOut: 0, landedOutsideWindow: 0 };
    for (let seed = 1; seed <= SEEDS; seed++) for (const margin of [0, 2]) modelRun(seed * 7 + margin, c, margin, k);
    ctx.diagnostic(`${c.name}: ${JSON.stringify(k)} in ${SEEDS * 2} runs`);
    if (want === "none") {
      assert.equal(k.overlaps, 0, `${c.name}: ${JSON.stringify(k)}`);
      // Read at safe, a post lands only after the block its right was read at: always in its own window.
      if (c.mainRight === "safe" && c.standbyRight === "safe") assert.equal(k.landedOutsideWindow, 0, c.name);
      // Not vacuous: both post often, the standby is often shut out, and the second deadline is used when on.
      assert.ok(k.mainLanded > 1000 && k.standbyLanded > 1000 && k.standbyShutOut > 1000, `${c.name}: ${JSON.stringify(k)}`);
      if (c.second !== "off") assert.ok(k.mainSecondLanded > 100, `${c.name}: ${JSON.stringify(k)}`);
    } else {
      assert.ok(k.overlaps > 0, `${c.name}: the control found no overlap, so the test could not fail: ${JSON.stringify(k)}`);
    }
  }
});
