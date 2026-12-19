// The padding rule (§9, Padding): an order of q tickets is submitted as exactly pad(q) entries, its claims and
// uniform random decoys, in an order that says nothing about which are which.
import { test } from "node:test";
import assert from "node:assert/strict";
import { ENTRY_SIZE, MAX_ORDER_TICKETS, PAD_STEPS, concat, equal, keccak256, keccakString, padOrder, padSize, type Bytes } from "../src/index.ts";

const entry = (k: number) => concat(keccakString(`order/claim/${k}`), keccakString(`order/claim/${k}/b`), keccakString(`order/claim/${k}/c`), keccakString(`order/claim/${k}/d`), keccakString(`order/claim/${k}/e`));
const claims = (q: number) => Array.from({ length: q }, (_, k) => entry(k));

/** Deterministic bytes from a seed, so a run can be repeated exactly. */
function seeded(seed: string): (n: number) => Bytes {
  let counter = 0;
  return (n) => {
    const out: Bytes[] = [];
    for (let got = 0; got < n; got += 32) out.push(keccak256(concat(keccakString(seed), new Uint8Array([counter >> 16, (counter >> 8) & 255, counter++ & 255]))));
    return concat(...out).slice(0, n);
  };
}

test("pad(q) is the smallest of 2, 4, 8, 12 that holds q; an order holds 1 to 10 tickets", () => {
  assert.deepEqual([...PAD_STEPS], [2, 4, 8, 12]);
  assert.equal(MAX_ORDER_TICKETS, 10);
  assert.deepEqual(
    Array.from({ length: 10 }, (_, k) => padSize(k + 1)),
    [2, 2, 4, 4, 8, 8, 8, 8, 12, 12],
  );
  for (const q of [0, 11, -1, 1.5, Number.NaN]) assert.throws(() => padSize(q), /order of 1 to 10 tickets/, String(q));
});

test("the set holds every claim exactly once and decoys for the rest, every entry 160 bytes and no two alike", () => {
  for (let q = 1; q <= MAX_ORDER_TICKETS; q++) {
    const cs = claims(q);
    const set = padOrder(cs);
    assert.equal(set.length, padSize(q), `q = ${q}`);
    for (const e of set) assert.equal(e.length, ENTRY_SIZE);
    for (const c of cs) assert.equal(set.filter((e) => equal(e, c)).length, 1, `q = ${q}: a claim once`);
    for (let i = 0; i < set.length; i++) for (let j = i + 1; j < set.length; j++) assert.ok(!equal(set[i]!, set[j]!), `q = ${q}: entries ${i} and ${j} alike`);
  }
});

test("the decoys come from the random source given, and the same source gives the same set", () => {
  const a = padOrder(claims(3), seeded("s1"));
  const b = padOrder(claims(3), seeded("s1"));
  const c = padOrder(claims(3), seeded("s2"));
  assert.deepEqual(a, b);
  assert.notDeepEqual(a, c);
  // The decoy bytes are drawn from the source: none is a fixed or derived value.
  const decoys = a.filter((e) => !claims(3).some((x) => equal(x, e)));
  assert.equal(decoys.length, 1);
  assert.notDeepEqual(decoys, c.filter((e) => !claims(3).some((x) => equal(x, e))));
});

test("a decoy that equals an entry already in the set is drawn again", () => {
  const cs = claims(1);
  // A source that first gives the claim's own bytes back as the decoy, then fresh ones.
  const fresh = seeded("again");
  let first = true;
  const source = (n: number) => {
    if (first && n === ENTRY_SIZE) {
      first = false;
      return cs[0]!.slice();
    }
    return fresh(n);
  };
  const set = padOrder(cs, source);
  assert.equal(set.length, 2);
  assert.ok(!equal(set[0]!, set[1]!));
});

test("where the claims stand in the set is uniform: neither first nor last says real", () => {
  const runs = 600;
  for (const q of [1, 3, 5, 9]) {
    const size = padSize(q);
    const atPlace = new Array<number>(size).fill(0);
    for (let r = 0; r < runs; r++) {
      const set = padOrder(claims(q));
      set.forEach((e, k) => {
        if (equal(e, entry(0))) atPlace[k]!++;
      });
    }
    // Each place should hold the first claim runs / size times; a binomial bound far outside chance.
    const mean = runs / size;
    const spread = 5 * Math.sqrt(mean * (1 - 1 / size));
    for (const [k, n] of atPlace.entries()) assert.ok(Math.abs(n - mean) <= spread, `q = ${q}: place ${k} held the first claim ${n} times of ${runs}`);
  }
});

test("no set without a real order, none past 10 tickets, no malformed or repeated claim", () => {
  assert.throws(() => padOrder([]), /order of 1 to 10 tickets/);
  assert.throws(() => padOrder(claims(11)), /order of 1 to 10 tickets/);
  assert.throws(() => padOrder([entry(0).slice(0, 159)]), /160 bytes/);
  assert.throws(() => padOrder([concat(entry(0), new Uint8Array(1))]), /160 bytes/);
  assert.throws(() => padOrder(["x" as unknown as Bytes]), /160 bytes/);
  assert.throws(() => padOrder([entry(0), entry(0).slice()]), /twice/);
  assert.throws(() => padOrder("abc" as unknown as Bytes[]), /a list/);
});

test("the set is a fresh list of fresh bytes: changing it changes nothing given", () => {
  const cs = claims(2);
  const before = cs.map((c) => c.slice());
  const set = padOrder(cs);
  for (const e of set) e.fill(0);
  assert.deepEqual(cs, before);
});
