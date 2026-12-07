import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  Door,
  ENTRY_SIZE,
  buildDoorView,
  buildSlotTree,
  concat,
  deriveEvent,
  filler,
  leaf,
  makeAttrs,
  openEntry,
  readEvent,
  rootFromPath,
  slotHash,
  slotPath,
  stampEntry,
  bmtRoot,
  keccak256,
  segmentProof,
  spanLE,
  verifySegmentProof,
  verifySlotOpening,
  verifyStampItem,
  type Bytes,
} from "../src/index.ts";
import { CTX, K, Scenario, testBytes32 } from "../scripts/lib/fixtures.ts";
import { GIFT, claim, standard } from "../scripts/lib/build.ts";
import { pinsOf, ticket } from "../scripts/lib/door-cases.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

test("vector files match the generator", () => {
  const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/gen-vectors.ts", "--check"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("every slot path verifies, for N = 1..40; i >= N and wrong lengths are refused", () => {
  const ek = testBytes32("prop/event");
  for (let N = 1; N <= 40; N++) {
    const leaves = Array.from({ length: N }, (_, i) => leaf(ek, i, makeAttrs(1), slotHash(testBytes32(`prop/s/${i}`))));
    const tree = buildSlotTree(ek, leaves);
    for (let i = 0; i < N; i++) {
      const path = slotPath(tree, i);
      assert.deepEqual(rootFromPath(N, i, leaves[i]!, path), tree.root);
      if (N > 1) assert.notDeepEqual(rootFromPath(N, i, leaves[(i + 1) % N]!, path), tree.root);
      assert.equal(rootFromPath(N, i, leaves[i]!, [...path, path[0]!]), null);
    }
    assert.equal(rootFromPath(N, N, leaves[0]!, slotPath(tree, 0)), null);
  }
});

test("a slot opening verifies against its own root only, compared in full", () => {
  const ek = testBytes32("prop/opening");
  const d = deriveEvent(ek, testBytes32("prop/opening/kE"), [1, 2, 3, 4, 5].map((c) => makeAttrs(c)));
  for (const o of d.openings) {
    const path = slotPath(d.tree, o.index);
    assert.ok(verifySlotOpening(ek, 5, d.tree.root, o, path));
    assert.ok(!verifySlotOpening(ek, 5, concat(d.tree.root, new Uint8Array(1)), o, path), "a longer root");
    assert.ok(!verifySlotOpening(ek, 5, d.tree.root.slice(0, 31), o, path), "a shorter root");
    assert.ok(!verifySlotOpening(ek, 5, d.tree.root, { ...o, attrs: makeAttrs(9) }, path), "other attrs");
  }
});

test("a stamp list is one chunk: an intermediate chunk's child references are not items", () => {
  // An intermediate chunk of a larger file: span = the file's size (past 4,096), payload = child addresses.
  const children = [testBytes32("prop/child/0"), testBytes32("prop/child/1")];
  const payload = concat(...children);
  const span = 8000;
  const address = keccak256(concat(spanLE(span), bmtRoot(payload)));
  const path = segmentProof(payload, 1);
  assert.ok(verifySegmentProof(address, span, 1, children[1]!, path), "the raw BMT check accepts it");
  assert.ok(!verifyStampItem(address, span, 1, children[1]!, path));
});

test("any one-bit change to an entry's iv or body makes it unreadable", () => {
  const sc = standard(new Scenario({ name: "prop/bits", slotClasses: [GIFT, GIFT] }));
  const e = claim(sc, 0, K.holderA, K.issuer);
  assert.ok(openEntry(CTX, sc.secret(0), e));
  for (let byte = 32; byte < ENTRY_SIZE; byte++) {
    for (let bit = 0; bit < 8; bit += 3) {
      const m = e.slice();
      m[byte] = m[byte]! ^ (1 << bit);
      assert.equal(openEntry(CTX, sc.secret(0), m), null, `byte ${byte} bit ${bit}`);
    }
  }
});

/** Chi-square of the byte histogram (255 dof) and the worst per-bit-position z-score. */
function randomness(entries: Bytes[]) {
  const hist = new Array(256).fill(0);
  const ones = new Array(ENTRY_SIZE * 8).fill(0);
  for (const e of entries) {
    for (let k = 0; k < ENTRY_SIZE; k++) {
      const x = e[k]!;
      hist[x]++;
      for (let bit = 0; bit < 8; bit++) if ((x >> bit) & 1) ones[k * 8 + bit]++;
    }
  }
  const total = entries.length * ENTRY_SIZE;
  const exp = total / 256;
  const chi = hist.reduce((s, c) => s + (c - exp) ** 2 / exp, 0);
  const n = entries.length;
  const worstZ = Math.max(...ones.map((c) => Math.abs(c - n / 2) / Math.sqrt(n / 4)));
  return { chi, worstZ };
}

test("real, stamp and filler entries are indistinguishable from uniform random bytes", () => {
  const n = 1500;
  const N = n;
  const ek = testBytes32("prop/stat/event");
  const { openings } = deriveEvent(ek, testBytes32("prop/stat/kE"), Array.from({ length: N }, () => makeAttrs(GIFT)));
  const sc = standard(new Scenario({ name: "prop/stat", slotClasses: Array.from({ length: N }, () => GIFT) }));
  void openings;
  const real = Array.from({ length: n }, (_, i) => claim(sc, i, K.holderA, K.issuer));
  const stamps = Array.from({ length: n }, (_, i) => stampEntry(CTX, testBytes32(`prop/stat/list/${i}`)));
  const fill = Array.from({ length: n }, () => filler());
  // Thresholds: chi-square 255 dof has sd ~22.6, so 400 is ~6 sd; z = 5.5 over 1,280 positions is ~2e-5 by chance.
  for (const [name, set] of [["real", real], ["stamp", stamps], ["filler", fill]] as const) {
    const r = randomness(set);
    assert.ok(r.chi < 400, `${name}: chi-square ${r.chi.toFixed(1)}`);
    assert.ok(r.worstZ < 5.5, `${name}: worst bit z ${r.worstZ.toFixed(2)}`);
  }
  // The test must be able to fail: a structured set is caught.
  const structured = real.map((e) => {
    const m = e.slice();
    m[40] = 0;
    return m;
  });
  assert.ok(randomness(structured).worstZ > 10);
});

test("the reader refuses inconsistent inputs instead of guessing", () => {
  const sc = standard(new Scenario({ name: "prop/inputs", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.issuer)]);
  const ok = sc.input();
  assert.doesNotThrow(() => readEvent(ok));
  assert.throws(() => readEvent({ ...ok, batches: [] }));
  assert.throws(
    () => readEvent({ ...ok, event: { ...ok.event, versions: [{ ...ok.event.versions[0]!, fromBatch: 5 }] } }),
    /past count/,
  );
  assert.throws(() => readEvent({ ...ok, count: 0 }), /need batches/);
  assert.throws(() => readEvent({ ...ok, slots: [{ ...ok.slots[0]!, index: 2 }] }));
  assert.throws(() => readEvent({ ...ok, slots: [ok.slots[0]!, ok.slots[0]!] }));
  assert.throws(() => readEvent({ ...ok, event: { ...ok.event, versions: [] } }));
});

test("Door: the view needs every slot's opening", () => {
  const sc = standard(new Scenario({ name: "prop/door-subset", slotClasses: [GIFT, GIFT] }));
  sc.post([]);
  const input = sc.input();
  const sync = { event: input.event, count: input.count, batches: input.batches, syncTime: sc.time };
  assert.throws(() => buildDoorView(pinsOf(sc), sync, input.slots.slice(0, 1)), /every slot/);
  assert.doesNotThrow(() => buildDoorView(pinsOf(sc), sync, input.slots));
});

test("Door: one admission per slot across scans", () => {
  const sc = standard(new Scenario({ name: "prop/door", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const input = sc.input();
  const view = buildDoorView(pinsOf(sc), { event: input.event, count: input.count, batches: input.batches, syncTime: sc.time }, input.slots);
  const door = new Door(view);
  const qr = ticket(sc, 0, K.holderA);
  assert.equal(door.scan(qr, sc.time).result, "admit");
  const again = door.scan(qr, sc.time);
  assert.equal(again.result, "refuse");
  assert.equal(again.reason, "already-in");
});
