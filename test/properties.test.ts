import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CheckpointMismatch,
  Door,
  ENTRY_SIZE,
  buildDoorView,
  checkTicket,
  accNext,
  decodeCheckpoint,
  decodeReaderState,
  decodeRecords,
  encodeCheckpoint,
  encodeReaderState,
  encodeTicketQr,
  ticketQrText,
  verifyRecordsFrom,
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
import { CTX, DAY, K, Scenario, testBytes32 } from "../scripts/lib/fixtures.ts";
import { GIFT, baseTerms, claim, move, standard } from "../scripts/lib/build.ts";
import { pinsOf, ticket } from "../scripts/lib/door-cases.ts";
import { randomStream } from "../scripts/lib/random-streams.ts";
import { readResultToJson } from "../scripts/lib/json.ts";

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
  const sync = syncOf(sc);
  assert.throws(() => buildDoorView(pinsOf(sc), sync, input.slots.slice(0, 1)), /every slot/);
  assert.doesNotThrow(() => buildDoorView(pinsOf(sc), sync, input.slots));
});

test("Door: one admission per slot across scans", () => {
  const sc = standard(new Scenario({ name: "prop/door", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const input = sc.input();
  const view = buildDoorView(pinsOf(sc), syncOf(sc), input.slots);
  const door = new Door(view);
  const qr = ticket(sc, 0, K.holderA);
  assert.equal(door.scan(qr, sc.time).result, "admit");
  const again = door.scan(qr, sc.time);
  assert.equal(again.result, "refuse");
  assert.equal(again.reason, "already-in");
});

test("Door: an amber answer is not an admission attempt; the live code then admits once", () => {
  const sc = standard(new Scenario({ name: "prop/door-live", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const door = new Door(buildDoorView(pinsOf(sc), syncOf(sc), sc.input().slots), { liveOnly: true, liveTolerance: 90n });
  const t = sc.time + 60n;
  const r1 = door.scan(ticket(sc, 0, K.holderA), t);
  assert.equal(r1.result, "retry");
  assert.equal(r1.reason, "live-code-needed");
  const r2 = door.scan(ticket(sc, 0, K.holderA, undefined, { liveAt: t - 200n }), t);
  assert.equal(r2.reason, "code-out-of-date");
  assert.equal(door.scan(ticket(sc, 0, K.holderA, undefined, { liveAt: t }), t).result, "admit");
  assert.equal(door.scan(ticket(sc, 0, K.holderA, undefined, { liveAt: t + 5n }), t + 5n).reason, "already-in");
});

function syncOf(sc: Scenario) {
  const input = sc.input();
  return {
    event: input.event,
    count: input.count,
    batches: input.batches,
    syncTime: sc.time,
    deviceTimeAtSync: sc.time + 60n,
    latestBlockTime: sc.time + 58n,
  };
}

test("resume: a read resumed from any checkpoint equals the full read (random streams, every cut)", () => {
  let compared = 0;
  for (let seed = 1; seed <= 40; seed++) {
    const { input } = randomStream(seed);
    const full = readEvent(input);
    const start = input.event.versions[0]!.fromBatch;
    for (let c = start; c <= input.count; c++) {
      // The head at c: versions and keys known by then (one at fromBatch == c only sometimes).
      const atC = (fb: number) => fb < c || (fb === c && (seed + c) % 2 === 0);
      const prefix = {
        ...input,
        event: { ...input.event, versions: input.event.versions.filter((v) => atC(v.fromBatch)), keys: input.event.keys.filter((k) => atC(k.fromBatch)) },
        count: c,
        batches: input.batches.filter((x) => x.index < c),
      };
      if (prefix.event.versions.length === 0) continue;
      const first = readEvent(prefix);
      if (!first.resume) continue;
      const bytes = encodeReaderState(first.resume);
      const state = decodeReaderState(bytes);
      assert.ok(state, `seed ${seed} cut ${c}: checkpoint bytes do not decode`);
      assert.deepEqual(encodeReaderState(state!), bytes);
      const resumed = readEvent({ ...input, batches: input.batches.filter((x) => x.index >= c) }, state!);
      const json = (r: ReturnType<typeof readEvent>) => readResultToJson(r) as { applied: { batch: number }[] };
      const strip = (r: ReturnType<typeof readEvent>) => ({ ...json(r), applied: null });
      assert.deepEqual(strip(resumed), strip(full), `seed ${seed} cut ${c}`);
      assert.deepEqual(json(resumed).applied, json(full).applied.filter((a) => a.batch >= c), `seed ${seed} cut ${c}: applied`);
      assert.equal(resumed.resume === null, full.resume === null);
      if (full.resume) assert.deepEqual(encodeReaderState(resumed.resume!), encodeReaderState(full.resume));
      compared++;
    }
  }
  assert.ok(compared > 200, `only ${compared} cuts compared`);
});

test("resume: a door built from its last checkpoints sees what a full read sees, also after an unaccepted change", () => {
  const sc = standard(new Scenario({ name: "prop/door-resume", slotClasses: [GIFT, GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const pins = pinsOf(sc);
  const first = buildDoorView(pins, syncOf(sc), sc.input().slots);
  // Later: a move, a terms version the pass does not pin, then a claim under it.
  sc.post([move(sc, 0, { n: 0, v: 0 }, K.holderB, K.holderA)]);
  sc.terms(baseTerms(3, { transferCutoff: sc.time + 30n * DAY }));
  sc.post([claim(sc, 1, K.holderA, K.till)]);
  const input = sc.input();
  const c = first.read.resume!.count;
  const later = { ...syncOf(sc), batches: input.batches.filter((x) => x.index >= c) };
  const resumed = buildDoorView(pins, later, input.slots, { pinned: first.read.resume!, shown: first.snapshot.read.resume! });
  const full = buildDoorView(pins, syncOf(sc), input.slots);
  assert.ok(full.unpinnedFrom !== null);
  assert.notEqual(full.snapshot.read, full.read);
  const strip = (r: ReturnType<typeof readEvent>) => ({ ...(readResultToJson(r) as object), applied: null });
  assert.deepEqual(strip(resumed.snapshot.read), strip(full.snapshot.read));
  assert.deepEqual(strip(resumed.read), strip(full.read));
  const t = sc.time + 60n;
  for (const qr of [ticket(sc, 0, K.holderB), ticket(sc, 0, K.holderA), ticket(sc, 1, K.holderA)]) {
    const args = { deviceTime: t, refusals: [], admitted: new Set<number>() };
    assert.deepEqual(checkTicket(resumed, qr, args), checkTicket(full, qr, args));
  }
});

test("resume: a door that synced while a change was unaccepted resumes each read from its own checkpoint", () => {
  const sc = standard(new Scenario({ name: "prop/door-resume-2", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const pins = pinsOf(sc);
  sc.terms(baseTerms(2, { transferCutoff: sc.time + 30n * DAY }));
  sc.post([claim(sc, 1, K.holderA, K.till)]);
  const first = buildDoorView(pins, syncOf(sc), sc.input().slots);
  assert.ok(first.unpinnedFrom !== null);
  sc.post([move(sc, 0, { n: 0, v: 0 }, K.holderB, K.holderA)]);
  const input = sc.input();
  const c = first.read.resume!.count;
  const later = { ...syncOf(sc), batches: input.batches.filter((x) => x.index >= c) };
  // The pinned checkpoint does not know the unaccepted version, so it cannot stand for the chain's view.
  assert.throws(() => buildDoorView(pins, later, input.slots, { pinned: first.read.resume! }), CheckpointMismatch);
  const resumed = buildDoorView(pins, later, input.slots, { pinned: first.read.resume!, shown: first.snapshot.read.resume! });
  const full = buildDoorView(pins, syncOf(sc), input.slots);
  const strip = (r: ReturnType<typeof readEvent>) => ({ ...(readResultToJson(r) as object), applied: null });
  assert.deepEqual(strip(resumed.snapshot.read), strip(full.snapshot.read));
  assert.deepEqual(strip(resumed.read), strip(full.read));
});

test("resume: after accepting what the chain showed, the shown checkpoint becomes the accepted one", () => {
  const sc = standard(new Scenario({ name: "prop/door-accept", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const oldPins = pinsOf(sc);
  sc.terms(baseTerms(2, { transferCutoff: sc.time + 30n * DAY }));
  sc.post([claim(sc, 1, K.holderA, K.till)]);
  const before = buildDoorView(oldPins, syncOf(sc), sc.input().slots);
  assert.ok(before.unpinnedFrom !== null);
  // The organiser accepts everything the chain showed.
  const newPins = pinsOf(sc);
  sc.post([move(sc, 0, { n: 0, v: 0 }, K.holderB, K.holderA)]);
  const input = sc.input();
  const c = before.read.resume!.count;
  const later = { ...syncOf(sc), batches: input.batches.filter((x) => x.index >= c) };
  // The old pair no longer fits: loud, and a read from the start is the remedy, not an alarm.
  assert.throws(
    () => buildDoorView(newPins, later, input.slots, { pinned: before.read.resume!, shown: before.snapshot.read.resume! }),
    CheckpointMismatch,
  );
  const resumed = buildDoorView(newPins, later, input.slots, { pinned: before.snapshot.read.resume! });
  const full = buildDoorView(newPins, syncOf(sc), input.slots);
  assert.equal(full.unpinnedFrom, null);
  const strip = (r: ReturnType<typeof readEvent>) => ({ ...(readResultToJson(r) as object), applied: null });
  assert.deepEqual(strip(resumed.read), strip(full.read));
});

test("checkpoint: one set of bytes holds the fingerprint and both reads; strict", () => {
  const sc = standard(new Scenario({ name: "prop/checkpoint", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const pins = pinsOf(sc);
  sc.terms(baseTerms(2, { transferCutoff: sc.time + 30n * DAY }));
  sc.post([]);
  const view = buildDoorView(pins, syncOf(sc), sc.input().slots);
  const acc = testBytes32("acc");
  const cp = { acc, pinned: view.read.resume!, shown: view.snapshot.read.resume! };
  const bytes = encodeCheckpoint(cp);
  const back = decodeCheckpoint(bytes)!;
  assert.ok(back);
  assert.deepEqual(back.acc, acc);
  assert.deepEqual(encodeCheckpoint(back), bytes);
  const single = encodeCheckpoint({ acc, pinned: cp.pinned, shown: null });
  assert.equal(decodeCheckpoint(single)!.shown, null);
  assert.equal(decodeCheckpoint(new Uint8Array([...single, 0])), null);
  // Nothing left over, nothing short, no other format, no reads of different counts.
  assert.equal(decodeCheckpoint(new Uint8Array([...bytes, 0])), null);
  assert.equal(decodeCheckpoint(bytes.slice(0, -1)), null);
  const other = bytes.slice();
  other[0] = 2;
  assert.equal(decodeCheckpoint(other), null);
  const later = { ...cp.shown, count: cp.shown.count + 1 };
  assert.throws(() => encodeCheckpoint({ acc, pinned: cp.pinned, shown: later }));
  for (let i = 0; i < bytes.length; i += 7) {
    const m = bytes.slice();
    m[i] = m[i]! ^ 1;
    const d = decodeCheckpoint(m);
    if (d) assert.deepEqual(encodeCheckpoint(d), m, `byte ${i}`);
  }
});

test("resume: a checkpoint holding a state the reader never writes is refused", () => {
  const sc = standard(new Scenario({ name: "prop/shape", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  const input = sc.input();
  const good = readEvent(input).resume!;
  assert.doesNotThrow(() => readEvent({ ...input, batches: [] }, good));
  const zero = new Uint8Array(20);
  const bad: [string, (s: ReturnType<typeof readEvent>["resume"] & object) => void][] = [
    ["unclaimed with an owner", (s) => (s.groups[1]!.state.owner = K.holderA.addr)],
    ["unclaimed at epoch 1", (s) => (s.groups[1]!.state.n = 1)],
    ["reserved flag bits", (s) => (s.groups[0]!.state.flags = 2)],
    ["owned by nobody", (s) => (s.groups[0]!.state.owner = zero)],
    ["owned, never touched", (s) => (s.groups[0]!.lastTouch = null)],
    ["void at epoch 0", (s) => Object.assign(s.groups[0]!.state, { status: "void", n: 0, v: 0, owner: zero, flags: 0 })],
    ["returned at version 0", (s) => Object.assign(s.groups[0]!.state, { status: "returned", v: 0 })],
  ];
  for (const [name, change] of bad) {
    const s = structuredClone(good);
    change(s);
    assert.throws(() => readEvent({ ...input, batches: [] }, s), CheckpointMismatch, name);
  }
});

test("qr text: a ticket's base45 text never begins or ends with a space", () => {
  for (const liveAt of [null, 1_800_000_000n]) {
    for (const withPromise of [false, true]) {
      for (let i = 0; i < 200; i++) {
        const sc = { name: `prop/qr-space/${i}` };
        const t = ticketQrText(
          encodeTicketQr({
            eventKey: testBytes32(`${sc.name}/ek`),
            slot: i,
            owner: testBytes32(`${sc.name}/o`).slice(12),
            doorPassSig: concat(testBytes32(`${sc.name}/r`), testBytes32(`${sc.name}/s`)),
            promise: withPromise
              ? { epoch: i, ref: testBytes32(`${sc.name}/ref`), expiresAt: 1n, sig: concat(testBytes32(`${sc.name}/pr`), testBytes32(`${sc.name}/ps`)) }
              : null,
            liveAt,
          }),
        );
        assert.match(t[0]!, /[VWXY]/);
        assert.notEqual(t[t.length - 1], " ");
      }
    }
  }
});

test("records: a start before batch 0 must be the zero fingerprint; counts must line up", () => {
  const recs = [0, 1].map((k) => ({ root: testBytes32(`p/r/${k}`), poster: testBytes32(`p/p/${k}`).slice(0, 20), time: 1n, blockNumber: 2n }));
  let acc: Bytes = new Uint8Array(32);
  for (const r of recs) acc = accNext(acc, r);
  const head = { count: 2, acc };
  assert.ok(verifyRecordsFrom({ count: 0, acc: new Uint8Array(32) }, recs, head));
  assert.equal(verifyRecordsFrom({ count: 0, acc: testBytes32("not zero") }, recs, head), false);
  assert.equal(verifyRecordsFrom({ count: 0, acc: new Uint8Array(32) }, recs.slice(1), head), false);
  assert.equal(verifyRecordsFrom({ count: 3, acc }, [], head), false);
  assert.equal(verifyRecordsFrom({ count: 1.5, acc }, [], { count: 1.5, acc }), false);
  assert.equal(decodeRecords(new Uint8Array(65)), null);
});

test("resume: a checkpoint from another history is refused, loudly", () => {
  const sc = standard(new Scenario({ name: "prop/resume", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.till)]);
  sc.post([]);
  const early = readEvent(sc.input()).resume!;
  sc.post([]);
  const input = sc.input();
  // The same checkpoint resumes.
  assert.doesNotThrow(() => readEvent(input, early));
  // A version before the checkpoint that it did not know.
  const v0 = input.event.versions[0]!;
  const extra = { ...v0, terms: new Uint8Array([1, 2, 3]) };
  assert.throws(() => readEvent({ ...input, event: { ...input.event, versions: [v0, extra, ...input.event.versions.slice(1)] } }, early), CheckpointMismatch);
  // A key before it that it did not know.
  assert.throws(() => readEvent({ ...input, event: { ...input.event, keys: [{ key: K.issuer2.addr, fromBatch: 0 }, ...input.event.keys] } }, early), CheckpointMismatch);
  // Another event, other openings, a checkpoint past the head.
  assert.throws(() => readEvent({ ...input, event: { ...input.event, root: new Uint8Array(32) } }, early), CheckpointMismatch);
  assert.throws(() => readEvent({ ...input, slots: input.slots.slice(0, 1) }, early), CheckpointMismatch);
  assert.throws(() => readEvent({ ...input, count: early.count - 1, batches: [] }, early), CheckpointMismatch);
  // Damaged bytes never decode to a checkpoint.
  const bytes = encodeReaderState(early);
  assert.equal(decodeReaderState(bytes.slice(0, -1)), null);
  assert.equal(decodeReaderState(new Uint8Array([...bytes, 0])), null);
  const wrongFormat = bytes.slice();
  wrongFormat[0] = 2;
  assert.equal(decodeReaderState(wrongFormat), null);
});
