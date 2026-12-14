// Checkpoint and resume on schema 2. A read resumed from the checkpoint of an earlier settled read gives what a read
// of the whole gives. A checkpoint that the chain as read now contradicts, or that no reader following the rule
// writes, is a CheckpointMismatch; one this reader cannot carry on from is a CheckpointNotResumable (read from the
// start instead). The resumed read's input holds only what came after the checkpoint.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CheckpointMismatch,
  CheckpointNotResumable,
  OWNER_ALLOWANCE,
  PAY_MODE,
  concat,
  readEventV2,
  toHex,
  type ReadResultV2,
} from "../src/index.ts";
import { cutAt, cutBlocks, restAfter, resumeDiffers } from "../scripts/lib/cut-v2.ts";
import { CUTOFF, SEAT, SEAT_CLASSES, SLOT, W, WorldV2 } from "../scripts/lib/world-v2.ts";
import { DAY, testBytes32 } from "../scripts/lib/fixtures.ts";
import { readInputV2FromJson, readInputV2ToJson, readResultV2ToJson, readerStateV2FromJson, readerStateV2ToJson } from "../scripts/lib/json-v2.ts";

const A = W.holderA;
const B = W.holderB;
const C = W.holderC;
const P1 = W.poster1;
const HIDDEN = { payMode: PAY_MODE.HIDDEN_CLAIM };
const UNSUPPORTED_KEY = concat(new Uint8Array([2]), new Uint8Array(32).fill(7));

const copy = (j: any): any => JSON.parse(JSON.stringify(j));
const read = (input: any, cp?: any): ReadResultV2 => readEventV2(readInputV2FromJson(input), cp === undefined ? undefined : readerStateV2FromJson(cp));
const asJson = (r: ReadResultV2): any => readResultV2ToJson(r);
const stateJson = (r: ReadResultV2): any => (r.resume === null ? null : readerStateV2ToJson(r.resume));
const ticketOf = (r: { tickets: any[] }, slot: number) => r.tickets.find((t) => t.slot === slot);
const hex = toHex;

/** The checkpoint (JSON) a read of `j` cut at block X leaves, or null. */
function checkpointAt(j: any, X: bigint, late = false): any | null {
  const cut = cutAt(j, X, late);
  return cut === null ? null : stateJson(read(cut));
}

/** Resume = full read at every block `j` can be cut at, the cut both before and after a registration at its count. */
function resumesEverywhere(j: any): number {
  const full = asJson(read(j));
  let n = 0;
  for (const X of cutBlocks(j)) {
    for (const late of [false, true]) {
      const cp = checkpointAt(j, X, late);
      if (cp === null) continue;
      const d = resumeDiffers(full, asJson(read(restAfter(j, cp), cp)), cp.count);
      assert.equal(d, null, `cut at block ${X}${late ? ", late" : ""}: ${d}`);
      n++;
    }
  }
  return n;
}

const mismatch = (f: () => unknown, what?: RegExp) =>
  assert.throws(f, (e: unknown) => e instanceof CheckpointMismatch && (what === undefined || what.test((e as Error).message)), `${what ?? "a contradiction"}`);
const notResumable = (f: () => unknown) => assert.throws(f, (e: unknown) => e instanceof CheckpointNotResumable);
const neverWritten = (f: () => unknown) => mismatch(f, /a state this rule never writes/);
/** A refusal of the input itself: neither category of a checkpoint. */
const refused = (f: () => unknown, what: RegExp) =>
  assert.throws(f, (e: unknown) => !(e instanceof CheckpointMismatch) && !(e instanceof CheckpointNotResumable) && what.test((e as Error).message));

/**
 * A seated event's life, one batch or sale a block:
 *   block 1  batch 0: a hidden claim of slot 12 for A
 *   block 2  sales 0, 1: seats 0 and 1 to B
 *   block 3  batch 1: B gives seat 0 to C
 *   block 4  batch 2: B's own batch with no move of seat 1 (its allowance: 1 used)
 *   block 5  batch 3: the same (allowance used up)
 *   block 6  batch 4: B's own batch with the move of seat 1 to C: not read
 *            (then a second version and a second account key, from batch 5)
 *   block 7  sale 2: seat 14 to A
 *   block 8  batch 5: the new key voids slot 12
 *   block 9  batch 6: A gives seat 14 to B
 */
function seatedLife(name = "resume/seated-life") {
  const w = new WorldV2(name, { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const h = w.claim(SEAT.hidden4, A.addr, W.issuer);
  w.post(P1, [h.entry], undefined, 1n);
  const b = w.purchase([SEAT.seat, SEAT.seat2], B.addr, 2n);
  w.post(P1, [w.move(b.ticket(SEAT.seat), { n: 0, v: 0 }, C.addr, B)], undefined, 3n);
  w.post(B, [], undefined, 4n);
  w.post(B, [], undefined, 5n);
  w.post(B, [w.move(b.ticket(SEAT.seat2), { n: 0, v: 0 }, C.addr, B)], undefined, 6n);
  w.terms(w.termsV2({ transferCutoff: CUTOFF + DAY }));
  w.setKey(W.issuer2);
  const s = w.purchase([SEAT.five], A.addr, 7n);
  w.post(P1, [w.voidE(h, 0, W.issuer2)], undefined, 8n);
  w.post(P1, [w.move(s.ticket(SEAT.five), { n: 0, v: 0 }, B.addr, A)], undefined, 9n);
  return { w, j: readInputV2ToJson(w.input()) as any };
}

test("the seated life reads as its story says", () => {
  const r = read(seatedLife().j);
  assert.equal(r.settled, true);
  assert.deepEqual(r.sales.map((s) => s.verdict), ["ticket", "ticket", "ticket"]);
  const owner = (slot: number) => hex(ticketOf(r, slot)!.state.owner);
  assert.equal(owner(SEAT.seat), hex(C.addr));
  assert.equal(owner(SEAT.seat2), hex(B.addr));
  assert.equal(ticketOf(r, SEAT.seat2)!.misses, OWNER_ALLOWANCE);
  assert.equal(ticketOf(r, SEAT.hidden4)!.state.status, "void");
  assert.equal(owner(SEAT.five), hex(B.addr));
  assert.notEqual(r.resume, null);
});

test("a read resumed from any checkpoint of the seated life gives what the whole read gives", () => {
  assert.ok(resumesEverywhere(seatedLife().j) >= 14);
});

test("a chain of checkpoints gives what the whole read gives", () => {
  const { j } = seatedLife();
  const full = asJson(read(j));
  const blocks = cutBlocks(j);
  const cuts = blocks.map((X) => {
    const cut = cutAt(j, X);
    if (cut === null) return null;
    const r = read(cut);
    return { cut, result: asJson(r), cp: stateJson(r) };
  });
  let chains = 0;
  for (const [k, X] of blocks.entries()) {
    const first = cuts[k]?.cp ?? null;
    if (first === null) continue;
    for (const [m, Y] of blocks.entries()) {
      const later = cuts[m];
      if (m <= k || !later) continue;
      const mid = read(restAfter(later.cut, first), first);
      assert.equal(resumeDiffers(later.result, asJson(mid), first.count), null, `${X} -> ${Y}`);
      const second = stateJson(mid);
      if (second === null) continue;
      assert.equal(resumeDiffers(full, asJson(read(restAfter(j, second), second)), second.count), null, `${X} -> ${Y} -> end`);
      chains++;
    }
  }
  assert.ok(chains >= 20);
});

test("a resumed read with nothing new gives the checkpoint back, and from = its count", () => {
  const { j } = seatedLife();
  for (const X of cutBlocks(j)) {
    const cut = cutAt(j, X)!;
    const cp = stateJson(read(cut));
    if (cp === null) continue;
    const again = read(restAfter(cut, cp), cp);
    assert.equal(again.from, cp.count);
    assert.deepEqual(again.applied, []);
    assert.deepEqual(stateJson(again), cp);
  }
});

test("the allowance an owner used before the checkpoint goes on counting after it", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n)!;
  assert.equal(cp.count, 3);
  assert.equal(ticketOf(cp, SEAT.seat2).misses, 1);
  const r = read(restAfter(j, cp), cp);
  assert.equal(hex(ticketOf(r, SEAT.seat2)!.state.owner), hex(B.addr));
  // Held at 0 instead, the move in batch 4 would be read: the field carries the rule.
  const forgot = copy(cp);
  ticketOf(forgot, SEAT.seat2).misses = 0;
  assert.equal(hex(ticketOf(read(restAfter(j, forgot), forgot), SEAT.seat2)!.state.owner), hex(C.addr));
});

test("a resumed read neither changes the checkpoint it was given nor shares anything with it", () => {
  const { j } = seatedLife();
  const cpJson = checkpointAt(j, 4n)!;
  const cp = readerStateV2FromJson(copy(cpJson));
  const r = readEventV2(readInputV2FromJson(restAfter(j, cpJson)), cp);
  assert.deepEqual(readerStateV2ToJson(cp), cpJson);
  const before = asJson(r);
  for (const t of cp.tickets) {
    t.state.owner.fill(0xee);
    t.secret.fill(0xee);
    t.misses = 2;
  }
  cp.sales.length = 0;
  cp.versions[0]!.pin.fill(0xee);
  assert.deepEqual(asJson(r), before);
});

// ------------------------------------------------------------------ which reads leave a checkpoint

test("only a settled read that judged every batch and every sale leaves a checkpoint", () => {
  const { w, j } = seatedLife();
  assert.notEqual(read(j).resume, null);
  // A batch that counts is missing.
  const missing = copy(j);
  missing.batches[1].payload = null;
  assert.equal(read(missing).missingFrom, 1);
  assert.equal(read(missing).resume, null);
  // Hints: provisional.
  assert.equal(read({ ...j, hints: [] }).resume, null);
  // The book's sales not given.
  const noSales = readInputV2ToJson(w.input({ seats: null })) as any;
  assert.notEqual(read(noSales).needSeatBook, null);
  assert.equal(read(noSales).resume, null);
  // A claim key the read cannot open.
  const otherKey = { ...j, claimSecret: hex(testBytes32("resume/another-claim-secret")) };
  assert.notEqual(read(otherKey).claimKeyUnknownFrom, null);
  assert.equal(read(otherKey).resume, null);
  // A key whose batches the read needs and does not have.
  const uncovered = { ...j, covered: [hex(P1.addr)] };
  assert.notEqual(read(uncovered).needPosters.length, 0);
  assert.equal(read(uncovered).resume, null);
});

test("a read stopped by a version it cannot read leaves no checkpoint", () => {
  const w = new WorldV2("resume/stopped", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  w.post(P1, [], undefined, 1n);
  w.terms(w.termsV2({ claimKey: UNSUPPORTED_KEY }));
  w.post(P1, [], undefined, 2n);
  w.post(P1, [], undefined, 3n);
  const r = read(readInputV2ToJson(w.input()));
  assert.equal(r.eventUnsupportedFrom, 1);
  assert.equal(r.evaluatedTo, 1);
  assert.equal(r.resume, null);
});

test("a settled read with a sale it did not judge leaves no checkpoint (the stream at the event's first batch, its version unread)", () => {
  // Fable's case: start = count and the first version is one this reader cannot read. No batch is read, the read is
  // settled, and every sale is not-read: a checkpoint would hold a sale with no verdict.
  const w = new WorldV2("resume/unread-sale", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2({ claimKey: UNSUPPORTED_KEY }));
  w.purchase([SEAT.seat], A.addr, 1n);
  const r = read(readInputV2ToJson(w.input({ atBlock: 1n })));
  assert.equal(r.start, r.evaluatedTo);
  assert.equal(r.settled, true);
  assert.deepEqual(r.sales.map((s) => s.verdict), ["not-read"]);
  assert.equal(r.resume, null);
});

test("a read of a stream that has not reached the event's first batch leaves no checkpoint", () => {
  const w = new WorldV2("resume/before-start");
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const j = readInputV2ToJson(w.input({ atBlock: 5n })) as any;
  j.event.versions[0].fromBatch = 2;
  j.count = 1;
  const r = read(j);
  assert.equal(r.start, 2);
  assert.equal(r.resume, null);
});

// ------------------------------------------------------------------ the resumed read's own input

test("a resumed read takes batches from the checkpoint's count and sales from its sale count", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n)!;
  const rest = restAfter(j, cp);
  const early = copy(rest);
  early.batches.unshift(copy(j.batches[2]));
  refused(() => read(early, cp), /before the checkpoint/);
  const salesFromZero = copy(rest);
  salesFromZero.seats.sales = j.seats.sales;
  refused(() => read(salesFromZero, cp), /every sale from index 2/);
  const gap = copy(rest);
  gap.batches.splice(1, 1);
  refused(() => read(gap, cp), /every batch/);
});

// ------------------------------------------------------------------ contradictions

test("a checkpoint of another event, another claim key or a later point of the stream is a contradiction", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n)!;
  const rest = restAfter(j, cp);
  const withCp = (edit: (s: any) => void) => {
    const s = copy(cp);
    edit(s);
    return () => read(rest, s);
  };
  mismatch(withCp((s) => (s.chainId = "1")), /another event/);
  mismatch(withCp((s) => (s.pool = hex(testBytes32("resume/pool").slice(12)))), /another event/);
  mismatch(withCp((s) => (s.eventKey = hex(testBytes32("resume/event")))), /another event/);
  mismatch(withCp((s) => (s.N = s.N + 1)), /another event/);
  mismatch(withCp((s) => (s.root = hex(testBytes32("resume/root")))), /another event/);
  mismatch(() => read({ ...rest, claimSecret: hex(testBytes32("resume/another-claim-secret")) }, cp), /another claim key/);
  // The same block, nothing new: a stream with fewer batches, or a read of an earlier block.
  const same = restAfter(cutAt(j, 4n)!, cp);
  assert.doesNotThrow(() => read(same, cp));
  mismatch(() => read({ ...same, count: cp.count - 1 }, cp), /fewer batches/);
  mismatch(() => read({ ...same, atBlock: "3" }, cp), /earlier block/);
});

test("a registry that does not extend what the checkpoint holds is a contradiction", () => {
  const { j } = seatedLife();
  // At block 7 the stream holds 5 batches; the second version and key start at batch 5 and are held.
  const cp = checkpointAt(j, 7n)!;
  assert.deepEqual([cp.count, cp.versions.length, cp.keys.length], [5, 2, 2]);
  const rest = restAfter(j, cp);
  const withRest = (edit: (x: any) => void) => {
    const x = copy(rest);
    edit(x);
    return () => read(x, cp);
  };
  assert.doesNotThrow(withRest(() => {}));
  mismatch(withRest((x) => ((x.event.versions = [x.event.versions[0]]), (x.seats.versionBlocks = [x.seats.versionBlocks[0]]))), /version it holds is gone/);
  mismatch(withRest((x) => (x.event.versions[1].terms = x.event.versions[0].terms)), /version 1 differs/);
  mismatch(withRest((x) => (x.event.versions[1].time = String(BigInt(x.event.versions[1].time) + 1n))), /version 1 differs/);
  mismatch(withRest((x) => (x.event.versions[0].fromBatch = 1)), /version 0 differs/);
  mismatch(
    withRest((x) => {
      x.event.versions.splice(1, 0, { ...x.event.versions[0], fromBatch: 4 });
      x.seats.versionBlocks.splice(1, 0, "6");
    }),
    /version 1 differs/,
  );
  mismatch(withRest((x) => (x.event.keys = [x.event.keys[0]])), /account key it holds is gone/);
  mismatch(withRest((x) => (x.event.keys[1].key = hex(W.stranger.addr))), /account key 1 differs/);
  mismatch(withRest((x) => x.event.keys.splice(1, 0, { key: hex(W.stranger.addr), fromBatch: 4 })), /account key 1 differs/);
  // A version or key registered after it starts at its count or later.
  const late = checkpointAt(j, 7n, true)!;
  assert.deepEqual([late.versions.length, late.keys.length], [1, 1]);
  assert.doesNotThrow(() => read(restAfter(j, late), late));
  const lateRest = (edit: (x: any) => void) => {
    const x = restAfter(j, late);
    edit(x);
    return () => read(x, late);
  };
  mismatch(lateRest((x) => ((x.event.versions[1].fromBatch = 4), (x.seats.versionBlocks[1] = "6"))), /version 1 is not in it, yet starts before its count/);
  mismatch(lateRest((x) => (x.event.keys[1].fromBatch = 4)), /account key 1 is not in it/);
});

test("a cancel that does not extend what the checkpoint holds is a contradiction", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 7n)!;
  const rest = restAfter(j, cp);
  // A cancel after it is news; one before its count contradicts it.
  assert.doesNotThrow(() => read({ ...rest, event: { ...rest.event, cancelled: true, cancelledFromBatch: 5 } }, cp));
  mismatch(() => read({ ...rest, event: { ...rest.event, cancelled: true, cancelledFromBatch: 4 } }, cp), /cancel/);
  const cancelled = { ...copy(cp), cancelled: true, cancelledFromBatch: 5 };
  mismatch(() => read(rest, cancelled), /cancel/);
  mismatch(() => read({ ...rest, event: { ...rest.event, cancelled: true, cancelledFromBatch: 6 } }, cancelled), /cancel/);
  assert.doesNotThrow(() => read({ ...rest, event: { ...rest.event, cancelled: true, cancelledFromBatch: 5 } }, cancelled));
});

test("a batch, a version's first batch or a sale at or before the checkpoint's block is a contradiction, and so is a seat sold again", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n)!;
  const rest = restAfter(j, cp);
  const withRest = (edit: (x: any) => void) => {
    const x = copy(rest);
    edit(x);
    return () => read(x, cp);
  };
  mismatch(withRest((x) => (x.batches[0].blockNumber = "4")), /batch 3 is in a block it was read at or before/);
  mismatch(withRest((x) => (x.seats.versionBlocks[0] = "0")), /version 0's block differs/);
  mismatch(withRest((x) => (x.seats.sales[0].block = "4")), /sale of seat 14 is in a block it was read at or before/);
  mismatch(withRest((x) => (x.seats.sales[0].slot = SEAT.seat)), /seat 0 is sold again/);
  // A version registered after it whose first batch is not given: its block still landed after the checkpoint's.
  const late = checkpointAt(j, 7n, true)!;
  const x = restAfter(j, late);
  x.batches = [];
  x.covered = [];
  x.seats.versionBlocks[1] = "7";
  mismatch(() => read(x, late), /version 1's first batch is in a block it was read at or before/);
});

// ------------------------------------------------------------------ not resumable

test("a checkpoint this reader would have read differently, or of another book, is not resumable", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n)!;
  const rest = restAfter(j, cp);
  notResumable(() => read(rest, { ...copy(cp), versions: [{ ...cp.versions[0], verdict: "invalid" }, ...cp.versions.slice(1)] }));
  notResumable(() => read(rest, { ...copy(cp), unsupportedClasses: [{ id: 9, from: 0 }] }));
  notResumable(() => read({ ...rest, seats: null }, cp));
  notResumable(() => read({ ...rest, seats: { ...rest.seats, book: hex(W.book2.addr) } }, cp));
  // Both a contradiction and not resumable: a contradiction.
  const both = { ...copy(cp), versions: [{ ...cp.versions[0], verdict: "invalid" }] };
  mismatch(() => read({ ...rest, claimSecret: hex(testBytes32("resume/another-claim-secret")) }, both), /another claim key/);
});

test("a checkpoint read without the book's sales is not resumable once they are given, even with sales before its block", () => {
  // The first version sells nothing through the book, so a read without its sales is settled; the second does.
  const w = new WorldV2("resume/book-later", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2({}, { 1: HIDDEN, 3: HIDDEN, 5: HIDDEN }));
  w.post(P1, [], undefined, 1n);
  w.purchase([SEAT.seat], A.addr, 2n);
  w.terms(w.termsV2());
  w.post(P1, [], undefined, 3n);
  w.purchase([SEAT.seat2], B.addr, 4n);
  const without = readInputV2ToJson(w.input({ seats: null })) as any;
  const cp = checkpointAt(without, 2n, true)!;
  assert.equal(cp.book, null);
  const withSales = readInputV2ToJson(w.input()) as any;
  assert.equal(withSales.seats.sales[0].block, "2");
  notResumable(() => read(restAfter(withSales, cp), cp));
  // And the other way: held with a book, now given none.
  const held = checkpointAt(withSales, 2n, true)!;
  assert.notEqual(held.book, null);
  notResumable(() => read(restAfter(without, held), held));
});

// ------------------------------------------------------------------ a state no reader writes

test("a checkpoint holding a state no reader following the rule writes is refused as a contradiction", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n)!;
  const rest = restAfter(j, cp);
  const at7 = checkpointAt(j, 7n)!;
  const rest7 = restAfter(j, at7);
  const bad = (edit: (s: any) => void, base = cp, input = rest) => {
    const s = copy(base);
    edit(s);
    neverWritten(() => read(input, s));
  };
  // The binding and the counts.
  bad((s) => (s.pool = s.pool.slice(0, -2)));
  bad((s) => (s.claimKey = s.claimKey.slice(0, -2)));
  bad((s) => (s.N = -1));
  bad((s) => (s.N = 1.5));
  bad((s) => (s.count = -1));
  bad((s) => (s.atBlock = "-1"));
  bad((s) => (s.book = s.book.slice(0, -2)));
  // Versions: their verdicts and blocks only below its count, in order.
  bad((s) => (s.versions = []));
  bad((s) => (s.versions[0].verdict = null));
  bad((s) => (s.versions[0].verdict = "unsupported"));
  bad((s) => (s.versions[1].verdict = "valid"), at7, rest7);
  bad((s) => (s.versions[1].block = "8"), at7, rest7);
  bad((s) => (s.versions[0].block = null));
  bad((s) => (s.versions[0].block = "5"));
  bad((s) => (s.versions[0].fromBatch = 4));
  bad((s) => (s.versions = [{ ...s.versions[0], fromBatch: 2 }, s.versions[0]]));
  bad((s) => (s.keys = [s.keys[0], { ...s.keys[0], fromBatch: 0 }].reverse().map((k: any, i: number) => ({ ...k, fromBatch: 1 - i }))));
  bad((s) => (s.cancelled = "yes"));
  bad((s) => (s.cancelledFromBatch = -1));
  bad((s) => (s.unsupportedClasses = [{ id: 2, from: 3 }]));
  bad((s) => (s.unsupportedClasses = [{ id: 2, from: 0 }, { id: 2, from: 0 }]));
  // Sales: judged, in block order, each seat once, none after its block, none without a book.
  bad((s) => (s.sales[1].verdict = "not-read"));
  bad((s) => (s.sales[1].slot = s.sales[0].slot));
  bad((s) => (s.sales[1].block = "5"));
  bad((s) => (s.sales[0].block = "3"));
  bad((s) => ((s.book = null), s.versions.forEach((v: any) => (v.block = null))));
  // Tickets: in slot order and in the event; a hidden claim found in a batch it judged; a sale's ticket its sale's.
  bad((s) => s.tickets.reverse());
  bad((s) => (s.tickets[s.tickets.length - 1].slot = s.N));
  bad((s) => (ticketOf(s, SEAT.hidden4).ref = hex(new Uint8Array(32))));
  bad((s) => (ticketOf(s, SEAT.hidden4).claimBatch = 3));
  bad((s) => (ticketOf(s, SEAT.hidden4).claimPlace = 25));
  bad((s) => (ticketOf(s, SEAT.hidden4).saleBlock = "2"));
  bad((s) => (ticketOf(s, SEAT.seat).claimBatch = 0));
  bad((s) => (ticketOf(s, SEAT.seat).saleBlock = "1"));
  bad((s) => (s.tickets = s.tickets.filter((t: any) => t.slot !== SEAT.seat)));
  // A state that fits its status; the last touch before its count; the allowance only an owner's, at most A.
  bad((s) => (ticketOf(s, SEAT.seat).state.owner = hex(new Uint8Array(20))));
  bad((s) => (ticketOf(s, SEAT.seat).state.status = "void"));
  bad((s) => (ticketOf(s, SEAT.seat).state.flags = 256));
  bad((s) => (ticketOf(s, SEAT.seat).lastTouch = 3));
  bad((s) => (ticketOf(s, SEAT.seat2).misses = OWNER_ALLOWANCE + 1));
  bad((s) => (ticketOf(s, SEAT.seat2).misses = -1));
  // Every case above is refused only for the field it changes: the checkpoint itself is resumed.
  assert.doesNotThrow(() => read(rest, cp));
  assert.doesNotThrow(() => read(rest7, at7));
});

test("the allowance is held only for a ticket its owner holds", () => {
  const w = new WorldV2("resume/void-misses", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const h = w.claim(SEAT.hidden4, A.addr, W.issuer);
  w.post(P1, [h.entry], undefined, 1n);
  w.post(P1, [w.voidE(h, 0, W.issuer)], undefined, 2n);
  const j = readInputV2ToJson(w.input({ seats: { sales: [] } })) as any;
  const cp = stateJson(read(j))!;
  assert.equal(ticketOf(cp, SEAT.hidden4).state.status, "void");
  const bad = copy(cp);
  ticketOf(bad, SEAT.hidden4).misses = 1;
  neverWritten(() => read(restAfter(j, bad), bad));
});

// ------------------------------------------------------------------ part of the posters' batches

test("given part of the posters' batches, a resumed read needs a key only for what can still change after the checkpoint", () => {
  // Slot 0 (a gift class) is claimed for A in batch 0; A's own batch 1 gives it to B; B's own batch 3 gives it to C.
  const w = new WorldV2("resume/covered");
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const c = w.claim(SLOT.gift, A.addr, W.issuer);
  w.post(P1, [c.entry], undefined, 1n);
  w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)], undefined, 2n);
  w.post(P1, [], undefined, 3n);
  w.post(B, [w.move(c, { n: 0, v: 1 }, C.addr, B)], undefined, 4n);
  w.post(P1, [], undefined, 5n);
  const j = readInputV2ToJson(w.input()) as any;
  assert.equal(hex(ticketOf(read(j), SLOT.gift)!.state.owner), hex(C.addr));
  const cp = checkpointAt(j, 3n)!;
  assert.equal(cp.count, 3);
  assert.equal(ticketOf(cp, SLOT.gift).state.owner, hex(B.addr));
  const listed = [hex(P1.addr), hex(W.issuer.addr)];
  const only = (keys: string[]) => {
    const x = restAfter(j, cp);
    x.covered = keys;
    x.batches = x.batches.filter((b: any) => keys.includes(b.poster));
    return x;
  };
  // Without B's batches: B is needed from the checkpoint's count on. A, whose batch is behind it, is not.
  const r = read(only(listed), cp);
  assert.deepEqual(r.needPosters.map(hex), [hex(B.addr)]);
  assert.equal(r.uncoveredFrom, cp.count);
  assert.equal(r.resume, null);
  // A full read given the same keys needs A, from where A came to own it (and, without A's batch, never meets B).
  const full = read({ ...copy(j), covered: listed, batches: j.batches.filter((b: any) => listed.includes(b.poster)) });
  assert.deepEqual([full.needPosters.map(hex), full.uncoveredFrom], [[hex(A.addr)], 1]);
  // With B's batches, C is needed next (it owns the ticket from batch 4 on).
  assert.deepEqual(read(only([...listed, hex(B.addr)]), cp).needPosters.map(hex), [hex(C.addr)]);
  // With C's too (it has none), it gives what the whole read gives.
  const whole = read(only([...listed, hex(B.addr), hex(C.addr)]), cp);
  assert.equal(resumeDiffers(asJson(read(j)), asJson(whole), cp.count), null);
});
