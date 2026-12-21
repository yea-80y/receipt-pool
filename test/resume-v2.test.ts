// Checkpoint and resume on schema 2. A read resumed from the checkpoint of an earlier settled read gives what a read
// of the whole gives. A checkpoint that the chain as read now contradicts, or that no reader following the rule
// writes, is a CheckpointMismatch; one this reader cannot carry on from is a CheckpointNotResumable (read from the
// start instead). The resumed read's input holds only what came after the checkpoint. The named cases and refusals
// are the vectors' (scripts/lib/resume-v2-cases.ts).

import { test } from "node:test";
import assert from "node:assert/strict";
import { CheckpointMismatch, CheckpointNotResumable, OWNER_ALLOWANCE, readEventV2, toHex, type ReadResultV2, type ReaderStateV2 } from "../src/index.ts";
import { cutAt, cutBlocks, restAfter, resumeDiffers } from "../scripts/lib/cut-v2.ts";
import { checkpointAt, ownersChain, resumeCases, resumeRefusals, seatedLife, UNSUPPORTED_KEY } from "../scripts/lib/resume-v2-cases.ts";
import { SEAT, SEAT_CLASSES, SLOT, W, WorldV2 } from "../scripts/lib/world-v2.ts";
import { testBytes32 } from "../scripts/lib/fixtures.ts";
import { readEventV2FromJson, readInputV2FromJson, readInputV2ToJson, readResultV2ToJson, readerStateV2FromJson, readerStateV2ToJson } from "../scripts/lib/json-v2.ts";

const A = W.holderA;
const B = W.holderB;
const C = W.holderC;
const P1 = W.poster1;

const copy = (j: any): any => JSON.parse(JSON.stringify(j));
const read = (input: any, cp?: any): ReadResultV2 => readEventV2FromJson(input, cp);
const asJson = (r: ReadResultV2): any => readResultV2ToJson(r);
const stateJson = (r: ReadResultV2): any => (r.resume === null ? null : readerStateV2ToJson(r.resume));
const ticketOf = (r: { tickets: any[] }, slot: number) => r.tickets.find((t) => t.slot === slot);
const hex = toHex;

/** Resume = full read at every block `j` can be cut at, the cut both before and after a registration at its count. */
function resumesEverywhere(j: any): number {
  const full = asJson(read(j));
  let n = 0;
  for (const X of cutBlocks(j)) {
    for (const late of [false, true]) {
      const cut = cutAt(j, X, late);
      const cp = cut === null ? null : stateJson(read(cut));
      if (cp === null) continue;
      const d = resumeDiffers(full, asJson(read(restAfter(j, cp), cp)), cp.count);
      assert.equal(d, null, `cut at block ${X}${late ? ", late" : ""}: ${d}`);
      n++;
    }
  }
  return n;
}

// ------------------------------------------------------------------ the named cases of the vectors

test("every named resume case gives what the full read of its whole input gives (or, given part of it, what it names)", () => {
  let partial = 0;
  for (const c of resumeCases) {
    const { state, input, whole } = c.build();
    const resumed = read(input, state);
    if (whole === null) {
      partial++;
      assert.ok(c.expect, c.name);
    } else assert.equal(resumeDiffers(asJson(read(whole)), asJson(resumed), state.count), null, c.name);
    // A case's premise, also where it equals a full read: what it was made to show.
    if (c.expect) assert.equal(c.expect(asJson(resumed), state), null, c.name);
  }
  assert.ok(partial > 0);
});

test("every named refusal has the outcome it names, for the reason it names", () => {
  for (const c of resumeRefusals) {
    const { state, input } = c.build();
    assert.throws(
      () => read(input, state),
      (e: unknown) => {
        const kind = e instanceof CheckpointMismatch ? "contradiction" : e instanceof CheckpointNotResumable ? "not-resumable" : "refused";
        assert.equal(kind, c.outcome, `${c.name}: ${(e as Error).message}`);
        if (c.message) assert.match((e as Error).message, c.message, c.name);
        return true;
      },
      c.name,
    );
  }
});

test("each refusal's base is resumed: every one is refused for the edit it makes", () => {
  const { j } = seatedLife();
  for (const [X, late] of [[4n, false], [7n, false], [7n, true], [9n, false]] as const) {
    const cp = checkpointAt(j, X, late);
    assert.doesNotThrow(() => read(restAfter(j, cp), cp), `block ${X}${late ? ", late" : ""}`);
  }
  const cut = cutAt(j, 4n)!;
  const cp = checkpointAt(cut, 4n);
  assert.doesNotThrow(() => read(restAfter(cut, cp), cp));
});

test("a state's chainId or block below 0 (the JSON form has no sign), or a chainId of 2^256, is no state this rule writes", () => {
  const { j } = seatedLife();
  const cp = checkpointAt(j, 4n);
  const input = readInputV2FromJson(restAfter(j, cp));
  const resume = (edit: (s: ReaderStateV2) => void) => {
    const s = readerStateV2FromJson(copy(cp));
    edit(s);
    return () => readEventV2(input, s);
  };
  const never = (why: string) => (e: unknown) => e instanceof CheckpointMismatch && e.message.endsWith(`never writes: ${why}`);
  assert.doesNotThrow(resume(() => {}));
  assert.throws(resume((s) => (s.chainId = -1n)), never("chainId"));
  assert.throws(resume((s) => (s.chainId = 1n << 256n)), never("chainId"));
  assert.throws(resume((s) => (s.atBlock = -1n)), never("N, count or atBlock"));
  assert.throws(resume((s) => (s.versions[0]!.block = -1n)), never("version 0's block"));
  assert.throws(resume((s) => (s.sales[0]!.block = -1n)), never("a sale"));
});

// ------------------------------------------------------------------ resume = full read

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
  const cp = checkpointAt(j, 4n);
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
  const cpJson = checkpointAt(j, 4n);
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
  // Nor does a later change to the result reach the checkpoint it wrote.
  const written = stateJson(r);
  r.tickets[0]!.state.owner.fill(0xdd);
  r.sales.length = 0;
  assert.deepEqual(stateJson(r), written);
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
  // A case found in review: start = count and the first version is one this reader cannot read. No batch is read, the
  // read is settled, and every sale is not-read: a checkpoint would hold a sale with no verdict.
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

// ------------------------------------------------------------------ part of the posters' batches

test("given part of the posters' batches, a resumed read needs a key only for what can still change after the checkpoint", () => {
  const { j } = ownersChain();
  assert.equal(hex(ticketOf(read(j), SLOT.gift)!.state.owner), hex(C.addr));
  const cp = checkpointAt(j, 3n);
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
