// The buyer's device checks what a witness returned before it seals the claim: a `Paid` a reader would not count, or
// a promise no door would hold, is refused here, with the reason, while the device can still ask again.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_ENTRIES,
  CLAIM_KEY_X25519,
  MOVE_MODE,
  PAY_MODE,
  RETURN_ADDRESS,
  addressOf,
  buildBatch,
  checkWitnessed,
  chunkAddress,
  claimKeyOf,
  classRoot,
  concat,
  emptyTermsV2,
  encodeTermsV2,
  hiddenKeyPair,
  keccak256,
  keccakString,
  readEventV2,
  sealClaim,
  signPaid,
  signPromise,
  type Bytes,
  type PaidMessage,
  type PromiseMessage,
  type StreamContext,
  type TermsV2,
} from "../src/index.ts";

const ctx: StreamContext = { chainId: 31337n, pool: keccakString("pool").slice(12) };
const EK = keccakString("witnessed/event");
const CLAIM = claimKeyOf(EK, keccakString("witnessed/kE"));
const N = 60;
const key = (n: string) => keccakString("witnessed/key/" + n);
const K = { w1: key("w1"), w2: key("w2"), issuer: key("issuer"), stranger: key("stranger"), owner: key("owner") };
const A = Object.fromEntries(Object.entries(K).map(([n, k]) => [n, addressOf(k)])) as Record<keyof typeof K, Bytes>;
const BOOK = addressOf(key("book"));
const NOW = 1_000n;

/** Class 1, slots 0-29, hidden claims: witness w1 sells 0-19, w2 sells 20-29. Class 2, 30-39: seats. 40+: no class. */
function terms(over: Partial<TermsV2> = {}): TermsV2 {
  return {
    ...emptyTermsV2(),
    classes: [
      { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 30 },
      { id: 2, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.SEAT_BOOK, firstSlot: 30, slotCount: 10 },
    ],
    transferCutoff: 5_000n,
    witnesses: [
      { key: A.w1, notAfter: 2_000n, firstSlot: 0, slotCount: 20 },
      { key: A.w2, notAfter: 2_000n, firstSlot: 20, slotCount: 20 },
    ],
    claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), CLAIM.public),
    seatBook: BOOK,
    ...over,
  };
}

let counter = 0;
const drbg = (n: number): Bytes => {
  const out: Bytes[] = [];
  for (let got = 0; got < n; got += 32) out.push(keccak256(concat(keccakString("witnessed/drbg"), new Uint8Array([counter >> 8, counter++ & 255]))));
  return concat(...out).slice(0, n);
};

/** One ticket as the device ordered it, and the witness's two signatures for `slot`. */
function sale(slot: number, o: { ordered?: number; paidBy?: Bytes; promiseBy?: Bytes; paid?: Partial<PaidMessage>; promise?: Partial<PromiseMessage>; expiresAt?: bigint } = {}) {
  const x = hiddenKeyPair(drbg);
  const sent = { eventKey: EK, classId: o.ordered ?? 1, tag: x.hidden, owner: A.owner, ref: keccakString(`ref/${slot}`), flags: 0 };
  const pm: PaidMessage = { eventKey: EK, slot, tag: sent.tag, flags: 0, owner: sent.owner, ref: sent.ref, ...o.paid };
  const qm: PromiseMessage = { eventKey: EK, slot, epoch: 0, owner: sent.owner, ref: sent.ref, expiresAt: o.expiresAt ?? 1_500n, ...o.promise };
  const paid = { message: pm, sig: signPaid(ctx, o.paidBy ?? K.w1, pm) };
  const promise = { message: qm, sig: signPromise(ctx, o.promiseBy ?? o.paidBy ?? K.w1, qm) };
  return { x, sent, paid, promise };
}

const check = (s: ReturnType<typeof sale>, now = NOW, t = terms()) => checkWitnessed(ctx, t, s.paid, s.promise, { sent: s.sent, now });
const reason = (r: ReturnType<typeof checkWitnessed>) => (r.ok ? "ok" : r.reason);

test("a witness's Paid and promise for a slot of its range, in time, pass: with the witness and the time to post by", () => {
  const r = check(sale(5));
  assert.ok(r.ok);
  assert.deepEqual(r.witness, A.w1);
  assert.equal(r.postBy, 2_000n);
  assert.equal(r.promiseUntil, 1_500n);
  // The second witness for its own range; a promise by another listed witness of that slot holds at a door too.
  assert.equal(reason(check(sale(25, { paidBy: K.w2 }))), "ok");
  // A promise outliving its signer's notAfter is good only to notAfter: the door stops it there.
  const long = check(sale(5, { expiresAt: 9_000n }));
  assert.ok(long.ok);
  assert.equal(long.promiseUntil, 2_000n);
  // A witness listed twice for the slot: its latest notAfter still in time is the one that counts, in either order.
  for (const twice of [
    [{ key: A.w1, notAfter: 1_800n, firstSlot: 0, slotCount: 20 }, { key: A.w1, notAfter: 2_500n, firstSlot: 0, slotCount: 10 }],
    [{ key: A.w1, notAfter: 2_500n, firstSlot: 0, slotCount: 10 }, { key: A.w1, notAfter: 1_800n, firstSlot: 0, slotCount: 20 }],
  ]) {
    const r2 = check(sale(5, { expiresAt: 9_000n }), NOW, terms({ witnesses: twice }));
    assert.ok(r2.ok);
    assert.equal(r2.postBy, 2_500n);
    assert.equal(r2.promiseUntil, 2_500n);
    // Past the later listing's range only the other one holds.
    const r3 = check(sale(15, { expiresAt: 9_000n }), NOW, terms({ witnesses: twice }));
    assert.ok(r3.ok);
    assert.equal(r3.postBy, 1_800n);
  }
});

test("the Paid must be the device's own ticket: event, tag, owner, ref and flags as sent", () => {
  assert.equal(reason(check(sale(5, { paid: { owner: A.stranger } }))), "paid-mismatch");
  assert.equal(reason(check(sale(5, { paid: { ref: keccakString("other") } }))), "paid-mismatch");
  assert.equal(reason(check(sale(5, { paid: { tag: keccakString("other tag") } }))), "paid-mismatch");
  assert.equal(reason(check(sale(5, { paid: { flags: 1 } }))), "paid-mismatch");
  assert.equal(reason(check(sale(5, { paid: { eventKey: keccakString("other event") } }))), "paid-mismatch");
});

test("a ticket no reader could count is refused before any signature is judged", () => {
  const s = sale(5);
  for (const sent of [
    { ...s.sent, owner: new Uint8Array(20) },
    { ...s.sent, owner: RETURN_ADDRESS },
    { ...s.sent, ref: new Uint8Array(32) },
    { ...s.sent, flags: 2 },
    { ...s.sent, owner: A.owner.slice(1) },
  ]) {
    assert.equal(reason(checkWitnessed(ctx, terms(), s.paid, s.promise, { sent, now: NOW })), "bad-ticket");
  }
});

test("the slot must be in a class of the terms that takes hidden claims", () => {
  assert.equal(reason(check(sale(45))), "no-class");
  assert.equal(reason(check(sale(N + 5))), "no-class");
  assert.equal(reason(check(sale(33, { ordered: 2, paidBy: K.w2 }))), "not-hidden-claim");
  // Not the class ordered either: the class is said first.
  assert.equal(reason(check(sale(33, { ordered: 1, paidBy: K.w2 }))), "wrong-class");
  // A slot past uint32 cannot be signed at all; the check refuses it before it judges any signature.
  const s = sale(5);
  const huge = { ...s, paid: { ...s.paid, message: { ...s.paid.message, slot: 2 ** 32 } } };
  assert.equal(reason(check(huge)), "no-class");
});

test("the slot must be of the class ordered: a witness that sells two classes cannot answer one with the other", () => {
  // One witness for both of two hidden-claim classes: 1 (slots 0-29) and 3 (40-49).
  const t = terms({
    classes: [...terms().classes, { id: 3, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 40, slotCount: 10 }],
    witnesses: [{ key: A.w1, notAfter: 2_000n, firstSlot: 0, slotCount: 50 }],
  });
  assert.equal(reason(check(sale(5, { ordered: 1 }), NOW, t)), "ok");
  assert.equal(reason(check(sale(45, { ordered: 3 }), NOW, t)), "ok");
  assert.equal(reason(check(sale(5, { ordered: 3 }), NOW, t)), "wrong-class");
  assert.equal(reason(check(sale(45, { ordered: 1 }), NOW, t)), "wrong-class");
  // The classes' edges, and an order for a class the terms do not have.
  assert.equal(reason(check(sale(29, { ordered: 1 }), NOW, t)), "ok");
  assert.equal(reason(check(sale(40, { ordered: 1 }), NOW, t)), "wrong-class");
  assert.equal(reason(check(sale(5, { ordered: 9 }), NOW, t)), "wrong-class");
  // An order that names no class (a caller in plain JavaScript) never passes.
  const s = sale(5);
  const { classId: _, ...unnamed } = s.sent;
  assert.equal(reason(checkWitnessed(ctx, t, s.paid, s.promise, { sent: unnamed as never, now: NOW })), "wrong-class");
});

test("a promise whose expiresAt is no uint64 is refused, never thrown", () => {
  const s = sale(5);
  for (const expiresAt of [2n ** 64n, -1n, 1_500 as never]) {
    const promise = { ...s.promise, message: { ...s.promise.message, expiresAt } };
    assert.equal(reason(checkWitnessed(ctx, terms(), s.paid, promise, { sent: s.sent, now: NOW })), "promise-mismatch", String(expiresAt));
  }
  assert.equal(reason(check(sale(5, { expiresAt: 2n ** 64n - 1n }))), "ok", "the largest uint64");
});

test("the Paid signer must be a witness listed for that slot, in its time; never a stranger, never the issuer key here", () => {
  assert.equal(reason(check(sale(5, { paidBy: K.stranger, promiseBy: K.w1 }))), "not-a-witness");
  assert.equal(reason(check(sale(5, { paidBy: K.issuer, promiseBy: K.w1 }))), "not-a-witness");
  assert.equal(reason(check(sale(25, { paidBy: K.w1 }))), "not-a-witness", "w1 past its range");
  // The range's edges: its last slot is w1's, the next (still hidden claims, in class 1) is not.
  assert.equal(reason(check(sale(19, { paidBy: K.w1 }))), "ok", "w1's last slot");
  assert.equal(reason(check(sale(20, { paidBy: K.w1 }))), "not-a-witness", "one past w1's range");
  assert.equal(reason(check(sale(20, { paidBy: K.w2, promiseBy: K.w1 }))), "promise-not-a-witness", "a promise one past w1's range");
  assert.equal(reason(check(sale(5), 2_001n)), "not-a-witness", "past notAfter");
  assert.equal(reason(check(sale(5, { expiresAt: 2_000n }), 2_000n)), "ok", "at notAfter is in time");
  const s = sale(5);
  assert.equal(reason(checkWitnessed(ctx, terms(), { ...s.paid, sig: new Uint8Array(64) }, s.promise, { sent: s.sent, now: NOW })), "paid-signature");
});

test("the promise must name the same slot, owner and ref at epoch 0, by a listed witness, and not have run out", () => {
  assert.equal(reason(check(sale(5, { promise: { slot: 6 } }))), "promise-mismatch");
  assert.equal(reason(check(sale(5, { promise: { owner: A.stranger } }))), "promise-mismatch");
  assert.equal(reason(check(sale(5, { promise: { ref: keccakString("other") } }))), "promise-mismatch");
  assert.equal(reason(check(sale(5, { promise: { epoch: 1 } }))), "promise-mismatch");
  assert.equal(reason(check(sale(5, { promise: { eventKey: keccakString("other event") } }))), "promise-mismatch");
  assert.equal(reason(check(sale(5, { promiseBy: K.stranger }))), "promise-not-a-witness");
  assert.equal(reason(check(sale(5, { promiseBy: K.w2 }))), "promise-not-a-witness", "w2 is not listed for slot 5");
  assert.equal(reason(check(sale(5), 1_501n)), "promise-expired");
  assert.equal(reason(check(sale(5), 1_500n)), "ok", "at expiresAt it still holds");
  const s = sale(5);
  assert.equal(reason(checkWitnessed(ctx, terms(), s.paid, { ...s.promise, sig: new Uint8Array(64) }, { sent: s.sent, now: NOW })), "promise-signature");
});

test("what passes is what the reader counts: the sealed claim of a checked sale is a ticket, an unchecked one is not", () => {
  const good = sale(5);
  const outOfRange = sale(25, { paidBy: K.w1 });
  assert.ok(check(good).ok);
  assert.equal(reason(check(outOfRange)), "not-a-witness");
  const entries = [good, outOfRange].map((s) => sealClaim(ctx, CLAIM.public, s.x.secret, s.paid.message, s.paid.sig).entry);
  const all = Array.from({ length: BATCH_ENTRIES }, (_, k) => entries[k] ?? drbg(160));
  const payload = buildBatch(all);
  const poster = addressOf(key("poster"));
  const t = terms({ posters: [{ kind: 0, key: poster }] });
  const read = readEventV2({
    event: {
      chainId: ctx.chainId,
      pool: ctx.pool,
      eventKey: EK,
      N,
      root: classRoot(EK, N, BOOK, t.classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }))),
      cancelled: false,
      cancelledFromBatch: 0,
      versions: [{ terms: encodeTermsV2(t), fromBatch: 0, time: 100n }],
      keys: [{ key: A.issuer, fromBatch: 0 }],
    },
    count: 1,
    atBlock: 10n,
    batches: [{ index: 0, root: chunkAddress(payload), poster, time: NOW, blockNumber: 10n, payload }],
    covered: null,
    claimSecret: CLAIM.secret,
    hints: null,
    seats: { book: BOOK, versionBlocks: [10n], sales: [] },
  });
  assert.deepEqual(read.tickets.map((x) => x.slot), [5]);
});
