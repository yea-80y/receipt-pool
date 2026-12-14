// The schema 2 reader rule, case by case: which batches count, the hidden first claim, an owner's own batches and
// their allowance, missing batches, and what a reader still has to fetch.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_ENTRIES,
  CLAIM_KEY_X25519,
  MOVE_MODE,
  OWNER_ALLOWANCE,
  PAY_MODE,
  RETURN_ADDRESS,
  SCOPE,
  addressOf,
  buildBatch,
  buildMove,
  buildReissue,
  buildVoid,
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
  toHex,
  uintBE,
  type Bytes,
  type EventSnapshot,
  type PosterBatch,
  type ReadInputV2,
  type StreamContext,
  type TermsV2,
} from "../src/index.ts";

const ctx: StreamContext = { chainId: 84532n, pool: keccakString("pool").slice(12) };
const EK = keccakString("event");
const KE = keccakString("organiser secret");
const CLAIM = claimKeyOf(EK, KE);
const N = 100;
const T0 = 1000n;

const key = (name: string) => keccakString("test key/" + name);
const K = { org: key("org"), witness: key("witness"), poster: key("poster"), a: key("a"), b: key("b"), c: key("c"), other: key("other") };
const A = Object.fromEntries(Object.entries(K).map(([n, k]) => [n, addressOf(k)])) as Record<keyof typeof K, Bytes>;
const REF = keccakString("ref");

let counter = 0;
/** Deterministic bytes: the tests never depend on the machine's randomness. */
function bytes(n: number): Bytes {
  const out: Bytes[] = [];
  for (let got = 0; got < n; got += 32) out.push(keccak256(concat(keccakString("drbg"), uintBE(counter++, 32))));
  return concat(...out).slice(0, n);
}

function terms(over: Partial<TermsV2> = {}): TermsV2 {
  return {
    ...emptyTermsV2(),
    classes: [
      { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 50 },
      { id: 2, moveMode: MOVE_MODE.LOCKED, maxMoves: 0, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 50, slotCount: 10 },
      // A move limit above zero, so that only the exchange-only rule stands between this class and a gift.
      { id: 3, moveMode: MOVE_MODE.EXCHANGE_ONLY, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 60, slotCount: 10 },
    ],
    transferCutoff: 5000n,
    witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 70 }],
    posters: [{ kind: 0, key: A.poster }],
    claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), CLAIM.public),
    ...over,
  };
}

function eventOf(versions: { terms: TermsV2 | Bytes; fromBatch: number }[]): EventSnapshot {
  const first = versions[0]!.terms;
  const table = (first instanceof Uint8Array ? terms() : first).classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }));
  return {
    chainId: ctx.chainId,
    pool: ctx.pool,
    eventKey: EK,
    N,
    root: classRoot(EK, N, terms().seatBook, table),
    cancelled: false,
    cancelledFromBatch: 0,
    versions: versions.map((v) => ({ terms: v.terms instanceof Uint8Array ? v.terms : encodeTermsV2(v.terms), fromBatch: v.fromBatch, time: 100n })),
    keys: [{ key: A.org, fromBatch: 0 }],
  };
}

interface Claim {
  entry: Bytes;
  secret: Bytes;
  tag: Bytes;
}
function claim(slot: number, owner: Bytes, o: { flags?: number; signer?: Bytes; ref?: Bytes; claimPublic?: Bytes } = {}): Claim {
  const k = hiddenKeyPair(bytes);
  const f = { eventKey: EK, slot, tag: k.hidden, flags: o.flags ?? 0, owner, ref: o.ref ?? REF };
  const sealed = sealClaim(ctx, o.claimPublic ?? CLAIM.public, k.secret, f, signPaid(ctx, o.signer ?? K.witness, f));
  return { entry: sealed.entry, secret: sealed.ticketSecret, tag: k.hidden };
}

/** A batch with the given entries at places 1, 2, ... (or at the places named) and filler everywhere else. */
function batch(index: number, poster: Bytes, entries: (Bytes | [number, Bytes])[], time: bigint = T0): PosterBatch {
  const all: Bytes[] = Array.from({ length: BATCH_ENTRIES }, () => bytes(160));
  entries.forEach((e, k) => {
    if (e instanceof Uint8Array) all[1 + k] = e;
    else all[e[0]] = e[1];
  });
  const payload = buildBatch(all);
  return { index, root: chunkAddress(payload), poster, time, payload };
}
const withoutPayload = (b: PosterBatch): PosterBatch => ({ ...b, payload: null });

function read(batches: PosterBatch[], over: Partial<ReadInputV2> = {}) {
  return readEventV2({ event: eventOf([{ terms: terms(), fromBatch: 0 }]), count: batches.length, batches, covered: null, claimSecret: CLAIM.secret, hints: null, ...over });
}
const move = (c: Claim, at: { n: number; v: number }, to: Bytes, by: Bytes) => buildMove(ctx, EK, c.secret, at, { newOwner: to, ref: REF }, by);
const stateOf = (r: ReturnType<typeof read>, slot: number) => r.tickets.find((t) => t.slot === slot)?.state;

test("a witness's claim in a poster's batch makes the ticket, with the secret the buyer derived", () => {
  const c = claim(7, A.a);
  const r = read([batch(0, A.poster, [c.entry])]);
  assert.equal(r.settled, true);
  assert.equal(r.tickets.length, 1);
  const t = r.tickets[0]!;
  assert.deepEqual([t.slot, t.classId, t.claimBatch, t.claimPlace], [7, 1, 0, 1]);
  assert.equal(toHex(t.secret), toHex(c.secret));
  assert.equal(toHex(t.claimTag), toHex(c.tag));
  assert.deepEqual(t.state, { n: 0, v: 0, status: "owned", owner: A.a, flags: 0 });
  assert.deepEqual(r.applied.map((x) => [x.batch, x.place, x.slot, x.rule, toHex(x.signer)]), [[0, 1, 7, "claim", toHex(A.witness)]]);
  assert.equal(r.tried, BATCH_ENTRIES);
});

test("the account's key is a poster of its own event, and may sign a claim itself", () => {
  const c = claim(8, A.a, { signer: K.org });
  const r = read([batch(0, A.org, [c.entry])]);
  assert.equal(stateOf(r, 8)?.status, "owned");
});

test("a claim in a batch of a key that is not a poster is never read, and its bytes are not needed", () => {
  const c = claim(7, A.a);
  const r = read([withoutPayload(batch(0, A.other, [c.entry])), batch(1, A.other, [c.entry])]);
  assert.equal(r.tickets.length, 0);
  assert.equal(r.tried, 0);
  assert.equal(r.missingFrom, null);
  assert.equal(r.settled, true);
});

test("the first valid claim of a slot wins; a later one is ignored", () => {
  const first = claim(7, A.a);
  const second = claim(7, A.b);
  const r = read([batch(0, A.poster, [first.entry]), batch(1, A.poster, [second.entry])]);
  assert.equal(toHex(stateOf(r, 7)!.owner), toHex(A.a));
  assert.equal(r.applied.length, 1);
  // Two in one batch: the lower place wins.
  const r2 = read([batch(0, A.poster, [[9, first.entry], [4, second.entry]])]);
  assert.equal(toHex(stateOf(r2, 7)!.owner), toHex(A.b));
});

test("claims that do not count: each reason alone", () => {
  const cases: [string, Claim, bigint?][] = [
    ["signed by a key that is no witness", claim(7, A.a, { signer: K.other })],
    ["a witness past its time", claim(7, A.a), 2001n],
    ["a slot outside the witness's range", claim(70, A.a)],
    ["a slot in no class", claim(99, A.a, { signer: K.org })],
    ["owner zero", claim(7, new Uint8Array(20))],
    ["owner is the return address", claim(7, RETURN_ADDRESS)],
    ["ref zero", claim(7, A.a, { ref: new Uint8Array(32) })],
    ["a reserved flag", claim(7, A.a, { flags: 2 })],
    ["sealed to another claim key", claim(7, A.a, { claimPublic: claimKeyOf(EK, keccakString("another secret")).public })],
  ];
  for (const [name, c, time] of cases) {
    const r = read([batch(0, A.poster, [c.entry], time ?? T0)]);
    assert.equal(r.tickets.length, 0, name);
    assert.equal(r.settled, true, name);
  }
  // The witness's last second still counts, and a claim that failed does not block the slot.
  const late = claim(7, A.a);
  assert.equal(read([batch(0, A.poster, [late.entry], 2000n)]).tickets.length, 1);
  const bad = claim(7, A.a, { signer: K.other });
  const good = claim(7, A.b);
  assert.equal(toHex(stateOf(read([batch(0, A.poster, [bad.entry, good.entry])]), 7)!.owner), toHex(A.b));
});

test("a witness signs only for the slots of its own range, both ends", () => {
  const event = eventOf([{ terms: terms({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 5, slotCount: 15 }] }), fromBatch: 0 }]);
  const slots = [4, 5, 19, 20];
  const r = read([batch(0, A.poster, slots.map((s) => claim(s, A.a).entry))], { event });
  assert.deepEqual(r.tickets.map((t) => t.slot), [5, 19]);
});

test("an owner moves its ticket in a batch it posts itself", () => {
  const c = claim(7, A.a);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.a, [[20, move(c, { n: 0, v: 0 }, A.b, K.a)]])]);
  assert.deepEqual(stateOf(r, 7), { n: 0, v: 1, status: "owned", owner: A.b, flags: 0 });
  assert.deepEqual(r.applied.map((x) => [x.batch, x.place, x.rule]), [[0, 1, "claim"], [1, 20, "move"]]);
  // The same entry in a batch of someone who does not own the ticket is not read.
  const r2 = read([batch(0, A.poster, [c.entry]), batch(1, A.b, [move(c, { n: 0, v: 0 }, A.b, K.a)])]);
  assert.equal(stateOf(r2, 7)!.v, 0);
  // And in a poster's batch it applies as before.
  const r3 = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [move(c, { n: 0, v: 0 }, A.b, K.a)])]);
  assert.equal(stateOf(r3, 7)!.v, 1);
});

test("a batch that moves a ticket ends its poster's ownership for every later batch", () => {
  const c = claim(7, A.a);
  const stream = [
    batch(0, A.poster, [c.entry]),
    batch(1, A.a, [move(c, { n: 0, v: 0 }, A.b, K.a)]),
    // A's later batch holds B's valid move, but A owns nothing now: it is not read, and its bytes are not needed.
    withoutPayload(batch(2, A.a, [move(c, { n: 0, v: 1 }, A.c, K.b)])),
    batch(3, A.b, [move(c, { n: 0, v: 1 }, A.c, K.b)]),
  ];
  const r = read(stream);
  assert.equal(r.missingFrom, null);
  assert.deepEqual(stateOf(r, 7), { n: 0, v: 2, status: "owned", owner: A.c, flags: 0 });
});

test("an owner's batches before it owned anything are not read", () => {
  const c = claim(7, A.a);
  const r = read([withoutPayload(batch(0, A.a, [])), batch(1, A.poster, [c.entry])]);
  assert.equal(r.missingFrom, null);
  assert.equal(r.settled, true);
});

test("only the awaited holder tag is read in an owner's batch: not a void, not a claim", () => {
  const c = claim(7, A.a);
  const other = claim(8, A.a);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.a, [buildVoid(ctx, EK, c.secret, 0, K.org), other.entry])]);
  assert.equal(stateOf(r, 7)!.status, "owned");
  assert.equal(stateOf(r, 8), undefined);
});

test("the allowance: two batches of the owner with nothing for the ticket, and its later ones are not read", () => {
  const c = claim(7, A.a);
  const mv = move(c, { n: 0, v: 0 }, A.b, K.a);
  const junk = (i: number) => batch(i, A.a, []);
  assert.equal(OWNER_ALLOWANCE, 2);
  // One empty batch, then the move: still read.
  assert.equal(stateOf(read([batch(0, A.poster, [c.entry]), junk(1), batch(2, A.a, [mv])]), 7)!.v, 1);
  // Two empty batches: the third is not read, and its bytes are not needed.
  const r = read([batch(0, A.poster, [c.entry]), junk(1), junk(2), withoutPayload(batch(3, A.a, [mv]))]);
  assert.equal(stateOf(r, 7)!.v, 0);
  assert.equal(r.missingFrom, null);
  // The ticket is not stuck: a poster can still carry the move, and the new state starts a fresh allowance.
  const back = move(c, { n: 0, v: 1 }, A.a, K.b);
  const again = move(c, { n: 0, v: 2 }, A.c, K.a);
  const r2 = read([batch(0, A.poster, [c.entry]), junk(1), junk(2), batch(3, A.poster, [mv]), batch(4, A.b, [back]), batch(5, A.a, [again])]);
  assert.deepEqual(stateOf(r2, 7), { n: 0, v: 3, status: "owned", owner: A.c, flags: 0 });
  // An entry at the awaited tag that does not apply (signed by someone else) uses the allowance too.
  const forged = move(c, { n: 0, v: 0 }, A.b, K.other);
  const r3 = read([batch(0, A.poster, [c.entry]), batch(1, A.a, [forged]), batch(2, A.a, [forged]), withoutPayload(batch(3, A.a, [mv]))]);
  assert.equal(stateOf(r3, 7)!.v, 0);
  assert.equal(r3.missingFrom, null);
});

test("a tag carried twice in one batch: each place is judged in order, in an owner's batch as in a poster's", () => {
  const c = claim(7, A.a);
  const forged = move(c, { n: 0, v: 0 }, A.c, K.other);
  const real = move(c, { n: 0, v: 0 }, A.b, K.a);
  for (const poster of [A.a, A.poster]) {
    const r = read([batch(0, A.poster, [c.entry]), batch(1, poster, [[3, forged], [9, real]])]);
    assert.deepEqual(stateOf(r, 7), { n: 0, v: 1, status: "owned", owner: A.b, flags: 0 });
    assert.deepEqual(r.applied[1] && [r.applied[1].place, r.applied[1].rule], [9, "move"]);
    // Two that would both apply: the lower place wins, and the other no longer meets an awaited tag.
    const second = move(c, { n: 0, v: 0 }, A.c, K.a);
    const r2 = read([batch(0, A.poster, [c.entry]), batch(1, poster, [[9, real], [3, second]])]);
    assert.equal(toHex(stateOf(r2, 7)!.owner), toHex(A.c));
    assert.equal(r2.applied.length, 2);
    // One tag moves a ticket once: a second entry at the same tag, signed by the owner the first one made, is
    // an entry at a tag nobody awaits any more.
    const chained = move(c, { n: 0, v: 0 }, A.b, K.c);
    const r3 = read([batch(0, A.poster, [c.entry]), batch(1, poster, [[3, second], [9, chained]])]);
    assert.deepEqual(stateOf(r3, 7), { n: 0, v: 1, status: "owned", owner: A.c, flags: 0 });
  }
});

test("a slot's class is the one whose range holds it, whatever the order of the ranges", () => {
  const swapped = terms({
    classes: [
      { id: 1, moveMode: MOVE_MODE.LOCKED, maxMoves: 0, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 50, slotCount: 10 },
      { id: 2, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 50 },
    ],
  });
  const event = eventOf([{ terms: swapped, fromBatch: 0 }]);
  const low = claim(7, A.a);
  const high = claim(55, A.a);
  const r = read([batch(0, A.poster, [low.entry, high.entry]), batch(1, A.a, [move(low, { n: 0, v: 0 }, A.b, K.a)])], { event });
  assert.deepEqual(r.tickets.map((t) => [t.slot, t.classId]), [[7, 2], [55, 1]]);
  assert.equal(stateOf(r, 7)!.v, 1);
});

test("the allowance is counted for each ticket on its own", () => {
  const c1 = claim(7, A.a);
  const c2 = claim(8, A.a);
  const r = read([
    batch(0, A.poster, [c1.entry, c2.entry]),
    batch(1, A.a, [move(c1, { n: 0, v: 0 }, A.b, K.a)]), // a miss for ticket 8 only
    batch(2, A.a, []), // the second miss for ticket 8
    withoutPayload(batch(3, A.a, [move(c2, { n: 0, v: 0 }, A.b, K.a)])),
  ]);
  assert.equal(r.missingFrom, null);
  assert.equal(stateOf(r, 7)!.v, 1);
  assert.equal(stateOf(r, 8)!.v, 0);
});

test("two tickets moved in one batch of their owner are listed in place order", () => {
  const c1 = claim(7, A.a);
  const c2 = claim(3, A.a);
  const r = read([
    batch(0, A.poster, [c1.entry, c2.entry]),
    batch(1, A.a, [[5, move(c1, { n: 0, v: 0 }, A.b, K.a)], [12, move(c2, { n: 0, v: 0 }, A.c, K.a)]]),
  ]);
  assert.deepEqual(r.applied.slice(2).map((x) => [x.place, x.slot]), [[5, 7], [12, 3]]);
});

test("an owner's batch is not read while no move of its ticket could apply", () => {
  const locked = claim(50, A.a); // a locked class
  const bit = claim(7, A.a, { flags: 1 }); // the ticket's own locked bit
  const open = claim(9, A.a);
  for (const [name, stream] of [
    ["locked class", [batch(0, A.poster, [locked.entry]), withoutPayload(batch(1, A.a, []))]],
    ["locked bit", [batch(0, A.poster, [bit.entry]), withoutPayload(batch(1, A.a, []))]],
    ["after the cutoff", [batch(0, A.poster, [open.entry]), withoutPayload(batch(1, A.a, [], 5001n))]],
  ] as const) {
    const r = read([...stream]);
    assert.equal(r.missingFrom, null, name);
    assert.equal(r.settled, true, name);
  }
  // The cutoff second itself is still read.
  const r = read([batch(0, A.poster, [open.entry]), batch(1, A.a, [move(open, { n: 0, v: 0 }, A.b, K.a)], 5000n)]);
  assert.equal(stateOf(r, 9)!.v, 1);
});

test("an exchange-only ticket goes back to the organiser and nowhere else", () => {
  const c = claim(60, A.a);
  const gift = read([batch(0, A.poster, [c.entry]), batch(1, A.a, [move(c, { n: 0, v: 0 }, A.b, K.a)])]);
  assert.equal(stateOf(gift, 60)!.v, 0);
  const back = read([
    batch(0, A.poster, [c.entry]),
    batch(1, A.a, [move(c, { n: 0, v: 0 }, RETURN_ADDRESS, K.a)]),
    withoutPayload(batch(2, A.a, [])),
  ]);
  assert.deepEqual(stateOf(back, 60), { n: 0, v: 1, status: "returned", owner: RETURN_ADDRESS, flags: 0 });
  assert.equal(back.missingFrom, null);
});

test("the move limit of a class", () => {
  const c = claim(7, A.a);
  const hops: [Bytes, Bytes][] = [[A.b, K.a], [A.c, K.b], [A.a, K.c], [A.b, K.a]];
  const stream = [batch(0, A.poster, [c.entry]), ...hops.map(([to, by], v) => batch(1 + v, A.poster, [move(c, { n: 0, v }, to, by)]))];
  const r = read(stream);
  assert.equal(stateOf(r, 7)!.v, 3);
  assert.equal(toHex(stateOf(r, 7)!.owner), toHex(A.a));
});

test("void and reissue by the organiser, and the new owner's tags run under the new number", () => {
  const c = claim(7, A.a);
  const stream = [
    batch(0, A.poster, [c.entry]),
    batch(1, A.poster, [buildVoid(ctx, EK, c.secret, 0, K.org)]),
    batch(2, A.poster, [buildReissue(ctx, EK, c.secret, 1, { owner: A.b, ref: REF }, K.org)]),
    batch(3, A.b, [move(c, { n: 2, v: 0 }, A.c, K.b)]),
  ];
  assert.deepEqual(stateOf(read(stream.slice(0, 2)), 7), { n: 1, v: 0, status: "void", owner: new Uint8Array(20), flags: 0 });
  assert.deepEqual(stateOf(read(stream), 7), { n: 2, v: 1, status: "owned", owner: A.c, flags: 0 });
  // A void by a key that is neither the account's nor a delegate with that scope changes nothing.
  const r = read([stream[0]!, batch(1, A.poster, [buildVoid(ctx, EK, c.secret, 0, K.other)])]);
  assert.equal(stateOf(r, 7)!.status, "owned");
  const delegated = eventOf([{ terms: terms({ delegates: [{ key: A.other, scopes: SCOPE.VOID, notAfter: 9000n }] }), fromBatch: 0 }]);
  const r2 = read([stream[0]!, batch(1, A.poster, [buildVoid(ctx, EK, c.secret, 0, K.other)])], { event: delegated });
  assert.equal(stateOf(r2, 7)!.status, "void");
  // A delegate does only what its scopes name, and only until its time.
  const reissueOnly = eventOf([{ terms: terms({ delegates: [{ key: A.other, scopes: SCOPE.REISSUE, notAfter: 9000n }] }), fromBatch: 0 }]);
  const r3 = read([stream[0]!, batch(1, A.poster, [buildVoid(ctx, EK, c.secret, 0, K.other)])], { event: reissueOnly });
  assert.equal(stateOf(r3, 7)!.status, "owned");
  const expired = eventOf([{ terms: terms({ delegates: [{ key: A.other, scopes: SCOPE.VOID, notAfter: 999n }] }), fromBatch: 0 }]);
  const r4 = read([stream[0]!, batch(1, A.poster, [buildVoid(ctx, EK, c.secret, 0, K.other)])], { event: expired });
  assert.equal(stateOf(r4, 7)!.status, "owned");
  // A delegate with the reissue scope reissues a void ticket, and cannot reissue one that is still owned.
  const r5 = read([stream[0]!, stream[1]!, batch(2, A.poster, [buildReissue(ctx, EK, c.secret, 1, { owner: A.b, ref: REF }, K.other)])], { event: reissueOnly });
  assert.deepEqual(stateOf(r5, 7), { n: 2, v: 0, status: "owned", owner: A.b, flags: 0 });
  const r6 = read([stream[0]!, batch(1, A.poster, [buildReissue(ctx, EK, c.secret, 0, { owner: A.b, ref: REF }, K.other)])], { event: reissueOnly });
  assert.equal(toHex(stateOf(r6, 7)!.owner), toHex(A.a));
});

test("a batch that counts and cannot be had stops the read there", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.b);
  // A poster's batch.
  const r = read([batch(0, A.poster, [c.entry]), withoutPayload(batch(1, A.poster, [])), batch(2, A.poster, [d.entry])]);
  assert.deepEqual([r.missingFrom, r.evaluatedTo, r.settled, r.tickets.length], [1, 1, false, 1]);
  // An owner's batch that counts.
  const r2 = read([batch(0, A.poster, [c.entry]), withoutPayload(batch(1, A.a, [])), batch(2, A.poster, [d.entry])]);
  assert.deepEqual([r2.missingFrom, r2.settled, r2.tickets.length], [1, false, 1]);
  // Bytes that are not the batch the chain recorded are no bytes at all.
  const swapped = { ...batch(1, A.poster, []), root: keccakString("another root") };
  assert.equal(read([batch(0, A.poster, [c.entry]), swapped]).missingFrom, 1);
  const short = { ...batch(1, A.poster, []), payload: new Uint8Array(3999) };
  assert.equal(read([batch(0, A.poster, [c.entry]), short]).missingFrom, 1);
});

test("who is a poster is read from the version in force at each batch", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.a);
  const event = eventOf([
    { terms: terms(), fromBatch: 0 },
    { terms: terms({ posters: [{ kind: 0, key: A.other }] }), fromBatch: 2 },
  ]);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.other, [d.entry]), withoutPayload(batch(2, A.poster, [d.entry])), batch(3, A.other, [d.entry])], { event });
  assert.equal(r.missingFrom, null);
  assert.deepEqual(r.applied.map((x) => [x.batch, x.slot]), [[0, 7], [3, 8]]);
});

test("under a version that is not valid nothing counts; a version from a later format ends the read", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.a);
  const broken = encodeTermsV2(terms({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 0 }] }));
  const invalid = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: broken, fromBatch: 1 }, { terms: terms(), fromBatch: 2 }]);
  const r = read([batch(0, A.poster, [c.entry]), withoutPayload(batch(1, A.poster, [d.entry])), batch(2, A.poster, [d.entry])], { event: invalid });
  assert.equal(r.missingFrom, null);
  assert.deepEqual(r.applied.map((x) => [x.batch, x.slot]), [[0, 7], [2, 8]]);

  const later = encodeTermsV2({ ...terms(), schema: 3 });
  const unsupported = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: later, fromBatch: 1 }]);
  const r2 = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [d.entry])], { event: unsupported });
  assert.deepEqual([r2.eventUnsupportedFrom, r2.evaluatedTo, r2.tickets.length], [1, 1, 1]);
});

test("a class whose pay mode this reader does not read is unsupported from that version", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.a);
  const seats = terms({ seatBook: A.other });
  seats.classes[0] = { ...seats.classes[0]!, payMode: PAY_MODE.SEAT_BOOK };
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: seats, fromBatch: 1 }]);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [d.entry, move(c, { n: 0, v: 0 }, A.b, K.a)])], { event });
  assert.deepEqual(r.unsupportedClasses, [{ id: 1, from: 1 }]);
  assert.equal(r.tickets.length, 1);
  assert.equal(r.tickets[0]!.unsupportedFrom, 1);
  assert.equal(r.tickets[0]!.state.v, 0);
});

test("a class once unsupported stays so, even when a later version gives it a pay mode this reader reads", () => {
  const c = claim(7, A.a);
  const seats = terms({ seatBook: A.other });
  seats.classes[0] = { ...seats.classes[0]!, payMode: PAY_MODE.SEAT_BOOK };
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: seats, fromBatch: 1 }, { terms: terms(), fromBatch: 2 }]);
  const r = read([batch(0, A.poster, []), batch(1, A.poster, []), batch(2, A.poster, [c.entry])], { event });
  assert.deepEqual(r.unsupportedClasses, [{ id: 1, from: 1 }]);
  assert.equal(r.tickets.length, 0);
});

test("batches before the event's first version are not the event's", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.a);
  const event = eventOf([{ terms: terms(), fromBatch: 1 }]);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [d.entry])], { event });
  assert.deepEqual([r.start, r.tickets.map((t) => t.slot)], [1, [8]]);
  // With only the event's own batches given, the same answer; and an earlier batch needs no bytes.
  const r2 = read([withoutPayload(batch(0, A.poster, [c.entry])), batch(1, A.poster, [d.entry])], { event });
  assert.deepEqual([r2.missingFrom, r2.tickets.length], [null, 1]);
  assert.equal(read([batch(1, A.poster, [d.entry])], { event, count: 2 }).tickets.length, 1);
});

test("a version with another claim key stops a reader that holds only the first", () => {
  const c = claim(7, A.a);
  const otherKey = claimKeyOf(EK, keccakString("rotated"));
  const event = eventOf([
    { terms: terms(), fromBatch: 0 },
    { terms: terms({ claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), otherKey.public) }), fromBatch: 1 },
  ]);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [])], { event });
  assert.deepEqual([r.claimKeyUnknownFrom, r.evaluatedTo, r.settled, r.tickets.length], [1, 1, false, 1]);
});

test("hints find a claim sooner, and never settle a read", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.b);
  const stream = [batch(0, A.poster, [c.entry, d.entry])];
  const hinted = read(stream, { hints: new Set([toHex(c.tag)]) });
  assert.deepEqual([hinted.tickets.length, hinted.tried, hinted.settled], [1, 1, false]);
  const none = read(stream, { hints: new Set() });
  assert.deepEqual([none.tickets.length, none.tried, none.settled], [0, 0, false]);
});

test("a reader that fetches by poster is told which keys it still needs", () => {
  const c = claim(7, A.a);
  const all = [batch(0, A.poster, [c.entry]), batch(1, A.a, [move(c, { n: 0, v: 0 }, A.b, K.a)]), batch(2, A.other, [])];
  const full = read(all);
  const of = (keys: Bytes[]) => all.filter((b) => keys.some((k) => toHex(k) === toHex(b.poster)));

  // Nothing fetched yet: the account's key and the listed poster, from the first batch.
  const r0 = read([], { covered: [], count: 3 });
  assert.deepEqual(r0.needPosters.map(toHex), [A.org, A.poster].map(toHex).sort());
  assert.deepEqual([r0.uncoveredFrom, r0.settled], [0, false]);

  // The posters' batches show an owner: its batches count from the batch after the claim.
  const r1 = read(of([A.org, A.poster]), { covered: [A.org, A.poster], count: 3 });
  assert.deepEqual(r1.needPosters.map(toHex), [toHex(A.a)]);
  assert.deepEqual([r1.uncoveredFrom, r1.settled], [1, false]);

  // With the owner's batches the move shows the next owner.
  const r2 = read(of([A.org, A.poster, A.a]), { covered: [A.org, A.poster, A.a], count: 3 });
  assert.deepEqual(r2.needPosters.map(toHex), [toHex(A.b)]);
  assert.equal(r2.uncoveredFrom, 2);

  // Every needed key fetched: settled, and the same answer as a read of the whole stream.
  const r3 = read(of([A.org, A.poster, A.a, A.b]), { covered: [A.org, A.poster, A.a, A.b], count: 3 });
  assert.equal(r3.settled, true);
  assert.deepEqual(r3.needPosters, []);
  assert.deepEqual(r3.tickets, full.tickets);
  assert.deepEqual(r3.applied, full.applied);
});

test("input that is not a stream is refused", () => {
  const b0 = batch(0, A.poster, []);
  assert.throws(() => read([b0, b0], { count: 2 }));
  assert.throws(() => read([batch(1, A.poster, [])], { count: 1 }));
  assert.throws(() => read([b0], { count: 2 }), /every batch/);
  assert.throws(() => read([b0], { claimSecret: new Uint8Array(31) }));
  // A field that is not what its type says is refused, never read some other way.
  const good = eventOf([{ terms: terms(), fromBatch: 0 }]);
  assert.equal(read([b0], { event: good }).tickets.length, 0);
  assert.throws(() => read([b0], { event: { ...good, keys: [{ ...good.keys[0]!, key: good.keys[0]!.key.slice(1) }] } }), /account key/);
  assert.throws(() => read([b0], { event: { ...good, keys: [{ ...good.keys[0]!, fromBatch: -1 }] } }), /batch number/);
  assert.throws(() => read([b0], { event: { ...good, versions: [{ ...good.versions[0]!, fromBatch: -1 }] } }), /batch number/);
  assert.throws(() => read([b0], { event: { ...good, versions: [{ ...good.versions[0]!, fromBatch: 0.5 }] } }), /batch number/);
  assert.throws(() => read([b0], { hints: new Set([toHex(b0.root).slice(0, -2)]) }), /hint/);
  assert.throws(() => read([b0], { hints: new Set([toHex(b0.root).toUpperCase()]) }), /hint/);
  assert.equal(read([b0], { hints: new Set([toHex(b0.root)]) }).tried, 0);
});
