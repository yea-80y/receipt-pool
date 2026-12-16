// The schema 2 reader rule, case by case: which batches count, the hidden first claim, an owner's own batches and
// their allowance, missing batches, and what a reader still has to fetch.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_ENTRIES,
  CLAIM_KEY_X25519,
  DOM,
  H,
  MOVE_MODE,
  OWNER_ALLOWANCE,
  PAY_MODE,
  RETURN_ADDRESS,
  SCOPE,
  addr,
  addressOf,
  b32,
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
  seatSecret,
  sharedSecret,
  signPaid,
  toHex,
  u256,
  u32,
  uintBE,
  type Bytes,
  type EventSnapshot,
  type PosterBatch,
  type ReadInputV2,
  type SeatSale,
  type SeatSalesInput,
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
  // The registered root is the first version's: its class ranges, and the seat book every later version must name.
  const first = versions[0]!.terms instanceof Uint8Array ? terms() : versions[0]!.terms;
  const table = first.classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }));
  return {
    chainId: ctx.chainId,
    pool: ctx.pool,
    eventKey: EK,
    N,
    root: classRoot(EK, N, first.seatBook, table),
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

/** Unless a test says otherwise, batch k lands alone in block 100 + 10k: room for a sale before, between and after. */
const blockOf = (index: number) => BigInt(100 + 10 * index);

/** A batch with the given entries at places 1, 2, ... (or at the places named) and filler everywhere else. */
function batch(index: number, poster: Bytes, entries: (Bytes | [number, Bytes])[], time: bigint = T0, blockNumber: bigint = blockOf(index)): PosterBatch {
  const all: Bytes[] = Array.from({ length: BATCH_ENTRIES }, () => bytes(160));
  entries.forEach((e, k) => {
    if (e instanceof Uint8Array) all[1 + k] = e;
    else all[e[0]] = e[1];
  });
  const payload = buildBatch(all);
  return { index, root: chunkAddress(payload), poster, time, blockNumber, payload };
}
const withoutPayload = (b: PosterBatch): PosterBatch => ({ ...b, payload: null });

/** In place of version blocks a test does not spell out: `read` fills in each version's first batch's block. */
const AUTO_BLOCKS: (bigint | null)[] = [];
function read(batches: PosterBatch[], over: Partial<ReadInputV2> = {}) {
  const input: ReadInputV2 = {
    event: eventOf([{ terms: terms(), fromBatch: 0 }]),
    count: batches.length,
    atBlock: 10_000n,
    batches,
    covered: null,
    claimSecret: CLAIM.secret,
    hints: null,
    seats: null,
    ...over,
  };
  if (input.seats && input.seats.versionBlocks === AUTO_BLOCKS) {
    const versionBlocks = input.event.versions.map((v) =>
      v.fromBatch < input.count ? (batches.find((b) => b.index === v.fromBatch)?.blockNumber ?? blockOf(v.fromBatch)) : null,
    );
    input.seats = { ...input.seats, versionBlocks };
  }
  return readEventV2(input);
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

/** Pay mode 3 belongs to no spec this reader knows: class 1 sold in a way it cannot read. */
function laterPayMode(): TermsV2 {
  const t = terms();
  t.classes[0] = { ...t.classes[0]!, payMode: 3 };
  return t;
}

test("a class whose pay mode this reader does not read is unsupported from that version", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.a);
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: laterPayMode(), fromBatch: 1 }]);
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [d.entry, move(c, { n: 0, v: 0 }, A.b, K.a)])], { event });
  assert.deepEqual(r.unsupportedClasses, [{ id: 1, from: 1 }]);
  assert.equal(r.tickets.length, 1);
  assert.equal(r.tickets[0]!.unsupportedFrom, 1);
  assert.equal(r.tickets[0]!.state.v, 0);
});

test("a class once unsupported stays so, even when a later version gives it a pay mode this reader reads", () => {
  const c = claim(7, A.a);
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: laterPayMode(), fromBatch: 1 }, { terms: terms(), fromBatch: 2 }]);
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
  // The event's own fields too: a reader that takes them as typed would differ from one that checks them.
  assert.throws(() => read([b0], { event: { ...good, chainId: -1n } }), /^Error: chainId/);
  assert.throws(() => read([b0], { event: { ...good, chainId: 1n << 256n } }), /^Error: chainId/);
  assert.throws(() => read([b0], { event: { ...good, chainId: 1 as unknown as bigint } }), /^Error: chainId/);
  assert.equal(read([b0], { event: { ...good, chainId: (1n << 256n) - 1n } }).tickets.length, 0);
  // N alone: the only version is unsupported (empty terms read as schema 0), so no class table is checked against N.
  const bare = { ...good, versions: [{ ...good.versions[0]!, terms: new Uint8Array(0) }] };
  assert.equal(read([b0], { event: bare }).eventUnsupportedFrom, 0);
  assert.equal(read([b0], { event: { ...bare, N: 2 ** 32 - 1 } }).eventUnsupportedFrom, 0);
  assert.throws(() => read([b0], { event: { ...bare, N: 0 } }), /^Error: N /);
  assert.throws(() => read([b0], { event: { ...bare, N: 2 ** 32 } }), /^Error: N /);
  assert.throws(() => read([b0], { event: { ...bare, N: 1.5 } }), /^Error: N /);
  assert.throws(() => read([b0], { event: { ...good, cancelled: 1 as unknown as boolean } }), /^Error: cancelled is/);
  // A time that is not a bigint (a JS number compares with bigints, so only the type check stops it): refused, for a
  // batch and for a version, also in a read that writes no checkpoint.
  assert.throws(() => read([{ ...b0, time: 5 as unknown as bigint }]), /^Error: batch 0's time is not a whole number/);
  assert.throws(() => read([b0], { event: { ...good, versions: [{ ...good.versions[0]!, time: 5 as unknown as bigint }] } }), /^Error: version 0's time is not a whole number/);
  assert.equal(read([{ ...b0, time: 5n }], { event: { ...good, versions: [{ ...good.versions[0]!, time: 5n }] } }).tickets.length, 0);
  // A time below 0: the JSON form has no sign and refuses it first, so only here does the reader's own check meet one.
  assert.throws(() => read([{ ...b0, time: -1n }]), /^Error: batch 0's time is not a whole number from 0 to 2\^256 - 1$/);
  assert.throws(() => read([b0], { event: { ...good, versions: [{ ...good.versions[0]!, time: -1n }] } }), /^Error: version 0's time is not a whole number from 0 to 2\^256 - 1$/);
  assert.equal(read([{ ...b0, time: 0n }], { event: { ...good, versions: [{ ...good.versions[0]!, time: 0n }] } }).tickets.length, 0);
  assert.throws(() => read([b0], { event: { ...good, cancelledFromBatch: -1 } }), /^Error: cancelledFromBatch/);
  assert.throws(() => read([b0], { event: { ...good, cancelledFromBatch: 0.5 } }), /^Error: cancelledFromBatch/);
  assert.throws(() => read([b0], { hints: new Set([toHex(b0.root).slice(0, -2)]) }), /hint/);
  assert.throws(() => read([b0], { hints: new Set([toHex(b0.root).toUpperCase()]) }), /hint/);
  assert.equal(read([b0], { hints: new Set([toHex(b0.root)]) }).tried, 0);
});

// ---- Seat sales: a class sold through a seat book. The book's record of a sale is the first claim of its slot. ----

const BOOK = addressOf(key("seat book"));
/** Every version of a seated event names the same book. `hidden` is the same event with class 1 sold by hidden claims. */
const hidden = (over: Partial<TermsV2> = {}) => terms({ seatBook: BOOK, ...over });
/** Class 1 (slots 0 to 49) sold through the seat book; classes 2 and 3 by hidden claims. */
function seated(over: Partial<TermsV2> = {}): TermsV2 {
  const t = hidden(over);
  t.classes[0] = { ...t.classes[0]!, payMode: PAY_MODE.SEAT_BOOK };
  return t;
}
const SEATED = () => eventOf([{ terms: seated(), fromBatch: 0 }]);

/** A sale before the book has numbered it: `sold` gives each its place in the list unless the test names one. */
type Sale = Omit<SeatSale, "index"> & { index?: number };
interface Bought {
  sale: Sale;
  /** The ticket's secret as the buyer's device derives it: from its own one-time secret and the event's claim key. */
  secret: Bytes;
}
/** One purchase: one key part for all its seats. */
function buy(block: bigint, slots: number[], owner: Bytes, over: Partial<SeatSale> = {}): Bought[] {
  const oneTime = claimKeyOf(bytes(32), bytes(32)); // any X25519 pair, made without the machine's randomness
  return slots.map((slot) => ({
    sale: { slot, block, owner, ref: REF, keyPart: oneTime.public, ...over },
    secret: seatSecret(ctx, EK, BOOK, slot, oneTime.public, oneTime.secret, CLAIM.public)!,
  }));
}
const sold = (sales: Sale[], over: Partial<SeatSalesInput> = {}): SeatSalesInput => ({
  book: BOOK,
  versionBlocks: AUTO_BLOCKS,
  sales: sales.map((s, k) => ({ index: k, ...s })),
  ...over,
});
const readSeats = (batches: PosterBatch[], sales: Sale[], over: Partial<ReadInputV2> = {}) => read(batches, { event: SEATED(), seats: sold(sales), ...over });
const verdicts = (r: ReturnType<typeof read>) => r.sales.map((s) => s.verdict);
const moveSeat = (b: Bought, at: { n: number; v: number }, to: Bytes, by: Bytes) => buildMove(ctx, EK, b.secret, at, { newOwner: to, ref: REF }, by);

test("a sale recorded by the seat book is the first claim of its slot, with the secret the buyer derived", () => {
  const [s] = buy(105n, [7], A.a);
  const r = readSeats([batch(0, A.poster, [])], [s!.sale]);
  assert.equal(r.tickets.length, 1);
  const t = r.tickets[0]!;
  assert.deepEqual([t.slot, t.classId, t.claimBatch, t.claimPlace, t.saleBlock, t.lastTouch], [7, 1, null, null, 105n, null]);
  assert.equal(toHex(t.secret), toHex(s!.secret));
  assert.equal(toHex(t.claimTag), toHex(s!.sale.keyPart));
  assert.equal(toHex(t.ref), toHex(REF));
  assert.deepEqual(t.state, { n: 0, v: 0, status: "owned", owner: A.a, flags: 0 });
  assert.deepEqual(r.sales, [{ slot: 7, block: 105n, verdict: "ticket" }]);
  // A sale is not an entry of a batch.
  assert.deepEqual(r.applied, []);
  assert.deepEqual([r.settled, r.needSeatBook], [true, null]);
});

test("one purchase of several seats carries one key part, and each seat gets a secret of its own", () => {
  const group = buy(105n, [3, 4, 5], A.a);
  const r = readSeats([], group.map((g) => g.sale), { count: 0 });
  assert.deepEqual(r.tickets.map((t) => toHex(t.secret)), group.map((g) => toHex(g.secret)));
  assert.equal(new Set(r.tickets.map((t) => toHex(t.secret))).size, 3);
  assert.equal(new Set(r.tickets.map((t) => toHex(t.claimTag))).size, 1);
  // The secret names the book: the same key part recorded by another book gives another secret.
  const g = group[0]!;
  const other = readSeats([], [g.sale], { count: 0, event: eventOf([{ terms: seated({ seatBook: A.other }), fromBatch: 0 }]), seats: sold([g.sale], { book: A.other }) });
  assert.equal(other.tickets.length, 1);
  assert.notEqual(toHex(other.tickets[0]!.secret), toHex(g.secret));
  // And it names the key part as recorded: the same point written with its unused top bit set is another secret.
  const topBit = g.sale.keyPart.slice();
  topBit[31]! |= 0x80;
  const r2 = readSeats([], [{ ...g.sale, keyPart: topBit }], { count: 0 });
  assert.deepEqual(verdicts(r2), ["ticket"]);
  assert.notEqual(toHex(r2.tickets[0]!.secret), toHex(g.secret));
});

test("the secret of a sold seat, written out", () => {
  const oneTime = claimKeyOf(bytes(32), bytes(32));
  const S = sharedSecret(oneTime.secret, CLAIM.public)!;
  const want = H(DOM.sbSecret, u256(ctx.chainId), addr(ctx.pool), b32(EK), addr(BOOK), b32(S), b32(oneTime.public), u32(7));
  // The buyer's half and the event's half give the same secret.
  assert.equal(toHex(seatSecret(ctx, EK, BOOK, 7, oneTime.public, oneTime.secret, CLAIM.public)!), toHex(want));
  assert.equal(toHex(seatSecret(ctx, EK, BOOK, 7, oneTime.public, CLAIM.secret, oneTime.public)!), toHex(want));
  assert.equal(toHex(DOM.sbSecret), toHex(keccakString("receipt-pool/v1/sb-secret")));
  // No shared secret, no ticket secret; and every field has its size.
  assert.equal(seatSecret(ctx, EK, BOOK, 7, new Uint8Array(32), CLAIM.secret, new Uint8Array(32)), null);
  assert.throws(() => seatSecret(ctx, EK, BOOK, 7, oneTime.public.slice(1), CLAIM.secret, oneTime.public), /key part/);
  assert.throws(() => seatSecret(ctx, EK, BOOK.slice(1), 7, oneTime.public, CLAIM.secret, oneTime.public));
});

test("a sale stands after every batch of its own block and before any later batch", () => {
  // Batch 1 lands in block 110. A sale of block 110 is not yet in force for it; a sale of block 109 is.
  const [same] = buy(110n, [7], A.a);
  const [before] = buy(109n, [8], A.a);
  const sales = [before!.sale, same!.sale];
  const moves = [moveSeat(same!, { n: 0, v: 0 }, A.b, K.a), moveSeat(before!, { n: 0, v: 0 }, A.b, K.a)];
  const r = readSeats([batch(0, A.poster, []), batch(1, A.poster, moves)], sales);
  assert.deepEqual([toHex(stateOf(r, 7)!.owner), toHex(stateOf(r, 8)!.owner)], [toHex(A.a), toHex(A.b)]);
  // The move the first batch could not apply does apply in a batch of a later block.
  const r2 = readSeats([batch(0, A.poster, []), batch(1, A.poster, moves), batch(2, A.poster, [moves[0]!])], sales);
  assert.equal(toHex(stateOf(r2, 7)!.owner), toHex(A.b));
  // The same for the buyer's own batch: in the sale's block it is not read at all, and its bytes are not needed.
  const r3 = readSeats([batch(0, A.poster, []), withoutPayload(batch(1, A.a, [moves[0]!]))], [same!.sale]);
  assert.deepEqual([r3.missingFrom, stateOf(r3, 7)!.v], [null, 0]);
  const r4 = readSeats([batch(0, A.poster, []), batch(1, A.a, [moves[0]!]), batch(2, A.a, [moves[0]!])], [same!.sale]);
  assert.deepEqual(r4.applied.map((x) => [x.batch, x.rule]), [[2, "move"]]);
  // Two batches in one block, and a sale in that block: both batches stand before it.
  const twins = [batch(0, A.poster, [], T0, 110n), batch(1, A.poster, [moves[0]!], T0, 110n)];
  assert.equal(stateOf(readSeats(twins, [same!.sale]), 7)!.v, 0);
});

test("a sale after the last batch is in force at once", () => {
  const [s] = buy(500n, [7], A.a);
  assert.deepEqual(verdicts(readSeats([batch(0, A.poster, [])], [s!.sale])), ["ticket"]);
  assert.deepEqual(verdicts(readSeats([], [s!.sale], { count: 0 })), ["ticket"]);
});

test("sales that are no claim: each reason alone, and the earlier reason when two hold", () => {
  const zero20 = new Uint8Array(20);
  const zero32 = new Uint8Array(32);
  const orderFour = new Uint8Array(32);
  orderFour[0] = 1;
  const one = (slot: number, over: Partial<SeatSale> = {}) => buy(105n, [slot], A.a, over)[0]!.sale;
  const cases: [string, Sale, string][] = [
    ["a slot in no class", one(80), "no-class"],
    ["a slot at N", one(N), "no-class"],
    ["a slot of a class sold by hidden claims", one(55), "not-seated"],
    ["owner zero", one(7, { owner: zero20 }), "bad-owner"],
    ["owner is the return address", one(7, { owner: RETURN_ADDRESS }), "bad-owner"],
    ["ref zero", one(7, { ref: zero32 }), "bad-ref"],
    ["a key part of order 1", one(7, { keyPart: zero32 }), "no-secret"],
    ["a key part of order 4", one(7, { keyPart: orderFour }), "no-secret"],
    ["no class, and a bad owner", one(80, { owner: zero20 }), "no-class"],
    ["not seated, and a bad owner", one(55, { owner: zero20 }), "not-seated"],
    ["a bad owner, and a bad ref", one(7, { owner: zero20, ref: zero32 }), "bad-owner"],
    ["a bad ref, and no secret", one(7, { ref: zero32, keyPart: zero32 }), "bad-ref"],
  ];
  for (const [name, sale, want] of cases) {
    const r = readSeats([batch(0, A.poster, [])], [sale]);
    assert.deepEqual(verdicts(r), [want], name);
    assert.equal(r.tickets.length, 0, name);
    // A sale that is no claim is judged for good: the read is settled.
    assert.equal(r.settled, true, name);
  }
  // Sales from another book than the version names: no claim, and the named book's sales are still to read.
  const [s] = buy(105n, [7], A.a);
  const wrongBook = readSeats([], [s!.sale], { count: 0, seats: sold([s!.sale], { book: A.other }) });
  assert.deepEqual(verdicts(wrongBook), ["other-book"]);
  assert.deepEqual([wrongBook.needSeatBook && toHex(wrongBook.needSeatBook), wrongBook.settled], [toHex(BOOK), false]);
  // Even with no sale in it: an empty list from the wrong book proves nothing about the right one.
  const wrongEmpty = readSeats([], [], { count: 0, seats: sold([], { book: A.other }) });
  assert.deepEqual([wrongEmpty.needSeatBook && toHex(wrongEmpty.needSeatBook), wrongEmpty.settled], [toHex(BOOK), false]);
  // An event with no seat-book class asks for no book, whatever sales it is handed.
  const noSeats = read([], { count: 0, event: eventOf([{ terms: hidden(), fromBatch: 0 }]), seats: sold([s!.sale], { book: A.other }) });
  assert.deepEqual([verdicts(noSeats), noSeats.needSeatBook, noSeats.settled], [["other-book"], null, true]);
  assert.deepEqual(verdicts(readSeats([], [one(80)], { count: 0, seats: sold([one(80)], { book: A.other }) })), ["other-book"]);
  // A sale that is no claim does not stand in the way of another seat's.
  const good = buy(106n, [9], A.b)[0]!;
  const r = readSeats([], [one(7, { owner: zero20 }), good.sale], { count: 0 });
  assert.deepEqual([verdicts(r), r.tickets.map((t) => t.slot)], [["bad-owner", "ticket"], [9]]);
});

test("one first claim a slot: a sale does not take a slot a hidden claim holds, nor the reverse", () => {
  const c = claim(7, A.a);
  const [s] = buy(115n, [7], A.b);
  // Class 1 is sold by hidden claims at first and through the book from batch 1 (block 110) on.
  const flipped = eventOf([{ terms: hidden(), fromBatch: 0 }, { terms: seated(), fromBatch: 1 }]);
  const seats = sold([s!.sale], { versionBlocks: [100n, 110n] });
  const r = read([batch(0, A.poster, [c.entry]), batch(1, A.poster, [])], { event: flipped, seats });
  assert.deepEqual([verdicts(r), toHex(stateOf(r, 7)!.owner)], [["slot-claimed"], toHex(A.a)]);
  // Without the hidden claim the same sale is the ticket.
  assert.deepEqual(verdicts(read([batch(0, A.poster, []), batch(1, A.poster, [])], { event: flipped, seats })), ["ticket"]);
  // The other way round: sold through the book first, then a hidden claim of the same slot under a later version.
  const back = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: hidden(), fromBatch: 1 }]);
  const early = buy(95n, [7], A.b)[0]!;
  const r2 = read([batch(0, A.poster, []), batch(1, A.poster, [c.entry])], { event: back, seats: sold([early.sale], { versionBlocks: [100n, 110n] }) });
  assert.deepEqual([r2.tickets.length, toHex(stateOf(r2, 7)!.owner), r2.applied.length], [1, toHex(A.b), 0]);
  // And a hidden claim of a slot that is sold through the book is never a claim, sale or no sale.
  assert.equal(readSeats([batch(0, A.poster, [c.entry])], []).tickets.length, 0);
});

test("a sale is judged under the version of the last batch that stands before it", () => {
  // Version 1 starts at batch 2, which is in block 120: it governs sales from block 120 on, and none before.
  const event = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: hidden(), fromBatch: 2 }]);
  const sales = [buy(110n, [2], A.a)[0]!.sale, buy(119n, [3], A.a)[0]!.sale, buy(120n, [4], A.a)[0]!.sale, buy(300n, [5], A.a)[0]!.sale];
  const stream = [batch(0, A.poster, []), batch(1, A.poster, []), batch(2, A.poster, [])];
  const r = read(stream, { event, seats: sold(sales, { versionBlocks: [100n, 120n] }) });
  assert.deepEqual(verdicts(r), ["ticket", "ticket", "not-seated", "not-seated"]);
  // Two versions from the same batch: the later one in the list governs.
  const twice = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: hidden(), fromBatch: 2 }, { terms: seated(), fromBatch: 2 }]);
  const r2 = read(stream, { event: twice, seats: sold(sales, { versionBlocks: [100n, 120n, 120n] }) });
  assert.deepEqual(verdicts(r2), ["ticket", "ticket", "ticket", "ticket"]);
  // A version whose first batch is not posted yet governs no sale, however late the sale.
  const ahead = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: hidden(), fromBatch: 3 }]);
  const r3 = read(stream, { event: ahead, seats: sold(sales, { versionBlocks: [100n, null] }) });
  assert.deepEqual(verdicts(r3), ["ticket", "ticket", "ticket", "ticket"]);
});

test("a version registered later never changes what an earlier read said of a sale", () => {
  // First read: one batch (block 100), one sale in block 105, one version. The sale is the ticket.
  const [s] = buy(105n, [3], A.a);
  const one = [batch(0, A.poster, [])];
  const first = read(one, { event: eventOf([{ terms: seated(), fromBatch: 0 }]), atBlock: 106n, seats: sold([s!.sale]) });
  assert.deepEqual([verdicts(first), first.settled, first.tickets.map((t) => t.slot)], [["ticket"], true, [3]]);
  // Then a version that is not valid is registered, with no batch posted since: its first batch does not exist.
  const broken = encodeTermsV2(seated({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 0 }] }));
  const changed = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: broken, fromBatch: 1 }]);
  const second = read(one, { event: changed, atBlock: 109n, seats: sold([s!.sale], { versionBlocks: [100n, null] }) });
  assert.deepEqual([verdicts(second), second.settled, second.tickets.map((t) => t.slot)], [["ticket"], true, [3]]);
  // A sale after the registration and before the next batch is still under the first version.
  const [s2] = buy(112n, [4], A.b);
  const third = read(one, { event: changed, atBlock: 113n, seats: sold([s!.sale, s2!.sale], { versionBlocks: [100n, null] }) });
  assert.deepEqual(verdicts(third), ["ticket", "ticket"]);
  // The next batch lands in block 120: the new version is in force for sales from that block on, and for neither
  // earlier one. It is not valid, so the sale of block 120 is judged under the first version too.
  const [s3] = buy(120n, [5], A.b);
  const two = [...one, batch(1, A.poster, [], T0, 120n)];
  const fourth = read(two, { event: changed, atBlock: 121n, seats: sold([s!.sale, s2!.sale, s3!.sale], { versionBlocks: [100n, 120n] }) });
  assert.deepEqual([verdicts(fourth), fourth.tickets.map((t) => t.slot)], [["ticket", "ticket", "ticket"], [3, 4, 5]]);
  // A valid version from batch 1 that sells class 1 by hidden claim does reach that sale, and only that one.
  const flipped = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: hidden(), fromBatch: 1 }]);
  const fifth = read(two, { event: flipped, atBlock: 121n, seats: sold([s!.sale, s2!.sale, s3!.sale], { versionBlocks: [100n, 120n] }) });
  assert.deepEqual(verdicts(fifth), ["ticket", "ticket", "not-seated"]);
});

test("a sale made before the event's first version stands at the event's start", () => {
  const stream = [batch(0, A.poster, []), batch(1, A.poster, []), batch(2, A.poster, [])];
  const [s] = buy(50n, [7], A.a);
  const late = eventOf([{ terms: seated(), fromBatch: 2 }]);
  const r = read(stream, { event: late, seats: sold([s!.sale], { versionBlocks: [120n] }) });
  assert.deepEqual([r.start, verdicts(r)], [2, ["ticket"]]);
  // A second version that starts with the event governs sales from the event's first batch (block 120) on; a sale
  // before that batch is under the first version.
  const two = eventOf([{ terms: seated(), fromBatch: 2 }, { terms: hidden(), fromBatch: 2 }]);
  const [s8] = buy(120n, [8], A.a);
  assert.deepEqual(verdicts(read(stream, { event: two, seats: sold([s!.sale, s8!.sale], { versionBlocks: [120n, 120n] }) })), ["ticket", "not-seated"]);
  // The buyer's own batches count from the event's start.
  const r2 = read(stream.slice(2), { event: late, count: 3, covered: [A.org, A.poster], seats: sold([s!.sale], { versionBlocks: [120n] }) });
  assert.deepEqual([r2.needPosters.map(toHex), r2.uncoveredFrom], [[toHex(A.a)], 2]);
  // With the event's start past the stream's end no sale has reached its place.
  const future = eventOf([{ terms: seated(), fromBatch: 5 }]);
  const r3 = read(stream, { event: future, seats: sold([s!.sale], { versionBlocks: [null] }) });
  assert.deepEqual([verdicts(r3), r3.tickets.length], [["not-read"], 0]);
});

test("a sale is judged under the last VALID version in force: an invalid one is passed over", () => {
  const broken = encodeTermsV2(seated({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 0 }] }));
  const event = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: broken, fromBatch: 1 }, { terms: seated(), fromBatch: 2 }]);
  // Batches 0, 1, 2 are in blocks 100, 110, 120: the broken version is the last in force for sales of blocks 110 to
  // 119, and the first version, valid, is in force for them too.
  const sales = [buy(109n, [3], A.a)[0]!.sale, buy(110n, [4], A.a)[0]!.sale, buy(119n, [5], A.a)[0]!.sale, buy(120n, [6], A.a)[0]!.sale];
  const stream = [batch(0, A.poster, []), batch(1, A.poster, []), batch(2, A.poster, [])];
  const r = read(stream, { event, seats: sold(sales, { versionBlocks: [100n, 110n, 120n] }) });
  assert.deepEqual(verdicts(r), ["ticket", "ticket", "ticket", "ticket"]);
  assert.deepEqual(r.tickets.map((t) => t.slot), [3, 4, 5, 6]);
  // Judged under the valid one, they are judged against its book.
  const r2 = read(stream, { event, seats: sold(sales, { versionBlocks: [100n, 110n, 120n], book: A.other }) });
  assert.deepEqual(verdicts(r2), ["other-book", "other-book", "other-book", "other-book"]);
  // With no valid version in force at all (the first is the broken one), a sale is no claim, for good; and the
  // invalid version's reason comes before any other: there is no book to compare.
  // (Given as terms, not bytes, so the registered root is the seated table's: the broken version fails on its witness.)
  const late = eventOf([{ terms: seated({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 0 }] }), fromBatch: 0 }, { terms: seated(), fromBatch: 1 }]);
  const r3 = read(stream, { event: late, seats: sold(sales, { versionBlocks: [100n, 110n] }) });
  assert.deepEqual([verdicts(r3), r3.tickets.map((t) => t.slot)], [["version-invalid", "ticket", "ticket", "ticket"], [4, 5, 6]]);
  const r4 = read(stream, { event: late, seats: sold(sales, { versionBlocks: [100n, 110n], book: A.other }) });
  assert.deepEqual(verdicts(r4), ["version-invalid", "other-book", "other-book", "other-book"]);
});

test("a sale in a class this reader does not read is no claim, and the class stays unread", () => {
  const unread = seated();
  unread.classes[0] = { ...unread.classes[0]!, payMode: 3 };
  const event = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: unread, fromBatch: 1 }, { terms: seated(), fromBatch: 2 }]);
  const sales = [buy(109n, [3], A.a)[0]!.sale, buy(115n, [4], A.a)[0]!.sale, buy(125n, [5], A.a)[0]!.sale];
  const stream = [batch(0, A.poster, []), batch(1, A.poster, []), batch(2, A.poster, [])];
  const r = read(stream, { event, seats: sold(sales, { versionBlocks: [100n, 110n, 120n] }) });
  assert.deepEqual(verdicts(r), ["ticket", "class-unsupported", "class-unsupported"]);
  assert.deepEqual(r.unsupportedClasses, [{ id: 1, from: 1 }]);
  assert.equal(r.tickets[0]!.unsupportedFrom, 1);
});

test("a sale at or past the place where the read stops is not read", () => {
  const stream = [batch(0, A.poster, []), batch(1, A.poster, [])];
  const sales = [buy(109n, [3], A.a)[0]!.sale, buy(110n, [4], A.a)[0]!.sale];
  // A version from a later format, from batch 1, which is in block 110.
  const later = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: encodeTermsV2({ ...seated(), schema: 3 }), fromBatch: 1 }]);
  const r = read(stream, { event: later, seats: sold(sales, { versionBlocks: [100n, 110n] }) });
  assert.deepEqual([verdicts(r), r.eventUnsupportedFrom], [["ticket", "not-read"], 1]);
  // A version with a claim key this reader does not hold.
  const rotated = claimKeyOf(EK, keccakString("rotated"));
  const other = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: seated({ claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), rotated.public) }), fromBatch: 1 }]);
  const r2 = read(stream, { event: other, seats: sold(sales, { versionBlocks: [100n, 110n] }) });
  assert.deepEqual([verdicts(r2), r2.claimKeyUnknownFrom, r2.settled], [["ticket", "not-read"], 1, false]);
  // The event's only version is one the reader cannot read: nothing is judged, whenever the sale was made.
  const never = eventOf([{ terms: seated({ claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), rotated.public) }), fromBatch: 1 }]);
  assert.deepEqual(verdicts(read(stream, { event: never, seats: sold(sales, { versionBlocks: [110n] }) })), ["not-read", "not-read"]);
  // A missing batch: sales of earlier blocks are judged, the rest wait.
  const three = [buy(105n, [3], A.a)[0]!.sale, buy(110n, [4], A.a)[0]!.sale, buy(111n, [5], A.a)[0]!.sale];
  const r3 = readSeats([batch(0, A.poster, []), withoutPayload(batch(1, A.poster, [])), batch(2, A.poster, [])], three);
  assert.deepEqual([verdicts(r3), r3.missingFrom, r3.settled], [["ticket", "not-read", "not-read"], 1, false]);
});

test("from its sale on a seat's ticket lives in the pool like any other", () => {
  const [s] = buy(95n, [7], A.a);
  const stream = [
    batch(0, A.poster, [moveSeat(s!, { n: 0, v: 0 }, A.b, K.a)]),
    batch(1, A.poster, [buildVoid(ctx, EK, s!.secret, 0, K.org)]),
    batch(2, A.poster, [buildReissue(ctx, EK, s!.secret, 1, { owner: A.c, ref: REF }, K.org)]),
    batch(3, A.c, [moveSeat(s!, { n: 2, v: 0 }, A.a, K.c)]),
  ];
  const r = readSeats(stream, [s!.sale]);
  assert.deepEqual(r.applied.map((x) => [x.batch, x.rule]), [[0, "move"], [1, "void"], [2, "reissue"], [3, "move"]]);
  assert.deepEqual(stateOf(r, 7), { n: 2, v: 1, status: "owned", owner: A.a, flags: 0 });
  assert.equal(r.tickets[0]!.lastTouch, 3);
  // A void seat is not sold again by a hidden claim.
  const c = claim(7, A.b, { signer: K.org });
  const r2 = readSeats([stream[0]!, stream[1]!, batch(2, A.poster, [c.entry])], [s!.sale]);
  assert.equal(stateOf(r2, 7)!.status, "void");
});

test("a reader that fetches by poster is told the buyer's key, from the batch after the last one before the sale", () => {
  const [s] = buy(105n, [7], A.a);
  const mine = batch(1, A.a, [moveSeat(s!, { n: 0, v: 0 }, A.b, K.a)]);
  const posters = [batch(0, A.poster, []), batch(2, A.poster, [])];
  const r = readSeats(posters, [s!.sale], { count: 3, covered: [A.org, A.poster] });
  assert.deepEqual([r.needPosters.map(toHex), r.uncoveredFrom, r.settled], [[toHex(A.a)], 1, false]);
  const r2 = readSeats([posters[0]!, mine, posters[1]!], [s!.sale], { count: 3, covered: [A.org, A.poster, A.a] });
  assert.deepEqual([toHex(stateOf(r2, 7)!.owner), r2.needPosters.map(toHex), r2.uncoveredFrom], [toHex(A.b), [toHex(A.b)], 2]);
  // A sale before every batch given: from the event's start.
  const first = buy(10n, [8], A.c)[0]!;
  assert.equal(readSeats(posters, [first.sale], { count: 3, covered: [A.org, A.poster] }).uncoveredFrom, 0);
  // A sale after every batch given: from the batch after the last.
  const lastOne = buy(900n, [9], A.c)[0]!;
  assert.equal(readSeats(posters, [lastOne.sale], { count: 3, covered: [A.org, A.poster] }).uncoveredFrom, 3);
});

test("an event with a seat-book class and no sales given: the read names the book and is not settled", () => {
  const r = read([batch(0, A.poster, [])], { event: SEATED() });
  assert.deepEqual([r.needSeatBook && toHex(r.needSeatBook), r.settled, r.sales], [toHex(BOOK), false, []]);
  // No seat-book class: nothing to ask for, even with a book named.
  const plain = read([batch(0, A.poster, [])], { event: eventOf([{ terms: hidden(), fromBatch: 0 }]) });
  assert.deepEqual([plain.needSeatBook, plain.settled], [null, true]);
  // Sales given: nothing more to ask, even when there are none.
  assert.deepEqual([readSeats([], [], { count: 0 }).needSeatBook, readSeats([], [], { count: 0 }).settled], [null, true]);
  // A seat-book class only in a version that is not valid, or one the read does not reach: not asked for.
  const broken = encodeTermsV2(seated({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 0 }] }));
  assert.equal(read([batch(0, A.poster, [])], { event: eventOf([{ terms: hidden(), fromBatch: 0 }, { terms: broken, fromBatch: 0 }]) }).needSeatBook, null);
  const past = eventOf([{ terms: hidden(), fromBatch: 0 }, { terms: encodeTermsV2({ ...hidden(), schema: 3 }), fromBatch: 1 }, { terms: seated(), fromBatch: 1 }]);
  assert.equal(read([batch(0, A.poster, []), batch(1, A.poster, [])], { event: past }).needSeatBook, null);
  // The version the read stops at is not reached either, valid as it is.
  const rotated = claimKeyOf(EK, keccakString("rotated"));
  const stops = eventOf([{ terms: hidden(), fromBatch: 0 }, { terms: seated({ claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), rotated.public) }), fromBatch: 1 }]);
  assert.equal(read([batch(0, A.poster, []), batch(1, A.poster, [])], { event: stops }).needSeatBook, null);
  // The first version with such a class is the one named, also when it is not the event's first.
  const second = eventOf([{ terms: hidden(), fromBatch: 0 }, { terms: seated(), fromBatch: 1 }]);
  assert.equal(toHex(read([batch(0, A.poster, []), batch(1, A.poster, [])], { event: second }).needSeatBook!), toHex(BOOK));
});

test("seat sales that are not what a seat book gives are refused", () => {
  const b0 = batch(0, A.poster, []);
  const b1 = batch(1, A.poster, []);
  const [s] = buy(105n, [7], A.a);
  const [t] = buy(105n, [8], A.a);
  const [u] = buy(106n, [3], A.a);
  const ok = (sales: Sale[], over: Partial<SeatSalesInput> & { atBlock?: bigint } = {}, batches: PosterBatch[] = [b0, b1]) => {
    const { atBlock, ...seatOver } = over;
    return readSeats(batches, sales, { seats: sold(sales, seatOver), ...(atBlock === undefined ? {} : { atBlock }) });
  };
  assert.deepEqual(verdicts(ok([s!.sale, t!.sale, u!.sale])), ["ticket", "ticket", "ticket"]);
  // The book's order: every sale from index 0, none left out or repeated; blocks never go back; a seat is sold once.
  assert.throws(() => ok([{ ...s!.sale, index: 1 }]), /from index 0/);
  assert.throws(() => ok([s!.sale, { ...t!.sale, index: 2 }]), /from index 0/);
  assert.throws(() => ok([s!.sale, { ...t!.sale, index: 0 }]), /from index 0/);
  assert.throws(() => ok([{ ...s!.sale, index: 1 }, { ...t!.sale, index: 0 }]), /from index 0/);
  assert.throws(() => ok([{ ...s!.sale, index: 0.5 }]), /from index 0/);
  assert.throws(() => ok([u!.sale, s!.sale]), /earlier block/);
  // Within a block the book's order need not be the seats' order: two purchases landed in it.
  assert.deepEqual(verdicts(ok([t!.sale, s!.sale])), ["ticket", "ticket"]);
  assert.throws(() => ok([s!.sale, s!.sale]), /sold twice/);
  assert.throws(() => ok([s!.sale, { ...u!.sale, slot: 7 }]), /sold twice/);
  // Nothing after the block the sales were read at.
  assert.throws(() => ok([s!.sale], { atBlock: 104n }, [b0]), /after atBlock/);
  assert.equal(ok([s!.sale], { atBlock: 105n }, [b0]).tickets.length, 1);
  assert.throws(() => ok([], { atBlock: 109n }), /after atBlock/);
  assert.equal(ok([], { atBlock: 110n }).tickets.length, 0);
  // Every field has its type's size.
  assert.throws(() => ok([{ ...s!.sale, slot: -1 }]), /uint32/);
  assert.throws(() => ok([{ ...s!.sale, slot: 2 ** 32 }]), /uint32/);
  assert.throws(() => ok([{ ...s!.sale, slot: 1.5 }]), /uint32/);
  assert.equal(verdicts(ok([{ ...s!.sale, slot: 2 ** 32 - 1 }]))[0], "no-class");
  assert.throws(() => ok([{ ...s!.sale, block: -1n }]), /block number/);
  assert.throws(() => ok([{ ...s!.sale, owner: A.a.slice(1) }]), /sale owner/);
  assert.throws(() => ok([{ ...s!.sale, ref: REF.slice(1) }]), /sale ref/);
  assert.throws(() => ok([{ ...s!.sale, keyPart: REF.slice(1) }]), /sale key part/);
  // Also for a sale that is dead before its key part would be opened.
  assert.throws(() => ok([{ ...s!.sale, slot: 2 ** 32 - 1, keyPart: REF.slice(1) }]), /sale key part/);
  assert.throws(() => ok([s!.sale], { book: BOOK.slice(1) }), /seat book/);
  assert.throws(() => ok([s!.sale], { atBlock: -1n }), /block number/);
  // Batches: a later batch is never in an earlier block; two may share one.
  assert.throws(() => read([batch(0, A.poster, [], T0, 200n), batch(1, A.poster, [], T0, 199n)]), /earlier block/);
  assert.equal(read([batch(0, A.poster, [], T0, 200n), batch(1, A.poster, [], T0, 200n)]).tickets.length, 0);
  assert.throws(() => read([{ ...b0, blockNumber: -1n }]), /block number/);
});

test("the block given for a version must be the block of its first batch", () => {
  const stream = [batch(0, A.poster, []), batch(1, A.poster, []), batch(2, A.poster, [])];
  const event = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: seated(), fromBatch: 2 }]);
  const run = (versionBlocks: (bigint | null)[], batches = stream, ev = event, count = batches.length) =>
    read(batches, { event: ev, count, covered: [], seats: sold([], { versionBlocks }) });
  assert.equal(run([100n, 120n]).tickets.length, 0);
  assert.throws(() => run([100n]), /one entry a version/);
  assert.throws(() => run([100n, 120n, 120n]), /one entry a version/);
  assert.throws(() => run([100n, null]), /version 1 needs the block/);
  assert.throws(() => run([null, 120n]), /version 0 needs the block/);
  assert.throws(() => run([100n, -1n]), /block number/);
  // Against the batches given: its first batch exactly, earlier ones not later, later ones not earlier.
  assert.throws(() => run([100n, 119n]), /does not fit batch 2/);
  assert.throws(() => run([100n, 121n]), /does not fit batch 2/);
  assert.throws(() => run([99n, 120n]), /does not fit batch 0/);
  assert.throws(() => run([101n, 120n]), /does not fit batch 0/);
  const gap = [stream[0]!, stream[1]!, batch(3, A.poster, [])]; // batch 2 not given; batches 1 and 3 are in blocks 110 and 130
  assert.equal(run([100n, 115n], gap, event, 4).tickets.length, 0, "any block between the two batches given");
  assert.equal(run([100n, 110n], gap, event, 4).tickets.length, 0);
  assert.equal(run([100n, 130n], gap, event, 4).tickets.length, 0);
  assert.throws(() => run([100n, 109n], gap, event, 4), /does not fit batch 1/);
  assert.throws(() => run([100n, 131n], gap, event, 4), /does not fit batch 3/);
  // In order, and not after the block read at.
  const three = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: seated(), fromBatch: 1 }, { terms: seated(), fromBatch: 2 }]);
  assert.equal(run([100n, 110n, 120n], stream, three).tickets.length, 0);
  assert.throws(() => read([], { event: three, count: 3, covered: [], seats: sold([], { versionBlocks: [100n, 120n, 110n] }) }), /out of order/);
  assert.throws(() => read([], { event: three, count: 3, covered: [], atBlock: 119n, seats: sold([], { versionBlocks: [100n, 110n, 120n] }) }), /after atBlock/);
  assert.equal(read([], { event: three, count: 3, covered: [], atBlock: 120n, seats: sold([], { versionBlocks: [100n, 110n, 120n] }) }).tickets.length, 0);
  // A version whose first batch is not posted yet has no block: at the stream's end exactly, and past it.
  const atEnd = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: seated(), fromBatch: 3 }]);
  assert.throws(() => run([100n, 130n], stream, atEnd), /must be null/);
  assert.equal(run([100n, null], stream, atEnd).tickets.length, 0);
  const ahead = eventOf([{ terms: seated(), fromBatch: 0 }, { terms: seated(), fromBatch: 4 }]);
  assert.throws(() => run([100n, 130n], stream, ahead), /must be null/);
  assert.equal(run([100n, null], stream, ahead).tickets.length, 0);
  // With no batch at all, no version has a block.
  assert.equal(read([], { event, count: 0, covered: [], seats: sold([], { versionBlocks: [null, null] }) }).tickets.length, 0);
  assert.throws(() => read([], { event, count: 0, covered: [], seats: sold([], { versionBlocks: [100n, null] }) }), /must be null/);
});
