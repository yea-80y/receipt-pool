// The door on schema 2: what a scanned code gets, for tickets made by a hidden claim and by a seat sale, under every
// way the device's read of the chain can be incomplete or behind the event.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_ENTRIES,
  CLAIM_KEY_X25519,
  CheckpointMismatch,
  DoorV2,
  MOVE_MODE,
  PAY_MODE,
  RETURN_ADDRESS,
  SCOPE,
  addressOf,
  buildBatch,
  buildDoorViewV2,
  buildMove,
  buildReissue,
  buildVoid,
  checkTicketV2,
  chunkAddress,
  claimKeyOf,
  classRoot,
  concat,
  emptyTermsV2,
  encodeTermsV2,
  encodeTicketQr,
  hiddenKeyPair,
  keccak256,
  keccakString,
  sealClaim,
  seatSecret,
  signDoorPass,
  signDoorPassLive,
  signPaid,
  signPromise,
  signRefuse,
  versionPin,
  type Bytes,
  type DoorPins,
  type DoorPolicy,
  type DoorSyncV2,
  type DoorViewV2,
  type EventSnapshot,
  type PosterBatch,
  type SeatSale,
  type SeatSalesInput,
  type SignedRefuse,
  type StreamContext,
  type TermsV2,
} from "../src/index.ts";

const ctx: StreamContext = { chainId: 84532n, pool: keccakString("pool").slice(12) };
const REGISTRY = keccakString("registry").slice(12);
const EK = keccakString("event");
const CLAIM = claimKeyOf(EK, keccakString("organiser secret"));
const N = 100;
const T0 = 1000n;
/** The device clock at every scan, unless a test says otherwise. */
const NOW = 1200n;

const key = (name: string) => keccakString("test key/" + name);
const K = {
  org: key("org"),
  org2: key("org2"),
  witness: key("witness"),
  payWitness: key("pay witness"),
  voider: key("voider"),
  reissuer: key("reissuer"),
  poster: key("poster"),
  a: key("a"),
  b: key("b"),
  c: key("c"),
  stranger: key("stranger"),
};
const A = Object.fromEntries(Object.entries(K).map(([n, k]) => [n, addressOf(k)])) as Record<keyof typeof K, Bytes>;
const REF = keccakString("ref");
const BOOK = addressOf(key("seat book"));

let counter = 0;
/** Deterministic bytes: the tests never depend on the machine's randomness. */
function bytes(n: number): Bytes {
  const out: Bytes[] = [];
  for (let got = 0; got < n; got += 32) out.push(keccak256(concat(keccakString("drbg/door"), new Uint8Array([counter >> 8, counter++ & 255]))));
  return concat(...out).slice(0, n);
}

/** Class 1, slots 0 to 49: hidden claims. Class 2, slots 50 to 69: seats, sold through the book. Slots 70+: no class. */
function terms(over: Partial<TermsV2> = {}): TermsV2 {
  return {
    ...emptyTermsV2(),
    classes: [
      { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 50 },
      { id: 2, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.SEAT_BOOK, firstSlot: 50, slotCount: 20 },
    ],
    transferCutoff: 5000n,
    witnesses: [
      { key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 50 },
      { key: A.payWitness, notAfter: 2000n, firstSlot: 50, slotCount: 20 },
    ],
    delegates: [
      { key: A.voider, scopes: SCOPE.VOID, notAfter: 3000n },
      { key: A.reissuer, scopes: SCOPE.REISSUE, notAfter: 3000n },
    ],
    posters: [{ kind: 0, key: A.poster }],
    claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), CLAIM.public),
    seatBook: BOOK,
    ...over,
  };
}

type Version = { terms: TermsV2 | Bytes; fromBatch: number };
function eventOf(versions: Version[] = [{ terms: terms(), fromBatch: 0 }], keys = [{ key: A.org, fromBatch: 0 }]): EventSnapshot {
  const table = terms().classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }));
  return {
    chainId: ctx.chainId,
    pool: ctx.pool,
    eventKey: EK,
    N,
    root: classRoot(EK, N, BOOK, table),
    cancelled: false,
    cancelledFromBatch: 0,
    versions: versions.map((v) => ({ terms: v.terms instanceof Uint8Array ? v.terms : encodeTermsV2(v.terms), fromBatch: v.fromBatch, time: 100n })),
    keys,
  };
}

interface Claim {
  entry: Bytes;
  secret: Bytes;
}
function claim(slot: number, owner: Bytes, claimPublic: Bytes = CLAIM.public): Claim {
  const k = hiddenKeyPair(bytes);
  const f = { eventKey: EK, slot, tag: k.hidden, flags: 0, owner, ref: REF };
  const sealed = sealClaim(ctx, claimPublic, k.secret, f, signPaid(ctx, K.witness, f));
  return { entry: sealed.entry, secret: sealed.ticketSecret };
}

/** Batch k lands alone in block 100 + 10k. */
const blockOf = (index: number) => BigInt(100 + 10 * index);
function batch(index: number, poster: Bytes, entries: Bytes[]): PosterBatch {
  const all: Bytes[] = Array.from({ length: BATCH_ENTRIES }, () => bytes(160));
  entries.forEach((e, k) => (all[1 + k] = e));
  const payload = buildBatch(all);
  return { index, root: chunkAddress(payload), poster, time: T0, blockNumber: blockOf(index), payload };
}

interface Bought {
  sale: Omit<SeatSale, "index">;
  secret: Bytes;
}
function buy(block: bigint, slot: number, owner: Bytes, over: Partial<SeatSale> = {}): Bought {
  const oneTime = claimKeyOf(bytes(32), bytes(32));
  return {
    sale: { slot, block, owner, ref: REF, keyPart: oneTime.public, ...over },
    secret: seatSecret(ctx, EK, BOOK, slot, oneTime.public, oneTime.secret, CLAIM.public)!,
  };
}
/** The book's sales as a sync hands them over. `versionBlocks`: the block of each version's first batch, once posted. */
function seatsOf(event: EventSnapshot, sales: Bought[], count: number, over: Partial<SeatSalesInput> = {}): SeatSalesInput {
  return {
    book: BOOK,
    versionBlocks: event.versions.map((v) => (v.fromBatch < count ? blockOf(v.fromBatch) : null)),
    sales: sales.map((s, k) => ({ index: k, ...s.sale })),
    ...over,
  };
}

function pinsOf(event: EventSnapshot, o: { versions?: number; keys?: number; extraVersion?: boolean } = {}): DoorPins {
  const versions = event.versions.slice(0, o.versions ?? event.versions.length).map(versionPin);
  if (o.extraVersion) versions.push(keccakString("a version the sync does not show"));
  return {
    chainId: ctx.chainId,
    pool: ctx.pool,
    registry: REGISTRY,
    eventKey: EK,
    account: A.org,
    N,
    root: event.root,
    versions,
    keys: event.keys.slice(0, o.keys ?? event.keys.length),
  };
}

interface Setup {
  event?: EventSnapshot;
  batches?: PosterBatch[];
  /** Sales to hand over; `null` = the book was not read. */
  sales?: Bought[] | null;
  seats?: Partial<SeatSalesInput>;
  covered?: Bytes[] | null;
  pins?: Parameters<typeof pinsOf>[1];
  sync?: Partial<DoorSyncV2>;
}
function viewOf(s: Setup = {}): DoorViewV2 {
  const event = s.event ?? eventOf();
  const batches = s.batches ?? [];
  const sync: DoorSyncV2 = {
    event,
    count: batches.length,
    atBlock: 10_000n,
    batches,
    covered: s.covered ?? null,
    seats: s.sales === null ? null : seatsOf(event, s.sales ?? [], s.sync?.count ?? batches.length, s.seats),
    syncTime: NOW - 10n,
    deviceTimeAtSync: NOW - 5n,
    latestBlockTime: NOW - 5n,
    ...s.sync,
  };
  return buildDoorViewV2(pinsOf(event, s.pins), sync, CLAIM.secret);
}

interface Code {
  /** A promise: who signed it, for which epoch, until when (default: well after NOW). */
  promise?: { by: Bytes; epoch?: number; expiresAt?: bigint };
  liveAt?: bigint;
  /** The key that signs the code, when it is not the named owner's. */
  signedBy?: Bytes;
  eventKey?: Bytes;
}
function qr(slot: number, ownerKey: Bytes, o: Code = {}): Bytes {
  const owner = addressOf(ownerKey);
  const signer = o.signedBy ?? ownerKey;
  const doorPassSig =
    o.liveAt !== undefined
      ? signDoorPassLive(ctx, signer, { eventKey: EK, slot, owner, at: o.liveAt })
      : signDoorPass(ctx, signer, { eventKey: EK, slot, owner });
  const p = o.promise;
  const promise = p
    ? (() => {
        const m = { eventKey: EK, slot, epoch: p.epoch ?? 0, owner, ref: REF, expiresAt: p.expiresAt ?? NOW + 600n };
        return { epoch: m.epoch, ref: REF, expiresAt: m.expiresAt, sig: signPromise(ctx, p.by, m) };
      })()
    : null;
  return encodeTicketQr({ eventKey: o.eventKey ?? EK, slot, owner, doorPassSig, promise, liveAt: o.liveAt ?? null });
}
const refuse = (slot: number, epoch: number, by: Bytes): SignedRefuse => {
  const message = { eventKey: EK, slot, epoch };
  return { message, sig: signRefuse(ctx, by, message) };
};

interface Scan {
  refusals?: SignedRefuse[];
  admitted?: number[];
  policy?: DoorPolicy;
  at?: bigint;
}
const scan = (view: DoorViewV2, code: Bytes, o: Scan = {}) =>
  checkTicketV2(view, code, { deviceTime: o.at ?? NOW, refusals: o.refusals ?? [], admitted: new Set(o.admitted ?? []), policy: o.policy });
/** The verdict as "result/reason". */
const says = (view: DoorViewV2, code: Bytes, o: Scan = {}) => {
  const v = scan(view, code, o);
  return `${v.result}/${v.reason}`;
};

test("a hidden claim on the chain admits its owner, once, and nobody else", () => {
  const c = claim(7, A.a);
  const view = viewOf({ batches: [batch(0, A.poster, [c.entry])] });
  assert.equal(says(view, qr(7, K.a)), "admit/on-chain");
  assert.equal(scan(view, qr(7, K.a)).slot, 7);
  assert.equal(says(view, qr(7, K.a), { admitted: [7] }), "refuse/already-in");
  // An admission is the slot's own: another slot's does not use it up.
  assert.equal(says(view, qr(7, K.a), { admitted: [8] }), "admit/on-chain");
  assert.equal(says(view, qr(7, K.b)), "refuse/another-owner");
  // A code naming the owner and signed by someone else.
  assert.equal(says(view, qr(7, K.a, { signedBy: K.b })), "refuse/bad-signature");
  assert.equal(says(view, qr(8, K.a)), "refuse/no-ticket");
  assert.equal(says(view, qr(N, K.a)), "refuse/no-ticket");
  assert.equal(says(view, qr(7, K.a, { eventKey: keccakString("another event") })), "refuse/other-event");
  assert.equal(says(view, new Uint8Array(10)), "refuse/unreadable");
  assert.equal(scan(view, new Uint8Array(10)).slot, null);

  const door = new DoorV2(view);
  assert.equal(door.scan(qr(7, K.a), NOW).result, "admit");
  assert.equal(door.scan(qr(7, K.a), NOW).reason, "already-in");
});

test("a cancelled event admits nobody", () => {
  const c = claim(7, A.a);
  const view = viewOf({ event: { ...eventOf(), cancelled: true }, batches: [batch(0, A.poster, [c.entry])] });
  assert.equal(says(view, qr(7, K.a)), "refuse/event-cancelled");
});

test("a seat the book sold admits its buyer, and the ticket then lives in the pool", () => {
  const s = buy(105n, 55, A.a);
  const b0 = batch(0, A.poster, []);
  const view = viewOf({ batches: [b0], sales: [s] });
  assert.equal(says(view, qr(55, K.a)), "admit/on-chain");
  assert.equal(says(view, qr(55, K.b)), "refuse/another-owner");
  assert.equal(says(view, qr(56, K.a)), "refuse/no-ticket");

  // Gifted on: the new owner gets in, the buyer no longer does.
  const gift = buildMove(ctx, EK, s.secret, { n: 0, v: 0 }, { newOwner: A.b, ref: REF }, K.a);
  const moved = viewOf({ batches: [b0, batch(1, A.poster, [gift])], sales: [s] });
  assert.equal(says(moved, qr(55, K.b)), "admit/on-chain");
  assert.equal(says(moved, qr(55, K.a)), "refuse/another-owner");

  // Voided by the organiser: no ticket. Reissued to C: C gets in.
  const voided = [b0, batch(1, A.poster, [buildVoid(ctx, EK, s.secret, 0, K.org)])];
  assert.equal(says(viewOf({ batches: voided, sales: [s] }), qr(55, K.a)), "refuse/no-ticket");
  const reissued = [...voided, batch(2, A.poster, [buildReissue(ctx, EK, s.secret, 1, { owner: A.c, ref: REF }, K.org)])];
  assert.equal(says(viewOf({ batches: reissued, sales: [s] }), qr(55, K.c)), "admit/on-chain");
  assert.equal(says(viewOf({ batches: reissued, sales: [s] }), qr(55, K.a)), "refuse/another-owner");
});

test("a promise admits for an unclaimed slot when its signer could make the claim", () => {
  const view = viewOf({ batches: [batch(0, A.poster, [])] });
  const by = (signer: Bytes, slot = 7, o: Partial<NonNullable<Code["promise"]>> = {}) => says(view, qr(slot, K.a, { promise: { by: signer, ...o } }));
  assert.equal(by(K.witness), "admit/by-promise");
  assert.equal(by(K.org), "admit/by-promise");
  assert.equal(scan(view, qr(7, K.a, { promise: { by: K.witness } }), { admitted: [7] }).reason, "already-in");
  // Not a signer of first claims: a stranger, a delegate, the seats' witness (its range does not hold slot 7).
  for (const k of [K.stranger, K.voider, K.reissuer, K.payWitness]) assert.equal(by(k), "refuse/no-ticket");
  // The witness's range is slots 0 to 49, and its time ends at 2000.
  assert.equal(by(K.witness, 0), "admit/by-promise");
  assert.equal(by(K.witness, 49), "admit/by-promise");
  assert.equal(by(K.witness, 50), "refuse/no-ticket"); // the first slot past its range
  assert.equal(by(K.witness, 70), "refuse/no-ticket"); // no class holds slot 70
  assert.equal(says(view, qr(7, K.a, { promise: { by: K.witness, expiresAt: 3000n } }), { at: 2000n }), "admit/by-promise");
  assert.equal(says(view, qr(7, K.a, { promise: { by: K.witness, expiresAt: 3000n } }), { at: 2001n }), "refuse/no-ticket");
  // The promise's own time.
  assert.equal(by(K.witness, 7, { expiresAt: NOW }), "admit/by-promise");
  assert.equal(by(K.witness, 7, { expiresAt: NOW - 1n }), "refuse/no-ticket");
  // A promise of a reissue (epoch 1) does not fill a slot that was never claimed.
  assert.equal(by(K.org, 7, { epoch: 1 }), "refuse/no-ticket");
  // A promise that does not recover to a signer at all.
  const broken = qr(7, K.a, { promise: { by: K.witness } });
  broken.fill(0xff, broken.length - 65);
  assert.equal(says(view, broken), "refuse/bad-signature");
});

test("a promise for a seat: only the seats' witness can stand for a sale the book has not shown yet", () => {
  const view = viewOf({ batches: [batch(0, A.poster, [])] });
  const by = (signer: Bytes, slot = 55, epoch = 0) => says(view, qr(slot, K.a, { promise: { by: signer, epoch } }));
  assert.equal(by(K.payWitness), "admit/by-promise");
  assert.equal(by(K.payWitness, 50), "admit/by-promise");
  assert.equal(by(K.payWitness, 69), "admit/by-promise");
  assert.equal(by(K.payWitness, 49), "refuse/no-ticket");
  assert.equal(by(K.witness), "refuse/no-ticket");
  // The account's own key cannot sell a seat in the book, so its promise of a first sale could never land.
  assert.equal(by(K.org), "refuse/no-ticket");
});

test("a promise of a reissue admits after a void or a return, by the key or a reissue delegate", () => {
  const s = buy(105n, 55, A.a);
  const c = claim(7, A.a);
  const batches = [
    batch(0, A.poster, [c.entry]),
    batch(1, A.poster, [buildVoid(ctx, EK, s.secret, 0, K.org), buildMove(ctx, EK, c.secret, { n: 0, v: 0 }, { newOwner: RETURN_ADDRESS, ref: REF }, K.a)]),
  ];
  const view = viewOf({ batches, sales: [s] });
  // The void took the seat to epoch 1; the return left slot 7 at epoch 0. A reissue is the epoch after.
  for (const [slot, next] of [[55, 2], [7, 1]] as const) {
    const by = (signer: Bytes, epoch: number = next) => says(view, qr(slot, K.b, { promise: { by: signer, epoch } }));
    assert.equal(by(K.org), "admit/by-promise", `slot ${slot}`);
    assert.equal(by(K.reissuer), "admit/by-promise");
    // Not reissuers: the void delegate, the witnesses.
    for (const k of [K.voider, K.witness, K.payWitness]) assert.equal(by(k), "refuse/no-ticket");
    // The epoch is the next one, no other.
    assert.equal(by(K.org, next - 1), "refuse/no-ticket");
    assert.equal(by(K.org, next + 1), "refuse/no-ticket");
    // The delegate's time ends at 3000.
    assert.equal(says(view, qr(slot, K.b, { promise: { by: K.reissuer, epoch: next, expiresAt: 9000n } }), { at: 3000n }), "admit/by-promise");
    assert.equal(says(view, qr(slot, K.b, { promise: { by: K.reissuer, epoch: next, expiresAt: 9000n } }), { at: 3001n }), "refuse/no-ticket");
    // Without a promise there is no ticket.
    assert.equal(says(view, qr(slot, K.a)), "refuse/no-ticket");
  }
});

test("a seat the book sold in a way that is no ticket stays no ticket, promise or not", () => {
  // The owner is the return address: the sale is recorded, the slot stays unclaimed, and the book sells a seat once.
  const dead = buy(105n, 55, RETURN_ADDRESS);
  const view = viewOf({ batches: [batch(0, A.poster, [])], sales: [dead] });
  assert.deepEqual(view.read.sales.map((x) => x.verdict), ["bad-owner"]);
  assert.equal(says(view, qr(55, K.a)), "refuse/no-ticket");
  assert.equal(says(view, qr(55, K.a, { promise: { by: K.payWitness } })), "refuse/no-ticket");
  // The seat beside it is untouched.
  assert.equal(says(view, qr(56, K.a, { promise: { by: K.payWitness } })), "admit/by-promise");
});

test("without the seat book's sales no seat can be confirmed; other tickets are unaffected", () => {
  const c = claim(7, A.a);
  const s = buy(105n, 55, A.a);
  const batches = [batch(0, A.poster, [c.entry])];
  for (const view of [
    viewOf({ batches, sales: null }),
    // Another book's sales say nothing about this one's, also when that list is empty.
    viewOf({ batches, sales: [s], seats: { book: A.stranger } }),
    viewOf({ batches, sales: [], seats: { book: A.stranger } }),
  ]) {
    assert.equal(says(view, qr(55, K.a)), "cannot-confirm/unverified");
    assert.equal(says(view, qr(55, K.a, { promise: { by: K.payWitness } })), "cannot-confirm/unverified");
    assert.equal(says(view, qr(69, K.a)), "cannot-confirm/unverified");
    assert.equal(says(view, qr(7, K.a)), "admit/on-chain");
    assert.equal(says(view, qr(8, K.a)), "refuse/no-ticket");
    assert.equal(says(view, qr(70, K.a)), "refuse/no-ticket");
  }
  // Another book's record of a slot is not this event's: it takes nothing from a promise for that slot.
  const stray = viewOf({ batches, sales: [buy(105n, 9, A.c)], seats: { book: A.stranger } });
  assert.deepEqual(stray.read.sales.map((x) => x.verdict), ["other-book"]);
  assert.equal(says(stray, qr(9, K.a, { promise: { by: K.witness } })), "admit/by-promise");
  assert.equal(says(viewOf({ batches, sales: [s] }), qr(55, K.a)), "admit/on-chain");
});

test("a batch that counts and is missing leaves every slot open", () => {
  const c = claim(7, A.a);
  const s = buy(95n, 55, A.a);
  const b1 = batch(1, A.poster, []);
  const view = viewOf({ batches: [batch(0, A.poster, [c.entry]), { ...b1, payload: null }], sales: [s] });
  assert.equal(view.read.missingFrom, 1);
  for (const code of [qr(7, K.a), qr(55, K.a), qr(8, K.a), qr(8, K.a, { promise: { by: K.witness } })]) {
    assert.equal(says(view, code), "cannot-confirm/unverified");
  }
  // Grey is only ever shown for a code its named key signed.
  assert.equal(says(view, qr(7, K.a, { signedBy: K.b })), "refuse/bad-signature");
});

test("a key whose batches were not fetched leaves open the tickets it owns, or every slot if it can post claims", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.b);
  const batches = [batch(0, A.poster, [c.entry, d.entry])];
  // B's own batches were not fetched: B may have moved its ticket on.
  const partly = viewOf({ batches, covered: [A.org, A.poster, A.a] });
  assert.deepEqual(partly.read.needPosters.map((k) => keccak256(k)), [keccak256(A.b)]);
  assert.equal(says(partly, qr(8, K.b)), "cannot-confirm/unverified");
  assert.equal(says(partly, qr(7, K.a)), "admit/on-chain");
  assert.equal(says(partly, qr(9, K.a)), "refuse/no-ticket");
  assert.equal(says(viewOf({ batches, covered: [A.org, A.poster, A.a, A.b] }), qr(8, K.b)), "admit/on-chain");
  // The poster's batches were not fetched: any slot may have a claim there. The same for the account's key.
  for (const covered of [[A.org], [A.poster]]) {
    const none = viewOf({ batches: covered.length && covered[0] === A.poster ? batches : [], sync: { count: 1 }, covered });
    assert.equal(says(none, qr(7, K.a)), "cannot-confirm/unverified");
    assert.equal(says(none, qr(9, K.a, { promise: { by: K.witness } })), "cannot-confirm/unverified");
  }
});

test("a version whose claim key the device does not hold leaves every slot open", () => {
  const c = claim(7, A.a);
  const rotated = claimKeyOf(EK, keccakString("rotated"));
  const event = eventOf([
    { terms: terms(), fromBatch: 0 },
    { terms: terms({ claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), rotated.public) }), fromBatch: 1 },
  ]);
  const view = viewOf({ event, batches: [batch(0, A.poster, [c.entry]), batch(1, A.poster, [])] });
  assert.equal(view.read.claimKeyUnknownFrom, 1);
  assert.equal(says(view, qr(7, K.a)), "cannot-confirm/unverified");
  assert.equal(says(view, qr(8, K.a)), "cannot-confirm/unverified");
});

test("a form this reader does not read is never no ticket: the whole event, or one class", () => {
  const c = claim(7, A.a);
  const s = buy(95n, 55, A.a);
  const batches = [batch(0, A.poster, [c.entry]), batch(1, A.poster, [])];
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: encodeTermsV2({ ...terms(), schema: 3 }), fromBatch: 1 }]);
  const all = viewOf({ event, batches, sales: [s] });
  for (const code of [qr(7, K.a), qr(55, K.a), qr(8, K.a), qr(70, K.a)]) assert.equal(says(all, code), "cannot-confirm/unsupported");

  // Class 1 gets a pay mode this reader does not read: its slots grey, the seats do not.
  const t = terms();
  t.classes[0] = { ...t.classes[0]!, payMode: 3 };
  const one = viewOf({ event: eventOf([{ terms: terms(), fromBatch: 0 }, { terms: t, fromBatch: 1 }]), batches, sales: [s] });
  assert.equal(says(one, qr(7, K.a)), "cannot-confirm/unsupported");
  assert.equal(says(one, qr(8, K.a)), "cannot-confirm/unsupported");
  assert.equal(says(one, qr(55, K.a)), "admit/on-chain");
  assert.equal(says(one, qr(70, K.a)), "refuse/no-ticket");

  // The same when the pass does not pin that version: unsupported is said as unsupported, not as a changed event.
  const unpinnedAll = viewOf({ event, batches, sales: [s], pins: { versions: 1 } });
  assert.equal(unpinnedAll.slot(7).kind, "state");
  assert.equal(says(unpinnedAll, qr(7, K.a)), "cannot-confirm/unsupported");
  assert.equal(says(unpinnedAll, qr(55, K.a)), "cannot-confirm/unsupported");
});

test("a refusal counts by the key, a void delegate, or the promise's own signer", () => {
  const c = claim(7, A.a);
  const view = viewOf({ batches: [batch(0, A.poster, [c.entry])] });
  const withRefusal = (r: SignedRefuse, code = qr(7, K.a), at = NOW) => says(view, code, { refusals: [r], at });
  assert.equal(withRefusal(refuse(7, 0, K.org)), "refuse/refused-by-organiser");
  assert.equal(withRefusal(refuse(7, 0, K.voider)), "refuse/refused-by-organiser");
  // Not refusers: a reissue delegate, a witness, a stranger. Another slot's or another epoch's refusal is not this one's.
  for (const k of [K.reissuer, K.witness, K.stranger]) assert.equal(withRefusal(refuse(7, 0, k)), "admit/on-chain");
  assert.equal(withRefusal(refuse(8, 0, K.org)), "admit/on-chain");
  assert.equal(withRefusal(refuse(7, 1, K.org)), "admit/on-chain");
  // Nor is the key's refusal of the same slot of another event.
  const elsewhere = { eventKey: keccakString("another event"), slot: 7, epoch: 0 };
  assert.equal(withRefusal({ message: elsewhere, sig: signRefuse(ctx, K.org, elsewhere) }), "admit/on-chain");
  // A promise's signer takes back that promise, not the ticket's present epoch: a code that also carries a
  // reissue delegate's promise of epoch 1 is not refused at epoch 0 by that delegate.
  assert.equal(withRefusal(refuse(7, 0, K.reissuer), qr(7, K.a, { promise: { by: K.reissuer, epoch: 1 } })), "admit/on-chain");
  // The delegate's time ends at 3000.
  assert.equal(withRefusal(refuse(7, 0, K.voider), qr(7, K.a), 3000n), "refuse/refused-by-organiser");
  assert.equal(withRefusal(refuse(7, 0, K.voider), qr(7, K.a), 3001n), "admit/on-chain");
  // A witness takes back its own promise, and only its own.
  const promised = qr(9, K.a, { promise: { by: K.witness } });
  assert.equal(withRefusal(refuse(9, 0, K.witness), promised), "refuse/refused-by-organiser");
  assert.equal(withRefusal(refuse(9, 0, K.payWitness), promised), "admit/by-promise");
  assert.equal(withRefusal(refuse(9, 1, K.witness), promised), "admit/by-promise");
});

test("a change the pass does not pin never admits by itself and greys what it could change", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.b);
  // Version 1 (not pinned, in force from batch 1) drops the witness: under it no promise by the witness holds.
  const event = eventOf([
    { terms: terms(), fromBatch: 0 },
    { terms: terms({ witnesses: [{ key: A.payWitness, notAfter: 2000n, firstSlot: 50, slotCount: 20 }] }), fromBatch: 1 },
  ]);
  const view = viewOf({ event, batches: [batch(0, A.poster, [c.entry]), batch(1, A.org, [d.entry])], pins: { versions: 1 } });
  assert.equal(view.unpinnedFrom, 1);
  assert.equal(scan(view, qr(7, K.a)).eventChanged, true);
  // Claimed before the change and not touched since: admitted.
  assert.equal(says(view, qr(7, K.a)), "admit/on-chain");
  // A promise that holds under the pinned terms and not under the shown ones: grey, never green.
  assert.equal(says(view, qr(9, K.a, { promise: { by: K.witness } })), "cannot-confirm/event-changed");
  // One that fails under both is refused.
  assert.equal(says(view, qr(9, K.a, { promise: { by: K.stranger } })), "refuse/no-ticket");
  assert.equal(says(view, qr(9, K.a)), "refuse/no-ticket");
  // With the change accepted the same codes get the shown terms' answer.
  const accepted = viewOf({ event, batches: [batch(0, A.poster, [c.entry])], sync: { count: 1 } });
  assert.equal(says(accepted, qr(9, K.a, { promise: { by: K.witness } })), "refuse/no-ticket");
});

test("a slot touched at or after an unpinned change is grey, whoever shows its code", () => {
  const c = claim(7, A.a);
  const d = claim(8, A.b);
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: terms({ transferCutoff: 6000n }), fromBatch: 1 }]);
  const gift = buildMove(ctx, EK, c.secret, { n: 0, v: 0 }, { newOwner: A.c, ref: REF }, K.a);
  const view = viewOf({ event, batches: [batch(0, A.poster, [c.entry]), batch(1, A.poster, [gift, d.entry])], pins: { versions: 1 } });
  assert.equal(says(view, qr(7, K.c)), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(7, K.a)), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(8, K.b)), "cannot-confirm/event-changed");
  // A refusal that counts still refuses.
  assert.equal(says(view, qr(7, K.c), { refusals: [refuse(7, 0, K.org)] }), "refuse/refused-by-organiser");
  assert.equal(says(view, qr(7, K.a, { promise: { by: K.witness } }), { refusals: [refuse(7, 0, K.witness)] }), "refuse/refused-by-organiser");
});

test("a sold seat is grey exactly when the unpinned change reads its sale differently", () => {
  // Version 1 (not pinned) turns the seats into a class of hidden claims: a sale placed under it is no ticket.
  const t = terms();
  t.classes[1] = { ...t.classes[1]!, payMode: PAY_MODE.HIDDEN_CLAIM };
  const event = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: t, fromBatch: 1 }]);
  const batches = [batch(0, A.poster, []), batch(1, A.poster, [])];
  const before = buy(105n, 55, A.a); // before batch 1's block (110): the first version governs it
  const after = buy(115n, 56, A.b); // after batch 1's block: version 1 does
  const view = viewOf({ event, batches, sales: [before, after], pins: { versions: 1 } });
  assert.deepEqual(view.read.sales.map((x) => x.verdict), ["ticket", "ticket"]);
  assert.deepEqual(view.snapshot.read.sales.map((x) => x.verdict), ["ticket", "not-seated"]);
  assert.equal(says(view, qr(55, K.a)), "admit/on-chain");
  assert.equal(says(view, qr(56, K.b)), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(56, K.a)), "cannot-confirm/event-changed");
  // An unsold seat, promised: the pinned terms hold the promise, the shown ones hold it too (the witness is still
  // listed for the range), and either way it is grey.
  assert.equal(says(view, qr(57, K.c, { promise: { by: K.payWitness } })), "cannot-confirm/event-changed");
});

test("a pass that pins more than the sync shows greys every ticket and every promise", () => {
  const c = claim(7, A.a);
  const s = buy(105n, 55, A.b);
  const view = viewOf({ batches: [batch(0, A.poster, [c.entry])], sales: [s], pins: { extraVersion: true } });
  assert.equal(view.hidden, true);
  assert.equal(view.unpinnedFrom, 0);
  assert.equal(says(view, qr(7, K.a)), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(55, K.b)), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(9, K.a, { promise: { by: K.witness } })), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(9, K.a, { promise: { by: K.stranger } })), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(9, K.a)), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(7, K.b)), "cannot-confirm/event-changed");
  assert.equal(scan(view, qr(7, K.a)).listNotFinal, true);
  // A slot the event does not have is no ticket whatever the pass knows: no version can add slots.
  assert.equal(says(view, qr(N, K.a)), "refuse/no-ticket");
  // The list cannot be called final either, however late the sync: the hidden version may move the cut-off.
  const late = viewOf({ batches: [batch(0, A.poster, [c.entry])], pins: { extraVersion: true }, sync: { syncTime: 9000n, deviceTimeAtSync: 9000n } });
  assert.equal(scan(late, qr(7, K.a)).listNotFinal, true);
  assert.equal(scan(viewOf({ batches: [batch(0, A.poster, [c.entry])], sync: { syncTime: 9000n, deviceTimeAtSync: 9000n } }), qr(7, K.a)).listNotFinal, false);
});

test("a sale the read was handed and did not judge leaves that seat open", () => {
  // The terms are registered at stream count 1 and the sync shows no batch: the read judges nothing yet.
  const event = eventOf([{ terms: terms(), fromBatch: 1 }]);
  const s = buy(95n, 55, A.a);
  const view = viewOf({ event, sales: [s], seats: { versionBlocks: [null] } });
  assert.deepEqual(view.read.sales.map((x) => x.verdict), ["not-read"]);
  assert.equal(says(view, qr(55, K.a)), "cannot-confirm/unverified");
  assert.equal(says(view, qr(56, K.a)), "refuse/no-ticket");
});

test("a key the pass does not pin: its refusal greys, its promise greys, neither decides", () => {
  const c = claim(7, A.a);
  const event = eventOf([{ terms: terms(), fromBatch: 0 }], [{ key: A.org, fromBatch: 0 }, { key: A.org2, fromBatch: 1 }]);
  const view = viewOf({ event, batches: [batch(0, A.poster, [c.entry])], pins: { keys: 1 } });
  assert.equal(view.unpinnedFrom, 1);
  assert.equal(says(view, qr(7, K.a)), "admit/on-chain");
  assert.equal(says(view, qr(7, K.a), { refusals: [refuse(7, 0, K.org2)] }), "cannot-confirm/event-changed");
  assert.equal(says(view, qr(7, K.a), { refusals: [refuse(7, 0, K.org)] }), "refuse/refused-by-organiser");
  assert.equal(says(view, qr(9, K.a, { promise: { by: K.org2 } })), "cannot-confirm/event-changed");
  // A key the pass pins and the sync does not show yet is the organiser's accepted key.
  const ahead = viewOf({ batches: [batch(0, A.poster, [c.entry])] });
  const pinsAhead = { ...ahead.pins, keys: [...ahead.pins.keys, { key: A.org2, fromBatch: 5 }] };
  const sync: DoorSyncV2 = { event: eventOf(), count: 1, atBlock: 10_000n, batches: [batch(0, A.poster, [c.entry])], covered: null, seats: seatsOf(eventOf(), [], 1), syncTime: NOW, deviceTimeAtSync: NOW, latestBlockTime: null };
  const v2 = buildDoorViewV2(pinsAhead, sync, CLAIM.secret);
  assert.equal(v2.hidden, true);
  assert.equal(says(v2, qr(9, K.a), { refusals: [] }), "cannot-confirm/event-changed");
  assert.equal(says(v2, qr(9, K.a, { promise: { by: K.org2 } }), { refusals: [refuse(9, 0, K.org2)] }), "refuse/refused-by-organiser");
  // Its refusal of a ticket on the chain counts, as the accepted key's; the key before it no longer refuses.
  assert.equal(says(v2, qr(7, K.a), { refusals: [refuse(7, 0, K.org2)] }), "refuse/refused-by-organiser");
  assert.equal(says(v2, qr(7, K.a), { refusals: [refuse(7, 0, K.org)] }), "cannot-confirm/event-changed");
  // A pin is the key AND the batch it holds from: the same key pinned from another batch is not the chain's entry.
  const other = buildDoorViewV2({ ...ahead.pins, keys: [{ key: A.org, fromBatch: 3 }] }, sync, CLAIM.secret);
  assert.deepEqual([other.hidden, other.unpinnedFrom], [true, 0]);
  assert.deepEqual([ahead.hidden, ahead.unpinnedFrom], [false, null]);
});

test("live codes: required ones hold back green and grey, never a refusal", () => {
  const c = claim(7, A.a);
  const ok = viewOf({ batches: [batch(0, A.poster, [c.entry])] });
  const live: DoorPolicy = { liveOnly: true, liveTolerance: 90n };
  assert.equal(says(ok, qr(7, K.a), { policy: live }), "retry/live-code-needed");
  assert.equal(says(ok, qr(7, K.a, { liveAt: NOW }), { policy: live }), "admit/on-chain");
  assert.equal(says(ok, qr(7, K.a, { liveAt: NOW - 90n }), { policy: live }), "admit/on-chain");
  assert.equal(says(ok, qr(7, K.a, { liveAt: NOW + 90n }), { policy: live }), "admit/on-chain");
  assert.equal(says(ok, qr(7, K.a, { liveAt: NOW - 91n }), { policy: live }), "retry/code-out-of-date");
  assert.equal(says(ok, qr(7, K.a, { liveAt: NOW + 91n }), { policy: live }), "retry/code-out-of-date");
  assert.equal(scan(ok, qr(7, K.a, { liveAt: NOW - 91n }), { policy: live }).liveSkew, -91n);
  assert.equal(scan(ok, qr(7, K.a)).liveSkew, null);
  // Not required: an old live code proves no less than a static one.
  assert.equal(says(ok, qr(7, K.a, { liveAt: NOW - 1000n })), "admit/on-chain");
  // A refusal stays a refusal; grey is held back like green.
  assert.equal(says(ok, qr(7, K.b), { policy: live }), "refuse/another-owner");
  assert.equal(says(ok, qr(7, K.a), { policy: live, refusals: [refuse(7, 0, K.org)] }), "refuse/refused-by-organiser");
  const grey = viewOf({ batches: [batch(0, A.poster, [c.entry])], sales: null });
  assert.equal(says(grey, qr(55, K.a), { policy: live }), "retry/live-code-needed");
  // A live signature with its time taken off, or a static one with a time put on, is another signature.
  const liveCode = qr(7, K.a, { liveAt: NOW });
  const asStatic = encodeTicketQr({ eventKey: EK, slot: 7, owner: A.a, doorPassSig: signDoorPassLive(ctx, K.a, { eventKey: EK, slot: 7, owner: A.a, at: NOW }) });
  assert.equal(says(ok, asStatic), "refuse/bad-signature");
  assert.equal(says(ok, liveCode), "admit/on-chain");
});

test("the notes a verdict carries: a list that is not final, a stale sync, the device clock", () => {
  const c = claim(7, A.a);
  const batches = [batch(0, A.poster, [c.entry])];
  const note = (sync: Partial<DoorSyncV2>, at = NOW) => scan(viewOf({ batches, sync }), qr(7, K.a), { at });
  // The cut-off is 5000: a sync before or at it cannot be the final list.
  assert.equal(note({ syncTime: 5000n, deviceTimeAtSync: 5000n }).listNotFinal, true);
  assert.equal(note({ syncTime: 5001n, deviceTimeAtSync: 5001n }).listNotFinal, false);
  assert.equal(note({ syncTime: NOW - 1800n, deviceTimeAtSync: NOW }).syncStale, false);
  assert.equal(note({ syncTime: NOW - 1801n, deviceTimeAtSync: NOW }).syncStale, true);
  assert.equal(note({ deviceTimeAtSync: NOW - 40n }).syncAge, 40n);
  assert.equal(note({ latestBlockTime: null }).clockWarning, null);
  assert.equal(note({ deviceTimeAtSync: NOW, latestBlockTime: NOW - 30n }).clockWarning, false);
  assert.equal(note({ deviceTimeAtSync: NOW, latestBlockTime: NOW - 31n }).clockWarning, true);
  assert.equal(note({ deviceTimeAtSync: NOW, latestBlockTime: NOW + 31n }).clockWarning, true);
  assert.equal(note({}).eventChanged, false);
  // Terms in force that are not valid give no cut-off: the list cannot be called final.
  const outside = terms({ witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 90, slotCount: 20 }] });
  const broken = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: outside, fromBatch: 1 }]);
  assert.equal(viewOf({ event: broken, batches }).terms, null);
  const v = scan(viewOf({ event: broken, batches, sync: { syncTime: 9000n, deviceTimeAtSync: 9000n } }), qr(7, K.a));
  assert.equal(v.listNotFinal, true);
  assert.equal(`${v.result}/${v.reason}`, "admit/on-chain");
  // Under a change the pass does not pin, the later cut-off of the two views decides; shown terms that are not
  // valid give none.
  const at = (event: EventSnapshot, syncTime: bigint) =>
    scan(viewOf({ event, batches, pins: { versions: 1 }, sync: { syncTime, deviceTimeAtSync: syncTime } }), qr(7, K.a)).listNotFinal;
  const laterCutoff = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: terms({ transferCutoff: 6000n }), fromBatch: 1 }]);
  assert.deepEqual([at(laterCutoff, 5500n), at(laterCutoff, 6000n), at(laterCutoff, 6001n)], [true, true, false]);
  const earlierCutoff = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: terms({ transferCutoff: 4000n }), fromBatch: 1 }]);
  assert.deepEqual([at(earlierCutoff, 4500n), at(earlierCutoff, 5001n)], [true, false]);
  assert.equal(at(broken, 9000n), true);
});

test("a chain that rewrote what the checkpoint showed is reported, also once the pass pins everything shown", () => {
  // A case found in review. At the checkpoint: one batch (count 1); version 0, and version 1 registered at count 1. The
  // pass pins version 0 only, so the checkpoint holds two states: pinned (version 0) and shown (versions 0 and 1).
  const syncOf = (event: EventSnapshot, batches: PosterBatch[], atBlock: bigint): DoorSyncV2 => ({
    event,
    count: 1,
    atBlock,
    batches,
    covered: null,
    seats: seatsOf(event, [], 1),
    syncTime: NOW - 10n,
    deviceTimeAtSync: NOW - 5n,
    latestBlockTime: NOW - 5n,
  });
  const b0 = batch(0, A.poster, []);
  const first = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: terms({ transferCutoff: 6000n }), fromBatch: 1 }]);
  const view1 = buildDoorViewV2(pinsOf(first, { versions: 1 }), syncOf(first, [b0], 500n), CLAIM.secret);
  assert.ok(view1.read.resume !== null && view1.snapshot.read.resume !== null);
  const from = { pinned: view1.read.resume!, shown: view1.snapshot.read.resume! };
  assert.deepEqual([from.pinned.versions.length, from.shown.versions.length], [1, 2]);

  // Later the chain shows ANOTHER version 1 (same fromBatch, other terms): finalised history the device was shown.
  const other = eventOf([{ terms: terms(), fromBatch: 0 }, { terms: terms({ transferCutoff: 7000n }), fromBatch: 1 }]);
  const contradicted = (e: unknown) => e instanceof CheckpointMismatch && /version 1 differs from the one it holds/.test(e.message);
  // The pass still pins version 0 only: the read of everything shown resumes from the shown state and says so.
  assert.throws(() => buildDoorViewV2(pinsOf(other, { versions: 1 }), syncOf(other, [], 600n), CLAIM.secret, from), contradicted);
  // The pass pins both now (the organiser accepted what the chain shows): the pinned read is the read of everything
  // shown, and it resumes from the shown state too, never from the pinned state, which fits these pins as well.
  assert.throws(() => buildDoorViewV2(pinsOf(other), syncOf(other, [], 600n), CLAIM.secret, from), contradicted);

  // On the chain the device was shown, pinning both reads on from the shown state and gives what a read from the
  // start gives.
  const resumed = buildDoorViewV2(pinsOf(first), syncOf(first, [], 600n), CLAIM.secret, from);
  const fresh = buildDoorViewV2(pinsOf(first), syncOf(first, [b0], 600n), CLAIM.secret);
  assert.deepEqual([resumed.read.from, fresh.read.from], [1, 0]);
  assert.deepEqual(resumed.read.resume, fresh.read.resume);
  assert.deepEqual([resumed.unpinnedFrom, resumed.hidden], [null, false]);
});

test("a view is built only for the pinned event, from a version the pass pins", () => {
  const event = eventOf();
  const sync = (e: EventSnapshot): DoorSyncV2 => ({ event: e, count: 0, atBlock: 10_000n, batches: [], covered: null, seats: seatsOf(e, [], 0), syncTime: NOW, deviceTimeAtSync: NOW, latestBlockTime: null });
  const pins = pinsOf(event);
  assert.throws(() => buildDoorViewV2(pins, sync({ ...event, chainId: 1n }), CLAIM.secret), /another event/);
  assert.throws(() => buildDoorViewV2(pins, sync({ ...event, pool: A.stranger }), CLAIM.secret), /another event/);
  assert.throws(() => buildDoorViewV2(pins, sync({ ...event, eventKey: keccakString("x") }), CLAIM.secret), /another event/);
  assert.throws(() => buildDoorViewV2(pins, sync({ ...event, N: N + 1 }), CLAIM.secret), /another event/);
  assert.throws(() => buildDoorViewV2(pins, sync({ ...event, root: keccakString("x") }), CLAIM.secret), /another event/);
  assert.throws(() => buildDoorViewV2({ ...pins, versions: [keccakString("x")] }, sync(event), CLAIM.secret), /pins no terms version/);
  assert.equal(buildDoorViewV2(pins, sync(event), CLAIM.secret).unpinnedFrom, null);
});

test("a door's admissions come out as records and go back in: a reopened door refuses what it let in", () => {
  const view = viewOf({ batches: [batch(0, A.poster, [claim(7, A.a).entry, claim(8, A.b).entry])] });
  const door = new DoorV2(view);
  assert.deepEqual(door.admissions(), []);
  assert.equal(door.scan(qr(7, K.a), NOW).result, "admit");
  assert.equal(door.scan(qr(7, K.b), NOW + 1n).result, "refuse");
  assert.equal(door.scan(qr(9, K.a, { promise: { by: K.witness } }), NOW + 2n).reason, "by-promise");
  assert.deepEqual(door.admissions(), [
    { eventKey: EK, slot: 7, at: NOW, reason: "on-chain" },
    { eventKey: EK, slot: 9, at: NOW + 2n, reason: "by-promise" },
  ]);
  // The records are copies: changing them changes nothing in the door.
  door.admissions().pop();
  assert.equal(door.admissions().length, 2);
  const handed = door.admissions()[0]!;
  handed.at = 0n;
  handed.reason = "by-promise";
  // Compared with a copy taken before: a key shared with the door would be this file's own EK, zeroed on both sides.
  const key = EK.slice();
  handed.eventKey.fill(0);
  assert.deepEqual(door.admissions()[0], { eventKey: key, slot: 7, at: NOW, reason: "on-chain" });
  const given = { eventKey: EK.slice(), slot: 7, at: NOW, reason: "on-chain" as const };
  const reopened = new DoorV2(view, undefined, [given]);
  given.eventKey.fill(0);
  given.at = 0n;
  assert.deepEqual(reopened.admissions(), [{ eventKey: key, slot: 7, at: NOW, reason: "on-chain" }]);

  // Closed and reopened on the same view (or a newer one): its admissions come back in.
  const again = new DoorV2(view, undefined, door.admissions());
  assert.equal(again.scan(qr(7, K.a), NOW + 10n).reason, "already-in");
  assert.equal(again.scan(qr(9, K.a, { promise: { by: K.witness } }), NOW + 10n).reason, "already-in");
  assert.equal(again.scan(qr(8, K.b), NOW + 10n).result, "admit");
  assert.deepEqual(again.admissions().map((a) => a.slot), [7, 9, 8]);
  // A record given twice is read once, the first kept.
  const twice = new DoorV2(view, undefined, [{ eventKey: EK, slot: 7, at: 5n, reason: "on-chain" }, { eventKey: EK, slot: 7, at: 6n, reason: "by-promise" }]);
  assert.deepEqual(twice.admissions(), [{ eventKey: EK, slot: 7, at: 5n, reason: "on-chain" }]);
  // A store that is not admissions of this event is refused, never read as "nobody in".
  const good = { eventKey: EK, slot: 1, at: 1n, reason: "on-chain" };
  assert.doesNotThrow(() => new DoorV2(view, undefined, [good as never]));
  const bads: Record<string, object> = {
    "slot N": { ...good, slot: N },
    "slot -1": { ...good, slot: -1 },
    "slot 1.5": { ...good, slot: 1.5 },
    "another reason": { ...good, reason: "refused" },
    "a time that is a number": { ...good, at: 1 },
    "another event's": { ...good, eventKey: keccakString("last week's event") },
    "another event's, by its last byte": { ...good, eventKey: EK.map((x, i) => (i === 31 ? x ^ 1 : x)) },
    "no event named": { slot: 1, at: 1n, reason: "on-chain" },
    "an event key as text": { ...good, eventKey: "0x00" },
  };
  for (const [name, bad] of Object.entries(bads)) {
    assert.throws(() => new DoorV2(view, undefined, [bad as never]), /not an admission of this event/, name);
  }
});

test("a door takes no view older than the one it has, and none of another event", () => {
  const c = claim(7, A.a);
  const older = viewOf({ batches: [batch(0, A.poster, [c.entry])] });
  const newer = viewOf({ batches: [batch(0, A.poster, [c.entry])], sync: { atBlock: 10_001n } });
  assert.deepEqual([older.atBlock, newer.atBlock], [10_000n, 10_001n]);
  const door = new DoorV2(older);
  door.view = newer;
  assert.equal(door.view, newer);
  // Read again at the same block (new pins, say): taken.
  const same = viewOf({ batches: [batch(0, A.poster, [c.entry])], sync: { atBlock: 10_001n } });
  door.view = same;
  assert.throws(() => (door.view = older), /read at block 10000, before block 10001/);
  assert.equal(door.view, same, "the door keeps the view it had");
  assert.equal(door.scan(qr(7, K.a), NOW).result, "admit");

  // Another event's, on any of the three things that name one; the block does not excuse it.
  const other = (pins: object): DoorViewV2 => ({ ...newer, atBlock: 20_000n, pins: { ...newer.pins, ...pins } });
  const lastByte = (b: Uint8Array) => b.map((x, i) => (i === b.length - 1 ? x ^ 1 : x));
  for (const pins of [{ eventKey: lastByte(EK) }, { pool: lastByte(newer.pins.pool) }, { chainId: newer.pins.chainId + 1n }]) {
    assert.throws(() => (door.view = other(pins)), /another event/);
  }
  assert.equal(door.view, same);
});

test("a door's refusals are its app's to keep: left out after a reopening, a refused ticket is green again", () => {
  const view = viewOf({ batches: [batch(0, A.poster, [claim(7, A.a).entry])] });
  const kept = [refuse(7, 0, K.org)];
  assert.equal(new DoorV2(view).scan(qr(7, K.a), NOW, kept).reason, "refused-by-organiser");
  // Why SPEC 7.6 has the device store a refusal before it says it has it, and read it back before the first scan.
  assert.equal(new DoorV2(view).scan(qr(7, K.a), NOW).result, "admit");
});

test("scanAndKeep: an admission is written to the store before green is shown, and a failed write shows no green", async () => {
  const view = viewOf({ batches: [batch(0, A.poster, [claim(7, A.a).entry, claim(8, A.b).entry])] });
  const door = new DoorV2(view);
  const store: unknown[] = [];
  let shown = false;
  const v = await door.scanAndKeep(qr(7, K.a), NOW, [], async (a) => {
    // The write happens while the verdict is still unshown.
    assert.equal(shown, false);
    await new Promise((r) => setTimeout(r, 5));
    store.push(a);
  });
  shown = true;
  assert.equal(v.result, "admit");
  assert.deepEqual(store, [{ eventKey: EK, slot: 7, at: NOW, reason: "on-chain" }]);
  // What the store was handed is a copy too.
  const key = EK.slice();
  (store[0] as { eventKey: Uint8Array }).eventKey.fill(0);
  assert.deepEqual(door.admissions(), [{ eventKey: key, slot: 7, at: NOW, reason: "on-chain" }]);

  // A refused scan writes nothing.
  const none = await door.scanAndKeep(qr(7, K.a), NOW, [], () => {
    throw new Error("must not be called");
  });
  assert.equal(none.reason, "already-in");

  // The write fails: no verdict is returned, the slot is not admitted, and the next scan admits it.
  await assert.rejects(
    door.scanAndKeep(qr(8, K.b), NOW, [], async () => {
      throw new Error("disk full");
    }),
    /disk full/,
  );
  assert.deepEqual(door.admissions().map((a) => a.slot), [7]);
  assert.equal((await door.scanAndKeep(qr(8, K.b), NOW, [], () => {})).result, "admit");
});

test("scanAndKeep: two scans of one ticket at once admit it once; the second waits on nothing and says already in", async () => {
  const view = viewOf({ batches: [batch(0, A.poster, [claim(7, A.a).entry])] });
  const door = new DoorV2(view);
  let writes = 0;
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const first = door.scanAndKeep(qr(7, K.a), NOW, [], async () => {
    writes++;
    await gate;
  });
  const second = await door.scanAndKeep(qr(7, K.a), NOW, [], () => {
    writes++;
  });
  assert.equal(second.reason, "already-in");
  release();
  assert.equal((await first).result, "admit");
  assert.equal(writes, 1);
});
