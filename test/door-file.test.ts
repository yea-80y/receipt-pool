// A door reopened without the network: its sealed door file (the checkpoint and the kept data of the sync that made
// it) gives the same view, so every code gets the same verdict as under the view the sync returned.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BATCH_ENTRIES,
  CLAIM_KEY_X25519,
  CheckpointNotResumable,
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
  decodeDoorFileV2,
  doorViewAtCheckpoint,
  emptyTermsV2,
  encodeCheckpointV2,
  encodeDoorFileV2,
  encodeTermsV2,
  encodeTicketQr,
  hiddenKeyPair,
  keccak256,
  keccakString,
  keptOfSync,
  openCheckpointV2,
  openDoorFileV2,
  sealCheckpointV2,
  sealDoorFileV2,
  sealClaim,
  sealedDoorFilePoint,
  seatSecret,
  signDoorPass,
  signDoorPassLive,
  signPaid,
  signPromise,
  signRefuse,
  versionPin,
  type Bytes,
  type CheckpointBinding,
  type CheckpointV2,
  type DoorKeptV2,
  type DoorPins,
  type DoorSyncV2,
  type DoorViewV2,
  type EventSnapshot,
  type PosterBatch,
  type SeatSale,
  type SignedRefuse,
  type StreamContext,
  type TermsV2,
} from "../src/index.ts";

const ctx: StreamContext = { chainId: 31337n, pool: keccakString("door-file/pool").slice(12) };
const REGISTRY = keccakString("door-file/registry").slice(12);
const EK = keccakString("door-file/event");
const CLAIM = claimKeyOf(EK, keccakString("door-file/kE"));
const N = 80;
const T0 = 1000n;
const NOW = 1200n;
const key = (n: string) => keccakString("door-file/key/" + n);
const K = {
  org: key("org"),
  org2: key("org2"),
  witness: key("witness"),
  voider: key("voider"),
  poster: key("poster"),
  poster2: key("poster2"),
  a: key("a"),
  b: key("b"),
  c: key("c"),
  stranger: key("stranger"),
};
const A = Object.fromEntries(Object.entries(K).map(([n, k]) => [n, addressOf(k)])) as Record<keyof typeof K, Bytes>;
const REF = keccakString("door-file/ref");
const BOOK = addressOf(key("book"));
const DEVICE = keccakString("door-file/device secret");

let counter = 0;
function bytes(n: number): Bytes {
  const out: Bytes[] = [];
  for (let got = 0; got < n; got += 32) out.push(keccak256(concat(keccakString("door-file/drbg"), new Uint8Array([counter >> 8, counter++ & 255]))));
  return concat(...out).slice(0, n);
}

/** Class 1, 0-49: hidden claims. Class 2, 50-69: seats. 70+: no class. */
function terms(over: Partial<TermsV2> = {}): TermsV2 {
  return {
    ...emptyTermsV2(),
    classes: [
      { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 50 },
      { id: 2, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.SEAT_BOOK, firstSlot: 50, slotCount: 20 },
    ],
    transferCutoff: 1100n,
    witnesses: [{ key: A.witness, notAfter: 2000n, firstSlot: 0, slotCount: 70 }],
    delegates: [{ key: A.voider, scopes: SCOPE.VOID, notAfter: 3000n }],
    posters: [{ kind: 0, key: A.poster }],
    claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), CLAIM.public),
    seatBook: BOOK,
    ...over,
  };
}

function eventOf(o: { versions?: { terms: TermsV2; fromBatch: number; time: bigint }[]; keys?: { key: Bytes; fromBatch: number }[]; cancelled?: number } = {}): EventSnapshot {
  const table = (o.versions?.[0]?.terms ?? terms()).classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }));
  return {
    chainId: ctx.chainId,
    pool: ctx.pool,
    eventKey: EK,
    N,
    root: classRoot(EK, N, BOOK, table),
    cancelled: o.cancelled !== undefined,
    cancelledFromBatch: o.cancelled ?? 0,
    versions: (o.versions ?? [{ terms: terms(), fromBatch: 0, time: 100n }]).map((v) => ({ terms: encodeTermsV2(v.terms), fromBatch: v.fromBatch, time: v.time })),
    keys: o.keys ?? [{ key: A.org, fromBatch: 0 }],
  };
}

function claim(slot: number, owner: Bytes) {
  const k = hiddenKeyPair(bytes);
  const f = { eventKey: EK, slot, tag: k.hidden, flags: 0, owner, ref: REF };
  const sealed = sealClaim(ctx, CLAIM.public, k.secret, f, signPaid(ctx, K.witness, f));
  return { entry: sealed.entry, secret: sealed.ticketSecret };
}

const blockOf = (index: number) => BigInt(100 + 10 * index);
function batch(index: number, poster: Bytes, entries: Bytes[], time = T0 + BigInt(index)): PosterBatch {
  const all: Bytes[] = Array.from({ length: BATCH_ENTRIES }, () => bytes(160));
  entries.forEach((e, k) => (all[1 + k] = e));
  const payload = buildBatch(all);
  return { index, root: chunkAddress(payload), poster, time, blockNumber: blockOf(index), payload };
}

function buy(block: bigint, slot: number, owner: Bytes) {
  const oneTime = claimKeyOf(bytes(32), bytes(32));
  const sale: Omit<SeatSale, "index"> = { slot, block, owner, ref: REF, keyPart: oneTime.public };
  return { sale, secret: seatSecret(ctx, EK, BOOK, slot, oneTime.public, oneTime.secret, CLAIM.public)! };
}

function pinsOf(event: EventSnapshot, o: { versions?: number; extraVersion?: boolean } = {}): DoorPins {
  const versions = event.versions.slice(0, o.versions ?? event.versions.length).map(versionPin);
  if (o.extraVersion) versions.push(keccakString("a version the sync does not show"));
  return { chainId: ctx.chainId, pool: ctx.pool, registry: REGISTRY, eventKey: EK, account: A.org, N, root: event.root, versions, keys: event.keys };
}

interface Scenario {
  event: EventSnapshot;
  batches: PosterBatch[];
  sales: ReturnType<typeof buy>[] | null;
  pins: DoorPins;
}

function syncOf(s: Scenario, o: { from?: CheckpointV2; times?: Partial<DoorSyncV2> } = {}): DoorSyncV2 {
  const count = s.batches.length;
  const after = o.from ? s.batches.filter((b) => b.index >= o.from!.pinned.count) : s.batches;
  const fromSales = o.from ? o.from.pinned.sales.length : 0;
  return {
    event: s.event,
    count,
    atBlock: 10_000n,
    batches: after,
    covered: null,
    seats:
      s.sales === null
        ? null
        : {
            book: BOOK,
            versionBlocks: s.event.versions.map((v) => (v.fromBatch < count ? blockOf(v.fromBatch) : null)),
            sales: s.sales.slice(fromSales).map((x, k) => ({ index: fromSales + k, ...x.sale })),
          },
    syncTime: NOW - 10n,
    deviceTimeAtSync: NOW - 5n,
    latestBlockTime: NOW - 6n,
    ...o.times,
  };
}

/** The checkpoint a sync keeps from its view, as `syncDoorV2` makes it. */
function checkpointOf(view: DoorViewV2, sales: number | null): CheckpointV2 {
  const shownRead = view.snapshot.read === view.read ? null : view.snapshot.read;
  assert.ok(view.read.resume, "the pinned read leaves a state");
  if (shownRead) assert.ok(shownRead.resume, "the shown read leaves a state");
  return {
    pinned: view.read.resume!,
    shown: shownRead ? shownRead.resume! : null,
    posters: [A.poster, A.poster2].sort((x, y) => (Buffer.from(x).compare(Buffer.from(y)))).map((k, j) => ({ key: k, count: 3 + j, fingerprint: keccakString(`own/${j}`).slice(0, 26) })),
    sales: sales === null ? null : { count: sales, fingerprint: keccakString("sales head").slice(0, 26) },
  };
}

const binding: CheckpointBinding = { chainId: ctx.chainId, pool: ctx.pool, registry: REGISTRY, eventKey: EK, N, root: eventOf().root };

function qr(slot: number, ownerKey: Bytes, o: { promise?: { by: Bytes; epoch?: number; expiresAt?: bigint }; liveAt?: bigint; signedBy?: Bytes; eventKey?: Bytes } = {}): Bytes {
  const owner = addressOf(ownerKey);
  const signer = o.signedBy ?? ownerKey;
  const doorPassSig =
    o.liveAt !== undefined ? signDoorPassLive(ctx, signer, { eventKey: EK, slot, owner, at: o.liveAt }) : signDoorPass(ctx, signer, { eventKey: EK, slot, owner });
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

/** Every code worth asking about: each slot's owner candidates, with and without a promise, live, forged, junk. */
function codes(): Bytes[] {
  const out: Bytes[] = [new Uint8Array(0), new Uint8Array(94), bytes(202)];
  const slots = [0, 1, 2, 3, 4, 5, 6, 7, 9, 49, 55, 56, 57, 70, N];
  for (const slot of slots) {
    for (const who of [K.a, K.b, K.c]) out.push(qr(slot, who));
    out.push(qr(slot, K.a, { promise: { by: K.witness } }));
    out.push(qr(slot, K.c, { promise: { by: K.witness, epoch: 1 } }));
    out.push(qr(slot, K.a, { signedBy: K.stranger }));
    out.push(qr(slot, K.a, { promise: { by: K.stranger } }));
    out.push(qr(slot, K.a, { promise: { by: K.witness, epoch: 1 } }));
    out.push(qr(slot, K.a, { promise: { by: K.witness, expiresAt: NOW - 1n } }));
    out.push(qr(slot, K.a, { liveAt: NOW }));
    out.push(qr(slot, K.a, { eventKey: keccakString("another event") }));
  }
  return out;
}

/** The scans each code is checked under: refusals, device times and admissions that change verdicts. */
const SCANS = [
  { deviceTime: NOW, refusals: [] as SignedRefuse[], admitted: new Set<number>() },
  { deviceTime: NOW, refusals: [], admitted: new Set([1, 5, 55]) },
  { deviceTime: NOW + 3600n, refusals: [], admitted: new Set<number>() },
  { deviceTime: 900n, refusals: [], admitted: new Set<number>() },
  { deviceTime: NOW, refusals: [refuse(1, 0, K.org)], admitted: new Set<number>() },
  { deviceTime: NOW, refusals: [refuse(2, 1, K.voider), refuse(9, 0, K.witness)], admitted: new Set<number>() },
  { deviceTime: NOW, refusals: [refuse(3, 0, K.stranger)], admitted: new Set<number>() },
];
let CODES: Bytes[] | null = null;

/** The same verdict for every code under every scan. */
function sameVerdicts(a: DoorViewV2, b: DoorViewV2, what: string) {
  let n = 0;
  for (const code of (CODES ??= codes())) {
    for (const opts of SCANS) {
      assert.deepEqual(checkTicketV2(b, code, opts), checkTicketV2(a, code, opts), `${what}: check ${n}`);
      n++;
    }
  }
  return n;
}

/** Sync -> view -> checkpoint -> door file -> seal -> open -> view again. */
async function roundTrip(s: Scenario, sync: DoorSyncV2, view: DoorViewV2): Promise<DoorViewV2> {
  const checkpoint = checkpointOf(view, s.sales === null ? null : s.sales.length);
  const kept = keptOfSync(sync, checkpoint);
  const plain = encodeDoorFileV2(checkpoint, kept);
  const back = decodeDoorFileV2(plain);
  assert.ok(back);
  assert.deepEqual(back, { checkpoint, kept });
  const bound = { ...binding, root: s.event.root };
  const sealed = await sealDoorFileV2(checkpoint, kept, bound, DEVICE, CLAIM.secret);
  assert.deepEqual(sealedDoorFilePoint(sealed), { count: checkpoint.pinned.count, atBlock: checkpoint.pinned.atBlock });
  const opened = await openDoorFileV2(sealed, bound, DEVICE, CLAIM.secret);
  assert.ok(opened);
  return doorViewAtCheckpoint(s.pins, opened.checkpoint, opened.kept, CLAIM.secret);
}

/** A busy event: claims, a gift, a return, a void and a reissue, seats sold and gifted, two posters. */
function busy(o: { event?: EventSnapshot; pins?: DoorPins; sales?: boolean } = {}): Scenario {
  const event = o.event ?? eventOf();
  const c = [claim(0, A.a), claim(1, A.a), claim(2, A.b), claim(3, A.a), claim(4, A.c), claim(5, A.a), claim(6, A.b), claim(7, A.a)];
  const s55 = buy(blockOf(1) + 1n, 55, A.a);
  const s56 = buy(blockOf(1) + 2n, 56, A.b);
  const b0 = batch(0, A.poster, c.slice(0, 4).map((x) => x.entry));
  const b1 = batch(1, A.poster, [...c.slice(4).map((x) => x.entry), buildMove(ctx, EK, c[0]!.secret, { n: 0, v: 0 }, { newOwner: A.b, ref: REF }, K.a)]);
  const b2 = batch(2, A.poster, [
    buildMove(ctx, EK, c[3]!.secret, { n: 0, v: 0 }, { newOwner: RETURN_ADDRESS, ref: REF }, K.a),
    buildVoid(ctx, EK, c[5]!.secret, 0, K.org),
    buildMove(ctx, EK, s55.secret, { n: 0, v: 0 }, { newOwner: A.c, ref: REF }, K.a),
  ]);
  const b3 = batch(3, A.poster, [buildReissue(ctx, EK, c[5]!.secret, 1, { owner: A.c, ref: REF }, K.org)]);
  return { event, batches: [b0, b1, b2, b3], sales: o.sales === false ? null : [s55, s56], pins: o.pins ?? pinsOf(event) };
}

test("a door reopened from its sealed door file gives every code the verdict the sync's view gave", async () => {
  const s = busy();
  const sync = syncOf(s);
  const view = buildDoorViewV2(s.pins, sync, CLAIM.secret);
  // The scenario reaches the cases that matter: owned, moved, returned, voided, reissued, sold seats.
  const v = (code: Bytes) => {
    const x = checkTicketV2(view, code, { deviceTime: NOW, refusals: [], admitted: new Set() });
    return `${x.result}/${x.reason}`;
  };
  assert.equal(v(qr(0, K.b)), "admit/on-chain");
  assert.equal(v(qr(0, K.a)), "refuse/another-owner");
  assert.equal(v(qr(5, K.c)), "admit/on-chain");
  assert.equal(v(qr(55, K.c)), "admit/on-chain");
  assert.equal(v(qr(56, K.b)), "admit/on-chain");
  assert.equal(v(qr(9, K.a, { promise: { by: K.witness } })), "admit/by-promise");
  const reopened = await roundTrip(s, sync, view);
  assert.ok(sameVerdicts(view, reopened, "busy") > 1000);
  // A view resumed at the same point from the checkpoint alone (the sync's own inputs, no batches after it) agrees too.
  const cp = checkpointOf(view, 2);
  sameVerdicts(view, buildDoorViewV2(s.pins, { ...sync, batches: [], seats: { ...sync.seats!, sales: [] } }, CLAIM.secret, { pinned: cp.pinned, shown: cp.shown }), "resumed in place");
});

test("the same holds without a seat book, for a cancelled event, under an unpinned change and a hidden one", async () => {
  const two = eventOf({ versions: [{ terms: terms(), fromBatch: 0, time: 100n }, { terms: terms({ transferCutoff: 5000n }), fromBatch: 2, time: 150n }] });
  const rekeyed = eventOf({ keys: [{ key: A.org, fromBatch: 0 }, { key: A.org2, fromBatch: 3 }] });
  // No seated class: no book is read.
  const unseated = eventOf({ versions: [{ terms: terms({ classes: terms().classes.slice(0, 1) }), fromBatch: 0, time: 100n }] });
  const cases: [string, Scenario][] = [
    ["no book", busy({ event: unseated, sales: false })],
    ["cancelled", busy({ event: eventOf({ cancelled: 3 }) })],
    ["unpinned version", busy({ event: two, pins: pinsOf(two, { versions: 1 }) })],
    ["both versions pinned", busy({ event: two })],
    ["unpinned key", busy({ event: rekeyed, pins: { ...pinsOf(rekeyed), keys: rekeyed.keys.slice(0, 1) } })],
    ["hidden change", busy({ pins: pinsOf(eventOf(), { extraVersion: true }) })],
  ];
  for (const [name, s] of cases) {
    const sync = syncOf(s);
    const view = buildDoorViewV2(s.pins, sync, CLAIM.secret);
    const reopened = await roundTrip(s, sync, view);
    sameVerdicts(view, reopened, name);
    assert.deepEqual([reopened.unpinnedFrom, reopened.hidden, reopened.cancelled], [view.unpinnedFrom, view.hidden, view.cancelled], name);
  }
});

test("a sync that itself resumed from a checkpoint keeps a door file that gives its verdicts too", async () => {
  const s = busy();
  // At block 111: batches 0 and 1 (blocks 100, 110) and the first sale (111); the second sale is at 112.
  const early: Scenario = { ...s, batches: s.batches.slice(0, 2), sales: s.sales!.slice(0, 1) };
  const earlyView = buildDoorViewV2(s.pins, syncOf(early, { times: { atBlock: 111n } }), CLAIM.secret);
  const cp = checkpointOf(earlyView, 1);
  const sync = syncOf(s, { from: cp });
  const view = buildDoorViewV2(s.pins, sync, CLAIM.secret, { pinned: cp.pinned, shown: cp.shown });
  assert.equal(view.read.from, 2);
  const reopened = await roundTrip(s, sync, view);
  sameVerdicts(view, reopened, "resumed");
});

test("the kept data is the sync's own: versions as the states pin them, and the sync's times", () => {
  const s = busy();
  const sync = syncOf(s, { times: { syncTime: 1111n, deviceTimeAtSync: 1122n, latestBlockTime: null } });
  const view = buildDoorViewV2(s.pins, sync, CLAIM.secret);
  const cp = checkpointOf(view, 2);
  const kept = keptOfSync(sync, cp);
  assert.deepEqual(kept, { versions: s.event.versions.map((v) => ({ terms: v.terms, time: v.time })), syncTime: 1111n, deviceTimeAtSync: 1122n, latestBlockTime: null });
  // A sync of another event, or one whose versions the checkpoint does not pin, gives no kept data.
  const other = eventOf({ versions: [{ terms: terms({ transferCutoff: 999n }), fromBatch: 0, time: 100n }] });
  assert.throws(() => keptOfSync({ ...sync, event: other }, cp), /versions/);
  assert.throws(() => encodeDoorFileV2(cp, { ...kept, versions: kept.versions.slice(1) }), /versions/);
  assert.throws(() => encodeDoorFileV2(cp, { ...kept, versions: [{ ...kept.versions[0]!, time: 101n }] }), /versions/);
  assert.throws(() => encodeDoorFileV2(cp, { ...kept, syncTime: -1n }), /syncTime/);
  assert.throws(() => encodeDoorFileV2(cp, { ...kept, latestBlockTime: 1n << 64n }), /latestBlockTime/);
  // A view is never built from kept data the checkpoint does not pin: other terms bytes, or a version short.
  const otherTerms = { ...kept, versions: [{ terms: encodeTermsV2(terms({ transferCutoff: 999n })), time: kept.versions[0]!.time }, ...kept.versions.slice(1)] };
  assert.throws(() => doorViewAtCheckpoint(s.pins, cp, otherTerms, CLAIM.secret), /versions/);
  assert.throws(() => doorViewAtCheckpoint(s.pins, cp, { ...kept, versions: kept.versions.slice(1) }, CLAIM.secret), /versions/);

  // The plain layout as the spec states it, written here on its own; the decoder judges the kept data it reads.
  const be = (x: bigint, n: number) => Uint8Array.from({ length: n }, (_, k) => Number((x >> BigInt(8 * (n - 1 - k))) & 255n));
  const plainOf = (c: CheckpointV2, k: DoorKeptV2) => {
    const cpBytes = encodeCheckpointV2(c);
    return concat(
      new Uint8Array([0x24]),
      be(BigInt(cpBytes.length), 4),
      cpBytes,
      be(BigInt(k.versions.length), 4),
      ...k.versions.flatMap((v) => [be(BigInt(v.terms.length), 4), v.terms, be(v.time, 8)]),
      be(k.syncTime, 8),
      be(k.deviceTimeAtSync, 8),
      k.latestBlockTime === null ? new Uint8Array([0]) : concat(new Uint8Array([1]), be(k.latestBlockTime, 8)),
    );
  };
  assert.deepEqual(plainOf(cp, kept), encodeDoorFileV2(cp, kept));
  assert.deepEqual(plainOf(cp, { ...kept, latestBlockTime: 77n }), encodeDoorFileV2(cp, { ...kept, latestBlockTime: 77n }));
  assert.equal(decodeDoorFileV2(plainOf(cp, otherTerms)), null);
  assert.equal(decodeDoorFileV2(plainOf(cp, { ...kept, versions: [{ ...kept.versions[0]!, time: 101n }] })), null);

  // Under a change the pins do not cover the checkpoint holds two reads: the pinned one's versions must lead the shown
  // one's, or the file is refused.
  const two = eventOf({ versions: [{ terms: terms(), fromBatch: 0, time: 100n }, { terms: terms({ transferCutoff: 5000n }), fromBatch: 2, time: 150n }] });
  const s2 = busy({ event: two, pins: pinsOf(two, { versions: 1 }) });
  const sync2 = syncOf(s2);
  const cp2 = checkpointOf(buildDoorViewV2(s2.pins, sync2, CLAIM.secret), 2);
  assert.ok(cp2.shown !== null);
  const kept2 = keptOfSync(sync2, cp2);
  assert.deepEqual(decodeDoorFileV2(encodeDoorFileV2(cp2, kept2)), { checkpoint: cp2, kept: kept2 });
  const pv = cp2.pinned.versions[0]!;
  for (const pinnedVersions of [[{ ...pv, pin: keccakString("another version") }], [{ ...pv, fromBatch: pv.fromBatch + 1 }], [...cp2.shown.versions, pv]]) {
    const bad = { ...cp2, pinned: { ...cp2.pinned, versions: pinnedVersions } };
    assert.throws(() => encodeDoorFileV2(bad, kept2), /lead/);
    assert.equal(decodeDoorFileV2(plainOf(bad, kept2)), null);
  }
});

test("a door file is strict: another format, a cut, a byte more or a changed byte does not decode or open", async () => {
  const s = busy();
  const sync = syncOf(s);
  const view = buildDoorViewV2(s.pins, sync, CLAIM.secret);
  const cp = checkpointOf(view, 2);
  const kept = keptOfSync(sync, cp);
  const plain = encodeDoorFileV2(cp, kept);
  assert.equal(plain[0], 0x24);
  for (let cut = 0; cut < plain.length; cut += 97) assert.equal(decodeDoorFileV2(plain.slice(0, cut)), null, `cut at ${cut}`);
  assert.equal(decodeDoorFileV2(concat(plain, new Uint8Array(1))), null);
  const swapped = plain.slice();
  swapped[0] = 0x22;
  assert.equal(decodeDoorFileV2(swapped), null);

  const sealed = await sealDoorFileV2(cp, kept, binding, DEVICE, CLAIM.secret);
  assert.equal(sealed[0], 0x25);
  // Another device, another claim secret, another registry, a changed byte: does not open.
  assert.equal(await openDoorFileV2(sealed, binding, keccakString("another device"), CLAIM.secret), null);
  assert.equal(await openDoorFileV2(sealed, binding, DEVICE, keccakString("another claim secret")), null);
  assert.equal(await openDoorFileV2(sealed, { ...binding, registry: A.stranger }, DEVICE, CLAIM.secret), null);
  for (const at of [0, 1, 40, 49, sealed.length - 1]) {
    const x = sealed.slice();
    x[at]! ^= 1;
    assert.equal(await openDoorFileV2(x, binding, DEVICE, CLAIM.secret), null, `byte ${at}`);
  }
  // A checkpoint file (0x23) is not a door file, nor a door file a checkpoint file.
  const cpSealed = await sealCheckpointV2(cp, binding, DEVICE, CLAIM.secret);
  assert.equal(await openDoorFileV2(cpSealed, binding, DEVICE, CLAIM.secret), null);
  assert.equal(await openCheckpointV2(sealed, binding, DEVICE, CLAIM.secret), null);
  const relabelled = sealed.slice();
  relabelled[0] = 0x23;
  assert.equal(await openCheckpointV2(relabelled, binding, DEVICE, CLAIM.secret), null);

  // The seal as the spec states it, derived here on its own: HKDF-SHA256(device secret, salt, "receipt-pool/door-file/v2"
  // || 0x00 || claim secret) gives the AES-256-GCM key (32) and iv (12); AAD = header || binding; header = 0x25 || salt
  // || count u64 || atBlock u64.
  const be = (x: bigint, n: number) => Uint8Array.from({ length: n }, (_, k) => Number((x >> BigInt(8 * (n - 1 - k))) & 255n));
  const header = sealed.slice(0, 49);
  assert.deepEqual(header.slice(33), concat(be(BigInt(cp.pinned.count), 8), be(cp.pinned.atBlock, 8)));
  const bindingBytes = concat(be(binding.chainId, 32), binding.pool, binding.registry, binding.eventKey, be(BigInt(binding.N), 4), binding.root);
  const ikm = await crypto.subtle.importKey("raw", new Uint8Array(DEVICE), "HKDF", false, ["deriveBits"]);
  const info = new Uint8Array(concat(new TextEncoder().encode("receipt-pool/door-file/v2"), new Uint8Array([0]), CLAIM.secret));
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(header.slice(1, 33)), info }, ikm, 44 * 8));
  const aes = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["decrypt"]);
  const opened = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bits.slice(32), additionalData: new Uint8Array(concat(header, bindingBytes)) }, aes, new Uint8Array(sealed.slice(49)));
  assert.deepEqual(new Uint8Array(opened), plain);

  // Sealed here the same way, a file opens; one whose clear count or block is not its content's is refused even
  // though it opens (only a holder of the key can write one, and it is still not used).
  const sealAt = async (count: bigint, atBlock: bigint, to = bindingBytes) => {
    const h = concat(new Uint8Array([0x25]), header.slice(1, 33), be(count, 8), be(atBlock, 8));
    const enc = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt"]);
    return concat(h, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: bits.slice(32), additionalData: new Uint8Array(concat(h, to)) }, enc, new Uint8Array(plain))));
  };
  const count = BigInt(cp.pinned.count);
  assert.deepEqual(await openDoorFileV2(await sealAt(count, cp.pinned.atBlock), binding, DEVICE, CLAIM.secret), { checkpoint: cp, kept });
  assert.equal(await openDoorFileV2(await sealAt(count + 1n, cp.pinned.atBlock), binding, DEVICE, CLAIM.secret), null);
  assert.equal(await openDoorFileV2(await sealAt(count, cp.pinned.atBlock - 1n), binding, DEVICE, CLAIM.secret), null);
  // Sealed to another event's binding with this event's content inside: it opens there, and is refused for its content.
  const elsewhere = { ...binding, eventKey: keccakString("another event") };
  const elsewhereBytes = concat(be(elsewhere.chainId, 32), elsewhere.pool, elsewhere.registry, elsewhere.eventKey, be(BigInt(elsewhere.N), 4), elsewhere.root);
  assert.equal(await openDoorFileV2(await sealAt(count, cp.pinned.atBlock, elsewhereBytes), elsewhere, DEVICE, CLAIM.secret), null);

  // A file is sealed only to its own event's binding.
  for (const other of [{ ...binding, eventKey: keccakString("another event") }, { ...binding, root: keccakString("another root") }, { ...binding, N: N + 1 }, { ...binding, chainId: 1n }]) {
    await assert.rejects(sealDoorFileV2(cp, kept, other, DEVICE, CLAIM.secret), /another event/);
  }
});

test("reopened under a pass that accepts part of what the checkpoint showed: read from the start, never a guess", () => {
  const three = eventOf({
    versions: [
      { terms: terms(), fromBatch: 0, time: 100n },
      { terms: terms({ transferCutoff: 5000n }), fromBatch: 1, time: 150n },
      { terms: terms({ transferCutoff: 6000n }), fromBatch: 2, time: 160n },
    ],
  });
  const s = busy({ event: three, pins: pinsOf(three, { versions: 1 }) });
  const sync = syncOf(s);
  const view = buildDoorViewV2(s.pins, sync, CLAIM.secret);
  const cp = checkpointOf(view, 2);
  const kept: DoorKeptV2 = keptOfSync(sync, cp);
  assert.throws(() => doorViewAtCheckpoint(pinsOf(three, { versions: 2 }), cp, kept, CLAIM.secret), CheckpointNotResumable);
  // Accepting all of it, or none, reopens.
  sameVerdicts(buildDoorViewV2(pinsOf(three), sync, CLAIM.secret), doorViewAtCheckpoint(pinsOf(three), cp, kept, CLAIM.secret), "accepted all");
  sameVerdicts(view, doorViewAtCheckpoint(s.pins, cp, kept, CLAIM.secret), "accepted none");
});
