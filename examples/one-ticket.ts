// One ticket's life, in memory: an event, a sale, the door, a gift. No chain, no server, no network.
//   npm run example
// Each step is done by a different party; the comments say which. The keys are made fresh on every run.
import assert from "node:assert/strict";
import {
  BATCH_ENTRIES, CLAIM_KEY_X25519, DoorV2, MOVE_MODE, PAY_MODE,
  addressOf, batchRoot, buildBatch, buildDoorViewV2, buildMove, checkWitnessed, claimKeyOf, classRoot, emptyTermsV2,
  encodeTermsV2, encodeTicketQr, eventKey, filler, sealClaim, signDoorPass, signPaid, signPromise, startClaim, versionPin,
  type Bytes, type EventSnapshot, type PosterBatch,
} from "receipt-pool";

const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));
const newKey = () => { const secret = random(32); return { secret, address: addressOf(secret) }; };
const DAY = 86_400n;
const now = BigInt(Math.floor(Date.now() / 1000));

// Where the pool lives. A real app has the addresses of the deployed Stream and Registry contracts here.
const ctx = { chainId: 31337n, pool: random(20) };
const registry = random(20);
const [organiser, witness, poster, alice, bob] = [newKey(), newKey(), newKey(), newKey(), newKey()];

// 1. The ORGANISER creates an event of 100 tickets. The supply is public and can never grow.
const N = 100;
const key = eventKey(ctx.chainId, registry, organiser.address, random(32));
const claimKey = claimKeyOf(key, random(32)); // opens this event's sales: only the organiser and its doors hold it
const terms = {
  ...emptyTermsV2(),
  classes: [{ id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: N }],
  transferCutoff: now + 30n * DAY,
  witnesses: [{ key: witness.address, notAfter: now + 30n * DAY, firstSlot: 0, slotCount: N }],
  posters: [{ kind: 0, key: poster.address }],
  claimKey: new Uint8Array([CLAIM_KEY_X25519, ...claimKey.public]),
};
const version = { terms: encodeTermsV2(terms), fromBatch: 0, time: now };
const event: EventSnapshot = {
  chainId: ctx.chainId, pool: ctx.pool, eventKey: key, N,
  root: classRoot(key, N, terms.seatBook, terms.classes),
  cancelled: false, cancelledFromBatch: 0, versions: [version], keys: [{ key: organiser.address, fromBatch: 0 }],
};

// 2. ALICE's phone makes the ticket's secret and orders. The secret never leaves the phone; `tag` looks random.
const claim = startClaim();
const order = { eventKey: key, tag: claim.tag, owner: alice.address, ref: random(32), flags: 0 };

// 3. The WITNESS (whoever takes the payment) picks a free slot and signs "paid", and a promise the door can use at once.
const slot = 42;
const paid = { ...order, slot };
const promise = { eventKey: key, slot, epoch: 0, owner: alice.address, ref: order.ref, expiresAt: now + DAY };
const answer = {
  paid: { message: paid, sig: signPaid(ctx, witness.secret, paid) },
  promise: { message: promise, sig: signPromise(ctx, witness.secret, promise) },
};

// 4. ALICE's phone checks that answer against the event's public terms, then seals her ticket's entry.
const checked = checkWitnessed(ctx, terms, answer.paid, answer.promise, { sent: { ...order, classId: 1 }, now });
assert(checked.ok);
const sealed = sealClaim(ctx, claimKey.public, claim.secret, paid, answer.paid.sig);

// 5. The POSTER puts the entry in a batch of 25. The rest is random bytes: nobody outside can tell them apart.
const batches: PosterBatch[] = [];
function post(entry: Bytes): void {
  const place = 1 + (random(1)[0]! % (BATCH_ENTRIES - 1)); // place 0 is kept for timestamps
  const payload = buildBatch(Array.from({ length: BATCH_ENTRIES }, (_, i) => (i === place ? entry : filler())));
  const index = batches.length;
  batches.push({ index, root: batchRoot(payload), poster: poster.address, time: now + BigInt(index), blockNumber: BigInt(index + 1), payload });
}

// 6. The DOOR reads the stream with the event's claim key and decides for itself. No server is asked.
const pins = {
  chainId: ctx.chainId, pool: ctx.pool, registry, eventKey: key, account: organiser.address, N, root: event.root,
  versions: [versionPin(version)], keys: event.keys,
};
const read = () => buildDoorViewV2(pins, {
  event, count: batches.length, atBlock: BigInt(batches.length), batches, covered: null, seats: null,
  syncTime: now, deviceTimeAtSync: now, latestBlockTime: now,
}, claimKey.secret);
const code = (holder: { secret: Bytes; address: Bytes }, withPromise = false) => encodeTicketQr({
  eventKey: key, slot, owner: holder.address,
  doorPassSig: signDoorPass(ctx, holder.secret, { eventKey: key, slot, owner: holder.address }),
  promise: withPromise ? { epoch: 0, ref: order.ref, expiresAt: promise.expiresAt, sig: answer.promise.sig } : null,
});
const show = (what: string, qr: Bytes, door: DoorV2) => {
  const v = door.scan(qr, now);
  console.log(`${what.padEnd(48)} ${v.result} (${v.reason})`);
  return `${v.result}/${v.reason}`;
};

const early = new DoorV2(read());
assert.equal(show("Alice, before her entry is on the stream", code(alice, true), early), "admit/by-promise");

post(sealed.entry);
const door = new DoorV2(read());
assert.equal(show("Alice, once it is", code(alice), door), "admit/on-chain");
assert.equal(show("the same code again", code(alice), door), "refuse/already-in");
assert.equal(show("a code Bob made up", code(bob), new DoorV2(read())), "refuse/another-owner");

// 7. On another evening ALICE gives the ticket to BOB instead: one more sealed entry, like any other.
post(buildMove(ctx, key, sealed.ticketSecret, { n: 0, v: 0 }, { newOwner: bob.address, ref: random(32) }, alice.secret));
const later = new DoorV2(read());
assert.equal(show("after the gift: Alice's old code", code(alice), later), "refuse/another-owner");
assert.equal(show("after the gift: Bob's code", code(bob), later), "admit/on-chain");
