// The seat book's sales read from the chain, and a door's whole sync on schema 2, against a local anvil: the stream,
// the registry and a real seat book at the fixtures' test addresses, purchases made with real witness and buyer
// signatures, and two "operators" that are the same node seen through transports that can be made to lie or that
// write down every request. Needs anvil and a forge build (npm run test:chain).

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { decodeFunctionResult, encodeFunctionData, type Hex } from "viem";
import {
  BATCH_ENTRIES,
  CLAIM_KEY_X25519,
  MOVE_MODE,
  PAY_MODE,
  SALES_START,
  buildBatch,
  buildMove,
  checkTicketV2,
  claimKeyOf,
  classRoot,
  concat,
  emptyTermsV2,
  encodeTermsV2,
  encodeTicketQr,
  eventKey as deriveEventKey,
  foldSales,
  fromHex,
  hiddenKeyPair,
  sealClaim,
  seatSecret,
  signDoorPass,
  signPaid,
  toHex,
  versionPin,
  type Bytes,
  type ClaimKey,
  type DoorPins,
  type DoorViewV2,
  type SalesHead,
  type SeatSale,
} from "../../src/index.ts";
import {
  SOLD_TOPIC,
  SyncError,
  httpTransport,
  syncDoorV2,
  syncEvent,
  syncSeatSales,
  type Operator,
  type SalesSource,
  type Transport,
} from "../../src/chain/index.ts";
import { CTX, DAY, K, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, fillerFor, testAddress, testBytes32, testKey, type TestKey } from "../../scripts/lib/fixtures.ts";
import { labelRandom } from "../../scripts/lib/claim-vectors.ts";
import {
  SEAT_BOOK,
  TEST_BOOK,
  buySeats,
  buySend,
  inOneBlock,
  installContracts,
  installSeatBook,
  p256Key,
  post,
  postSend,
  registerSeats,
  registryCall,
  reserveSeats,
  startAnvil,
  type Anvil,
  type P256Key,
  type SeatEvent,
  type SeatPurchase,
} from "../../scripts/lib/anvil.ts";
import { isCall, lying, sel, type Req } from "./operators.ts";

// A fresh chain per test: the contracts, the seat book, and the account's key set before anything else.
let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
  await installSeatBook(a);
  await registryCall(a, ACCOUNT.addr, "setKey", [toHex(ORG.addr)]);
});
afterEach(() => a?.stop());

const ACCOUNT = K.account;
const ORG = K.issuer;
const POSTER = testKey("seat-sync/poster");
const WITNESS = testKey("seat-sync/claim-witness");
const PAY_WITNESS = testKey("seat-book/pay-witness");
const N = 30;
/** Class 1, slots 0 to 9: hidden claims. Class 2, slots 10 to 29: seats sold through the book (when seated). */
const TABLE = [
  { id: 1, firstSlot: 0, slotCount: 10 },
  { id: 2, firstSlot: 10, slotCount: 20 },
];
const ZERO20 = new Uint8Array(20);

// ---------------------------------------------------------------------------------------------------------------
// Transports and operators.

/** A transport that writes down each JSON-RPC batch it passes on, as sent. */
function recording(sends: Req[][], through?: Transport): Transport {
  const inner = through ?? httpTransport(a.url);
  return {
    async send(body) {
      sends.push(structuredClone(body) as Req[]);
      return inner.send(body);
    },
  };
}
type Change = (req: Req, result: any) => unknown;
const lie = (change: Change): Transport => lying(a.url, (req, result) => change(req, result));

function ops(x?: Transport, y?: Transport, noLogs: [boolean, boolean] = [false, false]): [Operator, Operator] {
  return [
    { name: "a", transport: x ?? httpTransport(a.url), noLogs: noLogs[0] },
    { name: "b", transport: y ?? httpTransport(a.url), noLogs: noLogs[1] },
  ];
}
/** Two operators that write down their requests. */
function watched(x?: Transport, y?: Transport, noLogs: [boolean, boolean] = [false, false]) {
  const sendsA: Req[][] = [];
  const sendsB: Req[][] = [];
  return { ops: ops(recording(sendsA, x), recording(sendsB, y), noLogs), sendsA, sendsB, a: () => sendsA.flat(), b: () => sendsB.flat() };
}
const logRequests = (reqs: Req[]) => reqs.filter((r) => r.method === "eth_getLogs");
const logBlocks = (reqs: Req[]) => logRequests(reqs).map((r) => BigInt(r.params[0].fromBlock));
const callsTo = (reqs: Req[], sig: string) => reqs.filter((r) => isCall(r, sig)).length;

async function fails(p: Promise<unknown>, kind: string, ...parts: string[]): Promise<void> {
  try {
    await p;
  } catch (e) {
    if (!(e instanceof SyncError)) throw e;
    assert.equal(e.kind, kind, e.message);
    for (const s of parts) assert.ok(e.message.includes(s), `"${s}" not in: ${e.message}`);
    return;
  }
  assert.fail(`expected a ${kind} failure`);
}

// ABI words in answers and logs, as hex.
const word = (hex: string, k: number) => hex.slice(2 + 64 * k, 2 + 64 * (k + 1));
const setWord = (hex: string, k: number, w: string) => "0x" + hex.slice(2, 2 + 64 * k) + w + hex.slice(2 + 64 * (k + 1));
const uintWord = (v: bigint | number) => BigInt(v).toString(16).padStart(64, "0");
const addrWord = (x: Bytes) => "0".repeat(24) + toHex(x).slice(2);
const bytesWord = (x: Bytes) => toHex(x).slice(2);
const quantity = (n: bigint) => "0x" + n.toString(16);

// ---------------------------------------------------------------------------------------------------------------
// The event, its batches and its purchases.

interface Ev {
  label: string;
  salt: Bytes;
  eventKey: Bytes;
  claim: ClaimKey;
  seated: boolean;
  /** The book's record of the event; null when the event is not in the book. */
  seats: SeatEvent | null;
  at: bigint;
}

function termsOf(ev: Ev, seatPay: number = PAY_MODE.SEAT_BOOK): Bytes {
  const until = ev.at + 30n * DAY;
  return encodeTermsV2({
    ...emptyTermsV2(),
    classes: [
      { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 10 },
      { id: 2, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: ev.seated ? seatPay : PAY_MODE.HIDDEN_CLAIM, firstSlot: 10, slotCount: 20 },
    ],
    transferCutoff: ev.at + 20n * DAY,
    witnesses: [
      { key: WITNESS.addr, notAfter: until, firstSlot: 0, slotCount: 10 },
      ...(ev.seated ? [{ key: PAY_WITNESS.addr, notAfter: until, firstSlot: 10, slotCount: 20 }] : []),
    ],
    posters: [{ kind: 0, key: POSTER.addr }],
    claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), ev.claim.public),
    seatBook: ev.seated ? TEST_BOOK : ZERO20,
  });
}

/** Registers an event of the account in the registry, and (seated, unless told not to) in the book. */
async function eventOn(label: string, o: { seated?: boolean; inBook?: boolean } = {}): Promise<Ev> {
  const seated = o.seated ?? true;
  const salt = testBytes32(`seat-sync/${label}/salt`);
  const eventKey = deriveEventKey(TEST_CHAIN_ID, TEST_REGISTRY, ACCOUNT.addr, salt);
  const seats = seated && (o.inBook ?? true) ? await registerSeats(a, { account: ACCOUNT.addr, salt, seats: N, pay: PAY_WITNESS }) : null;
  const ev: Ev = { label, salt, eventKey, claim: claimKeyOf(eventKey, testBytes32(`seat-sync/${label}/kE`)), seated, seats, at: await a.time() };
  const root = classRoot(eventKey, N, seated ? TEST_BOOK : ZERO20, TABLE);
  await registryCall(a, ACCOUNT.addr, "register", [toHex(salt), N, toHex(root), toHex(termsOf(ev))]);
  return ev;
}

let counter = 0;
/** A first claim of `slot` for `owner`, paid by the claim witness, sealed to the event's claim key. */
function claimOf(ev: Ev, slot: number, owner: Bytes): { entry: Bytes; secret: Bytes } {
  const k = hiddenKeyPair(labelRandom(`seat-sync/${ev.label}/claim/${counter++}`).random);
  const f = { eventKey: ev.eventKey, slot, tag: k.hidden, flags: 0, owner, ref: testBytes32(`seat-sync/${ev.label}/claim-ref/${slot}`) };
  const sealed = sealClaim(CTX, ev.claim.public, k.secret, f, signPaid(CTX, WITNESS.priv, f));
  return { entry: sealed.entry, secret: sealed.ticketSecret };
}

/** A batch's payload: the entries at places 1, 2, ... and fillers elsewhere. */
function payload(entries: Bytes[] = []): Bytes {
  const n = counter++;
  const all = Array.from({ length: BATCH_ENTRIES }, (_, k) => fillerFor(`seat-sync/batch/${n}/${k}`));
  entries.forEach((e, k) => (all[1 + k] = e));
  return buildBatch(all);
}
async function postBatch(by: TestKey, entries: Bytes[] = []): Promise<bigint> {
  return BigInt((await post(a, by.addr, payload(entries))).blockNumber);
}

interface Bought {
  seats: number[];
  owners: TestKey[];
  refs: Bytes[];
  oneTime: ClaimKey;
  buyer: P256Key;
}
function bought(ev: Ev, seats: number[], owners: TestKey[]): Bought {
  const k = counter++;
  return {
    seats,
    owners,
    refs: seats.map((s) => testBytes32(`seat-sync/${ev.label}/ref/${s}`)),
    oneTime: claimKeyOf(testBytes32(`seat-sync/one-time/${k}`), testBytes32(`seat-sync/one-time-kE/${k}`)),
    buyer: p256Key(`seat-sync/buyer/${k}`),
  };
}
const purchase = (b: Bought): SeatPurchase => ({ seats: b.seats, owners: b.owners.map((o) => o.addr), refs: b.refs, keyPart: b.oneTime.public });
async function buy(ev: Ev, b: Bought): Promise<bigint> {
  return BigInt((await buySeats(a, ev.seats!, purchase(b), b.buyer)).blockNumber);
}
const buyTx = (ev: Ev, b: Bought) => buySend(ev.seats!, purchase(b), b.buyer);

/** The sales the book holds for these purchases, in its order, numbered from `from`. */
function salesOf(list: [Bought, bigint][], from = 0): SeatSale[] {
  let index = from;
  return list.flatMap(([b, block]) =>
    b.seats.map((slot, i) => ({ index: index++, slot, block, owner: b.owners[i]!.addr, ref: b.refs[i]!, keyPart: b.oneTime.public })),
  );
}

/** The book's head for an event at the latest block, read with viem. */
async function bookHead(eventKey: Bytes): Promise<SalesHead> {
  const data = encodeFunctionData({ abi: SEAT_BOOK.abi, functionName: "headOf", args: [toHex(eventKey)] });
  const out = await a.rpc("eth_call", [{ to: toHex(TEST_BOOK), data }, "latest"]);
  const [count, fingerprint] = decodeFunctionResult({ abi: SEAT_BOOK.abi, functionName: "headOf", data: out }) as [number, Hex];
  return { count: Number(count), fingerprint: fromHex(fingerprint) };
}

const target = (ev: Ev) => ({ chainId: TEST_CHAIN_ID, book: TEST_BOOK, eventKey: ev.eventKey });

/** The pass's pins: the event as the chain shows it now, its first `versions` versions (all by default). */
async function pinsOf(ev: Ev, versions?: number): Promise<DoorPins> {
  const s = await syncEvent(ops(), { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: ev.eventKey, account: ACCOUNT.addr }, 0n);
  return {
    chainId: TEST_CHAIN_ID,
    pool: TEST_POOL,
    registry: TEST_REGISTRY,
    eventKey: ev.eventKey,
    account: ACCOUNT.addr,
    N,
    root: s.event.root,
    versions: s.event.versions.slice(0, versions).map(versionPin),
    keys: s.event.keys,
  };
}

function qr(ev: Ev, slot: number, owner: TestKey): Bytes {
  const doorPassSig = signDoorPass(CTX, owner.priv, { eventKey: ev.eventKey, slot, owner: owner.addr });
  return encodeTicketQr({ eventKey: ev.eventKey, slot, owner: owner.addr, doorPassSig, promise: null, liveAt: null });
}
/** The verdict as "result/reason". */
function says(view: DoorViewV2, code: Bytes, at: bigint): string {
  const v = checkTicketV2(view, code, { deviceTime: at, refusals: [], admitted: new Set() });
  return `${v.result}/${v.reason}`;
}

/**
 * The event most tests read: a claim of slot 3 (holder A) in batch 0 by the listed poster; seat 12 (B) alone in its
 * block; in one block, a reserved group of 14, 15, 16 (C, C, A) and then seat 20 (B); batch 1; seat 25 (C) alone in
 * the next block, the one after batch 1's. Six sales.
 */
async function standardSales() {
  const ev = await eventOn("main");
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]);
  const p1 = bought(ev, [12], [K.holderB]);
  const b1 = await buy(ev, p1);
  const p2 = bought(ev, [14, 15, 16], [K.holderC, K.holderC, K.holderA]);
  await reserveSeats(a, ev.seats!, p2.seats, p2.buyer);
  const p3 = bought(ev, [20], [K.holderB]);
  const [r2] = await inOneBlock(a, [buyTx(ev, p2), buyTx(ev, p3)]);
  const group = BigInt(r2.blockNumber);
  const batch1 = await postBatch(POSTER);
  const p4 = bought(ev, [25], [K.holderC]);
  const b4 = await buy(ev, p4);
  assert.equal(b4, batch1 + 1n);
  await a.finalise();
  const sales = salesOf([
    [p1, b1],
    [p2, group],
    [p3, group],
    [p4, b4],
  ]);
  return { ev, claim, sales, blocks: [b1, group, b4], group, last: b4, p4 };
}

// ---------------------------------------------------------------------------------------------------------------

test("seat sales: every sale from the book's logs, proven against the head both operators show; a door admits by them", async () => {
  const { ev, sales, blocks } = await standardSales();
  const w = watched();
  const r = await syncSeatSales(w.ops, target(ev));
  assert.deepEqual(r.sales, sales);
  assert.deepEqual(r.head, await bookHead(ev.eventKey));
  assert.deepEqual(r.head, foldSales(SALES_START, sales));
  assert.deepEqual(r.from, SALES_START);
  const fin = await a.rpc("eth_getBlockByNumber", ["finalized", false]);
  assert.equal(r.block.number, BigInt(fin.number));
  assert.equal(toHex(r.block.hash), fin.hash);
  assert.equal(r.block.time, BigInt(fin.timestamp));

  // Every call is at the agreed block, by hash; the logs come from one operator, by block number, one block each,
  // never past the agreed block, in one JSON-RPC batch, filtered to the book and the event.
  const tag = { blockHash: toHex(r.block.hash), requireCanonical: true };
  for (const req of [...w.a(), ...w.b()].filter((q) => q.method === "eth_call")) assert.deepEqual(req.params[1], tag);
  assert.equal(callsTo(w.a(), "headOf(bytes32)"), 1);
  assert.equal(callsTo(w.b(), "headOf(bytes32)"), 1);
  assert.equal(callsTo(w.a(), "events(bytes32)"), 1);
  assert.equal(callsTo(w.a(), "soldBlocks(bytes32,uint32,uint32)"), 1);
  assert.equal(callsTo(w.b(), "soldBlocks(bytes32,uint32,uint32)") + callsTo(w.b(), "events(bytes32)"), 0);
  assert.deepEqual(logBlocks(w.a()), blocks);
  assert.equal(logRequests(w.b()).length, 0);
  assert.equal(w.sendsA.filter((s) => s.some((q) => q.method === "eth_getLogs")).length, 1);
  for (const req of logRequests(w.a())) {
    const f = req.params[0];
    assert.equal(f.fromBlock, f.toBlock);
    assert.ok(BigInt(f.fromBlock) <= r.block.number);
    assert.equal(f.address, toHex(TEST_BOOK));
    assert.deepEqual(f.topics, [toHex(SOLD_TOPIC), toHex(ev.eventKey)]);
  }

  // Paged: soldBlocks seven seats a call (30 seats: five calls), logs two blocks a batch (two batches).
  const paged = watched();
  const p = await syncSeatSales(paged.ops, target(ev), SALES_START, { soldBlocksPerCall: 7, logBlocksPerCall: 2 });
  assert.deepEqual(p.sales, sales);
  const pages = paged.a().filter((q) => isCall(q, "soldBlocks(bytes32,uint32,uint32)")).map((q) => q.params[0].data.slice(-128));
  assert.deepEqual(pages, [[0, 7], [7, 7], [14, 7], [21, 7], [28, 2]].map(([f, n]) => uintWord(f!) + uintWord(n!)));
  assert.deepEqual(
    paged.sendsA.filter((s) => s.some((q) => q.method === "eth_getLogs")).map((s) => s.map((q) => BigInt(q.params[0].fromBlock))),
    [blocks.slice(0, 2), blocks.slice(2)],
  );
  // One seat a call and one block a batch: the edges of the paging.
  const one = await syncSeatSales(ops(), target(ev), SALES_START, { soldBlocksPerCall: 1, logBlocksPerCall: 1 });
  assert.deepEqual(one.sales, sales);

  // The door: everything at one block; a seat the book sold admits its buyer, a claimed slot its owner, an unsold
  // seat is no ticket.
  const now = (await a.time()) + 5n;
  const d = await syncDoorV2(ops(), await pinsOf(ev), ev.claim.secret, now);
  assert.deepEqual(d.block, r.block);
  assert.deepEqual(d.salesHead, r.head);
  assert.deepEqual(d.sync.seats, { book: TEST_BOOK, atBlock: r.block.number, versionBlocks: [null], sales });
  assert.equal(d.sync.count, 2);
  assert.deepEqual(
    d.sync.batches.map((b) => b.index),
    [0, 1],
  );
  assert.ok(d.sync.batches.every((b) => b.payload !== null && b.payload.length === 4000));
  assert.equal(d.sync.syncTime, r.block.time);
  assert.equal(d.sync.deviceTimeAtSync, now);
  assert.equal(d.view.read.settled, true);
  assert.deepEqual(
    d.view.read.sales.map((s) => s.verdict),
    sales.map(() => "ticket"),
  );
  assert.equal(says(d.view, qr(ev, 14, K.holderC), now), "admit/on-chain");
  assert.equal(says(d.view, qr(ev, 16, K.holderA), now), "admit/on-chain");
  assert.equal(says(d.view, qr(ev, 25, K.holderC), now), "admit/on-chain");
  assert.equal(says(d.view, qr(ev, 14, K.holderB), now), "refuse/another-owner");
  assert.equal(says(d.view, qr(ev, 3, K.holderA), now), "admit/on-chain");
  assert.equal(says(d.view, qr(ev, 11, K.holderA), now), "refuse/no-ticket");
  assert.equal(says(d.view, qr(ev, 4, K.holderA), now), "refuse/no-ticket");
});

test("resume: from a proven head only the later sales are read; at the head nothing but the head is asked", async () => {
  const ev = await eventOn("resume");
  const p1 = bought(ev, [12], [K.holderB]);
  const b1 = await buy(ev, p1);
  const p2 = bought(ev, [14, 15], [K.holderC, K.holderA]);
  const p3 = bought(ev, [20], [K.holderB]);
  const [r2] = await inOneBlock(a, [buyTx(ev, p2), buyTx(ev, p3)]);
  await a.finalise();
  const first = await syncSeatSales(ops(), target(ev));
  assert.equal(first.head.count, 4);

  const p4 = bought(ev, [25], [K.holderC]);
  const b4 = await buy(ev, p4);
  const p5 = bought(ev, [26, 27, 28], [K.holderA, K.holderA, K.holderB]);
  const b5 = await buy(ev, p5);
  await a.finalise();
  const all = salesOf([
    [p1, b1],
    [p2, BigInt(r2.blockNumber)],
    [p3, BigInt(r2.blockNumber)],
    [p4, b4],
    [p5, b5],
  ]);

  const w = watched();
  const later = await syncSeatSales(w.ops, target(ev), first.head);
  assert.deepEqual(later.from, first.head);
  assert.deepEqual(later.sales, all.slice(4));
  assert.deepEqual(later.head, foldSales(SALES_START, all));
  assert.deepEqual(logBlocks(w.a()), [b4, b5]);
  // From the start, the same head and every sale.
  assert.deepEqual((await syncSeatSales(ops(), target(ev))).sales, all);

  // At the head: the agreed headOf and nothing else of the book.
  const at = watched();
  const none = await syncSeatSales(at.ops, target(ev), later.head);
  assert.deepEqual(none.sales, []);
  assert.deepEqual(none.head, later.head);
  for (const reqs of [at.a(), at.b()]) {
    assert.deepEqual(
      reqs.filter((q) => q.method === "eth_call").map((q) => q.params[0].data.slice(0, 10)),
      [sel("headOf(bytes32)")],
    );
    assert.equal(logRequests(reqs).length, 0);
  }

  // A checkpoint ahead of the book, or the book's count with another fingerprint: refused, nothing more asked.
  await fails(syncSeatSales(ops(), target(ev), { count: later.head.count + 1, fingerprint: later.head.fingerprint }), "head-below-checkpoint");
  const wrong = { count: later.head.count, fingerprint: later.head.fingerprint.map((x, k) => (k === 0 ? x ^ 1 : x)) };
  const bad = watched();
  await fails(syncSeatSales(bad.ops, target(ev), wrong), "sales-not-proven");
  assert.equal(logRequests([...bad.a(), ...bad.b()]).length + callsTo(bad.a(), "soldBlocks(bytes32,uint32,uint32)"), 0);
  // An earlier count with another fingerprint: the sales after it fold to another head.
  const earlier = { count: first.head.count, fingerprint: first.head.fingerprint.map((x, k) => (k === 25 ? x ^ 1 : x)) };
  await fails(syncSeatSales(ops(), target(ev), earlier), "sales-not-proven", "a:", "b:");

  // Misuse throws before anything is asked.
  const misuse = watched();
  await assert.rejects(syncSeatSales(misuse.ops, target(ev), { count: -1, fingerprint: SALES_START.fingerprint }));
  await assert.rejects(syncSeatSales(misuse.ops, target(ev), { count: 0, fingerprint: new Uint8Array(25) }));
  await assert.rejects(syncSeatSales(misuse.ops, { ...target(ev), book: new Uint8Array(19) }));
  await assert.rejects(syncSeatSales(misuse.ops, { ...target(ev), eventKey: new Uint8Array(31) }));
  for (const o of [{ soldBlocksPerCall: 0 }, { logBlocksPerCall: 0 }, { maxSales: -1 }, { maxSeats: 1.5 }]) {
    await assert.rejects(syncSeatSales(misuse.ops, target(ev), SALES_START, o));
  }
  assert.equal(misuse.a().length + misuse.b().length, 0);
});
