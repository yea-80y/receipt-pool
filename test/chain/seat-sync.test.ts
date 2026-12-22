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
  DoorV2,
  MOVE_MODE,
  PAY_MODE,
  SALES_START,
  buildBatch,
  buildMove,
  buildVoid,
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
  type ReadResultV2,
  type SalesHead,
  type SeatSale,
  openCheckpointV2,
  sealCheckpointV2,
  type CheckpointBinding,
  type CheckpointV2,
} from "../../src/index.ts";
import { readResultV2ToJson, readerStateV2ToJson } from "../../scripts/lib/json-v2.ts";
import { resumeDiffers } from "../../scripts/lib/cut-v2.ts";
import {
  SOLD_TOPIC,
  Stopped,
  SyncError,
  httpTransport,
  syncDoorV2,
  syncEvent,
  syncPosters,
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
import { LOCAL, flipLast, isCall, lying, sel, type Req } from "./operators.ts";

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
const POSTER2 = testKey("seat-sync/poster-2");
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
  const inner = through ?? httpTransport(a.url, LOCAL);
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
    { name: "a", transport: x ?? httpTransport(a.url, LOCAL), noLogs: noLogs[0] },
    { name: "b", transport: y ?? httpTransport(a.url, LOCAL), noLogs: noLogs[1] },
  ];
}
/** Two operators that write down their requests. */
function watched(x?: Transport, y?: Transport, noLogs: [boolean, boolean] = [false, false]) {
  const sendsA: Req[][] = [];
  const sendsB: Req[][] = [];
  return { ops: ops(recording(sendsA, x), recording(sendsB, y), noLogs), sendsA, sendsB, a: () => sendsA.flat(), b: () => sendsB.flat() };
}
/**
 * Operators whose every request fails at once: for misuse that must be refused before anything is asked. A build that
 * forgot the check asks, and fails fast here, instead of paging forever with a page size of 0.
 */
const refusing = (): [Operator, Operator] => {
  const no: Transport = { send: async () => { throw new Error("asked: the misuse was not refused first"); } };
  return [{ name: "a", transport: no, noLogs: false }, { name: "b", transport: no, noLogs: false }];
};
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

/**
 * The event's terms. Seated: class 2 is paid as `seatPay` says (sold through the book by default). `posters` are the
 * listed posters; `claimsLocked` makes class 1 a class whose tickets never move.
 */
function termsOf(ev: Ev, o: { seatPay?: number; posters?: TestKey[]; claimsLocked?: boolean } = {}): Bytes {
  const until = ev.at + 30n * DAY;
  const seatPay = o.seatPay ?? PAY_MODE.SEAT_BOOK;
  const posters = o.posters ?? [POSTER];
  const [move1, moves1] = o.claimsLocked ? [MOVE_MODE.LOCKED, 0] : [MOVE_MODE.GIFT, 3];
  return encodeTermsV2({
    ...emptyTermsV2(),
    classes: [
      { id: 1, moveMode: move1, maxMoves: moves1, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 10 },
      { id: 2, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: ev.seated ? seatPay : PAY_MODE.HIDDEN_CLAIM, firstSlot: 10, slotCount: 20 },
    ],
    transferCutoff: ev.at + 20n * DAY,
    witnesses: [
      { key: WITNESS.addr, notAfter: until, firstSlot: 0, slotCount: 10 },
      ...(ev.seated ? [{ key: PAY_WITNESS.addr, notAfter: until, firstSlot: 10, slotCount: 20 }] : []),
    ],
    posters: posters.map((p) => ({ kind: 0, key: p.addr })),
    claimKey: concat(new Uint8Array([CLAIM_KEY_X25519]), ev.claim.public),
    seatBook: ev.seated ? TEST_BOOK : ZERO20,
  });
}

/**
 * Registers an event of the account in the registry, and (seated, unless told not to) in the book. Seated: the class
 * root names the book, and class 2 is sold through it unless `firstPay` says otherwise for the first version.
 */
async function eventOn(label: string, o: { seated?: boolean; inBook?: boolean; firstPay?: number; posters?: TestKey[] } = {}): Promise<Ev> {
  const seated = o.seated ?? true;
  const salt = testBytes32(`seat-sync/${label}/salt`);
  const eventKey = deriveEventKey(TEST_CHAIN_ID, TEST_REGISTRY, ACCOUNT.addr, salt);
  const seats = seated && (o.inBook ?? true) ? await registerSeats(a, { account: ACCOUNT.addr, salt, seats: N, pay: PAY_WITNESS }) : null;
  const ev: Ev = { label, salt, eventKey, claim: claimKeyOf(eventKey, testBytes32(`seat-sync/${label}/kE`)), seated, seats, at: await a.time() };
  const root = classRoot(eventKey, N, seated ? TEST_BOOK : ZERO20, TABLE);
  await registryCall(a, ACCOUNT.addr, "register", [toHex(salt), N, toHex(root), toHex(termsOf(ev, { seatPay: o.firstPay, posters: o.posters }))]);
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
  const batch0 = await postBatch(POSTER, [claim.entry]);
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
  return { ev, claim, sales, blocks: [b1, group, b4], group, last: b4, p4, batch0 };
}

// ---------------------------------------------------------------------------------------------------------------

test("seat sales: every sale from the book's logs, proven against the head both operators show; a door admits by them", async () => {
  const { ev, sales, blocks, batch0 } = await standardSales();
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
  // One seat a call and one block a batch: the edges of the paging (a count of seats the page size divides).
  const single = watched();
  const one = await syncSeatSales(single.ops, target(ev), SALES_START, { soldBlocksPerCall: 1, logBlocksPerCall: 1 });
  assert.deepEqual(one.sales, sales);
  assert.equal(callsTo(single.a(), "soldBlocks(bytes32,uint32,uint32)"), N);
  assert.equal(single.sendsA.filter((s) => s.some((q) => q.method === "eth_getLogs")).length, blocks.length);

  // The door: everything at one block; a seat the book sold admits its buyer, a claimed slot its owner, an unsold
  // seat is no ticket.
  const now = (await a.time()) + 5n;
  const d = await syncDoorV2(ops(), await pinsOf(ev), ev.claim.secret, now);
  assert.deepEqual(d.block, r.block);
  assert.deepEqual(d.salesHead, r.head);
  assert.deepEqual(d.sync.seats, { book: TEST_BOOK, versionBlocks: [batch0], sales });
  assert.equal(d.sync.atBlock, r.block.number);
  assert.equal(d.sync.count, 2);
  assert.deepEqual(
    d.sync.batches.map((b) => b.index),
    [0, 1],
  );
  // The batches as the stream's own read gives them: record, time, block and payload.
  const stream = await syncEvent(ops(), { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: ev.eventKey, account: ACCOUNT.addr }, 0n);
  assert.deepEqual(
    d.sync.batches,
    stream.batches.map((b) => ({ ...stream.records[b.index]!, index: b.index, payload: b.payload })),
  );
  assert.ok(d.sync.batches.every((b) => b.payload !== null && b.payload.length === 4000));
  assert.equal(d.sync.syncTime, r.block.time);
  assert.equal(d.sync.deviceTimeAtSync, now);
  // Payloads from the caller's sources first: then no operator is asked for one.
  const held = new Map(d.sync.batches.map((b) => [b.index, b.payload!]));
  const viaSource = watched();
  const d3 = await syncDoorV2(viaSource.ops, await pinsOf(ev), ev.claim.secret, now, { payloadSources: [async (i) => held.get(i)!] });
  assert.deepEqual(d3.sync.batches, d.sync.batches);
  for (const q of [...viaSource.a(), ...viaSource.b()]) {
    assert.ok(!(q.method === "eth_getLogs" && q.params[0].address === toHex(TEST_POOL)) && q.params[1] !== true, JSON.stringify(q));
  }
  // The latest block time is the lower of the two operators'.
  const latest = BigInt((await a.rpc("eth_getBlockByNumber", ["latest", false])).timestamp);
  assert.equal(d.sync.latestBlockTime, latest);
  const earlier: Change = (req, result) =>
    req.method === "eth_getBlockByNumber" && req.params[0] === "latest" ? { ...result, timestamp: quantity(BigInt(result.timestamp) - 100n) } : result;
  for (const pair of [ops(lie(earlier)), ops(undefined, lie(earlier))]) {
    assert.equal((await syncDoorV2(pair, await pinsOf(ev), ev.claim.secret, now)).sync.latestBlockTime, latest - 100n);
  }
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
  // Two blocks more: the last purchase's block is the finalised one, the block the read is at.
  await a.rpc("anvil_mine", ["0x2", "0x1"]);
  const all = salesOf([
    [p1, b1],
    [p2, BigInt(r2.blockNumber)],
    [p3, BigInt(r2.blockNumber)],
    [p4, b4],
    [p5, b5],
  ]);

  const w = watched();
  const given = { count: first.head.count, fingerprint: first.head.fingerprint.slice() };
  const later = await syncSeatSales(w.ops, target(ev), given);
  // What the read returns is its own: the caller's checkpoint changed afterwards does not change it.
  given.fingerprint.fill(0);
  assert.equal(later.block.number, b5);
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
    // First against operators that refuse every request: a build that asks anything fails here at once.
    const [name] = Object.keys(o);
    await assert.rejects(syncSeatSales(refusing(), target(ev), SALES_START, o), new RegExp(`^Error: ${name}`));
    await assert.rejects(syncDoorV2(refusing(), await pinsOf(ev), ev.claim.secret, 0n, { seatSales: o }), new RegExp(`^Error: ${name}`));
    await assert.rejects(syncSeatSales(misuse.ops, target(ev), SALES_START, o));
  }
  assert.equal(misuse.a().length + misuse.b().length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// Lies, each told by an operator's transport about the answers only one operator gives.

/** soldBlocks: the answer for `seat` changed (to null: the seat shown unsold). */
function soldAt(seat: number, to: (block: bigint) => bigint | null): Change {
  return (req, result) => {
    if (!isCall(req, "soldBlocks(bytes32,uint32,uint32)")) return result;
    const args = "0x" + String(req.params[0].data).slice(10);
    const from = Number(BigInt("0x" + word(args, 1)));
    const n = Number(BigInt("0x" + word(args, 2)));
    if (seat < from || seat >= from + n) return result;
    const k = seat - from;
    const b = to(BigInt("0x" + word(result, 3 + k)));
    const out = setWord(result, 3 + k, uintWord(b ?? 0n));
    return b === null ? setWord(out, 4 + n + k, uintWord(0)) : out;
  };
}
/** events: another count of seats. */
const seatsShown =
  (seats: number): Change =>
  (req, result) =>
    isCall(req, "events(bytes32)") ? setWord(result, 1, uintWord(seats)) : result;
/** headOf: one byte of the fingerprint changed (a head that decodes, but is not the book's). */
const headShown: Change = (req, result) => {
  if (!isCall(req, "headOf(bytes32)")) return result;
  const w = word(result, 1);
  return setWord(result, 1, (parseInt(w.slice(0, 2), 16) ^ 1).toString(16).padStart(2, "0") + w.slice(2));
};
/** eth_getLogs of `block`: the list changed. */
const logsAt =
  (block: bigint, f: (logs: any[]) => unknown): Change =>
  (req, result) =>
    req.method === "eth_getLogs" && BigInt(req.params[0].fromBlock) === block ? f(structuredClone(result)) : result;
const firstLog = (f: (log: any) => any) => (logs: any[]) => [f(logs[0]), ...logs.slice(1)];
/** A word of the first log's data changed; `at(n)` places it for a purchase of n seats. */
const logWord = (at: (n: number) => number, w: string) =>
  firstLog((l) => ({ ...l, data: setWord(l.data, at(((l.data.length - 2) / 64 - 9) / 3), w) }));

test("lying operators: a wrong answer from one costs a request, never another list of sales; both lying the same way proves nothing", async () => {
  const { ev, sales, group, last } = await standardSales();
  // Seat 25 is the only sale in its block, the one after batch 1's (no sale there); the group's block holds two logs.
  // The third column: whether operator a gets as far as being asked for logs.
  const lies: [string, Change, boolean][] = [
    ["soldBlocks shows a sold seat unsold", soldAt(25, () => null), true],
    ["soldBlocks names another block", soldAt(25, (b) => b - 1n), true],
    ["soldBlocks names a block past the one read", soldAt(25, () => last + 100n), false],
    ["events names too few seats", seatsShown(25), true],
    // Its pages are refused too: a build that paged past the limit would fail here at once, never page for ever.
    [
      "events names more seats than any event may have",
      (req, result) => {
        if (isCall(req, "soldBlocks(bytes32,uint32,uint32)")) throw new Error("paged past the limit");
        return seatsShown(2 ** 32 - 1)(req, result);
      },
      false,
    ],
    ["an events answer cut short", (req, result) => (isCall(req, "events(bytes32)") ? result.slice(0, -64) : result), false],
    ["a log dropped", logsAt(group, (l) => l.slice(1)), true],
    ["a log repeated", logsAt(group, (l) => [...l, l[0]]), true],
    ["a log from the block before", logsAt(group, firstLog((l) => ({ ...l, blockNumber: quantity(group - 1n) }))), true],
    ["another owner", logsAt(group, logWord((n) => 8 + n, addrWord(K.stranger.addr))), true],
    ["another ref", logsAt(group, logWord((n) => 9 + 2 * n, bytesWord(testBytes32("another ref")))), true],
    ["another key part", logsAt(group, logWord(() => 5, bytesWord(testBytes32("another key part")))), true],
    ["another seat", logsAt(group, logWord(() => 7, uintWord(29))), true],
    ["a log cut short", logsAt(group, firstLog((l) => ({ ...l, data: l.data.slice(0, -64) }))), true],
    ["a log from another address", logsAt(group, firstLog((l) => ({ ...l, address: toHex(testAddress("not the book")) }))), true],
    ["another event's log", logsAt(group, firstLog((l) => ({ ...l, topics: [l.topics[0], toHex(testBytes32("another event"))] }))), true],
    ["another event signature", logsAt(group, firstLog((l) => ({ ...l, topics: [toHex(testBytes32("Bought")), l.topics[1]] }))), true],
    ["a third topic", logsAt(group, firstLog((l) => ({ ...l, topics: [...l.topics, toHex(testBytes32("extra"))] }))), true],
    ["no topics", logsAt(group, firstLog(({ topics: _, ...l }) => l)), true],
    ["a removed log", logsAt(group, firstLog((l) => ({ ...l, removed: true }))), true],
    ["removed as a string", logsAt(group, firstLog((l) => ({ ...l, removed: "true" }))), true],
    ["a log that is null", logsAt(group, (l) => [null, ...l.slice(1)]), true],
    ["no list of logs", logsAt(group, () => null), true],
    ["data that is not hex", logsAt(group, firstLog((l) => ({ ...l, data: "0xzz" }))), true],
  ];
  for (const [name, change, aAsksLogs] of lies) {
    const w = watched(lie(change));
    const r = await syncSeatSales(w.ops, target(ev)).catch((e) => assert.fail(`${name}: ${e.message}`));
    assert.deepEqual(r.sales, sales, name);
    assert.ok(logRequests(w.b()).length > 0, `${name}: b gives the logs`);
    assert.equal(logRequests(w.a()).length > 0, aAsksLogs, `${name}: a asked for logs`);
    await fails(syncSeatSales(ops(lie(change), lie(change)), target(ev)), "sales-not-proven", "a:", "b:").catch((e) =>
      assert.fail(`${name}, both: ${e.message}`),
    );
  }
  // A count of seats past the limit is never paged through. The liar refuses every page outright, so a build that
  // pages anyway fails at its first page here rather than paging through four billion seats.
  const noPages: Transport = {
    send: async (body) => {
      if ((body as Req[]).some((q) => isCall(q, "soldBlocks(bytes32,uint32,uint32)"))) throw new Error("paged past the limit");
      return lie(seatsShown(2 ** 32 - 1)).send(body);
    },
  };
  const many = watched(noPages);
  await syncSeatSales(many.ops, target(ev));
  assert.equal(callsTo(many.a(), "soldBlocks(bytes32,uint32,uint32)"), 0);
  // The limit is the caller's: at 25 seats a true book of 30 is passed over, at 30 it is read.
  await fails(syncSeatSales(ops(), target(ev), SALES_START, { maxSeats: 29 }), "sales-not-proven", "more than 29");
  assert.deepEqual((await syncSeatSales(ops(), target(ev), SALES_START, { maxSeats: 30 })).sales, sales);

  // A log without the removed field is as good as one marked not removed.
  const plain = watched(lie(logsAt(group, (l) => l.map(({ removed: _, ...rest }: any) => rest))));
  assert.deepEqual((await syncSeatSales(plain.ops, target(ev))).sales, sales);
  assert.equal(logRequests(plain.b()).length, 0);

  // The head is the one answer both must give: one that differs is a disagreement, the same false one proves nothing.
  await fails(syncSeatSales(ops(lie(headShown)), target(ev)), "operators-disagree", "headOf()");
  await fails(syncSeatSales(ops(undefined, lie(headShown)), target(ev)), "operators-disagree", "headOf()");
  await fails(syncSeatSales(ops(lie(headShown), lie(headShown)), target(ev)), "sales-not-proven");
  // A transport that fails is that operator's failure as a source.
  const down: Transport = {
    async send(body) {
      if ((body as Req[]).some((q) => q.method === "eth_getLogs")) throw new TypeError("fetch failed");
      return httpTransport(a.url, LOCAL).send(body);
    },
  };
  assert.deepEqual((await syncSeatSales(ops(down), target(ev))).sales, sales);
  await fails(syncSeatSales(ops(down, down), target(ev)), "sales-not-proven", "a: fetch failed", "b: fetch failed");
});

test("sales sources: tried before each operator's logs; one that fails or gives what does not prove is passed over", async () => {
  const { ev, sales, blocks } = await standardSales();
  const given: bigint[][] = [];
  const trueLogs: SalesSource = async (book, eventKey, list) => {
    given.push([...list]);
    const out = [];
    for (const b of list) {
      const logs = await a.rpc("eth_getLogs", [
        { address: toHex(book), fromBlock: quantity(b), toBlock: quantity(b), topics: [toHex(SOLD_TOPIC), toHex(eventKey)] },
      ]);
      for (const l of logs) out.push({ block: b, data: fromHex(l.data) });
    }
    return out;
  };
  const altered: SalesSource = async (book, eventKey, list) => {
    const logs = (await trueLogs(book, eventKey, list))!;
    logs[0] = { ...logs[0]!, data: fromHex(setWord(toHex(logs[0]!.data), 5, bytesWord(testBytes32("another key part")))) };
    return logs;
  };
  const throwing: SalesSource = async () => {
    throw new Error("source down");
  };
  const nothing: SalesSource = async () => null;
  // The true logs, with each block as a number; and with the data as hex.
  const blockAsNumber = (async (book: Bytes, eventKey: Bytes, list: bigint[]) =>
    (await trueLogs(book, eventKey, list))!.map((l) => ({ ...l, block: Number(l.block) }))) as unknown as SalesSource;
  const dataAsHex = (async (book: Bytes, eventKey: Bytes, list: bigint[]) =>
    (await trueLogs(book, eventKey, list))!.map((l) => ({ ...l, data: toHex(l.data) }))) as unknown as SalesSource;

  // The first source whose logs prove is used, and no operator is asked for logs.
  const w = watched();
  const r = await syncSeatSales(w.ops, target(ev), SALES_START, { salesSources: [throwing, nothing, blockAsNumber, dataAsHex, altered, trueLogs] });
  assert.deepEqual(r.sales, sales);
  assert.equal(logRequests([...w.a(), ...w.b()]).length, 0);
  assert.equal(given.length, 4);
  assert.deepEqual(given[3], blocks);

  // Only an altered source: passed over, operator a's logs used.
  given.length = 0;
  const w2 = watched();
  assert.deepEqual((await syncSeatSales(w2.ops, target(ev), SALES_START, { salesSources: [altered] })).sales, sales);
  assert.deepEqual(logBlocks(w2.a()), blocks);
  assert.deepEqual(given, [blocks]);

  // Operators that give no logs: a true source still proves; an altered one does not, and is asked once for blocks
  // both operators name alike.
  given.length = 0;
  const w3 = watched(undefined, undefined, [true, true]);
  assert.deepEqual((await syncSeatSales(w3.ops, target(ev), SALES_START, { salesSources: [trueLogs] })).sales, sales);
  assert.equal(logRequests([...w3.a(), ...w3.b()]).length, 0);
  given.length = 0;
  await fails(
    syncSeatSales(ops(undefined, undefined, [true, true]), target(ev), SALES_START, { salesSources: [altered] }),
    "sales-not-proven",
    "source 0:",
    "a: gives no logs",
    "b: gives no logs",
  );
  assert.equal(given.length, 1);
  // The failure names each source and why: the caller's in order, then each operator.
  const failing = [throwing, nothing, blockAsNumber, dataAsHex];
  await fails(
    syncSeatSales(ops(undefined, undefined, [true, true]), target(ev), SALES_START, { salesSources: failing }),
    "sales-not-proven",
    "source 0: source down; source 1: gave no logs; source 2: log 0 is not a block and bytes; source 3: log 0 is not a block and bytes; " +
      "a: gives no logs; b: gives no logs",
  );
  // Sources that all fail leave the operators' logs to prove.
  assert.deepEqual((await syncSeatSales(ops(), target(ev), SALES_START, { salesSources: failing })).sales, sales);

  // A source is asked with the blocks each operator names: when a's miss one, or name another, again with b's.
  for (const change of [soldAt(25, () => null), soldAt(25, (b) => b - 1n)]) {
    given.length = 0;
    const w4 = watched(lie(change));
    assert.deepEqual((await syncSeatSales(w4.ops, target(ev), SALES_START, { salesSources: [trueLogs] })).sales, sales);
    assert.equal(given.length, 2);
    assert.deepEqual(given[1], blocks);
    assert.notDeepEqual(given[0], blocks);
    assert.equal(logRequests(w4.b()).length, 0);
  }
});

/** A read's outcome within 2 s: its value, its error, or "hung". */
async function settle(p: Promise<unknown>): Promise<unknown> {
  return Promise.race([p.then((v) => ({ value: v }), (e: unknown) => e), new Promise((r) => setTimeout(() => r("hung"), 2_000))]);
}

test("a stop and the sales sources: one still working is not waited for, none is asked once stopped, and a source's own Stopped ends the read", async () => {
  const { ev, sales } = await standardSales();
  const ctl = new AbortController();
  const cut = new Stopped("cut in a source");
  const hanging: SalesSource = () => {
    setTimeout(() => ctl.abort(cut), 10);
    return new Promise(() => {});
  };
  assert.equal(await settle(syncSeatSales(ops(), target(ev), SALES_START, { salesSources: [hanging], signal: ctl.signal })), cut);

  // Stopped between one source and the next, at whichever turn of the work: the next is never asked.
  let between = 0;
  for (let hops = 0; hops < 30; hops++) {
    const c = new AbortController();
    const stop = new Stopped(`after ${hops}`);
    const askedStopped: boolean[] = [];
    const first: SalesSource = async () => {
      askedStopped.push(c.signal.aborted);
      let p = Promise.resolve();
      for (let i = 0; i < hops; i++) p = p.then(() => {});
      void p.then(() => c.abort(stop));
      return null;
    };
    const second: SalesSource = async () => {
      askedStopped.push(c.signal.aborted);
      return null;
    };
    const got = await settle(syncSeatSales(ops(), target(ev), SALES_START, { salesSources: [first, second], signal: c.signal }));
    assert.deepEqual(askedStopped.filter((x) => x), [], `stopped after ${hops} turns: a source asked once stopped`);
    if (got === stop && askedStopped.length === 1) between++;
    else assert.ok(got === stop || (got as { value?: { sales: unknown } }).value?.sales !== undefined, `after ${hops} turns: ${String(got)}`);
  }
  assert.ok(between > 0, "some stop fell between the two sources");

  // A source that throws a Stopped of its own, with no signal given to the read: that ends the read.
  const own = new Stopped("the source's own");
  const stopping: SalesSource = async () => {
    throw own;
  };
  assert.equal(await settle(syncSeatSales(ops(), target(ev), SALES_START, { salesSources: [stopping] })), own);
  assert.deepEqual((await syncSeatSales(ops(), target(ev), SALES_START, { salesSources: [async () => null] })).sales, sales);
});

test("a door's read of an event cut at any request ends with the caller's Stopped", async () => {
  const { ev } = await standardSales();
  const tgt = { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: ev.eventKey, account: ACCOUNT.addr };
  const cutAt = (k: number, ctl: AbortController, cut: Stopped) => {
    const seen = { n: 0 };
    const inner = httpTransport(a.url, LOCAL);
    const t: Transport = {
      send(body, signal) {
        if (seen.n++ === k) {
          ctl.abort(cut);
          return new Promise(() => {});
        }
        return inner.send(body, signal);
      },
    };
    return { ops: ops(t, t), seen };
  };
  const whole = cutAt(Infinity, new AbortController(), new Stopped());
  await syncEvent(whole.ops, tgt, 0n);
  assert.ok(whole.seen.n > 3, `${whole.seen.n} requests`);
  for (let k = 0; k < whole.seen.n; k++) {
    const ctl = new AbortController();
    const cut = new Stopped(`cut at ${k}`);
    const got = await settle(syncEvent(cutAt(k, ctl, cut).ops, tgt, 0n, { signal: ctl.signal }));
    assert.equal(got, cut, `cut at request ${k}: ${got instanceof Error ? got.message : String(got)}`);
  }
});

test("two events in one book: each event's sales are its own, also when they share a block", async () => {
  const one = await eventOn("one");
  const two = await eventOn("two");
  const p1 = bought(one, [12], [K.holderA]);
  const q1 = bought(two, [12], [K.holderB]);
  const p2 = bought(one, [13, 14], [K.holderC, K.holderC]);
  const [r] = await inOneBlock(a, [buyTx(one, p1), buyTx(two, q1), buyTx(one, p2)]);
  const shared = BigInt(r.blockNumber);
  const q2 = bought(two, [20], [K.holderA]);
  const bq2 = await buy(two, q2);
  await a.finalise();

  const s1 = await syncSeatSales(ops(), target(one));
  const s2 = await syncSeatSales(ops(), target(two));
  assert.deepEqual(s1.sales, salesOf([[p1, shared], [p2, shared]]));
  assert.deepEqual(s2.sales, salesOf([[q1, shared], [q2, bq2]]));
  assert.deepEqual(s1.head, await bookHead(one.eventKey));
  assert.deepEqual(s2.head, await bookHead(two.eventKey));

  // The other event's log handed over among this one's: as it is (another topic 1), or relabelled as this event's.
  const [theirs] = await a.rpc("eth_getLogs", [
    { address: toHex(TEST_BOOK), fromBlock: quantity(shared), toBlock: quantity(shared), topics: [toHex(SOLD_TOPIC), toHex(two.eventKey)] },
  ]);
  for (const extra of [theirs, { ...theirs, topics: [theirs.topics[0], toHex(one.eventKey)] }]) {
    const w = watched(lie(logsAt(shared, (l) => [...l, extra])));
    assert.deepEqual((await syncSeatSales(w.ops, target(one))).sales, s1.sales);
    assert.ok(logRequests(w.b()).length > 0);
  }
});

test("version blocks: the block of the first batch each version governs, agreed; a sale is judged under the version of the last batch before it", async () => {
  await postBatch(POSTER); // batch 0, before the event
  await postBatch(POSTER); // batch 1, before the event
  const ev = await eventOn("versions"); // version 0, from batch 2
  const claim = claimOf(ev, 3, K.holderA.addr);
  const p0 = bought(ev, [11], [K.holderB]);
  await buy(ev, p0); // before batch 2: no batch of the event stands before it, so version 0
  const b2 = await postBatch(POSTER, [claim.entry]); // batch 2: version 0's first
  const p1 = bought(ev, [12], [K.holderB]);
  await buy(ev, p1);
  await postBatch(POSTER); // batch 3
  // Version 1 (from batch 4): class 2 is no longer sold through the book, and a second poster is listed. Version 2,
  // with no batch between, from batch 4 too: the same terms again.
  const v1 = toHex(termsOf(ev, { seatPay: PAY_MODE.HIDDEN_CLAIM, posters: [POSTER, POSTER2] }));
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), v1]);
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), v1]);
  const p2 = bought(ev, [13], [K.holderC]);
  await buy(ev, p2); // after version 1 was registered, with no batch since
  await a.finalise();
  const now = (await a.time()) + 5n;
  const pins = await pinsOf(ev);
  const verdicts = (sales: { slot: number; verdict: string }[]) => sales.map((s) => `${s.slot}:${s.verdict}`);
  const recordsAsked = (reqs: Req[]) => reqs.filter((q) => isCall(q, "recordsAt(uint256[])")).map((q) => q.params[0].data.slice(10));

  // (a) No batch since version 1: its block is not known (null), and every sale stands under version 0.
  const w = watched();
  const r = await syncDoorV2(w.ops, pins, ev.claim.secret, now);
  assert.deepEqual(
    r.sync.event.versions.map((v) => v.fromBatch),
    [2, 4, 4],
  );
  assert.equal(r.sync.count, 4);
  assert.deepEqual(r.sync.seats!.versionBlocks, [b2, null, null]);
  // Both operators asked for the one record, once, at the agreed block.
  for (const reqs of [w.a(), w.b()]) assert.deepEqual(recordsAsked(reqs), [uintWord(32) + uintWord(1) + uintWord(2)]);
  assert.deepEqual(verdicts(r.view.read.sales), ["11:ticket", "12:ticket", "13:ticket"]);
  assert.equal(says(r.view, qr(ev, 13, K.holderC), now), "admit/on-chain");

  // (b) Batch 4 lands between two sales in one block; one more sale in a later block; a batch by the new poster.
  const p3 = bought(ev, [14], [K.holderC]);
  const p4 = bought(ev, [15], [K.holderC]);
  const rs = await inOneBlock(a, [buyTx(ev, p3), postSend(POSTER.addr, payload()), buyTx(ev, p4)]);
  const b4 = BigInt(rs[1].blockNumber);
  const p5 = bought(ev, [16], [K.holderC]);
  assert.ok((await buy(ev, p5)) > b4);
  await postBatch(POSTER2); // batch 5
  await a.finalise();
  const now2 = (await a.time()) + 5n;
  const w2 = watched();
  const r2 = await syncDoorV2(w2.ops, pins, ev.claim.secret, now2);
  assert.deepEqual(r2.sync.seats!.versionBlocks, [b2, b4, b4]);
  // Batch 4 is asked for once, though two versions start at it.
  for (const reqs of [w2.a(), w2.b()]) assert.deepEqual(recordsAsked(reqs), [uintWord(32) + uintWord(2) + uintWord(2) + uintWord(4)]);
  // The batches before the event's first version are not read for it, by the door nor by the event's whole read.
  assert.deepEqual(
    r2.sync.batches.map((b) => b.index),
    [2, 3, 4, 5],
  );
  const whole = await syncEvent(ops(), { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: ev.eventKey, account: ACCOUNT.addr }, 0n);
  assert.deepEqual(
    whole.batches.map((b) => b.index),
    [2, 3, 4, 5],
  );
  // The sale made before batch 4's block keeps version 0; those in its block (before it in the block or after it)
  // or later are under version 1.
  assert.deepEqual(verdicts(r2.view.read.sales), ["11:ticket", "12:ticket", "13:ticket", "14:not-seated", "15:not-seated", "16:not-seated"]);
  assert.equal(says(r2.view, qr(ev, 13, K.holderC), now2), "admit/on-chain");
  assert.equal(says(r2.view, qr(ev, 12, K.holderB), now2), "admit/on-chain");
  assert.equal(says(r2.view, qr(ev, 3, K.holderA), now2), "admit/on-chain");
  // A pass that pins only version 0 reads every sale under it; what the chain shows still reads them by the rule.
  const p = await syncDoorV2(ops(), await pinsOf(ev, 1), ev.claim.secret, now2);
  assert.deepEqual(p.sync.seats!.versionBlocks, [b2, b4, b4]);
  assert.deepEqual(verdicts(p.view.read.sales), ["11:ticket", "12:ticket", "13:ticket", "14:ticket", "15:ticket", "16:ticket"]);
  assert.deepEqual(verdicts(p.view.snapshot.read.sales), verdicts(r2.view.read.sales));
  // The poster only the unpinned version lists is fetched too, in the first round with the others (each round's keys
  // in order): neither read is left asking for it.
  assert.deepEqual(p.sync.covered!.slice(0, 3).map(toHex), [ORG.addr, POSTER.addr, POSTER2.addr].map(toHex).sort());
  assert.deepEqual([p.view.read.needPosters, p.view.snapshot.read.needPosters], [[], []]);
  assert.deepEqual(
    p.sync.batches.map((b) => b.index),
    [2, 3, 4, 5],
  );

  // The records come from both operators: one that differs is a disagreement.
  const flip: Change = (req, result) => (isCall(req, "recordsAt(uint256[])") ? setWord(result, 3, uintWord(1n << 200n)) : result);
  await fails(syncDoorV2(ops(lie(flip)), pins, ev.claim.secret, now2), "operators-disagree", "recordsAt()");
  // The last version said (by both) to start at the stream's count (6): its first batch is not there yet, so null.
  // One past it cannot be on any chain.
  const startsAt =
    (fromBatch: number): Change =>
    (req, result) =>
      isCall(req, "version(bytes32,uint256)") && String(req.params[0].data).endsWith(uintWord(2)) ? setWord(result, 1, uintWord(fromBatch)) : result;
  const atEnd = await syncDoorV2(ops(lie(startsAt(6)), lie(startsAt(6))), pins, ev.claim.secret, now2);
  assert.deepEqual(atEnd.sync.seats!.versionBlocks, [b2, b4, null]);
  await fails(syncDoorV2(ops(lie(startsAt(7)), lie(startsAt(7))), pins, ev.claim.secret, now2), "rpc", "batch 7, past the stream's 6 batches");
});

test("requests stay in scope: no seated class asks no seat book; a book with no sales gives a settled view", async () => {
  const plain = await eventOn("plain", { seated: false });
  const empty = await eventOn("empty");
  const absent = await eventOn("absent", { inBook: false });
  const other = await eventOn("other");
  const c = claimOf(plain, 3, K.holderA.addr);
  const c2 = claimOf(empty, 4, K.holderB.addr);
  const b0 = await postBatch(POSTER, [c.entry, c2.entry]);
  await buy(other, bought(other, [12], [K.holderA]));
  await a.finalise();
  const now = (await a.time()) + 5n;

  const w = watched();
  const r = await syncDoorV2(w.ops, await pinsOf(plain), plain.claim.secret, now);
  assert.equal(r.sync.seats, null);
  assert.equal(r.salesHead, null);
  assert.equal(r.view.read.settled, true);
  assert.equal(says(r.view, qr(plain, 3, K.holderA), now), "admit/on-chain");
  assert.equal(says(r.view, qr(plain, 12, K.holderA), now), "refuse/no-ticket");
  const allowed = new Set([toHex(TEST_POOL), toHex(TEST_REGISTRY)]);
  const book = toHex(TEST_BOOK).slice(2);
  for (const q of [...w.a(), ...w.b()]) {
    const p = q.params[0];
    if (p && typeof p === "object") for (const addr of [p.to, p.address].filter((x) => x !== undefined)) assert.ok(allowed.has(addr), JSON.stringify(q));
    assert.ok(!JSON.stringify(q).toLowerCase().includes(book), JSON.stringify(q));
  }

  // Seated, and the book has sold nothing for it (registered in the book, or not at all): only the head is asked
  // of the book, and the view is settled.
  for (const ev of [empty, absent]) {
    const v = watched();
    const d = await syncDoorV2(v.ops, await pinsOf(ev), ev.claim.secret, now);
    assert.deepEqual(d.salesHead, SALES_START);
    assert.deepEqual(d.sync.seats, { book: TEST_BOOK, versionBlocks: [b0], sales: [] });
    assert.equal(d.sync.atBlock, d.block.number);
    assert.equal(d.view.read.settled, true);
    assert.equal(says(d.view, qr(ev, 12, K.holderA), now), "refuse/no-ticket");
    for (const reqs of [v.a(), v.b()]) {
      const toBook = reqs.filter((q) => q.params[0]?.to === toHex(TEST_BOOK) || q.params[0]?.address === toHex(TEST_BOOK));
      assert.deepEqual(
        toBook.map((q) => q.params[0].data.slice(0, 10)),
        [sel("headOf(bytes32)")],
      );
      // The one version starts at batch 0, which is on the stream: its record is asked, once.
      assert.equal(callsTo(reqs, "recordsAt(uint256[])"), 1);
    }
  }
  // An event registered after the stream's last batch: its first batch is not on the stream yet, so no record is
  // asked and its block is null.
  const early = await eventOn("early");
  await a.finalise();
  const e = watched();
  const de = await syncDoorV2(e.ops, await pinsOf(early), early.claim.secret, now);
  assert.equal(callsTo([...e.a(), ...e.b()], "recordsAt(uint256[])"), 0);
  assert.deepEqual(de.sync.seats!.versionBlocks, [null]);
  assert.equal(says((await syncDoorV2(ops(), await pinsOf(empty), empty.claim.secret, now)).view, qr(empty, 4, K.holderB), now), "admit/on-chain");
});

test("a book only a later version sells through is read for what the chain shows, also when the pass pins the earlier one", async () => {
  const later = await eventOn("later", { firstPay: PAY_MODE.HIDDEN_CLAIM });
  const b0 = await postBatch(POSTER); // batch 0
  await registryCall(a, ACCOUNT.addr, "update", [toHex(later.eventKey), toHex(termsOf(later))]); // version 1, from batch 1
  const b1 = await postBatch(POSTER); // batch 1
  const p = bought(later, [12], [K.holderB]);
  const sold = await buy(later, p); // after batch 1: under version 1
  await a.finalise();
  const now = (await a.time()) + 5n;
  for (const pinned of [1, 2]) {
    const d = await syncDoorV2(ops(), await pinsOf(later, pinned), later.claim.secret, now);
    assert.deepEqual(d.sync.seats, { book: TEST_BOOK, versionBlocks: [b0, b1], sales: salesOf([[p, sold]]) });
    assert.equal(d.sync.atBlock, d.block.number);
    assert.equal(d.view.snapshot.read.needSeatBook, null);
    assert.deepEqual(
      d.view.snapshot.read.sales.map((s) => s.verdict),
      ["ticket"],
    );
    // Pinned to version 0 only, the change the pass does not pin reads the sale otherwise: the door cannot confirm
    // it either way. With both pinned, the buyer is admitted.
    assert.equal(says(d.view, qr(later, 12, K.holderB), now), pinned === 1 ? "cannot-confirm/event-changed" : "admit/on-chain");
  }
});

test("an owner only the pinned read finds is fetched too", async () => {
  const ev = await eventOn("pinned-owner", { seated: false });
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  // Version 1, from batch 1: class 1's tickets no longer move.
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), toHex(termsOf(ev, { claimsLocked: true }))]);
  const gift = buildMove(CTX, ev.eventKey, claim.secret, { n: 0, v: 0 }, { newOwner: K.holderC.addr, ref: testBytes32("gift/locked") }, K.holderA.priv);
  await postBatch(K.holderA, [gift]); // batch 1
  await a.finalise();
  const now = (await a.time()) + 5n;
  // The pass pins version 0, under which A's gift moves slot 3 to C; under version 1 it cannot, so only the pinned
  // read needs C's batches.
  const d = await syncDoorV2(ops(), await pinsOf(ev, 1), ev.claim.secret, now);
  const ownerOf = (read: ReadResultV2) => toHex(read.tickets.find((t) => t.slot === 3)!.state.owner);
  assert.equal(ownerOf(d.view.read), toHex(K.holderC.addr));
  assert.equal(ownerOf(d.view.snapshot.read), toHex(K.holderA.addr));
  assert.ok(d.sync.covered!.some((k) => toHex(k) === toHex(K.holderC.addr)));
  assert.deepEqual([d.view.read.needPosters, d.view.snapshot.read.needPosters], [[], []]);
});

test("the posters' read and the registry's read, now shared with the door on schema 2, behave as before", async () => {
  const ev = await eventOn("shared", { seated: false });
  await postBatch(POSTER);
  await registryCall(a, ACCOUNT.addr, "cancel", [toHex(ev.eventKey)]);
  await a.finalise();
  const now = (await a.time()) + 5n;
  const pins = await pinsOf(ev);
  const stream = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
  // Which of the two agreed answers differs is named.
  const onCall =
    (sig: string): Change =>
    (req, result) =>
      isCall(req, sig) ? flipLast(result) : result;
  // The posters' limits: refused before anything is asked.
  const quiet = watched();
  for (const o of [{ ownRecordsPerCall: 0 }, { maxOwnBatches: -1 }]) {
    await assert.rejects(syncPosters(refusing(), stream, [POSTER.addr], [], o), new RegExp(`^Error: ${Object.keys(o)[0]}`));
    await assert.rejects(syncPosters(quiet.ops, stream, [POSTER.addr], [], o), /ownRecordsPerCall|maxOwnBatches/);
  }
  assert.equal(quiet.a().length + quiet.b().length, 0);
  await fails(syncPosters(ops(lie(onCall("head()"))), stream, [POSTER.addr]), "operators-disagree", "head()");
  await fails(syncPosters(ops(lie(onCall("headsOf(address[])"))), stream, [POSTER.addr]), "operators-disagree", "headsOf()");
  // The door: the registry's record as it is, a cancelled event included.
  const d = await syncDoorV2(ops(), pins, ev.claim.secret, now);
  assert.equal(d.sync.event.cancelled, true);
  assert.equal(d.sync.event.cancelledFromBatch, 1);
  assert.equal(d.sync.event.N, N);
  // A registered event with no version (both operators say so) is an operator's fault.
  const noVersions: Change = (req, result) => (isCall(req, "eventOf(bytes32)") ? setWord(result, 5, uintWord(0)) : result);
  await fails(syncDoorV2(ops(lie(noVersions), lie(noVersions)), pins, ev.claim.secret, now), "rpc", "no terms version");
});

test("a round that needs no key's batches still reads the seat book, and asks for no key's batches", async () => {
  // Both operators say the account has no key (a registry never does: registering needs one) and the terms list no
  // poster: the first round needs the book alone, the second the buyer's batches (a holder's own count for its seat).
  const ev = await eventOn("keyless", { posters: [] });
  const p = bought(ev, [12], [K.holderB]);
  const sold = await buy(ev, p);
  await a.finalise();
  const now = (await a.time()) + 5n;
  const noKeys: Change = (req, result) => (isCall(req, "keyCount(address)") ? setWord(result, 0, uintWord(0)) : result);
  const w = watched(lie(noKeys), lie(noKeys));
  const d = await syncDoorV2(w.ops, { ...(await pinsOf(ev)), keys: [] }, ev.claim.secret, now);
  assert.deepEqual(d.sync.event.keys, []);
  assert.deepEqual(d.sync.seats!.sales, salesOf([[p, sold]]));
  assert.deepEqual(d.sync.covered, [K.holderB.addr]);
  assert.deepEqual([d.view.read.needSeatBook, d.view.read.needPosters], [null, []]);
  for (const reqs of [w.a(), w.b()]) assert.equal(callsTo(reqs, "headsOf(address[])"), 1);
});

test("rounds: each owner the read finds is fetched at the same block until nothing more is asked; a move by an owner's own key applies", async () => {
  const ev = await eventOn("rounds");
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  const p = bought(ev, [12], [K.holderB]);
  await buy(ev, p);
  // A gives slot 3 to C, and B gives seat 12 to C, each in a batch of their own key, which no version lists.
  const giftA = buildMove(CTX, ev.eventKey, claim.secret, { n: 0, v: 0 }, { newOwner: K.holderC.addr, ref: testBytes32("gift/3") }, K.holderA.priv);
  await postBatch(K.holderA, [giftA]); // batch 1
  const seat = seatSecret(CTX, ev.eventKey, TEST_BOOK, 12, p.oneTime.public, p.oneTime.secret, ev.claim.public)!;
  const giftB = buildMove(CTX, ev.eventKey, seat, { n: 0, v: 0 }, { newOwner: K.holderC.addr, ref: testBytes32("gift/12") }, K.holderB.priv);
  await postBatch(K.holderB, [giftB]); // batch 2
  await postBatch(POSTER); // batch 3: fetched in the first round, before batches 1 and 2
  // Made after the block read: never part of it.
  await a.finalise();
  await postBatch(K.holderC);
  const now = (await a.time()) + 5n;
  const pins = await pinsOf(ev);

  // Round 1: the account's key, the poster and the book. Round 2: A (the claim) and B (the sale). Round 3: C. Then
  // the read asks for nothing.
  const w = watched();
  const r = await syncDoorV2(w.ops, pins, ev.claim.secret, now);
  assert.equal(r.view.read.settled, true);
  assert.equal(r.sync.count, 4);
  assert.deepEqual(
    r.sync.batches.map((b) => [b.index, toHex(b.poster)]),
    [
      [0, toHex(POSTER.addr)],
      [1, toHex(K.holderA.addr)],
      [2, toHex(K.holderB.addr)],
      [3, toHex(POSTER.addr)],
    ],
  );
  const hexes = (xs: Bytes[]) => xs.map(toHex);
  const sorted = (xs: Bytes[]) => hexes(xs).sort();
  assert.deepEqual(hexes(r.sync.covered!), [
    ...sorted([ORG.addr, POSTER.addr]),
    ...sorted([K.holderA.addr, K.holderB.addr]),
    toHex(K.holderC.addr),
  ]);
  assert.deepEqual(
    r.view.read.applied.map((x) => [x.batch, x.slot, x.rule]),
    [
      [0, 3, "claim"],
      [1, 3, "move"],
      [2, 12, "move"],
    ],
  );
  assert.equal(says(r.view, qr(ev, 3, K.holderC), now), "admit/on-chain");
  assert.equal(says(r.view, qr(ev, 3, K.holderA), now), "refuse/another-owner");
  assert.equal(says(r.view, qr(ev, 12, K.holderC), now), "admit/on-chain");
  assert.equal(says(r.view, qr(ev, 12, K.holderB), now), "refuse/another-owner");
  // Every round at the one block; the book once.
  const tag = { blockHash: toHex(r.block.hash), requireCanonical: true };
  for (const q of [...w.a(), ...w.b()].filter((x) => x.method === "eth_call")) assert.deepEqual(q.params[1], tag);
  assert.equal(callsTo(w.a(), "headOf(bytes32)"), 1);
  assert.equal(callsTo(w.a(), "headsOf(address[])"), 3);
  assert.equal(callsTo(w.a(), "head()"), 1);

  assert.equal((await syncDoorV2(ops(), pins, ev.claim.secret, now, { maxRounds: 3 })).view.read.settled, true);
  await fails(syncDoorV2(ops(), pins, ev.claim.secret, now, { maxRounds: 2 }), "too-many-rounds");
  await fails(syncDoorV2(ops(), pins, ev.claim.secret, now, { maxRounds: 1 }), "too-many-rounds", "after 1 rounds", "2 keys");
  for (const maxRounds of [0, 1.5]) await assert.rejects(syncDoorV2(ops(), pins, ev.claim.secret, now, { maxRounds }), /maxRounds/);
  // A claim secret of another length: refused before anything is asked.
  const early = watched();
  await assert.rejects(syncDoorV2(early.ops, pins, ev.claim.secret.slice(1), now), /claim secret/);
  assert.equal(early.a().length + early.b().length, 0);
  // The keys' limits are the posters' read's: checked before anything is asked, and a key past the limit fails.
  for (const o of [{ ownRecordsPerCall: 0 }, { ownRecordsPerCall: 1.5 }, { maxOwnBatches: -1 }, { maxOwnBatches: 1.5 }]) {
    await assert.rejects(syncDoorV2(refusing(), pins, ev.claim.secret, now, o), new RegExp(`^Error: ${Object.keys(o)[0]}`));
    const quiet = watched();
    await assert.rejects(syncDoorV2(quiet.ops, pins, ev.claim.secret, now, o), /ownRecordsPerCall|maxOwnBatches/);
    assert.equal(quiet.a().length + quiet.b().length, 0);
  }
  await fails(syncDoorV2(ops(), pins, ev.claim.secret, now, { maxOwnBatches: 0 }), "too-many-own-batches");
  assert.equal((await syncDoorV2(ops(), pins, ev.claim.secret, now, { maxOwnBatches: 2, ownRecordsPerCall: 1 })).view.read.settled, true);
  await fails(syncDoorV2(ops(), pins, ev.claim.secret, now, { maxOwnBatches: 1 }), "too-many-own-batches");
  await assert.rejects(syncDoorV2(ops(), pins, new Uint8Array(31), now), /claim secret/);
  // A pass for another event than the chain shows: the view's own refusal, as for a door on schema 1.
  await assert.rejects(syncDoorV2(ops(), { ...pins, N: N + 1 }, ev.claim.secret, now), /another event/);
});

test("failures before or instead of logs: too many sales, operators that give no logs", async () => {
  const { ev, sales } = await standardSales();
  const w = watched();
  await fails(syncSeatSales(w.ops, target(ev), SALES_START, { maxSales: 5 }), "too-many-sales", "6", "5");
  const reqs = [...w.a(), ...w.b()];
  assert.equal(logRequests(reqs).length + callsTo(reqs, "soldBlocks(bytes32,uint32,uint32)") + callsTo(reqs, "events(bytes32)"), 0);
  assert.deepEqual((await syncSeatSales(ops(), target(ev), SALES_START, { maxSales: 6 })).sales, sales);
  // Counted from where the read starts.
  const head2 = foldSales(SALES_START, sales.slice(0, 1));
  assert.deepEqual((await syncSeatSales(ops(), target(ev), head2, { maxSales: 5 })).sales, sales.slice(1));

  const none = watched(undefined, undefined, [true, true]);
  await fails(syncSeatSales(none.ops, target(ev)), "sales-not-proven", "a: gives no logs; b: gives no logs");
  const asked = [...none.a(), ...none.b()];
  assert.equal(logRequests(asked).length + callsTo(asked, "soldBlocks(bytes32,uint32,uint32)") + callsTo(asked, "events(bytes32)"), 0);
  // One that gives no logs is passed over without a request; the other reads them.
  const half = watched(undefined, undefined, [true, false]);
  assert.deepEqual((await syncSeatSales(half.ops, target(ev))).sales, sales);
  assert.equal(callsTo(half.a(), "soldBlocks(bytes32,uint32,uint32)") + logRequests(half.a()).length, 0);
  const otherHalf = watched(undefined, undefined, [false, true]);
  assert.deepEqual((await syncSeatSales(otherHalf.ops, target(ev))).sales, sales);
  assert.equal(callsTo(otherHalf.b(), "soldBlocks(bytes32,uint32,uint32)") + logRequests(otherHalf.b()).length, 0);
  // The door passes the limits on: too many sales fails the door's sync too.
  await fails(syncDoorV2(ops(), await pinsOf(ev), ev.claim.secret, 0n, { seatSales: { maxSales: 5 } }), "too-many-sales");
});

// ---------------------------------------------------------------------------------------------------------------
// A door's sync resumed from its checkpoint.

const DEVICE = testBytes32("seat-sync/device-secret");
const bindingOf = (pins: DoorPins): CheckpointBinding => ({
  chainId: pins.chainId,
  pool: pins.pool,
  registry: pins.registry,
  eventKey: pins.eventKey,
  N: pins.N,
  root: pins.root,
});
/** The checkpoint as a device keeps it: sealed, then opened. */
async function kept(c: CheckpointV2, pins: DoorPins, claimSecret: Bytes): Promise<CheckpointV2> {
  const opened = await openCheckpointV2(await sealCheckpointV2(c, bindingOf(pins), DEVICE, claimSecret), bindingOf(pins), DEVICE, claimSecret);
  assert.ok(opened);
  return opened;
}
const stateJson = (c: CheckpointV2 | null) =>
  c === null ? null : { pinned: readerStateV2ToJson(c.pinned), shown: c.shown === null ? null : readerStateV2ToJson(c.shown) };
/** Each ownRecords request: the key and the first of its own batches asked for. */
const ownAsks = (reqs: Req[]) =>
  reqs
    .filter((r) => isCall(r, "ownRecords(address,uint48,uint48)"))
    .map((r) => {
      const d = String(r.params[0].data);
      return [("0x" + d.slice(10 + 24, 10 + 64)).toLowerCase(), Number(BigInt("0x" + d.slice(10 + 64, 10 + 128)))] as [string, number];
    });

/** The resumed sync gives what a sync from the start gives: both reads, the checkpoint to keep, and every verdict. */
function sameAsFull(resumed: Awaited<ReturnType<typeof syncDoorV2>>, full: Awaited<ReturnType<typeof syncDoorV2>>, count: number, codes: Bytes[], now: bigint) {
  assert.equal(resumeDiffers(readResultV2ToJson(full.view.read), readResultV2ToJson(resumed.view.read), count), null);
  assert.equal(resumeDiffers(readResultV2ToJson(full.view.snapshot.read), readResultV2ToJson(resumed.view.snapshot.read), count), null);
  assert.deepEqual(stateJson(resumed.checkpoint), stateJson(full.checkpoint));
  assert.deepEqual(resumed.checkpoint!.sales, full.checkpoint!.sales);
  for (const code of codes) assert.equal(says(resumed.view, code, now), says(full.view, code, now));
}

test("resume: a door's sync carries on from its checkpoint, reads only what came after it, and gives what a sync from the start gives", async () => {
  const ev = await eventOn("door-resume");
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  // A key nobody needs yet posts a batch: read for no one until it owns a ticket.
  await postBatch(POSTER2); // batch 1
  const p1 = bought(ev, [12], [K.holderB]);
  await buy(ev, p1);
  await postBatch(POSTER); // batch 2
  await a.finalise();
  const pins = await pinsOf(ev);
  const t1 = (await a.time()) + 5n;
  const d1 = await syncDoorV2(ops(), pins, ev.claim.secret, t1);
  assert.equal(d1.restarted, null);
  const c1 = d1.checkpoint!;
  assert.equal(c1.pinned.count, 3);
  assert.equal(c1.pinned.atBlock, d1.block.number);
  assert.equal(c1.shown, null);
  assert.deepEqual(c1.sales, d1.salesHead);
  // Every key the sync read, at its own head: the account's key, the poster, and the owners of 3 and 12.
  assert.deepEqual(
    c1.posters.map((p) => [toHex(p.key), p.count]),
    [
      [ORG.addr, 0],
      [POSTER.addr, 2],
      [K.holderA.addr, 0],
      [K.holderB.addr, 0],
    ]
      .map(([k, n]) => [toHex(k as Bytes), n])
      .sort((x, y) => (x[0]! < y[0]! ? -1 : 1)),
  );
  const cp = await kept(c1, pins, ev.claim.secret);

  // After it: A gives slot 3 to the key with the early batch, in a batch of A's own; C buys seat 14; B gives seat 12
  // to A; and a poster's batch.
  const giftA = buildMove(CTX, ev.eventKey, claim.secret, { n: 0, v: 0 }, { newOwner: POSTER2.addr, ref: testBytes32("resume/gift/3") }, K.holderA.priv);
  await postBatch(K.holderA, [giftA]); // batch 3
  const p2 = bought(ev, [14], [K.holderC]);
  await buy(ev, p2);
  const seat = seatSecret(CTX, ev.eventKey, TEST_BOOK, 12, p1.oneTime.public, p1.oneTime.secret, ev.claim.public)!;
  const giftB = buildMove(CTX, ev.eventKey, seat, { n: 0, v: 0 }, { newOwner: K.holderA.addr, ref: testBytes32("resume/gift/12") }, K.holderB.priv);
  await postBatch(K.holderB, [giftB]); // batch 4
  await postBatch(POSTER); // batch 5
  await a.finalise();
  const t2 = (await a.time()) + 5n;
  const w = watched();
  const d2 = await syncDoorV2(w.ops, pins, ev.claim.secret, t2, { checkpoint: cp });
  const full = await syncDoorV2(ops(), pins, ev.claim.secret, t2);
  assert.equal(d2.restarted, null);
  const codes = [qr(ev, 3, POSTER2), qr(ev, 3, K.holderA), qr(ev, 12, K.holderA), qr(ev, 12, K.holderB), qr(ev, 14, K.holderC)];
  sameAsFull(d2, full, 3, codes, t2);
  assert.equal(says(d2.view, qr(ev, 3, POSTER2), t2), "admit/on-chain");
  assert.equal(says(d2.view, qr(ev, 12, K.holderA), t2), "admit/on-chain");
  assert.equal(says(d2.view, qr(ev, 14, K.holderC), t2), "admit/on-chain");

  // What it read: no batch before the checkpoint's count (the new owner's early batch is fetched with its records
  // and left out), only the sales after its head, and each key's records from its own head there (a new key from
  // its start).
  assert.deepEqual(
    d2.sync.batches.map((b) => b.index),
    [3, 4, 5],
  );
  assert.deepEqual(
    d2.sync.seats!.sales.map((s) => s.index),
    [1],
  );
  const held = new Map(c1.posters.map((p) => [toHex(p.key), p.count]));
  const asks = ownAsks(w.a());
  for (const [key, from] of asks) assert.equal(from, held.get(key as any) ?? 0, key);
  assert.deepEqual(asks.map(([key]) => key).sort(), [toHex(POSTER.addr), toHex(POSTER2.addr), toHex(K.holderA.addr), toHex(K.holderB.addr)].sort());
  assert.equal(held.has(toHex(POSTER2.addr)), false);
  // C, new, has posted nothing: its head is read (and kept), no record asked for.
  assert.deepEqual(
    d2.checkpoint!.posters.filter((x) => toHex(x.key) === toHex(K.holderC.addr)).map((x) => x.count),
    [0],
  );
  // The checkpoint it leaves carries on too: nothing new, nothing read but the heads.
  const c2 = await kept(d2.checkpoint!, pins, ev.claim.secret);
  const t3 = (await a.time()) + 5n;
  const quiet = watched();
  const d3 = await syncDoorV2(quiet.ops, pins, ev.claim.secret, t3, { checkpoint: c2 });
  assert.equal(d3.restarted, null);
  sameAsFull(d3, await syncDoorV2(ops(), pins, ev.claim.secret, t3), 6, codes, t3);
  assert.deepEqual(d3.sync.batches, []);
  assert.deepEqual(d3.sync.seats!.sales, []);
  assert.equal(logRequests([...quiet.a(), ...quiet.b()]).length, 0);
});

test("resume: what the sync cannot carry on from is read from the start and says why; what the chain contradicts fails", async () => {
  // Version 0 sells no class through the book: the first sync reads no sales, though seat 12 is sold before it.
  const ev = await eventOn("door-restart", { firstPay: PAY_MODE.HIDDEN_CLAIM });
  const p = bought(ev, [12], [K.holderB]);
  await buy(ev, p);
  await postBatch(POSTER); // batch 0
  await a.finalise();
  const pins = await pinsOf(ev);
  const t1 = (await a.time()) + 5n;
  const d1 = await syncDoorV2(ops(), pins, ev.claim.secret, t1);
  const c1 = d1.checkpoint!;
  assert.equal(c1.pinned.book, null);
  assert.equal(c1.sales, null);
  // Resumed as it is: nothing new.
  assert.equal((await syncDoorV2(ops(), pins, ev.claim.secret, t1, { checkpoint: c1 })).restarted, null);

  // The chain contradicting it: shown, never replaced by a read from the start.
  const at = (f: (c: CheckpointV2) => CheckpointV2) => syncDoorV2(ops(), pins, ev.claim.secret, t1, { checkpoint: f(structuredClone(c1)) });
  const flip = (b: Bytes) => b.map((x, k) => (k === 0 ? x ^ 1 : x));
  await fails(
    at((c) => ({ ...c, pinned: { ...c.pinned, claimKey: flip(c.pinned.claimKey) } })),
    "checkpoint-contradicted",
    "another claim key",
  );
  await fails(
    at((c) => ({ ...c, pinned: { ...c.pinned, versions: [{ ...c.pinned.versions[0]!, pin: flip(c.pinned.versions[0]!.pin) }] } })),
    "checkpoint-contradicted",
    "version 0 differs",
  );
  await fails(
    at((c) => ({ ...c, pinned: { ...c.pinned, count: 2 } })),
    "checkpoint-contradicted",
    "fewer batches",
  );
  // A checkpoint of a later block than the operators' finalised one: they lag, nothing contradicts it (the reader
  // alone would call it a contradiction; the sync never hands it such a read).
  await fails(
    at((c) => ({ ...c, pinned: { ...c.pinned, atBlock: c.pinned.atBlock + 1n } })),
    "behind-checkpoint",
  );
  // A key's records that do not continue from its head there: the posters' read's own failures.
  const posterAt = c1.posters.findIndex((x) => toHex(x.key) === toHex(POSTER.addr));
  await fails(
    at((c) => ({ ...c, posters: c.posters.map((x, k) => (k === posterAt ? { ...x, count: x.count + 1 } : x)) })),
    "head-below-checkpoint",
  );
  await postBatch(POSTER); // batch 1
  await a.finalise();
  const t2 = (await a.time()) + 5n;
  await fails(
    syncDoorV2(ops(), pins, ev.claim.secret, t2, {
      checkpoint: { ...c1, posters: c1.posters.map((x, k) => (k === posterAt ? { ...x, fingerprint: flip(x.fingerprint) } : x)) },
    }),
    "own-records-do-not-reach-head",
  );
  // A checkpoint of another event than the pass pins: the caller's mistake, not the chain's.
  await assert.rejects(syncDoorV2(ops(), pins, ev.claim.secret, t2, { checkpoint: { ...c1, pinned: { ...c1.pinned, N: N + 1 } } }), /another event than the pass pins/);

  // Version 1 sells class 2 through the book: now the sales are read, the one before the checkpoint too (judged
  // under version 0: never a ticket), so they come from a book where its read had none. Read from the start, and it
  // says why.
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), toHex(termsOf(ev))]); // version 1, from batch 2
  await postBatch(POSTER); // batch 2
  const p2 = bought(ev, [14], [K.holderC]);
  await buy(ev, p2); // under version 1
  await a.finalise();
  const pins2 = await pinsOf(ev);
  const t3 = (await a.time()) + 5n;
  const d3 = await syncDoorV2(ops(), pins2, ev.claim.secret, t3, { checkpoint: c1 });
  assert.match(d3.restarted!, /another seat book/);
  const full = await syncDoorV2(ops(), pins2, ev.claim.secret, t3);
  assert.deepEqual(stateJson(d3.checkpoint), stateJson(full.checkpoint));
  assert.deepEqual(d3.sync.batches, full.sync.batches);
  assert.deepEqual(
    d3.view.read.sales.map((s) => [s.slot, s.verdict]),
    [
      [12, "not-seated"],
      [14, "ticket"],
    ],
  );
  assert.equal(says(d3.view, qr(ev, 12, K.holderB), t3), "refuse/no-ticket");
  assert.equal(says(d3.view, qr(ev, 14, K.holderC), t3), "admit/on-chain");
  // The checkpoint it leaves names the book and its head of sales, and carries on.
  assert.deepEqual(d3.checkpoint!.sales, { count: 2, fingerprint: d3.salesHead!.fingerprint });
  const d4 = await syncDoorV2(ops(), pins2, ev.claim.secret, t3, { checkpoint: d3.checkpoint });
  assert.equal(d4.restarted, null);
  assert.deepEqual(d4.sync.seats!.sales, []);
});

test("resume: the pins carry on from the read they continue; a pass that accepts part of what it showed reads from the start", async () => {
  const ev = await eventOn("door-pins", { seated: false });
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), toHex(termsOf(ev, { claimsLocked: true }))]); // version 1, from batch 1
  const gift = buildMove(CTX, ev.eventKey, claim.secret, { n: 0, v: 0 }, { newOwner: K.holderC.addr, ref: testBytes32("pins/gift") }, K.holderA.priv);
  await postBatch(K.holderA, [gift]); // batch 1
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), toHex(termsOf(ev))]); // version 2, from batch 2
  await postBatch(POSTER); // batch 2
  await a.finalise();
  const t = (await a.time()) + 5n;
  const pins1 = await pinsOf(ev, 1);
  const d1 = await syncDoorV2(ops(), pins1, ev.claim.secret, t);
  const c1 = d1.checkpoint!;
  assert.equal(c1.pinned.versions.length, 1);
  assert.equal(c1.shown!.versions.length, 3);
  const codes = [qr(ev, 3, K.holderA), qr(ev, 3, K.holderC)];
  // The same pass: both reads carry on.
  assert.equal((await syncDoorV2(ops(), pins1, ev.claim.secret, t, { checkpoint: c1 })).restarted, null);
  // A pass that accepts everything shown: the pinned read carries on from the shown one.
  await postBatch(POSTER); // batch 3
  await a.finalise();
  const t2 = (await a.time()) + 5n;
  const all = await pinsOf(ev);
  const dAll = await syncDoorV2(ops(), all, ev.claim.secret, t2, { checkpoint: c1 });
  assert.equal(dAll.restarted, null);
  sameAsFull(dAll, await syncDoorV2(ops(), all, ev.claim.secret, t2), 3, codes, t2);
  // A pass that accepts version 1 and not 2: neither read is the one the pins continue.
  const part = await pinsOf(ev, 2);
  const dPart = await syncDoorV2(ops(), part, ev.claim.secret, t2, { checkpoint: c1 });
  assert.match(dPart.restarted!, /accepts part of what it showed/);
  const fullPart = await syncDoorV2(ops(), part, ev.claim.secret, t2);
  assert.deepEqual(stateJson(dPart.checkpoint), stateJson(fullPart.checkpoint));
  // The chain contradicting the read of everything shown surfaces first, also when the pins then send the pinned
  // read back to the start.
  const tampered = structuredClone(c1);
  tampered.shown!.versions[2]!.pin = tampered.shown!.versions[2]!.pin.map((x, k) => (k === 0 ? x ^ 1 : x));
  await fails(syncDoorV2(ops(), part, ev.claim.secret, t2, { checkpoint: tampered }), "checkpoint-contradicted", "version 2 differs");
  // A pass that accepts everything the checkpoint showed while the chain already shows more: the pinned read carries
  // on from the shown state, and so does the read of everything shown.
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), toHex(termsOf(ev, { claimsLocked: true }))]); // version 3, from batch 4
  await postBatch(POSTER); // batch 4
  await a.finalise();
  const t3 = (await a.time()) + 5n;
  const shownThen = await pinsOf(ev, 3);
  const dShown = await syncDoorV2(ops(), shownThen, ev.claim.secret, t3, { checkpoint: c1 });
  assert.equal(dShown.restarted, null);
  assert.notEqual(dShown.view.snapshot.read, dShown.view.read);
  sameAsFull(dShown, await syncDoorV2(ops(), shownThen, ev.claim.secret, t3), 3, codes, t3);
});

test("resume: a key change the checkpoint showed, taken up by a later pass: the pinned read carries on from the shown one", async () => {
  const ev = await eventOn("door-keys", { seated: false });
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  await registryCall(a, ACCOUNT.addr, "setKey", [toHex(K.issuer2.addr)]); // key 1, from batch 1
  await postBatch(POSTER); // batch 1
  await a.finalise();
  const t = (await a.time()) + 5n;
  const all = await pinsOf(ev);
  const first = { ...all, keys: all.keys.slice(0, 1) };
  const c1 = (await syncDoorV2(ops(), first, ev.claim.secret, t)).checkpoint!;
  assert.deepEqual([c1.pinned.keys.length, c1.shown!.keys.length], [1, 2]);
  await postBatch(POSTER); // batch 2
  await a.finalise();
  const t2 = (await a.time()) + 5n;
  const d = await syncDoorV2(ops(), all, ev.claim.secret, t2, { checkpoint: c1 });
  assert.equal(d.restarted, null);
  sameAsFull(d, await syncDoorV2(ops(), all, ev.claim.secret, t2), 2, [qr(ev, 3, K.holderA)], t2);
});

test("resume: no checkpoint while the read of everything shown is open, though the pinned read is settled", async () => {
  const ev = await eventOn("door-open", { seated: false });
  await postBatch(POSTER); // batch 0
  // Version 1 names a claim key this door does not hold the secret of; the pass pins version 0 only.
  const other = { ...ev, claim: claimKeyOf(ev.eventKey, testBytes32("seat-sync/door-open/other-kE")) };
  await registryCall(a, ACCOUNT.addr, "update", [toHex(ev.eventKey), toHex(termsOf(other))]); // version 1, from batch 1
  await postBatch(POSTER); // batch 1
  await a.finalise();
  const d = await syncDoorV2(ops(), await pinsOf(ev, 1), ev.claim.secret, (await a.time()) + 5n);
  assert.notEqual(d.view.read.resume, null);
  assert.equal(d.view.snapshot.read.claimKeyUnknownFrom, 1);
  assert.equal(d.view.snapshot.read.resume, null);
  assert.equal(d.checkpoint, null);
});

test("resume: operators whose finalised block is below the checkpoint's are behind it, before anything else is asked; the door keeps its view and carries on later", async () => {
  const ev = await eventOn("door-behind");
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  await buy(ev, bought(ev, [12], [K.holderB]));
  await postBatch(POSTER); // batch 1
  await a.finalise();
  const pins = await pinsOf(ev);
  const t1 = (await a.time()) + 5n;
  const d1 = await syncDoorV2(ops(), pins, ev.claim.secret, t1);
  const cp = await kept(d1.checkpoint!, pins, ev.claim.secret);
  // With a book, the head of sales would be the first thing read after the registry.
  assert.notEqual(cp.pinned.book, null);
  const door = new DoorV2(d1.view);
  assert.equal(says(door.view, qr(ev, 3, K.holderA), t1), "admit/on-chain");
  assert.equal(door.scan(qr(ev, 3, K.holderA), t1).result, "admit");

  // After it: A gives slot 3 to C, and C buys seat 14.
  const gift = buildMove(CTX, ev.eventKey, claim.secret, { n: 0, v: 0 }, { newOwner: K.holderC.addr, ref: testBytes32("behind/gift/3") }, K.holderA.priv);
  await postBatch(K.holderA, [gift]); // batch 2
  await buy(ev, bought(ev, [14], [K.holderC]));
  await a.finalise();
  const t2 = (await a.time()) + 5n;

  // An operator whose finalised block is `n`: the sync reads at the lower of the two operators' blocks.
  const finalisedAt = (n: bigint): Transport =>
    lying(a.url, (req, res) =>
      req.method === "eth_getBlockByNumber" && req.params[0] === "finalized" ? a.rpc("eth_getBlockByNumber", [quantity(n), false]) : res,
    );
  const behind = cp.pinned.atBlock - 1n;
  const w = watched(finalisedAt(behind));
  await fails(syncDoorV2(w.ops, pins, ev.claim.secret, t2, { checkpoint: cp }), "behind-checkpoint", `is ${behind},`, `checkpoint's ${cp.pinned.atBlock}`);
  // Nothing was asked but the chain id and the blocks: no registry, no stream, no key's records, no seat book.
  assert.deepEqual([...new Set([...w.a(), ...w.b()].map((r) => r.method))].sort(), ["eth_chainId", "eth_getBlockByNumber"]);
  await fails(syncDoorV2(ops(undefined, finalisedAt(behind)), pins, ev.claim.secret, t2, { checkpoint: cp }), "behind-checkpoint");
  // At the checkpoint's own block it is not behind: the sync carries on, with nothing new.
  const same = await syncDoorV2(ops(finalisedAt(cp.pinned.atBlock)), pins, ev.claim.secret, t2, { checkpoint: cp });
  assert.deepEqual([same.block.number, same.restarted, same.sync.batches.length], [cp.pinned.atBlock, null, 0]);

  // The door keeps its last view, and says how old it is: what came after the checkpoint is not in it.
  assert.equal(door.view, d1.view);
  const kept12 = door.scan(qr(ev, 12, K.holderB), t2);
  assert.deepEqual([kept12.result, kept12.reason, kept12.syncAge], ["admit", "on-chain", t2 - t1]);
  assert.equal(says(door.view, qr(ev, 14, K.holderC), t2), "refuse/no-ticket");

  // Later, the operators caught up: the same checkpoint carries on and gives what a sync from the start gives.
  const d2 = await syncDoorV2(ops(), pins, ev.claim.secret, t2, { checkpoint: cp });
  assert.equal(d2.restarted, null);
  const codes = [qr(ev, 3, K.holderA), qr(ev, 3, K.holderC), qr(ev, 12, K.holderB), qr(ev, 14, K.holderC)];
  sameAsFull(d2, await syncDoorV2(ops(), pins, ev.claim.secret, t2), cp.pinned.count, codes, t2);
  door.view = d2.view;
  assert.equal(door.scan(qr(ev, 14, K.holderC), t2).reason, "on-chain");
});

test("notBelow: a sync at a block below the view in use is refused before anything else is asked, with no checkpoint and with an older one", async () => {
  const ev = await eventOn("door-not-below");
  const claim = claimOf(ev, 3, K.holderA.addr);
  await postBatch(POSTER, [claim.entry]); // batch 0
  await buy(ev, bought(ev, [12], [K.holderB]));
  await a.finalise();
  const pins = await pinsOf(ev);
  const t = async () => (await a.time()) + 5n;
  const older = await syncDoorV2(ops(), pins, ev.claim.secret, await t());
  const cp = await kept(older.checkpoint!, pins, ev.claim.secret);
  assert.equal(says(older.view, qr(ev, 3, K.holderA), await t()), "admit/on-chain");

  // A void lands. The door syncs and refuses the ticket: this is the view in use, at `inUse`.
  await postBatch(ORG, [buildVoid(CTX, ev.eventKey, claim.secret, 0, ORG.priv)]);
  await a.finalise();
  const newer = await syncDoorV2(ops(), pins, ev.claim.secret, await t());
  const inUse = newer.block.number;
  assert.equal(says(newer.view, qr(ev, 3, K.holderA), await t()), "refuse/no-ticket");

  const finalisedAt = (n: bigint): Transport =>
    lying(a.url, (req, res) =>
      req.method === "eth_getBlockByNumber" && req.params[0] === "finalized" ? a.rpc("eth_getBlockByNumber", [quantity(n), false]) : res,
    );
  // Without the option an operator that steps back takes the door back: the voided ticket is green again.
  const back = cp.pinned.atBlock;
  assert.ok(back < inUse);
  const taken = await syncDoorV2(ops(finalisedAt(back)), pins, ev.claim.secret, await t());
  assert.equal(says(taken.view, qr(ev, 3, K.holderA), await t()), "admit/on-chain");

  // With it: refused, and nothing asked but the chain id and the blocks. The checkpoint is not behind here, the view is.
  for (const checkpoint of [null, cp]) {
    const w = watched(finalisedAt(back));
    await fails(syncDoorV2(w.ops, pins, ev.claim.secret, await t(), { checkpoint, notBelow: inUse }), "behind-checkpoint", `is ${back},`, `${inUse}`);
    assert.deepEqual([...new Set([...w.a(), ...w.b()].map((r) => r.method))].sort(), ["eth_chainId", "eth_getBlockByNumber"]);
    await fails(syncDoorV2(ops(finalisedAt(inUse - 1n)), pins, ev.claim.secret, await t(), { checkpoint, notBelow: inUse }), "behind-checkpoint");
    // At the view's own block, and at the operators' block: used.
    assert.equal((await syncDoorV2(ops(finalisedAt(inUse)), pins, ev.claim.secret, await t(), { checkpoint, notBelow: inUse })).block.number, inUse);
  }
  // An older notBelow never loosens the checkpoint's own rule.
  await fails(syncDoorV2(ops(finalisedAt(back - 1n)), pins, ev.claim.secret, await t(), { checkpoint: cp, notBelow: 0n }), "behind-checkpoint", `checkpoint's ${back}`);

  // The same for a book's sales read alone.
  const w = watched(finalisedAt(back));
  await fails(syncSeatSales(w.ops, target(ev), SALES_START, { notBelow: inUse }), "behind-checkpoint", `is ${back},`);
  assert.deepEqual([...new Set([...w.a(), ...w.b()].map((r) => r.method))].sort(), ["eth_chainId", "eth_getBlockByNumber"]);
  assert.equal((await syncSeatSales(ops(finalisedAt(inUse)), target(ev), SALES_START, { notBelow: inUse })).block.number, inUse);

  // Misuse throws before anything is asked.
  for (const notBelow of [-1n, 5 as never]) {
    await assert.rejects(syncDoorV2(refusing(), pins, ev.claim.secret, 0n, { notBelow }), /^Error: notBelow must be a block number/);
    await assert.rejects(syncSeatSales(refusing(), target(ev), SALES_START, { notBelow }), /^Error: notBelow must be a block number/);
  }
});

test("seat sales: an operator that cannot find the read's block is passed over; both, block-unavailable; another failure is shown instead", async () => {
  const { ev, sales } = await standardSales();
  /** An operator whose answers to `sig` say the read's block was not found, as a lagging public backend's do. */
  const notFound = (sig: string): Transport => {
    const inner = httpTransport(a.url, LOCAL);
    return {
      async send(body, signal) {
        const reqs = body as Req[];
        const real = (await inner.send(body, signal)) as { id: number }[];
        return real.map((res) => {
          const r = reqs.find((q) => q.id === res.id)!;
          return isCall(r, sig) ? { jsonrpc: "2.0", id: res.id, error: { code: -32000, message: "block not found: canonical hash 0x01" } } : res;
        });
      },
    };
  };
  for (const sig of ["events(bytes32)", "soldBlocks(bytes32,uint32,uint32)"]) {
    for (const which of [0, 1]) {
      const r = await syncSeatSales(which === 0 ? ops(notFound(sig)) : ops(undefined, notFound(sig)), target(ev));
      assert.deepEqual(r.sales, sales, `${sig} at operator ${which}`);
    }
    await fails(syncSeatSales(ops(notFound(sig), notFound(sig)), target(ev)), "block-unavailable", "block not found");
  }
  // The other gives no logs and there is no source, or its logs do not prove: that failure is the read's.
  await fails(syncSeatSales(ops(notFound("events(bytes32)"), undefined, [false, true]), target(ev)), "sales-not-proven", "gives no logs");
  const noLogs = lie((req, result) => (req.method === "eth_getLogs" ? [] : result));
  for (const order of [0, 1]) {
    const pair = order === 0 ? ops(notFound("events(bytes32)"), noLogs) : ops(noLogs, notFound("events(bytes32)"));
    await fails(syncSeatSales(pair, target(ev)), "sales-not-proven");
  }
  // The book's head, asked of both alike: one not finding the block is the read's block-unavailable.
  await fails(syncSeatSales(ops(notFound("headOf(bytes32)")), target(ev)), "block-unavailable");
});
