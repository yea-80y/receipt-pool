// The chain sync against a local anvil: the contracts at the fixtures' test addresses, scenarios replayed onto
// them at their own times, and two "operators" that are the same node seen through transports that can be
// made to lie. Needs anvil and a forge build (npm run test:chain).

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { Door, buildDoorView, toHex, type DoorPins, type ReadResult } from "../../src/index.ts";
import { SyncError, httpTransport, syncDoor, syncEvent, syncStream, type Operator, type Transport } from "../../src/chain/index.ts";
import { accChain } from "../../src/stream.ts";
import { DAY, K, Scenario, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, testAddress, testBytes32 } from "../../scripts/lib/fixtures.ts";
import { GIFT, baseTerms, claim, move, standard } from "../../scripts/lib/build.ts";
import { pinsOf, ticket } from "../../scripts/lib/door-cases.ts";
import { readResultToJson } from "../../scripts/lib/json.ts";
import { installContracts, replay, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { LOCAL, flipLast, isCall, lying, operators, type Req, type Res } from "./operators.ts";

// A fresh chain per test: every scenario starts at the same fixture time.
let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const ops = (x?: Transport, y?: Transport, noLogs = false): [Operator, Operator] => operators(a.url, x, y, noLogs);
// anvil (as of this writing) crashes on eth_getLogs over a block holding a deposit transaction, so a test with a
// deposit reads payloads from the batches' blocks.
const NO_LOGS = true;
const strip = (r: ReadResult) => ({ ...(readResultToJson(r) as object), applied: null });

/** What the fixture alone gives for the same scenario (no chain). */
function fixtureView(sc: Scenario, pins: DoorPins, syncTime: bigint, deviceTime: bigint) {
  const input = sc.input();
  return buildDoorView(
    pins,
    { event: input.event, count: input.count, batches: input.batches, syncTime, deviceTimeAtSync: deviceTime, latestBlockTime: null },
    sc.openings,
  );
}

async function expectFailure(p: Promise<unknown>, kind: string) {
  await assert.rejects(p, (e: unknown) => e instanceof SyncError && e.kind === kind);
}

test("a scenario read from the chain gives the fixture's view; a ticket is admitted; a deposit's payload is read", async () => {
  const sc = standard(new Scenario({ name: "chain/basic", slotClasses: [GIFT, GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.issuer)]);
  sc.post([]);
  sc.post([claim(sc, 1, K.holderB, K.issuer)]);
  await replay(a, sc, { deposits: [2] });
  await a.finalise();
  const now = (await a.time()) + 5n;
  const r = await syncDoor(ops(undefined, undefined, NO_LOGS), pinsOf(sc), sc.openings, now);
  assert.equal(r.restarted, null);
  assert.equal(r.sync.count, 3);
  assert.deepEqual(r.sync.batches[2]!.payload, sc.batches[2]!.payload);
  assert.deepEqual(strip(r.view.read), strip(fixtureView(sc, pinsOf(sc), r.sync.syncTime, now).read));
  assert.equal(r.view.read.slots[0]!.view.kind === "state" && r.view.read.slots[0]!.view.state.status, "owned");
  const door = new Door(r.view);
  assert.equal(door.scan(ticket(sc, 0, K.holderA), now).result, "admit");
  assert.equal(door.scan(ticket(sc, 1, K.holderB), now).result, "admit");
  assert.equal(door.scan(ticket(sc, 0, K.holderA), now).reason, "already-in");
  assert.ok(r.checkpoint);
  assert.equal(r.checkpoint.pinned.count, 3);
  assert.deepEqual(r.checkpoint.acc, r.sync.head.acc);
  // The freshness facts are the chain's and the device's: an old finalised block is a note, never a refusal.
  const late = await syncDoor(ops(undefined, undefined, NO_LOGS), pinsOf(sc), sc.openings, r.sync.syncTime + 31n * 60n);
  const v = new Door(late.view).scan(ticket(sc, 0, K.holderA), r.sync.syncTime + 31n * 60n);
  assert.equal(v.result, "admit");
  assert.equal(v.syncStale, true);
  assert.equal(new Door(r.view).scan(ticket(sc, 1, K.holderB), now).syncStale, false);
});

test("operators: they must agree byte for byte at one finalised block; a lagging one moves the sync to its block", async () => {
  const sc = standard(new Scenario({ name: "chain/operators", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.issuer)]);
  await replay(a, sc);
  await a.finalise();
  const now = (await a.time()) + 5n;
  const pins = pinsOf(sc);
  const target = { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: sc.eventKey, account: K.account.addr };
  const good = await syncEvent(ops(), target, now);

  // Another chain.
  const otherChain = lying(a.url, (req, res) => (req.method === "eth_chainId" ? "0x1" : res));
  await expectFailure(syncEvent(ops(undefined, otherChain), target, now), "chain");
  // Another finalised block under the same number.
  const otherBlock = lying(a.url, (req, res: any) =>
    req.method === "eth_getBlockByNumber" && req.params[0] === "finalized" ? { ...res, hash: flipLast(res.hash) } : res,
  );
  await expectFailure(syncEvent(ops(undefined, otherBlock), target, now), "operators-disagree");
  // One byte of one view differs.
  const otherEvent = lying(a.url, (req, res: any) => (isCall(req, "eventOf(bytes32)") ? flipLast(res) : res));
  await expectFailure(syncEvent(ops(otherEvent), target, now), "operators-disagree");
  const otherVersion = lying(a.url, (req, res: any) => (isCall(req, "version(bytes32,uint256)") ? flipLast(res) : res));
  await expectFailure(syncEvent(ops(undefined, otherVersion), target, now), "operators-disagree");
  // Both give the same non-canonical answer: refused, never read another way.
  const dirty = lying(a.url, (req, res: any) => (isCall(req, "keyCount(address)") ? "0x01" + res.slice(4) : res));
  await expectFailure(syncEvent(ops(dirty, dirty), target, now), "rpc");
  // An operator that does not answer.
  const down: Transport = { send: async () => Promise.reject(new Error("unreachable")) };
  await expectFailure(syncEvent(ops(undefined, down), target, now), "rpc");

  // A lagging operator: its finalised block is an earlier one, and the sync reads at that block.
  const lag = lying(a.url, async (req, res: any, inner) => {
    if (req.method !== "eth_getBlockByNumber" || req.params[0] !== "finalized") return res;
    const earlier = (await inner.send([
      { jsonrpc: "2.0", id: 0, method: "eth_getBlockByNumber", params: ["0x" + (BigInt(res.number) - 1n).toString(16), false] },
    ])) as Res[];
    return earlier[0]!.result;
  });
  const lagged = await syncEvent(ops(lag), target, now);
  assert.equal(lagged.block.number, good.block.number - 1n);
  assert.deepEqual(strip(buildDoorView(pins, lagged, sc.openings).read), strip(buildDoorView(pins, good, sc.openings).read));

  // A caller that already holds a result at the later block says so: the earlier one is refused, not returned.
  const notBelow = good.block.number;
  await expectFailure(syncEvent(ops(lag), target, now, { notBelow }), "behind-checkpoint");
  await expectFailure(syncDoor(ops(lag), pins, sc.openings, now, null, { notBelow }), "behind-checkpoint");
  assert.equal((await syncEvent(ops(), target, now, { notBelow })).block.number, notBelow, "at the block itself it is not below");
  assert.equal((await syncDoor(ops(lag), pins, sc.openings, now, null, { notBelow: notBelow - 1n })).sync.block.number, notBelow - 1n);
  await assert.rejects(syncEvent(ops(), target, now, { notBelow: -1n }), /^Error: notBelow must be a block number/);

  // Not this event: unregistered (also when asked for the zero account), or another account's.
  await expectFailure(syncEvent(ops(), { ...target, eventKey: testBytes32("chain/none") }, now), "not-this-event");
  await expectFailure(syncEvent(ops(), { ...target, eventKey: testBytes32("chain/none"), account: new Uint8Array(20) }, now), "not-this-event");
  await expectFailure(syncEvent(ops(), { ...target, account: K.stranger.addr }, now), "not-this-event");
  // A registry that belongs to another stream: another stream's head is never read with it.
  const otherStream = testBytes32("chain/other-stream").slice(12);
  await a.rpc("anvil_setCode", [toHex(otherStream), await a.rpc("eth_getCode", [toHex(TEST_POOL), "latest"])]);
  await a.finalise();
  await expectFailure(syncEvent(ops(), { ...target, stream: otherStream }, (await a.time()) + 5n), "not-this-event");
});

test("records and payloads: from either operator or another source, checked; what nothing gives is missing, never guessed", async () => {
  const sc = standard(new Scenario({ name: "chain/sources", slotClasses: [GIFT, GIFT] }));
  sc.post([]);
  sc.post([claim(sc, 1, K.holderB, K.issuer)]);
  await replay(a, sc);
  await a.finalise();
  const now = (await a.time()) + 5n;
  const pins = pinsOf(sc);
  const target = { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: sc.eventKey, account: K.account.addr };
  const full = buildDoorView(pins, await syncEvent(ops(), target, now), sc.openings);
  assert.equal(full.read.missingFrom, null);

  // Records: a wrong record from one operator, the other's are used; from both, the sync fails loudly.
  const badRecords = lying(a.url, (req, res: any) => (isCall(req, "records(uint256,uint256)") ? flipLast(res.slice(0, -64)) + res.slice(-64) : res));
  const one = await syncEvent(ops(badRecords), target, now);
  assert.deepEqual(strip(buildDoorView(pins, one, sc.openings).read), strip(full.read));
  // An operator that answers everything but the records with an error: the other's are used.
  const inner = httpTransport(a.url, LOCAL);
  const noRecords: Transport = {
    send: async (body) =>
      (body as Req[]).some((q) => isCall(q, "records(uint256,uint256)"))
        ? (body as Req[]).map((q) => ({ jsonrpc: "2.0", id: q.id, error: { code: -32000, message: "limit" } }))
        : inner.send(body),
  };
  const other = await syncEvent(ops(noRecords), target, now);
  assert.deepEqual(strip(buildDoorView(pins, other, sc.openings).read), strip(full.read));
  // An operator whose transport itself fails on the records (a network error, not an RPC error): passed over too.
  const offline: Transport = {
    send: async (body) => {
      if ((body as Req[]).some((q) => isCall(q, "records(uint256,uint256)"))) throw new TypeError("fetch failed");
      return inner.send(body);
    },
  };
  const afterNetworkError = await syncEvent(ops(offline), target, now);
  assert.deepEqual(strip(buildDoorView(pins, afterNetworkError, sc.openings).read), strip(full.read));
  await expectFailure(syncEvent(ops(offline, offline), target, now), "records-do-not-reach-head");
  await expectFailure(syncEvent(ops(badRecords, badRecords), target, now), "records-do-not-reach-head");

  // Payloads: no logs (refused or limited), the batch's block is read instead.
  const noLogs = lying(a.url, (req, res) => (req.method === "eth_getLogs" ? [] : res));
  const viaBlocks = await syncEvent(ops(noLogs, noLogs), target, now);
  assert.deepEqual(strip(buildDoorView(pins, viaBlocks, sc.openings).read), strip(full.read));
  // Other bytes than the root's from one operator, by either path: the other's are used.
  const fullBlock = (req: Req) => req.method === "eth_getBlockByNumber" && req.params[1] === true;
  const badInput = lying(a.url, (req, res: any) => {
    if (req.method === "eth_getTransactionByHash" && res) return { ...res, input: flipLast(res.input) };
    if (fullBlock(req) && res) return { ...res, transactions: res.transactions.map((t: any) => ({ ...t, input: flipLast(t.input) })) };
    return res;
  });
  const fixed = await syncEvent(ops(badInput), target, now);
  assert.ok(fixed.batches.every((b) => b.payload));
  // From both: that batch is missing, so the read stops there and the ticket it carries is grey.
  const missing = await syncEvent(ops(badInput, badInput), target, now);
  assert.ok(missing.batches.every((b) => b.payload === null));
  const mv = buildDoorView(pins, missing, sc.openings);
  assert.notEqual(mv.read.missingFrom, null);
  assert.equal(new Door(mv).scan(ticket(sc, 1, K.holderB), now).result, "cannot-confirm");
  // No log and no transaction: missing the same way.
  const nothing = lying(a.url, (req, res: any) =>
    req.method === "eth_getLogs" ? [] : fullBlock(req) && res ? { ...res, transactions: [] } : res,
  );
  const gone = await syncEvent(ops(nothing, nothing), target, now);
  assert.notEqual(buildDoorView(pins, gone, sc.openings).read.missingFrom, null);
  // Another source (a mirror by root) fills what the operators do not give; wrong bytes from it are ignored.
  const mirror = async (i: number) => sc.batches[i]!.payload;
  const liar = async (i: number) => sc.batches[(i + 1) % sc.count]!.payload;
  const viaMirror = await syncEvent(ops(nothing, nothing), target, now, { payloadSources: [liar, mirror] });
  assert.deepEqual(strip(buildDoorView(pins, viaMirror, sc.openings).read), strip(full.read));
  const onlyLiar = await syncEvent(ops(nothing, nothing), target, now, { payloadSources: [liar] });
  assert.ok(onlyLiar.batches.every((b) => b.payload === null));
});

test("a log or a transaction that is not an object is a source giving nothing: the payload comes from elsewhere", async () => {
  // The review's case C1: one operator answers a payload request with null where a log or a transaction belongs.
  const sc = standard(new Scenario({ name: "chain/payload-null", slotClasses: [GIFT, GIFT] }));
  sc.post([]);
  sc.post([claim(sc, 1, K.holderB, K.issuer)]);
  await replay(a, sc);
  await a.finalise();
  const now = (await a.time()) + 5n;
  const pins = pinsOf(sc);
  const target = { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: sc.eventKey, account: K.account.addr };
  const full = buildDoorView(pins, await syncEvent(ops(), target, now), sc.openings);
  const fullBlock = (req: Req) => req.method === "eth_getBlockByNumber" && req.params[1] === true;
  const same = async (o: [Operator, Operator]) => {
    const s = await syncEvent(o, target, now);
    assert.ok(s.batches.every((b) => b.payload));
    assert.deepEqual(strip(buildDoorView(pins, s, sc.openings).read), strip(full.read));
  };
  // The other operator gives nothing at all, so whatever is read comes from the first.
  const nothing = lying(a.url, (req, res: any) => (req.method === "eth_getLogs" ? [] : fullBlock(req) && res ? { ...res, transactions: [] } : res));

  // A log answer of [null] (or another thing that is not an object, as a transport in the process can hand over):
  // passed over; the same operator's block is read instead.
  for (const notLog of [null, undefined, 7]) {
    const nullLog = lying(a.url, (req, res) => (req.method === "eth_getLogs" ? [notLog] : res));
    await same(ops(nullLog, nothing));
  }
  // A block whose transactions are [null]: passed over; the other operator gives the payload.
  const nullTx = lying(a.url, (req, res: any) => (req.method === "eth_getLogs" ? [] : fullBlock(req) && res ? { ...res, transactions: [null] } : res));
  await same(ops(nullTx));
  // A null among the block's transactions spoils only itself: the transactions after it are still read.
  const nullFirst = lying(a.url, (req, res: any) =>
    req.method === "eth_getLogs" ? [] : fullBlock(req) && res ? { ...res, transactions: [null, 7, undefined, ...res.transactions] } : res,
  );
  await same(ops(nullFirst, nothing));
  // From both operators: the batches are missing (never a crash), and the read stops at the first.
  const both = await syncEvent(ops(nullTx, nullTx), target, now);
  assert.ok(both.batches.every((b) => b.payload === null));
  assert.notEqual(buildDoorView(pins, both, sc.openings).read.missingFrom, null);
});

test("checkpoints: resume from (count, acc); a wrong acc is loud; the accept rule; a partial accept reads from the start", async () => {
  const sc = standard(new Scenario({ name: "chain/checkpoint", slotClasses: [GIFT, GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.issuer)]);
  sc.post([]);
  await replay(a, sc);
  await a.finalise();
  const pinsOld = pinsOf(sc);
  const r1 = await syncDoor(ops(), pinsOld, sc.openings, (await a.time()) + 5n);
  assert.ok(r1.checkpoint);

  // More batches: the resumed read fetches only those, and equals a read from the start.
  sc.post([move(sc, 0, { n: 0, v: 0 }, K.holderB, K.holderA)]);
  await replay(a, sc);
  await a.finalise();
  let now = (await a.time()) + 5n;
  const r2 = await syncDoor(ops(), pinsOld, sc.openings, now, r1.checkpoint);
  assert.equal(r2.restarted, null);
  assert.equal(r2.sync.from.count, 2);
  assert.deepEqual(r2.sync.batches.map((b) => b.index), [2]);
  const fromStart = await syncDoor(ops(), pinsOld, sc.openings, now);
  assert.deepEqual(strip(r2.view.read), strip(fromStart.view.read));
  assert.equal(new Door(r2.view).scan(ticket(sc, 0, K.holderB), now).result, "admit");
  // A checkpoint whose fingerprint is not this stream's at its count: loud, never replaced.
  const wrong = { ...r2.checkpoint!, acc: r2.checkpoint!.acc.map((x, i) => (i === 0 ? x ^ 1 : x)) };
  await assert.rejects(syncDoor(ops(), pinsOld, sc.openings, now, wrong), (e: unknown) => e instanceof SyncError && e.kind === "records-do-not-reach-head");

  // The organiser changes the terms and a key; the old pass does not pin them.
  sc.terms(baseTerms(sc.N, { transferCutoff: sc.time + 40n * DAY }), sc.time + 10n);
  sc.setKey(K.issuer2);
  sc.post([claim(sc, 2, K.holderC, K.issuer2)]);
  sc.post([]);
  await replay(a, sc);
  await a.finalise();
  now = (await a.time()) + 5n;
  const r3 = await syncDoor(ops(), pinsOld, sc.openings, now, r2.checkpoint);
  assert.equal(r3.restarted, null);
  assert.notEqual(r3.view.unpinnedFrom, null);
  assert.ok(r3.checkpoint?.shown, "both reads are kept while they differ");
  assert.equal(new Door(r3.view).scan(ticket(sc, 2, K.holderC), now).result, "cannot-confirm");

  // Accepting everything shown: the shown read becomes the accepted one, no read from the start.
  const pinsNew = pinsOf(sc);
  const accepted = { acc: r3.checkpoint!.acc, pinned: r3.checkpoint!.shown!, shown: null };
  const r4 = await syncDoor(ops(), pinsNew, sc.openings, now, accepted);
  assert.equal(r4.restarted, null);
  assert.equal(new Door(r4.view).scan(ticket(sc, 2, K.holderC), now).result, "admit");
  // Passing the old pair instead: it no longer fits, so the device reads from the start and says why.
  const r5 = await syncDoor(ops(), pinsNew, sc.openings, now, r3.checkpoint);
  assert.match(r5.restarted ?? "", /checkpoint does not match/);
  assert.equal(r5.sync.from.count, 0);
  assert.deepEqual(strip(r5.view.read), strip(r4.view.read));
  // `notBelow` holds on a resumed read, on a read from a starting pair, and on the read from the start that follows a
  // checkpoint that no longer fits: here the operator steps back a block after its first answer.
  const notBelow = r5.sync.block.number;
  const steppingBack = (after: number) => {
    let asked = 0;
    return lying(a.url, async (req, res: any, inner) => {
      if (req.method !== "eth_getBlockByNumber" || req.params[0] !== "finalized" || ++asked <= after) return res;
      const params = ["0x" + (BigInt(res.number) - 1n).toString(16), false];
      return ((await inner.send([{ jsonrpc: "2.0", id: 0, method: "eth_getBlockByNumber", params }])) as Res[])[0]!.result;
    });
  };
  await expectFailure(syncDoor(ops(steppingBack(0)), pinsNew, sc.openings, now, accepted, { notBelow }), "behind-checkpoint");
  await expectFailure(syncDoor(ops(steppingBack(1)), pinsNew, sc.openings, now, r3.checkpoint, { notBelow }), "behind-checkpoint");
  assert.notEqual((await syncDoor(ops(steppingBack(1)), pinsNew, sc.openings, now, r3.checkpoint)).restarted, null, "without it, the older block is read");
  const target = { chainId: TEST_CHAIN_ID, stream: TEST_POOL, registry: TEST_REGISTRY, eventKey: sc.eventKey, account: K.account.addr };
  const from = { count: accepted.pinned.count, acc: accepted.acc };
  await expectFailure(syncEvent(ops(steppingBack(0)), target, now, { from, notBelow }), "behind-checkpoint");
  // Accepting only the terms, not the key: also a read from the start.
  const partial = { ...pinsNew, keys: pinsOld.keys };
  const r6 = await syncDoor(ops(), partial, sc.openings, now, accepted);
  assert.notEqual(r6.restarted, null);
  assert.notEqual(r6.view.unpinnedFrom, null);
});

test("a stream that shows fewer batches than the checkpoint read is refused", async () => {
  const b = await startAnvil();
  try {
    await installContracts(b);
    const sc = standard(new Scenario({ name: "chain/below", slotClasses: [GIFT] }));
    sc.post([]);
    await replay(b, sc);
    await b.finalise();
    const snap = await b.snapshot();
    sc.post([claim(sc, 0, K.holderA, K.issuer)]);
    sc.post([]);
    await replay(b, sc);
    await b.finalise();
    const opsB: [Operator, Operator] = [
      { name: "a", transport: httpTransport(b.url, LOCAL) },
      { name: "b", transport: httpTransport(b.url, LOCAL) },
    ];
    const r = await syncDoor(opsB, pinsOf(sc), sc.openings, (await b.time()) + 5n);
    assert.equal(r.checkpoint!.pinned.count, 3);
    await b.revert(snap);
    await b.finalise();
    await assert.rejects(
      syncDoor(opsB, pinsOf(sc), sc.openings, (await b.time()) + 5n, r.checkpoint),
      (e: unknown) => e instanceof SyncError && e.kind === "head-below-checkpoint",
    );
  } finally {
    b.stop();
  }
});

test("the whole stream: every batch and payload from the start or a mid point, records only, latest ahead of final", async () => {
  const sc = standard(new Scenario({ name: "chain/stream", slotClasses: [GIFT, GIFT] }));
  sc.post([claim(sc, 0, K.holderA, K.issuer)]);
  sc.post([]);
  sc.post([claim(sc, 1, K.holderB, K.issuer)]);
  await replay(a, sc, { deposits: [1] });
  await a.finalise();
  const target = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
  const all = await syncStream(ops(undefined, undefined, NO_LOGS), target);
  assert.equal(all.head.count, 3);
  assert.equal(all.batches.length, 3);
  for (const b of all.batches) {
    assert.deepEqual(b.payload, sc.batches[b.index]!.payload);
    assert.deepEqual(b.poster, testAddress("poster"));
  }
  const acc = accChain(all.batches);
  const mid = await syncStream(ops(undefined, undefined, NO_LOGS), target, { from: { count: 1, acc: acc[0]! } });
  assert.deepEqual(mid.batches.map((b) => b.index), [1, 2]);
  assert.deepEqual(mid.batches[0]!.payload, sc.batches[1]!.payload);
  await expectFailure(syncStream(ops(), target, { from: { count: 1, acc: acc[1]! } }), "records-do-not-reach-head");
  const recordsOnly = await syncStream(ops(), target, { recordsOnly: true });
  assert.ok(recordsOnly.batches.every((b) => b.payload === null));

  sc.post([]);
  await replay(a, sc);
  const final = await syncStream(ops(), target, { recordsOnly: true });
  const latest = await syncStream(ops(), target, { recordsOnly: true, blockTag: "latest" });
  assert.equal(final.head.count, 3);
  assert.equal(latest.head.count, 4);
  assert.ok(latest.block.number > final.block.number);
  await expectFailure(syncStream(ops(), { chainId: 1n, stream: TEST_POOL }), "chain");
});
