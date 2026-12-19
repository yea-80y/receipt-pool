// The stream's posters on a local anvil: a signed batch is its signer's whoever sends it, batches keep index order
// however many share a block or a second, and syncPosters reads the posters asked for, from the start or a
// checkpoint, refusing every answer that breaks a record rule or does not fold to the poster's head. Needs anvil
// and a forge build (npm run test:chain).

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { decodeAbiParameters, encodeAbiParameters, type Hex } from "viem";
import { concat, encodeRecord, fromHex, keccakString, toHex, type Bytes } from "../../src/index.ts";
import { OWN_START, SyncError, foldOwn, httpTransport, syncPosters, syncStream, type PayloadSource, type Transport } from "../../src/chain/index.ts";
import { CALLS } from "../../src/chain/abi.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress, testKey } from "../../scripts/lib/fixtures.ts";
import { headOf, installContracts, post, postCalldata, postFor, signedPostCalldata, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { LOCAL, counting, flipLast, isCall, lying, operators, type Req } from "./operators.ts";

let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const TARGET = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
const A = testAddress("poster-a");
const B = testAddress("poster-b");
const C = testAddress("poster-c");
const SIGNER = testKey("post-signer");
const RELAYER = testAddress("relayer");
const OWN = "ownRecords(address,uint48,uint48)";

const payload = (label: string) => concat(...Array.from({ length: 125 }, (_, j) => keccakString(`receipt-pool/test-payload/${label}/${j}`)));
const ops = (x?: Transport, y?: Transport, noLogs = false) => operators(a.url, x, y, noLogs);
const failsWith = (kind: string) => (e: unknown) => e instanceof SyncError && e.kind === kind;
const fullBlock = (req: Req) => req.method === "eth_getBlockByNumber" && req.params[1] === true;
/** The poster an ownRecords call asks about, from its call data. */
const askedFor = (req: Req) => "0x" + String(req.params[0].data).slice(2 + 8 + 24, 2 + 8 + 64);

/** Posts each batch in a block of its own: returns the payloads (index k = the k-th) and the receipts. */
async function postEach(who: Bytes[], label: string): Promise<{ payloads: Bytes[]; receipts: any[] }> {
  const payloads: Bytes[] = [];
  const receipts: any[] = [];
  for (const [k, w] of who.entries()) {
    payloads.push(payload(`${label}/${k}`));
    receipts.push(await post(a, w, payloads[k]!));
  }
  return { payloads, receipts };
}
const where = (who: Bytes[], p: Bytes) => who.flatMap((w, k) => (toHex(w) === toHex(p) ? [k] : []));

/** A transport whose ownRecords answers pass through `change`. */
const OWN_TYPES = [{ type: "uint48[]" }, { type: "bytes" }] as const;
type Page = { ix: number[]; recs: Bytes };
function ownLie(change: (page: Page, req: Req, inner: Transport) => Page | Hex | Promise<Page | Hex>): Transport {
  return lying(a.url, async (req, res: Hex, inner) => {
    if (!isCall(req, OWN)) return res;
    const [ix, recs] = decodeAbiParameters(OWN_TYPES, res);
    const out = await change({ ix: ix.map(Number), recs: fromHex(recs) }, req, inner);
    return typeof out === "string" ? out : encodeAbiParameters(OWN_TYPES, [out.ix, toHex(out.recs)]);
  });
}

test("postFor: the batch is its signer's, not its sender's, and its payload is found by its log and in its block", async () => {
  const p = [payload("f/0"), payload("f/1"), payload("f/2"), payload("f/3")];
  await post(a, A, p[0]!);
  await postFor(a, SIGNER, RELAYER, p[1]!);
  await post(a, RELAYER, p[2]!);
  await postFor(a, SIGNER, A, p[3]!);
  await a.finalise();
  assert.equal((await headOf(a, SIGNER.addr)).count, 2n);
  assert.equal((await headOf(a, RELAYER)).count, 1n);

  // By log only (no block gives a transaction), then by block only: both find the signed batches' payloads.
  const noBlocks = lying(a.url, (req, res: any) => (fullBlock(req) && res ? { ...res, transactions: [] } : res));
  for (const [name, o] of [["logs", ops(noBlocks, noBlocks)], ["blocks", ops(undefined, undefined, true)]] as const) {
    const s = await syncStream(o, TARGET);
    assert.deepEqual(s.batches.map((b) => toHex(b.poster)), [A, SIGNER.addr, RELAYER, SIGNER.addr].map(toHex), name);
    assert.deepEqual(s.batches.map((b) => b.payload), p, name);
    const r = await syncPosters(o, TARGET, [SIGNER.addr, RELAYER, A]);
    const [signer, relayer, first] = r.posters;
    assert.deepEqual(signer!.batches.map((b) => b.index), [1, 3]);
    assert.deepEqual(signer!.batches.map((b) => b.payload), [p[1], p[3]]);
    assert.ok(signer!.batches.every((b) => toHex(b.poster) === toHex(SIGNER.addr)));
    assert.deepEqual(relayer!.batches.map((b) => b.index), [2]);
    assert.deepEqual(first!.batches.map((b) => b.index), [0]);
  }
});

test("several batches in one block, several blocks in one second: stream order is index order", async () => {
  for (const w of [A, B, RELAYER]) await a.fund(w);
  const T = (await a.time()) + 100n;
  const sent: { hash: Hex; payload: Bytes }[] = [];
  const send = async (from: Bytes, data: Hex, p: Bytes) => sent.push({ hash: await a.submit(from, TEST_POOL, data, 1_000_000n), payload: p });
  const mineAt = async () => {
    await a.rpc("anvil_setNextBlockTimestamp", [Number(T)]);
    await a.rpc("evm_mine", []);
  };
  await a.rpc("evm_setAutomine", [false]);
  try {
    const p = Array.from({ length: 6 }, (_, k) => payload(`o/${k}`));
    await send(A, postCalldata(p[0]!), p[0]!);
    await send(B, postCalldata(p[1]!), p[1]!);
    await send(A, postCalldata(p[2]!), p[2]!);
    await mineAt();
    await send(B, postCalldata(p[3]!), p[3]!);
    await send(RELAYER, signedPostCalldata(SIGNER, p[4]!, (1n << 48n) - 1n, 0n), p[4]!);
    await mineAt();
    await send(A, postCalldata(p[5]!), p[5]!);
    await mineAt();
  } finally {
    await a.rpc("evm_setAutomine", [true]);
  }
  await a.finalise();
  const receipts = await Promise.all(sent.map((s) => a.mined(s.hash, "post")));
  const order = sent
    .map((s, k) => ({ ...s, block: BigInt(receipts[k].blockNumber), at: Number(receipts[k].transactionIndex) }))
    .sort((x, y) => (x.block === y.block ? x.at - y.at : x.block < y.block ? -1 : 1));
  assert.equal(new Set(order.map((o) => o.block)).size, 3, "three blocks");
  assert.equal(order.filter((o) => o.block === order[0]!.block).length, 3, "three batches in the first block");

  const s = await syncStream(ops(), TARGET);
  assert.deepEqual(s.batches.map((b) => b.index), [0, 1, 2, 3, 4, 5]);
  assert.ok(s.batches.every((b) => b.time === T), "one second for all six");
  assert.deepEqual(s.batches.map((b) => b.payload), order.map((o) => o.payload));
  assert.deepEqual(s.batches.map((b) => b.blockNumber), order.map((o) => o.block));
  const r = await syncPosters(ops(), TARGET, [A, B, SIGNER.addr]);
  for (const ps of r.posters) {
    const expected = s.batches.filter((b) => toHex(b.poster) === toHex(ps.poster));
    assert.deepEqual(ps.batches.map((b) => b.index), expected.map((b) => b.index));
    assert.deepEqual(ps.batches.map((b) => b.payload), expected.map((b) => b.payload));
  }
  assert.deepEqual(r.posters.map((ps) => ps.batches.length), [3, 2, 1]);
});

test("syncPosters reads the posters asked for and no one else: a third poster's batches are never fetched", async () => {
  const who = [A, C, B, C, A, C, C, B, A, C];
  const { payloads, receipts } = await postEach(who, "third");
  await a.finalise();
  const ab = [...where(who, A), ...where(who, B)].sort((x, y) => x - y);
  const ofC = where(who, C);
  const check = (r: Awaited<ReturnType<typeof syncPosters>>) => {
    assert.deepEqual(r.posters.map((ps) => ps.batches.map((b) => b.index)), [where(who, A), where(who, B)]);
    for (const ps of r.posters) for (const b of ps.batches) assert.deepEqual(b.payload, payloads[b.index]);
  };
  const named = (seen: Req[]) => {
    assert.ok(!seen.some((q) => isCall(q, "records(uint256,uint256)") || isCall(q, "recordsAt(uint256[])")), "no stream-wide records");
    const own = seen.filter((q) => isCall(q, OWN));
    assert.ok(own.length > 0 && own.every((q) => askedFor(q) !== toHex(C)), "no ownRecords for the third poster");
  };

  // A mirror gives every payload: it is asked for the two posters' batches only, and no operator for any payload.
  const asked: number[] = [];
  const mirror: PayloadSource = async (i) => (asked.push(i), payloads[i]!);
  let seen: Req[] = [];
  check(await syncPosters(ops(counting(a.url, seen), counting(a.url, seen)), TARGET, [A, B], [], { payloadSources: [mirror] }));
  assert.deepEqual(asked.sort((x, y) => x - y), ab);
  named(seen);
  assert.ok(!seen.some((q) => q.method === "eth_getLogs" || q.method === "eth_getTransactionByHash" || fullBlock(q)));

  // From the operators by log: only the two posters' batches are looked up, only their transactions read.
  seen = [];
  check(await syncPosters(ops(counting(a.url, seen), counting(a.url, seen)), TARGET, [A, B]));
  named(seen);
  const logged = seen.filter((q) => q.method === "eth_getLogs").map((q) => Number(BigInt(q.params[0].topics[1])));
  assert.deepEqual(logged.sort((x, y) => x - y), ab);
  const hashesOfC = new Set(ofC.map((k) => receipts[k].transactionHash));
  const read = seen.filter((q) => q.method === "eth_getTransactionByHash").map((q) => q.params[0]);
  assert.equal(read.length, ab.length);
  assert.ok(read.every((h) => !hashesOfC.has(h)));

  // By block: only the two posters' blocks are read (each batch here has a block of its own).
  seen = [];
  check(await syncPosters(ops(counting(a.url, seen), counting(a.url, seen), true), TARGET, [A, B]));
  named(seen);
  const blocks = seen.filter(fullBlock).map((q) => BigInt(q.params[0]));
  const blocksOfC = new Set(ofC.map((k) => BigInt(receipts[k].blockNumber)));
  assert.equal(blocks.length, ab.length);
  assert.ok(blocks.every((n) => !blocksOfC.has(n)));

  // Heads are the chain's, records only when asked.
  const r = await syncPosters(ops(), TARGET, [A, B, C], [], { recordsOnly: true });
  for (const [k, w] of [A, B, C].entries()) {
    const h = await headOf(a, w);
    assert.equal(BigInt(r.posters[k]!.count), h.count);
    assert.equal(toHex(r.posters[k]!.fingerprint), h.fingerprint);
  }
  assert.ok(r.posters.every((ps) => ps.batches.every((b) => b.payload === null)));
  assert.equal(r.head.count, who.length);
});

test("syncPosters resumes from a poster's checkpoint, in pages of any size; a checkpoint that does not fit is loud", async () => {
  await postEach([A, A, B, A, B], "resume/1");
  await a.finalise();
  const first = await syncPosters(ops(), TARGET, [A, B]);
  const pointOf = (k: number) => ({ count: first.posters[k]!.count, fingerprint: first.posters[k]!.fingerprint });
  await postEach([C, A, B, A, C], "resume/2");
  await a.finalise();

  const whole = await syncPosters(ops(), TARGET, [A, B]);
  assert.deepEqual(whole.posters.map((ps) => ps.batches.map((b) => b.index)), [[0, 1, 3, 6, 8], [2, 4, 7]]);
  const seen: Req[] = [];
  const resumed = await syncPosters(ops(counting(a.url, seen)), TARGET, [A, B], [pointOf(0), pointOf(1)]);
  assert.deepEqual(resumed.posters.map((ps) => ps.batches.map((b) => b.index)), [[6, 8], [7]]);
  assert.deepEqual(resumed.posters[0]!.batches, whole.posters[0]!.batches.slice(3));
  assert.deepEqual(resumed.posters[1]!.batches, whole.posters[1]!.batches.slice(2));
  assert.deepEqual(resumed.posters.map((ps) => ps.fingerprint), whole.posters.map((ps) => ps.fingerprint));
  // Only the batches past each checkpoint are asked for.
  const asks = seen.filter((q) => isCall(q, OWN)).map((q) => BigInt("0x" + String(q.params[0].data).slice(2 + 8 + 64, 2 + 8 + 128)));
  assert.deepEqual(asks, [3n, 2n]);
  // One poster from its checkpoint, the other from its start.
  const mixed = await syncPosters(ops(), TARGET, [A, B], [pointOf(0), null]);
  assert.deepEqual(mixed.posters[1]!.batches, whole.posters[1]!.batches);
  // Pages of one or two records read the same.
  for (const per of [1, 2]) {
    const paged = await syncPosters(ops(), TARGET, [A, B], [], { ownRecordsPerCall: per });
    assert.deepEqual(paged.posters, whole.posters);
  }
  // At its head already: nothing to read, nothing asked.
  const still: Req[] = [];
  const none = await syncPosters(ops(counting(a.url, still), counting(a.url, still)), TARGET, [A], [{ count: whole.posters[0]!.count, fingerprint: whole.posters[0]!.fingerprint }]);
  assert.deepEqual(none.posters[0]!.batches, []);
  assert.ok(!still.some((q) => isCall(q, OWN)));
  // The resumed read equals the fold from the start over the poster's own records.
  let f = OWN_START.fingerprint;
  for (const b of whole.posters[0]!.batches) f = foldOwn(f, b.index, encodeRecord(b));
  assert.deepEqual(f, whole.posters[0]!.fingerprint);

  // A checkpoint whose fingerprint is not the poster's at its count: never continued.
  const wrong = { ...pointOf(0), fingerprint: pointOf(0).fingerprint.map((x, i) => (i === 0 ? x ^ 1 : x)) };
  await assert.rejects(syncPosters(ops(), TARGET, [A, B], [wrong, pointOf(1)]), failsWith("own-records-do-not-reach-head"));
  // The same at the head itself: nothing to fold, and still refused.
  const atHead = { count: whole.posters[0]!.count, fingerprint: wrong.fingerprint };
  await assert.rejects(syncPosters(ops(), TARGET, [A], [atHead]), failsWith("own-records-do-not-reach-head"));
  // A checkpoint past what the poster has.
  await assert.rejects(syncPosters(ops(), TARGET, [A], [{ count: 9, fingerprint: OWN_START.fingerprint }]), failsWith("head-below-checkpoint"));
  // A read at the latest block sees what the finalised one does not yet.
  await post(a, A, payload("resume/latest"));
  const fin = await syncPosters(ops(), TARGET, [A], [], { recordsOnly: true });
  const lat = await syncPosters(ops(), TARGET, [A], [], { recordsOnly: true, blockTag: "latest" });
  assert.equal(lat.posters[0]!.count, fin.posters[0]!.count + 1);

  // Misuse is refused before anything is asked.
  await assert.rejects(syncPosters(ops(), TARGET, [A, A]), /listed twice/);
  await assert.rejects(syncPosters(ops(), TARGET, [A, B], [pointOf(0)]), /one starting pair per poster/);
  // Against operators that refuse every request: a build that asked anything (and, with a page size of 0, would page
  // for ever) fails here at once.
  const no: Transport = { send: async () => { throw new Error("asked: the misuse was not refused first"); } };
  const refusing = operators(a.url, no, no);
  await assert.rejects(syncPosters(refusing, TARGET, [A], [], { ownRecordsPerCall: 0 }), /^Error: ownRecordsPerCall/);
  await assert.rejects(syncPosters(refusing, TARGET, [A], [], { maxOwnBatches: -1 }), /^Error: maxOwnBatches/);
});

test("syncPosters: an operator's records that break a rule or do not fold to the head are refused, from both or used from the other", async () => {
  // A: seven batches, at 0 1 3 4 6 7 9; B: three, at 2 5 8.
  const who = [A, A, B, A, A, B, A, A, B, A];
  await postEach(who, "lies");
  await a.finalise();
  const honest = await syncPosters(ops(), TARGET, [A, B]);
  assert.deepEqual(honest.posters[0]!.batches.map((b) => b.index), [0, 1, 3, 4, 6, 7, 9]);
  const both = async (liar: Transport, kind: string, opts = {}) => {
    await assert.rejects(syncPosters(ops(liar, liar), TARGET, [A, B], [], opts), failsWith(kind));
    // One operator lying: the other's records are used, and the read is the honest one.
    assert.deepEqual((await syncPosters(ops(liar), TARGET, [A, B], [], opts)).posters, honest.posters);
  };
  const forA = (f: (p: Page, req: Req, inner: Transport) => Page | Hex | Promise<Page | Hex>) =>
    ownLie((p, req, inner) => (askedFor(req) === toHex(A) ? f(p, req, inner) : p));

  // A record that names another poster.
  await both(forA((p) => {
    const recs = p.recs.slice();
    recs.set(B, 64 * 2 + 32);
    return { ...p, recs };
  }), "own-record-out-of-place");
  // A wrong index that keeps the order (3 -> 2, B's batch): only the fold tells.
  await both(forA((p) => ({ ...p, ix: p.ix.map((x, k) => (k === 2 ? 2 : x)) })), "own-records-do-not-reach-head");
  // A wrong index out of order, and one at the stream's count.
  await both(forA((p) => ({ ...p, ix: p.ix.map((x, k) => (k === 2 ? p.ix[1]! : x)) })), "own-record-out-of-place");
  await both(forA((p) => ({ ...p, ix: p.ix.map((x, k) => (k === p.ix.length - 1 ? who.length : x)) })), "own-record-out-of-place");
  // A dropped record: a page one short.
  await both(forA((p) => ({ ix: [...p.ix.slice(0, 2), ...p.ix.slice(3)], recs: concat(p.recs.slice(0, 128), p.recs.slice(192)) })), "own-records-do-not-reach-head");
  // A dropped record with the page kept full by the poster's next one (pages of three): the next page then starts
  // at an index the reader has already folded.
  const fullDrop = forA(async (p, req, inner) => {
    const from = Number(BigInt("0x" + String(req.params[0].data).slice(2 + 8 + 64, 2 + 8 + 128)));
    if (from !== 0) return p;
    const more = (await inner.send([
      { jsonrpc: "2.0", id: 0, method: "eth_call", params: [{ ...req.params[0], data: toHex(CALLS.ownRecords(A, 0, p.ix.length + 1)) }, req.params[1]] },
    ])) as { result: Hex }[];
    const [ix, recs] = decodeAbiParameters(OWN_TYPES, more[0]!.result);
    const all = fromHex(recs);
    return { ix: [ix[0]!, ...ix.slice(2)].map(Number), recs: concat(all.slice(0, 64), all.slice(128)) };
  });
  await both(fullDrop, "own-record-out-of-place", { ownRecordsPerCall: 3 });
  // A page cut short: the answer ends inside its records.
  await both(forA((_p, _req) => "0x"), "own-records-do-not-reach-head");
  const cut = lying(a.url, (req, res: Hex) => (isCall(req, OWN) && askedFor(req) === toHex(A) ? (res.slice(0, -64) as Hex) : res));
  await both(cut, "own-records-do-not-reach-head");
  // A field no rule names (one bit of a time): the fingerprint does not match.
  await both(forA((p) => {
    const recs = p.recs.slice();
    recs[64 * 4 + 57] = recs[64 * 4 + 57]! ^ 1;
    return { ...p, recs };
  }), "own-records-do-not-reach-head");

  // A transport that itself fails on the records (a network error, not an RPC error): that operator is passed over.
  const inner = httpTransport(a.url, LOCAL);
  const offline: Transport = {
    send: async (body) => {
      if ((body as Req[]).some((q) => isCall(q, OWN))) throw new TypeError("fetch failed");
      return inner.send(body);
    },
  };
  assert.deepEqual((await syncPosters(ops(offline), TARGET, [A, B])).posters, honest.posters);
  await assert.rejects(syncPosters(ops(offline, offline), TARGET, [A, B]), failsWith("own-records-do-not-reach-head"));

  // headsOf: the operators must give the same word for every poster, at the same block.
  const otherHeads = lying(a.url, (req, res: Hex) => (isCall(req, "headsOf(address[])") ? flipLast(res) : res));
  await assert.rejects(syncPosters(ops(undefined, otherHeads), TARGET, [A, B]), failsWith("operators-disagree"));
  const dirty = lying(a.url, (req, res: Hex) => (isCall(req, "headsOf(address[])") ? (res.slice(0, 65) + "1" + res.slice(66)) as Hex : res));
  await assert.rejects(syncPosters(ops(dirty, dirty), TARGET, [A, B]), failsWith("rpc"));

  // The cap: more batches past the starting point than allowed is a failure, never a shorter read, and nothing is
  // fetched first.
  const seen: Req[] = [];
  await assert.rejects(syncPosters(ops(counting(a.url, seen)), TARGET, [B, A], [], { maxOwnBatches: 6 }), failsWith("too-many-own-batches"));
  assert.ok(!seen.some((q) => isCall(q, OWN)));
  assert.equal((await syncPosters(ops(), TARGET, [A], [], { maxOwnBatches: 7 })).posters[0]!.batches.length, 7);
  const afterOne = { count: 1, fingerprint: foldOwn(OWN_START.fingerprint, 0, encodeRecord(honest.posters[0]!.batches[0]!)) };
  assert.equal((await syncPosters(ops(), TARGET, [A], [afterOne], { maxOwnBatches: 6 })).posters[0]!.batches.length, 6);
});

test("a read at the safe block: the lower of the operators' safe blocks, shown alike by the other, then pinned by hash", async () => {
  // anvil started with --slots-in-an-epoch 1 names latest - 1 safe and latest - 2 finalised (anvil 1.5.1, measured).
  await postEach([A, B, A], "safe");
  await a.finalise();
  await post(a, A, payload("safe/3"));
  await post(a, B, payload("safe/4"));
  const seen: Req[] = [];
  const read = (tag: "finalized" | "safe" | "latest", x?: Transport, y?: Transport) =>
    syncStream(ops(x, y), TARGET, { recordsOnly: true, blockTag: tag });
  const safe = await syncStream(ops(counting(a.url, seen)), TARGET, { recordsOnly: true, blockTag: "safe" });
  const [fin, lat] = [await read("finalized"), await read("latest")];
  // Batch 3 is in the safe block and batch 4 only in the latest: three different blocks, three different heads.
  assert.deepEqual([fin.head.count, safe.head.count, lat.head.count], [3, 4, 5]);
  assert.deepEqual([safe.block.number - fin.block.number, lat.block.number - safe.block.number], [1n, 1n]);
  // The operator was asked for the safe tag, and every call after it pinned that block by hash, canonical only.
  assert.deepEqual(seen.filter((q) => q.method === "eth_getBlockByNumber").map((q) => q.params[0]), ["safe", "latest"]);
  const calls = seen.filter((q) => q.method === "eth_call");
  assert.ok(calls.length > 0);
  for (const q of calls) assert.deepEqual(q.params[1], { blockHash: toHex(safe.block.hash), requireCanonical: true });
  // syncPosters reads at the same block: A has batches 0, 2, 3 there; B's batch 4 is not in it yet.
  const ps = await syncPosters(ops(), TARGET, [A, B], [], { recordsOnly: true, blockTag: "safe" });
  assert.deepEqual(ps.block, safe.block);
  assert.deepEqual(ps.posters.map((p) => p.batches.map((b) => b.index)), [[0, 2, 3], [1]]);

  // Another block under the same number, by hash or by time: refused, and the failure names the tag's block.
  const at = (tag: string, change: (res: any) => any) =>
    lying(a.url, (req, res: any) => (req.method === "eth_getBlockByNumber" && req.params[0] === tag ? change(res) : res));
  const otherHash = (res: any) => ({ ...res, hash: flipLast(res.hash) });
  const otherTime = (res: any) => ({ ...res, timestamp: "0x" + (BigInt(res.timestamp) + 1n).toString(16) });
  const disagree = (b: { number: bigint }, name: string) => (e: unknown) =>
    e instanceof SyncError && e.message === `operators-disagree: ${name} block ${b.number}`;
  for (const change of [otherHash, otherTime]) {
    await assert.rejects(read("safe", undefined, at("safe", change)), disagree(safe.block, "safe"));
    await assert.rejects(syncPosters(ops(at("safe", change)), TARGET, [A], [], { blockTag: "safe" }), disagree(safe.block, "safe"));
  }
  await assert.rejects(read("finalized", at("finalized", otherHash)), disagree(fin.block, "finalised"));
  await assert.rejects(read("latest", at("latest", otherHash)), disagree(lat.block, "latest"));
  // A lie about the safe block touches no other tag's read.
  assert.deepEqual((await read("finalized", at("safe", otherHash))).block, fin.block);

  // A lagging operator: its safe block is an earlier one, and the read is at that block, which the other shows alike.
  const lag = lying(a.url, async (req, res: any, inner) => {
    if (req.method !== "eth_getBlockByNumber" || req.params[0] !== "safe") return res;
    const earlier = (await inner.send([
      { jsonrpc: "2.0", id: 0, method: "eth_getBlockByNumber", params: ["0x" + (BigInt(res.number) - 1n).toString(16), false] },
    ])) as { result: unknown }[];
    return earlier[0]!.result;
  });
  for (const [x, y] of [[lag, undefined], [undefined, lag]] as const) {
    const lagged = await read("safe", x, y);
    assert.deepEqual(lagged.block, fin.block);
    assert.equal(lagged.head.count, 3);
  }
  // An operator with no safe block at all: an "rpc" failure, never a read at another tag.
  await assert.rejects(read("safe", at("safe", () => null)), failsWith("rpc"));
});

test("syncPosters from points read at a block: an operator below it is behind, asked nothing more; at or past it, fewer batches is a contradiction", async () => {
  const { receipts } = await postEach([A, B, A], "from-block");
  await a.finalise();
  const first = await syncPosters(ops(), TARGET, [A, B]);
  const points = first.posters.map((p) => ({ count: p.count, fingerprint: p.fingerprint }));
  const readAt = first.block.number;
  const lastA = BigInt(receipts[2].blockNumber);
  /** An operator whose `tag` block is block n. */
  const lagTo = (n: bigint, tag = "finalized") =>
    lying(a.url, async (req, res: unknown, inner) => {
      if (req.method !== "eth_getBlockByNumber" || req.params[0] !== tag) return res;
      const got = (await inner.send([{ jsonrpc: "2.0", id: 0, method: "eth_getBlockByNumber", params: ["0x" + n.toString(16), false] }])) as { result: unknown }[];
      return got[0]!.result;
    });
  // Below the block A's last batch is in, A shows one batch fewer than its point: a lag, read with no block, looks
  // like a contradiction.
  await assert.rejects(syncPosters(ops(lagTo(lastA - 1n)), TARGET, [A, B], points), failsWith("head-below-checkpoint"));
  // With the block the points were read at, it is a lag, from either operator and at any tag: nothing asked past
  // the blocks.
  for (const tag of ["finalized", "safe", "latest"] as const) {
    for (const lagging of [0, 1]) {
      const seen: Req[] = [];
      const lag = counting(a.url, seen, lagTo(lastA - 1n, tag));
      const fine = counting(a.url, seen);
      const read = syncPosters(ops(...((lagging === 0 ? [lag, fine] : [fine, lag]) as [Transport, Transport])), TARGET, [A, B], points, { fromBlock: readAt, blockTag: tag });
      await assert.rejects(read, (e: unknown) => failsWith("behind-checkpoint")(e) && (e as Error).message.includes(`the ${tag} block both operators show is ${lastA - 1n}`));
      assert.ok(!seen.some((q) => q.method === "eth_call"), `${tag}: no view asked`);
    }
  }
  // At the block itself the points carry on, and past it.
  const same = await syncPosters(ops(lagTo(readAt)), TARGET, [A, B], points, { fromBlock: readAt });
  assert.deepEqual([same.block.number, same.posters.map((p) => p.batches.length)], [readAt, [0, 0]]);
  // The whole stream's read keeps the same line: one block below it is behind, the block itself carries on.
  await assert.rejects(syncStream(ops(lagTo(readAt - 1n)), TARGET, { fromBlock: readAt, recordsOnly: true }), failsWith("behind-checkpoint"));
  assert.equal((await syncStream(ops(lagTo(readAt)), TARGET, { fromBlock: readAt, recordsOnly: true })).block.number, readAt);
  await post(a, A, payload("from-block/3"));
  await a.finalise();
  const on = await syncPosters(ops(), TARGET, [A, B], points, { fromBlock: readAt });
  assert.deepEqual(on.posters.map((p) => p.batches.length), [1, 0]);
  // At or past the block, a poster with fewer batches than its point contradicts it.
  const beyond = { count: points[0]!.count + 1, fingerprint: points[0]!.fingerprint };
  await assert.rejects(syncPosters(ops(lagTo(readAt)), TARGET, [A], [beyond], { fromBlock: readAt }), failsWith("head-below-checkpoint"));
  // A block that is not a block number is refused before anything is asked.
  const no: Transport = { send: async () => { throw new Error("asked: the misuse was not refused first"); } };
  for (const bad of [-1n, 5 as unknown as bigint]) {
    await assert.rejects(syncPosters(operators(a.url, no, no), TARGET, [A], [], { fromBlock: bad }), /^Error: fromBlock must be a block number/);
  }
});
