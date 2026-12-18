import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { accChain, chunkAddress, concat, encodeRecordPage, equal, fromHex, spanLE, toHex, type BatchRecord, type Bytes } from "../../src/index.ts";
import { SyncError, type StreamPoint } from "../../src/chain/index.ts";
import { HttpSwarm, Mirror, MirrorError, noReadAlarm, type SwarmPort } from "../src/mirror.ts";
import { FakeChain } from "./fake-chain.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A Bee in memory: computes the chunk address itself, as a real one does; can refuse, misplace, or die after storing. */
class FakeSwarm implements SwarmPort {
  readonly chunks = new Map<string, Bytes>();
  /** Every chunk it stored, in order, repeats included. */
  readonly log: Bytes[] = [];
  puts = 0;
  refuse = false;
  misplace = false;
  /** Stores the chunk, then the answer never reaches the caller (the process died first). */
  dieAfterStore = false;
  async put(chunk: Bytes): Promise<Bytes> {
    if (this.refuse) throw new MirrorError("POST /chunks: 402");
    this.puts++;
    const span = chunk.slice(0, 8);
    const payload = chunk.slice(8);
    assert.ok(equal(span, spanLE(payload.length)), "span is the payload length, little-endian");
    const address = this.misplace ? new Uint8Array(32).fill(7) : chunkAddress(payload);
    this.chunks.set(toHex(address), chunk);
    this.log.push(chunk);
    if (this.dieAfterStore) throw new Error("killed after the Bee stored it");
    return address;
  }

  /** The chunks stored with a 4,096-byte payload: the record pages, in upload order, as their payloads. */
  pages(): Bytes[] {
    return this.log.filter((c) => c.length === 8 + 4096).map((c) => c.slice(8));
  }
}

/** The page the stream's records(64k, 64) would give for the fake chain's batches. */
const pageOf = (chain: FakeChain, k: number): Bytes => encodeRecordPage(chain.landed.slice(64 * k, 64 * k + 64));

const pointFile = (dir: string) => JSON.parse(readFileSync(join(dir, "mirror-point.json"), "utf8"));

function landBatches(chain: FakeChain, n: number): void {
  for (let i = 0; i < n; i++) chain.external(batch());
}

const batch = (): Bytes => new Uint8Array(randomBytes(4000));

function setup(maxPerTick = 50, dir?: string, chain?: FakeChain, swarm?: FakeSwarm) {
  const d = dir ?? mkdtempSync(join(tmpdir(), "rp-mirror-"));
  if (!dir) dirs.push(d);
  const c = chain ?? new FakeChain(1, () => 1_700_000_000_000);
  const s = swarm ?? new FakeSwarm();
  return { dir: d, chain: c, swarm: s, mirror: Mirror.open(d, c, s, { maxPerTick }, STILL) };
}
/** A clock that never moves: every report's noReadForMs is 0 unless a test moves its own. */
const STILL = () => 0;

test("mirror: every final batch, junk included, stored as span || payload at its root", async () => {
  const { chain, swarm, mirror } = setup();
  const payloads = [batch(), new Uint8Array(4000), batch()];
  for (const p of payloads) chain.external(p);
  chain.finalise();
  const r = await mirror.tick();
  assert.deepEqual(r, { stored: 3, count: 3, head: 3, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
  for (const p of payloads) {
    const got = swarm.chunks.get(toHex(chunkAddress(p)));
    assert.ok(got && equal(got, concat(spanLE(4000), p)));
  }
  const head = (await chain.stream("finalized", { count: 0, acc: new Uint8Array(32) })).head;
  assert.ok(equal(mirror.mirrored.acc, head.acc), "the saved point is the stream's own (count, acc)");
});

test("mirror: only final batches, in order", async () => {
  const { chain, mirror } = setup();
  chain.external(batch());
  chain.external(batch());
  chain.finaliseTo(1);
  assert.equal((await mirror.tick()).stored, 1);
  assert.equal((await mirror.tick()).stored, 0);
  chain.finalise();
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 2, head: 2, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
});

test("mirror: a restart goes on from the saved point and stores nothing twice", async () => {
  const first = setup();
  first.chain.external(batch());
  first.chain.external(batch());
  first.chain.finalise();
  await first.mirror.tick();
  const again = setup(50, first.dir, first.chain, first.swarm);
  assert.equal(again.mirror.mirrored.count, 2);
  first.chain.external(batch());
  first.chain.finalise();
  assert.deepEqual(await again.mirror.tick(), { stored: 1, count: 3, head: 3, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
  assert.equal(first.swarm.puts, 3);
});

test("mirror: waits at a batch with no payload, never skips it", async () => {
  const { chain, mirror } = setup();
  chain.external(batch());
  chain.finalise();
  chain.hidePayloads = true;
  assert.deepEqual(await mirror.tick(), { stored: 0, count: 0, head: 1, waitingFor: 0, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
  chain.hidePayloads = false;
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 1, head: 1, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
});

test("mirror: a missing payload holds back the batches after it too", async () => {
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  const s = setup(50, undefined, chain);
  for (let i = 0; i < 3; i++) chain.external(batch());
  chain.finalise();
  const real = chain.stream.bind(chain);
  chain.stream = async (tag, from) => {
    const r = await real(tag, from);
    return { ...r, batches: r.batches.map((b) => (b.index === 1 ? { ...b, payload: null } : b)) };
  };
  assert.deepEqual(await s.mirror.tick(), { stored: 1, count: 1, head: 3, waitingFor: 1, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
  assert.equal(s.swarm.puts, 1);
  chain.stream = real;
  assert.deepEqual(await s.mirror.tick(), { stored: 2, count: 3, head: 3, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
});

test("mirror: a Bee that stores at another address stops it where it was", async () => {
  const { chain, swarm, mirror } = setup();
  chain.external(batch());
  chain.finalise();
  swarm.misplace = true;
  await assert.rejects(mirror.tick(), /another address/);
  assert.equal(mirror.mirrored.count, 0);
  swarm.misplace = false;
  assert.equal((await mirror.tick()).stored, 1);
});

test("mirror: a refused upload (a full postage batch) does not move it on", async () => {
  const { chain, swarm, mirror } = setup();
  chain.external(batch());
  chain.external(batch());
  chain.finalise();
  await mirror.tick();
  chain.external(batch());
  chain.finalise();
  swarm.refuse = true;
  await assert.rejects(mirror.tick(), /402/);
  assert.equal(mirror.mirrored.count, 2);
  swarm.refuse = false;
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 3, head: 3, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
});

test("mirror: a long catch-up runs over several ticks", async () => {
  const { chain, mirror } = setup(2);
  for (let i = 0; i < 5; i++) chain.external(batch());
  chain.finalise();
  assert.deepEqual(
    [await mirror.tick(), await mirror.tick(), await mirror.tick()].map((r) => [r.stored, r.count]),
    [
      [2, 2],
      [2, 4],
      [1, 5],
    ],
  );
});

test("mirror: a payload that does not fit its root is never stored", async () => {
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  const s = setup(50, undefined, chain);
  chain.external(batch());
  chain.finalise();
  const real = chain.stream.bind(chain);
  chain.stream = async (tag, from) => {
    const r = await real(tag, from);
    return { ...r, batches: r.batches.map((b) => ({ ...b, payload: batch() })) };
  };
  await assert.rejects(s.mirror.tick(), /does not fit its root/);
  assert.equal(s.swarm.puts, 0);
});

test("mirror: a stream that does not go on from the saved point is refused", async () => {
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  const s = setup(50, undefined, chain);
  chain.external(batch());
  chain.external(batch());
  chain.finalise();
  const real = chain.stream.bind(chain);
  await s.mirror.tick();
  chain.external(batch());
  chain.finalise();
  chain.stream = async (tag) => real(tag, { count: 0, acc: new Uint8Array(32) });
  await assert.rejects(s.mirror.tick(), /where 2 was next/);
  assert.equal(s.swarm.puts, 2);
});

test("mirror: the HTTP Bee gets span || payload with the batch id, and its answer is read strictly", async () => {
  const seen: { path?: string; batch?: string; body?: Buffer }[] = [];
  let reply: { status: number; body: string } = { status: 201, body: "" };
  const server = createServer((req, res) => {
    const parts: Buffer[] = [];
    req.on("data", (d: Buffer) => parts.push(d));
    req.on("end", () => {
      seen.push({ path: req.url, batch: req.headers["swarm-postage-batch-id"] as string, body: Buffer.concat(parts) });
      res.writeHead(reply.status, { "content-type": "application/json" });
      res.end(reply.body);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const port = (server.address() as AddressInfo).port;
    const id = "ab".repeat(32);
    const bee = new HttpSwarm(`http://127.0.0.1:${port}/`, id);
    const p = batch();
    const chunk = concat(spanLE(4000), p);
    reply = { status: 201, body: JSON.stringify({ reference: toHex(chunkAddress(p)).slice(2) }) };
    assert.ok(equal(await bee.put(chunk), chunkAddress(p)));
    assert.deepEqual([seen[0]!.path, seen[0]!.batch], ["/chunks", id]);
    assert.ok(equal(new Uint8Array(seen[0]!.body!), chunk));
    reply = { status: 402, body: "{}" };
    await assert.rejects(bee.put(chunk), /402/);
    reply = { status: 201, body: JSON.stringify({ reference: "12" }) };
    await assert.rejects(bee.put(chunk), /no reference/);
    assert.throws(() => new HttpSwarm("http://127.0.0.1:1", "AB".repeat(32)));
  } finally {
    server.close();
  }
});

test("mirror: a damaged point file is refused, never read as the stream's start", () => {
  const d = mkdtempSync(join(tmpdir(), "rp-mirror-bad-"));
  dirs.push(d);
  const opens = (o: unknown) => {
    writeFileSync(join(d, "mirror-point.json"), typeof o === "string" ? o : JSON.stringify(o));
    return Mirror.open(d, new FakeChain(1, () => 0), new FakeSwarm(), { maxPerTick: 1 });
  };
  const zero = toHex(new Uint8Array(32));
  const good = { count: 64, acc: zero, page: 1, pageAcc: zero };
  assert.equal(opens(good).mirrored.count, 64, "the next page may start at the batch point");
  const bad: unknown[] = [
    '{"count": 3',
    { ...good, acc: "0x12" },
    { ...good, acc: undefined },
    { ...good, count: -1, page: 0 },
    { ...good, count: 64.5 },
    { ...good, page: undefined },
    { ...good, page: 2 },
    { ...good, page: -1 },
    { ...good, page: 0.5 },
    { ...good, page: "1" },
    { ...good, pageAcc: "0x12" },
    { ...good, pageAcc: undefined },
    { ...good, pageAcc: 7 },
  ];
  for (const b of bad) assert.throws(() => opens(b), JSON.stringify(b));
});

test("mirror: the vectors' 64 records give the vectors' page 0, sent through /chunks at the vectors' address", async () => {
  const v = JSON.parse(readFileSync(new URL("../../vectors/records.json", import.meta.url), "utf8"));
  const chain = new FakeChain(1, () => 0);
  for (const r of v.records) {
    chain.landed.push({ root: fromHex(r.root, 32), poster: fromHex(r.poster, 20), time: BigInt(r.time), blockNumber: BigInt(r.blockNumber), payload: new Uint8Array(4000), deadline: null });
  }
  chain.finalise();
  // No payload fits these roots, so the point file stands in for a mirror that stored batches 0 .. 63.
  chain.hidePayloads = true;
  const d = mkdtempSync(join(tmpdir(), "rp-mirror-vec-"));
  dirs.push(d);
  writeFileSync(join(d, "mirror-point.json"), JSON.stringify({ count: 64, acc: v.records[63].acc, page: 0, pageAcc: toHex(new Uint8Array(32)) }));
  const swarm = new FakeSwarm();
  const mirror = Mirror.open(d, chain, swarm, { maxPerTick: 50 }, STILL);
  assert.deepEqual(await mirror.tick(), { stored: 0, count: 64, head: 66, waitingFor: 64, paged: 1, page: 1, noRead: null, noReadForMs: 0 });
  const want = v.pages[0];
  assert.equal(want.index, 0);
  assert.deepEqual(swarm.log.map(toHex), [toHex(concat(spanLE(4096), fromHex(want.bytes, 4096)))]);
  assert.ok(swarm.chunks.has(want.address));
  assert.deepEqual(pointFile(d), { count: 64, acc: v.records[63].acc, page: 1, pageAcc: v.records[63].acc, block: chain.finalBlock.toString() });
});

/** The fake chain's stream, with each call's `recordsOnly` written down. */
function askedFor(chain: FakeChain): (boolean | undefined)[] {
  const asked: (boolean | undefined)[] = [];
  const real = chain.stream.bind(chain);
  chain.stream = async (tag, from, opts) => {
    asked.push(opts?.recordsOnly);
    return real(tag, from, opts);
  };
  return asked;
}

test("mirror: page k only once batch 64k + 63 is final and stored; 64k + 62 final and 64k + 63 landed is not enough", async () => {
  const { chain, swarm, mirror } = setup(500);
  landBatches(chain, 130);
  chain.finaliseTo(127);
  const asked = askedFor(chain);
  const run = async () => {
    const r = await mirror.tick();
    return [r.stored, r.paged, r.page];
  };
  assert.deepEqual([await run(), await run(), await run()], [
    [127, 0, 0],
    [0, 1, 1],
    [0, 0, 1],
  ]);
  assert.deepEqual(asked, [undefined, true, undefined, undefined], "records are read for a page only when one is due, and without payloads");
  assert.deepEqual(swarm.pages().map(toHex), [toHex(pageOf(chain, 0))]);
  chain.finaliseTo(128);
  assert.deepEqual([await run(), await run()], [
    [1, 0, 1],
    [0, 1, 2],
  ]);
  assert.deepEqual(swarm.pages().map(toHex), [0, 1].map((k) => toHex(pageOf(chain, k))));
});

test("mirror: a page is written once across restarts, killed before or after its upload, before or after the point file", async () => {
  const chain = new FakeChain(1, () => 0);
  const swarm = new FakeSwarm();
  const first = setup(500, undefined, chain, swarm);
  landBatches(chain, 64);
  chain.finalise();
  assert.equal((await first.mirror.tick()).stored, 64);
  assert.equal(pointFile(first.dir).page, 0);
  // Before the upload: nothing reached the Bee.
  swarm.refuse = true;
  await assert.rejects(first.mirror.tick(), /402/);
  swarm.refuse = false;
  // After the upload, before the point file: the Bee holds the page, the file still owes it.
  swarm.dieAfterStore = true;
  await assert.rejects(setup(500, first.dir, chain, swarm).mirror.tick(), /killed/);
  swarm.dieAfterStore = false;
  assert.equal(pointFile(first.dir).page, 0);
  assert.deepEqual(await setup(500, first.dir, chain, swarm).mirror.tick(), { stored: 0, count: 64, head: 64, waitingFor: null, paged: 1, page: 1, noRead: null, noReadForMs: 0 });
  // After the point file: never again.
  assert.deepEqual(await setup(500, first.dir, chain, swarm).mirror.tick(), { stored: 0, count: 64, head: 64, waitingFor: null, paged: 0, page: 1, noRead: null, noReadForMs: 0 });
  const page = pageOf(chain, 0);
  assert.deepEqual(swarm.pages().map(toHex), [toHex(page), toHex(page)], "the one repeat is the same bytes");
  assert.ok(equal(swarm.chunks.get(toHex(chunkAddress(page)))!, concat(spanLE(4096), page)));
  assert.equal(pointFile(first.dir).pageAcc, toHex(accChain(chain.landed)[63]!));
});

test("mirror: after downtime it catches up several pages in order, at most maxPerTick a tick", async () => {
  const { chain, swarm, mirror, dir } = setup(50);
  landBatches(chain, 200);
  chain.finalise();
  const runs: number[][] = [];
  for (let i = 0; i < 6; i++) {
    const r = await mirror.tick();
    runs.push([r.stored, r.paged]);
  }
  assert.deepEqual(runs, [
    [50, 0],
    [50, 0],
    [50, 1],
    [50, 1],
    [0, 1],
    [0, 0],
  ]);
  const want = [0, 1, 2].map((k) => toHex(pageOf(chain, k)));
  assert.deepEqual(swarm.pages().map(toHex), want);
  // Stopped with every batch stored and no page written: three pages owed, two a tick, from one read.
  const other = new FakeSwarm();
  const ahead = mkdtempSync(join(tmpdir(), "rp-mirror-ahead-"));
  dirs.push(ahead);
  writeFileSync(join(ahead, "mirror-point.json"), JSON.stringify({ ...pointFile(dir), page: 0, pageAcc: toHex(new Uint8Array(32)) }));
  const late = Mirror.open(ahead, chain, other, { maxPerTick: 2 }, STILL);
  const asked = askedFor(chain);
  assert.deepEqual([(await late.tick()).paged, (await late.tick()).paged, (await late.tick()).paged], [2, 1, 0]);
  assert.deepEqual(asked, [true, undefined, true, undefined, undefined]);
  assert.deepEqual(other.pages().map(toHex), want);
});

test("mirror: a Bee that stores a page at another address leaves it owed, and a later tick writes it", async () => {
  const { chain, swarm, mirror, dir } = setup(500);
  landBatches(chain, 64);
  chain.finalise();
  await mirror.tick();
  swarm.misplace = true;
  await assert.rejects(mirror.tick(), /record page 0: Swarm stored it at another address/);
  assert.equal(pointFile(dir).page, 0);
  swarm.misplace = false;
  assert.deepEqual(await mirror.tick(), { stored: 0, count: 64, head: 64, waitingFor: null, paged: 1, page: 1, noRead: null, noReadForMs: 0 });
  assert.equal(swarm.pages().length, 2);
});

test("mirror: a finalised stream that tells another history of batches it followed is refused, though it agrees with its own head", async () => {
  const { chain, swarm, mirror } = setup(500);
  landBatches(chain, 70);
  chain.finalise();
  await mirror.tick();
  const followed = chain.landed[10]!;
  const others: BatchRecord[] = [
    { ...followed, root: new Uint8Array(32).fill(9) },
    { ...followed, poster: new Uint8Array(20).fill(9) },
    { ...followed, time: followed.time + 1n },
    { ...followed, blockNumber: followed.blockNumber + 1n },
  ];
  for (const other of others) {
    // The fake chain's head is the fold of its own batches, so this stream is consistent with itself.
    chain.landed[10] = { ...followed, ...other };
    await assert.rejects(mirror.tick(), /records from batch 0 do not reach the mirrored point 70/);
  }
  assert.equal(swarm.pages().length, 0);
  chain.landed[10] = followed;
  assert.equal((await mirror.tick()).paged, 1);
});

test("mirror: a finalised block that steps back below the one its points were read at is waiting, never a failure", async () => {
  const { chain, swarm, mirror, dir } = setup(500);
  landBatches(chain, 60);
  chain.finalise();
  await mirror.tick();
  const at = chain.finalBlock;
  assert.equal(pointFile(dir).block, at.toString());
  landBatches(chain, 10);
  chain.finalise();
  // A load-balanced operator's finalised block goes back past the batches the mirror stored, for the batch read and,
  // with a page due, for the page read before it.
  for (const lag of [1, 20, Number(at)]) {
    chain.lag.finalized = Number(chain.finalBlock - at) + lag;
    const puts = swarm.puts;
    assert.deepEqual(await mirror.tick(), { stored: 0, count: 60, head: 60, waitingFor: null, paged: 0, page: 0, noRead: "behind", noReadForMs: 0 });
    assert.equal(swarm.puts, puts);
    assert.equal(pointFile(dir).block, at.toString(), "the point and its block are kept");
  }
  const last = chain.streamReads.at(-1)!;
  assert.deepEqual([last.from, last.fromBlock], [60, at]);
  // Behind its own block but not the mirror's: it goes on from there.
  chain.lag.finalized = 1;
  assert.deepEqual(await mirror.tick(), { stored: 69 - 60, count: 69, head: 69, waitingFor: null, paged: 0, page: 0, noRead: null, noReadForMs: 0 });
  assert.equal(pointFile(dir).block, (chain.finalBlock - 1n).toString());
  chain.lag.finalized = 0;
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 70, head: 70, waitingFor: null, paged: 1, page: 1, noRead: null, noReadForMs: 0 });
  assert.equal(pointFile(dir).block, chain.finalBlock.toString());
  // A page due and the operators behind: the page read waits too.
  landBatches(chain, 60);
  chain.finalise();
  await mirror.tick();
  assert.equal(mirror.mirrored.count, 130);
  chain.lag.finalized = 1_000;
  assert.deepEqual(await mirror.tick(), { stored: 0, count: 130, head: 130, waitingFor: null, paged: 0, page: 1, noRead: "behind", noReadForMs: 0 });
  assert.ok(chain.streamReads.at(-1)!.recordsOnly, "the page read came first and waited");
  chain.lag.finalized = 0;
  assert.equal((await mirror.tick()).paged, 1);
});

test("mirror: an operator that cannot find the read's block is waiting, for the page read and the batch read; any other failure is a failure", async () => {
  const { chain, swarm, mirror, dir } = setup(500);
  landBatches(chain, 70);
  chain.finalise();
  await mirror.tick();
  const real = chain.stream.bind(chain);
  const unavailable = new SyncError("block-unavailable", "publicnode: eth_call: block not found: canonical hash 0x01");
  for (const failOn of ["page", "batch"] as const) {
    chain.stream = async (tag, from, opts) => {
      if ((failOn === "page") === Boolean(opts?.recordsOnly)) throw unavailable;
      return real(tag, from, opts);
    };
    const puts = swarm.puts;
    const r = await mirror.tick();
    assert.equal(r.noRead, "block-unavailable", failOn);
    assert.equal(r.stored, 0);
    if (failOn === "page") assert.equal(swarm.puts, puts, "nothing stored after the page read failed");
  }
  assert.equal(mirror.mirrored.count, 70);
  chain.stream = async () => {
    throw new SyncError("rpc", "publicnode: HTTP 503");
  };
  await assert.rejects(mirror.tick(), /HTTP 503/);
  chain.stream = real;
  assert.equal((await mirror.tick()).noRead, null);
  assert.equal(pointFile(dir).count, 70);
});

test("mirror: how long since a read returned, counted from the open; only a read that returns resets it, a failure loud or quiet never does", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-mirror-"));
  dirs.push(d);
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  let t = 50_000;
  const mirror = Mirror.open(d, chain, new FakeSwarm(), { maxPerTick: 50 }, () => t);
  const real = chain.stream.bind(chain);
  const fail = (e: Error) => {
    chain.stream = async () => {
      throw e;
    };
  };
  const quiet = new SyncError("block-unavailable", "a: eth_call: block not found");
  const behind = new SyncError("behind-checkpoint", "the finalized block both operators show is 1, the point was read at 2");
  const loud = new SyncError("rpc", "a: HTTP 503");
  // An operator that cannot find the block from the very first tick: the count runs from the open.
  fail(quiet);
  t += 10_000;
  assert.deepEqual([(await mirror.tick()).noReadForMs, mirror.noReadForMs], [10_000, 10_000]);
  t += 10_000;
  assert.equal((await mirror.tick()).noReadForMs, 20_000);
  // A read that returns, with nothing to store: back to 0.
  chain.stream = real;
  t += 10_000;
  const good = await mirror.tick();
  assert.deepEqual([good.stored, good.noRead, good.noReadForMs], [0, null, 0]);
  // Quiet, loud, quiet: none of them resets it, and a tick that threw still has it to show.
  const steps: [Error, number][] = [
    [behind, 5_000],
    [loud, 10_000],
    [quiet, 15_000],
    [loud, 20_000],
  ];
  for (const [e, age] of steps) {
    fail(e);
    t += 5_000;
    if (e === loud) {
      await assert.rejects(mirror.tick(), /HTTP 503/);
      assert.equal(mirror.noReadForMs, age);
    } else {
      assert.equal((await mirror.tick()).noReadForMs, age);
    }
  }
  chain.stream = real;
  landBatches(chain, 2);
  chain.finalise();
  t += 5_000;
  assert.deepEqual([(await mirror.tick()).stored, mirror.noReadForMs], [2, 0]);
  t += 1_000;
  assert.equal(mirror.noReadForMs, 1_000);
  // A mirror opened again counts from its own open, not from the file's last read.
  t += 60_000;
  assert.equal(Mirror.open(d, chain, new FakeSwarm(), { maxPerTick: 50 }, () => t).noReadForMs, 0);
});

test("mirror: past the finalised read's limit with no read returned, every tick that only waits sounds the alarm", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-mirror-"));
  dirs.push(d);
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  let t = 0;
  const mirror = Mirror.open(d, chain, new FakeSwarm(), { maxPerTick: 50 }, () => t);
  const real = chain.stream.bind(chain);
  const fail = (e: Error) => {
    chain.stream = async () => {
      throw e;
    };
  };
  fail(new SyncError("block-unavailable", "a: eth_call: block not found"));
  t = 1_800_999;
  assert.equal(noReadAlarm(await mirror.tick()), null, "1800 s is not past it");
  t = 1_801_000;
  assert.equal(noReadAlarm(await mirror.tick()), "no finalized read for 1801 s (alarm past 1800 s): an operator cannot find the read's block");
  t += 30_000;
  assert.match(noReadAlarm(await mirror.tick()) ?? "", /^no finalized read for 1831 s /, "every tick, not once");
  fail(new SyncError("behind-checkpoint", "the finalized block both operators show is 1, the point was read at 2"));
  t += 30_000;
  assert.match(noReadAlarm(await mirror.tick()) ?? "", /^no finalized read for 1861 s .*: the operators' finalised block is below the one the mirror's points were read at$/);
  // A failure that is not waiting is said by the tick that threw; a read that returns ends it.
  fail(new SyncError("rpc", "a: HTTP 503"));
  t += 30_000;
  await assert.rejects(mirror.tick(), /HTTP 503/);
  chain.stream = real;
  t += 30_000;
  const back = await mirror.tick();
  assert.deepEqual([back.noRead, back.noReadForMs, noReadAlarm(back)], [null, 0, null]);
  assert.equal(noReadAlarm({ noRead: null, noReadForMs: 3_600_000 }), null, "a tick whose read returned, however long its storing took after it");
});

test("mirror: a page read that returns is hearing from the chain, though the batch read after it does not", async () => {
  const d = mkdtempSync(join(tmpdir(), "rp-mirror-"));
  dirs.push(d);
  const chain = new FakeChain(1, () => 1_700_000_000_000);
  let t = 50_000;
  const mirror = Mirror.open(d, chain, new FakeSwarm(), { maxPerTick: 500 }, () => t);
  landBatches(chain, 70);
  chain.finalise();
  await mirror.tick();
  const real = chain.stream.bind(chain);
  chain.stream = async (tag, from, opts) => {
    if (!opts?.recordsOnly) throw new SyncError("block-unavailable", "a: eth_call: block not found");
    return real(tag, from, opts);
  };
  t += 7_000;
  const r = await mirror.tick();
  assert.deepEqual([r.paged, r.noRead, r.noReadForMs], [1, "block-unavailable", 0]);
});

test("mirror: at or past the block its points were read at, a finalised stream shorter than them is refused", async () => {
  const { chain, mirror } = setup(500);
  landBatches(chain, 70);
  chain.finalise();
  await mirror.tick();
  const real = chain.stream.bind(chain);
  // Same block, fewer batches: not a lag, a stream that took back final batches.
  chain.stream = async (tag, from, opts) => {
    const r = await real(tag, from, opts);
    return opts?.recordsOnly ? { ...r, head: { count: 63, acc: new Uint8Array(32) }, batches: r.batches.slice(0, 63) } : r;
  };
  await assert.rejects(mirror.tick(), (e) => e instanceof MirrorError && /shows 63 batches, the mirror stored 70 by block/.test(e.message));
  // One batch short is as short.
  chain.stream = async (tag, from, opts) => {
    const r = await real(tag, from, opts);
    return opts?.recordsOnly ? { ...r, head: { count: 69, acc: new Uint8Array(32) }, batches: r.batches.slice(0, 69) } : r;
  };
  await assert.rejects(mirror.tick(), (e) => e instanceof MirrorError && /shows 69 batches, the mirror stored 70 by block/.test(e.message));
  chain.stream = async () => {
    throw new SyncError("head-below-checkpoint", "the stream shows 3 batches, the checkpoint read 70");
  };
  await assert.rejects(mirror.tick(), /head-below-checkpoint|shows 3 batches/);
  chain.stream = real;
  assert.equal((await mirror.tick()).paged, 1);
});

test("mirror: a point file from before blocks were kept opens; the next read that moves it writes its block", async () => {
  const { chain, mirror, dir } = setup(500);
  landBatches(chain, 3);
  chain.finalise();
  await mirror.tick();
  // A point file with its block: opened again, the mirror reads from that block.
  await setup(500, dir, chain).mirror.tick();
  assert.equal(chain.streamReads.at(-1)!.fromBlock, BigInt(pointFile(dir).block), "the block the file keeps, given");
  const { block: _, ...old } = pointFile(dir);
  writeFileSync(join(dir, "mirror-point.json"), JSON.stringify(old));
  const reopened = setup(500, dir, chain).mirror;
  assert.equal(reopened.mirrored.count, 3);
  await reopened.tick();
  assert.equal(chain.streamReads.at(-1)!.fromBlock, undefined, "no block yet, none given");
  landBatches(chain, 1);
  chain.finalise();
  await reopened.tick();
  assert.equal(pointFile(dir).block, chain.finalBlock.toString());
  for (const block of ["-1", "0x10", "1.5", 7, ""]) {
    writeFileSync(join(dir, "mirror-point.json"), JSON.stringify({ ...old, block }));
    assert.throws(() => setup(500, dir, chain), /not a mirror point/);
  }
});

test("mirror: payloads are asked for only as many batches as a tick stores", async () => {
  const { chain, mirror } = setup(2);
  for (let i = 0; i < 5; i++) chain.external(batch());
  chain.finalise();
  const r = await mirror.tick();
  assert.deepEqual([r.stored, r.waitingFor], [2, null], "a batch past the budget is not one waited for");
  assert.deepEqual(chain.streamReads.map((x) => x.payloadBudget), [{ max: 2 }]);
});

test("mirror: the stream points it saves are its own reading of the stream", async () => {
  const { chain, mirror, dir } = setup(500);
  landBatches(chain, 130);
  chain.finalise();
  await mirror.tick();
  await mirror.tick();
  const accs = accChain(chain.landed);
  assert.deepEqual(pointFile(dir), { count: 130, acc: toHex(accs[129]!), page: 2, pageAcc: toHex(accs[127]!), block: chain.finalBlock.toString() });
  assert.equal(mirror.mirrored.count, 130);
  assert.ok(equal(mirror.mirrored.acc, accs[129]!));
  const again: StreamPoint = Mirror.open(dir, chain, new FakeSwarm(), { maxPerTick: 1 }).mirrored;
  assert.ok(equal(again.acc, accs[129]!));
});
