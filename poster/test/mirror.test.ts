import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { chunkAddress, concat, equal, spanLE, toHex, type Bytes } from "../../src/index.ts";
import { HttpSwarm, Mirror, MirrorError, type SwarmPort } from "../src/mirror.ts";
import { FakeChain } from "./fake-chain.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A Bee in memory: computes the chunk address itself, as a real one does; can refuse or misplace. */
class FakeSwarm implements SwarmPort {
  readonly chunks = new Map<string, Bytes>();
  puts = 0;
  refuse = false;
  misplace = false;
  async put(chunk: Bytes): Promise<Bytes> {
    if (this.refuse) throw new MirrorError("POST /chunks: 402");
    this.puts++;
    const span = chunk.slice(0, 8);
    const payload = chunk.slice(8);
    assert.ok(equal(span, spanLE(payload.length)), "span is the payload length, little-endian");
    const address = this.misplace ? new Uint8Array(32).fill(7) : chunkAddress(payload);
    this.chunks.set(toHex(address), chunk);
    return address;
  }
}

const batch = (): Bytes => new Uint8Array(randomBytes(4000));

function setup(maxPerTick = 50, dir?: string, chain?: FakeChain, swarm?: FakeSwarm) {
  const d = dir ?? mkdtempSync(join(tmpdir(), "rp-mirror-"));
  if (!dir) dirs.push(d);
  const c = chain ?? new FakeChain(1, () => 1_700_000_000_000);
  const s = swarm ?? new FakeSwarm();
  return { dir: d, chain: c, swarm: s, mirror: Mirror.open(d, c, s, { maxPerTick }) };
}

test("mirror: every final batch, junk included, stored as span || payload at its root", async () => {
  const { chain, swarm, mirror } = setup();
  const payloads = [batch(), new Uint8Array(4000), batch()];
  for (const p of payloads) chain.external(p);
  chain.finalise();
  const r = await mirror.tick();
  assert.deepEqual(r, { stored: 3, count: 3, head: 3, waitingFor: null });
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
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 2, head: 2, waitingFor: null });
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
  assert.deepEqual(await again.mirror.tick(), { stored: 1, count: 3, head: 3, waitingFor: null });
  assert.equal(first.swarm.puts, 3);
});

test("mirror: waits at a batch with no payload, never skips it", async () => {
  const { chain, mirror } = setup();
  chain.external(batch());
  chain.finalise();
  chain.hidePayloads = true;
  assert.deepEqual(await mirror.tick(), { stored: 0, count: 0, head: 1, waitingFor: 0 });
  chain.hidePayloads = false;
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 1, head: 1, waitingFor: null });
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
  assert.deepEqual(await s.mirror.tick(), { stored: 1, count: 1, head: 3, waitingFor: 1 });
  assert.equal(s.swarm.puts, 1);
  chain.stream = real;
  assert.deepEqual(await s.mirror.tick(), { stored: 2, count: 3, head: 3, waitingFor: null });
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
  assert.deepEqual(await mirror.tick(), { stored: 1, count: 3, head: 3, waitingFor: null });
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
  writeFileSync(join(d, "mirror-point.json"), '{"count": 3, "acc": "0x12"}');
  assert.throws(() => Mirror.open(d, new FakeChain(1, () => 0), new FakeSwarm(), { maxPerTick: 1 }));
  writeFileSync(join(d, "mirror-point.json"), '{"count": 3');
  assert.throws(() => Mirror.open(d, new FakeChain(1, () => 0), new FakeSwarm(), { maxPerTick: 1 }));
});
