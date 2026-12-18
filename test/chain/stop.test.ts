// A read stopped by its caller's signal ends at once with the caller's Stopped error, whichever request it was at:
// never as an operator's failure (no other operator or source is tried after it), and no request is made after it.
// The operators here are a local anvil, each request counted; the cut request never answers. Needs anvil and a forge
// build.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { buildBatch } from "../../src/index.ts";
import { Stopped, httpTransport, syncPosters, syncStream, type Operator, type Transport } from "../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { LOCAL } from "./operators.ts";

let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const POSTERS = [testAddress("stop/poster 0"), testAddress("stop/poster 1")];

/** Two operators over one anvil; the k-th request of the read (either operator) aborts `ctl` and never answers. */
function cutAt(k: number, ctl: AbortController, cut: Stopped) {
  const seen = { n: 0, after: 0 };
  const inner = httpTransport(a.url, LOCAL);
  const t: Transport = {
    send(body, signal) {
      const i = seen.n++;
      if (ctl.signal.aborted) seen.after++;
      if (i === k) {
        ctl.abort(cut);
        return new Promise(() => {});
      }
      return inner.send(body, signal);
    },
  };
  const ops: [Operator, Operator] = [
    { name: "a", transport: t },
    { name: "b", transport: t },
  ];
  return { ops, seen };
}

/** The read's outcome within 2 s: its value, its error, or "hung". */
async function settle(p: Promise<unknown>): Promise<unknown> {
  return Promise.race([p.then((v) => ({ value: v }), (e: unknown) => e), new Promise((r) => setTimeout(() => r("hung"), 2_000))]);
}

const reads = {
  syncStream: (ops: [Operator, Operator], signal?: AbortSignal) => syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { ...(signal ? { signal } : {}), recordsPerCall: 4 }),
  syncPosters: (ops: [Operator, Operator], signal?: AbortSignal) => syncPosters(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, POSTERS, [], { ...(signal ? { signal } : {}), ownRecordsPerCall: 4 }),
};

test("a read cut at any request ends with the caller's Stopped, and asks nothing after it", async () => {
  for (let i = 0; i < 12; i++) await post(a, POSTERS[i % 2]!, buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160)))));
  await a.finalise();
  for (const [name, read] of Object.entries(reads)) {
    const whole = cutAt(Infinity, new AbortController(), new Stopped());
    await read(whole.ops);
    assert.ok(whole.seen.n > 8, `${name}: ${whole.seen.n} requests`);
    for (let k = 0; k < whole.seen.n; k++) {
      const ctl = new AbortController();
      const cut = new Stopped(`cut at ${k}`);
      const x = cutAt(k, ctl, cut);
      const got = await settle(read(x.ops, ctl.signal));
      assert.equal(got, cut, `${name} cut at request ${k}: ${got instanceof Error ? got.message : String(got)}`);
      // Wait for anything a swallowed stop would still send.
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(x.seen.after, 0, `${name} cut at request ${k}: requests after the cut`);
    }
  }
});

test("a payload source still working is not waited for once the read is stopped", async () => {
  await post(a, POSTERS[0]!, buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160)))));
  await a.finalise();
  const ctl = new AbortController();
  const cut = new Stopped("cut in a source");
  const t = httpTransport(a.url, LOCAL);
  let asked = 0;
  const ops: [Operator, Operator] = [
    { name: "a", transport: t },
    { name: "b", transport: t },
  ];
  const source = () => {
    asked++;
    setTimeout(() => ctl.abort(cut), 10);
    return new Promise<null>(() => {});
  };
  const got = await settle(syncPosters(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, POSTERS, [], { signal: ctl.signal, payloadSources: [source] }));
  assert.equal(asked, 1);
  assert.equal(got, cut);
  // A signal aborted with no Stopped of its own ends the read with a Stopped all the same.
  const plain = new AbortController();
  plain.abort();
  assert.ok((await settle(syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { signal: plain.signal }))) instanceof Stopped);
});

test("no payload source is asked once the read is stopped, wherever between two calls the stop comes", async () => {
  for (let i = 0; i < 3; i++) await post(a, POSTERS[0]!, buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160)))));
  await a.finalise();
  const t = httpTransport(a.url, LOCAL);
  const ops: [Operator, Operator] = [
    { name: "a", transport: t },
    { name: "b", transport: t },
  ];
  let between = 0;
  for (let hops = 0; hops < 30; hops++) {
    const ctl = new AbortController();
    const stop = new Stopped(`after ${hops}`);
    const askedStopped: boolean[] = [];
    const source = async () => {
      askedStopped.push(ctl.signal.aborted);
      if (askedStopped.length === 1) {
        let p = Promise.resolve();
        for (let i = 0; i < hops; i++) p = p.then(() => {});
        void p.then(() => ctl.abort(stop));
      }
      return null;
    };
    const got = await settle(syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { signal: ctl.signal, payloadSources: [source] }));
    assert.deepEqual(askedStopped.filter((x) => x), [], `stopped after ${hops} turns: a source asked once stopped`);
    assert.equal(got, stop, `after ${hops} turns`);
    if (askedStopped.length === 1) between++;
  }
  assert.ok(between > 0, "some stop fell between two calls of the source");
});

test("a Stopped thrown by a transport or a source itself ends the read with it, at whichever request, with no signal given", async () => {
  for (let i = 0; i < 6; i++) await post(a, POSTERS[i % 2]!, buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160)))));
  await a.finalise();
  /** Two operators over one anvil; the k-th request of the read (either operator) throws `cut`. */
  const throwingAt = (k: number, cut: Stopped, noLogs: boolean) => {
    const seen = { n: 0 };
    const inner = httpTransport(a.url, LOCAL);
    const t: Transport = {
      send(body, signal) {
        if (seen.n++ === k) return Promise.reject(cut);
        return inner.send(body, signal);
      },
    };
    const ops: [Operator, Operator] = [
      { name: "a", transport: t, noLogs },
      { name: "b", transport: t, noLogs },
    ];
    return { ops, seen };
  };
  const cases = {
    "syncStream, payloads from logs": (ops: [Operator, Operator]) => syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { recordsPerCall: 4 }),
    "syncStream, payloads from blocks": (ops: [Operator, Operator]) => syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { recordsPerCall: 4 }),
    syncPosters: (ops: [Operator, Operator]) => syncPosters(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, POSTERS, [], { ownRecordsPerCall: 4 }),
  };
  for (const [name, read] of Object.entries(cases)) {
    const noLogs = name.endsWith("from blocks");
    const whole = throwingAt(Infinity, new Stopped(), noLogs);
    await read(whole.ops);
    assert.ok(whole.seen.n > 6, `${name}: ${whole.seen.n} requests`);
    for (let k = 0; k < whole.seen.n; k++) {
      const cut = new Stopped(`thrown at ${k}`);
      const got = await settle(read(throwingAt(k, cut, noLogs).ops));
      assert.equal(got, cut, `${name}, thrown at request ${k}: ${got instanceof Error ? got.message : JSON.stringify(got)?.slice(0, 80)}`);
    }
  }
  const own = new Stopped("the source's own");
  const t = httpTransport(a.url, LOCAL);
  const ops: [Operator, Operator] = [
    { name: "a", transport: t },
    { name: "b", transport: t },
  ];
  const got = await settle(syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL }, { payloadSources: [async () => Promise.reject(own)] }));
  assert.equal(got, own);
});
