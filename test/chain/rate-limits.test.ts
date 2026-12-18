// Public operators limit how fast they are asked, in two ways measured on Base Sepolia: Base's endpoint answers a
// batch with HTTP 200 and refuses each call past 25 in a second (-32007), and publicnode refuses a whole request
// with HTTP 429 past a count over a few seconds. A read from the start through either must still get every payload.
// The operators here are a local anvil behind a gate that limits like each. Needs anvil and a forge build.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { concat, keccakString, toHex, type Bytes } from "../../src/index.ts";
import { httpTransport, syncStream, type Operator } from "../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";

let a: Anvil;
const gates: Server[] = [];
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => {
  for (const g of gates.splice(0)) g.close();
  a?.stop();
});

type Call = { jsonrpc: string; id: unknown; method: string; params: unknown[] };
interface Gate {
  url: string;
  refused: () => number;
}

/** Each call past `perSecond` in a clock second is refused with -32007 (refused calls count too); the rest answered. */
function likeBase(upstream: string, perSecond: number): Promise<Gate> {
  let second = -1;
  let used = 0;
  let refused = 0;
  return listen(async (body) => {
    const calls = (Array.isArray(body) ? body : [body]) as Call[];
    const s = Math.floor(Date.now() / 1000);
    if (s !== second) [second, used] = [s, 0];
    const pass: Call[] = [];
    const out = new Map<Call, unknown>();
    for (const c of calls) {
      if (++used <= perSecond) pass.push(c);
      else {
        refused++;
        out.set(c, { jsonrpc: "2.0", id: c.id, error: { code: -32007, message: "25/second request limit reached - reduce calls per second or your client may be throttled" } });
      }
    }
    if (pass.length > 0) {
      const answers = (await forward(upstream, pass)) as { id: unknown }[];
      for (const c of pass) out.set(c, answers.find((r) => r.id === c.id));
    }
    const all = calls.map((c) => out.get(c));
    return { status: 200, body: Array.isArray(body) ? all : all[0] };
  }, () => refused);
}

/** A request that would take the calls in the last `windowMs` past `perWindow` is refused whole with HTTP 429. */
function likePublicnode(upstream: string, perWindow: number, windowMs: number): Promise<Gate> {
  const times: number[] = [];
  let refused = 0;
  return listen(async (body) => {
    const n = Array.isArray(body) ? body.length : 1;
    const now = Date.now();
    while (times.length > 0 && times[0]! <= now - windowMs) times.shift();
    if (times.length + n > perWindow) {
      refused++;
      return { status: 429, body: "Too Many Requests" };
    }
    for (let k = 0; k < n; k++) times.push(now);
    return { status: 200, body: await forward(upstream, body) };
  }, () => refused);
}

async function forward(upstream: string, body: unknown): Promise<unknown> {
  const r = await fetch(upstream, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}

function listen(answer: (body: unknown) => Promise<{ status: number; body: unknown }>, refused: () => number): Promise<Gate> {
  const server = createServer((req, res) => {
    let text = "";
    req.on("data", (c) => (text += c));
    req.on("end", async () => {
      const r = await answer(JSON.parse(text));
      res.writeHead(r.status, { "content-type": "application/json" });
      res.end(typeof r.body === "string" ? r.body : JSON.stringify(r.body));
    });
  });
  gates.push(server);
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, refused })));
}

const payload = (k: number) => concat(...Array.from({ length: 125 }, (_, j) => keccakString(`receipt-pool/test-payload/limits/${k}/${j}`)));

async function postMany(n: number): Promise<Bytes[]> {
  const who = testAddress("limited-poster");
  const out: Bytes[] = [];
  for (let k = 0; k < n; k++) {
    out.push(payload(k));
    await post(a, who, out[k]!);
  }
  await a.finalise();
  return out;
}

test("an operator that refuses each call past 25 a second (HTTP 200, -32007): a read from the start gets every payload", async () => {
  const want = await postMany(60);
  const [x, y] = [await likeBase(a.url, 25), await likeBase(a.url, 25)];
  const ops: [Operator, Operator] = [
    { name: "x", transport: httpTransport(x.url) },
    { name: "y", transport: httpTransport(y.url) },
  ];
  const s = await syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL });
  assert.equal(s.batches.length, 60);
  const missing = s.batches.filter((b) => b.payload === null).map((b) => b.index);
  assert.deepEqual(missing, [], `payloads missing for batches ${missing.join(" ")} (calls refused: ${x.refused()} + ${y.refused()})`);
  assert.deepEqual(s.batches.map((b) => toHex(b.payload!)), want.map(toHex));
});

test("an operator that refuses whole requests with HTTP 429 past a count over a few seconds: a read from the start gets every payload", async () => {
  const want = await postMany(100);
  const [x, y] = [await likePublicnode(a.url, 50, 3000), await likePublicnode(a.url, 50, 3000)];
  const ops: [Operator, Operator] = [
    { name: "x", transport: httpTransport(x.url) },
    { name: "y", transport: httpTransport(y.url) },
  ];
  const s = await syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL });
  assert.equal(s.batches.length, 100);
  const missing = s.batches.filter((b) => b.payload === null).map((b) => b.index);
  assert.deepEqual(missing, [], `payloads missing for batches ${missing.join(" ")} (requests refused: ${x.refused()} + ${y.refused()})`);
  assert.deepEqual(s.batches.map((b) => toHex(b.payload!)), want.map(toHex));
});

test("a payload call one operator fails is that operator giving nothing for that batch, by logs or by blocks: the other gives it", async () => {
  const want = await postMany(6);
  /** An operator that answers each call `fails` picks with an error of its own (no rate limit), the rest as the chain does. */
  const failing = (fails: (c: Call) => boolean) =>
    listen(
      async (body) => {
        const calls = (Array.isArray(body) ? body : [body]) as Call[];
        const answers = (await forward(a.url, calls)) as { id: unknown }[];
        const out = answers.map((r) => {
          const c = calls.find((q) => q.id === r.id)!;
          return fails(c) ? { jsonrpc: "2.0", id: r.id, error: { code: -32000, message: `${c.method} is down here` } } : r;
        });
        return { status: 200, body: Array.isArray(body) ? out : out[0] };
      },
      () => 0,
    );
  const cases: [string, (c: Call) => boolean, boolean][] = [
    ["by logs", (c) => c.method === "eth_getLogs", false],
    // A block with its transactions: the tag reads ask for blocks too, without them.
    ["by blocks", (c) => c.method === "eth_getBlockByNumber" && c.params[1] === true, true],
  ];
  for (const [what, fails, noLogs] of cases) {
    const x = await failing(fails);
    const ops: [Operator, Operator] = [
      { name: "x", transport: httpTransport(x.url), noLogs },
      { name: "y", transport: httpTransport(a.url), noLogs },
    ];
    const s = await syncStream(ops, { chainId: TEST_CHAIN_ID, stream: TEST_POOL });
    assert.deepEqual(s.batches.map((b) => toHex(b.payload!)), want.map(toHex), what);
  }
});
