// The paced transport: each call's own outcome, only rate-limited calls asked again and only within the request's
// time limit, at most so many calls a second per origin, batches split and answered in any order, a time limit that
// covers the pace wait and the whole answer, and a caller's stop that no catch turns into an operator's failure.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Pace, RpcError, Stopped, batch, batchSettled, checkSignal, httpTransport, pacedTransport, untilStopped, type Clock, type Post } from "../src/chain/rpc.ts";

/** A clock that moves only when nothing else can run: then straight to the next timer. */
function fakeClock() {
  let t = 0;
  const timers: { at: number; fire: () => void }[] = [];
  const clock: Clock = {
    now: () => t,
    sleep: (ms, signal) =>
      new Promise<void>((resolve, reject) => {
        if (signal.aborted) return reject(signal.reason);
        const timer = {
          at: t + ms,
          fire: () => {
            signal.removeEventListener("abort", onAbort);
            resolve();
          },
        };
        const onAbort = () => {
          const k = timers.indexOf(timer);
          if (k >= 0) timers.splice(k, 1);
          reject(signal.reason);
        };
        timers.push(timer);
        signal.addEventListener("abort", onAbort, { once: true });
      }),
  };
  async function run<T>(p: Promise<T>): Promise<T> {
    let settled = false;
    p.then(
      () => (settled = true),
      () => (settled = true),
    );
    while (!settled) {
      for (let k = 0; k < 10 && !settled; k++) await new Promise((r) => setImmediate(r));
      if (settled) break;
      if (timers.length === 0) throw new Error("stuck: nothing runs and nothing waits on the clock");
      timers.sort((x, y) => x.at - y.at);
      const next = timers.shift()!;
      t = Math.max(t, next.at);
      next.fire();
    }
    return p;
  }
  return { clock, run, now: () => t };
}

type Req = { jsonrpc: string; id: number; method: string; params: unknown[] };
const ok = (r: Req, result: unknown = `${r.method}:${String(r.params[0])}`) => ({ jsonrpc: "2.0", id: r.id, result });
const limited = (r: Req) => ({ jsonrpc: "2.0", id: r.id, error: { code: -32007, message: "25/second request limit reached" } });
const calls = (n: number) => Array.from({ length: n }, (_, k) => ({ method: "m", params: [k] }));
const results = (n: number) => Array.from({ length: n }, (_, k) => `m:${k}`);

/** A post that answers through `answer` and writes down when each request came and what it asked. */
function operator(clock: () => number, answer: (reqs: Req[], attempt: number) => unknown) {
  const seen: { at: number; ids: number[] }[] = [];
  const post: Post = async (body) => {
    const reqs = body as Req[];
    seen.push({ at: clock(), ids: reqs.map((r) => r.id) });
    const a = answer(reqs, seen.length - 1);
    if (a instanceof Error) throw a;
    return a;
  };
  return { post, seen };
}

const hang: Post = (_body, signal) => new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason), { once: true }));

test("each call has its own outcome; an answer outside the protocol fails the whole batch", async () => {
  const t = { send: async (body: unknown) => (body as Req[]).map((r) => (r.id === 1 ? limited(r) : ok(r))) };
  const got = await batchSettled(t, calls(3));
  assert.deepEqual(got.map((o) => o.ok), [true, false, true]);
  assert.equal((got[1] as { error: RpcError }).error.rateLimited, true);
  assert.equal((got[1] as { error: RpcError }).error.code, -32007);
  await assert.rejects(batch(t, calls(3)), /m: 25\/second/);
  const malformed = { send: async (body: unknown) => (body as Req[]).map((r) => (r.id === 1 ? { jsonrpc: "2.0", id: 1 } : ok(r))) };
  await assert.rejects(batchSettled(malformed, calls(3)), RpcError);
  const short = { send: async (body: unknown) => (body as Req[]).slice(1).map((r) => ok(r)) };
  await assert.rejects(batchSettled(short, calls(3)), /wrong shape/);
});

test("only the calls refused for the rate limit are asked again, after 1 s; the rest keep their answers", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs, attempt) => reqs.map((r) => (attempt === 0 && r.id % 3 === 0 ? limited(r) : ok(r))));
  const t = pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity });
  assert.deepEqual(await f.run(batch(t, calls(7))), results(7));
  assert.deepEqual(op.seen, [
    { at: 0, ids: [0, 1, 2, 3, 4, 5, 6] },
    { at: 1000, ids: [0, 3, 6] },
  ]);
});

test("a request refused whole (HTTP 429, or one rate-limit error for the batch) is asked again whole", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs, attempt) => (attempt === 0 ? new RpcError("HTTP 429", { code: 429 }) : attempt === 1 ? { jsonrpc: "2.0", id: null, error: { code: -32005, message: "rate limited" } } : reqs.map((r) => ok(r))));
  const t = pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity });
  assert.deepEqual(await f.run(batch(t, calls(4))), results(4));
  assert.deepEqual(op.seen.map((s) => s.at), [0, 1000, 3000]);
});

test("retries are bounded by count and never run past the request's time limit", async () => {
  const always = (reqs: Req[]) => reqs.map((r) => (r.id === 0 ? limited(r) : ok(r)));
  // Two retries at most: 1 s, then 2 s.
  let f = fakeClock();
  let op = operator(f.now, always);
  let got = await f.run(batchSettled(pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity }), calls(2)));
  assert.deepEqual(op.seen.map((s) => s.at), [0, 1000, 3000]);
  assert.equal(got[0]!.ok, false);
  assert.equal(got[1]!.ok, true);
  // A 2.5 s limit leaves room for the first retry only; the refusal is the call's outcome.
  f = fakeClock();
  op = operator(f.now, always);
  got = await f.run(batchSettled(pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity, timeoutMs: 2500 }), calls(2)));
  assert.deepEqual(op.seen.map((s) => s.at), [0, 1000]);
  assert.ok(f.now() < 2500);
  assert.equal((got[0] as { error: RpcError }).error.rateLimited, true);
  // A retry that hangs ends at the limit, with the refusal kept and the answered calls kept.
  f = fakeClock();
  let n = 0;
  const once: Post = async (body, signal) => (n++ === 0 ? always(body as Req[]) : hang(body, signal));
  got = await f.run(batchSettled(pacedTransport(once, { clock: f.clock, callsPerSecond: Infinity, timeoutMs: 4000 }), calls(2)));
  assert.equal(f.now(), 4000);
  assert.deepEqual(got.map((o) => o.ok), [false, true]);
});

test("any other failure is not asked again: an error answer is the call's, a failed request fails the send", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs) => reqs.map((r) => (r.id === 1 ? { jsonrpc: "2.0", id: 1, error: { code: -32000, message: "header not found" } } : ok(r))));
  const got = await f.run(batchSettled(pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity }), calls(2)));
  assert.equal(op.seen.length, 1);
  assert.equal((got[1] as { error: RpcError }).error.rateLimited, false);
  // Only an error the operator gave for the call itself says the call was answered (a send then known not taken).
  assert.equal((got[1] as { error: RpcError }).error.answered, true);
  const down = operator(f.now, () => new TypeError("fetch failed"));
  await assert.rejects(f.run(batch(pacedTransport(down.post, { clock: f.clock, callsPerSecond: Infinity }), calls(2))), (e) => e instanceof RpcError && /fetch failed/.test(e.message) && !e.answered);
  assert.equal(down.seen.length, 1);
  const http = operator(f.now, () => new RpcError("HTTP 503"));
  await assert.rejects(f.run(batch(pacedTransport(http.post, { clock: f.clock, callsPerSecond: Infinity }), calls(2))), (e) => e instanceof RpcError && /HTTP 503/.test(e.message) && !e.answered);
  assert.equal(http.seen.length, 1);
  const busy = operator(f.now, (reqs) => reqs.map(limited));
  const refused = await f.run(batchSettled(pacedTransport(busy.post, { clock: f.clock, callsPerSecond: Infinity, retries: 0 }), calls(1)));
  assert.deepEqual([(refused[0] as { error: RpcError }).error.rateLimited, (refused[0] as { error: RpcError }).error.answered], [true, false]);
  assert.equal(new RpcError("x", { code: -32007, answered: true }).answered, false);
});

test("untilStopped and checkSignal: the signal's Stopped at once, whatever the work then does", async () => {
  assert.equal(await untilStopped(Promise.resolve(1), undefined), 1);
  const ctl = new AbortController();
  assert.equal(await untilStopped(Promise.resolve(2), ctl.signal), 2);
  await assert.rejects(untilStopped(Promise.reject(new Error("own")), ctl.signal), /own/);
  checkSignal(ctl.signal);
  const cut = new Stopped("cut");
  const never = untilStopped(new Promise(() => {}), ctl.signal);
  ctl.abort(cut);
  await assert.rejects(never, (e) => e === cut);
  assert.throws(() => checkSignal(ctl.signal), (e) => e === cut);
  await assert.rejects(untilStopped(Promise.resolve(3), ctl.signal), (e) => e === cut);
  // Work that ends after the stop is not taken: its value or its own error gives way to the stop.
  const late = new AbortController();
  let finish!: (v: number) => void;
  const p = untilStopped(new Promise<number>((r) => (finish = r)), late.signal);
  late.abort();
  finish(4);
  await assert.rejects(p, (e) => e instanceof Stopped);
});

test("a batch larger than callsPerBatch goes as several requests, each answered in any order, results in call order", async () => {
  const f = fakeClock();
  // Each part answered reversed; the first part's calls refused once and answered on the retry, again reversed.
  const op = operator(f.now, (reqs, attempt) => reqs.map((r) => (attempt === 0 && r.id === 0 ? limited(r) : ok(r))).reverse());
  const t = pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity, callsPerBatch: 4 });
  assert.deepEqual(await f.run(batch(t, calls(10))), results(10));
  assert.deepEqual(op.seen.map((s) => s.ids.length), [4, 1, 4, 2]);
  // Receipts are paired with their hashes by position: an answer is never moved to another call.
  const receipts = await f.run(batch(t, Array.from({ length: 9 }, (_, k) => ({ method: "eth_getTransactionReceipt", params: [`0x${k}`] }))));
  assert.deepEqual(receipts, Array.from({ length: 9 }, (_, k) => `eth_getTransactionReceipt:0x${k}`));
  // A part whose answer repeats an id or names one of another part fails the whole send.
  const wrong = operator(f.now, (reqs) => reqs.map((r, k) => ok({ ...r, id: k === 0 ? reqs[1]!.id : r.id })));
  await assert.rejects(f.run(batch(pacedTransport(wrong.post, { clock: f.clock, callsPerSecond: Infinity, callsPerBatch: 4 }), calls(10))), /bad envelope/);
});

test("at most callsPerSecond calls in any second, shared by every transport given the same pace; sends count but never wait", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs) => reqs.map((r) => ok(r)));
  const pace = new Pace(10, f.clock);
  const reads = pacedTransport(op.post, { pace, callsPerBatch: 10 });
  const other = pacedTransport(op.post, { pace, callsPerBatch: 10 });
  await f.run(Promise.all([batch(reads, calls(15)), batch(other, calls(8))]));
  // 15 + 8 calls at 10 a second: three seconds' worth, never more than 10 inside one second.
  for (const s of op.seen) {
    const inSecond = op.seen.filter((x) => x.at > s.at - 1000 && x.at <= s.at).reduce((n, x) => n + x.ids.length, 0);
    assert.ok(inSecond <= 10, `${inSecond} calls in the second to ${s.at}`);
  }
  assert.ok(f.now() >= 2000);
  // A send passes a full pace at once, and the reads after it wait for it.
  const at = f.now();
  const sends = pacedTransport(op.post, { pace, passPace: true });
  op.seen.length = 0;
  await f.run(batch(sends, calls(1)));
  assert.equal(op.seen[0]!.at, at);
  await f.run(batch(reads, calls(10)));
  assert.ok(op.seen[1]!.at >= at + 1000);
});

test("a request's time limit counts its pace wait: a read waiting for the pace past its limit fails at the limit", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs) => reqs.map((r) => ok(r)));
  const pace = new Pace(5, f.clock);
  const t = pacedTransport(op.post, { pace, timeoutMs: 500 });
  await f.run(batch(t, calls(5)));
  const start = f.now();
  await assert.rejects(f.run(batch(t, calls(5))), /no answer within 500 ms/);
  assert.equal(f.now() - start, 500);
  assert.equal(op.seen.length, 1);
});

// Its own deadline: a stop that goes unnoticed leaves a post waiting on a signal that will never fire again.
test("a caller's stop ends the request at any stage as Stopped, the caller's own reason when it is one", { timeout: 10_000 }, async () => {
  class Cut extends Stopped {}
  for (const stage of ["pace", "request", "backoff"] as const) {
    const f = fakeClock();
    const ctl = new AbortController();
    const reason = new Cut("cut");
    const post: Post = async (body, signal) => {
      if (stage === "request") {
        queueMicrotask(() => ctl.abort(reason));
        return hang(body, signal);
      }
      if (stage === "backoff") {
        f.clock.sleep(500, new AbortController().signal).then(() => ctl.abort(reason));
        return (body as Req[]).map((r) => limited(r));
      }
      return (body as Req[]).map((r) => ok(r));
    };
    const pace = new Pace(1, f.clock);
    const t = pacedTransport(post, { pace });
    if (stage === "pace") {
      await f.run(batch(t, calls(1)));
      f.clock.sleep(300, new AbortController().signal).then(() => ctl.abort(reason));
    }
    const e = await f.run(batch(t, calls(1), ctl.signal)).then(
      () => null,
      (x: unknown) => x,
    );
    assert.equal(e, reason, stage);
  }
  // Any other reason is a Stopped too, never an RpcError.
  const ctl = new AbortController();
  ctl.abort(new Error("bye"));
  await assert.rejects(batch(pacedTransport(hang), calls(1), ctl.signal), (e) => e instanceof Stopped && !(e instanceof RpcError));
});

test("over HTTP the time limit covers the whole answer: a server silent before its headers, and one that never ends its body", async () => {
  const server = createServer((req, res) => {
    if (req.url === "/body") {
      res.writeHead(200, { "content-type": "application/json" });
      res.write('[{"jsonrpc":"2.0","id":0,');
    }
    // Otherwise nothing at all: no headers, no body.
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    for (const path of ["/headers", "/body"]) {
      const start = performance.now();
      await assert.rejects(batch(httpTransport(base + path, { timeoutMs: 300 }), calls(1)), (e) => e instanceof RpcError && /no answer within 300 ms/.test(e.message), path);
      const took = performance.now() - start;
      assert.ok(took >= 290 && took < 2000, `${path}: ${took} ms`);
    }
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("an answer naming one call twice fails the whole batch, though it has one answer per call in number", async () => {
  const t = { send: async (body: unknown) => (body as Req[]).map((r) => ok(r.id === 2 ? { ...r, id: 0 } : r)) };
  await assert.rejects(batchSettled(t, calls(3)), /bad envelope/);
});

test("the pace's second: a full one frees exactly a second on, in one wait; a request over the budget goes alone; the budget is filled exactly", async () => {
  const f = fakeClock();
  const slept: number[] = [];
  const clock: Clock = { now: f.clock.now, sleep: (ms, signal) => (slept.push(ms), f.clock.sleep(ms, signal)) };
  const op = operator(f.now, (reqs) => reqs.map((r) => ok(r)));
  const t = pacedTransport(op.post, { pace: new Pace(5, clock), timeoutMs: 5000 });
  await f.run(batch(t, calls(2)));
  await f.run(batch(t, calls(3)));
  await f.run(batch(t, calls(1)));
  assert.deepEqual(op.seen.map((s) => s.at), [0, 0, 1000], "2 + 3 fill a budget of 5 at once; the next call waits for the first second to pass");
  assert.deepEqual(slept.filter((ms) => ms !== 5000), [1000], "one wait, for the time the second frees");
  // Idle again, a request of 8 calls against a budget of 5 goes at once rather than never.
  const g = fakeClock();
  const big = operator(g.now, (reqs) => reqs.map((r) => ok(r)));
  assert.deepEqual(await g.run(batch(pacedTransport(big.post, { pace: new Pace(5, g.clock), timeoutMs: 500 }), calls(8))), results(8));
  assert.deepEqual(big.seen.map((s) => s.at), [0]);
});

test("sends count in the pace and never wait for it; reads wait behind them", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs) => reqs.map((r) => ok(r)));
  const pace = new Pace(5, f.clock);
  const reads = pacedTransport(op.post, { pace });
  const sends = pacedTransport(op.post, { pace, passPace: true });
  await f.run(batch(reads, calls(5)));
  await f.run(batch(sends, calls(1)));
  assert.deepEqual(op.seen.map((s) => s.at), [0, 0], "a send passes a full pace at once");
  const g = fakeClock();
  const op2 = operator(g.now, (reqs) => reqs.map((r) => ok(r)));
  const pace2 = new Pace(5, g.clock);
  await g.run(batch(pacedTransport(op2.post, { pace: pace2, passPace: true }), calls(5)));
  await g.run(batch(pacedTransport(op2.post, { pace: pace2 }), calls(1)));
  assert.deepEqual(op2.seen.map((s) => s.at), [0, 1000], "a read waits for the second the sends filled");
});

test("a request refused for the rate with no code is asked again like any other", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs, attempt) => (attempt === 0 ? new RpcError("too many requests", { rateLimited: true }) : reqs.map((r) => ok(r))));
  assert.deepEqual(await f.run(batch(pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity }), calls(2))), results(2));
  assert.deepEqual(op.seen.map((s) => s.at), [0, 1000]);
});

test("a send whose signal has already aborted asks nothing and ends as Stopped", { timeout: 10_000 }, async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs) => reqs.map((r) => ok(r)));
  const ctl = new AbortController();
  ctl.abort(new Stopped("gone"));
  await assert.rejects(f.run(batch(pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity }), calls(1), ctl.signal)), Stopped);
  assert.equal(op.seen.length, 0);
});

test("by default a batch goes 20 calls to a request", async () => {
  const f = fakeClock();
  const op = operator(f.now, (reqs) => reqs.map((r) => ok(r)));
  assert.deepEqual(await f.run(batch(pacedTransport(op.post, { clock: f.clock, callsPerSecond: Infinity }), calls(45))), results(45));
  assert.deepEqual(op.seen.map((s) => s.ids.length), [20, 20, 5]);
});

test("over HTTP a 429 is a refusal for the rate limit, asked again", async () => {
  let n = 0;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      if (n++ === 0) {
        res.writeHead(429);
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify((JSON.parse(body) as Req[]).map((r) => ok(r))));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    assert.deepEqual(await batch(httpTransport(url, { timeoutMs: 5000 }), calls(2)), results(2));
    assert.equal(n, 2);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
