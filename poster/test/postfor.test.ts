import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { decodeFunctionData, parseAbi, parseTransaction, recoverTransactionAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { chunkAddress, fromHex, keccakString, recoverPost, toHex } from "../../src/index.ts";
import { RpcChain, type ChainConfig } from "../src/chain.ts";

type Hex = `0x${string}`;
// Test keys from public labels. Nothing is sent: signing is local.
const key = (label: string) => toHex(keccakString(`receipt-pool poster test: ${label}`)) as Hex;
const POSTER = [key("poster 0"), key("poster 1")];
const GAS = [key("gas 0"), key("gas 1")];
const CFG: ChainConfig = {
  chainId: 31337n,
  stream: `0x${"22".repeat(20)}`,
  operators: [
    { name: "a", url: "http://127.0.0.1:9" },
    { name: "b", url: "http://127.0.0.1:9" },
  ],
  sendUrl: "http://127.0.0.1:9",
};
const POST_FOR = parseAbi(["function postFor(bytes payload, address poster, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs)"]);
const FEES = { gas: 250_000n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n };

test("a batch is postFor of the poster key's Post signature, sent and paid by its own gas key; a cancel is the gas key's to itself", async () => {
  const chain = new RpcChain(CFG, { poster: POSTER, gas: GAS });
  assert.deepEqual(chain.addresses, POSTER.map((k) => privateKeyToAccount(k).address.toLowerCase()));
  const payload = new Uint8Array(4000).fill(7);
  const root = chunkAddress(payload);
  const [deadline, seq] = [1_800_000_600n, 41];
  const sig = await chain.signPost(1, root, deadline, seq);
  const recovered = recoverPost({ chainId: CFG.chainId, pool: fromHex(CFG.stream, 20) }, { root, deadline, seq: BigInt(seq) }, sig);
  assert.equal(toHex(recovered!), chain.addresses[1], "Post is signed by poster key 1, in the stream's domain");
  const signed = await chain.signPostFor(1, 9, { payload, seq, deadline, sig }, FEES);
  const tx = parseTransaction(signed.raw);
  assert.equal(tx.to, CFG.stream);
  assert.equal(tx.nonce, 9);
  assert.equal(tx.value, undefined);
  assert.equal((await recoverTransactionAddress({ serializedTransaction: signed.raw as never })).toLowerCase(), privateKeyToAccount(GAS[1]!).address.toLowerCase(), "sent by gas key 1");
  const call = decodeFunctionData({ abi: POST_FOR, data: tx.data! });
  assert.equal(call.functionName, "postFor");
  const [p, poster, d, s, r, vs] = call.args;
  assert.equal(p, toHex(payload));
  assert.equal(poster.toLowerCase(), chain.addresses[1]);
  assert.equal(d, Number(deadline));
  assert.equal(s, seq);
  assert.equal(r + vs.slice(2), toHex(sig));
  const cancel = parseTransaction((await chain.signCancel(1, 9, { ...FEES, gas: 21_000n })).raw);
  assert.equal(cancel.to?.toLowerCase(), privateKeyToAccount(GAS[1]!).address.toLowerCase());
  assert.equal(cancel.nonce, 9);
  assert.equal(cancel.data, undefined);
});

test("the send operator's answers: each txpool method on its own shows a pool unless null or unknown; a simulation is a pass, a named refusal, a revert, or no answer", async () => {
  let answer: unknown = null;
  /** A pool method's own answer, over `answer`. */
  const pools = new Map<string, unknown>();
  let asked: { method: string; params: unknown[] } | null = null;
  const methods: string[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const all = JSON.parse(body) as { method: string; params: unknown[] }[];
      asked = all[0]!;
      methods.push(...all.map((m) => m.method));
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify([{ jsonrpc: "2.0", id: 0, ...((pools.get(asked.method) ?? answer) as object) }]));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  try {
    const a = server.address();
    const url = `http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`;
    const chain = new RpcChain({ ...CFG, sendUrl: url }, { poster: POSTER, gas: GAS });
    const open = new RpcChain({ ...CFG, sendUrl: url, sendPrivate: true }, { poster: POSTER, gas: GAS });
    const ALL = ["txpool_status", "txpool_content", "txpool_inspect"];
    const unknown = { error: { code: -32601, message: "the method does not exist" } };
    answer = { result: { pending: "0x0", queued: "0x0" } };
    await assert.rejects(chain.checkSendOperator(), /answers txpool_status, so it shows its pool/);
    methods.length = 0;
    await open.checkSendOperator();
    assert.deepEqual(methods, ALL, "a node of our own is asked too, every answer accepted");
    for (const quiet of [{ result: null }, unknown]) {
      answer = quiet;
      methods.length = 0;
      await chain.checkSendOperator();
      assert.deepEqual(methods, ALL, "each asked, one request apiece");
    }
    // A rate limit given as an error in a good answer is no answer to the question, by each of its codes.
    for (const code of [-32005, -32007, 429]) {
      answer = { error: { code, message: "too many requests" } };
      await assert.rejects(chain.checkSendOperator(), (e: { rateLimited?: boolean }) => e.rateLimited === true, String(code));
      await open.checkSendOperator();
    }
    // Any one of them alone shows the pool, even an empty one, whatever the other two say.
    for (const m of ALL) {
      for (const rest of [unknown, { result: null }]) {
        answer = rest;
        pools.clear();
        pools.set(m, { result: m === "txpool_status" ? { pending: "0x0", queued: "0x0" } : { pending: {}, queued: {} } });
        await assert.rejects(chain.checkSendOperator(), new RegExp(`answers ${m}, so it shows its pool`));
        await open.checkSendOperator();
      }
    }
    pools.clear();
    const call = { payload: new Uint8Array(4000), seq: 0, deadline: 1n, sig: new Uint8Array(64) };
    const at = { number: 1n, hash: new Uint8Array(32) };
    const sim = () => chain.simulate(0, call, at, 250_000n);
    answer = { result: "0x" };
    assert.equal(await sim(), null);
    assert.equal(asked!.method, "eth_call");
    assert.deepEqual(asked!.params[1], { blockHash: toHex(at.hash), requireCanonical: true }, "at the agreed block, and only while it is canonical");
    const badSeq = toHex(keccakString("BadSeq()").slice(0, 4));
    answer = { error: { code: 3, message: "execution reverted", data: badSeq } };
    assert.equal(await sim(), "BadSeq");
    answer = { error: { code: 3, message: "execution reverted", data: "0x12345678" } };
    assert.equal(await sim(), "reverted 0x12345678");
    answer = { error: { code: 3, message: "execution failed" } };
    assert.equal(await sim(), "reverted", "code 3 is a revert whatever the words");
    answer = { error: { code: -32000, message: "execution reverted" } };
    assert.equal(await sim(), "reverted", "and so are those words");
    for (const none of [{ error: { code: -32000, message: "intrinsic gas too high" } }, { result: null }, {}]) {
      answer = none;
      await assert.rejects(sim(), /eth_call/, "no answer is never a pass");
    }
  } finally {
    server.close();
  }
});

/** A local JSON-RPC operator: answers each method from `answers` (an object to spread into the reply), records each call. */
/** An answer by method: the same for every call, or one per call's params. */
type Answer = object | ((params: unknown[]) => object);

async function operator(answers: Map<string, Answer>) {
  const calls: { method: string; params: unknown[] }[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const all = JSON.parse(body) as { id: number; method: string; params: unknown[] }[];
      calls.push(...all.map((m) => ({ method: m.method, params: m.params })));
      res.setHeader("content-type", "application/json");
      const answer = (m: { method: string; params: unknown[] }) => {
        const a = answers.get(m.method) ?? { error: { code: -32601, message: "no such method" } };
        return typeof a === "function" ? a(m.params) : a;
      };
      res.end(JSON.stringify(all.map((m) => ({ jsonrpc: "2.0", id: m.id, ...answer(m) }))));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const a = server.address();
  return { url: `http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`, calls, answers, close: () => server.close() };
}

test("a gas key's nonce at a block is asked of both reading operators at that block's hash, and the lower is taken; no answer from either is no nonce", async () => {
  const a = await operator(new Map());
  const b = await operator(new Map());
  const send = await operator(new Map([["eth_getTransactionCount", { result: "0x9" }]]));
  try {
    const chain = new RpcChain({ ...CFG, operators: [{ name: "a", url: a.url }, { name: "b", url: b.url }], sendUrl: send.url }, { poster: POSTER, gas: GAS });
    const at = { number: 7n, hash: new Uint8Array(32).fill(3) };
    const gas1 = privateKeyToAccount(GAS[1]!).address;
    for (const [x, y] of [["0x5", "0x3"], ["0x3", "0x5"], ["0x4", "0x4"]] as const) {
      a.answers.set("eth_getTransactionCount", { result: x });
      b.answers.set("eth_getTransactionCount", { result: y });
      assert.equal(await chain.nonce(1, at), Math.min(Number(x), Number(y)), "too high would hide a pending post: the lower is taken");
    }
    for (const op of [a, b]) assert.deepEqual(op.calls.at(-1), { method: "eth_getTransactionCount", params: [gas1, { blockHash: toHex(at.hash) }] });
    assert.equal(send.calls.length, 0, "the send operator is not asked for a block's nonce");
    // One operator gives no answer, or a bad one: the lower cannot be known, so there is no nonce (the tick's upkeep
    // fails; the cancels at the margin went out before it, from the journal and the clock).
    for (const bad of [{ error: { code: -32000, message: "header not found" } }, { result: "0x" }, {}]) {
      for (const [good, off] of [[a, b], [b, a]] as const) {
        good.answers.set("eth_getTransactionCount", { result: "0x1" });
        off.answers.set("eth_getTransactionCount", bad);
        await assert.rejects(chain.nonce(1, at));
      }
    }
    assert.equal(await chain.nonce(1, "pending"), 9, "pending: the node we send to, which holds our transactions");
    assert.deepEqual(send.calls.at(-1), { method: "eth_getTransactionCount", params: [gas1, "pending"] });
    assert.equal(await chain.nonce(1, "latest"), 9, "latest: that node too, without what it holds");
    assert.deepEqual(send.calls.at(-1), { method: "eth_getTransactionCount", params: [gas1, "latest"] });
  } finally {
    for (const op of [a, b, send]) op.close();
  }
});

test("a receipt for any of a batch's transactions from either reading operator makes it mined; one silent while the other shows none is no verdict", async () => {
  const a = await operator(new Map());
  const b = await operator(new Map());
  const send = await operator(new Map());
  try {
    const chain = new RpcChain({ ...CFG, operators: [{ name: "a", url: a.url }, { name: "b", url: b.url }], sendUrl: send.url }, { poster: POSTER, gas: GAS });
    const hashes = [`0x${"01".repeat(32)}`, `0x${"02".repeat(32)}`] as Hex[];
    const receipt = { result: { status: "0x0", blockNumber: "0x7" } };
    const none = { result: null };
    const silent = { error: { code: -32000, message: "unavailable" } };
    /** A receipt for the second transaction alone. */
    const second = (params: unknown[]) => (params[0] === hashes[1] ? receipt : none);
    /**
     * The second hash's call failed, the first's answered none: the batch's answer fails whole, never reads as "none
     * for the second" (a mined batch read as not mined could be taken apart).
     */
    const oneSilent = (params: unknown[]) => (params[0] === hashes[1] ? silent : none);
    const cases: [Answer, Answer, boolean | "throws"][] = [
      [none, none, false],
      [receipt, none, true],
      [none, receipt, true],
      [second, none, true],
      [none, second, true],
      [receipt, silent, true],
      [silent, receipt, true],
      [none, silent, "throws"],
      [silent, none, "throws"],
      [silent, silent, "throws"],
      [oneSilent, none, "throws"],
      [none, oneSilent, "throws"],
      [oneSilent, receipt, true],
      [oneSilent, oneSilent, "throws"],
    ];
    for (const [x, y, want] of cases) {
      a.answers.set("eth_getTransactionReceipt", x);
      b.answers.set("eth_getTransactionReceipt", y);
      if (want === "throws") await assert.rejects(chain.mined(hashes), JSON.stringify([x, y]));
      else assert.equal(await chain.mined(hashes), want, JSON.stringify([x, y]));
    }
    for (const op of [a, b]) assert.deepEqual(op.calls.slice(-2), hashes.map((h) => ({ method: "eth_getTransactionReceipt", params: [h] })), "every hash, of both");
    assert.equal(send.calls.length, 0);
  } finally {
    for (const op of [a, b, send]) op.close();
  }
});

// The two receipt reads fail in opposite directions. `mined` keeps a dead batch whole (public): a wrong "mined" only
// costs taking apart, so either operator's receipt is enough. `landedOwn` frees a key at an unsafe block: a wrong
// "landed" (one operator on a branch a reorg drops, against the other's refusal or silence) lets the next post be mined
// where the batch no longer is, refused BadSeq. So it takes both operators' status 1 for the same post, and anything
// else waits for the safe block; no answer from either is a failed read, reported by the tick, that frees nothing.
test("our own post landed its batch only when both reading operators hold a receipt with status 1 for the same post; anything else waits, no answer throws", async () => {
  const a = await operator(new Map());
  const b = await operator(new Map());
  const send = await operator(new Map());
  try {
    const chain = new RpcChain({ ...CFG, operators: [{ name: "a", url: a.url }, { name: "b", url: b.url }], sendUrl: send.url }, { poster: POSTER, gas: GAS });
    const hashes = [`0x${"01".repeat(32)}`, `0x${"02".repeat(32)}`] as Hex[];
    const landed = { result: { status: "0x1", blockNumber: "0x7" } };
    const refused = { result: { status: "0x0", blockNumber: "0x7" } };
    const none = { result: null };
    const silent = { error: { code: -32000, message: "unavailable" } };
    /** Landed for one of the two posts only, none for the other. */
    const onlyPost = (k: number) => (params: unknown[]) => (params[0] === hashes[k] ? landed : none);
    const cases: [Answer, Answer, boolean | "throws"][] = [
      [landed, landed, true],
      [onlyPost(1), onlyPost(1), true],
      [none, none, false],
      [refused, refused, false],
      [landed, none, false],
      [none, landed, false],
      [refused, landed, false],
      [landed, refused, false],
      [onlyPost(0), onlyPost(1), false],
      [landed, silent, "throws"],
      [silent, landed, "throws"],
      [refused, silent, "throws"],
      [silent, none, "throws"],
      [silent, silent, "throws"],
      // One call of a batch failed: the whole answer fails, never "none" for that post.
      [(p: unknown[]) => (p[0] === hashes[0] ? silent : landed), landed, "throws"],
      [landed, (p: unknown[]) => (p[0] === hashes[1] ? silent : landed), "throws"],
    ];
    for (const [i, [x, y, want]] of cases.entries()) {
      a.answers.set("eth_getTransactionReceipt", x);
      b.answers.set("eth_getTransactionReceipt", y);
      if (want === "throws") await assert.rejects(chain.landedOwn(hashes), `case ${i}`);
      else assert.equal(await chain.landedOwn(hashes), want, `case ${i}`);
    }
    for (const op of [a, b]) assert.deepEqual(op.calls.slice(-2), hashes.map((h) => ({ method: "eth_getTransactionReceipt", params: [h] })), "every hash, of both");
    assert.equal(send.calls.length, 0);
  } finally {
    for (const op of [a, b, send]) op.close();
  }
});

// The clock's step stops sending a key's cancels at the first answer that is not null: an operator's word for a
// transaction it already holds must come back null, or a pooled cancel would stop every lower one.
test("a broadcast is null when the send operator takes it or already holds it; any other answer comes back as said, \"nonce too low\" included", async () => {
  const send = await operator(new Map());
  try {
    const chain = new RpcChain({ ...CFG, sendUrl: send.url }, { poster: POSTER, gas: GAS });
    const raw = `0x02${"ab".repeat(40)}` as Hex;
    const refused = (message: string) => ({ error: { code: -32000, message } });
    const cases: [object, RegExp | null][] = [
      [{ result: `0x${"cd".repeat(32)}` }, null],
      [refused("already known"), null],
      [refused("ALREADY KNOWN"), null],
      [refused("known transaction: 0x1234"), null],
      [refused("nonce too low: next nonce 5, tx nonce 3"), /nonce too low/],
      [refused("replacement transaction underpriced"), /underpriced/],
      [refused("transaction pool is full"), /pool is full/],
      [{}, /no result/],
    ];
    for (const [answer, want] of cases) {
      send.answers.set("eth_sendRawTransaction", answer);
      const got = await chain.broadcast(raw);
      if (want === null) assert.equal(got, null, JSON.stringify(answer));
      else assert.match(got ?? "null", want, JSON.stringify(answer));
    }
    // A public Base Sepolia send operator's own words, as a test-network run recorded them: a duplicate, an
    // underpriced replacement, a spent nonce. Every word but the first comes back as said, after the method's name.
    const recorded: [string, string | null][] = [
      ["already known", null],
      ["replacement transaction underpriced", "eth_sendRawTransaction: replacement transaction underpriced"],
      ["nonce too low: next nonce 17, tx nonce 16", "eth_sendRawTransaction: nonce too low: next nonce 17, tx nonce 16"],
    ];
    for (const [message, want] of recorded) {
      send.answers.set("eth_sendRawTransaction", refused(message));
      assert.equal(await chain.broadcast(raw), want, message);
    }
    assert.deepEqual(send.calls.at(-1), { method: "eth_sendRawTransaction", params: [raw] });
  } finally {
    send.close();
  }
});

test("pacing per origin: an operator's own calls a second take the place of rpc's; the send operator's calls count in its origin's pace and never wait", async () => {
  const at = { number: 7n, hash: new Uint8Array(32).fill(3) };
  const times = { a: [] as number[], b: [] as number[], send: [] as number[] };
  const counting = (x: number[], result: string) => () => (x.push(performance.now()), { result });
  const a = await operator(new Map<string, Answer>([["eth_getTransactionCount", counting(times.a, "0x1")], ["eth_sendRawTransaction", counting(times.send, `0x${"00".repeat(32)}`)]]));
  const b = await operator(new Map<string, Answer>([["eth_getTransactionCount", counting(times.b, "0x1")]]));
  try {
    const cfg: ChainConfig = { ...CFG, operators: [{ name: "a", url: a.url, callsPerSecond: 2 }, { name: "b", url: b.url }], sendUrl: a.url, rpc: { callsPerSecond: 1000 } };
    const chain = new RpcChain(cfg, { poster: POSTER, gas: GAS });
    for (let k = 0; k < 4; k++) assert.equal(await chain.nonce(1, at), 1);
    assert.ok(times.a[2]! - times.a[0]! >= 950, `a's third call waits for a second after its first: ${times.a.map((t) => Math.round(t - times.a[0]!))}`);
    assert.ok(times.a[1]! - times.a[0]! < 300 && times.a[3]! - times.a[2]! < 300, "two a second");
    assert.ok(times.b[1]! - times.b[0]! < 300, "b keeps rpc's pace");
    // a's second is full: a transaction to its origin goes at once all the same.
    const raw = (await chain.signCancel(0, 0, { ...FEES, gas: 21_000n })).raw;
    const sent = performance.now();
    assert.equal(await chain.broadcast(raw), null);
    assert.ok(times.send[0]! - sent < 300, `a send never waits for the pace: ${Math.round(times.send[0]! - sent)} ms`);
    const keys = { poster: POSTER, gas: GAS };
    const op = (o: object) => ({ ...CFG, operators: [{ name: "a", url: a.url, ...o }, { name: "b", url: b.url }] }) as ChainConfig;
    assert.throws(() => new RpcChain(op({ callsPerSecond: 0 }), keys), /operator a: callsPerSecond/);
    assert.throws(() => new RpcChain(op({ callsPerSecond: 2, callsPerBatch: 3 }), keys), /operator a: callsPerBatch/);
    assert.throws(() => new RpcChain({ ...CFG, rpc: { callsPerSecond: -1 } }, keys), /rpc.callsPerSecond/);
  } finally {
    a.close();
    b.close();
  }
});

/** An operator a test tells how to treat every request: hang, drop the connection, or answer with a status and a body. */
async function awkward() {
  const state: { how: "hang" | "drop" | { status: number; body: (ids: number[]) => string } } = { how: "hang" };
  let asked = 0;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      asked++;
      const how = state.how;
      if (how === "hang") return;
      if (how === "drop") return void req.socket.destroy();
      res.statusCode = how.status;
      res.setHeader("content-type", "application/json");
      res.end(how.body((JSON.parse(body) as { id: number }[]).map((m) => m.id)));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const a = server.address();
  return { url: `http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`, state, asked: () => asked, close: () => (server.closeAllConnections(), server.close()) };
}

test("a broadcast that got no answer says so, whatever the reason; what the operator answered itself never does", async () => {
  const send = await awkward();
  try {
    const chain = new RpcChain({ ...CFG, sendUrl: send.url, rpc: { sendTimeoutMs: 300 } }, { poster: POSTER, gas: GAS });
    const raw = `0x02${"ab".repeat(40)}` as Hex;
    const each = (f: (id: number) => object) => (ids: number[]) => JSON.stringify(ids.map((id) => ({ jsonrpc: "2.0", id, ...f(id) })));
    const silent: [string, typeof send.state.how][] = [
      ["no answer inside the time limit", "hang"],
      ["the connection lost", "drop"],
      ["refused for the rate limit, by status", { status: 429, body: () => "slow down" }],
      ["refused for the rate limit, by code", { status: 200, body: each(() => ({ error: { code: -32005, message: "rate limit exceeded" } })) }],
      ["an error of the server's", { status: 503, body: () => "upstream unavailable" }],
      ["an answer that is not JSON", { status: 200, body: () => "<html>" }],
      ["an answer with neither a result nor an error", { status: 200, body: each(() => ({})) }],
    ];
    for (const [what, how] of silent) {
      send.state.how = how;
      const began = performance.now();
      const got = await chain.broadcast(raw);
      assert.match(got ?? "null", /^no answer: /, `${what}: ${got}`);
      assert.ok(performance.now() - began < 1_500, `${what}: inside the send's time limit`);
    }
    // Its own answers come back in its words, and a duplicate is a yes: none of them is "no answer".
    const answered: [object, string | null][] = [
      [{ result: `0x${"cd".repeat(32)}` }, null],
      [{ error: { code: -32000, message: "already known" } }, null],
      [{ error: { code: -32000, message: "nonce too low: next nonce 17, tx nonce 16" } }, "eth_sendRawTransaction: nonce too low: next nonce 17, tx nonce 16"],
      [{ error: { code: -32000, message: "replacement transaction underpriced" } }, "eth_sendRawTransaction: replacement transaction underpriced"],
    ];
    for (const [answer, want] of answered) {
      send.state.how = { status: 200, body: each(() => answer) };
      assert.equal(await chain.broadcast(raw), want);
    }
  } finally {
    send.close();
  }
});

test("a signal ends every question to an operator at once, and what it ends with is the stop, never an answer", async () => {
  const op = await awkward();
  try {
    // Time limits far longer than the test, and no pace to wait for: only the signal ends these.
    const cfg: ChainConfig = { ...CFG, operators: [{ name: "a", url: op.url }, { name: "b", url: op.url }], sendUrl: op.url, rpc: { callsPerSecond: 1_000, readTimeoutMs: 60_000, sendTimeoutMs: 60_000 } };
    const chain = new RpcChain(cfg, { poster: POSTER, gas: GAS });
    const at = { number: 5n, hash: fromHex(`0x${"0b".repeat(32)}`, 32), time: 1_000n };
    const raw = `0x02${"ab".repeat(40)}` as Hex;
    const call = { payload: new Uint8Array(4000), seq: 0, deadline: 2_000n, sig: new Uint8Array(64) };
    const hashes = [`0x${"0c".repeat(32)}` as Hex];
    const questions: [string, (s: AbortSignal) => Promise<unknown>][] = [
      ["baseFee", (s) => chain.baseFee(s)],
      ["nonce, pending", (s) => chain.nonce(0, "pending", s)],
      ["nonce at a block", (s) => chain.nonce(0, at, s)],
      ["posters", (s) => chain.posters("latest", chain.addresses, [], null, { signal: s })],
      ["simulate", (s) => chain.simulate(0, call, at, 250_000n, s)],
      ["broadcast", (s) => chain.broadcast(raw, s)],
      ["mined", (s) => chain.mined(hashes, s)],
      ["landedOwn", (s) => chain.landedOwn(hashes, s)],
      ["checkSendOperator", (s) => chain.checkSendOperator(s)],
    ];
    for (const [what, ask] of questions) {
      const before = op.asked();
      const ctl = new AbortController();
      const began = performance.now();
      const asked = ask(ctl.signal).then(
        (v) => ({ v }),
        (e: Error) => e,
      );
      setTimeout(() => ctl.abort(new Error("stop")), 100);
      const got = await asked;
      assert.equal(got instanceof Error ? got.name : `answered ${JSON.stringify((got as { v: unknown }).v)}`, "Stopped", what);
      assert.ok(performance.now() - began < 1_000, `${what}: at once`);
      assert.ok(op.asked() > before, `${what}: it had been asked`);
      // Stopped before it is asked: nothing goes to the operator at all.
      const none = op.asked();
      await assert.rejects(ask(ctl.signal), { name: "Stopped" }, what);
      assert.equal(op.asked(), none, `${what}: nothing asked after the stop`);
    }
    // One operator has shown a receipt and the other is still out: the stop ends the question all the same, and
    // what the first showed is no verdict.
    const shows = await operator(new Map([["eth_getTransactionReceipt", { result: { status: "0x1", blockNumber: "0x5" } }]]));
    try {
      const mixed = new RpcChain({ ...cfg, operators: [{ name: "a", url: shows.url }, { name: "b", url: op.url }] }, { poster: POSTER, gas: GAS });
      const ctl = new AbortController();
      setTimeout(() => ctl.abort(new Error("stop")), 100);
      const got = await mixed.mined(hashes, ctl.signal).then(
        (v) => `answered ${v}`,
        (e: Error) => e.name,
      );
      assert.equal(got, "Stopped");
      assert.equal(shows.calls.length, 1, "the first had answered");
    } finally {
      shows.close();
    }
  } finally {
    op.close();
  }
});

test("a poster set's keys pair one to one, and no key is listed twice in either role", () => {
  assert.throws(() => new RpcChain(CFG, { poster: POSTER, gas: [GAS[0]!] }), /one gas key per poster key/);
  assert.throws(() => new RpcChain(CFG, { poster: [], gas: [] }), /at least one poster key/);
  assert.throws(() => new RpcChain(CFG, { poster: POSTER, gas: [GAS[0]!, POSTER[0]!] }), /listed twice/);
  assert.throws(() => new RpcChain(CFG, { poster: [POSTER[0]!, POSTER[0]!], gas: GAS }), /listed twice/);
  assert.throws(() => new RpcChain(CFG, { poster: POSTER, gas: [GAS[0]!, GAS[0]!] }), /listed twice/);
  assert.throws(() => new RpcChain({ ...CFG, sendUrl: "" }, { poster: POSTER, gas: GAS }), /sendUrl/);
  assert.throws(() => new RpcChain({ ...CFG, sendUrl: ["http://127.0.0.1:9"] as unknown as string }, { poster: POSTER, gas: GAS }), /sendUrl/);
});
