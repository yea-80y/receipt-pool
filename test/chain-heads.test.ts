// agreedHeads: the three tags' blocks from one request to each operator, each tag agreed by the rule a read's own
// block has (the lower of the two named, which the other operator must show alike), what fails every tag thrown and
// what fails one tag kept as that tag's failure; and the base fee of the agreed latest block. Scripted operators,
// no node.

import { test } from "node:test";
import assert from "node:assert/strict";
import { keccakString, toHex } from "../src/index.ts";
import { SyncError, agreedHeads, syncPosters, type AgreedHeads, type BlockTag, type Operator } from "../src/chain/index.ts";
import { RpcError, hexQuantity } from "../src/chain/rpc.ts";

type Call = { id: number; method: string; params: unknown[] };
type Reply = { result: unknown } | { error: { code: number; message: string } };
const CHAIN = 8453n;
const TAGS: readonly BlockTag[] = ["finalized", "safe", "latest"];

/** Block n as an operator on `fork` shows it; every fork has its own hashes. */
const header = (n: bigint, fork = "", fee: bigint | null = 100n + n) => ({
  number: hexQuantity(n),
  hash: toHex(keccakString(`heads test block ${n}${fork}`)),
  timestamp: hexQuantity(1_000n + 2n * n),
  ...(fee === null ? {} : { baseFeePerGas: hexQuantity(fee) }),
});

interface View {
  chain?: bigint;
  finalized: bigint;
  safe: bigint;
  latest: bigint;
  /** What this operator answers a call with, when not what an honest one on the main fork would. */
  instead?: (c: Call, request: number) => Reply | undefined;
  /** A request that fails as a whole. */
  down?: (request: number) => Error | null;
}

/** An operator answering from its view, writing down each request it is sent. */
function operator(name: string, v: View) {
  const requests: Call[][] = [];
  const op: Operator = {
    name,
    transport: {
      async send(body) {
        const calls = body as Call[];
        const k = requests.push(calls) - 1;
        const failure = v.down?.(k);
        if (failure) throw failure;
        return calls.map((c) => {
          const honest = (): Reply => {
            if (c.method === "eth_chainId") return { result: hexQuantity(v.chain ?? CHAIN) };
            if (c.method !== "eth_getBlockByNumber") return { error: { code: -32000, message: "no contract here" } };
            const at = c.params[0] as string;
            return { result: header(at === "finalized" || at === "safe" || at === "latest" ? v[at] : BigInt(at)) };
          };
          return { jsonrpc: "2.0", id: c.id, ...(v.instead?.(c, k) ?? honest()) };
        });
      },
    },
  };
  return { op, requests, asked: () => requests.map((r) => r.map((c) => (c.method === "eth_chainId" ? "chainId" : String(c.params[0])))) };
}

const FIRST = ["chainId", "finalized", "safe", "latest"];
const at = (h: AgreedHeads, t: BlockTag) => h.blocks[t]?.at.number ?? null;
const failure = (h: AgreedHeads, t: BlockTag) => h.failed[t]?.message ?? null;
const isSync = (kind: string, text: RegExp) => (e: unknown) => e instanceof SyncError && e.kind === kind && text.test(e.message);
const tagged = (c: Call, t: string) => c.method === "eth_getBlockByNumber" && c.params[0] === t;

test("operators that name the same blocks are asked once each, for all three tags in one request", async () => {
  const [a, b] = [operator("a", { finalized: 10n, safe: 40n, latest: 50n }), operator("b", { finalized: 10n, safe: 40n, latest: 50n })];
  const before = performance.now();
  const h = await agreedHeads([a.op, b.op], CHAIN);
  assert.deepEqual([a.asked(), b.asked()], [[FIRST], [FIRST]]);
  assert.deepEqual(TAGS.map((t) => at(h, t)), [10n, 40n, 50n]);
  assert.deepEqual(h.failed, {});
  for (const t of TAGS) {
    const x = h.blocks[t]!;
    assert.equal(toHex(x.at.hash), header(x.at.number).hash);
    assert.equal(x.at.time, 1_000n + 2n * x.at.number);
    assert.deepEqual(x.latest, [1_100n, 1_100n], "each operator's latest block time, whatever the tag");
    assert.equal(x.seenAt, h.seenAt);
    // Calls at the block are pinned to its hash, canonical only.
    assert.deepEqual(x.call(new Uint8Array(20), new Uint8Array(4)).params[1], { blockHash: header(x.at.number).hash, requireCanonical: true });
  }
  assert.ok(h.seenAt >= before && h.seenAt <= performance.now());
  assert.equal(h.baseFee, 150n);
});

test("where the operators name different blocks the lower is taken, and the other is asked for it: all of an operator's in one more request", async () => {
  // a is ahead at the finalised and latest blocks, b at the safe one.
  const a = operator("a", { finalized: 12n, safe: 40n, latest: 53n });
  const b = operator("b", { finalized: 10n, safe: 44n, latest: 50n });
  const h = await agreedHeads([a.op, b.op], CHAIN);
  assert.deepEqual(a.asked(), [FIRST, ["0xa", "0x32"]]);
  assert.deepEqual(b.asked(), [FIRST, ["0x28"]]);
  assert.deepEqual(TAGS.map((t) => at(h, t)), [10n, 40n, 50n]);
  assert.deepEqual(h.failed, {});
  assert.deepEqual(h.blocks.safe!.latest, [1_106n, 1_100n], "the latest block each named first, not the one agreed");
  assert.equal(h.baseFee, 150n, "of the agreed block, not of the higher one named");
  // The same with the operators the other way round.
  const [c, d] = [operator("c", { finalized: 10n, safe: 44n, latest: 50n }), operator("d", { finalized: 12n, safe: 40n, latest: 53n })];
  const g = await agreedHeads([c.op, d.op], CHAIN);
  assert.deepEqual([c.asked(), d.asked()], [[FIRST, ["0x28"]], [FIRST, ["0xa", "0x32"]]]);
  assert.deepEqual(TAGS.map((t) => at(g, t)), [10n, 40n, 50n]);
});

test("a read that asks for its own block: the operator that named the higher one is asked for the lower, and must show it alike", async () => {
  const fine = { finalized: 10n, safe: 40n, latest: 50n };
  const target = { chainId: CHAIN, stream: new Uint8Array(20) };
  const who = [new Uint8Array(20).fill(1)];
  for (const ahead of [0, 1]) {
    // The operator ahead holds another block at the lower number than the one the other named.
    const x = operator("x", { ...fine, safe: 44n, instead: (c) => (tagged(c, "0x28") ? { result: header(40n, " on another fork") } : undefined) });
    const y = operator("y", fine);
    const ops: [Operator, Operator] = ahead === 0 ? [x.op, y.op] : [y.op, x.op];
    await assert.rejects(syncPosters(ops, target, who, [], { blockTag: "safe" }), isSync("operators-disagree", /safe block 40$/));
    assert.deepEqual([x.asked(), y.asked()], [[["chainId", "safe", "latest"], ["0x28"]], [["chainId", "safe", "latest"]]]);
    // Showing the same block there, the read goes on to the stream (which these operators do not have).
    const z = operator("z", { ...fine, safe: 44n });
    await assert.rejects(syncPosters(ahead === 0 ? [z.op, y.op] : [y.op, z.op], target, who, [], { blockTag: "safe" }), isSync("rpc", /no contract here/));
    assert.deepEqual(z.requests.slice(0, 2).map((r) => r.length), [3, 1]);
  }
});

test("a tag the operators do not agree a block for fails as its own read would, and leaves the other tags' blocks standing", async () => {
  const fine = { finalized: 10n, safe: 40n, latest: 50n };
  const other = (t: string): View["instead"] => (c) => (tagged(c, t) ? { result: header(BigInt(fine[t as BlockTag]), " on another fork") } : undefined);
  const cases: [string, View, View, BlockTag, RegExp, string][] = [
    ["the same number, another hash", fine, { ...fine, instead: other("safe") }, "safe", /^operators-disagree: safe block 40$/, "operators-disagree"],
    ["the finalised block, in its own wording", { ...fine, instead: other("finalized") }, fine, "finalized", /finalised block 10$/, "operators-disagree"],
    ["the latest block", fine, { ...fine, instead: other("latest") }, "latest", /latest block 50$/, "operators-disagree"],
    [
      "the same hash at another time",
      fine,
      { ...fine, instead: (c) => (tagged(c, "safe") ? { result: { ...header(40n), timestamp: "0x1" } } : undefined) },
      "safe",
      /safe block 40$/,
      "operators-disagree",
    ],
    [
      "the higher operator shows another block at the lower number",
      { ...fine, safe: 44n, instead: (c) => (tagged(c, "0x28") ? { result: header(40n, " on another fork") } : undefined) },
      fine,
      "safe",
      /safe block 40$/,
      "operators-disagree",
    ],
    [
      "the higher operator answers the lower number with another block's header",
      { ...fine, safe: 44n, instead: (c) => (tagged(c, "0x28") ? { result: { ...header(40n), number: "0x29" } } : undefined) },
      fine,
      "safe",
      /safe block 40$/,
      "operators-disagree",
    ],
    ["the higher operator does not hold the lower block", { ...fine, safe: 44n, instead: (c) => (tagged(c, "0x28") ? { result: null } : undefined) }, fine, "safe", /^rpc: a: block: no block$/, "rpc"],
    [
      "an operator answers the tag with an error",
      fine,
      { ...fine, instead: (c) => (tagged(c, "safe") ? { error: { code: -32000, message: "safe block not available" } } : undefined) },
      "safe",
      /^rpc: b: eth_getBlockByNumber: safe block not available$/,
      "rpc",
    ],
    ["an operator's block has no hash", { ...fine, instead: (c) => (tagged(c, "finalized") ? { result: { number: "0xa", timestamp: "0x1" } } : undefined) }, fine, "finalized", /^rpc: a: finalized block hash/, "rpc"],
  ];
  for (const [what, x, y, tag, text, kind] of cases) {
    const h = await agreedHeads([operator("a", x).op, operator("b", y).op], CHAIN);
    assert.match(failure(h, tag) ?? "none", text, what);
    assert.equal(h.failed[tag]!.kind, kind, what);
    assert.deepEqual(Object.keys(h.failed), [tag], what);
    assert.equal(h.blocks[tag], undefined, what);
    for (const t of TAGS) if (t !== tag) assert.equal(at(h, t), fine[t], `${what}: ${t} stands`);
    assert.equal(h.baseFee, tag === "latest" ? null : 150n, what);
  }
  // Operator a's failure is the one shown when both fail a tag.
  const both = (name: string): View => ({ ...fine, instead: (c) => (tagged(c, "safe") ? { error: { code: -32000, message: `${name} has none` } } : undefined) });
  assert.match(failure(await agreedHeads([operator("a", both("a")).op, operator("b", both("b")).op], CHAIN), "safe")!, /a has none/);
});

test("a second request that fails as a whole fails the tags it was for, and no other", async () => {
  // a must show b's finalised and safe blocks and cannot be reached again; the latest block they named alike.
  const a = operator("a", { finalized: 12n, safe: 44n, latest: 50n, down: (k) => (k === 1 ? new RpcError("HTTP 503") : null) });
  const b = operator("b", { finalized: 10n, safe: 40n, latest: 50n });
  const h = await agreedHeads([a.op, b.op], CHAIN);
  assert.deepEqual([failure(h, "finalized"), failure(h, "safe"), failure(h, "latest")], ["rpc: a: HTTP 503", "rpc: a: HTTP 503", null]);
  assert.deepEqual([at(h, "finalized"), at(h, "safe"), at(h, "latest")], [null, null, 50n]);
  assert.equal(h.baseFee, 150n);
  // One operator's second request failing leaves the tag the other operator was asked about.
  const c = operator("c", { finalized: 12n, safe: 40n, latest: 50n, down: (k) => (k === 1 ? new RpcError("HTTP 503") : null) });
  const d = operator("d", { finalized: 10n, safe: 44n, latest: 50n });
  const g = await agreedHeads([c.op, d.op], CHAIN);
  assert.deepEqual([failure(g, "finalized"), at(g, "safe"), at(g, "latest")], ["rpc: c: HTTP 503", 40n, 50n]);
});

test("what would fail every tag's own read is thrown: no answer, another chain, no latest block", async () => {
  const fine = { finalized: 10n, safe: 40n, latest: 50n };
  const cases: [string, View, string, RegExp][] = [
    ["the request fails", { ...fine, down: () => new RpcError("no answer in 4000 ms") }, "rpc", /^rpc: x: no answer in 4000 ms$/],
    ["another chain", { ...fine, chain: 1n }, "chain", /^chain: x is on chain 1$/],
    ["the chain id is refused", { ...fine, instead: (c) => (c.method === "eth_chainId" ? { error: { code: -32601, message: "no such method" } } : undefined) }, "rpc", /^rpc: x: eth_chainId: no such method$/],
    ["the chain id is no quantity", { ...fine, instead: (c) => (c.method === "eth_chainId" ? { result: "eight" } : undefined) }, "rpc", /^rpc: x: chainId/],
    ["no latest block", { ...fine, instead: (c) => (tagged(c, "latest") ? { result: null } : undefined) }, "rpc", /^rpc: x: latest block: no block$/],
    ["the latest block is refused", { ...fine, instead: (c) => (tagged(c, "latest") ? { error: { code: -32000, message: "busy" } } : undefined) }, "rpc", /^rpc: x: eth_getBlockByNumber: busy$/],
  ];
  for (const [what, bad, kind, text] of cases) {
    for (const first of [true, false]) {
      const [x, y] = [operator("x", bad), operator("y", fine)];
      await assert.rejects(agreedHeads(first ? [x.op, y.op] : [y.op, x.op], CHAIN), isSync(kind, text), `${what}, ${first ? "first" : "second"} operator`);
      assert.equal(x.requests.length, 1, `${what}: nothing more is asked`);
    }
  }
});

test("the base fee is the agreed latest block's, and only when both operators' headers of that block show the same", async () => {
  const fine = { finalized: 10n, safe: 40n, latest: 50n };
  const fee = async (x: View, y: View) => {
    const h = await agreedHeads([operator("a", x).op, operator("b", y).op], CHAIN);
    assert.equal(at(h, "latest"), 50n, "the block is agreed either way");
    assert.deepEqual(h.failed, {});
    return h.baseFee;
  };
  const latestFee = (t: string, f: bigint | null): View["instead"] => (c) => (tagged(c, t) ? { result: header(50n, "", f) } : undefined);
  assert.equal(await fee(fine, fine), 150n);
  assert.equal(await fee(fine, { ...fine, instead: latestFee("latest", 151n) }), null, "the two show different ones");
  assert.equal(await fee({ ...fine, instead: latestFee("latest", null) }, fine), null, "one shows none");
  assert.equal(await fee({ ...fine, instead: latestFee("latest", null) }, { ...fine, instead: latestFee("latest", null) }), null, "neither shows one");
  assert.equal(await fee(fine, { ...fine, instead: (c) => (tagged(c, "latest") ? { result: { ...header(50n), baseFeePerGas: "many" } } : undefined) }), null, "one is no quantity");
  // The operator ahead is asked for the agreed block: its header of that block is the one compared, never the header
  // of the higher block it named first.
  assert.equal(await fee({ ...fine, latest: 53n, instead: (c) => (tagged(c, "latest") ? { result: header(53n, "", 150n) } : tagged(c, "0x32") ? { result: header(50n, "", 149n) } : undefined) }, fine), null);
  assert.equal(await fee(fine, { ...fine, latest: 53n }), 150n);
});

test("a stop ends the request with the stop, and nothing is asked once it has come", async () => {
  const fine = { finalized: 10n, safe: 40n, latest: 50n };
  const [a, b] = [operator("a", fine), operator("b", fine)];
  const stopped = new AbortController();
  stopped.abort(new Error("stop"));
  await assert.rejects(agreedHeads([a.op, b.op], CHAIN, { signal: stopped.signal }), { name: "Stopped" });
  assert.deepEqual([a.requests.length, b.requests.length], [0, 0]);
  // Stopped while an operator's second request is out: the stop, never that request's tags called failed.
  const ctl = new AbortController();
  const ahead = operator("c", {
    finalized: 12n,
    safe: 40n,
    latest: 50n,
    down: (k) => {
      if (k === 0) return null;
      ctl.abort(new Error("stop"));
      return new RpcError("connection lost");
    },
  });
  await assert.rejects(agreedHeads([ahead.op, operator("d", fine).op], CHAIN, { signal: ctl.signal }), { name: "Stopped" });
  assert.equal(ahead.requests.length, 2);
});

test("a read given heads asks for no block: it fails as its tag failed, and heads of other operators or another chain are refused before anything is asked", async () => {
  const fine = { finalized: 10n, safe: 40n, latest: 50n };
  const [a, b] = [operator("a", fine), operator("b", { ...fine, instead: (c) => (tagged(c, "safe") ? { result: header(40n, " on another fork") } : undefined) })];
  const ops: [Operator, Operator] = [a.op, b.op];
  const heads = await agreedHeads(ops, CHAIN);
  const asked = () => a.requests.length + b.requests.length;
  const before = asked();
  const target = { chainId: CHAIN, stream: new Uint8Array(20) };
  const who = [new Uint8Array(20).fill(1)];
  await assert.rejects(syncPosters(ops, target, who, [], { blockTag: "safe", heads }), (e) => e === heads.failed.safe);
  await assert.rejects(syncPosters([a.op, b.op], target, who, [], { blockTag: "latest", heads }), /other operators or for another chain/);
  await assert.rejects(syncPosters(ops, { ...target, chainId: 1n }, who, [], { blockTag: "latest", heads }), /other operators or for another chain/);
  assert.equal(asked(), before, "nothing was asked");
  // At a block held, the read goes on to the stream without asking for a block: here the operators have no stream.
  await assert.rejects(syncPosters(ops, target, who, [], { blockTag: "latest", heads }), isSync("rpc", /./));
  assert.deepEqual(
    [...a.requests.slice(1), ...b.requests.slice(1)].flat().map((c) => c.method),
    ["eth_call", "eth_call", "eth_call", "eth_call"],
    "head and headsOf, of each operator, and no block",
  );
});
