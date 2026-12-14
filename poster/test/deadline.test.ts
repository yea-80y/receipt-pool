import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeFunctionData, parseAbi, parseTransaction } from "viem";
import { keccakString, toHex } from "../../src/index.ts";
import { RpcChain, type ChainConfig } from "../src/chain.ts";

type Hex = `0x${string}`;
// A test key from a public label. Nothing is sent: signing is local.
const KEY = toHex(keccakString("receipt-pool poster test: deadline")) as Hex;
const CFG: ChainConfig = {
  chainId: 31337n,
  stream: `0x${"22".repeat(20)}`,
  operators: [
    { name: "a", url: "http://127.0.0.1:9" },
    { name: "b", url: "http://127.0.0.1:9" },
  ],
};
const POST = parseAbi(["function post(bytes payload, uint48 deadline)"]);
const FEES = { gas: 250_000n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n };

test("a post names its deadline: the clock's second plus deadlineSeconds (600 unless set), in the call it signs", async () => {
  const now = 1_800_000_000_900; // milliseconds: the deadline counts from the whole second
  const payload = new Uint8Array(4000).fill(7);
  for (const [seconds, deadline] of [[undefined, 1_800_000_600], [30, 1_800_000_030]] as const) {
    const chain = new RpcChain({ ...CFG, ...(seconds ? { deadlineSeconds: seconds } : {}) }, [KEY], () => now);
    const tx = parseTransaction((await chain.signPost(0, 0, payload, FEES)).raw);
    assert.equal(tx.to, CFG.stream);
    const call = decodeFunctionData({ abi: POST, data: tx.data! });
    assert.equal(call.functionName, "post");
    assert.equal(call.args[0], toHex(payload));
    assert.equal(call.args[1], deadline);
  }
  for (const bad of [0, -1, 1.5]) assert.throws(() => new RpcChain({ ...CFG, deadlineSeconds: bad }, [KEY]));
});
