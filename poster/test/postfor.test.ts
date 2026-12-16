import { test } from "node:test";
import assert from "node:assert/strict";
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

test("a poster set's keys pair one to one, and no key is listed twice in either role", () => {
  assert.throws(() => new RpcChain(CFG, { poster: POSTER, gas: [GAS[0]!] }), /one gas key per poster key/);
  assert.throws(() => new RpcChain(CFG, { poster: [], gas: [] }), /at least one poster key/);
  assert.throws(() => new RpcChain(CFG, { poster: POSTER, gas: [GAS[0]!, POSTER[0]!] }), /listed twice/);
  assert.throws(() => new RpcChain(CFG, { poster: [POSTER[0]!, POSTER[0]!], gas: GAS }), /listed twice/);
  assert.throws(() => new RpcChain(CFG, { poster: POSTER, gas: [GAS[0]!, GAS[0]!] }), /listed twice/);
  assert.throws(() => new RpcChain({ ...CFG, sendUrl: "" }, { poster: POSTER, gas: GAS }), /sendUrl/);
  assert.throws(() => new RpcChain({ ...CFG, sendUrl: ["http://127.0.0.1:9"] as unknown as string }, { poster: POSTER, gas: GAS }), /sendUrl/);
});
