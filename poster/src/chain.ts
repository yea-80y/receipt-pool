// The engine's chain, over JSON-RPC: two operators for reading the stream (the library's checked reader), one URL
// for sending. Keys sign locally (viem for transactions, the library for Post); a signature is deterministic, so a
// journaled transaction can be sent again. A batch is the poster key's (it signs Post) and goes out as postFor from
// that key's own gas key, which pays: poster keys never send.

import { keccak256, type Hex } from "viem";
import { privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { chunkAddress, fromHex, signPost, toHex, type Bytes, type StreamContext } from "../../src/index.ts";
import { httpTransport, postForCalldata, syncStream, type BlockTag, type Operator, type StreamPoint, type StreamSync } from "../../src/chain/index.ts";
import { batch, quantity, type Transport } from "../../src/chain/rpc.ts";
import type { BlockRef, ChainPort, Fees, PostCall } from "./engine.ts";
import { checkPosterSet, type PosterSetKeys } from "./keys.ts";
import type { MirrorChain } from "./mirror.ts";
import type { SignedTx } from "./store.ts";

export interface ChainConfig {
  chainId: bigint;
  stream: Hex;
  operators: [{ name: string; url: string; noLogs?: boolean }, { name: string; url: string; noLogs?: boolean }];
  /** The one operator every transaction goes to (SPEC §9: one operator, never one that shows its pool). */
  sendUrl: string;
}

export class RpcChain implements ChainPort {
  readonly keyCount: number;
  readonly addresses: Hex[];
  private readonly posterKeys: Bytes[];
  private readonly posterAddrs: Bytes[];
  private readonly gas: PrivateKeyAccount[];
  private readonly ctx: StreamContext;
  private readonly ops: [Operator, Operator];
  private readonly send: Transport;
  private readonly cache = new Map<string, Bytes>();

  constructor(
    private readonly cfg: ChainConfig,
    keys: PosterSetKeys,
  ) {
    const { poster } = checkPosterSet(keys);
    if (typeof cfg.sendUrl !== "string" || cfg.sendUrl === "") throw new Error("sendUrl: one URL, the operator every transaction goes to");
    this.posterKeys = keys.poster.map((k) => fromHex(k, 32));
    this.addresses = poster;
    this.posterAddrs = poster.map((a) => fromHex(a, 20));
    this.gas = keys.gas.map((k) => privateKeyToAccount(k));
    this.keyCount = keys.poster.length;
    this.ctx = { chainId: cfg.chainId, pool: fromHex(cfg.stream, 20) };
    this.ops = [
      { name: cfg.operators[0].name, transport: httpTransport(cfg.operators[0].url), noLogs: cfg.operators[0].noLogs ?? false },
      { name: cfg.operators[1].name, transport: httpTransport(cfg.operators[1].url), noLogs: cfg.operators[1].noLogs ?? false },
    ];
    this.send = httpTransport(cfg.sendUrl);
  }

  /** Gas key k's address. */
  gasAddress(key: number): Hex {
    return this.gas[key]!.address;
  }

  private async one(method: string, params: unknown[]): Promise<unknown> {
    const [r] = await batch(this.send, [{ method, params }]);
    return r;
  }

  async baseFee(): Promise<bigint> {
    const b = (await this.one("eth_getBlockByNumber", ["latest", false])) as { baseFeePerGas?: unknown };
    return quantity(b.baseFeePerGas, "baseFeePerGas");
  }

  /** The gas key's nonce. "pending" asks the node we send to (it holds our transactions); a block, the first reader. */
  async nonce(key: number, at: "pending" | BlockRef): Promise<number> {
    const who = this.gasAddress(key);
    if (at === "pending") return Number(quantity(await this.one("eth_getTransactionCount", [who, "pending"]), "nonce"));
    const [r] = await batch(this.ops[0].transport, [{ method: "eth_getTransactionCount", params: [who, { blockHash: toHex(at.hash) }] }]);
    return Number(quantity(r, "nonce"));
  }

  async stream(tag: BlockTag, from: StreamPoint): Promise<StreamSync> {
    const cached = async (_i: number, root: Bytes) => this.cache.get(toHex(root)) ?? null;
    const s = await syncStream(this.ops, { chainId: this.cfg.chainId, stream: this.ctx.pool }, { blockTag: tag, from, payloadSources: [cached] });
    for (const b of s.batches) if (b.payload) this.cache.set(toHex(b.root), b.payload);
    while (this.cache.size > 4096) this.cache.delete(this.cache.keys().next().value!);
    return s;
  }

  async signPost(key: number, root: Bytes, deadline: bigint, seq: number): Promise<Bytes> {
    return signPost(this.ctx, this.posterKeys[key]!, { root, deadline, seq: BigInt(seq) });
  }

  private async sign(key: number, nonce: number, to: Hex, data: Hex, fees: Fees): Promise<SignedTx> {
    const raw = await this.gas[key]!.signTransaction({
      type: "eip1559",
      chainId: Number(this.cfg.chainId),
      nonce,
      to,
      data,
      value: 0n,
      gas: fees.gas,
      maxFeePerGas: fees.maxFeePerGas,
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    });
    return { hash: keccak256(raw), raw, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
  }

  /** The postFor call of a signed batch, as sent and as simulated. */
  calldata(key: number, call: PostCall): Hex {
    return toHex(postForCalldata(call.payload, this.posterAddrs[key]!, call.deadline, call.seq, call.sig)) as Hex;
  }

  signPostFor(key: number, nonce: number, call: PostCall, fees: Fees): Promise<SignedTx> {
    // Our own payloads need no fetching back; the reader checks them against the roots all the same.
    this.cache.set(toHex(chunkAddress(call.payload)), call.payload);
    return this.sign(key, nonce, this.cfg.stream, this.calldata(key, call), fees);
  }

  signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx> {
    return this.sign(key, nonce, this.gasAddress(key), "0x", fees);
  }

  async broadcast(raw: Hex): Promise<string | null> {
    try {
      await this.one("eth_sendRawTransaction", [raw]);
      return null;
    } catch (e) {
      const m = (e as Error).message;
      return /already known|known transaction/i.test(m) ? null : m;
    }
  }
}

/** The finalised stream from two operators, for a mirror: no keys, nothing sent. */
export function finalStream(cfg: Omit<ChainConfig, "sendUrl">): MirrorChain {
  const ops: [Operator, Operator] = [
    { name: cfg.operators[0].name, transport: httpTransport(cfg.operators[0].url), noLogs: cfg.operators[0].noLogs ?? false },
    { name: cfg.operators[1].name, transport: httpTransport(cfg.operators[1].url), noLogs: cfg.operators[1].noLogs ?? false },
  ];
  const stream = Buffer.from(cfg.stream.slice(2), "hex");
  return { stream: (tag, from, opts) => syncStream(ops, { chainId: cfg.chainId, stream }, { blockTag: tag, from, ...opts }) };
}
