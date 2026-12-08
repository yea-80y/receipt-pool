// The engine's chain, over JSON-RPC: two operators for reading the stream (the library's checked reader), one URL
// for sending. Keys sign locally (viem); a signature is deterministic, so a journaled transaction can be sent again.

import { keccak256, type Hex } from "viem";
import { privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { chunkAddress, toHex, type Bytes } from "../../src/index.ts";
import { httpTransport, syncStream, type Operator, type StreamPoint, type StreamSync } from "../../src/chain/index.ts";
import { batch, quantity, type Transport } from "../../src/chain/rpc.ts";
import type { ChainPort, Fees } from "./engine.ts";
import type { SignedTx } from "./store.ts";

const POST_SELECTOR = keccak256(new TextEncoder().encode("post(bytes)")).slice(0, 10);

export interface ChainConfig {
  chainId: bigint;
  stream: Hex;
  operators: [{ name: string; url: string; noLogs?: boolean }, { name: string; url: string; noLogs?: boolean }];
  /** Where transactions go; the first operator when absent. */
  sendUrl?: string;
}

/** post(bytes) calldata for a 4,000-byte payload: selector, offset 0x20, length 4000, the bytes. */
export function postCalldata(payload: Bytes): Hex {
  if (payload.length !== 4000) throw new Error("a batch is 4,000 bytes");
  const word = (n: number) => n.toString(16).padStart(64, "0");
  return `${POST_SELECTOR}${word(32)}${word(4000)}${Buffer.from(payload).toString("hex")}` as Hex;
}

export class RpcChain implements ChainPort {
  readonly keyCount: number;
  private readonly accounts: PrivateKeyAccount[];
  private readonly ops: [Operator, Operator];
  private readonly send: Transport;
  private readonly cache = new Map<string, Bytes>();

  constructor(
    private readonly cfg: ChainConfig,
    keys: Hex[],
  ) {
    if (keys.length === 0) throw new Error("a poster needs at least one key");
    this.accounts = keys.map((k) => privateKeyToAccount(k));
    this.keyCount = keys.length;
    this.ops = [
      { name: cfg.operators[0].name, transport: httpTransport(cfg.operators[0].url), noLogs: cfg.operators[0].noLogs ?? false },
      { name: cfg.operators[1].name, transport: httpTransport(cfg.operators[1].url), noLogs: cfg.operators[1].noLogs ?? false },
    ];
    this.send = cfg.sendUrl ? httpTransport(cfg.sendUrl) : this.ops[0].transport;
  }

  address(key: number): Hex {
    return this.accounts[key]!.address;
  }

  get addresses(): Hex[] {
    return this.accounts.map((a) => a.address.toLowerCase() as Hex);
  }

  private async one(method: string, params: unknown[]): Promise<unknown> {
    const [r] = await batch(this.send, [{ method, params }]);
    return r;
  }

  async baseFee(): Promise<bigint> {
    const b = (await this.one("eth_getBlockByNumber", ["latest", false])) as { baseFeePerGas?: unknown };
    return quantity(b.baseFeePerGas, "baseFeePerGas");
  }

  /** "pending" asks the node we send to (it holds our mempool); a block number asks the first reading operator. */
  async nonce(key: number, at: "pending" | bigint): Promise<number> {
    if (at === "pending") return Number(quantity(await this.one("eth_getTransactionCount", [this.address(key), "pending"]), "nonce"));
    const [r] = await batch(this.ops[0].transport, [{ method: "eth_getTransactionCount", params: [this.address(key), `0x${at.toString(16)}`] }]);
    return Number(quantity(r, "nonce"));
  }

  async stream(tag: "finalized" | "latest", from: StreamPoint): Promise<StreamSync> {
    const cached = async (_i: number, root: Bytes) => this.cache.get(toHex(root)) ?? null;
    const s = await syncStream(this.ops, { chainId: this.cfg.chainId, stream: Buffer.from(this.cfg.stream.slice(2), "hex") }, { blockTag: tag, from, payloadSources: [cached] });
    for (const b of s.batches) if (b.payload) this.cache.set(toHex(b.root), b.payload);
    while (this.cache.size > 4096) this.cache.delete(this.cache.keys().next().value!);
    return s;
  }

  private async sign(key: number, nonce: number, to: Hex, data: Hex, fees: Fees): Promise<SignedTx> {
    const raw = await this.accounts[key]!.signTransaction({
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

  signPost(key: number, nonce: number, payload: Bytes, fees: Fees): Promise<SignedTx> {
    // Our own payloads need no fetching back; the reader checks them against the roots all the same.
    this.cache.set(toHex(chunkAddress(payload)), payload);
    return this.sign(key, nonce, this.cfg.stream, postCalldata(payload), fees);
  }

  signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx> {
    return this.sign(key, nonce, this.address(key), "0x", fees);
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
export function finalStream(cfg: Omit<ChainConfig, "sendUrl">): { stream(tag: "finalized", from: StreamPoint): Promise<StreamSync> } {
  const ops: [Operator, Operator] = [
    { name: cfg.operators[0].name, transport: httpTransport(cfg.operators[0].url), noLogs: cfg.operators[0].noLogs ?? false },
    { name: cfg.operators[1].name, transport: httpTransport(cfg.operators[1].url), noLogs: cfg.operators[1].noLogs ?? false },
  ];
  const stream = Buffer.from(cfg.stream.slice(2), "hex");
  return { stream: (tag, from) => syncStream(ops, { chainId: cfg.chainId, stream }, { blockTag: tag, from }) };
}
