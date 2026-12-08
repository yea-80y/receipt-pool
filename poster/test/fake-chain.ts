// An in-memory chain for the engine's tests: keys with nonces, a mempool with replace-by-fee, mining in nonce
// order, a finalised count, batches from other posters, reorgs. Every broadcast is logged with its clock time,
// key, nonce and fees, so two runs can be compared.

import { keccak256, type Hex } from "viem";
import { chunkAddress, toHex, type Bytes } from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import type { StreamPoint, StreamSync } from "../../src/chain/index.ts";
import type { ChainPort, Fees } from "../src/engine.ts";
import type { SignedTx } from "../src/store.ts";

/** The tests' seller, with every till place of a base batch. */
export const SELLER = "0x00000000000000000000000000000000000000aa" as const;
export const SELLERS: ReadonlyMap<string, number> = new Map([[SELLER, 18]]);

interface FakeTx {
  hash: Hex;
  key: number;
  nonce: number;
  kind: "post" | "cancel";
  payload: Bytes | null;
  fees: Fees;
}

interface Landed {
  root: Bytes;
  poster: Bytes;
  time: bigint;
  blockNumber: bigint;
  payload: Bytes;
}

export interface Sent {
  at: number;
  key: number;
  nonce: number;
  kind: "post" | "cancel";
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  gas: bigint;
}

const addr = (k: number) => {
  const a = new Uint8Array(20);
  a[19] = k + 1;
  return a;
};

export class FakeChain implements ChainPort {
  baseFeeWei = 5_000_000n;
  /** Broadcasts are refused (taken by no one) while set. */
  dropBroadcasts = false;
  /** Records but no payloads (no source could give them) while set. */
  hidePayloads = false;
  readonly sent: Sent[] = [];
  readonly landed: Landed[] = [];
  finalCount = 0;
  finalBlock = 0n;
  private readonly nonces: number[];
  /** Each key's nonce after each block. */
  private readonly history: number[][];
  private readonly mempool = new Map<Hex, FakeTx>();
  private readonly byRaw = new Map<Hex, FakeTx>();
  private readonly minedSet = new Set<Hex>();
  private readonly minedIn = new Map<bigint, FakeTx[]>();
  private block = 1n;

  constructor(
    readonly keyCount: number,
    private readonly clock: () => number,
  ) {
    this.nonces = Array.from({ length: keyCount }, () => 0);
    this.history = [[...this.nonces]];
  }

  get addresses(): Hex[] {
    return Array.from({ length: this.keyCount }, (_, k) => toHex(addr(k)) as Hex);
  }

  /** Keys offset .. offset+count-1 as a chain of their own: two posters on one chain. */
  view(offset: number, count: number): ChainPort {
    const c = this;
    return {
      keyCount: count,
      addresses: this.addresses.slice(offset, offset + count),
      baseFee: () => c.baseFee(),
      nonce: (k, at) => c.nonce(offset + k, at),
      stream: (tag, from) => c.stream(tag, from),
      signPost: (k, n, p, f) => c.signPost(offset + k, n, p, f),
      signCancel: (k, n, f) => c.signCancel(offset + k, n, f),
      broadcast: (raw) => c.broadcast(raw),
    };
  }

  /** n blocks with nothing in them. */
  mineEmpty(n: number): void {
    for (let k = 0; k < n; k++) this.seal();
  }

  async baseFee(): Promise<bigint> {
    return this.baseFeeWei;
  }

  async nonce(key: number, at: "pending" | bigint): Promise<number> {
    if (typeof at === "bigint") return this.history[Math.min(Number(at), this.history.length - 1)]![key]!;
    let n = this.nonces[key]!;
    while ([...this.mempool.values()].some((t) => t.key === key && t.nonce === n)) n++;
    return n;
  }

  async stream(tag: "finalized" | "latest", from: StreamPoint): Promise<StreamSync> {
    const count = tag === "finalized" ? this.finalCount : this.landed.length;
    if (count < from.count) throw new Error("head below checkpoint");
    let acc = new Uint8Array(32) as Bytes;
    for (const b of this.landed.slice(0, count)) acc = accNext(acc, b);
    return {
      block: { number: tag === "finalized" ? this.finalBlock : this.block - 1n, hash: new Uint8Array(32), time: BigInt(Math.floor(this.clock() / 1000)) },
      head: { count, acc },
      from,
      batches: this.landed.slice(from.count, count).map((b, k) => ({ ...b, index: from.count + k, payload: this.hidePayloads ? null : b.payload })),
      latestBlockTimes: [0n, 0n],
    };
  }

  private signed(key: number, nonce: number, kind: "post" | "cancel", payload: Bytes | null, fees: Fees): SignedTx {
    const raw = ("0x" + Buffer.from(JSON.stringify({ key, nonce, kind, p: payload ? Buffer.from(payload).toString("hex") : null, f: [fees.maxFeePerGas, fees.maxPriorityFeePerGas, fees.gas].map(String) })).toString("hex")) as Hex;
    const tx: FakeTx = { hash: keccak256(raw), key, nonce, kind, payload, fees };
    this.byRaw.set(raw, tx);
    return { hash: tx.hash, raw, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
  }

  async signPost(key: number, nonce: number, payload: Bytes, fees: Fees): Promise<SignedTx> {
    return this.signed(key, nonce, "post", payload, fees);
  }

  async signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx> {
    return this.signed(key, nonce, "cancel", null, fees);
  }

  async broadcast(raw: Hex): Promise<string | null> {
    const tx = this.byRaw.get(raw);
    if (!tx) return "unknown transaction";
    if (this.dropBroadcasts) return "dropped";
    if (this.minedSet.has(tx.hash) || this.mempool.has(tx.hash)) return null;
    if (tx.nonce < this.nonces[tx.key]!) return "nonce too low";
    const rival = [...this.mempool.values()].find((t) => t.key === tx.key && t.nonce === tx.nonce);
    if (rival) {
      const enough = (a: bigint, b: bigint) => a * 10n >= b * 11n;
      if (!enough(tx.fees.maxFeePerGas, rival.fees.maxFeePerGas) || !enough(tx.fees.maxPriorityFeePerGas, rival.fees.maxPriorityFeePerGas)) return "replacement underpriced";
      this.mempool.delete(rival.hash);
    }
    this.mempool.set(tx.hash, tx);
    this.sent.push({ at: this.clock(), key: tx.key, nonce: tx.nonce, kind: tx.kind, maxFeePerGas: tx.fees.maxFeePerGas, maxPriorityFeePerGas: tx.fees.maxPriorityFeePerGas, gas: tx.fees.gas });
    return null;
  }

  /** One block: every transaction whose nonce is next for its key, repeatedly; a post adds its batch. */
  mine(): void {
    for (let progress = true; progress; ) {
      progress = false;
      for (const tx of [...this.mempool.values()].sort((a, b) => a.nonce - b.nonce)) {
        if (tx.nonce !== this.nonces[tx.key]) continue;
        this.mempool.delete(tx.hash);
        this.minedSet.add(tx.hash);
        this.minedIn.set(this.block, [...(this.minedIn.get(this.block) ?? []), tx]);
        this.nonces[tx.key]!++;
        if (tx.kind === "post") this.landed.push({ root: chunkAddress(tx.payload!), poster: addr(tx.key), time: BigInt(Math.floor(this.clock() / 1000)), blockNumber: this.block, payload: tx.payload! });
        progress = true;
      }
    }
    this.seal();
  }

  private seal(): void {
    this.history[Number(this.block)] = [...this.nonces];
    this.block++;
  }

  /** Takes a transaction out of the mempool as if it never arrived (a stuck or lost send). */
  forget(hash: Hex): void {
    this.mempool.delete(hash);
  }

  pending(): number {
    return this.mempool.size;
  }

  /** Everything mined so far is final. */
  finalise(): void {
    this.finalCount = this.landed.length;
    this.finalBlock = this.block - 1n;
  }

  /** Final up to the block that carried batch `count - 1` (nothing after it). */
  finaliseTo(count: number): void {
    this.finalCount = count;
    this.finalBlock = count === 0 ? 0n : this.landed[count - 1]!.blockNumber;
  }

  /** A batch from someone else's key, in a block of its own. */
  external(payload: Bytes): void {
    this.landed.push({ root: chunkAddress(payload), poster: addr(250), time: BigInt(Math.floor(this.clock() / 1000)), blockNumber: this.block, payload });
    this.seal();
  }

  /** Undoes the last block (not final): its batches leave the stream, its transactions are gone from every node. */
  undoBlock(): void {
    const last = this.block - 1n;
    if (last <= this.finalBlock) throw new Error("cannot undo a final block");
    for (const tx of this.minedIn.get(last) ?? []) this.minedSet.delete(tx.hash);
    this.minedIn.delete(last);
    while (this.landed.length && this.landed.at(-1)!.blockNumber === last) this.landed.pop();
    this.history.length = Number(last);
    this.nonces.splice(0, this.nonces.length, ...this.history[Number(last) - 1]!);
    this.block = last;
  }

  /** A reorg that puts someone else's batch where a non-final one was. */
  replaceAt(index: number, payload: Bytes): void {
    if (index < this.finalCount) throw new Error("cannot replace a final batch");
    const old = this.landed[index]!;
    this.landed[index] = { ...old, root: chunkAddress(payload), poster: addr(251), payload };
  }

  /** Drops the last n batches that are not final (a reorg that does not bring them back). */
  reorg(n: number): void {
    if (this.landed.length - n < this.finalCount) throw new Error("cannot reorg final batches");
    this.landed.splice(this.landed.length - n, n);
  }
}
