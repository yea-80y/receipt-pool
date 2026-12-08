// The poster's loop, one tick at a time. Each tick: take in newly final batches (their tags, our batches settled,
// held entries resolved); look at the latest stream (our batches landed or not, entries whose tag another batch
// carries held back); then post what the timetable says is due. When a batch goes out, from which key and at what
// fee depends only on the clock, the chain and the timetable: never on the queue.

import { chunkAddress, toHex, type Bytes } from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import type { StreamPoint, StreamSync } from "../../src/chain/index.ts";
import { assemble, systemRandom, type Random } from "./assemble.ts";
import { due, slotId, type ScheduleConfig, type Slot } from "./schedule.ts";
import { tagOf, type OurBatch, type SignedTx, type Store } from "./store.ts";

type Hex = `0x${string}`;

export interface Fees {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  gas: bigint;
}

/** What the engine needs from the chain; the real one is RpcChain, tests use their own. */
export interface ChainPort {
  readonly keyCount: number;
  /** The latest block's base fee. */
  baseFee(): Promise<bigint>;
  /** The key's next nonce, counting the mempool ("pending"), or as of a block number. */
  nonce(key: number, at: "pending" | bigint): Promise<number>;
  stream(tag: "finalized" | "latest", from: StreamPoint): Promise<StreamSync>;
  /** Signs a post of `payload` (deterministic); nothing is sent. */
  signPost(key: number, nonce: number, payload: Bytes, fees: Fees): Promise<SignedTx>;
  /** Signs a replacement for `nonce` that posts nothing (a zero-value transfer to the key itself). */
  signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx>;
  /** Broadcasts; null when taken (or already known), else the refusal. */
  broadcast(raw: Hex): Promise<string | null>;
}

export interface EngineConfig {
  schedule: ScheduleConfig;
  priorityFeeWei: bigint;
  /** Fixed, never estimated: an estimate would follow the content. */
  gasLimit: bigint;
  /** A post not in the latest stream this long after it was signed is cancelled. */
  landTimeoutSeconds: number;
  /** A post or cancel not seen yet is sent again this often (a lost broadcast, a node restart). */
  resendSeconds: number;
}

export interface TickReport {
  finalised: number;
  posted: string[];
  cancelled: Hex[];
  requeued: Hex[];
  shadowed: number;
  unshadowed: number;
  skipped: string[];
}

export const BATCH_TAGS = 25;

/** The 25 tags of a payload: the first 32 bytes of each place. */
export function payloadTags(payload: Bytes): Hex[] {
  return Array.from({ length: BATCH_TAGS }, (_, k) => tagOf(payload.slice(k * 160, k * 160 + 160)));
}

export class Engine {
  private nonces: number[] = [];
  private lastTick: number | null = null;
  private readonly lastSent = new Map<Hex, number>();

  constructor(
    private readonly store: Store,
    private readonly chain: ChainPort,
    private readonly cfg: EngineConfig,
    private readonly clock: () => number = () => Date.now(),
    private readonly rnd: Random = systemRandom,
  ) {}

  /** Nonces from the chain and the journal; every open post (or its cancel) is sent again, a refusal ignored. */
  async init(): Promise<void> {
    for (let k = 0; k < this.chain.keyCount; k++) this.nonces.push(await this.chain.nonce(k, "pending"));
    for (const b of this.store.openBatches()) {
      this.nonces[b.key] = Math.max(this.nonces[b.key]!, b.nonce + 1);
      await this.chain.broadcast((b.cancel ?? b.tx).raw);
      this.lastSent.set(b.root, this.clock());
    }
  }

  private nowSeconds(): number {
    return Math.floor(this.clock() / 1000);
  }

  async tick(): Promise<TickReport> {
    const report: TickReport = { finalised: 0, posted: [], cancelled: [], requeued: [], shadowed: 0, unshadowed: 0, skipped: [] };
    const now = this.nowSeconds();

    // (1) Newly final batches, in order; stop at one whose payload no source gave (its tags are unknown).
    const fin = await this.chain.stream("finalized", { count: this.store.point.count, acc: hexBytes(this.store.point.acc) });
    let acc = hexBytes(this.store.point.acc);
    for (const b of fin.batches) {
      if (!b.payload) break;
      acc = accNext(acc, b);
      this.store.final(b.index, toHex(b.root) as Hex, payloadTags(b.payload), toHex(acc) as Hex);
      report.finalised++;
    }

    // (2) A cancelled post's entries go back only when its nonce is spent at the final block and its root is not in
    // the final stream there: then nothing can bring the post back. Going back on a merely mined cancel could put
    // them in the stream twice, if a reorg dropped the cancel and brought the post back.
    // (Only cancelled ones are asked about, to save calls: the rule holds for any post, and only these can fail it.)
    const finalRoots = new Set(fin.batches.map((b) => toHex(b.root) as Hex));
    for (const b of this.store.openBatches()) {
      if (!b.cancel || finalRoots.has(b.root)) continue;
      if ((await this.chain.nonce(b.key, fin.block.number)) > b.nonce) {
        this.store.requeue(b.root);
        report.requeued.push(b.root);
      }
    }
    const lat = await this.chain.stream("latest", { count: this.store.point.count, acc: hexBytes(this.store.point.acc) });
    const latestRoots = new Map<Hex, number>();
    const latestTags = new Map<Hex, { index: number; root: Hex }>();
    for (const b of lat.batches) {
      const root = toHex(b.root) as Hex;
      latestRoots.set(root, b.index);
      if (b.payload) for (const t of payloadTags(b.payload)) if (!latestTags.has(t)) latestTags.set(t, { index: b.index, root });
    }
    const baseFee = await this.chain.baseFee();
    for (const b of this.store.openBatches()) {
      if (latestRoots.has(b.root)) continue;
      if (!b.cancel && now - Math.floor(b.at / 1000) > this.cfg.landTimeoutSeconds) {
        const tx = await this.chain.signCancel(b.key, b.nonce, this.cancelFees(b, baseFee));
        this.store.cancel(b.root, tx);
        await this.chain.broadcast(tx.raw);
        this.lastSent.set(b.root, this.clock());
        report.cancelled.push(b.root);
      } else if (this.clock() - (this.lastSent.get(b.root) ?? b.at) >= this.cfg.resendSeconds * 1000) {
        await this.chain.broadcast((b.cancel ?? b.tx).raw);
        this.lastSent.set(b.root, this.clock());
      }
    }

    // (3) Entries whose tag another batch carries wait for it to be final; back in the queue if that batch is gone.
    for (const x of [...this.store.entries.values()]) {
      if (x.state === "queued") {
        const seen = latestTags.get(x.tag);
        if (seen) {
          this.store.shadow(x.hex, seen.index, seen.root);
          report.shadowed++;
        }
      } else if (x.state === "shadowed" && x.index! >= this.store.point.count && x.index! < lat.head.count) {
        // Only a different batch at that index sends it back, never a shorter stream: a lagging read must not.
        const root = lat.batches.find((b) => b.index === x.index);
        if (!root || (toHex(root.root) as Hex) !== x.root) {
          this.store.unshadow(x.hex);
          report.unshadowed++;
        }
      }
    }

    // (4) What the timetable says is due.
    const elapsed = this.lastTick === null ? 1 : Math.max(1, now - this.lastTick);
    this.lastTick = now;
    const gas = baseFee + this.cfg.priorityFeeWei;
    const slots = due(now, gas, this.cfg.schedule, { lastBaseWindow: this.store.lastBaseWindow, booked: this.store.placedSlots }, this.store.bookings, elapsed);
    for (const s of slots) {
      const id = slotId(s);
      const key = this.pickKey(s, latestRoots);
      if (key === null) {
        report.skipped.push(id);
        continue;
      }
      await this.post(s, key, baseFee);
      report.posted.push(id);
    }
    return report;
  }

  /** The slot's own key in rotation; a key with a post neither landed nor settled is passed over. */
  private pickKey(s: Slot, latestRoots: Map<Hex, number>): number | null {
    const n = this.chain.keyCount;
    const busy = new Set(this.store.openBatches().filter((b) => !latestRoots.has(b.root)).map((b) => b.key));
    const start = s.kind === "base" ? s.window % n : (hashSlot(slotId(s)) % n);
    for (let k = 0; k < n; k++) {
      const key = (start + k) % n;
      if (!busy.has(key)) return key;
    }
    return null;
  }

  private fees(baseFee: bigint): Fees {
    return { maxFeePerGas: baseFee * 2n + this.cfg.priorityFeeWei, maxPriorityFeePerGas: this.cfg.priorityFeeWei, gas: this.cfg.gasLimit };
  }

  /** A replacement must pay at least 10% more on both fields; this pays 25% more, and at least today's price. */
  private cancelFees(b: OurBatch, baseFee: bigint): Fees {
    const bump = (x: bigint) => (x * 125n) / 100n + 1n;
    const now = this.fees(baseFee);
    const prio = maxB(bump(b.tx.maxPriorityFeePerGas), now.maxPriorityFeePerGas);
    return { maxFeePerGas: maxB(bump(b.tx.maxFeePerGas), now.maxFeePerGas, prio), maxPriorityFeePerGas: prio, gas: 21_000n };
  }

  private async post(s: Slot, key: number, baseFee: bigint): Promise<void> {
    const queue = this.store.queued().map((x) => ({ entry: x.entry, source: x.source }));
    const { payload, placed } = assemble(queue, this.rnd);
    const nonce = this.nonces[key]!;
    const tx = await this.chain.signPost(key, nonce, payload, this.fees(baseFee));
    const root = toHex(chunkAddress(payload)) as Hex;
    this.store.place({ root, slot: slotId(s), entries: placed.map((e) => toHex(e) as Hex), key, nonce, at: this.clock(), tx });
    this.nonces[key] = nonce + 1;
    await this.chain.broadcast(tx.raw);
    this.lastSent.set(root, this.clock());
  }
}

function hexBytes(h: string): Bytes {
  return Uint8Array.from(Buffer.from(h.slice(2), "hex"));
}

function maxB(...xs: bigint[]): bigint {
  return xs.reduce((a, b) => (a > b ? a : b));
}

function hashSlot(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 16777619) >>> 0;
  return h;
}
