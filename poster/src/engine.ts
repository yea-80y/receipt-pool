// The poster's loop, one tick at a time. Each tick: take in newly final batches (the entries in them, our batches
// settled, held entries resolved); look at the latest stream (our batches landed or not, entries another batch
// carries held back); then post what the timetable says is due. When a batch goes out, from which key and at what
// fee depends only on the clock, the chain and the timetable: never on the queue.

import { BATCH_ENTRIES, chunkAddress, entryAt, toHex, type Bytes } from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import type { BlockTag, StreamPoint, StreamSync } from "../../src/chain/index.ts";
import { assemble, checkShares, systemRandom, type Random, type Shares } from "./assemble.ts";
import { due, slotId, TILL_PLACES, type ScheduleConfig, type Slot } from "./schedule.ts";
import { entryId, type LastBatch, type OurBatch, type SignedTx, type Store } from "./store.ts";

type Hex = `0x${string}`;

export interface Fees {
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  gas: bigint;
}

/** A block as an agreed read named it: calls about it are pinned to its hash. */
export interface BlockRef {
  number: bigint;
  hash: Bytes;
}

/** One signed batch as postFor carries it: the payload, the poster key's seq and deadline, its Post signature. */
export interface PostCall {
  payload: Bytes;
  seq: number;
  deadline: bigint;
  sig: Bytes;
}

/**
 * What the engine needs from the chain; the real one is RpcChain, tests use their own. Key k is a pair: poster key k
 * signs Post and nothing else, gas key k sends that poster key's postFor (and its replacements) and nothing else.
 */
export interface ChainPort {
  readonly keyCount: number;
  /** The poster keys' addresses, lowercase, in key order: the batches are theirs. */
  readonly addresses: readonly Hex[];
  /** The latest block's base fee. */
  baseFee(): Promise<bigint>;
  /** Gas key k's next nonce, counting the transactions the send operator holds ("pending"), or as of a block. */
  nonce(key: number, at: "pending" | BlockRef): Promise<number>;
  stream(tag: BlockTag, from: StreamPoint): Promise<StreamSync>;
  /** Poster key k's signature of Post(root, deadline, seq) (deterministic); nothing is sent. */
  signPost(key: number, root: Bytes, deadline: bigint, seq: number): Promise<Bytes>;
  /** Gas key k's postFor of `call` at `nonce` (deterministic); nothing is sent. */
  signPostFor(key: number, nonce: number, call: PostCall, fees: Fees): Promise<SignedTx>;
  /** Gas key k's replacement for `nonce` that posts nothing (a zero-value transfer to itself). */
  signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx>;
  /** Broadcasts; null when taken (or already known), else the refusal. */
  broadcast(raw: Hex): Promise<string | null>;
}

export interface EngineConfig {
  schedule: ScheduleConfig;
  priorityFeeWei: bigint;
  /** Fixed, never estimated: an estimate would follow the content. */
  gasLimit: bigint;
  /**
   * A post's deadline: the agreed latest block's time plus this, never the machine's clock (until turns decide it,
   * SPEC §9).
   */
  deadlineSeconds: number;
  /** A post not in the latest stream this long after it was signed is cancelled. */
  landTimeoutSeconds: number;
  /** A post or cancel not seen yet is sent again this often (a lost broadcast, a node restart). */
  resendSeconds: number;
  /** "main" posts on the timetable; "standby" only while the main's keys have been silent long enough (§9). */
  role: "main" | "standby";
  /** The other side's published poster addresses: the main's for a standby, the standby's for the main. */
  otherKeys: readonly Hex[];
  /** After a batch from the other side: filler only until this many blocks have passed with none (§9 handover). */
  handoverQuietBlocks: bigint;
  /** A standby takes over after this many whole windows with no batch from the main: under / above the ceiling. */
  standbyWindows: { under: number; over: number };
  /** Places of every base batch each till is sure of (lowercase address -> places, at most 18 in all). */
  tills: Shares;
  /**
   * Places still free after the shares go to tills' waiting entries (default, the spec's practice). Off: they stay
   * filler, so the poster cannot see one till's backlog in another's places (for tills sending at a fixed rate).
   */
  spareToTills?: boolean;
}

export const ROLE_DEFAULTS = {
  role: "main",
  otherKeys: [],
  // 10 minutes of 0.2-second blocks: longer than a post takes to land or be cancelled.
  handoverQuietBlocks: 3000n,
  standbyWindows: { under: 7, over: 13 },
} as const satisfies Pick<EngineConfig, "role" | "otherKeys" | "handoverQuietBlocks" | "standbyWindows">;

export interface TickReport {
  finalised: number;
  posted: string[];
  cancelled: Hex[];
  requeued: Hex[];
  shadowed: number;
  unshadowed: number;
  skipped: string[];
  /** This tick's posts carried filler only (the other side posted recently). */
  filler: boolean;
  /** A standby's state this tick; null for the main. */
  standby: "idle" | "active" | null;
}

/** The ids of a payload's 25 places, read through the library so the batch layout lives in one place. */
export function payloadIds(payload: Bytes): Hex[] {
  return Array.from({ length: BATCH_ENTRIES }, (_, k) => entryId(entryAt(payload, k)));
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
  ) {
    checkShares(cfg.tills);
    if (!Number.isSafeInteger(cfg.deadlineSeconds) || cfg.deadlineSeconds < 1) throw new Error("deadlineSeconds: a whole number of seconds above 0");
  }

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
    const report: TickReport = { finalised: 0, posted: [], cancelled: [], requeued: [], shadowed: 0, unshadowed: 0, skipped: [], filler: false, standby: null };
    const now = this.nowSeconds();

    // (1) Newly final batches, in order; stop at one whose payload no source gave (its tags are unknown).
    const fin = await this.chain.stream("finalized", { count: this.store.point.count, acc: hexBytes(this.store.point.acc) });
    let acc = hexBytes(this.store.point.acc);
    for (const b of fin.batches) {
      if (!b.payload) break;
      acc = accNext(acc, b);
      this.store.final({
        index: b.index,
        root: toHex(b.root) as Hex,
        ids: payloadIds(b.payload),
        acc: toHex(acc) as Hex,
        poster: lower(toHex(b.poster)),
        block: b.blockNumber,
        time: b.time,
      });
      report.finalised++;
    }

    // (2) A cancelled post's entries go back only when its nonce is spent at the final block and its root is not in
    // the final stream there: then nothing can bring the post back. Going back on a merely mined cancel could put
    // them in the stream twice, if a reorg dropped the cancel and brought the post back.
    // (Only cancelled ones are asked about, to save calls: the rule holds for any post, and only these can fail it.)
    const finalRoots = new Set(fin.batches.map((b) => toHex(b.root) as Hex));
    for (const b of this.store.openBatches()) {
      if (!b.cancel || finalRoots.has(b.root)) continue;
      if ((await this.chain.nonce(b.key, fin.block)) > b.nonce) {
        this.store.requeue(b.root);
        report.requeued.push(b.root);
      }
    }
    const lat = await this.chain.stream("latest", { count: this.store.point.count, acc: hexBytes(this.store.point.acc) });
    const latestRoots = new Map<Hex, number>();
    const latestIds = new Map<Hex, { index: number; root: Hex }>();
    for (const b of lat.batches) {
      const root = toHex(b.root) as Hex;
      latestRoots.set(root, b.index);
      if (b.payload) for (const id of payloadIds(b.payload)) if (!latestIds.has(id)) latestIds.set(id, { index: b.index, root });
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

    // (3) Entries another batch carries (the same bytes: a tag under other bytes may be junk) wait for it to be final;
    // back in the queue if that batch is gone.
    for (const x of [...this.store.entries.values()]) {
      if (x.state === "queued") {
        const seen = latestIds.get(x.id);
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

    // (4) The other side (§9), from the same agreed reads: its last batch and ours, final or latest. Seeing its batch
    // since our own last means filler only; real entries again once it has been quiet for handoverQuietBlocks. The
    // same entry in two posters' batches would mark it as real, so neither may post one the other might also post.
    const elapsed = this.lastTick === null ? 1 : Math.max(1, now - this.lastTick);
    this.lastTick = now;
    const gas = baseFee + this.cfg.priorityFeeWei;
    const lastOwn = this.lastOf(new Set(this.chain.addresses.map(lower)), lat);
    const lastOther = this.lastOf(new Set(this.cfg.otherKeys.map(lower)), lat);
    const filler = lastOther !== null && ((lastOwn === null || lastOther.index > lastOwn.index) || lat.block.number - lastOther.block < this.cfg.handoverQuietBlocks);
    report.filler = filler;
    if (this.cfg.role === "standby") {
      // Silent whole windows of the main, by chain time; a main batch ends it at once. A main never seen: no trigger.
      const W = this.cfg.schedule.windowSeconds;
      const silent = lastOther === null ? -1 : Math.floor(Number(lat.block.time) / W) - Math.floor(Number(lastOther.time) / W) - 1;
      const need = gas <= this.cfg.schedule.feeCeilingWei ? this.cfg.standbyWindows.under : this.cfg.standbyWindows.over;
      report.standby = silent >= need ? "active" : "idle";
      if (report.standby === "idle") return report;
    }

    // (5) What the timetable says is due. Booked items due before the other side's last batch were its to post.
    const posted = {
      lastBaseWindow: this.store.lastBaseWindow,
      booked: this.store.placedSlots,
      bookedCount: this.store.bookedCount,
      ...(lastOther ? { bookedFrom: Number(lastOther.time) } : {}),
    };
    const slots = due(now, gas, this.cfg.schedule, posted, this.store.bookings, elapsed);
    for (const s of slots) {
      const id = slotId(s);
      // While filler only, booked slots wait (never dropped): their capacity is for real entries.
      if (filler && s.kind === "booked") {
        report.skipped.push(id);
        continue;
      }
      const key = this.pickKey(s, latestRoots);
      if (key === null) {
        report.skipped.push(id);
        continue;
      }
      await this.post(s, key, baseFee, filler, lat);
      report.posted.push(id);
    }
    return report;
  }

  /** The last batch, final or latest, from any of `keys`. */
  private lastOf(keys: Set<Hex>, lat: StreamSync): LastBatch | null {
    let best: LastBatch | null = null;
    for (const [p, l] of this.store.lastBy) if (keys.has(p) && (!best || l.index > best.index)) best = l;
    for (const b of lat.batches) {
      if (keys.has(lower(toHex(b.poster))) && (!best || b.index > best.index)) best = { index: b.index, block: b.blockNumber, time: b.time };
    }
    return best;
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

  /** A base batch: every till its share. A booked batch: every till place to the till that booked it. */
  private sharesFor(s: Slot): Shares {
    if (s.kind === "base") return this.cfg.tills;
    const b = this.store.bookings.find((x) => x.id === s.booking);
    return b ? new Map([[b.till, TILL_PLACES]]) : new Map();
  }

  /** Poster key k's batches in the stream as of a latest read: the final ones taken in, then those the read adds. */
  private countAt(key: number, lat: StreamSync): number {
    const who = this.chain.addresses[key]!;
    return (this.store.countBy.get(who) ?? 0) + lat.batches.filter((b) => lower(toHex(b.poster)) === who).length;
  }

  private async post(s: Slot, key: number, baseFee: bigint, fillerOnly: boolean, lat: StreamSync): Promise<void> {
    const queue = fillerOnly ? [] : this.store.queued().map((x) => ({ entry: x.entry, source: x.source }));
    const { payload, placed } = assemble(queue, this.sharesFor(s), this.rnd, this.cfg.spareToTills ?? true);
    const nonce = this.nonces[key]!;
    const root = chunkAddress(payload);
    // The seq is the poster key's count in the stream: a key has no earlier post in flight when it is picked.
    const seq = this.countAt(key, lat);
    const deadline = lat.block.time + BigInt(this.cfg.deadlineSeconds);
    const sig = await this.chain.signPost(key, root, deadline, seq);
    const tx = await this.chain.signPostFor(key, nonce, { payload, seq, deadline, sig }, this.fees(baseFee));
    this.store.place({ root: toHex(root) as Hex, slot: slotId(s), entries: placed.map((e) => toHex(e) as Hex), key, nonce, at: this.clock(), tx });
    this.nonces[key] = nonce + 1;
    await this.chain.broadcast(tx.raw);
    this.lastSent.set(toHex(root) as Hex, this.clock());
  }
}

const lower = (h: string) => h.toLowerCase() as Hex;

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
