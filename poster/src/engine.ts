// The poster's loop, one tick at a time. Each tick: take in newly final batches; at the agreed safe block, find our
// batches that died and take apart a dead one only once one of its entries has landed in another batch of either
// poster set; at the agreed latest block, hold back entries another batch carries and keep each key's post in flight
// (sent again, raised, or cancelled at its margin); then sign again a dead batch whose key is free, and post what the
// timetable says is due. Sending follows SPEC §9: a sent payload is frozen, one unlanded post a poster key, nothing
// pending past its margin, one operator. When a batch goes out, from which key and at what fee depends only on the
// clock, the chain and the timetable: never on the queue.

import { BATCH_ENTRIES, chunkAddress, entryAt, fromHex, toHex, type Bytes } from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import type { BlockTag, StreamPoint, StreamSync } from "../../src/chain/index.ts";
import { assemble, checkShares, systemRandom, type Random, type Shares } from "./assemble.ts";
import { due, slotId, TILL_PLACES, type ScheduleConfig, type Slot } from "./schedule.ts";
import { entryId, type Attempt, type LastBatch, type OurBatch, type SignedTx, type Store } from "./store.ts";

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
  /**
   * Gas key k's postFor of `call` as a call at a block, on the send operator: null when it would land, else the
   * stream's refusal (Expired, BadSeq, ...). At the gas the transaction carries, so running out of it is a refusal
   * too. Throws when there is no answer. The operator sees the payload.
   */
  simulate(key: number, call: PostCall, at: BlockRef, gas: bigint): Promise<string | null>;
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
   * SPEC §9). Above the margin.
   */
  deadlineSeconds: number;
  /**
   * Required, no default (SPEC §9, P: 30 s): a post is sent only while the agreed latest block's time plus this is at
   * or before its deadline, and one still pending past that is replaced by a transaction that posts nothing.
   */
  marginSeconds: number;
  /** Nothing is sent unless the machine's clock is within this of the agreed latest block's time (SPEC §9, P: 10 s). */
  freshnessSeconds: number;
  /** A post pending this long (block time) since its current price was sent is raised 25% on both fees; twice at most. */
  stuckSeconds: number;
  /**
   * A pending post is simulated and sent again this often (block time): a lost broadcast, a node restart. A cancel
   * goes again every tick.
   */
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

/** Sending defaults the decisions give (P); the margin has none and must be set. */
export const SEND_DEFAULTS = { deadlineSeconds: 600, freshnessSeconds: 10, stuckSeconds: 6, resendSeconds: 30 } as const;

/** Fee raises a post may have at one nonce; a third failure is a cancel at the margin (D11). */
export const MAX_RAISES = 2;

export interface TickReport {
  finalised: number;
  /** Slots posted as new batches. */
  posted: string[];
  /** Dead batches signed again as the same bytes. */
  resigned: Hex[];
  /** Posts raised at their nonce. */
  raised: Hex[];
  cancelled: Hex[];
  /** Batches found dead this tick. */
  dead: Hex[];
  /** Dead batches taken apart, their entries back in the queue. */
  requeued: Hex[];
  /** Dead batches with no entry left waiting: never sent again. */
  retired: Hex[];
  shadowed: number;
  unshadowed: number;
  skipped: string[];
  /** The machine's clock was too far from the latest block's time: no post was sent. */
  vetoed: boolean;
  /** Simulations that got no answer: nothing sent for them. */
  unsimulated: number;
  /** This tick's posts carried filler only (the other side posted recently). */
  filler: boolean;
  /** A standby's state this tick; null for the main. */
  standby: "idle" | "active" | null;
}

/** The ids of a payload's 25 places, read through the library so the batch layout lives in one place. */
export function payloadIds(payload: Bytes): Hex[] {
  return Array.from({ length: BATCH_ENTRIES }, (_, k) => entryId(entryAt(payload, k)));
}

/** The largest fee whose raise stays at or under `ceiling`. */
function beforeRaise(ceiling: bigint): bigint {
  return (100n * ceiling - 1n) / 125n;
}

/** 25% more, and at least one more: a replacement must pay 10% more on both fields, so rounding never refuses it. */
export function raise(x: bigint): bigint {
  return (x * 125n) / 100n + 1n;
}

/** What one key's lane allows after this tick's upkeep. */
interface LaneState {
  /** No transaction of ours at this key unmined, and every post of the key landed or dead (rule 3). */
  free: boolean;
  /** A dead batch bound to this key, waiting to be signed again. */
  resign: OurBatch | null;
}

export class Engine {
  private lastTick: number | null = null;
  /** Per attempt, the block time its post was last sent at, and the price it was then. */
  private readonly sentAt = new Map<Attempt, { at: bigint; version: number; since: bigint }>();

  constructor(
    private readonly store: Store,
    private readonly chain: ChainPort,
    private readonly cfg: EngineConfig,
    private readonly clock: () => number = () => Date.now(),
    private readonly rnd: Random = systemRandom,
  ) {
    checkShares(cfg.tills);
    const whole = (v: unknown, min: number) => Number.isSafeInteger(v) && (v as number) >= min;
    if (!whole(cfg.marginSeconds, 1)) throw new Error("marginSeconds: required, a whole number of seconds above 0 (SPEC §9)");
    if (!whole(cfg.deadlineSeconds, cfg.marginSeconds + 1)) throw new Error("deadlineSeconds: a whole number of seconds above marginSeconds");
    if (!whole(cfg.freshnessSeconds, 0)) throw new Error("freshnessSeconds: a whole number of seconds");
    if (!whole(cfg.stuckSeconds, 1) || !whole(cfg.resendSeconds, 1)) throw new Error("stuckSeconds, resendSeconds: whole numbers of seconds above 0");
  }

  /**
   * Refuses to start when a gas key has sent anything the journal does not hold (it is used for nothing else, so the
   * journal is lost or another process sends with it), or the journal holds batches of a key the configuration lacks.
   * Sends nothing: the first tick sends again what is in flight, through the same checks as any send.
   */
  async init(): Promise<void> {
    for (const b of this.store.batches.values()) {
      if (b.key >= this.chain.keyCount) throw new Error(`the journal holds batches of poster key ${b.key}; the configuration has ${this.chain.keyCount}`);
    }
    for (let k = 0; k < this.chain.keyCount; k++) {
      const sent = await this.chain.nonce(k, "pending");
      if (sent > this.store.nextNonce(k)) throw new Error(`gas key ${k} has sent ${sent} transactions, the journal holds ${this.store.nextNonce(k)}`);
    }
  }

  private nowSeconds(): number {
    return Math.floor(this.clock() / 1000);
  }

  async tick(): Promise<TickReport> {
    const report: TickReport = {
      finalised: 0,
      posted: [],
      resigned: [],
      raised: [],
      cancelled: [],
      dead: [],
      requeued: [],
      retired: [],
      shadowed: 0,
      unshadowed: 0,
      skipped: [],
      vetoed: false,
      unsimulated: 0,
      filler: false,
      standby: null,
    };
    const now = this.nowSeconds();
    const sides = new Set([...this.chain.addresses, ...this.cfg.otherKeys].map(lower));

    // (1) Newly final batches, in order; stop at one whose payload no source gave (its tags are unknown).
    const fin = await this.chain.stream("finalized", { count: this.store.point.count, acc: hexBytes(this.store.point.acc) });
    let acc = hexBytes(this.store.point.acc);
    for (const b of fin.batches) {
      if (!b.payload) break;
      acc = accNext(acc, b);
      const ids = payloadIds(b.payload);
      const poster = lower(toHex(b.poster));
      this.noteElsewhere(toHex(b.root) as Hex, poster, ids, sides);
      this.store.final({ index: b.index, root: toHex(b.root) as Hex, ids, acc: toHex(acc) as Hex, poster, block: b.blockNumber, time: b.time });
      report.finalised++;
    }

    // (2) At the agreed safe block: a batch whose every post is past its deadline there, its root not in the stream
    // as of it, is dead (SPEC §9). A dead batch is taken apart only once one of its entries has landed in another
    // batch of either poster set; before that its entries could still show beside it, so it goes out again whole.
    const point = { count: this.store.point.count, acc: hexBytes(this.store.point.acc) };
    const safe = await this.chain.stream("safe", point);
    const safeRoots = new Set(safe.batches.map((b) => toHex(b.root) as Hex));
    for (const b of safe.batches) if (b.payload) this.noteElsewhere(toHex(b.root) as Hex, lower(toHex(b.poster)), payloadIds(b.payload), sides);
    for (const x of this.store.openBatches()) {
      if (safeRoots.has(x.root)) continue;
      const n = x.attempts.length;
      if (x.dead < n && x.attempts.every((a) => a.deadline < safe.block.time)) {
        this.store.dead(x.root, n, safe.block);
        report.dead.push(x.root);
      }
      if (x.dead < n) continue;
      if (this.waiting(x).length === 0) {
        this.store.apart(x.root);
        report.retired.push(x.root);
      } else if (x.elsewhere !== null) {
        this.store.apart(x.root);
        report.requeued.push(x.root);
      }
    }

    // (3) The agreed latest block: what has landed, and whether the machine's clock agrees with the chain's.
    const lat = await this.chain.stream("latest", point);
    const latestRoots = new Map<Hex, number>();
    const latestIds = new Map<Hex, { index: number; root: Hex }>();
    for (const b of lat.batches) {
      const root = toHex(b.root) as Hex;
      latestRoots.set(root, b.index);
      if (b.payload) for (const id of payloadIds(b.payload)) if (!latestIds.has(id)) latestIds.set(id, { index: b.index, root });
    }
    const fresh = Math.abs(this.clock() - Number(lat.block.time) * 1000) <= this.cfg.freshnessSeconds * 1000;
    report.vetoed = !fresh;
    const baseFee = await this.chain.baseFee();

    // Entries another batch carries (the same bytes: a tag under other bytes may be junk) wait for it to be final;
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

    // (4) Each key's posts in flight, whatever the role: what is pending is sent again, raised or cancelled.
    const lanes: LaneState[] = [];
    for (let k = 0; k < this.chain.keyCount; k++) lanes.push(await this.upkeep(k, lat, latestRoots, fresh, baseFee, report));

    // (5) The other side (§9), from the same agreed reads: its last batch and ours, final or latest. Seeing its batch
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

    // (6) A dead batch goes out again as the same bytes, on its own key once that key is free (SPEC §9: "this key's
    // next turn" until turns are built), before any new batch takes the key. One still open holds real entries (one
    // without was retired in (2)), so while filler only it waits (the other side may carry them) and its key still
    // posts filler: only our own batches landing after the other side's end filler-only, so an idle key could hold
    // it forever.
    if (fresh) {
      for (const [k, lane] of lanes.entries()) {
        if (!lane.free || !lane.resign || filler) continue;
        await this.sign(lane.resign, lat, baseFee, report);
        report.resigned.push(lane.resign.root);
        lanes[k] = { free: false, resign: null };
      }
    }

    // (7) What the timetable says is due. Booked items due before the other side's last batch were its to post.
    const posted = {
      lastBaseWindow: this.store.lastBaseWindow,
      booked: this.store.placedSlots,
      bookedCount: this.store.bookedCount,
      ...(lastOther ? { bookedFrom: Number(lastOther.time) } : {}),
    };
    const slots = due(now, gas, this.cfg.schedule, posted, this.store.bookings, elapsed);
    for (const s of slots) {
      const id = slotId(s);
      // While filler only, booked slots wait (never dropped): their capacity is for real entries. Nothing is sent
      // under the freshness veto; the slot is due again on the next tick.
      if (!fresh || (filler && s.kind === "booked")) {
        report.skipped.push(id);
        continue;
      }
      const key = this.pickKey(s, lanes);
      if (key === null) {
        report.skipped.push(id);
        continue;
      }
      const queue = filler ? [] : this.store.queued().map((x) => ({ entry: x.entry, source: x.source }));
      const { payload, placed } = assemble(queue, this.sharesFor(s), this.rnd, this.cfg.spareToTills ?? true);
      const root = toHex(chunkAddress(payload)) as Hex;
      // Frozen before any operator sees it: a simulation shows it as much as a broadcast does.
      this.store.freeze({ root, slot: id, payload: toHex(payload) as Hex, entries: placed.map((e) => toHex(e) as Hex), key, at: this.clock() });
      await this.sign(this.store.batches.get(root)!, lat, baseFee, report);
      lanes[key] = { free: false, resign: null };
      report.posted.push(id);
    }
    return report;
  }

  /** Records, once, that one of an open batch's places landed in another batch of either poster set. */
  private noteElsewhere(root: Hex, poster: Hex, ids: Hex[], sides: Set<Hex>): void {
    if (!sides.has(poster)) return;
    for (const id of ids) {
      const x = this.store.openBatchWith(id);
      if (x && x.root !== root && x.elsewhere === null) this.store.elsewhere(x.root, id);
    }
  }

  /** A batch's real entries still waiting on it. */
  private waiting(x: OurBatch): Hex[] {
    return x.entries.filter((e) => {
      const w = this.store.entries.get(e);
      return w !== undefined && w.state === "placed" && w.root === x.root;
    });
  }

  /**
   * One key's lane. Its posts still pending (their gas nonces not spent at the latest block), lowest first: one whose
   * batch landed from another sender is cancelled (ours would be refused BadSeq); one past its margin is cancelled;
   * one behind a cancelled post that did not land is cancelled too, since it would follow it into BadSeq. Cancels go
   * out highest nonce first, so no later post is ever mined behind the cancel that dooms it. The lowest live post is
   * sent again when due, raised when stuck, each time simulated first; a refused simulation is a cancel.
   */
  private async upkeep(k: number, lat: StreamSync, landedNow: Map<Hex, number>, fresh: boolean, baseFee: bigint, report: TickReport): Promise<LaneState> {
    const spent = await this.chain.nonce(k, lat.block);
    const next = this.store.nextNonce(k);
    if (spent > next) throw new Error(`gas key ${k} has sent ${spent} transactions, the journal holds ${next}`);
    const T = lat.block.time;
    const landed = (a: Attempt) => landedNow.has(a.root) || this.store.batches.get(a.root)!.outcome === "final";
    const pending = this.store.lane(k).filter((a) => a.nonce >= spent);
    const cancels: Attempt[] = [];
    let doomed = false;
    let send: Attempt | null = null;
    for (const a of pending) {
      if (a.cancel) doomed ||= !landed(a);
      else if (landed(a)) cancels.push(a);
      else if (doomed || T + BigInt(this.cfg.marginSeconds) > a.deadline) {
        cancels.push(a);
        doomed = true;
      } else send ??= a;
      // Only the lowest unlanded post is sent or simulated: one after it means something only once it has landed.
      // Every unlanded post before this one either doomed it or is `send`.
    }

    if (send !== null && fresh) {
      const s = this.sentAt.get(send);
      const raiseDue = s !== undefined && s.version === send.txs.length - 1 && T - s.since >= BigInt(this.cfg.stuckSeconds) && send.txs.length <= MAX_RAISES;
      if (raiseDue) {
        const cur = send.txs[send.txs.length - 1]!;
        const call = this.callOf(send);
        const fees = { maxFeePerGas: raise(cur.maxFeePerGas), maxPriorityFeePerGas: raise(cur.maxPriorityFeePerGas), gas: this.cfg.gasLimit };
        this.store.bump(send, await this.chain.signPostFor(k, send.nonce, call, fees));
        report.raised.push(send.root);
      }
      // Sent when raised, when its current price has not gone out yet (a raise with no simulation answer, a restart),
      // and again every resendSeconds.
      if (raiseDue || s === undefined || s.version !== send.txs.length - 1 || T - s.at >= BigInt(this.cfg.resendSeconds)) {
        const verdict = await this.simulate(send, lat, report);
        if (verdict === "refused") {
          // Everything after it would follow it into BadSeq: cancelled with it.
          for (const a of pending) if (a.nonce >= send.nonce && !a.cancel && !cancels.includes(a)) cancels.push(a);
          send = null;
        } else if (verdict === "unanswered") send = null;
      } else send = null;
    } else send = null;

    // A cancel goes out every tick until its nonce is spent: it carries no payload, sending it again is free, and a
    // lost one must not wait a resend period out of the margin.
    const withCancel = pending.filter((a) => a.cancel || cancels.includes(a)).sort((a, b) => b.nonce - a.nonce);
    for (const a of withCancel) {
      if (!a.cancel) {
        this.store.cancel(a, await this.chain.signCancel(k, a.nonce, this.cancelFees(a.txs[a.txs.length - 1]!, baseFee)));
        report.cancelled.push(a.root);
      } else if (a.cancel.maxFeePerGas < baseFee + this.cfg.priorityFeeWei) {
        // The market passed it: at that price it pays less than the tip, or cannot be mined at all. A re-price posts
        // nothing either.
        this.store.cancel(a, await this.chain.signCancel(k, a.nonce, this.cancelFees(a.cancel, baseFee)));
      }
      await this.chain.broadcast(a.cancel!.raw);
    }

    if (send !== null) {
      const version = send.txs.length - 1;
      await this.chain.broadcast(send.txs[version]!.raw);
      const s = this.sentAt.get(send);
      this.sentAt.set(send, { at: T, version, since: s && s.version === version ? s.since : T });
    }

    // Rule 3: a new Post for this key only when none of its posts is neither landed nor dead, and no transaction of
    // ours at this key is still unmined (a nonce left open would hold every later one back).
    let resign: OurBatch | null = null;
    let free = spent === next;
    for (const x of this.store.openBatches()) {
      if (x.key !== k) continue;
      if (x.dead < x.attempts.length) free &&= landedNow.has(x.root);
      else resign ??= x;
    }
    return { free, resign };
  }

  /** The call an attempt carries, rebuilt from the journal: the same bytes every time. */
  private callOf(a: Attempt): PostCall {
    return { payload: fromHex(this.store.batches.get(a.root)!.payload), seq: a.seq, deadline: a.deadline, sig: fromHex(a.sig) };
  }

  /** Simulates an attempt's call at the agreed latest block; a refusal cancels nothing by itself. */
  private async simulate(a: Attempt, lat: StreamSync, report: TickReport): Promise<"ok" | "refused" | "unanswered"> {
    try {
      return (await this.chain.simulate(a.key, this.callOf(a), lat.block, this.cfg.gasLimit)) === null ? "ok" : "refused";
    } catch {
      report.unsimulated++;
      return "unanswered";
    }
  }

  /**
   * A new Post for a frozen batch on its key, with the key's seq and a deadline from the latest block's time, its
   * transaction at the key's next nonce: journaled, simulated, then sent. A refused simulation is cancelled at once
   * (its nonce must be spent); one with no answer stays journaled and the next tick's upkeep sends it.
   */
  private async sign(x: OurBatch, lat: StreamSync, baseFee: bigint, report: TickReport): Promise<void> {
    const k = x.key;
    const payload = fromHex(x.payload);
    const seq = this.countAt(k, lat);
    const deadline = lat.block.time + BigInt(this.cfg.deadlineSeconds);
    const sig = await this.chain.signPost(k, chunkAddress(payload), deadline, seq);
    const nonce = this.store.nextNonce(k);
    const tx = await this.chain.signPostFor(k, nonce, { payload, seq, deadline, sig }, this.fees(baseFee));
    this.store.attempt(x.root, { seq, deadline, sig: toHex(sig) as Hex, nonce }, tx);
    const a = x.attempts[x.attempts.length - 1]!;
    const verdict = await this.simulate(a, lat, report);
    if (verdict === "refused") {
      this.store.cancel(a, await this.chain.signCancel(k, nonce, this.cancelFees(tx, baseFee)));
      report.cancelled.push(x.root);
      await this.chain.broadcast(a.cancel!.raw);
    } else if (verdict === "ok") {
      await this.chain.broadcast(tx.raw);
      this.sentAt.set(a, { at: lat.block.time, version: 0, since: lat.block.time });
    }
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

  /** The slot's own key in rotation; a key that is not free is passed over. */
  private pickKey(s: Slot, lanes: LaneState[]): number | null {
    const n = this.chain.keyCount;
    const start = s.kind === "base" ? s.window % n : (hashSlot(slotId(s)) % n);
    for (let k = 0; k < n; k++) {
      const key = (start + k) % n;
      if (lanes[key]!.free) return key;
    }
    return null;
  }

  /**
   * From configuration and the published ceiling, never the queue (D11): twice the base fee plus the tip, capped
   * where two raises still fit under the ceiling; never below what lands in the latest block. Above the ceiling
   * (the timetable's hourly minimum) that floor is over it.
   */
  private fees(baseFee: bigint): Fees {
    const cap = beforeRaise(beforeRaise(this.cfg.schedule.feeCeilingWei));
    const floor = baseFee + this.cfg.priorityFeeWei;
    const want = baseFee * 2n + this.cfg.priorityFeeWei;
    // The floor keeps the tip under the max fee.
    return { maxFeePerGas: maxB(floor, want < cap ? want : cap), maxPriorityFeePerGas: this.cfg.priorityFeeWei, gas: this.cfg.gasLimit };
  }

  /** A replacement for `over` at its nonce: 25% more on both fields, and at least today's price. */
  private cancelFees(over: SignedTx, baseFee: bigint): Fees {
    const market = baseFee * 2n + this.cfg.priorityFeeWei;
    const prio = maxB(raise(over.maxPriorityFeePerGas), this.cfg.priorityFeeWei);
    return { maxFeePerGas: maxB(raise(over.maxFeePerGas), market, prio), maxPriorityFeePerGas: prio, gas: 21_000n };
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
