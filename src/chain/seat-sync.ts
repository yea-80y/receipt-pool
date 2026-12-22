// The seat book's sales of one event, read at one finalised block from two RPC operators, and a door's whole sync on
// schema 2 at that same block (§5 to §7 of the spec).
//
// What is trusted and what is proven. Only the event's head of sales (headOf) is asked of both operators, at the
// agreed block by hash, and must be byte-identical. Everything else comes from ONE source at a time and is proven
// against it: the event's seat count (events) and where its sales are (soldBlocks) from one operator, then the Sold
// logs of those blocks from a caller's source or from that operator. The logs count only when they fold from a head
// already proven (or the start) to exactly the agreed head (salesFromLogs). A source that errs, answers outside the
// protocol or gives logs that do not prove is passed over and the next one tried; so a wrong answer can cost a
// request, never give another list of sales.
//
// The door's sync (syncDoorV2) reads the registry, the stream's head, the batches of the keys the reader rule asks
// for and the seat book's sales, all at the one block, and reads again until the rule asks for nothing more.

import { assertLength, equal, toHex, type Bytes } from "../bytes.ts";
import { decodeRecords } from "../records.ts";
import { CheckpointMismatch, type RegistryVersion } from "../reader.ts";
import type { DoorPins } from "../door.ts";
import { buildDoorViewV2, type DoorStatesV2, type DoorSyncV2, type DoorViewV2 } from "../door-v2.ts";
import { CheckpointNotResumable, type PosterBatch } from "../reader-v2.ts";
import type { CheckpointV2 } from "../checkpoint-v2.ts";
import { SALES_FINGERPRINT_SIZE, SALES_START, type SalesHead, type SeatSale } from "../seatbook.ts";
import { AbiError, CALLS, DECODE } from "./abi.ts";
import { RpcError, Stopped, checkSignal, data, hex, hexQuantity, quantity, untilStopped } from "./rpc.ts";
import { SEAT_CALLS, SEAT_DECODE, SOLD_TOPIC, SalesProofError, blocksOfSales, salesFromLogs, type SoldLogAt, type SoldSeat } from "./seat-abi.ts";
import {
  BlockUnavailable,
  OWN_START,
  SyncError,
  agreed,
  agreedBlock,
  decoded,
  fillPayloads,
  notBelowOk,
  ownLimits,
  postersAt,
  refuseBelow,
  send,
  snapshotAt,
  stoppable,
  type AgreedBlock,
  type NotBelow,
  type Operator,
  type PayloadSource,
  type Stoppable,
  type StreamBatchRecord,
} from "./sync.ts";

/**
 * Another place an event's Sold logs may come from (an indexer, a mirror): given the book, the event and the blocks
 * an operator's soldBlocks names, the logs of the event in those blocks, or null. What it gives counts only when it
 * proves; one that throws or gives what does not prove is passed over.
 */
export type SalesSource = (book: Bytes, eventKey: Bytes, blocks: readonly bigint[]) => Promise<SoldLogAt[] | null>;

export interface SeatSalesOptions extends Stoppable {
  /** Seats per soldBlocks call (default 1,000). */
  soldBlocksPerCall?: number;
  /**
   * The most sales read past the starting head (default 100,000). More fails the read ("too-many-sales") before
   * anything but the head is asked: the sales are never cut short.
   */
  maxSales?: number;
  /**
   * The most seats a source may name for the event (default 1,000,000). The count comes from one source and sizes
   * the soldBlocks paging, so a source that names more is passed over, never paged through.
   */
  maxSeats?: number;
  /** eth_getLogs requests (one block each) per JSON-RPC batch (default 100). */
  logBlocksPerCall?: number;
  /** Tried before each operator's own logs, in order. */
  salesSources?: SalesSource[];
}

export interface SeatSalesSync {
  block: { number: bigint; hash: Bytes; time: bigint };
  /** The event's head of sales in the book at that block, from both operators. */
  head: SalesHead;
  /** Where the read started: the head given, or the start. */
  from: SalesHead;
  /** The sales from index from.count to head.count - 1, in the book's order, proven against `head`. */
  sales: SeatSale[];
}

interface SeatLimits {
  perCall: number;
  maxSales: number;
  maxSeats: number;
  logsPerCall: number;
  sources: SalesSource[];
}

/** The limits of a read of a seat book, from the options; misuse throws before anything is asked. */
function seatLimits(o: SeatSalesOptions, signal: AbortSignal | undefined): SeatLimits {
  const l: SeatLimits = {
    perCall: o.soldBlocksPerCall ?? 1000,
    maxSales: o.maxSales ?? 100_000,
    maxSeats: o.maxSeats ?? 1_000_000,
    logsPerCall: o.logBlocksPerCall ?? 100,
    sources: (o.salesSources ?? []).map((source) =>
      signal
        ? (book, eventKey, blocks) => {
            checkSignal(signal);
            return untilStopped(source(book, eventKey, blocks), signal);
          }
        : source,
    ),
  };
  const whole = (v: number, min: number, what: string) => {
    if (!Number.isSafeInteger(v) || v < min) throw new Error(`${what} must be a whole number of at least ${min}`);
  };
  whole(l.perCall, 1, "soldBlocksPerCall");
  whole(l.maxSales, 0, "maxSales");
  whole(l.maxSeats, 0, "maxSeats");
  whole(l.logsPerCall, 1, "logBlocksPerCall");
  return l;
}

/** Why an operator, as a source, failed: an answer outside the protocol or the ABI, or logs that do not prove. */
function reason(e: unknown): string {
  if (e instanceof RpcError || e instanceof AbiError || e instanceof SalesProofError) return e.message;
  throw e;
}

/**
 * Where one operator says the event's sales from index `fromIndex` on are: the blocks its soldBlocks answers name,
 * paged over every seat its events answer gives the event, ascending and each once. A sale named in a block after
 * the one the read is at cannot be (the answers are asked at that block): the operator fails as a source.
 */
async function blocksFrom(
  op: Operator,
  ab: AgreedBlock,
  book: Bytes,
  eventKey: Bytes,
  fromIndex: number,
  limits: SeatLimits,
): Promise<bigint[]> {
  const [e] = await send(op, [ab.call(book, SEAT_CALLS.events(eventKey))]);
  const seats = SEAT_DECODE.eventSeats(data(e, "events"));
  if (seats > limits.maxSeats) throw new RpcError(`the book names ${seats} seats, more than ${limits.maxSeats}`);
  const sold: SoldSeat[] = [];
  for (let s = 0; s < seats; s += limits.perCall) {
    const n = Math.min(limits.perCall, seats - s);
    const [r] = await send(op, [ab.call(book, SEAT_CALLS.soldBlocks(eventKey, s, n))]);
    sold.push(...SEAT_DECODE.soldBlocks(data(r, "soldBlocks"), n));
  }
  for (const x of sold) {
    if (x !== null && x.block > ab.at.number) throw new RpcError(`a sale in block ${x.block}, after the block read (${ab.at.number})`);
  }
  return blocksOfSales(sold, fromIndex);
}

/** One log as an operator returned it for block `n`: checked whole, or the operator fails as a source. */
function soldLogAt(l: unknown, book: Bytes, eventKey: Bytes, n: bigint): SoldLogAt {
  const what = `a log of block ${n}`;
  if (typeof l !== "object" || l === null) throw new RpcError(`${what} is not an object`);
  const x = l as { address?: unknown; topics?: unknown; data?: unknown; blockNumber?: unknown; removed?: unknown };
  // A log the node took back (a reorganised block) is never one of the event's sales. Absent counts as not removed.
  if (x.removed !== undefined && x.removed !== false) throw new RpcError(`${what} is marked removed`);
  if (!equal(data(x.address, `${what}: address`), book)) throw new RpcError(`${what} is from another address`);
  if (!Array.isArray(x.topics) || x.topics.length !== 2) throw new RpcError(`${what} has not two topics`);
  if (!equal(data(x.topics[0], `${what}: topic 0`), SOLD_TOPIC)) throw new RpcError(`${what} is not a Sold log`);
  if (!equal(data(x.topics[1], `${what}: topic 1`), eventKey)) throw new RpcError(`${what} is another event's`);
  if (quantity(x.blockNumber, `${what}: block`) !== n) throw new RpcError(`${what} says it is in another block`);
  return { block: n, data: data(x.data, `${what}: data`) };
}

/**
 * The event's Sold logs in each of `blocks`, from one operator, `perCall` blocks to a JSON-RPC batch.
 *
 * Each block is asked by NUMBER (fromBlock = toBlock = the block), and never one above the block the read is at
 * (blocksFrom refuses those). eth_getLogs also takes one blockHash (EIP-234), but those blocks' hashes are not known
 * without a request each. A number at or below the agreed finalised block names a block that cannot change; and a
 * wrong answer cannot pass anyway, because the logs count only when they fold to the head both operators agreed on
 * at that block, and the fold covers each sale's block. Every log returned is checked (soldLogAt): one that fails
 * makes the whole answer a failed source, never a log dropped into the proof or skipped.
 */
async function logsFrom(op: Operator, book: Bytes, eventKey: Bytes, blocks: readonly bigint[], perCall: number): Promise<SoldLogAt[]> {
  const out: SoldLogAt[] = [];
  for (let s = 0; s < blocks.length; s += perCall) {
    const part = blocks.slice(s, s + perCall);
    const got = await send(
      op,
      part.map((n) => ({
        method: "eth_getLogs",
        params: [{ address: hex(book), fromBlock: hexQuantity(n), toBlock: hexQuantity(n), topics: [hex(SOLD_TOPIC), hex(eventKey)] }],
      })),
    );
    part.forEach((n, k) => {
      const list = got[k];
      if (!Array.isArray(list)) throw new RpcError(`the logs of block ${n} are not a list`);
      for (const l of list) out.push(soldLogAt(l, book, eventKey, n));
    });
  }
  return out;
}

/** What a caller's source gave, as logs: a list of (block, bytes), or the source fails. */
function givenLogs(logs: unknown): SoldLogAt[] {
  if (!Array.isArray(logs)) throw new Error("gave no logs");
  return logs.map((l, k) => {
    const x = l as Partial<SoldLogAt> | null;
    if (typeof x?.block !== "bigint" || !(x.data instanceof Uint8Array)) throw new Error(`log ${k} is not a block and bytes`);
    return { block: x.block, data: x.data.slice() };
  });
}

const sameList = (a: readonly bigint[], b: readonly bigint[]) => a.length === b.length && a.every((x, k) => x === b[k]);

/**
 * The event's sales in the book at the agreed block, from the proven head `from` on. (1) headOf from both operators,
 * byte for byte. (2) The bounds: a head below `from`, or more sales past it than maxSales, fails before anything else
 * is asked; a head at `from` asks nothing more, and its fingerprint must still be `from`'s. (3) Otherwise, for each
 * operator in turn: where it says the sales are, then the logs of those blocks from the caller's sources (once for
 * each list of blocks) and from that operator, until one source's logs prove. Internal.
 */
async function salesAt(
  ops: [Operator, Operator],
  ab: AgreedBlock,
  book: Bytes,
  eventKey: Bytes,
  from: SalesHead,
  limits: SeatLimits,
): Promise<{ head: SalesHead; from: SalesHead; sales: SeatSale[] }> {
  const [h] = await agreed(ops, [ab.call(book, SEAT_CALLS.headOf(eventKey))], () => "headOf()");
  const head = decoded(() => SEAT_DECODE.headOf(h!));
  if (head.count < from.count) {
    throw new SyncError("head-below-checkpoint", `the book shows ${head.count} sales, the checkpoint read ${from.count}`);
  }
  if (head.count - from.count > limits.maxSales) {
    throw new SyncError("too-many-sales", `the book has ${head.count - from.count} sales to read, more than ${limits.maxSales}`);
  }
  const done = (sales: SeatSale[]) => ({ head, from, sales });
  if (head.count === from.count) {
    try {
      return done(salesFromLogs(from, head, []));
    } catch (e) {
      if (e instanceof SalesProofError) throw new SyncError("sales-not-proven", `the checkpoint is not the book's head at ${from.count} sales`);
      throw e;
    }
  }

  const failures: string[] = [];
  const triedBlocks: bigint[][] = [];
  let unavailable = 0;
  for (const op of ops) {
    // An operator that gives no logs is still asked where the sales are when a caller's source may give the logs.
    if (op.noLogs && limits.sources.length === 0) {
      failures.push(`${op.name}: gives no logs`);
      continue;
    }
    let blocks: bigint[];
    try {
      blocks = await blocksFrom(op, ab, book, eventKey, from.count, limits);
    } catch (e) {
      if (e instanceof BlockUnavailable) unavailable++;
      failures.push(`${op.name}: ${reason(e)}`);
      continue;
    }
    if (!triedBlocks.some((t) => sameList(t, blocks))) {
      triedBlocks.push(blocks);
      for (const [k, source] of limits.sources.entries()) {
        try {
          return done(salesFromLogs(from, head, givenLogs(await source(book.slice(), eventKey.slice(), blocks.slice()))));
        } catch (e) {
          if (e instanceof Stopped) throw e;
          failures.push(`source ${k}: ${e instanceof Error ? e.message : String(e)}`);
        }
      }
    }
    if (op.noLogs) {
      failures.push(`${op.name}: gives no logs`);
      continue;
    }
    try {
      return done(salesFromLogs(from, head, await logsFrom(op, book, eventKey, blocks, limits.logsPerCall)));
    } catch (e) {
      failures.push(`${op.name}: ${reason(e)}`);
    }
  }
  // Every operator failed only at finding the read's block: nothing about the sales was learnt from either.
  if (unavailable === ops.length) throw new SyncError("block-unavailable", `event ${toHex(eventKey)}: ${failures.join("; ")}`);
  throw new SyncError("sales-not-proven", `event ${toHex(eventKey)}: ${failures.join("; ")}`);
}

/**
 * Reads one event's sales in a seat book at one finalised block both operators show: the head from both, the sales
 * from `from` (a head already proven this way, or the start) to it from one source at a time, proven by their fold.
 * A caller that already holds a list passes the block it was read at as `notBelow`: a list read from the start at an
 * earlier block is true and shorter.
 */
export async function syncSeatSales(
  ops: [Operator, Operator],
  target: { chainId: bigint; book: Bytes; eventKey: Bytes },
  from: SalesHead = SALES_START,
  opts: SeatSalesOptions & NotBelow = {},
): Promise<SeatSalesSync> {
  assertLength(target.book, 20, "book");
  assertLength(target.eventKey, 32, "eventKey");
  assertLength(from.fingerprint, SALES_FINGERPRINT_SIZE, "from.fingerprint");
  if (!Number.isSafeInteger(from.count) || from.count < 0) throw new Error("from.count is not a count");
  const limits = seatLimits(opts, opts.signal);
  notBelowOk(opts.notBelow);
  ops = stoppable(ops, [], opts.signal).ops;
  const ab = await agreedBlock(ops, target.chainId, "finalized");
  refuseBelow(ab.at.number, opts.notBelow);
  const r = await salesAt(ops, ab, target.book, target.eventKey, { count: from.count, fingerprint: from.fingerprint.slice() }, limits);
  return { block: { number: ab.at.number, hash: ab.at.hash, time: ab.at.time }, ...r };
}

/**
 * For each version, in order: the block of stream batch fromBatch, the first batch the version governs, or null when
 * that batch is not on the stream yet (fromBatch = count) (SeatSalesInput.versionBlocks). A version is in force for a
 * sale from that block on; the sale is judged under the last VALID one. The records come from both operators byte
 * for byte (recordsAt) at the agreed block, like the registry's answers. The registry stamps a version with the stream's count, so no
 * version starts past the stream's count at a later block: one that does is an operator's fault ("rpc"). Internal.
 */
async function versionBlocksAt(
  ops: [Operator, Operator],
  call: AgreedBlock["call"],
  stream: Bytes,
  versions: readonly RegistryVersion[],
  count: number,
): Promise<(bigint | null)[]> {
  for (const v of versions) {
    if (v.fromBatch > count) throw new SyncError("rpc", `a version starts at batch ${v.fromBatch}, past the stream's ${count} batches`);
  }
  const posted = [...new Set(versions.filter((v) => v.fromBatch < count).map((v) => v.fromBatch))];
  if (posted.length === 0) return versions.map(() => null);
  const [r] = await agreed(ops, [call(stream, CALLS.recordsAt(posted))], () => "recordsAt()");
  const records = decoded(() => decodeRecords(DECODE.recordsAt(r!, posted.length))!);
  const blockOf = new Map(posted.map((i, k) => [i, records[k]!.blockNumber]));
  return versions.map((v) => blockOf.get(v.fromBatch) ?? null);
}

export interface DoorSyncV2Options extends Stoppable, NotBelow {
  /** Where payloads may come from besides the operators: tried first, in order; checked against the roots. */
  payloadSources?: PayloadSource[];
  /** Records per ownRecords call (default 256). */
  ownRecordsPerCall?: number;
  /** The most batches read for one key (default 100,000): a key with more fails the sync ("too-many-own-batches"). */
  maxOwnBatches?: number;
  /** How a seat book's sales are read, for an event with a class sold through one. */
  seatSales?: SeatSalesOptions;
  /**
   * The most fetch rounds (default 8): a read that still asks for a key's batches or a seat book's sales after them
   * fails ("too-many-rounds"). Each owner a ticket passes to can take a round.
   */
  maxRounds?: number;
  /** Where to resume from: a checkpoint of this event this device kept, opened from its seal. Absent: the start. */
  checkpoint?: CheckpointV2 | null;
}

export interface DoorSyncV2Result {
  /** The reader's inputs as the last read took them: with a checkpoint used, only what came after it. */
  sync: DoorSyncV2;
  view: DoorViewV2;
  /** The event's head of sales in the seat book at the block read; null when no book's sales were read. */
  salesHead: SalesHead | null;
  block: { number: bigint; hash: Bytes; time: bigint };
  /** The checkpoint to keep from this sync; null when a read left something open (keep the one you had). */
  checkpoint: CheckpointV2 | null;
  /** Why the checkpoint given was not used and the event read from the start; null when it was used or none given. */
  restarted: string | null;
}

const posterBatch = (b: StreamBatchRecord): PosterBatch => ({
  index: b.index,
  root: b.root,
  poster: b.poster,
  time: b.time,
  blockNumber: b.blockNumber,
  payload: b.payload,
});

/**
 * Syncs a lead device on schema 2, everything at one finalised block both operators show: the registry's record of
 * the event and the stream's count; then whatever the reader rule asks for, read at that same block: the batches of
 * the keys it needs (each key's records proven against its head, payloads checked against their roots) and the seat
 * book's sales (proven against the book's head), reading again after each round until it asks for nothing more.
 *
 * The rounds follow both reads the view makes (the versions and keys the pass pins, and everything the chain shows):
 * an owner one of them finds is fetched for both. Batches before the event's first version are never read for it:
 * their records are proven with the key's others and their payloads are not fetched. An event with no class sold
 * through a seat book asks no seat book anything.
 *
 * With a checkpoint (opened from its seal: it is trusted, never re-checked), both reads resume from it: a key's
 * records are fetched from its own head there, the book's sales from the event's head of sales there, and batches
 * before its count are never read. When it cannot be resumed (the reader that wrote it judged something otherwise,
 * the sales now come from another book, or the pass accepts part of what it showed), the event is read from the
 * start and `restarted` says why. When the chain contradicts it, or a key's records or the sales do not continue from
 * its points, the sync throws: shown, never silently replaced. When the finalised block the operators agree on is
 * below its block, the sync throws "behind-checkpoint" before reading anything else: no alarm, the caller keeps its
 * view and its checkpoint and tries again later.
 *
 * A door that has a view passes that view's block as `notBelow` (`view.atBlock`), and an older read ends before it
 * asks for more; without it `DoorV2` still refuses the older view when it is set. The checkpoint alone guards neither:
 * a view can be newer than the checkpoint kept, or have none.
 */
export async function syncDoorV2(
  ops: [Operator, Operator],
  pins: DoorPins,
  claimSecret: Bytes,
  deviceTime: bigint,
  opts: DoorSyncV2Options = {},
): Promise<DoorSyncV2Result> {
  assertLength(claimSecret, 32, "claim secret");
  const own = ownLimits(opts);
  const seatOpts = seatLimits(opts.seatSales ?? {}, opts.signal);
  const { ops: stopping, sources } = stoppable(ops, opts.payloadSources ?? [], opts.signal);
  ops = stopping;
  const maxRounds = opts.maxRounds ?? 8;
  if (!Number.isSafeInteger(maxRounds) || maxRounds < 1) throw new Error("maxRounds must be a whole number above 0");
  notBelowOk(opts.notBelow);
  const cp = opts.checkpoint ?? null;
  if (cp !== null) {
    const s = cp.pinned;
    if (s.chainId !== pins.chainId || !equal(s.pool, pins.pool) || !equal(s.eventKey, pins.eventKey) || s.N !== pins.N || !equal(s.root, pins.root)) {
      throw new Error("the checkpoint is of another event than the pass pins");
    }
  }

  const ab = await agreedBlock(ops, pins.chainId, "finalized");
  // A lagging operator, not a chain that rewrote history: the reader would call a read below the checkpoint's block a
  // contradiction, and a key's or the book's head there may read as below the checkpoint's. Ask nothing more.
  if (cp !== null && ab.at.number < cp.pinned.atBlock) {
    throw new SyncError("behind-checkpoint", `the finalised block both operators show is ${ab.at.number}, the checkpoint's ${cp.pinned.atBlock}`);
  }
  refuseBelow(ab.at.number, opts.notBelow);
  const { head, event } = await snapshotAt(ops, ab.call, {
    chainId: pins.chainId,
    stream: pins.pool,
    registry: pins.registry,
    eventKey: pins.eventKey,
    account: pins.account,
  });
  const start = event.versions[0]!.fromBatch;
  const [la, lb] = ab.latest;
  const block = { number: ab.at.number, hash: ab.at.hash, time: ab.at.time };
  let versionBlocks: (bigint | null)[] | null = null;
  const blocksOfVersions = async () => (versionBlocks ??= await versionBlocksAt(ops, ab.call, pins.pool, event.versions, head.count));

  /** One whole read at the agreed block, from the checkpoint or (null) from the event's start. */
  const readFrom = async (from: CheckpointV2 | null) => {
    // Every batch below the checkpoint's count is in its state: never read again.
    const first = Math.max(start, from === null ? 0 : from.pinned.count);
    const heldPoint = new Map((from?.posters ?? []).map((p) => [toHex(p.key), { count: p.count, fingerprint: p.fingerprint }]));
    /** Each key's own head as last proven: the checkpoint's, then each one this sync read. */
    const heads = new Map((from?.posters ?? []).map((p) => [toHex(p.key), { key: p.key, count: p.count, fingerprint: p.fingerprint }]));
    let sync: DoorSyncV2 = {
      event,
      count: head.count,
      atBlock: ab.at.number,
      batches: [],
      covered: [],
      seats: null,
      syncTime: ab.at.time,
      deviceTimeAtSync: deviceTime,
      latestBlockTime: la < lb ? la : lb,
    };
    let covered: Bytes[] = [];
    let salesHead: SalesHead | null = null;
    const readSales = async (book: Bytes) => {
      const held = from !== null && from.sales !== null && from.pinned.book !== null && equal(book, from.pinned.book);
      const s = await salesAt(ops, ab, book, pins.eventKey, held ? from.sales! : SALES_START, seatOpts);
      salesHead = s.head;
      return { book, versionBlocks: await blocksOfVersions(), sales: s.sales };
    };
    // A state that read a book's sales resumes only with that book's sales after it: read them before the first view.
    if (from !== null && from.pinned.book !== null) sync = { ...sync, seats: await readSales(from.pinned.book) };
    const states: DoorStatesV2 | null = from === null ? null : { pinned: from.pinned, shown: from.shown };

    for (let round = 0; ; round++) {
      const view = buildDoorViewV2(pins, sync, claimSecret, states);
      const reads = [view.read, view.snapshot.read];
      const need = new Map<string, Bytes>();
      for (const r of reads) for (const k of r.needPosters) need.set(toHex(k), k);
      // The reader names a book only when the sales it was handed are not that book's (or none were).
      const book = reads.map((r) => r.needSeatBook).find((b): b is Bytes => b !== null) ?? null;
      if (need.size === 0 && book === null) return { sync, view, salesHead: salesHead as SalesHead | null, heads };
      if (round === maxRounds) {
        throw new SyncError("too-many-rounds", `after ${maxRounds} rounds the read still needs the batches of ${need.size} keys`);
      }

      let batches = sync.batches;
      if (need.size > 0) {
        const posters = [...need.keys()].sort().map((h) => need.get(h)!);
        const got = await postersAt(ops, ab.call, pins.pool, posters, posters.map((p) => heldPoint.get(toHex(p)) ?? OWN_START), own, head);
        for (const p of got.posters) heads.set(toHex(p.poster), { key: p.poster, count: p.count, fingerprint: p.fingerprint });
        const fresh = got.posters.flatMap((p) => p.batches).filter((b) => b.index >= first);
        const byIndex = new Map(fresh.map((b) => [b.index, b]));
        await fillPayloads(ops, pins.pool, fresh, (i) => byIndex.get(i)!, sources);
        const all = new Map(batches.map((b) => [b.index, b]));
        for (const b of fresh) all.set(b.index, posterBatch(b));
        batches = [...all.values()].sort((x, y) => x.index - y.index);
        covered = [...covered, ...posters];
      }
      const seats = book === null ? sync.seats : await readSales(book);
      sync = { ...sync, batches, covered, seats };
    }
  };

  let restarted: string | null = null;
  let got: Awaited<ReturnType<typeof readFrom>>;
  try {
    got = await readFrom(cp);
  } catch (e) {
    if (cp === null) throw e;
    if (e instanceof CheckpointMismatch) throw new SyncError("checkpoint-contradicted", e.message);
    if (!(e instanceof CheckpointNotResumable)) throw e;
    restarted = e.message;
    got = await readFrom(null);
  }
  const { sync, view, salesHead, heads } = got;

  // The checkpoint to keep: both reads' states when both leave one (the read of everything shown only when it is
  // another read than the pinned one).
  const pinned = view.read.resume;
  const shownRead = view.snapshot.read === view.read ? null : view.snapshot.read;
  const shown = shownRead === null ? null : shownRead.resume;
  const checkpoint: CheckpointV2 | null =
    pinned !== null && (shownRead === null || shown !== null)
      ? {
          pinned,
          shown,
          posters: [...heads.keys()].sort().map((h) => heads.get(h)!),
          sales: pinned.book === null ? null : salesHead,
        }
      : null;
  return { sync, view, salesHead, block, checkpoint, restarted };
}
