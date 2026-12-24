// Reads one event from the chain at one finalised block, from two RPC operators (§7 of the spec):
// every registry and head answer is asked of both, at the same block hash, and must be byte-identical;
// records and payloads may come from either (or any other source), because they are checked against the
// head both agreed on and against the roots. Never takes its time from an RPC: the device clock is an input.
//
// The same holds for reading only some posters' batches (syncPosters): each poster's count and fingerprint are
// asked of both operators at one block, and a poster's records count only once they fold, from a point the reader
// already trusts, to exactly that pair.

import { assertLength, concat, equal, toHex, type Bytes } from "../bytes.ts";
import { chunkAddress } from "../batch.ts";
import { addr, keccak256, u256 } from "../hash.ts";
import { RECORD_SIZE, decodeRecords, verifyRecordsFrom } from "../records.ts";
import { CheckpointMismatch, type AccountKey, type EventSnapshot, type RegistryVersion, type StreamBatch } from "../reader.ts";
import { buildDoorView, type DoorPins, type DoorSync, type DoorView } from "../door.ts";
import type { BatchRecord } from "../stream.ts";
import type { Checkpoint } from "../checkpoint.ts";
import type { SlotOpening } from "../slots.ts";
import { CALLS, DECODE, AbiError, OWN_FINGERPRINT_SIZE, PAYLOAD_SIZE, POSTED_TOPIC, payloadOfCalldata } from "./abi.ts";
import { RpcError, Stopped, batchSettled, checkSignal, data, hex, hexQuantity, quantity, untilStopped, type Call, type Outcome, type Transport } from "./rpc.ts";

export interface Operator {
  name: string;
  transport: Transport;
  /** The operator refuses or limits eth_getLogs: find payloads by reading the batch's block instead. */
  noLogs?: boolean;
}

export interface SyncTarget {
  chainId: bigint;
  stream: Bytes;
  registry: Bytes;
  eventKey: Bytes;
  account: Bytes;
}

/** A trusted pair: the stream's count and fingerprint after batches 0..count-1. */
export interface StreamPoint {
  count: number;
  acc: Bytes;
}

export const STREAM_START: Readonly<StreamPoint> = Object.freeze({ count: 0, acc: new Uint8Array(32) });

/** Any other place a payload may come from (a mirror by root). What it returns is checked against the root. */
export type PayloadSource = (index: number, root: Bytes) => Promise<Bytes | null>;

/** What every read takes. */
export interface Stoppable {
  /**
   * Ends the read as soon as it aborts, with a `Stopped` error (never a SyncError): no request is made after it, one in
   * flight is abandoned, and a source still working is no longer waited for.
   */
  signal?: AbortSignal;
}

/**
 * What a read takes when its result replaces one the caller already holds. Only the reads that enforce it take it: an
 * option a read ignored would look like a guard.
 */
export interface NotBelow {
  /**
   * The block of the result in use. An operator's finalised block can step back, and two that agree can both be behind;
   * a read there is true but older, and in place of a newer one it makes a voided ticket good again. A read at a block
   * below this throws "behind-checkpoint" before asking anything more: keep what you have and try again later.
   */
  notBelow?: bigint;
}

/** Throws unless `n`, when given, is a block number. Internal. */
export function notBelowOk(n: bigint | undefined): void {
  if (n !== undefined && (typeof n !== "bigint" || n < 0n)) throw new Error("notBelow must be a block number");
}

/** Throws "behind-checkpoint" when the agreed block is below the result in use. Internal. */
export function refuseBelow(at: bigint, notBelow: bigint | undefined): void {
  if (notBelow !== undefined && at < notBelow) {
    throw new SyncError("behind-checkpoint", `the finalised block both operators show is ${at}, the result in use was read at ${notBelow}`);
  }
}

export interface SyncOptions extends Stoppable {
  /** Where the records start: the stream's start, or a checkpoint's (count, acc). */
  from?: StreamPoint;
  /** Tried before the operators, in order. */
  payloadSources?: PayloadSource[];
  /** Records per `records` call. */
  recordsPerCall?: number;
}

/**
 * The operators and sources of a read under its signal: every request is made with it, none once it has aborted, and
 * none is waited for after it, whatever the transport or source does with it. Internal.
 */
export function stoppable(ops: [Operator, Operator], sources: readonly PayloadSource[], signal: AbortSignal | undefined): { ops: [Operator, Operator]; sources: PayloadSource[] } {
  if (!signal) return { ops, sources: [...sources] };
  const op = (o: Operator): Operator => ({
    ...o,
    transport: {
      send: (body, s) => {
        checkSignal(signal);
        return untilStopped(o.transport.send(body, s ? AbortSignal.any([s, signal]) : signal), signal);
      },
    },
  });
  return {
    ops: [op(ops[0]), op(ops[1])],
    sources: sources.map((source) => (index, root) => {
      checkSignal(signal);
      return untilStopped(source(index, root), signal);
    }),
  };
}

export interface ChainSync extends DoorSync {
  block: { number: bigint; hash: Bytes };
  head: StreamPoint;
  from: StreamPoint;
  /** The records of batches from.count .. head.count - 1, checked against the head. */
  records: BatchRecord[];
  /** Each operator's latest block time, for the clock check. */
  latestBlockTimes: [bigint, bigint];
}

export type SyncFailure =
  /** An operator did not answer, or answered outside the protocol or the ABI. */
  | "rpc"
  /** An operator is on another chain. */
  | "chain"
  /** The two operators gave different answers to the same question at the same block. */
  | "operators-disagree"
  /** The registry is not this stream's, the event is not registered, or another account holds it. */
  | "not-this-event"
  /**
   * The stream (or a poster) shows fewer batches than the checkpoint already read; or a seat book fewer sales. A
   * starting point given alone (syncStream's `from` or syncPosters' points without `fromBlock`, syncSeatSales' head)
   * carries no block, so this is also what an honest operator lagging below the block the point was read at gives
   * (the sync reads at the lower of the two operators' blocks): the same point carries on once both are past it.
   * Such a caller should try again before treating it as a contradiction. syncDoorV2 compares its checkpoint's block
   * first, syncStream and syncPosters the block given as `fromBlock`, and every read that takes `notBelow` that block:
   * each answers a lag with "behind-checkpoint" instead, so from them this is a contradiction.
   */
  | "head-below-checkpoint"
  /** No source gave records that continue from the starting pair to the head. */
  | "records-do-not-reach-head"
  /**
   * A poster's records as an operator gave them: one names another poster, or its index is not after the one before
   * it or not below the stream's count, or a page holds other than one record per index.
   */
  | "own-record-out-of-place"
  /** No operator gave a poster's records that fold from its starting pair to its count and fingerprint. */
  | "own-records-do-not-reach-head"
  /** A poster has more batches past its starting point than the read allows (maxOwnBatches). */
  | "too-many-own-batches"
  /** A seat book shows more sales of the event past the starting head than the read allows (maxSales). */
  | "too-many-sales"
  /**
   * No source gave Sold logs that fold from the starting head to the book's head, or (with nothing to fetch) the
   * starting head is not the book's at its count.
   */
  | "sales-not-proven"
  /** A door's read still needed a key's batches or a seat book's sales after the most fetch rounds allowed. */
  | "too-many-rounds"
  /**
   * The chain as read now contradicts the checkpoint the sync resumed from (the reader rule's contradiction): shown,
   * never silently replaced by a read from the start.
   */
  | "checkpoint-contradicted"
  /**
   * The block both operators show (the finalised one, or the tag a read asked for) is below the block the checkpoint,
   * the starting points or the result in use (`notBelow`) were read at: an operator lags (load-balanced backends differ by a few blocks, and the
   * sync takes the lower). Nothing was read and nothing contradicts the checkpoint: not an alarm. Keep the view and
   * the checkpoint, and try again later.
   */
  | "behind-checkpoint"
  /**
   * An operator's own answer to a call pinned to the read's block by hash said it could not find that block, and no
   * operator gave what was asked: its backend may lag the one that showed the block, or the block may no longer be
   * canonical. Nothing is concluded from the read: not that a record or batch does not exist, nor that the chain
   * contradicts anything. Never in place of another failure of the same read. Try again later.
   */
  | "block-unavailable";

export class SyncError extends Error {
  constructor(
    readonly kind: SyncFailure,
    what: string,
  ) {
    super(`${kind}: ${what}`);
    this.name = "SyncError";
  }
}

// The helpers below marked "internal" are exported for the seat book's reader (seat-sync.ts) only: index.ts does not
// export them.

interface Block {
  number: bigint;
  hash: Bytes;
  time: bigint;
}

function block(v: unknown, what: string): Block {
  if (typeof v !== "object" || v === null) throw new RpcError(`${what}: no block`);
  const b = v as { number?: unknown; hash?: unknown; timestamp?: unknown };
  const hash = data(b.hash, `${what} hash`);
  if (hash.length !== 32) throw new RpcError(`${what}: hash of ${hash.length} bytes`);
  return { number: quantity(b.number, `${what} number`), hash, time: quantity(b.timestamp, `${what} timestamp`) };
}

/**
 * One batch of calls to one operator as one SOURCE among others: any failure of its transport (a network error, a
 * malformed reply, an RPC error) is an RpcError, so the caller passes that operator over and tries the next. Every
 * read that may fall back to the other operator sends through here, never through `batch` directly. Internal.
 */
export async function send(op: Operator, calls: Call[]): Promise<unknown[]> {
  try {
    return await batchOf(op.transport, calls);
  } catch (e) {
    // A stop is the caller's, never the operator's failure: no other source is tried after it.
    if (e instanceof Stopped) throw e;
    throw e instanceof RpcError ? e : new RpcError(e instanceof Error ? e.message : String(e));
  }
}

/**
 * The operator's own answer to a call pinned to the read's block by hash said it could not find that block: its
 * backend may lag the one that showed the block, or the block may no longer be canonical (an operator need not say
 * which). An RpcError, so a read that falls back to the other operator still does. Internal.
 */
export class BlockUnavailable extends RpcError {
  constructor(e: RpcError) {
    super(e.message, { ...(e.code === undefined ? {} : { code: e.code }), answered: true });
    this.name = "BlockUnavailable";
  }
}

/** The calls' results, or the first failed call's error, as `batch` gives it; a block not found is BlockUnavailable. */
async function batchOf(t: Transport, calls: Call[]): Promise<unknown[]> {
  const got = await batchSettled(t, calls);
  const k = got.findIndex((o) => !o.ok);
  if (k < 0) return got.map((o) => (o as { result: unknown }).result);
  const e = (got[k] as { error: RpcError }).error;
  throw e.answered && pinnedByHash(calls[k]!) && /block not found/i.test(e.message) ? new BlockUnavailable(e) : e;
}

/** A call made at a block named by its hash (EIP-1898), as every call at an agreed block is. */
function pinnedByHash(c: Call): boolean {
  const at = c.method === "eth_call" ? c.params[1] : undefined;
  return typeof at === "object" && at !== null && "blockHash" in at;
}

/** Runs one batch of calls on an operator; any failure of that operator is an "rpc" sync failure. */
async function ask(op: Operator, calls: Call[]): Promise<unknown[]> {
  try {
    return await batchOf(op.transport, calls);
  } catch (e) {
    if (e instanceof Stopped) throw e;
    if (e instanceof BlockUnavailable) throw new SyncError("block-unavailable", `${op.name}: ${e.message}`);
    throw new SyncError("rpc", `${op.name}: ${(e as Error).message}`);
  }
}

const isUnavailable = (e: unknown) => e instanceof SyncError && e.kind === "block-unavailable";

/**
 * Asks both operators the same calls; returns each answer's bytes once they agree byte for byte. A failure is thrown
 * as it comes, except an operator not finding the block: then the other's answer decides, since a failure of its own
 * is the one to show. Internal.
 */
export async function agreed(ops: [Operator, Operator], calls: Call[], what: (k: number) => string): Promise<Bytes[]> {
  const [a, b] = await new Promise<unknown[][]>((resolve, reject) => {
    const got: unknown[][] = [];
    let unavailable: unknown = null;
    let settled = 0;
    ops.forEach((op, k) =>
      ask(op, calls).then(
        (v) => {
          got[k] = v;
          if (++settled === 2) (unavailable === null ? resolve(got) : reject(unavailable));
        },
        (e: unknown) => {
          if (!isUnavailable(e)) return reject(e);
          unavailable ??= e;
          if (++settled === 2) reject(unavailable);
        },
      ),
    );
  });
  return calls.map((_, k) => {
    let x: Bytes, y: Bytes;
    try {
      x = data(a![k], `${ops[0].name} ${what(k)}`);
      y = data(b![k], `${ops[1].name} ${what(k)}`);
    } catch (e) {
      throw new SyncError("rpc", (e as Error).message);
    }
    if (!equal(x, y)) throw new SyncError("operators-disagree", what(k));
    return x;
  });
}

/** Runs a decoder of agreed bytes; a malformed answer is an "rpc" sync failure. Internal. */
export function decoded<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof AbiError) throw new SyncError("rpc", e.message);
    throw e;
  }
}

/**
 * The block a read is made at. "finalized" for anything that decides a ticket. "safe" for a poster's right to post
 * (SPEC §9, Turns): on an OP-stack chain a safe block is derived from data already on the base layer, so the
 * sequencer alone cannot replace it, and it is minutes younger than a finalised one. "latest" for a poster's own
 * bookkeeping and for whether there is still time before a deadline.
 */
export type BlockTag = "finalized" | "safe" | "latest";

/** Internal. */
export interface AgreedBlock {
  at: Block;
  latest: [bigint, bigint];
  /** An eth_call at that block, by hash, canonical only. */
  call: (to: Bytes, input: Bytes) => Call;
  /** When both operators' first answers had arrived, on the monotonic clock (performance.now). */
  seenAt: number;
}

/** Milliseconds since the agreed block's answers arrived, for a read's `headsAgeMs`. */
function ageOf(ab: AgreedBlock): number {
  return Math.max(0, performance.now() - ab.seenAt);
}

/**
 * (1) + (2): the chain id, the tagged block and the latest block from each operator; then one block both show:
 * the lower of the two tagged blocks, which the other must show with the same hash and time. Internal.
 */
export async function agreedBlock(ops: [Operator, Operator], chainId: bigint, tagName: BlockTag): Promise<AgreedBlock> {
  const tops = await Promise.all(
    ops.map((op) =>
      ask(op, [
        { method: "eth_chainId", params: [] },
        { method: "eth_getBlockByNumber", params: [tagName, false] },
        { method: "eth_getBlockByNumber", params: ["latest", false] },
      ]),
    ),
  );
  const seenAt = performance.now();
  const fin: Block[] = [];
  const latest: bigint[] = [];
  for (let k = 0; k < 2; k++) {
    const [id, f, l] = tops[k]!;
    let got: bigint;
    try {
      got = quantity(id, "chainId");
      fin.push(block(f, `${tagName} block`));
      latest.push(block(l, "latest block").time);
    } catch (e) {
      throw new SyncError("rpc", `${ops[k]!.name}: ${(e as Error).message}`);
    }
    if (got !== chainId) throw new SyncError("chain", `${ops[k]!.name} is on chain ${got}`);
  }
  const hi = higher(fin);
  const at = fin[1 - hi]!;
  if (fin[hi]!.number !== at.number) {
    const [b] = await ask(ops[hi]!, [byNumber(at.number)]);
    let other: Block;
    try {
      other = block(b, "block");
    } catch (e) {
      throw new SyncError("rpc", `${ops[hi]!.name}: ${(e as Error).message}`);
    }
    fin[hi] = other;
  }
  if (!sameBlock(fin[hi]!, at)) throw disagree(tagName, at);
  return agreedAt(at, [latest[0]!, latest[1]!], seenAt);
}

// The rule of (2), shared by a read that asks for its own block and by one request for every tag's.

/** The operator that named the higher block for a tag (1 when they named the same): it must show the other's too. */
const higher = (shown: readonly Block[]): 0 | 1 => (shown[0]!.number <= shown[1]!.number ? 1 : 0);
const byNumber = (n: bigint): Call => ({ method: "eth_getBlockByNumber", params: [hexQuantity(n), false] });
const sameBlock = (x: Block, y: Block) => equal(x.hash, y.hash) && x.time === y.time && x.number === y.number;
const disagree = (tagName: BlockTag, at: Block) => new SyncError("operators-disagree", `${tagName === "finalized" ? "finalised" : tagName} block ${at.number}`);

function agreedAt(at: Block, latest: [bigint, bigint], seenAt: number): AgreedBlock {
  const tag = { blockHash: hex(at.hash), requireCanonical: true };
  return { at, latest, call: (to, input) => ({ method: "eth_call", params: [{ to: hex(to), data: hex(input) }, tag] }), seenAt };
}

const HEAD_TAGS = ["finalized", "safe", "latest"] as const satisfies readonly BlockTag[];

/**
 * One block per tag that both operators show, from one request to each: what three reads in a row would each ask for
 * themselves. Made by `agreedHeads`, given to `syncPosters` as `heads`. How long it may be used is the caller's to
 * decide: `seenAt` says when it was seen, and nothing here grows old by itself.
 */
export interface AgreedHeads {
  /** When both operators' first answers had arrived, on the monotonic clock (performance.now). */
  readonly seenAt: number;
  /**
   * A tag the two operators did not agree a block for, with the failure its own read would have had ("rpc",
   * "operators-disagree"). The other tags' blocks stand.
   */
  readonly failed: Readonly<Partial<Record<BlockTag, SyncError>>>;
  /**
   * The base fee per gas of the agreed latest block, as both operators' headers of it show it. Null when they show
   * different ones, either shows none, or no latest block was agreed.
   */
  readonly baseFee: bigint | null;
  /** Internal: who agreed, on which chain, and each tag's block. */
  readonly ops: [Operator, Operator];
  readonly chainId: bigint;
  readonly blocks: Readonly<Partial<Record<BlockTag, AgreedBlock>>>;
}

/** One batch of calls to an operator, each call's outcome its own; a request that fails as a whole is an "rpc" sync failure. */
async function askEach(op: Operator, calls: Call[]): Promise<Outcome[]> {
  try {
    return await batchSettled(op.transport, calls);
  } catch (e) {
    if (e instanceof Stopped) throw e;
    throw new SyncError("rpc", `${op.name}: ${(e as Error).message}`);
  }
}

/** A call's result through a parser, or the "rpc" failure of the operator that gave it. */
function parsed<T>(op: Operator, o: Outcome, parse: (v: unknown) => T): T | SyncError {
  try {
    if (!o.ok) throw o.error;
    return parse(o.result);
  } catch (e) {
    return new SyncError("rpc", `${op.name}: ${(e as Error).message}`);
  }
}

/**
 * (1) + (2) for the three tags at once: the chain id and the finalised, safe and latest blocks from each operator in
 * one request; then, per tag, the rule of `agreedBlock`: the lower of the two blocks named, which the other operator
 * must show with the same hash and time, every such question to one operator in one more request. What fails every
 * tag alike (no answer, another chain, no latest block) throws, as each tag's own read would have; what fails one
 * tag is that tag's failure (`failed`) and leaves the others' blocks standing.
 */
export async function agreedHeads(ops: [Operator, Operator], chainId: bigint, opts: Stoppable = {}): Promise<AgreedHeads> {
  const { ops: o } = stoppable(ops, [], opts.signal);
  const first: Call[] = [{ method: "eth_chainId", params: [] }, ...HEAD_TAGS.map((t) => ({ method: "eth_getBlockByNumber", params: [t, false] }))];
  const tops = await Promise.all(o.map((op) => askEach(op, first)));
  const seenAt = performance.now();
  const shown = (k: number, what: string, v: Outcome): Shown | SyncError => parsed(o[k]!, v, (header) => ({ block: block(header, what), header }));
  const named: Record<BlockTag, (Shown | SyncError)[]> = { finalized: [], safe: [], latest: [] };
  const latestTimes: bigint[] = [];
  for (let k = 0; k < 2; k++) {
    const id = parsed(o[k]!, tops[k]![0]!, (v) => quantity(v, "chainId"));
    if (id instanceof SyncError) throw id;
    HEAD_TAGS.forEach((t, i) => named[t].push(shown(k, `${t} block`, tops[k]![1 + i]!)));
    // Every read asks for the latest block beside its own tag's: without it none of them would have gone on.
    const latest = named.latest[k]!;
    if (latest instanceof SyncError) throw latest;
    latestTimes.push(latest.block.time);
    if (id !== chainId) throw new SyncError("chain", `${o[k]!.name} is on chain ${id}`);
  }

  // Per tag: the operator that named the higher block is asked for the lower one, all of an operator's in one request.
  const failed: Partial<Record<BlockTag, SyncError>> = {};
  const pairs: Partial<Record<BlockTag, { low: Shown; other: Shown | null }>> = {};
  const more: [BlockTag[], BlockTag[]] = [[], []];
  for (const t of HEAD_TAGS) {
    const [x, y] = named[t] as [Shown | SyncError, Shown | SyncError];
    if (x instanceof SyncError || y instanceof SyncError) {
      failed[t] = x instanceof SyncError ? x : (y as SyncError);
      continue;
    }
    const hi = higher([x.block, y.block]);
    const [low, high] = hi === 1 ? [x, y] : [y, x];
    const same = high.block.number === low.block.number;
    pairs[t] = { low, other: same ? high : null };
    if (!same) more[hi].push(t);
  }
  await Promise.all(
    more.map(async (tags, k) => {
      if (tags.length === 0) return;
      let got: Outcome[] | SyncError;
      try {
        got = await askEach(o[k]!, tags.map((t) => byNumber(pairs[t]!.low.block.number)));
      } catch (e) {
        if (!(e instanceof SyncError)) throw e;
        got = e;
      }
      tags.forEach((t, i) => {
        const other = got instanceof SyncError ? got : shown(k, "block", got[i]!);
        if (other instanceof SyncError) failed[t] = other;
        else pairs[t]!.other = other;
      });
    }),
  );

  const blocks: Partial<Record<BlockTag, AgreedBlock>> = {};
  let baseFee: bigint | null = null;
  for (const t of HEAD_TAGS) {
    const p = pairs[t];
    if (!p?.other) continue;
    if (!sameBlock(p.other.block, p.low.block)) {
      failed[t] = disagree(t, p.low.block);
      continue;
    }
    blocks[t] = agreedAt(p.low.block, [latestTimes[0]!, latestTimes[1]!], seenAt);
    if (t === "latest") {
      const [f, g] = [feeOf(p.low.header), feeOf(p.other.header)];
      baseFee = f !== null && f === g ? f : null;
    }
  }
  return { seenAt, failed, baseFee, ops, chainId, blocks };
}

/** A block as an operator named it, and the header it was read from (for its base fee). */
interface Shown {
  block: Block;
  header: unknown;
}

/** A header's base fee per gas; null when it shows none that reads as a quantity. */
function feeOf(header: unknown): bigint | null {
  try {
    return quantity((header as { baseFeePerGas?: unknown }).baseFeePerGas, "baseFeePerGas");
  } catch {
    return null;
  }
}

/** The block the heads hold for a read's tag, or that tag's failure; heads of other operators or another chain are misuse. */
function heldBlock(heads: AgreedHeads, ops: [Operator, Operator], chainId: bigint, tag: BlockTag): AgreedBlock {
  if (heads.ops !== ops || heads.chainId !== chainId) throw new Error("the heads were agreed by other operators or for another chain");
  const at = heads.blocks[tag];
  if (!at) throw heads.failed[tag] ?? new Error(`the heads hold no ${tag} block`);
  return at;
}

/** (4) Records from the starting pair to the head, from whichever operator gives ones that reach it. */
async function recordsToHead(
  ops: [Operator, Operator],
  call: AgreedBlock["call"],
  stream: Bytes,
  from: StreamPoint,
  head: StreamPoint,
  perCall: number,
): Promise<BatchRecord[]> {
  if (head.count < from.count) {
    throw new SyncError("head-below-checkpoint", `the stream shows ${head.count} batches, the checkpoint read ${from.count}`);
  }
  let unavailable = 0;
  for (const op of ops) {
    try {
      const got: BatchRecord[] = [];
      for (let i = from.count; i < head.count; i += perCall) {
        const n = Math.min(perCall, head.count - i);
        const [r] = await send(op, [call(stream, CALLS.records(i, n))]);
        const decodedRecords = decodeRecords(DECODE.records(data(r, "records"), n));
        if (!decodedRecords) throw new RpcError("records do not decode");
        got.push(...decodedRecords);
      }
      if (verifyRecordsFrom(from, got, head)) return got;
    } catch (e) {
      if (!(e instanceof RpcError || e instanceof AbiError)) throw e;
      if (e instanceof BlockUnavailable) unavailable++;
    }
  }
  if (unavailable === ops.length) throw new SyncError("block-unavailable", "no operator could find the read's block for the records");
  throw new SyncError(
    "records-do-not-reach-head",
    from.count === 0 ? "no operator gave records that reach the head" : "the checkpoint does not continue to the head",
  );
}

/** A payload as the reader keeps one: exactly 4,000 bytes whose chunk address is the root of the batch's record. */
function fits(p: Bytes | null, root: Bytes): p is Bytes {
  return p instanceof Uint8Array && p.length === PAYLOAD_SIZE && equal(chunkAddress(p), root);
}

/**
 * (5) Payloads for the given batches: from the given sources, then either operator; kept only if they fit the root.
 * Every payload the reader keeps passes through here: given a batch's checked record, this gets its 4,000 bytes and
 * checks them against the record's root, whatever their source. Internal.
 */
export async function fillPayloads(
  ops: [Operator, Operator],
  stream: Bytes,
  batches: { index: number; root: Bytes; payload: Bytes | null }[],
  recordOf: (index: number) => BatchRecord,
  sources: PayloadSource[],
  budget?: PayloadBudget,
): Promise<{ asked: number; left: number }> {
  for (const source of sources) {
    for (const b of batches) {
      if (b.payload) continue;
      try {
        const p = await source(b.index, b.root);
        if (fits(p, b.root)) b.payload = p;
      } catch (e) {
        if (e instanceof Stopped) throw e;
        // A source that fails is only one source.
      }
    }
  }
  let ask = batches.filter((b) => !b.payload);
  let left = 0;
  if (budget) {
    ask.sort((x, y) => (budget.first === "newest" ? y.index - x.index : x.index - y.index));
    left = Math.max(0, ask.length - budget.max);
    ask = ask.slice(0, budget.max);
  }
  for (const op of ops) {
    const open = ask.filter((b) => !b.payload);
    if (open.length === 0) break;
    const found = await payloadsFrom(op, stream, open.map((b) => ({ index: b.index, record: recordOf(b.index) })));
    for (const b of open) {
      const p = found.get(b.index) ?? null;
      if (fits(p, b.root)) b.payload = p;
    }
  }
  return { asked: ask.length, left };
}

/**
 * How many batches' payloads a read may ask of the operators: a long read (after downtime) then takes several ticks
 * rather than one that never ends. Payloads from the caller's sources (a cache) are not counted.
 */
export interface PayloadBudget {
  /** The most batches asked for (each costs a call or two to each operator asked). */
  max: number;
  /** Which batches first: "oldest", the lowest stream index (the default), or "newest". */
  first?: "oldest" | "newest";
}

function budgetOk(b: PayloadBudget | undefined): PayloadBudget | undefined {
  if (b !== undefined && !(Number.isSafeInteger(b.max) && b.max >= 0 && (b.first === undefined || b.first === "oldest" || b.first === "newest"))) {
    throw new Error("payloadBudget: max a whole number, first \"oldest\" or \"newest\"");
  }
  return b;
}

/** One batch of the whole stream, with its record; payload null when no source gave bytes that fit its root. */
export interface StreamBatchRecord extends BatchRecord {
  index: number;
  payload: Bytes | null;
}

export interface StreamSync {
  block: { number: bigint; hash: Bytes; time: bigint };
  head: StreamPoint;
  from: StreamPoint;
  /** Batches from.count .. head.count - 1, their records checked against the head. */
  batches: StreamBatchRecord[];
  latestBlockTimes: [bigint, bigint];
  /** Batches whose payloads were asked of the operators, and batches left without one by the payload budget. */
  payloadsAsked: number;
  payloadsLeft: number;
  /** As PostersSync's. */
  headsAgeMs?: number;
}

export interface StreamSyncOptions extends SyncOptions {
  /** "finalized" (default) for anything that decides a ticket; "safe" for a poster's right to post (BlockTag). */
  blockTag?: BlockTag;
  /** Skip payloads (records only). */
  recordsOnly?: boolean;
  /** No budget: every payload no source gave is asked for. */
  payloadBudget?: PayloadBudget;
  /**
   * The block `from` was read at. A read at a block below it throws "behind-checkpoint" before asking anything more;
   * at or past it, a stream shorter than `from` is a contradiction.
   */
  fromBlock?: bigint;
}

/** A starting point's block, checked; undefined when the caller gave none. */
function blockOk(b: bigint | undefined): bigint | undefined {
  if (b !== undefined && (typeof b !== "bigint" || b < 0n)) throw new Error("fromBlock must be a block number");
  return b;
}

/**
 * Reads the whole stream (every event's batches) at one block both operators show: the head, byte for byte from
 * both, the records from a trusted pair to it, and each batch's payload. For posters and mirrors; a door reads
 * through syncEvent.
 */
export async function syncStream(
  ops: [Operator, Operator],
  target: { chainId: bigint; stream: Bytes },
  opts: StreamSyncOptions = {},
): Promise<StreamSync> {
  const from = opts.from ?? STREAM_START;
  const budget = budgetOk(opts.payloadBudget);
  const fromBlock = blockOk(opts.fromBlock);
  const { ops: o, sources } = stoppable(ops, opts.payloadSources ?? [], opts.signal);
  const tag = opts.blockTag ?? "finalized";
  const ab = await agreedBlock(o, target.chainId, tag);
  if (fromBlock !== undefined && ab.at.number < fromBlock) {
    throw new SyncError("behind-checkpoint", `the ${tag} block both operators show is ${ab.at.number}, the point was read at ${fromBlock}`);
  }
  const [h] = await agreed(o, [ab.call(target.stream, CALLS.head())], () => "head()");
  const head = decoded(() => DECODE.head(h!));
  const records = await recordsToHead(o, ab.call, target.stream, from, head, opts.recordsPerCall ?? 512);
  const batches: StreamBatchRecord[] = records.map((r, k) => ({ ...r, index: from.count + k, payload: null }));
  const got = opts.recordsOnly ? { asked: 0, left: 0 } : await fillPayloads(o, target.stream, batches, (i) => records[i - from.count]!, sources, budget);
  return {
    block: { number: ab.at.number, hash: ab.at.hash, time: ab.at.time },
    head,
    from: { count: from.count, acc: from.acc },
    batches,
    latestBlockTimes: ab.latest,
    payloadsAsked: got.asked,
    payloadsLeft: got.left,
    headsAgeMs: ageOf(ab),
  };
}

/** A trusted pair for one poster: how many batches it has in the stream, and its fingerprint over them. */
export interface OwnPoint {
  count: number;
  /** 26 bytes: zero before the poster's first batch. */
  fingerprint: Bytes;
}

export const OWN_START: Readonly<OwnPoint> = Object.freeze({ count: 0, fingerprint: new Uint8Array(OWN_FINGERPRINT_SIZE) });

/**
 * Where a fold over one poster's records stands: its fingerprint after `count` of its batches, the last of them at
 * stream index `last` (-1 when that is not known: at the poster's start, or at a checkpoint).
 */
export interface OwnFold {
  count: number;
  fingerprint: Bytes;
  last: number;
}

/** One page of a poster's records as ownRecords gives it: stream indexes, and the 64-byte records of those batches. */
export interface OwnPage {
  indexes: readonly number[];
  records: Bytes;
}

/** A batch's record and its stream index. */
export interface IndexedRecord extends BatchRecord {
  index: number;
}

/**
 * One step of a poster's fingerprint, as the stream takes it: the first 26 bytes of keccak256 over the fingerprint
 * before as a word (its 26 bytes, then 6 zero bytes), the batch's stream index as a word, and the batch's 64-byte
 * record as it stands. The record is hashed whole, so every field of it is covered as given.
 */
export function foldOwn(fingerprint: Bytes, index: number | bigint, record: Bytes): Bytes {
  assertLength(fingerprint, OWN_FINGERPRINT_SIZE, "fingerprint");
  assertLength(record, RECORD_SIZE, "record");
  const before = new Uint8Array(32);
  before.set(fingerprint);
  return keccak256(concat(before, u256(index), record)).slice(0, OWN_FINGERPRINT_SIZE);
}

/**
 * Checks one page of `poster`'s records and folds it onto `at`. Each record must name `poster`, and the index
 * ownRecords gave beside it must come after the one before (on this page or the last page folded) and lie below
 * `streamCount`, the stream's count at the block the poster's head was read at; the batch takes exactly that index.
 * Otherwise this throws ("own-record-out-of-place").
 *
 * The batches returned are not yet proven: a page proves nothing alone. Only a fold from a trusted pair that reaches
 * the poster's trusted (count, fingerprint) proves the records folded, and syncPosters returns nothing else.
 */
export function checkOwnPage(
  poster: Bytes,
  streamCount: number,
  at: OwnFold,
  page: OwnPage,
): { at: OwnFold; batches: IndexedRecord[] } {
  assertLength(poster, 20, "poster");
  const n = page.indexes.length;
  if (page.records.length !== RECORD_SIZE * n) {
    throw new SyncError("own-record-out-of-place", `a page of ${n} indexes and ${page.records.length} bytes of records`);
  }
  let { count, fingerprint, last } = at;
  const batches: IndexedRecord[] = [];
  for (let k = 0; k < n; k++) {
    const index = page.indexes[k]!;
    const record = page.records.slice(RECORD_SIZE * k, RECORD_SIZE * (k + 1));
    const r = decodeRecords(record)![0]!;
    if (!equal(r.poster, poster)) throw new SyncError("own-record-out-of-place", `the record listed at index ${index} names another poster`);
    if (!Number.isSafeInteger(index) || index <= last) throw new SyncError("own-record-out-of-place", `index ${index} does not come after ${last}`);
    if (index >= streamCount) throw new SyncError("own-record-out-of-place", `index ${index} is not below the stream's count ${streamCount}`);
    fingerprint = foldOwn(fingerprint, index, record);
    count++;
    last = index;
    batches.push({ ...r, index });
  }
  return { at: { count, fingerprint, last }, batches };
}

/** One poster's part of a read; its batches are in stream order (by index, never by time). */
export interface PosterSync {
  poster: Bytes;
  /** Where the read started for this poster: the pair given, or the poster's start. */
  from: OwnPoint;
  /** The poster's count and fingerprint at the read's block, from both operators. */
  count: number;
  fingerprint: Bytes;
  /** The poster's batches from.count .. count - 1 in its own numbering, each record proven by the fold. */
  batches: StreamBatchRecord[];
}

export interface PostersSync {
  block: { number: bigint; hash: Bytes; time: bigint };
  /** The stream's head at that block. */
  head: StreamPoint;
  /** One per poster asked, in the order asked. */
  posters: PosterSync[];
  latestBlockTimes: [bigint, bigint];
  /** Batches whose payloads were asked of the operators, and batches left without one by the payload budget. */
  payloadsAsked: number;
  payloadsLeft: number;
  /**
   * How old the block's answers were when the read returned: milliseconds, on a monotonic clock, from the moment both
   * operators' first answers naming it (and the latest blocks' times) had arrived. A duration, not a time, so the
   * caller places it on its own clock: those answers arrived at (its now) - headsAgeMs. Absent: 0.
   */
  headsAgeMs?: number;
}

export interface PostersSyncOptions extends Stoppable {
  /** No budget: every payload no source gave is asked for. */
  payloadBudget?: PayloadBudget;
  /** "finalized" (default) for anything that decides a ticket; "safe" for a poster's right to post (BlockTag). */
  blockTag?: BlockTag;
  /** Tried before the operators, in order. */
  payloadSources?: PayloadSource[];
  /** Records per ownRecords call (default 256). */
  ownRecordsPerCall?: number;
  /**
   * The most batches read for one poster past its starting point (default 100,000). A poster with more fails the
   * whole read ("too-many-own-batches"): its batches are never cut short.
   */
  maxOwnBatches?: number;
  /** Skip payloads (records only). */
  recordsOnly?: boolean;
  /**
   * The block the starting points were read at. A read at a block below it throws "behind-checkpoint" before asking
   * anything more; at or past it, a poster with fewer batches than its point is a contradiction.
   */
  fromBlock?: bigint;
  /**
   * Blocks already agreed by these operators for this chain (`agreedHeads`): the read is made at the one they hold
   * for its tag and asks for none, or fails as that tag's agreement failed. `headsAgeMs` then counts from when they
   * were seen.
   */
  heads?: AgreedHeads;
  /**
   * A payload the caller has itself checked against this root before (a read gave it, or the caller made it), or null:
   * taken as it is, not hashed again, ahead of every source. For a caller that reads the same batches many times a
   * minute; anything not checked belongs in `payloadSources`.
   */
  checkedPayload?: (root: Bytes) => Bytes | null;
}

/**
 * A poster's records from its starting pair to its head, from whichever operator gives ones that fold to it. An
 * operator whose answer fails, breaks a record rule or does not fold to the head is passed over; when none gives
 * them, the failure says which rule an operator broke, if one did.
 */
async function ownRecordsToHead(
  ops: [Operator, Operator],
  call: AgreedBlock["call"],
  stream: Bytes,
  poster: Bytes,
  from: OwnPoint,
  to: OwnPoint,
  streamCount: number,
  perCall: number,
): Promise<IndexedRecord[]> {
  const failures: SyncError[] = [];
  for (const op of ops) {
    try {
      let at: OwnFold = { count: from.count, fingerprint: from.fingerprint, last: -1 };
      const got: IndexedRecord[] = [];
      for (let i = from.count; i < to.count; i += perCall) {
        const n = Math.min(perCall, to.count - i);
        const [r] = await send(op, [call(stream, CALLS.ownRecords(poster, i, n))]);
        const checked = checkOwnPage(poster, streamCount, at, DECODE.ownRecords(data(r, "ownRecords"), n));
        at = checked.at;
        got.push(...checked.batches);
      }
      if (at.count === to.count && equal(at.fingerprint, to.fingerprint)) return got;
      failures.push(new SyncError("own-records-do-not-reach-head", `${op.name}: the records do not fold to the poster's fingerprint`));
    } catch (e) {
      if (e instanceof SyncError) failures.push(new SyncError(e.kind, `${op.name}: ${e.message.slice(e.kind.length + 2)}`));
      else if (e instanceof BlockUnavailable) failures.push(new SyncError("block-unavailable", `${op.name}: ${e.message}`));
      else if (e instanceof RpcError || e instanceof AbiError) failures.push(new SyncError("own-records-do-not-reach-head", `${op.name}: ${e.message}`));
      else throw e;
    }
  }
  const lie = failures.find((f) => f.kind === "own-record-out-of-place");
  if (lie) throw lie;
  if (failures.every(isUnavailable)) {
    throw new SyncError("block-unavailable", `poster ${toHex(poster)}: no operator could find the read's block for its records`);
  }
  throw new SyncError(
    "own-records-do-not-reach-head",
    `poster ${toHex(poster)}: ${from.count === 0 ? "no operator gave records that reach its head" : "its checkpoint does not continue to its head"}`,
  );
}

/** The limits of a read of posters' records, from the options; misuse throws before anything is asked. Internal. */
export function ownLimits(opts: { ownRecordsPerCall?: number; maxOwnBatches?: number }): { perCall: number; max: number } {
  const perCall = opts.ownRecordsPerCall ?? 256;
  const max = opts.maxOwnBatches ?? 100_000;
  if (!Number.isSafeInteger(perCall) || perCall < 1) throw new Error("ownRecordsPerCall must be a whole number above 0");
  if (!Number.isSafeInteger(max) || max < 0) throw new Error("maxOwnBatches must be a whole number");
  return { perCall, max };
}

/**
 * The posters' part of a read at one agreed block, without payloads: each poster's count and fingerprint (headsOf),
 * and the stream's head unless the caller already read it at this block (`knownHead`), byte for byte from both
 * operators; every poster's bound checked before any record is fetched; then each poster's records from its
 * starting pair, kept only when they fold to that poster's count and fingerprint. Internal.
 */
export async function postersAt(
  ops: [Operator, Operator],
  call: AgreedBlock["call"],
  stream: Bytes,
  posters: readonly Bytes[],
  starts: readonly OwnPoint[],
  limits: { perCall: number; max: number },
  knownHead: StreamPoint | null,
): Promise<{ head: StreamPoint; posters: PosterSync[] }> {
  const first = knownHead === null ? [call(stream, CALLS.head())] : [];
  const got = await agreed(ops, [...first, call(stream, CALLS.headsOf(posters))], (k) => (k < first.length ? "head()" : "headsOf()"));
  const head = knownHead ?? decoded(() => DECODE.head(got[0]!));
  const heads = decoded(() => DECODE.headsOf(got[first.length]!, posters.length));

  // Every poster's bound is checked before any record is fetched.
  posters.forEach((p, k) => {
    const [start, to] = [starts[k]!, heads[k]!];
    if (to.count < start.count) {
      throw new SyncError("head-below-checkpoint", `poster ${toHex(p)} shows ${to.count} batches, the checkpoint read ${start.count}`);
    }
    if (to.count - start.count > limits.max) {
      throw new SyncError("too-many-own-batches", `poster ${toHex(p)} has ${to.count - start.count} batches to read, more than ${limits.max}`);
    }
  });

  const out = await inOrder(posters.length, OWN_READS_AT_ONCE, async (k) => {
    const p = posters[k]!;
    const records = await ownRecordsToHead(ops, call, stream, p, starts[k]!, heads[k]!, head.count, limits.perCall);
    return {
      poster: p.slice(),
      from: starts[k]!,
      count: heads[k]!.count,
      fingerprint: heads[k]!.fingerprint,
      batches: records.map((r) => ({ ...r, payload: null })),
    };
  });
  return { head, posters: out };
}

/**
 * Posters whose records are read at the same time. Each poster's read is its own, as before; reading them together
 * saves a round trip per poster. A few at a time, not all: every request waits for its operator's pace inside its own
 * time limit, so hundreds at once would time out waiting.
 */
const OWN_READS_AT_ONCE = 8;

/**
 * f(0) .. f(n - 1), at most `width` at a time, started in order and none started after one has failed; it returns or
 * throws only once every one started has settled. Results in order. A failure is a caller's stop if any is one, else
 * the lowest k's: the one a read of them one after another would have met first, since every k below it was started
 * before it and succeeded.
 */
async function inOrder<T>(n: number, width: number, f: (k: number) => Promise<T>): Promise<T[]> {
  const out: T[] = new Array(n);
  const failed: { k: number; e: unknown }[] = [];
  let next = 0;
  const worker = async () => {
    while (next < n && failed.length === 0) {
      const k = next++;
      try {
        out[k] = await f(k);
      } catch (e) {
        failed.push({ k, e });
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, n) }, worker));
  if (failed.length > 0) {
    failed.sort((x, y) => x.k - y.k);
    throw (failed.find((x) => x.e instanceof Stopped) ?? failed[0]!).e;
  }
  return out;
}

/**
 * Reads the batches of the given posters and of no one else, at one block both operators show: each poster's count
 * and fingerprint (headsOf) and the stream's head, byte for byte from both; then, per poster, its records from the
 * pair the reader trusts for it to that count, kept only when they fold to that fingerprint; then each batch's
 * payload. `from[k]` is where poster k's records start (absent or null: the poster's start); give one per poster or
 * none. Which posters an event reads is the reader rule's to decide, not this function's.
 */
export async function syncPosters(
  ops: [Operator, Operator],
  target: { chainId: bigint; stream: Bytes },
  posters: readonly Bytes[],
  from: readonly (OwnPoint | null | undefined)[] = [],
  opts: PostersSyncOptions = {},
): Promise<PostersSync> {
  const seen = new Set<string>();
  for (const [k, p] of posters.entries()) {
    assertLength(p, 20, `poster ${k}`);
    if (seen.has(toHex(p))) throw new Error(`poster ${toHex(p)} is listed twice`);
    seen.add(toHex(p));
  }
  if (from.length !== 0 && from.length !== posters.length) throw new Error("give one starting pair per poster, in the posters' order, or none");
  const starts: OwnPoint[] = posters.map((_, k) => {
    const f = from[k] ?? OWN_START;
    assertLength(f.fingerprint, OWN_FINGERPRINT_SIZE, `fingerprint ${k}`);
    if (!Number.isSafeInteger(f.count) || f.count < 0) throw new Error(`count ${k} is not a count`);
    return { count: f.count, fingerprint: f.fingerprint.slice() };
  });
  const limits = ownLimits(opts);
  const fromBlock = blockOk(opts.fromBlock);

  const budget = budgetOk(opts.payloadBudget);
  const { ops: o, sources } = stoppable(ops, opts.payloadSources ?? [], opts.signal);

  const tag = opts.blockTag ?? "finalized";
  const ab = opts.heads ? heldBlock(opts.heads, ops, target.chainId, tag) : await agreedBlock(o, target.chainId, tag);
  if (fromBlock !== undefined && ab.at.number < fromBlock) {
    throw new SyncError("behind-checkpoint", `the ${tag} block both operators show is ${ab.at.number}, the points were read at ${fromBlock}`);
  }
  const { head, posters: out } = await postersAt(o, ab.call, target.stream, posters, starts, limits, null);
  let got = { asked: 0, left: 0 };
  if (!opts.recordsOnly) {
    const all = out.flatMap((s) => s.batches);
    if (opts.checkedPayload) for (const b of all) b.payload = opts.checkedPayload(b.root);
    const byIndex = new Map(all.map((b) => [b.index, b]));
    got =await fillPayloads(o, target.stream, all, (i) => byIndex.get(i)!, sources, budget);
  }
  return {
    block: { number: ab.at.number, hash: ab.at.hash, time: ab.at.time },
    head,
    posters: out,
    latestBlockTimes: ab.latest,
    payloadsAsked: got.asked,
    payloadsLeft: got.left,
    headsAgeMs: ageOf(ab),
  };
}

/**
 * (3) The stream's head and the registry's record of the event (event, versions, the account's keys), from both
 * operators byte for byte, at one agreed block. Internal.
 */
export async function snapshotAt(
  ops: [Operator, Operator],
  call: AgreedBlock["call"],
  target: SyncTarget,
): Promise<{ head: StreamPoint; event: EventSnapshot }> {
  const first = await agreed(
    ops,
    [
      call(target.stream, CALLS.head()),
      call(target.registry, CALLS.stream()),
      call(target.registry, CALLS.eventOf(target.eventKey)),
      call(target.registry, CALLS.keyCount(target.account)),
    ],
    (k) => ["head()", "stream()", "eventOf()", "keyCount()"][k]!,
  );
  const head = decoded(() => DECODE.head(first[0]!));
  const regStream = decoded(() => DECODE.stream(first[1]!));
  const ev = decoded(() => DECODE.eventOf(first[2]!));
  const keyCount = decoded(() => DECODE.keyCount(first[3]!));
  if (!equal(regStream, target.stream)) throw new SyncError("not-this-event", "the registry belongs to another stream");
  if (ev.account.every((x) => x === 0)) throw new SyncError("not-this-event", "the event is not registered");
  if (!equal(ev.account, target.account)) throw new SyncError("not-this-event", "another account holds the event");
  if (ev.versionCount === 0) throw new SyncError("rpc", "a registered event with no terms version");

  const second = await agreed(
    ops,
    [
      ...Array.from({ length: ev.versionCount }, (_, k) => call(target.registry, CALLS.version(target.eventKey, k))),
      ...Array.from({ length: keyCount }, (_, k) => call(target.registry, CALLS.keyAt(target.account, k))),
    ],
    (k) => (k < ev.versionCount ? `version(${k})` : `keyAt(${k - ev.versionCount})`),
  );
  const versions: RegistryVersion[] = second.slice(0, ev.versionCount).map((b) => decoded(() => DECODE.version(b)));
  const keys: AccountKey[] = second.slice(ev.versionCount).map((b) => decoded(() => DECODE.keyAt(b)));
  return {
    head,
    event: {
      chainId: target.chainId,
      pool: target.stream,
      eventKey: target.eventKey,
      N: ev.N,
      root: ev.root,
      cancelled: ev.cancelled,
      cancelledFromBatch: ev.cancelledFromBatch,
      versions,
      keys,
    },
  };
}

/** Reads the event at one finalised block both operators show. */
export async function syncEvent(
  ops: [Operator, Operator],
  target: SyncTarget,
  deviceTime: bigint,
  opts: SyncOptions & NotBelow = {},
): Promise<ChainSync> {
  const from = opts.from ?? STREAM_START;
  const perCall = opts.recordsPerCall ?? 512;
  const { ops: o, sources } = stoppable(ops, opts.payloadSources ?? [], opts.signal);
  ops = o;

  // (1) + (2)
  notBelowOk(opts.notBelow);
  const ab = await agreedBlock(ops, target.chainId, "finalized");
  refuseBelow(ab.at.number, opts.notBelow);
  const at = ab.at;
  const latest = ab.latest;
  const call = ab.call;

  // (3) Head and registry, both operators, byte for byte.
  const { head, event } = await snapshotAt(ops, call, target);

  // (4) Records from the starting pair to the head, from whichever operator gives ones that reach it.
  const records = await recordsToHead(ops, call, target.stream, from, head, perCall);

  // (5) Payloads for this event's batches: from the given sources, then either operator; checked against the root.
  const start = Math.max(from.count, event.versions[0]!.fromBatch);
  const batches: StreamBatch[] = [];
  for (let i = start; i < head.count; i++) {
    const r = records[i - from.count]!;
    batches.push({ index: i, root: r.root, time: r.time, payload: null });
  }
  await fillPayloads(ops, target.stream, batches, (i) => records[i - from.count]!, sources);

  return {
    event,
    count: head.count,
    batches,
    syncTime: at.time,
    deviceTimeAtSync: deviceTime,
    latestBlockTime: latest[0]! < latest[1]! ? latest[0]! : latest[1]!,
    latestBlockTimes: [latest[0]!, latest[1]!],
    block: { number: at.number, hash: at.hash },
    head,
    from: { count: from.count, acc: from.acc },
    records,
  };
}

interface Want {
  index: number;
  record: BatchRecord;
}

/**
 * The one place a payload is taken from a transaction: the last 4,000 bytes of its input (both entry points end with
 * the payload), kept for each wanted batch whose record names their chunk address as its root. Nothing else about
 * the transaction is read: not its selector, and never its sender, because a batch's poster is the one its record
 * names (for postFor, the signer, not whoever sent it).
 */
function payloadFromInput(input: unknown, want: readonly Want[], out: Map<number, Bytes>): void {
  let bytes: Bytes;
  try {
    bytes = data(input, "input");
  } catch {
    return;
  }
  const p = payloadOfCalldata(bytes);
  if (!p) return;
  const root = chunkAddress(p);
  for (const w of want) if (equal(root, w.record.root)) out.set(w.index, p);
}

/**
 * Each batch's payload is in the input of the transaction that posted it (post, postFor, or a deposit from the
 * base layer): found through the Posted log of its index and poster in its block, or, where that gives nothing,
 * among the block's transactions to the stream. Every candidate goes through payloadFromInput.
 */
async function payloadsFrom(op: Operator, stream: Bytes, want: Want[]): Promise<Map<number, Bytes>> {
  const out = op.noLogs ? new Map<number, Bytes>() : await payloadsByLogs(op, stream, want);
  const open = want.filter((w) => !out.has(w.index));
  const blocks = [...new Set(open.map((w) => w.record.blockNumber))];
  const step = 20;
  for (let s = 0; s < blocks.length; s += step) {
    const part = blocks.slice(s, s + step);
    let got: Outcome[];
    try {
      got = await batchSettled(
        op.transport,
        part.map((n) => ({ method: "eth_getBlockByNumber", params: [hexQuantity(n), true] })),
      );
    } catch (e) {
      if (e instanceof Stopped) throw e;
      continue;
    }
    part.forEach((n, k) => {
      // A call the operator failed (its rate limit, say) is this source giving nothing for that block only.
      const o = got[k]!;
      if (!o.ok) return;
      const txs = (o.result as { transactions?: unknown } | null)?.transactions;
      if (!Array.isArray(txs)) return;
      const here = open.filter((w) => w.record.blockNumber === n);
      for (const tx of txs) {
        // A transaction that is not an object is this source giving nothing; the other operator is asked next.
        if (typeof tx !== "object" || tx === null) continue;
        // Only where the call went is used to find it; its sender is never read.
        const t = tx as { to?: unknown; input?: unknown };
        if (typeof t.to !== "string" || t.to.toLowerCase() !== hex(stream).toLowerCase()) continue;
        payloadFromInput(t.input, here, out);
      }
    });
  }
  return out;
}

async function payloadsByLogs(op: Operator, stream: Bytes, want: Want[]): Promise<Map<number, Bytes>> {
  const out = new Map<number, Bytes>();
  const step = 100;
  for (let s = 0; s < want.length; s += step) {
    const part = want.slice(s, s + step);
    let logs: Outcome[];
    try {
      logs = await batchSettled(
        op.transport,
        part.map((w) => ({
          method: "eth_getLogs",
          params: [
            {
              address: hex(stream),
              fromBlock: hexQuantity(w.record.blockNumber),
              toBlock: hexQuantity(w.record.blockNumber),
              topics: [hex(POSTED_TOPIC), hex(u256(w.index)), hex(addr(w.record.poster))],
            },
          ],
        })),
      );
    } catch (e) {
      if (e instanceof Stopped) throw e;
      continue;
    }
    const txs: { want: Want; hash: string }[] = [];
    part.forEach((w, k) => {
      const o = logs[k]!;
      // A failed call, or a log that is not an object, is this source giving nothing for that batch: the block's
      // transactions, then the other operator, are asked next.
      if (!o.ok) return;
      const l = o.result;
      if (!Array.isArray(l) || l.length !== 1 || typeof l[0] !== "object" || l[0] === null) return;
      const h = (l[0] as { transactionHash?: unknown }).transactionHash;
      if (typeof h === "string" && /^0x[0-9a-fA-F]{64}$/.test(h)) txs.push({ want: w, hash: h });
    });
    if (txs.length === 0) continue;
    let got: Outcome[];
    try {
      got = await batchSettled(
        op.transport,
        txs.map((t) => ({ method: "eth_getTransactionByHash", params: [t.hash] })),
      );
    } catch (e) {
      if (e instanceof Stopped) throw e;
      continue;
    }
    txs.forEach((t, k) => {
      const o = got[k]!;
      if (o.ok) payloadFromInput((o.result as { input?: unknown } | null)?.input, [t.want], out);
    });
  }
  return out;
}

export interface DoorSyncResult {
  sync: ChainSync;
  view: DoorView;
  /** The checkpoint to keep from this sync; null when a batch was missing (keep the one you had). */
  checkpoint: Checkpoint | null;
  /** Why the checkpoint given was discarded and the stream read from the start; null when it was used or none was given. */
  restarted: string | null;
}

/**
 * Syncs a lead device: resumes from its checkpoint when it fits; when the chain shows a change the checkpoint
 * did not know (or the organiser accepted only part of one), reads from the start and says why. A head below the
 * checkpoint, or records that do not continue it, throw: shown, never silently replaced. A door that already has a view
 * passes its block (`sync.block.number`) as `notBelow`.
 */
export async function syncDoor(
  ops: [Operator, Operator],
  pins: DoorPins,
  slots: SlotOpening[],
  deviceTime: bigint,
  checkpoint: Checkpoint | null = null,
  opts: Omit<SyncOptions, "from"> & NotBelow = {},
): Promise<DoorSyncResult> {
  const target: SyncTarget = {
    chainId: pins.chainId,
    stream: pins.pool,
    registry: pins.registry,
    eventKey: pins.eventKey,
    account: pins.account,
  };
  let restarted: string | null = null;
  let sync: ChainSync;
  let view: DoorView;
  if (checkpoint) {
    sync = await syncEvent(ops, target, deviceTime, { ...opts, from: { count: checkpoint.pinned.count, acc: checkpoint.acc } });
    try {
      view = buildDoorView(pins, sync, slots, { pinned: checkpoint.pinned, ...(checkpoint.shown ? { shown: checkpoint.shown } : {}) });
    } catch (e) {
      if (!(e instanceof CheckpointMismatch)) throw e;
      restarted = e.message;
      sync = await syncEvent(ops, target, deviceTime, opts);
      view = buildDoorView(pins, sync, slots);
    }
  } else {
    sync = await syncEvent(ops, target, deviceTime, opts);
    view = buildDoorView(pins, sync, slots);
  }
  const pinned = view.read.resume;
  const differs = view.unpinnedFrom !== null || view.hidden;
  const shown = differs ? view.snapshot.read.resume : null;
  const next = pinned && (!differs || shown) ? { acc: sync.head.acc, pinned, shown } : null;
  return { sync, view, checkpoint: next, restarted };
}
