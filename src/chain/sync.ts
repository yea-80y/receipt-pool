// Reads one event from the chain at one finalised block, from two RPC operators (§7 of the spec):
// every registry and head answer is asked of both, at the same block hash, and must be byte-identical;
// records and payloads may come from either (or any other source), because they are checked against the
// head both agreed on and against the roots. Never takes its time from an RPC: the device clock is an input.

import { equal, type Bytes } from "../bytes.ts";
import { chunkAddress } from "../batch.ts";
import { keccakString, u256 } from "../hash.ts";
import { decodeRecords, verifyRecordsFrom } from "../records.ts";
import { CheckpointMismatch, type AccountKey, type EventSnapshot, type RegistryVersion, type StreamBatch } from "../reader.ts";
import { buildDoorView, type DoorPins, type DoorSync, type DoorView } from "../door.ts";
import type { BatchRecord } from "../stream.ts";
import type { Checkpoint } from "../checkpoint.ts";
import type { SlotOpening } from "../slots.ts";
import { CALLS, DECODE, AbiError } from "./abi.ts";
import { RpcError, batch, data, hex, hexQuantity, quantity, type Call, type Transport } from "./rpc.ts";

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

export interface SyncOptions {
  /** Where the records start: the stream's start, or a checkpoint's (count, acc). */
  from?: StreamPoint;
  /** Tried before the operators, in order. */
  payloadSources?: PayloadSource[];
  /** Records per `records` call. */
  recordsPerCall?: number;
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
  /** The stream shows fewer batches than the checkpoint already read. */
  | "head-below-checkpoint"
  /** No source gave records that continue from the starting pair to the head. */
  | "records-do-not-reach-head";

export class SyncError extends Error {
  constructor(
    readonly kind: SyncFailure,
    what: string,
  ) {
    super(`${kind}: ${what}`);
    this.name = "SyncError";
  }
}

const POSTED_TOPIC = keccakString("Posted(uint256,bytes32,bytes32)");
const POST_CALLDATA = 4 + 32 + 32 + 4000;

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

/** Runs one batch of calls on an operator; any failure of that operator is an "rpc" sync failure. */
async function ask(op: Operator, calls: Call[]): Promise<unknown[]> {
  try {
    return await batch(op.transport, calls);
  } catch (e) {
    throw new SyncError("rpc", `${op.name}: ${(e as Error).message}`);
  }
}

/** Asks both operators the same calls; returns each answer's bytes once they agree byte for byte. */
async function agreed(ops: [Operator, Operator], calls: Call[], what: (k: number) => string): Promise<Bytes[]> {
  const [a, b] = await Promise.all(ops.map((op) => ask(op, calls)));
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

function decoded<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof AbiError) throw new SyncError("rpc", e.message);
    throw e;
  }
}

interface AgreedBlock {
  at: Block;
  latest: [bigint, bigint];
  /** An eth_call at that block, by hash, canonical only. */
  call: (to: Bytes, input: Bytes) => Call;
}

/**
 * (1) + (2): the chain id, the tagged block and the latest block from each operator; then one block both show:
 * the lower of the two tagged blocks, which the other must show with the same hash and time.
 */
async function agreedBlock(ops: [Operator, Operator], chainId: bigint, tagName: "finalized" | "latest"): Promise<AgreedBlock> {
  const tops = await Promise.all(
    ops.map((op) =>
      ask(op, [
        { method: "eth_chainId", params: [] },
        { method: "eth_getBlockByNumber", params: [tagName, false] },
        { method: "eth_getBlockByNumber", params: ["latest", false] },
      ]),
    ),
  );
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
  const lo = fin[0]!.number <= fin[1]!.number ? 0 : 1;
  const hi = 1 - lo;
  const at = fin[lo]!;
  if (fin[hi]!.number !== at.number) {
    const [b] = await ask(ops[hi]!, [{ method: "eth_getBlockByNumber", params: [hexQuantity(at.number), false] }]);
    let other: Block;
    try {
      other = block(b, "block");
    } catch (e) {
      throw new SyncError("rpc", `${ops[hi]!.name}: ${(e as Error).message}`);
    }
    fin[hi] = other;
  }
  if (!equal(fin[hi]!.hash, at.hash) || fin[hi]!.time !== at.time || fin[hi]!.number !== at.number) {
    throw new SyncError("operators-disagree", `${tagName === "finalized" ? "finalised" : "latest"} block ${at.number}`);
  }
  const tag = { blockHash: hex(at.hash), requireCanonical: true };
  return {
    at,
    latest: [latest[0]!, latest[1]!],
    call: (to, input) => ({ method: "eth_call", params: [{ to: hex(to), data: hex(input) }, tag] }),
  };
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
  for (const op of ops) {
    try {
      const got: BatchRecord[] = [];
      for (let i = from.count; i < head.count; i += perCall) {
        const n = Math.min(perCall, head.count - i);
        const [r] = await batch(op.transport, [call(stream, CALLS.records(i, n))]);
        const decodedRecords = decodeRecords(DECODE.records(data(r, "records"), n));
        if (!decodedRecords) throw new RpcError("records do not decode");
        got.push(...decodedRecords);
      }
      if (verifyRecordsFrom(from, got, head)) return got;
    } catch (e) {
      if (!(e instanceof RpcError || e instanceof AbiError)) throw e;
    }
  }
  throw new SyncError(
    "records-do-not-reach-head",
    from.count === 0 ? "no operator gave records that reach the head" : "the checkpoint does not continue to the head",
  );
}

/** (5) Payloads for the given batches: from the given sources, then either operator; kept only if they fit the root. */
async function fillPayloads(
  ops: [Operator, Operator],
  stream: Bytes,
  batches: { index: number; root: Bytes; payload: Bytes | null }[],
  recordOf: (index: number) => BatchRecord,
  sources: PayloadSource[],
): Promise<void> {
  const fits = (p: Bytes | null, root: Bytes) => p !== null && p.length === 4000 && equal(chunkAddress(p), root);
  for (const source of sources) {
    for (const b of batches) {
      if (b.payload) continue;
      try {
        const p = await source(b.index, b.root);
        if (fits(p, b.root)) b.payload = p;
      } catch {
        // A source that fails is only one source.
      }
    }
  }
  for (const op of ops) {
    const open = batches.filter((b) => !b.payload);
    if (open.length === 0) break;
    const found = await payloadsFrom(op, stream, open.map((b) => ({ index: b.index, record: recordOf(b.index) })));
    for (const b of open) {
      const p = found.get(b.index) ?? null;
      if (fits(p, b.root)) b.payload = p;
    }
  }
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
}

export interface StreamSyncOptions extends SyncOptions {
  /** "finalized" (default) for anything that decides a ticket; "latest" for a poster's own bookkeeping. */
  blockTag?: "finalized" | "latest";
  /** Skip payloads (records only). */
  recordsOnly?: boolean;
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
  const ab = await agreedBlock(ops, target.chainId, opts.blockTag ?? "finalized");
  const [h] = await agreed(ops, [ab.call(target.stream, CALLS.head())], () => "head()");
  const head = decoded(() => DECODE.head(h!));
  const records = await recordsToHead(ops, ab.call, target.stream, from, head, opts.recordsPerCall ?? 512);
  const batches: StreamBatchRecord[] = records.map((r, k) => ({ ...r, index: from.count + k, payload: null }));
  if (!opts.recordsOnly) {
    await fillPayloads(ops, target.stream, batches, (i) => records[i - from.count]!, opts.payloadSources ?? []);
  }
  return {
    block: { number: ab.at.number, hash: ab.at.hash, time: ab.at.time },
    head,
    from: { count: from.count, acc: from.acc },
    batches,
    latestBlockTimes: ab.latest,
  };
}

/** Reads the event at one finalised block both operators show. */
export async function syncEvent(
  ops: [Operator, Operator],
  target: SyncTarget,
  deviceTime: bigint,
  opts: SyncOptions = {},
): Promise<ChainSync> {
  const from = opts.from ?? STREAM_START;
  const perCall = opts.recordsPerCall ?? 512;

  // (1) + (2)
  const ab = await agreedBlock(ops, target.chainId, "finalized");
  const at = ab.at;
  const latest = ab.latest;
  const call = ab.call;

  // (3) Head and registry, both operators, byte for byte.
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

  // (4) Records from the starting pair to the head, from whichever operator gives ones that reach it.
  const records = await recordsToHead(ops, call, target.stream, from, head, perCall);

  // (5) Payloads for this event's batches: from the given sources, then either operator; checked against the root.
  const start = Math.max(from.count, versions[0]!.fromBatch);
  const batches: StreamBatch[] = [];
  for (let i = start; i < head.count; i++) {
    const r = records[i - from.count]!;
    batches.push({ index: i, root: r.root, time: r.time, payload: null });
  }
  await fillPayloads(ops, target.stream, batches, (i) => records[i - from.count]!, opts.payloadSources ?? []);

  return {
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
    } satisfies EventSnapshot,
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

/**
 * Where a post's payload sits in its calldata (the stream takes only the canonical 4,068 bytes). Nothing else is
 * checked here: the caller keeps the bytes only if their chunk address is the batch's root.
 */
function postPayload(v: unknown): Bytes | null {
  let input: Bytes;
  try {
    input = data(v, "input");
  } catch {
    return null;
  }
  return input.length === POST_CALLDATA ? input.slice(68) : null;
}

/**
 * Each batch's payload is the input of the transaction that posted it (a deposit from the base layer
 * included): found through the Posted log of its index in its block, or, where that gives nothing, among the
 * block's transactions to the stream. Only canonical post calldata is read; the caller checks the root.
 */
async function payloadsFrom(
  op: Operator,
  stream: Bytes,
  want: { index: number; record: BatchRecord }[],
): Promise<Map<number, Bytes>> {
  const out = op.noLogs ? new Map<number, Bytes>() : await payloadsByLogs(op, stream, want);
  const open = want.filter((w) => {
    const p = out.get(w.index);
    return !p || !equal(chunkAddress(p), w.record.root);
  });
  const blocks = [...new Set(open.map((w) => w.record.blockNumber))];
  const step = 20;
  for (let s = 0; s < blocks.length; s += step) {
    const part = blocks.slice(s, s + step);
    let got: unknown[];
    try {
      got = await batch(
        op.transport,
        part.map((n) => ({ method: "eth_getBlockByNumber", params: [hexQuantity(n), true] })),
      );
    } catch {
      continue;
    }
    part.forEach((n, k) => {
      const txs = (got[k] as { transactions?: unknown } | null)?.transactions;
      if (!Array.isArray(txs)) return;
      const here = open.filter((w) => w.record.blockNumber === n);
      for (const tx of txs) {
        const t = tx as { to?: unknown; input?: unknown };
        if (typeof t.to !== "string" || t.to.toLowerCase() !== hex(stream).toLowerCase()) continue;
        const p = postPayload(t.input);
        if (!p) continue;
        const root = chunkAddress(p);
        for (const w of here) if (equal(root, w.record.root)) out.set(w.index, p);
      }
    });
  }
  return out;
}

async function payloadsByLogs(
  op: Operator,
  stream: Bytes,
  want: { index: number; record: BatchRecord }[],
): Promise<Map<number, Bytes>> {
  const out = new Map<number, Bytes>();
  const step = 100;
  for (let s = 0; s < want.length; s += step) {
    const part = want.slice(s, s + step);
    let logs: unknown[];
    try {
      logs = await batch(
        op.transport,
        part.map((w) => ({
          method: "eth_getLogs",
          params: [
            {
              address: hex(stream),
              fromBlock: hexQuantity(w.record.blockNumber),
              toBlock: hexQuantity(w.record.blockNumber),
              topics: [hex(POSTED_TOPIC), hex(u256(w.index))],
            },
          ],
        })),
      );
    } catch {
      continue;
    }
    const txs: { index: number; hash: string }[] = [];
    part.forEach((w, k) => {
      const l = logs[k];
      if (!Array.isArray(l) || l.length !== 1) return;
      const h = (l[0] as { transactionHash?: unknown }).transactionHash;
      if (typeof h === "string" && /^0x[0-9a-fA-F]{64}$/.test(h)) txs.push({ index: w.index, hash: h });
    });
    if (txs.length === 0) continue;
    let got: unknown[];
    try {
      got = await batch(
        op.transport,
        txs.map((t) => ({ method: "eth_getTransactionByHash", params: [t.hash] })),
      );
    } catch {
      continue;
    }
    txs.forEach((t, k) => {
      const p = postPayload((got[k] as { input?: unknown } | null)?.input);
      if (p) out.set(t.index, p);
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
 * checkpoint, or records that do not continue it, throw: shown, never silently replaced.
 */
export async function syncDoor(
  ops: [Operator, Operator],
  pins: DoorPins,
  slots: SlotOpening[],
  deviceTime: bigint,
  checkpoint: Checkpoint | null = null,
  opts: Omit<SyncOptions, "from"> = {},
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
