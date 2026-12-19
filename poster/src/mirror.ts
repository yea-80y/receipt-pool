// The mirror: every final batch of the stream, from every poster and junk included, stored on Swarm as the chunk it
// already is (POST /chunks, span || payload), so history stays readable if chain nodes stop serving old blocks (§9).
// It follows the finalised stream only, in index order, and stops at the first batch whose payload no source gave.
// It also writes the record pages (§4.13), in order: page k only once batch 64k + 63 is stored, so never before that
// batch is final. Its state is two stream points, how far it stored batches and where the next page starts, written
// together atomically after each stored batch and each written page: a crash between an upload and that write
// uploads the same chunk again, never skips one.

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { join } from "node:path";
import {
  RECORDS_PER_PAGE,
  chunkAddress,
  concat,
  encodeRecordPage,
  equal,
  fromHex,
  recordPageAddress,
  spanLE,
  toHex,
  verifyRecordsFrom,
  type Bytes,
} from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import { STREAM_START, SyncError, type PayloadBudget, type StreamPoint, type StreamSync } from "../../src/chain/index.ts";
import { NO_READ_ALARM_SECONDS } from "./engine.ts";

/** Where the mirror reads the finalised stream from (the poster's chain port, or a read-only one). */
export interface MirrorChain {
  /**
   * `recordsOnly`: no payloads, which a record page does not need. `fromBlock`: the block `from` was read at, so a
   * read below it is a lag ("behind-checkpoint"), not a stream that shrank. `payloadBudget`: the most payloads asked.
   */
  stream(tag: "finalized", from: StreamPoint, opts?: { recordsOnly?: boolean; fromBlock?: bigint; payloadBudget?: PayloadBudget }): Promise<StreamSync>;
}

/** A Bee: stores one chunk (span || payload) under the mirror's postage batch and returns the address it computed. */
export interface SwarmPort {
  put(chunk: Bytes): Promise<Bytes>;
}

export interface MirrorConfig {
  /** Batches stored per tick at most, and record pages written per tick at most (a long catch-up runs over several ticks). */
  maxPerTick: number;
}

export interface MirrorReport {
  /** Batches stored this tick. */
  stored: number;
  /** Batches mirrored so far (the next index to store). */
  count: number;
  /** The finalised stream's length at this tick. */
  head: number;
  /** The index whose payload no source gave: the mirror waits for it. */
  waitingFor: number | null;
  /** Record pages written this tick. */
  paged: number;
  /** The next record page to write: page k holds the records of batches 64k .. 64k + 63. */
  page: number;
  /**
   * Why this tick's read gave nothing, when it is only waiting (no alarm): "behind", the finalised block both
   * operators show is below the one the mirror's points were read at (a load-balanced backend's finalised block can
   * step back); "block-unavailable", an operator could not find the block the read was made at. Else null.
   */
  noRead: "behind" | "block-unavailable" | null;
  /**
   * Milliseconds since a stream read last returned, or since the mirror opened if none has: a mirror waiting on
   * operators that never catch up, or that keep losing its block, would otherwise wait in silence for good.
   */
  noReadForMs: number;
}

/**
 * The alarm for a tick that only waited, once no stream read has returned for longer than a poster's finalised read
 * may go without one; null otherwise. Every such tick sounds it: a failure that is not waiting is said on its own.
 */
export function noReadAlarm(r: Pick<MirrorReport, "noRead" | "noReadForMs">): string | null {
  const seconds = Math.floor(r.noReadForMs / 1000);
  const limit = NO_READ_ALARM_SECONDS.finalized;
  if (r.noRead === null || seconds <= limit) return null;
  const why = r.noRead === "behind" ? "the operators' finalised block is below the one the mirror's points were read at" : "an operator cannot find the read's block";
  return `no finalized read for ${seconds} s (alarm past ${limit} s): ${why}`;
}

export class MirrorError extends Error {
  constructor(what: string) {
    super(what);
    this.name = "MirrorError";
  }
}

const POINT_FILE = "mirror-point.json";

export class Mirror {
  /** When a stream read last returned: from the open, so a mirror that never reads is not silent. */
  private lastRead: number;

  private constructor(
    private readonly dir: string,
    private point: StreamPoint,
    /** The stream point before the next page's first batch: its count is 64 times that page's number. */
    private pagePoint: StreamPoint,
    /** The finalised block both points were last read at; null before the first read that moved one. */
    private block: bigint | null,
    private readonly chain: MirrorChain,
    private readonly swarm: SwarmPort,
    private readonly cfg: MirrorConfig,
    private readonly now: () => number,
  ) {
    this.lastRead = now();
  }

  /** `now`: a monotonic clock in milliseconds, for how long since a read returned. */
  static open(dir: string, chain: MirrorChain, swarm: SwarmPort, cfg: MirrorConfig, now: () => number = () => performance.now()): Mirror {
    if (!Number.isInteger(cfg.maxPerTick) || cfg.maxPerTick < 1) throw new Error("maxPerTick must be a positive integer");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const path = join(dir, POINT_FILE);
    let point: StreamPoint = STREAM_START;
    let pagePoint: StreamPoint = STREAM_START;
    let block: bigint | null = null;
    if (existsSync(path)) {
      const p = JSON.parse(readFileSync(path, "utf8")) as { count?: unknown; acc?: unknown; page?: unknown; pageAcc?: unknown; block?: unknown };
      const count = p.count as number;
      const page = p.page as number;
      // A page is written only from batches already stored, so its start never passes the batch point (nor is count
      // ever below zero).
      const ok = Number.isInteger(count) && Number.isInteger(page) && page >= 0 && page * RECORDS_PER_PAGE <= count;
      // A point written before blocks were kept has none: the next read that moves a point writes one.
      const blockOk = p.block === undefined || (typeof p.block === "string" && /^(0|[1-9][0-9]*)$/.test(p.block));
      if (!ok || !blockOk || typeof p.acc !== "string" || typeof p.pageAcc !== "string") throw new Error(`${path}: not a mirror point`);
      point = { count, acc: fromHex(p.acc, 32) };
      pagePoint = { count: page * RECORDS_PER_PAGE, acc: fromHex(p.pageAcc, 32) };
      block = p.block === undefined ? null : BigInt(p.block as string);
    }
    return new Mirror(dir, point, pagePoint, block, chain, swarm, cfg, now);
  }

  get mirrored(): StreamPoint {
    return { count: this.point.count, acc: this.point.acc };
  }

  /** As in the report, also after a tick that threw. */
  get noReadForMs(): number {
    return Math.max(0, this.now() - this.lastRead);
  }

  /** Every stream read goes through here: one that returns is the mirror hearing from the chain. */
  private async read(from: StreamPoint, opts: Parameters<MirrorChain["stream"]>[2]): Promise<StreamSync> {
    const s = await this.chain.stream("finalized", from, opts);
    this.lastRead = this.now();
    return s;
  }

  async tick(): Promise<MirrorReport> {
    const waiting = (paged: number, noRead: MirrorReport["noRead"]): MirrorReport => ({ stored: 0, count: this.point.count, head: this.point.count, waitingFor: null, paged, page: this.pagePoint.count / RECORDS_PER_PAGE, noRead, noReadForMs: this.noReadForMs });
    // Pages first, from batches already stored: a page that is due never waits behind a batch not storable yet.
    let paged: number;
    try {
      paged = await this.writePages();
    } catch (e) {
      const on = waitingOn(e);
      if (on) return waiting(0, on);
      throw e;
    }
    let s: StreamSync;
    try {
      // Payloads only for the batches this tick can store: a long catch-up asks for each once, as it gets to it.
      s = await this.read(this.point, { ...this.since(), payloadBudget: { max: this.cfg.maxPerTick } });
    } catch (e) {
      const on = waitingOn(e);
      if (on) return waiting(paged, on);
      throw e;
    }
    let stored = 0;
    let waitingFor: number | null = null;
    for (const b of s.batches) {
      if (stored >= this.cfg.maxPerTick) break;
      if (b.index !== this.point.count) throw new MirrorError(`stream gave batch ${b.index} where ${this.point.count} was next`);
      if (!b.payload) {
        waitingFor = b.index;
        break;
      }
      if (!equal(chunkAddress(b.payload), b.root)) throw new MirrorError(`batch ${b.index}: payload does not fit its root`);
      const address = await this.swarm.put(concat(spanLE(b.payload.length), b.payload));
      if (!equal(address, b.root)) throw new MirrorError(`batch ${b.index}: Swarm stored it at another address`);
      this.save({ count: b.index + 1, acc: accNext(this.point.acc, b) }, this.pagePoint, s.block.number);
      stored++;
    }
    return { stored, count: this.point.count, head: s.head.count, waitingFor, paged, page: this.pagePoint.count / RECORDS_PER_PAGE, noRead: null, noReadForMs: this.noReadForMs };
  }

  /** The block the points were read at, for a read to compare its own with. */
  private since(): { fromBlock?: bigint } {
    return this.block === null ? {} : { fromBlock: this.block };
  }

  /**
   * The pages whose batches are all stored, in order. Their records are read again from the finalised stream and
   * must fold from the page point to the batch point: two points the mirror reached itself, from final batches
   * only. So a page holds exactly the records the mirror already followed, and is the same bytes every time.
   */
  private async writePages(): Promise<number> {
    if (this.point.count < this.pagePoint.count + RECORDS_PER_PAGE) return 0;
    const s = await this.read(this.pagePoint, { recordsOnly: true, ...this.since() });
    const held = this.point.count - this.pagePoint.count;
    if (s.batches.length < held) {
      // At or past the block the batch point was read at, the finalised stream cannot be shorter than it.
      if (this.block !== null) throw new MirrorError(`the finalised stream at block ${s.block.number} shows ${s.head.count} batches, the mirror stored ${this.point.count} by block ${this.block}`);
      // A point written before blocks were kept: operators behind the read that moved it, not wrong.
      return 0;
    }
    const records = s.batches.slice(0, held);
    if (!verifyRecordsFrom(this.pagePoint, records, this.point)) {
      throw new MirrorError(`records from batch ${this.pagePoint.count} do not reach the mirrored point ${this.point.count}`);
    }
    let paged = 0;
    for (let at = 0; at + RECORDS_PER_PAGE <= held && paged < this.cfg.maxPerTick; at += RECORDS_PER_PAGE) {
      const ofPage = records.slice(at, at + RECORDS_PER_PAGE);
      const page = encodeRecordPage(ofPage);
      const address = await this.swarm.put(concat(spanLE(page.length), page));
      if (!equal(address, recordPageAddress(page))) {
        throw new MirrorError(`record page ${this.pagePoint.count / RECORDS_PER_PAGE}: Swarm stored it at another address`);
      }
      this.save(this.point, { count: this.pagePoint.count + RECORDS_PER_PAGE, acc: ofPage.reduce(accNext, this.pagePoint.acc) }, s.block.number);
      paged++;
    }
    return paged;
  }

  /**
   * Write, fsync, rename over the old point, fsync the directory: the file is always one whole point. `block` is the
   * read's, never below the one kept (a read below it is "behind-checkpoint"), so both points hold at it.
   */
  private save(p: StreamPoint, page: StreamPoint, block: bigint): void {
    const path = join(this.dir, POINT_FILE);
    const tmp = `${path}.tmp`;
    const fd = openSync(tmp, "w", 0o600);
    try {
      writeSync(fd, JSON.stringify({ count: p.count, acc: toHex(p.acc), page: page.count / RECORDS_PER_PAGE, pageAcc: toHex(page.acc), block: block.toString() }));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, path);
    const d = openSync(this.dir, "r");
    try {
      fsyncSync(d);
    } finally {
      closeSync(d);
    }
    this.point = p;
    this.pagePoint = page;
    this.block = block;
  }
}

/** A read that gave nothing only because an operator lags: what it waits on, or null for any other failure. */
function waitingOn(e: unknown): MirrorReport["noRead"] {
  if (!(e instanceof SyncError)) return null;
  return e.kind === "behind-checkpoint" ? "behind" : e.kind === "block-unavailable" ? "block-unavailable" : null;
}

/** A Bee over HTTP. The batch id is the mirror's own postage batch; the address check is the caller's. */
export class HttpSwarm implements SwarmPort {
  private readonly base: string;

  constructor(
    beeUrl: string,
    private readonly batchId: string,
    private readonly timeoutMs = 30_000,
  ) {
    if (!/^[0-9a-f]{64}$/.test(batchId)) throw new Error("postage batch id: 64 lowercase hex characters");
    this.base = beeUrl.replace(/\/+$/, "");
  }

  async put(chunk: Bytes): Promise<Bytes> {
    const res = await fetch(`${this.base}/chunks`, {
      method: "POST",
      headers: { "content-type": "application/octet-stream", "swarm-postage-batch-id": this.batchId },
      body: Buffer.from(chunk),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new MirrorError(`POST /chunks: ${res.status}`);
    const j = (await res.json()) as { reference?: unknown };
    if (typeof j.reference !== "string" || !/^[0-9a-f]{64}$/.test(j.reference)) throw new MirrorError("POST /chunks: no reference");
    return fromHex(`0x${j.reference}`, 32);
  }
}
