// The mirror: every final batch of the stream, from every poster and junk included, stored on Swarm as the chunk it
// already is (POST /chunks, span || payload), so history stays readable if chain nodes stop serving old blocks (§9).
// It follows the finalised stream only, in index order, and stops at the first batch whose payload no source gave.
// Its one piece of state is how far it got (count and acc), written atomically after each stored batch: a crash
// between storing and writing stores that one chunk again, never skips one.

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { join } from "node:path";
import { chunkAddress, concat, equal, fromHex, spanLE, toHex, type Bytes } from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import { STREAM_START, type StreamPoint, type StreamSync } from "../../src/chain/index.ts";

/** Where the mirror reads the finalised stream from (the poster's chain port, or a read-only one). */
export interface MirrorChain {
  stream(tag: "finalized", from: StreamPoint): Promise<StreamSync>;
}

/** A Bee: stores one chunk (span || payload) under the mirror's postage batch and returns the address it computed. */
export interface SwarmPort {
  put(chunk: Bytes): Promise<Bytes>;
}

export interface MirrorConfig {
  /** Batches stored per tick at most (a long catch-up runs over several ticks). */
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
}

export class MirrorError extends Error {
  constructor(what: string) {
    super(what);
    this.name = "MirrorError";
  }
}

const POINT_FILE = "mirror-point.json";

export class Mirror {
  private constructor(
    private readonly dir: string,
    private point: StreamPoint,
    private readonly chain: MirrorChain,
    private readonly swarm: SwarmPort,
    private readonly cfg: MirrorConfig,
  ) {}

  static open(dir: string, chain: MirrorChain, swarm: SwarmPort, cfg: MirrorConfig): Mirror {
    if (!Number.isInteger(cfg.maxPerTick) || cfg.maxPerTick < 1) throw new Error("maxPerTick must be a positive integer");
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const path = join(dir, POINT_FILE);
    let point: StreamPoint = STREAM_START;
    if (existsSync(path)) {
      const p = JSON.parse(readFileSync(path, "utf8")) as { count?: unknown; acc?: unknown };
      if (!Number.isInteger(p.count) || (p.count as number) < 0 || typeof p.acc !== "string") throw new Error(`${path}: not a mirror point`);
      point = { count: p.count as number, acc: fromHex(p.acc, 32) };
    }
    return new Mirror(dir, point, chain, swarm, cfg);
  }

  get mirrored(): StreamPoint {
    return { count: this.point.count, acc: this.point.acc };
  }

  async tick(): Promise<MirrorReport> {
    const s = await this.chain.stream("finalized", this.point);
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
      this.save({ count: b.index + 1, acc: accNext(this.point.acc, b) });
      stored++;
    }
    return { stored, count: this.point.count, head: s.head.count, waitingFor };
  }

  /** Write, fsync, rename over the old point, fsync the directory: the file is always one whole point. */
  private save(p: StreamPoint): void {
    const path = join(this.dir, POINT_FILE);
    const tmp = `${path}.tmp`;
    const fd = openSync(tmp, "w", 0o600);
    try {
      writeSync(fd, JSON.stringify({ count: p.count, acc: toHex(p.acc) }));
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
  }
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
