// An in-memory chain for the engine's tests. Key k is a pair: poster key k signs Post, gas key k sends its postFor and
// pays, with nonces, a pool that replaces a transaction at the same nonce only for 10% more on both fee fields, and
// mining in nonce order. Every block has a time. A mined postFor is checked as Stream.sol checks it (Expired once the
// block's time is past its deadline, BadSignature, BadSeq when seq is not the poster key's count) and a refused one
// is mined all the same, its payload public. Finalised, safe and latest heads; reorgs of the unsafe head, the dropped
// transactions back in the pool or gone; batches from other posters; a third party sending a post it has seen; a
// stalled sequencer. Every broadcast is logged with its clock time, key, nonce, seq, deadline and fees, so two runs
// can be compared, and every payload the operator is shown, so the privacy rule can be checked.

import type { Hex } from "viem";
import { chunkAddress, concat, encodeRecord, equal, fromHex as fromHexBytes, keccak256, toHex, uintBE, type Bytes } from "../../src/index.ts";
import { accNext } from "../../src/stream.ts";
import { OWN_START, SyncError, foldOwn, type BlockTag, type OwnPoint, type PostersSync, type StreamPoint, type StreamSync } from "../../src/chain/index.ts";
import type { BlockRef, ChainPort, Fees, PostCall } from "../src/engine.ts";
import type { SignedTx } from "../src/store.ts";

/** The tests' till, with every till place of a base batch. */
export const TILL = "0x00000000000000000000000000000000000000aa" as const;
export const TILLS: ReadonlyMap<string, number> = new Map([[TILL, 18]]);

type Kind = "post" | "cancel";

interface FakeTx {
  hash: Hex;
  raw: Hex;
  key: number;
  nonce: number;
  kind: Kind;
  call: PostCall | null;
  fees: Fees;
}

export interface Landed {
  root: Bytes;
  poster: Bytes;
  time: bigint;
  blockNumber: bigint;
  payload: Bytes;
  /** The Post's deadline it landed under; null for a batch laid down by a test. */
  deadline: bigint | null;
  /** Landed by a third party, from its own key, with a Post it saw. */
  third?: boolean;
}

export interface Sent {
  at: number;
  key: number;
  nonce: number;
  kind: Kind;
  seq: number | null;
  deadline: bigint | null;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  gas: bigint;
}

export type Refusal = "Expired" | "BadSignature" | "BadSeq";

export interface Refused {
  key: number;
  nonce: number | null;
  reason: Refusal;
  root: Hex;
  block: bigint;
  time: bigint;
  deadline: bigint;
  /** The seal count once its block was sealed (an order a reorg never rewinds; the record stays when it is replaced). */
  seal: number;
  /** The refused Post's seq, and its block's hash (set once the block is sealed). */
  seq: number;
  hash: Hex | null;
  /** Its place in the order of events (`FakeChain.nextEvent`). */
  order: number;
}

/** A batch a third party landed, kept when its block is replaced: the signed Post, and where it stood. */
export interface ThirdLanding {
  root: Hex;
  seq: number;
  deadline: bigint;
  /** The seal count once its block was sealed, and that block's number and hash. */
  seal: number;
  block: bigint;
  hash: Hex | null;
}

interface Block {
  number: bigint;
  time: bigint;
  hash: Bytes;
  txs: FakeTx[];
}

/** Poster key k's address: ...01 + k. */
export const posterAddress = (k: number): Bytes => {
  const a = new Uint8Array(20);
  a[19] = k + 1;
  return a;
};
/** Gas key k's address: 0xaa in the byte before. */
export const gasAddress = (k: number): Bytes => {
  const a = new Uint8Array(20);
  a[18] = 0xaa;
  a[19] = k + 1;
  return a;
};
/** A poster outside every set. */
export const STRANGER = posterAddress(250);

/** The fake's Post signature: bound to the poster key, the root, the deadline and the seq, checked when mined. */
export function fakePostSig(key: number, root: Bytes, deadline: bigint, seq: number): Bytes {
  const h = keccak256(concat(posterAddress(key), root, uintBE(deadline, 6), uintBE(BigInt(seq), 6)));
  return concat(h, keccak256(h));
}

const slotOf = (key: number, nonce: number) => `${key}:${nonce}`;
const ACC_START = new Uint8Array(32) as Bytes;

export class FakeChain implements ChainPort {
  baseFeeWei = 5_000_000n;
  /** Broadcasts are lost on the way (taken by no one) while set. */
  dropBroadcasts = false;
  /** Records but no payloads (no source could give them) while set. */
  hidePayloads = false;
  /** Blocks never stop: before a read, an empty block at the clock's second when the head is older. */
  heartbeat = true;
  /** No block at all while set: a stalled sequencer. */
  stalled = false;
  /** Posts stay in the pool, unmined, while set (a sequencer or builder that leaves them out); cancels still go. */
  censorPosts = false;
  /** The same for the posts of these keys only (a stuck main poster beside a standby that lands). */
  readonly censorKeys = new Set<number>();
  /** Simulations get no answer while set. */
  simulateFails = false;
  /** Cancels stay in the pool, unmined, while set. */
  censorCancels = false;
  /** A gas key's nonce at this block gets no answer. */
  nonceFailsAt: bigint | null = null;
  /** Receipt reads get no answer while set. */
  receiptsFail = false;
  /** Reads of these tags fail (an operator that does not answer, or two that disagree). */
  readonly failReads = new Set<BlockTag>();
  /** Every read through a view at these key offsets fails: one poster set's own operators gone, the other's fine. */
  readonly blind = new Set<number>();
  /** A broadcast this answers for is lost on the way, with that answer (one request that fails). */
  lose: ((tx: { key: number; nonce: number; kind: Kind }) => string | null) | null = null;
  /** Payloads no source gives, by root (a batch whose places are unknown). */
  readonly hidden = new Set<Hex>();
  /** Before every read, every block is safe (a safe head that keeps up with the latest). */
  autoSafe = false;
  /** Per tag, how many blocks below it the agreed block of a read is (an operator lagging). */
  readonly lag: Partial<Record<BlockTag, number>> = {};
  /** Every read of the poster sets, by tag, in order; and every key a read asked for. */
  readonly reads: BlockTag[] = [];
  readonly asked = new Set<string>();
  readonly sent: Sent[] = [];
  readonly refused: Refused[] = [];
  /** Every post a reorg put back in the pool after it had been mined, with the clock (ms) of that reorg. */
  readonly putBack: { key: number; nonce: number; root: Hex; deadline: bigint; at: number; order: number }[] = [];
  private events = 0;
  /**
   * The next place in one order of the events a judge compares: refusals, put-backs and whatever a caller numbers
   * (a schedule's ticks). Events in one clock millisecond keep the order they happened in.
   */
  nextEvent(): number {
    return ++this.events;
  }
  readonly landed: Landed[] = [];
  /** Every payload the operator was shown (in a simulation or a broadcast), by root, with each deadline it carried. */
  readonly shown = new Map<Hex, { payload: Bytes; key: number; deadlines: bigint[] }>();
  /** Called the first time the operator is shown a payload, with the key whose post carried it, before anything else. */
  onFirstShown: ((root: Hex, payload: Bytes, key: number) => void) | null = null;
  /** Per Post (root and deadline), the batches as of the safe head when the operator first saw it. */
  readonly safeCountAtPost = new Map<string, number>();
  /** Blocks sealed so far, replaced ones included: an order of events a reorg never rewinds. */
  seals = 0;
  /** Per root of a postFor of ours, the seal count once the first block holding it (landed or refused) was sealed. */
  readonly inBlockAt = new Map<Hex, number>();
  /** Every batch a third party landed, kept when its block is replaced. */
  readonly thirdLanded: ThirdLanding[] = [];
  /** Every root of a postFor of ours that ever landed, in a block kept or since replaced. */
  readonly everLanded = new Set<Hex>();
  /** Every block ever sealed, replaced ones included, by hash: its number and its parent's hash. */
  private readonly sealed = new Map<Hex, { number: bigint; parent: Hex | null }>();
  /**
   * Every root a poster's read through a view showed in a block (in a batch read, or a receipt of its own post): per
   * view (its first key), the seal count and the clock when that view first showed it.
   */
  readonly seenBy = new Map<Hex, Map<number, { seal: number; t: number }>>();
  /** Per root, the seal count when an operator was first shown a Post of it. */
  readonly firstShownAt = new Map<Hex, number>();
  private readonly byHash = new Map<Hex, FakeTx>();

  private noteSeen(root: Hex, view: number): void {
    const by = this.seenBy.get(root) ?? new Map<number, { seal: number; t: number }>();
    if (!by.has(view)) by.set(view, { seal: this.seals, t: this.clock() });
    this.seenBy.set(root, by);
  }

  /** A signed transaction's key, nonce and kind. */
  txOf(raw: Hex): { key: number; nonce: number; kind: Kind } | null {
    const tx = this.byRaw.get(raw);
    return tx ? { key: tx.key, nonce: tx.nonce, kind: tx.kind } : null;
  }

  /** The key and gas nonce of every postFor signed for this root. */
  postsOf(root: Hex): { key: number; nonce: number }[] {
    return [...this.byHash.values()].filter((t) => t.call && toHex(chunkAddress(t.call.payload)) === root).map((t) => ({ key: t.key, nonce: t.nonce }));
  }
  /** Per Post (root and deadline), the seal count when the operator first saw it. */
  readonly shownAt = new Map<string, number>();
  finalBlock = 0n;
  safeBlock = 0n;
  /** Batches as of the finalised and safe heads (counts, so a test can lay down records of its own). */
  finalCount = 0;
  safeCount = 0;
  private readonly blocks: Block[];
  private readonly nonces: number[];
  /** Each gas key's nonce after each block. */
  private readonly history: number[][];
  private readonly mempool = new Map<string, FakeTx>();
  private readonly byRaw = new Map<Hex, FakeTx>();
  /** Every signed Post the operator was shown, by root, deadline and seq. */
  private readonly seen = new Map<string, { key: number; call: PostCall }>();
  /** The hashes of our transactions mined in the chain as it stands. */
  private readonly minedTx = new Set<Hex>();
  /** Of those, the posts that landed their batch (a receipt with status 1). */
  private readonly succeededTx = new Set<Hex>();
  /** The time of the next block, when a reorg rebuilds from an earlier one. */
  private nextTime: bigint | null = null;
  private uid = 0;

  constructor(
    readonly keyCount: number,
    private readonly clock: () => number,
  ) {
    this.nonces = Array.from({ length: keyCount }, () => 0);
    this.history = [[...this.nonces]];
    this.blocks = [{ number: 0n, time: this.now(), hash: this.newHash(), txs: [] }];
    this.sealed.set(toHex(this.blocks[0]!.hash) as Hex, { number: 0n, parent: null });
  }

  private now(): bigint {
    return BigInt(Math.floor(this.clock() / 1000));
  }

  private newHash(): Bytes {
    return keccak256(uintBE(BigInt(++this.uid), 32));
  }

  private get head(): Block {
    return this.blocks[this.blocks.length - 1]!;
  }

  get latestBlock(): bigint {
    return this.head.number;
  }

  get addresses(): Hex[] {
    return Array.from({ length: this.keyCount }, (_, k) => toHex(posterAddress(k)) as Hex);
  }

  /** Keys offset .. offset+count-1 as a chain of their own: two posters on one chain. */
  view(offset: number, count: number): ChainPort {
    const c = this;
    return {
      keyCount: count,
      addresses: this.addresses.slice(offset, offset + count),
      baseFee: () => c.baseFee(),
      nonce: (k, at) => c.nonce(offset + k, at),
      posters: async (tag, keys, from, fromBlock) => {
        if (c.blind.has(offset)) throw new SyncError("rpc", `operator a: no answer at ${tag}`);
        const sync = await c.posters(tag, keys, from, fromBlock);
        for (const p of sync.posters) for (const b of p.batches) c.noteSeen(toHex(b.root) as Hex, offset);
        return sync;
      },
      signPost: (k, root, deadline, seq) => c.signPost(offset + k, root, deadline, seq),
      signPostFor: (k, n, call, f) => c.signPostFor(offset + k, n, call, f),
      signCancel: (k, n, f) => c.signCancel(offset + k, n, f),
      simulate: (k, call, at, gas) => c.simulate(offset + k, call, at, gas),
      broadcast: (raw) => c.broadcast(raw),
      mined: async (hashes) => {
        const any = await c.mined(hashes);
        for (const h of hashes) {
          const call = c.minedTx.has(h) ? c.byHash.get(h)?.call : null;
          if (call) c.noteSeen(toHex(chunkAddress(call.payload)) as Hex, offset);
        }
        return any;
      },
      landedOwn: (hashes) => c.landedOwn(hashes),
      shows: (at) => c.shows(at),
    };
  }

  /** The time the next block takes: after a reorg the first rebuilt one's, else the clock's (never going back). */
  private blockTime(): bigint {
    const t = this.nextTime ?? (this.now() > this.head.time ? this.now() : this.head.time);
    this.nextTime = null;
    return t;
  }

  private seal(time: bigint, txs: FakeTx[]): void {
    this.seals++;
    const number = this.head.number + 1n;
    const parent = toHex(this.head.hash) as Hex;
    const block = { number, time, hash: this.newHash(), txs };
    this.blocks.push(block);
    this.history[Number(number)] = [...this.nonces];
    const hash = toHex(block.hash) as Hex;
    this.sealed.set(hash, { number, parent });
    for (const list of [this.refused, this.thirdLanded]) {
      for (let i = list.length - 1; i >= 0 && list[i]!.seal === this.seals; i--) list[i]!.hash = hash;
    }
  }

  /** Whether the block `ancestor` is the block `of` or one of its ancestors: one chain, whatever replaced either since. */
  inChainOf(ancestor: Hex, of: Hex): boolean {
    const top = this.sealed.get(ancestor);
    if (!top) return false;
    for (let h: Hex | null = of; h !== null; ) {
      const b = this.sealed.get(h);
      if (!b || b.number < top.number) return false;
      if (h === ancestor) return true;
      h = b.parent;
    }
    return false;
  }

  /** Whether the block `hash` is in the chain as it stands. */
  stands(hash: Hex): boolean {
    return this.inChainOf(hash, toHex(this.head.hash) as Hex);
  }

  /** The highest block of the chain as it stands timed at or before `time` (the genesis block at the least). */
  blockAtOrBefore(time: bigint): bigint {
    let i = this.blocks.length - 1;
    while (i > 0 && this.blocks[i]!.time > time) i--;
    return BigInt(i);
  }

  private beat(): void {
    if (this.heartbeat && !this.stalled && this.head.time < this.now()) this.seal(this.blockTime(), []);
  }

  /** n blocks with nothing in them. */
  mineEmpty(n: number): void {
    for (let k = 0; k < n && !this.stalled; k++) this.seal(this.blockTime(), []);
  }

  /** One block: every transaction whose nonce is next for its key and whose fee covers the base fee, repeatedly. */
  mine(): void {
    if (this.stalled) return;
    const time = this.blockTime();
    const number = this.head.number + 1n;
    const txs: FakeTx[] = [];
    for (let progress = true; progress; ) {
      progress = false;
      for (const tx of [...this.mempool.values()].sort((a, b) => a.nonce - b.nonce)) {
        if (tx.nonce !== this.nonces[tx.key] || tx.fees.maxFeePerGas < this.baseFeeWei) continue;
        if ((this.censorPosts || this.censorKeys.has(tx.key)) && tx.kind === "post") continue;
        if (this.censorCancels && tx.kind === "cancel") continue;
        this.mempool.delete(slotOf(tx.key, tx.nonce));
        this.minedTx.add(tx.hash);
        this.nonces[tx.key]!++;
        if (this.execute(tx.key, tx.nonce, tx.call, number, time)) this.succeededTx.add(tx.hash);
        txs.push(tx);
        progress = true;
      }
    }
    this.seal(time, txs);
  }

  /** Runs a postFor as the stream does: a refusal is recorded (and mined), a success appends the batch. */
  private execute(key: number, nonce: number | null, call: PostCall | null, number: bigint, time: bigint, third = false): boolean {
    if (!call) return false;
    const root = chunkAddress(call.payload);
    // In this block, landed or refused: public from the moment it is sealed, whatever replaces the block later.
    if (!this.inBlockAt.has(toHex(root) as Hex)) this.inBlockAt.set(toHex(root) as Hex, this.seals + 1);
    const reason: Refusal | null =
      time > call.deadline
        ? "Expired"
        : !equal(call.sig, fakePostSig(key, root, call.deadline, call.seq))
          ? "BadSignature"
          : call.seq !== this.countOf(key, number)
            ? "BadSeq"
            : null;
    if (reason) {
      this.refused.push({ key, nonce, reason, root: toHex(root) as Hex, block: number, time, deadline: call.deadline, seal: this.seals + 1, seq: call.seq, hash: null, order: this.nextEvent() });
      return false;
    }
    this.everLanded.add(toHex(root) as Hex);
    if (third) this.thirdLanded.push({ root: toHex(root) as Hex, seq: call.seq, deadline: call.deadline, seal: this.seals + 1, block: number, hash: null });
    this.landed.push({ root, poster: posterAddress(key), time, blockNumber: number, payload: call.payload, deadline: call.deadline, ...(third ? { third } : {}) });
    return true;
  }

  /** Poster key k's batches in the stream as of block `at`. */
  countOf(key: number, at: bigint): number {
    const who = posterAddress(key);
    return this.landed.filter((b) => b.blockNumber <= at && equal(b.poster, who)).length;
  }

  async baseFee(): Promise<bigint> {
    return this.baseFeeWei;
  }

  private canonical(at: BlockRef): Block {
    const b = this.blocks[Number(at.number)];
    if (!b || !equal(b.hash, at.hash)) throw new Error(`block ${at.number} is not on this chain`);
    return b;
  }

  async nonce(key: number, at: "pending" | "latest" | BlockRef): Promise<number> {
    if (at === "latest") return this.nonces[key]!;
    if (at !== "pending" && at.number === this.nonceFailsAt) throw new Error(`eth_getTransactionCount at ${at.number}: no answer`);
    if (at !== "pending") return this.history[Number(this.canonical(at).number)]![key]!;
    let n = this.nonces[key]!;
    while (this.mempool.has(slotOf(key, n))) n++;
    return n;
  }

  /** The stream as of a head: its block, and the batches mined in it or before. */
  asOf(tag: BlockTag): { block: Block; batches: Landed[] } {
    if (tag === "finalized") return { block: this.blocks[Number(this.finalBlock)]!, batches: this.landed.slice(0, this.finalCount) };
    if (tag === "safe") return { block: this.blocks[Number(this.safeBlock)]!, batches: this.landed.slice(0, this.safeCount) };
    return { block: this.head, batches: [...this.landed] };
  }

  /**
   * syncPosters as the library answers it: the given keys' batches only, each key's past its point, at the tag's
   * block less its lag; "behind-checkpoint" below `fromBlock`, "head-below-checkpoint" for a key with fewer batches
   * than its point. A point that does not fold over its key's batches is a test's mistake.
   */
  async posters(tag: BlockTag, keys: readonly Hex[], from: readonly OwnPoint[], fromBlock: bigint | null): Promise<PostersSync> {
    this.beat();
    if (this.autoSafe) this.makeSafe(this.head.number);
    this.reads.push(tag);
    for (const k of keys) this.asked.add(k.toLowerCase());
    if (this.failReads.has(tag)) throw new SyncError("rpc", `operator b: no answer at ${tag}`);
    const as = this.asOf(tag);
    const block = this.blocks[Math.max(0, Number(as.block.number) - (this.lag[tag] ?? 0))]!;
    if (fromBlock !== null && block.number < fromBlock) throw new SyncError("behind-checkpoint", `the ${tag} block is ${block.number}, the points were read at ${fromBlock}`);
    const all = as.batches.filter((b) => b.blockNumber <= block.number);
    // Folds are kept per batch with the index and the fold before it, so a long schedule hashes each batch once.
    let acc = ACC_START;
    for (const [index, b] of all.entries()) acc = this.cached(this.accs, b, index, acc, () => accNext(acc, b));
    const posters = keys.map((k, i) => {
      const start = from[i] ?? OWN_START;
      const mine = all.map((b, index) => ({ b, index })).filter(({ b }) => this.posterHex(b) === k.toLowerCase());
      if (mine.length < start.count) throw new SyncError("head-below-checkpoint", `poster ${k} shows ${mine.length} batches, the checkpoint read ${start.count}`);
      let fp: Bytes = OWN_START.fingerprint;
      const fold = ({ b, index }: { b: Landed; index: number }) => (fp = this.cached(this.folds, b, index, fp, () => foldOwn(fp, index, encodeRecord(b))));
      mine.slice(0, start.count).forEach(fold);
      if (!equal(fp, start.fingerprint)) throw new Error(`fake chain: poster ${k}'s point does not fold over its batches`);
      mine.slice(start.count).forEach(fold);
      return {
        poster: fromHexBytes(k),
        from: start,
        count: mine.length,
        fingerprint: fp,
        batches: mine.slice(start.count).map(({ b, index }) => ({
          root: b.root,
          poster: b.poster,
          time: b.time,
          blockNumber: b.blockNumber,
          index,
          payload: this.hidePayloads || this.hidden.has(toHex(b.root) as Hex) ? null : b.payload,
        })),
      };
    });
    return {
      block: { number: block.number, hash: block.hash, time: block.time },
      head: { count: all.length, acc },
      posters,
      latestBlockTimes: [this.head.time, this.head.time],
      payloadsAsked: 0,
      payloadsLeft: 0,
    };
  }

  private readonly accs = new WeakMap<Landed, { index: number; prev: Bytes; out: Bytes }>();
  private readonly folds = new WeakMap<Landed, { index: number; prev: Bytes; out: Bytes }>();
  private readonly hexes = new WeakMap<Landed, string>();

  /** f(prev) for batch b at index, computed once while b sits at that index after that same prev. */
  private cached(memo: WeakMap<Landed, { index: number; prev: Bytes; out: Bytes }>, b: Landed, index: number, prev: Bytes, f: () => Bytes): Bytes {
    const c = memo.get(b);
    if (c && c.index === index && c.prev === prev) return c.out;
    const out = f();
    memo.set(b, { index, prev, out });
    return out;
  }

  private posterHex(b: Landed): string {
    let h = this.hexes.get(b);
    if (h === undefined) this.hexes.set(b, (h = toHex(b.poster)));
    return h;
  }

  /**
   * syncStream as the library answers it, at the tag's block less its lag: "behind-checkpoint" below `fromBlock`;
   * with a payload budget, payloads past it (oldest first) left out, as the operators were not asked for them.
   */
  async stream(tag: BlockTag, from: StreamPoint, opts: { recordsOnly?: boolean; fromBlock?: bigint; payloadBudget?: { max: number } } = {}): Promise<StreamSync> {
    this.beat();
    this.streamReads.push({ tag, from: from.count, ...opts });
    const as = this.asOf(tag);
    const lag = this.lag[tag] ?? 0;
    const block = lag ? this.blocks[Math.max(0, Number(as.block.number) - lag)]! : as.block;
    if (opts.fromBlock !== undefined && block.number < opts.fromBlock) throw new SyncError("behind-checkpoint", `the ${tag} block is ${block.number}, the point was read at ${opts.fromBlock}`);
    const all = lag ? as.batches.filter((b) => b.blockNumber <= block.number) : as.batches;
    if (all.length < from.count) throw new Error("head below checkpoint");
    let acc = new Uint8Array(32) as Bytes;
    for (const b of all) acc = accNext(acc, b);
    const max = opts.recordsOnly ? 0 : (opts.payloadBudget?.max ?? Infinity);
    const asked = Math.min(all.length - from.count, max);
    return {
      block: { number: block.number, hash: block.hash, time: block.time },
      head: { count: all.length, acc },
      from,
      batches: all.slice(from.count).map((b, k) => ({ ...b, index: from.count + k, payload: this.hidePayloads || opts.recordsOnly || k >= max ? null : b.payload })),
      latestBlockTimes: [this.head.time, this.head.time],
      payloadsAsked: asked,
      payloadsLeft: all.length - from.count - asked,
    };
  }

  /** Every stream read (a mirror's), in order: its tag, starting count and options. */
  readonly streamReads: { tag: BlockTag; from: number; recordsOnly?: boolean; fromBlock?: bigint; payloadBudget?: { max: number } }[] = [];

  private signed(key: number, nonce: number, kind: Kind, call: PostCall | null, fees: Fees): SignedTx {
    const body = {
      key,
      nonce,
      kind,
      call: call ? { p: toHex(call.payload), seq: call.seq, deadline: String(call.deadline), sig: toHex(call.sig) } : null,
      f: [fees.maxFeePerGas, fees.maxPriorityFeePerGas, fees.gas].map(String),
    };
    const raw = ("0x" + Buffer.from(JSON.stringify(body)).toString("hex")) as Hex;
    const tx: FakeTx = { hash: toHex(keccak256(Buffer.from(raw.slice(2), "hex"))) as Hex, raw, key, nonce, kind, call, fees };
    this.byRaw.set(raw, tx);
    this.byHash.set(tx.hash, tx);
    return { hash: tx.hash, raw, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
  }

  async signPost(key: number, root: Bytes, deadline: bigint, seq: number): Promise<Bytes> {
    return fakePostSig(key, root, deadline, seq);
  }

  async signPostFor(key: number, nonce: number, call: PostCall, fees: Fees): Promise<SignedTx> {
    return this.signed(key, nonce, "post", call, fees);
  }

  async signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx> {
    return this.signed(key, nonce, "cancel", null, fees);
  }

  private show(key: number, call: PostCall): void {
    const root = toHex(chunkAddress(call.payload)) as Hex;
    let s = this.shown.get(root);
    if (!s) {
      this.onFirstShown?.(root, call.payload, key);
      s = { payload: call.payload, key, deadlines: [] };
      this.shown.set(root, s);
      this.firstShownAt.set(root, this.seals);
    }
    s.deadlines.push(call.deadline);
    const post = `${root}:${call.deadline}`;
    if (!this.safeCountAtPost.has(post)) this.safeCountAtPost.set(post, this.safeCount);
    if (!this.shownAt.has(post)) this.shownAt.set(post, this.seals);
    this.seen.set(`${post}:${call.seq}`, { key, call });
  }

  /** Every signed Post the operator was shown whose deadline the next block would not be past: what it could land. */
  signedPosts(): { key: number; call: PostCall }[] {
    const next = this.now() > this.head.time ? this.now() : this.head.time;
    return [...this.seen.values()].filter((p) => p.call.deadline >= next);
  }

  /** Of those, the ones whose own transaction left the pool unmined (replaced by a cancel, or lost) and never landed. */
  strandedPosts(): { key: number; call: PostCall }[] {
    const pooled = new Set([...this.mempool.values()].filter((t) => t.call).map((t) => `${toHex(chunkAddress(t.call!.payload))}:${t.call!.deadline}:${t.call!.seq}`));
    const landed = new Set(this.landed.map((b) => toHex(b.root)));
    return this.signedPosts().filter((p) => {
      const root = toHex(chunkAddress(p.call.payload));
      return !pooled.has(`${root}:${p.call.deadline}:${p.call.seq}`) && !landed.has(root);
    });
  }

  /** Of those, the ones sharing a key and a seq with a post pending in the pool: landing one first refuses that post. */
  rivalPosts(): { key: number; call: PostCall }[] {
    const pending = new Set([...this.mempool.values()].filter((t) => t.call).map((t) => `${t.key}:${t.call!.seq}`));
    return this.strandedPosts().filter((p) => pending.has(`${p.key}:${p.call.seq}`));
  }

  /** A third party lands a Post it saw, from its own key, in a block of its own. */
  thirdLands(key: number, call: PostCall): void {
    if (this.stalled) throw new Error("no block while stalled");
    const time = this.blockTime();
    this.execute(key, null, call, this.head.number + 1n, time, true);
    this.seal(time, []);
  }

  /** Whether a signed transaction is a cancel. */
  isCancel(raw: Hex): boolean {
    return this.byRaw.get(raw)?.kind === "cancel";
  }

  /** eth_call of a postFor at a block: null when it would land there, else the stream's refusal. */
  async simulate(key: number, call: PostCall, at: BlockRef, _gas: bigint): Promise<string | null> {
    this.show(key, call);
    if (this.simulateFails) throw new Error("no answer");
    const b = this.canonical(at);
    const root = chunkAddress(call.payload);
    if (b.time > call.deadline) return "Expired";
    if (!equal(call.sig, fakePostSig(key, root, call.deadline, call.seq))) return "BadSignature";
    if (call.seq !== this.countOf(key, b.number)) return "BadSeq";
    return null;
  }

  async broadcast(raw: Hex): Promise<string | null> {
    const tx = this.byRaw.get(raw);
    if (!tx) return "unknown transaction";
    // The operator has the bytes once they are sent, whatever it then does with them.
    if (tx.call) this.show(tx.key, tx.call);
    if (this.dropBroadcasts) return "dropped";
    const lost = this.lose?.(tx) ?? null;
    if (lost !== null) return lost;
    if (this.minedTx.has(tx.hash)) return null;
    // In a public Base Sepolia send operator's own words, as a test-network run recorded them.
    if (tx.nonce < this.nonces[tx.key]!) return `nonce too low: next nonce ${this.nonces[tx.key]}, tx nonce ${tx.nonce}`;
    const rival = this.mempool.get(slotOf(tx.key, tx.nonce));
    if (rival) {
      if (rival.hash === tx.hash) return null;
      const enough = (a: bigint, b: bigint) => a * 10n >= b * 11n;
      if (!enough(tx.fees.maxFeePerGas, rival.fees.maxFeePerGas) || !enough(tx.fees.maxPriorityFeePerGas, rival.fees.maxPriorityFeePerGas)) return "replacement transaction underpriced";
    }
    this.mempool.set(slotOf(tx.key, tx.nonce), tx);
    this.sent.push({
      at: this.clock(),
      key: tx.key,
      nonce: tx.nonce,
      kind: tx.kind,
      seq: tx.call?.seq ?? null,
      deadline: tx.call?.deadline ?? null,
      maxFeePerGas: tx.fees.maxFeePerGas,
      maxPriorityFeePerGas: tx.fees.maxPriorityFeePerGas,
      gas: tx.fees.gas,
    });
    return null;
  }

  /** Receipts: any of these mined in the chain as it stands (landed or refused). */
  async mined(hashes: readonly Hex[]): Promise<boolean> {
    if (this.receiptsFail) throw new Error("eth_getTransactionReceipt: no answer");
    return hashes.some((h) => this.minedTx.has(h));
  }

  /** Receipts: any of these posts landed its batch in the chain as it stands. */
  async landedOwn(hashes: readonly Hex[]): Promise<boolean> {
    if (this.receiptsFail) throw new Error("eth_getTransactionReceipt: no answer");
    return hashes.some((h) => this.succeededTx.has(h));
  }

  /** Whether the chain as it stands has this block at its number; no answer above its head. */
  async shows(at: BlockRef): Promise<boolean> {
    const b = this.blocks[Number(at.number)];
    if (!b) throw new Error(`eth_getBlockByNumber: no block ${at.number}`);
    return equal(b.hash, at.hash);
  }

  /** The transaction the pool holds at a gas key's nonce, if any. */
  pooled(key: number, nonce: number): { kind: Kind; hash: Hex; fees: Fees } | null {
    const t = this.mempool.get(slotOf(key, nonce));
    return t ? { kind: t.kind, hash: t.hash, fees: t.fees } : null;
  }

  /** Takes a transaction out of the pool as if it never arrived (a stuck or lost send). */
  forget(hash: Hex): void {
    for (const [s, t] of this.mempool) if (t.hash === hash) this.mempool.delete(s);
  }

  pending(): number {
    return this.mempool.size;
  }

  /** Everything mined so far is safe and final. */
  finalise(): void {
    this.beat();
    this.finalBlock = this.safeBlock = this.head.number;
    this.finalCount = this.safeCount = this.landed.length;
  }

  /** Blocks up to `to` (by default a block at the clock's second) are safe, not yet final. */
  makeSafe(to?: bigint): void {
    if (to === undefined) {
      this.beat();
      to = this.head.number;
    }
    if (to < this.safeBlock || to > this.head.number) throw new Error("safe moves forward, up to the head");
    this.safeBlock = to;
    this.safeCount = this.landed.filter((b) => b.blockNumber <= to).length;
  }

  /** Final up to a block at or below the safe one. */
  finaliseAt(block: bigint): void {
    if (block < this.finalBlock || block > this.safeBlock) throw new Error("final moves forward, up to the safe block");
    this.finalBlock = block;
    this.finalCount = this.landed.filter((b) => b.blockNumber <= block).length;
  }

  /** The raw bytes of every post in the pool (what a third party watching it could send). */
  pooledPosts(): { raw: Hex; hash: Hex }[] {
    return [...this.mempool.values()].filter((t) => t.kind === "post").map((t) => ({ raw: t.raw, hash: t.hash }));
  }

  /** Every transaction in the pool, posts and cancels. */
  pooledAll(): { hash: Hex; kind: Kind; key: number }[] {
    return [...this.mempool.values()].map((t) => ({ hash: t.hash, kind: t.kind, key: t.key }));
  }

  /** Final (and safe) up to the block that carried batch `count - 1`. */
  finaliseTo(count: number): void {
    this.finalCount = count;
    this.finalBlock = count === 0 ? 0n : this.landed[count - 1]!.blockNumber;
    if (this.safeBlock < this.finalBlock) [this.safeBlock, this.safeCount] = [this.finalBlock, Math.max(this.safeCount, count)];
  }

  /** A batch from someone else's key (by default a stranger's), in a block of its own. */
  external(payload: Bytes, poster: Bytes = STRANGER): void {
    if (this.stalled) throw new Error("no block while stalled");
    const time = this.blockTime();
    this.landed.push({ root: chunkAddress(payload), poster, time, blockNumber: this.head.number + 1n, payload, deadline: null });
    this.seal(time, []);
  }

  /** A third party that has seen a pending post sends the same signed call from its own key, in a block of its own. */
  frontRun(raw: Hex): void {
    const tx = this.byRaw.get(raw);
    if (!tx?.call) throw new Error("not a post");
    const time = this.blockTime();
    this.execute(tx.key, null, tx.call, this.head.number + 1n, time, true);
    this.seal(time, []);
  }

  /**
   * Replaces the last n blocks, none of them safe, by nothing: their batches leave the stream, their transactions go
   * back to the pool (reinject) or are gone. The next block takes the first dropped block's time, as a sequencer
   * rebuilding from an earlier head does.
   */
  reorgUnsafe(n: number, reinject: boolean): void {
    const keep = this.head.number - BigInt(n);
    if (n < 1 || keep < this.safeBlock) throw new Error("only unsafe blocks are replaced");
    const dropped = this.blocks.splice(Number(keep) + 1);
    for (const b of dropped) {
      for (const tx of b.txs) {
        this.minedTx.delete(tx.hash);
        this.succeededTx.delete(tx.hash);
        if (!reinject) continue;
        this.mempool.set(slotOf(tx.key, tx.nonce), tx);
        if (tx.call) this.putBack.push({ key: tx.key, nonce: tx.nonce, root: toHex(chunkAddress(tx.call.payload)) as Hex, deadline: tx.call.deadline, at: this.clock(), order: this.nextEvent() });
      }
    }
    while (this.landed.length && this.landed.at(-1)!.blockNumber > keep) this.landed.pop();
    this.history.length = Number(keep) + 1;
    this.nonces.splice(0, this.nonces.length, ...this.history[Number(keep)]!);
    this.nextTime = dropped[0]!.time;
  }

  /** Undoes the last block (not safe): its batches leave the stream, its transactions are gone from every node. */
  undoBlock(): void {
    this.reorgUnsafe(1, false);
  }

  /** A reorg that puts someone else's batch where a non-final one was (the stream only, as a reader sees it). */
  replaceAt(index: number, payload: Bytes): void {
    const old = this.landed[index]!;
    if (index < this.finalCount) throw new Error("cannot replace a final batch");
    this.landed[index] = { ...old, root: chunkAddress(payload), poster: posterAddress(251), payload };
  }

  /** Drops the last n batches that are not final (the stream only, as a reader sees it). */
  reorg(n: number): void {
    const kept = this.landed.length - n;
    if (kept < this.finalCount) throw new Error("cannot reorg final batches");
    this.landed.splice(kept, n);
    this.safeCount = Math.min(this.safeCount, kept);
  }
}
