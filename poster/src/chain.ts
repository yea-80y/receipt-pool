// The engine's chain, over JSON-RPC: two operators for reading the stream (the library's checked reader), one URL
// for sending. Keys sign locally (viem for transactions, the library for Post); a signature is deterministic, so a
// journaled transaction can be sent again. A batch is the poster key's (it signs Post) and goes out as postFor from
// that key's own gas key, which pays: poster keys never send.

import { keccak256, type Hex } from "viem";
import { privateKeyToAccount, type PrivateKeyAccount } from "viem/accounts";
import { chunkAddress, equal, fromHex, keccakString, signPost, toHex, type Bytes, type StreamContext } from "../../src/index.ts";
import { Pace, RpcError, Stopped, agreedHeads, httpTransport, postForCalldata, syncPosters, syncStream, type AgreedHeads, type BlockTag, type Operator, type OwnPoint } from "../../src/chain/index.ts";
import { batch, checkSignal, data, quantity, type Transport } from "../../src/chain/rpc.ts";
import { noAnswer, type BlockRef, type ChainPort, type Fees, type PostCall, type PostersRead, type ReadOptions } from "./engine.ts";
import { checkPosterSet, type PosterSetKeys } from "./keys.ts";
import type { MirrorChain } from "./mirror.ts";
import type { SignedTx } from "./store.ts";

/** A reading operator; its own limits, when given, take the place of `rpc`'s for its origin. */
export interface OperatorConfig {
  name: string;
  url: string;
  noLogs?: boolean;
  callsPerSecond?: number;
  callsPerBatch?: number;
}

export interface ChainConfig {
  chainId: bigint;
  stream: Hex;
  operators: [OperatorConfig, OperatorConfig];
  /** The one operator every transaction goes to (SPEC §9: one operator, never one that shows its pool). */
  sendUrl: string;
  /**
   * The send operator is the poster's own (a node nobody else can ask): it may answer txpool_* to us. Without this,
   * an operator that answers txpool_status, txpool_content or txpool_inspect is refused at start.
   */
  sendPrivate?: boolean;
  rpc?: RpcLimits;
  /**
   * How long one tick's reads go on at the blocks agreed for its first (ms; default HEADS_HELD_MS). At most half the
   * engine's freshness window: the tick's sends are vetoed once its latest block is older than that window.
   */
  headsHeldMs?: number;
}

/** Half the default freshness window (ms). A read that finds its tick's blocks older asks for new ones. */
export const HEADS_HELD_MS = 5_000;

/**
 * How hard the poster asks its operators. An operator limits by where calls come from, so one budget is kept per
 * origin, shared by the readers and the send operator when they share one.
 */
export interface RpcLimits {
  /**
   * Most calls to one origin in any one second (default 20 for a poster, 3 for a mirror). Eight keys posting all the
   * time ask about 65 a tick: at 10 a second that alone fills the tick. Base's public endpoint answers 25 a second
   * whole. Processes that share one address share that limit, and their pacing windows do not line up: keep their sum
   * below 25 (a poster and a mirror on one machine: 20 + 3; a main, a standby and a mirror: 10 + 10 + 3). In
   * production they normally run on separate machines.
   */
  callsPerSecond?: number;
  /** Most calls in one request (default: callsPerSecond, at most 10). */
  callsPerBatch?: number;
  /** A read request's limit in ms, its pace wait and rate-limit retries included (default 4,000; mirror 10,000). */
  readTimeoutMs?: number;
  /**
   * A request to the send operator's limit in ms (default 2,500). Every call to the send operator counts in its
   * origin's pace but never waits for it: a cancel must not queue behind reads.
   */
  sendTimeoutMs?: number;
}

export const RPC_DEFAULTS = { callsPerSecond: 20, readTimeoutMs: 4_000, sendTimeoutMs: 2_500 } as const;
export const MIRROR_RPC_DEFAULTS = { callsPerSecond: 3, readTimeoutMs: 10_000 } as const;

const perSecondOk = (v: number, what: string) => {
  if (!(typeof v === "number" && v > 0)) throw new Error(`${what}: a number of calls above 0`);
  return v;
};
const perBatchOk = (v: number, perSecond: number, what: string) => {
  if (!Number.isSafeInteger(v) || v < 1 || v > perSecond) throw new Error(`${what}: a whole number from 1 to its callsPerSecond`);
  return v;
};

/** A transport factory for one process: one pace per origin, at the lowest calls per second given for it. */
function transports(limits: RpcLimits | undefined, defaults: { callsPerSecond: number; readTimeoutMs: number; sendTimeoutMs?: number }, operators: readonly OperatorConfig[]) {
  const perSecond = perSecondOk(limits?.callsPerSecond ?? defaults.callsPerSecond, "rpc.callsPerSecond");
  const perBatch = perBatchOk(limits?.callsPerBatch ?? Math.min(10, perSecond), perSecond, "rpc.callsPerBatch");
  const originOf = (url: string) => new URL(url).origin;
  const own = new Map<string, number>();
  for (const o of operators) {
    if (o.callsPerSecond === undefined) continue;
    const v = perSecondOk(o.callsPerSecond, `operator ${o.name}: callsPerSecond`);
    own.set(originOf(o.url), Math.min(own.get(originOf(o.url)) ?? Infinity, v));
  }
  const paces = new Map<string, Pace>();
  const paceFor = (url: string) => {
    const origin = originOf(url);
    let p = paces.get(origin);
    if (!p) paces.set(origin, (p = new Pace(own.get(origin) ?? perSecond)));
    return p;
  };
  return {
    read: (o: OperatorConfig) => {
      const pace = paceFor(o.url);
      const batch = o.callsPerBatch === undefined ? Math.min(perBatch, pace.callsPerSecond) : perBatchOk(o.callsPerBatch, pace.callsPerSecond, `operator ${o.name}: callsPerBatch`);
      return httpTransport(o.url, { pace, callsPerBatch: batch, timeoutMs: limits?.readTimeoutMs ?? defaults.readTimeoutMs });
    },
    send: (url: string) =>
      httpTransport(url, { pace: paceFor(url), passPace: true, callsPerBatch: perBatch, timeoutMs: limits?.sendTimeoutMs ?? defaults.sendTimeoutMs ?? RPC_DEFAULTS.sendTimeoutMs }),
  };
}

/** Payloads kept in memory at least (4,000 bytes each). */
const CACHED_PAYLOADS = 4096;

/** What a send operator must not answer (SPEC §9): each one shows its pending transactions to whoever asks. */
export const POOL_METHODS = ["txpool_status", "txpool_content", "txpool_inspect"] as const;

/** The stream's refusals by selector, so a simulation says which. */
const REFUSALS = new Map<string, string>(["Expired", "BadSeq", "BadSignature", "BadPayload", "NotPlainKey"].map((n) => [toHex(keccakString(`${n}()`).slice(0, 4)), n]));

export class RpcChain implements ChainPort {
  readonly keyCount: number;
  readonly addresses: Hex[];
  private readonly posterKeys: Bytes[];
  private readonly posterAddrs: Bytes[];
  private readonly gas: PrivateKeyAccount[];
  private readonly ctx: StreamContext;
  private readonly ops: [Operator, Operator];
  private readonly send: Transport;
  /** Payloads by root, each checked against it: by the library's read that gave it, or as made here (`signPostFor`). */
  private readonly cache = new Map<string, Bytes>();
  private cacheMax = CACHED_PAYLOADS;
  private readonly heldMs: number;
  /** The tick `oneTick` named last: the blocks its reads share, and the ones its latest read was made at. */
  private tick: { signal: AbortSignal; heads: AgreedHeads | null; latest: AgreedHeads | null } | null = null;

  constructor(
    private readonly cfg: ChainConfig,
    keys: PosterSetKeys,
  ) {
    const { poster } = checkPosterSet(keys);
    if (typeof cfg.sendUrl !== "string" || cfg.sendUrl === "") throw new Error("sendUrl: one URL, the operator every transaction goes to");
    // Not a number, it is never met, and every read asks for its own blocks: the engine refuses that configuration.
    this.heldMs = cfg.headsHeldMs ?? HEADS_HELD_MS;
    this.posterKeys = keys.poster.map((k) => fromHex(k, 32));
    this.addresses = poster;
    this.posterAddrs = poster.map((a) => fromHex(a, 20));
    this.gas = keys.gas.map((k) => privateKeyToAccount(k));
    this.keyCount = keys.poster.length;
    this.ctx = { chainId: cfg.chainId, pool: fromHex(cfg.stream, 20) };
    const t = transports(cfg.rpc, RPC_DEFAULTS, cfg.operators);
    this.ops = [
      { name: cfg.operators[0].name, transport: t.read(cfg.operators[0]), noLogs: cfg.operators[0].noLogs ?? false },
      { name: cfg.operators[1].name, transport: t.read(cfg.operators[1]), noLogs: cfg.operators[1].noLogs ?? false },
    ];
    this.send = t.send(cfg.sendUrl);
  }

  /** Bytes the journal holds, checked against the root: a read that shows the batch then keeps them in the cache. */
  held?: (root: Hex) => Bytes | null;
  private fromJournal(root: Bytes): Bytes | null {
    const payload = this.held?.(toHex(root) as Hex) ?? null;
    return payload && equal(chunkAddress(payload), root) ? payload : null;
  }

  /** Gas key k's address. */
  gasAddress(key: number): Hex {
    return this.gas[key]!.address;
  }

  private async one(method: string, params: unknown[], signal?: AbortSignal): Promise<unknown> {
    const [r] = await batch(this.send, [{ method, params }], signal);
    return r;
  }

  /**
   * Names the signal of the tick now starting. Its reads share one request to each reading operator for the three
   * tags' blocks while those are young (`headsHeldMs`), and its base fee is the one of the block its latest read was
   * made at. A read under any other signal, or under none, asks for its own block as before. Only a tick's own signal
   * is ever named: the program's stop signal outlives every tick, and nothing would end its turn.
   */
  oneTick(signal: AbortSignal): void {
    this.tick = { signal, heads: null, latest: null };
  }

  /**
   * The blocks a tick's read is made at: the ones held, while young and holding a block for the read's tag; else
   * asked for now. Only an answer is held. A request that fails is this read's failure and leaves what was held as
   * it was, so the next read asks again.
   */
  private async headsFor(tick: NonNullable<RpcChain["tick"]>, tag: BlockTag): Promise<AgreedHeads> {
    const held = tick.heads;
    if (held && performance.now() - held.seenAt <= this.heldMs && !held.failed[tag]) return held;
    const got = await agreedHeads(this.ops, this.cfg.chainId, { signal: tick.signal });
    tick.heads = got;
    return got;
  }

  /**
   * In a tick whose latest read was made at shared blocks: that block's base fee, which both reading operators showed
   * with it; one they did not show alike is no base fee. Else the send operator's latest block's.
   */
  async baseFee(signal?: AbortSignal): Promise<bigint> {
    const at = signal !== undefined && this.tick?.signal === signal ? this.tick.latest : null;
    if (!at) {
      const b = (await this.one("eth_getBlockByNumber", ["latest", false], signal)) as { baseFeePerGas?: unknown };
      return quantity(b.baseFeePerGas, "baseFeePerGas");
    }
    checkSignal(signal);
    if (at.baseFee === null) throw new Error("the reading operators do not show one base fee for the latest block they agreed");
    return at.baseFee;
  }

  /**
   * The gas key's nonce. "pending" asks the node we send to (it holds our transactions), and so does "latest", which
   * leaves out what is not in a block. At a block, both readers at its hash, the lower taken: one too high would hide
   * a post still pending from its cancel; one too low costs a cancel at a spent nonce. Either giving no answer is no
   * nonce.
   */
  async nonce(key: number, at: "pending" | "latest" | BlockRef, signal?: AbortSignal): Promise<number> {
    const who = this.gasAddress(key);
    if (typeof at === "string") return Number(quantity(await this.one("eth_getTransactionCount", [who, at], signal), "nonce"));
    const asked = this.ops.map(async (op) => {
      const [r] = await batch(op.transport, [{ method: "eth_getTransactionCount", params: [who, { blockHash: toHex(at.hash) }] }], signal);
      return Number(quantity(r, "nonce"));
    });
    return Math.min(...(await Promise.all(asked)));
  }

  /**
   * What every gas key holds at the safe block (address, lowercase -> wei), from the first reading operator, or the
   * second when it gives no answer. The safe block: at the latest a lagging backend would show a spend twice.
   */
  async balances(signal?: AbortSignal): Promise<Map<string, bigint>> {
    const who = this.gas.map((a) => a.address);
    const ask = (op: Operator) => batch(op.transport, who.map((a) => ({ method: "eth_getBalance", params: [a, "safe"] })), signal);
    let got: unknown[];
    try {
      got = await ask(this.ops[0]);
    } catch (e) {
      if (e instanceof Stopped) throw e;
      got = await ask(this.ops[1]);
    }
    return new Map(who.map((a, i) => [a.toLowerCase(), quantity(got[i], "balance")]));
  }

  async posters(tag: BlockTag, keys: readonly Hex[], from: readonly OwnPoint[], fromBlock: bigint | null, opts: ReadOptions = {}): Promise<PostersRead> {
    const tick = opts.signal !== undefined && this.tick?.signal === opts.signal ? this.tick : null;
    const heads = tick ? await this.headsFor(tick, tag) : null;
    const s = await syncPosters(
      this.ops,
      { chainId: this.cfg.chainId, stream: this.ctx.pool },
      keys.map((k) => fromHex(k, 20)),
      [...from],
      {
        blockTag: tag,
        checkedPayload: (root) => this.cache.get(toHex(root)) ?? this.fromJournal(root),
        ...(fromBlock === null ? {} : { fromBlock }),
        ...(opts.signal ? { signal: opts.signal } : {}),
        ...(opts.payloadBudget ? { payloadBudget: opts.payloadBudget } : {}),
        ...(heads ? { heads } : {}),
      },
    );
    if (tick && tag === "latest") tick.latest = heads;
    // Kept in the order last read, so what goes first is what no read shows any more; and never fewer than twice the
    // batches the last latest read showed, so none it still needs is dropped and asked for again on every tick.
    let shown = 0;
    for (const p of s.posters) {
      for (const b of p.batches) {
        shown++;
        if (!b.payload) continue;
        const root = toHex(b.root);
        this.cache.delete(root);
        this.cache.set(root, b.payload);
      }
    }
    if (tag === "latest") this.cacheMax = Math.max(CACHED_PAYLOADS, 2 * shown);
    while (this.cache.size > this.cacheMax) this.cache.delete(this.cache.keys().next().value!);
    return s;
  }

  /**
   * Whether both reading operators show this very block at its number: then every block below it stands too. Throws
   * when either has no block there (one that lags) or gives no answer: nothing is known.
   */
  async shows(at: BlockRef, signal?: AbortSignal): Promise<boolean> {
    const asked = this.ops.map(async (op) => {
      const [b] = await batch(op.transport, [{ method: "eth_getBlockByNumber", params: [`0x${at.number.toString(16)}`, false] }], signal);
      if (typeof b !== "object" || b === null) throw new Error(`eth_getBlockByNumber: no block ${at.number}`);
      return equal(data((b as { hash?: unknown }).hash, "block hash"), at.hash);
    });
    return (await Promise.all(asked)).every((same) => same);
  }

  async signPost(key: number, root: Bytes, deadline: bigint, seq: number): Promise<Bytes> {
    return signPost(this.ctx, this.posterKeys[key]!, { root, deadline, seq: BigInt(seq) });
  }

  private async sign(key: number, nonce: number, to: Hex, data: Hex, fees: Fees): Promise<SignedTx> {
    const raw = await this.gas[key]!.signTransaction({
      type: "eip1559",
      chainId: Number(this.cfg.chainId),
      nonce,
      to,
      data,
      value: 0n,
      gas: fees.gas,
      maxFeePerGas: fees.maxFeePerGas,
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    });
    return { hash: keccak256(raw), raw, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
  }

  /** The postFor call of a signed batch, as sent and as simulated. */
  calldata(key: number, call: PostCall): Hex {
    return toHex(postForCalldata(call.payload, this.posterAddrs[key]!, call.deadline, call.seq, call.sig)) as Hex;
  }

  signPostFor(key: number, nonce: number, call: PostCall, fees: Fees): Promise<SignedTx> {
    // Our own payloads need no fetching back: kept under the root worked out from them here.
    this.cache.set(toHex(chunkAddress(call.payload)), call.payload);
    return this.sign(key, nonce, this.cfg.stream, this.calldata(key, call), fees);
  }

  signCancel(key: number, nonce: number, fees: Fees): Promise<SignedTx> {
    return this.sign(key, nonce, this.gasAddress(key), "0x", fees);
  }

  /**
   * Refuses a send operator that shows its pool (SPEC §9), unless the configuration says it is the poster's own.
   * Asks each txpool method on its own (a node may serve one and not another, or refuse a batch): any result means
   * the pool is served to whoever asks, as it was to us.
   */
  async checkSendOperator(signal?: AbortSignal): Promise<void> {
    for (const method of POOL_METHODS) {
      const answer = await this.send.send([{ jsonrpc: "2.0", id: 0, method, params: [] }], signal);
      const r = (Array.isArray(answer) ? answer[0] : answer) as { result?: unknown; error?: { code?: unknown; message?: unknown } } | undefined;
      // Refused for the rate, the question is not answered: it is asked again, never taken for a pool not shown.
      if (typeof r?.error?.code === "number") {
        const e = new RpcError(`${method}: ${String(r.error.message ?? "error")}`, { code: r.error.code });
        if (e.rateLimited && !this.cfg.sendPrivate) throw e;
      }
      if (r && typeof r === "object" && r.result !== undefined && r.result !== null && !this.cfg.sendPrivate) {
        throw new Error(`the send operator answers ${method}, so it shows its pool: send through one that does not, or set sendPrivate for a node that is yours alone`);
      }
    }
  }

  /** eth_call of the postFor at the block's hash on the send operator, from the gas key, at the fixed gas limit. */
  async simulate(key: number, call: PostCall, at: BlockRef, gas: bigint, signal?: AbortSignal): Promise<string | null> {
    const tx = { from: this.gasAddress(key), to: this.cfg.stream, data: this.calldata(key, call), gas: `0x${gas.toString(16)}` };
    const answer = await this.send.send([{ jsonrpc: "2.0", id: 0, method: "eth_call", params: [tx, { blockHash: toHex(at.hash), requireCanonical: true }] }], signal);
    const r = (Array.isArray(answer) ? answer[0] : answer) as { result?: unknown; error?: { code?: unknown; message?: unknown; data?: unknown } } | undefined;
    if (!r || typeof r !== "object") throw new Error("eth_call: no answer");
    if (r.error === undefined) {
      if (typeof r.result !== "string") throw new Error("eth_call: no result");
      return null;
    }
    const { code, message, data } = r.error;
    if (typeof data === "string" && /^0x[0-9a-fA-F]{8}/.test(data)) return REFUSALS.get(data.slice(0, 10).toLowerCase()) ?? `reverted ${data.slice(0, 10)}`;
    if (code === 3 || (typeof message === "string" && /revert/i.test(message))) return "reverted";
    throw new Error(`eth_call: ${String(message ?? "error")}`);
  }

  /**
   * A receipt from either reader for any of the hashes, whatever its block (safe or not) or status. Fails toward
   * "mined": one operator's receipt is enough, and no answer from one while the other shows none is no verdict.
   */
  async mined(hashes: readonly Hex[], signal?: AbortSignal): Promise<boolean> {
    const asked = await Promise.allSettled(this.ops.map((op) => this.receipts(op, hashes, signal)));
    // A stop is no operator's silence: it ends the question, whatever the other operator showed.
    for (const a of asked) if (a.status === "rejected" && a.reason instanceof Stopped) throw a.reason;
    if (asked.some((a) => a.status === "fulfilled" && a.value.some((r) => r !== null))) return true;
    for (const a of asked) if (a.status === "rejected") throw a.reason;
    return false;
  }

  /**
   * Both readers hold a receipt with status 1 for the same post: it landed its batch. This frees a key at an unsafe
   * block, the dangerous direction, so it takes both, as every read that lets the poster act does; any other pair of
   * answers is false and the key waits for the safe block. An operator with no answer throws, so the tick reports it.
   */
  async landedOwn(hashes: readonly Hex[], signal?: AbortSignal): Promise<boolean> {
    const [a, b] = await Promise.all(this.ops.map((op) => this.receipts(op, hashes, signal)));
    const ok = (r: unknown) => (r as { status?: unknown } | null)?.status === "0x1";
    return hashes.some((_, i) => ok(a![i]) && ok(b![i]));
  }

  /**
   * One reader's receipt for each hash, in order (null where it holds none). All or nothing, never call by call: a
   * null here means "not mined", so a call that failed must fail the whole answer, never read as a null (a mined
   * batch read as not mined could be taken apart). The same holds for the nonce at a block.
   */
  private async receipts(op: Operator, hashes: readonly Hex[], signal?: AbortSignal): Promise<unknown[]> {
    return batch(op.transport, hashes.map((h) => ({ method: "eth_getTransactionReceipt", params: [h] })), signal);
  }

  /**
   * The operator's own answer comes back as it said it. Anything else (no answer in time, a lost connection, a
   * refusal for the rate limit, an answer outside the protocol) is "no answer": the transaction may have reached it.
   * Neither frees a nonce or forgets an attempt: both come from the journal.
   */
  async broadcast(raw: Hex, signal?: AbortSignal): Promise<string | null> {
    try {
      await this.one("eth_sendRawTransaction", [raw], signal);
      return null;
    } catch (e) {
      if (e instanceof Stopped) throw e;
      const m = (e as Error).message;
      if (!(e instanceof RpcError && e.answered)) return noAnswer(m);
      return /already known|known transaction/i.test(m) ? null : m;
    }
  }
}

/** The finalised stream from two operators, for a mirror: no keys, nothing sent. */
export function finalStream(cfg: Omit<ChainConfig, "sendUrl">): MirrorChain {
  const t = transports(cfg.rpc, MIRROR_RPC_DEFAULTS, cfg.operators);
  const ops: [Operator, Operator] = [
    { name: cfg.operators[0].name, transport: t.read(cfg.operators[0]), noLogs: cfg.operators[0].noLogs ?? false },
    { name: cfg.operators[1].name, transport: t.read(cfg.operators[1]), noLogs: cfg.operators[1].noLogs ?? false },
  ];
  const stream = Buffer.from(cfg.stream.slice(2), "hex");
  return { stream: (tag, from, opts) => syncStream(ops, { chainId: cfg.chainId, stream }, { blockTag: tag, from, ...opts }) };
}
