// The poster's loop, one tick at a time. It reads the batches of the two poster sets' keys and of no one else, each
// key's through its own chain (SPEC §9, Bound entries): a batch of any other key settles nothing. Each tick: first,
// from the journal and the machine's clock alone, cancel every post past its margin; take in newly final batches;
// at the agreed safe block, find our batches that died and take apart a dead one only once one of its
// entries has landed in another batch of either poster set; at the agreed latest block, keep each key's post in
// flight (sent again, raised, or cancelled at its margin); hold back every entry a batch of either set carries past
// the final points, and post filler only while one of those batches' payloads is unknown; then, only in a turn (SPEC
// §9, Turns: the right from the safe block, the time left from the latest), sign again a dead batch whose key is
// free, and post what the timetable says is due. Sending follows SPEC §9: a sent payload is frozen, one unlanded post
// a poster key, nothing pending past its margin, one operator. When a batch goes out, from which key and at what fee
// depends only on the clock, the chain and the timetable: never on the queue.

import { BATCH_ENTRIES, chunkAddress, encodeRecord, entryAt, equal, fromHex, toHex, type Bytes } from "../../src/index.ts";
import { Stopped, SyncError, foldOwn, type BlockTag, type OwnPoint, type PayloadBudget, type PostersSync, type StreamBatchRecord, type SyncFailure } from "../../src/chain/index.ts";
import { checkSignal, untilStopped } from "../../src/chain/rpc.ts";
import { assemble, checkShares, systemRandom, type Random, type Shares } from "./assemble.ts";
import { DEFAULT_HIGHEST_LEVEL, DEFAULT_LEVELS, batchesAt, checkHighest, checkLevels, limited, reckon, shownOver, takenOver, type LevelConfig } from "./level.ts";
import { bookedDueIn, bookedLeft, due, slotId, TILL_PLACES, type Booking, type PostedSoFar, type ScheduleConfig, type Slot } from "./schedule.ts";
import { entryId, type Attempt, type FinalBatch, type OurBatch, type SignedTx, type Store } from "./store.ts";
import { TurnRule, mainHeldTurn, mainTurn, standbyTurn, windowOf, type Snapshot, type Turn } from "./turn.ts";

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
 * A read as the engine takes it: the library's. Its `headsAgeMs` says how long ago the answers naming its block
 * arrived (absent: just now), so the clock is compared with the chain as of then and neither a slow read nor a block
 * agreed earlier in the tick is taken for a slow clock.
 */
export type PostersRead = PostersSync;

/** What a read is asked under: the tick's signal, and how many payloads it may ask the operators for. */
export interface ReadOptions {
  signal?: AbortSignal;
  payloadBudget?: PayloadBudget;
}

/**
 * What the engine needs from the chain; the real one is RpcChain, tests use their own. Key k is a pair: poster key k
 * signs Post and nothing else, gas key k sends that poster key's postFor (and its replacements) and nothing else.
 * Every request takes the tick's signal: once it aborts, the request ends with a `Stopped` and nothing more is asked.
 */
export interface ChainPort {
  readonly keyCount: number;
  /** The poster keys' addresses, lowercase, in key order: the batches are theirs. */
  readonly addresses: readonly Hex[];
  /** The latest block's base fee. */
  baseFee(signal?: AbortSignal): Promise<bigint>;
  /**
   * Gas key k's next nonce: by the send operator, counting the transactions it holds ("pending") or only those in a
   * block ("latest"), or as of a block.
   */
  nonce(key: number, at: "pending" | "latest" | BlockRef, signal?: AbortSignal): Promise<number>;
  /**
   * The batches of the given poster keys and of no one else, each key's past its point, at the agreed block of `tag`
   * (the library's syncPosters). `fromBlock` is the block the points were read at: a read at a block below it throws
   * SyncError "behind-checkpoint", and at or past it a key with fewer batches than its point is a contradiction. A
   * batch the payload budget left out has no payload, like one no source gave.
   */
  posters(tag: BlockTag, keys: readonly Hex[], from: readonly OwnPoint[], fromBlock: bigint | null, opts?: ReadOptions): Promise<PostersRead>;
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
  simulate(key: number, call: PostCall, at: BlockRef, gas: bigint, signal?: AbortSignal): Promise<string | null>;
  /**
   * Broadcasts; null when the operator takes it or already holds it ("already known", "known transaction"), and only
   * then; else its answer as said. The clock's step reads any answer but null, "nonce too low" included, as the end of
   * its sending: an operator's wording for a transaction it already holds must come back null, or every lower cancel
   * of the key would stop going. A send that got no answer (a time limit, a lost connection, a rate limit) comes back
   * as `noAnswer(why)`, never as the operator's words: nothing is known of what it did.
   */
  broadcast(raw: Hex, signal?: AbortSignal): Promise<string | null>;
  /**
   * Whether either reading operator holds a receipt for any of these transactions, at any block, landed or refused.
   * Throws when one gives no answer and the other shows none.
   */
  mined(hashes: readonly Hex[], signal?: AbortSignal): Promise<boolean>;
  /**
   * Whether both reading operators hold a successful receipt for the same one of these posts: our own transaction
   * landed the batch. Throws when either gives no answer.
   */
  landedOwn(hashes: readonly Hex[], signal?: AbortSignal): Promise<boolean>;
  /**
   * Whether both reading operators still show this block at its number, so it and every block below it stand. Throws
   * when either gives no answer or has no block there.
   */
  shows(at: BlockRef, signal?: AbortSignal): Promise<boolean>;
  /**
   * Set by the engine: a batch's bytes from the journal, so a read asks no operator for bytes held here. Without it
   * every batch not yet final is fetched again after a restart, and until the last has come only filler goes out.
   */
  held?: (root: Hex) => Bytes | null;
}

/** How `broadcast` says a send got no answer; an operator's own words never start so (they follow the method's name). */
const NO_ANSWER = "no answer";
export const noAnswer = (why: string): string => `${NO_ANSWER}: ${why}`;
const unanswered = (answer: string | null): boolean => answer !== null && answer.startsWith(NO_ANSWER);

/**
 * A tick ended by its signal: its deadline passed with no look at the clock's cancels, or the program is stopping.
 * From the moment the signal aborts the tick sends nothing and writes nothing, and no step takes this for an
 * operator's failure. `step` is what it was doing; `report` is what it had found by then, whose alarms are as true
 * as a whole tick's: a hung operator can cut every tick, and the alarms must not go with them.
 */
export class TickCut extends Stopped {
  constructor(
    readonly step: string,
    why: string,
    readonly report: TickReport,
  ) {
    super(`cut at ${step}: ${why}`);
    this.name = "TickCut";
  }
}

/** A tick that failed: the error it ended with is its cause and gives its message; `report` as for a cut tick. */
export class TickFailed extends Error {
  constructor(
    readonly report: TickReport,
    cause: unknown,
  ) {
    super(cause instanceof Error ? cause.message : String(cause), { cause });
    this.name = "TickFailed";
  }
}

export interface TickOptions {
  /** Aborted by the caller at the tick's deadline or at a stop. */
  signal?: AbortSignal;
  /**
   * Called each time the clock's step looks at the journal, first at the tick's start: the caller's deadline runs
   * from the last call, so the longest the clock's step can go unlooked is the deadline, however long the tick.
   */
  onLook?: () => void;
}

/**
 * How long a read's block may give nothing, quietly, before it is an alarm (s). A read below the points or one whose
 * block an operator could not serve says nothing by itself, and a load-balanced operator does both now and then; one
 * that goes on means no intake (finalized: half an hour, twice its usual distance behind the latest block) or nothing
 * posted at all (safe, latest: a minute, many ticks in a row).
 */
export const NO_READ_ALARM_SECONDS = { finalized: 1800, safe: 60, latest: 60 } as const satisfies Record<BlockTag, number>;

/** The clock this far behind the latest block's time is an alarm (s): a correct clock is never behind it by more than a block. */
export const CLOCK_BEHIND_ALARM_SECONDS = 3;

/**
 * Payloads a tick asks the operators for at most, over its three reads; half is kept for batches not yet final. More
 * than the other set lands in a tick at the highest rate the timetable allows, so a set that keeps up stays up.
 */
export const PAYLOADS_PER_TICK = 16;
/** The same while the tick before left batches unasked: a set that was away reads its way back, a tick at a time. */
export const PAYLOADS_PER_TICK_BEHIND = 40;

/** Reads that end without a verdict and without an alarm of their own: the next tick asks again. */
const QUIET_READS: ReadonlyMap<SyncFailure, "behind" | "unavailable"> = new Map([
  ["behind-checkpoint", "behind"],
  ["block-unavailable", "unavailable"],
]);

export interface EngineConfig {
  schedule: ScheduleConfig;
  priorityFeeWei: bigint;
  /** Fixed, never estimated: an estimate would follow the content. */
  gasLimit: bigint;
  /**
   * Required, no default (SPEC §9, P: 30 s), below half a window: a post is signed and sent only while the agreed
   * latest block's time plus this is at or before its turn's deadline, and one still pending past that is replaced
   * by a transaction that posts nothing.
   */
  marginSeconds: number;
  /** Nothing is sent unless the machine's clock is within this of the agreed latest block's time (SPEC §9, P: 10 s). */
  freshnessSeconds: number;
  /**
   * The chain's block time (default 2 s, Base's). With the margin it sets when the clock's distance from the chain is
   * an alarm: with the reads failing the clock alone cancels at the margin, and a cancel needs a block to be taken in.
   */
  blockSeconds?: number;
  /** A post pending this long (block time) since its current price was sent is raised 25% on both fees; twice at most. */
  stuckSeconds: number;
  /**
   * A pending post is simulated and sent again this often (block time): a lost broadcast, a node restart. A cancel
   * goes again every tick.
   */
  resendSeconds: number;
  /**
   * Whose turns this poster set takes (SPEC §9, Turns, from block times): "main" every window's first half, and its
   * second half once a batch of its own landed in the first; "standby" a window's second half only when no main
   * batch is in that window as of a safe block timed past the main's first deadline.
   */
  role: "main" | "standby";
  /**
   * The other poster set's published keys: the main's for a standby, the standby's for the main. Its batches and our
   * own set's are the only ones read (SPEC §9, Bound entries); a standby's turns are read from the main's.
   */
  otherKeys: readonly Hex[];
  /** Places of every base batch each till is sure of (lowercase address -> places, at most 18 in all). */
  tills: Shares;
  /**
   * Places still free after the shares go to tills' waiting entries (default, the spec's practice). Off: they stay
   * filler, so the poster cannot see one till's backlog in another's places (for tills sending at a fixed rate).
   */
  spareToTills?: boolean;
  /** The rate levels' target and hold (level.ts); the same for both poster sets. */
  levels?: LevelConfig;
  /** The highest rate level at the start (default DEFAULT_HIGHEST_LEVEL); `Engine.highestLevel` changes it while running. */
  highestLevel?: number;
  /**
   * Payloads a tick asks the operators for at most, behind or not (default PAYLOADS_PER_TICK, and
   * PAYLOADS_PER_TICK_BEHIND while behind); records are never cut.
   */
  payloadsPerTick?: number;
}

export const ROLE_DEFAULTS = { role: "main", otherKeys: [] } as const satisfies Pick<EngineConfig, "role" | "otherKeys">;

/** This library's sending defaults; the margin has none and must be set. */
export const SEND_DEFAULTS = { freshnessSeconds: 10, stuckSeconds: 6, resendSeconds: 30, blockSeconds: 2 } as const;

/** Fee raises a post may have at one nonce; a third failure is a cancel at the margin (SPEC §9, Sending). */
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
  /**
   * Dead batches due to be taken apart but held: a transaction they were sent in is not yet spent at the safe block
   * (a cancel still pending), so it could still be mined and show their bytes.
   */
  unspent: Hex[];
  /**
   * Batches found public this tick from a receipt, their root not among their key's batches at the latest block (a
   * refusal, or a landing since replaced): never taken apart. One seen landed is recorded too, without a word.
   */
  public: Hex[];
  /** Entries waiting that a batch of either poster set carries past the final points: not placed this tick. */
  held: number;
  skipped: string[];
  /** The machine's clock was too far from the latest block's time: no post was sent. */
  vetoed: boolean;
  /** Simulations that got no answer: nothing sent for them. */
  unsimulated: number;
  /**
   * The reads at these blocks were below the block the points were read at (an operator lags): nothing was judged
   * from them this tick, and the next tries again.
   */
  behind: BlockTag[];
  /**
   * The reads at these blocks ended because an operator could not serve the block both had shown (its backend lags,
   * or the block is no longer in the chain): nothing was judged from them this tick, and the next agrees on a block
   * afresh.
   */
  unavailable: BlockTag[];
  /** Blocks whose read has given nothing, quietly, for longer than its bound, with how long (s) and the last reason. */
  noRead: { tag: BlockTag; seconds: number; why: string }[];
  /**
   * Reads that failed this tick, each as "tag: why" (no answer, operators that disagree, a contradiction): every step
   * that needs one was skipped (finalised: intake; safe: death, taking apart and the turn; latest: everything after
   * the clock's cancels).
   */
  failed: string[];
  /**
   * This tick's posts carry filler only: a batch of either set has a payload no source gave, or the safe read is
   * missing (SPEC §9, Bound entries).
   */
  filler: boolean;
  /** The turn this tick could sign under (its window and deadline), or null: no new Post this tick. */
  turn: Turn | null;
  /** The rate level at the tick's end; `levelWas` if this tick changed it. */
  level: number;
  levelWas: number | null;
  /** A window just ended in which this set posted, but fewer than nine tenths of the level's batches; said once. */
  short: { window: number; posted: number; of: number } | null;
  /**
   * The machine's clock, as the answers naming the latest block arrived, less that block's time, in whole seconds;
   * null when the latest read failed.
   */
  clockOffset: number | null;
  /**
   * Past this either way the offset is an alarm: half of what the margin leaves once a cancel has had one block to be
   * taken in, so a clock that far behind still cancels in time with the reads failing; and never above the freshness
   * limit, so no send is held by the clock without an alarm. A correct clock, at most a block and a read's latency
   * off, never comes near it; blocks that stop coming trip it too. Behind the chain the alarm comes sooner
   * (CLOCK_BEHIND_ALARM_SECONDS): that side is the one the clock's cancels are late on.
   */
  clockAlarmAt: number;
  /**
   * Cancels due by the clock that the send operator gave no answer for, tried twice: each post's batch and deadline.
   * `sendSilentSeconds` is how long that operator has answered no send at all.
   */
  silentCancels: { root: Hex; deadline: bigint }[];
  sendSilentSeconds: number | null;
  /**
   * Batches of either set a read showed in a block without their bytes, not yet read with them nor final: an entry
   * one carries is not known to be bound. `gone` of them stand in no block this tick's reads showed.
   */
  unread: { count: number; gone: number | null; first: Hex | null };
  /**
   * Entries handed in whose bytes are bound to a batch of ours that was retired and stands in no block: answered as
   * duplicates and not kept. Each such batch's root, once.
   */
  stranded: Hex[];
  /** The longest this tick went between two looks of the clock's step (or the last and its end), in ms, and what it was doing. */
  stretch: { ms: number; step: string };
}

/**
 * What an operator must see on every tick it holds, not once for a run of ticks: a read that failed (what needed it
 * did not happen) and a dead batch kept from being taken apart.
 */
export function alarms(r: TickReport): string[] {
  return [
    ...r.failed.map((f) => `read failed: ${f.slice(0, 200)}`),
    ...r.unspent.map((root) => `dead, not taken apart: ${root} has a transaction not yet spent at the safe block`),
    ...r.public.map((root) => `public: ${root} was mined and has not landed; it goes out again as the same bytes, never apart`),
    ...(r.clockOffset !== null && (r.clockOffset > r.clockAlarmAt || r.clockOffset < -CLOCK_BEHIND_ALARM_SECONDS)
      ? [`clock: the machine's clock is ${r.clockOffset} s from the latest block's time (alarm past ${r.clockAlarmAt} s ahead, ${CLOCK_BEHIND_ALARM_SECONDS} s behind): with the reads failing it alone cancels at the margin; check its time source, or whether blocks have stopped`]
      : []),
    ...r.noRead.map((n) => `no ${n.tag} read for ${n.seconds} s (alarm past ${NO_READ_ALARM_SECONDS[n.tag]} s): ${n.why.slice(0, 200)}`),
    ...r.silentCancels.map(
      (c) => `cancel not sent: the send operator gave no answer for the cancel of ${c.root} (deadline ${c.deadline}); it has answered no send for ${r.sendSilentSeconds ?? 0} s, and no other operator is asked`,
    ),
    ...(r.unread.count > 0
      ? [`unread: ${r.unread.count} batch(es) a read showed in a block without their bytes${r.unread.gone === null ? "" : `, ${r.unread.gone} of them in no block now`} (first ${r.unread.first}): an entry one carries could go out in another payload`]
      : []),
    // The level is public, what waits is not: neither line says anything of it.
    ...(r.levelWas !== null ? [`level: from ${r.levelWas} to ${r.level}, ${batchesAt(r.level)} batches a window`] : []),
    ...(r.short ? [`level short: ${r.short.posted} of the ${r.short.of} batches of window ${r.short.window} went out: the keys, the operators or the turn left too little time`] : []),
    ...r.stranded.map((root) => `duplicate not kept: an entry handed in is bound to ${root}, a batch of ours retired and in no block; it lands only if the other set posts those bytes`),
  ];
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
export interface LaneState {
  /** No transaction of ours at this key unmined, and every post of the key landed or dead (rule 3). */
  free: boolean;
  /** A dead batch bound to this key, waiting to be signed again. */
  resign: OurBatch | null;
}

/** The store's writes a tick makes through its gate. */
const WRITES = ["freeze", "bump", "cancel", "dead", "elsewhere", "public", "bind", "noteUnread", "apart", "final", "setLevel", "spent"] as const;
type Journal = Pick<Store, (typeof WRITES)[number]>;
type Net = Pick<ChainPort, "baseFee" | "nonce" | "posters" | "simulate" | "broadcast" | "mined" | "landedOwn" | "shows">;

/**
 * Every one of `ps`, once all have ended, so nothing is left running behind an error; then the first error, a stop
 * before any other.
 */
async function all<T>(ps: Promise<T>[]): Promise<T[]> {
  const done = await Promise.allSettled(ps);
  const failed = done.flatMap((d) => (d.status === "rejected" ? [d.reason as unknown] : []));
  if (failed.length > 0) throw failed.find((e) => e instanceof Stopped) ?? failed[0];
  return done.map((d) => (d as PromiseFulfilledResult<T>).value);
}

/** What a key's upkeep is told before it sends: its nonce at the latest block, and its batches landed for good. */
interface Told {
  spent: number;
  settled: Set<Hex>;
  /** Landed for good by an earlier tick's receipts, if the block that tick read still stands. */
  remembered: Hex[];
}

const READ_NAMES = { finalized: "the finalised read", safe: "the safe read", latest: "the latest read" } as const;

export class Engine {
  private lastTick: number | null = null;
  private readonly levels: LevelConfig;
  private highest: number;
  /** The window whose start this process last settled the level at; null until its first latest read. */
  private reckonedAt: number | null = null;
  /** The last window a tick settled the level in, that level, and whether gas was above the ceiling at any tick of it. */
  private levelIn: { window: number; level: number; dear: boolean } | null = null;
  /** Per attempt, when its post was last sent (the later of the clock and the block read by then), and at what price. */
  private readonly sentAt = new Map<Attempt, { at: bigint; version: number; since: bigint }>();
  /** Our set's keys, then the other set's: the only batches read (SPEC §9, Bound entries). */
  private readonly keys: readonly Hex[];
  private readonly own: ReadonlySet<Hex>;
  private readonly other: ReadonlySet<Hex>;
  private readonly clockAlarmAt: number;
  protected readonly rule: TurnRule;
  /** The tick's signal while one runs. */
  private signal: AbortSignal | undefined;
  private onLook: (() => void) | undefined;
  /** What the tick is doing, for the line a cut tick leaves. */
  private stepName = "idle";
  private stepSince = 0;
  private lookedAt = 0;
  /** The step that took longest since the last look: a stretch is named by where its time went, not where it ended. */
  private longest = { ms: 0, step: "" };
  private get step(): string {
    return this.stepName;
  }
  private set step(name: string) {
    this.endStep();
    this.stepName = name;
  }
  /** Keys whose last walk of cancels this tick ended on one the operator did not take: the next look walks them again. */
  private readonly unsettled = new Set<number>();
  /** Per key, the cancel its last walk this tick got no answer for, as sent, until the upkeep's send of it is taken. */
  private readonly silent = new Map<number, { root: Hex; deadline: bigint; nonce: number; raw: Hex }>();
  /** Since when the send operator has answered no send, by the clock (ms); null once one is answered. */
  private silentSince: number | null = null;
  /** The last tick's reads left batches unasked for want of budget. */
  private behind = false;
  /** Places' ids by batch root, for the batches the reads still show (`idsOf`). */
  private readonly idsByRoot = new Map<Hex, Hex[]>();
  /**
   * Batches our own transaction landed, by both reading operators' receipts, not yet at the safe block; and the latest
   * block of the last read that showed them all. While that block stands, so does every batch it showed: none is asked
   * for again. The receipts themselves name no block here: one can come from a block replaced since the read. Then the
   * key is freed on the read's landing of the same batch, and its nonce, read at that same block, still has to agree.
   * In memory only: a restart asks again.
   */
  private readonly landings: { seenAt: BlockRef | null; readonly roots: Set<Hex> } = { seenAt: null, roots: new Set() };
  /** This tick's open batches of ours with no entry of their own waiting that are not to be signed again now. */
  private readonly notYet = new Set<Hex>();
  /** Per tag, the clock (ms) at its last read that returned, or at its first try. */
  private readonly lastRead = new Map<BlockTag, number>();
  /**
   * Every journal write of a tick but one goes through here, and every request through `net`: each first checks the
   * tick's signal, so a cut tick writes nothing and sends nothing from the moment it is cut. The one write that does
   * not is a post's attempt, which follows its batch's freeze with only local signing between (see `sign`).
   */
  private readonly journal: Journal;
  private readonly net: Net;

  constructor(
    private readonly store: Store,
    private readonly chain: ChainPort,
    private readonly cfg: EngineConfig,
    private readonly clock: () => number = () => Date.now(),
    private readonly rnd: Random = systemRandom,
  ) {
    const gate = () => checkSignal(this.signal);
    const journal: Partial<Record<(typeof WRITES)[number], unknown>> = {};
    for (const m of WRITES) {
      journal[m] = (...args: unknown[]) => {
        gate();
        return (store[m] as (...a: unknown[]) => unknown)(...args);
      };
    }
    this.journal = journal as Journal;
    // A request ends at the cut whether or not the chain behind the port watches the signal.
    const ask = <T>(f: (signal: AbortSignal | undefined) => Promise<T>): Promise<T> => {
      gate();
      return untilStopped(f(this.signal), this.signal);
    };
    const heard = (answered: boolean) => {
      if (answered) this.silentSince = null;
      else this.silentSince ??= this.clock();
    };
    this.net = {
      baseFee: () => ask((s) => chain.baseFee(s)),
      nonce: async (k, at) => {
        if (at !== "latest") return ask((s) => chain.nonce(k, at, s));
        // Asked of the send operator while a cancel waits on it: its silence counts as a send's does.
        try {
          const next = await ask((s) => chain.nonce(k, at, s));
          heard(true);
          return next;
        } catch (e) {
          if (!(e instanceof Stopped)) heard(false);
          throw e;
        }
      },
      posters: (tag, keys, from, fromBlock, opts) => ask((signal) => chain.posters(tag, keys, from, fromBlock, { ...opts, ...(signal ? { signal } : {}) })),
      mined: (hashes) => ask((s) => chain.mined(hashes, s)),
      landedOwn: (hashes) => ask((s) => chain.landedOwn(hashes, s)),
      shows: (at) => ask((s) => chain.shows(at, s)),
      simulate: async (k, call, at, gas) => {
        try {
          const verdict = await ask((s) => chain.simulate(k, call, at, gas, s));
          heard(true);
          return verdict;
        } catch (e) {
          if (!(e instanceof Stopped)) heard(false);
          throw e;
        }
      },
      broadcast: async (raw) => {
        const answer = await ask((s) => chain.broadcast(raw, s));
        heard(!unanswered(answer));
        return answer;
      },
    };
    chain.held = (root) => store.payloadOf(root);
    checkShares(cfg.tills);
    if (!(Number.isFinite(cfg.schedule.perSecond) && cfg.schedule.perSecond > 0)) throw new Error("schedule.perSecond: a number above 0");
    this.levels = cfg.levels ?? DEFAULT_LEVELS;
    this.highest = cfg.highestLevel ?? DEFAULT_HIGHEST_LEVEL;
    checkLevels(this.levels, this.highest);
    for (const k of cfg.otherKeys) if (!/^0x[0-9a-fA-F]{40}$/.test(k)) throw new Error(`otherKeys: ${k} is not an address`);
    this.own = new Set(chain.addresses.map(lower));
    this.other = new Set(cfg.otherKeys.map(lower));
    // Our own keys first: a read's posters[k] is our key k.
    this.keys = [...new Set([...chain.addresses, ...cfg.otherKeys].map(lower))];
    if (this.keys.length !== chain.addresses.length + cfg.otherKeys.length) {
      throw new Error("otherKeys: a key listed twice, or one of our own: the two poster sets share no key");
    }
    const whole = (v: unknown, min: number) => Number.isSafeInteger(v) && (v as number) >= min;
    if (!whole(cfg.marginSeconds, 1)) throw new Error("marginSeconds: required, a whole number of seconds above 0 (SPEC §9)");
    this.rule = new TurnRule(cfg.schedule.windowSeconds, cfg.marginSeconds);
    if (cfg.role !== "main" && cfg.role !== "standby") throw new Error(`role ${String(cfg.role)}: "main" or "standby"`);
    if (cfg.role === "standby" && cfg.otherKeys.length === 0) throw new Error("a standby takes its turns from the main's batches: give the main's keys (otherKeys)");
    if (!whole(cfg.freshnessSeconds, 0)) throw new Error("freshnessSeconds: a whole number of seconds");
    if (!whole(cfg.stuckSeconds, 1) || !whole(cfg.resendSeconds, 1)) throw new Error("stuckSeconds, resendSeconds: whole numbers of seconds above 0");
    const block = cfg.blockSeconds ?? SEND_DEFAULTS.blockSeconds;
    if (!whole(block, 1)) throw new Error("blockSeconds: a whole number of seconds above 0");
    this.clockAlarmAt = Math.min((cfg.marginSeconds - block) / 2, cfg.freshnessSeconds);
  }

  /**
   * Refuses to start when a gas key has sent anything the journal does not hold (it is used for nothing else, so the
   * journal is lost or another process sends with it), or the journal holds batches of a key the configuration lacks.
   * Sends nothing: the first tick sends again what is in flight, through the same checks as any send.
   */
  async init(signal?: AbortSignal): Promise<void> {
    for (const b of this.store.batches.values()) {
      if (b.key >= this.chain.keyCount) throw new Error(`the journal holds batches of poster key ${b.key}; the configuration has ${this.chain.keyCount}`);
    }
    this.signal = signal;
    try {
      for (let k = 0; k < this.chain.keyCount; k++) {
        const sent = await this.net.nonce(k, "pending");
        if (sent > this.store.nextNonce(k)) throw new Error(`gas key ${k} has sent ${sent} transactions, the journal holds ${this.store.nextNonce(k)}`);
      }
    } finally {
      this.signal = undefined;
    }
  }

  /**
   * One tick. With a signal, the tick ends with a TickCut as soon as it aborts, having written and sent nothing since;
   * the caller starts the next only once this one has ended, so two never run at once. Any other error ends it as a
   * TickFailed. Either carries the report so far.
   */
  async tick(opts: TickOptions = {}): Promise<TickReport> {
    const report: TickReport = {
      finalised: 0,
      posted: [],
      resigned: [],
      raised: [],
      cancelled: [],
      dead: [],
      requeued: [],
      retired: [],
      unspent: [],
      public: [],
      held: 0,
      skipped: [],
      vetoed: false,
      unsimulated: 0,
      behind: [],
      unavailable: [],
      noRead: [],
      failed: [],
      filler: false,
      turn: null,
      level: this.store.level.level,
      levelWas: null,
      short: null,
      clockOffset: null,
      clockAlarmAt: this.clockAlarmAt,
      silentCancels: [],
      sendSilentSeconds: null,
      unread: { count: 0, gone: null, first: null },
      stranded: [],
      stretch: { ms: 0, step: "" },
    };
    this.signal = opts.signal;
    this.onLook = opts.onLook;
    this.unsettled.clear();
    this.silent.clear();
    this.lookedAt = this.stepSince = this.clock();
    this.longest = { ms: 0, step: "" };
    this.stepName = "the start";
    try {
      await this.run(report);
      this.endStretch(report);
      return report;
    } catch (e) {
      // Ended before its latest read judged them: the batches the journal holds unread as it ends, where they stand
      // unknown, so a hung operator that cuts every tick early cannot keep the alarm quiet.
      if (report.unread.gone === null) this.noteUnread(report, null);
      // Every call made at once has ended by now (`all`), so nothing writes to the report after it is handed back.
      throw e instanceof Stopped ? new TickCut(this.step, e.message, report) : new TickFailed(report, e);
    } finally {
      this.signal = undefined;
      this.onLook = undefined;
    }
  }

  private endStep(): void {
    const now = this.clock();
    if (now - this.stepSince >= this.longest.ms) this.longest = { ms: now - this.stepSince, step: this.stepName };
    this.stepSince = now;
  }

  private endStretch(report: TickReport): void {
    this.endStep();
    const now = this.clock();
    if (now - this.lookedAt >= report.stretch.ms) report.stretch = { ms: now - this.lookedAt, step: this.longest.step };
    this.lookedAt = now;
    this.longest = { ms: 0, step: "" };
  }

  /**
   * The clock's step, looked at again: at the tick's start in full, and before each read and before the upkeep for
   * what has come due since. The caller's deadline runs from each look (`onLook`), so however long a tick's reads
   * take, no post waits for its cancel longer than the deadline plus the cancel's own sends. Always in the tick's
   * one flow, between its steps: nothing decided before a look is sent after it.
   */
  private async look(report: TickReport, again: boolean): Promise<void> {
    this.endStretch(report);
    this.step = "the clock's cancels";
    checkSignal(this.signal);
    this.onLook?.();
    await this.clockCancels(report, again);
  }

  private async run(report: TickReport): Promise<void> {
    // (0) Before any read that can fail: every post in the journal that may still be mined and has no cancel is
    // replaced once the machine's clock plus the margin is past its deadline, and every later post of its key with it;
    // every cancel already journaled goes again. A read that fails, or blocks that stop coming, must not keep a post
    // pending into a public refusal; a cancel at a nonce already spent is refused and harms nothing.
    await this.look(report, false);

    // One budget of payloads asked of the operators for the tick's three reads, so a long read after downtime takes
    // several ticks and never one without end. Half is kept for batches not yet final, newest first, and what the
    // finalised read leaves is theirs too: while one of those stands unread, an entry it carries could be placed again.
    // Records are never cut, so no judgement changes: a batch left without its payload is one no source gave.
    const budget = this.cfg.payloadsPerTick ?? (this.behind ? PAYLOADS_PER_TICK_BEHIND : PAYLOADS_PER_TICK);
    let payloads = budget;
    this.behind = false;

    // (1) Newly final batches of both sets, each key's in its own order, a key stopping at its first batch whose
    // payload no source gave (its places are unknown); taken in by stream index. Every batch a read shows in a block,
    // here and below, binds its bytes before anything else is judged, and names each batch of ours still out that
    // shares a real entry with it.
    const carried = new Set<Hex>();
    const fin = await this.read("finalized", report, { max: budget - Math.floor(budget / 2), first: "oldest" });
    payloads -= fin?.payloadsAsked ?? 0;
    const unread = fin ? this.takeIn(fin, report, carried) : [];
    // Final in the stream, only not taken in yet: these cannot leave the chain, so one without its bytes needs no note.
    const finalNow = new Set(unread.map((b) => toHex(b.root) as Hex));
    this.bindSeen(unread, carried, null);

    // (2) At the agreed safe block: a batch whose every post is past its deadline there, its root not among its
    // key's batches as of it, is dead (SPEC §9). A dead batch is taken apart only once one of its entries has landed
    // in another batch of either poster set, at the safe block or final: seen at the latest alone, a reorg could take
    // that batch away and leave the entries beside this one for nothing. Before that it goes out again whole, or, an
    // entry of it once seen elsewhere, waits (`boundAgain`). A read below the points' block judges nothing this tick.
    await this.look(report, true);
    const safe = await this.read("safe", report, { max: Math.ceil(payloads / 2), first: "newest" });
    payloads -= safe?.payloadsAsked ?? 0;
    const safeRoots = new Set(safe ? batchesOf(safe).map((b) => toHex(b.root) as Hex) : []);
    // Dead batches that wait for another to stand at the safe block, and of which nothing can be mined any more.
    const quiet = new Set<Hex>();
    if (safe) {
      this.bindSeen(batchesOf(safe), carried, finalNow);
      this.step = "judging the dead";
      const atSafe = new Set([...unread, ...batchesOf(safe)].flatMap((b) => (b.payload ? this.idsOf(toHex(b.root) as Hex, () => b.payload!) : [])));
      for (const x of this.store.openBatches()) {
        if (safeRoots.has(x.root)) continue;
        const n = x.attempts.length;
        if (x.dead < n && x.attempts.every((a) => a.deadline < safe.block.time)) {
          this.journal.dead(x.root, n, safe.block);
          report.dead.push(x.root);
        }
        if (x.dead < n) continue;
        if (this.waiting(x).length === 0) {
          // Kept while an entry waiting elsewhere is bound to its bytes: signed again as itself (`notYet` says when), it
          // carries that one.
          if (this.store.awaited(x.root).length > 0) continue;
          this.journal.apart(x.root);
          report.retired.push(x.root);
        } else if (x.elsewhere !== null && (await this.mayTakeApart(x, safe, report))) {
          if (this.landedElsewhere(x, atSafe)) {
            this.journal.apart(x.root);
            report.requeued.push(x.root);
          } else quiet.add(x.root);
        }
      }
    }

    // (3) The agreed latest block: what has landed, and whether the machine's clock agrees with the chain's. Without
    // it nothing can be judged in time or sent, but a post of ours a read showed another batch sharing an entry with
    // is cancelled all the same.
    await this.look(report, true);
    const lat = await this.read("latest", report, { max: payloads, first: "newest" });
    // The clock as the latest block was named to us: taken after the read's records and payloads, a slow read would
    // show as a clock ahead and hide one that is behind.
    const namedAt = this.clock() - (lat?.headsAgeMs ?? 0);
    if (lat) this.bindSeen(batchesOf(lat), carried, finalNow);
    this.step = "cancelling at the read";
    await this.cancelCarried(carried, report);
    const latestRoots = new Map<Hex, number>();
    for (const b of lat ? batchesOf(lat) : []) latestRoots.set(toHex(b.root) as Hex, b.index);
    this.noteUnread(report, lat ? new Set([...latestRoots.keys(), ...safeRoots, ...finalNow]) : null);
    if (!lat) return;
    const fresh = this.isFresh(lat);
    report.vetoed = !fresh;
    report.clockOffset = Math.floor(namedAt / 1000) - Number(lat.block.time);
    for (const root of this.store.retiredDuplicates) {
      // One standing in a block lands with it; the other is not kept by anyone here.
      if (!latestRoots.has(root)) report.stranded.push(root);
    }
    this.store.retiredDuplicates.clear();

    // SPEC §9, Bound entries: an entry whose own bytes a batch of either set carries, final but not yet taken in, safe
    // or latest, is not placed again (a tag under other bytes may be junk, and settles nothing); once that batch is
    // final it leaves for good. If a reorg takes that batch out of the chain, its bytes stay public to whoever kept
    // the replaced block, so the entry stays bound to them: it goes out in no other payload, only in those bytes
    // again, until a batch carrying it is final. Before any batch carries entries, every batch of both sets up to the
    // latest block both operators show has been read with its payload: while one is unknown, or the safe read is
    // missing, filler only.
    const held = new Set<Hex>();
    let unknown = safe === null;
    const shown = new Set<Hex>();
    for (const b of [...unread, ...(safe ? batchesOf(safe) : []), ...batchesOf(lat)]) {
      if (!b.payload) unknown = true;
      const root = toHex(b.root) as Hex;
      if (!b.payload || shown.has(root)) continue;
      shown.add(root);
      for (const id of this.idsOf(root, () => b.payload!)) held.add(id);
    }
    for (const root of this.idsByRoot.keys()) if (!shown.has(root)) this.idsByRoot.delete(root);
    const free = () => this.store.queued().filter((x) => !held.has(x.id) && this.store.boundRoot(x.id) === null);
    report.held = this.store.queued().length - free().length;
    // A batch of ours kept only for entries waiting elsewhere is signed again when `boundAgain` would send its bytes:
    // for one no batch a read shows carries, queued or on a dead batch of which nothing can be mined any more.
    this.notYet.clear();
    for (const x of this.store.openBatches()) {
      if (this.waiting(x).length > 0) continue;
      if (!this.store.awaited(x.root).some((e) => !held.has(e.id) && (e.root === undefined || quiet.has(e.root)))) this.notYet.add(x.root);
    }

    // (4) Each key's posts in flight, whatever the turn: what is pending is sent again, raised or cancelled. What
    // every key's upkeep must first be told (the base fee, its nonce at the latest block, its receipts) is asked for
    // all keys at once, one answer never waiting for another key's; the sending then goes for all keys at once too,
    // each key's own sends in their order. A question with no answer costs only what needed it: without the base fee
    // nothing can be priced, so nothing more is sent this tick; without a key's nonce that key is left as it is, and
    // takes no new post.
    await this.look(report, true);
    this.step = "the keys' nonces and receipts";
    const keys = Array.from({ length: this.chain.keyCount }, (_, k) => k);
    const landings: Hex[] = [];
    const [fee, standing, ...told] = await all<bigint | boolean | Told | null>([
      this.net.baseFee().catch((e: unknown) => this.unasked("the base fee", e, report)),
      this.landingsStand(lat, report),
      ...keys.map((k) => this.survey(k, lat, latestRoots, safeRoots, landings, report)),
    ]);
    this.keepLandings(standing as boolean | null, landings, lat, safeRoots);
    if (fee === null) return;
    const baseFee = fee as bigint;
    this.step = "the upkeep";
    const lanes = await all(
      keys.map(async (k): Promise<LaneState> => {
        const known = told[k] as Told | null;
        if (known === null) return { free: false, resign: null };
        // A landing remembered counts only while the block it was seen by still stands; else its key waits a tick.
        if (standing === true) for (const root of known.remembered) known.settled.add(root);
        return this.upkeep(k, known, lat, latestRoots, fresh, baseFee, report);
      }),
    );

    // (5) The turn (SPEC §9, Turns): the right to post for a window from the safe read (its block time and the main
    // set's batches as of that same block), the time left from the latest. No turn: no new Post this tick, so a
    // window never holds a batch of each set. A main takes the window's second half once its own batch landed in the
    // first; a standby only a second half the main left empty.
    const T = lat.block.time;
    const elapsed = this.lastTick === null ? 1 : Math.max(1, Number(T) - this.lastTick);
    this.lastTick = Number(T);
    const filler = unknown;
    report.filler = filler;
    const turn = safe ? this.turnFor(safe, lat) : null;
    report.turn = turn;
    // Booked items due before the other set's last batch were its to post.
    const lastOther = this.lastTimeOf(this.other, lat);
    if (lastOther !== null) this.store.bookedFrom = Number(lastOther);
    const posted: PostedSoFar = {
      lastBaseWindow: this.store.lastBaseWindow,
      placed: this.store.placedSlots,
      bookedCount: this.store.bookedCount,
      ...(lastOther !== null ? { bookedFrom: Number(lastOther) } : {}),
    };
    const gas = baseFee + this.cfg.priorityFeeWei;
    // Written down here, before any batch at a new level is built.
    this.settleLevel(lat, posted, { underCeiling: gas <= this.cfg.schedule.feeCeilingWei, known: !unknown }, held, turn !== null, lastOther, report);
    if (turn === null) return;
    // The clock never gives a turn, but it holds a send its next tick would cancel at once: before anything is signed
    // or frozen, so a held batch stays queued for the next turn. Judged again before each round of sends: the reads
    // and the rounds before it took time.
    const sendable = () => this.isFresh(lat) && this.now(T) + BigInt(this.cfg.marginSeconds) <= turn.deadline;

    // (6) A dead batch goes out again as the same bytes at its key's next turn, before any new batch takes the key.
    // One still open holds real entries, or bytes an entry held elsewhere is bound to (any other was retired in (2)), so
    // while filler only it waits: a batch of either set whose payload is unknown may carry them.
    if (!filler && lanes.some((l) => l.free && l.resign)) {
      await this.look(report, true);
      this.step = "signing a dead batch again";
      const again = lanes.flatMap((l) => (l.free && l.resign ? [l.resign] : []));
      if (sendable()) {
        checkSignal(this.signal);
        for (const x of again) lanes[x.key] = { free: false, resign: null };
        await this.signAll(again, lat, turn, baseFee, report, (x) => report.resigned.push(x.root));
      }
    }

    // (7) What the timetable says is due, by the latest block's time: inside the turn's window, since a turn is only
    // given while that time plus the margin is at or before a deadline in it.
    const slots = due(Number(T), gas, this.cfg.schedule, posted, this.store.bookings, elapsed, batchesAt(this.store.level.level));
    if (slots.length === 0) return;
    await this.look(report, true);
    this.step = "the new posts";
    const open = sendable();
    // One new batch a key: each chosen, filled and frozen in turn with no wait between them, so no entry is placed
    // twice; then all of them signed and sent at once.
    const batches: OurBatch[] = [];
    for (const s of slots) {
      const id = slotId(s);
      // While filler only, booked slots wait (never dropped): their capacity is for real entries. Nothing is sent
      // under the freshness veto or the clock's hold; the slot is due again on the next tick.
      if (!open || (filler && s.kind === "booked")) {
        report.skipped.push(id);
        continue;
      }
      const key = this.pickKey(s, lanes);
      if (key === null) {
        report.skipped.push(id);
        continue;
      }
      // A window's batch, its own or the level's, first carries the bytes of a batch of either set that a read showed in a block and that no longer
      // stands in one, while entries we hold are bound to it and no other batch carries them: the same bytes again
      // show nothing new, and its own set may never send them (dead, or it never saw them). While filler only they
      // wait like everything else: a batch whose payload is unknown may carry those entries.
      const again = s.kind !== "booked" && !filler ? this.boundAgain(latestRoots, held, quiet) : null;
      let frozen: { root: Hex; payload: Hex; entries: Hex[] };
      if (again) frozen = again;
      else {
        const queue = filler ? [] : free().map((x) => ({ entry: x.entry, source: x.source }));
        const { payload, placed } = assemble(queue, this.sharesFor(s), this.rnd, this.cfg.spareToTills ?? true);
        frozen = { root: toHex(chunkAddress(payload)) as Hex, payload: toHex(payload) as Hex, entries: placed.map((e) => toHex(e) as Hex) };
      }
      const root = frozen.root;
      // Frozen before any operator sees it: a simulation shows it as much as a broadcast does.
      this.journal.freeze({ root, slot: id, payload: frozen.payload, entries: frozen.entries, key, at: this.clock() });
      lanes[key] = { free: false, resign: null };
      batches.push(this.store.batches.get(root)!);
    }
    await this.signAll(batches, lat, turn, baseFee, report, (x) => report.posted.push(x.slot));
  }

  /** The machine's clock is within the freshness limit of the latest read's block. */
  private isFresh(lat: PostersSync): boolean {
    return Math.abs(this.clock() - Number(lat.block.time) * 1000) <= this.cfg.freshnessSeconds * 1000;
  }

  /**
   * Signs and sends a batch on each of several keys at once: each key's own steps stay in their order (`sign`), and no
   * key waits for another's operator. Started together with nothing awaited before the last has begun, so a batch
   * frozen for this round is always given its attempt. `done` for each that went through, in the order given, though
   * another failed.
   */
  private async signAll(batches: readonly OurBatch[], lat: PostersSync, turn: Turn, baseFee: bigint, report: TickReport, done: (x: OurBatch) => void): Promise<void> {
    const signed = new Set<OurBatch>();
    try {
      await all(batches.map((x) => this.sign(x, lat, turn, baseFee, report).then(() => void signed.add(x))));
    } finally {
      for (const x of batches) if (signed.has(x)) done(x);
    }
  }

  /**
   * Whether the landings remembered still stand: the block of the read they were last seen by is still the one both
   * reading operators show at its number. Null: nothing is remembered, or it is not known this tick.
   */
  private async landingsStand(lat: PostersSync, report: TickReport): Promise<boolean | null> {
    const at = this.landings.seenAt;
    if (at === null || this.landings.roots.size === 0) return null;
    if (at.number === lat.block.number) return equal(at.hash, lat.block.hash);
    try {
      return await this.net.shows(at);
    } catch (e) {
      return this.unasked("whether the landings seen still stand", e, report);
    }
  }

  /**
   * Takes this tick's landings in. Not standing: a block was replaced, so all are forgotten and asked for afresh. Not
   * known: what is remembered stays, unused this tick, and nothing is added, since the block it hangs on says nothing
   * of a later landing. One at the safe block needs no remembering.
   */
  private keepLandings(standing: boolean | null, seen: readonly Hex[], lat: PostersSync, safeRoots: ReadonlySet<Hex>): void {
    const l = this.landings;
    if (standing === false) l.roots.clear();
    const open = (root: Hex) => this.store.batches.get(root)?.outcome === "open";
    const safe: Hex[] = [];
    for (const root of l.roots) {
      if (!safeRoots.has(root) && open(root)) continue;
      if (standing === true && open(root)) safe.push(root);
      l.roots.delete(root);
    }
    if (safe.length) this.journal.spent(safe);
    if (standing === null && l.roots.size > 0) return;
    for (const root of seen) l.roots.add(root);
    if (l.roots.size === 0) l.seenAt = null;
    else if (standing !== true || l.seenAt === null || lat.block.number > l.seenAt.number) l.seenAt = { number: lat.block.number, hash: lat.block.hash };
  }

  /**
   * The ids of a batch's 25 places, worked out once for each root: every tick's three reads show every batch not yet
   * final. The root is the payload's own hash, so the same root is the same places.
   */
  private idsOf(root: Hex, payload: () => Bytes): Hex[] {
    let ids = this.idsByRoot.get(root);
    if (ids === undefined) this.idsByRoot.set(root, (ids = payloadIds(payload())));
    return ids;
  }

  /**
   * One read of both sets' keys, past the points taken in. A read below the block the points were read at is an
   * operator's lag: nothing is judged from it, and the next tick tries again. Every stored point carries that block,
   * so at or past it a key with fewer batches than its point contradicts what was taken in as final. One whose block
   * an operator could not serve says as little. Either way, and for a read that fails, this tick skips what needs the
   * read and goes on with the rest. A failure is reported every tick it happens; the two quiet endings only once the
   * tag has given nothing for longer than its bound, counted from its last read that returned, whatever ended the
   * ones between.
   */
  private async read(tag: BlockTag, report: TickReport, payloadBudget: PayloadBudget): Promise<PostersRead | null> {
    this.step = READ_NAMES[tag];
    if (!this.lastRead.has(tag)) this.lastRead.set(tag, this.clock());
    try {
      const got = await this.net.posters(tag, this.keys, this.keys.map((k) => this.store.pointOf(k)), this.store.finalAt, { payloadBudget });
      this.lastRead.set(tag, this.clock());
      // Left unasked for want of budget; one that was asked for and no source gave is not a reason to ask for more.
      if (got.payloadsLeft > 0) this.behind = true;
      return got;
    } catch (e) {
      if (e instanceof Stopped) throw e;
      const quiet = e instanceof SyncError ? QUIET_READS.get(e.kind) : undefined;
      if (quiet === undefined) report.failed.push(`${tag}: ${(e as Error).message}`);
      else {
        report[quiet].push(tag);
        const seconds = Math.floor((this.clock() - this.lastRead.get(tag)!) / 1000);
        if (seconds > NO_READ_ALARM_SECONDS[tag]) report.noRead.push({ tag, seconds, why: (e as Error).message });
      }
      return null;
    }
  }

  /**
   * How many batches stand noted as shown in a block without their bytes, and how many of them this tick's reads no
   * longer show (unknown without the latest read).
   */
  private noteUnread(report: TickReport, standing: ReadonlySet<Hex> | null): void {
    const roots = [...this.store.unread];
    report.unread = { count: roots.length, gone: standing ? roots.filter((r) => !standing.has(r)).length : null, first: roots[0] ?? null };
  }

  /** The time a margin is judged by: the later of the latest agreed block's and the machine's clock. */
  private now(latest: bigint | null): bigint {
    const clock = BigInt(Math.floor(this.clock() / 1000));
    return latest !== null && latest > clock ? latest : clock;
  }

  /**
   * Each key's posts in the journal past their margin by the clock, their batch neither final nor taken apart, with no
   * cancel yet: a cancel each, from the journal alone, at a price from the replaced transaction alone (the upkeep
   * re-prices it once it knows the base fee). Every later post of the key gets one too: with no read, this step cannot
   * tell whether the due one landed, and a later post mined behind its cancel would be refused BadSeq. And every cancel
   * the journal holds goes again, on every tick, whatever its batch became: a lost request, or a pool that dropped it,
   * must not leave a post to be mined past its deadline while the reads fail (no read here says which nonces are
   * spent). Highest nonce first. The first the operator does not take stops the walk: nothing below it is signed or
   * sent while a cancel above it is not in the pool. The first it answers as spent stops the sending: nonces are spent
   * in order, so every one below is spent too, and the walk never runs down the whole journal; a post below it that is
   * due a cancel still has one journaled, or it would stay due and doom every later post of its key on later ticks.
   * Not due: a post of a batch in the journal's `spentRoots`, whose nonce is spent for good. Else every post of a busy
   * hour would have a cancel signed and journaled once its deadline passed, being final only 20 minutes later. One
   * landed but not yet at the safe block still gets one: no read here says it landed.
   * The property test overrides it to show its oracle catches a step that does less.
   */
  protected async clockCancels(report: TickReport, again = false): Promise<void> {
    const t = this.now(null) + BigInt(this.cfg.marginSeconds);
    const walks: Promise<void>[] = [];
    for (let k = 0; k < this.chain.keyCount; k++) {
      // Due too, whatever its deadline: a post whose batch shares a real entry with a batch a read showed in a block,
      // its own bytes not public. The journal holds that from the read on, so a tick that ended between the read and
      // its cancel loses nothing.
      const due = this.store.lane(k).filter((a) => {
        const x = this.store.batches.get(a.root)!;
        return a.cancel === null && x.outcome === "open" && !this.store.spentRoots.has(a.root) && (t > a.deadline || (x.elsewhere !== null && !x.public));
      });
      // A later look of the same tick sends only where something is owed: a post come due since, or a walk that ended
      // on a cancel the operator did not take. Every journaled cancel has gone once this tick already.
      if (again && due.length === 0 && !this.unsettled.has(k)) continue;
      // The keys' walks run at once, so one key's slow send never holds back another key's cancel. Each touches only
      // its own key's attempts and nonces, and every journal write is whole before the next begins.
      walks.push(this.cancelFrom(k, due.length ? Math.min(...due.map((a) => a.nonce)) : Infinity, report));
    }
    await all(walks);
  }

  /**
   * The nonces, first and last, of key k's posts in [from, lowest) that have no cancel and may still be mined, one
   * before them there having a cancel: signed once that one was seen landed, its cancel already refused as spent. A
   * reorg that takes the landing back frees its nonce, and the journaled cancel sent again would then doom them.
   */
  protected liveBehindCancel(k: number, from: number, lowest: number): { first: number; last: number } | null {
    let cancelled = false;
    const live: number[] = [];
    for (const a of this.store.lane(k)) {
      if (a.nonce < from || a.nonce >= lowest) continue;
      if (this.store.batches.get(a.root)!.outcome !== "open" || this.store.spentRoots.has(a.root)) continue;
      if (a.cancel !== null) cancelled = true;
      else if (cancelled) live.push(a.nonce);
    }
    return live.length ? { first: live[0]!, last: live[live.length - 1]! } : null;
  }

  /**
   * Key k's cancels: one for each post from nonce `lowest` up, and every one the journal holds, by the walk above.
   * With live posts behind a cancelled one, the send operator is asked first which nonces are spent. Below its answer
   * nothing is sent: those landings stand. Among the nonces still free, the first live post behind a cancelled one is
   * cancelled with every later one, before the cancel that would doom it.
   * No answer holds every cancel up to the last of those live posts, says so, and asks again at the next look: behind
   * a free nonce they are not mined, and taking silence for a free nonce would cancel a good post at every blip. Left
   * open: the landed post put back in the pool, then past its deadline with still no answer and no read. It is mined
   * Expired, its bytes public before; the one behind it BadSeq.
   * No post past its margin by the clock waits for the question: deadlines do not go down along a lane, so it takes
   * every live post below it along and nothing is asked. A later one due for what another batch carries waits for that
   * one request at most.
   */
  private async cancelFrom(k: number, lowest: number, report: TickReport): Promise<void> {
    // A cancel an earlier look of the tick got no answer for stays said until this walk sends it again or learns its
    // nonce spent. A later tick that holds it says so as held.
    let owed = this.silent.get(k);
    this.unsettled.delete(k);
    this.silent.delete(k);
    try {
      let from = 0;
      const live = this.liveBehindCancel(k, 0, lowest);
      if (live !== null) {
        const next = await this.net.nonce(k, "latest").catch((e: unknown) => {
          const what = `which nonces of gas key ${k} are spent, its cancels held till known`;
          if (e instanceof Stopped || !report.failed.some((f) => f.startsWith(what))) return this.unasked(what, e, report);
          return null;
        });
        if (next === null) {
          this.unsettled.add(k);
          from = live.last + 1;
          if (owed && owed.nonce >= from) owed = undefined;
        } else {
          from = next;
          lowest = this.liveBehindCancel(k, next, lowest)?.first ?? lowest;
          owed = undefined;
        }
      } else owed = undefined;
      const go = this.store.lane(k).filter((a) => a.cancel !== null || a.nonce >= lowest);
      let spent = false;
      for (const a of go.sort((x, y) => y.nonce - x.nonce)) {
        if (a.cancel === null) {
          this.journal.cancel(a, await this.chain.signCancel(k, a.nonce, this.cancelFees(a.txs[a.txs.length - 1]!, 0n)));
          report.cancelled.push(a.root);
        }
        if (spent || a.nonce < from) continue;
        let answer = await this.net.broadcast(a.cancel!.raw);
        // A send that got no answer goes once more at once: a lost request must not cost a tick of the margin. What
        // the operator did answer is never asked again. The cancel is said unsent from the first send's silence, so a
        // walk cut while the second is out still hands back its alarm; an answer to the second takes it back.
        if (unanswered(answer)) {
          this.silent.set(k, { root: a.root, deadline: a.deadline, nonce: a.nonce, raw: a.cancel!.raw });
          answer = await this.net.broadcast(a.cancel!.raw);
          if (!unanswered(answer)) this.silent.delete(k);
        }
        if (!taken(answer)) {
          this.unsettled.add(k);
          break;
        }
        spent = answer !== null;
      }
    } finally {
      if (owed && !this.silent.has(k)) this.silent.set(k, owed);
      this.noteSilent(report);
    }
  }

  /** The report's cancels unsent for want of an answer, and how long the send operator has answered nothing, as now. */
  private noteSilent(report: TickReport): void {
    report.silentCancels = [...this.silent.values()].map(({ root, deadline }) => ({ root, deadline }));
    report.sendSilentSeconds = this.silentSince === null ? null : Math.floor((this.clock() - this.silentSince) / 1000);
  }

  /**
   * Our posts still out whose batch shares a real entry with another batch a read showed in a block this tick: each
   * cancelled now, every later post of its key with it, while its bytes are with our operator alone. Landed, it would
   * show that entry in two payloads; the entry is bound to the other's bytes already. One the same reads showed in a
   * block is public, and left as it is.
   */
  private async cancelCarried(carried: ReadonlySet<Hex>, report: TickReport): Promise<void> {
    const lowest = new Map<number, number>();
    for (const root of carried) {
      const x = this.store.batches.get(root)!;
      if (x.outcome !== "open" || x.public) continue;
      for (const a of x.attempts) if (a.cancel === null) lowest.set(x.key, Math.min(lowest.get(x.key) ?? Infinity, a.nonce));
    }
    await all([...lowest].map(([k, n]) => this.cancelFrom(k, n, report)));
  }

  /**
   * Takes in a finalised read's batches, each key's from its point until one whose payload no source gave, each with
   * that key's point after it; in stream index order. Returns the batches left out.
   */
  private takeIn(fin: PostersSync, report: TickReport, carried: Set<Hex>): StreamBatchRecord[] {
    const next: FinalBatch[] = [];
    const left: StreamBatchRecord[] = [];
    for (const ps of fin.posters) {
      let { count, fingerprint } = ps.from;
      let stopped = false;
      for (const b of ps.batches) {
        stopped ||= !b.payload;
        if (stopped) {
          left.push(b);
          continue;
        }
        fingerprint = foldOwn(fingerprint, b.index, encodeRecord(b));
        count++;
        const poster = lower(toHex(b.poster));
        next.push({ poster, index: b.index, root: toHex(b.root) as Hex, ids: this.idsOf(toHex(b.root) as Hex, () => b.payload!), count, fingerprint: toHex(fingerprint) as Hex, block: b.blockNumber, time: b.time, at: fin.block.number });
      }
    }
    // Hundreds go final at once in a rush: an fsync each would hold the program's one thread for seconds.
    this.store.together(() => {
      for (const f of next.sort((a, b) => a.index - b.index)) {
        this.noteElsewhere(f.root, f.ids, carried);
        this.journal.final(f);
        report.finalised++;
      }
    });
    return left;
  }

  /**
   * Records, once, that one of an open batch's real entries landed in another batch of either poster set, and names
   * that batch in `carried`. A filler place landing elsewhere says nothing: whoever saw the batch pending can hand one
   * to an open inbox.
   */
  private noteElsewhere(root: Hex, ids: Hex[], carried: Set<Hex>): void {
    for (const id of ids) {
      const x = this.store.openBatchOfEntry(id);
      if (!x || x.root === root) continue;
      carried.add(x.root);
      if (x.elsewhere === null) this.journal.elsewhere(x.root, id);
    }
  }

  /** Whether a real entry of a batch stands in another batch of either set, final or as of the safe block (`atSafe`). */
  private landedElsewhere(x: OurBatch, atSafe: ReadonlySet<Hex>): boolean {
    if (x.elsewhere === null) return false;
    return x.entries.map((e) => entryId(fromHex(e))).some((id) => atSafe.has(id) || this.store.finalIds.has(id));
  }

  /**
   * Whether a dead batch, one of whose entries landed elsewhere, may be taken apart now. Never once its bytes are known
   * public. Only once its key's nonce at the safe block (both operators, the lower) has passed every transaction it
   * was sent in, so none of them can still be mined; and only if none of them was mined at all (a receipt from either
   * operator): one mined without landing it made its bytes public, and it then goes out again as the same bytes,
   * never apart. A read that fails takes nothing apart this tick.
   */
  private async mayTakeApart(x: OurBatch, safe: PostersSync, report: TickReport): Promise<boolean> {
    if (x.public) return false;
    try {
      const last = Math.max(...x.attempts.map((a) => a.nonce));
      if ((await this.net.nonce(x.key, safe.block)) <= last) {
        report.unspent.push(x.root);
        return false;
      }
      if (await this.net.mined(x.attempts.flatMap((a) => a.txs.map((t) => t.hash)))) {
        this.journal.public(x.root);
        report.public.push(x.root);
        return false;
      }
      return true;
    } catch (e) {
      if (e instanceof Stopped) throw e;
      report.failed.push(`taking ${x.root} apart: ${(e as Error).message}`);
      return false;
    }
  }

  /**
   * Batches of either set a read showed in a block: their bytes are bound until final, and one of ours among them is
   * public from here on (recorded without a word, as a landing is), whatever becomes of that block. Each of our open
   * batches sharing a real entry with one is named in `carried`. One shown without its bytes binds nothing, so its
   * root is noted in the journal: if it leaves the chain before any read gets its bytes, the next tick still knows a
   * batch stood there whose entries it cannot tell (an alarm while it lasts; nothing is held back for it, or a set
   * that never returns would stop the other taking over). `finalNow` are roots the finalised read showed this tick,
   * which need no note; null for that read's own batches.
   */
  private bindSeen(batches: readonly StreamBatchRecord[], carried: Set<Hex>, finalNow: ReadonlySet<Hex> | null): void {
    for (const b of batches) {
      const root = toHex(b.root) as Hex;
      const ours = this.store.batches.get(root);
      if (ours && ours.outcome === "open" && !ours.public) this.journal.public(root);
      if (!b.payload && !ours?.payload) {
        if (finalNow !== null && !finalNow.has(root)) this.journal.noteUnread(root);
        continue;
      }
      // Bound already, and its bytes known: only what it shares with a batch of ours is left to look for.
      if (!this.store.bindings.has(root) || this.store.unread.has(root)) this.journal.bind(root, b.payload ? (toHex(b.payload) as Hex) : ours!.payload!);
      this.noteElsewhere(root, this.idsOf(root, () => b.payload ?? fromHex(ours!.payload!)), carried);
    }
  }

  /**
   * A bound batch that stands in no block at the latest read, never one of our own (those go out again as their own
   * batch), with entries we hold bound to it and carried by no batch a read shows: its bytes, to carry them. An entry
   * another batch still carries waits for that batch, which may yet be final. The entries we hold are the queued ones
   * and those of a dead batch of ours that waits to be taken apart: only these bytes, landed, let it be. Such a batch
   * is in `quiet` (`mayTakeApart`): while a post of it could still be mined, its bytes could turn public, and it would
   * then go out whole beside these.
   */
  private boundAgain(latestRoots: ReadonlyMap<Hex, number>, held: ReadonlySet<Hex>, quiet: ReadonlySet<Hex>): { root: Hex; payload: Hex; entries: Hex[] } | null {
    const placed = this.store.openBatches().filter((x) => quiet.has(x.root)).flatMap((x) => this.waiting(x).map((e) => this.store.entries.get(e)!));
    const ours = [...this.store.queued(), ...placed];
    for (const [root, b] of this.store.bindings) {
      if (latestRoots.has(root) || this.store.batches.has(root)) continue;
      const entries = ours.filter((x) => this.store.boundRoot(x.id) === root && !held.has(x.id));
      if (entries.length) return { root, payload: b.payload, entries: entries.map((x) => x.hex) };
    }
    return null;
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
  private async upkeep(k: number, told: Told, lat: PostersSync, landedNow: Map<Hex, number>, fresh: boolean, baseFee: bigint, report: TickReport): Promise<LaneState> {
    const { spent, settled } = told;
    const next = this.store.nextNonce(k);
    const T = lat.block.time;
    const landed = (a: Attempt) => landedNow.has(a.root) || this.store.batches.get(a.root)!.outcome === "final";
    const pending = this.store.lane(k).filter((a) => a.nonce >= spent);
    const cancels: Attempt[] = [];
    let doomed = false;
    let send: Attempt | null = null;
    for (const a of pending) {
      if (a.cancel) doomed ||= !landed(a);
      else if (landed(a)) cancels.push(a);
      else if (doomed || this.now(T) + BigInt(this.cfg.marginSeconds) > a.deadline) {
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
        this.journal.bump(send, await this.chain.signPostFor(k, send.nonce, call, fees));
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
    // lost one must not wait a resend period out of the margin. Highest nonce first, and none below one the operator
    // did not take: a lower cancel mined first would let the post above it be mined behind it, refused BadSeq.
    // The one the last walk of the key's cancels got no answer for, twice, is not sent again as it was: a send
    // operator that hangs would hold the tick for it past its deadline, and the next look sends it anyway. Signed
    // anew (a new cancel, or a re-price), it is another transaction, and goes; taken, it is out, and the tick no
    // longer says that nonce's cancel unsent.
    const silent = this.silent.get(k);
    const withCancel = pending.filter((a) => a.cancel || cancels.includes(a)).sort((a, b) => b.nonce - a.nonce);
    for (const a of withCancel) {
      if (!a.cancel) {
        this.journal.cancel(a, await this.chain.signCancel(k, a.nonce, this.cancelFees(a.txs[a.txs.length - 1]!, baseFee)));
        report.cancelled.push(a.root);
      } else if (a.cancel.maxFeePerGas < baseFee + this.cfg.priorityFeeWei) {
        // The market passed it: at that price it pays less than the tip, or cannot be mined at all. A re-price posts
        // nothing either.
        this.journal.cancel(a, await this.chain.signCancel(k, a.nonce, this.cancelFees(a.cancel, baseFee)));
      }
      if (a.cancel!.raw === silent?.raw || !taken(await this.net.broadcast(a.cancel!.raw))) break;
      if (a.nonce === silent?.nonce) {
        this.silent.delete(k);
        this.noteSilent(report);
      }
    }

    if (send !== null) {
      const version = send.txs.length - 1;
      // Sent only if the operator took it: one refused, or with no answer, goes again on the next tick, never after a
      // resend period out of the margin.
      if ((await this.net.broadcast(send.txs[version]!.raw)) === null) {
        // Counted from when it went out, not from the block the tick had read by then: a slow tick would else find a
        // post stuck, and raise it, that no block has had the time to take.
        const at = this.now(T);
        const s = this.sentAt.get(send);
        this.sentAt.set(send, { at, version, since: s && s.version === version ? s.since : at });
      }
    }
    return this.lane(k, spent === next, settled);
  }

  /** A question that got no answer: said in the report, and null to whoever asked. A stop is never that. */
  private unasked(what: string, e: unknown, report: TickReport): null {
    if (e instanceof Stopped) throw e;
    report.failed.push(`${what}: ${(e as Error).message}`);
    return null;
  }

  /**
   * What key k's upkeep is told before it sends: the key's nonce at the latest block, and from its receipts which of
   * its batches are public and which landings are its own. Asked for every key at once; nothing here sends.
   */
  private async survey(k: number, lat: PostersSync, landedNow: ReadonlyMap<Hex, number>, safeRoots: ReadonlySet<Hex>, landings: Hex[], report: TickReport): Promise<Told | null> {
    const spent = await this.net.nonce(k, lat.block).catch((e: unknown) => this.unasked(`the nonce of gas key ${k}`, e, report));
    if (spent === null) return null;
    const next = this.store.nextNonce(k);
    if (spent > next) throw new Error(`gas key ${k} has sent ${spent} transactions, the journal holds ${next}`);
    const settled = new Set<Hex>();
    const remembered: Hex[] = [];
    const hashes = (x: OurBatch) => x.attempts.flatMap((a) => a.txs.map((t) => t.hash));
    const receipts = async (x: OurBatch, f: () => Promise<void>) => {
      try {
        await f();
      } catch (e) {
        if (e instanceof Stopped) throw e;
        report.failed.push(`receipts of ${x.root}: ${(e as Error).message}`);
      }
    };
    const asks: Promise<void>[] = [];
    for (const x of this.store.openBatches()) {
      if (x.key !== k) continue;
      // Public is recorded the first time anything shows the batch's bytes were in a block, and kept: a block replaced
      // later takes back neither a read that showed it there (recorded as the read comes in) nor a receipt. Receipts
      // are looked for once the latest block has passed a nonce the batch was sent at, when one of its transactions
      // was mined.
      if (!x.public && x.attempts.some((a) => a.nonce < spent)) {
        asks.push(
          receipts(x, async () => {
            if (!(await this.net.mined(hashes(x)))) return;
            this.journal.public(x.root);
            report.public.push(x.root);
          }),
        );
      }
      // A landing at the latest block frees the key only when our own post made it, by both reading operators'
      // receipts: the next post's nonce then follows it, so a reorg that drops the one holds the other back. Another
      // sender's transaction is tied to none of our nonces, and the next post could be mined where that landing no
      // longer is, refused BadSeq: the key waits until the landing is at the safe block. So does one whose receipts
      // disagree or give no answer.
      if (spent !== next || x.dead >= x.attempts.length || !landedNow.has(x.root)) continue;
      if (safeRoots.has(x.root)) settled.add(x.root);
      else if (this.landings.roots.has(x.root)) remembered.push(x.root);
      else {
        asks.push(
          receipts(x, async () => {
            if (!(await this.net.landedOwn(hashes(x)))) return;
            settled.add(x.root);
            landings.push(x.root);
          }),
        );
      }
    }
    await all(asks);
    return { spent, settled, remembered };
  }

  /**
   * Rule 3: a new Post for this key only when each of its posts is dead or landed for good (`settled`: at the safe
   * block, or by our own transaction at the latest; a cancelled Post can still land until its deadline), and no
   * transaction of ours at this key is still unmined (`spentAll`: a nonce left open would hold every later one
   * back). The property test overrides it to show the oracle catches the rule without its first half.
   */
  protected lane(k: number, spentAll: boolean, settled: ReadonlySet<Hex>): LaneState {
    let resign: OurBatch | null = null;
    let free = spentAll;
    for (const x of this.store.openBatches()) {
      if (x.key !== k) continue;
      if (x.dead < x.attempts.length) free &&= settled.has(x.root);
      // One due to be taken apart (an entry of it landed elsewhere, its bytes not public) waits for that instead.
      else if ((x.elsewhere === null || x.public) && !this.notYet.has(x.root)) resign ??= x;
    }
    return { free, resign };
  }

  /** The call an attempt carries, rebuilt from the journal: the same bytes every time. */
  private callOf(a: Attempt): PostCall {
    // Only a post whose batch is still open is sent or simulated, and an open batch has its bytes.
    return { payload: fromHex(this.store.batches.get(a.root)!.payload!), seq: a.seq, deadline: a.deadline, sig: fromHex(a.sig) };
  }

  /** Simulates an attempt's call at the agreed latest block; a refusal cancels nothing by itself. */
  private async simulate(a: Attempt, lat: PostersSync, report: TickReport): Promise<"ok" | "refused" | "unanswered"> {
    try {
      return (await this.net.simulate(a.key, this.callOf(a), lat.block, this.cfg.gasLimit)) === null ? "ok" : "refused";
    } catch (e) {
      if (e instanceof Stopped) throw e;
      report.unsimulated++;
      return "unanswered";
    }
  }

  /**
   * A new Post for a frozen batch on its key, with the key's seq and the turn's deadline, its transaction at the key's
   * next nonce: journaled, simulated, then sent. A refused simulation is cancelled at once (its nonce must be spent);
   * one with no answer stays journaled and the next tick's upkeep sends it.
   */
  private async sign(x: OurBatch, lat: PostersSync, turn: Turn, baseFee: bigint, report: TickReport): Promise<void> {
    const k = x.key;
    const payload = fromHex(x.payload!);
    // The key's own count at the latest block, from both operators.
    const seq = lat.posters[k]!.count;
    const deadline = turn.deadline;
    const sig = await this.chain.signPost(k, chunkAddress(payload), deadline, seq);
    const nonce = this.store.nextNonce(k);
    const tx = await this.chain.signPostFor(k, nonce, { payload, seq, deadline, sig }, this.fees(baseFee));
    // The one write past the gate. The signal was checked as this batch was frozen, or before its round began, and not
    // here: a round's other batches are frozen by now too, and none may be left out. Only local signing has run since,
    // so writing the attempt keeps a frozen batch from being left without one; nothing of it
    // is shown to an operator past a cut, and the next tick's upkeep sends it.
    this.store.attempt(x.root, { seq, deadline, sig: toHex(sig) as Hex, nonce }, tx);
    const a = x.attempts[x.attempts.length - 1]!;
    const verdict = await this.simulate(a, lat, report);
    if (verdict === "refused") {
      this.journal.cancel(a, await this.chain.signCancel(k, nonce, this.cancelFees(tx, baseFee)));
      report.cancelled.push(x.root);
      await this.net.broadcast(a.cancel!.raw);
    } else if (verdict === "ok" && (await this.net.broadcast(tx.raw)) === null) {
      const at = this.now(lat.block.time);
      this.sentAt.set(a, { at, version: 0, since: at });
    }
  }

  /**
   * Rule M or S from the safe read alone; the latest block only says whether the margin is left. The property test
   * overrides it to show that the rules fail without the safe read or without rule M's gate.
   */
  protected turnFor(safe: PostersSync, lat: PostersSync): Turn | null {
    const T = lat.block.time;
    if (this.cfg.role === "main") return mainHeldTurn(this.rule, this.snapshot(safe, this.own), T) ?? mainTurn(this.rule, safe.block.time, T);
    return standbyTurn(this.rule, this.snapshot(safe, this.other), T);
  }

  /**
   * The turn's snapshot: the safe block's time and the main set's batch times as of that same block. The batches
   * taken in as final are at or below it (the read refuses a block below theirs), the read gives every later one;
   * those before the block's window are left out.
   */
  private snapshot(safe: PostersSync, main: ReadonlySet<Hex>): Snapshot {
    const from = windowOf(this.rule, safe.block.time);
    const times: bigint[] = [];
    for (const [p, f] of this.store.finals) {
      if (!main.has(p)) continue;
      for (let i = f.times.length - 1; i >= 0 && f.times[i]! >= from; i--) times.push(f.times[i]!);
    }
    for (const b of batchesOf(safe)) if (main.has(lower(toHex(b.poster)))) times.push(b.time);
    return { blockTime: safe.block.time, mainBatchTimes: times };
  }

  /** The highest rate level in use. Set lower, the level comes down with the next tick; set higher, the rule may raise it. */
  get highestLevel(): number {
    return this.highest;
  }
  set highestLevel(level: number) {
    checkHighest(level);
    this.highest = level;
  }

  /**
   * SPEC §9, Rate levels. At the first tick of a window the level is reckoned from what waits at the last one's end,
   * with the turn or without: both sets are handed the same entries, so as a rule both come to the same level. A
   * window's end this process did not run at is not reckoned later. With a payload unknown the level can only come down,
   * and the next tick reckons again. A set whose turn follows the other's posts takes the level the other showed if it
   * is higher than its own.
   */
  private settleLevel(
    lat: PostersSync,
    posted: PostedSoFar,
    now: { underCeiling: boolean; known: boolean },
    held: ReadonlySet<Hex>,
    turn: boolean,
    lastOther: bigint | null,
    report: TickReport,
  ): void {
    const L = this.cfg.schedule.windowSeconds;
    const window = Math.floor(Number(lat.block.time) / L);
    const was = this.store.level;
    let level = limited(was, window, this.highest);
    if (this.levelIn !== null && window > this.levelIn.window) {
      const { window: over, level: k, dear } = this.levelIn;
      const of = batchesAt(k);
      const posted = Array.from({ length: of }, (_, item) => slotId(item === 0 ? { kind: "base", window: over } : { kind: "level", window: over, item })).filter((id) => this.store.placedSlots.has(id)).length;
      // None at all: the other set's window. Above the fee ceiling the level's batches wait by rule, not for want of keys.
      if (!dear && posted > 0 && posted < 0.9 * of) report.short = { window: over, posted, of };
    }
    if (this.reckonedAt === null) this.reckonedAt = window;
    else if (window > this.reckonedAt) {
      const start = window * L;
      const from = start - this.levels.targetWindows * L;
      const waiting = new Map<string, number>();
      for (const x of this.store.queued()) if (!held.has(x.id)) waiting.set(x.source, (waiting.get(x.source) ?? 0) + 1);
      const sum = (till: string, of: (b: Booking) => number) => this.store.bookings.reduce((n, b) => (b.till === till ? n + of(b) : n), 0);
      const tills = [...this.cfg.tills].flatMap(([till, share]) =>
        share === 0
          ? []
          : [
              {
                share,
                waiting: waiting.get(till) ?? 0,
                bookedLeft: sum(till, (b) => (b.start <= start ? bookedLeft(b, posted) : 0)),
                intake: this.store.intake(till, from * 1000, start * 1000),
                bookedDue: sum(till, (b) => bookedDueIn(b, from, start)),
              },
            ],
      );
      level = reckon(level, window, tills, { highest: this.highest, spareToTills: this.cfg.spareToTills ?? true, ...now }, this.levels);
      if (now.known) this.reckonedAt = window;
    }
    const lastOwn = this.lastTimeOf(this.own, lat);
    if (turn && lastOther !== null && (lastOwn === null || lastOther > lastOwn)) {
      const shown = this.shownBy(lastOther, lastOwn, window, lat);
      if (shown) level = takenOver(level, shown.since, shown.level, this.highest);
    }
    if (level !== was) {
      this.journal.setLevel(level);
      if (level.level !== was.level) report.levelWas = was.level;
    }
    report.level = level.level;
    this.levelIn = { window, level: level.level, dear: !now.underCeiling || (this.levelIn?.window === window && this.levelIn.dear) };
  }

  /**
   * The level the other set showed when it last posted, and the window it began to (`shownOver`). Read from its windows
   * since our own last batch, whose late booked items were never its to post, and no more than a hold of them. Null
   * once it last posted so long ago that a hold has passed.
   */
  private shownBy(last: bigint, lastOwn: bigint | null, window: number, lat: PostersSync): { level: number; since: number } | null {
    const L = this.cfg.schedule.windowSeconds;
    const w = Math.floor(Number(last) / L);
    if (window - w > this.levels.holdWindows) return null;
    const after = Math.max(lastOwn === null ? 0 : Number(lastOwn) + 1, (w - this.levels.holdWindows) * L);
    const first = Math.floor(after / L);
    const run = Array.from({ length: w - first + 1 }, (_, i) => {
      const [from, to] = [Math.max(after, (first + i) * L), (first + i + 1) * L];
      return { batches: 0, bookedDue: this.store.bookings.reduce((n, b) => n + bookedDueIn(b, from, to), 0) };
    });
    const count = (t: number) => {
      if (t >= after && t <= Number(last)) run[Math.floor(t / L) - first]!.batches++;
    };
    for (const b of batchesOf(lat)) if (this.other.has(lower(toHex(b.poster)))) count(Number(b.time));
    for (const [p, f] of this.store.finals) {
      if (this.other.has(p)) for (let i = f.times.length - 1; i >= 0 && Number(f.times[i]!) >= after; i--) count(Number(f.times[i]!));
    }
    const { level, from } = shownOver(run);
    return { level, since: first + from };
  }

  /** The time of the last batch, final or latest, from any of `keys` (block times never go down along the stream). */
  private lastTimeOf(keys: ReadonlySet<Hex>, lat: PostersSync): bigint | null {
    let last: bigint | null = null;
    for (const [p, f] of this.store.finals) {
      const t = f.times[f.times.length - 1];
      if (keys.has(p) && t !== undefined && (last === null || t > last)) last = t;
    }
    for (const b of batchesOf(lat)) if (keys.has(lower(toHex(b.poster))) && (last === null || b.time > last)) last = b.time;
    return last;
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
   * From configuration and the published ceiling, never the queue (SPEC §9, Sending and Fee ceiling): twice the base
   * fee plus the tip, capped where two raises still fit under the ceiling; never below what lands in the latest
   * block. Above the ceiling (the timetable's hourly minimum) that floor is over it.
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

  /** A window's batches: every till its share. A booked batch: every till place to the till that booked it. */
  private sharesFor(s: Slot): Shares {
    if (s.kind !== "booked") return this.cfg.tills;
    const b = this.store.bookings.find((x) => x.id === s.booking);
    return b ? new Map([[b.till, TILL_PLACES]]) : new Map();
  }
}

const lower = (h: string) => h.toLowerCase() as Hex;

/** A broadcast's answer: in the pool (null, which covers "already known"), or its nonce already spent. */
const taken = (answer: string | null) => answer === null || (!unanswered(answer) && /nonce too low/i.test(answer));

/** A read's batches of every key asked, in stream order. */
function batchesOf(s: PostersSync): StreamBatchRecord[] {
  return s.posters.flatMap((p) => p.batches).sort((a, b) => a.index - b.index);
}

function maxB(...xs: bigint[]): bigint {
  return xs.reduce((a, b) => (a > b ? a : b));
}

function hashSlot(id: string): number {
  let h = 2166136261;
  for (let i = 0; i < id.length; i++) h = Math.imul(h ^ id.charCodeAt(i), 16777619) >>> 0;
  return h;
}
