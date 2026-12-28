// The poster program: node --import tsx src/main.ts <config.json>. Logs counts only, never an entry or an address.

import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { RpcError, Stopped } from "../../src/chain/index.ts";
import { RPC_DEFAULTS, RpcChain, finalStream, type ChainConfig, type RpcLimits } from "./chain.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, TickCut, TickFailed, alarms, type EngineConfig } from "./engine.ts";
import { inbox } from "./inbox.ts";
import { readPosterSet } from "./keys.ts";
import { Range, SETTLE_MS, TICK_DEADLINE_SECONDS, checkTiming, pause, runTick } from "./loop.ts";
import { DEFAULT_HIGHEST_LEVEL, DEFAULT_LEVELS, type LevelConfig } from "./level.ts";
import { HttpSwarm, Mirror, noReadAlarm } from "./mirror.ts";
import { Money } from "./money.ts";
import { DEFAULT_SCHEDULE, type ScheduleConfig } from "./schedule.ts";
import { Store } from "./store.ts";

type Hex = `0x${string}`;

interface FileConfig {
  /**
   * "poster" = the main poster, every window's first half and the second half of a window it holds; "standby" = only
   * the second half of a window with no main batch in it; both from block times (SPEC §9, Turns). "mirror" = stores
   * every final batch and every final record page on Swarm (needs `bee`, no keys, no inbox).
   */
  mode: "poster" | "standby" | "mirror";
  /** The mirror's Bee and its own postage batch. */
  bee?: { url: string; batchId: string };
  mirror?: { maxPerTick?: number };
  /**
   * The other poster set's published addresses (the main's, for a standby; the standby's, for the main): with our
   * own, the only batches read; an entry a batch of either set carries is not placed again.
   */
  otherKeys?: Hex[];
  chainId: string;
  stream: Hex;
  operators: ChainConfig["operators"];
  /** The one operator every transaction goes to: a URL, never a list. Refused at start if it shows its pool. */
  sendUrl: string;
  /** The send operator is a node of the poster's own, nobody else can ask it: it may answer txpool_* to us. */
  sendPrivate?: boolean;
  /** Pacing and time limits of the calls to the operators (RpcLimits for the defaults). */
  rpc?: RpcLimits;
  /** JSON array of the poster keys (they sign Post, hold no funds, never send), readable by the owner only. */
  posterKeysFile: string;
  /** JSON array of the gas keys, gas key k sending poster key k's posts, in a file of its own, owner only. */
  gasKeysFile: string;
  /** The tills this poster takes entries from: public addresses (they sign each request) and places per batch. */
  tills: { address: Hex; share: number }[];
  /** Places left after the shares go to tills with more waiting (default true); false keeps them filler. */
  spareToTills?: boolean;
  dataDir: string;
  inbox: { host: string; port: number; openPerMinute: number; maxActiveBookings?: number; bookedPlacesPerTicket?: number };
  schedule?: Partial<Omit<ScheduleConfig, "feeCeilingWei">> & { feeCeilingWei?: string };
  /**
   * The highest rate level in use (default 2): 0 to 3, each eight times the batches of the one below. Read again on
   * SIGHUP, the one setting that is: lowered, the level comes down with the next tick.
   */
  highestLevel?: number;
  /** The rate levels' target and hold in windows (level.ts); the same for both poster sets. */
  levels?: Partial<LevelConfig>;
  /** When the gas keys' money is an alarm, in wei (defaults KEY_LOW_POSTS posts at the fee ceiling, DAY_SPEND_WEI). */
  alarms?: { gasKeyLowWei?: string; daySpendWei?: string };
  priorityFeeWei?: string;
  gasLimit?: string;
  /**
   * Required, no default (SPEC §9 starts it at 30), below half a window: no post signed, sent or left pending within
   * this of its deadline. Deadlines are the turn's: the end of the window's first half, or of the window.
   */
  marginSeconds: number;
  /** Nothing sent unless the machine's clock is within this of the latest block's time (default 10). */
  freshnessSeconds?: number;
  /** The chain's block time (default 2, Base's): the clock's distance from the chain alarms past (margin - this) / 2, or the freshness limit if lower. */
  blockSeconds?: number;
  /** A pending post is raised 25% after this long, twice at most (default 6). */
  stuckSeconds?: number;
  /** A pending post is simulated and sent again this often (default 30); a cancel goes again every tick. */
  resendSeconds?: number;
  tickSeconds?: number;
  /**
   * The longest a tick may go without looking at the clock's cancels before it is cut (default 8): it looks at its
   * start, before each read and before the upkeep. Refused at start if, with the tick and the send time limit, the
   * clock's cancel of a post could reach the send operator later than the margin allows, or if it is not above three
   * send time limits: the sends one look's walk of cancels needs must fit inside it (its last send, to a nonce
   * already spent, may not: see `checkTiming`).
   */
  tickDeadlineSeconds?: number;
}

const LOOP_DELAY_ALARM_MS = 1_000;
/** A gas key that holds less than this many posts at the fee ceiling is low: twenty minutes of one posting without a rest. */
const KEY_LOW_POSTS = 200n;
/** About a day at level 2 at Base's usual price. */
const DAY_SPEND_WEI = 5_000_000_000_000_000n;
/** The gas keys' balances are asked for this often; no answer for ten times as long is an alarm. */
const MONEY_MS = 60_000;
/** A restart reads the whole journal before its first tick: at this size, about half a minute. */
const JOURNAL_ALARM_BYTES = 500_000_000;

/**
 * The exit code of a refused start: anything that ends the start before the first tick. Its configuration, its key
 * files, its journal against the chain, an inbox port another program holds, or a send operator that shows its pool:
 * the same start is refused again, so a supervisor must not restart it (systemd: `RestartPreventExitStatus=2`, see
 * the README). The send operator's own errors never end the start: they are asked again in this process (`started`).
 * Exit code 1 is a cut tick that did not end in time; 0 is a stop.
 */
const REFUSED_EXIT = 2;
/** Set once the start is over and the first tick is next: an error after it is no refusal. */
let running = false;

async function main() {
  const path = process.argv[2];
  if (!path) throw new Error("usage: main.ts <config.json>");
  // Before anything that takes time: left to its default a SIGHUP ends the process, and a supervisor takes that for a
  // clean stop. One that comes before there is an engine is answered once there is.
  let hungUp = false;
  let reread: (() => void) | null = null;
  process.on("SIGHUP", () => (reread ? reread() : (hungUp = true)));
  const c= JSON.parse(readFileSync(path, "utf8")) as FileConfig;
  if (c.mode === "mirror") return runMirror(c);
  if (c.mode !== "poster" && c.mode !== "standby") throw new Error(`mode ${String(c.mode)}: "poster", "standby" or "mirror"`);
  if (c.mode === "standby" && !c.otherKeys?.length) throw new Error("a standby needs the main poster's published keys (otherKeys)");
  for (const gone of ["deadlineSeconds", "handoverQuietBlocks", "standbyWindows"]) {
    if (gone in c) throw new Error(`${gone} is gone: turns from block times decide when each set posts and each post's deadline (SPEC §9)`);
  }
  const keys = readPosterSet(c.posterKeysFile, c.gasKeysFile);
  const tills = new Map((c.tills ?? []).map((s) => [s.address.toLowerCase(), s.share] as const));
  if (tills.size !== (c.tills ?? []).length) throw new Error("a till is listed twice");
  if (c.inbox.bookedPlacesPerTicket !== undefined && !(Number.isSafeInteger(c.inbox.bookedPlacesPerTicket) && c.inbox.bookedPlacesPerTicket > 0)) {
    throw new Error("inbox.bookedPlacesPerTicket: a whole number above 0");
  }
  const schedule: ScheduleConfig = {
    ...DEFAULT_SCHEDULE,
    ...c.schedule,
    feeCeilingWei: c.schedule?.feeCeilingWei ? BigInt(c.schedule.feeCeilingWei) : DEFAULT_SCHEDULE.feeCeilingWei,
  };
  const cfg: EngineConfig = {
    schedule,
    priorityFeeWei: BigInt(c.priorityFeeWei ?? "1000000"),
    gasLimit: BigInt(c.gasLimit ?? "250000"),
    marginSeconds: c.marginSeconds,
    freshnessSeconds: c.freshnessSeconds ?? SEND_DEFAULTS.freshnessSeconds,
    blockSeconds: c.blockSeconds ?? SEND_DEFAULTS.blockSeconds,
    stuckSeconds: c.stuckSeconds ?? SEND_DEFAULTS.stuckSeconds,
    resendSeconds: c.resendSeconds ?? SEND_DEFAULTS.resendSeconds,
    role: c.mode === "standby" ? "standby" : "main",
    otherKeys: c.otherKeys ?? ROLE_DEFAULTS.otherKeys,
    tills,
    spareToTills: c.spareToTills ?? true,
    levels: { ...DEFAULT_LEVELS, ...c.levels },
    highestLevel: c.highestLevel ?? DEFAULT_HIGHEST_LEVEL,
  };
  const chain = new RpcChain(
    // A tick's reads share their blocks for half the freshness window: older, and the tick's sends would be vetoed.
    { chainId: BigInt(c.chainId), stream: c.stream, operators: c.operators, sendUrl: c.sendUrl, sendPrivate: c.sendPrivate === true, ...(c.rpc ? { rpc: c.rpc } : {}), headsHeldMs: cfg.freshnessSeconds * 500 },
    keys,
  );
  const tickSeconds = c.tickSeconds ?? 5;
  const deadlineSeconds = c.tickDeadlineSeconds ?? TICK_DEADLINE_SECONDS;
  // Before anything is asked or opened: a tick, a deadline or a send limit that could make the clock's cancel late.
  // A margin left out is refused by the engine's own start, in its own words.
  if (typeof cfg.marginSeconds === "number") {
    checkTiming({ tickSeconds, deadlineSeconds, sendTimeoutMs: c.rpc?.sendTimeoutMs ?? RPC_DEFAULTS.sendTimeoutMs, marginSeconds: cfg.marginSeconds, blockSeconds: cfg.blockSeconds ?? SEND_DEFAULTS.blockSeconds });
  }
  const now = () => new Date().toISOString();
  // A stop aborts whatever is in flight, at start-up or in a tick. Posts pending are left as they are: a restart
  // inside their margin costs nothing, and the next start's first step cancels what is past it.
  const stop = new AbortController();
  for (const s of ["SIGINT", "SIGTERM"] as const) process.on(s, () => stop.abort(new Stopped(s)));

  // The start-up asks only the send operator, under the same time limits as a tick. With no answer, or with an error
  // of its own (its rate limit, a node behind, anything), it asks again in this process a tick apart, saying which:
  // posts in the journal are better served by a poster that is up the moment the operator is back. Ending the start
  // instead would either leave them without their cancels until a person comes (a refusal), or have the supervisor
  // start it again at once, with no pause, at an operator that may be limiting us.
  const tickMs = tickSeconds * 1000;
  const started = async <T>(what: string, f: () => Promise<T>): Promise<T> => {
    for (;;) {
      try {
        return await f();
      } catch (e) {
        if (!(e instanceof RpcError)) throw e;
        const words = e.message.slice(0, 200);
        const said = e.answered || e.rateLimited ? `the send operator answered: ${words}` : `no answer from the send operator (${words})`;
        console.log(`${now()} start: ${what}: ${said}; asking again`);
        await pause(tickMs, stop.signal);
        if (stop.signal.aborted) throw new Stopped("stop");
      }
    }
  };
  await started("checking the send operator", () => chain.checkSendOperator(stop.signal));
  const store = Store.open(c.dataDir);
  const engine = new Engine(store, chain, cfg);
  const money = new Money(c.dataDir, {
    keyLowWei: c.alarms?.gasKeyLowWei ? BigInt(c.alarms.gasKeyLowWei) : KEY_LOW_POSTS * cfg.gasLimit * schedule.feeCeilingWei,
    daySpendWei: c.alarms?.daySpendWei ? BigInt(c.alarms.daySpendWei) : DAY_SPEND_WEI,
  });
  // A configuration that no longer reads leaves the level where it was: the poster never stops for it.
  reread = () => {
    try {
      const level = (JSON.parse(readFileSync(path, "utf8")) as FileConfig).highestLevel ?? DEFAULT_HIGHEST_LEVEL;
      const was = engine.highestLevel;
      engine.highestLevel = level;
      console.log(`${now()} highestLevel ${was} -> ${level}`);
    } catch (e) {
      console.log(`${now()} highestLevel stays ${engine.highestLevel}: ${(e as Error).message.slice(0, 200)}`);
    }
  };
  if (hungUp) reread();
  await started("reading the gas keys' nonces", () => engine.init(stop.signal));
  const server = createServer(
    inbox(store, { tills: new Set(tills.keys()), openPerMinute: c.inbox.openPerMinute, ...(c.inbox.maxActiveBookings ? { maxActiveBookings: c.inbox.maxActiveBookings } : {}), ...(c.inbox.bookedPlacesPerTicket ? { bookedPlacesPerTicket: c.inbox.bookedPlacesPerTicket } : {}) }),
  );
  // A port another program holds ends the start as a refusal, not as an error no one handles.
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(c.inbox.port, c.inbox.host, () => (server.off("error", reject), resolve()));
  });
  console.log(`${c.mode}: ${keys.poster.length} poster keys, inbox on ${c.inbox.host}:${c.inbox.port}, window ${schedule.windowSeconds} s`);
  running = true;

  let lastState: string | null = null;
  const limits = {
    deadlineMs: deadlineSeconds * 1000,
    settleMs: SETTLE_MS,
    onStuck: () => {
      console.log(`${now()} a cut tick did not end within ${SETTLE_MS} ms: exiting; a restart replays the journal and starts with the clock's cancels`);
      process.exit(1);
    },
  };
  // Every journal write and every accepted entry is a write to disk on this one thread: a slow disk holds up every
  // timer, the deadline's included, so how long the loop was held is measured.
  const held = monitorEventLoopDelay({ resolution: 20 });
  held.enable();
  const [ticks, stretches, offsets, delays] = [new Range(), new Range(), new Range(), new Range()];
  let minute = Date.now();
  // Beside the ticks, never in one: a balance that does not come holds up no post.
  let asking = false;
  let askedAt = 0;
  let heldAt = Date.now();
  const watchMoney = async () => {
    asking = true;
    askedAt = Date.now();
    try {
      const balances = await chain.balances(stop.signal);
      money.take(balances, (heldAt = Date.now()));
    } catch (e) {
      if (stop.signal.aborted) return;
      if (Date.now() - heldAt > 10 * MONEY_MS) console.log(`${now()} gas keys' balances unknown for ${Math.round((Date.now() - heldAt) / 60_000)} min: ${(e as Error).message.slice(0, 200)}`);
    } finally {
      asking = false;
    }
    for (const line of money.alarms(Date.now())) console.log(`${now()} ${line}`);
    if (store.journalBytes > JOURNAL_ALARM_BYTES) console.log(`${now()} journal: ${Math.round(store.journalBytes / 1e6)} MB (alarm past ${JOURNAL_ALARM_BYTES / 1e6}): a restart reads all of it before its first tick, half a minute or more`);
  };
  while (!stop.signal.aborted) {
    if (!asking && Date.now() - askedAt >= MONEY_MS) void watchMoney();
    const run = await runTick((h) => (chain.oneTick(h.signal), engine.tick(h)), stop.signal, limits);
    if (stop.signal.aborted) break;
    const r = run.result;
    if (r) {
      const turn = r.turn ? `turn to ${r.turn.deadline}` : "no turn";
      const quiet = `${r.behind.length ? `, behind at ${r.behind.join(" ")}` : ""}${r.unavailable.length ? `, block not served at ${r.unavailable.join(" ")}` : ""}`;
      const state = `${turn}${r.filler ? ", filler only" : ""}${quiet}`;
      if (state !== lastState) console.log(`${now()} ${state}`);
      lastState = state;
      // As loud as a tick that fails, on every tick they hold, never once for a run of them.
      for (const line of alarms(r)) console.log(`${now()} ${line}`);
      if (r.stretch.ms > limits.deadlineMs / 2) {
        console.log(`${now()} slow: ${r.stretch.ms} ms without a look at the clock's cancels, ending in ${r.stretch.step} (a tick is cut at ${limits.deadlineMs} ms)`);
      }
      const moved = r.posted.length + r.resigned.length + r.raised.length + r.cancelled.length + r.dead.length + r.requeued.length + r.retired.length;
      if (r.finalised || moved || r.skipped.length || r.unsimulated) {
        console.log(
          `${now()} posted ${r.posted.length} again ${r.resigned.length} raised ${r.raised.length} final ${r.finalised} cancelled ${r.cancelled.length} dead ${r.dead.length} apart ${r.requeued.length} retired ${r.retired.length} skipped ${r.skipped.length} unsimulated ${r.unsimulated}${r.vetoed ? " (clock off the chain: nothing sent)" : ""} waiting ${store.queued().length}`,
        );
      }
      stretches.add(Math.round(r.stretch.ms));
      if (r.clockOffset !== null) offsets.add(r.clockOffset);
    } else {
      if (run.error instanceof TickCut) {
        console.log(`${now()} tick cut after ${Math.round(run.ms)} ms: ${run.error.message.slice(0, 200)}; nothing written or sent since, the next tick starts with the clock's cancels`);
      } else {
        console.log(`${now()} tick failed: ${(run.error as Error).message.slice(0, 200)}`);
      }
      // What it found before it ended is alarmed as a whole tick's is: a hung operator can end every tick early.
      if (run.error instanceof TickCut || run.error instanceof TickFailed) for (const line of alarms(run.error.report)) console.log(`${now()} ${line}`);
    }
    // A cancel is journaled before it is sent, so a store that takes no more writes would leave a post to be mined past
    // its deadline, its bytes public. The inbox's write can be the one that failed, in a tick that writes nothing.
    if (store.broken) {
      console.log(`${now()} ${store.broken.message}: exiting; a restart replays the journal and starts with the clock's cancels`);
      process.exit(1);
    }
    if (run.ms > 2 * tickMs) console.log(`${now()} slow: a tick took ${Math.round(run.ms)} ms, over twice the ${tickMs} ms between ticks: every key's upkeep comes at under half its rate`);
    const delay = Math.round(held.max / 1e6);
    held.reset();
    if (delay > LOOP_DELAY_ALARM_MS) console.log(`${now()} slow: the program's one thread was held for ${delay} ms (alarm past ${LOOP_DELAY_ALARM_MS} ms): every timer waited, the tick's deadline too; check the disk`);
    ticks.add(Math.round(run.ms));
    delays.add(delay);
    if (Date.now() - minute >= 60_000) {
      minute = Date.now();
      console.log(`${now()} last minute: tick ${ticks.take()} ms, longest without a look ${stretches.take()} ms, clock less chain ${offsets.take()} s, thread held ${delays.take()} ms`);
    }
    // A cut tick is followed at once: its reads were not answering, and the clock's cancels come first in the next.
    if (!run.cut) await pause(tickMs - run.ms, stop.signal);
  }
  held.disable();
  server.close();
  store.close();
  console.log(`${now()} stopped`);
  // Sockets kept open to the operators must not hold a stopped poster up.
  process.exit(0);
}

async function runMirror(c: FileConfig): Promise<void> {
  if (!c.bee) throw new Error("a mirror needs bee: { url, batchId }");
  const final = finalStream({ chainId: BigInt(c.chainId), stream: c.stream, operators: c.operators, ...(c.rpc ? { rpc: c.rpc } : {}) });
  const mirror = Mirror.open(c.dataDir, final, new HttpSwarm(c.bee.url, c.bee.batchId), {
    maxPerTick: c.mirror?.maxPerTick ?? 50,
  });
  console.log(`mirror: from batch ${mirror.mirrored.count}`);
  running = true;
  // A stop ends the wait between ticks at once, and a tick in flight is given the time a cut tick gets before the
  // program exits: the mirror sends nothing, and what it has stored is found again at its next start.
  const stop = new AbortController();
  for (const s of ["SIGINT", "SIGTERM"] as const) process.on(s, () => stop.abort(new Stopped(s)));
  const tickMs = (c.tickSeconds ?? 30) * 1000;
  let lastWait: number | null = null;
  while (!stop.signal.aborted) {
    const t = Date.now();
    const tick = (async () => {
      try {
        const r = await mirror.tick();
        if (r.stored || r.paged) console.log(`${new Date().toISOString()} stored ${r.stored}, mirrored ${r.count} of ${r.head}; pages ${r.paged}, next ${r.page}`);
        if (r.waitingFor !== lastWait && r.waitingFor !== null) console.log(`${new Date().toISOString()} waiting for the payload of batch ${r.waitingFor}`);
        lastWait = r.waitingFor;
        const alarm = noReadAlarm(r);
        if (alarm) console.log(`${new Date().toISOString()} ${alarm}`);
      } catch (e) {
        console.log(`${new Date().toISOString()} mirror tick failed: ${(e as Error).message.slice(0, 200)}`);
      }
    })();
    const stopped = new Promise<void>((r) => stop.signal.addEventListener("abort", () => r(), { once: true }));
    await Promise.race([tick, stopped]);
    if (stop.signal.aborted) {
      await Promise.race([tick, new Promise((r) => setTimeout(r, SETTLE_MS))]);
      break;
    }
    await pause(tickMs - (Date.now() - t), stop.signal);
  }
  console.log(`${new Date().toISOString()} stopped`);
  process.exit(0);
}

main().catch((e) => {
  // Stopped while starting: nothing was running yet.
  if (e instanceof Stopped) process.exit(0);
  // Before the first tick nothing an operator says ends the program (`started` asks again): what does is a refusal.
  const refused = !running;
  console.error(`${refused ? "refused to start: " : ""}${(e as Error).message}`);
  process.exit(refused ? REFUSED_EXIT : 1);
});
