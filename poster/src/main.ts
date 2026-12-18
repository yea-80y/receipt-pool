// The poster program: node --import tsx src/main.ts <config.json>. Logs counts only, never an entry or an address.

import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { RpcChain, finalStream, type ChainConfig, type RpcLimits } from "./chain.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, alarms, type EngineConfig } from "./engine.ts";
import { inbox } from "./inbox.ts";
import { readPosterSet } from "./keys.ts";
import { HttpSwarm, Mirror } from "./mirror.ts";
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
  inbox: { host: string; port: number; openPerMinute: number; maxActiveBookings?: number };
  schedule?: Partial<Omit<ScheduleConfig, "feeCeilingWei">> & { feeCeilingWei?: string };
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
}

async function main() {
  const path = process.argv[2];
  if (!path) throw new Error("usage: main.ts <config.json>");
  const c = JSON.parse(readFileSync(path, "utf8")) as FileConfig;
  if (c.mode === "mirror") return runMirror(c);
  if (c.mode !== "poster" && c.mode !== "standby") throw new Error(`mode ${String(c.mode)}: "poster", "standby" or "mirror"`);
  if (c.mode === "standby" && !c.otherKeys?.length) throw new Error("a standby needs the main poster's published keys (otherKeys)");
  for (const gone of ["deadlineSeconds", "handoverQuietBlocks", "standbyWindows"]) {
    if (gone in c) throw new Error(`${gone} is gone: turns from block times decide when each set posts and each post's deadline (SPEC §9)`);
  }
  const keys = readPosterSet(c.posterKeysFile, c.gasKeysFile);
  const tills = new Map((c.tills ?? []).map((s) => [s.address.toLowerCase(), s.share] as const));
  if (tills.size !== (c.tills ?? []).length) throw new Error("a till is listed twice");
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
  };
  const chain = new RpcChain(
    { chainId: BigInt(c.chainId), stream: c.stream, operators: c.operators, sendUrl: c.sendUrl, sendPrivate: c.sendPrivate === true, ...(c.rpc ? { rpc: c.rpc } : {}) },
    keys,
  );
  await chain.checkSendOperator();
  const store = Store.open(c.dataDir);
  const engine = new Engine(store, chain, cfg);
  await engine.init();
  const server = createServer(
    inbox(store, { tills: new Set(tills.keys()), openPerMinute: c.inbox.openPerMinute, ...(c.inbox.maxActiveBookings ? { maxActiveBookings: c.inbox.maxActiveBookings } : {}) }),
  );
  await new Promise<void>((r) => server.listen(c.inbox.port, c.inbox.host, r));
  console.log(`${c.mode}: ${keys.poster.length} poster keys, inbox on ${c.inbox.host}:${c.inbox.port}, window ${schedule.windowSeconds} s`);

  let running = true;
  let lastState: string | null = null;
  const stop = () => {
    running = false;
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  const tickMs = (c.tickSeconds ?? 5) * 1000;
  while (running) {
    const t = Date.now();
    try {
      const r = await engine.tick();
      const turn = r.turn ? `turn to ${r.turn.deadline}` : "no turn";
      const state = `${turn}${r.filler ? ", filler only" : ""}${r.behind.length ? `, behind at ${r.behind.join(" ")}` : ""}`;
      if (state !== lastState) console.log(`${new Date().toISOString()} ${state}`);
      lastState = state;
      // As loud as a tick that fails, on every tick they hold, never once for a run of them.
      for (const line of alarms(r)) console.log(`${new Date().toISOString()} ${line}`);
      const moved = r.posted.length + r.resigned.length + r.raised.length + r.cancelled.length + r.dead.length + r.requeued.length + r.retired.length;
      if (r.finalised || moved || r.skipped.length || r.unsimulated) {
        console.log(
          `${new Date().toISOString()} posted ${r.posted.length} again ${r.resigned.length} raised ${r.raised.length} final ${r.finalised} cancelled ${r.cancelled.length} dead ${r.dead.length} apart ${r.requeued.length} retired ${r.retired.length} skipped ${r.skipped.length} unsimulated ${r.unsimulated}${r.vetoed ? " (clock off the chain: nothing sent)" : ""} waiting ${store.queued().length}`,
        );
      }
    } catch (e) {
      console.log(`${new Date().toISOString()} tick failed: ${(e as Error).message.slice(0, 200)}`);
    }
    const wait = tickMs - (Date.now() - t);
    if (wait > 0 && running) await new Promise((r) => setTimeout(r, wait));
  }
  server.close();
  store.close();
}

async function runMirror(c: FileConfig): Promise<void> {
  if (!c.bee) throw new Error("a mirror needs bee: { url, batchId }");
  const final = finalStream({ chainId: BigInt(c.chainId), stream: c.stream, operators: c.operators, ...(c.rpc ? { rpc: c.rpc } : {}) });
  const mirror = Mirror.open(c.dataDir, final, new HttpSwarm(c.bee.url, c.bee.batchId), {
    maxPerTick: c.mirror?.maxPerTick ?? 50,
  });
  console.log(`mirror: from batch ${mirror.mirrored.count}`);
  let running = true;
  const stop = () => {
    running = false;
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  const tickMs = (c.tickSeconds ?? 30) * 1000;
  let lastWait: number | null = null;
  while (running) {
    const t = Date.now();
    try {
      const r = await mirror.tick();
      if (r.stored || r.paged) console.log(`${new Date().toISOString()} stored ${r.stored}, mirrored ${r.count} of ${r.head}; pages ${r.paged}, next ${r.page}`);
      if (r.waitingFor !== lastWait && r.waitingFor !== null) console.log(`${new Date().toISOString()} waiting for the payload of batch ${r.waitingFor}`);
      lastWait = r.waitingFor;
    } catch (e) {
      console.log(`${new Date().toISOString()} mirror tick failed: ${(e as Error).message.slice(0, 200)}`);
    }
    const wait = tickMs - (Date.now() - t);
    if (wait > 0 && running) await new Promise((r) => setTimeout(r, wait));
  }
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
