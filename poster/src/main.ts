// The poster program: node --import tsx src/main.ts <config.json>. Logs counts only, never an entry or an address.

import { readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { RpcChain, type ChainConfig } from "./chain.ts";
import { Engine, type EngineConfig } from "./engine.ts";
import { inbox } from "./inbox.ts";
import { DEFAULT_SCHEDULE, type ScheduleConfig } from "./schedule.ts";
import { Store } from "./store.ts";

type Hex = `0x${string}`;

interface FileConfig {
  mode: "poster";
  chainId: string;
  stream: Hex;
  operators: ChainConfig["operators"];
  sendUrl?: string;
  /** JSON array of private keys, readable by the owner only. */
  keysFile: string;
  /** JSON array of till tokens, readable by the owner only. */
  tillTokensFile: string;
  dataDir: string;
  inbox: { host: string; port: number; openPerMinute: number };
  schedule?: Partial<Omit<ScheduleConfig, "feeCeilingWei">> & { feeCeilingWei?: string };
  priorityFeeWei?: string;
  gasLimit?: string;
  landTimeoutSeconds?: number;
  resendSeconds?: number;
  tickSeconds?: number;
}

function ownerOnly(path: string): string {
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) throw new Error(`${path} is readable by others (mode ${mode.toString(8)}): chmod 600`);
  return readFileSync(path, "utf8");
}

async function main() {
  const path = process.argv[2];
  if (!path) throw new Error("usage: main.ts <config.json>");
  const c = JSON.parse(readFileSync(path, "utf8")) as FileConfig;
  if (c.mode !== "poster") throw new Error(`mode ${String(c.mode)}: only "poster" so far`);
  const keys = JSON.parse(ownerOnly(c.keysFile)) as Hex[];
  const tokens = JSON.parse(ownerOnly(c.tillTokensFile)) as string[];
  const schedule: ScheduleConfig = {
    ...DEFAULT_SCHEDULE,
    ...c.schedule,
    feeCeilingWei: c.schedule?.feeCeilingWei ? BigInt(c.schedule.feeCeilingWei) : DEFAULT_SCHEDULE.feeCeilingWei,
  };
  const cfg: EngineConfig = {
    schedule,
    priorityFeeWei: BigInt(c.priorityFeeWei ?? "1000000"),
    gasLimit: BigInt(c.gasLimit ?? "250000"),
    landTimeoutSeconds: c.landTimeoutSeconds ?? 300,
    resendSeconds: c.resendSeconds ?? 30,
  };
  const store = Store.open(c.dataDir);
  const chain = new RpcChain({ chainId: BigInt(c.chainId), stream: c.stream, operators: c.operators, ...(c.sendUrl ? { sendUrl: c.sendUrl } : {}) }, keys);
  const engine = new Engine(store, chain, cfg);
  await engine.init();
  const server = createServer(inbox(store, { tillTokens: tokens, openPerMinute: c.inbox.openPerMinute }));
  await new Promise<void>((r) => server.listen(c.inbox.port, c.inbox.host, r));
  console.log(`poster: ${keys.length} keys, inbox on ${c.inbox.host}:${c.inbox.port}, window ${schedule.windowSeconds} s`);

  let running = true;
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
      if (r.finalised || r.posted.length || r.cancelled.length || r.requeued.length || r.skipped.length) {
        console.log(
          `${new Date().toISOString()} posted ${r.posted.length} final ${r.finalised} cancelled ${r.cancelled.length} requeued ${r.requeued.length} skipped ${r.skipped.length} waiting ${store.queued().length}`,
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

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
