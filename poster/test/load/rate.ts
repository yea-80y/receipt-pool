// How many batches a second a poster really sends, on a local chain with Base's shape: a block every 2 s, the safe block
// and the finalised one minutes behind, two reading operators and a sending one, each behind a delay and a limit of
// calls a second, and a backlog of batches not yet final. The poster is the real one (RpcChain, Engine, runTick, the
// journal on disk) under a booking larger than its keys can carry, so the keys, the reads and the limits decide.
// A measurement, not a test: it prints one JSON line. Development only: every key is made here and used once.
//
//   node --import tsx test/load/rate.ts '{"keys":8,"seconds":120}'
//
// Needs anvil and a forge build. Settings and their defaults: `DEFAULTS` below.

import { mkdtempSync, statSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { privateKeyToAccount } from "viem/accounts";
import { chunkAddress, toHex, type Bytes } from "../../../src/index.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, postCalldata, startAnvil } from "../../../scripts/lib/anvil.ts";
import { RpcChain } from "../../src/chain.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, TickCut, TickFailed, type EngineConfig, type TickReport } from "../../src/engine.ts";
import { TICK_DEADLINE_SECONDS, pause, runTick } from "../../src/loop.ts";
import { DEFAULT_SCHEDULE } from "../../src/schedule.ts";
import { Store } from "../../src/store.ts";
import { TILL, TILLS } from "../fake-chain.ts";

type Hex = `0x${string}`;
type Msg = { jsonrpc: string; id: number; method: string; params: unknown[] };

const DEFAULTS = {
  keys: 8,
  /** How long the poster runs, in s, after its first tick. */
  seconds: 120,
  /** How far behind the latest block's time the safe and finalised ones are, in s. */
  safeLag: 85,
  finalLag: 1200,
  /** Blocks the first reading operator is behind the second. */
  latestLag: 0,
  /** An operator's answer time, in ms. */
  delayMs: 60,
  /** Calls a second an operator serves before it refuses with HTTP 429 (0: no limit). */
  serverLimit: 25,
  /** The poster's own pace, in calls a second to one operator, and the calls it puts in one request. */
  callsPerSecond: 10,
  callsPerBatch: 10,
  /** Batches of the other set, not yet final, on the chain before the poster starts. */
  backlog: 600,
  tickSeconds: 5,
  perSecond: 4,
  /** Entries handed in each second while it runs. */
  entriesPerSecond: 0,
};
const given = JSON.parse(process.argv[2] ?? "{}") as Partial<typeof DEFAULTS>;
for (const k of Object.keys(given)) if (!(k in DEFAULTS)) throw new Error(`no such setting: ${k}`);
const S = { ...DEFAULTS, ...given };

const BLOCK = 2;
const L = 600;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const hexQ = (n: bigint | number) => `0x${BigInt(n).toString(16)}`;
const quantile = (xs: number[], q: number) => (xs.length ? [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(xs.length * q))]! : 0);

const a = await startAnvil();
const servers: { close: () => void }[] = [];
try {
  await installContracts(a);

  // The past, before anything runs: the backlog in the hour's last window but one, then empty blocks up to where the
  // safe block is inside the window the poster starts in.
  const W = (Math.floor(Date.now() / 1000 / L) + 6) * L;
  const other = new Uint8Array(randomBytes(20));
  await a.fund(other);
  const from = W - finalSpan();
  await a.rpc("evm_setAutomine", [false]);
  await a.rpc("evm_setNextBlockTimestamp", [W - S.finalLag - 60]);
  await a.rpc("evm_mine", []);
  const PER_BLOCK = 10;
  const blocks = Math.ceil(S.backlog / PER_BLOCK);
  const backlog: Uint8Array[] = [];
  for (let b = 0; b < blocks; b++) {
    for (let i = 0; i < PER_BLOCK && backlog.length < S.backlog; i++) {
      const payload = new Uint8Array(randomBytes(4000));
      backlog.push(payload);
      await a.submit(other, TEST_POOL, postCalldata(payload), 400_000n);
    }
    await a.rpc("evm_setNextBlockTimestamp", [from + b * BLOCK]);
    await a.rpc("evm_mine", []);
  }
  const startAt = W + S.safeLag + 6;
  for (let t = W; t < startAt; t += BLOCK) {
    await a.rpc("evm_setNextBlockTimestamp", [t]);
    await a.rpc("evm_mine", []);
  }

  function finalSpan(): number {
    return Math.min(S.finalLag - 60, Math.ceil(S.backlog / 10) * BLOCK + 20);
  }

  // From here the chain's clock and the machine's go together, a fixed distance apart.
  const zero = Date.now();
  const clock = () => startAt * 1000 + (Date.now() - zero);
  const times: { number: bigint; time: number }[] = [];
  const top = BigInt(await a.rpc("eth_blockNumber"));
  for (let n = 0n; n <= top; n++) times.push({ number: n, time: Number((await a.rpc("eth_getBlockByNumber", [hexQ(n), false])).timestamp) });
  let mining = true;
  const miner = (async () => {
    for (let next = startAt; mining; next += BLOCK) {
      await sleep(Math.max(0, next * 1000 - clock()));
      if (!mining) return;
      await a.rpc("evm_setNextBlockTimestamp", [next]);
      await a.rpc("evm_mine", []);
      times.push({ number: times[times.length - 1]!.number + 1n, time: next });
    }
  })();
  const blockBehind = (lag: number): bigint => {
    const t = times[times.length - 1]!.time - lag;
    let i = times.length - 1;
    while (i > 0 && times[i]!.time > t) i--;
    return times[i]!.number;
  };

  // An operator: a delay, a limit, and its own view of the heads.
  const operator = async (behind: number) => {
    const seen = { calls: 0, requests: 0, refused: 0, methods: new Map<string, number>() };
    let recent: { at: number; n: number }[] = [];
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", async () => {
        try {
          const parsed = JSON.parse(body) as Msg | Msg[];
          const list = Array.isArray(parsed) ? parsed : [parsed];
          const now = performance.now();
          recent = recent.filter((x) => x.at > now - 1000);
          const used = recent.reduce((s, x) => s + x.n, 0);
          seen.requests++;
          seen.calls += list.length;
          for (const m of list) seen.methods.set(m.method, (seen.methods.get(m.method) ?? 0) + 1);
          await sleep(S.delayMs);
          if (S.serverLimit > 0 && used + list.length > S.serverLimit) {
            seen.refused++;
            res.writeHead(429).end("too many requests");
            return;
          }
          recent.push({ at: now, n: list.length });
          for (const m of list) {
            if (m.method !== "eth_getBlockByNumber") continue;
            const tag = m.params[0];
            const at = tag === "safe" ? blockBehind(S.safeLag) : tag === "finalized" ? blockBehind(S.finalLag) : tag === "latest" && behind > 0 ? times[times.length - 1]!.number - BigInt(behind) : null;
            if (at !== null) m.params = [hexQ(at), ...m.params.slice(1)];
          }
          const got = await (await fetch(a.url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(parsed) })).text();
          res.writeHead(200, { "content-type": "application/json" }).end(got);
        } catch (e) {
          res.writeHead(500).end(String(e));
        }
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    servers.push(server);
    return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen };
  };
  const [opA, opB, sender] = [await operator(S.latestLag), await operator(0), await operator(0)];

  const secret = () => toHex(new Uint8Array(randomBytes(32))) as Hex;
  const set = { poster: Array.from({ length: S.keys }, secret), gas: Array.from({ length: S.keys }, secret) };
  for (const g of set.gas) await a.rpc("anvil_setBalance", [privateKeyToAccount(g).address, "0x56bc75e2d63100000"]);
  const chain = new RpcChain(
    {
      chainId: TEST_CHAIN_ID,
      stream: toHex(TEST_POOL) as Hex,
      operators: [
        { name: "a", url: opA.url },
        { name: "b", url: opB.url },
      ],
      sendUrl: sender.url,
      rpc: { callsPerSecond: S.callsPerSecond, callsPerBatch: S.callsPerBatch },
    },
    set,
  );
  // The backlog's bytes are taken as read already: reading them is another measurement.
  const cache = (chain as unknown as { cache: Map<string, Bytes> }).cache;
  for (const p of backlog) cache.set(toHex(chunkAddress(p)), p as Bytes);

  const dir = mkdtempSync(join(tmpdir(), "rp-rate-"));
  const store = Store.open(dir);
  const cfg: EngineConfig = {
    schedule: { ...DEFAULT_SCHEDULE, feeCeilingWei: 10n ** 18n, perSecond: S.perSecond },
    priorityFeeWei: 1_000_000n,
    gasLimit: 400_000n,
    ...SEND_DEFAULTS,
    marginSeconds: 30,
    ...ROLE_DEFAULTS,
    tills: TILLS,
    otherKeys: [toHex(other) as Hex],
  };
  const engine = new Engine(store, chain, cfg, clock);
  await engine.init();
  store.addBooking({ id: `${TILL}-load`, start: W, supply: 6_000_000, count: 1_000_000, till: TILL }, clock());

  const stop = new AbortController();
  const ticks: { ms: number; cpu: number; posted: number; reads: number; sends: number }[] = [];
  const sum = { posted: 0, cut: 0, failed: 0, filler: 0, skipped: 0, cancelled: 0, raised: 0, stretch: 0, noTurn: 0 };
  const why = new Map<string, number>();
  /** Per key, the tick its last post went out in; and how many ticks later it took the next. */
  const lastPost = new Map<number, number>();
  const gaps: number[] = [];
  const oneTick = async (count: boolean, n: number) => {
    const [ca, cs, cpu] = [Math.max(opA.seen.calls, opB.seen.calls), sender.seen.calls, process.cpuUsage()];
    const before = store.batches.size;
    const run = await runTick(({ signal, onLook }) => (chain.oneTick(signal), engine.tick({ signal, onLook })), stop.signal, {
      deadlineMs: TICK_DEADLINE_SECONDS * 1000,
      settleMs: 2000,
      onStuck: () => process.exit(3),
    });
    if (!count) return run.ms;
    const r: TickReport | undefined = run.result ?? (run.error instanceof TickCut || run.error instanceof TickFailed ? run.error.report : undefined);
    if (run.cut) sum.cut++;
    if (run.error) why.set(String((run.error as Error).message).slice(0, 90), (why.get(String((run.error as Error).message).slice(0, 90)) ?? 0) + 1);
    if (r) {
      sum.posted += r.posted.length;
      sum.failed += r.failed.length;
      sum.filler += r.filler ? 1 : 0;
      sum.skipped += r.skipped.length;
      sum.cancelled += r.cancelled.length;
      sum.raised += r.raised.length;
      sum.noTurn += r.turn === null ? 1 : 0;
      sum.stretch = Math.max(sum.stretch, Math.round(r.stretch.ms));
      for (const f of r.failed) {
        const k = f.replace(/0x[0-9a-f]+/g, "#").slice(0, 90);
        why.set(k, (why.get(k) ?? 0) + 1);
      }
    }
    for (const b of [...store.batches.values()].slice(before)) {
      const last = lastPost.get(b.key);
      if (last !== undefined) gaps.push(n - last);
      lastPost.set(b.key, n);
    }
    const used = process.cpuUsage(cpu);
    ticks.push({ ms: run.ms, cpu: (used.user + used.system) / 1000, posted: r?.posted.length ?? 0, reads: Math.max(opA.seen.calls, opB.seen.calls) - ca, sends: sender.seen.calls - cs });
    return run.ms;
  };

  const feed = setInterval(() => {
    for (let i = 0; i < S.entriesPerSecond; i++) store.add(new Uint8Array(randomBytes(160)), TILL, clock());
  }, 1000);
  const t0 = performance.now();
  for (let n = 0; performance.now() - t0 < S.seconds * 1000; n++) {
    // The first tick takes the whole backlog in, once in a poster's life: not counted.
    const ms = await oneTick(n > 0, n);
    await pause(S.tickSeconds * 1000 - ms, stop.signal);
  }
  const ran = (performance.now() - t0) / 1000;
  clearInterval(feed);
  mining = false;
  await miner;
  const landed = [...store.batches.values()].filter((b) => b.public).length;
  const m = process.memoryUsage();
  const top5 = (x: Map<string, number>) => Object.fromEntries([...x].sort((p, q) => q[1] - p[1]).slice(0, 6));
  console.log(
    JSON.stringify({
      settings: given,
      ran: Math.round(ran),
      ...sum,
      landed,
      perSecond: +(sum.posted / ran).toFixed(3),
      perKey: +(sum.posted / ran / S.keys).toFixed(3),
      ticks: ticks.length,
      tickMs: [0.5, 0.9, 1].map((q) => Math.round(quantile(ticks.map((t) => t.ms), q))),
      cpuMs: [0.5, 0.9, 1].map((q) => Math.round(quantile(ticks.map((t) => t.cpu), q))),
      readsPerTick: [0.5, 0.9, 1].map((q) => quantile(ticks.map((t) => t.reads), q)),
      sendsPerTick: [0.5, 1].map((q) => quantile(ticks.map((t) => t.sends), q)),
      ticksToNextPost: [0.5, 0.9, 1].map((q) => quantile(gaps, q)),
      refused429: [opA.seen.refused, opB.seen.refused, sender.seen.refused],
      methods: top5(opB.seen.methods),
      why: top5(why),
      rssMB: Math.round(m.rss / 1e6),
      journalMB: +(statSync(join(dir, "journal")).size / 1e6).toFixed(1),
    }),
  );
  store.close();
} finally {
  for (const s of servers) s.close();
  a.stop();
}
process.exit(0);
