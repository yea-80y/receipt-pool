// A rush from start to finish: both poster sets, the real engine and journal, on the fake chain with a clock of its
// own, so hours pass in a minute or two. A block every 2 s, the safe and finalised blocks as far behind as Base's, a
// tick every 5 s. It says how long the entries wait, what the levels do, and what a tick costs the processor; how
// many batches a real operator lets through is rate.ts's question. A measurement, not a test: it prints one JSON line.
//
//   node --import tsx test/load/rush.ts '{"tickets":10000}'
//
// Settings and their defaults: `DEFAULTS` below.

import { mkdtempSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { toHex } from "../../../src/index.ts";
import { Engine, SEND_DEFAULTS, payloadIds, type EngineConfig } from "../../src/engine.ts";
import { DEFAULT_SCHEDULE, BOOKED_PLACES_PER_TICKET, makeBooking } from "../../src/schedule.ts";
import { Store, entryId } from "../../src/store.ts";
import { FakeChain, TILL, TILLS } from "../fake-chain.ts";

const DEFAULTS = {
  keys: 8,
  /** Tickets sold one at a time (two entries each), evenly over `over` s from `at` s into the second window. */
  tickets: 10_000,
  at: 200,
  over: 300,
  /** Whether the on-sale was booked, to start at the second window. */
  booked: false,
  /** Tickets a minute that go on selling after it. */
  steady: 0,
  highest: 3,
  /** Simulated minutes to run. */
  minutes: 90,
  safeLag: 85,
  finalLag: 1200,
  /** The main dies this many minutes in, and comes back, its process started again, after `down` more (0: never). */
  dies: 0,
  down: 0,
  /** Finality stops this many minutes in, for `stall` minutes (0: never). */
  stalls: 0,
  stall: 60,
};
const given = JSON.parse(process.argv[2] ?? "{}") as Partial<typeof DEFAULTS>;
for (const k of Object.keys(given)) if (!(k in DEFAULTS)) throw new Error(`no such setting: ${k}`);
const S = { ...DEFAULTS, ...given };

const W = 600;
const START = 1000 * W;
const clock = { t: START * 1000 + 1000 };
const chain = new FakeChain(2 * S.keys, () => clock.t);
const ports = { main: chain.view(0, S.keys), standby: chain.view(S.keys, S.keys) };
type Side = "main" | "standby";
const cfg = (role: Side): EngineConfig => ({
  schedule: DEFAULT_SCHEDULE,
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  ...SEND_DEFAULTS,
  marginSeconds: 30,
  tills: TILLS,
  highestLevel: S.highest,
  role,
  otherKeys: ports[role === "main" ? "standby" : "main"].addresses,
});
const dirs = { main: mkdtempSync(join(tmpdir(), "rp-rush-")), standby: mkdtempSync(join(tmpdir(), "rp-rush-")) };
const open = async (role: Side) => {
  const store = Store.open(dirs[role]);
  const engine = new Engine(store, ports[role], cfg(role), () => clock.t);
  await engine.init();
  return { store, engine };
};
const sets = { main: await open("main"), standby: await open("standby") };
const sale = START + W;
if (S.booked) {
  const b = makeBooking(sale - 3600, sale, S.tickets, TILL, "sale", BOOKED_PLACES_PER_TICKET);
  if (typeof b === "string") throw new Error(b);
  for (const s of Object.values(sets)) s.store.addBooking(b, clock.t);
}

/** Per entry, when it was handed in; and how long until a block held it. */
const handed = new Map<string, number>();
const waits: number[] = [];
let lastRush = 0;
let sold = 0;
let steady = 0;
let mainUp = true;
/** What the main missed while it was down: a till sends it again until it answers. */
const missed: Uint8Array[] = [];
const sell = () => {
  for (let k = 0; k < 2; k++) {
    const e = new Uint8Array(randomBytes(160));
    handed.set(entryId(e), clock.t);
    if (mainUp) sets.main.store.add(e, TILL, clock.t);
    else missed.push(e);
    sets.standby.store.add(e, TILL, clock.t);
  }
};
let read = 0;
const levels: [number, Side, number, number][] = [];
const cpu: number[] = [];
const rushEnd = (sale + S.at + S.over) * 1000;
const began = performance.now();
const end = clock.t + S.minutes * 60_000;
for (let n = 0; clock.t < end; n++) {
  const min = (clock.t / 1000 - START) / 60;
  const due = Math.min(S.tickets, Math.max(0, Math.floor(((clock.t / 1000 - sale - S.at) / S.over) * S.tickets)));
  for (; sold < due; sold++) sell();
  if (clock.t > rushEnd) for (const want = Math.floor(((clock.t - rushEnd) / 60_000) * S.steady); steady < want; steady++) sell();
  if (S.dies && mainUp && min >= S.dies && min < S.dies + S.down) {
    mainUp = false;
    sets.main.store.close();
  }
  if (!mainUp && min >= S.dies + S.down) {
    mainUp = true;
    sets.main = await open("main");
    for (const e of missed.splice(0)) sets.main.store.add(e, TILL, clock.t);
  }
  for (const side of ["main", "standby"] as const) {
    if (side === "main" && !mainUp) continue;
    const c = process.cpuUsage();
    const r = await sets[side].engine.tick();
    const used = process.cpuUsage(c);
    cpu.push((used.user + used.system) / 1000);
    if (r.levelWas !== null) levels.push([+min.toFixed(1), side, r.levelWas, r.level]);
    if (r.short) levels.push([+min.toFixed(1), side, -r.short.posted, r.short.of]);
  }
  for (let k = 0; k < 2; k++) {
    clock.t += 2000;
    chain.mine();
  }
  clock.t += 1000;
  const head = BigInt(Math.floor(clock.t / 1000));
  const safe = chain.blockAtOrBefore(head - BigInt(S.safeLag));
  if (safe > chain.safeBlock) chain.makeSafe(safe);
  const stalled = S.stalls > 0 && min >= S.stalls && min < S.stalls + S.stall;
  const fin = chain.blockAtOrBefore(head - BigInt(S.finalLag));
  if (!stalled && fin > chain.finalBlock) chain.finaliseAt(fin);
  for (; read < chain.landed.length; read++) {
    for (const id of payloadIds(chain.landed[read]!.payload)) {
      const at = handed.get(id);
      if (at === undefined) continue;
      waits.push((Number(chain.landed[read]!.time) * 1000 - at) / 60_000);
      if (at <= rushEnd) lastRush = Math.max(lastRush, Number(chain.landed[read]!.time) - sale - S.at);
      handed.delete(id);
    }
  }
}
const q = (xs: number[], p: number) => (xs.length ? xs.sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(xs.length * p))]! : 0);
const main = new Set<string>(ports.main.addresses);
const shared = new Map<bigint, Set<boolean>>();
const perWindow = new Map<number, number>();
for (const b of chain.landed) {
  const w = b.time / BigInt(W);
  shared.set(w, (shared.get(w) ?? new Set()).add(main.has(toHex(b.poster))));
  perWindow.set(Number(w) - 1000, (perWindow.get(Number(w) - 1000) ?? 0) + 1);
}
console.log(
  JSON.stringify({
    settings: given,
    realSeconds: Math.round((performance.now() - began) / 1000),
    notLanded: handed.size,
    /** Minutes from the rush's first sale to its last entry in a block. */
    clearedAfterMin: +(lastRush / 60).toFixed(1),
    waitMin: [0.5, 0.9, 1].map((p) => +q(waits, p).toFixed(1)),
    batches: chain.landed.length,
    /** [minute, set, from, to]; a from below 0: that many of `to` batches of the window before went out. */
    levels,
    batchesByWindow: [...perWindow.values()].join(" "),
    windowsOfBothSets: [...shared.values()].filter((s) => s.size > 1).length,
    refused: chain.refused.length,
    tickCpuMs: [0.5, 0.9, 1].map((p) => Math.round(q(cpu, p))),
    journalMB: +(sets.standby.store.journalBytes / 1e6).toFixed(0),
    rssMB: Math.round(process.memoryUsage().rss / 1e6),
  }),
);
process.exit(0);
