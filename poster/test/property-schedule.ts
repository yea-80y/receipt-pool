// The sending rules and the turns as a seeded property: a main poster set and a standby set (several keys each) on
// one chain, under random schedules of lost broadcasts, stuck posts (a stuck main among them), a killed main, raised
// base fees, reorgs of the unsafe head, stale views, late landings, restarts, front-running third parties,
// simulations with no answer and strangers posting copies of entries and of whole payloads. Tills hand every entry to
// both sets. Judged from chain facts only, never an engine's state:
//   - within one set, no two DIFFERENT payloads the operator was ever shown share a place, unless the first was dead
//     when the second was first shown (every deadline it was shown with before the safe block's time, its root not
//     among its key's batches as of that block) and one of its places had landed in another batch of either poster
//     set as of that block;
//   - no postFor of either set is ever mined refused, but for three kinds counted apart: a front-run copy's BadSeq, a
//     killed main's post expiring unattended, and a post a reorg put back in the pool past its cancel point;
//   - no window holds a batch of each set;
//   - no entry twice in the batches of one set (nor, as the turns also give, in the batches of the two);
//   - no Post lands a place a batch of either set already carried, safe, when the operator first saw that Post;
//   - after a calm spell every entry is final in a batch of one of the sets (none buried by a stranger's batch), and
//     both queues are empty.
// A control swaps one rule for the one the decisions rejected; each must fail the oracle (property.test.ts).
// The runner lives here, out of the test glob, so one seed can be run again with a trace (`trace` below).

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildBatch, toHex, type Bytes } from "../../src/index.ts";
import type { PostersSync } from "../../src/chain/index.ts";
import { Engine, payloadIds, type ChainPort, type EngineConfig, type TickReport } from "../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../src/schedule.ts";
import { Store, entryId } from "../src/store.ts";
import { mainHeldTurn, windowOf, type Turn } from "../src/turn.ts";
import { FakeChain, STRANGER, TILL, TILLS } from "./fake-chain.ts";

type Hex = `0x${string}`;
const MAIN_KEYS = 3;
const STANDBY_KEYS = 2;
const W = 120;
const BASE: Omit<EngineConfig, "role" | "otherKeys"> = {
  // Above the fee ceiling a base batch every second window, so a dear spell does not empty a short schedule.
  schedule: { ...DEFAULT_SCHEDULE, windowSeconds: W, hourlyWindows: 2 },
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  marginSeconds: 30,
  freshnessSeconds: 10,
  stuckSeconds: 6,
  resendSeconds: 8,
  tills: TILLS,
};

/**
 * The rule each control breaks: "latest-main", the main's right read at the latest block (Fable case 5);
 * "latest-both", both sets' (case 4); "no-gate", rule M's second deadline without its own batch read in the first
 * half (case 3); "stranger-settles", the main reading a stranger's key as the other set's, so its batches settle.
 */
export type Control = "none" | "latest-main" | "latest-both" | "no-gate" | "stranger-settles";

/** The right to post read at the latest block instead of the safe one. */
class RightAtLatest extends Engine {
  protected override turnFor(_safe: PostersSync, lat: PostersSync): Turn | null {
    return super.turnFor(lat, lat);
  }
}

/** Rule M's second deadline whether or not a batch of its own was read in the window's first half. */
class NoGate extends Engine {
  protected override turnFor(safe: PostersSync, lat: PostersSync): Turn | null {
    const window = windowOf(this.rule, safe.block.time);
    return mainHeldTurn(this.rule, { blockTime: safe.block.time, mainBatchTimes: [window] }, lat.block.time);
  }
}

/** mulberry32: a small seeded generator, so a failing schedule can be run again by its seed. */
function prng(seed: number) {
  let s = seed >>> 0;
  const next = () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    chance: (p: number) => next() < p,
    int: (n: number) => Math.floor(next() * n),
    bytes: (n: number) => Uint8Array.from({ length: n }, () => Math.floor(next() * 256)),
  };
}

type SetName = "main" | "standby";

interface Shown {
  root: Hex;
  ids: Set<Hex>;
  poster: Hex;
  set: SetName;
}

interface Side {
  name: SetName;
  port: ChainPort;
  dir: string;
  cfg: EngineConfig;
  store: Store;
  engine: Engine;
  alive: boolean;
  skipped: boolean;
}

export async function runSchedule(seed: number, steps: number, trace: ((line: string) => void) | null = null, control: Control = "none"): Promise<string[]> {
  const r = prng(seed);
  const problems: string[] = [];
  const dirs: string[] = [];
  const log = (s: string) => trace?.(s);
  try {
    const clock = { t: 1000 * W * 1000 + 1000 };
    const chain = new FakeChain(MAIN_KEYS + STANDBY_KEYS, () => clock.t);
    const mainPort = chain.view(0, MAIN_KEYS);
    const standbyPort = chain.view(MAIN_KEYS, STANDBY_KEYS);
    const setOf = new Map<string, SetName>([...mainPort.addresses.map((a) => [a, "main"] as const), ...standbyPort.addresses.map((a) => [a, "standby"] as const)]);
    const rnd = (n: number) => r.bytes(n);
    const engineFor = (name: SetName, store: Store, port: ChainPort, cfg: EngineConfig): Engine => {
      const K =
        control === "latest-both" || (control === "latest-main" && name === "main") ? RightAtLatest : control === "no-gate" && name === "main" ? NoGate : Engine;
      return new K(store, port, cfg, () => clock.t, rnd);
    };
    const make = (name: SetName, port: ChainPort, otherKeys: readonly Hex[]): Side => {
      const dir = mkdtempSync(join(tmpdir(), "rp-prop-"));
      dirs.push(dir);
      const extra = control === "stranger-settles" && name === "main" ? [toHex(STRANGER) as Hex] : [];
      const cfg: EngineConfig = { ...BASE, role: name, otherKeys: [...otherKeys, ...extra] };
      const store = Store.open(dir);
      return { name, port, dir, cfg, store, engine: engineFor(name, store, port, cfg), alive: true, skipped: false };
    };
    const main = make("main", mainPort, standbyPort.addresses);
    const standby = make("standby", standbyPort, mainPort.addresses);
    const sides = [main, standby];
    for (const s of sides) await s.engine.init();
    const restart = async (s: Side) => {
      s.store.close();
      s.store = Store.open(s.dir);
      s.engine = engineFor(s.name, s.store, s.port, s.cfg);
      try {
        await s.engine.init();
      } catch (e) {
        problems.push(`seed ${seed}: ${s.name} restart refused ${(e as Error).message}`);
      }
    };
    const added: Bytes[] = [];
    /** The ids of every entry a till handed in. */
    const handed = new Set<Hex>();

    // The privacy oracle, run the moment the operator is first shown a payload, within the set that showed it.
    const shown: Shown[] = [];
    chain.onFirstShown = (root, payload, key) => {
      const poster = chain.addresses[key]!;
      const set = setOf.get(poster)!;
      const ids = new Set(payloadIds(payload));
      const safe = chain.asOf("safe");
      for (const p of shown) {
        if (p.set !== set || ![...p.ids].some((id) => ids.has(id))) continue;
        const deadlines = chain.shown.get(p.root)!.deadlines;
        const dead = deadlines.every((d) => d < safe.block.time) && !safe.batches.some((b) => toHex(b.root) === p.root && toHex(b.poster) === p.poster);
        // One of its ENTRIES (bytes a till handed in), never a filler place: anyone who saw it can hand one of those in.
        const elsewhere = safe.batches.some((b) => toHex(b.root) !== p.root && setOf.has(toHex(b.poster)) && payloadIds(b.payload).some((id) => p.ids.has(id) && handed.has(id)));
        if (!dead || !elsewhere) problems.push(`seed ${seed}: ${set} ${root} shares a place with ${p.root} (dead ${dead}, landed elsewhere ${elsewhere})`);
      }
      shown.push({ root: root as Hex, ids, poster, set });
    };

    const short = (h: string) => h.slice(2, 8);
    const tick = async (s: Side) => {
      try {
        const rep: TickReport = await s.engine.tick();
        if (rep.turn) stats.turns[s.name]++;
        if (trace) {
          const parts = (["posted", "resigned", "raised", "cancelled", "dead", "requeued", "retired"] as const)
            .filter((k) => rep[k].length)
            .map((k) => `${k} ${rep[k].map((x) => (x.startsWith("0x") ? short(x) : x)).join(",")}`);
          const turn = rep.turn ? ` turn ${rep.turn.window / BigInt(W)}..${rep.turn.deadline % BigInt(W)}` : "";
          if (parts.length || rep.vetoed || rep.filler || rep.behind.length) {
            log(`  ${s.name}${turn}: ${parts.join("; ")}${rep.vetoed ? " VETO" : ""}${rep.filler ? " filler" : ""}${rep.behind.length ? ` behind ${rep.behind}` : ""}`);
          }
        }
      } catch (e) {
        problems.push(`seed ${seed}: ${s.name} tick threw ${(e as Error).message}`);
      }
    };
    const refusedBefore = { n: 0 };
    let outageUntil = 0;
    /** The spells the main was down, in clock milliseconds. */
    const down: [number, number][] = [];
    let downSince = 0;
    const mainKeys = Array.from({ length: MAIN_KEYS }, (_, k) => k);

    for (let s = 0; s < steps && problems.length === 0; s++) {
      clock.t += (1 + r.int(4)) * 1000;
      if (trace) {
        log(`step ${s} t=${clock.t / 1000} head=${chain.latestBlock}@${chain.asOf("latest").block.time} safe=${chain.safeBlock}@${chain.asOf("safe").block.time} pool=${chain.pending()}`);
        for (const x of chain.refused.slice(refusedBefore.n)) log(`  REFUSED ${x.reason} key ${x.key} nonce ${x.nonce} ${short(x.root)} at ${x.time} deadline ${x.deadline}`);
        refusedBefore.n = chain.refused.length;
      }
      if (r.chance(0.3)) for (let k = r.int(4); k > 0; k--) {
        const e = r.bytes(160);
        handed.add(entryId(e));
        if (main.store.add(e, TILL, clock.t) === "stored") added.push(e);
        standby.store.add(e, TILL, clock.t);
      }
      // Faults come in spells: rare to start, short once started.
      if (r.chance(chain.censorPosts ? 0.1 : 0.01)) log(`  stuck ${(chain.censorPosts = !chain.censorPosts)}`);
      // A stuck main: its posts stay in the pool, the standby's land.
      const mainStuck = chain.censorKeys.size > 0;
      if (r.chance(mainStuck ? 0.08 : 0.02)) {
        for (const k of mainKeys) mainStuck ? chain.censorKeys.delete(k) : chain.censorKeys.add(k);
        log(`  main stuck ${!mainStuck}`);
      }
      // A killed main: no ticks until it comes back, from its journal. A post of its own still pending past its
      // margin then has no one to cancel it.
      if (r.chance(main.alive ? 0.005 : 0.05)) {
        if (main.alive) {
          main.alive = false;
          downSince = clock.t;
        } else {
          main.alive = true;
          down.push([downSince, clock.t]);
          await restart(main);
        }
        log(`  main alive ${main.alive}`);
      }
      // A send outage: every broadcast lost, for up to 4 s. The margin (30 s) is the poster's whole budget for a
      // cancel to reach a block: two tick gaps (14 s), an outage, a block's latency (3 s). More than that can end in
      // a refusal with any poster: outside normal running, and reported as such.
      if (chain.dropBroadcasts && clock.t >= outageUntil) log(`  outage over ${(chain.dropBroadcasts = false)}`);
      if (!chain.dropBroadcasts && r.chance(0.04)) {
        chain.dropBroadcasts = true;
        outageUntil = clock.t + (1 + r.int(4)) * 1000;
        log(`  send outage until ${outageUntil / 1000}`);
      }
      if (r.chance(chain.simulateFails ? 0.1 : 0.01)) log(`  simulate fails ${(chain.simulateFails = !chain.simulateFails)}`);
      if (r.chance(chain.baseFeeWei === 5_000_000n ? 0.02 : 0.08)) log(`  base fee ${(chain.baseFeeWei = chain.baseFeeWei === 5_000_000n ? 80_000_000n : 5_000_000n)}`);
      if (r.chance(0.03)) {
        const pool = chain.pooledPosts();
        if (pool.length) {
          const x = pool[r.int(pool.length)]!;
          chain.forget(x.hash);
          log(`  lost from the pool ${short(x.hash)}`);
        }
      }
      if (r.chance(0.02)) {
        const pool = chain.pooledPosts();
        if (pool.length) {
          chain.frontRun(pool[r.int(pool.length)]!.raw);
          log(`  front-run, block ${chain.latestBlock}`);
        }
      }
      // Strangers post copies: of an entry either set holds, among bytes of their own; or of a whole payload shown.
      if (r.chance(0.04)) {
        const known = [...main.store.entries.values()];
        if (r.chance(0.5) && known.length) {
          const carried = known[r.int(known.length)]!;
          chain.external(buildBatch(Array.from({ length: 25 }, (_, k) => (k === 0 ? carried.entry : r.bytes(160)))), STRANGER);
          stats.strangerCopies++;
          log(`  a stranger lands ${short(carried.id)} (${carried.state}), block ${chain.latestBlock}`);
        } else if (shown.length) {
          const p = shown[r.int(shown.length)]!;
          chain.external(chain.shown.get(p.root)!.payload, STRANGER);
          stats.strangerCopies++;
          log(`  a stranger lands a copy of ${short(p.root)}, block ${chain.latestBlock}`);
        }
      }
      // A reorg of the unsafe head, likelier while it reaches back across a window's start: there a right read from
      // a replaced block puts a batch in the window before the one it was signed for.
      const across = chain.asOf("safe").block.time / BigInt(W) < chain.asOf("latest").block.time / BigInt(W);
      if (r.chance(across ? 0.4 : 0.05)) {
        const unsafe = Number(chain.latestBlock - chain.safeBlock);
        const depth = r.chance(0.5) ? unsafe : Math.min(1 + r.int(4), unsafe);
        if (depth > 0) {
          const reinject = r.chance(0.5);
          chain.reorgUnsafe(depth, reinject);
          stats.reorgs++;
          log(`  reorg ${depth} blocks, reinject ${reinject}, head ${chain.latestBlock}`);
          // Mostly the sequencer's first rebuilt block, at the first replaced block's time, carries the pool.
          if (r.chance(0.7)) {
            const before = chain.landed.length;
            chain.mine();
            log(`  rebuilt block ${chain.latestBlock}: ${chain.landed.slice(before).map((b) => `${short(toHex(b.root))}@${b.time % BigInt(W)}`).join(",")}`);
          }
        }
      }
      // A stale view: the operators answer a tag some blocks back, for a while.
      if (r.chance(0.05)) {
        const tag = (["finalized", "safe", "latest"] as const)[r.int(3)]!;
        chain.lag[tag] = 1 + r.int(3);
        log(`  stale ${tag} ${chain.lag[tag]}`);
      } else if (r.chance(0.2)) for (const tag of ["finalized", "safe", "latest"] as const) delete chain.lag[tag];
      // A slow poster: a tick missed now and then, never two in a row. Either set may tick first.
      for (const side of r.chance(0.5) ? sides : [standby, main]) {
        if (!side.alive) continue;
        if (side.skipped || r.chance(0.9)) {
          await tick(side);
          side.skipped = false;
        } else side.skipped = true;
      }
      // Time passes between a send and the block that may carry it.
      if (r.chance(0.3)) clock.t += r.int(4) * 1000;
      if (r.chance(0.6)) {
        const before = chain.landed.length;
        chain.mine();
        if (chain.landed.length > before) log(`  mined block ${chain.latestBlock}: ${chain.landed.slice(before).map((b) => `${short(toHex(b.root))}@${b.time % BigInt(W)}`).join(",")}`);
      }
      if (r.chance(0.5)) {
        const to = chain.latestBlock - BigInt(r.int(5));
        if (to >= chain.safeBlock) chain.makeSafe(to);
      }
      if (r.chance(0.08)) chain.finaliseAt(chain.safeBlock);
      for (const side of sides) {
        if (side.alive && r.chance(0.02)) {
          log(`  restart ${side.name}`);
          await restart(side);
        }
      }
    }

    // A calm spell: no faults, both sets tick, blocks come and go safe and final.
    Object.assign(chain, { censorPosts: false, dropBroadcasts: false, simulateFails: false, baseFeeWei: 5_000_000n });
    chain.censorKeys.clear();
    for (const tag of ["finalized", "safe", "latest"] as const) delete chain.lag[tag];
    if (!main.alive) {
      main.alive = true;
      down.push([downSince, clock.t]);
      await restart(main);
    }
    // Until both queues are empty, then two windows more; at most 4,000 steps (a base batch a window drains about 25
    // entries of a backlog).
    let quietFor = 0;
    for (let s = 0; s < 4000 && quietFor < W && problems.length === 0; s++) {
      clock.t += 2000;
      for (const side of sides) await tick(side);
      chain.mine();
      if (s % 3 === 2) chain.finalise();
      quietFor = sides.every((x) => x.store.entries.size === 0) ? quietFor + 1 : 0;
    }

    // D10a accepts one refusal: a third party lands our signed post first and our own copy, not yet replaced, is
    // refused BadSeq with the same payload as the batch that landed (it shows nothing). A main post that expires
    // while the main is down had no one to cancel it inside its margin: outside normal running, counted apart. So is
    // a post that had landed in time and that a reorg put back in the pool past its cancel point: the poster sent
    // nothing past its margin and the chain re-included what it had mined. After such a reorg the latest block lags
    // the clock, so the margin, read from that block, still shows time left (no cancel is due) while the freshness
    // veto holds the re-send; the next block, at the clock, is past the deadline. Every other one is a failure.
    const ours = chain.refused.filter((x) => x.nonce !== null);
    const frontRun = (x: (typeof ours)[number]) => x.reason === "BadSeq" && chain.landed.some((b) => toHex(b.root) === x.root && b.blockNumber <= x.block);
    const margin = BigInt(BASE.marginSeconds);
    const unattended = (x: (typeof ours)[number]) =>
      x.reason === "Expired" && x.key < MAIN_KEYS && down.some(([a, b]) => BigInt(a) <= x.deadline * 1000n + 999n && BigInt(b) > (x.deadline - margin) * 1000n);
    const handedBack = (x: (typeof ours)[number]) =>
      x.reason === "Expired" &&
      chain.putBack.some((p) => p.key === x.key && p.nonce === x.nonce && p.root === x.root && p.deadline === x.deadline && BigInt(p.at) > (x.deadline - margin) * 1000n + 999n);
    stats.frontRunRefusals += ours.filter(frontRun).length;
    stats.downRefusals += ours.filter((x) => !frontRun(x) && unattended(x)).length;
    stats.reorgRefusals += ours.filter((x) => !frontRun(x) && !unattended(x) && handedBack(x)).length;
    const refused = ours.filter((x) => !frontRun(x) && !unattended(x) && !handedBack(x));
    if (refused.length) problems.push(`seed ${seed}: ${refused.length} posts mined refused (${refused.map((x) => x.reason).join(", ")})`);

    const setBatches = (name: SetName) => chain.landed.filter((b) => setOf.get(toHex(b.poster)) === name);
    const windows = (name: SetName) => new Set(setBatches(name).map((b) => b.time / BigInt(W)));
    const mainWindows = windows("main");
    const standbyWindows = windows("standby");
    const both = [...standbyWindows].filter((w) => mainWindows.has(w));
    if (both.length) problems.push(`seed ${seed}: windows ${both.join(",")} hold a batch of each set`);
    for (const name of ["main", "standby"] as const) {
      const ids = setBatches(name).flatMap((b) => payloadIds(b.payload));
      if (new Set(ids).size !== ids.length) problems.push(`seed ${seed}: a place landed twice in the ${name} set's batches`);
    }
    const setIds = chain.landed.filter((b) => setOf.has(toHex(b.poster))).flatMap((b) => payloadIds(b.payload));
    if (problems.length === 0 && new Set(setIds).size !== setIds.length) problems.push(`seed ${seed}: a place landed in a batch of each set`);
    // A Post lands a place that was already in another batch of either set, safe, when the operator first saw that
    // Post: the same bytes went out again after one of them had landed elsewhere (the race of a post already out is
    // allowed; signing again after the poster could know is not).
    chain.landed.forEach((b, i) => {
      if (!setOf.has(toHex(b.poster))) return;
      const safeAt = chain.safeCountAtPost.get(`${toHex(b.root)}:${b.deadline}`)!;
      const ids = new Set(payloadIds(b.payload));
      const before = chain.landed.slice(0, Math.min(i, safeAt)).find((o) => setOf.has(toHex(o.poster)) && payloadIds(o.payload).some((id) => ids.has(id)));
      if (before) problems.push(`seed ${seed}: ${short(toHex(b.root))} signed after ${short(toHex(before.root))}, which carries one of its places, was safe`);
    });
    const finalIds = new Set(chain.landed.slice(0, chain.finalCount).filter((b) => setOf.has(toHex(b.poster))).flatMap((b) => payloadIds(b.payload)));
    const missing = added.filter((e) => !finalIds.has(entryId(e)));
    if (missing.length) problems.push(`seed ${seed}: ${missing.length} of ${added.length} entries never reached a final batch of either set`);
    if (trace) {
      for (const e of missing) {
        const id = entryId(e);
        const where = chain.landed.map((b, i) => [b, i] as const).filter(([b]) => payloadIds(b.payload).includes(id));
        const at = (s: Side) => s.store.entries.get(toHex(e) as Hex);
        log(`missing ${short(id)}: ${sides.map((s) => `${s.name} ${at(s)?.state ?? "-"} ${short(at(s)?.root ?? "0x")}`).join(", ")}; landed in ${where.map(([b, i]) => `#${i} ${setOf.get(toHex(b.poster)) ?? "stranger"} ${short(toHex(b.root))}`).join(" ") || "nothing"}`);
      }
      for (const s of sides) for (const x of s.store.openBatches()) log(`open ${s.name} ${short(x.root)} key ${x.key} dead ${x.dead}/${x.attempts.length} elsewhere ${x.elsewhere} deadlines ${x.attempts.map((a) => a.deadline % BigInt(W)).join(",")}`);
    }
    for (const side of sides) if (side.store.entries.size !== 0) problems.push(`seed ${seed}: ${side.store.entries.size} entries still waiting at the ${side.name} after the calm spell`);

    for (const side of sides) side.store.close();
    stats.shown += shown.length;
    stats.landed += chain.landed.length;
    stats.mainWindows += mainWindows.size;
    stats.standbyWindows += standbyWindows.size;
    stats.strangerBatches += chain.landed.filter((b) => !setOf.has(toHex(b.poster))).length;
    stats.early += chain.landed.filter((b) => setOf.has(toHex(b.poster)) && b.time / BigInt(W) < b.deadline! / BigInt(W)).length;
    return problems;
  } finally {
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  }
}

/** Totals over every schedule run in this process, for the report. */
export const stats = {
  shown: 0,
  landed: 0,
  frontRunRefusals: 0,
  /** Main posts that expired while the main was down. */
  downRefusals: 0,
  /** Posts that landed in time, then expired after a reorg put them back in the pool past their cancel point. */
  reorgRefusals: 0,
  mainWindows: 0,
  standbyWindows: 0,
  strangerCopies: 0,
  strangerBatches: 0,
  reorgs: 0,
  /** Batches of either set that landed in a window before the one they were signed for (a rebuilt block). */
  early: 0,
  turns: { main: 0, standby: 0 },
};
