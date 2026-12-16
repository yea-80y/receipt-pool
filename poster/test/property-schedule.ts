// The sending rules and the turns as a seeded property: a main poster set and a standby set (several keys each) on
// one chain, under random schedules of send outages and single lost broadcasts, stuck posts (a stuck main among
// them), a killed main, raised base fees, reorgs of the unsafe head, stale views, reads that fail (no answer, or
// operators that disagree), late landings, restarts, a third party that lands any signed, unexpired Post the operator
// was shown (most of all one the poster gave up on, and ahead of a post just sent at the same key and seq: a pool
// watched, stronger than the private send a poster uses), simulations with no answer, strangers posting copies of
// entries and of whole payloads, and filler places of shown batches handed to either set's open inbox. Tills hand
// every entry to both sets; one booking keeps keys posting several batches a window. Judged from chain facts only,
// never an engine's state (a tick that throws is no problem by itself):
//   - within one set, no two DIFFERENT payloads the operator was ever shown share a place, unless the first was dead
//     when the second was first shown (every deadline it was shown with before the safe block's time, its root not
//     among its key's batches as of that block) and one of its ENTRIES (bytes a till handed in) had landed in another
//     batch of either poster set as of that block;
//   - no postFor of either set is ever mined refused, but for two kinds counted apart: our copy's BadSeq after the
//     third party landed the same root first; a post expiring while its poster sent nothing from its cancel point on
//     (down, or every tick's broadcasts lost);
//   - no window holds a batch of each set;
//   - no entry twice in the batches of one set (nor, as the turns also give, a till's entry in the batches of the two);
//   - no Post lands a place a batch of either set already carried, safe, when the operator first saw that Post;
//   - after a calm spell every entry is final in a batch of one of the sets (none buried by a stranger's batch), and
//     both queues are empty.
// A control swaps one rule for the one the decisions rejected; each must fail the oracle (property.test.ts).
// The runner lives here, out of the test glob, so one seed can be run again with a trace (`trace` below).

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildBatch, chunkAddress, entryAt, toHex, type Bytes } from "../../src/index.ts";
import type { PostersSync } from "../../src/chain/index.ts";
import { Engine, payloadIds, type ChainPort, type EngineConfig, type LaneState, type PostCall, type TickReport } from "../src/engine.ts";
import { DEFAULT_SCHEDULE, TILL_PLACES, makeBooking, type Booking } from "../src/schedule.ts";
import { Store, entryId } from "../src/store.ts";
import { mainHeldTurn, windowOf, type Turn } from "../src/turn.ts";
import { FakeChain, STRANGER, TILL, TILLS } from "./fake-chain.ts";

type Hex = `0x${string}`;
/**
 * The fewest items of the till's booking an hour (up to twice as many): enough that a key is due a new batch while an
 * earlier one may still land, which rule 3 is for. At 30 a schedule never showed what breaking it costs.
 */
const BOOKED = 60;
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
 * half (case 3); "stranger-settles", the main reading a stranger's key as the other set's, so its batches settle;
 * "refill", a dead batch signed again with new filler (the frozen payload); "never-cancel", no cancel ever sent (no
 * refusal on chain); "free-when-spent", a key free once its nonces are spent although a cancelled Post can still land
 * (rule 3).
 */
export type Control = "none" | "latest-main" | "latest-both" | "no-gate" | "stranger-settles" | "refill" | "never-cancel" | "free-when-spent";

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

/** A key free for a new batch once every nonce of it is spent, a cancelled Post still able to land or not. */
class FreeWhenSpent extends Engine {
  protected override lane(k: number, spentAll: boolean, settled: ReadonlySet<Hex>): LaneState {
    const real = super.lane(k, spentAll, settled);
    if (spentAll && !real.free) stats.planted++;
    return { ...real, free: spentAll };
  }
}

/** A port that signs a batch again (a new deadline for a root already signed) with its filler places drawn anew. */
function refilling(port: ChainPort, real: (id: Hex) => boolean, rnd: (n: number) => Bytes): ChainPort {
  const first = new Map<Hex, bigint>();
  const again = new Map<string, PostCall>();
  return {
    ...port,
    signPostFor: async (k, nonce, call, fees) => {
      const root = toHex(chunkAddress(call.payload)) as Hex;
      const d = first.get(root);
      if (d === undefined) first.set(root, call.deadline);
      if (d === undefined || d === call.deadline) return port.signPostFor(k, nonce, call, fees);
      const id = `${root}:${call.deadline}`;
      let c = again.get(id);
      if (!c) {
        const payload = buildBatch(Array.from({ length: 25 }, (_, i) => entryAt(call.payload, i)).map((e) => (real(entryId(e)) ? e : rnd(160))));
        c = { payload, seq: call.seq, deadline: call.deadline, sig: await port.signPost(k, chunkAddress(payload), call.deadline, call.seq) };
        again.set(id, c);
      }
      return port.signPostFor(k, nonce, c, fees);
    },
  };
}

/** A port that answers every cancel's broadcast as taken and sends none. */
function cancelling(port: ChainPort, isCancel: (raw: Hex) => boolean): ChainPort {
  return { ...port, broadcast: async (raw) => (isCancel(raw) ? null : port.broadcast(raw)) };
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
    const views = [chain.view(0, MAIN_KEYS), chain.view(MAIN_KEYS, STANDBY_KEYS)] as const;
    const setOf = new Map<string, SetName>([...views[0].addresses.map((a) => [a, "main"] as const), ...views[1].addresses.map((a) => [a, "standby"] as const)]);
    const rnd = (n: number) => r.bytes(n);
    /** The ids of every entry a till handed in. */
    const handed = new Set<Hex>();
    const [mainPort, standbyPort] = views.map((v) =>
      control === "refill" ? refilling(v, (id) => handed.has(id), rnd) : control === "never-cancel" ? cancelling(v, (raw) => chain.isCancel(raw)) : v,
    ) as [ChainPort, ChainPort];
    const engineFor = (name: SetName, store: Store, port: ChainPort, cfg: EngineConfig): Engine => {
      const K =
        control === "latest-both" || (control === "latest-main" && name === "main")
          ? RightAtLatest
          : control === "no-gate" && name === "main"
            ? NoGate
            : control === "free-when-spent"
              ? FreeWhenSpent
              : Engine;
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
    // A till's booking, with both sets, on sale a minute in: its items through the hour give a window more than one
    // batch, so a key can be due a new batch while a cancelled Post of it can still land.
    const start = Math.floor(clock.t / 1000) + 60;
    const booking = makeBooking(start - 3600, start, TILL_PLACES * (BOOKED + r.int(BOOKED)), TILL) as Booking;
    for (const s of sides) s.store.addBooking(booking, clock.t);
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
    /** The ids of filler places handed to an open inbox. */
    const inboxed = new Set<Hex>();

    // The privacy oracle, run the moment the operator is first shown a payload, within the set that showed it.
    const shown: Shown[] = [];
    chain.onFirstShown = (root, payload, key) => {
      const poster = chain.addresses[key]!;
      const set = setOf.get(poster)!;
      const ids = new Set(payloadIds(payload));
      const safe = chain.asOf("safe");
      for (const p of shown) {
        // A place handed to an open inbox is whoever handed it's entry, a filler place they saw included: shared, it
        // shows nothing of which places were entries. Were it taken in while its batch could still go out again, the
        // two would land in one set's batches, which is judged below.
        if (p.set !== set || ![...p.ids].some((id) => ids.has(id) && !inboxed.has(id))) continue;
        const deadlines = chain.shown.get(p.root)!.deadlines;
        const dead = deadlines.every((d) => d < safe.block.time) && !safe.batches.some((b) => toHex(b.root) === p.root && toHex(b.poster) === p.poster);
        // One of its ENTRIES (bytes a till handed in), never a filler place: anyone who saw it can hand one of those in.
        const elsewhere = safe.batches.some((b) => toHex(b.root) !== p.root && setOf.has(toHex(b.poster)) && payloadIds(b.payload).some((id) => p.ids.has(id) && handed.has(id)));
        if (!dead || !elsewhere) problems.push(`seed ${seed}: ${set} ${root} shares a place with ${p.root} (dead ${dead}, landed elsewhere ${elsewhere})`);
      }
      shown.push({ root: root as Hex, ids, poster, set });
    };

    const short = (h: string) => h.slice(2, 8);
    // The schedule's own record of every tick: when it ran, how many refusals and put-backs the chain held by then,
    // and whether the schedule made its broadcasts fail (an outage, or one it dropped). The excused refusals are
    // judged from this alone, never from what an engine reports.
    const ticks: { side: SetName; t: number; refusedAt: number; lost: boolean }[] = [];
    let ticking: (typeof ticks)[number] | null = null;
    chain.lose = () => {
      if (!r.chance(0.01)) return null;
      if (ticking) ticking.lost = true;
      stats.lostBroadcasts++;
      return "connection reset";
    };
    const tick = async (s: Side) => {
      ticking = { side: s.name, t: clock.t, refusedAt: chain.refused.length, lost: chain.dropBroadcasts };
      ticks.push(ticking);
      try {
        const rep: TickReport = await s.engine.tick();
        if (rep.turn) stats.turns[s.name]++;
        if (rep.failed.length) stats.readFailures++;
        if (trace) {
          const parts = (["posted", "resigned", "raised", "cancelled", "dead", "requeued", "retired"] as const)
            .filter((k) => rep[k].length)
            .map((k) => `${k} ${rep[k].map((x) => (x.startsWith("0x") ? short(x) : x)).join(",")}`);
          const turn = rep.turn ? ` turn ${rep.turn.window / BigInt(W)}..${rep.turn.deadline % BigInt(W)}` : "";
          if (parts.length || rep.vetoed || rep.filler || rep.behind.length || rep.failed.length) {
            log(
              `  ${s.name}${turn}: ${parts.join("; ")}${rep.vetoed ? " VETO" : ""}${rep.filler ? " filler" : ""}${rep.behind.length ? ` behind ${rep.behind}` : ""}${rep.failed.length ? ` failed ${rep.failed.join(" | ")}` : ""}`,
            );
          }
        }
      } catch (e) {
        // Judged by what it leads to, not by itself.
        stats.threw++;
        log(`  ${s.name} tick threw ${(e as Error).message}`);
      } finally {
        ticking = null;
      }
    };
    const refusedBefore = { n: 0 };
    let outageUntil = 0;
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
        if (main.alive) main.alive = false;
        else {
          main.alive = true;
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
      // Reads that fail for a spell: an operator with no answer at a tag, or two that disagree.
      if (r.chance(chain.failReads.size ? 0.2 : 0.02)) {
        if (chain.failReads.size) chain.failReads.clear();
        else chain.failReads.add((["finalized", "safe", "latest"] as const)[r.int(3)]!);
        log(`  reads failing ${[...chain.failReads].join(" ") || "none"}`);
      }
      if (r.chance(0.03)) {
        const pool = chain.pooledPosts();
        if (pool.length) {
          const x = pool[r.int(pool.length)]!;
          chain.forget(x.hash);
          log(`  lost from the pool ${short(x.hash)}`);
        }
      }
      // A third party lands any signed Post it was shown, cancelled or not, while unexpired; one the poster replaced (or
      // lost) and that never landed, the likeliest: it lands what the poster gave up on.
      const stranded = chain.strandedPosts();
      if (stranded.length && r.chance(0.2)) {
        const p = stranded[r.int(stranded.length)]!;
        chain.thirdLands(p.key, p.call);
        stats.thirdLandings++;
        log(`  third party lands ${short(toHex(chunkAddress(p.call.payload)))} seq ${p.call.seq}, given up on, block ${chain.latestBlock}`);
      } else if (r.chance(0.05)) {
        const seen = chain.signedPosts();
        if (seen.length) {
          const p = seen[r.int(seen.length)]!;
          chain.thirdLands(p.key, p.call);
          stats.thirdLandings++;
          log(`  third party lands ${short(toHex(chunkAddress(p.call.payload)))} seq ${p.call.seq}, block ${chain.latestBlock}`);
        }
      }
      // Whoever saw a payload hands one of its filler places to either set's open inbox.
      if (r.chance(0.03) && shown.length) {
        const p = shown[r.int(shown.length)]!;
        const payload = chain.shown.get(p.root)!.payload;
        const fillers = Array.from({ length: 25 }, (_, k) => entryAt(payload, k)).filter((e) => !handed.has(entryId(e)));
        const side = r.chance(0.5) ? main : standby;
        if (fillers.length && side.alive) {
          const e = fillers[r.int(fillers.length)]!;
          inboxed.add(entryId(e));
          stats.inboxed++;
          log(`  a filler place of ${short(p.root)} handed to the ${side.name}'s inbox: ${side.store.add(e, "open", clock.t)}`);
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
      // Time passes between a send and the block that may carry it. A third party watching the pool lands first a Post
      // it was shown, given up on, at the key and seq of one just sent.
      if (r.chance(0.3)) clock.t += r.int(4) * 1000;
      const rivals = chain.rivalPosts();
      if (rivals.length && r.chance(0.5)) {
        const p = rivals[r.int(rivals.length)]!;
        chain.thirdLands(p.key, p.call);
        stats.thirdLandings++;
        log(`  third party lands ${short(toHex(chunkAddress(p.call.payload)))} seq ${p.call.seq} ahead of a pending post, block ${chain.latestBlock}`);
      }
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
    Object.assign(chain, { censorPosts: false, dropBroadcasts: false, simulateFails: false, baseFeeWei: 5_000_000n, lose: null });
    chain.censorKeys.clear();
    chain.failReads.clear();
    for (const tag of ["finalized", "safe", "latest"] as const) delete chain.lag[tag];
    if (!main.alive) {
      main.alive = true;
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
    // refused BadSeq with the same payload as the batch the third party landed (it shows nothing). Outside normal
    // running, counted apart: a post that expires while its poster sent nothing from its cancel point to the refusal
    // (it ran no tick, or the schedule made every tick's broadcasts fail). Both are judged from the schedule's own
    // record of what it did, never from what an engine reports. Every other one is a failure, a post a reorg put back
    // in the pool included: the clock cancels it at its margin.
    const margin = BigInt(BASE.marginSeconds);
    /** The first clock millisecond whose second, plus the margin, is past the deadline: where a cancel is due. */
    const cancelPoint = (deadline: bigint) => Number((deadline - margin + 1n) * 1000n);
    /** No tick of the side from `from` until refusal `i` had its broadcasts go out. */
    const silent = (side: SetName, from: number, i: number) => ticks.every((m) => m.side !== side || m.t < from || m.refusedAt > i || m.lost);
    type Refusal = (typeof chain.refused)[number];
    // Its block may since be replaced: the refusal was public all the same, and so was what the third party landed.
    const frontRun = (x: Refusal) => x.reason === "BadSeq" && chain.thirdLanded.some((b) => b.root === x.root && b.seal <= x.seal);
    const unattended = (x: Refusal, i: number) => x.reason === "Expired" && silent(x.key < MAIN_KEYS ? "main" : "standby", cancelPoint(x.deadline), i);
    const refused: Refusal[] = [];
    chain.refused.forEach((x, i) => {
      if (x.nonce === null) return;
      if (frontRun(x)) stats.frontRunRefusals++;
      else if (unattended(x, i)) stats.downRefusals++;
      else refused.push(x);
    });
    if (refused.length) problems.push(`seed ${seed}: ${refused.length} posts mined refused (${refused.map((x) => `${x.reason} key ${x.key} nonce ${x.nonce}`).join(", ")})`);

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
    // A batch whose bytes were already in a block (landed or refused, in a block kept or replaced) when this Post of it
    // was first shown goes out again as the same bytes, also when entries of it landed in a batch of the other set
    // meanwhile: in the stream twice, which readers ignore. Nothing new is shown.
    const publicAgain = (b: (typeof chain.landed)[number]) => (chain.inBlockAt.get(toHex(b.root) as Hex) ?? Infinity) <= chain.shownAt.get(`${toHex(b.root)}:${b.deadline}`)!;
    // A filler place handed to the other set's inbox while its batch was still pending can land in both: the other set
    // could not know it for a place of a batch of ours. A till's entry, never, but in a public batch's same bytes.
    const setIds = chain.landed.filter((b) => setOf.has(toHex(b.poster)) && !publicAgain(b)).flatMap((b) => payloadIds(b.payload).filter((id) => !inboxed.has(id)));
    if (problems.length === 0 && new Set(setIds).size !== setIds.length) problems.push(`seed ${seed}: a place landed in a batch of each set`);
    // A Post lands a place that was already in another batch of either set, safe, when the operator first saw that
    // Post: the same bytes went out again after one of them had landed elsewhere (the race of a post already out is
    // allowed; signing again after the poster could know is not, but for a public batch).
    chain.landed.forEach((b, i) => {
      if (!setOf.has(toHex(b.poster)) || publicAgain(b)) return;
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
      for (const s of sides) {
        for (const [hex, w] of s.store.entries) {
          const landedIn = chain.landed.map((b, i) => [b, i] as const).filter(([b]) => payloadIds(b.payload).includes(w.id));
          log(`waiting ${s.name} ${short(w.id)} ${w.state} ${w.source}${inboxed.has(w.id) ? " (an inboxed filler place)" : ""} ${short(w.root ?? "0x")}; landed in ${landedIn.map(([b, i]) => `#${i} ${setOf.get(toHex(b.poster)) ?? "stranger"} ${short(toHex(b.root))}${i < chain.finalCount ? " final" : ""}`).join(" ") || "nothing"} (${short(hex)})`);
        }
      }
    }
    // A place handed to the standby's inbox alone waits for a window the main leaves empty, which a calm spell never
    // has; unless a batch of either set carries it final, when it should be gone.
    const left = (side: Side) =>
      [...side.store.entries.values()].filter((w) => side.name === "main" || !inboxed.has(w.id) || w.state !== "queued" || finalIds.has(w.id)).length;
    for (const side of sides) if (left(side) !== 0) problems.push(`seed ${seed}: ${left(side)} entries still waiting at the ${side.name} after the calm spell`);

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
  /** Our copies refused BadSeq after the third party landed the same root. */
  frontRunRefusals: 0,
  /** Posts that expired while their poster sent nothing from their cancel point on. */
  downRefusals: 0,
  /** Posts the third party landed (signed, shown, unexpired; cancelled or not). */
  thirdLandings: 0,
  /** Ticks that reported a failed read; ticks that threw. */
  readFailures: 0,
  threw: 0,
  /** Single broadcasts the schedule dropped; filler places handed to an open inbox. */
  lostBroadcasts: 0,
  inboxed: 0,
  /** Ticks where a control's rule gave another verdict than the real one. */
  planted: 0,
  mainWindows: 0,
  standbyWindows: 0,
  strangerCopies: 0,
  strangerBatches: 0,
  reorgs: 0,
  /** Batches of either set that landed in a window before the one they were signed for (a rebuilt block). */
  early: 0,
  turns: { main: 0, standby: 0 },
};
