// The privacy invariant and "no refusal on chain" as a seeded property: random schedules of lost broadcasts, stuck
// posts, raised base fees, reorgs of the unsafe head, deaths, restarts, front-running third parties, simulations with
// no answer and the other poster set landing our entries. Judged from chain facts only, never the engine's state:
//   - no two DIFFERENT payloads the operator was ever shown share a place, unless the first was dead when the second
//     was first shown (every deadline it was shown with before the safe block's time, its root not in the stream as
//     of that block) and one of its places had landed in another batch of either poster set as of that block;
//   - no postFor of ours is ever mined refused;
//   - no entry lands twice in our own batches;
//   - after a calm spell every entry is final in the stream and the queue is empty.
// The runner lives here, out of the test glob, so one seed can be run again with a trace (`trace` below).

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildBatch, toHex, type Bytes } from "../../src/index.ts";
import { Engine, ROLE_DEFAULTS, payloadIds, type EngineConfig, type TickReport } from "../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../src/schedule.ts";
import { Store, entryId } from "../src/store.ts";
import { FakeChain, TILL, TILLS, posterAddress } from "./fake-chain.ts";

type Hex = `0x${string}`;
const KEYS = 2;
const OTHER = posterAddress(9);
const CFG: EngineConfig = {
  schedule: { ...DEFAULT_SCHEDULE, windowSeconds: 20 },
  priorityFeeWei: 1_000_000n,
  gasLimit: 250_000n,
  deadlineSeconds: 60,
  marginSeconds: 30,
  freshnessSeconds: 10,
  stuckSeconds: 6,
  resendSeconds: 8,
  ...ROLE_DEFAULTS,
  otherKeys: [toHex(OTHER) as Hex],
  handoverQuietBlocks: 4n,
  tills: TILLS,
};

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

interface Shown {
  root: Hex;
  ids: Set<Hex>;
}

export async function runSchedule(seed: number, steps: number, trace: ((line: string) => void) | null = null): Promise<string[]> {
  const r = prng(seed);
  const dir = mkdtempSync(join(tmpdir(), "rp-prop-"));
  const problems: string[] = [];
  const log = (s: string) => trace?.(`${new Date(0).toISOString().slice(0, 0)}${s}`);
  try {
    const clock = { t: 1000 * 20 * 1000 + 1000 };
    const chain = new FakeChain(KEYS, () => clock.t);
    const ours = new Set(chain.addresses);
    const sides = new Set<string>([...ours, toHex(OTHER)]);
    let store = Store.open(dir);
    const rnd = (n: number) => r.bytes(n);
    let engine = new Engine(store, chain, CFG, () => clock.t, rnd);
    await engine.init();
    const added: Bytes[] = [];

    // The privacy oracle, run the moment the operator is first shown a payload.
    const shown: Shown[] = [];
    chain.onFirstShown = (root, payload) => {
      const ids = new Set(payloadIds(payload));
      const safe = chain.asOf("safe");
      for (const p of shown) {
        if (![...p.ids].some((id) => ids.has(id))) continue;
        const deadlines = chain.shown.get(p.root)!.deadlines;
        const dead = deadlines.every((d) => d < safe.block.time) && !safe.batches.some((b) => toHex(b.root) === p.root);
        const elsewhere = safe.batches.some((b) => toHex(b.root) !== p.root && sides.has(toHex(b.poster)) && payloadIds(b.payload).some((id) => p.ids.has(id)));
        if (!dead || !elsewhere) problems.push(`seed ${seed}: ${root} shares a place with ${p.root} (dead ${dead}, landed elsewhere ${elsewhere})`);
      }
      shown.push({ root: root as Hex, ids });
    };

    const short = (h: string) => h.slice(2, 8);
    const tick = async () => {
      try {
        const rep: TickReport = await engine.tick();
        if (trace) {
          const parts = (["posted", "resigned", "raised", "cancelled", "dead", "requeued", "retired"] as const)
            .filter((k) => rep[k].length)
            .map((k) => `${k} ${rep[k].map((x) => (x.startsWith("0x") ? short(x) : x)).join(",")}`);
          if (parts.length || rep.vetoed || rep.filler) log(`  tick: ${parts.join("; ")}${rep.vetoed ? " VETO" : ""}${rep.filler ? " filler" : ""}`);
        }
      } catch (e) {
        problems.push(`seed ${seed}: tick threw ${(e as Error).message}`);
      }
    };
    const refusedBefore = { n: 0 };
    let outageUntil = 0;
    let skipped = false;

    for (let s = 0; s < steps && problems.length === 0; s++) {
      clock.t += (1 + r.int(4)) * 1000;
      if (trace) {
        log(`step ${s} t=${clock.t / 1000} head=${chain.latestBlock}@${chain.asOf("latest").block.time} safe=${chain.safeBlock}@${chain.asOf("safe").block.time} pool=${chain.pending()}`);
        for (const x of chain.refused.slice(refusedBefore.n)) log(`  REFUSED ${x.reason} key ${x.key} nonce ${x.nonce} ${short(x.root)} at ${x.time} deadline ${x.deadline}`);
        refusedBefore.n = chain.refused.length;
      }
      if (r.chance(0.3)) for (let k = r.int(4); k > 0; k--) {
        const e = r.bytes(160);
        if (store.add(e, TILL, clock.t) === "stored") added.push(e);
      }
      if (r.chance(0.04)) log(`  stuck ${(chain.censorPosts = !chain.censorPosts)}`);
      // A send outage: every broadcast lost, for up to 4 s. The margin (30 s) is the poster's whole budget for a
      // cancel to reach a block: two tick gaps (14 s), an outage, a block's latency (3 s). More than that can end in
      // a refusal with any poster: outside normal running, and reported as such.
      if (chain.dropBroadcasts && clock.t >= outageUntil) log(`  outage over ${(chain.dropBroadcasts = false)}`);
      if (!chain.dropBroadcasts && r.chance(0.04)) {
        chain.dropBroadcasts = true;
        outageUntil = clock.t + (1 + r.int(4)) * 1000;
        log(`  send outage until ${outageUntil / 1000}`);
      }
      if (r.chance(0.02)) log(`  simulate fails ${(chain.simulateFails = !chain.simulateFails)}`);
      if (r.chance(0.03)) log(`  base fee ${(chain.baseFeeWei = chain.baseFeeWei === 5_000_000n ? 80_000_000n : 5_000_000n)}`);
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
      if (r.chance(0.04)) {
        // The other poster set lands some of the entries it was handed too.
        const known = [...store.entries.values()];
        if (known.length) {
          const carried = known[r.int(known.length)]!;
          chain.external(buildBatch(Array.from({ length: 25 }, (_, k) => (k === 0 ? carried.entry : r.bytes(160)))), OTHER);
          log(`  the other set lands ${short(carried.id)} (${carried.state}${carried.root ? " in " + short(carried.root) : ""}), block ${chain.latestBlock}`);
        }
      }
      if (r.chance(0.04)) {
        const depth = Math.min(1 + r.int(3), Number(chain.latestBlock - chain.safeBlock));
        if (depth > 0) {
          const reinject = r.chance(0.5);
          chain.reorgUnsafe(depth, reinject);
          log(`  reorg ${depth} blocks, reinject ${reinject}, head ${chain.latestBlock}`);
        }
      }
      // A slow poster: a tick missed now and then, never two in a row.
      if (skipped || r.chance(0.9)) {
        await tick();
        skipped = false;
      } else skipped = true;
      // Time passes between a send and the block that may carry it.
      if (r.chance(0.3)) clock.t += r.int(4) * 1000;
      if (r.chance(0.6)) {
        const before = chain.landed.length;
        chain.mine();
        if (chain.landed.length > before) log(`  mined block ${chain.latestBlock}: ${chain.landed.slice(before).map((b) => short(toHex(b.root))).join(",")}`);
      }
      if (r.chance(0.15)) {
        const to = chain.latestBlock - BigInt(r.int(3));
        if (to >= chain.safeBlock) chain.makeSafe(to);
      }
      if (r.chance(0.08)) chain.finaliseAt(chain.safeBlock);
      if (r.chance(0.02)) {
        log(`  restart`);
        store.close();
        store = Store.open(dir);
        engine = new Engine(store, chain, CFG, () => clock.t, rnd);
        try {
          await engine.init();
        } catch (e) {
          problems.push(`seed ${seed}: restart refused ${(e as Error).message}`);
        }
      }
    }

    // A calm spell: no faults, the poster ticks, blocks come and go safe and final.
    Object.assign(chain, { censorPosts: false, dropBroadcasts: false, simulateFails: false, baseFeeWei: 5_000_000n });
    for (let s = 0; s < 200 && problems.length === 0; s++) {
      clock.t += 2000;
      await tick();
      chain.mine();
      if (s % 3 === 2) chain.finalise();
    }

    // D10a accepts one refusal: a third party lands our signed post first and our own copy, not yet replaced, is
    // refused BadSeq with the same payload as the batch that landed (it shows nothing). Every other one is a failure.
    const ours_ = chain.refused.filter((x) => x.nonce !== null);
    const frontRun = (x: (typeof ours_)[number]) => x.reason === "BadSeq" && chain.landed.some((b) => toHex(b.root) === x.root && b.blockNumber <= x.block);
    stats.frontRunRefusals += ours_.filter(frontRun).length;
    const refused = ours_.filter((x) => !frontRun(x));
    if (refused.length) problems.push(`seed ${seed}: ${refused.length} of our posts mined refused (${refused.map((x) => x.reason).join(", ")})`);
    if (problems.length === 0) {
      const own = chain.landed.filter((b) => ours.has(toHex(b.poster) as Hex));
      const ownIds = own.flatMap((b) => payloadIds(b.payload));
      if (new Set(ownIds).size !== ownIds.length) problems.push(`seed ${seed}: a place landed twice in our own batches`);
      // A Post of ours lands a place that was already in another batch of either set, safe, when the operator first
      // saw that Post: the same bytes went out again after one of them had landed elsewhere (the race of a post
      // already out is allowed; signing again after the poster could know is not).
      chain.landed.forEach((b, i) => {
        if (!ours.has(toHex(b.poster) as Hex)) return;
        const safeAt = chain.safeCountAtPost.get(`${toHex(b.root)}:${b.deadline}`)!;
        const ids = new Set(payloadIds(b.payload));
        const before = chain.landed.slice(0, Math.min(i, safeAt)).find((o) => sides.has(toHex(o.poster)) && payloadIds(o.payload).some((id) => ids.has(id)));
        if (before) problems.push(`seed ${seed}: ${short(toHex(b.root))} signed after ${short(toHex(before.root))}, which carries one of its places, was safe`);
      });
      const finalIds = new Set(chain.landed.slice(0, chain.finalCount).flatMap((b) => payloadIds(b.payload)));
      const missing = added.filter((e) => !finalIds.has(entryId(e)));
      if (missing.length) problems.push(`seed ${seed}: ${missing.length} of ${added.length} entries never reached the final stream`);
      if (store.entries.size !== 0) problems.push(`seed ${seed}: ${store.entries.size} entries still waiting after the calm spell`);
    }
    store.close();
    stats.shown += shown.length;
    stats.landed += chain.landed.length;
    return problems;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Totals over every schedule run in this process, for the report. */
export const stats = { shown: 0, landed: 0, frontRunRefusals: 0 };
