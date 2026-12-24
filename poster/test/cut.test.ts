// A tick cut at any point writes nothing and sends nothing more, and leaves a journal the next tick takes up as it
// is. Every await of a tick is a call through the chain port, or a wait on several of them (the test at the end of
// this file holds engine.ts to that), so a tick's calls, each cut once before it is made and once just after its
// answer, are every place a deadline or a stop can fall. Each scene below is one kind of tick; together they make
// every call the port has.

import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { buildBatch, entryAt, equal, toHex, type Bytes } from "../../src/index.ts";
import { Engine, ROLE_DEFAULTS, SEND_DEFAULTS, type EngineConfig } from "../src/engine.ts";
import { DEFAULT_SCHEDULE } from "../src/schedule.ts";
import { Store } from "../src/store.ts";
import { CutPort, type CutMode } from "./cut-chain.ts";
import { FakeChain, TILL, TILLS, posterAddress } from "./fake-chain.ts";

type Hex = `0x${string}`;
const W = 600;
const T0 = 1000 * W * 1000 + 1000;
const OTHER = posterAddress(9);
const CFG: EngineConfig = { schedule: DEFAULT_SCHEDULE, priorityFeeWei: 1_000_000n, gasLimit: 250_000n, ...SEND_DEFAULTS, marginSeconds: 30, ...ROLE_DEFAULTS, tills: TILLS, otherKeys: [toHex(OTHER) as Hex] };

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function setup(keys: number) {
  const dir = mkdtempSync(join(tmpdir(), "rp-cut-"));
  dirs.push(dir);
  const clock = { t: T0 };
  const chain = new FakeChain(keys, () => clock.t);
  const cut = new CutPort(chain);
  let store = Store.open(dir);
  let engine = new Engine(store, cut.port, CFG, () => clock.t);
  await engine.init();
  return {
    dir,
    chain,
    cut,
    clock,
    es: [] as Bytes[],
    at: (w: number, s: number) => (clock.t = ((1000 + w) * W + s) * 1000),
    /** A tick no cut falls in. */
    tick: () => engine.tick({ signal: cut.arm(null) }),
    /** A tick cut at its call `i`. */
    cutTick: (i: number, mode: CutMode) => engine.tick({ signal: cut.arm(i, mode) }),
    restart: async () => {
      cut.arm(null);
      store.close();
      store = Store.open(dir);
      engine = new Engine(store, cut.port, CFG, () => clock.t);
      await engine.init();
    },
    get store() {
      return store;
    },
    get engine() {
      return engine;
    },
  };
}
type P = Awaited<ReturnType<typeof setup>>;

const entry = () => new Uint8Array(randomBytes(160));
const carrying = (e: Bytes) => buildBatch(Array.from({ length: 25 }, (_, k) => (k === 4 ? e : entry())));
const occurrences = (chain: FakeChain, e: Bytes) =>
  chain.landed.reduce((n, b) => n + Array.from({ length: 25 }, (_, k) => k).filter((k) => equal(entryAt(b.payload, k), e)).length, 0);
const journal = (p: P) => readFileSync(join(p.dir, "journal"), "utf8").split("\n").filter(Boolean);

/** Entries handed in, and the first tick posting them into a pool that mines no post. */
async function posted(p: P, n = 3): Promise<void> {
  for (let k = 0; k < n; k++) p.es.push(entry());
  for (const e of p.es) p.store.add(e, TILL, T0);
  p.chain.censorPosts = true;
  await p.tick();
}

interface Scene {
  name: string;
  keys: number;
  /** The state before the tick that is cut. */
  before: (p: P) => Promise<void>;
  /** Calls the tick must make, or the scene is not the tick it says it is. */
  makes: string[];
  /** Undoes what `before` did to the fake's behaviour, after the cut tick. */
  after?: (p: P) => void;
}

const SCENES: Scene[] = [
  {
    name: "a new post",
    keys: 1,
    before: async (p) => {
      for (let k = 0; k < 3; k++) p.es.push(entry());
      for (const e of p.es) p.store.add(e, TILL, T0);
    },
    makes: ["posters", "baseFee", "nonce", "signPost", "signPostFor", "simulate", "broadcast"],
  },
  {
    name: "new posts on two keys at once, a landing of each key remembered",
    keys: 2,
    before: async (p) => {
      p.store.addBooking({ id: `${TILL}-due`, start: T0 / 1000 - 3600, supply: 36, count: 6, till: TILL }, T0);
      for (let i = 0; i < 2; i++) {
        await p.tick();
        p.chain.mine();
        p.at(0, 3 + 3 * i);
      }
      for (let k = 0; k < 30; k++) p.es.push(entry());
      for (const e of p.es) p.store.add(e, TILL, T0);
    },
    makes: ["landedOwn", "shows", "signPost", "signPostFor", "simulate", "broadcast"],
  },
  {
    name: "a post at its margin, cancelled by the clock, two keys",
    keys: 2,
    before: async (p) => {
      await posted(p);
      p.at(0, 270);
    },
    makes: ["signCancel", "broadcast", "posters"],
  },
  {
    name: "a new post whose simulation is refused: cancelled as it is signed",
    keys: 1,
    before: async (p) => {
      for (let k = 0; k < 3; k++) p.es.push(entry());
      for (const e of p.es) p.store.add(e, TILL, T0);
      p.chain.simulate = async () => "BadSeq";
    },
    makes: ["signPost", "signPostFor", "simulate", "signCancel", "broadcast"],
    after: (p) => {
      delete (p.chain as { simulate?: unknown }).simulate;
    },
  },
  {
    name: "a post landed at the latest block, not yet safe: its receipts free the key for the next",
    keys: 1,
    before: async (p) => {
      p.es.push(entry());
      p.store.add(p.es[0]!, TILL, T0);
      await p.tick();
      p.chain.mine();
      p.at(0, 3);
    },
    makes: ["landedOwn"],
  },
  {
    name: "a cancel took the post's nonce: receipts asked for its bytes, the journal's cancel sent again",
    keys: 1,
    before: async (p) => {
      await posted(p);
      p.at(0, 270);
      await p.tick();
      p.chain.mine();
      p.at(0, 271);
    },
    makes: ["broadcast", "mined"],
  },
  {
    name: "a post still out, the other set's batch carrying one of its entries: cancelled at the read",
    keys: 1,
    before: async (p) => {
      await posted(p, 4);
      p.at(0, 100);
      p.chain.external(carrying(p.es[0]!), OTHER);
    },
    makes: ["posters", "signCancel", "broadcast"],
  },
  {
    name: "a dead batch with an entry landed in the other set's batch: taken apart",
    keys: 1,
    before: async (p) => {
      await posted(p, 4);
      p.at(0, 270);
      await p.tick();
      p.chain.mine();
      p.chain.external(carrying(p.es[0]!), OTHER);
      p.at(0, 300);
      p.chain.makeSafe();
    },
    makes: ["posters", "nonce"],
  },
  {
    name: "a dead batch at its key's next turn: signed again as the same bytes",
    keys: 1,
    before: async (p) => {
      await posted(p);
      p.at(0, 270);
      await p.tick();
      p.chain.mine();
      p.at(1, 1);
      p.chain.makeSafe();
    },
    makes: ["signPost", "signPostFor", "simulate", "broadcast"],
  },
  {
    name: "a post stuck in the pool: raised at its nonce",
    keys: 1,
    before: async (p) => {
      await posted(p);
      p.at(0, 8);
    },
    makes: ["signPostFor", "simulate", "broadcast"],
  },
];

/** The scene's tick with no cut: the calls it makes, in order. */
async function callsOf(scene: Scene): Promise<string[]> {
  const p = await setup(scene.keys);
  await scene.before(p);
  await p.tick();
  return [...p.cut.calls];
}

test("the scenes' ticks, uncut, make every call the chain port has", async () => {
  const made = new Set<string>();
  for (const scene of SCENES) {
    const calls = await callsOf(scene);
    for (const name of scene.makes) assert.ok(calls.includes(name), `${scene.name}: makes ${name} (made ${calls.join(" ")})`);
    for (const c of calls) made.add(c);
  }
  assert.deepEqual([...made].sort(), ["baseFee", "broadcast", "landedOwn", "mined", "nonce", "posters", "shows", "signCancel", "signPost", "signPostFor", "simulate"]);
});

for (const scene of SCENES) {
  test(`cut at every call, before it and after its answer: ${scene.name}`, async () => {
    const calls = await callsOf(scene);
    for (let i = 0; i < calls.length; i++) {
      for (const mode of ["before", "after"] as const) {
        const where = `${mode} call ${i} (${calls[i]}) of ${calls.join(" ")}`;
        const p = await setup(scene.keys);
        await scene.before(p);
        let lines = -1;
        let sent = -1;
        let asked = 0;
        const lose = p.chain.lose;
        p.chain.lose = (tx) => (asked++, lose?.(tx) ?? null);
        let stepAtCut = "";
        p.cut.onCut = () => {
          lines = journal(p).length;
          sent = asked;
          stepAtCut = (p.engine as unknown as { stepName: string }).stepName;
        };
        const e = await p.cutTick(i, mode).then(
          () => null,
          (e: Error & { step?: string }) => e,
        );
        assert.equal(p.cut.cutCall, calls[i], `${where}: the cut fell there`);
        // The tick ends with the cut's own error, which names the step it was in; no step took it for a failure of
        // its own and went on.
        assert.equal(e?.name, "TickCut", `${where}: ${e?.message}`);
        assert.ok(typeof e!.step === "string" && e!.step.length > 0 && e!.message.includes(e!.step), `${where}: names its step`);
        assert.equal(e!.step, stepAtCut, `${where}: the step the cut fell in, not one the tick went on to`);
        // Nothing asked of an operator from the cut on, and nothing sent.
        assert.deepEqual(p.cut.afterCut, [], `${where}: no request after the cut`);
        assert.equal(asked, sent, `${where}: no send after the cut`);
        // Nothing written from the cut on, but for the attempt of a post whose signing the cut fell in: its batch was
        // frozen before, and a frozen batch is never left without its attempt.
        const written = journal(p).slice(lines);
        assert.ok(written.length <= scene.keys && written.every((l) => (JSON.parse(l) as { t: string }).t === "attempt"), `${where}: wrote ${written.join(" ")}`);
        // With several keys, one may be at its simulation while another's signature is just back.
        const signing = scene.keys > 1 ? ["signPost", "signPostFor", "simulate"] : ["signPost", "signPostFor"];
        if (written.length) assert.ok(signing.includes(calls[i]!), `${where}: an attempt only when the cut fell in its round's signing`);
        for (const x of p.store.openBatches()) assert.ok(x.attempts.length >= 1, `${where}: ${x.root} frozen without an attempt`);

        // The journal as the cut left it is whole: a restart replays it, and the ticks after take it up. Everything
        // handed in lands once and nothing is refused on chain.
        scene.after?.(p);
        p.chain.lose = null;
        p.cut.onCut = null;
        await p.restart();
        await p.tick();
        p.chain.censorPosts = false;
        for (let w = 1; w <= 6; w++) {
          p.chain.mine();
          p.at(w, 1);
          p.chain.makeSafe();
          await p.tick();
          p.chain.mine();
          p.chain.finalise();
          await p.tick();
        }
        for (const x of p.es) assert.equal(occurrences(p.chain, x), 1, `${where}: an entry on chain ${occurrences(p.chain, x)} times`);
        assert.deepEqual(p.chain.refused, [], where);
        assert.equal(p.store.entries.size, 0, `${where}: nothing left waiting`);
        p.store.close();
      }
    }
  });
}

test("a cut tick's next tick starts with the clock's cancels: a post past its margin is cancelled before any read is asked", async () => {
  // Cut at the tick's first read: the clock's cancel has gone; cut before it: nothing has.
  for (const [i, pooled] of [[0, "post"], [2, "cancel"]] as const) {
    const q = await setup(1);
    await posted(q);
    q.at(0, 270);
    await assert.rejects(q.cutTick(i, "before"), { name: "TickCut" });
    assert.equal(q.chain.pooled(0, 0)!.kind, pooled, `cut at call ${i}`);
    for (const tag of ["finalized", "safe", "latest"] as const) q.chain.failReads.add(tag);
    await q.tick();
    assert.deepEqual([q.cut.calls.slice(0, 1), q.chain.pooled(0, 0)!.kind], [[i === 0 ? "signCancel" : "broadcast"], "cancel"], "the first thing the next tick does");
    q.store.close();
  }
});

test("a tick whose signal has already aborted does nothing at all", async () => {
  const p = await setup(1);
  await posted(p);
  p.at(0, 270);
  const lines = journal(p).length;
  const ctl = new AbortController();
  ctl.abort(new Error("stop"));
  p.cut.arm(null);
  await assert.rejects(p.engine.tick({ signal: ctl.signal }), { name: "TickCut" });
  assert.deepEqual([p.cut.calls, journal(p).length], [[], lines]);
  p.store.close();
});

test("engine.ts awaits only what a signal ends, and writes and asks only through the gates that check it", () => {
  const src = readFileSync(new URL("../src/engine.ts", import.meta.url), "utf8");
  const code = src
    .split("\n")
    .map((l, k) => ({ l: l.replace(/\/\/.*$/, ""), n: k + 1 }))
    .filter(({ l }) => !/^\s*(\*|\/\*)/.test(l));
  // Every await is a request through the gate, local signing, one of the engine's own steps, or a wait on several
  // of those. A new kind of await (a sleep, a file) is a place a cut can fall that the tests above do not reach.
  const awaited = /^await (this\.net\.\w+\(|this\.chain\.sign(Post|PostFor|Cancel)\(|this\.(look|run|read|clockCancels|cancelFrom|cancelCarried|survey|upkeep|simulate|sign|signAll|mayTakeApart)\(|all(<[^>]*>)?\(|Promise\.allSettled\(ps\)|ask\(|untilStopped\(|f\(\))/;
  for (const { l, n } of code) {
    for (const m of l.matchAll(/await /g)) assert.match(l.slice(m.index), awaited, `engine.ts:${n} awaits something else: ${l.trim()}`);
  }
  // The journal is written through `this.journal` and the operators asked through `this.net`, which check the
  // signal first. The one write past the gate is the attempt of a post being signed.
  const writes = code.filter(({ l }) => /this\.store\.(freeze|bump|cancel|dead|elsewhere|public|bind|noteUnread|apart|final|attempt)\(/.test(l));
  assert.deepEqual(writes.map(({ l }) => /this\.store\.\w+/.exec(l)![0]), ["this.store.attempt"], `ungated writes at ${writes.map((w) => w.n).join(", ")}`);
  const asks = code.filter(({ l }) => /this\.chain\.(baseFee|nonce|posters|simulate|broadcast|mined|landedOwn|shows)\(/.test(l));
  assert.deepEqual(asks.map((a) => a.n), [], "requests past the gate");
  // And every write the store has is one the gate knows, or it could be called past it unseen.
  const writers = new Set<string>();
  let method = "";
  for (const l of readFileSync(new URL("../src/store.ts", import.meta.url), "utf8").split("\n")) {
    method = /^  (?:private )?(\w+)\(.*\{$/.exec(l)?.[1] ?? method;
    if (l.includes("this.write(")) writers.add(method);
  }
  assert.ok(writers.has("freeze") && writers.has("noteUnread") && writers.size >= 10, `the store's writes were found: ${[...writers].join(" ")}`);
  const gated = /const WRITES = \[([^\]]*)\]/.exec(src)![1]!.split(",").map((s) => s.trim().replace(/"/g, ""));
  const made = [...writers].filter((w) => new RegExp(`this\\.(store|journal)\\.${w}\\(`).test(src));
  assert.deepEqual(made.filter((w) => !gated.includes(w) && w !== "attempt"), [], "a journal write the engine makes that the gate does not hold");
});
