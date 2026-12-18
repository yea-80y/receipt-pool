// Each poster's records are read at the same time, a few at a time, and the read is exactly the one made poster
// after poster: every bound checked before any record is asked, the same operator used for each poster, the same
// failure (the first poster's in order, a caller's stop before any other), and nothing left running behind a read
// that throws. Needs anvil and a forge build.

import { afterEach, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { buildBatch, toHex, type Bytes } from "../../src/index.ts";
import { OWN_START, Stopped, SyncError, httpTransport, syncPosters, syncStream, type Transport } from "../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testAddress } from "../../scripts/lib/fixtures.ts";
import { installContracts, post, startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";
import { LOCAL, isCall, operators, type Req } from "./operators.ts";

let a: Anvil;
beforeEach(async () => {
  a = await startAnvil();
  await installContracts(a);
});
afterEach(() => a?.stop());

const TARGET = { chainId: TEST_CHAIN_ID, stream: TEST_POOL };
const OWN = "ownRecords(address,uint48,uint48)";
const askedFor = (req: Req) => "0x" + String(req.params[0].data).slice(2 + 8 + 24, 2 + 8 + 64);
const batch = () => buildBatch(Array.from({ length: 25 }, () => new Uint8Array(randomBytes(160))));
const kindOf = (e: unknown) => (e instanceof SyncError ? e.kind : e instanceof Stopped ? "stopped" : String(e));

type Change = { result: string } | { error: { code: number; message: string } };
/**
 * An operator over the node. Its ownRecords requests wait `ms(poster)` first (default 30), their answers may be
 * changed per poster, and they are written down: the posters asked, the most in flight, when the last one ended.
 */
function watched(opts: { ms?: (poster: string) => number; change?: (poster: string, result: string) => Change | undefined } = {}) {
  const inner = httpTransport(a.url, LOCAL);
  const seen = { asked: [] as string[], inFlight: 0, most: 0, lastEnd: 0 };
  const t: Transport = {
    async send(body, signal) {
      const reqs = body as Req[];
      const own = reqs.filter((r) => isCall(r, OWN));
      if (own.length === 0) return inner.send(body, signal);
      for (const r of own) seen.asked.push(askedFor(r));
      seen.inFlight++;
      seen.most = Math.max(seen.most, seen.inFlight);
      try {
        await new Promise((r) => setTimeout(r, Math.max(...own.map((r) => opts.ms?.(askedFor(r)) ?? 30))));
        const real = (await inner.send(body)) as { id: number; result?: string }[];
        return real.map((res) => {
          const req = reqs.find((r) => r.id === res.id)!;
          const c = isCall(req, OWN) && res.result !== undefined ? opts.change?.(askedFor(req), res.result) : undefined;
          return c === undefined ? res : { jsonrpc: "2.0", id: res.id, ...c };
        });
      } finally {
        seen.inFlight--;
        seen.lastEnd = performance.now();
      }
    },
  };
  return { t, seen };
}

/** Records that do not fold (cut to nothing), or that name another poster: each fails that poster on an operator. */
const cut = (): Change => ({ result: "0x" });
const misnamed = (poster: string, result: string): Change => ({ result: result.split(poster.slice(2)).join("11".repeat(20)) });

async function postersWithBatches(n: number, label: string, each = 1): Promise<Bytes[]> {
  const posters = Array.from({ length: n }, (_, k) => testAddress(`at-once/${label}/${k}`));
  for (let round = 0; round < each; round++) for (const p of posters) await post(a, p, batch());
  await a.finalise();
  return posters;
}

test("posters' records are asked at the same time, at most 8 at once, and give the read made one after another", async () => {
  const posters = await postersWithBatches(10, "together", 2);
  const all = await syncStream(operators(a.url), TARGET, { recordsOnly: true });
  for (const n of [1, 3, 8, 10]) {
    const x = watched();
    const y = watched();
    const got = await syncPosters(operators(a.url, x.t, y.t), TARGET, posters.slice(0, n), [], { recordsOnly: true });
    assert.equal(x.seen.most, Math.min(n, 8), `${n} posters: most at once`);
    assert.equal(y.seen.asked.length, 0, "the other operator is not asked");
    assert.equal(got.posters.length, n);
    for (const [k, p] of got.posters.entries()) {
      assert.equal(toHex(p.poster), toHex(posters[k]!));
      const want = all.batches.filter((b) => toHex(b.poster) === toHex(posters[k]!));
      assert.deepEqual(p.batches.map((b) => [b.index, toHex(b.root)]), want.map((b) => [b.index, toHex(b.root)]));
      assert.equal(p.count, 2);
    }
  }
});

test("every poster's bound is checked before any poster's records are asked", async () => {
  const posters = await postersWithBatches(3, "bounds");
  const beyond = { count: 2, fingerprint: OWN_START.fingerprint };
  for (const [from, kind, opts] of [
    [[OWN_START, OWN_START, beyond], "head-below-checkpoint", {}],
    [[], "too-many-own-batches", { maxOwnBatches: 0 }],
  ] as const) {
    const x = watched();
    const y = watched();
    await assert.rejects(syncPosters(operators(a.url, x.t, y.t), TARGET, posters, [...from], { recordsOnly: true, ...opts }), (e: unknown) => kindOf(e) === kind);
    assert.deepEqual([x.seen.asked, y.seen.asked], [[], []], `${kind}: no records asked`);
  }
});

test("per poster, the operator after operator fallback and the fold check stay: a poster failing at the first operator is read from the second", async () => {
  const [A, B] = await postersWithBatches(2, "fallback", 2);
  const honest = await syncPosters(operators(a.url), TARGET, [A!, B!], [], { recordsOnly: true });
  for (const failing of [A!, B!]) {
    for (const how of ["error", "cut", "misnamed"] as const) {
      const x = watched({
        change: (p, res) => (p !== toHex(failing) ? undefined : how === "error" ? { error: { code: -32000, message: "execution reverted" } } : how === "cut" ? cut() : misnamed(p, res)),
      });
      const y = watched();
      const got = await syncPosters(operators(a.url, x.t, y.t), TARGET, [A!, B!], [], { recordsOnly: true });
      assert.deepEqual(got.posters, honest.posters, `${how}`);
      assert.deepEqual(y.seen.asked, [toHex(failing)], `${how}: only the failed poster's records asked again, of the other operator`);
    }
  }
});

test("a failed read: the first poster's failure in order, whichever comes first in time; a later poster failing while an earlier one succeeds, and the reverse", async () => {
  const posters = await postersWithBatches(10, "first", 1);
  const [p0, p1] = [toHex(posters[0]!), toHex(posters[1]!)];
  // Poster 0's records do not fold, and come late; poster 1's name another poster, at once: from both operators. The
  // others take 100 ms, so poster 1 has failed before any place frees up.
  const change = (p: string, res: string) => (p === p0 ? cut() : p === p1 ? misnamed(p, res) : undefined);
  const ms = (p: string) => (p === p0 ? 150 : p === p1 ? 5 : 100);
  const read = (list: Bytes[]) => {
    const x = watched({ ms, change });
    const y = watched({ ms, change });
    return { x, y, p: syncPosters(operators(a.url, x.t, y.t), TARGET, list, [], { recordsOnly: true }) };
  };
  const both = read(posters);
  await assert.rejects(both.p, (e: unknown) => kindOf(e) === "own-records-do-not-reach-head" && (e as Error).message.includes(p0));
  // Posters 8 and 9 were waiting for a place when poster 1 failed: never started.
  assert.ok(!both.x.seen.asked.includes(toHex(posters[8]!)) && !both.x.seen.asked.includes(toHex(posters[9]!)), "none started after a failure");
  const later = read(posters.slice(1));
  await assert.rejects(later.p, (e: unknown) => kindOf(e) === "own-record-out-of-place");
  // A later poster failing while an earlier one succeeds, and the reverse.
  await assert.rejects(read([posters[2]!, posters[1]!]).p, (e: unknown) => kindOf(e) === "own-record-out-of-place");
  await assert.rejects(read([posters[0]!, posters[2]!]).p, (e: unknown) => kindOf(e) === "own-records-do-not-reach-head" && (e as Error).message.includes(p0));
});

test("a read that throws has let every poster's read it started settle first; a caller's stop beats any other failure", async () => {
  const posters = await postersWithBatches(3, "settle", 1);
  const [p0, p1] = [toHex(posters[0]!), toHex(posters[1]!)];
  // Poster 0 fails at once on both operators; poster 1 takes 200 ms and succeeds.
  const x = watched({ ms: (p) => (p === p1 ? 200 : 5), change: (p) => (p === p0 ? cut() : undefined) });
  const y = watched({ ms: () => 5, change: (p) => (p === p0 ? cut() : undefined) });
  let thrownAt = 0;
  await assert.rejects(
    syncPosters(operators(a.url, x.t, y.t), TARGET, posters.slice(0, 2), [], { recordsOnly: true }).finally(() => (thrownAt = performance.now())),
    (e: unknown) => kindOf(e) === "own-records-do-not-reach-head",
  );
  assert.equal(x.seen.inFlight + y.seen.inFlight, 0, "nothing still running when it threw");
  assert.ok(thrownAt >= x.seen.lastEnd, "it threw after poster 1's read had ended");

  // Poster 0 fails at once; the caller stops while poster 1 is still being read: the stop is what the read throws.
  const ctl = new AbortController();
  const stop = new Stopped("cut");
  const s = watched({ ms: (p) => (p === p1 ? 300 : 5), change: (p) => (p === p0 ? cut() : undefined) });
  const t = watched({ ms: () => 5, change: (p) => (p === p0 ? cut() : undefined) });
  setTimeout(() => ctl.abort(stop), 100);
  const got = await syncPosters(operators(a.url, s.t, t.t), TARGET, posters.slice(0, 2), [], { recordsOnly: true, signal: ctl.signal }).then(
    () => "returned",
    (e: unknown) => e,
  );
  assert.equal(got, stop);
});

test("headsAgeMs: how long before the read returned the block's answers arrived, at least the time its records then took", async () => {
  const posters = await postersWithBatches(2, "age", 1);
  for (const extra of [0, 250]) {
    const x = watched({ ms: () => extra });
    const r = await syncPosters(operators(a.url, x.t, x.t), TARGET, posters, [], { recordsOnly: true });
    assert.ok(r.headsAgeMs !== undefined && r.headsAgeMs >= extra && r.headsAgeMs < extra + 2_000, `extra ${extra}: ${r.headsAgeMs}`);
  }
  // The stream's read too: its payloads asked after the block's answers.
  const slow = httpTransport(a.url, LOCAL);
  const late: Transport = {
    async send(body, signal) {
      if ((body as Req[]).some((r) => r.method === "eth_getLogs" || (r.method === "eth_getBlockByNumber" && r.params[1] === true))) await new Promise((r) => setTimeout(r, 200));
      return slow.send(body, signal);
    },
  };
  const s = await syncStream(operators(a.url, late, late), TARGET);
  assert.ok(s.batches.every((b) => b.payload !== null));
  assert.ok(s.headsAgeMs !== undefined && s.headsAgeMs >= 200, `stream: ${s.headsAgeMs}`);
});
