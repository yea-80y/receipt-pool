// The test chain itself: anvils started at the same moment (test files run at once) never share a port or a chain, and
// an anvil that does not come up is an error, never another process answering at the address. Needs anvil.

import { test } from "node:test";
import assert from "node:assert/strict";
import { startAnvil, type Anvil } from "../../scripts/lib/anvil.ts";

const WHO = "0x00000000000000000000000000000000000a0b1c";

test("anvils started at once: each on its own port, each its own chain (a block mined or a balance set on one is on no other)", async () => {
  const n = 12;
  const all: Anvil[] = [];
  try {
    const started = await Promise.allSettled(Array.from({ length: n }, () => startAnvil()));
    for (const s of started) if (s.status === "fulfilled") all.push(s.value);
    assert.equal(all.length, n, `every anvil started: ${started.filter((s) => s.status === "rejected").map((s) => String((s as PromiseRejectedResult).reason)).join("; ")}`);
    assert.equal(new Set(all.map((a) => a.url)).size, n, "no two share an address");
    await Promise.all(all.map((a, k) => a.rpc("anvil_mine", [`0x${(k + 1).toString(16)}`, "0x1"])));
    await Promise.all(all.map((a, k) => a.rpc("anvil_setBalance", [WHO, `0x${(1000 + k).toString(16)}`])));
    for (const [k, a] of all.entries()) {
      assert.equal(BigInt(await a.rpc("eth_blockNumber")), BigInt(k + 1), `anvil ${k}: its own blocks only`);
      assert.equal(BigInt(await a.rpc("eth_getBalance", [WHO, "latest"])), BigInt(1000 + k), `anvil ${k}: its own state only`);
    }
  } finally {
    for (const a of all) a.stop();
  }
});

test("an anvil that exits before it listens is an error at once, never taken for a chain", async () => {
  const t0 = Date.now();
  await assert.rejects(startAnvil(["--block-time", "not-a-number"]), /anvil exited/);
  assert.ok(Date.now() - t0 < 10_000, "refused when the process ended, not after a wait");
});
