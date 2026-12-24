// What a door reads after a rush: the whole stream, records and payloads, from two operators on a local chain, each
// checked as a door checks it. Counts calls and bytes, and times the reader's own work. Prints one JSON line a size.
// A measurement, not a test. Development only.
//
//   node --expose-gc --import tsx test/load/door.ts 2000 20000
//
// Needs anvil and a forge build. The operators answer at once: a real door adds its network's time, about its bytes
// over its line speed plus its calls over what its operators allow a second.

import { randomBytes } from "node:crypto";
import { httpTransport, syncStream, type Transport } from "../../../src/chain/index.ts";
import { TEST_CHAIN_ID, TEST_POOL } from "../../../scripts/lib/fixtures.ts";
import { installContracts, postCalldata, startAnvil } from "../../../scripts/lib/anvil.ts";

const sizes = process.argv.slice(2).map(Number);
const PER_BLOCK = 20;
const a = await startAnvil();
try {
  await installContracts(a);
  const who = Array.from({ length: PER_BLOCK }, () => new Uint8Array(randomBytes(20)));
  for (const w of who) await a.fund(w);
  await a.rpc("evm_setAutomine", [false]);
  let posted = 0;
  for (const size of sizes) {
    const t0 = performance.now();
    for (; posted < size; posted += PER_BLOCK) {
      await Promise.all(who.map((w) => a.submit(w, TEST_POOL, postCalldata(new Uint8Array(randomBytes(4000))), 400_000n)));
      await a.rpc("evm_mine", []);
    }
    const setupMs = performance.now() - t0;
    await a.finalise();
    const seen = { requests: 0, calls: 0, bytes: 0 };
    const counted = (): Transport => {
      const inner = httpTransport(a.url, { callsPerSecond: Infinity });
      return {
        send: async (body, signal) => {
          seen.requests++;
          seen.calls += Array.isArray(body) ? body.length : 1;
          const r = await inner.send(body, signal);
          seen.bytes += JSON.stringify(r).length;
          return r;
        },
      };
    };
    const gc = (globalThis as { gc?: () => void }).gc ?? (() => {});
    gc();
    const before = process.memoryUsage();
    const cpu = process.cpuUsage();
    const t = performance.now();
    const got = await syncStream([{ name: "a", transport: counted() }, { name: "b", transport: counted() }], { chainId: TEST_CHAIN_ID, stream: TEST_POOL });
    const ms = Math.round(performance.now() - t);
    const spent = process.cpuUsage(cpu);
    const after = process.memoryUsage();
    const mb = (n: number) => Math.round(n / 1e6);
    console.log(JSON.stringify({ batches: got.batches.length, payloads: got.batches.filter((b) => b.payload).length, ms, cpuMs: Math.round((spent.user + spent.system) / 1000), ...seen, bytes: undefined, downMB: mb(seen.bytes), keptMB: mb(after.heapUsed + after.arrayBuffers - before.heapUsed - before.arrayBuffers), setupMs: Math.round(setupMs) }));
  }
} finally {
  a.stop();
}
