// What a long history costs a restart: a journal of so many batches, all final, opened again. Prints one JSON line.
// A measurement, not a test. Development only.
//
//   node --expose-gc --import tsx test/load/history.ts 20000

import { closeSync, mkdtempSync, openSync, writeSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fromHex } from "../../../src/index.ts";
import { Store, entryId } from "../../src/store.ts";
import { TILL } from "../fake-chain.ts";

const batches = Number(process.argv[2] ?? 20_000);
const hex = (n: number) => `0x${randomBytes(n).toString("hex")}`;
const POSTER = hex(20);
const dir = mkdtempSync(join(tmpdir(), "rp-history-"));
const fd = openSync(join(dir, "journal"), "w", 0o600);
for (let i = 0; i < batches; i++) {
  const [root, payload, sig] = [hex(32), hex(4000), hex(65)];
  const entries = Array.from({ length: 18 }, () => hex(160));
  const ids = Array.from({ length: 25 }, (_, k) => (k < 18 ? entryId(fromHex(entries[k]!)) : hex(32)));
  const tx = { tx: hex(32), raw: hex(4400), maxFee: "11000000", prio: "1000000" };
  const recs = [
    ...entries.map((e) => ({ t: "add", e, src: TILL, at: i })),
    { t: "freeze", root, slot: `b:x:${i}`, payload, entries, key: i % 8, at: i },
    { t: "attempt", root, seq: Math.floor(i / 8), deadline: "1000", sig, nonce: Math.floor(i / 8), ...tx },
    { t: "public", root },
    { t: "bind", root },
    { t: "fin", poster: POSTER, index: i, root, ids, count: i + 1, fp: hex(32), block: String(i), time: String(i), at: String(i) },
  ];
  writeSync(fd, recs.map((r) => JSON.stringify(r) + "\n").join(""));
}
closeSync(fd);
const gc = (globalThis as { gc?: () => void }).gc ?? (() => {});
gc();
const before = process.memoryUsage();
const t = performance.now();
const store = Store.open(dir);
const openMs = Math.round(performance.now() - t);
gc();
const after = process.memoryUsage();
const mb = (n: number) => Math.round(n / 1e6);
console.log(JSON.stringify({ batches, journalMB: mb(store.journalBytes), openMs, heapMB: mb(after.heapUsed - before.heapUsed), rssMB: mb(after.rss), open: store.openBatches().length, entries: store.entries.size }));
store.close();
