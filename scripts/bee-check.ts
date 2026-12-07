// Checks the vectors' Swarm addresses against a real Bee: uploads each chunk with POST /chunks
// (span || payload), compares the address Bee returns with the vector's root, and reads it back.
// For a local test cluster only: refuses any host that is not this machine, and port 1633 (Bee's default
// API port), so a real node that happens to run here is never written to.
// Use fdp-play's default four workers: in a one-worker cluster the worker never leaves warm-up and uploads hang.
//
//   node --import tsx scripts/bee-check.ts --bee http://127.0.0.1:11633 --batch <postage batch id>

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { concat, equal, fromHex, spanLE } from "../src/index.ts";

const DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
const load = (f: string): any => JSON.parse(readFileSync(join(DIR, f), "utf8"));

function arg(name: string): string {
  const k = process.argv.indexOf(`--${name}`);
  const v = k >= 0 ? process.argv[k + 1] : undefined;
  if (!v) throw new Error(`--${name} is required`);
  return v;
}

function checkTarget(raw: string): URL {
  const url = new URL(raw);
  const port = url.port || (url.protocol === "https:" ? "443" : "80");
  if (port === "1633") {
    throw new Error("refusing port 1633, Bee's default: it may be a real node. Use a local test cluster on another port");
  }
  if (!["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)) {
    throw new Error(`refusing ${url.hostname}: local test cluster only`);
  }
  return url;
}

async function main() {
  const bee = checkTarget(arg("bee"));
  const batch = arg("batch");
  if (!/^[0-9a-f]{64}$/.test(batch)) throw new Error("--batch must be 64 lowercase hex characters");

  const b = load("batch.json");
  const s = load("stamps.json");
  const chunks = [
    { name: "batch.json payload", payload: fromHex(b.payload), root: b.root },
    { name: "zero batch", payload: new Uint8Array(4000), root: b.zeroBatchRoot },
    { name: "stamps.json list chunk", payload: fromHex(s.listPayload), root: s.listRoot },
    { name: "stamps.json batch", payload: fromHex(s.proof.batchPayload), root: s.proof.batchRoot },
  ];

  let bad = 0;
  for (const c of chunks) {
    const body = concat(spanLE(c.payload.length), c.payload);
    const res = await fetch(new URL("/chunks", bee), {
      method: "POST",
      headers: { "content-type": "application/octet-stream", "swarm-postage-batch-id": batch },
      body: new Uint8Array(body),
    });
    if (!res.ok) throw new Error(`${c.name}: POST /chunks ${res.status} ${await res.text()}`);
    const ref = "0x" + ((await res.json()) as { reference: string }).reference;
    const back = new Uint8Array(await (await fetch(new URL(`/chunks/${ref.slice(2)}`, bee))).arrayBuffer());
    const same = ref === c.root;
    const readBack = equal(back, body);
    console.log(`${same && readBack ? "ok  " : "FAIL"} ${c.name}: bee ${ref}, vector ${c.root}, read back ${readBack}`);
    if (!same || !readBack) bad++;
  }
  console.log(bad ? `${bad} chunk(s) differ` : `all ${chunks.length} chunk addresses match the vectors`);
  process.exit(bad ? 1 : 0);
}

main().catch((e) => {
  console.error(String(e instanceof Error ? e.message : e));
  process.exit(2);
});
