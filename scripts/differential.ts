// Differential test of two readers: generates random streams, reads each with the TypeScript
// reader, has the Python reader (py/read.py) read the same inputs, and compares every output.
//
//   node --import tsx scripts/differential.ts [--streams 200] [--seed 1] [--python python3] [--out DIR]
//
// On any difference it saves each differing stream with both outputs to DIR and exits 1.

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { readEvent } from "../src/index.ts";
import { readInputToJson, readResultToJson, stringify, type J } from "./lib/json.ts";
import { randomStream } from "./lib/random-streams.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function opt(name: string, fallback: string): string {
  const k = process.argv.indexOf(`--${name}`);
  return k >= 0 && process.argv[k + 1] ? process.argv[k + 1]! : fallback;
}

const streams = Number(opt("streams", "200"));
const seed = Number(opt("seed", "1"));
const python = opt("python", "python3");
const given = opt("out", "");
const out = given || mkdtempSync(join(tmpdir(), "receipt-pool-diff-"));
/** Set once a difference is saved in `out`. */
let keep = false;
// A folder of our own making goes on every way out, an early exit or an uncaught throw included, unless it holds a
// saved difference: every run makes one, and they filled the disk.
process.on("exit", () => {
  if (keep) console.log(`what the readers were given and answered is kept in ${out}`);
  else if (!given) rmSync(out, { recursive: true, force: true });
});

const names: string[] = [];
const inputs: J[] = [];
const expected: J[] = [];
const stats = { claim: 0, move: 0, void: 0, reissue: 0, returned: 0, eventUnsupported: 0, slotUnsupported: 0, missing: 0 };
for (let k = 0; k < streams; k++) {
  const s = randomStream(seed * 1_000_003 + k);
  const result = readEvent(s.input);
  names.push(s.name);
  inputs.push(readInputToJson(s.input));
  expected.push(readResultToJson(result));
  for (const a of result.applied) {
    stats[a.rule]++;
    if (a.after.status === "returned") stats.returned++;
  }
  if (result.eventUnsupportedFrom !== null) stats.eventUnsupported++;
  else if (result.slots.some((x) => x.view.kind === "unsupported")) stats.slotUnsupported++;
  if (result.missingFrom !== null) stats.missing++;
}

console.log(
  `${streams} streams (seed ${seed}): applied claim ${stats.claim}, move ${stats.move} (to RETURN ${stats.returned}), ` +
    `void ${stats.void}, reissue ${stats.reissue}; event unsupported ${stats.eventUnsupported}, ` +
    `slot unsupported ${stats.slotUnsupported}, missing ${stats.missing}`,
);

const inFile = join(out, "inputs.json");
const outFile = join(out, "python-outputs.json");
writeFileSync(inFile, JSON.stringify(inputs));
const run = spawnSync(python, [join(ROOT, "py", "read.py"), inFile, outFile], { encoding: "utf8", maxBuffer: 1 << 26 });
if (run.status !== 0) {
  console.error(`the Python reader failed (exit ${run.status}):\n${run.stderr}`);
  process.exit(2);
}
const actual = JSON.parse(readFileSync(outFile, "utf8")) as J[];

let diffs = 0;
for (let k = 0; k < streams; k++) {
  if (isDeepStrictEqual(actual[k], expected[k])) continue;
  diffs++;
  const file = join(out, `diff-${names[k]!.replace(/\//g, "-")}.json`);
  writeFileSync(file, stringify({ name: names[k]!, input: inputs[k]!, typescript: expected[k]!, python: actual[k] ?? null }));
  keep = true;
  console.log(`DIFF ${names[k]} -> ${file}`);
}
console.log(diffs ? `${diffs} stream(s) differ` : "the two readers agree on every stream");
process.exit(diffs ? 1 : 0);
