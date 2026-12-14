// Differential test of the two schema 2 readers: generates random streams, reads each with the TypeScript reader, has
// the Python reader (py/read_v2.py) read the same inputs, and compares every field of every result. An input one side
// refuses must be refused by the other too.
//
//   node --import tsx scripts/differential-v2.ts [--streams 300] [--seed 1] [--python python3] [--jobs 8] [--out DIR]
//                                                [--reader py/read_v2.py]
//
// On any difference it shrinks the first differing stream as far as it still differs, saves it with both results to
// DIR, prints it and exits 1. Either way it prints how often each part of the rule was exercised.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { BATCH_ENTRIES, buildBatch, chunkAddress, entryAt, fromHex, readEventV2, toHex } from "../src/index.ts";
import { fillerFor } from "./lib/fixtures.ts";
import { readInputV2FromJson, readResultV2ToJson } from "./lib/json-v2.ts";
import { stringify, type J } from "./lib/json.ts";
import { randomStreamV2 } from "./lib/random-streams-v2.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function opt(name: string, fallback: string): string {
  const k = process.argv.indexOf(`--${name}`);
  return k >= 0 && process.argv[k + 1] ? process.argv[k + 1]! : fallback;
}

const streams = Number(opt("streams", "300"));
const seed = Number(opt("seed", "1"));
const python = opt("python", "python3");
/** Another copy of the Python reader, to check that a change to it is caught. */
const reader = opt("reader", join(ROOT, "py", "read_v2.py"));
const jobs = Math.max(1, Number(opt("jobs", String(Math.min(8, availableParallelism())))));
const out = opt("out", "") || mkdtempSync(join(tmpdir(), "receipt-pool-diff-v2-"));
mkdirSync(out, { recursive: true });

type Stats = Record<string, number>;

function tsRead(j: J): J {
  try {
    return readResultV2ToJson(readEventV2(readInputV2FromJson(j)));
  } catch (e) {
    return { error: (e as Error).message };
  }
}

const isError = (x: J): boolean => typeof x === "object" && x !== null && !Array.isArray(x) && "error" in x;

/** Equal results, or both refusals (the two sides word their reasons differently). */
function agree(a: J, b: J): boolean {
  if (isError(a) || isError(b)) return isError(a) && isError(b);
  return isDeepStrictEqual(a, b);
}

function runPython(args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    const p = spawn(python, args, { stdio: ["ignore", "ignore", "pipe"] });
    let err = "";
    p.stderr.on("data", (d) => (err += d));
    p.on("error", reject);
    p.on("close", (code) => (code === 0 ? resolve() : reject(new Error(`the Python reader failed (exit ${code}):\n${err}`))));
  });
}

let calls = 0;

/** The Python reader's results for `inputs`, read in `jobs` processes at once, and its counts over all of them. */
async function pythonRead(inputs: J[]): Promise<{ outputs: J[]; stats: Stats }> {
  const dir = join(out, `python-${calls++}`);
  mkdirSync(dir, { recursive: true });
  const parts: number[][] = Array.from({ length: Math.min(jobs, inputs.length) }, () => []);
  inputs.forEach((_, k) => parts[k % parts.length]!.push(k));
  await Promise.all(
    parts.map((idx, c) => {
      writeFileSync(join(dir, `in-${c}.json`), JSON.stringify(idx.map((k) => inputs[k])));
      return runPython([reader, join(dir, `in-${c}.json`), join(dir, `out-${c}.json`), join(dir, `stats-${c}.json`)]);
    }),
  );
  const outputs: J[] = new Array(inputs.length);
  const stats: Stats = {};
  parts.forEach((idx, c) => {
    const got = JSON.parse(readFileSync(join(dir, `out-${c}.json`), "utf8")) as J[];
    idx.forEach((k, i) => (outputs[k] = got[i]!));
    for (const [name, n] of Object.entries(JSON.parse(readFileSync(join(dir, `stats-${c}.json`), "utf8")) as Stats)) stats[name] = (stats[name] ?? 0) + n;
  });
  return { outputs, stats };
}

// ------------------------------------------------------------------ shrinking

const copy = (j: J): any => JSON.parse(JSON.stringify(j));

/** Whether a batch's bytes are the batch its root names, so its entries can be replaced and its root made again. */
function whole(b: any): boolean {
  if (b.payload === null) return false;
  const p = fromHex(b.payload);
  return p.length === 4000 && toHex(chunkAddress(p)) === b.root;
}

function withEntry(b: any, place: number | null, label: string): any {
  const p = fromHex(b.payload);
  const entries = Array.from({ length: BATCH_ENTRIES }, (_, k) => (place === null || k === place ? fillerFor(`shrink/${label}/${k}`) : entryAt(p, k)));
  const payload = buildBatch(entries);
  return { ...b, payload: toHex(payload), root: toHex(chunkAddress(payload)) };
}

/** One way to make an input smaller: `make(j, p)` is the change at position p (or null), `positions(j)` how many there
 * are, and `stay` says that after a change the same position names the next element (it removed one). */
interface Step {
  positions: (j: any) => number;
  make: (j: any, p: number) => any | null;
  stay: boolean;
}

const STEPS: Step[] = [
  {
    // Stop the stream at batch p: the first p that still differs is the shortest.
    positions: (j) => j.count,
    make: (j, k) => {
      const x = copy(j);
      x.count = k;
      x.batches = x.batches.filter((b: any) => b.index < k);
      if (x.seats) x.seats.versionBlocks = x.seats.versionBlocks.filter((_: unknown, i: number) => x.event.versions[i].fromBatch <= k);
      x.event.versions = x.event.versions.filter((v: any) => v.fromBatch <= k);
      x.event.keys = x.event.keys.filter((v: any) => v.fromBatch <= k);
      return x.event.versions.length ? x : null;
    },
    stay: true,
  },
  {
    positions: (j) => (j.event.versions.length > 1 ? j.event.versions.length : 0),
    make: (j, k) => {
      const x = copy(j);
      x.event.versions.splice(k, 1);
      if (x.seats) x.seats.versionBlocks.splice(k, 1);
      return x;
    },
    stay: true,
  },
  {
    positions: (j) => j.event.keys.length,
    make: (j, k) => {
      const x = copy(j);
      x.event.keys.splice(k, 1);
      return x;
    },
    stay: true,
  },
  { positions: (j) => (j.seats !== null ? 1 : 0), make: (j) => ({ ...copy(j), seats: null }), stay: false },
  {
    positions: (j) => (j.seats !== null ? j.seats.sales.length : 0),
    make: (j, k) => {
      const x = copy(j);
      x.seats.sales.splice(k, 1);
      x.seats.sales.forEach((s: any, i: number) => (s.index = i));
      return x;
    },
    stay: true,
  },
  { positions: (j) => (j.hints !== null ? 1 : 0), make: (j) => ({ ...copy(j), hints: null }), stay: false },
  { positions: (j) => (j.covered !== null ? 1 : 0), make: (j) => ({ ...copy(j), covered: null }), stay: false },
  {
    positions: (j) => (j.event.cancelled ? 1 : 0),
    make: (j) => ({ ...copy(j), event: { ...copy(j.event), cancelled: false, cancelledFromBatch: 0 } }),
    stay: false,
  },
  {
    // Leave a batch out (only when batches may be left out).
    positions: (j) => (j.covered !== null ? j.batches.length : 0),
    make: (j, k) => {
      const x = copy(j);
      x.batches.splice(k, 1);
      return x;
    },
    stay: true,
  },
  {
    // Every place of a batch filler.
    positions: (j) => j.batches.length,
    make: (j, k) => {
      if (!whole(j.batches[k])) return null;
      const x = copy(j);
      x.batches[k] = withEntry(x.batches[k], null, `${k}`);
      return x.batches[k].payload !== j.batches[k].payload ? x : null;
    },
    stay: false,
  },
  {
    // One place of a batch filler.
    positions: (j) => j.batches.length * BATCH_ENTRIES,
    make: (j, p) => {
      const k = Math.floor(p / BATCH_ENTRIES);
      if (!whole(j.batches[k])) return null;
      const x = copy(j);
      x.batches[k] = withEntry(x.batches[k], p % BATCH_ENTRIES, `${k}`);
      return x.batches[k].payload !== j.batches[k].payload ? x : null;
    },
    stay: false,
  },
];

/** The index of the first input on which the readers still differ, or -1. */
async function firstDiffering(xs: J[]): Promise<number> {
  const { outputs } = await pythonRead(xs);
  for (let k = 0; k < xs.length; k++) if (!agree(tsRead(xs[k]!), outputs[k]!)) return k;
  return -1;
}

/** Greedy passes over every step, each kept change continuing from where it was made, until a pass changes nothing. */
async function shrink(j: J): Promise<J> {
  let best: any = j;
  for (let pass = 0; pass < 5; pass++) {
    let changed = false;
    for (const step of STEPS) {
      let pos = 0;
      while (pos < step.positions(best)) {
        const group: { p: number; x: J }[] = [];
        let p = pos;
        for (; p < step.positions(best) && group.length < jobs * 2; p++) {
          const x = step.make(best, p);
          if (x !== null) group.push({ p, x });
        }
        const hit = group.length ? await firstDiffering(group.map((g) => g.x)) : -1;
        if (hit < 0) {
          pos = p;
          continue;
        }
        best = group[hit]!.x;
        changed = true;
        pos = step.stay ? group[hit]!.p : group[hit]!.p + 1;
      }
    }
    if (!changed) break;
  }
  return best;
}

// ------------------------------------------------------------------ coverage

/** Every test the Python reader counts, so one that never ran shows as 0. */
const RULE_TESTS = [
  "batch.beforeStart", "batch.versionNotValid", "batch.doesNotCount", "batch.doesNotCount.withoutPayload",
  "batch.missing.poster", "batch.missing.owner", "batch.poster.byKey", "batch.poster.listed", "batch.owner",
  "claim.byKey", "claim.byWitness", "claim.doesNotOpen", "claim.badSignature", "claim.fails.taken",
  "claim.fails.noClass", "claim.fails.payMode", "claim.fails.classUnsupported", "claim.fails.signer",
  "claim.fails.ownerZero", "claim.fails.ownerReturn", "claim.fails.refZero", "claim.fails.flags",
  "judge.classUnsupported", "judge.doesNotOpen", "judge.badSignature",
  "move.toOwner", "move.toReturn", "move.fails.status", "move.fails.kind", "move.fails.signer", "move.fails.lockedBit",
  "move.fails.lockedClass", "move.fails.exchangeOnly", "move.fails.ownerZero", "move.fails.refZero", "move.fails.flags",
  "move.fails.cutoff", "move.fails.maxMoves",
  "void.byKey", "void.byDelegate", "void.fails.fields", "void.fails.signer",
  "reissue.byKey", "reissue.byDelegate", "reissue.fails.ownerZero", "reissue.fails.ownerReturn", "reissue.fails.refZero",
  "reissue.fails.flags", "reissue.fails.signer", "reissue.fails.delegateOnOwned", "organiser.otherKind",
  "owner.applied", "owner.miss", "owner.allowanceUsedUp", "owner.skips.noClass", "owner.skips.classUnsupported",
  "owner.skips.allowance", "owner.skips.vMax", "owner.skips.lockedClass", "owner.skips.lockedBit", "owner.skips.cutoff",
  "input.refused", "input.refused.seat",
  "sale.ticket", "sale.not-read", "sale.version-invalid", "sale.other-book", "sale.no-class", "sale.class-unsupported",
  "sale.not-seated", "sale.slot-claimed", "sale.bad-owner", "sale.bad-ref", "sale.no-secret", "sale.noneJudged",
  "place.noBatches", "place.beforeFirst", "place.sameBlockAsBatch", "place.afterTwoBatchesOneBlock", "place.between",
  "place.afterLast", "place.notJudged",
];
/** Tests no input can reach: a holder tag is awaited only for an owned ticket below the top version, and a ticket's slot
 * is in a class under every valid version because the class table is pinned. */
const UNREACHABLE = new Set(["move.fails.status", "owner.skips.vMax", "owner.skips.noClass"]);

function resultCounts(inputs: J[], results: J[]): Stats {
  const s: Stats = {};
  const add = (name: string, n = 1) => (s[name] = (s[name] ?? 0) + n);
  results.forEach((r: any, k) => {
    if (isError(r)) return add("refused");
    const j = inputs[k] as any;
    for (const a of r.applied) add(`applied.${a.rule}${a.rule === "move" && a.after.status === "returned" ? ".toReturn" : ""}`);
    if (r.evaluatedTo < j.count) {
      if (r.eventUnsupportedFrom === r.evaluatedTo) add("stop.eventUnsupported");
      else if (r.claimKeyUnknownFrom === r.evaluatedTo) add("stop.claimKeyUnknown");
      else if (r.missingFrom === r.evaluatedTo) add("stop.missing");
    } else add("stop.none (read to count)");
    if (r.missingFrom !== null) add("result.missingFrom set");
    add(r.settled ? "result.settled" : "result.notSettled");
    if (j.hints !== null) add(j.hints.length ? "input.hints" : "input.hintsEmpty");
    if (j.covered !== null) add("input.covered");
    if (r.needPosters.length) add("result.needPosters");
    if (r.uncoveredFrom !== null) add("result.uncoveredFrom set");
    if (r.unsupportedClasses.length) add("result.unsupportedClasses");
    if (r.tickets.some((t: any) => t.unsupportedFrom !== null)) add("result.ticketOfUnsupportedClass");
    if (r.cancelled) add("result.cancelled");
    if (r.start > 0) add("result.startAfter0");
    add("result.tickets", r.tickets.length);
    for (const sale of r.sales) {
      add("sales.total");
      add(`sales.verdict.${sale.verdict}`);
    }
    if (r.sales.length) add("sales.streamsWithSales");
    if (j.seats !== null && j.event.versions.some((_: unknown, i: number) => i > 0 && j.seats.versionBlocks[i] === null)) {
      add("sales.whileVersionPending", r.sales.filter((x: any) => x.verdict !== "not-read").length);
    }
    if (j.seats !== null && j.seats.sales.length && r.sales.some((x: any) => x.verdict === "ticket")) add("sales.streamsWithTickets");
    if (r.needSeatBook !== null) add("result.needSeatBook");
    const soldTickets = r.tickets.filter((t: any) => t.saleBlock !== null);
    add("sales.soldTicketsKept", soldTickets.length);
    for (const t of soldTickets) {
      const rulesOn = r.applied.filter((a: any) => a.slot === t.slot).map((a: any) => a.rule);
      if (rulesOn.includes("move")) add("sales.soldTicketMoved");
      if (rulesOn.includes("void")) add("sales.soldTicketVoided");
      if (rulesOn.includes("reissue")) add("sales.soldTicketReissued");
    }
    add("result.tried", r.tried);
  });
  return s;
}

function table(title: string, s: Stats, names?: string[]): void {
  console.log(title);
  const keys = names ?? Object.keys(s).sort();
  for (const k of keys) {
    const n = s[k] ?? 0;
    console.log(`  ${k.padEnd(36)} ${String(n).padStart(7)}${n === 0 ? (UNREACHABLE.has(k) ? "  (unreachable)" : "  NEVER") : ""}`);
  }
  if (names) for (const k of Object.keys(s).sort()) if (!names.includes(k)) console.log(`  ${k.padEnd(36)} ${String(s[k]).padStart(7)}  (not in the list)`);
}

// ------------------------------------------------------------------ the run

const names: string[] = [];
const inputs: J[] = [];
const expected: J[] = [];
const started = Date.now();
// `--load FILE` reuses the streams and the TypeScript results a run saved with `--save FILE` (making them is most of the
// time of a run): for checking a changed Python reader, never for a changed generator or TypeScript reader.
const loadFile = opt("load", "");
const saveFile = opt("save", "");
if (loadFile) {
  const saved = JSON.parse(readFileSync(loadFile, "utf8"));
  names.push(...saved.names);
  inputs.push(...saved.inputs);
  expected.push(...saved.expected);
} else {
  for (let k = 0; k < streams; k++) {
    const s = randomStreamV2(seed * 1_000_003 + k);
    names.push(s.name);
    inputs.push(s.input);
    expected.push(tsRead(s.input));
  }
  if (saveFile) writeFileSync(saveFile, JSON.stringify({ names, inputs, expected }));
}
const tsDone = Date.now();
const { outputs: actual, stats: ruleTests } = await pythonRead(inputs);
const pyDone = Date.now();

table(`${streams} streams (seed ${seed}): results (TypeScript)`, resultCounts(inputs, expected));
table("rule tests reached (counted by the Python reader)", ruleTests, RULE_TESTS);
console.log(`TypeScript ${((tsDone - started) / 1000).toFixed(1)}s, Python ${((pyDone - tsDone) / 1000).toFixed(1)}s in ${jobs} processes`);

const differing: number[] = [];
for (let k = 0; k < streams; k++) if (!agree(actual[k]!, expected[k]!)) differing.push(k);
for (const k of differing) console.log(`DIFF ${names[k]}`);
if (differing.length) {
  const k = differing[0]!;
  const small = await shrink(inputs[k]!);
  const ts = tsRead(small);
  const py = (await pythonRead([small])).outputs[0]!;
  const file = join(out, `diff-${names[k]!.replace(/\//g, "-")}.json`);
  writeFileSync(file, stringify({ name: names[k]!, input: small, typescript: ts, python: py, original: inputs[k]! }));
  console.log(`smallest input that still differs (${names[k]}), saved to ${file}:`);
  console.log(stringify({ input: small, typescript: ts, python: py }));
}
console.log(differing.length ? `${differing.length} stream(s) differ` : "the two readers agree on every stream");

// The bar for the seat sales' inputs: each verdict and the life of a sold ticket must be reached often enough that
// agreement on them means something. Only the default run (300 streams) is held to it.
const counts = resultCounts(inputs, expected);
const bars: [string, number][] = [
  ...["ticket", "not-read", "version-invalid", "other-book", "no-class", "class-unsupported", "not-seated", "slot-claimed", "bad-owner", "bad-ref", "no-secret"].map(
    (v): [string, number] => [`sales.verdict.${v}`, v === "ticket" ? 200 : 10],
  ),
  ["sales.soldTicketMoved", 50],
  ["sales.whileVersionPending", 30],
];
// A READ NEVER CHANGES ITS MIND: cut a stream at a block X (the batches, sales, versions and keys known by then, a
// version whose first batch is not posted yet included) and every sale the prefix judged keeps its verdict in the whole.
function prefixAt(j: any, X: bigint): any | null {
  if (j.covered !== null || j.seats === null) return null;
  const kept = j.batches.filter((b: any) => BigInt(b.blockNumber) <= X);
  const count = kept.length ? kept[kept.length - 1].index + 1 : 0;
  if (kept.some((b: any, i: number) => b.index !== i) || count > j.count) return null;
  const versions = j.event.versions.filter((v: any) => v.fromBatch <= count);
  if (!versions.length) return null;
  const x = copy(j);
  x.count = count;
  x.batches = kept;
  x.event.versions = versions;
  x.event.keys = j.event.keys.filter((v: any) => v.fromBatch <= count);
  if (j.event.cancelledFromBatch > count) x.event.cancelledFromBatch = 0, (x.event.cancelled = false);
  x.seats.versionBlocks = versions.map((v: any) => (v.fromBatch >= count ? null : kept[v.fromBatch].blockNumber));
  x.seats.atBlock = X.toString();
  x.seats.sales = j.seats.sales.filter((s: any) => BigInt(s.block) <= X);
  return x;
}
const prefix = { streams: 0, sales: 0, pendingVersion: 0, broken: [] as string[] };
inputs.forEach((j: any, k) => {
  const full: any = expected[k];
  if (isError(full) || j.seats === null) return;
  const blocks = [...new Set<string>([...j.batches.map((b: any) => b.blockNumber), ...j.seats.sales.map((s: any) => s.block)])].map(BigInt).sort((a, b) => (a < b ? -1 : 1));
  if (!blocks.length) return;
  const X = blocks[(k * 7 + 3) % blocks.length]!;
  const cut = prefixAt(j, X);
  if (cut === null) return;
  const part: any = tsRead(cut);
  if (isError(part)) return;
  prefix.streams++;
  if (cut.event.versions.some((_: unknown, i: number) => i > 0 && cut.seats.versionBlocks[i] === null)) prefix.pendingVersion++;
  part.sales.forEach((sale: any, i: number) => {
    if (sale.verdict === "not-read") return;
    prefix.sales++;
    if (full.sales[i].verdict !== sale.verdict) prefix.broken.push(`${names[k]} sale ${i} at block ${X}: ${sale.verdict} then ${full.sales[i].verdict}`);
  });
});
console.log(`prefix property: ${prefix.streams} streams cut, ${prefix.sales} judged sales compared, ${prefix.pendingVersion} cuts with a version whose first batch was not posted, ${prefix.broken.length} verdicts changed`);
for (const b of prefix.broken.slice(0, 5)) console.log(`CHANGED ${b}`);
if (prefix.broken.length) differing.push(-1);
const short = streams >= 300 ? bars.filter(([k, n]) => (counts[k] ?? 0) < n) : [];
for (const [k, n] of short) console.log(`BELOW THE BAR: ${k} is ${counts[k] ?? 0}, needs ${n}`);
process.exit(differing.length || short.length ? 1 : 0);
