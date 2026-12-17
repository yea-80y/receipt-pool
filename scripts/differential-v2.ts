// Differential test of the two schema 2 readers: generates random streams, reads each with the TypeScript reader, has
// the Python reader (py/read_v2.py) read the same inputs, and compares every field of every result. An input one side
// refuses must be refused by the other too.
//
//   node --import tsx scripts/differential-v2.ts [--streams 300] [--seed 1] [--python python3] [--jobs 8] [--out DIR]
//                                                [--reader py/read_v2.py] [--resume-python off] [--python off]
//
// On any difference it shrinks the first differing stream as far as it still differs, saves it with both results to
// DIR, prints it and exits 1. Either way it prints how often each part of the rule was exercised.
//
// It also checks the two properties of a cut: a prefix never changes a sale's verdict, and a read resumed from a cut's
// checkpoint gives the full read's result. The resumed pairs (and edited ones) go to `read_v2.py --resume IN OUT
// STATS`, IN a list of { input, state }; each output is the result, or { error, outcome } with outcome one of
// contradiction, not-resumable, refused, which must be the TypeScript reader's.

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { BATCH_ENTRIES, CheckpointMismatch, CheckpointNotResumable, buildBatch, chunkAddress, entryAt, fromHex, readEventV2, toHex } from "../src/index.ts";
import { cutAt, cutBlocks, restAfter, resumeDiffers } from "./lib/cut-v2.ts";
import { fillerFor } from "./lib/fixtures.ts";
import { readEventV2FromJson, readInputV2FromJson, readResultV2ToJson } from "./lib/json-v2.ts";
import { stringify, type J } from "./lib/json.ts";
import { Rng } from "./lib/random-streams.ts";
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
const given = opt("out", "");
const out = given || mkdtempSync(join(tmpdir(), "receipt-pool-diff-v2-"));
mkdirSync(out, { recursive: true });
/** Set once `out` holds a difference: a saved input, or what the readers were given and answered in a run that differed. */
let keep = false;
// A folder of our own making goes on every way out, an uncaught throw included, unless it holds a difference: every
// run makes one, and they filled the disk.
process.on("exit", () => {
  if (keep) console.log(`what the readers were given and answered is kept in ${out}`);
  else if (!given) rmSync(out, { recursive: true, force: true });
});

type Stats = Record<string, number>;

function tsRead(j: J): J {
  try {
    return readResultV2ToJson(readEventV2(readInputV2FromJson(j)));
  } catch (e) {
    return { error: (e as Error).message };
  }
}

/** A resumed read: its result, or the refusal with its outcome (the part both readers must agree on). */
function tsResume(input: J, state: J): J {
  try {
    return readResultV2ToJson(readEventV2FromJson(input, state));
  } catch (e) {
    const outcome = e instanceof CheckpointMismatch ? "contradiction" : e instanceof CheckpointNotResumable ? "not-resumable" : "refused";
    return { error: (e as Error).message, outcome };
  }
}

const VERDICTS = ["not-read", "version-invalid", "other-book", "no-class", "class-unsupported", "not-seated", "slot-claimed", "bad-owner", "bad-ref", "no-secret", "ticket"];
const ZERO_ADDRESS = "0x" + "00".repeat(20);
/** One edit to a state or to the input that resumes it: each is something one of the checks is there to catch. */
const RESUME_EDITS: [string, (s: any, x: any, r: Rng) => void][] = [
  ["state count +1", (s) => s.count++],
  ["state count -1", (s) => (s.count = Math.max(0, s.count - 1))],
  ["state atBlock +1", (s) => (s.atBlock = String(BigInt(s.atBlock) + 1n))],
  ["state atBlock -1", (s) => (s.atBlock = String(BigInt(s.atBlock) - 1n))],
  ["ticket misses", (s, x, r) => s.tickets.length && (s.tickets[r.int(s.tickets.length)].misses = r.int(4))],
  ["ticket lastTouch", (s, x, r) => s.tickets.length && (s.tickets[r.int(s.tickets.length)].lastTouch = Math.max(0, s.count - r.int(2)))],
  ["ticket owner zero", (s, x, r) => s.tickets.length && (s.tickets[r.int(s.tickets.length)].state.owner = ZERO_ADDRESS)],
  ["ticket status", (s, x, r) => s.tickets.length && (s.tickets[r.int(s.tickets.length)].state.status = ["owned", "returned", "void"][r.int(3)])],
  ["ticket dropped", (s, x, r) => s.tickets.length && s.tickets.splice(r.int(s.tickets.length), 1)],
  ["sale verdict", (s, x, r) => s.sales.length && (s.sales[r.int(s.sales.length)].verdict = VERDICTS[r.int(VERDICTS.length)])],
  ["sale dropped", (s) => s.sales.pop()],
  ["version verdict", (s) => s.versions.forEach((v: any) => v.verdict !== null && (v.verdict = v.verdict === "valid" ? "invalid" : "valid"))],
  ["version block +1", (s) => s.versions.forEach((v: any) => v.block !== null && (v.block = String(BigInt(v.block) + 1n)))],
  ["unsupported class", (s, x, r) => (s.unsupportedClasses = [{ id: 1 + r.int(5), from: 0 }])],
  ["state book none", (s) => (s.book = null)],
  ["state cancelled", (s) => ((s.cancelled = true), (s.cancelledFromBatch = s.count))],
  ["input atBlock below", (s, x) => (x.atBlock = String(BigInt(s.atBlock) - 1n))],
  ["input claim secret", (s, x) => (x.claimSecret = "0x" + "11".repeat(32))],
  ["input seats none", (s, x) => (x.seats = null)],
  ["input batch at its block", (s, x) => x.batches.length && (x.batches[0].blockNumber = s.atBlock)],
  ["input key dropped", (s, x) => x.event.keys.pop()],
  ["input version dropped", (s, x) => x.event.versions.length > 1 && (x.event.versions.pop(), x.seats?.versionBlocks.pop())],
  ["input cancelled", (s, x, r) => ((x.event.cancelled = true), (x.event.cancelledFromBatch = r.int(x.count + 1)))],
  ["input sale at its block", (s, x) => x.seats?.sales.length && (x.seats.sales[0].block = s.atBlock)],
  ["input sale of a held seat", (s, x) => x.seats?.sales.length && s.sales.length && (x.seats.sales[0].slot = s.sales[0].slot)],
];
function editResume(r: Rng, input: J, state: J): { edit: string; input: J; state: J } {
  const [edit, f] = RESUME_EDITS[r.int(RESUME_EDITS.length)]!;
  const x = copy(input);
  const s = copy(state);
  f(s, x, r);
  return { edit, input: x, state: s };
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
async function pythonRead(inputs: J[], flags: string[] = []): Promise<{ outputs: J[]; stats: Stats }> {
  const dir = join(out, `python-${calls++}`);
  mkdirSync(dir, { recursive: true });
  const parts: number[][] = Array.from({ length: Math.min(jobs, inputs.length) }, () => []);
  inputs.forEach((_, k) => parts[k % parts.length]!.push(k));
  await Promise.all(
    parts.map((idx, c) => {
      writeFileSync(join(dir, `in-${c}.json`), JSON.stringify(idx.map((k) => inputs[k])));
      return runPython([reader, ...flags, join(dir, `in-${c}.json`), join(dir, `out-${c}.json`), join(dir, `stats-${c}.json`)]);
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
// `--python off`: the TypeScript reader's own properties only (the prefix and resume checks below), no comparison.
const pythonOn = python !== "off";
const { outputs: actual, stats: ruleTests } = pythonOn ? await pythonRead(inputs) : { outputs: expected, stats: {} as Stats };
const pyDone = Date.now();

table(`${streams} streams (seed ${seed}): results (TypeScript)`, resultCounts(inputs, expected));
if (pythonOn) table("rule tests reached (counted by the Python reader)", ruleTests, RULE_TESTS);
console.log(`TypeScript ${((tsDone - started) / 1000).toFixed(1)}s, Python ${pythonOn ? `${((pyDone - tsDone) / 1000).toFixed(1)}s in ${jobs} processes` : "not run (--python off)"}`);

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
  keep = true;
  console.log(`smallest input that still differs (${names[k]}), saved to ${file}:`);
  console.log(stringify({ input: small, typescript: ts, python: py }));
}
if (pythonOn) console.log(differing.length ? `${differing.length} stream(s) differ` : "the two readers agree on every stream");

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
const prefix = { streams: 0, sales: 0, pendingVersion: 0, broken: [] as string[] };
inputs.forEach((j: any, k) => {
  const full: any = expected[k];
  if (isError(full) || j.seats === null) return;
  const blocks = [...new Set<string>([...j.batches.map((b: any) => b.blockNumber), ...j.seats.sales.map((s: any) => s.block)])].map(BigInt).sort((a, b) => (a < b ? -1 : 1));
  if (!blocks.length) return;
  const X = blocks[(k * 7 + 3) % blocks.length]!;
  const cut = cutAt(j, X);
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

// RESUME = FULL READ: cut each stream at two blocks (one of them after a registration at its count), resume the whole
// from each cut's checkpoint on the TypeScript reader and compare with its full read. Then the Python reader resumes the
// same pairs, and the same pairs with one random edit to the state or the input: both readers must give the same
// result, or refuse with the same outcome.
const resume = { cuts: 0, checkpoints: 0, edited: 0, broken: [] as string[], outcomes: {} as Stats };
const pairs: { name: string; input: J; state: J }[] = [];
const pairExpected: J[] = [];
inputs.forEach((j: any, k) => {
  const full: any = expected[k];
  if (isError(full) || j.covered !== null) return;
  const blocks = cutBlocks(j);
  if (!blocks.length) return;
  for (const [X, late] of [[blocks[(k * 7 + 3) % blocks.length]!, false], [blocks[(k * 5 + 1) % blocks.length]!, true]] as const) {
    const cut = cutAt(j, X, late);
    if (cut === null) continue;
    resume.cuts++;
    const part: any = tsRead(cut);
    if (isError(part) || part.resume === null) continue;
    resume.checkpoints++;
    const state = part.resume;
    const rest = restAfter(j, state);
    const got: any = tsResume(rest, state);
    const d = isError(got) ? `refused: ${got.error}` : resumeDiffers(full, got, state.count);
    if (d) resume.broken.push(`${names[k]} cut at ${X}${late ? " (late)" : ""}: ${d}`);
    pairs.push({ name: `${names[k]}@${X}${late ? "L" : ""}`, input: rest, state });
    pairExpected.push(got);
    const rng = new Rng(seed * 7_919 + k * 2 + (late ? 1 : 0));
    if (rng.chance(0.5)) {
      const edited = editResume(rng, rest, state);
      resume.edited++;
      const e: any = tsResume(edited.input, edited.state);
      const outcome = isError(e) ? e.outcome : "accepted";
      resume.outcomes[`${edited.edit}: ${outcome}`] = (resume.outcomes[`${edited.edit}: ${outcome}`] ?? 0) + 1;
      pairs.push({ name: `${names[k]}@${X}${late ? "L" : ""} ${edited.edit}`, input: edited.input, state: edited.state });
      pairExpected.push(e);
    }
  }
});
console.log(`resume property: ${resume.cuts} cuts, ${resume.checkpoints} checkpoints resumed, ${resume.broken.length} differ from the full read; ${resume.edited} edited pairs`);
table("edited pairs: edit and outcome (TypeScript)", resume.outcomes);
for (const b of resume.broken.slice(0, 5)) console.log(`RESUME DIFFERS ${b}`);
if (resume.broken.length) differing.push(-2);
if (pythonOn && opt("resume-python", "on") !== "off") {
  const { outputs: pyResumed } = await pythonRead(pairs.map((p) => ({ input: p.input, state: p.state })), ["--resume"]);
  let differ = 0;
  pairs.forEach((p, i) => {
    const a: any = pyResumed[i];
    const b: any = pairExpected[i];
    const same = isError(a) || isError(b) ? isError(a) && isError(b) && a.outcome === b.outcome : isDeepStrictEqual(a, b);
    if (!same) {
      differ++;
      if (differ <= 5) console.log(`RESUME DIFF ${p.name}: python ${JSON.stringify(a).slice(0, 300)} typescript ${JSON.stringify(b).slice(0, 300)}`);
    }
  });
  console.log(differ ? `${differ} resumed pair(s) differ between the readers` : `the two readers agree on every resumed pair (${pairs.length})`);
  if (differ) differing.push(-3);
} else if (pythonOn) console.log("resume: the Python reader not asked (--resume-python off)");
// The resume checks are held to a bar too: enough checkpoints, and edited pairs reaching every outcome.
const outcomeCount = (o: string) => Object.entries(resume.outcomes).reduce((n, [k, v]) => (k.endsWith(`: ${o}`) ? n + v : n), 0);
counts["resume.checkpoints"] = resume.checkpoints;
for (const o of ["accepted", "contradiction", "not-resumable", "refused"]) counts[`resume.edited.${o}`] = outcomeCount(o);
bars.push(["resume.checkpoints", 150], ...["accepted", "contradiction", "not-resumable", "refused"].map((o): [string, number] => [`resume.edited.${o}`, 5]));
const short = streams >= 300 ? bars.filter(([k, n]) => (counts[k] ?? 0) < n) : [];
for (const [k, n] of short) console.log(`BELOW THE BAR: ${k} is ${counts[k] ?? 0}, needs ${n}`);
keep ||= differing.length > 0;
process.exit(differing.length || short.length ? 1 : 0);
