// A schema 2 read input cut at an earlier block, and the input of a read that resumes from the cut's checkpoint. Used
// by the tests and by the differential to check two properties of the reader rule on random streams:
// - a read never changes its mind: every sale the cut judged keeps its verdict in the whole;
// - resume = full read: a read resumed from the cut's checkpoint gives what a read of the whole gives.

import { isDeepStrictEqual } from "node:util";
import type { J } from "./json.ts";

const copy = (j: J): any => JSON.parse(JSON.stringify(j));

/**
 * The input of a read at block X of the history `j` describes: the batches in blocks up to X (the stream's count at
 * X follows from them), the versions and keys registered by then, the cancel if it came by then, the sales up to X.
 * A version, key or cancel with fromBatch equal to that count may have come just before X or just after it: `late`
 * says which this cut takes (true: after, so the cut does not hold it). Null when the input cannot be cut: its batches
 * are not every batch from 0, or nothing of the event is registered by X.
 */
export function cutAt(j: any, X: bigint, late = false): any | null {
  if (j.covered !== null) return null;
  const kept = j.batches.filter((b: any) => BigInt(b.blockNumber) <= X);
  if (kept.some((b: any, i: number) => b.index !== i)) return null;
  const count = kept.length ? kept[kept.length - 1].index + 1 : 0;
  if (count > j.count) return null;
  const by = (f: number) => (late ? f < count : f <= count);
  const versions = j.event.versions.filter((v: any) => by(v.fromBatch));
  if (!versions.length) return null;
  const x = copy(j);
  x.count = count;
  x.atBlock = X.toString();
  x.batches = kept;
  x.event.versions = versions;
  x.event.keys = j.event.keys.filter((k: any) => by(k.fromBatch));
  if (j.event.cancelled && !by(j.event.cancelledFromBatch)) {
    x.event.cancelled = false;
    x.event.cancelledFromBatch = 0;
  }
  if (x.seats !== null) {
    x.seats.versionBlocks = versions.map((v: any) => (v.fromBatch >= count ? null : kept[v.fromBatch].blockNumber));
    x.seats.sales = j.seats.sales.filter((s: any) => BigInt(s.block) <= X);
  }
  return x;
}

/** The blocks worth cutting at: every block a batch or a sale is in, and the one before the first. */
export function cutBlocks(j: any): bigint[] {
  const all = new Set<bigint>([...j.batches.map((b: any) => BigInt(b.blockNumber)), ...(j.seats?.sales ?? []).map((s: any) => BigInt(s.block))]);
  const sorted = [...all].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (sorted.length && sorted[0]! > 0n) sorted.unshift(sorted[0]! - 1n);
  return sorted;
}

/** The input of a read of the whole `j` that resumes from checkpoint `cp` (JSON): only what came after it. */
export function restAfter(j: any, cp: any): any {
  const x = copy(j);
  x.batches = j.batches.filter((b: any) => b.index >= cp.count);
  if (x.seats !== null) x.seats.sales = j.seats.sales.filter((s: any) => s.index >= cp.sales.length);
  return x;
}

/**
 * Where a resumed read's result differs from the full read's, or null when it gives what the full read gives:
 * everything equal but `applied` (the resumed read lists only its own, from the checkpoint's count), `tried` (its
 * own count) and `from` (the checkpoint's count).
 */
export function resumeDiffers(full: any, resumed: any, count: number): string | null {
  if (resumed.from !== count) return `from is ${resumed.from}, not the checkpoint's count ${count}`;
  const f = copy(full);
  const r = copy(resumed);
  f.applied = f.applied.filter((a: any) => a.batch >= count);
  for (const k of ["tried", "from"]) {
    delete f[k];
    delete r[k];
  }
  for (const k of new Set([...Object.keys(f), ...Object.keys(r)])) {
    if (!isDeepStrictEqual(f[k], r[k])) return `${k}: full ${JSON.stringify(f[k])?.slice(0, 300)} resumed ${JSON.stringify(r[k])?.slice(0, 300)}`;
  }
  return null;
}
