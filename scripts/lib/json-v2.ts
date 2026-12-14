// JSON forms of the schema 2 reader's input and result, in the conventions of json.ts: bytes as 0x-hex, 64-bit and
// larger integers as decimal strings. `hints` is written as a sorted list (a set has no order of its own).

import { fromHex, toHex, type ReadInputV2, type ReadResultV2 } from "../../src/index.ts";
import { readInputFromJson, readInputToJson, stateToJson, type J } from "./json.ts";

const h = toHex;

export function readInputV2ToJson(x: ReadInputV2): J {
  const event = (readInputToJson({ event: x.event, count: x.count, batches: [], slots: [] }) as { event: J }).event;
  return {
    event,
    count: x.count,
    batches: x.batches.map((b) => ({
      index: b.index,
      root: h(b.root),
      poster: h(b.poster),
      time: b.time.toString(),
      payload: b.payload ? h(b.payload) : null,
    })),
    covered: x.covered === null ? null : x.covered.map(h),
    claimSecret: h(x.claimSecret),
    hints: x.hints === null ? null : [...x.hints].sort(),
  };
}

export function readInputV2FromJson(j: any): ReadInputV2 {
  const base = readInputFromJson({ event: j.event, count: j.count, batches: [], slots: [] });
  return {
    event: base.event,
    count: j.count,
    batches: j.batches.map((b: any) => ({
      index: b.index,
      root: fromHex(b.root),
      poster: fromHex(b.poster),
      time: BigInt(b.time),
      blockNumber: BigInt(b.blockNumber ?? 0),
      payload: b.payload === null ? null : fromHex(b.payload),
    })),
    covered: j.covered === null ? null : j.covered.map((k: string) => fromHex(k)),
    claimSecret: fromHex(j.claimSecret),
    hints: j.hints === null ? null : new Set<string>(j.hints),
    seats: null,
  };
}

export function readResultV2ToJson(r: ReadResultV2): J {
  return {
    start: r.start,
    evaluatedTo: r.evaluatedTo,
    eventUnsupportedFrom: r.eventUnsupportedFrom,
    missingFrom: r.missingFrom,
    claimKeyUnknownFrom: r.claimKeyUnknownFrom,
    needPosters: r.needPosters.map(h),
    uncoveredFrom: r.uncoveredFrom,
    unsupportedClasses: r.unsupportedClasses.map((c) => ({ id: c.id, from: c.from })),
    cancelled: r.cancelled,
    cancelledFromBatch: r.cancelledFromBatch,
    tickets: r.tickets.map((t) => ({
      slot: t.slot,
      classId: t.classId,
      secret: h(t.secret),
      claimTag: h(t.claimTag),
      claimBatch: t.claimBatch,
      claimPlace: t.claimPlace,
      ref: h(t.ref),
      state: stateToJson(t.state),
      unsupportedFrom: t.unsupportedFrom,
      lastTouch: t.lastTouch,
    })),
    applied: r.applied.map((a) => ({
      batch: a.batch,
      place: a.place,
      slot: a.slot,
      rule: a.rule,
      signer: h(a.signer),
      after: stateToJson(a.after),
    })),
    tried: r.tried,
    settled: r.settled,
  };
}
