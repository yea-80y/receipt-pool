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
      blockNumber: b.blockNumber.toString(),
      payload: b.payload ? h(b.payload) : null,
    })),
    covered: x.covered === null ? null : x.covered.map(h),
    claimSecret: h(x.claimSecret),
    hints: x.hints === null ? null : [...x.hints].sort(),
    seats:
      x.seats === null
        ? null
        : {
            book: h(x.seats.book),
            atBlock: x.seats.atBlock.toString(),
            versionBlocks: x.seats.versionBlocks.map((v) => (v === null ? null : v.toString())),
            sales: x.seats.sales.map((s) => ({
              index: s.index,
              slot: s.slot,
              block: s.block.toString(),
              owner: h(s.owner),
              ref: h(s.ref),
              keyPart: h(s.keyPart),
            })),
          },
  };
}

/** A big integer in the file's decimal-string form; anything else is an error, never a default. */
function big(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^-?[0-9]+$/.test(v)) throw new Error(`${what} is not a decimal string: ${JSON.stringify(v)}`);
  return BigInt(v);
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
      blockNumber: big(b.blockNumber, "a batch's blockNumber"),
      payload: b.payload === null ? null : fromHex(b.payload),
    })),
    covered: j.covered === null ? null : j.covered.map((k: string) => fromHex(k)),
    claimSecret: fromHex(j.claimSecret),
    hints: j.hints === null ? null : new Set<string>(j.hints),
    seats:
      j.seats === null
        ? null
        : {
            book: fromHex(j.seats.book),
            atBlock: big(j.seats.atBlock, "atBlock"),
            versionBlocks: j.seats.versionBlocks.map((v: string | null) => (v === null ? null : big(v, "a versionBlock"))),
            sales: j.seats.sales.map((s: any) => ({
              index: s.index,
              slot: s.slot,
              block: big(s.block, "a sale's block"),
              owner: fromHex(s.owner),
              ref: fromHex(s.ref),
              keyPart: fromHex(s.keyPart),
            })),
          },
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
      saleBlock: t.saleBlock === null ? null : t.saleBlock.toString(),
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
    sales: r.sales.map((s) => ({ slot: s.slot, block: s.block.toString(), verdict: s.verdict })),
    needSeatBook: r.needSeatBook === null ? null : h(r.needSeatBook),
    settled: r.settled,
  };
}
