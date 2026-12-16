// JSON forms of the schema 2 reader's input and result, in the conventions of json.ts: bytes as 0x-hex, 64-bit and
// larger integers as decimal strings. `hints` is written as a sorted list (a set has no order of its own).

import { CheckpointMismatch, fromHex, readEventV2, toHex, type ReadInputV2, type ReadResultV2, type ReaderStateV2, type SlotState } from "../../src/index.ts";
import { readInputToJson, stateToJson, type J } from "./json.ts";

const h = toHex;

export function readInputV2ToJson(x: ReadInputV2): J {
  const event = (readInputToJson({ event: x.event, count: x.count, batches: [], slots: [] }) as { event: J }).event;
  return {
    event,
    count: x.count,
    atBlock: x.atBlock.toString(),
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

/**
 * A big integer in the file's one decimal-string form: no sign, no leading zero, at most 78 digits (2^256 - 1 has 78).
 * It is the only form a writer makes (BigInt's toString, Python's str), and the Python reader takes no other, so "-0"
 * or "007" is refused, never read as some number. Past 78 digits no field's value fits, and Python's int() stops at
 * 4,300: refused here, before any conversion.
 */
function big(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^(?:0|[1-9][0-9]{0,77})$/.test(v)) throw new Error(`${what} is not a decimal string: ${JSON.stringify(v)}`);
  return BigInt(v);
}

/**
 * chainId, every time and every block only as decimal strings, the form the file writes: BigInt() would also take a
 * JSON number, true, [], "" or "0x10", which a Python reader refuses (and a number above 2^53 it reads exactly).
 */
export function readInputV2FromJson(j: any): ReadInputV2 {
  const e = j.event;
  return {
    event: {
      chainId: big(e.chainId, "chainId"),
      pool: fromHex(e.pool),
      eventKey: fromHex(e.eventKey),
      N: e.N,
      root: fromHex(e.root),
      cancelled: e.cancelled,
      cancelledFromBatch: e.cancelledFromBatch,
      versions: e.versions.map((v: any) => ({ terms: fromHex(v.terms), fromBatch: v.fromBatch, time: big(v.time, "a version's time") })),
      keys: e.keys.map((k: any) => ({ key: fromHex(k.key), fromBatch: k.fromBatch })),
    },
    count: j.count,
    atBlock: big(j.atBlock, "atBlock"),
    batches: j.batches.map((b: any) => ({
      index: b.index,
      root: fromHex(b.root),
      poster: fromHex(b.poster),
      time: big(b.time, "a batch's time"),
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
    from: r.from,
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
      misses: t.misses,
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
    resume: r.resume === null ? null : readerStateV2ToJson(r.resume),
  };
}

/** A checkpoint's content: the normative JSON form both readers read and write in the vectors. */
export function readerStateV2ToJson(s: ReaderStateV2): J {
  return {
    chainId: s.chainId.toString(),
    pool: h(s.pool),
    eventKey: h(s.eventKey),
    N: s.N,
    root: h(s.root),
    claimKey: h(s.claimKey),
    count: s.count,
    atBlock: s.atBlock.toString(),
    versions: s.versions.map((v) => ({
      pin: h(v.pin),
      fromBatch: v.fromBatch,
      verdict: v.verdict,
      block: v.block === null ? null : v.block.toString(),
    })),
    keys: s.keys.map((k) => ({ key: h(k.key), fromBatch: k.fromBatch })),
    cancelled: s.cancelled,
    cancelledFromBatch: s.cancelledFromBatch,
    unsupportedClasses: s.unsupportedClasses.map((u) => ({ id: u.id, from: u.from })),
    book: s.book === null ? null : h(s.book),
    sales: s.sales.map((x) => ({ slot: x.slot, block: x.block.toString(), verdict: x.verdict })),
    tickets: s.tickets.map((t) => ({
      slot: t.slot,
      classId: t.classId,
      secret: h(t.secret),
      claimTag: h(t.claimTag),
      claimBatch: t.claimBatch,
      claimPlace: t.claimPlace,
      ref: h(t.ref),
      saleBlock: t.saleBlock === null ? null : t.saleBlock.toString(),
      state: stateToJson(t.state),
      lastTouch: t.lastTouch,
      misses: t.misses,
    })),
  };
}

/**
 * A read of an input and, to resume, a state in their JSON forms. The state is taken first: the rule checks it before
 * the input (6.11, check 1 before check 2), so a state no reader writes is a contradiction even beside an input whose
 * form is refused. Taking the input first would make that pair a refusal, which the Python reader does not give.
 */
export function readEventV2FromJson(input: any, state?: any): ReadResultV2 {
  const from = state === undefined ? undefined : readerStateV2FromJson(state);
  return readEventV2(readInputV2FromJson(input), from);
}

/**
 * Faithful: a field of the wrong kind is carried as it is, so the reader's own checks refuse it. A field this JSON
 * cannot carry at all (a block that is not a decimal string, bytes that are not hex, a field missing) is a state no
 * reader writes: CheckpointMismatch, the outcome the rule's first check gives, never a plain refusal of the input.
 */
export function readerStateV2FromJson(j: any): ReaderStateV2 {
  try {
    return stateFromJson(j);
  } catch (e) {
    if (e instanceof CheckpointMismatch) throw e;
    throw new CheckpointMismatch(`a state this rule never writes: ${(e as Error).message}`);
  }
}

function stateFromJson(j: any): ReaderStateV2 {
  const bigOrNull = (v: unknown, what: string) => (v === null ? null : big(v, what));
  const state = (s: any): SlotState => ({ n: s.n, v: s.v, status: s.status, owner: fromHex(s.owner), flags: s.flags });
  return {
    chainId: big(j.chainId, "chainId"),
    pool: fromHex(j.pool),
    eventKey: fromHex(j.eventKey),
    N: j.N,
    root: fromHex(j.root),
    claimKey: fromHex(j.claimKey),
    count: j.count,
    atBlock: big(j.atBlock, "atBlock"),
    versions: j.versions.map((v: any) => ({
      pin: fromHex(v.pin),
      fromBatch: v.fromBatch,
      verdict: v.verdict,
      block: bigOrNull(v.block, "a version's block"),
    })),
    keys: j.keys.map((k: any) => ({ key: fromHex(k.key), fromBatch: k.fromBatch })),
    cancelled: j.cancelled,
    cancelledFromBatch: j.cancelledFromBatch,
    unsupportedClasses: j.unsupportedClasses.map((u: any) => ({ id: u.id, from: u.from })),
    book: j.book === null ? null : fromHex(j.book),
    sales: j.sales.map((x: any) => ({ slot: x.slot, block: big(x.block, "a sale's block"), verdict: x.verdict })),
    tickets: j.tickets.map((t: any) => ({
      slot: t.slot,
      classId: t.classId,
      secret: fromHex(t.secret),
      claimTag: fromHex(t.claimTag),
      claimBatch: t.claimBatch,
      claimPlace: t.claimPlace,
      ref: fromHex(t.ref),
      saleBlock: bigOrNull(t.saleBlock, "a ticket's sale block"),
      state: state(t.state),
      lastTouch: t.lastTouch,
      misses: t.misses,
    })),
  };
}
