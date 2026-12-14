// The seat book as a chain reader meets it: the calls to its views, strict decoders of their answers and of its
// Sold log, and the one proof that a list of sales is the book's own.
//
// What is trusted and what is proven. The event's head of sales (headOf) is the only answer that must be agreed by
// the operators: it says how many seats are sold and commits to every sale, in order. Everything else is proven
// against it: Sold logs from any one source, decoded and folded from a known head, either reach the agreed head or
// are refused. So soldBlocks (which says where to look for the logs) and the logs themselves need no second
// operator: a wrong or missing one cannot give another list of sales, only a failure.

import { assertLength, concat, equal, isZero, toHex, type Bytes } from "../bytes.ts";
import { keccakString, u32 } from "../hash.ts";
import { AbiError } from "./abi.ts";
import { foldSales, SALES_FINGERPRINT_SIZE, type SalesHead, type SeatSale } from "../seatbook.ts";

const sel = (sig: string) => keccakString(sig).slice(0, 4);
const key = (eventKey: Bytes) => {
  assertLength(eventKey, 32, "eventKey");
  return eventKey;
};

/** Sold(bytes32 indexed eventKey, bytes32 keyId, uint48 firstIndex, uint32[] seats, address[] owners, bytes32[] refs, bytes32 keyPart). */
export const SOLD_TOPIC = keccakString("Sold(bytes32,bytes32,uint48,uint32[],address[],bytes32[],bytes32)");

/** The most seats one purchase can hold: the book's group limit is a uint8. */
export const MAX_GROUP = 255;

export const SEAT_CALLS = {
  headOf: (eventKey: Bytes) => concat(sel("headOf(bytes32)"), key(eventKey)),
  soldBlocks: (eventKey: Bytes, from: number, count: number) =>
    concat(sel("soldBlocks(bytes32,uint32,uint32)"), key(eventKey), u32(from), u32(count)),
  events: (eventKey: Bytes) => concat(sel("events(bytes32)"), key(eventKey)),
};

function num(w: Bytes, bits: number, what: string): number {
  let v = 0n;
  for (const x of w) v = (v << 8n) | BigInt(x);
  if (v >> BigInt(bits) !== 0n) throw new AbiError(`${what} wider than ${bits} bits`);
  return Number(v);
}

function wordsOf(b: Bytes, n: number, what: string): Bytes[] {
  if (b.length !== 32 * n) throw new AbiError(`${what}: ${b.length} bytes, expected ${32 * n}`);
  return Array.from({ length: n }, (_, k) => b.slice(32 * k, 32 * k + 32));
}

/** One seat of a soldBlocks answer: null when the seat is not sold. */
export type SoldSeat = { block: bigint; index: number } | null;

export const SEAT_DECODE = {
  /** headOf: the count of seats sold (uint48), then the fingerprint (bytes26, left-aligned in its word). */
  headOf(b: Bytes): SalesHead {
    const [c, f] = wordsOf(b, 2, "headOf");
    if (!isZero(f!.slice(SALES_FINGERPRINT_SIZE))) throw new AbiError("headOf: dirty fingerprint");
    return { count: num(c!, 48, "count"), fingerprint: f!.slice(0, SALES_FINGERPRINT_SIZE) };
  },
  /**
   * soldBlocks(eventKey, from, n): n blocks, then n indexes. A seat that is not sold answers (0, 0). A sold seat's
   * block is never 0 (no purchase is in block 0), which is what tells seat sold first (index 0) from a free one.
   */
  soldBlocks(b: Bytes, n: number): SoldSeat[] {
    const at = 64 + 32 + 32 * n;
    const w = wordsOf(b, 4 + 2 * n, "soldBlocks");
    if (num(w[0]!, 64, "blocks offset") !== 64 || num(w[1]!, 64, "indexes offset") !== at) throw new AbiError("soldBlocks: non-canonical offsets");
    if (num(w[2]!, 64, "blocks length") !== n || num(w[3 + n]!, 64, "indexes length") !== n) throw new AbiError(`soldBlocks: not ${n} values`);
    return Array.from({ length: n }, (_, k) => {
      const block = num(w[3 + k]!, 48, "block");
      const index = num(w[4 + n + k]!, 48, "index");
      if (block === 0) {
        if (index !== 0) throw new AbiError("soldBlocks: an index with no block");
        return null;
      }
      return { block: BigInt(block), index };
    });
  },
  /**
   * events(eventKey): eight words (payWitness, seats, reserveWindow, maxGroup, closed, passWitness, replaceNotice,
   * controller), of which only the count of seats is read; 0 for an event the book does not have.
   */
  eventSeats(b: Bytes): number {
    return num(wordsOf(b, 8, "events")[1]!, 32, "seats");
  },
};

/** One Sold log, decoded: a purchase's seats in the order the book folded them. */
export interface SoldLog {
  keyId: Bytes;
  firstIndex: number;
  seats: number[];
  owners: Bytes[];
  refs: Bytes[];
  keyPart: Bytes;
}

/**
 * The data of a Sold log. Only the canonical encoding is accepted: the three arrays in order, each right after the
 * one before, all of one length between 1 and 255, clean padding, and nothing after.
 */
export function decodeSold(data: Bytes): SoldLog {
  // 6 head words, then three arrays of 1 + n words each.
  const n = (data.length - 192) / 96 - 1;
  if (!Number.isInteger(n) || n < 1 || n > MAX_GROUP) throw new AbiError(`Sold: ${data.length} bytes is no whole purchase`);
  const w = wordsOf(data, 6 + 3 * (1 + n), "Sold");
  const arrays = [0, 1, 2].map((a) => {
    const at = 6 + a * (1 + n);
    if (num(w[2 + a]!, 64, "offset") !== 32 * at) throw new AbiError("Sold: non-canonical offset");
    if (num(w[at]!, 64, "length") !== n) throw new AbiError(`Sold: an array that has not ${n} values`);
    return w.slice(at + 1, at + 1 + n);
  });
  return {
    keyId: w[0]!,
    firstIndex: num(w[1]!, 48, "firstIndex"),
    seats: arrays[0]!.map((x) => num(x, 32, "seat")),
    owners: arrays[1]!.map((x) => {
      if (!isZero(x.slice(0, 12))) throw new AbiError("Sold: dirty owner");
      return x.slice(12);
    }),
    refs: arrays[2]!,
    keyPart: w[5]!,
  };
}

/** A Sold log as fetched: the block it is in and its data. Its address and topics are the fetcher's to check. */
export interface SoldLogAt {
  block: bigint;
  data: Bytes;
}

export class SalesProofError extends Error {
  constructor(what: string) {
    super(`the sales given are not the book's: ${what}`);
    this.name = "SalesProofError";
  }
}

/**
 * The sales that take an event's head from `from` to `to`, out of its Sold logs.
 *
 * `logs` are Sold logs of the one event from the one book, in any order, and may include purchases before `from`
 * (dropped whole) but none that straddles it. The purchases are put in the order of their first index, laid end
 * to end from `from.count`, folded onto `from`, and must reach `to` exactly: the same count and the same
 * fingerprint. `to` is the head the operators agree on; `from` is a head already proven the same way (or the
 * start). Returns the sales, index `from.count` first. Throws SalesProofError when the logs do not prove.
 */
export function salesFromLogs(from: SalesHead, to: SalesHead, logs: readonly SoldLogAt[]): SeatSale[] {
  assertLength(from.fingerprint, SALES_FINGERPRINT_SIZE, "from.fingerprint");
  assertLength(to.fingerprint, SALES_FINGERPRINT_SIZE, "to.fingerprint");
  if (to.count < from.count) throw new SalesProofError(`the head shows ${to.count} sales, fewer than the ${from.count} already read`);
  const purchases = logs
    .map((l) => ({ block: l.block, ...decodeSold(l.data) }))
    .filter((p) => p.firstIndex + p.seats.length > from.count)
    .sort((a, b) => a.firstIndex - b.firstIndex);
  const sales: SeatSale[] = [];
  let next = from.count;
  let block = 0n;
  for (const p of purchases) {
    if (p.firstIndex !== next) {
      throw new SalesProofError(p.firstIndex < next ? `two purchases hold sale ${p.firstIndex}` : `no purchase holds sale ${next}`);
    }
    if (p.block < block) throw new SalesProofError(`sale ${p.firstIndex} is in an earlier block than the sale before it`);
    block = p.block;
    for (const [i, slot] of p.seats.entries()) {
      sales.push({ index: next++, slot, block: p.block, owner: p.owners[i]!, ref: p.refs[i]!, keyPart: p.keyPart });
    }
  }
  if (next !== to.count) throw new SalesProofError(`${next} sales found, the head shows ${to.count}`);
  const reached = foldSales(from, sales);
  if (!equal(reached.fingerprint, to.fingerprint)) {
    throw new SalesProofError(`the sales fold to ${toHex(reached.fingerprint)}, the head shows ${toHex(to.fingerprint)}`);
  }
  return sales;
}

/**
 * The blocks that hold the sales from index `from` on, out of soldBlocks answers for every seat of the event:
 * ascending, each once. Only a pointer to where the logs are: salesFromLogs proves what is found there.
 */
export function blocksOfSales(sold: readonly SoldSeat[], from: number): bigint[] {
  const blocks = new Set<bigint>();
  for (const s of sold) if (s !== null && s.index >= from) blocks.add(s.block);
  return [...blocks].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
