// The class table: each class names one range of slots, and the registry pins the whole table by its class root
// R_E. A slot's class is the class whose range holds it, so no later terms version can move a slot to another
// class: a version whose table hashes to anything else is not VALID.
//   classTable = for each class, in the order given: u32(id) || u32(firstSlot) || u32(slotCount), 32-byte words
//   R_E        = H(DOM_class-root, eventKey, N, addr(seatBook), classTable)

import { assertLength, bytesToBigInt, concat, type Bytes } from "./bytes.ts";
import { H, addr, b32, u32 } from "./hash.ts";
import { DOM } from "./domains.ts";

export interface ClassRange {
  id: number; // uint32
  firstSlot: number; // uint32
  slotCount: number; // uint32
}

const WORD = 32;
/** Bytes a class takes in the table: three ABI words. */
export const CLASS_TABLE_ROW = 3 * WORD;

/** N of an event: 1 .. 2^32 - 1. Anything else is a caller's error, not a verdict. */
function assertN(N: number): void {
  if (!Number.isInteger(N) || N < 1 || N > 0xffffffff) throw new Error(`N out of range: ${N}`);
}

function assertUint32(v: number, what: string): void {
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error(`${what} is not a uint32: ${v}`);
}

/** 96 bytes a class: u32(id) || u32(firstSlot) || u32(slotCount), each one 32-byte ABI word; classes in the order given. */
export function encodeClassTable(classes: ClassRange[]): Bytes {
  return concat(...classes.map((c) => concat(u32(c.id), u32(c.firstSlot), u32(c.slotCount))));
}

/** Strict: null unless the length is a multiple of 96 and every word is a clean uint32. No other rule. */
export function decodeClassTable(table: Bytes): ClassRange[] | null {
  if (!(table instanceof Uint8Array) || table.length % CLASS_TABLE_ROW !== 0) return null;
  const words: number[] = [];
  for (let at = 0; at < table.length; at += WORD) {
    const v = bytesToBigInt(table.slice(at, at + WORD));
    if (v > 0xffffffffn) return null;
    words.push(Number(v));
  }
  const out: ClassRange[] = [];
  for (let k = 0; k < words.length; k += 3) out.push({ id: words[k]!, firstSlot: words[k + 1]!, slotCount: words[k + 2]! });
  return out;
}

/**
 * null when the table is valid for N, otherwise the reason. Each rule is checked over the whole table before the
 * next, so two implementations report the same reason for a table that breaks more than one:
 * ids strictly ascending; every slotCount >= 1; every firstSlot + slotCount <= N; no slot in two ranges.
 */
export function checkClassTable(classes: ClassRange[], N: number): string | null {
  assertN(N);
  for (const c of classes) {
    assertUint32(c.id, "class id");
    assertUint32(c.firstSlot, "firstSlot");
    assertUint32(c.slotCount, "slotCount");
  }
  for (let k = 1; k < classes.length; k++) {
    if (!(classes[k]!.id > classes[k - 1]!.id)) return "class ids not ascending";
  }
  for (const c of classes) if (c.slotCount < 1) return "class slotCount is 0";
  // Both terms are below 2^32, so the sum is exact in a double and cannot wrap.
  for (const c of classes) if (c.firstSlot + c.slotCount > N) return "class range past N";
  // Ranges in id order need not be in slot order: sort by first slot, then each must end before the next starts.
  const bySlot = classes.slice().sort((a, b) => a.firstSlot - b.firstSlot);
  for (let k = 1; k < bySlot.length; k++) {
    const prev = bySlot[k - 1]!;
    if (bySlot[k]!.firstSlot < prev.firstSlot + prev.slotCount) return "class ranges overlap";
  }
  return null;
}

/**
 * R_E = keccak256(DOM.classRoot || b32(eventKey) || u32(N) || addr(seatBook) || encodeClassTable(classes)), i.e. H over
 * the words. seatBook is the event's 20-byte seat book address (all zero when it has none): the root pins it, so no
 * later terms version can name another one.
 */
export function classRoot(eventKey: Bytes, N: number, seatBook: Bytes, classes: ClassRange[]): Bytes {
  assertN(N);
  assertLength(seatBook, 20, "seatBook");
  const table = encodeClassTable(classes);
  const words: Bytes[] = [];
  for (let at = 0; at < table.length; at += WORD) words.push(table.slice(at, at + WORD));
  return H(DOM.classRoot, b32(eventKey), u32(N), addr(seatBook), ...words);
}

/** The class whose range holds `slot`, or undefined (a slot in no range has no class, so no valid entries). */
export function classOfSlot(classes: ClassRange[], slot: number): ClassRange | undefined {
  return classes.find((c) => c.firstSlot <= slot && slot < c.firstSlot + c.slotCount);
}
