// The padding rule (spec §9, Padding): a buyer's device submits an order of q tickets as exactly pad(q) entries, its
// claims and uniform random 160-byte decoys for the rest, so a poster (or a forwarder) learns the order's size only
// to within its step. A first claim looks like uniform random bytes (its tag is a hidden key, its body a keystream),
// so a decoy is indistinguishable from a claim, and the set's order is drawn uniformly so that where an entry stands
// says nothing either.
//
// The device makes the set ONCE and keeps it before the first send: a retry sends the same bytes again, and new
// decoys for the same order would show which entries stayed the same (they are the claims).

import type { Bytes } from "./bytes.ts";
import { equal } from "./bytes.ts";
import { ENTRY_SIZE } from "./entry.ts";

/** The sizes a submitted set may have (P). */
export const PAD_STEPS: readonly number[] = Object.freeze([2, 4, 8, 12]);
/** The most tickets one order holds (P). */
export const MAX_ORDER_TICKETS = 10;

/** pad(q): the smallest step that holds q tickets. Refuses an order of fewer than 1 or more than 10. */
export function padSize(q: number): number {
  if (!Number.isInteger(q) || q < 1 || q > MAX_ORDER_TICKETS) throw new Error(`an order of 1 to ${MAX_ORDER_TICKETS} tickets, not ${q}`);
  return PAD_STEPS.find((s) => s >= q)!;
}

const platformRandom = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));

/** A uniform whole number in [0, bound), by rejection: no value is likelier for the modulo. */
function below(bound: number, random: (n: number) => Bytes): number {
  const limit = Math.floor(0x1_0000_0000 / bound) * bound;
  for (;;) {
    const b = random(4);
    // Bytes a source leaves out would read as zeros: a skewed draw, silently.
    if (b.length !== 4) throw new Error(`the random source gave ${b.length} bytes, not 4`);
    const x = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
    if (x < limit) return x % bound;
  }
}

/**
 * The set to submit for an order: its claims (each a sealed first claim, 160 bytes) and `pad(q) - q` decoys of
 * uniform random bytes, in uniformly random order. Every entry is a fresh copy. `random` gives n random bytes (the
 * platform's by default); a decoy that equals an entry already in the set is drawn again, so no two entries are
 * alike. Refuses an empty order ("no decoy without a real order"), one past 10 tickets, an entry that is not 160
 * bytes, and a claim given twice.
 */
export function padOrder(claims: readonly Bytes[], random: (n: number) => Bytes = platformRandom): Bytes[] {
  if (!Array.isArray(claims)) throw new Error("padOrder takes a list of claims");
  const size = padSize(claims.length);
  const set: Bytes[] = [];
  for (const c of claims) {
    if (!(c instanceof Uint8Array) || c.length !== ENTRY_SIZE) throw new Error(`a claim is ${ENTRY_SIZE} bytes`);
    if (set.some((e) => equal(e, c))) throw new Error("a claim is given twice");
    set.push(c.slice());
  }
  while (set.length < size) {
    const d = random(ENTRY_SIZE).slice();
    if (d.length !== ENTRY_SIZE) throw new Error(`the random source gave ${d.length} bytes, not ${ENTRY_SIZE}`);
    if (!set.some((e) => equal(e, d))) set.push(d);
  }
  // Fisher-Yates: every order of the set equally likely.
  for (let j = set.length - 1; j > 0; j--) {
    const k = below(j + 1, random);
    [set[j], set[k]] = [set[k]!, set[j]!];
  }
  return set;
}
