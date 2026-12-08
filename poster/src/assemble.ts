// Builds one batch from the queue. Posting practice (spec §9), not a reader rule: offset 0 is the stamp place
// (filler until stamps exist, never a ticket); at most OPEN_PLACES entries from the open endpoint; each seller first
// its share (the shares together at most TILL_PLACES, so every share holds whatever the others send), then, by
// default, the places still free to the sellers' entries still waiting ("tills use any free place"); the entries go
// to places 1-24 at random; every other place is filler (160 uniform random bytes).

import { randomBytes } from "node:crypto";
import { buildBatch, ENTRY_SIZE, BATCH_ENTRIES, STAMP_OFFSET, type Bytes } from "../../src/index.ts";
import { TILL_PLACES } from "./schedule.ts";

export const TICKET_PLACES = BATCH_ENTRIES - 1; // 24
export const OPEN_PLACES = 6;
if (TICKET_PLACES - OPEN_PLACES !== TILL_PLACES) throw new Error("the till places are the ticket places less the open ones");

/** "open" (a holder, through the open endpoint) or the seller that signed it in: its address, lowercase. */
export type Source = "open" | `0x${string}`;

/** Places of one batch each seller may fill; a seller not in it gets none. */
export type Shares = ReadonlyMap<string, number>;

/** Refuses shares that are not whole numbers or add up to more than TILL_PLACES. */
export function checkShares(shares: Shares): void {
  let sum = 0;
  for (const [seller, n] of shares) {
    if (!/^0x[0-9a-f]{40}$/.test(seller)) throw new Error(`seller ${seller}: a lowercase address`);
    if (!Number.isInteger(n) || n < 0) throw new Error(`seller ${seller}: a share is a whole number of places`);
    sum += n;
  }
  if (sum > TILL_PLACES) throw new Error(`the shares add up to ${sum} places; at most ${TILL_PLACES}`);
}

export interface Waiting {
  entry: Bytes;
  source: Source;
}

export interface Assembled {
  payload: Bytes;
  /** The entries placed, in queue order. */
  placed: Bytes[];
}

/** A source of uniform random bytes; tests pass their own. */
export type Random = (n: number) => Bytes;
export const systemRandom: Random = (n) => new Uint8Array(randomBytes(n));

/** Uniform integer in [0, n) by rejection, from the given source. */
function below(n: number, rnd: Random): number {
  const limit = Math.floor(0x1_0000_0000 / n) * n;
  for (;;) {
    const b = rnd(4);
    const x = ((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8) | b[3]!) >>> 0;
    if (x < limit) return x % n;
  }
}

/**
 * Takes entries in queue order (oldest first): open ones only while fewer than OPEN_PLACES are taken, each seller's
 * only while it has filled fewer places than its share. The queue order is the caller's; nothing here looks at an
 * entry's bytes.
 */
export function assemble(queue: readonly Waiting[], shares: Shares, rnd: Random = systemRandom, spareToSellers = true): Assembled {
  checkShares(shares);
  const placed: Bytes[] = [];
  const taken = new Map<string, number>();
  /** Entries of sellers with a share in this batch, past that share: candidates for the places left free. */
  const over: Bytes[] = [];
  let open = 0;
  for (const w of queue) {
    // An early exit only: the shares (at most 18 in all) and the open cap (6) already keep this pass within 24.
    if (placed.length === TICKET_PLACES) break;
    if (w.entry.length !== ENTRY_SIZE) throw new Error("an entry is 160 bytes");
    if (w.source === "open") {
      if (open === OPEN_PLACES) continue;
      open++;
    } else {
      const share = shares.get(w.source) ?? 0;
      const used = taken.get(w.source) ?? 0;
      if (used >= share) {
        if (share > 0) over.push(w.entry);
        continue;
      }
      taken.set(w.source, used + 1);
    }
    placed.push(w.entry);
  }
  // Off: a free place stays filler, so what a batch carries from one seller never depends on another's backlog.
  if (spareToSellers) for (const e of over) if (placed.length < TICKET_PLACES) placed.push(e);
  // Places 1..24 in a uniformly random order (Fisher-Yates); the first placed.length of them get the entries.
  const places = Array.from({ length: TICKET_PLACES }, (_, k) => k + 1);
  for (let k = places.length - 1; k > 0; k--) {
    const j = below(k + 1, rnd);
    [places[k], places[j]] = [places[j]!, places[k]!];
  }
  const entries: Bytes[] = Array.from({ length: BATCH_ENTRIES }, () => rnd(ENTRY_SIZE));
  placed.forEach((e, k) => {
    entries[places[k]!] = e;
  });
  if (STAMP_OFFSET !== 0) throw new Error("the stamp place is offset 0");
  return { payload: buildBatch(entries), placed };
}
