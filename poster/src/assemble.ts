// Builds one batch from the queue. Posting practice (spec §9), not a reader rule: offset 0 is the stamp place
// (filler until stamps exist, never a ticket); at most OPEN_PLACES entries from the open endpoint; tills fill the
// rest; the entries go to places 1-24 at random; every other place is filler (160 uniform random bytes).

import { randomBytes } from "node:crypto";
import { buildBatch, ENTRY_SIZE, BATCH_ENTRIES, STAMP_OFFSET, type Bytes } from "../../src/index.ts";

export const TICKET_PLACES = BATCH_ENTRIES - 1; // 24
export const OPEN_PLACES = 6;

export type Source = "till" | "open";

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
 * Takes entries in queue order (oldest first): open ones only while fewer than OPEN_PLACES are taken, till ones
 * while places remain. The queue order is the caller's; nothing here looks at an entry's bytes.
 */
export function assemble(queue: readonly Waiting[], rnd: Random = systemRandom): Assembled {
  const placed: Bytes[] = [];
  let open = 0;
  for (const w of queue) {
    if (placed.length === TICKET_PLACES) break;
    if (w.entry.length !== ENTRY_SIZE) throw new Error("an entry is 160 bytes");
    if (w.source === "open") {
      if (open === OPEN_PLACES) continue;
      open++;
    }
    placed.push(w.entry);
  }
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
