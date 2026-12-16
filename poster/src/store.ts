// The poster's durable state: one append-only journal, each record written and fsynced before it takes effect, the
// whole state rebuilt by replaying it. An entry is on disk before its sender hears back; a transaction is on disk
// (hash and raw bytes) before it is broadcast, so a crash anywhere leaves it rebroadcastable or cancellable.

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { fromHex, keccak256, toHex, type Bytes } from "../../src/index.ts";
import type { Source } from "./assemble.ts";
import type { Booking } from "./schedule.ts";

type Hex = `0x${string}`;

export type EntryState = "queued" | "placed" | "shadowed";

export interface LiveEntry {
  hex: Hex;
  entry: Bytes;
  /** keccak256 of the 160 bytes: what "this entry is in the stream" is decided by. */
  id: Hex;
  tag: Hex;
  source: Source;
  at: number;
  state: EntryState;
  /** placed: our batch's root. shadowed: the root of the batch that carries its tag, at `index`. */
  root?: Hex;
  index?: number;
}

export interface SignedTx {
  hash: Hex;
  raw: Hex;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface OurBatch {
  root: Hex;
  slot: string;
  entries: Hex[];
  key: number;
  nonce: number;
  at: number;
  tx: SignedTx;
  cancel: SignedTx | null;
  /** Final in the stream: done. Requeued: its nonce went to the cancel, its entries went back. */
  outcome: "open" | "final" | "requeued";
}

type Rec =
  | { t: "add"; e: Hex; src: Source; at: number }
  | { t: "place"; root: Hex; slot: string; entries: Hex[]; key: number; nonce: number; at: number; tx: Hex; raw: Hex; maxFee: string; prio: string }
  | { t: "cancel"; root: Hex; tx: Hex; raw: Hex; maxFee: string; prio: string }
  | { t: "requeue"; root: Hex }
  | { t: "shadow"; e: Hex; index: number; root: Hex }
  | { t: "unshadow"; e: Hex }
  | { t: "fin"; index: number; root: Hex; ids: Hex[]; acc: Hex; poster: Hex; block: string; time: string }
  | { t: "booking"; id: string; start: number; count: number; till: Hex; at: number };

/**
 * duplicate: these bytes are waiting. in-stream: these bytes are final in the stream. tag-waiting: this till has
 * another entry waiting at this tag. tag-full: an open entry at a tag MAX_OPEN_PER_TAG entries are waiting at.
 */
export type AddResult = "stored" | "duplicate" | "in-stream" | "tag-waiting" | "tag-full";

/**
 * A tag can be waiting under other bytes than the real entry's: anyone who knows the slot secret can send junk at it
 * through the open endpoint. So a second, different open entry at a waiting tag is kept, and a third is not: two
 * entries at one tag tell a watcher that place is real, and the only party who can cause that already knows the ticket.
 */
export const MAX_OPEN_PER_TAG = 2;

/** Where a poster's last final batch sits. */
export interface LastBatch {
  index: number;
  block: bigint;
  time: bigint;
}

/** A final batch as the engine hands it over. */
export interface FinalBatch {
  index: number;
  root: Hex;
  /** The ids (entryId) of its 25 places. */
  ids: Hex[];
  acc: Hex;
  poster: Hex;
  block: bigint;
  time: bigint;
}

const tagOf = (e: Bytes): Hex => toHex(e.slice(0, 32)) as Hex;
const entryId = (e: Bytes): Hex => toHex(keccak256(e)) as Hex;

export class Store {
  /** Live entries in arrival order (a requeued entry keeps its place). */
  readonly entries = new Map<Hex, LiveEntry>();
  /** Tag -> the live entries at it (a few at most). */
  private readonly byTag = new Map<Hex, Set<Hex>>();
  private readonly byId = new Map<Hex, Hex>();
  /**
   * Ids of every place of every final batch: those exact bytes never go out again. A tag final under other bytes
   * blocks nothing: the reader keeps a tag awaited past an entry that fails, so the real one still counts.
   */
  readonly finalIds = new Set<Hex>();
  readonly batches = new Map<Hex, OurBatch>();
  readonly placedSlots = new Set<string>();
  /** Per booking id, how many of its items are placed (a requeue gives one back). */
  readonly bookedCount = new Map<string, number>();
  lastBaseWindow: number | null = null;
  readonly bookings: Booking[] = [];
  /** Each poster address's last final batch (a handful of posters, so a small map). */
  readonly lastBy = new Map<Hex, LastBatch>();
  /** Each poster address's number of final batches taken in: with a latest read, a poster key's seq. */
  readonly countBy = new Map<Hex, number>();
  /** The stream point every final batch up to has been taken in. */
  point: { count: number; acc: Hex } = { count: 0, acc: toHex(new Uint8Array(32)) as Hex };
  private fd: number;

  private constructor(readonly dir: string) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = join(dir, "journal");
    if (existsSync(file)) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, k) => {
        if (line === "") return;
        let rec: Rec;
        try {
          rec = JSON.parse(line) as Rec;
        } catch (e) {
          // Only the last line can be torn (a crash mid-write): it never took effect.
          if (k >= lines.length - 2) return;
          throw new Error(`journal line ${k + 1} does not parse`);
        }
        this.apply(rec);
      });
    }
    this.fd = openSync(file, "a", 0o600);
  }

  static open(dir: string): Store {
    return new Store(dir);
  }

  close(): void {
    closeSync(this.fd);
  }

  private write(rec: Rec): void {
    writeSync(this.fd, JSON.stringify(rec) + "\n");
    fsyncSync(this.fd);
    this.apply(rec);
  }

  private apply(r: Rec): void {
    switch (r.t) {
      case "add": {
        const entry = fromHex(r.e);
        const tag = tagOf(entry);
        const id = entryId(entry);
        this.entries.set(r.e, { hex: r.e, entry, id, tag, source: r.src, at: r.at, state: "queued" });
        const at = this.byTag.get(tag);
        if (at) at.add(r.e);
        else this.byTag.set(tag, new Set([r.e]));
        this.byId.set(id, r.e);
        return;
      }
      case "place": {
        const tx = { hash: r.tx, raw: r.raw, maxFeePerGas: BigInt(r.maxFee), maxPriorityFeePerGas: BigInt(r.prio) };
        this.batches.set(r.root, { root: r.root, slot: r.slot, entries: r.entries, key: r.key, nonce: r.nonce, at: r.at, tx, cancel: null, outcome: "open" });
        this.placedSlots.add(r.slot);
        const bid = bookingOf(r.slot);
        if (bid !== null) this.bookedCount.set(bid, (this.bookedCount.get(bid) ?? 0) + 1);
        const w = r.slot.startsWith("w:") ? Number(r.slot.slice(2)) : null;
        if (w !== null && (this.lastBaseWindow === null || w > this.lastBaseWindow)) this.lastBaseWindow = w;
        for (const e of r.entries) {
          const x = this.entries.get(e);
          if (x) {
            x.state = "placed";
            x.root = r.root;
            delete x.index;
          }
        }
        return;
      }
      case "cancel": {
        const b = this.batches.get(r.root);
        if (b) b.cancel = { hash: r.tx, raw: r.raw, maxFeePerGas: BigInt(r.maxFee), maxPriorityFeePerGas: BigInt(r.prio) };
        return;
      }
      case "requeue": {
        const b = this.batches.get(r.root);
        if (!b) return;
        b.outcome = "requeued";
        // A booking is never dropped: its slot is due again. A base window that passed stays passed.
        const bid = bookingOf(b.slot);
        if (bid !== null) {
          this.placedSlots.delete(b.slot);
          this.bookedCount.set(bid, (this.bookedCount.get(bid) ?? 1) - 1);
        }
        for (const e of b.entries) {
          const x = this.entries.get(e);
          if (x && x.state === "placed" && x.root === r.root) {
            x.state = "queued";
            delete x.root;
          }
        }
        return;
      }
      case "shadow": {
        const x = this.entries.get(r.e);
        if (x && x.state === "queued") {
          x.state = "shadowed";
          x.root = r.root;
          x.index = r.index;
        }
        return;
      }
      case "unshadow": {
        const x = this.entries.get(r.e);
        if (x && x.state === "shadowed") {
          x.state = "queued";
          delete x.root;
          delete x.index;
        }
        return;
      }
      case "fin": {
        for (const id of r.ids) this.finalIds.add(id);
        const ours = this.batches.get(r.root);
        if (ours) ours.outcome = "final";
        for (const id of r.ids) {
          const e = this.byId.get(id);
          if (e) this.forget(e);
        }
        // An entry held back for a batch at this index that turned out to be another: it goes back.
        for (const x of this.entries.values()) {
          if (x.state === "shadowed" && x.index === r.index && x.root !== r.root) {
            x.state = "queued";
            delete x.root;
            delete x.index;
          }
        }
        this.lastBy.set(r.poster, { index: r.index, block: BigInt(r.block), time: BigInt(r.time) });
        this.countBy.set(r.poster, (this.countBy.get(r.poster) ?? 0) + 1);
        this.point = { count: r.index + 1, acc: r.acc };
        return;
      }
      case "booking":
        this.bookings.push({ id: r.id, start: r.start, count: r.count, till: r.till });
        return;
    }
  }

  private forget(e: Hex): void {
    const x = this.entries.get(e);
    if (!x) return;
    this.entries.delete(e);
    this.byId.delete(x.id);
    const at = this.byTag.get(x.tag);
    if (at) {
      at.delete(e);
      if (at.size === 0) this.byTag.delete(x.tag);
    }
  }

  /**
   * Stores an entry (fsynced) unless these bytes are waiting or final, the till already has another entry waiting
   * at its tag, or it is an open entry at a full tag. Matching is by bytes, never by tag alone, so junk at a tag can
   * neither stand in for the real entry nor keep it out. The caller answers only after this.
   */
  add(entry: Bytes, source: Source, at: number): AddResult {
    if (entry.length !== 160) throw new Error("an entry is 160 bytes");
    const hex = toHex(entry) as Hex;
    if (this.entries.has(hex)) return "duplicate";
    if (this.finalIds.has(entryId(entry))) return "in-stream";
    const waiting = this.byTag.get(tagOf(entry));
    if (waiting) {
      if (source === "open") {
        if (waiting.size >= MAX_OPEN_PER_TAG) return "tag-full";
      } else if ([...waiting].some((h) => this.entries.get(h)?.source === source)) {
        return "tag-waiting";
      }
    }
    this.write({ t: "add", e: hex, src: source, at });
    return "stored";
  }

  queued(): LiveEntry[] {
    return [...this.entries.values()].filter((x) => x.state === "queued");
  }

  place(b: Omit<OurBatch, "cancel" | "outcome">): void {
    this.write({
      t: "place",
      root: b.root,
      slot: b.slot,
      entries: b.entries,
      key: b.key,
      nonce: b.nonce,
      at: b.at,
      tx: b.tx.hash,
      raw: b.tx.raw,
      maxFee: b.tx.maxFeePerGas.toString(),
      prio: b.tx.maxPriorityFeePerGas.toString(),
    });
  }

  cancel(root: Hex, tx: SignedTx): void {
    this.write({ t: "cancel", root, tx: tx.hash, raw: tx.raw, maxFee: tx.maxFeePerGas.toString(), prio: tx.maxPriorityFeePerGas.toString() });
  }

  requeue(root: Hex): void {
    this.write({ t: "requeue", root });
  }

  shadow(e: Hex, index: number, root: Hex): void {
    this.write({ t: "shadow", e, index, root });
  }

  unshadow(e: Hex): void {
    this.write({ t: "unshadow", e });
  }

  final(f: FinalBatch): void {
    if (f.index !== this.point.count) throw new Error(`final batch ${f.index} out of order (at ${this.point.count})`);
    this.write({ t: "fin", index: f.index, root: f.root, ids: f.ids, acc: f.acc, poster: f.poster, block: f.block.toString(), time: f.time.toString() });
  }

  addBooking(b: Booking, at: number): void {
    this.write({ t: "booking", id: b.id, start: b.start, count: b.count, till: b.till, at });
  }

  openBatches(): OurBatch[] {
    return [...this.batches.values()].filter((b) => b.outcome === "open");
  }

  /** Bookings with items still to place: what a till can hold the poster to at once is bounded by the inbox. */
  activeBookings(): number {
    return this.bookings.filter((b) => (this.bookedCount.get(b.id) ?? 0) < b.count).length;
  }
}

/** "b:{id}:{item}" -> id; a base slot -> null. The id itself has no colon ("{start}-{count}"). */
function bookingOf(slot: string): string | null {
  if (!slot.startsWith("b:")) return null;
  return slot.slice(2, slot.lastIndexOf(":"));
}

export { entryId, tagOf };
