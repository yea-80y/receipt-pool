// The poster's durable state: one append-only journal, each record written and fsynced before it takes effect, the
// whole state rebuilt by replaying it. An entry is on disk before its sender hears back; a transaction is on disk
// (hash and raw bytes) before it is broadcast, so a crash anywhere leaves it rebroadcastable or cancellable.

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { fromHex, toHex, type Bytes } from "../../src/index.ts";
import type { Source } from "./assemble.ts";
import type { Booking } from "./schedule.ts";

type Hex = `0x${string}`;

export type EntryState = "queued" | "placed" | "shadowed";

export interface LiveEntry {
  hex: Hex;
  entry: Bytes;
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
  | { t: "fin"; index: number; root: Hex; tags: Hex[]; acc: Hex; poster: Hex; block: string; time: string }
  | { t: "booking"; id: string; start: number; count: number; seller: Hex; at: number };

export type AddResult = "stored" | "duplicate" | "tag-waiting" | "tag-in-stream";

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
  tags: Hex[];
  acc: Hex;
  poster: Hex;
  block: bigint;
  time: bigint;
}

const tagOf = (e: Bytes): Hex => toHex(e.slice(0, 32)) as Hex;

export class Store {
  /** Live entries in arrival order (a requeued entry keeps its place). */
  readonly entries = new Map<Hex, LiveEntry>();
  private readonly byTag = new Map<Hex, Hex>();
  /** Tags of every final batch: an entry whose tag is here never goes out. */
  readonly finalTags = new Set<Hex>();
  readonly batches = new Map<Hex, OurBatch>();
  readonly placedSlots = new Set<string>();
  /** Per booking id, how many of its items are placed (a requeue gives one back). */
  readonly bookedCount = new Map<string, number>();
  lastBaseWindow: number | null = null;
  readonly bookings: Booking[] = [];
  /** Each poster address's last final batch (a handful of posters, so a small map). */
  readonly lastBy = new Map<Hex, LastBatch>();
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
        this.entries.set(r.e, { hex: r.e, entry, tag, source: r.src, at: r.at, state: "queued" });
        this.byTag.set(tag, r.e);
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
        for (const t of r.tags) this.finalTags.add(t);
        const ours = this.batches.get(r.root);
        if (ours) ours.outcome = "final";
        for (const t of r.tags) {
          const e = this.byTag.get(t);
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
        this.point = { count: r.index + 1, acc: r.acc };
        return;
      }
      case "booking":
        this.bookings.push({ id: r.id, start: r.start, count: r.count, seller: r.seller });
        return;
    }
  }

  private forget(e: Hex): void {
    const x = this.entries.get(e);
    if (!x) return;
    this.entries.delete(e);
    if (this.byTag.get(x.tag) === e) this.byTag.delete(x.tag);
  }

  /** Stores an entry (fsynced) unless it is a duplicate or its tag is taken; the caller answers only after this. */
  add(entry: Bytes, source: Source, at: number): AddResult {
    if (entry.length !== 160) throw new Error("an entry is 160 bytes");
    const hex = toHex(entry) as Hex;
    const tag = tagOf(entry);
    if (this.entries.has(hex)) return "duplicate";
    if (this.finalTags.has(tag)) return "tag-in-stream";
    if (this.byTag.has(tag)) return "tag-waiting";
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
    this.write({ t: "fin", index: f.index, root: f.root, tags: f.tags, acc: f.acc, poster: f.poster, block: f.block.toString(), time: f.time.toString() });
  }

  addBooking(b: Booking, at: number): void {
    this.write({ t: "booking", id: b.id, start: b.start, count: b.count, seller: b.seller, at });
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

export { tagOf };
