// The poster's durable state: one append-only journal, each record written and fsynced before it takes effect, the
// whole state rebuilt by replaying it. An entry is on disk before its sender hears back. A batch's 4,000 bytes are on
// disk (frozen) before any operator is shown them, and every Post signature (seq, deadline) and every transaction
// (hash and raw bytes, at its gas nonce) before it is simulated or sent: after a crash anywhere the same bytes go out
// again or are cancelled, never different ones (SPEC §9, Sending).

import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { BATCH_ENTRIES, entryAt, fromHex, keccak256, toHex, type Bytes } from "../../src/index.ts";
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

/** One Post signature of a batch and the gas key's transactions at one nonce that carry it or replace it. */
export interface Attempt {
  root: Hex;
  key: number;
  seq: number;
  deadline: bigint;
  sig: Hex;
  nonce: number;
  /** The postFor at this nonce: the first, then each fee raise of the same call, the last the current one. */
  txs: SignedTx[];
  /** The zero-value self-transfer that replaced it at this nonce, its latest price. */
  cancel: SignedTx | null;
}

export interface OurBatch {
  root: Hex;
  slot: string;
  /** The 4,000 bytes, frozen: the only form its entries leave in until it is taken apart. */
  payload: Hex;
  /** Its real entries (the rest is filler). */
  entries: Hex[];
  /** The poster key it is bound to: every attempt is signed by it. */
  key: number;
  at: number;
  attempts: Attempt[];
  /** How many of its attempts are dead (as of a safe block timed past their deadline, root not in the stream). */
  dead: number;
  /** An id of its places found landed in another batch of either poster set. */
  elsewhere: Hex | null;
  /** Final in the stream: done. Apart: taken apart, its entries back in the queue. */
  outcome: "open" | "final" | "apart";
}

interface TxRec {
  tx: Hex;
  raw: Hex;
  maxFee: string;
  prio: string;
}

type Rec =
  | { t: "add"; e: Hex; src: Source; at: number }
  | { t: "freeze"; root: Hex; slot: string; payload: Hex; entries: Hex[]; key: number; at: number }
  | ({ t: "attempt"; root: Hex; seq: number; deadline: string; sig: Hex; nonce: number } & TxRec)
  | ({ t: "bump"; root: Hex; nonce: number } & TxRec)
  | ({ t: "cancel"; root: Hex; nonce: number } & TxRec)
  | { t: "dead"; root: Hex; attempts: number; block: string; time: string }
  | { t: "elsewhere"; root: Hex; id: Hex }
  | { t: "apart"; root: Hex }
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
  /** Per poster key, its attempts in gas-nonce order: one nonce, one attempt. */
  private readonly lanes = new Map<number, Attempt[]>();
  /** The ids of every place of every open batch -> that batch: what "one of its entries landed elsewhere" is read by. */
  private readonly openIds = new Map<Hex, Hex>();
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
      case "freeze": {
        this.batches.set(r.root, { root: r.root, slot: r.slot, payload: r.payload, entries: r.entries, key: r.key, at: r.at, attempts: [], dead: 0, elsewhere: null, outcome: "open" });
        for (const id of placeIds(r.payload)) this.openIds.set(id, r.root);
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
      case "attempt": {
        const b = this.batches.get(r.root)!;
        const a: Attempt = { root: r.root, key: b.key, seq: r.seq, deadline: BigInt(r.deadline), sig: r.sig, nonce: r.nonce, txs: [txOf(r)], cancel: null };
        b.attempts.push(a);
        const lane = this.lanes.get(b.key) ?? [];
        lane.push(a);
        this.lanes.set(b.key, lane);
        return;
      }
      case "bump":
        this.attemptAt(r.root, r.nonce).txs.push(txOf(r));
        return;
      case "cancel":
        this.attemptAt(r.root, r.nonce).cancel = txOf(r);
        return;
      case "dead": {
        const b = this.batches.get(r.root)!;
        b.dead = Math.max(b.dead, r.attempts);
        return;
      }
      case "elsewhere": {
        const b = this.batches.get(r.root)!;
        b.elsewhere ??= r.id;
        return;
      }
      case "apart": {
        const b = this.batches.get(r.root)!;
        b.outcome = "apart";
        this.closeIds(b);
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
        if (ours && ours.outcome === "open") {
          ours.outcome = "final";
          this.closeIds(ours);
        }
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

  /** A new batch, bound to a poster key, before any operator is shown it: from here on it is these bytes or nothing. */
  freeze(b: { root: Hex; slot: string; payload: Hex; entries: Hex[]; key: number; at: number }): void {
    if (this.batches.has(b.root)) throw new Error(`batch ${b.root} is already frozen`);
    this.write({ t: "freeze", ...b });
  }

  /** A Post signature of a frozen batch and its first transaction, before either is simulated or sent. */
  attempt(root: Hex, a: { seq: number; deadline: bigint; sig: Hex; nonce: number }, tx: SignedTx): void {
    const b = this.batches.get(root);
    if (!b || b.outcome !== "open") throw new Error(`batch ${root} is not open`);
    if (a.nonce !== this.nextNonce(b.key)) throw new Error(`nonce ${a.nonce} is not key ${b.key}'s next (${this.nextNonce(b.key)})`);
    this.write({ t: "attempt", root, seq: a.seq, deadline: a.deadline.toString(), sig: a.sig, nonce: a.nonce, ...txRec(tx) });
  }

  /** The same call at the same nonce at higher fees. */
  bump(a: Attempt, tx: SignedTx): void {
    this.write({ t: "bump", root: a.root, nonce: a.nonce, ...txRec(tx) });
  }

  /** The self-transfer that replaces an attempt at its nonce (or a re-priced one). */
  cancel(a: Attempt, tx: SignedTx): void {
    this.write({ t: "cancel", root: a.root, nonce: a.nonce, ...txRec(tx) });
  }

  /** The batch's first `attempts` attempts are dead as of this safe block. */
  dead(root: Hex, attempts: number, block: { number: bigint; time: bigint }): void {
    this.write({ t: "dead", root, attempts, block: block.number.toString(), time: block.time.toString() });
  }

  elsewhere(root: Hex, id: Hex): void {
    this.write({ t: "elsewhere", root, id });
  }

  /** Takes a dead batch apart: its entries still waiting go back to the queue. */
  apart(root: Hex): void {
    const b = this.batches.get(root);
    if (!b || b.outcome !== "open" || b.dead < b.attempts.length) throw new Error(`batch ${root} is not dead`);
    this.write({ t: "apart", root });
  }

  /** The open batch one of whose places has this id, if any. */
  openBatchWith(id: Hex): OurBatch | null {
    const root = this.openIds.get(id);
    return root ? this.batches.get(root)! : null;
  }

  /** Poster key k's attempts in nonce order. */
  lane(key: number): readonly Attempt[] {
    return this.lanes.get(key) ?? [];
  }

  /** The gas nonce poster key k's next attempt takes: one past the last the journal holds. */
  nextNonce(key: number): number {
    const lane = this.lanes.get(key);
    return lane?.length ? lane[lane.length - 1]!.nonce + 1 : 0;
  }

  private attemptAt(root: Hex, nonce: number): Attempt {
    const a = this.batches.get(root)?.attempts.find((x) => x.nonce === nonce);
    if (!a) throw new Error(`no attempt of ${root} at nonce ${nonce}`);
    return a;
  }

  private closeIds(b: OurBatch): void {
    for (const id of placeIds(b.payload)) if (this.openIds.get(id) === b.root) this.openIds.delete(id);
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

function txRec(tx: SignedTx): TxRec {
  return { tx: tx.hash, raw: tx.raw, maxFee: tx.maxFeePerGas.toString(), prio: tx.maxPriorityFeePerGas.toString() };
}

function txOf(r: TxRec): SignedTx {
  return { hash: r.tx, raw: r.raw, maxFeePerGas: BigInt(r.maxFee), maxPriorityFeePerGas: BigInt(r.prio) };
}

/** The ids of a payload's 25 places, read through the library so the batch layout lives in one place. */
function placeIds(payload: Hex): Hex[] {
  const p = fromHex(payload);
  return Array.from({ length: BATCH_ENTRIES }, (_, k) => entryId(entryAt(p, k)));
}

/** "b:{id}:{item}" -> id; a base slot -> null. The id itself has no colon ("{start}-{count}"). */
function bookingOf(slot: string): string | null {
  if (!slot.startsWith("b:")) return null;
  return slot.slice(2, slot.lastIndexOf(":"));
}

export { entryId, tagOf };
