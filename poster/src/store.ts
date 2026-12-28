// The poster's durable state: one append-only journal, each record written and fsynced before it takes effect (a group's
// before anything outside the store can act on them: `together`), the whole state rebuilt by replaying it. An entry is on disk before its sender hears back. A batch's 4,000 bytes are on
// disk (frozen) before any operator is shown them, and every Post signature (seq, deadline) and every transaction
// (hash and raw bytes, at its gas nonce) before it is simulated or sent: after a crash anywhere the same bytes go out
// again or are cancelled, never different ones (SPEC §9, Sending). Final batches are taken in per poster key of the
// two poster sets, each key's point with the finalised block it was read at, so a read below that block is known for
// a lag and not taken for a contradiction.

import { closeSync, existsSync, fsyncSync, ftruncateSync, mkdirSync, openSync, readSync, statSync, writeSync } from "node:fs";
import { join } from "node:path";
import { BATCH_ENTRIES, entryAt, fromHex, keccak256, toHex, type Bytes } from "../../src/index.ts";
import { OWN_START, type OwnPoint } from "../../src/chain/index.ts";
import type { Source } from "./assemble.ts";
import type { LevelState } from "./level.ts";
import { anyLeft, type Booking } from "./schedule.ts";

type Hex = `0x${string}`;

export type EntryState = "queued" | "placed";

export interface LiveEntry {
  hex: Hex;
  entry: Bytes;
  /** keccak256 of the 160 bytes: what "this entry is in the stream" is decided by. */
  id: Hex;
  tag: Hex;
  source: Source;
  at: number;
  state: EntryState;
  /** placed: our batch's root. */
  root?: Hex;
}

export interface SignedTx {
  hash: Hex;
  /** What is sent; "0x" for a post whose batch is final (kept on disk only). */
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
  /** The 4,000 bytes, frozen: the only form its entries leave in until it is taken apart. Null once final. */
  payload: Hex | null;
  /** Its real entries (the rest is filler); none once final. */
  entries: Hex[];
  /** The poster key it is bound to: every attempt is signed by it. */
  key: number;
  at: number;
  attempts: Attempt[];
  /** How many of its attempts are dead (as of a safe block timed past their deadline, root not in the stream). */
  dead: number;
  /** An id of its real entries found landed in another batch of either poster set. */
  elsewhere: Hex | null;
  /**
   * Its bytes were in a block (a transaction it was sent in was mined, landed or refused, in a block kept or later
   * replaced), so it is never taken apart: the public could then set it beside the batches its entries went out in.
   */
  public: boolean;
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
  | { t: "spent"; roots: Hex[] }
  | { t: "elsewhere"; root: Hex; id: Hex }
  | { t: "public"; root: Hex }
  | { t: "apart"; root: Hex }
  | { t: "fin"; poster: Hex; index: number; root: Hex; ids: Hex[]; count: number; fp: Hex; block: string; time: string; at: string }
  // No payload for a batch of ours: its freeze record holds the bytes.
  | { t: "bind"; root: Hex; payload?: Hex }
  | { t: "unread"; root: Hex }
  | { t: "booking"; id: string; start: number; supply: number; count: number; till: Hex; at: number }
  | { t: "level"; level: number; since: number }
  // Records written together: all of them count, or (the line torn) none.
  | { t: "group"; of: Rec[] };

/**
 * duplicate: these bytes are waiting, or are a place of a batch of ours. in-stream: these bytes are final in the
 * stream. tag-waiting: this till has another entry waiting at this tag. tag-full: an open entry at a tag
 * MAX_OPEN_PER_TAG entries are waiting at.
 */
export type AddResult = "stored" | "duplicate" | "in-stream" | "tag-waiting" | "tag-full";

/**
 * A tag can be waiting under other bytes than the real entry's: anyone who knows the slot secret can send junk at it
 * through the open endpoint. So a second, different open entry at a waiting tag is kept, and a third is not: two
 * entries at one tag tell a watcher that place is real, and the only party who can cause that already knows the ticket.
 */
export const MAX_OPEN_PER_TAG = 2;

/** A poster key's batches taken in as final. */
export interface PosterFinal {
  /** Its point after them: how many, and its fingerprint over them (the stream's accOf, 26 bytes). */
  count: number;
  fingerprint: Hex;
  /** The stream index of the last. */
  last: number;
  /** Their block times, in order: a turn's snapshot reads those in its window. */
  times: bigint[];
}

/** A final batch of a poster key as the engine hands it over: with that key's point after it. */
export interface FinalBatch {
  poster: Hex;
  index: number;
  root: Hex;
  /** The ids (entryId) of its 25 places. */
  ids: Hex[];
  count: number;
  fingerprint: Hex;
  block: bigint;
  time: bigint;
  /** The finalised block of the read that proved it. */
  at: bigint;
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
   * Ids of every place of every final batch of either poster set: those exact bytes never go out again. A tag final
   * under other bytes blocks nothing: the reader keeps a tag awaited past an entry that fails, so the real one still
   * counts. A batch of any other key is never taken in: a stranger's copy of a waiting entry settles nothing (SPEC §9,
   * Bound entries).
   */
  readonly finalIds = new Set<Hex>();
  /**
   * Batches of either poster set a read showed in a block, not yet final, with their bytes. A block replaced later takes
   * back nothing: whoever kept it can set those bytes beside any other payload, so each id of their places not yet
   * final stays bound to them (`boundTo`, the first such batch) and goes out in no other payload.
   */
  readonly bindings = new Map<Hex, { payload: Hex; ids: Hex[] }>();
  private readonly boundTo = new Map<Hex, Hex>();
  /**
   * Roots of batches of either set a read showed in a block without their bytes: nothing could be bound to them. One
   * leaves when a read gives its bytes or it is taken in as final. While one stays, an entry it carries can be placed
   * in another payload without our knowing, so the engine alarms.
   */
  readonly unread = new Set<Hex>();
  /**
   * Roots of batches of ours, retired, that an entry handed in since the engine last looked was bound to: that entry
   * was answered as a duplicate. In memory only: it is a notice, and the engine clears it.
   */
  readonly retiredDuplicates = new Set<Hex>();
  readonly batches = new Map<Hex, OurBatch>();
  private readonly open = new Map<Hex, OurBatch>();
  /**
   * Open batches our own transaction landed that then stood at the safe block: that nonce is spent for good, so no post
   * of theirs can still be mined and none needs a cancel. Kept across a restart, which else would sign one for each,
   * and with them real ones for the posts in flight behind.
   */
  readonly spentRoots = new Set<Hex>();
  /** Per poster key, its attempts in gas-nonce order: one nonce, one attempt. */
  private readonly lanes = new Map<number, Attempt[]>();
  /**
   * The ids of every place of every open batch, filler too -> that batch: bytes anyone saw in a pending batch are
   * never taken in as a new entry, or they could go out again in another batch of the set.
   */
  private readonly openIds = new Map<Hex, Hex>();
  readonly placedSlots = new Set<string>();
  /** Per booking id, how many of its items are placed (a requeue gives one back). */
  readonly bookedCount = new Map<string, number>();
  lastBaseWindow: number | null = null;
  readonly bookings: Booking[] = [];
  /** The time of the other set's last batch (unix seconds), as the engine's last read showed it: in memory only. */
  bookedFrom: number | undefined;
  /** The rate level and the window it began with (level.ts), as last written down. */
  level: LevelState = { level: 0, since: null };
  /** Per till, when each entry it handed in was taken (ms), until `intake` is asked past it. */
  private readonly takenIn = new Map<Source, number[]>();
  /** Per poster key of either set (lowercase), its batches taken in as final. */
  readonly finals = new Map<Hex, PosterFinal>();
  /**
   * The finalised block of the last read that moved a point: every point was read at or below it. Null until one
   * moved, and then every point but the start carries it.
   */
  finalAt: bigint | null = null;
  private fd: number;
  private bytes = 0;
  /** The records of the group being made (`together`), or null. */
  private group: Rec[] | null = null;
  private failed: Error | null = null;

  private constructor(readonly dir: string) {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = join(dir, "journal");
    // A line counts only when whole: it parses and its newline follows. Only the last can be torn (a crash mid-write,
    // so its write never returned and nothing acted on it); it is cut off before anything is appended, or the next
    // record would join it on one line and be lost with it.
    let keep: number | null = null;
    if (existsSync(file)) {
      const { size } = statSync(file);
      let k = 0;
      for (const { line, start, end } of linesOf(file)) {
        k++;
        let rec: Rec | null = null;
        try {
          if (end !== null) rec = JSON.parse(line.toString("utf8")) as Rec;
        } catch {}
        if (rec === null) {
          if (end !== null && end < size) throw new Error(`journal line ${k} does not parse`);
          keep = start;
          break;
        }
        this.apply(rec);
      }
      this.bytes = keep ?? size;
    }
    this.fd = openSync(file, "a", 0o600);
    if (keep !== null) {
      ftruncateSync(this.fd, keep);
      fsyncSync(this.fd);
    }
  }

  /** The journal's size on disk, in bytes. */
  get journalBytes(): number {
    return this.bytes;
  }

  /** The write that failed, after which the store takes none; null while it takes them. */
  get broken(): Error | null {
    return this.failed;
  }

  static open(dir: string): Store {
    return new Store(dir);
  }

  close(): void {
    closeSync(this.fd);
  }

  /**
   * Runs `f` and writes every record it makes as one line under one fsync: a crash keeps all of them or none. They take
   * effect in memory as they are made, before they are on disk, so `f` must do nothing outside this store: it is
   * synchronous, and nothing else runs until its records are down.
   */
  together<T>(f: () => T): T {
    if (this.group) return f();
    this.group = [];
    try {
      return f();
    } finally {
      const recs = this.group;
      this.group = null;
      if (recs.length === 1) this.append(recs[0]!);
      else if (recs.length > 1) this.append({ t: "group", of: recs });
    }
  }

  private write(rec: Rec): void {
    if (this.failed) throw this.failed;
    if (this.group) this.group.push(rec);
    else this.append(rec);
    this.apply(rec);
  }

  /**
   * After one failed write the store takes no more: what is on disk may end mid-line, which a restart cuts off, and a
   * record written behind it would make the journal unreadable; a group's records are in memory without being on disk.
   */
  private append(rec: Rec): void {
    try {
      const line = Buffer.from(JSON.stringify(rec) + "\n");
      for (let n = 0; n < line.length; ) n += writeSync(this.fd, line, n);
      fsyncSync(this.fd);
      this.bytes += line.length;
    } catch (e) {
      this.failed = new Error(`the journal could not be written, nothing more is until a restart: ${(e as Error).message}`, { cause: e });
      throw this.failed;
    }
  }

  private apply(r: Rec): void {
    switch (r.t) {
      case "group":
        for (const x of r.of) this.apply(x);
        return;
      case "add": {
        const entry = fromHex(r.e);
        const tag = tagOf(entry);
        const id = entryId(entry);
        this.entries.set(r.e, { hex: r.e, entry, id, tag, source: r.src, at: r.at, state: "queued" });
        const at = this.byTag.get(tag);
        if (at) at.add(r.e);
        else this.byTag.set(tag, new Set([r.e]));
        this.byId.set(id, r.e);
        if (r.src !== "open") {
          const times = this.takenIn.get(r.src);
          if (times) times.push(r.at);
          else this.takenIn.set(r.src, [r.at]);
        }
        return;
      }
      case "freeze": {
        // Bytes already bound were in a block: a batch of them is public from the start.
        const b: OurBatch = { root: r.root, slot: r.slot, payload: r.payload, entries: r.entries, key: r.key, at: r.at, attempts: [], dead: 0, elsewhere: null, public: this.bindings.has(r.root), outcome: "open" };
        this.batches.set(r.root, b);
        this.open.set(r.root, b);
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
      case "spent":
        for (const root of r.roots) if (this.open.has(root)) this.spentRoots.add(root);
        return;
      case "elsewhere": {
        const b = this.batches.get(r.root)!;
        b.elsewhere ??= r.id;
        return;
      }
      case "public":
        this.batches.get(r.root)!.public = true;
        return;
      case "apart": {
        const b = this.batches.get(r.root)!;
        b.outcome = "apart";
        this.open.delete(r.root);
        this.spentRoots.delete(r.root);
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
      case "fin": {
        // A journal of a poster that took in every key's batches as one stream: its intake cannot be carried over.
        if (r.fp === undefined || r.at === undefined) throw new Error("a final batch recorded without its poster's point: a journal of an older poster");
        for (const id of r.ids) this.finalIds.add(id);
        const ours = this.batches.get(r.root);
        if (ours && ours.outcome === "open") {
          ours.outcome = "final";
          this.open.delete(r.root);
          this.spentRoots.delete(r.root);
          this.closeIds(ours);
          // Final cannot be undone, so none of these bytes is sent or bound again: they stay on disk only. Its cancels
          // are kept: one whose nonce is not spent yet still goes again (another sender landed the batch).
          ours.payload = null;
          ours.entries = [];
          for (const a of ours.attempts) for (const tx of a.txs) tx.raw = "0x";
        }
        for (const id of r.ids) {
          const e = this.byId.get(id);
          if (e) this.forget(e);
          const bound = this.boundTo.get(id);
          if (bound === undefined) continue;
          this.boundTo.delete(id);
          const b = this.bindings.get(bound);
          if (b && !b.ids.some((x) => this.boundTo.get(x) === bound)) this.bindings.delete(bound);
        }
        this.bindings.delete(r.root);
        this.unread.delete(r.root);
        const f = this.finals.get(r.poster) ?? { count: 0, fingerprint: toHex(OWN_START.fingerprint) as Hex, last: -1, times: [] };
        f.count = r.count;
        f.fingerprint = r.fp;
        f.last = r.index;
        f.times.push(BigInt(r.time));
        this.finals.set(r.poster, f);
        const at = BigInt(r.at);
        if (this.finalAt === null || at > this.finalAt) this.finalAt = at;
        return;
      }
      case "booking":
        this.bookings.push({ id: r.id, start: r.start, supply: r.supply, count: r.count, till: r.till });
        return;
      case "level":
        this.level = { level: r.level, since: r.since };
        return;
      case "bind": {
        const ours = this.batches.get(r.root);
        this.unread.delete(r.root);
        // Every place of a final batch is final: nothing is left to bind.
        if (ours?.outcome === "final") return;
        const payload = r.payload ?? ours?.payload;
        if (!payload) throw new Error(`journal: batch ${r.root} bound without its bytes, and not one of ours`);
        const ids = placeIds(payload).filter((id) => !this.finalIds.has(id));
        if (ids.length === 0) return;
        this.bindings.set(r.root, { payload, ids });
        for (const id of ids) if (!this.boundTo.has(id)) this.boundTo.set(id, r.root);
        return;
      }
      case "unread":
        this.unread.add(r.root);
        return;
      default:
        // Skipped, what it records would be lost without a word: a newer program wrote this journal.
        throw new Error(`the journal holds a record of a kind this program does not know: ${String((r as { t: unknown }).t).slice(0, 40)}`);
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
    // A place of a batch of ours no longer open is bound to its public bytes, which we never send again: it would wait
    // for good.
    const bound = this.boundTo.get(entryId(entry));
    if (this.entries.has(hex) || this.openIds.has(entryId(entry))) return "duplicate";
    if (bound !== undefined && this.batches.has(bound)) {
      // Not kept by us, and its own set may be gone: said once, so the case is seen if it ever happens.
      this.retiredDuplicates.add(bound);
      return "duplicate";
    }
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

  /** The batch's bytes were in a block: public for good. */
  public(root: Hex): void {
    this.write({ t: "public", root });
  }

  /** A batch of either poster set a read showed in a block, with its bytes, unless held already or every place final. */
  bind(root: Hex, payload: Hex): void {
    // One noted as shown without its bytes is written even with nothing left to bind: the record ends the note.
    if (!this.unread.has(root) && (this.bindings.has(root) || placeIds(payload).every((id) => this.finalIds.has(id)))) return;
    this.write(this.batches.has(root) ? { t: "bind", root } : { t: "bind", root, payload });
  }

  /** A batch of either poster set a read showed in a block without its bytes: noted once, until its bytes or its end. */
  noteUnread(root: Hex): void {
    if (this.unread.has(root) || this.bindings.has(root)) return;
    this.write({ t: "unread", root });
  }

  /** The batch whose bytes this id is bound to, if any. */
  boundRoot(id: Hex): Hex | null {
    return this.boundTo.get(id) ?? null;
  }

  /**
   * The entries held here that are bound to this batch's bytes while waiting elsewhere: queued, or on another open batch
   * whose own bytes are not public (one whose bytes are goes out as itself). Nothing else could carry them.
   */
  awaited(root: Hex): LiveEntry[] {
    return (this.bindings.get(root)?.ids ?? []).flatMap((id) => {
      const e = this.byId.get(id);
      if (e === undefined || this.boundTo.get(id) !== root) return [];
      const x = this.entries.get(e)!;
      return x.root === undefined || (x.root !== root && !this.batches.get(x.root)!.public) ? [x] : [];
    });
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

  /**
   * The open batch that carries this id as one of its real entries (never a filler place), if any. An entry names a
   * batch only while placed on it: taking the batch apart clears it, and its going final forgets the entry.
   */
  openBatchOfEntry(id: Hex): OurBatch | null {
    const e = this.byId.get(id);
    const root = e === undefined ? undefined : this.entries.get(e)!.root;
    return root === undefined ? null : this.batches.get(root)!;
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
    for (const id of placeIds(b.payload!)) if (this.openIds.get(id) === b.root) this.openIds.delete(id);
  }

  /** A final batch of a poster key, the next of that key: its count one more, its index past the last. */
  final(f: FinalBatch): void {
    const poster = f.poster.toLowerCase() as Hex;
    const now = this.finals.get(poster);
    const [count, last] = now ? [now.count, now.last] : [0, -1];
    if (f.count !== count + 1 || f.index <= last) throw new Error(`final batch ${f.index} of ${poster} out of order (its ${f.count}th, after its ${count}th at ${last})`);
    if (this.finalAt !== null && f.at < this.finalAt) throw new Error(`final batch ${f.index} read at block ${f.at}, below ${this.finalAt}`);
    this.write({
      t: "fin",
      poster,
      index: f.index,
      root: f.root,
      ids: f.ids,
      count: f.count,
      fp: f.fingerprint,
      block: f.block.toString(),
      time: f.time.toString(),
      at: f.at.toString(),
    });
  }

  /** Where a poster key's batches start that are not yet taken in: its point, or its start. */
  pointOf(poster: Hex): OwnPoint {
    const f = this.finals.get(poster.toLowerCase() as Hex);
    return f ? { count: f.count, fingerprint: fromHex(f.fingerprint) } : { count: OWN_START.count, fingerprint: OWN_START.fingerprint.slice() };
  }

  addBooking(b: Booking, at: number): void {
    this.write({ t: "booking", id: b.id, start: b.start, supply: b.supply, count: b.count, till: b.till, at });
  }

  /** Written down before the first batch at that level is sent. */
  setLevel(s: LevelState): void {
    if (s.since === null) throw new Error("a level is written down with the window it begins with");
    this.write({ t: "level", level: s.level, since: s.since });
  }

  /**
   * How many entries a till handed in during [from, to) (ms, the clock they were taken by), wherever they are now. What
   * came before `from` is forgotten: ask with times that never go back.
   */
  intake(till: string, from: number, to: number): number {
    const kept = (this.takenIn.get(till as Source) ?? []).filter((t) => t >= from);
    if (kept.length) this.takenIn.set(till as Source, kept);
    else this.takenIn.delete(till as Source);
    return kept.filter((t) => t < to).length;
  }

  /** Our batches neither final nor taken apart, in the order they were frozen. */
  openBatches(): OurBatch[] {
    return [...this.open.values()];
  }

  /** Written down once these batches of ours, landed by our own transactions, stand at the safe block. */
  spent(roots: Hex[]): void {
    this.write({ t: "spent", roots });
  }

  /** The bytes of a batch in the journal: one of ours not yet final, or one of either set a read showed. */
  payloadOf(root: Hex): Bytes | null {
    const hex = this.open.get(root)?.payload ?? this.bindings.get(root)?.payload;
    return hex ? fromHex(hex) : null;
  }

  /**
   * Bookings this set still has items of to post, however late: what a till can hold the poster to at once is bounded
   * by the inbox. Those due by the other set's last batch (`bookedFrom`) were that set's, as the timetable has it.
   */
  activeBookings(): number {
    const posted = { lastBaseWindow: this.lastBaseWindow, placed: this.placedSlots, bookedCount: this.bookedCount, ...(this.bookedFrom === undefined ? {} : { bookedFrom: this.bookedFrom }) };
    return this.bookings.filter((b) => anyLeft(b, posted)).length;
  }
}

/** How much of the journal is read at a time. */
const READ_BYTES = 1 << 22;

/**
 * A file's lines in order, a piece of it in memory at a time (a file past 2 GiB cannot be read whole): each with where
 * it starts and where the next one does, null for a last line without its newline.
 */
function* linesOf(file: string): Generator<{ line: Buffer; start: number; end: number | null }> {
  const fd = openSync(file, "r");
  try {
    let rest: Buffer[] = [];
    let start = 0;
    let at = 0;
    for (;;) {
      const piece = Buffer.allocUnsafe(READ_BYTES);
      const n = readSync(fd, piece, 0, READ_BYTES, at);
      if (n === 0) break;
      let from = 0;
      for (let nl = piece.subarray(0, n).indexOf(0x0a); nl >= 0; nl = piece.subarray(0, n).indexOf(0x0a, from)) {
        const line = rest.length ? Buffer.concat([...rest, piece.subarray(from, nl)]) : piece.subarray(from, nl);
        yield { line, start, end: at + nl + 1 };
        rest = [];
        from = nl + 1;
        start = at + from;
      }
      if (from < n) rest.push(piece.subarray(from, n));
      at += n;
    }
    if (rest.length) yield { line: Buffer.concat(rest), start, end: null };
  } finally {
    closeSync(fd);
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

/** "b:{id}:{item}" -> id; a base slot -> null. The id itself has no colon (`bookingId`). */
function bookingOf(slot: string): string | null {
  if (!slot.startsWith("b:")) return null;
  return slot.slice(2, slot.lastIndexOf(":"));
}

export { entryId, tagOf };
