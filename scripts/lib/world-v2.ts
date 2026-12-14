// A schema 2 test world: one event with a class table, its terms versions, account keys and a stream of batches each
// with its poster. Deterministic: every hidden key is drawn from keccak256 over a public label and a counter, and
// every filler entry is derived from a label. Every key here is a TEST key: never use one for anything real.

import { x25519 } from "@noble/curves/ed25519.js";
import {
  BATCH_ENTRIES,
  BATCH_SIZE,
  CHUNK_SIZE,
  CLAIM_KEY_X25519,
  KIND,
  MOVE_MODE,
  PAY_MODE,
  SCOPE,
  SECP256K1_N,
  buildBatch,
  chunkAddress,
  claimKeyOf,
  classRoot,
  H,
  addr,
  b32,
  concat,
  domain,
  emptyTermsV2,
  encodeTermsV2,
  entryDigest,
  hiddenKeyPair,
  holderTag,
  makeEntry,
  orgTag,
  sealClaim,
  sealEntry,
  signDigest,
  signPaid,
  type AccountKey,
  type Bytes,
  type ClaimKey,
  type ClassRange,
  type PosterBatch,
  type ReadInputV2,
  type RegistryVersion,
  type SeatSale,
  type SeatSalesInput,
  type TermsV2,
  type TermsV2Class,
} from "../../src/index.ts";
import { CTX, DAY, K, T0, WINDOW, fillerFor, testBytes32, testKey, type TestKey } from "./fixtures.ts";
import { withS } from "./build.ts";
import { labelRandom } from "./claim-vectors.ts";

export const W = {
  ...K,
  poster1: testKey("v2/poster-1"),
  poster2: testKey("v2/poster-2"),
  poster3: testKey("v2/poster-3"),
  witness: testKey("v2/witness-1"),
  witness2: testKey("v2/witness-2"),
  /** The address of a seat book (a test one) and of another one. */
  book: testKey("v2/seat-book"),
  book2: testKey("v2/seat-book-2"),
};

/**
 * The class table of a world with a seat book: seats 0-7 (class 1), 10-11 (class 3) and 14-17 (class 5) are sold
 * through the book, 8-9 (class 2) and 12-13 (class 4) by hidden claim. Slots 18-23 are in no class.
 */
export const SEAT_CLASSES: TermsV2Class[] = [
  { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 2, payMode: PAY_MODE.SEAT_BOOK, firstSlot: 0, slotCount: 8 },
  { id: 2, moveMode: MOVE_MODE.EXCHANGE_ONLY, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 8, slotCount: 2 },
  { id: 3, moveMode: MOVE_MODE.LOCKED, maxMoves: 0, payMode: PAY_MODE.SEAT_BOOK, firstSlot: 10, slotCount: 2 },
  { id: 4, moveMode: MOVE_MODE.GIFT, maxMoves: 0, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 12, slotCount: 2 },
  { id: 5, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.SEAT_BOOK, firstSlot: 14, slotCount: 4 },
];
/** First slots of the seat classes: seat (class 1), hidden (class 2), lockedSeat (3), hidden4 (4), five (5). */
export const SEAT = { seat: 0, seat2: 1, hidden: 8, lockedSeat: 10, hidden4: 12, five: 14, noClass: 18 };

/** A purchase as the buyer's device holds it: the key part it sent, its private half, the ticket secret per seat. */
export interface Bought {
  keyPart: Bytes;
  scalar: Bytes;
  secrets: Map<number, Bytes>;
  sales: SeatSale[];
  /** What a move or a void needs of a ticket (`{ secret }`) for a seat of this purchase. */
  ticket(slot: number): { slot: number; secret: Bytes; tag: Bytes };
}

export interface SeatsOptions {
  /** The book the sales were read from (default: the world's). */
  book?: Bytes;
  /** The sales handed over (default: every sale this world made). */
  sales?: SeatSale[];
  /** Replace the computed versionBlocks. */
  versionBlocks?: (bigint | null)[];
}

/** The class table every case and stream uses unless it says otherwise. Slots 18-23 are in no class. */
export const N_DEFAULT = 24;
export const CLASSES_DEFAULT: TermsV2Class[] = [
  { id: 1, moveMode: MOVE_MODE.GIFT, maxMoves: 2, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 8 },
  { id: 2, moveMode: MOVE_MODE.EXCHANGE_ONLY, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 8, slotCount: 2 },
  { id: 3, moveMode: MOVE_MODE.LOCKED, maxMoves: 0, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 10, slotCount: 2 },
  { id: 4, moveMode: MOVE_MODE.GIFT, maxMoves: 0, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 12, slotCount: 2 },
  { id: 5, moveMode: MOVE_MODE.GIFT, maxMoves: 3, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 14, slotCount: 4 },
];
export const SLOT = { gift: 0, gift2: 1, exchange: 8, locked: 10, noMoves: 12, five: 14, noClass: 18 };

export const CUTOFF = T0 + 20n * DAY;
export const WITNESS_UNTIL = T0 + 30n * DAY;
/** witness2 signs only for slots 4-9 and only for a short while. */
export const WITNESS2_UNTIL = T0 + 3n * WINDOW;

/** A claim this world sealed: its entry, the ticket secret the buyer derived and the tag it carries. */
export interface Sealed {
  slot: number;
  entry: Bytes;
  secret: Bytes;
  tag: Bytes;
}

export interface ClaimOptions {
  flags?: number;
  ref?: Bytes;
  /** Seal to this claim public key instead of the world's own. */
  sealTo?: Bytes;
  /** Replace s in the Paid signature (s above n/2 makes it invalid). */
  badS?: boolean;
}

export interface EntryOptions {
  flags?: number;
  ref?: Bytes;
  kind?: number;
  /** Replace s in the signature (s above n/2 makes it invalid). */
  badS?: boolean;
}

export class WorldV2 {
  readonly name: string;
  readonly N: number;
  readonly eventKey: Bytes;
  readonly kE: Bytes;
  readonly claimKey: ClaimKey;
  readonly classes: TermsV2Class[];
  readonly root: Bytes;
  versions: RegistryVersion[] = [];
  keys: AccountKey[] = [];
  batches: PosterBatch[] = [];
  cancelled = false;
  cancelledFromBatch = 0;
  time = T0;
  /** Every sale this world's book recorded, in the book's order. */
  sales: SeatSale[] = [];
  private lastBlock = 0n;
  private counter = 0;
  private missing = new Set<number>();
  private replaced = new Map<number, Bytes>();

  /** The seat book the class root pins (all zero when the event has none): every version of this world names it. */
  readonly seatBook: Bytes;

  constructor(name: string, o: { N?: number; classes?: TermsV2Class[]; seatBook?: Bytes } = {}) {
    this.name = name;
    this.N = o.N ?? N_DEFAULT;
    this.classes = o.classes ?? CLASSES_DEFAULT;
    this.eventKey = testBytes32(`v2/${name}/event-key`);
    this.kE = testBytes32(`v2/${name}/kE`);
    this.claimKey = claimKeyOf(this.eventKey, this.kE);
    const table: ClassRange[] = this.classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }));
    this.seatBook = o.seatBook ?? new Uint8Array(20);
    this.root = classRoot(this.eventKey, this.N, this.seatBook, table);
  }

  get count(): number {
    return this.batches.length;
  }

  get claimKeyBytes(): Bytes {
    return concat(new Uint8Array([CLAIM_KEY_X25519]), this.claimKey.public);
  }

  /** Terms for this world: its class table (with `classes` replacing modes by id), its claim key, one poster. */
  termsV2(over: Partial<TermsV2> = {}, classes: Partial<Record<number, Partial<TermsV2Class>>> = {}): TermsV2 {
    return {
      ...emptyTermsV2(),
      seatBook: this.seatBook,
      classes: this.classes.map((c) => ({ ...c, ...(classes[c.id] ?? {}) })),
      transferCutoff: CUTOFF,
      witnesses: [
        { key: W.witness.addr, notAfter: WITNESS_UNTIL, firstSlot: 0, slotCount: 18 },
        { key: W.witness2.addr, notAfter: WITNESS2_UNTIL, firstSlot: 4, slotCount: 6 },
      ],
      delegates: [
        { key: W.delegate.addr, scopes: SCOPE.VOID | SCOPE.REISSUE, notAfter: T0 + 30n * DAY },
        // Past the 400-day cap of a delegate: the cap, not this time, ends it.
        { key: W.delegate2.addr, scopes: SCOPE.VOID, notAfter: T0 + 900n * DAY },
      ],
      posters: [{ kind: 0, key: W.poster1.addr }],
      claimKey: this.claimKeyBytes,
      ...over,
    };
  }

  /** Registers (first call) or updates the terms: a version from the next batch on. */
  terms(t: TermsV2 | Bytes, time?: bigint): this {
    const bytes = t instanceof Uint8Array ? t : encodeTermsV2(t);
    this.versions.push({ terms: bytes, fromBatch: this.count, time: time ?? this.time });
    return this;
  }

  setKey(key: TestKey): this {
    this.keys.push({ key: key.addr, fromBatch: this.count });
    return this;
  }

  cancel(): this {
    this.cancelled = true;
    this.cancelledFromBatch = this.count;
    return this;
  }

  /** Posts one batch by `poster`. A list puts its entries at places 1, 2, ...; a record names the places. */
  post(poster: TestKey | Bytes, placed: Record<number, Bytes> | Bytes[] = [], time?: bigint, block?: bigint): number {
    const index = this.count;
    this.time = time ?? this.time + WINDOW;
    const map: Record<number, Bytes> = Array.isArray(placed) ? Object.fromEntries(placed.map((e, k) => [k + 1, e])) : placed;
    const entries: Bytes[] = [];
    for (let k = 0; k < BATCH_ENTRIES; k++) entries.push(map[k] ?? fillerFor(`v2/${this.name}/${index}/${k}`));
    const payload = buildBatch(entries);
    const who = poster instanceof Uint8Array ? poster : poster.addr;
    this.lastBlock = block ?? this.lastBlock + 1n;
    this.batches.push({ index, root: chunkAddress(payload), poster: who, time: this.time, blockNumber: this.lastBlock, payload });
    return index;
  }

  /** The block of the batch posted last (0 before any): the next post lands one block later unless it names its own. */
  get block(): bigint {
    return this.lastBlock;
  }

  /**
   * One purchase through the seat book at `block`: `slots` bought together under one key part, each for the owner
   * given (one owner for all, or one per seat). The buyer's device keeps the private half and so can work out each
   * seat's ticket secret itself; this is written here from the rule's text, not taken from the library.
   */
  purchase(slots: number[], owners: Bytes | Bytes[], block: bigint, o: { refs?: Bytes[]; keyPart?: Bytes; scalar?: Bytes } = {}): Bought {
    const scalar = o.scalar ?? testBytes32(`v2/${this.name}/buyer/${this.counter++}`);
    const clean = x25519.getPublicKey(scalar);
    const keyPart = o.keyPart ?? clean;
    const s = x25519.getSharedSecret(scalar, this.claimKey.public);
    const secrets = new Map<number, Bytes>();
    const made: SeatSale[] = [];
    slots.forEach((slot, k) => {
      const owner = owners instanceof Uint8Array ? owners : owners[k]!;
      const sale: SeatSale = { index: this.sales.length, slot, block, owner, ref: o.refs?.[k] ?? this.ref(`sale/${this.sales.length}`), keyPart };
      this.sales.push(sale);
      made.push(sale);
      secrets.set(slot, H(domain("sb-secret"), u256w(CTX.chainId), addr(CTX.pool), b32(this.eventKey), addr(this.seatBook), b32(s), b32(keyPart), u32w(slot)));
    });
    return { keyPart, scalar, secrets, sales: made, ticket: (slot) => ({ slot, secret: secrets.get(slot)!, tag: keyPart }) };
  }

  /** A sale as written (no key, no secret): any field of it may be wrong. */
  rawSale(slot: number, owner: Bytes, ref: Bytes, keyPart: Bytes, block: bigint): SeatSale {
    const sale = { index: this.sales.length, slot, block, owner, ref, keyPart };
    this.sales.push(sale);
    return sale;
  }

  /** The highest block of any batch or sale of this world: a read's default block. */
  topBlock(): bigint {
    return [...this.batches.map((b) => b.blockNumber), ...this.sales.map((s) => s.block)].reduce((a, b) => (b > a ? b : a), 0n);
  }

  /** The `seats` of a read: the book, versionBlocks as the rule computes them, the sales. */
  seatsInput(count: number, o: SeatsOptions = {}): SeatSalesInput {
    const sales = o.sales ?? this.sales;
    return {
      book: o.book ?? this.seatBook,
      versionBlocks: o.versionBlocks ?? this.versions.map((v) => (v.fromBatch >= count ? null : this.batches[v.fromBatch]!.blockNumber)),
      sales: sales.map((s) => ({ ...s })),
    };
  }

  /** The reader cannot get this batch's bytes. */
  markMissing(index: number): this {
    this.missing.add(index);
    return this;
  }

  /** The reader gets other bytes than the ones the root commits to (one bit flipped). */
  markCorrupted(index: number, at = 100): this {
    const bad = this.batches[index]!.payload!.slice();
    bad[at] = bad[at]! ^ 1;
    this.replaced.set(index, bad);
    return this;
  }

  /** The reader gets a payload of another length. */
  markLength(index: number, length: number): this {
    const p = this.batches[index]!.payload!;
    this.replaced.set(index, length <= BATCH_SIZE ? p.slice(0, length) : concat(p, new Uint8Array(length - BATCH_SIZE)));
    return this;
  }

  /** The batch is a whole 4,096-byte chunk under that chunk's true address: root and bytes agree, the length does not. */
  markOversize(index: number): this {
    const b = this.batches[index]!;
    const big = concat(b.payload!, new Uint8Array(CHUNK_SIZE - BATCH_SIZE));
    b.payload = big;
    b.root = chunkAddress(big);
    return this;
  }

  private random() {
    return labelRandom(`receipt-pool/test-random/reader-v2/${this.name}/${this.counter++}`).random;
  }

  ref(label: string): Bytes {
    return testBytes32(`v2/${this.name}/ref/${label}`);
  }

  /** A first claim of `slot` for `owner`, with a Paid signed by `signer`, sealed to the event's claim key. */
  claim(slot: number, owner: Bytes, signer: TestKey, o: ClaimOptions = {}): Sealed {
    const k = hiddenKeyPair(this.random());
    const f = { eventKey: this.eventKey, slot, tag: k.hidden, flags: o.flags ?? 0, owner, ref: o.ref ?? this.ref(`claim/${this.counter}`) };
    let sig = signPaid(CTX, signer.priv, f);
    if (o.badS) sig = withS(sig, SECP256K1_N / 2n + 1n);
    const sealed = sealClaim(CTX, o.sealTo ?? this.claimKey.public, k.secret, f, sig);
    return { slot, entry: sealed.entry, secret: sealed.ticketSecret, tag: k.hidden };
  }

  /** Any kind under any tag of a ticket secret, signed properly. */
  raw(secret: Bytes, tag: Bytes, kind: number, owner: Bytes, signer: TestKey, o: EntryOptions = {}): Bytes {
    const fields = { eventKey: this.eventKey, tag, kind, flags: o.flags ?? 0, owner, ref: o.ref ?? this.ref(`entry/${this.counter++}`) };
    if (!o.badS) return makeEntry(CTX, { ...fields, secret }, signer.priv);
    const sig = withS(signDigest(signer.priv, entryDigest(CTX, fields)), SECP256K1_N / 2n + 1n);
    return sealEntry(CTX, secret, tag, { kind, flags: fields.flags, owner, ref: fields.ref, sig });
  }

  holderTag(c: { secret: Bytes }, n: number, v: number): Bytes {
    return holderTag(CTX, this.eventKey, c.secret, n, v);
  }

  orgTag(c: { secret: Bytes }, n: number): Bytes {
    return orgTag(CTX, this.eventKey, c.secret, n);
  }

  /** A move from state (n, v): at tag(n, v + 1). */
  move(c: { secret: Bytes }, at: { n: number; v: number }, to: Bytes, by: TestKey, o: EntryOptions = {}): Bytes {
    return this.raw(c.secret, this.holderTag(c, at.n, at.v + 1), o.kind ?? KIND.MOVE, to, by, o);
  }

  /** A void from epoch n: at orgTag(n + 1), owner, ref and flags zero unless given. */
  voidE(c: { secret: Bytes }, n: number, by: TestKey, o: EntryOptions & { owner?: Bytes } = {}): Bytes {
    return this.raw(c.secret, this.orgTag(c, n + 1), o.kind ?? KIND.VOID, o.owner ?? new Uint8Array(20), by, {
      flags: o.flags ?? 0,
      ref: o.ref ?? new Uint8Array(32),
      badS: o.badS,
    });
  }

  /** A reissue from epoch n: at orgTag(n + 1). */
  reissue(c: { secret: Bytes }, n: number, owner: Bytes, by: TestKey, o: EntryOptions = {}): Bytes {
    return this.raw(c.secret, this.orgTag(c, n + 1), o.kind ?? KIND.REISSUE, owner, by, o);
  }

  filler(label: string): Bytes {
    return fillerFor(`v2/${this.name}/extra/${label}`);
  }

  /**
   * The input of a read. `seats`: undefined gives the world's own sales when it has a seat book and nothing when it
   * has none; null gives nothing; options change what is handed over. `atBlock` defaults to `topBlock()`.
   */
  input(
    o: {
      covered?: Bytes[] | null;
      hints?: Set<string> | null;
      claimSecret?: Bytes;
      batches?: (b: PosterBatch) => boolean;
      count?: number;
      atBlock?: bigint;
      seats?: SeatsOptions | null;
    } = {},
  ): ReadInputV2 {
    const keep = o.batches ?? (() => true);
    const count = o.count ?? this.count;
    const hasBook = this.seatBook.some((x) => x !== 0);
    return {
      event: {
        chainId: CTX.chainId,
        pool: CTX.pool,
        eventKey: this.eventKey,
        N: this.N,
        root: this.root,
        cancelled: this.cancelled,
        cancelledFromBatch: this.cancelledFromBatch,
        versions: this.versions.map((v) => ({ ...v })),
        keys: this.keys.map((k) => ({ ...k })),
      },
      count,
      atBlock: o.atBlock ?? this.topBlock(),
      batches: this.batches.filter(keep).map((b) => ({
        index: b.index,
        root: b.root,
        poster: b.poster,
        time: b.time,
        blockNumber: b.blockNumber,
        payload: this.missing.has(b.index) ? null : (this.replaced.get(b.index) ?? b.payload),
      })),
      covered: o.covered === undefined ? null : o.covered,
      claimSecret: o.claimSecret ?? this.claimKey.secret,
      hints: o.hints === undefined ? null : o.hints,
      seats: o.seats === null || (o.seats === undefined && !hasBook) ? null : this.seatsInput(count, o.seats ?? {}),
    };
  }
}

const u256w = (v: bigint) => uintBEword(v);
const u32w = (v: number) => uintBEword(BigInt(v));
function uintBEword(v: bigint): Bytes {
  const out = new Uint8Array(32);
  for (let k = 31; k >= 0 && v > 0n; k--, v >>= 8n) out[k] = Number(v & 0xffn);
  return out;
}
