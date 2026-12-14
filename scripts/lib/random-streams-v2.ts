// Random schema 2 event streams for differential testing of two readers. Each stream is built batch by batch: before
// each batch the generator reads the stream so far, then aims most entries at the tags a reader awaits (moves at holder
// tags, voids and reissues at organiser tags) and makes first claims, with valid and invalid kinds, signers, owners,
// flags, refs and slots mixed in. Around them: terms versions (valid variants, not valid, unsupported, another claim
// key, two at one batch, one with no batch after it), key changes, batches by posters, owners, former owners and
// strangers, equal batch times and jumps past the cutoff, a witness's time and a delegate's cap, duplicate entries,
// missing or damaged bytes, hints, covered keys, another claim secret and inputs the rule refuses.

import {
  KIND,
  MOVE_MODE,
  PAY_MODE,
  RETURN_ADDRESS,
  SCOPE,
  claimKeyOf,
  concat,
  encodeTermsV2,
  equal,
  readEventV2,
  toHex,
  type Bytes,
  type ReadResultV2,
  type TermsV2,
  type TermsV2Class,
  type TicketV2,
} from "../../src/index.ts";
import { DAY, T0, WINDOW, testBytes32, type TestKey } from "./fixtures.ts";
import { readInputV2ToJson } from "./json-v2.ts";
import type { J } from "./json.ts";
import { Rng } from "./random-streams.ts";
import { CUTOFF, SEAT_CLASSES, W, WITNESS2_UNTIL, WITNESS_UNTIL, WorldV2, type Sealed, type SeatsOptions } from "./world-v2.ts";

const HOLDERS = [W.holderA, W.holderB, W.holderC];
const POSTERS = [W.poster1, W.poster2, W.poster3];
const ZERO20 = new Uint8Array(20);
const ZERO32 = new Uint8Array(32);

/** A second class table: wide ids, other limits, fewer slots. */
const ALT_N = 16;
const ALT_CLASSES: TermsV2Class[] = [
  { id: 7, moveMode: MOVE_MODE.GIFT, maxMoves: 1, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 0, slotCount: 6 },
  { id: 0x101, moveMode: MOVE_MODE.EXCHANGE_ONLY, maxMoves: 1, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 6, slotCount: 4 },
  { id: 0x10002, moveMode: MOVE_MODE.LOCKED, maxMoves: 0, payMode: PAY_MODE.HIDDEN_CLAIM, firstSlot: 10, slotCount: 2 },
];

export interface RandomStreamV2 {
  name: string;
  input: J;
}

class Gen {
  readonly r: Rng;
  readonly w: WorldV2;
  readonly alt: boolean;
  /** Draws for everything about seat sales, apart from the main generator so the old streams keep their shape. */
  readonly sr: Rng;
  /** A class sold through the book in this stream (the SEAT_CLASSES table), else a table of hidden claims. */
  readonly seatMode: boolean;
  /** Whether this stream makes sales at all. */
  readonly selling: boolean;
  /** In a seat stream, now and then the first version sells the book's classes by hidden claim: a later one moves them. */
  readonly firstHidden: boolean;
  private versionsMade = 0;
  private lastSaleBlock = 0n;
  private sold = new Set<number>();
  readonly claims: Sealed[] = [];
  key: TestKey | null = null;
  lastOwner: TestKey | null = null;
  now: ReadResultV2 | null = null;

  constructor(seed: number) {
    this.r = new Rng(seed);
    this.alt = this.r.chance(0.2);
    this.sr = new Rng(seed * 7919 + 13);
    this.seatMode = !this.alt && this.sr.chance(0.7);
    this.selling = this.seatMode || this.sr.chance(0.2);
    this.firstHidden = this.seatMode && this.sr.chance(0.6);
    this.w = new WorldV2(
      `random/${seed}`,
      this.alt ? { N: ALT_N, classes: ALT_CLASSES, seatBook: W.stranger.addr } : this.seatMode ? { classes: SEAT_CLASSES, seatBook: W.book.addr } : { seatBook: W.stranger.addr },
    );
  }

  /** A time a little after `t`, or the same second, or just either side of a boundary that matters. */
  nextTime(): bigint {
    const r = this.r;
    const t = this.w.time;
    const x = r.int(100);
    if (x < 10) return t;
    const jump = (to: bigint) => {
      const at = to + BigInt(r.int(3)) - 1n;
      return at > t ? at : t;
    };
    if (x < 16) return jump(CUTOFF);
    if (x < 21) return jump(WITNESS2_UNTIL);
    if (x < 25) return jump(T0 + 400n * DAY);
    if (x < 28) return jump(T0 + 30n * DAY);
    return t + WINDOW;
  }

  /** A version that is valid, mostly: its modes, cutoff, witnesses, delegates and posters varied. */
  validTerms(): TermsV2 {
    const r = this.r;
    const w = this.w;
    const over: Partial<TermsV2> = {};
    const classes: Record<number, Partial<TermsV2Class>> = {};
    for (const c of w.classes) {
      const ch: Partial<TermsV2Class> = {};
      if (r.chance(0.15)) ch.moveMode = r.int(3);
      if (r.chance(0.15)) ch.maxMoves = r.int(4);
      if (r.chance(0.06)) ch.payMode = 0;
      else if (r.chance(0.04)) ch.payMode = PAY_MODE.SEAT_BOOK;
      classes[c.id] = ch;
    }
    if (this.seatMode) {
      // Classes 1, 3 and 5 are the book's, 2 and 4 are hidden claims; now and then a class changes its pay mode.
      const sr = this.sr;
      for (const c of w.classes) {
        const seated = c.id % 2 === 1;
        const x = this.versionsMade === 0 && this.firstHidden && seated ? 85 : sr.int(100);
        classes[c.id] = {
          ...classes[c.id],
          payMode: seated ? (x < 82 ? PAY_MODE.SEAT_BOOK : x < 89 ? PAY_MODE.HIDDEN_CLAIM : x < 95 ? 3 : 0) : x < 92 ? PAY_MODE.HIDDEN_CLAIM : x < 96 ? PAY_MODE.SEAT_BOOK : 3,
        };
      }
    }
    if (Object.values(classes).some((c) => c.payMode === PAY_MODE.SEAT_BOOK) || this.seatMode) over.seatBook = this.sr.chance(0.03) ? W.book2.addr : w.seatBook;
    if (r.chance(this.seatMode ? 0.08 : 0.25)) over.transferCutoff = w.time + BigInt(r.int(6)) * WINDOW;
    const witnessUntil = r.chance(0.2) ? w.time + BigInt(r.int(5)) * WINDOW : WITNESS_UNTIL;
    over.witnesses = [
      { key: W.witness.addr, notAfter: witnessUntil, firstSlot: 0, slotCount: this.alt ? 12 : 18 },
      { key: W.witness2.addr, notAfter: WITNESS2_UNTIL, firstSlot: 4, slotCount: 6 },
    ];
    if (r.chance(0.15)) over.witnesses = [over.witnesses[r.int(2)]!];
    if (r.chance(0.2)) {
      over.delegates = [
        { key: W.delegate.addr, scopes: 1 + r.int(3), notAfter: r.chance(0.5) ? T0 + 30n * DAY : w.time + BigInt(r.int(4)) * WINDOW },
        { key: W.delegate2.addr, scopes: 1 + r.int(3), notAfter: T0 + 900n * DAY },
      ];
    }
    if (r.chance(this.seatMode ? 0.12 : 0.35)) {
      const pool = [...POSTERS, W.holderA];
      over.posters = pool.filter(() => r.chance(0.4)).map((k) => ({ kind: 0, key: k.addr }));
    }
    this.versionsMade++;
    return w.termsV2(over, classes);
  }

  /** A terms version of any sort, as bytes or as terms. */
  anyTerms(): TermsV2 | Bytes {
    const r = this.r;
    const x = r.int(100);
    const t = this.validTerms();
    if (x < 70) return t;
    if (x < 75) return { ...t, classes: t.classes.map((c, k) => (k === 0 ? { ...c, slotCount: c.slotCount + 1 } : c)) };
    if (x < 78) return { ...t, witnesses: [{ key: W.witness.addr, notAfter: CUTOFF, firstSlot: 0, slotCount: 0 }] };
    if (x < 81) return concat(encodeTermsV2(t), new Uint8Array([0]));
    if (x < 85) return { ...t, schema: 3 };
    if (x < 87) return { ...t, posters: [{ kind: 1, key: W.poster1.addr }] };
    if (x < 89) return { ...t, modules: [W.stranger.addr] };
    if (x < 94) {
      const other = claimKeyOf(this.w.eventKey, testBytes32(`v2/${this.w.name}/rotated/${r.int(2)}`));
      return { ...t, claimKey: new Uint8Array([1, ...other.public]) };
    }
    if (x < 97) return { ...t, claimKey: new Uint8Array(0), classes: t.classes.map((c) => ({ ...c, payMode: 0 })) };
    return { ...t, claimKey: new Uint8Array([2, ...this.w.claimKey.public]) };
  }

  /** The block of the next batch: the same as the last, the next, or a gap. */
  nextBlock(): bigint {
    const g = this.sr.int(100);
    return this.w.block + BigInt(g < 25 ? 0 : g < 72 ? 1 : 2 + this.sr.int(4));
  }

  /** Purchases through the book before the batch at block `nb`: at the last batch's block, between, at nb, or later. */
  sell(nb: bigint, atEnd = false): void {
    const sr = this.sr;
    const w = this.w;
    if (!this.selling) return;
    const n = atEnd ? (sr.chance(0.3) ? 1 : 0) : sr.int(100) < (this.seatMode ? (w.batches.length < 5 ? 80 : 30) : 12) ? 1 + sr.int(2) : 0;
    for (let k = 0; k < n; k++) {
      const last = w.block;
      const y = sr.int(100);
      let b: bigint;
      if (atEnd) b = last + BigInt(sr.int(3));
      else if (y < 28) b = last;
      else if (y < 58 && nb - last >= 2n) b = last + 1n + BigInt(sr.int(Number(nb - last - 1n)));
      else if (y < 78) b = nb;
      else b = last + BigInt(sr.int(2));
      if (b < this.lastSaleBlock) b = this.lastSaleBlock;
      this.lastSaleBlock = b;
      this.purchaseOne(b);
    }
  }

  private freeSlot(from: number[]): number | null {
    const open = from.filter((s) => !this.sold.has(s));
    return open.length ? this.sr.pick(open) : null;
  }

  private purchaseOne(block: bigint): void {
    const sr = this.sr;
    const w = this.w;
    const range = (id: number) => w.classes.filter((c) => c.id === id).flatMap((c) => Array.from({ length: c.slotCount }, (_, k) => c.firstSlot + k));
    const seatSlots = this.seatMode ? [1, 3, 5].flatMap(range) : w.classes.flatMap((c) => range(c.id));
    const hiddenSlots = this.seatMode ? [2, 4].flatMap(range) : [];
    const claimed = this.tickets().filter((t) => t.saleBlock === null).map((t) => t.slot);
    const pickSlot = (): number | null => {
      const z = sr.int(100);
      if (claimed.length && this.versionsMade >= 2 && z < 50) return this.freeSlot(claimed) ?? this.freeSlot(seatSlots);
      if (z < 70) return this.freeSlot(seatSlots);
      if (z < 76) return this.freeSlot(hiddenSlots) ?? this.freeSlot(seatSlots);
      if (z < 80) return this.freeSlot([...Array.from({ length: Math.max(0, 24 - w.N) + 3 }, (_, k) => w.N + k), 0xffffffff]);
      if (z < 91) return this.freeSlot(claimed) ?? this.freeSlot(seatSlots);
      return this.freeSlot(Array.from({ length: w.N }, (_, k) => k));
    };
    const slots: number[] = [];
    const size = sr.chance(0.25) ? 2 + sr.int(2) : 1;
    for (let k = 0; k < size; k++) {
      const s = pickSlot();
      if (s !== null && !slots.includes(s)) slots.push(s);
    }
    if (!slots.length) return;
    slots.forEach((s) => this.sold.add(s));
    const owners = slots.map(() => {
      const x = sr.int(100);
      return x < 4 ? ZERO20 : x < 10 ? RETURN_ADDRESS : sr.pick(HOLDERS).addr;
    });
    const refs = slots.map(() => (sr.chance(0.13) ? ZERO32 : w.ref(`sale/${w.sales.length}/${sr.int(1000)}`)));
    const x = sr.int(100);
    let keyPart: Uint8Array | undefined;
    if (x < 6) keyPart = sr.pick([ZERO32, Uint8Array.from([1, ...new Uint8Array(31)])]);
    else if (x < 14) {
      const kp = w.purchase([0], ZERO20, 0n).keyPart.slice();
      w.sales.pop();
      kp[31] = kp[31]! | 0x80;
      keyPart = kp;
    }
    w.purchase(slots, owners, block, { refs, keyPart });
  }

  /**
   * What is handed over as the seat book's sales: mostly the right book's, now and then not, or fewer; and now and
   * then the read is of a later block than its last batch or sale.
   */
  seatOptions(): { seats: SeatsOptions | null | undefined; atBlock?: bigint } {
    const sr = this.sr;
    const x = sr.int(100);
    if (x < 7) return { seats: null };
    if (x < 12) return { seats: { book: W.book2.addr } };
    if (x < 15) return { seats: { book: W.book2.addr, sales: [] } };
    if (x < 18) return { seats: { sales: [] } };
    if (x < 24) return { seats: {}, atBlock: this.w.block + this.lastSaleBlock + BigInt(sr.int(5)) };
    return { seats: undefined };
  }

  tickets(): TicketV2[] {
    return this.now?.tickets ?? [];
  }

  /** The stream so far as a reader sees it, trying only the claims made (no filler opens as a claim). */
  readSoFar(): void {
    if (this.w.versions.length === 0) return;
    const hints = new Set(this.claims.map((c) => toHex(c.tag)));
    try {
      this.now = readEventV2(this.w.input({ hints }));
    } catch {
      this.now = null;
    }
  }

  ownerOf(t: TicketV2): TestKey | null {
    return HOLDERS.find((h) => equal(h.addr, t.state.owner)) ?? null;
  }

  someone(): Bytes {
    const r = this.r;
    const x = r.int(100);
    if (x < 4) return ZERO20;
    if (x < 14) return RETURN_ADDRESS;
    return r.pick(HOLDERS).addr;
  }

  flags(): number {
    const x = this.r.int(100);
    if (x < 80) return 0;
    if (x < 92) return 1;
    return this.r.pick([2, 3, 0x80, 0x41]);
  }

  ref(): Bytes | undefined {
    return this.r.chance(0.06) ? ZERO32 : undefined;
  }

  claimEntry(): Sealed & { owner: Bytes } {
    const r = this.r;
    const w = this.w;
    const taken = new Set(this.tickets().map((t) => t.slot));
    const open = Array.from({ length: w.N }, (_, k) => k).filter((k) => !taken.has(k));
    // The slots of the classes that limit moves, so their tests are reached often enough.
    const limited = w.classes.filter((c) => c.moveMode !== MOVE_MODE.GIFT || c.maxMoves === 0).flatMap((c) => Array.from({ length: c.slotCount }, (_, k) => c.firstSlot + k));
    const openLimited = limited.filter((k) => !taken.has(k));
    const x = r.int(100);
    const seatedOpen = open.filter((k) => k < 8 || (k >= 10 && k < 12) || (k >= 14 && k < 18));
    const slot =
      this.firstHidden && seatedOpen.length && this.sr.chance(0.5) ? this.sr.pick(seatedOpen) : x < 20 && openLimited.length ? r.pick(openLimited) : x < 75 && open.length ? r.pick(open) : x < 88 ? r.int(w.N) : r.pick([w.N, w.N + 1, 0xffffffff]);
    const y = r.int(100);
    const signer =
      y < 45 ? W.witness : y < 60 ? W.witness2 : y < 75 ? (this.key ?? W.issuer) : y < 80 ? W.issuer2 : r.pick([W.stranger, W.delegate, W.holderA]);
    const sealTo = r.chance(0.04) ? claimKeyOf(w.eventKey, testBytes32(`v2/${w.name}/rotated/${r.int(2)}`)).public : undefined;
    const owner = this.someone();
    const c = { ...w.claim(slot, owner, signer, { flags: this.flags(), ref: this.ref(), badS: r.chance(0.04), sealTo }), owner };
    this.claims.push(c);
    return c;
  }

  /** A ticket's (n, v) as last read, now and then one off either way. */
  at(t: TicketV2): { n: number; v: number } {
    const r = this.r;
    const s = { n: t.state.n, v: t.state.v };
    if (r.chance(0.1)) s.v = Math.max(0, s.v + r.pick([-1, 1]));
    if (r.chance(0.05)) s.n = Math.max(0, s.n + r.pick([-1, 1]));
    return s;
  }

  moveEntry(t: TicketV2, by?: TestKey): Bytes {
    const r = this.r;
    const owner = this.ownerOf(t);
    const signer = by ?? (owner && r.chance(0.8) ? owner : r.pick([...HOLDERS, W.issuer, W.stranger]));
    const kind = r.chance(0.92) ? KIND.MOVE : r.pick([KIND.VOID, KIND.REISSUE, KIND.CLAIM, 0, 9]);
    return this.w.move(t, this.at(t), this.someone(), signer, { kind, flags: this.flags(), ref: this.ref(), badS: r.chance(0.03) });
  }

  orgEntry(tickets: TicketV2[]): Bytes {
    const r = this.r;
    const y = r.int(100);
    const signer = y < 35 ? (this.key ?? W.issuer) : y < 45 ? W.issuer2 : y < 70 ? W.delegate : y < 85 ? W.delegate2 : r.pick([W.stranger, W.witness, ...HOLDERS]);
    const ended = tickets.filter((t) => t.state.status !== "owned");
    const voiding = r.chance(0.5);
    // A reissue goes mostly to a ticket that is void or returned, the only kind a delegate may reissue.
    const t = !voiding && ended.length && r.chance(0.6) ? r.pick(ended) : r.pick(tickets);
    const n = this.at(t).n;
    if (voiding) {
      const bad = r.int(100);
      return this.w.voidE(t, n, signer, {
        owner: bad < 5 ? W.holderA.addr : undefined,
        ref: bad >= 5 && bad < 9 ? this.w.ref(`void/${r.int(1000)}`) : undefined,
        flags: bad >= 9 && bad < 12 ? 1 : 0,
        kind: r.chance(0.95) ? KIND.VOID : r.pick([KIND.MOVE, KIND.CLAIM]),
      });
    }
    return this.w.reissue(t, n, this.someone(), signer, {
      flags: this.flags(),
      ref: this.ref(),
      kind: r.chance(0.95) ? KIND.REISSUE : KIND.MOVE,
      badS: r.chance(0.03),
    });
  }

  /** An entry whose ciphertext is damaged after sealing: its tag still matches, it no longer opens. */
  damaged(e: Bytes): Bytes {
    const out = e.slice();
    const at = 32 + this.r.int(e.length - 32);
    out[at] = out[at]! ^ (1 << this.r.int(8));
    return out;
  }

  /** The entries of one batch by `poster`, at random places. */
  entries(poster: TestKey, ownerBatch: boolean): Record<number, Bytes> {
    const r = this.r;
    const placed: Record<number, Bytes> = {};
    const free = Array.from({ length: 25 }, (_, k) => k);
    const put = (e: Bytes) => {
      if (!free.length) return;
      const k = free.splice(r.int(free.length), 1)[0]!;
      placed[k] = e;
    };
    const tickets = this.tickets();
    const mine = tickets.filter((t) => equal(t.state.owner, poster.addr));
    // An owner's batch that carries nothing for its tickets, now and then, so the allowance runs out.
    const idle = ownerBatch && r.chance(0.4);
    const count = 1 + r.int(7);
    for (let k = 0; k < count; k++) {
      const x = r.int(100);
      if (ownerBatch && mine.length && x < 70) {
        if (idle) continue;
        put(this.moveEntry(r.pick(mine), r.chance(0.85) ? poster : undefined));
      } else if (x < 35 || !tickets.length) {
        put(this.claimEntry().entry);
      } else if (x < 62) {
        put(this.moveEntry(r.pick(tickets)));
      } else if (x < 84) {
        put(this.orgEntry(tickets));
      } else if (x < 87) {
        put(this.damaged(r.chance(0.5) ? this.moveEntry(r.pick(tickets)) : this.orgEntry(tickets)));
      } else if (x < 93) {
        // A claim and its first move in one batch, in either order.
        const c = this.claimEntry();
        const owner = HOLDERS.find((h) => equal(h.addr, c.owner));
        const move = this.w.move(c, { n: 0, v: 0 }, this.someone(), owner ?? r.pick(HOLDERS));
        if (r.chance(0.75)) {
          put(c.entry);
          put(move);
        } else {
          put(move);
          put(c.entry);
        }
      } else if (Object.keys(placed).length) {
        put(r.pick(Object.values(placed)));
      }
    }
    // In a seat stream, a batch often carries something for a ticket the book sold: its life is what is under test.
    const soldNow = tickets.filter((t) => t.saleBlock !== null);
    for (let k = 0; k < 4; k++) {
      if (!this.seatMode || !soldNow.length || !this.sr.chance(0.85)) continue;
      const t = this.sr.pick(soldNow);
      const owner = this.ownerOf(t);
      put(this.sr.chance(0.9) ? this.moveEntry(t, owner && this.sr.chance(0.97) ? owner : undefined) : this.orgEntry([t]));
    }
    return placed;
  }

  /** Who posts the next batch, and whether the generator meant it as an owner's batch. */
  poster(): { who: TestKey; owner: boolean } {
    const r = this.r;
    const x = r.int(100);
    const owners = this.tickets()
      .map((t) => this.ownerOf(t))
      .filter((h): h is TestKey => h !== null);
    // The same owner again, often: three of its batches in a row reach the end of its allowance.
    if (x < 25 && this.lastOwner && owners.includes(this.lastOwner)) return { who: this.lastOwner, owner: true };
    if (x < 40 && owners.length) {
      this.lastOwner = r.pick(owners);
      return { who: this.lastOwner, owner: true };
    }
    if (x < 50) return { who: r.pick(POSTERS), owner: false };
    if (x < 62 && this.key) return { who: this.key, owner: false };
    if (x < 70) return { who: r.pick([W.stranger, ...HOLDERS, W.issuer, W.issuer2]), owner: false };
    return { who: W.poster1, owner: false };
  }

  build(): void {
    const r = this.r;
    const w = this.w;
    const seed7 = this.sr.int(1000);
    if (r.chance(0.8)) this.setKey(W.issuer);
    const before = r.chance(0.15) ? 1 + r.int(2) : 0;
    for (let k = 0; k < before; k++) {
      const nb = this.nextBlock();
      this.sell(nb);
      w.post(W.poster1, [this.claimEntry().entry], this.nextTime(), nb);
    }
    if (r.chance(0.1) && !this.key) this.setKey(W.issuer);
    w.terms(r.chance(this.seatMode ? 0.96 : 0.9) ? this.validTerms() : this.anyTerms());
    if (r.chance(0.05)) w.terms(this.anyTerms());
    const batches = this.seatMode ? 6 + r.int(10) : 3 + r.int(9);
    for (let k = 0; k < batches; k++) {
      if (this.firstHidden && k === 2 + (seed7 % 3)) w.terms(this.validTerms(), w.time);
      if (r.chance(this.seatMode ? 0.03 : 0.12)) w.terms(this.anyTerms(), w.time);
      if (this.seatMode && r.chance(0.05)) w.terms(this.validTerms(), w.time);
      if (r.chance(0.03)) w.terms(this.anyTerms(), w.time);
      if (r.chance(0.06)) this.setKey(this.key === W.issuer ? W.issuer2 : W.issuer);
      if (r.chance(0.03)) w.cancel();
      const nb = this.nextBlock();
      this.sell(nb);
      this.readSoFar();
      const p = this.poster();
      const time = this.nextTime();
      w.post(p.who, this.entries(p.who, p.owner), time, nb);
    }
    if (r.chance(this.seatMode ? 0.15 : 0.06)) w.terms(this.anyTerms(), w.time);
    this.sell(w.block, true);
    for (const b of w.batches) {
      const x = r.int(1000);
      if (x < 40) w.markMissing(b.index);
      else if (x < 52) w.markCorrupted(b.index, r.int(4000));
      else if (x < 60) w.markLength(b.index, r.pick([0, 3999, 4001]));
      else if (x < 64) w.markOversize(b.index);
    }
  }

  setKey(k: TestKey): void {
    this.key = k;
    this.w.setKey(k);
  }

  /** The reader's input: mostly the whole stream, sometimes with hints, covered keys or another claim secret. */
  input(): J {
    const r = this.r;
    const w = this.w;
    let hints: Set<string> | null = null;
    const h = r.int(100);
    if (h < 18) {
      hints = new Set(this.claims.filter(() => r.chance(0.7)).map((c) => toHex(c.tag)));
      if (r.chance(0.5)) hints.add(toHex(testBytes32(`v2/${w.name}/hint`)));
    } else if (h < 21) hints = new Set();
    const claimSecret = r.chance(0.04) ? testBytes32(`v2/${w.name}/other-secret`) : undefined;
    if (r.chance(0.22)) {
      const everyone = [W.issuer, W.issuer2, ...POSTERS, ...HOLDERS, W.stranger];
      const posters = [W.issuer, W.poster1];
      const covered = everyone.filter((k) => (posters.includes(k) ? r.chance(0.85) : r.chance(0.5))).map((k) => k.addr);
      const extra = r.chance(0.15);
      const given = (b: { poster: Bytes }) => covered.some((k) => equal(k, b.poster)) || (extra && r.chance(0.3));
      return readInputV2ToJson(w.input({ covered, hints, claimSecret, batches: given, ...this.seatOptions() }));
    }
    return readInputV2ToJson(w.input({ hints, claimSecret, ...this.seatOptions() }));
  }
}

/** An input the rule refuses, now and then: made from a whole one by one change. */
function refused(r: Rng, j: any): void {
  const x = r.int(10);
  if (x === 8 && j.batches.length) j.batches[0] = { ...j.batches[0], index: -1 };
  else if (x === 9 && j.batches.length) j.batches[0] = { ...j.batches[0], poster: j.batches[0].poster.slice(0, -2) };
  else if (x === 0) j.count = -1;
  else if (x === 1) j.count = j.count + 0.5;
  else if (x === 2) j.event.versions = [];
  else if (x === 3 && j.batches.length >= 2) j.batches = [j.batches[1], j.batches[0], ...j.batches.slice(2)];
  else if (x === 4 && j.batches.length >= 1) j.batches = [j.batches[0], ...j.batches];
  else if (x === 5 && j.batches.length >= 3 && j.covered === null) j.batches = [j.batches[0], ...j.batches.slice(2)];
  else if (x === 6) j.count = Math.max(0, j.batches.length - 1);
  else if (j.event.versions.length) j.event.versions = [{ ...j.event.versions[0], fromBatch: j.event.versions[0].fromBatch + 1 }, ...j.event.versions];
}

/** A refusal about the seat book's side of an input: one change to a whole one. */
function refusedSeat(r: Rng, j: any): void {
  const s = j.seats;
  if (s === null) return;
  const x = r.int(12);
  if (x === 0) s.book = s.book.slice(0, -2);
  else if (x === 1) j.atBlock = "-1";
  else if (x === 2) s.versionBlocks = s.versionBlocks.slice(1);
  else if (x === 3 && s.sales.length) s.sales[0].slot = -1;
  else if (x === 4 && s.sales.length >= 2) [s.sales[0], s.sales[1]] = [s.sales[1], s.sales[0]];
  else if (x === 5 && s.sales.length >= 2) s.sales[1].slot = s.sales[0].slot;
  else if (x === 6 && s.sales.length) s.sales[0].owner = s.sales[0].owner.slice(0, -2);
  else if (x === 7 && j.batches.length) j.batches[0].blockNumber = "-1";
  else if (x === 8 && j.batches.length >= 2) j.batches[1].blockNumber = (BigInt(j.batches[0].blockNumber) - 1n).toString();
  else if (x === 9 && s.sales.length) s.sales[s.sales.length - 1].block = (BigInt(j.atBlock) + 1n).toString();
  else if (x === 10 && s.sales.length >= 2) s.sales[0].block = (BigInt(s.sales[1].block) + 1n).toString();
  else if (x === 11 && s.versionBlocks.some((v: unknown) => v !== null)) s.versionBlocks = s.versionBlocks.map((v: string | null) => (v === null ? null : (BigInt(v) + 1n).toString()));
}

/** The stream cut after k batches, as a reader asked at an earlier count would be given it; the sales stay. A version whose
 * first batch is now past the end has no versionBlock. */
function truncate(j: any, k: number): void {
  const keep = j.event.versions.map((v: any) => v.fromBatch <= k);
  j.count = k;
  j.batches = j.batches.filter((b: any) => b.index < k);
  j.event.keys = j.event.keys.filter((x: any) => x.fromBatch <= k);
  if (j.seats) {
    const blocks = j.event.versions.map((v: any, i: number) => (v.fromBatch >= k ? null : j.seats.versionBlocks[i]));
    j.seats.versionBlocks = keep.some(Boolean) ? blocks.filter((_: unknown, i: number) => keep[i]) : blocks;
  }
  if (keep.some(Boolean)) j.event.versions = j.event.versions.filter((_: unknown, i: number) => keep[i]);
}

export function randomStreamV2(seed: number): RandomStreamV2 {
  const g = new Gen(seed);
  g.build();
  const input = g.input();
  if (g.r.chance(0.03)) refused(g.r, input);
  else if (g.sr.chance(0.05)) refusedSeat(g.sr, input);
  else if (g.sr.chance(0.06) && (input as any).count > 0) truncate(input, g.sr.int((input as any).count));
  else if (g.sr.chance(0.05) && (input as any).event.versions[0].fromBatch > 0) truncate(input, (input as any).event.versions[0].fromBatch - 1);
  return { name: g.w.name, input };
}
