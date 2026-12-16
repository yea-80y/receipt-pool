// The reader rule for schema 2 events: from the registry's record of one event, the stream's batches and the
// secret half of the event's claim key, the state of every ticket. Specified and tested like consensus code: two
// readers given the same inputs must agree on every state.
//
// What differs from schema 1: nobody hands out slot secrets. A slot's first claim is found with the claim key, and
// the ticket's secret comes out of that claim. And a reader no longer reads the whole stream: a batch counts for an
// event only by who posted it, so a reader fetches the batches of the event's posters and of the keys that own its
// tickets, and nothing else.
//
// A class sold through a seat book (pay mode 2) has no hidden claims: the book's record of a sale is the first claim
// of that slot. A sale recorded in block B takes its place in the stream after every batch of block B or earlier
// and before any later batch, and is judged once, under the last VALID terms version in force there: a version is in
// force from the block of its first batch (the event's first version always). An INVALID version is passed over, so a
// mistake in the terms costs no seat sold while it stood. Nothing registered or posted later changes that judgement.

import { x25519 } from "@noble/curves/ed25519.js";
import { assertLength, equal, isZero, toHex, type Bytes } from "./bytes.ts";
import { RETURN_ADDRESS, ZERO_ADDRESS } from "./domains.ts";
import { entryDigest } from "./eip712.ts";
import { FLAG_LOCKED, FLAGS_RESERVED_MASK, KIND, openEntry } from "./entry.ts";
import { BATCH_ENTRIES, BATCH_SIZE, chunkAddress, entryAt, tagsOf } from "./batch.ts";
import { tryOpenClaim } from "./claim.ts";
import { recoverDigest } from "./sig.ts";
import { holderTag, orgTag, type StreamContext } from "./tags.ts";
import { MOVE_MODE, SCOPE, delegateLimit } from "./terms.ts";
import { CLAIM_KEY_X25519, PAY_MODE, checkTermsV2, type TermsV2, type TermsV2Class, type TermsV2Verdict } from "./terms-v2.ts";
import { CheckpointMismatch, versionPin, type AccountKey, type EventSnapshot, type RegistryVersion, type RuleName, type SlotState } from "./reader.ts";
import { seatSecret } from "./seat-sale.ts";
import type { SeatSale } from "./seatbook.ts";

/**
 * How many batches of a ticket's owner are read for one state of that ticket without finding an entry that applies
 * to it. An owner who is not one of the event's posters can add batches to the stream for the price of posting
 * them; this bounds what each of them costs a reader. A reader rule: every reader uses the same number.
 */
export const OWNER_ALLOWANCE = 2;

/** One batch as the stream recorded it. `poster` is the record's poster, never the sender of the transaction. */
export interface PosterBatch {
  index: number;
  root: Bytes;
  poster: Bytes;
  time: bigint;
  /** The block the batch landed in, from its record. Seat sales are placed among batches by it and by nothing else. */
  blockNumber: bigint;
  /** The 4,000 bytes, or null when the reader does not have them. Needed only when the batch counts. */
  payload: Bytes | null;
}

/** The seat book's sales of one event, read at the read's block (`ReadInputV2.atBlock`). */
export interface SeatSalesInput {
  /** The book the sales were read from. A version that names another book takes no sale from this one. */
  book: Bytes;
  /**
   * For each version of `event.versions`, in order: the block of its first batch (stream index `fromBatch`), or
   * null while the stream has not reached that index (fromBatch >= count). A version after the first is in force
   * for a sale exactly when that batch is in the sale's block or an earlier one; the first version is in force for
   * every sale. A sale is judged under the last VALID version in force for it, and a version registered later can
   * never reach back to a sale already judged: its first batch is not posted yet.
   */
  versionBlocks: (bigint | null)[];
  /**
   * Every sale of the event in this book up to `atBlock`, in the book's own order: indexes 0, 1, 2... with none left
   * out (a resumed read: from the checkpoint's sale count on). At most one a slot: a book sells a seat once. Whoever
   * fetched them checks their fold against the book's head.
   */
  sales: SeatSale[];
}

export interface ReadInputV2 {
  event: EventSnapshot;
  /** stream.count() at the same block as the snapshot: batches 0..count-1 exist. */
  count: number;
  /**
   * The block the snapshot, `count` and the sales were read at. Every batch given is in it or an earlier one, and the
   * next batch the stream takes lands in a later one: what a checkpoint of this read stands on.
   */
  atBlock: bigint;
  /** Batches in index order, each with an index below `count`. Ones before the event's first version are ignored. */
  batches: PosterBatch[];
  /**
   * null: `batches` holds every batch from the event's first version (a resumed read: the checkpoint's count) to
   * `count`. Otherwise the keys whose batches in that range are ALL in `batches` (each list checked against that
   * key's fingerprint by whoever fetched it). A key the read turns out to need and that is not here is reported in
   * `needPosters`. A resumed read needs a key only for what can still change from the checkpoint's count on, so
   * it can need fewer keys, and later, than a full read given the same list.
   */
  covered: Bytes[] | null;
  /** The secret half of the event's claim key. */
  claimSecret: Bytes;
  /**
   * Hex tags to try as first claims; null = try every entry of every batch of a poster (the settling search). A
   * resumed read takes none.
   */
  hints: Set<string> | null;
  /**
   * The seat book's sales, or null when they were not read. An event with a seat-book class needs them: without,
   * the read says which book to ask (`needSeatBook`) and is not settled.
   */
  seats: SeatSalesInput | null;
}

/**
 * What became of one sale, the first reason that holds, in this order:
 * not-read          at or past the place where the read stops; a later read may judge it
 * version-invalid   no version in force at its place is VALID (it is judged under the last VALID one, T)
 * other-book        T names another seat book
 * no-class          the slot is in no class
 * class-unsupported the slot's class is unsupported by this reader at its place
 * not-seated        the slot's class is not sold through a seat book in T
 * slot-claimed      the slot already has a first claim
 * bad-owner         the owner is zero or the return address
 * bad-ref           the ref is zero
 * no-secret         the key part and the claim key give no shared secret
 * ticket            it is the first claim of its slot
 * Every verdict but `ticket` and `not-read` is final: the book will not sell the seat again, so the slot stays
 * unclaimed for good.
 */
export type SaleVerdict =
  | "not-read"
  | "version-invalid"
  | "other-book"
  | "no-class"
  | "class-unsupported"
  | "not-seated"
  | "slot-claimed"
  | "bad-owner"
  | "bad-ref"
  | "no-secret"
  | "ticket";

export interface SaleResult {
  slot: number;
  block: bigint;
  verdict: SaleVerdict;
}

export interface TicketV2 {
  slot: number;
  classId: number;
  /** The ticket's secret: every later tag and entry of the slot is made under it. */
  secret: Bytes;
  /**
   * A hidden claim: its tag, and the batch and place it was found at (`saleBlock` null). A seat sale: the sale's key
   * part and its block (`claimBatch` and `claimPlace` null).
   */
  claimTag: Bytes;
  claimBatch: number | null;
  claimPlace: number | null;
  saleBlock: bigint | null;
  ref: Bytes;
  state: SlotState;
  /** Set when the slot's class has a pay mode this reader does not read, from that batch on: the state is not judged. */
  unsupportedFrom: number | null;
  /** Last batch holding an entry at one of this ticket's awaited tags, applied or not. */
  lastTouch: number | null;
  /**
   * The owner's allowance used in the present state: batches of the owner read for it (rule (b)) that held no entry
   * applied to it. At OWNER_ALLOWANCE no more are read until the state changes.
   */
  misses: number;
}

export interface AppliedV2 {
  batch: number;
  place: number;
  slot: number;
  rule: RuleName;
  signer: Bytes;
  after: SlotState;
}

export interface ReadResultV2 {
  /** The event's first batch: the first version's fromBatch. */
  start: number;
  /** This read judged batches [from, evaluatedTo): from = start, or the checkpoint's count when resumed. */
  from: number;
  evaluatedTo: number;
  eventUnsupportedFrom: number | null;
  /** The first batch that counts and whose 4,000 bytes the reader did not have (or that did not match the root). */
  missingFrom: number | null;
  /** The first version whose claim key is not the one `claimSecret` opens: its claims cannot be found. */
  claimKeyUnknownFrom: number | null;
  /** Keys whose batches the read needed and `covered` did not list, ascending. Fetch them and read again. */
  needPosters: Bytes[];
  /** The first batch from which a key in `needPosters` could have changed a state. */
  uncoveredFrom: number | null;
  unsupportedClasses: { id: number; from: number }[];
  cancelled: boolean;
  cancelledFromBatch: number;
  /** Every slot with a first claim, in slot order (a resumed read: the checkpoint's too). A slot not here is unclaimed. */
  tickets: TicketV2[];
  /** Entries of batches that applied, in stream order: this read's only (from `from`). A seat sale is not an entry. */
  applied: AppliedV2[];
  /** One per sale, in the book's order: a resumed read lists the checkpoint's first. Empty when no sales were given. */
  sales: SaleResult[];
  /**
   * Set when a valid version the read reached has a class sold through a seat book and that book's sales were not
   * given (no sales at all, or another book's): the book that version names. Read its sales and read again.
   */
  needSeatBook: Bytes | null;
  /** How many entries this read tried as first claims (the costly step). */
  tried: number;
  /**
   * true only when every batch that counts was read whole, every entry of the posters' batches was tried as a
   * claim and the seat book's sales (if the event has one) were given: each slot's first claim is known. A read
   * with hints, a missing batch, a key still to fetch or sales still to read is provisional.
   */
  settled: boolean;
  /**
   * What a later read can resume from, or null. Only a read that is settled, judged every batch up to `count` and
   * every sale (none `not-read`), and has start <= count leaves one.
   */
  resume: ReaderStateV2 | null;
}

/**
 * One terms version as a checkpoint holds it. `pin` binds the terms, fromBatch and time (`versionPin`). `verdict` and
 * `block` are held for a version with fromBatch below the checkpoint's count only (null otherwise); `block` also only
 * when the checkpoint's read was given a seat book's sales (it is the block of the version's first batch).
 */
export interface VersionStateV2 {
  pin: Bytes;
  fromBatch: number;
  verdict: "valid" | "invalid" | null;
  block: bigint | null;
}

/** A ticket as a checkpoint holds it: everything the result gives but `unsupportedFrom`, which every read recomputes. */
export type TicketStateV2 = Omit<TicketV2, "unsupportedFrom">;

/**
 * A reader's state after a settled read of batches [0, count) and of every sale up to `atBlock`: enough to resume and
 * get exactly what a full read gives. Trusted state: whoever stores it seals it (never under a key from the claim
 * secret alone, which every door of the event holds).
 */
export interface ReaderStateV2 {
  chainId: bigint;
  pool: Bytes;
  eventKey: Bytes;
  N: number;
  root: Bytes;
  /** The X25519 public key of the claim secret the read used. */
  claimKey: Bytes;
  count: number;
  atBlock: bigint;
  /** Every version the read was given, in order. */
  versions: VersionStateV2[];
  /** Every account key the read was given, in order. */
  keys: AccountKey[];
  cancelled: boolean;
  cancelledFromBatch: number;
  /** The read's `unsupportedClasses` with from below count: what this reader could not read there. */
  unsupportedClasses: { id: number; from: number }[];
  /** The seat book the read's sales came from; null when it was given none. */
  book: Bytes | null;
  /** The read's sale verdicts, every sale of the book up to atBlock (none when book is null). */
  sales: SaleResult[];
  /** Slot order. */
  tickets: TicketStateV2[];
}

/**
 * The checkpoint cannot be resumed by this read, but nothing contradicts it: read from the start instead, no alarm.
 * The reader that wrote it judged something differently (a version's verdict, a class it could not read), or the
 * sales now come from another seat book (or from one where there was none).
 */
export class CheckpointNotResumable extends Error {
  constructor(what: string) {
    super(`checkpoint cannot be resumed: ${what}`);
    this.name = "CheckpointNotResumable";
  }
}

interface VersionInfo {
  version: RegistryVersion;
  verdict: TermsV2Verdict;
  /** The claim key of this version is the one the reader holds the secret half of. */
  claimKeyKnown: boolean;
}

interface Ticket extends TicketV2 {
  holderKey: string | null;
  orgKey: string | null;
}

const UINT32_MAX = 0xffffffff;
/**
 * A block number, in an input or a state: a whole number from 0 to 2^64 - 1 (6.2). The checkpoint holds a block as a
 * u64 (7.8), so a reader of any wider block would write a state no file holds, and a reader with 64-bit block numbers
 * would refuse what this one reads.
 */
const BLOCK_MAX = (1n << 64n) - 1n;
const isBlockNumber = (n: unknown): n is bigint => typeof n === "bigint" && n >= 0n && n <= BLOCK_MAX;

function versionAt(versions: RegistryVersion[], b: number): number {
  let k = -1;
  for (let j = 0; j < versions.length; j++) if (versions[j]!.fromBatch <= b) k = j;
  return k;
}

function keyAt(keys: AccountKey[], b: number): Bytes | null {
  let key: Bytes | null = null;
  for (const k of keys) if (k.fromBatch <= b) key = k.key;
  return key;
}

const classOf = (t: TermsV2, slot: number): TermsV2Class | undefined =>
  t.classes.find((c) => c.firstSlot <= slot && slot < c.firstSlot + c.slotCount);

/** The pay modes whose first claims this reader finds: a hidden claim in a batch, and a seat book's sale record. */
const readsPayMode = (m: number) => m === PAY_MODE.HIDDEN_CLAIM || m === PAY_MODE.SEAT_BOOK;

function witnessAuthorises(t: TermsV2, signer: Bytes, time: bigint, slot: number): boolean {
  return t.witnesses.some(
    (w) => equal(w.key, signer) && time <= w.notAfter && w.firstSlot <= slot && slot < w.firstSlot + w.slotCount,
  );
}

function delegateAuthorises(t: TermsV2, versionTime: bigint, signer: Bytes, time: bigint, scope: number): boolean {
  return t.delegates.some(
    (d) => equal(d.key, signer) && (d.scopes & scope) !== 0 && time <= delegateLimit(d, versionTime),
  );
}

interface Candidate {
  family: "holder" | "org";
  kind: number;
  flags: number;
  owner: Bytes;
  ref: Bytes;
  signer: Bytes;
}

interface RuleContext {
  terms: TermsV2;
  versionTime: bigint;
  key: Bytes | null;
  time: bigint;
  cls: TermsV2Class;
}

/** Whether a Move of a ticket in state `st` could be valid in a batch of this time: the test for reading an owner's batch. */
export function moveCouldApply(st: SlotState, cls: TermsV2Class, terms: TermsV2, time: bigint): boolean {
  return (
    st.status === "owned" &&
    st.v < UINT32_MAX &&
    cls.moveMode !== MOVE_MODE.LOCKED &&
    (st.flags & FLAG_LOCKED) === 0 &&
    time <= terms.transferCutoff
  );
}

/**
 * The rule table for a ticket that has its secret (Move, Void, Reissue). The first claim is not here: an unclaimed
 * slot awaits no tag, and its claim is found with the claim key. Returns the new state, or null for "no change".
 */
export function applyRuleV2(st: SlotState, c: Candidate, ctx: RuleContext): { state: SlotState; rule: RuleName } | null {
  const byKey = ctx.key !== null && equal(c.signer, ctx.key);
  const reservedFlags = (c.flags & FLAGS_RESERVED_MASK) !== 0;
  const ownerIsReturn = equal(c.owner, RETURN_ADDRESS);

  if (c.family === "holder") {
    if (st.status !== "owned" || c.kind !== KIND.MOVE) return null;
    if (!equal(c.signer, st.owner)) return null;
    if ((st.flags & FLAG_LOCKED) !== 0) return null;
    if (ctx.cls.moveMode === MOVE_MODE.LOCKED) return null;
    if (ctx.cls.moveMode === MOVE_MODE.EXCHANGE_ONLY && !ownerIsReturn) return null;
    if (isZero(c.owner) || isZero(c.ref) || reservedFlags) return null;
    if (ctx.time > ctx.terms.transferCutoff) return null;
    if (!ownerIsReturn && st.v + 1 > ctx.cls.maxMoves) return null;
    return {
      rule: "move",
      state: { n: st.n, v: st.v + 1, status: ownerIsReturn ? "returned" : "owned", owner: c.owner, flags: c.flags },
    };
  }

  if (c.kind === KIND.VOID) {
    if (!isZero(c.owner) || !isZero(c.ref) || c.flags !== 0) return null;
    if (!(byKey || delegateAuthorises(ctx.terms, ctx.versionTime, c.signer, ctx.time, SCOPE.VOID))) return null;
    return { rule: "void", state: { n: st.n + 1, v: 0, status: "void", owner: ZERO_ADDRESS, flags: 0 } };
  }
  if (c.kind === KIND.REISSUE) {
    if (isZero(c.owner) || ownerIsReturn || isZero(c.ref) || reservedFlags) return null;
    const byDelegate =
      (st.status === "void" || st.status === "returned") &&
      delegateAuthorises(ctx.terms, ctx.versionTime, c.signer, ctx.time, SCOPE.REISSUE);
    if (!(byKey || byDelegate)) return null;
    return { rule: "reissue", state: { n: st.n + 1, v: 0, status: "owned", owner: c.owner, flags: c.flags } };
  }
  return null;
}

/**
 * Refuses an input that is not what its type says, so two readers cannot differ on it. With a checkpoint (`from`,
 * already checked by `checkStateShape`), also what the resumed read may be given: batches from its count on and
 * sales from its sale count on, all in blocks after its block; and no hints.
 */
function validateInput(input: ReadInputV2, from: ReaderStateV2 | null): void {
  const { event, count, batches } = input;
  assertLength(event.eventKey, 32, "eventKey");
  assertLength(event.root, 32, "root");
  assertLength(event.pool, 20, "pool");
  assertLength(input.claimSecret, 32, "claim secret");
  if (typeof event.chainId !== "bigint" || event.chainId < 0n || event.chainId >= 1n << 256n) {
    throw new Error("chainId is not a whole number below 2^256");
  }
  if (!Number.isInteger(event.N) || event.N < 1 || event.N > 0xffffffff) throw new Error("N is not a whole number from 1 to 2^32 - 1");
  if (typeof event.cancelled !== "boolean") throw new Error("cancelled is not true or false");
  // Every batch number is a whole number from 0 to 2^53 - 1 and every fixed-size field has its size: an input that is
  // not what its type says is refused, never read some other way, so two readers cannot differ on it. 2^53 - 1 is
  // the most a JSON number holds exactly in JavaScript, and the checkpoint's own limit (7.8); the registry keeps a
  // fromBatch as a uint48 and no stream reaches either.
  const batchNumber = (n: number, what: string) => {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error(`${what} is not a batch number`);
  };
  batchNumber(event.cancelledFromBatch, "cancelledFromBatch");
  batchNumber(count, "count");
  if (event.versions.length === 0) throw new Error("the event has no version");
  // A time is a uint256 wherever it is signed or hashed (a version's pin holds it as one): checked here, not left to
  // whichever later step happens to encode it, so a read that writes no checkpoint refuses it too.
  const time = (t: bigint, what: string) => {
    if (typeof t !== "bigint" || t < 0n || t >= 1n << 256n) throw new Error(`${what} is not a whole number from 0 to 2^256 - 1`);
  };
  for (const [k, v] of event.versions.entries()) {
    batchNumber(v.fromBatch, `version ${k}'s fromBatch`);
    time(v.time, `version ${k}'s time`);
    if (k > 0 && v.fromBatch < event.versions[k - 1]!.fromBatch) throw new Error("versions are not in order");
  }
  for (const [k, a] of event.keys.entries()) {
    batchNumber(a.fromBatch, `account key ${k}'s fromBatch`);
    assertLength(a.key, 20, "account key");
    if (k > 0 && a.fromBatch < event.keys[k - 1]!.fromBatch) throw new Error("account keys are not in order");
  }
  if (input.hints !== null) {
    for (const h of input.hints) if (!/^0x[0-9a-f]{64}$/.test(h)) throw new Error("a hint is not a 32-byte tag in lower-case hex");
    // A state holds every claim a full search found below its count; with hints, a full read would not have tried
    // them, so a resumed read with hints could give what no full read of the same input gives.
    if (from !== null) throw new Error("a resumed read takes no hints");
  }
  const blockNumber = (n: bigint, what: string) => {
    if (!isBlockNumber(n)) throw new Error(`${what} is not a block number`);
  };
  blockNumber(input.atBlock, "atBlock");
  let last = -1;
  let lastBlock = 0n;
  for (const b of batches) {
    if (!Number.isInteger(b.index) || b.index <= last || b.index >= count) throw new Error(`batch ${b.index} is out of order or range`);
    if (from !== null && b.index < from.count) throw new Error(`batch ${b.index} is before the checkpoint: a resumed read takes batches from its count on`);
    assertLength(b.root, 32, "batch root");
    assertLength(b.poster, 20, "batch poster");
    time(b.time, `batch ${b.index}'s time`);
    blockNumber(b.blockNumber, `batch ${b.index}'s block`);
    // A later batch is never in an earlier block: the stream numbers batches as they land.
    if (b.blockNumber < lastBlock) throw new Error(`batch ${b.index} is in an earlier block than the batch before it`);
    if (b.blockNumber > input.atBlock) throw new Error(`batch ${b.index} is in a block after atBlock`);
    last = b.index;
    lastBlock = b.blockNumber;
  }
  const seats = input.seats;
  if (seats !== null) {
    assertLength(seats.book, 20, "seat book");
    if (seats.versionBlocks.length !== event.versions.length) throw new Error("versionBlocks must hold one entry a version");
    let before = 0n;
    for (const [k, v] of event.versions.entries()) {
      const vb = seats.versionBlocks[k]!;
      // The version's first batch does not exist until the stream reaches its fromBatch.
      if (v.fromBatch >= count) {
        if (vb !== null) throw new Error(`version ${k}'s first batch is not posted yet: its block must be null`);
        continue;
      }
      if (vb === null) throw new Error(`version ${k} needs the block of its first batch`);
      blockNumber(vb, `version ${k}'s block`);
      if (vb < before || vb > input.atBlock) throw new Error(`version ${k}'s block is out of order or after atBlock`);
      before = vb;
      // It must fit the batches given: the first batch itself exactly, earlier ones in that block or earlier, later
      // ones in it or later.
      for (const b of batches) {
        if (b.index === v.fromBatch ? b.blockNumber !== vb : b.index < v.fromBatch ? b.blockNumber > vb : b.blockNumber < vb) {
          throw new Error(`version ${k}'s block does not fit batch ${b.index}`);
        }
      }
    }
    // The book's own order: every sale from the first (a resumed read of the checkpoint's book: from its sale count;
    // another book's sales are that book's own, from 0, and the read is then not resumable), none left
    // out. Its blocks then never go back.
    const first = from === null || from.book === null || !equal(from.book, seats.book) ? 0 : from.sales.length;
    let prev: SeatSale | null = null;
    const sold = new Set<number>();
    for (const [k, s] of seats.sales.entries()) {
      if (s.index !== first + k) throw new Error(`sale ${k} of the list has index ${s.index}: sales are every sale from index ${first}, in order`);
      if (!Number.isInteger(s.slot) || s.slot < 0 || s.slot > UINT32_MAX) throw new Error("a sale's slot is not a uint32");
      blockNumber(s.block, `the block of the sale of seat ${s.slot}`);
      if (s.block > input.atBlock) throw new Error(`the sale of seat ${s.slot} is after atBlock`);
      assertLength(s.owner, 20, "sale owner");
      assertLength(s.ref, 32, "sale ref");
      assertLength(s.keyPart, 32, "sale key part");
      if (prev !== null && s.block < prev.block) throw new Error(`sale ${k} is in an earlier block than the sale before it`);
      if (sold.has(s.slot)) throw new Error(`seat ${s.slot} is sold twice`);
      sold.add(s.slot);
      prev = s;
    }
  }
  if (input.covered === null) {
    const first = from === null ? event.versions[0]!.fromBatch : from.count;
    const mine = batches.filter((b) => b.index >= first);
    const want = Math.max(0, count - first);
    if (mine.length !== want || mine.some((b, k) => b.index !== first + k)) {
      throw new Error("with covered = null, batches must hold every batch from the first version (resumed: the checkpoint's count) to count");
    }
  } else {
    for (const k of input.covered) assertLength(k, 20, "covered key");
  }
}

/** The verdicts a checkpoint can hold: it is written only when every sale was judged. */
const HELD_VERDICTS = new Set<SaleVerdict>([
  "version-invalid",
  "other-book",
  "no-class",
  "class-unsupported",
  "not-seated",
  "slot-claimed",
  "bad-owner",
  "bad-ref",
  "no-secret",
  "ticket",
]);

/**
 * Refuses a checkpoint that no reader following this rule writes: a field out of range, or fields that do not fit
 * each other. A checkpoint is trusted state, but the vectors carry checkpoints too, so two readers must refuse the
 * same malformed ones.
 */
function checkStateShape(s: ReaderStateV2): void {
  function bad(what: string): never {
    throw new CheckpointMismatch(`a state this rule never writes: ${what}`);
  }
  const bytes = (b: unknown, n: number) => b instanceof Uint8Array && b.length === n;
  // Bounded as in an input (6.2): above 2^53 - 1 a JSON number is one value in JavaScript and another in Python, so two
  // readers would judge one state two ways. The state's other batch numbers must be below count, so bounded with it.
  const batchNo = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0;
  const u32 = (n: unknown): n is number => batchNo(n) && n <= UINT32_MAX;
  const blockNo = isBlockNumber;

  // As an input's (6.2): the domain carries it as a uint256. A reader that did not bound it here would refuse the
  // input instead, at check 2, where another gives a contradiction.
  if (typeof s.chainId !== "bigint" || s.chainId < 0n || s.chainId >= 1n << 256n) bad("chainId");
  if (!bytes(s.pool, 20) || !bytes(s.eventKey, 32) || !bytes(s.root, 32) || !bytes(s.claimKey, 32)) bad("a binding field of the wrong size");
  if (!u32(s.N) || !batchNo(s.count) || !blockNo(s.atBlock)) bad("N, count or atBlock");
  const c = s.count;
  if (s.book !== null && !bytes(s.book, 20)) bad("the seat book");

  if (s.versions.length === 0) bad("no version");
  let fromBefore = 0;
  let blockBefore = 0n;
  for (const [j, v] of s.versions.entries()) {
    if (!bytes(v.pin, 32) || !batchNo(v.fromBatch) || v.fromBatch < fromBefore) bad(`version ${j}`);
    fromBefore = v.fromBatch;
    const below = v.fromBatch < c;
    // A version below count was judged by the read; it was not unsupported, or the read would have stopped there.
    if (below ? v.verdict !== "valid" && v.verdict !== "invalid" : v.verdict !== null) bad(`version ${j}'s verdict`);
    if (s.book !== null && below) {
      if (!blockNo(v.block) || v.block < blockBefore || v.block > s.atBlock) bad(`version ${j}'s block`);
      blockBefore = v.block;
    } else if (v.block !== null) bad(`version ${j}'s block`);
  }
  if (s.versions[0]!.fromBatch > c) bad("a count below the event's first batch");
  let keyBefore = 0;
  for (const [j, k] of s.keys.entries()) {
    if (!bytes(k.key, 20) || !batchNo(k.fromBatch) || k.fromBatch < keyBefore) bad(`account key ${j}`);
    keyBefore = k.fromBatch;
  }
  if (typeof s.cancelled !== "boolean" || !batchNo(s.cancelledFromBatch)) bad("the cancel");
  let idBefore = -1;
  for (const u of s.unsupportedClasses) {
    if (!u32(u.id) || u.id <= idBefore || !batchNo(u.from) || u.from >= c) bad("an unsupported class");
    idBefore = u.id;
  }

  if (s.book === null && s.sales.length > 0) bad("sales with no seat book");
  const saleOf = new Map<number, SaleResult>();
  let saleBlockBefore = 0n;
  for (const x of s.sales) {
    if (!u32(x.slot) || saleOf.has(x.slot) || !blockNo(x.block) || x.block < saleBlockBefore || x.block > s.atBlock) bad("a sale");
    if (!HELD_VERDICTS.has(x.verdict)) bad(`the verdict of the sale of seat ${x.slot}`);
    saleOf.set(x.slot, x);
    saleBlockBefore = x.block;
  }

  let slotBefore = -1;
  const ticketSlots = new Set<number>();
  const secrets = new Set<string>();
  for (const t of s.tickets) {
    if (!u32(t.slot) || t.slot <= slotBefore || t.slot >= s.N) bad("ticket slots: not ascending, or outside the event");
    slotBefore = t.slot;
    ticketSlots.add(t.slot);
    const what = `ticket ${t.slot}`;
    if (!u32(t.classId) || !bytes(t.secret, 32) || !bytes(t.claimTag, 32) || !bytes(t.ref, 32) || isZero(t.ref)) bad(what);
    // A ticket's secret hashes in its slot (§4.7), so no read gives two tickets one secret; held, they would await the
    // same tags, and readers that index tickets by tag would part ways on which one an entry is for.
    const secret = toHex(t.secret);
    if (secrets.has(secret)) bad(`${what}'s secret, the secret of an earlier ticket`);
    secrets.add(secret);
    const sale = saleOf.get(t.slot);
    if (t.saleBlock === null) {
      // A hidden claim: found in a batch the read judged, at one of its places; its slot was not sold by the book.
      if (!batchNo(t.claimBatch) || t.claimBatch < s.versions[0]!.fromBatch || t.claimBatch >= c) bad(`${what}'s claim batch`);
      if (!batchNo(t.claimPlace) || t.claimPlace >= BATCH_ENTRIES) bad(`${what}'s claim place`);
      if (sale?.verdict === "ticket") bad(`${what}: a sale made it, yet it is a hidden claim`);
    } else if (t.claimBatch !== null || t.claimPlace !== null || sale?.verdict !== "ticket" || sale.block !== t.saleBlock) {
      bad(`${what}: not the ticket of its sale`);
    }
    const st = t.state;
    if (!u32(st.n) || !u32(st.v) || !bytes(st.owner, 20) || !Number.isInteger(st.flags) || st.flags < 0 || st.flags > 0xff) bad(`${what}'s state`);
    const fits =
      st.status === "owned"
        ? !isZero(st.owner) && !equal(st.owner, RETURN_ADDRESS) && (st.flags & FLAGS_RESERVED_MASK) === 0
        : st.status === "returned"
          ? equal(st.owner, RETURN_ADDRESS) && (st.flags & FLAGS_RESERVED_MASK) === 0
          : st.status === "void" && isZero(st.owner) && st.v === 0 && st.flags === 0;
    if (!fits) bad(`${what}'s state`);
    if (t.lastTouch !== null && (!batchNo(t.lastTouch) || t.lastTouch >= c)) bad(`${what}'s last touch`);
    // The allowance is used only by an owner's batches, and every change of state starts it again.
    if (!batchNo(t.misses) || t.misses > OWNER_ALLOWANCE || (t.misses > 0 && st.status !== "owned")) bad(`${what}'s allowance`);
  }
  for (const x of s.sales) if (x.verdict === "ticket" && !ticketSlots.has(x.slot)) bad(`the ticket of the sale of seat ${x.slot}`);
}

/**
 * A CONTRADICTION (CheckpointMismatch): the chain as read now is not the history the checkpoint was read from. Shown,
 * never silently replaced. Checked on a well-formed state and a well-formed input, before anything else is read.
 */
function checkContradictions(input: ReadInputV2, s: ReaderStateV2, claimPublic: Bytes): void {
  const ev = input.event;
  const c = s.count;
  if (s.chainId !== ev.chainId || !equal(s.pool, ev.pool) || !equal(s.eventKey, ev.eventKey) || s.N !== ev.N || !equal(s.root, ev.root)) {
    throw new CheckpointMismatch("it is of another event");
  }
  if (!equal(s.claimKey, claimPublic)) throw new CheckpointMismatch("it was read with another claim key");
  if (input.count < c) throw new CheckpointMismatch("the stream holds fewer batches than it");
  if (input.atBlock < s.atBlock) throw new CheckpointMismatch("this read is of an earlier block than it");
  // A block has one count.
  if (input.atBlock === s.atBlock && input.count > c) throw new CheckpointMismatch("the stream holds more batches than it at its own block");
  // What it holds of the registry is a prefix of what the read is given, field by field: anything after was
  // registered after it, so starts at its count or later.
  if (ev.versions.length < s.versions.length) throw new CheckpointMismatch("a version it holds is gone");
  for (const [j, v] of ev.versions.entries()) {
    const held = s.versions[j];
    if (held !== undefined) {
      if (v.fromBatch !== held.fromBatch || !equal(versionPin(v), held.pin)) throw new CheckpointMismatch(`version ${j} differs from the one it holds`);
    } else if (v.fromBatch < c) throw new CheckpointMismatch(`version ${j} is not in it, yet starts before its count`);
  }
  if (ev.keys.length < s.keys.length) throw new CheckpointMismatch("an account key it holds is gone");
  for (const [j, k] of ev.keys.entries()) {
    const held = s.keys[j];
    if (held !== undefined) {
      if (k.fromBatch !== held.fromBatch || !equal(k.key, held.key)) throw new CheckpointMismatch(`account key ${j} differs from the one it holds`);
    } else if (k.fromBatch < c) throw new CheckpointMismatch(`account key ${j} is not in it, yet starts before its count`);
  }
  if (s.cancelled ? !ev.cancelled || ev.cancelledFromBatch !== s.cancelledFromBatch : ev.cancelled && ev.cancelledFromBatch < c) {
    throw new CheckpointMismatch("the cancel differs from what it holds");
  }
  // Its count and sales were read at its block: the stream's next batch, and the book's next sale, landed later.
  for (const b of input.batches) {
    if (b.blockNumber <= s.atBlock) throw new CheckpointMismatch(`batch ${b.index} is in a block it was read at or before`);
  }
  if (input.seats !== null) {
    for (const [j, v] of ev.versions.entries()) {
      const vb = input.seats.versionBlocks[j]!;
      const held = s.versions[j];
      // The block of a version's first batch is a fact of the stream: given now, it must be the one it holds; and a
      // first batch at or after its count landed after its block.
      if (held !== undefined && held.block !== null && vb !== held.block) throw new CheckpointMismatch(`version ${j}'s block differs from the one it holds`);
      if (vb !== null && v.fromBatch >= c && vb <= s.atBlock) throw new CheckpointMismatch(`version ${j}'s first batch is in a block it was read at or before`);
    }
    // Of the book it read (another book, or none, is not resumable: checked after).
    if (s.book !== null && equal(input.seats.book, s.book)) {
      const heldSeats = new Set(s.sales.map((x) => x.slot));
      for (const x of input.seats.sales) {
        if (x.block <= s.atBlock) throw new CheckpointMismatch(`the sale of seat ${x.slot} is in a block it was read at or before`);
        if (heldSeats.has(x.slot)) throw new CheckpointMismatch(`seat ${x.slot} is sold again`);
      }
    }
  }
}

/**
 * NOT RESUMABLE (CheckpointNotResumable: read from the start instead). Nothing contradicts the checkpoint, yet this
 * reader would have read the batches below its count differently (a version's verdict, a class it can or cannot
 * read), or the sales now come from another book than the one it judged (or from one where it had none).
 */
function checkResumable(input: ReadInputV2, s: ReaderStateV2, verdicts: TermsV2Verdict[], classUnsupportedFrom: Map<number, number>): void {
  const c = s.count;
  for (const [j, held] of s.versions.entries()) {
    if (held.verdict !== null && verdicts[j]!.verdict !== held.verdict) {
      throw new CheckpointNotResumable(`version ${j} reads ${verdicts[j]!.verdict} here, ${held.verdict} in it`);
    }
  }
  const mine = [...classUnsupportedFrom.entries()].filter(([, f]) => f < c).sort((a, b) => a[0] - b[0]);
  const theirs = s.unsupportedClasses;
  if (mine.length !== theirs.length || mine.some(([id, f], k) => theirs[k]!.id !== id || theirs[k]!.from !== f)) {
    throw new CheckpointNotResumable("the classes this reader cannot read before its count differ from its");
  }
  const book = input.seats === null ? null : input.seats.book;
  if (book === null ? s.book !== null : s.book === null || !equal(book, s.book)) {
    throw new CheckpointNotResumable("the sales come from another seat book than its");
  }
}

/**
 * Reads one schema 2 event. Pure: the same input gives the same result on every reader.
 *
 * With `checkpoint`, resumes from a checkpoint a settled read of an earlier block left (its `resume`): the input then
 * holds only the batches from its count on and the sales after its sales, and the result is what a full read of the
 * whole input gives (`applied` and `tried` cover this read only). Throws CheckpointMismatch when the checkpoint
 * contradicts the input, CheckpointNotResumable when this read cannot resume it (read from the start instead).
 */
export function readEventV2(input: ReadInputV2, checkpoint?: ReaderStateV2): ReadResultV2 {
  const cp = checkpoint ?? null;
  if (cp !== null) checkStateShape(cp);
  validateInput(input, cp);
  const { event, count } = input;
  const ctx: StreamContext = { chainId: event.chainId, pool: event.pool };
  const start = event.versions[0]!.fromBatch;
  /** The first batch this read judges: batches before it are the checkpoint's. */
  const from = cp === null ? start : cp.count;
  const claimPublic = x25519.getPublicKey(input.claimSecret);
  if (cp !== null) checkContradictions(input, cp, claimPublic);

  const versions: VersionInfo[] = event.versions.map((v) => {
    const verdict = checkTermsV2(v.terms, event.N, event.eventKey, event.root);
    const claimKeyKnown =
      verdict.verdict !== "valid" ||
      verdict.terms.claimKey.length === 0 ||
      (verdict.terms.claimKey[0] === CLAIM_KEY_X25519 && equal(verdict.terms.claimKey.slice(1), claimPublic));
    return { version: v, verdict, claimKeyKnown };
  });

  // Extension rule: a version this reader does not know makes the whole event unsupported from there, for good.
  let eventUnsupportedFrom: number | null = null;
  for (const v of versions) {
    if (v.verdict.verdict === "unsupported") {
      eventUnsupportedFrom = v.version.fromBatch;
      break;
    }
  }
  let claimKeyUnknownFrom: number | null = null;
  for (const v of versions) {
    if (!v.claimKeyKnown) {
      claimKeyUnknownFrom = v.version.fromBatch;
      break;
    }
  }
  // A class is unsupported from the first VALID version in which its pay mode is one this reader does not read.
  const classUnsupportedFrom = new Map<number, number>();
  /** The same, as the index of that version: a sale is placed among versions, not among batch numbers. */
  const classUnsupportedVersion = new Map<number, number>();
  for (const [j, v] of versions.entries()) {
    if (v.verdict.verdict !== "valid") continue;
    for (const cl of v.verdict.terms.classes) {
      if (!readsPayMode(cl.payMode) && !classUnsupportedFrom.has(cl.id)) {
        classUnsupportedFrom.set(cl.id, v.version.fromBatch);
        classUnsupportedVersion.set(cl.id, j);
      }
    }
  }
  // The first version at which the read stops (a format or a claim key this reader does not have), as an index.
  const stopVersion = versions.findIndex((v) => v.verdict.verdict === "unsupported" || !v.claimKeyKnown);

  if (cp !== null) {
    // The last contradiction, the one only the terms show: a held version both read as valid that names another claim
    // key. A read with the state's claim key stops there, so it never leaves a state past it.
    for (const [j, held] of cp.versions.entries()) {
      if (held.fromBatch < cp.count && held.verdict === "valid" && versions[j]!.verdict.verdict === "valid" && !versions[j]!.claimKeyKnown) {
        throw new CheckpointMismatch(`version ${j}, held as read, names another claim key than its`);
      }
    }
    checkResumable(input, cp, versions.map((v) => v.verdict), classUnsupportedFrom);
  }

  // Coverage: which keys' batches the read needs, and from which batch a missing one leaves it open. Batches before
  // `from` are not this read's to need.
  const coveredSet = input.covered === null ? null : new Set(input.covered.map(toHex));
  const need = new Map<string, Bytes>();
  let uncoveredFrom: number | null = null;
  const needKey = (key: Bytes, b: number) => {
    if (coveredSet === null || coveredSet.has(toHex(key))) return;
    need.set(toHex(key), key);
    const at = Math.max(b, from);
    if (uncoveredFrom === null || at < uncoveredFrom) uncoveredFrom = at;
  };
  for (const k of event.keys) needKey(k.key, k.fromBatch);
  for (const v of versions) {
    if (v.verdict.verdict !== "valid") continue;
    for (const p of v.verdict.terms.posters) needKey(p.key, v.version.fromBatch);
  }

  const tickets = new Map<number, Ticket>();
  const awaited = new Map<string, { t: Ticket; family: "holder" | "org" }>();
  const ownedBy = new Map<string, Set<number>>();
  const applied: AppliedV2[] = [];
  let tried = 0;

  const refreshTags = (t: Ticket) => {
    if (t.holderKey) awaited.delete(t.holderKey);
    if (t.orgKey) awaited.delete(t.orgKey);
    t.holderKey = null;
    t.orgKey = null;
    const st = t.state;
    if (st.status === "owned" && st.v < UINT32_MAX) {
      t.holderKey = toHex(holderTag(ctx, event.eventKey, t.secret, st.n, st.v + 1));
      awaited.set(t.holderKey, { t, family: "holder" });
    }
    if (st.n < UINT32_MAX) {
      t.orgKey = toHex(orgTag(ctx, event.eventKey, t.secret, st.n + 1));
      awaited.set(t.orgKey, { t, family: "org" });
    }
  };
  /** Every change of state goes through here: the owner index, the awaited tags, the allowance and the coverage. */
  const setState = (t: Ticket, next: SlotState, batch: number) => {
    if (t.state.status === "owned") ownedBy.get(toHex(t.state.owner))?.delete(t.slot);
    t.state = next;
    t.misses = 0;
    if (next.status === "owned") {
      const h = toHex(next.owner);
      let set = ownedBy.get(h);
      if (!set) ownedBy.set(h, (set = new Set()));
      set.add(t.slot);
      // The new owner's own batches count from the next batch on.
      needKey(next.owner, batch + 1);
    }
    refreshTags(t);
  };
  // The checkpoint's tickets, as its read left them. An owner's batches count from the checkpoint's count on.
  for (const held of cp === null ? [] : cp.tickets) {
    const t: Ticket = {
      ...held,
      secret: held.secret.slice(),
      claimTag: held.claimTag.slice(),
      ref: held.ref.slice(),
      state: { ...held.state, owner: held.state.owner.slice() },
      unsupportedFrom: null,
      holderKey: null,
      orgKey: null,
    };
    tickets.set(t.slot, t);
    if (t.state.status === "owned") {
      const h = toHex(t.state.owner);
      let set = ownedBy.get(h);
      if (!set) ownedBy.set(h, (set = new Set()));
      set.add(t.slot);
      needKey(t.state.owner, from);
    }
    refreshTags(t);
  }
  const classSupportedAt = (cls: TermsV2Class, b: number) => {
    const f = classUnsupportedFrom.get(cls.id);
    return f === undefined || f > b;
  };
  /** Opens the entry at `place` under the ticket's secret and applies it if exactly one rule accepts it. */
  const judge = (
    t: Ticket,
    family: "holder" | "org",
    batch: PosterBatch,
    payload: Bytes,
    place: number,
    v: VersionInfo & { verdict: { verdict: "valid"; terms: TermsV2 } },
    key: Bytes | null,
  ): AppliedV2 | null => {
    t.lastTouch = batch.index;
    const cls = classOf(v.verdict.terms, t.slot);
    if (!cls || !classSupportedAt(cls, batch.index)) return null;
    const entry = entryAt(payload, place);
    const body = openEntry(ctx, t.secret, entry);
    if (!body) return null;
    const signer = recoverDigest(
      entryDigest(ctx, { eventKey: event.eventKey, tag: entry.slice(0, 32), kind: body.kind, flags: body.flags, owner: body.owner, ref: body.ref }),
      body.sig,
    );
    if (!signer) return null;
    const out = applyRuleV2(
      t.state,
      { family, kind: body.kind, flags: body.flags, owner: body.owner, ref: body.ref, signer },
      { terms: v.verdict.terms, versionTime: v.version.time, key, time: batch.time, cls },
    );
    if (!out) return null;
    setState(t, out.state, batch.index);
    return { batch: batch.index, place, slot: t.slot, rule: out.rule, signer, after: out.state };
  };

  let stopAt = count;
  if (eventUnsupportedFrom !== null) stopAt = Math.min(stopAt, eventUnsupportedFrom);
  if (claimKeyUnknownFrom !== null) stopAt = Math.min(stopAt, claimKeyUnknownFrom);
  let missingFrom: number | null = null;

  // Seat sales. A sale of block B stands after every batch of block B or earlier and before any later batch; one
  // made before the event's first version stands at the event's start.
  const seats = input.seats;
  const sales = seats === null ? [] : seats.sales;
  const saleVerdicts: SaleVerdict[] = sales.map(() => "not-read");
  /**
   * Version j is in force for a sale of block B when its first batch is in block B or earlier; the first version
   * always. Never by the version's registration alone: a version with no batch yet reaches no sale, so a read at a
   * later block judges every earlier sale as a read at an earlier block did.
   */
  const inForceFor = (j: number, B: bigint): boolean => {
    if (j === 0) return true;
    const vb = seats!.versionBlocks[j]!;
    return vb !== null && vb <= B;
  };
  /**
   * Judges one sale, once. `after` is the last batch given that stands before it (from - 1 when none does: before
   * the start, or the checkpoint's last batch when resumed). It only says from where the buyer's batches count.
   */
  const judgeSale = (s: SeatSale, after: number): SaleVerdict => {
    if (stopVersion !== -1 && inForceFor(stopVersion, s.block)) return "not-read";
    // T = the last VALID version in force for the sale; an INVALID one is passed over, never the sale's terms: a sale,
    // unlike a hidden claim, cannot be posted again once a fixed version lands. The versions in force are a prefix of
    // the list (the first always; a later one by the block of its first batch, and those blocks never go back), and
    // the stop version is not among them here, so each is VALID or INVALID. Which VALID one is T changes only the
    // class's pay mode: every VALID version has the same book and class ranges (the class root fixes both).
    let terms: TermsV2 | null = null;
    for (let k = 0; k < versions.length; k++) {
      const v = versions[k]!.verdict;
      if (v.verdict === "valid" && inForceFor(k, s.block)) terms = v.terms;
    }
    if (terms === null) return "version-invalid";
    if (!equal(terms.seatBook, seats!.book)) return "other-book";
    const cls = classOf(terms, s.slot);
    if (!cls) return "no-class";
    const unsupported = classUnsupportedVersion.get(cls.id);
    if (unsupported !== undefined && inForceFor(unsupported, s.block)) return "class-unsupported";
    if (cls.payMode !== PAY_MODE.SEAT_BOOK) return "not-seated";
    if (tickets.has(s.slot)) return "slot-claimed";
    if (isZero(s.owner) || equal(s.owner, RETURN_ADDRESS)) return "bad-owner";
    if (isZero(s.ref)) return "bad-ref";
    const secret = seatSecret(ctx, event.eventKey, seats!.book, s.slot, s.keyPart, input.claimSecret, s.keyPart);
    if (!secret) return "no-secret";
    const t: Ticket = {
      slot: s.slot,
      classId: cls.id,
      secret,
      claimTag: s.keyPart,
      claimBatch: null,
      claimPlace: null,
      saleBlock: s.block,
      ref: s.ref,
      state: { n: 0, v: 0, status: "unclaimed", owner: ZERO_ADDRESS, flags: 0 },
      unsupportedFrom: null,
      lastTouch: null,
      holderKey: null,
      orgKey: null,
      misses: 0,
    };
    tickets.set(s.slot, t);
    // The buyer's own batches count from the batch after the last one that stands before the sale.
    setState(t, { n: 0, v: 0, status: "owned", owner: s.owner, flags: 0 }, after);
    return "ticket";
  };
  // With the event's start past the stream's end, no sale has reached its place yet.
  const salesAreRead = seats !== null && start <= count;
  let nextSale = 0;
  /** The last batch given that stands before the next sale: the checkpoint's last batch when resumed. */
  let lastGiven = from - 1;
  /** Judges every sale not yet judged whose block is before `block` (null: every one left). */
  const judgeSalesBefore = (block: bigint | null) => {
    while (nextSale < sales.length && (block === null || sales[nextSale]!.block < block)) {
      saleVerdicts[nextSale] = judgeSale(sales[nextSale]!, lastGiven);
      nextSale++;
    }
  };

  for (const batch of input.batches) {
    // Before anything is decided about this batch: whether it counts as an owner's batch depends on who owns what.
    if (salesAreRead) judgeSalesBefore(batch.blockNumber);
    lastGiven = Math.max(lastGiven, batch.index);
    if (batch.index < start) continue;
    if (batch.index >= stopAt) break;
    const vinfo = versions[versionAt(event.versions, batch.index)]!;
    // Under a version that is not valid nothing can apply, so no batch counts and none is needed.
    if (vinfo.verdict.verdict !== "valid") continue;
    const v = vinfo as VersionInfo & { verdict: { verdict: "valid"; terms: TermsV2 } };
    const terms = v.verdict.terms;
    const key = keyAt(event.keys, batch.index);
    const listed = (key !== null && equal(batch.poster, key)) || terms.posters.some((p) => equal(p.key, batch.poster));

    // (b) An owner's batch: only the tickets it owns as the batch begins, while a Move of each could still apply.
    let mine: Ticket[] = [];
    if (!listed) {
      const owned = ownedBy.get(toHex(batch.poster));
      if (!owned) continue;
      mine = [...owned]
        .sort((a, b) => a - b)
        .map((slot) => tickets.get(slot)!)
        .filter((t) => {
          const cls = classOf(terms, t.slot);
          return (
            cls !== undefined &&
            classSupportedAt(cls, batch.index) &&
            t.misses < OWNER_ALLOWANCE &&
            moveCouldApply(t.state, cls, terms, batch.time)
          );
        });
      if (mine.length === 0) continue;
    }

    // The batch counts: without its bytes the read stops here and never skips it.
    const payload = batch.payload;
    if (!payload || payload.length !== BATCH_SIZE || !equal(chunkAddress(payload), batch.root)) {
      missingFrom = batch.index;
      break;
    }
    const tags = tagsOf(payload);

    if (!listed) {
      const placesOf = new Map<string, number[]>();
      for (let place = 0; place < BATCH_ENTRIES; place++) {
        const h = toHex(tags[place]!);
        const list = placesOf.get(h);
        if (list) list.push(place);
        else placesOf.set(h, [place]);
      }
      const found: AppliedV2[] = [];
      for (const t of mine) {
        // The tag awaited as the batch began: an entry applied to another ticket in this batch cannot change it.
        // Every place carrying it is judged in order until one applies, exactly as in a poster's batch, so the
        // same bytes give the same state whoever posted them.
        let out: AppliedV2 | null = null;
        for (const place of (t.holderKey === null ? undefined : placesOf.get(t.holderKey)) ?? []) {
          out = judge(t, "holder", batch, payload, place, v, key);
          if (out) break;
        }
        if (out) found.push(out);
        else t.misses++;
      }
      found.sort((a, b) => a.place - b.place);
      applied.push(...found);
      continue;
    }

    // (a) A poster's batch: all 25 places, in order.
    for (let place = 0; place < BATCH_ENTRIES; place++) {
      const tagHex = toHex(tags[place]!);
      const hit = awaited.get(tagHex);
      if (hit) {
        const out = judge(hit.t, hit.family, batch, payload, place, v, key);
        if (out) applied.push(out);
        continue;
      }
      if (input.hints && !input.hints.has(tagHex)) continue;
      tried++;
      const c = tryOpenClaim(ctx, event.eventKey, input.claimSecret, entryAt(payload, place));
      if (!c || !c.signer || tickets.has(c.slot)) continue;
      const cls = classOf(terms, c.slot);
      if (!cls || cls.payMode !== PAY_MODE.HIDDEN_CLAIM || !classSupportedAt(cls, batch.index)) continue;
      const byKey = key !== null && equal(c.signer, key);
      if (!byKey && !witnessAuthorises(terms, c.signer, batch.time, c.slot)) continue;
      if (isZero(c.owner) || equal(c.owner, RETURN_ADDRESS) || isZero(c.ref) || (c.flags & FLAGS_RESERVED_MASK) !== 0) continue;
      const t: Ticket = {
        slot: c.slot,
        classId: cls.id,
        secret: c.ticketSecret,
        claimTag: c.tag,
        claimBatch: batch.index,
        claimPlace: place,
        saleBlock: null,
        ref: c.ref,
        state: { n: 0, v: 0, status: "unclaimed", owner: ZERO_ADDRESS, flags: 0 },
        unsupportedFrom: null,
        lastTouch: null,
        holderKey: null,
        orgKey: null,
        misses: 0,
      };
      tickets.set(c.slot, t);
      const after: SlotState = { n: 0, v: 0, status: "owned", owner: c.owner, flags: c.flags };
      setState(t, after, batch.index);
      applied.push({ batch: batch.index, place, slot: c.slot, rule: "claim", signer: c.signer, after });
    }
  }

  // The sales after the last batch given: judged at once, with no batch to wait for. After a missing batch
  // nothing more is judged: the sales left stay "not-read".
  if (salesAreRead && missingFrom === null) judgeSalesBefore(null);

  // A version the read reached has a class sold through a seat book, and that book's sales were not given: none
  // at all, or those of another book. Sales of another book are no claim, but they say nothing about the seats the
  // named book has sold, so the read must not call itself settled.
  let needSeatBook: Bytes | null = null;
  for (const [j, v] of versions.entries()) {
    if (stopVersion !== -1 && j >= stopVersion) break;
    if (v.verdict.verdict !== "valid") continue;
    const book = v.verdict.terms.seatBook;
    if (v.verdict.terms.classes.some((c) => c.payMode === PAY_MODE.SEAT_BOOK) && (seats === null || !equal(book, seats.book))) {
      needSeatBook = book;
      break;
    }
  }

  const needPosters = [...need.keys()].sort().map((h) => need.get(h)!);
  const out: TicketV2[] = [...tickets.values()]
    .sort((a, b) => a.slot - b.slot)
    .map((t) => ({
      slot: t.slot,
      classId: t.classId,
      secret: t.secret,
      claimTag: t.claimTag,
      claimBatch: t.claimBatch,
      claimPlace: t.claimPlace,
      saleBlock: t.saleBlock,
      ref: t.ref,
      state: t.state,
      unsupportedFrom: classUnsupportedFrom.get(t.classId) ?? null,
      lastTouch: t.lastTouch,
      misses: t.misses,
    }));

  const evaluatedTo = missingFrom ?? stopAt;
  const unsupportedClasses = [...classUnsupportedFrom.entries()].sort((a, b) => a[0] - b[0]).map(([id, f]) => ({ id, from: f }));
  const saleResults: SaleResult[] = [
    ...(cp === null ? [] : cp.sales.map((s) => ({ ...s }))),
    ...sales.map((s, k) => ({ slot: s.slot, block: s.block, verdict: saleVerdicts[k]! })),
  ];
  const settled =
    input.hints === null && missingFrom === null && claimKeyUnknownFrom === null && needPosters.length === 0 && needSeatBook === null;

  // A checkpoint is the state of a read that leaves nothing open below its count: settled, every batch up to count
  // judged, every sale judged. (A read can be settled and reach count with sales not-read: with start = count and a
  // first version it cannot read, every sale stands under that version.)
  const resume: ReaderStateV2 | null =
    settled && evaluatedTo === count && start <= count && saleResults.every((s) => s.verdict !== "not-read")
      ? {
          chainId: event.chainId,
          pool: event.pool.slice(),
          eventKey: event.eventKey.slice(),
          N: event.N,
          root: event.root.slice(),
          claimKey: claimPublic,
          count,
          atBlock: input.atBlock,
          versions: event.versions.map((v, j): VersionStateV2 => {
            const below = v.fromBatch < count;
            let verdict: VersionStateV2["verdict"] = null;
            if (below) {
              const judged = versions[j]!.verdict.verdict;
              // Reaching count means no version below it stopped the read.
              if (judged === "unsupported") throw new Error("unreachable: an unsupported version below count");
              verdict = judged;
            }
            return { pin: versionPin(v), fromBatch: v.fromBatch, verdict, block: below && seats !== null ? seats.versionBlocks[j]! : null };
          }),
          keys: event.keys.map((k) => ({ key: k.key.slice(), fromBatch: k.fromBatch })),
          cancelled: event.cancelled,
          cancelledFromBatch: event.cancelledFromBatch,
          unsupportedClasses: unsupportedClasses.filter((u) => u.from < count),
          book: seats === null ? null : seats.book.slice(),
          sales: saleResults.map((s) => ({ ...s })),
          tickets: out.map(({ unsupportedFrom: _, ...t }) => ({
            ...t,
            secret: t.secret.slice(),
            claimTag: t.claimTag.slice(),
            ref: t.ref.slice(),
            state: { ...t.state, owner: t.state.owner.slice() },
          })),
        }
      : null;

  return {
    start,
    from,
    evaluatedTo,
    eventUnsupportedFrom,
    missingFrom,
    claimKeyUnknownFrom,
    needPosters,
    uncoveredFrom: needPosters.length === 0 ? null : uncoveredFrom,
    unsupportedClasses,
    cancelled: event.cancelled,
    cancelledFromBatch: event.cancelledFromBatch,
    tickets: out,
    applied,
    sales: saleResults,
    needSeatBook,
    tried,
    settled,
    resume,
  };
}
