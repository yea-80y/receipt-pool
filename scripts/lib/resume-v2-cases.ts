// Named cases of checkpoint and resume on schema 2, for the vectors (reader-v2.json `resumed`, `resumeRefused`) and
// the tests. A resumed case is a state (the checkpoint content, JSON), the input of the read that resumes from it,
// and the whole input it must equal a full read of. A refusal names its outcome only: contradiction (a state no
// reader writes, or one the chain as read now contradicts), not-resumable (read from the start), or refused (the
// input itself breaks the rule). The messages are the TypeScript reader's own and are not part of the rule.

import { CUTOFF, SEAT, SEAT_CLASSES, SLOT, W, WorldV2 } from "./world-v2.ts";
import { DAY, testBytes32 } from "./fixtures.ts";
import { cutAt, restAfter } from "./cut-v2.ts";
import { readEventV2FromJson, readInputV2FromJson, readInputV2ToJson, readerStateV2ToJson } from "./json-v2.ts";
import type { J } from "./json.ts";
import { x25519 } from "@noble/curves/ed25519.js";
import {
  CLAIM_KEY_X25519,
  CheckpointMismatch,
  CheckpointNotResumable,
  OWNER_ALLOWANCE,
  PAY_MODE,
  concat,
  encodeTermsV2,
  readEventV2,
  toHex,
  versionPin,
} from "../../src/index.ts";

const A = W.holderA;
const B = W.holderB;
const C = W.holderC;
const P1 = W.poster1;
const HIDDEN = { payMode: PAY_MODE.HIDDEN_CLAIM };
/** A claim key of a kind no reader reads (kind 2): the version holding it is unsupported. */
export const UNSUPPORTED_KEY = concat(new Uint8Array([2]), new Uint8Array(32).fill(7));
const hex = toHex;
const copy = (j: any): any => JSON.parse(JSON.stringify(j));

/** The checkpoint (JSON) a read of `j` leaves, or null. */
export function stateOf(j: any): any | null {
  const r = readEventV2(readInputV2FromJson(j));
  return r.resume === null ? null : readerStateV2ToJson(r.resume);
}
/** The checkpoint (JSON) a read of `j` cut at block X leaves; throws when there is none (a case's premise). */
export function checkpointAt(j: any, X: bigint, late = false): any {
  const cut = cutAt(j, X, late);
  const s = cut === null ? null : stateOf(cut);
  if (s === null) throw new Error(`no checkpoint at block ${X}`);
  return s;
}

/**
 * A seated event's life, one batch or sale a block:
 *   block 1  batch 0: a hidden claim of slot 12 for A
 *   block 2  sales 0, 1: seats 0 and 1 to B
 *   block 3  batch 1: B gives seat 0 to C
 *   block 4  batch 2: B's own batch with no move of seat 1 (its allowance: 1 used)
 *   block 5  batch 3: the same (allowance used up)
 *   block 6  batch 4: B's own batch with the move of seat 1 to C: not read
 *            (then a second version and a second account key, from batch 5)
 *   block 7  sale 2: seat 14 to A
 *   block 8  batch 5: the new key voids slot 12
 *   block 9  batch 6: A gives seat 14 to B
 */
export function seatedLife(name = "resume/seated-life"): { w: WorldV2; j: any } {
  const w = new WorldV2(name, { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const h = w.claim(SEAT.hidden4, A.addr, W.issuer);
  w.post(P1, [h.entry], undefined, 1n);
  const b = w.purchase([SEAT.seat, SEAT.seat2], B.addr, 2n);
  w.post(P1, [w.move(b.ticket(SEAT.seat), { n: 0, v: 0 }, C.addr, B)], undefined, 3n);
  w.post(B, [], undefined, 4n);
  w.post(B, [], undefined, 5n);
  w.post(B, [w.move(b.ticket(SEAT.seat2), { n: 0, v: 0 }, C.addr, B)], undefined, 6n);
  w.terms(w.termsV2({ transferCutoff: CUTOFF + DAY }));
  w.setKey(W.issuer2);
  const s = w.purchase([SEAT.five], A.addr, 7n);
  w.post(P1, [w.voidE(h, 0, W.issuer2)], undefined, 8n);
  w.post(P1, [w.move(s.ticket(SEAT.five), { n: 0, v: 0 }, B.addr, A)], undefined, 9n);
  return { w, j: readInputV2ToJson(w.input()) };
}

/**
 * Hidden claims only, no seat book. Slot 0 (a gift class) is claimed for A in batch 0 (block 1); A's own batch 1
 * (block 2) gives it to B; P1's batch 2 (block 3); B's own batch 3 (block 4) gives it to C; P1's batch 4 (block 5).
 */
export function ownersChain(): { w: WorldV2; j: any } {
  const w = new WorldV2("resume/owners-chain");
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const c = w.claim(SLOT.gift, A.addr, W.issuer);
  w.post(P1, [c.entry], undefined, 1n);
  w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)], undefined, 2n);
  w.post(P1, [], undefined, 3n);
  w.post(B, [w.move(c, { n: 0, v: 1 }, C.addr, B)], undefined, 4n);
  w.post(P1, [], undefined, 5n);
  return { w, j: readInputV2ToJson(w.input()) };
}

/** The first version sells nothing through the book (a read without its sales settles); the second does. */
export function bookLater(): { without: any; withSales: any } {
  const w = new WorldV2("resume/book-later", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2({}, { 1: HIDDEN, 3: HIDDEN, 5: HIDDEN }));
  w.post(P1, [], undefined, 1n);
  w.purchase([SEAT.seat], A.addr, 2n);
  w.terms(w.termsV2());
  w.post(P1, [], undefined, 3n);
  w.purchase([SEAT.seat2], B.addr, 4n);
  return { without: readInputV2ToJson(w.input({ seats: null })), withSales: readInputV2ToJson(w.input()) };
}

/**
 * A second version gives class 2 (slots 8-9) a pay mode no reader reads (3): the class is unsupported from that
 * version's fromBatch, which is the stream's count at block 3. A hidden claim of slot 8 before it, one after it.
 */
function classLater(): any {
  const w = new WorldV2("resume/class-later", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  w.post(P1, [w.claim(SEAT.hidden, A.addr, W.issuer).entry], undefined, 1n);
  w.purchase([SEAT.seat], B.addr, 2n);
  w.post(P1, [], undefined, 3n);
  w.terms(w.termsV2({}, { 2: { payMode: 3 } }));
  w.post(P1, [w.claim(SEAT.hidden + 1, B.addr, W.issuer).entry], undefined, 4n);
  w.purchase([SEAT.seat2], C.addr, 5n);
  w.post(P1, [], undefined, 6n);
  return readInputV2ToJson(w.input());
}

/**
 * A second version (from batch 2, block 3) with an empty claim key, valid because no class of it is sold by a hidden
 * claim or a seat book (each class is unsupported from it). An empty claim key is not an unknown one: the read goes on.
 */
function emptyKeyLater(): any {
  const w = new WorldV2("resume/empty-claim-key", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  w.post(P1, [w.claim(SEAT.hidden, A.addr, W.issuer).entry], undefined, 1n);
  w.purchase([SEAT.seat], B.addr, 2n);
  w.post(P1, [], undefined, 3n);
  const none = { payMode: 3 };
  w.terms(w.termsV2({ claimKey: new Uint8Array(0) }, { 1: none, 2: none, 3: none, 4: none, 5: none }));
  w.post(P1, [], undefined, 4n);
  w.purchase([SEAT.seat2], C.addr, 5n);
  w.post(P1, [], undefined, 6n);
  return readInputV2ToJson(w.input());
}

/** A version this reader cannot read registered at the stream's count: a pending stop the checkpoint holds. */
function pendingStop(): any {
  const w = new WorldV2("resume/pending-stop", { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  const h = w.claim(SEAT.hidden, A.addr, W.issuer);
  w.post(P1, [h.entry], undefined, 1n);
  w.purchase([SEAT.seat], B.addr, 2n);
  w.post(P1, [], undefined, 3n);
  w.terms(w.termsV2({ claimKey: UNSUPPORTED_KEY }));
  w.purchase([SEAT.seat2], C.addr, 4n);
  w.post(P1, [], undefined, 5n);
  return readInputV2ToJson(w.input());
}

// ------------------------------------------------------------------ resumed

export interface ResumeCase {
  name: string;
  about: string;
  /**
   * The state, the resumed read's input, and the whole input whose full read it must equal; whole is null when the
   * input leaves keys' batches out (a resumed read needs less than a full read, and later), and then `expect` says
   * what must hold of the result (JSON): null when it does, else what does not.
   */
  build: () => { state: any; input: any; whole: any | null };
  expect?: (result: any, state: any) => string | null;
}

const at = (whole: any, X: bigint, late = false) => {
  const state = checkpointAt(whole, X, late);
  return { state, input: restAfter(whole, state), whole };
};

export const resumeCases: ResumeCase[] = [
  {
    name: "resume/seated-allowance",
    about: "seated life cut at block 4: B has used 1 of its allowance on seat 1; it goes on counting, so the move in batch 4 is not read",
    build: () => at(seatedLife().j, 4n),
  },
  {
    name: "resume/seated-registry-at-count",
    about: "seated life cut at block 7: the second version and key start at the state's count and are held; sale 2 is held",
    build: () => at(seatedLife().j, 7n),
  },
  {
    name: "resume/seated-registry-after",
    about: "seated life cut at block 7, the second version and key registered after it (fromBatch = its count, not held)",
    build: () => at(seatedLife().j, 7n, true),
  },
  {
    name: "resume/seated-from-start-block",
    about: "seated life cut at block 1 (one batch, no sale yet): every sale is new",
    build: () => at(seatedLife().j, 1n),
  },
  {
    name: "resume/seated-nothing-new",
    about: "a resumed read at the checkpoint's own block with nothing new gives the checkpoint back",
    build: () => {
      const cut = cutAt(seatedLife().j, 5n)!;
      return at(cut, 5n);
    },
  },
  {
    name: "resume/seated-cancel-after",
    about: "a cancel from the state's count is news, not a contradiction",
    build: () => {
      const r = at(seatedLife().j, 7n);
      const whole = copy(r.whole);
      whole.event.cancelled = true;
      whole.event.cancelledFromBatch = 5;
      return { state: r.state, input: restAfter(whole, r.state), whole };
    },
  },
  {
    name: "resume/seated-missing-after",
    about: "a batch after the checkpoint is missing: the resumed read stops there as the full read does, and leaves no checkpoint",
    build: () => {
      const r = at(seatedLife().j, 4n);
      const whole = copy(r.whole);
      whole.batches[4].payload = null;
      return { state: r.state, input: restAfter(whole, r.state), whole };
    },
  },
  {
    name: "resume/chain",
    about: "a checkpoint written by a resumed read (block 3 to block 7), resumed to the end",
    build: () => {
      const { j } = seatedLife();
      const first = checkpointAt(j, 3n);
      const mid = readEventV2FromJson(restAfter(cutAt(j, 7n)!, first), first);
      if (mid.resume === null) throw new Error("no checkpoint from the resumed read");
      const state = readerStateV2ToJson(mid.resume);
      return { state, input: restAfter(j, state), whole: j };
    },
  },
  {
    name: "resume/owners-no-book",
    about: "hidden claims only, no seat book (book none): cut after A's move to B, B's own batch read after it",
    build: () => at(ownersChain().j, 3n),
  },
  {
    name: "resume/pending-stop",
    about: "a version this reader cannot read starts at the state's count: held, and the resumed read stops at it as the full read does",
    build: () => at(pendingStop(), 3n),
  },
  {
    name: "resume/listed-key-uncovered",
    about:
      "the owners' chain cut at block 3, given the account key's batches only: the listed poster is needed from the state's count on, never from where its version lists it, and the read leaves no checkpoint",
    build: () => {
      const { j } = ownersChain();
      const state = checkpointAt(j, 3n);
      const input = restAfter(j, state);
      const given = [hex(W.issuer.addr)];
      input.covered = given;
      input.batches = input.batches.filter((b: any) => given.includes(b.poster));
      return { state, input, whole: null };
    },
    expect: (r, state) =>
      r.uncoveredFrom === state.count && r.needPosters.includes(hex(W.poster1.addr)) && r.resume === null
        ? null
        : `uncoveredFrom ${r.uncoveredFrom} (state count ${state.count}), needPosters ${r.needPosters}, resume ${r.resume === null ? "null" : "set"}`,
  },
  {
    name: "resume/class-unsupported-at-count",
    about: "a class this reader cannot read from the state's count: held in the version list, not among its unsupported classes (from < count only)",
    build: () => at(classLater(), 3n),
  },
  {
    name: "resume/class-unsupported-after",
    about: "the same class, registered after the state: this reader's unsupported classes from its count on do not stop the resume",
    build: () => at(classLater(), 3n, true),
  },
  {
    name: "resume/class-unsupported-at-end",
    about: "read to the block where a class this reader cannot read starts at the count: the checkpoint it leaves lists it not (from < count only)",
    build: () => at(cutAt(classLater(), 3n)!, 2n),
    expect: (r) =>
      r.resume !== null && r.resume.count === 2 && r.resume.versions.length === 2 && r.resume.versions[1].fromBatch === 2 && r.resume.unsupportedClasses.length === 0
        ? null
        : `resume ${JSON.stringify(r.resume && { count: r.resume.count, versions: r.resume.versions.length, classes: r.resume.unsupportedClasses })}`,
  },
  {
    name: "resume/empty-claim-key-held",
    about: "a held version below the state's count, valid, with an empty claim key: no other claim key, so the read resumes",
    build: () => {
      const r = at(emptyKeyLater(), 4n);
      if (r.state.versions[1]?.verdict !== "valid" || r.state.versions[1].fromBatch >= r.state.count) throw new Error("the premise: version 1 held as valid below count");
      return r;
    },
  },
  {
    name: "resume/covered-held-void",
    about: "a covered list naming every key, and a void ticket held: only owned tickets' owners are needed, so nothing is",
    build: () => {
      const { j } = seatedLife();
      const covered = [W.issuer, W.issuer2, P1, A, B, C].map((k) => hex(k.addr)).sort();
      const { state, input } = at(j, 8n);
      if (ticket(state, SEAT.hidden4).state.status !== "void") throw new Error("the premise: slot 12 is void at block 8");
      return { state, input: { ...input, covered }, whole: { ...copy(j), covered } };
    },
    expect: (r) => (r.needPosters.length === 0 && r.uncoveredFrom === null && r.resume !== null ? null : `needPosters ${r.needPosters}`),
  },
  {
    name: "resume/covered-held-owner-only",
    about: "the owners' chain cut at block 2, every key covered but B, the held owner: B is needed from the state's count",
    build: () => {
      const { j } = ownersChain();
      const state = checkpointAt(j, 2n);
      const input = restAfter(j, state);
      const given = [W.issuer, P1, A, C].map((k) => hex(k.addr)).sort();
      input.covered = given;
      input.batches = input.batches.filter((b: any) => given.includes(b.poster));
      return { state, input, whole: null };
    },
    expect: (r, state) =>
      r.uncoveredFrom === state.count && r.needPosters.length === 1 && r.needPosters[0] === hex(B.addr) && r.resume === null
        ? null
        : `uncoveredFrom ${r.uncoveredFrom} (state count ${state.count}), needPosters ${r.needPosters}`,
  },
  {
    name: "resume/covered-sale-first",
    about: "a sale after the checkpoint and before any new batch, its buyer the only key not covered: needed from the state's count",
    build: () => {
      const w = new WorldV2("resume/sale-first", { classes: SEAT_CLASSES, seatBook: W.book.addr });
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 1n);
      w.purchase([SEAT.seat], C.addr, 2n);
      w.post(P1, [], undefined, 3n);
      const j = readInputV2ToJson(w.input());
      const state = checkpointAt(j, 1n);
      const input = restAfter(j, state);
      input.covered = [W.issuer, P1].map((k) => hex(k.addr)).sort();
      return { state, input, whole: null };
    },
    expect: (r, state) =>
      r.uncoveredFrom === state.count && r.needPosters.length === 1 && r.needPosters[0] === hex(C.addr) && r.sales.length === 1
        ? null
        : `uncoveredFrom ${r.uncoveredFrom} (state count ${state.count}), needPosters ${r.needPosters}`,
  },
  {
    name: "resume/invalid-version-held",
    about:
      "a version the state holds as invalid is the last in force for a sale after the checkpoint: the sale is judged under the valid version before it (a ticket), as the full read judges it",
    build: () => {
      const w = new WorldV2("resume/invalid-version-held", { classes: SEAT_CLASSES, seatBook: W.book.addr });
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 1n);
      w.purchase([SEAT.seat], B.addr, 2n);
      // Invalid: a poster listed twice. Its first batch is in block 3.
      w.terms(w.termsV2({ posters: [{ kind: 0, key: P1.addr }, { kind: 0, key: P1.addr }] }));
      w.post(P1, [], undefined, 3n);
      w.purchase([SEAT.seat2], C.addr, 4n);
      return at(readInputV2ToJson(w.input()), 3n);
    },
    expect: (r, state) =>
      state.versions[1]?.verdict === "invalid" && r.sales.length === 2 && r.sales[1].verdict === "ticket" && r.tickets.length === 2
        ? null
        : `held ${state.versions[1]?.verdict}, sales ${JSON.stringify(r.sales)}`,
  },
  {
    name: "resume/blocks-at-the-top",
    about:
      "a checkpoint at block 2^64 - 1, the largest block number (a version's block 2^64 - 3, a sale's 2^64 - 2), resumed at that block with nothing new: read, and given back",
    build: () => {
      const top = (1n << 64n) - 1n;
      const w = new WorldV2("resume/blocks-at-the-top", { classes: SEAT_CLASSES, seatBook: W.book.addr });
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, top - 2n);
      const b = w.purchase([SEAT.seat], A.addr, top - 1n);
      w.post(P1, [w.move(b.ticket(SEAT.seat), { n: 0, v: 0 }, B.addr, A)], undefined, top);
      return at(readInputV2ToJson(w.input()), top);
    },
    expect: (r, state) =>
      state.atBlock === ((1n << 64n) - 1n).toString() && JSON.stringify(r.resume) === JSON.stringify(state) ? null : `state atBlock ${state.atBlock}, given back ${JSON.stringify(r.resume) === JSON.stringify(state)}`,
  },
  {
    name: "resume/chain-id-at-the-top",
    about: "the seated life's state at its end, its chainId and the input's 2^256 - 1, the largest: resumed with nothing new, it is read and given back",
    build: () => {
      const { state, input } = at(seatedLife().j, 9n);
      state.chainId = ((1n << 256n) - 1n).toString();
      input.event.chainId = state.chainId;
      return { state, input, whole: null };
    },
    expect: (r, state) =>
      state.chainId === ((1n << 256n) - 1n).toString() && r.applied.length === 0 && JSON.stringify(r.resume) === JSON.stringify(state)
        ? null
        : `applied ${r.applied.length}, given back ${JSON.stringify(r.resume) === JSON.stringify(state)}`,
  },
];

// ------------------------------------------------------------------ refused

export type ResumeOutcome = "contradiction" | "not-resumable" | "refused";
export interface ResumeRefusal {
  name: string;
  about: string;
  outcome: ResumeOutcome;
  /** The TypeScript reader's message (tests only; not part of the rule). */
  message?: RegExp;
  build: () => { state: any; input: any };
}

const NEVER = /a state this rule never writes/;
const OTHER_SECRET = () => hex(testBytes32("resume/another-claim-secret"));
/** Bases built once (a world and a read each), handed out as copies. */
const bases = new Map<string, { state: any; input: any }>();
function base(key: string, make: () => { state: any; input: any }): { state: any; input: any } {
  if (!bases.has(key)) bases.set(key, make());
  return copy(bases.get(key));
}
/** A base (state at a block of the seated life, the rest after it) with one edit to the state or the input. */
function seated(X: bigint, late: boolean, edit: (state: any, input: any) => void): () => { state: any; input: any } {
  return () => {
    const { state, input } = base(`seated/${X}/${late}`, () => {
      const { j } = seatedLife();
      const s = checkpointAt(j, X, late);
      return { state: s, input: restAfter(j, s) };
    });
    edit(state, input);
    return { state, input };
  };
}
/** The base for a read at the checkpoint's own block with nothing new. */
function sameBlock(edit: (state: any, input: any) => void): () => { state: any; input: any } {
  return () => {
    const { state, input } = base("same-block", () => {
      const cut = cutAt(seatedLife().j, 4n)!;
      const s = checkpointAt(cut, 4n);
      return { state: s, input: restAfter(cut, s) };
    });
    edit(state, input);
    return { state, input };
  };
}
const ticket = (s: any, slot: number) => s.tickets.find((t: any) => t.slot === slot);
const contradiction = (name: string, about: string, message: RegExp, build: () => { state: any; input: any }): ResumeRefusal => ({
  name: `resume-refuse/${name}`,
  about,
  outcome: "contradiction",
  message,
  build,
});
const escaped = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** `reason`: the whole of what the TypeScript reader names after "never writes: ". */
const never = (name: string, about: string, reason: string, edit: (s: any) => void, X = 4n): ResumeRefusal => ({
  name: `resume-refuse/state-${name}`,
  about: `a state no reader writes: ${about}`,
  outcome: "contradiction",
  message: new RegExp(`${NEVER.source}: ${escaped(reason)}$`),
  build: seated(X, false, (s) => edit(s)),
});
const mirrored = (name: string, about: string, reason: string, X: bigint, edit: (s: any, x: any) => void): ResumeRefusal => ({
  name: `resume-refuse/state-${name}-alone`,
  about: `a state no reader writes: ${about}`,
  outcome: "contradiction",
  message: new RegExp(`${NEVER.source}: ${escaped(reason)}$`),
  build: seated(X, false, edit),
});

export const resumeRefusals: ResumeRefusal[] = [
  // The input itself.
  {
    name: "resume-refuse/input-batch-before-checkpoint",
    about: "a batch with an index below the state's count",
    outcome: "refused",
    message: /before the checkpoint/,
    build: seated(4n, false, (s, x) => x.batches.unshift({ ...copy(x.batches[0]), index: 2, blockNumber: "4" })),
  },
  {
    name: "resume-refuse/input-sales-from-zero",
    about: "sales from index 0 again: a resumed read takes them from the state's sale count",
    outcome: "refused",
    message: /every sale from index 2/,
    build: seated(4n, false, (s, x) => x.seats.sales.forEach((sale: any, k: number) => (sale.index = k))),
  },
  {
    name: "resume-refuse/book-other-sale-index",
    about: "another book's sales numbered from the state's sale count: a book's sales are its own, from index 0",
    outcome: "refused",
    message: /every sale from index 0/,
    build: seated(4n, false, (s, x) => (x.seats.book = hex(W.book2.addr))),
  },
  {
    name: "resume-refuse/input-gap",
    about: "covered = none and a batch after the state's count left out",
    outcome: "refused",
    message: /every batch/,
    build: seated(4n, false, (s, x) => x.batches.splice(1, 1)),
  },
  // Hints given, each well formed, so that a reader without the clause reads the input (and its result differs from
  // a full read with the same hints: the state holds claims a read with hints never tries).
  {
    name: "resume-refuse/input-hints",
    about: "hints given: one well-formed tag that is no claim; a resumed read takes none",
    outcome: "refused",
    message: /^a resumed read takes no hints$/,
    build: seated(4n, false, (s, x) => (x.hints = [hex(testBytes32("resume/hint"))])),
  },
  {
    name: "resume-refuse/input-hints-empty",
    about: "hints given as an empty set: given all the same (an empty set is not none)",
    outcome: "refused",
    message: /^a resumed read takes no hints$/,
    build: seated(4n, false, (s, x) => (x.hints = [])),
  },
  // Contradictions: another event, another claim key, an earlier point.
  contradiction("chain-id", "the state is of another chain", /another event/, seated(4n, false, (s) => (s.chainId = "1"))),
  contradiction("pool", "the state is of another pool", /another event/, seated(4n, false, (s) => (s.pool = hex(testBytes32("resume/pool").slice(12))))),
  contradiction("event-key", "the state is of another event key", /another event/, seated(4n, false, (s) => (s.eventKey = hex(testBytes32("resume/event"))))),
  contradiction("n", "the state is of another N", /another event/, seated(4n, false, (s) => (s.N = s.N + 1))),
  contradiction("root", "the state is of another class root", /another event/, seated(4n, false, (s) => (s.root = hex(testBytes32("resume/root"))))),
  contradiction("claim-key", "the claim secret's public key is not the state's", /another claim key/, seated(4n, false, (s, x) => (x.claimSecret = OTHER_SECRET()))),
  contradiction("fewer-batches", "count below the state's", /fewer batches/, sameBlock((s, x) => (x.count = s.count - 1))),
  contradiction("earlier-block", "atBlock below the state's", /earlier block/, sameBlock((s, x) => (x.atBlock = "3"))),
  // At the state's own block, one batch more and none of it given (a covered list, so none need be): every other clause
  // holds, so a reader without this one reads it.
  contradiction(
    "same-block-more-batches",
    "atBlock equal to the state's and count one above its: a block has one count",
    /^checkpoint does not match: the stream holds more batches than it at its own block$/,
    sameBlock((s, x) => {
      x.count = s.count + 1;
      x.covered = [];
      x.batches = [];
    }),
  ),
  // Contradictions: the registry.
  contradiction("version-gone", "a version the state holds is not in the input", /version it holds is gone/, seated(7n, false, (s, x) => {
    x.event.versions = [x.event.versions[0]];
    x.seats.versionBlocks = [x.seats.versionBlocks[0]];
  })),
  contradiction("version-terms", "a held version with other terms", /version 1 differs/, seated(7n, false, (s, x) => (x.event.versions[1].terms = x.event.versions[0].terms))),
  contradiction("version-time", "a held version with another time", /version 1 differs/, seated(7n, false, (s, x) => (x.event.versions[1].time = String(BigInt(x.event.versions[1].time) + 1n)))),
  contradiction("version-from", "a held version with another fromBatch", /version 0 differs/, seated(7n, false, (s, x) => (x.event.versions[0].fromBatch = 1))),
  contradiction("version-inserted", "a version from below the state's count inserted among the held ones", /version 1 differs/, seated(7n, false, (s, x) => {
    x.event.versions.splice(1, 0, { ...x.event.versions[0], fromBatch: 4 });
    x.seats.versionBlocks.splice(1, 0, "6");
  })),
  contradiction("version-new-before-count", "a version the state does not hold, from below its count", /not in it, yet starts before its count/, seated(7n, true, (s, x) => {
    x.event.versions[1].fromBatch = 4;
    x.seats.versionBlocks[1] = "6";
  })),
  contradiction("key-gone", "a key the state holds is not in the input", /account key it holds is gone/, seated(7n, false, (s, x) => (x.event.keys = [x.event.keys[0]]))),
  contradiction("key-differs", "a held key that is another key", /account key 1 differs/, seated(7n, false, (s, x) => (x.event.keys[1].key = hex(W.stranger.addr)))),
  contradiction("key-moved", "a held key, the same key from another batch", /account key 0 differs/, seated(7n, false, (s, x) => (x.event.keys[0].fromBatch = 1))),
  contradiction("key-inserted", "a key from below the state's count inserted among the held ones", /account key 1 differs/, seated(7n, false, (s, x) => x.event.keys.splice(1, 0, { key: hex(W.stranger.addr), fromBatch: 4 }))),
  contradiction("key-new-before-count", "a key the state does not hold, from below its count", /account key 1 is not in it/, seated(7n, true, (s, x) => (x.event.keys[1].fromBatch = 4))),
  contradiction("cancel-before-count", "cancelled from below the state's count, the state not cancelled", /cancel/, seated(7n, false, (s, x) => ((x.event.cancelled = true), (x.event.cancelledFromBatch = 4)))),
  contradiction("cancel-undone", "the state cancelled, the input not", /cancel/, seated(7n, false, (s) => ((s.cancelled = true), (s.cancelledFromBatch = 5)))),
  contradiction(
    "cancel-undone-same-batch",
    "the state cancelled, the input not, with the same cancelledFromBatch",
    /cancel/,
    seated(7n, false, (s, x) => ((s.cancelled = true), (s.cancelledFromBatch = 5), (x.event.cancelledFromBatch = 5))),
  ),
  contradiction("cancel-moved", "the state cancelled from another batch", /cancel/, seated(7n, false, (s, x) => {
    s.cancelled = true;
    s.cancelledFromBatch = 5;
    x.event.cancelled = true;
    x.event.cancelledFromBatch = 6;
  })),
  // Contradictions: blocks and sales.
  contradiction("batch-block", "a batch after the state's count in a block at or before its atBlock", /batch 3 is in a block it was read at or before/, seated(4n, false, (s, x) => (x.batches[0].blockNumber = "4"))),
  contradiction("version-block-differs", "a version's block the state holds, given otherwise", /version 0's block differs/, seated(4n, false, (s, x) => (x.seats.versionBlocks[0] = "0"))),
  contradiction("version-block-new", "a version from the state's count whose first batch is in a block at or before its atBlock", /version 1's first batch is in a block it was read at or before/, seated(7n, true, (s, x) => {
    x.batches = [];
    x.covered = [];
    x.seats.versionBlocks[1] = "7";
  })),
  contradiction("sale-block", "a sale after the state's in a block at or before its atBlock", /sale of seat 14 is in a block it was read at or before/, seated(4n, false, (s, x) => (x.seats.sales[0].block = "4"))),
  contradiction("seat-sold-again", "a seat the state has a sale of, sold again", /seat 0 is sold again/, seated(4n, false, (s, x) => (x.seats.sales[0].slot = SEAT.seat))),
  contradiction("before-not-resumable", "both a contradiction and not resumable: the contradiction", /another claim key/, seated(4n, false, (s, x) => {
    s.versions[0].verdict = "invalid";
    x.claimSecret = OTHER_SECRET();
  })),
  // Pins agree, both read the version as valid, and its terms name another claim key: a read with the state's claim
  // key stops at that version, so none leaves this state. Only the terms show it.
  contradiction("version-claim-key", "a held version below the state's count, valid on both, naming another claim key", /version 1, held as read, names another claim key/, () => {
    const { w, j } = seatedLife();
    const state = checkpointAt(j, 9n);
    const input = restAfter(j, state);
    const other = concat(new Uint8Array([CLAIM_KEY_X25519]), x25519.getPublicKey(testBytes32("resume/another-claim-secret")));
    input.event.versions[1].terms = hex(encodeTermsV2(w.termsV2({ transferCutoff: CUTOFF + DAY, claimKey: other })));
    state.versions[1].pin = hex(versionPin(readInputV2FromJson(input).event.versions[1]!));
    return { state, input };
  }),
  // Held as invalid, valid here, naming another claim key: the verdicts differ (not resumable), the claim key no matter.
  {
    name: "resume-refuse/version-claim-key-held-invalid",
    about: "a held version the state read as invalid, valid here and naming another claim key: not resumable, never a contradiction",
    outcome: "not-resumable",
    build: () => {
      const { w, j } = seatedLife();
      const state = checkpointAt(j, 9n);
      const input = restAfter(j, state);
      const other = concat(new Uint8Array([CLAIM_KEY_X25519]), x25519.getPublicKey(testBytes32("resume/another-claim-secret")));
      input.event.versions[1].terms = hex(encodeTermsV2(w.termsV2({ transferCutoff: CUTOFF + DAY, claimKey: other })));
      state.versions[1].pin = hex(versionPin(readInputV2FromJson(input).event.versions[1]!));
      state.versions[1].verdict = "invalid";
      return { state, input };
    },
  },
  // A block the JSON cannot carry as a whole number: the state's first check, as any field of the wrong kind.
  contradiction("state-at-block-number", "the state's atBlock written as a JSON number, not a decimal string", /a state this rule never writes: atBlock/, seated(4n, false, (s) => (s.atBlock = Number(s.atBlock)))),
  // Check 1 before check 2 also when each JSON is malformed: a reader that took the input's JSON first would refuse.
  contradiction(
    "state-before-input-form",
    "the state's atBlock and the input's both written as JSON numbers: the state is checked first",
    /a state this rule never writes: atBlock is not a decimal string: 4$/,
    seated(4n, false, (s, x) => {
      s.atBlock = Number(s.atBlock);
      x.atBlock = Number(x.atBlock);
    }),
  ),
  // The same with a held verdict this reader does not give (unsupported here): not resumable, the claim key unread.
  {
    name: "resume-refuse/version-claim-key-unsupported",
    about: "a held version naming a claim key of a type this reader does not read: its verdict differs, not resumable",
    outcome: "not-resumable",
    build: () => {
      const { w, j } = seatedLife();
      const state = checkpointAt(j, 9n);
      const input = restAfter(j, state);
      input.event.versions[1].terms = hex(encodeTermsV2(w.termsV2({ transferCutoff: CUTOFF + DAY, claimKey: UNSUPPORTED_KEY })));
      state.versions[1].pin = hex(versionPin(readInputV2FromJson(input).event.versions[1]!));
      return { state, input };
    },
  },
  // Not resumable.
  { name: "resume-refuse/verdict-differs", about: "a held version's verdict differs from this reader's", outcome: "not-resumable", build: seated(4n, false, (s) => (s.versions[0].verdict = "invalid")) },
  { name: "resume-refuse/unsupported-classes-differ", about: "the state's unsupported classes differ from this reader's", outcome: "not-resumable", build: seated(4n, false, (s) => (s.unsupportedClasses = [{ id: 9, from: 0 }])) },
  { name: "resume-refuse/book-gone", about: "the state read a book's sales, this read is given none", outcome: "not-resumable", build: seated(4n, false, (s, x) => (x.seats = null)) },
  {
    name: "resume-refuse/book-other",
    about: "the sales now come from another book (its own, from index 0)",
    outcome: "not-resumable",
    build: seated(4n, false, (s, x) => ((x.seats.book = hex(W.book2.addr)), (x.seats.sales[0].index = 0))),
  },
  {
    name: "resume-refuse/book-other-old-sales",
    about: "another book, whose sales include a block at or before the state's and a seat the state has a sale of: not resumable, never a contradiction (the state says nothing of that book)",
    outcome: "not-resumable",
    build: seated(4n, false, (s, x) => {
      x.seats.book = hex(W.book2.addr);
      x.seats.sales[0].index = 0;
      x.seats.sales[0].block = "4";
      x.seats.sales[0].slot = SEAT.seat;
    }),
  },
  {
    name: "resume-refuse/book-none-to-some",
    about: "the state read no book; now a version sells through one and its sales (also ones before the state's block) are given",
    outcome: "not-resumable",
    build: () => {
      const { without, withSales } = bookLater();
      const state = checkpointAt(without, 2n, true);
      return { state, input: restAfter(withSales, state) };
    },
  },
  {
    name: "resume-refuse/book-some-to-none",
    about: "the state read a book's sales; the input gives none",
    outcome: "not-resumable",
    build: () => {
      const { without, withSales } = bookLater();
      const state = checkpointAt(withSales, 2n, true);
      return { state, input: restAfter(without, state) };
    },
  },
  // A state no reader writes. Each names the TypeScript reader's reason: another check catching the same state would
  // hide a check that is gone.
  // The JSON form has no sign, so it refuses -1 first; the reader's own check is test/resume-v2.test.ts's.
  never("chain-id-negative", "chainId -1", 'chainId is not a decimal string: "-1"', (s) => (s.chainId = "-1")),
  never("pool-length", "pool of 19 bytes", "a binding field of the wrong size", (s) => (s.pool = s.pool.slice(0, -2))),
  never("claim-key-length", "claimKey of 31 bytes", "a binding field of the wrong size", (s) => (s.claimKey = s.claimKey.slice(0, -2))),
  never("n-negative", "N -1", "N, count or atBlock", (s) => (s.N = -1)),
  never("n-fraction", "N 1.5", "N, count or atBlock", (s) => (s.N = 1.5)),
  never("count-negative", "count -1", "N, count or atBlock", (s) => (s.count = -1)),
  never("at-block-negative", "atBlock -1", 'atBlock is not a decimal string: "-1"', (s) => (s.atBlock = "-1")),
  never("book-length", "book of 19 bytes", "the seat book", (s) => (s.book = s.book.slice(0, -2))),
  never("no-version", "no version", "no version", (s) => (s.versions = [])),
  never("verdict-missing", "no verdict for a version below its count", "version 0's verdict", (s) => (s.versions[0].verdict = null)),
  never(
    "verdict-unsupported",
    "verdict unsupported below its count (that read would have stopped)",
    "version 0's verdict",
    (s) => (s.versions[0].verdict = "unsupported"),
  ),
  never("verdict-at-count", "a verdict for a version at its count", "version 1's verdict", (s) => (s.versions[1].verdict = "valid"), 7n),
  never("block-at-count", "a block for a version at its count", "version 1's block", (s) => (s.versions[1].block = "8"), 7n),
  never("block-missing", "no block for a version below its count, with a book", "version 0's block", (s) => (s.versions[0].block = null)),
  never("block-after", "a version's block after its atBlock", "version 0's block", (s) => (s.versions[0].block = "5")),
  never(
    "first-version-after-count",
    "the first version starts after its count (not judged, no block: as one at its count would be)",
    "a count below the event's first batch",
    (s) => Object.assign(s.versions[0], { fromBatch: 4, verdict: null, block: null }),
  ),
  never("versions-out-of-order", "versions from batch 2 then 0", "version 1", (s) => (s.versions = [{ ...s.versions[0], fromBatch: 2 }, s.versions[0]])),
  never("keys-out-of-order", "keys from batch 1 then 0", "account key 1", (s) => (s.keys = [{ ...s.keys[0], fromBatch: 1 }, { ...s.keys[0], fromBatch: 0 }])),
  never("cancelled-not-boolean", "cancelled not true or false", "the cancel", (s) => (s.cancelled = "yes")),
  never("cancelled-from-negative", "cancelledFromBatch -1", "the cancel", (s) => (s.cancelledFromBatch = -1)),
  never("unsupported-class-at-count", "an unsupported class from its count", "an unsupported class", (s) => (s.unsupportedClasses = [{ id: 2, from: 3 }])),
  never(
    "unsupported-class-twice",
    "an unsupported class listed twice",
    "an unsupported class",
    (s) => (s.unsupportedClasses = [
      { id: 2, from: 0 },
      { id: 2, from: 0 },
    ]),
  ),
  never("sale-not-read", "a sale with verdict not-read", "the verdict of the sale of seat 1", (s) => (s.sales[1].verdict = "not-read")),
  never("sale-verdict-unknown", "a sale with a verdict that is no verdict", "the verdict of the sale of seat 1", (s) => (s.sales[1].verdict = "maybe")),
  never("sale-seat-twice", "two sales of one seat", "a sale", (s) => (s.sales[1].slot = s.sales[0].slot)),
  never("sale-after", "a sale after its atBlock", "a sale", (s) => (s.sales[1].block = "5")),
  never("sales-out-of-order", "sales in a descending block order", "a sale", (s) => (s.sales[0].block = "3")),
  never("sales-no-book", "sales with no book", "sales with no seat book", (s) => ((s.book = null), s.versions.forEach((v: any) => (v.block = null)))),
  never("tickets-out-of-order", "tickets not in slot order", "ticket slots: not ascending, or outside the event", (s) => s.tickets.reverse()),
  never("ticket-outside", "a ticket slot >= N", "ticket slots: not ascending, or outside the event", (s) => (s.tickets[s.tickets.length - 1].slot = s.N)),
  never("ticket-ref-zero", "a ticket with a zero ref", "ticket 12", (s) => (ticket(s, SEAT.hidden4).ref = hex(new Uint8Array(32)))),
  never("hidden-claim-batch", "a hidden claim from a batch at its count", "ticket 12's claim batch", (s) => (ticket(s, SEAT.hidden4).claimBatch = 3)),
  never("hidden-claim-place", "a hidden claim at place 25", "ticket 12's claim place", (s) => (ticket(s, SEAT.hidden4).claimPlace = 25)),
  never(
    "hidden-claim-of-sold-seat",
    "a hidden claim of a seat whose sale made a ticket",
    "ticket 0: a sale made it, yet it is a hidden claim",
    (s) => Object.assign(ticket(s, SEAT.seat), { saleBlock: null, claimBatch: 0, claimPlace: 1 }),
  ),
  never("hidden-claim-sold", "a hidden claim with a sale block and no sale", "ticket 12: not the ticket of its sale", (s) => (ticket(s, SEAT.hidden4).saleBlock = "2")),
  never("sold-claim-batch", "a sale's ticket with a claim batch", "ticket 0: not the ticket of its sale", (s) => (ticket(s, SEAT.seat).claimBatch = 0)),
  never("sold-other-block", "a sale's ticket with another block than its sale's", "ticket 0: not the ticket of its sale", (s) => (ticket(s, SEAT.seat).saleBlock = "1")),
  never(
    "sale-ticket-missing",
    "a ticket verdict with no ticket",
    "the ticket of the sale of seat 0",
    (s) => (s.tickets = s.tickets.filter((t: any) => t.slot !== SEAT.seat)),
  ),
  never("owned-zero", "an owned ticket with owner zero", "ticket 0's state", (s) => (ticket(s, SEAT.seat).state.owner = hex(new Uint8Array(20)))),
  never("void-owned", "a void ticket with an owner", "ticket 0's state", (s) => (ticket(s, SEAT.seat).state.status = "void")),
  never("void-moved", "a void ticket with v 1", "ticket 12's state", (s) => (ticket(s, SEAT.hidden4).state.v = 1), 9n),
  never("void-flags", "a void ticket with flags 1", "ticket 12's state", (s) => (ticket(s, SEAT.hidden4).state.flags = 1), 9n),
  never("unclaimed", "a held ticket that is unclaimed (owner zero, v 0, flags 0)", "ticket 12's state", (s) => (ticket(s, SEAT.hidden4).state.status = "unclaimed"), 9n),
  never("returned-owner", "a returned ticket whose owner is not RETURN", "ticket 0's state", (s) => (ticket(s, SEAT.seat).state.status = "returned")),
  never("status-unknown", "a ticket status that is no status", "ticket 0's state", (s) => (ticket(s, SEAT.seat).state.status = "lost")),
  never("flags-wide", "flags 256", "ticket 0's state", (s) => (ticket(s, SEAT.seat).state.flags = 256)),
  never("flags-reserved", "an owned ticket with a reserved flag", "ticket 0's state", (s) => (ticket(s, SEAT.seat).state.flags = 2)),
  never("last-touch-at-count", "a last touch at its count", "ticket 0's last touch", (s) => (ticket(s, SEAT.seat).lastTouch = 3)),
  never("misses-over", "misses above the allowance", "ticket 1's allowance", (s) => (ticket(s, SEAT.seat2).misses = OWNER_ALLOWANCE + 1)),
  never("misses-negative", "misses -1", "ticket 1's allowance", (s) => (ticket(s, SEAT.seat2).misses = -1)),
  never("misses-not-owned", "misses on a void ticket", "ticket 12's allowance", (s) => (ticket(s, SEAT.hidden4).misses = 1), 9n),
  // One clause alone, the input mirroring the state where it must: without that clause the state would be read, or the
  // input refused, so a reader that lacks it gives another outcome (a reader checked by outcome only, too).
  mirrored("versions-out-of-order", "versions from batch 5 then 3, the input the same", "version 2", 9n, (s, x) => {
    s.versions.push({ ...copy(s.versions[1]), fromBatch: 3 });
    x.event.versions.push({ ...copy(x.event.versions[1]), fromBatch: 3 });
    x.seats.versionBlocks.push(x.seats.versionBlocks[1]);
  }),
  mirrored("first-version-after-count", "the first version from batch 4 at count 3, no hidden claim, the input the same", "a count below the event's first batch", 4n, (s, x) => {
    x.event.versions[0].fromBatch = 4;
    x.seats.versionBlocks[0] = x.batches.find((b: any) => b.index === 4).blockNumber;
    Object.assign(s.versions[0], { fromBatch: 4, verdict: null, block: null, pin: hex(versionPin(readInputV2FromJson(x).event.versions[0]!)) });
    s.tickets = s.tickets.filter((t: any) => t.saleBlock !== null);
  }),
  mirrored("keys-out-of-order", "keys from batch 1 then 0, the input the same", "account key 1", 4n, (s, x) => {
    s.keys = [{ ...s.keys[0], fromBatch: 1 }, { ...s.keys[0], fromBatch: 0 }];
    x.event.keys = [{ ...x.event.keys[0], fromBatch: 1 }, { ...x.event.keys[0], fromBatch: 0 }, ...x.event.keys.slice(1)];
  }),
  mirrored("cancelled-not-boolean", "cancelled not true or false, the input cancelled from the same batch", "the cancel", 4n, (s, x) => {
    s.cancelled = "yes";
    x.event.cancelled = true;
    x.event.cancelledFromBatch = s.cancelledFromBatch;
  }),
  mirrored("block-after", "a version's block after its atBlock, the input's the same", "version 0's block", 4n, (s, x) => {
    s.versions[0].block = "5";
    x.seats.versionBlocks[0] = "5";
  }),
  mirrored("block-below-earlier", "a version's block below the version's before it, the input's the same", "version 1's block", 9n, (s, x) => {
    s.versions[1].block = String(BigInt(s.versions[0].block) - 1n);
    x.seats.versionBlocks[1] = s.versions[1].block;
  }),
  mirrored("n-wide", "N 2^32, the input's the same", "N, count or atBlock", 4n, (s, x) => {
    s.N = 2 ** 32;
    x.event.N = 2 ** 32;
  }),
  // A state's batch numbers are batch numbers (6.2). 2^53 is the nearest value above the bound that this generator
  // writes exactly (2^53 + 1 is no double); a reader without the clause refuses the input instead.
  mirrored("count-too-wide", "count 2^53, the input as it was (its batches, from 3, are below that count)", "N, count or atBlock", 4n, (s) => {
    s.count = 2 ** 53;
  }),
  mirrored("version-from-too-wide", "a third version from batch 2^53, the input the same", "version 2", 9n, (s, x) => {
    x.event.versions.push({ ...copy(x.event.versions[1]), fromBatch: 2 ** 53 });
    x.seats.versionBlocks.push(null);
    s.versions.push({ pin: hex(versionPin(readInputV2FromJson(x).event.versions[2]!)), fromBatch: 2 ** 53, verdict: null, block: null });
  }),
  mirrored("key-from-too-wide", "a third key from batch 2^53, the input the same", "account key 2", 9n, (s, x) => {
    s.keys.push({ key: hex(W.stranger.addr), fromBatch: 2 ** 53 });
    x.event.keys.push({ key: hex(W.stranger.addr), fromBatch: 2 ** 53 });
  }),
  mirrored("cancelled-from-too-wide", "cancelledFromBatch 2^53, not cancelled, the input the same", "the cancel", 4n, (s, x) => {
    s.cancelledFromBatch = 2 ** 53;
    x.event.cancelledFromBatch = 2 ** 53;
  }),
  // A state's block numbers are block numbers (6.2); every other one is at or below its atBlock, so bounded with it.
  mirrored("at-block-too-wide", "atBlock 2^64, the input's the same", "N, count or atBlock", 4n, (s, x) => {
    s.atBlock = (1n << 64n).toString();
    x.atBlock = s.atBlock;
  }),
  // A state's decimal strings have the one form too (no sign, no leading zero, at most 78 digits). The input carries
  // the same chainId in that form, so a reader that read the state's would resume, or refuse the input (79 digits).
  mirrored("chain-id-minus-zero", 'chainId "-0", the input\'s "0"', 'chainId is not a decimal string: "-0"', 4n, (s, x) => {
    s.chainId = "-0";
    x.event.chainId = "0";
  }),
  mirrored("chain-id-leading-zeros", 'chainId "007", the input\'s "7"', 'chainId is not a decimal string: "007"', 4n, (s, x) => {
    s.chainId = "007";
    x.event.chainId = "7";
  }),
  mirrored("chain-id-79-digits", "chainId 10^78 (79 digits), the input's the same", `chainId is not a decimal string: "1${"0".repeat(78)}"`, 4n, (s, x) => {
    s.chainId = `1${"0".repeat(78)}`;
    x.event.chainId = s.chainId;
  }),
  // A state's chainId is bounded as an input's (below 2^256): a reader without the clause refuses the input instead.
  mirrored("chain-id-too-wide", "chainId 2^256, the input's the same", "chainId", 4n, (s, x) => {
    s.chainId = (1n << 256n).toString();
    x.event.chainId = s.chainId;
  }),
  mirrored("void-owned", "a void ticket (v 0, flags 0, no misses) with an owner", "ticket 12's state", 9n, (s) => (ticket(s, SEAT.hidden4).state.owner = hex(A.addr))),
  // The second and the fourth ticket, so that neither is the first and the two are not next to each other; at the
  // life's end, with nothing after the state, so a reader without the clause reads it without judging an entry.
  mirrored("secret-twice", "two tickets of one secret (seats 1 and 14), nothing to mirror", "ticket 14's secret, the secret of an earlier ticket", 9n, (s) => {
    if (s.tickets.map((t: any) => t.slot).join() !== [SEAT.seat, SEAT.seat2, SEAT.hidden4, SEAT.five].join()) throw new Error("the premise: four tickets");
    ticket(s, SEAT.five).secret = ticket(s, SEAT.seat2).secret;
  }),
  // Each on a sale with no ticket, added after the state's: no other clause is broken.
  ...(
    [
      ["sale-seat-twice", "two sales of one seat that made no ticket", "a sale", [{ block: "3" }, { block: "3" }]],
      ["sale-after", "a sale that made no ticket after its atBlock", "a sale", [{ block: "5" }]],
      ["sales-out-of-order", "a sale that made no ticket in an earlier block than the sale before it", "a sale", [{ block: "1" }]],
      ["sale-not-read", "a sale with verdict not-read, of a seat with no ticket", `the verdict of the sale of seat ${SEAT.noClass}`, [{ block: "3", verdict: "not-read" }]],
      ["sale-verdict-unknown", "a sale with a verdict that is no verdict, of a seat with no ticket", `the verdict of the sale of seat ${SEAT.noClass}`, [{ block: "3", verdict: "maybe" }]],
    ] as const
  ).map(([name, about, reason, added]) =>
    mirrored(name, about, reason, 4n, (s, x) => {
      for (const a of added) s.sales.push({ slot: SEAT.noClass, verdict: "no-class", ...a });
      x.seats.sales.forEach((sale: any, k: number) => (sale.index = s.sales.length + k));
    }),
  ),
];

// ------------------------------------------------------------------ the vector file's part

/** The outcome of resuming `state` with `input` on the TypeScript reader: accepted, or one of the three refusals. */
export function outcomeOf(input: any, state: any): ResumeOutcome | "accepted" {
  try {
    readEventV2FromJson(input, state);
    return "accepted";
  } catch (e) {
    return e instanceof CheckpointMismatch ? "contradiction" : e instanceof CheckpointNotResumable ? "not-resumable" : "refused";
  }
}

/**
 * reader-v2.json `resumed` and `resumeRefused`: each resumed case's output is the TypeScript reader's. A refusal's
 * batches go without their bytes: every refusal is decided before a batch is read, so its outcome is the same (it is
 * checked here on the input as written).
 */
export function resumeVectors(readResult: (input: any, state: any) => J): { resumed: J[]; resumeRefused: J[] } {
  const resumed = resumeCases.map((c) => {
    const { state, input } = c.build();
    return { name: c.name, about: c.about, state, input, output: readResult(input, state) };
  });
  const resumeRefused = resumeRefusals.map((c) => {
    const { state, input } = c.build();
    for (const b of input.batches) b.payload = null;
    const got = outcomeOf(input, state);
    if (got !== c.outcome) throw new Error(`resume refusal ${c.name}: ${got}, not ${c.outcome}, once its batches' bytes are left out`);
    return { name: c.name, about: c.about, outcome: c.outcome, state, input };
  });
  return { resumed, resumeRefused };
}
