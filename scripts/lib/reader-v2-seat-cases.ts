// Named cases for seat sales (spec section 6, "Seat sales, the full rule"): one case per verdict, the verdict ORDER,
// placement of a sale among the batches, which version is in force, start, a read that stops, a missing batch, a
// ticket's life after a sale, the key a sale needs, the book to read, and one refused input for every clause of the
// rule's "Refused" paragraph. Blocks are written out wherever they matter: batch k is at block k + 1 unless a case says.

import { x25519 } from "@noble/curves/ed25519.js";
import {
  PAY_MODE,
  RETURN_ADDRESS,
  claimKeyOf,
  concat,
  decodeReaderStateV2,
  encodeReaderStateV2,
  equal,
  toHex,
  type Bytes,
  type ReadInputV2,
  type ReadResultV2,
  type TicketV2,
} from "../../src/index.ts";
import { testBytes32 } from "./fixtures.ts";
import { readInputV2ToJson } from "./json-v2.ts";
import type { J } from "./json.ts";
import { SEAT, SEAT_CLASSES, W, WorldV2, type Bought } from "./world-v2.ts";

export interface Built {
  input: ReadInputV2;
  check: (r: ReadResultV2) => void;
}
export interface Case {
  name: string;
  about: string;
  run: () => Built;
}
export interface ThrowCase {
  name: string;
  about: string;
  input: () => J;
  /** This reader's refusal must match it, so the case breaks the clause it names and not another one. */
  reason?: RegExp;
}
export class CaseFailure extends Error {}
export function expect(ok: boolean, what: string): void {
  if (!ok) throw new CaseFailure(what);
}

const A = W.holderA;
const B = W.holderB;
const C = W.holderC;
const P1 = W.poster1;
const ZERO20 = new Uint8Array(20);
const ZERO32 = new Uint8Array(32);
const hex = (b: Bytes) => toHex(b);
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);
const ticket = (r: ReadResultV2, slot: number): TicketV2 | undefined => r.tickets.find((t) => t.slot === slot);
const rules = (r: ReadResultV2) => r.applied.map((a) => `${a.batch}:${a.place}:${a.slot}:${a.rule}`);
const verdicts = (r: ReadResultV2) => r.sales.map((s) => s.verdict);
const expectVerdicts = (r: ReadResultV2, ...want: string[]) => expect(same(verdicts(r), want), `verdicts ${verdicts(r)} want ${want}`);
const stateOf = (r: ReadResultV2, slot: number) => {
  const t = ticket(r, slot);
  expect(t !== undefined, `slot ${slot} has no ticket`);
  return t!.state;
};
const ownedBy = (r: ReadResultV2, slot: number, owner: Bytes, n: number, v: number) => {
  const s = stateOf(r, slot);
  expect(s.status === "owned" && equal(s.owner, owner) && s.n === n && s.v === v, `slot ${slot}: ${s.status} ${hex(s.owner)} n ${s.n} v ${s.v}`);
};

const OTHER_KEY = claimKeyOf(testBytes32("v2/seat/other-event"), testBytes32("v2/seat/other-kE")).public;
const unsupportedKey = concat(new Uint8Array([2]), new Uint8Array(32).fill(7));
type Patch = Parameters<WorldV2["termsV2"]>[1];

/** A world with a seat book (class table SEAT_CLASSES); its first version, from batch 0, is registered with `patch`. */
function sw(name: string, patch: Patch = {}): WorldV2 {
  const w = new WorldV2(name, { classes: SEAT_CLASSES, seatBook: W.book.addr });
  w.setKey(W.issuer);
  w.terms(w.termsV2({}, patch));
  return w;
}
/** The same world with no version yet (for a stream whose batches come before its first version). */
function swBare(name: string): WorldV2 {
  return new WorldV2(name, { classes: SEAT_CLASSES, seatBook: W.book.addr });
}
const mv = (w: WorldV2, b: Bought, slot: number, to: Bytes, by = A, at = { n: 0, v: 0 }) => w.move(b.ticket(slot), at, to, by);
const HIDDEN = { payMode: PAY_MODE.HIDDEN_CLAIM };
const SEATED = { payMode: PAY_MODE.SEAT_BOOK };
const MODE3 = { payMode: 3 };
const invalidVersion = (w: WorldV2) => w.terms(w.termsV2({ posters: [{ kind: 0, key: P1.addr }, { kind: 0, key: P1.addr }] }));
const keysOf = [W.issuer.addr, P1.addr];
const onlyKeys = (keys: Bytes[]) => (b: { poster: Bytes }) => keys.some((k) => equal(k, b.poster));

export const seatCases: Case[] = [
  // ------------------------------------------------------------------ a sale makes a ticket
  {
    name: "seat/ticket",
    about: "a sale makes a ticket: owned by the sale's owner, n 0, v 0, the secret the buyer derived, the key part as claim tag, the sale's block, no claim batch or place",
    run: () => {
      const w = sw("seat/ticket");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([SEAT.seat], A.addr, 2n);
      w.post(P1, [mv(w, b, 0, B.addr)], undefined, 3n);
      return {
        input: w.input(),
        check: (r) => {
          expectVerdicts(r, "ticket");
          const t = ticket(r, 0)!;
          expect(equal(t.secret, b.secrets.get(0)!) && equal(t.claimTag, b.keyPart) && equal(t.ref, b.sales[0]!.ref), "secret, claim tag, ref");
          expect(t.saleBlock === 2n && t.claimBatch === null && t.claimPlace === null && t.classId === 1 && t.unsupportedFrom === null, "sale fields");
          expect(t.lastTouch === 1 && same(rules(r), ["1:1:0:move"]), `the move at tag (0, 1): ${rules(r)}`);
          ownedBy(r, 0, B.addr, 0, 1);
          expect(r.sales[0]!.slot === 0 && r.sales[0]!.block === 2n && r.settled && r.needSeatBook === null, "sales, settled");
        },
      };
    },
  },
  {
    name: "seat/group-purchase",
    about: "three seats bought together share one key part but each has its own secret (the slot is in the hash); each moves on its own",
    run: () => {
      const w = sw("seat/group-purchase");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0, 1, 2], [A.addr, B.addr, A.addr], 2n);
      w.post(P1, [mv(w, b, 1, C.addr, B)], undefined, 3n);
      return {
        input: w.input(),
        check: (r) => {
          expectVerdicts(r, "ticket", "ticket", "ticket");
          const secrets = [0, 1, 2].map((s) => hex(ticket(r, s)!.secret));
          expect(new Set(secrets).size === 3 && [0, 1, 2].every((s) => equal(ticket(r, s)!.secret, b.secrets.get(s)!)), "three secrets");
          expect([0, 1, 2].every((s) => equal(ticket(r, s)!.claimTag, b.keyPart)), "one key part");
          ownedBy(r, 0, A.addr, 0, 0);
          ownedBy(r, 1, C.addr, 0, 1);
        },
      };
    },
  },
  {
    name: "seat/key-part-top-bit",
    about: "a key part with its top bit set is taken as the 32 bytes recorded: the ticket secret hashes those bytes",
    run: () => {
      const w = sw("seat/key-part-top-bit");
      const scalar = testBytes32("v2/seat/top-bit/scalar");
      const clean = x25519.getPublicKey(scalar);
      const top = clean.slice();
      top[31] = top[31]! | 0x80;
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 2n, { scalar, keyPart: top });
      const c = w.purchase([1], A.addr, 2n, { scalar, keyPart: clean });
      return {
        input: w.input(),
        check: (r) => {
          expectVerdicts(r, "ticket", "ticket");
          expect((b.keyPart[31]! & 0x80) !== 0 && equal(ticket(r, 0)!.claimTag, top) && equal(ticket(r, 0)!.secret, b.secrets.get(0)!), "top bit kept");
          expect(!equal(ticket(r, 0)!.secret, c.secrets.get(1)!), "the two key parts give other secrets");
        },
      };
    },
  },
  {
    name: "seat/same-block-any-slot-order",
    about: "two sales in one block need not ascend by slot; each is judged once in the book's order",
    run: () => {
      const w = sw("seat/same-block-any-slot-order");
      w.post(P1, [], undefined, 1n);
      w.purchase([5], A.addr, 3n);
      w.purchase([2], B.addr, 3n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "ticket"), expect(same(r.sales.map((s) => s.slot), [5, 2]), "order given")) };
    },
  },
  // ------------------------------------------------------------------ the verdicts, one each
  {
    name: "seat/verdict-not-read",
    about: "a sale under the version the read stops at (an unsupported version whose first batch, batch 1, is in block 6) is not read; a sale before that block is",
    run: () => {
      const w = sw("seat/verdict-not-read");
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({ claimKey: unsupportedKey }));
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 3n);
      w.purchase([1], A.addr, 6n);
      w.purchase([2], A.addr, 7n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "not-read", "not-read"), expect(r.eventUnsupportedFrom === 1, "stop")) };
    },
  },
  {
    name: "seat/verdict-not-read-claim-key",
    about: "a version with a claim key the reader does not hold stops the read the same way",
    run: () => {
      const w = sw("seat/verdict-not-read-claim-key");
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({ claimKey: concat(new Uint8Array([1]), OTHER_KEY) }));
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 5n);
      w.purchase([1], A.addr, 6n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "not-read"), expect(r.claimKeyUnknownFrom === 1 && r.settled === false, "stop")) };
    },
  },
  {
    name: "seat/verdict-version-invalid",
    about: "an INVALID version is the last in force for the sale of block 6, after a VALID one: the sale is judged under the VALID one, a ticket (no seat is lost to a mistake in the terms); a later valid version takes over in the block of its first batch",
    run: () => {
      const w = sw("seat/verdict-version-invalid");
      w.post(P1, [], undefined, 5n);
      invalidVersion(w);
      w.post(P1, [], undefined, 6n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 7n);
      w.purchase([0], A.addr, 5n);
      w.purchase([1], A.addr, 6n);
      w.purchase([2], A.addr, 7n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "ticket", "ticket"), ownedBy(r, 1, A.addr, 0, 0), expect(ticket(r, 1)!.saleBlock === 6n, "sold in block 6")) };
    },
  },
  {
    name: "seat/verdict-version-invalid-none-valid",
    about: "no version in force for the sale is VALID (the event's first version is INVALID, the valid one's first batch is in block 6): version-invalid, also for a sale in the block of the INVALID version's own batch",
    run: () => {
      const w = swBare("seat/verdict-version-invalid-none-valid");
      w.setKey(W.issuer);
      invalidVersion(w);
      w.post(P1, [], undefined, 5n);
      invalidVersion(w);
      w.post(P1, [], undefined, 6n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 7n);
      w.purchase([0], A.addr, 5n);
      w.purchase([1], A.addr, 6n);
      w.purchase([2], A.addr, 7n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "version-invalid", "version-invalid", "ticket"), expect(same(r.tickets.map((t) => t.slot), [2]), "one ticket")) };
    },
  },
  {
    name: "seat/invalid-version-last-valid-is-t",
    about: "VALID (seat book), VALID (class 1 by hidden claim, block 6), INVALID (block 7), VALID (seat book, block 8): a sale of block 7 is judged under the LAST VALID version in force (not-seated), not the first, nor one not in force yet; a sale of block 8 under the newest (a ticket)",
    run: () => {
      const w = sw("seat/invalid-version-last-valid-is-t");
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [], undefined, 6n);
      invalidVersion(w);
      w.post(P1, [], undefined, 7n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 8n);
      w.purchase([0], A.addr, 7n);
      w.purchase([1], A.addr, 8n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "not-seated", "ticket"), expect(same(r.tickets.map((t) => t.slot), [1]), "one ticket")) };
    },
  },
  {
    name: "seat/invalid-version-no-detour",
    about: "the review's detour case: a seat sold while an INVALID version is in force is a ticket at once (judged under the VALID version before it); the detour (pay mode 1, a hidden claim of the slot, back to pay mode 2) then finds the slot claimed and changes nothing",
    run: () => {
      const w = sw("seat/invalid-version-no-detour");
      w.post(P1, [], undefined, 5n);
      invalidVersion(w);
      w.post(P1, [], undefined, 6n);
      const b = w.purchase([0], A.addr, 6n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 7n);
      w.purchase([1], A.addr, 7n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [w.claim(0, A.addr, W.witness).entry], undefined, 8n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 9n);
      w.purchase([2], B.addr, 9n);
      return {
        input: w.input(),
        check: (r) => {
          expectVerdicts(r, "ticket", "ticket", "ticket");
          const t0 = ticket(r, 0)!;
          expect(t0.saleBlock === 6n && t0.claimBatch === null && equal(t0.secret, b.secrets.get(0)!) && rules(r).length === 0, "the sale's ticket; the hidden claim is not applied");
          ownedBy(r, 0, A.addr, 0, 0);
          expect(r.settled, "settled");
        },
      };
    },
  },
  {
    name: "seat/verdict-other-book",
    about: "the version in force names another book than the one the sales were read from: other-book, and the book to read is asked for",
    run: () => {
      const w = sw("seat/verdict-other-book");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      return {
        input: w.input({ seats: { book: W.book2.addr } }),
        check: (r) => (expectVerdicts(r, "other-book"), expect(r.needSeatBook !== null && equal(r.needSeatBook, W.book.addr) && !r.settled, "book to read")),
      };
    },
  },
  {
    name: "seat/verdict-no-class",
    about: "a slot in no class range: no-class",
    run: () => {
      const w = sw("seat/verdict-no-class");
      w.post(P1, [], undefined, 1n);
      w.purchase([SEAT.noClass], A.addr, 2n);
      w.purchase([23], A.addr, 2n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "no-class", "no-class") };
    },
  },
  {
    name: "seat/verdict-class-unsupported",
    about: "the class got a pay mode the reader does not read (3) in a version in force for the sale: class-unsupported; a sale before it is a ticket",
    run: () => {
      const w = sw("seat/verdict-class-unsupported");
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({}, { 1: MODE3 }));
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 5n);
      w.purchase([1], A.addr, 6n);
      return {
        input: w.input(),
        check: (r) => (expectVerdicts(r, "ticket", "class-unsupported"), expect(same(r.unsupportedClasses, [{ id: 1, from: 1 }]) && ticket(r, 0)!.unsupportedFrom === 1, "unsupported from 1")),
      };
    },
  },
  {
    name: "seat/verdict-not-seated",
    about: "the slot's class is sold by hidden claim in the version in force: not-seated",
    run: () => {
      const w = sw("seat/verdict-not-seated");
      w.post(P1, [], undefined, 1n);
      w.purchase([SEAT.hidden], A.addr, 2n);
      w.purchase([SEAT.hidden4], A.addr, 2n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "not-seated", "not-seated"), expect(r.tickets.length === 0, "no ticket")) };
    },
  },
  {
    name: "seat/verdict-slot-claimed-by-hidden-claim",
    about: "a hidden claim of a slot came first (the class was pay mode 1 then, pay mode 2 now): the sale is slot-claimed, the claim stands",
    run: () => {
      const w = sw("seat/verdict-slot-claimed-by-hidden-claim", { 1: HIDDEN });
      w.post(P1, [w.claim(0, A.addr, W.witness).entry], undefined, 5n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 6n);
      w.purchase([0], B.addr, 7n);
      w.purchase([1], B.addr, 7n);
      return {
        input: w.input(),
        check: (r) => (expectVerdicts(r, "slot-claimed", "ticket"), expect(ticket(r, 0)!.claimBatch === 0 && ticket(r, 0)!.saleBlock === null, "the claim"), ownedBy(r, 0, A.addr, 0, 0)),
      };
    },
  },
  {
    name: "seat/hidden-claim-after-sale-ignored",
    about: "a sale came first: a hidden claim of the slot later (the class is pay mode 1 by then) is ignored, the sale's ticket stands",
    run: () => {
      const w = sw("seat/hidden-claim-after-sale-ignored");
      const b = w.purchase([0], A.addr, 3n);
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [w.claim(0, B.addr, W.witness).entry], undefined, 6n);
      return {
        input: w.input(),
        check: (r) => (expectVerdicts(r, "ticket"), expect(equal(ticket(r, 0)!.secret, b.secrets.get(0)!) && ticket(r, 0)!.claimBatch === null && rules(r).length === 0, "sale's ticket"), ownedBy(r, 0, A.addr, 0, 0)),
      };
    },
  },
  {
    name: "seat/verdict-bad-owner",
    about: "owner zero or RETURN: bad-owner",
    run: () => {
      const w = sw("seat/verdict-bad-owner");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], ZERO20, 2n);
      w.purchase([1], RETURN_ADDRESS, 2n);
      w.purchase([2], A.addr, 2n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "bad-owner", "bad-owner", "ticket") };
    },
  },
  {
    name: "seat/verdict-bad-ref",
    about: "ref zero: bad-ref",
    run: () => {
      const w = sw("seat/verdict-bad-ref");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n, { refs: [ZERO32] });
      return { input: w.input(), check: (r) => expectVerdicts(r, "bad-ref") };
    },
  },
  {
    name: "seat/verdict-no-secret",
    about: "a key part of small order (u = 0, u = 1) gives no shared secret: no-secret",
    run: () => {
      const w = sw("seat/verdict-no-secret");
      w.post(P1, [], undefined, 1n);
      const one = new Uint8Array(32);
      one[0] = 1;
      w.rawSale(0, A.addr, w.ref("a"), ZERO32, 2n);
      w.rawSale(1, A.addr, w.ref("b"), one, 2n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "no-secret", "no-secret"), expect(r.tickets.length === 0, "no ticket")) };
    },
  },
  {
    name: "seat/verdict-final",
    about: "every verdict but ticket and not-read is final: the slot stays unclaimed, so a hidden claim of it later (pay mode 1 by then) counts",
    run: () => {
      const w = sw("seat/verdict-final");
      w.purchase([0], ZERO20, 3n);
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [w.claim(0, B.addr, W.witness).entry], undefined, 6n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "bad-owner"), ownedBy(r, 0, B.addr, 0, 0), expect(ticket(r, 0)!.claimBatch === 1, "claimed in batch 1")) };
    },
  },
  // ------------------------------------------------------------------ the verdict order, adjacent pairs
  {
    name: "seat/order-not-read-before-version-invalid",
    about: "the read stops at an unsupported version in force and the last version in force is invalid too: not-read",
    run: () => {
      const w = sw("seat/order-not-read-before-version-invalid");
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({ claimKey: unsupportedKey }));
      w.post(P1, [], undefined, 6n);
      invalidVersion(w);
      w.post(P1, [], undefined, 7n);
      w.purchase([0], A.addr, 8n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "not-read") };
    },
  },
  {
    name: "seat/order-not-read-before-version-invalid-none-valid",
    about: "no version in force is VALID (INVALID, then an unsupported one in force): not-read, before version-invalid",
    run: () => {
      const w = swBare("seat/order-not-read-before-version-invalid-none-valid");
      w.setKey(W.issuer);
      invalidVersion(w);
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({ claimKey: unsupportedKey }));
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 5n);
      w.purchase([1], A.addr, 7n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "version-invalid", "not-read"), expect(r.eventUnsupportedFrom === 1, "stop")) };
    },
  },
  {
    name: "seat/order-version-invalid-before-other-book",
    about: "the last version in force is INVALID, a VALID one before it is in force, and the sales come from another book: judged under the VALID one, other-book",
    run: () => {
      const w = sw("seat/order-version-invalid-before-other-book");
      w.post(P1, [], undefined, 5n);
      invalidVersion(w);
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 7n);
      return { input: w.input({ seats: { book: W.book2.addr } }), check: (r) => expectVerdicts(r, "other-book") };
    },
  },
  {
    name: "seat/order-version-invalid-before-other-book-none-valid",
    about: "no version in force is VALID and the sales come from another book: version-invalid (with no VALID version there is no book to compare)",
    run: () => {
      const w = swBare("seat/order-version-invalid-before-other-book-none-valid");
      w.setKey(W.issuer);
      invalidVersion(w);
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 5n);
      return { input: w.input({ seats: { book: W.book2.addr } }), check: (r) => expectVerdicts(r, "version-invalid") };
    },
  },
  {
    name: "seat/order-other-book-before-no-class",
    about: "sales of another book for a slot in no class: other-book",
    run: () => {
      const w = sw("seat/order-other-book-before-no-class");
      w.post(P1, [], undefined, 1n);
      w.purchase([SEAT.noClass], A.addr, 2n);
      return { input: w.input({ seats: { book: W.book2.addr } }), check: (r) => expectVerdicts(r, "other-book") };
    },
  },
  {
    name: "seat/order-class-unsupported-before-not-seated",
    about: "a class that went to pay mode 3 and came back to pay mode 1: class-unsupported (it stays), though the version in force says hidden claim",
    run: () => {
      const w = sw("seat/order-class-unsupported-before-not-seated");
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({}, { 1: MODE3 }));
      w.post(P1, [], undefined, 6n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [], undefined, 7n);
      w.purchase([0], A.addr, 8n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "class-unsupported") };
    },
  },
  {
    name: "seat/order-not-seated-before-slot-claimed",
    about: "a hidden-claim slot already claimed: not-seated (the class is not sold through the book at all)",
    run: () => {
      const w = sw("seat/order-not-seated-before-slot-claimed");
      w.post(P1, [w.claim(SEAT.hidden, A.addr, W.witness).entry], undefined, 5n);
      w.purchase([SEAT.hidden], B.addr, 6n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "not-seated"), ownedBy(r, SEAT.hidden, A.addr, 0, 0)) };
    },
  },
  {
    name: "seat/order-slot-claimed-before-bad-owner",
    about: "a slot already claimed and a zero owner: slot-claimed",
    run: () => {
      const w = sw("seat/order-slot-claimed-before-bad-owner", { 1: HIDDEN });
      w.post(P1, [w.claim(0, A.addr, W.witness).entry], undefined, 5n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 6n);
      w.purchase([0], ZERO20, 7n, { refs: [ZERO32] });
      return { input: w.input(), check: (r) => expectVerdicts(r, "slot-claimed") };
    },
  },
  {
    name: "seat/order-bad-owner-before-bad-ref",
    about: "a zero owner, a zero ref and a small-order key part: bad-owner",
    run: () => {
      const w = sw("seat/order-bad-owner-before-bad-ref");
      w.post(P1, [], undefined, 1n);
      w.rawSale(0, ZERO20, ZERO32, ZERO32, 2n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "bad-owner") };
    },
  },
  {
    name: "seat/order-bad-ref-before-no-secret",
    about: "a zero ref and a small-order key part: bad-ref",
    run: () => {
      const w = sw("seat/order-bad-ref-before-no-secret");
      w.post(P1, [], undefined, 1n);
      w.rawSale(0, A.addr, ZERO32, ZERO32, 2n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "bad-ref") };
    },
  },
  // ------------------------------------------------------------------ in force
  {
    name: "seat/in-force-edge",
    about: "version 1 (class 1 turned to pay mode 1) has its first batch, batch 2, in block 3: it is in force for a sale in block 3 and after, not before it",
    run: () => {
      const w = sw("seat/in-force-edge");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [], undefined, 3n);
      w.purchase([0], A.addr, 1n);
      w.purchase([1], A.addr, 2n);
      w.purchase([2], A.addr, 3n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "ticket", "not-seated"), expect(same(r.sales.map((s) => s.block.toString()), ["1", "2", "3"]), "blocks")) };
    },
  },
  {
    name: "seat/in-force-first-version-invalid",
    about: "the first version is invalid and a valid one follows from batch 1 (block 6): a sale before block 6 is version-invalid, one in block 6 or after is judged under the valid one",
    run: () => {
      const w = swBare("seat/in-force-first-version-invalid");
      w.setKey(W.issuer);
      invalidVersion(w);
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 3n);
      w.purchase([1], A.addr, 5n);
      w.purchase([2], A.addr, 6n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "version-invalid", "version-invalid", "ticket") };
    },
  },
  {
    name: "seat/in-force-shared-first-from-batch",
    about: "two versions share the event's first fromBatch: a sale before the first batch's block is under the FIRST version, a sale in that block or after under the last of them",
    run: () => {
      const w = sw("seat/in-force-shared-first-from-batch");
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [], undefined, 5n);
      w.purchase([0], A.addr, 0n);
      w.purchase([1], A.addr, 4n);
      w.purchase([2], A.addr, 5n);
      w.purchase([3], A.addr, 6n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "ticket", "ticket", "not-seated", "not-seated") };
    },
  },
  {
    name: "seat/in-force-beyond-count",
    about: "a version from a batch past the count has no versionBlock and is in force for no sale",
    run: () => {
      const w = sw("seat/in-force-beyond-count");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.post(P1, [], undefined, 3n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.post(P1, [], undefined, 4n);
      w.purchase([0], A.addr, 9n);
      return {
        input: w.input({ count: 2, batches: (b) => b.index < 2 }),
        check: (r) => (expectVerdicts(r, "ticket"), expect(r.evaluatedTo === 2, "evaluated to 2")),
      };
    },
  },
  {
    name: "seat/in-force-at-count",
    about: "a version registered with no batch after it (fromBatch = count) has no versionBlock and is in force for no sale, however late the sale",
    run: () => {
      const w = sw("seat/in-force-at-count");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 5n);
      w.terms(w.termsV2({}, { 1: HIDDEN }));
      w.purchase([0], A.addr, 3n);
      w.purchase([1], A.addr, 5n);
      w.purchase([2], A.addr, 8n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "ticket", "ticket"), expect(r.settled, "settled")) };
    },
  },
  {
    name: "seat/never-changes-its-mind-1",
    about: "the repro, first read: one batch, one sale after it, one valid version: a ticket",
    run: () => {
      const w = sw("seat/never-changes-its-mind");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "ticket") };
    },
  },
  {
    name: "seat/never-changes-its-mind-2",
    about: "the repro, second read: the same plus a version that is not VALID registered after the sale, with no batch after it: still a ticket",
    run: () => {
      const w = sw("seat/never-changes-its-mind");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      invalidVersion(w);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket"), expect(r.sales.length === 1, "one sale")) };
    },
  },
  {
    name: "seat/new-version-sale-before-next-batch",
    about: "a not-VALID version registered, a sale after that and before the next batch: the sale is under the first version (a ticket)",
    run: () => {
      const w = sw("seat/new-version-sale-before-next-batch");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      invalidVersion(w);
      w.purchase([1], A.addr, 3n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "ticket", "ticket") };
    },
  },
  {
    name: "seat/new-version-takes-hold-with-its-first-batch",
    about: "the next batch lands in block 5: from that block the new version is in force; it is not VALID, so those sales are judged under the first version as the earlier ones were (tickets)",
    run: () => {
      const w = sw("seat/new-version-takes-hold-with-its-first-batch");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      invalidVersion(w);
      w.purchase([1], A.addr, 3n);
      w.purchase([2], A.addr, 4n);
      w.post(P1, [], undefined, 5n);
      w.purchase([3], A.addr, 5n);
      w.purchase([4], A.addr, 7n);
      return { input: w.input(), check: (r) => expectVerdicts(r, "ticket", "ticket", "ticket", "ticket", "ticket") };
    },
  },
  // ------------------------------------------------------------------ placement
  {
    name: "seat/place-same-block",
    about: "a sale in the block of a batch is judged after that batch: the batch's move of it is not read, a later batch's is",
    run: () => {
      const w = sw("seat/place-same-block");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 2n);
      const m = mv(w, b, 0, B.addr);
      w.post(P1, [m], undefined, 2n);
      w.post(P1, [m], undefined, 3n);
      return { input: w.input(), check: (r) => (expect(same(rules(r), ["2:1:0:move"]) && ticket(r, 0)!.lastTouch === 2, `rules ${rules(r)}`), ownedBy(r, 0, B.addr, 0, 1)) };
    },
  },
  {
    name: "seat/place-between",
    about: "a sale in a block between two batches is judged before the later one: its move there is read",
    run: () => {
      const w = sw("seat/place-between");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 3n);
      w.post(P1, [mv(w, b, 0, B.addr)], undefined, 5n);
      return { input: w.input(), check: (r) => expect(same(rules(r), ["1:1:0:move"]), `rules ${rules(r)}`) };
    },
  },
  {
    name: "seat/place-before-first-batch",
    about: "a sale before the first batch's block is judged before it",
    run: () => {
      const w = sw("seat/place-before-first-batch");
      const b = w.purchase([0], A.addr, 2n);
      w.post(P1, [mv(w, b, 0, B.addr)], undefined, 5n);
      return { input: w.input(), check: (r) => expect(same(rules(r), ["0:1:0:move"]), `rules ${rules(r)}`) };
    },
  },
  {
    name: "seat/place-after-last-batch",
    about: "a sale after the last batch is judged at the end; its owner is needed from the batch after the last (the count)",
    run: () => {
      const w = sw("seat/place-after-last-batch");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.purchase([0], A.addr, 9n);
      return {
        input: w.input({ covered: keysOf, batches: onlyKeys(keysOf) }),
        check: (r) => (expectVerdicts(r, "ticket"), expect(same(r.needPosters.map(hex), [hex(A.addr)]) && r.uncoveredFrom === 2, `${r.needPosters.map(hex)} ${r.uncoveredFrom}`)),
      };
    },
  },
  {
    name: "seat/place-no-batches",
    about: "no batch at all: the sale is judged at the end, its owner needed from the start",
    run: () => {
      const w = sw("seat/place-no-batches");
      w.purchase([0], A.addr, 4n);
      return { input: w.input({ covered: keysOf }), check: (r) => (expectVerdicts(r, "ticket"), expect(same(r.needPosters.map(hex), [hex(A.addr)]) && r.uncoveredFrom === 0, `${r.uncoveredFrom}`)) };
    },
  },
  {
    name: "seat/place-two-batches-one-block",
    about: "two batches in one block (equal is allowed): a sale in that block comes after both",
    run: () => {
      const w = sw("seat/place-two-batches-one-block");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      const b = w.purchase([0], A.addr, 2n);
      const m = mv(w, b, 0, B.addr);
      w.post(P1, [m], undefined, 2n);
      w.post(P1, [m], undefined, 3n);
      return {
        input: w.input({ covered: keysOf, batches: onlyKeys(keysOf) }),
        check: (r) => expect(same(rules(r), ["3:1:0:move"]) && same(r.needPosters.map(hex), [hex(A.addr), hex(B.addr)].sort()) && r.uncoveredFrom === 3, `${rules(r)} ${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "seat/place-owner-batch",
    about: "an owner's batch in the sale's block does not count for the ticket (the sale is after it, so it is not missing); the owner's next one does",
    run: () => {
      const w = sw("seat/place-owner-batch");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      w.post(A, [], undefined, 2n);
      w.post(A, [], undefined, 3n);
      w.markMissing(1);
      w.markMissing(2);
      return { input: w.input(), check: (r) => expect(r.missingFrom === 2 && r.evaluatedTo === 2 && !r.settled, `missingFrom ${r.missingFrom}`) };
    },
  },
  {
    name: "seat/place-missing-before-sale",
    about: "a missing batch stops the read: sales before it are judged, sales at its block and after are not (not-read)",
    run: () => {
      const w = sw("seat/place-missing-before-sale");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.post(P1, [], undefined, 3n);
      w.purchase([0], A.addr, 1n);
      w.purchase([1], A.addr, 2n);
      w.purchase([2], A.addr, 3n);
      w.markMissing(1);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket", "not-read", "not-read"), expect(r.missingFrom === 1 && !r.settled, "missing")) };
    },
  },
  {
    name: "seat/start-clamp",
    about: "batches before the first version are given: a sale after one of them needs its owner from start, never below",
    run: () => {
      const w = swBare("seat/start-clamp");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 5n);
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 6n);
      w.purchase([0], A.addr, 0n);
      w.purchase([1], B.addr, 3n);
      return {
        input: w.input({ covered: keysOf, batches: onlyKeys(keysOf) }),
        check: (r) => expect(r.start === 2 && same(r.needPosters.map(hex), [hex(A.addr), hex(B.addr)].sort()) && r.uncoveredFrom === 2, `${r.start} ${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "seat/start-after-count",
    about: "the first version starts after the count: nothing is read and no sale is judged (not-read)",
    run: () => {
      const w = swBare("seat/start-after-count");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.post(P1, [], undefined, 3n);
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.purchase([0], A.addr, 2n);
      w.purchase([1], A.addr, 9n);
      return { input: w.input({ count: 2, batches: (b) => b.index < 2 }), check: (r) => (expectVerdicts(r, "not-read", "not-read"), expect(r.start === 3 && r.tickets.length === 0, "nothing read")) };
    },
  },
  {
    name: "seat/start-after-count-no-sales",
    about: "the first version starts after the count and no seat is sold: settled, every batch it judges judged, and still no checkpoint (start > count)",
    run: () => {
      const w = swBare("seat/start-after-count-no-sales");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.post(P1, [], undefined, 3n);
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      return {
        input: w.input({ count: 2, batches: (b) => b.index < 2 }),
        check: (r) => expect(r.start === 3 && r.settled && r.sales.length === 0 && r.resume === null, `start ${r.start} settled ${r.settled} evaluatedTo ${r.evaluatedTo}`),
      };
    },
  },
  {
    name: "seat/unread-sale-at-start",
    about: "the stream at the event's first batch, its one version unread (a claim key of another type), a seat sold: settled, the sale not-read, no checkpoint",
    run: () => {
      const w = swBare("seat/unread-sale-at-start");
      w.setKey(W.issuer);
      w.terms(w.termsV2({ claimKey: unsupportedKey }));
      w.purchase([0], A.addr, 1n);
      return {
        input: w.input({ atBlock: 1n }),
        check: (r) => (expectVerdicts(r, "not-read"), expect(r.start === r.evaluatedTo && r.settled && r.resume === null, `settled ${r.settled} resume ${r.resume !== null}`)),
      };
    },
  },
  {
    name: "seat/start-at-count",
    about: "the first version starts at the count: nothing to read, sales are judged at the end",
    run: () => {
      const w = swBare("seat/start-at-count");
      w.post(P1, [], undefined, 1n);
      w.post(P1, [], undefined, 2n);
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.purchase([0], A.addr, 2n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket"), expect(r.start === 2, "start")) };
    },
  },
  // ------------------------------------------------------------------ a ticket's life after a sale
  {
    name: "seat/life-owner-batch-move",
    about: "the buyer posts a batch of its own with the move of its bought ticket: read under the allowance rule like any owner's",
    run: () => {
      const w = sw("seat/life-owner-batch-move");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 2n);
      w.post(A, [mv(w, b, 0, B.addr)], undefined, 3n);
      return { input: w.input(), check: (r) => (ownedBy(r, 0, B.addr, 0, 1), expect(same(rules(r), ["1:1:0:move"]), `${rules(r)}`)) };
    },
  },
  {
    name: "seat/life-allowance",
    about: "an owner's two batches without the move use the allowance up: a third batch with the move is not read; with the move in the second it is",
    run: () => {
      const w = sw("seat/life-allowance");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 2n);
      const c = w.purchase([1], A.addr, 2n);
      w.post(A, [], undefined, 3n);
      w.post(A, [mv(w, c, 1, B.addr)], undefined, 4n);
      w.post(A, [mv(w, b, 0, B.addr)], undefined, 5n);
      w.markMissing(3);
      return {
        input: w.input(),
        check: (r) => (ownedBy(r, 1, B.addr, 0, 1), ownedBy(r, 0, A.addr, 0, 0), expect(same(rules(r), ["2:1:1:move"]) && r.missingFrom === null, `${rules(r)} ${r.missingFrom}`)),
      };
    },
  },
  {
    name: "seat/life-return-reissue",
    about: "a sold ticket is returned by its owner and reissued by the account's key: the ticket's organiser tags follow from its secret",
    run: () => {
      const w = sw("seat/life-return-reissue");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 2n);
      w.post(P1, [mv(w, b, 0, RETURN_ADDRESS)], undefined, 3n);
      w.post(P1, [w.reissue(b.ticket(0), 0, C.addr, W.issuer)], undefined, 4n);
      return { input: w.input(), check: (r) => (ownedBy(r, 0, C.addr, 1, 0), expect(same(rules(r), ["1:1:0:move", "2:1:0:reissue"]), `${rules(r)}`)) };
    },
  },
  {
    name: "seat/life-void",
    about: "a sold ticket is voided by the account's key",
    run: () => {
      const w = sw("seat/life-void");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([0], A.addr, 2n);
      w.post(P1, [w.voidE(b.ticket(0), 0, W.issuer)], undefined, 3n);
      return { input: w.input(), check: (r) => expect(stateOf(r, 0).status === "void" && stateOf(r, 0).n === 1 && same(rules(r), ["1:1:0:void"]), `${rules(r)}`) };
    },
  },
  {
    name: "seat/life-locked-class",
    about: "a ticket of a locked class (3) cannot be moved: the move is refused, nothing applies",
    run: () => {
      const w = sw("seat/life-locked-class");
      w.post(P1, [], undefined, 1n);
      const b = w.purchase([SEAT.lockedSeat], A.addr, 2n);
      w.post(P1, [mv(w, b, SEAT.lockedSeat, B.addr)], undefined, 3n);
      return { input: w.input(), check: (r) => (expectVerdicts(r, "ticket"), ownedBy(r, SEAT.lockedSeat, A.addr, 0, 0), expect(rules(r).length === 0, "no move")) };
    },
  },
  // ------------------------------------------------------------------ the key a sale needs
  {
    name: "seat/needed-owner-from",
    about: "each ticket sale's owner is needed from the batch after the last batch before the sale; a sale that is no ticket needs nothing",
    run: () => {
      const w = sw("seat/needed-owner-from");
      for (let k = 0; k < 4; k++) w.post(P1, [], undefined, BigInt(k * 2 + 1));
      w.purchase([0], A.addr, 4n);
      w.purchase([1], B.addr, 6n);
      w.purchase([SEAT.noClass], C.addr, 6n);
      return {
        input: w.input({ covered: keysOf, batches: onlyKeys(keysOf) }),
        check: (r) => expect(same(r.needPosters.map(hex), [hex(A.addr), hex(B.addr)].sort()) && r.uncoveredFrom === 2, `${r.needPosters.map(hex)} ${r.uncoveredFrom}`),
      };
    },
  },
  // ------------------------------------------------------------------ the book to read
  {
    name: "seat/book-none-given",
    about: "an event with a seat-book class and no sales handed over: the book is asked for, the read is not settled",
    run: () => {
      const w = sw("seat/book-none-given");
      w.post(P1, [], undefined, 1n);
      w.purchase([0], A.addr, 2n);
      return { input: w.input({ seats: null }), check: (r) => expect(r.needSeatBook !== null && equal(r.needSeatBook, W.book.addr) && !r.settled && r.sales.length === 0 && r.tickets.length === 0, "asks") };
    },
  },
  {
    name: "seat/book-other-empty-list",
    about: "another book's empty list says nothing of this book: still asked for",
    run: () => {
      const w = sw("seat/book-other-empty-list");
      w.post(P1, [], undefined, 1n);
      return { input: w.input({ seats: { book: W.book2.addr, sales: [] } }), check: (r) => expect(r.needSeatBook !== null && equal(r.needSeatBook, W.book.addr) && !r.settled, "asks") };
    },
  },
  {
    name: "seat/book-right-empty-list",
    about: "the right book with no sales: nothing sold, nothing asked, settled",
    run: () => {
      const w = sw("seat/book-right-empty-list");
      w.post(P1, [], undefined, 1n);
      return { input: w.input({ seats: { sales: [] } }), check: (r) => expect(r.needSeatBook === null && r.settled && r.sales.length === 0, "settled") };
    },
  },
  {
    name: "seat/book-no-seat-class",
    about: "an event with no seat-book class handed sales: they are judged (other-book: its terms name no book), nothing is asked for, settled",
    run: () => {
      const w = new WorldV2("seat/book-no-seat-class");
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [], undefined, 1n);
      w.rawSale(0, A.addr, w.ref("x"), testBytes32("v2/seat/kp"), 2n);
      return { input: w.input({ seats: { book: W.book.addr } }), check: (r) => (expectVerdicts(r, "other-book"), expect(r.needSeatBook === null && r.settled, "none asked")) };
    },
  },
  {
    name: "seat/book-class-after-stop",
    about: "the only version with a seat-book class comes after the version the read stops at: not asked for",
    run: () => {
      const w = sw("seat/book-class-after-stop", { 1: HIDDEN, 3: HIDDEN, 5: HIDDEN });
      w.post(P1, [], undefined, 1n);
      w.terms(w.termsV2({ claimKey: unsupportedKey }));
      w.post(P1, [], undefined, 2n);
      w.terms(w.termsV2());
      return { input: w.input({ seats: null }), check: (r) => expect(r.needSeatBook === null && r.eventUnsupportedFrom === 1, "none asked") };
    },
  },
  {
    name: "seat/book-class-before-stop",
    about: "a seat-book class in a version before the stop: asked for",
    run: () => {
      const w = sw("seat/book-class-before-stop");
      w.post(P1, [], undefined, 1n);
      w.terms(w.termsV2({ claimKey: unsupportedKey }));
      w.post(P1, [], undefined, 2n);
      return { input: w.input({ seats: null }), check: (r) => expect(r.needSeatBook !== null && equal(r.needSeatBook, W.book.addr), "asks") };
    },
  },
  {
    name: "seat/book-invalid-version-ignored",
    about: "a seat-book class in an invalid version is not asked for",
    run: () => {
      const w = sw("seat/book-invalid-version-ignored", { 1: HIDDEN, 3: HIDDEN, 5: HIDDEN });
      w.post(P1, [], undefined, 1n);
      invalidVersion(w);
      w.post(P1, [], undefined, 2n);
      return { input: w.input({ seats: null }), check: (r) => expect(r.needSeatBook === null, "none asked") };
    },
  },
  // ------------------------------------------------------------------ the top of the block range
  {
    name: "seat/blocks-at-the-top",
    about:
      "seat/ticket at the top of the block range: batch 0 in block 2^64 - 3, the sale in 2^64 - 2, the move's batch and atBlock in 2^64 - 1, the largest block number (one more is refused); the checkpoint holds them",
    run: () => {
      const top = (1n << 64n) - 1n;
      const w = sw("seat/blocks-at-the-top");
      w.post(P1, [], undefined, top - 2n);
      const b = w.purchase([SEAT.seat], A.addr, top - 1n);
      w.post(P1, [mv(w, b, 0, B.addr)], undefined, top);
      return {
        input: w.input(),
        check: (r) => {
          expectVerdicts(r, "ticket");
          ownedBy(r, 0, B.addr, 0, 1);
          expect(ticket(r, 0)!.saleBlock === top - 1n && r.settled, "the sale's ticket, settled");
          const s = r.resume;
          expect(s !== null && s.atBlock === top && s.versions[0]!.block === top - 2n && s.sales[0]!.block === top - 1n, "the checkpoint at the top");
          expect(decodeReaderStateV2(encodeReaderStateV2(s!)) !== null, "the checkpoint's bytes hold it");
        },
      };
    },
  },
];

// ---------------------------------------------------------------------- refused inputs

/** Three batches (blocks 1, 2, 3), a second version from batch 2 (versionBlocks ["1", "3"]: the blocks of batches 0 and 2), two sales (blocks 2, 3), atBlock 4. */
function baseSeatJson(name: string, covered = false): any {
  const w = sw(name);
  w.post(P1, [], undefined, 1n);
  w.post(P1, [], undefined, 2n);
  w.terms(w.termsV2());
  w.post(P1, [], undefined, 3n);
  w.purchase([0], A.addr, 2n);
  w.purchase([1], B.addr, 3n);
  return readInputV2ToJson(w.input({ seats: {}, atBlock: 4n, covered: covered ? [] : undefined }));
}
const seatRefusal = (name: string, about: string, edit: (j: any) => void, covered = false): ThrowCase => ({
  name: `refuse/seat-${name}`,
  about,
  input: () => {
    const j = baseSeatJson(`refuse/seat-${name}`, covered);
    edit(j);
    return j;
  },
});

export const seatThrowCases: ThrowCase[] = [
  { name: "refuse/batch-block-missing", about: "a batch with no blockNumber", input: () => { const j = baseSeatJson("refuse/seat-bn-missing"); delete j.batches[1].blockNumber; return j; } },
  seatRefusal("batch-block-negative", "a batch's blockNumber -1", (j) => { j.batches[0].blockNumber = "-1"; }),
  seatRefusal("batch-block-descends", "a batch with a lower blockNumber than the one before it", (j) => { j.event.versions = [j.event.versions[0]]; j.seats.versionBlocks = ["1"]; j.batches[2].blockNumber = "1"; }),
  seatRefusal("book-length", "a book of 19 bytes", (j) => { j.seats.book = j.seats.book.slice(0, -2); }),
  seatRefusal("at-block-negative", "atBlock -1", (j) => { j.atBlock = "-1"; }),
  {
    name: "refuse/seat-at-block-too-wide",
    about: "atBlock 2^64: a block number is a whole number from 0 to 2^64 - 1, as the checkpoint holds it (every other block is at or below atBlock)",
    reason: /^atBlock is not a block number$/,
    input: () => { const j = baseSeatJson("refuse/seat-at-block-too-wide"); j.atBlock = (1n << 64n).toString(); return j; },
  },
  seatRefusal("batch-above-at-block", "a batch with a blockNumber above atBlock", (j) => { j.event.versions = [j.event.versions[0]]; j.atBlock = "2"; j.seats.sales = []; j.seats.versionBlocks = ["1"]; }),
  seatRefusal("version-blocks-short", "versionBlocks with fewer values than versions", (j) => { j.seats.versionBlocks = ["1"]; }),
  seatRefusal("version-blocks-long", "versionBlocks with more values than versions", (j) => { j.seats.versionBlocks = ["1", "3", "3"]; }),
  seatRefusal("version-block-where-none-at-count", "a value for a version whose first batch is not posted (fromBatch = count)", (j) => { j.event.versions.push({ ...j.event.versions[1], fromBatch: 3 }); j.seats.versionBlocks = ["1", "3", "3"]; }),
  seatRefusal("version-block-where-none-past-count", "a value for a version from a batch past the count", (j) => { j.event.versions.push({ ...j.event.versions[1], fromBatch: 9 }); j.seats.versionBlocks = ["1", "3", "3"]; }),
  seatRefusal("version-block-missing-first", "no value for the first version (from batch 0, which is posted)", (j) => { j.seats.versionBlocks = [null, "3"]; }),
  seatRefusal("version-block-missing", "no value for the version from batch 2 (posted)", (j) => { j.seats.versionBlocks = ["1", null]; }),
  seatRefusal("version-block-negative", "a versionBlock -1", (j) => { j.batches = []; j.seats.versionBlocks = ["-1", "3"]; }, true),
  seatRefusal("version-block-below-earlier", "a versionBlock below that of an earlier version", (j) => { j.event.versions = [j.event.versions[0], { ...j.event.versions[0], fromBatch: 1 }, j.event.versions[1]]; j.batches = []; j.seats.versionBlocks = ["2", "1", "3"]; }, true),
  seatRefusal("version-block-above-at-block", "a versionBlock above atBlock", (j) => { j.batches = []; j.atBlock = "2"; j.seats.sales = []; j.seats.versionBlocks = ["1", "3"]; }, true),
  seatRefusal("version-block-not-the-batch", "a versionBlock that is not the blockNumber of the batch with index fromBatch", (j) => { j.seats.versionBlocks = ["1", "2"]; }),
  seatRefusal("version-block-lower-index-higher", "a batch with a lower index has a higher blockNumber than the versionBlock (batch fromBatch not given)", (j) => { j.batches = [j.batches[1]]; j.seats.versionBlocks = ["1", "1"]; }, true),
  seatRefusal("version-block-higher-index-lower", "a batch with index fromBatch or more has a lower blockNumber than the versionBlock (batch fromBatch not given)", (j) => { j.batches = [j.batches[1]]; j.seats.versionBlocks = ["3", "3"]; }, true),
  seatRefusal("sale-slot-negative", "a sale of slot -1", (j) => { j.seats.sales[0].slot = -1; }),
  seatRefusal("sale-slot-fraction", "a sale of slot 0.5", (j) => { j.seats.sales[0].slot = 0.5; }),
  seatRefusal("sale-slot-too-big", "a sale of slot 2^32", (j) => { j.seats.sales[0].slot = 4294967296; }),
  seatRefusal("sale-block-negative", "a sale in block -1", (j) => { j.seats.sales[0].block = "-1"; }),
  seatRefusal("sale-block-above-at-block", "a sale above atBlock", (j) => { j.seats.sales[1].block = "5"; }),
  seatRefusal("sale-owner-length", "a sale owner of 19 bytes", (j) => { j.seats.sales[0].owner = j.seats.sales[0].owner.slice(0, -2); }),
  seatRefusal("sale-ref-length", "a sale ref of 31 bytes", (j) => { j.seats.sales[0].ref = j.seats.sales[0].ref.slice(0, -2); }),
  seatRefusal("sale-key-part-length", "a sale key part of 33 bytes", (j) => { j.seats.sales[0].keyPart += "00"; }),
  seatRefusal("sale-index-starts-at-one", "the first sale with index 1", (j) => { j.seats.sales[0].index = 1; j.seats.sales[1].index = 2; }),
  seatRefusal("sale-index-gap", "sales with index 0 and 2", (j) => { j.seats.sales[1].index = 2; }),
  seatRefusal("sale-index-twice", "sales with index 0 and 0", (j) => { j.seats.sales[1].index = 0; }),
  seatRefusal("sale-block-descends", "a sale in an earlier block than the sale before it", (j) => { j.seats.sales[0].block = "3"; j.seats.sales[1].block = "2"; }),
  seatRefusal("slot-in-two-sales", "a slot in two sales", (j) => { j.seats.sales[1].slot = 0; }),
];
