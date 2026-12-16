// Named cases for the schema 2 reader rule (vectors/reader-v2.json): each a full input, with the result the
// TypeScript reader gives. Every case also carries a check of what it is there to show, so a case that drifts into
// testing something else fails when the vectors are made, not silently.

import {
  KIND,
  MOVE_MODE,
  PAY_MODE,
  RETURN_ADDRESS,
  SCOPE,
  claimKeyOf,
  encodeTermsV2,
  equal,
  readEventV2,
  toHex,
  versionPin,
  type Bytes,
  type ReadInputV2,
  type ReadResultV2,
  type TicketV2,
} from "../../src/index.ts";
import { DAY, T0, WINDOW, testBytes32 } from "./fixtures.ts";
import { readEventV2FromJson, readInputV2FromJson, readInputV2ToJson, readResultV2ToJson } from "./json-v2.ts";
import type { J } from "./json.ts";
import { CaseFailure, expect, seatCases, seatThrowCases, type Built, type Case, type ThrowCase } from "./reader-v2-seat-cases.ts";
import { resumeVectors } from "./resume-v2-cases.ts";
import { CUTOFF, SLOT, W, WITNESS2_UNTIL, WorldV2, type Sealed } from "./world-v2.ts";

const ZERO20 = new Uint8Array(20);
const ZERO32 = new Uint8Array(32);
const A = W.holderA;
const B = W.holderB;
const C = W.holderC;

const ticket = (r: ReadResultV2, slot: number): TicketV2 | undefined => r.tickets.find((t) => t.slot === slot);

function owned(r: ReadResultV2, slot: number, owner: Bytes, at: { n?: number; v?: number; flags?: number } = {}): void {
  const t = ticket(r, slot);
  expect(t !== undefined, `slot ${slot} has no ticket`);
  const s = t!.state;
  expect(s.status === "owned" && equal(s.owner, owner), `slot ${slot}: ${s.status} ${toHex(s.owner)}`);
  expect(s.n === (at.n ?? s.n) && s.v === (at.v ?? s.v) && s.flags === (at.flags ?? s.flags), `slot ${slot}: n ${s.n} v ${s.v} flags ${s.flags}`);
}

function status(r: ReadResultV2, slot: number, want: string, at: { n?: number; v?: number } = {}): void {
  const s = ticket(r, slot)?.state;
  expect(s !== undefined && s.status === want, `slot ${slot}: ${s?.status} != ${want}`);
  expect(s!.n === (at.n ?? s!.n) && s!.v === (at.v ?? s!.v), `slot ${slot}: n ${s!.n} v ${s!.v}`);
}

const rules = (r: ReadResultV2) => r.applied.map((a) => `${a.batch}:${a.place}:${a.slot}:${a.rule}`);
const slots = (r: ReadResultV2) => r.tickets.map((t) => t.slot);
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** The standard event: the account's key is the issuer, the default terms from batch 0. */
function std(name: string, over: Parameters<WorldV2["termsV2"]>[0] = {}, classes: Parameters<WorldV2["termsV2"]>[1] = {}): WorldV2 {
  const w = new WorldV2(name);
  w.setKey(W.issuer);
  w.terms(w.termsV2(over, classes));
  return w;
}

/** A world with one claimed ticket for `owner` at `slot`, claimed in batch 0 by the witness. */
function withTicket(name: string, slot: number = SLOT.gift, owner: Bytes = A.addr, o: { flags?: number } = {}): { w: WorldV2; c: Sealed } {
  const w = std(name);
  const c = w.claim(slot, owner, W.witness, o);
  w.post(W.poster1, [c.entry]);
  return { w, c };
}

const P1 = W.poster1;
const hex = (b: Bytes) => toHex(b);

const baseCases: Case[] = [
  // ------------------------------------------------------------------ the first claim
  {
    name: "claim/by-witness",
    about: "a witness's claim in a poster's batch makes the ticket: state (0, 0, owned, owner, flags), the secret the buyer derived",
    run: () => {
      const { w, c } = withTicket("claim/by-witness");
      return {
        input: w.input(),
        check: (r) => {
          owned(r, SLOT.gift, A.addr, { n: 0, v: 0, flags: 0 });
          const t = ticket(r, SLOT.gift)!;
          expect(equal(t.secret, c.secret) && equal(t.claimTag, c.tag) && t.claimBatch === 0 && t.claimPlace === 1, "ticket fields");
          expect(t.lastTouch === null && t.classId === 1 && t.unsupportedFrom === null, "lastTouch, class");
          expect(same(rules(r), ["0:1:0:claim"]) && r.tried === 25 && r.settled, "applied, tried, settled");
        },
      };
    },
  },
  {
    name: "claim/by-account-key",
    about: "the account's key is a poster of its event and may sign a first claim itself",
    run: () => {
      const w = std("claim/by-account-key");
      w.post(W.issuer, [w.claim(SLOT.gift, A.addr, W.issuer).entry]);
      return { input: w.input(), check: (r) => owned(r, SLOT.gift, A.addr) };
    },
  },
  {
    name: "claim/witness-range",
    about: "a witness signs only for its own range (witness2: slots 4-9): slots 3 and 10 fail, 4 and 9 pass",
    run: () => {
      const w = std("claim/witness-range");
      w.post(P1, [3, 4, 9, 10].map((s) => w.claim(s, A.addr, W.witness2).entry));
      return { input: w.input(), check: (r) => expect(same(slots(r), [4, 9]), `tickets ${slots(r)}`) };
    },
  },
  {
    name: "claim/witness-time",
    about: "a witness's claim counts up to its notAfter second and not after it",
    run: () => {
      const w = std("claim/witness-time");
      w.post(P1, []);
      w.post(P1, []);
      w.post(P1, [w.claim(5, A.addr, W.witness2).entry], WITNESS2_UNTIL);
      w.post(P1, [w.claim(6, A.addr, W.witness2).entry], WITNESS2_UNTIL + 1n);
      return { input: w.input(), check: (r) => expect(same(slots(r), [5]), `tickets ${slots(r)}`) };
    },
  },
  {
    name: "claim/signer-tests",
    about: "a claim signed by a key that is neither the account's key nor a witness, or with a signature that is not valid (s above n/2), makes no ticket",
    run: () => {
      const w = std("claim/signer-tests");
      w.post(P1, [w.claim(0, A.addr, W.stranger).entry, w.claim(1, A.addr, W.witness, { badS: true }).entry, w.claim(2, A.addr, W.delegate).entry]);
      return { input: w.input(), check: (r) => expect(r.tickets.length === 0 && r.tried === 25, "no ticket") };
    },
  },
  {
    name: "claim/field-tests",
    about: "owner zero, owner RETURN, ref zero, a reserved flag bit (2, 0x80): no ticket; flags 1 (locked) is a ticket",
    run: () => {
      const w = std("claim/field-tests");
      w.post(P1, [
        w.claim(0, ZERO20, W.witness).entry,
        w.claim(1, RETURN_ADDRESS, W.witness).entry,
        w.claim(2, A.addr, W.witness, { ref: ZERO32 }).entry,
        w.claim(3, A.addr, W.witness, { flags: 2 }).entry,
        w.claim(4, A.addr, W.witness, { flags: 0x80 }).entry,
        w.claim(5, A.addr, W.witness, { flags: 1 }).entry,
      ]);
      return { input: w.input(), check: (r) => (expect(same(slots(r), [5]), `tickets ${slots(r)}`), owned(r, 5, A.addr, { flags: 1 })) };
    },
  },
  {
    name: "claim/no-class",
    about: "a slot in no class (18) or at or past N (24, 2^32 - 1) has no first claim, even signed by the account's key",
    run: () => {
      const w = std("claim/no-class");
      w.post(P1, [w.claim(SLOT.noClass, A.addr, W.issuer).entry, w.claim(24, A.addr, W.issuer).entry, w.claim(0xffffffff, A.addr, W.issuer).entry]);
      return { input: w.input(), check: (r) => expect(r.tickets.length === 0, "no ticket") };
    },
  },
  {
    name: "claim/other-claim-key",
    about: "a claim sealed to another claim key does not open: it is tried and makes nothing",
    run: () => {
      const w = std("claim/other-claim-key");
      const other = claimKeyOf(w.eventKey, testBytes32("v2/claim/other-claim-key/other"));
      w.post(P1, [w.claim(0, A.addr, W.witness, { sealTo: other.public }).entry]);
      return { input: w.input(), check: (r) => expect(r.tickets.length === 0 && r.tried === 25, "no ticket") };
    },
  },
  {
    name: "claim/first-wins",
    about: "two valid claims of one slot in one batch: the lower place wins; a later batch's claim of it is ignored",
    run: () => {
      const w = std("claim/first-wins");
      w.post(P1, { 9: w.claim(0, A.addr, W.witness).entry, 4: w.claim(0, B.addr, W.witness).entry });
      w.post(P1, [w.claim(0, C.addr, W.witness).entry]);
      return {
        input: w.input(),
        check: (r) => {
          owned(r, 0, B.addr);
          expect(same(rules(r), ["0:4:0:claim"]) && ticket(r, 0)!.claimPlace === 4, "lower place");
        },
      };
    },
  },
  {
    name: "claim/failed-does-not-block",
    about: "a claim that fails a test leaves the slot open: a later valid claim of it, in the same batch or a later one, counts",
    run: () => {
      const w = std("claim/failed-does-not-block");
      w.post(P1, [w.claim(0, A.addr, W.stranger).entry, w.claim(0, B.addr, W.witness).entry, w.claim(1, A.addr, W.witness, { flags: 4 }).entry]);
      w.post(P1, [w.claim(1, C.addr, W.witness).entry]);
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr), owned(r, 1, C.addr)) };
    },
  },
  {
    name: "claim/then-move-one-batch",
    about: "a ticket made at one place awaits its tags at once: its owner's move at a later place of the same batch applies",
    run: () => {
      const w = std("claim/then-move-one-batch");
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, { 2: c.entry, 5: w.move(c, { n: 0, v: 0 }, B.addr, A) });
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr, { v: 1 }), expect(r.tried === 24, `tried ${r.tried}`)) };
    },
  },
  {
    name: "claim/move-before-claim",
    about: "a move placed before its slot's claim meets no awaited tag: it is tried as a claim, does not open, and the claim then counts",
    run: () => {
      const w = std("claim/move-before-claim");
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, { 2: w.move(c, { n: 0, v: 0 }, B.addr, A), 5: c.entry });
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr, { v: 0 }), expect(r.tried === 25, `tried ${r.tried}`)) };
    },
  },
  {
    name: "claim/not-in-a-stranger-batch",
    about: "a claim in a batch of a key that is neither a poster nor an owner is never read, and its bytes are not needed",
    run: () => {
      const w = std("claim/not-in-a-stranger-batch");
      const c = w.claim(0, A.addr, W.witness);
      w.post(W.stranger, [c.entry]);
      w.post(W.stranger, [c.entry]);
      w.markMissing(0);
      return { input: w.input(), check: (r) => expect(r.tickets.length === 0 && r.tried === 0 && r.missingFrom === null && r.settled, "not read") };
    },
  },
  {
    name: "claim/class-goes-unsupported",
    about: "a class given payMode 0 from version 1 is unsupported from batch 1 for good: no claim of it counts, even when version 2 sets payMode 1 again",
    run: () => {
      const w = std("claim/class-goes-unsupported");
      w.post(P1, [w.claim(14, A.addr, W.witness).entry]);
      w.terms(w.termsV2({}, { 5: { payMode: 0 } }));
      w.post(P1, [w.claim(15, A.addr, W.witness).entry]);
      w.terms(w.termsV2());
      w.post(P1, [w.claim(16, A.addr, W.witness).entry, w.claim(0, A.addr, W.witness).entry]);
      return {
        input: w.input(),
        check: (r) => {
          expect(same(r.unsupportedClasses, [{ id: 5, from: 1 }]), JSON.stringify(r.unsupportedClasses));
          expect(same(slots(r), [0, 14]) && ticket(r, 14)!.unsupportedFrom === 1 && ticket(r, 0)!.unsupportedFrom === null, `tickets ${slots(r)}`);
        },
      };
    },
  },
  {
    name: "claim/seat-book-class",
    about: "payMode 2 (the seat book) is read: a class turned to it is not unsupported, its ticket is still judged, and a hidden claim of one of its slots fails",
    run: () => {
      // The world's class root pins the seat book from the start; the second version turns a class to it.
      const w = new WorldV2("claim/seat-book-class", { seatBook: W.stranger.addr });
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.terms(w.termsV2({}, { 1: { payMode: PAY_MODE.SEAT_BOOK } }));
      w.post(P1, [w.claim(1, A.addr, W.witness).entry, w.move(c, { n: 0, v: 0 }, B.addr, A), w.voidE(c, 0, W.issuer)]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      return {
        input: w.input({ seats: null }),
        check: (r) => {
          expect(r.unsupportedClasses.length === 0 && same(slots(r), [0]), "no unsupported class, the claim of slot 1 fails");
          expect(same(rules(r), ["0:1:0:claim", "1:2:0:move", "1:3:0:void"]), `rules ${rules(r)}`);
          status(r, 0, "void", { n: 1, v: 0 });
          expect(r.missingFrom === null && r.needSeatBook !== null && !r.settled, "the book is asked for: no sales were handed over");
        },
      };
    },
  },
  {
    name: "claim/pay-mode-3",
    about: "a class given a pay mode the reader does not read (3) is unsupported from that version: its ticket is no longer judged, a claim of its slots fails",
    run: () => {
      const w = std("claim/pay-mode-3");
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.terms(w.termsV2({}, { 1: { payMode: 3 } }));
      w.post(P1, [w.claim(1, A.addr, W.witness).entry, w.move(c, { n: 0, v: 0 }, B.addr, A), w.voidE(c, 0, W.issuer)]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.markMissing(2);
      return {
        input: w.input(),
        check: (r) => {
          expect(same(r.unsupportedClasses, [{ id: 1, from: 1 }]) && same(slots(r), [0]), "unsupported class");
          owned(r, 0, A.addr, { n: 0, v: 0 });
          expect(ticket(r, 0)!.unsupportedFrom === 1 && ticket(r, 0)!.lastTouch === 1 && r.missingFrom === null, "not judged, owner's batch not read");
        },
      };
    },
  },
  {
    name: "claim/empty-claim-key",
    about: "a valid version with no claim key (every class payMode 0) is not an unknown claim key: its classes are unsupported from it",
    run: () => {
      const w = std("claim/empty-claim-key");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.terms(w.termsV2({ claimKey: new Uint8Array(0) }, { 1: { payMode: 0 }, 2: { payMode: 0 }, 3: { payMode: 0 }, 4: { payMode: 0 }, 5: { payMode: 3 } }));
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      return {
        input: w.input(),
        check: (r) => {
          expect(r.claimKeyUnknownFrom === null && r.unsupportedClasses.length === 5 && same(slots(r), [0]) && r.settled, "empty key");
        },
      };
    },
  },
  // ------------------------------------------------------------------ a poster's batch
  {
    name: "poster/awaited-tag-not-tried",
    about: "an entry at an awaited tag is judged under its ticket (and sets lastTouch) even when it does not apply, and is never tried as a claim",
    run: () => {
      const { w, c } = withTicket("poster/awaited-tag-not-tried");
      w.post(P1, { 7: w.move(c, { n: 0, v: 0 }, B.addr, W.stranger), 8: w.voidE(c, 0, W.stranger) });
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr, { v: 0 }), expect(r.tried === 48 && ticket(r, 0)!.lastTouch === 1, `tried ${r.tried}`)) };
    },
  },
  {
    name: "poster/tag-twice",
    about: "a tag carried twice in a poster's batch: places judged in order; once one applies the tag is no longer awaited and a later copy is tried as a claim",
    run: () => {
      const { w, c } = withTicket("poster/tag-twice");
      w.post(P1, { 3: w.move(c, { n: 0, v: 0 }, C.addr, W.stranger), 9: w.move(c, { n: 0, v: 0 }, B.addr, A), 12: w.move(c, { n: 0, v: 0 }, C.addr, B) });
      return {
        input: w.input(),
        check: (r) => (owned(r, 0, B.addr, { v: 1 }), expect(same(rules(r), ["0:1:0:claim", "1:9:0:move"]) && r.tried === 25 + 23, `tried ${r.tried}`)),
      };
    },
  },
  {
    name: "poster/hints",
    about: "with hints only hinted tags are tried as claims; awaited tags are judged whatever the hints; a read with hints is never settled",
    run: () => {
      const w = std("poster/hints");
      const c = w.claim(0, A.addr, W.witness);
      const d = w.claim(1, B.addr, W.witness);
      w.post(P1, [c.entry, d.entry]);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, C.addr, A)]);
      return {
        input: w.input({ hints: new Set([hex(c.tag), hex(testBytes32("v2/poster/hints/unused"))]) }),
        check: (r) => (owned(r, 0, C.addr), expect(same(slots(r), [0]) && r.tried === 1 && !r.settled, "hinted")),
      };
    },
  },
  {
    name: "poster/hints-empty",
    about: "an empty hint set tries nothing",
    run: () => {
      const w = std("poster/hints-empty");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      return { input: w.input({ hints: new Set() }), check: (r) => expect(r.tickets.length === 0 && r.tried === 0 && !r.settled, "nothing") };
    },
  },
  {
    name: "poster/posters-change",
    about: "who is a poster comes from the version in force: poster2 added from batch 2, poster1 removed from batch 3",
    run: () => {
      const w = std("poster/posters-change");
      w.post(W.poster2, [w.claim(0, A.addr, W.witness).entry]);
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.terms(w.termsV2({ posters: [{ kind: 0, key: W.poster1.addr }, { kind: 0, key: W.poster2.addr }] }));
      w.post(W.poster2, [w.claim(2, A.addr, W.witness).entry]);
      w.terms(w.termsV2({ posters: [{ kind: 0, key: W.poster2.addr }] }));
      w.post(P1, [w.claim(3, A.addr, W.witness).entry]);
      w.post(W.poster2, [w.claim(4, A.addr, W.witness).entry]);
      w.markMissing(0).markMissing(3);
      return { input: w.input(), check: (r) => expect(same(slots(r), [1, 2, 4]) && r.missingFrom === null, `tickets ${slots(r)}`) };
    },
  },
  {
    name: "poster/two-versions-one-batch",
    about: "two versions from one batch: the later in the list is in force",
    run: () => {
      const w = std("poster/two-versions-one-batch");
      w.post(P1, []);
      w.terms(w.termsV2({ posters: [{ kind: 0, key: W.poster2.addr }] }));
      w.terms(w.termsV2({ posters: [{ kind: 0, key: W.poster3.addr }] }));
      w.post(W.poster2, [w.claim(0, A.addr, W.witness).entry]);
      w.post(W.poster3, [w.claim(1, A.addr, W.witness).entry]);
      return { input: w.input(), check: (r) => expect(same(slots(r), [1]), `tickets ${slots(r)}`) };
    },
  },
  {
    name: "poster/no-account-key",
    about: "an event with no account key: only the terms' posters post, and only witnesses sign claims",
    run: () => {
      const w = new WorldV2("poster/no-account-key");
      w.terms(w.termsV2());
      w.post(W.issuer, [w.claim(0, A.addr, W.witness).entry]);
      w.post(P1, [w.claim(1, A.addr, W.issuer).entry, w.claim(2, A.addr, W.witness).entry]);
      w.markMissing(0);
      return { input: w.input(), check: (r) => expect(same(slots(r), [2]) && r.missingFrom === null, `tickets ${slots(r)}`) };
    },
  },
  {
    name: "poster/key-change",
    about: "the account's key from batch 2 is issuer2: the old key's batches no longer count and its claims and voids no longer apply",
    run: () => {
      const w = std("poster/key-change");
      const c = w.claim(0, A.addr, W.witness);
      w.post(W.issuer, [c.entry]);
      w.post(P1, []);
      w.setKey(W.issuer2);
      w.post(P1, [w.voidE(c, 0, W.issuer), w.claim(1, A.addr, W.issuer).entry, w.claim(2, A.addr, W.issuer2).entry]);
      w.post(W.issuer, [w.claim(3, A.addr, W.witness).entry]);
      w.post(W.issuer2, [w.voidE(c, 0, W.issuer2)]);
      w.markMissing(3);
      return { input: w.input(), check: (r) => (expect(same(slots(r), [0, 2]) && r.missingFrom === null, `tickets ${slots(r)}`), status(r, 0, "void", { n: 1 })) };
    },
  },
  // ------------------------------------------------------------------ an owner's batch
  {
    name: "owner/move",
    about: "an owner moves its ticket in a batch it posts itself; the same entry in a batch of a key that owns nothing is not read",
    run: () => {
      const { w, c } = withTicket("owner/move");
      w.post(B, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(A, { 20: w.move(c, { n: 0, v: 0 }, B.addr, A) });
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr, { v: 1 }), expect(same(rules(r), ["0:1:0:claim", "2:20:0:move"]), rules(r).join())) };
    },
  },
  {
    name: "owner/before-owning",
    about: "a key's batches before it owns anything are not read, and their bytes are not needed",
    run: () => {
      const w = std("owner/before-owning");
      w.post(A, []);
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.markMissing(0);
      return { input: w.input(), check: (r) => expect(r.missingFrom === null && r.settled && r.tickets.length === 1, "not read") };
    },
  },
  {
    name: "owner/only-holder-tags",
    about: "only the awaited holder tag is read in an owner's batch: a void at its organiser tag and a claim are not, and nothing is tried",
    run: () => {
      const { w, c } = withTicket("owner/only-holder-tags");
      w.post(A, [w.voidE(c, 0, W.issuer), w.claim(1, A.addr, W.witness).entry]);
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr), expect(r.tickets.length === 1 && r.tried === 25 && ticket(r, 0)!.lastTouch === null, "only holder")) };
    },
  },
  {
    name: "owner/allowance",
    about: "two batches of the owner with nothing for the ticket: its third is not read and its bytes are not needed",
    run: () => {
      const { w, c } = withTicket("owner/allowance");
      w.post(A, []);
      w.post(A, []);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.markMissing(3);
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr, { v: 0 }), expect(r.missingFrom === null && r.settled, "not read")) };
    },
  },
  {
    name: "owner/allowance-one-miss",
    about: "one batch of the owner with nothing for the ticket, then the move: still read",
    run: () => {
      const { w, c } = withTicket("owner/allowance-one-miss");
      w.post(A, []);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      return { input: w.input(), check: (r) => owned(r, 0, B.addr, { v: 1 }) };
    },
  },
  {
    name: "owner/allowance-forged",
    about: "an entry at the awaited tag that does not apply (signed by another key) is judged, sets lastTouch, and uses the allowance",
    run: () => {
      const { w, c } = withTicket("owner/allowance-forged");
      const forged = w.move(c, { n: 0, v: 0 }, B.addr, W.stranger);
      w.post(A, [forged]);
      w.post(A, [forged]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.markMissing(3);
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr, { v: 0 }), expect(r.missingFrom === null && ticket(r, 0)!.lastTouch === 2, "forged")) };
    },
  },
  {
    name: "owner/allowance-reset",
    about: "after the allowance is used a poster's batch can still carry the move, and the new state starts a fresh allowance",
    run: () => {
      const { w, c } = withTicket("owner/allowance-reset");
      w.post(A, []);
      w.post(A, []);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(B, []);
      w.post(B, [w.move(c, { n: 0, v: 1 }, A.addr, B)]);
      w.post(A, [w.move(c, { n: 0, v: 2 }, RETURN_ADDRESS, A)]);
      return { input: w.input(), check: (r) => status(r, 0, "returned", { v: 3 }) };
    },
  },
  {
    name: "owner/allowance-per-ticket",
    about: "the allowance is counted for each ticket on its own",
    run: () => {
      const w = std("owner/allowance-per-ticket");
      const c1 = w.claim(7, A.addr, W.witness);
      const c2 = w.claim(6, A.addr, W.witness);
      w.post(P1, [c1.entry, c2.entry]);
      w.post(A, [w.move(c1, { n: 0, v: 0 }, B.addr, A)]);
      w.post(A, []);
      w.post(A, [w.move(c2, { n: 0, v: 0 }, B.addr, A)]);
      w.markMissing(3);
      return { input: w.input(), check: (r) => (owned(r, 7, B.addr, { v: 1 }), owned(r, 6, A.addr, { v: 0 }), expect(r.missingFrom === null, "not read")) };
    },
  },
  {
    name: "owner/place-order",
    about: "two tickets moved in one batch of their owner are listed in place order, not slot order",
    run: () => {
      const w = std("owner/place-order");
      const c7 = w.claim(7, A.addr, W.witness);
      const c3 = w.claim(3, A.addr, W.witness);
      w.post(P1, [c7.entry, c3.entry]);
      w.post(A, { 5: w.move(c7, { n: 0, v: 0 }, B.addr, A), 12: w.move(c3, { n: 0, v: 0 }, C.addr, A) });
      return { input: w.input(), check: (r) => expect(same(rules(r).slice(2), ["1:5:7:move", "1:12:3:move"]), rules(r).join()) };
    },
  },
  {
    name: "owner/tag-twice",
    about: "a tag carried three times in an owner's batch: the places are judged in order until one applies, and none after it (the third, signed by the new owner, would apply)",
    run: () => {
      const { w, c } = withTicket("owner/tag-twice");
      w.post(A, { 3: w.move(c, { n: 0, v: 0 }, C.addr, W.stranger), 9: w.move(c, { n: 0, v: 0 }, B.addr, A), 12: w.move(c, { n: 0, v: 0 }, C.addr, B) });
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr, { v: 1 }), expect(same(rules(r), ["0:1:0:claim", "1:9:0:move"]), rules(r).join())) };
    },
  },
  {
    name: "owner/not-read-locked-class",
    about: "an owner's batch is not read for a ticket of a LOCKED class (its bytes are not needed)",
    run: () => {
      const { w } = withTicket("owner/not-read-locked-class", SLOT.locked);
      w.post(A, []);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.missingFrom === null && r.settled, "not read") };
    },
  },
  {
    name: "owner/not-read-locked-bit",
    about: "an owner's batch is not read for a ticket whose own locked bit is set",
    run: () => {
      const { w } = withTicket("owner/not-read-locked-bit", SLOT.gift, A.addr, { flags: 1 });
      w.post(A, []);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.missingFrom === null && r.settled, "not read") };
    },
  },
  {
    name: "owner/cutoff",
    about: "an owner's batch after the transfer cutoff is not read; at the cutoff second it is",
    run: () => {
      const { w, c } = withTicket("owner/cutoff");
      const d = w.claim(1, A.addr, W.witness);
      w.post(P1, [d.entry]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)], CUTOFF);
      w.post(A, [w.move(d, { n: 0, v: 0 }, B.addr, A)], CUTOFF + 1n);
      w.markMissing(3);
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr), owned(r, 1, A.addr), expect(r.missingFrom === null, "not read")) };
    },
  },
  {
    name: "owner/not-read-unsupported-class",
    about: "an owner's batch is not read for a ticket whose class has gone unsupported",
    run: () => {
      const { w } = withTicket("owner/not-read-unsupported-class");
      w.terms(w.termsV2({}, { 1: { payMode: 0 } }));
      w.post(A, []);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.missingFrom === null && r.settled, "not read") };
    },
  },
  {
    name: "owner/also-poster",
    about: "an owner that is also a poster posts a poster's batch: every place is read and tried",
    run: () => {
      const w = std("owner/also-poster", { posters: [{ kind: 0, key: W.poster1.addr }, { kind: 0, key: A.addr }] });
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.post(A, [w.voidE(c, 0, W.issuer), w.claim(1, A.addr, W.witness).entry]);
      return { input: w.input(), check: (r) => (status(r, 0, "void"), expect(same(slots(r), [0, 1]) && r.tried === 49, `tried ${r.tried}`)) };
    },
  },
  {
    name: "owner/missing",
    about: "an owner's batch that counts and whose bytes are missing stops the read there",
    run: () => {
      const { w } = withTicket("owner/missing");
      w.post(A, []);
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.missingFrom === 1 && r.evaluatedTo === 1 && !r.settled && r.tickets.length === 1, "missing") };
    },
  },
  {
    name: "owner/ownership-ends",
    about: "a move ends its poster's ownership for every later batch; the new owner's batches count",
    run: () => {
      const { w, c } = withTicket("owner/ownership-ends");
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(A, [w.move(c, { n: 0, v: 1 }, C.addr, B)]);
      w.post(B, [w.move(c, { n: 0, v: 1 }, C.addr, B)]);
      w.markMissing(2);
      return { input: w.input(), check: (r) => (owned(r, 0, C.addr, { v: 2 }), expect(r.missingFrom === null, "not read")) };
    },
  },
  {
    name: "owner/exchange-return",
    about: "an exchange-only ticket goes back to RETURN in its owner's batch; returned, its owner's later batches are not read",
    run: () => {
      const { w, c } = withTicket("owner/exchange-return", SLOT.exchange);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, RETURN_ADDRESS, A)]);
      w.post(A, []);
      w.markMissing(3);
      return { input: w.input(), check: (r) => (status(r, SLOT.exchange, "returned", { v: 1 }), expect(r.missingFrom === null, "not read")) };
    },
  },
  // ------------------------------------------------------------------ the rule table
  {
    name: "rule/move-kinds",
    about: "at a holder tag only a Move applies: Void, Reissue, Claim and unknown kinds there change nothing",
    run: () => {
      const { w, c } = withTicket("rule/move-kinds");
      const at = { n: 0, v: 0 };
      w.post(P1, [KIND.VOID, KIND.REISSUE, KIND.CLAIM, 0, 5].map((kind) => w.move(c, at, B.addr, A, { kind })));
      w.post(P1, [w.move(c, at, B.addr, A)]);
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr, { v: 1 }), expect(same(rules(r), ["0:1:0:claim", "2:1:0:move"]), rules(r).join())) };
    },
  },
  {
    name: "rule/does-not-open",
    about: "an entry at an awaited tag whose bytes were changed after sealing does not open: it is judged, changes nothing, and is not tried as a claim",
    run: () => {
      const { w, c } = withTicket("rule/does-not-open");
      const bad = w.move(c, { n: 0, v: 0 }, B.addr, A);
      bad[100] = bad[100]! ^ 1;
      const badOrg = w.voidE(c, 0, W.issuer);
      badOrg[33] = badOrg[33]! ^ 0x80;
      w.post(P1, { 4: bad, 6: badOrg });
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr, { v: 0 }), expect(r.tried === 48 && ticket(r, 0)!.lastTouch === 1, `tried ${r.tried}`)) };
    },
  },
  {
    name: "rule/bad-signature",
    about: "a move or a void at an awaited tag whose signature is not valid (s above n/2) changes nothing; the same entries signed properly apply",
    run: () => {
      const { w, c } = withTicket("rule/bad-signature");
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A, { badS: true }), w.voidE(c, 0, W.issuer, { badS: true })]);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr, { v: 1 }), expect(same(rules(r), ["0:1:0:claim", "2:1:0:move"]), rules(r).join())) };
    },
  },
  {
    name: "rule/move-field-tests",
    about: "a move by another key, to owner zero, with ref zero or a reserved flag changes nothing; one with flags 1 locks the ticket",
    run: () => {
      const { w, c } = withTicket("rule/move-field-tests");
      const at = { n: 0, v: 0 };
      w.post(P1, [
        w.move(c, at, B.addr, B),
        w.move(c, at, ZERO20, A),
        w.move(c, at, B.addr, A, { ref: ZERO32 }),
        w.move(c, at, B.addr, A, { flags: 2 }),
        w.move(c, at, B.addr, A, { flags: 1 }),
      ]);
      w.post(P1, [w.move(c, { n: 0, v: 1 }, C.addr, B)]);
      return { input: w.input(), check: (r) => owned(r, 0, B.addr, { v: 1, flags: 1 }) };
    },
  },
  {
    name: "rule/locked-ticket-reissued",
    about: "a locked ticket does not move; the account's key reissues it unlocked, and the new owner's move runs under the new number",
    run: () => {
      const { w, c } = withTicket("rule/locked-ticket-reissued", SLOT.gift, A.addr, { flags: 1 });
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(P1, [w.reissue(c, 0, B.addr, W.issuer)]);
      w.post(B, [w.move(c, { n: 0, v: 0 }, C.addr, B), w.move(c, { n: 1, v: 0 }, C.addr, B)]);
      return { input: w.input(), check: (r) => owned(r, 0, C.addr, { n: 1, v: 1 }) };
    },
  },
  {
    name: "rule/locked-class",
    about: "a ticket of a LOCKED class never moves, not even to RETURN",
    run: () => {
      const { w, c } = withTicket("rule/locked-class", SLOT.locked);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A), w.move(c, { n: 0, v: 0 }, RETURN_ADDRESS, A)]);
      return { input: w.input(), check: (r) => owned(r, SLOT.locked, A.addr, { v: 0 }) };
    },
  },
  {
    name: "rule/exchange-only",
    about: "an exchange-only ticket moves only to RETURN",
    run: () => {
      const { w, c } = withTicket("rule/exchange-only", SLOT.exchange);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A), w.move(c, { n: 0, v: 0 }, RETURN_ADDRESS, A)]);
      return { input: w.input(), check: (r) => status(r, SLOT.exchange, "returned", { v: 1 }) };
    },
  },
  {
    name: "rule/cutoff",
    about: "a move at the transfer cutoff applies; one after it does not",
    run: () => {
      const { w, c } = withTicket("rule/cutoff");
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)], CUTOFF);
      w.post(P1, [w.move(c, { n: 0, v: 1 }, C.addr, B)], CUTOFF + 1n);
      return { input: w.input(), check: (r) => owned(r, 0, B.addr, { v: 1 }) };
    },
  },
  {
    name: "rule/max-moves",
    about: "class 1 allows 2 moves: the third does not apply, a move to RETURN after the limit does",
    run: () => {
      const { w, c } = withTicket("rule/max-moves");
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(P1, [w.move(c, { n: 0, v: 1 }, C.addr, B)]);
      w.post(P1, [w.move(c, { n: 0, v: 2 }, A.addr, C), w.move(c, { n: 0, v: 2 }, RETURN_ADDRESS, C)]);
      return { input: w.input(), check: (r) => status(r, 0, "returned", { v: 3 }) };
    },
  },
  {
    name: "rule/no-moves-class",
    about: "class 4 allows 0 moves: a gift does not apply, a move to RETURN does",
    run: () => {
      const { w, c } = withTicket("rule/no-moves-class", SLOT.noMoves);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, RETURN_ADDRESS, A)]);
      return { input: w.input(), check: (r) => status(r, SLOT.noMoves, "returned", { v: 1 }) };
    },
  },
  {
    name: "rule/void-fields",
    about: "a void with a non-zero owner, ref or flags changes nothing; the account's key's clean void applies (n + 1, void)",
    run: () => {
      const { w, c } = withTicket("rule/void-fields");
      w.post(P1, [w.voidE(c, 0, W.issuer, { owner: B.addr }), w.voidE(c, 0, W.issuer, { ref: w.ref("x") }), w.voidE(c, 0, W.issuer, { flags: 1 }), w.voidE(c, 0, W.issuer)]);
      return { input: w.input(), check: (r) => (status(r, 0, "void", { n: 1, v: 0 }), expect(same(rules(r), ["0:1:0:claim", "1:4:0:void"]), rules(r).join())) };
    },
  },
  {
    name: "rule/void-delegates",
    about: "a delegate with the VOID scope voids until its notAfter; past it, or with only the REISSUE scope, or a stranger, nothing",
    run: () => {
      const w = std("rule/void-delegates", {
        delegates: [
          { key: W.delegate.addr, scopes: SCOPE.VOID, notAfter: T0 + 2n * WINDOW },
          { key: W.delegate2.addr, scopes: SCOPE.REISSUE, notAfter: T0 + 30n * DAY },
        ],
      });
      const c0 = w.claim(0, A.addr, W.witness);
      const c1 = w.claim(1, A.addr, W.witness);
      const c2 = w.claim(2, A.addr, W.witness);
      w.post(P1, [c0.entry, c1.entry, c2.entry]);
      w.post(P1, [w.voidE(c0, 0, W.delegate), w.voidE(c1, 0, W.delegate2), w.voidE(c2, 0, W.stranger)]);
      w.post(P1, [w.voidE(c1, 0, W.delegate), w.voidE(c2, 0, W.delegate)]);
      return { input: w.input(), check: (r) => (status(r, 0, "void"), owned(r, 1, A.addr), owned(r, 2, A.addr)) };
    },
  },
  {
    name: "rule/void-delegate-cap",
    about: "a delegate's power ends 400 days after the version's time even when its notAfter is later",
    run: () => {
      const w = std("rule/void-delegate-cap");
      const c0 = w.claim(0, A.addr, W.witness);
      const c1 = w.claim(1, A.addr, W.witness);
      w.post(P1, [c0.entry, c1.entry]);
      w.post(P1, [w.voidE(c0, 0, W.delegate2)], T0 + 400n * DAY);
      w.post(P1, [w.voidE(c1, 0, W.delegate2)], T0 + 400n * DAY + 1n);
      return { input: w.input(), check: (r) => (status(r, 0, "void"), owned(r, 1, A.addr)) };
    },
  },
  {
    name: "rule/void-any-status",
    about: "a void applies to a returned ticket and to a void one (n + 1 again)",
    run: () => {
      const { w, c } = withTicket("rule/void-any-status");
      w.post(P1, [w.move(c, { n: 0, v: 0 }, RETURN_ADDRESS, A)]);
      w.post(P1, [w.voidE(c, 0, W.issuer)]);
      w.post(P1, [w.voidE(c, 1, W.issuer)]);
      return { input: w.input(), check: (r) => status(r, 0, "void", { n: 2, v: 0 }) };
    },
  },
  {
    name: "rule/reissue-by-key",
    about: "the account's key reissues even an owned ticket: (n + 1, 0, owned, the new owner, its flags)",
    run: () => {
      const { w, c } = withTicket("rule/reissue-by-key");
      w.post(P1, [w.reissue(c, 0, B.addr, W.issuer, { flags: 1 })]);
      return { input: w.input(), check: (r) => owned(r, 0, B.addr, { n: 1, v: 0, flags: 1 }) };
    },
  },
  {
    name: "rule/reissue-by-delegate",
    about: "a delegate with the REISSUE scope reissues a void or returned ticket, never an owned one",
    run: () => {
      const w = std("rule/reissue-by-delegate");
      const c0 = w.claim(0, A.addr, W.witness);
      const c1 = w.claim(1, A.addr, W.witness);
      const c2 = w.claim(2, A.addr, W.witness);
      w.post(P1, [c0.entry, c1.entry, c2.entry]);
      w.post(P1, [w.voidE(c0, 0, W.issuer), w.move(c1, { n: 0, v: 0 }, RETURN_ADDRESS, A), w.reissue(c2, 0, B.addr, W.delegate)]);
      w.post(P1, [w.reissue(c0, 1, B.addr, W.delegate), w.reissue(c1, 0, C.addr, W.delegate), w.reissue(c2, 0, B.addr, W.delegate2)]);
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr, { n: 2 }), owned(r, 1, C.addr, { n: 1 }), owned(r, 2, A.addr, { n: 0 })) };
    },
  },
  {
    name: "rule/reissue-fields",
    about: "a reissue to owner zero or RETURN, with ref zero or a reserved flag changes nothing",
    run: () => {
      const { w, c } = withTicket("rule/reissue-fields");
      w.post(P1, [
        w.reissue(c, 0, ZERO20, W.issuer),
        w.reissue(c, 0, RETURN_ADDRESS, W.issuer),
        w.reissue(c, 0, B.addr, W.issuer, { ref: ZERO32 }),
        w.reissue(c, 0, B.addr, W.issuer, { flags: 0x10 }),
      ]);
      return { input: w.input(), check: (r) => owned(r, 0, A.addr, { n: 0 }) };
    },
  },
  {
    name: "rule/org-other-kinds",
    about: "at an organiser tag only Void and Reissue apply: a Move or a Claim there changes nothing",
    run: () => {
      const { w, c } = withTicket("rule/org-other-kinds");
      w.post(P1, [w.reissue(c, 0, B.addr, W.issuer, { kind: KIND.MOVE }), w.reissue(c, 0, B.addr, W.issuer, { kind: KIND.CLAIM })]);
      return { input: w.input(), check: (r) => (owned(r, 0, A.addr, { n: 0 }), expect(ticket(r, 0)!.lastTouch === 1, "touched")) };
    },
  },
  {
    name: "rule/reissue-new-tags",
    about: "after a reissue the ticket awaits the tags of its new number: a move at the old tag is tried as a claim, the new one applies",
    run: () => {
      const { w, c } = withTicket("rule/reissue-new-tags");
      w.post(P1, [w.reissue(c, 0, B.addr, W.issuer)]);
      w.post(P1, [w.move(c, { n: 0, v: 0 }, C.addr, B), w.move(c, { n: 1, v: 0 }, C.addr, B)]);
      return { input: w.input(), check: (r) => owned(r, 0, C.addr, { n: 1, v: 1 }) };
    },
  },
  // ------------------------------------------------------------------ versions and where the read stops
  {
    name: "version/invalid",
    about: "under a version that is not valid no batch counts and none is needed; a valid version after it counts again",
    run: () => {
      const w = std("version/invalid");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.terms(w.termsV2({ witnesses: [{ key: W.witness.addr, notAfter: CUTOFF, firstSlot: 0, slotCount: 0 }] }));
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.terms(w.termsV2());
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(same(rules(r), ["0:1:0:claim", "2:1:1:claim"]) && r.missingFrom === null && r.settled, rules(r).join()) };
    },
  },
  {
    name: "version/invalid-class-root",
    about: "a version whose class table is not the registered one is not valid",
    run: () => {
      const w = std("version/invalid-class-root");
      w.post(P1, []);
      const moved = w.termsV2();
      moved.classes = moved.classes.map((c) => (c.id === 5 ? { ...c, slotCount: 5 } : c));
      w.terms(moved);
      w.post(P1, [w.claim(14, A.addr, W.witness).entry]);
      return { input: w.input(), check: (r) => expect(r.tickets.length === 0 && r.tried === 25, "invalid") };
    },
  },
  {
    name: "version/unsupported",
    about: "a version this reader cannot judge (schema 3) stops the read at its fromBatch; later batches are not judged or needed",
    run: () => {
      const w = std("version/unsupported");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.terms(encodeTermsV2({ ...w.termsV2(), schema: 3 }));
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.eventUnsupportedFrom === 1 && r.evaluatedTo === 1 && r.missingFrom === null && same(slots(r), [0]) && r.settled, "unsupported") };
    },
  },
  {
    name: "version/unsupported-poster-kind",
    about: "a poster of a kind this reader does not know makes the version unsupported",
    run: () => {
      const w = std("version/unsupported-poster-kind");
      w.post(P1, []);
      w.terms(w.termsV2({ posters: [{ kind: 1, key: W.poster1.addr }] }));
      w.post(P1, []);
      return { input: w.input(), check: (r) => expect(r.eventUnsupportedFrom === 1 && r.evaluatedTo === 1, "unsupported") };
    },
  },
  {
    name: "version/unsupported-shadowed",
    about: "an unsupported version stops the read from its fromBatch even when a valid version from the same batch follows it in the list",
    run: () => {
      const w = std("version/unsupported-shadowed");
      w.post(P1, []);
      w.terms(encodeTermsV2({ ...w.termsV2(), schema: 3 }));
      w.terms(w.termsV2());
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      return { input: w.input(), check: (r) => expect(r.eventUnsupportedFrom === 1 && r.evaluatedTo === 1 && r.tickets.length === 0, "shadowed") };
    },
  },
  {
    name: "version/at-count",
    about: "a version from batch count (no batch after it yet) that is unsupported: the read covers every batch",
    run: () => {
      const w = std("version/at-count");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.terms(encodeTermsV2({ ...w.termsV2(), schema: 9 }));
      return { input: w.input(), check: (r) => expect(r.eventUnsupportedFrom === 1 && r.evaluatedTo === 1 && r.tickets.length === 1, "at count") };
    },
  },
  {
    name: "version/claim-key-unknown",
    about: "a version with another claim key stops a reader that holds only the first: claimKeyUnknownFrom, not settled",
    run: () => {
      const w = std("version/claim-key-unknown");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      const other = claimKeyOf(w.eventKey, testBytes32("v2/version/claim-key-unknown/rotated"));
      w.terms(w.termsV2({ claimKey: new Uint8Array([1, ...other.public]) }));
      w.post(P1, [w.claim(1, A.addr, W.witness, { sealTo: other.public }).entry]);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.claimKeyUnknownFrom === 1 && r.evaluatedTo === 1 && !r.settled && r.missingFrom === null && r.tickets.length === 1, "unknown") };
    },
  },
  {
    name: "version/claim-key-unknown-and-unsupported",
    about: "both stops: the read ends at the earlier of the two",
    run: () => {
      const w = std("version/claim-key-unknown-and-unsupported");
      w.post(P1, []);
      w.post(P1, []);
      w.terms(encodeTermsV2({ ...w.termsV2(), schema: 3 }));
      w.post(P1, []);
      const other = claimKeyOf(w.eventKey, testBytes32("v2/claim-key-unknown-and-unsupported/rotated"));
      w.terms(w.termsV2({ claimKey: new Uint8Array([1, ...other.public]) }));
      w.post(P1, []);
      return { input: w.input(), check: (r) => expect(r.eventUnsupportedFrom === 2 && r.claimKeyUnknownFrom === 3 && r.evaluatedTo === 2, "both") };
    },
  },
  {
    name: "version/before-start",
    about: "batches before the event's first version are not the event's: not judged, their bytes not needed",
    run: () => {
      const w = new WorldV2("version/before-start");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [w.claim(2, A.addr, W.witness).entry]);
      w.markMissing(0);
      return { input: w.input(), check: (r) => expect(r.start === 2 && same(slots(r), [2]) && r.missingFrom === null && r.tried === 25, "start") };
    },
  },
  {
    name: "version/before-start-not-given",
    about: "with covered null, only the batches from the first version on must be given",
    run: () => {
      const w = new WorldV2("version/before-start-not-given");
      w.post(P1, []);
      w.setKey(W.issuer);
      w.terms(w.termsV2());
      w.post(P1, [w.claim(2, A.addr, W.witness).entry]);
      return { input: w.input({ batches: (b) => b.index >= 1 }), check: (r) => expect(r.start === 1 && same(slots(r), [2]), "start") };
    },
  },
  // ------------------------------------------------------------------ missing bytes
  {
    name: "missing/poster-batch",
    about: "a poster's batch whose bytes are missing stops the read: later batches are not judged",
    run: () => {
      const w = std("missing/poster-batch");
      w.post(P1, [w.claim(0, A.addr, W.witness).entry]);
      w.post(P1, []);
      w.post(P1, [w.claim(1, A.addr, W.witness).entry]);
      w.markMissing(1);
      return { input: w.input(), check: (r) => expect(r.missingFrom === 1 && r.evaluatedTo === 1 && !r.settled && same(slots(r), [0]), "missing") };
    },
  },
  {
    name: "missing/root-mismatch",
    about: "bytes that are not the batch the chain recorded are no bytes at all",
    run: () => {
      const w = std("missing/root-mismatch");
      w.post(P1, []);
      w.markCorrupted(0, 3500);
      return { input: w.input(), check: (r) => expect(r.missingFrom === 0, "missing") };
    },
  },
  {
    name: "missing/short",
    about: "a payload of 3,999 bytes is not a batch",
    run: () => {
      const w = std("missing/short");
      w.post(P1, []);
      w.markLength(0, 3999);
      return { input: w.input(), check: (r) => expect(r.missingFrom === 0, "missing") };
    },
  },
  {
    name: "missing/oversize",
    about: "a whole 4,096-byte chunk under its own true address is not a batch: a batch is 4,000 bytes",
    run: () => {
      const w = std("missing/oversize");
      w.post(P1, []);
      w.markOversize(0);
      return { input: w.input(), check: (r) => expect(r.missingFrom === 0, "missing") };
    },
  },
  // ------------------------------------------------------------------ coverage
  {
    name: "covered/nothing-yet",
    about: "covered empty and no batches: the account's key and the listed poster are needed from the first batch",
    run: () => {
      const { w } = withTicket("covered/nothing-yet");
      w.post(A, []);
      return {
        input: w.input({ covered: [], batches: () => false }),
        check: (r) => expect(same(r.needPosters.map(hex), [W.issuer.addr, P1.addr].map(hex).sort()) && r.uncoveredFrom === 0 && !r.settled && r.tickets.length === 0, "nothing"),
      };
    },
  },
  {
    name: "covered/owner-from-claim",
    about: "the posters' batches show an owner: its batches are needed from the batch after the claim",
    run: () => {
      const w = std("covered/owner-from-claim");
      w.post(P1, []);
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      const keys = [W.issuer.addr, P1.addr];
      return {
        input: w.input({ covered: keys, batches: (b) => keys.some((k) => equal(k, b.poster)) }),
        check: (r) => expect(same(r.needPosters.map(hex), [hex(A.addr)]) && r.uncoveredFrom === 2 && !r.settled, `${r.needPosters.map(hex)} ${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "covered/owner-from-move",
    about: "with the owner's batches the move shows the next owner, needed from the batch after the move",
    run: () => {
      const w = std("covered/owner-from-move");
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(W.stranger, []);
      const keys = [W.issuer.addr, P1.addr, A.addr];
      return {
        input: w.input({ covered: keys, batches: (b) => keys.some((k) => equal(k, b.poster)) }),
        check: (r) => expect(same(r.needPosters.map(hex), [hex(B.addr)]) && r.uncoveredFrom === 2, `${r.needPosters.map(hex)} ${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "covered/return-not-needed",
    about: "a move to RETURN makes no owner whose batches are needed",
    run: () => {
      const w = std("covered/return-not-needed");
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, RETURN_ADDRESS, A)]);
      const keys = [W.issuer.addr, P1.addr, A.addr];
      return {
        input: w.input({ covered: keys, batches: (b) => keys.some((k) => equal(k, b.poster)) }),
        check: (r) => expect(r.needPosters.length === 0 && r.uncoveredFrom === null && r.settled, "settled"),
      };
    },
  },
  {
    name: "covered/owner-from-reissue",
    about: "a reissue's new owner is needed from the batch after it",
    run: () => {
      const { w, c } = withTicket("covered/owner-from-reissue");
      w.post(P1, []);
      w.post(P1, [w.reissue(c, 0, C.addr, W.issuer)]);
      const keys = [W.issuer.addr, P1.addr, A.addr];
      return {
        input: w.input({ covered: keys, batches: (b) => keys.some((k) => equal(k, b.poster)) }),
        check: (r) => expect(same(r.needPosters.map(hex), [hex(C.addr)]) && r.uncoveredFrom === 3, `${r.needPosters.map(hex)} ${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "covered/later-poster-and-key",
    about: "a poster of a later version and a later account key are needed from their fromBatch; an invalid version's posters are not",
    run: () => {
      const w = std("covered/later-poster-and-key");
      w.post(P1, []);
      w.post(P1, []);
      w.terms(w.termsV2({ posters: [{ kind: 0, key: W.poster3.addr }], witnesses: [{ key: W.witness.addr, notAfter: CUTOFF, firstSlot: 0, slotCount: 0 }] }));
      w.post(P1, []);
      w.terms(w.termsV2({ posters: [{ kind: 0, key: W.poster2.addr }] }));
      w.post(W.poster2, []);
      w.setKey(W.issuer2);
      w.post(W.poster2, []);
      const keys = [W.issuer.addr, P1.addr];
      return {
        input: w.input({ covered: keys, batches: (b) => keys.some((k) => equal(k, b.poster)) }),
        check: (r) => expect(same(r.needPosters.map(hex), [W.issuer2.addr, W.poster2.addr].map(hex).sort()) && r.uncoveredFrom === 3, `${r.needPosters.map(hex)} ${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "covered/before-start",
    about: "a key needed from before the first version is needed from the first version's batch",
    run: () => {
      const w = new WorldV2("covered/before-start");
      w.setKey(W.issuer);
      w.post(P1, []);
      w.post(P1, []);
      w.terms(w.termsV2());
      w.post(P1, []);
      return {
        input: w.input({ covered: [P1.addr], batches: (b) => equal(b.poster, P1.addr) }),
        check: (r) => expect(same(r.needPosters.map(hex), [hex(W.issuer.addr)]) && r.uncoveredFrom === 2, `${r.uncoveredFrom}`),
      };
    },
  },
  {
    name: "covered/complete",
    about: "every needed key fetched: settled, with the same tickets and entries as a read of the whole stream",
    run: () => {
      const w = std("covered/complete");
      const c = w.claim(0, A.addr, W.witness);
      w.post(P1, [c.entry]);
      w.post(A, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      w.post(W.stranger, []);
      w.post(B, [w.move(c, { n: 0, v: 1 }, C.addr, B)]);
      const keys = [W.issuer.addr, P1.addr, A.addr, B.addr, C.addr];
      const full = readEventV2(w.input());
      return {
        input: w.input({ covered: keys, batches: (b) => keys.some((k) => equal(k, b.poster)) }),
        check: (r) => {
          expect(r.settled && r.needPosters.length === 0, "settled");
          expect(same(readResultV2ToJson({ ...r, tried: 0 }), readResultV2ToJson({ ...full, tried: 0 })), "same as the full read");
        },
      };
    },
  },
  // ------------------------------------------------------------------ the rest of the result
  {
    name: "result/cancelled",
    about: "a cancelled event: the registry's flag and batch are reported; the read itself goes on",
    run: () => {
      const { w, c } = withTicket("result/cancelled");
      w.post(P1, []);
      w.cancel();
      w.post(P1, [w.move(c, { n: 0, v: 0 }, B.addr, A)]);
      return { input: w.input(), check: (r) => (owned(r, 0, B.addr), expect(r.cancelled && r.cancelledFromBatch === 2, "cancelled")) };
    },
  },
  {
    name: "result/empty-stream",
    about: "count 0: nothing to read, settled",
    run: () => {
      const w = std("result/empty-stream");
      return { input: w.input(), check: (r) => expect(r.evaluatedTo === 0 && r.settled && r.tickets.length === 0, "empty") };
    },
  },
  {
    name: "result/times-at-the-top",
    about:
      "a version's time and a batch's time of 2^256 - 1, the largest a time can be (one more is refused): read, and the checkpoint holds the version's pin over that time",
    run: () => {
      const w = std("result/times-at-the-top");
      w.post(P1, []);
      w.post(P1, []);
      const input = w.input();
      const top = (1n << 256n) - 1n;
      input.event.versions[0]!.time = top;
      input.batches[1]!.time = top;
      return {
        input,
        check: (r) => {
          expect(r.evaluatedTo === 2 && r.settled && r.resume !== null, "read to the end, with a checkpoint");
          expect(equal(r.resume!.versions[0]!.pin, versionPin(input.event.versions[0]!)), "the pin is over the top time");
        },
      };
    },
  },
  {
    name: "result/batch-numbers-at-the-top",
    about:
      "a second version and a second account key from batch 2^53 - 1, the largest a batch number can be (one more is refused), never reached: read, and the checkpoint holds the version's pin over that fromBatch",
    run: () => {
      const w = std("result/batch-numbers-at-the-top");
      w.post(P1, []);
      w.post(P1, []);
      const input = w.input();
      const top = 2 ** 53 - 1;
      input.event.versions = [input.event.versions[0]!, { ...input.event.versions[0]!, fromBatch: top }];
      input.event.keys = [...input.event.keys, { ...input.event.keys[0]!, fromBatch: top }];
      return {
        input,
        check: (r) => {
          expect(r.evaluatedTo === 2 && r.settled && r.resume !== null, "read to the end, with a checkpoint");
          expect(equal(r.resume!.versions[1]!.pin, versionPin(input.event.versions[1]!)), "the pin is over the top fromBatch");
        },
      };
    },
  },
];

export const readerV2Cases: Case[] = [...baseCases, ...seatCases];

/** Inputs the rule refuses, in both languages. Each is the JSON form, so a case can hold what the types cannot. */
function baseJson(name: string, covered: boolean): any {
  const w = std(name);
  w.post(P1, []);
  w.post(P1, []);
  w.post(P1, []);
  return readInputV2ToJson(w.input(covered ? { covered: [] } : {}));
}

/** The base input with its one version's terms emptied (schema 0, unsupported) and the given N. */
function unsupportedWithN(name: string, N: number): any {
  const j = baseJson(name, true);
  j.event.versions = [{ ...j.event.versions[0], terms: "0x" }];
  j.event.N = N;
  return j;
}

const baseThrowCases: ThrowCase[] = [
  { name: "refuse/count-negative", about: "count -1", input: () => ({ ...baseJson("refuse/1", true), count: -1, batches: [] }) },
  { name: "refuse/count-fraction", about: "count 2.5", input: () => ({ ...baseJson("refuse/2", true), count: 2.5, batches: [] }) },
  { name: "refuse/no-version", about: "no terms version", input: () => { const j = baseJson("refuse/3", false); j.event.versions = []; return j; } },
  {
    name: "refuse/versions-out-of-order",
    about: "versions with fromBatch 1 then 0",
    input: () => { const j = baseJson("refuse/4", false); j.event.versions = [{ ...j.event.versions[0], fromBatch: 1 }, j.event.versions[0]]; j.batches = j.batches.slice(1); return j; },
  },
  {
    name: "refuse/keys-out-of-order",
    about: "account keys with fromBatch 2 then 1",
    input: () => { const j = baseJson("refuse/5", false); j.event.keys = [{ ...j.event.keys[0], fromBatch: 2 }, { ...j.event.keys[0], fromBatch: 1 }]; return j; },
  },
  { name: "refuse/batch-twice", about: "batch 1 given twice", input: () => { const j = baseJson("refuse/6", true); j.batches = [j.batches[1], j.batches[1]]; return j; } },
  { name: "refuse/batches-descending", about: "batches 2 then 1", input: () => { const j = baseJson("refuse/7", true); j.batches = [j.batches[2], j.batches[1]]; return j; } },
  { name: "refuse/batch-at-count", about: "a batch with index count", input: () => { const j = baseJson("refuse/8", true); j.count = 2; return j; } },
  {
    name: "refuse/batch-index-negative",
    about: "a batch index of -1: a batch number is a whole number >= 0",
    input: () => { const j = baseJson("refuse/11", true); j.batches = [{ ...j.batches[0], index: -1 }, ...j.batches]; return j; },
  },
  { name: "refuse/batch-index-fraction", about: "a batch index of 0.5", input: () => { const j = baseJson("refuse/12", true); j.batches = [{ ...j.batches[0], index: 0.5 }, ...j.batches.slice(1)]; return j; } },
  { name: "refuse/poster-length", about: "a batch poster of 19 bytes", input: () => { const j = baseJson("refuse/13", false); j.batches[1].poster = j.batches[1].poster.slice(0, -2); return j; } },
  { name: "refuse/covered-key-length", about: "a covered key of 19 bytes", input: () => { const j = baseJson("refuse/14", true); j.covered = [j.batches[0].poster.slice(0, -2)]; return j; } },
  { name: "refuse/account-key-length", about: "an account key of 19 bytes", input: () => { const j = baseJson("refuse/15", false); j.event.keys[0].key = j.event.keys[0].key.slice(0, -2); return j; } },
  { name: "refuse/account-key-from-negative", about: "an account key from batch -1", input: () => { const j = baseJson("refuse/16", false); j.event.keys[0].fromBatch = -1; return j; } },
  { name: "refuse/version-from-negative", about: "a version from batch -1", input: () => { const j = baseJson("refuse/17", true); j.event.versions[0].fromBatch = -1; return j; } },
  { name: "refuse/version-from-fraction", about: "a version from batch 0.5", input: () => { const j = baseJson("refuse/18", true); j.event.versions[0].fromBatch = 0.5; return j; } },
  { name: "refuse/hint-length", about: "a hint of 31 bytes", input: () => { const j = baseJson("refuse/19", false); j.hints = [j.batches[0].root.slice(0, -2)]; return j; } },
  { name: "refuse/chain-id-negative", about: "chainId -1", reason: /^chainId/, input: () => { const j = baseJson("refuse/20", true); j.event.chainId = "-1"; return j; } },
  {
    name: "refuse/chain-id-too-wide",
    about: "chainId 2^256: the domain carries it as a uint256",
    reason: /^chainId/,
    input: () => { const j = baseJson("refuse/21", true); j.event.chainId = (1n << 256n).toString(); return j; },
  },
  // A decimal string has one form: no sign, no leading zero, at most 78 digits. "-0" and "007" write a chainId that is
  // fine (0, 7), so only the form refuses them.
  {
    name: "refuse/chain-id-minus-zero",
    about: 'chainId "-0": a sign is not in the decimal-string form, even on 0',
    reason: /^chainId is not a decimal string: "-0"$/,
    input: () => { const j = baseJson("refuse/38", true); j.event.chainId = "-0"; return j; },
  },
  {
    name: "refuse/chain-id-leading-zeros",
    about: 'chainId "007": a leading zero is not in the decimal-string form',
    reason: /^chainId is not a decimal string: "007"$/,
    input: () => { const j = baseJson("refuse/39", true); j.event.chainId = "007"; return j; },
  },
  {
    name: "refuse/chain-id-79-digits",
    about: "chainId 10^78, 79 digits: a decimal string has at most 78 (2^256 - 1 has 78)",
    reason: /^chainId is not a decimal string: "10{78}"$/,
    input: () => { const j = baseJson("refuse/40", true); j.event.chainId = `1${"0".repeat(78)}`; return j; },
  },
  // N alone: the only version is unsupported (empty terms read as schema 0), so no class table is checked against N.
  { name: "refuse/n-zero", about: "N 0: an event has at least one slot", reason: /^N /, input: () => unsupportedWithN("refuse/22", 0) },
  { name: "refuse/n-too-wide", about: "N 2^32: a slot number is a uint32", reason: /^N /, input: () => unsupportedWithN("refuse/23", 2 ** 32) },
  { name: "refuse/n-fraction", about: "N 1.5", reason: /^N /, input: () => unsupportedWithN("refuse/24", 1.5) },
  {
    name: "refuse/cancelled-not-boolean",
    about: "cancelled 1 (not true or false)",
    reason: /^cancelled is/,
    input: () => { const j = baseJson("refuse/25", true); j.event.cancelled = 1; return j; },
  },
  {
    name: "refuse/cancelled-from-negative",
    about: "cancelledFromBatch -1",
    reason: /^cancelledFromBatch/,
    input: () => { const j = baseJson("refuse/26", true); j.event.cancelledFromBatch = -1; return j; },
  },
  {
    name: "refuse/cancelled-from-fraction",
    about: "cancelledFromBatch 0.5",
    reason: /^cancelledFromBatch/,
    input: () => { const j = baseJson("refuse/27", true); j.event.cancelledFromBatch = 0.5; return j; },
  },
  // Times: a uint256 wherever they are signed or hashed. Each on a read that writes no checkpoint (covered [], keys
  // still needed), so nothing but the input's own check can refuse it.
  {
    name: "refuse/batch-time-negative",
    about: "a batch's time -1",
    // The JSON form has no sign, so it refuses -1 first; the reader's own check is test/reader-v2.test.ts's.
    reason: /^a batch's time is not a decimal string: "-1"$/,
    input: () => { const j = baseJson("refuse/28", true); j.batches[0].time = "-1"; return j; },
  },
  {
    name: "refuse/batch-time-too-wide",
    about: "a batch's time 2^256",
    reason: /^batch 0's time is not a whole number from 0 to 2\^256 - 1$/,
    input: () => { const j = baseJson("refuse/29", true); j.batches[0].time = (1n << 256n).toString(); return j; },
  },
  {
    name: "refuse/version-time-negative",
    about: "a version's time -1",
    reason: /^a version's time is not a decimal string: "-1"$/,
    input: () => { const j = baseJson("refuse/30", true); j.event.versions[0].time = "-1"; return j; },
  },
  {
    name: "refuse/version-time-too-wide",
    about: "a version's time 2^256: its pin holds it as a uint256",
    reason: /^version 0's time is not a whole number from 0 to 2\^256 - 1$/,
    input: () => { const j = baseJson("refuse/31", true); j.event.versions[0].time = (1n << 256n).toString(); return j; },
  },
  {
    name: "refuse/count-far-past-batches",
    about: "covered null, three batches given and count 2^53 - 1: refused by their number, before anything of count's size is built",
    reason: /^with covered = null, batches must hold every batch/,
    input: () => ({ ...baseJson("refuse/32", false), count: 2 ** 53 - 1 }),
  },
  // A batch number is at most 2^53 - 1 (6.2): above it a JavaScript reader cannot hold the value exactly.
  {
    name: "refuse/count-too-wide",
    about: "count 2^53",
    reason: /^count is not a batch number$/,
    input: () => ({ ...baseJson("refuse/34", true), count: 2 ** 53 }),
  },
  {
    name: "refuse/version-from-too-wide",
    about: "a second version from batch 2^53",
    reason: /^version 1's fromBatch is not a batch number$/,
    input: () => { const j = baseJson("refuse/35", true); j.event.versions = [j.event.versions[0], { ...j.event.versions[0], fromBatch: 2 ** 53 }]; return j; },
  },
  {
    name: "refuse/account-key-from-too-wide",
    about: "an account key from batch 2^53",
    reason: /^account key 0's fromBatch is not a batch number$/,
    input: () => { const j = baseJson("refuse/36", true); j.event.keys[0].fromBatch = 2 ** 53; return j; },
  },
  {
    name: "refuse/cancelled-from-too-wide",
    about: "cancelledFromBatch 2^53",
    reason: /^cancelledFromBatch is not a batch number$/,
    input: () => { const j = baseJson("refuse/37", true); j.event.cancelledFromBatch = 2 ** 53; return j; },
  },
  { name: "refuse/gap", about: "covered null and batch 1 not given", input: () => { const j = baseJson("refuse/9", false); j.batches = [j.batches[0], j.batches[2]]; return j; } },
  { name: "refuse/short", about: "covered null and the last batch not given", input: () => { const j = baseJson("refuse/10", false); j.batches = j.batches.slice(0, 2); return j; } },
  {
    name: "refuse/first-missing",
    about: "covered null and the first batch (index from) not given, every later one given",
    reason: /^with covered = null, batches must hold every batch/,
    input: () => { const j = baseJson("refuse/33", false); j.batches = j.batches.slice(1); return j; },
  },
];

export const readerV2ThrowCases: ThrowCase[] = [...baseThrowCases, ...seatThrowCases];

const NOTE =
  "Receipt Pool schema 2 reader-rule test vectors. Every key here is a TEST key derived from a public label; never use one for anything real.";

/** vectors/reader-v2.json: every case's input and the TypeScript reader's result, and the inputs it refuses. */
export function readerV2(): J {
  const names = new Set<string>();
  const unique = (n: string) => {
    if (names.has(n)) throw new Error(`duplicate case ${n}`);
    names.add(n);
  };
  const cases = readerV2Cases.map((c) => {
    unique(c.name);
    const built = c.run();
    const result = readEventV2(built.input);
    try {
      built.check(result);
    } catch (e) {
      if (e instanceof CaseFailure) throw new Error(`reader-v2 case ${c.name}: ${e.message}`);
      throw e;
    }
    return { name: c.name, about: c.about, input: readInputV2ToJson(built.input), output: readResultV2ToJson(result) };
  });
  const refused = readerV2ThrowCases.map((c) => {
    unique(c.name);
    const input = c.input();
    let threw = false;
    try {
      readEventV2(readInputV2FromJson(input));
    } catch (e) {
      threw = true;
      const message = e instanceof Error ? e.message : String(e);
      if (c.reason !== undefined && !c.reason.test(message)) {
        throw new Error(`reader-v2 refusal ${c.name}: refused for another reason: ${message}`);
      }
    }
    if (!threw) throw new Error(`reader-v2 refusal ${c.name}: the reader did not refuse it`);
    return { name: c.name, about: c.about, input };
  });
  const { resumed, resumeRefused } = resumeVectors((input, state) => readResultV2ToJson(readEventV2FromJson(input, state)));
  for (const c of [...resumed, ...resumeRefused] as { name: string }[]) unique(c.name);
  return { note: NOTE, cases, refused, resumed, resumeRefused };
}
