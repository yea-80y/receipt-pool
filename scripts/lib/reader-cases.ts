// Reader cases. Each builds a scenario and states, by hand, the state every slot must end in.
// The generator refuses to write a vector whose reader output differs from the hand-written
// expectation, so the vectors are checked against the rule as written, not just against this code.

import { SCOPE, encodeTerms, holderTag, orgTag, KIND, concat, type SlotStatus, type TermsV1 } from "../../src/index.ts";
import { CTX, DAY, K, Scenario, T0, WINDOW, testBytes32 } from "./fixtures.ts";
import {
  EXCHANGE,
  GIFT,
  LOCKED,
  baseTerms,
  claim,
  claimHighS,
  cls,
  delegate,
  flipByte,
  move,
  raw,
  reissue,
  standard,
  till,
  voidE,
  type Who,
} from "./build.ts";
import { MOVE_MODE } from "../../src/index.ts";

export type Exp =
  | { status: SlotStatus; owner?: Who; n?: number; v?: number; flags?: number; group?: number }
  | { unsupported: number }
  | { unverified: number };

export interface ReaderCaseOutput {
  sc: Scenario;
  expect: Record<number, Exp>;
  /** Number of entries the reader must apply, when the case pins it. */
  applied?: number;
  /** Slot openings given to the reader (default: all). */
  slots?: number[];
}

export interface ReaderCase {
  name: string;
  about: string;
  run(): ReaderCaseOutput;
}

const A = K.holderA;
const B = K.holderB;
const C = K.holderC;
const ISS = K.issuer;
const TILL = K.till;
const DEL = K.delegate;

const four = (name: string) => new Scenario({ name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] });

export const readerCases: ReaderCase[] = [
  {
    name: "claim-by-issuer",
    about: "A claim signed by the account's key makes the slot owned at epoch 0.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      return { sc, expect: { 0: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "claim-by-till-range",
    about: "A till's claim counts only inside its slot range: firstSlot <= i < firstSlot + slotCount.",
    run() {
      const sc = standard(four(this.name), { tills: [till(TILL, T0 + 30n * DAY, 0, 2)] });
      sc.post([claim(sc, 1, A, TILL), claim(sc, 2, B, TILL)]);
      return { sc, expect: { 1: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "till-not-after-boundary",
    about: "A till signs while time(b) <= notAfter: equal counts, one second later does not.",
    run() {
      const sc = standard(four(this.name), { tills: [till(TILL, T0 + 2n * WINDOW, 0, 4)] });
      sc.post([claim(sc, 0, A, TILL)], T0 + WINDOW);
      sc.post([claim(sc, 1, A, TILL)], T0 + 2n * WINDOW);
      sc.post([claim(sc, 2, A, TILL)], T0 + 2n * WINDOW + 1n);
      return { sc, expect: { 0: { status: "owned", owner: A }, 1: { status: "owned", owner: A } } };
    },
  },
  {
    name: "till-not-after-zero",
    about: "notAfter = 0 is a time like any other, never 'no limit': the till cannot sign; the account's key can.",
    run() {
      const sc = standard(four(this.name), { tills: [till(TILL, 0n, 0, 4)] });
      sc.post([claim(sc, 0, A, TILL), claim(sc, 1, B, ISS)]);
      return { sc, expect: { 1: { status: "owned", owner: B } } };
    },
  },
  {
    name: "gift-move",
    about: "In a gift class the owner moves the ticket to anyone: v rises.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      return { sc, expect: { 0: { status: "owned", owner: B, v: 1 } } };
    },
  },
  {
    name: "exchange-only",
    about: "exchangeOnly: a move to anyone but RETURN is ignored (even with maxMoves left) and does not use the tag; the return then lands.",
    run() {
      const sc = standard(four(this.name), {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 3), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      });
      sc.post([claim(sc, 2, A, ISS)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      return { sc, expect: { 2: { status: "returned", owner: "RETURN", v: 1 } }, applied: 2 };
    },
  },
  {
    name: "locked-class",
    about: "moveMode locked: no move, not even a return.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 3, A, ISS)]);
      sc.post([move(sc, 3, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 3, { n: 0, v: 0 }, "RETURN", A)]);
      return { sc, expect: { 3: { status: "owned", owner: A } } };
    },
  },
  {
    name: "locked-flag",
    about: "The locked flag in the state blocks every move, in any class.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS, { flags: 1 })]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, "RETURN", A)]);
      return { sc, expect: { 0: { status: "owned", owner: A, flags: 1 } } };
    },
  },
  {
    name: "max-moves",
    about: "maxMoves counts moves per epoch; a return is exempt and still raises v.",
    run() {
      const sc = standard(four(this.name), {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      });
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 0, { n: 0, v: 1 }, C, B)]);
      sc.post([move(sc, 0, { n: 0, v: 1 }, "RETURN", B)]);
      return { sc, expect: { 0: { status: "returned", owner: "RETURN", v: 2 } }, applied: 3 };
    },
  },
  {
    name: "max-moves-zero",
    about: "maxMoves = 0: no gift at all, the return still lands.",
    run() {
      const sc = standard(four(this.name), {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 0), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      });
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, "RETURN", A)]);
      return { sc, expect: { 0: { status: "returned", owner: "RETURN", v: 1 } } };
    },
  },
  {
    name: "transfer-cutoff",
    about: "Moves need time(b) <= transferCutoff (equal counts); claims are not bound by it.",
    run() {
      const sc = standard(four(this.name), { transferCutoff: T0 + 2n * WINDOW });
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS)], T0 + WINDOW);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)], T0 + 2n * WINDOW);
      sc.post([move(sc, 1, { n: 0, v: 0 }, B, A), claim(sc, 2, C, ISS)], T0 + 2n * WINDOW + 1n);
      return {
        sc,
        expect: {
          0: { status: "owned", owner: B, v: 1 },
          1: { status: "owned", owner: A },
          2: { status: "owned", owner: C },
        },
      };
    },
  },
  {
    name: "move-not-owner",
    about: "A move counts only if signed by the current owner.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, C, B), move(sc, 0, { n: 0, v: 0 }, C, ISS)]);
      return { sc, expect: { 0: { status: "owned", owner: A } } };
    },
  },
  {
    name: "returned-no-holder-tag",
    about: "A returned slot awaits no holder tag: nobody holds RETURN, so nothing moves it onward.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 2, A, ISS)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      sc.post([move(sc, 2, { n: 0, v: 1 }, B, A), move(sc, 2, { n: 0, v: 1 }, "RETURN", A)]);
      return { sc, expect: { 2: { status: "returned", owner: "RETURN", v: 1 } }, applied: 2 };
    },
  },
  {
    name: "void-then-delegate-reissue",
    about: "Void by the account's key, then reissue by a REISSUE delegate (allowed on a void slot).",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([voidE(sc, 0, 0, ISS)]);
      sc.post([reissue(sc, 0, 1, C, DEL)]);
      return { sc, expect: { 0: { status: "owned", owner: C, n: 2 } } };
    },
  },
  {
    name: "delegate-void-then-issuer-reissue",
    about: "Void by a VOID delegate, then reissue by the account's key.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([voidE(sc, 0, 0, DEL)]);
      sc.post([reissue(sc, 0, 1, B, ISS)]);
      return { sc, expect: { 0: { status: "owned", owner: B, n: 2 } } };
    },
  },
  {
    name: "reissue-by-status",
    about: "The account's key reissues in any status; a delegate only on void or returned.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([reissue(sc, 0, 0, B, DEL), reissue(sc, 2, 0, B, DEL)]);
      sc.post([reissue(sc, 0, 0, B, ISS), reissue(sc, 1, 0, C, ISS)]);
      return {
        sc,
        expect: { 0: { status: "owned", owner: B, n: 1 }, 1: { status: "owned", owner: C, n: 1 } },
        applied: 3,
      };
    },
  },
  {
    name: "delegate-scopes",
    about: "A delegate voids only with the VOID scope bit.",
    run() {
      const sc = standard(four(this.name), {
        delegates: [delegate(DEL, SCOPE.REISSUE, T0 + 30n * DAY), delegate(K.delegate2, SCOPE.VOID, T0 + 30n * DAY)],
      });
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS)]);
      sc.post([voidE(sc, 0, 0, DEL), voidE(sc, 1, 0, K.delegate2)]);
      return { sc, expect: { 0: { status: "owned", owner: A }, 1: { status: "void", n: 1 } } };
    },
  },
  {
    name: "delegate-400-day-cap",
    about: "A delegate's notAfter is read as at most version time + 400 days (equal counts).",
    run() {
      const sc = standard(four(this.name), { delegates: [delegate(DEL, SCOPE.VOID | SCOPE.REISSUE, T0 + 500n * DAY)] });
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS)], T0 + WINDOW);
      sc.post([voidE(sc, 0, 0, DEL)], T0 + 400n * DAY);
      sc.post([voidE(sc, 1, 0, DEL)], T0 + 400n * DAY + 1n);
      return { sc, expect: { 0: { status: "void", n: 1 }, 1: { status: "owned", owner: A } } };
    },
  },
  {
    name: "delegate-not-after",
    about: "A delegate past its own notAfter cannot reissue.",
    run() {
      const sc = standard(four(this.name), { delegates: [delegate(DEL, SCOPE.VOID | SCOPE.REISSUE, T0 + 2n * WINDOW)] });
      sc.post([claim(sc, 0, A, ISS)], T0 + WINDOW);
      sc.post([voidE(sc, 0, 0, ISS)], T0 + 2n * WINDOW);
      sc.post([reissue(sc, 0, 1, B, DEL)], T0 + 3n * WINDOW);
      return { sc, expect: { 0: { status: "void", n: 1 } } };
    },
  },
  {
    name: "void-fields",
    about: "A void needs owner = 0, ref = 0 and flags = 0; a broken void leaves the tag awaited.",
    run() {
      const sc = standard(four(this.name));
      const tag = orgTag(CTX, sc.eventKey, sc.secret(0), 1);
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([
        raw(sc, 0, tag, KIND.VOID, A, ISS, { ref: new Uint8Array(32) }),
        raw(sc, 0, tag, KIND.VOID, "ZERO", ISS),
        raw(sc, 0, tag, KIND.VOID, "ZERO", ISS, { ref: new Uint8Array(32), flags: 1 }),
        voidE(sc, 0, 0, ISS),
      ]);
      return { sc, expect: { 0: { status: "void", n: 1 } }, applied: 2 };
    },
  },
  {
    name: "claim-fields",
    about: "A claim needs owner not 0 and not RETURN, ref not 0, and no flag bit but bit 0.",
    run() {
      const sc = standard(four(this.name));
      sc.post([
        claim(sc, 0, A, ISS, { ref: new Uint8Array(32) }),
        claim(sc, 0, "RETURN", ISS),
        claim(sc, 0, "ZERO", ISS),
        claim(sc, 0, A, ISS, { flags: 2 }),
        claim(sc, 0, A, ISS, { flags: 3 }),
        claim(sc, 1, A, ISS, { flags: 1 }),
      ]);
      return { sc, expect: { 1: { status: "owned", owner: A, flags: 1 } }, applied: 1 };
    },
  },
  {
    name: "wrong-kind-at-tag",
    about: "Each tag family accepts its own kinds only; unknown kinds (0, 5) do nothing.",
    run() {
      const sc = standard(four(this.name));
      const h0 = holderTag(CTX, sc.eventKey, sc.secret(0), 0, 0);
      const o1 = orgTag(CTX, sc.eventKey, sc.secret(0), 1);
      sc.post([
        raw(sc, 0, o1, KIND.CLAIM, A, ISS),
        raw(sc, 0, h0, KIND.VOID, "ZERO", ISS, { ref: new Uint8Array(32) }),
        raw(sc, 0, h0, KIND.MOVE, A, ISS),
        raw(sc, 0, h0, KIND.REISSUE, A, ISS),
        raw(sc, 0, h0, 5, A, ISS),
        raw(sc, 0, h0, 0, A, ISS),
      ]);
      sc.post([claim(sc, 0, A, ISS)]);
      return { sc, expect: { 0: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "old-issuer-key",
    about: "key(b) is the last key with fromBatch <= b: the old key's entries landing after setKey are ignored; the new key can undo.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.setKey(K.issuer2);
      sc.post([claim(sc, 1, A, ISS), claim(sc, 2, B, K.issuer2)]);
      sc.post([voidE(sc, 0, 0, K.issuer2)]);
      return { sc, expect: { 0: { status: "void", n: 1 }, 2: { status: "owned", owner: B } } };
    },
  },
  {
    name: "update-applies-from-batch",
    about: "A version applies from its fromBatch on, never earlier; an ignored entry may be posted again and then count.",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] });
      sc.setKey(ISS);
      sc.terms(baseTerms(4, { classes: [cls(GIFT, MOVE_MODE.GIFT, 3)] }));
      const c = claim(sc, 2, A, ISS);
      sc.post([c]);
      sc.terms(baseTerms(4));
      sc.post([c]);
      return { sc, expect: { 2: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "offset-order",
    about: "Inside a batch, entries apply in offset order only: a move before its claim is ignored until posted again.",
    run() {
      const sc = standard(four(this.name));
      const m1 = move(sc, 1, { n: 0, v: 0 }, B, A);
      sc.post({ 3: claim(sc, 0, A, ISS), 7: move(sc, 0, { n: 0, v: 0 }, B, A), 4: m1, 9: claim(sc, 1, A, ISS) });
      const mid = sc.count;
      sc.post([m1]);
      void mid;
      return {
        sc,
        expect: { 0: { status: "owned", owner: B, v: 1 }, 1: { status: "owned", owner: B, v: 1 } },
        applied: 4,
      };
    },
  },
  {
    name: "duplicate-entry",
    about: "The same bytes twice: the second meets a tag no longer awaited and does nothing.",
    run() {
      const sc = standard(four(this.name));
      const c = claim(sc, 0, A, ISS);
      sc.post([c, c]);
      sc.post([c]);
      return { sc, expect: { 0: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "same-slot-secret",
    about: "Two slots with the same slotHash are one slot: one state, kept under the lowest index.",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, GIFT, GIFT], sameSecretAs: { 3: 1 } });
      standard(sc);
      sc.post([claim(sc, 1, A, ISS)]);
      sc.post([move(sc, 3, { n: 0, v: 0 }, B, A)]);
      return {
        sc,
        expect: {
          1: { status: "owned", owner: B, v: 1, group: 1 },
          3: { status: "owned", owner: B, v: 1, group: 1 },
        },
        applied: 2,
      };
    },
  },
  {
    name: "after-cancel",
    about: "Cancel changes no slot state and readers keep evaluating.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.cancel();
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      return { sc, expect: { 0: { status: "owned", owner: B, v: 1 } } };
    },
  },
  {
    name: "high-s",
    about: "A signature with s above n/2 is not valid, whatever plain ecrecover returns for it.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claimHighS(sc, 0, A, ISS), claim(sc, 1, A, ISS)]);
      return { sc, expect: { 1: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "iv-check",
    about: "A body that does not reproduce its synthetic IV is ignored; the tag stays awaited.",
    run() {
      const sc = standard(four(this.name));
      const c = claim(sc, 0, A, ISS);
      sc.post([flipByte(c, 32), flipByte(c, 50), flipByte(c, 159)]);
      sc.post([c]);
      return { sc, expect: { 0: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "missing-batch",
    about: "A reader that cannot get batch b stops there: every state from b on reads unverified; it never skips.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([claim(sc, 1, A, ISS)]);
      sc.post([claim(sc, 2, A, ISS)]);
      sc.markMissing(1);
      return { sc, expect: { 0: { unverified: 1 }, 1: { unverified: 1 }, 2: { unverified: 1 }, 3: { unverified: 1 } } };
    },
  },
  {
    name: "corrupted-batch",
    about: "Bytes that do not match batch(b).root count as missing.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([claim(sc, 1, A, ISS)]);
      sc.markCorrupted(1);
      return { sc, expect: { 0: { unverified: 1 }, 1: { unverified: 1 }, 2: { unverified: 1 }, 3: { unverified: 1 } } };
    },
  },
  {
    name: "batch-not-4000-bytes",
    about: "A payload that is not 4,000 bytes counts as missing, even when the root is its true chunk address.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.markOversize(0);
      return { sc, expect: { 0: { unverified: 0 }, 1: { unverified: 0 }, 2: { unverified: 0 }, 3: { unverified: 0 } } };
    },
  },
  {
    name: "before-registration",
    about: "State starts at the first version's fromBatch: entries in earlier batches are ignored.",
    run() {
      const sc = four(this.name);
      const c0 = claim(sc, 0, A, ISS);
      sc.post([c0, claim(sc, 1, A, ISS)]);
      standard(sc);
      sc.post([c0]);
      return { sc, expect: { 0: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "invalid-version-in-force",
    about: "While a schema-1 version that is not VALID is in force no entry is valid; state continues from the next valid version.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.terms(concat(encodeTerms(baseTerms(4)), new Uint8Array(32)));
      const c1 = claim(sc, 1, A, ISS);
      const m0 = move(sc, 0, { n: 0, v: 0 }, B, A);
      sc.post([c1, m0]);
      sc.terms(baseTerms(4));
      sc.post([c1, m0]);
      return {
        sc,
        expect: { 0: { status: "owned", owner: B, v: 1 }, 1: { status: "owned", owner: A } },
        applied: 3,
      };
    },
  },
  {
    name: "schema-short-bytes",
    about: "Terms shorter than 64 bytes read as schema 0: the whole event is unsupported from that version, for good.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.terms(new Uint8Array(10).fill(1));
      sc.post([claim(sc, 1, A, ISS)]);
      return { sc, expect: Object.fromEntries([0, 1, 2, 3].map((i) => [i, { unsupported: 1 }])) };
    },
  },
  {
    name: "schema-wrong-first-word",
    about: "A first word other than 0x20 reads as schema 0, so unsupported (not merely invalid).",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      const t = encodeTerms(baseTerms(4));
      t[31] = 0x40;
      sc.terms(t);
      sc.post([claim(sc, 1, A, ISS)]);
      return { sc, expect: Object.fromEntries([0, 1, 2, 3].map((i) => [i, { unsupported: 1 }])) };
    },
  },
  {
    name: "schema-2-then-1",
    about: "Schema 2 then schema 1 again: the event stays unsupported from the schema-2 version.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.terms({ ...baseTerms(4), schema: 2 });
      sc.post([claim(sc, 1, A, ISS)]);
      sc.terms(baseTerms(4));
      sc.post([claim(sc, 2, A, ISS)]);
      return { sc, expect: Object.fromEntries([0, 1, 2, 3].map((i) => [i, { unsupported: 1 }])) };
    },
  },
  {
    name: "invalid-version-names-pay-mode-1",
    about: "payMode is read only from VALID versions: an invalid schema-1 version naming payMode 1 makes nothing unsupported.",
    run() {
      const sc = standard(four(this.name));
      const bad: TermsV1 = baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, 3, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      });
      sc.terms(bad);
      const c0 = claim(sc, 0, A, ISS);
      sc.post([c0]);
      sc.terms(baseTerms(4));
      sc.post([c0]);
      return { sc, expect: { 0: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "pay-mode-1",
    about: "A VALID version giving a class payMode 1 makes that class's slots unsupported from its fromBatch; other classes go on.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.terms(baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      }));
      sc.post([claim(sc, 1, A, ISS), claim(sc, 2, B, ISS)]);
      return { sc, expect: { 0: { unsupported: 1 }, 1: { unsupported: 1 }, 2: { status: "owned", owner: B } } };
    },
  },
  {
    name: "pay-mode-1-then-0",
    about: "A slot whose class had payMode 1 in any earlier version stays unsupported.",
    run() {
      const sc = standard(four(this.name));
      sc.terms(baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      }));
      sc.post([claim(sc, 3, C, ISS)]);
      sc.terms(baseTerms(4));
      sc.post([claim(sc, 0, A, ISS)]);
      return { sc, expect: { 0: { unsupported: 0 }, 1: { unsupported: 0 }, 3: { status: "owned", owner: C } } };
    },
  },
  {
    name: "reissue-fields",
    about: "A reissue needs owner not 0 and not RETURN, ref not 0, no reserved flag bits.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([
        reissue(sc, 0, 0, "RETURN", ISS),
        reissue(sc, 0, 0, "ZERO", ISS),
        reissue(sc, 0, 0, B, ISS, { ref: new Uint8Array(32) }),
        reissue(sc, 0, 0, B, ISS, { flags: 2 }),
        reissue(sc, 0, 0, B, ISS, { flags: 1 }),
      ]);
      return { sc, expect: { 0: { status: "owned", owner: B, n: 1, flags: 1 } }, applied: 2 };
    },
  },
  {
    name: "return-reissue-return",
    about: "Return, delegate reissue to a new owner (epoch 1), then that owner's return uses epoch-1 tags.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 2, A, ISS)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      sc.post([reissue(sc, 2, 0, B, DEL)]);
      sc.post([move(sc, 2, { n: 1, v: 0 }, "RETURN", B)]);
      return { sc, expect: { 2: { status: "returned", owner: "RETURN", n: 1, v: 1 } }, applied: 4 };
    },
  },
  {
    name: "till-removed",
    about: "A terms update that removes a till: its claims landing afterwards are ignored.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, TILL)]);
      sc.terms(baseTerms(4, { tills: [] }));
      sc.post([claim(sc, 1, B, TILL)]);
      return { sc, expect: { 0: { status: "owned", owner: A } } };
    },
  },
  {
    name: "void-unclaimed",
    about: "The organiser tag is always awaited: an unsold slot can be voided; a claim after that has no tag to meet.",
    run() {
      const sc = standard(four(this.name));
      sc.post([voidE(sc, 0, 0, ISS), voidE(sc, 1, 0, ISS)]);
      sc.post([claim(sc, 0, A, ISS), reissue(sc, 1, 1, C, ISS)]);
      return { sc, expect: { 0: { status: "void", n: 1 }, 1: { status: "owned", owner: C, n: 2 } } };
    },
  },
  {
    name: "two-versions-one-batch",
    about: "Two versions with the same fromBatch: the later one is T(b).",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] });
      sc.setKey(ISS);
      sc.terms(baseTerms(4, { classes: [cls(GIFT, MOVE_MODE.GIFT, 0)] }));
      sc.terms(baseTerms(4));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      return { sc, expect: { 0: { status: "owned", owner: B, v: 1 } } };
    },
  },
  {
    name: "return-keeps-entry-flags",
    about: "A return's state is owner RETURN with the move entry's flags (here the locked bit).",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, "RETURN", A, { flags: 1 })]);
      return { sc, expect: { 0: { status: "returned", owner: "RETURN", v: 1, flags: 1 } }, applied: 2 };
    },
  },
  {
    name: "return-after-cutoff",
    about: "time(b) <= transferCutoff binds returns too; only maxMoves exempts them.",
    run() {
      const sc = standard(four(this.name), { transferCutoff: T0 + 2n * WINDOW });
      sc.post([claim(sc, 2, A, ISS)], T0 + WINDOW);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)], T0 + 2n * WINDOW + 1n);
      return { sc, expect: { 2: { status: "owned", owner: A } }, applied: 1 };
    },
  },
  {
    name: "schema-2-shadowed",
    about: "A schema-2 version shadowed by a schema-1 version at the same fromBatch still makes the event unsupported.",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] });
      sc.setKey(ISS);
      sc.terms({ ...baseTerms(4), schema: 2 });
      sc.terms(baseTerms(4));
      sc.post([claim(sc, 0, A, ISS)]);
      return { sc, expect: Object.fromEntries([0, 1, 2, 3].map((i) => [i, { unsupported: 0 }])) };
    },
  },
  {
    name: "schema-2-at-count",
    about: "A schema-2 update with no batch after it yet: the event already reads unsupported from count.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.terms({ ...baseTerms(4), schema: 2 });
      return { sc, expect: Object.fromEntries([0, 1, 2, 3].map((i) => [i, { unsupported: 1 }])) };
    },
  },
  {
    name: "same-secret-lowest-index",
    about: "Two slots with one slotHash are read through the lower index: its class and its place in a till's range.",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, GIFT, 9], sameSecretAs: { 3: 1 } });
      standard(sc, { tills: [till(TILL, T0 + 30n * DAY, 2, 2)] });
      sc.post([claim(sc, 3, A, TILL), claim(sc, 2, B, TILL)]);
      sc.post([claim(sc, 3, C, ISS)]);
      sc.post([move(sc, 3, { n: 0, v: 0 }, A, C)]);
      return {
        sc,
        expect: {
          1: { status: "owned", owner: A, v: 1, group: 1 },
          2: { status: "owned", owner: B },
          3: { status: "owned", owner: A, v: 1, group: 1 },
        },
        applied: 3,
      };
    },
  },
  {
    name: "delegate-cap-per-version",
    about: "The 400-day cap counts from the time of the version in force: a delegate carried into a later version gets that version's cap.",
    run() {
      const terms = baseTerms(4, { delegates: [delegate(DEL, SCOPE.VOID | SCOPE.REISSUE, T0 + 500n * DAY)] });
      const sc = standard(four(this.name), terms);
      sc.post([claim(sc, 0, A, ISS)], T0 + WINDOW);
      sc.terms(terms, T0 + 300n * DAY);
      sc.post([voidE(sc, 0, 0, DEL)], T0 + 401n * DAY);
      return { sc, expect: { 0: { status: "void", n: 1 } }, applied: 2 };
    },
  },
  {
    name: "holder-view",
    about: "A holder's reader with one slot opening reaches the same state for that slot as the organiser's.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS)]);
      sc.post([move(sc, 1, { n: 0, v: 0 }, B, A)]);
      return { sc, slots: [1], expect: { 1: { status: "owned", owner: B, v: 1 } } };
    },
  },
  {
    name: "offsets-0-and-24",
    about: "Every offset is an entry place: the first (0, also the stamp place) and the last (24) included.",
    run() {
      const sc = standard(four(this.name));
      sc.post({ 0: claim(sc, 0, A, ISS), 24: claim(sc, 1, B, ISS) });
      return { sc, expect: { 0: { status: "owned", owner: A }, 1: { status: "owned", owner: B } }, applied: 2 };
    },
  },
  {
    name: "class-id-four-bytes",
    about: "The class id is attrs bytes 0-3, big-endian; bytes 4-31 do not matter. A class id sharing only its low byte with a class in the terms is not in them.",
    run() {
      const BIG = 0x01020304;
      const sc = new Scenario({
        name: this.name,
        slotClasses: [BIG, 0x04, BIG, LOCKED],
        attrsRest: { 0: testBytes32("opaque-attrs/0").slice(0, 28), 1: testBytes32("opaque-attrs/1").slice(0, 28) },
      });
      standard(sc, { classes: [cls(LOCKED, MOVE_MODE.LOCKED, 0), cls(BIG, MOVE_MODE.GIFT, 3)] });
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, B, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, C, A)]);
      return { sc, expect: { 0: { status: "owned", owner: C, v: 1 } }, applied: 2 };
    },
  },
  {
    name: "move-fields",
    about: "A move needs new owner not 0, ref not 0 and no flag bit but bit 0; a broken move leaves the tag awaited. A move's locked bit then locks the ticket.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      const at = { n: 0, v: 0 };
      sc.post([
        move(sc, 0, at, "ZERO", A),
        move(sc, 0, at, B, A, { ref: new Uint8Array(32) }),
        move(sc, 0, at, B, A, { flags: 2 }),
        move(sc, 0, at, B, A, { flags: 1 }),
        move(sc, 0, { n: 0, v: 1 }, C, B),
      ]);
      return { sc, expect: { 0: { status: "owned", owner: B, v: 1, flags: 1 } }, applied: 2 };
    },
  },
  {
    name: "delegate-reissue-scope",
    about: "A delegate reissues only with the REISSUE scope bit: a VOID-only delegate's reissue of a void slot is ignored; a REISSUE-only delegate's applies.",
    run() {
      const sc = standard(four(this.name), {
        delegates: [delegate(DEL, SCOPE.VOID, T0 + 30n * DAY), delegate(K.delegate2, SCOPE.REISSUE, T0 + 30n * DAY)],
      });
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([voidE(sc, 0, 0, DEL)]);
      sc.post([reissue(sc, 0, 1, B, DEL), reissue(sc, 0, 1, C, K.delegate2)]);
      return { sc, expect: { 0: { status: "owned", owner: C, n: 2 } }, applied: 3 };
    },
  },
  {
    name: "missing-class-blocks-void-reissue",
    about: "While a slot's class is missing from T(b), its voids and reissues are ignored too; the same bytes count once the class is back.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS)]);
      sc.terms(baseTerms(4, { classes: [cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)] }));
      const v0 = voidE(sc, 0, 0, ISS);
      const r1 = reissue(sc, 1, 0, B, ISS);
      sc.post([v0, r1]);
      sc.terms(baseTerms(4));
      sc.post([v0, r1]);
      return { sc, expect: { 0: { status: "void", n: 1 }, 1: { status: "owned", owner: B, n: 1 } }, applied: 4 };
    },
  },
  {
    name: "invalid-terms-blocks-void-reissue",
    about: "While a schema-1 version that is not VALID is in force, voids and reissues are ignored too; the same bytes count under the next valid version.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS)]);
      sc.terms(concat(encodeTerms(baseTerms(4)), new Uint8Array(32)));
      const v0 = voidE(sc, 0, 0, ISS);
      const r1 = reissue(sc, 1, 0, B, ISS);
      sc.post([v0, r1]);
      sc.terms(baseTerms(4));
      sc.post([v0, r1]);
      return { sc, expect: { 0: { status: "void", n: 1 }, 1: { status: "owned", owner: B, n: 1 } }, applied: 4 };
    },
  },
  {
    name: "pay-mode-1-shadowed",
    about: "A VALID version giving a class payMode 1, shadowed by another at the same fromBatch, still makes that class unsupported from there.",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] });
      sc.setKey(ISS);
      sc.terms(baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      }));
      sc.terms(baseTerms(4));
      sc.post([claim(sc, 0, A, ISS), claim(sc, 2, B, ISS)]);
      return { sc, expect: { 0: { unsupported: 0 }, 1: { unsupported: 0 }, 2: { status: "owned", owner: B } }, applied: 1 };
    },
  },
  {
    name: "pay-mode-1-at-count",
    about: "A VALID payMode-1 version with no batch after it yet: that class already reads unsupported from count.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS), claim(sc, 2, B, ISS)]);
      sc.terms(baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      }));
      return { sc, expect: { 0: { unsupported: 1 }, 1: { unsupported: 1 }, 2: { status: "owned", owner: B } }, applied: 2 };
    },
  },
  {
    name: "max-moves-per-epoch",
    about: "maxMoves counts per epoch: after a reissue v starts again at 0 and a new gift counts.",
    run() {
      const sc = standard(four(this.name), {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      });
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 0, { n: 0, v: 1 }, C, B), reissue(sc, 0, 0, C, ISS)]);
      sc.post([move(sc, 0, { n: 1, v: 0 }, A, C)]);
      return { sc, expect: { 0: { status: "owned", owner: A, n: 1, v: 1 } }, applied: 4 };
    },
  },
  {
    name: "org-entries-any-status",
    about: "The organiser tag is awaited in every status: a void slot can be voided again, a returned slot voided, and the account's key reissues a returned slot.",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS), claim(sc, 1, A, ISS), claim(sc, 2, A, ISS)]);
      sc.post([voidE(sc, 0, 0, ISS), move(sc, 1, { n: 0, v: 0 }, "RETURN", A), move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      sc.post([voidE(sc, 0, 1, ISS), voidE(sc, 2, 0, ISS), reissue(sc, 1, 0, B, ISS)]);
      return {
        sc,
        expect: { 0: { status: "void", n: 2 }, 1: { status: "owned", owner: B, n: 1 }, 2: { status: "void", n: 1 } },
        applied: 9,
      };
    },
  },
  {
    name: "two-bodies-one-tag",
    about: "Two different valid entries at one awaited tag in one batch: the lower offset applies; the other meets a tag no longer awaited.",
    run() {
      const sc = standard(four(this.name));
      sc.post({ 2: claim(sc, 0, B, ISS), 5: claim(sc, 0, A, ISS) });
      return { sc, expect: { 0: { status: "owned", owner: B } }, applied: 1 };
    },
  },
  {
    name: "same-key-two-rows",
    about: "A key may appear in several till or delegate rows; any row that fits authorises.",
    run() {
      const sc = standard(four(this.name), {
        tills: [till(TILL, T0, 0, 4), till(TILL, T0 + 30n * DAY, 2, 2)],
        delegates: [delegate(DEL, SCOPE.VOID, T0 + 30n * DAY), delegate(DEL, SCOPE.REISSUE, T0 + 30n * DAY)],
      });
      sc.post([claim(sc, 0, A, TILL), claim(sc, 2, A, TILL), claim(sc, 1, B, ISS)]);
      sc.post([voidE(sc, 1, 0, DEL)]);
      sc.post([reissue(sc, 1, 1, C, DEL)]);
      return { sc, expect: { 1: { status: "owned", owner: C, n: 2 }, 2: { status: "owned", owner: A } }, applied: 4 };
    },
  },
  {
    name: "old-epoch-move",
    about: "After a reissue, the old owner's move at the old epoch's tag is never awaited again: ignored for good.",
    run() {
      const sc = standard(four(this.name));
      const old = move(sc, 0, { n: 0, v: 0 }, C, A);
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([reissue(sc, 0, 0, B, ISS)]);
      sc.post([old]);
      return { sc, expect: { 0: { status: "owned", owner: B, n: 1 } }, applied: 2 };
    },
  },
  {
    name: "two-gifts",
    about: "Moves follow one another: each new owner signs the next, at tag(i, n, v + 1).",
    run() {
      const sc = standard(four(this.name));
      sc.post([claim(sc, 0, A, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      sc.post([move(sc, 0, { n: 0, v: 1 }, C, B)]);
      return { sc, expect: { 0: { status: "owned", owner: C, v: 2 } }, applied: 3 };
    },
  },
  {
    name: "transfer-cutoff-zero",
    about: "transferCutoff = 0 is a time like any other, never 'no cut-off': no move counts after it, not even a return; claims still do.",
    run() {
      const sc = standard(four(this.name), { transferCutoff: 0n });
      sc.post([claim(sc, 0, A, ISS), claim(sc, 2, B, ISS)]);
      sc.post([move(sc, 0, { n: 0, v: 0 }, C, A), move(sc, 2, { n: 0, v: 0 }, "RETURN", B)]);
      return { sc, expect: { 0: { status: "owned", owner: A }, 2: { status: "owned", owner: B } }, applied: 2 };
    },
  },
];
