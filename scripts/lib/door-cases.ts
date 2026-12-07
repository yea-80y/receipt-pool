// Door cases: one lead device. Each states the verdict by hand.

import {
  SCOPE,
  encodeTicketQr,
  signDoorPass,
  signPromise,
  signRefuse,
  versionPin,
  type Bytes,
  type DoorPins,
  type SignedRefuse,
  type VerdictReason,
  type VerdictResult,
} from "../../src/index.ts";
import { CTX, DAY, K, Scenario, T0, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, WINDOW, ref, testBytes32, type TestKey } from "./fixtures.ts";
import { EXCHANGE, GIFT, LOCKED, baseTerms, claim, cls, delegate, move, reissue, standard, till, voidE } from "./build.ts";
import { MOVE_MODE } from "../../src/index.ts";

export function pinsOf(sc: Scenario): DoorPins {
  return {
    chainId: TEST_CHAIN_ID,
    pool: TEST_POOL,
    registry: TEST_REGISTRY,
    eventKey: sc.eventKey,
    account: K.account.addr,
    N: sc.N,
    root: sc.root,
    versions: sc.versions.map(versionPin),
    keys: sc.keys.map((k) => ({ ...k })),
  };
}

export interface PromiseSpec {
  signer: TestKey;
  epoch: number;
  expiresAt?: bigint;
  ref?: Bytes;
}

export function ticket(
  sc: Scenario,
  slot: number,
  owner: TestKey,
  p?: PromiseSpec,
  o: { passSigner?: TestKey; eventKey?: Bytes } = {},
): Bytes {
  const eventKey = o.eventKey ?? sc.eventKey;
  const doorPassSig = signDoorPass(CTX, (o.passSigner ?? owner).priv, { eventKey, slot, owner: owner.addr });
  if (!p) return encodeTicketQr({ eventKey, slot, owner: owner.addr, doorPassSig });
  const pr = p.ref ?? ref(`${sc.name}/promise/${slot}/${p.epoch}`);
  const expiresAt = p.expiresAt ?? T0 + 30n * DAY;
  const sig = signPromise(CTX, p.signer.priv, { eventKey, slot, epoch: p.epoch, owner: owner.addr, ref: pr, expiresAt });
  return encodeTicketQr({ eventKey, slot, owner: owner.addr, doorPassSig, promise: { epoch: p.epoch, ref: pr, expiresAt, sig } });
}

export function refusal(sc: Scenario, slot: number, epoch: number, signer: TestKey): SignedRefuse {
  const message = { eventKey: sc.eventKey, slot, epoch };
  return { message, sig: signRefuse(CTX, signer.priv, message) };
}

export interface DoorCaseOutput {
  sc: Scenario;
  /** The pass, taken when the case says (default: at the end, so everything is pinned). */
  pins?: DoorPins;
  qr: Bytes;
  refusals?: SignedRefuse[];
  admitted?: number[];
  deviceTime?: bigint;
  syncTime?: bigint;
  expect: {
    result: VerdictResult;
    reason: VerdictReason;
    listNotFinal?: boolean;
    syncStale?: boolean;
    eventChanged?: boolean;
  };
}

export interface DoorCase {
  name: string;
  about: string;
  run(): DoorCaseOutput;
}

const A = K.holderA;
const B = K.holderB;
const ISS = K.issuer;
const TILL = K.till;
const DEL = K.delegate;

const four = (name: string) => standard(new Scenario({ name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] }));
const tillPromise = { signer: TILL, epoch: 0 };

export const doorCases: DoorCase[] = [
  {
    name: "on-chain",
    about: "The stream says this owner holds the slot: admit, on chain.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return { sc, qr: ticket(sc, 0, A, tillPromise), expect: { result: "admit", reason: "on-chain" } };
    },
  },
  {
    name: "already-in",
    about: "One admission per slot.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return { sc, qr: ticket(sc, 0, A, tillPromise), admitted: [0], expect: { result: "refuse", reason: "already-in" } };
    },
  },
  {
    name: "another-owner",
    about: "The slot is owned by someone else, and a promise never outranks an owner.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return { sc, qr: ticket(sc, 0, B, tillPromise), expect: { result: "refuse", reason: "another-owner" } };
    },
  },
  {
    name: "bad-door-pass",
    about: "The DoorPass signature must recover the QR's owner.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise, { passSigner: B }),
        expect: { result: "refuse", reason: "bad-signature" },
      };
    },
  },
  {
    name: "by-promise",
    about: "An unclaimed slot, a live till promise at epoch 0: admit by promise.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, tillPromise), expect: { result: "admit", reason: "by-promise" } };
    },
  },
  {
    name: "promise-expired",
    about: "device time <= expiresAt, or the promise does not count.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 1, A, { signer: TILL, epoch: 0, expiresAt: sc.time + 60n }),
        deviceTime: sc.time + 61n,
        expect: { result: "refuse", reason: "no-ticket" },
      };
    },
  },
  {
    name: "till-promise-epoch-1",
    about: "A till's promise counts at epoch 0 only, even for a returned slot awaiting epoch 1.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 2, A, TILL)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      return { sc, qr: ticket(sc, 2, B, { signer: TILL, epoch: 1 }), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "delegate-promise-epoch-1",
    about: "A REISSUE delegate's promise at epoch n + 1 fills a returned slot.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 2, A, TILL)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      return { sc, qr: ticket(sc, 2, B, { signer: DEL, epoch: 1 }), expect: { result: "admit", reason: "by-promise" } };
    },
  },
  {
    name: "promise-wrong-epoch",
    about: "An unclaimed slot is filled only by an epoch-0 promise.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return { sc, qr: ticket(sc, 1, B, { signer: DEL, epoch: 1 }), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "account-key-promise-on-void",
    about: "The account's current key may promise at any epoch; a void slot at n = 1 takes epoch 2.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      sc.post([voidE(sc, 0, 0, ISS)]);
      return { sc, qr: ticket(sc, 0, B, { signer: ISS, epoch: 2 }), expect: { result: "admit", reason: "by-promise" } };
    },
  },
  {
    name: "refusal-on-chain",
    about: "On chain: a refusal for (slot, the state's n) by the account's key refuses.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, ISS)],
        expect: { result: "refuse", reason: "refused-by-organiser" },
      };
    },
  },
  {
    name: "refusal-other-epoch",
    about: "A refusal for another epoch does not count.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 1, ISS)],
        expect: { result: "admit", reason: "on-chain" },
      };
    },
  },
  {
    name: "refusal-by-promise-signer",
    about: "By promise: the till that signed this promise may refuse it (same epoch).",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 1, A, tillPromise),
        refusals: [refusal(sc, 1, 0, TILL)],
        expect: { result: "refuse", reason: "refused-by-organiser" },
      };
    },
  },
  {
    name: "refusal-by-void-delegate",
    about: "By promise: a delegate with VOID in the terms in force may refuse.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 1, A, tillPromise),
        refusals: [refusal(sc, 1, 0, DEL)],
        expect: { result: "refuse", reason: "refused-by-organiser" },
      };
    },
  },
  {
    name: "refusal-by-stranger",
    about: "A refusal by a key with no standing does not count.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 1, A, tillPromise),
        refusals: [refusal(sc, 1, 0, K.stranger)],
        expect: { result: "admit", reason: "by-promise" },
      };
    },
  },
  {
    name: "removed-delegate-refusal",
    about: "A delegate removed by a (pinned) terms update no longer refuses.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      sc.terms(baseTerms(4, { delegates: [] }));
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, DEL)],
        expect: { result: "admit", reason: "on-chain" },
      };
    },
  },
  {
    name: "till-removed-promise",
    about: "After a terms update removing a till, its promise for an unlanded sale no longer admits.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      sc.terms(baseTerms(4, { tills: [] }));
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, tillPromise), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "unpinned-terms-untouched",
    about: "A terms version the pass does not pin: the event changed; an owner whose slot nothing touched since still enters.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4, { delegates: [delegate(K.delegate2, SCOPE.VOID | SCOPE.REISSUE, T0 + 30n * DAY)] }));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "admit", reason: "on-chain", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-terms-touched",
    about: "A slot with an entry at or after the unpinned version's fromBatch: cannot confirm.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4, { delegates: [] }));
      sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, B),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-terms-promise",
    about: "A promise is checked against the terms in force; with an unpinned change it cannot be confirmed.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4, { tills: [] }));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 1, A, tillPromise),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-key",
    about: "An account key the pass does not pin is not used: a slot it touched since cannot be confirmed, not refused.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      const pins = pinsOf(sc);
      sc.setKey(K.issuer2);
      sc.post([claim(sc, 1, B, K.issuer2)]);
      return {
        sc,
        pins,
        qr: ticket(sc, 1, B, { signer: K.issuer2, epoch: 0 }),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-key-till-promise",
    about: "With an unpinned key, a till promise for a slot touched since cannot be confirmed.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      const pins = pinsOf(sc);
      sc.setKey(K.issuer2);
      sc.post([claim(sc, 1, B, K.issuer2)]);
      return {
        sc,
        pins,
        qr: ticket(sc, 1, A, tillPromise),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "cancelled",
    about: "A cancelled event refuses every ticket.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      sc.cancel();
      return { sc, qr: ticket(sc, 0, A, tillPromise), expect: { result: "refuse", reason: "event-cancelled" } };
    },
  },
  {
    name: "unsupported-class",
    about: "A slot whose class has payMode other than 0 is grey 'cannot confirm', never 'no ticket'.",
    run() {
      const sc = new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] });
      sc.setKey(ISS);
      sc.terms(baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      }));
      sc.post([]);
      return { sc, qr: ticket(sc, 0, A, tillPromise), expect: { result: "cannot-confirm", reason: "unsupported" } };
    },
  },
  {
    name: "unverified",
    about: "A batch the door could not get: every state from it on is unverified.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      sc.post([]);
      sc.markMissing(1);
      return { sc, qr: ticket(sc, 0, A, tillPromise), expect: { result: "cannot-confirm", reason: "unverified" } };
    },
  },
  {
    name: "unreadable",
    about: "Check (1): a payload that is not 94 or 202 bytes is refused.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return { sc, qr: ticket(sc, 0, A).slice(0, 93), expect: { result: "refuse", reason: "unreadable" } };
    },
  },
  {
    name: "other-event",
    about: "Check (2): the QR names another event.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 0, A, undefined, { eventKey: testBytes32("another-event") }),
        expect: { result: "refuse", reason: "other-event" },
      };
    },
  },
  {
    name: "slot-past-n",
    about: "Check (2): slot >= N.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return { sc, qr: ticket(sc, 4, A), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "list-final",
    about: "A sync past transferCutoff: the list is final, no 'list not final' note.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { transferCutoff: T0 + 2n * WINDOW }));
      sc.post([claim(sc, 0, A, TILL)]);
      sc.post([]);
      sc.post([]);
      return { sc, qr: ticket(sc, 0, A, tillPromise), expect: { result: "admit", reason: "on-chain", listNotFinal: false } };
    },
  },
  {
    name: "sync-stale",
    about: "More than 30 minutes between the synced block and the device clock: the verdict carries the note.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTime: sc.time + 30n * 60n + 1n,
        expect: { result: "admit", reason: "on-chain", syncStale: true },
      };
    },
  },
  {
    name: "delegate-promise-past-not-after",
    about: "A delegate's promise counts only while device time <= its notAfter.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { delegates: [delegate(DEL, SCOPE.VOID | SCOPE.REISSUE, T0 + 2n * WINDOW)] }));
      sc.post([claim(sc, 2, A, TILL)]);
      sc.post([move(sc, 2, { n: 0, v: 0 }, "RETURN", A)]);
      sc.post([]);
      return { sc, qr: ticket(sc, 2, B, { signer: DEL, epoch: 1 }), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "delegate-promise-epoch-0",
    about: "Epoch 0 promises come from a till or the account's key, never a delegate.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, { signer: DEL, epoch: 0 }), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "promise-at-expiry",
    about: "device time equal to expiresAt still counts.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 1, A, { signer: TILL, epoch: 0, expiresAt: sc.time + 60n }),
        deviceTime: sc.time + 60n,
        expect: { result: "admit", reason: "by-promise" },
      };
    },
  },
  {
    name: "promise-signer-refusal-other-epoch",
    about: "The promise's signer refuses only that promise's epoch; its refusal for the on-chain epoch does not count.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      sc.post([reissue(sc, 0, 0, A, ISS)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 1, TILL)],
        expect: { result: "admit", reason: "on-chain" },
      };
    },
  },
  {
    name: "void-delegate-refusal-past-not-after",
    about: "A VOID delegate's refusal counts only while device time <= its notAfter.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { delegates: [delegate(DEL, SCOPE.VOID | SCOPE.REISSUE, T0 + WINDOW)] }));
      sc.post([]);
      sc.post([]);
      return {
        sc,
        qr: ticket(sc, 1, A, tillPromise),
        refusals: [refusal(sc, 1, 0, DEL)],
        expect: { result: "admit", reason: "by-promise" },
      };
    },
  },
  {
    name: "hidden-change",
    about: "The pass pins a version the chain does not show: the view cannot confirm what the pass knows.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      pins.versions.push(testBytes32("hidden-version-pin"));
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "till-promise-past-not-after",
    about: "A till's promise counts only while device time <= the till's notAfter.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { tills: [till(TILL, T0 + WINDOW, 0, 4)] }));
      sc.post([]);
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, tillPromise), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "till-promise-out-of-range",
    about: "A till's promise counts only for a slot in its range.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { tills: [till(TILL, T0 + 30n * DAY, 0, 2)] }));
      sc.post([]);
      return { sc, qr: ticket(sc, 3, A, tillPromise), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "till-promise-below-range",
    about: "A till's promise counts only for a slot in its range: below firstSlot it does not.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { tills: [till(TILL, T0 + 30n * DAY, 2, 2)] }));
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, tillPromise), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "refusal-while-unpinned",
    about: "A counting refusal still refuses a slot touched under an unpinned change.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      const pins = pinsOf(sc);
      sc.setKey(K.issuer2);
      sc.post([claim(sc, 1, B, K.issuer2)]);
      return {
        sc,
        pins,
        qr: ticket(sc, 1, A, tillPromise),
        refusals: [refusal(sc, 1, 0, ISS)],
        expect: { result: "refuse", reason: "refused-by-organiser", eventChanged: true },
      };
    },
  },
  {
    name: "no-promise-unclaimed",
    about: "No promise and nothing on chain: no ticket.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
];
