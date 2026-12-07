// Door cases: one lead device. Each states the verdict by hand.

import {
  SCOPE,
  SECP256K1_HALF_N,
  concat,
  encodeTerms,
  encodeTicketQr,
  signDoorPass,
  signDoorPassLive,
  signPromise,
  signRefuse,
  versionPin,
  type Bytes,
  type DoorPins,
  type DoorPolicy,
  type SignedRefuse,
  type VerdictReason,
  type VerdictResult,
} from "../../src/index.ts";
import { CTX, DAY, K, Scenario, T0, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, WINDOW, ref, testBytes32, type TestKey } from "./fixtures.ts";
import { EXCHANGE, GIFT, LOCKED, baseTerms, claim, cls, delegate, move, reissue, standard, till, voidE, withS } from "./build.ts";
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
  o: {
    passSigner?: TestKey;
    eventKey?: Bytes;
    /** A live code signed at this time. */
    liveAt?: bigint;
    /** Put this time in the QR in place of the signed one. */
    shownAt?: bigint;
    /** A static signature under a live part, or a live one under a static part. */
    sigOf?: "static" | "live";
  } = {},
): Bytes {
  const eventKey = o.eventKey ?? sc.eventKey;
  const signer = (o.passSigner ?? owner).priv;
  const live = o.liveAt !== undefined;
  const signLive = o.sigOf ? o.sigOf === "live" : live;
  const signedAt = o.liveAt ?? T0;
  const doorPassSig = signLive
    ? signDoorPassLive(CTX, signer, { eventKey, slot, owner: owner.addr, at: signedAt })
    : signDoorPass(CTX, signer, { eventKey, slot, owner: owner.addr });
  const liveAt = live ? (o.shownAt ?? signedAt) : null;
  if (!p) return encodeTicketQr({ eventKey, slot, owner: owner.addr, doorPassSig, liveAt });
  const pr = p.ref ?? ref(`${sc.name}/promise/${slot}/${p.epoch}`);
  const expiresAt = p.expiresAt ?? T0 + 30n * DAY;
  const sig = signPromise(CTX, p.signer.priv, { eventKey, slot, epoch: p.epoch, owner: owner.addr, ref: pr, expiresAt });
  return encodeTicketQr({
    eventKey,
    slot,
    owner: owner.addr,
    doorPassSig,
    promise: { epoch: p.epoch, ref: pr, expiresAt, sig },
    liveAt,
  });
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
  /** Default: syncTime + 60. deviceTime defaults to it. */
  deviceTimeAtSync?: bigint;
  /** Default: deviceTimeAtSync - 2 (a clock in step with the chain). */
  latestBlockTime?: bigint | null;
  policy?: DoorPolicy;
  expect: {
    result: VerdictResult;
    reason: VerdictReason;
    listNotFinal?: boolean;
    syncStale?: boolean;
    clockWarning?: boolean | null;
    eventChanged?: boolean;
    liveSkew?: bigint | null;
    syncAge?: bigint;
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
    about:
      "At sync, more than 30 minutes between the finalised block and the device clock: every verdict from that sync carries the note.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTimeAtSync: sc.time + 30n * 60n + 1n,
        expect: { result: "admit", reason: "on-chain", syncStale: true },
      };
    },
  },
  {
    name: "offline-hours-after-sync",
    about:
      "A door that synced with a fresh block and went offline: hours later the note stays off, and the verdict says how old the sync is.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTimeAtSync: sc.time + 20n * 60n,
        deviceTime: sc.time + 20n * 60n + 6n * 3600n,
        expect: { result: "admit", reason: "on-chain", syncStale: false, syncAge: 6n * 3600n },
      };
    },
  },
  {
    name: "clock-warning",
    about: "At sync, the device clock was more than 30 seconds from the latest block: the verdict says so.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const at = sc.time + 60n;
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTimeAtSync: at,
        latestBlockTime: at - 31n,
        expect: { result: "admit", reason: "on-chain", clockWarning: true },
      };
    },
  },
  {
    name: "clock-30-seconds",
    about: "Exactly 30 seconds from the latest block, either way, is no warning.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const at = sc.time + 60n;
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTimeAtSync: at,
        latestBlockTime: at + 30n,
        expect: { result: "admit", reason: "on-chain", clockWarning: false },
      };
    },
  },
  {
    name: "no-latest-block",
    about: "A sync that read no latest block did not check the clock: the warning is null, not false.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        latestBlockTime: null,
        expect: { result: "admit", reason: "on-chain", clockWarning: null },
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
  {
    name: "unpinned-terms-new-till-promise",
    about: "Under an unpinned change, a promise whose signer holds only under the new version cannot be confirmed; it is not refused.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { tills: [till(TILL, T0 + 30n * DAY, 0, 2)] }));
      sc.post([]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 3, A, tillPromise),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-stranger-promise",
    about: "Under an unpinned change, a promise that holds under neither the pinned view nor the chain's latest is refused.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4, { delegates: [] }));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 1, A, { signer: K.stranger, epoch: 0 }),
        expect: { result: "refuse", reason: "no-ticket", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-schema-2-untouched",
    about: "An unpinned version of another schema greys every ticket, even one on chain that nothing touched since: accepting a change never turns an admission into anything else.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms({ ...baseTerms(4), schema: 2 });
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "cannot-confirm", reason: "unsupported", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-pay-mode-1-untouched",
    about: "An unpinned version giving the slot's class payMode 1 greys its tickets, even one on chain that nothing touched since.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4, {
        classes: [cls(GIFT, MOVE_MODE.GIFT, 3, 1), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
      }));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "cannot-confirm", reason: "unsupported", eventChanged: true },
      };
    },
  },
  {
    name: "hidden-change-unclaimed",
    about: "A hidden change, no promise, a slot nothing touched: the hidden version may make the event or the class unsupported, and unsupported is never 'no ticket'.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      pins.versions.push(testBytes32("hidden-version-pin"));
      return { sc, pins, qr: ticket(sc, 1, A), expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true } };
    },
  },
  {
    name: "hidden-change-promise",
    about: "A hidden change: a live promise that fills the slot cannot be confirmed whatever its signer, since the hidden version may name it.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      const pins = pinsOf(sc);
      pins.keys.push({ key: K.issuer2.addr, fromBatch: sc.count });
      return {
        sc,
        pins,
        qr: ticket(sc, 1, A, { signer: K.till2, epoch: 0 }),
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "bad-promise-sig-on-chain",
    about: "Check (3) reads the promise even when the slot is owned on chain: a promise signature with s above n/2 refuses the ticket.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const qr = ticket(sc, 0, A, tillPromise);
      qr.set(withS(qr.slice(138, 202), SECP256K1_HALF_N + 1n), 138);
      return { sc, qr, expect: { result: "refuse", reason: "bad-signature" } };
    },
  },
  {
    name: "till-refusal-on-chain-with-promise",
    about: "A till's refusal counts through the promise in the QR shown: with it, a ticket owned on chain is refused.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, TILL)],
        expect: { result: "refuse", reason: "refused-by-organiser" },
      };
    },
  },
  {
    name: "till-refusal-on-chain-no-promise",
    about: "Without a promise in the QR the till's refusal does not count: stopping a ticket owned on chain takes the account's key or a VOID delegate.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A),
        refusals: [refusal(sc, 0, 0, TILL)],
        expect: { result: "admit", reason: "on-chain" },
      };
    },
  },
  {
    name: "sync-at-cutoff",
    about: "A sync whose time equals transferCutoff is not past it: the list is not final yet.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { transferCutoff: T0 + WINDOW }));
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        syncTime: T0 + WINDOW,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "admit", reason: "on-chain", listNotFinal: true },
      };
    },
  },
  {
    name: "sync-30-minutes",
    about: "Exactly 30 minutes between the synced block and the device clock: no 'cannot confirm this is current' note.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTimeAtSync: sc.time + 30n * 60n,
        expect: { result: "admit", reason: "on-chain", syncStale: false },
      };
    },
  },
  {
    name: "device-clock-behind",
    about: "The distance counts either way: a device clock more than 30 minutes behind the synced block also gives the note.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      return {
        sc,
        qr: ticket(sc, 0, A, tillPromise),
        deviceTimeAtSync: sc.time - 30n * 60n - 1n,
        latestBlockTime: sc.time + 2n,
        expect: { result: "admit", reason: "on-chain", syncStale: true, clockWarning: true },
      };
    },
  },
  {
    name: "already-in-same-secret",
    about: "Two slots with one slotHash are one slot: once one index is admitted, the other is already in.",
    run() {
      const sc = standard(new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, GIFT], sameSecretAs: { 3: 1 } }));
      sc.post([claim(sc, 1, A, TILL)]);
      return { sc, qr: ticket(sc, 3, A), admitted: [1], expect: { result: "refuse", reason: "already-in" } };
    },
  },
  {
    name: "promise-class-missing",
    about: "A promise counts only while the slot's class is in the terms in force: the claim it stands for could not count.",
    run() {
      const sc = four(this.name);
      sc.post([]);
      sc.terms(baseTerms(4, { classes: [cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)] }));
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, tillPromise), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "promise-class-lowest-index",
    about: "Two slots with one slotHash: a promise shown for the higher index reads the class of the lowest index.",
    run() {
      const sc = standard(new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, 9], sameSecretAs: { 3: 1 } }));
      sc.post([]);
      return { sc, qr: ticket(sc, 3, A, tillPromise), expect: { result: "admit", reason: "by-promise" } };
    },
  },
  {
    name: "unpinned-key-refusal",
    about: "A refusal signed by a new account key the organiser has not accepted greys a ticket on chain: accepting the key would refuse it.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.setKey(K.issuer2);
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, K.issuer2)],
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-void-delegate-refusal",
    about: "A refusal by a VOID delegate that only an unaccepted version names greys a ticket on chain.",
    run() {
      const sc = standard(new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] }), { delegates: [] });
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, DEL)],
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "invalid-terms-key-promise",
    about: "While the terms in force are not VALID no promise holds, not even the account key's: a claim would not count.",
    run() {
      const sc = four(this.name);
      sc.terms(concat(encodeTerms(baseTerms(4)), new Uint8Array(32)));
      sc.post([]);
      return { sc, qr: ticket(sc, 1, A, { signer: ISS, epoch: 0 }), expect: { result: "refuse", reason: "no-ticket" } };
    },
  },
  {
    name: "hidden-key-refusal",
    about: "A key the pass pins and the sync does not show yet is the accepted key: its refusal refuses.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      pins.keys.push({ key: K.issuer2.addr, fromBatch: sc.count });
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, K.issuer2)],
        expect: { result: "refuse", reason: "refused-by-organiser", eventChanged: true },
      };
    },
  },
  {
    name: "hidden-key-replaced-key-refusal",
    about: "Under a hidden key, the key it replaced no longer refuses; the slot reads under a change the sync does not show, so it greys.",
    run() {
      const sc = four(this.name);
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      pins.keys.push({ key: K.issuer2.addr, fromBatch: sc.count });
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        refusals: [refusal(sc, 0, 0, ISS)],
        expect: { result: "cannot-confirm", reason: "event-changed", eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-later-cutoff",
    about: "An unpinned version with a later transferCutoff turns the list-not-final note on (a note only adds caution).",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { transferCutoff: T0 }));
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "admit", reason: "on-chain", listNotFinal: true, eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-delegate-limit-from-its-version",
    about: "A VOID delegate named only by an unaccepted later version is capped from that version's time (400 days), not the accepted one's: its refusal greys.",
    run() {
      const sc = standard(new Scenario({ name: this.name, slotClasses: [GIFT, GIFT, EXCHANGE, LOCKED] }), { delegates: [] });
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(baseTerms(4, { delegates: [delegate(DEL, SCOPE.VOID, T0 + 500n * DAY)] }), T0 + 200n * DAY);
      sc.post([], T0 + 200n * DAY + WINDOW);
      return {
        sc,
        pins,
        syncTime: T0 + 450n * DAY,
        qr: ticket(sc, 0, A),
        refusals: [refusal(sc, 0, 0, DEL)],
        expect: { result: "cannot-confirm", reason: "event-changed", listNotFinal: false, eventChanged: true },
      };
    },
  },
  {
    name: "hidden-change-cutoff",
    about: "A pinned version the sync does not show may move transferCutoff: with no cut-off to read, the list-not-final note stays on.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { transferCutoff: T0 }));
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      pins.versions.push(testBytes32("hidden-version-pin"));
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A),
        expect: { result: "cannot-confirm", reason: "event-changed", listNotFinal: true, eventChanged: true },
      };
    },
  },
  {
    name: "unpinned-invalid-terms-cutoff",
    about: "An unpinned schema-1 version that is not VALID leaves no cut-off to read, so the list-not-final note stays on.",
    run() {
      const sc = four(this.name);
      sc.versions = [];
      sc.terms(baseTerms(4, { transferCutoff: T0 }));
      sc.post([claim(sc, 0, A, TILL)]);
      const pins = pinsOf(sc);
      sc.terms(concat(encodeTerms(baseTerms(4, { transferCutoff: T0 })), new Uint8Array(32)));
      sc.post([]);
      return {
        sc,
        pins,
        qr: ticket(sc, 0, A, tillPromise),
        expect: { result: "admit", reason: "on-chain", listNotFinal: true, eventChanged: true },
      };
    },
  },
  ...liveCases(),
];

/** Live codes. The device time is the default one: the sync time plus 60 seconds. */
function liveCases(): DoorCase[] {
  const LIVE: DoorPolicy = { liveOnly: true, liveTolerance: 90n };
  const dt = (sc: Scenario) => sc.time + 60n;
  const owned = (name: string) => {
    const sc = four(name);
    sc.post([claim(sc, 0, A, TILL)]);
    return sc;
  };
  return [
    {
      name: "live-code-on-chain",
      about: "Live codes only: a fresh live code of the owner on chain is admitted; the verdict gives its time minus the device clock.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 10n }),
          expect: { result: "admit", reason: "on-chain", liveSkew: -10n },
        };
      },
    },
    {
      name: "live-only-static-code",
      about: "Live codes only: a static code is not refused, the holder is asked for the live code (amber).",
      run() {
        const sc = owned(this.name);
        return { sc, policy: LIVE, qr: ticket(sc, 0, A, tillPromise), expect: { result: "retry", reason: "live-code-needed" } };
      },
    },
    {
      name: "live-code-out-of-date",
      about: "Live codes only: a live code 91 seconds old is out of date under a 90-second tolerance.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 91n }),
          expect: { result: "retry", reason: "code-out-of-date", liveSkew: -91n },
        };
      },
    },
    {
      name: "live-code-at-tolerance",
      about: "Exactly 90 seconds old is inside the tolerance.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 90n }),
          expect: { result: "admit", reason: "on-chain", liveSkew: -90n },
        };
      },
    },
    {
      name: "live-code-ahead",
      about: "The tolerance counts either way: a code 91 seconds ahead of the device clock is out of date too.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) + 91n }),
          expect: { result: "retry", reason: "code-out-of-date", liveSkew: 91n },
        };
      },
    },
    {
      name: "live-tolerance-from-policy",
      about: "The tolerance is the pass's: under 30 seconds, a code 31 seconds old is out of date.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: { liveOnly: true, liveTolerance: 30n },
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 31n }),
          expect: { result: "retry", reason: "code-out-of-date", liveSkew: -31n },
        };
      },
    },
    {
      name: "live-code-by-promise",
      about: "Live codes only: a fresh live code with the till's promise admits an unclaimed slot by promise.",
      run() {
        const sc = four(this.name);
        sc.post([]);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 1, A, tillPromise, { liveAt: dt(sc) }),
          expect: { result: "admit", reason: "by-promise", liveSkew: 0n },
        };
      },
    },
    {
      name: "old-live-code-policy-off",
      about: "Live codes not required: an hour-old live code proves no less than a static code and is admitted.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 3600n }),
          expect: { result: "admit", reason: "on-chain", liveSkew: -3600n },
        };
      },
    },
    {
      name: "live-time-changed",
      about: "A live code whose time was changed after signing: the signature recovers another address.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 600n, shownAt: dt(sc) }),
          expect: { result: "refuse", reason: "bad-signature", liveSkew: 0n },
        };
      },
    },
    {
      name: "static-signature-as-live",
      about: "A static code with a time added and the live bit set: a DoorPass signature is not a DoorPassLive one.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc), sigOf: "static" }),
          expect: { result: "refuse", reason: "bad-signature", liveSkew: 0n },
        };
      },
    },
    {
      name: "live-signature-as-static",
      about: "A live code with its time and live bit removed: a DoorPassLive signature is not a DoorPass one.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          qr: ticket(sc, 0, A, tillPromise, { sigOf: "live" }),
          expect: { result: "refuse", reason: "bad-signature" },
        };
      },
    },
    {
      name: "live-only-already-in",
      about: "Live codes only: a slot already admitted answers already in, before any live-code check.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          admitted: [0],
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) - 500n }),
          expect: { result: "refuse", reason: "already-in", liveSkew: -500n },
        };
      },
    },
    {
      name: "live-only-another-owner",
      about: "Live codes only: the policy only holds back admissions, so a static code of a non-owner is still refused.",
      run() {
        const sc = owned(this.name);
        return { sc, policy: LIVE, qr: ticket(sc, 0, B, tillPromise), expect: { result: "refuse", reason: "another-owner" } };
      },
    },
    {
      name: "live-only-static-grey",
      about: "Live codes only: a static code that would be grey is amber too; grey goes to people, who only see live codes.",
      run() {
        const sc = owned(this.name);
        sc.post([]);
        sc.markMissing(1);
        return { sc, policy: LIVE, qr: ticket(sc, 0, A, tillPromise), expect: { result: "retry", reason: "live-code-needed" } };
      },
    },
    {
      name: "live-only-live-grey",
      about: "Live codes only: a fresh live code that cannot be confirmed is grey, as without the policy.",
      run() {
        const sc = owned(this.name);
        sc.post([]);
        sc.markMissing(1);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc) }),
          expect: { result: "cannot-confirm", reason: "unverified", liveSkew: 0n },
        };
      },
    },
    {
      name: "live-only-old-code-event-changed",
      about: "Live codes only: an out-of-date live code on a slot touched since an unaccepted change is amber, not grey.",
      run() {
        const sc = owned(this.name);
        const pins = pinsOf(sc);
        sc.terms(baseTerms(4, { delegates: [] }));
        sc.post([move(sc, 0, { n: 0, v: 0 }, B, A)]);
        return {
          sc,
          pins,
          policy: LIVE,
          qr: ticket(sc, 0, B, undefined, { liveAt: dt(sc) - 300n }),
          expect: { result: "retry", reason: "code-out-of-date", eventChanged: true, liveSkew: -300n },
        };
      },
    },
    {
      name: "live-only-bad-signature",
      about: "Live codes only: a static code with a signature from another key is still refused, not amber.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { passSigner: B }),
          expect: { result: "refuse", reason: "bad-signature" },
        };
      },
    },
    {
      name: "bad-signature-unverified",
      about: "A code its named key did not sign is refused before any grey: here the slot's state is unverified.",
      run() {
        const sc = owned(this.name);
        sc.post([]);
        sc.markMissing(1);
        return { sc, qr: ticket(sc, 0, A, tillPromise, { passSigner: B }), expect: { result: "refuse", reason: "bad-signature" } };
      },
    },
    {
      name: "live-only-forged-fresh-code-unverified",
      about: "Live codes only: a fresh time on a code its named key did not sign is still refused, never grey.",
      run() {
        const sc = owned(this.name);
        sc.post([]);
        sc.markMissing(1);
        return {
          sc,
          policy: LIVE,
          qr: ticket(sc, 0, A, tillPromise, { liveAt: dt(sc), passSigner: B }),
          expect: { result: "refuse", reason: "bad-signature", liveSkew: 0n },
        };
      },
    },
    {
      name: "live-only-refused",
      about: "Live codes only: a counting refusal refuses a static code, never amber.",
      run() {
        const sc = owned(this.name);
        return {
          sc,
          policy: LIVE,
          refusals: [refusal(sc, 0, 0, ISS)],
          qr: ticket(sc, 0, A, tillPromise),
          expect: { result: "refuse", reason: "refused-by-organiser" },
        };
      },
    },
  ];
}
