// The buyer's device checks what a witness returned for one ticket before it seals the claim (§8, Sale, unseated).
// A device that seals an unchecked `Paid` posts a claim no reader counts, and learns it only at the door. The rule
// joins the reader's (§6.6: who may sign a first claim of a slot) and the door's (§7.6 step 7: whose promise holds)
// to the terms in force:
//   - the `Paid` names the ticket the device ordered (event, hidden tag, owner, ref, flags), and that ticket is one a
//     reader can count (owner neither zero nor RETURN, ref not zero, no reserved flag bit);
//   - its slot is in the class the device ordered, a class of the terms with pay mode 1 (hidden claims);
//   - it recovers to a witness listed for that slot, its range holding the slot, at a time no later than its notAfter;
//   - the promise names the same event, slot, owner and ref at epoch 0, recovers to a witness listed for the slot in
//     its time, and has not run out.
// The issuer key may also sign a `Paid` (§6.6), but a witness's answer to an order is checked against the witnesses:
// a sale the organiser makes itself is not this check's.
//
// The device's clock, not the chain's, decides "in time" here; the reader later judges the claim by its batch's time,
// so a claim must land in a batch timed no later than `postBy`. That holds while these terms are in force: an update
// that removes the witness ends it sooner.
//
// One ticket is checked at a time. What only the whole order shows is the caller's: two answers that name one slot
// are one ticket, so the device refuses an order whose answers repeat a slot.

import { equal, isZero, type Bytes } from "./bytes.ts";
import { RETURN_ADDRESS } from "./domains.ts";
import { recoverPaid, recoverPromise, type PaidMessage, type PromiseMessage } from "./eip712.ts";
import { FLAGS_RESERVED_MASK } from "./entry.ts";
import type { StreamContext } from "./tags.ts";
import { PAY_MODE, type TermsV2 } from "./terms-v2.ts";

export interface SignedPaid {
  message: PaidMessage;
  sig: Bytes;
}

export interface SignedPromise {
  message: PromiseMessage;
  sig: Bytes;
}

/** One ticket as the device sent it with its order. */
export interface OrderedTicket {
  eventKey: Bytes;
  /** The class ordered: a `Paid` names a slot and no class, so only this ties the slot to what the buyer chose. */
  classId: number;
  /** The hidden tag of the device's fresh key for this ticket. */
  tag: Bytes;
  owner: Bytes;
  ref: Bytes;
  flags: number;
}

/**
 * Why a witness's answer is refused, the first that holds:
 * bad-ticket             the ticket as sent is one no reader counts (owner zero or RETURN, ref zero, a reserved flag)
 * paid-mismatch          the Paid names another event, tag, owner, ref or flags than the device sent
 * no-class               its slot is in no class of the terms (or is no uint32)
 * wrong-class            its slot is in another class than the device ordered
 * not-hidden-claim       the slot's class does not take hidden claims (pay mode 1)
 * paid-signature         the Paid signature breaks the signature rule (§4.10)
 * not-a-witness          the Paid signer is no witness listed for the slot in the terms, or its notAfter has passed
 * promise-mismatch       the promise names another event, slot, owner or ref, an epoch other than 0, or a time that is
 *                        no uint64
 * promise-signature      the promise signature breaks the signature rule
 * promise-not-a-witness  the promise signer is no witness listed for the slot, or its notAfter has passed
 * promise-expired        the device clock is past the promise's expiresAt
 */
export type WitnessedRefusal =
  | "bad-ticket"
  | "paid-mismatch"
  | "no-class"
  | "wrong-class"
  | "not-hidden-claim"
  | "paid-signature"
  | "not-a-witness"
  | "promise-mismatch"
  | "promise-signature"
  | "promise-not-a-witness"
  | "promise-expired";

export type WitnessedCheck =
  | {
      ok: true;
      /** The Paid signer. */
      witness: Bytes;
      /** That witness's notAfter: the claim counts only in a batch timed no later than this. */
      postBy: bigint;
      /** The promise works at a door until this: its expiresAt, or its signer's notAfter if earlier. */
      promiseUntil: bigint;
    }
  | { ok: false; reason: WitnessedRefusal };

/** The latest notAfter of an entry listing `signer` for `slot`, if one is still in time at `now`. */
function witnessUntil(terms: TermsV2, signer: Bytes, slot: number, now: bigint): bigint | null {
  let best: bigint | null = null;
  for (const w of terms.witnesses) {
    if (!equal(w.key, signer) || slot < w.firstSlot || slot >= w.firstSlot + w.slotCount || now > w.notAfter) continue;
    if (best === null || w.notAfter > best) best = w.notAfter;
  }
  return best;
}

const isUint32 = (n: number) => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
const isUint64 = (n: bigint) => typeof n === "bigint" && n >= 0n && n < 1n << 64n;

/**
 * Checks a witness's `Paid` and `Promise` for one ticket of an order against the VALID terms in force, at the device
 * clock `now`. Pure: nothing is fetched or kept.
 */
export function checkWitnessed(
  ctx: StreamContext,
  terms: TermsV2,
  paid: SignedPaid,
  promise: SignedPromise,
  opts: { sent: OrderedTicket; now: bigint },
): WitnessedCheck {
  const { sent, now } = opts;
  const no = (reason: WitnessedRefusal): WitnessedCheck => ({ ok: false, reason });
  if (
    sent.owner.length !== 20 ||
    isZero(sent.owner) ||
    equal(sent.owner, RETURN_ADDRESS) ||
    sent.ref.length !== 32 ||
    isZero(sent.ref) ||
    !Number.isInteger(sent.flags) ||
    sent.flags < 0 ||
    sent.flags > 0xff ||
    (sent.flags & FLAGS_RESERVED_MASK) !== 0
  ) {
    return no("bad-ticket");
  }
  const p = paid.message;
  if (!equal(p.eventKey, sent.eventKey) || !equal(p.tag, sent.tag) || !equal(p.owner, sent.owner) || !equal(p.ref, sent.ref) || p.flags !== sent.flags) {
    return no("paid-mismatch");
  }
  const slot = p.slot;
  const cls = isUint32(slot) ? terms.classes.find((c) => c.firstSlot <= slot && slot < c.firstSlot + c.slotCount) : undefined;
  if (!cls) return no("no-class");
  if (cls.id !== sent.classId) return no("wrong-class");
  if (cls.payMode !== PAY_MODE.HIDDEN_CLAIM) return no("not-hidden-claim");
  const signer = recoverPaid(ctx, p, paid.sig);
  if (!signer) return no("paid-signature");
  const postBy = witnessUntil(terms, signer, slot, now);
  if (postBy === null) return no("not-a-witness");

  const q = promise.message;
  if (!equal(q.eventKey, sent.eventKey) || q.slot !== slot || q.epoch !== 0 || !equal(q.owner, sent.owner) || !equal(q.ref, sent.ref) || !isUint64(q.expiresAt)) {
    return no("promise-mismatch");
  }
  const promiser = recoverPromise(ctx, q, promise.sig);
  if (!promiser) return no("promise-signature");
  const promiserUntil = witnessUntil(terms, promiser, slot, now);
  if (promiserUntil === null) return no("promise-not-a-witness");
  if (now > q.expiresAt) return no("promise-expired");
  return { ok: true, witness: signer, postBy, promiseUntil: q.expiresAt < promiserUntil ? q.expiresAt : promiserUntil };
}
