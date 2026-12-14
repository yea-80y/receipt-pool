// A seat sale as a reader sees it. For a class sold through a seat book (pay mode 2) the book's sale record is the
// first claim of the slot: seat X is slot X, the owner and ref come from the record, and the ticket's secret comes
// from the record's key part and the event's claim key. From then on the ticket lives in the pool like any other.
//
//   S = X25519(buyer's one-time secret, claimPublic) = X25519(claimSecret, keyPart); an all-zero S gives no ticket
//   b = H(DOM_sb-secret, chainId, pool, eventKey, seatBook, S, keyPart, slot)
//
// PROVISIONAL until the seat book's byte-level text is frozen: the label and the fields of b may still change.

import { assertLength, type Bytes } from "./bytes.ts";
import { H, addr, b32, u256, u32 } from "./hash.ts";
import { DOM } from "./domains.ts";
import { sharedSecret } from "./elligator.ts";
import type { StreamContext } from "./tags.ts";

/** One sold seat, as the seat book recorded it. */
export interface SeatSale {
  /** The seat number, which is the slot number. */
  slot: number;
  /** The block the book recorded the sale in. */
  block: bigint;
  owner: Bytes;
  ref: Bytes;
  /** The buyer's one-time X25519 public key. One purchase of several seats carries one key part. */
  keyPart: Bytes;
}

/**
 * The ticket's secret for a sold seat, for whoever holds one half: the buyer (its one-time secret and the event's
 * claim key) or the event (the claim secret and the sale's key part). null when the two give no shared secret (a
 * key of small order): such a sale can never be a ticket.
 *
 * The secret names the seat and the key part: one purchase covers several seats with one key part, and each seat
 * must still get a secret of its own. It names the book so that the same key part recorded by another book gives
 * another secret.
 */
export function seatSecret(
  ctx: StreamContext,
  eventKey: Bytes,
  seatBook: Bytes,
  slot: number,
  keyPart: Bytes,
  mySecret: Bytes,
  theirPublic: Bytes,
): Bytes | null {
  assertLength(keyPart, 32, "key part");
  assertLength(mySecret, 32, "X25519 secret");
  assertLength(theirPublic, 32, "X25519 public key");
  const S = sharedSecret(mySecret, theirPublic);
  if (!S || S.every((x) => x === 0)) return null;
  return H(DOM.sbSecret, u256(ctx.chainId), addr(ctx.pool), b32(eventKey), addr(seatBook), b32(S), b32(keyPart), u32(slot));
}
