// The seat book (contracts/src/SeatBook.sol), as bytes: the EIP-712 typed data its two witnesses sign, the labels and
// the two messages a buyer's P-256 key signs, the head of an event's sales, and the key parts it refuses. A mirror
// of the contract, so a witness, a buyer and a reader build the same bytes; the contract's tests replay fixtures
// this file makes (scripts/gen-contract-fixtures.ts).
//
// The ticket secret a reader derives from a sale is not here: that belongs to the reader rule.

import { sha256 } from "@noble/hashes/sha2.js";
import { assertLength, concat, equal, readUintBE, uintBE, type Bytes } from "./bytes.ts";
import { DOMAIN_PREFIX, domain } from "./domains.ts";
import { domainSeparator, typedDigest } from "./eip712.ts";
import { H, addr, b32, keccak256, keccakString, u256, u32, u48 } from "./hash.ts";
import { X25519_SMALL_ORDER_U } from "./x25519.ts";

/**
 * The labels of the buyer's two P-256 messages. Their domain separators are keccak256 of these strings
 * (DOM_SEAT_BOOK). `sb-pass` and `sb-paid` labelled the witnesses' messages before those became typed data: retired,
 * never given another meaning.
 */
export const SEAT_BOOK_LABELS = {
  reserve: DOMAIN_PREFIX + "sb-reserve",
  buy: DOMAIN_PREFIX + "sb-buy",
} as const;

export const DOM_SEAT_BOOK = {
  reserve: domain("sb-reserve"),
  buy: domain("sb-buy"),
} as const;

/**
 * The witnesses' two types. They are signed in the book's own EIP-712 domain: the pool's name and version
 * ("Receipt Pool", "1", eip712.ts), the chain id, and verifyingContract = the book.
 */
export const SEAT_BOOK_TYPES = {
  SeatPass: "SeatPass(bytes32 eventKey,bytes32 keyId,uint256 place,uint48 passesUntil)",
  SeatPaid: "SeatPaid(bytes32 eventKey,bytes32 keyId,uint32[] seats,uint48 paidUntil)",
} as const;

export const SEAT_BOOK_TYPEHASH = {
  SeatPass: keccakString(SEAT_BOOK_TYPES.SeatPass),
  SeatPaid: keccakString(SEAT_BOOK_TYPES.SeatPaid),
} as const;

/** The book's EIP-712 domain separator on chain `chainId`: the pool's domain with verifyingContract = the book. */
export function seatBookDomainSeparator(chainId: bigint, book: Bytes): Bytes {
  return domainSeparator({ chainId, pool: book });
}

/**
 * One seat sold, as the event's head of sales covers it. `owner` and `ref` are the purchase's for that seat,
 * `keyPart` (the buyer's X25519 public key) and `block` (the block the purchase was recorded in) are the whole
 * purchase's, and `index` is the sale's place among the event's sales: the head's count just before it.
 */
export interface SeatSale {
  /** The sale's place among the event's sales in this book, from 0. */
  index: number;
  /** The seat number, which is the slot number in the pool. */
  slot: number;
  /** The block the book recorded the sale in. */
  block: bigint;
  owner: Bytes;
  ref: Bytes;
  /** The buyer's one-time X25519 public key. One purchase of several seats carries one key part. */
  keyPart: Bytes;
}

export const SALES_FINGERPRINT_SIZE = 26;

/** An event's head of sales: how many seats are sold, and the fingerprint of the sales (26 bytes). */
export interface SalesHead {
  count: number;
  fingerprint: Bytes;
}

export const SALES_START: Readonly<SalesHead> = Object.freeze({ count: 0, fingerprint: new Uint8Array(SALES_FINGERPRINT_SIZE) });

/**
 * One step of an event's fingerprint of sales, as the seat book takes it: the first 26 bytes of keccak256 over
 * seven words, the fingerprint before as a word (its 26 bytes, then 6 zero bytes), the sale's index, seat, owner,
 * ref, key part and block (uint48). The seats of one purchase are folded in the order the purchase lists them.
 */
export function foldSale(fingerprint: Bytes, sale: SeatSale): Bytes {
  assertLength(fingerprint, SALES_FINGERPRINT_SIZE, "fingerprint");
  const before = new Uint8Array(32);
  before.set(fingerprint);
  return H(before, u48(sale.index), u32(sale.slot), addr(sale.owner), b32(sale.ref), b32(sale.keyPart), u48(sale.block)).slice(
    0,
    SALES_FINGERPRINT_SIZE,
  );
}

/**
 * Folds `sales` onto `head`, in the order given. Each sale must carry the index the head is at (the count before
 * it), so a list out of order, with a gap or with a repeat throws instead of folding to some other fingerprint.
 */
export function foldSales(head: SalesHead, sales: readonly SeatSale[]): SalesHead {
  let { count, fingerprint } = head;
  for (const s of sales) {
    if (s.index !== count) throw new Error(`sale index ${s.index} where the head is at ${count}`);
    fingerprint = foldSale(fingerprint, s);
    count++;
  }
  return { count, fingerprint };
}

/** headsOf's word for an event: fingerprint (26 bytes) || count (uint48, big-endian). */
export function salesHeadWord(head: SalesHead): Bytes {
  assertLength(head.fingerprint, SALES_FINGERPRINT_SIZE, "fingerprint");
  return concat(head.fingerprint, uintBE(head.count, 6));
}

export function salesHeadOfWord(word: Bytes): SalesHead {
  assertLength(word, 32, "head word");
  return { count: Number(readUintBE(word, 26, 6)), fingerprint: word.slice(0, SALES_FINGERPRINT_SIZE) };
}

/** A buyer's key in the book: keccak256(abi.encode(x, y)) of its P-256 public key. */
export function seatKeyId(x: Bytes, y: Bytes): Bytes {
  return H(b32(x), b32(y));
}

/** hashStruct(SeatPass(eventKey, keyId, place, passesUntil)). */
export function seatPassStructHash(eventKey: Bytes, keyId: Bytes, place: number, passesUntil: bigint): Bytes {
  return H(SEAT_BOOK_TYPEHASH.SeatPass, b32(eventKey), b32(keyId), u256(place), u48(passesUntil));
}

/**
 * hashStruct(SeatPaid(eventKey, keyId, seats, paidUntil)). EIP-712 encodes the list as listHash does. A list that no
 * purchase could name (empty, or not strictly ascending) throws: a signature over it would pay for nothing.
 */
export function seatPaidStructHash(eventKey: Bytes, keyId: Bytes, seats: readonly number[], paidUntil: bigint): Bytes {
  if (seats.length === 0) throw new Error("a payment for no seats");
  seats.forEach((q, i) => {
    if (i > 0 && q <= seats[i - 1]!) throw new Error("the seats of a payment must be strictly ascending");
  });
  return H(SEAT_BOOK_TYPEHASH.SeatPaid, b32(eventKey), b32(keyId), listHash(seats.map((q) => u32(q))), u48(paidUntil));
}

/**
 * What the pass witness signs (secp256k1, 65 bytes r || s || v) for place `place` of a reservation by key `keyId`:
 * the EIP-712 digest of SeatPass(eventKey, keyId, place, passesUntil) in the book's domain on chain `chainId`.
 */
export function seatPassDigest(chainId: bigint, book: Bytes, eventKey: Bytes, keyId: Bytes, place: number, passesUntil: bigint): Bytes {
  return typedDigest({ chainId, pool: book }, seatPassStructHash(eventKey, keyId, place, passesUntil));
}

/**
 * What the pay witness signs (secp256k1, 65 bytes r || s || v) for a purchase of `seats` by key `keyId`: the EIP-712
 * digest of SeatPaid(eventKey, keyId, seats, paidUntil) in the book's domain on chain `chainId`. One signature for the
 * whole purchase: it buys exactly this list, in this order (strictly ascending), never a part of it.
 */
export function seatPaidDigest(
  chainId: bigint,
  book: Bytes,
  eventKey: Bytes,
  keyId: Bytes,
  seats: readonly number[],
  paidUntil: bigint,
): Bytes {
  return typedDigest({ chainId, pool: book }, seatPaidStructHash(eventKey, keyId, seats, paidUntil));
}

/** keccak256(abi.encodePacked(list)) of a Solidity array: every item is padded to a 32-byte word, as in abi.encode. */
function listHash(words: readonly Bytes[]): Bytes {
  return keccak256(concat(...words));
}

/**
 * The 160 bytes a buyer's P-256 key signs to reserve `seats` (it signs their SHA-256, seatReserveDigest):
 * abi.encode(DOM_sb-reserve, uint256 chainId, book, eventKey, keccak256(abi.encodePacked(uint32[] seats))).
 */
export function seatReservePreimage(chainId: bigint, book: Bytes, eventKey: Bytes, seats: readonly number[]): Bytes {
  return concat(DOM_SEAT_BOOK.reserve, u256(chainId), addr(book), b32(eventKey), listHash(seats.map((q) => u32(q))));
}

export function seatReserveDigest(chainId: bigint, book: Bytes, eventKey: Bytes, seats: readonly number[]): Bytes {
  return sha256(seatReservePreimage(chainId, book, eventKey, seats));
}

/**
 * The 256 bytes a buyer's P-256 key signs to buy (it signs their SHA-256, seatBuyDigest): abi.encode(DOM_sb-buy,
 * uint256 chainId, book, eventKey, keccak256(abi.encodePacked(uint32[] seats)), keccak256(abi.encodePacked(address[]
 * owners)), keccak256(abi.encodePacked(bytes32[] refs)), keyPart).
 */
export function seatBuyPreimage(
  chainId: bigint,
  book: Bytes,
  eventKey: Bytes,
  seats: readonly number[],
  owners: readonly Bytes[],
  refs: readonly Bytes[],
  keyPart: Bytes,
): Bytes {
  if (owners.length !== seats.length || refs.length !== seats.length) throw new Error("seats, owners and refs differ in length");
  return concat(
    DOM_SEAT_BOOK.buy,
    u256(chainId),
    addr(book),
    b32(eventKey),
    listHash(seats.map((q) => u32(q))),
    listHash(owners.map((o) => addr(o))),
    listHash(refs.map((r) => b32(r))),
    b32(keyPart),
  );
}

export function seatBuyDigest(
  chainId: bigint,
  book: Bytes,
  eventKey: Bytes,
  seats: readonly number[],
  owners: readonly Bytes[],
  refs: readonly Bytes[],
  keyPart: Bytes,
): Bytes {
  return sha256(seatBuyPreimage(chainId, book, eventKey, seats, owners, refs, keyPart));
}

const P = (1n << 255n) - 19n;
const TOP = 1n << 255n;

function littleEndian32(v: bigint): Bytes {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((v >> BigInt(8 * i)) & 0xffn);
  return out;
}

/**
 * The seven 32-byte keys, bit 255 clear, that X25519 reads as a small-order u: each of X25519_SMALL_ORDER_U as its
 * canonical little-endian encoding, then u + p for each u with u + p below 2^255 (p and p + 1: no other u is below
 * 19). Every key below 2^255 is either below p, and then its own residue, or one of p .. p + 18; so these seven are
 * all of them. The seat book clears bit 255 of a key part and refuses it when it is one of these.
 */
export const SEAT_BOOK_SMALL_ORDER_KEYS: readonly Bytes[] = Object.freeze([
  ...X25519_SMALL_ORDER_U.map(littleEndian32),
  ...X25519_SMALL_ORDER_U.filter((u) => u + P < TOP).map((u) => littleEndian32(u + P)),
]);

/** The seat book's test of a key part, as the contract makes it: clear bit 255, compare with the seven. */
export function isSeatBookRefusedKeyPart(keyPart: Bytes): boolean {
  assertLength(keyPart, 32, "key part");
  const k = keyPart.slice();
  k[31] = k[31]! & 0x7f;
  return SEAT_BOOK_SMALL_ORDER_KEYS.some((s) => equal(s, k));
}
