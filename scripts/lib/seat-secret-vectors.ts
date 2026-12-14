// Test vectors for the ticket secret of a sold seat (spec section 6, "Seat sales, the full rule"):
//   S = X25519(claimSecret, keyPart)         no secret when that fails or is all zero
//   b = H(DOM_sb-secret, chainId, pool, eventKey, book, S, keyPart, slot)
// Each case carries every input of the formula. A case with `viaReader` also names the world (and so the event key and
// claim secret) a read can be made on, so the library's reader is held to the same value. The expected secret is
// written here from the rule's text, not taken from the library.

import { x25519 } from "@noble/curves/ed25519.js";
import { H, X25519_SMALL_ORDER_U, addr, b32, domain, readEventV2, toHex, type Bytes } from "../../src/index.ts";
import { CTX, testBytes32 } from "./fixtures.ts";
import type { J } from "./json.ts";
import { SEAT_CLASSES, W, WorldV2 } from "./world-v2.ts";

const word = (v: bigint): Bytes => {
  const out = new Uint8Array(32);
  for (let k = 31; k >= 0 && v > 0n; k--, v >>= 8n) out[k] = Number(v & 0xffn);
  return out;
};

const littleEndian = (v: bigint): Bytes => {
  const out = new Uint8Array(32);
  for (let k = 0; k < 32; k++, v >>= 8n) out[k] = Number(v & 0xffn);
  return out;
};

/** The secret by the rule's formula, or null when the key part gives no shared secret. */
export function seatSecretOf(c: { chainId: bigint; pool: Bytes; eventKey: Bytes; book: Bytes; claimSecret: Bytes; keyPart: Bytes; slot: number }): Bytes | null {
  let s: Bytes;
  try {
    s = x25519.getSharedSecret(c.claimSecret, c.keyPart);
  } catch {
    return null;
  }
  if (s.every((x) => x === 0)) return null;
  return H(domain("sb-secret"), word(c.chainId), addr(c.pool), b32(c.eventKey), addr(c.book), b32(s), b32(c.keyPart), word(BigInt(c.slot)));
}

interface Spec {
  name: string;
  world: string;
  book: Bytes;
  keyPart: Bytes;
  slot: number;
  /** The slot is in a seat class of the world's table, so a read can make (or refuse) the ticket. */
  viaReader: boolean;
}

function worldOf(name: string, book: Bytes): WorldV2 {
  const w = new WorldV2(name, { classes: SEAT_CLASSES, seatBook: book });
  w.setKey(W.issuer);
  w.terms(w.termsV2());
  w.post(W.poster1, [], undefined, 1n);
  return w;
}

const fresh = (label: string): Bytes => x25519.getPublicKey(testBytes32(`v2/seat-secret/${label}`));
const topBit = (k: Bytes): Bytes => {
  const out = k.slice();
  out[31] = out[31]! | 0x80;
  return out;
};
const P = 2n ** 255n - 19n;

function specs(): Spec[] {
  const kp = fresh("a");
  const small = X25519_SMALL_ORDER_U.filter((u) => u > 1n);
  const base = { world: "seat-secret/w1", book: W.book.addr, viaReader: true };
  return [
    { ...base, name: "plain", keyPart: kp, slot: 0 },
    { ...base, name: "next-slot", keyPart: kp, slot: 1 },
    { ...base, name: "last-seat-slot", keyPart: kp, slot: 17 },
    { ...base, name: "top-bit-set", keyPart: topBit(kp), slot: 0 },
    { ...base, name: "other-key-part", keyPart: fresh("b"), slot: 0 },
    { ...base, name: "other-book", book: W.book2.addr, keyPart: kp, slot: 0 },
    { ...base, name: "other-event", world: "seat-secret/w2", keyPart: kp, slot: 0 },
    { ...base, name: "small-order-zero", keyPart: new Uint8Array(32), slot: 0 },
    { ...base, name: "small-order-one", keyPart: littleEndian(1n), slot: 0 },
    { ...base, name: "small-order-p", keyPart: littleEndian(P), slot: 0 },
    { ...base, name: "small-order-p-plus-one", keyPart: littleEndian(P + 1n), slot: 0 },
    { ...base, name: "small-order-zero-top-bit", keyPart: topBit(new Uint8Array(32)), slot: 0 },
    ...small.slice(0, 2).map((u, k) => ({ ...base, name: `small-order-point-${k}`, keyPart: littleEndian(u), slot: 0 })),
    { ...base, viaReader: false, name: "slot-max", keyPart: kp, slot: 0xffffffff },
  ];
}

/** What a read of a one-sale world gives for the case: the ticket's secret, or null when the sale is not a ticket. */
export function secretByReader(c: { world: string; book: Bytes; keyPart: Bytes; slot: number }): Bytes | null {
  const w = worldOf(c.world, c.book);
  w.rawSale(c.slot, W.holderA.addr, w.ref("sale"), c.keyPart, 2n);
  const r = readEventV2(w.input());
  const t = r.tickets.find((x) => x.slot === c.slot);
  if (t === undefined) {
    if (r.sales[0]!.verdict !== "no-secret") throw new Error(`seat secret case ${c.world}: verdict ${r.sales[0]!.verdict}`);
    return null;
  }
  return t.secret;
}

export function seatSecretVectors(): J {
  const cases = specs().map((c) => {
    const w = worldOf(c.world, c.book);
    const input = {
      chainId: CTX.chainId,
      pool: CTX.pool,
      eventKey: w.eventKey,
      book: c.book,
      claimSecret: w.claimKey.secret,
      keyPart: c.keyPart,
      slot: c.slot,
    };
    const secret = seatSecretOf(input);
    if (c.viaReader) {
      const read = secretByReader(c);
      if ((secret === null) !== (read === null) || (secret !== null && toHex(secret) !== toHex(read!))) throw new Error(`seat secret ${c.name}: the reader and the formula differ`);
    }
    return {
      name: c.name,
      world: c.world,
      viaReader: c.viaReader,
      chainId: input.chainId.toString(),
      pool: toHex(input.pool),
      eventKey: toHex(input.eventKey),
      book: toHex(input.book),
      claimSecret: toHex(input.claimSecret),
      keyPart: toHex(input.keyPart),
      slot: input.slot,
      secret: secret === null ? null : toHex(secret),
    };
  });
  return {
    note: "Receipt Pool seat-sale ticket secret vectors. S = X25519(claimSecret, keyPart), none when that is all zero; secret = H(DOM_sb-secret, chainId, pool, eventKey, book, S, keyPart, slot). Every key here is a TEST key.",
    cases,
  };
}
