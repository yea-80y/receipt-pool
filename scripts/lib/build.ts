// Entry and terms builders for scenarios, including deliberately broken entries.

import {
  KIND,
  MOVE_MODE,
  RETURN_ADDRESS,
  SCOPE,
  SECP256K1_N,
  bytesToBigInt,
  concat,
  entryDigest,
  holderTag,
  makeEntry,
  orgTag,
  sealEntry,
  signDigest,
  uintBE,
  type Bytes,
  type TermsClass,
  type TermsDelegate,
  type TermsTill,
  type TermsV1,
} from "../../src/index.ts";
import { CTX, DAY, K, T0, ref, type Scenario, type TestKey } from "./fixtures.ts";

export type Who = TestKey | "RETURN" | "ZERO";

export function who(w: Who): Bytes {
  if (w === "RETURN") return RETURN_ADDRESS;
  if (w === "ZERO") return new Uint8Array(20);
  return w.addr;
}

export const GIFT = 1;
export const EXCHANGE = 2;
export const LOCKED = 3;

export function cls(id: number, moveMode: number, maxMoves = 3, payMode = 0): TermsClass {
  return { id, moveMode, maxMoves, payMode };
}

export function till(key: TestKey, notAfter: bigint, firstSlot: number, slotCount: number): TermsTill {
  return { key: key.addr, notAfter, firstSlot, slotCount };
}

export function delegate(key: TestKey, scopes: number, notAfter: bigint): TermsDelegate {
  return { key: key.addr, scopes, notAfter };
}

/** Terms used by most cases: gift / exchangeOnly / locked classes, one till over all slots, one delegate. */
export function baseTerms(N: number, over: Partial<TermsV1> = {}): TermsV1 {
  return {
    schema: 1,
    classes: [cls(GIFT, MOVE_MODE.GIFT, 3), cls(EXCHANGE, MOVE_MODE.EXCHANGE_ONLY, 0), cls(LOCKED, MOVE_MODE.LOCKED, 0)],
    transferCutoff: T0 + 30n * DAY,
    tills: [till(K.till, T0 + 30n * DAY, 0, N)],
    delegates: [delegate(K.delegate, SCOPE.VOID | SCOPE.REISSUE, T0 + 30n * DAY)],
    modules: [],
    orderKey: new Uint8Array(0),
    leafListRef: new Uint8Array(32),
    metaRef: new Uint8Array(32),
    ...over,
  };
}

/** A standard event: N slots with the given classes, key = issuer, base terms, all at batch 0. */
export function standard(sc: Scenario, over: Partial<TermsV1> = {}): Scenario {
  sc.setKey(K.issuer);
  sc.terms(baseTerms(sc.N, over));
  return sc;
}

interface EntryOpts {
  flags?: number;
  ref?: Bytes;
}

export function claim(sc: Scenario, slot: number, owner: Who, signer: TestKey, o: EntryOpts = {}): Bytes {
  return raw(sc, slot, holderTag(CTX, sc.eventKey, sc.secret(slot), 0, 0), KIND.CLAIM, owner, signer, o);
}

/** A move from state (n, v) of `slot`, signed by `signer`. */
export function move(
  sc: Scenario,
  slot: number,
  at: { n: number; v: number },
  newOwner: Who,
  signer: TestKey,
  o: EntryOpts = {},
): Bytes {
  return raw(sc, slot, holderTag(CTX, sc.eventKey, sc.secret(slot), at.n, at.v + 1), KIND.MOVE, newOwner, signer, o);
}

/** A void from epoch n. */
export function voidE(sc: Scenario, slot: number, n: number, signer: TestKey): Bytes {
  return raw(sc, slot, orgTag(CTX, sc.eventKey, sc.secret(slot), n + 1), KIND.VOID, "ZERO", signer, {
    flags: 0,
    ref: new Uint8Array(32),
  });
}

/** A reissue from epoch n. */
export function reissue(sc: Scenario, slot: number, n: number, owner: Who, signer: TestKey, o: EntryOpts = {}): Bytes {
  return raw(sc, slot, orgTag(CTX, sc.eventKey, sc.secret(slot), n + 1), KIND.REISSUE, owner, signer, o);
}

/** Any kind at any tag, signed properly: for the wrong-kind and wrong-field cases. */
export function raw(
  sc: Scenario,
  slot: number,
  tag: Bytes,
  kind: number,
  owner: Who,
  signer: TestKey,
  o: EntryOpts = {},
): Bytes {
  return makeEntry(
    CTX,
    {
      eventKey: sc.eventKey,
      secret: sc.secret(slot),
      tag,
      kind,
      flags: o.flags ?? 0,
      owner: who(owner),
      ref: o.ref ?? ref(`${sc.name}/${slot}/${kind}/${owner === "RETURN" || owner === "ZERO" ? owner : owner.name}`),
    },
    signer.priv,
  );
}

/** A claim whose signature keeps r and the parity bit but carries s = n/2 + 1 (above the low-s bound). */
export function claimHighS(sc: Scenario, slot: number, owner: Who, signer: TestKey): Bytes {
  const tag = holderTag(CTX, sc.eventKey, sc.secret(slot), 0, 0);
  const r = ref(`${sc.name}/${slot}/high-s`);
  const digest = entryDigest(CTX, { eventKey: sc.eventKey, tag, kind: KIND.CLAIM, flags: 0, owner: who(owner), ref: r });
  return sealEntry(CTX, sc.secret(slot), tag, {
    kind: KIND.CLAIM,
    flags: 0,
    owner: who(owner),
    ref: r,
    sig: withS(signDigest(signer.priv, digest), SECP256K1_N / 2n + 1n),
  });
}

/** Replaces s in a compact signature, keeping r and the parity bit. s must be below 2^255. */
export function withS(compact: Bytes, s: bigint): Bytes {
  const top = 1n << 255n;
  if (s >= top) throw new Error("compact form cannot carry s >= 2^255");
  const parity = bytesToBigInt(compact.slice(32)) & top;
  return concat(compact.slice(0, 32), uintBE(s | parity, 32));
}

export function flipByte(entry: Bytes, at: number): Bytes {
  const out = entry.slice();
  out[at] = out[at]! ^ 0x01;
  return out;
}
