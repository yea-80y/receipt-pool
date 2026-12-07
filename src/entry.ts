// Entries: 160 bytes = tag (32) || iv (10) || ct (118).
// pt (118) = kind (1) || flags (1) || owner (20) || ref (32) || sig (64), encrypted under a key
// only holders of the slot secret can derive, with a synthetic IV that the reader re-checks.

import { assertLength, concat, equal, xor, type Bytes } from "./bytes.ts";
import { H, addr, b32, keccak256, u256 } from "./hash.ts";
import { DOM } from "./domains.ts";
import { entryDigest } from "./eip712.ts";
import { signDigest } from "./sig.ts";
import { holderTag, orgTag, type StreamContext } from "./tags.ts";

export const ENTRY_SIZE = 160;
export const TAG_SIZE = 32;
export const IV_SIZE = 10;
export const PT_SIZE = 118;

/** Entry kinds. */
export const KIND = { CLAIM: 1, MOVE: 2, VOID: 3, REISSUE: 4 } as const;
/** flags bit 0 = locked; every other bit must be 0. */
export const FLAG_LOCKED = 1;
export const FLAGS_RESERVED_MASK = 0xfe;

export interface EntryBody {
  kind: number;
  flags: number;
  owner: Bytes;
  ref: Bytes;
  sig: Bytes;
}

/** K = H(DOM_body-key, chainId, pool, s_i, tag). */
export function bodyKey(ctx: StreamContext, secret: Bytes, tag: Bytes): Bytes {
  return H(DOM.bodyKey, u256(ctx.chainId), addr(ctx.pool), b32(secret), b32(tag));
}

/** iv = first 10 bytes of H(DOM_body-iv, K, keccak256(pt)). */
export function bodyIv(K: Bytes, pt: Bytes): Bytes {
  assertLength(pt, PT_SIZE, "pt");
  return H(DOM.bodyIv, b32(K), keccak256(pt)).slice(0, IV_SIZE);
}

/** ks = first 118 bytes of H(DOM_body-ks, K, ivPad, 0) || ... || H(..., 3); ivPad = iv right-padded to 32. */
export function keystream(K: Bytes, iv: Bytes): Bytes {
  assertLength(iv, IV_SIZE, "iv");
  const ivPad = new Uint8Array(32);
  ivPad.set(iv, 0);
  const blocks: Bytes[] = [];
  for (let j = 0; j < 4; j++) blocks.push(H(DOM.bodyKs, b32(K), ivPad, u256(j)));
  return concat(...blocks).slice(0, PT_SIZE);
}

export function encodePt(body: EntryBody): Bytes {
  if (!Number.isInteger(body.kind) || body.kind < 0 || body.kind > 255) throw new Error("kind is a uint8");
  if (!Number.isInteger(body.flags) || body.flags < 0 || body.flags > 255) throw new Error("flags is a uint8");
  assertLength(body.owner, 20, "owner");
  assertLength(body.ref, 32, "ref");
  assertLength(body.sig, 64, "sig");
  return concat(new Uint8Array([body.kind, body.flags]), body.owner, body.ref, body.sig);
}

export function decodePt(pt: Bytes): EntryBody {
  assertLength(pt, PT_SIZE, "pt");
  return {
    kind: pt[0]!,
    flags: pt[1]!,
    owner: pt.slice(2, 22),
    ref: pt.slice(22, 54),
    sig: pt.slice(54, 118),
  };
}

/** Encrypts a body under its tag. */
export function sealEntry(ctx: StreamContext, secret: Bytes, tag: Bytes, body: EntryBody): Bytes {
  const pt = encodePt(body);
  const K = bodyKey(ctx, secret, tag);
  const iv = bodyIv(K, pt);
  return concat(b32(tag), iv, xor(pt, keystream(K, iv)));
}

/** Decrypts an entry with the slot secret; null when the synthetic IV does not match (the reader ignores it). */
export function openEntry(ctx: StreamContext, secret: Bytes, entry: Bytes): EntryBody | null {
  assertLength(entry, ENTRY_SIZE, "entry");
  const tag = entry.slice(0, TAG_SIZE);
  const iv = entry.slice(TAG_SIZE, TAG_SIZE + IV_SIZE);
  const ct = entry.slice(TAG_SIZE + IV_SIZE);
  const K = bodyKey(ctx, secret, tag);
  const pt = xor(ct, keystream(K, iv));
  if (!equal(bodyIv(K, pt), iv)) return null;
  return decodePt(pt);
}

export interface SignedEntryInput {
  eventKey: Bytes;
  secret: Bytes;
  tag: Bytes;
  kind: number;
  flags: number;
  owner: Bytes;
  ref: Bytes;
}

/** Signs Entry(eventKey, tag, kind, flags, owner, ref) and seals it. */
export function makeEntry(ctx: StreamContext, input: SignedEntryInput, signerKey: Bytes): Bytes {
  const digest = entryDigest(ctx, {
    eventKey: input.eventKey,
    tag: input.tag,
    kind: input.kind,
    flags: input.flags,
    owner: input.owner,
    ref: input.ref,
  });
  const sig = signDigest(signerKey, digest);
  return sealEntry(ctx, input.secret, input.tag, {
    kind: input.kind,
    flags: input.flags,
    owner: input.owner,
    ref: input.ref,
    sig,
  });
}

/** A first claim: tag(i, 0, 0), signed by the account's key or a till. */
export function buildClaim(
  ctx: StreamContext,
  eventKeyValue: Bytes,
  secret: Bytes,
  p: { owner: Bytes; ref: Bytes; flags?: number },
  signerKey: Bytes,
): Bytes {
  const tag = holderTag(ctx, eventKeyValue, secret, 0, 0);
  return makeEntry(
    ctx,
    { eventKey: eventKeyValue, secret, tag, kind: KIND.CLAIM, flags: p.flags ?? 0, owner: p.owner, ref: p.ref },
    signerKey,
  );
}

/** A move by the current owner from state (n, v): tag(i, n, v + 1). */
export function buildMove(
  ctx: StreamContext,
  eventKeyValue: Bytes,
  secret: Bytes,
  at: { n: number; v: number },
  p: { newOwner: Bytes; ref: Bytes; flags?: number },
  ownerKey: Bytes,
): Bytes {
  const tag = holderTag(ctx, eventKeyValue, secret, at.n, at.v + 1);
  return makeEntry(
    ctx,
    { eventKey: eventKeyValue, secret, tag, kind: KIND.MOVE, flags: p.flags ?? 0, owner: p.newOwner, ref: p.ref },
    ownerKey,
  );
}

/** A void from epoch n: orgTag(i, n + 1); owner, ref and flags are zero. */
export function buildVoid(ctx: StreamContext, eventKeyValue: Bytes, secret: Bytes, n: number, signerKey: Bytes): Bytes {
  const tag = orgTag(ctx, eventKeyValue, secret, n + 1);
  return makeEntry(
    ctx,
    {
      eventKey: eventKeyValue,
      secret,
      tag,
      kind: KIND.VOID,
      flags: 0,
      owner: new Uint8Array(20),
      ref: new Uint8Array(32),
    },
    signerKey,
  );
}

/** A reissue from epoch n: orgTag(i, n + 1). */
export function buildReissue(
  ctx: StreamContext,
  eventKeyValue: Bytes,
  secret: Bytes,
  n: number,
  p: { owner: Bytes; ref: Bytes; flags?: number },
  signerKey: Bytes,
): Bytes {
  const tag = orgTag(ctx, eventKeyValue, secret, n + 1);
  return makeEntry(
    ctx,
    { eventKey: eventKeyValue, secret, tag, kind: KIND.REISSUE, flags: p.flags ?? 0, owner: p.owner, ref: p.ref },
    signerKey,
  );
}

/** Filler: 160 uniform random bytes. No app may use any other filler. */
export function filler(): Bytes {
  return crypto.getRandomValues(new Uint8Array(ENTRY_SIZE));
}
