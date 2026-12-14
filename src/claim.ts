// The first claim of a slot: made by the buyer and found only by holders of the event's claim key (the organiser
// and its doors). Nobody hands the buyer a slot secret: the buyer's fresh X25519 key and the event's claim key
// agree on one, and the tag that carries the buyer's public half looks like random bytes (elligator.ts).
//
// entry (160) = tag (32) || mac (6) || ct (122)
//   S   = X25519(x, claimPublic) = X25519(claimSecret, reveal(tag)); an all-zero S is not a claim
//   K   = H(DOM_hc-key, chainId, pool, eventKey, S, tag)           one key per entry, so no IV is needed
//   pt  = slot (4, big-endian) || kind (1) = 1 || flags (1) || owner (20) || ref (32) || sig (64)
//   ks  = first 122 bytes of H(DOM_hc-ks, K, 0) || ... || H(DOM_hc-ks, K, 3);   ct = pt XOR ks
//   mac = first 6 bytes of H(DOM_hc-mac, K, keccak256(ct))
//   sig = a witness's Paid signature over (eventKey, slot, tag, flags, owner, ref), see eip712.ts
//   b   = H(DOM_hc-secret, chainId, pool, eventKey, S, tag, slot)   the ticket's secret: its slot secret from then on
// The witness sees the tag, slot, owner and ref but never S, so it can neither make nor find a later tag.
// The mac only filters a search: whether a claim counts rests on its signature and on the reader's rule.
//
// The steps: the buyer makes a fresh key (startClaim) and sends the tag with the order; after payment a witness
// signs Paid (signPaid in eip712.ts); the buyer seals the claim to the event's claim key (sealClaim); a holder of
// the claim key finds it (tryOpenClaim, or tryOpenClaimNative on the platform's own X25519).

import { x25519 } from "@noble/curves/ed25519.js";
import { assertLength, concat, equal, isZero, readU32BE, uintBE, xor, type Bytes } from "./bytes.ts";
import { H, addr, b32, keccak256, u256, u32 } from "./hash.ts";
import { DOM } from "./domains.ts";
import { recoverPaid, type PaidMessage } from "./eip712.ts";
import { ENTRY_SIZE, KIND, TAG_SIZE } from "./entry.ts";
import { hiddenKeyPair, revealPublic, revealPublicFast, sharedSecret } from "./elligator.ts";
import type { StreamContext } from "./tags.ts";

export const HC_MAC_SIZE = 6;
export const HC_PT_SIZE = 122;

export interface ClaimKey {
  secret: Bytes;
  public: Bytes;
}

/** The event's claim key, from the organiser's event secret k_E. Its public half goes in the terms. */
export function claimKeyOf(eventKey: Bytes, kE: Bytes): ClaimKey {
  const secret = H(DOM.claimKey, b32(eventKey), b32(kE));
  return { secret, public: x25519.getPublicKey(secret) };
}

const keyOf = (ctx: StreamContext, eventKey: Bytes, S: Bytes, tag: Bytes): Bytes =>
  H(DOM.hcKey, u256(ctx.chainId), addr(ctx.pool), b32(eventKey), b32(S), b32(tag));

// The ticket's secret names its own claim: the tag and the slot are in it. One X25519 secret has many tags (top
// bits, sign, small-order part) that all give the same S, so a secret made from S alone would let a buyer of two
// tickets give both the same secret, and the second would then answer to everything aimed at the first.
const secretOf = (ctx: StreamContext, eventKey: Bytes, S: Bytes, tag: Bytes, slot: number): Bytes =>
  H(DOM.hcSecret, u256(ctx.chainId), addr(ctx.pool), b32(eventKey), b32(S), b32(tag), u32(slot));

function keystream(K: Bytes): Bytes {
  const blocks: Bytes[] = [];
  for (let j = 0; j < 4; j++) blocks.push(H(DOM.hcKs, b32(K), u256(j)));
  return concat(...blocks).slice(0, HC_PT_SIZE);
}

/** The check is over the ciphertext, so a scan drops a foreign entry before it makes any keystream. */
const macOf = (K: Bytes, ct: Bytes) => H(DOM.hcMac, b32(K), keccak256(ct)).slice(0, HC_MAC_SIZE);

/** Step 1, buyer: a fresh key. `tag` goes to the witness with the order; `secret` never leaves the device. */
export function startClaim(): { secret: Bytes; tag: Bytes } {
  const k = hiddenKeyPair();
  return { secret: k.secret, tag: k.hidden };
}

export interface SealedClaim {
  entry: Bytes;
  /** The ticket's secret b: use it as the slot secret for every later tag. */
  ticketSecret: Bytes;
}

/** Step 3, buyer: seal the entry to the event's claim key. `f` is the Paid message the witness signed as `sig`. */
export function sealClaim(ctx: StreamContext, claimPublic: Bytes, secret: Bytes, f: PaidMessage, sig: Bytes): SealedClaim {
  assertLength(sig, 64, "sig");
  // Checked one by one, not only through the total length: a short owner and a long ref add up to the right size.
  assertLength(f.owner, 20, "owner");
  assertLength(f.ref, 32, "ref");
  if (!Number.isInteger(f.flags) || f.flags < 0 || f.flags > 255) throw new Error("flags is a uint8");
  const S = sharedSecret(secret, claimPublic);
  if (!S) throw new Error("claim key is a point of small order");
  const K = keyOf(ctx, f.eventKey, S, f.tag);
  const b = secretOf(ctx, f.eventKey, S, f.tag, f.slot);
  const pt = concat(uintBE(f.slot, 4), new Uint8Array([KIND.CLAIM, f.flags]), f.owner, f.ref, sig);
  assertLength(pt, HC_PT_SIZE, "pt");
  const ct = xor(pt, keystream(K));
  return { entry: concat(f.tag, macOf(K, ct), ct), ticketSecret: b };
}

export interface FoundClaim {
  slot: number;
  flags: number;
  owner: Bytes;
  ref: Bytes;
  tag: Bytes;
  /** Who signed Paid (null when the signature is not valid). The caller checks it against the terms. */
  signer: Bytes | null;
  ticketSecret: Bytes;
}

function openWithShared(ctx: StreamContext, eventKey: Bytes, S: Bytes, entry: Bytes): FoundClaim | null {
  if (isZero(S)) return null;
  const tag = entry.slice(0, TAG_SIZE);
  const K = keyOf(ctx, eventKey, S, tag);
  const ct = entry.slice(TAG_SIZE + HC_MAC_SIZE);
  if (!equal(macOf(K, ct), entry.slice(TAG_SIZE, TAG_SIZE + HC_MAC_SIZE))) return null;
  const pt = xor(ct, keystream(K));
  if (pt[4] !== KIND.CLAIM) return null;
  const f: PaidMessage = { eventKey, slot: readU32BE(pt, 0), tag, flags: pt[5]!, owner: pt.slice(6, 26), ref: pt.slice(26, 58) };
  return {
    slot: f.slot,
    flags: f.flags,
    owner: f.owner,
    ref: f.ref,
    tag,
    signer: recoverPaid(ctx, f, pt.slice(58, 122)),
    ticketSecret: secretOf(ctx, eventKey, S, tag, f.slot),
  };
}

/** Reader: try one entry with the claim key's secret half. null = not a claim of this event. */
export function tryOpenClaim(ctx: StreamContext, eventKey: Bytes, claimSecret: Bytes, entry: Bytes): FoundClaim | null {
  assertLength(entry, ENTRY_SIZE, "entry");
  const S = sharedSecret(claimSecret, revealPublic(entry.slice(0, TAG_SIZE)));
  return S ? openWithShared(ctx, eventKey, S, entry) : null;
}

/** The claim key's secret half as a platform key, for tryOpenClaimNative. */
export function importClaimSecret(claimSecret: Bytes): Promise<CryptoKey> {
  assertLength(claimSecret, 32, "claim secret");
  // PKCS#8 for an X25519 private key (RFC 8410): a fixed 16-byte header, then the 32 key bytes.
  const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20, ...claimSecret]);
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "X25519" }, false, ["deriveBits"]);
}

/** tryOpenClaim on the platform's own X25519 and the fast map: the same answer, several times faster. */
export async function tryOpenClaimNative(ctx: StreamContext, eventKey: Bytes, key: CryptoKey, entry: Bytes): Promise<FoundClaim | null> {
  assertLength(entry, ENTRY_SIZE, "entry");
  let S: Bytes;
  try {
    const pub = await crypto.subtle.importKey("raw", new Uint8Array(revealPublicFast(entry.slice(0, TAG_SIZE))), { name: "X25519" }, false, []);
    S = new Uint8Array(await crypto.subtle.deriveBits({ name: "X25519", public: pub }, key, 256));
  } catch {
    return null; // a point of small order: the platform refuses the all-zero result
  }
  return openWithShared(ctx, eventKey, S, entry);
}
