// Domain separators and fixed constants. DOM_x = keccak256("receipt-pool/v1/x").

import { keccakString } from "./hash.ts";
import type { Bytes } from "./bytes.ts";

export const DOMAIN_PREFIX = "receipt-pool/v1/";

export function domain(name: string): Bytes {
  return keccakString(DOMAIN_PREFIX + name);
}

/** Every domain the v1 formats use. Later specs add their own names; none of these change. */
export const DOM = {
  eventKey: domain("event-key"),
  slotSecret: domain("slot-secret"),
  slotHash: domain("slot-hash"),
  leaf: domain("leaf"),
  pad: domain("pad"),
  node: domain("node"),
  tag: domain("tag"),
  orgTag: domain("org-tag"),
  bodyKey: domain("body-key"),
  bodyIv: domain("body-iv"),
  bodyKs: domain("body-ks"),
  stampTag: domain("stamp-tag"),
  stampKey: domain("stamp-key"),
  stampKs: domain("stamp-ks"),
  // v1.2: the class root, the event's claim key, and the hidden claim.
  classRoot: domain("class-root"),
  claimKey: domain("claim-key"),
  hcKey: domain("hc-key"),
  hcKs: domain("hc-ks"),
  hcMac: domain("hc-mac"),
  hcSecret: domain("hc-secret"),
  // The ticket secret of a seat sold through a seat book.
  sbSecret: domain("sb-secret"),
} as const;

/**
 * RETURN = address(uint160(uint256(keccak256("receipt-pool/v1/return")))): the low 20 bytes.
 * Nobody holds its key, so a ticket moved there can only be voided or reissued.
 */
export const RETURN_ADDRESS: Bytes = keccakString(DOMAIN_PREFIX + "return").slice(12);

export const ZERO_ADDRESS: Bytes = new Uint8Array(20);
export const ZERO32: Bytes = new Uint8Array(32);

/** EIP-712 domain name and version for every signed type. */
export const EIP712_NAME = "Receipt Pool";
export const EIP712_VERSION = "1";
