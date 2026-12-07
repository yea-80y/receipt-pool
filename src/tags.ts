// Tags: the only part of an entry a non-holder sees, and indistinguishable from random to them.

import type { Bytes } from "./bytes.ts";
import { H, addr, b32, u256, u32 } from "./hash.ts";
import { DOM } from "./domains.ts";

export interface StreamContext {
  chainId: bigint;
  /** The stream contract address ("pool"). */
  pool: Bytes;
}

/** Holder tag: tag(i, n, v) = H(DOM_tag, chainId, pool, eventKey, s_i, n, v). */
export function holderTag(ctx: StreamContext, eventKeyValue: Bytes, secret: Bytes, n: number, v: number): Bytes {
  return H(DOM.tag, u256(ctx.chainId), addr(ctx.pool), b32(eventKeyValue), b32(secret), u32(n), u32(v));
}

/** Organiser tag: orgTag(i, n) = H(DOM_org-tag, chainId, pool, eventKey, s_i, n). */
export function orgTag(ctx: StreamContext, eventKeyValue: Bytes, secret: Bytes, n: number): Bytes {
  return H(DOM.orgTag, u256(ctx.chainId), addr(ctx.pool), b32(eventKeyValue), b32(secret), u32(n));
}
