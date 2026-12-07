// Timestamp entries, carried at the stamp place of a batch. A stamp proves "existed by" the batch's
// time: item -> list chunk (BMT path) -> entry in batch -> batch(index).time. It proves no authorship.
//   tag      = H(DOM_stamp-tag, chainId, pool, listRoot)
//   stampKey = H(DOM_stamp-key, chainId, pool, listRoot)
//   body     = first 128 bytes of H(DOM_stamp-ks, stampKey, 0) || ... || H(..., 3)
// listRoot is the Swarm address of a list chunk holding up to 128 item addresses.

import { concat, type Bytes } from "./bytes.ts";
import { H, addr, b32, u256 } from "./hash.ts";
import { DOM } from "./domains.ts";
import { verifySegmentProof } from "./batch.ts";
import type { StreamContext } from "./tags.ts";

export const STAMP_LIST_MAX_ITEMS = 128;

export function stampTag(ctx: StreamContext, listRoot: Bytes): Bytes {
  return H(DOM.stampTag, u256(ctx.chainId), addr(ctx.pool), b32(listRoot));
}

export function stampKey(ctx: StreamContext, listRoot: Bytes): Bytes {
  return H(DOM.stampKey, u256(ctx.chainId), addr(ctx.pool), b32(listRoot));
}

export function stampEntry(ctx: StreamContext, listRoot: Bytes): Bytes {
  const key = stampKey(ctx, listRoot);
  const blocks: Bytes[] = [];
  for (let j = 0; j < 4; j++) blocks.push(H(DOM.stampKs, key, u256(j)));
  return concat(stampTag(ctx, listRoot), concat(...blocks).slice(0, 128));
}

/** The list chunk's payload: the item addresses, 32 bytes each, in order. */
export function stampListPayload(items: Bytes[]): Bytes {
  if (items.length < 1 || items.length > STAMP_LIST_MAX_ITEMS) throw new Error("a stamp list holds 1 to 128 items");
  return concat(...items.map((i) => b32(i)));
}

/**
 * Checks that `item` is item `itemIndex` of the list chunk `listRoot` of `span` bytes. The index must fall
 * inside the span: the zero padding after a short list would otherwise "prove" a zero item.
 */
export function verifyStampItem(listRoot: Bytes, span: number, itemIndex: number, item: Bytes, path: Bytes[]): boolean {
  if (!Number.isInteger(span) || span < 32 || span > 32 * STAMP_LIST_MAX_ITEMS || span % 32 !== 0) return false;
  if (!Number.isInteger(itemIndex) || itemIndex < 0 || itemIndex * 32 >= span) return false;
  return verifySegmentProof(listRoot, span, itemIndex, item, path);
}
