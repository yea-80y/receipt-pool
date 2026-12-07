// Event key, slot secrets, the slot tree and its paths.

import { assertLength, readU32BE, uintBE, concat, type Bytes } from "./bytes.ts";
import { H, addr, b32, u256, u32 } from "./hash.ts";
import { DOM } from "./domains.ts";

/** eventKey = H(DOM_event-key, chainId, registry, account, salt). */
export function eventKey(chainId: bigint, registry: Bytes, account: Bytes, salt: Bytes): Bytes {
  return H(DOM.eventKey, u256(chainId), addr(registry), addr(account), b32(salt));
}

/**
 * Recommended slot-secret derivation (a profile, not part of the reader rule):
 * s_i = H(DOM_slot-secret, eventKey, k_E, i), k_E = 32 random bytes the organiser keeps.
 * Any 32 secret bytes unique per slot are valid slot secrets.
 */
export function slotSecret(eventKeyValue: Bytes, kE: Bytes, i: number): Bytes {
  return H(DOM.slotSecret, b32(eventKeyValue), b32(kE), u32(i));
}

/** slotHash_i = H(DOM_slot-hash, s_i). */
export function slotHash(secret: Bytes): Bytes {
  return H(DOM.slotHash, b32(secret));
}

/** attrs_i: bytes 0-3 = class id (uint32, big-endian); bytes 4-31 opaque to the standard. */
export function makeAttrs(classId: number, rest?: Bytes): Bytes {
  const out = new Uint8Array(32);
  out.set(uintBE(classId, 4), 0);
  if (rest) {
    assertLength(rest, 28, "attrs rest");
    out.set(rest, 4);
  }
  return out;
}

export function classIdOf(attrs: Bytes): number {
  assertLength(attrs, 32, "attrs");
  return readU32BE(attrs, 0);
}

/** leaf_i = H(DOM_leaf, eventKey, i, attrs_i, slotHash_i). */
export function leaf(eventKeyValue: Bytes, i: number, attrs: Bytes, slotHashValue: Bytes): Bytes {
  return H(DOM.leaf, b32(eventKeyValue), u32(i), b32(attrs), b32(slotHashValue));
}

/** Pad leaf for N <= i < 2^d: H(DOM_pad, eventKey, i). */
export function padLeaf(eventKeyValue: Bytes, i: number): Bytes {
  return H(DOM.pad, b32(eventKeyValue), u32(i));
}

/** node = H(DOM_node, left, right). */
export function node(left: Bytes, right: Bytes): Bytes {
  return H(DOM.node, b32(left), b32(right));
}

/** d = max(1, ceil(log2 N)). */
export function treeDepth(N: number): number {
  if (!Number.isInteger(N) || N < 1 || N > 0xffffffff) throw new Error(`N out of range: ${N}`);
  let d = 1;
  while (2 ** d < N) d++;
  return d;
}

export interface SlotTree {
  depth: number;
  N: number;
  /** levels[0] = the 2^d leaves (pads included); levels[depth] = [root]. */
  levels: Bytes[][];
  root: Bytes;
}

/** Builds the slot tree from the N real leaves, in slot order. */
export function buildSlotTree(eventKeyValue: Bytes, leaves: Bytes[]): SlotTree {
  const N = leaves.length;
  const depth = treeDepth(N);
  const width = 2 ** depth;
  const level0: Bytes[] = new Array(width);
  for (let i = 0; i < width; i++) level0[i] = i < N ? b32(leaves[i]!) : padLeaf(eventKeyValue, i);
  const levels: Bytes[][] = [level0];
  for (let j = 0; j < depth; j++) {
    const prev = levels[j]!;
    const next: Bytes[] = new Array(prev.length / 2);
    for (let k = 0; k < next.length; k++) next[k] = node(prev[2 * k]!, prev[2 * k + 1]!);
    levels.push(next);
  }
  return { depth, N, levels, root: levels[depth]![0]! };
}

/** Siblings from level 0 upward. Bit j of i (lowest first) = 1 means the node at level j is the right child. */
export function slotPath(tree: SlotTree, i: number): Bytes[] {
  if (!Number.isInteger(i) || i < 0 || i >= tree.N) throw new Error(`slot ${i} out of range`);
  const path: Bytes[] = [];
  let idx = i;
  for (let j = 0; j < tree.depth; j++) {
    path.push(tree.levels[j]![idx ^ 1]!);
    idx >>>= 1;
  }
  return path;
}

/** Root reached from a leaf and its path; null if the path has the wrong length for N or i >= N. */
export function rootFromPath(N: number, i: number, leafValue: Bytes, path: Bytes[]): Bytes | null {
  const depth = treeDepth(N);
  if (!Number.isInteger(i) || i < 0 || i >= N || path.length !== depth) return null;
  let h = b32(leafValue);
  for (let j = 0; j < depth; j++) {
    const sib = b32(path[j]!);
    h = ((i >>> j) & 1) === 1 ? node(sib, h) : node(h, sib);
  }
  return h;
}

export interface SlotOpening {
  index: number;
  secret: Bytes;
  attrs: Bytes;
}

/** Checks a slot opening (s_i, attrs_i, path) against the registered root R_E. */
export function verifySlotOpening(
  eventKeyValue: Bytes,
  N: number,
  root: Bytes,
  opening: SlotOpening,
  path: Bytes[],
): boolean {
  const lf = leaf(eventKeyValue, opening.index, opening.attrs, slotHash(opening.secret));
  const r = rootFromPath(N, opening.index, lf, path);
  if (!r) return false;
  return r.every((x, k) => x === root[k]);
}

/**
 * The full organiser view: every slot's secret from k_E (recommended profile) and attrs,
 * plus the tree. Returns openings in slot order.
 */
export function deriveEvent(eventKeyValue: Bytes, kE: Bytes, attrsList: Bytes[]) {
  const openings: SlotOpening[] = attrsList.map((attrs, i) => ({
    index: i,
    secret: slotSecret(eventKeyValue, kE, i),
    attrs: b32(attrs),
  }));
  const leaves = openings.map((o) => leaf(eventKeyValue, o.index, o.attrs, slotHash(o.secret)));
  const tree = buildSlotTree(eventKeyValue, leaves);
  return { openings, leaves, tree };
}

/** The published leaf list: 64 bytes a slot, attrs_i || slotHash_i, in slot order. */
export function encodeLeafList(openings: SlotOpening[]): Bytes {
  return concat(...openings.map((o) => concat(b32(o.attrs), slotHash(o.secret))));
}
