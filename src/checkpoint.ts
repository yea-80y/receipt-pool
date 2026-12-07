// A reader's checkpoint as bytes, so a device can keep it and resume. This library's own format, not a
// format of the standard. The bytes are trusted state: the holder authenticates them (a door: under its
// pass secret), never under a key derived from the event's slot secrets.

import { assertLength, concat, equal, readU32BE, readUintBE, uintBE, type Bytes } from "./bytes.ts";
import type { AccountKey, ReaderGroupState, ReaderState, SlotStatus } from "./reader.ts";

const FORMAT = 1;
const STATUSES: SlotStatus[] = ["unclaimed", "owned", "returned", "void"];
const UINT32_MAX = 0xffffffff;

function u32(n: number): Bytes {
  if (!Number.isInteger(n) || n < 0 || n > UINT32_MAX) throw new Error("value out of uint32 range");
  return uintBE(n, 4);
}

function u64(n: number | bigint): Bytes {
  const v = BigInt(n);
  if (v < 0n || v >= 1n << 64n) throw new Error("value out of uint64 range");
  return uintBE(v, 8);
}

export function encodeReaderState(s: ReaderState): Bytes {
  assertLength(s.pool, 20, "pool");
  assertLength(s.eventKey, 32, "eventKey");
  assertLength(s.root, 32, "root");
  const parts: Bytes[] = [
    new Uint8Array([FORMAT]),
    uintBE(s.chainId, 32),
    s.pool,
    s.eventKey,
    u32(s.N),
    s.root,
    u64(s.count),
    u32(s.versionPins.length),
  ];
  for (const p of s.versionPins) {
    assertLength(p, 32, "version pin");
    parts.push(p);
  }
  parts.push(u32(s.keys.length));
  for (const k of s.keys) {
    assertLength(k.key, 20, "account key");
    parts.push(k.key, u64(k.fromBatch));
  }
  parts.push(u32(s.groups.length));
  for (const g of s.groups) {
    assertLength(g.state.owner, 20, "owner");
    const status = STATUSES.indexOf(g.state.status);
    if (status < 0) throw new Error("unknown slot status");
    if (!Number.isInteger(g.state.flags) || g.state.flags < 0 || g.state.flags > 0xff) throw new Error("flags out of range");
    parts.push(u32(g.rep), u32(g.members.length), ...g.members.map(u32));
    parts.push(u32(g.state.n), u32(g.state.v), new Uint8Array([status]), g.state.owner, new Uint8Array([g.state.flags]));
    parts.push(new Uint8Array([g.lastTouch === null ? 0 : 1]), u64(g.lastTouch ?? 0));
  }
  return concat(...parts);
}

/**
 * What a device keeps, as one set of bytes under one authentication: the stream's fingerprint at the
 * checkpoint's count (its sync continues `acc` from here), the read under the accepted versions and keys,
 * and, when they differ, the read under everything the chain showed. Both reads are at the same count.
 */
export interface Checkpoint {
  acc: Bytes;
  pinned: ReaderState;
  shown: ReaderState | null;
}

const CHECKPOINT_FORMAT = 1;

function sameStream(a: ReaderState, b: ReaderState): boolean {
  return (
    a.chainId === b.chainId &&
    equal(a.pool, b.pool) &&
    equal(a.eventKey, b.eventKey) &&
    a.N === b.N &&
    equal(a.root, b.root) &&
    a.count === b.count
  );
}

export function encodeCheckpoint(c: Checkpoint): Bytes {
  assertLength(c.acc, 32, "acc");
  if (c.shown && !sameStream(c.pinned, c.shown)) throw new Error("both reads must be of one event at one count");
  const pinned = encodeReaderState(c.pinned);
  const parts: Bytes[] = [new Uint8Array([CHECKPOINT_FORMAT]), c.acc, u32(pinned.length), pinned];
  if (c.shown) {
    const shown = encodeReaderState(c.shown);
    parts.push(new Uint8Array([1]), u32(shown.length), shown);
  } else parts.push(new Uint8Array([0]));
  return concat(...parts);
}

/** Strict, like `decodeReaderState`; also refuses two reads of different events or counts. Null on failure. */
export function decodeCheckpoint(b: Bytes): Checkpoint | null {
  if (!(b instanceof Uint8Array) || b.length < 1 + 32 + 4 + 1 || b[0] !== CHECKPOINT_FORMAT) return null;
  const acc = b.slice(1, 33);
  const pl = readU32BE(b, 33);
  let o = 37 + pl;
  if (o + 1 > b.length) return null;
  const pinned = decodeReaderState(b.slice(37, o));
  if (!pinned) return null;
  const has = b[o++]!;
  if (has === 0) return o === b.length ? { acc, pinned, shown: null } : null;
  if (has !== 1 || o + 4 > b.length) return null;
  const sl = readU32BE(b, o);
  o += 4;
  if (o + sl !== b.length) return null;
  const shown = decodeReaderState(b.slice(o));
  if (!shown || !sameStream(pinned, shown)) return null;
  return { acc, pinned, shown };
}

/** Strict: refuses any other format number, a field out of range or bytes left over. Null on failure. */
export function decodeReaderState(b: Bytes): ReaderState | null {
  let o = 0;
  const need = (n: number) => {
    if (o + n > b.length) throw new Error("short");
  };
  const take = (n: number) => {
    need(n);
    const out = b.slice(o, o + n);
    o += n;
    return out;
  };
  const r32 = () => {
    need(4);
    const v = readU32BE(b, o);
    o += 4;
    return v;
  };
  const r64 = () => {
    need(8);
    const v = readUintBE(b, o, 8);
    o += 8;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("too large");
    return Number(v);
  };
  try {
    if (!(b instanceof Uint8Array) || b.length < 1 || b[0] !== FORMAT) return null;
    o = 1;
    need(32);
    const chainId = readUintBE(b, o, 32);
    o += 32;
    const pool = take(20);
    const eventKey = take(32);
    const N = r32();
    const root = take(32);
    const count = r64();
    const versionPins: Bytes[] = [];
    for (let k = r32(); k > 0; k--) versionPins.push(take(32));
    const keys: AccountKey[] = [];
    for (let k = r32(); k > 0; k--) keys.push({ key: take(20), fromBatch: r64() });
    const groups: ReaderGroupState[] = [];
    for (let k = r32(); k > 0; k--) {
      const rep = r32();
      const members: number[] = [];
      for (let m = r32(); m > 0; m--) members.push(r32());
      const n = r32();
      const v = r32();
      need(1);
      const status = STATUSES[b[o++]!];
      if (!status) return null;
      const owner = take(20);
      need(1);
      const flags = b[o++]!;
      need(1);
      const has = b[o++]!;
      if (has > 1) return null;
      const lt = r64();
      if (has === 0 && lt !== 0) return null;
      groups.push({ rep, members, state: { n, v, status, owner, flags }, lastTouch: has ? lt : null });
    }
    if (o !== b.length) return null;
    return { chainId, pool, eventKey, N, root, count, versionPins, keys, groups };
  } catch {
    return null;
  }
}
