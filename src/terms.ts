// TermsV1: canonical ABI encoding of one TermsV1 argument, the schema read from raw bytes,
// and the validity rule. The decoder accepts exactly the canonical encodings, which is the
// same set as "decodes as TermsV1 and equals the re-encoding of its own decoding".

import { bytesToBigInt, concat, isZero, type Bytes } from "./bytes.ts";
import { addr, b32, u16, u256, u32, u64, u8 } from "./hash.ts";

export const TERMS_MAX_BYTES = 8192;

export const MOVE_MODE = { LOCKED: 0, EXCHANGE_ONLY: 1, GIFT: 2 } as const;
/** 0 = till attests payment: the only payMode a v1 reader accepts. */
export const PAY_MODE_TILL = 0;
export const SCOPE = { VOID: 1, REISSUE: 2 } as const;
export const SCOPES_RESERVED_MASK = 0xfc;
/** A delegate's notAfter is read as at most the version's time plus 400 days. */
export const DELEGATE_MAX_SECONDS = 400n * 86400n;

export interface TermsClass {
  id: number; // uint32
  moveMode: number; // uint8
  maxMoves: number; // uint16
  payMode: number; // uint8
}

export interface TermsTill {
  key: Bytes; // address
  notAfter: bigint; // uint64
  firstSlot: number; // uint32
  slotCount: number; // uint32
}

export interface TermsDelegate {
  key: Bytes; // address
  scopes: number; // uint8
  notAfter: bigint; // uint64
}

export interface TermsV1 {
  schema: number; // uint16
  classes: TermsClass[];
  transferCutoff: bigint; // uint64
  tills: TermsTill[];
  delegates: TermsDelegate[];
  modules: Bytes[]; // address[]
  orderKey: Bytes; // bytes
  leafListRef: Bytes; // bytes32
  metaRef: Bytes; // bytes32
}

const HEAD_WORDS = 9;
const CLASS_WORDS = 4;
const TILL_WORDS = 4;
const DELEGATE_WORDS = 3;

function padRight32(b: Bytes): Bytes {
  const len = Math.ceil(b.length / 32) * 32;
  const out = new Uint8Array(len);
  out.set(b, 0);
  return out;
}

/** abi.encode(t) for one argument t of type TermsV1: begins with the offset word 0x20. */
export function encodeTerms(t: TermsV1): Bytes {
  const classes = concat(
    u256(t.classes.length),
    ...t.classes.map((c) => concat(u32(c.id), u8(c.moveMode), u16(c.maxMoves), u8(c.payMode))),
  );
  const tills = concat(
    u256(t.tills.length),
    ...t.tills.map((x) => concat(addr(x.key), u64(x.notAfter), u32(x.firstSlot), u32(x.slotCount))),
  );
  const delegates = concat(
    u256(t.delegates.length),
    ...t.delegates.map((d) => concat(addr(d.key), u8(d.scopes), u64(d.notAfter))),
  );
  const modules = concat(u256(t.modules.length), ...t.modules.map((m) => addr(m)));
  const orderKey = concat(u256(t.orderKey.length), padRight32(t.orderKey));

  let cursor = HEAD_WORDS * 32;
  const offClasses = cursor;
  cursor += classes.length;
  const offTills = cursor;
  cursor += tills.length;
  const offDelegates = cursor;
  cursor += delegates.length;
  const offModules = cursor;
  cursor += modules.length;
  const offOrderKey = cursor;

  const head = concat(
    u16(t.schema),
    u256(offClasses),
    u64(t.transferCutoff),
    u256(offTills),
    u256(offDelegates),
    u256(offModules),
    u256(offOrderKey),
    b32(t.leafListRef),
    b32(t.metaRef),
  );
  return concat(u256(0x20), head, classes, tills, delegates, modules, orderKey);
}

/**
 * Schema of a version, from its raw bytes without decoding: if the bytes are at least 64 long
 * and the first word is 0x20, the second word as a uint256; otherwise 0.
 */
export function schemaOf(terms: Bytes): bigint {
  if (terms.length < 64) return 0n;
  if (bytesToBigInt(terms.slice(0, 32)) !== 0x20n) return 0n;
  return bytesToBigInt(terms.slice(32, 64));
}

class Cursor {
  constructor(
    readonly b: Bytes,
    readonly base: number,
  ) {}
  word(rel: number): Bytes {
    const at = this.base + rel;
    if (at < 0 || at + 32 > this.b.length) throw new NonCanonical("read past end");
    return this.b.slice(at, at + 32);
  }
  uint(rel: number, bits: number): bigint {
    const v = bytesToBigInt(this.word(rel));
    if (v >= 1n << BigInt(bits)) throw new NonCanonical(`uint${bits} has high bits set`);
    return v;
  }
  address(rel: number): Bytes {
    const w = this.word(rel);
    if (!isZero(w.slice(0, 12))) throw new NonCanonical("address has high bytes set");
    return w.slice(12);
  }
}

class NonCanonical extends Error {}

/** Decodes canonical TermsV1 bytes; null for anything that is not exactly a canonical encoding. */
export function decodeTermsCanonical(terms: Bytes): TermsV1 | null {
  try {
    return decodeStrict(terms);
  } catch (e) {
    if (e instanceof NonCanonical) return null;
    throw e;
  }
}

function decodeStrict(b: Bytes): TermsV1 {
  if (b.length % 32 !== 0) throw new NonCanonical("length not a multiple of 32");
  if (b.length < 32 + HEAD_WORDS * 32) throw new NonCanonical("shorter than the head");
  if (bytesToBigInt(b.slice(0, 32)) !== 0x20n) throw new NonCanonical("first word is not 0x20");
  const c = new Cursor(b, 32);
  const bodyLength = b.length - 32;

  const schema = Number(c.uint(0, 16));
  const transferCutoff = c.uint(64, 64);
  const leafListRef = c.word(224);
  const metaRef = c.word(256);

  let cursor = HEAD_WORDS * 32;
  const expectOffset = (headRel: number) => {
    const off = bytesToBigInt(c.word(headRel));
    if (off !== BigInt(cursor)) throw new NonCanonical("offset is not canonical");
  };
  const readLength = (wordsPerItem: number): number => {
    const len = bytesToBigInt(c.word(cursor));
    const room = BigInt(bodyLength - cursor - 32);
    if (len * BigInt(wordsPerItem * 32) > room) throw new NonCanonical("array longer than the bytes");
    cursor += 32;
    return Number(len);
  };

  expectOffset(32);
  const classes: TermsClass[] = [];
  for (let k = 0, n = readLength(CLASS_WORDS); k < n; k++) {
    classes.push({
      id: Number(c.uint(cursor, 32)),
      moveMode: Number(c.uint(cursor + 32, 8)),
      maxMoves: Number(c.uint(cursor + 64, 16)),
      payMode: Number(c.uint(cursor + 96, 8)),
    });
    cursor += CLASS_WORDS * 32;
  }

  expectOffset(96);
  const tills: TermsTill[] = [];
  for (let k = 0, n = readLength(TILL_WORDS); k < n; k++) {
    tills.push({
      key: c.address(cursor),
      notAfter: c.uint(cursor + 32, 64),
      firstSlot: Number(c.uint(cursor + 64, 32)),
      slotCount: Number(c.uint(cursor + 96, 32)),
    });
    cursor += TILL_WORDS * 32;
  }

  expectOffset(128);
  const delegates: TermsDelegate[] = [];
  for (let k = 0, n = readLength(DELEGATE_WORDS); k < n; k++) {
    delegates.push({
      key: c.address(cursor),
      scopes: Number(c.uint(cursor + 32, 8)),
      notAfter: c.uint(cursor + 64, 64),
    });
    cursor += DELEGATE_WORDS * 32;
  }

  expectOffset(160);
  const modules: Bytes[] = [];
  for (let k = 0, n = readLength(1); k < n; k++) {
    modules.push(c.address(cursor));
    cursor += 32;
  }

  expectOffset(192);
  const lenWord = bytesToBigInt(c.word(cursor));
  const room = BigInt(bodyLength - cursor - 32);
  if (lenWord > room) throw new NonCanonical("bytes longer than the data");
  const keyLen = Number(lenWord);
  cursor += 32;
  const padded = Math.ceil(keyLen / 32) * 32;
  if (cursor + padded > bodyLength) throw new NonCanonical("bytes padding past end");
  const orderKey = b.slice(32 + cursor, 32 + cursor + keyLen);
  if (!isZero(b.slice(32 + cursor + keyLen, 32 + cursor + padded))) throw new NonCanonical("dirty padding");
  cursor += padded;

  if (cursor !== bodyLength) throw new NonCanonical("trailing bytes");

  return { schema, classes, transferCutoff, tills, delegates, modules, orderKey, leafListRef, metaRef };
}

export type TermsVerdict =
  | { schema: bigint; valid: true; terms: TermsV1 }
  | { schema: bigint; valid: false; reason: string };

/**
 * The validity rule for one version, given the event's N. A version whose schema is not 1 is
 * reported with valid: false; the reader treats it as "event unsupported", not as "invalid".
 */
export function checkTerms(terms: Bytes, N: number): TermsVerdict {
  const schema = schemaOf(terms);
  if (schema !== 1n) return { schema, valid: false, reason: "schema is not 1" };
  const t = decodeTermsCanonical(terms);
  if (!t) return { schema, valid: false, reason: "not the canonical TermsV1 encoding" };
  for (let k = 1; k < t.classes.length; k++) {
    if (!(t.classes[k]!.id > t.classes[k - 1]!.id)) return { schema, valid: false, reason: "class ids not ascending" };
  }
  for (const cl of t.classes) {
    if (cl.moveMode > 2) return { schema, valid: false, reason: "moveMode above 2" };
  }
  for (const till of t.tills) {
    if (till.slotCount < 1) return { schema, valid: false, reason: "till slotCount is 0" };
    if (till.firstSlot + till.slotCount > N) return { schema, valid: false, reason: "till range past N" };
  }
  for (const d of t.delegates) {
    if ((d.scopes & SCOPES_RESERVED_MASK) !== 0) return { schema, valid: false, reason: "delegate scopes reserved bits" };
  }
  return { schema, valid: true, terms: t };
}

export function classOf(t: TermsV1, id: number): TermsClass | undefined {
  return t.classes.find((c) => c.id === id);
}

/** A delegate's notAfter as read: capped at version time + 400 days. */
export function delegateLimit(d: TermsDelegate, versionTime: bigint): bigint {
  const cap = versionTime + DELEGATE_MAX_SECONDS;
  return d.notAfter < cap ? d.notAfter : cap;
}

export function emptyTerms(): TermsV1 {
  return {
    schema: 1,
    classes: [],
    transferCutoff: 0n,
    tills: [],
    delegates: [],
    modules: [],
    orderKey: new Uint8Array(0),
    leafListRef: new Uint8Array(32),
    metaRef: new Uint8Array(32),
  };
}
