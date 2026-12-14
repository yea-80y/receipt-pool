// TermsV2: canonical ABI encoding of one TermsV2 argument and its validity rule. As for TermsV1, the decoder
// accepts exactly the canonical encodings: the same set as "decodes as TermsV2 and equals the re-encoding of its
// own decoding". Every array element type is static, so each array is a length word and its elements inline.
//
//   head (11 words): schema, @classes, transferCutoff, @witnesses, @delegates, @posters, @claimKey, seatBook,
//                    @modules, @orderKey, metaRef
//   tails, in field order: classes, witnesses, delegates, posters, claimKey, modules, orderKey

import { bytesToBigInt, concat, equal, isZero, type Bytes } from "./bytes.ts";
import { addr, b32, u16, u256, u32, u64, u8 } from "./hash.ts";
import { SCOPES_RESERVED_MASK, schemaOf, type TermsDelegate } from "./terms.ts";
import { checkClassTable, classRoot, type ClassRange } from "./classes.ts";
import { isSmallOrderX25519 } from "./x25519.ts";

/** 1 = hidden claim: payment attested by a witness or the issuer key. 2 = seat book: its sale record is the first claim. */
export const PAY_MODE = { HIDDEN_CLAIM: 1, SEAT_BOOK: 2 } as const;
/** A poster that is one plain key. */
export const POSTER_KIND_PLAIN = 0;
/** claimKey type byte: the key that follows is a 32-byte X25519 public key. */
export const CLAIM_KEY_X25519 = 0x01;
const CLAIM_KEY_X25519_LENGTH = 33;

export interface TermsV2Class {
  id: number; // uint32
  moveMode: number; // uint8
  maxMoves: number; // uint16
  payMode: number; // uint8
  firstSlot: number; // uint32
  slotCount: number; // uint32
}

export interface TermsWitness {
  key: Bytes; // address
  notAfter: bigint; // uint64
  firstSlot: number; // uint32
  slotCount: number; // uint32
}

export interface TermsPoster {
  kind: number; // uint8
  key: Bytes; // address
}

export interface TermsV2 {
  schema: number; // uint16
  classes: TermsV2Class[];
  transferCutoff: bigint; // uint64
  witnesses: TermsWitness[];
  delegates: TermsDelegate[];
  posters: TermsPoster[];
  claimKey: Bytes; // bytes: type (1) || key
  seatBook: Bytes; // address
  modules: Bytes[]; // address[]
  orderKey: Bytes; // bytes
  metaRef: Bytes; // bytes32
}

const HEAD_WORDS = 11;
const CLASS_WORDS = 6;
const WITNESS_WORDS = 4;
const DELEGATE_WORDS = 3;
const POSTER_WORDS = 2;

function dynamicBytes(b: Bytes): Bytes {
  const out = new Uint8Array(32 + Math.ceil(b.length / 32) * 32);
  out.set(u256(b.length), 0);
  out.set(b, 32);
  return out;
}

/** abi.encode(t) for one argument t of type TermsV2: begins with the offset word 0x20. */
export function encodeTermsV2(t: TermsV2): Bytes {
  const tails = [
    concat(
      u256(t.classes.length),
      ...t.classes.map((c) =>
        concat(u32(c.id), u8(c.moveMode), u16(c.maxMoves), u8(c.payMode), u32(c.firstSlot), u32(c.slotCount)),
      ),
    ),
    concat(
      u256(t.witnesses.length),
      ...t.witnesses.map((w) => concat(addr(w.key), u64(w.notAfter), u32(w.firstSlot), u32(w.slotCount))),
    ),
    concat(u256(t.delegates.length), ...t.delegates.map((d) => concat(addr(d.key), u8(d.scopes), u64(d.notAfter)))),
    concat(u256(t.posters.length), ...t.posters.map((p) => concat(u8(p.kind), addr(p.key)))),
    dynamicBytes(t.claimKey),
    concat(u256(t.modules.length), ...t.modules.map((m) => addr(m))),
    dynamicBytes(t.orderKey),
  ];
  const offsets: number[] = [];
  let cursor = HEAD_WORDS * 32;
  for (const tail of tails) {
    offsets.push(cursor);
    cursor += tail.length;
  }
  const head = concat(
    u16(t.schema),
    u256(offsets[0]!),
    u64(t.transferCutoff),
    u256(offsets[1]!),
    u256(offsets[2]!),
    u256(offsets[3]!),
    u256(offsets[4]!),
    addr(t.seatBook),
    u256(offsets[5]!),
    u256(offsets[6]!),
    b32(t.metaRef),
  );
  return concat(u256(0x20), head, ...tails);
}

class NonCanonical extends Error {}

/** Reads words of the encoding relative to its body (the bytes after the leading 0x20 word). */
class Cursor {
  constructor(readonly b: Bytes) {}
  word(rel: number): Bytes {
    const at = 32 + rel;
    if (rel < 0 || at + 32 > this.b.length) throw new NonCanonical("read past end");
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

/** Decodes canonical TermsV2 bytes; null for anything that is not exactly a canonical encoding. */
export function decodeTermsV2Canonical(terms: Bytes): TermsV2 | null {
  try {
    return decodeStrict(terms);
  } catch (e) {
    if (e instanceof NonCanonical) return null;
    throw e;
  }
}

function decodeStrict(b: Bytes): TermsV2 {
  if (!(b instanceof Uint8Array)) throw new NonCanonical("not bytes");
  if (b.length % 32 !== 0) throw new NonCanonical("length not a multiple of 32");
  if (b.length < 32 + HEAD_WORDS * 32) throw new NonCanonical("shorter than the head");
  if (bytesToBigInt(b.slice(0, 32)) !== 0x20n) throw new NonCanonical("first word is not 0x20");
  const c = new Cursor(b);
  const bodyLength = b.length - 32;

  const schema = Number(c.uint(0, 16));
  const transferCutoff = c.uint(64, 64);
  const seatBook = c.address(224);
  const metaRef = c.word(320);

  // Each tail must start exactly where the previous one ended: the canonical encoder leaves no gaps and shares none.
  let cursor = HEAD_WORDS * 32;
  const expectOffset = (headRel: number) => {
    if (bytesToBigInt(c.word(headRel)) !== BigInt(cursor)) throw new NonCanonical("offset is not canonical");
  };
  const readLength = (wordsPerItem: number): number => {
    const len = bytesToBigInt(c.word(cursor));
    const room = BigInt(bodyLength - cursor - 32);
    if (len * BigInt(wordsPerItem * 32) > room) throw new NonCanonical("array longer than the bytes");
    cursor += 32;
    return Number(len);
  };
  const readBytes = (): Bytes => {
    const len = bytesToBigInt(c.word(cursor));
    if (len > BigInt(bodyLength - cursor - 32)) throw new NonCanonical("bytes longer than the data");
    const n = Number(len);
    cursor += 32;
    const padded = Math.ceil(n / 32) * 32;
    if (cursor + padded > bodyLength) throw new NonCanonical("bytes padding past end");
    const out = b.slice(32 + cursor, 32 + cursor + n);
    if (!isZero(b.slice(32 + cursor + n, 32 + cursor + padded))) throw new NonCanonical("dirty padding");
    cursor += padded;
    return out;
  };

  expectOffset(32);
  const classes: TermsV2Class[] = [];
  for (let k = 0, n = readLength(CLASS_WORDS); k < n; k++) {
    classes.push({
      id: Number(c.uint(cursor, 32)),
      moveMode: Number(c.uint(cursor + 32, 8)),
      maxMoves: Number(c.uint(cursor + 64, 16)),
      payMode: Number(c.uint(cursor + 96, 8)),
      firstSlot: Number(c.uint(cursor + 128, 32)),
      slotCount: Number(c.uint(cursor + 160, 32)),
    });
    cursor += CLASS_WORDS * 32;
  }

  expectOffset(96);
  const witnesses: TermsWitness[] = [];
  for (let k = 0, n = readLength(WITNESS_WORDS); k < n; k++) {
    witnesses.push({
      key: c.address(cursor),
      notAfter: c.uint(cursor + 32, 64),
      firstSlot: Number(c.uint(cursor + 64, 32)),
      slotCount: Number(c.uint(cursor + 96, 32)),
    });
    cursor += WITNESS_WORDS * 32;
  }

  expectOffset(128);
  const delegates: TermsDelegate[] = [];
  for (let k = 0, n = readLength(DELEGATE_WORDS); k < n; k++) {
    delegates.push({ key: c.address(cursor), scopes: Number(c.uint(cursor + 32, 8)), notAfter: c.uint(cursor + 64, 64) });
    cursor += DELEGATE_WORDS * 32;
  }

  expectOffset(160);
  const posters: TermsPoster[] = [];
  for (let k = 0, n = readLength(POSTER_WORDS); k < n; k++) {
    posters.push({ kind: Number(c.uint(cursor, 8)), key: c.address(cursor + 32) });
    cursor += POSTER_WORDS * 32;
  }

  expectOffset(192);
  const claimKey = readBytes();

  expectOffset(256);
  const modules: Bytes[] = [];
  for (let k = 0, n = readLength(1); k < n; k++) {
    modules.push(c.address(cursor));
    cursor += 32;
  }

  expectOffset(288);
  const orderKey = readBytes();

  if (cursor !== bodyLength) throw new NonCanonical("trailing bytes");

  return { schema, classes, transferCutoff, witnesses, delegates, posters, claimKey, seatBook, modules, orderKey, metaRef };
}

export type TermsV2Verdict =
  | { schema: bigint; verdict: "valid"; terms: TermsV2; unsupportedClasses: number[] }
  | { schema: bigint; verdict: "unsupported"; reason: string }
  | { schema: bigint; verdict: "invalid"; reason: string };

/** The class table a TermsV2 names: what its class root is computed over. */
export function classTableOf(t: TermsV2): ClassRange[] {
  return t.classes.map((c) => ({ id: c.id, firstSlot: c.firstSlot, slotCount: c.slotCount }));
}

/**
 * The verdict on one version, given the event's N, eventKey and registered class root. The order of the checks is
 * part of the rule: a version that is both unsupported and invalid reads unsupported, and of two invalid reasons
 * the earlier one is reported. Each rule is checked over its whole list before the next rule.
 */
export function checkTermsV2(terms: Bytes, N: number, eventKey: Bytes, root: Bytes): TermsV2Verdict {
  const schema = schemaOf(terms);
  const unsupported = (reason: string): TermsV2Verdict => ({ schema, verdict: "unsupported", reason });
  const invalid = (reason: string): TermsV2Verdict => ({ schema, verdict: "invalid", reason });

  if (schema !== 2n) return unsupported("schema is not 2");
  const t = decodeTermsV2Canonical(terms);
  if (!t) return invalid("not the canonical TermsV2 encoding");

  // Rooms a later spec may fill: a reader that does not know them must not judge the version at all.
  if (t.claimKey.length >= 1 && t.claimKey[0] !== CLAIM_KEY_X25519) return unsupported("claim key type");
  if (t.posters.some((p) => p.kind !== POSTER_KIND_PLAIN)) return unsupported("poster kind");

  for (let k = 1; k < t.classes.length; k++) {
    if (!(t.classes[k]!.id > t.classes[k - 1]!.id)) return invalid("class ids not ascending");
  }
  if (t.classes.some((c) => c.moveMode > 2)) return invalid("moveMode above 2");
  const table = classTableOf(t);
  const tableReason = checkClassTable(table, N);
  if (tableReason !== null) return invalid(tableReason);
  if (!equal(classRoot(eventKey, N, t.seatBook, table), root)) return invalid("class root");
  if (t.witnesses.some((w) => w.slotCount < 1)) return invalid("witness slotCount is 0");
  if (t.witnesses.some((w) => w.firstSlot + w.slotCount > N)) return invalid("witness range past N");
  if (t.delegates.some((d) => (d.scopes & SCOPES_RESERVED_MASK) !== 0)) return invalid("delegate scopes reserved bits");
  for (let j = 1; j < t.posters.length; j++) {
    for (let k = 0; k < j; k++) if (equal(t.posters[j]!.key, t.posters[k]!.key)) return invalid("poster key repeated");
  }
  if (t.claimKey.length >= 1 && t.claimKey.length !== CLAIM_KEY_X25519_LENGTH) return invalid("claim key length");
  if (t.claimKey.length === CLAIM_KEY_X25519_LENGTH && isSmallOrderX25519(t.claimKey.slice(1))) {
    return invalid("claim key of small order");
  }
  const paying = (m: number) => m === PAY_MODE.HIDDEN_CLAIM || m === PAY_MODE.SEAT_BOOK;
  if (t.claimKey.length === 0 && t.classes.some((c) => paying(c.payMode))) return invalid("no claim key");
  if (isZero(t.seatBook) && t.classes.some((c) => c.payMode === PAY_MODE.SEAT_BOOK)) return invalid("no seat book");

  // Ids are strictly ascending by now, so the list is too.
  const unsupportedClasses = t.classes.filter((c) => !paying(c.payMode)).map((c) => c.id);
  return { schema, verdict: "valid", terms: t, unsupportedClasses };
}

export function emptyTermsV2(): TermsV2 {
  return {
    schema: 2,
    classes: [],
    transferCutoff: 0n,
    witnesses: [],
    delegates: [],
    posters: [],
    claimKey: new Uint8Array(0),
    seatBook: new Uint8Array(20),
    modules: [],
    orderKey: new Uint8Array(0),
    metaRef: new Uint8Array(32),
  };
}
