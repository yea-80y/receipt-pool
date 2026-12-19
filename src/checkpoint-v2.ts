// A schema 2 door's checkpoint as bytes, and its seal. This library's own format, not one of the standard: a door
// that cannot read it reads from the start, which costs time, never correctness. The reader state's canonical form is
// the JSON of the vectors; these bytes are one way to keep it.
//
// Sealed because the state is trusted on load and never re-checked: its real job is authenticity. Every door of the
// event holds the claim secret and can derive every ticket secret from the stream anyway, so the key comes from a
// secret only this device holds, never from the claim secret alone.

import { assertLength, concat, equal, readU32BE, readUintBE, uintBE, utf8, type Bytes } from "./bytes.ts";
import { versionPin, type AccountKey, type RegistryVersion, type SlotStatus } from "./reader.ts";
import type { ReaderStateV2, SaleResult, SaleVerdict, TicketStateV2, VersionStateV2 } from "./reader-v2.ts";
import { SALES_FINGERPRINT_SIZE, type SalesHead } from "./seatbook.ts";

/** Format ids, one per kind of bytes, so one kind never decodes as another (schema 1's are 1). */
const STATE_FORMAT = 0x21;
const CHECKPOINT_FORMAT = 0x22;
const SEALED_FORMAT = 0x23;

/** A poster's fingerprint over its own records, as the stream keeps it (the chain layer's OWN_FINGERPRINT_SIZE). */
const OWN_FINGERPRINT_SIZE = 26;
const STATUSES: SlotStatus[] = ["unclaimed", "owned", "returned", "void"];
/** Every verdict a checkpoint can hold, in a fixed order: the byte is the index. `not-read` never is one. */
const VERDICTS: SaleVerdict[] = [
  "version-invalid",
  "other-book",
  "no-class",
  "class-unsupported",
  "not-seated",
  "slot-claimed",
  "bad-owner",
  "bad-ref",
  "no-secret",
  "ticket",
];
const VERSION_VERDICTS: VersionStateV2["verdict"][] = [null, "valid", "invalid"];
const UINT32_MAX = 0xffffffff;

function u32(n: number, what: string): Bytes {
  if (!Number.isInteger(n) || n < 0 || n > UINT32_MAX) throw new Error(`${what} out of uint32 range`);
  return uintBE(n, 4);
}

function u64(n: number | bigint, what: string): Bytes {
  if (typeof n === "number" && !Number.isSafeInteger(n)) throw new Error(`${what} is not a whole number`);
  const v = BigInt(n);
  if (v < 0n || v >= 1n << 64n) throw new Error(`${what} out of uint64 range`);
  return uintBE(v, 8);
}

function byte(n: number, what: string): Bytes {
  if (!Number.isInteger(n) || n < 0 || n > 0xff) throw new Error(`${what} out of byte range`);
  return new Uint8Array([n]);
}

/** One byte 0 for null, else 1 and the value. */
function maybe<T>(v: T | null, put: (v: T) => Bytes): Bytes {
  return v === null ? new Uint8Array([0]) : concat(new Uint8Array([1]), put(v));
}

function sized(b: Bytes, n: number, what: string): Bytes {
  assertLength(b, n, what);
  return b;
}

export function encodeReaderStateV2(s: ReaderStateV2): Bytes {
  if (s.chainId < 0n || s.chainId >= 1n << 256n) throw new Error("chainId out of uint256 range");
  const parts: Bytes[] = [
    new Uint8Array([STATE_FORMAT]),
    uintBE(s.chainId, 32),
    sized(s.pool, 20, "pool"),
    sized(s.eventKey, 32, "eventKey"),
    u32(s.N, "N"),
    sized(s.root, 32, "root"),
    sized(s.claimKey, 32, "claimKey"),
    u64(s.count, "count"),
    u64(s.atBlock, "atBlock"),
    u32(s.versions.length, "versions"),
  ];
  for (const v of s.versions) {
    const verdict = VERSION_VERDICTS.indexOf(v.verdict);
    if (verdict < 0) throw new Error("unknown version verdict");
    parts.push(sized(v.pin, 32, "version pin"), u64(v.fromBatch, "fromBatch"), byte(verdict, "verdict"), maybe(v.block, (b) => u64(b, "block")));
  }
  parts.push(u32(s.keys.length, "keys"));
  for (const k of s.keys) parts.push(sized(k.key, 20, "account key"), u64(k.fromBatch, "fromBatch"));
  parts.push(byte(s.cancelled ? 1 : 0, "cancelled"), u64(s.cancelledFromBatch, "cancelledFromBatch"));
  parts.push(u32(s.unsupportedClasses.length, "unsupported classes"));
  for (const u of s.unsupportedClasses) parts.push(u32(u.id, "class id"), u64(u.from, "from"));
  parts.push(maybe(s.book, (b) => sized(b, 20, "book")));
  parts.push(u32(s.sales.length, "sales"));
  for (const x of s.sales) {
    const verdict = VERDICTS.indexOf(x.verdict);
    if (verdict < 0) throw new Error(`a checkpoint never holds the verdict ${x.verdict}`);
    parts.push(u32(x.slot, "sale slot"), u64(x.block, "sale block"), byte(verdict, "sale verdict"));
  }
  parts.push(u32(s.tickets.length, "tickets"));
  for (const t of s.tickets) {
    const status = STATUSES.indexOf(t.state.status);
    if (status < 0) throw new Error("unknown slot status");
    parts.push(
      u32(t.slot, "slot"),
      u32(t.classId, "classId"),
      sized(t.secret, 32, "secret"),
      sized(t.claimTag, 32, "claimTag"),
      maybe(t.claimBatch, (b) => u64(b, "claimBatch")),
      maybe(t.claimPlace, (p) => u32(p, "claimPlace")),
      maybe(t.saleBlock, (b) => u64(b, "saleBlock")),
      sized(t.ref, 32, "ref"),
      u32(t.state.n, "n"),
      u32(t.state.v, "v"),
      byte(status, "status"),
      sized(t.state.owner, 20, "owner"),
      byte(t.state.flags, "flags"),
      maybe(t.lastTouch, (b) => u64(b, "lastTouch")),
      byte(t.misses, "misses"),
    );
  }
  return concat(...parts);
}

/** Reads bytes front to back; any read past the end throws, and the caller turns that into null. */
class Reader {
  o = 0;
  constructor(readonly b: Bytes) {}
  take(n: number): Bytes {
    if (this.o + n > this.b.length) throw new Error("short");
    const out = this.b.slice(this.o, this.o + n);
    this.o += n;
    return out;
  }
  byte(): number {
    return this.take(1)[0]!;
  }
  u32(): number {
    return readU32BE(this.take(4), 0);
  }
  u64(): bigint {
    return readUintBE(this.take(8), 0, 8);
  }
  /** A batch number: refused above 2^53 - 1, which no reader can hold. */
  batch(): number {
    const v = this.u64();
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("too large");
    return Number(v);
  }
  maybe<T>(get: () => T): T | null {
    const has = this.byte();
    if (has > 1) throw new Error("not a flag");
    return has === 1 ? get() : null;
  }
  /** A count of entries, refused when even one byte each would not fit in what is left. */
  count(): number {
    const n = this.u32();
    if (n > this.b.length - this.o) throw new Error("count past the end");
    return n;
  }
  done(): boolean {
    return this.o === this.b.length;
  }
}

function readState(r: Reader): ReaderStateV2 {
  if (r.byte() !== STATE_FORMAT) throw new Error("format");
  const chainId = readUintBE(r.take(32), 0, 32);
  const pool = r.take(20);
  const eventKey = r.take(32);
  const N = r.u32();
  const root = r.take(32);
  const claimKey = r.take(32);
  const count = r.batch();
  const atBlock = r.u64();
  const versions: VersionStateV2[] = [];
  for (let k = r.count(); k > 0; k--) {
    const pin = r.take(32);
    const fromBatch = r.batch();
    const verdict = VERSION_VERDICTS[r.byte()];
    if (verdict === undefined) throw new Error("verdict");
    versions.push({ pin, fromBatch, verdict, block: r.maybe(() => r.u64()) });
  }
  const keys: AccountKey[] = [];
  for (let k = r.count(); k > 0; k--) keys.push({ key: r.take(20), fromBatch: r.batch() });
  const cancelledByte = r.byte();
  if (cancelledByte > 1) throw new Error("cancelled");
  const cancelledFromBatch = r.batch();
  const unsupportedClasses: { id: number; from: number }[] = [];
  for (let k = r.count(); k > 0; k--) unsupportedClasses.push({ id: r.u32(), from: r.batch() });
  const book = r.maybe(() => r.take(20));
  const sales: SaleResult[] = [];
  for (let k = r.count(); k > 0; k--) {
    const slot = r.u32();
    const block = r.u64();
    const verdict = VERDICTS[r.byte()];
    if (verdict === undefined) throw new Error("sale verdict");
    sales.push({ slot, block, verdict });
  }
  const tickets: TicketStateV2[] = [];
  for (let k = r.count(); k > 0; k--) {
    const slot = r.u32();
    const classId = r.u32();
    const secret = r.take(32);
    const claimTag = r.take(32);
    const claimBatch = r.maybe(() => r.batch());
    const claimPlace = r.maybe(() => r.u32());
    const saleBlock = r.maybe(() => r.u64());
    const ref = r.take(32);
    const n = r.u32();
    const v = r.u32();
    const status = STATUSES[r.byte()];
    if (status === undefined) throw new Error("status");
    const owner = r.take(20);
    const flags = r.byte();
    const lastTouch = r.maybe(() => r.batch());
    const misses = r.byte();
    tickets.push({ slot, classId, secret, claimTag, claimBatch, claimPlace, saleBlock, ref, state: { n, v, status, owner, flags }, lastTouch, misses });
  }
  return {
    chainId,
    pool,
    eventKey,
    N,
    root,
    claimKey,
    count,
    atBlock,
    versions,
    keys,
    cancelled: cancelledByte === 1,
    cancelledFromBatch,
    unsupportedClasses,
    book,
    sales,
    tickets,
  };
}

/**
 * Strict: refuses another format id, a field out of range, a flag byte other than 0 or 1, or bytes left over. Null
 * on failure. Only the format: whether the state is one a reader writes is the reader's check on resume.
 */
export function decodeReaderStateV2(b: Bytes): ReaderStateV2 | null {
  if (!(b instanceof Uint8Array)) return null;
  try {
    const r = new Reader(b);
    const s = readState(r);
    return r.done() ? s : null;
  } catch {
    return null;
  }
}

/** A key's own head at the checkpoint's block: how many batches it had posted, and its fingerprint over them. */
export interface OwnHeadV2 {
  key: Bytes;
  count: number;
  fingerprint: Bytes;
}

/**
 * What a schema 2 door keeps, as one set of bytes under one seal: the read under the versions and keys the pass
 * accepts, and, when they differ, the read under everything the chain showed, both of one event at one count and
 * block; and where the next sync starts fetching from: each key's own head at that block (its records are fetched
 * from there and folded to its new head), and the event's head of sales in the book the reads took sales from.
 *
 * No stream head: a schema 2 sync never reads the stream's records, only each key's own, each proven by its own fold.
 */
export interface CheckpointV2 {
  pinned: ReaderStateV2;
  shown: ReaderStateV2 | null;
  /** Strictly ascending by key. */
  posters: OwnHeadV2[];
  /** Non-null exactly when the reads took sales from a book (`pinned.book`). */
  sales: SalesHead | null;
}

/** Both reads of one event, read with one claim key, at one count and block, with sales from one book or none. */
function oneRead(a: ReaderStateV2, b: ReaderStateV2): boolean {
  return (
    a.chainId === b.chainId &&
    equal(a.pool, b.pool) &&
    equal(a.eventKey, b.eventKey) &&
    a.N === b.N &&
    equal(a.root, b.root) &&
    equal(a.claimKey, b.claimKey) &&
    a.count === b.count &&
    a.atBlock === b.atBlock &&
    (a.book === null ? b.book === null : b.book !== null && equal(a.book, b.book))
  );
}

function checkCheckpoint(c: CheckpointV2): void {
  if (c.shown !== null && !oneRead(c.pinned, c.shown)) throw new Error("both reads must be of one event, claim key, count, block and book");
  if ((c.sales === null) !== (c.pinned.book === null)) throw new Error("a sales head goes with a book, and only with one");
  // Both reads judged every sale of the book up to their block, so the head of sales counts exactly their sales. A
  // file that says otherwise would ask the next sync for sales from the wrong index and stop every sync until it is
  // removed: only a writer's bug makes one (the seal authenticates the file), and this refuses to write or read it.
  if (c.sales !== null && c.sales.count !== c.pinned.sales.length) throw new Error("the head of sales must count the states' sales");
  if (c.shown !== null && c.shown.sales.length !== c.pinned.sales.length) throw new Error("both reads must hold the same number of sales");
  for (const [k, p] of c.posters.entries()) {
    if (k > 0 && compareBytes(c.posters[k - 1]!.key, p.key) >= 0) throw new Error("posters must be strictly ascending by key");
  }
}

function compareBytes(a: Bytes, b: Bytes): number {
  for (let k = 0; k < Math.min(a.length, b.length); k++) if (a[k] !== b[k]) return a[k]! - b[k]!;
  return a.length - b.length;
}

export function encodeCheckpointV2(c: CheckpointV2): Bytes {
  checkCheckpoint(c);
  const parts: Bytes[] = [new Uint8Array([CHECKPOINT_FORMAT]), u32(c.posters.length, "posters")];
  for (const p of c.posters) parts.push(sized(p.key, 20, "poster"), u64(p.count, "own count"), sized(p.fingerprint, OWN_FINGERPRINT_SIZE, "own fingerprint"));
  parts.push(maybe(c.sales, (h) => concat(u64(h.count, "sales count"), sized(h.fingerprint, SALES_FINGERPRINT_SIZE, "sales fingerprint"))));
  parts.push(encodeReaderStateV2(c.pinned));
  parts.push(maybe(c.shown, encodeReaderStateV2));
  return concat(...parts);
}

/** Strict, like `decodeReaderStateV2`; also refuses what `encodeCheckpointV2` refuses to write. Null on failure. */
export function decodeCheckpointV2(b: Bytes): CheckpointV2 | null {
  if (!(b instanceof Uint8Array)) return null;
  try {
    const r = new Reader(b);
    if (r.byte() !== CHECKPOINT_FORMAT) return null;
    const posters: OwnHeadV2[] = [];
    for (let k = r.count(); k > 0; k--) posters.push({ key: r.take(20), count: r.batch(), fingerprint: r.take(OWN_FINGERPRINT_SIZE) });
    const sales = r.maybe(() => ({ count: r.batch(), fingerprint: r.take(SALES_FINGERPRINT_SIZE) }));
    const pinned = readState(r);
    const shown = r.maybe(() => readState(r));
    if (!r.done()) return null;
    const c: CheckpointV2 = { pinned, shown, posters, sales };
    checkCheckpoint(c);
    return c;
  } catch {
    return null;
  }
}

/**
 * The event a sealed checkpoint is for, as the door's pass pins it: in the seal's associated data, so a checkpoint of
 * another event (or another registry) never opens.
 */
export interface CheckpointBinding {
  chainId: bigint;
  pool: Bytes;
  registry: Bytes;
  eventKey: Bytes;
  N: number;
  root: Bytes;
}

const SEAL_LABEL = utf8("receipt-pool/door-checkpoint/v2");
const SALT_SIZE = 32;
/** Format id, salt, count (uint64), block (uint64): in the clear, and in the associated data. */
const HEADER_SIZE = 1 + SALT_SIZE + 8 + 8;
const TAG_SIZE = 16;

function bindingBytes(b: CheckpointBinding): Bytes {
  if (b.chainId < 0n || b.chainId >= 1n << 256n) throw new Error("chainId out of uint256 range");
  return concat(uintBE(b.chainId, 32), sized(b.pool, 20, "pool"), sized(b.registry, 20, "registry"), sized(b.eventKey, 32, "eventKey"), u32(b.N, "N"), sized(b.root, 32, "root"));
}

/**
 * The key and nonce of one file: HKDF-SHA256 with the device secret as input key material, the file's fresh salt,
 * and the label and claim secret as info. A fresh salt makes a fresh key per file, so the nonce is derived too and
 * never repeats under a key. A device secret given as a CryptoKey (HKDF, made non-extractable) never leaves it.
 */
async function fileKey(deviceSecret: Bytes | CryptoKey, claimSecret: Bytes, salt: Bytes, label: Bytes = SEAL_LABEL): Promise<{ key: CryptoKey; iv: Bytes }> {
  assertLength(claimSecret, 32, "claim secret");
  let base: CryptoKey;
  if (deviceSecret instanceof Uint8Array) {
    if (deviceSecret.length < 32) throw new Error("the device secret must be at least 32 bytes");
    base = await crypto.subtle.importKey("raw", new Uint8Array(deviceSecret), "HKDF", false, ["deriveBits"]);
  } else base = deviceSecret;
  const info = concat(label, new Uint8Array([0]), claimSecret);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(salt), info: new Uint8Array(info) }, base, (32 + 12) * 8));
  const key = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-GCM", false, ["encrypt", "decrypt"]);
  return { key, iv: bits.slice(32) };
}

/**
 * Seals a checkpoint (AES-256-GCM) under a key from the device's secret and the event's claim secret. The device
 * secret is the device's own (never the pass secret, which the organiser and every door hold); keep it
 * non-extractable where the platform allows. The count and block stand in the clear, so a device can tell which of
 * two checkpoints is later without opening either.
 */
export async function sealCheckpointV2(c: CheckpointV2, binding: CheckpointBinding, deviceSecret: Bytes | CryptoKey, claimSecret: Bytes): Promise<Bytes> {
  if (!sameEvent(c.pinned, binding)) throw new Error("the checkpoint is of another event than the binding");
  return sealAs(SEALED_FORMAT, SEAL_LABEL, encodeCheckpointV2(c), c.pinned, binding, deviceSecret, claimSecret);
}

/** header = format, fresh salt, count, block; the content is sealed with header and binding as associated data. */
async function sealAs(
  format: number,
  label: Bytes,
  plain: Bytes,
  point: { count: number; atBlock: bigint },
  binding: CheckpointBinding,
  deviceSecret: Bytes | CryptoKey,
  claimSecret: Bytes,
): Promise<Bytes> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_SIZE));
  const header = concat(new Uint8Array([format]), salt, u64(point.count, "count"), u64(point.atBlock, "atBlock"));
  const { key, iv } = await fileKey(deviceSecret, claimSecret, salt, label);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(iv), additionalData: new Uint8Array(concat(header, bindingBytes(binding))) }, key, new Uint8Array(plain)),
  );
  return concat(header, sealed);
}

function pointAs(format: number, sealed: Bytes): { count: number; atBlock: bigint } | null {
  if (!(sealed instanceof Uint8Array) || sealed.length < HEADER_SIZE + TAG_SIZE || sealed[0] !== format) return null;
  const count = readUintBE(sealed, 1 + SALT_SIZE, 8);
  if (count > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return { count: Number(count), atBlock: readUintBE(sealed, 1 + SALT_SIZE + 8, 8) };
}

/** The opened content and the point its header states; null when it does not open. */
async function openAs(
  format: number,
  label: Bytes,
  sealed: Bytes,
  binding: CheckpointBinding,
  deviceSecret: Bytes | CryptoKey,
  claimSecret: Bytes,
): Promise<{ plain: Bytes; point: { count: number; atBlock: bigint } } | null> {
  const point = pointAs(format, sealed);
  if (point === null) return null;
  const header = sealed.slice(0, HEADER_SIZE);
  const { key, iv } = await fileKey(deviceSecret, claimSecret, header.slice(1, 1 + SALT_SIZE), label);
  try {
    const plain = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: new Uint8Array(iv), additionalData: new Uint8Array(concat(header, bindingBytes(binding))) },
        key,
        new Uint8Array(sealed.slice(HEADER_SIZE)),
      ),
    );
    return { plain, point };
  } catch {
    return null;
  }
}

function sameEvent(s: ReaderStateV2, b: CheckpointBinding): boolean {
  return s.chainId === b.chainId && equal(s.pool, b.pool) && equal(s.eventKey, b.eventKey) && s.N === b.N && equal(s.root, b.root);
}

/**
 * The count and block a sealed checkpoint states in the clear; null when it is not one. These header bytes are NOT
 * authenticated until the file opens (openCheckpointV2 checks them against the content), and nothing in this library
 * trusts them before that. A caller that picks "the later of two files" by them can be steered to a file that does
 * not open, or to the older of two good ones: that costs a read from the start (or of what came after the older
 * one), never a wrong answer, since every resume is judged against the chain.
 */
export function sealedCheckpointPoint(sealed: Bytes): { count: number; atBlock: bigint } | null {
  return pointAs(SEALED_FORMAT, sealed);
}

/**
 * Opens a sealed checkpoint. Null when it cannot be used, which means read from the start: another format, another
 * event or registry, another device or claim secret, bytes changed, or content that is not a checkpoint of the
 * binding's event at the count and block the header states.
 */
export async function openCheckpointV2(sealed: Bytes, binding: CheckpointBinding, deviceSecret: Bytes | CryptoKey, claimSecret: Bytes): Promise<CheckpointV2 | null> {
  const got = await openAs(SEALED_FORMAT, SEAL_LABEL, sealed, binding, deviceSecret, claimSecret);
  if (got === null) return null;
  const { plain, point } = got;
  const c = decodeCheckpointV2(plain);
  if (c === null || !sameEvent(c.pinned, binding) || c.pinned.count !== point.count || c.pinned.atBlock !== point.atBlock) return null;
  return c;
}

// ---------------------------------------------------------------------------------------------------------------------
// The door file (PROVISIONAL): a checkpoint and the kept data of the sync that made it, under one seal. With it a door
// reopened without the network builds the view the sync returned (`doorViewAtCheckpoint`): the checkpoint holds the
// reads' states, the kept data what a view needs beyond them, the terms bytes and time of each version (the states
// hold only their pins) and the sync's times.
//
//   plain  = 0x24 || u32 length || checkpoint bytes (0x22 ...) || u32 versions || per version (u32 length || terms ||
//            u64 time) || u64 syncTime || u64 deviceTimeAtSync || maybe(u64 latestBlockTime)
//   sealed = 0x25 || salt (32) || u64 count || u64 atBlock || AES-256-GCM(plain), as a sealed checkpoint (0x23) under
//            its own label: the key from HKDF-SHA256(device secret, salt, "receipt-pool/door-file/v2" || 0x00 || claim
//            secret), header and binding as associated data.

const DOOR_FILE_FORMAT = 0x24;
const SEALED_DOOR_FILE_FORMAT = 0x25;
const DOOR_FILE_LABEL = utf8("receipt-pool/door-file/v2");

/** What a door keeps from a sync beside its checkpoint. */
export interface DoorKeptV2 {
  /** One per version the checkpoint's states hold (the shown state's when there is one), in order. */
  versions: { terms: Bytes; time: bigint }[];
  syncTime: bigint;
  deviceTimeAtSync: bigint;
  latestBlockTime: bigint | null;
}

function checkKept(c: CheckpointV2, k: DoorKeptV2): void {
  checkCheckpoint(c);
  const held = (c.shown ?? c.pinned).versions;
  if (!Array.isArray(k.versions) || k.versions.length !== held.length) throw new Error("the kept versions must be one per version the checkpoint holds");
  for (const [j, v] of k.versions.entries()) {
    const h = held[j]!;
    if (!(v.terms instanceof Uint8Array) || typeof v.time !== "bigint" || v.time < 0n || !equal(versionPin({ terms: v.terms, fromBatch: h.fromBatch, time: v.time }), h.pin)) {
      throw new Error(`the kept versions must be the ones the checkpoint pins (version ${j})`);
    }
  }
  if (c.shown !== null) {
    const p = c.pinned.versions;
    if (p.length > held.length || p.some((v, j) => !equal(v.pin, held[j]!.pin) || v.fromBatch !== held[j]!.fromBatch)) {
      throw new Error("the pinned read's versions must lead the shown read's");
    }
  }
}

/** The kept data of a sync whose view gave `checkpoint`: its event's versions and its times. */
export function keptOfSync(sync: { event: { versions: RegistryVersion[] }; syncTime: bigint; deviceTimeAtSync: bigint; latestBlockTime: bigint | null }, checkpoint: CheckpointV2): DoorKeptV2 {
  const kept: DoorKeptV2 = {
    versions: sync.event.versions.map((v) => ({ terms: v.terms.slice(), time: v.time })),
    syncTime: sync.syncTime,
    deviceTimeAtSync: sync.deviceTimeAtSync,
    latestBlockTime: sync.latestBlockTime,
  };
  checkKept(checkpoint, kept);
  return kept;
}

export function encodeDoorFileV2(c: CheckpointV2, k: DoorKeptV2): Bytes {
  checkKept(c, k);
  const cp = encodeCheckpointV2(c);
  const parts: Bytes[] = [new Uint8Array([DOOR_FILE_FORMAT]), u32(cp.length, "checkpoint length"), cp, u32(k.versions.length, "versions")];
  for (const v of k.versions) parts.push(u32(v.terms.length, "terms length"), v.terms, u64(v.time, "version time"));
  parts.push(u64(k.syncTime, "syncTime"), u64(k.deviceTimeAtSync, "deviceTimeAtSync"), maybe(k.latestBlockTime, (t) => u64(t, "latestBlockTime")));
  return concat(...parts);
}

/** Strict: refuses leftover bytes and whatever `encodeDoorFileV2` refuses to write. Null on failure. */
export function decodeDoorFileV2(b: Bytes): { checkpoint: CheckpointV2; kept: DoorKeptV2 } | null {
  if (!(b instanceof Uint8Array)) return null;
  try {
    const r = new Reader(b);
    if (r.byte() !== DOOR_FILE_FORMAT) return null;
    const checkpoint = decodeCheckpointV2(r.take(r.u32()));
    if (checkpoint === null) return null;
    const versions: DoorKeptV2["versions"] = [];
    for (let n = r.count(); n > 0; n--) versions.push({ terms: r.take(r.u32()), time: r.u64() });
    const kept: DoorKeptV2 = { versions, syncTime: r.u64(), deviceTimeAtSync: r.u64(), latestBlockTime: r.maybe(() => r.u64()) };
    if (!r.done()) return null;
    checkKept(checkpoint, kept);
    return { checkpoint, kept };
  } catch {
    return null;
  }
}

/** Seals a door file as a checkpoint is sealed (same keys, its own label and format). */
export async function sealDoorFileV2(c: CheckpointV2, k: DoorKeptV2, binding: CheckpointBinding, deviceSecret: Bytes | CryptoKey, claimSecret: Bytes): Promise<Bytes> {
  if (!sameEvent(c.pinned, binding)) throw new Error("the checkpoint is of another event than the binding");
  return sealAs(SEALED_DOOR_FILE_FORMAT, DOOR_FILE_LABEL, encodeDoorFileV2(c, k), c.pinned, binding, deviceSecret, claimSecret);
}

/** The count and block a sealed door file states in the clear; unauthenticated until it opens, as for a checkpoint. */
export function sealedDoorFilePoint(sealed: Bytes): { count: number; atBlock: bigint } | null {
  return pointAs(SEALED_DOOR_FILE_FORMAT, sealed);
}

/** Opens a sealed door file. Null when it cannot be used (as `openCheckpointV2`): the door then syncs before it scans. */
export async function openDoorFileV2(
  sealed: Bytes,
  binding: CheckpointBinding,
  deviceSecret: Bytes | CryptoKey,
  claimSecret: Bytes,
): Promise<{ checkpoint: CheckpointV2; kept: DoorKeptV2 } | null> {
  const got = await openAs(SEALED_DOOR_FILE_FORMAT, DOOR_FILE_LABEL, sealed, binding, deviceSecret, claimSecret);
  if (got === null) return null;
  const file = decodeDoorFileV2(got.plain);
  if (file === null) return null;
  const s = file.checkpoint.pinned;
  if (!sameEvent(s, binding) || s.count !== got.point.count || s.atBlock !== got.point.atBlock) return null;
  return file;
}
