// A schema 2 door's checkpoint as bytes, and its seal. The bytes are this library's own format: every state a read
// writes comes back as it went in, and anything else is refused, never read as some other state. The seal opens only
// with the device secret, the claim secret and the event it was sealed for.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  concat,
  decodeCheckpointV2,
  decodeReaderStateV2,
  encodeCheckpointV2,
  encodeReaderStateV2,
  openCheckpointV2,
  sealCheckpointV2,
  sealedCheckpointPoint,
  type CheckpointBinding,
  type CheckpointV2,
  type ReaderStateV2,
} from "../src/index.ts";
import { readerStateV2FromJson, readerStateV2ToJson } from "../scripts/lib/json-v2.ts";
import { testBytes32 } from "../scripts/lib/fixtures.ts";

const vectors = JSON.parse(readFileSync(new URL("../vectors/reader-v2.json", import.meta.url), "utf8"));
/** Every state the vectors hold: each settled case's, and each resumed case's starting state. */
const STATES: any[] = [...vectors.cases.map((c: any) => c.output.resume).filter((s: any) => s !== null), ...vectors.resumed.map((c: any) => c.state)];
const asJson = (s: ReaderStateV2 | null) => (s === null ? null : readerStateV2ToJson(s));
const state = (k: number): ReaderStateV2 => readerStateV2FromJson(STATES[k]);
const seated = () => STATES.findIndex((s) => s.book !== null && s.sales.length > 0 && s.tickets.length > 0);

test("every state the vectors hold comes back from its bytes as it went in", () => {
  assert.ok(STATES.length >= 100, `${STATES.length} states`);
  const kinds = { book: 0, shown: 0, unsupported: 0, misses: 0, cancelled: 0, hidden: 0 };
  for (const j of STATES) {
    const b = encodeReaderStateV2(readerStateV2FromJson(j));
    assert.deepEqual(asJson(decodeReaderStateV2(b)), j);
    if (j.book !== null) kinds.book++;
    if (j.unsupportedClasses.length > 0) kinds.unsupported++;
    if (j.tickets.some((t: any) => t.misses > 0)) kinds.misses++;
    if (j.cancelled) kinds.cancelled++;
    if (j.tickets.some((t: any) => t.claimBatch !== null)) kinds.hidden++;
  }
  // The states cover what the format holds.
  for (const [k, n] of Object.entries(kinds)) if (k !== "shown") assert.ok(n > 0, `no state with ${k}`);
});

test("a state's bytes: anything but what the encoder writes is refused", () => {
  const s = state(seated());
  const b = encodeReaderStateV2(s);
  assert.equal(b[0], 0x21);
  for (const bad of [
    b.slice(0, b.length - 1), // short
    concat(b, new Uint8Array([0])), // bytes left over
    concat(new Uint8Array([0x22]), b.slice(1)), // another format id
    concat(new Uint8Array([1]), b.slice(1)), // schema 1's
    new Uint8Array(0),
  ]) {
    assert.equal(decodeReaderStateV2(bad), null);
  }
  // Every byte cut short is refused (never read as a shorter state).
  for (let n = 0; n < b.length; n++) assert.equal(decodeReaderStateV2(b.slice(0, n)), null, `cut at ${n}`);
  assert.equal(decodeReaderStateV2("not bytes" as any), null);

  // A flag byte other than 0 or 1, a verdict, status or version verdict out of range: refused. Found by position:
  // the last ticket ends with its last-touch flag (and maybe 8 bytes) and its misses byte.
  const t = s.tickets[s.tickets.length - 1]!;
  const end = b.length - 1 - (t.lastTouch === null ? 1 : 9);
  const flagged = b.slice();
  flagged[end] = 2;
  assert.equal(decodeReaderStateV2(flagged), null);
  // Also where a flag of 2 read as "absent" would leave the bytes in step: the last field's flag, value absent.
  const untouched = encodeReaderStateV2({ ...s, tickets: [...s.tickets.slice(0, -1), { ...t, lastTouch: null }] });
  assert.equal(decodeReaderStateV2(untouched)!.tickets.at(-1)!.lastTouch, null);
  const flagged2 = untouched.slice();
  flagged2[untouched.length - 2] = 2;
  assert.equal(decodeReaderStateV2(flagged2), null);
  const cancelledAt = 1 + 32 + 20 + 32 + 4 + 32 + 32 + 8 + 8 + 4 + s.versions.reduce((n, v) => n + 32 + 8 + 1 + (v.block === null ? 1 : 9), 0) + 4 + s.keys.length * 28;
  assert.equal(b[cancelledAt], s.cancelled ? 1 : 0);
  const cancelled = b.slice();
  cancelled[cancelledAt] = 2;
  assert.equal(decodeReaderStateV2(cancelled), null);
  const verdictAt = 1 + 32 + 20 + 32 + 4 + 32 + 32 + 8 + 8 + 4 + 32 + 8;
  for (const v of [3, 0xff]) {
    const x = b.slice();
    x[verdictAt] = v;
    assert.equal(decodeReaderStateV2(x), null);
  }
  // A count of entries past what the bytes can hold: refused before anything is made for them.
  const many = b.slice();
  many.set([0xff, 0xff, 0xff, 0xff], 1 + 32 + 20 + 32 + 4 + 32 + 32 + 8 + 8);
  assert.equal(decodeReaderStateV2(many), null);
  // A batch number no reader can hold (2^53): refused, never rounded. Up to 2^53 - 1 it reads as written.
  const countAt = 1 + 32 + 20 + 32 + 4 + 32 + 32;
  const big = b.slice();
  big.set([0, 0x20, 0, 0, 0, 0, 0, 0], countAt);
  assert.equal(decodeReaderStateV2(big), null);
  const safe = encodeReaderStateV2({ ...s, count: Number.MAX_SAFE_INTEGER });
  assert.equal(decodeReaderStateV2(safe)!.count, Number.MAX_SAFE_INTEGER);

  // The encoder writes no state a reader never writes in its format: a not-read sale, a field out of range.
  const notRead = { ...s, sales: s.sales.map((x, k) => (k === 0 ? { ...x, verdict: "not-read" as const } : x)) };
  assert.throws(() => encodeReaderStateV2(notRead), /never holds the verdict not-read/);
  assert.throws(() => encodeReaderStateV2({ ...s, count: 2 ** 53 }), /count is not a whole number/);
  assert.throws(() => encodeReaderStateV2({ ...s, atBlock: 1n << 64n }), /atBlock out of uint64 range/);
  assert.throws(() => encodeReaderStateV2({ ...s, pool: new Uint8Array(19) }), /pool/);
  assert.throws(() => encodeReaderStateV2({ ...s, tickets: [{ ...t, misses: 256 }] }), /misses/);
});

/** A checkpoint of two reads of one event at one point, with two keys' heads and the event's head of sales. */
function checkpointOf(pinned: ReaderStateV2): CheckpointV2 {
  const shown = { ...pinned, versions: pinned.versions.slice(), tickets: pinned.tickets.slice(0, 1) };
  return {
    pinned,
    shown,
    posters: [
      { key: new Uint8Array(20).fill(1), count: 3, fingerprint: new Uint8Array(26).fill(7) },
      { key: new Uint8Array(20).fill(2), count: 0, fingerprint: new Uint8Array(26) },
    ],
    sales: pinned.book === null ? null : { count: pinned.sales.length, fingerprint: new Uint8Array(26).fill(9) },
  };
}

const sameCheckpoint = (a: CheckpointV2 | null, b: CheckpointV2) => {
  assert.ok(a !== null);
  assert.deepEqual(asJson(a.pinned), asJson(b.pinned));
  assert.deepEqual(asJson(a.shown), asJson(b.shown));
  assert.deepEqual(a.posters, b.posters);
  assert.deepEqual(a.sales, b.sales);
};

test("a checkpoint's bytes: both reads, the keys' heads and the head of sales; one event, point and book", () => {
  const c = checkpointOf(state(seated()));
  const b = encodeCheckpointV2(c);
  assert.equal(b[0], 0x22);
  sameCheckpoint(decodeCheckpointV2(b), c);
  sameCheckpoint(decodeCheckpointV2(encodeCheckpointV2({ ...c, shown: null })), { ...c, shown: null });
  for (let n = 0; n < b.length; n++) assert.equal(decodeCheckpointV2(b.slice(0, n)), null, `cut at ${n}`);
  assert.equal(decodeCheckpointV2(concat(b, new Uint8Array([0]))), null);
  assert.equal(decodeCheckpointV2(encodeReaderStateV2(c.pinned)), null);
  assert.equal(decodeReaderStateV2(b), null);

  // What a door never writes: two reads of different points or books, keys not ascending, a head of sales without a
  // book or a book without one. Refused to write, and refused when read.
  const later = { ...c, shown: { ...c.shown!, count: c.pinned.count + 1 } };
  const otherBook = { ...c, shown: { ...c.shown!, book: null } };
  const otherKey = { ...c, shown: { ...c.shown!, claimKey: new Uint8Array(32).fill(3) } };
  const otherBlock = { ...c, shown: { ...c.shown!, atBlock: c.pinned.atBlock + 1n } };
  const unordered = { ...c, posters: [c.posters[1]!, c.posters[0]!] };
  const twice = { ...c, posters: [c.posters[0]!, c.posters[0]!] };
  const noHead = { ...c, sales: null };
  const noBook = { ...c, pinned: { ...c.pinned, book: null, sales: [] }, shown: null };
  const flip = (x: Uint8Array) => x.map((v, k) => (k === 0 ? v ^ 1 : v));
  const otherEvents = [
    { chainId: c.pinned.chainId + 1n },
    { pool: flip(c.pinned.pool) },
    { eventKey: flip(c.pinned.eventKey) },
    { N: c.pinned.N + 1 },
    { root: flip(c.pinned.root) },
    { book: flip(c.pinned.book!) },
  ].map((o) => ({ ...c, shown: { ...c.shown!, ...o } }));
  for (const bad of [later, otherBook, otherKey, otherBlock, unordered, twice, noHead, noBook, ...otherEvents]) {
    assert.throws(() => encodeCheckpointV2(bad), /both reads|a sales head|strictly ascending/);
  }
  // The same, when bytes say so: posters swapped in place.
  const swapped = b.slice();
  swapped.set(b.slice(5 + 54, 5 + 108), 5);
  swapped.set(b.slice(5, 5 + 54), 5 + 54);
  assert.equal(decodeCheckpointV2(swapped), null);

  // A head of sales that counts other than the states' sales, or two reads holding different numbers of sales (the
  // review's case B3): each refused to write, and refused when read, the other field left as a door writes it.
  assert.ok(c.pinned.sales.length >= 1 && c.sales !== null);
  const headOf = (count: number) => ({ ...c, sales: { ...c.sales!, count } });
  for (const count of [c.pinned.sales.length + 5, c.pinned.sales.length + 1, c.pinned.sales.length - 1]) {
    assert.throws(() => encodeCheckpointV2(headOf(count)), /^Error: the head of sales must count the states' sales$/);
  }
  const fewer = { ...c, shown: { ...c.shown!, sales: c.pinned.sales.slice(0, -1) } };
  const more = { ...c, shown: { ...c.shown!, sales: [...c.pinned.sales, c.pinned.sales[0]!] } };
  // Also with no book and so no head of sales: the two reads are compared with each other, not with a head.
  const bookless = { ...c, sales: null, pinned: { ...c.pinned, book: null, sales: [] }, shown: { ...c.shown!, book: null, sales: c.pinned.sales.slice(0, 1) } };
  for (const bad of [fewer, more, bookless]) assert.throws(() => encodeCheckpointV2(bad), /^Error: both reads must hold the same number of sales$/);
  assert.ok(encodeCheckpointV2({ ...bookless, shown: { ...bookless.shown, sales: [] } }).length > 0);
  // The bytes: the head's count is the u64 after the posters and the maybe flag; a shown state is written with one
  // sale fewer by encoding the pinned state again under it and cutting nothing else.
  const countAt = 5 + 54 * c.posters.length + 1;
  const offByOne = b.slice();
  offByOne.set(new Uint8Array([0, 0, 0, 0, 0, 0, 0, c.pinned.sales.length + 1]), countAt);
  assert.equal(decodeCheckpointV2(offByOne), null);
  const asWritten = b.slice();
  asWritten.set(new Uint8Array([0, 0, 0, 0, 0, 0, 0, c.pinned.sales.length]), countAt);
  sameCheckpoint(decodeCheckpointV2(asWritten), c);
  const fewerBytes = concat(b.slice(0, b.length - encodeReaderStateV2(c.shown!).length), encodeReaderStateV2(fewer.shown));
  assert.equal(decodeCheckpointV2(fewerBytes), null);
  assert.ok(decodeCheckpointV2(concat(b.slice(0, b.length - encodeReaderStateV2(c.shown!).length), encodeReaderStateV2(c.shown!))) !== null);
});

const BINDING = (s: ReaderStateV2): CheckpointBinding => ({
  chainId: s.chainId,
  pool: s.pool,
  registry: new Uint8Array(20).fill(0x52),
  eventKey: s.eventKey,
  N: s.N,
  root: s.root,
});
const DEVICE = testBytes32("checkpoint-v2/device");
const CLAIM = testBytes32("checkpoint-v2/claim");

test("the seal: opens only with the device secret, the claim secret and the event it was sealed for", async () => {
  const c = checkpointOf(state(seated()));
  const bind = BINDING(c.pinned);
  const sealed = await sealCheckpointV2(c, bind, DEVICE, CLAIM);
  assert.equal(sealed[0], 0x23);
  sameCheckpoint(await openCheckpointV2(sealed, bind, DEVICE, CLAIM), c);
  // The point stands in the clear: which of two is later, without opening either.
  assert.deepEqual(sealedCheckpointPoint(sealed), { count: c.pinned.count, atBlock: c.pinned.atBlock });
  // A fresh salt each time: the same checkpoint never seals to the same bytes.
  assert.notDeepEqual(await sealCheckpointV2(c, bind, DEVICE, CLAIM), sealed);

  const fails = async (b: Uint8Array, o: Partial<{ bind: CheckpointBinding; device: Uint8Array; claim: Uint8Array }> = {}) =>
    assert.equal(await openCheckpointV2(b, o.bind ?? bind, o.device ?? DEVICE, o.claim ?? CLAIM), null);
  await fails(sealed, { device: testBytes32("checkpoint-v2/another-device") });
  await fails(sealed, { claim: testBytes32("checkpoint-v2/another-claim") });
  for (const field of ["chainId", "pool", "registry", "eventKey", "N", "root"] as const) {
    const v = bind[field];
    const other = typeof v === "bigint" ? v + 1n : typeof v === "number" ? v + 1 : v.map((x, k) => (k === 0 ? x ^ 1 : x));
    await fails(sealed, { bind: { ...bind, [field]: other } });
  }
  // Any byte changed: the format id, the salt, the stated point, the sealed bytes, the tag.
  for (const at of [0, 1, 33, 40, 41, 48, 49, 60, sealed.length - 17, sealed.length - 1]) {
    const x = sealed.slice();
    x[at]! ^= 1;
    await fails(x);
  }
  await fails(sealed.slice(0, sealed.length - 1));
  await fails(concat(sealed, new Uint8Array([0])));
  await fails(sealed.slice(0, 49 + 16));
  assert.equal(sealedCheckpointPoint(sealed.slice(0, 49 + 15)), null);
  // A stated count no reader can hold (2^53): no point, never a rounded one.
  const far = sealed.slice();
  far.set([0, 0x20, 0, 0, 0, 0, 0, 0], 33);
  assert.equal(sealedCheckpointPoint(far), null);
  await fails(far);
  assert.equal(sealedCheckpointPoint(concat(new Uint8Array([0x22]), sealed.slice(1))), null);

  // Sealing refuses a binding of another event, and a short device secret or claim secret.
  await assert.rejects(sealCheckpointV2(c, { ...bind, N: bind.N + 1 }, DEVICE, CLAIM), /another event/);
  await assert.rejects(sealCheckpointV2(c, bind, DEVICE.slice(0, 31), CLAIM), /at least 32 bytes/);
  await assert.rejects(sealCheckpointV2(c, bind, DEVICE, CLAIM.slice(1)), /claim secret/);
});

test("the seal with a device secret kept as a key that cannot be taken out", async () => {
  const c = checkpointOf(state(seated()));
  const bind = BINDING(c.pinned);
  const key = await crypto.subtle.importKey("raw", new Uint8Array(DEVICE), "HKDF", false, ["deriveBits"]);
  assert.equal(key.extractable, false);
  const sealed = await sealCheckpointV2(c, bind, key, CLAIM);
  sameCheckpoint(await openCheckpointV2(sealed, bind, key, CLAIM), c);
  // The same secret as bytes opens it: one derivation.
  sameCheckpoint(await openCheckpointV2(sealed, bind, DEVICE, CLAIM), c);
});
