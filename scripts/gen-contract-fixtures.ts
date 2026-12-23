// Generates contracts/test/fixtures/stream.json: batches whose payload any test can rebuild
// (payload_k = H(seed, k, 0) || ... || H(seed, k, 124), 4,000 bytes), with the root, the fingerprint after each
// and the record bytes the stream must return; one batch signed for postFor, with its complete call data; and a
// small stream of a few posters, with each poster's indexes and fingerprint after every batch. With --check, fails
// if any file on disk differs.
//
// The first part comes from this library. The signed batch and the posters' fingerprints are computed here with
// viem straight from the contract's formulas, not with the library, so a library test that checks them against
// this file checks the library's own code against a second implementation, and the contract tests check the
// contract against the same file.
//
// Also the seat book's two fixtures, both made by this library (src/seatbook.ts) for the contract to replay:
// seat-sales.json (an event's purchases with every digest and preimage they need, and the head of sales after
// each) and seat-key-parts.json (over two thousand key parts with the library's small-order verdict).

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  concat as hexConcat,
  encodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  hashTypedData,
  keccak256 as viemKeccak,
  numberToHex,
  parseAbi,
  signatureToCompactSignature,
  slice,
  type Hex,
} from "viem";
import { sign } from "viem/accounts";
import { p256 } from "@noble/curves/nist.js";
import {
  H,
  RETURN_ADDRESS,
  SALES_START,
  SEAT_BOOK_SMALL_ORDER_KEYS,
  SEAT_BOOK_TYPEHASH,
  X25519_SMALL_ORDER_U,
  accNext,
  b32,
  bytesToBigInt,
  chunkAddress,
  concat,
  encodeRecord,
  eventKey as deriveEventKey,
  foldSale,
  isSeatBookRefusedKeyPart,
  isSmallOrderX25519,
  keccak256,
  keccakString,
  salesHeadWord,
  seatBookDomainSeparator,
  seatBuyDigest,
  seatBuyPreimage,
  seatKeyId,
  seatPaidDigest,
  seatPassDigest,
  seatReserveDigest,
  seatReservePreimage,
  toHex,
  u256,
  uintBE,
  utf8,
  type BatchRecord,
  type Bytes,
  type SalesHead,
} from "../src/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, testAddress, testBytes32, testKey } from "./lib/fixtures.ts";

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "..", "contracts", "test", "fixtures");
const OUT = join(FIXTURES, "stream.json");
const BATCHES = 66; // one full record page and two records of the next

const seed = keccak256(utf8("receipt-pool/test/stream-fixture"));
const posters = [0, 1, 2].map((p) => keccak256(utf8(`receipt-pool/test/poster/${p}`)).slice(12));

export function payload(k: number): Bytes {
  const parts: Bytes[] = [];
  for (let j = 0; j < 125; j++) parts.push(H(b32(seed), u256(k), u256(j)));
  return concat(...parts);
}

const batches: unknown[] = [];
const records: Bytes[] = [];
let acc: Bytes = new Uint8Array(32);
for (let k = 0; k < BATCHES; k++) {
  const r: BatchRecord = {
    root: chunkAddress(payload(k)),
    poster: posters[k % 3]!,
    time: 1_800_000_000n + 2n * BigInt(k) + BigInt(k % 5),
    blockNumber: 30_000_000n + BigInt(k) * 7n,
  };
  acc = accNext(acc, r);
  records.push(encodeRecord(r));
  batches.push({
    poster: toHex(r.poster),
    time: Number(r.time),
    blockNumber: Number(r.blockNumber),
    root: toHex(r.root),
    acc: toHex(acc),
  });
}

// One batch signed for postFor by a TEST key, under the domain of the test stream on the test chain. The signer
// already has SEQ batches when it lands.
const SIGNED_K = 1000;
const SIGNED_DEADLINE = 1_800_000_600;
const SIGNED_SEQ = 2;
const signer = testKey("post-signer");
const signedPayload = toHex(payload(SIGNED_K));
const signedRoot = toHex(chunkAddress(payload(SIGNED_K)));
const digest = hashTypedData({
  domain: { name: "Receipt Pool", version: "1", chainId: Number(TEST_CHAIN_ID), verifyingContract: toHex(TEST_POOL) },
  types: {
    Post: [
      { name: "root", type: "bytes32" },
      { name: "deadline", type: "uint48" },
      { name: "seq", type: "uint48" },
    ],
  },
  primaryType: "Post",
  message: { root: signedRoot, deadline: SIGNED_DEADLINE, seq: SIGNED_SEQ },
});
const compact = signatureToCompactSignature(await sign({ hash: digest, privateKey: toHex(signer.priv) }));
const signedPost = {
  note: "Post(root, deadline, seq) signed by a TEST key (signerKey) under {Receipt Pool, 1, chainId, stream}; payload = payload_k with k = payloadK; calldata is the complete postFor input.",
  chainId: Number(TEST_CHAIN_ID),
  stream: toHex(TEST_POOL),
  signerKey: toHex(signer.priv),
  poster: toHex(signer.addr),
  payloadK: SIGNED_K,
  root: signedRoot,
  deadline: SIGNED_DEADLINE,
  seq: SIGNED_SEQ,
  digest,
  signature: hexConcat([compact.r, compact.yParityAndS]),
  r: compact.r,
  vs: compact.yParityAndS,
  calldata: encodeFunctionData({
    abi: parseAbi(["function postFor(bytes payload, address poster, uint48 deadline, uint48 seq, bytes32 r, bytes32 vs)"]),
    functionName: "postFor",
    args: [signedPayload, toHex(signer.addr), SIGNED_DEADLINE, SIGNED_SEQ, compact.r, compact.yParityAndS],
  }),
};

// A small stream of three posters, posted with post: poster 0 has eight batches (more than the five indexes one
// storage word holds), the others three and one, interleaved; some blocks hold two batches and some seconds span
// several blocks. Per batch: [poster, seconds after OWN_TIME, blocks after OWN_BLOCK].
const OWN_K = 2000;
const OWN_TIME = 1_800_100_000;
const OWN_BLOCK = 31_000_000;
const OWN: [number, number, number][] = [
  [0, 0, 0], [0, 0, 0], [1, 0, 1], [0, 1, 2], [2, 1, 3], [0, 1, 3],
  [0, 2, 4], [1, 4, 5], [0, 4, 5], [0, 4, 6], [1, 5, 7], [0, 7, 8],
];
const own = posters.map((p) => ({ poster: toHex(p) as Hex, indexes: [] as number[], fingerprints: [] as Hex[], records: [] as Hex[] }));
const ownBatches: unknown[] = [];
let ownAcc: Hex = numberToHex(0, { size: 32 });
OWN.forEach(([p, dt, db], index) => {
  const who = own[p]!;
  const root = toHex(chunkAddress(payload(OWN_K + index))) as Hex;
  const time = OWN_TIME + dt;
  const blockNumber = OWN_BLOCK + db;
  const meta = encodePacked(["address", "uint48", "uint48"], [who.poster, time, blockNumber]);
  ownAcc = viemKeccak(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "address" }, { type: "uint48" }, { type: "uint48" }],
      [ownAcc, root, who.poster, time, blockNumber],
    ),
  );
  // The poster's fingerprint before, as a word: its 26 bytes, then 6 zero bytes.
  const before = (who.fingerprints.at(-1) ?? numberToHex(0, { size: 26 })) + "000000000000";
  const fingerprint = slice(
    viemKeccak(encodeAbiParameters([{ type: "bytes32" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }], [before as Hex, BigInt(index), root, meta])),
    0,
    26,
  );
  who.indexes.push(index);
  who.fingerprints.push(fingerprint);
  who.records.push(hexConcat([root, meta]));
  ownBatches.push({
    payloadK: OWN_K + index,
    poster: who.poster,
    time,
    blockNumber,
    root,
    acc: ownAcc,
    ownCount: who.indexes.length,
    ownFingerprint: fingerprint,
  });
});
const ownStream = {
  note: "Posted in order with post on a fresh stream, batch j = payload_k with k = payloadK at (time, blockNumber). ownCount and ownFingerprint: the poster's headOf after that batch. Per poster: its indexes, its fingerprint after each of its batches, its records as ownRecords returns them, and its headsOf word (fingerprint || count) at the end.",
  batches: ownBatches,
  posters: own.map((o) => ({
    poster: o.poster,
    count: o.indexes.length,
    indexes: o.indexes,
    fingerprints: o.fingerprints,
    records: hexConcat(o.records),
    headWord: hexConcat([o.fingerprints.at(-1)!, numberToHex(o.indexes.length, { size: 6 })]),
  })),
};

const text =
  JSON.stringify(
    {
      note: "Generated by scripts/gen-contract-fixtures.ts. payload_k = H(seed, k, 0) || ... || H(seed, k, 124).",
      seed: toHex(seed),
      batches,
      records: toHex(concat(...records)),
      signedPost,
      ownStream,
    },
    null,
    2,
  ) + "\n";

// ---------------------------------------------------------------------------------------------------------------
// The seat book: an event's purchases, made by this library.
//
// The book is the TEST address "seat-book" on the test chain (the contract test puts the book's code there), and the
// event is the registry's key for the TEST account "seat-account" and salt. Buyers' P-256 keys are TEST keys from a
// public label. Purchase j lands at `time` and `block`; it may reserve some of its seats first (same time). The
// witnesses' keys are the contract test's own: their signatures cover the digests here, which name no witness.

const SB_BOOK = testAddress("seat-book");
const SB_ACCOUNT = testAddress("seat-account");
const SB_SALT = testBytes32("seat-salt");
const SB_EVENT = deriveEventKey(TEST_CHAIN_ID, TEST_REGISTRY, SB_ACCOUNT, SB_SALT);
const SB_SEATS = 40;
const SB_MAX_GROUP = 4;
const SB_T0 = 1_800_200_000;

function p256TestKey(name: string): { d: bigint; x: Bytes; y: Bytes; keyId: Bytes } {
  const n = p256.Point.Fn.ORDER;
  const d = (bytesToBigInt(keccakString(`receipt-pool/test-p256/${name}`)) % (n - 1n)) + 1n;
  const pub = p256.getPublicKey(uintBE(d, 32), false);
  const x = pub.slice(1, 33);
  const y = pub.slice(33, 65);
  return { d, x, y, keyId: seatKeyId(x, y) };
}

interface SbPlan {
  seats: number[];
  reserve: number[];
  block: number;
  /** Seat k's owner is owner `owners[k]` of this purchase (two seats may share one). */
  owners?: number[];
  /** Set bit 255 of the key part (X25519 ignores it; the book and the fingerprint take the 32 bytes as given). */
  topBit?: boolean;
}

// After 0 purchases the head is zero. Then: one seat, no reservation; a group of three, all reserved first; a pair,
// one reserved and one free, in the same block as the group; the largest group, seats far apart, later; one seat at
// a block far above 2^32; two seats with one owner and a key part with bit 255 set.
const SB_PLAN: SbPlan[] = [
  { seats: [7], reserve: [], block: 40_000_000 },
  { seats: [2, 3, 9], reserve: [2, 3, 9], block: 40_000_007 },
  { seats: [4, 5], reserve: [4], block: 40_000_007 },
  { seats: [10, 20, 30, 39], reserve: [], block: 40_000_100 },
  { seats: [0], reserve: [], block: 2 ** 40 + 12_345 },
  { seats: [1, 6], reserve: [1], block: 2 ** 40 + 12_346, owners: [0, 0], topBit: true },
];

let sbHead: SalesHead = { ...SALES_START };
const sbPurchases = SB_PLAN.map((plan, j) => {
  const buyer = p256TestKey(`seat-buyer/${j}`);
  const owners = plan.seats.map((_, k) => testAddress(`seat-owner/${j}/${plan.owners?.[k] ?? k}`));
  const refs = plan.seats.map((_, k) => testBytes32(`seat-ref/${j}/${k}`));
  const keyPart = testBytes32(`seat-key-part/${j}`);
  if (plan.topBit) keyPart[31] = keyPart[31]! | 0x80;
  if (isSeatBookRefusedKeyPart(keyPart)) throw new Error("a fixture key part is of small order");
  const time = SB_T0 + 60 * j;
  const passesUntil = BigInt(time + 30);
  const paidUntil = BigInt(time + 45);
  const first = sbHead.count;
  const sales = plan.seats.map((seat, k) => {
    const sale = { slot: seat, owner: owners[k]!, ref: refs[k]!, keyPart, block: BigInt(plan.block), index: first + k };
    sbHead = { count: sbHead.count + 1, fingerprint: foldSale(sbHead.fingerprint, sale) };
    return { seat, owner: toHex(sale.owner), ref: toHex(sale.ref), index: sale.index, fingerprint: toHex(sbHead.fingerprint) };
  });
  return {
    buyer: { d: toHex(uintBE(buyer.d, 32)), x: toHex(buyer.x), y: toHex(buyer.y), keyId: toHex(buyer.keyId) },
    time,
    block: plan.block,
    reserve: plan.reserve,
    passesUntil: Number(passesUntil),
    passDigests: plan.reserve.map((_, i) => toHex(seatPassDigest(TEST_CHAIN_ID, SB_BOOK, SB_EVENT, buyer.keyId, i, passesUntil))),
    reservePreimage: toHex(seatReservePreimage(TEST_CHAIN_ID, SB_BOOK, SB_EVENT, plan.reserve)),
    reserveDigest: toHex(seatReserveDigest(TEST_CHAIN_ID, SB_BOOK, SB_EVENT, plan.reserve)),
    seats: plan.seats,
    owners: owners.map(toHex),
    refs: refs.map(toHex),
    keyPart: toHex(keyPart),
    paidUntil: Number(paidUntil),
    paidDigest: toHex(seatPaidDigest(TEST_CHAIN_ID, SB_BOOK, SB_EVENT, buyer.keyId, plan.seats, paidUntil)),
    buyPreimage: toHex(seatBuyPreimage(TEST_CHAIN_ID, SB_BOOK, SB_EVENT, plan.seats, owners, refs, keyPart)),
    buyDigest: toHex(seatBuyDigest(TEST_CHAIN_ID, SB_BOOK, SB_EVENT, plan.seats, owners, refs, keyPart)),
    firstIndex: first,
    sales,
    head: { count: sbHead.count, fingerprint: toHex(sbHead.fingerprint), word: toHex(salesHeadWord(sbHead)) },
  };
});

const seatSalesText =
  JSON.stringify(
    {
      note: "Generated by scripts/gen-contract-fixtures.ts with src/seatbook.ts. TEST keys only. The event: registry key for (chainId, registry, account, salt); the book's code at `book`. Purchase j at (time, block): reserve `reserve` first (passes over passDigests, the EIP-712 digests of SeatPass in the book's domain, domainSeparator), the buyer's P-256 key over reserveDigest = sha256(reservePreimage)), then buy `seats` (one payment over paidDigest, of SeatPaid for the whole list in the same domain; the key over buyDigest = sha256(buyPreimage)). sales: each seat's sale with its index and the fingerprint after it; head: count, fingerprint and headsOf word after the purchase.",
      chainId: Number(TEST_CHAIN_ID),
      registry: toHex(TEST_REGISTRY),
      book: toHex(SB_BOOK),
      domainSeparator: toHex(seatBookDomainSeparator(TEST_CHAIN_ID, SB_BOOK)),
      typehashes: { SeatPass: toHex(SEAT_BOOK_TYPEHASH.SeatPass), SeatPaid: toHex(SEAT_BOOK_TYPEHASH.SeatPaid) },
      account: toHex(SB_ACCOUNT),
      salt: toHex(SB_SALT),
      eventKey: toHex(SB_EVENT),
      returnAddress: toHex(RETURN_ADDRESS),
      seats: SB_SEATS,
      maxGroup: SB_MAX_GROUP,
      purchases: sbPurchases,
    },
    null,
    2,
  ) + "\n";

// ---------------------------------------------------------------------------------------------------------------
// The seat book: key parts with the library's small-order verdict (isSmallOrderX25519, the full X25519 decoding).
// The seven encodings with and without bit 255; each of them with any one bit flipped; every number from p - 4 up to
// 2^255 - 1 and from 0 to 40, with and without bit 255; each small-order u plus and minus 1 to 3 where it stays a
// 255-bit number; and 300 random keys.

const P25519 = (1n << 255n) - 19n;
const littleEndian = (v: bigint): Bytes => {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((v >> BigInt(8 * i)) & 0xffn);
  return out;
};
const withTop = (k: Bytes): Bytes => {
  const out = k.slice();
  out[31] = out[31]! | 0x80;
  return out;
};
const kpKeys: Bytes[] = [];
for (const s of SEAT_BOOK_SMALL_ORDER_KEYS) kpKeys.push(s, withTop(s));
for (const s of SEAT_BOOK_SMALL_ORDER_KEYS) {
  for (let bit = 0; bit < 256; bit++) {
    const k = s.slice();
    k[bit >> 3] = k[bit >> 3]! ^ (1 << (bit & 7));
    kpKeys.push(k);
  }
}
for (let u = P25519 - 4n; u < 1n << 255n; u++) kpKeys.push(littleEndian(u), withTop(littleEndian(u)));
for (let u = 0n; u <= 40n; u++) kpKeys.push(littleEndian(u), withTop(littleEndian(u)));
for (const u of X25519_SMALL_ORDER_U) {
  for (const d of [-3n, -2n, -1n, 1n, 2n, 3n]) {
    if (u + d >= 0n && u + d < 1n << 255n) kpKeys.push(littleEndian(u + d));
  }
}
for (let i = 0; i < 300; i++) kpKeys.push(keccakString(`receipt-pool/test/seat-key-part/random/${i}`));
const kpRefused = kpKeys.map((k) => isSmallOrderX25519(k));
kpKeys.forEach((k, i) => {
  if (isSeatBookRefusedKeyPart(k) !== kpRefused[i]) throw new Error(`the seven encodings disagree with the library on ${toHex(k)}`);
});

const seatKeyPartsText =
  JSON.stringify(
    {
      note: "Generated by scripts/gen-contract-fixtures.ts. keys[i] is a 32-byte key part as given to the seat book; refused[i] is the library's isSmallOrderX25519 (clear bit 255, read little-endian, reduce mod 2^255 - 19, compare with smallOrderU). smallOrderKeys: the seven encodings, bit 255 clear.",
      smallOrderU: X25519_SMALL_ORDER_U.map((u) => u.toString()),
      smallOrderKeys: SEAT_BOOK_SMALL_ORDER_KEYS.map(toHex),
      refusedCount: kpRefused.filter((r) => r).length,
      keys: kpKeys.map(toHex),
      refused: kpRefused,
    },
    null,
    2,
  ) + "\n";

const outputs: [string, string][] = [
  [OUT, text],
  [join(FIXTURES, "seat-sales.json"), seatSalesText],
  [join(FIXTURES, "seat-key-parts.json"), seatKeyPartsText],
];

if (process.argv.includes("--check")) {
  let differs = false;
  for (const [path, body] of outputs) {
    let onDisk: string | null = null;
    try {
      onDisk = readFileSync(path, "utf8");
    } catch {
      onDisk = null;
    }
    if (onDisk !== body) {
      console.error(`${path} differs from the generator`);
      differs = true;
    }
  }
  if (differs) process.exit(1);
  console.log("contract fixtures match the generator");
} else {
  for (const [path, body] of outputs) {
    writeFileSync(path, body);
    console.log(`wrote ${path}`);
  }
}
