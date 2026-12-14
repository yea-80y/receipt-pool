// Generates contracts/test/fixtures/stream.json: batches whose payload any test can rebuild
// (payload_k = H(seed, k, 0) || ... || H(seed, k, 124), 4,000 bytes), with the root, the fingerprint after each
// and the record bytes the stream must return; one batch signed for postFor, with its complete call data; and a
// small stream of a few posters, with each poster's indexes and fingerprint after every batch. With --check, fails
// if the file on disk differs.
//
// The first part comes from this library. The signed batch and the posters' fingerprints are computed here with
// viem straight from the contract's formulas, not with the library, so a library test that checks them against
// this file checks the library's own code against a second implementation, and the contract tests check the
// contract against the same file.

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
import { H, accNext, b32, chunkAddress, concat, encodeRecord, keccak256, toHex, u256, utf8, type BatchRecord, type Bytes } from "../src/index.ts";
import { TEST_CHAIN_ID, TEST_POOL, testKey } from "./lib/fixtures.ts";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "contracts", "test", "fixtures", "stream.json");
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

if (process.argv.includes("--check")) {
  if (readFileSync(OUT, "utf8") !== text) {
    console.error("contracts/test/fixtures/stream.json differs from the generator");
    process.exit(1);
  }
  console.log("contract fixtures match the generator");
} else {
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT}`);
}
