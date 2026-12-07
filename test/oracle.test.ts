// Cross-checks the hand-written encodings against independent implementations: viem (ABI,
// EIP-712, signatures) and Swarm's own chunk addressing (@ethersphere/core-sdk). Dev-only.

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  encodeAbiParameters,
  decodeAbiParameters,
  hashTypedData,
  hashDomain,
  keccak256 as vKeccak,
  toBytes,
  recoverAddress,
  serializeSignature,
  parseCompactSignature,
  compactSignatureToSignature,
  type Hex,
} from "viem";
import { privateKeyToAddress } from "viem/accounts";
import { calculateChunkAddress } from "@ethersphere/core-sdk";
import {
  DOM,
  RETURN_ADDRESS,
  addressOf,
  batchRoot,
  bodyKey,
  chunkAddress,
  concat,
  decodeTermsCanonical,
  domain,
  domainSeparator,
  doorPassDigest,
  doorPassLiveDigest,
  encodeTerms,
  entryDigest,
  eventKey,
  fromHex,
  holderTag,
  leaf,
  node,
  orgTag,
  padLeaf,
  promiseDigest,
  refuseDigest,
  signDigest,
  slotHash,
  slotSecret,
  spanLE,
  toHex,
  accNext,
  type TermsV1,
} from "../src/index.ts";
import { CTX, K, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, testAddress, testBytes32 } from "../scripts/lib/fixtures.ts";
import { baseTerms, cls, delegate, till } from "../scripts/lib/build.ts";

const hx = (b: Uint8Array) => toHex(b) as Hex;
const vk = (types: string[], values: unknown[]) =>
  fromHex(vKeccak(encodeAbiParameters(types.map((type) => ({ type })), values as never)));

test("domains and RETURN match keccak256 of the strings", () => {
  assert.equal(toHex(DOM.tag), vKeccak(toBytes("receipt-pool/v1/tag")));
  assert.equal(toHex(domain("org-tag")), vKeccak(toBytes("receipt-pool/v1/org-tag")));
  const r = vKeccak(toBytes("receipt-pool/v1/return"));
  assert.equal(toHex(RETURN_ADDRESS), "0x" + r.slice(2 + 24));
});

test("H(...) equals keccak256(abi.encode(...)) for every derivation", () => {
  const salt = testBytes32("o/salt");
  const kE = testBytes32("o/kE");
  const ek = eventKey(TEST_CHAIN_ID, TEST_REGISTRY, K.account.addr, salt);
  assert.deepEqual(
    ek,
    vk(["bytes32", "uint256", "address", "address", "bytes32"], [hx(DOM.eventKey), TEST_CHAIN_ID, hx(TEST_REGISTRY), hx(K.account.addr), hx(salt)]),
  );
  const s = slotSecret(ek, kE, 7);
  assert.deepEqual(s, vk(["bytes32", "bytes32", "bytes32", "uint32"], [hx(DOM.slotSecret), hx(ek), hx(kE), 7]));
  assert.deepEqual(slotHash(s), vk(["bytes32", "bytes32"], [hx(DOM.slotHash), hx(s)]));
  const attrs = testBytes32("o/attrs");
  assert.deepEqual(
    leaf(ek, 7, attrs, slotHash(s)),
    vk(["bytes32", "bytes32", "uint32", "bytes32", "bytes32"], [hx(DOM.leaf), hx(ek), 7, hx(attrs), hx(slotHash(s))]),
  );
  assert.deepEqual(padLeaf(ek, 9), vk(["bytes32", "bytes32", "uint32"], [hx(DOM.pad), hx(ek), 9]));
  assert.deepEqual(node(s, attrs), vk(["bytes32", "bytes32", "bytes32"], [hx(DOM.node), hx(s), hx(attrs)]));
  assert.deepEqual(
    holderTag(CTX, ek, s, 3, 4),
    vk(
      ["bytes32", "uint256", "address", "bytes32", "bytes32", "uint32", "uint32"],
      [hx(DOM.tag), TEST_CHAIN_ID, hx(TEST_POOL), hx(ek), hx(s), 3, 4],
    ),
  );
  assert.deepEqual(
    orgTag(CTX, ek, s, 2),
    vk(["bytes32", "uint256", "address", "bytes32", "bytes32", "uint32"], [hx(DOM.orgTag), TEST_CHAIN_ID, hx(TEST_POOL), hx(ek), hx(s), 2]),
  );
  const tag = holderTag(CTX, ek, s, 0, 0);
  assert.deepEqual(
    bodyKey(CTX, s, tag),
    vk(["bytes32", "uint256", "address", "bytes32", "bytes32"], [hx(DOM.bodyKey), TEST_CHAIN_ID, hx(TEST_POOL), hx(s), hx(tag)]),
  );
  const rec = { root: testBytes32("o/root"), poster: testAddress("o/poster"), time: 1_800_000_123n, blockNumber: 987_654n };
  assert.deepEqual(
    accNext(new Uint8Array(32), rec),
    vk(["bytes32", "bytes32", "address", "uint48", "uint48"], [hx(new Uint8Array(32)), hx(rec.root), hx(rec.poster), rec.time, rec.blockNumber]),
  );
});

test("EIP-712 digests match viem's hashTypedData", () => {
  const ek = testBytes32("o/event");
  const dom = { name: "Receipt Pool", version: "1", chainId: TEST_CHAIN_ID, verifyingContract: hx(TEST_POOL) } as const;
  assert.equal(
    toHex(domainSeparator(CTX)),
    hashDomain({
      domain: dom,
      types: {
        EIP712Domain: [
          { name: "name", type: "string" },
          { name: "version", type: "string" },
          { name: "chainId", type: "uint256" },
          { name: "verifyingContract", type: "address" },
        ],
      },
    }),
  );
  const entry = { eventKey: ek, tag: testBytes32("o/tag"), kind: 2, flags: 1, owner: K.holderA.addr, ref: testBytes32("o/ref") };
  assert.equal(
    toHex(entryDigest(CTX, entry)),
    hashTypedData({
      domain: dom,
      primaryType: "Entry",
      types: {
        Entry: [
          { name: "eventKey", type: "bytes32" },
          { name: "tag", type: "bytes32" },
          { name: "kind", type: "uint8" },
          { name: "flags", type: "uint8" },
          { name: "owner", type: "address" },
          { name: "ref", type: "bytes32" },
        ],
      },
      message: { eventKey: hx(ek), tag: hx(entry.tag), kind: 2, flags: 1, owner: hx(entry.owner), ref: hx(entry.ref) },
    }),
  );
  const pr = { eventKey: ek, slot: 9, epoch: 3, owner: K.holderB.addr, ref: testBytes32("o/pref"), expiresAt: (1n << 64n) - 1n };
  assert.equal(
    toHex(promiseDigest(CTX, pr)),
    hashTypedData({
      domain: dom,
      primaryType: "Promise",
      types: {
        Promise: [
          { name: "eventKey", type: "bytes32" },
          { name: "slot", type: "uint32" },
          { name: "epoch", type: "uint32" },
          { name: "owner", type: "address" },
          { name: "ref", type: "bytes32" },
          { name: "expiresAt", type: "uint64" },
        ],
      },
      message: { eventKey: hx(ek), slot: 9, epoch: 3, owner: hx(pr.owner), ref: hx(pr.ref), expiresAt: pr.expiresAt },
    }),
  );
  assert.equal(
    toHex(doorPassDigest(CTX, { eventKey: ek, slot: 9, owner: K.holderB.addr })),
    hashTypedData({
      domain: dom,
      primaryType: "DoorPass",
      types: {
        DoorPass: [
          { name: "eventKey", type: "bytes32" },
          { name: "slot", type: "uint32" },
          { name: "owner", type: "address" },
        ],
      },
      message: { eventKey: hx(ek), slot: 9, owner: hx(K.holderB.addr) },
    }),
  );
  assert.equal(
    toHex(doorPassLiveDigest(CTX, { eventKey: ek, slot: 9, owner: K.holderB.addr, at: 1_800_000_123n })),
    hashTypedData({
      domain: dom,
      primaryType: "DoorPassLive",
      types: {
        DoorPassLive: [
          { name: "eventKey", type: "bytes32" },
          { name: "slot", type: "uint32" },
          { name: "owner", type: "address" },
          { name: "at", type: "uint64" },
        ],
      },
      message: { eventKey: hx(ek), slot: 9, owner: hx(K.holderB.addr), at: 1_800_000_123n },
    }),
  );
  assert.equal(
    toHex(refuseDigest(CTX, { eventKey: ek, slot: 9, epoch: 4 })),
    hashTypedData({
      domain: dom,
      primaryType: "Refuse",
      types: {
        Refuse: [
          { name: "eventKey", type: "bytes32" },
          { name: "slot", type: "uint32" },
          { name: "epoch", type: "uint32" },
        ],
      },
      message: { eventKey: hx(ek), slot: 9, epoch: 4 },
    }),
  );
});

test("compact signatures recover under viem; addresses match", async () => {
  for (let k = 0; k < 20; k++) {
    const key = testBytes32(`o/key/${k}`);
    assert.equal(toHex(addressOf(key)), privateKeyToAddress(hx(key)).toLowerCase());
    const digest = testBytes32(`o/digest/${k}`);
    const compact = signDigest(key, digest);
    const sig = serializeSignature(compactSignatureToSignature(parseCompactSignature(hx(compact))));
    const rec = await recoverAddress({ hash: hx(digest), signature: sig });
    assert.equal(rec.toLowerCase(), toHex(addressOf(key)));
  }
});

const TERMS_ABI = [
  {
    type: "tuple",
    components: [
      { name: "schema", type: "uint16" },
      {
        name: "classes",
        type: "tuple[]",
        components: [
          { name: "id", type: "uint32" },
          { name: "moveMode", type: "uint8" },
          { name: "maxMoves", type: "uint16" },
          { name: "payMode", type: "uint8" },
        ],
      },
      { name: "transferCutoff", type: "uint64" },
      {
        name: "tills",
        type: "tuple[]",
        components: [
          { name: "key", type: "address" },
          { name: "notAfter", type: "uint64" },
          { name: "firstSlot", type: "uint32" },
          { name: "slotCount", type: "uint32" },
        ],
      },
      {
        name: "delegates",
        type: "tuple[]",
        components: [
          { name: "key", type: "address" },
          { name: "scopes", type: "uint8" },
          { name: "notAfter", type: "uint64" },
        ],
      },
      { name: "modules", type: "address[]" },
      { name: "orderKey", type: "bytes" },
      { name: "leafListRef", type: "bytes32" },
      { name: "metaRef", type: "bytes32" },
    ],
  },
] as const;

function viemTerms(t: TermsV1) {
  return {
    schema: t.schema,
    classes: t.classes,
    transferCutoff: t.transferCutoff,
    tills: t.tills.map((x) => ({ ...x, key: hx(x.key) })),
    delegates: t.delegates.map((d) => ({ ...d, key: hx(d.key) })),
    modules: t.modules.map(hx),
    orderKey: hx(t.orderKey),
    leafListRef: hx(t.leafListRef),
    metaRef: hx(t.metaRef),
  };
}

const SAMPLE_TERMS: TermsV1[] = [
  baseTerms(10),
  { ...baseTerms(10), classes: [], tills: [], delegates: [] },
  {
    ...baseTerms(100),
    classes: [cls(1, 2, 65535, 0), cls(7, 1, 0, 9), cls(0xffffffff, 0, 0, 0)],
    transferCutoff: (1n << 64n) - 1n,
    tills: [till(K.till, 5n, 0, 60), till(K.till2, 1n, 60, 40)],
    delegates: [delegate(K.delegate, 3, 0n)],
    modules: [testAddress("m1"), testAddress("m2"), testAddress("m3")],
    orderKey: concat(testBytes32("ok1"), testBytes32("ok2"), new Uint8Array([1, 2, 3])),
    leafListRef: testBytes32("ll"),
    metaRef: testBytes32("mr"),
  },
];

test("TermsV1 encoding equals viem's abi.encode of one TermsV1 argument", () => {
  for (const t of SAMPLE_TERMS) {
    assert.equal(toHex(encodeTerms(t)), encodeAbiParameters(TERMS_ABI, [viemTerms(t)] as never));
  }
});

/** viem's verdict: decodes, and re-encodes to the same bytes. */
function viemCanonical(bytes: Uint8Array): boolean {
  try {
    const [v] = decodeAbiParameters(TERMS_ABI, hx(bytes));
    return encodeAbiParameters(TERMS_ABI, [v] as never) === hx(bytes);
  } catch {
    return false;
  }
}

function prng(seed: number) {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    return x;
  };
}

test("strict TermsV1 decoder agrees with decode + re-encode on mutated inputs", () => {
  const rnd = prng(12345);
  let accepted = 0;
  let total = 0;
  for (const t of SAMPLE_TERMS) {
    const base = encodeTerms(t);
    for (let k = 0; k < 1500; k++) {
      let m: Uint8Array = base.slice();
      const op = rnd() % 6;
      if (op === 0) m[rnd() % m.length] = rnd() & 0xff;
      else if (op === 1) {
        const at = rnd() % m.length;
        m[at] = m[at]! ^ (1 << (rnd() % 8));
      }
      else if (op === 2) m = m.slice(0, rnd() % m.length);
      else if (op === 3) m = concat(m, new Uint8Array(1 + (rnd() % 64)));
      else if (op === 4) {
        // nudge one word by a multiple of 32 (offsets and lengths)
        const w = rnd() % (m.length / 32);
        const at = w * 32 + 31;
        m[at] = (m[at]! + 32 * (1 + (rnd() % 3))) & 0xff;
      }
      // op 5: unchanged
      const ours = decodeTermsCanonical(m) !== null;
      const theirs = viemCanonical(m);
      assert.equal(ours, theirs, `disagree on mutation op ${op}: ${toHex(m).slice(0, 80)}...`);
      total++;
      if (ours) accepted++;
    }
  }
  assert.ok(accepted > 0 && accepted < total, `mutations must include both verdicts (${accepted}/${total})`);
});

test("batch root and chunk addresses match Swarm's BMT", () => {
  const rnd = prng(777);
  for (const len of [0, 1, 31, 32, 33, 100, 4000, 4095, 4096]) {
    const payload = new Uint8Array(len).map(() => rnd() & 0xff);
    const theirs = calculateChunkAddress(concat(spanLE(len), payload)).toUint8Array();
    assert.deepEqual(chunkAddress(payload), theirs, `length ${len}`);
  }
  const p = new Uint8Array(4000).map(() => rnd() & 0xff);
  assert.deepEqual(batchRoot(p), calculateChunkAddress(concat(spanLE(4000), p)).toUint8Array());
});
