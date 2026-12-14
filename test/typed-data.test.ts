// Paid and Post: signing and recovery, an independent EIP-712 implementation (viem), the stream contract's own
// digest and recovery written out by hand, and the entries of vectors/typed-data.json.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { encodeAbiParameters, encodePacked, hashTypedData, keccak256 as vKeccak, recoverAddress, serializeSignature, toBytes, type Hex } from "viem";
import {
  KIND,
  TYPEHASH,
  entryDigest,
  fromHex,
  paidDigest,
  paidStructHash,
  postDigest,
  postStructHash,
  recoverDigest,
  recoverPaid,
  recoverPost,
  signPaid,
  signPost,
  toHex,
  type PaidMessage,
  type PostMessage,
  type StreamContext,
} from "../src/index.ts";
import { CTX, K, TEST_CHAIN_ID, TEST_POOL, ref, testAddress, testBytes32, testKey } from "../scripts/lib/fixtures.ts";

const hx = (b: Uint8Array) => toHex(b) as Hex;
const witness = testKey("witness");
const poster = testKey("poster");
const OTHER_CHAIN: StreamContext = { chainId: TEST_CHAIN_ID + 1n, pool: TEST_POOL };
const OTHER_POOL: StreamContext = { chainId: TEST_CHAIN_ID, pool: testAddress("other-stream") };

const paid: PaidMessage = {
  eventKey: testBytes32("t/event"),
  slot: 12,
  tag: testBytes32("t/tag"),
  flags: 1,
  owner: K.holderA.addr,
  ref: ref("t/paid"),
};
const post: PostMessage = { root: testBytes32("t/root"), deadline: 1_900_000_600n, seq: 7n };

const flipFirst = (b: Uint8Array) => {
  const x = b.slice();
  x[0] = x[0]! ^ 1;
  return x;
};

test("Paid: the signer recovers; any changed field, chain or stream recovers another address", () => {
  const sig = signPaid(CTX, witness.priv, paid);
  assert.deepEqual(recoverPaid(CTX, paid, sig), witness.addr);
  const changed: PaidMessage[] = [
    { ...paid, eventKey: flipFirst(paid.eventKey) },
    { ...paid, slot: 13 },
    { ...paid, tag: flipFirst(paid.tag) },
    { ...paid, flags: 0 },
    { ...paid, owner: K.holderB.addr },
    { ...paid, ref: flipFirst(paid.ref) },
  ];
  for (const m of changed) assert.notDeepEqual(recoverPaid(CTX, m, sig), witness.addr);
  assert.notDeepEqual(recoverPaid(OTHER_CHAIN, paid, sig), witness.addr);
  assert.notDeepEqual(recoverPaid(OTHER_POOL, paid, sig), witness.addr);
  // The same fields as an Entry are another type: a Paid signature does not stand in for an entry's.
  const asEntry = { eventKey: paid.eventKey, tag: paid.tag, kind: KIND.CLAIM, flags: paid.flags, owner: paid.owner, ref: paid.ref };
  assert.notDeepEqual(recoverDigest(entryDigest(CTX, asEntry), sig), witness.addr);
  assert.throws(() => paidDigest(CTX, { ...paid, slot: 2 ** 32 }));
  assert.throws(() => paidDigest(CTX, { ...paid, flags: 256 }));
});

test("Post: the signer recovers; any changed field, chain or stream recovers another address", () => {
  const sig = signPost(CTX, poster.priv, post);
  assert.deepEqual(recoverPost(CTX, post, sig), poster.addr);
  const changed: PostMessage[] = [
    { ...post, root: flipFirst(post.root) },
    { ...post, deadline: post.deadline + 1n },
    { ...post, seq: post.seq + 1n },
  ];
  for (const m of changed) assert.notDeepEqual(recoverPost(CTX, m, sig), poster.addr);
  assert.notDeepEqual(recoverPost(OTHER_CHAIN, post, sig), poster.addr);
  assert.notDeepEqual(recoverPost(OTHER_POOL, post, sig), poster.addr);
  assert.doesNotThrow(() => postDigest(CTX, { ...post, deadline: 2n ** 48n - 1n, seq: 2n ** 48n - 1n }));
  assert.throws(() => postDigest(CTX, { ...post, deadline: 2n ** 48n }));
  assert.throws(() => postDigest(CTX, { ...post, seq: -1n }));
});

test("every signed type has its own typehash", () => {
  const hashes = Object.values(TYPEHASH).map(toHex);
  assert.equal(new Set(hashes).size, hashes.length);
});

test("Paid and Post digests match viem's hashTypedData", () => {
  const domain = { name: "Receipt Pool", version: "1", chainId: TEST_CHAIN_ID, verifyingContract: hx(TEST_POOL) } as const;
  assert.equal(
    toHex(paidDigest(CTX, paid)),
    hashTypedData({
      domain,
      primaryType: "Paid",
      types: {
        Paid: [
          { name: "eventKey", type: "bytes32" },
          { name: "slot", type: "uint32" },
          { name: "tag", type: "bytes32" },
          { name: "flags", type: "uint8" },
          { name: "owner", type: "address" },
          { name: "ref", type: "bytes32" },
        ],
      },
      message: { eventKey: hx(paid.eventKey), slot: paid.slot, tag: hx(paid.tag), flags: paid.flags, owner: hx(paid.owner), ref: hx(paid.ref) },
    }),
  );
  for (const m of [post, { root: testBytes32("t/root-2"), deadline: 2n ** 48n - 1n, seq: 0n }]) {
    assert.equal(
      toHex(postDigest(CTX, m)),
      hashTypedData({
        domain,
        primaryType: "Post",
        types: {
          Post: [
            { name: "root", type: "bytes32" },
            { name: "deadline", type: "uint48" },
            { name: "seq", type: "uint48" },
          ],
        },
        message: { root: hx(m.root), deadline: Number(m.deadline), seq: Number(m.seq) },
      }),
    );
  }
});

test("postDigest equals the stream contract's digest, written out as Stream.t.sol's digestOf computes it", () => {
  // The fixed example of the contract test that checks digestOf against EIP-712: root = keccak256("a root").
  const root = vKeccak(toBytes("a root"));
  const deadline = 1_900_000_600;
  const seq = 7;
  const domain = vKeccak(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "address" }],
      [
        vKeccak(toBytes("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")),
        vKeccak(toBytes("Receipt Pool")),
        vKeccak(toBytes("1")),
        TEST_CHAIN_ID,
        hx(TEST_POOL),
      ],
    ),
  );
  const postHash = vKeccak(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "uint48" }, { type: "uint48" }],
      [vKeccak(toBytes("Post(bytes32 root,uint48 deadline,uint48 seq)")), root, deadline, seq],
    ),
  );
  const digest = vKeccak(encodePacked(["bytes2", "bytes32", "bytes32"], ["0x1901", domain, postHash]));
  const m: PostMessage = { root: fromHex(root), deadline: BigInt(deadline), seq: BigInt(seq) };
  assert.equal(toHex(postStructHash(m)), postHash);
  assert.equal(toHex(postDigest(CTX, m)), digest);
});

test("the stream's own recovery from (r, vs) finds the signer of signPost, for both parities", async () => {
  // Stream.postFor: s = vs with the top bit cleared, v = 27 + the top bit, then ecrecover(digest, v, r, s).
  const halfN = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
  const parities = new Set<number>();
  for (let k = 0; k < 16; k++) {
    const m: PostMessage = { root: testBytes32(`t/root/${k}`), deadline: 1_900_000_600n, seq: BigInt(k) };
    const sig = signPost(CTX, poster.priv, m);
    const r = sig.slice(0, 32);
    const vs = sig.slice(32, 64);
    const parity = vs[0]! >> 7;
    parities.add(parity);
    const s = vs.slice();
    s[0] = s[0]! & 0x7f;
    assert.ok(BigInt(toHex(s)) <= halfN);
    const who = await recoverAddress({
      hash: hx(postDigest(CTX, m)),
      signature: serializeSignature({ r: hx(r), s: hx(s), v: BigInt(27 + parity) }),
    });
    assert.equal(who.toLowerCase(), toHex(poster.addr));
  }
  assert.equal(parities.size, 2);
});

test("vectors/typed-data.json: Paid and Post", () => {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
  const v = JSON.parse(readFileSync(join(dir, "typed-data.json"), "utf8"));
  const b = (x: string) => fromHex(x);
  const ctx = { chainId: BigInt(v.domain.chainId), pool: b(v.domain.verifyingContract) };
  const p = v.Paid.message;
  const pm: PaidMessage = { eventKey: b(p.eventKey), slot: p.slot, tag: b(p.tag), flags: p.flags, owner: b(p.owner), ref: b(p.ref) };
  assert.equal(toHex(paidStructHash(pm)), v.Paid.structHash);
  assert.equal(toHex(paidDigest(ctx, pm)), v.Paid.digest);
  assert.equal(toHex(recoverPaid(ctx, pm, b(v.Paid.sig))!), v.signer);
  const q = v.Post.message;
  const qm: PostMessage = { root: b(q.root), deadline: BigInt(q.deadline), seq: BigInt(q.seq) };
  assert.equal(toHex(postStructHash(qm)), v.Post.structHash);
  assert.equal(toHex(postDigest(ctx, qm)), v.Post.digest);
  assert.equal(toHex(recoverPost(ctx, qm, b(v.Post.sig))!), v.signer);
});
