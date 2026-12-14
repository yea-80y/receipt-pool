// Generates the frozen test vectors in vectors/. With --check, regenerates in memory and fails if
// any file on disk differs. Reader and door cases are checked against hand-written expectations
// before anything is written.

import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  BATCH_ENTRIES,
  BATCH_SIZE,
  BMT_DEPTH,
  CHUNK_SIZE,
  DEFAULT_DOOR_POLICY,
  DELEGATE_MAX_SECONDS,
  DOMAIN_PREFIX,
  EIP712_NAME,
  EIP712_VERSION,
  ENTRY_SIZE,
  FLAGS_RESERVED_MASK,
  FLAG_LOCKED,
  IV_SIZE,
  KIND,
  MOVE_MODE,
  PAY_MODE_TILL,
  PT_SIZE,
  QR_PART_LIVE,
  QR_PART_PROMISE,
  QR_SIZE,
  QR_SIZE_WITH_PROMISE,
  QR_VERSION,
  RECORDS_PER_PAGE,
  RECORD_SIZE,
  RETURN_ADDRESS,
  SCOPE,
  SCOPES_RESERVED_MASK,
  SECP256K1_HALF_N,
  SECP256K1_N,
  STAMP_OFFSET,
  TAG_SIZE,
  TERMS_MAX_BYTES,
  TYPEHASH,
  TYPES,
  accChain,
  batchRoot,
  bmtRoot,
  bodyIv,
  bodyKey,
  buildBatch,
  buildDoorView,
  checkTerms,
  chunkAddress,
  stampEntry,
  stampKey,
  stampListPayload,
  stampTag,
  checkTicket,
  concat,
  decodeTicketQr,
  deriveEvent,
  domain,
  domainSeparator,
  base45Decode,
  base45Encode,
  decodeRecords,
  doorPassDigest,
  doorPassLiveDigest,
  doorPassLiveStructHash,
  doorPassStructHash,
  encodeLeafList,
  encodeRecordPage,
  qrLength,
  recordPageAddress,
  signDoorPassLive,
  ticketQrText,
  verifyRecordsFrom,
  encodePt,
  encodeTerms,
  encodeTicketQr,
  entryDigest,
  entryStructHash,
  entryAt,
  entryProof,
  entryTagSegmentIndex,
  equal,
  eventKey as deriveEventKey,
  holderTag,
  keccakString,
  keystream,
  makeAttrs,
  makeEntry,
  openEntry,
  orgTag,
  padLeaf,
  promiseDigest,
  promiseStructHash,
  readEvent,
  recoverDigest,
  refuseDigest,
  refuseStructHash,
  signDigest,
  signDoorPass,
  signPromise,
  signRefuse,
  slotHash,
  slotPath,
  spanLE,
  segmentProof,
  toHex,
  treeDepth,
  uintBE,
  utf8,
  type Bytes,
  type ReadResult,
  type TermsV1,
} from "../src/index.ts";
import { CTX, K, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, fillerFor, ref, testAddress, testBytes32 } from "./lib/fixtures.ts";
import { baseTerms, cls, delegate, till, who, withS } from "./lib/build.ts";
import { readerCases, type Exp } from "./lib/reader-cases.ts";
import { doorCases, pinsOf } from "./lib/door-cases.ts";
import { claims, paidPostTypedData } from "./lib/claim-vectors.ts";
import {
  openingsToJson,
  pinsToJson,
  policyToJson,
  readInputToJson,
  readResultToJson,
  refusalsToJson,
  stringify,
  syncToJson,
  verdictToJson,
  type J,
} from "./lib/json.ts";

const h = toHex;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");

const DOMAIN_NAMES = [
  "event-key",
  "slot-secret",
  "slot-hash",
  "leaf",
  "pad",
  "node",
  "tag",
  "org-tag",
  "body-key",
  "body-iv",
  "body-ks",
  "stamp-tag",
  "stamp-key",
  "stamp-ks",
  "class-root",
  "claim-key",
  "hc-key",
  "hc-ks",
  "hc-mac",
  "hc-secret",
];

const NOTE =
  "Receipt Pool v1 test vectors. Every key here is a TEST key derived from a public label; never use one for anything real.";

function constants(): J {
  return {
    note: NOTE,
    domainPrefix: DOMAIN_PREFIX,
    domains: Object.fromEntries(DOMAIN_NAMES.map((n) => [n, h(domain(n))])),
    RETURN: h(RETURN_ADDRESS),
    eip712: {
      name: EIP712_NAME,
      version: EIP712_VERSION,
      types: { ...TYPES },
      typehashes: Object.fromEntries(Object.entries(TYPEHASH).map(([k, v]) => [k, h(v)])),
      testDomain: { chainId: TEST_CHAIN_ID.toString(), verifyingContract: h(TEST_POOL) },
      testDomainSeparator: h(domainSeparator(CTX)),
    },
    sizes: {
      entry: ENTRY_SIZE,
      tag: TAG_SIZE,
      iv: IV_SIZE,
      pt: PT_SIZE,
      batchEntries: BATCH_ENTRIES,
      batch: BATCH_SIZE,
      chunk: CHUNK_SIZE,
      bmtDepth: BMT_DEPTH,
      qr: QR_SIZE,
      qrWithPromise: QR_SIZE_WITH_PROMISE,
      qrLive: qrLength(QR_PART_LIVE),
      qrLiveWithPromise: qrLength(QR_PART_PROMISE | QR_PART_LIVE),
      record: RECORD_SIZE,
      recordsPerPage: RECORDS_PER_PAGE,
      termsMax: TERMS_MAX_BYTES,
    },
    kinds: { ...KIND },
    flags: { locked: FLAG_LOCKED, reservedMask: FLAGS_RESERVED_MASK },
    moveModes: { ...MOVE_MODE },
    payModes: { till: PAY_MODE_TILL },
    scopes: { ...SCOPE, reservedMask: SCOPES_RESERVED_MASK },
    delegateMaxSeconds: DELEGATE_MAX_SECONDS.toString(),
    stampOffset: STAMP_OFFSET,
    qr: { version: QR_VERSION, partPromise: QR_PART_PROMISE, partLive: QR_PART_LIVE },
    secp256k1: { n: "0x" + SECP256K1_N.toString(16), halfN: "0x" + SECP256K1_HALF_N.toString(16) },
  };
}

const DERIV = {
  salt: testBytes32("derivations/salt"),
  kE: testBytes32("derivations/kE"),
  classes: [1, 1, 2, 3, 7, 0x01020304],
  /** Slot 5 uses all four class-id bytes and non-zero opaque bytes 4-31. */
  attrsRest: { 5: testBytes32("derivations/opaque-attrs").slice(0, 28) } as Record<number, Uint8Array>,
};

function derivationEvent() {
  const ek = deriveEventKey(TEST_CHAIN_ID, TEST_REGISTRY, K.account.addr, DERIV.salt);
  const d = deriveEvent(ek, DERIV.kE, DERIV.classes.map((c, i) => makeAttrs(c, DERIV.attrsRest[i])));
  return { ek, ...d };
}

function derivations(): J {
  const { ek, openings, leaves, tree } = derivationEvent();
  return {
    context: {
      chainId: TEST_CHAIN_ID.toString(),
      pool: h(TEST_POOL),
      registry: h(TEST_REGISTRY),
      account: h(K.account.addr),
      salt: h(DERIV.salt),
      kE: h(DERIV.kE),
    },
    eventKey: h(ek),
    N: openings.length,
    depth: tree.depth,
    root: h(tree.root),
    depths: [1, 2, 3, 4, 5, 8, 9, 1024, 1025, 65536, 4294967295].map((N) => ({ N, d: treeDepth(N) })),
    slots: openings.map((o, i) => ({
      index: o.index,
      attrs: h(o.attrs),
      secret: h(o.secret),
      slotHash: h(slotHash(o.secret)),
      leaf: h(leaves[i]!),
      path: slotPath(tree, i).map(h),
      tags: {
        "holder(0,0)": h(holderTag(CTX, ek, o.secret, 0, 0)),
        "holder(0,1)": h(holderTag(CTX, ek, o.secret, 0, 1)),
        "holder(3,2)": h(holderTag(CTX, ek, o.secret, 3, 2)),
        "org(1)": h(orgTag(CTX, ek, o.secret, 1)),
        "org(2)": h(orgTag(CTX, ek, o.secret, 2)),
      },
    })),
    pads: Array.from({ length: (1 << tree.depth) - openings.length }, (_, k) => openings.length + k).map((i) => ({
      index: i,
      leaf: h(padLeaf(ek, i)),
    })),
    leafList: h(encodeLeafList(openings)),
  };
}

function entries(): J {
  const { ek, openings } = derivationEvent();
  const s0 = openings[0]!.secret;
  const s2 = openings[2]!.secret;
  const specs = [
    { name: "claim", secret: s0, tag: holderTag(CTX, ek, s0, 0, 0), kind: KIND.CLAIM, flags: 0, owner: K.holderA.addr, ref: ref("entries/claim"), key: K.till },
    { name: "claim-locked", secret: s2, tag: holderTag(CTX, ek, s2, 0, 0), kind: KIND.CLAIM, flags: 1, owner: K.holderA.addr, ref: ref("entries/claim-locked"), key: K.issuer },
    { name: "move", secret: s0, tag: holderTag(CTX, ek, s0, 0, 1), kind: KIND.MOVE, flags: 0, owner: K.holderB.addr, ref: ref("entries/move"), key: K.holderA },
    { name: "move-to-return", secret: s0, tag: holderTag(CTX, ek, s0, 0, 2), kind: KIND.MOVE, flags: 0, owner: RETURN_ADDRESS, ref: ref("entries/return"), key: K.holderB },
    { name: "void", secret: s0, tag: orgTag(CTX, ek, s0, 1), kind: KIND.VOID, flags: 0, owner: new Uint8Array(20), ref: new Uint8Array(32), key: K.delegate },
    { name: "reissue", secret: s0, tag: orgTag(CTX, ek, s0, 2), kind: KIND.REISSUE, flags: 0, owner: K.holderC.addr, ref: ref("entries/reissue"), key: K.delegate },
  ];
  const out = specs.map((sp) => {
    const msg = { eventKey: ek, tag: sp.tag, kind: sp.kind, flags: sp.flags, owner: sp.owner, ref: sp.ref };
    const digest = entryDigest(CTX, msg);
    const sig = signDigest(sp.key.priv, digest);
    const pt = encodePt({ kind: sp.kind, flags: sp.flags, owner: sp.owner, ref: sp.ref, sig });
    const Kb = bodyKey(CTX, sp.secret, sp.tag);
    const iv = bodyIv(Kb, pt);
    const entry = makeEntry(CTX, { ...msg, secret: sp.secret }, sp.key.priv);
    if (!equal(entry.slice(32, 42), iv)) throw new Error("iv mismatch in vector build");
    if (openEntry(CTX, openings[1]!.secret, entry) !== null) throw new Error("opened with the wrong secret");
    return {
      name: sp.name,
      eventKey: h(ek),
      secret: h(sp.secret),
      tag: h(sp.tag),
      kind: sp.kind,
      flags: sp.flags,
      owner: h(sp.owner),
      ref: h(sp.ref),
      signerPrivateKey: h(sp.key.priv),
      signer: h(sp.key.addr),
      structHash: h(entryStructHash(msg)),
      digest: h(digest),
      sig: h(sig),
      pt: h(pt),
      bodyKey: h(Kb),
      iv: h(iv),
      keystream: h(keystream(Kb, iv)),
      entry: h(entry),
      opensWithSlot1Secret: false,
    };
  });
  return { note: NOTE, context: { chainId: TEST_CHAIN_ID.toString(), pool: h(TEST_POOL) }, entries: out };
}

/** Finds an r below n that is not the x-coordinate of any curve point. */
function nonCurveR(): bigint {
  const p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  const pow = (b: bigint, e: bigint) => {
    let r = 1n;
    b %= p;
    while (e > 0n) {
      if (e & 1n) r = (r * b) % p;
      b = (b * b) % p;
      e >>= 1n;
    }
    return r;
  };
  for (let x = 1n; ; x++) {
    const rhs = (x * x * x + 7n) % p;
    if (pow(rhs, (p - 1n) / 2n) !== 1n) return x;
  }
}

function signatures(): J {
  const digest = keccakString("receipt-pool/test-digest/signatures");
  const good = signDigest(K.issuer.priv, digest);
  // A second digest whose signature carries the other parity, so both parity values are covered.
  let digest2 = digest;
  let good2 = good;
  for (let k = 0; ; k++) {
    digest2 = keccakString(`receipt-pool/test-digest/signatures/${k}`);
    good2 = signDigest(K.issuer.priv, digest2);
    if ((good2[32]! & 0x80) !== (good[32]! & 0x80)) break;
  }
  const withR = (sig: Bytes, rv: bigint) => concat(uintBE(rv, 32), sig.slice(32));
  const flipParity = (sig: Bytes) => {
    const x = sig.slice();
    x[32] = x[32]! ^ 0x80;
    return x;
  };
  const cases: { name: string; digest: Bytes; sig: Bytes }[] = [
    { name: "valid", digest, sig: good },
    { name: "valid-other-parity", digest: digest2, sig: good2 },
    { name: "s-half-n", digest, sig: withS(good, SECP256K1_HALF_N) },
    { name: "s-half-n-plus-1", digest, sig: withS(good, SECP256K1_HALF_N + 1n) },
    { name: "s-max-compact", digest, sig: withS(good, (1n << 255n) - 1n) },
    { name: "s-zero", digest, sig: withS(good, 0n) },
    { name: "r-zero", digest, sig: withR(good, 0n) },
    { name: "r-n", digest, sig: withR(good, SECP256K1_N) },
    { name: "r-not-on-curve", digest, sig: withR(good, nonCurveR()) },
    { name: "r-n-plus-1", digest, sig: withR(good, SECP256K1_N + 1n) },
    { name: "parity-flipped", digest, sig: flipParity(good) },
    { name: "wrong-digest", digest: keccakString("receipt-pool/test-digest/other"), sig: good },
  ];
  return {
    note: NOTE,
    rule: "valid only if r in [1, n-1], s in [1, n/2] after masking the parity bit, and the recovered address is non-zero",
    signer: h(K.issuer.addr),
    cases: cases.map((c) => {
      const rec = recoverDigest(c.digest, c.sig);
      return { name: c.name, digest: h(c.digest), sig: h(c.sig), recovered: rec ? h(rec) : null };
    }),
  };
}

function typedData(): J {
  const ek = derivationEvent().ek;
  const promise = { eventKey: ek, slot: 3, epoch: 1, owner: K.holderB.addr, ref: ref("typed/promise"), expiresAt: 1_800_086_400n };
  const pass = { eventKey: ek, slot: 3, owner: K.holderB.addr };
  const live = { eventKey: ek, slot: 3, owner: K.holderB.addr, at: 1_800_000_015n };
  const refuse = { eventKey: ek, slot: 3, epoch: 1 };
  const entryMsg = { eventKey: ek, tag: testBytes32("typed/tag"), kind: KIND.CLAIM, flags: 1, owner: K.holderA.addr, ref: ref("typed/entry") };
  const signer = K.delegate;
  return {
    note: NOTE,
    domain: { name: EIP712_NAME, version: EIP712_VERSION, chainId: TEST_CHAIN_ID.toString(), verifyingContract: h(TEST_POOL) },
    domainSeparator: h(domainSeparator(CTX)),
    signerPrivateKey: h(signer.priv),
    signer: h(signer.addr),
    Entry: {
      message: { ...entryMsg, eventKey: h(ek), tag: h(entryMsg.tag), owner: h(entryMsg.owner), ref: h(entryMsg.ref) },
      structHash: h(entryStructHash(entryMsg)),
      digest: h(entryDigest(CTX, entryMsg)),
      sig: h(signDigest(signer.priv, entryDigest(CTX, entryMsg))),
    },
    Promise: {
      message: { eventKey: h(ek), slot: 3, epoch: 1, owner: h(promise.owner), ref: h(promise.ref), expiresAt: promise.expiresAt.toString() },
      structHash: h(promiseStructHash(promise)),
      digest: h(promiseDigest(CTX, promise)),
      sig: h(signPromise(CTX, signer.priv, promise)),
    },
    DoorPass: {
      message: { eventKey: h(ek), slot: 3, owner: h(pass.owner) },
      structHash: h(doorPassStructHash(pass)),
      digest: h(doorPassDigest(CTX, pass)),
      sig: h(signDoorPass(CTX, signer.priv, pass)),
    },
    DoorPassLive: {
      message: { eventKey: h(ek), slot: 3, owner: h(live.owner), at: live.at.toString() },
      structHash: h(doorPassLiveStructHash(live)),
      digest: h(doorPassLiveDigest(CTX, live)),
      sig: h(signDoorPassLive(CTX, signer.priv, live)),
    },
    Refuse: {
      message: { eventKey: h(ek), slot: 3, epoch: 1 },
      structHash: h(refuseStructHash(refuse)),
      digest: h(refuseDigest(CTX, refuse)),
      sig: h(signRefuse(CTX, signer.priv, refuse)),
    },
    ...paidPostTypedData(ek, signer),
  };
}

function termsToJson(t: TermsV1): J {
  return {
    schema: t.schema,
    classes: t.classes.map((c) => ({ ...c })),
    transferCutoff: t.transferCutoff.toString(),
    tills: t.tills.map((x) => ({ key: h(x.key), notAfter: x.notAfter.toString(), firstSlot: x.firstSlot, slotCount: x.slotCount })),
    delegates: t.delegates.map((d) => ({ key: h(d.key), scopes: d.scopes, notAfter: d.notAfter.toString() })),
    modules: t.modules.map(h),
    orderKey: h(t.orderKey),
    leafListRef: h(t.leafListRef),
    metaRef: h(t.metaRef),
  };
}

function terms(): J {
  const N = 100;
  const minimal: TermsV1 = {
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
  const typical: TermsV1 = {
    ...baseTerms(N),
    leafListRef: testBytes32("terms/leaf-list"),
    metaRef: testBytes32("terms/meta"),
  };
  const full: TermsV1 = {
    ...typical,
    classes: [cls(1, 2, 65535, 0), cls(7, 1, 0, 0), cls(0xffffffff, 0, 0, 0)],
    transferCutoff: (1n << 64n) - 1n,
    tills: [till(K.till, (1n << 64n) - 1n, 0, 60), till(K.till2, 1n, 60, 40)],
    delegates: [delegate(K.delegate, 3, 0n), delegate(K.delegate2, 1, (1n << 64n) - 1n)],
    modules: [testAddress("module-1"), testAddress("module-2")],
    orderKey: concat(testBytes32("terms/order-key/a"), new Uint8Array([0xab])),
  };
  const valid: { name: string; t: TermsV1 }[] = [
    { name: "minimal", t: minimal },
    { name: "typical", t: typical },
    { name: "full", t: full },
    { name: "pay-mode-1-is-valid", t: { ...typical, classes: [cls(1, 2, 3, 1)] } },
  ];
  const invalid: { name: string; t: TermsV1 }[] = [
    { name: "class-ids-equal", t: { ...typical, classes: [cls(1, 2, 3), cls(1, 2, 3)] } },
    { name: "class-ids-descending", t: { ...typical, classes: [cls(2, 2, 3), cls(1, 2, 3)] } },
    { name: "move-mode-3", t: { ...typical, classes: [cls(1, 3, 3)] } },
    { name: "till-slot-count-0", t: { ...typical, tills: [till(K.till, 1n, 0, 0)] } },
    { name: "till-past-n", t: { ...typical, tills: [till(K.till, 1n, 50, 51)] } },
    { name: "till-wraps", t: { ...typical, tills: [till(K.till, 1n, 0xffffffff, 2)] } },
    { name: "delegate-scope-bit-2", t: { ...typical, delegates: [delegate(K.delegate, 4, 1n)] } },
  ];
  const typicalBytes = encodeTerms(typical);
  const mutate = (f: (b: Uint8Array) => Uint8Array) => f(typicalBytes.slice());
  const fullBytes = encodeTerms(full);
  const raw: { name: string; bytes: Uint8Array }[] = [
    { name: "empty", bytes: new Uint8Array(0) },
    { name: "short-10", bytes: new Uint8Array(10).fill(1) },
    { name: "63-bytes", bytes: typicalBytes.slice(0, 63) },
    { name: "63-bytes-0x20-then-ones", bytes: concat(typicalBytes.slice(0, 32), new Uint8Array(31).fill(1)) },
    { name: "64-bytes-0x20-then-1", bytes: typicalBytes.slice(0, 64) },
    { name: "first-word-0x40", bytes: mutate((b) => ((b[31] = 0x40), b)) },
    { name: "schema-2", bytes: encodeTerms({ ...typical, schema: 2 }) },
    { name: "schema-huge", bytes: mutate((b) => ((b[32] = 0x80), b)) },
    { name: "trailing-word", bytes: concat(typicalBytes, new Uint8Array(32)) },
    { name: "trailing-byte", bytes: concat(typicalBytes, new Uint8Array(1)) },
    { name: "truncated-word", bytes: typicalBytes.slice(0, typicalBytes.length - 32) },
    { name: "class-id-high-bits", bytes: mutate((b) => ((b[32 + 288 + 32 + 27] = 1), b)) },
    { name: "till-key-high-bytes", bytes: patchTillKey(typicalBytes) },
    { name: "classes-offset-moved", bytes: patchOffset(typicalBytes) },
    { name: "order-key-dirty-padding", bytes: patchLast(fullBytes) },
    { name: "array-length-huge", bytes: mutate((b) => ((b[32 + 288] = 0xff), b)) },
    { name: "shared-empty-tail", bytes: sharedEmptyTail(encodeTerms(minimal)) },
  ];
  const verdict = (bytes: Uint8Array) => {
    const v = checkTerms(bytes, N);
    return { schema: v.schema.toString(), valid: v.valid };
  };
  return {
    note: NOTE,
    N,
    encodings: [...valid, ...invalid].map((c) => ({
      name: c.name,
      terms: termsToJson(c.t),
      bytes: h(encodeTerms(c.t)),
      ...verdict(encodeTerms(c.t)),
    })),
    raw: raw.map((c) => ({ name: c.name, bytes: h(c.bytes), ...verdict(c.bytes) })),
  };
}

function patchTillKey(b: Uint8Array): Uint8Array {
  // The till array's first element starts after the classes tail: find it through the head offset.
  const x = b.slice();
  const tillsOffset = Number(BigInt(h(x.slice(32 + 96, 32 + 128))));
  x[32 + tillsOffset + 32 + 0] = 1; // first byte of the first till's key word
  return x;
}

function sharedEmptyTail(b: Uint8Array): Uint8Array {
  // tills' offset copied from classes': both point at one zero length word. A lenient decoder reads two empty
  // arrays; the bytes are not the canonical encoding (each dynamic field has its own tail).
  const x = b.slice();
  x.set(x.slice(32 + 32, 32 + 64), 32 + 96);
  return x;
}

function patchOffset(b: Uint8Array): Uint8Array {
  // Point classes at the same place via a gap: offset + 32 with a zero word inserted is not canonical.
  const x = b.slice();
  x[32 + 32 + 31] = (x[32 + 32 + 31]! + 32) & 0xff;
  return x;
}

function patchLast(b: Uint8Array): Uint8Array {
  const x = b.slice();
  x[x.length - 1] = 0x01;
  return x;
}

function batch(): J {
  const ents = Array.from({ length: BATCH_ENTRIES }, (_, k) => fillerFor(`batch-vector/${k}`));
  const payload = buildBatch(ents);
  return {
    note: NOTE,
    payload: h(payload),
    span: h(spanLE(BATCH_SIZE)),
    bmtRoot: h(bmtRoot(payload)),
    root: h(batchRoot(payload)),
    proofs: [0, 7, 24].map((offset) => {
      const seg = entryTagSegmentIndex(offset);
      return { offset, segmentIndex: seg, segment: h(payload.slice(seg * 32, seg * 32 + 32)), path: segmentProof(payload, seg).map(h) };
    }),
    entryProof: {
      note: "a ticket entry is proved by its five segments; the tag segment alone proves only the tag",
      offset: 7,
      entry: h(entryAt(payload, 7)),
      paths: entryProof(payload, 7).map((p) => p.map(h)),
    },
    zeroBatchRoot: h(batchRoot(new Uint8Array(BATCH_SIZE))),
  };
}

function acc(): J {
  const recs = [0, 1, 2, 3].map((k) => ({
    root: testBytes32(`acc/root/${k}`),
    poster: testAddress(`acc/poster/${k % 2}`),
    time: 1_800_000_000n + BigInt(k) * 600n,
    blockNumber: 1_000n + BigInt(k) * 300n,
  }));
  const chain = accChain(recs);
  return {
    note: NOTE,
    start: h(new Uint8Array(32)),
    batches: recs.map((r, k) => ({
      root: h(r.root),
      poster: h(r.poster),
      time: r.time.toString(),
      blockNumber: r.blockNumber.toString(),
      acc: h(chain[k]!),
    })),
  };
}

function qr(): J {
  const ek = derivationEvent().ek;
  const owner = K.holderA;
  const slot = 3;
  const at = 1_800_000_015n;
  const doorPassSig = signDoorPass(CTX, owner.priv, { eventKey: ek, slot, owner: owner.addr });
  const liveSig = signDoorPassLive(CTX, owner.priv, { eventKey: ek, slot, owner: owner.addr, at });
  const p = { epoch: 0, ref: ref("qr/promise"), expiresAt: 1_800_086_400n };
  const promiseSig = signPromise(CTX, K.till.priv, { eventKey: ek, slot, owner: owner.addr, ...p });
  const promise = { ...p, sig: promiseSig };
  const base = { eventKey: ek, slot, owner: owner.addr };
  const plain = encodeTicketQr({ ...base, doorPassSig });
  const full = encodeTicketQr({ ...base, doorPassSig, promise });
  const live = encodeTicketQr({ ...base, doorPassSig: liveSig, liveAt: at });
  const liveFull = encodeTicketQr({ ...base, doorPassSig: liveSig, promise, liveAt: at });
  const lengths = [plain, full, live, liveFull].map((x) => x.length).join(",");
  if (lengths !== "94,202,102,210") throw new Error(`QR lengths ${lengths}`);
  const set = (b: Uint8Array, at: number, v: number) => {
    const x = b.slice();
    x[at] = v;
    return x;
  };
  const invalid = [
    { name: "empty", bytes: new Uint8Array(0) },
    { name: "1-byte", bytes: plain.slice(0, 1) },
    { name: "93-bytes", bytes: plain.slice(0, 93) },
    { name: "95-bytes", bytes: concat(plain, new Uint8Array(1)) },
    { name: "101-bytes", bytes: live.slice(0, 101) },
    { name: "103-bytes", bytes: concat(live, new Uint8Array(1)) },
    { name: "201-bytes", bytes: full.slice(0, 201) },
    { name: "209-bytes", bytes: liveFull.slice(0, 209) },
    { name: "211-bytes", bytes: concat(liveFull, new Uint8Array(1)) },
    { name: "version-2", bytes: set(plain, 0, 2) },
    { name: "version-0", bytes: set(plain, 0, 0) },
    { name: "parts-bit-2", bytes: set(plain, 1, 4) },
    { name: "parts-bit-7", bytes: set(plain, 1, 0x80) },
    { name: "promise-bit-on-94", bytes: set(plain, 1, 1) },
    { name: "promise-bit-off-202", bytes: set(full, 1, 0) },
    { name: "live-bit-on-94", bytes: set(plain, 1, 2) },
    { name: "live-bit-off-102", bytes: set(live, 1, 0) },
    { name: "live-bit-on-202", bytes: set(full, 1, 3) },
    { name: "live-bit-off-210", bytes: set(liveFull, 1, 1) },
  ];
  const fields = (sig: Uint8Array, withPromise: boolean, liveAt: bigint | null) => ({
    eventKeyPrefix: h(ek.slice(0, 4)),
    slot,
    owner: h(owner.addr),
    doorPassSig: h(sig),
    promise: withPromise ? { epoch: p.epoch, ref: h(p.ref), expiresAt: p.expiresAt.toString(), sig: h(promiseSig) } : null,
    liveAt: liveAt === null ? null : liveAt.toString(),
  });
  // RFC 9285's own examples, checked by hand here, then the four payloads as QR text.
  const rfc = [
    { bytes: utf8("AB"), text: "BB8" },
    { bytes: utf8("Hello!!"), text: "%69 VD92EX0" },
    { bytes: utf8("base-45"), text: "UJCLQE7W581" },
    { bytes: utf8("ietf!"), text: "QED8WEX0" },
  ];
  for (const r of rfc) {
    if (base45Encode(r.bytes) !== r.text) throw new Error(`base45 of ${r.text}`);
    const back = base45Decode(r.text);
    if (!back || !equal(back, r.bytes)) throw new Error(`base45 decode of ${r.text}`);
  }
  // 65536 in a triple; 1610 in a final pair; a lowercase letter; a length of 1 mod 3.
  const badText = ["GGW", "ZZ", "bb8", "BB8A"];
  for (const t of badText) if (base45Decode(t) !== null) throw new Error(`base45 decoded ${t}`);
  const valid = [
    { name: "without-promise", bytes: plain, fields: fields(doorPassSig, false, null), promiseSigner: null },
    { name: "with-promise", bytes: full, fields: fields(doorPassSig, true, null), promiseSigner: K.till.addr },
    { name: "live", bytes: live, fields: fields(liveSig, false, at), promiseSigner: null },
    { name: "live-with-promise", bytes: liveFull, fields: fields(liveSig, true, at), promiseSigner: K.till.addr },
  ];
  return {
    note: NOTE,
    carrier: "base45 text (RFC 9285) in QR alphanumeric mode",
    valid: valid.map((c) => ({
      name: c.name,
      bytes: h(c.bytes),
      text: ticketQrText(c.bytes),
      fields: c.fields,
      doorPassSigner: h(owner.addr),
      ...(c.promiseSigner ? { promiseSigner: h(c.promiseSigner) } : {}),
    })),
    invalid: invalid.map((c) => {
      const d = decodeTicketQr(c.bytes);
      if (d.ok) throw new Error(`QR case ${c.name} decoded`);
      return { name: c.name, bytes: h(c.bytes) };
    }),
    base45: {
      valid: rfc.map((r) => ({ bytes: h(r.bytes), text: r.text })),
      invalidText: badText,
    },
  };
}

function records(): J {
  const recs = Array.from({ length: 66 }, (_, k) => ({
    root: testBytes32(`records/root/${k}`),
    poster: testAddress(`records/poster/${k % 4}`),
    time: 1_800_000_000n + BigInt(k) * 600n,
    blockNumber: 2_000_000n + BigInt(k) * 300n,
  }));
  const chain = accChain(recs);
  const full = encodeRecordPage(recs.slice(0, 64));
  if (full.length !== CHUNK_SIZE) throw new Error("a full page is one chunk");
  let partialRefused = false;
  try {
    encodeRecordPage(recs.slice(64));
  } catch {
    partialRefused = true;
  }
  if (!partialRefused) throw new Error("a partial page must be refused");
  const back = decodeRecords(full);
  if (!back || back.length !== 64 || !equal(back[5]!.root, recs[5]!.root)) throw new Error("page round trip");
  const head = { count: 66, acc: chain[65]! };
  if (!verifyRecordsFrom({ count: 0, acc: new Uint8Array(32) }, recs, head)) throw new Error("records from 0");
  if (!verifyRecordsFrom({ count: 64, acc: chain[63]! }, recs.slice(64), head)) throw new Error("records from 64");
  if (verifyRecordsFrom({ count: 64, acc: chain[62]! }, recs.slice(64), head)) throw new Error("wrong start acc passed");
  return {
    note: NOTE,
    layout:
      "root (32) || poster (20) || time (uint48 BE) || blockNumber (uint48 BE); page k = exactly batches 64k..64k+63; the tail is read from records(from, n)",
    records: recs.map((r, k) => ({
      root: h(r.root),
      poster: h(r.poster),
      time: r.time.toString(),
      blockNumber: r.blockNumber.toString(),
      acc: h(chain[k]!),
    })),
    pages: [{ index: 0, bytes: h(full), address: h(recordPageAddress(full)) }],
  };
}

function expectState(name: string, r: ReadResult, slot: number, e: Exp) {
  const s = r.slots.find((x) => x.index === slot);
  if (!s) throw new Error(`${name}: slot ${slot} missing from the result`);
  const fail = (what: string) => {
    throw new Error(`${name}: slot ${slot}: ${what}; got ${JSON.stringify(readResultToJson(r))}`);
  };
  if ("unsupported" in e) {
    if (s.view.kind !== "unsupported" || s.view.from !== e.unsupported) fail(`expected unsupported from ${e.unsupported}`);
    return;
  }
  if ("unverified" in e) {
    if (s.view.kind !== "unverified" || s.view.from !== e.unverified) fail(`expected unverified from ${e.unverified}`);
    return;
  }
  if (s.view.kind !== "state") return fail(`expected state ${e.status}`);
  const st = s.view.state;
  const owner =
    e.owner !== undefined ? who(e.owner) : e.status === "returned" ? RETURN_ADDRESS : new Uint8Array(20);
  if (st.status !== e.status) fail(`status ${st.status} != ${e.status}`);
  if (!equal(st.owner, owner)) fail(`owner ${h(st.owner)} != ${h(owner)}`);
  if (st.n !== (e.n ?? 0)) fail(`n ${st.n} != ${e.n ?? 0}`);
  if (st.v !== (e.v ?? 0)) fail(`v ${st.v} != ${e.v ?? 0}`);
  if (st.flags !== (e.flags ?? 0)) fail(`flags ${st.flags} != ${e.flags ?? 0}`);
  if (e.group !== undefined && s.group !== e.group) fail(`group ${s.group} != ${e.group}`);
}

function reader(): J {
  const names = new Set<string>();
  const out = readerCases.map((c) => {
    if (names.has(c.name)) throw new Error(`duplicate case ${c.name}`);
    names.add(c.name);
    const { sc, expect, applied, slots } = c.run();
    const input = sc.input(slots);
    const result = readEvent(input);
    const indexes = slots ?? sc.openings.map((o) => o.index);
    for (const i of indexes) expectState(c.name, result, i, expect[i] ?? { status: "unclaimed" });
    if (applied !== undefined && result.applied.length !== applied) {
      throw new Error(`${c.name}: applied ${result.applied.length} != ${applied}`);
    }
    return { name: c.name, about: c.about, input: readInputToJson(input), output: readResultToJson(result) };
  });
  return { note: NOTE, cases: out };
}

function door(): J {
  const out = doorCases.map((c) => {
    const o = c.run();
    const sc = o.sc;
    const pins = o.pins ?? pinsOf(sc);
    const input = sc.input();
    const syncTime = o.syncTime ?? sc.time;
    const deviceTimeAtSync = o.deviceTimeAtSync ?? syncTime + 60n;
    const deviceTime = o.deviceTime ?? deviceTimeAtSync;
    const sync = {
      event: input.event,
      count: input.count,
      batches: input.batches,
      syncTime,
      deviceTimeAtSync,
      latestBlockTime: o.latestBlockTime === undefined ? deviceTimeAtSync - 2n : o.latestBlockTime,
    };
    const view = buildDoorView(pins, sync, input.slots);
    const refusals = o.refusals ?? [];
    const admitted = o.admitted ?? [];
    const policy = o.policy ?? DEFAULT_DOOR_POLICY;
    const v = checkTicket(view, o.qr, { deviceTime, refusals, admitted: new Set(admitted), policy });
    const want = {
      listNotFinal: o.expect.listNotFinal ?? true,
      syncStale: o.expect.syncStale ?? false,
      clockWarning: o.expect.clockWarning === undefined ? false : o.expect.clockWarning,
      eventChanged: o.expect.eventChanged ?? false,
      liveSkew: o.expect.liveSkew ?? null,
      syncAge: o.expect.syncAge ?? deviceTime - deviceTimeAtSync,
    };
    if (
      v.result !== o.expect.result ||
      v.reason !== o.expect.reason ||
      v.listNotFinal !== want.listNotFinal ||
      v.syncStale !== want.syncStale ||
      v.clockWarning !== want.clockWarning ||
      v.eventChanged !== want.eventChanged ||
      v.liveSkew !== want.liveSkew ||
      v.syncAge !== want.syncAge
    ) {
      throw new Error(`${c.name}: got ${JSON.stringify(verdictToJson(v))}, want ${JSON.stringify({ ...o.expect, ...want }, (_, x) => (typeof x === "bigint" ? x.toString() : x))}`);
    }
    return {
      name: c.name,
      about: c.about,
      pins: pinsToJson(pins),
      policy: policyToJson(policy),
      sync: syncToJson(sync),
      slots: openingsToJson(input.slots),
      refusals: refusalsToJson(refusals),
      admitted,
      deviceTime: deviceTime.toString(),
      qr: h(o.qr),
      verdict: verdictToJson(v),
    };
  });
  return { note: NOTE, cases: out };
}

function stamps(): J {
  const items = [0, 1, 2].map((k) => testBytes32(`stamp/item/${k}`));
  const list = stampListPayload(items);
  const listRoot = chunkAddress(list);
  const entry = stampEntry(CTX, listRoot);
  const ents = Array.from({ length: BATCH_ENTRIES }, (_, k) => (k === STAMP_OFFSET ? entry : fillerFor(`stamp-batch/${k}`)));
  const payload = buildBatch(ents);
  return {
    note: NOTE,
    items: items.map(h),
    listPayload: h(list),
    listRoot: h(listRoot),
    stampTag: h(stampTag(CTX, listRoot)),
    stampKey: h(stampKey(CTX, listRoot)),
    entry: h(entry),
    proof: {
      item: 1,
      itemInList: { span: list.length, segmentIndex: 1, path: segmentProof(list, 1).map(h) },
      batchPayload: h(payload),
      batchRoot: h(batchRoot(payload)),
      entryInBatch: { span: BATCH_SIZE, segmentIndex: entryTagSegmentIndex(STAMP_OFFSET), path: segmentProof(payload, 0).map(h) },
    },
  };
}

const FILES: Record<string, () => J> = {
  "stamps.json": stamps,
  "constants.json": constants,
  "derivations.json": derivations,
  "entries.json": entries,
  "signatures.json": signatures,
  "typed-data.json": typedData,
  "terms.json": terms,
  "batch.json": batch,
  "acc.json": acc,
  "qr.json": qr,
  "records.json": records,
  "reader.json": reader,
  "door.json": door,
  "claims.json": claims,
};

function main() {
  const check = process.argv.includes("--check");
  mkdirSync(ROOT, { recursive: true });
  let bad = 0;
  for (const [file, gen] of Object.entries(FILES)) {
    const text = stringify(gen());
    const path = join(ROOT, file);
    if (check) {
      let onDisk = "";
      try {
        onDisk = readFileSync(path, "utf8");
      } catch {
        onDisk = "";
      }
      if (onDisk !== text) {
        console.error(`DIFFERS: vectors/${file}`);
        bad++;
      }
    } else {
      writeFileSync(path, text);
      console.log(`wrote vectors/${file} (${text.length} bytes)`);
    }
  }
  if (check) {
    if (bad) {
      console.error(`${bad} vector file(s) differ from the generator`);
      process.exit(1);
    }
    console.log("all vector files match the generator");
  }
}

main();
