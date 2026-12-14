// Vectors for the first claim (vectors/claims.json) and the Paid and Post entries of vectors/typed-data.json.
// Every value in a case is computed here a second time from the primitives (H, the domains, X25519) and checked
// against what the library's own functions return, so the file holds the formulas written out twice.
// Deterministic: each buyer key is drawn by hiddenKeyPair from keccak256 over a public label and a counter.

import { ED25519_TORSION_SUBGROUP, x25519 } from "@noble/curves/ed25519.js";
import {
  DOM,
  ENTRY_SIZE,
  H,
  HC_MAC_SIZE,
  HC_PT_SIZE,
  KIND,
  addr,
  b32,
  claimKeyOf,
  concat,
  domainSeparator,
  equal,
  hiddenKeyPair,
  keccak256,
  keccakString,
  paidDigest,
  paidStructHash,
  postDigest,
  postStructHash,
  revealPublic,
  sealClaim,
  sharedSecret,
  signPaid,
  signPost,
  toHex,
  tryOpenClaim,
  u256,
  u32,
  uToRepresentative,
  uintBE,
  xor,
  type Bytes,
  type FoundClaim,
  type PaidMessage,
  type PostMessage,
  type StreamContext,
} from "../../src/index.ts";
import { bigToLe, dirtyPublicU } from "../../src/elligator.ts";
import { CTX, K, TEST_CHAIN_ID, TEST_POOL, fillerFor, ref, testAddress, testBytes32, testKey, type TestKey } from "./fixtures.ts";
import type { J } from "./json.ts";

const h = toHex;

const NOTE =
  "Receipt Pool first-claim test vectors. Every key here is a TEST key derived from a public label; never use one for anything real.";

export const RANDOM_RULE =
  'Call j (counting from 0) of the random function returns the first n bytes of keccak256(utf8(label + "/" + j)). ' +
  "hiddenKeyPair asks for 32 bytes (the secret x), then 1 byte (the tweak), and asks again for both when the point " +
  "has no representative; tries counts the draws of x.";

const TWEAK_RULE =
  "tweak bits 0-2 pick the small-order point T added to clamp(x)*G (smallOrderPoint: its ed25519 encoding); bit 3 is " +
  "signHigh: the representative r is the root in [0, (p-1)/2] of r^2 = -(u+A)/(2u) when set, -u/(2(u+A)) when not; " +
  "bits 6-7 are the tag's two top bits (topBits)";

/** The vectors' random function: keccak256 over a label and a call counter. */
export function labelRandom(label: string): { random: (n: number) => Bytes; calls: () => number; lastByte: () => number } {
  let j = 0;
  let last = -1;
  const random = (n: number): Bytes => {
    if (n < 1 || n > 32) throw new Error("the vectors' random function gives 1 to 32 bytes a call");
    const out = keccakString(`${label}/${j++}`).slice(0, n);
    if (n === 1) last = out[0]!;
    return out;
  };
  return { random, calls: () => j, lastByte: () => last };
}

// ---- The formulas, written out a second time. ----

const hcKey = (ctx: StreamContext, ek: Bytes, S: Bytes, tag: Bytes) =>
  H(DOM.hcKey, u256(ctx.chainId), addr(ctx.pool), b32(ek), b32(S), b32(tag));

function hcKeystream(Kc: Bytes): Bytes {
  const blocks = [0, 1, 2, 3].map((j) => H(DOM.hcKs, b32(Kc), u256(j)));
  return concat(...blocks).slice(0, HC_PT_SIZE);
}

const hcMac = (Kc: Bytes, ct: Bytes) => H(DOM.hcMac, b32(Kc), keccak256(ct)).slice(0, HC_MAC_SIZE);

const hcSecret = (ctx: StreamContext, ek: Bytes, S: Bytes, tag: Bytes, slot: number) =>
  H(DOM.hcSecret, u256(ctx.chainId), addr(ctx.pool), b32(ek), b32(S), b32(tag), u32(slot));

function hcPt(slot: number, kind: number, flags: number, owner: Bytes, refBytes: Bytes, sig: Bytes): Bytes {
  return concat(uintBE(slot, 4), new Uint8Array([kind, flags]), owner, refBytes, sig);
}

function sealRaw(ctx: StreamContext, ek: Bytes, S: Bytes, tag: Bytes, pt: Bytes) {
  const Kc = hcKey(ctx, ek, S, tag);
  const ks = hcKeystream(Kc);
  const ct = xor(pt, ks);
  const mac = hcMac(Kc, ct);
  return { K: Kc, ks, ct, mac, entry: concat(tag, mac, ct) };
}

// ---- Fixtures. ----

const WITNESS = testKey("witness");
const EVENT = { eventKey: testBytes32("claims/event-key"), kE: testBytes32("claims/kE") };
const OTHER_EVENT = { eventKey: testBytes32("claims/other-event-key"), kE: testBytes32("claims/other-kE") };
const OTHER_CHAIN: StreamContext = { chainId: TEST_CHAIN_ID + 1n, pool: TEST_POOL };
const OTHER_POOL: StreamContext = { chainId: TEST_CHAIN_ID, pool: testAddress("other-stream") };

function foundToJson(f: FoundClaim | null): J {
  if (f === null) return null;
  return {
    slot: f.slot,
    flags: f.flags,
    owner: h(f.owner),
    ref: h(f.ref),
    tag: h(f.tag),
    signer: f.signer === null ? null : h(f.signer),
    ticketSecret: h(f.ticketSecret),
  };
}

function sameFound(a: FoundClaim | null, b: FoundClaim | null): boolean {
  return JSON.stringify(foundToJson(a)) === JSON.stringify(foundToJson(b));
}

function readerInputs(ctx: StreamContext, ev: { eventKey: Bytes; kE: Bytes }): Record<string, J> {
  const ck = claimKeyOf(ev.eventKey, ev.kE);
  return {
    chainId: ctx.chainId.toString(),
    pool: h(ctx.pool),
    eventKey: h(ev.eventKey),
    kE: h(ev.kE),
    claimSecret: h(ck.secret),
    claimPublic: h(ck.public),
  };
}

interface Drawn {
  label: string;
  tries: number;
  secret: Bytes;
  tag: Bytes;
  tweak: number;
}

/** A buyer key drawn by hiddenKeyPair from a label, with the tweak it used read back from the random function. */
function draw(label: string): Drawn {
  const r = labelRandom(label);
  const k = hiddenKeyPair(r.random);
  const tweak = r.lastByte();
  // The tag again, from x and the tweak: clamp(x)*G + T, its representative, then the top bits.
  const rep = uToRepresentative(dirtyPublicU(k.secret, tweak & 7), (tweak & 8) !== 0);
  if (rep === null) throw new Error(`${label}: hiddenKeyPair returned a key with no representative`);
  const tag = bigToLe(rep);
  tag[31] = tag[31]! | (tweak & 0xc0);
  if (!equal(tag, k.hidden)) throw new Error(`${label}: tag does not follow from x and the tweak`);
  return { label, tries: r.calls() / 2, secret: k.secret, tag: k.hidden, tweak };
}

interface Built {
  name: string;
  ctx: StreamContext;
  ev: { eventKey: Bytes; kE: Bytes };
  drawn: Drawn;
  S: Bytes;
  paid: PaidMessage;
  sig: Bytes;
  pt: Bytes;
  sealed: ReturnType<typeof sealRaw>;
  ticketSecret: Bytes;
}

/** A first claim sealed to `sealTo`'s claim key, under `ctx` and `ev.eventKey`, signed by `signer`. */
function build(
  name: string,
  p: { ctx?: StreamContext; ev?: typeof EVENT; sealTo?: typeof EVENT; slot: number; flags: number; owner: Bytes; ref: Bytes; signer?: TestKey },
): Built {
  const ctx = p.ctx ?? CTX;
  const ev = p.ev ?? EVENT;
  const claimKey = claimKeyOf((p.sealTo ?? ev).eventKey, (p.sealTo ?? ev).kE);
  const drawn = draw(`receipt-pool/test-random/claims/${name}`);
  const S = sharedSecret(drawn.secret, claimKey.public);
  if (!S) throw new Error(`${name}: no shared secret`);
  const paid: PaidMessage = { eventKey: ev.eventKey, slot: p.slot, tag: drawn.tag, flags: p.flags, owner: p.owner, ref: p.ref };
  const sig = signPaid(ctx, (p.signer ?? WITNESS).priv, paid);
  const pt = hcPt(p.slot, KIND.CLAIM, p.flags, p.owner, p.ref, sig);
  const sealed = sealRaw(ctx, ev.eventKey, S, drawn.tag, pt);
  const ticketSecret = hcSecret(ctx, ev.eventKey, S, drawn.tag, p.slot);
  const lib = sealClaim(ctx, claimKey.public, drawn.secret, paid, sig);
  if (!equal(lib.entry, sealed.entry)) throw new Error(`${name}: sealClaim differs from the formula`);
  if (!equal(lib.ticketSecret, ticketSecret)) throw new Error(`${name}: ticket secret differs from the formula`);
  return { name, ctx, ev, drawn, S, paid, sig, pt, sealed, ticketSecret };
}

const POSITIVE: { name: string; slot: number; flags: number; owner: Bytes; parity: 0 | 1 }[] = [
  { name: "slot-0", slot: 0, flags: 0, owner: K.holderA.addr, parity: 0 },
  { name: "slot-max", slot: 0xffffffff, flags: 0, owner: K.holderB.addr, parity: 1 },
  { name: "locked", slot: 7, flags: 1, owner: K.holderA.addr, parity: 1 },
  { name: "locked-other-parity", slot: 9, flags: 1, owner: K.holderC.addr, parity: 0 },
  { name: "slot-1-locked", slot: 1, flags: 1, owner: K.holderB.addr, parity: 0 },
  { name: "slot-256", slot: 256, flags: 0, owner: K.holderB.addr, parity: 0 },
  { name: "slot-high-bit-locked", slot: 0x80000000, flags: 1, owner: K.holderC.addr, parity: 1 },
  { name: "slot-1000", slot: 1000, flags: 0, owner: K.holderA.addr, parity: 1 },
  { name: "slot-65535", slot: 65535, flags: 0, owner: K.holderC.addr, parity: 0 },
];

/** Picks the ref (by a counter in its label) that makes the witness's signature carry the wanted parity. */
function buildWithParity(spec: (typeof POSITIVE)[number]): Built {
  for (let k = 0; k < 64; k++) {
    const b = build(spec.name, { slot: spec.slot, flags: spec.flags, owner: spec.owner, ref: ref(`claims/${spec.name}/${k}`) });
    if ((b.sig[32]! >> 7) === spec.parity) return b;
  }
  throw new Error(`${spec.name}: no ref gave parity ${spec.parity}`);
}

function positiveToJson(b: Built): J {
  const tweak = b.drawn.tweak;
  const claimKey = claimKeyOf(b.ev.eventKey, b.ev.kE);
  if (!equal(claimKey.secret, H(DOM.claimKey, b32(b.ev.eventKey), b32(b.ev.kE)))) throw new Error("claim key formula");
  const revealed = revealPublic(b.drawn.tag);
  const S2 = sharedSecret(claimKey.secret, revealed);
  if (!S2 || !equal(S2, b.S)) throw new Error(`${b.name}: the reader's S differs from the buyer's`);
  const opened = tryOpenClaim(b.ctx, b.ev.eventKey, claimKey.secret, b.sealed.entry);
  const want: FoundClaim = {
    slot: b.paid.slot,
    flags: b.paid.flags,
    owner: b.paid.owner,
    ref: b.paid.ref,
    tag: b.drawn.tag,
    signer: WITNESS.addr,
    ticketSecret: b.ticketSecret,
  };
  if (!sameFound(opened, want)) throw new Error(`${b.name}: tryOpenClaim gave ${JSON.stringify(foundToJson(opened))}`);
  return {
    name: b.name,
    ...readerInputs(b.ctx, b.ev),
    random: { label: b.drawn.label, tries: b.drawn.tries },
    buyer: {
      secret: h(b.drawn.secret),
      publicKey: h(x25519.getPublicKey(b.drawn.secret)),
      tweak,
      smallOrderPoint: "0x" + ED25519_TORSION_SUBGROUP[tweak & 7]!,
      signHigh: (tweak & 8) !== 0,
      topBits: tweak & 0xc0,
      tag: h(b.drawn.tag),
      revealed: h(revealed),
    },
    S: h(b.S),
    K: h(b.sealed.K),
    keystream: h(b.sealed.ks),
    paid: {
      message: {
        eventKey: h(b.paid.eventKey),
        slot: b.paid.slot,
        tag: h(b.paid.tag),
        flags: b.paid.flags,
        owner: h(b.paid.owner),
        ref: h(b.paid.ref),
      },
      structHash: h(paidStructHash(b.paid)),
      digest: h(paidDigest(b.ctx, b.paid)),
      signerPrivateKey: h(WITNESS.priv),
      signer: h(WITNESS.addr),
      sig: h(b.sig),
    },
    pt: h(b.pt),
    ct: h(b.sealed.ct),
    mac: h(b.sealed.mac),
    entry: h(b.sealed.entry),
    ticketSecret: h(b.ticketSecret),
    expected: foundToJson(want),
  };
}

type Expect = "null" | "otherSigner" | "noSigner";

function negative(name: string, about: string, ctx: StreamContext, entry: Bytes, expect: Expect, extra: Record<string, J> = {}): J {
  if (entry.length !== ENTRY_SIZE) throw new Error(`${name}: entry is ${entry.length} bytes`);
  const claimKey = claimKeyOf(EVENT.eventKey, EVENT.kE);
  const got = tryOpenClaim(ctx, EVENT.eventKey, claimKey.secret, entry);
  const ok =
    expect === "null"
      ? got === null
      : expect === "noSigner"
        ? got !== null && got.signer === null
        : got !== null && got.signer !== null && !equal(got.signer, WITNESS.addr);
  if (!ok) throw new Error(`${name}: expected ${expect}, got ${JSON.stringify(foundToJson(got))}`);
  return { name, about, ...readerInputs(ctx, EVENT), entry: h(entry), ...extra, expected: foundToJson(got) };
}

function flip(b: Bytes, at: number, bit = 0x01): Bytes {
  const x = b.slice();
  x[at] = x[at]! ^ bit;
  return x;
}

function negatives(base: Built): J[] {
  const claimKey = claimKeyOf(EVENT.eventKey, EVENT.kE);
  const body = base.sealed.entry.slice(32);
  const S = base.S;
  const withKind = (kind: number) =>
    sealRaw(CTX, EVENT.eventKey, S, base.drawn.tag, hcPt(base.paid.slot, kind, base.paid.flags, base.paid.owner, base.paid.ref, base.sig))
      .entry;
  const p = { slot: 21, flags: 0, owner: K.holderA.addr };
  const otherKey = build("other-event-claim-key", { ...p, sealTo: OTHER_EVENT, ref: ref("claims/other-event-claim-key") });
  const otherEventKey = build("other-event-key", { ...p, ev: { eventKey: OTHER_EVENT.eventKey, kE: EVENT.kE }, sealTo: EVENT, ref: ref("claims/other-event-key") });
  const otherChain = build("other-chain", { ...p, ctx: OTHER_CHAIN, ref: ref("claims/other-chain") });
  const otherPool = build("other-pool", { ...p, ctx: OTHER_POOL, ref: ref("claims/other-pool") });

  // Tags that reveal a point of small order: u = 0 (the zero representative) and u = 1 (order 4). The points of
  // order 8 have no representative, so no tag reveals them.
  const u1Low = uToRepresentative(1n, false);
  const u1High = uToRepresentative(1n, true);
  if (u1Low === null || u1High === null) throw new Error("u = 1 has representatives");
  const zeroTop = new Uint8Array(32);
  zeroTop[31] = 0xc0;
  const u1HighTop = bigToLe(u1High);
  u1HighTop[31] = u1HighTop[31]! | 0x40;
  const smallOrder: { name: string; tag: Bytes; u: bigint }[] = [
    { name: "small-order-u0", tag: new Uint8Array(32), u: 0n },
    { name: "small-order-u0-top-bits", tag: zeroTop, u: 0n },
    { name: "small-order-u1-low", tag: bigToLe(u1Low), u: 1n },
    { name: "small-order-u1-high-top-bit", tag: u1HighTop, u: 1n },
  ];
  const smallCases = smallOrder.map((c) => {
    const revealed = revealPublic(c.tag);
    if (!equal(revealed, bigToLe(c.u))) throw new Error(`${c.name}: reveals another point`);
    if (sharedSecret(claimKey.secret, revealed) !== null) throw new Error(`${c.name}: gave a shared secret`);
    return negative(
      c.name,
      `the tag reveals u = ${c.u}, a point of small order: S is all zero, so this is not a claim`,
      CTX,
      concat(c.tag, body),
      "null",
      { revealed: h(revealed), S: h(new Uint8Array(32)) },
    );
  });

  // Signed for one slot, sealed under another: it opens, and the signature recovers some other address.
  const moved = build("slot-changed-after-signing", { slot: 140, flags: 0, owner: K.holderB.addr, ref: ref("claims/moved") });
  const movedPt = hcPt(141, KIND.CLAIM, 0, moved.paid.owner, moved.paid.ref, moved.sig);
  const movedEntry = sealRaw(CTX, EVENT.eventKey, moved.S, moved.drawn.tag, movedPt).entry;
  // Signed for one tag, sealed under another buyer key: the same.
  const first = build("tag-changed-after-signing", { slot: 142, flags: 0, owner: K.holderC.addr, ref: ref("claims/rewrapped") });
  const second = draw("receipt-pool/test-random/claims/tag-changed-after-signing/second");
  const S2 = sharedSecret(second.secret, claimKey.public)!;
  const rewrapped = sealRaw(CTX, EVENT.eventKey, S2, second.tag, hcPt(142, KIND.CLAIM, 0, first.paid.owner, first.paid.ref, first.sig)).entry;
  // A signature with s = 0 is never valid: the claim opens with no signer.
  const sZero = concat(base.sig.slice(0, 32), new Uint8Array(32));
  const noSig = sealRaw(CTX, EVENT.eventKey, S, base.drawn.tag, hcPt(base.paid.slot, KIND.CLAIM, base.paid.flags, base.paid.owner, base.paid.ref, sZero))
    .entry;

  return [
    negative("mac-byte-flipped", "slot-0 with its first mac byte changed: the mac fails", CTX, flip(base.sealed.entry, 32), "null"),
    negative("ct-byte-flipped", "slot-0 with one ciphertext byte changed: the mac fails", CTX, flip(base.sealed.entry, 100), "null"),
    negative("kind-0", "slot-0 sealed with kind 0 (mac valid): only kind 1 is a claim", CTX, withKind(0), "null"),
    negative("kind-2", "slot-0 sealed with kind 2 (mac valid): only kind 1 is a claim", CTX, withKind(2), "null"),
    negative("other-event-claim-key", "a claim sealed to another event's claim key", CTX, otherKey.sealed.entry, "null"),
    negative("other-event-key", "a claim sealed to this claim key under another eventKey", CTX, otherEventKey.sealed.entry, "null"),
    negative("other-chain", "a claim sealed to this claim key under another chainId", CTX, otherChain.sealed.entry, "null"),
    negative("other-pool", "a claim sealed to this claim key under another stream address", CTX, otherPool.sealed.entry, "null"),
    negative("random-entry", "160 bytes of filler", CTX, fillerFor("claims/random-entry"), "null"),
    ...smallCases,
    negative(
      "slot-changed-after-signing",
      "Paid signed for slot 140, sealed as slot 141: it opens, and the signature recovers an address that is not the witness",
      CTX,
      movedEntry,
      "otherSigner",
    ),
    negative(
      "tag-changed-after-signing",
      "Paid signed for one tag, sealed under another buyer key's tag: it opens, and the signature recovers an address that is not the witness",
      CTX,
      rewrapped,
      "otherSigner",
    ),
    negative("signature-s-zero", "slot-0 sealed with s = 0 in its signature: it opens, with no valid signer", CTX, noSig, "noSigner"),
  ];
}

export function claims(): J {
  const built = POSITIVE.map(buildWithParity);
  // The cases must keep covering what they are there for.
  const parities = new Set(built.map((b) => b.sig[32]! >> 7));
  const flags = new Set(built.map((b) => b.paid.flags));
  const slots = new Set(built.map((b) => b.paid.slot));
  const signs = new Set(built.map((b) => (b.drawn.tweak & 8) !== 0));
  const tops = new Set(built.map((b) => b.drawn.tweak & 0xc0));
  const torsion = new Set(built.map((b) => b.drawn.tweak & 7));
  const tags = new Set(built.map((b) => h(b.drawn.tag)));
  if (parities.size !== 2 || flags.size !== 2 || !slots.has(0) || !slots.has(0xffffffff)) throw new Error("claim cases lost coverage");
  if (signs.size !== 2 || tops.size < 3 || torsion.size < 4 || tags.size !== built.length) throw new Error("claim tags lost coverage");
  if (!built.some((b) => b.drawn.tries > 1)) throw new Error("no claim case needed a second try");
  return {
    note: NOTE,
    layout:
      "entry (160) = tag (32) || mac (6) || ct (122); pt (122) = slot (4, big-endian) || kind (1) = 1 || flags (1) || owner (20) || ref (32) || sig (64)",
    random: RANDOM_RULE,
    tweak: TWEAK_RULE,
    reader:
      "tryOpenClaim(chainId, pool, eventKey, claimSecret, entry): null when S is all zero, the mac fails or kind is not 1; otherwise the fields and the address Paid recovers (null when the signature is not valid)",
    context: { chainId: TEST_CHAIN_ID.toString(), pool: h(TEST_POOL), domainSeparator: h(domainSeparator(CTX)) },
    witness: { privateKey: h(WITNESS.priv), address: h(WITNESS.addr) },
    sizes: { entry: ENTRY_SIZE, tag: 32, mac: HC_MAC_SIZE, pt: HC_PT_SIZE },
    positive: built.map(positiveToJson),
    negative: negatives(built[0]!),
  };
}

/** The Paid and Post entries of typed-data.json, in the shape of the other signed types there. */
export function paidPostTypedData(eventKeyValue: Bytes, signer: TestKey): Record<string, J> {
  const paid: PaidMessage = {
    eventKey: eventKeyValue,
    slot: 3,
    tag: testBytes32("typed/paid-tag"),
    flags: 1,
    owner: K.holderB.addr,
    ref: ref("typed/paid"),
  };
  const post: PostMessage = { root: testBytes32("typed/post-root"), deadline: 1_900_000_600n, seq: 7n };
  return {
    Paid: {
      message: {
        eventKey: h(paid.eventKey),
        slot: paid.slot,
        tag: h(paid.tag),
        flags: paid.flags,
        owner: h(paid.owner),
        ref: h(paid.ref),
      },
      structHash: h(paidStructHash(paid)),
      digest: h(paidDigest(CTX, paid)),
      sig: h(signPaid(CTX, signer.priv, paid)),
    },
    Post: {
      message: { root: h(post.root), deadline: post.deadline.toString(), seq: post.seq.toString() },
      structHash: h(postStructHash(post)),
      digest: h(postDigest(CTX, post)),
      sig: h(signPost(CTX, signer.priv, post)),
    },
  };
}
