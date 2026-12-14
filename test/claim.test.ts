import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { ED25519_TORSION_SUBGROUP, ed25519, x25519 } from "@noble/curves/ed25519.js";
import {
  DOM,
  H,
  KIND,
  addr,
  addressOf,
  b32,
  buildMove,
  claimKeyOf,
  concat,
  filler,
  fromHex,
  hiddenKeyPair,
  importClaimSecret,
  keccak256,
  keccakString,
  openEntry,
  paidDigest,
  paidStructHash,
  recoverDigest,
  revealPublic,
  sealClaim,
  sharedSecret,
  signPaid,
  startClaim,
  toHex,
  tryOpenClaim,
  tryOpenClaimNative,
  u256,
  u32,
  uToRepresentative,
  uintBE,
  utf8,
  xor,
  type Bytes,
  type FoundClaim,
  type PaidMessage,
  type StreamContext,
} from "../src/index.ts";
import { bigToLe, leToBig } from "../src/elligator.ts";

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ctx: StreamContext = { chainId: 84532n, pool: rand(20) };
const eventKey = keccak256(utf8("event"));
const claimKey = claimKeyOf(eventKey, rand(32));
const witnessKey = rand(32);
const witness = addressOf(witnessKey);

function buy(slot: number, opts: { signer?: Bytes; owner?: Bytes; flags?: number } = {}) {
  const ownerKey = rand(32);
  const start = startClaim();
  const f: PaidMessage = { eventKey, slot, tag: start.tag, flags: opts.flags ?? 0, owner: opts.owner ?? addressOf(ownerKey), ref: rand(32) };
  const sig = signPaid(ctx, opts.signer ?? witnessKey, f);
  return { ...sealClaim(ctx, claimKey.public, start.secret, f, sig), f, sig, start, ownerKey };
}

/** Tags that reveal a point of small order: u = 0 (with and without top bits) and both representatives of u = 1. */
function smallOrderTags(): Bytes[] {
  const top = new Uint8Array(32);
  top[31] = 0xc0;
  const tags: Bytes[] = [new Uint8Array(32), top];
  for (const high of [false, true]) {
    const r = uToRepresentative(1n, high);
    assert.ok(r !== null, "u = 1 has a representative");
    tags.push(bigToLe(r));
  }
  for (const t of tags) assert.ok([0n, 1n].includes(leToBig(revealPublic(t))));
  return tags;
}

test("the claim-key holder finds the claim; nobody else does", () => {
  const c = buy(107);
  const found = tryOpenClaim(ctx, eventKey, claimKey.secret, c.entry);
  assert.ok(found);
  assert.equal(found.slot, 107);
  assert.deepEqual(found.owner, c.f.owner);
  assert.deepEqual(found.ref, c.f.ref);
  assert.deepEqual(found.tag, c.f.tag);
  assert.deepEqual(found.signer, witness);
  assert.deepEqual(found.ticketSecret, c.ticketSecret);
  const other = claimKeyOf(eventKey, rand(32));
  assert.equal(tryOpenClaim(ctx, eventKey, other.secret, c.entry), null);
  assert.equal(tryOpenClaim(ctx, keccak256(utf8("other event")), claimKey.secret, c.entry), null);
});

test("filler is never a claim", () => {
  for (let i = 0; i < 300; i++) assert.equal(tryOpenClaim(ctx, eventKey, claimKey.secret, filler()), null);
});

test("the ticket secret drives the library's later entries unchanged", () => {
  const c = buy(101);
  const move = buildMove(ctx, eventKey, c.ticketSecret, { n: 0, v: 0 }, { newOwner: addressOf(rand(32)), ref: rand(32) }, c.ownerKey);
  const body = openEntry(ctx, tryOpenClaim(ctx, eventKey, claimKey.secret, c.entry)!.ticketSecret, move);
  assert.ok(body);
  assert.equal(body.kind, KIND.MOVE);
});

test("a claim signed by another key opens and names that key, not the witness", () => {
  const otherKey = rand(32);
  const found = tryOpenClaim(ctx, eventKey, claimKey.secret, buy(120, { signer: otherKey }).entry);
  assert.ok(found);
  assert.deepEqual(found.signer, addressOf(otherKey));
});

test("any changed byte kills the claim (tag top bits included)", () => {
  const c = buy(130);
  for (const at of [0, 31, 32, 37, 38, 41, 100, 159]) {
    const e = c.entry.slice();
    e[at]! ^= 0x80;
    const found = tryOpenClaim(ctx, eventKey, claimKey.secret, e);
    assert.ok(found === null, `byte ${at} changed, still opened`);
  }
});

test("a claim copied to another slot number does not carry the witness's signature", () => {
  // The witness's signature covers the slot and the tag: re-sealing the same signature under a new slot fails.
  const start = startClaim();
  const f: PaidMessage = { eventKey, slot: 140, tag: start.tag, flags: 0, owner: addressOf(rand(32)), ref: rand(32) };
  const sig = signPaid(ctx, witnessKey, f);
  const moved = sealClaim(ctx, claimKey.public, start.secret, { ...f, slot: 141 }, sig);
  const found = tryOpenClaim(ctx, eventKey, claimKey.secret, moved.entry);
  assert.ok(found);
  assert.equal(found.slot, 141);
  assert.notDeepEqual(found.signer, witness);
});

test("a signature made for one tag does not carry to another wrap of the same sale", () => {
  const first = startClaim(), second = startClaim();
  const f: PaidMessage = { eventKey, slot: 142, tag: first.tag, flags: 0, owner: addressOf(rand(32)), ref: rand(32) };
  const sig = signPaid(ctx, witnessKey, f);
  const rewrapped = sealClaim(ctx, claimKey.public, second.secret, { ...f, tag: second.tag }, sig);
  assert.notDeepEqual(tryOpenClaim(ctx, eventKey, claimKey.secret, rewrapped.entry)!.signer, witness);
  const original = sealClaim(ctx, claimKey.public, first.secret, f, sig);
  assert.deepEqual(tryOpenClaim(ctx, eventKey, claimKey.secret, original.entry)!.signer, witness);
});

test("a claim sealed for one (chainId, pool, eventKey) does not open under another", () => {
  const c = buy(150);
  assert.ok(tryOpenClaim(ctx, eventKey, claimKey.secret, c.entry));
  const others: [StreamContext, Bytes][] = [
    [{ chainId: ctx.chainId + 1n, pool: ctx.pool }, eventKey],
    [{ chainId: ctx.chainId, pool: rand(20) }, eventKey],
    [ctx, keccak256(utf8("another event"))],
  ];
  for (const [otherCtx, otherEvent] of others) {
    assert.equal(tryOpenClaim(otherCtx, otherEvent, claimKey.secret, c.entry), null);
    // And the other way round: sealed there to this claim key, read here.
    const start = startClaim();
    const f: PaidMessage = { eventKey: otherEvent, slot: 150, tag: start.tag, flags: 0, owner: addressOf(rand(32)), ref: rand(32) };
    const there = sealClaim(otherCtx, claimKey.public, start.secret, f, signPaid(otherCtx, witnessKey, f));
    assert.ok(tryOpenClaim(otherCtx, otherEvent, claimKey.secret, there.entry));
    assert.equal(tryOpenClaim(ctx, eventKey, claimKey.secret, there.entry), null);
  }
});

test("the ticket secret differs when only the slot or only the tag differs", () => {
  const start = startClaim();
  const owner = addressOf(rand(32));
  const ref = rand(32);
  const seal = (f: PaidMessage) => sealClaim(ctx, claimKey.public, start.secret, f, signPaid(ctx, witnessKey, f));
  const base: PaidMessage = { eventKey, slot: 160, tag: start.tag, flags: 0, owner, ref };
  // The same buyer secret under another top bit: the same point, so the same S, and only the tag differs.
  const otherTag = start.tag.slice();
  otherTag[31]! ^= 0x40;
  assert.deepEqual(revealPublic(otherTag), revealPublic(start.tag));
  const a = seal(base);
  const otherSlot = seal({ ...base, slot: 161 });
  const otherTagged = seal({ ...base, tag: otherTag });
  assert.notDeepEqual(a.ticketSecret, otherSlot.ticketSecret);
  assert.notDeepEqual(a.ticketSecret, otherTagged.ticketSecret);
  assert.notDeepEqual(otherSlot.ticketSecret, otherTagged.ticketSecret);
  for (const s of [a, otherSlot, otherTagged]) {
    const found = tryOpenClaim(ctx, eventKey, claimKey.secret, s.entry);
    assert.ok(found);
    assert.deepEqual(found.ticketSecret, s.ticketSecret);
    assert.deepEqual(found.signer, witness);
  }
});

test("sealing refuses a claim key of small order and malformed fields", () => {
  const c = buy(170);
  for (const u of [0n, 1n]) assert.throws(() => sealClaim(ctx, bigToLe(u), c.start.secret, c.f, c.sig), /small order/);
  const seal = (f: Partial<PaidMessage>, sig = c.sig) => () => sealClaim(ctx, claimKey.public, c.start.secret, { ...c.f, ...f }, sig);
  // A short owner and a long ref still add up to 122 bytes of pt: each field is checked on its own.
  assert.throws(seal({ owner: rand(19), ref: rand(33) }));
  assert.throws(seal({ flags: 256 }));
  assert.throws(seal({ flags: -1 }));
  assert.throws(seal({ flags: 0.5 }));
  assert.throws(seal({ slot: 2 ** 32 }));
  assert.throws(seal({ slot: -1 }));
  assert.throws(seal({ slot: 1.5 }));
  assert.throws(seal({ tag: rand(31) }));
  assert.throws(seal({}, rand(63)));
  assert.throws(() => tryOpenClaim(ctx, eventKey, claimKey.secret, rand(159)));
});

test("the native reader gives the same answers as the plain one: real claims, random entries, small-order tags", async () => {
  const key = await importClaimSecret(claimKey.secret);
  const real = [buy(101).entry, buy(102).entry, buy(103, { flags: 1 }).entry, buy(120, { signer: rand(32) }).entry];
  const flipped = buy(104).entry;
  flipped[50]! ^= 1;
  const entries: Bytes[] = [...real, flipped, new Uint8Array(160)];
  const body = buy(105).entry.slice(32);
  for (const t of smallOrderTags()) entries.push(concat(t, body), concat(t, rand(128)));
  for (let i = 0; i < 200; i++) entries.push(filler());
  let opened = 0;
  for (const e of entries) {
    const plain = tryOpenClaim(ctx, eventKey, claimKey.secret, e);
    assert.deepEqual(await tryOpenClaimNative(ctx, eventKey, key, e), plain);
    if (plain) opened++;
  }
  assert.equal(opened, real.length);
});

// ---- vectors/claims.json, read the way a second implementation would: every value from its inputs. ----

const VECTORS = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
const load = (f: string): any => JSON.parse(readFileSync(join(VECTORS, f), "utf8"));
const b = (x: string) => fromHex(x);
const h = toHex;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const FP = 2n ** 255n - 19n;

function fpInv(a: bigint): bigint {
  let r = 1n, x = ((a % FP) + FP) % FP, e = FP - 2n;
  while (e > 0n) {
    if (e & 1n) r = (r * x) % FP;
    x = (x * x) % FP;
    e >>= 1n;
  }
  return r;
}

/** u of clamp(x)*G + T, straight from the curve. */
function dirtyU(x: Bytes, smallOrderPoint: string): bigint {
  const k = x.slice();
  k[0] = k[0]! & 248;
  k[31] = (k[31]! & 127) | 64;
  const pt = ed25519.Point.BASE.multiply(leToBig(k) % L).add(ed25519.Point.fromHex(smallOrderPoint.slice(2), true));
  const { y } = pt.toAffine();
  return ((((1n + y) * fpInv(1n - y)) % FP) + FP) % FP;
}

function foundJson(f: FoundClaim | null): unknown {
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

test("vectors/claims.json: every intermediate value from its inputs, and both readers", async () => {
  const v = load("claims.json");
  assert.ok(v.positive.length >= 8);
  for (const c of v.positive) {
    const cctx = { chainId: BigInt(c.chainId), pool: b(c.pool) };
    const ek = b(c.eventKey);
    const claimSecret = H(DOM.claimKey, b32(ek), b32(b(c.kE)));
    assert.equal(h(claimSecret), c.claimSecret, c.name);
    assert.equal(h(x25519.getPublicKey(claimSecret)), c.claimPublic, c.name);
    const libKey = claimKeyOf(ek, b(c.kE));
    assert.equal(h(libKey.secret), c.claimSecret, c.name);
    assert.equal(h(libKey.public), c.claimPublic, c.name);

    // The buyer key, drawn by the stated random rule.
    let j = 0;
    const k = hiddenKeyPair((n) => keccakString(`${c.random.label}/${j++}`).slice(0, n));
    assert.equal(h(k.secret), c.buyer.secret, c.name);
    assert.equal(h(k.hidden), c.buyer.tag, c.name);
    assert.equal(j, 2 * c.random.tries, c.name);
    // The tag from x and the tweak.
    const x = b(c.buyer.secret);
    assert.equal(c.buyer.smallOrderPoint, "0x" + ED25519_TORSION_SUBGROUP[c.buyer.tweak & 7], c.name);
    assert.equal(c.buyer.signHigh, (c.buyer.tweak & 8) !== 0, c.name);
    assert.equal(c.buyer.topBits, c.buyer.tweak & 0xc0, c.name);
    const u = dirtyU(x, c.buyer.smallOrderPoint);
    assert.equal(h(bigToLe(u)), c.buyer.revealed, c.name);
    assert.equal(h(revealPublic(b(c.buyer.tag))), c.buyer.revealed, c.name);
    const tag = bigToLe(uToRepresentative(u, c.buyer.signHigh)!);
    tag[31] = tag[31]! | c.buyer.topBits;
    assert.equal(h(tag), c.buyer.tag, c.name);
    assert.equal(h(x25519.getPublicKey(x)), c.buyer.publicKey, c.name);

    // S both ways, then K, the keystream, pt, ct, mac, the entry and the ticket secret.
    const S = x25519.getSharedSecret(x, b(c.claimPublic));
    assert.equal(h(S), c.S, c.name);
    assert.equal(h(x25519.getSharedSecret(claimSecret, b(c.buyer.revealed))), c.S, c.name);
    const Kc = H(DOM.hcKey, u256(cctx.chainId), addr(cctx.pool), b32(ek), b32(S), b32(tag));
    assert.equal(h(Kc), c.K, c.name);
    const ks = concat(...[0, 1, 2, 3].map((n) => H(DOM.hcKs, Kc, u256(n)))).slice(0, 122);
    assert.equal(h(ks), c.keystream, c.name);
    const m = c.paid.message;
    const paid: PaidMessage = { eventKey: b(m.eventKey), slot: m.slot, tag: b(m.tag), flags: m.flags, owner: b(m.owner), ref: b(m.ref) };
    assert.equal(m.eventKey, c.eventKey, c.name);
    assert.equal(m.tag, c.buyer.tag, c.name);
    assert.equal(h(paidStructHash(paid)), c.paid.structHash, c.name);
    assert.equal(h(paidDigest(cctx, paid)), c.paid.digest, c.name);
    assert.equal(h(addressOf(b(c.paid.signerPrivateKey))), c.paid.signer, c.name);
    assert.equal(h(recoverDigest(b(c.paid.digest), b(c.paid.sig))!), c.paid.signer, c.name);
    const pt = concat(uintBE(m.slot, 4), new Uint8Array([1, m.flags]), paid.owner, paid.ref, b(c.paid.sig));
    assert.equal(h(pt), c.pt, c.name);
    const ct = xor(pt, ks);
    assert.equal(h(ct), c.ct, c.name);
    const mac = H(DOM.hcMac, Kc, keccak256(ct)).slice(0, 6);
    assert.equal(h(mac), c.mac, c.name);
    assert.equal(h(concat(tag, mac, ct)), c.entry, c.name);
    const ticketSecret = H(DOM.hcSecret, u256(cctx.chainId), addr(cctx.pool), b32(ek), b32(S), b32(tag), u32(m.slot));
    assert.equal(h(ticketSecret), c.ticketSecret, c.name);
    // The library's own sealing gives the same entry.
    assert.equal(h(sealClaim(cctx, b(c.claimPublic), x, paid, b(c.paid.sig)).entry), c.entry, c.name);
  }
  for (const c of [...v.positive, ...v.negative]) {
    const cctx = { chainId: BigInt(c.chainId), pool: b(c.pool) };
    const plain = tryOpenClaim(cctx, b(c.eventKey), b(c.claimSecret), b(c.entry));
    assert.deepEqual(foundJson(plain), c.expected, c.name);
    const key = await importClaimSecret(b(c.claimSecret));
    assert.deepEqual(foundJson(await tryOpenClaimNative(cctx, b(c.eventKey), key, b(c.entry))), c.expected, c.name);
  }
  // Every positive case is signed by the witness; no negative case is.
  for (const c of v.positive) assert.equal(c.expected.signer, v.witness.address, c.name);
  for (const c of v.negative) assert.ok(c.expected === null || c.expected.signer !== v.witness.address, c.name);
  // A small-order tag gives no shared secret on either side.
  for (const c of v.negative.filter((x: any) => x.name.startsWith("small-order"))) {
    assert.equal(sharedSecret(b(c.claimSecret), revealPublic(b(c.entry).slice(0, 32))), null, c.name);
  }
});
