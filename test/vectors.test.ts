// The vector runner: reads only the JSON in vectors/ and recomputes every output from its inputs,
// the way a second implementation would.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  DOM,
  RETURN_ADDRESS,
  TYPEHASH,
  accChain,
  batchRoot,
  bmtRoot,
  bodyIv,
  bodyKey,
  buildDoorView,
  checkTerms,
  checkTicket,
  chunkAddress,
  base45Decode,
  base45Encode,
  decodeRecords,
  decodeTicketQr,
  domain,
  domainSeparator,
  doorPassDigest,
  doorPassLiveDigest,
  doorPassLiveStructHash,
  doorPassStructHash,
  encodeRecordPage,
  recordPageAddress,
  recoverDoorPassLive,
  ticketQrFromText,
  ticketQrText,
  verifyRecordsFrom,
  encodePt,
  encodeTerms,
  encodeTicketQr,
  entryDigest,
  entryStructHash,
  eventKey,
  fromHex,
  holderTag,
  keystream,
  leaf,
  openEntry,
  orgTag,
  padLeaf,
  promiseDigest,
  promiseStructHash,
  readEvent,
  recoverDigest,
  recoverDoorPass,
  recoverPromise,
  refuseDigest,
  refuseStructHash,
  rootFromPath,
  slotHash,
  slotSecret,
  stampEntry,
  stampKey,
  stampTag,
  toHex,
  treeDepth,
  entryAt,
  segmentProof,
  verifyEntryProof,
  verifySegmentProof,
  verifyStampItem,
  type TermsV1,
} from "../src/index.ts";
import {
  openingsFromJson,
  pinsFromJson,
  policyFromJson,
  readInputFromJson,
  readResultToJson,
  refusalsFromJson,
  syncFromJson,
  verdictToJson,
} from "../scripts/lib/json.ts";

const DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
const load = (f: string): any => JSON.parse(readFileSync(join(DIR, f), "utf8"));
const b = (x: string) => fromHex(x);
const h = toHex;

test("constants", () => {
  const v = load("constants.json");
  for (const [name, value] of Object.entries(v.domains)) assert.equal(h(domain(name)), value, name);
  assert.equal(h(DOM.tag), v.domains.tag);
  assert.equal(h(RETURN_ADDRESS), v.RETURN);
  for (const [name, value] of Object.entries(v.eip712.typehashes)) {
    assert.equal(h(TYPEHASH[name as keyof typeof TYPEHASH]), value, name);
  }
  const ctx = { chainId: BigInt(v.eip712.testDomain.chainId), pool: b(v.eip712.testDomain.verifyingContract) };
  assert.equal(h(domainSeparator(ctx)), v.eip712.testDomainSeparator);
});

test("derivations: event key, slot secrets, leaves, pads, paths, tags", () => {
  const v = load("derivations.json");
  const c = v.context;
  const ctx = { chainId: BigInt(c.chainId), pool: b(c.pool) };
  const ek = eventKey(BigInt(c.chainId), b(c.registry), b(c.account), b(c.salt));
  assert.equal(h(ek), v.eventKey);
  assert.equal(treeDepth(v.N), v.depth);
  for (const d of v.depths) assert.equal(treeDepth(d.N), d.d, `N=${d.N}`);
  for (const s of v.slots) {
    const secret = slotSecret(ek, b(c.kE), s.index);
    assert.equal(h(secret), s.secret);
    assert.equal(h(slotHash(secret)), s.slotHash);
    const lf = leaf(ek, s.index, b(s.attrs), slotHash(secret));
    assert.equal(h(lf), s.leaf);
    const root = rootFromPath(v.N, s.index, lf, s.path.map(b));
    assert.equal(root && h(root), v.root);
    assert.equal(rootFromPath(v.N, s.index, lf, s.path.slice(1).map(b)), null, "short path refused");
    assert.equal(h(holderTag(ctx, ek, secret, 0, 0)), s.tags["holder(0,0)"]);
    assert.equal(h(holderTag(ctx, ek, secret, 0, 1)), s.tags["holder(0,1)"]);
    assert.equal(h(holderTag(ctx, ek, secret, 3, 2)), s.tags["holder(3,2)"]);
    assert.equal(h(orgTag(ctx, ek, secret, 1)), s.tags["org(1)"]);
    assert.equal(h(orgTag(ctx, ek, secret, 2)), s.tags["org(2)"]);
  }
  assert.equal(rootFromPath(v.N, v.N, b(v.slots[0].leaf), v.slots[0].path.map(b)), null, "i >= N refused");
  for (const p of v.pads) assert.equal(h(padLeaf(ek, p.index)), p.leaf);
  const list = v.slots.map((s: any) => s.attrs.slice(2) + s.slotHash.slice(2)).join("");
  assert.equal(v.leafList, "0x" + list);
});

test("entries: body key, iv, keystream, encryption, signature", () => {
  const v = load("entries.json");
  const ctx = { chainId: BigInt(v.context.chainId), pool: b(v.context.pool) };
  for (const e of v.entries) {
    const msg = { eventKey: b(e.eventKey), tag: b(e.tag), kind: e.kind, flags: e.flags, owner: b(e.owner), ref: b(e.ref) };
    assert.equal(h(entryStructHash(msg)), e.structHash, e.name);
    assert.equal(h(entryDigest(ctx, msg)), e.digest, e.name);
    assert.equal(h(recoverDigest(b(e.digest), b(e.sig))!), e.signer, e.name);
    const pt = encodePt({ kind: e.kind, flags: e.flags, owner: b(e.owner), ref: b(e.ref), sig: b(e.sig) });
    assert.equal(h(pt), e.pt);
    const K = bodyKey(ctx, b(e.secret), b(e.tag));
    assert.equal(h(K), e.bodyKey);
    assert.equal(h(bodyIv(K, pt)), e.iv);
    assert.equal(h(keystream(K, b(e.iv))), e.keystream);
    assert.equal(e.entry, e.tag + e.iv.slice(2) + Buffer.from(b(e.pt).map((x, k) => x ^ b(e.keystream)[k]!)).toString("hex"));
    const opened = openEntry(ctx, b(e.secret), b(e.entry));
    assert.ok(opened);
    assert.equal(h(opened.sig), e.sig);
  }
});

test("signatures: the strict rule", () => {
  const v = load("signatures.json");
  for (const c of v.cases) {
    const r = recoverDigest(b(c.digest), b(c.sig));
    assert.equal(r ? h(r) : null, c.recovered, c.name);
  }
});

test("typed data: Entry, Promise, DoorPass, DoorPassLive, Refuse", () => {
  const v = load("typed-data.json");
  const ctx = { chainId: BigInt(v.domain.chainId), pool: b(v.domain.verifyingContract) };
  assert.equal(h(domainSeparator(ctx)), v.domainSeparator);
  const e = v.Entry.message;
  const em = { eventKey: b(e.eventKey), tag: b(e.tag), kind: e.kind, flags: e.flags, owner: b(e.owner), ref: b(e.ref) };
  assert.equal(h(entryStructHash(em)), v.Entry.structHash);
  assert.equal(h(entryDigest(ctx, em)), v.Entry.digest);
  assert.equal(h(recoverDigest(b(v.Entry.digest), b(v.Entry.sig))!), v.signer);
  const p = v.Promise.message;
  const pm = { eventKey: b(p.eventKey), slot: p.slot, epoch: p.epoch, owner: b(p.owner), ref: b(p.ref), expiresAt: BigInt(p.expiresAt) };
  assert.equal(h(promiseStructHash(pm)), v.Promise.structHash);
  assert.equal(h(promiseDigest(ctx, pm)), v.Promise.digest);
  assert.equal(h(recoverPromise(ctx, pm, b(v.Promise.sig))!), v.signer);
  const d = v.DoorPass.message;
  const dm = { eventKey: b(d.eventKey), slot: d.slot, owner: b(d.owner) };
  assert.equal(h(doorPassStructHash(dm)), v.DoorPass.structHash);
  assert.equal(h(doorPassDigest(ctx, dm)), v.DoorPass.digest);
  assert.equal(h(recoverDoorPass(ctx, dm, b(v.DoorPass.sig))!), v.signer);
  const l = v.DoorPassLive.message;
  const lm = { eventKey: b(l.eventKey), slot: l.slot, owner: b(l.owner), at: BigInt(l.at) };
  assert.equal(h(doorPassLiveStructHash(lm)), v.DoorPassLive.structHash);
  assert.equal(h(doorPassLiveDigest(ctx, lm)), v.DoorPassLive.digest);
  assert.equal(h(recoverDoorPassLive(ctx, lm, b(v.DoorPassLive.sig))!), v.signer);
  const r = v.Refuse.message;
  const rm = { eventKey: b(r.eventKey), slot: r.slot, epoch: r.epoch };
  assert.equal(h(refuseStructHash(rm)), v.Refuse.structHash);
  assert.equal(h(refuseDigest(ctx, rm)), v.Refuse.digest);
});

function termsFromJson(t: any): TermsV1 {
  return {
    schema: t.schema,
    classes: t.classes,
    transferCutoff: BigInt(t.transferCutoff),
    tills: t.tills.map((x: any) => ({ key: b(x.key), notAfter: BigInt(x.notAfter), firstSlot: x.firstSlot, slotCount: x.slotCount })),
    delegates: t.delegates.map((d: any) => ({ key: b(d.key), scopes: d.scopes, notAfter: BigInt(d.notAfter) })),
    modules: t.modules.map(b),
    orderKey: b(t.orderKey),
    leafListRef: b(t.leafListRef),
    metaRef: b(t.metaRef),
  };
}

test("terms: encodings, schema from raw bytes, validity", () => {
  const v = load("terms.json");
  for (const c of v.encodings) {
    assert.equal(h(encodeTerms(termsFromJson(c.terms))), c.bytes, c.name);
    const r = checkTerms(b(c.bytes), v.N);
    assert.equal(r.schema.toString(), c.schema, c.name);
    assert.equal(r.valid, c.valid, c.name);
  }
  for (const c of v.raw) {
    const r = checkTerms(b(c.bytes), v.N);
    assert.equal(r.schema.toString(), c.schema, c.name);
    assert.equal(r.valid, c.valid, c.name);
  }
});

test("batch: BMT root, chunk address, entry proofs", () => {
  const v = load("batch.json");
  const p = b(v.payload);
  assert.equal(h(bmtRoot(p)), v.bmtRoot);
  assert.equal(h(batchRoot(p)), v.root);
  assert.equal(h(batchRoot(new Uint8Array(4000))), v.zeroBatchRoot);
  for (const pr of v.proofs) {
    assert.ok(verifySegmentProof(b(v.root), 4000, pr.segmentIndex, b(pr.segment), pr.path.map(b)));
    assert.ok(!verifySegmentProof(b(v.root), 4000, pr.segmentIndex, b(pr.segment), pr.path.slice(1).map(b)));
    assert.ok(!verifySegmentProof(b(v.root), 4096, pr.segmentIndex, b(pr.segment), pr.path.map(b)));
  }
  const ep = v.entryProof;
  const paths = ep.paths.map((x: string[]) => x.map(b));
  assert.equal(h(entryAt(p, ep.offset)), ep.entry);
  assert.ok(verifyEntryProof(b(v.root), ep.offset, b(ep.entry), paths));
  const otherBody = b(ep.entry);
  otherBody[100] = otherBody[100]! ^ 1;
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, otherBody, paths), "same tag, another body");
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, b(ep.entry), paths.slice(0, 1)), "the tag segment alone");
  // Malformed proofs are refused, never thrown and never passed unchecked.
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, otherBody, new Array(5)), "five holes");
  const holed = paths.slice();
  delete holed[3];
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, otherBody, holed), "one hole where the body differs");
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, b(ep.entry), holed), "one hole");
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, b(ep.entry), [...paths, paths[0]!]), "six paths");
  assert.ok(!verifyEntryProof(b(v.root), 25, b(ep.entry), paths), "offset past the batch");
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, b(ep.entry).slice(0, 159), paths), "short entry");
  const shortSibling = paths.map((p: Uint8Array[]) => p.slice());
  shortSibling[0]![2] = shortSibling[0]![2]!.slice(0, 31);
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, b(ep.entry), shortSibling), "a 31-byte sibling");
  const nullSibling = paths.map((p: Uint8Array[]) => p.slice());
  (nullSibling[1] as unknown[])[4] = null;
  assert.ok(!verifyEntryProof(b(v.root), ep.offset, b(ep.entry), nullSibling), "a sibling that is not bytes");
  assert.ok(!verifyEntryProof(null as unknown as Uint8Array, ep.offset, b(ep.entry), paths), "a root that is not bytes");
  assert.ok(!verifySegmentProof(b(v.root), 4000, ep.offset * 5, b(ep.entry).slice(0, 31), paths[0]!), "a 31-byte segment");
  assert.ok(!verifySegmentProof(b(v.root), -1, ep.offset * 5, b(ep.entry).slice(0, 32), paths[0]!), "a negative span");
});

test("acc: the stream fingerprint", () => {
  const v = load("acc.json");
  const chain = accChain(
    v.batches.map((x: any) => ({ root: b(x.root), poster: b(x.poster), time: BigInt(x.time), blockNumber: BigInt(x.blockNumber) })),
  );
  v.batches.forEach((x: any, k: number) => assert.equal(h(chain[k]!), x.acc));
});

test("stamps: entry and the existed-by proof", () => {
  const v = load("stamps.json");
  const c = load("constants.json");
  const ctx = { chainId: BigInt(c.eip712.testDomain.chainId), pool: b(c.eip712.testDomain.verifyingContract) };
  const listRoot = chunkAddress(b(v.listPayload));
  assert.equal(h(listRoot), v.listRoot);
  assert.equal(h(stampTag(ctx, listRoot)), v.stampTag);
  assert.equal(h(stampKey(ctx, listRoot)), v.stampKey);
  assert.equal(h(stampEntry(ctx, listRoot)), v.entry);
  const ip = v.proof.itemInList;
  assert.ok(verifyStampItem(listRoot, ip.span, ip.segmentIndex, b(v.items[v.proof.item]), ip.path.map(b)));
  // Past the list's span the chunk is zero padding: a "proof" of a zero item there is refused.
  const pad = v.items.length;
  const padPath = segmentProof(b(v.listPayload), pad);
  assert.ok(verifySegmentProof(listRoot, ip.span, pad, new Uint8Array(32), padPath), "the raw BMT check accepts it");
  assert.ok(!verifyStampItem(listRoot, ip.span, pad, new Uint8Array(32), padPath));
  assert.equal(h(batchRoot(b(v.proof.batchPayload))), v.proof.batchRoot);
  const ep = v.proof.entryInBatch;
  assert.ok(verifySegmentProof(b(v.proof.batchRoot), ep.span, ep.segmentIndex, stampTag(ctx, listRoot), ep.path.map(b)));
});

test("qr: payload layout and check (1)", () => {
  const v = load("qr.json");
  for (const c of v.valid) {
    const d = decodeTicketQr(b(c.bytes));
    assert.ok(d.ok, c.name);
    const f = c.fields;
    assert.equal(h(d.qr.eventKeyPrefix), f.eventKeyPrefix);
    assert.equal(d.qr.slot, f.slot);
    assert.equal(h(d.qr.owner), f.owner);
    assert.equal(h(d.qr.doorPassSig), f.doorPassSig);
    if (f.promise === null) assert.equal(d.qr.promise, null);
    else {
      assert.equal(d.qr.promise!.epoch, f.promise.epoch);
      assert.equal(h(d.qr.promise!.ref), f.promise.ref);
      assert.equal(d.qr.promise!.expiresAt.toString(), f.promise.expiresAt);
      assert.equal(h(d.qr.promise!.sig), f.promise.sig);
    }
    assert.equal(d.qr.liveAt === null ? null : d.qr.liveAt.toString(), f.liveAt, c.name);
    const again = encodeTicketQr({
      eventKey: concat32(b(f.eventKeyPrefix)),
      slot: f.slot,
      owner: b(f.owner),
      doorPassSig: b(f.doorPassSig),
      promise: f.promise && { epoch: f.promise.epoch, ref: b(f.promise.ref), expiresAt: BigInt(f.promise.expiresAt), sig: b(f.promise.sig) },
      liveAt: f.liveAt === null ? null : BigInt(f.liveAt),
    });
    assert.equal(h(again), c.bytes);
    assert.equal(ticketQrText(b(c.bytes)), c.text, c.name);
    assert.equal(h(ticketQrFromText(c.text)!), c.bytes, c.name);
  }
  for (const c of v.invalid) assert.equal(decodeTicketQr(b(c.bytes)).ok, false, c.name);
  for (const x of v.base45.valid) {
    assert.equal(base45Encode(b(x.bytes)), x.text);
    assert.equal(h(base45Decode(x.text)!), x.bytes);
  }
  for (const t of v.base45.invalidText) assert.equal(base45Decode(t), null, t);
});

test("records: 64-byte batch records, pages and the fingerprint", () => {
  const v = load("records.json");
  const recs = v.records.map((r: any) => ({
    root: b(r.root),
    poster: b(r.poster),
    time: BigInt(r.time),
    blockNumber: BigInt(r.blockNumber),
  }));
  const chain = accChain(recs);
  v.records.forEach((r: any, k: number) => assert.equal(h(chain[k]!), r.acc));
  v.pages.forEach((p: any) => {
    const page = recs.slice(64 * p.index, 64 * p.index + 64);
    assert.equal(h(encodeRecordPage(page)), p.bytes);
    assert.equal(h(recordPageAddress(b(p.bytes))), p.address);
    assert.deepEqual(decodeRecords(b(p.bytes))!.map((r) => h(r.root)), page.map((r: any) => h(r.root)));
  });
  // The tail after the last full page is not a page: it comes from the stream's records view.
  assert.throws(() => encodeRecordPage(recs.slice(64)));
  assert.throws(() => recordPageAddress(new Uint8Array(128)));
  assert.equal(decodeRecords(new Uint8Array(128))!.length, 2);
  const head = { count: recs.length, acc: b(v.records[recs.length - 1].acc) };
  assert.ok(verifyRecordsFrom({ count: 0, acc: new Uint8Array(32) }, recs, head));
  assert.ok(verifyRecordsFrom({ count: 64, acc: b(v.records[63].acc) }, recs.slice(64), head));
});

function concat32(prefix: Uint8Array): Uint8Array {
  const out = new Uint8Array(32);
  out.set(prefix, 0);
  return out;
}

test("reader: every case", () => {
  const v = load("reader.json");
  for (const c of v.cases) {
    const out = readEvent(readInputFromJson(c.input));
    assert.deepEqual(readResultToJson(out), c.output, c.name);
  }
});

test("door: every case", () => {
  const v = load("door.json");
  for (const c of v.cases) {
    const view = buildDoorView(pinsFromJson(c.pins), syncFromJson(c.sync), openingsFromJson(c.slots));
    const verdict = checkTicket(view, b(c.qr), {
      deviceTime: BigInt(c.deviceTime),
      refusals: refusalsFromJson(c.refusals),
      admitted: new Set(c.admitted),
      policy: policyFromJson(c.policy),
    });
    assert.deepEqual(verdictToJson(verdict), c.verdict, c.name);
  }
});
