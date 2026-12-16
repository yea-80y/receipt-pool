// The vector runner: reads only the JSON in vectors/ and recomputes every output from its inputs,
// the way a second implementation would.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CLAIM_KEY_X25519,
  DOM,
  DOM_SEAT_BOOK,
  SEAT_BOOK_TYPES,
  SEAT_BOOK_TYPEHASH,
  seatBookDomainSeparator,
  OWNER_ALLOWANCE,
  PAY_MODE,
  POSTER_KIND_PLAIN,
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
  readEventV2,
  CheckpointMismatch,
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
  buildBatch,
  checkClassTable,
  checkTermsV2,
  classOfSlot,
  classRoot,
  decodeClassTable,
  decodeTermsV2Canonical,
  encodeClassTable,
  encodeTermsV2,
  entryBodySegmentIndex,
  entryProof,
  entryTagSegmentIndex,
  tagsOf,
  tagsProof,
  verifyTagsProof,
  type TermsV1,
  type TermsV2,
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
import { readEventV2FromJson, readInputV2FromJson } from "../scripts/lib/json-v2.ts";

const DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "vectors");
const load = (f: string): any => JSON.parse(readFileSync(join(DIR, f), "utf8"));
const b = (x: string) => fromHex(x);
const h = toHex;

test("constants", () => {
  const v = load("constants.json");
  for (const [name, value] of Object.entries(v.domains)) assert.equal(h(domain(name)), value, name);
  assert.equal(h(DOM.tag), v.domains.tag);
  // Schema 2: the seat book's labels and the terms' numbered rooms are the library's own.
  assert.equal(h(DOM.sbSecret), v.domains["sb-secret"]);
  for (const k of ["reserve", "buy"] as const) assert.equal(h(DOM_SEAT_BOOK[k]), v.domains[`sb-${k}`], k);
  // The seat book's witnesses: typed data in the book's own domain (the retired sb-pass, sb-paid stay listed above).
  assert.deepEqual(v.eip712.seatBook.types, SEAT_BOOK_TYPES);
  assert.deepEqual(Object.keys(v.eip712.seatBook.typehashes), ["SeatPass", "SeatPaid"]);
  for (const [name, value] of Object.entries(v.eip712.seatBook.typehashes)) {
    assert.equal(h(SEAT_BOOK_TYPEHASH[name as keyof typeof SEAT_BOOK_TYPEHASH]), value, name);
  }
  const sb = v.eip712.seatBook.testDomain;
  assert.equal(h(seatBookDomainSeparator(BigInt(sb.chainId), b(sb.verifyingContract))), v.eip712.seatBook.testDomainSeparator);
  assert.deepEqual(
    { hiddenClaim: v.payModes.hiddenClaim, seatBook: v.payModes.seatBook },
    { hiddenClaim: PAY_MODE.HIDDEN_CLAIM, seatBook: PAY_MODE.SEAT_BOOK },
  );
  assert.equal(v.claimKeyTypes.x25519, CLAIM_KEY_X25519);
  assert.equal(v.posterKinds.plain, POSTER_KIND_PLAIN);
  assert.equal(v.ownerAllowance, OWNER_ALLOWANCE);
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

test("batch: layout, BMT root, chunk address, entry proofs, tags proof", () => {
  const v = load("batch.json");
  const p = b(v.payload);
  const entries = v.entries.map(b);
  assert.equal(h(buildBatch(entries)), v.payload);
  entries.forEach((e: Uint8Array, i: number) => assert.equal(h(entryAt(p, i)), h(e), `place ${i}`));
  assert.equal(h(bmtRoot(p)), v.bmtRoot);
  assert.equal(h(batchRoot(p)), v.root);
  assert.equal(h(batchRoot(new Uint8Array(4000))), v.zeroBatchRoot);
  for (const pr of v.proofs) {
    assert.equal(entryTagSegmentIndex(pr.place), pr.segmentIndex);
    assert.equal(h(entryAt(p, pr.place).slice(0, 32)), pr.segment);
    assert.ok(verifySegmentProof(b(v.root), 4000, pr.segmentIndex, b(pr.segment), pr.path.map(b)));
    assert.ok(!verifySegmentProof(b(v.root), 4000, pr.segmentIndex, b(pr.segment), pr.path.slice(1).map(b)));
    assert.ok(!verifySegmentProof(b(v.root), 4096, pr.segmentIndex, b(pr.segment), pr.path.map(b)));
  }
  for (const s of v.entryProofs.bodySegments) assert.equal(entryBodySegmentIndex(s.place), s.first);
  for (const c of v.entryProofs.cases) {
    const paths = c.paths.map((x: string[]) => x.map(b));
    assert.equal(verifyEntryProof(b(v.root), c.place, b(c.entry), paths), c.valid, c.name);
    if (c.valid) assert.deepEqual(entryProof(p, c.place).map((x) => x.map(h)), c.paths, c.name);
  }
  const tp = v.tagsProof;
  assert.deepEqual(tagsOf(p).map(h), tp.tags);
  assert.deepEqual(tagsProof(p).map(h), tp.proof);
  for (const c of tp.cases) assert.equal(verifyTagsProof(b(c.root), c.tags.map(b), c.proof.map(b)), c.valid, c.name);
  const seven = v.entryProofs.cases.find((c: any) => c.name === "place-7");
  assert.ok(!verifySegmentProof(b(v.root), 4000, entryTagSegmentIndex(7), b(seven.entry).slice(0, 31), seven.paths[0].map(b)), "a 31-byte segment");
  assert.ok(!verifySegmentProof(b(v.root), -1, entryTagSegmentIndex(7), b(seven.entry).slice(0, 32), seven.paths[0].map(b)), "a negative span");
});

test("classes: table encoding, root, the table rule, class of a slot", () => {
  const v = load("classes.json");
  const ek = b(v.eventKey);
  for (const t of v.tables) {
    assert.equal(h(encodeClassTable(t.classes)), t.table, t.name);
    assert.deepEqual(decodeClassTable(b(t.table)), t.classes, t.name);
    assert.equal(h(classRoot(ek, t.N, b(t.seatBook), t.classes)), t.root, t.name);
    assert.equal(checkClassTable(t.classes, t.N), t.check, t.name);
  }
  for (const d of v.decode) assert.deepEqual(decodeClassTable(b(d.bytes)), d.classes, d.name);
  for (const s of v.classOfSlot.slots) assert.equal(classOfSlot(v.classOfSlot.classes, s.slot)?.id ?? null, s.id, `slot ${s.slot}`);
});

function termsV2FromJson(t: any): TermsV2 {
  return {
    schema: t.schema,
    classes: t.classes,
    transferCutoff: BigInt(t.transferCutoff),
    witnesses: t.witnesses.map((w: any) => ({ key: b(w.key), notAfter: BigInt(w.notAfter), firstSlot: w.firstSlot, slotCount: w.slotCount })),
    delegates: t.delegates.map((d: any) => ({ key: b(d.key), scopes: d.scopes, notAfter: BigInt(d.notAfter) })),
    posters: t.posters.map((p: any) => ({ kind: p.kind, key: b(p.key) })),
    claimKey: b(t.claimKey),
    seatBook: b(t.seatBook),
    modules: t.modules.map(b),
    orderKey: b(t.orderKey),
    metaRef: b(t.metaRef),
  };
}

test("terms v2: encodings, decoding, the verdict and its reason", () => {
  const v = load("terms-v2.json");
  const ek = b(v.eventKey);
  for (const c of v.encodings) {
    const t = termsV2FromJson(c.terms);
    assert.equal(h(encodeTermsV2(t)), c.bytes, c.name);
    assert.deepEqual(decodeTermsV2Canonical(b(c.bytes)), t, c.name);
  }
  for (const c of [...v.encodings, ...v.raw]) {
    const r = checkTermsV2(b(c.bytes), v.N, ek, b(c.root));
    const got = r.verdict === "valid" ? { verdict: r.verdict, unsupportedClasses: r.unsupportedClasses } : { verdict: r.verdict, reason: r.reason };
    const want = c.verdict === "valid" ? { verdict: c.verdict, unsupportedClasses: c.unsupportedClasses } : { verdict: c.verdict, reason: c.reason };
    assert.equal(r.schema.toString(), c.schema, c.name);
    assert.deepEqual(got, want, c.name);
  }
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

// The same fields and forms as py/run_vectors.py's check_json_forms: a form the JSON does not write is refused by both
// readers, or the two would read one value two ways (a JSON number above 2^53, BigInt's " 5", "" and "0x10", "-0"
// and "007", which BigInt reads and the one form does not have, a digit of another script, which Python's int reads).
const JSON_FORM_FIELDS: (string | number)[][] = [
  ["event", "chainId"],
  ["event", "versions", 0, "time"],
  ["atBlock"],
  ["batches", 0, "time"],
  ["batches", 0, "blockNumber"],
  ["seats", "versionBlocks", 0],
  ["seats", "sales", 0, "block"],
];
/** A state's: chainId, atBlock, a version's block, a sale's block and a ticket's saleBlock (its index found below). */
const JSON_FORM_STATE_FIELDS: (string | number)[][] = [["chainId"], ["atBlock"], ["versions", 0, "block"], ["sales", 0, "block"], ["tickets", -1, "saleBlock"]];
/** Every one is another spelling of the field's value s, or not a decimal string at all. */
const otherForms = (s: string): unknown[] => [
  Number(s),
  true,
  [],
  ` ${s}`,
  "",
  `0x${BigInt(s).toString(16)}`,
  `0${s}`,
  `+${s}`,
  `${s}\n`,
  `١${s}`,
  "-0",
  `1${"0".repeat(78)}`,
];

test("reader v2 JSON form: chainId, times and block numbers are read only as decimal strings in the one form", () => {
  const v = load("reader-v2.json");
  const outcome = (run: () => unknown): string => {
    try {
      run();
      return "read";
    } catch (e) {
      return e instanceof CheckpointMismatch ? "contradiction" : "refused";
    }
  };
  const forms = (base: any, paths: (string | number)[][], want: string, run: (x: any) => unknown) => {
    assert.equal(outcome(() => run(base)), "read");
    for (const path of paths) {
      const at = (x: any) => path.slice(0, -1).reduce((o: any, k) => o[k], x);
      const last = path[path.length - 1]!;
      const s: string = at(base)[last];
      assert.equal(typeof s, "string", path.join("."));
      for (const form of otherForms(s)) {
        const x = JSON.parse(JSON.stringify(base));
        at(x)[last] = form;
        assert.equal(outcome(() => run(x)), want, `${path.join(".")} ${JSON.stringify(form)}`);
      }
    }
  };
  const base = v.cases.find((c: any) => c.name === "seat/ticket").input;
  forms(base, JSON_FORM_FIELDS, "refused", (x) => readEventV2(readInputV2FromJson(x)));
  // The form's two ends read: "0", and 2^256 - 1 (78 digits, the most), as the chainId and as both times.
  const top = ((1n << 256n) - 1n).toString();
  for (const [chainId, time] of [["0", top], [top, "0"]]) {
    const x = JSON.parse(JSON.stringify(base));
    x.event.chainId = chainId;
    x.event.versions[0].time = time;
    x.batches[0].time = time;
    assert.equal(outcome(() => readEventV2(readInputV2FromJson(x))), "read", `chainId ${chainId}, times ${time}`);
  }
  // A state: no reader writes one, so it is a contradiction (check 1), never a read and never a refused input.
  const c = v.resumed.find((r: any) => r.state.sales.length > 0 && r.state.tickets.some((t: any) => t.saleBlock !== null));
  const k = c.state.tickets.findIndex((t: any) => t.saleBlock !== null);
  const paths = JSON_FORM_STATE_FIELDS.map((p) => p.map((q) => (q === -1 ? k : q)));
  forms(c.state, paths, "contradiction", (x) => readEventV2FromJson(c.input, x));
});
