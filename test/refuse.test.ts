// The bytes of a signed Refuse (PROVISIONAL): what an organiser's device, a witness or a delegate hands a door by
// file or by QR, and what any door reads back. A refusal only ever refuses: the door judges its signer at each scan.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  REFUSE_FORMAT,
  REFUSE_SIZE,
  REFUSE_VERSION,
  addressOf,
  concat,
  decodeSignedRefuse,
  decodeTicketQr,
  encodeSignedRefuse,
  fromHex,
  keccakString,
  recoverRefuse,
  refuseFromText,
  refuseText,
  signRefuse,
  toHex,
  type StreamContext,
} from "../src/index.ts";

const ctx: StreamContext = { chainId: 31337n, pool: keccakString("pool").slice(12) };
const issuer = keccakString("refuse/issuer");
const message = { eventKey: keccakString("refuse/event"), slot: 0x01020304, epoch: 7 };
const signed = { message, sig: signRefuse(ctx, issuer, message) };

test("a signed Refuse is 106 bytes: format, version, eventKey, slot, epoch, signature", () => {
  assert.deepEqual([REFUSE_FORMAT, REFUSE_VERSION, REFUSE_SIZE], [0x52, 1, 106]);
  const b = encodeSignedRefuse(signed);
  assert.equal(b.length, 106);
  assert.deepEqual(b, concat(new Uint8Array([0x52, 1]), message.eventKey, new Uint8Array([1, 2, 3, 4, 0, 0, 0, 7]), signed.sig));
  const back = decodeSignedRefuse(b);
  assert.ok(back);
  assert.deepEqual(back, signed);
  assert.deepEqual(recoverRefuse(ctx, back.message, back.sig), addressOf(issuer));
});

test("as QR text it is base45, and reads back; a ticket scanner never reads it as a ticket", () => {
  const b = encodeSignedRefuse(signed);
  const text = refuseText(b);
  assert.match(text, /^[0-9A-Z $%*+\-./:]+$/);
  assert.deepEqual(refuseFromText(text), b);
  assert.equal(refuseFromText("not base45 ~"), null);
  assert.equal(decodeTicketQr(b).ok, false);
});

test("a decoder refuses another length, format or version; the encoder refuses fields out of range", () => {
  const b = encodeSignedRefuse(signed);
  const set = (at: number, v: number) => {
    const x = b.slice();
    x[at] = v;
    return x;
  };
  for (const bad of [new Uint8Array(0), b.slice(0, 105), concat(b, new Uint8Array(1)), set(0, 0x53), set(0, 1), set(1, 0), set(1, 2)]) {
    assert.equal(decodeSignedRefuse(bad), null);
  }
  assert.equal(decodeSignedRefuse("x" as unknown as Uint8Array), null);
  assert.throws(() => encodeSignedRefuse({ ...signed, message: { ...message, slot: 2 ** 32 } }), /slot/);
  assert.throws(() => encodeSignedRefuse({ ...signed, message: { ...message, epoch: -1 } }), /epoch/);
  assert.throws(() => encodeSignedRefuse({ ...signed, message: { ...message, eventKey: message.eventKey.slice(1) } }), /eventKey/);
  assert.throws(() => encodeSignedRefuse({ ...signed, sig: signed.sig.slice(1) }), /signature/);
});

test("the decoded bytes are the refusal's own: the signature is judged by the door, never by the codec", () => {
  // A signature that recovers to nobody still decodes: decoding admits or refuses nothing.
  const junk = { message, sig: new Uint8Array(64) };
  const back = decodeSignedRefuse(encodeSignedRefuse(junk));
  assert.ok(back);
  assert.equal(recoverRefuse(ctx, back.message, back.sig), null);
});

test("vectors/refuse.json (PROVISIONAL): the library reads and writes every case as pinned", () => {
  const v = JSON.parse(readFileSync(join(import.meta.dirname, "..", "vectors", "refuse.json"), "utf8"));
  assert.equal(v.status, "PROVISIONAL");
  const vctx: StreamContext = { chainId: BigInt(v.chainId), pool: fromHex(v.pool) };
  assert.ok(v.cases.length >= 3);
  for (const c of v.cases) {
    const m = { eventKey: fromHex(c.message.eventKey), slot: c.message.slot, epoch: c.message.epoch };
    const bytes = fromHex(c.bytes);
    assert.equal(toHex(encodeSignedRefuse({ message: m, sig: fromHex(c.sig) })), c.bytes, c.name);
    assert.deepEqual(decodeSignedRefuse(bytes), { message: m, sig: fromHex(c.sig) }, c.name);
    assert.equal(refuseText(bytes), c.text, c.name);
    assert.equal(toHex(recoverRefuse(vctx, m, fromHex(c.sig))!), c.signer, c.name);
  }
  assert.ok(v.refused.length >= 5);
  for (const r of v.refused) assert.equal(decodeSignedRefuse(fromHex(r.bytes)), null, r.name);
});
