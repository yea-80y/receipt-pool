// vectors/refuse.json: the bytes of a signed Refuse (src/refuse.ts), PROVISIONAL: may change before it freezes. Every
// key is a test key from a public label.

import { concat, encodeSignedRefuse, recoverRefuse, refuseText, signRefuse, toHex, type Bytes } from "../../src/index.ts";
import { CTX, TEST_CHAIN_ID, TEST_POOL, testBytes32, testKey } from "./fixtures.ts";
import type { J } from "./json.ts";

const h = toHex;

export function refuseVectors(): J {
  const ek = testBytes32("refuse/event");
  const cases = [
    { name: "issuer key, a ticket owned on chain at epoch 0", who: testKey("issuer"), slot: 0, epoch: 0 },
    { name: "delegate with VOID, a reissued ticket", who: testKey("delegate-void"), slot: 4097, epoch: 3 },
    { name: "a witness refusing its own promise, the last slot a uint32 holds", who: testKey("witness"), slot: 0xffffffff, epoch: 0 },
    { name: "largest epoch", who: testKey("issuer"), slot: 12, epoch: 0xffffffff },
  ].map((c) => {
    const message = { eventKey: ek, slot: c.slot, epoch: c.epoch };
    const sig = signRefuse(CTX, c.who.priv, message);
    const bytes = encodeSignedRefuse({ message, sig });
    const signer = recoverRefuse(CTX, message, sig);
    if (!signer || h(signer) !== h(c.who.addr)) throw new Error(`refuse vector ${c.name}: signer`);
    return { name: c.name, message: { eventKey: h(ek), slot: c.slot, epoch: c.epoch }, signer: h(c.who.addr), sig: h(sig), bytes: h(bytes), text: refuseText(bytes) };
  });
  const good = encodeSignedRefuse({ message: { eventKey: ek, slot: 0, epoch: 0 }, sig: signRefuse(CTX, testKey("issuer").priv, { eventKey: ek, slot: 0, epoch: 0 }) });
  const set = (at: number, v: number): Bytes => {
    const x = good.slice();
    x[at] = v;
    return x;
  };
  const refused = [
    { name: "empty", bytes: new Uint8Array(0) },
    { name: "105 bytes", bytes: good.slice(0, 105) },
    { name: "107 bytes", bytes: concat(good, new Uint8Array(1)) },
    { name: "format 0x01 (a ticket QR's version byte)", bytes: set(0, 0x01) },
    { name: "format 0x53", bytes: set(0, 0x53) },
    { name: "version 0", bytes: set(1, 0) },
    { name: "version 2", bytes: set(1, 2) },
  ].map((r) => ({ name: r.name, bytes: h(r.bytes) }));
  return {
    status: "PROVISIONAL",
    about:
      "A signed Refuse as bytes: 0x52, version 1, eventKey (32), slot (uint32 BE), epoch (uint32 BE), the compact Refuse signature (64); 106 bytes, as base45 text in a QR. `refused`: bytes a decoder must not read.",
    chainId: TEST_CHAIN_ID.toString(),
    pool: h(TEST_POOL),
    cases,
    refused,
  };
}
