// A signed Refuse as bytes (PROVISIONAL: may change before it freezes): what an organiser's device, a delegate with
// VOID or the witness that signed a promise hands a door, by file or as a QR, so that doors and devices by different
// makers can pass one to another. A refusal can only refuse; which signer counts is the door's rule (§7.7), judged at
// every scan against the terms in force, never here.
//
//   0        format = 0x52 (a signed Refuse; a ticket QR begins with its version, 1)
//   1        version = 1
//   2-33     eventKey
//   34-37    slot (uint32, big-endian)
//   38-41    epoch (uint32, big-endian)
//   42-105   signature (compact, §4.10) over Refuse(eventKey, slot, epoch)
// Carried in a QR as base45 text (RFC 9285), as a ticket is.

import { assertLength, concat, readU32BE, uintBE, type Bytes } from "./bytes.ts";
import { base45Decode, base45Encode } from "./base45.ts";
import type { SignedRefuse } from "./door.ts";

export const REFUSE_FORMAT = 0x52;
export const REFUSE_VERSION = 1;
export const REFUSE_SIZE = 106;

function u32(n: number, what: string): Bytes {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`${what} out of uint32 range`);
  return uintBE(n, 4);
}

export function encodeSignedRefuse(r: SignedRefuse): Bytes {
  assertLength(r.message.eventKey, 32, "eventKey");
  assertLength(r.sig, 64, "Refuse signature");
  return concat(new Uint8Array([REFUSE_FORMAT, REFUSE_VERSION]), r.message.eventKey, u32(r.message.slot, "slot"), u32(r.message.epoch, "epoch"), r.sig);
}

/** Strict: exactly 106 bytes of format 0x52, version 1. Null otherwise. The signature is not judged here. */
export function decodeSignedRefuse(b: Bytes): SignedRefuse | null {
  if (!(b instanceof Uint8Array) || b.length !== REFUSE_SIZE || b[0] !== REFUSE_FORMAT || b[1] !== REFUSE_VERSION) return null;
  return {
    message: { eventKey: b.slice(2, 34), slot: readU32BE(b, 34), epoch: readU32BE(b, 38) },
    sig: b.slice(42, 106),
  };
}

/** The text a QR carries for a signed Refuse: base45, QR alphanumeric mode. */
export function refuseText(bytes: Bytes): string {
  return base45Encode(bytes);
}

/** A scanned QR's text back to bytes; null when it is not base45. Decode the bytes with `decodeSignedRefuse`. */
export function refuseFromText(text: string): Bytes | null {
  return base45Decode(text);
}
