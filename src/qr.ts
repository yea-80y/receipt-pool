// Ticket QR payload (QR byte mode): 94 bytes, or 202 with a promise.
//   0        version = 1
//   1        parts: bit 0 = promise present; other bits 0
//   2-5      first 4 bytes of eventKey (picks the event on a multi-event scanner; not trusted)
//   6-9      slot (uint32, big-endian)
//   10-29    owner
//   30-93    DoorPass signature by owner (EIP-2098)
//   -- if promise present --
//   94-97    epoch (uint32)
//   98-129   ref
//   130-137  expiresAt (uint64)
//   138-201  Promise signature (EIP-2098)

import { assertLength, concat, readU32BE, readUintBE, uintBE, type Bytes } from "./bytes.ts";

export const QR_VERSION = 1;
export const QR_SIZE = 94;
export const QR_SIZE_WITH_PROMISE = 202;
export const QR_PART_PROMISE = 1;

export interface QrPromise {
  epoch: number;
  ref: Bytes;
  expiresAt: bigint;
  sig: Bytes;
}

export interface TicketQr {
  eventKeyPrefix: Bytes; // 4 bytes
  slot: number;
  owner: Bytes;
  doorPassSig: Bytes;
  promise: QrPromise | null;
}

export function encodeTicketQr(q: {
  eventKey: Bytes;
  slot: number;
  owner: Bytes;
  doorPassSig: Bytes;
  promise?: QrPromise | null;
}): Bytes {
  assertLength(q.eventKey, 32, "eventKey");
  assertLength(q.owner, 20, "owner");
  assertLength(q.doorPassSig, 64, "DoorPass signature");
  const base = concat(
    new Uint8Array([QR_VERSION, q.promise ? QR_PART_PROMISE : 0]),
    q.eventKey.slice(0, 4),
    uintBE(q.slot, 4),
    q.owner,
    q.doorPassSig,
  );
  if (!q.promise) return base;
  assertLength(q.promise.ref, 32, "promise ref");
  assertLength(q.promise.sig, 64, "Promise signature");
  return concat(base, uintBE(q.promise.epoch, 4), q.promise.ref, uintBE(q.promise.expiresAt, 8), q.promise.sig);
}

export type QrDecode = { ok: true; qr: TicketQr } | { ok: false; reason: string };

/** Scanner check (1): length 94 or 202, version 1, no unknown parts bits, the promise bit matching the length. */
export function decodeTicketQr(b: Bytes): QrDecode {
  if (!(b instanceof Uint8Array)) return { ok: false, reason: "not bytes" };
  if (b.length !== QR_SIZE && b.length !== QR_SIZE_WITH_PROMISE) return { ok: false, reason: "wrong length" };
  if (b[0] !== QR_VERSION) return { ok: false, reason: "unknown version" };
  const parts = b[1]!;
  if ((parts & ~QR_PART_PROMISE) !== 0) return { ok: false, reason: "unknown parts bits" };
  const hasPromise = (parts & QR_PART_PROMISE) !== 0;
  if (hasPromise !== (b.length === QR_SIZE_WITH_PROMISE)) return { ok: false, reason: "parts do not match length" };
  const qr: TicketQr = {
    eventKeyPrefix: b.slice(2, 6),
    slot: readU32BE(b, 6),
    owner: b.slice(10, 30),
    doorPassSig: b.slice(30, 94),
    promise: hasPromise
      ? {
          epoch: readU32BE(b, 94),
          ref: b.slice(98, 130),
          expiresAt: readUintBE(b, 130, 8),
          sig: b.slice(138, 202),
        }
      : null,
  };
  return { ok: true, qr };
}
