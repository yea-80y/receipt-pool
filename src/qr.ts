// Ticket QR payload (94, 102, 202 or 210 bytes):
//   0        version = 1
//   1        parts: bit 0 = promise present; bit 1 = live code; other bits 0
//   2-5      first 4 bytes of eventKey (picks the event on a multi-event scanner; not trusted)
//   6-9      slot (uint32, big-endian)
//   10-29    owner
//   30-93    the owner's signature (EIP-2098): DoorPass, or DoorPassLive when the live bit is set
//   -- if promise present --
//   +0       epoch (uint32)
//   +4       ref
//   +36      expiresAt (uint64)
//   +44      Promise signature (EIP-2098)
//   -- if live code (always last) --
//   +0       at (uint64, unix seconds): the time the owner signed this code
// Carried as base45 text (RFC 9285) in QR alphanumeric mode.

import { assertLength, concat, readU32BE, readUintBE, uintBE, type Bytes } from "./bytes.ts";
import { base45Decode, base45Encode } from "./base45.ts";

export const QR_VERSION = 1;
export const QR_SIZE = 94;
export const QR_PROMISE_SIZE = 108;
export const QR_LIVE_SIZE = 8;
export const QR_SIZE_WITH_PROMISE = QR_SIZE + QR_PROMISE_SIZE; // 202
export const QR_PART_PROMISE = 1;
export const QR_PART_LIVE = 2;
const KNOWN_PARTS = QR_PART_PROMISE | QR_PART_LIVE;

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
  /** DoorPass signature, or DoorPassLive signature when `liveAt` is set. */
  doorPassSig: Bytes;
  promise: QrPromise | null;
  /** A live code's signing time; null for a static code. */
  liveAt: bigint | null;
}

/** The length a payload must have for its parts byte. */
export function qrLength(parts: number): number {
  return QR_SIZE + (parts & QR_PART_PROMISE ? QR_PROMISE_SIZE : 0) + (parts & QR_PART_LIVE ? QR_LIVE_SIZE : 0);
}

export function encodeTicketQr(q: {
  eventKey: Bytes;
  slot: number;
  owner: Bytes;
  doorPassSig: Bytes;
  promise?: QrPromise | null;
  liveAt?: bigint | null;
}): Bytes {
  assertLength(q.eventKey, 32, "eventKey");
  assertLength(q.owner, 20, "owner");
  assertLength(q.doorPassSig, 64, "DoorPass signature");
  const live = q.liveAt !== undefined && q.liveAt !== null;
  const parts = (q.promise ? QR_PART_PROMISE : 0) | (live ? QR_PART_LIVE : 0);
  const out: Bytes[] = [new Uint8Array([QR_VERSION, parts]), q.eventKey.slice(0, 4), uintBE(q.slot, 4), q.owner, q.doorPassSig];
  if (q.promise) {
    assertLength(q.promise.ref, 32, "promise ref");
    assertLength(q.promise.sig, 64, "Promise signature");
    out.push(uintBE(q.promise.epoch, 4), q.promise.ref, uintBE(q.promise.expiresAt, 8), q.promise.sig);
  }
  if (live) out.push(uintBE(q.liveAt!, 8));
  return concat(...out);
}

export type QrDecode = { ok: true; qr: TicketQr } | { ok: false; reason: string };

/** Scanner check (1): version 1, no unknown parts bits, and the length its parts give (94, 102, 202 or 210). */
export function decodeTicketQr(b: Bytes): QrDecode {
  if (!(b instanceof Uint8Array)) return { ok: false, reason: "not bytes" };
  if (b.length < 2) return { ok: false, reason: "wrong length" };
  if (b[0] !== QR_VERSION) return { ok: false, reason: "unknown version" };
  const parts = b[1]!;
  if ((parts & ~KNOWN_PARTS) !== 0) return { ok: false, reason: "unknown parts bits" };
  if (b.length !== qrLength(parts)) return { ok: false, reason: "parts do not match length" };
  const hasPromise = (parts & QR_PART_PROMISE) !== 0;
  const p = QR_SIZE;
  const qr: TicketQr = {
    eventKeyPrefix: b.slice(2, 6),
    slot: readU32BE(b, 6),
    owner: b.slice(10, 30),
    doorPassSig: b.slice(30, 94),
    promise: hasPromise
      ? {
          epoch: readU32BE(b, p),
          ref: b.slice(p + 4, p + 36),
          expiresAt: readUintBE(b, p + 36, 8),
          sig: b.slice(p + 44, p + 108),
        }
      : null,
    liveAt: (parts & QR_PART_LIVE) !== 0 ? readUintBE(b, b.length - QR_LIVE_SIZE, 8) : null,
  };
  return { ok: true, qr };
}

/** The text a QR carries for a payload: base45, QR alphanumeric mode. */
export function ticketQrText(payload: Bytes): string {
  return base45Encode(payload);
}

/** A scanned QR's text back to payload bytes; null when it is not base45. */
export function ticketQrFromText(text: string): Bytes | null {
  return base45Decode(text);
}
