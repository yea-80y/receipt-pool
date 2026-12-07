// EIP-712 typed data for the five signed types. Domain {name "Receipt Pool", version "1",
// chainId, verifyingContract = the stream}. Hand-written: the struct shapes are fixed.

import { concat, type Bytes } from "./bytes.ts";
import { H, addr, b32, keccak256, keccakString, u256, u32, u64, u8 } from "./hash.ts";
import { EIP712_NAME, EIP712_VERSION } from "./domains.ts";
import { recoverDigest, signDigest } from "./sig.ts";
import type { StreamContext } from "./tags.ts";

export const TYPES = {
  EIP712Domain: "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
  Entry: "Entry(bytes32 eventKey,bytes32 tag,uint8 kind,uint8 flags,address owner,bytes32 ref)",
  Promise: "Promise(bytes32 eventKey,uint32 slot,uint32 epoch,address owner,bytes32 ref,uint64 expiresAt)",
  DoorPass: "DoorPass(bytes32 eventKey,uint32 slot,address owner)",
  DoorPassLive: "DoorPassLive(bytes32 eventKey,uint32 slot,address owner,uint64 at)",
  Refuse: "Refuse(bytes32 eventKey,uint32 slot,uint32 epoch)",
} as const;

export const TYPEHASH = {
  EIP712Domain: keccakString(TYPES.EIP712Domain),
  Entry: keccakString(TYPES.Entry),
  Promise: keccakString(TYPES.Promise),
  DoorPass: keccakString(TYPES.DoorPass),
  DoorPassLive: keccakString(TYPES.DoorPassLive),
  Refuse: keccakString(TYPES.Refuse),
} as const;

export function domainSeparator(ctx: StreamContext): Bytes {
  return H(
    TYPEHASH.EIP712Domain,
    keccakString(EIP712_NAME),
    keccakString(EIP712_VERSION),
    u256(ctx.chainId),
    addr(ctx.pool),
  );
}

export function typedDigest(ctx: StreamContext, structHash: Bytes): Bytes {
  return keccak256(concat(new Uint8Array([0x19, 0x01]), domainSeparator(ctx), b32(structHash)));
}

export interface EntryMessage {
  eventKey: Bytes;
  tag: Bytes;
  kind: number;
  flags: number;
  owner: Bytes;
  ref: Bytes;
}

export interface PromiseMessage {
  eventKey: Bytes;
  slot: number;
  epoch: number;
  owner: Bytes;
  ref: Bytes;
  expiresAt: bigint;
}

export interface DoorPassMessage {
  eventKey: Bytes;
  slot: number;
  owner: Bytes;
}

/** A live door code: the owner signs it again every few seconds; `at` is unix seconds. */
export interface DoorPassLiveMessage {
  eventKey: Bytes;
  slot: number;
  owner: Bytes;
  at: bigint;
}

export interface RefuseMessage {
  eventKey: Bytes;
  slot: number;
  epoch: number;
}

export function entryStructHash(m: EntryMessage): Bytes {
  return H(TYPEHASH.Entry, b32(m.eventKey), b32(m.tag), u8(m.kind), u8(m.flags), addr(m.owner), b32(m.ref));
}

export function promiseStructHash(m: PromiseMessage): Bytes {
  return H(
    TYPEHASH.Promise,
    b32(m.eventKey),
    u32(m.slot),
    u32(m.epoch),
    addr(m.owner),
    b32(m.ref),
    u64(m.expiresAt),
  );
}

export function doorPassStructHash(m: DoorPassMessage): Bytes {
  return H(TYPEHASH.DoorPass, b32(m.eventKey), u32(m.slot), addr(m.owner));
}

export function doorPassLiveStructHash(m: DoorPassLiveMessage): Bytes {
  return H(TYPEHASH.DoorPassLive, b32(m.eventKey), u32(m.slot), addr(m.owner), u64(m.at));
}

export function refuseStructHash(m: RefuseMessage): Bytes {
  return H(TYPEHASH.Refuse, b32(m.eventKey), u32(m.slot), u32(m.epoch));
}

export const entryDigest = (ctx: StreamContext, m: EntryMessage) => typedDigest(ctx, entryStructHash(m));
export const promiseDigest = (ctx: StreamContext, m: PromiseMessage) => typedDigest(ctx, promiseStructHash(m));
export const doorPassDigest = (ctx: StreamContext, m: DoorPassMessage) => typedDigest(ctx, doorPassStructHash(m));
export const doorPassLiveDigest = (ctx: StreamContext, m: DoorPassLiveMessage) =>
  typedDigest(ctx, doorPassLiveStructHash(m));
export const refuseDigest = (ctx: StreamContext, m: RefuseMessage) => typedDigest(ctx, refuseStructHash(m));

export const signPromise = (ctx: StreamContext, key: Bytes, m: PromiseMessage) => signDigest(key, promiseDigest(ctx, m));
export const signDoorPass = (ctx: StreamContext, key: Bytes, m: DoorPassMessage) =>
  signDigest(key, doorPassDigest(ctx, m));
export const signDoorPassLive = (ctx: StreamContext, key: Bytes, m: DoorPassLiveMessage) =>
  signDigest(key, doorPassLiveDigest(ctx, m));
export const signRefuse = (ctx: StreamContext, key: Bytes, m: RefuseMessage) => signDigest(key, refuseDigest(ctx, m));

export const recoverPromise = (ctx: StreamContext, m: PromiseMessage, sig: Bytes) =>
  recoverDigest(promiseDigest(ctx, m), sig);
export const recoverDoorPass = (ctx: StreamContext, m: DoorPassMessage, sig: Bytes) =>
  recoverDigest(doorPassDigest(ctx, m), sig);
export const recoverDoorPassLive = (ctx: StreamContext, m: DoorPassLiveMessage, sig: Bytes) =>
  recoverDigest(doorPassLiveDigest(ctx, m), sig);
export const recoverRefuse = (ctx: StreamContext, m: RefuseMessage, sig: Bytes) =>
  recoverDigest(refuseDigest(ctx, m), sig);
