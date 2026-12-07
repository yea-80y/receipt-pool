// JSON forms used by the vector files: bytes as 0x-hex, 64-bit and larger integers as decimal
// strings, everything else as JSON numbers, booleans and null.

import {
  fromHex,
  toHex,
  type DoorPins,
  type DoorPolicy,
  type DoorSync,
  type ReadInput,
  type ReadResult,
  type SignedRefuse,
  type SlotOpening,
  type SlotState,
  type Verdict,
} from "../../src/index.ts";

export type J = null | boolean | number | string | J[] | { [k: string]: J };

const h = toHex;
const b = (x: string) => fromHex(x);

export function stateToJson(s: SlotState): J {
  return { n: s.n, v: s.v, status: s.status, owner: h(s.owner), flags: s.flags };
}

export function openingsToJson(slots: SlotOpening[]): J {
  return slots.map((s) => ({ index: s.index, secret: h(s.secret), attrs: h(s.attrs) }));
}

export function openingsFromJson(j: any): SlotOpening[] {
  return j.map((s: any) => ({ index: s.index, secret: b(s.secret), attrs: b(s.attrs) }));
}

export function readInputToJson(x: ReadInput): J {
  const e = x.event;
  return {
    event: {
      chainId: e.chainId.toString(),
      pool: h(e.pool),
      eventKey: h(e.eventKey),
      N: e.N,
      root: h(e.root),
      cancelled: e.cancelled,
      cancelledFromBatch: e.cancelledFromBatch,
      versions: e.versions.map((v) => ({ terms: h(v.terms), fromBatch: v.fromBatch, time: v.time.toString() })),
      keys: e.keys.map((k) => ({ key: h(k.key), fromBatch: k.fromBatch })),
    },
    count: x.count,
    batches: x.batches.map((bt) => ({
      index: bt.index,
      root: h(bt.root),
      time: bt.time.toString(),
      payload: bt.payload ? h(bt.payload) : null,
    })),
    slots: openingsToJson(x.slots),
  };
}

export function readInputFromJson(j: any): ReadInput {
  const e = j.event;
  return {
    event: {
      chainId: BigInt(e.chainId),
      pool: b(e.pool),
      eventKey: b(e.eventKey),
      N: e.N,
      root: b(e.root),
      cancelled: e.cancelled,
      cancelledFromBatch: e.cancelledFromBatch,
      versions: e.versions.map((v: any) => ({ terms: b(v.terms), fromBatch: v.fromBatch, time: BigInt(v.time) })),
      keys: e.keys.map((k: any) => ({ key: b(k.key), fromBatch: k.fromBatch })),
    },
    count: j.count,
    batches: j.batches.map((bt: any) => ({
      index: bt.index,
      root: b(bt.root),
      time: BigInt(bt.time),
      payload: bt.payload === null ? null : b(bt.payload),
    })),
    slots: openingsFromJson(j.slots),
  };
}

export function readResultToJson(r: ReadResult): J {
  return {
    start: r.start,
    evaluatedTo: r.evaluatedTo,
    eventUnsupportedFrom: r.eventUnsupportedFrom,
    missingFrom: r.missingFrom,
    slots: r.slots.map((s) => ({
      index: s.index,
      group: s.group,
      view: (s.view.kind === "state"
        ? { kind: "state", state: stateToJson(s.view.state) }
        : { kind: s.view.kind, from: s.view.from }) as J,
      lastTouch: s.lastTouch,
    })),
    applied: r.applied.map((a) => ({
      batch: a.batch,
      offset: a.offset,
      slot: a.slot,
      rule: a.rule,
      signer: h(a.signer),
      after: stateToJson(a.after),
    })),
  };
}

export function pinsToJson(p: DoorPins): J {
  return {
    chainId: p.chainId.toString(),
    pool: h(p.pool),
    registry: h(p.registry),
    eventKey: h(p.eventKey),
    account: h(p.account),
    N: p.N,
    root: h(p.root),
    versions: p.versions.map(h),
    keys: p.keys.map((k) => ({ key: h(k.key), fromBatch: k.fromBatch })),
  };
}

export function pinsFromJson(j: any): DoorPins {
  return {
    chainId: BigInt(j.chainId),
    pool: b(j.pool),
    registry: b(j.registry),
    eventKey: b(j.eventKey),
    account: b(j.account),
    N: j.N,
    root: b(j.root),
    versions: j.versions.map(b),
    keys: j.keys.map((k: any) => ({ key: b(k.key), fromBatch: k.fromBatch })),
  };
}

export function syncToJson(s: DoorSync): J {
  const r = readInputToJson({ event: s.event, count: s.count, batches: s.batches, slots: [] }) as any;
  return {
    event: r.event,
    count: r.count,
    batches: r.batches,
    syncTime: s.syncTime.toString(),
    deviceTimeAtSync: s.deviceTimeAtSync.toString(),
    latestBlockTime: s.latestBlockTime === null ? null : s.latestBlockTime.toString(),
  };
}

export function syncFromJson(j: any): DoorSync {
  const r = readInputFromJson({ ...j, slots: [] });
  return {
    event: r.event,
    count: r.count,
    batches: r.batches,
    syncTime: BigInt(j.syncTime),
    deviceTimeAtSync: BigInt(j.deviceTimeAtSync),
    latestBlockTime: j.latestBlockTime === null ? null : BigInt(j.latestBlockTime),
  };
}

export function refusalsToJson(rs: SignedRefuse[]): J {
  return rs.map((r) => ({
    message: { eventKey: h(r.message.eventKey), slot: r.message.slot, epoch: r.message.epoch },
    sig: h(r.sig),
  }));
}

export function refusalsFromJson(j: any): SignedRefuse[] {
  return j.map((r: any) => ({
    message: { eventKey: b(r.message.eventKey), slot: r.message.slot, epoch: r.message.epoch },
    sig: b(r.sig),
  }));
}

export function verdictToJson(v: Verdict): J {
  return {
    result: v.result,
    reason: v.reason,
    slot: v.slot,
    listNotFinal: v.listNotFinal,
    syncStale: v.syncStale,
    syncAge: v.syncAge.toString(),
    clockWarning: v.clockWarning,
    eventChanged: v.eventChanged,
    liveSkew: v.liveSkew === null ? null : v.liveSkew.toString(),
  };
}

export function policyToJson(p: DoorPolicy): J {
  return { liveOnly: p.liveOnly, liveTolerance: p.liveTolerance.toString() };
}

export function policyFromJson(j: any): DoorPolicy {
  return { liveOnly: j.liveOnly, liveTolerance: BigInt(j.liveTolerance) };
}

/** Stable JSON text: 2-space indent, trailing newline. */
export function stringify(x: J): string {
  return JSON.stringify(x, null, 2) + "\n";
}
