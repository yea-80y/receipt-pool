// The door, as one lead device: it holds k_E, reads the chain itself and applies the reader rule,
// then runs the scanner checks on a ticket QR. Nothing a third party sends it can admit anyone:
// signers come only from what the door pass pins or the organiser accepted on the device.

import { equal, type Bytes } from "./bytes.ts";
import { recoverDoorPass, recoverDoorPassLive, recoverPromise, recoverRefuse, type RefuseMessage } from "./eip712.ts";
import { decodeTicketQr } from "./qr.ts";
import {
  readEvent,
  versionPin,
  type AccountKey,
  type EventSnapshot,
  type ReadResult,
  type ReaderState,
  type RegistryVersion,
  type StreamBatch,
} from "./reader.ts";
import { SCOPE, checkTerms, classOf, delegateLimit, type TermsV1 } from "./terms.ts";
import { classIdOf, type SlotOpening } from "./slots.ts";
import type { StreamContext } from "./tags.ts";

/**
 * What the door pass pins. Versions and keys are pinned as prefixes of the registry's lists.
 * `registry` is the contract the caller syncs from; `account` is bound through eventKey
 * (H(chainId, registry, account, salt)), so a sync from the pinned registry at this eventKey is
 * this account's event. Neither is compared here.
 */
export interface DoorPins {
  chainId: bigint;
  pool: Bytes;
  registry: Bytes;
  eventKey: Bytes;
  account: Bytes;
  N: number;
  root: Bytes;
  /** versionPin() of each accepted terms version, in order. */
  versions: Bytes[];
  /** Accepted account keys, in order. */
  keys: AccountKey[];
}

export interface SignedRefuse {
  message: RefuseMessage;
  sig: Bytes;
}

export interface DoorSync {
  /** The registry snapshot at one finalised block (two RPC operators agreeing). */
  event: EventSnapshot;
  /** stream count at that block. */
  count: number;
  batches: StreamBatch[];
  /** Time of the finalised block the sync read. */
  syncTime: bigint;
  /** The device clock when it synced. */
  deviceTimeAtSync: bigint;
  /** Time of the latest block both operators showed at sync (only to check the device clock); null if none. */
  latestBlockTime: bigint | null;
}

/**
 * The door's own policy, set from the pass and changeable by the organiser on the lead device. Nothing
 * here can admit a ticket the checks refuse; it can only hold back an admission.
 */
export interface DoorPolicy {
  /** Admit only live codes; a static code gets "live code needed". */
  liveOnly: boolean;
  /** How far a live code's time may be from the device clock, either way, in seconds. */
  liveTolerance: bigint;
}

export const DEFAULT_DOOR_POLICY: Readonly<DoorPolicy> = Object.freeze({ liveOnly: false, liveTolerance: 90n });

/**
 * admit: green. refuse: red. cannot-confirm: grey, staff decide. retry: amber, the holder can show
 * another code (a live one, or a fresh one); never an admission attempt.
 */
export type VerdictResult = "admit" | "refuse" | "cannot-confirm" | "retry";

export type VerdictReason =
  | "on-chain"
  | "by-promise"
  | "unreadable"
  | "other-event"
  | "no-ticket"
  | "event-cancelled"
  | "unsupported"
  | "unverified"
  | "event-changed"
  | "bad-signature"
  | "refused-by-organiser"
  | "another-owner"
  | "already-in"
  | "live-code-needed"
  | "code-out-of-date";

export interface Verdict {
  result: VerdictResult;
  reason: VerdictReason;
  slot: number | null;
  /** Annotations every verdict carries. */
  listNotFinal: boolean;
  /** At sync, the finalised block was more than 30 minutes from the device clock. */
  syncStale: boolean;
  /** Seconds since the device synced, by its own clock. */
  syncAge: bigint;
  /**
   * At sync, the device clock was more than 30 seconds from the latest block's time; null when the sync read no
   * latest block, so the clock was not checked.
   */
  clockWarning: boolean | null;
  eventChanged: boolean;
  /** For a live code: its time minus the device clock, in seconds. */
  liveSkew: bigint | null;
}

/** More than this between the finalised block's time and the device clock at sync: "cannot confirm this is current". */
export const SYNC_STALE_SECONDS = 30n * 60n;
/** More than this between the device clock and the latest block's time at sync: "check this device's clock". */
export const CLOCK_WARNING_SECONDS = 30n;

export interface DoorView {
  pins: DoorPins;
  ctx: StreamContext;
  read: ReadResult;
  /** First batch index of a registry change the pins do not cover; null if none. */
  unpinnedFrom: number | null;
  /** The pass pins versions or keys the chain does not show: the sync is older than the pass. */
  hidden: boolean;
  /** Terms in force for the door: the latest pinned version's, or null if it is not VALID. */
  terms: TermsV1 | null;
  termsTime: bigint;
  /** The last pinned key, also when the chain the device synced does not show it yet. */
  currentKey: Bytes | null;
  /**
   * The same, from every version and key the chain shows, pinned or not. Used ONLY to answer
   * "cannot confirm", never to admit.
   */
  snapshot: { read: ReadResult; terms: TermsV1 | null; termsTime: bigint; currentKey: Bytes | null };
  cancelled: boolean;
  syncTime: bigint;
  deviceTimeAtSync: bigint;
  latestBlockTime: bigint | null;
  slots: Map<number, SlotOpening>;
}

/**
 * Checkpoints to resume from: the read under the accepted versions and keys, and (when they differ)
 * the read under everything the chain showed. Both come from an earlier view's `read.resume` and
 * `snapshot.read.resume`.
 *
 * When the organiser accepts everything the chain showed, the shown checkpoint becomes the accepted one:
 * pass `{ pinned: old.snapshot.read.resume }`. Accepting only part of it means reading from the start;
 * that is not a failed check. A checkpoint that no longer fits throws `CheckpointMismatch`.
 */
export interface DoorResume {
  pinned: ReaderState;
  shown?: ReaderState;
}

function pinnedPrefix<T>(chain: T[], pins: T[], same: (a: T, b: T) => boolean): number {
  let k = 0;
  while (k < chain.length && k < pins.length && same(chain[k]!, pins[k]!)) k++;
  return k;
}

/**
 * Builds the door's view from a sync. Only pinned versions and keys are used. A registry change
 * the pins do not cover is reported (unpinnedFrom) and never used until the organiser accepts it.
 */
export function buildDoorView(pins: DoorPins, sync: DoorSync, slots: SlotOpening[], resume?: DoorResume): DoorView {
  const ev = sync.event;
  // Every opening: a duplicate slotHash is read through the event's lowest index, which a subset could miss.
  if (slots.length !== pins.N) throw new Error("the door needs every slot's opening");
  if (
    ev.chainId !== pins.chainId ||
    !equal(ev.pool, pins.pool) ||
    !equal(ev.eventKey, pins.eventKey) ||
    ev.N !== pins.N ||
    !equal(ev.root, pins.root)
  ) {
    throw new Error("sync is for another event than the pass pins");
  }
  const pv = pinnedPrefix(
    ev.versions.map(versionPin),
    pins.versions,
    (a, b) => equal(a, b),
  );
  const pk = pinnedPrefix(ev.keys, pins.keys, (a, b) => equal(a.key, b.key) && a.fromBatch === b.fromBatch);
  if (pv === 0) throw new Error("the pass pins no terms version of this event");
  const unpinned: number[] = [];
  if (pv < ev.versions.length) unpinned.push(ev.versions[pv]!.fromBatch);
  if (pk < ev.keys.length) unpinned.push(ev.keys[pk]!.fromBatch);
  // Extra pins the chain does not show (a hidden change): the chain view cannot confirm what the pass knows.
  const hidden = pins.versions.length > pv || pins.keys.length > pk;
  if (hidden) unpinned.push(0);

  const termsOf = (versions: RegistryVersion[], keys: AccountKey[]) => {
    const latest = versions[versions.length - 1]!;
    const verdict = checkTerms(latest.terms, ev.N);
    return {
      terms: verdict.valid ? verdict.terms : null,
      termsTime: latest.time,
      currentKey: keys.length ? keys[keys.length - 1]!.key : null,
    };
  };
  const versions = ev.versions.slice(0, pv);
  const keys = ev.keys.slice(0, pk);
  const read = readEvent({ event: { ...ev, versions, keys }, count: sync.count, batches: sync.batches, slots }, resume?.pinned);
  const pinned = termsOf(versions, keys);
  // A key the pass pins and the sync does not show yet is still the organiser's accepted key.
  if (pins.keys.length > pk) pinned.currentKey = pins.keys[pins.keys.length - 1]!.key;
  const showsMore = pv < ev.versions.length || pk < ev.keys.length;
  const snapshot = showsMore
    ? {
        read: readEvent({ event: ev, count: sync.count, batches: sync.batches, slots }, resume?.shown ?? resume?.pinned),
        ...termsOf(ev.versions, ev.keys),
      }
    : { read, ...pinned };
  return {
    pins,
    ctx: { chainId: pins.chainId, pool: pins.pool },
    read,
    unpinnedFrom: unpinned.length ? Math.min(...unpinned) : null,
    hidden,
    ...pinned,
    snapshot,
    cancelled: ev.cancelled,
    syncTime: sync.syncTime,
    deviceTimeAtSync: sync.deviceTimeAtSync,
    latestBlockTime: sync.latestBlockTime,
    slots: new Map(slots.map((s) => [s.index, s])),
  };
}

/** Which signers are in force: the door's pinned view, or (grey-only) what the chain shows. */
interface SignerView {
  terms: TermsV1 | null;
  termsTime: bigint;
  currentKey: Bytes | null;
}

/** A refusal for (slot, epoch) counts if its signer is in force at the device time. */
function refusalCounts(
  view: DoorView,
  under: SignerView,
  refusals: SignedRefuse[],
  slot: number,
  epoch: number,
  deviceTime: bigint,
  promiseSigner: Bytes | null,
  promiseEpoch: number | null,
): boolean {
  for (const r of refusals) {
    const m = r.message;
    if (!equal(m.eventKey, view.pins.eventKey) || m.slot !== slot || m.epoch !== epoch) continue;
    const signer = recoverRefuse(view.ctx, m, r.sig);
    if (!signer) continue;
    if (under.currentKey && equal(signer, under.currentKey)) return true;
    if (
      under.terms &&
      under.terms.delegates.some(
        (d) =>
          equal(d.key, signer) &&
          (d.scopes & SCOPE.VOID) !== 0 &&
          deviceTime <= delegateLimit(d, under.termsTime),
      )
    ) {
      return true;
    }
    if (promiseSigner && promiseEpoch === epoch && equal(signer, promiseSigner)) return true;
  }
  return false;
}

/**
 * Scanner checks, in order. Does not record the admission: the caller adds the slot to
 * `admitted` when it shows green (one admission per slot).
 */
export function checkTicket(
  view: DoorView,
  qrBytes: Bytes,
  opts: { deviceTime: bigint; refusals: SignedRefuse[]; admitted: ReadonlySet<number>; policy?: DoorPolicy },
): Verdict {
  const { deviceTime } = opts;
  const policy = opts.policy ?? DEFAULT_DOOR_POLICY;
  const abs = (x: bigint) => (x < 0n ? -x : x);
  // Under an unpinned change the later cut-off of the two views; terms that are not VALID, or a version the sync
  // does not show, give no cut-off, so the list cannot be final. The note only ever adds caution.
  const pinnedCutoff = view.terms?.transferCutoff ?? 0n;
  const shownCutoff = view.unpinnedFrom !== null ? (view.snapshot.terms?.transferCutoff ?? 0n) : 0n;
  const transferCutoff = shownCutoff > pinnedCutoff ? shownCutoff : pinnedCutoff;
  const cutoffUnknown =
    view.terms === null || view.hidden || (view.unpinnedFrom !== null && view.snapshot.terms === null);
  // Facts of the sync, kept with it: a door that goes offline after syncing does not turn every verdict grey.
  const notes = {
    listNotFinal: cutoffUnknown || !(view.syncTime > transferCutoff),
    syncStale: abs(view.deviceTimeAtSync - view.syncTime) > SYNC_STALE_SECONDS,
    syncAge: deviceTime - view.deviceTimeAtSync,
    clockWarning:
      view.latestBlockTime === null ? null : abs(view.deviceTimeAtSync - view.latestBlockTime) > CLOCK_WARNING_SECONDS,
    eventChanged: view.unpinnedFrom !== null,
  };
  let liveSkew: bigint | null = null;
  // Live codes required: a code that fails the live check is never admitted or greyed (grey goes to people, who
  // must only ever see a live code), it is held back as amber. A refusal stays a refusal.
  let liveHold: VerdictReason | null = null;
  const verdict = (result: VerdictResult, reason: VerdictReason, slot: number | null): Verdict =>
    liveHold !== null && (result === "admit" || result === "cannot-confirm")
      ? { result: "retry", reason: liveHold, slot, ...notes, liveSkew }
      : { result, reason, slot, ...notes, liveSkew };

  // (1) Shape.
  const dec = decodeTicketQr(qrBytes);
  if (!dec.ok) return verdict("refuse", "unreadable", null);
  const qr = dec.qr;
  const slot = qr.slot;
  if (qr.liveAt !== null) liveSkew = qr.liveAt - deviceTime;
  // With live codes not required, an old live code proves no less than a static one.
  if (policy.liveOnly) {
    if (qr.liveAt === null) liveHold = "live-code-needed";
    else if (abs(qr.liveAt - deviceTime) > policy.liveTolerance) liveHold = "code-out-of-date";
  }

  // (2) Event, slot, cancel.
  if (!equal(qr.eventKeyPrefix, view.pins.eventKey.slice(0, 4))) return verdict("refuse", "other-event", slot);
  if (slot >= view.pins.N) return verdict("refuse", "no-ticket", slot);
  if (view.cancelled) return verdict("refuse", "event-cancelled", slot);

  // (3) Signatures, before any grey: amber and grey are only ever shown for a code its named key signed.
  const ek = view.pins.eventKey;
  // A live code is signed as DoorPassLive over its own time: a static signature with a time added, or a
  // live signature with its time removed, recovers another address.
  const passSigner =
    qr.liveAt !== null
      ? recoverDoorPassLive(view.ctx, { eventKey: ek, slot, owner: qr.owner, at: qr.liveAt }, qr.doorPassSig)
      : recoverDoorPass(view.ctx, { eventKey: ek, slot, owner: qr.owner }, qr.doorPassSig);
  if (!passSigner || !equal(passSigner, qr.owner)) return verdict("refuse", "bad-signature", slot);
  let promiseSigner: Bytes | null = null;
  if (qr.promise) {
    promiseSigner = recoverPromise(
      view.ctx,
      { eventKey: ek, slot, epoch: qr.promise.epoch, owner: qr.owner, ref: qr.promise.ref, expiresAt: qr.promise.expiresAt },
      qr.promise.sig,
    );
    if (!promiseSigner) return verdict("refuse", "bad-signature", slot);
  }

  // (2, continued) The class supported, the state verified.
  const opening = view.slots.get(slot);
  const result = view.read.slots.find((s) => s.index === slot);
  if (!opening || !result) throw new Error("unreachable: the view holds every slot's opening");
  if (result.view.kind === "unsupported") return verdict("cannot-confirm", "unsupported", slot);
  // A version the pass does not pin may make the event or this slot's class unsupported: that greys the
  // ticket now, so accepting the change never turns an admission into anything else. Unpinned data never admits.
  const snap = view.snapshot.read.slots.find((s) => s.index === slot);
  if (snap && snap.view.kind === "unsupported") return verdict("cannot-confirm", "unsupported", slot);
  if (result.view.kind === "unverified") return verdict("cannot-confirm", "unverified", slot);
  const st = result.view.state;

  const promiseEpoch = qr.promise ? qr.promise.epoch : null;
  const counts = (epoch: number) =>
    refusalCounts(view, view, opts.refusals, slot, epoch, deviceTime, promiseSigner, promiseEpoch);
  const countsAsShown = (epoch: number) =>
    refusalCounts(view, view.snapshot, opts.refusals, slot, epoch, deviceTime, promiseSigner, promiseEpoch);
  const touchedSinceUnpinned =
    view.unpinnedFrom !== null && result.lastTouch !== null && result.lastTouch >= view.unpinnedFrom;
  const admit =(reason: "on-chain" | "by-promise"): Verdict => {
    if (opts.admitted.has(result.group)) return verdict("refuse", "already-in", slot);
    return verdict("admit", reason, slot);
  };

  // (4) On chain.
  if (st.status === "owned" && equal(st.owner, qr.owner)) {
    if (counts(st.n)) return verdict("refuse", "refused-by-organiser", slot);
    if (touchedSinceUnpinned) return verdict("cannot-confirm", "event-changed", slot);
    // A refusal that counts only under a key or VOID delegate the organiser has not accepted greys:
    // accepting the change would refuse, and accepting a change never turns an admission into anything else.
    if (view.unpinnedFrom !== null && countsAsShown(st.n)) return verdict("cannot-confirm", "event-changed", slot);
    return admit("on-chain");
  }
  // The slot's state depends on a batch read under a change the pins do not cover: only a counting
  // refusal may still decide; nothing else does until the organiser accepts the change.
  if (touchedSinceUnpinned) {
    if (qr.promise && counts(qr.promise.epoch)) return verdict("refuse", "refused-by-organiser", slot);
    return verdict("cannot-confirm", "event-changed", slot);
  }

  // (5) By promise.
  if (qr.promise && promiseSigner) {
    const p = qr.promise;
    if (counts(p.epoch)) return verdict("refuse", "refused-by-organiser", slot);
    const signer = promiseSigner;
    const classId = classIdOf(view.slots.get(result.group)!.attrs);
    // The promise stands for an entry that must count when it lands: its signer, and the slot's class, are
    // checked against the terms in force.
    const promiseOk = (t: TermsV1 | null, termsTime: bigint, key: Bytes | null): boolean => {
      if (t === null || !classOf(t, classId)) return false;
      if (key !== null && equal(signer, key)) return true;
      if (p.epoch === 0) {
        return t.tills.some(
          (x) =>
            equal(x.key, signer) &&
            deviceTime <= x.notAfter &&
            x.firstSlot <= result.group &&
            result.group < x.firstSlot + x.slotCount,
        );
      }
      return t.delegates.some(
        (d) => equal(d.key, signer) && (d.scopes & SCOPE.REISSUE) !== 0 && deviceTime <= delegateLimit(d, termsTime),
      );
    };
    const live = deviceTime <= p.expiresAt;
    const fills =
      (st.status === "unclaimed" && st.n === 0 && p.epoch === 0) ||
      ((st.status === "returned" || st.status === "void") && p.epoch === st.n + 1);
    if (live && fills) {
      const okPinned = promiseOk(view.terms, view.termsTime, view.currentKey);
      if (view.unpinnedFrom === null) {
        if (okPinned) return admit("by-promise");
      } else {
        // Which signers are in force is not known until the organiser accepts the change. The promise greys if
        // it holds under the pinned view or under what the chain shows; under a hidden change, whatever its
        // signer. It is refused on the signer only when it fails under both.
        const s = view.snapshot;
        if (view.hidden || okPinned || promiseOk(s.terms, s.termsTime, s.currentKey)) {
          return verdict("cannot-confirm", "event-changed", slot);
        }
      }
    }
  }
  if (st.status === "owned") return verdict("refuse", "another-owner", slot);
  // The sync is older than the pass: a version it does not show may make this slot unsupported, and
  // unsupported is never "no ticket".
  if (view.hidden) return verdict("cannot-confirm", "event-changed", slot);
  return verdict("refuse", "no-ticket", slot);
}

/** One lead device: keeps its own admissions. */
export class Door {
  private admitted = new Set<number>();
  constructor(
    public view: DoorView,
    public policy: DoorPolicy = DEFAULT_DOOR_POLICY,
  ) {}
  scan(qr: Bytes, deviceTime: bigint, refusals: SignedRefuse[] = []): Verdict {
    const v = checkTicket(this.view, qr, { deviceTime, refusals, admitted: this.admitted, policy: this.policy });
    if (v.result === "admit" && v.slot !== null) {
      const r = this.view.read.slots.find((s) => s.index === v.slot);
      if (r) this.admitted.add(r.group);
    }
    return v;
  }
}
