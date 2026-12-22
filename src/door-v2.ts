// The door on schema 2, as one lead device: it holds the event's claim secret, reads the chain itself and applies
// the reader rule (readEventV2), then runs the scanner checks on a ticket QR. As on schema 1, nothing a third party
// sends it can admit anyone: signers come only from what the door pass pins or the organiser accepted on the device.
//
// What changed from door.ts:
// - No slot openings. A slot has no secret until its first claim; the door finds first claims with the claim secret
//   (hidden claims in the posters' batches) and takes seat sales from the seat book's record.
// - A slot is its own admission: there are no groups of slots sharing a hash.
// - The read can be incomplete in more ways (a batch missing, a key's batches still to fetch, a seat book's sales
//   not read, a claim key the device does not hold). Each greys exactly the tickets it leaves open, never more.
// - A seat the book sold in a way that can never be a ticket stays "no ticket", also with a promise: the book sells
//   a seat once, so no entry can still land for it.
//
// The view is always built from a read with no hints: only the full search settles which claim of a slot is first.
// A view can resume from a checkpoint (checkpoint-v2.ts): then the sync holds only what came after it.

import { equal, toHex, type Bytes } from "./bytes.ts";
import { encodeDoorFileV2, type CheckpointV2, type DoorKeptV2 } from "./checkpoint-v2.ts";
import { classOfSlot, type ClassRange } from "./classes.ts";
import {
  CLOCK_WARNING_SECONDS,
  DEFAULT_DOOR_POLICY,
  SYNC_STALE_SECONDS,
  type DoorPins,
  type DoorPolicy,
  type SignedRefuse,
  type Verdict,
  type VerdictReason,
  type VerdictResult,
} from "./door.ts";
import { recoverDoorPass, recoverDoorPassLive, recoverPromise, recoverRefuse } from "./eip712.ts";
import { decodeTicketQr } from "./qr.ts";
import { versionPin, type AccountKey, type EventSnapshot, type RegistryVersion, type SlotState } from "./reader.ts";
import {
  CheckpointNotResumable,
  readEventV2,
  type PosterBatch,
  type ReadResultV2,
  type ReaderStateV2,
  type SaleVerdict,
  type SeatSalesInput,
  type TicketV2,
} from "./reader-v2.ts";
import { SCOPE, delegateLimit } from "./terms.ts";
import { PAY_MODE, checkTermsV2, classTableOf, type TermsV2 } from "./terms-v2.ts";
import type { StreamContext } from "./tags.ts";

export interface DoorSyncV2 {
  /** The registry snapshot at one finalised block (two RPC operators agreeing). */
  event: EventSnapshot;
  /** stream count at that block. */
  count: number;
  /** That block's number: the snapshot, the count and the sales were all read at it. */
  atBlock: bigint;
  batches: PosterBatch[];
  /** As the reader takes it: null when `batches` holds every batch, else the keys whose batches are all there. */
  covered: Bytes[] | null;
  /** The seat book's sales at that block, checked against the book's head by whoever fetched them; null if not read. */
  seats: SeatSalesInput | null;
  /** Time of the finalised block the sync read. */
  syncTime: bigint;
  /** The device clock when it synced. */
  deviceTimeAtSync: bigint;
  /** Time of the latest block both operators showed at sync (only to check the device clock); null if none. */
  latestBlockTime: bigint | null;
}

/** What one slot is, as far as one read of the chain can say. */
export type DoorSlot =
  /** The event, or the slot's class, is in a form this reader does not read. Never "no ticket". */
  | { kind: "unsupported" }
  /** The read does not cover everything that could have changed this slot. Never "no ticket". */
  | { kind: "unverified" }
  | {
      kind: "state";
      state: SlotState;
      /** The last batch that claimed the slot or held an entry at one of its tags; null for none (also a seat sale). */
      touch: number | null;
      /** The ticket was made by a seat sale. */
      sold: boolean;
      /** The seat book sold this seat in a way that can never be a ticket: the slot stays unclaimed for good. */
      deadSeat: boolean;
    };

/** One read of the chain with the terms and key in force under it. */
export interface DoorSide {
  read: ReadResultV2;
  /** Terms in force: the latest version's, or null if it is not VALID. */
  terms: TermsV2 | null;
  termsTime: bigint;
  currentKey: Bytes | null;
  /** The view of one slot under this read. */
  slot(slot: number): DoorSlot;
}

export interface DoorViewV2 extends DoorSide {
  pins: DoorPins;
  ctx: StreamContext;
  /** First batch index of a registry change the pins do not cover; null if none. */
  unpinnedFrom: number | null;
  /** The pass pins versions or keys the chain does not show: the sync is older than the pass. */
  hidden: boolean;
  /**
   * The same, from every version and key the chain shows, pinned or not. Used ONLY to answer "cannot confirm",
   * never to admit.
   */
  snapshot: DoorSide;
  cancelled: boolean;
  /** The block it was read at. What a sync that is to replace it takes as `notBelow`. */
  atBlock: bigint;
  syncTime: bigint;
  deviceTimeAtSync: bigint;
  latestBlockTime: bigint | null;
}

const UNCLAIMED: SlotState = Object.freeze({ n: 0, v: 0, status: "unclaimed", owner: new Uint8Array(20), flags: 0 }) as SlotState;

/** A sale that was judged and is no ticket, for a reason that holds for good. `other-book` is not one: wrong input. */
const DEAD: ReadonlySet<SaleVerdict> = new Set<SaleVerdict>([
  "version-invalid",
  "no-class",
  "class-unsupported",
  "not-seated",
  "slot-claimed",
  "bad-owner",
  "bad-ref",
  "no-secret",
]);

function pinnedPrefix<T>(chain: T[], pins: T[], same: (a: T, b: T) => boolean): number {
  let k = 0;
  while (k < chain.length && k < pins.length && same(chain[k]!, pins[k]!)) k++;
  return k;
}

function sideOf(
  ev: EventSnapshot,
  versions: RegistryVersion[],
  keys: AccountKey[],
  sync: DoorSyncV2,
  claimSecret: Bytes,
  from: ReaderStateV2 | null,
): DoorSide {
  const input = {
    event: { ...ev, versions, keys },
    count: sync.count,
    atBlock: sync.atBlock,
    batches: sync.batches,
    covered: sync.covered,
    claimSecret,
    hints: null,
    seats: sync.seats === null ? null : { ...sync.seats, versionBlocks: sync.seats.versionBlocks.slice(0, versions.length) },
  };
  const read = from === null ? readEventV2(input) : readEventV2(input, from);
  const valid = versions
    .map((v) => checkTermsV2(v.terms, ev.N, ev.eventKey, ev.root))
    .flatMap((verdict) => (verdict.verdict === "valid" ? [verdict.terms] : []));
  const latest = versions[versions.length - 1]!;
  const latestVerdict = checkTermsV2(latest.terms, ev.N, ev.eventKey, ev.root);

  // Every valid version has the same class ranges (the class root pins them): any one of them gives a slot's class.
  const classes: ClassRange[] = valid.length ? classTableOf(valid[0]!) : [];
  // A class the book ever sells for: without the book's sales, none of its slots is known.
  const seatedEver = new Set(valid.flatMap((t) => t.classes.filter((c) => c.payMode === PAY_MODE.SEAT_BOOK).map((c) => c.id)));
  const unsupportedClasses = new Set(read.unsupportedClasses.map((c) => c.id));
  // A key that can post first claims and organiser entries for any slot: its batches missing leaves every slot open.
  const listed = new Set([...keys.map((k) => toHex(k.key)), ...valid.flatMap((t) => t.posters.map((p) => toHex(p.key)))]);
  const needed = new Set(read.needPosters.map(toHex));
  const allUnverified = read.missingFrom !== null || read.claimKeyUnknownFrom !== null || [...needed].some((k) => listed.has(k));
  const tickets = new Map<number, TicketV2>(read.tickets.map((t) => [t.slot, t]));
  const deadSeats = new Set(read.sales.filter((s) => DEAD.has(s.verdict)).map((s) => s.slot));
  // A sale the read was handed and did not judge: whatever stopped it, that seat is not known.
  const openSeats = new Set(read.sales.filter((s) => s.verdict === "not-read").map((s) => s.slot));

  const slot = (index: number): DoorSlot => {
    const cls = classOfSlot(classes, index);
    const t = tickets.get(index);
    if (read.eventUnsupportedFrom !== null) return { kind: "unsupported" };
    if (cls && unsupportedClasses.has(cls.id)) return { kind: "unsupported" };
    if (allUnverified || openSeats.has(index)) return { kind: "unverified" };
    if (read.needSeatBook !== null && cls && seatedEver.has(cls.id)) return { kind: "unverified" };
    // An owner's own batches count for the tickets it owns: without them this ticket may have moved on.
    if (t && t.state.status === "owned" && needed.has(toHex(t.state.owner))) return { kind: "unverified" };
    if (!t) return { kind: "state", state: UNCLAIMED, touch: null, sold: false, deadSeat: deadSeats.has(index) };
    const touch = t.lastTouch !== null && (t.claimBatch === null || t.lastTouch > t.claimBatch) ? t.lastTouch : t.claimBatch;
    return { kind: "state", state: t.state, touch, sold: t.saleBlock !== null, deadSeat: deadSeats.has(index) };
  };
  return {
    read,
    terms: latestVerdict.verdict === "valid" ? latestVerdict.terms : null,
    termsTime: latest.time,
    currentKey: keys.length ? keys[keys.length - 1]!.key : null,
    slot,
  };
}

/** The state's versions and keys lead these lists, and every further entry starts at or after its count. */
function listsFit(s: ReaderStateV2, versions: RegistryVersion[], keys: AccountKey[]): boolean {
  if (versions.length < s.versions.length || keys.length < s.keys.length) return false;
  const vs = versions.every((v, j) => {
    const held = s.versions[j];
    return held === undefined ? v.fromBatch >= s.count : v.fromBatch === held.fromBatch && equal(versionPin(v), held.pin);
  });
  const ks = keys.every((k, j) => {
    const held = s.keys[j];
    return held === undefined ? k.fromBatch >= s.count : k.fromBatch === held.fromBatch && equal(k.key, held.key);
  });
  return vs && ks;
}

/** A door's two reads at its checkpoint: under the versions and keys the pass accepted, and under everything shown. */
export interface DoorStatesV2 {
  pinned: ReaderStateV2;
  /** Null when both reads were one. */
  shown: ReaderStateV2 | null;
}

/**
 * Builds the door's view from a sync. Only pinned versions and keys are used. A registry change the pins do not
 * cover is reported (unpinnedFrom) and never used until the organiser accepts it.
 *
 * With `from`, both reads resume from the checkpoint's states, and the sync holds only what came after it. The read
 * under everything shown resumes from the shown state. When the pins cover everything the chain shows, the read under
 * the pins is that same read and resumes from the shown state too. Otherwise it resumes from whichever state the pins
 * continue: the pinned one, or, when the organiser has since accepted everything the checkpoint showed, the shown one.
 * When the pins continue neither (the organiser accepted part of it), that throws CheckpointNotResumable: read from
 * the start. Whatever the reader refuses throws as the reader throws it.
 */
export function buildDoorViewV2(pins: DoorPins, sync: DoorSyncV2, claimSecret: Bytes, from: DoorStatesV2 | null = null): DoorViewV2 {
  const ev = sync.event;
  if (
    ev.chainId !== pins.chainId ||
    !equal(ev.pool, pins.pool) ||
    !equal(ev.eventKey, pins.eventKey) ||
    ev.N !== pins.N ||
    !equal(ev.root, pins.root)
  ) {
    throw new Error("sync is for another event than the pass pins");
  }
  const pv = pinnedPrefix(ev.versions.map(versionPin), pins.versions, (a, b) => equal(a, b));
  const pk = pinnedPrefix(ev.keys, pins.keys, (a, b) => equal(a.key, b.key) && a.fromBatch === b.fromBatch);
  if (pv === 0) throw new Error("the pass pins no terms version of this event");
  const unpinned: number[] = [];
  if (pv < ev.versions.length) unpinned.push(ev.versions[pv]!.fromBatch);
  if (pk < ev.keys.length) unpinned.push(ev.keys[pk]!.fromBatch);
  // Extra pins the chain does not show (a hidden change): the chain view cannot confirm what the pass knows.
  const hidden = pins.versions.length > pv || pins.keys.length > pk;
  if (hidden) unpinned.push(0);

  const pinnedVersions = ev.versions.slice(0, pv);
  const pinnedKeys = ev.keys.slice(0, pk);
  const showsMore = pv < ev.versions.length || pk < ev.keys.length;
  const shownState = from === null ? null : (from.shown ?? from.pinned);
  // First the read of everything shown: what the chain shows is what can contradict the checkpoint, and that must
  // surface even when the pins then send the pinned read back to the start.
  const shownSide = showsMore ? sideOf(ev, ev.versions, ev.keys, sync, claimSecret, shownState) : null;
  let pinnedState: ReaderStateV2 | null = null;
  if (from !== null) {
    // Pinning everything shown, the pinned read is the read of everything shown, and it always resumes from the
    // shown state: the reader then judges what the checkpoint showed against what the chain shows now. Resuming it
    // from the pinned state instead (which can fit the pins too) would never compare the shown state with the chain,
    // and a chain that rewrote what the device was shown would pass unreported.
    pinnedState = showsMore ? ([from.pinned, shownState!].find((s) => listsFit(s, pinnedVersions, pinnedKeys)) ?? null) : shownState;
    if (pinnedState === null) throw new CheckpointNotResumable("the pass accepts part of what it showed");
  }
  const pinned = sideOf(ev, pinnedVersions, pinnedKeys, sync, claimSecret, pinnedState);
  // A key the pass pins and the sync does not show yet is still the organiser's accepted key.
  if (pins.keys.length > pk) pinned.currentKey = pins.keys[pins.keys.length - 1]!.key;
  const snapshot = shownSide ?? pinned;
  return {
    pins,
    ctx: { chainId: pins.chainId, pool: pins.pool },
    ...pinned,
    unpinnedFrom: unpinned.length ? Math.min(...unpinned) : null,
    hidden,
    snapshot,
    cancelled: ev.cancelled,
    atBlock: sync.atBlock,
    syncTime: sync.syncTime,
    deviceTimeAtSync: sync.deviceTimeAtSync,
    latestBlockTime: sync.latestBlockTime,
  };
}

/**
 * The door's view at its checkpoint, without the network: what `buildDoorViewV2` gave for the sync that left the
 * checkpoint, from the checkpoint and that sync's kept data (`keptOfSync`), both opened from the door file's seal.
 * Every code then gets the verdict it got under the view the sync returned (with the same pins), since a resumed read
 * gives the full read's result. The registry snapshot is rebuilt from the states (the event, its keys, each version's
 * first batch and verdict) and the kept data (each version's terms and time); no batch or sale is read beyond them.
 *
 * Under pins changed since (a new pass), the view is the one a sync at the checkpoint's block would give under them:
 * CheckpointNotResumable when they accept part of what the checkpoint showed (the door then syncs before it scans).
 */
export function doorViewAtCheckpoint(pins: DoorPins, checkpoint: CheckpointV2, kept: DoorKeptV2, claimSecret: Bytes): DoorViewV2 {
  // Checks the kept data against the states (and the checkpoint itself) before anything is rebuilt from it.
  encodeDoorFileV2(checkpoint, kept);
  const s = checkpoint.shown ?? checkpoint.pinned;
  const event: EventSnapshot = {
    chainId: s.chainId,
    pool: s.pool.slice(),
    eventKey: s.eventKey.slice(),
    N: s.N,
    root: s.root.slice(),
    cancelled: s.cancelled,
    cancelledFromBatch: s.cancelledFromBatch,
    versions: s.versions.map((v, j) => ({ terms: kept.versions[j]!.terms.slice(), fromBatch: v.fromBatch, time: kept.versions[j]!.time })),
    keys: s.keys.map((k) => ({ key: k.key.slice(), fromBatch: k.fromBatch })),
  };
  const sync: DoorSyncV2 = {
    event,
    count: s.count,
    atBlock: s.atBlock,
    // Every batch below the count is in the states, and there is none after it.
    batches: [],
    covered: null,
    // The sales the states judged are every sale up to their block: none after it.
    seats: s.book === null ? null : { book: s.book.slice(), versionBlocks: s.versions.map((v) => v.block), sales: [] },
    syncTime: kept.syncTime,
    deviceTimeAtSync: kept.deviceTimeAtSync,
    latestBlockTime: kept.latestBlockTime,
  };
  return buildDoorViewV2(pins, sync, claimSecret, { pinned: checkpoint.pinned, shown: checkpoint.shown });
}

function sameState(a: SlotState, b: SlotState): boolean {
  return a.n === b.n && a.v === b.v && a.status === b.status && a.flags === b.flags && equal(a.owner, b.owner);
}

/** A refusal for (slot, epoch) counts if its signer is in force at the device time. */
function refusalCounts(
  view: DoorViewV2,
  under: DoorSide,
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
        (d) => equal(d.key, signer) && (d.scopes & SCOPE.VOID) !== 0 && deviceTime <= delegateLimit(d, under.termsTime),
      )
    ) {
      return true;
    }
    if (promiseSigner && promiseEpoch === epoch && equal(signer, promiseSigner)) return true;
  }
  return false;
}

/**
 * Scanner checks, in order. Does not record the admission: the caller adds the slot to `admitted` when it shows
 * green (one admission per slot).
 */
export function checkTicketV2(
  view: DoorViewV2,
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
  const cutoffUnknown = view.terms === null || view.hidden || (view.unpinnedFrom !== null && view.snapshot.terms === null);
  // Facts of the sync, kept with it: a door that goes offline after syncing does not turn every verdict grey.
  const notes = {
    listNotFinal: cutoffUnknown || !(view.syncTime > transferCutoff),
    syncStale: abs(view.deviceTimeAtSync - view.syncTime) > SYNC_STALE_SECONDS,
    syncAge: deviceTime - view.deviceTimeAtSync,
    clockWarning: view.latestBlockTime === null ? null : abs(view.deviceTimeAtSync - view.latestBlockTime) > CLOCK_WARNING_SECONDS,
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
  // A live code is signed as DoorPassLive over its own time: a static signature with a time added, or a live
  // signature with its time removed, recovers another address.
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
  const mine = view.slot(slot);
  if (mine.kind === "unsupported") return verdict("cannot-confirm", "unsupported", slot);
  // A version the pass does not pin may make the event or this slot's class unsupported: that greys the ticket
  // now, so accepting the change never turns an admission into anything else. Unpinned data never admits.
  const shown = view.snapshot.slot(slot);
  if (shown.kind === "unsupported") return verdict("cannot-confirm", "unsupported", slot);
  if (mine.kind === "unverified") return verdict("cannot-confirm", "unverified", slot);
  const st = mine.state;

  const promiseEpoch = qr.promise ? qr.promise.epoch : null;
  const counts = (epoch: number) => refusalCounts(view, view, opts.refusals, slot, epoch, deviceTime, promiseSigner, promiseEpoch);
  const countsAsShown = (epoch: number) =>
    refusalCounts(view, view.snapshot, opts.refusals, slot, epoch, deviceTime, promiseSigner, promiseEpoch);
  // The slot's state rests on something read under a change the pins do not cover: a batch at or after the change,
  // or (a seat sale has no batch) a state the chain's own view reads differently or cannot read. Under a hidden
  // change the chain's view cannot show the difference, so a sold seat is open too.
  const touchedSinceUnpinned =
    view.unpinnedFrom !== null &&
    ((mine.touch !== null && mine.touch >= view.unpinnedFrom) ||
      (mine.sold && view.hidden) ||
      shown.kind !== "state" ||
      !sameState(shown.state, st) ||
      shown.deadSeat !== mine.deadSeat);
  const admit = (reason: "on-chain" | "by-promise"): Verdict => {
    if (opts.admitted.has(slot)) return verdict("refuse", "already-in", slot);
    return verdict("admit", reason, slot);
  };

  // (4) On chain.
  if (st.status === "owned" && equal(st.owner, qr.owner)) {
    if (counts(st.n)) return verdict("refuse", "refused-by-organiser", slot);
    if (touchedSinceUnpinned) return verdict("cannot-confirm", "event-changed", slot);
    // A refusal that counts only under a key or VOID delegate the organiser has not accepted greys: accepting the
    // change would refuse, and accepting a change never turns an admission into anything else.
    if (view.unpinnedFrom !== null && countsAsShown(st.n)) return verdict("cannot-confirm", "event-changed", slot);
    return admit("on-chain");
  }
  // The slot's state depends on something read under a change the pins do not cover: only a counting refusal may
  // still decide; nothing else does until the organiser accepts the change.
  if (touchedSinceUnpinned) {
    if (qr.promise && counts(qr.promise.epoch)) return verdict("refuse", "refused-by-organiser", slot);
    return verdict("cannot-confirm", "event-changed", slot);
  }

  // (5) By promise.
  if (qr.promise && promiseSigner) {
    const p = qr.promise;
    if (counts(p.epoch)) return verdict("refuse", "refused-by-organiser", slot);
    const signer = promiseSigner;
    // The promise stands for a first claim or a reissue that must count when it lands: its signer, and the slot's
    // class, are checked against the terms in force.
    const promiseOk = (t: TermsV2 | null, termsTime: bigint, key: Bytes | null): boolean => {
      if (t === null) return false;
      const cls = t.classes.find((c) => c.firstSlot <= slot && slot < c.firstSlot + c.slotCount);
      if (!cls) return false;
      const byKey = key !== null && equal(signer, key);
      if (p.epoch === 0) {
        // A seat is sold by the book, on its pay witness's signature: the account's own key cannot sell one, so
        // its promise of a first claim there could never land.
        if (byKey && cls.payMode !== PAY_MODE.SEAT_BOOK) return true;
        return t.witnesses.some(
          (w) => equal(w.key, signer) && deviceTime <= w.notAfter && w.firstSlot <= slot && slot < w.firstSlot + w.slotCount,
        );
      }
      if (byKey) return true;
      return t.delegates.some(
        (d) => equal(d.key, signer) && (d.scopes & SCOPE.REISSUE) !== 0 && deviceTime <= delegateLimit(d, termsTime),
      );
    };
    const live = deviceTime <= p.expiresAt;
    const fills =
      (st.status === "unclaimed" && st.n === 0 && p.epoch === 0 && !mine.deadSeat) ||
      ((st.status === "returned" || st.status === "void") && p.epoch === st.n + 1);
    if (live && fills) {
      const okPinned = promiseOk(view.terms, view.termsTime, view.currentKey);
      if (view.unpinnedFrom === null) {
        if (okPinned) return admit("by-promise");
      } else {
        // Which signers are in force is not known until the organiser accepts the change. The promise greys if it
        // holds under the pinned view or under what the chain shows; under a hidden change, whatever its signer.
        // It is refused on the signer only when it fails under both.
        const s = view.snapshot;
        if (view.hidden || okPinned || promiseOk(s.terms, s.termsTime, s.currentKey)) {
          return verdict("cannot-confirm", "event-changed", slot);
        }
      }
    }
  }
  if (st.status === "owned") return verdict("refuse", "another-owner", slot);
  // The sync is older than the pass: a version it does not show may make this slot unsupported, and unsupported is
  // never "no ticket".
  if (view.hidden) return verdict("cannot-confirm", "event-changed", slot);
  return verdict("refuse", "no-ticket", slot);
}

/**
 * One admission a door made: the event, the slot, the device time of the scan and why it was green. It names its event
 * so that a store used again for another event is refused, never read as that event's guests being in. `at` is a
 * bigint: IndexedDB keeps one, JSON does not (and a door refuses one read back as a number).
 */
export interface AdmissionV2 {
  eventKey: Bytes;
  slot: number;
  at: bigint;
  reason: "on-chain" | "by-promise";
}

const copyOf = (a: AdmissionV2): AdmissionV2 => ({ eventKey: a.eventKey.slice(), slot: a.slot, at: a.at, reason: a.reason });

/**
 * One lead device: keeps its own admissions, one per slot.
 *
 * THE RULE: an admission is written to the device's store before green is shown. A door that shows green first and
 * is closed (a crash, a flat battery, the app swiped away) before it writes reopens without that admission, and the
 * same code is green again. `scanAndKeep` does it in that order; a caller of `scan` must write the admission (it is
 * the last of `admissions()`) before it shows the verdict. A reopened door is given its stored admissions back.
 *
 * What the app around it keeps to:
 * - One `DoorV2` an event on a device, for as long as the door is open. A sync sets `view` on it, which refuses a view
 *   read at an earlier block (a ticket voided since would be good again) or of another event. A second one built from
 *   the store while a write is pending does not know that slot is taken, and admits the same ticket again; so does
 *   one in another tab.
 * - Refusals are the app's to keep: a door is handed them at every scan and holds none. The app stores a refusal
 *   before it says it has it, and reads them back with the admissions before its first scan.
 */
export class DoorV2 {
  private admitted = new Map<number, AdmissionV2>();
  private current: DoorViewV2;
  constructor(
    view: DoorViewV2,
    public policy: DoorPolicy = DEFAULT_DOOR_POLICY,
    admitted: Iterable<AdmissionV2> = [],
  ) {
    this.current = view;
    for (const a of admitted) {
      if (
        !(a.eventKey instanceof Uint8Array) ||
        !equal(a.eventKey, view.pins.eventKey) ||
        !Number.isInteger(a.slot) ||
        a.slot < 0 ||
        a.slot >= view.pins.N ||
        typeof a.at !== "bigint" ||
        (a.reason !== "on-chain" && a.reason !== "by-promise")
      ) {
        // A store that holds something else is not "nobody in yet": refuse it rather than admit a second time.
        throw new Error(`not an admission of this event: slot ${String(a.slot)}`);
      }
      if (!this.admitted.has(a.slot)) this.admitted.set(a.slot, copyOf(a));
    }
  }

  get view(): DoorViewV2 {
    return this.current;
  }

  /** Throws, and keeps the view it has, for one of another event or read at an earlier block. */
  set view(next: DoorViewV2) {
    const [a, b] = [this.current.pins, next.pins];
    if (a.chainId !== b.chainId || !equal(a.pool, b.pool) || !equal(a.eventKey, b.eventKey)) throw new Error("the view is of another event");
    if (next.atBlock < this.current.atBlock) {
      throw new Error(`the view was read at block ${next.atBlock}, before block ${this.current.atBlock} of the view in use`);
    }
    this.current = next;
  }

  /** Every admission, in the order made (those given back first), as fresh records. */
  admissions(): AdmissionV2[] {
    return [...this.admitted.values()].map(copyOf);
  }

  /** Checks a code and records a green in memory only: see the rule above. */
  scan(qr: Bytes, deviceTime: bigint, refusals: SignedRefuse[] = []): Verdict {
    const v = checkTicketV2(this.view, qr, { deviceTime, refusals, admitted: new Set(this.admitted.keys()), policy: this.policy });
    if (v.result === "admit" && v.slot !== null) {
      this.admitted.set(v.slot, copyOf({ eventKey: this.view.pins.eventKey, slot: v.slot, at: deviceTime, reason: v.reason as AdmissionV2["reason"] }));
    }
    return v;
  }

  /**
   * Checks a code and, when it is green, has `keep` write the admission before the verdict is returned. The slot is
   * taken at once, so a second scan of the same code while the write runs says "already in". If `keep` fails, the
   * slot is given back and the error is thrown: no verdict, so no green. A non-green verdict writes nothing.
   *
   * `keep` settles only when the admission would survive a crash (in IndexedDB, the transaction's `complete` with
   * durability "strict", not a request's `success`), and it must settle: a write that never ends holds the slot. A
   * camera reads one code many times a second, so an app ignores a code it is still writing: the second read would say
   * "already in" of someone whose write may yet fail.
   */
  async scanAndKeep(qr: Bytes, deviceTime: bigint, refusals: SignedRefuse[], keep: (a: AdmissionV2) => Promise<void> | void): Promise<Verdict> {
    const v = this.scan(qr, deviceTime, refusals);
    if (v.result !== "admit" || v.slot === null) return v;
    const a = this.admitted.get(v.slot)!;
    try {
      await keep(copyOf(a));
    } catch (e) {
      this.admitted.delete(v.slot);
      throw e;
    }
    return v;
  }
}
