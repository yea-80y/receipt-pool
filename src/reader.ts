// The reader rule: from the registry's record of one event, the stream's batches and the slot
// secrets a reader holds, the state of each slot. Specified and tested like consensus code: two
// readers given the same inputs must agree on every state.

import { assertLength, equal, isZero, toHex, type Bytes } from "./bytes.ts";
import { H, keccak256, u256 } from "./hash.ts";
import { RETURN_ADDRESS, ZERO_ADDRESS } from "./domains.ts";
import { entryDigest } from "./eip712.ts";
import { ENTRY_SIZE, FLAG_LOCKED, FLAGS_RESERVED_MASK, KIND, openEntry } from "./entry.ts";
import { BATCH_ENTRIES, BATCH_SIZE, chunkAddress } from "./batch.ts";
import { recoverDigest } from "./sig.ts";
import { classIdOf, slotHash, type SlotOpening } from "./slots.ts";
import { holderTag, orgTag, type StreamContext } from "./tags.ts";
import {
  MOVE_MODE,
  PAY_MODE_TILL,
  SCOPE,
  checkTerms,
  classOf,
  delegateLimit,
  type TermsV1,
  type TermsVerdict,
} from "./terms.ts";

export interface RegistryVersion {
  terms: Bytes;
  fromBatch: number;
  time: bigint;
}

export interface AccountKey {
  key: Bytes;
  fromBatch: number;
}

/** Pin of one terms version: keccak256(abi.encode(keccak256(terms), fromBatch, time)). */
export function versionPin(v: RegistryVersion): Bytes {
  return H(keccak256(v.terms), u256(v.fromBatch), u256(v.time));
}

/** What the registry holds for one event, read at one block. */
export interface EventSnapshot {
  chainId: bigint;
  pool: Bytes;
  eventKey: Bytes;
  N: number;
  root: Bytes;
  cancelled: boolean;
  cancelledFromBatch: number;
  versions: RegistryVersion[];
  /** The account's key history (keyAt 0..keyCount-1). */
  keys: AccountKey[];
}

export interface StreamBatch {
  index: number;
  root: Bytes;
  time: bigint;
  /** The 4,000 bytes, or null when the reader could not get them. */
  payload: Bytes | null;
}

export interface ReadInput {
  event: EventSnapshot;
  /** stream.count() at the same block as the snapshot: batches 0..count-1 exist. */
  count: number;
  /**
   * Every batch with index in [versions[0].fromBatch, count), in index order; when resuming from a
   * checkpoint, every batch in [its count, count). Earlier ones are ignored.
   */
  batches: StreamBatch[];
  /** Slot openings the reader holds, already checked against the root (verifySlotOpening / deriveEvent). */
  slots: SlotOpening[];
}

export type SlotStatus = "unclaimed" | "owned" | "returned" | "void";

export interface SlotState {
  n: number;
  v: number;
  status: SlotStatus;
  owner: Bytes;
  flags: number;
}

export type SlotView =
  | { kind: "state"; state: SlotState }
  | { kind: "unsupported"; from: number }
  | { kind: "unverified"; from: number };

export interface SlotResult {
  index: number;
  /** The lowest index sharing this slot's slotHash: two slots with one slotHash are one slot. */
  group: number;
  view: SlotView;
  /** Last batch holding an entry at one of this slot's awaited tags, applied or not. */
  lastTouch: number | null;
}

export type RuleName = "claim" | "move" | "void" | "reissue";

export interface AppliedEntry {
  batch: number;
  offset: number;
  slot: number;
  rule: RuleName;
  signer: Bytes;
  after: SlotState;
}

export interface ReadResult {
  /** Batches [start, evaluatedTo) were applied. */
  start: number;
  evaluatedTo: number;
  eventUnsupportedFrom: number | null;
  missingFrom: number | null;
  cancelled: boolean;
  cancelledFromBatch: number;
  slots: SlotResult[];
  /** Entries applied by this call (a resumed read lists only those at or after its checkpoint). */
  applied: AppliedEntry[];
  /** What a later read resumes from; null when a batch was missing. */
  resume: ReaderState | null;
}

/**
 * A reader's state after batches [0, count): enough to resume and get exactly what a full read gives.
 * It is trusted state: whoever stores it authenticates it (never under a key derived from the event's
 * slot secrets).
 */
export interface ReaderState {
  chainId: bigint;
  pool: Bytes;
  eventKey: Bytes;
  N: number;
  root: Bytes;
  count: number;
  /** versionPin of every version with fromBatch < count, in order. */
  versionPins: Bytes[];
  /** Every account key with fromBatch < count, in order. */
  keys: AccountKey[];
  groups: ReaderGroupState[];
}

export interface ReaderGroupState {
  rep: number;
  members: number[];
  state: SlotState;
  lastTouch: number | null;
}

/** A checkpoint that does not belong to this event's history as read now. Never silently replaced. */
export class CheckpointMismatch extends Error {
  constructor(what: string) {
    super(`checkpoint does not match: ${what}`);
    this.name = "CheckpointMismatch";
  }
}

interface Group {
  rep: number;
  secret: Bytes;
  attrs: Bytes;
  members: number[];
  state: SlotState;
  holderKey: string | null;
  orgKey: string | null;
  unsupportedFrom: number | null;
  lastTouch: number | null;
}

interface VersionInfo {
  version: RegistryVersion;
  verdict: TermsVerdict;
}

const UINT32_MAX = 0xffffffff;

function initialState(): SlotState {
  return { n: 0, v: 0, status: "unclaimed", owner: ZERO_ADDRESS, flags: 0 };
}

function validateInput(input: ReadInput, resumeAt: number | null): void {
  const { event, count } = input;
  assertLength(event.eventKey, 32, "eventKey");
  assertLength(event.root, 32, "root");
  assertLength(event.pool, 20, "pool");
  if (!Number.isInteger(event.N) || event.N < 1 || event.N > UINT32_MAX) throw new Error("N out of range");
  if (!Number.isInteger(count) || count < 0) throw new Error("count out of range");
  if (event.versions.length === 0) throw new Error("an event has at least one terms version");
  let prev = -1;
  for (const v of event.versions) {
    if (!Number.isInteger(v.fromBatch) || v.fromBatch < prev) throw new Error("versions out of order");
    if (v.fromBatch > count) throw new Error("a version's fromBatch is past count: snapshot and count disagree");
    prev = v.fromBatch;
  }
  prev = -1;
  for (const k of event.keys) {
    assertLength(k.key, 20, "account key");
    if (!Number.isInteger(k.fromBatch) || k.fromBatch < prev) throw new Error("keys out of order");
    if (k.fromBatch > count) throw new Error("a key's fromBatch is past count: snapshot and count disagree");
    prev = k.fromBatch;
  }
  const start = event.versions[0]!.fromBatch;
  if (resumeAt !== null) {
    if (resumeAt < start) throw new CheckpointMismatch("it is from before the event's first version");
    if (resumeAt > count) throw new CheckpointMismatch("it covers more batches than the stream holds");
  }
  const first = resumeAt ?? start;
  const needed = input.batches.filter((b) => b.index >= first);
  if (needed.length !== count - first) throw new Error(`need batches ${first}..${count - 1}, got ${needed.length}`);
  needed.forEach((b, k) => {
    if (b.index !== first + k) throw new Error("batches not contiguous and in order");
  });
  const seen = new Set<number>();
  for (const s of input.slots) {
    if (!Number.isInteger(s.index) || s.index < 0 || s.index >= event.N) throw new Error(`slot ${s.index} >= N`);
    if (seen.has(s.index)) throw new Error(`slot ${s.index} given twice`);
    seen.add(s.index);
    assertLength(s.secret, 32, "slot secret");
    assertLength(s.attrs, 32, "attrs");
  }
}

/** Index of T(b): the last version with fromBatch <= b. */
function versionAt(versions: RegistryVersion[], b: number): number {
  let k = -1;
  for (let j = 0; j < versions.length; j++) if (versions[j]!.fromBatch <= b) k = j;
  return k;
}

function keyAt(keys: AccountKey[], b: number): Bytes | null {
  let key: Bytes | null = null;
  for (const k of keys) if (k.fromBatch <= b) key = k.key;
  return key;
}

function tillAuthorises(t: TermsV1, signer: Bytes, time: bigint, slot: number): boolean {
  return t.tills.some(
    (x) => equal(x.key, signer) && time <= x.notAfter && x.firstSlot <= slot && slot < x.firstSlot + x.slotCount,
  );
}

function delegateAuthorises(t: TermsV1, versionTime: bigint, signer: Bytes, time: bigint, scope: number): boolean {
  return t.delegates.some(
    (d) => equal(d.key, signer) && (d.scopes & scope) !== 0 && time <= delegateLimit(d, versionTime),
  );
}

interface Candidate {
  family: "holder" | "org";
  kind: number;
  flags: number;
  owner: Bytes;
  ref: Bytes;
  signer: Bytes;
}

/** The exactly-one rule table. Returns the new state and the rule's name, or null for "no change". */
export function applyRule(
  st: SlotState,
  c: Candidate,
  ctx: { terms: TermsV1; versionTime: bigint; key: Bytes | null; time: bigint; slot: number; classId: number },
): { state: SlotState; rule: RuleName } | null {
  const cls = classOf(ctx.terms, ctx.classId);
  if (!cls) return null;
  const byKey = ctx.key !== null && equal(c.signer, ctx.key);
  const reservedFlags = (c.flags & FLAGS_RESERVED_MASK) !== 0;
  const ownerIsReturn = equal(c.owner, RETURN_ADDRESS);

  if (c.family === "holder") {
    if (st.status === "unclaimed") {
      if (c.kind !== KIND.CLAIM) return null;
      if (!(byKey || tillAuthorises(ctx.terms, c.signer, ctx.time, ctx.slot))) return null;
      if (isZero(c.owner) || ownerIsReturn || isZero(c.ref) || reservedFlags) return null;
      return { rule: "claim", state: { n: st.n, v: 0, status: "owned", owner: c.owner, flags: c.flags } };
    }
    if (st.status === "owned") {
      if (c.kind !== KIND.MOVE) return null;
      if (!equal(c.signer, st.owner)) return null;
      if ((st.flags & FLAG_LOCKED) !== 0) return null;
      if (cls.moveMode === MOVE_MODE.LOCKED) return null;
      if (cls.moveMode === MOVE_MODE.EXCHANGE_ONLY && !ownerIsReturn) return null;
      if (isZero(c.owner) || isZero(c.ref) || reservedFlags) return null;
      if (ctx.time > ctx.terms.transferCutoff) return null;
      if (!ownerIsReturn && st.v + 1 > cls.maxMoves) return null;
      return {
        rule: "move",
        state: { n: st.n, v: st.v + 1, status: ownerIsReturn ? "returned" : "owned", owner: c.owner, flags: c.flags },
      };
    }
    return null;
  }

  if (c.kind === KIND.VOID) {
    if (!isZero(c.owner) || !isZero(c.ref) || c.flags !== 0) return null;
    if (!(byKey || delegateAuthorises(ctx.terms, ctx.versionTime, c.signer, ctx.time, SCOPE.VOID))) return null;
    return { rule: "void", state: { n: st.n + 1, v: 0, status: "void", owner: ZERO_ADDRESS, flags: 0 } };
  }
  if (c.kind === KIND.REISSUE) {
    if (isZero(c.owner) || ownerIsReturn || isZero(c.ref) || reservedFlags) return null;
    const byDelegate =
      (st.status === "void" || st.status === "returned") &&
      delegateAuthorises(ctx.terms, ctx.versionTime, c.signer, ctx.time, SCOPE.REISSUE);
    if (!(byKey || byDelegate)) return null;
    return { rule: "reissue", state: { n: st.n + 1, v: 0, status: "owned", owner: c.owner, flags: c.flags } };
  }
  return null;
}

/**
 * Reads one event. With `from`, resumes from a checkpoint a full read of an earlier head produced: the
 * batches before `from.count` are not needed, and the result is what a full read of this input gives.
 * Throws CheckpointMismatch when the checkpoint does not belong to this event's history.
 */
export function readEvent(input: ReadInput, from?: ReaderState): ReadResult {
  validateInput(input, from ? from.count : null);
  const { event, count } = input;
  const ctx: StreamContext = { chainId: event.chainId, pool: event.pool };
  const start = event.versions[0]!.fromBatch;

  const versions: VersionInfo[] = event.versions.map((v) => ({ version: v, verdict: checkTerms(v.terms, event.N) }));

  // Extension rule: a schema other than 1 makes the whole event unsupported from that version, for good.
  let eventUnsupportedFrom: number | null = null;
  for (const v of versions) {
    if (v.verdict.schema !== 1n) {
      eventUnsupportedFrom = v.version.fromBatch;
      break;
    }
  }
  // A slot is unsupported from the first VALID version in which its class has payMode other than 0.
  const classUnsupportedFrom = new Map<number, number>();
  for (const v of versions) {
    if (!v.verdict.valid) continue;
    for (const cl of v.verdict.terms.classes) {
      if (cl.payMode !== PAY_MODE_TILL && !classUnsupportedFrom.has(cl.id)) {
        classUnsupportedFrom.set(cl.id, v.version.fromBatch);
      }
    }
  }

  // Group openings by slotHash; the lowest index stands for the group.
  const groups: Group[] = [];
  const byHash = new Map<string, Group>();
  const sorted = [...input.slots].sort((a, b) => a.index - b.index);
  for (const s of sorted) {
    const h = toHex(slotHash(s.secret));
    const existing = byHash.get(h);
    if (existing) {
      existing.members.push(s.index);
      continue;
    }
    const classId = classIdOf(s.attrs);
    const g: Group = {
      rep: s.index,
      secret: s.secret,
      attrs: s.attrs,
      members: [s.index],
      state: initialState(),
      holderKey: null,
      orgKey: null,
      unsupportedFrom: classUnsupportedFrom.get(classId) ?? null,
      lastTouch: null,
    };
    byHash.set(h, g);
    groups.push(g);
  }
  if (from) restore(from, input, groups);

  // Awaited tags -> (group, family).
  const awaited = new Map<string, { g: Group; family: "holder" | "org" }>();
  const refreshTags = (g: Group) => {
    if (g.holderKey) awaited.delete(g.holderKey);
    if (g.orgKey) awaited.delete(g.orgKey);
    g.holderKey = null;
    g.orgKey = null;
    const st = g.state;
    let holder: Bytes | null = null;
    if (st.status === "unclaimed" && st.n === 0) holder = holderTag(ctx, event.eventKey, g.secret, 0, 0);
    else if (st.status === "owned" && st.v < UINT32_MAX) holder = holderTag(ctx, event.eventKey, g.secret, st.n, st.v + 1);
    if (holder) {
      g.holderKey = toHex(holder);
      awaited.set(g.holderKey, { g, family: "holder" });
    }
    if (st.n < UINT32_MAX) {
      g.orgKey = toHex(orgTag(ctx, event.eventKey, g.secret, st.n + 1));
      awaited.set(g.orgKey, { g, family: "org" });
    }
  };
  for (const g of groups) refreshTags(g);

  const applied: AppliedEntry[] = [];
  let missingFrom: number | null = null;
  const stopAt = eventUnsupportedFrom === null ? count : Math.min(count, eventUnsupportedFrom);
  let b = from ? Math.min(from.count, stopAt) : start;
  const batchByIndex = new Map(input.batches.map((x) => [x.index, x]));

  for (; b < stopAt; b++) {
    const batch = batchByIndex.get(b)!;
    const payload = batch.payload;
    if (!payload || payload.length !== BATCH_SIZE || !equal(chunkAddress(payload), batch.root)) {
      missingFrom = b;
      break;
    }
    const vk = versionAt(event.versions, b);
    const vinfo = versions[vk]!;
    const key = keyAt(event.keys, b);
    for (let offset = 0; offset < BATCH_ENTRIES; offset++) {
      const entry = payload.slice(offset * ENTRY_SIZE, (offset + 1) * ENTRY_SIZE);
      const hit = awaited.get(toHex(entry.slice(0, 32)));
      if (!hit) continue;
      const g = hit.g;
      g.lastTouch = b;
      if (g.unsupportedFrom !== null && g.unsupportedFrom <= b) continue;
      if (!vinfo.verdict.valid) continue;
      const body = openEntry(ctx, g.secret, entry);
      if (!body) continue;
      const signer = recoverDigest(
        entryDigest(ctx, {
          eventKey: event.eventKey,
          tag: entry.slice(0, 32),
          kind: body.kind,
          flags: body.flags,
          owner: body.owner,
          ref: body.ref,
        }),
        body.sig,
      );
      if (!signer) continue;
      const out = applyRule(
        g.state,
        { family: hit.family, kind: body.kind, flags: body.flags, owner: body.owner, ref: body.ref, signer },
        {
          terms: vinfo.verdict.terms,
          versionTime: vinfo.version.time,
          key,
          time: batch.time,
          slot: g.rep,
          classId: classIdOf(g.attrs),
        },
      );
      if (!out) continue;
      g.state = out.state;
      refreshTags(g);
      applied.push({ batch: b, offset, slot: g.rep, rule: out.rule, signer, after: out.state });
    }
  }

  const slots: SlotResult[] = [];
  for (const g of groups) {
    let view: SlotView;
    if (eventUnsupportedFrom !== null) view = { kind: "unsupported", from: eventUnsupportedFrom };
    else if (g.unsupportedFrom !== null) view = { kind: "unsupported", from: g.unsupportedFrom };
    else if (missingFrom !== null) view = { kind: "unverified", from: missingFrom };
    else view = { kind: "state", state: g.state };
    for (const m of g.members) slots.push({ index: m, group: g.rep, view, lastTouch: g.lastTouch });
  }
  slots.sort((x, y) => x.index - y.index);

  const resume: ReaderState | null =
    missingFrom !== null
      ? null
      : {
          chainId: event.chainId,
          pool: event.pool,
          eventKey: event.eventKey,
          N: event.N,
          root: event.root,
          count,
          versionPins: event.versions.filter((v) => v.fromBatch < count).map(versionPin),
          keys: event.keys.filter((k) => k.fromBatch < count).map((k) => ({ key: k.key, fromBatch: k.fromBatch })),
          groups: groups.map((g) => ({
            rep: g.rep,
            members: [...g.members],
            state: { ...g.state, owner: g.state.owner.slice() },
            lastTouch: g.lastTouch,
          })),
        };

  return {
    start,
    evaluatedTo: b,
    eventUnsupportedFrom,
    missingFrom,
    cancelled: event.cancelled,
    cancelledFromBatch: event.cancelledFromBatch,
    slots,
    applied,
    resume,
  };
}

/** The shapes `applyRule` can produce; a checkpoint holding any other state was not written by this reader. */
function stateCouldBe(st: SlotState, lastTouch: number | null): boolean {
  if ((st.flags & FLAGS_RESERVED_MASK) !== 0 || st.owner.length !== 20) return false;
  const zeroOwner = isZero(st.owner);
  const toReturn = equal(st.owner, RETURN_ADDRESS);
  switch (st.status) {
    case "unclaimed":
      return st.n === 0 && st.v === 0 && zeroOwner && st.flags === 0;
    case "void":
      return st.n >= 1 && st.v === 0 && zeroOwner && st.flags === 0 && lastTouch !== null;
    case "returned":
      return st.v >= 1 && toReturn && lastTouch !== null;
    case "owned":
      return !zeroOwner && !toReturn && lastTouch !== null;
    default:
      return false;
  }
}

/**
 * Puts a checkpoint's slot states back. The history before the checkpoint must be the same: the same
 * event, every version and key with fromBatch < its count unchanged, and the same slot openings.
 * Versions and keys from its count on are new and apply as in a full read.
 */
function restore(from: ReaderState, input: ReadInput, groups: Group[]): void {
  const ev = input.event;
  if (
    from.chainId !== ev.chainId ||
    !equal(from.pool, ev.pool) ||
    !equal(from.eventKey, ev.eventKey) ||
    from.N !== ev.N ||
    !equal(from.root, ev.root)
  ) {
    throw new CheckpointMismatch("another event");
  }
  const pins = ev.versions.filter((v) => v.fromBatch < from.count).map(versionPin);
  if (pins.length !== from.versionPins.length || pins.some((p, k) => !equal(p, from.versionPins[k]!))) {
    throw new CheckpointMismatch("terms versions before it differ");
  }
  const keys = ev.keys.filter((k) => k.fromBatch < from.count);
  if (
    keys.length !== from.keys.length ||
    keys.some((k, j) => !equal(k.key, from.keys[j]!.key) || k.fromBatch !== from.keys[j]!.fromBatch)
  ) {
    throw new CheckpointMismatch("account keys before it differ");
  }
  if (groups.length !== from.groups.length) throw new CheckpointMismatch("other slot openings");
  groups.forEach((g, k) => {
    const s = from.groups[k]!;
    if (s.rep !== g.rep || s.members.length !== g.members.length || s.members.some((m, j) => m !== g.members[j])) {
      throw new CheckpointMismatch("other slot openings");
    }
    if (s.lastTouch !== null && s.lastTouch >= from.count) throw new CheckpointMismatch("a slot touched after it");
    if (!stateCouldBe(s.state, s.lastTouch)) throw new CheckpointMismatch("a slot state this reader never writes");
    g.state = { ...s.state, owner: s.state.owner.slice() };
    g.lastTouch = s.lastTouch;
  });
}
