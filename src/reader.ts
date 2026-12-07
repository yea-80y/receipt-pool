// The reader rule: from the registry's record of one event, the stream's batches and the slot
// secrets a reader holds, the state of each slot. Specified and tested like consensus code: two
// readers given the same inputs must agree on every state.

import { assertLength, equal, isZero, toHex, type Bytes } from "./bytes.ts";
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
  /** Every batch with index in [versions[0].fromBatch, count), in index order. Earlier ones are ignored. */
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
  applied: AppliedEntry[];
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

function validateInput(input: ReadInput): void {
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
  const needed = input.batches.filter((b) => b.index >= start);
  if (needed.length !== count - start) throw new Error(`need batches ${start}..${count - 1}, got ${needed.length}`);
  needed.forEach((b, k) => {
    if (b.index !== start + k) throw new Error("batches not contiguous and in order");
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

export function readEvent(input: ReadInput): ReadResult {
  validateInput(input);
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
  let b = start;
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

  return {
    start,
    evaluatedTo: b,
    eventUnsupportedFrom,
    missingFrom,
    cancelled: event.cancelled,
    cancelledFromBatch: event.cancelledFromBatch,
    slots,
    applied,
  };
}
