// The reader rule for schema 2 events: from the registry's record of one event, the stream's batches and the
// secret half of the event's claim key, the state of every ticket. Specified and tested like consensus code: two
// readers given the same inputs must agree on every state.
//
// What differs from schema 1: nobody hands out slot secrets. A slot's first claim is found with the claim key, and
// the ticket's secret comes out of that claim. And a reader no longer reads the whole stream: a batch counts for an
// event only by who posted it, so a reader fetches the batches of the event's posters and of the keys that own its
// tickets, and nothing else.

import { x25519 } from "@noble/curves/ed25519.js";
import { assertLength, equal, isZero, toHex, type Bytes } from "./bytes.ts";
import { RETURN_ADDRESS, ZERO_ADDRESS } from "./domains.ts";
import { entryDigest } from "./eip712.ts";
import { FLAG_LOCKED, FLAGS_RESERVED_MASK, KIND, openEntry } from "./entry.ts";
import { BATCH_ENTRIES, BATCH_SIZE, chunkAddress, entryAt, tagsOf } from "./batch.ts";
import { tryOpenClaim } from "./claim.ts";
import { recoverDigest } from "./sig.ts";
import { holderTag, orgTag, type StreamContext } from "./tags.ts";
import { MOVE_MODE, SCOPE, delegateLimit } from "./terms.ts";
import { CLAIM_KEY_X25519, PAY_MODE, checkTermsV2, type TermsV2, type TermsV2Class, type TermsV2Verdict } from "./terms-v2.ts";
import type { AccountKey, EventSnapshot, RegistryVersion, RuleName, SlotState } from "./reader.ts";

/**
 * How many batches of a ticket's owner are read for one state of that ticket without finding an entry that applies
 * to it. An owner who is not one of the event's posters can add batches to the stream for the price of posting
 * them; this bounds what each of them costs a reader. A reader rule: every reader uses the same number.
 */
export const OWNER_ALLOWANCE = 2;

/** One batch as the stream recorded it. `poster` is the record's poster, never the sender of the transaction. */
export interface PosterBatch {
  index: number;
  root: Bytes;
  poster: Bytes;
  time: bigint;
  /** The 4,000 bytes, or null when the reader does not have them. Needed only when the batch counts. */
  payload: Bytes | null;
}

export interface ReadInputV2 {
  event: EventSnapshot;
  /** stream.count() at the same block as the snapshot: batches 0..count-1 exist. */
  count: number;
  /** Batches in index order, each with an index below `count`. Ones before the event's first version are ignored. */
  batches: PosterBatch[];
  /**
   * null: `batches` holds every batch from the event's first version to `count`. Otherwise the keys whose batches
   * in that range are ALL in `batches` (each list checked against that key's fingerprint by whoever fetched it).
   * A key the read turns out to need and that is not here is reported in `needPosters`.
   */
  covered: Bytes[] | null;
  /** The secret half of the event's claim key. */
  claimSecret: Bytes;
  /** Hex tags to try as first claims; null = try every entry of every batch of a poster (the settling search). */
  hints: Set<string> | null;
}

export interface TicketV2 {
  slot: number;
  classId: number;
  /** The ticket's secret: every later tag and entry of the slot is made under it. */
  secret: Bytes;
  /** The tag of the first claim, and the batch and place it was found at. */
  claimTag: Bytes;
  claimBatch: number;
  claimPlace: number;
  ref: Bytes;
  state: SlotState;
  /** Set when the slot's class has a pay mode this reader does not read, from that batch on: the state is not judged. */
  unsupportedFrom: number | null;
  /** Last batch holding an entry at one of this ticket's awaited tags, applied or not. */
  lastTouch: number | null;
}

export interface AppliedV2 {
  batch: number;
  place: number;
  slot: number;
  rule: RuleName;
  signer: Bytes;
  after: SlotState;
}

export interface ReadResultV2 {
  /** Batches [start, evaluatedTo) were judged. */
  start: number;
  evaluatedTo: number;
  eventUnsupportedFrom: number | null;
  /** The first batch that counts and whose 4,000 bytes the reader did not have (or that did not match the root). */
  missingFrom: number | null;
  /** The first version whose claim key is not the one `claimSecret` opens: its claims cannot be found. */
  claimKeyUnknownFrom: number | null;
  /** Keys whose batches the read needed and `covered` did not list, ascending. Fetch them and read again. */
  needPosters: Bytes[];
  /** The first batch from which a key in `needPosters` could have changed a state. */
  uncoveredFrom: number | null;
  unsupportedClasses: { id: number; from: number }[];
  cancelled: boolean;
  cancelledFromBatch: number;
  /** Every slot with a first claim, in slot order. A slot not here is unclaimed. */
  tickets: TicketV2[];
  applied: AppliedV2[];
  /** How many entries were tried as first claims (the costly step). */
  tried: number;
  /**
   * true only when every batch that counts was read whole and every entry of the posters' batches was tried as a
   * claim: each slot's first claim is known. A read with hints, a missing batch or a key still to fetch is provisional.
   */
  settled: boolean;
}

interface VersionInfo {
  version: RegistryVersion;
  verdict: TermsV2Verdict;
  /** The claim key of this version is the one the reader holds the secret half of. */
  claimKeyKnown: boolean;
}

interface Ticket extends TicketV2 {
  holderKey: string | null;
  orgKey: string | null;
  /** Batches of the owner read for the present state that held no entry applied to it. */
  misses: number;
}

const UINT32_MAX = 0xffffffff;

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

const classOf = (t: TermsV2, slot: number): TermsV2Class | undefined =>
  t.classes.find((c) => c.firstSlot <= slot && slot < c.firstSlot + c.slotCount);

/** The pay modes whose first claims this reader finds. A seat book's sale records are not read by it. */
const readsPayMode = (m: number) => m === PAY_MODE.HIDDEN_CLAIM;

function witnessAuthorises(t: TermsV2, signer: Bytes, time: bigint, slot: number): boolean {
  return t.witnesses.some(
    (w) => equal(w.key, signer) && time <= w.notAfter && w.firstSlot <= slot && slot < w.firstSlot + w.slotCount,
  );
}

function delegateAuthorises(t: TermsV2, versionTime: bigint, signer: Bytes, time: bigint, scope: number): boolean {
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

interface RuleContext {
  terms: TermsV2;
  versionTime: bigint;
  key: Bytes | null;
  time: bigint;
  cls: TermsV2Class;
}

/** Whether a Move of a ticket in state `st` could be valid in a batch of this time: the test for reading an owner's batch. */
export function moveCouldApply(st: SlotState, cls: TermsV2Class, terms: TermsV2, time: bigint): boolean {
  return (
    st.status === "owned" &&
    st.v < UINT32_MAX &&
    cls.moveMode !== MOVE_MODE.LOCKED &&
    (st.flags & FLAG_LOCKED) === 0 &&
    time <= terms.transferCutoff
  );
}

/**
 * The rule table for a ticket that has its secret (Move, Void, Reissue). The first claim is not here: an unclaimed
 * slot awaits no tag, and its claim is found with the claim key. Returns the new state, or null for "no change".
 */
export function applyRuleV2(st: SlotState, c: Candidate, ctx: RuleContext): { state: SlotState; rule: RuleName } | null {
  const byKey = ctx.key !== null && equal(c.signer, ctx.key);
  const reservedFlags = (c.flags & FLAGS_RESERVED_MASK) !== 0;
  const ownerIsReturn = equal(c.owner, RETURN_ADDRESS);

  if (c.family === "holder") {
    if (st.status !== "owned" || c.kind !== KIND.MOVE) return null;
    if (!equal(c.signer, st.owner)) return null;
    if ((st.flags & FLAG_LOCKED) !== 0) return null;
    if (ctx.cls.moveMode === MOVE_MODE.LOCKED) return null;
    if (ctx.cls.moveMode === MOVE_MODE.EXCHANGE_ONLY && !ownerIsReturn) return null;
    if (isZero(c.owner) || isZero(c.ref) || reservedFlags) return null;
    if (ctx.time > ctx.terms.transferCutoff) return null;
    if (!ownerIsReturn && st.v + 1 > ctx.cls.maxMoves) return null;
    return {
      rule: "move",
      state: { n: st.n, v: st.v + 1, status: ownerIsReturn ? "returned" : "owned", owner: c.owner, flags: c.flags },
    };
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

function validateInput(input: ReadInputV2): void {
  const { event, count, batches } = input;
  assertLength(event.eventKey, 32, "eventKey");
  assertLength(event.root, 32, "root");
  assertLength(event.pool, 20, "pool");
  assertLength(input.claimSecret, 32, "claim secret");
  if (!Number.isInteger(count) || count < 0) throw new Error("count is not a whole number");
  if (event.versions.length === 0) throw new Error("the event has no version");
  // Every batch number is a whole number of 0 or more and every fixed-size field has its size: an input that is
  // not what its type says is refused, never read some other way, so two readers cannot differ on it.
  const batchNumber = (n: number, what: string) => {
    if (!Number.isInteger(n) || n < 0) throw new Error(`${what} is not a batch number`);
  };
  for (const [k, v] of event.versions.entries()) {
    batchNumber(v.fromBatch, `version ${k}'s fromBatch`);
    if (k > 0 && v.fromBatch < event.versions[k - 1]!.fromBatch) throw new Error("versions are not in order");
  }
  for (const [k, a] of event.keys.entries()) {
    batchNumber(a.fromBatch, `account key ${k}'s fromBatch`);
    assertLength(a.key, 20, "account key");
    if (k > 0 && a.fromBatch < event.keys[k - 1]!.fromBatch) throw new Error("account keys are not in order");
  }
  if (input.hints !== null) {
    for (const h of input.hints) if (!/^0x[0-9a-f]{64}$/.test(h)) throw new Error("a hint is not a 32-byte tag in lower-case hex");
  }
  let last = -1;
  for (const b of batches) {
    if (!Number.isInteger(b.index) || b.index <= last || b.index >= count) throw new Error(`batch ${b.index} is out of order or range`);
    assertLength(b.root, 32, "batch root");
    assertLength(b.poster, 20, "batch poster");
    last = b.index;
  }
  if (input.covered === null) {
    const start = event.versions[0]!.fromBatch;
    const mine = batches.filter((b) => b.index >= start);
    const want = Math.max(0, count - start);
    if (mine.length !== want || mine.some((b, k) => b.index !== start + k)) {
      throw new Error("with covered = null, batches must hold every batch from the first version to count");
    }
  } else {
    for (const k of input.covered) assertLength(k, 20, "covered key");
  }
}

/** Reads one schema 2 event. Pure: the same input gives the same result on every reader. */
export function readEventV2(input: ReadInputV2): ReadResultV2 {
  validateInput(input);
  const { event, count } = input;
  const ctx: StreamContext = { chainId: event.chainId, pool: event.pool };
  const start = event.versions[0]!.fromBatch;
  const claimPublic = x25519.getPublicKey(input.claimSecret);

  const versions: VersionInfo[] = event.versions.map((v) => {
    const verdict = checkTermsV2(v.terms, event.N, event.eventKey, event.root);
    const claimKeyKnown =
      verdict.verdict !== "valid" ||
      verdict.terms.claimKey.length === 0 ||
      (verdict.terms.claimKey[0] === CLAIM_KEY_X25519 && equal(verdict.terms.claimKey.slice(1), claimPublic));
    return { version: v, verdict, claimKeyKnown };
  });

  // Extension rule: a version this reader does not know makes the whole event unsupported from there, for good.
  let eventUnsupportedFrom: number | null = null;
  for (const v of versions) {
    if (v.verdict.verdict === "unsupported") {
      eventUnsupportedFrom = v.version.fromBatch;
      break;
    }
  }
  let claimKeyUnknownFrom: number | null = null;
  for (const v of versions) {
    if (!v.claimKeyKnown) {
      claimKeyUnknownFrom = v.version.fromBatch;
      break;
    }
  }
  // A class is unsupported from the first VALID version in which its pay mode is one this reader does not read.
  const classUnsupportedFrom = new Map<number, number>();
  for (const v of versions) {
    if (v.verdict.verdict !== "valid") continue;
    for (const cl of v.verdict.terms.classes) {
      if (!readsPayMode(cl.payMode) && !classUnsupportedFrom.has(cl.id)) classUnsupportedFrom.set(cl.id, v.version.fromBatch);
    }
  }

  // Coverage: which keys' batches the read needs, and from which batch a missing one leaves it open.
  const coveredSet = input.covered === null ? null : new Set(input.covered.map(toHex));
  const need = new Map<string, Bytes>();
  let uncoveredFrom: number | null = null;
  const needKey = (key: Bytes, from: number) => {
    if (coveredSet === null || coveredSet.has(toHex(key))) return;
    need.set(toHex(key), key);
    const at = Math.max(from, start);
    if (uncoveredFrom === null || at < uncoveredFrom) uncoveredFrom = at;
  };
  for (const k of event.keys) needKey(k.key, k.fromBatch);
  for (const v of versions) {
    if (v.verdict.verdict !== "valid") continue;
    for (const p of v.verdict.terms.posters) needKey(p.key, v.version.fromBatch);
  }

  const tickets = new Map<number, Ticket>();
  const awaited = new Map<string, { t: Ticket; family: "holder" | "org" }>();
  const ownedBy = new Map<string, Set<number>>();
  const applied: AppliedV2[] = [];
  let tried = 0;

  const refreshTags = (t: Ticket) => {
    if (t.holderKey) awaited.delete(t.holderKey);
    if (t.orgKey) awaited.delete(t.orgKey);
    t.holderKey = null;
    t.orgKey = null;
    const st = t.state;
    if (st.status === "owned" && st.v < UINT32_MAX) {
      t.holderKey = toHex(holderTag(ctx, event.eventKey, t.secret, st.n, st.v + 1));
      awaited.set(t.holderKey, { t, family: "holder" });
    }
    if (st.n < UINT32_MAX) {
      t.orgKey = toHex(orgTag(ctx, event.eventKey, t.secret, st.n + 1));
      awaited.set(t.orgKey, { t, family: "org" });
    }
  };
  /** Every change of state goes through here: the owner index, the awaited tags, the allowance and the coverage. */
  const setState = (t: Ticket, next: SlotState, batch: number) => {
    if (t.state.status === "owned") ownedBy.get(toHex(t.state.owner))?.delete(t.slot);
    t.state = next;
    t.misses = 0;
    if (next.status === "owned") {
      const h = toHex(next.owner);
      let set = ownedBy.get(h);
      if (!set) ownedBy.set(h, (set = new Set()));
      set.add(t.slot);
      // The new owner's own batches count from the next batch on.
      needKey(next.owner, batch + 1);
    }
    refreshTags(t);
  };
  const classSupportedAt = (cls: TermsV2Class, b: number) => {
    const from = classUnsupportedFrom.get(cls.id);
    return from === undefined || from > b;
  };
  /** Opens the entry at `place` under the ticket's secret and applies it if exactly one rule accepts it. */
  const judge = (
    t: Ticket,
    family: "holder" | "org",
    batch: PosterBatch,
    payload: Bytes,
    place: number,
    v: VersionInfo & { verdict: { verdict: "valid"; terms: TermsV2 } },
    key: Bytes | null,
  ): AppliedV2 | null => {
    t.lastTouch = batch.index;
    const cls = classOf(v.verdict.terms, t.slot);
    if (!cls || !classSupportedAt(cls, batch.index)) return null;
    const entry = entryAt(payload, place);
    const body = openEntry(ctx, t.secret, entry);
    if (!body) return null;
    const signer = recoverDigest(
      entryDigest(ctx, { eventKey: event.eventKey, tag: entry.slice(0, 32), kind: body.kind, flags: body.flags, owner: body.owner, ref: body.ref }),
      body.sig,
    );
    if (!signer) return null;
    const out = applyRuleV2(
      t.state,
      { family, kind: body.kind, flags: body.flags, owner: body.owner, ref: body.ref, signer },
      { terms: v.verdict.terms, versionTime: v.version.time, key, time: batch.time, cls },
    );
    if (!out) return null;
    setState(t, out.state, batch.index);
    return { batch: batch.index, place, slot: t.slot, rule: out.rule, signer, after: out.state };
  };

  let stopAt = count;
  if (eventUnsupportedFrom !== null) stopAt = Math.min(stopAt, eventUnsupportedFrom);
  if (claimKeyUnknownFrom !== null) stopAt = Math.min(stopAt, claimKeyUnknownFrom);
  let missingFrom: number | null = null;

  for (const batch of input.batches) {
    if (batch.index < start) continue;
    if (batch.index >= stopAt) break;
    const vinfo = versions[versionAt(event.versions, batch.index)]!;
    // Under a version that is not valid nothing can apply, so no batch counts and none is needed.
    if (vinfo.verdict.verdict !== "valid") continue;
    const v = vinfo as VersionInfo & { verdict: { verdict: "valid"; terms: TermsV2 } };
    const terms = v.verdict.terms;
    const key = keyAt(event.keys, batch.index);
    const listed = (key !== null && equal(batch.poster, key)) || terms.posters.some((p) => equal(p.key, batch.poster));

    // (b) An owner's batch: only the tickets it owns as the batch begins, while a Move of each could still apply.
    let mine: Ticket[] = [];
    if (!listed) {
      const owned = ownedBy.get(toHex(batch.poster));
      if (!owned) continue;
      mine = [...owned]
        .sort((a, b) => a - b)
        .map((slot) => tickets.get(slot)!)
        .filter((t) => {
          const cls = classOf(terms, t.slot);
          return (
            cls !== undefined &&
            classSupportedAt(cls, batch.index) &&
            t.misses < OWNER_ALLOWANCE &&
            moveCouldApply(t.state, cls, terms, batch.time)
          );
        });
      if (mine.length === 0) continue;
    }

    // The batch counts: without its bytes the read stops here and never skips it.
    const payload = batch.payload;
    if (!payload || payload.length !== BATCH_SIZE || !equal(chunkAddress(payload), batch.root)) {
      missingFrom = batch.index;
      break;
    }
    const tags = tagsOf(payload);

    if (!listed) {
      const placesOf = new Map<string, number[]>();
      for (let place = 0; place < BATCH_ENTRIES; place++) {
        const h = toHex(tags[place]!);
        const list = placesOf.get(h);
        if (list) list.push(place);
        else placesOf.set(h, [place]);
      }
      const found: AppliedV2[] = [];
      for (const t of mine) {
        // The tag awaited as the batch began: an entry applied to another ticket in this batch cannot change it.
        // Every place carrying it is judged in order until one applies, exactly as in a poster's batch, so the
        // same bytes give the same state whoever posted them.
        let out: AppliedV2 | null = null;
        for (const place of (t.holderKey === null ? undefined : placesOf.get(t.holderKey)) ?? []) {
          out = judge(t, "holder", batch, payload, place, v, key);
          if (out) break;
        }
        if (out) found.push(out);
        else t.misses++;
      }
      found.sort((a, b) => a.place - b.place);
      applied.push(...found);
      continue;
    }

    // (a) A poster's batch: all 25 places, in order.
    for (let place = 0; place < BATCH_ENTRIES; place++) {
      const tagHex = toHex(tags[place]!);
      const hit = awaited.get(tagHex);
      if (hit) {
        const out = judge(hit.t, hit.family, batch, payload, place, v, key);
        if (out) applied.push(out);
        continue;
      }
      if (input.hints && !input.hints.has(tagHex)) continue;
      tried++;
      const c = tryOpenClaim(ctx, event.eventKey, input.claimSecret, entryAt(payload, place));
      if (!c || !c.signer || tickets.has(c.slot)) continue;
      const cls = classOf(terms, c.slot);
      if (!cls || cls.payMode !== PAY_MODE.HIDDEN_CLAIM || !classSupportedAt(cls, batch.index)) continue;
      const byKey = key !== null && equal(c.signer, key);
      if (!byKey && !witnessAuthorises(terms, c.signer, batch.time, c.slot)) continue;
      if (isZero(c.owner) || equal(c.owner, RETURN_ADDRESS) || isZero(c.ref) || (c.flags & FLAGS_RESERVED_MASK) !== 0) continue;
      const t: Ticket = {
        slot: c.slot,
        classId: cls.id,
        secret: c.ticketSecret,
        claimTag: c.tag,
        claimBatch: batch.index,
        claimPlace: place,
        ref: c.ref,
        state: { n: 0, v: 0, status: "unclaimed", owner: ZERO_ADDRESS, flags: 0 },
        unsupportedFrom: null,
        lastTouch: null,
        holderKey: null,
        orgKey: null,
        misses: 0,
      };
      tickets.set(c.slot, t);
      const after: SlotState = { n: 0, v: 0, status: "owned", owner: c.owner, flags: c.flags };
      setState(t, after, batch.index);
      applied.push({ batch: batch.index, place, slot: c.slot, rule: "claim", signer: c.signer, after });
    }
  }

  const needPosters = [...need.keys()].sort().map((h) => need.get(h)!);
  const out: TicketV2[] = [...tickets.values()]
    .sort((a, b) => a.slot - b.slot)
    .map((t) => ({
      slot: t.slot,
      classId: t.classId,
      secret: t.secret,
      claimTag: t.claimTag,
      claimBatch: t.claimBatch,
      claimPlace: t.claimPlace,
      ref: t.ref,
      state: t.state,
      unsupportedFrom: classUnsupportedFrom.get(t.classId) ?? null,
      lastTouch: t.lastTouch,
    }));

  return {
    start,
    evaluatedTo: missingFrom ?? stopAt,
    eventUnsupportedFrom,
    missingFrom,
    claimKeyUnknownFrom,
    needPosters,
    uncoveredFrom: needPosters.length === 0 ? null : uncoveredFrom,
    unsupportedClasses: [...classUnsupportedFrom.entries()].sort((a, b) => a[0] - b[0]).map(([id, from]) => ({ id, from })),
    cancelled: event.cancelled,
    cancelledFromBatch: event.cancelledFromBatch,
    tickets: out,
    applied,
    tried,
    settled: input.hints === null && missingFrom === null && claimKeyUnknownFrom === null && needPosters.length === 0,
  };
}
