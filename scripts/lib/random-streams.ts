// Random event streams for differential testing of two readers. Each stream is built batch by
// batch: before each batch the generator reads the state so far, then aims most entries at the
// tags a reader awaits, with valid and invalid kinds, signers, owners, flags and refs mixed in,
// plus terms updates (valid, invalid, not canonical, other schemas, two at one batch, one with no
// batch after it), key changes, wide class ids and opaque attrs bytes, a claim and its first move in
// one batch, equal batch times, time jumps past cutoffs and delegate caps, duplicate entries,
// damaged entries and missing or damaged batches.

import {
  KIND,
  MOVE_MODE,
  SECP256K1_N,
  concat,
  encodeTerms,
  entryDigest,
  holderTag,
  orgTag,
  readEvent,
  sealEntry,
  signDigest,
  toHex,
  type Bytes,
  type ReadInput,
  type SlotState,
  type TermsV1,
} from "../../src/index.ts";
import { CTX, DAY, K, Scenario, WINDOW, fillerFor, testBytes32, type TestKey } from "./fixtures.ts";
import { EXCHANGE, GIFT, LOCKED, cls, delegate, raw, till, who, withS, type Who } from "./build.ts";

/** sfc32, seeded through splitmix32: small, fast and the same on every platform. */
export class Rng {
  private s: [number, number, number, number];

  constructor(seed: number) {
    let x = seed >>> 0;
    const split = () => {
      x = (x + 0x9e3779b9) >>> 0;
      let z = x;
      z = Math.imul(z ^ (z >>> 16), 0x85ebca6b) >>> 0;
      z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
      return (z ^ (z >>> 16)) >>> 0;
    };
    this.s = [split(), split(), split(), split()];
    for (let k = 0; k < 12; k++) this.next();
  }

  next(): number {
    let [a, b, c, d] = this.s;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    this.s = [a, b, c, d];
    return t >>> 0;
  }

  int(n: number): number {
    return this.next() % n;
  }

  chance(p: number): boolean {
    return this.next() / 2 ** 32 < p;
  }

  pick<T>(xs: readonly T[]): T {
    return xs[this.int(xs.length)]!;
  }
}

const HOLDERS = [K.holderA, K.holderB, K.holderC];
const ALL_SIGNERS = [K.issuer, K.issuer2, K.till, K.till2, K.delegate, K.delegate2, K.stranger, ...HOLDERS];

/** Class ids of one stream. The wide set uses all four bytes; its unknown id shares only its low byte with gift. */
interface ClassIds {
  gift: number;
  exchange: number;
  locked: number;
  unknown: number;
}
const SMALL_IDS: ClassIds = { gift: GIFT, exchange: EXCHANGE, locked: LOCKED, unknown: 9 };
const WIDE_IDS: ClassIds = { gift: 0x101, exchange: 0x10002, locked: 0x1000003, unknown: 0x0001 };

/** Canonical schema-1 bytes made not canonical, or given another schema; every result is at least 64 bytes. */
function bentTerms(r: Rng, t: TermsV1): Bytes {
  const bytes = encodeTerms(t);
  switch (r.int(8)) {
    case 0:
      return concat(bytes, new Uint8Array(32)); // trailing word
    case 1:
      bytes[32 + 64] = 1; // high bits in transferCutoff (uint64)
      return bytes;
    case 2:
      bytes[32 + 63] = (bytes[32 + 63]! + 32) & 0xff; // classes offset moved (its word is bytes 64..95)
      return bytes;
    case 3:
      bytes[31] = 0x40; // first word not 0x20: schema 0
      return bytes;
    case 4:
      bytes[63] = 0; // schema 0 in canonical bytes
      return bytes;
    case 5:
      bytes[61] = 1; // schema 65537
      return bytes;
    case 6:
      bytes[32] = 0x80; // schema 2^255 + 1
      return bytes;
    default:
      bytes[63] = 2; // schema 2
      return bytes;
  }
}

function randomTerms(r: Rng, N: number, now: bigint, ids: ClassIds): TermsV1 | Bytes {
  const window = () => now + WINDOW * BigInt(r.int(12));
  const moveMode = () => (r.chance(0.02) ? 3 : r.chance(0.5) ? MOVE_MODE.GIFT : r.pick([MOVE_MODE.LOCKED, MOVE_MODE.EXCHANGE_ONLY]));
  const classes = [];
  for (const id of [ids.gift, ids.exchange, ids.locked]) {
    if (r.chance(0.08)) continue;
    classes.push(cls(id, moveMode(), r.chance(0.15) ? 0 : 1 + r.int(3), r.chance(0.03) ? 1 : 0));
  }
  if (classes.length >= 2 && r.chance(0.03)) [classes[0], classes[1]] = [classes[1]!, classes[0]!];
  const tills = [];
  for (let k = r.int(3); k > 0; k--) {
    const first = r.int(N);
    const count = r.chance(0.04) ? (r.chance(0.5) ? 0 : N - first + 1) : 1 + r.int(N - first);
    tills.push(till(r.pick([K.till, K.till2]), window(), first, count));
  }
  const delegates = [];
  for (let k = r.int(3); k > 0; k--) {
    const scopes = r.chance(0.04) ? 4 : r.int(4);
    const notAfter = r.chance(0.15) ? now + 500n * DAY : window();
    delegates.push(delegate(r.pick([K.delegate, K.delegate2]), scopes, notAfter));
  }
  const t: TermsV1 = {
    schema: 1,
    classes,
    transferCutoff: now + WINDOW * BigInt(r.int(40)),
    tills,
    delegates,
    // Later sale modules: no effect on a payMode-0 class, and no bearing on validity.
    modules: r.chance(0.05) ? [testBytes32(`terms/module/${r.next()}`).slice(12)] : [],
    orderKey: r.chance(0.05) ? testBytes32(`terms/order-key/${r.next()}`).slice(0, 1 + r.int(32)) : new Uint8Array(0),
    leafListRef: new Uint8Array(32),
    metaRef: new Uint8Array(32),
  };
  if (r.chance(0.05)) return bentTerms(r, t);
  if (r.chance(0.015)) return testBytes32(`terms/garbage/${r.next()}`).slice(0, r.int(33));
  return t;
}

function ownerKey(state: SlotState): TestKey | null {
  return HOLDERS.find((h) => toHex(h.addr) === toHex(state.owner)) ?? null;
}

interface Ctx {
  r: Rng;
  sc: Scenario;
  label: string;
  counter: number;
  history: Bytes[];
}

function randomEntry(c: Ctx, states: (SlotState | null)[]): Bytes {
  const { r, sc } = c;
  if (c.history.length && r.chance(0.05)) return r.pick(c.history);
  if (r.chance(0.04)) return fillerFor(`${c.label}/filler/${c.counter++}`);
  const i = r.int(sc.N);
  const st = states[i] ?? { n: r.int(2), v: r.int(2), status: "owned", owner: K.holderA.addr, flags: 0 };
  const s = sc.secret(i);
  const ek = sc.eventKey;

  const roll = r.int(100);
  let holderFamily = true;
  let tag: Bytes;
  if (roll < 45) tag = st.status === "unclaimed" && st.n === 0 ? holderTag(CTX, ek, s, 0, 0) : holderTag(CTX, ek, s, st.n, st.v + 1);
  else if (roll < 75) (tag = orgTag(CTX, ek, s, st.n + 1)), (holderFamily = false);
  else if (roll < 85) tag = holderTag(CTX, ek, s, st.n, st.v + 2);
  else if (roll < 92) (tag = orgTag(CTX, ek, s, st.n + 2)), (holderFamily = false);
  else if (roll < 96) tag = r.chance(0.5) ? holderTag(CTX, ek, s, st.n, st.v) : orgTag(CTX, ek, s, st.n);
  else tag = holderTag(CTX, ek, s, st.n + 1, 1);

  let kind: number;
  if (holderFamily) kind = st.status === "unclaimed" ? KIND.CLAIM : KIND.MOVE;
  else kind = r.chance(0.5) ? KIND.VOID : KIND.REISSUE;
  if (r.chance(0.08)) kind = r.int(6);

  const isVoid = kind === KIND.VOID && r.chance(0.85);
  const returnRate = kind === KIND.MOVE ? 0.3 : 0.06;
  let owner: Who = isVoid ? "ZERO" : r.chance(returnRate) ? "RETURN" : r.chance(0.04) ? "ZERO" : r.pick(HOLDERS);
  if (isVoid && r.chance(0.05)) owner = r.pick(HOLDERS);
  let flags = isVoid ? 0 : r.chance(0.8) ? 0 : r.chance(0.7) ? 1 : r.pick([2, 3, 0x80]);
  if (isVoid && r.chance(0.05)) flags = 1;
  const zeroRef = isVoid ? !r.chance(0.05) : r.chance(0.05);
  const ref = zeroRef ? new Uint8Array(32) : testBytes32(`${c.label}/ref/${c.counter++}`);

  let signer: TestKey;
  if (kind === KIND.CLAIM) signer = r.pick([K.issuer, K.till, K.till2]);
  else if (kind === KIND.MOVE) signer = ownerKey(st) ?? r.pick(HOLDERS);
  else signer = r.pick([K.issuer, K.issuer2, K.delegate, K.delegate2]);
  if (r.chance(0.12)) signer = r.pick(ALL_SIGNERS);

  let entry: Bytes;
  if (r.chance(0.02)) {
    const digest = entryDigest(CTX, { eventKey: ek, tag, kind, flags, owner: who(owner), ref });
    const sig = withS(signDigest(signer.priv, digest), SECP256K1_N / 2n + 1n + BigInt(r.int(1000)));
    entry = sealEntry(CTX, s, tag, { kind, flags, owner: who(owner), ref, sig });
  } else {
    entry = raw(sc, i, tag, kind, owner, signer, { flags, ref });
  }
  if (r.chance(0.02)) {
    entry = entry.slice();
    const at = 32 + r.int(128);
    entry[at] = entry[at]! ^ (1 << r.int(8));
  }
  c.history.push(entry);
  return entry;
}

/** A claim of an unclaimed slot and its owner's first move, for one batch (the move at tag(i, 0, 1)). */
function claimThenMove(c: Ctx, states: (SlotState | null)[]): [Bytes, Bytes] | null {
  const { r, sc } = c;
  const open = states.flatMap((st, i) => (st && st.status === "unclaimed" && st.n === 0 ? [i] : []));
  if (!open.length) return null;
  const i = r.pick(open);
  const s = sc.secret(i);
  const holder = r.pick(HOLDERS);
  const claimE = raw(sc, i, holderTag(CTX, sc.eventKey, s, 0, 0), KIND.CLAIM, holder, r.pick([K.issuer, K.till, K.till2]), {
    flags: r.chance(0.2) ? 1 : 0,
    ref: testBytes32(`${c.label}/ref/${c.counter++}`),
  });
  const to: Who = r.chance(0.3) ? "RETURN" : r.pick(HOLDERS);
  const moveE = raw(sc, i, holderTag(CTX, sc.eventKey, s, 0, 1), KIND.MOVE, to, holder, {
    ref: testBytes32(`${c.label}/ref/${c.counter++}`),
  });
  c.history.push(claimE, moveE);
  return [claimE, moveE];
}

export interface RandomStream {
  name: string;
  input: ReadInput;
}

export function randomStream(seed: number): RandomStream {
  const r = new Rng(seed);
  const N = r.chance(0.1) ? 7 + r.int(14) : 1 + r.int(6);
  const ids = r.chance(0.3) ? WIDE_IDS : SMALL_IDS;
  const slotClasses = Array.from({ length: N }, () => (r.chance(0.08) ? ids.unknown : r.pick([ids.gift, ids.exchange, ids.locked])));
  const name = `random/${seed}`;
  const sameSecretAs = N >= 3 && r.chance(0.1) ? { [N - 1]: 1 } : undefined;
  const attrsRest: Record<number, Bytes> = {};
  if (r.chance(0.3)) {
    for (let i = 0; i < N; i++) if (r.chance(0.5)) attrsRest[i] = testBytes32(`${name}/opaque/${i}`).slice(0, 28);
  }
  const sc = new Scenario({ name, slotClasses, sameSecretAs, attrsRest });
  const c: Ctx = { r, sc, label: name, counter: 0, history: [] };
  const newTerms = () => sc.terms(randomTerms(r, N, sc.time, ids));
  const newKey = () => sc.setKey(r.pick([K.issuer, K.issuer2]));

  for (let k = r.chance(0.15) ? 1 + r.int(2) : 0; k > 0; k--) sc.post([]);
  if (r.chance(0.1)) sc.setKey(K.issuer2);
  sc.setKey(K.issuer);
  newTerms();

  const batches = r.chance(0.1) ? 11 + r.int(10) : 1 + r.int(10);
  for (let b = 0; b < batches; b++) {
    if (r.chance(0.12)) {
      newTerms();
      if (r.chance(0.2)) newTerms(); // two versions at one fromBatch
    }
    if (r.chance(0.08)) {
      newKey();
      if (r.chance(0.2)) newKey(); // two key changes between batches
    }
    if (!sc.cancelled && r.chance(0.04)) sc.cancel();

    const read = readEvent(sc.input());
    const states = Array.from({ length: N }, (_, i) => {
      const v = read.slots.find((s) => s.index === i)?.view;
      return v && v.kind === "state" ? v.state : null;
    });
    const placed: Record<number, Bytes> = {};
    for (let k = r.int(7); k > 0; k--) placed[r.int(25)] = randomEntry(c, states);
    if (r.chance(0.15)) {
      const pair = claimThenMove(c, states);
      if (pair) {
        const first = r.int(24);
        const second = first + 1 + r.int(24 - first);
        const [a, z] = r.chance(0.2) ? [pair[1], pair[0]] : pair; // sometimes the move first: it waits
        placed[first] = a;
        placed[second] = z;
      }
    }
    const step = r.chance(0.03) ? 401n * DAY : r.chance(0.05) ? 0n : WINDOW * BigInt(1 + r.int(3));
    sc.post(placed, sc.time + step);
  }
  // A version or key at fromBatch == count, with no batch after it yet.
  if (r.chance(0.1)) newTerms();
  if (r.chance(0.05)) newKey();
  if (r.chance(0.05)) sc.markMissing(r.int(sc.count));
  if (r.chance(0.03)) sc.markCorrupted(r.int(sc.count), r.int(4000));

  const slots = r.chance(0.2) ? Array.from({ length: N }, (_, i) => i).filter(() => r.chance(0.6)) : undefined;
  return { name, input: sc.input(slots) };
}

