// Test fixtures: fixed test keys, a test stream context and a scenario builder that produces
// exact registry snapshots and batches. Every key here is a TEST key derived from a public label:
// never use one for anything real.

import {
  ENTRY_SIZE,
  BATCH_ENTRIES,
  addressOf,
  BATCH_SIZE,
  CHUNK_SIZE,
  batchRoot,
  buildBatch,
  chunkAddress,
  buildSlotTree,
  concat,
  leaf,
  slotHash,
  deriveEvent,
  encodeTerms,
  eventKey as deriveEventKey,
  keccakString,
  makeAttrs,
  type AccountKey,
  type Bytes,
  type ReadInput,
  type RegistryVersion,
  type SlotOpening,
  type StreamBatch,
  type StreamContext,
  type TermsV1,
} from "../../src/index.ts";

export interface TestKey {
  name: string;
  priv: Bytes;
  addr: Bytes;
}

export function testKey(name: string): TestKey {
  const priv = keccakString(`receipt-pool/test-key/${name}`);
  return { name, priv, addr: addressOf(priv) };
}

export function testAddress(name: string): Bytes {
  return keccakString(`receipt-pool/test-address/${name}`).slice(12);
}

export function testBytes32(name: string): Bytes {
  return keccakString(`receipt-pool/test-bytes32/${name}`);
}

export const K = {
  account: testKey("account"),
  issuer: testKey("issuer"),
  issuer2: testKey("issuer-2"),
  till: testKey("till"),
  till2: testKey("till-2"),
  delegate: testKey("delegate"),
  delegate2: testKey("delegate-2"),
  holderA: testKey("holder-a"),
  holderB: testKey("holder-b"),
  holderC: testKey("holder-c"),
  stranger: testKey("stranger"),
};

/** A local development chain id: the vectors are chain-agnostic. */
export const TEST_CHAIN_ID = 31337n;
export const TEST_POOL = testAddress("stream");
export const TEST_REGISTRY = testAddress("registry");
export const CTX: StreamContext = { chainId: TEST_CHAIN_ID, pool: TEST_POOL };

export const T0 = 1_800_000_000n;
export const WINDOW = 600n;
export const DAY = 86_400n;

export function ref(label: string): Bytes {
  return testBytes32(`ref/${label}`);
}

/** Deterministic stand-in for filler: uniform-looking bytes from a label. */
export function fillerFor(label: string): Bytes {
  const parts: Bytes[] = [];
  for (let k = 0; k < 5; k++) parts.push(keccakString(`receipt-pool/test-filler/${label}/${k}`));
  return concat(...parts).slice(0, ENTRY_SIZE);
}

export interface PostedBatch extends StreamBatch {
  poster: Bytes;
  blockNumber: bigint;
}

export interface ScenarioOptions {
  name: string;
  /** Class id of each slot; N = classes.length. */
  slotClasses: number[];
  salt?: Bytes;
  kE?: Bytes;
  /** slot -> another slot whose secret it reuses (two slots, one slotHash). */
  sameSecretAs?: Record<number, number>;
  /** slot -> bytes 4-31 of its attrs (opaque to the standard; zero when not given). */
  attrsRest?: Record<number, Bytes>;
}

export class Scenario {
  readonly name: string;
  readonly N: number;
  readonly eventKey: Bytes;
  readonly openings: SlotOpening[];
  root: Bytes;
  readonly salt: Bytes;
  readonly kE: Bytes;
  versions: RegistryVersion[] = [];
  keys: AccountKey[] = [];
  batches: PostedBatch[] = [];
  cancelled = false;
  cancelledFromBatch = 0;
  time = T0;
  private missing = new Set<number>();
  private corrupted = new Map<number, Bytes>();

  constructor(opts: ScenarioOptions) {
    this.name = opts.name;
    this.N = opts.slotClasses.length;
    this.salt = opts.salt ?? testBytes32(`salt/${opts.name}`);
    this.kE = opts.kE ?? testBytes32(`kE/${opts.name}`);
    this.eventKey = deriveEventKey(TEST_CHAIN_ID, TEST_REGISTRY, K.account.addr, this.salt);
    const attrs = opts.slotClasses.map((c, i) => makeAttrs(c, opts.attrsRest?.[i]));
    const d = deriveEvent(this.eventKey, this.kE, attrs);
    this.openings = d.openings;
    this.root = d.tree.root;
    if (opts.sameSecretAs) {
      for (const [slot, from] of Object.entries(opts.sameSecretAs)) {
        this.openings[Number(slot)] = { ...this.openings[Number(slot)]!, secret: this.openings[from]!.secret };
      }
      const leaves = this.openings.map((o) => leaf(this.eventKey, o.index, o.attrs, slotHash(o.secret)));
      this.root = buildSlotTree(this.eventKey, leaves).root;
    }
  }

  get count(): number {
    return this.batches.length;
  }

  secret(slot: number): Bytes {
    return this.openings[slot]!.secret;
  }

  setKey(key: TestKey): this {
    this.keys.push({ key: key.addr, fromBatch: this.count });
    return this;
  }

  /** register (first call) or update: appends {terms, fromBatch: count, time}. */
  terms(t: TermsV1 | Bytes, time?: bigint): this {
    const bytes = t instanceof Uint8Array ? t : encodeTerms(t);
    this.versions.push({ terms: bytes, fromBatch: this.count, time: time ?? this.time });
    return this;
  }

  cancel(): this {
    this.cancelled = true;
    this.cancelledFromBatch = this.count;
    return this;
  }

  /**
   * Posts one batch. `placed` maps offset -> entry; other offsets get deterministic filler.
   * The batch time defaults to the next 10-minute window.
   */
  post(placed: Record<number, Bytes> | Bytes[], time?: bigint): number {
    const index = this.count;
    this.time = time ?? this.time + WINDOW;
    const map: Record<number, Bytes> = Array.isArray(placed)
      ? Object.fromEntries(placed.map((e, k) => [k + 1, e]))
      : placed;
    const entries: Bytes[] = [];
    for (let k = 0; k < BATCH_ENTRIES; k++) entries.push(map[k] ?? fillerFor(`${this.name}/${index}/${k}`));
    const payload = buildBatch(entries);
    this.batches.push({
      index,
      root: batchRoot(payload),
      time: this.time,
      payload,
      poster: testAddress("poster"),
      blockNumber: 1000n + BigInt(index) * 300n,
    });
    return index;
  }

  /** The reader cannot get this batch's bytes. */
  markMissing(index: number): this {
    this.missing.add(index);
    return this;
  }

  /**
   * Batch `index` becomes a full 4,096-byte chunk (its 4,000 bytes and 96 zero bytes) under that chunk's true
   * address: the root and the bytes agree, but a batch is 4,000 bytes.
   */
  markOversize(index: number): this {
    const b = this.batches[index]!;
    const big = concat(b.payload!, new Uint8Array(CHUNK_SIZE - BATCH_SIZE));
    b.payload = big;
    b.root = chunkAddress(big);
    return this;
  }

  /** The reader gets other bytes than the ones the root commits to (one bit flipped at `at`). */
  markCorrupted(index: number, at = 100): this {
    const p = this.batches[index]!.payload!;
    const bad = p.slice();
    bad[at] = bad[at]! ^ 1;
    this.corrupted.set(index, bad);
    return this;
  }

  input(slots?: number[]): ReadInput {
    const chosen = (slots ?? this.openings.map((o) => o.index)).map((i) => this.openings[i]!);
    return {
      event: {
        chainId: TEST_CHAIN_ID,
        pool: TEST_POOL,
        eventKey: this.eventKey,
        N: this.N,
        root: this.root,
        cancelled: this.cancelled,
        cancelledFromBatch: this.cancelledFromBatch,
        versions: this.versions.map((v) => ({ ...v })),
        keys: this.keys.map((k) => ({ ...k })),
      },
      count: this.count,
      batches: this.batches.map((b) => ({
        index: b.index,
        root: b.root,
        time: b.time,
        payload: this.missing.has(b.index) ? null : (this.corrupted.get(b.index) ?? b.payload),
      })),
      slots: chosen,
    };
  }
}
