// A local anvil chain for the chain tests: the contracts placed at the test addresses the fixtures use, and a
// scenario replayed onto it transaction by transaction, at the scenario's own times. Development only: every
// sender is an impersonated test address; the only key used signs a test batch for postFor (a test key).
// Calls are encoded here with viem from the compiled ABI, not with the library, so the two encoders check each other.

import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeFunctionResult, encodeAbiParameters, encodeFunctionData, keccak256, toHex, toRlp, type Abi, type Hex } from "viem";
import { p256 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  batchRoot,
  bytesToBigInt,
  concat,
  eventKey as deriveEventKey,
  fromHex,
  keccakString,
  seatBuyDigest,
  seatKeyId,
  seatPaidDigest,
  seatPassDigest,
  seatReserveDigest,
  signPost,
  toHex as bytesHex,
  uintBE,
  type Bytes,
} from "../../src/index.ts";
import { CTX, K, TEST_CHAIN_ID, TEST_POOL, TEST_REGISTRY, testAddress, testKey, type Scenario, type TestKey } from "./fixtures.ts";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contracts", "out");
const artifact = (name: string) => JSON.parse(readFileSync(join(OUT, `${name}.sol`, `${name}.json`), "utf8")) as { abi: Abi; bytecode: { object: Hex } };

export const STREAM = artifact("Stream");
export const REGISTRY = artifact("Registry");
export const SEAT_BOOK = artifact("SeatBook");

/**
 * The port a process bound itself, from its own "Listening on 127.0.0.1:<port>" line. Refused when the process exits
 * (or `ms` pass) first. Its output is drained after the line, so a full pipe never stops it.
 */
export function listeningPort(proc: ChildProcess, ms = 20_000): Promise<number> {
  return new Promise((resolve, reject) => {
    let seen = "";
    const done = (f: () => void) => {
      clearTimeout(timer);
      proc.off("exit", onExit);
      proc.stdout?.off("data", onData);
      proc.stdout?.resume();
      f();
    };
    const onData = (c: Buffer) => {
      seen = (seen + c.toString("utf8")).slice(-4096);
      const m = /Listening on 127\.0\.0\.1:(\d+)/.exec(seen);
      if (m) done(() => resolve(Number(m[1])));
    };
    const onExit = (code: number | null, signal: string | null) => done(() => reject(new Error(`anvil exited (${code ?? signal}) before it listened`)));
    const timer = setTimeout(() => done(() => reject(new Error("anvil did not say where it listens"))), ms);
    proc.stdout?.on("data", onData);
    proc.stderr?.resume();
    proc.once("exit", onExit);
  });
}

export class Anvil {
  constructor(
    readonly url: string,
    private proc: ChildProcess,
  ) {}

  async rpc(method: string, params: unknown[] = []): Promise<any> {
    const r = await fetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const j = (await r.json()) as { result?: unknown; error?: { message: string } };
    if (j.error) throw new Error(`${method}: ${j.error.message}`);
    return j.result;
  }

  stop(): void {
    this.proc.kill();
  }

  async time(): Promise<bigint> {
    return BigInt((await this.rpc("eth_getBlockByNumber", ["latest", false])).timestamp);
  }

  /** Mines blocks until everything so far is final (finalized = latest - 2 with one slot an epoch). */
  async finalise(): Promise<void> {
    await this.rpc("anvil_mine", ["0x3", "0x1"]);
  }

  async snapshot(): Promise<string> {
    return this.rpc("evm_snapshot");
  }

  async revert(id: string): Promise<void> {
    if (!(await this.rpc("evm_revert", [id]))) throw new Error("revert refused");
  }

  async fund(addr: Bytes): Promise<void> {
    await this.rpc("anvil_impersonateAccount", [bytesHex(addr)]);
    await this.rpc("anvil_setBalance", [bytesHex(addr), "0x56bc75e2d63100000"]);
  }

  /** Waits for a sent transaction's receipt; a reverted one throws. */
  async mined(hash: Hex, what: string): Promise<any> {
    for (let k = 0; k < 50; k++) {
      const r = await this.rpc("eth_getTransactionReceipt", [hash]);
      if (r) {
        if (r.status !== "0x1") throw new Error(`${what} reverted`);
        return r;
      }
      await new Promise((ok) => setTimeout(ok, 50));
    }
    throw new Error(`${what} not mined`);
  }

  /**
   * Sends without waiting for it to be mined. With automine off, several land in one block when their gas limits
   * fit the block's together (the default takes a whole block).
   */
  async submit(from: Bytes, to: Bytes | null, data: Hex, gas = 30_000_000n): Promise<Hex> {
    const tx: Record<string, string> = { from: bytesHex(from), data, gas: toHex(gas) };
    if (to) tx.to = bytesHex(to);
    return this.rpc("eth_sendTransaction", [tx]);
  }

  async send(from: Bytes, to: Bytes | null, data: Hex, what: string): Promise<any> {
    return this.mined(await this.submit(from, to, data), what);
  }

  /** A deposit from the base layer (type 0x7E): no signature; caller and origin are `from`. */
  async deposit(from: Bytes, to: Bytes, data: Hex, label: string): Promise<any> {
    const sourceHash = keccak256(toHex(`receipt-pool/test-deposit/${label}`));
    const raw = ("0x7e" + toRlp([sourceHash, bytesHex(from), bytesHex(to), "0x", "0x", toHex(3_000_000n), "0x", data]).slice(2)) as Hex;
    return this.mined(await this.rpc("eth_sendRawTransaction", [raw]), `deposit ${label}`);
  }
}

/**
 * Starts anvil on a port it picks itself (`--port 0`), read from its own "Listening on" line. A port chosen by a probe
 * that is then closed can be drawn by two test files at once; the second anvil then fails to bind, and a readiness
 * check that takes any answer at the address is answered by the first file's chain (two files mining one chain).
 */
export async function startAnvil(extra: readonly string[] = []): Promise<Anvil> {
  const proc = spawn("anvil", ["--host", "127.0.0.1", "--port", "0", "--optimism", "--slots-in-an-epoch", "1", ...extra], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let port: number;
  try {
    port = await listeningPort(proc);
  } catch (e) {
    proc.kill();
    throw e;
  }
  const a = new Anvil(`http://127.0.0.1:${port}`, proc);
  for (let k = 0; k < 100; k++) {
    if (proc.exitCode !== null || proc.signalCode !== null) break;
    try {
      await a.rpc("eth_chainId");
      return a;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  a.stop();
  throw new Error("anvil did not start");
}

/** Deploys the contracts and places their code at the fixtures' test addresses. */
export async function installContracts(a: Anvil): Promise<void> {
  const deployer = testAddress("deployer");
  await a.fund(deployer);
  const s = await a.send(deployer, null, STREAM.bytecode.object, "deploy Stream");
  await a.rpc("anvil_setCode", [bytesHex(TEST_POOL), await a.rpc("eth_getCode", [s.contractAddress, "latest"])]);
  const regInit = (REGISTRY.bytecode.object + encodeAbiParameters([{ type: "address" }], [bytesHex(TEST_POOL) as Hex]).slice(2)) as Hex;
  const r = await a.send(deployer, null, regInit, "deploy Registry");
  await a.rpc("anvil_setCode", [bytesHex(TEST_REGISTRY), await a.rpc("eth_getCode", [r.contractAddress, "latest"])]);
}

/** Sends one registry call (setKey, register, update, cancel) as `account`, funded and impersonated here. */
export async function registryCall(a: Anvil, account: Bytes, functionName: string, args: unknown[]): Promise<any> {
  await a.fund(account);
  return a.send(account, TEST_REGISTRY, encodeFunctionData({ abi: REGISTRY.abi, functionName, args } as never), functionName);
}

/** The largest deadline: a batch that never expires. */
export const NEVER = (1n << 48n) - 1n;
/** How long after its scenario time a replayed batch may still land. */
const REPLAY_DEADLINE = 600n;

export const postCalldata = (payload: Bytes, deadline: bigint = NEVER): Hex =>
  encodeFunctionData({ abi: STREAM.abi, functionName: "post", args: [bytesHex(payload), deadline] });

/** The stream's postFor call for a batch `signer` signed: Post(root, deadline, seq) by the library's signPost. */
export function signedPostCalldata(signer: TestKey, payload: Bytes, deadline: bigint, seq: bigint): Hex {
  const sig = signPost(CTX, signer.priv, { root: batchRoot(payload), deadline, seq });
  return encodeFunctionData({
    abi: STREAM.abi,
    functionName: "postFor",
    args: [bytesHex(payload), bytesHex(signer.addr), deadline, seq, bytesHex(sig.slice(0, 32)), bytesHex(sig.slice(32, 64))],
  });
}

/** A poster's (count, fingerprint) at the latest block, read with viem. */
export async function headOf(a: Anvil, who: Bytes): Promise<{ count: bigint; fingerprint: Hex }> {
  const data = encodeFunctionData({ abi: STREAM.abi, functionName: "headOf", args: [bytesHex(who)] });
  const out = await a.rpc("eth_call", [{ to: bytesHex(TEST_POOL), data }, "latest"]);
  const [count, fingerprint] = decodeFunctionResult({ abi: STREAM.abi, functionName: "headOf", data: out }) as [number | bigint, Hex];
  return { count: BigInt(count), fingerprint };
}

/** Posts one batch as `from` (funded and impersonated here). */
export async function post(a: Anvil, from: Bytes, payload: Bytes, deadline: bigint = NEVER): Promise<any> {
  await a.fund(from);
  return a.send(from, TEST_POOL, postCalldata(payload, deadline), "post");
}

/**
 * Posts one batch signed by `signer` and sent by `sender` (funded and impersonated here): the batch is the
 * signer's. `seq` defaults to the signer's count at the latest block.
 */
export async function postFor(
  a: Anvil,
  signer: TestKey,
  sender: Bytes,
  payload: Bytes,
  o: { deadline?: bigint; seq?: bigint } = {},
): Promise<any> {
  await a.fund(sender);
  const seq = o.seq ?? (await headOf(a, signer.addr)).count;
  return a.send(sender, TEST_POOL, signedPostCalldata(signer, payload, o.deadline ?? NEVER, seq), "postFor");
}

const done = new WeakMap<Scenario, { keys: number; versions: number; cancelled: boolean; batches: number }>();

/**
 * Replays what the scenario recorded since its last replay: before each batch, the account keys, terms versions
 * (register, then update) and cancel recorded at its index, then the batch; then those recorded after the last
 * batch. Versions and batches keep the scenario's times, so the chain's version pins equal the fixture's; those
 * times must increase. So a scenario can be built and replayed in parts (not across an anvil revert).
 */
export async function replay(a: Anvil, sc: Scenario, o: { deposits?: number[] } = {}): Promise<void> {
  const d = done.get(sc) ?? { keys: 0, versions: 0, cancelled: false, batches: 0 };
  done.set(sc, d);
  const account = K.account.addr;
  const poster = testAddress("poster");
  await a.fund(account);
  await a.fund(poster);
  let last = await a.time();
  const at = async (time: bigint | null) => {
    const t = time ?? last + 1n;
    if (t <= last) throw new Error(`scenario times must increase (${t} after ${last})`);
    await a.rpc("anvil_setNextBlockTimestamp", [Number(t)]);
    last = t;
  };
  const reg = (functionName: string, args: unknown[]) => encodeFunctionData({ abi: REGISTRY.abi, functionName, args });
  const opsAt = async (b: number) => {
    for (; d.keys < sc.keys.length && sc.keys[d.keys]!.fromBatch === b; d.keys++) {
      await at(null);
      await a.send(account, TEST_REGISTRY, reg("setKey", [bytesHex(sc.keys[d.keys]!.key)]), `setKey ${d.keys}`);
    }
    for (; d.versions < sc.versions.length && sc.versions[d.versions]!.fromBatch === b; d.versions++) {
      const v = sc.versions[d.versions]!;
      await at(v.time);
      const data =
        d.versions === 0
          ? reg("register", [bytesHex(sc.salt), sc.N, bytesHex(sc.root), bytesHex(v.terms)])
          : reg("update", [bytesHex(sc.eventKey), bytesHex(v.terms)]);
      await a.send(account, TEST_REGISTRY, data, `terms ${d.versions}`);
    }
    if (sc.cancelled && !d.cancelled && sc.cancelledFromBatch === b) {
      await at(null);
      await a.send(account, TEST_REGISTRY, reg("cancel", [bytesHex(sc.eventKey)]), "cancel");
      d.cancelled = true;
    }
  };
  for (; d.batches < sc.count; d.batches++) {
    await opsAt(d.batches);
    const batch = sc.batches[d.batches]!;
    await at(batch.time);
    const data = postCalldata(batch.payload!, batch.time + REPLAY_DEADLINE);
    if (o.deposits?.includes(d.batches)) await a.deposit(poster, TEST_POOL, data, `${sc.name}/${d.batches}`);
    else await a.send(poster, TEST_POOL, data, `post ${d.batches}`);
  }
  await opsAt(sc.count);
  if (d.keys !== sc.keys.length || d.versions !== sc.versions.length || sc.cancelled !== d.cancelled) {
    throw new Error("the scenario recorded a change before a batch already on the chain");
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The seat book. Its code is placed at a test address like the stream's and the registry's (the class root of a
// seated event names the book, so the address is known before deploying). The witnesses' keys and the buyers' P-256
// keys are TEST keys from public labels; the calls carry real signatures, which the book checks (the P-256 one with
// the precompile at 0x100, which anvil started with --optimism has).

/** Where installSeatBook puts the book unless told otherwise (the address the contract fixtures name). */
export const TEST_BOOK = testAddress("seat-book");

/** Deploys a seat book built with the test registry's address and places its code at `at`. */
export async function installSeatBook(a: Anvil, at: Bytes = TEST_BOOK): Promise<Bytes> {
  const deployer = testAddress("deployer");
  await a.fund(deployer);
  const init = (SEAT_BOOK.bytecode.object + encodeAbiParameters([{ type: "address" }], [bytesHex(TEST_REGISTRY) as Hex]).slice(2)) as Hex;
  const r = await a.send(deployer, null, init, "deploy SeatBook");
  await a.rpc("anvil_setCode", [bytesHex(at), await a.rpc("eth_getCode", [r.contractAddress, "latest"])]);
  return at;
}

/** A seat event in a book: its key (the registry's key for the same account and salt) and its two witnesses. */
export interface SeatEvent {
  book: Bytes;
  eventKey: Bytes;
  /** Signs payments: the key that can sell. */
  pay: TestKey;
  /** Signs reservation passes. */
  pass: TestKey;
}

/**
 * Registers the seat event of `account`'s pool event `salt` in the book. The account sends it, so the book's key is
 * the registry's for the same salt. No controller; a reservation lasts 600 seconds.
 */
export async function registerSeats(
  a: Anvil,
  o: { account: Bytes; salt: Bytes; seats: number; book?: Bytes; pay?: TestKey; pass?: TestKey; maxGroup?: number },
): Promise<SeatEvent> {
  const book = o.book ?? TEST_BOOK;
  const pay = o.pay ?? testKey("seat-book/pay-witness");
  const pass = o.pass ?? testKey("seat-book/pass-witness");
  await a.fund(o.account);
  const data = encodeFunctionData({
    abi: SEAT_BOOK.abi,
    functionName: "register",
    args: [bytesHex(o.salt), bytesHex(pay.addr), bytesHex(pass.addr), bytesHex(new Uint8Array(20)), o.seats, 600, 600 + 900, o.maxGroup ?? 8],
  });
  await a.send(o.account, book, data, "register seats");
  return { book, eventKey: deriveEventKey(TEST_CHAIN_ID, TEST_REGISTRY, o.account, o.salt), pay, pass };
}

/** A buyer's fresh P-256 key: a TEST key from a public label, made as the contract fixtures make theirs. */
export interface P256Key {
  d: Bytes;
  x: Bytes;
  y: Bytes;
  keyId: Bytes;
}

export function p256Key(label: string): P256Key {
  const n = p256.Point.Fn.ORDER;
  const d = uintBE((bytesToBigInt(keccakString(`receipt-pool/test-p256/${label}`)) % (n - 1n)) + 1n, 32);
  const pub = p256.getPublicKey(d, false);
  const x = pub.slice(1, 33);
  const y = pub.slice(33, 65);
  return { d, x, y, keyId: seatKeyId(x, y) };
}

/** A witness's signature as the book takes it: 65 bytes, r || s || v (27 or 28), over the typed-data digest. */
function witnessSig(signer: TestKey, digest: Bytes): Hex {
  const sig = secp256k1.sign(digest, signer.priv, { prehash: false, format: "recovered", lowS: true });
  return bytesHex(concat(sig.slice(1, 65), new Uint8Array([27 + sig[0]!]))) as Hex;
}

/** The buyer's key and its P-256 signature over a digest (the book checks it with the precompile). */
function signedKey(buyer: P256Key, digest: Bytes) {
  const sig = p256.sign(digest, buyer.d, { prehash: false });
  return { x: bytesHex(buyer.x), y: bytesHex(buyer.y), r: bytesHex(sig.slice(0, 32)), s: bytesHex(sig.slice(32, 64)) };
}

/** The book's reserve call for `seats` (ascending), one pass a place, signed by the buyer's key. */
export function reserveCalldata(ev: SeatEvent, seats: number[], buyer: P256Key, passesUntil: bigint = NEVER): Hex {
  const passes = seats.map((_, place) => witnessSig(ev.pass, seatPassDigest(TEST_CHAIN_ID, ev.book, ev.eventKey, buyer.keyId, place, passesUntil)));
  const key = signedKey(buyer, seatReserveDigest(TEST_CHAIN_ID, ev.book, ev.eventKey, seats));
  return encodeFunctionData({ abi: SEAT_BOOK.abi, functionName: "reserve", args: [bytesHex(ev.eventKey), seats, key, passes, passesUntil] });
}

/** One purchase: seats strictly ascending, an owner and a ref for each, and the buyer's one-time X25519 key part. */
export interface SeatPurchase {
  seats: number[];
  owners: Bytes[];
  refs: Bytes[];
  keyPart: Bytes;
}

/** The book's buy call for `p`, with the pay witness's payment for each seat, signed by the buyer's key. */
export function buyCalldata(ev: SeatEvent, p: SeatPurchase, buyer: P256Key, paidUntil: bigint = NEVER): Hex {
  const paid = p.seats.map((q) => witnessSig(ev.pay, seatPaidDigest(TEST_CHAIN_ID, ev.book, ev.eventKey, buyer.keyId, q, paidUntil)));
  const key = signedKey(buyer, seatBuyDigest(TEST_CHAIN_ID, ev.book, ev.eventKey, p.seats, p.owners, p.refs, p.keyPart));
  const purchase = {
    seats: p.seats,
    paid,
    owners: p.owners.map((o) => bytesHex(o) as Hex),
    refs: p.refs.map((r) => bytesHex(r) as Hex),
    keyPart: bytesHex(p.keyPart) as Hex,
    paidUntil,
  };
  return encodeFunctionData({ abi: SEAT_BOOK.abi, functionName: "buy", args: [bytesHex(ev.eventKey), purchase, key] });
}

/** Anyone may send a reservation or a purchase: the book checks the signatures, never the sender. */
export const SEAT_SENDER = testAddress("seat-book/sender");

export async function reserveSeats(a: Anvil, ev: SeatEvent, seats: number[], buyer: P256Key): Promise<any> {
  await a.fund(SEAT_SENDER);
  return a.send(SEAT_SENDER, ev.book, reserveCalldata(ev, seats, buyer), "reserve");
}

export async function buySeats(a: Anvil, ev: SeatEvent, p: SeatPurchase, buyer: P256Key): Promise<any> {
  await a.fund(SEAT_SENDER);
  return a.send(SEAT_SENDER, ev.book, buyCalldata(ev, p, buyer), "buy");
}

/** One transaction to put in a block with others: who sends it, where, and its call data. */
export interface Send {
  from: Bytes;
  to: Bytes;
  data: Hex;
}

/** A batch posted with post by `from` (funded and impersonated by inOneBlock), as one Send. */
export const postSend = (from: Bytes, payload: Bytes): Send => ({ from, to: TEST_POOL, data: postCalldata(payload) });
/** A purchase sent by SEAT_SENDER, as one Send. */
export const buySend = (ev: SeatEvent, p: SeatPurchase, buyer: P256Key): Send => ({ from: SEAT_SENDER, to: ev.book, data: buyCalldata(ev, p, buyer) });

/**
 * Mines `sends` in ONE block, in the order given: e.g. two purchases, or a purchase before or after a stream batch.
 * Automine is off while they are submitted; each carries a priority fee below the one before it, so the block takes
 * them in that order (checked: each receipt's index in the block). Returns the receipts, in the order given.
 */
export async function inOneBlock(a: Anvil, sends: Send[]): Promise<any[]> {
  for (const s of sends) await a.fund(s.from);
  const hashes: Hex[] = [];
  await a.rpc("evm_setAutomine", [false]);
  try {
    for (const [k, s] of sends.entries()) {
      const tip = BigInt(sends.length - k) * 1_000_000_000n;
      hashes.push(
        await a.rpc("eth_sendTransaction", [
          {
            from: bytesHex(s.from),
            to: bytesHex(s.to),
            data: s.data,
            gas: toHex(3_000_000n),
            maxPriorityFeePerGas: toHex(tip),
            maxFeePerGas: toHex(tip + 100_000_000_000n),
          },
        ]),
      );
    }
    await a.rpc("evm_mine", []);
  } finally {
    await a.rpc("evm_setAutomine", [true]);
  }
  const receipts = await Promise.all(hashes.map((h, k) => a.mined(h, `send ${k} of one block`)));
  if (new Set(receipts.map((r) => r.blockNumber)).size !== 1) throw new Error("the sends did not land in one block");
  receipts.forEach((r, k) => {
    if (Number(r.transactionIndex) !== k) throw new Error(`send ${k} landed at place ${Number(r.transactionIndex)} of its block`);
  });
  return receipts;
}

export { fromHex };
