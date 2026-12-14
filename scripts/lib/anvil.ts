// A local anvil chain for the chain tests: the contracts placed at the test addresses the fixtures use, and a
// scenario replayed onto it transaction by transaction, at the scenario's own times. Development only: every
// sender is an impersonated test address; the only key used signs a test batch for postFor (a test key).
// Calls are encoded here with viem from the compiled ABI, not with the library, so the two encoders check each other.

import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeFunctionResult, encodeAbiParameters, encodeFunctionData, keccak256, toHex, toRlp, type Abi, type Hex } from "viem";
import { batchRoot, fromHex, signPost, toHex as bytesHex, type Bytes } from "../../src/index.ts";
import { CTX, K, TEST_POOL, TEST_REGISTRY, testAddress, type Scenario, type TestKey } from "./fixtures.ts";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "contracts", "out");
const artifact = (name: string) => JSON.parse(readFileSync(join(OUT, `${name}.sol`, `${name}.json`), "utf8")) as { abi: Abi; bytecode: { object: Hex } };

export const STREAM = artifact("Stream");
export const REGISTRY = artifact("Registry");

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const port = (s.address() as { port: number }).port;
      s.close(() => resolve(port));
    });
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

export async function startAnvil(): Promise<Anvil> {
  const port = await freePort();
  const proc = spawn("anvil", ["--host", "127.0.0.1", "--port", String(port), "--optimism", "--slots-in-an-epoch", "1", "--silent"], {
    stdio: "ignore",
  });
  const a = new Anvil(`http://127.0.0.1:${port}`, proc);
  for (let k = 0; k < 100; k++) {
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

export { fromHex };
