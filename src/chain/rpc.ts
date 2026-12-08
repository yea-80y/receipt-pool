// A minimal JSON-RPC client: one transport per operator, batch requests, strict envelopes and strict hex.

import { fromHex, toHex, type Bytes } from "../bytes.ts";

/** Sends one JSON-RPC request or batch (already an object) and returns the parsed JSON answer. */
export interface Transport {
  send(body: unknown): Promise<unknown>;
}

export function httpTransport(url: string): Transport {
  return {
    async send(body) {
      const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
      if (!res.ok) throw new RpcError(`HTTP ${res.status}`);
      return res.json();
    },
  };
}

export class RpcError extends Error {
  constructor(what: string) {
    super(what);
    this.name = "RpcError";
  }
}

export interface Call {
  method: string;
  params: unknown[];
}

/** Sends the calls as one batch and returns their results in order; any error or malformed envelope throws. */
export async function batch(t: Transport, calls: Call[]): Promise<unknown[]> {
  if (calls.length === 0) return [];
  const body = calls.map((c, id) => ({ jsonrpc: "2.0", id, method: c.method, params: c.params }));
  const answer = await t.send(body);
  if (!Array.isArray(answer) || answer.length !== calls.length) throw new RpcError("batch answer of the wrong shape");
  const out: unknown[] = new Array(calls.length);
  const seen = new Set<number>();
  for (const a of answer) {
    if (typeof a !== "object" || a === null) throw new RpcError("answer is not an object");
    const r = a as { jsonrpc?: unknown; id?: unknown; result?: unknown; error?: { message?: unknown } };
    if (r.jsonrpc !== "2.0" || typeof r.id !== "number" || r.id < 0 || r.id >= calls.length || seen.has(r.id)) {
      throw new RpcError("answer with a bad envelope");
    }
    seen.add(r.id);
    if (r.error !== undefined) throw new RpcError(`${calls[r.id]!.method}: ${String(r.error?.message ?? "error")}`);
    if (!("result" in r)) throw new RpcError(`${calls[r.id]!.method}: no result`);
    out[r.id] = r.result;
  }
  return out;
}

export async function one(t: Transport, method: string, params: unknown[]): Promise<unknown> {
  return (await batch(t, [{ method, params }]))[0];
}

/** `0x` + an even number of hex digits. */
export function data(v: unknown, what: string): Bytes {
  if (typeof v !== "string" || !/^0x([0-9a-fA-F]{2})*$/.test(v)) throw new RpcError(`${what}: not hex data`);
  return fromHex(v);
}

/** A JSON-RPC quantity: `0x0` or `0x` + hex digits with no leading zero. */
export function quantity(v: unknown, what: string): bigint {
  if (typeof v !== "string" || !/^0x(0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(v)) throw new RpcError(`${what}: not a quantity`);
  return BigInt(v);
}

export function hexQuantity(n: number | bigint): string {
  return "0x" + BigInt(n).toString(16);
}

export const hex = toHex;
