// Operators for the chain tests: the same anvil node seen through transports that can be made to lie, or that
// write down every request they pass on.

import { keccakString, toHex } from "../../src/index.ts";
import { httpTransport, type Operator, type PacedOptions, type Transport } from "../../src/chain/index.ts";

/** A local node sets no rate limit, so the tests do not pace their calls. */
export const LOCAL: PacedOptions = { callsPerSecond: Infinity };

export type Req = { id: number; method: string; params: any[] };
export type Res = { id: number; result?: unknown };

export const sel = (sig: string) => toHex(keccakString(sig).slice(0, 4));

/** A transport that passes each answer through `change` (which may also replace it by asking the node itself). */
export function lying(url: string, change: (req: Req, result: any, inner: Transport) => unknown | Promise<unknown>): Transport {
  const inner = httpTransport(url, LOCAL);
  return {
    async send(body) {
      const answer = (await inner.send(body)) as Res[];
      const reqs = body as Req[];
      return Promise.all(
        answer.map(async (r) => ("result" in r ? { ...r, result: await change(reqs[r.id]!, r.result, inner) } : r)),
      );
    },
  };
}

/** A transport that writes down every request it passes on. */
export function counting(url: string, seen: Req[], through?: Transport): Transport {
  const inner = through ?? httpTransport(url, LOCAL);
  return {
    async send(body) {
      seen.push(...(body as Req[]));
      return inner.send(body);
    },
  };
}

export const isCall = (req: Req, sig: string) => req.method === "eth_call" && String(req.params[0].data).startsWith(sel(sig));
export const flipLast = (h: string) => h.slice(0, -1) + (h.endsWith("0") ? "1" : "0");

export function operators(url: string, x?: Transport, y?: Transport, noLogs = false): [Operator, Operator] {
  return [
    { name: "a", transport: x ?? httpTransport(url, LOCAL), noLogs },
    { name: "b", transport: y ?? httpTransport(url, LOCAL), noLogs },
  ];
}
