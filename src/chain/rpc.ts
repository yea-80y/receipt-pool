// A minimal JSON-RPC client: one transport per operator, batch requests, strict envelopes and strict hex. The HTTP
// transport keeps to an operator's rate limit: it paces its calls, ends every request at a time limit, and asks again
// only for the calls an operator refused for its limit.

import { fromHex, toHex, type Bytes } from "../bytes.ts";

/**
 * Sends one JSON-RPC request or batch (already an object) and returns the parsed JSON answer. When `signal` aborts,
 * the promise rejects with `Stopped`, whatever was in flight.
 */
export interface Transport {
  send(body: unknown, signal?: AbortSignal): Promise<unknown>;
}

/**
 * Error codes an operator answers a call with when it refuses it for its rate limit: -32005 (EIP-1474's "limit
 * exceeded"), -32007 (Base's public endpoints), 429 (some providers put the HTTP status in the error). A node that uses
 * -32005 for a query too large is asked again to no effect, within the same bound.
 */
const RATE_LIMIT_CODES: ReadonlySet<number> = new Set([-32005, -32007, 429]);

/** The operator failed: no answer in time, an answer outside the protocol, or an error for a call. */
export class RpcError extends Error {
  readonly code: number | undefined;
  /** Refused for the operator's rate limit: nothing was served, and the same call may be asked again later. */
  readonly rateLimited: boolean;
  /**
   * The operator answered the call itself with this error. False when the request got no answer, the answer was
   * outside the protocol, or the call was refused for the rate limit: then nothing is known of what the call did (a
   * transaction sent may have reached the operator).
   */
  readonly answered: boolean;
  constructor(what: string, opts: { code?: number; rateLimited?: boolean; answered?: boolean } = {}) {
    super(what);
    this.name = "RpcError";
    this.code = opts.code;
    this.rateLimited = opts.rateLimited ?? (opts.code !== undefined && RATE_LIMIT_CODES.has(opts.code));
    this.answered = (opts.answered ?? false) && !this.rateLimited;
  }
}

/**
 * The caller stopped the request: its signal aborted. Not a failure of the operator, so a catch that passes an
 * operator over on RpcError must let it through. A signal aborted with a Stopped (or a subclass) as its reason gives
 * that same object back.
 */
export class Stopped extends Error {
  constructor(what = "stopped") {
    super(what);
    this.name = "Stopped";
  }
}

/** The error a request ends with when the caller's signal aborted. */
export function stoppedBy(signal: AbortSignal): Stopped {
  const r: unknown = signal.reason;
  return r instanceof Stopped ? r : new Stopped(r instanceof Error ? r.message : "stopped");
}

/** Throws the signal's Stopped once it has aborted. */
export function checkSignal(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw stoppedBy(signal);
}

/**
 * `p`, ended with the signal's Stopped as soon as the signal aborts, whatever `p` then does: for work that cannot be
 * given the signal itself (a caller's source, a transport that ignores it).
 */
export function untilStopped<T>(p: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return p;
  if (signal.aborted) {
    p.catch(() => {});
    return Promise.reject(stoppedBy(signal));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => {
      p.catch(() => {});
      reject(stoppedBy(signal));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        if (signal.aborted) reject(stoppedBy(signal));
        else resolve(v);
      },
      (e) => {
        signal.removeEventListener("abort", onAbort);
        reject(signal.aborted ? stoppedBy(signal) : e);
      },
    );
  });
}

export interface Call {
  method: string;
  params: unknown[];
}

/** One call's outcome in a batch answer. */
export type Outcome = { ok: true; result: unknown } | { ok: false; error: RpcError };

/**
 * Sends the calls as one batch and returns each call's outcome in order. An answer outside the protocol (not one
 * well-formed answer per call) throws: then no part of it is trusted.
 */
export async function batchSettled(t: Transport, calls: Call[], signal?: AbortSignal): Promise<Outcome[]> {
  if (calls.length === 0) return [];
  const body = calls.map((c, id) => ({ jsonrpc: "2.0", id, method: c.method, params: c.params }));
  const answer = await t.send(body, signal);
  if (!Array.isArray(answer) || answer.length !== calls.length) throw new RpcError("batch answer of the wrong shape");
  const out: Outcome[] = new Array(calls.length);
  const seen = new Set<number>();
  for (const a of answer) {
    if (typeof a !== "object" || a === null) throw new RpcError("answer is not an object");
    const r = a as { jsonrpc?: unknown; id?: unknown; result?: unknown; error?: unknown };
    if (r.jsonrpc !== "2.0" || typeof r.id !== "number" || r.id < 0 || r.id >= calls.length || seen.has(r.id)) {
      throw new RpcError("answer with a bad envelope");
    }
    seen.add(r.id);
    const method = calls[r.id]!.method;
    if (r.error !== undefined) out[r.id] = { ok: false, error: errorOf(method, r.error) };
    else if (!("result" in r)) throw new RpcError(`${method}: no result`);
    else out[r.id] = { ok: true, result: r.result };
  }
  return out;
}

/** Sends the calls as one batch and returns their results in order; any error or malformed envelope throws. */
export async function batch(t: Transport, calls: Call[], signal?: AbortSignal): Promise<unknown[]> {
  return (await batchSettled(t, calls, signal)).map((o) => {
    if (!o.ok) throw o.error;
    return o.result;
  });
}

export async function one(t: Transport, method: string, params: unknown[], signal?: AbortSignal): Promise<unknown> {
  return (await batch(t, [{ method, params }], signal))[0];
}

function errorOf(method: string, e: unknown): RpcError {
  const x = (typeof e === "object" && e !== null ? e : {}) as { code?: unknown; message?: unknown };
  const code = typeof x.code === "number" ? x.code : undefined;
  return new RpcError(`${method}: ${String(x.message ?? "error")}`, code === undefined ? { answered: true } : { code, answered: true });
}

/** Time for pacing and time limits: real by default; a test or a model gives its own. */
export interface Clock {
  /** Milliseconds, only ever compared with each other. */
  now(): number;
  /** Resolves after `ms`; rejects with the signal's reason as soon as it aborts. */
  sleep(ms: number, signal: AbortSignal): Promise<void>;
}

export const systemClock: Clock = {
  now: () => performance.now(),
  sleep: (ms, signal) =>
    new Promise<void>((resolve, reject) => {
      if (signal.aborted) return reject(signal.reason);
      const onAbort = () => {
        clearTimeout(timer);
        reject(signal.reason);
      };
      const timer = setTimeout(() => {
        signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      signal.addEventListener("abort", onAbort, { once: true });
    }),
};

/**
 * At most `callsPerSecond` calls in any one second (a sliding window), shared by every transport given the same Pace:
 * an operator limits by where the calls come from, not by which of our transports sent them.
 */
export class Pace {
  private readonly sent: { at: number; calls: number }[] = [];
  constructor(
    readonly callsPerSecond: number,
    readonly clock: Clock = systemClock,
  ) {
    if (!(callsPerSecond > 0)) throw new Error("callsPerSecond must be above 0 (Infinity for no pace)");
  }

  private used(now: number): number {
    while (this.sent.length > 0 && this.sent[0]!.at <= now - 1000) this.sent.shift();
    return this.sent.reduce((s, x) => s + x.calls, 0);
  }

  /** Waits until `calls` more fit in the last second, then counts them. A request larger than the budget goes alone. */
  async take(calls: number, signal: AbortSignal): Promise<void> {
    if (this.callsPerSecond === Infinity) return;
    for (;;) {
      const now = this.clock.now();
      const used = this.used(now);
      if (used === 0 || used + calls <= this.callsPerSecond) {
        this.sent.push({ at: now, calls });
        return;
      }
      let over = used + calls - this.callsPerSecond;
      let wait = 1000;
      for (const x of this.sent) {
        over -= x.calls;
        if (over <= 0) {
          wait = x.at + 1000 - now;
          break;
        }
      }
      await this.clock.sleep(Math.max(1, wait), signal);
    }
  }

  /** Counts calls that must not wait (a transaction being sent): the calls after them wait instead. */
  count(calls: number): void {
    if (this.callsPerSecond === Infinity) return;
    this.used(this.clock.now());
    this.sent.push({ at: this.clock.now(), calls });
  }
}

export interface PacedOptions {
  /** Most calls in one request; a larger batch goes as several, answered as one (default 20). */
  callsPerBatch?: number;
  /**
   * Most calls to this operator in any one second, unless `pace` is given (default 20; Infinity for none). A payload
   * read from an operator is two calls, so at 20 a read of 5,000 batches takes over eight minutes: a reader asking its
   * own node, which sets no limit, should pass Infinity.
   */
  callsPerSecond?: number;
  /** A budget shared with the other transports to the same origin. */
  pace?: Pace;
  /** Count this transport's calls in the pace but never wait for it: for transactions being sent. */
  passPace?: boolean;
  /**
   * Each request's limit in ms, from when it is made to the end of its answer's body, its pace wait and its retries
   * included (default 10,000).
   */
  timeoutMs?: number;
  /** How often a call refused for the rate limit is asked again: after 1 s, then 2 s, and so on (default 2). */
  retries?: number;
  /** Ignored when `pace` is given (the pace's clock is used). */
  clock?: Clock;
}

/** Posts one JSON body and returns the parsed answer; rejects when `signal` aborts, whatever stage it is at. */
export type Post = (body: unknown, signal: AbortSignal) => Promise<unknown>;

type Item = { jsonrpc?: unknown; id?: unknown; result?: unknown; error?: unknown };

const NEVER = new AbortController().signal;

function limitedItem(x: unknown): boolean {
  if (typeof x !== "object" || x === null) return false;
  const e = (x as Item).error;
  return typeof e === "object" && e !== null && typeof (e as { code?: unknown }).code === "number" && RATE_LIMIT_CODES.has((e as { code: number }).code);
}

/**
 * A transport over `post` that splits a batch into requests of at most callsPerBatch calls, sends each when the pace
 * allows, ends each at its time limit, and asks again only for the calls refused for the rate limit (a request
 * refused whole, as by HTTP 429, is all of its calls refused). Any other failure of a request fails the whole send:
 * the caller passes the operator over. Answers are matched to calls by id, so an operator may answer in any order;
 * an answer that is not one well-formed answer per call of its request fails the whole send.
 */
export function pacedTransport(post: Post, opts: PacedOptions = {}): Transport {
  const clock = opts.pace?.clock ?? opts.clock ?? systemClock;
  const perBatch = opts.callsPerBatch ?? 20;
  const pace = opts.pace ?? new Pace(opts.callsPerSecond ?? 20, clock);
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const retries = opts.retries ?? 2;
  if (!Number.isSafeInteger(perBatch) || perBatch < 1) throw new Error("callsPerBatch must be a whole number above 0");
  if (!(timeoutMs > 0)) throw new Error("timeoutMs must be above 0");
  if (!Number.isSafeInteger(retries) || retries < 0) throw new Error("retries must be a whole number");

  /**
   * One request: `items` go as a batch (or, `bare`, the one item alone). Returns each item's answer by its id here;
   * calls still refused for the rate limit when the retries or the time run out keep that refusal as their answer.
   */
  async function request(items: Item[], bare: boolean, caller: AbortSignal): Promise<Map<number, Item>> {
    const timer = new AbortController();
    const done = new AbortController();
    clock.sleep(timeoutMs, done.signal).then(
      () => timer.abort(),
      () => {},
    );
    const signal = AbortSignal.any([caller, timer.signal]);
    const deadline = clock.now() + timeoutMs;
    const got = new Map<number, Item>();
    let pending = items;
    try {
      for (let attempt = 0; ; attempt++) {
        let answer: unknown;
        try {
          if (opts.passPace) pace.count(pending.length);
          else await pace.take(pending.length, signal);
          answer = await post(bare ? pending[0] : pending, signal);
        } catch (e) {
          if (caller.aborted) throw stoppedBy(caller);
          if (attempt > 0) return got;
          if (timer.signal.aborted) throw new RpcError(`no answer within ${timeoutMs} ms`);
          if (!(e instanceof RpcError && e.rateLimited)) throw e instanceof RpcError ? e : new RpcError(e instanceof Error ? e.message : String(e));
          answer = undefined;
          for (const p of pending) got.set(p.id as number, { jsonrpc: "2.0", id: p.id, error: { code: e.code ?? 429, message: e.message } });
        }
        if (answer !== undefined) {
          if (bare) got.set(pending[0]!.id as number, answer as Item);
          else if (!Array.isArray(answer) && limitedItem(answer)) {
            for (const p of pending) got.set(p.id as number, { jsonrpc: "2.0", id: p.id, error: (answer as Item).error });
          } else {
            if (!Array.isArray(answer) || answer.length !== pending.length) throw new RpcError("batch answer of the wrong shape");
            // Only what matching needs is checked here; the rest of each envelope is the caller's to check.
            const ids = new Set(pending.map((p) => p.id as number));
            for (const a of answer) {
              if (typeof a !== "object" || a === null) throw new RpcError("answer is not an object");
              const r = a as Item;
              if (typeof r.id !== "number" || !ids.has(r.id)) throw new RpcError("answer with a bad envelope");
              ids.delete(r.id);
              got.set(r.id, r);
            }
          }
        }
        const next = pending.filter((p) => limitedItem(got.get(p.id as number)));
        if (next.length === 0 || attempt >= retries) return got;
        const wait = 1000 * 2 ** attempt;
        if (clock.now() + wait >= deadline) return got;
        try {
          await clock.sleep(wait, signal);
        } catch {
          if (caller.aborted) throw stoppedBy(caller);
          return got;
        }
        pending = next;
      }
    } finally {
      done.abort();
    }
  }

  return {
    async send(body, signal = NEVER) {
      if (signal.aborted) throw stoppedBy(signal);
      if (!Array.isArray(body)) {
        const item = { ...(body as Item), id: 0 };
        const a = (await request([item], true, signal)).get(0)!;
        return typeof a === "object" && a !== null ? { ...a, id: (body as Item).id } : a;
      }
      const items = body as Item[];
      const out: unknown[] = new Array(items.length);
      for (let s = 0; s < items.length; s += perBatch) {
        const part = items.slice(s, s + perBatch).map((it, j) => ({ ...it, id: s + j }));
        for (const [id, a] of await request(part, false, signal)) out[id] = { ...a, id: items[id]!.id };
      }
      return out;
    },
  };
}

/**
 * Posts JSON over HTTP. The signal ends it at any stage, the answer's body included: a request whose headers came
 * and whose body never ends still ends. HTTP 429 is a refusal for the rate limit.
 */
export function httpPost(url: string): Post {
  return async (body, signal) => {
    const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), signal });
    if (!res.ok) {
      res.body?.cancel().catch(() => {});
      throw new RpcError(`HTTP ${res.status}`, res.status === 429 ? { code: 429 } : {});
    }
    const text = await new Promise<string>((resolve, reject) => {
      if (signal.aborted) return reject(signal.reason);
      const onAbort = () => reject(signal.reason);
      signal.addEventListener("abort", onAbort, { once: true });
      res.text().then(
        (t) => {
          signal.removeEventListener("abort", onAbort);
          resolve(t);
        },
        (e) => {
          signal.removeEventListener("abort", onAbort);
          reject(e);
        },
      );
    });
    try {
      return JSON.parse(text);
    } catch {
      throw new RpcError("answer is not JSON");
    }
  };
}

/** An operator over HTTP: paced, with a time limit on every request (see PacedOptions for the defaults). */
export function httpTransport(url: string, opts: PacedOptions = {}): Transport {
  return pacedTransport(httpPost(url), opts);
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
