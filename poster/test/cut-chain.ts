// A chain port that cuts a tick at a chosen call. Every await of a tick is a call through the port (a request, or
// local signing) or a wait for several of them, so the calls of a tick, each cut once before it is made and once
// after it is made with its answer lost, are every place a deadline or a stop can fall.

import { Stopped } from "../../src/chain/index.ts";
import type { ChainPort } from "../src/engine.ts";

/** Calls that reach an operator: a transport ends them with Stopped once the signal has aborted. */
const REQUESTS = ["baseFee", "nonce", "posters", "simulate", "broadcast", "mined", "landedOwn", "shows"] as const;
/** Calls that sign locally: no signal ends them. */
const LOCAL = ["signPost", "signPostFor", "signCancel"] as const;

export type CutMode = "before" | "after";

export class CutPort {
  /** Every call since `arm`, by name, in the order made. */
  readonly calls: string[] = [];
  /** Requests begun after the cut: a tick that is cut makes none. */
  readonly afterCut: string[] = [];
  /** Called at the cut, once: a test reads what was written and sent up to it. */
  onCut: (() => void) | null = null;
  /** The name of the call the cut fell on. */
  cutCall: string | null = null;
  private ctl = new AbortController();
  private at: number | null = null;
  private mode: CutMode = "before";
  readonly port: ChainPort;

  constructor(private readonly inner: ChainPort) {
    const port: Record<string, unknown> = { keyCount: inner.keyCount, addresses: inner.addresses };
    for (const name of REQUESTS) port[name] = (...args: unknown[]) => this.call(name, true, args);
    for (const name of LOCAL) port[name] = (...args: unknown[]) => this.call(name, false, args);
    this.port = port as unknown as ChainPort;
  }

  /** A new tick: the signal to give it, cut at call `at` (never, when null). */
  arm(at: number | null, mode: CutMode = "before"): AbortSignal {
    this.ctl = new AbortController();
    this.at = at;
    this.mode = mode;
    this.calls.length = 0;
    this.afterCut.length = 0;
    this.cutCall = null;
    return this.ctl.signal;
  }

  private cut(name: string): void {
    this.cutCall = name;
    this.onCut?.();
    this.ctl.abort(new Stopped("deadline"));
  }

  private async call(name: string, request: boolean, args: unknown[]): Promise<unknown> {
    const signal = this.ctl.signal;
    const index = this.calls.length;
    this.calls.push(name);
    const f = (this.inner as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>)[name]!;
    if (request && signal.aborted) {
      this.afterCut.push(name);
      throw new Stopped("deadline");
    }
    if (index === this.at && this.mode === "before") {
      this.cut(name);
      if (request) throw new Stopped("deadline");
    }
    const answer = await f.apply(this.inner, args);
    if (index === this.at && this.mode === "after") this.cut(name);
    if (request && signal.aborted) throw new Stopped("deadline");
    return answer;
  }
}
