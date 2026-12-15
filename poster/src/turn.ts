// Whose turn it is to post for a window (spec v1.2 §8, "Window" and "Turns"), as pure functions of block times.
// Every time here is a block timestamp the caller read from the chain, never the machine's: two machines that read
// the same block agree on the turn. bigint, as the library carries block times and deadlines.
//
// The stream refuses a post only when block.timestamp > deadline (Stream.sol `post`, `postFor`), so a deadline is the
// last second a post may land, and on Base several blocks share that second. For a window of length L starting at W
// the main's deadline is W + L/2 - 1 and the standby's W + L - 1: neither reaches into the other's half.

export interface Turn {
  /** W: the start of the window the post is for. */
  readonly window: bigint;
  /** The last block time the post may land at: the deadline it is signed with. */
  readonly deadline: bigint;
}

/**
 * ONE read at ONE block: that block's time, and the times of the main poster's batches (all its keys) in the stream
 * as of that same block; those of earlier windows may be left out. Never a block time from one read beside batches
 * from another: a later block time beside earlier batches can miss a main batch that landed in between.
 */
export interface Snapshot {
  readonly blockTime: bigint;
  readonly mainBatchTimes: readonly bigint[];
}

export class TurnRule {
  /** L: windows start at multiples of it in unix time. */
  readonly window: bigint;
  /** L/2: the first half is the main's turn, the second the standby's. */
  readonly half: bigint;
  /** A post is sent only while latest block time + margin <= its deadline (spec §5: never close to the deadline). */
  readonly margin: bigint;
  // Private, so only this constructor makes a TurnRule: an object of the same shape is not one.
  readonly #checked = true;

  /** No default for the margin: its value is open (poster plan D12). */
  constructor(windowSeconds: number, marginSeconds: number) {
    // Even, so both halves are the same whole number of seconds.
    if (!Number.isSafeInteger(windowSeconds) || windowSeconds <= 0 || windowSeconds % 2 !== 0) {
      throw new Error("the window is a positive even whole number of seconds");
    }
    // Below half a window, so each half keeps at least its first second to send in.
    if (!Number.isSafeInteger(marginSeconds) || marginSeconds < 0 || marginSeconds >= windowSeconds / 2) {
      throw new Error("the margin is a whole number of seconds, at least 0 and below half the window");
    }
    this.window = BigInt(windowSeconds);
    this.half = BigInt(windowSeconds / 2);
    this.margin = BigInt(marginSeconds);
  }
}

/** W = t - (t mod L): the start of the window block time `t` is in. */
export function windowOf(rule: TurnRule, t: bigint): bigint {
  return t - (t % rule.window);
}

/** W + L/2 - 1: the last second of the window's first half. */
export function mainDeadline(rule: TurnRule, window: bigint): bigint {
  return window + rule.half - 1n;
}

/** W + L - 1: the last second of the window. */
export function standbyDeadline(rule: TurnRule, window: bigint): bigint {
  return window + rule.window - 1n;
}

/** Some main batch carries a time inside the window, [W, W + L - 1]. */
export function mainPostedIn(rule: TurnRule, window: bigint, mainBatchTimes: readonly bigint[]): boolean {
  return mainBatchTimes.some((t) => windowOf(rule, t) === window);
}

/**
 * The main's turn, from the latest block time it has seen: the window that block is in, with the main's deadline,
 * while the margin still fits before it. Past that, and so all through the second half, it has no turn.
 */
export function mainTurn(rule: TurnRule, latestBlockTime: bigint): Turn | null {
  const window = windowOf(rule, latestBlockTime);
  // Poster plan D14 (open) may add a case here: the main posting in the second half once one of its own batches
  // carries a time in this window.
  return sendable(rule, latestBlockTime, { window, deadline: mainDeadline(rule, window) });
}

/**
 * The standby's turn, from ONE snapshot: only once it has seen a block timed W + L/2 or later (past the main's
 * deadline), and only when no main batch carries a time in this window. Block times never go down, so a main batch
 * that can land in this window (at W + L/2 - 1 at the latest) landed before that block: it is in the snapshot.
 */
export function standbyTurn(rule: TurnRule, snap: Snapshot): Turn | null {
  const window = windowOf(rule, snap.blockTime);
  if (snap.blockTime <= mainDeadline(rule, window)) return null;
  if (mainPostedIn(rule, window, snap.mainBatchTimes)) return null;
  return sendable(rule, snap.blockTime, { window, deadline: standbyDeadline(rule, window) });
}

/** Never sends close to the deadline: only while latest block time + margin is at or before it. */
function sendable(rule: TurnRule, latestBlockTime: bigint, turn: Turn): Turn | null {
  return latestBlockTime + rule.margin <= turn.deadline ? turn : null;
}
