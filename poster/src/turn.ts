// Whose turn it is to post for a window (SPEC §9, "Window" and "Turns"), as pure functions of block times.
// Every time here is a block timestamp the caller read from the chain, never the machine's: two machines that read
// the same blocks agree on the turn. bigint, as the library carries block times and deadlines.
//
// The stream refuses a post only when block.timestamp > deadline (Stream.sol `post`, `postFor`): it has no "not
// before". A deadline is the last second a post may land, and on Base several blocks share that second. For a
// window of length L starting at W the main's first deadline is W + L/2 - 1, and W + L - 1 is the standby's and the
// main's second (rule M below).
//
// Each turn is decided from two blocks. The RIGHT to post for W comes from a block the poster will not see replaced
// (the agreed safe block of two operators): a post signed on the strength of a block that a reorg then replaces can
// land in a rebuilt block of an earlier window, beside the other poster's batch there. Whether there is still TIME
// comes from the latest block: the margin.
//
//   M. A main key signs for the window W of a block it will not see replaced (timed in W), with deadline
//      W + L/2 - 1; or with deadline W + L - 1, and then only after it has read, at such a block, a batch of its own
//      set timed in W .. W + L/2 - 1.
//   S. A standby key signs for the window W of ONE snapshot (a block it will not see replaced, timed W + L/2 or
//      later, with every main batch as of that block), only when no main batch in it is timed inside W, with
//      deadline W + L - 1.
//
// With those reads standing, no window holds a batch of each. A batch timed in W was signed for W: it lands after
// the block its right was read at, which is timed in the window it signs for, and by its deadline, which is inside
// that window. A standby batch in W was signed after its snapshot block b, timed W + L/2 or later. A main batch in W
// with the first deadline is timed at most W + L/2 - 1, so its block is before b and it was in the snapshot. One
// with the second deadline was signed after a main batch timed in W's first half had been read, and that batch was
// in the snapshot the same way. A main poster or a standby is a SET of keys: a batch of any key of the set is that
// poster's batch.

export interface Turn {
  /** W: the start of the window the post is for. */
  readonly window: bigint;
  /** The last block time the post may land at: the deadline it is signed with. */
  readonly deadline: bigint;
}

/**
 * ONE read at ONE block the poster will not see replaced (the agreed safe block): that block's time, and the times
 * of the main poster set's batches (all its keys) in the stream as of that same block; those of earlier windows may
 * be left out. Never a block time from one read beside batches from another: a later block time beside earlier
 * batches can miss a main batch that landed in between.
 */
export interface Snapshot {
  readonly blockTime: bigint;
  readonly mainBatchTimes: readonly bigint[];
}

export class TurnRule {
  /** L: windows start at multiples of it in unix time. */
  readonly window: bigint;
  /** L/2: the main's first deadline ends the first half. */
  readonly half: bigint;
  /** A post is signed and sent only while latest block time + margin <= its deadline (SPEC §5.1, §9). */
  readonly margin: bigint;
  // Private, so only this constructor makes a TurnRule: an object of the same shape is not one.
  readonly #checked = true;

  /** No default for the margin: it is the operator's policy (decision D12 starts it at 30 s), set where it is used. */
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

/** Some main batch carries a time in the window's first half, [W, W + L/2 - 1]: the main holds the window. */
export function mainHolds(rule: TurnRule, window: bigint, mainBatchTimes: readonly bigint[]): boolean {
  return mainBatchTimes.some((t) => t >= window && t <= mainDeadline(rule, window));
}

/**
 * Rule M, first deadline: the window the safe block is in, with deadline W + L/2 - 1, while the latest block still
 * leaves the margin before it. A safe block in the second half gives no turn: the latest is past the deadline.
 */
export function mainTurn(rule: TurnRule, safeBlockTime: bigint, latestBlockTime: bigint): Turn | null {
  const window = windowOf(rule, safeBlockTime);
  return sendable(rule, safeBlockTime, latestBlockTime, { window, deadline: mainDeadline(rule, window) });
}

/**
 * Rule M, second deadline: once a snapshot at the safe block shows a batch of the main's own set timed in the
 * first half of that block's window, the window with deadline W + L - 1, while the latest block leaves the margin.
 * Every standby snapshot that could act in that window is taken later and shows the same batch, so it stays out.
 */
export function mainHeldTurn(rule: TurnRule, snap: Snapshot, latestBlockTime: bigint): Turn | null {
  const window = windowOf(rule, snap.blockTime);
  if (!mainHolds(rule, window, snap.mainBatchTimes)) return null;
  return sendable(rule, snap.blockTime, latestBlockTime, { window, deadline: standbyDeadline(rule, window) });
}

/**
 * Rule S, from ONE snapshot at the safe block: only once that block is timed W + L/2 or later (past the main's first
 * deadline), and only when no main batch carries a time in this window. Block times never go down, so a main batch
 * that can land in this window with the first deadline (at W + L/2 - 1 at the latest) is in the snapshot.
 */
export function standbyTurn(rule: TurnRule, snap: Snapshot, latestBlockTime: bigint): Turn | null {
  const window = windowOf(rule, snap.blockTime);
  if (snap.blockTime <= mainDeadline(rule, window)) return null;
  if (mainPostedIn(rule, window, snap.mainBatchTimes)) return null;
  return sendable(rule, snap.blockTime, latestBlockTime, { window, deadline: standbyDeadline(rule, window) });
}

/**
 * Never sends close to the deadline: only while latest block time + margin is at or before it. Every deadline is
 * inside its window, so a latest block in a later window than the right's block gives no turn by this check alone.
 * A latest block timed before the right's block is not a view of the chain that block is on: no turn.
 */
function sendable(rule: TurnRule, rightBlockTime: bigint, latestBlockTime: bigint, turn: Turn): Turn | null {
  if (latestBlockTime < rightBlockTime) return null;
  return latestBlockTime + rule.margin <= turn.deadline ? turn : null;
}
