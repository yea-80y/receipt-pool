// What the gas keys hold and what they spend, from their balances alone: every fee is in them, a cancel's and the base
// layer's data fee too, whatever a transaction was for. It only says; nothing here stops a batch. It never names the
// queue: a spend follows the level, which is public.

import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, writeSync } from "node:fs";
import { join } from "node:path";

const HOUR_MS = 3_600_000;
const HOURS = 24;

export interface MoneyConfig {
  /** A gas key holding less than this is an alarm (wei). */
  keyLowWei: bigint;
  /** All of them together spending more than this in 24 hours is an alarm (wei). */
  daySpendWei: bigint;
}

interface Kept {
  /** Each gas key's balance as last read (address, lowercase -> wei). */
  balances: Record<string, string>;
  /** What was spent in each hour (its number since 1970 -> wei). */
  hours: Record<string, string>;
}

/** Kept across restarts, in a file of its own: a lost one only forgets what the last day cost. */
export class Money {
  private readonly balances = new Map<string, bigint>();
  private readonly hours = new Map<number, bigint>();
  private readonly file: string;
  /** The keys in their own order, as the last reading of this process gave them; none before it. */
  private order: string[] = [];

  constructor(
    dir: string,
    private readonly cfg: MoneyConfig,
  ) {
    if (cfg.keyLowWei < 0n || cfg.daySpendWei < 0n) throw new Error("money: amounts are wei, 0 or more");
    this.file = join(dir, "money.json");
    if (!existsSync(this.file)) return;
    try {
      const k = JSON.parse(readFileSync(this.file, "utf8")) as Kept;
      const balances = Object.entries(k.balances).map(([a, v]) => [a, BigInt(v)] as const);
      const hours = Object.entries(k.hours).map(([h, v]) => [Number(h), BigInt(v)] as const);
      for (const [a, v] of balances) this.balances.set(a, v);
      for (const [h, v] of hours) this.hours.set(h, v);
    } catch {
      // Unreadable: begun again. Nothing but the alarm's last day rests on it.
    }
  }

  /**
   * Takes a reading in. A balance that went down was spent; one that went up was topped up, and what was spent between
   * the same two readings is lost to the count.
   */
  take(balances: ReadonlyMap<string, bigint>, at: number): void {
    const hour = Math.floor(at / HOUR_MS);
    let spent = 0n;
    for (const [key, now] of balances) {
      const was = this.balances.get(key);
      if (was !== undefined && now < was) spent += was - now;
      this.balances.set(key, now);
    }
    // A key no longer used holds nothing of ours to watch.
    for (const key of this.balances.keys()) if (!balances.has(key)) this.balances.delete(key);
    if (spent > 0n) this.hours.set(hour, (this.hours.get(hour) ?? 0n) + spent);
    for (const h of this.hours.keys()) if (h <= hour - HOURS) this.hours.delete(h);
    this.order = [...balances.keys()];
    this.save();
  }

  /** Spent in the last 24 hours, by whole hours. */
  daySpend(at: number): bigint {
    const hour = Math.floor(at / HOUR_MS);
    let sum = 0n;
    for (const [h, v] of this.hours) if (h > hour - HOURS) sum += v;
    return sum;
  }

  alarms(at: number): string[] {
    const spend = this.daySpend(at);
    const out: string[] = [];
    // By its place among the keys, from 0: the log carries no address.
    this.order.forEach((key, k) => {
      const held = this.balances.get(key)!;
      if (held < this.cfg.keyLowWei) out.push(`gas key low: key ${k} holds ${ether(held)} ETH (alarm under ${ether(this.cfg.keyLowWei)}): once it is empty its poster key posts nothing`);
    });
    if (spend > this.cfg.daySpendWei) {
      out.push(`spend: the gas keys spent ${ether(spend)} ETH in the last 24 hours (alarm past ${ether(this.cfg.daySpendWei)}): nothing stops by itself; lower highestLevel in the configuration and send SIGHUP to post less`);
    }
    return out;
  }

  private save(): void {
    const text = (m: ReadonlyMap<string | number, bigint>) => Object.fromEntries([...m].map(([k, v]) => [String(k), String(v)]));
    const next = `${this.file}.next`;
    const fd = openSync(next, "w", 0o600);
    try {
      writeSync(fd, JSON.stringify({ balances: text(this.balances), hours: text(this.hours) } satisfies Kept));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(next, this.file);
  }
}

/** Wei as ether, to six places, rounded down. */
export function ether(wei: bigint): string {
  const micro = wei / 1_000_000_000_000n;
  return `${micro / 1_000_000n}.${String(micro % 1_000_000n).padStart(6, "0")}`;
}
