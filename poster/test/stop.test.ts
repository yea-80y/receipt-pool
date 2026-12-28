// The program around the tick (main.ts), run as a program against a local operator that can hang, be slow or be
// silent: a stop ends it at once whatever it is waiting for, a tick past its deadline is cut and says where, a slow
// tick is said, a silent send operator at the start is asked again, and a timing that could make the clock's cancel
// late is refused before anything is asked.

import { after, test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { chunkAddress, toHex } from "../../src/index.ts";
import { Store } from "../src/store.ts";

type Hex = `0x${string}`;

const dirs: string[] = [];
const closers: (() => void)[] = [];
after(() => {
  for (const c of closers) c();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

/**
 * An operator that knows no txpool method and gives every gas key nonce 0, so the program starts; every other
 * method it does not know, so every read of the stream fails. `how` says what it does with a request first.
 */
async function operator() {
  const state = {
    /** Requests left that get no answer at all, whatever they ask. */
    silentFor: 0,
    /** Reads of the stream (anything but the start's questions) get no answer at all. */
    hangReads: false,
    /** The gas keys' nonces get no answer at all. */
    hangNonces: false,
    /** Sends get no answer at all. */
    hangSends: false,
    /** Questions for the gas keys' nonces left that are answered with `nonceError`, the operator's own error. */
    nonceErrors: 0,
    nonceError: { code: -32000, message: "header not found" },
    /** Every answer waits this long. */
    delayMs: 0,
  };
  const asked: string[] = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const msgs = JSON.parse(body) as { id: number; method: string }[] | { id: number; method: string };
      const list = Array.isArray(msgs) ? msgs : [msgs];
      for (const m of list) asked.push(m.method);
      if (state.silentFor > 0) return void state.silentFor--;
      const start = list.every((m) => m.method.startsWith("txpool_") || m.method === "eth_getTransactionCount");
      if (state.hangReads && !start) return;
      if (state.hangNonces && list.some((m) => m.method === "eth_getTransactionCount")) return;
      if (state.hangSends && list.some((m) => m.method === "eth_sendRawTransaction")) return;
      const erred = state.nonceErrors > 0 && list.some((m) => m.method === "eth_getTransactionCount") ? (state.nonceErrors--, true) : false;
      const out = list.map((m) =>
        m.method === "eth_getTransactionCount"
          ? erred
            ? { jsonrpc: "2.0", id: m.id, error: state.nonceError }
            : { jsonrpc: "2.0", id: m.id, result: "0x0" }
          : { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "method not found" } },
      );
      setTimeout(() => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(Array.isArray(msgs) ? out : out[0]));
      }, state.delayMs);
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  closers.push(() => (server.closeAllConnections(), server.close()));
  const a = server.address();
  return { url: `http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`, state, asked };
}

const key = () => `0x${randomBytes(32).toString("hex")}`;

/**
 * Starts main.ts on a config; `exit` resolves when it has ended, with how long after `stop()` that was. `seed` writes
 * to the data directory before the program opens it; `preload` is a module loaded before main.ts.
 */
function start(url: string, cfg: Record<string, unknown>, opts: { seed?: (dataDir: string) => void; preload?: string } = {}) {
  const d = mkdtempSync(join(tmpdir(), "rp-stop-"));
  dirs.push(d);
  const posterKeysFile = join(d, "poster-keys.json");
  const gasKeysFile = join(d, "gas-keys.json");
  writeFileSync(posterKeysFile, JSON.stringify([key()]));
  writeFileSync(gasKeysFile, JSON.stringify([key()]));
  chmodSync(posterKeysFile, 0o600);
  chmodSync(gasKeysFile, 0o600);
  const dataDir = join(d, "data");
  const full = {
    mode: "poster",
    chainId: "84532",
    stream: `0x${"11".repeat(20)}`,
    operators: [
      { name: "a", url },
      { name: "b", url },
    ],
    sendUrl: url,
    posterKeysFile,
    gasKeysFile,
    tills: [],
    dataDir,
    marginSeconds: 30,
    inbox: { host: "127.0.0.1", port: 0, openPerMinute: 10 },
    ...cfg,
  };
  const path = join(d, "config.json");
  writeFileSync(path, JSON.stringify(full));
  opts.seed?.(dataDir);
  const preload = opts.preload ? ["--import", opts.preload] : [];
  const child = spawn(process.execPath, ["--import", "tsx", ...preload, new URL("../src/main.ts", import.meta.url).pathname, path], { stdio: ["ignore", "pipe", "pipe"] });
  const io = { out: "", err: "" };
  child.stdout.on("data", (c) => (io.out += String(c)));
  child.stderr.on("data", (c) => (io.err += String(c)));
  let stoppedAt: number | null = null;
  const exit = new Promise<{ code: number | null; signal: string | null; afterStopMs: number | null }>((resolve) => {
    child.on("exit", (code, signal) => resolve({ code, signal, afterStopMs: stoppedAt === null ? null : performance.now() - stoppedAt }));
  });
  // Whatever a test finds, its program does not outlive it.
  const guard = setTimeout(() => child.kill("SIGKILL"), 60_000);
  void exit.then(() => clearTimeout(guard));
  return {
    io,
    dataDir,
    exit,
    /** Holds the whole program still for `ms`, as a machine that sleeps or a disk that hangs does. */
    hold: async (ms: number) => {
      child.kill("SIGSTOP");
      await new Promise((r) => setTimeout(r, ms));
      child.kill("SIGCONT");
    },
    stop: () => {
      stoppedAt = performance.now();
      child.kill("SIGTERM");
      return exit;
    },
  };
}

/** Stops the program and waits for its end; fails when it is still running `ms` later. */
async function stopped(p: ReturnType<typeof start>, ms = 6_000) {
  const ended = await Promise.race([p.stop(), new Promise<null>((r) => setTimeout(() => r(null), ms).unref())]);
  if (ended === null) assert.fail(`still running ${ms} ms after the stop:\n${p.io.out}\n${p.io.err}`);
  return ended;
}

/** A port nothing listens on. */
async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const a = s.address();
  await new Promise((r) => s.close(r));
  return typeof a === "object" && a ? a.port : 0;
}

/** Waits until `seen` holds, or fails with what the program printed. */
async function until(seen: () => boolean, p: { io: { out: string; err: string } }, what: string, ms = 20_000): Promise<void> {
  const began = performance.now();
  while (!seen()) {
    if (performance.now() - began > ms) assert.fail(`${what} not seen in ${ms} ms:\n${p.io.out}\n${p.io.err}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

test("a stop while a read hangs ends the program at once, having cancelled and sent nothing", async () => {
  const op = await operator();
  op.state.hangReads = true;
  // No read answers and none times out for a minute: only the stop can end the tick it is in.
  const p = start(op.url, { tickSeconds: 5, rpc: { callsPerSecond: 1000, readTimeoutMs: 60_000 } });
  await until(() => op.asked.some((m) => !m.startsWith("txpool_") && m !== "eth_getTransactionCount"), p, "the first read");
  await new Promise((r) => setTimeout(r, 200));
  const ended = await p.stop();
  assert.deepEqual([ended.code, ended.signal], [0, null], p.io.out + p.io.err);
  assert.ok(ended.afterStopMs! < 2_000, `ended ${Math.round(ended.afterStopMs!)} ms after the stop`);
  assert.match(p.io.out, / stopped\n$/);
  assert.equal(op.asked.includes("eth_sendRawTransaction"), false, "a stop sends nothing");
  assert.doesNotMatch(p.io.out, /tick cut|tick failed/, "the stopped tick is not reported as a fault");
});

test("a tick past its deadline is cut, says the step it was in, and the next starts at once", async () => {
  const op = await operator();
  op.state.hangReads = true;
  const p = start(op.url, { tickSeconds: 5, tickDeadlineSeconds: 0.5, rpc: { callsPerSecond: 1000, readTimeoutMs: 60_000, sendTimeoutMs: 100 } });
  const cuts = () => p.io.out.split("\n").filter((l) => / tick cut after \d+ ms: cut at the finalised read: deadline; nothing written or sent since, the next tick starts with the clock's cancels$/.test(l));
  await until(() => cuts().length >= 3, p, "three cut ticks");
  const ms = cuts().map((l) => Number(/after (\d+) ms/.exec(l)![1]));
  for (const m of ms) assert.ok(m >= 450 && m < 1_500, `cut after ${m} ms, at its 500 ms deadline`);
  // At once: three ticks 5 s apart would have taken ten seconds and more.
  const times = cuts().map((l) => Date.parse(l.split(" ")[0]!));
  assert.ok(times[2]! - times[0]! < 3_000, `three cuts in ${times[2]! - times[0]!} ms`);
  assert.equal((await p.stop()).code, 0);
});

/** A journal holding one post of poster key 0 with this payload, its deadline long past: the first look owes it a cancel. */
function pastDue(dataDir: string, payload: Buffer): void {
  const store = Store.open(dataDir);
  store.freeze({ root: rootOf(payload), slot: "w:1", payload: toHex(payload) as Hex, entries: [], key: 0, at: 0 });
  store.attempt(rootOf(payload), { seq: 0, deadline: 1n, sig: `0x${"00".repeat(65)}`, nonce: 0 }, { hash: `0x${"11".repeat(32)}`, raw: "0x02", maxFeePerGas: 2_000_000n, maxPriorityFeePerGas: 1_000_000n });
  store.close();
}
const rootOf = (payload: Buffer) => toHex(chunkAddress(payload)) as Hex;

test("a tick cut after its clock's step got no answer for a cancel prints that alarm beside its cut line, on every such tick", async () => {
  const op = await operator();
  // Every send and every read hangs: the cancel's two sends end at their 300 ms limit, the finalised read at the cut.
  op.state.hangReads = true;
  const payload = randomBytes(4000);
  const p = start(op.url, { tickSeconds: 0.2, tickDeadlineSeconds: 1.5, rpc: { callsPerSecond: 1000, readTimeoutMs: 60_000, sendTimeoutMs: 300 } }, { seed: (d) => pastDue(d, payload) });
  const cut = / tick cut after \d+ ms: cut at the finalised read: deadline; nothing written or sent since, the next tick starts with the clock's cancels$/;
  const alarm = new RegExp(` cancel not sent: the send operator gave no answer for the cancel of ${rootOf(payload)} \\(deadline 1\\); it has answered no send for \\d+ s, and no other operator is asked$`);
  const lines = () => p.io.out.split("\n");
  await until(() => lines().filter((l) => alarm.test(l)).length >= 2, p, "the alarm on two cut ticks");
  // Each right after its tick's cut line.
  const at = lines().flatMap((l, k) => (alarm.test(l) ? [k] : []));
  for (const k of at) assert.match(lines()[k - 1]!, cut, p.io.out);
  assert.equal(op.asked.includes("eth_sendRawTransaction"), true);
  assert.equal((await stopped(p)).code, 0);
});

test("a tick that fails after its clock's step got no answer for a cancel prints that alarm beside its failed line, on every such tick", async () => {
  // The reads fail at once; the send operator answers the start and never a send; each tick then fails at the
  // cancels at the read (a preload), its looks having sent the cancel owed twice each.
  const read = await operator();
  const send = await operator();
  send.state.hangSends = true;
  const payload = randomBytes(4000);
  const p = start(read.url, { sendUrl: send.url, tickSeconds: 0.2, tickDeadlineSeconds: 2, rpc: { callsPerSecond: 1000, sendTimeoutMs: 100 } }, { seed: (d) => pastDue(d, payload), preload: new URL("./failing-tick.ts", import.meta.url).href });
  const failed = / tick failed: the cancels at the read failed \(planted by the test\)$/;
  const alarm = new RegExp(` cancel not sent: the send operator gave no answer for the cancel of ${rootOf(payload)} \\(deadline 1\\); it has answered no send for \\d+ s, and no other operator is asked$`);
  const lines = () => p.io.out.split("\n");
  await until(() => lines().filter((l) => alarm.test(l)).length >= 2, p, "the alarm on two failed ticks");
  // Each among its own tick's lines: the last tick line before it is that tick's failed line, not the previous
  // tick's closing "slow" line (its failed reads are alarmed between the two).
  const all = lines();
  for (const [k, l] of all.entries()) {
    if (!alarm.test(l)) continue;
    let j = k - 1;
    while (j >= 0 && !/ tick failed: | slow: a tick took /.test(all[j]!)) j--;
    assert.match(all[j] ?? "", failed, p.io.out);
  }
  assert.doesNotMatch(p.io.out, /tick cut/, "failed, not cut");
  assert.equal((await stopped(p)).code, 0);
});

test("a tick that goes long without a look, or takes over twice its period, is said on every such tick", async () => {
  const op = await operator();
  op.state.delayMs = 350;
  // Each read fails after one slow answer: 350 ms a read, a tick of three over a second. The send operator is another,
  // quick one: three of its time limits must fit inside the deadline.
  const send = await operator();
  const p = start(op.url, { tickSeconds: 0.2, tickDeadlineSeconds: 0.6, sendUrl: send.url, rpc: { callsPerSecond: 1000, sendTimeoutMs: 150 } });
  const lines = (re: RegExp) => p.io.out.split("\n").filter((l) => re.test(l));
  await until(() => lines(/ slow: a tick took \d+ ms, over twice the 200 ms between ticks/).length >= 2, p, "two slow ticks");
  assert.ok(lines(/ slow: \d+ ms without a look at the clock's cancels, ending in the (finalised|safe|latest) read \(a tick is cut at 600 ms\)/).length >= 2, p.io.out);
  assert.equal(lines(/tick cut/).length, 0, "slow, and inside its deadline at every look");
  assert.equal((await p.stop()).code, 0);
});

test("a send operator silent at the start is asked again in the same process, which starts when it answers; a stop while it waits ends it", async () => {
  const op = await operator();
  op.state.silentFor = 2;
  const p = start(op.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000, sendTimeoutMs: 300 } });
  await until(() => /poster: 1 poster keys/.test(p.io.out), p, "the start");
  const again = p.io.out.split("\n").filter((l) => / start: checking the send operator: no answer from the send operator \(.*\); asking again$/.test(l));
  assert.equal(again.length, 2, p.io.out);
  assert.equal((await p.stop()).code, 0);
  // Silent for good: it goes on asking, opens nothing, and a stop ends it.
  const never = await operator();
  never.state.silentFor = Infinity;
  const q = start(never.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000, sendTimeoutMs: 300 } });
  await until(() => q.io.out.split("asking again").length > 3, q, "three more tries");
  const ended = await q.stop();
  assert.deepEqual([ended.code, existsSync(q.dataDir)], [0, false], q.io.out + q.io.err);
  assert.ok(ended.afterStopMs! < 2_000);
});

test("an error the send operator answers at the start is asked again in the same process a tick apart, in its own words, and the program starts once it answers; a stop while it keeps answering so ends it", async () => {
  // A node behind (-32000) and the operator's rate limit (-32005): each is the operator's word, not its silence.
  for (const error of [
    { code: -32000, message: "header not found" },
    { code: -32005, message: "rate limit exceeded" },
  ]) {
    const op = await operator();
    Object.assign(op.state, { nonceErrors: 2, nonceError: error });
    const p = start(op.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000, sendTimeoutMs: 300 } });
    await until(() => /poster: 1 poster keys/.test(p.io.out), p, `${error.message}: the start`);
    const said = p.io.out.split("\n").filter((l) => l.includes(" start: reading the gas keys' nonces: "));
    assert.equal(said.length, 2, p.io.out);
    for (const l of said) assert.match(l, new RegExp(` start: reading the gas keys' nonces: the send operator answered: eth_getTransactionCount: ${error.message}; asking again$`));
    assert.doesNotMatch(p.io.out, /no answer from the send operator/, "its words, never called silence");
    assert.equal((await stopped(p)).code, 0);
  }
  // Answering so for good: it goes on asking a tick apart, never starts, and a stop ends it at once.
  const op = await operator();
  op.state.nonceErrors = Infinity;
  const q = start(op.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000, sendTimeoutMs: 300 } });
  await until(() => q.io.out.split("the send operator answered").length > 3, q, "three tries");
  // A tick (200 ms) between tries, never a loop with no pause.
  const at = q.io.out.split("\n").filter((l) => l.includes("the send operator answered")).map((l) => Date.parse(l.split(" ")[0]!));
  for (let k = 1; k < at.length; k++) assert.ok(at[k]! - at[k - 1]! >= 190, `tries ${at[k]! - at[k - 1]!} ms apart:\n${q.io.out}`);
  const ended = await stopped(q);
  assert.deepEqual([ended.code, /poster: 1 poster keys/.test(q.io.out)], [0, false], q.io.out + q.io.err);
  assert.ok(ended.afterStopMs! < 2_000, `ended ${Math.round(ended.afterStopMs!)} ms after the stop`);
});

test("a read operator that never answers does not hold the start: the program starts on the send operator's answers, and its first look sends the cancel owed before its first read is cut", async () => {
  // Nothing the read operator is asked is ever answered, nor times out within the test; the send operator answers.
  const read = await operator();
  read.state.silentFor = Infinity;
  const send = await operator();
  const payload = randomBytes(4000);
  const p = start(read.url, { sendUrl: send.url, tickSeconds: 0.2, tickDeadlineSeconds: 1, rpc: { callsPerSecond: 1000, readTimeoutMs: 60_000, sendTimeoutMs: 300 } }, { seed: (d) => pastDue(d, payload) });
  await until(() => /poster: 1 poster keys/.test(p.io.out), p, "the start");
  const cut = / tick cut after (\d+) ms: cut at the finalised read: deadline; nothing written or sent since, the next tick starts with the clock's cancels$/;
  const cuts = () => p.io.out.split("\n").filter((l) => cut.test(l));
  await until(() => cuts().length >= 2, p, "two cut ticks", 6_000);
  for (const l of cuts()) assert.ok(Number(cut.exec(l)![1]) < 2_000, `cut at its 1 s deadline: ${l}`);
  // The looks went though no read answers: the cancel owed was sent.
  assert.equal(send.asked.includes("eth_sendRawTransaction"), true, p.io.out);
  assert.ok(read.asked.length > 0, "the finalised read asked");
  assert.equal((await stopped(p)).code, 0);
});

test("a send operator that never answers a question of the start says so within its send time limit and is asked again each tick; the program does not start", async () => {
  for (const [how, what] of [
    ["silent", "checking the send operator"],
    ["nonces", "reading the gas keys' nonces"],
  ] as const) {
    const op = await operator();
    if (how === "silent") op.state.silentFor = Infinity;
    else op.state.hangNonces = true;
    const p = start(op.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000, sendTimeoutMs: 300 } });
    await until(() => (how === "silent" ? op.asked.length > 0 : op.asked.includes("eth_getTransactionCount")), p, `${how}: the question`);
    const line = new RegExp(` start: ${what}: no answer from the send operator \\(.*\\); asking again$`);
    const said = () => p.io.out.split("\n").filter((l) => line.test(l)).length;
    // Within the 300 ms limit and a second for the line to be written.
    await until(() => said() >= 1, p, `${how}: the first line`, 1_300);
    await until(() => said() >= 3, p, `${how}: asked again`, 3_000);
    assert.doesNotMatch(p.io.out, /poster: 1 poster keys/, `${how}: never started`);
    assert.equal((await stopped(p)).code, 0);
  }
});

test("a cut tick that does not end within the 2 s a cut tick is given ends the program, exit code 1, with its line: a supervisor restarts it", async () => {
  const op = await operator();
  const p = start(op.url, { tickSeconds: 0.2, tickDeadlineSeconds: 0.5, rpc: { callsPerSecond: 1000, sendTimeoutMs: 100 } }, { preload: new URL("./stuck-tick.ts", import.meta.url).href });
  await until(() => /poster: 1 poster keys/.test(p.io.out), p, "the start");
  const began = performance.now();
  // Cut at 0.5 s, then 2 s to end: gone well inside 5 s, and by its own hand, not the stop.
  const ended = await Promise.race([p.exit, new Promise<null>((r) => setTimeout(() => r(null), 5_000).unref())]);
  if (ended === null) assert.fail(`still running 5 s after the start:\n${p.io.out}\n${p.io.err}`);
  const ms = performance.now() - began;
  assert.deepEqual([ended.code, ended.signal, ended.afterStopMs], [1, null, null], p.io.out + p.io.err);
  assert.ok(ms >= 2_300, `ended ${Math.round(ms)} ms after the start: a cut and then 2 s`);
  assert.match(p.io.out, / a cut tick did not end within 2000 ms: exiting; a restart replays the journal and starts with the clock's cancels\n$/);
});

test("a write to the journal that failed ends the program, exit code 1, with its line, though the ticks themselves write nothing: a supervisor restarts it", async () => {
  const op = await operator();
  const port = await freePort();
  const p = start(op.url, { tickSeconds: 0.2, inbox: { host: "127.0.0.1", port, openPerMinute: 10 }, rpc: { callsPerSecond: 1000 } }, { preload: new URL("./failed-disk.ts", import.meta.url).href });
  await until(() => /poster: 1 poster keys/.test(p.io.out), p, "the start");
  await new Promise((r) => setTimeout(r, 600));
  assert.doesNotMatch(p.io.out, /exiting/, "nothing written, nothing failed");
  assert.equal((await fetch(`http://127.0.0.1:${port}/v1/open`, { method: "POST", body: randomBytes(160) })).status, 204);
  const ended = await Promise.race([p.exit, new Promise<null>((r) => setTimeout(() => r(null), 5_000).unref())]);
  if (ended === null) assert.fail(`still running 5 s after the write:\n${p.io.out}\n${p.io.err}`);
  assert.deepEqual([ended.code, ended.signal, ended.afterStopMs], [1, null, null], p.io.out + p.io.err);
  assert.match(p.io.out, / the journal could not be written, nothing more is until a restart: .*: exiting; a restart replays the journal and starts with the clock's cancels\n$/);
});

test("a program whose one thread was held past a second says for how long, at the end of the tick that found it", async () => {
  const op = await operator();
  const p = start(op.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000 } });
  await until(() => /poster: 1 poster keys/.test(p.io.out), p, "the start");
  await new Promise((r) => setTimeout(r, 500));
  assert.doesNotMatch(p.io.out, /thread was held/, "not said of a thread that was not");
  await p.hold(1_600);
  const said = / slow: the program's one thread was held for (\d+) ms \(alarm past 1000 ms\): every timer waited, the tick's deadline too; check the disk$/m;
  await until(() => said.test(p.io.out), p, "the held thread said");
  const ms = Number(said.exec(p.io.out)![1]);
  assert.ok(ms >= 1_400 && ms < 5_000, `held ${ms} ms`);
  assert.equal((await stopped(p)).code, 0);
});

test("a stop while a question of the start is out ends the program at once, long before the question's own time limit", async () => {
  // A send limit of 20 s (and a deadline and margin that allow it): only the stop can end these inside the test.
  const slow = { tickSeconds: 0.2, tickDeadlineSeconds: 61, marginSeconds: 150, rpc: { callsPerSecond: 1000, sendTimeoutMs: 20_000 } };
  // The check of the send operator, unanswered.
  const silent = await operator();
  silent.state.silentFor = Infinity;
  const p = start(silent.url, slow);
  await until(() => silent.asked.length > 0, p, "the start's first question");
  await new Promise((r) => setTimeout(r, 100));
  const first = await stopped(p);
  assert.deepEqual([first.code, existsSync(p.dataDir)], [0, false], p.io.out + p.io.err);
  assert.ok(first.afterStopMs! < 2_000, `ended ${Math.round(first.afterStopMs!)} ms after the stop`);
  // The check answered, the gas keys' nonces not.
  const half = await operator();
  half.state.hangNonces = true;
  const q = start(half.url, slow);
  await until(() => half.asked.includes("eth_getTransactionCount"), q, "the nonces asked");
  await new Promise((r) => setTimeout(r, 100));
  const second = await stopped(q);
  assert.equal(second.code, 0, q.io.out + q.io.err);
  assert.ok(second.afterStopMs! < 2_000, `ended ${Math.round(second.afterStopMs!)} ms after the stop`);
  assert.doesNotMatch(q.io.out, /poster: 1 poster keys/, "it never started");
});

test("a stopped poster ends though a client of its inbox holds a connection open", async () => {
  const op = await operator();
  const port = await freePort();
  const p = start(op.url, { tickSeconds: 0.2, rpc: { callsPerSecond: 1000 }, inbox: { host: "127.0.0.1", port, openPerMinute: 10 } });
  await until(() => /poster: 1 poster keys/.test(p.io.out), p, "the start");
  // A request begun and never finished: the inbox waits for the rest of its body.
  const client = connect(port, "127.0.0.1");
  closers.push(() => client.destroy());
  await new Promise<void>((r) => client.once("connect", () => r()));
  client.write("POST /entries HTTP/1.1\r\nHost: inbox\r\nContent-Type: application/json\r\nContent-Length: 400\r\n\r\n{");
  await new Promise((r) => setTimeout(r, 200));
  const ended = await stopped(p);
  assert.deepEqual([ended.code, ended.signal], [0, null], p.io.out + p.io.err);
  assert.ok(ended.afterStopMs! < 2_000, `ended ${Math.round(ended.afterStopMs!)} ms after the stop`);
  assert.match(p.io.out, / stopped\n$/);
});

test("a stopped mirror gives its tick the time a cut tick gets and then ends, though the tick's read never answers", async () => {
  const op = await operator();
  op.state.silentFor = Infinity;
  const p = start(op.url, { mode: "mirror", tickSeconds: 0.2, bee: { url: op.url, batchId: "ab".repeat(32) }, rpc: { callsPerSecond: 1000, readTimeoutMs: 60_000 } });
  await until(() => /mirror: from batch 0/.test(p.io.out) && op.asked.length > 0, p, "the mirror's first read");
  await new Promise((r) => setTimeout(r, 100));
  const ended = await stopped(p);
  assert.deepEqual([ended.code, ended.signal], [0, null], p.io.out + p.io.err);
  assert.ok(ended.afterStopMs! >= 1_900 && ended.afterStopMs! < 4_000, `ended ${Math.round(ended.afterStopMs!)} ms after the stop`);
  assert.match(p.io.out, / stopped\n$/);
});

test("a tick, a deadline or a send limit that could make the clock's cancel late is refused before anything is asked or opened", async () => {
  const op = await operator();
  for (const [cfg, said] of [
    [{ tickDeadlineSeconds: 11 }, /the clock's cancel could be 20.5 s late \(max\(tickSeconds 5, tickDeadlineSeconds 11\) \+ 2 s for a cut tick to end/],
    [{ tickSeconds: 12 }, /could be 21.5 s late/],
    [{ rpc: { sendTimeoutMs: 4_000 } }, /could be 22 s late .* more than the 18 s the margin leaves/],
    [{ marginSeconds: 20 }, /more than the 8 s the margin leaves \(marginSeconds 20 - blockSeconds 2 - 10 s for the clock\)/],
    [{ tickDeadlineSeconds: 4, rpc: { sendTimeoutMs: 3_000 } }, /a look's walk of cancels could take 9 s/],
  ] as const) {
    const p = start(op.url, cfg);
    const ended = await p.exit;
    // A refused start: the same config is refused again, so the supervisor must not restart it (the README).
    assert.equal(ended.code, 2, JSON.stringify(cfg));
    assert.match(p.io.err, said);
    assert.deepEqual([op.asked, existsSync(p.dataDir)], [[], false], "nothing asked, nothing opened");
  }
});
