// The program's start (main.ts), run as a program: the keys come from two owner-only files, the margin has no
// default, and the send operator is checked before the journal is even opened. A local JSON-RPC server stands in for
// the operators and records what it was asked.

import { after, before, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { chunkAddress, toHex, type Hex } from "../../src/index.ts";
import { Store } from "../src/store.ts";

/**
 * A start refused: what it was given (its configuration, key files or journal, or a send operator that shows its
 * pool) refuses the same start again, so the supervisor must not restart it (the README's RestartPreventExitStatus).
 * The send operator's own answers are never a refusal: the start asks again, in the same process.
 */
const REFUSED = 2;

let server: Server;
let url = "";
/** How the server answers the txpool methods: with a pool, null (nothing to show), as an unknown method, or HTTP 429. */
let pool: "shows" | "null" | "unknown" | "limited" = "unknown";
/** The one txpool method `pool` holds for (the others unknown), or all of them. */
let poolOnly: string | null = null;
/** When set, every gas key's nonce, so the program starts and ticks (every read of the stream still fails). */
let nonce: string | null = null;
/** When set, every gas key's balance. */
let balance: string | null = null;
const asked: string[] = [];
const dirs: string[] = [];

before(async () => {
  server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const msgs = JSON.parse(body) as { id: number; method: string }[] | { id: number; method: string };
      const list = Array.isArray(msgs) ? msgs : [msgs];
      if (pool === "limited" && list.some((m) => m.method.startsWith("txpool_"))) return void res.writeHead(429).end();
      const out = list.map((m) => {
        asked.push(m.method);
        if (m.method === "eth_getTransactionCount" && nonce !== null) return { jsonrpc: "2.0", id: m.id, result: nonce };
        if (m.method === "eth_getBalance" && balance !== null) return { jsonrpc: "2.0", id: m.id, result: balance };
        if (m.method.startsWith("txpool_") && pool !== "unknown" && (poolOnly === null || m.method === poolOnly)) {
          return { jsonrpc: "2.0", id: m.id, result: pool === "shows" ? { pending: {}, queued: {} } : null };
        }
        return { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "method not found" } };
      });
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(Array.isArray(msgs) ? out : out[0]));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const a = server.address();
  url = `http://127.0.0.1:${typeof a === "object" && a ? a.port : 0}`;
});
after(() => {
  server.close();
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});
// The operator as each test finds it, though the test before it failed part way.
beforeEach(() => {
  pool = "unknown";
  poolOnly = null;
  nonce = null;
  balance = null;
});

const key = () => `0x${randomBytes(32).toString("hex")}`;

/** Runs main.ts on a config (with key files written owner-only unless `mode` says otherwise). */
async function run(cfg: Record<string, unknown>, mode = 0o600, stopAfterMs = 60_000, seed?: (dataDir: string) => void): Promise<{ code: number; err: string; out: string; dataDir: string }> {
  const { path, dataDir } = configured(cfg, mode);
  seed?.(dataDir);
  return { ...(await runArgs([path], stopAfterMs)), dataDir };
}

/** Runs main.ts with these arguments as they are. */
function runArgs(args: string[], stopAfterMs = 60_000): Promise<{ code: number; err: string; out: string }> {
  return new Promise((resolve) => {
    execFile(process.execPath, ["--import", "tsx", MAIN, ...args], { timeout: stopAfterMs }, (e, out, err) => {
      resolve({ code: e ? ((e as { code?: number }).code ?? -1) : 0, err: String(err), out: String(out) });
    });
  });
}

const MAIN = new URL("../src/main.ts", import.meta.url).pathname;

/**
 * The program, stopped once its output shows `done` or at `limitMs`: what a test waits for is a condition, so a loaded
 * machine makes it wait longer, never fail.
 */
async function runUntil(cfg: Record<string, unknown>, done: (out: string) => boolean, limitMs: number): Promise<{ out: string; err: string; done: boolean; dataDir: string }> {
  const { path, dataDir } = configured(cfg, 0o600);
  return new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", MAIN, path], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    let reached = false;
    const limit = setTimeout(() => child.kill(), limitMs);
    child.stdout.on("data", (d) => {
      out += String(d);
      if (!reached && done(out)) {
        reached = true;
        child.kill();
      }
    });
    child.stderr.on("data", (d) => (err += String(d)));
    child.on("close", () => {
      clearTimeout(limit);
      resolve({ out, err, done: reached, dataDir });
    });
  });
}

/**
 * The program, stopped once it says the send operator answered its question for the gas keys' nonces with an error
 * (this server knows no such method unless `nonce` is set): its start got that far, and asks again, never exits.
 */
const toTheNonces = (cfg: Record<string, unknown>) =>
  runUntil(cfg, (out) => / start: reading the gas keys' nonces: the send operator answered: eth_getTransactionCount: method not found; asking again\n/.test(out), 30_000);

function configured(cfg: Record<string, unknown>, mode: number): { path: string; dataDir: string } {
  const d = mkdtempSync(join(tmpdir(), "rp-main-"));
  dirs.push(d);
  const posterKeysFile = join(d, "poster-keys.json");
  const gasKeysFile = join(d, "gas-keys.json");
  writeFileSync(posterKeysFile, JSON.stringify([key()]));
  writeFileSync(gasKeysFile, JSON.stringify([key()]));
  chmodSync(posterKeysFile, mode);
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
    inbox: { host: "127.0.0.1", port: 0, openPerMinute: 10 },
    ...cfg,
  };
  const path = join(d, "config.json");
  writeFileSync(path, JSON.stringify(full));
  return { path, dataDir };
}

test("a send operator that shows its pool is refused before the journal is opened, unless the config says it is the poster's own", async () => {
  pool = "shows";
  asked.length = 0;
  const shown = await run({ marginSeconds: 30 });
  assert.equal(shown.code, REFUSED);
  assert.match(shown.err, /shows its pool/);
  assert.equal(existsSync(shown.dataDir), false, "nothing opened, nothing sent");
  assert.deepEqual(asked, ["txpool_status"]);
  asked.length = 0;
  const own = await toTheNonces({ marginSeconds: 30, sendPrivate: true });
  // Past the check: the engine's start reads the gas key's nonce, and the operator's error is asked again.
  assert.ok(own.done, own.out + own.err);
  assert.ok(asked.includes("eth_getTransactionCount"));
  // A null answer shows nothing; every method is asked before the start goes on.
  pool = "null";
  asked.length = 0;
  const nothing = await toTheNonces({ marginSeconds: 30 });
  assert.ok(nothing.done, nothing.out + nothing.err);
  assert.deepEqual(asked.slice(0, 3), ["txpool_status", "txpool_content", "txpool_inspect"]);
  assert.ok(asked.includes("eth_getTransactionCount"));
  // txpool_content or txpool_inspect alone shows the pool too.
  pool = "shows";
  for (const [only, upTo] of [["txpool_content", 2], ["txpool_inspect", 3]] as const) {
    poolOnly = only;
    asked.length = 0;
    const one = await run({ marginSeconds: 30 });
    assert.equal(one.code, REFUSED);
    assert.match(one.err, new RegExp(`answers ${only}, so it shows its pool`));
    assert.equal(existsSync(one.dataDir), false);
    assert.deepEqual(asked, ["txpool_status", "txpool_content", "txpool_inspect"].slice(0, upTo));
  }
  poolOnly = null;
  pool = "unknown";
});

test("a config naming a setting turns replaced is refused, with the reason", async () => {
  for (const gone of [{ deadlineSeconds: 600 }, { handoverQuietBlocks: "3000" }, { standbyWindows: { under: 7, over: 13 } }]) {
    const r = await run({ marginSeconds: 30, ...gone });
    assert.equal(r.code, REFUSED);
    assert.match(r.err, new RegExp(`${Object.keys(gone)[0]} is gone: turns from block times`));
    assert.equal(existsSync(r.dataDir), false);
  }
  const standby = await run({ marginSeconds: 30, mode: "standby" });
  assert.equal(standby.code, REFUSED);
  assert.match(standby.err, /needs the main poster's published keys/);
});

test("the margin has no default; every other sending setting does", async () => {
  const none = await run({});
  assert.equal(none.code, REFUSED);
  assert.match(none.err, /marginSeconds: required/);
  asked.length = 0;
  const set = await toTheNonces({ marginSeconds: 30 });
  assert.ok(set.done, set.out + set.err);
  assert.doesNotMatch(set.err, /Seconds/, "the engine took the defaults");
  assert.ok(asked.includes("eth_getTransactionCount"));
  assert.equal(existsSync(set.dataDir), true);
  // A setting given is the one the engine checks: a block time that is not whole seconds is refused.
  const block = await run({ marginSeconds: 30, blockSeconds: 0.5 });
  assert.equal(block.code, REFUSED);
  assert.match(block.err, /blockSeconds: a whole number of seconds/);
});

test("a read that fails is logged on every tick it fails, never once for a run of them", async () => {
  nonce = "0x0";
  try {
    // A local server sets no rate limit: unpaced, ticks come every 0.2 s.
    const failed = (out: string, tag: string) => out.split("\n").filter((l) => l.includes(` read failed: ${tag}: `)).length;
    const tags = ["finalized", "safe", "latest"];
    const r = await runUntil({ marginSeconds: 30, tickSeconds: 0.2, rpc: { callsPerSecond: 1000 } }, (out) => tags.every((t) => failed(out, t) >= 3), 60_000);
    assert.ok(r.done, r.out + r.err);
    // Each tick logs all three, so the counts differ only by the tick cut short at the stop.
    const counts = tags.map((t) => failed(r.out, t));
    assert.ok(Math.max(...counts) - Math.min(...counts) <= 1, `${counts}`);
  } finally {
    nonce = null;
  }
});

test("the highest level is read again on SIGHUP, a bad one refused with the old one kept; a gas key running low is an alarm, by its place and never its address", async () => {
  nonce = "0x0";
  balance = "0x5";
  const { path } = configured({ marginSeconds: 30, tickSeconds: 0.2, rpc: { callsPerSecond: 1000 } }, 0o600);
  const conf = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  const child = spawn(process.execPath, ["--import", "tsx", MAIN, path], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => (out += String(d)));
  child.stderr.on("data", (d) => (out += String(d)));
  const says = async (what: RegExp) => {
    for (let k = 0; k < 600 && !what.test(out); k++) await new Promise((r) => setTimeout(r, 50));
    assert.match(out, what);
  };
  try {
    await says(/gas key low: key 0 holds 0\.000000 ETH/);
    assert.doesNotMatch(out, /0x[0-9a-f]{40}/i);
    writeFileSync(path, JSON.stringify({ ...conf, highestLevel: 1 }));
    child.kill("SIGHUP");
    await says(/highestLevel 2 -> 1\n/);
    writeFileSync(path, JSON.stringify({ ...conf, highestLevel: 4 }));
    child.kill("SIGHUP");
    await says(/highestLevel stays 1: highestLevel: 0 to 3\n/);
    writeFileSync(path, "{");
    child.kill("SIGHUP");
    await says(/highestLevel stays 1: (?!highestLevel)/);
    assert.equal(child.exitCode, null, "running all the while");
  } finally {
    child.kill();
    await new Promise((r) => child.once("close", r));
  }
  const refused = await run({ marginSeconds: 30, highestLevel: 4 });
  assert.deepEqual([refused.code, /highestLevel: 0 to 3/.test(refused.err)], [REFUSED, true]);
});

test("a SIGHUP while the start still waits for the send operator does not end the program: it is answered once there is an engine", async () => {
  pool = "limited";
  nonce = "0x0";
  const { path } = configured({ marginSeconds: 30, tickSeconds: 0.2, rpc: { callsPerSecond: 1000 } }, 0o600);
  const conf = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  const child = spawn(process.execPath, ["--import", "tsx", MAIN, path], { stdio: ["ignore", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => (out += String(d)));
  const says = async (what: RegExp) => {
    for (let k = 0; k < 600 && !what.test(out) && child.exitCode === null && child.signalCode === null; k++) await new Promise((r) => setTimeout(r, 50));
    assert.match(out, what);
  };
  try {
    await says(/start: checking the send operator/);
    writeFileSync(path, JSON.stringify({ ...conf, highestLevel: 1 }));
    child.kill("SIGHUP");
    await new Promise((r) => setTimeout(r, 300));
    pool = "unknown";
    await says(/highestLevel 2 -> 1\n/);
  } finally {
    child.kill();
    if (child.exitCode === null && child.signalCode === null) await new Promise((r) => child.once("close", r));
  }
});

test("settings that would post nothing booked, or refuse every booking, are refused at the start", async () => {
  const pace = await run({ marginSeconds: 30, schedule: { perSecond: "fast" } });
  assert.deepEqual([pace.code, /schedule\.perSecond/.test(pace.err)], [REFUSED, true], pace.err);
  const places = await run({ marginSeconds: 30, inbox: { host: "127.0.0.1", port: 0, openPerMinute: 10, bookedPlacesPerTicket: 0 } });
  assert.deepEqual([places.code, /bookedPlacesPerTicket/.test(places.err)], [REFUSED, true], places.err);
});

test("a key file anyone else may read is refused", async () => {
  const r = await run({ marginSeconds: 30 }, 0o644);
  assert.equal(r.code, REFUSED);
  assert.match(r.err, /readable by others/);
});

test("every other refusal at start-up exits with the refused code too: the arguments, the config, the journal against the chain, the inbox's port", async () => {
  const batchOfKey = (key: number) => (dataDir: string) => {
    const payload = randomBytes(4000);
    const store = Store.open(dataDir);
    store.freeze({ root: toHex(chunkAddress(payload)) as Hex, slot: "w:1", payload: toHex(payload) as Hex, entries: [], key, at: 0 });
    store.close();
  };
  const d = mkdtempSync(join(tmpdir(), "rp-main-"));
  dirs.push(d);
  const notJson = join(d, "config.json");
  writeFileSync(notJson, "{ mode: poster");
  const taken = createServer();
  await new Promise<void>((r) => taken.listen(0, "127.0.0.1", r));
  const port = (taken.address() as { port: number }).port;
  try {
    for (const [what, ran, said] of [
      ["no config named", () => runArgs([]), /usage: main\.ts <config\.json>/],
      ["a config that is not JSON", () => runArgs([notJson]), /JSON/],
      ["a mode that is none of the three", () => run({ marginSeconds: 30, mode: "both" }), /mode both: "poster", "standby" or "mirror"/],
      ["a till listed twice", () => run({ marginSeconds: 30, tills: [{ address: `0x${"22".repeat(20)}`, share: 1 }, { address: `0x${"22".repeat(20)}`, share: 1 }] }), /a till is listed twice/],
      ["a mirror with no bee", () => run({ mode: "mirror" }), /a mirror needs bee/],
      ["a journal line that does not parse", () => run({ marginSeconds: 30 }, 0o600, 60_000, (dir) => (mkdirSync(dir, { recursive: true, mode: 0o700 }), writeFileSync(join(dir, "journal"), "torn\n{}\n"))),/journal line 1 does not parse/],
      ["a journal of a poster key the config does not have", () => run({ marginSeconds: 30 }, 0o600, 60_000, batchOfKey(1)), /the journal holds batches of poster key 1; the configuration has 1/],
      ["a gas key that has sent what the journal does not hold", () => ((nonce = "0x5"), run({ marginSeconds: 30 })), /gas key 0 has sent 5 transactions, the journal holds 0/],
      ["an inbox port another program holds", () => ((nonce = "0x0"), run({ marginSeconds: 30, inbox: { host: "127.0.0.1", port, openPerMinute: 10 } })), /EADDRINUSE/],
    ] as const) {
      const r = await ran();
      nonce = null;
      assert.equal(r.code, REFUSED, `${what}: ${r.out}${r.err}`);
      assert.match(r.err, said, what);
    }
  } finally {
    nonce = null;
    taken.close();
  }
});
