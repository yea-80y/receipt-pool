import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const python = spawnSync("python3", ["--version"]).status === 0;

test("the Python reader passes the vectors", { skip: !python && "python3 not found" }, () => {
  const r = spawnSync("python3", [join(ROOT, "py", "run_vectors.py")], { cwd: ROOT, encoding: "utf8" });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("both schema 2 readers agree on random streams", { skip: !python && "python3 not found" }, () => {
  assert.ok(existsSync(join(ROOT, "py", "read_v2.py")));
  const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/differential-v2.ts", "--streams", "24", "--seed", "7"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test("both readers agree on random streams", { skip: !python && "python3 not found" }, () => {
  assert.ok(existsSync(join(ROOT, "py", "read.py")));
  const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/differential.ts", "--streams", "60", "--seed", "7"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
