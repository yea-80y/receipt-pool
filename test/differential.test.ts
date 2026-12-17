import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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

test("a run leaves no folder of its own behind unless it found a difference: then it keeps it and says where", { skip: !python && "python3 not found" }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "rp-diff-tmp-"));
  try {
    // A Python that answers through the real reader, then changes the first answer: every run with it differs.
    const planted = join(tmp, "planted-python");
    writeFileSync(
      planted,
      [
        `#!${spawnSync("python3", ["-c", "import sys; print(sys.executable)"], { encoding: "utf8" }).stdout.trim()}`,
        "import json, subprocess, sys",
        "args = sys.argv[1:]",
        "r = subprocess.run([sys.executable, *args])",
        "if r.returncode: sys.exit(r.returncode)",
        "out = [a for a in args if a.endswith('.json')][1]",
        "got = json.load(open(out))",
        "got[0] = {'planted': True}",
        "json.dump(got, open(out, 'w'))",
      ].join("\n"),
    );
    chmodSync(planted, 0o755);
    const ours = () => readdirSync(tmp).filter((n) => n.startsWith("receipt-pool-diff-"));
    for (const [script, args] of [
      ["scripts/differential.ts", ["--streams", "2", "--seed", "3"]],
      ["scripts/differential-v2.ts", ["--streams", "4", "--seed", "3", "--resume-python", "off"]],
    ] as const) {
      const run = (extra: string[]) =>
        spawnSync(process.execPath, ["--import", "tsx", script, ...args, ...extra], { cwd: ROOT, encoding: "utf8", env: { ...process.env, TMPDIR: tmp } });
      const clean = run([]);
      assert.equal(clean.status, 0, clean.stdout + clean.stderr);
      assert.deepEqual(ours(), [], `${script}: a run with no difference removes its folder`);
      const differs = run(["--python", planted]);
      assert.equal(differs.status, 1, differs.stdout + differs.stderr);
      const kept = ours();
      assert.equal(kept.length, 1, `${script}: kept`);
      const path = join(tmp, kept[0]!);
      assert.ok(differs.stdout.includes(`kept in ${path}`), differs.stdout);
      assert.ok(readdirSync(path).some((n) => n.startsWith("diff-")), "with the difference saved in it");
      rmSync(path, { recursive: true, force: true });
      // A folder the caller named is the caller's: left in place.
      const named = join(tmp, "named");
      mkdirSync(named);
      assert.equal(run(["--out", named]).status, 0);
      assert.equal(existsSync(named), true);
      rmSync(named, { recursive: true, force: true });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("a schema 2 run keeps its folder when it saved a difference and a later step throws, and when only the resume pass differs", { skip: !python && "python3 not found" }, () => {
  const tmp = mkdtempSync(join(tmpdir(), "rp-diff-tmp-"));
  try {
    const exe = spawnSync("python3", ["-c", "import sys; print(sys.executable)"], { encoding: "utf8" }).stdout.trim();
    // Each answers through the real reader with the first answer changed: on the first pass, failing the resume pass
    // that follows the save; or on the resume pass alone.
    const ways = [
      ["fails-resume", "if '--resume' in args: sys.exit(3)", "diff-"],
      ["differs-on-resume", "if '--resume' not in args: sys.exit(subprocess.run([sys.executable, *args]).returncode)", "python-"],
    ] as const;
    for (const [name, line, saved] of ways) {
      const planted = join(tmp, name);
      writeFileSync(
        planted,
        [
          `#!${exe}`,
          "import json, subprocess, sys",
          "args = sys.argv[1:]",
          line,
          "r = subprocess.run([sys.executable, *args])",
          "if r.returncode: sys.exit(r.returncode)",
          "out = [a for a in args if a.endswith('.json')][1]",
          "got = json.load(open(out))",
          "got[0] = {'planted': True}",
          "json.dump(got, open(out, 'w'))",
        ].join("\n"),
      );
      chmodSync(planted, 0o755);
      // Eight streams of seed 5 give the resume pass pairs to differ on.
      const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/differential-v2.ts", "--streams", "8", "--seed", "5", "--python", planted], {
        cwd: ROOT,
        encoding: "utf8",
        env: { ...process.env, TMPDIR: tmp },
      });
      assert.notEqual(r.status, 0, `${name}: ${r.stdout}${r.stderr}`);
      const kept = readdirSync(tmp).filter((n) => n.startsWith("receipt-pool-diff-"));
      assert.equal(kept.length, 1, `${name}: ${r.stdout}${r.stderr}`);
      assert.ok(readdirSync(join(tmp, kept[0]!)).some((n) => n.startsWith(saved)), `${name}: what it differed on, kept`);
      rmSync(join(tmp, kept[0]!), { recursive: true, force: true });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("a run that stops early or throws leaves no folder of its own behind either", () => {
  const tmp = mkdtempSync(join(tmpdir(), "rp-diff-tmp-"));
  try {
    const ours = () => readdirSync(tmp).filter((n) => n.startsWith("receipt-pool-diff-"));
    const ways: [string, string[], string][] = [
      ["scripts/differential.ts", ["--python", "false"], "the Python reader fails: it exits 2"],
      ["scripts/differential.ts", ["--python", "true"], "the Python reader writes nothing: an uncaught throw"],
      ["scripts/differential-v2.ts", ["--python", "false"], "the Python reader fails: an uncaught rejection"],
      ["scripts/differential-v2.ts", ["--load", join(tmp, "absent.json")], "a file it cannot read: an uncaught throw"],
    ];
    const left: string[] = [];
    for (const [script, args, how] of ways) {
      const r = spawnSync(process.execPath, ["--import", "tsx", script, "--streams", "2", ...args], { cwd: ROOT, encoding: "utf8", env: { ...process.env, TMPDIR: tmp } });
      assert.notEqual(r.status, 0, `${script}, ${how}: ${r.stdout}${r.stderr}`);
      for (const name of ours()) {
        left.push(`${script}, ${how}`);
        rmSync(join(tmp, name), { recursive: true, force: true });
      }
    }
    assert.deepEqual(left, [], "each run's folder is gone");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("both readers agree on random streams", { skip: !python && "python3 not found" }, () => {
  assert.ok(existsSync(join(ROOT, "py", "read.py")));
  const r = spawnSync(process.execPath, ["--import", "tsx", "scripts/differential.ts", "--streams", "60", "--seed", "7"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
