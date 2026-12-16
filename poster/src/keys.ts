// A poster set's keys (SPEC §9, "Poster sets" and "Who pays"). Poster keys sign `Post` and nothing else: they hold
// no funds and never send, so a poster key cannot `post` for itself. Each poster key has its own gas key, which sends
// that key's postFor and pays for it, and is used for nothing else. The two kinds live in separate files, so a file
// that leaks gives either authority without funds or funds without authority, never both.

import { readFileSync, statSync } from "node:fs";
import { privateKeyToAccount } from "viem/accounts";

type Hex = `0x${string}`;

export interface PosterSetKeys {
  /** Sign Post(root, deadline, seq); in key order. */
  poster: Hex[];
  /** gas[k] sends poster[k]'s posts; same length, same order. */
  gas: Hex[];
}

/** The file's text, refused when anyone but its owner may read or write it. */
export function ownerOnly(path: string): string {
  const mode = statSync(path).mode & 0o777;
  if (mode & 0o077) throw new Error(`${path} is readable by others (mode ${mode.toString(8)}): chmod 600`);
  return readFileSync(path, "utf8");
}

/** A JSON array of private keys (0x + 64 hex digits) from an owner-only file. */
export function readKeyFile(path: string): Hex[] {
  const v: unknown = JSON.parse(ownerOnly(path));
  if (!Array.isArray(v) || v.length === 0) throw new Error(`${path}: a JSON array of private keys`);
  return v.map((k, i) => {
    if (typeof k !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(k)) throw new Error(`${path}: key ${i} is not 0x and 64 hex digits`);
    return k as Hex;
  });
}

/**
 * Refuses a set whose keys do not pair one to one, or where any key appears twice in either role: a gas key that is
 * also a poster key would give one key both funds and authority, and two poster keys sharing a gas key would put two
 * seq orders on one nonce order.
 */
export function checkPosterSet(keys: PosterSetKeys): { poster: Hex[]; gas: Hex[] } {
  if (keys.poster.length === 0) throw new Error("a poster set needs at least one poster key");
  if (keys.gas.length !== keys.poster.length) throw new Error(`${keys.poster.length} poster keys and ${keys.gas.length} gas keys: one gas key per poster key`);
  const seen = new Set<string>();
  const addr = (k: Hex) => privateKeyToAccount(k).address.toLowerCase();
  const poster = keys.poster.map(addr);
  const gas = keys.gas.map(addr);
  for (const a of [...poster, ...gas]) {
    if (seen.has(a)) throw new Error(`key ${a} is listed twice: every poster key and every gas key is its own`);
    seen.add(a);
  }
  return { poster: poster as Hex[], gas: gas as Hex[] };
}

/** Both files, each owner-only, as one checked set. */
export function readPosterSet(posterKeysFile: string, gasKeysFile: string): PosterSetKeys {
  if (posterKeysFile === gasKeysFile) throw new Error("poster keys and gas keys are kept in separate files");
  const keys = { poster: readKeyFile(posterKeysFile), gas: readKeyFile(gasKeysFile) };
  checkPosterSet(keys);
  return keys;
}
