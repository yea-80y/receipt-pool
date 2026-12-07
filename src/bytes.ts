// Byte helpers. Every function here is strict: wrong lengths and malformed hex throw,
// because a silent truncation in consensus code is a fork between readers.

export type Bytes = Uint8Array;
export type Hex = `0x${string}`;

const HEX_RE = /^0x([0-9a-fA-F]{2})*$/;

export function fromHex(hex: string, expectedLength?: number): Bytes {
  if (!HEX_RE.test(hex)) throw new Error(`not 0x-prefixed even-length hex: ${hex.slice(0, 20)}`);
  const out = new Uint8Array((hex.length - 2) / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 + i * 2, 4 + i * 2), 16);
  if (expectedLength !== undefined && out.length !== expectedLength) {
    throw new Error(`expected ${expectedLength} bytes, got ${out.length}`);
  }
  return out;
}

export function toHex(b: Bytes): Hex {
  let s = "0x";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s as Hex;
}

export function concat(...parts: Bytes[]): Bytes {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function equal(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export function isZero(b: Bytes): boolean {
  for (const x of b) if (x !== 0) return false;
  return true;
}

export function assertLength(b: Bytes, n: number, what: string): void {
  if (!(b instanceof Uint8Array) || b.length !== n) {
    throw new Error(`${what}: expected ${n} bytes, got ${b instanceof Uint8Array ? b.length : typeof b}`);
  }
}

export function utf8(s: string): Bytes {
  return new TextEncoder().encode(s);
}

/** Big-endian unsigned integer of `width` bytes. */
export function uintBE(value: number | bigint, width: number): Bytes {
  let v = BigInt(value);
  if (v < 0n || v >= 1n << BigInt(width * 8)) throw new Error(`value ${v} does not fit in ${width} bytes`);
  const out = new Uint8Array(width);
  for (let i = width - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function readUintBE(b: Bytes, offset: number, width: number): bigint {
  if (offset < 0 || offset + width > b.length) throw new Error("read out of range");
  let v = 0n;
  for (let i = 0; i < width; i++) v = (v << 8n) | BigInt(b[offset + i]!);
  return v;
}

export function readU32BE(b: Bytes, offset: number): number {
  return Number(readUintBE(b, offset, 4));
}

export function bytesToBigInt(b: Bytes): bigint {
  return readUintBE(b, 0, b.length);
}

export function xor(a: Bytes, b: Bytes): Bytes {
  if (a.length !== b.length) throw new Error("xor length mismatch");
  const out = new Uint8Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i]! ^ b[i]!;
  return out;
}
