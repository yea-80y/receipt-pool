// How a till hands entries and bookings to a poster: each request is signed by the till's
// own key over the path and the exact body bytes, and the poster knows tills only by address. A poster therefore
// holds no till secret, and a breached poster cannot speak for a till to another poster. No nonce or timestamp:
// every request is idempotent (an entry seen again is a duplicate, a booking seen again is the same booking, and a
// booking whose start has come is refused), so a replay changes nothing, and sending the same signed request to the
// main poster and the standby is the intended use.

import { concat, keccak256, keccakString, recoverDigest, signDigest, toHex, type Bytes } from "../../src/index.ts";

type Hex = `0x${string}`;

const DOMAIN = keccakString("receipt-pool/poster-inbox/v1");

/** The digest a till signs for one request: domain, path and body, each fixed-length after hashing. */
export function submissionDigest(path: string, body: Bytes): Bytes {
  return keccak256(concat(DOMAIN, keccakString(path), keccak256(body)));
}

/** The headers that carry a signed request: the till's address and its compact (64-byte) signature. */
export function signSubmission(privateKey: Bytes, path: string, body: Bytes, address: Hex): Record<string, string> {
  return { "x-till": address.toLowerCase(), "x-till-signature": toHex(signDigest(privateKey, submissionDigest(path, body))) };
}

/** The till that signed this request, if it is one of `tills` and the signature is its own; null otherwise. */
export function signedBy(tills: ReadonlySet<string>, claimed: string | undefined, signature: string | undefined, path: string, body: Bytes): Hex | null {
  if (typeof claimed !== "string" || typeof signature !== "string") return null;
  const who = claimed.toLowerCase();
  if (!tills.has(who)) return null;
  if (!/^0x[0-9a-fA-F]{128}$/.test(signature)) return null;
  const sig = Uint8Array.from(Buffer.from(signature.slice(2), "hex"));
  const got = recoverDigest(submissionDigest(path, body), sig);
  return got && toHex(got) === who ? (who as Hex) : null;
}
