import { test } from "node:test";
import assert from "node:assert/strict";
import { addressOf, keccakString, toHex } from "../../src/index.ts";
import { signSubmission, signedBy, submissionDigest } from "../src/seller.ts";

type Hex = `0x${string}`;
// Test keys from public labels.
const KEY = keccakString("receipt-pool poster test: seller A");
const ME = toHex(addressOf(KEY)) as Hex;
const STRANGER = keccakString("receipt-pool poster test: not a seller");
const THEM = toHex(addressOf(STRANGER)) as Hex;
const body = new Uint8Array(160).fill(9);

test("signedBy: the listed seller whose own key signed this path and these bytes, else null", () => {
  const h = signSubmission(KEY, "/v1/till", body, ME);
  const sellers = new Set([ME]);
  assert.equal(signedBy(sellers, h["x-seller"], h["x-seller-signature"], "/v1/till", body), ME);
  assert.equal(signedBy(sellers, ME.toUpperCase().replace("0X", "0x"), h["x-seller-signature"], "/v1/till", body), ME, "the claimed address in any case");
  assert.equal(signedBy(sellers, h["x-seller"], h["x-seller-signature"], "/v1/booking", body), null, "another path");
  assert.equal(signedBy(sellers, h["x-seller"], h["x-seller-signature"], "/v1/till", new Uint8Array(160)), null, "other bytes");
  assert.equal(signedBy(sellers, undefined, h["x-seller-signature"], "/v1/till", body), null);
  assert.equal(signedBy(sellers, h["x-seller"], undefined, "/v1/till", body), null);
  assert.equal(signedBy(sellers, h["x-seller"], h["x-seller-signature"]!.slice(0, -2), "/v1/till", body), null, "a short signature");
  assert.equal(signedBy(sellers, h["x-seller"], `0x${"00".repeat(64)}`, "/v1/till", body), null, "not a signature");

  // A stranger's own, valid signature: refused while it is not listed, taken once it is.
  const s = signSubmission(STRANGER, "/v1/till", body, THEM);
  assert.equal(signedBy(sellers, s["x-seller"], s["x-seller-signature"], "/v1/till", body), null);
  assert.equal(signedBy(new Set([ME, THEM]), s["x-seller"], s["x-seller-signature"], "/v1/till", body), THEM);
  // A stranger's signature under a listed seller's name.
  assert.equal(signedBy(sellers, ME, s["x-seller-signature"], "/v1/till", body), null);
});

test("the digest is domain, path and body, each fixed-length after hashing", () => {
  const d = submissionDigest("/v1/till", body);
  assert.equal(d.length, 32);
  assert.notDeepEqual(d, submissionDigest("/v1/till/", body));
  assert.notDeepEqual(submissionDigest("/v1/ti", new TextEncoder().encode("ll")), submissionDigest("/v1/till", new Uint8Array()));
});
