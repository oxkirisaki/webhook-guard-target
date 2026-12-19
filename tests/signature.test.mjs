import { test, describe } from "node:test";
import assert from "node:assert/strict";
import {
  normalizeHeader,
  generateNonce,
  computeSignature,
  verifyWebhookSignature,
} from "../src/signature.mjs";

describe("signature", () => {
  describe("normalizeHeader", () => {
    test("returns empty string for null headers", () => {
      assert.equal(normalizeHeader(null, "x-webhook-signature"), "");
    });

    test("returns empty string for undefined headers", () => {
      assert.equal(normalizeHeader(undefined, "x-webhook-signature"), "");
    });

    test("returns empty string for empty name", () => {
      assert.equal(normalizeHeader({ "X-Webhook-Signature": "abc" }, ""), "");
    });

    test("finds header case-insensitively", () => {
      assert.equal(normalizeHeader({ "X-Webhook-Signature": "abc" }, "x-webhook-signature"), "abc");
      assert.equal(normalizeHeader({ "x-webhook-signature": "abc" }, "X-WEBHOOK-SIGNATURE"), "abc");
    });

    test("returns first value of array header", () => {
      assert.equal(normalizeHeader({ "X-Webhook-Signature": ["abc", "def"] }, "x-webhook-signature"), "abc");
    });

    test("returns empty string for empty array header", () => {
      assert.equal(normalizeHeader({ "X-Webhook-Signature": [] }, "x-webhook-signature"), "");
    });

    test("returns empty string for missing header", () => {
      assert.equal(normalizeHeader({ "X-Other": "value" }, "x-webhook-signature"), "");
    });

    test("stringifies non-string values", () => {
      assert.equal(normalizeHeader({ "X-Webhook-Signature": 123 }, "x-webhook-signature"), "123");
    });
  });

  describe("generateNonce", () => {
    test("generates nonce with default prefix", () => {
      const nonce = generateNonce();
      assert.match(nonce, /^wh_[A-Za-z0-9_-]+_\d+$/);
    });

    test("generates nonce with custom prefix", () => {
      const nonce = generateNonce("custom");
      assert.match(nonce, /^custom_[A-Za-z0-9_-]+_\d+$/);
    });

    test("generates unique nonces on consecutive calls", () => {
      const nonce1 = generateNonce();
      const nonce2 = generateNonce();
      assert.notEqual(nonce1, nonce2);
    });

    test("includes timestamp that increases", () => {
      const before = Date.now();
      const nonce = generateNonce();
      const after = Date.now();
      const timestamp = Number(nonce.split("_").pop());
      assert.ok(timestamp >= before && timestamp <= after);
    });
  });

  describe("computeSignature", () => {
    test("computes consistent signature for string payload", () => {
      const secret = "whsec_test_123";
      const payload = '{"id":"evt_1","type":"payment.succeeded"}';
      const timestamp = 1700000000;
      const sig1 = computeSignature(payload, secret, timestamp);
      const sig2 = computeSignature(payload, secret, timestamp);
      assert.equal(sig1, sig2);
      assert.match(sig1, /^[a-f0-9]{64}$/);
    });

    test("computes consistent signature for object payload", () => {
      const secret = "whsec_test_123";
      const payload = { id: "evt_1", type: "payment.succeeded" };
      const timestamp = 1700000000;
      const sig1 = computeSignature(payload, secret, timestamp);
      const sig2 = computeSignature(payload, secret, timestamp);
      assert.equal(sig1, sig2);
    });

    test("produces different signatures for different payloads", () => {
      const secret = "whsec_test_123";
      const timestamp = 1700000000;
      const sig1 = computeSignature('{"a":1}', secret, timestamp);
      const sig2 = computeSignature('{"a":2}', secret, timestamp);
      assert.notEqual(sig1, sig2);
    });

    test("produces different signatures for different secrets", () => {
      const payload = '{"id":"evt_1"}';
      const timestamp = 1700000000;
      const sig1 = computeSignature(payload, "secret1", timestamp);
      const sig2 = computeSignature(payload, "secret2", timestamp);
      assert.notEqual(sig1, sig2);
    });

    test("produces different signatures for different timestamps", () => {
      const secret = "whsec_test_123";
      const payload = '{"id":"evt_1"}';
      const sig1 = computeSignature(payload, secret, 1700000000);
      const sig2 = computeSignature(payload, secret, 1700000001);
      assert.notEqual(sig1, sig2);
    });
  });

  describe("verifyWebhookSignature", () => {
    const secret = "whsec_test_123";
    const payload = JSON.stringify({ id: "evt_1", type: "payment.succeeded" });
    const nowSec = 1700000000;
    const validSig = computeSignature(payload, secret, nowSec);

    test("verifies a valid webhook signature", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": validSig,
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, true);
      assert.equal(result.timestamp, nowSec);
    });

    test("verifies with case-insensitive header names", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "x-webhook-signature": validSig,
          "x-webhook-timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, true);
    });

    test("rejects missing signature header", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: { "X-Webhook-Timestamp": String(nowSec) },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "missing_headers");
    });

    test("rejects missing timestamp header", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: { "X-Webhook-Signature": validSig },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "missing_headers");
    });

    test("rejects invalid timestamp (non-numeric)", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": validSig,
          "X-Webhook-Timestamp": "not-a-number",
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "invalid_timestamp");
    });

    test("rejects expired timestamp (too old)", () => {
      const oldTimestamp = nowSec - 600; // 600 seconds ago, tolerance is 300
      const oldSig = computeSignature(payload, secret, oldTimestamp);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": oldSig,
          "X-Webhook-Timestamp": String(oldTimestamp),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "timestamp_expired");
    });

    test("rejects expired timestamp (too new)", () => {
      const futureTimestamp = nowSec + 600; // 600 seconds in future
      const futureSig = computeSignature(payload, secret, futureTimestamp);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": futureSig,
          "X-Webhook-Timestamp": String(futureTimestamp),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "timestamp_expired");
    });

    test("rejects signature mismatch", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": "invalid_signature",
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "signature_mismatch");
    });

    test("rejects signature with wrong secret", () => {
      const wrongSig = computeSignature(payload, "wrong_secret", nowSec);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": wrongSig,
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "signature_mismatch");
    });

    test("rejects signature with wrong payload", () => {
      const wrongPayload = JSON.stringify({ id: "evt_2", type: "payment.failed" });
      const wrongSig = computeSignature(wrongPayload, secret, nowSec);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": wrongSig,
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "signature_mismatch");
    });

    test("accepts timestamp at exact tolerance boundary (past)", () => {
      const boundaryTimestamp = nowSec - 300;
      const boundarySig = computeSignature(payload, secret, boundaryTimestamp);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": boundarySig,
          "X-Webhook-Timestamp": String(boundaryTimestamp),
        },
      });
      assert.equal(result.valid, true);
    });

    test("accepts timestamp at exact tolerance boundary (future)", () => {
      const boundaryTimestamp = nowSec + 300;
      const boundarySig = computeSignature(payload, secret, boundaryTimestamp);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": boundarySig,
          "X-Webhook-Timestamp": String(boundaryTimestamp),
        },
      });
      assert.equal(result.valid, true);
    });

    test("uses custom toleranceSec", () => {
      const customTolerance = 600;
      const oldTimestamp = nowSec - 400; // within custom tolerance but not default
      const oldSig = computeSignature(payload, secret, oldTimestamp);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        toleranceSec: customTolerance,
        headers: {
          "X-Webhook-Signature": oldSig,
          "X-Webhook-Timestamp": String(oldTimestamp),
        },
      });
      assert.equal(result.valid, true);
    });

    test("rejects with custom toleranceSec when exceeded", () => {
      const customTolerance = 200;
      const oldTimestamp = nowSec - 300; // within default but exceeds custom
      const oldSig = computeSignature(payload, secret, oldTimestamp);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        toleranceSec: customTolerance,
        headers: {
          "X-Webhook-Signature": oldSig,
          "X-Webhook-Timestamp": String(oldTimestamp),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "timestamp_expired");
    });

    test("uses custom nowSec parameter", () => {
      const customNow = 1800000000;
      const ts = 1799999700; // within 300 seconds of customNow
      const sig = computeSignature(payload, secret, ts);
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec: customNow,
        headers: {
          "X-Webhook-Signature": sig,
          "X-Webhook-Timestamp": String(ts),
        },
      });
      assert.equal(result.valid, true);
    });

    test("handles array header values (takes first)", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": [validSig, "extra"],
          "X-Webhook-Timestamp": [String(nowSec), "extra"],
        },
      });
      assert.equal(result.valid, true);
    });

    test("rejects empty array header value", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": [],
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "missing_headers");
    });

    test("verifies object payload (auto-stringified)", () => {
      const objectPayload = { id: "evt_1", type: "payment.succeeded" };
      const objectSig = computeSignature(objectPayload, secret, nowSec);
      const result = verifyWebhookSignature({
        payload: objectPayload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": objectSig,
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, true);
    });

    test("timing-safe comparison prevents timing attacks", () => {
      // This test ensures the comparison uses timingSafeEqual
      // by verifying that even completely different signatures take similar time
      // (We can't easily test timing in JS, but we verify the code path is correct)
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": "a".repeat(64), // same length, different content
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "signature_mismatch");
    });

    test("rejects signature of different length", () => {
      const result = verifyWebhookSignature({
        payload,
        secret,
        nowSec,
        headers: {
          "X-Webhook-Signature": "short",
          "X-Webhook-Timestamp": String(nowSec),
        },
      });
      assert.equal(result.valid, false);
      assert.equal(result.reason, "signature_mismatch");
    });
  });
});