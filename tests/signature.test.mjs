import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { computeSignature, verifyWebhookSignature, generateNonce } from "../src/signature.mjs";

describe("signature", () => {
  test("verifies a valid webhook signature", () => {
    const secret = "whsec_test_123";
    const payload = JSON.stringify({ id: "evt_1", type: "payment.succeeded" });
    const nowSec = 1700000000;
    const sig = computeSignature(payload, secret, nowSec);
    const result = verifyWebhookSignature({
      payload,
      secret,
      nowSec,
      headers: {
        "X-Webhook-Signature": sig,
        "X-Webhook-Timestamp": String(nowSec)
      }
    });
    assert.equal(result.valid, true);
    assert.equal(result.timestamp, nowSec);
  });

  test("generateNonce produces unique cryptographically secure nonces", () => {
    const nonce1 = generateNonce();
    const nonce2 = generateNonce();
    assert.ok(nonce1.startsWith("wh_"));
    assert.ok(nonce2.startsWith("wh_"));
    assert.notEqual(nonce1, nonce2);
    // Verify format: prefix_random_timestamp
    const parts1 = nonce1.split("_");
    assert.equal(parts1.length, 3);
    assert.equal(parts1[0], "wh");
    // The random part should be base64url encoded (no +, /, =)
    assert.ok(!/[+/=]/.test(parts1[1]));
    // Timestamp should be a valid number
    assert.ok(Number.isInteger(Number(parts1[2])));
  });

  test("generateNonce accepts custom prefix", () => {
    const nonce = generateNonce("custom");
    assert.ok(nonce.startsWith("custom_"));
  });
});
