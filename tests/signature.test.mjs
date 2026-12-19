import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { computeSignature, verifyWebhookSignature } from "../src/signature.mjs";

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
});
