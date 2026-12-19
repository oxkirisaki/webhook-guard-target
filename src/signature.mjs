import { createHmac, timingSafeEqual, randomBytes } from "node:crypto";

export function normalizeHeader(headers, name) {
  if (!headers || !name) return "";
  const target = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      const value = headers[key];
      return Array.isArray(value) ? String(value[0] ?? "") : String(value ?? "");
    }
  }
  return "";
}

export function generateNonce(prefix = "wh") {
  const rand = randomBytes(6).toString("base64url");
  return `${prefix}_${rand}_${Date.now()}`;
}

export function computeSignature(payload, secret, timestamp) {
  const raw = `${timestamp}.${typeof payload === "string" ? payload : JSON.stringify(payload)}`;
  return createHmac("sha256", secret).update(raw).digest("hex");
}

export function verifyWebhookSignature({ payload, secret, headers, toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) }) {
  const sigHeader = normalizeHeader(headers, "x-webhook-signature");
  const tsHeader = normalizeHeader(headers, "x-webhook-timestamp");
  if (!sigHeader || !tsHeader) {
    return { valid: false, reason: "missing_headers" };
  }
  const timestamp = Number(tsHeader);
  if (!Number.isFinite(timestamp)) {
    return { valid: false, reason: "invalid_timestamp" };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { valid: false, reason: "timestamp_expired" };
  }
  const expected = computeSignature(payload, secret, timestamp);
  const expectedBuf = Buffer.from(expected);
  const sigHeaderBuf = Buffer.from(sigHeader);
  if (expectedBuf.length === sigHeaderBuf.length && timingSafeEqual(expectedBuf, sigHeaderBuf)) {
    return { valid: true, timestamp };
  }
  return { valid: false, reason: "signature_mismatch" };
}
