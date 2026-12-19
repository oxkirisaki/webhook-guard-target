import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { generateReceiptId, ReplayGuard } from "../src/replay-guard.mjs";

describe("replay-guard", () => {
  describe("generateReceiptId", () => {
    test("generates unique receipt IDs", () => {
      const ids = new Set();
      for (let i = 0; i < 100; i++) {
        ids.add(generateReceiptId());
      }
      assert.equal(ids.size, 100);
    });

    test("uses custom prefix", () => {
      const id = generateReceiptId("custom");
      assert.ok(id.startsWith("custom-"));
    });

    test("format includes timestamp", () => {
      const id = generateReceiptId();
      const parts = id.split("-");
      assert.equal(parts.length, 3);
      const timestamp = parseInt(parts[2], 10);
      assert.ok(timestamp > Date.now() - 1000);
      assert.ok(timestamp <= Date.now() + 1000);
    });
  });

  describe("ReplayGuard", () => {
    test("accepts first event", () => {
      const guard = new ReplayGuard();
      const result = guard.checkAndMark("evt_1");
      assert.equal(result.accepted, true);
      assert.equal(result.eventId, "evt_1");
      assert.ok(result.receiptId);
    });

    test("rejects replayed event", () => {
      const guard = new ReplayGuard();
      guard.checkAndMark("evt_1");
      const result = guard.checkAndMark("evt_1");
      assert.equal(result.accepted, false);
      assert.equal(result.reason, "replay_detected");
    });

    test("rejects empty event ID", () => {
      const guard = new ReplayGuard();
      const result = guard.checkAndMark("");
      assert.equal(result.accepted, false);
      assert.equal(result.reason, "empty_event_id");
    });

    test("rejects null event ID", () => {
      const guard = new ReplayGuard();
      const result = guard.checkAndMark(null);
      assert.equal(result.accepted, false);
      assert.equal(result.reason, "empty_event_id");
    });

    test("respects TTL expiration", () => {
      const guard = new ReplayGuard({ ttlMs: 100 });
      guard.checkAndMark("evt_1");
      // Wait for TTL to expire
      setTimeout(() => {
        const result = guard.checkAndMark("evt_1");
        assert.equal(result.accepted, true);
      }, 150);
    });

    test("evicts oldest when maxEntries exceeded", () => {
      const guard = new ReplayGuard({ maxEntries: 2 });
      guard.checkAndMark("evt_1");
      guard.checkAndMark("evt_2");
      guard.checkAndMark("evt_3"); // Should evict evt_1
      const result = guard.checkAndMark("evt_1"); // Should be accepted again
      assert.equal(result.accepted, true);
    });

    test("pruneExpired removes expired entries", () => {
      const guard = new ReplayGuard({ ttlMs: 100 });
      guard.checkAndMark("evt_1");
      const now = Date.now() + 200;
      guard.pruneExpired(now);
      const result = guard.checkAndMark("evt_1");
      assert.equal(result.accepted, true);
    });
  });
});