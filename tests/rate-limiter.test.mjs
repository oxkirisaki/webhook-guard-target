import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { resolveTenantKey, SlidingWindowLimiter } from "../src/rate-limiter.mjs";

describe("rate-limiter", () => {
  describe("resolveTenantKey", () => {
    test("returns fallback when headers is null", () => {
      assert.equal(resolveTenantKey(null, "default-tenant"), "default-tenant");
    });

    test("returns fallback when headers is undefined", () => {
      assert.equal(resolveTenantKey(undefined, "default-tenant"), "default-tenant");
    });

    test("returns fallback when headers is empty object", () => {
      assert.equal(resolveTenantKey({}, "default-tenant"), "default-tenant");
    });

    test("finds x-tenant-id with exact case", () => {
      const headers = { "x-tenant-id": "tenant-123" };
      assert.equal(resolveTenantKey(headers, "fallback"), "tenant-123");
    });

    test("finds X-Tenant-Id with different case", () => {
      const headers = { "X-Tenant-Id": "tenant-456" };
      assert.equal(resolveTenantKey(headers, "fallback"), "tenant-456");
    });

    test("finds X-TENANT-ID with uppercase", () => {
      const headers = { "X-TENANT-ID": "tenant-789" };
      assert.equal(resolveTenantKey(headers, "fallback"), "tenant-789");
    });

    test("returns first value when header is an array", () => {
      const headers = { "x-tenant-id": ["tenant-first", "tenant-second"] };
      assert.equal(resolveTenantKey(headers, "fallback"), "tenant-first");
    });

    test("returns empty string as fallback when header value is empty string", () => {
      const headers = { "x-tenant-id": "" };
      assert.equal(resolveTenantKey(headers, "fallback"), "fallback");
    });

    test("returns fallback when header value is whitespace only", () => {
      const headers = { "x-tenant-id": "   " };
      assert.equal(resolveTenantKey(headers, "fallback"), "fallback");
    });

    test("trims whitespace from header value", () => {
      const headers = { "x-tenant-id": "  tenant-trimmed  " };
      assert.equal(resolveTenantKey(headers, "fallback"), "tenant-trimmed");
    });

    test("handles array with empty first element", () => {
      const headers = { "x-tenant-id": ["", "tenant-second"] };
      assert.equal(resolveTenantKey(headers, "fallback"), "fallback");
    });

    test("uses default fallback when not provided", () => {
      const headers = { "x-tenant-id": "tenant-default" };
      assert.equal(resolveTenantKey(headers), "tenant-default");
    });
  });

  describe("SlidingWindowLimiter", () => {
    describe("constructor", () => {
      test("uses default maxRequests and windowMs", () => {
        const limiter = new SlidingWindowLimiter();
        assert.equal(limiter.maxRequests, 10);
        assert.equal(limiter.windowMs, 60000);
      });

      test("accepts custom maxRequests", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 5 });
        assert.equal(limiter.maxRequests, 5);
        assert.equal(limiter.windowMs, 60000);
      });

      test("accepts custom windowMs", () => {
        const limiter = new SlidingWindowLimiter({ windowMs: 30000 });
        assert.equal(limiter.maxRequests, 10);
        assert.equal(limiter.windowMs, 30000);
      });

      test("accepts both custom options", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 100, windowMs: 1000 });
        assert.equal(limiter.maxRequests, 100);
        assert.equal(limiter.windowMs, 1000);
      });
    });

    describe("allow", () => {
      test("allows first request for a tenant", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 3, windowMs: 60000 });
        const result = limiter.allow("tenant-1", 1000);
        assert.equal(result.allowed, true);
        assert.equal(result.remaining, 2);
        assert.equal(result.tenantId, "tenant-1");
      });

      test("allows up to maxRequests", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 3, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 2000);
        const result = limiter.allow("tenant-1", 3000);
        assert.equal(result.allowed, true);
        assert.equal(result.remaining, 0);
      });

      test("rejects request exceeding maxRequests", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 2, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 2000);
        const result = limiter.allow("tenant-1", 3000);
        assert.equal(result.allowed, false);
        assert.equal(result.remaining, 0);
        assert.equal(result.tenantId, "tenant-1");
      });

      test("tracks different tenants separately", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 2, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 2000);
        const result1 = limiter.allow("tenant-1", 3000);
        assert.equal(result1.allowed, false);

        const result2 = limiter.allow("tenant-2", 1000);
        assert.equal(result2.allowed, true);
        assert.equal(result2.remaining, 1);
      });

      test("expires old requests outside window", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 2, windowMs: 1000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 1500);
        // At 3000, requests at 1000 and 1500 are expired (cutoff = 2000)
        const result = limiter.allow("tenant-1", 3000);
        assert.equal(result.allowed, true);
        assert.equal(result.remaining, 1);
      });

      test("handles empty string tenantId as anonymous", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 3, windowMs: 60000 });
        const result = limiter.allow("", 1000);
        assert.equal(result.tenantId, "anonymous");
        assert.equal(result.allowed, true);
      });

      test("handles null tenantId as anonymous", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 3, windowMs: 60000 });
        const result = limiter.allow(null, 1000);
        assert.equal(result.tenantId, "anonymous");
        assert.equal(result.allowed, true);
      });

      test("handles undefined tenantId as anonymous", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 3, windowMs: 60000 });
        const result = limiter.allow(undefined, 1000);
        assert.equal(result.tenantId, "anonymous");
        assert.equal(result.allowed, true);
      });

      test("uses provided nowMs timestamp", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 2, windowMs: 1000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 1500);
        // Use a timestamp where old requests are expired
        const result = limiter.allow("tenant-1", 3000);
        assert.equal(result.allowed, true);
      });

      test("default nowMs uses Date.now when not provided", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 3, windowMs: 60000 });
        const before = Date.now();
        const result = limiter.allow("tenant-1");
        const after = Date.now();
        assert.ok(result.allowed);
        // Just verify it doesn't crash and returns a valid result
        assert.ok(typeof result.allowed === "boolean");
        assert.ok(typeof result.remaining === "number");
        assert.equal(result.tenantId, "tenant-1");
      });
    });

    describe("rankTenantsByTraffic", () => {
      test("returns empty array when no tenants", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 60000 });
        const result = limiter.rankTenantsByTraffic();
        assert.deepEqual(result, []);
      });

      test("returns all tenants sorted by count descending", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 2000);
        limiter.allow("tenant-2", 1000);
        limiter.allow("tenant-3", 1000);
        limiter.allow("tenant-3", 2000);
        limiter.allow("tenant-3", 3000);

        const result = limiter.rankTenantsByTraffic();
        assert.equal(result.length, 3);
        assert.equal(result[0].tenantId, "tenant-3");
        assert.equal(result[0].count, 3);
        assert.equal(result[1].tenantId, "tenant-1");
        assert.equal(result[1].count, 2);
        assert.equal(result[2].tenantId, "tenant-2");
        assert.equal(result[2].count, 1);
      });

      test("respects limit parameter", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-2", 1000);
        limiter.allow("tenant-3", 1000);

        const result = limiter.rankTenantsByTraffic(2);
        assert.equal(result.length, 2);
      });

      test("returns empty array when limit is 0", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);

        const result = limiter.rankTenantsByTraffic(0);
        assert.deepEqual(result, []);
      });

      test("returns empty array when limit is negative", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);

        const result = limiter.rankTenantsByTraffic(-5);
        assert.deepEqual(result, []);
      });

      test("does not mutate internal buckets when sorting", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 60000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-2", 1000);
        limiter.allow("tenant-2", 2000);

        // Call rankTenantsByTraffic twice - if it mutates, second call might differ
        const result1 = limiter.rankTenantsByTraffic();
        const result2 = limiter.rankTenantsByTraffic();

        assert.deepEqual(result1, result2);
      });

      test("includes tenants with expired requests in count", () => {
        const limiter = new SlidingWindowLimiter({ maxRequests: 10, windowMs: 1000 });
        limiter.allow("tenant-1", 1000);
        limiter.allow("tenant-1", 1500);
        // At time 3000, both requests are expired (cutoff = 2000)
        // But rankTenantsByTraffic counts all timestamps in bucket, not just active
        const result = limiter.rankTenantsByTraffic();
        assert.equal(result.length, 1);
        assert.equal(result[0].tenantId, "tenant-1");
        assert.equal(result[0].count, 2);
      });
    });
  });
});