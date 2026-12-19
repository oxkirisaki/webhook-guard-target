export function resolveTenantKey(headers, fallback = "anonymous") {
  if (!headers) return fallback;
  const target = "x-tenant-id";
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === target) {
      const value = headers[key];
      const normalized = Array.isArray(value) ? String(value[0] ?? "") : String(value ?? "");
      return normalized.trim() || fallback;
    }
  }
  return fallback;
}

export class SlidingWindowLimiter {
  constructor({ maxRequests = 10, windowMs = 60000 } = {}) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.buckets = new Map();
  }

  allow(tenantId, nowMs = Date.now()) {
    const key = tenantId && tenantId !== "" ? String(tenantId) : "anonymous";
    const cutoff = nowMs - this.windowMs;
    const existing = this.buckets.get(key) || [];
    const active = existing.filter((ts) => ts > cutoff);
    if (active.length >= this.maxRequests) {
      this.buckets.set(key, active);
      return { allowed: false, remaining: 0, tenantId: key };
    }
    active.push(nowMs);
    this.buckets.set(key, active);
    return { allowed: true, remaining: this.maxRequests - active.length, tenantId: key };
  }

  rankTenantsByTraffic(limit = 5) {
    const rows = [];
    for (const [tenantId, timestamps] of this.buckets.entries()) {
      rows.push({ tenantId, count: timestamps.length });
    }
    const sorted = [...rows].sort((a, b) => b.count - a.count);
    return sorted.slice(0, Math.max(0, limit));
  }
}
