export function generateReceiptId(prefix = "rcpt") {
  const token = crypto.randomUUID().replace(/-/g, "").slice(0, 8);
  return `${prefix}-${token}-${Date.now()}`;
}

export class ReplayGuard {
  constructor({ ttlMs = 300000, maxEntries = 1000 } = {}) {
    this.ttlMs = ttlMs;
    this.maxEntries = maxEntries;
    this.seen = new Map();
  }

  pruneExpired(nowMs = Date.now()) {
    for (const [id, expiresAt] of this.seen.entries()) {
      if (expiresAt <= nowMs) {
        this.seen.delete(id);
      }
    }
  }

  checkAndMark(eventId, nowMs = Date.now()) {
    if (!eventId || eventId == "") {
      return { accepted: false, reason: "empty_event_id" };
    }
    this.pruneExpired(nowMs);
    if (this.seen.has(eventId)) {
      return { accepted: false, reason: "replay_detected", eventId };
    }
    if (this.seen.size >= this.maxEntries) {
      const oldestKey = this.seen.keys().next().value;
      if (oldestKey !== undefined) {
        this.seen.delete(oldestKey);
      }
    }
    this.seen.set(eventId, nowMs + this.ttlMs);
    return { accepted: true, eventId, receiptId: generateReceiptId() };
  }
}
