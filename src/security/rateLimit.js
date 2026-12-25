export class RateLimiter {
  constructor({ maxRequests = 30, windowMs = 60_000, maxKeys = 10_000 } = {}) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this.buckets = new Map();
  }

  check(key, now = Date.now()) {
    const cutoff = now - this.windowMs;
    let timestamps = this.buckets.get(key);

    if (timestamps) {
      timestamps = timestamps.filter((ts) => ts > cutoff);
    } else {
      if (this.buckets.size >= this.maxKeys) {
        this.prune(now);
      }
      if (this.buckets.size >= this.maxKeys) {
        return { allowed: false, retryAfterSec: Math.ceil(this.windowMs / 1000) };
      }
      timestamps = [];
    }

    if (timestamps.length >= this.maxRequests) {
      const oldest = timestamps[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      this.buckets.set(key, timestamps);
      return { allowed: false, retryAfterSec };
    }

    timestamps.push(now);
    this.buckets.set(key, timestamps);
    return { allowed: true, retryAfterSec: 0 };
  }

  prune(now = Date.now()) {
    const cutoff = now - this.windowMs;
    for (const [key, timestamps] of this.buckets.entries()) {
      const kept = timestamps.filter((ts) => ts > cutoff);
      if (kept.length === 0) {
        this.buckets.delete(key);
      } else {
        this.buckets.set(key, kept);
      }
    }
  }
}
