/**
 * In-process singleflight: concurrent calls with the same key share one
 * in-flight promise, so N concurrent misses cause exactly one upstream fetch.
 * (Across pods there is no coordination; write-once storage makes that safe.)
 */
export class SingleFlight<T> {
  private readonly inflight = new Map<string, Promise<T>>();

  do(key: string, fn: () => Promise<T>): Promise<T> {
    const existing = this.inflight.get(key);
    if (existing) return existing;
    const p = (async () => {
      try {
        return await fn();
      } finally {
        this.inflight.delete(key);
      }
    })();
    this.inflight.set(key, p);
    return p;
  }

  get size(): number {
    return this.inflight.size;
  }
}
