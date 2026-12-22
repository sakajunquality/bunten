/**
 * A byte-bounded LRU map. Entries carry an explicit size; when the total
 * exceeds `maxBytes`, least-recently-used entries are evicted.
 *
 * Expiry is intentionally NOT handled here: the engine decides freshness, so an
 * expired entry stays available as a stale-if-error fallback until evicted.
 */
export class ByteLRU<V> {
  private readonly map = new Map<string, { value: V; size: number }>();
  private total = 0;

  constructor(private readonly maxBytes: number) {}

  get(key: string): V | undefined {
    const e = this.map.get(key);
    if (!e) return undefined;
    // Refresh recency: Map preserves insertion order.
    this.map.delete(key);
    this.map.set(key, e);
    return e.value;
  }

  /** Returns false (and stores nothing) if the entry alone exceeds the budget. */
  set(key: string, value: V, size: number): boolean {
    if (size > this.maxBytes) {
      this.delete(key);
      return false;
    }
    this.delete(key);
    this.map.set(key, { value, size });
    this.total += size;
    while (this.total > this.maxBytes) {
      const oldest = this.map.keys().next();
      if (oldest.done) break;
      this.delete(oldest.value);
    }
    return true;
  }

  delete(key: string): void {
    const e = this.map.get(key);
    if (!e) return;
    this.map.delete(key);
    this.total -= e.size;
  }

  get bytes(): number {
    return this.total;
  }

  get size(): number {
    return this.map.size;
  }
}
