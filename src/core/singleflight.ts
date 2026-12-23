/**
 * In-process singleflight: concurrent calls with the same key share one
 * in-flight promise, so N concurrent misses cause exactly one upstream fetch.
 * (Across pods there is no coordination; write-once storage makes that safe.)
 *
 * A caller may pass the signal of the client it works for. `fn` receives
 * `abandoned`, which is true once every caller so far has passed a signal and
 * all of those signals are aborted: nobody is waiting for the result any more.
 * A caller without a signal always counts as waiting.
 */
export class SingleFlight<T> {
  private readonly inflight = new Map<string, { promise: Promise<T>; callers: Array<AbortSignal | null> }>();

  do(key: string, fn: (abandoned: () => boolean) => Promise<T>, signal?: AbortSignal): Promise<T> {
    const existing = this.inflight.get(key);
    if (existing) {
      existing.callers.push(signal ?? null);
      return existing.promise;
    }
    const callers: Array<AbortSignal | null> = [signal ?? null];
    const abandoned = () => callers.every((s) => s !== null && s.aborted);
    const promise = (async () => {
      try {
        return await fn(abandoned);
      } finally {
        this.inflight.delete(key);
      }
    })();
    this.inflight.set(key, { promise, callers });
    return promise;
  }

  get size(): number {
    return this.inflight.size;
  }
}
