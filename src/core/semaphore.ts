/** Thrown by {@link Semaphore.acquire} when the wait queue is full. */
export class QueueFullError extends Error {
  constructor() {
    super("too many queued requests");
  }
}

/**
 * Counting semaphore with a bounded FIFO wait queue. `acquire()` resolves to a
 * release function (call it exactly once), or rejects with QueueFullError
 * when `maxQueue` callers are already waiting.
 */
export class Semaphore {
  private activeCount = 0;
  private readonly waiters: Array<() => void> = [];

  constructor(
    private readonly max: number,
    private readonly maxQueue: number,
  ) {
    if (max < 1) throw new Error("semaphore size must be >= 1");
  }

  async acquire(): Promise<() => void> {
    if (this.activeCount < this.max) {
      this.activeCount++;
    } else {
      if (this.waiters.length >= this.maxQueue) throw new QueueFullError();
      // The releasing caller hands its slot over directly (activeCount unchanged).
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const next = this.waiters.shift();
      if (next) next();
      else this.activeCount--;
    };
  }

  get active(): number {
    return this.activeCount;
  }

  get waiting(): number {
    return this.waiters.length;
  }
}
