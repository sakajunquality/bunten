/**
 * A byte budget shared by concurrent work: spool files on disk, or mutable
 * bodies being read into memory. Reserving never waits; when the budget is
 * used up the caller gives up and the client is told to retry.
 */
export class ByteBudget {
  private used = 0;

  constructor(readonly max: number) {}

  /** Start one piece of work. Release it exactly when its bytes are gone. */
  open(): Reservation {
    let held = 0;
    return {
      grow: (n) => {
        if (this.used + n > this.max) return false;
        this.used += n;
        held += n;
        return true;
      },
      release: () => {
        this.used -= held;
        held = 0;
      },
    };
  }

  get bytes(): number {
    return this.used;
  }
}

export interface Reservation {
  /** Reserve `n` more bytes. Returns false, reserving nothing, if the budget cannot hold them. */
  grow(n: number): boolean;
  /** Give back everything this reservation holds. Safe to call more than once. */
  release(): void;
}

/** Thrown when a body does not fit in what is left of a byte budget. */
export class BudgetExceededError extends Error {
  constructor(what: string) {
    super(`${what} is full`);
  }
}
