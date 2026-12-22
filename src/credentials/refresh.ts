/**
 * Caching for short-lived credentials.
 *
 * A credential is reloaded once it is within `refreshBeforeMs` of its expiry.
 * Concurrent callers share one load. If a reload fails while the current
 * credential is still valid, the current one keeps being used.
 */

export interface Expiring {
  /** Epoch millis after which the credential is rejected; null if it never expires. */
  expiresAt: number | null;
}

export interface Refreshing<T> {
  get(): Promise<T>;
  /** Drop the cached credential, for example after the service rejected it. */
  invalidate(): void;
}

/** A credential this close to its expiry is treated as expired. */
const EXPIRY_SKEW_MS = 10_000;
/**
 * Shortest time between two loads. It applies after a failure, and after a
 * source handed out a credential that is already inside the refresh window
 * (metadata servers do that until they rotate).
 */
const MIN_LOAD_INTERVAL_MS = 5_000;

export function refreshing<T extends Expiring>(
  load: () => Promise<T>,
  opts: { label: string; refreshBeforeMs: number; now?: () => number },
): Refreshing<T> {
  const now = opts.now ?? Date.now;
  let current: T | null = null;
  let inflight: Promise<T> | null = null;
  let lastAttempt = Number.NEGATIVE_INFINITY;
  let lastError: unknown = null;

  const usable = (c: T) => c.expiresAt === null || now() < c.expiresAt - EXPIRY_SKEW_MS;
  const fresh = (c: T) => c.expiresAt === null || now() < c.expiresAt - opts.refreshBeforeMs;

  return {
    async get() {
      const c = current;
      if (c && fresh(c)) return c;
      if (!inflight && now() - lastAttempt < MIN_LOAD_INTERVAL_MS) {
        if (c && usable(c)) return c;
        if (lastError !== null) throw lastError;
      }
      if (!inflight) {
        lastAttempt = now();
        inflight = load()
          .then(
            (v) => {
              current = v;
              lastError = null;
              return v;
            },
            (e) => {
              lastError = e;
              throw e;
            },
          )
          .finally(() => {
            inflight = null;
          });
      }
      try {
        return await inflight;
      } catch (e) {
        if (c && usable(c)) {
          console.warn(`[bunten] ${opts.label}: refresh failed, using the current credentials until they expire: ${errMsg(e)}`);
          return c;
        }
        throw e;
      }
    },
    invalidate() {
      current = null;
    },
  };
}

export function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** What the credential providers need from the outside world (replaced in tests). */
export interface CredentialDeps {
  env: Record<string, string | undefined>;
  fetch: typeof fetch;
  now: () => number;
  /** Returns null if the file does not exist. */
  readFile: (path: string) => Promise<string | null>;
}

export function defaultDeps(env: Record<string, string | undefined> = process.env): CredentialDeps {
  return {
    env,
    fetch,
    now: Date.now,
    readFile: async (path) => {
      const f = Bun.file(path);
      return (await f.exists()) ? f.text() : null;
    },
  };
}

/** Read a file that must exist, trimmed. `what` names it in the error. */
export async function readRequired(deps: CredentialDeps, path: string, what: string): Promise<string> {
  const text = await deps.readFile(path);
  if (text === null) throw new Error(`${what} not found: ${path}`);
  const trimmed = text.trim();
  if (trimmed === "") throw new Error(`${what} is empty: ${path}`);
  return trimmed;
}

/**
 * Fetch a credential endpoint. Redirects are an error: a credential request
 * must not be sent anywhere but the endpoint it was built for.
 */
export async function credentialFetch(deps: CredentialDeps, url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  return deps.fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
}
