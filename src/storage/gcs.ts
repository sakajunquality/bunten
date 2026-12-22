import { assertSafeKey, type Storage, type StoredObject } from "./types.ts";

/** Upper bound on one upload; a stalled PUT would otherwise hold its fill slot. */
const PUT_TIMEOUT_MS = 300_000;
const GET_HEADERS_TIMEOUT_MS = 60_000;

export interface GcsStorageOptions {
  bucket: string;
  /** Object name prefix inside the bucket, e.g. "bunten/". */
  prefix?: string;
  /** Base URL of the XML API. Defaults to https://storage.googleapis.com. */
  endpoint?: string;
  /** Where access tokens come from. */
  credentials: {
    /** Short description for logs. Resolving it loads a token once. */
    describe(): Promise<string>;
    token(): Promise<string>;
    /** Called when the service rejected the token, so the next call fetches a new one. */
    invalidate(): void;
  };
  /** Override fetch (tests). */
  fetch?: typeof fetch;
}

/**
 * Google Cloud Storage through its XML API, authorized with an OAuth access
 * token (`Authorization: Bearer`), so it works with workload identity and
 * needs no HMAC key.
 *
 * Conditional write: `x-goog-if-generation-match: 0` makes the upload succeed
 * only if the object has no live version. GCS answers 412 otherwise (-> false).
 *
 * There is no presigned URL: signing one needs a service account key or an
 * extra IAM call, so the "redirect" serve mode falls back to streaming.
 */
export class GcsStorage implements Storage {
  readonly kind = "gcs";
  private readonly base: string;
  private readonly prefix: string;
  private readonly fetchImpl: typeof fetch;

  constructor(private readonly opts: GcsStorageOptions) {
    if (!/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/.test(opts.bucket)) throw new Error(`invalid GCS bucket name: ${JSON.stringify(opts.bucket)}`);
    const endpoint = (opts.endpoint ?? "https://storage.googleapis.com").replace(/\/+$/, "");
    this.base = `${endpoint}/${opts.bucket}/`;
    this.prefix = opts.prefix ?? "";
    this.fetchImpl = opts.fetch ?? fetch;
  }

  checkCredentials(): Promise<string> {
    return this.opts.credentials.describe();
  }

  private url(key: string): string {
    assertSafeKey(key);
    return this.base + (this.prefix + key).split("/").map(encodeURIComponent).join("/");
  }

  /** Send a request with a bearer token; on 401 fetch a new token and try once more. */
  private async send(url: string, init: (authorization: string) => RequestInit): Promise<Response> {
    let res = await this.fetchImpl(url, init(`Bearer ${await this.opts.credentials.token()}`));
    if (res.status === 401) {
      await res.body?.cancel().catch(() => {});
      this.opts.credentials.invalidate();
      res = await this.fetchImpl(url, init(`Bearer ${await this.opts.credentials.token()}`));
    }
    return res;
  }

  async get(key: string): Promise<StoredObject | null> {
    // The deadline covers only the response headers: the body is streamed to
    // the client afterwards and may take longer.
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(new Error("GCS GET timed out waiting for response headers")), GET_HEADERS_TIMEOUT_MS);
    let res: Response;
    try {
      res = await this.send(this.url(key), (authorization) => ({
        method: "GET",
        // Stored bytes are returned as they are; no transcoding.
        headers: { authorization, "accept-encoding": "identity" },
        signal: deadline.signal,
      }));
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 404) {
      await res.body?.cancel().catch(() => {});
      return null;
    }
    if (!res.ok) throw new Error(`GCS GET failed: ${res.status} ${await errorCode(res)}`);
    const length = res.headers.get("content-length") ?? res.headers.get("x-goog-stored-content-length");
    if (length === null || !/^\d+$/.test(length) || !res.body) {
      await res.body?.cancel().catch(() => {});
      throw new Error("GCS GET returned no usable object size");
    }
    return { body: res.body, size: Number(length) };
  }

  async putIfAbsent(key: string, data: Blob, contentType: string): Promise<boolean> {
    const res = await this.send(this.url(key), (authorization) => ({
      method: "PUT",
      // A Blob body (e.g. Bun.file) has a known size, so it is sent with
      // Content-Length and can be sent again after a 401.
      body: data,
      headers: {
        authorization,
        "x-goog-if-generation-match": "0",
        "content-type": contentType,
        "content-length": String(data.size),
      },
      signal: AbortSignal.timeout(PUT_TIMEOUT_MS),
    }));
    if (res.ok) {
      await res.body?.cancel().catch(() => {});
      return true;
    }
    if (res.status === 412) {
      await res.body?.cancel().catch(() => {});
      return false;
    }
    throw new Error(`GCS conditional PUT failed: ${res.status} ${await errorCode(res)}`);
  }
}

/** The `<Code>` of an XML API error, for logs. */
async function errorCode(res: Response): Promise<string> {
  const text = await res.text().catch(() => "");
  return /<Code>([^<]{1,100})<\/Code>/.exec(text)?.[1] ?? "";
}
