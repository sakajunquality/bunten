import { secureUrl } from "../credentials/refresh.ts";
import { assertSafeKey, type Storage, type StoredObject } from "./types.ts";

/** Upper bound on one upload; a stalled PUT would otherwise hold its fill slot. */
const PUT_TIMEOUT_MS = 300_000;
const GET_HEADERS_TIMEOUT_MS = 60_000;
/** An XML API error document is small; more than this is not read. */
const ERROR_BODY_BYTES = 8 * 1024;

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
    // The bearer token is sent to this endpoint, so it must be https (or loopback, for an emulator).
    const endpoint = secureUrl(opts.endpoint ?? "https://storage.googleapis.com", "the GCS endpoint");
    this.base = `${endpoint}/${opts.bucket}/`;
    this.prefix = opts.prefix ?? "";
    // The bucket and the object name share one URL path, so a ".." segment in
    // the prefix would address another bucket.
    const segments = this.prefix.replace(/\/$/, "").split("/");
    if (this.prefix !== "" && (!/^[A-Za-z0-9._~!@+\/-]+$/.test(this.prefix) || segments.some((s) => s === "" || s === "." || s === ".."))) {
      throw new Error(`invalid GCS prefix: ${JSON.stringify(this.prefix)} (use path segments such as "bunten/")`);
    }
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
    // The deadline covers the response headers and an error document. On
    // success it is cleared before the body is handed out: the body is
    // streamed to the client afterwards and may take longer.
    const deadline = new AbortController();
    const timer = setTimeout(() => deadline.abort(new Error("GCS GET timed out")), GET_HEADERS_TIMEOUT_MS);
    try {
      const res = await this.send(this.url(key), (authorization) => ({
        method: "GET",
        // Stored bytes are returned as they are; no transcoding.
        headers: { authorization, "accept-encoding": "identity" },
        signal: deadline.signal,
      }));
      if (!res.ok) {
        const code = await errorCode(res);
        // A missing object is a miss. A 404 with another code (a missing
        // bucket, for one) is an error: treating it as a miss would download
        // from upstream for nothing. A 404 whose body was read to its end and
        // holds no code is taken as a miss: if it were an error, an endpoint
        // that answers that way would make every uncached request fail, and a
        // real fault still shows at the PUT.
        if (res.status === 404 && (code === "NoSuchKey" || code === "")) return null;
        throw new Error(`GCS GET failed: ${res.status} ${code}`.trim());
      }
      const length = res.headers.get("content-length") ?? res.headers.get("x-goog-stored-content-length");
      if (length === null || !/^\d+$/.test(length) || !res.body) {
        await res.body?.cancel().catch(() => {});
        throw new Error("GCS GET returned no usable object size");
      }
      return { body: res.body, size: Number(length) };
    } finally {
      clearTimeout(timer);
    }
  }

  async putIfAbsent(key: string, data: Blob, contentType: string): Promise<boolean> {
    // The deadline covers the upload and the answer, including an error document.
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
    throw new Error(`GCS conditional PUT failed: ${res.status} ${await errorCode(res)}`.trim());
  }
}

/**
 * The `<Code>` of an XML API error. Reads a bounded part of the body. The
 * answer is `""` (no code) only when the whole body was seen and holds none;
 * a body that is longer than the limit or could not be read to its end, and
 * shows no complete code, is `"unreadable"`.
 */
async function errorCode(res: Response): Promise<string> {
  let text = "";
  let whole = true;
  const reader = res.body?.getReader();
  if (reader) {
    const decoder = new TextDecoder();
    let seen = 0;
    try {
      // One read past the limit tells a body that ends there from a longer one.
      while (seen <= ERROR_BODY_BYTES) {
        const { done, value } = await reader.read();
        if (done) break;
        const room = ERROR_BODY_BYTES - seen;
        seen += value.byteLength;
        text += decoder.decode(value.subarray(0, room), { stream: true });
      }
      whole = seen <= ERROR_BODY_BYTES;
    } catch {
      // A failed or timed-out read leaves whatever arrived.
      whole = false;
    }
    await reader.cancel().catch(() => {});
  }
  const code = /<Code>([A-Za-z0-9]{1,100})<\/Code>/.exec(text)?.[1];
  return code ?? (whole ? "" : "unreadable");
}
