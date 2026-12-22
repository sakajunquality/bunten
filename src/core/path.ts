/**
 * Request path helpers.
 *
 * We deliberately do NOT use `new URL(req.url).pathname`, because WHATWG URL
 * parsing silently resolves dot segments (including "%2e%2e"). We want to see
 * the raw path and *reject* anything suspicious instead of normalizing it.
 */

const MAX_PATH_LENGTH = 2048;

/** Extract the raw path (no query, no fragment) from an absolute request URL. */
export function rawPathOf(url: string): string {
  const schemeEnd = url.indexOf("://");
  const start = url.indexOf("/", schemeEnd === -1 ? 0 : schemeEnd + 3);
  if (start === -1) return "/";
  let end = url.length;
  const q = url.indexOf("?", start);
  if (q !== -1) end = q;
  const h = url.indexOf("#", start);
  if (h !== -1 && h < end) end = h;
  return url.slice(start, end);
}

/**
 * Split a path into segments, rejecting anything that could cause traversal or
 * key confusion. Returns null if the path is unsafe.
 *
 * Rules (adapters apply stricter, ecosystem-specific character sets on top):
 *  - must start with "/" and be at most 2048 bytes
 *  - only printable ASCII (0x21-0x7e), no backslash
 *  - no percent-encoding at all (adapters pre-translate the few encodings they
 *    accept, such as npm's "@scope%2fname", before calling this)
 *  - no empty segments ("//", trailing "/"), no "." or ".." segments
 */
export function safeSegments(path: string): string[] | null {
  if (!path.startsWith("/") || path.length > MAX_PATH_LENGTH) return null;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x5c /* \ */ || c === 0x25 /* % */) return null;
  }
  const segments = path.slice(1).split("/");
  for (const s of segments) {
    if (s === "" || s === "." || s === "..") return null;
  }
  return segments;
}
