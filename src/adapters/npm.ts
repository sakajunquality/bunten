/**
 * npm registry adapter (clients: npm, pnpm, Bun; yarn is unchecked).
 *
 * Route table (path after "/npm"):
 *   /<name>/-/<file>.tgz, /@scope/<name>/-/<file>.tgz  -> immutable (+ integrity verify)
 *   /<name>, /@scope/<name>, /@scope%2f<name>           -> mutable, variant by Accept
 *   /<name>/<version-or-tag>, /@scope/<name>/<v>        -> mutable
 *   /-/npm/v1/attestations/<spec>, /-/npm/v1/keys       -> mutable
 *   everything else                                      -> deny
 */

import { safeSegments } from "../core/path.ts";
import type { Adapter, DigestAlgorithm, DigestResolver, ExpectedDigest, Route } from "../core/types.ts";

const NAME_RE = /^[A-Za-z0-9~][A-Za-z0-9._~-]*$/;
const SCOPE_RE = /^@[A-Za-z0-9~][A-Za-z0-9._~-]*$/;
const TARBALL_RE = /^[A-Za-z0-9~][A-Za-z0-9._~+-]*\.tgz$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+~-]*$/;
const ATTESTATION_RE =
  /^\/-\/npm\/v1\/attestations\/(?:(?:@|%40)([A-Za-z0-9~][A-Za-z0-9._~-]*)%2[fF])?([A-Za-z0-9~][A-Za-z0-9._~-]*)@([A-Za-z0-9][A-Za-z0-9._+~-]*)$/;

const ABBREVIATED = "application/vnd.npm.install-v1+json";

export function createNpmAdapter(opts: { upstream: string; negativeTtlMs: number }): Adapter {
  return {
    name: "npm",
    upstream: opts.upstream,
    negativeTtlMs: opts.negativeTtlMs,
    classify: (path, headers) => classifyNpm(path, headers),
  };
}

function deny(reason: string): Route {
  return { class: "deny", status: 404, reason };
}

/** Upstream path for a package document: "/name" or "/@scope%2fname" (the form npm clients use). */
function metadataPath(pkg: string): string {
  return "/" + pkg.replace("/", "%2f");
}

/** Normalize Accept into exactly two variants. The raw header is never used as a key. */
function metadataVariant(headers: Headers): "abbreviated" | "full" {
  return (headers.get("accept") ?? "").toLowerCase().includes(ABBREVIATED) ? "abbreviated" : "full";
}

export function classifyNpm(path: string, headers: Headers): Route {
  // Registry API endpoints under "/-/".
  if (path.startsWith("/-/")) {
    if (path === "/-/npm/v1/keys") {
      return { class: "mutable", key: "npm/keys", upstream: { path, headers: { accept: "application/json" } } };
    }
    const m = ATTESTATION_RE.exec(path);
    if (m) {
      const [, scope, name, version] = m;
      const pkg = scope ? `@${scope}/${name}` : `${name}`;
      return {
        class: "mutable",
        key: `npm/attestations/${pkg}@${version}`,
        upstream: {
          path: `/-/npm/v1/attestations/${scope ? `@${scope}%2f${name}` : name}@${version}`,
          headers: { accept: "application/json" },
        },
      };
    }
    return deny("unsupported npm API endpoint");
  }

  // The only percent-encoding accepted: "@scope%2fname" as the first segment.
  const normalized = path.replace(/^\/(@[^/%]+)%2[fF]/, "/$1/");
  const seg = safeSegments(normalized);
  if (!seg) return deny("invalid path");

  let pkg: string;
  let rest: string[];
  if (seg[0]!.startsWith("@")) {
    if (seg.length < 2 || !SCOPE_RE.test(seg[0]!) || !NAME_RE.test(seg[1]!)) return deny("invalid package name");
    pkg = `${seg[0]}/${seg[1]}`;
    rest = seg.slice(2);
  } else {
    if (!NAME_RE.test(seg[0]!)) return deny("invalid package name");
    pkg = seg[0]!;
    rest = seg.slice(1);
  }

  if (rest.length === 0) {
    const variant = metadataVariant(headers);
    return {
      class: "mutable",
      key: `npm/meta/${variant}/${pkg}`,
      upstream: { path: metadataPath(pkg), headers: { accept: variant === "abbreviated" ? ABBREVIATED : "application/json" } },
    };
  }

  if (rest.length === 2 && rest[0] === "-" && TARBALL_RE.test(rest[1]!)) {
    const tarballPath = `/${pkg}/-/${rest[1]}`;
    return {
      class: "immutable",
      key: `npm/tarballs/${pkg}/${rest[1]}`,
      upstream: { path: tarballPath },
      contentType: "application/octet-stream",
      expectedDigest: tarballDigest(pkg, tarballPath),
    };
  }

  if (rest.length === 1 && VERSION_RE.test(rest[0]!)) {
    return {
      class: "mutable",
      key: `npm/version/${pkg}/${rest[0]}`,
      upstream: { path: `/${pkg}/${rest[0]}`, headers: { accept: "application/json" } },
    };
  }

  return deny("unsupported npm path");
}

// ---------------------------------------------------------------- verification

interface PackageDoc {
  versions?: Record<string, { dist?: { tarball?: unknown; integrity?: unknown; shasum?: unknown } }>;
}

/**
 * Resolve the digest a tarball must have, from its package metadata: find the
 * version whose dist.tarball URL *path* equals the requested path and take its
 * dist.integrity (SRI). Uses the abbreviated metadata (which carries dist.*)
 * through the normal mutable cache; if no version matches, the metadata is
 * force-refreshed once (the version may be newer than the cached document).
 * The engine does the hashing while it spools the download.
 */
function tarballDigest(pkg: string, tarballPath: string): DigestResolver {
  return async (ctx) => {
    let last: ExpectedDigest = { ok: false, reason: "package metadata unavailable" };
    for (const forceRefresh of [false, true]) {
      const meta = await ctx.fetchMutable(
        `npm/meta/abbreviated/${pkg}`,
        { path: metadataPath(pkg), headers: { accept: ABBREVIATED } },
        { forceRefresh },
      );
      if (!meta) continue;
      let doc: PackageDoc;
      try {
        doc = JSON.parse(new TextDecoder().decode(meta.body)) as PackageDoc;
      } catch {
        last = { ok: false, reason: "package metadata is not valid JSON" };
        continue;
      } finally {
        // The bytes are not needed past the parse.
        meta.release();
      }
      const dist = findDist(doc, tarballPath);
      if (!dist) {
        last = { ok: false, reason: `no version in metadata has dist.tarball path ${tarballPath}` };
        continue;
      }
      return expectedDigestOf(dist);
    }
    return last;
  };
}

function decodePath(p: string): string {
  try {
    return decodeURIComponent(p);
  } catch {
    return p;
  }
}

function findDist(doc: PackageDoc, tarballPath: string): { integrity?: unknown; shasum?: unknown } | null {
  const want = decodePath(tarballPath);
  for (const v of Object.values(doc.versions ?? {})) {
    const t = v?.dist?.tarball;
    if (typeof t !== "string") continue;
    let p: string;
    try {
      p = new URL(t).pathname;
    } catch {
      continue;
    }
    if (decodePath(p) === want) return v.dist!;
  }
  return null;
}

const SRI_ALGOS: DigestAlgorithm[] = ["sha512", "sha384", "sha256", "sha1"];

/**
 * Pick the expected digest from dist metadata: the strongest supported
 * algorithm in SRI `integrity`, falling back to the legacy hex `shasum` (sha1)
 * only when no integrity is present. Digests are returned as lowercase hex.
 */
export function expectedDigestOf(dist: { integrity?: unknown; shasum?: unknown }): ExpectedDigest {
  if (typeof dist.integrity === "string" && dist.integrity.trim() !== "") {
    const byAlgo = new Map<DigestAlgorithm, string[]>();
    for (const tok of dist.integrity.trim().split(/\s+/)) {
      const m = /^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)(\?.*)?$/.exec(tok);
      if (!m) continue;
      const algo = m[1] as DigestAlgorithm;
      byAlgo.set(algo, [...(byAlgo.get(algo) ?? []), Buffer.from(m[2]!, "base64").toString("hex")]);
    }
    for (const algorithm of SRI_ALGOS) {
      const digests = byAlgo.get(algorithm);
      if (digests) return { ok: true, algorithm, digests };
    }
    return { ok: false, reason: "no supported algorithm in dist.integrity" };
  }
  if (typeof dist.shasum === "string" && /^[0-9a-f]{40}$/i.test(dist.shasum)) {
    return { ok: true, algorithm: "sha1", digests: [dist.shasum.toLowerCase()] };
  }
  return { ok: false, reason: "metadata has no dist.integrity or dist.shasum" };
}
