/**
 * npm registry adapter (clients: npm, pnpm, Bun; yarn is unchecked).
 *
 * Route table (path after "/npm"):
 *   /<name>/-/<file>.tgz, /@scope/<name>/-/<file>.tgz  -> immutable (+ integrity verify)
 *   /<name>, /@scope/<name>, /@scope%2f<name>           -> mutable, variant by Accept
 *   /<name>/<version-or-tag>, /@scope/<name>/<v>        -> mutable
 *   /-/npm/v1/attestations/<spec>, /-/npm/v1/keys       -> mutable
 *   everything else                                      -> deny
 *
 * A tarball route also says where the policy can look things up for its
 * version: the digest, the publish time and the attestations.
 *
 * Every route about a package carries a subject (see `Subject`): the package
 * name and, where the path shows one, the version.
 */

import { safeSegments } from "../core/path.ts";
import type {
  Adapter,
  AttestationResolver,
  DigestAlgorithm,
  DigestResolver,
  ExpectedDigest,
  MutableDocument,
  ReleaseTime,
  ReleaseTimeResolver,
  Route,
  RuleGrammar,
} from "../core/types.ts";

const NAME_RE = /^[A-Za-z0-9~][A-Za-z0-9._~-]*$/;
const SCOPE_RE = /^@[A-Za-z0-9~][A-Za-z0-9._~-]*$/;
const TARBALL_RE = /^[A-Za-z0-9~][A-Za-z0-9._~+-]*\.tgz$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+~-]*$/;
/** Longest version accepted from metadata (npm's own limit for a version string is 256). */
const MAX_VERSION_LENGTH = 256;
/** Largest attestation document read for the policy. One with two attestations is about 15 kB. */
const MAX_ATTESTATION_BYTES = 4 * 1024 * 1024;
const ATTESTATION_RE =
  /^\/-\/npm\/v1\/attestations\/(?:(?:@|%40)([A-Za-z0-9~][A-Za-z0-9._~-]*)%2[fF])?([A-Za-z0-9~][A-Za-z0-9._~-]*)@([A-Za-z0-9][A-Za-z0-9._+~-]*)$/;

const ABBREVIATED = "application/vnd.npm.install-v1+json";
/** The shape of a full version, `X.Y.Z[-pre][+build]`. A shape check for rules, not a semver parser. */
const RULE_VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Policy rules name npm packages and versions the way the route table accepts them. */
export const npmRules: RuleGrammar = {
  name: (s) => {
    const parts = s.split("/");
    if (parts.length === 1) return NAME_RE.test(s);
    return parts.length === 2 && SCOPE_RE.test(parts[0]!) && NAME_RE.test(parts[1]!);
  },
  // Only a scope can be a prefix: an unscoped name has no "/".
  prefix: (s) => SCOPE_RE.test(s),
  // A full version only. "1.x", "1.2" or "latest" would pass as a path segment
  // but can never be the version of a tarball: such a rule would match nothing.
  version: (s) => VERSION_RE.test(s) && RULE_VERSION_RE.test(s),
};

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
        subject: { name: pkg, version },
      };
    }
    return deny("unsupported npm API endpoint");
  }

  // The only percent-encoding accepted: "@scope%2fname" as the first segment.
  const normalized = path.replace(/^\/(@[^/%]+)%2[fF]/, "/$1/");
  const seg = safeSegments(normalized);
  if (!seg) return deny("invalid path");

  let pkg: string;
  /** The name without its scope: what a tarball's file name starts with. */
  let unscoped: string;
  let rest: string[];
  if (seg[0]!.startsWith("@")) {
    if (seg.length < 2 || !SCOPE_RE.test(seg[0]!) || !NAME_RE.test(seg[1]!)) return deny("invalid package name");
    pkg = `${seg[0]}/${seg[1]}`;
    unscoped = seg[1]!;
    rest = seg.slice(2);
  } else {
    if (!NAME_RE.test(seg[0]!)) return deny("invalid package name");
    pkg = seg[0]!;
    unscoped = pkg;
    rest = seg.slice(1);
  }

  if (rest.length === 0) {
    const variant = metadataVariant(headers);
    return {
      class: "mutable",
      key: `npm/meta/${variant}/${pkg}`,
      upstream: { path: metadataPath(pkg), headers: { accept: variant === "abbreviated" ? ABBREVIATED : "application/json" } },
      subject: { name: pkg },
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
      releaseTime: publishTime(pkg),
      attestations: attestations(pkg),
      subject: { name: pkg, version: tarballVersion(unscoped, rest[1]!) },
    };
  }

  if (rest.length === 1 && VERSION_RE.test(rest[0]!)) {
    return {
      class: "mutable",
      key: `npm/version/${pkg}/${rest[0]}`,
      upstream: { path: `/${pkg}/${rest[0]}`, headers: { accept: "application/json" } },
      subject: { name: pkg, version: rest[0] },
    };
  }

  return deny("unsupported npm path");
}

/**
 * The version a tarball's file name shows: the middle of
 * `<unscoped name>-<version>.tgz`. Undefined for any other file name; the
 * version is then known only from the metadata, when the tarball is filled.
 * The name is compared without regard to case because policy rules are.
 */
function tarballVersion(unscoped: string, file: string): string | undefined {
  const stem = file.slice(0, -".tgz".length);
  if (!stem.toLowerCase().startsWith(`${unscoped.toLowerCase()}-`)) return undefined;
  const version = stem.slice(unscoped.length + 1);
  return VERSION_RE.test(version) ? version : undefined;
}

// ---------------------------------------------------------------- verification

type Dist = { tarball?: unknown; integrity?: unknown; shasum?: unknown; attestations?: unknown };

interface PackageDoc {
  versions?: Record<string, { dist?: Dist }>;
  /** Publish times by version. Only the full document has it. */
  time?: Record<string, unknown>;
}

/**
 * Resolve the digest a tarball must have, from its package metadata: find the
 * version whose dist.tarball URL *path* equals the requested path and take its
 * dist.integrity (SRI). Uses the abbreviated metadata (which carries dist.*)
 * through the normal mutable cache; if no version matches, the metadata is
 * force-refreshed once (the version may be newer than the cached document).
 * The engine does the hashing while it spools the download.
 *
 * The matched version is returned with the digest: it is the authoritative
 * one, whatever the file name says.
 */
function tarballDigest(pkg: string, tarballPath: string): DigestResolver {
  const want = decodePath(tarballPath);
  return async (ctx) => {
    let last: ExpectedDigest = { ok: false, reason: "package metadata unavailable" };
    for (const forceRefresh of [false, true]) {
      const meta = await ctx.fetchMutable(
        `npm/meta/abbreviated/${pkg}`,
        { path: metadataPath(pkg), headers: { accept: ABBREVIATED } },
        { forceRefresh },
      );
      if (!meta) continue;
      // Found in this copy of the document before: it is not read again.
      const known = lookups.get(meta.copy)?.get(want);
      if (known) return known;
      const doc = await readDocument(meta);
      if (typeof doc === "string") {
        last = { ok: false, reason: doc };
        continue;
      }
      const found = findVersion(doc, want);
      if (!found) {
        last = { ok: false, reason: `no version in metadata has dist.tarball path ${tarballPath}` };
        continue;
      }
      const digest = expectedDigestOf(found.dist);
      const result: ExpectedDigest = digest.ok
        ? { ...digest, release: { version: found.version, provenance: announcesProvenance(found.dist) } }
        : digest;
      let made = lookups.get(meta.copy);
      if (!made) lookups.set(meta.copy, (made = new Map()));
      made.set(want, result);
      return result;
    }
    return last;
  };
}

/**
 * Lookups already made in a cached metadata document, by decoded tarball
 * path. With a deny rule for a version of a package, each of its tarballs is
 * looked up on every request, stored or not; without this, each request
 * would parse the whole document. Only a tarball that the document lists is
 * remembered, so a document holds no more entries than it has versions, and
 * they go when the document leaves the cache.
 */
const lookups = new WeakMap<object, Map<string, ExpectedDigest>>();

/**
 * Read and parse a package document; a string says why it cannot be read. The
 * decoded bytes are given back as soon as they are parsed.
 */
async function readDocument(meta: MutableDocument): Promise<PackageDoc | string> {
  try {
    const body = await meta.read();
    if (body === null) return "package metadata cannot be decoded";
    try {
      return JSON.parse(new TextDecoder().decode(body)) as PackageDoc;
    } catch {
      return "package metadata is not valid JSON";
    }
  } finally {
    meta.release();
  }
}

/**
 * Resolver for the publish time of a version: `time[<version>]` of the full
 * package document. The abbreviated document has no `time`, and the full one
 * is large, so the engine asks only when the tarball response itself did not
 * say when the file was stored. Like the digest, it is read through the
 * mutable cache and refreshed once if the cached document does not have it.
 */
function publishTime(pkg: string): ReleaseTimeResolver {
  return async (ctx, version) => {
    let last: ReleaseTime = { ok: false, reason: "package metadata unavailable" };
    for (const forceRefresh of [false, true]) {
      const meta = await ctx.fetchMutable(
        `npm/meta/full/${pkg}`,
        { path: metadataPath(pkg), headers: { accept: "application/json" } },
        { forceRefresh },
      );
      if (!meta) continue;
      const doc = await readDocument(meta);
      if (typeof doc === "string") {
        last = { ok: false, reason: doc };
        continue;
      }
      const publishedAt = ownValue(ownValue(doc, "time"), version);
      last = { ok: true, publishedAt };
      if (publishedAt !== undefined) break;
    }
    return last;
  };
}

/** Whether a version's `dist` says the registry holds a provenance attestation for it (`dist.attestations.provenance`). */
function announcesProvenance(dist: Dist): boolean {
  const provenance = ownValue(ownValue(dist, "attestations"), "provenance");
  return typeof provenance === "object" && provenance !== null;
}

/**
 * Resolver for the attestations of a version: the registry's
 * `/-/npm/v1/attestations/<name>@<version>` document, read through the mutable
 * cache under the key a client's request for it has. The document is parsed
 * and nothing more: what it claims is for the policy to verify.
 */
function attestations(pkg: string): AttestationResolver {
  return async (ctx, version) => {
    if (!VERSION_RE.test(version)) return { ok: false, reason: "the version cannot be asked for" };
    const meta = await ctx.fetchMutable(
      `npm/attestations/${pkg}@${version}`,
      { path: `/-/npm/v1/attestations/${pkg.replace("/", "%2f")}@${version}`, headers: { accept: "application/json" } },
    );
    if (!meta) return { ok: false, reason: "the attestations cannot be fetched" };
    try {
      const body = await meta.read();
      if (body === null) return { ok: false, reason: "the attestations cannot be decoded" };
      if (body.byteLength > MAX_ATTESTATION_BYTES) return { ok: false, reason: "the attestation document is too large" };
      try {
        return { ok: true, document: JSON.parse(new TextDecoder().decode(body)) as unknown };
      } catch {
        return { ok: false, reason: "the attestation document is not valid JSON" };
      }
    } finally {
      meta.release();
    }
  };
}

function decodePath(p: string): string {
  try {
    return decodeURIComponent(p);
  } catch {
    return p;
  }
}

/**
 * The version whose dist.tarball path is `tarballPath`. A key that is not a
 * version as the route table spells one is passed over: the version goes into
 * policy decisions, log lines and response bodies, and upstream metadata is
 * not trusted to keep it clean.
 */
function findVersion(doc: PackageDoc, want: string): { version: string; dist: Dist } | null {
  const versions = ownValue(doc, "versions");
  if (typeof versions !== "object" || versions === null || Array.isArray(versions)) return null;
  for (const [version, v] of Object.entries(versions as NonNullable<PackageDoc["versions"]>)) {
    const t = v?.dist?.tarball;
    if (typeof t !== "string" || !VERSION_RE.test(version) || version.length > MAX_VERSION_LENGTH) continue;
    let p: string;
    try {
      p = new URL(t).pathname;
    } catch {
      continue;
    }
    if (decodePath(p) === want) return { version, dist: v.dist! };
  }
  return null;
}

/** An own property of a JSON object, or undefined ("constructor" is a valid version string). */
function ownValue(o: unknown, key: string): unknown {
  return typeof o === "object" && o !== null && Object.hasOwn(o, key) ? (o as Record<string, unknown>)[key] : undefined;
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
