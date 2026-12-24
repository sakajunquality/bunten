/**
 * Configuration from environment variables. Every setting has a default, so
 * `bun run src/main.ts` works with no configuration (fs storage in ./data).
 */

import { readFileSync, statSync } from "node:fs";
import { isIP } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseRepo } from "./adapters/github.ts";
import { parseRule, type PolicyConfig, type PolicyMode, type Rule } from "./core/policy.ts";
import type { ProvenanceTrust } from "./core/provenance.ts";
import { MAX_TRUSTED_ROOT_BYTES, parseTrustedRoot } from "./sigstore/trust.ts";
import { assertSafeKey, MUTABLE_STORE_PREFIX } from "./storage/types.ts";

export interface AdapterConfig {
  enabled: boolean;
  /** Fixed upstream base URL. Requests can never choose a different host. */
  upstream: string;
  negativeTtlMs: number;
}

export interface Config {
  /** Things the operator should know about that do not stop startup. */
  warnings: string[];
  host: string;
  port: number;
  storage: {
    kind: "memory" | "fs" | "s3" | "gcs";
    fsRoot: string;
    s3: {
      bucket?: string;
      prefix: string;
      endpoint?: string;
      region?: string;
      virtualHostedStyle: boolean;
    };
    gcs: {
      bucket?: string;
      prefix: string;
      /** XML API base URL; only changed for emulators and tests. */
      endpoint?: string;
    };
  };
  /** How immutable hits are served: proxied through bunten, or 302 to a presigned URL. */
  serveMode: "stream" | "redirect";
  presignTtlSec: number;
  /** Freshness window for mutable responses in the in-memory LRU. */
  mutableTtlMs: number;
  /** Total byte budget of the in-memory mutable LRU. */
  mutableCacheBytes: number;
  /** Largest single mutable response kept in the LRU (larger ones are served, not cached). */
  mutableMaxEntryBytes: number;
  /** Largest mutable upstream body fetched at all (mutable bodies are held in memory). */
  mutableMaxFetchBytes: number;
  /** Concurrent mutable upstream fetches, and how many may wait for a slot. */
  maxConcurrentMutableFetches: number;
  mutableFetchQueue: number;
  /** Memory budget for all mutable bodies being fetched at one time. */
  mutableFetchBudgetBytes: number;
  /** Also keep mutable bodies in object storage, shared by every process that uses it. */
  mutableStore: boolean;
  /** Largest immutable upstream body accepted (streamed to the spool dir, not memory). */
  maxObjectBytes: number;
  /** Concurrent immutable fills (upstream downloads), and how many may wait for a slot. */
  maxConcurrentFills: number;
  fillQueue: number;
  /** Where immutable downloads are spooled. */
  spoolDir: string;
  /** Disk budget for all spool files that exist at one time. */
  spoolMaxBytes: number;
  upstreamTimeoutMs: number;
  npm: AdapterConfig;
  go: AdapterConfig;
  github: AdapterConfig & {
    /** Repositories ("owner/repo") whose release assets are served. */
    repos: string[];
    /** Hosts ("host" or "host:port") a release download may be redirected to. */
    redirectHosts: string[];
  };
  /** The deny list, the private names, the minimum release age and npm provenance. */
  policy: PolicyConfig;
}

type Env = Record<string, string | undefined>;

export function parseDuration(s: string): number {
  const m = /^(\d+(?:\.\d+)?)(ms|s|m|h|d)?$/.exec(s.trim());
  if (!m) throw new Error(`invalid duration: ${JSON.stringify(s)} (use e.g. 500ms, 30s, 5m, 1h, 7d)`);
  const n = Number(m[1]);
  const unit = m[2] ?? "ms";
  const mult = unit === "d" ? 86_400_000 : unit === "h" ? 3_600_000 : unit === "m" ? 60_000 : unit === "s" ? 1000 : 1;
  return Math.round(n * mult);
}

export function parseBytes(s: string): number {
  const m = /^(\d+(?:\.\d+)?)\s*(B|KB|KiB|MB|MiB|GB|GiB)?$/i.exec(s.trim());
  if (!m) throw new Error(`invalid size: ${JSON.stringify(s)} (use e.g. 1048576, 256MiB, 1GiB)`);
  const n = Number(m[1]);
  const unit = (m[2] ?? "B").toLowerCase();
  const mult: Record<string, number> = {
    b: 1,
    kb: 1e3,
    kib: 1024,
    mb: 1e6,
    mib: 1024 ** 2,
    gb: 1e9,
    gib: 1024 ** 3,
  };
  return Math.round(n * (mult[unit] ?? 1));
}

function positiveInt(name: string, s: string, min: number): number {
  const n = Number(s);
  if (!Number.isInteger(n) || n < min) throw new Error(`${name} must be an integer >= ${min} (got ${s})`);
  return n;
}

function upstreamUrl(s: string): string {
  const u = new URL(s);
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(`upstream must be http(s): ${s}`);
  return s.replace(/\/+$/, "");
}

function list(s: string): string[] {
  return s
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
}

function githubRepos(s: string): string[] {
  const seen = new Map<string, string>();
  for (const entry of list(s)) {
    if (parseRepo(entry) === null) {
      throw new Error(`BUNTEN_GITHUB_REPOS: ${JSON.stringify(entry)} is not owner/repo (wildcards are not supported)`);
    }
    if (!seen.has(entry.toLowerCase())) seen.set(entry.toLowerCase(), entry);
  }
  return [...seen.values()];
}

/**
 * Parse redirect hosts into the form `URL.host` has for an https URL, which is
 * what a redirect target is compared with: lowercase, IPv6 compressed, and
 * without the port when it is 443.
 */
function redirectHosts(s: string): string[] {
  const hosts = new Set<string>();
  for (const entry of list(s)) {
    let host = "";
    if (/^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:\d+)?$/.test(entry)) {
      try {
        host = new URL(`https://${entry}`).host;
      } catch {
        // Reported below.
      }
    }
    if (host === "") {
      throw new Error(`BUNTEN_GITHUB_REDIRECT_HOSTS: ${JSON.stringify(entry)} is not a host or host:port`);
    }
    hosts.add(host);
  }
  return [...hosts];
}

const ADAPTER_NAMES = ["npm", "go", "github"];

/** Parse a comma-separated list of policy rules. An invalid rule is an error, never skipped. */
function rules(name: string, s: string, check?: (rule: Rule) => string | null): Rule[] {
  return list(s).map((entry) => {
    let rule: Rule;
    try {
      rule = parseRule(entry);
    } catch (e) {
      throw new Error(`${name}: ${e instanceof Error ? e.message : String(e)}`);
    }
    const problem = check?.(rule) ?? null;
    if (problem !== null) throw new Error(`${name}: ${JSON.stringify(entry)}: ${problem}`);
    return rule;
  });
}

function policyMode(name: string, s: string): PolicyMode {
  if (s !== "enforce" && s !== "audit") throw new Error(`${name} must be enforce or audit (got ${s})`);
  return s;
}

const MAX_DENY_REFRESH_MS = 86_400_000;
/** Each reload is a read of the object from storage: a shorter interval would hammer the backend. */
const MIN_DENY_REFRESH_MS = 1000;

/**
 * The minimum release age. A number without a unit is refused unless it is 0:
 * it would be read as milliseconds, and "7" meant as seven days would turn the
 * check off in all but name.
 */
function minReleaseAge(s: string): number {
  const ms = parseDuration(s);
  if (ms !== 0 && /^[\d.]+$/.test(s.trim())) {
    throw new Error(`BUNTEN_MIN_RELEASE_AGE needs a unit, for example 7d (got ${s}, which would mean milliseconds)`);
  }
  return ms;
}

/** The CI systems whose identities the npm registry accepts provenance from. */
const DEFAULT_PROVENANCE_ISSUERS = "https://token.actions.githubusercontent.com,https://gitlab.com";

/**
 * The npm provenance check: off, or on with the trust anchors it verifies
 * against. They are read from the file the operator names; bunten has no copy
 * of its own and fetches none, so a file that is missing or invalid stops
 * startup like any other configuration error.
 */
function provenance(env: Env, get: (k: string, d: string) => string): ProvenanceTrust | undefined {
  const mode = get("BUNTEN_NPM_PROVENANCE", "off");
  if (mode !== "off" && mode !== "verify") throw new Error(`BUNTEN_NPM_PROVENANCE must be off or verify (got ${mode})`);
  const path = env.BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT;
  if (mode === "off") {
    // A list of packages that must have provenance, with the check off, would look like protection and be none.
    if (env.BUNTEN_NPM_PROVENANCE_REQUIRE) throw new Error("BUNTEN_NPM_PROVENANCE_REQUIRE needs BUNTEN_NPM_PROVENANCE=verify");
    return undefined;
  }
  if (!path) {
    throw new Error("BUNTEN_NPM_PROVENANCE=verify needs BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT: the path of a Sigstore trusted_root.json");
  }
  const issuers = list(get("BUNTEN_NPM_PROVENANCE_ISSUERS", DEFAULT_PROVENANCE_ISSUERS));
  for (const issuer of issuers) {
    let ok = false;
    try {
      ok = new URL(issuer).protocol === "https:";
    } catch {
      // Reported below.
    }
    if (!ok) throw new Error(`BUNTEN_NPM_PROVENANCE_ISSUERS: ${JSON.stringify(issuer)} is not an https URL`);
  }
  if (issuers.length === 0) throw new Error("BUNTEN_NPM_PROVENANCE_ISSUERS must name at least one OIDC issuer");
  try {
    if (statSync(path).size > MAX_TRUSTED_ROOT_BYTES) throw new Error(`the file is larger than ${MAX_TRUSTED_ROOT_BYTES} bytes`);
    return { root: parseTrustedRoot(readFileSync(path, "utf8")), issuers };
  } catch (e) {
    throw new Error(`BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT (${path}): ${e instanceof Error ? e.message : String(e)}`);
  }
}

/**
 * Check the storage key of the deny object. Its first segment must not be an
 * adapter's name, nor the prefix of shared mutable bodies: every key bunten
 * writes for a client request starts with one of them, so no request can make
 * bunten write the object the policy is read from.
 */
function denyObjectKey(key: string): string {
  try {
    assertSafeKey(key);
  } catch {
    throw new Error(`BUNTEN_DENY_OBJECT: ${JSON.stringify(key)} is not a safe storage key (use e.g. policy/deny.txt)`);
  }
  const first = key.split("/")[0]!;
  if (ADAPTER_NAMES.includes(first.toLowerCase()) || first.toLowerCase() === MUTABLE_STORE_PREFIX) {
    throw new Error(`BUNTEN_DENY_OBJECT: the key must not be under ${first}/, where cached objects are written (use e.g. policy/deny.txt)`);
  }
  return key;
}

/**
 * Whether mutable bodies are also kept in object storage. `auto` turns it on
 * for the backends that several processes share (`s3`, `gcs`). With `fs` or
 * `memory` a second process would not see the copies, and every first request
 * for a document would cost an extra HEAD upstream for nothing.
 */
function mutableStore(value: string, storageKind: string): boolean {
  switch (value) {
    case "auto":
      return storageKind === "s3" || storageKind === "gcs";
    case "on":
      return true;
    case "off":
      return false;
    default:
      throw new Error(`BUNTEN_MUTABLE_STORE must be auto, on or off (got ${value})`);
  }
}

const DEFAULT_PORT = 8080;

/**
 * The listen port. Kubernetes gives every pod a `<SERVICE>_PORT=tcp://<ip>:<port>`
 * variable for each Service in its namespace, so a Service named "bunten" sets
 * BUNTEN_PORT to a URL. That is not a setting: a port set in the pod spec
 * replaces it. It is ignored with a warning instead of stopping every pod.
 */
function listenPort(env: Env, warnings: string[]): number {
  const raw = env.BUNTEN_PORT;
  // Spaces around the value and leading zeros have always been accepted.
  const v = raw?.trim();
  if (v === undefined || v === "") return DEFAULT_PORT;
  if (isServiceLink(v, env)) {
    warnings.push(
      `BUNTEN_PORT is the address Kubernetes sets for a Service named "bunten", not a port. ` +
        `Ignored, listening on ${DEFAULT_PORT}. Set enableServiceLinks: false in the pod spec to stop this warning.`,
    );
    return DEFAULT_PORT;
  }
  if (!/^\d+$/.test(v) || Number(v) > 65535) {
    throw new Error(`BUNTEN_PORT must be a port number (0-65535), got ${JSON.stringify(raw)}`);
  }
  return Number(v);
}

/**
 * Whether `v` is what Kubernetes puts into BUNTEN_PORT in every pod of a
 * namespace that has a Service named "bunten": `<protocol>://<host>:<port>`,
 * built from the cluster IP and the port it also puts into
 * BUNTEN_SERVICE_HOST and BUNTEN_SERVICE_PORT. Only that exact text is
 * recognized: any other URL in BUNTEN_PORT is somebody's mistake and must stop
 * startup, not be skipped.
 */
function isServiceLink(v: string, env: Env): boolean {
  const host = env.BUNTEN_SERVICE_HOST;
  const port = env.BUNTEN_SERVICE_PORT;
  if (!host || !port) return false;
  if (!/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535) return false;
  // The host is an IP address. An IPv6 address, and only that, is in brackets in the URL.
  const family = isIP(host);
  if (family === 0) return false;
  const address = family === 6 ? `[${host}]:${port}` : `${host}:${port}`;
  return ["tcp", "udp", "sctp"].some((protocol) => v === `${protocol}://${address}`);
}

export function loadConfig(env: Env = process.env): Config {
  const get = (k: string, d: string) => {
    const v = env[k];
    return v === undefined || v === "" ? d : v;
  };
  const opt = (k: string) => (env[k] ? env[k] : undefined);
  const warnings: string[] = [];
  const adapters = new Set(list(get("BUNTEN_ADAPTERS", "npm,go")));
  for (const name of adapters) {
    if (!ADAPTER_NAMES.includes(name)) {
      throw new Error(`BUNTEN_ADAPTERS: unknown adapter ${JSON.stringify(name)} (use ${ADAPTER_NAMES.join(", ")})`);
    }
  }
  const repos = githubRepos(get("BUNTEN_GITHUB_REPOS", ""));
  if (adapters.has("github") && repos.length === 0) {
    throw new Error("BUNTEN_GITHUB_REPOS must list at least one owner/repo when the github adapter is enabled");
  }

  const storageKind = get("BUNTEN_STORAGE", "fs");
  if (storageKind !== "memory" && storageKind !== "fs" && storageKind !== "s3" && storageKind !== "gcs") {
    throw new Error(`BUNTEN_STORAGE must be memory, fs, s3 or gcs (got ${storageKind})`);
  }
  const serveMode = get("BUNTEN_SERVE_MODE", "stream");
  if (serveMode !== "stream" && serveMode !== "redirect") {
    throw new Error(`BUNTEN_SERVE_MODE must be stream or redirect (got ${serveMode})`);
  }

  // A budget must hold one body of the largest accepted size, or no such body
  // could ever be fetched. The default grows with that size; an explicit value
  // that is too small is an error.
  const budget = (name: string, floor: string, least: number, leastName: string) => {
    const v = opt(name);
    if (v === undefined) return Math.max(parseBytes(floor), least);
    const n = parseBytes(v);
    if (n < least) throw new Error(`${name} must be at least ${leastName} (${least} bytes), got ${v}`);
    return n;
  };
  const denyObject = opt("BUNTEN_DENY_OBJECT");
  const denyRefreshMs = parseDuration(get("BUNTEN_DENY_REFRESH", "1m"));
  // The upper bound keeps the value far below what a timer can hold.
  if (denyRefreshMs < MIN_DENY_REFRESH_MS || denyRefreshMs > MAX_DENY_REFRESH_MS) {
    throw new Error(`BUNTEN_DENY_REFRESH must be at least 1s and at most 1d (got ${get("BUNTEN_DENY_REFRESH", "1m")})`);
  }
  const policy: PolicyConfig = {
    deny: rules("BUNTEN_DENY", get("BUNTEN_DENY", "")),
    denyObject: denyObject === undefined ? undefined : denyObjectKey(denyObject),
    denyRefreshMs,
    denyMode: policyMode("BUNTEN_DENY_MODE", get("BUNTEN_DENY_MODE", "enforce")),
    minReleaseAgeMs: minReleaseAge(get("BUNTEN_MIN_RELEASE_AGE", "0")),
    minReleaseAgeExclude: rules("BUNTEN_MIN_RELEASE_AGE_EXCLUDE", get("BUNTEN_MIN_RELEASE_AGE_EXCLUDE", ""), (r) =>
      r.ecosystem === "npm" ? null : "only npm rules are allowed here; the minimum release age covers npm only",
    ),
    minReleaseAgeMode: policyMode("BUNTEN_MIN_RELEASE_AGE_MODE", get("BUNTEN_MIN_RELEASE_AGE_MODE", "enforce")),
    private: rules("BUNTEN_PRIVATE", get("BUNTEN_PRIVATE", ""), (r) =>
      r.kind === "version" ? "a private rule names a package or a prefix, without a version" : null,
    ),
    provenance: provenance(env, get),
    provenanceRequire: rules("BUNTEN_NPM_PROVENANCE_REQUIRE", get("BUNTEN_NPM_PROVENANCE_REQUIRE", ""), (r) =>
      r.ecosystem !== "npm"
        ? "only npm rules are allowed here; provenance is verified for npm only"
        : r.kind === "version"
          ? "a rule here names a package or a scope, without a version"
          : null,
    ),
    provenanceMode: policyMode("BUNTEN_NPM_PROVENANCE_MODE", get("BUNTEN_NPM_PROVENANCE_MODE", "enforce")),
  };

  const maxObjectBytes = parseBytes(get("BUNTEN_MAX_OBJECT_BYTES", "512MiB"));
  const mutableMaxFetchBytes = parseBytes(get("BUNTEN_MUTABLE_MAX_FETCH_BYTES", "128MiB"));

  return {
    warnings,
    host: get("BUNTEN_HOST", "0.0.0.0"),
    port: listenPort(env, warnings),
    storage: {
      kind: storageKind,
      fsRoot: get("BUNTEN_FS_ROOT", "./data"),
      s3: {
        bucket: opt("BUNTEN_S3_BUCKET"),
        prefix: get("BUNTEN_S3_PREFIX", ""),
        endpoint: opt("BUNTEN_S3_ENDPOINT"),
        region: opt("BUNTEN_S3_REGION"),
        virtualHostedStyle: get("BUNTEN_S3_VIRTUAL_HOSTED_STYLE", "false") === "true",
      },
      gcs: {
        bucket: opt("BUNTEN_GCS_BUCKET"),
        prefix: get("BUNTEN_GCS_PREFIX", ""),
        endpoint: env.BUNTEN_GCS_ENDPOINT ? upstreamUrl(env.BUNTEN_GCS_ENDPOINT) : undefined,
      },
    },
    serveMode,
    presignTtlSec: Math.round(parseDuration(get("BUNTEN_PRESIGN_TTL", "15m")) / 1000),
    mutableTtlMs: parseDuration(get("BUNTEN_MUTABLE_TTL", "5m")),
    mutableCacheBytes: parseBytes(get("BUNTEN_MUTABLE_CACHE_BYTES", "256MiB")),
    mutableMaxEntryBytes: parseBytes(get("BUNTEN_MUTABLE_MAX_ENTRY_BYTES", "32MiB")),
    mutableMaxFetchBytes,
    // Twice: a body without a usable Content-Length is held as chunks and as the joined copy.
    mutableFetchBudgetBytes: budget("BUNTEN_MUTABLE_FETCH_BUDGET_BYTES", "512MiB", 2 * mutableMaxFetchBytes, "twice BUNTEN_MUTABLE_MAX_FETCH_BYTES"),
    mutableStore: mutableStore(get("BUNTEN_MUTABLE_STORE", "auto"), storageKind),
    maxConcurrentMutableFetches: positiveInt("BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES", get("BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES", "16"), 1),
    mutableFetchQueue: positiveInt("BUNTEN_MUTABLE_FETCH_QUEUE", get("BUNTEN_MUTABLE_FETCH_QUEUE", "1024"), 0),
    maxObjectBytes,
    maxConcurrentFills: positiveInt("BUNTEN_MAX_CONCURRENT_FILLS", get("BUNTEN_MAX_CONCURRENT_FILLS", "16"), 1),
    fillQueue: positiveInt("BUNTEN_FILL_QUEUE", get("BUNTEN_FILL_QUEUE", "256"), 0),
    spoolDir: get("BUNTEN_SPOOL_DIR", join(tmpdir(), "bunten-spool")),
    spoolMaxBytes: budget("BUNTEN_SPOOL_MAX_BYTES", "2GiB", maxObjectBytes, "BUNTEN_MAX_OBJECT_BYTES"),
    upstreamTimeoutMs: parseDuration(get("BUNTEN_UPSTREAM_TIMEOUT", "60s")),
    npm: {
      enabled: adapters.has("npm"),
      upstream: upstreamUrl(get("BUNTEN_NPM_UPSTREAM", "https://registry.npmjs.org")),
      negativeTtlMs: parseDuration(get("BUNTEN_NPM_NEGATIVE_TTL", "0")),
    },
    go: {
      enabled: adapters.has("go"),
      upstream: upstreamUrl(get("BUNTEN_GO_UPSTREAM", "https://proxy.golang.org")),
      negativeTtlMs: parseDuration(get("BUNTEN_GO_NEGATIVE_TTL", "1m")),
    },
    github: {
      enabled: adapters.has("github"),
      upstream: upstreamUrl(get("BUNTEN_GITHUB_UPSTREAM", "https://github.com")),
      negativeTtlMs: parseDuration(get("BUNTEN_GITHUB_NEGATIVE_TTL", "1m")),
      repos,
      redirectHosts: redirectHosts(get("BUNTEN_GITHUB_REDIRECT_HOSTS", "release-assets.githubusercontent.com")),
    },
    policy,
  };
}
