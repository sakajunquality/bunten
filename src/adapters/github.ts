/**
 * GitHub Releases adapter: release assets of allowlisted public repositories.
 *
 * Route table (path after "/github"; the same path as on github.com):
 *   /<owner>/<repo>/releases/download/<tag>/<asset> -> immutable, if <owner>/<repo>
 *                                                      is in the allowlist
 *   everything else                                  -> deny
 *
 * The adapter is off by default and serves only the repositories listed in
 * configuration: without the allowlist any client could make bunten fetch and
 * store assets of every public repository.
 *
 * No ingest verification: a release download carries no digest. An asset can be
 * replaced upstream under the same name; bunten keeps the copy it stored first.
 * Clients that need integrity must verify the download themselves.
 *
 * Not routed: `/releases/latest/download/...` (moves with each release), source
 * archives (generated on demand), tags that need percent-encoding in the URL
 * (for example tags that contain "/"), and tag or asset names over 100 characters.
 */

import { safeSegments } from "../core/path.ts";
import type { Adapter, Route, RuleGrammar } from "../core/types.ts";

/** GitHub user or organization name. */
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const REPO_RE = /^[A-Za-z0-9._-]{1,100}$/;
/**
 * Tag and asset names are capped at 100 characters. The fs backend escapes each
 * uppercase letter to two characters and appends a temp suffix of up to 49
 * characters while writing, and a file name may be at most 255 bytes.
 */
const TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$/;
const ASSET_RE = /^[A-Za-z0-9._+~@-]{1,100}$/;

/**
 * Parse one allowlist entry ("owner/repo"). Returns the entry as written, or
 * null if it is not a valid repository name.
 */
export function parseRepo(entry: string): string | null {
  const parts = entry.split("/");
  if (parts.length !== 2) return null;
  const [owner, repo] = parts as [string, string];
  if (!OWNER_RE.test(owner) || !REPO_RE.test(repo) || repo === "." || repo === "..") return null;
  return entry;
}

/**
 * Policy rules name a repository as "owner/repo" and a release by its tag. The
 * policy compares the name in lowercase, as the route's subject has it.
 */
export const githubRules: RuleGrammar = {
  name: (s) => parseRepo(s) !== null,
  prefix: (s) => OWNER_RE.test(s),
  version: (s) => TAG_RE.test(s),
};

export function createGithubAdapter(opts: {
  upstream: string;
  negativeTtlMs: number;
  /** Allowlisted repositories as "owner/repo". */
  repos: readonly string[];
  /** Hosts a download may be redirected to. */
  redirectHosts: readonly string[];
}): Adapter {
  const repos = repoIndex(opts.repos);
  return {
    name: "github",
    upstream: opts.upstream,
    negativeTtlMs: opts.negativeTtlMs,
    redirectHosts: opts.redirectHosts,
    classify: (path) => classifyGithub(path, repos),
  };
}

/**
 * Index the allowlist by lowercase name. GitHub treats owner and repository
 * names case-insensitively; the value is the spelling from configuration, which
 * is the one sent upstream.
 */
export function repoIndex(repos: readonly string[]): Map<string, string> {
  const index = new Map<string, string>();
  for (const r of repos) index.set(r.toLowerCase(), r);
  return index;
}

function deny(reason: string): Route {
  return { class: "deny", status: 404, reason };
}

export function classifyGithub(path: string, repos: ReadonlyMap<string, string>): Route {
  const seg = safeSegments(path);
  if (!seg) return deny("invalid path");
  if (seg.length !== 6 || seg[2] !== "releases" || seg[3] !== "download") {
    return deny("unsupported github path; only /<owner>/<repo>/releases/download/<tag>/<asset> is served");
  }
  const [owner, repo, , , tag, asset] = seg as [string, string, string, string, string, string];
  if (!OWNER_RE.test(owner) || !REPO_RE.test(repo)) return deny("invalid repository");
  if (!TAG_RE.test(tag)) return deny("invalid or unsupported tag");
  if (!ASSET_RE.test(asset)) return deny("invalid asset name");

  // The key uses the lowercase name, so two spellings of one repository share
  // an object. The upstream path uses the spelling from configuration.
  const name = `${owner}/${repo}`.toLowerCase();
  const configured = repos.get(name);
  if (!configured) return deny("repository is not in the allowlist");

  return {
    class: "immutable",
    key: `github/${name}/${tag}/${asset}`,
    upstream: { path: `/${configured}/releases/download/${tag}/${asset}` },
    contentType: "application/octet-stream",
    // The lowercase name, as in the key: every spelling of a repository is one subject.
    subject: { name, version: tag },
  };
}
