/**
 * Go module proxy adapter (GOPROXY protocol).
 *
 * Route table (path after "/go"; module paths keep their "!x" case escapes):
 *   /<module>/@v/<version>.info|.mod|.zip -> immutable if <version> is canonical
 *                                            semver (incl. pseudo-versions and
 *                                            +incompatible), else mutable
 *   /<module>/@v/list, /<module>/@latest   -> mutable
 *   /sumdb/...                             -> 404 (go then talks to sum.golang.org directly)
 *   everything else                        -> deny
 *
 * No ingest verification: the go command verifies modules via go.sum / sumdb.
 *
 * The subject of a route (see `Subject`) is the module path and, for a version
 * file, the version, both with the case escapes undone.
 */

import { safeSegments } from "../core/path.ts";
import type { Adapter, Route, RuleGrammar } from "../core/types.ts";

/** Module path element: lowercase (uppercase is "!"-escaped by the go command), digits, -._~ */
const MODULE_ELEM_RE = /^[a-z0-9._~!-]+$/;
const VERSION_FILE_RE = /^([a-z0-9._+~!-]+)\.(info|mod|zip)$/;
/** Canonical semver as the go command produces it (pseudo-versions are a subset). */
const CANONICAL_SEMVER_RE =
  /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+incompatible)?$/;

/** A module path element as policy rules write it: unescaped. */
const RULE_ELEM_RE = /^[A-Za-z0-9._~-]+$/;

const modulePath = (s: string) => s.split("/").every((e) => RULE_ELEM_RE.test(e) && e !== "." && e !== "..");

/** Policy rules name Go modules and versions in their unescaped form ("github.com/Azure/x", not "!azure"). */
export const goRules: RuleGrammar = {
  name: modulePath,
  prefix: modulePath,
  // A canonical version only. "1.2.3", "v1.2" or a branch name can be asked
  // for, but the go command downloads under the canonical version it resolves
  // them to: such a rule would stop nothing.
  version: (s) => CANONICAL_SEMVER_RE.test(s),
};

const CONTENT_TYPES: Record<string, string> = {
  info: "application/json",
  mod: "text/plain; charset=utf-8",
  zip: "application/zip",
};

export function createGoAdapter(opts: { upstream: string; negativeTtlMs: number }): Adapter {
  return {
    name: "go",
    upstream: opts.upstream,
    negativeTtlMs: opts.negativeTtlMs,
    classify: (path) => classifyGo(path),
  };
}

function deny(reason: string): Route {
  return { class: "deny", status: 404, reason };
}

/** Undo the go command's case escaping ("!a" -> "A"). Returns null if malformed. */
export function unescapeGo(s: string): string | null {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "!") {
      const n = s[i + 1];
      if (!n || !/[a-z]/.test(n)) return null;
      out += n.toUpperCase();
      i++;
    } else if (/[A-Z]/.test(c)) {
      return null; // uppercase must be escaped
    } else {
      out += c;
    }
  }
  return out;
}

export function isCanonicalVersion(escaped: string): boolean {
  const v = unescapeGo(escaped);
  return v !== null && CANONICAL_SEMVER_RE.test(v);
}

export function classifyGo(path: string): Route {
  const seg = safeSegments(path);
  if (!seg) return deny("invalid path");
  if (seg[0] === "sumdb") return deny("sumdb is not proxied; the go command will contact the checksum database directly");

  const last = seg[seg.length - 1]!;
  let moduleSegs: string[];
  /** `mod` is the module path as the URL has it (escaped), `name` the same path unescaped. */
  let route: (mod: string, name: string) => Route;

  if (last === "@latest" && seg.length >= 2) {
    moduleSegs = seg.slice(0, -1);
    route = (mod, name) => ({ class: "mutable", key: `go/${mod}/@latest`, upstream: { path: `/${mod}/@latest` }, subject: { name } });
  } else if (seg.length >= 3 && seg[seg.length - 2] === "@v") {
    moduleSegs = seg.slice(0, -2);
    if (last === "list") {
      route = (mod, name) => ({ class: "mutable", key: `go/${mod}/@v/list`, upstream: { path: `/${mod}/@v/list` }, subject: { name } });
    } else {
      const m = VERSION_FILE_RE.exec(last);
      const version = m ? unescapeGo(m[1]!) : null;
      if (!m || version === null) return deny("invalid version file");
      const ext = m[2]!;
      route = (mod, name) => {
        const p = `/${mod}/@v/${last}`;
        const subject = { name, version };
        return CANONICAL_SEMVER_RE.test(version)
          ? { class: "immutable", key: `go${p}`, upstream: { path: p }, contentType: CONTENT_TYPES[ext]!, subject }
          : { class: "mutable", key: `go${p}`, upstream: { path: p }, subject };
      };
    }
  } else {
    return deny("unsupported go proxy path");
  }

  const names = moduleSegs.map((s) => (MODULE_ELEM_RE.test(s) ? unescapeGo(s) : null));
  if (names.length === 0 || names.includes(null)) return deny("invalid module path");
  return route(moduleSegs.join("/"), names.join("/"));
}
