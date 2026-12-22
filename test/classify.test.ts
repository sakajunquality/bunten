import { describe, expect, test } from "bun:test";
import { classifyGo, isCanonicalVersion } from "../src/adapters/go.ts";
import { classifyNpm } from "../src/adapters/npm.ts";
import { safeSegments } from "../src/core/path.ts";

const H = (accept?: string) => new Headers(accept ? { accept } : {});
const ABBREV = "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*";

describe("npm classification", () => {
  test.each([
    ["/is-odd/-/is-odd-3.0.1.tgz", "immutable", "npm/tarballs/is-odd/is-odd-3.0.1.tgz", "/is-odd/-/is-odd-3.0.1.tgz"],
    ["/@types/node/-/node-20.1.0.tgz", "immutable", "npm/tarballs/@types/node/node-20.1.0.tgz", "/@types/node/-/node-20.1.0.tgz"],
    // The Bun runtime that `bun build --compile` fetches for another platform.
    [
      "/@oven/bun-linux-x64/-/bun-linux-x64-1.5.0.tgz",
      "immutable",
      "npm/tarballs/@oven/bun-linux-x64/bun-linux-x64-1.5.0.tgz",
      "/@oven/bun-linux-x64/-/bun-linux-x64-1.5.0.tgz",
    ],
    ["/is-odd", "mutable", "npm/meta/full/is-odd", "/is-odd"],
    ["/@types/node", "mutable", "npm/meta/full/@types/node", "/@types%2fnode"],
    ["/@types%2fnode", "mutable", "npm/meta/full/@types/node", "/@types%2fnode"],
    ["/@types%2Fnode", "mutable", "npm/meta/full/@types/node", "/@types%2fnode"],
    ["/is-odd/3.0.1", "mutable", "npm/version/is-odd/3.0.1", "/is-odd/3.0.1"],
    ["/is-odd/latest", "mutable", "npm/version/is-odd/latest", "/is-odd/latest"],
    ["/@types/node/latest", "mutable", "npm/version/@types/node/latest", "/@types/node/latest"],
    ["/-/npm/v1/keys", "mutable", "npm/keys", "/-/npm/v1/keys"],
    ["/-/npm/v1/attestations/is-odd@3.0.1", "mutable", "npm/attestations/is-odd@3.0.1", "/-/npm/v1/attestations/is-odd@3.0.1"],
    [
      "/-/npm/v1/attestations/@sigstore%2fcore@1.0.0",
      "mutable",
      "npm/attestations/@sigstore/core@1.0.0",
      "/-/npm/v1/attestations/@sigstore%2fcore@1.0.0",
    ],
    [
      "/-/npm/v1/attestations/%40sigstore%2Fcore@1.0.0",
      "mutable",
      "npm/attestations/@sigstore/core@1.0.0",
      "/-/npm/v1/attestations/@sigstore%2fcore@1.0.0",
    ],
  ])("%s -> %s", (path, cls, key, upstreamPath) => {
    const r = classifyNpm(path, H());
    expect(r.class).toBe(cls as "immutable" | "mutable");
    if (r.class === "immutable" || r.class === "mutable") {
      expect(r.key).toBe(key);
      expect(r.upstream.path).toBe(upstreamPath);
    }
  });

  test("tarballs carry a digest resolver; go routes do not", () => {
    const r = classifyNpm("/is-odd/-/is-odd-3.0.1.tgz", H());
    expect(r.class === "immutable" && typeof r.expectedDigest).toBe("function");
    const g = classifyGo("/golang.org/x/text/@v/v0.14.0.zip");
    expect(g.class === "immutable" && g.expectedDigest).toBeUndefined();
  });

  test("metadata variant is normalized to exactly two keys", () => {
    const keys = new Set<string>();
    for (const accept of [ABBREV, "application/vnd.npm.install-v1+json", "APPLICATION/VND.NPM.INSTALL-V1+JSON", undefined, "application/json", "*/*", "text/html, garbage"]) {
      const r = classifyNpm("/is-odd", H(accept));
      if (r.class !== "mutable") throw new Error("expected mutable");
      keys.add(r.key);
      expect(r.upstream.headers?.accept).toBe(
        r.key.includes("/abbreviated/") ? "application/vnd.npm.install-v1+json" : "application/json",
      );
    }
    expect([...keys].sort()).toEqual(["npm/meta/abbreviated/is-odd", "npm/meta/full/is-odd"]);
  });

  // The Accept headers Bun 1.5.0 sends for package metadata: the first when it
  // resolves a dependency, the second for some optional platform packages and
  // when `minimumReleaseAge` is set, the third for `bun info`.
  test.each([
    ["application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*", "npm/meta/abbreviated/@esbuild/linux-x64"],
    ["application/json, */*", "npm/meta/full/@esbuild/linux-x64"],
    ["application/json", "npm/meta/full/@esbuild/linux-x64"],
  ])("Bun metadata request with Accept %p -> %s", (accept, key) => {
    const r = classifyNpm("/@esbuild%2flinux-x64", H(accept));
    expect(r.class === "mutable" && r.key).toBe(key);
  });

  test.each([
    "/",
    "/-/v1/search",
    "/-/user/org.couchdb.user:alice",
    "/-/npm/v1/security/audits/quick",
    "/-/npm/v1/security/advisories/bulk",
    "/-/whoami",
    "/-/package/is-odd/dist-tags",
    "/-/npm/v1/tokens",
    "/is-odd/-/is-odd-3.0.1.tar.gz",
    "/is-odd/-/../../etc/passwd.tgz",
    "/is-odd/../secret",
    "/is-odd/%2e%2e/secret",
    "/%2e%2e/%2e%2e/etc/passwd",
    "/is-odd%2fother",
    "/is-odd%2F-%2Fis-odd-1.0.0.tgz",
    "/@scope%2f..%2fx",
    "/@scope%2fname%2f-%2fname-1.0.0.tgz",
    "/@scope",
    "/is-odd//3.0.1",
    "/is-odd/",
    "/is-odd/3.0.1/extra",
    "/is-odd\\..\\x",
    "/.hidden",
    "/_private",
    "/is-odd/-/.tgz",
    "/is-odd/%00",
    "/is odd",
  ])("deny %s", (path) => {
    expect(classifyNpm(path, H()).class).toBe("deny");
  });
});

describe("go classification", () => {
  test.each([
    ["/golang.org/x/text/@v/v0.14.0.zip", "immutable"],
    ["/golang.org/x/text/@v/v0.14.0.mod", "immutable"],
    ["/golang.org/x/text/@v/v0.14.0.info", "immutable"],
    ["/github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.mod", "immutable"],
    ["/github.com/pkg/errors/@v/v0.0.0-20191109021931-daa7c04131f5.zip", "immutable"],
    ["/github.com/pkg/errors/@v/v1.0.0-rc.1.info", "immutable"],
    ["/github.com/pkg/errors/@v/v1.0.0-!r!c1.info", "immutable"],
    ["/github.com/pkg/errors/@v/master.info", "mutable"],
    ["/github.com/pkg/errors/@v/daa7c04131f5.info", "mutable"],
    ["/github.com/pkg/errors/@v/v1.2.info", "mutable"],
    ["/github.com/pkg/errors/@v/v01.2.3.info", "mutable"],
    ["/github.com/pkg/errors/@v/list", "mutable"],
    ["/github.com/pkg/errors/@latest", "mutable"],
  ])("%s -> %s", (path, cls) => {
    const r = classifyGo(path);
    expect(r.class).toBe(cls as "immutable" | "mutable");
    if (r.class === "immutable" || r.class === "mutable") {
      expect(r.key).toBe(`go${path}`);
      expect(r.upstream.path).toBe(path);
    }
  });

  test("content types for immutable files", () => {
    const ct = (p: string) => {
      const r = classifyGo(p);
      return r.class === "immutable" ? r.contentType : null;
    };
    expect(ct("/m.io/x/@v/v1.0.0.zip")).toBe("application/zip");
    expect(ct("/m.io/x/@v/v1.0.0.info")).toBe("application/json");
    expect(ct("/m.io/x/@v/v1.0.0.mod")).toBe("text/plain; charset=utf-8");
  });

  test.each([
    "/sumdb/sum.golang.org/supported",
    "/sumdb/sum.golang.org/lookup/golang.org/x/text@v0.14.0",
    "/",
    "/golang.org/x/text",
    "/golang.org/x/text/@v",
    "/golang.org/x/text/@v/",
    "/golang.org/x/text/@v/v1.0.0.tar",
    "/golang.org/x/text/@v/v1.0.0",
    "/@v/list",
    "/@latest",
    "/GitHub.com/pkg/errors/@v/list",
    "/github.com/pkg/errors/@v/V1.0.0.zip",
    "/github.com/pkg/errors/@v/v1.0.0-!1.zip",
    "/github.com/pkg/errors/@v/../../../etc/passwd",
    "/github.com/../../@v/list",
    "/github.com/pkg%2ferrors/@v/list",
    "/github.com/pkg/errors/@v/%2e%2e.zip",
    "/github.com//errors/@v/list",
    "/github.com/pkg/errors/@v/list/extra",
    "/github.com/pkg/errors@v1/@v/list",
  ])("deny %s", (path) => {
    expect(classifyGo(path).class).toBe("deny");
  });

  test("canonical version detection", () => {
    expect(isCanonicalVersion("v1.2.3")).toBe(true);
    expect(isCanonicalVersion("v0.0.0-20191109021931-daa7c04131f5")).toBe(true);
    expect(isCanonicalVersion("v2.0.0+incompatible")).toBe(true);
    expect(isCanonicalVersion("v1.2.3+build")).toBe(false);
    expect(isCanonicalVersion("v1.2")).toBe(false);
    expect(isCanonicalVersion("latest")).toBe(false);
  });
});

describe("safeSegments", () => {
  test.each(["/a/../b", "/a/./b", "/a//b", "/a/", "a/b", "/a%2fb", "/a\\b", "/a\u0000b", "/a b", "/ä"])("rejects %j", (p) => {
    expect(safeSegments(p)).toBeNull();
  });
  test("accepts a normal path", () => {
    expect(safeSegments("/a/b.c/@d")).toEqual(["a", "b.c", "@d"]);
  });
});
