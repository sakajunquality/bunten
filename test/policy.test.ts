import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test";
import { join } from "node:path";
import { classifyGithub, repoIndex } from "../src/adapters/github.ts";
import { classifyGo } from "../src/adapters/go.ts";
import { classifyNpm } from "../src/adapters/npm.ts";
import { loadConfig, parseDuration } from "../src/config.ts";
import { Metrics } from "../src/core/metrics.ts";
import {
  DenyList,
  MAX_DENY_OBJECT_BYTES,
  MAX_DENY_RULES,
  RuleSet,
  formatAge,
  formatDuration,
  parseHttpDate,
  parseReleaseTime,
  parseRule,
  type Rule,
} from "../src/core/policy.ts";
import type { Subject } from "../src/core/types.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { StoredObject } from "../src/storage/types.ts";
import { createApp } from "../src/server.ts";
import { cleanupSpoolDirs, fakeUpstream, makeApp, sri, testConfig, type FakeUpstream, type TestApp } from "./helpers.ts";

afterAll(cleanupSpoolDirs);

let upstreams: FakeUpstream[] = [];
let apps: TestApp[] = [];
function upstream(handler: Parameters<typeof fakeUpstream>[0]): FakeUpstream {
  const u = fakeUpstream(handler);
  upstreams.push(u);
  return u;
}
function app(...args: Parameters<typeof makeApp>): TestApp {
  const t = makeApp(...args);
  apps.push(t);
  return t;
}

// Policy decisions and deny-list reloads write log lines. They are captured,
// so that tests can read them and the test output stays quiet.
let warn: Mock<typeof console.warn>;
let error: Mock<typeof console.error>;
let log: Mock<typeof console.log>;
beforeEach(() => {
  warn = spyOn(console, "warn").mockImplementation(() => {});
  error = spyOn(console, "error").mockImplementation(() => {});
  log = spyOn(console, "log").mockImplementation(() => {});
});
afterEach(() => {
  for (const t of apps) t.app.policy.stop();
  apps = [];
  for (const u of upstreams) u.stop();
  upstreams = [];
  warn.mockRestore();
  error.mockRestore();
  log.mockRestore();
});

const lines = (m: Mock<(...args: unknown[]) => void>) => m.mock.calls.map((c) => String(c[0]));

const DENY_KEY = "policy/deny.txt";
const ABBREVIATED = "application/vnd.npm.install-v1+json";
const T0 = 1_700_000_000_000;
const DAY = 86_400_000;
const HOUR = 3_600_000;
/** The ISO time `ms` before the test clock's start. */
const ago = (ms: number) => new Date(T0 - ms).toISOString();
/** The HTTP date `ms` before the test clock's start, as a Last-Modified header has it. */
const httpAgo = (ms: number) => new Date(T0 - ms).toUTCString();
const tgz = new TextEncoder().encode("the tarball bytes");

/** Memory storage whose deny object can be replaced, removed or made to fail, and which records every read. */
class PolicyStorage extends MemoryStorage {
  /** The deny object: its text or bytes, null when it does not exist, or the error a read fails with. */
  deny: string | Uint8Array | null | Error = null;
  reads: string[] = [];
  override async get(key: string): Promise<StoredObject | null> {
    this.reads.push(key);
    if (key !== DENY_KEY) return super.get(key);
    if (this.deny instanceof Error) throw this.deny;
    if (this.deny === null) return null;
    const blob = new Blob([this.deny]);
    return { body: blob, size: blob.size };
  }
}

interface FakeVersion {
  /** `time[<version>]` in the full document; left out when undefined. */
  time?: unknown;
  /** The Last-Modified header of the tarball response; left out when undefined. */
  modified?: string;
  /** File name of the tarball; `<unscoped name>-<version>.tgz` by default. */
  file?: string;
}

/**
 * A fake npm registry for one package. Like the real one, the abbreviated
 * document has no `time`; only the full document does. Unlike the real one,
 * a tarball response has a Last-Modified header only if the version sets one.
 */
function npmRegistry(name: string, versions: () => Record<string, FakeVersion>): FakeUpstream {
  const unscoped = name.slice(name.indexOf("/") + 1);
  const metaPath = "/" + name.replace("/", "%2f");
  return upstream((req, path) => {
    if (path === metaPath) {
      const doc: { name: string; versions: Record<string, unknown>; time?: Record<string, unknown> } = { name, versions: {}, time: {} };
      for (const [v, o] of Object.entries(versions())) {
        doc.versions[v] = {
          dist: { tarball: `https://registry.npmjs.org/${name}/-/${o.file ?? `${unscoped}-${v}.tgz`}`, integrity: sri("sha512", tgz) },
        };
        if (o.time !== undefined) doc.time![v] = o.time;
      }
      if (req.headers.get("accept") === ABBREVIATED) delete doc.time;
      return Response.json(doc);
    }
    if (path.startsWith(`/${name}/-/`)) {
      const file = path.slice(`/${name}/-/`.length);
      const version = Object.entries(versions()).find(([v, o]) => (o.file ?? `${unscoped}-${v}.tgz`) === file)?.[1];
      return new Response(tgz, { headers: version?.modified === undefined ? {} : { "last-modified": version.modified } });
    }
    return new Response("not found", { status: 404 });
  });
}

/** The Accept headers of the metadata requests the registry received. */
const metadataRequests = (up: FakeUpstream, path: string) => up.requests.filter((r) => r.path === path).map((r) => r.headers.get("accept"));

const decisions = (t: TestApp, ecosystem: string, policy: string, mode: string) => t.app.metrics.policyDecisions.get({ ecosystem, policy, mode });

// ------------------------------------------------------------------------ rules

describe("rule parsing", () => {
  test.each([
    ["npm:left-pad", "name", "npm:left-pad"],
    ["npm:left-pad@1.3.0", "version", "npm:left-pad@1.3.0"],
    ["npm:left-pad@1.3.0-rc.1+build.5", "version", "npm:left-pad@1.3.0-rc.1+build.5"],
    ["npm:@acme/tool", "name", "npm:@acme/tool"],
    // The first "@" belongs to the scope; the second starts the version.
    ["npm:@acme/tool@1.2.3", "version", "npm:@acme/tool@1.2.3"],
    ["npm:@acme/*", "prefix", "npm:@acme/*"],
    // npm rules are stored in lowercase: they are compared without regard to case.
    ["npm:Left-Pad@1.0.0-RC1", "version", "npm:left-pad@1.0.0-rc1"],
    ["npm:@Acme/*", "prefix", "npm:@acme/*"],
    ["go:github.com/pkg/errors", "name", "go:github.com/pkg/errors"],
    ["go:github.com/pkg/errors@v0.9.1", "version", "go:github.com/pkg/errors@v0.9.1"],
    ["go:github.com/pkg/errors@v0.0.0-20191109021931-daa7c04131f5", "version", "go:github.com/pkg/errors@v0.0.0-20191109021931-daa7c04131f5"],
    // Go rules are written unescaped and stored in lowercase, like npm rules.
    ["go:github.com/Azure/azure-sdk-for-go@v68.0.0+incompatible", "version", "go:github.com/azure/azure-sdk-for-go@v68.0.0+incompatible"],
    ["go:example.com/Mod@v1.0.0-RC1", "version", "go:example.com/mod@v1.0.0-rc1"],
    ["go:corp.example.com/*", "prefix", "go:corp.example.com/*"],
    ["go:corp.example.com/team/*", "prefix", "go:corp.example.com/team/*"],
    ["go:gopkg.in/yaml.v3", "name", "go:gopkg.in/yaml.v3"],
    ["github:oven-sh/bun", "name", "github:oven-sh/bun"],
    // The repository name is lowercased as the adapter does; the tag keeps its case.
    ["github:Oven-SH/Bun@Bun-v1.5.0", "version", "github:oven-sh/bun@Bun-v1.5.0"],
    ["github:Oven-SH/*", "prefix", "github:oven-sh/*"],
  ])("%s is a %s rule", (text, kind, canonical) => {
    const r = parseRule(text);
    expect(r.kind).toBe(kind as Rule["kind"]);
    expect(r.text).toBe(canonical);
    expect(r.ecosystem).toBe(text.slice(0, text.indexOf(":")) as Rule["ecosystem"]);
  });

  test("a prefix rule records how many segments its prefix has", () => {
    expect(parseRule("npm:@acme/*").depth).toBe(1);
    expect(parseRule("go:corp.example.com/team/*").depth).toBe(2);
    expect(parseRule("go:corp.example.com/team").depth).toBe(0);
  });

  test.each([
    "",
    "left-pad",
    ":left-pad",
    "pypi:requests",
    "NPM:left-pad",
    "npm:",
    "npm:*",
    "npm:/*",
    "npm:@acme",
    "npm:@acme/",
    "npm:@acme/a/b",
    "npm:left pad",
    "npm: left-pad",
    "npm:left-pad ",
    "npm:.hidden",
    "npm:_private",
    "npm:../x",
    // A prefix must be a scope, and a prefix rule has no version.
    "npm:left/*",
    "npm:@acme/*@1.0.0",
    "npm:@acme/**",
    "npm:@ac*me/x",
    // One exact, full version: no ranges, no tags, no partial versions.
    "npm:left-pad@",
    "npm:left-pad@1",
    "npm:left-pad@1.3",
    "npm:left-pad@1.x",
    "npm:left-pad@^1.3.0",
    "npm:left-pad@>=1.3.0",
    "npm:left-pad@1.3.0 || 1.3.1",
    "npm:left-pad@latest",
    "npm:left-pad@v1.3.0",
    "npm:left-pad@1.3.0@1.3.1",
    "npm:@acme/tool@",
    "go:",
    "go:*",
    "go:/*",
    "go:github.com//errors",
    "go:github.com/pkg/errors/",
    "go:github.com/../x",
    "go:./x",
    // The escaped form belongs in URLs, not in rules.
    "go:github.com/!azure/azure-sdk-for-go",
    "go:github.com/pkg/errors@",
    "go:github.com/pkg/errors@0.9.1",
    "go:github.com/pkg/errors@v0.9",
    "go:github.com/pkg/errors@master",
    "go:github.com/pkg/errors@v0.9.1.zip",
    "go:corp.example.com/*@v1.0.0",
    "go:corp.example.com/*/x",
    "github:oven-sh",
    "github:oven-sh/bun/extra",
    "github:-bad/bun",
    "github:oven-sh/bun@",
    "github:oven-sh/bun@tag/with/slash",
    "github:oven-sh/*@v1",
    "github:oven-sh/x/*",
    `npm:${"a".repeat(3000)}`,
  ])("%j is not a rule", (text) => {
    expect(() => parseRule(text)).toThrow(/^invalid rule /);
  });

  test("the error names the rule, shortened, and the reason", () => {
    expect(() => parseRule("npm:@acme/*@1.0.0")).toThrow('invalid rule "npm:@acme/*@1.0.0": a prefix rule cannot have a version');
    expect(() => parseRule("pypi:requests")).toThrow(/it must start with one of npm:, go:, github:/);
    expect(() => parseRule(`npm:${"a".repeat(3000)}`)).toThrow(/^invalid rule "npm:a{76}\.\.\.": too long$/);
  });

  const fromText = (text: string, max?: number) => RuleSet.fromLines(new TextEncoder().encode(text), max);

  test("deny object text: one rule per line, comments and blank lines", async () => {
    const set = await fromText(
      ["# malware, 2026-12-01", "", "npm:left-pad@1.3.0", "  go:github.com/pkg/errors   # the whole module", "\t", "github:oven-sh/bun@bun-v1.5.0\r", "npm:@acme/*#no space"].join("\n"),
    );
    expect(set.size).toBe(4);
    expect(set.match("npm", { name: "left-pad", version: "1.3.0" })).toBe("npm:left-pad@1.3.0");
    expect(set.match("go", { name: "github.com/pkg/errors" })).toBe("go:github.com/pkg/errors");
    expect(set.match("github", { name: "oven-sh/bun", version: "bun-v1.5.0" })).toBe("github:oven-sh/bun@bun-v1.5.0");
    expect(set.match("npm", { name: "@acme/tool" })).toBe("npm:@acme/*");
    expect((await fromText("")).size).toBe(0);
    expect((await fromText("\n# only a comment\n")).size).toBe(0);
    // A last line without a line end counts, and so do Windows line ends.
    expect((await fromText("npm:a\r\nnpm:b")).size).toBe(2);
    // The byte order mark that some editors put first is white space.
    expect((await fromText("\uFEFFnpm:a\nnpm:b\n")).match("npm", { name: "a" })).toBe("npm:a");
  });

  test("an invalid line is an error that names the line, never a skipped line", async () => {
    await expect(fromText("npm:a\n\nnpm:b@1.x\nnpm:c\n")).rejects.toThrow(/^line 3: invalid rule "npm:b@1\.x": /);
    // Two rules on one line are not two rules.
    await expect(fromText("npm:a, npm:b")).rejects.toThrow(/^line 1: /);
    await expect(fromText("npm:a npm:b")).rejects.toThrow(/^line 1: /);
    // Bytes that are not UTF-8 are an error of their line.
    await expect(RuleSet.fromLines(new Uint8Array([0x6e, 0x70, 0x6d, 0x3a, 0x61, 0x0a, 0x6e, 0x70, 0x6d, 0x3a, 0xff, 0xfe]))).rejects.toThrow(/^line 2: not valid UTF-8$/);
  });

  test("more rules than the cap is an error; the same rule twice counts once", async () => {
    await expect(fromText("npm:a\nnpm:b\nnpm:c\n", 2)).rejects.toThrow(/^the object holds more than 2 rules$/);
    expect((await fromText("npm:a\nnpm:b\nnpm:A\nnpm:b # again\n", 2)).size).toBe(2);
  });

  test("a long object is parsed in batches that let other work run in between", async () => {
    let text = "";
    for (let i = 0; i < 12_000; i++) text += `npm:pkg-${i}@1.0.0\n`;
    let done = false;
    const parsing = fromText(text).then((set) => {
      done = true;
      return set;
    });
    // The parser has stopped after its first batch; this runs before it goes on.
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(done).toBe(false);
    expect((await parsing).size).toBe(12_000);
  });
});

describe("rule matching", () => {
  const set = (...texts: string[]) => RuleSet.of(texts.map(parseRule));

  test("a name rule covers the package with or without a version; a version rule only that version", () => {
    const s = set("npm:left-pad", "npm:is-odd@3.0.1");
    expect(s.match("npm", { name: "left-pad" })).toBe("npm:left-pad");
    expect(s.match("npm", { name: "left-pad", version: "1.3.0" })).toBe("npm:left-pad");
    expect(s.match("npm", { name: "is-odd", version: "3.0.1" })).toBe("npm:is-odd@3.0.1");
    expect(s.match("npm", { name: "is-odd", version: "3.0.0" })).toBeNull();
    expect(s.match("npm", { name: "is-odd" })).toBeNull();
    expect(s.match("npm", { name: "left-pad2" })).toBeNull();
    // A rule belongs to its ecosystem.
    expect(s.match("go", { name: "left-pad" })).toBeNull();
    expect(s.size).toBe(2);
  });

  test("a prefix rule ends at a path boundary", () => {
    const s = set("npm:@acme/*", "go:corp.example.com/*", "github:acme/*");
    expect(s.match("npm", { name: "@acme/tool" })).toBe("npm:@acme/*");
    expect(s.match("npm", { name: "@acme/tool", version: "1.0.0" })).toBe("npm:@acme/*");
    expect(s.match("npm", { name: "@acme-evil/tool" })).toBeNull();
    expect(s.match("npm", { name: "@acm/tool" })).toBeNull();
    expect(s.match("npm", { name: "acme" })).toBeNull();
    expect(s.match("go", { name: "corp.example.com/team/svc" })).toBe("go:corp.example.com/*");
    expect(s.match("go", { name: "corp.example.com.evil/x" })).toBeNull();
    expect(s.match("go", { name: "evil.com/corp.example.com/x" })).toBeNull();
    // The prefix itself is not under the prefix.
    expect(s.match("go", { name: "corp.example.com" })).toBeNull();
    expect(s.match("github", { name: "acme/tool", version: "v1" })).toBe("github:acme/*");
    expect(s.match("github", { name: "acme-evil/tool" })).toBeNull();
  });

  test("a deeper prefix is found, and a lookup stops at the deepest prefix rule", () => {
    const s = set("go:corp.example.com/team/*");
    expect(s.match("go", { name: "corp.example.com/team/svc/v2" })).toBe("go:corp.example.com/team/*");
    expect(s.match("go", { name: "corp.example.com/other/svc" })).toBeNull();
    expect(s.match("go", { name: "corp.example.com/team" })).toBeNull();
    expect(s.match("go", { name: `corp.example.com/${"a/".repeat(900)}x` })).toBeNull();
  });

  test("npm and go are compared without regard to case; github tags are not", () => {
    const s = set("npm:left-pad@1.0.0-rc1", "npm:@acme/*", "go:github.com/Azure/sdk@v1.0.0", "go:Corp.example.com/*", "github:oven-sh/bun@Bun-v1");
    expect(s.match("npm", { name: "Left-Pad", version: "1.0.0-RC1" })).toBe("npm:left-pad@1.0.0-rc1");
    expect(s.match("npm", { name: "@ACME/Tool" })).toBe("npm:@acme/*");
    // A host that ignores case serves one repository under every spelling.
    for (const name of ["github.com/Azure/sdk", "github.com/azure/sdk", "GitHub.com/AZURE/SDK"]) {
      expect(s.match("go", { name, version: "v1.0.0" })).toBe("go:github.com/azure/sdk@v1.0.0");
      expect(s.match("go", { name, version: "V1.0.0" })).toBe("go:github.com/azure/sdk@v1.0.0");
      expect(s.match("go", { name, version: "v1.0.1" })).toBeNull();
    }
    expect(s.match("go", { name: "corp.example.com/Team/tool" })).toBe("go:corp.example.com/*");
    expect(s.match("github", { name: "oven-sh/bun", version: "Bun-v1" })).toBe("github:oven-sh/bun@Bun-v1");
    expect(s.match("github", { name: "oven-sh/bun", version: "bun-v1" })).toBeNull();
  });

  test("matchVersion looks at version rules only", () => {
    const s = set("npm:left-pad", "npm:@acme/*", "npm:is-odd@3.0.1");
    expect(s.matchVersion("npm", "left-pad", "1.3.0")).toBeNull();
    expect(s.matchVersion("npm", "@acme/tool", "1.0.0")).toBeNull();
    expect(s.matchVersion("npm", "Is-Odd", "3.0.1")).toBe("npm:is-odd@3.0.1");
  });

  test("an empty set matches nothing", () => {
    expect(new RuleSet().match("npm", { name: "left-pad", version: "1.3.0" })).toBeNull();
  });

  test("a large list is looked up by key, not scanned", () => {
    const rules: Rule[] = [];
    for (let i = 0; i < 100_000; i++) rules.push(parseRule(`npm:pkg-${i}@1.0.${i % 50}`));
    for (let i = 0; i < 1000; i++) rules.push(parseRule(`npm:@scope-${i}/*`));
    const s = RuleSet.of(rules);
    expect(s.size).toBe(101_000);
    for (let i = 0; i < 100_000; i += 997) {
      expect(s.match("npm", { name: `pkg-${i}`, version: `1.0.${i % 50}` })).toBe(`npm:pkg-${i}@1.0.${i % 50}`);
      expect(s.match("npm", { name: `pkg-${i}`, version: "9.9.9" })).toBeNull();
    }
    expect(s.match("npm", { name: "@scope-999/x" })).toBe("npm:@scope-999/*");
    expect(s.match("npm", { name: "@scope-1000/x" })).toBeNull();
  });
});

describe("route subjects", () => {
  const H = new Headers();
  const subject = (r: ReturnType<typeof classifyNpm>): Subject | undefined => (r.class === "deny" ? undefined : r.subject);

  test.each<[string, Subject | undefined]>([
    ["/left-pad", { name: "left-pad" }],
    ["/@acme/tool", { name: "@acme/tool" }],
    ["/@acme%2ftool", { name: "@acme/tool" }],
    ["/left-pad/1.3.0", { name: "left-pad", version: "1.3.0" }],
    ["/left-pad/latest", { name: "left-pad", version: "latest" }],
    ["/@acme/tool/1.2.3", { name: "@acme/tool", version: "1.2.3" }],
    ["/left-pad/-/left-pad-1.3.0.tgz", { name: "left-pad", version: "1.3.0" }],
    ["/@acme/tool/-/tool-1.2.3-rc.1.tgz", { name: "@acme/tool", version: "1.2.3-rc.1" }],
    // The file name is compared with the package name without regard to case.
    ["/Left-Pad/-/left-pad-1.3.0.tgz", { name: "Left-Pad", version: "1.3.0" }],
    // A file name that is not <name>-<version>.tgz shows no version.
    ["/left-pad/-/release.tgz", { name: "left-pad", version: undefined }],
    ["/left-pad/-/left-pad.tgz", { name: "left-pad", version: undefined }],
    ["/left-pad/-/left-pad-.tgz", { name: "left-pad", version: undefined }],
    ["/@acme/tool/-/acme-tool-1.2.3.tgz", { name: "@acme/tool", version: undefined }],
    ["/-/npm/v1/attestations/left-pad@1.3.0", { name: "left-pad", version: "1.3.0" }],
    ["/-/npm/v1/attestations/@acme%2ftool@1.2.3", { name: "@acme/tool", version: "1.2.3" }],
    ["/-/npm/v1/keys", undefined],
  ])("npm %s", (path, want) => {
    expect(subject(classifyNpm(path, H))).toEqual(want);
  });

  test.each<[string, Subject]>([
    ["/golang.org/x/text/@v/v0.14.0.zip", { name: "golang.org/x/text", version: "v0.14.0" }],
    ["/golang.org/x/text/@v/v0.14.0.mod", { name: "golang.org/x/text", version: "v0.14.0" }],
    ["/golang.org/x/text/@v/v0.14.0.info", { name: "golang.org/x/text", version: "v0.14.0" }],
    ["/golang.org/x/text/@v/master.info", { name: "golang.org/x/text", version: "master" }],
    ["/golang.org/x/text/@v/list", { name: "golang.org/x/text" }],
    ["/golang.org/x/text/@latest", { name: "golang.org/x/text" }],
    // Case escapes are undone in the subject; the key and the upstream path keep them.
    ["/github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.mod", { name: "github.com/Azure/azure-sdk-for-go", version: "v68.0.0+incompatible" }],
    ["/github.com/pkg/errors/@v/v1.0.0-!r!c1.info", { name: "github.com/pkg/errors", version: "v1.0.0-RC1" }],
  ])("go %s", (path, want) => {
    const r = classifyGo(path);
    expect(r.class === "deny" ? undefined : r.subject).toEqual(want);
    if (r.class !== "deny" && r.class !== "passthrough") expect(r.key).toBe(`go${path}`);
  });

  test("github: the lowercase repository and the tag", () => {
    const r = classifyGithub("/Oven-SH/Bun/releases/download/Bun-v1.5.0/bun-linux-x64.zip", repoIndex(["oven-sh/bun"]));
    expect(r.class === "immutable" && r.subject).toEqual({ name: "oven-sh/bun", version: "Bun-v1.5.0" });
  });
});

describe("policy configuration", () => {
  test("defaults: no rules, enforce modes, minimum age off, reload every minute", () => {
    const p = loadConfig({}).policy;
    expect(p).toEqual({
      deny: [],
      denyObject: undefined,
      denyRefreshMs: 60_000,
      denyMode: "enforce",
      minReleaseAgeMs: 0,
      minReleaseAgeExclude: [],
      minReleaseAgeMode: "enforce",
      private: [],
      provenance: undefined,
      provenanceRequire: [],
      provenanceMode: "enforce",
    });
  });

  test("rules are parsed, trimmed and stored in canonical form", () => {
    const p = loadConfig({
      BUNTEN_DENY: " npm:Left-Pad@1.3.0 , go:github.com/pkg/errors,,github:oven-sh/bun@v1 ",
      BUNTEN_PRIVATE: "npm:@acme/*,go:corp.example.com/*,go:corp.example.com",
      BUNTEN_MIN_RELEASE_AGE: "7d",
      BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "npm:@acme-oss/*,npm:left-pad@1.3.1",
      BUNTEN_DENY_MODE: "audit",
      BUNTEN_MIN_RELEASE_AGE_MODE: "audit",
      BUNTEN_DENY_OBJECT: "policy/deny.txt",
      BUNTEN_DENY_REFRESH: "30s",
    }).policy;
    expect(p.deny.map((r) => r.text)).toEqual(["npm:left-pad@1.3.0", "go:github.com/pkg/errors", "github:oven-sh/bun@v1"]);
    expect(p.private.map((r) => r.text)).toEqual(["npm:@acme/*", "go:corp.example.com/*", "go:corp.example.com"]);
    expect(p.minReleaseAgeMs).toBe(7 * DAY);
    expect(p.minReleaseAgeExclude.map((r) => r.text)).toEqual(["npm:@acme-oss/*", "npm:left-pad@1.3.1"]);
    expect(p.denyMode).toBe("audit");
    expect(p.minReleaseAgeMode).toBe("audit");
    expect(p.denyObject).toBe("policy/deny.txt");
    expect(p.denyRefreshMs).toBe(30_000);
  });

  test("an invalid rule stops startup and names the variable", () => {
    expect(() => loadConfig({ BUNTEN_DENY: "npm:ok,npm:bad@1.x" })).toThrow(/^BUNTEN_DENY: invalid rule "npm:bad@1\.x"/);
    expect(() => loadConfig({ BUNTEN_PRIVATE: "@acme/*" })).toThrow(/^BUNTEN_PRIVATE: invalid rule/);
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "npm:*" })).toThrow(/^BUNTEN_MIN_RELEASE_AGE_EXCLUDE: invalid rule/);
  });

  test("private rules have no version; age exclusions are npm only", () => {
    expect(() => loadConfig({ BUNTEN_PRIVATE: "npm:@acme/tool@1.0.0" })).toThrow(/BUNTEN_PRIVATE: "npm:@acme\/tool@1\.0\.0": a private rule names a package or a prefix/);
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "go:corp.example.com/*" })).toThrow(/BUNTEN_MIN_RELEASE_AGE_EXCLUDE: .*only npm rules/);
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "github:oven-sh/bun" })).toThrow(/only npm rules/);
  });

  test("modes and durations are validated", () => {
    expect(() => loadConfig({ BUNTEN_DENY_MODE: "warn" })).toThrow(/BUNTEN_DENY_MODE must be enforce or audit/);
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE_MODE: "off" })).toThrow(/BUNTEN_MIN_RELEASE_AGE_MODE must be enforce or audit/);
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE: "7 days" })).toThrow(/invalid duration/);
    for (const short of ["0", "5ms", "999ms", "0.5s"]) {
      expect(() => loadConfig({ BUNTEN_DENY_REFRESH: short })).toThrow(/BUNTEN_DENY_REFRESH must be at least 1s and at most 1d/);
    }
    expect(() => loadConfig({ BUNTEN_DENY_REFRESH: "30d" })).toThrow(/BUNTEN_DENY_REFRESH must be at least 1s and at most 1d/);
    expect(loadConfig({ BUNTEN_DENY_REFRESH: "1s" }).policy.denyRefreshMs).toBe(1000);
    expect(loadConfig({ BUNTEN_DENY_REFRESH: "1d" }).policy.denyRefreshMs).toBe(DAY);
  });

  test("the minimum release age needs a unit: a bare number would mean milliseconds", () => {
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE: "7" })).toThrow(/BUNTEN_MIN_RELEASE_AGE needs a unit, for example 7d/);
    expect(() => loadConfig({ BUNTEN_MIN_RELEASE_AGE: "0.5" })).toThrow(/needs a unit/);
    for (const off of ["0", "0d", "0.0", ""]) expect(loadConfig({ BUNTEN_MIN_RELEASE_AGE: off }).policy.minReleaseAgeMs).toBe(0);
    expect(loadConfig({ BUNTEN_MIN_RELEASE_AGE: "12h" }).policy.minReleaseAgeMs).toBe(DAY / 2);
  });

  test("durations accept days", () => {
    expect(parseDuration("7d")).toBe(7 * DAY);
    expect(parseDuration("1.5d")).toBe(1.5 * DAY);
    expect(parseDuration("36h")).toBe(1.5 * DAY);
  });

  test.each(["policy/deny.txt", "deny.txt", "bunten-policy/2026/deny", "npm-policy/deny.txt"])("deny object key %j is accepted", (key) => {
    expect(loadConfig({ BUNTEN_DENY_OBJECT: key }).policy.denyObject).toBe(key);
  });

  // A key under an adapter's name could be written by a client request.
  test.each(["npm/deny.txt", "npm", "go/policy/deny.txt", "github/deny.txt", "NPM/deny.txt", "Go/deny.txt"])(
    "deny object key %j is refused: it is where cached objects go",
    (key) => {
      expect(() => loadConfig({ BUNTEN_DENY_OBJECT: key })).toThrow(/BUNTEN_DENY_OBJECT: the key must not be under/);
    },
  );

  test.each(["/policy/deny.txt", "policy//deny.txt", "../deny.txt", "policy/../npm/x", "policy/deny list.txt", "policy/deny.txt?x", "policy\\deny.txt", "policy/"])(
    "deny object key %j is refused: not a safe storage key",
    (key) => {
      expect(() => loadConfig({ BUNTEN_DENY_OBJECT: key })).toThrow(/BUNTEN_DENY_OBJECT: .* is not a safe storage key/);
    },
  );
});

// ------------------------------------------------------------------------- deny

describe("deny list", () => {
  const leftPad = () => npmRegistry("left-pad", () => ({ "1.3.0": {}, "1.2.0": {} }));
  const TARBALL = "/left-pad/-/left-pad-1.3.0.tgz";

  test("a cached tarball stops being served once a rule arrives through a reload of the object", async () => {
    const up = leftPad();
    const storage = new PolicyStorage();
    storage.deny = "# nothing denied yet\n";
    const t = app(up.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();

    const miss = await t.get(`/npm${TARBALL}`);
    expect(miss.status).toBe(200);
    expect(new Uint8Array(await miss.arrayBuffer())).toEqual(tgz);
    const hit = await t.get(`/npm${TARBALL}`);
    expect(hit.headers.get("x-bunten-cache")).toBe("HIT");
    await hit.arrayBuffer();

    storage.deny = "npm:left-pad@1.3.0  # compromised release\n";
    expect(await t.app.policy.deny.reload()).toBe(true);
    const readsBefore = storage.reads.length;
    const upstreamBefore = up.requests.length;

    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(r.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(await r.text()).toBe("npm:left-pad@1.3.0 is denied by rule npm:left-pad@1.3.0\n");
    // Refused before anything was done for the route.
    expect(storage.reads.length).toBe(readsBefore);
    expect(up.requests.length).toBe(upstreamBefore);
    expect(storage.has("npm/tarballs/left-pad/left-pad-1.3.0.tgz")).toBe(true);
    expect(decisions(t, "npm", "deny", "enforce")).toBe(1);
    expect(t.app.metrics.requests.get({ ecosystem: "npm", class: "immutable", status: "403" })).toBe(1);

    // Taking the rule out again lifts the block.
    storage.deny = "";
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test("a conditional request for a denied object gets 403, not 304; HEAD too", async () => {
    const up = leftPad();
    const storage = new PolicyStorage();
    storage.deny = "";
    const t = app(up.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    const etag = (await t.get(`/npm${TARBALL}`)).headers.get("etag")!;
    expect((await t.get(`/npm${TARBALL}`, { headers: { "if-none-match": etag } })).status).toBe(304);

    storage.deny = "npm:left-pad@1.3.0";
    await t.app.policy.deny.reload();
    const r = await t.get(`/npm${TARBALL}`, { headers: { "if-none-match": etag } });
    expect(r.status).toBe(403);
    expect(r.headers.get("etag")).toBeNull();
    expect((await t.get(`/npm${TARBALL}`, { headers: { "if-none-match": "*" } })).status).toBe(403);
    expect((await t.get(`/npm${TARBALL}`, { method: "HEAD" })).status).toBe(403);
  });

  test("a denied object is not handed out as a presigned URL in redirect mode", async () => {
    class PresigningStorage extends MemoryStorage {
      presignGet(key: string): string {
        return `https://bucket.example/${key}?signature=x`;
      }
    }
    const up = leftPad();
    const env = { BUNTEN_SERVE_MODE: "redirect" };
    const storage = new PresigningStorage();
    const before = app(up.url, { storage, env });
    expect((await before.get(`/npm${TARBALL}`)).status).toBe(302);
    const after = app(up.url, { storage, env: { ...env, BUNTEN_DENY: "npm:left-pad@1.3.0" } });
    const r = await after.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(r.headers.get("location")).toBeNull();
  });

  test("a package rule denies every route about the package, and nothing is sent upstream", async () => {
    const up = upstream(() => new Response("should not be called"));
    const storage = new PolicyStorage();
    const t = app(up.url, { storage, env: { BUNTEN_DENY: "npm:left-pad,npm:@acme/tool" } });
    for (const path of [
      "/npm/left-pad",
      "/npm/left-pad/1.3.0",
      "/npm/left-pad/latest",
      "/npm/left-pad/-/left-pad-1.3.0.tgz",
      "/npm/left-pad/-/release.tgz",
      "/npm/-/npm/v1/attestations/left-pad@1.3.0",
      "/npm/@acme/tool",
      "/npm/@acme%2ftool",
      "/npm/@acme/tool/-/tool-1.0.0.tgz",
      "/npm/-/npm/v1/attestations/@acme%2ftool@1.0.0",
    ]) {
      const r = await t.get(path, { headers: { accept: ABBREVIATED } });
      expect(r.status).toBe(403);
      expect(await r.text()).toMatch(/ is denied by rule npm:(left-pad|@acme\/tool)\n$/);
    }
    expect(up.requests.length).toBe(0);
    expect(storage.reads).toEqual([]);
    expect(decisions(t, "npm", "deny", "enforce")).toBe(10);
    expect(lines(warn)).toContain("[bunten] policy deny (enforce): npm:left-pad@1.3.0 is denied by rule npm:left-pad");
  });

  test("a version rule denies the routes that carry the version; metadata and other versions are served", async () => {
    const up = upstream((_req, path) => {
      if (path === "/left-pad") return leftPadDoc();
      return path.startsWith("/left-pad/-/") ? new Response(tgz) : Response.json({ ok: path });
    });
    const leftPadDoc = () =>
      Response.json({
        name: "left-pad",
        versions: Object.fromEntries(
          ["1.2.0", "1.3.0"].map((v) => [v, { dist: { tarball: `https://registry.npmjs.org/left-pad/-/left-pad-${v}.tgz`, integrity: sri("sha512", tgz) } }]),
        ),
      });
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:left-pad@1.3.0" } });

    for (const path of ["/npm/left-pad/1.3.0", "/npm/left-pad/-/left-pad-1.3.0.tgz", "/npm/-/npm/v1/attestations/left-pad@1.3.0"]) {
      const r = await t.get(path);
      expect(r.status).toBe(403);
      expect(await r.text()).toBe("npm:left-pad@1.3.0 is denied by rule npm:left-pad@1.3.0\n");
    }
    expect(up.requests.length).toBe(0);

    // The listing is served as upstream sent it, with the denied version in it.
    const meta = await t.get("/npm/left-pad");
    expect(meta.status).toBe(200);
    expect(Object.keys(((await meta.json()) as { versions: object }).versions)).toEqual(["1.2.0", "1.3.0"]);
    for (const path of ["/npm/left-pad/1.2.0", "/npm/left-pad/latest", "/npm/left-pad/-/left-pad-1.2.0.tgz", "/npm/-/npm/v1/attestations/left-pad@1.2.0"]) {
      expect((await t.get(path)).status).toBe(200);
    }
  });

  test("npm rules cover every case variant of a name and a version", async () => {
    const up = upstream(() => new Response("should not be called"));
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:Left-Pad@1.3.0-RC1,npm:@Acme/Tool,npm:jsonstream" } });
    for (const path of [
      "/npm/left-pad/-/left-pad-1.3.0-rc1.tgz",
      "/npm/Left-Pad/-/left-pad-1.3.0-rc1.tgz",
      "/npm/LEFT-PAD/-/Left-Pad-1.3.0-RC1.tgz",
      "/npm/left-pad/1.3.0-Rc1",
      "/npm/-/npm/v1/attestations/LEFT-pad@1.3.0-rC1",
      "/npm/@acme/tool",
      "/npm/@ACME/TOOL",
      "/npm/@Acme%2fTool",
      "/npm/@aCme/tOol/-/tool-1.0.0.tgz",
      "/npm/JSONStream",
      "/npm/JSONStream/-/JSONStream-1.3.5.tgz",
    ]) {
      expect((await t.get(path)).status).toBe(403);
    }
    expect(up.requests.length).toBe(0);
  });

  test("a tarball whose file name does not show the version is refused on the metadata's version", async () => {
    const up = npmRegistry("left-pad", () => ({ "1.3.0": { file: "release.tgz" }, "1.2.0": { file: "left-pad-9.9.9.tgz" }, "1.1.0": {} }));
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:left-pad@1.3.0,npm:left-pad@1.2.0" } });

    // No version in the file name.
    const r = await t.get("/npm/left-pad/-/release.tgz");
    expect(r.status).toBe(403);
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(await r.text()).toBe("npm:left-pad@1.3.0 is denied by rule npm:left-pad@1.3.0\n");
    // Another version in the file name than the one the metadata gives it.
    const r2 = await t.get("/npm/left-pad/-/left-pad-9.9.9.tgz");
    expect(r2.status).toBe(403);
    expect(await r2.text()).toBe("npm:left-pad@1.2.0 is denied by rule npm:left-pad@1.2.0\n");

    // Refused before the download: nothing fetched, nothing stored, nothing left in the spool.
    expect(up.count("/left-pad/-/release.tgz")).toBe(0);
    expect(up.count("/left-pad/-/left-pad-9.9.9.tgz")).toBe(0);
    expect(t.storage.writes).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
    expect(decisions(t, "npm", "deny", "enforce")).toBe(2);
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(0);
    expect((await t.get("/npm/left-pad/-/left-pad-1.1.0.tgz")).status).toBe(200);
  });

  test("a version rule stops a stored tarball whatever its file name is: GET, HEAD and conditional requests", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { file: "release.tgz" }, "1.2.4": { file: "foo-9.9.9.tgz" }, "1.0.0": { file: "other.tgz" }, "1.1.0": {} }));
    const storage = new PolicyStorage();
    storage.deny = "";
    const t = app(up.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    const paths = ["/npm/foo/-/release.tgz", "/npm/foo/-/foo-9.9.9.tgz", "/npm/foo/-/other.tgz", "/npm/foo/-/foo-1.1.0.tgz"];
    for (const path of paths) expect((await t.get(path)).status).toBe(200);
    const hit = await t.get(paths[0]!);
    expect(hit.headers.get("x-bunten-cache")).toBe("HIT");
    const etag = hit.headers.get("etag")!;
    expect((await t.get(paths[0]!, { headers: { "if-none-match": etag } })).status).toBe(304);

    // Neither file name shows the version it belongs to.
    storage.deny = "npm:foo@1.2.3\nnpm:foo@1.2.4\n";
    expect(await t.app.policy.deny.reload()).toBe(true);
    const readsBefore = storage.reads.length;

    for (const init of [{}, { method: "HEAD" }, { headers: { "if-none-match": etag } }]) {
      const r = await t.get(paths[0]!, init);
      expect(r.status).toBe(403);
      expect(r.headers.get("cache-control")).toBe("no-store");
      expect(r.headers.get("etag")).toBeNull();
      if (!("method" in init)) expect(await r.text()).toBe("npm:foo@1.2.3 is denied by rule npm:foo@1.2.3\n");
    }
    const other = await t.get(paths[1]!);
    expect(other.status).toBe(403);
    expect(await other.text()).toBe("npm:foo@1.2.4 is denied by rule npm:foo@1.2.4\n");
    // Refused before the objects were looked up. They stay stored.
    expect(storage.reads.length).toBe(readsBefore);
    expect(storage.has("npm/tarballs/foo/release.tgz")).toBe(true);
    expect(decisions(t, "npm", "deny", "enforce")).toBe(4);

    // The other versions of the package are served from storage as before.
    for (const path of paths.slice(2)) {
      const r = await t.get(path);
      expect(r.status).toBe(200);
      expect(r.headers.get("x-bunten-cache")).toBe("HIT");
      await r.arrayBuffer();
    }
    expect(decisions(t, "npm", "deny", "enforce")).toBe(4);
  });

  test("the policy reads metadata that arrives as gzip", async () => {
    const inner = npmRegistry("foo", () => ({
      "1.2.3": { file: "release.tgz" },
      "1.1.0": { time: ago(2 * DAY) },
      "1.0.0": { time: ago(30 * DAY) },
    }));
    // Like the real registry: the documents come compressed, with an ETag.
    const up = upstream(async (req, path) => {
      const r = await fetch(inner.url + path, { headers: { accept: req.headers.get("accept") ?? "*/*" } });
      if (path !== "/foo") return r;
      expect(req.headers.get("accept-encoding")).toBe("gzip");
      const etag = `W/"${req.headers.get("accept") === ABBREVIATED ? "short" : "full"}"`;
      if (req.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers: { etag } });
      return new Response(Bun.gzipSync(await r.text()), { headers: { "content-type": "application/json", "content-encoding": "gzip", etag } });
    });
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:foo@1.2.3", BUNTEN_MIN_RELEASE_AGE: "7d" } });

    // The deny rule: the version comes from the abbreviated document.
    const denied = await t.get("/npm/foo/-/release.tgz");
    expect(denied.status).toBe(403);
    expect(await denied.text()).toBe("npm:foo@1.2.3 is denied by rule npm:foo@1.2.3\n");
    // The minimum age: no Last-Modified, so the time comes from the full document.
    const young = await t.get("/npm/foo/-/foo-1.1.0.tgz");
    expect(young.status).toBe(403);
    expect(await young.text()).toContain("npm:foo@1.1.0");
    expect((await t.get("/npm/foo/-/foo-1.0.0.tgz")).status).toBe(200);
    expect(metadataRequests(up, "/foo").sort()).toEqual(["application/json", ABBREVIATED]);

    // Hits on a package with version rules: looked up in the cached copy, and
    // after the TTL in the copy a 304 confirmed. No document is fetched again.
    for (let i = 0; i < 3; i++) expect((await t.get("/npm/foo/-/foo-1.0.0.tgz")).headers.get("x-bunten-cache")).toBe("HIT");
    t.clock.now += 6 * 60_000;
    for (let i = 0; i < 3; i++) expect((await t.get("/npm/foo/-/foo-1.0.0.tgz")).headers.get("x-bunten-cache")).toBe("HIT");
    expect((await t.get("/npm/foo/-/release.tgz")).status).toBe(403);
    const again = up.requests.filter((r) => r.path === "/foo").slice(2);
    expect(again.map((r) => r.headers.get("if-none-match"))).toEqual(['W/"short"']);
  });

  test("the metadata lookup costs one fetch per TTL for a package with version rules, and nothing for any other", async () => {
    const DENY = { BUNTEN_DENY: "npm:foo@9.9.9" };
    const foo = npmRegistry("foo", () => ({ "1.1.0": {} }));
    const t = app(foo.url, { env: DENY });
    for (let i = 0; i < 5; i++) expect((await t.get("/npm/foo/-/foo-1.1.0.tgz")).status).toBe(200);
    // The miss fetched the document; the four hits looked the version up in the cached copy.
    expect(foo.count("/foo")).toBe(1);
    t.clock.now += 6 * 60_000; // past BUNTEN_MUTABLE_TTL
    for (let i = 0; i < 5; i++) expect((await t.get("/npm/foo/-/foo-1.1.0.tgz")).headers.get("x-bunten-cache")).toBe("HIT");
    expect(foo.count("/foo")).toBe(2);

    // No version rule names "bar": a hit asks for no metadata at all.
    const bar = npmRegistry("bar", () => ({ "1.1.0": {} }));
    const t2 = app(bar.url, { env: DENY });
    expect((await t2.get("/npm/bar/-/bar-1.1.0.tgz")).status).toBe(200);
    t2.clock.now += 6 * 60_000;
    expect((await t2.get("/npm/bar/-/bar-1.1.0.tgz")).headers.get("x-bunten-cache")).toBe("HIT");
    expect(bar.count("/bar")).toBe(1);
  });

  test("a miss on a package with version rules resolves the metadata once: the fill takes over what the deny check found", async () => {
    const up = npmRegistry("foo", () => ({ "1.1.0": {} }));
    // With no TTL, every lookup of the metadata is a fetch from upstream.
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:foo@9.9.9", BUNTEN_MUTABLE_TTL: "0" } });
    expect((await t.get("/npm/foo/-/foo-1.1.0.tgz")).status).toBe(200);
    expect(up.count("/foo")).toBe(1);
  });

  test("with version rules, a stored tarball whose version the metadata cannot tell is refused: 502, or 503 for lack of capacity", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": { file: "release.tgz" } }));
    const first = app(reg.url);
    expect((await first.get("/npm/foo/-/release.tgz")).status).toBe(200);
    const storage = first.storage;
    const DENY = { BUNTEN_DENY: "npm:foo@9.9.9" };

    // Another pod, with nothing in its metadata cache, and a registry that is down.
    const down = upstream(() => new Response("boom", { status: 500 }));
    const t = app(down.url, { storage, env: DENY });
    const r = await t.get("/npm/foo/-/release.tgz");
    expect(r.status).toBe(502);
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(await r.text()).toBe("bad gateway: npm:foo has deny rules for versions, and the version of this file is unknown: package metadata unavailable\n");
    // No rule matched: this is not a decision of the deny list.
    expect(decisions(t, "npm", "deny", "enforce")).toBe(0);
    expect(lines(warn)).toEqual(["[bunten] policy: npm:foo has deny rules for versions, and the version of this file is unknown: package metadata unavailable"]);
    // Without a version rule for the package, the stored object is served as before.
    expect((await app(down.url, { storage }).get("/npm/foo/-/release.tgz")).status).toBe(200);

    // The registry no longer lists the tarball (the version was unpublished).
    const unlisted = npmRegistry("foo", () => ({ "1.0.0": {} }));
    const r2 = await app(unlisted.url, { storage, env: DENY }).get("/npm/foo/-/release.tgz");
    expect(r2.status).toBe(502);
    expect(await r2.text()).toContain("the version of this file is unknown: no version in metadata has dist.tarball path /foo/-/release.tgz");

    // No capacity to fetch the metadata.
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const busyUp = upstream(async (req, path) => {
      if (path !== "/blocker") return fetch(new Request(reg.url + path, { headers: req.headers }));
      reached.resolve();
      await gate.promise;
      return Response.json({});
    });
    const t3 = app(busyUp.url, { storage, env: { ...DENY, BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "1", BUNTEN_MUTABLE_FETCH_QUEUE: "0" } });
    const blocker = t3.get("/npm/blocker");
    await reached.promise;
    const busy = await t3.get("/npm/foo/-/release.tgz");
    expect(busy.status).toBe(503);
    expect(busy.headers.get("retry-after")).toBe("1");
    expect(t3.app.metrics.overloadRejections.get({ ecosystem: "npm", class: "immutable" })).toBe(1);
    gate.resolve();
    expect((await blocker).status).toBe(200);
    expect((await t3.get("/npm/foo/-/release.tgz")).status).toBe(200);
  });

  test("audit mode: a version the metadata cannot tell is logged and counted, and the request goes on", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": { file: "release.tgz" } }));
    const first = app(reg.url);
    expect((await first.get("/npm/foo/-/release.tgz")).status).toBe(200);

    const down = upstream(() => new Response("boom", { status: 500 }));
    const t = app(down.url, { storage: first.storage, env: { BUNTEN_DENY: "npm:foo@9.9.9", BUNTEN_DENY_MODE: "audit" } });
    const r = await t.get("/npm/foo/-/release.tgz");
    expect(r.status).toBe(200);
    expect(r.headers.get("x-bunten-cache")).toBe("HIT");
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(decisions(t, "npm", "deny", "audit")).toBe(1);
    expect(lines(warn)).toEqual(["[bunten] policy deny (audit): npm:foo has deny rules for versions, and the version of this file is unknown: package metadata unavailable"]);
  });

  test.each([
    ["an npm version rule that only the metadata's version matches", "/npm/foo/-/release.tgz", "npm:foo@1.2.3", "npm:foo@1.2.3 is denied by rule npm:foo@1.2.3"],
    ["an npm package rule", "/npm/foo/-/release.tgz", "npm:foo", "npm:foo is denied by rule npm:foo"],
    ["a Go version rule", "/go/example.com/mod/@v/v1.0.0.zip", "go:example.com/mod@v1.0.0", "go:example.com/mod@v1.0.0 is denied by rule go:example.com/mod@v1.0.0"],
  ])("%s that arrives while a fill is running stops the leader and the waiter", async (_name, path, rule, message) => {
    const held = path.slice(path.indexOf("/", 1));
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = npmRegistry("foo", () => ({ "1.2.3": { file: "release.tgz" } }));
    const up = upstream(async (req, p) => {
      if (p !== held) return fetch(new Request(reg.url + p, { headers: req.headers }));
      reached.resolve();
      await gate.promise;
      return new Response(tgz);
    });
    const storage = new PolicyStorage();
    storage.deny = "";
    const t = app(up.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();

    const leader = t.get(path);
    const waiter = t.get(path);
    // The leader's download is held open at upstream; the waiter has joined its fill.
    await reached.promise;
    storage.deny = `${rule}\n`;
    expect(await t.app.policy.deny.reload()).toBe(true);
    gate.resolve();

    for (const r of [await leader, await waiter]) {
      expect(r.status).toBe(403);
      expect(r.headers.get("cache-control")).toBe("no-store");
      expect(await r.text()).toBe(`${message}\n`);
    }
    expect(up.count(held)).toBe(1);
    const eco = path.split("/")[1]!;
    expect(decisions(t, eco, "deny", "enforce")).toBe(2);
    // The fill was finished and its object is stored. It is refused at request time from now on.
    expect(t.storage.writes).toBe(1);
    expect((await t.get(path)).status).toBe(403);
    expect(decisions(t, eco, "deny", "enforce")).toBe(3);
  });

  test("a rule that arrives while storage is being read stops the request: a stored object, and the read-back after a fill", async () => {
    const key = "npm/tarballs/foo/foo-1.1.0.tgz";
    /** Holds the n-th read of the tarball's key open until released. */
    class SlowStorage extends PolicyStorage {
      hold = 0;
      seen = 0;
      reached = Promise.withResolvers<void>();
      gate = Promise.withResolvers<void>();
      override async get(k: string): Promise<StoredObject | null> {
        const obj = await super.get(k);
        if (k === key && ++this.seen === this.hold) {
          this.reached.resolve();
          await this.gate.promise;
        }
        return obj;
      }
    }
    const up = npmRegistry("foo", () => ({ "1.1.0": {} }));
    for (const [hold, rule, message] of [
      // The second read of the key is the read-back after the fill.
      [2, "npm:foo", "npm:foo@1.1.0 is denied by rule npm:foo"],
      [2, "npm:foo@1.1.0", "npm:foo@1.1.0 is denied by rule npm:foo@1.1.0"],
      // The third is a hit on the stored object.
      [3, "npm:foo", "npm:foo@1.1.0 is denied by rule npm:foo"],
      [3, "npm:foo@1.1.0", "npm:foo@1.1.0 is denied by rule npm:foo@1.1.0"],
    ] as const) {
      const storage = new SlowStorage();
      storage.deny = "";
      storage.hold = hold;
      const t = app(up.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
      await t.app.policy.start();
      if (hold === 3) expect((await t.get("/npm/foo/-/foo-1.1.0.tgz")).status).toBe(200);

      const pending = t.get("/npm/foo/-/foo-1.1.0.tgz");
      await storage.reached.promise;
      // The request passed the deny list and is waiting for storage.
      storage.deny = `${rule}\n`;
      expect(await t.app.policy.deny.reload()).toBe(true);
      storage.gate.resolve();

      const r = await pending;
      expect(r.status).toBe(403);
      expect(r.headers.get("cache-control")).toBe("no-store");
      expect(r.headers.get("etag")).toBeNull();
      expect(await r.text()).toBe(`${message}\n`);
      expect(decisions(t, "npm", "deny", "enforce")).toBe(1);
      // The object stays stored. A hit that is refused is still a hit of the lookup.
      expect(storage.has(key)).toBe(true);
      expect(t.app.metrics.cache.get({ ecosystem: "npm", class: "immutable", result: "hit" })).toBe(hold === 3 ? 1 : 0);
    }
  });

  test("audit mode: a rule that arrives while a fill is running is counted once for each request, and nothing is refused", async () => {
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = npmRegistry("foo", () => ({ "1.2.3": { file: "release.tgz" } }));
    const up = upstream(async (req, p) => {
      if (p === "/foo/-/release.tgz") {
        reached.resolve();
        await gate.promise;
      }
      return fetch(new Request(reg.url + p, { headers: req.headers }));
    });
    const storage = new PolicyStorage();
    storage.deny = "";
    const t = app(up.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY, BUNTEN_DENY_MODE: "audit" } });
    await t.app.policy.start();
    const leader = t.get("/npm/foo/-/release.tgz");
    const waiter = t.get("/npm/foo/-/release.tgz");
    await reached.promise;
    storage.deny = "npm:foo@1.2.3\n";
    expect(await t.app.policy.deny.reload()).toBe(true);
    gate.resolve();
    for (const r of [await leader, await waiter]) {
      expect(r.status).toBe(200);
      expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    }
    expect(decisions(t, "npm", "deny", "audit")).toBe(2);
    expect(lines(warn).length).toBe(2);
  });

  test("Go: a version rule denies .info, .mod and .zip; a module rule denies the listings too", async () => {
    const up = upstream(() => new Response("go bytes"));
    const t = app(up.url, {
      env: { BUNTEN_DENY: "go:golang.org/x/text@v0.14.0,go:github.com/Azure/azure-sdk-for-go@v68.0.0+incompatible,go:example.com/evil" },
    });
    for (const ext of ["info", "mod", "zip"]) {
      const r = await t.get(`/go/golang.org/x/text/@v/v0.14.0.${ext}`);
      expect(r.status).toBe(403);
      expect(await r.text()).toBe("go:golang.org/x/text@v0.14.0 is denied by rule go:golang.org/x/text@v0.14.0\n");
      // The rule is written unescaped; the request carries the escaped path.
      expect((await t.get(`/go/github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.${ext}`)).status).toBe(403);
      expect((await t.get(`/go/example.com/evil/@v/v1.0.0.${ext}`)).status).toBe(403);
    }
    expect((await t.get("/go/example.com/evil/@v/list")).status).toBe(403);
    expect((await t.get("/go/example.com/evil/@latest")).status).toBe(403);
    expect(up.requests.length).toBe(0);

    for (const path of [
      "/go/golang.org/x/text/@v/list",
      "/go/golang.org/x/text/@latest",
      "/go/golang.org/x/text/@v/v0.13.0.zip",
      // Exact names: a longer path is another module.
      "/go/example.com/evil/v2/@v/v2.0.0.zip",
      "/go/example.com/evil2/@v/v1.0.0.zip",
    ]) {
      expect((await t.get(path)).status).toBe(200);
    }
    // Another spelling of a denied module is denied too: a host that ignores
    // case would serve the same repository under it.
    for (const path of [
      "/go/github.com/azure/azure-sdk-for-go/@v/v68.0.0+incompatible.mod",
      "/go/github.com/!azure/!azure-!s!d!k-for-go/@v/v68.0.0+incompatible.zip",
      "/go/example.com/!evil/@v/list",
    ]) {
      expect((await t.get(path)).status).toBe(403);
    }
    expect(up.requests.length).toBe(5);
    expect(decisions(t, "go", "deny", "enforce")).toBe(14);
  });

  test("GitHub: a tag rule denies the assets of that release, in any spelling of the repository", async () => {
    const up = upstream(() => new Response("asset bytes"));
    const t = app(up.url, {
      env: { BUNTEN_ADAPTERS: "github", BUNTEN_GITHUB_REPOS: "oven-sh/bun", BUNTEN_DENY: "github:Oven-SH/bun@bun-v1.5.0" },
    });
    const cached = app(up.url, { storage: t.storage, env: { BUNTEN_ADAPTERS: "github", BUNTEN_GITHUB_REPOS: "oven-sh/bun" } });
    expect((await cached.get("/github/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip")).status).toBe(200);
    const before = up.requests.length;

    for (const repo of ["oven-sh/bun", "Oven-SH/Bun"]) {
      const r = await t.get(`/github/${repo}/releases/download/bun-v1.5.0/bun-linux-x64.zip`);
      expect(r.status).toBe(403);
      expect(await r.text()).toBe("github:oven-sh/bun@bun-v1.5.0 is denied by rule github:oven-sh/bun@bun-v1.5.0\n");
    }
    expect(up.requests.length).toBe(before);
    // Tags keep their case, and other releases are served.
    expect((await t.get("/github/oven-sh/bun/releases/download/Bun-v1.5.0/bun-linux-x64.zip")).status).toBe(200);
    expect((await t.get("/github/oven-sh/bun/releases/download/bun-v1.4.0/bun-linux-x64.zip")).status).toBe(200);
    expect(decisions(t, "github", "deny", "enforce")).toBe(2);
  });

  test("audit mode: the request goes on, and the would-be denial is logged and counted", async () => {
    const up = npmRegistry("left-pad", () => ({ "1.3.0": {}, "1.2.0": { file: "release.tgz" } }));
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:left-pad@1.3.0,npm:left-pad@1.2.0", BUNTEN_DENY_MODE: "audit" } });

    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    // Counted once for the request, though the list is looked at again after the fill.
    expect(decisions(t, "npm", "deny", "audit")).toBe(1);

    // A rule that only the metadata's version matches is audited as well, once.
    expect((await t.get("/npm/left-pad/-/release.tgz")).status).toBe(200);
    expect(decisions(t, "npm", "deny", "audit")).toBe(2);
    expect(decisions(t, "npm", "deny", "enforce")).toBe(0);
    expect(t.storage.writes).toBe(2);
    expect(lines(warn)).toEqual([
      "[bunten] policy deny (audit): npm:left-pad@1.3.0 is denied by rule npm:left-pad@1.3.0",
      "[bunten] policy deny (audit): npm:left-pad@1.2.0 is denied by rule npm:left-pad@1.2.0",
    ]);
  });

  test("log lines are capped per time window, and the next window says how many were left out", async () => {
    const up = upstream(() => new Response("should not be called"));
    const t = app(up.url, { env: { BUNTEN_DENY: "npm:left-pad" } });
    for (let i = 0; i < 60; i++) expect((await t.get(`/npm/left-pad/1.0.${i}`)).status).toBe(403);
    expect(warn.mock.calls.length).toBe(50);
    // Every decision is counted, logged or not.
    expect(decisions(t, "npm", "deny", "enforce")).toBe(60);

    t.clock.now += 10_000;
    await t.get("/npm/left-pad/2.0.0");
    expect(lines(warn).slice(50)).toEqual([
      "[bunten] policy: 10 more decision(s) were not logged",
      "[bunten] policy deny (enforce): npm:left-pad@2.0.0 is denied by rule npm:left-pad",
    ]);
  });

  test("/metrics shows the decisions, the rule counts and the last load", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:a\nnpm:b\nnpm:c@1.0.0\n";
    const up = upstream(() => new Response("should not be called"));
    const t = app(up.url, { storage, env: { BUNTEN_DENY: "npm:left-pad", BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    await t.get("/npm/left-pad");
    const m = await (await t.get("/metrics")).text();
    expect(m).toContain("# TYPE bunten_policy_decisions_total counter");
    expect(m).toContain('bunten_policy_decisions_total{ecosystem="npm",mode="enforce",policy="deny"} 1');
    expect(m).toContain("# TYPE bunten_deny_reload_failures_total counter");
    expect(m).toContain("# TYPE bunten_deny_rules gauge");
    expect(m).toContain('bunten_deny_rules{source="config"} 1');
    expect(m).toContain('bunten_deny_rules{source="object"} 3');
    expect(m).toContain(`bunten_deny_last_load_timestamp_seconds ${T0 / 1000}`);
  });
});

describe("deny object", () => {
  const up = () => upstream(() => new Response("{}"));

  test("rules from the object and from configuration are both in force", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:from-object\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY: "npm:from-config", BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    expect((await t.get("/npm/from-object")).status).toBe(403);
    expect((await t.get("/npm/from-config")).status).toBe(403);
    expect((await t.get("/npm/other")).status).toBe(200);
    expect(t.app.policy.deny.sizes).toEqual({ fixed: 1, object: 1 });
    expect(lines(log)).toContain(`[bunten] deny list loaded: 1 rule(s) from ${DENY_KEY}`);
  });

  test("missing at startup: an empty list and one log line; the object is picked up when it appears", async () => {
    const storage = new PolicyStorage();
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    expect(lines(log)).toEqual([`[bunten] deny object ${DENY_KEY} does not exist; no rules are loaded from it`]);
    expect((await t.get("/npm/left-pad")).status).toBe(200);

    // Still missing: not a failure, and nothing more is logged.
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect(t.app.metrics.denyReloadFailures.get({})).toBe(0);
    expect(lines(log).length).toBe(1);

    storage.deny = "npm:left-pad\n";
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect((await t.get("/npm/left-pad")).status).toBe(403);
    expect(lines(log)[1]).toBe(`[bunten] deny list reloaded: 1 rule(s) from ${DENY_KEY}`);
  });

  test("invalid at startup: startup fails, and nothing a rule could cover is served", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\nnpm:is-odd@3.x\n";
    const upstreamServer = up();
    const t = app(upstreamServer.url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await expect(t.app.policy.start()).rejects.toThrow(`BUNTEN_DENY_OBJECT (${DENY_KEY}): line 2: invalid rule "npm:is-odd@3.x"`);

    // main.ts exits here. An app that kept serving would fail closed.
    const r = await t.get("/npm/anything");
    expect(r.status).toBe(503);
    expect(r.headers.get("retry-after")).toBe("1");
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(upstreamServer.requests.length).toBe(0);
    expect((await t.get("/healthz")).status).toBe(200);
  });

  test("a read error at startup stops startup", async () => {
    const storage = new PolicyStorage();
    storage.deny = new Error("bucket unavailable");
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await expect(t.app.policy.start()).rejects.toThrow(`BUNTEN_DENY_OBJECT (${DENY_KEY}): bucket unavailable`);
  });

  test("before the object has been read, policy-covered requests get 503", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    expect((await t.get("/npm/left-pad")).status).toBe(503);
    expect((await t.get("/go/golang.org/x/text/@v/list")).status).toBe(503);
    await t.app.policy.start();
    expect((await t.get("/npm/left-pad")).status).toBe(403);
    expect((await t.get("/go/golang.org/x/text/@v/list")).status).toBe(200);
  });

  test.each<[string, string | Uint8Array | null | Error, RegExp]>([
    ["an invalid line", "npm:left-pad\nnot a rule\n", /line 2: invalid rule "not a rule"/],
    ["a read error", new Error("bucket unavailable"), /bucket unavailable/],
    ["the object was deleted", null, /the object no longer exists/],
    ["bytes that are not UTF-8", new Uint8Array([0x6e, 0x70, 0x6d, 0x3a, 0xff, 0xfe]), /line 1: not valid UTF-8/],
    ["an object over the size cap", new Uint8Array(MAX_DENY_OBJECT_BYTES + 1).fill(0x0a), /larger than 16777216 bytes/],
  ])("a reload that finds %s keeps the last good list, and is logged and counted", async (_name, broken, message) => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\nnpm:is-odd@3.0.1\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    const loadedAt = t.app.metrics.denyLastLoad.get({});
    t.clock.now += 60_000;

    storage.deny = broken;
    expect(await t.app.policy.deny.reload()).toBe(false);
    expect(await t.app.policy.deny.reload()).toBe(false);
    // Each failure is counted; the same failure is logged once.
    expect(t.app.metrics.denyReloadFailures.get({})).toBe(2);
    expect(lines(error).length).toBe(1);
    expect(lines(error)[0]).toMatch(message);
    expect(lines(error)[0]).toStartWith(`[bunten] deny list reload failed (${DENY_KEY}): `);
    expect(lines(error)[0]).toContain("; keeping the last list (2 rule(s) from the object). ");
    // The list is unchanged, and so is the time of the last good load.
    expect((await t.get("/npm/left-pad")).status).toBe(403);
    expect((await t.get("/npm/is-odd/3.0.1")).status).toBe(403);
    expect(t.app.policy.deny.sizes.object).toBe(2);
    expect(t.app.metrics.denyLastLoad.get({})).toBe(loadedAt);

    // A good object is applied again, whole.
    storage.deny = "npm:is-even\n";
    t.clock.now += 60_000;
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect((await t.get("/npm/left-pad")).status).toBe(200);
    expect((await t.get("/npm/is-even")).status).toBe(403);
    expect(t.app.metrics.denyLastLoad.get({})).toBe(loadedAt! + 120);
  });

  test("a backend that sends more than the size it announced is given up at once", async () => {
    class LyingStorage extends MemoryStorage {
      big = false;
      pulls = 0;
      override async get(key: string): Promise<StoredObject | null> {
        if (key !== DENY_KEY) return super.get(key);
        if (!this.big) return { body: new Blob(["npm:left-pad\n"]), size: 13 };
        const chunk = new Uint8Array(1024 * 1024).fill(0x0a);
        let sent = 0;
        const pulled = () => this.pulls++;
        const body = new ReadableStream<Uint8Array>(
          {
            pull(c) {
              pulled();
              if (sent++ < 17) c.enqueue(chunk);
              else c.close();
            },
          },
          { highWaterMark: 0 },
        );
        return { body, size: 13 };
      }
    }
    const storage = new LyingStorage();
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    storage.big = true;
    expect(await t.app.policy.deny.reload()).toBe(false);
    expect(lines(error)[0]).toMatch(/the read gave more than the 13 bytes the backend announced/);
    // Not one of the 17 chunks was asked for after the first.
    expect(storage.pulls).toBeLessThanOrEqual(2);
    expect((await t.get("/npm/left-pad")).status).toBe(403);
  });

  test("an oversized object at startup is an error, not a truncated list", async () => {
    const storage = new PolicyStorage();
    const text = new TextEncoder().encode("npm:left-pad\n");
    const big = new Uint8Array(MAX_DENY_OBJECT_BYTES + 1).fill(0x0a);
    big.set(text);
    storage.deny = big;
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await expect(t.app.policy.start()).rejects.toThrow(/larger than 16777216 bytes/);
  });

  test("an object of exactly the size cap is read", async () => {
    const storage = new PolicyStorage();
    const big = new Uint8Array(MAX_DENY_OBJECT_BYTES).fill(0x0a);
    big.set(new TextEncoder().encode("npm:left-pad\n"));
    storage.deny = big;
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    expect(t.app.policy.deny.sizes.object).toBe(1);
  });

  test("an unchanged object is not applied again; recovery after a failure is logged once", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect(lines(log)).toEqual([`[bunten] deny list loaded: 1 rule(s) from ${DENY_KEY}`]);

    storage.deny = new Error("bucket unavailable");
    expect(await t.app.policy.deny.reload()).toBe(false);
    storage.deny = "npm:left-pad\n";
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect(lines(log).slice(1)).toEqual([`[bunten] deny list reload works again (${DENY_KEY})`]);
  });

  test("a failure that repeats is logged once, a different one again, and every one is counted", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    const reload = () => t.app.policy.deny.reload();

    storage.deny = new Error("bucket unavailable");
    for (let i = 0; i < 3; i++) expect(await reload()).toBe(false);
    expect(lines(error).length).toBe(1);
    expect(lines(error)[0]).toEndWith("This is logged again only when the reason changes; every failed reload is counted");

    // Another reason is a new line; the same one again is not.
    storage.deny = "not a rule\n";
    expect(await reload()).toBe(false);
    expect(await reload()).toBe(false);
    expect(lines(error).length).toBe(2);
    expect(lines(error)[1]).toMatch(/line 1: invalid rule "not a rule"/);
    storage.deny = new Error("bucket unavailable");
    expect(await reload()).toBe(false);
    expect(lines(error).length).toBe(3);

    // After a reload that worked, the first failure is logged again.
    storage.deny = "npm:left-pad\n";
    expect(await reload()).toBe(true);
    storage.deny = new Error("bucket unavailable");
    expect(await reload()).toBe(false);
    expect(lines(error).length).toBe(4);
    expect(t.app.metrics.denyReloadFailures.get({})).toBe(7);
    expect((await t.get("/npm/left-pad")).status).toBe(403);
  });

  test("an object with more rules than the cap is an error, and the last list stays", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();

    const rules: string[] = [];
    for (let i = 0; i <= MAX_DENY_RULES; i++) rules.push(`npm:p${i}`);
    storage.deny = rules.join("\n");
    expect(await t.app.policy.deny.reload()).toBe(false);
    expect(lines(error)[0]).toMatch(/the object holds more than 500000 rules; keeping the last list \(1 rule\(s\) from the object\)/);
    expect(t.app.policy.deny.sizes.object).toBe(1);
    expect((await t.get("/npm/left-pad")).status).toBe(403);
    expect((await t.get("/npm/p0")).status).not.toBe(403);

    // Exactly the cap is a list like any other.
    rules.pop();
    storage.deny = rules.join("\n");
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect(t.app.policy.deny.sizes.object).toBe(MAX_DENY_RULES);
    expect((await t.get("/npm/p499999")).status).toBe(403);
    expect((await t.get("/npm/left-pad")).status).not.toBe(403);
  });

  test("a long object replaces the list only when all of it is parsed", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\n";
    const deny = new DenyList({ fixed: [], storage, key: DENY_KEY, metrics: new Metrics(), now: () => T0 });
    await deny.load();

    let text = "";
    for (let i = 0; i < 12_000; i++) text += `npm:pkg-${i}\n`;
    storage.deny = text;
    let done = false;
    const reloading = deny.reload().then((ok) => {
      done = true;
      return ok;
    });
    // The parser pauses between its batches. Whenever it does, the list is
    // the old one or the new one, never a part of the new one.
    let turns = 0;
    while (!done) {
      const old = deny.match("npm", { name: "left-pad" }) !== null;
      const first = deny.match("npm", { name: "pkg-0" }) !== null;
      const last = deny.match("npm", { name: "pkg-11999" }) !== null;
      expect(first).toBe(!old);
      expect(last).toBe(!old);
      turns++;
      await new Promise<void>((resolve) => setImmediate(resolve));
    }
    expect(await reloading).toBe(true);
    expect(turns).toBeGreaterThan(2);
    expect(deny.sizes.object).toBe(12_000);
    expect(deny.match("npm", { name: "left-pad" })).toBeNull();
  });

  test("reloads do not overlap: a call made during a reload joins it", async () => {
    const gate = Promise.withResolvers<void>();
    class SlowStorage extends PolicyStorage {
      slow = false;
      override async get(key: string): Promise<StoredObject | null> {
        if (this.slow && key === DENY_KEY) await gate.promise;
        return super.get(key);
      }
    }
    const storage = new SlowStorage();
    storage.deny = "";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    storage.reads = [];
    storage.slow = true;
    storage.deny = "npm:left-pad\n";

    const first = t.app.policy.deny.reload();
    const second = t.app.policy.deny.reload();
    expect(second).toBe(first);
    // The old list answers while the reload runs.
    expect((await t.get("/npm/left-pad")).status).toBe(200);
    gate.resolve();
    expect(await first).toBe(true);
    expect(storage.reads.filter((k) => k === DENY_KEY).length).toBe(1);
    expect((await t.get("/npm/left-pad")).status).toBe(403);
  });

  test("the timer reloads the object without being asked", async () => {
    const third = Promise.withResolvers<void>();
    class WatchedStorage extends PolicyStorage {
      override async get(key: string): Promise<StoredObject | null> {
        const r = await super.get(key);
        if (this.reads.filter((k) => k === DENY_KEY).length === 3) third.resolve();
        return r;
      }
    }
    const storage = new WatchedStorage();
    storage.deny = "";
    // The configuration allows no interval under a second; the list itself takes any.
    const deny = new DenyList({ fixed: [], storage, key: DENY_KEY, metrics: new Metrics(), now: () => T0 });
    await deny.load();
    deny.start(5);
    try {
      storage.deny = "npm:left-pad\n";
      // The startup read was the first; the timer makes the second and the third.
      // Reloads do not overlap, so the third read starts only after the second
      // reload has finished and applied what it read.
      await third.promise;
      expect(deny.match("npm", { name: "left-pad" })).toBe("npm:left-pad");
    } finally {
      deny.stop();
    }
  });

  test("a read that stalls ends at the time limit, and the next reload works", async () => {
    let stall: "no" | "get" | "body" = "no";
    const cancelled = Promise.withResolvers<void>();
    const hung = Promise.withResolvers<StoredObject | null>();
    let gets = 0;
    const storage: Pick<MemoryStorage, "kind" | "get" | "putIfAbsent"> = {
      kind: "memory",
      putIfAbsent: async () => false,
      async get() {
        gets++;
        if (stall === "get") return hung.promise;
        if (stall === "body") {
          return {
            size: 100,
            body: new ReadableStream<Uint8Array>({
              start(c) {
                c.enqueue(new TextEncoder().encode("npm:is-odd\n"));
              },
              cancel() {
                cancelled.resolve();
              },
            }),
          };
        }
        return { body: new Blob(["npm:left-pad\n"]), size: 13 };
      },
    };
    const metrics = new Metrics();
    // The time limit is looked at for each read. It is short only for the
    // reads that stall, so that a slow machine cannot fail the others.
    const opts = { fixed: [], storage, key: DENY_KEY, metrics, now: () => T0, readTimeoutMs: 600_000 };
    const deny = new DenyList(opts);
    await deny.load();
    expect(deny.sizes.object).toBe(1);

    opts.readTimeoutMs = 20;
    stall = "get";
    expect(await deny.reload()).toBe(false);
    expect(lines(error)[0]).toMatch(/the read took longer than 20ms/);

    // The call to the backend is still open. No second one is put on top of
    // it: each reload until it ends is a failed reload, without a read.
    stall = "no";
    expect(await deny.reload()).toBe(false);
    expect(await deny.reload()).toBe(false);
    expect(gets).toBe(2);
    expect(lines(error).length).toBe(2);
    expect(lines(error)[1]).toMatch(/the read before this one has not ended/);
    expect(metrics.denyReloadFailures.get({})).toBe(3);
    // What the late call brings is not applied: it was given up.
    hung.resolve({ body: new Blob(["npm:is-even\n"]), size: 12 });
    await Bun.sleep(0);
    expect(deny.match("npm", { name: "is-even" })).toBeNull();

    // A body that stops halfway is not applied as if it were the whole object.
    stall = "body";
    expect(await deny.reload()).toBe(false);
    await cancelled.promise;
    expect(gets).toBe(3);
    expect(deny.match("npm", { name: "is-odd" })).toBeNull();
    expect(deny.match("npm", { name: "left-pad" })).toBe("npm:left-pad");
    expect(metrics.denyReloadFailures.get({})).toBe(4);

    opts.readTimeoutMs = 600_000;
    stall = "no";
    expect(await deny.reload()).toBe(true);
  });

  test("a startup read that stalls fails startup", async () => {
    const storage = { kind: "memory", putIfAbsent: async () => false, get: () => new Promise<never>(() => {}) };
    const deny = new DenyList({ fixed: [], storage, key: DENY_KEY, metrics: new Metrics(), now: () => T0, readTimeoutMs: 20 });
    await expect(deny.load()).rejects.toThrow(/the read took longer than 20ms/);
    expect(deny.ready).toBe(false);
  });

  test("the reload timer does not keep the process alive", async () => {
    const src = (file: string) => JSON.stringify(join(import.meta.dir, "..", "src", "core", file));
    const script = `
      import { DenyList } from ${src("policy.ts")};
      import { Metrics } from ${src("metrics.ts")};
      const storage = { kind: "memory", get: async () => ({ body: new Blob(["npm:left-pad"]), size: 12 }), putIfAbsent: async () => false };
      const deny = new DenyList({ fixed: [], storage, key: "policy/deny.txt", metrics: new Metrics(), now: Date.now });
      await deny.load();
      deny.start(3_600_000);
      console.log("timer started with", deny.sizes.object, "rule");
    `;
    // If the timer held the process, it would be killed at the time limit and not exit with 0.
    const proc = Bun.spawn([process.execPath, "-e", script], { stdout: "pipe", stderr: "pipe", timeout: 10_000 });
    const [code, out] = await Promise.all([proc.exited, new Response(proc.stdout).text()]);
    expect(out).toContain("timer started with 1 rule");
    expect(code).toBe(0);
  });

  test("without an object nothing is read from storage, and reload is a no-op", async () => {
    const storage = new PolicyStorage();
    const t = app(up().url, { storage, env: { BUNTEN_DENY: "npm:left-pad" } });
    await t.app.policy.start();
    expect(await t.app.policy.deny.reload()).toBe(true);
    expect(storage.reads).toEqual([]);
    expect(t.app.metrics.denyLastLoad.get({})).toBeUndefined();
    expect((await t.get("/npm/left-pad")).status).toBe(403);
  });

  test("a body that ends short of the object's size is not applied", async () => {
    let size = 13;
    const storage = { kind: "memory", putIfAbsent: async () => false, get: async () => ({ body: new Blob(["npm:left-pad\n"]), size }) };
    const metrics = new Metrics();
    const deny = new DenyList({ fixed: [], storage, key: DENY_KEY, metrics, now: () => T0 });
    await deny.load();
    expect(deny.sizes.object).toBe(1);

    // The object now has a second rule, but the read ends after the first without an error.
    size = 24;
    expect(await deny.reload()).toBe(false);
    expect(lines(error)[0]).toMatch(/the read gave 13 of 24 bytes; keeping the last list/);
    expect(metrics.denyReloadFailures.get({})).toBe(1);

    // At startup the same is an error.
    const fresh = new DenyList({ fixed: [], storage, key: DENY_KEY, metrics: new Metrics(), now: () => T0 });
    await expect(fresh.load()).rejects.toThrow(/the read gave 13 of 24 bytes/);
    expect(fresh.ready).toBe(false);
  });

  test("an object that appeared with an invalid line and was then deleted is a failure, not an absent object", async () => {
    const storage = new PolicyStorage();
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY } });
    await t.app.policy.start();
    storage.deny = "not a rule\n";
    expect(await t.app.policy.deny.reload()).toBe(false);
    storage.deny = null;
    expect(await t.app.policy.deny.reload()).toBe(false);
    expect(lines(error)[1]).toMatch(/the object no longer exists/);
    expect(t.app.metrics.denyReloadFailures.get({})).toBe(2);
    expect(lines(log).some((l) => l.includes("works again"))).toBe(false);
  });

  test("requests that name the deny object's path do not read it", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:left-pad\n";
    const t = app(up().url, { storage, env: { BUNTEN_DENY_OBJECT: DENY_KEY, BUNTEN_ADAPTERS: "npm,go,github", BUNTEN_GITHUB_REPOS: "policy/deny.txt" } });
    await t.app.policy.start();
    for (const path of [
      "/policy/deny.txt",
      "/npm/policy/deny.txt",
      "/npm/policy/-/deny.txt.tgz",
      "/npm/../policy/deny.txt",
      "/npm/%2e%2e/policy/deny.txt",
      "/npm/..%2fpolicy%2fdeny.txt",
      "/go/policy/deny.txt/@v/v1.0.0.zip",
      "/go/../policy/deny.txt",
      "/github/policy/deny.txt/releases/download/v1/deny.txt",
    ]) {
      await (await t.get(path)).arrayBuffer();
    }
    // The one read is the startup read.
    expect(storage.reads.filter((k) => k === DENY_KEY).length).toBe(1);
    for (const k of storage.reads) if (k !== DENY_KEY) expect(k).toMatch(/^(npm|go|github)\//);
    expect(storage.has(DENY_KEY)).toBe(false);
  });

  test("no client request reads or writes the deny object", async () => {
    // Every key an adapter builds starts with its own name, which the object's key may not.
    for (const route of [
      classifyNpm("/policy/-/deny.tgz", new Headers()),
      classifyNpm("/policy/deny.txt", new Headers()),
      classifyGo("/policy/deny.txt/@v/v1.0.0.zip"),
      classifyGithub("/policy/deny.txt/releases/download/v1/deny.txt", repoIndex(["policy/deny.txt"])),
    ]) {
      if (route.class === "deny" || route.class === "passthrough") throw new Error("expected a cached route");
      expect(route.key).toMatch(/^(npm|go|github)\//);
    }
  });
});

// ------------------------------------------------------------------ minimum age

describe("minimum release age", () => {
  const AGE = { BUNTEN_MIN_RELEASE_AGE: "7d" };
  const TARBALL = "/foo/-/foo-1.2.3.tgz";
  const KEY = "npm/tarballs/foo/foo-1.2.3.tgz";
  const FULL = "application/json";

  test("too young by Last-Modified: 403, nothing spooled or stored, and the answer is not remembered", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(2 * DAY + 3_600_000) } }));
    // Negative caching is on to show that a refusal is not put into it.
    const t = app(up.url, { env: { ...AGE, BUNTEN_NPM_NEGATIVE_TTL: "1h" } });

    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(r.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(await r.text()).toBe("npm:foo@1.2.3 was published 2 days ago; the minimum release age is 7d\n");
    expect(t.storage.writes).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
    // The tarball was asked for once: its response carries the time.
    expect(up.count(TARBALL)).toBe(1);
    // The digest came from the abbreviated document; the full one was not needed.
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED]);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(1);
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(0);
    expect(lines(warn)).toEqual(["[bunten] policy min_release_age (enforce): npm:foo@1.2.3 was published 2 days ago; the minimum release age is 7d"]);

    // The same request succeeds once the version is old enough.
    t.clock.now += 5 * DAY;
    const later = await t.get(`/npm${TARBALL}`);
    expect(later.status).toBe(200);
    expect(later.headers.get("x-bunten-cache")).toBe("MISS");
    expect(new Uint8Array(await later.arrayBuffer())).toEqual(tgz);
    expect(t.storage.has(KEY)).toBe(true);
  });

  test("too young: the tarball body is given up, not read", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(DAY) } }));
    const t = app(up.url, { env: AGE });
    // The same app with a fetch that shows what becomes of the tarball's body.
    let reads = 0;
    let cancelled = false;
    const watching = (async (input: string | URL | Request, init?: RequestInit) => {
      const res = await fetch(input, init);
      if (!String(input).endsWith(TARBALL)) return res;
      await res.body?.cancel();
      const body = new ReadableStream<Uint8Array>(
        {
          // A body that never ends: it can only be left, not read through.
          pull(c) {
            reads++;
            c.enqueue(tgz);
          },
          cancel() {
            cancelled = true;
          },
        },
        { highWaterMark: 0 },
      );
      return new Response(body, { headers: res.headers });
    }) as unknown as typeof fetch;
    const watched = createApp(testConfig(up.url, { ...AGE, BUNTEN_SPOOL_DIR: t.spoolDir }), { storage: t.storage, now: () => t.clock.now, fetch: watching });

    const r = await watched.fetch(new Request(`http://bunten.test/npm${TARBALL}`));
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 was published 1 day ago; the minimum release age is 7d\n");
    expect(cancelled).toBe(true);
    expect(reads).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
    expect(t.storage.writes).toBe(0);
  });

  test("no usable Last-Modified: the first tarball response is given up before the metadata is fetched", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { time: ago(30 * DAY) } }));
    const t = app(up.url, { env: AGE });
    const events: string[] = [];
    const watching = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      const accept = new Headers(init?.headers).get("accept");
      if (url.endsWith("/foo") && accept === FULL) events.push("full metadata asked for");
      const res = await fetch(input, init);
      if (!url.endsWith(TARBALL)) return res;
      const n = events.filter((e) => e.endsWith("opened")).length + 1;
      events.push(`tarball ${n} opened`);
      const inner = res.body!.getReader();
      const body = new ReadableStream<Uint8Array>({
        async pull(c) {
          const { done, value } = await inner.read();
          if (done) c.close();
          else c.enqueue(value);
        },
        async cancel() {
          events.push(`tarball ${n} given up`);
          await inner.cancel();
        },
      });
      return new Response(body, { headers: res.headers });
    }) as unknown as typeof fetch;
    const watched = createApp(testConfig(up.url, { ...AGE, BUNTEN_SPOOL_DIR: t.spoolDir }), { storage: t.storage, now: () => t.clock.now, fetch: watching });

    const r = await watched.fetch(new Request(`http://bunten.test/npm${TARBALL}`));
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(events).toEqual(["tarball 1 opened", "tarball 1 given up", "full metadata asked for", "tarball 2 opened"]);
  });

  test("the response that is kept decides too: a Last-Modified that only the second tarball response has", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": { time: ago(30 * DAY) } }));
    // The first tarball response has no Last-Modified; later ones have this one.
    const registry = (modified: string) => {
      let n = 0;
      return upstream(async (req, p) => {
        const r = await fetch(new Request(reg.url + p, { headers: req.headers }));
        if (p !== TARBALL || ++n === 1) return r;
        return new Response(r.body, { headers: { "last-modified": modified } });
      });
    };

    // The metadata says 30 days, the file that would be stored says 2 hours: not filled.
    const young = registry(httpAgo(2 * HOUR));
    const t = app(young.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toContain("npm:foo@1.2.3 was published 2 hours ago");
    expect(young.count(TARBALL)).toBe(2);
    expect(t.storage.writes).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(1);

    // Audit mode: counted once, and filled.
    const audited = app(registry(httpAgo(2 * HOUR)).url, { env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_MODE: "audit" } });
    expect((await audited.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(decisions(audited, "npm", "min_release_age", "audit")).toBe(1);

    // Both sources old enough: filled, nothing decided.
    const old = app(registry(httpAgo(20 * DAY)).url, { env: AGE });
    expect((await old.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(decisions(old, "npm", "min_release_age", "enforce")).toBe(0);
  });

  test("audit mode counts a version once when the metadata and the second response both say it is young", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": { time: ago(3 * HOUR) } }));
    let n = 0;
    const up = upstream(async (req, p) => {
      const r = await fetch(new Request(reg.url + p, { headers: req.headers }));
      if (p !== TARBALL || ++n === 1) return r;
      return new Response(r.body, { headers: { "last-modified": httpAgo(2 * HOUR) } });
    });
    const t = app(up.url, { env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_MODE: "audit" } });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(decisions(t, "npm", "min_release_age", "audit")).toBe(1);
  });

  test("old enough by Last-Modified: filled from one tarball request, and the stored object is not checked again", async () => {
    let modified = httpAgo(30 * DAY);
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(up.count(TARBALL)).toBe(1);
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED]);

    // Even if upstream later claimed a new time, a hit is a hit.
    modified = httpAgo(0);
    t.clock.now += 3_600_000;
    const hit = await t.get(`/npm${TARBALL}`);
    expect(hit.status).toBe(200);
    expect(hit.headers.get("x-bunten-cache")).toBe("HIT");
    expect(up.count(TARBALL)).toBe(1);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
  });

  test("the boundary: short of the minimum age is refused, exactly the minimum age is accepted", async () => {
    // Last-Modified has whole seconds.
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(7 * DAY - 1000) } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 was published 6 days ago; the minimum release age is 7d\n");
    t.clock.now += 999;
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(403);
    t.clock.now += 1;
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test("a Last-Modified in the future counts as too young", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(-30 * DAY), time: ago(900 * DAY) } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 has a release time in the future; the minimum release age is 7d\n");
    expect(t.storage.writes).toBe(0);
    // It ages like any other version.
    t.clock.now += 37 * DAY;
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test("a usable Last-Modified decides alone: the metadata's time is not asked for", async () => {
    // The header says old, the metadata would say young.
    const old = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(30 * DAY), time: ago(DAY) } }));
    expect((await app(old.url, { env: AGE }).get(`/npm${TARBALL}`)).status).toBe(200);
    expect(metadataRequests(old, "/foo")).toEqual([ABBREVIATED]);

    // The header says young, the metadata would say old.
    const young = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(DAY), time: ago(30 * DAY) } }));
    expect((await app(young.url, { env: AGE }).get(`/npm${TARBALL}`)).status).toBe(403);
    expect(metadataRequests(young, "/foo")).toEqual([ABBREVIATED]);
  });

  test("after a redirect, the Last-Modified of the final response counts", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": {} }));
    const up = upstream((req, path) => {
      if (path === TARBALL) return new Response(null, { status: 302, headers: { location: "/files/foo.tgz", "last-modified": httpAgo(900 * DAY) } });
      if (path === "/files/foo.tgz") return new Response(tgz, { headers: { "last-modified": httpAgo(DAY) } });
      return fetch(new Request(reg.url + path, { headers: req.headers }));
    });
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 was published 1 day ago; the minimum release age is 7d\n");
    t.clock.now += 6 * DAY;
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  // ---- the fallback: no usable Last-Modified, so `time[<version>]` of the full document

  const UNUSABLE: [string, string | undefined][] = [
    ["missing", undefined],
    ["empty", ""],
    ["free text", "yesterday"],
    ["an ISO time", "2023-11-07T22:13:20Z"],
    ["a number", "1699395200"],
    ["an impossible date", "Tue, 31 Feb 2023 00:00:00 GMT"],
    ["an impossible time", "Tue, 07 Nov 2023 24:00:00 GMT"],
    ["in the obsolete RFC 850 format", "Tuesday, 07-Nov-23 22:13:20 GMT"],
    ["without GMT", "Tue, 07 Nov 2023 22:13:20 +0000"],
  ];

  test.each(UNUSABLE)("a Last-Modified that is %s falls back to the metadata: old enough there, filled", async (_name, modified) => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified, time: ago(30 * DAY) } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(t.storage.has(KEY)).toBe(true);
    // The abbreviated document for the digest, then one fetch of the full one for the time.
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED, FULL]);
    // The first response was given up before the metadata was fetched; the second was stored.
    expect(up.count(TARBALL)).toBe(2);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
  });

  test.each(UNUSABLE)("a Last-Modified that is %s falls back to the metadata: too young there, refused", async (_name, modified) => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified, time: ago(2 * DAY) } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 was published 2 days ago; the minimum release age is 7d\n");
    expect(t.storage.writes).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED, FULL]);
    expect(up.count(TARBALL)).toBe(1);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(1);

    t.clock.now += 5 * DAY;
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test.each<[string, unknown]>([
    ["missing", undefined],
    ["null", null],
    ["a number", 1_600_000_000_000],
    ["an empty string", ""],
    ["a date without a time", "2020-01-01"],
    ["free text", "last Tuesday"],
    ["an impossible date", "2020-13-45T25:61:61.000Z"],
    ["an HTTP date", "Tue, 07 Nov 2023 22:13:20 GMT"],
    ["an object", { published: "2020-01-01T00:00:00.000Z" }],
  ])("no Last-Modified and a metadata time that is %s: refused, release time unknown", async (_name, time) => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { time } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3: release time unknown; the minimum release age is 7d\n");
    expect(t.storage.writes).toBe(0);
    expect(t.spoolFiles()).toEqual([]);
    expect(up.count(TARBALL)).toBe(1);
    // A document without the version's time is fetched once more before the answer is "unknown".
    expect(metadataRequests(up, "/foo")).toEqual(time === undefined ? [ABBREVIATED, FULL, FULL] : [ABBREVIATED, FULL]);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(1);
  });

  test("a metadata time in the future counts as too young", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { time: new Date(T0 + 30 * DAY).toISOString() } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 has a release time in the future; the minimum release age is 7d\n");
  });

  test("the fallback asks for the version the metadata gives the file, not the one in the file name", async () => {
    // The file is named after an old version, but belongs to a new one.
    const up = npmRegistry("foo", () => ({ "1.0.0": { time: ago(900 * DAY), file: "other.tgz" }, "2.0.0": { time: ago(DAY), file: "foo-1.0.0.tgz" } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get("/npm/foo/-/foo-1.0.0.tgz");
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@2.0.0 was published 1 day ago; the minimum release age is 7d\n");
    expect((await t.get("/npm/foo/-/other.tgz")).status).toBe(200);
  });

  test("the fallback refreshes a cached full document once if it does not have the version's time", async () => {
    let published: Record<string, FakeVersion> = { "1.0.0": { time: ago(100 * DAY) } };
    const up = npmRegistry("foo", () => published);
    const t = app(up.url, { env: AGE });
    // A client's request for the full document puts it into the cache that the fallback reads.
    await (await t.get("/npm/foo", { headers: { accept: FULL } })).text();
    published = { ...published, "1.1.0": { time: ago(10 * DAY) }, "1.2.0": { time: ago(DAY) } };

    expect((await t.get("/npm/foo/-/foo-1.1.0.tgz")).status).toBe(200);
    // The client's fetch, then one forced refresh: the cached copy did not know 1.1.0.
    expect(metadataRequests(up, "/foo").filter((a) => a === FULL).length).toBe(2);

    const young = await t.get("/npm/foo/-/foo-1.2.0.tgz");
    expect(young.status).toBe(403);
    expect(await young.text()).toBe("npm:foo@1.2.0 was published 1 day ago; the minimum release age is 7d\n");
    // 1.2.0 was in the refreshed document already.
    expect(metadataRequests(up, "/foo").filter((a) => a === FULL).length).toBe(2);
  });

  test("a fallback that cannot be fetched keeps the old answers: 502, or 503 for lack of capacity", async () => {
    let fullDown = true;
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = npmRegistry("foo", () => ({ "1.2.3": { time: ago(30 * DAY) } }));
    const up = upstream(async (req, path) => {
      if (path === "/blocker") {
        reached.resolve();
        await gate.promise;
        return Response.json({});
      }
      if (path === "/foo" && req.headers.get("accept") === FULL && fullDown) return new Response("boom", { status: 500 });
      return fetch(new Request(reg.url + path, { headers: req.headers }));
    });
    const t = app(up.url, { env: { ...AGE, BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "1", BUNTEN_MUTABLE_FETCH_QUEUE: "0" } });

    const failed = await t.get(`/npm${TARBALL}`);
    expect(failed.status).toBe(502);
    expect(await failed.text()).toContain("release time unavailable: package metadata unavailable");
    expect(t.storage.writes).toBe(0);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);

    fullDown = false;
    const blocker = t.get("/npm/blocker");
    await reached.promise; // the only mutable fetch slot is taken, and nothing may wait

    // The digest comes from the cached abbreviated document; the full one cannot be fetched now.
    const busy = await t.get(`/npm${TARBALL}`);
    expect(busy.status).toBe(503);
    expect(busy.headers.get("retry-after")).toBe("1");
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "npm", class: "immutable" })).toBe(1);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
    expect(t.storage.writes).toBe(0);

    gate.resolve();
    expect((await blocker).status).toBe(200);
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test("audit mode never refuses: a fallback that cannot be fetched is logged and counted, and the fill goes on", async () => {
    let fullDown = true;
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = npmRegistry("foo", () => ({ "1.2.3": {}, "1.2.4": {} }));
    const up = upstream(async (req, path) => {
      if (path === "/blocker") {
        reached.resolve();
        await gate.promise;
        return Response.json({});
      }
      if (path === "/foo" && req.headers.get("accept") === FULL && fullDown) return new Response("boom", { status: 500 });
      return fetch(new Request(reg.url + path, { headers: req.headers }));
    });
    const t = app(up.url, {
      env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_MODE: "audit", BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES: "1", BUNTEN_MUTABLE_FETCH_QUEUE: "0" },
    });

    // The full metadata cannot be fetched: 502 in enforce mode.
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(t.storage.has(KEY)).toBe(true);
    expect(decisions(t, "npm", "min_release_age", "audit")).toBe(1);

    // No capacity to fetch it: 503 in enforce mode.
    fullDown = false;
    const blocker = t.get("/npm/blocker");
    await reached.promise;
    const r2 = await t.get("/npm/foo/-/foo-1.2.4.tgz");
    expect(r2.status).toBe(200);
    expect(new Uint8Array(await r2.arrayBuffer())).toEqual(tgz);
    expect(decisions(t, "npm", "min_release_age", "audit")).toBe(2);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
    expect(t.app.metrics.overloadRejections.get({ ecosystem: "npm", class: "immutable" })).toBe(0);
    expect(lines(warn)).toEqual([
      "[bunten] policy min_release_age (audit): npm:foo@1.2.3: release time unavailable (package metadata unavailable); the minimum release age is 7d",
      "[bunten] policy min_release_age (audit): npm:foo@1.2.4: release time unavailable (no capacity to fetch the package metadata); the minimum release age is 7d",
    ]);
    gate.resolve();
    expect((await blocker).status).toBe(200);
  });

  // ---- exclusions, audit mode, sharing

  test.each([
    ["the package", "npm:foo"],
    ["the version", "npm:foo@1.2.3"],
    ["the package, in another case", "npm:FOO"],
  ])("an exclusion of %s skips the check", async (_name, rule) => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(DAY) }, "1.2.4": { modified: httpAgo(DAY) } }));
    const t = app(up.url, { env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_EXCLUDE: rule } });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
    // A version exclusion covers that version only.
    expect((await t.get("/npm/foo/-/foo-1.2.4.tgz")).status).toBe(rule === "npm:foo@1.2.3" ? 403 : 200);
  });

  test("an excluded package costs nothing: no look at the metadata's time, one tarball request", async () => {
    // No Last-Modified and no time anywhere: without the exclusion this is "release time unknown".
    const up = npmRegistry("foo", () => ({ "1.2.3": {} }));
    const t = app(up.url, { env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "npm:foo" } });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED]);
    expect(up.count(TARBALL)).toBe(1);
  });

  test("an exclusion of a scope skips the check for that scope only", async () => {
    const versions = () => ({ "1.0.0": { modified: httpAgo(DAY) } });
    const ours = npmRegistry("@acme/tool", versions);
    const theirs = npmRegistry("@acme-evil/tool", versions);
    const env = { ...AGE, BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "npm:@acme/*" };
    expect((await app(ours.url, { env }).get("/npm/@acme/tool/-/tool-1.0.0.tgz")).status).toBe(200);
    expect((await app(theirs.url, { env }).get("/npm/@acme-evil/tool/-/tool-1.0.0.tgz")).status).toBe(403);
  });

  test("a version exclusion follows the metadata's version, not the file name", async () => {
    const up = npmRegistry("foo", () => ({ "2.0.0": { modified: httpAgo(DAY), file: "foo-1.2.3.tgz" } }));
    const t = app(up.url, { env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "npm:foo@1.2.3" } });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@2.0.0 was published 1 day ago; the minimum release age is 7d\n");
  });

  test.each([
    ["by Last-Modified", { modified: httpAgo(DAY) }, 1],
    ["by the metadata", { time: ago(DAY) }, 2],
  ])("audit mode, too young %s: logged and counted, then filled and stored as usual", async (_name, version, tarballRequests) => {
    const up = npmRegistry("foo", () => ({ "1.2.3": version }));
    const t = app(up.url, { env: { ...AGE, BUNTEN_MIN_RELEASE_AGE_MODE: "audit" } });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(200);
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(t.storage.has(KEY)).toBe(true);
    expect(up.count(TARBALL)).toBe(tarballRequests);
    expect(decisions(t, "npm", "min_release_age", "audit")).toBe(1);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
    expect(lines(warn)).toEqual(["[bunten] policy min_release_age (audit): npm:foo@1.2.3 was published 1 day ago; the minimum release age is 7d"]);
  });

  test("requests waiting on the same fill share the refusal", async () => {
    const gate = Promise.withResolvers<void>();
    const reached = Promise.withResolvers<void>();
    const reg = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(DAY) } }));
    const up = upstream(async (req, path) => {
      if (path === TARBALL) {
        reached.resolve();
        await gate.promise;
      }
      return fetch(new Request(reg.url + path, { headers: req.headers }));
    });
    const t = app(up.url, { env: AGE });
    const waiting = Array.from({ length: 8 }, () => t.get(`/npm${TARBALL}`));
    // The leader's tarball request is at upstream; the other seven have joined its fill.
    await reached.promise;
    gate.resolve();
    for (const r of await Promise.all(waiting)) {
      expect(r.status).toBe(403);
      expect(await r.text()).toBe("npm:foo@1.2.3 was published 1 day ago; the minimum release age is 7d\n");
    }
    // One fill: one tarball request and one decision for all eight.
    expect(up.count(TARBALL)).toBe(1);
    expect(up.count("/foo")).toBe(1);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(1);
    expect(t.app.metrics.requests.get({ ecosystem: "npm", class: "immutable", status: "403" })).toBe(8);
  });

  // ---- what stays as it was

  test("a version in no metadata keeps its answer: 502 after one refresh, and no tarball request", async () => {
    const up = npmRegistry("foo", () => ({ "1.0.0": { modified: httpAgo(100 * DAY) } }));
    const t = app(up.url, { env: AGE });
    const r = await t.get("/npm/foo/-/foo-9.9.9.tgz");
    expect(r.status).toBe(502);
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED, ABBREVIATED]);
    expect(up.count("/foo/-/foo-9.9.9.tgz")).toBe(0);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(1);
  });

  test("digest metadata that cannot be fetched keeps its answer: 502", async () => {
    const down = upstream(() => new Response("boom", { status: 500 }));
    const failed = await app(down.url, { env: AGE }).get(`/npm${TARBALL}`);
    expect(failed.status).toBe(502);
    expect(await failed.text()).toContain("package metadata unavailable");
    expect(down.count(TARBALL)).toBe(0);
  });

  test("a tarball that upstream does not have keeps its answer: 404, and no decision", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": {} }));
    const up = upstream((req, path) => (path === TARBALL ? new Response("gone", { status: 404 }) : fetch(new Request(reg.url + path, { headers: req.headers }))));
    const t = app(up.url, { env: AGE });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(404);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
  });

  test("the digest is still checked on a version that is old enough", async () => {
    const reg = npmRegistry("foo", () => ({ "1.2.3": {} }));
    const up = upstream((req, path) =>
      path === TARBALL
        ? new Response("other bytes", { headers: { "last-modified": httpAgo(30 * DAY) } })
        : fetch(new Request(reg.url + path, { headers: req.headers })),
    );
    const t = app(up.url, { env: AGE });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(502);
    expect(t.storage.writes).toBe(0);
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(1);
  });

  test("off by default: no Last-Modified is needed, and the full document is never fetched", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": {} }));
    const t = app(up.url);
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(metadataRequests(up, "/foo")).toEqual([ABBREVIATED]);
    expect(up.count(TARBALL)).toBe(1);
  });

  test("Go and GitHub are not covered", async () => {
    const up = upstream(() => new Response("bytes", { headers: { "last-modified": httpAgo(0) } }));
    const t = app(up.url, { env: { ...AGE, BUNTEN_ADAPTERS: "go,github", BUNTEN_GITHUB_REPOS: "oven-sh/bun" } });
    expect((await t.get("/go/golang.org/x/text/@v/v0.14.0.zip")).status).toBe(200);
    expect((await t.get("/github/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip")).status).toBe(200);
  });

  test("a deny rule on the metadata's version comes before the age check and before the tarball request", async () => {
    const up = npmRegistry("foo", () => ({ "1.2.3": { modified: httpAgo(DAY), file: "release.tgz" } }));
    const t = app(up.url, { env: { ...AGE, BUNTEN_DENY: "npm:foo@1.2.3" } });
    const r = await t.get("/npm/foo/-/release.tgz");
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3 is denied by rule npm:foo@1.2.3\n");
    expect(up.count("/foo/-/release.tgz")).toBe(0);
    expect(decisions(t, "npm", "min_release_age", "enforce")).toBe(0);
  });

  test("a metadata version that is not a version is passed over", async () => {
    const up = upstream((_req, path) => {
      if (path !== "/foo") return new Response(tgz);
      return Response.json({
        versions: { "1.2.3\n[bunten] forged": { dist: { tarball: "https://registry.npmjs.org/foo/-/foo-1.2.3.tgz", integrity: sri("sha512", tgz) } } },
        time: { "1.2.3\n[bunten] forged": ago(30 * DAY) },
      });
    });
    const t = app(up.url, { env: AGE });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(502);
    expect(t.storage.writes).toBe(0);
  });

  test("times and durations", () => {
    expect(parseReleaseTime("2023-11-14T22:13:20.000Z")).toBe(T0);
    expect(parseReleaseTime("2023-11-14T22:13:20Z")).toBe(T0);
    expect(parseReleaseTime("2023-11-15T07:13:20.000+09:00")).toBe(T0);
    for (const v of ["2023-11-14", "2023-11-14 22:13:20", "1700000000000", "2023-11-14T22:13:20", "", " 2023-11-14T22:13:20Z", "2023-02-31T00:00:00Z\n"]) {
      expect(parseReleaseTime(v)).toBeNull();
    }
    expect(parseHttpDate("Tue, 14 Nov 2023 22:13:20 GMT")).toBe(T0);
    expect(parseHttpDate(httpAgo(0))).toBe(T0);
    expect(parseHttpDate("Thu, 29 Feb 2024 23:59:59 GMT")).toBe(Date.UTC(2024, 1, 29, 23, 59, 59));
    expect(parseHttpDate("Thu, 01 Jan 1970 00:00:00 GMT")).toBe(0);
    for (const v of [
      null,
      "",
      "Tue, 14 Nov 2023 22:13:20",
      "Tue, 14 Nov 2023 22:13:20 UTC",
      "tue, 14 nov 2023 22:13:20 gmt",
      "Tue, 14 Nov 2023 22:13:20 GMT ",
      "Tue, 14 Nov 2023 22:13:20 GMT\n",
      "Tue, 4 Nov 2023 22:13:20 GMT",
      "Wed, 29 Feb 2023 00:00:00 GMT",
      "Tue, 00 Nov 2023 22:13:20 GMT",
      "Tue, 14 Nov 2023 22:60:20 GMT",
      "Tue, 14 Nov 2023 22:13:60 GMT",
      "Tue Nov 14 22:13:20 2023",
      "2023-11-14T22:13:20Z",
      "1700000000",
    ]) {
      expect(parseHttpDate(v)).toBeNull();
    }
    expect(formatDuration(7 * DAY)).toBe("7d");
    expect(formatDuration(36 * 3_600_000)).toBe("36h");
    expect(formatDuration(90_000)).toBe("90s");
    expect(formatDuration(1500)).toBe("1500ms");
    expect(formatAge(2 * DAY + 5)).toBe("2 days");
    expect(formatAge(DAY)).toBe("1 day");
    expect(formatAge(3_600_000 * 23)).toBe("23 hours");
    expect(formatAge(61_000)).toBe("1 minute");
    expect(formatAge(1000)).toBe("1 second");
    expect(formatAge(999)).toBe("less than a second");
  });
});

// ---------------------------------------------------------------------- private

describe("private names", () => {
  const PRIVATE = { BUNTEN_PRIVATE: "npm:@acme/*,npm:acme-internal,go:corp.example.com/*,go:corp.example.com" };

  test("404 before anything else: no upstream request, no storage access, nothing cached", async () => {
    const up = upstream(() => new Response("should not be called"));
    const storage = new PolicyStorage();
    const t = app(up.url, { storage, env: PRIVATE });
    const paths = [
      "/npm/@acme/tool",
      "/npm/@acme%2ftool",
      "/npm/@ACME/Tool",
      "/npm/@acme/tool/1.0.0",
      "/npm/@acme/tool/-/tool-1.0.0.tgz",
      "/npm/-/npm/v1/attestations/@acme%2ftool@1.0.0",
      "/npm/acme-internal",
      "/npm/acme-internal/-/acme-internal-1.0.0.tgz",
      "/go/corp.example.com/team/svc/@v/list",
      "/go/corp.example.com/team/svc/@latest",
      "/go/corp.example.com/team/svc/@v/v1.0.0.info",
      "/go/corp.example.com/team/svc/@v/v1.0.0.mod",
      "/go/corp.example.com/team/svc/@v/v1.0.0.zip",
      "/go/corp.example.com/@v/list",
    ];
    for (const path of paths) {
      const r = await t.get(path);
      expect(r.status).toBe(404);
      expect(r.headers.get("cache-control")).toBe("no-store");
      expect(await r.text()).toMatch(/^not found: (npm|go):\S+ is a private name and is not looked up upstream\n$/);
    }
    // Asked twice: no negative cache entry answers instead.
    const again = await t.get("/go/corp.example.com/team/svc/@v/v1.0.0.zip");
    expect(again.status).toBe(404);
    expect(again.headers.get("x-bunten-cache")).toBeNull();

    expect(up.requests.length).toBe(0);
    expect(storage.reads).toEqual([]);
    expect(storage.writes).toBe(0);
    expect(decisions(t, "npm", "private", "enforce")).toBe(8);
    expect(decisions(t, "go", "private", "enforce")).toBe(7);
    // The normal traffic of a private module is not logged line by line.
    expect(warn.mock.calls.length).toBe(0);
  });

  test("names next to a private prefix are public", async () => {
    const up = upstream(() => new Response("{}"));
    const t = app(up.url, { env: PRIVATE });
    for (const path of [
      "/npm/@acme-evil/tool",
      "/npm/@acm/tool",
      "/npm/acme-internal2",
      "/npm/acme",
      "/go/corp.example.com.evil/x/@v/list",
      "/go/example.com/corp.example.com/x/@v/list",
      "/go/corp.example.co/x/@v/list",
    ]) {
      expect((await t.get(path)).status).toBe(200);
    }
    expect(up.requests.length).toBe(7);
    expect(decisions(t, "npm", "private", "enforce")).toBe(0);
  });

  test("a prefix rule does not cover the prefix itself", async () => {
    const up = upstream(() => new Response("v1.0.0\n"));
    const t = app(up.url, { env: { BUNTEN_PRIVATE: "go:corp.example.com/*" } });
    expect((await t.get("/go/corp.example.com/x/@v/list")).status).toBe(404);
    expect((await t.get("/go/corp.example.com/@v/list")).status).toBe(200);
  });

  test("a name that is both private and denied is answered 403", async () => {
    const up = upstream(() => new Response("should not be called"));
    const t = app(up.url, { env: { BUNTEN_PRIVATE: "npm:@acme/*", BUNTEN_DENY: "npm:@acme/tool@1.0.0,npm:@acme/bad" } });
    expect((await t.get("/npm/@acme/bad")).status).toBe(403);
    expect((await t.get("/npm/@acme/tool/-/tool-1.0.0.tgz")).status).toBe(403);
    // Only the denied version: the rest of the package is private.
    expect((await t.get("/npm/@acme/tool/-/tool-1.0.1.tgz")).status).toBe(404);
    expect((await t.get("/npm/@acme/tool")).status).toBe(404);
    expect(up.requests.length).toBe(0);
    expect(decisions(t, "npm", "deny", "enforce")).toBe(2);
    expect(decisions(t, "npm", "private", "enforce")).toBe(2);
  });

  test("with deny in audit mode a private name is still 404", async () => {
    const up = upstream(() => new Response("should not be called"));
    const t = app(up.url, { env: { BUNTEN_PRIVATE: "npm:@acme/*", BUNTEN_DENY: "npm:@acme/bad", BUNTEN_DENY_MODE: "audit" } });
    expect((await t.get("/npm/@acme/bad")).status).toBe(404);
    expect(up.requests.length).toBe(0);
    expect(decisions(t, "npm", "deny", "audit")).toBe(1);
    expect(decisions(t, "npm", "private", "enforce")).toBe(1);
  });

  test("routes without a subject are outside every policy", async () => {
    const up = upstream(() => Response.json({ keys: [] }));
    const t = app(up.url, { env: { ...PRIVATE, BUNTEN_DENY: "npm:left-pad" } });
    expect((await t.get("/npm/-/npm/v1/keys")).status).toBe(200);
  });
});

describe("startup summary", () => {
  test("says what is active in counts, never the rules", async () => {
    const storage = new PolicyStorage();
    storage.deny = "npm:a\nnpm:b\n";
    const up = upstream(() => new Response("{}"));
    expect(app(up.url).app.policy.describe()).toBe("none");
    const t = app(up.url, {
      storage,
      env: {
        BUNTEN_DENY: "npm:left-pad,npm:is-odd@3.0.1,go:example.com/evil",
        BUNTEN_DENY_OBJECT: DENY_KEY,
        BUNTEN_DENY_MODE: "audit",
        BUNTEN_MIN_RELEASE_AGE: "7d",
        BUNTEN_MIN_RELEASE_AGE_EXCLUDE: "npm:@acme-oss/*",
        BUNTEN_PRIVATE: "npm:@acme/*,go:corp.example.com/*",
      },
    });
    await t.app.policy.start();
    expect(t.app.policy.describe()).toBe(
      `deny (audit): 3 from config + 2 from ${DENY_KEY}, reloaded every 1m; npm minimum release age (enforce): 7d, 1 exclusion(s); private names: 2 rule(s)`,
    );
  });
});
