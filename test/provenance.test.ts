import { afterAll, afterEach, beforeEach, describe, expect, spyOn, test, type Mock } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { classifyNpm } from "../src/adapters/npm.ts";
import { loadConfig } from "../src/config.ts";
import { cleanupSpoolDirs, fakeUpstream, makeApp, sri, type FakeUpstream, type TestApp } from "./helpers.ts";
import { fakeSigstore, GITHUB_ISSUER, type AttestOptions } from "./sigstore.ts";

const T0 = 1_700_000_000_000;
const ABBREVIATED = "application/vnd.npm.install-v1+json";
const tgz = new TextEncoder().encode("the tarball bytes");

const sigstore = fakeSigstore(T0);
const other = fakeSigstore(T0);
afterAll(() => {
  cleanupSpoolDirs();
  sigstore.cleanup();
  other.cleanup();
});

const VERIFY = { BUNTEN_NPM_PROVENANCE: "verify", BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT: sigstore.trustedRootPath };

let upstreams: FakeUpstream[] = [];
let warn: Mock<typeof console.warn>;
beforeEach(() => {
  warn = spyOn(console, "warn").mockImplementation(() => {});
});
afterEach(() => {
  for (const u of upstreams) u.stop();
  upstreams = [];
  warn.mockRestore();
});
const lines = () => warn.mock.calls.map((c) => String(c[0]));
const decisions = (t: TestApp, mode: string) => t.app.metrics.policyDecisions.get({ ecosystem: "npm", policy: "provenance", mode });

interface FakeVersion {
  /**
   * What the registry answers for the version's attestations: a document, a
   * Response, or undefined for 404. The metadata announces provenance unless
   * `announced` says otherwise.
   */
  attestations?: unknown;
  announced?: boolean;
  /** The integrity in the metadata. Default: the SHA-512 of the tarball. */
  integrity?: string;
}

/** A fake npm registry for one package, with the attestations endpoint. */
function registry(name: string, versions: Record<string, FakeVersion>): FakeUpstream {
  const unscoped = name.slice(name.indexOf("/") + 1);
  const escaped = name.replace("/", "%2f");
  const up = fakeUpstream((_req, path) => {
    if (path === `/${escaped}`) {
      const doc: { name: string; versions: Record<string, unknown> } = { name, versions: {} };
      for (const [v, o] of Object.entries(versions)) {
        const announced = o.announced ?? o.attestations !== undefined;
        doc.versions[v] = {
          dist: {
            tarball: `https://registry.npmjs.org/${name}/-/${unscoped}-${v}.tgz`,
            integrity: o.integrity ?? sri("sha512", tgz),
            ...(announced
              ? { attestations: { url: `https://registry.npmjs.org/-/npm/v1/attestations/${name}@${v}`, provenance: { predicateType: "https://slsa.dev/provenance/v1" } } }
              : {}),
          },
        };
      }
      return Response.json(doc);
    }
    const prefix = `/-/npm/v1/attestations/${escaped}@`;
    if (path.startsWith(prefix)) {
      const a = versions[path.slice(prefix.length)]?.attestations;
      if (a === undefined) return new Response("not found", { status: 404 });
      return a instanceof Response ? a.clone() : Response.json(a);
    }
    if (path.startsWith(`/${name}/-/`)) return new Response(tgz);
    return new Response("not found", { status: 404 });
  });
  upstreams.push(up);
  return up;
}

const FOO: AttestOptions = { name: "foo", version: "1.2.3", tarball: tgz };
const TARBALL = "/foo/-/foo-1.2.3.tgz";
const ATTESTATIONS = "/-/npm/v1/attestations/foo@1.2.3";
const KEY = "npm/tarballs/foo/foo-1.2.3.tgz";

describe("npm provenance", () => {
  test("a version with provenance that verifies is filled; the attestations are fetched before the tarball", async () => {
    const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations(FOO) } });
    const t = makeApp(up.url, { env: VERIFY });

    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(200);
    expect(r.headers.get("x-bunten-cache")).toBe("MISS");
    expect(new Uint8Array(await r.arrayBuffer())).toEqual(tgz);
    expect(up.requests.map((q) => q.path)).toEqual(["/foo", ATTESTATIONS, TARBALL]);
    expect(up.requests[0]!.headers.get("accept")).toBe(ABBREVIATED);
    expect(decisions(t, "enforce")).toBe(0);
    expect(lines()).toEqual([]);

    // A stored object is not verified again: nothing is asked upstream.
    const again = await t.get(`/npm${TARBALL}`);
    expect(again.status).toBe(200);
    expect(again.headers.get("x-bunten-cache")).toBe("HIT");
    expect(up.requests.length).toBe(3);
  });

  test("the attestation document shares the cache with a client's request for it", async () => {
    const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations(FOO) } });
    const t = makeApp(up.url, { env: VERIFY });
    expect((await t.get(`/npm${ATTESTATIONS}`)).status).toBe(200);
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(up.count(ATTESTATIONS)).toBe(1);
    // The route and the resolver ask upstream for the same path.
    const route = classifyNpm("/-/npm/v1/attestations/@acme%2ftool@1.0.0", new Headers());
    expect(route.class === "mutable" && route.upstream.path).toBe("/-/npm/v1/attestations/@acme%2ftool@1.0.0");
  });

  test("a scoped package is verified under its own name", async () => {
    const up = registry("@acme/tool", { "2.0.0": { attestations: sigstore.attestations({ name: "@acme/tool", version: "2.0.0", tarball: tgz }) } });
    const t = makeApp(up.url, { env: VERIFY });
    expect((await t.get("/npm/@acme/tool/-/tool-2.0.0.tgz")).status).toBe(200);
    expect(up.requests.map((q) => q.path)).toEqual(["/@acme%2ftool", "/-/npm/v1/attestations/@acme%2ftool@2.0.0", "/@acme/tool/-/tool-2.0.0.tgz"]);

    // The attestation of an unscoped package of the same name does not pass for it.
    const wrong = registry("@acme/tool", { "2.0.0": { attestations: sigstore.attestations({ name: "tool", version: "2.0.0", tarball: tgz }) } });
    expect((await makeApp(wrong.url, { env: VERIFY }).get("/npm/@acme/tool/-/tool-2.0.0.tgz")).status).toBe(403);
  });

  test("provenance about other bytes: 403, the tarball is never asked for, nothing is stored or remembered", async () => {
    const versions: Record<string, FakeVersion> = {
      "1.2.3": { attestations: sigstore.attestations({ ...FOO, tarball: new TextEncoder().encode("what the build produced") }) },
    };
    const up = registry("foo", versions);
    const t = makeApp(up.url, { env: { ...VERIFY, BUNTEN_NPM_NEGATIVE_TTL: "1h", BUNTEN_MUTABLE_TTL: "0" } });

    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(r.headers.get("cache-control")).toBe("no-store");
    const line = "npm:foo@1.2.3: provenance is not verified: the attestation is about another package, version or file";
    expect(await r.text()).toBe(`${line}\n`);
    expect(up.count(TARBALL)).toBe(0);
    expect(t.storage.writes).toBe(0);
    expect(await t.storage.get(KEY)).toBeNull();
    expect(t.spoolFiles()).toEqual([]);
    expect(decisions(t, "enforce")).toBe(1);
    expect(t.app.metrics.integrityFailures.get({ ecosystem: "npm" })).toBe(0);
    expect(lines()).toEqual([`[bunten] policy provenance (enforce): ${line}`]);

    // The refusal is not remembered: with the right attestation the same request succeeds.
    versions["1.2.3"] = { attestations: sigstore.attestations(FOO) };
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test("provenance signed through another Sigstore instance, or by an issuer that is not allowed, is refused", async () => {
    const foreign = registry("foo", { "1.2.3": { attestations: other.attestations(FOO) } });
    const a = await makeApp(foreign.url, { env: VERIFY }).get(`/npm${TARBALL}`);
    expect(a.status).toBe(403);
    expect(await a.text()).toBe("npm:foo@1.2.3: provenance is not verified: the transparency log is not a trusted one\n");

    const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations({ ...FOO, issuer: "https://ci.example.test" }) } });
    const b = await makeApp(up.url, { env: VERIFY }).get(`/npm${TARBALL}`);
    expect(b.status).toBe(403);
    expect(await b.text()).toBe("npm:foo@1.2.3: provenance is not verified: the attestation is signed by an identity of an OIDC issuer that is not allowed\n");
    const allowed = makeApp(up.url, { env: { ...VERIFY, BUNTEN_NPM_PROVENANCE_ISSUERS: `${GITHUB_ISSUER}, https://ci.example.test` } });
    expect((await allowed.get(`/npm${TARBALL}`)).status).toBe(200);
  });

  test("nothing from the attestation document reaches a log line or a response", async () => {
    const doc = sigstore.attestations(FOO);
    doc.attestations[0]!.bundle.mediaType = "evil\n[bunten] forged line";
    const up = registry("foo", { "1.2.3": { attestations: doc } });
    const r = await makeApp(up.url, { env: VERIFY }).get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3: provenance is not verified: unsupported bundle media type\n");
    expect(lines().join("\n")).not.toContain("forged");
  });

  test("a version without provenance is filled as before, and no attestations are asked for", async () => {
    const up = registry("foo", { "1.2.3": {} });
    const t = makeApp(up.url, { env: VERIFY });
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(up.requests.map((q) => q.path)).toEqual(["/foo", TARBALL]);
    expect(decisions(t, "enforce")).toBe(0);
  });

  test("a required package without provenance: 403 without a request for attestations or the tarball", async () => {
    for (const rule of ["npm:foo", "npm:Foo"]) {
      const up = registry("foo", { "1.2.3": {} });
      const t = makeApp(up.url, { env: { ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: rule } });
      const r = await t.get(`/npm${TARBALL}`);
      expect(r.status).toBe(403);
      expect(await r.text()).toBe("npm:foo@1.2.3: provenance is not verified: the metadata names no provenance attestation, and rule npm:foo requires one\n");
      expect(up.requests.map((q) => q.path)).toEqual(["/foo"]);
      expect(decisions(t, "enforce")).toBe(1);
    }
  });

  test("a required scope covers its packages and no others", async () => {
    const env = { ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:@acme/*" };
    const inside = registry("@acme/tool", { "2.0.0": {} });
    const r = await makeApp(inside.url, { env }).get("/npm/@acme/tool/-/tool-2.0.0.tgz");
    expect(r.status).toBe(403);
    expect(await r.text()).toContain("rule npm:@acme/* requires one");
    const outside = registry("@acme-evil/tool", { "2.0.0": {} });
    expect((await makeApp(outside.url, { env }).get("/npm/@acme-evil/tool/-/tool-2.0.0.tgz")).status).toBe(200);
    // With provenance, a required package is filled.
    const good = registry("@acme/tool", { "2.0.0": { attestations: sigstore.attestations({ name: "@acme/tool", version: "2.0.0", tarball: tgz }) } });
    expect((await makeApp(good.url, { env }).get("/npm/@acme/tool/-/tool-2.0.0.tgz")).status).toBe(200);
  });

  test("the registry cannot lift the check by answering with an empty document", async () => {
    for (const attestations of [{ attestations: [] }, {}, [], "none", 0]) {
      const up = registry("foo", { "1.2.3": { attestations } });
      const r = await makeApp(up.url, { env: VERIFY }).get(`/npm${TARBALL}`);
      expect(r.status).toBe(403);
      expect(up.count(TARBALL)).toBe(0);
    }
  });

  test("attestations that cannot be fetched or read: 502 in enforce mode", async () => {
    const cases: [FakeVersion, string][] = [
      [{ announced: true }, "the attestations cannot be fetched"],
      [{ attestations: new Response("oops", { status: 500 }) }, "the attestations cannot be fetched"],
      [{ attestations: new Response("{not json", { headers: { "content-type": "application/json" } }) }, "the attestation document is not valid JSON"],
    ];
    for (const [version, reason] of cases) {
      const up = registry("foo", { "1.2.3": version });
      const t = makeApp(up.url, { env: VERIFY });
      const r = await t.get(`/npm${TARBALL}`);
      expect(r.status).toBe(502);
      expect(await r.text()).toBe(`bad gateway: provenance unavailable: ${reason}\n`);
      expect(up.count(TARBALL)).toBe(0);
      expect(t.storage.writes).toBe(0);
      // Not a decision of the policy: nothing verified, nothing refused by it.
      expect(decisions(t, "enforce")).toBe(0);
    }
  });

  test("a version without a sha512 digest in its metadata cannot have its provenance verified", async () => {
    const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations(FOO), integrity: sri("sha256", tgz) } });
    const r = await makeApp(up.url, { env: VERIFY }).get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toBe("npm:foo@1.2.3: provenance is not verified: the metadata gives no sha512 digest to compare the attestation with\n");
  });

  test("metadata with a second sha512 digest cannot let in bytes the provenance is not about", async () => {
    // The attestation is about the built tarball; the metadata adds the digest of the bytes that are served.
    const built = new TextEncoder().encode("what the build produced");
    const integrity = `${sri("sha512", built)} ${sri("sha512", tgz)}`;
    for (const order of [integrity, integrity.split(" ").reverse().join(" ")]) {
      const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations({ ...FOO, tarball: built }), integrity: order } });
      const t = makeApp(up.url, { env: VERIFY });
      const r = await t.get(`/npm${TARBALL}`);
      expect(r.status).toBe(403);
      expect(await r.text()).toBe("npm:foo@1.2.3: provenance is not verified: the metadata gives more than one sha512 digest\n");
      expect(t.storage.writes).toBe(0);
    }
  });

  test("the tarball still has to match the digest the provenance names", async () => {
    // The attestation and the metadata agree on a digest the served bytes do not have.
    const built = new TextEncoder().encode("what the build produced");
    const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations({ ...FOO, tarball: built }), integrity: sri("sha512", built) } });
    const t = makeApp(up.url, { env: VERIFY });
    const r = await t.get(`/npm${TARBALL}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toContain("sha512 integrity mismatch");
    expect(t.storage.writes).toBe(0);
  });

  test("audit mode counts and logs and refuses nothing", async () => {
    const audit = { ...VERIFY, BUNTEN_NPM_PROVENANCE_MODE: "audit", BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:bar" };
    const bad = registry("foo", { "1.2.3": { attestations: other.attestations(FOO) } });
    const a = makeApp(bad.url, { env: audit });
    expect((await a.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(decisions(a, "audit")).toBe(1);
    expect(decisions(a, "enforce")).toBe(0);
    expect(lines()).toEqual(["[bunten] policy provenance (audit): npm:foo@1.2.3: provenance is not verified: the transparency log is not a trusted one"]);

    const missing = registry("foo", { "1.2.3": { announced: true } });
    const b = makeApp(missing.url, { env: audit });
    expect((await b.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(decisions(b, "audit")).toBe(1);
    expect(lines()[1]).toBe(
      "[bunten] policy provenance (audit): npm:foo@1.2.3: provenance is not verified: attestations unavailable (the attestations cannot be fetched)",
    );

    const required = registry("bar", { "1.0.0": {} });
    const c = makeApp(required.url, { env: audit });
    expect((await c.get("/npm/bar/-/bar-1.0.0.tgz")).status).toBe(200);
    expect(decisions(c, "audit")).toBe(1);
  });

  test("every request that shares a refused fill is refused, and the decision is made once", async () => {
    const up = registry("foo", { "1.2.3": { attestations: other.attestations(FOO) } });
    const t = makeApp(up.url, { env: VERIFY });
    const all = await Promise.all([t.get(`/npm${TARBALL}`), t.get(`/npm${TARBALL}`), t.get(`/npm${TARBALL}`)]);
    expect(all.map((r) => r.status)).toEqual([403, 403, 403]);
    expect(decisions(t, "enforce")).toBe(1);
    expect(up.count(ATTESTATIONS)).toBe(1);
  });

  test("off by default: attestations are never asked for", async () => {
    const up = registry("foo", { "1.2.3": { attestations: other.attestations(FOO) } });
    const t = makeApp(up.url);
    expect((await t.get(`/npm${TARBALL}`)).status).toBe(200);
    expect(up.count(ATTESTATIONS)).toBe(0);
  });

  test("the deny list and the minimum release age still apply to a version with provenance", async () => {
    const up = registry("foo", { "1.2.3": { attestations: sigstore.attestations(FOO) } });
    const denied = makeApp(up.url, { env: { ...VERIFY, BUNTEN_DENY: "npm:foo@1.2.3" } });
    expect((await denied.get(`/npm${TARBALL}`)).status).toBe(403);
    expect(up.count(ATTESTATIONS)).toBe(0);
    // No Last-Modified and no publish time: the age is unknown, which is too young.
    const young = makeApp(up.url, { env: { ...VERIFY, BUNTEN_MIN_RELEASE_AGE: "7d" } });
    const r = await young.get(`/npm${TARBALL}`);
    expect(r.status).toBe(403);
    expect(await r.text()).toContain("release time unknown");
  });
});

describe("npm provenance configuration", () => {
  test("off by default; verify reads the trusted root and the default issuers", () => {
    expect(loadConfig({}).policy.provenance).toBeUndefined();
    expect(loadConfig({ BUNTEN_NPM_PROVENANCE: "off", BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT: "/nonexistent" }).policy.provenance).toBeUndefined();
    const p = loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:@acme/*, npm:Left-Pad", BUNTEN_NPM_PROVENANCE_MODE: "audit" }).policy;
    expect(p.provenance!.issuers).toEqual(["https://token.actions.githubusercontent.com", "https://gitlab.com"]);
    expect(p.provenance!.root.authorities.length).toBe(1);
    expect(p.provenanceRequire.map((r) => r.text)).toEqual(["npm:@acme/*", "npm:left-pad"]);
    expect(p.provenanceMode).toBe("audit");
  });

  test("invalid settings stop startup", () => {
    expect(() => loadConfig({ BUNTEN_NPM_PROVENANCE: "on" })).toThrow("BUNTEN_NPM_PROVENANCE must be off or verify (got on)");
    expect(() => loadConfig({ BUNTEN_NPM_PROVENANCE: "verify" })).toThrow(/needs BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT/);
    expect(() => loadConfig({ BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:foo" })).toThrow("BUNTEN_NPM_PROVENANCE_REQUIRE needs BUNTEN_NPM_PROVENANCE=verify");
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_MODE: "off" })).toThrow(/BUNTEN_NPM_PROVENANCE_MODE must be enforce or audit/);
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:foo@1.0.0" })).toThrow(/names a package or a scope, without a version/);
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: "go:example.com/x" })).toThrow(/only npm rules/);
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:*" })).toThrow(/^BUNTEN_NPM_PROVENANCE_REQUIRE: invalid rule/);
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_ISSUERS: "gitlab.com" })).toThrow(/BUNTEN_NPM_PROVENANCE_ISSUERS: "gitlab.com" is not an https URL/);
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_ISSUERS: "http://gitlab.com" })).toThrow(/is not an https URL/);
    expect(() => loadConfig({ ...VERIFY, BUNTEN_NPM_PROVENANCE_ISSUERS: " , " })).toThrow(/must name at least one OIDC issuer/);
  });

  test("a trusted root that is missing, invalid or too large stops startup", () => {
    const dir = join(sigstore.trustedRootPath, "..");
    const file = (name: string, text: string) => {
      writeFileSync(join(dir, name), text);
      return { BUNTEN_NPM_PROVENANCE: "verify", BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT: join(dir, name) };
    };
    expect(() => loadConfig({ BUNTEN_NPM_PROVENANCE: "verify", BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT: join(dir, "missing.json") })).toThrow(
      /^BUNTEN_NPM_PROVENANCE_TRUSTED_ROOT \(.*missing\.json\): .*ENOENT/,
    );
    expect(() => loadConfig(file("bad.json", "{"))).toThrow(/bad\.json\): not valid JSON/);
    expect(() => loadConfig(file("empty.json", JSON.stringify({ mediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1", tlogs: [], ctlogs: [], certificateAuthorities: [] })))).toThrow(
      /no certificate authority/,
    );
    expect(() => loadConfig(file("large.json", " ".repeat(1024 * 1024 + 1)))).toThrow(/larger than 1048576 bytes/);
  });

  test("the startup summary says what is verified, in counts", () => {
    const up = registry("foo", {});
    const t = makeApp(up.url, { env: { ...VERIFY, BUNTEN_NPM_PROVENANCE_REQUIRE: "npm:@acme/*" } });
    expect(t.app.policy.describe()).toBe(
      "npm provenance (enforce): verified where the metadata names an attestation, required by 1 rule(s); " +
        "trusted root with 1 certificate authority(ies), 1 transparency log(s), 1 certificate transparency log(s); 2 OIDC issuer(s)",
    );
  });
});
