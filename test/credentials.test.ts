import { describe, expect, spyOn, test } from "bun:test";
import { loadConfig } from "../src/config.ts";
import { containerEndpoint, selectAwsSource, type AwsCredentials } from "../src/credentials/aws.ts";
import { GCS_SCOPE, selectGcpSource } from "../src/credentials/gcp.ts";
import { redact, refreshing, type CredentialDeps } from "../src/credentials/refresh.ts";
import { GcsStorage } from "../src/storage/gcs.ts";
import { createStorage } from "../src/storage/index.ts";
import { S3Storage } from "../src/storage/s3.ts";
import { fakeUpstream } from "./helpers.ts";

const T0 = Date.parse("2026-01-01T00:00:00Z");

interface Call {
  url: string;
  method: string;
  headers: Headers;
  body: string;
}

/** Credential dependencies with a scripted network, a fake file system and a fake clock. */
function fakeDeps(
  env: Record<string, string>,
  handler: (call: Call) => Response | Promise<Response> = () => new Response("unexpected request", { status: 500 }),
  files: Record<string, string> = {},
) {
  const calls: Call[] = [];
  const clock = { now: T0 };
  const deps: CredentialDeps = {
    env,
    now: () => clock.now,
    readFile: async (path) => files[path] ?? null,
    fetch: (async (input: string | URL | Request, init?: RequestInit) => {
      // Every credential request must refuse redirects and carry a deadline.
      expect(init?.redirect).toBe("error");
      expect(init?.signal).toBeInstanceOf(AbortSignal);
      const call = {
        url: String(input),
        method: init?.method ?? "GET",
        headers: new Headers(init?.headers),
        body: typeof init?.body === "string" ? init.body : "",
      };
      calls.push(call);
      return handler(call);
    }) as typeof fetch,
  };
  return { deps, calls, clock, files };
}

const json = (doc: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(doc), { status, headers: { "content-type": "application/json", ...headers } });

// ------------------------------------------------------------------- refresh

describe("refreshing credentials", () => {
  function setup(lifetimeMs: number | null) {
    const clock = { now: T0 };
    const state = { loads: 0, fail: false, lifetimeMs };
    const cache = refreshing(
      async () => {
        state.loads++;
        if (state.fail) throw new Error("source down");
        return { id: state.loads, expiresAt: state.lifetimeMs === null ? null : clock.now + state.lifetimeMs };
      },
      { label: "test", refreshBeforeMs: 5 * 60_000, now: () => clock.now },
    );
    return { clock, state, cache };
  }

  test("a credential is reused until it nears its expiry, then reloaded", async () => {
    const { clock, state, cache } = setup(3_600_000);
    expect((await cache.get()).id).toBe(1);
    clock.now += 54 * 60_000;
    expect((await cache.get()).id).toBe(1);
    clock.now += 2 * 60_000; // 4 minutes left: inside the 5 minute window
    expect((await cache.get()).id).toBe(2);
    expect(state.loads).toBe(2);
  });

  test("a credential without an expiry is loaded once", async () => {
    const { clock, state, cache } = setup(null);
    await cache.get();
    clock.now += 365 * 86_400_000;
    await cache.get();
    expect(state.loads).toBe(1);
  });

  test("concurrent callers share one load", async () => {
    const { state, cache } = setup(3_600_000);
    const all = await Promise.all([cache.get(), cache.get(), cache.get()]);
    expect(all.map((c) => c.id)).toEqual([1, 1, 1]);
    expect(state.loads).toBe(1);
  });

  test("a failed refresh keeps the current credential while it is still valid", async () => {
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { clock, state, cache } = setup(3_600_000);
      await cache.get();
      clock.now += 57 * 60_000;
      state.fail = true;
      expect((await cache.get()).id).toBe(1);
      expect(warn).toHaveBeenCalledTimes(1);
      // Within the minimum interval the source is not asked again.
      expect((await cache.get()).id).toBe(1);
      expect(state.loads).toBe(2);
      // Once it has expired there is nothing left to serve.
      clock.now += 3 * 60_000;
      await expect(cache.get()).rejects.toThrow("source down");
    } finally {
      warn.mockRestore();
    }
  });

  test("a failing source is not asked more than once per interval", async () => {
    const { clock, state, cache } = setup(3_600_000);
    state.fail = true;
    await expect(cache.get()).rejects.toThrow("source down");
    await Promise.allSettled([cache.get(), cache.get()]);
    expect(state.loads).toBe(1);
    clock.now += 6_000;
    state.fail = false;
    expect((await cache.get()).id).toBe(2);
  });

  test("a source that hands out a nearly expired credential is not asked on every call", async () => {
    const { clock, state, cache } = setup(4 * 60_000); // always inside the refresh window
    await cache.get();
    await cache.get();
    await cache.get();
    expect(state.loads).toBe(1);
    clock.now += 6_000;
    await cache.get();
    expect(state.loads).toBe(2);
  });

  test("an already expired answer is a failed load and does not replace a usable credential", async () => {
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    try {
      const { clock, state, cache } = setup(3_600_000);
      await cache.get();
      clock.now += 57 * 60_000;
      state.lifetimeMs = -60_000; // the source now answers with a credential that expired a minute ago
      expect((await cache.get()).id).toBe(1);
      expect(warn.mock.calls[0]![0]).toContain("already expired");
      // The broken source is not asked on every call.
      await cache.get();
      expect(state.loads).toBe(2);
      clock.now += 3 * 60_000;
      await expect(cache.get()).rejects.toThrow(/already expired/);
    } finally {
      warn.mockRestore();
    }
  });

  test("invalidate forces a new load", async () => {
    const { clock, state, cache } = setup(3_600_000);
    await cache.get();
    clock.now += 6_000;
    cache.invalidate();
    expect((await cache.get()).id).toBe(2);
    expect(state.loads).toBe(2);
  });
});

// ----------------------------------------------------------------------- AWS

const STS_OK = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIAWEBIDENTITY</AccessKeyId>
      <SecretAccessKey>web-secret</SecretAccessKey>
      <SessionToken>web-session-token</SessionToken>
      <Expiration>2026-01-01T01:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>`;

const IRSA_ENV = {
  AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/bunten",
  AWS_WEB_IDENTITY_TOKEN_FILE: "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
  AWS_REGION: "ap-northeast-1",
};
const POD_IDENTITY_ENV = {
  AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://169.254.170.23/v1/credentials",
  AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
};
const CONTAINER_OK = { AccessKeyId: "ASIAPODIDENTITY", SecretAccessKey: "pod-secret", Token: "pod-session-token", Expiration: "2026-01-01T06:00:00Z" };

describe("AWS credential source selection", () => {
  test("static keys are left to Bun's S3 client", () => {
    expect(selectAwsSource(fakeDeps({ AWS_ACCESS_KEY_ID: "AKIA", AWS_SECRET_ACCESS_KEY: "s", ...IRSA_ENV }).deps)).toBeNull();
    expect(selectAwsSource(fakeDeps({ S3_ACCESS_KEY_ID: "AKIA", S3_SECRET_ACCESS_KEY: "s" }).deps)).toBeNull();
  });

  test("web identity, then container credentials, then the instance metadata service", () => {
    expect(selectAwsSource(fakeDeps({ ...IRSA_ENV, ...POD_IDENTITY_ENV }).deps)!.name).toBe("web-identity");
    expect(selectAwsSource(fakeDeps({ ...POD_IDENTITY_ENV }).deps)!.name).toBe("container");
    expect(selectAwsSource(fakeDeps({}).deps)!.name).toBe("imds");
    // An access key without its secret is not a static key pair.
    expect(selectAwsSource(fakeDeps({ AWS_ACCESS_KEY_ID: "AKIA" }).deps)!.name).toBe("imds");
  });

  test("with the metadata service disabled and nothing else set, it fails at startup", () => {
    expect(() => selectAwsSource(fakeDeps({ AWS_EC2_METADATA_DISABLED: "true" }).deps)).toThrow(/no AWS credentials/);
  });
});

describe("AWS web identity (IRSA)", () => {
  test("it calls sts:AssumeRoleWithWebIdentity in the region with the token file's contents", async () => {
    const t = fakeDeps(IRSA_ENV, () => new Response(STS_OK), { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "oidc-token-1\n" });
    const source = selectAwsSource(t.deps)!;
    const c = await source.load();
    expect(c).toEqual({
      accessKeyId: "ASIAWEBIDENTITY",
      secretAccessKey: "web-secret",
      sessionToken: "web-session-token",
      expiresAt: Date.parse("2026-01-01T01:00:00Z"),
    });
    const call = t.calls[0]!;
    expect(call.url).toBe("https://sts.ap-northeast-1.amazonaws.com/");
    expect(call.method).toBe("POST");
    expect(call.headers.get("authorization")).toBeNull();
    expect(Object.fromEntries(new URLSearchParams(call.body))).toEqual({
      Action: "AssumeRoleWithWebIdentity",
      Version: "2011-06-15",
      RoleArn: IRSA_ENV.AWS_ROLE_ARN,
      RoleSessionName: "bunten",
      WebIdentityToken: "oidc-token-1",
    });

    // The kubelet rotates the file; the next load reads it again.
    t.files[IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE] = "oidc-token-2";
    await source.load();
    expect(new URLSearchParams(t.calls[1]!.body).get("WebIdentityToken")).toBe("oidc-token-2");
  });

  test.each([
    [{ AWS_REGION: "" }, undefined, "https://sts.amazonaws.com/"],
    [{ AWS_REGION: "", AWS_DEFAULT_REGION: "eu-west-1" }, undefined, "https://sts.eu-west-1.amazonaws.com/"],
    [{ AWS_REGION: "us-east-1" }, "us-west-2", "https://sts.us-west-2.amazonaws.com/"],
    [{ AWS_REGION: "cn-north-1" }, undefined, "https://sts.cn-north-1.amazonaws.com.cn/"],
    [{ AWS_ENDPOINT_URL_STS: "https://vpce-123.sts.ap-northeast-1.vpce.amazonaws.com/" }, undefined, "https://vpce-123.sts.ap-northeast-1.vpce.amazonaws.com/"],
  ])("STS endpoint for %o (storage region %p) is %s", async (env, region, url) => {
    const t = fakeDeps({ ...IRSA_ENV, ...env }, () => new Response(STS_OK), { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "tok" });
    await selectAwsSource(t.deps, { region })!.load();
    expect(t.calls[0]!.url).toBe(url);
  });

  test("an invalid region or session name fails at startup", () => {
    expect(() => selectAwsSource(fakeDeps({ ...IRSA_ENV, AWS_REGION: "x.evil.example/" }).deps)).toThrow(/invalid AWS region/);
    expect(() => selectAwsSource(fakeDeps({ ...IRSA_ENV, AWS_ROLE_SESSION_NAME: "a b" }).deps)).toThrow(/AWS_ROLE_SESSION_NAME/);
    const t = fakeDeps({ ...IRSA_ENV, AWS_ROLE_SESSION_NAME: "ci-cache@bunten" });
    expect(selectAwsSource(t.deps)!.name).toBe("web-identity");
  });

  test("an STS error reports its code and message, not the token", async () => {
    const body = "<ErrorResponse><Error><Code>AccessDenied</Code><Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error></ErrorResponse>";
    const t = fakeDeps(IRSA_ENV, () => new Response(body, { status: 403 }), { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "very-secret-oidc-token" });
    const err = await selectAwsSource(t.deps)!.load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toContain("403 AccessDenied: Not authorized");
    expect(err!.message).not.toContain("very-secret-oidc-token");
  });

  test("AWS_ENDPOINT_URL_STS must be https, or http on loopback", async () => {
    for (const url of ["http://sts-proxy.kube-system.svc/", "ftp://sts.example.com", "https://user:pw@sts.example.com", "nope"]) {
      expect(() => selectAwsSource(fakeDeps({ ...IRSA_ENV, AWS_ENDPOINT_URL_STS: url }).deps)).toThrow(/AWS_ENDPOINT_URL_STS/);
    }
    const t = fakeDeps({ ...IRSA_ENV, AWS_ENDPOINT_URL_STS: "http://127.0.0.1:4566" }, () => new Response(STS_OK), { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "tok" });
    await selectAwsSource(t.deps)!.load();
    expect(t.calls[0]!.url).toBe("http://127.0.0.1:4566/");
  });

  test("a token echoed in an STS error is removed from the message", async () => {
    const t = fakeDeps(
      IRSA_ENV,
      (c) => new Response(`<Error><Code>InvalidIdentityToken</Code><Message>bad token ${new URLSearchParams(c.body).get("WebIdentityToken")}</Message></Error>`, { status: 400 }),
      { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "very-secret-oidc-token" },
    );
    const err = await selectAwsSource(t.deps)!.load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toBe("sts:AssumeRoleWithWebIdentity failed: 400 InvalidIdentityToken: bad token [redacted]");
  });

  test("a missing or empty token file is an error", async () => {
    await expect(selectAwsSource(fakeDeps(IRSA_ENV).deps)!.load()).rejects.toThrow(/AWS_WEB_IDENTITY_TOKEN_FILE not found/);
    const t = fakeDeps(IRSA_ENV, undefined, { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: " \n" });
    await expect(selectAwsSource(t.deps)!.load()).rejects.toThrow(/is empty/);
  });

  test("a response without credentials is an error", async () => {
    const t = fakeDeps(IRSA_ENV, () => new Response("<ok/>"), { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "tok" });
    await expect(selectAwsSource(t.deps)!.load()).rejects.toThrow(/returned no access key/);
  });
});

describe("AWS container credentials (EKS Pod Identity, ECS)", () => {
  test("EKS Pod Identity: GET the agent with the token file as Authorization", async () => {
    const t = fakeDeps(POD_IDENTITY_ENV, () => json(CONTAINER_OK), { [POD_IDENTITY_ENV.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE]: "pod-identity-jwt\n" });
    const source = selectAwsSource(t.deps)!;
    expect(await source.load()).toEqual({
      accessKeyId: "ASIAPODIDENTITY",
      secretAccessKey: "pod-secret",
      sessionToken: "pod-session-token",
      expiresAt: Date.parse("2026-01-01T06:00:00Z"),
    });
    const call = t.calls[0]!;
    expect(call.url).toBe("http://169.254.170.23/v1/credentials");
    expect(call.method).toBe("GET");
    expect(call.headers.get("authorization")).toBe("pod-identity-jwt");

    t.files[POD_IDENTITY_ENV.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE] = "rotated-jwt";
    await source.load();
    expect(t.calls[1]!.headers.get("authorization")).toBe("rotated-jwt");
  });

  test("ECS: the relative URI is used on 169.254.170.2 and wins over the full URI", async () => {
    const t = fakeDeps({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/abc", ...POD_IDENTITY_ENV, AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: "" }, () =>
      json(CONTAINER_OK),
    );
    await selectAwsSource(t.deps)!.load();
    expect(t.calls[0]!.url).toBe("http://169.254.170.2/v2/credentials/abc");
    expect(t.calls[0]!.headers.get("authorization")).toBeNull();
  });

  test("the token file takes precedence over the token variable", async () => {
    const env = { ...POD_IDENTITY_ENV, AWS_CONTAINER_AUTHORIZATION_TOKEN: "from-env" };
    const t = fakeDeps(env, () => json(CONTAINER_OK), { [POD_IDENTITY_ENV.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE]: "from-file" });
    await selectAwsSource(t.deps)!.load();
    expect(t.calls[0]!.headers.get("authorization")).toBe("from-file");

    const t2 = fakeDeps({ AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://localhost:8080/creds", AWS_CONTAINER_AUTHORIZATION_TOKEN: "from-env" }, () => json(CONTAINER_OK));
    await selectAwsSource(t2.deps)!.load();
    expect(t2.calls[0]!.headers.get("authorization")).toBe("from-env");
  });

  test.each([
    "http://169.254.170.23/v1/credentials",
    "http://[fd00:ec2::23]/v1/credentials",
    "http://169.254.170.2/v2/credentials/abc",
    "http://127.0.0.1:1338/creds",
    "http://localhost/creds",
    "http://[::1]:8080/creds",
    "https://credentials.example.com/creds",
  ])("full URI %s is accepted", (uri) => {
    expect(containerEndpoint({ AWS_CONTAINER_CREDENTIALS_FULL_URI: uri })).toBe(new URL(uri).href);
  });

  test.each([
    "http://credentials.example.com/creds",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.1/creds",
    "http://127.0.0.1.example.com/creds",
    "https://user:pw@credentials.example.com/creds",
    "ftp://169.254.170.23/creds",
    "not a url",
  ])("full URI %s is rejected at startup", (uri) => {
    expect(() => selectAwsSource(fakeDeps({ AWS_CONTAINER_CREDENTIALS_FULL_URI: uri }).deps)).toThrow(/AWS_CONTAINER_CREDENTIALS_FULL_URI/);
  });

  test("errors do not echo the response body", async () => {
    const files = { [POD_IDENTITY_ENV.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE]: "tok" };
    const denied = fakeDeps(POD_IDENTITY_ENV, () => new Response("secret detail", { status: 403 }), files);
    const err = await selectAwsSource(denied.deps)!.load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toBe("container credential endpoint answered 403");
    const garbage = fakeDeps(POD_IDENTITY_ENV, () => new Response("<html>"), files);
    await expect(selectAwsSource(garbage.deps)!.load()).rejects.toThrow(/not JSON/);
    const partial = fakeDeps(POD_IDENTITY_ENV, () => json({ AccessKeyId: "ASIA" }), files);
    await expect(selectAwsSource(partial.deps)!.load()).rejects.toThrow(/returned no access key/);
    const badExpiry = fakeDeps(POD_IDENTITY_ENV, () => json({ ...CONTAINER_OK, Expiration: "soon" }), files);
    await expect(selectAwsSource(badExpiry.deps)!.load()).rejects.toThrow(/no valid expiration/);
    // Temporary credentials always carry both; without an expiration they would never be renewed.
    const { Expiration: _e, ...noExpiry } = CONTAINER_OK;
    await expect(selectAwsSource(fakeDeps(POD_IDENTITY_ENV, () => json(noExpiry), files).deps)!.load()).rejects.toThrow(/no valid expiration/);
    const { Token: _t, ...noToken } = CONTAINER_OK;
    await expect(selectAwsSource(fakeDeps(POD_IDENTITY_ENV, () => json(noToken), files).deps)!.load()).rejects.toThrow(/no session token/);
  });
});

describe("AWS instance metadata service (IMDSv2)", () => {
  const imds = (call: Call): Response => {
    const path = new URL(call.url).pathname;
    if (call.method === "PUT" && path === "/latest/api/token") return new Response("imds-session");
    if (call.headers.get("x-aws-ec2-metadata-token") !== "imds-session") return new Response("", { status: 401 });
    if (path === "/latest/meta-data/iam/security-credentials/") return new Response("bunten-node-role\n");
    if (path === "/latest/meta-data/iam/security-credentials/bunten-node-role") {
      return json({ Code: "Success", Type: "AWS-HMAC", AccessKeyId: "ASIAIMDS", SecretAccessKey: "imds-secret", Token: "imds-token", Expiration: "2026-01-01T06:00:00Z" });
    }
    return new Response("", { status: 404 });
  };

  test("a session token is requested first, then the role, then its credentials", async () => {
    const t = fakeDeps({}, imds);
    expect(await selectAwsSource(t.deps)!.load()).toEqual({
      accessKeyId: "ASIAIMDS",
      secretAccessKey: "imds-secret",
      sessionToken: "imds-token",
      expiresAt: Date.parse("2026-01-01T06:00:00Z"),
    });
    expect(t.calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      "PUT http://169.254.169.254/latest/api/token",
      "GET http://169.254.169.254/latest/meta-data/iam/security-credentials/",
      "GET http://169.254.169.254/latest/meta-data/iam/security-credentials/bunten-node-role",
    ]);
    expect(t.calls[0]!.headers.get("x-aws-ec2-metadata-token-ttl-seconds")).toBe("21600");
  });

  test("an instance without a role, an unreachable service and a failure code are errors", async () => {
    const noRole = fakeDeps({}, (c) => (c.method === "PUT" ? new Response("s") : new Response("", { status: 404 })));
    await expect(selectAwsSource(noRole.deps)!.load()).rejects.toThrow(/answered 404 \(role name\)/);
    const down = fakeDeps({}, () => {
      throw new Error("connect timeout");
    });
    await expect(selectAwsSource(down.deps)!.load()).rejects.toThrow(/unreachable \(session token\): connect timeout/);
    const failing = fakeDeps({}, (c) => {
      if (c.method === "PUT") return new Response("s");
      return c.url.endsWith("/") ? new Response("role") : json({ Code: "AssumeRoleUnauthorizedAccess" });
    });
    await expect(selectAwsSource(failing.deps)!.load()).rejects.toThrow(/reported AssumeRoleUnauthorizedAccess/);
  });
});

// ----------------------------------------------------------------------- GCP

const TOKEN_OK = { access_token: "ya29.token", expires_in: 3599, token_type: "Bearer" };
const IMPERSONATION_URL = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/bunten@example-project.iam.gserviceaccount.com:generateAccessToken";
const WIF = {
  type: "external_account",
  audience: "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/eks/providers/cluster",
  subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
  token_url: "https://sts.googleapis.com/v1/token",
  credential_source: { file: "/var/run/secrets/tokens/gcp-ksa/token" },
};
const adc = (doc: unknown) => ({ "/adc.json": JSON.stringify(doc) });
const ADC_ENV = { GOOGLE_APPLICATION_CREDENTIALS: "/adc.json", HOME: "/home/nonroot" };

describe("Google credential source selection", () => {
  test("the metadata server is used when there is no credential file (GKE Workload Identity)", async () => {
    const t = fakeDeps({ HOME: "/home/nonroot" }, () => json(TOKEN_OK, 200, { "metadata-flavor": "Google" }));
    const source = await selectGcpSource(t.deps);
    expect(source.name).toBe("metadata");
    expect(await source.load()).toEqual({ token: "ya29.token", expiresAt: T0 + 3_599_000 });
    const call = t.calls[0]!;
    expect(call.url).toBe(
      `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token?scopes=${encodeURIComponent(GCS_SCOPE)}`,
    );
    expect(call.headers.get("metadata-flavor")).toBe("Google");
  });

  test("GCE_METADATA_HOST replaces the host, and an answer without the flavor header is refused", async () => {
    const t = fakeDeps({ HOME: "/h", GCE_METADATA_HOST: "169.254.169.254" }, () => json(TOKEN_OK));
    const source = await selectGcpSource(t.deps);
    await expect(source.load()).rejects.toThrow(/did not come from a Google metadata server/);
    expect(t.calls[0]!.url).toStartWith("http://169.254.169.254/computeMetadata/");
    await expect(selectGcpSource(fakeDeps({ HOME: "/h", GCE_METADATA_HOST: "evil.example/x?" }).deps)).rejects.toThrow(/GCE_METADATA_HOST/);
  });

  test("gcloud's application default credentials file is found under HOME or CLOUDSDK_CONFIG", async () => {
    const user = JSON.stringify({ type: "authorized_user", client_id: "id", client_secret: "secret", refresh_token: "refresh" });
    const home = fakeDeps({ HOME: "/home/dev" }, undefined, { "/home/dev/.config/gcloud/application_default_credentials.json": user });
    expect((await selectGcpSource(home.deps)).name).toBe("authorized_user");
    const sdk = fakeDeps({ HOME: "/home/dev", CLOUDSDK_CONFIG: "/cfg" }, undefined, { "/cfg/application_default_credentials.json": user });
    expect((await selectGcpSource(sdk.deps)).name).toBe("authorized_user");
  });

  test("GOOGLE_APPLICATION_CREDENTIALS must exist and be a supported type", async () => {
    await expect(selectGcpSource(fakeDeps(ADC_ENV).deps)).rejects.toThrow(/GOOGLE_APPLICATION_CREDENTIALS not found: \/adc.json/);
    await expect(selectGcpSource(fakeDeps(ADC_ENV, undefined, { "/adc.json": "{" }).deps)).rejects.toThrow(/is not JSON/);
    await expect(selectGcpSource(fakeDeps(ADC_ENV, undefined, adc({ type: "external_account_authorized_user" })).deps)).rejects.toThrow(
      /unsupported credential type "external_account_authorized_user"/,
    );
    await expect(selectGcpSource(fakeDeps(ADC_ENV, undefined, adc([])).deps)).rejects.toThrow(/not a JSON object/);
  });
});

describe("Google Workload Identity Federation (external_account)", () => {
  test("a file-sourced token is exchanged at the Security Token Service", async () => {
    const t = fakeDeps(ADC_ENV, () => json(TOKEN_OK), { ...adc(WIF), "/var/run/secrets/tokens/gcp-ksa/token": "k8s-sa-jwt\n" });
    const source = await selectGcpSource(t.deps);
    expect(source.name).toBe("external_account");
    expect(await source.load()).toEqual({ token: "ya29.token", expiresAt: T0 + 3_599_000 });
    const call = t.calls[0]!;
    expect(call.url).toBe("https://sts.googleapis.com/v1/token");
    expect(call.method).toBe("POST");
    expect(call.headers.get("authorization")).toBeNull();
    expect(Object.fromEntries(new URLSearchParams(call.body))).toEqual({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      audience: WIF.audience,
      scope: GCS_SCOPE,
      requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
      subject_token: "k8s-sa-jwt",
      subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
    });

    // The projected token is rotated; the next load reads it again.
    t.files["/var/run/secrets/tokens/gcp-ksa/token"] = "rotated-jwt";
    await source.load();
    expect(new URLSearchParams(t.calls[1]!.body).get("subject_token")).toBe("rotated-jwt");
  });

  test("with impersonation the federated token is exchanged for a service account token", async () => {
    const doc = { ...WIF, service_account_impersonation_url: IMPERSONATION_URL };
    const t = fakeDeps(
      ADC_ENV,
      (c) =>
        c.url === IMPERSONATION_URL
          ? json({ accessToken: "ya29.impersonated", expireTime: "2026-01-01T01:00:00Z" })
          : json({ access_token: "federated", expires_in: 3600 }),
      { ...adc(doc), "/var/run/secrets/tokens/gcp-ksa/token": "k8s-sa-jwt" },
    );
    const source = await selectGcpSource(t.deps);
    expect(source.name).toBe("external_account+impersonation");
    expect(await source.load()).toEqual({ token: "ya29.impersonated", expiresAt: Date.parse("2026-01-01T01:00:00Z") });
    expect(new URLSearchParams(t.calls[0]!.body).get("scope")).toBe("https://www.googleapis.com/auth/cloud-platform");
    const call = t.calls[1]!;
    expect(call.method).toBe("POST");
    expect(call.headers.get("authorization")).toBe("Bearer federated");
    expect(JSON.parse(call.body)).toEqual({ scope: [GCS_SCOPE], lifetime: "3600s" });
  });

  test("a JSON file source and a URL source with headers", async () => {
    const fileDoc = { ...WIF, credential_source: { file: "/token.json", format: { type: "json", subject_token_field_name: "id_token" } } };
    const f = fakeDeps(ADC_ENV, () => json(TOKEN_OK), { ...adc(fileDoc), "/token.json": JSON.stringify({ id_token: "from-json" }) });
    await (await selectGcpSource(f.deps)).load();
    expect(new URLSearchParams(f.calls[0]!.body).get("subject_token")).toBe("from-json");

    const urlDoc = {
      ...WIF,
      credential_source: {
        url: "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01",
        headers: { Metadata: "True" },
        format: { type: "json", subject_token_field_name: "access_token" },
      },
    };
    const u = fakeDeps(ADC_ENV, (c) => (c.url.startsWith("http://169.254.169.254/") ? json({ access_token: "azure-token" }) : json(TOKEN_OK)), adc(urlDoc));
    await (await selectGcpSource(u.deps)).load();
    expect(u.calls[0]!.headers.get("metadata")).toBe("True");
    expect(new URLSearchParams(u.calls[1]!.body).get("subject_token")).toBe("azure-token");
  });

  test("the impersonated token lifetime follows the credential file", async () => {
    const doc = { ...WIF, service_account_impersonation_url: IMPERSONATION_URL, service_account_impersonation: { token_lifetime_seconds: 600 } };
    const t = fakeDeps(
      ADC_ENV,
      (c) => (c.url === IMPERSONATION_URL ? json({ accessToken: "ya29.short", expireTime: "2026-01-01T00:10:00Z" }) : json({ access_token: "federated", expires_in: 3600 })),
      { ...adc(doc), "/var/run/secrets/tokens/gcp-ksa/token": "jwt" },
    );
    await (await selectGcpSource(t.deps)).load();
    expect(JSON.parse(t.calls[1]!.body)).toEqual({ scope: [GCS_SCOPE], lifetime: "600s" });
  });

  test("a subject token echoed in an exchange error is removed from the message", async () => {
    const t = fakeDeps(ADC_ENV, (c) => json({ error: "invalid_grant", error_description: `cannot parse ${new URLSearchParams(c.body).get("subject_token")}` }, 400), {
      ...adc(WIF),
      "/var/run/secrets/tokens/gcp-ksa/token": "very-secret-jwt",
    });
    const err = await (await selectGcpSource(t.deps)).load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toBe("security token exchange failed: 400 invalid_grant: cannot parse [redacted]");
  });

  test("secrets echoed in an encoded form, or sent in a header, are removed too", async () => {
    const subject = "tok+en/with=chars&more<";
    const doc = { ...WIF, client_id: "client-id", client_secret: "client-secret-value" };
    const t = fakeDeps(
      ADC_ENV,
      (c) =>
        json(
          {
            error: "invalid_grant",
            // As it was sent in the form, percent-encoded, and the header's secret in both of its forms.
            error_description: `raw ${c.body.split("subject_token=")[1]!.split("&")[0]} pct ${encodeURIComponent(subject)} sec client-secret-value hdr ${c.headers.get("authorization")!.slice(6)}`,
          },
          400,
        ),
      { ...adc(doc), "/var/run/secrets/tokens/gcp-ksa/token": subject },
    );
    const err = await (await selectGcpSource(t.deps)).load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toBe("security token exchange failed: 400 invalid_grant: raw [redacted] pct [redacted] sec [redacted] hdr [redacted]");
  });

  test("redact removes a secret that contains an encoded form of another", () => {
    const refresh = "abc/defgh";
    const secret = "prefix-abc%2Fdefgh-suffix";
    expect(redact(`echo ${secret} and ${refresh}`, [refresh, secret])).toBe("echo [redacted] and [redacted]");
    expect(redact("short ones stay: abc", ["abc", undefined])).toBe("short ones stay: abc");
  });

  test("an XML-escaped token in an STS error is removed", async () => {
    const t = fakeDeps(IRSA_ENV, () => new Response("<Error><Code>InvalidIdentityToken</Code><Message>bad a&amp;b&lt;c-token-value</Message></Error>", { status: 400 }), {
      [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "a&b<c-token-value",
    });
    const err = await selectAwsSource(t.deps)!.load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toBe("sts:AssumeRoleWithWebIdentity failed: 400 InvalidIdentityToken: bad [redacted]");
  });

  test("client_id and client_secret are sent as basic authentication", async () => {
    const t = fakeDeps(ADC_ENV, () => json(TOKEN_OK), { ...adc({ ...WIF, client_id: "cid", client_secret: "cs" }), "/var/run/secrets/tokens/gcp-ksa/token": "jwt" });
    await (await selectGcpSource(t.deps)).load();
    expect(t.calls[0]!.headers.get("authorization")).toBe(`Basic ${btoa("cid:cs")}`);
  });

  test.each([
    [{ token_url: "https://sts.example.com/v1/token" }, /token_url must be an https URL on googleapis.com/],
    [{ token_url: "http://sts.googleapis.com/v1/token" }, /token_url must be an https URL/],
    [{ token_url: "https://sts.googleapis.com.example.com/v1/token" }, /token_url must be an https URL/],
    [{ service_account_impersonation_url: "https://example.com/generateAccessToken" }, /service_account_impersonation_url must be an https URL/],
    [{ credential_source: { environment_id: "aws1", regional_cred_verification_url: "https://sts.amazonaws.com" } }, /unsupported credential_source \(AWS\)/],
    [{ credential_source: { executable: { command: "/bin/token" } } }, /unsupported credential_source \(executable\)/],
    [{ credential_source: { file: "/t", format: { type: "xml" } } }, /unsupported credential_source.format.type/],
    [{ credential_source: undefined }, /missing credential_source/],
    [{ workforce_pool_user_project: "p" }, /workforce pools/],
    [{ audience: "//iam.googleapis.com/locations/global/workforcePools/pool/providers/p" }, /workforce pools/],
    [{ service_account_impersonation: { token_lifetime_seconds: 60 } }, /token_lifetime_seconds must be an integer from 600 to 43200/],
    [{ service_account_impersonation: { token_lifetime_seconds: "600" } }, /token_lifetime_seconds/],
    [{ audience: undefined }, /missing audience/],
  ])("a credential file with %o is rejected", async (override, message) => {
    const t = fakeDeps(ADC_ENV, undefined, adc({ ...WIF, ...override }));
    await expect(selectGcpSource(t.deps)).rejects.toThrow(message);
    expect(t.calls.length).toBe(0);
  });

  test("an exchange error reports the error code, not the subject token", async () => {
    const t = fakeDeps(ADC_ENV, () => json({ error: "invalid_target", error_description: "The target service indicated by the audience is invalid." }, 400), {
      ...adc(WIF),
      "/var/run/secrets/tokens/gcp-ksa/token": "very-secret-jwt",
    });
    const err = await (await selectGcpSource(t.deps)).load().then(
      () => null,
      (e: Error) => e,
    );
    expect(err!.message).toContain("security token exchange failed: 400 invalid_target: The target service");
    expect(err!.message).not.toContain("very-secret-jwt");
  });

  test("an impersonation error reports the API status", async () => {
    const doc = { ...WIF, service_account_impersonation_url: IMPERSONATION_URL };
    const t = fakeDeps(
      ADC_ENV,
      (c) => (c.url === IMPERSONATION_URL ? json({ error: { code: 403, status: "PERMISSION_DENIED", message: "Permission 'iam.serviceAccounts.getAccessToken' denied" } }, 403) : json(TOKEN_OK)),
      { ...adc(doc), "/var/run/secrets/tokens/gcp-ksa/token": "jwt" },
    );
    await expect((await selectGcpSource(t.deps)).load()).rejects.toThrow(/service account impersonation failed: 403 PERMISSION_DENIED: Permission/);
  });
});

describe("Google service account key, refresh token and impersonation files", () => {
  test("a service account key signs a JWT that the token endpoint can verify", async () => {
    const pair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64");
    const pem = `-----BEGIN PRIVATE KEY-----\n${pkcs8.match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
    const key = { type: "service_account", client_email: "bunten@example-project.iam.gserviceaccount.com", private_key: pem, private_key_id: "kid-1" };
    const t = fakeDeps(ADC_ENV, () => json(TOKEN_OK), adc(key));

    const source = await selectGcpSource(t.deps);
    expect(source.name).toBe("service_account");
    expect((await source.load()).token).toBe("ya29.token");

    const call = t.calls[0]!;
    expect(call.url).toBe("https://oauth2.googleapis.com/token");
    const form = new URLSearchParams(call.body);
    expect(form.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:jwt-bearer");
    const [h, c, s] = form.get("assertion")!.split(".") as [string, string, string];
    expect(JSON.parse(Buffer.from(h, "base64url").toString())).toEqual({ alg: "RS256", typ: "JWT", kid: "kid-1" });
    expect(JSON.parse(Buffer.from(c, "base64url").toString())).toEqual({
      iss: key.client_email,
      scope: GCS_SCOPE,
      aud: "https://oauth2.googleapis.com/token",
      iat: T0 / 1000,
      exp: T0 / 1000 + 3600,
    });
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pair.publicKey, Buffer.from(s, "base64url"), new TextEncoder().encode(`${h}.${c}`));
    expect(valid).toBe(true);
  });

  test("a broken private key and a foreign token_uri are errors", async () => {
    const key = { type: "service_account", client_email: "a@b.iam.gserviceaccount.com", private_key: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" };
    await expect((await selectGcpSource(fakeDeps(ADC_ENV, undefined, adc(key)).deps)).load()).rejects.toThrow(/private_key is not a PKCS#8 RSA key/);
    await expect(selectGcpSource(fakeDeps(ADC_ENV, undefined, adc({ ...key, token_uri: "https://example.com/token" })).deps)).rejects.toThrow(/token_uri must be an https URL/);
  });

  test("an authorized_user file exchanges its refresh token", async () => {
    const t = fakeDeps(ADC_ENV, () => json(TOKEN_OK), adc({ type: "authorized_user", client_id: "id", client_secret: "secret", refresh_token: "refresh" }));
    expect((await (await selectGcpSource(t.deps)).load()).token).toBe("ya29.token");
    expect(t.calls[0]!.url).toBe("https://oauth2.googleapis.com/token");
    expect(Object.fromEntries(new URLSearchParams(t.calls[0]!.body))).toEqual({
      grant_type: "refresh_token",
      client_id: "id",
      client_secret: "secret",
      refresh_token: "refresh",
    });
  });

  test("an impersonated_service_account file impersonates with its source credentials", async () => {
    const doc = {
      type: "impersonated_service_account",
      service_account_impersonation_url: IMPERSONATION_URL,
      delegates: ["projects/-/serviceAccounts/hop@example-project.iam.gserviceaccount.com"],
      source_credentials: { type: "authorized_user", client_id: "id", client_secret: "secret", refresh_token: "refresh" },
    };
    const t = fakeDeps(
      ADC_ENV,
      (c) => (c.url === IMPERSONATION_URL ? json({ accessToken: "ya29.impersonated", expireTime: "2026-01-01T01:00:00Z" }) : json({ access_token: "user-token", expires_in: 3600 })),
      adc(doc),
    );
    const source = await selectGcpSource(t.deps);
    expect(source.name).toBe("impersonated_service_account(authorized_user)");
    expect((await source.load()).token).toBe("ya29.impersonated");
    expect(t.calls[1]!.headers.get("authorization")).toBe("Bearer user-token");
    expect(JSON.parse(t.calls[1]!.body)).toEqual({ scope: [GCS_SCOPE], lifetime: "3600s", delegates: doc.delegates });
  });

  test("a token answer without a token or a lifetime is an error", async () => {
    const user = adc({ type: "authorized_user", client_id: "id", client_secret: "secret", refresh_token: "refresh" });
    await expect((await selectGcpSource(fakeDeps(ADC_ENV, () => json({ expires_in: 3600 }), user).deps)).load()).rejects.toThrow(/returned no access token/);
    await expect((await selectGcpSource(fakeDeps(ADC_ENV, () => json({ access_token: "t" }), user).deps)).load()).rejects.toThrow(/returned no token lifetime/);
    await expect((await selectGcpSource(fakeDeps(ADC_ENV, () => new Response("oops", { status: 502 }), user).deps)).load()).rejects.toThrow(/refresh token request failed: 502/);
  });
});

// ------------------------------------------------------------------ storage

const bytes = (s: string) => new Blob([new TextEncoder().encode(s)]);

describe("gcs storage (against a fake XML API endpoint)", () => {
  function fakeGcs(opts: { rejectTokens?: Set<string> } = {}) {
    const objects = new Map<string, Uint8Array>();
    const server = fakeUpstream(async (req, path) => {
      const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
      if (token === "" || opts.rejectTokens?.has(token)) return new Response("<Error><Code>AuthenticationRequired</Code></Error>", { status: 401 });
      const key = decodeURIComponent(path.replace(/^\/my-bucket\//, ""));
      if (req.method === "PUT") {
        const body = new Uint8Array(await req.arrayBuffer());
        if (req.headers.get("x-goog-if-generation-match") === "0" && objects.has(key)) {
          return new Response("<Error><Code>PreconditionFailed</Code></Error>", { status: 412 });
        }
        objects.set(key, body);
        return new Response("", { status: 200 });
      }
      const o = objects.get(key);
      if (!o) return new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
      return new Response(o, { headers: { "content-length": String(o.byteLength) } });
    });
    return { server, objects };
  }

  function tokens(list: string[]) {
    const state = { issued: 0, invalidated: 0 };
    let current: string | null = null;
    return {
      state,
      credentials: {
        describe: async () => "test",
        token: async () => (current ??= list[Math.min(state.issued++, list.length - 1)]!),
        invalidate: () => {
          state.invalidated++;
          current = null;
        },
      },
    };
  }

  test("put-if-absent uses a generation precondition and maps 412 to false; get streams", async () => {
    const { server, objects } = fakeGcs();
    try {
      const st = new GcsStorage({ bucket: "my-bucket", prefix: "cache/", endpoint: server.url, credentials: tokens(["tok"]).credentials });
      const key = "npm/tarballs/@types/node/node-20.1.0+build.tgz";
      expect(await st.get(key)).toBeNull();
      expect(await st.putIfAbsent(key, bytes("one"), "application/octet-stream")).toBe(true);
      expect(await st.putIfAbsent(key, bytes("two"), "application/octet-stream")).toBe(false);
      expect([...objects.keys()]).toEqual([`cache/${key}`]);

      const puts = server.requests.filter((r) => r.method === "PUT");
      expect(puts.length).toBe(2);
      for (const p of puts) {
        expect(p.path).toBe("/my-bucket/cache/npm/tarballs/%40types/node/node-20.1.0%2Bbuild.tgz");
        expect(p.headers.get("authorization")).toBe("Bearer tok");
        expect(p.headers.get("x-goog-if-generation-match")).toBe("0");
        expect(p.headers.get("content-type")).toBe("application/octet-stream");
        expect(p.headers.get("content-length")).toBe("3");
        expect(p.headers.get("transfer-encoding")).toBeNull();
      }

      const o = await st.get(key);
      expect(o!.size).toBe(3);
      expect(o!.body).toBeInstanceOf(ReadableStream);
      expect(await new Response(o!.body).text()).toBe("one");
      expect(st.kind).toBe("gcs");
      expect("presignGet" in st).toBe(false);
      expect(await st.checkCredentials()).toBe("test");
    } finally {
      server.stop();
    }
  });

  test("a rejected token is replaced once and the request is sent again", async () => {
    const { server } = fakeGcs({ rejectTokens: new Set(["revoked"]) });
    try {
      const t = tokens(["revoked", "good"]);
      const st = new GcsStorage({ bucket: "my-bucket", endpoint: server.url, credentials: t.credentials });
      expect(await st.putIfAbsent("go/m/@v/v1.0.0.zip", bytes("zip"), "application/zip")).toBe(true);
      expect(t.state.invalidated).toBe(1);
      expect(server.requests.map((r) => r.headers.get("authorization"))).toEqual(["Bearer revoked", "Bearer good"]);
      expect(await new Response((await st.get("go/m/@v/v1.0.0.zip"))!.body).text()).toBe("zip");
    } finally {
      server.stop();
    }
  });

  test("a token that stays rejected, and other failures, are errors", async () => {
    const { server } = fakeGcs({ rejectTokens: new Set(["revoked"]) });
    const denied = fakeUpstream(() => new Response("<Error><Code>AccessDenied</Code><Message>no</Message></Error>", { status: 403 }));
    try {
      const st = new GcsStorage({ bucket: "my-bucket", endpoint: server.url, credentials: tokens(["revoked"]).credentials });
      await expect(st.get("go/m/@v/v1.0.0.zip")).rejects.toThrow("GCS GET failed: 401 AuthenticationRequired");
      const forbidden = new GcsStorage({ bucket: "my-bucket", endpoint: denied.url, credentials: tokens(["tok"]).credentials });
      await expect(forbidden.putIfAbsent("go/m/@v/v1.0.0.zip", bytes("x"), "application/zip")).rejects.toThrow("GCS conditional PUT failed: 403 AccessDenied");
      await expect(forbidden.get("../escape")).rejects.toThrow(/unsafe storage key/);
    } finally {
      server.stop();
      denied.stop();
    }
  });

  test("a missing bucket is an error, not a miss", async () => {
    const gone = fakeUpstream(() => new Response("<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist.</Message></Error>", { status: 404 }));
    const bare = fakeUpstream(() => new Response("not here", { status: 404 }));
    try {
      const st = new GcsStorage({ bucket: "my-bucket", endpoint: gone.url, credentials: tokens(["tok"]).credentials });
      await expect(st.get("go/m/@v/v1.0.0.zip")).rejects.toThrow("GCS GET failed: 404 NoSuchBucket");
      // A 404 without an error code (not Cloud Storage itself) is still a miss. Of a body only 8 KiB are looked at,
      // and a longer one that shows no complete code there is an error, not "no code": the code may be cut off
      // anywhere, or come later.
      for (const padding of [8 * 1024 - 10, 8 * 1024 - 2, 8 * 1024, 100_000]) {
        const cut = fakeUpstream(() => new Response("<Error>" + " ".repeat(padding - 7) + "<Code>NoSuchBucket</Code></Error>", { status: 404 }));
        try {
          const st3 = new GcsStorage({ bucket: "my-bucket", endpoint: cut.url, credentials: tokens(["tok"]).credentials });
          await expect(st3.get("go/m/@v/v1.0.0.zip")).rejects.toThrow("GCS GET failed: 404 unreadable");
        } finally {
          cut.stop();
        }
      }
      // A body of exactly the limit was seen whole.
      const full = fakeUpstream(() => new Response("x".repeat(8 * 1024), { status: 404 }));
      try {
        const st4 = new GcsStorage({ bucket: "my-bucket", endpoint: full.url, credentials: tokens(["tok"]).credentials });
        expect(await st4.get("go/m/@v/v1.0.0.zip")).toBeNull();
      } finally {
        full.stop();
      }
      const st2 = new GcsStorage({ bucket: "my-bucket", endpoint: bare.url, credentials: tokens(["tok"]).credentials });
      expect(await st2.get("go/m/@v/v1.0.0.zip")).toBeNull();
    } finally {
      gone.stop();
      bare.stop();
    }
  });

  test.each(["../other-bucket/", "a/../b/", "./a/", "/abs/", "a//b/", "a?x=1/", "a#b/", "a b/", "a%2e%2e/"])("prefix %p is rejected", (prefix) => {
    expect(() => new GcsStorage({ bucket: "my-bucket", prefix, credentials: tokens(["tok"]).credentials })).toThrow(/invalid GCS prefix/);
  });

  test.each(["", "bunten/", "bunten", "team-a/cache_v1/"])("prefix %p is accepted", (prefix) => {
    expect(new GcsStorage({ bucket: "my-bucket", prefix, credentials: tokens(["tok"]).credentials }).kind).toBe("gcs");
  });

  test("the endpoint must be https, or http on loopback, because it receives the token", () => {
    const credentials = tokens(["tok"]).credentials;
    for (const endpoint of ["http://gcs-emulator.ci.svc:4443", "http://storage.googleapis.com", "ftp://storage.googleapis.com"]) {
      expect(() => new GcsStorage({ bucket: "my-bucket", endpoint, credentials })).toThrow(/the GCS endpoint must be an https URL/);
    }
    expect(new GcsStorage({ bucket: "my-bucket", endpoint: "http://localhost:4443/", credentials }).kind).toBe("gcs");
    expect(new GcsStorage({ bucket: "my-bucket", endpoint: "https://storage.me-central2.rep.googleapis.com", credentials }).kind).toBe("gcs");
  });

  test("an invalid bucket name is rejected", () => {
    const credentials = tokens(["tok"]).credentials;
    expect(() => new GcsStorage({ bucket: "My/Bucket", credentials })).toThrow(/invalid GCS bucket name/);
    expect(() => new GcsStorage({ bucket: "a", credentials })).toThrow(/invalid GCS bucket name/);
  });
});

describe("s3 storage with temporary credentials", () => {
  test("requests are signed with the provider's session token, and new credentials replace the old", async () => {
    const objects = new Map<string, Uint8Array>();
    const s3 = fakeUpstream(async (req, path) => {
      const key = decodeURIComponent(path.replace(/^\/bucket\//, ""));
      if (req.method === "PUT") {
        objects.set(key, new Uint8Array(await req.arrayBuffer()));
        return new Response("", { status: 200, headers: { etag: '"x"' } });
      }
      const o = objects.get(key);
      if (!o) return new Response("<Error><Code>NoSuchKey</Code></Error>", { status: 404 });
      return new Response(req.method === "HEAD" ? null : o, {
        headers: { "content-length": String(o.byteLength), etag: '"x"', "last-modified": new Date().toUTCString() },
      });
    });
    try {
      let current: AwsCredentials = { accessKeyId: "ASIAFIRST", secretAccessKey: "s1", sessionToken: "session-1", expiresAt: T0 + 3_600_000 };
      const st = new S3Storage({ bucket: "bucket", endpoint: s3.url, region: "us-east-1", credentials: { name: "container", get: async () => current } });

      // Nothing was loaded yet, so there is nothing to presign with.
      expect(() => st.presignGet("go/m/@v/v1.0.0.zip", 60)).toThrow(/not loaded yet/);
      expect(await st.checkCredentials()).toBe("container");

      expect(await st.putIfAbsent("go/m/@v/v1.0.0.zip", bytes("one"), "application/zip")).toBe(true);
      const put = new URL(st.presignGet("go/m/@v/v1.0.0.zip", 60));
      expect(put.searchParams.get("X-Amz-Security-Token")).toBe("session-1");
      expect(put.searchParams.get("X-Amz-Credential")).toStartWith("ASIAFIRST/");
      expect(await new Response((await st.get("go/m/@v/v1.0.0.zip"))!.body).text()).toBe("one");
      const signed = s3.requests.filter((r) => r.method !== "PUT");
      expect(signed.length).toBeGreaterThan(0);
      for (const r of signed) {
        expect(r.headers.get("x-amz-security-token")).toBe("session-1");
        expect(r.headers.get("authorization")).toContain("Credential=ASIAFIRST/");
      }

      current = { accessKeyId: "ASIASECOND", secretAccessKey: "s2", sessionToken: "session-2", expiresAt: T0 + 7_200_000 };
      const before = s3.requests.length;
      await st.get("go/m/@v/v1.0.0.zip");
      for (const r of s3.requests.slice(before)) {
        expect(r.headers.get("x-amz-security-token")).toBe("session-2");
        expect(r.headers.get("authorization")).toContain("Credential=ASIASECOND/");
      }
      expect(new URL(st.presignGet("go/m/@v/v1.0.0.zip", 60)).searchParams.get("X-Amz-Security-Token")).toBe("session-2");
    } finally {
      s3.stop();
    }
  });

  test("static keys are reported as such", async () => {
    const st = new S3Storage({ bucket: "bucket", endpoint: "http://127.0.0.1:1", region: "us-east-1", accessKeyId: "AKIA", secretAccessKey: "s" });
    expect(await st.checkCredentials()).toBe("static keys");
  });
});

describe("storage selection", () => {
  const storageConfig = (env: Record<string, string>) => loadConfig(env).storage;

  test("s3 picks its credential source from the environment", async () => {
    const pod = fakeDeps(POD_IDENTITY_ENV, () => json(CONTAINER_OK), { [POD_IDENTITY_ENV.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE]: "jwt" });
    const st = createStorage(storageConfig({ BUNTEN_STORAGE: "s3", BUNTEN_S3_BUCKET: "bucket", BUNTEN_S3_REGION: "ap-northeast-1" }), pod.deps);
    expect(st.kind).toBe("s3");
    expect(await st.checkCredentials!()).toBe("container");
    // The second check reuses the cached credentials.
    await st.checkCredentials!();
    expect(pod.calls.length).toBe(1);

    const irsa = fakeDeps({ ...IRSA_ENV, AWS_REGION: "" }, () => new Response(STS_OK), { [IRSA_ENV.AWS_WEB_IDENTITY_TOKEN_FILE]: "tok" });
    const st2 = createStorage(storageConfig({ BUNTEN_STORAGE: "s3", BUNTEN_S3_BUCKET: "bucket", BUNTEN_S3_REGION: "eu-central-1" }), irsa.deps);
    expect(await st2.checkCredentials!()).toBe("web-identity");
    // The storage region is used for STS when AWS_REGION is not set.
    expect(irsa.calls[0]!.url).toBe("https://sts.eu-central-1.amazonaws.com/");

    const keys = fakeDeps({ AWS_ACCESS_KEY_ID: "AKIA", AWS_SECRET_ACCESS_KEY: "s" });
    const st3 = createStorage(storageConfig({ BUNTEN_STORAGE: "s3", BUNTEN_S3_BUCKET: "bucket", BUNTEN_S3_REGION: "us-east-1" }), keys.deps);
    expect(await st3.checkCredentials!()).toBe("environment");
    expect(keys.calls.length).toBe(0);
  });

  test("gcs needs a bucket and resolves its credentials on first use", async () => {
    expect(() => createStorage(storageConfig({ BUNTEN_STORAGE: "gcs" }), fakeDeps({}).deps)).toThrow(/BUNTEN_GCS_BUCKET is required/);

    const t = fakeDeps({ HOME: "/home/nonroot" }, () => json(TOKEN_OK, 200, { "metadata-flavor": "Google" }));
    const st = createStorage(storageConfig({ BUNTEN_STORAGE: "gcs", BUNTEN_GCS_BUCKET: "my-bucket", BUNTEN_GCS_PREFIX: "cache/" }), t.deps);
    expect(st.kind).toBe("gcs");
    expect(t.calls.length).toBe(0);
    expect(await st.checkCredentials!()).toBe("metadata");
    expect(t.calls.length).toBe(1);

    // A missing credential file is reported, and found once it appears.
    const late = fakeDeps(ADC_ENV, () => json(TOKEN_OK));
    const st2 = createStorage(storageConfig({ BUNTEN_STORAGE: "gcs", BUNTEN_GCS_BUCKET: "my-bucket" }), late.deps);
    await expect(st2.checkCredentials!()).rejects.toThrow(/GOOGLE_APPLICATION_CREDENTIALS not found/);
    late.files["/adc.json"] = JSON.stringify({ type: "authorized_user", client_id: "id", client_secret: "secret", refresh_token: "refresh" });
    late.clock.now += 6_000;
    expect(await st2.checkCredentials!()).toBe("authorized_user");
  });

  test("the storage kind is validated", () => {
    expect(() => loadConfig({ BUNTEN_STORAGE: "azure" })).toThrow(/memory, fs, s3 or gcs/);
    expect(loadConfig({ BUNTEN_STORAGE: "gcs", BUNTEN_GCS_BUCKET: "b" }).storage.gcs).toEqual({ bucket: "b", prefix: "", endpoint: undefined });
    expect(loadConfig({ BUNTEN_GCS_ENDPOINT: "http://127.0.0.1:4443/" }).storage.gcs.endpoint).toBe("http://127.0.0.1:4443");
  });
});
