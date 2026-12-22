/**
 * AWS credentials for the S3 backend, without the AWS SDK.
 *
 * One source is chosen at startup from the environment, in this order:
 *   1. static keys (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, or Bun's S3_*
 *      names): left to Bun's S3 client, no provider is created;
 *   2. web identity (AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN): IAM roles for
 *      service accounts on EKS, or any OIDC federation. Calls
 *      sts:AssumeRoleWithWebIdentity, which needs no signature;
 *   3. container credentials (AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or
 *      AWS_CONTAINER_CREDENTIALS_FULL_URI): EKS Pod Identity and ECS task roles;
 *   4. the EC2 instance metadata service, IMDSv2 only.
 *
 * Every source must answer with a session token and an expiration: these are
 * temporary credentials, and one without an expiration would never be renewed.
 *
 * Not supported: shared config and credentials files, profiles, SSO,
 * credential_process, and IMDSv1. The regional STS endpoint is built for the
 * `aws` and `aws-cn` partitions; set AWS_ENDPOINT_URL_STS for any other.
 */

import { credentialFetch, readRequired, redact, secureUrl, type CredentialDeps, type Expiring } from "./refresh.ts";

export interface AwsCredentials extends Expiring {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface AwsCredentialSource {
  /** Short name for logs: "web-identity", "container" or "imds". */
  readonly name: string;
  load(): Promise<AwsCredentials>;
}

const TIMEOUT_MS = 5_000;
/** IMDS is tried last and is often unreachable from a pod, so it fails fast. */
const IMDS_TIMEOUT_MS = 2_000;
const ECS_HOST = "http://169.254.170.2";
/** Hosts a plain-http container credential endpoint may have: ECS, and EKS Pod Identity over IPv4 and IPv6. */
const CONTAINER_HTTP_HOSTS = new Set(["169.254.170.2", "169.254.170.23", "[fd00:ec2::23]", "localhost", "[::1]"]);

function set(v: string | undefined): v is string {
  return v !== undefined && v !== "";
}

/**
 * Choose the credential source. Returns null when static keys are present and
 * Bun's S3 client should read them itself.
 */
export function selectAwsSource(deps: CredentialDeps, opts: { region?: string } = {}): AwsCredentialSource | null {
  const env = deps.env;
  const hasKeys =
    (set(env.S3_ACCESS_KEY_ID) || set(env.AWS_ACCESS_KEY_ID)) && (set(env.S3_SECRET_ACCESS_KEY) || set(env.AWS_SECRET_ACCESS_KEY));
  if (hasKeys) return null;
  if (set(env.AWS_WEB_IDENTITY_TOKEN_FILE) && set(env.AWS_ROLE_ARN)) return webIdentity(deps, opts.region);
  if (set(env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI) || set(env.AWS_CONTAINER_CREDENTIALS_FULL_URI)) return container(deps);
  if ((env.AWS_EC2_METADATA_DISABLED ?? "").toLowerCase() !== "true") return imds(deps);
  throw new Error(
    "no AWS credentials: set static keys, AWS_WEB_IDENTITY_TOKEN_FILE and AWS_ROLE_ARN, or a container credentials URI " +
      "(the instance metadata service is disabled by AWS_EC2_METADATA_DISABLED)",
  );
}

// ------------------------------------------------------------- web identity

function stsEndpoint(env: CredentialDeps["env"], region: string | undefined): string {
  // The web identity token is posted to this endpoint.
  if (set(env.AWS_ENDPOINT_URL_STS)) return secureUrl(env.AWS_ENDPOINT_URL_STS, "AWS_ENDPOINT_URL_STS");
  const r = [region, env.AWS_REGION, env.AWS_DEFAULT_REGION].find(set);
  if (r === undefined) return "https://sts.amazonaws.com";
  if (!/^[a-z0-9-]+$/.test(r)) throw new Error(`invalid AWS region: ${JSON.stringify(r)}`);
  return `https://sts.${r}.amazonaws.com${r.startsWith("cn-") ? ".cn" : ""}`;
}

function xmlField(xml: string, name: string): string | null {
  const m = new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml);
  return m ? m[1]!.trim() : null;
}

function webIdentity(deps: CredentialDeps, region: string | undefined): AwsCredentialSource {
  const env = deps.env;
  const endpoint = stsEndpoint(env, region);
  const roleArn = env.AWS_ROLE_ARN!;
  const tokenFile = env.AWS_WEB_IDENTITY_TOKEN_FILE!;
  const sessionName = set(env.AWS_ROLE_SESSION_NAME) ? env.AWS_ROLE_SESSION_NAME : "bunten";
  if (!/^[\w+=,.@-]{2,64}$/.test(sessionName)) throw new Error("AWS_ROLE_SESSION_NAME must be 2 to 64 characters of [A-Za-z0-9_+=,.@-]");

  return {
    name: "web-identity",
    async load() {
      // The token file is rotated by the kubelet, so it is read on every load.
      const token = await readRequired(deps, tokenFile, "AWS_WEB_IDENTITY_TOKEN_FILE");
      const body = new URLSearchParams({
        Action: "AssumeRoleWithWebIdentity",
        Version: "2011-06-15",
        RoleArn: roleArn,
        RoleSessionName: sessionName,
        WebIdentityToken: token,
      });
      const res = await credentialFetch(
        deps,
        `${endpoint}/`,
        { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: body.toString() },
        TIMEOUT_MS,
      );
      const xml = await res.text();
      if (!res.ok) {
        const detail = [xmlField(xml, "Code"), xmlField(xml, "Message")].filter(Boolean).join(": ");
        throw new Error(`sts:AssumeRoleWithWebIdentity failed: ${res.status} ${redact(detail, [token]).slice(0, 300)}`);
      }
      return parse(
        {
          AccessKeyId: xmlField(xml, "AccessKeyId"),
          SecretAccessKey: xmlField(xml, "SecretAccessKey"),
          Token: xmlField(xml, "SessionToken"),
          Expiration: xmlField(xml, "Expiration"),
        },
        "sts:AssumeRoleWithWebIdentity",
      );
    },
  };
}

// ---------------------------------------------------- container credentials

/** Resolve and check the container credential endpoint. */
export function containerEndpoint(env: CredentialDeps["env"]): string {
  // The relative URI wins when both are set, as in the AWS SDKs.
  if (set(env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI)) {
    const rel = env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI;
    if (!rel.startsWith("/")) throw new Error("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must start with /");
    return ECS_HOST + rel;
  }
  const full = env.AWS_CONTAINER_CREDENTIALS_FULL_URI!;
  let u: URL;
  try {
    u = new URL(full);
  } catch {
    throw new Error("AWS_CONTAINER_CREDENTIALS_FULL_URI is not a URL");
  }
  if (u.username !== "" || u.password !== "") throw new Error("AWS_CONTAINER_CREDENTIALS_FULL_URI must not carry credentials");
  if (u.protocol === "https:") return u.href;
  // Over plain http the authorization token would travel unprotected, so only
  // the node-local endpoints of ECS and EKS, and loopback, are accepted.
  const loopback = /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(u.hostname);
  if (u.protocol === "http:" && (loopback || CONTAINER_HTTP_HOSTS.has(u.hostname))) return u.href;
  throw new Error(`AWS_CONTAINER_CREDENTIALS_FULL_URI must be https, or http to a loopback, ECS or EKS Pod Identity address (got ${u.protocol}//${u.host})`);
}

function container(deps: CredentialDeps): AwsCredentialSource {
  const env = deps.env;
  const url = containerEndpoint(env);
  return {
    name: "container",
    async load() {
      const headers: Record<string, string> = {};
      // EKS Pod Identity sets the token file; it is rotated, so it is read on every load.
      const token = set(env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE)
        ? await readRequired(deps, env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE, "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
        : env.AWS_CONTAINER_AUTHORIZATION_TOKEN;
      if (set(token)) {
        if (/[\r\n]/.test(token)) throw new Error("the container authorization token contains a line break");
        headers.authorization = token;
      }
      const res = await credentialFetch(deps, url, { method: "GET", headers }, TIMEOUT_MS);
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`container credential endpoint answered ${res.status}`);
      }
      return parse(await json(res, "container credential endpoint"), "container credential endpoint");
    },
  };
}

// -------------------------------------------------------------------- IMDS

function imds(deps: CredentialDeps): AwsCredentialSource {
  const env = deps.env;
  const base = (set(env.AWS_EC2_METADATA_SERVICE_ENDPOINT) ? env.AWS_EC2_METADATA_SERVICE_ENDPOINT : "http://169.254.169.254").replace(/\/+$/, "");
  const path = "/latest/meta-data/iam/security-credentials/";
  return {
    name: "imds",
    async load() {
      const text = async (url: string, init: RequestInit, what: string): Promise<string> => {
        let res: Response;
        try {
          res = await credentialFetch(deps, url, init, IMDS_TIMEOUT_MS);
        } catch (e) {
          throw new Error(`instance metadata service unreachable (${what}): ${e instanceof Error ? e.message : String(e)}`);
        }
        if (!res.ok) {
          await res.body?.cancel().catch(() => {});
          throw new Error(`instance metadata service answered ${res.status} (${what})`);
        }
        return (await res.text()).trim();
      };
      const session = await text(`${base}/latest/api/token`, { method: "PUT", headers: { "x-aws-ec2-metadata-token-ttl-seconds": "21600" } }, "session token");
      const headers = { "x-aws-ec2-metadata-token": session };
      const role = (await text(base + path, { method: "GET", headers }, "role name")).split("\n")[0]!.trim();
      if (!/^[\w+=,.@-]+$/.test(role)) throw new Error("instance metadata service returned no usable role name");
      const body = await text(base + path + role, { method: "GET", headers }, "role credentials");
      let doc: unknown;
      try {
        doc = JSON.parse(body);
      } catch {
        throw new Error("instance metadata service returned credentials that are not JSON");
      }
      const code = (doc as { Code?: unknown }).Code;
      if (code !== undefined && code !== "Success") throw new Error(`instance metadata service reported ${String(code).slice(0, 100)}`);
      return parse(doc, "instance metadata service");
    },
  };
}

// ----------------------------------------------------------------- parsing

async function json(res: Response, what: string): Promise<unknown> {
  try {
    return await res.json();
  } catch {
    throw new Error(`${what} returned a body that is not JSON`);
  }
}

/** Turn a credential document into credentials. Messages never include the document. */
function parse(doc: unknown, what: string): AwsCredentials {
  const d = (doc ?? {}) as Record<string, unknown>;
  const accessKeyId = d.AccessKeyId;
  const secretAccessKey = d.SecretAccessKey;
  const sessionToken = d.Token ?? d.SessionToken;
  const expiration = d.Expiration;
  if (typeof accessKeyId !== "string" || accessKeyId === "" || typeof secretAccessKey !== "string" || secretAccessKey === "") {
    throw new Error(`${what} returned no access key`);
  }
  if (typeof sessionToken !== "string" || sessionToken === "") throw new Error(`${what} returned no session token`);
  const expiresAt = typeof expiration === "string" ? Date.parse(expiration) : Number.NaN;
  if (Number.isNaN(expiresAt)) throw new Error(`${what} returned no valid expiration`);
  return { accessKeyId, secretAccessKey, sessionToken, expiresAt };
}
