/**
 * Google access tokens for the GCS backend, without a Google SDK.
 *
 * This follows Application Default Credentials:
 *   1. the file named by GOOGLE_APPLICATION_CREDENTIALS;
 *   2. gcloud's application_default_credentials.json, if it exists;
 *   3. the metadata server: GCE, Cloud Run, and GKE with Workload Identity
 *      Federation for GKE.
 *
 * Credential file types:
 *   - external_account: Workload Identity Federation. The subject token is read
 *     from a file or a URL and exchanged at the Security Token Service, with
 *     optional service account impersonation;
 *   - service_account: a key file; a signed JWT is exchanged for a token;
 *   - authorized_user: a refresh token (gcloud auth application-default login);
 *   - impersonated_service_account: one of the above, then impersonation.
 *
 * Not supported: external_account with an AWS, executable or certificate
 * source, workforce pools (workforce_pool_user_project and
 * external_account_authorized_user), and quota projects (Requester Pays).
 */

import { homedir } from "node:os";
import { join } from "node:path";
import { credentialFetch, readRequired, redact, type CredentialDeps, type Expiring } from "./refresh.ts";

export interface AccessToken extends Expiring {
  token: string;
  expiresAt: number;
}

export interface GcpTokenSource {
  /** Short name for logs, for example "metadata" or "external_account". */
  readonly name: string;
  load(): Promise<AccessToken>;
}

const TIMEOUT_MS = 10_000;
const METADATA_TIMEOUT_MS = 3_000;
const OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token";
const STS_TOKEN_URL = "https://sts.googleapis.com/v1/token";
const CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform";
/** Read and write objects; no access to bucket IAM policies. */
export const GCS_SCOPE = "https://www.googleapis.com/auth/devstorage.read_write";

/** Form fields of a token request that must never show up in an error message. */
const SECRET_FIELDS = ["subject_token", "assertion", "refresh_token", "client_secret"];

type Doc = Record<string, unknown>;

function isDoc(v: unknown): v is Doc {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(doc: Doc, field: string, what: string): string {
  const v = doc[field];
  if (typeof v !== "string" || v === "") throw new Error(`${what}: missing ${field}`);
  return v;
}

function optStr(doc: Doc, field: string, what: string): string | undefined {
  const v = doc[field];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string") throw new Error(`${what}: ${field} must be a string`);
  return v;
}

/**
 * A credential file names the endpoints its tokens are sent to. They must be
 * Google's, over https, so that a wrong or tampered file cannot send a subject
 * token or a signed assertion elsewhere.
 */
function googleUrl(value: string, what: string): string {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw new Error(`${what} is not a URL`);
  }
  if (u.protocol !== "https:" || u.username !== "" || u.password !== "" || !u.hostname.endsWith(".googleapis.com")) {
    throw new Error(`${what} must be an https URL on googleapis.com (got ${u.protocol}//${u.host})`);
  }
  return value;
}

/** Resolve the token source. Reads the credential file, if there is one. */
export async function selectGcpSource(deps: CredentialDeps, scope: string = GCS_SCOPE): Promise<GcpTokenSource> {
  const env = deps.env;
  const explicit = env.GOOGLE_APPLICATION_CREDENTIALS;
  if (explicit !== undefined && explicit !== "") {
    return fromFile(deps, await readRequired(deps, explicit, "GOOGLE_APPLICATION_CREDENTIALS"), "GOOGLE_APPLICATION_CREDENTIALS", scope);
  }
  const gcloudDir = env.CLOUDSDK_CONFIG !== undefined && env.CLOUDSDK_CONFIG !== "" ? env.CLOUDSDK_CONFIG : join(env.HOME ?? homedir(), ".config", "gcloud");
  const wellKnown = await deps.readFile(join(gcloudDir, "application_default_credentials.json"));
  if (wellKnown !== null && wellKnown.trim() !== "") return fromFile(deps, wellKnown, "application_default_credentials.json", scope);
  return metadata(deps, scope);
}

function fromFile(deps: CredentialDeps, text: string, what: string, scope: string): GcpTokenSource {
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw new Error(`${what} is not JSON`);
  }
  if (!isDoc(doc)) throw new Error(`${what} is not a JSON object`);
  return fromDoc(deps, doc, what, scope);
}

function fromDoc(deps: CredentialDeps, doc: Doc, what: string, scope: string): GcpTokenSource {
  const type = doc.type;
  switch (type) {
    case "service_account":
      return serviceAccount(deps, doc, what, scope);
    case "authorized_user":
      return authorizedUser(deps, doc, what);
    case "external_account":
      return externalAccount(deps, doc, what, scope);
    case "impersonated_service_account":
      return impersonatedServiceAccount(deps, doc, what, scope);
    default:
      throw new Error(`${what}: unsupported credential type ${JSON.stringify(typeof type === "string" ? type.slice(0, 60) : null)}`);
  }
}

// ------------------------------------------------------------- token calls

/** POST a form to an OAuth token endpoint and read `access_token` / `expires_in`. */
async function tokenRequest(
  deps: CredentialDeps,
  url: string,
  form: Record<string, string>,
  what: string,
  headers: Record<string, string> = {},
  /** Secrets sent outside the form (in a header), removed from error messages as well. */
  headerSecrets: readonly string[] = [],
): Promise<AccessToken> {
  const res = await credentialFetch(
    deps,
    url,
    {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", ...headers },
      body: new URLSearchParams(form).toString(),
    },
    TIMEOUT_MS,
  );
  const doc = await readJson(res, what, [...SECRET_FIELDS.map((f) => form[f]).filter((v) => v !== undefined), ...headerSecrets]);
  return accessToken(doc.access_token, doc.expires_in, deps.now(), what);
}

/**
 * Parse a JSON answer, or throw with the endpoint's error code and message
 * (never the whole body). `sent` are the values of the request, removed from
 * the message in case the endpoint echoes them.
 */
async function readJson(res: Response, what: string, sent: readonly string[] = []): Promise<Doc> {
  let doc: unknown = null;
  try {
    doc = await res.json();
  } catch {
    // Reported below.
  }
  if (!res.ok) {
    let detail = "";
    if (isDoc(doc)) {
      const err = doc.error;
      const parts = isDoc(err) ? [err.status, err.message] : [err, doc.error_description];
      detail = parts.filter((p) => typeof p === "string").join(": ");
    }
    throw new Error(`${what} failed: ${res.status} ${redact(detail, sent).slice(0, 300)}`.trim());
  }
  if (!isDoc(doc)) throw new Error(`${what} returned a body that is not a JSON object`);
  return doc;
}

function accessToken(token: unknown, expiresIn: unknown, now: number, what: string): AccessToken {
  if (typeof token !== "string" || token === "") throw new Error(`${what} returned no access token`);
  const seconds = typeof expiresIn === "string" ? Number(expiresIn) : expiresIn;
  if (typeof seconds !== "number" || !Number.isFinite(seconds) || seconds <= 0) throw new Error(`${what} returned no token lifetime`);
  return { token, expiresAt: now + seconds * 1000 };
}

/** Exchange `source`'s token for one of a service account (iamcredentials generateAccessToken). */
async function impersonate(
  deps: CredentialDeps,
  url: string,
  sourceToken: string,
  scope: string,
  opts: { delegates?: string[]; lifetimeSec?: number } = {},
): Promise<AccessToken> {
  const what = "service account impersonation";
  const { delegates } = opts;
  const res = await credentialFetch(
    deps,
    url,
    {
      method: "POST",
      headers: { authorization: `Bearer ${sourceToken}`, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ scope: [scope], lifetime: `${opts.lifetimeSec ?? 3600}s`, ...(delegates && delegates.length > 0 ? { delegates } : {}) }),
    },
    TIMEOUT_MS,
  );
  const doc = await readJson(res, what, [sourceToken]);
  const token = doc.accessToken;
  const expiresAt = typeof doc.expireTime === "string" ? Date.parse(doc.expireTime) : Number.NaN;
  if (typeof token !== "string" || token === "" || Number.isNaN(expiresAt)) throw new Error(`${what} returned no access token`);
  return { token, expiresAt };
}

// ---------------------------------------------------------- metadata server

function metadata(deps: CredentialDeps, scope: string): GcpTokenSource {
  const host = deps.env.GCE_METADATA_HOST !== undefined && deps.env.GCE_METADATA_HOST !== "" ? deps.env.GCE_METADATA_HOST : "metadata.google.internal";
  if (!/^[A-Za-z0-9.-]+(:\d+)?$|^\[[0-9A-Fa-f:.]+\](:\d+)?$/.test(host)) throw new Error("GCE_METADATA_HOST is not a host or host:port");
  // The scope is a request: on Compute Engine the instance's access scopes still cap the token.
  const url = `http://${host}/computeMetadata/v1/instance/service-accounts/default/token?scopes=${encodeURIComponent(scope)}`;
  return {
    name: "metadata",
    async load() {
      const what = "metadata server";
      let res: Response;
      try {
        res = await credentialFetch(deps, url, { method: "GET", headers: { "metadata-flavor": "Google" } }, METADATA_TIMEOUT_MS);
      } catch (e) {
        throw new Error(`${what} unreachable: ${e instanceof Error ? e.message : String(e)}`);
      }
      // Anything that is not the metadata server (a captive DNS answer, say) lacks this header.
      if (res.headers.get("metadata-flavor") !== "Google") {
        await res.body?.cancel().catch(() => {});
        throw new Error(`${what}: the answer did not come from a Google metadata server (status ${res.status})`);
      }
      const doc = await readJson(res, what);
      return accessToken(doc.access_token, doc.expires_in, deps.now(), what);
    },
  };
}

// ---------------------------------------------------------- service account

function base64url(data: Uint8Array | string): string {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return Buffer.from(bytes).toString("base64url");
}

function serviceAccount(deps: CredentialDeps, doc: Doc, what: string, scope: string): GcpTokenSource {
  const email = str(doc, "client_email", what);
  const pem = str(doc, "private_key", what);
  const keyId = optStr(doc, "private_key_id", what);
  const tokenUri = googleUrl(optStr(doc, "token_uri", what) ?? OAUTH_TOKEN_URL, `${what}: token_uri`);
  let key: Promise<CryptoKey> | null = null;
  const importKey = () => {
    const der = Buffer.from(pem.replace(/-----(BEGIN|END) PRIVATE KEY-----/g, "").replace(/\s+/g, ""), "base64");
    return crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]).catch(() => {
      throw new Error(`${what}: private_key is not a PKCS#8 RSA key`);
    });
  };
  return {
    name: "service_account",
    async load() {
      key ??= importKey();
      const iat = Math.floor(deps.now() / 1000);
      const header = { alg: "RS256", typ: "JWT", ...(keyId ? { kid: keyId } : {}) };
      const claims = { iss: email, scope, aud: tokenUri, iat, exp: iat + 3600 };
      const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(claims))}`;
      const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", await key, new TextEncoder().encode(signingInput));
      return tokenRequest(
        deps,
        tokenUri,
        { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: `${signingInput}.${base64url(new Uint8Array(signature))}` },
        "service account token request",
      );
    },
  };
}

// ---------------------------------------------------------- authorized user

function authorizedUser(deps: CredentialDeps, doc: Doc, what: string): GcpTokenSource {
  const form = {
    grant_type: "refresh_token",
    client_id: str(doc, "client_id", what),
    client_secret: str(doc, "client_secret", what),
    refresh_token: str(doc, "refresh_token", what),
  };
  return {
    name: "authorized_user",
    load: () => tokenRequest(deps, OAUTH_TOKEN_URL, form, "refresh token request"),
  };
}

// --------------------------------------------------------- external account

/** How an external_account file says to obtain the subject token. */
function subjectTokenReader(deps: CredentialDeps, source: Doc, what: string): () => Promise<string> {
  const format = source.format === undefined ? {} : source.format;
  if (!isDoc(format)) throw new Error(`${what}: credential_source.format must be an object`);
  const formatType = optStr(format, "type", what) ?? "text";
  if (formatType !== "text" && formatType !== "json") throw new Error(`${what}: unsupported credential_source.format.type`);
  const field = formatType === "json" ? str(format, "subject_token_field_name", `${what}: credential_source.format`) : null;
  const extract = (body: string): string => {
    let token: unknown = body.trim();
    if (field !== null) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(body);
      } catch {
        throw new Error("the subject token source did not return JSON");
      }
      token = isDoc(parsed) ? parsed[field] : undefined;
    }
    if (typeof token !== "string" || token === "") throw new Error("the subject token source returned no token");
    return token;
  };

  const file = optStr(source, "file", what);
  const url = optStr(source, "url", what);
  if (file !== undefined) {
    // A projected Kubernetes service account token is rotated, so it is read on every load.
    return async () => extract(await readRequired(deps, file, "subject token file"));
  }
  if (url !== undefined) {
    const u = new URL(url);
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error(`${what}: credential_source.url must be http(s)`);
    const headers: Record<string, string> = {};
    if (source.headers !== undefined) {
      if (!isDoc(source.headers)) throw new Error(`${what}: credential_source.headers must be an object`);
      for (const [k, v] of Object.entries(source.headers)) {
        if (typeof v !== "string") throw new Error(`${what}: credential_source.headers values must be strings`);
        headers[k] = v;
      }
    }
    return async () => {
      const res = await credentialFetch(deps, url, { method: "GET", headers }, TIMEOUT_MS);
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`the subject token URL answered ${res.status}`);
      }
      return extract(await res.text());
    };
  }
  const kind = "environment_id" in source ? "AWS" : "executable" in source ? "executable" : "certificate" in source ? "certificate" : "unknown";
  throw new Error(`${what}: unsupported credential_source (${kind}); only file and url sources are supported`);
}

function externalAccount(deps: CredentialDeps, doc: Doc, what: string, scope: string): GcpTokenSource {
  const audience = str(doc, "audience", what);
  const subjectTokenType = str(doc, "subject_token_type", what);
  const tokenUrl = googleUrl(optStr(doc, "token_url", what) ?? STS_TOKEN_URL, `${what}: token_url`);
  const impersonationUrl = optStr(doc, "service_account_impersonation_url", what);
  if (impersonationUrl !== undefined) googleUrl(impersonationUrl, `${what}: service_account_impersonation_url`);
  if (!isDoc(doc.credential_source)) throw new Error(`${what}: missing credential_source`);
  const readSubjectToken = subjectTokenReader(deps, doc.credential_source, what);
  const clientId = optStr(doc, "client_id", what);
  const clientSecret = optStr(doc, "client_secret", what);
  if (doc.workforce_pool_user_project !== undefined || audience.includes("/workforcePools/")) {
    throw new Error(`${what}: workforce pools are not supported`);
  }
  // The file may ask for a shorter (or longer) impersonated token than the default hour.
  let lifetimeSec: number | undefined;
  if (doc.service_account_impersonation !== undefined) {
    const lifetime = isDoc(doc.service_account_impersonation) ? doc.service_account_impersonation.token_lifetime_seconds : null;
    if (lifetime !== undefined) {
      if (typeof lifetime !== "number" || !Number.isInteger(lifetime) || lifetime < 600 || lifetime > 43_200) {
        throw new Error(`${what}: service_account_impersonation.token_lifetime_seconds must be an integer from 600 to 43200`);
      }
      lifetimeSec = lifetime;
    }
  }

  return {
    name: impersonationUrl ? "external_account+impersonation" : "external_account",
    async load() {
      const form = {
        grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
        audience,
        // With impersonation the federated token only has to call IAM Credentials.
        scope: impersonationUrl ? CLOUD_PLATFORM_SCOPE : scope,
        requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
        subject_token: await readSubjectToken(),
        subject_token_type: subjectTokenType,
      };
      const basic = clientId !== undefined && clientSecret !== undefined ? Buffer.from(`${clientId}:${clientSecret}`).toString("base64") : null;
      const federated = await tokenRequest(
        deps,
        tokenUrl,
        form,
        "security token exchange",
        basic !== null ? { authorization: `Basic ${basic}` } : {},
        basic !== null && clientSecret !== undefined ? [basic, clientSecret] : [],
      );
      return impersonationUrl ? impersonate(deps, impersonationUrl, federated.token, scope, { lifetimeSec }) : federated;
    },
  };
}

// ---------------------------------------------- impersonated service account

function impersonatedServiceAccount(deps: CredentialDeps, doc: Doc, what: string, scope: string): GcpTokenSource {
  const url = googleUrl(str(doc, "service_account_impersonation_url", what), `${what}: service_account_impersonation_url`);
  if (!isDoc(doc.source_credentials)) throw new Error(`${what}: missing source_credentials`);
  if (doc.source_credentials.type === "impersonated_service_account") throw new Error(`${what}: nested impersonation is not supported`);
  const source = fromDoc(deps, doc.source_credentials, `${what}: source_credentials`, CLOUD_PLATFORM_SCOPE);
  const delegates = Array.isArray(doc.delegates) ? doc.delegates.filter((d): d is string => typeof d === "string") : undefined;
  return {
    name: `impersonated_service_account(${source.name})`,
    async load() {
      return impersonate(deps, url, (await source.load()).token, scope, { delegates });
    },
  };
}
