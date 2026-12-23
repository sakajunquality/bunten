# bunten

**bunten** (分店, "branch shop", + Bun) is a stateless, read-only, pull-through
cache for package registries. Run it inside your CI cluster, in front of the
public registries, so CI runners stop re-downloading the same packages through
a NAT gateway.

Supported ecosystems:

| Prefix     | Upstream (fixed per adapter)  | Clients            |
| ---------- | ----------------------------- | ------------------ |
| `/npm/`    | `https://registry.npmjs.org`  | npm, pnpm, Bun     |
| `/go/`     | `https://proxy.golang.org`    | `go` (GOPROXY)     |
| `/github/` | `https://github.com`          | anything that downloads a release asset by URL, such as `setup-bun` |

`/github/` is off by default and serves release assets only for the
repositories you list. See [GitHub Releases](#github-releases).

It runs on Bun with TypeScript and has no runtime dependencies.

> Status: early skeleton. See [Not implemented yet](#not-implemented-yet).

## How it works

Each ecosystem is a small adapter (`src/adapters/*.ts`). It sorts every request
path into one of four classes. Any path it does not recognise is denied.

| Class         | Behaviour |
| ------------- | --------- |
| `immutable`   | Stored once in object storage and never overwritten. After that the object never goes upstream again. |
| `mutable`     | Kept in a per-process, byte-bounded in-memory LRU with a short TTL (default 5 min). An expired copy is checked against upstream with its ETag and fetched again only if it changed. If upstream fails, bunten serves the expired copy (stale-if-error). |
| `passthrough` | Relayed and not cached. No route uses it yet. |
| `deny`        | Returns 404. Only `GET` and `HEAD` are allowed anywhere; other methods get 405. |

Other behaviour:

- **Bytes are kept as sent.** Responses are stored and returned exactly as
  upstream sent them. Metadata is not rewritten.
- **Write-once storage.** Storage has a `putIfAbsent` operation. Concurrent
  misses for the same key in one process share a single upstream fetch
  (singleflight). Across pods, write-once storage makes duplicate fetches
  harmless.
- **Conditional requests from clients.** bunten answers `If-None-Match` itself
  with 304. For `immutable` objects the ETag is derived from the storage key,
  because the bytes under a key never change. For `mutable` responses it is
  upstream's ETag, or a hash of the stored bytes if upstream sent none. A
  document that is held as gzip and sent decoded carries the weak form of
  that ETag (`W/"..."`), because it is the same document in other bytes.
- **Revalidation toward upstream.** When a `mutable` copy has expired and came
  with an ETag, bunten sends that ETag upstream as `If-None-Match`. A 304
  keeps the copy for another TTL and transfers no body; the response carries
  `x-bunten-cache: REVALIDATED`. A 304 that names another ETag confirms
  nothing, and the document is fetched in full. `Last-Modified` and
  `Cache-Control` of a 304 replace those of the copy. A copy without an ETag
  is fetched again in full.
- **Negative caching.** Upstream 404/410 answers can be cached for a short
  time. This is on by default for Go (1 min), because `GOPROXY=<bunten>,direct`
  makes repeated misses common, and for GitHub release assets (1 min).
- **npm tarballs are checked before they are stored.** Before downloading,
  bunten finds the version in the package metadata whose `dist.tarball` URL
  path equals the requested path. If none matches, it refreshes the metadata
  once and tries again. It takes the expected digest from that version's
  `dist.integrity` (SRI; the strongest of sha512/384/256/1 that is present). It
  falls back to the legacy hex `dist.shasum` only when there is no `integrity`.
  The download is hashed as it streams in. If no version matches or the hash
  differs, nothing is stored and the client gets 502. Go modules are not
  checked on ingest; the `go` command checks them against `go.sum` and the
  checksum database.
- **GitHub release assets are not checked, and the first copy is kept.** A
  release download carries no digest, so bunten stores what it receives. A
  maintainer can replace an asset under the same name; bunten keeps serving
  the copy it stored first. Verify the download in the client when the project
  publishes checksums or signatures.

### How an immutable miss works

1. **Singleflight per key.** Concurrent requests for the same key wait for one
   leader and use no fill slot.
2. **A fill slot.** The leader takes a slot from a global semaphore
   (`BUNTEN_MAX_CONCURRENT_FILLS`). If `BUNTEN_FILL_QUEUE` requests are already
   waiting, it answers `503` with `Retry-After: 1`. If every client that asked
   for the key has disconnected by the time a slot is free, nothing is
   downloaded. A download that has started is always finished and stored.
3. **Expected digest.** For npm tarballs, the digest is resolved from metadata
   before anything is downloaded.
4. **Spool to disk.** The upstream body is streamed to a temp file in
   `BUNTEN_SPOOL_DIR` and hashed on the way. Memory use per fill is one chunk.
   A body over `BUNTEN_MAX_OBJECT_BYTES` is aborted. All spool files together
   stay within `BUNTEN_SPOOL_MAX_BYTES`; a fill that does not fit answers `503`
   with `Retry-After: 1`.
5. **Store.** If the digest matches, the spool file is `putIfAbsent`-ed into
   storage. The spool file is always deleted afterwards. If the storage write
   fails, the client gets 502; bunten never serves from the spool.
6. **Serve from storage.** Every waiting request reads the object back from
   storage. If another pod won the put race, they get the winner's bytes. If
   the object is gone on read-back, the client gets 502.

The client waits for the full download and check before the first byte
arrives. The spool files of a running bunten use at most
`BUNTEN_SPOOL_MAX_BYTES` (2GiB by default). Not counted: files left by a run
that crashed, until they are deleted, and other processes that share the
directory. With the `fs` backend the copy into storage is written next to the
stored objects, outside that budget. Give the spool its own size-limited volume. At startup
bunten deletes leftover spool files from a crashed run: only regular files
named `<uuid>.part` that are more than an hour old, nothing else in the
directory.

Mutable responses are fetched into memory, capped by
`BUNTEN_MUTABLE_MAX_FETCH_BYTES`. They are fetched and kept as gzip when
upstream compresses (see [Content-encoding](#content-encoding)), and every
size limit for mutable responses counts the bytes as stored. When upstream
sends a usable Content-Length,
the body goes into a single preallocated buffer. Concurrent fetches are limited
by `BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES` with a queue of
`BUNTEN_MUTABLE_FETCH_QUEUE`. When the queue is full, bunten serves a stale
copy if it has one, and otherwise answers 503. The bodies being fetched at one
time also share a byte budget, `BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` (512MiB by
default), with the same answer when it is full. A body without a usable
Content-Length counts twice, because it is held as chunks and as the joined
copy. A request whose client has
disconnected while it waited is not fetched. The two budgets cover fetching
and the cache. They do not cover responses on their way to clients: a body
being sent, cached or not, stays in memory until its client has received it,
and neither their number nor that time is limited.

### Route tables

**npm** (path after `/npm`)

| Path | Class |
| ---- | ----- |
| `/<name>/-/<file>.tgz`, `/@scope/<name>/-/<file>.tgz` | immutable, integrity verified |
| `/<name>`, `/@scope/<name>`, `/@scope%2f<name>` | mutable. Two variants chosen from `Accept`: abbreviated (`application/vnd.npm.install-v1+json`) or full JSON |
| `/<name>/<version-or-tag>` | mutable |
| `/-/npm/v1/attestations/<spec>`, `/-/npm/v1/keys` | mutable |
| anything else (publish, login, audit, search, …) | deny |

**Go** (path after `/go`; module paths keep their `!x` case escapes)

| Path | Class |
| ---- | ----- |
| `/<module>/@v/<version>.info\|.mod\|.zip` | immutable if `<version>` is canonical semver (`vX.Y.Z[-pre][+incompatible]`, which includes pseudo-versions); otherwise (branch, commit hash) mutable |
| `/<module>/@v/list`, `/<module>/@latest` | mutable |
| `/sumdb/...` | 404. The `go` command then talks to the checksum database directly |
| anything else | deny |

**GitHub Releases** (path after `/github`; the same path as on `github.com`)

| Path | Class |
| ---- | ----- |
| `/<owner>/<repo>/releases/download/<tag>/<asset>` | immutable, if `<owner>/<repo>` is in `BUNTEN_GITHUB_REPOS`; not verified |
| anything else (`/releases/latest/download/...`, source archives, other repositories, …) | deny |

Owner and repository names are matched without regard to case, as on GitHub,
and all spellings share one stored object. Tag and asset names keep their case.

### Content-encoding

The client's `Accept-Encoding` is never forwarded, and the cache key never
depends on it. bunten chooses what it asks upstream for:

- **Immutable objects** (tarballs, module zips, release assets) are fetched
  with `Accept-Encoding: identity`, stored and served as they are. They are
  compressed formats already.
- **Mutable responses** (package documents, version lists) are fetched with
  `Accept-Encoding: gzip` and kept exactly as upstream sent them, compressed.
  An npm package document is several megabytes of JSON and about a tenth of
  that as gzip: `next` is 26 MB against 2 MB in the short install form. That
  is what crosses the NAT gateway, and what the memory cache has to hold.

A gzip body is decoded once when it arrives, and the output is thrown away.
This shows that it is a whole gzip stream and how large it is decoded. A body
that does not decode, or decodes to more than
`BUNTEN_MUTABLE_MAX_FETCH_BYTES`, is an upstream error (502) and is not
cached: a few kilobytes of gzip can decode to gigabytes.

A mutable response that is held as gzip is served in one of two ways:

- A client that accepts gzip (npm, pnpm, Bun and the go command all do) gets
  the stored bytes with `Content-Encoding: gzip`.
- For any other client the body is decoded as it is sent, a piece at a time,
  so no decoded copy of the document is held. At most 8 such responses are
  being sent at one time; a ninth request is answered `503` with
  `Retry-After`. This path is for a request made by hand, not for a package
  manager.

Every mutable response carries `Vary: Accept, Accept-Encoding`: what is sent
depends on the client's `Accept-Encoding`, and for an npm package document on
its `Accept`. If upstream answers without compression, the response is stored
and served uncompressed; bunten does not compress by itself. An encoding
other than gzip was not asked for and is treated as an upstream error.

To check an npm tarball, bunten has to read the package document, so it
decodes it in memory. The decoded bytes are taken from
`BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` until the document has been parsed, and a
request that finds no room there is answered `503`. The string and the
objects the parser makes are not counted; at most
`BUNTEN_MAX_CONCURRENT_FILLS` documents are being parsed at one time.

## Usage

```sh
bun run src/main.ts          # listens on :8080, fs storage in ./data
```

**Container image**

Each release is published to GitHub Container Registry for `linux/amd64` and
`linux/arm64` as `ghcr.io/sakajunquality/bunten:vX.Y.Z`. There is no `latest`
tag, and a published version tag is never replaced.

```sh
docker run --rm -p 8080:8080 -v bunten-data:/home/nonroot ghcr.io/sakajunquality/bunten:vX.Y.Z
```

The image is built with [bunko](https://github.com/sakajunquality/bunko), not
from a Dockerfile. bunten is compiled ahead of time (Bun's experimental `--aot`)
into one executable on a `gcr.io/distroless/base-nossl-debian13` base, so the
image has no shell, no package manager and no separate `bun` command.

- It runs as the distroless `nonroot` user, `65532:65532`.
- `fs` storage writes to `/home/nonroot/data`. With Docker, mount a named
  volume at `/home/nonroot`: a volume mounted at a path the image does not have
  is owned by root. In Kubernetes, mount a volume anywhere, set `fsGroup: 65532`
  and point `BUNTEN_FS_ROOT` at it.
- Downloads are spooled in `/tmp/bunten-spool`. With a read-only root
  filesystem, mount an `emptyDir` or tmpfs at `/tmp`.

Images up to `v0.1.0` were built from a Dockerfile on Alpine: they run as uid
1000 and use `/data` and `/spool`. Do not reuse a volume from those images: it
is owned by uid 1000, so the new image cannot write to it and cache fills
answer `502`. Start with a new, empty volume; the cache refills from upstream.

Every image carries a build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/sakajunquality/bunten:vX.Y.Z \
  --repo sakajunquality/bunten \
  --signer-workflow sakajunquality/bunten/.github/workflows/container.yml
```

**pnpm / npm**

```sh
export npm_config_registry=http://bunten.ci.svc:8080/npm/
pnpm install
```

> **Important:** bunten does not rewrite metadata, so the `dist.tarball` URLs
> it serves still point at `https://registry.npmjs.org`. Whether tarballs then
> come through bunten depends on the client:
>
> - **npm v9+** replaces the `registry.npmjs.org` host with the configured
>   registry (`replace-registry-host=npmjs`, the default). Tarballs come
>   through bunten. Tested with npm 11.7.
> - **pnpm with a lockfile** that records no tarball URLs (the normal case for
>   registry packages) builds tarball URLs from the configured registry.
>   Tarballs come through bunten. Tested with pnpm 10.1 and
>   `--frozen-lockfile`.
> - **pnpm without a lockfile** uses `dist.tarball` as served, so tarballs go
>   straight to `registry.npmjs.org` and only metadata comes through bunten.
>   pnpm then records those URLs in the lockfile it writes. Seen with pnpm
>   10.1.
> - **Bun with a lockfile** builds tarball URLs from the configured registry.
>   Tarballs come through bunten. Tested with Bun 1.5.0 and
>   `--frozen-lockfile`.
> - **Bun resolving a package that is not in the lockfile** (no lockfile,
>   `bun add`, `bunx`) uses `dist.tarball` as served, so that tarball goes
>   straight to `registry.npmjs.org`. `bun.lock` records no registry URL
>   either way, so a lockfile written through bunten works without it. Seen
>   with Bun 1.5.0.

**Bun**

```sh
export BUN_CONFIG_REGISTRY=http://bunten.ci.svc:8080/npm/
bun install --frozen-lockfile
```

Bun uses the npm adapter; there is no separate prefix. `npm_config_registry`,
`registry` in `.npmrc` and `[install] registry` in `bunfig.toml` work as well.
Tested with Bun 1.5.0:

- `bun update`, `bun outdated`, `bun info` and `minimumReleaseAge` work. For
  `minimumReleaseAge` Bun asks for the full metadata, which bunten serves.
- `bun audit` fails with 405: it sends a `POST`, and bunten accepts only `GET`
  and `HEAD`. Run it without the bunten registry setting.
- `bun build --compile --target=<other platform>` downloads the target runtime
  without using the configured registry. To fetch it through bunten, set
  `BUN_COMPILE_TARGET_TARBALL_URL`, for example to
  `http://bunten.ci.svc:8080/npm/@oven/bun-linux-x64/-/bun-linux-x64-1.5.0.tgz`.
  bunten verifies it like any other tarball.
- `setup-bun` downloads Bun from GitHub Releases, not from the npm registry.
  See [GitHub Releases](#github-releases).

**Go**

```sh
export GOPROXY=http://bunten.ci.svc:8080/go,direct
# GOSUMDB is left at its default; bunten does not proxy /sumdb/.
go mod download
```

**Docker**

```sh
docker run -p 8080:8080 -v bunten-data:/home/nonroot ghcr.io/sakajunquality/bunten:vX.Y.Z
```

**Endpoints:** `/healthz` returns `ok`. `/metrics` serves Prometheus text with
these counters:

- `bunten_requests_total{ecosystem,class,status}`
- `bunten_cache_results_total{ecosystem,class,result=hit|miss|revalidated|stale|negative}`:
  `revalidated` is an expired mutable copy that upstream confirmed with a 304
- `bunten_upstream_errors_total{ecosystem}`
- `bunten_integrity_failures_total{ecosystem}`
- `bunten_bytes_served_total{ecosystem,class}`
- `bunten_storage_errors_total{ecosystem}`
- `bunten_overload_rejections_total{ecosystem,class}`: requests answered 503
  because a fetch queue or a byte budget was full

### GitHub Releases

The adapter is off by default. Enable it and list the repositories it may
serve, in the environment bunten starts with:

```sh
export BUNTEN_ADAPTERS=npm,go,github
export BUNTEN_GITHUB_REPOS=oven-sh/bun,BurntSushi/ripgrep
bun run src/main.ts
```

A client then downloads from bunten by replacing `https://github.com` with the
bunten URL and the `/github` prefix:

```
https://github.com/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip
http://bunten.ci.svc:8080/github/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip
```

There is no setting that redirects every tool at once; each tool needs its own
download URL option. For example, `setup-bun` (tested with v2.2.0 and no other
network access):

```yaml
- uses: oven-sh/setup-bun@v2
  with:
    bun-download-url: http://bunten.ci.svc:8080/github/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip
```

With `bun-download-url`, `setup-bun` does not resolve a version itself, so the
URL must name the exact release and platform.

- **Only listed repositories.** A request for any other repository is denied
  without an upstream request. Entries are exact `owner/repo` names; there are
  no wildcards.
- **Assets are not verified.** See [How it works](#how-it-works). To drop a
  stored asset, delete its object (`github/<owner>/<repo>/<tag>/<asset>`, owner
  and repository in lowercase) from storage.
- **Redirects are limited.** GitHub answers a download with a redirect to its
  asset host. bunten follows a redirect only to `github.com` itself or to a
  host in `BUNTEN_GITHUB_REDIRECT_HOSTS`, and otherwise answers 502. If GitHub
  starts using another asset host, add it there.
- **Public repositories only.** bunten sends no credentials, so assets of
  private repositories answer 404.
- **Not served:** `/releases/latest/download/...`, source archives
  (`/archive/...`), tags that need percent-encoding in the URL, such as tags
  that contain `/` or `@`, and tag or asset names longer than 100 characters.
- **Large assets.** The whole download must finish within
  `BUNTEN_UPSTREAM_TIMEOUT` and fit in `BUNTEN_MAX_OBJECT_BYTES`.

## Configuration

All settings come from environment variables and all are optional, except that
the `github` adapter needs `BUNTEN_GITHUB_REPOS`.

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `BUNTEN_HOST` | `0.0.0.0` | Listen address |
| `BUNTEN_PORT` | `8080` | Listen port. Kubernetes sets `BUNTEN_PORT=tcp://<ip>:<port>` in every pod of a namespace that has a Service named `bunten`. That exact value (it agrees with `BUNTEN_SERVICE_HOST` and `BUNTEN_SERVICE_PORT`) is ignored with a warning; set `enableServiceLinks: false` in the pod spec to avoid it. Anything else that is not a port number stops startup |
| `BUNTEN_ADAPTERS` | `npm,go` | Enabled adapters: `npm`, `go`, `github`. An unknown name stops startup |
| `BUNTEN_NPM_UPSTREAM` | `https://registry.npmjs.org` | npm upstream base URL |
| `BUNTEN_GO_UPSTREAM` | `https://proxy.golang.org` | Go upstream base URL |
| `BUNTEN_NPM_NEGATIVE_TTL` | `0` (off) | How long npm 404/410 answers are cached |
| `BUNTEN_GO_NEGATIVE_TTL` | `1m` | How long Go 404/410 answers are cached |
| `BUNTEN_GITHUB_REPOS` | – | Repositories whose release assets are served, as `owner/repo,owner/repo`. Required when `github` is enabled; bunten does not start without it |
| `BUNTEN_GITHUB_UPSTREAM` | `https://github.com` | GitHub base URL |
| `BUNTEN_GITHUB_REDIRECT_HOSTS` | `release-assets.githubusercontent.com` | Hosts (`host` or `host:port`) a release download may be redirected to, besides the upstream itself |
| `BUNTEN_GITHUB_NEGATIVE_TTL` | `1m` | How long GitHub 404/410 answers are cached |
| `BUNTEN_STORAGE` | `fs` | `memory`, `fs`, `s3` or `gcs` |
| `BUNTEN_FS_ROOT` | `./data` (`/home/nonroot/data` in the image) | Root directory for `fs` storage |
| `BUNTEN_S3_BUCKET` | – | Bucket name, required for `s3` |
| `BUNTEN_S3_PREFIX` | `""` | Key prefix inside the bucket |
| `BUNTEN_S3_ENDPOINT` | – | S3-compatible endpoint (MinIO, R2, …) |
| `BUNTEN_S3_REGION` | – | Region |
| `BUNTEN_S3_VIRTUAL_HOSTED_STYLE` | `false` | Use virtual-hosted-style URLs |
| `BUNTEN_GCS_BUCKET` | – | Bucket name, required for `gcs` |
| `BUNTEN_GCS_PREFIX` | `""` | Object name prefix inside the bucket, as path segments such as `bunten/` |
| `BUNTEN_GCS_ENDPOINT` | `https://storage.googleapis.com` | Base URL of the Cloud Storage XML API. It receives the access token, so it must be `https`, or `http` on loopback for an emulator |
| `BUNTEN_SERVE_MODE` | `stream` | `stream` serves immutable hits through bunten. `redirect` sends a 302 to a presigned URL (S3 only; other backends, including `gcs`, fall back to `stream`) |
| `BUNTEN_PRESIGN_TTL` | `15m` | Lifetime of presigned URLs |
| `BUNTEN_MUTABLE_TTL` | `5m` | How long a mutable response stays fresh |
| `BUNTEN_MUTABLE_CACHE_BYTES` | `256MiB` | Total memory budget for the mutable LRU. Counts bytes as stored (gzip when upstream compresses) |
| `BUNTEN_MUTABLE_MAX_ENTRY_BYTES` | `32MiB` | Largest mutable response kept in the LRU, as stored (larger ones are served but not cached) |
| `BUNTEN_MUTABLE_MAX_FETCH_BYTES` | `128MiB` | Largest mutable upstream body fetched, as it arrives; held in memory. Also the largest size a gzip body may decode to |
| `BUNTEN_MAX_CONCURRENT_MUTABLE_FETCHES` | `16` | Concurrent mutable upstream fetches |
| `BUNTEN_MUTABLE_FETCH_QUEUE` | `1024` | Mutable fetches that may wait for a slot (then stale copy or 503) |
| `BUNTEN_MUTABLE_FETCH_BUDGET_BYTES` | `512MiB` | Memory for all mutable bodies being fetched at one time (then stale copy or 503). At least twice `BUNTEN_MUTABLE_MAX_FETCH_BYTES`; the default grows to that value |
| `BUNTEN_MAX_OBJECT_BYTES` | `512MiB` | Largest immutable upstream body; spooled to disk, not memory |
| `BUNTEN_MAX_CONCURRENT_FILLS` | `16` | Concurrent immutable downloads (fills) |
| `BUNTEN_FILL_QUEUE` | `256` | Fills that may wait for a slot (then 503 + `Retry-After`) |
| `BUNTEN_SPOOL_DIR` | `<os tmpdir>/bunten-spool` (`/tmp/bunten-spool` in the image) | Temp dir for immutable downloads; old `<uuid>.part` leftovers are removed at startup |
| `BUNTEN_SPOOL_MAX_BYTES` | `2GiB` | Disk for all spool files that exist at one time (then 503 + `Retry-After`). At least `BUNTEN_MAX_OBJECT_BYTES`; the default grows to that value |
| `BUNTEN_UPSTREAM_TIMEOUT` | `60s` | Time limit for one upstream fetch: every redirect hop and the whole body download together. Raise it if large objects do not arrive in time |

Durations accept `ms`, `s`, `m` and `h`. Sizes accept `B`, `KB`/`KiB`,
`MB`/`MiB` and `GB`/`GiB`.

### Credentials

bunten needs no long-lived key in a cluster. It obtains short-lived credentials
from the platform, caches them in memory and renews them before they expire.
There is nothing to configure in bunten itself: it reads the variables that the
platform or the SDK conventions already define. At startup it loads the
credentials once and logs where they came from, or why it could not. If the
credential service does not answer, bunten keeps running and tries again on
the next request. A setting that can never work stops startup instead: no
usable source, or an invalid region, URI, endpoint, bucket or prefix.

**AWS (`BUNTEN_STORAGE=s3`).** The first source that matches is used:

| Source | Chosen when | Typical setup |
| ------ | ----------- | ------------- |
| Static keys | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are set (or Bun's `S3_*` names), optionally with `AWS_SESSION_TOKEN` | MinIO, R2, local runs |
| Web identity | `AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN` are set | IAM roles for service accounts (IRSA) on EKS, or any OIDC federation |
| Container credentials | `AWS_CONTAINER_CREDENTIALS_FULL_URI` or `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` is set | EKS Pod Identity, ECS task roles |
| Instance metadata | none of the above, and `AWS_EC2_METADATA_DISABLED` is not `true` | EC2 instance profile (IMDSv2 only) |

- EKS sets these variables for you: associate the pod's service account with a
  role (Pod Identity) or annotate it with the role ARN (IRSA).
- Web identity calls `sts:AssumeRoleWithWebIdentity` at the regional endpoint
  for `BUNTEN_S3_REGION`, then `AWS_REGION`, then `AWS_DEFAULT_REGION`.
  `AWS_ENDPOINT_URL_STS` overrides the endpoint and `AWS_ROLE_SESSION_NAME` the
  session name (default `bunten`). The override receives the identity token,
  so it must be `https`, or `http` on loopback. The built-in endpoint covers
  the `aws` and `aws-cn` partitions; set the override for any other.
- Every source must return a session token and an expiration. An answer
  without them is refused, because it could never be renewed.
- A container credentials URI over plain `http` is accepted only for loopback
  and the ECS and EKS Pod Identity addresses.
- The role needs `s3:GetObject` and `s3:PutObject` on the bucket's objects, and
  `s3:ListBucket` on the bucket: without it S3 answers "access denied" instead
  of "not found" for an object that is not cached yet.
- Not supported: shared config and credentials files, profiles, SSO,
  `credential_process` and IMDSv1.

**Google Cloud (`BUNTEN_STORAGE=gcs`).** bunten follows Application Default
Credentials:

1. the file named by `GOOGLE_APPLICATION_CREDENTIALS`;
2. gcloud's `application_default_credentials.json` (under `CLOUDSDK_CONFIG`, or
   `~/.config/gcloud`), if it exists;
3. the metadata server. This is what GKE with Workload Identity Federation for
   GKE, Compute Engine and Cloud Run use; there is no file to mount.

Supported credential file types:

| `type` | Use |
| ------ | --- |
| `external_account` | Workload Identity Federation from another platform, for example a Kubernetes service account token on EKS. The subject token is read from a `file` or a `url` source and exchanged at the Security Token Service, with service account impersonation if the file asks for it |
| `service_account` | A service account key |
| `authorized_user` | `gcloud auth application-default login` |
| `impersonated_service_account` | One of the above, then impersonation |

- Grant the identity `roles/storage.objectViewer` and
  `roles/storage.objectCreator` on the bucket: read, list and create, without
  delete or overwrite. bunten never lists objects, but without
  `storage.objects.list` Cloud Storage may answer "forbidden" instead of "not
  found" for an object that is not cached yet. It asks for the
  `devstorage.read_write` scope; on Compute Engine the instance's access
  scopes still limit the token.
- Not supported: a quota project (`quota_project_id`,
  `GOOGLE_CLOUD_QUOTA_PROJECT`), so a Requester Pays bucket does not work.
- A credential file's `token_url`, `token_uri` and
  `service_account_impersonation_url` must be `https` URLs on `googleapis.com`.
- Not supported: `external_account` with an AWS, executable or certificate
  source, and `external_account_authorized_user` (workforce pools).

### Storage backends

- **`memory`** is unbounded and intended for tests.
- **`fs`** streams the input into a temp file, then `link(2)`s it into place.
  That makes put-if-absent atomic and readers never see partial files. The temp
  file is removed even when the write fails. Uppercase letters
  in keys are escaped (`A` → `!a`, `!` → `!!`) so that case-insensitive
  filesystems cannot merge two keys.
- **`s3`** uses Bun's built-in S3 client; there is no AWS SDK. Bun's
  `S3Client.write()` cannot set request headers. So for a conditional write,
  bunten asks Bun to presign a short-lived PUT URL and sends the PUT itself
  with `If-None-Match: *`. The body is the spool file, sent with
  `Content-Length` (not chunked). A 412 or 409 response means the object already
  exists. AWS S3 supports this (conditional writes, since Aug 2024), and so do
  recent MinIO and Cloudflare R2. **A store that ignores `If-None-Match` on
  PUT will silently overwrite.** Check that your store supports it. With
  temporary credentials, a presigned URL stops working when the credentials
  that signed it expire, which can be sooner than `BUNTEN_PRESIGN_TTL`.
- **`gcs`** talks to the Cloud Storage XML API with an OAuth access token; there
  is no Google SDK and no HMAC key. The conditional write is a PUT with
  `x-goog-if-generation-match: 0`, which Cloud Storage answers with 412 when
  the object already exists. A token that Cloud Storage rejects is replaced
  once and the request is sent again.

## Security model

CI runners execute untrusted pull-request code, so bunten assumes clients are
hostile:

- **No writes.** Only `GET` and `HEAD` are allowed. There are no publish,
  login or admin endpoints.
- **Fixed upstream.** Each adapter's upstream host comes from config and is
  never derived from the request. Query strings are ignored and never
  forwarded.
- **Redirects.** For GitHub, bunten follows an upstream redirect only to the
  upstream's own host or to a host in `BUNTEN_GITHUB_REDIRECT_HOSTS`, and
  checks every hop before contacting it. The target must use https, unless
  `BUNTEN_GITHUB_UPSTREAM` itself is set to an `http` URL. For npm and Go it
  follows whatever redirect the configured upstream sends.
- **Allowlisted repositories.** The GitHub adapter serves only the
  repositories in `BUNTEN_GITHUB_REPOS`, so clients cannot use bunten to fetch
  and store assets of arbitrary repositories.
- **Upstream requests are built from scratch.** No client header is forwarded.
  This includes `Authorization`, `Cookie`, `Accept-Encoding` and
  `X-Forwarded-*`. Requests that carry `Authorization` are served as anonymous
  and share the anonymous cache. bunten is meant for public packages only;
  private packages will 404.
- **Strict path validation.**
  - Paths must be printable ASCII.
  - Paths must not contain backslashes, empty segments, `.` or `..` segments,
    or any percent-encoding. The one exception is npm's `@scope%2fname`, which
    is normalised before validation.
  - Each adapter then applies its own character set (npm names, Go module path
    elements and versions, GitHub repository, tag and asset names).
  - Storage backends check keys again before use.
  - Bun.serve already resolves dot segments in the request target before
    bunten sees it, so `/npm/../go/x` is handled as `/go/x` and cannot escape a
    prefix.
- **Cache keys never depend on raw client input.** The npm metadata variant
  comes from `Accept` but is reduced to exactly two values. `Accept-Encoding`
  does not affect keys.
- **Write-once storage.** Once stored, an immutable object is never replaced.
- **Storage credentials stay inside bunten.** They are held in memory, never
  logged and never sent to a package upstream. Requests for credentials refuse
  redirects. Error messages carry a status and the service's error code and
  message, with anything bunten sent removed from them. One exception reaches
  clients: with `BUNTEN_SERVE_MODE=redirect` the client receives a presigned
  S3 URL, which with temporary credentials contains the session token and a
  signature (not the secret key). It grants `GET` on that one object until it
  expires.
- **Verified npm tarballs.** An npm tarball is stored only after its hash
  matches the registry's published integrity value. Go modules and GitHub
  release assets are stored unverified.

## Development

```sh
bun install --frozen-lockfile --ignore-scripts   # dev dependencies only (typescript, @types/bun)
bun run check        # typecheck + tests (what CI runs)
bun run test         # uses a fake upstream on an ephemeral port; no network
bun run typecheck    # tsc --noEmit (strict)
```

Layout:

```
src/
  main.ts              entry point (Bun.serve)
  server.ts            method filter, /healthz, /metrics, prefix routing
  config.ts            environment configuration
  core/                types, cache engine, singleflight, semaphore, spool, LRU, metrics, path validation
  adapters/npm.ts      npm route table + tarball integrity verification
  adapters/go.ts       GOPROXY route table
  adapters/github.ts   GitHub release asset route table + repository allowlist
  storage/             memory, fs, s3, gcs backends behind one interface
  credentials/         AWS and Google credential sources, and their cache
test/                  bun test suites
```

The image is described by the `bunko` key in `package.json`. To build it
locally you need Bun 1.5.0, `gpgv` and bunko 0.14.0, on Linux with the target
architecture, because ahead-of-time compilation cannot cross-compile:

```sh
bunx @sakajunquality/bunko@0.14.0 build . --platform linux/amd64 --push=false \
  --oci-layout /tmp/bunten-layout --tarball /tmp/bunten.tar
docker load -i /tmp/bunten.tar
```

To release, set `version` in `package.json`, merge that to `main`, and push
the matching tag (`v` + the version). `.github/workflows/container.yml` then
builds each platform on a runner of that platform, starts it, merges the
platforms into one image, attests it and publishes it. If that run fails because of
the workflow itself, fix it on `main` and run the workflow manually with the
existing tag; tags are never moved.

To add an ecosystem, write an `Adapter` with a `name`, a fixed `upstream`, a
`negativeTtlMs` and a `classify(path, headers) → Route` function. Then register
it in `src/server.ts`.

## Not implemented yet

- **pnpm and Bun tarballs bypass bunten when there is no lockfile.** Metadata
  is not rewritten, so pnpm or Bun resolving from scratch fetches tarballs
  directly from `registry.npmjs.org`. Installs from a lockfile go through
  bunten. See [Usage](#usage).
- **GitHub release assets are neither verified nor refreshed.** bunten keeps
  the first copy of an asset even if it is replaced upstream. The allowlist
  has no wildcards. `/releases/latest/download/...`, source archives, tags that
  need percent-encoding, tag or asset names over 100 characters and private
  repositories are not served.
- **npm and Go follow any upstream redirect.** Only the GitHub adapter limits
  redirect targets.
- **No progressive serving on a cold miss.** The client receives nothing until
  the full download is hashed and stored. This is deliberate.
- **Fills always read back from storage.** With S3, that is one extra round
  trip per miss.
- **Mutable responses live only in memory.** They are not also written to
  object storage as a stale fallback, so a restarted pod has no stale copy. The
  code has a marked place for this in `Engine.getMutable`.
- **Revalidation needs an ETag and a copy in memory.** bunten does not use
  `If-Modified-Since`, and a copy that was evicted, or lost with a restarted
  pod, is fetched again in full.
- **Slow clients can hold mutable responses in memory.** A body being sent to
  a client is outside the memory budgets until the client has read it. A
  response over `BUNTEN_MUTABLE_MAX_ENTRY_BYTES` is also not cached, so each
  request for it fetches its own copy.
- **A started upstream fetch is not cancelled** when its clients disconnect.
  Only requests still waiting for a slot are dropped.
- **A missing S3 bucket looks like a miss.** S3 answers a `HEAD` for a key in
  a bucket that does not exist the same way as for a missing key. With a
  wrong `BUNTEN_S3_BUCKET` every request is fetched from upstream and then
  fails with `502` when it cannot be stored.
- **Nothing cloud-specific has run against a real cloud.** The S3 and GCS
  backends, the conditional writes and every credential source (IRSA, EKS Pod
  Identity, the instance metadata service, the Google metadata server, Workload
  Identity Federation, key files) are tested only against fake endpoints.
- `redirect` serve mode is wired up only for S3 (`presignGet`). The GCS backend
  has no presigned URLs.
- No Azure Blob Storage backend.
- AWS: no shared config or credentials files, profiles, SSO or
  `credential_process`. Google: no AWS-, executable- or certificate-sourced
  Workload Identity Federation.
- bunten does not compress by itself. A mutable response that upstream sent
  uncompressed is stored and served uncompressed.
- The decoded package document is not kept: checking several tarballs of one
  package decodes and parses its document once per tarball.
- No `passthrough` routes yet.
- Singleflight, the semaphores and the queues are per process only. There is
  no coordination across pods.
- No eviction or lifecycle for object storage. Use bucket lifecycle rules.
- No structured logging or tracing.
- No yarn-specific behaviour has been checked.

## License

[MIT](LICENSE)
