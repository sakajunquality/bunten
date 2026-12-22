# bunten has no runtime dependencies, so there is no install step:
# the image is the Bun runtime plus the TypeScript sources.
FROM oven/bun:1.5.0-alpine@sha256:7e147893b5d516a55e86dddb9e2613c9ff255533f43d88ae870f5fc86e897645
# The publish workflow sets these; a local build keeps the defaults.
ARG BUNTEN_VERSION=0.0.0-dev
ARG BUNTEN_REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/sakajunquality/bunten" \
      org.opencontainers.image.title="bunten" \
      org.opencontainers.image.description="Stateless, read-only pull-through cache for package registries" \
      org.opencontainers.image.revision="${BUNTEN_REVISION}" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${BUNTEN_VERSION}"

# The pinned base lags behind Alpine's security fixes, so take the current
# packages at build time (the security workflow rejects fixable high findings).
RUN apk upgrade --no-cache

WORKDIR /app
COPY package.json tsconfig.json ./
COPY src ./src

# Local fs storage defaults to /data (mount a volume, or use BUNTEN_STORAGE=s3).
# Immutable misses are spooled to /spool; worst-case use is
# BUNTEN_MAX_CONCURRENT_FILLS x BUNTEN_MAX_OBJECT_BYTES (mount e.g. an emptyDir).
RUN mkdir -p /data /spool && chown bun:bun /data /spool
ENV NODE_ENV=production \
    BUNTEN_PORT=8080 \
    BUNTEN_FS_ROOT=/data \
    BUNTEN_SPOOL_DIR=/spool

# Run as the unprivileged "bun" user shipped with the official image.
USER bun
EXPOSE 8080

CMD ["bun", "run", "src/main.ts"]
