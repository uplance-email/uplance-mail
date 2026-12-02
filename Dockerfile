# syntax=docker/dockerfile:1
#
# Uplance Mail: one static Go binary with the React SPA embedded.
#
#   docker build -t uplancemail:latest .
#   (or let Coolify build it from the repo: deploy/docker-compose.yml)
#
# Stages: wasm (go, davcore for the browser) -> web (node) -> build (go,
# static linux binary) -> runtime (alpine).
# Build args: TARGETOS/TARGETARCH come from buildx (default linux/amd64).

# ---------------------------------------------------------------- wasm
# internal/dav/davcore as WebAssembly (sealed contacts and calendars are read
# in the browser) and the wasm_exec.js of the same Go.
FROM golang:1.27.4-alpine AS wasm
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY internal/dav/davcore/ internal/dav/davcore/
COPY cmd/davcore-wasm/ cmd/davcore-wasm/
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=js GOARCH=wasm go build -buildvcs=false -ldflags="-s -w" -o /out/davcore.wasm ./cmd/davcore-wasm \
 && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /out/wasm_exec.js

# ---------------------------------------------------------------- web
FROM node:24-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
COPY --from=wasm /out/ /wasm/
# scripts/build-wasm.mjs (takes the prebuilt module) + tsc + vite build +
# scripts/embed.mjs, which copies dist to ../internal/webui/dist
ENV DAVCORE_WASM=/wasm/davcore.wasm DAVCORE_WASM_EXEC=/wasm/wasm_exec.js
RUN npm run build

# ---------------------------------------------------------------- go
FROM golang:1.27.4-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd/ cmd/
COPY internal/ internal/
# The freshly built SPA replaces whatever internal/webui/dist holds locally.
COPY --from=web /src/internal/webui/dist/ internal/webui/dist/
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -buildvcs=false -ldflags="-s -w" -o /out/uplancemail ./cmd/uplancemail

# ---------------------------------------------------------------- runtime
FROM alpine:3.22
# ca-certificates: outbound TLS (SMTP STARTTLS to remote MX, ACME, MTA-STS)
# tzdata:          local time zones in Date headers / logs when TZ is set
# sqlite:          sqlite3 CLI for online backups (.backup), see docs/DEPLOY.md
RUN apk add --no-cache ca-certificates tzdata sqlite \
 && addgroup -S -g 10001 uplancemail \
 && adduser -S -D -H -u 10001 -G uplancemail -h /data -s /sbin/nologin uplancemail \
 && mkdir -p /data \
 && chown uplancemail:uplancemail /data \
 && chmod 0750 /data
COPY --from=build /out/uplancemail /usr/local/bin/uplancemail

# Non-root. Ports below 1024 (25, 143, 465, 587, 993) are bindable because
# Docker >= 20.10 sets net.ipv4.ip_unprivileged_port_start=0 inside every
# container that has its own network namespace (the compose file also sets
# it explicitly). No file capabilities (setcap) on purpose: they break the
# exec when the capability is dropped (cap_drop: ALL) and are ignored under
# no-new-privileges, while the sysctl works with both.
USER 10001:10001

ENV UPLANCEMAIL_ENV=prod \
    UPLANCEMAIL_DATA_DIR=/data \
    UPLANCEMAIL_HTTP_ADDR=:8080

# A named volume mounted here inherits the owner (10001) from the image.
VOLUME ["/data"]

# 8080: web UI + API (plain HTTP for Traefik); mail ports are published on the host.
EXPOSE 8080 25 465 587 143 993

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD wget -q -T 4 -O /dev/null http://127.0.0.1:8080/api/health || exit 1

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/uplancemail"]
CMD ["serve"]
