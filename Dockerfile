# syntax=docker/dockerfile:1

# -----------------------------------------------------------------------------
# Build stage: single static Go binary (WebUI + SQLite + On-Demand WireGuard)
# -----------------------------------------------------------------------------
FROM golang:1.24-alpine AS builder

RUN apk add --no-cache build-base ca-certificates git

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=1 \
    CGO_CFLAGS="-DSQLITE_DEFAULT_CACHE_SIZE=-256 -DSQLITE_OMIT_LOAD_EXTENSION -Os" \
    go build -p 2 -trimpath -tags sqlite_omit_load_extension \
    -ldflags="-s -w -linkmode external -extldflags '-static'" \
    -o /out/wgproxy ./cmd/wgproxy \
    && /out/wgproxy --version

# -----------------------------------------------------------------------------
# Runtime stage: ultra-minimal Alpine (~20 MB total image, ~10 MiB idle RAM)
# -----------------------------------------------------------------------------
FROM alpine:3.21

LABEL org.opencontainers.image.title="WireGuard to Proxy" \
      org.opencontainers.image.description="Ultra-low-memory on-demand WireGuard to SOCKS5/HTTP proxy manager" \
      org.opencontainers.image.licenses="MIT"

ENV GOGC=100 \
    WGPROXY_DATA_DIR=/data \
    WGPROXY_WEBUI_PORT=8080

RUN apk add --no-cache ca-certificates su-exec \
    && addgroup -g 1000 -S wgproxy \
    && adduser -u 1000 -S -G wgproxy -H -h /nonexistent -s /sbin/nologin wgproxy \
    && install -d -o wgproxy -g wgproxy -m 0700 /data

COPY --from=builder /out/wgproxy /usr/local/bin/wgproxy
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh \
    && printf '#!/bin/sh\nif [ "${1:-}" = "-m" ] && [ "${2:-}" = "wgproxy" ]; then shift 2; exec /usr/local/bin/wgproxy "$@"; fi\necho "python shim: only -m wgproxy is supported" >&2; exit 1\n' > /usr/local/bin/python \
    && chmod 0755 /usr/local/bin/python

VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["wgproxy", "healthcheck"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["wgproxy", "serve"]
