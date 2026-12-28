# syntax=docker/dockerfile:1

ARG VERSION=0.1.0

FROM golang:1.27-bookworm AS build
ARG VERSION
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X dupliconsole/internal/console.AppVersion=${VERSION}" -o /out/dupliconsole ./cmd/dupliconsole

FROM debian:bookworm-slim
ARG VERSION
LABEL org.opencontainers.image.title="DupliConsole" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/itsjuoum/dupliconsole" \
      org.opencontainers.image.url="https://github.com/itsjuoum/dupliconsole" \
      org.opencontainers.image.licenses="LicenseRef-MITNC-1.1"
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 dupliconsole \
    && useradd --system --uid 10001 --gid 10001 --home-dir /data --shell /usr/sbin/nologin dupliconsole \
    && install -d -o dupliconsole -g dupliconsole -m 0700 /data

COPY --from=build /out/dupliconsole /usr/local/bin/dupliconsole
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

ENV DATA_DIR=/data \
    LISTEN_ADDR=:8267
VOLUME ["/data"]
EXPOSE 8267

# The entrypoint starts as root only long enough to make a bind-mounted /data
# writable by the unprivileged user (UID 10001), then drops privileges. When
# the container is started with an explicit non-root `user:`, it execs directly.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
