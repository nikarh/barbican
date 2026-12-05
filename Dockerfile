# syntax=docker/dockerfile:1

# barbican hub in a container: it reads logs, decides, keeps the database and serves the UI, without any privilege.
# barbican-edge on the host applies its blocks to the host's firewall, through the socket in /run/barbican
# (see https://barbican.arhipov.net/install/container/).

# The frontend is the same for every architecture: build it once, natively.
FROM --platform=$BUILDPLATFORM node:26.13.1-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# A static musl binary, built natively for each target platform.
FROM rust:1.100.0-alpine AS build
# A C compiler for the bundled SQLite and aws-lc (rustls' cryptography).
RUN apk add --no-cache musl-dev gcc ca-certificates
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo
COPY .sqlx .sqlx
COPY crates crates
COPY --from=web /src/web/dist web/dist
# Appended to the version (`--version`), e.g. -dev+abc1234 for a build of a branch.
ARG BARBICAN_VERSION_SUFFIX=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    set -eux; \
    cargo build --locked --release -p barbican; \
    mkdir -p /rootfs/etc/ssl/certs /state/var/lib/barbican /state/run/barbican; \
    cp target/release/barbican /rootfs/barbican; \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/

FROM scratch
COPY --from=build /rootfs/ /
# Its database, and its socket for an edge on the host: the image's user's (a named volume starts as a copy).
COPY --from=build --chown=65534:65534 /state/ /
LABEL org.opencontainers.image.source="https://github.com/nikarh/barbican" \
      org.opencontainers.image.description="barbican hub: bans addresses that abuse services, from their logs" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"
# nobody:nogroup. Any other uid:gid works too (`user:` in compose), with mounts it may write to.
USER 65534:65534
VOLUME ["/var/lib/barbican"]
# The UI ([ui] listen), and the edge API for edges on other machines ([edge] listen).
EXPOSE 8080 7380
# The first checks every second: a proxy (traefik) routes to it only once it is healthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=1s CMD ["/barbican", "healthcheck"]
ENTRYPOINT ["/barbican"]
