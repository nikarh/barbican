# syntax=docker/dockerfile:1

# barbican hub in a container: it reads logs, decides, keeps the database and serves the UI, without any privilege.
# barbican-edge on the host applies its blocks to the host's firewall, through the socket in /run/barbican
# (see https://barbican.arhipov.net/install/container/).
#
# VARIANT=gnu (the default): the hub linked against glibc, with glibc's loader and the libraries it needs, and nothing
# else: glibc's allocator is much faster than musl's. VARIANT=musl: a static musl binary alone, with
# mimalloc in place of musl's allocator.
ARG VARIANT=gnu

# The frontend is the same for every architecture: build it once, natively.
FROM --platform=$BUILDPLATFORM node:26.14.0-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# A static musl binary, built natively for each target platform.
FROM rust:1.100.1-alpine AS build-musl
# A C compiler for the bundled SQLite and aws-lc (rustls' cryptography).
RUN apk add --no-cache musl-dev gcc ca-certificates
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo
COPY .sqlx .sqlx
COPY crates crates
COPY --from=web /src/web/dist web/dist
# Appended to the version (`--version`), e.g. -dev.205+abc1234 for a build of main.
ARG BARBICAN_VERSION_SUFFIX=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=target-musl \
    set -eux; \
    cargo build --locked --release -p barbican; \
    mkdir -p /rootfs/etc/ssl/certs /state/var/lib/barbican /state/run/barbican; \
    cp target/release/barbican /rootfs/barbican; \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/

# Linked against Debian's glibc, built natively for each target platform; the libraries it needs go along, at the
# paths its loader looks in.
FROM rust:1.100.1-slim-trixie AS build-gnu
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo
COPY .sqlx .sqlx
COPY crates crates
COPY --from=web /src/web/dist web/dist
ARG BARBICAN_VERSION_SUFFIX=""
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=target-gnu \
    set -eux; \
    cargo build --locked --release -p barbican; \
    mkdir -p /rootfs/etc/ssl/certs /state/var/lib/barbican /state/run/barbican; \
    cp target/release/barbican /rootfs/barbican; \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/; \
    for lib in $(ldd /rootfs/barbican | awk '$2 == "=>" {print $3} $1 ~ /^\// {print $1}'); do \
      cp -L --parents "$lib" /rootfs/; \
    done; \
    chroot /rootfs /barbican --version

FROM scratch AS musl
COPY --from=build-musl /rootfs/ /
# Its database, and its socket for an edge on the host: the image's user's (a named volume starts as a copy).
COPY --from=build-musl --chown=65534:65534 /state/ /

FROM scratch AS gnu
COPY --from=build-gnu /rootfs/ /
COPY --from=build-gnu --chown=65534:65534 /state/ /
# glibc's allocator raises the size from which it maps an allocation of its own whenever one is freed, and keeps
# what it frees below that size: the large buffers of a list change would stay resident for good. A fixed threshold
# hands them back.
ENV GLIBC_TUNABLES=glibc.malloc.mmap_threshold=131072

FROM ${VARIANT}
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
