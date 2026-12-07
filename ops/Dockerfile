# Build stage
# The compiler version is rust-toolchain.toml's — CI reads it and passes it here; there is no
# default, so a build that forgets it fails at this line instead of compiling with something else.
# Until 2026-10-03 this line carried its own version, 1.90, while the toolchain file said 1.98:
# every PR check ran under 1.98 and passed, and the release build on main failed the first time a
# dependency declared rust-version 1.96 (construct-server-trust). By hand:
#   docker build -f ops/Dockerfile --build-arg RUST_VERSION=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml) .
ARG RUST_VERSION
FROM rust:${RUST_VERSION}-slim-bookworm AS chef

WORKDIR /app

# Build dependencies. Each one is here because something in the graph needs it:
#   build-essential   linking
#   cmake             aws-lc-sys (via aws-lc-rs → apns-h2 → construct-apns)
#   pkg-config        finding libssl
#   libssl-dev        openssl-sys (via native-tls); no `vendored` feature anywhere
#   protobuf-compiler + libprotobuf-dev
#                     shared/build.rs runs protoc, and the well-known types
#                     (/usr/include/google/protobuf/*.proto) live in the -dev package.
#                     Named rather than left to `protobuf-compiler`'s Recommends, which
#                     is how it vanished from CI on 2026-08-19.
#
# libsasl2-dev, libsasl2-modules and libcurl4-openssl-dev were removed: they were
# rdkafka's, and Kafka left the delivery path. Verified, not assumed — `cargo tree
# --all-features` for linux has zero matches for sasl, rdkafka or curl-sys.
RUN apt-get update && apt-get install -y \
    build-essential \
    cmake \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    libprotobuf-dev \
    && rm -rf /var/lib/apt/lists/*

# Dependencies in a layer of their own (cargo-chef). Until 2026-12-07 every commit copied the
# sources and ran one `cargo build`, so the layer cache could never keep the ~480 crates the
# workspace depends on: 376–493 s per image on every main run. The recipe is the workspace's
# manifests and lockfile only, so the cooked layer is rebuilt when those change, not on every
# commit.
RUN cargo install cargo-chef --version 0.1.78 --locked

# sqlx offline mode — no DATABASE_URL needed at build time
ENV SQLX_OFFLINE=true

# The workspace, as the build sees it: the planner and the builder copy the same paths.
FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY shared ./shared
COPY messaging-service ./messaging-service
COPY identity-service ./identity-service
COPY gateway ./gateway
COPY media-service ./media-service
COPY key-service ./key-service
COPY group-service ./group-service
COPY signaling-service ./signaling-service
COPY veil-service ./veil-service
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
# Compiles every dependency of the release bins, none of the workspace's own code.
RUN cargo chef cook --release --workspace --bins --recipe-path recipe.json

# Copy workspace files
COPY Cargo.toml Cargo.lock ./
COPY .sqlx ./.sqlx
COPY crates ./crates
COPY shared ./shared
COPY messaging-service ./messaging-service
COPY identity-service ./identity-service
COPY gateway ./gateway
COPY media-service ./media-service
COPY key-service ./key-service
COPY group-service ./group-service
COPY signaling-service ./signaling-service
COPY veil-service ./veil-service

# Build release bins for the multi-service image.
# The commit this image was built from, baked into every binary by
# shared/build.rs. Declared immediately before the build so the layer cache is
# only invalidated by the SHA changing — which it must, or the image would not
# match the code. CI passes --build-arg GIT_SHA=${{ github.sha }}; a local
# `docker build` without it falls back to `git rev-parse` inside build.rs.
ARG GIT_SHA=""
ENV GIT_SHA=$GIT_SHA

RUN cargo build --release --workspace --bins

# Runtime stage
FROM debian:bookworm-slim

WORKDIR /app

# Runtime dependencies. libsasl2-2 went with rdkafka — nothing links against it now.
RUN apt-get update && apt-get install -y \
    ca-certificates \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

# Ensure /usr/local/bin is in PATH (where binaries are installed)
ENV PATH="/usr/local/bin:${PATH}"

# Copy all binaries from builder with execute permissions
COPY --from=builder --chmod=+x /app/target/release/gateway /usr/local/bin/gateway
COPY --from=builder --chmod=+x /app/target/release/identity-service /usr/local/bin/identity-service
COPY --from=builder --chmod=+x /app/target/release/messaging-service /usr/local/bin/messaging-service
COPY --from=builder --chmod=+x /app/target/release/media-service /usr/local/bin/media-service
# Operator tool, not a service: signs a built sticker pack and inserts it (media-service/src/bin).
COPY --from=builder --chmod=+x /app/target/release/sticker-publish /usr/local/bin/sticker-publish
# Makes a hybrid server key for the offline root to delegate (decisions/server-keys-rooted-offline-and-hybrid.md)
COPY --from=builder --chmod=+x /app/target/release/server-trust-key /usr/local/bin/server-trust-key
COPY --from=builder --chmod=+x /app/target/release/key-service /usr/local/bin/key-service
COPY --from=builder --chmod=+x /app/target/release/group-service /usr/local/bin/group-service
COPY --from=builder --chmod=+x /app/target/release/signaling-service /usr/local/bin/signaling-service
COPY --from=builder --chmod=+x /app/target/release/veil-service /usr/local/bin/veil-service

# Copy migrations
COPY shared/migrations /app/migrations

# Create data directory for media-service (mounted as volume in production)
RUN mkdir -p /data/media

# Expose port
EXPOSE 8080

# CMD is overridden per-service in docker-compose
CMD ["/bin/sh"]
