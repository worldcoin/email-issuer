# syntax=docker/dockerfile:1.7

####################################################################################################
## Pinned upstream proof dependencies (keep aligned with proof/setup.ts)
####################################################################################################
ARG PROTOCOL_REV=3e1060481d555290b15002f7b5a90f9f41145eab
ARG PROVEKIT_REV=00cbd7daba13e6ee1ee05d0b4a096a9ea0427ac4
ARG PROVEKIT_TOOLCHAIN=nightly-2026-03-04
ARG APP_TOOLCHAIN=nightly-2026-11-09

####################################################################################################
## Base image
####################################################################################################
FROM public.ecr.aws/docker/library/rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS base
USER root
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*

####################################################################################################
## Fetch & build pinned provekit-cli binary (source is also required for Cargo metadata resolution)
####################################################################################################
FROM base AS provekit-source
ARG PROVEKIT_REV
RUN mkdir -p /src/provekit && \
    curl -fsSL "https://codeload.github.com/worldfnd/provekit/tar.gz/${PROVEKIT_REV}" | \
    tar -xz -C /src/provekit --strip-components=1

FROM provekit-source AS provekit-builder
ARG PROVEKIT_TOOLCHAIN
RUN rustup toolchain install "${PROVEKIT_TOOLCHAIN}" --profile minimal
WORKDIR /src/provekit
RUN cargo "+${PROVEKIT_TOOLCHAIN}" build --locked --profile release-fast --bin provekit-cli

####################################################################################################
## Cargo-chef base for email-issuer
####################################################################################################
FROM base AS chef
ARG APP_TOOLCHAIN
RUN rustup toolchain install "${APP_TOOLCHAIN}" --profile minimal && \
    cargo install cargo-chef --locked

FROM chef AS sources
ARG PROTOCOL_REV
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src ./src
COPY proof/runtime ./proof/runtime
COPY --from=provekit-source /src/provekit /app/proof/.tools/provekit
RUN mkdir -p proof/.tools/world-id-protocol && \
    curl -fsSL "https://codeload.github.com/worldcoin/world-id-protocol/tar.gz/${PROTOCOL_REV}" | \
    tar -xz -C proof/.tools/world-id-protocol --strip-components=1

FROM sources AS planner
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
COPY --from=planner /app/recipe.json recipe.json
COPY --from=sources /app/proof/.tools/world-id-protocol /app/proof/.tools/world-id-protocol
COPY --from=provekit-source /src/provekit /app/proof/.tools/provekit
COPY proof/runtime/Cargo.toml proof/runtime/Cargo.toml
COPY rust-toolchain.toml ./
RUN mkdir -p proof/runtime/src && touch proof/runtime/src/lib.rs && \
    cargo chef cook --release --bin email-issuer --recipe-path recipe.json

RUN rm -rf proof/runtime/src
COPY --from=sources /app/Cargo.toml /app/Cargo.lock ./
COPY --from=sources /app/src ./src
COPY --from=sources /app/proof/runtime ./proof/runtime
RUN cargo build --release --locked --bin email-issuer

####################################################################################################
## Final distroless runtime image
####################################################################################################
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:e2d29aec8061843706b7e484c444f78fafb05bfe47745505252b1769a05d14f1
WORKDIR /app

COPY --from=base /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /app/target/release/email-issuer /app/email-issuer
COPY --from=provekit-builder /src/provekit/target/release-fast/provekit-cli /app/provekit-cli
COPY artifacts/issuance.pkp /app/artifacts/issuance.pkp
COPY artifacts/issuance.pkv /app/artifacts/issuance.pkv
COPY artifacts/ownership.pkv /app/artifacts/ownership.pkv

ENV LISTEN_ADDR=0.0.0.0:4180 \
    PROVEKIT_CLI=/app/provekit-cli \
    OWNERSHIP_KEY=/app/artifacts/ownership.pkv \
    ISSUANCE_PROVER=/app/artifacts/issuance.pkp \
    ISSUANCE_VERIFIER=/app/artifacts/issuance.pkv \
    PRIVATE_DIR=/tmp/email-issuer \
    RUST_LOG=email_issuer=info

# Mount a writable emptyDir at /tmp when running with readOnlyRootFilesystem: true.
# Numeric UID/GID matches distroless/cc-debian12:nonroot and satisfies Kubernetes runAsNonRoot: true.
USER 65532:65532
EXPOSE 4180
CMD ["/app/email-issuer"]
