# syntax=docker/dockerfile:1.7

####################################################################################################
## Base images (pinned proof dependency revisions live in proof/setup.ts and rust-toolchain.toml)
####################################################################################################
FROM oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643 AS bun

FROM public.ecr.aws/docker/library/rust:1.94-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS base
USER root
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*

####################################################################################################
## Fetch pinned proof sources & build provekit-cli (pruning target/ and archives in the same layer)
####################################################################################################
FROM base AS proof-tools
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
COPY package.json ./
COPY proof/setup.ts proof/setup.ts
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    bun run setup:tools && \
    rm -rf proof/.tools/provekit/target proof/.tools/*.tar.gz

####################################################################################################
## Refuse to ship circuit keys that do not match proof/artifacts.json
####################################################################################################
FROM proof-tools AS verify-artifacts
COPY proof/artifacts.json proof/artifacts.json
COPY proof/circuit proof/circuit
COPY proof/email-claims proof/email-claims
COPY proof/live-circuit proof/live-circuit
COPY proof/issuance proof/issuance
COPY artifacts artifacts
COPY sdk/runtime/email_poc_runtime_bg.wasm sdk/runtime/email_poc_runtime_bg.wasm
RUN bun run check:artifacts

####################################################################################################
## Build email-issuer release binary using the channel pinned in rust-toolchain.toml (minimal only)
####################################################################################################
FROM base AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
COPY rust-toolchain.toml /tmp/rust-toolchain.toml
RUN channel=$(sed -n 's/^channel *= *"\([^"]*\)"/\1/p' /tmp/rust-toolchain.toml) && \
    test -n "$channel" && \
    rustup toolchain install "$channel" --profile minimal && \
    rustup default "$channel" && \
    rm /tmp/rust-toolchain.toml

COPY --from=proof-tools /app/proof/.tools/world-id-protocol /app/proof/.tools/world-id-protocol
COPY --from=proof-tools /app/proof/.tools/provekit /app/proof/.tools/provekit
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY proof/runtime ./proof/runtime
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked --bin email-issuer && \
    cp target/release/email-issuer /email-issuer

####################################################################################################
## Final distroless runtime image
####################################################################################################
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:e2d29aec8061843706b7e484c444f78fafb05bfe47745505252b1769a05d14f1
WORKDIR /app

COPY --from=base /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /email-issuer /app/email-issuer
COPY --from=proof-tools /app/proof/.tools/bin/provekit-cli /app/provekit-cli
COPY --from=verify-artifacts /app/artifacts/issuance.pkp /app/artifacts/issuance.pkv /app/artifacts/ownership.pkv /app/artifacts/

ENV LISTEN_ADDR=0.0.0.0:4180 \
    PROVEKIT_CLI=/app/provekit-cli \
    OWNERSHIP_KEY=/app/artifacts/ownership.pkv \
    ISSUANCE_PROVER=/app/artifacts/issuance.pkp \
    ISSUANCE_VERIFIER=/app/artifacts/issuance.pkv \
    PRIVATE_DIR=/tmp/email-issuer \
    LOG_FORMAT=json \
    RUST_LOG=email_issuer=info

# Mount a writable emptyDir at /tmp when running with readOnlyRootFilesystem: true.
# Numeric UID/GID matches distroless/cc-debian12:nonroot and satisfies Kubernetes runAsNonRoot: true.
USER 65532:65532
EXPOSE 4180
ENTRYPOINT ["/app/email-issuer"]
