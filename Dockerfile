# syntax=docker/dockerfile:1.7

FROM oven/bun:1.4.5-slim AS bun

FROM rust:1-bookworm AS build
COPY --from=bun /usr/local/bin/bun /usr/local/bin/bun
WORKDIR /src

# Build provekit-cli first; this layer only changes when the pinned tool versions change.
COPY rust-toolchain.toml package.json ./
COPY proof/setup.ts proof/artifacts.json proof/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    bun proof/setup.ts --tools-only

COPY . .
# Refuse to ship circuit keys that do not match the reviewed manifest.
RUN bun proof/setup.ts --check
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin email-issuer \
    && cp target/release/email-issuer /email-issuer

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/email-issuer --create-home issuer \
    && install -d -o issuer -g issuer -m 0700 /run/secrets/email-issuer

WORKDIR /app
COPY --from=build /email-issuer /app/email-issuer
COPY --from=build /src/proof/.tools/bin/provekit-cli /app/bin/provekit-cli
COPY --from=build /src/artifacts/ownership.pkv /src/artifacts/issuance.pkp /src/artifacts/issuance.pkv /app/artifacts/

# PRIVATE_DIR must be writable (issuance records) and /tmp holds proof witnesses while proving.
# Mount the issuer key and the Google client read-only from the secret store; with an HTTPS
# PUBLIC_URL the issuer refuses to start without either.
ENV LISTEN_ADDR=0.0.0.0:4180 \
    PRIVATE_DIR=/var/lib/email-issuer \
    ISSUER_KEY_FILE=/run/secrets/email-issuer/issuer-key.json \
    GOOGLE_CLIENT_FILE=/run/secrets/email-issuer/google-client.json \
    LOG_FORMAT=json \
    PROVEKIT_CLI=/app/bin/provekit-cli \
    OWNERSHIP_KEY=/app/artifacts/ownership.pkv \
    ISSUANCE_PROVER=/app/artifacts/issuance.pkp \
    ISSUANCE_VERIFIER=/app/artifacts/issuance.pkv \
    RUST_LOG=email_issuer=info

USER 10001:10001
EXPOSE 4180
ENTRYPOINT ["/app/email-issuer"]
