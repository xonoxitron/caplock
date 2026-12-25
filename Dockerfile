# syntax=docker/dockerfile:1.7
# Multi-stage minimal cross-OS Rust build for CAPLOCK L7 Proxy & CLI
# Zero kernel modules · Zero runtime LLMs · Non-root distroless runtime

FROM rust:1.96-slim-bookworm AS builder

WORKDIR /src

# Cache workspace manifest resolution first
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates/intentseal-verify/Cargo.toml crates/intentseal-verify/Cargo.toml
COPY crates/caplock-token/Cargo.toml crates/caplock-token/Cargo.toml
COPY crates/caplock-taint/Cargo.toml crates/caplock-taint/Cargo.toml
COPY crates/caplock-epoch/Cargo.toml crates/caplock-epoch/Cargo.toml
COPY crates/caplock-proxy/Cargo.toml crates/caplock-proxy/Cargo.toml
COPY crates/caplock-cli/Cargo.toml crates/caplock-cli/Cargo.toml

# Copy workspace sources
COPY crates ./crates

# Build stripped release binary (Cargo.toml release profile sets strip = "symbols")
# and prepare non-root /run/caplock socket directory (UID/GID 65532 in distroless:nonroot)
RUN cargo build --release --locked -p caplock-cli --bin caplock \
    && mkdir -p /run/caplock \
    && chown 65532:65532 /run/caplock \
    && chmod 0750 /run/caplock

# Minimal non-root runtime image (no shell, no package manager, minimal attack surface)
FROM gcr.io/distroless/cc-debian12:nonroot AS runtime

LABEL org.opencontainers.image.title="CAPLOCK L7 Authority & IFC Mesh" \
      org.opencontainers.image.description="Cross-OS cryptographic capability proxy, taint IFC gate, epoch revocation node, and keyless LLM broker." \
      org.opencontainers.image.source="https://github.com/xonoxitron/caplock" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /src/target/release/caplock /usr/local/bin/caplock
COPY --from=builder --chown=65532:65532 /run/caplock /run/caplock

# 8787: L7 MCP / API / Keyless LLM proxy listener (also serves /healthz & /_caplock/status)
EXPOSE 8787

USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/caplock"]
CMD ["--help"]
