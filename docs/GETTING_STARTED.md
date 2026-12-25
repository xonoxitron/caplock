# Getting Started with CAPLOCK

**CAPLOCK** is a cross-OS, pure user-space Rust cryptographic capability proxy, dynamic `(C,I)` taint gate, `<50 ms` epoch revocation plane, and keyless LLM inference broker. It requires **zero kernel drivers**, **zero runtime LLMs**, and **zero application rewrites**.

---

## 1. Prerequisites

- **Rust Toolchain:** `rustc 1.85+` (verified on `1.96.0`) with `cargo`, `rustfmt`, and `clippy`
- **Supported Operating Systems:** Linux (x86_64 / aarch64), macOS (Apple Silicon / Intel), Windows (x86_64)
- **Optional:** Docker 24+ and Docker Compose v2 for containerized sidecar/proxy execution

---

## 2. Build From Source

```bash
git clone https://github.com/caplock-sec/caplock.git
cd caplock

# Verify workspace compilation and no_std IntentSeal verifier
make check
make test

# Build the unified `caplock` binary
make build
./target/debug/caplock --help
```

---

## 3. Target `<5-Minute` Observe-Only Workflow

CAPLOCK is designed for progressive rollout—start in zero-disruption **observe mode** to surface real exposure before enabling strict enforcement:

```bash
# 1. Intercept local MCP servers and LLM egress without blocking traffic
caplock wrap --observe --mcp-auto --llm-proxy 127.0.0.1:8787 -- <agent-command>

# 2. Initialize out-of-band Tier-0 IntentSeal/v1 governance (separate device FIDO2 / FROST)
caplock seal init --tier0-oob

# 3. Inspect live risk findings (unauthenticated MCPs, tools/list hash drift, static LLM keys,
#    untrusted->secret taint crossings, unsealed Tier-0 endpoints)
caplock report --live
```

### Progressive Rollout Stages

| Stage | Mode | What Changes | Blast Radius |
|---|---|---|---|
| **Day 1 (Minutes 1–5)** | `--observe` | Discovers live MCP endpoints, computes BLAKE3 `tools/list` Merkle roots, identifies static LLM keys & untrusted-to-secret flows | Zero (read-only telemetry) |
| **Week 1** | `--shadow` | Synthesizes least-privilege Biscuit & `Progent` policies, tests `EBDP/v1` permits and `CHeaT` canary placements in dry-run | Zero (shadow alerts only) |
| **Week 2** | `--enforce-tier0` | Activates keyless LLM broker with USD/loop caps, MCP manifest pinning, out-of-band `IntentSeal/v1` for Helpdesk/Backup/KMS, and Tier-0 `EBDP/v1` | Fail-closed on Tier-0 mutations (`>2.0 s` lease stale) |
| **Week 4+** | Full Mesh | Connects `IRONFORGE` `BuildTrustBundle/v1` pins and Linux `BULKHEAD` bidirectional `16B X-Caplock-Lineage` + `<50 ms` `KillSignal/v1` | `<50 ms` fleet-wide subtree kill |

---

## 4. Deployment Topologies

### Local Developer / CI Runner
Wrap stdio or Streamable-HTTP MCP clients (`claude-code`, `cursor`, `langgraph`, CI agents) directly with `caplock wrap` and point `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` at the local keyless broker (`http://127.0.0.1:8787`).

### Container & Sidecar (Docker / Kubernetes / ECS)
Build and launch the minimal non-root distroless proxy container:

```bash
docker compose up --build
```

The container exposes:
- `8787/tcp`: L7 MCP / HTTP2 enforcement proxy and Keyless LLM broker
- `9091/tcp`: Control-plane Epoch revocation gossip and health endpoints
- `/run/caplock/control.sock`: Node-local Unix socket for `BULKHEAD` `KillSignal/v1` ingestion

### Cross-Plane Interoperability

1. **With `IRONFORGE` (Build Plane):** Supply signed `BuildTrustBundle/v1` OCI attestations to auto-pin `agent_checksum`, MCP `tools/list` BLAKE3 Merkle roots, and default-deny Tier-0 `EBDP/v1` sinks.
2. **With `BULKHEAD` (Linux Host/Kernel Plane):** Mount `/run/caplock/control.sock` and `/run/bulkhead/trigger.sock`. CAPLOCK emits the authenticated 32-char lowercase hex `X-Caplock-Lineage` header so `BULKHEAD` can stamp `TASK_STORAGE` inside eBPF, and executes `<50 ms` subtree revocation on `KillSignal/v1`.

---

## 5. Next Steps

- Read the complete architectural overview in [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
- Review the exact binary/JSON wire contracts in [`protocols/EBDP_AND_TAINT.md`](protocols/EBDP_AND_TAINT.md)
- Inspect the C1–C10 adversarial hardening matrix in [`../THREAT_MODEL.md`](../THREAT_MODEL.md)
