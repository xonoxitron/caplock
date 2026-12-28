# Getting Started with CAPLOCK

**CAPLOCK** is a cross-OS, pure user-space Rust cryptographic capability proxy, dynamic `(C,I)` taint gate with in-process zero-import `wasmi` C7 Wasm declassifiers, DNS-rebinding & Cloud IMDS SSRF guard, `<50 ms` epoch revocation plane, native stdio MCP server, and keyless LLM inference broker. It requires **zero kernel drivers**, **zero runtime LLMs**, and **zero application rewrites**.

---

## 1. Prerequisites

- **Rust Toolchain:** `rustc 1.86+` (verified on `1.96.0`) with `cargo`, `rustfmt`, and `clippy`
- **Supported Operating Systems:** Linux (x86_64 / aarch64), macOS (Apple Silicon / Intel), Windows (x86_64)
- **Optional:** Docker 24+ and Docker Compose v2 for containerized sidecar/proxy execution

---

## 2. Build & Run the Live 9-Defense Showcase

```bash
git clone https://github.com/xonoxitron/caplock.git
cd caplock

# Verify workspace compilation, #![no_std] verifier, lints, and full test suite
make check
make test

# Build the optimized `caplock` CLI binary
make release
./target/release/caplock --help

# Run the self-contained End-to-End Live 2027 Agentic Defense Demo (all 9 defenses live in <50 ms)
./target/release/caplock demo
```

---

## 3. `<5-Minute` Zero-Friction Adoption, Observe-Only & Audit Workflow

CAPLOCK is designed for progressive rollout: generate a hardened policy preset, audit your existing MCP configurations, produce a zero-JS HTML+SVG report, wire the native stdio MCP server into your AI IDE, and start the L7 proxy in zero-disruption **observe mode** before enabling strict fail-closed enforcement:

```bash
# 1. Generate a battle-tested starter caplock.toml policy
#    Presets: ai-agent | mcp-host | k8s-egress | zero-trust-dev
./target/release/caplock init --preset ai-agent --out caplock.toml

# 2. Audit an MCP client config (or live --url) for zero-auth endpoints, open OAuth DCR,
#    tool prompt injections, Unicode TR39 traps, and hardcoded static API keys
./target/release/caplock audit-mcp --config examples/vulnerable_mcp_config.json

# 3. Generate a self-contained zero-JS Dark/Light HTML+SVG Policy & MCP Audit Report
./target/release/caplock report --html \
  --policy examples/caplock.toml \
  --mcp-config examples/vulnerable_mcp_config.json \
  --out /tmp/caplock-report.html

# 4. Run the native zero-dependency stdio JSON-RPC 2.0 MCP server (6 tools + 6 caplock:// resources)
./target/release/caplock mcp --workspace .

# 5. Verify a signed RFC 9591 2-of-3 FROST IntentSeal/v1 golden envelope
./target/release/caplock seal verify examples/sample_intent_seal.json \
  --pubkey 292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013 \
  --skip-expiry

# 6. Initialize your own out-of-band 2-of-3 FROST Tier-0 keyset
./target/release/caplock seal init --tier0-oob --out /tmp/frost-keyset.json

# 7. Validate a strict #[serde(deny_unknown_fields)] caplock.toml policy ([egress], C7 pins, [velocity], [gossip])
./target/release/caplock policy validate examples/caplock.toml
# Cross-verify CAISSON C7 declassifier wasm_blake3 pins against an IRONFORGE BuildTrustBundle/v1:
# ./target/release/caplock policy validate examples/caplock.toml --bundle bundle.dsse.json --bundle-pubkey <64-hex>
./target/release/caplock bench --json

# 8. Wrap a local MCP/API/LLM upstream with Policy-as-Code, fail-closed receipts & DNS-pinned SSRF guard
./target/release/caplock wrap --observe \
  --policy examples/caplock.toml \
  --listen 127.0.0.1:8787 \
  --upstream http://127.0.0.1:9000 \
  --control-sock /tmp/caplock-control.sock \
  --receipt-log /tmp/caplock-receipts.ndjson \
  --spend-cap-usd 25.0

# 9. Verify the tamper-evident BLAKE3 hash-chained ActionReceipt/v1 audit ledger offline (+ HTML report)
./target/release/caplock receipt verify /tmp/caplock-receipts.ndjson \
  --pubkey <64-hex-node-pubkey> --verify-dsse --html-out /tmp/ledger.html --json

# 10. Scrape Prometheus metrics & trigger zero-downtime live hot-reload (Unix SIGHUP)
curl -fsS http://127.0.0.1:8787/_caplock/metrics
# kill -HUP <caplock-pid>   # Atomically reloads caplock.toml with zero dropped requests

# 11. Revoke a compromised lineage subtree over live Unix Domain Socket (<50 ms SLA)
./target/release/caplock revoke \
  --control-sock /tmp/caplock-control.sock \
  --epoch-prefix 0194b8f27c417e20 \
  --spiffe-id spiffe://acme.prod/ns/agents/sa/issue-triage \
  --key <64-hex-signing-seed-or-keyfile>
```

> **Tip:** Every subcommand (`init`, `mcp`, `report`, `wrap`, `policy`, `receipt`, `bench`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`) accepts global `--json` for machine-readable CI/SOAR automation and `--no-color` (or `NO_COLOR=1`) for plain terminal logs.

### Progressive Rollout Stages

| Stage | Mode | What Changes | Blast Radius |
|---|---|---|---|
| **Day 1 (Minutes 1-5)** | `init` + `--observe` | Generates preset `caplock.toml`, discovers unauthenticated MCP endpoints, detects `tools/list` BLAKE3 drift, strips & logs leaked static LLM keys, flags IMDS SSRF & untrusted-to-secret flows | Zero (read-only telemetry) |
| **Week 1** | `audit-mcp` + `report --html` + `seal` | Audits MCP configs/URLs, shares zero-JS HTML+SVG posture reports, initializes out-of-band 2-of-3 FROST `IntentSeal/v1` quorums (`<=5/wk/user`), and mints offline Biscuit `CapToken` trees | Zero (offline governance) |
| **Week 2** | `--enforce` | Activates Keyless LLM broker with USD/loop circuit breakers (`429`), DNS-pinned Cloud IMDS/RFC1918 SSRF defense (`403 SSRF_BLOCKED`), in-process `wasmi` C7 Wasm declassifiers, MCP manifest pinning (`403 MANIFEST_DRIFT`), `FIDES` `(C,I)` taint gate (`403 TAINT_VIOLATION`), fail-closed receipts (`503 AUDIT_PERSISTENCE_FAILURE`), and single-use `EBDP/v1` | Fail-closed on Tier-0 mutations (`>2.0 s` lease stale) |
| **Week 4+** | Full Mesh | Connects `IRONFORGE` signed `BuildTrustBundle/v1`, `CAISSON` zero-import C7 Wasm declassifiers, `SHEARWALL v0.2.0` synthesized `caplock.toml`, and Linux `BULKHEAD` bidirectional 16B `X-Caplock-Lineage` + `<50 ms` `KillSignal/v1` | `<50 ms` fleet-wide subtree kill |

---

## 4. Deployment Topologies

### Local Developer / CI Runner
Start `caplock wrap --observe --listen 127.0.0.1:8787 --upstream <mcp-or-api-url> --llm-upstream <llm-url>` and point `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` at `http://127.0.0.1:8787`. Add `caplock mcp --workspace .` to your MCP client configuration to expose policy validation, request simulation, Biscuit inspection, and receipt verification directly to coding agents.

### Container & Sidecar (Docker / Kubernetes / ECS)
Build and launch the minimal non-root distroless proxy container:

```bash
docker compose up --build
```

The container exposes:
- `8787/tcp`: L7 MCP Streamable-HTTP / SSE / API / Keyless LLM proxy listener (also serves `/healthz`, `/_caplock/status`, Prometheus `/_caplock/metrics`, `/_caplock/receipts`, `/_caplock/findings`, opt-in `POST /_caplock/reload`, and opt-in fail-closed `GET /_caplock/epochs/root` + `POST /_caplock/epochs/sync` for multi-sidecar gossip convergence)
- `/run/caplock/control.sock`: Node-local Unix socket for `BULKHEAD` `KillSignal/v1` ingestion (`0600` permissions)

### Cross-Plane Interoperability (Unified 8-Pillar `xonoxitron` Cybersecurity Suite)

1. **With `BORESIGHT` (Offline Threat-Intel & Enrichment Plane):** Wrap `BORESIGHT`'s offline MCP `2025-06-18` server (`BORESIGHT_OFFLINE=1`) behind `CAPLOCK` as a pinned read-only internal route (`mcp://boresight`, see `examples/caplock.toml`), and pipe `caplock audit-mcp --config examples/vulnerable_mcp_config.json --json` (carrying stable `rule_id`, `cwe_id`, `severity`) into `boresight enrich` for 100% offline HackerOne prior-art & OWASP remediation guidance.
2. **With `IRONFORGE` (Build & Merge Plane):** Supply `--bundle <bundle.dsse.json> --bundle-pubkey <64-hex>` to `caplock wrap`, `caplock policy validate`, `caplock token mint`, `caplock ebdp mint`, or `caplock audit-mcp` to strictly verify `BuildTrustBundle/v1` DSSE signatures and auto-pin `agent_checksum`, MCP `tools/list` BLAKE3 Merkle roots, `caisson://declassifier/<id>` C7 Wasm digests, and default-deny Tier-0 `EBDP/v1` sinks.
3. **With `CAISSON` (Compiled LangSec Guard & Declassifier Foundry):** Load signed `CaissonDeclassifierManifest/v1` envelopes (`b"caisson.declassifier.manifest/v1\0"`) and pinned zero-import `.wasm` modules via `[[taint.declassifiers]]` (`wasm_path`, `wasm_blake3`, `caisson_manifest_path`, `caisson_manifest_pubkey`). At runtime, `CAPLOCK` executes the pinned Wasm binary inside a zero-import fuel/memory-bounded `wasmi` sandbox, replaces the forwarded payload with canonical RFC 8785 JCS, stamps `X-Caplock-Declassifier-Verified`, and rejects bare spoofed headers with `403 MANIFEST_DRIFT` + signed `ContainmentTrigger/v1`.
4. **With `BULKHEAD` (Linux Host/Kernel Plane):** Mount `--control-sock /run/caplock/control.sock` and `--bulkhead-sock /run/bulkhead/trigger.sock` with shared `--lineage-key <32-hex>` and `--bulkhead-pubkey <64-hex>`. CAPLOCK stamps the authenticated 32-char lowercase hex `X-Caplock-Lineage` header + W3C `baggage` so `BULKHEAD` can stamp eBPF `TASK_STORAGE`, emits signed `ContainmentTrigger/v1` on L7 violations, and executes `<50 ms` recursive subtree revocation on inbound `KillSignal/v1`.
5. **With `SHEARWALL` (Silicon-to-Supercluster Hardening Plane):** Load `SHEARWALL v0.2.0` synthesized `caplock.toml` policies directly with `[egress]` (`mode = "strict_allowlist" | "airgapped_deny_all"`, `block_imds_ipv4`, `block_imds_ipv6`, `block_private_rfc1918_from_agents`, `allow_domains`) validated strictly under `#[serde(deny_unknown_fields)]`.

---

## 5. Next Steps

- Index the full codebase and wire contracts in one pass with [`../llms.txt`](../llms.txt) (`llmstxt.org` specification)
- Read the complete architectural overview in [`../ARCHITECTURE.md`](../ARCHITECTURE.md)
- Review the exact binary/JSON wire contracts in [`protocols/EBDP_AND_TAINT.md`](protocols/EBDP_AND_TAINT.md)
- Inspect the C1-C10 adversarial hardening matrix in [`../THREAT_MODEL.md`](../THREAT_MODEL.md)
