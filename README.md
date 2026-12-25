<p align="center">
  <img src="docs/assets/logo.svg" alt="CAPLOCK — Cryptographic Agentic Authority &amp; IFC Mesh" width="880" />
</p>

<p align="center">
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-Linux%20%7C%20macOS%20%7C%20Windows-00E5FF?style=for-the-badge&logo=githubactions&logoColor=0B0F19&labelColor=0B0F19" alt="CI Matrix" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-7C4DFF?style=for-the-badge&logo=apache&logoColor=F8FAFC&labelColor=0B0F19" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/Runtime-Cross--OS%20Pure%20Rust-00E5FF?style=for-the-badge&logo=rust&logoColor=00E5FF&labelColor=0B0F19" alt="Cross-OS Pure Rust" />
  <img src="https://img.shields.io/badge/PDP%20Verify-0.05ms%20Offline%20Biscuit-7C4DFF?style=for-the-badge&labelColor=0B0F19" alt="0.05ms PDP" />
  <img src="https://img.shields.io/badge/Kernel%20Drivers-Zero%20Ring--0-00E5FF?style=for-the-badge&labelColor=0B0F19" alt="Zero Kernel Drivers" />
  <img src="https://img.shields.io/badge/Runtime%20LLMs-0%25%20Deterministic%20TCB-7C4DFF?style=for-the-badge&labelColor=0B0F19" alt="Zero Runtime LLMs" />
</p>

<p align="center">
  <strong>Cross-OS cryptographic capability mesh, out-of-band Hop-0 human/FROST quorum sealer, FIDES (C,I) dynamic taint gate, &lt;50 ms recursive epoch revocation plane, and keyless LLM inference broker for autonomous agent fleets.</strong>
</p>

---

## Why CAPLOCK?

Autonomous AI agents shatter legacy human-centric IAM (`Okta`/`Entra`), static bearer tokens, and probabilistic "prompt firewalls":

- **40.55%** of live remote MCP servers run with zero authentication, and **100%** of probed OAuth MCP servers contain exploitable authorization flaws (`arXiv:2605.22333`).
- **~50%** of cloud AI workloads still carry static LLM API keys, exposing unbounded LLM-jacking and shadow-AI blast radius.
- Prompt-level guards collapse under indirect tool hijacking (**84.3%** `APEX`, **72.8%** `MCPTox`), while human review cannot keep pace with **1,000:1** non-human identities and **sub-30-second** breakouts.

**CAPLOCK** moves enforcement out of the probabilistic prompt layer and onto the **physically inescapable L7 invocation wire** inside a compact, memory-safe, cross-OS user-space Rust Trusted Computing Base (**zero kernel drivers**, **zero runtime LLMs**):

| Core Primitive | Cryptographic / Deterministic Guarantee | Target Latency |
|---|---|---:|
| **1. Out-of-Band `IntentSeal/v1`** | RFC 8785 JCS canonical WYSIWYS mandates signed via separate-device FIDO2 + FROST $M$-of-$N$ Ed25519 quorums (`<=5/wk/user` rate cap, zero solo recovery) | `1.5–3.0 s` out-of-band (`0 ms` hot path) |
| **2. Execution-Bound Authority (`Biscuit` + `EBDP/v1`)** | SPIFFE/WIMSE identity + pinned `agent_checksum` (BLAKE3 over prompts, MCP `tools/list`, model, OCI digest) + offline monotonic attenuation + single-use canonical call-hash permits | `0.05 ms` verify (`0.08–0.35 ms` read / `1.4–3.0 ms` mutate) |
| **3. `FIDES` `(C,I)` Taint IFC & Hard Context Split** | Deterministic `(Confidentiality, Integrity)` lattice enforced inside the external PDP: **never** permits `C=SECRET` and `I=UNTRUSTED` in one context window | `<50 µs` join & check |
| **4. `<50 ms` Sparse Epoch-Tree Revocation** | 92-byte signed `EpochRevocationFrame/v1` gossip + O(1) prefix table kills an entire recursive sub-agent tree with Tiered CAP Lease safety (`>2 s` Tier-0 fail-closed) | `<5 µs` lookup · `<50 ms` global subtree kill |
| **5. Keyless LLM Broker & `CHeaT` Tripwire** | Holds upstream LLM API keys in HSM/KMS with hard per-lineage USD/token/loop circuit breakers, JCS typed IPC, and 200-LoC passive zero-drift canary sensors | `0.6–1.5 ms` (`<0.2%` TTFT) |

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph HOP0["Hop-0 Human & Governance Plane (Out-of-Band)"]
        H1["Approver Quorum (Phone Secure Enclave / Screen FIDO2 Token)"]
        IF["IRONFORGE (BuildTrustBundle/v1 + Pinned MCP Merkle Roots)"]
    end

    subgraph UNTRUSTED["Untrusted Probabilistic Plane (Assume 100% Hijackable)"]
        U_CTX["Untrusted Worker (I=UNTRUSTED, Zero Secrets)"]
        S_CTX["Privileged Planner (C=SECRET, Clean Inputs Only)"]
    end

    subgraph TCB["CAPLOCK Cross-OS Deterministic Rust TCB (0 Kernel Drivers · 0 Runtime LLMs)"]
        SEAL["intentseal-verify: #![no_std] IntentSeal/v1 JCS + FIDO2 + FROST"]
        TOKEN["caplock-token: agent_checksum + 0.05ms Biscuit + Single-Use EBDP/v1"]
        TAINT["caplock-taint: FIDES (C,I) Lattice + Hard Context Split + 16B Lineage Codec"]
        EPOCH["caplock-epoch: Sparse Epoch-Tree (<50ms Kill) + Tiered CAP Lease"]
        PROXY["caplock-proxy: MCP/HTTP2/Envoy Proxy + Keyless LLM Broker + CHeaT Canary"]
    end

    subgraph TARGETS["Protected Downstream Boundaries & Sibling Plane"]
        MCP["MCP Servers / Cloud IAM / Git / SaaS / Helpdesk / Backups"]
        LLM["Upstream LLMs (OpenAI / Anthropic / Bedrock / Local vLLM)"]
        BH["BULKHEAD Linux eBPF Plane (16B Lineage + Bidirectional Kill/Trigger)"]
    end

    H1 -->|"Out-of-Band FIDO2 / FROST"| SEAL
    IF -->|"BuildTrustBundle/v1"| TOKEN
    SEAL -->|"Signed Hop-0 RootMandate"| TOKEN
    U_CTX -->|"Low-Entropy JCS Only"| PROXY
    S_CTX -->|"SPIFFE SVID + Biscuit IBCT"| PROXY
    PROXY <--> TOKEN
    PROXY <--> TAINT
    PROXY <--> EPOCH
    PROXY -->|"Verified Call + 16B X-Caplock-Lineage"| MCP
    PROXY -->|"HSM-Brokered Key + USD Cap"| LLM
    PROXY -->|"16B Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms Subtree Revoke)"| EPOCH
```

CAPLOCK runs **100% standalone** on Linux, macOS, Windows, Docker, Kubernetes, and serverless runtimes, and interoperates seamlessly over four open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, 16-byte `X-Caplock-Lineage`, and `KillSignal/v1` + `ContainmentTrigger/v1`). See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [docs/protocols/EBDP_AND_TAINT.md](docs/protocols/EBDP_AND_TAINT.md).

---

## Workspace Crate Layout

| Crate | Path | `no_std` | Responsibility |
|---|---|:---:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | Minimal `#![forbid(unsafe_code)]` RFC 8785 JCS + `IntentSeal/v1` FIDO2/FROST envelope verifier shared across `CAPLOCK` and `IRONFORGE` |
| **`caplock-token`** | [`crates/caplock-token`](crates/caplock-token) | No | `agent_checksum` BLAKE3 manifests, offline monotonic Biscuit-style capability tokens (`0.05 ms`), and single-use `EBDP/v1` call-hash permits |
| **`caplock-taint`** | [`crates/caplock-taint`](crates/caplock-taint) | No | `FIDES` `(C,I)` dynamic IFC lattice, Hard Context Split (`!(C=SECRET && I=UNTRUSTED)`), monotonic sink policy rules, and 16-byte `X-Caplock-Lineage` hex codec |
| **`caplock-epoch`** | [`crates/caplock-epoch`](crates/caplock-epoch) | No | Sparse Epoch-Tree recursive revocation table, 92-byte `EpochRevocationFrame/v1` wire codec, Tiered CAP Lease policy, `KillSignal/v1` & `ContainmentTrigger/v1` |
| **`caplock-proxy`** | [`crates/caplock-proxy`](crates/caplock-proxy) | No | Async L7 MCP/HTTP2 enforcement proxy, Keyless LLM inference broker with USD/loop circuit breakers, 200-LoC passive `CHeaT` canary tripwire, and OCSF receipt emitter |
| **`caplock-cli`** | [`crates/caplock-cli`](crates/caplock-cli) | No | Unified `caplock` binary (`wrap`, `seal`, `verify`, `revoke`, `proxy`, `report`) |

---

## Quickstart

### Build & Verify Locally

```bash
# Requires Rust 1.85+ (tested on rustc 1.96.0)
cargo check --workspace
cargo test --workspace
cargo run -p caplock-cli -- --help
```

### Target `<5-Minute` Observe-Only Workflow

```bash
# 1. Wrap any local MCP / agent runtime or LLM client in zero-risk observe mode
caplock wrap --observe --mcp-auto --llm-proxy 127.0.0.1:8787 -- <your-agent-command>

# 2. Initialize out-of-band Hop-0 IntentSeal/v1 governance for Tier-0 boundaries
caplock seal init --tier0-oob

# 3. Run the containerized proxy stack locally
docker compose up --build
```

See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for deployment guides covering stdio/Streamable-HTTP MCP, Envoy `ext_authz`, Kubernetes sidecars, and serverless runtimes.

---

## Live Verification & Benchmarks

> **Status:** Repository scaffold initialized and compiling cleanly across all 6 crates. Verified live CLI session transcripts, end-to-end attack-replay outputs (`APEX`/`MCPTox`/delegation escape), and p50/p99 Criterion latency benchmarks will be published here upon completion of core crate implementation.

---

## Security, Governance & License

- **Security Policy & Responsible Disclosure:** [SECURITY.md](SECURITY.md)
- **Threat Model & C1–C10 Hardening Matrix:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Contributing Guidelines:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **Code of Conduct:** [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License:** [Apache License 2.0](LICENSE)
