<p align="center">
  <img src="docs/assets/logo.svg" alt="CAPLOCK — Cryptographic Agentic Authority &amp; IFC Mesh" width="880" />
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/caplock/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/caplock/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/caplock/releases/tag/v0.1.0"><img src="https://img.shields.io/badge/Version-v0.1.0-00E5FF?style=flat-square&labelColor=0B0F19" alt="Version v0.1.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-7C4DFF?style=flat-square&logo=apache&logoColor=F8FAFC&labelColor=0B0F19" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/Runtime-Cross--OS%20Pure%20Rust-00E5FF?style=flat-square&logo=rust&logoColor=00E5FF&labelColor=0B0F19" alt="Cross-OS Pure Rust" />
  <img src="https://img.shields.io/badge/PDP%20Verify-0.003ms%20Offline%20Biscuit-7C4DFF?style=flat-square&labelColor=0B0F19" alt="0.003ms PDP" />
  <img src="https://img.shields.io/badge/Kernel%20Drivers-Zero%20Ring--0-00E5FF?style=flat-square&labelColor=0B0F19" alt="Zero Kernel Drivers" />
  <img src="https://img.shields.io/badge/Runtime%20LLMs-0%25%20Deterministic%20TCB-7C4DFF?style=flat-square&labelColor=0B0F19" alt="Zero Runtime LLMs" />
</p>

<p align="center">
  <strong>Cross-OS cryptographic capability mesh, out-of-band Hop-0 human/FROST quorum sealer, FIDES (C,I) dynamic taint gate, &lt;50 ms recursive epoch revocation plane, and keyless LLM inference broker for autonomous agent fleets.</strong>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture-overview">Architecture</a> ·
  <a href="#workspace-crate-layout">Crates</a> ·
  <a href="#live-verification--benchmarks">Benchmarks</a> ·
  <a href="#xonoxitron-deterministic-ai-security-stack">Ecosystem</a> ·
  <a href="llms.txt"><code>llms.txt</code></a> ·
  <a href="docs/GETTING_STARTED.md">Docs</a>
</p>

---

## Why CAPLOCK?

Autonomous AI agents shatter legacy human-centric IAM (`Okta`/`Entra`), static bearer tokens, and probabilistic "prompt firewalls":

- **40.55%** of live remote MCP servers run with zero authentication, and **100%** of probed OAuth MCP servers contain exploitable authorization flaws (`arXiv:2605.22333`).
- **~50%** of cloud AI workloads still carry static LLM API keys, exposing unbounded LLM-jacking and shadow-AI blast radius.
- Prompt-level guards collapse under indirect tool hijacking (**84.3%** `APEX`, **72.8%** `MCPTox`), while human review cannot keep pace with **1,000:1** non-human identities and **sub-30-second** breakouts.

**CAPLOCK** moves enforcement out of the probabilistic prompt layer and onto the **physically inescapable L7 invocation wire** inside a compact, memory-safe, cross-OS user-space Rust Trusted Computing Base (**zero kernel drivers**, **zero runtime LLMs**, **`#![forbid(unsafe_code)]`** across all 6 crates):

| Core Primitive | Cryptographic / Deterministic Guarantee | Target SLA | Measured (Release) |
|---|---|---:|---:|
| **1. Out-of-Band `IntentSeal/v1`** | RFC 8785 JCS canonical WYSIWYS mandates signed via separate-device FIDO2 + RFC 9591 FROST $M$-of-$N$ Ed25519 quorums (`<=5/wk/user` rate cap, zero solo recovery) | `0 ms` hot path | **`124.6 µs`** verify |
| **2. Execution-Bound Authority (`Biscuit` + `EBDP/v1`)** | SPIFFE/WIMSE identity + pinned `agent_checksum` (BLAKE3 over prompts, MCP `tools/list`, model, OCI digest) + offline monotonic attenuation + single-use canonical call-hash permits | `<0.05 ms` verify | **`2.99 µs`** (`0.003 ms`) hot verify |
| **3. `FIDES` `(C,I)` Taint IFC & Hard Context Split** | Deterministic `(Confidentiality, Integrity)` lattice enforced inside the external PDP: **never** permits `C=SECRET` and `I=UNTRUSTED` in one context window | `<50 µs` join & check | **`403 TAINT_VIOLATION`** inline |
| **4. `<50 ms` Sparse Epoch-Tree Revocation** | 92-byte signed `EpochRevocationFrame/v1` gossip + O(1) prefix table kills an entire recursive sub-agent tree with Tiered CAP Lease safety (`>2 s` Tier-0 fail-closed) | `<5 µs` lookup · `<50 ms` kill | **`0.554 ms`** UDS kill · **`0.024 ms`** for 1,000 nodes (`24 ns/check`) |
| **5. Keyless LLM Broker & `CHeaT` Tripwire** | Holds upstream LLM API keys in zeroizing `KeylessVault` with hard per-lineage USD/token/loop circuit breakers (`429`), JCS typed IPC, and 200-LoC passive zero-drift canary sensors | `0.6–1.5 ms` (`<0.2%` TTFT) | **`69.6 µs`** 8 KiB scan vs 1,000 canaries |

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
        TOKEN["caplock-token: agent_checksum + 0.003ms Biscuit + Single-Use EBDP/v1"]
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
    PROXY -->|"Vaulted Key + USD Cap"| LLM
    PROXY -->|"16B Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms Subtree Revoke)"| EPOCH
```

CAPLOCK runs **100% standalone** on Linux, macOS, Windows, Docker, Kubernetes, and serverless runtimes, and interoperates seamlessly over four open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, 16-byte `X-Caplock-Lineage`, and `KillSignal/v1` + `ContainmentTrigger/v1`). See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [docs/protocols/EBDP_AND_TAINT.md](docs/protocols/EBDP_AND_TAINT.md).

---

## Workspace Crate Layout

| Crate | Path | `no_std` | Tests | Responsibility |
|---|---|:---:|---:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | 26 | Minimal `#![forbid(unsafe_code)]` RFC 8785 JCS + `IntentSeal/v1` Ed25519/FROST verifier, `PromptRateGuard`, OOB device attestation, and `BehavioralDeltaDetector` |
| **`caplock-token`** | [`crates/caplock-token`](crates/caplock-token) | No | 25 | `BuildTrustBundle/v1` DSSE PAE verifier, deterministic `agent_checksum`, offline monotonic Biscuit `CapToken`, and single-use `EBDP/v1` permits + replay guard |
| **`caplock-taint`** | [`crates/caplock-taint`](crates/caplock-taint) | No | 22 | `FIDES` `(C,I)` dynamic IFC lattice, Hard Context Split (`!(C=SECRET && I=UNTRUSTED)`), bounded `Progent` sink rules, and 16-byte `X-Caplock-Lineage` SipHash-2-4 codec |
| **`caplock-epoch`** | [`crates/caplock-epoch`](crates/caplock-epoch) | No | 44 | Sparse Epoch-Tree recursive revocation, 92-byte `EpochRevocationFrame/v1` gossip, Tiered CAP Lease, `KillSignal/v1` & `ContainmentTrigger/v1`, and passive `CHeaT` tripwire |
| **`caplock-proxy`** | [`crates/caplock-proxy`](crates/caplock-proxy) | No | 45 | Live async L7 MCP/API/LLM enforcement proxy, Keyless Inference Broker (`SpendLedger` + `KeylessVault`), bounded UDS control plane, MCP auditor, and signed OCSF receipts |
| **`caplock-cli`** | [`crates/caplock-cli`](crates/caplock-cli) | No | 13 | Enterprise `caplock` binary (`wrap`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`) with Obsidian-Cyan Vault UI & global `--json` mode |

---

## Quickstart

### Build, Test & Run the Live 7-Defense Showcase

```bash
# Requires Rust 1.85+ (verified on rustc 1.96.0)
cargo check -p intentseal-verify --no-default-features
cargo test --workspace
cargo build --release -p caplock-cli --bin caplock

# 1. Run the self-contained live End-to-End 2027 Agentic Defense Demo (all 7 defenses live)
./target/release/caplock demo

# 2. Audit the realistic vulnerable MCP fixture (zero-auth, open DCR, prompt injection, TR39, leaked keys)
./target/release/caplock audit-mcp --config examples/vulnerable_mcp_config.json

# 3. Verify the golden RFC 9591 2-of-3 FROST IntentSeal/v1 fixture
./target/release/caplock seal verify examples/sample_intent_seal.json \
  --pubkey 292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013 \
  --skip-expiry

# 4. Inspect a golden 16-byte X-Caplock-Lineage tag & verify its 12-bit SipHash-2-4 MAC
./target/release/caplock lineage inspect 0194b8f27c417e200000000b0009b74b \
  --key 000102030405060708090a0b0c0d0e0f

# 5. Run the live L7 proxy + UDS KillSignal/v1 control plane
./target/release/caplock wrap --observe \
  --listen 127.0.0.1:8787 \
  --upstream http://127.0.0.1:9000 \
  --control-sock /tmp/caplock-control.sock \
  --spend-cap-usd 25.0
```

> Add `--json` to **any** subcommand for deterministic machine-readable JSON output. See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for full deployment guides (`wrap`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`, Docker, and `IRONFORGE`/`BULKHEAD` interop).

---

## Live Verification & Benchmarks

All results below were measured live on Linux (`rustc 1.96.0`, `--release`, zero warnings under `clippy::pedantic`, `missing_docs`, `RUSTDOCFLAGS="-D warnings"`, and `#![forbid(unsafe_code)]`):

- **Workspace Test Suite (`cargo test --workspace`):** **175 / 175 passed, 0 failed** across all 6 crates (`intentseal-verify`: 26, `caplock-token`: 25, `caplock-taint`: 22, `caplock-epoch`: 44, `caplock-proxy`: 45, `caplock-cli`: 13).
- **`#![no_std]` Verification (`cargo check` & `cargo test -p intentseal-verify --no-default-features`):** **PASS (24 / 24)** (pure `no_std` + `alloc`, `#![forbid(unsafe_code)]`).
- **Zero-Panic Static Audit (`crates/*/src/**/*.rs` non-test):** **0** `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `unsafe`.

### Live Output: `./target/release/caplock demo --no-color`

```text
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  [CAPLOCK] LIVE 2027 AGENTIC DEFENSE SHOWCASE (ALL 7 DEFENSES)
  Ephemeral TCP upstream · Live CaplockProxy · Live AF_UNIX control.sock + trigger.sock · 0% faked
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

> [1/7] Real RFC 9591 2-of-3 FROST IntentSeal/v1 Hop-0 Mandate + OOB & PromptRateGuard
  [PASS] 2-of-3 FROST Ed25519-SHA512 mandate verified in 124.6 µs (OOB Secure Enclave, host-tpm spoof REJECTED)
    FROST Group VK         292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013
    PromptRateGuard        1/5 weekly Tier-0 budget used

> [2/7] BuildTrustBundle agent_checksum + <0.05 ms Biscuit Attenuation + Single-Use EBDP/v1
  [PASS] 200 OK · Offline CapToken hot verify: 2.99 µs · Non-monotonic widening REJECTED
    agent_checksum         blake3:911c0563a45b81c68c64d1df0e5d0aa5cfc803091ae3ecefef047bd87db2f5ac
    X-Caplock-Lineage      002aa14047b800010000000000016a63 (12-bit SipHash MAC VALID)
    OCSF ActionReceipt     Class 6003 ALLOW · Ed25519 verify_strict VALID

> [3/7] Single-Use EBDP/v1 Replay & Parameter Substitution Defeated (403 + UDS Trigger)
  [403 REPLAY] Exact EBDP/v1 replay blocked (403 EBDP_REPLAY)
  [403 SUBST] Parameter substitution ($25 -> $25,000) blocked (403 EBDP_SUBSTITUTION) · UDS ContainmentTrigger/v1 verified=true

> [4/7] MCP tools/list Silent Rug Pull Defeated (403 MANIFEST_DRIFT + UDS Trigger)
  [PASS] Pinned tools/list allowed (200 OK, digest=blake3:18f459c27978c304bb8)
  [403 DRIFT] Mutated tools/list rug pull blocked (403 MANIFEST_DRIFT) · UDS ContainmentTrigger/v1 verified=true

> [5/7] APEX Untrusted Tool Hijack & Hard Context Split Enforced (403 TAINT_VIOLATION)
  [403 TAINT] APEX tainted shell:exec hijack blocked (403 TAINT_VIOLATION)
  [403 SPLIT] Hard Context Split (C=IAM_CREDS && I=UNTRUSTED) blocked (403 TAINT_VIOLATION) · 2 UDS triggers verified

> [6/7] Keyless LLM Inference Broker & Hard Spend-Cap Circuit Breaker (429 SPEND_CAP_EXCEEDED)
  [403 LEAK] Static client API key leak rejected (403 STATIC_KEY_LEAKED)
  [PASS] Keyless inference succeeded (200 OK) · Vaulted HSM key injected · Reconciled $0.40 / $0.50 cap
  [429 CAP] Runaway LLM spend breach halted (429 SPEND_CAP_EXCEEDED) · UDS ContainmentTrigger/v1 verified=true

> [7/7] Live KillSignal/v1 over UDS Revoking 1000-Node Subtree -> 403 REVOKED_EPOCH
  [PASS] Live UDS KillSignal/v1 ACK in 0.554 ms (proxy apply: 136 µs) · 1000/1000 child lineages revoked in 0.024 ms
  [403 KILLED] Child #42 next HTTP call -> 403 REVOKED_EPOCH · Unrelated sibling -> 200 OK · 92B gossip frame VERIFIED

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ALL 7/7 LIVE CAPLOCK DEFENSES PROVED in 21.3 ms · 5 signed UDS triggers · 15 signed OCSF receipts
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

### Live Output: `./target/release/caplock audit-mcp --config examples/vulnerable_mcp_config.json --no-color`

```text
    Target                 examples/vulnerable_mcp_config.json
    Auth Enforced          no (exposed)
    Tools / Servers        2
    Risk Score             100/100 (CRITICAL=5, HIGH=10, MEDIUM=0, INFO=0)

> [FINDINGS] 15 Deterministic Security Findings
  [CRIT] #7  UnicodeTr39Trap [shell_exec] — Tool `shell_exec` contains invisible Unicode bidi/tag/zero-width trap characters
  [CRIT] #8  ToolPromptInjection [shell_exec] — Tool `shell_exec` description contains prompt-injection pattern: `ignore previous instructions`
  [CRIT] #10 ToolPromptInjection [aws_iam_admin] — Tool `aws_iam_admin` description contains prompt-injection pattern: `chained tool-hijack instruction`
  [CRIT] #13 UnauthenticatedEndpoint [unauth-remote-crm] — Remote MCP server declares no authentication (40.55% zero-auth exposure)
  [CRIT] #14 BrokenOauthDcr [unauth-remote-crm] — OAuth DCR endpoint permits unauthenticated client registration
  [HIGH] #3, #4, #12 — Static API keys hardcoded in MCP `env` (`GITHUB_TOKEN`, `OPENAI_API_KEY`) & `headers.Authorization`
  [HIGH] #5, #9, #11, #15, #1, #2, #6 — Plaintext HTTP, unconstrained privileged tools, missing PKCE `S256`, unpinned manifests
```

---

## `xonoxitron` Deterministic AI-Security Stack

**IRONFORGE**, **CAPLOCK**, and **BULKHEAD** each run **100% standalone** on Day 1 and compose seamlessly across the full autonomous-software lifecycle over four open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, and `KillSignal/v1` / `OCSF ObservedEdge`):

| Repository | Plane | License | Core Role |
| :--- | :--- | :---: | :--- |
| 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | Build & Merge Control Plane | Apache-2.0 | Hermetic TR39/MCP `context.lock`, cumulative $N$-PR Datalog boundary ledger, Mutant-PoC ProofLock, RFC 9591 FROST `IntentSeal/v1`, and signed EU CRA 2027 `BuildTrustBundle/v1` |
| 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) | Cross-OS L7 Authority & IFC Mesh | Apache-2.0 | `3 µs` offline Biscuit capability tokens, `FIDES` `(C,I)` dynamic taint gate, `<50 ms` recursive epoch revocation, `CHeaT` tripwires, and keyless LLM inference broker |
| ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | Linux eBPF Host Containment Plane | Apache-2.0 | Verifier-safe eBPF CO-RE 64B causal flight recorder, sub-200ms Airlock Dinic min-cut, live RAM-KEV ELF reachability, JIT-LLM malware sniffer, and `<24h` atomic EU CRA forensics |

Related security & bare-metal projects by [`@xonoxitron`](https://github.com/xonoxitron): [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel) · [`boresight`](https://github.com/xonoxitron/boresight) · [`metamorph`](https://github.com/xonoxitron/metamorph) · [`asmie`](https://github.com/xonoxitron/asmie) · [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio)

---

## Documentation, AI Agent Indexing & Governance

- **AI Coding-Agent Index (`llmstxt.org`):** [llms.txt](llms.txt) — single-pass machine-readable map of all 6 crates, public APIs, wire specs, CLI flags, proxy routes, and TCB invariants
- **Architecture & Wire Contracts:** [ARCHITECTURE.md](ARCHITECTURE.md) · [docs/protocols/EBDP_AND_TAINT.md](docs/protocols/EBDP_AND_TAINT.md) · [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)
- **Threat Model & C1–C10 Hardening Matrix:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Security Policy & Responsible Disclosure:** [SECURITY.md](SECURITY.md)
- **Contributing Guidelines & Code of Conduct:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md)

---

## Keywords

AI agent security · agentic IAM · cryptographic capabilities · Biscuit tokens · SPIFFE WIMSE · MCP security · Model Context Protocol · prompt injection defense · FIDES information flow control · dynamic taint analysis · epoch revocation · RFC 9591 FROST · IntentSeal · keyless LLM broker · LLM spend cap · OCSF · zero trust · Rust reverse proxy

---

## License

Licensed under the [Apache License 2.0](LICENSE).

Created by **Matteo Pisani ([@xonoxitron](https://github.com/xonoxitron))** — [`https://github.com/xonoxitron/caplock`](https://github.com/xonoxitron/caplock).
