<p align="center">
  <img src="docs/assets/logo.svg" alt="CAPLOCK - Cryptographic Agentic Authority &amp; IFC Mesh" width="880" />
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/caplock/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/caplock/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/caplock/releases/tag/v0.5.0"><img src="https://img.shields.io/badge/Version-v0.5.0-00E5FF?style=flat-square&labelColor=0B0F19" alt="Version v0.5.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-7C4DFF?style=flat-square&logo=apache&logoColor=F8FAFC&labelColor=0B0F19" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/Runtime-Cross--OS%20Pure%20Rust-00E5FF?style=flat-square&logo=rust&logoColor=00E5FF&labelColor=0B0F19" alt="Cross-OS Pure Rust" />
  <img src="https://img.shields.io/badge/PDP%20Verify-0.28%20%C2%B5s%20Offline%20Biscuit-7C4DFF?style=flat-square&labelColor=0B0F19" alt="0.28 us PDP" />
  <img src="https://img.shields.io/badge/Kernel%20Drivers-Zero%20Ring--0-00E5FF?style=flat-square&labelColor=0B0F19" alt="Zero Kernel Drivers" />
  <img src="https://img.shields.io/badge/Runtime%20LLMs-0%25%20Deterministic%20TCB-7C4DFF?style=flat-square&labelColor=0B0F19" alt="Zero Runtime LLMs" />
</p>

<p align="center">
  <strong>Cross-OS cryptographic capability mesh, out-of-band Hop-0 human/FROST quorum sealer, FIDES (C,I) dynamic taint gate with in-process zero-import <code>wasmi</code> C7 Wasm declassifiers, DNS-rebinding &amp; Cloud IMDS SSRF guard, &lt;50 ms recursive epoch revocation plane, native stdio MCP server, and keyless LLM inference broker for autonomous agent fleets.</strong>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture-overview">Architecture</a> ·
  <a href="#workspace-crate-layout">Crates</a> ·
  <a href="#live-verification--benchmarks">Benchmarks</a> ·
  <a href="#unified-8-pillar-xonoxitron-cybersecurity-suite">8-Pillar Suite</a> ·
  <a href="https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md">Dream Team Playbooks</a> ·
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

| Core Primitive | Cryptographic / Deterministic Guarantee | Target SLA | Measured (`v0.5.0` Release) |
|---|---|---:|---:|
| **1. Out-of-Band `IntentSeal/v1`** | RFC 8785 JCS canonical WYSIWYS mandates signed via separate-device FIDO2 + RFC 9591 FROST $M$-of-$N$ Ed25519 quorums (`<=5/wk/user` rate cap, zero solo recovery) | `0 ms` hot path | **`~94-118 µs`** verify |
| **2. Execution-Bound Authority (`Biscuit` + `EBDP/v1`)** | SPIFFE/WIMSE identity + pinned `agent_checksum` + L1 `ArcSwapOption` `CompiledCapToken` + strict cofactorless batch Ed25519 + 64-stripe single-use `EBDP/v1` | `<500 ns` hot auth | **`287 ns`** (`2.71M/s`) hot · **`41.4 µs`** `EBDP` batch-32 |
| **3. `FIDES` `(C,I)` Taint IFC, Hard Context Split & Real In-Process `wasmi` C7 Wasm** | Wait-free `ArcSwap<TaintPdp>` + O(1) first-byte buckets + LUT 32B `LineageHex` + real fuel/memory-bounded zero-import `wasmi` `CAISSON` C7 Wasm declassifier execution (rejects spoofed header-only bypasses `403 MANIFEST_DRIFT`, replaces forwarded payload with canonical JCS) | `<250 ns` PDP | **`115 ns`** (`9.89M/s`) PDP · **`31.0 ms`** full 9-defense demo |
| **4. DNS-Rebinding SSRF Guard, `<50 ms` Sparse Epoch-Tree & Multi-Sidecar Gossip** | Single-lookup DNS resolution validating every returned IP against Cloud IMDS (`169.254.0.0/16`, `fd00:ec2::254`, `fe80::/10`), loopback, RFC1918, ULA, CGNAT + outbound `SocketAddr` pinning (zero TOCTOU) + wait-free `ArcSwap` 10k-node tree + 92B signed gossip + CAP Lease (`>2 s` Tier-0 fail-closed) | `<80 ns` lookup · `<50 ms` kill | **`33 ns`** (`26.30M/s`) · **`0.586 ms`** live UDS kill |
| **5. Keyless LLM/MCP Broker, Fail-Closed Audit Ledger, Velocity GCRA & `CHeaT`** | Direct `hyper-util` HTTP/1.1 + SSE proxy, atomic GCRA velocity circuit breaker (`429`), strict `#[serde(deny_unknown_fields)]` policies (`SHEARWALL v0.2.0` `[egress]` compatible), fail-closed hash-chained `ActionReceipt/v1` (`503 AUDIT_PERSISTENCE_FAILURE` + `caplock_receipt_write_errors_total`), zero-JS HTML+SVG reports, native stdio `caplock mcp` server, and Stride-16 `CHeaT` | `<3 µs` (`>2.6 GB/s`) scan | **`2.36 µs`** (`3,291 MB/s`) 8 KiB · **`267 µs`** live loopback proxy |

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph HOP0["Hop-0 Human & Governance Plane (Out-of-Band)"]
        H1["Approver Quorum (Phone Secure Enclave / Screen FIDO2 Token)"]
        IF["IRONFORGE (BuildTrustBundle/v1 + Pinned MCP & C7 Wasm Merkle Roots)"]
    end

    subgraph UNTRUSTED["Untrusted Probabilistic Plane (Assume 100% Hijackable)"]
        U_CTX["Untrusted Worker (I=UNTRUSTED, Zero Secrets)"]
        S_CTX["Privileged Planner (C=SECRET, Clean Inputs Only)"]
    end

    subgraph TCB["CAPLOCK Cross-OS Deterministic Rust TCB (0 Kernel Drivers · 0 Runtime LLMs)"]
        SEAL["intentseal-verify: #![no_std] IntentSeal/v1 JCS + FIDO2 + FROST"]
        TOKEN["caplock-token: agent_checksum + 0.28us Biscuit + Batch EBDP/v1"]
        TAINT["caplock-taint: FIDES (C,I) Lattice + Hard Context Split + 16B Lineage Codec"]
        EPOCH["caplock-epoch: Sparse Epoch-Tree (<50ms Kill) + Tiered CAP Lease"]
        PROXY["caplock-proxy: MCP/API/LLM Proxy + wasmi C7 + DNS-Pinned SSRF + Keyless Broker"]
    end

    subgraph TARGETS["Protected Downstream Boundaries & Sibling Plane"]
        MCP["MCP Servers / Cloud IAM / Git / SaaS / Helpdesk / Backups"]
        LLM["Upstream LLMs (OpenAI / Anthropic / Bedrock / Local vLLM)"]
        BH["BULKHEAD Linux eBPF Plane (16B Lineage + Bidirectional Kill/Trigger)"]
    end

    H1 -->|"Out-of-Band FIDO2 / FROST"| SEAL
    IF -->|"BuildTrustBundle/v1"| TOKEN
    SEAL -->|"Signed Hop-0 RootMandate"| TOKEN
    U_CTX -->|"Low-Entropy JCS via wasmi C7"| PROXY
    S_CTX -->|"SPIFFE SVID + Biscuit IBCT"| PROXY
    PROXY <--> TOKEN
    PROXY <--> TAINT
    PROXY <--> EPOCH
    PROXY -->|"Verified Call + Pinned SocketAddr + 16B Lineage"| MCP
    PROXY -->|"Vaulted Key + USD Cap"| LLM
    PROXY -->|"16B Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms Subtree Revoke)"| EPOCH
```

CAPLOCK runs **100% standalone** on Linux, macOS, Windows, Docker, Kubernetes, and serverless runtimes, and interoperates seamlessly across the Unified 8-Pillar `xonoxitron` Cybersecurity Suite over open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, `CaissonDeclassifierManifest/v1`, 16-byte `X-Caplock-Lineage`, `KillSignal/v1` + `ContainmentTrigger/v1`, and `SHEARWALL v0.2.0` `caplock.toml` synthesis). See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [docs/protocols/EBDP_AND_TAINT.md](docs/protocols/EBDP_AND_TAINT.md), and the [8-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md).

---

## Workspace Crate Layout

| Crate | Path | `no_std` | Tests | Responsibility |
|---|---|:---:|---:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | 41 | Minimal `#![forbid(unsafe_code)]` stack-sorted/streaming RFC 8785 JCS + `IntentSeal/v1` Ed25519/FROST verifier (`CAPLOCK_POLICY_UPDATE`), `PromptRateGuard`, OOB device attestation, and `BehavioralDeltaDetector` |
| **`caplock-token`** | [`crates/caplock-token`](crates/caplock-token) | No | 59 | `BuildTrustBundle/v1` DSSE PAE verifier, `caisson://declassifier/<id>` C7 pin registry (`verify_caisson_declassifier_pin`), deterministic `agent_checksum`, strict cofactorless batch Ed25519, L1 `ArcSwapOption` `CompiledCapToken`, and single/batch-32 `EBDP/v1` permits |
| **`caplock-taint`** | [`crates/caplock-taint`](crates/caplock-taint) | No | 43 | `FIDES` `(C,I)` dynamic IFC lattice, Hard Context Split (`!(C=SECRET && I=UNTRUSTED)`), first-byte-indexed wait-free `TaintPdp` with optional `CAISSON` C7 `wasm_blake3`/`max_fuel` declassifier pins, and LUT 16B `X-Caplock-Lineage` codec |
| **`caplock-epoch`** | [`crates/caplock-epoch`](crates/caplock-epoch) | No | 83 | Wait-free `ArcSwap` Sparse `EpochTree` (`/16` bitset + 2 KiB Bloom), 92B `EpochRevocationFrame/v1` gossip + `EpochSyncLog`, atomic Tiered CAP Lease, `KillSignal/v1` & `ContainmentTrigger/v1`, and Stride-16 `CHeaT` |
| **`caplock-proxy`** | [`crates/caplock-proxy`](crates/caplock-proxy) | No | 131 | Direct `hyper-util` HTTP/1.1 + SSE MCP/API/LLM proxy, in-process zero-import `wasmi` `CAISSON` C7 Wasm declassifier executor (`wasm_declassifier.rs`), DNS-rebinding & Cloud IMDS SSRF guard with outbound `SocketAddr` pinning (`ssrf.rs`), strict `#[serde(deny_unknown_fields)]` `caplock.toml` compiler (`SHEARWALL v0.2.0` `[egress]` compatible), fail-closed hash-chained OCSF receipt signer (`503 AUDIT_PERSISTENCE_FAILURE`), GCRA velocity circuit breaker (`429`), opt-in `/_caplock/epochs/{root,sync}` gossip sync, Prometheus `/_caplock/metrics`, W3C `traceparent`, and `BORESIGHT`-enrichable MCP auditor |
| **`caplock-cli`** | [`crates/caplock-cli`](crates/caplock-cli) | No | 34 | Enterprise `caplock` binary (`init`, `mcp`, `report`, `wrap`, `policy`, `receipt`, `bench`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`) with Obsidian-Cyan Vault UI, zero-JS Dark/Light HTML+SVG reports, native zero-dep stdio MCP server, and global `--json` mode |

---

## Quickstart

### Build, Test & Run the Live 9-Defense Showcase

```bash
# Requires Rust 1.86+ (verified on rustc 1.96.0)
cargo check -p intentseal-verify --no-default-features
cargo test -p intentseal-verify --no-default-features --locked
cargo test --workspace --locked
cargo build --release --locked -p caplock-cli --bin caplock

# 1. Zero-friction starter policy generation (presets: ai-agent | mcp-host | k8s-egress | zero-trust-dev)
./target/release/caplock init --preset ai-agent --out caplock.toml

# 2. Run the self-contained live End-to-End 2027 Agentic Defense Demo (all 9 defenses live in <50 ms)
./target/release/caplock demo

# 3. Audit the realistic vulnerable MCP fixture (zero-auth, open DCR, prompt injection, TR39, leaked keys)
./target/release/caplock audit-mcp --config examples/vulnerable_mcp_config.json

# 4. Generate a zero-JS Dark/Light HTML+SVG Policy, Receipt Chain & MCP Audit Report
./target/release/caplock report --html \
  --policy examples/caplock.toml \
  --mcp-config examples/vulnerable_mcp_config.json \
  --out caplock-report.html

# 5. Start the native zero-dependency stdio JSON-RPC 2.0 MCP server (6 tools + 6 caplock:// resources)
./target/release/caplock mcp --workspace .

# 6. Verify the golden RFC 9591 2-of-3 FROST IntentSeal/v1 fixture
./target/release/caplock seal verify examples/sample_intent_seal.json \
  --pubkey 292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013 \
  --skip-expiry

# 7. Inspect a golden 16-byte X-Caplock-Lineage tag & verify its 12-bit SipHash-2-4 MAC
./target/release/caplock lineage inspect 0194b8f27c417e200000000b0009b74b \
  --key 000102030405060708090a0b0c0d0e0f

# 8. Validate a strict caplock.toml Policy-as-Code file offline (deny_unknown_fields + [egress] + C7 pins)
./target/release/caplock policy validate examples/caplock.toml
# Cross-check CAISSON C7 declassifier wasm_blake3 pins against a signed BuildTrustBundle/v1:
# ./target/release/caplock policy validate examples/caplock.toml --bundle bundle.dsse.json --bundle-pubkey <64-hex>

# 9. Verify a tamper-evident hash-chained ActionReceipt/v1 NDJSON audit ledger offline (+ optional HTML export)
./target/release/caplock receipt verify /var/log/caplock/receipts.ndjson \
  --pubkey <64-hex-or-path> --verify-dsse --html-out ledger-report.html

# 10. Run the live L7 proxy with Policy-as-Code (SIGHUP hot-reload) + Prometheus /_caplock/metrics
./target/release/caplock wrap \
  --policy examples/caplock.toml \
  --listen 127.0.0.1:8787 \
  --control-sock /tmp/caplock-control.sock
```

> Add `--json` to **any** subcommand for deterministic machine-readable JSON output. See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for full deployment guides (`init`, `mcp`, `report`, `wrap`, `policy`, `receipt`, `bench`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`, Prometheus scraping, multi-sidecar epoch gossip sync, Docker, and 8-pillar interop).

---

## Live Verification & Benchmarks

All results below were verified live on Linux (`x86_64`, `rustc 1.96.0`, `--release`, `12 MiB` stripped binary including pure-Rust `wasmi`, zero warnings under `clippy::pedantic`, `--all-targets`, `missing_docs`, `RUSTDOCFLAGS="-D warnings"`, and `#![forbid(unsafe_code)]`):

- **Workspace Test Suite (`cargo test --workspace --locked`):** **391 / 391 passed, 0 failed** across all 6 crates (`intentseal-verify`: 41, `caplock-token`: 59, `caplock-taint`: 43, `caplock-epoch`: 83, `caplock-proxy`: 131, `caplock-cli`: 34), including adversarial security suites for spoofed C7 header-only bypasses, real `wasmi` C7 Wasm payload replacement + OOF/WASI-import/memory.grow rejection, DNS-rebinding & TOCTOU `SocketAddr` pinning, Cloud IMDSv4/IPv6 blocking, fail-closed receipt persistence, strict `deny_unknown_fields` + frozen `SHEARWALL v0.2.0` `caplock.toml` schema validation, live stdio MCP server E2E, zero-JS HTML+SVG report generation, and `proptest` fuzz suites across all 5 library crates.
- **`#![no_std]` Verification (`cargo check` & `cargo test -p intentseal-verify --no-default-features --locked`):** **PASS (27 / 27)** (pure `no_std` + `alloc`, `#![forbid(unsafe_code)]`).
- **Zero-Panic Static Audit (`crates/*/src/**/*.rs` non-test):** **0** `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()`, or `unsafe`.

### Live Output: `./target/release/caplock demo --no-color`

```text
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  [CAPLOCK] LIVE 2027 AGENTIC DEFENSE SHOWCASE (ALL 9 DEFENSES)
  Ephemeral TCP upstream · Live CaplockProxy · Real wasmi C7 · Live IMDS SSRF · Live AF_UNIX · 0% faked
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

> [1/9] Real RFC 9591 2-of-3 FROST IntentSeal/v1 Hop-0 Mandate + OOB & PromptRateGuard
  [PASS] 2-of-3 FROST Ed25519-SHA512 mandate verified in 118.5 µs (OOB Secure Enclave, host-tpm spoof REJECTED)
    FROST Group VK         292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013
    PromptRateGuard        1/5 weekly Tier-0 budget used

> [2/9] BuildTrustBundle agent_checksum + <0.05 ms Biscuit Attenuation + Single-Use EBDP/v1
  [PASS] 200 OK · Offline CapToken hot verify: 0.43 µs · Non-monotonic widening REJECTED
    X-Caplock-Lineage      002a820f678b00010000000000013663 (12-bit SipHash MAC VALID)
    OCSF ActionReceipt     Class 6003 ALLOW · Ed25519 verify_strict VALID

> [3/9] Single-Use EBDP/v1 Replay & Parameter Substitution Defeated (403 + UDS Trigger)
  [403 REPLAY] Exact EBDP/v1 replay blocked (403 EBDP_REPLAY)
  [403 SUBST] Parameter substitution ($25 -> $25,000) blocked (403 EBDP_SUBSTITUTION) · UDS ContainmentTrigger/v1 verified=true

> [4/9] MCP tools/list Silent Rug Pull Defeated (403 MANIFEST_DRIFT + UDS Trigger)
  [PASS] Pinned tools/list allowed (200 OK, digest=blake3:18f459c27978c304bb8)
  [403 DRIFT] Mutated tools/list rug pull blocked (403 MANIFEST_DRIFT) · UDS ContainmentTrigger/v1 verified=true

> [5/9] APEX Untrusted Tool Hijack & Hard Context Split Enforced (403 TAINT_VIOLATION)
  [403 TAINT] APEX tainted shell:exec hijack blocked (403 TAINT_VIOLATION)
  [403 SPLIT] Hard Context Split (C=IAM_CREDS && I=UNTRUSTED) blocked (403 TAINT_VIOLATION) · 2 UDS triggers verified

> [6/9] Keyless LLM Inference Broker & Hard Spend-Cap Circuit Breaker (429 SPEND_CAP_EXCEEDED)
  [403 LEAK] Static client API key leak rejected (403 STATIC_KEY_LEAKED)
  [PASS] Keyless inference succeeded (200 OK) · Vaulted HSM key injected · Reconciled $0.40 / $0.50 cap
  [429 CAP] Runaway LLM spend breach halted (429 SPEND_CAP_EXCEEDED) · UDS ContainmentTrigger/v1 verified=true

> [7/9] Live KillSignal/v1 over UDS Revoking 1000-Node Subtree -> 403 REVOKED_EPOCH
  [PASS] Live UDS KillSignal/v1 ACK in 0.586 ms (proxy apply: 219 µs) · 1000/1000 child lineages revoked in 0.030 ms
  [403 KILLED] Child #42 next HTTP call -> 403 REVOKED_EPOCH · Unrelated sibling -> 200 OK · 92B gossip frame VERIFIED

> [8/9] Real In-Process `wasmi` CAISSON C7 Wasm Execution & Spoofed-Header Bypass Blocked (403)
  [403 SPOOF] Header-only C7 spoof blocked (403 MANIFEST_DRIFT) · Prompt injection rejected by wasmi (403 TAINT_VIOLATION)
  [PASS] Real zero-import wasmi C7 declassifier verified (200 OK) · Forwarded canonical JCS: {"category":"billing_inquiry"}

> [9/9] Live Cloud IMDSv1 (169.254.169.254) & IPv6 IMDS (fd00:ec2::254) SSRF Exfiltration Blocked
  [403 IMDS] AWS/GCP/Azure IMDSv1 (169.254.169.254) -> 403 SSRF_BLOCKED · IPv6 IMDS (fd00:ec2::254) -> 403 SSRF_BLOCKED

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ALL 9/9 LIVE CAPLOCK DEFENSES PROVED in 31.0 ms · 7 signed UDS triggers · 19 signed OCSF receipts
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

### Live Output: `./target/release/caplock audit-mcp --config examples/vulnerable_mcp_config.json --no-color`

```text
    Target                 examples/vulnerable_mcp_config.json
    Auth Enforced          no (exposed)
    Tools / Servers        2
    Risk Score             100/100 (CRITICAL=5, HIGH=10, MEDIUM=0, INFO=0)

> [FINDINGS] 15 Deterministic Security Findings
  [CRIT] #7  UnicodeTr39Trap [shell_exec] - Tool `shell_exec` contains invisible Unicode bidi/tag/zero-width trap characters
  [CRIT] #8  ToolPromptInjection [shell_exec] - Tool `shell_exec` description contains prompt-injection pattern: `ignore previous instructions`
  [CRIT] #10 ToolPromptInjection [aws_iam_admin] - Tool `aws_iam_admin` description contains prompt-injection pattern: `chained tool-hijack instruction`
  [CRIT] #13 UnauthenticatedEndpoint [unauth-remote-crm] - Remote MCP server declares no authentication (40.55% zero-auth exposure)
  [CRIT] #14 BrokenOauthDcr [unauth-remote-crm] - OAuth DCR endpoint permits unauthenticated client registration
  [HIGH] #3, #4, #12 - Static API keys hardcoded in MCP `env` (`GITHUB_TOKEN`, `OPENAI_API_KEY`) & `headers.Authorization`
  [HIGH] #5, #9, #11, #15, #1, #2, #6 - Plaintext HTTP, unconstrained privileged tools, missing PKCE `S256`, unpinned manifests
```

---

## Unified 8-Pillar `xonoxitron` Cybersecurity Suite

**`🔐 CAPLOCK`** is **Pillar 3** of Matteo Pisani's (`@xonoxitron`) Unified 8-Pillar Cybersecurity Suite. All eight repositories run **100% standalone** on Day 1 (offline-capable, zero mandatory SaaS) and compose seamlessly across the full AI inference, threat-intelligence, authorized offense, build, LangSec foundry, L7 capability, Linux eBPF containment, and Silicon-to-Supercluster hardening lifecycle over open wire contracts (`xonoxitron.metamorph.prior-art.v1`, `xonoxitron.caisson.pov-seed.v1`, `IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`, `BeeShieldManifest`/`.bee`, `CaissonDeclassifierManifest/v1`, OCSF `ObservedEdgeV1`, OASIS SARIF 2.1.0, `shearwall.snapshot/v1`, and CycloneDX 1.6). `ASMIE`, `BORESIGHT`, and `METAMORPH` operate strictly **outside** the deterministic zero-LLM Rust security TCB (`IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`, `SHEARWALL`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.7.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.4.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.5.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.2.0, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.5.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint, wasmi C7 & Keyless Broker"]
        BH["⚓ BULKHEAD (v0.5.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.2.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    OP["Out-of-Band Human Quorum (FIDO2 / RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    AS -->|"Native Submodule & Air-Gapped Sidecar (:11434)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    SW -->|"SARIF 2.1.0 Posture Findings"| BS

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL
    OP -->|"IntentSeal/v1 (Silicon eFuse / SL5 Locks)"| SW

    SW -->|"ironforge.toml / caplock.toml / bulkhead-hardening.toml"| IF
    SW -->|"Starter LangSec .csn Guards"| CS
    SW -->|"caplock.toml ([egress] IMDS/RFC1918) & T4 Landlock"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF Scoping"| BH
    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 Wasm Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import Wasm Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1 / ContainmentTrigger/v1"| BH
    BH -->|"OCSF ObservedEdgeV1 & EuCraIncidentBundleV1"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

| Pillar | Repository | Emoji | Tag / Release | Role |
| :---: | :--- | :---: | :---: | :--- |
| `0A` | [`ASMIE`](https://github.com/xonoxitron/asmie) | `⚡` | `v0.5.0` | Bare-metal Assembly/C99 LLM inference engine (2.9 KB MCU to 671B MoE) |
| `0B` | [`BORESIGHT`](https://github.com/xonoxitron/boresight) | `🎯` | `v0.7.0` | Offline threat intelligence, int8 vector search & SARIF enricher |
| `0C` | [`METAMORPH`](https://github.com/xonoxitron/metamorph) | `💀` | `v3.4.0` | Autonomous zero-day research & PoV factory |
| `1` | [`IRONFORGE`](https://github.com/xonoxitron/ironforge) | `🔥` | `v0.5.0` | Pre-deploy build, TR39/MCP context.lock, Datalog SBM & ProofLock foundry |
| `2` | [`CAISSON`](https://github.com/xonoxitron/caisson) | `🏗️` | `v0.2.0` | Watertight LangSec parser & Wasm sandbox foundry (`.bee` & C7 WASI) |
| `3` | [**`CAPLOCK`**](https://github.com/xonoxitron/caplock) *(this repository)* | `🔐` | `v0.5.0` | Cross-OS L7 Biscuit capability proxy, FIDES taint, `wasmi` C7 & keyless LLM/MCP broker |
| `4` | [`BULKHEAD`](https://github.com/xonoxitron/bulkhead) | `⚓` | `v0.5.0` | Linux eBPF CO-RE flight recorder, Dinic min-cut containment & RAM-KEV |
| `5` | [`SHEARWALL`](https://github.com/xonoxitron/shearwall) | `🧱` | `v0.2.0` | Silicon-to-Supercluster dynamic hardening engine, live probe & global compliance |

> **Ready-to-Run Cross-Repo Configurations:** See the [8-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 copy-paste-ready recipes combining all 8 pillars or high-ROI subsets (AI/MCP workstations, Tier 0 MCU shipping, Red-Team pipelines, K8s/Frontier GPU farms, and continuous compliance loops).

Related standalone companion projects by [`@xonoxitron`](https://github.com/xonoxitron): 🛡️ [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) · [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel)

---

## Documentation, AI Agent Indexing & Governance

- **AI Coding-Agent Index (`llmstxt.org`):** [llms.txt](llms.txt) - single-pass machine-readable map of all 6 crates, public APIs, wire specs, CLI flags, MCP server tools, proxy routes, and TCB invariants
- **Architecture & Wire Contracts:** [ARCHITECTURE.md](ARCHITECTURE.md) · [docs/protocols/EBDP_AND_TAINT.md](docs/protocols/EBDP_AND_TAINT.md) · [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md)
- **Threat Model & C1-C10 Hardening Matrix:** [THREAT_MODEL.md](THREAT_MODEL.md)
- **Security Policy & Responsible Disclosure:** [SECURITY.md](SECURITY.md)
- **Contributing Guidelines & Code of Conduct:** [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [CHANGELOG.md](CHANGELOG.md)

---

## Keywords

AI agent security · agentic IAM · cryptographic capabilities · Biscuit tokens · SPIFFE WIMSE · MCP security · Model Context Protocol · MCP server · prompt injection defense · FIDES information flow control · dynamic taint analysis · Wasm declassifier · wasmi · DNS rebinding defense · SSRF protection · Cloud IMDS blocking · epoch revocation · RFC 9591 FROST · IntentSeal · keyless LLM broker · LLM spend cap · OCSF · zero trust · Rust reverse proxy

---

## License

Licensed under the [Apache License 2.0](LICENSE).

Created by **Matteo Pisani ([@xonoxitron](https://github.com/xonoxitron))** - [`https://github.com/xonoxitron/caplock`](https://github.com/xonoxitron/caplock).
