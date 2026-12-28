<p align="center">
  <img src="docs/assets/logo.svg" alt="CAPLOCK — Cryptographic Agentic Authority &amp; IFC Mesh" width="880" />
</p>

<p align="center">
  <a href="https://github.com/xonoxitron/caplock/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/xonoxitron/caplock/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/xonoxitron/caplock/releases/tag/v0.4.0"><img src="https://img.shields.io/badge/Version-v0.4.0-00E5FF?style=flat-square&labelColor=0B0F19" alt="Version v0.4.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-7C4DFF?style=flat-square&logo=apache&logoColor=F8FAFC&labelColor=0B0F19" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/Runtime-Cross--OS%20Pure%20Rust-00E5FF?style=flat-square&logo=rust&logoColor=00E5FF&labelColor=0B0F19" alt="Cross-OS Pure Rust" />
  <img src="https://img.shields.io/badge/PDP%20Verify-0.28%20%C2%B5s%20Offline%20Biscuit-7C4DFF?style=flat-square&labelColor=0B0F19" alt="0.28 us PDP" />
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
  <a href="#unified-7-tool-xonoxitron-cybersecurity-suite">Ecosystem</a> ·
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

| Core Primitive | Cryptographic / Deterministic Guarantee | Target SLA | Measured (`v0.4.0` Release) |
|---|---|---:|---:|
| **1. Out-of-Band `IntentSeal/v1`** | RFC 8785 JCS canonical WYSIWYS mandates signed via separate-device FIDO2 + RFC 9591 FROST $M$-of-$N$ Ed25519 quorums (`<=5/wk/user` rate cap, zero solo recovery) | `0 ms` hot path | **`94.2 µs`** verify |
| **2. Execution-Bound Authority (`Biscuit` + `EBDP/v1`)** | SPIFFE/WIMSE identity + pinned `agent_checksum` + L1 `ArcSwapOption` `CompiledCapToken` + strict cofactorless batch Ed25519 + 64-stripe single-use `EBDP/v1` | `<500 ns` hot auth | **`275 ns`** (`3.49M/s`) hot · **`33.3 µs`** `EBDP` batch-32 |
| **3. `FIDES` `(C,I)` Taint IFC, Hard Context Split & C7 Declassifiers** | Wait-free `ArcSwap<TaintPdp>` + O(1) first-byte prefix buckets + LUT 32B `LineageHex` + pinned `CAISSON` C7 zero-import WASI declassifiers (`X-Caplock-Declassifier-Digest` -> `403 MANIFEST_DRIFT`): **never** permits `C=SECRET` and `I=UNTRUSTED` in one context window | `<250 ns` PDP | **`54 ns`** (`17.52M/s`) PDP · **`88 ns`** 16B lineage |
| **4. `<50 ms` Sparse Epoch-Tree & Multi-Sidecar Gossip** | Wait-free `ArcSwap` 10k-node tree (`/16` bitset + 2 KiB Bloom) + 92B signed gossip + opt-in authenticated `/_caplock/epochs/{root,sync}` + lock-free CAP Lease (`>2 s` Tier-0 fail-closed) | `<80 ns` lookup · `<50 ms` kill | **`32 ns`** (`30.48M/s`) · **`0.422 ms`** live UDS kill |
| **5. Keyless LLM/MCP Broker, Velocity GCRA, Hash-Chained Ledger & `CHeaT`** | Direct `hyper-util` HTTP/1.1 + SSE proxy, atomic `140 ns` GCRA velocity circuit breaker (`429`), async hash-chained `ActionReceipt/v1` (`caplock receipt verify`), and adaptive Stride-16 `CHeaT` | `<3 µs` (`>2.6 GB/s`) scan | **`1.37 µs`** (`5,669 MB/s`) 8 KiB vs 1k canaries |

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
        TOKEN["caplock-token: agent_checksum + 0.28us Biscuit + Batch EBDP/v1"]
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

CAPLOCK runs **100% standalone** on Linux, macOS, Windows, Docker, Kubernetes, and serverless runtimes, and interoperates seamlessly across the Unified 7-Tool `xonoxitron` Cybersecurity Suite over open Apache-2.0 wire contracts (`IntentSeal/v1`, `BuildTrustBundle/v1`, `CaissonDeclassifierManifest/v1`, 16-byte `X-Caplock-Lineage`, and `KillSignal/v1` + `ContainmentTrigger/v1`). See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), and [docs/protocols/EBDP_AND_TAINT.md](docs/protocols/EBDP_AND_TAINT.md).

---

## Workspace Crate Layout

| Crate | Path | `no_std` | Tests | Responsibility |
|---|---|:---:|---:|---|
| **`intentseal-verify`** | [`crates/intentseal-verify`](crates/intentseal-verify) | Yes (`alloc`) | 41 | Minimal `#![forbid(unsafe_code)]` stack-sorted/streaming RFC 8785 JCS + `IntentSeal/v1` Ed25519/FROST verifier (`CAPLOCK_POLICY_UPDATE`), `PromptRateGuard`, OOB device attestation, and `BehavioralDeltaDetector` |
| **`caplock-token`** | [`crates/caplock-token`](crates/caplock-token) | No | 59 | `BuildTrustBundle/v1` DSSE PAE verifier, `caisson://declassifier/<id>` C7 pin registry (`verify_caisson_declassifier_pin`), deterministic `agent_checksum`, strict cofactorless batch Ed25519, L1 `ArcSwapOption` `CompiledCapToken` (`275 ns`), and single/batch-32 `EBDP/v1` permits |
| **`caplock-taint`** | [`crates/caplock-taint`](crates/caplock-taint) | No | 43 | `FIDES` `(C,I)` dynamic IFC lattice, Hard Context Split (`!(C=SECRET && I=UNTRUSTED)`), first-byte-indexed wait-free `TaintPdp` (`54 ns`) with optional `CAISSON` C7 `wasm_blake3`/`max_fuel` declassifier pins, and LUT 16B `X-Caplock-Lineage` codec (`88 ns`) |
| **`caplock-epoch`** | [`crates/caplock-epoch`](crates/caplock-epoch) | No | 83 | Wait-free `ArcSwap` Sparse `EpochTree` (`32 ns`, `/16` bitset + 2 KiB Bloom), 92B `EpochRevocationFrame/v1` gossip + `EpochSyncLog`, atomic Tiered CAP Lease, `KillSignal/v1` & `ContainmentTrigger/v1`, and Stride-16 `CHeaT` (`5.67 GB/s`) |
| **`caplock-proxy`** | [`crates/caplock-proxy`](crates/caplock-proxy) | No | 123 | Direct `hyper-util` HTTP/1.1 + SSE MCP/API/LLM proxy, `CaissonDeclassifierManifest/v1` strict Ed25519/JCS verifier & single-valued `X-Caplock-Declassifier-Digest` enforcement (`403 MANIFEST_DRIFT`), `140 ns` atomic GCRA velocity circuit breaker (`429`), async BLAKE3 hash-chained OCSF receipt signer + `O(N)` batch verifier, opt-in authenticated `/_caplock/epochs/{root,sync}` gossip sync, `BORESIGHT`-enrichable MCP auditor, Prometheus metrics, W3C `traceparent`, and `caplock.toml` hot-reload |
| **`caplock-cli`** | [`crates/caplock-cli`](crates/caplock-cli) | No | 28 | Enterprise `caplock` binary (`wrap`, `policy` with `--bundle` C7 pin cross-check, `receipt`, `bench`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`) with Obsidian-Cyan Vault UI & global `--json` mode |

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

# 5. Validate a declarative caplock.toml Policy-as-Code file offline (incl. CAISSON C7 pins, [velocity] & [gossip])
./target/release/caplock policy validate examples/caplock.toml
# Optionally cross-check CAISSON C7 declassifier wasm_blake3 pins against a signed BuildTrustBundle/v1:
# ./target/release/caplock policy validate examples/caplock.toml --bundle bundle.dsse.json --bundle-pubkey <64-hex>

# 6. Verify a tamper-evident hash-chained ActionReceipt/v1 NDJSON audit ledger offline
./target/release/caplock receipt verify /var/log/caplock/receipts.ndjson --pubkey <64-hex-or-path> --verify-dsse

# 7. Run the built-in 12-benchmark zero-harness wire-latency & live loopback proxy suite
./target/release/caplock bench --json

# 8. Run the live L7 proxy with Policy-as-Code (SIGHUP hot-reload) + Prometheus /_caplock/metrics
./target/release/caplock wrap \
  --policy examples/caplock.toml \
  --listen 127.0.0.1:8787 \
  --control-sock /tmp/caplock-control.sock
# Scrape Prometheus metrics: curl http://127.0.0.1:8787/_caplock/metrics
# Live atomic hot-reload (Unix): kill -HUP <pid>
```

> Add `--json` to **any** subcommand for deterministic machine-readable JSON output. See [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md) for full deployment guides (`wrap`, `policy`, `receipt`, `bench`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`, Prometheus scraping, multi-sidecar epoch gossip sync, Docker, and `IRONFORGE`/`BULKHEAD` interop).

---

## Live Verification & Benchmarks

All results below were measured live on Linux (`x86_64`, `rustc 1.96.0`, `--release`, `9.5 MiB` stripped binary, zero warnings under `clippy::pedantic`, `--all-features`, `missing_docs`, `RUSTDOCFLAGS="-D warnings"`, and `#![forbid(unsafe_code)]`):

- **Workspace Test Suite (`cargo test --workspace --locked`):** **377 / 377 passed, 0 failed** across all 6 crates (`intentseal-verify`: 41, `caplock-token`: 59, `caplock-taint`: 43, `caplock-epoch`: 83, `caplock-proxy`: 123, `caplock-cli`: 28) — including `proptest` fuzz suites across all 5 library crates, `CAISSON` C7 declassifier pinning + `403 MANIFEST_DRIFT` + multi-header smuggling tests, 3-sidecar live HTTP epoch gossip sync, 128-task velocity concurrency stress, and SSE chunk-split fuzzers.
- **`#![no_std]` Verification (`cargo check` & `cargo test -p intentseal-verify --no-default-features --locked`):** **PASS (27 / 27)** (pure `no_std` + `alloc`, `#![forbid(unsafe_code)]`).
- **Zero-Panic Static Audit (`crates/*/src/**/*.rs` non-test):** **0** `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()`, or `unsafe`.

### Measured `v0.1.0 -> v0.2.0 -> v0.4.0` Release Speedups (`./target/release/caplock bench --json`, `12/12` SLAs PASS)

| Hot-Path Benchmark | Suite | `v0.1.0` | `v0.2.0` p50 | **`v0.4.0` p50** | **`v0.4.0` p99** | **Throughput** | **Speedup** |
|---|---|---:|---:|---:|---:|---:|---:|
| **`captoken_hot_verify`** (L1 `ArcSwapOption` + 4-lane hash + inline set) | `crypto` | `~120 µs` | `864 ns` | **`275 ns`** | **`461 ns`** | **`3.49M ops/s`** | **`3.14x`** vs `v0.2` (`~436x` vs `v0.1`) |
| **`captoken_cold_verify`** (2-hop decode + strict batch Ed25519) | `crypto` | `~130 µs` | `115.6 µs` | **`95.7 µs`** | **`167.6 µs`** | **`9.86k ops/s`** | **`1.21x`** vs `v0.2` |
| **`ebdp_verify_and_replay`** (streaming JCS + stack buf + 1-2 lock stripe) | `crypto` | `~85 µs` | `61.0 µs` | **`61.3 µs`** | **`82.1 µs`** | **`15.7k ops/s`** | **`1.39x`** vs `v0.1` |
| **`ebdp_batch_32_verify`** *(NEW — 32-permit strict cofactorless batch)* | `crypto` | *(n/a)* | *(n/a)* | **`33.3 µs/op`** | **`47.4 µs/op`** | **`29.1k ops/s`** | **`1.84x`** vs single |
| **`receipt_chain_1k_verify`** *(NEW — 1k hash-chained ledger + 64-batch Ed25519)* | `crypto` | *(n/a)* | *(n/a)* | **`39.2 µs/rcpt`** | **`41.6 µs/rcpt`** | **`25.4k rcpts/s`** | `O(N)` forensic verify |
| **`lineage_16b_encode_decode`** (256B/512B LUT + zero-repack SipHash-2-4) | `taint` | `~210 ns` | `96 ns` | **`88 ns`** | **`146 ns`** | **`9.91M ops/s`** | **`2.39x`** vs `v0.1` |
| **`taint_pdp_evaluate`** (wait-free `ArcSwap` + O(1) first-byte buckets) | `taint` | `~650 ns` | `83 ns` | **`54 ns`** | **`141 ns`** | **`17.52M ops/s`** | **`1.54x`** vs `v0.2` (`12.0x` vs `v0.1`) |
| **`epoch_tree_10k_lookup`** (`/16` direct 8 KiB bitset + 2 KiB Bloom) | `epoch` | `~340 ns` | `61 ns` | **`32 ns`** | **`33 ns`** | **`30.48M ops/s`** | **`1.91x`** vs `v0.2` (`10.6x` vs `v0.1`) |
| **`cheat_8kib_scan`** (8 KiB vs 1k canaries, Stride-16 2-bit Bloom + SWAR) | `epoch` | `69.6 µs` (`112 MB/s`) | `3.65 µs` (`2,130 MB/s`) | **`1.37 µs`** | **`2.24 µs`** | **`5,669 MB/s`** | **`2.66x`** vs `v0.2` (`50.7x` vs `v0.1`) |
| **`velocity_limiter_check`** *(NEW — dual agent+tenant atomic GCRA CAS)* | `proxy` | *(n/a)* | *(n/a)* | **`140 ns`** | **`201 ns`** | **`6.83M ops/s`** | lock-free `429` breaker |
| **`live_loopback_proxy_api`** (`hyper-util` HTTP/1.1 + async chained receipt) | `proxy` | `~850 µs` | `369.7 µs` (`516 µs` loaded) | **`260.2 µs`** (`175 µs` min) | **`660.4 µs`** | **`3.61k req/s`** | **`1.42x–2.0x`** vs `v0.2` (`~3.3x` vs `v0.1`) |
| **`live_loopback_proxy_mcp`** (JSON-RPC + zero-clone args + manifest pin) | `proxy` | `~1,050 µs` | `522.2 µs` (`581 µs` loaded) | **`303.9 µs`** (`222 µs` min) | **`725.5 µs`** | **`3.13k req/s`** | **`1.72x–1.9x`** vs `v0.2` (`~3.5x` vs `v0.1`) |

### Live Output: `./target/release/caplock demo --no-color`

```text
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  [CAPLOCK] LIVE 2027 AGENTIC DEFENSE SHOWCASE (ALL 7 DEFENSES)
  Ephemeral TCP upstream · Live CaplockProxy · Live AF_UNIX control.sock + trigger.sock · 0% faked
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

> [1/7] Real RFC 9591 2-of-3 FROST IntentSeal/v1 Hop-0 Mandate + OOB & PromptRateGuard
  [PASS] 2-of-3 FROST Ed25519-SHA512 mandate verified in 94.2 µs (OOB Secure Enclave, host-tpm spoof REJECTED)
    FROST Group VK         292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013
    PromptRateGuard        1/5 weekly Tier-0 budget used

> [2/7] BuildTrustBundle agent_checksum + <0.05 ms Biscuit Attenuation + Single-Use EBDP/v1
  [PASS] 200 OK · Offline CapToken hot verify: 0.27 µs · Non-monotonic widening REJECTED
    agent_checksum         blake3:911c0563a45b81c68c64d1df0e5d0aa5cfc803091ae3ecefef047bd87db2f5ac
    X-Caplock-Lineage      002a00ad9fa700010000000000019b93 (12-bit SipHash MAC VALID)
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
  [PASS] Live UDS KillSignal/v1 ACK in 0.422 ms (proxy apply: 175 µs) · 1000/1000 child lineages revoked in 0.030 ms
  [403 KILLED] Child #42 next HTTP call -> 403 REVOKED_EPOCH · Unrelated sibling -> 200 OK · 92B gossip frame VERIFIED

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ALL 7/7 LIVE CAPLOCK DEFENSES PROVED in 16.9 ms · 5 signed UDS triggers · 15 signed OCSF receipts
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

## Unified 7-Tool `xonoxitron` Cybersecurity Suite

All seven repositories run **100% standalone** on Day 1 (offline-capable, zero mandatory SaaS) and compose seamlessly across the full AI inference, threat-intelligence, authorized offense, build, LangSec foundry, L7 capability, and Linux eBPF containment lifecycle over open wire contracts (`xonoxitron.metamorph.prior-art.v1`, `xonoxitron.caisson.pov-seed.v1`, `IntentSeal/v1`, `BuildTrustBundle/v1`, 16B `X-Caplock-Lineage`, `KillSignal/v1`, `ContainmentTrigger/v1`, `BeeShieldManifest`/`.bee`, `CaissonDeclassifierManifest/v1`, OCSF `ObservedEdgeV1`, OASIS SARIF 2.1.0, and CycloneDX 1.6). `ASMIE`, `BORESIGHT`, and `METAMORPH` operate strictly **outside** the deterministic zero-LLM Rust security TCB (`IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`), and `METAMORPH` never signs production `IntentSeal/v1` specs (`NO_AI_AUTHORED_SPECS`):

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel & Authorized Offense (Outside Zero-LLM Defense TCB)"]
        AS["ASMIE (v0.4.1, MIT) - Bare-Metal Assembly/C99 LLM Substrate (2.9KB MCU to 671B MoE, :11434 Sidecar)"]
        BS["BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Recon, Int8 Vectors & SARIF/SBOM/OCSF Enricher"]
        MM["METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research, Variant Hunting & PoV Factory"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, N-PR Datalog SBM/v1, ProofLock, BuildTrustBundle/v1"]
        CS["CAISSON (v0.1.0, Apache-2.0) - Dual-Lineage LangSec Foundry (Jailed FTLC + Clang-WASI, .bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit, FIDES (C,I) Taint, C7 Declassifiers, <50ms Epoch Kill"]
        BH["BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Airlock Min-Cut, RAM-KEV, .bee Watchdog"]
    end

    OP["Human Quorum (Out-of-Band FIDO2 / RFC 9591 FROST IntentSeal/v1)"]

    AS -->|"Embedded libasmie Submodule (ASPX Prefix, LoRA)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"Curated CTI Packs & SARIF/SBOM Enrich"| IF
    BS -->|"CVE/KEV & Bypass PoV Seeds"| CS
    BS -->|"Offline KEV Catalog & OCSF Enrich"| BH
    BS -.->|"Offline MCP 2025-06-18 (Pinned behind Proxy)"| CL
    MM -->|"OASIS SARIF 2.1.0 Findings"| IF
    MM -->|"Untrusted PoV Seed (xonoxitron.caisson.pov-seed.v1)"| CS
    CL -.->|"Zero-Trust L7 Broker & FIDES Sandboxing"| AS
    CL -.->|"L7 Broker & FIDES Sandboxing"| MM
    MM -.->|"Authorized Purple-Team Chains & Stage H Detections"| BH

    OP -->|"IntentSeal/v1 (NO_AI_AUTHORED_SPECS)"| IF
    OP -->|"IntentSeal/v1 (FROST 2-of-3 Quorum)"| CS
    OP -->|"IntentSeal/v1 (Hop-0 Mandate & Policy)"| CL

    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6 + SARIF"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH

    CL -->|"16B X-Caplock-Lineage + ContainmentTrigger/v1"| BH
    BH -->|"KillSignal/v1 (<50ms EpochTree Subtree Revoke)"| CL
    BH -->|"OCSF ObservedEdgeV1 & Sanitized Reproducers"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

| Pillar | Repository | Version & License | Plane | Core Role |
| :-: | :--- | :---: | :--- | :--- |
| **0A** | ⚡ [**`xonoxitron/asmie`**](https://github.com/xonoxitron/asmie) | `v0.4.1` · MIT | Bare-Metal Local AI Inference Substrate | Pure multi-ISA assembly + freestanding ISO C99 LLM engine (`2.9 KB` Nano-MCU to `671B+` MoE, `2.39x` OpenBLAS, TurboQuant KV, MXFP4, DeltaNet, `.asml` LoRA, `ASPX` prefix, OpenAI/Ollama `:11434` sidecar, MCP `2025-06-18`, Linux sandbox, 6 zero-dep SDKs). Strictly outside the zero-LLM defense TCB; powers `BORESIGHT` submodule & air-gapped `METAMORPH`. |
| **0B** | 🎯 [**`xonoxitron/boresight`**](https://github.com/xonoxitron/boresight) | `v0.6.0` · MIT | Offline Threat-Intel, Recon & Enrich Plane | 100% local offline threat-intel, recon, Int8 vector retrieval & SARIF/SBOM/OCSF enricher powered natively by `ASMIE` (`15,316` H1 reports, `11` feeds, `6,354` CVEs, `1,863` KEV, `74,840` Int8 `ARAG v1` vectors, MCP `2025-06-18`, KEV/CTI/PoV seed & `xonoxitron.metamorph.prior-art.v1` exporter). |
| **0C** | 💀 [**`xonoxitron/metamorph`**](https://github.com/xonoxitron/metamorph) | `v3.2.0` · Apache-2.0 | Autonomous Zero-Day Research & PoV Factory | 9-stage differential vulnerability-research, variant-hunting & authorized red/purple-team PoV factory (`M->H`, 16 fail-closed gates, 33 playbooks + `index.json`, PoC quarantine/lint, CVE 5.1 / CVSS 4.0 dossiers, 47-kind agent-trap bypass, multi-agent swarm) consuming air-gapped `ASMIE` (`:11434`) & `BORESIGHT` prior-art. Strictly outside the zero-LLM defense TCB (`NO_AI_AUTHORED_SPECS`). |
| **1** | 🔥 [**`xonoxitron/ironforge`**](https://github.com/xonoxitron/ironforge) | `v0.4.0` · Apache-2.0 | Pre-Deploy Build, Supply-Chain & Merge Control Plane | Pure Rust (`0` runtime LLMs): hermetic TR39/MCP `context.lock`, cumulative $N$-PR Flat-CSR Datalog `SBM/v1` ledger, Gate 3 `NO_AI_AUTHORED_SPECS` `ProofLock`, RFC 9591 FROST `IntentSeal/v1`, deterministic CycloneDX 1.6 SBOM, and signed EU CRA 2027 `BuildTrustBundle/v1`. |
| **2** | 🧱 [**`xonoxitron/caisson`**](https://github.com/xonoxitron/caisson) | `v0.1.0` · Apache-2.0 | Out-of-Band LangSec `.bee` & C7 Declassifier Foundry | Out-of-band split-plane dual-lineage foundry (jailed `ftlc-caisson` + `--facts` certifier + 200-mutant PoV + outer Clang ASan/WASI MVP + `wasmparser` + FROST `IntentSeal/v1`) compiling signed `BULKHEAD` `EnvoyWasm` `.bee` shields and `CAPLOCK` C7 zero-import WASI declassifiers. |
| **3** | 🔐 [**`xonoxitron/caplock`**](https://github.com/xonoxitron/caplock) *(this repository)* | `v0.4.0` · Apache-2.0 | Cross-OS L7 Capability, `FIDES` `(C,I)` Taint & Broker | Pure Rust (`0` runtime LLMs, `0` kernel drivers): `0.28 us` offline Biscuit tokens, single/batch `EBDP/v1`, `54 ns` `FIDES` `(C,I)` dynamic taint gate + pinned C7 declassifiers, `32 ns` wait-free epoch revocation + gossip sync, `5.67 GB/s` `CHeaT` tripwires, `140 ns` GCRA velocity breaker, hash-chained OCSF audit ledger, and keyless LLM/MCP broker. |
| **4** | ⚓ [**`xonoxitron/bulkhead`**](https://github.com/xonoxitron/bulkhead) | `v0.4.0` · Apache-2.0 | Linux eBPF CO-RE Sensing, Min-Cut, RAM-KEV & Forensics | Pure Rust + static eBPF CO-RE (`0` runtime LLMs, `0` Ring-0 kmods): 64B `CausalEdge` flight recorder (`48B` peak stack), `5-283 us` Airlock Dinic min-cut + Split-Isolation, `22 ms` cached ELF RAM-KEV, JIT-LLM malware sniffer, `.bee` admission/shadow-gate/`<10 ms` watchdog, `10.1M/s` SIEM compression, and `<24h` atomic EU CRA forensics. |

Related companion projects by [`@xonoxitron`](https://github.com/xonoxitron): [`bounty-report-studio`](https://github.com/xonoxitron/bounty-report-studio) · [`ebpf-sentinel`](https://github.com/xonoxitron/ebpf-sentinel)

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
