# CAPLOCK Architecture

## 1. Design Philosophy & Four Unbreakable Laws

**CAPLOCK** is the deterministic L7 authority, out-of-band human intent, dynamic information-flow control (IFC), and keyless inference wire mesh for autonomous AI agent fleets. Its architecture follows four strict laws:

1. **Compact, Memory-Safe Deterministic TCB (~20.5K LoC Rust):** Assume every LLM, prompt context, external document, and untrusted agent worker is 100% adversarial. All security decisions execute inside audited pure Rust (`#![forbid(unsafe_code)]` enforced across all 6 workspace crates).
2. **Zero Runtime LLMs in Any Blocking Path:** No probabilistic judge or prompt classifier sits inline. Authorization, taint joins, and revocation execute in **0.05 ms – 3.0 ms** with **0%** runtime inference tax.
3. **Zero Kernel Drivers (Cross-OS User-Space Portability):** Runs identically on Linux, macOS, Windows, Docker, Kubernetes, AWS Lambda/Fargate, and SaaS boundaries without Ring-0 kernel modules or kernel-version matrices.
4. **Open Wire Interoperability:** Runs 100% standalone on Day 1 while composing natively across the Unified 9-Pillar `xonoxitron` Cybersecurity Suite (`ASMIE`, `BORESIGHT`, `METAMORPH`, and `BOUNTY-REPORT-STUDIO` outside the zero-LLM defense TCB; `IRONFORGE`, `CAISSON`, `CAPLOCK`, `BULKHEAD`, and `SHEARWALL` inside the zero-LLM Pure-Rust TCB) via open Apache-2.0 wire contracts.

---

## 2. System Topology & Crate Dependency DAG

```mermaid
flowchart TB
    CLI["caplock-cli (caplock binary)"] --> PROXY["caplock-proxy (L7 MCP/HTTP2 + Keyless LLM Broker + CHeaT)"]
    CLI --> SEAL["intentseal-verify (#![no_std] + alloc)"]
    CLI --> TOKEN["caplock-token (agent_checksum + Biscuit + EBDP/v1)"]
    CLI --> TAINT["caplock-taint (FIDES C,I + Hard Split + 16B Lineage)"]
    CLI --> EPOCH["caplock-epoch (Sparse Epoch-Tree + 92B Frame + CAP Lease)"]

    PROXY --> SEAL
    PROXY --> TOKEN
    PROXY --> TAINT
    PROXY --> EPOCH

    TOKEN --> SEAL
    TOKEN --> TAINT
    EPOCH --> SEAL
```

### Crate Responsibilities

| Crate | TCB Boundary & Core Primitives | Safety Policy |
|---|---|---|
| **`intentseal-verify`** | Canonical RFC 8785 JCS serializer/normalizer, `IntentSeal/v1` schema parser, Ed25519 / FIDO2 / FROST $M$-of-$N$ signature verification, nonce/expiry validation, behavioral delta inspection. Shared directly by `CAPLOCK` and `IRONFORGE`. | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` |
| **`caplock-token`** | `agent_checksum` BLAKE3 binding (`tr39_prompt_digest`, pinned MCP `tools/list` Merkle root, model digest, container/binary digest), offline monotonic Biscuit-style Datalog attenuation (`0.049 ms`), SPIFFE/WIMSE PoP validation, and single-use `EBDP/v1` canonical call-hash permits with replay ring. | `#![forbid(unsafe_code)]` |
| **`caplock-taint`** | `FIDES` `(C,I)` lattice (`taint_C` 32-bit confidentiality bitmask, `taint_I` 16-bit integrity tier), Hard Context Split invariant (`!(C=SECRET && I=UNTRUSTED)`), `Progent`-style monotonic sink rules & session entropy caps, and 16-byte `X-Caplock-Lineage` hex codec with 12-bit SipHash-2-4 MAC. | `#![forbid(unsafe_code)]` |
| **`caplock-epoch`** | Sparse Epoch Merkle Tree & O(1) prefix revocation lookup (`<5 µs`), 92-byte signed `EpochRevocationFrame/v1` wire codec (`<50 ms` fleet fan-out), Tiered CAP Lease state machine (`>2.0 s` Tier-0 fail-closed, Tier-1 graceful Biscuit TTL fallback), and `KillSignal/v1` + `ContainmentTrigger/v1` envelopes. | `#![forbid(unsafe_code)]` |
| **`caplock-proxy`** | Async HTTP/2, Streamable-HTTP & stdio MCP proxy, Envoy `ext_authz` adapter, Keyless LLM Inference Broker (HSM/KMS key injection + atomic per-lineage USD/token/loop circuit breakers + strict JCS typed IPC), passive 200-LoC `CHeaT` dormant-parameter/honeytoken tripwire, and signed OCSF `ActionReceipt/v1` emission. | `#![forbid(unsafe_code)]` |
| **`caplock-cli`** | Single static `caplock` binary (`wrap`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`) with Obsidian-Cyan Vault output and `--json` mode on every subcommand. | `#![forbid(unsafe_code)]` |

---

## 3. Seven-Step Inline L7 Enforcement Pipeline

Every intercepted MCP tool invocation, API call, or LLM egress request passes through seven deterministic stages inside `caplock-proxy`:

1. **Workload Identity & Manifest Pinning:** Verify SPIFFE/WIMSE mTLS SVID + Proof-of-Possession Ed25519 signature and assert `agent_checksum` matches the pinned live MCP `tools/list` BLAKE3 Merkle root (seeded from `IRONFORGE`'s `BuildTrustBundle/v1` or local lockfile).
2. **O(1) Epoch-Tree Revocation Check (`<5 µs`):** Match the request's 64-bit `epoch_prefix` against the local Sparse Epoch-Tree prefix bitmap and enforce the Tiered CAP Lease freshness policy.
3. **Offline Capability Attenuation (`~0.05 ms`):** Verify the Biscuit-style `IBCT` authority chain offline—confirming monotonic narrowing across `max_depth`, `max_spend_microusd`, `allowed_tools`, `forbidden_sinks`, and `context_class`.
4. **Dynamic `(C,I)` Taint IFC & `CHeaT` Canary Evaluation:** Update session taint labels via `FIDES` lattice joins, verify the Hard Context Split invariant (`!(C=SECRET && I=UNTRUSTED)`), and inspect passive `CHeaT` dormant parameters/honeytokens. Any canary touch fires instant `<50 ms` epoch revocation plus `ContainmentTrigger/v1` without mutating benign state.
5. **Single-Use `EBDP/v1` Verification (Tier-2/3 Mutating & Egress Calls):** Canonicalize `(target_uri || tool_name || canonical_args)` via RFC 8785 JCS, validate the short-lived (5–30 s) HSM-signed `EBDP/v1` call-hash permit, and atomically record `permit_id` / `nonce` in the bounded replay ring.
6. **Least-Privilege Execution Dispatch:**
   - **LLM Egress:** Route through the Keyless Inference Broker (`HSM/KMS` key injection + atomic USD/token/loop circuit breakers).
   - **Protected MCP / Cloud / SaaS / Git:** Inject brokered short-lived credentials and stamp the 32-char lowercase hex `X-Caplock-Lineage` header (`LineageTaint/v1`).
7. **Cryptographic Telemetry & Audit Receipt:** Emit a signed `in-toto`/OCSF `ActionReceipt/v1` into the append-only causal DAG with OpenTelemetry `trace_id` correlation.

---

## 4. Tiered CAP Lease Policy (Availability vs. Safety Under Partition)

Naive fail-open revocation invites 27-second lateral breakouts; naive global fail-closed revocation turns a control-plane blip into a self-inflicted DoS. CAPLOCK resolves CAP tension via tiered leases:

- **Tier-0 Mutating / Destructive / Egress Operations** (`aws:iam:*`, Helpdesk MFA reset, KMS/Backup ops, payment/release sinks): **Fail-Closed** if the local proxy's signed regional Epoch Lease heartbeat is stale by **`> 2.0 s`** (`TIER0_MAX_LEASE_STALE_MS = 2_000`).
- **Tier-1 Standard Authenticated Operations** (standard API mutations, Keyless LLM inference routes): **Fail-Closed** if the signed heartbeat is stale by **`> 10.0 s`** (`TIER1_MAX_LEASE_STALE_MS = 10_000`).
- **Tier-2 Read-Only Operations** (`GET` lookups, read-only status/code queries): **Graceful Degradation** up to **`60.0 s`** (`TIER2_MAX_LEASE_STALE_MS = 60_000`) bounded strictly by offline Biscuit TTLs, preventing control-plane jitter from causing fleet outages.

---

## 5. Cross-Plane Protocol Contracts (Four Shared Open Specs)

| Protocol | Direction | Transport / Format | Purpose |
|---|---|---|---|
| **`IntentSeal/v1`** | Out-of-Band Approver → `CAPLOCK` & `IRONFORGE` | RFC 8785 JCS + FIDO2 / FROST Ed25519 | Hop-0 agent mandates, Helpdesk/Backup/KMS approvals, policy updates, and build/boundary waivers |
| **`BuildTrustBundle/v1`** | `IRONFORGE` → `CAPLOCK` | `in-toto` v1 / Sigstore OCI attestation | Seeds pinned `agent_checksum`, MCP `tools/list` BLAKE3 roots, and default-deny Tier-0 `EBDP` sinks |
| **`LineageTaint/v1` (16B `X-Caplock-Lineage`)** | `CAPLOCK` → `BULKHEAD` | 32-char lowercase hex in HTTP/gRPC/MCP headers, W3C `baggage`, or env | Stamps 8B `epoch_prefix`, 4B `taint_C`, 2B `taint_I`, and 2B `flags` + 12-bit SipHash-2-4 MAC directly into Linux eBPF `TASK_STORAGE` |
| **`KillSignal/v1` & `ContainmentTrigger/v1`** | `BULKHEAD` ↔ `CAPLOCK` | `/run/caplock/control.sock` & `/run/bulkhead/trigger.sock` + mTLS gRPC | `<50 ms` global subtree revocation on host containment; `<5 ms` host soft-fence on L7 `CHeaT`/taint/EBDP violation |

### 5.1 Unified 9-Pillar `xonoxitron` Cybersecurity Suite

**`🔐 CAPLOCK`** is Pillar 3 (Cross-OS L7 Capability, `FIDES` `(C,I)` Taint & Keyless LLM/MCP Broker) of the Unified 9-Pillar `xonoxitron` Cybersecurity Suite. `⚡ ASMIE` (`v0.5.0`), `🎯 BORESIGHT` (`v0.6.0`), `💀 METAMORPH` (`v3.2.0`), and `🛡️ BOUNTY-REPORT-STUDIO` (`v1.3.0`) operate strictly outside the zero-LLM deterministic runtime defense TCB (`🔥 IRONFORGE`, `🏗️ CAISSON`, `🔐 CAPLOCK`, `⚓ BULKHEAD`, `🧱 SHEARWALL`). See the [9-Pillar Dream Team Synergy Playbooks](https://github.com/xonoxitron/shearwall/blob/main/docs/DREAM_TEAM_PLAYBOOKS.md) for 6 ready-to-run cross-repo architectures:

```mermaid
flowchart TB
    subgraph AI_OFF["Local AI Substrate, Offline Intel, Authorized Offense & Disclosure (Outside Zero-LLM Defense TCB)"]
        AS["⚡ ASMIE (v0.5.0, MIT) - Bare-Metal Assembly/C99 LLM Inference Engine (2.9 KB MCU to 671B MoE)"]
        BS["🎯 BORESIGHT (v0.6.0, MIT) - Offline Threat Intel, Int8 Vector Search & SARIF/SBOM/OCSF Enricher"]
        MM["💀 METAMORPH (v3.2.0, Apache-2.0) - Autonomous Zero-Day Research & PoV Factory"]
        BRS["🛡️ BOUNTY-REPORT-STUDIO (v1.3.0, MIT) - Zero-Dep Offline Bug Bounty & Disclosure Workbench"]
    end

    subgraph BUILD["Pre-Deploy & Out-of-Band Defense Synthesis (0% Runtime Tax, 0 Runtime LLMs)"]
        IF["🔥 IRONFORGE (v0.4.0, Apache-2.0) - TR39/MCP context.lock, Datalog SBM/v1 & ProofLock Foundry"]
        CS["🏗️ CAISSON (v0.1.1, Apache-2.0) - Watertight LangSec Parser & Wasm Sandbox Foundry (.bee & C7 WASI)"]
    end

    subgraph RUNTIME["Deterministic Runtime Defense & Hardening Planes (0 Runtime LLMs, 0 Ring-0 Kmods)"]
        CL["🔐 CAPLOCK (v0.4.0, Apache-2.0) - Cross-OS L7 Biscuit Proxy, FIDES Taint & Keyless LLM/MCP Broker"]
        BH["⚓ BULKHEAD (v0.4.0, Apache-2.0) - Linux eBPF CO-RE Flight Recorder, Dinic Min-Cut & RAM-KEV"]
        SW["🧱 SHEARWALL (v0.1.0, Apache-2.0) - Silicon-to-Supercluster Dynamic Hardening, Probe & 55-Reg Oracle"]
    end

    OP["Out-of-Band Human Quorum (FIDO2 / RFC 9591 FROST 2-of-3 IntentSeal/v1)"]

    AS -->|"Native Submodule & Air-Gapped Sidecar (:11434)"| BS
    AS -->|"Air-Gapped Local Sidecar (:11434)"| MM
    BS <-->|"xonoxitron.metamorph.prior-art.v1"| MM
    BS -->|"KEV-Enriched SARIF 2.1.0"| BRS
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
    SW -->|"caplock.toml & T4 Landlock Profiles"| CL
    SW -->|"eBPF-Safe KSPP & CAP_BPF Scoping"| BH
    CS -->|"SBM/v1 + FormalCertificateV1 + CycloneDX 1.6"| IF
    IF -->|"BuildTrustBundle/v1 (Pinned MCP & C7 WASI Roots)"| CL
    IF -->|"BuildTrustBundle/v1 (ELF Build-IDs, Edges, KEV Map)"| BH
    CS -->|"Signed C7 Zero-Import WASI Declassifiers"| CL
    CS -->|"Signed EnvoyWasm .bee Capsules (ttl<=14d)"| BH
    CL <-->|"16B X-Caplock-Lineage / KillSignal/v1 / ContainmentTrigger/v1"| BH
    BH -->|"OCSF ObservedEdgeV1 & EuCraIncidentBundleV1"| IF
    BH -->|"Signed EuCraIncidentBundleV1 + Reproducer"| CS
```

---

## 6. Latency & Resource Budgets

| Execution Path | Target p50 / p99 | Notes |
|---|---|---|
| Tier-1 Read-Only MCP / API Call | **0.08 ms / 0.35 ms** | mTLS SVID reuse + `<5 µs` Epoch Bitmap + `0.05 ms` Biscuit + `(C,I)` join + 16B lineage hex |
| Tier-2/3 Mutating / Egress (`EBDP/v1`) | **1.4 ms / 3.0 ms** | Includes RFC 8785 JCS + regional Taint-Gated PDP permit + replay ring |
| Keyless LLM Inference Broker | **0.6 ms / 1.5 ms** | `<0.2%` TTFT overhead; zero prose paraphrasing; zero streaming stalls |
| Global Recursive Subtree Kill | **<15 ms / <50 ms** | 92-byte signed `EpochRevocationFrame/v1` fan-out → O(1) prefix insert → stream abort |
| Hop-0 Out-of-Band `IntentSeal/v1` | **1.5–3.0 s** (`0 ms` hot path) | Strictly rate-capped at `<=5/wk/user` on Tier-0 ceremonies |
