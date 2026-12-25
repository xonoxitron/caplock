# CAPLOCK Threat Model

## 1. Threat Horizon & Adversary Model

CAPLOCK is engineered for the post-singularity autonomous cyber threat horizon characterized by:

- **Abliterated, low-cost autonomous exploit swarms** capable of sub-30-second lateral movement, automated OAuth/MCP discovery, and multi-hop confused-deputy chaining (`APEX`, `MCPTox`, `MCP-TDP`).
- **Compromised developer/operator endpoints** where host-local malware can intercept browser DOMs, hook TouchID/TPM prompts, read environment variables, or tamper with local MCP config files.
- **Malicious or rug-pulled upstream MCP servers & external data sources** (GitHub issues, emails, web pages, RAG documents) attempting indirect prompt injection, tool-description poisoning, and secret exfiltration.
- **Runaway 1,000:1 non-human identity (NHI) delegation trees** and credentialed LLM-jacking loops attempting to burn inference budgets or escalate privileges across sub-agents.

### Core Trust Assumption

> **Everything outside CAPLOCK's ~20.5K-LoC deterministic Rust TCB and physically separated Tier-0 hardware signing devices is assumed to be 100% untrusted and actively compromised.**

---

## 2. Explicit Trust Boundaries

| Boundary | Trusted Entities | Untrusted Entities | Enforced Invariant |
|---|---|---|---|
| **B1: Out-of-Band Hop-0 Sealer** | Phone Secure Enclave / screen-equipped FIDO2 token; FROST $M$-of-$N$ quorum | Approver workstation OS, browser, chat clients, LLM agents | Tier-0 intents rendered & signed strictly off-workstation over mutually attested TLS |
| **B2: L7 Proxy & Taint-Gated PDP** | `caplock-proxy`, HSM/TEE-backed `caplock-token`/`caplock-taint` PDP, signed `BuildTrustBundle/v1` | Agent prompts, LLM outputs, external MCP data, unauthenticated HTTP clients | No call crosses without valid SPIFFE/PoP + `agent_checksum` + Biscuit + `(C,I)` taint + `EBDP/v1` |
| **B3: Revocation Control Plane** | Signed `EpochRevocationFrame/v1` publishers, regional lease authorities | Compromised agent subtrees, network partitions, control-plane flooders | `<50 ms` recursive subtree kill; Tier-0 fails closed at `>2.0 s` lease staleness |
| **B4: Inference & Secret Boundary** | Keyless LLM broker vault (HSM/KMS), atomic USD/token/loop circuit breakers | Local agent processes, env vars, tool plugins | Upstream LLM API keys never enter agent address space or environment |
| **B5: Cross-Layer Kernel Handoff** | Node-local SPIFFE session secret (12-bit SipHash-2-4 MAC in `X-Caplock-Lineage`) | Untrusted processes trying to forge `taint_I=ROOT` or strip `taint_C` | Authenticated 16-byte lineage header binds L7 taint to `BULKHEAD` eBPF `TASK_STORAGE` |

---

## 3. Red-Team Hardening Matrix (C1–C10)

Every major adaptive attack class tested against CAPLOCK's design and its deterministic mitigation:

| ID | Adaptive Red-Team Attack | Deterministic Countermeasure in CAPLOCK | Residual Risk |
|---|---|---|---|
| **C1** | **In-Scope Confused-Deputy Semantic Payload Abuse** (malicious SQL/PR/email passing static tool allowlist) | **Taint-Gated `EBDP/v1` PDP + Hard Context Split:** Refuses mutating/secret/egress permits whenever `taint_I == UNTRUSTED` or `taint_C != 0` flows outward without a registered deterministic declassifier. | **Low–Med:** Bounded declassifiers expose up to spend/call caps; prose inside authorized summaries stays semantic. |
| **C2** | **Revocation-Gossip CAP Partition Race & Control-Plane DDoS Self-DoS** | **Tiered CAP Lease Policy:** Tier-0 mutating tools fail-closed if signed regional Epoch lease staleness exceeds **`2.0 s`**, Tier-1 standard ops fail-closed at **`>10.0 s`**, and Tier-2 read-only calls degrade gracefully up to **`60.0 s`** bounded by offline Biscuit TTLs. | **Low:** Sustained multi-region partition halts Tier-0 mutations after `2.0 s` (fail-safe). |
| **C3** | **Legacy Static-Key Side-Door Bypass & Central PDP Golden-Ticket SPOF** | **Keyless Brokering + Target Ingress Lockdown + Split-Custody Replicated PDPs:** Upstream credentials stay inside HSM/KMS with target IAM/VPC policies accepting only CAPLOCK identities; PDP policies require FROST `IntentSeal/v1`. | **Med (during migration):** Unmigrated static PATs bypass the proxy until revoked at target. |
| **C4** | **Compromised Approver Laptop "WYSIWYS Screen-Lie"** (workstation malware alters displayed approval text) | **Mandatory Out-of-Band Tier-0 Device Separation:** Same-workstation signing is forbidden for Tier-0/Quorum ops; separate mobile Secure Enclave or screen FIDO2 token fetches canonical JCS directly over mutually attested TLS. | **Low:** Requires simultaneous compromise of workstation AND separate Secure Enclave (or $M$ independent phones). |
| **C5** | **Contextual Social Framing & Cryptographic Rubber-Stamp Fatigue** | **Hard `<=5/wk/user` Rate Cap + Behavioral Delta Banners + FROST $M$-of-$N$ Quorums:** Routine ops execute inside pre-bounded Biscuits; out-of-band screen surfaces `NEW PAYEE` / `10x BUDGET` / `NEW CHECKSUM`; catastrophic ops require $M$ independent signers. | **Low–Med:** Proves cryptographic human consent, not epistemic omniscience across $M$ deceived executives. |
| **C6** | **Device-Loss / New-Hire Key Recovery Vishing** | **Zero-Solo-Helpdesk Recovery:** Helpdesk cryptographically cannot reset Tier-0 keys alone; requires pre-enrolled offline hardware backup key or out-of-band FROST manager + peer quorum. | **Low:** Requires physical backup key onboarding logistics for Tier-0 administrators. |
| **C7** | **Implicit Control-Flow Taint Laundering & Declassifier Schema Abuse** | **Hard Secret/Untrusted Context Split + Sink Entropy Caps:** No single LLM context window may hold both `C=SECRET` and `I=UNTRUSTED`; untrusted text parses inside zero-secret workers emitting low-entropy JCS enums under strict call/byte caps. | **Low:** Low-bitrate timing/retry covert channels across dynamic declassifiers remain bounded, not mathematically zero. |
| **C8** | **Shared Host Inode "Label Creep" & `CaMeL` 2.82× Token-Drain Amplification** | **Metadata-First `FIDES` + Keyless Broker Spend Breakers:** Avoids default dual-LLM token multiplication; atomic per-lineage USD/token/loop caps bound worst-case inference spend. | **Low:** Legacy host monoliths sharing mutable SQL/Redis state rely on `BULKHEAD` + `X-Caplock-Lineage` correlation. |
| **C9** | **SNI/Port Evasion, Prose-Scrambler Breakage & Closed-API Opacity** | **Clean Scope Separation:** No brittle SNI/port heuristics (delegated to `BULKHEAD` behavioral eBPF) and zero T=0 prose paraphrasing; enforces deterministic keyless brokering, strict JCS typed IPC, and USD/loop breakers. | **Low:** A compromised allowlisted workload can consume its bounded budget before the breaker trips. |
| **C10** | **Canary-Free Direct Strike, 2-Request Reality Oracles & Partner Corruption** | **Passive 200-LoC `CHeaT` Tripwire Only (Zero Fake State):** Never forks fake `200 OK` shadow twins; dormant MCP parameters/honeytokens never mutate benign state and trigger instant `<50 ms` revocation + `ContainmentTrigger/v1`. | **Low:** Direct strikes avoiding canaries are caught by `EBDP/v1`, `(C,I)` IFC, Biscuit attenuation, and `BULKHEAD`. |

---

## 4. Explicit Non-Goals & Residual Risk Ledger

To preserve a minimal, auditable TCB, CAPLOCK explicitly does **not** attempt to solve:

1. **OS Kernel / Ring-0 Escapes Outside L7:** Raw syscall, `memfd`, or container-escape attacks bypassing L7 proxies are mitigated by pairing CAPLOCK with `BULKHEAD` over the 16-byte `X-Caplock-Lineage` and bidirectional `KillSignal/v1` / `ContainmentTrigger/v1` contracts.
2. **Prose-Level Semantic Poisoning Inside Authorized Summaries:** If an authorized workflow permits an untrusted worker to emit free-form prose consumed by a human reader, CAPLOCK bounds tool/data authority rather than semantically judging prose truth.
3. **Unmigrated Legacy Static Credentials:** Until legacy static PATs and long-lived cloud keys are retired behind keyless brokering and target ingress policies, direct side-door calls bypass L7 mediation.
4. **Hardware Side Channels in Cloud Hosts / HSM Firmware:** CAPLOCK uses constant-time cryptographic primitives (`subtle`, `zeroize`, `ed25519-dalek`) and splits PDP custody across replicated HSM/TEE boundaries rather than assuming single-enclave invulnerability.
