# CAPLOCK Wire Protocols: `IntentSeal/v1`, `EBDP/v1`, `FIDES` Taint & `LineageTaint/v1`

This document is the authoritative wire-level reference for all cryptographic envelopes, binary headers, and deterministic taint invariants implemented across CAPLOCK's 6 Rust crates. All protocols in this specification are open and Apache-2.0 licensed to guarantee cross-tool interoperability with **`IRONFORGE`** (Build Plane) and **`BULKHEAD`** (Linux Host/Kernel Plane).

---

## 1. `IntentSeal/v1` — Out-of-Band Hop-0 Human & FROST Quorum Envelope

Verified by **`intentseal-verify`** (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`).

- **Canonicalization:** Strict **RFC 8785 JSON Canonicalization Scheme (JCS)** over the envelope payload excluding `"sig"` and `"rekor_log_index"`.
- **Signing Schemes:** Out-of-band WebAuthn/CTAP2.1 FIDO2 hardware assertion OR aggregated **FROST Ed25519-SHA512** $M$-of-$N$ threshold signature (`64` raw bytes).
- **Mandatory Anti-Fatigue & Separation Rules:**
  - Same-workstation signing is **forbidden** for `TIER_0_QUORUM` actions (`oob_verified` must be `true`).
  - Approver ceremonies are hard rate-capped at **`<= 5 / week / user`**.
  - Behavioral deltas (`NEW_AGENT_CHECKSUM_FIRST_SEEN`, `SPEND_CAP_2.5X_TEAM_MEDIAN`, `NEW_PAYEE`) MUST be rendered WYSIWYS on the out-of-band screen prior to signing.

```json
{
  "schema": "intentseal/v1",
  "seal_id": "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b",
  "action_tier": "TIER_0_QUORUM",
  "action_type": "MINT_HOP0_AGENT_MANDATE | HELPDESK_MFA_RESET | BACKUP_VAULT_OP | IRONFORGE_BOUNDARY_WAIVER | IRONFORGE_BUILD_FILE_EDIT | IRONFORGE_SPEC_LOCK",
  "requester": {
    "sub": "did:caplock:acme:eng-alice",
    "device_attestation": "oob-ios-secure-enclave:9f3a..."
  },
  "target": {
    "relying_party_origin": "https://caplock-pdp.acme.internal",
    "resource_uri": "spiffe://acme.prod/ns/ci-agents/sa/pr-reviewer",
    "repo_uri": "git+https://github.com/acme/payments-api",
    "base_anchor_sha": "7c11e9...",
    "target_commit_sha": "a94f82...",
    "build_trust_bundle_digest": "blake3:8d41c9e0b1a2...",
    "constraint_digest": "blake3:44a1c8e90f2b..."
  },
  "constraints": {
    "delta_summary_wysiwys": "Hop-0 ceiling for pr-reviewer agent",
    "allowed_tools": ["github:pull_request:comment", "mcp://code-search/query"],
    "forbidden_sinks": ["github:release:publish", "aws:iam:*", "shell:exec"],
    "max_delegation_depth": 3,
    "max_spend_usd": 25.00,
    "max_external_calls": 150,
    "ttl_sec": 3600
  },
  "behavioral_deltas": ["NEW_AGENT_CHECKSUM_FIRST_SEEN", "SPEND_CAP_2.5X_TEAM_MEDIAN"],
  "quorum": {
    "scheme": "FROST_ED25519_SHA512",
    "threshold_m": 2,
    "participants_n": 3,
    "signers": ["did:caplock:acme:eng-alice", "did:caplock:acme:sec-bob"],
    "oob_verified": true
  },
  "nonce": "base64url:32B-csprng",
  "iat": 1798234800,
  "exp": 1798234860,
  "sig": "frost-ed25519:base64url:64B-aggregated-sig",
  "rekor_log_index": 491827341
}
```

---

## 2. `agent_checksum` & Offline Biscuit Capability Attenuation (`caplock-token`)

### 2.1 `agent_checksum` Binding Formula

Every executing workload is cryptographically pinned to its exact prompt rules, MCP tool manifests, model identity, and binary/OCI digest:

```text
agent_checksum = BLAKE3(
    "caplock.checksum.v1" ||
    tr39_prompt_digest ||                                  // From BuildTrustBundle/v1 cognitive_slsa
    merkle_root(caplock_handoff.pinned_mcp_manifests) ||   // Pinned MCP tools/list schemas + descriptions
    model_id_and_provider_digest ||
    container_oci_or_binary_digest
)
```

Any silent modification of a remote MCP server's `tools/list` schema or description causes immediate `MANIFEST_DRIFT` denial.

### 2.2 Offline Monotonic Attenuation (0.049 ms Verification Target)

Parent agents attenuate authority for child agents **offline with zero IdP round-trips** by appending strictly narrowing blocks (`340–380 B/hop`):

- `depth` MUST decrease monotonically (`child_max_depth < parent_max_depth`).
- `max_spend_microusd` MUST be `<=` parent remaining ceiling.
- `allowed_tools` MUST be a strict subset of parent tools; `forbidden_sinks` MUST be a superset.
- `context_class` MUST declare either `PRIVILEGED_PLANNER_CLEAN_ONLY` or `UNTRUSTED_WORKER_ZERO_SECRET`.

---

## 3. Single-Use Taint-Gated `EBDP/v1` Permit (`caplock-token`)

All Tier-2/3 mutating, secret-touching, or external-egress tool invocations require a short-lived (**5–30 s**), single-use **Execution-Bound Dynamic Permit (`EBDP/v1`)** minted by the external HSM/TEE Taint-Gated PDP:

```json
{
  "schema": "caplock.ebdp/v1",
  "permit_id": "0194b8f5-9012-7b11-88c3-9a01f2d34e55",
  "ibct_digest": "blake3:44f9e81c...",
  "agent_checksum": "blake3:c3d4...",
  "call_digest": "sha256:JCS(target_uri, tool_name, canonical_args, agent_checksum, nonce, exp)",
  "tool_manifest_hash": "blake3:91d4f2...5c81",
  "taint_state": {
    "confidentiality_mask": "0x00000000",
    "integrity_level": "I_ROOT",
    "context_segregation_verified": true,
    "declassifier_id": null
  },
  "step_seq": 14,
  "epoch_watermark": {
    "tenant_epoch": 4091,
    "branch_prefix": "0194b8f27c417e20"
  },
  "nonce": "base64url:32B-csprng",
  "exp": 1798234815,
  "pdp_quorum_policy_hash": "blake3:f00d1234...",
  "sig": "ed25519-hsm:base64url:..."
}
```

### Verification Rules
1. `call_digest` MUST equal `SHA-256(RFC8785_JCS({agent_checksum, canonical_args, exp, nonce, target_uri, tool_name}))` — any parameter substitution after permit minting triggers `EBDP_SUBSTITUTION` and fires `ContainmentTrigger/v1`.
2. `permit_id` and `nonce` MUST be absent from the proxy's replay ring buffer and inserted atomically before forwarding.
3. `now <= exp` and `epoch_watermark.tenant_epoch` MUST not be superseded by an active revocation covering `branch_prefix`.

---

## 4. `FIDES` `(C,I)` Taint Lattice & Hard Context Split (`caplock-taint`)

### 4.1 Product Lattice Definition

Every data value, tool response, and agent context carries a deterministic label $L = (C, I)$:

- **Confidentiality Mask (`taint_C: u32`):** 32 independent secret compartments (e.g., `PII`, `IAM`, `KMS`, `PROD_DB`, `SSH`, `FIN`, `SOURCE`, `LLM_KEY`).
  - Join operation: bitwise OR ($C_1 \sqcup C_2 = C_1 \mid C_2$).
- **Integrity Level (`taint_I: u16`):** Monotonically degrading trust hierarchy:
  - `0x0001` — `ROOT` (Hardware-signed `IntentSeal/v1` / verified system policy)
  - `0x0002` — `SIGNED` (Cryptographically signed `BuildTrustBundle/v1` / internal signed artifact)
  - `0x0004` — `INT_DB` (Authenticated internal database / structured internal service)
  - `0x0008` — `UNTRUSTED` (External web, email, GitHub issues, third-party RAG, unpinned MCP)
  - `0x8000` — `TAINT_VIOLATION` (Explicitly poisoned / quarantined flow)
  - Join operation: bitwise OR ($I_1 \sqcup I_2 = I_1 \mid I_2$), with effective integrity determined by the highest-degradation bit set (unknown high bits `0x0010..=0x4000` fail-closed as `UNTRUSTED`).

### 4.2 Hard Context Split Invariant (Anti-Confused-Deputy Law)

> **INVARIANT:** No single LLM context window may simultaneously hold `taint_C != 0` (`C = SECRET`) and `taint_I >= 0x0008` (`I = UNTRUSTED`).

- Untrusted external text MUST be processed inside a zero-secret worker (`taint_C == 0`) that emits strictly schema-validated, low-entropy RFC 8785 JCS enums/records.
- Crossing from `I = UNTRUSTED` into a privileged mutating sink or secret boundary requires either an explicitly registered deterministic **declassifier** (bounded by `Progent` call/byte/entropy caps) or out-of-band human **`IntentSeal/v1`**.

---

## 5. 16-Byte `X-Caplock-Lineage` (`LineageTaint/v1`)

Fixed **32-character lowercase hex** encoding (16 raw bytes, zero padding ambiguity for verifier-bounded Linux eBPF parsing in `BULKHEAD`).

- **HTTP / gRPC / MCP Header:** `X-Caplock-Lineage: <32-hex>`
- **W3C Trace Baggage:** `baggage: caplock-lineage=<32-hex>`
- **Subprocess Environment:** `CAPLOCK_LINEAGE=<32-hex>`

```text
Byte Offset:  0       1       2       3       4       5       6       7
            ┌───────────────────────────────────────────────────────────────┐
            │              epoch_prefix (64-bit Big-Endian)                 │
            │   [TenantEpoch_Low16 | RootMandateHash_32 | BranchPrefix_16]  │
            └───────────────────────────────────────────────────────────────┘
Byte Offset:  8       9      10      11      12      13      14      15
            ┌───────────────────────────────┬───────────────┬───────────────┐
            │   taint_C (32-bit Bitmask)    │ taint_I (16b) │  flags (16b)  │
            │  Up to 32 Confidential Secret │ 0x0001 ROOT   │ b0: OOB_SEAL  │
            │  Compartments (PII, IAM, KMS, │ 0x0002 SIGNED │ b1: EBDP_OK   │
            │  PROD_DB, SSH, FIN, SOURCE..) │ 0x0004 INT_DB │ b2: SANDBOXED │
            │                               │ 0x0008 UNTRST │ b3: CANARY_ON │
            │                               │ 0x8000 TAINT! │ b4..15: MAC12 │
            └───────────────────────────────┴───────────────┴───────────────┘
```

- **Integrity Binding:** `flags[b4..15]` carries a 12-bit truncated **SipHash-2-4** tag computed over bytes `0..14` + `flags[b0..3]` keyed on the node-local SPIFFE session secret (paired with a full 256-bit HMAC in `X-Caplock-Receipt-Ref`). This prevents untrusted child processes from forging `taint_I = ROOT` or clearing `taint_C` bits before `BULKHEAD` stamps `BPF_MAP_TYPE_TASK_STORAGE`.

---

## 6. 92-Byte `EpochRevocationFrame/v1` & Bidirectional Kill Signals (`caplock-epoch`)

### 6.1 Binary Layout of `EpochRevocationFrame/v1` (Big-Endian, Fixed 92 Bytes)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Ver(4)|Cmd(4) | ReasonCode(8) |        TenantID (16)          |  Bytes 0..3
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Monotonic TenantEpoch (32)                 |  Bytes 4..7
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Revoked Branch Prefix / epoch_prefix (64)         |  Bytes 8..15
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| PrefixBitLen(8)|   Flags(8)   |         Reserved (16)         |  Bytes 16..19
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Timestamp Unix Millis (64)                    |  Bytes 20..27
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           64-Byte Ed25519 Signature over Bytes 0..27          |  Bytes 28..91
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Prefix Semantics:** `PrefixBitLen` (`1..=64`) specifies how many leading bits of `epoch_prefix` are revoked. Revoking a parent branch prefix atomically revokes **all descendant sub-agents** in O(1) time without enumerating child tokens.

### 6.2 `KillSignal/v1` (`BULKHEAD` → `CAPLOCK`, `/run/caplock/control.sock`)

```json
{
  "schema": "killsignal/v1",
  "source_spiffe_id": "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07",
  "epoch_prefix": "0194b8f27c417e20",
  "spiffe_id": "spiffe://acme.prod/ns/agents/sa/issue-triage",
  "causal_cut_id": "0194b8f9-22a1-7c00-9102-8b3d1e4a5c6d",
  "trigger_reason": "AIRLOCK_MINCUT | JIT_LLM_EXEC | CHEAT_CANARY | ACTPLANE_TAINT_EXFIL | BACKPRESSURE_FLOOD",
  "ocsf_sha256": "sha256:7f91e2...",
  "timestamp_ms": 1798234810412,
  "sig": "ed25519:base64url:..."
}
```

### 6.3 `ContainmentTrigger/v1` (`CAPLOCK` → `BULKHEAD`, `/run/bulkhead/trigger.sock`)

```json
{
  "schema": "containment_trigger/v1",
  "source_spiffe_id": "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07",
  "epoch_prefix": "0194b8f27c417e20",
  "spiffe_id": "spiffe://acme.prod/ns/agents/sa/issue-triage",
  "pid_or_sock_cookie": 482910442,
  "trigger_reason": "CHEAT_CANARY_HIT | EBDP_SUBSTITUTION | MANIFEST_DRIFT | TAINT_VIOLATION | SPEND_CAP_BREACH",
  "ocsf_sha256": "sha256:9b12c4...",
  "timestamp_ms": 1798234810105,
  "sig": "ed25519:base64url:..."
}
```

---

## 7. Passive `CHeaT` Canary Tripwire Contract (`caplock-proxy`)

- **Zero-Drift Rule:** `CHeaT` registers dormant schema parameters or honey-credentials that are **never** required by benign tool invocations and **never** alter benign `200 OK` business state.
- **Deterministic Reaction:** Any agent attempt to read, forward, or populate a registered `CHeaT` canary trips a `0%` false-positive kill path:
  1. Immediately inserts the session's `epoch_prefix` into the local revocation table and broadcasts `EpochRevocationFrame/v1` (`<50 ms` fleet kill).
  2. Emits `ContainmentTrigger/v1` (`CHEAT_CANARY_HIT`) to `/run/bulkhead/trigger.sock`.
  3. Logs a signed OCSF `ActionReceipt/v1` forensic event and terminates the L7 stream with explicit `403 Forbidden` (never serving fake `200 OK` state).
