# Changelog

All notable changes to **CAPLOCK** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added
- Complete cross-OS pure-Rust Trusted Computing Base across all 6 crates (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!` in non-test library paths, zero runtime LLMs, zero kernel drivers):
  - **`intentseal-verify`** (`#![no_std]` + `alloc`): RFC 8785 JCS canonicalizer, `IntentSeal/v1` verifier & signer (`ED25519_SINGLE`, `ED25519_THRESHOLD_MULTISIG`, RFC 9591 `FROST_ED25519_SHA512`), `PromptRateGuard` (`<=5/wk`), out-of-band hardware attestation validator, and `BehavioralDeltaDetector`.
  - **`caplock-token`**: SPIFFE/WIMSE PoP identities, `BuildTrustBundle/v1` DSSE v1.0 PAE verifier, deterministic `agent_checksum`, pinned `McpManifestPinRegistry`, offline monotonic Biscuit-style `CapToken` (`<0.05 ms` hot verify), and single-use `EBDP/v1` canonical call-hash permits with atomic `EbdpReplayGuard`.
  - **`caplock-taint`**: `FIDES` `(C,I)` dynamic IFC lattice, Hard Context Split (`!(C=SECRET && I=UNTRUSTED)`), bounded `Progent` `TaintPdp` with session caps and declassifiers, and 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) SipHash-2-4 MAC codec across HTTP, W3C `baggage`, and `CAPLOCK_LINEAGE`.
  - **`caplock-epoch`**: Sparse `EpochTree` O(1) prefix subtree revocation (`<5 µs`), 92-byte signed `EpochRevocationFrame/v1` gossip hub, Tiered CAP Lease (`Tier0 <= 2s`, `Tier1 <= 10s`, `Tier2 <= 60s`), `KillSignal/v1` & `ContainmentTrigger/v1` NDJSON codecs, and passive `CHeaT` honeytoken tripwire.
  - **`caplock-proxy`**: Async Tokio/Axum L7 MCP, Keyless LLM, API, and allowlist-validated forward proxy with `KeylessVault`, mandate-root-bounded `SpendLedger`, bounded HTTP body/UDS concurrency/ring-buffer DoS protections, signed OCSF/DSSE `ActionReceipt/v1` logger, and `McpSecurityAuditor`.
  - **`caplock-cli`**: Unified `caplock` binary (`wrap`, `seal`, `token`, `ebdp`, `lineage`, `revoke`, `audit-mcp`, `demo`) with Obsidian-Cyan Vault styling and global `--json` mode on every subcommand.
- Realistic fixtures (`examples/vulnerable_mcp_config.json`, `examples/sample_intent_seal.json`), coding-agent index (`llms.txt`), comprehensive documentation (`README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/GETTING_STARTED.md`, `docs/protocols/EBDP_AND_TAINT.md`), cross-OS CI matrix (`no_std`, `fmt`, `clippy -D warnings`, `rustdoc -D warnings`, `test` — 175/175 workspace tests & 24/24 `#![no_std]` tests), security audit workflow, multi-stage distroless `Dockerfile`, and `docker-compose.yml`.

[0.1.0]: https://github.com/xonoxitron/caplock/releases/tag/v0.1.0
