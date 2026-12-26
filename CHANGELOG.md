# Changelog

All notable changes to **CAPLOCK** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-26

### Added
- **Zero-Dep Prometheus Metrics (`GET /_caplock/metrics`) & W3C `traceparent` Correlation (`caplock-proxy`):**
  - Lock-free atomic Prometheus 0.0.4 exposition (`caplock_requests_total`, `caplock_decisions_total{decision,reason}`, `caplock_pdp_latency_microseconds`, `caplock_spend_microusd_total`, `caplock_revoked_epochs_active`, `caplock_lease_age_ms`, `caplock_canaries_armed`, `caplock_policy_reload_epoch`, `caplock_sse_streams_active`) with zero external metric dependencies.
  - Strict W3C Trace Context (`traceparent` / `tracestate`) parsing, child span generation, upstream forwarding, and additive `span_id` / `parent_span_id` fields bound cryptographically into signed `ActionReceipt/v1`.
- **Declarative `caplock.toml` Policy-as-Code & Atomic Live Hot-Reload (`caplock-proxy`, `caplock-cli`):**
  - Schema-validated `caplock.policy/v1` TOML configuration (`examples/caplock.toml`) covering proxy mode, upstreams, SSRF allowlists, `Progent` taint rules, declassifiers, LLM model pricing schedules, spend limits, CAP lease thresholds, and `CHeaT` canaries.
  - Atomic zero-drop hot-reload via Unix `SIGHUP` (`caplock wrap --policy caplock.toml`) and opt-in `POST /_caplock/reload` with optional Ed25519 `IntentSeal/v1` (`CAPLOCK_POLICY_UPDATE`) signature verification + anti-rollback replay guard, plus offline `caplock policy validate`.
- **MCP Streamable-HTTP & LLM SSE Streaming (`caplock-proxy`):**
  - Zero-stall `text/event-stream` forwarding for OpenAI/Anthropic LLM completions and MCP Streamable-HTTP (`GET /mcp`, `Mcp-Session-Id`) with cross-chunk secret scrubbing, cross-chunk sliding-window `CHeaT` scanning, fail-closed SSE `tools/list` manifest pinning, mid-stream `EpochTree` revocation abort, and RAII `StreamSpendGuard` cost reconciliation.
- **Built-in `caplock bench [--json]` Subcommand & `Makefile` `bench` Target (`caplock-cli`):**
  - Zero-harness `caplock.bench/v1` benchmark suite measuring exact sorted `p50`/`p95`/`p99` latency and throughput across all 9 crypto, taint, epoch, `CHeaT`, and live loopback HTTP/MCP proxy hot paths.
- **Property-Based Fuzzing (`proptest`) & Enterprise Integration Suites (`175 -> 254` tests):**
  - Added `proptest` suites across `intentseal-verify` (JCS UTF-16 ordering, key-permutation invariance, `ryu-js` roundtrip, `PromptRateGuard` monotonicity), `caplock-token` (8-caveat `CapToken` monotonicity, raw-header cache parity, SPIFFE URI fuzzing, direct `EBDP/v1` JCS parity, 64-thread replay race), `caplock-taint` (`TaintLabel` lattice laws, stack `LineageHex`, W3C `baggage` fuzzing), and `caplock-epoch` (bit-prefix algebra, 92B gossip frames, `CHeaT` split-chunk fuzzing).
  - Added 17 live async enterprise tests (`tests/proxy_v02_enterprise.rs`, including a 64-task concurrent HTTP+UDS+reload+kill stress test, multi-event/multi-line SSE `tools/list` smuggling defense, and expired/wrong-target `CapToken` enforcement on `GET /mcp`) and 4 new CLI e2e tests (`caplock bench`, `caplock policy validate`, Unix `SIGHUP` live hot-reload).

### Performance
- **Live Raw-Header `CapTokenVerifier` (`caplock-token`, `caplock-proxy`):** Wired 2-generation bounded cache of pre-folded `CompiledCapToken` (keyed by per-instance `OsRng`-seeded `SipHash-1-3` + exact byte equality, eliminating eviction cliffs and repeated decode/Ed25519/caveat folding) into live L7 proxy auth — **`864 ns` p50 (`1.10M ops/s`, `~134x` faster than cold `115.6 µs`)**.
- **`CHeaT` Stride-4 L1 Prefilter & Fused SWAR `%` Detection (`caplock-epoch`):** 32 KiB 262,144-bit stride-4 prefix bitset + single-pass SWAR `%` scan + `ArcSwap<CanaryIndex>` + lock-free `canary_count` fast-exit — **`69.6 µs -> 3.65 µs` (`2,130 MB/s`, `19.1x`–`20.2x` faster)** on 8 KiB payloads vs 1,000 canaries with 0% false negatives across literal, hex, shifted-Base64, and double-URL evasions.
- **Wait-Free `EpochTree` & Lock-Free `CapLeaseEnforcer` (`caplock-epoch`):** `ArcSwap<EpochSnapshot>` + 8-slot inline L1 hot array + 32-way sharded COW levels + atomic lease checks — **`61 ns` p50 (`15.94M lookups/s`)** against 10,000 active revocations.
- **Zero-Contention `TaintPdp` & Stack `LineageHex` (`caplock-taint`, `caplock-proxy`):** Pre-indexed exact/prefix rule tables, `&self` wait-free `ArcSwap<TaintPdp>` + `DashMapSessionCounters`, BLAKE3-128 composite counter keys, and stack-allocated 32B `LineageHex` — **`83 ns` p50 (`11.29M ops/s`)** PDP evaluation and **`96 ns` p50 (`9.86M ops/s`)** zero-alloc 16B lineage encode+decode.
- **64-Stripe `EbdpReplayGuard`, Direct JCS & Wait-Free Cached `VerifyingKey` (`caplock-token`):** Eliminated global replay mutex, intermediate `serde_json::Value` allocations, and repeated Edwards point decompression (`61.0 µs` p50, 64x concurrent stripe scalability).
- **Proxy Hot-Path & Receipt Logger (`caplock-proxy`):** `TCP_NODELAY`, pre-compiled static headers, zero-copy `scrub_secret_bytes`, cached Ed25519 `SigningKey`, single-pass JCS signing, and persistent buffered NDJSON background writer — **`369.7 µs` p50** live loopback API proxy and **`522.2 µs` p50** live loopback MCP proxy.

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

[0.2.0]: https://github.com/xonoxitron/caplock/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/xonoxitron/caplock/releases/tag/v0.1.0
