# Changelog

All notable changes to **CAPLOCK** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-28

### Security
- **Real In-Process `wasmi` `CAISSON` C7 Wasm Declassifier Execution (Fixes P0 Header-Only Bypass):**
  - Replaced bare header-only `X-Caplock-Declassifier-Digest` validation in `caplock-proxy` with real in-process zero-import WebAssembly execution (`crates/caplock-proxy/src/wasm_declassifier.rs`, pure-Rust `#![forbid(unsafe_code)]` `wasmi = 2.0` + `wasmparser = 0.228`).
  - Static MVP bytecode gate (`verify_c7_wasm_bytecode`) enforces zero ambient/WASI imports (`wasi_import_count == 0`), `<= 64 KiB` binary size, `<= 16` linear-memory pages (`<= 1 MiB`), no `start` function, no `memory.grow` / bulk-memory / SIMD / threads / reference-types opcodes, no mutable exported globals, and exact exported `memory` + `caisson_transduce(i32, i32, i32, i32) -> i32` ABI.
  - Runtime execution verifies the loaded binary's cryptographic BLAKE3 digest against `BuildTrustBundle/v1` (`caisson://declassifier/<id>`), `[[taint.declassifiers]]` `wasm_blake3`, and any optional signed `CaissonDeclassifierManifest/v1` (`wasm_path`, `caisson_manifest_path`, `caisson_manifest_pubkey`), enforces strict fuel (`<= 50,000`) & memory (`<= 1 MiB`) ceilings, re-emits canonical RFC 8785 JCS, **replaces** the forwarded HTTP/MCP payload with the verified Wasm output, and stamps `X-Caplock-Declassifier-Verified`.
  - A bare spoofed `X-Caplock-Declassifier-Digest` HTTP header without a matching loaded & verified in-process `.wasm` module is deterministically **REJECTED `403 MANIFEST_DRIFT`** (proved in adversarial integration test `p0_spoofed_c7_header_without_verified_wasm_is_rejected_403_and_real_wasm_replaces_body` and `caplock demo` Defense #8).
- **Real DNS-Rebinding & Cloud IMDS SSRF Defense with Outbound `SocketAddr` Pinning (Fixes P0 Literal-IP-Only Check):**
  - Added `crates/caplock-proxy/src/ssrf.rs` (`SsrfGuard`, `EgressPolicy`, `EgressMode`, `DnsLookup`, `SsrfReqwestResolver`): resolves target hostnames once up front, validates **every** returned IP against loopback (`127.0.0.0/8`, `::1`), link-local / Cloud IMDS (`169.254.0.0/16`, `100.100.100.200/32`, `fe80::/10`, `fd00:ec2::254/128`, `::ffff:169.254.0.0/112`, `64:ff9b::169.254.0.0/112`, plus `metadata.google.internal` / `instance-data`), RFC1918, ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), and 6to4/Teredo transition ranges, returning **`403 SSRF_BLOCKED`**.
  - Pins outbound `http://` TCP connections directly to the verified `SocketAddr` via `tokio::net::TcpStream::connect` + `hyper::client::conn::http1` (and pins `https://`/SSE via `SsrfReqwestResolver`), completely closing TOCTOU DNS rebinding (proved in `p0_dns_rebinding_and_imds_ssrf_blocked_403_and_toctou_pinned_single_lookup` and `caplock demo` Defense #9).
- **Fail-Closed Audit Receipt Persistence (Fixes Silent Write Drops in `receipts.rs`):**
  - Replaced silent `.ok()` / `let _ =` file-write drops in `ActionReceiptLogger` with structured error propagation, atomic `caplock_receipt_write_errors_total` Prometheus counter + `tracing::error!` logging, and `proxy.fail_closed_on_receipt_error = true` synchronous flush enforcement returning **`503 AUDIT_PERSISTENCE_FAILURE`** when the audit journal cannot persist (proved in `p1_fail_closed_audit_receipt_persistence_and_error_metrics`).
- **Strict Policy Schema (`#[serde(deny_unknown_fields)]`) & Frozen `SHEARWALL v0.2.0` `[egress]` Wire Compatibility:**
  - Applied `#[serde(deny_unknown_fields)]` across `PolicyDocument`, `ModelPricing`, and every nested `caplock.toml` sub-table so misspelled or malformed security knobs NEVER silently degrade to permissive defaults.
  - Added full `[egress]` policy support (`mode = "strict_allowlist" | "airgapped_deny_all" | "public_only"`, `block_imds_ipv4` / `block_imds_ipv6` accepting both booleans and CIDR string arrays, `block_private_rfc1918_from_agents`, `allow_domains`), verified 100% compatible with `SHEARWALL v0.2.0` emitted `caplock.toml` policies (proved in `p1_strict_deny_unknown_fields_and_frozen_shearwall_v02_caplock_toml_schema`).

### Added
- **Native Zero-Dep Stdio JSON-RPC 2.0 MCP Server (`caplock mcp`):**
  - Added `caplock mcp [--workspace <dir>]` (`#![forbid(unsafe_code)]`, bounded `1 MiB` line reads, NUL rejection, strict workspace path confinement blocking `..` / symlink escapes, protocol versions `2025-11-25` & `2025-06-18`).
  - Exposes 6 deterministic tools (`validate_policy`, `simulate_request`, `audit_mcp_config`, `inspect_biscuit`, `verify_receipt_chain`, `init_policy`) and 6 `caplock://` resources (`protocol/summary`, `schema/policy-v1`, and all 4 starter presets).
- **Zero-Friction Adoption CLI (`caplock init`, `caplock report --html`, 9-Defense `caplock demo`):**
  - `caplock init --preset ai-agent|mcp-host|k8s-egress|zero-trust-dev [--out <path>] [--force] [--stdout]` generates self-validated, fail-closed `caplock.toml` starter policies.
  - `caplock report --html [--policy ...] [--receipts ... --pubkey ...] [--mcp-config ...] [--out ...]` (and `caplock receipt verify --html-out <path>`) renders self-contained, zero-JS Dark/Light HTML+SVG audit reports with strict CSP (`default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:;`), pure-CSS theme switcher, inline SVG decision & latency charts, and full HTML escaping.
  - Upgraded `caplock demo` from 7 -> **9 live defenses** (adding Defense #8 real `wasmi` C7 Wasm + spoofed-header bypass rejection and Defense #9 live IPv4/IPv6 Cloud IMDS SSRF blocking), proving all 9/9 live defenses in **`31.0 ms`** (`< 1s` target).
- **Supply-Chain & CI Hardening:**
  - Pinned 100% of GitHub Actions in `.github/workflows/{ci,security-audit,release}.yml` to verified 40-character Node-24 commit SHAs with `persist-credentials: false`, bumped Rust MSRV to `1.86` (verified on `1.96.0`), removed all `U+2014` em-dashes repo-wide, and expanded the workspace suite from `377 -> 391` passing tests (`27/27` `#![no_std]` in `intentseal-verify`).

## [0.4.0] - 2026-12-27

### Added
- **Additive `CAISSON` C7 Zero-Import WASI Declassifier Pinning (`caplock-taint`, `caplock-token`, `caplock-proxy`, `caplock-cli`):**
  - Added strictly optional (`#[serde(default, skip_serializing_if = "Option::is_none")]`) `wasm_blake3: Option<String>`, `caisson_manifest_digest: Option<String>`, and `max_fuel: Option<u64>` fields on `DeclassifierRule` (`caplock-taint`) and `PolicyDeclassifier` (`caplock-proxy`), with fail-closed validation (`64-lowercase-hex` / `"blake3:<64-lowercase-hex>"` and `max_fuel >= 1`) and `TaintPdp::declassifier_rule` / `TaintPdp::declassifiers` read-only accessors - 100% backward compatible with `v0.1`-`v0.3` `caplock.toml` policies and JSON fixtures.
  - Added `CAISSON_DECLASSIFIER_URI_PREFIX` (`"caisson://declassifier/"`), `caisson_declassifier_pin_uri`, `McpManifestPinRegistry::pinned_caisson_declassifier_digest`, and constant-time `McpManifestPinRegistry::verify_caisson_declassifier_pin` (`caplock-token`) rolling `CAISSON` C7 pins seamlessly into `BuildTrustBundle/v1`'s `mcp_root` and `agent_checksum` with zero wire-format changes.
  - Added `CaissonDeclassifierManifestV1` schema + strict Ed25519 (`verify_strict` + `is_canonical_non_small_order_ed25519_key`) + RFC 8785 JCS verifier (`crates/caplock-proxy/src/caisson.rs`, domain separator `b"caisson.declassifier.manifest/v1\0"`, enforcing `wasi_import_count == 0`, `1 <= max_memory_bytes <= 1_048_576`, `1 <= max_fuel <= 50_000`, `dual_lineage_parity == true`, and Hard Context Split zero-secret invariants).
  - Added single-valued `H_DECLASSIFIER_DIGEST` (`X-Caplock-Declassifier-Digest`, bit `21` in `validate_incoming_headers`) with fail-closed proxy enforcement returning **`403 MANIFEST_DRIFT`** + signed **`ContainmentTrigger/v1`** on missing, tampered, spoofed, comma-smuggled, or policy-vs-bundle conflicting digests (before burning declassifier session quota) and `400 BAD_REQUEST` on duplicate HTTP header smuggling.
  - Extended `caplock policy validate` with optional `--bundle <dsse.json> --bundle-pubkey <64-hex|path>` to cross-verify every pinned `[[taint.declassifiers]]` `wasm_blake3` against `BuildTrustBundle/v1`'s `caisson://declassifier/<id>` entry.
- **`BORESIGHT` Offline Threat-Intel Enricher & Pinned MCP Interop (`caplock-proxy`, `examples/caplock.toml`):**
  - Added strictly optional additive `rule_id` (`CAPLOCK-MCP-001..009`), `cwe_id`, and `cve_ids` fields on `McpAuditFinding` (`caplock audit-mcp --json`) for zero-friction `boresight enrich` ingestion while preserving 100% compatibility with `v0.1`-`v0.3` JSON output.
  - Added golden `mcp://boresight` read-only internal MCP routing/rule and pinned `CAISSON` C7 declassifier declarations to `examples/caplock.toml`.
- **Unified Suite Harmonization & Test Expansion (`364 -> 377` Workspace Tests, ZERO New External Crates):**
  - Aligned documentation around the Unified `xonoxitron` Cybersecurity Suite and added +13 new unit, live async proxy, and CLI e2e tests.

## [0.3.0] - 2026-12-26

### Added
- **Tamper-Evident Hash-Chained `ActionReceipt/v1` Audit Ledger & `caplock receipt verify` CLI (`caplock-proxy`, `caplock-cli`):**
  - Strictly additive-optional `chain_seq: Option<u64>` and `prev_receipt_digest: Option<String>` (`"blake3:<64-hex>"` over `b"caplock.receipt_chain.v1\0" || full_signed_jcs`) in exact RFC 8785 UTF-16 JCS ordering - 100% wire-compatible with `v0.1.0`/`v0.2.0` receipts when omitted.
  - Unified single-owner background receipt signer + hash-chainer + NDJSON sink (`caplock-receipt-signer`, 4,096 bounded queue with optional fail-closed backpressure), preserving strict linear `chain_seq = 0, 1, 2, ...` ordering across async `ALLOW` and synchronous `DENY` paths, deterministic drain on `flush`/`Drop`, and NDJSON restart-resume from the last valid chained record.
  - Offline `O(N)` forensic verifier (`verify_receipt_chain` / `caplock receipt verify <LOG_NDJSON> --pubkey <64-hex|path> [--expected-tail-digest ...] [--verify-dsse] [--allow-unchained] [--json]`) with 256 KiB per-line anti-OOM caps, 64-way batch Ed25519 verification (**`39.2 µs/receipt`**, `25.4k rcpts/s`), and deterministic detection of deletes, head/tail truncations, reorderings, duplicates, field mutations, forged signatures, and DSSE mismatches.
- **Per-Tenant / Per-Agent Atomic GCRA Velocity Circuit Breaker (`caplock-proxy`, `caplock-cli`):**
  - Lock-free continuous sliding-window GCRA rate & spend-rate limiter (`VelocityLimiter` / `VelocityPolicy`) enforcing dual 48-bit mandate-root (anti-branch-rotation) and 16-bit tenant ceilings via precompiled `CompiledRate` + `compare_exchange_weak` CAS loops (**`140 ns` p50**, `6.83M ops/s`), with full CAS rollback on partial multi-scope rejection, HTTP **`429 VELOCITY_LIMIT_EXCEEDED`** + `Retry-After` header, `Observe` shadow mode, additive `[velocity]` `caplock.toml` hot-reload, `--agent-max-rps` CLI override, and Prometheus `caplock_velocity_trips_total{scope,kind}` metrics.
- **Distributed Multi-Sidecar Signed Epoch-Tree Gossip Sync (`caplock-epoch`, `caplock-proxy`, `caplock-cli`):**
  - Added bounded `EpochSyncLog` (`16,384` deduplicated 92B signed frames) and `verify_and_apply_sync_batch` (`MAX_EPOCH_SYNC_BATCH = 256`, future-skew rejection, strict Ed25519 verification against trusted peer keys).
  - Mounted opt-in, fail-closed `GET /_caplock/epochs/root` and `POST /_caplock/epochs/sync` endpoints (disabled by default, rejects `X-Caplock-Token`, constant-time `subtle::ConstantTimeEq` BLAKE3 bearer verification), 1-RTT bidirectional `sync_epoch_with_peer` convergence helper, additive `[gossip]` `caplock.toml` section, `--enable-epoch-sync` / `--epoch-sync-token` / `--trusted-gossip-pubkey` CLI flags, and Prometheus `caplock_epoch_sync_frames_total{outcome}` metrics.
- **Strict Cofactorless Batch Ed25519 & Batch `EBDP/v1` Verification (`caplock-token`):**
  - Added `verify_ed25519_batch_strict` (enabling `ed25519-dalek` `"batch"` ONLY in `caplock-token`; `intentseal-verify` `#![no_std]` untouched) with canonical `y < 2^255 - 19`, `!vk.is_weak()`, and 8-torsion `E[8]` small-order `R` guards plus deterministic per-item `verify_strict` fallback.
  - Added atomic all-or-nothing `verify_ebdp_batch` (**`33.3 µs/permit`** on 32-permit batches, `29.1k permits/s`, `1.84x` faster than single) with intra-batch duplicate rejection and zero-leak multi-stripe rollback.
- **Enhanced `caplock bench --json` (`9 -> 12` Benchmarks) & Test Expansion (`254 -> 364` Workspace Tests):**
  - Extended `caplock.bench/v1` with `ebdp_batch_32_verify`, `receipt_chain_1k_verify`, and `velocity_limiter_check`.

### Performance
- **Live L7 Proxy Fast Path (`caplock-proxy`):** Offloaded `ALLOW` dual Ed25519 receipt signing off the request critical path into `caplock-receipt-signer`, routed non-SSE `http://` upstreams over pooled `hyper-util` HTTP/1.1 (`TCP_NODELAY`, `http1_writev`, zero-copy single-frame body collection), eliminated `HeaderMap`/`Uri`/MCP-`arguments`/`CompiledCapToken` clones, switched `mcp_pins` & `allowed_agent_checksums` to wait-free `ArcSwapOption`, and replaced `2x Uuid::new_v4()` trace syscalls with thread-local CSPRNG + stack `traceparent`/`baggage` - **`live_loopback_proxy_api`: `369.7 µs -> 260.2 µs` p50** and **`live_loopback_proxy_mcp`: `522.2 µs -> 303.9 µs` p50**.
- **`CapToken` L1 Front-Cache & Strict Batch Multi-Hop (`caplock-token`):** 4-lane `OsRng`-seeded universal `u64` block hash + 16-slot wait-free `ArcSwapOption` L1 cache + hybrid inline/Fx `CompiledStringSet` + strict batch multi-hop verification - **`captoken_hot_verify`: `864 ns -> 275 ns` p50 (`3.49M ops/s`, `3.14x` faster)**.
- **Adaptive Stride-16 `CHeaT` & Compact `EpochTree` (`caplock-epoch`):** Dynamic Stride-16/8/4/1 2-bit blocked Bloom + autovectorized `%` detection + 8 KiB `/16` direct bitset + dense 2 KiB Bloom `CompactLevel` + stack `EpochPrefixHex` - **`cheat_8kib_scan`: `3.65 µs -> 1.37 µs` (`5,669 MB/s`)** and **`epoch_tree_10k_lookup`: `61 ns -> 32 ns` p50 (`30.48M ops/s`)**.
- **First-Byte-Bucketed `TaintPdp`, LUT `LineageHex` & Stack-Sorted JCS (`caplock-taint`, `intentseal-verify`):** O(1) first-byte prefix buckets + specialized 15-byte pure-safe SipHash-2-4 + 256B/512B hex LUTs + zero-alloc `<=16`-key JCS stack sort & streaming `write_jcs_value_to` - **`taint_pdp_evaluate`: `83 ns -> 54 ns` p50 (`17.52M ops/s`)**.

## [0.2.0] - 2026-12-26

### Added
- **Zero-Dep Prometheus Metrics (`GET /_caplock/metrics`) & W3C `traceparent` Correlation (`caplock-proxy`):**
  - Lock-free atomic Prometheus 0.0.4 exposition with zero external metric dependencies and strict W3C Trace Context (`traceparent` / `tracestate`) propagation bound cryptographically into signed `ActionReceipt/v1`.
- **Declarative `caplock.toml` Policy-as-Code & Atomic Live Hot-Reload (`caplock-proxy`, `caplock-cli`):**
  - Schema-validated `caplock.policy/v1` TOML configuration (`examples/caplock.toml`) with atomic zero-drop hot-reload via Unix `SIGHUP` and opt-in signed `POST /_caplock/reload`, plus offline `caplock policy validate`.
- **MCP Streamable-HTTP & LLM SSE Streaming (`caplock-proxy`):**
  - Zero-stall `text/event-stream` forwarding with cross-chunk secret scrubbing, cross-chunk sliding-window `CHeaT` scanning, fail-closed SSE `tools/list` manifest pinning, mid-stream `EpochTree` revocation abort, and RAII `StreamSpendGuard` cost reconciliation.
- **Built-in `caplock bench [--json]` Subcommand & `proptest` Fuzz Suites (`175 -> 254` tests).**

### Performance
- **Live Raw-Header `CapTokenVerifier` (`864 ns` p50), `CHeaT` Stride-4 L1 Prefilter (`3.65 µs`), Wait-Free `EpochTree` (`61 ns`), Zero-Contention `TaintPdp` (`83 ns`), and 64-Stripe `EbdpReplayGuard` (`61.0 µs`).**

## [0.1.0] - 2026-12-25

### Added
- Complete cross-OS pure-Rust Trusted Computing Base across all 6 crates (`#![forbid(unsafe_code)]`, zero `.unwrap()`/`.expect()`/`panic!` in non-test library paths, zero runtime LLMs, zero kernel drivers): `intentseal-verify` (`#![no_std]` + `alloc`), `caplock-token`, `caplock-taint`, `caplock-epoch`, `caplock-proxy`, and `caplock-cli`.
- Realistic fixtures (`examples/vulnerable_mcp_config.json`, `examples/sample_intent_seal.json`), coding-agent index (`llms.txt`), documentation (`README.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `docs/GETTING_STARTED.md`, `docs/protocols/EBDP_AND_TAINT.md`), cross-OS CI matrix (`175/175` workspace tests & `24/24` `#![no_std]` tests), security audit workflow, multi-stage distroless `Dockerfile`, and `docker-compose.yml`.

[0.5.0]: https://github.com/xonoxitron/caplock/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/xonoxitron/caplock/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/xonoxitron/caplock/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/xonoxitron/caplock/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/xonoxitron/caplock/releases/tag/v0.1.0
