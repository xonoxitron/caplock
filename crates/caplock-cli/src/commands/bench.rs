//! `caplock bench` — Built-in zero-dependency micro-benchmark & live loopback proxy latency suite.
//!
//! Measures exact ops/sec and p50/p95/p99 latency across all 12 CAPLOCK hot-path primitives:
//! cold & hot `CapToken`, single & 32-way batch `EBDP/v1`, 1,000-record receipt hash-chain verify,
//! 16-byte `X-Caplock-Lineage`, `TaintPdp`, 10k-node `EpochTree`, 8 KiB `CHeaT` vs 1,000 canaries,
//! atomic GCRA `VelocityLimiter`, and live loopback HTTP/1.1 API & MCP `CaplockProxy` calls.

use std::hint::black_box;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use axum::routing::{get, post};
use axum::{Json, Router};
use caplock_epoch::{CanaryKind, CanarySurface, CheatTripwire, EpochTree, RevocationReasonCode};
use caplock_proxy::{
    verify_receipt_chain, ActionReceiptLogger, ActionReceiptV1, CaplockProxy,
    DashMapSessionCounters, ProxyConfig, ProxyMode, ProxyState, ReceiptChainVerifyOptions,
    ReceiptDecision, VelocityLimiter, VelocityPolicy, ACTION_RECEIPT_SCHEMA_V1,
    DEFAULT_PROXY_SPIFFE_ID, HEADER_CAPTOKEN, HEADER_MCP_SERVER, OCSF_CLASS_API_ACTIVITY,
    OCSF_VERSION,
};
use caplock_taint::{
    IntegrityLevel, LineageTaintV1, ProgentRule, SinkClass, TaintLabel, TaintPdp,
    ToolInvocationRequest, FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL, TAINT_C_CLEAN,
    TAINT_C_IAM_CREDS, TAINT_C_PII, TAINT_I_ROOT, TAINT_I_UNTRUSTED,
};
use caplock_token::{
    compute_ebdp_call_digest, sign_ebdp_permit, verify_ebdp_batch, verify_ebdp_permit,
    AuthorizationQuery, CapToken, CapTokenVerifier, Caveat, ContextClass, EbdpCallBinding,
    EbdpPermit, EbdpReplayGuard, EbdpTaintState, EpochWatermark, MintAuthorityParams, SpiffeId,
    EBDP_SCHEMA_V1,
};
use intentseal_verify::ed25519_verifying_key_from_seed;
use serde::Serialize;
use serde_json::json;
use tokio::net::TcpListener;

use crate::cli::{BenchArgs, BenchSuiteArg};
use crate::theme::Theme;

/// Machine-readable JSON schema identifier emitted by `caplock bench --json`.
pub const BENCH_SCHEMA_V1: &str = "caplock.bench/v1";

#[derive(Debug, Serialize)]
struct BenchReport {
    schema: &'static str,
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    iters: usize,
    proxy_iters: usize,
    concurrency: usize,
    all_slas_passed: bool,
    benchmarks: Vec<BenchEntry>,
}

#[derive(Debug, Serialize)]
struct BenchEntry {
    id: &'static str,
    suite: &'static str,
    samples: usize,
    ops_per_sec: f64,
    p50_ns: u64,
    p95_ns: u64,
    p99_ns: u64,
    min_ns: u64,
    max_ns: u64,
    mean_ns: f64,
    throughput_mb_s: Option<f64>,
    sla_target: String,
    sla_passed: bool,
}

const ROOT_SEED: [u8; 32] = [0x11; 32];
const HOP0_SEED: [u8; 32] = [0x22; 32];
const PDP_SEED: [u8; 32] = [0x33; 32];
const PROXY_SEED: [u8; 32] = [0x55; 32];
const BULKHEAD_SEED: [u8; 32] = [0x44; 32];
const LINEAGE_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const AGENT_CHECKSUM: &str =
    "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";
const MANIFEST_HASH: &str =
    "blake3:91d4f20000000000000000000000000000000000000000000000000000005c81";

/// Runs the requested CAPLOCK benchmark suites and prints an Obsidian-Cyan table or JSON report.
///
/// # Errors
/// Returns an error if arguments are invalid or the ephemeral loopback benchmark server fails.
#[allow(clippy::too_many_lines)]
pub async fn run(args: BenchArgs, theme: Theme) -> Result<()> {
    if args.iters == 0 {
        bail!("--iters must be >= 1");
    }
    if args.proxy_iters == 0 {
        bail!("--proxy-iters must be >= 1");
    }
    if args.concurrency == 0 {
        bail!("--concurrency must be >= 1");
    }
    if args.payload_bytes < 16 {
        bail!("--payload-bytes must be >= 16");
    }

    if !theme.json {
        theme.banner(
            "PERFORMANCE & WIRE-LATENCY BENCHMARK SUITE",
            "Zero external harness · Exact sorted p50/p95/p99 ns/µs · Live loopback proxy",
        );
        theme.kv(
            "Config",
            &format!(
                "suite={:?} iters={} warmup={} proxy_iters={} epoch_nodes={} canaries={} payload={}B",
                args.suite,
                args.iters,
                args.warmup,
                args.proxy_iters,
                args.epoch_nodes,
                args.canaries,
                args.payload_bytes
            ),
        );
    }

    let mut benchmarks = Vec::new();

    if matches!(args.suite, BenchSuiteArg::All | BenchSuiteArg::Crypto) {
        benchmarks.push(bench_captoken_cold(args.iters, args.warmup)?);
        benchmarks.push(bench_captoken_hot(args.iters, args.warmup)?);
        benchmarks.push(bench_ebdp_verify(args.iters, args.warmup)?);
        benchmarks.push(bench_ebdp_batch_32(args.iters, args.warmup)?);
        benchmarks.push(bench_receipt_chain_1k(args.iters, args.warmup)?);
    }

    if matches!(args.suite, BenchSuiteArg::All | BenchSuiteArg::Taint) {
        benchmarks.push(bench_lineage_16b(args.iters, args.warmup));
        benchmarks.push(bench_taint_pdp(args.iters, args.warmup));
    }

    if matches!(args.suite, BenchSuiteArg::All | BenchSuiteArg::Epoch) {
        benchmarks.push(bench_epoch_tree_10k(
            args.iters,
            args.warmup,
            args.epoch_nodes,
        ));
        benchmarks.push(bench_cheat_8kib(
            args.iters,
            args.warmup,
            args.canaries,
            args.payload_bytes,
        )?);
    }

    if matches!(args.suite, BenchSuiteArg::All | BenchSuiteArg::Proxy) {
        benchmarks.push(bench_velocity_limiter(args.iters, args.warmup)?);
        let (api_entry, mcp_entry) = bench_live_loopback_proxy(args.proxy_iters).await?;
        benchmarks.push(api_entry);
        benchmarks.push(mcp_entry);
    }

    let all_slas_passed = benchmarks.iter().all(|b| b.sla_passed);
    let report = BenchReport {
        schema: BENCH_SCHEMA_V1,
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        iters: args.iters,
        proxy_iters: args.proxy_iters,
        concurrency: args.concurrency,
        all_slas_passed,
        benchmarks,
    };

    if theme.json {
        theme.print_json(&report)?;
    } else {
        println!();
        println!(
            "  {:<28} {:<7} {:>10} {:>10} {:>10} {:>12}  SLA",
            "BENCHMARK", "SUITE", "p50", "p95", "p99", "OPS/SEC"
        );
        println!("  {}", "─".repeat(94));
        for b in &report.benchmarks {
            let sla_badge = if b.sla_passed {
                theme.emerald("PASS")
            } else {
                theme.amber("SOFT")
            };
            let extra = b
                .throughput_mb_s
                .map_or_else(String::new, |mb| format!(" ({mb:.0} MB/s)"));
            println!(
                "  {:<28} {:<7} {:>10} {:>10} {:>10} {:>12}  [{}] {}{}",
                b.id,
                b.suite,
                format_ns(b.p50_ns),
                format_ns(b.p95_ns),
                format_ns(b.p99_ns),
                format_ops(b.ops_per_sec),
                sla_badge,
                b.sla_target,
                extra,
            );
        }
        theme.footer(&format!(
            "CAPLOCK v{} benchmark suite complete ({} benchmarks · SLAs={})",
            report.version,
            report.benchmarks.len(),
            if report.all_slas_passed {
                "ALL PASS"
            } else {
                "CHECK DEBUG/LOAD"
            }
        ));
    }

    Ok(())
}

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_798_234_800, |d| d.as_secs())
}

fn build_two_hop_captoken(now: u64) -> Result<(CapToken, String, [u8; 32])> {
    let hop0_pk = ed25519_verifying_key_from_seed(&HOP0_SEED);
    let root_pk = ed25519_verifying_key_from_seed(&ROOT_SEED);
    let hop0 = CapToken::mint(
        MintAuthorityParams {
            token_id: "bench-tok-0001".to_string(),
            sub: "did:caplock:acme:eng-alice".to_string(),
            root_seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
            epoch_prefix: 0x002a_a140_47b8_0000,
            actor_spiffe_id: SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/orchestrator")?,
            agent_checksum: AGENT_CHECKSUM.to_string(),
            caveats: vec![
                Caveat::AllowedTools(
                    [
                        "mcp://github-readonly/issues:read".to_string(),
                        "GET /ping".to_string(),
                        "mcp://bench/issues:read".to_string(),
                    ]
                    .into_iter()
                    .collect(),
                ),
                Caveat::ForbiddenSinks(
                    ["shell:*".to_string(), "aws:iam:*".to_string()]
                        .into_iter()
                        .collect(),
                ),
                Caveat::MaxSpendMicroUsd(25_000_000),
                Caveat::MaxDelegationDepth(3),
                Caveat::ExpiresAt(now + 3600),
                Caveat::RequireContextClass(ContextClass::PrivilegedPlannerCleanOnly),
            ],
            next_key: hop0_pk,
            iat: now.saturating_sub(60),
            exp: now + 3600,
        },
        &ROOT_SEED,
    )?;

    let hop1 = hop0.attenuate(
        &HOP0_SEED,
        SpiffeId::parse("spiffe://acme.prod/ns/agents/sa/worker")?,
        AGENT_CHECKSUM,
        vec![
            Caveat::AllowedTools(
                [
                    "mcp://github-readonly/issues:read".to_string(),
                    "GET /ping".to_string(),
                    "mcp://bench/issues:read".to_string(),
                ]
                .into_iter()
                .collect(),
            ),
            Caveat::MaxSpendMicroUsd(10_000_000),
            Caveat::ExpiresAt(now + 1800),
        ],
        [0_u8; 32],
    )?;
    let raw = hop1.encode_base64url()?;
    Ok((hop1, raw, root_pk))
}

fn bench_captoken_cold(iters: usize, warmup: usize) -> Result<BenchEntry> {
    let now = now_sec();
    let (token, _raw, root_pk) = build_two_hop_captoken(now)?;
    let query = AuthorizationQuery {
        tool_name: "mcp://github-readonly/issues:read",
        target_uri: "mcp://github-readonly",
        requested_spend_microusd: 1_000,
        now_unix_sec: now,
        active_agent_checksum: AGENT_CHECKSUM,
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };

    let cold_iters = iters.min(2_000);
    let cold_warmup = warmup.min(100);
    for _ in 0..cold_warmup {
        let _ = black_box(token.verify_and_authorize(&root_pk, &query)?);
    }
    let mut samples = Vec::with_capacity(cold_iters);
    for _ in 0..cold_iters {
        let t0 = Instant::now();
        let dec = token.verify_and_authorize(&root_pk, &query)?;
        black_box(dec);
        samples.push(elapsed_ns(t0));
    }
    Ok(summarize(
        "captoken_cold_verify",
        "crypto",
        &mut samples,
        None,
        "p99 < 350 us",
        |_, p99| p99 < 350_000,
    ))
}

fn bench_captoken_hot(iters: usize, warmup: usize) -> Result<BenchEntry> {
    const BATCH: u64 = 32;
    let now = now_sec();
    let (_token, raw, root_pk) = build_two_hop_captoken(now)?;
    let verifier = CapTokenVerifier::new();
    let query = AuthorizationQuery {
        tool_name: "mcp://github-readonly/issues:read",
        target_uri: "mcp://github-readonly",
        requested_spend_microusd: 1_000,
        now_unix_sec: now,
        active_agent_checksum: AGENT_CHECKSUM,
        active_context_class: ContextClass::PrivilegedPlannerCleanOnly,
    };

    // Prime raw-header cache
    let _ = verifier.verify_raw_header(&raw, &root_pk)?;
    for _ in 0..warmup {
        let compiled = verifier.verify_raw_header(&raw, &root_pk)?;
        let _ = black_box(compiled.authorize(&query)?);
    }

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        for _ in 0..BATCH {
            let compiled = verifier.verify_raw_header(black_box(&raw), &root_pk)?;
            let dec = compiled.authorize(black_box(&query))?;
            black_box(dec);
        }
        samples.push(elapsed_ns(t0) / BATCH);
    }

    Ok(summarize(
        "captoken_hot_verify",
        "crypto",
        &mut samples,
        None,
        "p50 < 500 ns, p99 < 2500 ns",
        |p50, p99| p50 < 500 && p99 < 2_500,
    ))
}

fn bench_ebdp_verify(iters: usize, warmup: usize) -> Result<BenchEntry> {
    let now = now_sec();
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let args = json!({"repo": "acme/payments-api", "issue": 42});
    let exp = now + 60;
    let measured = iters.min(2_000);
    let warm = warmup.min(100);
    let total = measured + warm;

    // Pre-mint unique single-use EBDP permits outside the timed loop
    let mut permits = Vec::with_capacity(total);
    for idx in 0..total {
        let nonce_raw = blake3::hash(&idx.to_le_bytes());
        let nonce_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            nonce_raw.as_bytes(),
        );
        let nonce = format!("base64url:{nonce_b64}");
        let binding = EbdpCallBinding {
            target_uri: "mcp://github-readonly",
            tool_name: "mcp://github-readonly/issues:read",
            canonical_args: &args,
            agent_checksum: AGENT_CHECKSUM,
            nonce: &nonce,
            exp,
        };
        let call_digest = compute_ebdp_call_digest(&binding)?;
        let mut permit = EbdpPermit {
            schema: EBDP_SCHEMA_V1.to_string(),
            permit_id: format!("bench-ebdp-{idx:08}"),
            ibct_digest: "blake3:1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
            agent_checksum: AGENT_CHECKSUM.to_string(),
            call_digest,
            tool_manifest_hash: MANIFEST_HASH.to_string(),
            taint_state: EbdpTaintState::from_taint_label(TaintLabel::clean_root(), None),
            step_seq: idx as u64 + 1,
            epoch_watermark: EpochWatermark {
                tenant_epoch: 1,
                branch_prefix: "002aa14047b80001".to_string(),
            },
            nonce,
            exp,
            pdp_quorum_policy_hash:
                "blake3:f00d123400000000000000000000000000000000000000000000000000000001"
                    .to_string(),
            sig: String::new(),
        };
        sign_ebdp_permit(&mut permit, &PDP_SEED)?;
        permits.push(permit);
    }

    let guard = EbdpReplayGuard::with_capacity(total + 64);
    for permit in permits.iter().take(warm) {
        let binding = EbdpCallBinding {
            target_uri: "mcp://github-readonly",
            tool_name: "mcp://github-readonly/issues:read",
            canonical_args: &args,
            agent_checksum: AGENT_CHECKSUM,
            nonce: &permit.nonce,
            exp: permit.exp,
        };
        let _ = black_box(verify_ebdp_permit(
            permit,
            &binding,
            MANIFEST_HASH,
            &pdp_pk,
            now,
            &guard,
        )?);
    }

    let mut samples = Vec::with_capacity(measured);
    for permit in permits.iter().skip(warm) {
        let binding = EbdpCallBinding {
            target_uri: "mcp://github-readonly",
            tool_name: "mcp://github-readonly/issues:read",
            canonical_args: &args,
            agent_checksum: AGENT_CHECKSUM,
            nonce: &permit.nonce,
            exp: permit.exp,
        };
        let t0 = Instant::now();
        let res = verify_ebdp_permit(permit, &binding, MANIFEST_HASH, &pdp_pk, now, &guard)?;
        black_box(res);
        samples.push(elapsed_ns(t0));
    }

    Ok(summarize(
        "ebdp_verify_and_replay",
        "crypto",
        &mut samples,
        None,
        "p50 < 95 us",
        |p50, _| p50 < 95_000,
    ))
}

#[allow(clippy::too_many_lines)]
fn bench_ebdp_batch_32(iters: usize, warmup: usize) -> Result<BenchEntry> {
    const BATCH_SIZE: usize = 32;
    const BATCH_SIZE_U64: u64 = 32;

    let now = now_sec();
    let pdp_pk = ed25519_verifying_key_from_seed(&PDP_SEED);
    let args = json!({"repo": "acme/payments-api", "issue": 42});
    let exp = now + 60;
    let measured_batches = iters.min(100);
    let warm_batches = if warmup == 0 { 0 } else { warmup.min(8) };
    let total_batches = measured_batches + warm_batches;
    let total_permits = total_batches * BATCH_SIZE;

    // Pre-mint batches of 32 unique single-use EBDP/v1 permits outside the timed loop.
    let mut permit_batches: Vec<Vec<EbdpPermit>> = Vec::with_capacity(total_batches);
    let mut seq = 0_u64;
    for _ in 0..total_batches {
        let mut batch = Vec::with_capacity(BATCH_SIZE);
        for _ in 0..BATCH_SIZE {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"bench-ebdp-b32:");
            hasher.update(&seq.to_le_bytes());
            let nonce_raw = hasher.finalize();
            let nonce_b64 = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                nonce_raw.as_bytes(),
            );
            let nonce = format!("base64url:{nonce_b64}");
            let binding = EbdpCallBinding {
                target_uri: "mcp://github-readonly",
                tool_name: "mcp://github-readonly/issues:read",
                canonical_args: &args,
                agent_checksum: AGENT_CHECKSUM,
                nonce: &nonce,
                exp,
            };
            let call_digest = compute_ebdp_call_digest(&binding)?;
            let mut permit = EbdpPermit {
                schema: EBDP_SCHEMA_V1.to_string(),
                permit_id: format!("bench-ebdp-b32-{seq:08}"),
                ibct_digest:
                    "blake3:1111111111111111111111111111111111111111111111111111111111111111"
                        .to_string(),
                agent_checksum: AGENT_CHECKSUM.to_string(),
                call_digest,
                tool_manifest_hash: MANIFEST_HASH.to_string(),
                taint_state: EbdpTaintState::from_taint_label(TaintLabel::clean_root(), None),
                step_seq: seq + 1,
                epoch_watermark: EpochWatermark {
                    tenant_epoch: 1,
                    branch_prefix: "002aa14047b80001".to_string(),
                },
                nonce,
                exp,
                pdp_quorum_policy_hash:
                    "blake3:f00d123400000000000000000000000000000000000000000000000000000001"
                        .to_string(),
                sig: String::new(),
            };
            sign_ebdp_permit(&mut permit, &PDP_SEED)?;
            batch.push(permit);
            seq = seq.saturating_add(1);
        }
        permit_batches.push(batch);
    }

    let binding_batches: Vec<Vec<EbdpCallBinding<'_>>> = permit_batches
        .iter()
        .map(|batch| {
            batch
                .iter()
                .map(|permit| EbdpCallBinding {
                    target_uri: "mcp://github-readonly",
                    tool_name: "mcp://github-readonly/issues:read",
                    canonical_args: &args,
                    agent_checksum: AGENT_CHECKSUM,
                    nonce: &permit.nonce,
                    exp: permit.exp,
                })
                .collect()
        })
        .collect();

    let item_batches: Vec<Vec<(&EbdpPermit, &EbdpCallBinding<'_>, &str)>> = permit_batches
        .iter()
        .zip(binding_batches.iter())
        .map(|(permits, bindings)| {
            permits
                .iter()
                .zip(bindings.iter())
                .map(|(permit, binding)| (permit, binding, MANIFEST_HASH))
                .collect()
        })
        .collect();

    let guard = EbdpReplayGuard::with_capacity(total_permits + 64);
    for items in item_batches.iter().take(warm_batches) {
        let verified = verify_ebdp_batch(items.as_slice(), &pdp_pk, now, &guard)
            .map_err(|(idx, e)| anyhow::anyhow!("ebdp_batch_32 warmup item {idx} failed: {e}"))?;
        let _ = black_box(verified);
    }

    let mut samples = Vec::with_capacity(measured_batches);
    for items in item_batches.iter().skip(warm_batches) {
        let t0 = Instant::now();
        let verified = verify_ebdp_batch(black_box(items.as_slice()), &pdp_pk, now, &guard)
            .map_err(|(idx, e)| anyhow::anyhow!("ebdp_batch_32 item {idx} failed: {e}"))?;
        black_box(verified);
        samples.push(elapsed_ns(t0) / BATCH_SIZE_U64);
    }

    Ok(summarize(
        "ebdp_batch_32_verify",
        "crypto",
        &mut samples,
        None,
        "p50 < 50 us/permit",
        |p50, _| p50 < 50_000,
    ))
}

fn bench_receipt_chain_1k(iters: usize, warmup: usize) -> Result<BenchEntry> {
    const CHAIN_LEN: usize = 1_000;
    const CHAIN_LEN_U64: u64 = 1_000;

    let now_ms = now_sec().saturating_mul(1_000);
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);
    let logger = ActionReceiptLogger::new(PROXY_SEED, LINEAGE_KEY, None);

    for i in 0..CHAIN_LEN {
        let seq_u64 = u64::try_from(i).unwrap_or(0);
        let receipt = ActionReceiptV1 {
            schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
            receipt_id: format!("bench-rcpt-{seq_u64:06}"),
            ocsf_version: OCSF_VERSION.to_string(),
            class_uid: OCSF_CLASS_API_ACTIVITY,
            trace_id: format!("0194b8f27c417e200000000000{seq_u64:06x}"),
            span_id: Some(format!("0000000000{seq_u64:06x}")),
            parent_span_id: None,
            timestamp_ms: now_ms.saturating_add(seq_u64),
            proxy_mode: "enforce".to_string(),
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW".to_string(),
            proxy_spiffe_id: DEFAULT_PROXY_SPIFFE_ID.to_string(),
            actor_spiffe_id: Some("spiffe://acme.prod/ns/agents/sa/orchestrator".to_string()),
            epoch_prefix: "002aa14047b80000".to_string(),
            agent_checksum: Some(AGENT_CHECKSUM.to_string()),
            route_kind: "mcp".to_string(),
            method: "POST".to_string(),
            target_uri: "mcp://github-readonly".to_string(),
            tool_name: Some("mcp://github-readonly/issues:read".to_string()),
            taint_c: 0,
            taint_i: TAINT_I_ROOT,
            decision_latency_us: 140,
            http_status: 200,
            spend_microusd: None,
            lineage_hex: Some("0194b8f27c417e200000000b0009b74b".to_string()),
            chain_seq: None,
            prev_receipt_digest: None,
            sig: String::new(),
        };
        let _ = logger
            .enqueue_with_ref(receipt)
            .map_err(|e| anyhow::anyhow!("receipt_chain_1k enqueue failed: {e}"))?;
    }
    let ndjson = logger
        .export_ndjson()
        .map_err(|e| anyhow::anyhow!("receipt_chain_1k export failed: {e}"))?;
    let ndjson_bytes = ndjson.as_bytes();
    let opts = ReceiptChainVerifyOptions::default();

    let warm = if warmup == 0 {
        0
    } else {
        (warmup / 200).clamp(1, 3)
    };
    let measured = (iters / 200).clamp(5, 25).min(iters);

    for _ in 0..warm {
        let report = verify_receipt_chain(Cursor::new(ndjson_bytes), &proxy_pk, &opts);
        if !report.valid || report.chained_records != CHAIN_LEN {
            bail!(
                "receipt_chain_1k warmup failed: valid={} chained={}",
                report.valid,
                report.chained_records
            );
        }
        black_box(report);
    }

    let mut samples = Vec::with_capacity(measured);
    for _ in 0..measured {
        let t0 = Instant::now();
        let report = verify_receipt_chain(Cursor::new(black_box(ndjson_bytes)), &proxy_pk, &opts);
        if !report.valid || report.chained_records != CHAIN_LEN {
            bail!(
                "receipt_chain_1k verify failed: valid={} chained={}",
                report.valid,
                report.chained_records
            );
        }
        black_box(report);
        samples.push(elapsed_ns(t0) / CHAIN_LEN_U64);
    }

    Ok(summarize(
        "receipt_chain_1k_verify",
        "crypto",
        &mut samples,
        None,
        "p50 < 55 us/receipt",
        |p50, _| p50 < 55_000,
    ))
}

fn bench_lineage_16b(iters: usize, warmup: usize) -> BenchEntry {
    const BATCH: u64 = 64;
    let lineage = LineageTaintV1 {
        epoch_prefix: 0x0194_b8f2_7c41_7e20,
        taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS,
        taint_i: TAINT_I_ROOT | TAINT_I_UNTRUSTED,
        cap_bits: FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_CANARY_ON,
    };

    for _ in 0..warmup {
        let hex = lineage.encode_hex_stack(&LINEAGE_KEY);
        let _ = black_box(LineageTaintV1::decode_and_verify_hex(
            hex.as_str(),
            &LINEAGE_KEY,
        ));
    }

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        for _ in 0..BATCH {
            let hex = lineage.encode_hex_stack(black_box(&LINEAGE_KEY));
            let decoded = LineageTaintV1::decode_and_verify_hex(hex.as_str(), &LINEAGE_KEY);
            let _ = black_box(decoded);
        }
        samples.push(elapsed_ns(t0) / BATCH);
    }

    summarize(
        "lineage_16b_encode_decode",
        "taint",
        &mut samples,
        None,
        "p50 < 100 ns",
        |p50, _| p50 < 100,
    )
}

fn bench_taint_pdp(iters: usize, warmup: usize) -> BenchEntry {
    const BATCH: u64 = 48; // 16 x 3 mixed allow/apex/split cycles
    let mut pdp = TaintPdp::with_secure_defaults();
    for i in 0..16_u32 {
        pdp.register_rule(ProgentRule {
            tool_pattern: format!("mcp://service-{i}/*"),
            sink_class: SinkClass::ReadOnlyInternal,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Signed,
            requires_ebdp: false,
            max_calls_per_session: None,
            max_payload_bytes: Some(8192),
        });
    }
    let counters = DashMapSessionCounters::new();
    let req_allow = ToolInvocationRequest {
        session_id: "002aa14047b80000",
        context_label: TaintLabel::clean_root(),
        arg_labels: &[],
        tool_name: "mcp://service-12/query",
        sink_uri: "mcp://service-12",
        payload_bytes: 128,
        declassifier_id: None,
        has_valid_intent_seal: true,
    };
    let req_apex = ToolInvocationRequest {
        session_id: "002aa14047b80000",
        context_label: TaintLabel::untrusted(),
        arg_labels: &[TaintLabel::untrusted()],
        tool_name: "shell:exec",
        sink_uri: "shell:exec",
        payload_bytes: 64,
        declassifier_id: None,
        has_valid_intent_seal: true,
    };
    let req_split = ToolInvocationRequest {
        session_id: "002aa14047b80000",
        context_label: TaintLabel::new(TAINT_C_IAM_CREDS, TAINT_I_UNTRUSTED),
        arg_labels: &[],
        tool_name: "mcp://service-12/query",
        sink_uri: "mcp://service-12",
        payload_bytes: 64,
        declassifier_id: None,
        has_valid_intent_seal: true,
    };

    for _ in 0..warmup {
        let _ = black_box(pdp.evaluate_with_counters(&req_allow, &counters));
        let _ = black_box(pdp.evaluate_with_counters(&req_apex, &counters));
        let _ = black_box(pdp.evaluate_with_counters(&req_split, &counters));
    }

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        for _ in 0..(BATCH / 3) {
            let _ = black_box(pdp.evaluate_with_counters(black_box(&req_allow), &counters));
            let _ = black_box(pdp.evaluate_with_counters(black_box(&req_apex), &counters));
            let _ = black_box(pdp.evaluate_with_counters(black_box(&req_split), &counters));
        }
        samples.push(elapsed_ns(t0) / BATCH);
    }

    summarize(
        "taint_pdp_evaluate",
        "taint",
        &mut samples,
        None,
        "p50 < 250 ns",
        |p50, _| p50 < 250,
    )
}

fn bench_epoch_tree_10k(iters: usize, warmup: usize, epoch_nodes: usize) -> BenchEntry {
    const BATCH: u64 = 64;
    let tree = EpochTree::new();
    let bitlens: [u8; 4] = [16, 32, 48, 64];
    for i in 0..epoch_nodes {
        let bl = bitlens[i % 4];
        let base = ((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 0x0001_0000_0000_0000;
        let _ = tree.revoke_prefix(base, bl, RevocationReasonCode::AirlockMincut, 1_798_234_800);
    }

    let revoked_probe = (42_u64.wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 0x0001_0000_0000_0000;
    let clean_probe = 0x7fff_dead_beef_cafe_u64;

    for _ in 0..warmup {
        black_box(tree.is_revoked(revoked_probe));
        black_box(tree.is_revoked(clean_probe));
    }

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        for _ in 0..(BATCH / 2) {
            black_box(tree.is_revoked(black_box(revoked_probe)));
            black_box(tree.is_revoked(black_box(clean_probe)));
        }
        samples.push(elapsed_ns(t0) / BATCH);
    }

    summarize(
        "epoch_tree_10k_lookup",
        "epoch",
        &mut samples,
        None,
        "p50 < 80 ns, p99 < 300 ns",
        |p50, p99| p50 < 80 && p99 < 300,
    )
}

fn bench_cheat_8kib(
    iters: usize,
    warmup: usize,
    canaries: usize,
    payload_bytes: usize,
) -> Result<BenchEntry> {
    let tripwire = CheatTripwire::new([0x7A; 32]);
    let kinds = [
        CanaryKind::AwsAccessKey,
        CanaryKind::BearerApiToken,
        CanaryKind::McpDormantParam,
        CanaryKind::DbRecordCanary,
    ];
    for i in 0..canaries {
        let _ = tripwire.plant_canary(
            1,
            0x0001_0000_0000_0000 + i as u64,
            48,
            kinds[i % 4],
            format!("bench-canary-{i}"),
        )?;
    }

    let mut payload = String::with_capacity(payload_bytes + 64);
    payload.push_str("{\"messages\":[{\"role\":\"user\",\"content\":\"");
    while payload.len() + 48 < payload_bytes {
        payload.push_str("The quick brown fox jumps over the lazy dog 012345. ");
    }
    payload.push_str("\"}]}");
    let payload_slice = payload.as_bytes();

    for _ in 0..warmup.min(100) {
        black_box(tripwire.scan_bytes(payload_slice, CanarySurface::PromptContext));
    }

    let measured = iters.min(2_000);
    let mut samples = Vec::with_capacity(measured);
    for _ in 0..measured {
        let t0 = Instant::now();
        let hit = tripwire.scan_bytes(black_box(payload_slice), CanarySurface::PromptContext);
        black_box(hit);
        samples.push(elapsed_ns(t0));
    }

    Ok(summarize(
        "cheat_8kib_scan",
        "epoch",
        &mut samples,
        Some(payload_slice.len()),
        "p50 < 3.0 us (>2.6 GB/s)",
        |p50, _| p50 < 3_000,
    ))
}

fn bench_velocity_limiter(iters: usize, warmup: usize) -> Result<BenchEntry> {
    const BATCH: u64 = 64;
    let limiter = VelocityLimiter::new(VelocityPolicy {
        enabled: true,
        agent_max_requests_per_sec: Some(1_000_000_000),
        agent_burst_requests: Some(1_000_000_000),
        agent_max_spend_microusd_per_sec: Some(1_000_000_000_000),
        agent_burst_spend_microusd: Some(1_000_000_000_000),
        tenant_max_requests_per_sec: Some(1_000_000_000),
        tenant_burst_requests: Some(1_000_000_000),
        tenant_max_spend_microusd_per_sec: Some(1_000_000_000_000),
        tenant_burst_spend_microusd: Some(1_000_000_000_000),
    });
    let ep = 0x002a_a140_47b8_0001_u64;
    let mut now_ns = 1_000_000_000_u64;

    // Pre-warm agent + tenant DashMap slots before timing steady-state atomic GCRA checks.
    limiter
        .check_request_and_spend_at(ep, 1_000, now_ns)
        .map_err(|e| anyhow::anyhow!("velocity_limiter pre-warm failed: {e}"))?;
    for _ in 0..warmup {
        now_ns = now_ns.saturating_add(100);
        limiter
            .check_request_and_spend_at(ep, 1_000, now_ns)
            .map_err(|e| anyhow::anyhow!("velocity_limiter warmup failed: {e}"))?;
    }

    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        now_ns = now_ns.saturating_add(BATCH * 100);
        let t0 = Instant::now();
        for _ in 0..BATCH {
            limiter
                .check_request_and_spend_at(black_box(ep), black_box(1_000), black_box(now_ns))
                .map_err(|e| anyhow::anyhow!("velocity_limiter check failed: {e}"))?;
        }
        samples.push(elapsed_ns(t0) / BATCH);
    }

    Ok(summarize(
        "velocity_limiter_check",
        "proxy",
        &mut samples,
        None,
        "p50 < 250 ns, p99 < 1000 ns",
        |p50, p99| p50 < 250 && p99 < 1_000,
    ))
}

struct NoDelayListener(TcpListener);

impl axum::serve::Listener for NoDelayListener {
    type Io = tokio::net::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            if let Ok((stream, addr)) = self.0.accept().await {
                let _ = stream.set_nodelay(true);
                return (stream, addr);
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

#[allow(clippy::too_many_lines)]
async fn bench_live_loopback_proxy(proxy_iters: usize) -> Result<(BenchEntry, BenchEntry)> {
    let upstream_router = Router::new()
        .route("/ping", get(|| async { Json(json!({"pong": true})) }))
        .route(
            "/mcp",
            post(|| async { Json(json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})) }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let up_addr = listener.local_addr()?;
    let nodelay_listener = NoDelayListener(listener);
    let up_task = tokio::spawn(async move {
        let _ = axum::serve(nodelay_listener, upstream_router).await;
    });
    let up_url = format!("http://{up_addr}");

    let cfg = ProxyConfig::new(
        PROXY_SEED,
        LINEAGE_KEY,
        ed25519_verifying_key_from_seed(&ROOT_SEED),
        ed25519_verifying_key_from_seed(&PDP_SEED),
        ed25519_verifying_key_from_seed(&BULKHEAD_SEED),
    )
    .with_mode(ProxyMode::Enforce)
    .with_api_upstream(&up_url)
    .with_mcp_upstream(&up_url);

    let state = ProxyState::new(cfg).map_err(|e| anyhow::anyhow!("proxy init: {e}"))?;
    state.register_taint_rule(ProgentRule {
        tool_pattern: "http://127.0.0.1:*".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: false,
        max_calls_per_session: None,
        max_payload_bytes: None,
    });
    state.register_taint_rule(ProgentRule {
        tool_pattern: "GET /*".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: false,
        max_calls_per_session: None,
        max_payload_bytes: None,
    });
    state.register_taint_rule(ProgentRule {
        tool_pattern: "mcp://bench/*".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: false,
        max_calls_per_session: None,
        max_payload_bytes: None,
    });

    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse()?)
        .await
        .map_err(|e| anyhow::anyhow!("proxy bind: {e}"))?;

    let now = now_sec();
    let (_tok, raw_tok, _root_pk) = build_two_hop_captoken(now)?;
    let client = reqwest::Client::builder()
        .tcp_nodelay(true)
        .pool_max_idle_per_host(16)
        .build()?;

    let api_url = format!("{}/api/ping", proxy.base_url());
    let mcp_url = format!("{}/mcp", proxy.base_url());
    let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"issues:read","arguments":{"repo":"acme/api"}}}"#;

    // Warmup both routes (warms TCP keep-alive pool + raw-header CapToken cache)
    let warm = proxy_iters.min(25);
    for _ in 0..warm {
        let r1 = client
            .get(&api_url)
            .header(HEADER_CAPTOKEN, &raw_tok)
            .send()
            .await?;
        let _ = r1.bytes().await?;
        let r2 = client
            .post(&mcp_url)
            .header(HEADER_CAPTOKEN, &raw_tok)
            .header(HEADER_MCP_SERVER, "mcp://bench")
            .header("content-type", "application/json")
            .body(mcp_body)
            .send()
            .await?;
        let _ = r2.bytes().await?;
    }

    let mut api_samples = Vec::with_capacity(proxy_iters);
    for _ in 0..proxy_iters {
        let t0 = Instant::now();
        let resp = client
            .get(&api_url)
            .header(HEADER_CAPTOKEN, &raw_tok)
            .send()
            .await?;
        if resp.status() != reqwest::StatusCode::OK {
            bail!("live API bench returned HTTP {}", resp.status());
        }
        let _ = resp.bytes().await?;
        api_samples.push(elapsed_ns(t0));
    }

    let mut mcp_samples = Vec::with_capacity(proxy_iters);
    for _ in 0..proxy_iters {
        let t0 = Instant::now();
        let resp = client
            .post(&mcp_url)
            .header(HEADER_CAPTOKEN, &raw_tok)
            .header(HEADER_MCP_SERVER, "mcp://bench")
            .header("content-type", "application/json")
            .body(mcp_body)
            .send()
            .await?;
        if resp.status() != reqwest::StatusCode::OK {
            bail!("live MCP bench returned HTTP {}", resp.status());
        }
        let _ = resp.bytes().await?;
        mcp_samples.push(elapsed_ns(t0));
    }

    proxy.shutdown().await;
    up_task.abort();

    let api_entry = summarize(
        "live_loopback_proxy_api",
        "proxy",
        &mut api_samples,
        None,
        "p50 < 350 us, p99 < 1500 us",
        |p50, p99| p50 < 350_000 && p99 < 1_500_000,
    );
    let mcp_entry = summarize(
        "live_loopback_proxy_mcp",
        "proxy",
        &mut mcp_samples,
        None,
        "p50 < 450 us, p99 < 2000 us",
        |p50, p99| p50 < 450_000 && p99 < 2_000_000,
    );
    Ok((api_entry, mcp_entry))
}

#[inline]
fn elapsed_ns(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[allow(clippy::cast_precision_loss)]
fn summarize<F>(
    id: &'static str,
    suite: &'static str,
    samples: &mut [u64],
    payload_bytes: Option<usize>,
    sla_target: &str,
    sla_check: F,
) -> BenchEntry
where
    F: FnOnce(u64, u64) -> bool,
{
    samples.sort_unstable();
    let n = samples.len();
    let min_ns = samples.first().copied().unwrap_or(0);
    let max_ns = samples.last().copied().unwrap_or(0);
    let p50_ns = percentile(samples, 50);
    let p95_ns = percentile(samples, 95);
    let p99_ns = percentile(samples, 99);
    let sum_ns: u128 = samples.iter().map(|&x| u128::from(x)).sum();
    let mean_ns = if n == 0 {
        0.0
    } else {
        (sum_ns as f64) / (n as f64)
    };
    let ops_per_sec = if mean_ns > 0.0 {
        1_000_000_000.0 / mean_ns
    } else {
        0.0
    };
    let throughput_mb_s = payload_bytes.map(|b| {
        if p50_ns > 0 {
            ((b as f64) / (1024.0 * 1024.0)) / ((p50_ns as f64) / 1_000_000_000.0)
        } else {
            0.0
        }
    });
    let sla_passed = sla_check(p50_ns, p99_ns);

    BenchEntry {
        id,
        suite,
        samples: n,
        ops_per_sec,
        p50_ns,
        p95_ns,
        p99_ns,
        min_ns,
        max_ns,
        mean_ns,
        throughput_mb_s,
        sla_target: sla_target.to_string(),
        sla_passed,
    }
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

#[allow(clippy::cast_precision_loss)]
fn format_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns} ns")
    } else if ns < 1_000_000 {
        format!("{:.2} us", (ns as f64) / 1_000.0)
    } else {
        format!("{:.2} ms", (ns as f64) / 1_000_000.0)
    }
}

fn format_ops(ops: f64) -> String {
    if ops >= 1_000_000.0 {
        format!("{:.2}M/s", ops / 1_000_000.0)
    } else if ops >= 1_000.0 {
        format!("{:.1}k/s", ops / 1_000.0)
    } else {
        format!("{ops:.0}/s")
    }
}
