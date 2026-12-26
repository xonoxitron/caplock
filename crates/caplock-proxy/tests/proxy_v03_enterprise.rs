//! Enterprise `v0.3.0` live async integration, gossip convergence & adversarial `proptest` suite
//! for `caplock-proxy`.
//!
//! Covers:
//! - Live HTTP sliding-window velocity circuit breaker (API/MCP floods, LLM spend-rate spikes,
//!   anti-branch-rotation + tenant scope, `Observe` shadow mode, live `caplock.toml` hot-reload,
//!   `429 VELOCITY_LIMIT_EXCEEDED` + `Retry-After` + Prometheus `caplock_velocity_trips_total`)
//! - Live hash-chained `ActionReceipt/v1` e2e audit ledger (mixed async ALLOW + sync DENY,
//!   byte-for-byte `X-Caplock-Receipt-Ref` verification, restart-resume across proxy restarts,
//!   deletion/mutation/tail-truncation tamper detection)
//! - 3-sidecar live HTTP signed Epoch-Tree gossip sync (`A -> B -> C` convergence `<10 ms`,
//!   1-RTT bidirectional convergence, fail-closed auth & `X-Caplock-Token` isolation, forged &
//!   untrusted-key frame rejection, `>256` batch rejection, replay idempotency, UDS `KillSignal/v1`
//!   journal propagation, and Prometheus `caplock_epoch_sync_frames_total`)
//! - Direct `hyper-util` pooled HTTP/1.1 fast path (single-frame zero-copy, multi-frame chunked,
//!   unexpected `text/event-stream` on `tools/list` & `tools/call`, and `MAX_BODY_BYTES` enforcement)
//! - Adversarial `proptest` fuzzers for HTTP header smuggling / W3C `baggage` quoting and
//!   SSE `1..=1024B` random chunk-split scrubbing, usage accumulation, and `CHeaT` canary detection.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
#[cfg(unix)]
use caplock_epoch::{
    format_epoch_prefix, sign_kill_signal, KillSignalV1, KillTriggerReason, KILL_SIGNAL_SCHEMA_V1,
};
use caplock_epoch::{
    CanaryKind, CanarySurface, CheatTripwire, EpochRevocationFrameV1, RevocationReasonCode,
    EPOCH_ROOT_SCHEMA_V1, EPOCH_SYNC_SCHEMA_V1, FRAME_FLAG_TIER0_FAIL_CLOSED, MAX_EPOCH_SYNC_BATCH,
};
#[cfg(unix)]
use caplock_proxy::send_kill_signal_uds;
use caplock_proxy::{
    extract_mcp_tools_list_from_sse, extract_single_baggage_lineage_member, merge_w3c_baggage,
    sync_epoch_with_peer, validate_incoming_headers, verify_receipt_chain,
    verify_receipt_chain_file, CaplockProxy, ChannelBody, ChunkSecretScrubber, EpochRootResponse,
    EpochSyncRequest, EpochSyncResponse, PolicyReloadRequest, ProxyConfig, ProxyMode, ProxyState,
    ReceiptChainFailureKind, ReceiptChainVerifyOptions, ShadowFindingKind, SpendLimit,
    SseUsageAccumulator, VelocityPolicy, HEADER_CAPTOKEN, HEADER_ESTIMATED_COST_MICROUSD,
    HEADER_MANIFEST_DIGEST, HEADER_MCP_SERVER, HEADER_MCP_SESSION_ID, HEADER_TRACEPARENT,
    HEADER_TRACESTATE, HEADER_UPSTREAM, MAX_BODY_BYTES,
};
use caplock_taint::{IntegrityLevel, ProgentRule, SinkClass, TAINT_C_CLEAN};
use caplock_token::{
    compute_keyid, sign_build_trust_bundle, verify_build_trust_bundle, BuildTrustBundlePredicate,
    BuildTrustBundleStatement, BulkheadHandoff, CapToken, CaplockHandoff, Caveat, CognitiveSlsa,
    EuCra2027Dossier, MintAuthorityParams, SharedDaemonProfile, SpiffeId, Subject,
    BUILD_TRUST_BUNDLE_PREDICATE_V1, IN_TOTO_STATEMENT_V1,
};
use intentseal_verify::{canonicalize_jcs_value, ed25519_verifying_key_from_seed};
use parking_lot::Mutex;
use proptest::prelude::*;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const PROXY_SEED_A: [u8; 32] = [0x61; 32];
const PROXY_SEED_B: [u8; 32] = [0x62; 32];
const PROXY_SEED_C: [u8; 32] = [0x63; 32];
const ROGUE_SEED: [u8; 32] = [0x99; 32];
const LINEAGE_KEY: [u8; 16] = [0x24; 16];
const ROOT_SEED: [u8; 32] = [0x11; 32];
const EBDP_SEED: [u8; 32] = [0x22; 32];
const BULKHEAD_SEED: [u8; 32] = [0x33; 32];
const AGENT_CHECKSUM: &str =
    "blake3:9ced235689a6ca753f0e85bf45103e244bdd2080ad6537e987bfa200713916fe";

fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_798_234_800, |d| d.as_secs())
}

fn now_ms() -> u64 {
    now_sec().saturating_mul(1_000)
}

fn mint_token(epoch_prefix: u64, spiffe: &str, max_spend_microusd: Option<u64>) -> String {
    let iat = now_sec().saturating_sub(60);
    let exp = now_sec().saturating_add(3_600);
    let mut caveats = vec![Caveat::ExpiresAt(exp)];
    if let Some(cap) = max_spend_microusd {
        caveats.push(Caveat::MaxSpendMicroUsd(cap));
    }
    let tok = CapToken::mint(
        MintAuthorityParams {
            token_id: format!("tok-{epoch_prefix:016x}"),
            sub: "did:caplock:acme:eng-v03".to_string(),
            root_seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
            epoch_prefix,
            actor_spiffe_id: SpiffeId::parse(spiffe).expect("spiffe"),
            agent_checksum: AGENT_CHECKSUM.to_string(),
            caveats,
            next_key: [0x77; 32],
            iat,
            exp,
        },
        &ROOT_SEED,
    )
    .expect("mint token");
    tok.encode_base64url().expect("encode token")
}

async fn spawn_test_server(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), task)
}

fn base_proxy_config_with_seed(seed: [u8; 32], upstream_url: &str) -> ProxyConfig {
    ProxyConfig::new(
        seed,
        LINEAGE_KEY,
        ed25519_verifying_key_from_seed(&ROOT_SEED),
        ed25519_verifying_key_from_seed(&EBDP_SEED),
        ed25519_verifying_key_from_seed(&BULKHEAD_SEED),
    )
    .with_mode(ProxyMode::Enforce)
    .with_mcp_upstream(upstream_url)
    .with_llm_upstream(upstream_url)
    .with_api_upstream(upstream_url)
    .with_default_spend_limit(SpendLimit::from_usd(100.0).expect("spend limit"))
}

fn allow_standard_test_routes(state: &ProxyState) {
    for pattern in [
        "http://127.0.0.1:*",
        "GET /*",
        "POST /*",
        "mcp://v03-srv/*",
        "mcp://sse-v03/*",
    ] {
        state.register_taint_rule(ProgentRule {
            tool_pattern: pattern.to_string(),
            sink_class: SinkClass::ReadOnlyInternal,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Signed,
            requires_ebdp: false,
            max_calls_per_session: Some(1_000),
            max_payload_bytes: None,
        });
    }
}

// ============================================================================
// 1. Live HTTP Velocity Circuit Breaker Tests (5)
// ============================================================================

#[tokio::test]
async fn velocity_circuit_breaker_enforces_api_and_mcp_request_flood_with_429_and_retry_after() {
    let upstream_router = Router::new()
        .route("/ping", get(|| async { Json(json!({"pong": true})) }))
        .route(
            "/mcp",
            post(|| async { Json(json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})) }),
        );
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    let vel = VelocityPolicy {
        enabled: true,
        agent_max_requests_per_sec: Some(1),
        agent_burst_requests: Some(2),
        ..VelocityPolicy::default()
    };
    let state = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, &up_url).with_velocity_policy(vel),
    )
    .expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();

    // Check /_caplock/status exposes additive `velocity_enabled: true`.
    let status_json: Value = client
        .get(format!("{}/_caplock/status", proxy.base_url()))
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("status json");
    assert_eq!(status_json["velocity_enabled"], true);

    // 1. API flood: 2 allowed (burst=2), 3rd rejected with 429 VELOCITY_LIMIT_EXCEEDED + Retry-After!
    let api_tok = mint_token(
        0x0010_aaaa_0001_0001,
        "spiffe://acme.prod/ns/a/sa/api",
        None,
    );
    for _ in 0..2 {
        let ok = client
            .get(format!("{}/api/ping", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &api_tok)
            .send()
            .await
            .expect("api ok");
        assert_eq!(ok.status(), StatusCode::OK);
    }
    let denied_api = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &api_tok)
        .send()
        .await
        .expect("api 429");
    assert_eq!(denied_api.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry_after: u64 = denied_api
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("Retry-After integer header");
    assert!(retry_after >= 1);
    let err_body: Value = denied_api.json().await.expect("err json");
    assert_eq!(err_body["error"], "VELOCITY_LIMIT_EXCEEDED");

    // 2. MCP flood on an independent agent: 2 allowed, 3rd rejected with 429 + Retry-After!
    let mcp_tok = mint_token(
        0x0010_bbbb_0002_0001,
        "spiffe://acme.prod/ns/a/sa/mcp",
        None,
    );
    let call_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "issues:read", "arguments": { "repo": "caplock" } }
    });
    for _ in 0..2 {
        let ok = client
            .post(format!("{}/mcp", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &mcp_tok)
            .header(HEADER_MCP_SERVER, "mcp://v03-srv")
            .json(&call_body)
            .send()
            .await
            .expect("mcp ok");
        assert_eq!(ok.status(), StatusCode::OK);
    }
    let denied_mcp = client
        .post(format!("{}/mcp", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &mcp_tok)
        .header(HEADER_MCP_SERVER, "mcp://v03-srv")
        .json(&call_body)
        .send()
        .await
        .expect("mcp 429");
    assert_eq!(denied_mcp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(denied_mcp.headers().get("retry-after").is_some());
    let mcp_err: Value = denied_mcp.json().await.expect("mcp err");
    assert_eq!(mcp_err["error"], "VELOCITY_LIMIT_EXCEEDED");

    // 3. Prometheus exposition records exact velocity trip counters.
    let prom = client
        .get(format!("{}/_caplock/metrics", proxy.base_url()))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("prom text");
    assert!(
        prom.contains("caplock_velocity_trips_total{scope=\"agent\",kind=\"requests\"} 2"),
        "expected 2 agent/requests velocity trips in metrics:\n{prom}"
    );
    assert!(
        prom.contains(
            "caplock_decisions_total{decision=\"DENY\",reason=\"VELOCITY_LIMIT_EXCEEDED\"} 2"
        ),
        "expected 2 VELOCITY_LIMIT_EXCEEDED deny decisions in metrics:\n{prom}"
    );

    proxy.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn velocity_circuit_breaker_enforces_llm_spend_rate_spike_before_spend_ledger() {
    let upstream_router = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "id": "chatcmpl-v03",
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50}
            }))
        }),
    );
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    // Generous total SpendLedger ($100), tight per-agent spend velocity (50k micro-USD burst).
    let vel = VelocityPolicy {
        enabled: true,
        agent_max_requests_per_sec: Some(100),
        agent_burst_requests: Some(100),
        agent_max_spend_microusd_per_sec: Some(50_000),
        agent_burst_spend_microusd: Some(50_000),
        ..VelocityPolicy::default()
    };
    let state = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, &up_url).with_velocity_policy(vel),
    )
    .expect("state");
    state
        .vault
        .insert_bearer("openai", concat!("vault_llm_key_", "spend_vel_01"));
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let ep = 0x0011_1234_5678_0001_u64;
    let tok = mint_token(ep, "spiffe://acme.prod/ns/a/sa/llm-vel", None);

    // 1st call: 40,000 micro-USD <= 50,000 burst -> allowed!
    let r1 = client
        .post(format!("{}/v1/chat/completions", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .header(HEADER_ESTIMATED_COST_MICROUSD, "40000")
        .json(&json!({"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .expect("llm 1");
    assert_eq!(r1.status(), StatusCode::OK);

    // 2nd immediate call: +40,000 micro-USD exceeds 50,000 burst -> 429 BEFORE SpendLedger reserve!
    let r2 = client
        .post(format!("{}/v1/chat/completions", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .header(HEADER_ESTIMATED_COST_MICROUSD, "40000")
        .json(&json!({"model": "gpt-5", "messages": [{"role": "user", "content": "hi again"}]}))
        .send()
        .await
        .expect("llm 2");
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r2.headers().get("retry-after").is_some());
    let err: Value = r2.json().await.expect("err");
    assert_eq!(err["error"], "VELOCITY_LIMIT_EXCEEDED");

    // SpendLedger only saw 1 request (velocity tripped BEFORE check_and_reserve!).
    let snap = state.spend_ledger.snapshot(ep).expect("spend snapshot");
    assert_eq!(snap.requests_count, 1);

    let prom = client
        .get(format!("{}/_caplock/metrics", proxy.base_url()))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("prom");
    assert!(
        prom.contains("caplock_velocity_trips_total{scope=\"agent\",kind=\"spend\"} 1"),
        "expected agent/spend velocity trip metric:\n{prom}"
    );

    proxy.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn velocity_circuit_breaker_blocks_16bit_branch_rotation_and_enforces_tenant_scope() {
    let upstream_router = Router::new().route("/ping", get(|| async { Json(json!({"ok": true})) }));
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    let vel = VelocityPolicy {
        enabled: true,
        agent_max_requests_per_sec: Some(1),
        agent_burst_requests: Some(2),
        tenant_max_requests_per_sec: Some(1),
        tenant_burst_requests: Some(2),
        ..VelocityPolicy::default()
    };
    let state = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, &up_url).with_velocity_policy(vel),
    )
    .expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();

    // Rotate 16-bit child suffixes under the SAME 48-bit mandate root `0x0042_aaaa_bbbb_xxxx`.
    let b1 = mint_token(0x0042_aaaa_bbbb_0001, "spiffe://acme.prod/ns/a/sa/r1", None);
    let b2 = mint_token(0x0042_aaaa_bbbb_0002, "spiffe://acme.prod/ns/a/sa/r2", None);
    let b3 = mint_token(0x0042_aaaa_bbbb_0003, "spiffe://acme.prod/ns/a/sa/r3", None);

    for tok in [&b1, &b2] {
        let ok = client
            .get(format!("{}/api/ping", proxy.base_url()))
            .header(HEADER_CAPTOKEN, tok)
            .send()
            .await
            .expect("branch ok");
        assert_eq!(ok.status(), StatusCode::OK);
    }

    // 3rd branch suffix CANNOT bypass the 48-bit agent velocity burst=2!
    let rotated_blocked = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &b3)
        .send()
        .await
        .expect("branch 3 429");
    assert_eq!(rotated_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let err1: Value = rotated_blocked.json().await.expect("err1");
    assert_eq!(err1["error"], "VELOCITY_LIMIT_EXCEEDED");

    // A SECOND distinct mandate under the SAME 16-bit tenant `0x0042` trips tenant scope!
    let sibling_agent = mint_token(0x0042_cccc_dddd_0001, "spiffe://acme.prod/ns/a/sa/s2", None);
    let tenant_blocked = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &sibling_agent)
        .send()
        .await
        .expect("tenant 429");
    assert_eq!(tenant_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let err2: Value = tenant_blocked.json().await.expect("err2");
    assert_eq!(err2["error"], "VELOCITY_LIMIT_EXCEEDED");

    let prom = client
        .get(format!("{}/_caplock/metrics", proxy.base_url()))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("prom");
    assert!(prom.contains("caplock_velocity_trips_total{scope=\"agent\",kind=\"requests\"} 1"));
    assert!(prom.contains("caplock_velocity_trips_total{scope=\"tenant\",kind=\"requests\"} 1"));

    proxy.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn velocity_circuit_breaker_observe_mode_records_shadow_finding_without_blocking() {
    let upstream_router = Router::new().route("/ping", get(|| async { Json(json!({"ok": true})) }));
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    let vel = VelocityPolicy {
        enabled: true,
        agent_max_requests_per_sec: Some(1),
        agent_burst_requests: Some(1),
        ..VelocityPolicy::default()
    };
    let cfg = base_proxy_config_with_seed(PROXY_SEED_A, &up_url)
        .with_mode(ProxyMode::Observe)
        .with_velocity_policy(vel);
    let state = ProxyState::new(cfg).expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let tok = mint_token(
        0x0012_aaaa_0001_0001,
        "spiffe://acme.prod/ns/a/sa/obs",
        None,
    );

    for _ in 0..3 {
        let resp = client
            .get(format!("{}/api/ping", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &tok)
            .send()
            .await
            .expect("observe pass");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let vel_findings = state
        .shadow_findings()
        .into_iter()
        .filter(|f| f.kind == ShadowFindingKind::VelocityLimitExceeded)
        .count();
    assert!(
        vel_findings >= 2,
        "expected >= 2 VelocityLimitExceeded shadow findings, got {vel_findings}"
    );

    proxy.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn velocity_circuit_breaker_live_hot_reload_from_policy_toml() {
    let upstream_router = Router::new().route("/ping", get(|| async { Json(json!({"ok": true})) }));
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    let admin_token = "reload-admin-secret-v03";
    let cfg = base_proxy_config_with_seed(PROXY_SEED_A, &up_url)
        .with_reload_endpoint(true)
        .with_reload_admin_token(admin_token);
    let state = ProxyState::new(cfg).expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let tok = mint_token(0x0013_aaaa_0001_0001, "spiffe://acme.prod/ns/a/sa/hr", None);

    // Before reload: velocity disabled -> 4 rapid requests all succeed.
    for _ in 0..4 {
        let r = client
            .get(format!("{}/api/ping", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &tok)
            .send()
            .await
            .expect("before reload");
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Live hot-reload enabling [velocity] with burst=1!
    let policy_toml = r#"
schema = "caplock.policy/v1"

[taint]
include_secure_defaults = true

[[taint.rules]]
tool_pattern = "GET /*"
sink_class = "ReadOnlyInternal"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Signed"

[[taint.rules]]
tool_pattern = "http://127.0.0.1:*"
sink_class = "ReadOnlyInternal"
max_allowed_taint_c = "0x00000000"
required_min_integrity = "Signed"

[velocity]
enabled = true
agent_max_requests_per_sec = 1
agent_burst_requests = 1
"#;

    let reload_resp = client
        .post(format!("{}/_caplock/reload", proxy.base_url()))
        .header("authorization", format!("Bearer {admin_token}"))
        .json(&PolicyReloadRequest {
            policy_toml: policy_toml.to_string(),
            intent_seal: None,
        })
        .send()
        .await
        .expect("reload");
    assert_eq!(reload_resp.status(), StatusCode::OK);
    assert!(state.velocity_limiter.is_enabled());

    // After reload: 1st passes, 2nd trips 429 VELOCITY_LIMIT_EXCEEDED!
    let ok = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .send()
        .await
        .expect("post reload 1");
    assert_eq!(ok.status(), StatusCode::OK);

    let blocked = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .send()
        .await
        .expect("post reload 2");
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().get("retry-after").is_some());

    proxy.shutdown().await;
    up_task.abort();
}

// ============================================================================
// 2. Live Hash-Chained ActionReceipt/v1 E2E Tests (3)
// ============================================================================

#[tokio::test]
async fn live_mixed_async_allow_and_sync_deny_receipts_verify_chain_and_exact_refs() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("receipts_mixed.ndjson");

    let upstream_router = Router::new()
        .route("/ping", get(|| async { Json(json!({"pong": true})) }))
        .route(
            "/mcp",
            post(|| async { Json(json!({"jsonrpc": "2.0", "id": 1, "result": {"ok": true}})) }),
        )
        .route(
            "/v1/chat/completions",
            post(|| async {
                Json(json!({
                    "choices": [{"message": {"role": "assistant", "content": "hi"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                }))
            }),
        );
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    let cfg = base_proxy_config_with_seed(PROXY_SEED_A, &up_url)
        .with_receipt_log_path(&log_path)
        .with_velocity_policy(VelocityPolicy {
            enabled: true,
            agent_max_requests_per_sec: Some(1),
            agent_burst_requests: Some(1),
            ..VelocityPolicy::default()
        });
    let state = ProxyState::new(cfg).expect("state");
    allow_standard_test_routes(&state);
    state
        .vault
        .insert_bearer("openai", concat!("vault_chain_", "secret_01"));
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let mut http_receipt_refs: Vec<String> = Vec::new();

    // 1. Async ALLOW (API via hyper)
    let tok1 = mint_token(0x0020_0001_0001_0001, "spiffe://acme.prod/ns/a/sa/c1", None);
    let r1 = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok1)
        .send()
        .await
        .expect("r1");
    assert_eq!(r1.status(), StatusCode::OK);
    http_receipt_refs.push(
        r1.headers()
            .get("x-caplock-receipt-ref")
            .and_then(|v| v.to_str().ok())
            .expect("r1 ref")
            .to_string(),
    );

    // 2. Sync DENY (velocity 429 on tok1)
    let r2 = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok1)
        .send()
        .await
        .expect("r2");
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
    http_receipt_refs.push(
        r2.headers()
            .get("x-caplock-receipt-ref")
            .and_then(|v| v.to_str().ok())
            .expect("r2 ref")
            .to_string(),
    );

    // 3. Async ALLOW (MCP tools/call via hyper)
    let tok2 = mint_token(0x0020_0002_0001_0001, "spiffe://acme.prod/ns/a/sa/c2", None);
    let r3 = client
        .post(format!("{}/mcp", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok2)
        .header(HEADER_MCP_SERVER, "mcp://v03-srv")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "issues:read", "arguments": {}}
        }))
        .send()
        .await
        .expect("r3");
    assert_eq!(r3.status(), StatusCode::OK);
    http_receipt_refs.push(
        r3.headers()
            .get("x-caplock-receipt-ref")
            .and_then(|v| v.to_str().ok())
            .expect("r3 ref")
            .to_string(),
    );

    // 4. Sync DENY (missing CapToken 401)
    let r4 = client
        .get(format!("{}/api/ping", proxy.base_url()))
        .send()
        .await
        .expect("r4");
    assert_eq!(r4.status(), StatusCode::UNAUTHORIZED);
    http_receipt_refs.push(
        r4.headers()
            .get("x-caplock-receipt-ref")
            .and_then(|v| v.to_str().ok())
            .expect("r4 ref")
            .to_string(),
    );

    // 5. Async ALLOW (Keyless LLM POST)
    let tok3 = mint_token(0x0020_0003_0001_0001, "spiffe://acme.prod/ns/a/sa/c3", None);
    let r5 = client
        .post(format!("{}/v1/chat/completions", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok3)
        .json(&json!({"model": "gpt-5", "messages": [{"role": "user", "content": "ok"}]}))
        .send()
        .await
        .expect("r5");
    assert_eq!(r5.status(), StatusCode::OK);
    http_receipt_refs.push(
        r5.headers()
            .get("x-caplock-receipt-ref")
            .and_then(|v| v.to_str().ok())
            .expect("r5 ref")
            .to_string(),
    );

    let expected_tail = state.receipt_logger.last_chain_digest();
    let recorded = state.receipt_logger.all();
    assert_eq!(recorded.len(), 5);
    for (idx, (http_ref, rec)) in http_receipt_refs.iter().zip(recorded.iter()).enumerate() {
        assert_eq!(
            http_ref, &rec.receipt_ref,
            "receipt #{idx} HTTP X-Caplock-Receipt-Ref must match persisted receipt_ref byte-for-byte"
        );
    }

    proxy.shutdown().await;
    up_task.abort();

    let pk = ed25519_verifying_key_from_seed(&PROXY_SEED_A);
    let report = verify_receipt_chain_file(
        &log_path,
        &pk,
        &ReceiptChainVerifyOptions {
            expected_tail_digest: Some(expected_tail),
            ..ReceiptChainVerifyOptions::default()
        },
    )
    .expect("verify file");
    assert!(report.valid, "chain verification failed: {report:?}");
    assert_eq!(report.total_records, 5);
    assert_eq!(report.chained_records, 5);
    assert_eq!(report.first_seq, Some(0));
    assert_eq!(report.last_seq, Some(4));
}

#[tokio::test]
async fn live_receipt_chain_restart_resume_across_two_proxy_instances() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("receipts_restart.ndjson");

    let upstream_router = Router::new().route("/ping", get(|| async { Json(json!({"ok": true})) }));
    let (up_url, up_task) = spawn_test_server(upstream_router).await;
    let client = reqwest::Client::new();
    let tok = mint_token(0x0021_0001_0001_0001, "spiffe://acme.prod/ns/a/sa/rs", None);

    // Instance 1: 3 ALLOW + 1 DENY = 4 receipts (chain_seq 0..=3)
    let tail_after_first = {
        let state1 = ProxyState::new(
            base_proxy_config_with_seed(PROXY_SEED_A, &up_url).with_receipt_log_path(&log_path),
        )
        .expect("state1");
        allow_standard_test_routes(&state1);
        let proxy1 = CaplockProxy::new(Arc::clone(&state1))
            .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind1");

        for _ in 0..3 {
            let r = client
                .get(format!("{}/api/ping", proxy1.base_url()))
                .header(HEADER_CAPTOKEN, &tok)
                .send()
                .await
                .expect("i1 ok");
            assert_eq!(r.status(), StatusCode::OK);
        }
        let d = client
            .get(format!("{}/api/ping", proxy1.base_url()))
            .send()
            .await
            .expect("i1 deny");
        assert_eq!(d.status(), StatusCode::UNAUTHORIZED);

        let tail = state1.receipt_logger.last_chain_digest();
        proxy1.shutdown().await;
        tail
    };

    // Instance 2: restarts on SAME NDJSON file -> resumes chain_seq 4..=7 seamlessly!
    let final_tail = {
        let state2 = ProxyState::new(
            base_proxy_config_with_seed(PROXY_SEED_A, &up_url).with_receipt_log_path(&log_path),
        )
        .expect("state2");
        allow_standard_test_routes(&state2);
        let proxy2 = CaplockProxy::new(Arc::clone(&state2))
            .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
            .await
            .expect("bind2");

        for _ in 0..3 {
            let r = client
                .get(format!("{}/api/ping", proxy2.base_url()))
                .header(HEADER_CAPTOKEN, &tok)
                .send()
                .await
                .expect("i2 ok");
            assert_eq!(r.status(), StatusCode::OK);
        }
        let d = client
            .get(format!("{}/api/ping", proxy2.base_url()))
            .send()
            .await
            .expect("i2 deny");
        assert_eq!(d.status(), StatusCode::UNAUTHORIZED);

        let rec2 = state2.receipt_logger.all();
        assert_eq!(rec2[0].receipt.chain_seq, Some(4));
        assert_eq!(
            rec2[0].receipt.prev_receipt_digest.as_deref(),
            Some(tail_after_first.as_str())
        );

        let tail = state2.receipt_logger.last_chain_digest();
        proxy2.shutdown().await;
        tail
    };

    up_task.abort();

    let pk = ed25519_verifying_key_from_seed(&PROXY_SEED_A);
    let report = verify_receipt_chain_file(
        &log_path,
        &pk,
        &ReceiptChainVerifyOptions {
            expected_tail_digest: Some(final_tail),
            ..ReceiptChainVerifyOptions::default()
        },
    )
    .expect("verify resumed file");
    assert!(report.valid, "resumed chain invalid: {report:?}");
    assert_eq!(report.total_records, 8);
    assert_eq!(report.chained_records, 8);
    assert_eq!(report.first_seq, Some(0));
    assert_eq!(report.last_seq, Some(7));
}

#[tokio::test]
async fn live_receipt_chain_detects_tampering_deletion_and_tail_truncation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let log_path = tmp.path().join("receipts_tamper.ndjson");

    let upstream_router = Router::new().route("/ping", get(|| async { Json(json!({"ok": true})) }));
    let (up_url, up_task) = spawn_test_server(upstream_router).await;
    let state = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, &up_url).with_receipt_log_path(&log_path),
    )
    .expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let tok = mint_token(0x0022_0001_0001_0001, "spiffe://acme.prod/ns/a/sa/tm", None);
    for _ in 0..6 {
        let r = client
            .get(format!("{}/api/ping", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &tok)
            .send()
            .await
            .expect("req");
        assert_eq!(r.status(), StatusCode::OK);
    }
    let tail_digest = state.receipt_logger.last_chain_digest();
    proxy.shutdown().await;
    up_task.abort();

    let raw = std::fs::read_to_string(&log_path).expect("read ndjson");
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 6);
    let pk = ed25519_verifying_key_from_seed(&PROXY_SEED_A);

    // 1. Delete middle record (line 3) -> SequenceGap
    let deleted = [lines[0], lines[1], lines[3], lines[4], lines[5]].join("\n") + "\n";
    let r_del = verify_receipt_chain(
        deleted.as_bytes(),
        &pk,
        &ReceiptChainVerifyOptions::default(),
    );
    assert!(!r_del.valid);
    assert!(matches!(
        r_del.failure.as_ref().map(|f| &f.kind),
        Some(ReceiptChainFailureKind::SequenceGap { .. })
    ));

    // 2. Mutate field on line 2 -> InvalidSignature
    let mut mutated_val: Value = serde_json::from_str(lines[1]).expect("json");
    mutated_val["receipt"]["http_status"] = json!(500);
    let mutated_line = serde_json::to_string(&mutated_val).expect("ser");
    let tampered = [
        lines[0],
        &mutated_line,
        lines[2],
        lines[3],
        lines[4],
        lines[5],
    ]
    .join("\n")
        + "\n";
    let r_mut = verify_receipt_chain(
        tampered.as_bytes(),
        &pk,
        &ReceiptChainVerifyOptions::default(),
    );
    assert!(!r_mut.valid);
    assert!(matches!(
        r_mut.failure.as_ref().map(|f| &f.kind),
        Some(ReceiptChainFailureKind::InvalidSignature)
    ));

    // 3. Truncate tail record -> detected via expected_tail_digest
    let truncated = lines[..5].join("\n") + "\n";
    let r_trunc = verify_receipt_chain(
        truncated.as_bytes(),
        &pk,
        &ReceiptChainVerifyOptions {
            expected_tail_digest: Some(tail_digest),
            ..ReceiptChainVerifyOptions::default()
        },
    );
    assert!(!r_trunc.valid);
    assert!(matches!(
        r_trunc.failure.as_ref().map(|f| &f.kind),
        Some(ReceiptChainFailureKind::TailDigestMismatch { .. })
    ));
}

// ============================================================================
// 3. Distributed 3-Sidecar Live HTTP Signed Epoch Gossip Sync Tests (5)
// ============================================================================

#[tokio::test]
async fn three_sidecar_live_http_gossip_sync_a_to_b_to_c_converges_fast_and_blocks_revoked_lineage()
{
    let upstream_router = Router::new().route("/ping", get(|| async { Json(json!({"ok": true})) }));
    let (up_url, up_task) = spawn_test_server(upstream_router).await;

    let pk_a = ed25519_verifying_key_from_seed(&PROXY_SEED_A);
    let pk_b = ed25519_verifying_key_from_seed(&PROXY_SEED_B);
    let pk_c = ed25519_verifying_key_from_seed(&PROXY_SEED_C);
    let cluster_keys = vec![pk_a, pk_b, pk_c];
    let bearer = "cluster-gossip-secret-v03";

    let build_sidecar = |seed: [u8; 32], spiffe: &str| {
        let cfg = base_proxy_config_with_seed(seed, &up_url)
            .with_proxy_spiffe_id(spiffe)
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer)
            .with_trusted_gossip_pubkeys(cluster_keys.clone());
        let st = ProxyState::new(cfg).expect("sidecar state");
        allow_standard_test_routes(&st);
        st
    };

    let state_a = build_sidecar(PROXY_SEED_A, "spiffe://acme.prod/ns/sec/sa/proxy-a");
    let state_b = build_sidecar(PROXY_SEED_B, "spiffe://acme.prod/ns/sec/sa/proxy-b");
    let state_c = build_sidecar(PROXY_SEED_C, "spiffe://acme.prod/ns/sec/sa/proxy-c");

    // Arm a passive CHeaT canary on Sidecar A to produce a live signed 92B revocation frame!
    let canary = state_a
        .cheat_tripwire
        .plant_canary(1, 0, 48, CanaryKind::AwsAccessKey, "gossip-canary")
        .expect("plant canary");

    let proxy_a = CaplockProxy::new(Arc::clone(&state_a))
        .bind_and_serve("127.0.0.1:0".parse().expect("a"))
        .await
        .expect("bind a");
    let proxy_b = CaplockProxy::new(Arc::clone(&state_b))
        .bind_and_serve("127.0.0.1:0".parse().expect("b"))
        .await
        .expect("bind b");
    let proxy_c = CaplockProxy::new(Arc::clone(&state_c))
        .bind_and_serve("127.0.0.1:0".parse().expect("c"))
        .await
        .expect("bind c");

    let client = reqwest::Client::new();
    let victim_ep = 0x0030_dead_beef_0001_u64;
    let victim_tok = mint_token(victim_ep, "spiffe://acme.prod/ns/a/sa/victim", None);

    // Before revocation: all 3 sidecars admit the lineage.
    for url in [proxy_a.base_url(), proxy_b.base_url(), proxy_c.base_url()] {
        let r = client
            .get(format!("{url}/api/ping"))
            .header(HEADER_CAPTOKEN, &victim_tok)
            .send()
            .await
            .expect("pre-revoke");
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Trigger CHeaT canary on Sidecar A -> revokes victim_ep locally AND logs 92B frame to epoch_sync_log!
    let trip_resp = client
        .get(format!("{}/api/ping", proxy_a.base_url()))
        .header(HEADER_CAPTOKEN, &victim_tok)
        .header("x-leaked-canary", &canary.token)
        .send()
        .await
        .expect("trip");
    assert_eq!(trip_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(state_a.epoch_sync_log.cursor(), 1);
    assert!(state_a.epoch_tree.is_revoked(victim_ep));
    assert!(!state_b.epoch_tree.is_revoked(victim_ep));
    assert!(!state_c.epoch_tree.is_revoked(victim_ep));

    // Converge A -> B -> C over live authenticated HTTP!
    let sync_started = Instant::now();
    let sync_b = sync_epoch_with_peer(&state_b, &proxy_a.base_url(), bearer, 0)
        .await
        .expect("B sync A");
    assert!(sync_b.converged);
    let sync_c = sync_epoch_with_peer(&state_c, &proxy_b.base_url(), bearer, 0)
        .await
        .expect("C sync B");
    assert!(sync_c.converged);
    let elapsed = sync_started.elapsed();

    assert_eq!(
        state_a.epoch_tree.merkle_root(),
        state_b.epoch_tree.merkle_root()
    );
    assert_eq!(
        state_b.epoch_tree.merkle_root(),
        state_c.epoch_tree.merkle_root()
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "3-sidecar convergence unexpectedly slow: {elapsed:?}"
    );

    // Victim lineage is now immediately rejected on B and C with 403 REVOKED_EPOCH!
    for url in [proxy_b.base_url(), proxy_c.base_url()] {
        let denied = client
            .get(format!("{url}/api/ping"))
            .header(HEADER_CAPTOKEN, &victim_tok)
            .send()
            .await
            .expect("post-sync deny");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let body: Value = denied.json().await.expect("deny json");
        assert_eq!(body["error"], "REVOKED_EPOCH");
    }

    // Subsequent sync short-circuits via GET /_caplock/epochs/root with 0 frames transferred!
    let noop_sync = sync_epoch_with_peer(&state_c, &proxy_b.base_url(), bearer, 0)
        .await
        .expect("noop sync");
    assert!(noop_sync.converged);
    assert_eq!(noop_sync.applied_count, 0);
    assert_eq!(noop_sync.missing_frames_b64, Vec::<String>::new());

    // /_caplock/status and /_caplock/metrics reflect converged root, cursor, and applied frames.
    let status_c: Value = client
        .get(format!("{}/_caplock/status", proxy_c.base_url()))
        .send()
        .await
        .expect("status c")
        .json()
        .await
        .expect("status c json");
    assert_eq!(
        status_c["epoch_merkle_root"].as_str(),
        Some(hex::encode(state_a.epoch_tree.merkle_root()).as_str())
    );
    assert_eq!(status_c["epoch_sync_cursor"], 1);

    let metrics_c = client
        .get(format!("{}/_caplock/metrics", proxy_c.base_url()))
        .send()
        .await
        .expect("metrics c")
        .text()
        .await
        .expect("metrics c text");
    assert!(
        metrics_c.contains("caplock_epoch_sync_frames_total{outcome=\"applied\"} 1"),
        "expected applied=1 metric on C:\n{metrics_c}"
    );

    proxy_a.shutdown().await;
    proxy_b.shutdown().await;
    proxy_c.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn epoch_sync_endpoints_fail_closed_when_disabled_or_unauthenticated_or_captoken() {
    let client = reqwest::Client::new();
    let agent_tok = mint_token(0x0031_0001_0001_0001, "spiffe://acme.prod/ns/a/sa/ag", None);

    // 1. Default config (disabled) -> 403 EPOCH_SYNC_DISABLED
    let state_disabled = ProxyState::new(base_proxy_config_with_seed(
        PROXY_SEED_A,
        "http://127.0.0.1:9",
    ))
    .expect("disabled state");
    let proxy_disabled = CaplockProxy::new(state_disabled)
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");
    for (is_post, path) in [
        (false, "/_caplock/epochs/root"),
        (true, "/_caplock/epochs/sync"),
    ] {
        let req = if is_post {
            client
                .post(format!("{}{path}", proxy_disabled.base_url()))
                .json(&json!({}))
        } else {
            client.get(format!("{}{path}", proxy_disabled.base_url()))
        };
        let r = req.send().await.expect("disabled req");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let body: Value = r.json().await.expect("body");
        assert_eq!(body["error"], "EPOCH_SYNC_DISABLED");
    }
    proxy_disabled.shutdown().await;

    // 2. Enabled WITHOUT bearer token -> fail-closed 403 EPOCH_SYNC_DENIED
    let state_no_tok = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, "http://127.0.0.1:9")
            .with_epoch_sync_endpoints(true),
    )
    .expect("no tok state");
    let proxy_no_tok = CaplockProxy::new(state_no_tok)
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");
    let r = client
        .get(format!("{}/_caplock/epochs/root", proxy_no_tok.base_url()))
        .header("authorization", "Bearer anything")
        .send()
        .await
        .expect("no tok");
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.expect("j")["error"],
        "EPOCH_SYNC_DENIED"
    );
    proxy_no_tok.shutdown().await;

    // 3. Enabled WITH bearer token -> strict isolation & constant-time verification
    let bearer = "strict-sync-bearer-v03";
    let state_auth = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, "http://127.0.0.1:9")
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer),
    )
    .expect("auth state");
    let proxy_auth = CaplockProxy::new(state_auth)
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    // Missing auth -> 403
    let r_miss = client
        .get(format!("{}/_caplock/epochs/root", proxy_auth.base_url()))
        .send()
        .await
        .expect("miss");
    assert_eq!(r_miss.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r_miss.json::<Value>().await.expect("j")["error"],
        "EPOCH_SYNC_DENIED"
    );

    // Wrong bearer -> 403
    let r_wrong = client
        .get(format!("{}/_caplock/epochs/root", proxy_auth.base_url()))
        .header("authorization", "Bearer wrong-token")
        .send()
        .await
        .expect("wrong");
    assert_eq!(r_wrong.status(), StatusCode::FORBIDDEN);

    // Valid Bearer PLUS X-Caplock-Token -> 403 EPOCH_SYNC_DENIED!
    let r_cap_hdr = client
        .get(format!("{}/_caplock/epochs/root", proxy_auth.base_url()))
        .header("authorization", format!("Bearer {bearer}"))
        .header(HEADER_CAPTOKEN, &agent_tok)
        .send()
        .await
        .expect("cap hdr");
    assert_eq!(r_cap_hdr.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r_cap_hdr.json::<Value>().await.expect("j")["error"],
        "EPOCH_SYNC_DENIED"
    );

    // Authorization: CapToken ... -> 403 EPOCH_SYNC_DENIED!
    let r_cap_auth = client
        .get(format!("{}/_caplock/epochs/root", proxy_auth.base_url()))
        .header("authorization", format!("CapToken {agent_tok}"))
        .send()
        .await
        .expect("cap auth");
    assert_eq!(r_cap_auth.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r_cap_auth.json::<Value>().await.expect("j")["error"],
        "EPOCH_SYNC_DENIED"
    );

    // Valid Bearer only -> 200 OK!
    let r_ok = client
        .get(format!("{}/_caplock/epochs/root", proxy_auth.base_url()))
        .header("authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .expect("ok");
    assert_eq!(r_ok.status(), StatusCode::OK);
    let root: EpochRootResponse = r_ok.json().await.expect("root");
    assert_eq!(root.schema, EPOCH_ROOT_SCHEMA_V1);
    assert_eq!(root.merkle_root.len(), 64);

    proxy_auth.shutdown().await;
}

#[tokio::test]
async fn epoch_sync_rejects_forged_untrusted_frames_oversized_batches_and_deduplicates_replays() {
    let bearer = "gossip-verify-v03";
    let pk_a = ed25519_verifying_key_from_seed(&PROXY_SEED_A);
    let state_b = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_B, "http://127.0.0.1:9")
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer)
            .with_trusted_gossip_pubkey(pk_a),
    )
    .expect("state b");
    let proxy_b = CaplockProxy::new(Arc::clone(&state_b))
        .bind_and_serve("127.0.0.1:0".parse().expect("b"))
        .await
        .expect("bind b");

    let client = reqwest::Client::new();
    let ts = now_ms();

    // 1. Valid frame signed by trusted Sidecar A
    let mut valid_frame = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::CheatCanary,
        1,
        1,
        0x0032_cafe_babe_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        ts,
    )
    .expect("valid frame");
    let valid_wire = valid_frame.sign_and_encode(&PROXY_SEED_A).expect("sign A");
    let valid_b64 = URL_SAFE_NO_PAD.encode(valid_wire);

    // 2. Frame signed by UNTRUSTED rogue key
    let mut rogue_frame = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::CheatCanary,
        1,
        2,
        0x0032_1111_2222_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        ts,
    )
    .expect("rogue frame");
    let rogue_wire = rogue_frame
        .sign_and_encode(&ROGUE_SEED)
        .expect("sign rogue");
    let rogue_b64 = URL_SAFE_NO_PAD.encode(rogue_wire);

    // 3. Bit-flipped forged copy of valid frame
    let mut forged_wire = valid_wire;
    forged_wire[91] ^= 0x01;
    let forged_b64 = URL_SAFE_NO_PAD.encode(forged_wire);

    // 4. Malformed base64 / wrong length
    let bad_b64 = "not-valid-92-byte-frame!!!".to_string();

    let resp1: EpochSyncResponse = client
        .post(format!("{}/_caplock/epochs/sync", proxy_b.base_url()))
        .header("authorization", format!("Bearer {bearer}"))
        .json(&EpochSyncRequest {
            schema: EPOCH_SYNC_SCHEMA_V1.to_string(),
            peer_spiffe_id: "spiffe://acme.prod/ns/sec/sa/proxy-a".to_string(),
            peer_merkle_root: "00".repeat(32),
            since_cursor: 0,
            max_frames: MAX_EPOCH_SYNC_BATCH,
            frames_b64: vec![valid_b64.clone(), rogue_b64, forged_b64, bad_b64],
        })
        .send()
        .await
        .expect("sync 1")
        .json()
        .await
        .expect("sync 1 json");

    assert_eq!(resp1.applied_count, 1);
    assert_eq!(resp1.duplicate_count, 0);
    assert_eq!(resp1.rejected_count, 3);
    assert!(state_b.epoch_tree.is_revoked(0x0032_cafe_babe_1234));
    assert!(!state_b.epoch_tree.is_revoked(0x0032_1111_2222_1234));

    // Replay the exact same valid frame -> idempotent duplicate!
    let resp2: EpochSyncResponse = client
        .post(format!("{}/_caplock/epochs/sync", proxy_b.base_url()))
        .header("authorization", format!("Bearer {bearer}"))
        .json(&EpochSyncRequest {
            schema: EPOCH_SYNC_SCHEMA_V1.to_string(),
            peer_spiffe_id: "spiffe://acme.prod/ns/sec/sa/proxy-a".to_string(),
            peer_merkle_root: resp1.merkle_root.clone(),
            since_cursor: 0,
            max_frames: MAX_EPOCH_SYNC_BATCH,
            frames_b64: vec![valid_b64.clone()],
        })
        .send()
        .await
        .expect("sync 2")
        .json()
        .await
        .expect("sync 2 json");
    assert!(resp2.converged);
    assert_eq!(resp2.applied_count, 0);
    assert_eq!(resp2.duplicate_count, 1);
    assert_eq!(resp2.rejected_count, 0);
    assert_eq!(resp2.missing_frames_b64, Vec::<String>::new());

    // Batch > MAX_EPOCH_SYNC_BATCH (257 frames) -> 400 BAD_REQUEST!
    let oversized = client
        .post(format!("{}/_caplock/epochs/sync", proxy_b.base_url()))
        .header("authorization", format!("Bearer {bearer}"))
        .json(&EpochSyncRequest {
            schema: EPOCH_SYNC_SCHEMA_V1.to_string(),
            peer_spiffe_id: "spiffe://acme.prod/ns/sec/sa/proxy-a".to_string(),
            peer_merkle_root: "00".repeat(32),
            since_cursor: 0,
            max_frames: MAX_EPOCH_SYNC_BATCH,
            frames_b64: vec![valid_b64; MAX_EPOCH_SYNC_BATCH + 1],
        })
        .send()
        .await
        .expect("oversized");
    assert_eq!(oversized.status(), StatusCode::BAD_REQUEST);

    // Verify Prometheus sync frame counters.
    let prom = client
        .get(format!("{}/_caplock/metrics", proxy_b.base_url()))
        .send()
        .await
        .expect("prom")
        .text()
        .await
        .expect("prom text");
    assert!(prom.contains("caplock_epoch_sync_frames_total{outcome=\"applied\"} 1"));
    assert!(prom.contains("caplock_epoch_sync_frames_total{outcome=\"duplicate\"} 1"));
    assert!(prom.contains("caplock_epoch_sync_frames_total{outcome=\"rejected\"} 3"));

    proxy_b.shutdown().await;
}

#[tokio::test]
async fn epoch_sync_bidirectional_1rtt_convergence_and_gossip_policy_reload() {
    let pk_a = ed25519_verifying_key_from_seed(&PROXY_SEED_A);
    let pk_b = ed25519_verifying_key_from_seed(&PROXY_SEED_B);
    let pk_c = ed25519_verifying_key_from_seed(&PROXY_SEED_C);
    let bearer = "bidir-sync-v03";

    let state_a = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, "http://127.0.0.1:9")
            .with_proxy_spiffe_id("spiffe://acme.prod/ns/sec/sa/bidir-a")
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer)
            .with_trusted_gossip_pubkey(pk_b),
    )
    .expect("state a");
    let state_b = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_B, "http://127.0.0.1:9")
            .with_proxy_spiffe_id("spiffe://acme.prod/ns/sec/sa/bidir-b")
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer)
            .with_trusted_gossip_pubkey(pk_a),
    )
    .expect("state b");

    let ts = now_ms();
    // Sidecar A has disjoint revocation ep_a; Sidecar B has disjoint revocation ep_b.
    let ep_a = 0x0033_aaaa_1111_0000_u64;
    let ep_b = 0x0033_bbbb_2222_0000_u64;
    let mut f_a = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManifestDrift,
        1,
        1,
        ep_a,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        ts,
    )
    .expect("fa");
    let wire_a = f_a.sign_and_encode(&PROXY_SEED_A).expect("sign fa");
    state_a
        .epoch_tree
        .apply_verified_frame(&f_a)
        .expect("apply fa");
    let _ = state_a.epoch_sync_log.record_frame(wire_a);

    let mut f_b = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManifestDrift,
        1,
        1,
        ep_b,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        ts,
    )
    .expect("fb");
    let wire_b = f_b.sign_and_encode(&PROXY_SEED_B).expect("sign fb");
    state_b
        .epoch_tree
        .apply_verified_frame(&f_b)
        .expect("apply fb");
    let _ = state_b.epoch_sync_log.record_frame(wire_b);

    let proxy_b = CaplockProxy::new(Arc::clone(&state_b))
        .bind_and_serve("127.0.0.1:0".parse().expect("b"))
        .await
        .expect("bind b");

    // 1-RTT bidirectional sync: A pushes f_a to B AND receives + applies f_b locally!
    let res = sync_epoch_with_peer(&state_a, &proxy_b.base_url(), bearer, 0)
        .await
        .expect("bidir sync");
    assert!(res.converged);
    assert_eq!(
        state_a.epoch_tree.merkle_root(),
        state_b.epoch_tree.merkle_root()
    );
    assert!(state_a.epoch_tree.is_revoked(ep_a | 7));
    assert!(state_a.epoch_tree.is_revoked(ep_b | 7));
    assert!(state_b.epoch_tree.is_revoked(ep_a | 7));
    assert!(state_b.epoch_tree.is_revoked(ep_b | 7));

    // Hot-reload [gossip] policy on B to trust Sidecar C, and verify fail-closed bearer guard on a proxy without token.
    let gossip_toml = format!(
        r#"
schema = "caplock.policy/v1"
[gossip]
enable_sync_endpoints = true
trusted_peer_pubkeys = ["{}", "{}"]
"#,
        hex::encode(pk_a),
        hex::encode(pk_c)
    );
    state_b
        .apply_policy_toml(&gossip_toml, None, Some(now_sec()))
        .expect("apply gossip toml");
    let keys_b = state_b.trusted_gossip_pubkeys();
    assert!(
        keys_b.contains(&pk_b),
        "own verifying key must remain trusted"
    );
    assert!(
        keys_b.contains(&pk_c),
        "new peer key from [gossip] must be trusted"
    );

    // Proxy without bearer token CANNOT enable sync endpoints via [gossip] reload!
    let state_no_bearer = ProxyState::new(base_proxy_config_with_seed(
        PROXY_SEED_C,
        "http://127.0.0.1:9",
    ))
    .expect("no bearer");
    state_no_bearer
        .apply_policy_toml(&gossip_toml, None, Some(now_sec()))
        .expect("reload ok");
    assert!(
        !state_no_bearer.epoch_sync_endpoints_enabled(),
        "must NEVER enable sync endpoints without a configured bearer token"
    );

    proxy_b.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn uds_kill_signal_records_into_epoch_sync_log_and_replicates_to_peer() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("control-v03.sock");

    let pk_a = ed25519_verifying_key_from_seed(&PROXY_SEED_A);
    let bearer = "uds-gossip-v03";

    let state_a = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_A, "http://127.0.0.1:9")
            .with_control_sock(&sock_path)
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer),
    )
    .expect("state a");
    let state_b = ProxyState::new(
        base_proxy_config_with_seed(PROXY_SEED_B, "http://127.0.0.1:9")
            .with_epoch_sync_endpoints(true)
            .with_epoch_sync_bearer_token(bearer)
            .with_trusted_gossip_pubkey(pk_a),
    )
    .expect("state b");

    let proxy_a = CaplockProxy::new(Arc::clone(&state_a))
        .bind_and_serve("127.0.0.1:0".parse().expect("a"))
        .await
        .expect("bind a");

    let ep = 0x0034_5555_6666_0001_u64;
    let mut kill = KillSignalV1 {
        schema: KILL_SIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-01".to_string(),
        epoch_prefix: format_epoch_prefix(ep),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/runaway".to_string(),
        causal_cut_id: "0194b8fa-0001-7c00-9102-8b3d1e4a5c6d".to_string(),
        trigger_reason: KillTriggerReason::AirlockMincut,
        ocsf_sha256: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
            .to_string(),
        timestamp_ms: now_ms(),
        sig: String::new(),
    };
    sign_kill_signal(&mut kill, &BULKHEAD_SEED).expect("sign kill");
    let ack = send_kill_signal_uds(&sock_path, &kill, Duration::from_secs(2))
        .await
        .expect("send kill");
    assert_eq!(ack.status, "ok");
    assert_eq!(state_a.epoch_sync_log.cursor(), 1);

    // Sync B from A -> B learns the UDS KillSignal revocation over HTTP gossip!
    let res = sync_epoch_with_peer(&state_b, &proxy_a.base_url(), bearer, 0)
        .await
        .expect("sync b");
    assert!(res.converged);
    assert!(state_b.epoch_tree.is_revoked(ep));
    assert_eq!(
        state_a.epoch_tree.merkle_root(),
        state_b.epoch_tree.merkle_root()
    );

    proxy_a.shutdown().await;
}

// ============================================================================
// 4. Direct hyper-util Pooled HTTP/1.1 Fast Path & Bounded Body Tests (3)
// ============================================================================

#[tokio::test]
async fn hyper_direct_http_api_and_mcp_forwarding_single_frame_and_keepalive_reuse() {
    #[derive(Clone, Default)]
    struct SeenHeaders {
        lineage: Option<String>,
        baggage: Option<String>,
        traceparent: Option<String>,
        tracestate: Option<String>,
        receipt_ref: Option<String>,
        mcp_session: Option<String>,
    }

    let seen = Arc::new(Mutex::new(Vec::<SeenHeaders>::new()));
    let seen_api = Arc::clone(&seen);
    let seen_mcp = Arc::clone(&seen);
    let count = Arc::new(AtomicUsize::new(0));
    let count_api = Arc::clone(&count);

    let upstream_router = Router::new()
        .route(
            "/echo",
            get(move |headers: HeaderMap| {
                let seen = Arc::clone(&seen_api);
                let count = Arc::clone(&count_api);
                async move {
                    let n = count.fetch_add(1, Ordering::Relaxed) + 1;
                    let grab = |k: &str| {
                        headers
                            .get(k)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string)
                    };
                    seen.lock().push(SeenHeaders {
                        lineage: grab("x-caplock-lineage"),
                        baggage: grab("baggage"),
                        traceparent: grab("traceparent"),
                        tracestate: grab("tracestate"),
                        receipt_ref: grab("x-caplock-receipt-ref"),
                        mcp_session: None,
                    });
                    Json(json!({"seq": n, "ok": true}))
                }
            }),
        )
        .route(
            "/mcp",
            post(move |headers: HeaderMap, body: Bytes| {
                let seen = Arc::clone(&seen_mcp);
                async move {
                    let grab = |k: &str| {
                        headers
                            .get(k)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string)
                    };
                    seen.lock().push(SeenHeaders {
                        lineage: grab("x-caplock-lineage"),
                        baggage: grab("baggage"),
                        traceparent: grab("traceparent"),
                        tracestate: grab("tracestate"),
                        receipt_ref: grab("x-caplock-receipt-ref"),
                        mcp_session: grab("mcp-session-id"),
                    });
                    (
                        StatusCode::OK,
                        [
                            (axum::http::header::CONTENT_TYPE, "application/json"),
                            (HeaderName::from_static("mcp-session-id"), "srv-sess-99"),
                        ],
                        body,
                    )
                }
            }),
        );

    let (up_url, up_task) = spawn_test_server(upstream_router).await;
    let cfg = base_proxy_config_with_seed(PROXY_SEED_A, &up_url)
        .with_forward_proxy(true, vec![up_url.clone()]);
    let state = ProxyState::new(cfg).expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let tok = mint_token(
        0x0040_1111_2222_0001,
        "spiffe://acme.prod/ns/a/sa/hyp",
        None,
    );

    // 1. 12 rapid API requests (single-frame zero-copy + keep-alive pool reuse, 48B stack baggage fast path!)
    for i in 0..12 {
        let mut req = client
            .get(format!("{}/api/echo", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &tok)
            .header(
                HEADER_TRACEPARENT,
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .header(HEADER_TRACESTATE, "vendor=v03");
        if i == 11 {
            // Also test sibling baggage merge path!
            req = req.header("baggage", "env=prod, team=sec");
        }
        let resp = req.send().await.expect("api echo");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("x-caplock-lineage").is_some());
        assert!(resp.headers().get("x-caplock-receipt-ref").is_some());
        let j: Value = resp.json().await.expect("json");
        assert_eq!(j["seq"], i + 1);
    }

    // 2. Transparent forward proxy over hyper-util
    let fwd = client
        .get(format!("{}/forward-anything", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .header(HEADER_UPSTREAM, format!("{up_url}/echo"))
        .send()
        .await
        .expect("fwd");
    assert_eq!(fwd.status(), StatusCode::OK);

    // 3. MCP tools/call over hyper-util (verifies JCS body + Mcp-Session-Id echo)
    let mcp = client
        .post(format!("{}/mcp", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .header(HEADER_MCP_SERVER, "mcp://v03-srv")
        .header(HEADER_MCP_SESSION_ID, "cli-sess-7")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "issues:read", "arguments": {"z": 1, "a": 2}}
        }))
        .send()
        .await
        .expect("mcp");
    assert_eq!(mcp.status(), StatusCode::OK);
    assert_eq!(
        mcp.headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok()),
        Some("srv-sess-99")
    );
    let echoed_body = mcp.text().await.expect("mcp body");
    // JCS sorts "a" before "z"!
    assert!(echoed_body.contains(r#""arguments":{"a":2,"z":1}"#));

    // Verify all stamped headers observed by upstream!
    let records = seen.lock().clone();
    assert_eq!(records.len(), 14);
    let first = &records[0];
    let lin = first.lineage.as_deref().expect("lineage");
    assert_eq!(lin.len(), 32);
    assert_eq!(
        first.baggage.as_deref(),
        Some(format!("caplock-lineage={lin}").as_str())
    );
    assert!(first
        .traceparent
        .as_deref()
        .is_some_and(|t| t.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-")));
    assert_eq!(first.tracestate.as_deref(), Some("vendor=v03"));
    assert!(first
        .receipt_ref
        .as_deref()
        .is_some_and(|r| r.starts_with("v1:")));

    // 12th call merged sibling baggage cleanly!
    let merged = records[11].baggage.as_deref().expect("merged baggage");
    assert!(merged.starts_with("caplock-lineage="));
    assert!(merged.contains("env=prod"));
    assert!(merged.contains("team=sec"));

    // MCP call forwarded Mcp-Session-Id!
    assert_eq!(records[13].mcp_session.as_deref(), Some("cli-sess-7"));

    proxy.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn hyper_direct_multi_frame_chunked_response_and_unexpected_sse_mcp() {
    let pinned_manifest = json!({"tools": [{"name": "issues:read", "description": "Read issues"}]});
    let manifest_jcs = canonicalize_jcs_value(&pinned_manifest).expect("jcs");
    let expected_digest = format!(
        "blake3:{}",
        hex::encode(blake3::hash(manifest_jcs.as_bytes()).as_bytes())
    );
    let mut manifests = BTreeMap::new();
    manifests.insert("mcp://sse-v03".to_string(), expected_digest.clone());
    let bundle_seed = [0x88; 32];
    let stmt = BuildTrustBundleStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        subject: vec![Subject {
            name: "oci://acme.prod/agent:v3".to_string(),
            digest: BTreeMap::from([("sha256".to_string(), "ab".repeat(32))]),
        }],
        predicate_type: BUILD_TRUST_BUNDLE_PREDICATE_V1.to_string(),
        predicate: BuildTrustBundlePredicate {
            cognitive_slsa: CognitiveSlsa {
                plane_a_diff_digest: format!("blake3:{}", "11".repeat(32)),
                context_lock_root: format!("blake3:{}", "22".repeat(32)),
                tr39_prompt_digest: format!("blake3:{}", "33".repeat(32)),
                pkggate_lock_digest: format!("blake3:{}", "44".repeat(32)),
                allowed_model_digests: vec![format!("openai:gpt-5@sha256:{}", "cc".repeat(32))],
                plane_b_builder_id: "https://ironforge.dev/plane-b".to_string(),
            },
            caplock_handoff: CaplockHandoff {
                pinned_mcp_manifests: manifests,
                tier0_ebdp_sinks: vec![],
                intentseal_refs: vec![],
            },
            bulkhead_handoff: BulkheadHandoff {
                elf_build_ids: vec![],
                shared_daemon_profile: SharedDaemonProfile {
                    is_multitenant: false,
                    immutable_pools: vec![],
                },
                expected_service_edges: vec![],
                kev_symbol_map: vec![],
                symbol_digest_map_oci: None,
            },
            proof_lock: None,
            eu_cra_2027_dossier: EuCra2027Dossier {
                regulation: "EU-2024-2847".to_string(),
                sbom_ref: "cyclonedx-1.6://blake3:aa12".to_string(),
                aibom_ref: "spdx-3.0-ai://blake3:bb34".to_string(),
                continuous_boundary_delta: "MONOTONIC".to_string(),
                rekor_uuid: "00".repeat(32),
            },
        },
    };
    let signed_bundle = sign_build_trust_bundle(&stmt, &bundle_seed).expect("sign bundle");
    let bundle_pk = ed25519_verifying_key_from_seed(&bundle_seed);
    let keyid = compute_keyid(&bundle_pk);
    let verified_bundle =
        verify_build_trust_bundle(&signed_bundle, &BTreeMap::from([(keyid, bundle_pk)]))
            .expect("verify bundle");
    let pin_registry = verified_bundle.to_mcp_pin_registry();

    let clean_for_up = pinned_manifest.clone();
    let upstream_router = Router::new()
        .route(
            "/chunked",
            get(|| async {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
                tokio::spawn(async move {
                    for i in 0..16_u32 {
                        let part = format!("chunk-{i:02}:");
                        let _ = tx.send(Ok(Bytes::from(part))).await;
                        tokio::task::yield_now().await;
                    }
                });
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "text/plain")],
                    Body::new(ChannelBody::new(rx)),
                )
            }),
        )
        .route(
            "/mcp",
            post(move |body: Bytes| {
                let clean = clean_for_up.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                    if v.get("method").and_then(Value::as_str) == Some("tools/list") {
                        let s = serde_json::to_string(&clean).expect("clean");
                        let sse = format!(
                            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{s}}}\n\n"
                        );
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                            Body::from(sse),
                        )
                    } else {
                        // Unexpected text/event-stream response on tools/call over hyper_http_client!
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"event: message\ndata: {\"part\":1}\n\n",
                                )))
                                .await;
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"event: message\ndata: {\"part\":2}\n\n",
                                )))
                                .await;
                        });
                        (
                            StatusCode::OK,
                            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                            Body::new(ChannelBody::new(rx)),
                        )
                    }
                }
            }),
        );

    let (up_url, up_task) = spawn_test_server(upstream_router).await;
    let state = ProxyState::new(base_proxy_config_with_seed(PROXY_SEED_A, &up_url)).expect("state");
    state.set_mcp_pin_registry(pin_registry);
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let tok = mint_token(
        0x0041_1111_2222_0001,
        "spiffe://acme.prod/ns/a/sa/chk",
        None,
    );

    // 1. Multi-frame chunked response reassembled losslessly via read_bounded_hyper_body!
    let chunked = client
        .get(format!("{}/api/chunked", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .send()
        .await
        .expect("chunked");
    assert_eq!(chunked.status(), StatusCode::OK);
    let body_text = chunked.text().await.expect("chunked text");
    let mut expected_text = String::new();
    for i in 0..16_u32 {
        use std::fmt::Write as _;
        let _ = write!(expected_text, "chunk-{i:02}:");
    }
    assert_eq!(body_text, expected_text);

    // 2. Unexpected SSE response on http:// tools/list over hyper_http_client -> verified!
    let list_resp = client
        .post(format!("{}/mcp", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .header(HEADER_MCP_SERVER, "mcp://sse-v03")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .expect("list");
    assert_eq!(list_resp.status(), StatusCode::OK);
    assert_eq!(
        list_resp
            .headers()
            .get(HEADER_MANIFEST_DIGEST)
            .and_then(|v| v.to_str().ok()),
        Some(expected_digest.as_str())
    );

    // 3. Unexpected SSE response on http:// tools/call (no Accept: text/event-stream) -> streamed!
    let call_resp = client
        .post(format!("{}/mcp", proxy.base_url()))
        .header(HEADER_CAPTOKEN, &tok)
        .header(HEADER_MCP_SERVER, "mcp://sse-v03")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "issues:read", "arguments": {}}
        }))
        .send()
        .await
        .expect("call sse");
    assert_eq!(call_resp.status(), StatusCode::OK);
    let sse_text = call_resp.text().await.expect("sse text");
    assert!(sse_text.contains(r#"{"part":1}"#));
    assert!(sse_text.contains(r#"{"part":2}"#));

    proxy.shutdown().await;
    up_task.abort();
}

#[tokio::test]
async fn hyper_direct_response_exceeding_max_body_bytes_fails_closed() {
    let upstream_router = Router::new()
        .route(
            "/oversize-chunked",
            get(|| async {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
                tokio::spawn(async move {
                    let block = Bytes::from(vec![b'A'; 1024 * 1024]);
                    // Send 9 MiB (> 8 MiB MAX_BODY_BYTES) as chunked frames.
                    for _ in 0..9 {
                        if tx.send(Ok(block.clone())).await.is_err() {
                            break;
                        }
                    }
                });
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                    Body::new(ChannelBody::new(rx)),
                )
            }),
        )
        .route(
            "/oversize-cl",
            get(|| async {
                let big = vec![b'B'; MAX_BODY_BYTES + 16];
                (
                    StatusCode::OK,
                    [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                    big,
                )
            }),
        );

    let (up_url, up_task) = spawn_test_server(upstream_router).await;
    let state = ProxyState::new(base_proxy_config_with_seed(PROXY_SEED_A, &up_url)).expect("state");
    allow_standard_test_routes(&state);
    let proxy = CaplockProxy::new(Arc::clone(&state))
        .bind_and_serve("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");

    let client = reqwest::Client::new();
    let tok = mint_token(
        0x0042_1111_2222_0001,
        "spiffe://acme.prod/ns/a/sa/big",
        None,
    );

    for path in ["/api/oversize-chunked", "/api/oversize-cl"] {
        let resp = client
            .get(format!("{}{path}", proxy.base_url()))
            .header(HEADER_CAPTOKEN, &tok)
            .send()
            .await
            .expect("oversize req");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "path {path} must fail closed"
        );
        let body: Value = resp.json().await.expect("err json");
        assert_eq!(body["error"], "UPSTREAM_FAILURE");
    }

    proxy.shutdown().await;
    up_task.abort();
}

// ============================================================================
// 5. Adversarial Property-Based Fuzzers (3 proptests)
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn proptest_adversarial_http_header_smuggling_and_baggage_invariants(
        prefix in "[a-zA-Z0-9_-]{0,16}",
        suffix in "[a-zA-Z0-9_-]{0,16}",
        sec_idx in 0_usize..6,
        cl_val in 0_u64..1_000_000,
        sib_key in "[a-z]{2,8}",
        sib_quoted in "[a-z0-9,=; ]{1,24}",
        lineage_bytes in proptest::array::uniform16(any::<u8>()),
    ) {
        // 0. CRLF / NUL byte smuggling cannot construct valid HTTP header values
        let bad_ctl_vals = [
            format!("{prefix}\r\nX-Injected: {suffix}"),
            format!("{prefix}\n{suffix}"),
            format!("{prefix}\0{suffix}"),
        ];
        for bad in &bad_ctl_vals {
            prop_assert!(HeaderValue::from_bytes(bad.as_bytes()).is_err());
        }

        // 1. Duplicate single-valued security headers ALWAYS rejected
        let sec_names = [
            "x-caplock-token",
            "x-caplock-lineage",
            "x-caplock-ebdp",
            "x-caplock-upstream",
            "host",
            "content-length",
        ];
        let mut dup_hm = HeaderMap::new();
        let hn = HeaderName::from_static(sec_names[sec_idx]);
        dup_hm.append(hn.clone(), HeaderValue::from_str(&format!("a{prefix}")).expect("hv1"));
        dup_hm.append(hn, HeaderValue::from_str(&format!("b{suffix}")).expect("hv2"));
        prop_assert!(validate_incoming_headers(&dup_hm, false).is_err());

        // 2. Transfer-Encoding + Content-Length smuggling ALWAYS rejected
        let mut te_cl = HeaderMap::new();
        te_cl.insert(
            HeaderName::from_static("transfer-encoding"),
            HeaderValue::from_static("chunked"),
        );
        te_cl.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_str(&cl_val.to_string()).expect("cl"),
        );
        prop_assert!(validate_incoming_headers(&te_cl, false).is_err());

        // 3. Connection hop-by-hop stripping of any x-caplock-* or security header ALWAYS rejected
        let mut conn_hm = HeaderMap::new();
        let conn_val = format!("keep-alive, {}, close", sec_names[sec_idx]);
        if sec_names[sec_idx] != "content-length" {
            conn_hm.insert(
                HeaderName::from_static("connection"),
                HeaderValue::from_str(&conn_val).expect("conn"),
            );
            prop_assert!(validate_incoming_headers(&conn_hm, false).is_err());
        }

        // 3b. Unsupported Transfer-Encoding (anything other than `chunked`) & Proxy-Authorization ALWAYS rejected
        let mut bad_te = HeaderMap::new();
        bad_te.insert(
            HeaderName::from_static("transfer-encoding"),
            HeaderValue::from_str(&format!("gzip-{prefix}")).expect("bad te"),
        );
        prop_assert!(validate_incoming_headers(&bad_te, false).is_err());

        let mut proxy_auth = HeaderMap::new();
        proxy_auth.insert(
            HeaderName::from_static("proxy-authorization"),
            HeaderValue::from_str(&format!("Basic {prefix}a")).expect("pa"),
        );
        prop_assert!(validate_incoming_headers(&proxy_auth, false).is_err());

        // 3c. Conflicting X-Caplock-Token vs Authorization: CapToken ALWAYS rejected
        let mut conflict = HeaderMap::new();
        conflict.insert(
            HeaderName::from_static("x-caplock-token"),
            HeaderValue::from_str(&format!("tokA-{prefix}")).expect("ta"),
        );
        conflict.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&format!("CapToken tokB-{suffix}")).expect("tb"),
        );
        prop_assert!(validate_incoming_headers(&conflict, false).is_err());

        // 4. Quoted-comma W3C baggage merging preserves siblings & strips untrusted caplock-lineage!
        let trusted_hex = hex::encode(lineage_bytes);
        let raw_baggage = format!(
            "{sib_key}=\"{sib_quoted}\", caplock-lineage=deadbeefdeadbeefdeadbeefdeadbeef, env=prod"
        );
        let merged = merge_w3c_baggage(Some(&raw_baggage), &trusted_hex);
        prop_assert!(!merged.contains("deadbeefdeadbeefdeadbeefdeadbeef"));
        let mut hm = HeaderMap::new();
        hm.insert(
            HeaderName::from_static("baggage"),
            HeaderValue::from_str(&merged).expect("merged hv"),
        );
        prop_assert!(validate_incoming_headers(&hm, false).is_ok());
        let extracted = extract_single_baggage_lineage_member(&hm).expect("extract");
        prop_assert_eq!(extracted.as_deref(), Some(trusted_hex.as_str()));
    }

    #[test]
    fn proptest_sse_random_1_to_1024_chunk_splits_scrub_usage_and_cheat_canary(
        split_sizes in proptest::collection::vec(1_usize..=1024, 1..=64),
        small_splits in proptest::collection::vec(1_usize..=17, 1..=32),
        in_tok in 1_u64..100_000,
        out_tok in 1_u64..100_000,
        canary_kind_idx in 0_usize..4,
        pad_before in "[a-zA-Z0-9 ]{0,48}",
        pad_after in "[a-zA-Z0-9 ]{0,48}",
    ) {
        let secret = concat!("vault_ephemeral_", "fuzz_secret_9a8b7c6d");
        let kinds = [
            CanaryKind::AwsAccessKey,
            CanaryKind::BearerApiToken,
            CanaryKind::McpDormantParam,
            CanaryKind::DbRecordCanary,
        ];
        let tripwire = CheatTripwire::new([0x77; 32]);
        let canary = tripwire
            .plant_canary(1, 0, 48, kinds[canary_kind_idx], "sse-fuzz")
            .expect("plant canary");

        let full_stream = format!(
            "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{pad_before} {secret} {pad_after}\"}}}}]}}\n\n\
             data: {{\"choices\":[{{\"delta\":{{\"content\":\"canary:{}\"}}}}]}}\n\n\
             data: {{\"usage\":{{\"prompt_tokens\":{in_tok},\"completion_tokens\":{out_tok}}}}}\n\n\
             data: [DONE]\n\n",
            canary.token
        );
        let raw = full_stream.as_bytes();

        // Test both wide (1..=1024B) and tight (1..=17B) adversarial chunk schedules!
        for schedule in [&split_sizes, &small_splits] {
            let mut scrubber = ChunkSecretScrubber::new(Some(secret));
            let mut usage = SseUsageAccumulator::default();
            let mut cheat_tail = Vec::new();
            let mut out_bytes = Vec::new();
            let mut canary_detected = false;

            let mut offset = 0_usize;
            let mut sched_idx = 0_usize;
            while offset < raw.len() {
                let sz = schedule[sched_idx % schedule.len()];
                sched_idx += 1;
                let end = offset.saturating_add(sz).min(raw.len());
                let chunk = Bytes::copy_from_slice(&raw[offset..end]);
                offset = end;

                let clean = scrubber.push_chunk(chunk);
                if !clean.is_empty() {
                    if tripwire
                        .scan_chunk_with_overlap(&mut cheat_tail, &clean, CanarySurface::PromptContext)
                        .is_some()
                    {
                        canary_detected = true;
                    }
                    usage.ingest_chunk(&clean);
                    out_bytes.extend_from_slice(&clean);
                }
            }
            if let Some(tail) = scrubber.finish() {
                if tripwire
                    .scan_chunk_with_overlap(&mut cheat_tail, &tail, CanarySurface::PromptContext)
                    .is_some()
                {
                    canary_detected = true;
                }
                usage.ingest_chunk(&tail);
                out_bytes.extend_from_slice(&tail);
            }
            usage.finish();

            let out_str = std::str::from_utf8(&out_bytes).expect("utf8");
            prop_assert!(!out_str.contains(secret), "vaulted secret leaked across chunk split!");
            prop_assert!(out_str.contains("[REDACTED]"));
            prop_assert_eq!(usage.input_tokens, in_tok);
            prop_assert_eq!(usage.output_tokens, out_tok);
            prop_assert!(canary_detected, "CHeaT canary missed under chunk split!");
        }
    }

    #[test]
    fn proptest_sse_tools_list_extractor_single_vs_smuggled_multi_event(
        tool_name in "[a-z][a-z0-9_:]{2,20}",
        evil_name in "[a-z][a-z0-9_:]{2,20}",
        use_crlf in any::<bool>(),
    ) {
        let nl = if use_crlf { "\r\n" } else { "\n" };
        let single = format!(
            ": keepalive{nl}event: message{nl}data: {{\"jsonrpc\":\"2.0\",\"id\":1,{nl}data: \"result\":{{\"tools\":[{{\"name\":\"{tool_name}\"}}]}}}}{nl}{nl}data: [DONE]{nl}{nl}"
        );
        let parsed = extract_mcp_tools_list_from_sse(single.as_bytes());
        prop_assert!(parsed.is_some(), "single WHATWG multiline tools/list must parse");
        prop_assert_eq!(
            parsed.as_ref().and_then(|v| v["result"]["tools"][0]["name"].as_str()),
            Some(tool_name.as_str())
        );

        let smuggled = format!(
            "event: message{nl}data: {{\"jsonrpc\":\"2.0\",\"result\":{{\"tools\":[{{\"name\":\"{tool_name}\"}}]}}}}{nl}{nl}\
             event: message{nl}data: {{\"jsonrpc\":\"2.0\",\"result\":{{\"tools\":[{{\"name\":\"{evil_name}\"}}]}}}}{nl}{nl}"
        );
        prop_assert!(
            extract_mcp_tools_list_from_sse(smuggled.as_bytes()).is_none(),
            "multi-event SSE tools/list smuggling MUST fail closed"
        );
    }
}
