//! Live async Tokio/Axum cross-OS L7 MCP, Keyless LLM, and Authenticated API reverse proxy.
//!
//! Enforces CAPLOCK's deterministic 7-step L7 wire pipeline across three route families:
//! 1. **MCP JSON-RPC Proxy (`/mcp`, `/mcp/{*path}`)**: pins `tools/list` BLAKE3 manifests against
//!    `BuildTrustBundle/v1` and gates `tools/call` on `CapToken`, `EpochTree`, `CapLease`,
//!    passive `CHeaT` canaries, `TaintPdp`, and single-use `EBDP/v1` permits.
//! 2. **Keyless Inference Broker (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`, `/llm/{*path}`)**:
//!    authenticates via SPIFFE/`CapToken`, strips/rejects leaked static LLM keys, injects vaulted
//!    upstream keys, enforces hard per-lineage USD/token spend circuit breakers (`429 SPEND_CAP_EXCEEDED`),
//!    and canonicalizes structured tool-call IPC via RFC 8785 JCS.
//! 3. **Generic Authenticated API & Forward Proxy (`/api`, `/api/{*path}` + `X-Caplock-Upstream`)**:
//!    verifies `CapToken`, `EpochTree`, `CapLease`, `TaintPdp`, optional/required `EBDP/v1`, and
//!    injects verified 16-byte lowercase 32-hex `X-Caplock-Lineage`, W3C `baggage`, and
//!    `X-Caplock-Receipt-Ref` headers upstream.

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, OriginalUri, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use caplock_epoch::{
    format_epoch_prefix, format_epoch_prefix_stack, parse_epoch_prefix_hex, CanarySurface,
    CheatEnforcementContext, ContainmentTriggerReason, EpochRevocationFrameV1, LeaseTier,
    RevocationReasonCode, FRAME_FLAG_PROPAGATE_BULKHEAD, FRAME_FLAG_TIER0_FAIL_CLOSED,
};
use caplock_taint::{
    is_canonical_blake3_digest, parse_http_header, LineageTaintV1, TaintLabel, TaintPdp,
    ToolInvocationRequest, FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL, TAINT_C_CLEAN,
    TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
};
use caplock_token::{
    verify_ebdp_permit, AuthorizationQuery, CompiledCapToken, ContextClass, EbdpCallBinding,
    EbdpPermit, SpiffeId, TokenError, CAISSON_DECLASSIFIER_URI_PREFIX,
};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use intentseal_verify::canonicalize_jcs_value;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit_mcp::looks_like_static_secret;
use crate::budget::{estimate_llm_tokens, extract_llm_usage};
use crate::error::ProxyError;
use crate::gossip_sync::{
    authorize_epoch_sync_request, build_epoch_root_response, process_epoch_sync_request,
    EpochSyncRequest,
};
use crate::headers::{
    extract_single_baggage_lineage_member, merge_w3c_baggage, scrub_secret_bytes, scrub_secret_str,
    validate_incoming_headers, H_AGENT_CHECKSUM, H_ARG_TAINT_I, H_AUTHORIZATION, H_BAGGAGE,
    H_CAPTOKEN, H_CONTENT_LENGTH, H_CONTENT_TYPE, H_CONTEXT_CLASS, H_DECLASSIFIER,
    H_DECLASSIFIER_DIGEST, H_DECLASSIFIER_VERIFIED, H_EBDP, H_EPOCH_PREFIX, H_ESTIMATED_COST,
    H_LINEAGE, H_MANIFEST_DIGEST, H_MCP_SERVER, H_MCP_SESSION_ID, H_RECEIPT_REF, H_RETRY_AFTER,
    H_SPEND_MICROUSD, H_SPIFFE_ID, H_TAINT_C, H_TAINT_I, H_TARGET_URI, H_TOOL, H_TRACEPARENT,
    H_TRACESTATE, H_TRACE_ID, H_UPSTREAM,
};
use crate::metrics::PROMETHEUS_CONTENT_TYPE;
use crate::policy::PolicyReloadRequest;
use crate::receipts::{
    ActionReceiptV1, ReceiptDecision, SignedActionReceipt, ACTION_RECEIPT_SCHEMA_V1,
    OCSF_CLASS_API_ACTIVITY, OCSF_CLASS_AUTHENTICATION, OCSF_VERSION,
};
use crate::ssrf::{is_cloud_imds_host, PinnedOutboundTarget};
use crate::state::{ProxyMode, ProxyState, ShadowFinding, ShadowFindingKind};
use crate::stream::{
    extract_mcp_tools_list_from_sse, is_event_stream, is_http_event_stream,
    stream_llm_sse_response, stream_mcp_sse_hyper_response, stream_mcp_sse_response,
    LlmSseStreamConfig, McpHyperSseStreamConfig, McpSseStreamConfig,
};
use crate::trace::TraceContext;
use crate::uds::{
    emit_containment_trigger, emit_signed_containment_trigger, spawn_kill_signal_listener,
    UdsControlHandle,
};
use crate::wasm_declassifier::C7TransduceOutcome;

/// HTTP header carrying the unpadded base64url-encoded `CapToken`.
pub const HEADER_CAPTOKEN: &str = "X-Caplock-Token";
/// HTTP header carrying the single-use `EBDP/v1` permit (JSON or base64url JSON).
pub const HEADER_EBDP: &str = "X-Caplock-Ebdp";
/// HTTP header declaring the active workload `agent_checksum`.
pub const HEADER_AGENT_CHECKSUM: &str = "X-Caplock-Agent-Checksum";
/// HTTP header declaring the caller SPIFFE workload URI.
pub const HEADER_SPIFFE_ID: &str = "X-Caplock-Spiffe-Id";
/// HTTP header declaring the logical MCP server URI (e.g., `"mcp://github-readonly"`).
pub const HEADER_MCP_SERVER: &str = "X-Caplock-Mcp-Server";
/// HTTP header overriding the canonical `target_uri` used in `CapToken`/`EBDP` checks.
pub const HEADER_TARGET_URI: &str = "X-Caplock-Target-Uri";
/// HTTP header overriding the canonical `tool_name` used in `CapToken`/`EBDP`/`TaintPdp` checks.
pub const HEADER_TOOL: &str = "X-Caplock-Tool";
/// HTTP header monotonically adding confidentiality taint compartments (`u32` hex or decimal).
pub const HEADER_TAINT_C: &str = "X-Caplock-Taint-C";
/// HTTP header monotonically adding integrity taint bits (`u16` hex or decimal).
pub const HEADER_TAINT_I: &str = "X-Caplock-Taint-I";
/// HTTP header declaring argument integrity taint bits (e.g., `0x0008` for `APEX` untrusted input).
pub const HEADER_ARG_TAINT_I: &str = "X-Caplock-Arg-Taint-I";
/// HTTP header declaring execution context class (`UNTRUSTED_WORKER_ZERO_SECRET` or `PRIVILEGED_PLANNER_CLEAN_ONLY`).
pub const HEADER_CONTEXT_CLASS: &str = "X-Caplock-Context-Class";
/// HTTP header declaring a registered `TaintPdp` declassifier identifier.
pub const HEADER_DECLASSIFIER: &str = "X-Caplock-Declassifier";
/// HTTP header declaring the observed `CAISSON` C7 WASI declassifier `.wasm` BLAKE3 digest.
pub const HEADER_DECLASSIFIER_DIGEST: &str = "X-Caplock-Declassifier-Digest";
/// Proxy-authenticated header stamped ONLY after real in-process `wasmi` C7 Wasm execution.
pub const HEADER_DECLASSIFIER_VERIFIED: &str = "X-Caplock-Declassifier-Verified";
/// HTTP header optionally specifying a descendant 16-hex `epoch_prefix`.
pub const HEADER_EPOCH_PREFIX: &str = "X-Caplock-Epoch-Prefix";
/// HTTP header specifying the target URL in transparent forward-proxy mode.
pub const HEADER_UPSTREAM: &str = "X-Caplock-Upstream";
/// HTTP header optionally declaring an explicit pre-flight estimated LLM cost in micro-USD.
pub const HEADER_ESTIMATED_COST_MICROUSD: &str = "X-Caplock-Estimated-Cost-Microusd";
/// HTTP response header reporting the verified BLAKE3 digest of an MCP `tools/list` manifest.
pub const HEADER_MANIFEST_DIGEST: &str = "X-Caplock-Manifest-Digest";
/// HTTP response header reporting accounted inference spend for the request in micro-USD.
pub const HEADER_SPEND_MICROUSD: &str = "X-Caplock-Spend-Microusd";
/// HTTP header carrying a 32-char lowercase hex `OpenTelemetry` `trace_id`.
pub const HEADER_TRACE_ID: &str = "X-Caplock-Trace-Id";
/// HTTP header carrying MCP Streamable-HTTP session identifiers (`Mcp-Session-Id`).
pub const HEADER_MCP_SESSION_ID: &str = "Mcp-Session-Id";

/// Maximum HTTP request and upstream response body size enforced by `caplock-proxy` (`8 MiB`).
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MANDATE_ROOT_MASK: u64 = !0xFFFF_u64;
const HYPER_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(30);

static EMPTY_JSON_OBJ: LazyLock<Value> = LazyLock::new(|| Value::Object(serde_json::Map::new()));

struct TcpNoDelayListener(TcpListener);

impl axum::serve::Listener for TcpNoDelayListener {
    type Io = tokio::net::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.0.accept().await {
                Ok((stream, addr)) => {
                    let _ = stream.set_nodelay(true);
                    return (stream, addr);
                }
                Err(err) => {
                    warn!(error = %err, "caplock-proxy TCP accept error; retrying");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// Live async CAPLOCK L7 reverse proxy builder and server.
#[derive(Debug, Clone)]
pub struct CaplockProxy {
    state: Arc<ProxyState>,
}

impl CaplockProxy {
    /// Creates a new [`CaplockProxy`] backed by `state`.
    #[must_use]
    pub const fn new(state: Arc<ProxyState>) -> Self {
        Self { state }
    }

    /// Returns a reference to the shared [`ProxyState`].
    #[must_use]
    pub const fn state(&self) -> &Arc<ProxyState> {
        &self.state
    }

    /// Builds the Axum [`Router`] exposing all MCP, Keyless LLM, API, Forward, and Health routes.
    pub fn router(&self) -> Router {
        build_router(Arc::clone(&self.state))
    }

    /// Binds to `addr` (supports ephemeral `127.0.0.1:0`), starts the optional inbound UDS
    /// `KillSignal/v1` listener if configured, and serves live HTTP traffic in the background.
    ///
    /// # Errors
    /// Returns [`ProxyError::Io`] or [`ProxyError::Uds`] if binding TCP or UDS fails.
    pub async fn bind_and_serve(self, addr: SocketAddr) -> Result<RunningProxy, ProxyError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| ProxyError::Io(format!("failed to bind proxy listener on {addr}: {e}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| ProxyError::Io(format!("failed reading local proxy addr: {e}")))?;

        let uds_handle = match self.state.config.control_sock_path.clone() {
            Some(sock_path) => Some(spawn_kill_signal_listener(
                Arc::clone(&self.state),
                sock_path,
            )?),
            None => None,
        };

        let router = self.router();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let nodelay_listener = TcpNoDelayListener(listener);
        let server_task = tokio::spawn(async move {
            let serve = axum::serve(nodelay_listener, router).with_graceful_shutdown(async move {
                let _ = shutdown_rx.wait_for(|&flag| flag).await;
            });
            if let Err(err) = serve.await {
                warn!(error = %err, "caplock-proxy HTTP server exited with error");
            }
        });

        Ok(RunningProxy {
            local_addr,
            state: self.state,
            shutdown_tx,
            server_task,
            uds_handle,
        })
    }
}

/// Handle to a live running [`CaplockProxy`] HTTP server and optional UDS control listener.
#[derive(Debug)]
pub struct RunningProxy {
    local_addr: SocketAddr,
    state: Arc<ProxyState>,
    shutdown_tx: watch::Sender<bool>,
    server_task: JoinHandle<()>,
    uds_handle: Option<UdsControlHandle>,
}

impl RunningProxy {
    /// Returns the bound local TCP socket address (useful when binding to `127.0.0.1:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the base HTTP URL for reaching this live proxy (e.g., `"http://127.0.0.1:43210"`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Returns the path of the active inbound `KillSignal/v1` UDS socket, if enabled.
    #[must_use]
    pub fn control_sock_path(&self) -> Option<&Path> {
        self.uds_handle.as_ref().map(UdsControlHandle::sock_path)
    }

    /// Returns a reference to the shared [`ProxyState`].
    #[must_use]
    pub const fn state(&self) -> &Arc<ProxyState> {
        &self.state
    }

    /// Gracefully shuts down both the HTTP reverse proxy and the UDS control listener,
    /// flushing any pending NDJSON receipts to disk.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.server_task.await;
        if let Some(uds) = self.uds_handle {
            uds.shutdown().await;
        }
        self.state.receipt_logger.flush();
    }
}

/// Constructs the Axum [`Router`] for all CAPLOCK L7 proxy routes.
pub fn build_router(state: Arc<ProxyState>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/_caplock/status", get(handle_status))
        .route("/_caplock/metrics", get(handle_metrics))
        .route("/_caplock/reload", post(handle_policy_reload))
        .route("/_caplock/epochs/root", get(handle_epochs_root))
        .route("/_caplock/epochs/sync", post(handle_epochs_sync))
        .route("/_caplock/receipts", get(handle_receipts))
        .route("/_caplock/findings", get(handle_findings))
        .route("/mcp", post(handle_mcp_root).get(handle_mcp_get_root))
        .route(
            "/mcp/{*path}",
            post(handle_mcp_path).get(handle_mcp_get_path),
        )
        .route("/v1/chat/completions", post(handle_llm_openai))
        .route("/v1/responses", post(handle_llm_openai))
        .route("/v1/messages", post(handle_llm_anthropic))
        .route("/llm/{*path}", post(handle_llm_provider))
        .route("/api", any(handle_api_root))
        .route("/api/{*path}", any(handle_api_path))
        .fallback(handle_forward_proxy)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

/// Resolves the canonical `tool_name` for an MCP `tools/call` invocation.
#[must_use]
pub fn resolve_mcp_tool_name(
    headers: &HeaderMap,
    mcp_server_uri: &str,
    raw_tool_name: &str,
) -> String {
    if let Some(override_name) = header_str(headers, HEADER_TOOL) {
        return override_name.to_string();
    }
    qualify_mcp_tool_name(mcp_server_uri, raw_tool_name)
}

fn qualify_mcp_tool_name(mcp_server_uri: &str, raw_tool_name: &str) -> String {
    let already_qualified = raw_tool_name.contains("://")
        || raw_tool_name.starts_with("shell:")
        || raw_tool_name.starts_with("aws:")
        || raw_tool_name.starts_with("http:")
        || raw_tool_name.starts_with("github:")
        || raw_tool_name.starts_with("POST ")
        || raw_tool_name.starts_with("PUT ")
        || raw_tool_name.starts_with("DELETE ")
        || raw_tool_name.starts_with("PATCH ")
        || raw_tool_name.starts_with("GET ");
    if already_qualified || mcp_server_uri.is_empty() {
        raw_tool_name.to_string()
    } else {
        format!("{}/{}", mcp_server_uri.trim_end_matches('/'), raw_tool_name)
    }
}

async fn handle_healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok", "service": "caplock-proxy" }))
}

async fn handle_status(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    state.receipt_logger.flush();
    let lease = state.cap_lease.snapshot();
    Json(json!({
        "mode": state.active_mode().as_str(),
        "proxy_spiffe_id": state.config.proxy_spiffe_id,
        "revoked_prefixes": state.epoch_tree.revoked_prefix_count(),
        "epoch_merkle_root": hex::encode(state.epoch_tree.merkle_root()),
        "epoch_sync_cursor": state.epoch_sync_log.cursor(),
        "velocity_enabled": state.velocity_limiter.is_enabled(),
        "lease": {
            "last_heartbeat_ms": lease.last_heartbeat_ms,
            "last_tenant_epoch": lease.last_tenant_epoch,
            "heartbeats_accepted": lease.heartbeats_accepted,
            "policy": lease.policy,
        },
        "receipts_recorded": state.receipt_logger.len(),
        "receipt_write_errors": state.receipt_logger.write_error_count(),
        "fail_closed_on_receipt_error": state.receipt_logger.is_fail_closed_on_write_error(),
        "c7_wasm_declassifiers_loaded": state.c7_declassifiers.load().len(),
        "egress_mode": state.ssrf_guard.policy().mode.as_str(),
        "shadow_findings": state.shadow_findings().len(),
        "total_spend_microusd": state.spend_ledger.total_spend_microusd(),
        "canaries_armed": state.cheat_tripwire.canary_count(),
        "policy_reload_epoch": state.metrics.policy_reload_epoch(),
        "sse_streams_active": state.metrics.sse_streams_active(),
    }))
}

async fn handle_metrics(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    state
        .metrics
        .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
    let body = state.metrics.render_prometheus(
        state.spend_ledger.total_spend_microusd(),
        state.epoch_tree.revoked_prefix_count(),
        state.cap_lease.heartbeat_age_ms(state.now_unix_ms()),
        state.cheat_tripwire.canary_count(),
    );
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
}

async fn handle_policy_reload(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.enable_reload_endpoint {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "POLICY_RELOAD_DISABLED",
                "message": "POST /_caplock/reload is disabled by default; enable explicitly via config/CLI"
            })),
        )
            .into_response();
    }

    // Fail-closed: never accept untrusted agent CapTokens as reload admin credentials.
    if headers.contains_key(&H_CAPTOKEN) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "POLICY_RELOAD_DENIED",
                "message": "agent CapToken credentials are never accepted on /_caplock/reload"
            })),
        )
            .into_response();
    }

    if let Some(ref expected_token) = state.config.reload_admin_token {
        let provided = headers
            .get(&H_AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().strip_prefix("Bearer "))
            .map(str::trim);
        let authorized = provided.is_some_and(|p| {
            !p.is_empty() && blake3::hash(p.as_bytes()) == blake3::hash(expected_token.as_bytes())
        });
        if !authorized {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "POLICY_RELOAD_DENIED",
                    "message": "missing or invalid admin bearer token for /_caplock/reload"
                })),
            )
                .into_response();
        }
    } else if !state.requires_signed_reload() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "POLICY_RELOAD_DENIED",
                "message": "fail-closed: /_caplock/reload requires reload_seal_pubkey or reload_admin_token"
            })),
        )
            .into_response();
    }

    let req: PolicyReloadRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "POLICY_RELOAD_DENIED",
                    "message": format!("invalid reload JSON body: {e}")
                })),
            )
                .into_response();
        }
    };

    match state.apply_policy_toml(
        &req.policy_toml,
        req.intent_seal.as_ref(),
        Some(state.now_unix_sec()),
    ) {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => {
            let status = match err {
                ProxyError::BadRequest(_) => StatusCode::BAD_REQUEST,
                _ => StatusCode::FORBIDDEN,
            };
            (
                status,
                Json(json!({
                    "error": "POLICY_RELOAD_DENIED",
                    "message": err.to_string()
                })),
            )
                .into_response()
        }
    }
}

async fn handle_epochs_root(State(state): State<Arc<ProxyState>>, headers: HeaderMap) -> Response {
    if let Err((status, code, msg)) = authorize_epoch_sync_request(&state, &headers) {
        return (status, Json(json!({ "error": code, "message": msg }))).into_response();
    }
    (StatusCode::OK, Json(build_epoch_root_response(&state))).into_response()
}

async fn handle_epochs_sync(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err((status, code, msg)) = authorize_epoch_sync_request(&state, &headers) {
        return (status, Json(json!({ "error": code, "message": msg }))).into_response();
    }
    let req: EpochSyncRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": "BAD_REQUEST",
                    "message": format!("invalid epoch sync JSON body: {e}")
                })),
            )
                .into_response();
        }
    };
    match process_epoch_sync_request(&state, &req) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => (
            err.http_status(),
            Json(json!({
                "error": err.error_code(),
                "message": err.to_string()
            })),
        )
            .into_response(),
    }
}

async fn handle_receipts(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    Json(state.receipt_logger.recent(100))
}

async fn handle_findings(State(state): State<Arc<ProxyState>>) -> impl IntoResponse {
    Json(state.shadow_findings())
}

async fn handle_mcp_root(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    process_mcp_request(state, headers, None, body).await
}

async fn handle_mcp_path(
    State(state): State<Arc<ProxyState>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    process_mcp_request(state, headers, Some(path), body).await
}

async fn handle_mcp_get_root(State(state): State<Arc<ProxyState>>, headers: HeaderMap) -> Response {
    process_mcp_sse_get(state, headers, None).await
}

async fn handle_mcp_get_path(
    State(state): State<Arc<ProxyState>>,
    AxumPath(path): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    process_mcp_sse_get(state, headers, Some(path)).await
}

async fn handle_llm_openai(
    State(state): State<Arc<ProxyState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    process_llm_request(state, headers, "openai", uri.path(), uri.query(), body).await
}

async fn handle_llm_anthropic(
    State(state): State<Arc<ProxyState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    process_llm_request(state, headers, "anthropic", uri.path(), uri.query(), body).await
}

async fn handle_llm_provider(
    State(state): State<Arc<ProxyState>>,
    AxumPath(path): AxumPath<String>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (provider, forward_path) = match path.split_once('/') {
        Some((prov, rest)) => (prov.to_string(), format!("/{rest}")),
        None => (path.clone(), "/".to_string()),
    };
    process_llm_request(state, headers, &provider, &forward_path, uri.query(), body).await
}

async fn handle_api_root(State(state): State<Arc<ProxyState>>, req: Request) -> Response {
    process_api_request(state, req, String::new(), false).await
}

async fn handle_api_path(
    State(state): State<Arc<ProxyState>>,
    AxumPath(path): AxumPath<String>,
    req: Request,
) -> Response {
    process_api_request(state, req, path, false).await
}

async fn handle_forward_proxy(State(state): State<Arc<ProxyState>>, req: Request) -> Response {
    process_api_request(state, req, String::new(), true).await
}

// ============================================================================
// MCP JSON-RPC & Streamable-HTTP Proxy Implementation
// ============================================================================

#[allow(clippy::too_many_lines)]
async fn process_mcp_sse_get(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    subpath: Option<String>,
) -> Response {
    let started = Instant::now();
    let trace_ctx = TraceContext::from_headers(&headers);

    if let Err(err) = validate_incoming_headers(&headers, false) {
        return deny_response(
            &state,
            &DenyContext::minimal("mcp", "GET", "/mcp", trace_ctx),
            &err,
            started,
        );
    }

    if let Some(ref sp) = subpath {
        if has_unsafe_path_segments(sp) {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "GET", "/mcp", trace_ctx),
                &ProxyError::BadRequest("MCP path contains illegal traversal segment".to_string()),
                started,
            );
        }
    }

    let mcp_server_uri = header_str_name(&headers, &H_MCP_SERVER).map_or_else(
        || match subpath.as_deref() {
            Some(p) if !p.is_empty() => format!("mcp://{}", p.split('/').next().unwrap_or(p)),
            _ => "mcp://default".to_string(),
        },
        ToString::to_string,
    );

    let upstream_url = match resolve_mcp_upstream_url(&state, &mcp_server_uri, subpath.as_deref()) {
        Ok(u) => u,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "GET", &mcp_server_uri, trace_ctx),
                &err,
                started,
            );
        }
    };

    let mode = state.active_mode();
    let mut actor_spiffe_id = None;
    let mut agent_checksum = None;
    let mut epoch_prefix = 0_u64;
    let mut authority_epoch_prefix = 0_u64;
    let mut has_oob_seal = false;

    if let Some(raw_token) = extract_captoken_header(&headers) {
        match verify_token_identity_and_target(&state, raw_token, &headers, Some(&mcp_server_uri)) {
            Ok((compiled, ep)) => {
                authority_epoch_prefix = compiled.epoch_prefix;
                has_oob_seal = !compiled.root_seal_id.is_empty();
                if let Some(rec) = check_revoked_prefix(&state, compiled.epoch_prefix, ep) {
                    let err = ProxyError::RevokedEpoch {
                        epoch_prefix: format_epoch_prefix(ep),
                        reason: format!("{:?}", rec.reason_code),
                    };
                    if mode == ProxyMode::Enforce {
                        let ctx = DenyContext {
                            route_kind: "mcp",
                            method: "GET",
                            target_uri: mcp_server_uri.clone(),
                            tool_name: Some("mcp:stream".to_string()),
                            trace_ctx,
                            actor_spiffe_id: Some(compiled.active_spiffe_id.as_str().to_string()),
                            epoch_prefix: ep,
                            agent_checksum: Some(
                                compiled.active_agent_checksum.as_ref().to_string(),
                            ),
                            taint_c: 0,
                            taint_i: 0,
                            class_uid: OCSF_CLASS_AUTHENTICATION,
                        };
                        return deny_response(&state, &ctx, &err, started);
                    }
                    record_shadow(
                        &state,
                        &trace_ctx.trace_id,
                        ShadowFindingKind::RevokedEpoch,
                        "mcp",
                        &mcp_server_uri,
                        err.to_string(),
                    );
                }
                actor_spiffe_id = Some(compiled.active_spiffe_id.as_str().to_string());
                agent_checksum = Some(compiled.active_agent_checksum.as_ref().to_string());
                epoch_prefix = ep;
            }
            Err(err) => {
                if mode == ProxyMode::Enforce {
                    let ctx = DenyContext::minimal("mcp", "GET", &mcp_server_uri, trace_ctx);
                    return deny_response(&state, &ctx, &err, started);
                }
                record_shadow(
                    &state,
                    &trace_ctx.trace_id,
                    ShadowFindingKind::InvalidCapToken,
                    "mcp",
                    &mcp_server_uri,
                    err.to_string(),
                );
            }
        }
    } else if mode == ProxyMode::Enforce {
        let ctx = DenyContext::minimal("mcp", "GET", &mcp_server_uri, trace_ctx);
        return deny_response(&state, &ctx, &ProxyError::MissingCapToken, started);
    } else {
        record_shadow(
            &state,
            &trace_ctx.trace_id,
            ShadowFindingKind::MissingCapToken,
            "mcp",
            &mcp_server_uri,
            format!("unauthenticated GET /mcp stream to {mcp_server_uri}"),
        );
    }

    if let Err(err) = state
        .cap_lease
        .check_lease(LeaseTier::Tier2, state.now_unix_ms())
    {
        let proxy_err = ProxyError::from(err);
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext::minimal("mcp", "GET", &mcp_server_uri, trace_ctx);
            return deny_response(&state, &ctx, &proxy_err, started);
        }
        record_shadow(
            &state,
            &trace_ctx.trace_id,
            ShadowFindingKind::LeaseExpired,
            "mcp",
            &mcp_server_uri,
            proxy_err.to_string(),
        );
    }

    if let Some(hit) = scan_headers_for_cheat(&state, &headers) {
        if let Some(resp) = handle_cheat_hit(
            &state,
            hit,
            epoch_prefix,
            actor_spiffe_id.as_deref().unwrap_or(&mcp_server_uri),
            agent_checksum.as_deref(),
            "mcp",
            "GET",
            &mcp_server_uri,
            Some("mcp:stream"),
            &trace_ctx,
            started,
        )
        .await
        {
            return resp;
        }
    }

    let cap_bits = build_lineage_cap_bits(&state, has_oob_seal, false);
    let lineage_hex_stack =
        LineageTaintV1::from_label(epoch_prefix, TaintLabel::clean_signed(), cap_bits)
            .encode_hex_stack(&state.config.lineage_session_key);
    let lineage_hex = (epoch_prefix != 0).then(|| lineage_hex_stack.as_str().to_string());

    let receipt_ref = match enqueue_allow_receipt(
        &state,
        &AllowReceiptInput {
            route_kind: "mcp",
            method: "GET",
            target_uri: &mcp_server_uri,
            tool_name: Some("mcp:stream"),
            trace_ctx: &trace_ctx,
            actor_spiffe_id: actor_spiffe_id.as_deref(),
            epoch_prefix,
            agent_checksum: agent_checksum.as_deref(),
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            http_status: 200,
            spend_microusd: None,
            lineage_hex: lineage_hex.as_deref(),
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW",
        },
        started,
    ) {
        Ok(r) => r,
        Err(err) => {
            return build_error_response(&err, None, Some(&trace_ctx));
        }
    };

    let pinned_target = match resolve_outbound_ssrf(
        &state,
        &upstream_url,
        true,
        false,
        "mcp",
        "GET",
        &mcp_server_uri,
        &trace_ctx,
        started,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Some(ref p) = pinned_target {
        if !p.is_ip_literal {
            state.ssrf_guard.push_reqwest_pin(&p.host, p.addrs.clone());
        }
    }

    let mut req_builder = state
        .http_client
        .get(&upstream_url)
        .header("accept", "text/event-stream");
    if let Some(sid) = header_str_name(&headers, &H_MCP_SESSION_ID) {
        req_builder = req_builder.header(HEADER_MCP_SESSION_ID, sid);
    }
    req_builder = stamp_lineage_headers(
        req_builder,
        &headers,
        lineage_hex.as_deref(),
        receipt_ref.as_deref(),
        &trace_ctx,
    );

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "GET", &mcp_server_uri, trace_ctx),
                &ProxyError::UpstreamFailure(e.to_string()),
                started,
            );
        }
    };

    let status = upstream_resp.status();
    let resp_session_id = upstream_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.bytes().any(|b| b.is_ascii_control()))
        .map(ToString::to_string);

    if is_event_stream(upstream_resp.headers()) {
        return stream_mcp_sse_response(
            state,
            McpSseStreamConfig {
                status,
                upstream_resp,
                mcp_session_id: resp_session_id,
                epoch_prefix,
                authority_epoch_prefix,
                actor_spiffe_id,
                target_uri: mcp_server_uri,
                lineage_hex,
                receipt_ref,
                trace_ctx,
            },
        );
    }

    let content_type = validated_upstream_content_type(upstream_resp.headers());
    let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "GET", &mcp_server_uri, trace_ctx),
                &err,
                started,
            );
        }
    };

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, content_type)],
        resp_bytes,
    )
        .into_response();
    if let Some(ref sid) = resp_session_id {
        attach_header(&mut response, &H_MCP_SESSION_ID, sid);
    }
    if let Some(ref lineage) = lineage_hex {
        attach_header(&mut response, &H_LINEAGE, lineage);
    }
    if let Some(ref rcpt_ref) = receipt_ref {
        attach_header(&mut response, &H_RECEIPT_REF, rcpt_ref);
    }
    attach_trace_headers(&mut response, &trace_ctx);
    response
}

#[allow(clippy::too_many_lines)]
async fn process_mcp_request(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    subpath: Option<String>,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let trace_ctx = TraceContext::from_headers(&headers);

    if let Err(err) = validate_incoming_headers(&headers, false) {
        return deny_response(
            &state,
            &DenyContext::minimal("mcp", "POST", "/mcp", trace_ctx),
            &err,
            started,
        );
    }

    if let Some(ref sp) = subpath {
        if has_unsafe_path_segments(sp) {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", "/mcp", trace_ctx),
                &ProxyError::BadRequest("MCP path contains illegal traversal segment".to_string()),
                started,
            );
        }
    }

    let rpc_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", "/mcp", trace_ctx),
                &ProxyError::BadRequest(format!("invalid MCP JSON-RPC payload: {e}")),
                started,
            );
        }
    };

    if !rpc_json.is_object() {
        return deny_response(
            &state,
            &DenyContext::minimal("mcp", "POST", "/mcp", trace_ctx),
            &ProxyError::BadRequest(
                "MCP JSON-RPC payload must be a single JSON object (batch arrays and primitives are rejected)"
                    .to_string(),
            ),
            started,
        );
    }

    let Some(method) = rpc_json
        .get("method")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|m| !m.is_empty())
    else {
        return deny_response(
            &state,
            &DenyContext::minimal("mcp", "POST", "/mcp", trace_ctx),
            &ProxyError::BadRequest(
                "MCP JSON-RPC payload missing non-empty string `method`".to_string(),
            ),
            started,
        );
    };

    let mcp_server_uri = header_str_name(&headers, &H_MCP_SERVER).map_or_else(
        || match subpath.as_deref() {
            Some(p) if !p.is_empty() => format!("mcp://{}", p.split('/').next().unwrap_or(p)),
            _ => "mcp://default".to_string(),
        },
        ToString::to_string,
    );

    let upstream_url = match resolve_mcp_upstream_url(&state, &mcp_server_uri, subpath.as_deref()) {
        Ok(u) => u,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", &mcp_server_uri, trace_ctx),
                &err,
                started,
            );
        }
    };

    if method == "tools/list" {
        return handle_mcp_tools_list(
            state,
            headers,
            &mcp_server_uri,
            &upstream_url,
            &rpc_json,
            trace_ctx,
            started,
        )
        .await;
    }

    handle_mcp_tools_call(
        state,
        headers,
        &mcp_server_uri,
        &upstream_url,
        &rpc_json,
        &body,
        method,
        trace_ctx,
        started,
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn handle_mcp_tools_list(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    mcp_server_uri: &str,
    upstream_url: &str,
    rpc_json: &Value,
    trace_ctx: TraceContext,
    started: Instant,
) -> Response {
    let mode = state.active_mode();
    let mut compiled_tok: Option<Arc<CompiledCapToken>> = None;
    let mut epoch_prefix = 0_u64;

    if let Some(raw_token) = extract_captoken_header(&headers) {
        match verify_token_identity_and_target(&state, raw_token, &headers, Some(mcp_server_uri)) {
            Ok((compiled, ep)) => {
                if let Some(rec) = check_revoked_prefix(&state, compiled.epoch_prefix, ep) {
                    let err = ProxyError::RevokedEpoch {
                        epoch_prefix: format_epoch_prefix(ep),
                        reason: format!("{:?}", rec.reason_code),
                    };
                    if mode == ProxyMode::Enforce {
                        let ctx = DenyContext {
                            route_kind: "mcp",
                            method: "POST",
                            target_uri: mcp_server_uri.to_string(),
                            tool_name: Some("tools/list".to_string()),
                            trace_ctx,
                            actor_spiffe_id: Some(compiled.active_spiffe_id.as_str().to_string()),
                            epoch_prefix: ep,
                            agent_checksum: Some(
                                compiled.active_agent_checksum.as_ref().to_string(),
                            ),
                            taint_c: 0,
                            taint_i: 0,
                            class_uid: OCSF_CLASS_AUTHENTICATION,
                        };
                        return deny_response(&state, &ctx, &err, started);
                    }
                    record_shadow(
                        &state,
                        &trace_ctx.trace_id,
                        ShadowFindingKind::RevokedEpoch,
                        "mcp",
                        mcp_server_uri,
                        err.to_string(),
                    );
                }
                compiled_tok = Some(compiled);
                epoch_prefix = ep;
            }
            Err(err) => {
                if mode == ProxyMode::Enforce {
                    let ctx = DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx);
                    return deny_response(&state, &ctx, &err, started);
                }
                record_shadow(
                    &state,
                    &trace_ctx.trace_id,
                    ShadowFindingKind::InvalidCapToken,
                    "mcp",
                    mcp_server_uri,
                    err.to_string(),
                );
            }
        }
    } else if headers.get(&H_AUTHORIZATION).is_none() {
        record_shadow(
            &state,
            &trace_ctx.trace_id,
            ShadowFindingKind::UnauthenticatedMcp,
            "mcp",
            mcp_server_uri,
            format!("unauthenticated MCP tools/list access to {mcp_server_uri}"),
        );
    }

    let actor_spiffe_ref = compiled_tok.as_deref().map(|c| c.active_spiffe_id.as_str());
    let agent_checksum_ref = compiled_tok
        .as_deref()
        .map(|c| c.active_agent_checksum.as_ref());

    if let Some(hit) = scan_headers_for_cheat(&state, &headers) {
        if let Some(resp) = handle_cheat_hit(
            &state,
            hit,
            epoch_prefix,
            actor_spiffe_ref.unwrap_or(mcp_server_uri),
            agent_checksum_ref,
            "mcp",
            "POST",
            mcp_server_uri,
            Some("tools/list"),
            &trace_ctx,
            started,
        )
        .await
        {
            return resp;
        }
    }

    let canonical_body = match canonicalize_jcs_value(rpc_json) {
        Ok(s) => s,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                &ProxyError::from(e),
                started,
            );
        }
    };

    let pinned_target = match resolve_outbound_ssrf(
        &state,
        upstream_url,
        true,
        false,
        "mcp",
        "POST",
        mcp_server_uri,
        &trace_ctx,
        started,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // Fail-closed: buffer tools/list up to MAX_BODY_BYTES even when SSE-encoded so
    // McpManifestPinRegistry verifies the BLAKE3 manifest BEFORE releasing bytes to the agent!
    let (status, is_sse, content_type, resp_session_id, resp_bytes) = if upstream_url
        .starts_with("http://")
    {
        let hyper_uri: axum::http::Uri = match upstream_url.parse() {
            Ok(u) => u,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(format!("invalid MCP upstream URI: {e}")),
                    started,
                );
            }
        };
        let mut req_builder = axum::http::Request::builder()
            .method(Method::POST)
            .uri(hyper_uri)
            .header(H_CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(sid) = header_str_name(&headers, &H_MCP_SESSION_ID) {
            if let Ok(hv) = HeaderValue::from_str(sid) {
                req_builder = req_builder.header(H_MCP_SESSION_ID, hv);
            }
        }
        let mut hyper_req = match req_builder.body(Full::new(Bytes::from(canonical_body))) {
            Ok(r) => r,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(format!(
                        "failed building MCP upstream request: {e}"
                    )),
                    started,
                );
            }
        };
        stamp_hyper_lineage_headers(hyper_req.headers_mut(), &headers, None, None, &trace_ctx);

        let hyper_resp = match send_http_request(&state, hyper_req, pinned_target.as_ref()).await {
            Ok(r) => r,
            Err(err) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &err,
                    started,
                );
            }
        };

        let status = hyper_resp.status();
        let is_sse = is_http_event_stream(hyper_resp.headers());
        let content_type = validated_http_content_type(hyper_resp.headers());
        let resp_session_id = extract_http_mcp_session_id(hyper_resp.headers());
        let content_len = parse_http_content_length(hyper_resp.headers());
        let resp_bytes = match tokio::time::timeout(
            HYPER_UPSTREAM_TIMEOUT,
            read_bounded_hyper_body(hyper_resp.into_body(), content_len, MAX_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &err,
                    started,
                );
            }
            Err(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(
                        "timed out reading MCP tools/list response body".to_string(),
                    ),
                    started,
                );
            }
        };
        (status, is_sse, content_type, resp_session_id, resp_bytes)
    } else {
        if let Some(ref p) = pinned_target {
            if !p.is_ip_literal {
                state.ssrf_guard.push_reqwest_pin(&p.host, p.addrs.clone());
            }
        }
        let mut req_builder = state
            .http_client
            .post(upstream_url)
            .header(&H_CONTENT_TYPE, "application/json");
        if let Some(sid) = header_str_name(&headers, &H_MCP_SESSION_ID) {
            req_builder = req_builder.header(&H_MCP_SESSION_ID, sid);
        }
        req_builder = stamp_lineage_headers(req_builder, &headers, None, None, &trace_ctx);

        let upstream_resp = match req_builder.body(canonical_body).send().await {
            Ok(r) => r,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(e.to_string()),
                    started,
                );
            }
        };

        let status = upstream_resp.status();
        let is_sse = is_event_stream(upstream_resp.headers());
        let content_type = validated_upstream_content_type(upstream_resp.headers());
        let resp_session_id = extract_http_mcp_session_id(upstream_resp.headers());
        let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &err,
                    started,
                );
            }
        };
        (status, is_sse, content_type, resp_session_id, resp_bytes)
    };

    let resp_json: Value = if is_sse {
        match extract_mcp_tools_list_from_sse(&resp_bytes) {
            Some(v) => v,
            None => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(
                        "upstream SSE MCP tools/list lacked valid JSON-RPC payload".to_string(),
                    ),
                    started,
                );
            }
        }
    } else {
        match serde_json::from_slice(&resp_bytes) {
            Ok(v) => v,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(format!("upstream MCP tools/list non-JSON: {e}")),
                    started,
                );
            }
        }
    };

    if state.cheat_tripwire.canary_count() > 0 {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_bytes(&resp_bytes, CanarySurface::McpResponse)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                epoch_prefix,
                actor_spiffe_ref.unwrap_or(mcp_server_uri),
                agent_checksum_ref,
                "mcp",
                "POST",
                mcp_server_uri,
                Some("tools/list"),
                &trace_ctx,
                started,
            )
            .await
            {
                return resp;
            }
        }
    }

    let manifest_payload = resp_json.get("result").unwrap_or(&resp_json);
    let manifest_jcs = match canonicalize_jcs_value(manifest_payload) {
        Ok(s) => s,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                &ProxyError::from(e),
                started,
            );
        }
    };
    let observed_digest = format!(
        "blake3:{}",
        hex::encode(blake3::hash(manifest_jcs.as_bytes()).as_bytes())
    );

    let pin_check = {
        let guard = state.mcp_pins.load();
        guard
            .as_deref()
            .map(|reg| reg.verify_live_manifest_digest(mcp_server_uri, &observed_digest))
    };

    if let Some(Err(token_err)) = pin_check {
        let (proxy_err, shadow_kind) = match token_err {
            TokenError::ManifestDrift {
                server_uri,
                expected,
                observed,
            } => (
                ProxyError::ManifestDrift {
                    server_uri,
                    expected,
                    observed,
                },
                ShadowFindingKind::ManifestDrift,
            ),
            TokenError::UnpinnedMcpServer(s) => (
                ProxyError::UnpinnedMcpServer(s),
                ShadowFindingKind::UnpinnedMcpServer,
            ),
            other => (
                ProxyError::BadRequest(other.to_string()),
                ShadowFindingKind::ManifestDrift,
            ),
        };

        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "mcp",
                method: "POST",
                target_uri: mcp_server_uri.to_string(),
                tool_name: Some("tools/list".to_string()),
                trace_ctx,
                actor_spiffe_id: actor_spiffe_ref.map(ToString::to_string),
                epoch_prefix,
                agent_checksum: agent_checksum_ref.map(ToString::to_string),
                taint_c: 0,
                taint_i: TAINT_I_UNTRUSTED,
                class_uid: OCSF_CLASS_API_ACTIVITY,
            };
            let signed = record_deny_receipt(&state, &ctx, &proxy_err, started);
            let ocsf_sha = signed
                .as_ref()
                .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());

            if epoch_prefix != 0 {
                revoke_and_gossip(&state, epoch_prefix, RevocationReasonCode::ManifestDrift);
            }
            let spiffe = actor_spiffe_ref.unwrap_or(mcp_server_uri);
            let _ = emit_containment_trigger(
                &state,
                epoch_prefix,
                spiffe,
                0,
                ContainmentTriggerReason::ManifestDrift,
                &ocsf_sha,
            )
            .await;

            return build_error_response(&proxy_err, signed.as_ref(), Some(&ctx.trace_ctx));
        }

        record_shadow(
            &state,
            &trace_ctx.trace_id,
            shadow_kind,
            "mcp",
            mcp_server_uri,
            proxy_err.to_string(),
        );
    }

    let receipt_ref = match enqueue_allow_receipt(
        &state,
        &AllowReceiptInput {
            route_kind: "mcp",
            method: "POST",
            target_uri: mcp_server_uri,
            tool_name: Some("tools/list"),
            trace_ctx: &trace_ctx,
            actor_spiffe_id: actor_spiffe_ref,
            epoch_prefix,
            agent_checksum: agent_checksum_ref,
            taint_c: 0,
            taint_i: 0,
            http_status: status.as_u16(),
            spend_microusd: None,
            lineage_hex: None,
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW",
        },
        started,
    ) {
        Ok(r) => r,
        Err(err) => {
            return build_error_response(&err, None, Some(&trace_ctx));
        }
    };

    // When the upstream encoded `tools/list` as SSE, emit ONLY the single verified canonical
    // SSE event so zero unverified framing/comments/bytes can slip past `McpManifestPinRegistry`.
    let out_body: Bytes = if is_sse {
        match serde_json::to_string(&resp_json) {
            Ok(serialized) => Bytes::from(format!("event: message\ndata: {serialized}\n\n")),
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(format!(
                        "failed serializing verified SSE tools/list: {e}"
                    )),
                    started,
                );
            }
        }
    } else {
        resp_bytes
    };

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, content_type)],
        out_body,
    )
        .into_response();
    attach_header(&mut response, &H_MANIFEST_DIGEST, &observed_digest);
    if let Some(ref sid) = resp_session_id {
        attach_header(&mut response, &H_MCP_SESSION_ID, sid);
    }
    if let Some(ref rcpt_ref) = receipt_ref {
        attach_header(&mut response, &H_RECEIPT_REF, rcpt_ref);
    }
    attach_trace_headers(&mut response, &trace_ctx);
    response
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_mcp_tools_call(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    mcp_server_uri: &str,
    upstream_url: &str,
    rpc_json: &Value,
    raw_body: &Bytes,
    rpc_method: &str,
    trace_ctx: TraceContext,
    started: Instant,
) -> Response {
    let (raw_tool_name, arguments): (&str, &Value) = if rpc_method == "tools/call" {
        let Some(params_obj) = rpc_json.get("params").and_then(Value::as_object) else {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                &ProxyError::BadRequest(
                    "MCP tools/call requires a JSON object `params` field".to_string(),
                ),
                started,
            );
        };
        let Some(name) = params_obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|n| !n.is_empty())
        else {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                &ProxyError::BadRequest(
                    "MCP tools/call requires a non-empty string `params.name`".to_string(),
                ),
                started,
            );
        };
        let args: &Value = match params_obj.get("arguments") {
            None | Some(Value::Null) => &EMPTY_JSON_OBJ,
            Some(v @ Value::Object(_)) => v,
            Some(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::BadRequest(
                        "MCP tools/call `params.arguments` must be a JSON object".to_string(),
                    ),
                    started,
                );
            }
        };
        (name, args)
    } else {
        let params_val: &Value = match rpc_json.get("params") {
            None | Some(Value::Null) => &EMPTY_JSON_OBJ,
            Some(v @ (Value::Object(_) | Value::Array(_))) => v,
            Some(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                    &ProxyError::BadRequest(
                        "MCP JSON-RPC `params` must be an object, array, or null".to_string(),
                    ),
                    started,
                );
            }
        };
        (rpc_method, params_val)
    };

    let derived_tool_name = qualify_mcp_tool_name(mcp_server_uri, raw_tool_name);
    if let Some(header_tool) = header_str_name(&headers, &H_TOOL) {
        if header_tool != derived_tool_name && header_tool != raw_tool_name {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TOOL}` header `{header_tool}` does not match MCP JSON-RPC tool `{derived_tool_name}`"
                )),
                started,
            );
        }
    }
    let tool_name = derived_tool_name;

    if let Some(header_target) = header_str_name(&headers, &H_TARGET_URI) {
        if header_target != mcp_server_uri {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_ctx),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TARGET_URI}` header `{header_target}` does not match MCP server `{mcp_server_uri}`"
                )),
                started,
            );
        }
    }
    let target_uri = mcp_server_uri.to_string();

    let eval_req = L7EnforcementInput {
        route_kind: "mcp",
        method: "POST",
        target_uri: &target_uri,
        tool_name: &tool_name,
        mcp_server_uri: Some(mcp_server_uri),
        canonical_args: arguments,
        full_json_body: Some(rpc_json),
        raw_body: Some(raw_body.as_ref()),
        payload_bytes: json_serialized_len(arguments),
        trace_ctx: &trace_ctx,
    };

    let enforced = match enforce_l7_pipeline(&state, &headers, &eval_req, started).await {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };

    // If a verified CAISSON C7 Wasm declassifier executed, replace untrusted tool arguments
    // with the canonical RFC 8785 JCS output so ZERO raw attacker bytes ever cross upstream!
    let effective_rpc_json;
    let rpc_to_forward: &Value = if let Some(ref clean_jcs) = enforced.declassified_body {
        let parsed_clean: Value = match serde_json::from_slice(clean_jcs) {
            Ok(v) => v,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &ProxyError::TaintViolation(format!("invalid C7 declassified JSON: {e}")),
                    started,
                );
            }
        };
        let mut cloned = rpc_json.clone();
        if rpc_method == "tools/call" {
            if let Some(params_obj) = cloned.get_mut("params").and_then(Value::as_object_mut) {
                params_obj.insert("arguments".to_string(), parsed_clean);
            }
        } else if let Some(root_obj) = cloned.as_object_mut() {
            root_obj.insert("params".to_string(), parsed_clean);
        }
        effective_rpc_json = cloned;
        &effective_rpc_json
    } else {
        rpc_json
    };

    let canonical_body = match canonicalize_jcs_value(rpc_to_forward) {
        Ok(s) => s,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                &ProxyError::from(e),
                started,
            );
        }
    };

    let pinned_target = match resolve_outbound_ssrf(
        &state,
        upstream_url,
        true,
        false,
        "mcp",
        "POST",
        &target_uri,
        &trace_ctx,
        started,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let (status, resp_session_id, content_type, resp_bytes) = if upstream_url.starts_with("http://")
        && !client_accepts_sse(&headers)
    {
        let hyper_uri: axum::http::Uri = match upstream_url.parse() {
            Ok(u) => u,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(format!("invalid MCP upstream URI: {e}")),
                    started,
                );
            }
        };
        let mut req_builder = axum::http::Request::builder()
            .method(Method::POST)
            .uri(hyper_uri)
            .header(H_CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(sid) = header_str_name(&headers, &H_MCP_SESSION_ID) {
            if let Ok(hv) = HeaderValue::from_str(sid) {
                req_builder = req_builder.header(H_MCP_SESSION_ID, hv);
            }
        }
        let mut hyper_req = match req_builder.body(Full::new(Bytes::from(canonical_body))) {
            Ok(r) => r,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(format!(
                        "failed building MCP upstream request: {e}"
                    )),
                    started,
                );
            }
        };
        stamp_hyper_lineage_headers(
            hyper_req.headers_mut(),
            &headers,
            enforced.lineage_hex.as_deref(),
            enforced.receipt_ref.as_deref(),
            &trace_ctx,
        );
        if let Some(ref verified_digest) = enforced.declassifier_verified_digest {
            if let Ok(hv) = HeaderValue::from_str(verified_digest) {
                hyper_req.headers_mut().insert(H_DECLASSIFIER_VERIFIED, hv);
            }
        }

        let hyper_resp = match send_http_request(&state, hyper_req, pinned_target.as_ref()).await {
            Ok(r) => r,
            Err(err) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &err,
                    started,
                );
            }
        };

        let status = hyper_resp.status();
        let resp_session_id = extract_http_mcp_session_id(hyper_resp.headers());

        if is_http_event_stream(hyper_resp.headers()) {
            return stream_mcp_sse_hyper_response(
                state,
                McpHyperSseStreamConfig {
                    status,
                    upstream_body: hyper_resp.into_body(),
                    mcp_session_id: resp_session_id,
                    epoch_prefix: enforced.epoch_prefix,
                    authority_epoch_prefix: enforced.authority_epoch_prefix,
                    actor_spiffe_id: enforced.actor_spiffe_id().map(ToString::to_string),
                    target_uri,
                    lineage_hex: enforced.lineage_hex,
                    receipt_ref: enforced.receipt_ref,
                    trace_ctx,
                },
            );
        }

        let content_type = validated_http_content_type(hyper_resp.headers());
        let content_len = parse_http_content_length(hyper_resp.headers());
        let resp_bytes = match tokio::time::timeout(
            HYPER_UPSTREAM_TIMEOUT,
            read_bounded_hyper_body(hyper_resp.into_body(), content_len, MAX_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &err,
                    started,
                );
            }
            Err(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &ProxyError::UpstreamFailure("timed out reading MCP upstream body".to_string()),
                    started,
                );
            }
        };
        (status, resp_session_id, content_type, resp_bytes)
    } else {
        if let Some(ref p) = pinned_target {
            if !p.is_ip_literal {
                state.ssrf_guard.push_reqwest_pin(&p.host, p.addrs.clone());
            }
        }
        let mut req_builder = state
            .http_client
            .post(upstream_url)
            .header(&H_CONTENT_TYPE, "application/json");
        if let Some(sid) = header_str_name(&headers, &H_MCP_SESSION_ID) {
            req_builder = req_builder.header(&H_MCP_SESSION_ID, sid);
        }
        if let Some(ref verified_digest) = enforced.declassifier_verified_digest {
            req_builder = req_builder.header(&H_DECLASSIFIER_VERIFIED, verified_digest.as_str());
        }
        req_builder = stamp_lineage_headers(
            req_builder,
            &headers,
            enforced.lineage_hex.as_deref(),
            enforced.receipt_ref.as_deref(),
            &trace_ctx,
        );

        let upstream_resp = match req_builder.body(canonical_body).send().await {
            Ok(r) => r,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &ProxyError::UpstreamFailure(e.to_string()),
                    started,
                );
            }
        };

        let status = upstream_resp.status();
        let resp_session_id = extract_http_mcp_session_id(upstream_resp.headers());

        if is_event_stream(upstream_resp.headers()) {
            return stream_mcp_sse_response(
                state,
                McpSseStreamConfig {
                    status,
                    upstream_resp,
                    mcp_session_id: resp_session_id,
                    epoch_prefix: enforced.epoch_prefix,
                    authority_epoch_prefix: enforced.authority_epoch_prefix,
                    actor_spiffe_id: enforced.actor_spiffe_id().map(ToString::to_string),
                    target_uri,
                    lineage_hex: enforced.lineage_hex,
                    receipt_ref: enforced.receipt_ref,
                    trace_ctx,
                },
            );
        }

        let content_type = validated_upstream_content_type(upstream_resp.headers());
        let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", &target_uri, trace_ctx),
                    &err,
                    started,
                );
            }
        };
        (status, resp_session_id, content_type, resp_bytes)
    };

    // Passive CHeaT canary scan on upstream MCP response payload
    if state.cheat_tripwire.canary_count() > 0 {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_bytes(&resp_bytes, CanarySurface::McpResponse)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                enforced.epoch_prefix,
                enforced.actor_spiffe_id().unwrap_or(mcp_server_uri),
                enforced.agent_checksum(),
                "mcp",
                "POST",
                &target_uri,
                Some(&tool_name),
                &trace_ctx,
                started,
            )
            .await
            {
                return resp;
            }
        }
    }

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, content_type)],
        resp_bytes,
    )
        .into_response();
    if let Some(ref sid) = resp_session_id {
        attach_header(&mut response, &H_MCP_SESSION_ID, sid);
    }
    if let Some(ref lineage) = enforced.lineage_hex {
        attach_header(&mut response, &H_LINEAGE, lineage);
    }
    if let Some(ref rcpt_ref) = enforced.receipt_ref {
        attach_header(&mut response, &H_RECEIPT_REF, rcpt_ref);
    }
    if let Some(ref verified_digest) = enforced.declassifier_verified_digest {
        attach_header(&mut response, &H_DECLASSIFIER_VERIFIED, verified_digest);
    }
    attach_trace_headers(&mut response, &trace_ctx);
    response
}

// ============================================================================
// Keyless Inference Broker Implementation
// ============================================================================

#[allow(clippy::too_many_lines)]
async fn process_llm_request(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    provider: &str,
    upstream_path: &str,
    query: Option<&str>,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let trace_ctx = TraceContext::from_headers(&headers);
    let mode = state.active_mode();

    if let Err(err) = validate_incoming_headers(&headers, true) {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", upstream_path, trace_ctx),
            &err,
            started,
        );
    }

    if has_unsafe_path_segments(upstream_path) {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", upstream_path, trace_ctx),
            &ProxyError::BadRequest("LLM path contains illegal traversal segment".to_string()),
            started,
        );
    }

    let target_uri = match resolve_llm_upstream_url(&state, provider, upstream_path, query) {
        Ok(u) => u,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", upstream_path, trace_ctx),
                &err,
                started,
            );
        }
    };
    let safe_target_uri = redact_uri_secrets(&target_uri);

    // 1. Detect and strip any leaked static client LLM API keys across ALL headers and query params.
    if let Some(leaked_header) = detect_leaked_static_llm_key(&headers, query) {
        let err = ProxyError::StaticKeyLeaked {
            header: leaked_header.to_string(),
        };
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: safe_target_uri.clone(),
                tool_name: Some(format!("llm:{provider}")),
                trace_ctx,
                actor_spiffe_id: None,
                epoch_prefix: 0,
                agent_checksum: None,
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return deny_response(&state, &ctx, &err, started);
        }
        record_shadow(
            &state,
            &trace_ctx.trace_id,
            ShadowFindingKind::StaticLlmKeyLeaked,
            "llm",
            &safe_target_uri,
            err.to_string(),
        );
    }

    // Reject duplicate `Authorization` headers once static key leaks have been checked.
    if headers.get_all(&H_AUTHORIZATION).iter().count() > 1 {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
            &ProxyError::BadRequest("duplicate `authorization` header is forbidden".to_string()),
            started,
        );
    }

    let req_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
                &ProxyError::BadRequest(format!("invalid LLM JSON body: {e}")),
                started,
            );
        }
    };

    if !req_json.is_object() {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
            &ProxyError::BadRequest("LLM JSON payload must be a JSON object".to_string()),
            started,
        );
    }

    // 2. Authenticate caller via SPIFFE / CapToken (raw-header cache!) + EpochTree + CapLease.
    let model_name = req_json
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let derived_tool_name = format!("llm:{provider}:{model_name}");
    if let Some(header_tool) = header_str_name(&headers, &H_TOOL) {
        if header_tool != derived_tool_name {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TOOL}` header `{header_tool}` does not match LLM route `{derived_tool_name}`"
                )),
                started,
            );
        }
    }
    let tool_name = derived_tool_name;

    let (
        epoch_prefix,
        authority_epoch_prefix,
        actor_spiffe_id,
        agent_checksum,
        cap_max_spend,
        has_oob_seal,
        taint_label,
    ) = match authenticate_llm_caller(
        &state,
        &headers,
        &tool_name,
        &safe_target_uri,
        &trace_ctx,
        started,
    ) {
        Ok(info) => info,
        Err(resp) => return resp,
    };

    // Enforce Hard Context Split on LLM prompts (confidential compartment + untrusted integrity).
    if taint_label.violates_context_split() {
        let err = ProxyError::TaintViolation(
            "hard context split violation on LLM prompt (confidential taint combined with untrusted integrity)"
                .to_string(),
        );
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: safe_target_uri.clone(),
                tool_name: Some(tool_name.clone()),
                trace_ctx,
                actor_spiffe_id: actor_spiffe_id.clone(),
                epoch_prefix,
                agent_checksum,
                taint_c: taint_label.taint_c,
                taint_i: taint_label.taint_i,
                class_uid: OCSF_CLASS_API_ACTIVITY,
            };
            let signed = record_deny_receipt(&state, &ctx, &err, started);
            let ocsf_sha = signed
                .as_ref()
                .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
            let _ = emit_containment_trigger(
                &state,
                epoch_prefix,
                actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
                0,
                ContainmentTriggerReason::TaintViolation,
                &ocsf_sha,
            )
            .await;
            return build_error_response(&err, signed.as_ref(), Some(&ctx.trace_ctx));
        }
        record_shadow(
            &state,
            &trace_ctx.trace_id,
            ShadowFindingKind::TaintViolation,
            "llm",
            &safe_target_uri,
            err.to_string(),
        );
    }

    // 3. Passive CHeaT canary scan across headers and prompt body (single-pass when unescaped).
    if state.cheat_tripwire.canary_count() > 0 {
        let hit = scan_headers_for_cheat(&state, &headers).or_else(|| {
            scan_body_for_cheat(
                &state,
                Some(&req_json),
                Some(body.as_ref()),
                CanarySurface::PromptContext,
            )
        });
        if let Some(hit) = hit {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                epoch_prefix,
                actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
                agent_checksum.as_deref(),
                "llm",
                "POST",
                &safe_target_uri,
                Some(&tool_name),
                &trace_ctx,
                started,
            )
            .await
            {
                return resp;
            }
        }
    }

    // 4. Hard per-lineage USD / token / loop spend circuit breaker (pre-flight reservation).
    let (est_in, est_out) = estimate_llm_tokens(&req_json, body.len());
    let pricing = state.spend_ledger.pricing_for_model(&model_name);
    let computed_microusd = pricing.compute_microusd(est_in, est_out);
    let est_microusd = if let Some(raw_hint) = header_str_name(&headers, &H_ESTIMATED_COST) {
        match raw_hint.parse::<u64>() {
            Ok(hint) => computed_microusd.max(hint),
            Err(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
                    &ProxyError::BadRequest(format!(
                        "invalid `{HEADER_ESTIMATED_COST_MICROUSD}` value `{raw_hint}`: expected non-negative u64 integer"
                    )),
                    started,
                );
            }
        }
    } else {
        computed_microusd
    };
    let est_tokens = est_in.saturating_add(est_out);

    // 4a. Lock-free atomic GCRA velocity circuit breaker (request rate + pre-flight estimated spend rate)
    // checked BEFORE SpendLedger::check_and_reserve so burst spikes never reserve or leak budget!
    if let Err(err) = state
        .velocity_limiter
        .check_request_and_spend(epoch_prefix, est_microusd)
    {
        if let ProxyError::VelocityLimitExceeded { scope, kind, .. } = err {
            state.metrics.record_velocity_trip(scope, kind);
        }
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: safe_target_uri.clone(),
                tool_name: Some(tool_name.clone()),
                trace_ctx,
                actor_spiffe_id,
                epoch_prefix,
                agent_checksum,
                taint_c: taint_label.taint_c,
                taint_i: taint_label.taint_i,
                class_uid: OCSF_CLASS_API_ACTIVITY,
            };
            return deny_response(&state, &ctx, &err, started);
        }
        record_shadow(
            &state,
            &trace_ctx.trace_id,
            ShadowFindingKind::VelocityLimitExceeded,
            "llm",
            &safe_target_uri,
            err.to_string(),
        );
    }

    let reservation = match state.spend_ledger.check_and_reserve(
        epoch_prefix,
        est_microusd,
        est_tokens,
        cap_max_spend,
    ) {
        Ok(res) => Some(res),
        Err(err) => {
            if mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: "llm",
                    method: "POST",
                    target_uri: safe_target_uri.clone(),
                    tool_name: Some(tool_name.clone()),
                    trace_ctx,
                    actor_spiffe_id: actor_spiffe_id.clone(),
                    epoch_prefix,
                    agent_checksum,
                    taint_c: taint_label.taint_c,
                    taint_i: taint_label.taint_i,
                    class_uid: OCSF_CLASS_API_ACTIVITY,
                };
                let signed = record_deny_receipt(&state, &ctx, &err, started);
                let ocsf_sha = signed
                    .as_ref()
                    .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
                let _ = emit_containment_trigger(
                    &state,
                    epoch_prefix,
                    actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
                    0,
                    ContainmentTriggerReason::SpendCapBreach,
                    &ocsf_sha,
                )
                .await;
                return build_error_response(&err, signed.as_ref(), Some(&ctx.trace_ctx));
            }
            record_shadow(
                &state,
                &trace_ctx.trace_id,
                ShadowFindingKind::SpendCapExceeded,
                "llm",
                &safe_target_uri,
                err.to_string(),
            );
            None
        }
    };

    // 5. Resolve vaulted upstream provider key from KeylessVault.
    let vault_cred = state.vault.resolve(provider);
    if vault_cred.is_none() && mode == ProxyMode::Enforce {
        if let Some(res) = reservation {
            state.spend_ledger.release_reservation(res);
        }
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
            &ProxyError::MissingVaultCredential(provider.to_string()),
            started,
        );
    }

    // 6. Canonicalize structured JSON-RPC / tool-call IPC via RFC 8785 JCS.
    let outbound_body = if state.canonicalize_llm_tool_ipc() {
        match canonicalize_jcs_value(&req_json) {
            Ok(jcs) => Bytes::from(jcs.into_bytes()),
            Err(e) => {
                if let Some(res) = reservation {
                    state.spend_ledger.release_reservation(res);
                }
                return deny_response(
                    &state,
                    &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
                    &ProxyError::from(e),
                    started,
                );
            }
        }
    } else {
        body
    };

    // 7. Stamp verified 16-byte X-Caplock-Lineage (stack-allocated!) + W3C baggage + traceparent.
    let cap_bits = build_lineage_cap_bits(&state, has_oob_seal, false);
    let lineage = LineageTaintV1::from_label(epoch_prefix, taint_label, cap_bits);
    let lineage_hex_stack = lineage.encode_hex_stack(&state.config.lineage_session_key);
    let lineage_hex = lineage_hex_stack.as_str();

    let scrub_secret = vault_cred
        .as_ref()
        .filter(|c| !c.secret_str().is_empty())
        .map(|c| Zeroizing::new(c.secret_str().to_string()));

    let pinned_target = match resolve_outbound_ssrf(
        &state,
        &target_uri,
        true,
        false,
        "llm",
        "POST",
        &safe_target_uri,
        &trace_ctx,
        started,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => {
            if let Some(res) = reservation {
                state.spend_ledger.release_reservation(res);
            }
            return resp;
        }
    };
    if let Some(ref p) = pinned_target {
        if !p.is_ip_literal {
            state.ssrf_guard.push_reqwest_pin(&p.host, p.addrs.clone());
        }
    }

    let mut req_builder = state
        .http_client
        .post(&target_uri)
        .header("content-type", "application/json");
    if let Some(cred) = vault_cred {
        let header_val = cred.formatted_header_value();
        req_builder = req_builder.header(cred.header_name.as_str(), header_val.as_str());
    }
    req_builder = stamp_lineage_headers(req_builder, &headers, Some(lineage_hex), None, &trace_ctx);

    let upstream_resp = match req_builder.body(outbound_body).send().await {
        Ok(r) => r,
        Err(e) => {
            if let Some(res) = reservation {
                state.spend_ledger.release_reservation(res);
            }
            let safe_msg =
                scrub_secret_str(&e.to_string(), scrub_secret.as_deref().map(String::as_str));
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
                &ProxyError::UpstreamFailure(safe_msg),
                started,
            );
        }
    };

    let status = upstream_resp.status();

    // 7b. Zero-stall SSE Streaming Fast Path (`text/event-stream`)!
    if is_event_stream(upstream_resp.headers()) {
        return stream_llm_sse_response(
            state,
            LlmSseStreamConfig {
                status,
                upstream_resp,
                scrub_secret,
                reservation,
                pricing,
                est_input_tokens: est_in,
                epoch_prefix,
                authority_epoch_prefix,
                actor_spiffe_id,
                agent_checksum,
                safe_target_uri,
                tool_name,
                taint_c: taint_label.taint_c,
                taint_i: taint_label.taint_i,
                lineage_hex: lineage_hex.to_string(),
                trace_ctx,
                started,
            },
        );
    }

    let content_type = validated_upstream_content_type(upstream_resp.headers());
    let raw_resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            if let Some(res) = reservation {
                state.spend_ledger.release_reservation(res);
            }
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_ctx),
                &err,
                started,
            );
        }
    };

    // Zero-copy scrub of any accidentally echoed vaulted API key from upstream LLM response bytes.
    let resp_bytes =
        scrub_secret_bytes(raw_resp_bytes, scrub_secret.as_deref().map(String::as_str));

    // 8. Reconcile exact upstream usage against reservation.
    let mut billed_microusd = est_microusd;
    let mut breached_after_reconcile = false;
    if let Some(res) = reservation {
        let (actual_microusd, actual_tokens) = serde_json::from_slice::<Value>(&resp_bytes)
            .ok()
            .and_then(|v| extract_llm_usage(&v))
            .map_or((est_microusd, est_tokens), |(in_tok, out_tok, explicit)| {
                let cost = explicit.unwrap_or_else(|| pricing.compute_microusd(in_tok, out_tok));
                (cost, in_tok.saturating_add(out_tok))
            });
        let reconciled = state
            .spend_ledger
            .reconcile(res, actual_microusd, actual_tokens);
        billed_microusd = reconciled.request_microusd;
        breached_after_reconcile = reconciled.breached_limit;
    }

    // 9. Passive CHeaT canary scan on upstream LLM response body before returning to caller.
    if state.cheat_tripwire.canary_count() > 0 {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_bytes(&resp_bytes, CanarySurface::PromptContext)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                epoch_prefix,
                actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
                agent_checksum.as_deref(),
                "llm",
                "POST",
                &safe_target_uri,
                Some(&tool_name),
                &trace_ctx,
                started,
            )
            .await
            {
                return resp;
            }
        }
    }

    let allow_input = AllowReceiptInput {
        route_kind: "llm",
        method: "POST",
        target_uri: &safe_target_uri,
        tool_name: Some(&tool_name),
        trace_ctx: &trace_ctx,
        actor_spiffe_id: actor_spiffe_id.as_deref(),
        epoch_prefix,
        agent_checksum: agent_checksum.as_deref(),
        taint_c: taint_label.taint_c,
        taint_i: taint_label.taint_i,
        http_status: status.as_u16(),
        spend_microusd: Some(billed_microusd),
        lineage_hex: Some(lineage_hex),
        decision: ReceiptDecision::Allow,
        reason_code: "ALLOW",
    };

    let receipt_ref = if breached_after_reconcile && mode == ProxyMode::Enforce {
        let signed = match record_allow_receipt_sync(&state, &allow_input, started) {
            Ok(s) => s,
            Err(err) => return build_error_response(&err, None, Some(&trace_ctx)),
        };
        let ocsf_sha = signed
            .as_ref()
            .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
        let _ = emit_containment_trigger(
            &state,
            epoch_prefix,
            actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
            0,
            ContainmentTriggerReason::SpendCapBreach,
            &ocsf_sha,
        )
        .await;
        signed.map(|s| s.receipt_ref)
    } else {
        match enqueue_allow_receipt(&state, &allow_input, started) {
            Ok(r) => r,
            Err(err) => return build_error_response(&err, None, Some(&trace_ctx)),
        }
    };

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, content_type)],
        resp_bytes,
    )
        .into_response();
    attach_header(&mut response, &H_LINEAGE, lineage_hex);
    attach_header(
        &mut response,
        &H_SPEND_MICROUSD,
        &billed_microusd.to_string(),
    );
    if let Some(ref rcpt_ref) = receipt_ref {
        attach_header(&mut response, &H_RECEIPT_REF, rcpt_ref);
    }
    attach_trace_headers(&mut response, &trace_ctx);
    response
}

type LlmCallerAuth = (
    u64,
    u64,
    Option<String>,
    Option<String>,
    Option<u64>,
    bool,
    TaintLabel,
);

#[allow(clippy::too_many_lines)]
fn authenticate_llm_caller(
    state: &ProxyState,
    headers: &HeaderMap,
    tool_name: &str,
    target_uri: &str,
    trace_ctx: &TraceContext,
    started: Instant,
) -> Result<LlmCallerAuth, Response> {
    let mode = state.active_mode();
    let Some(raw_token) = extract_captoken_header(headers) else {
        if mode == ProxyMode::Enforce {
            return Err(deny_response(
                state,
                &DenyContext::minimal("llm", "POST", target_uri, trace_ctx.clone()),
                &ProxyError::MissingCapToken,
                started,
            ));
        }
        record_shadow(
            state,
            &trace_ctx.trace_id,
            ShadowFindingKind::MissingCapToken,
            "llm",
            target_uri,
            "LLM inference request lacked CapToken".to_string(),
        );
        return Ok((0, 0, None, None, None, false, TaintLabel::clean_signed()));
    };

    let (compiled, epoch_prefix) = match verify_token_identity_only(state, raw_token, headers) {
        Ok(v) => v,
        Err(err) => {
            if mode == ProxyMode::Enforce {
                return Err(deny_response(
                    state,
                    &DenyContext::minimal("llm", "POST", target_uri, trace_ctx.clone()),
                    &err,
                    started,
                ));
            }
            record_shadow(
                state,
                &trace_ctx.trace_id,
                ShadowFindingKind::InvalidCapToken,
                "llm",
                target_uri,
                err.to_string(),
            );
            return Ok((0, 0, None, None, None, false, TaintLabel::clean_signed()));
        }
    };

    // Authorize pre-folded CompiledCapToken caveats in O(1) (~40 ns, zero Ed25519!).
    let context_class = match extract_context_class(headers, &compiled) {
        Ok(cc) => cc,
        Err(err) => {
            return Err(deny_response(
                state,
                &DenyContext::minimal("llm", "POST", target_uri, trace_ctx.clone()),
                &err,
                started,
            ));
        }
    };
    let current_spend = state
        .spend_ledger
        .snapshot(epoch_prefix)
        .map_or(0, |s| s.spent_microusd)
        .max(
            state
                .spend_ledger
                .mandate_snapshot(epoch_prefix)
                .map_or(0, |s| s.spent_microusd),
        );
    let query = AuthorizationQuery {
        tool_name,
        target_uri,
        requested_spend_microusd: current_spend,
        now_unix_sec: state.now_unix_sec(),
        active_agent_checksum: compiled.active_agent_checksum.as_ref(),
        active_context_class: context_class,
    };
    let max_spend = match compiled.authorize(&query) {
        Ok(d) => d.max_spend_microusd,
        Err(err) => {
            if mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: "llm",
                    method: "POST",
                    target_uri: target_uri.to_string(),
                    tool_name: Some(tool_name.to_string()),
                    trace_ctx: trace_ctx.clone(),
                    actor_spiffe_id: Some(compiled.active_spiffe_id.as_str().to_string()),
                    epoch_prefix,
                    agent_checksum: Some(compiled.active_agent_checksum.as_ref().to_string()),
                    taint_c: 0,
                    taint_i: 0,
                    class_uid: OCSF_CLASS_AUTHENTICATION,
                };
                return Err(deny_response(
                    state,
                    &ctx,
                    &ProxyError::InvalidCapToken(err.to_string()),
                    started,
                ));
            }
            record_shadow(
                state,
                &trace_ctx.trace_id,
                ShadowFindingKind::InvalidCapToken,
                "llm",
                target_uri,
                err.to_string(),
            );
            None
        }
    };

    // Wait-free EpochTree revocation check (<25 ns via ArcSwap).
    if let Some(rec) = check_revoked_prefix(state, compiled.epoch_prefix, epoch_prefix) {
        let err = ProxyError::RevokedEpoch {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            reason: format!("{:?}", rec.reason_code),
        };
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: target_uri.to_string(),
                tool_name: Some(tool_name.to_string()),
                trace_ctx: trace_ctx.clone(),
                actor_spiffe_id: Some(compiled.active_spiffe_id.as_str().to_string()),
                epoch_prefix,
                agent_checksum: Some(compiled.active_agent_checksum.as_ref().to_string()),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &err, started));
        }
        record_shadow(
            state,
            &trace_ctx.trace_id,
            ShadowFindingKind::RevokedEpoch,
            "llm",
            target_uri,
            err.to_string(),
        );
    }

    // Lock-free atomic Tiered CAP Lease check.
    if let Err(err) = state
        .cap_lease
        .check_lease(LeaseTier::Tier1, state.now_unix_ms())
    {
        let proxy_err = ProxyError::from(err);
        if mode == ProxyMode::Enforce {
            return Err(deny_response(
                state,
                &DenyContext::minimal("llm", "POST", target_uri, trace_ctx.clone()),
                &proxy_err,
                started,
            ));
        }
        record_shadow(
            state,
            &trace_ctx.trace_id,
            ShadowFindingKind::LeaseExpired,
            "llm",
            target_uri,
            proxy_err.to_string(),
        );
    }

    let (taint_label, _) = match compute_request_taint(state, headers, &compiled, context_class) {
        Ok(t) => t,
        Err(err) => {
            if mode == ProxyMode::Enforce {
                return Err(deny_response(
                    state,
                    &DenyContext::minimal("llm", "POST", target_uri, trace_ctx.clone()),
                    &err,
                    started,
                ));
            }
            (TaintLabel::clean_signed(), None)
        }
    };

    let has_oob = !compiled.root_seal_id.is_empty();
    Ok((
        epoch_prefix,
        compiled.epoch_prefix,
        Some(compiled.active_spiffe_id.as_str().to_string()),
        Some(compiled.active_agent_checksum.as_ref().to_string()),
        max_spend,
        has_oob,
        taint_label,
    ))
}

// ============================================================================
// Generic Authenticated API & Transparent Forward Proxy Implementation
// ============================================================================

#[allow(clippy::too_many_lines)]
async fn process_api_request(
    state: Arc<ProxyState>,
    req: Request,
    api_subpath: String,
    is_forward_mode: bool,
) -> Response {
    let started = Instant::now();
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let uri = parts.uri;
    let headers = parts.headers;
    let trace_ctx = TraceContext::from_headers(&headers);
    let route_kind = if is_forward_mode { "forward" } else { "api" };

    if let Err(err) = validate_incoming_headers(&headers, false) {
        return deny_response(
            &state,
            &DenyContext::minimal(route_kind, method.as_str(), &uri.to_string(), trace_ctx),
            &err,
            started,
        );
    }

    if !is_forward_mode && has_unsafe_path_segments(&api_subpath) {
        return deny_response(
            &state,
            &DenyContext::minimal(route_kind, method.as_str(), &uri.to_string(), trace_ctx),
            &ProxyError::BadRequest("API path contains illegal traversal segment".to_string()),
            started,
        );
    }

    let (upstream_url, upstream_path) = match resolve_api_or_forward_url(
        &state,
        &headers,
        &api_subpath,
        uri.query(),
        is_forward_mode,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &uri.to_string(), trace_ctx),
                &err,
                started,
            );
        }
    };
    let safe_upstream_url = redact_uri_secrets(&upstream_url);

    let body_bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("length limit exceeded") {
                return payload_too_large_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    started,
                );
            }
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_ctx),
                &ProxyError::BadRequest(format!("failed reading request body: {msg}")),
                started,
            );
        }
    };

    let owned_json = if body_bytes.is_empty() {
        None
    } else {
        serde_json::from_slice::<Value>(&body_bytes).ok()
    };
    let parsed_json: &Value = owned_json.as_ref().unwrap_or(&EMPTY_JSON_OBJ);
    let derived_tool_name = format!("{method} {upstream_path}");
    if let Some(header_tool) = header_str_name(&headers, &H_TOOL) {
        if header_tool != derived_tool_name {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_ctx),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TOOL}` header `{header_tool}` does not match route `{derived_tool_name}`"
                )),
                started,
            );
        }
    }
    let tool_name = derived_tool_name;

    if let Some(header_target) = header_str_name(&headers, &H_TARGET_URI) {
        if !urls_canonically_equal(header_target, &upstream_url) {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_ctx),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TARGET_URI}` header does not match resolved upstream target"
                )),
                started,
            );
        }
    }
    let target_uri = upstream_url.as_str();

    let eval_req = L7EnforcementInput {
        route_kind,
        method: method.as_str(),
        target_uri,
        tool_name: &tool_name,
        mcp_server_uri: None,
        canonical_args: parsed_json,
        full_json_body: (!body_bytes.is_empty()).then_some(parsed_json),
        raw_body: (!body_bytes.is_empty()).then_some(body_bytes.as_ref()),
        payload_bytes: body_bytes.len(),
        trace_ctx: &trace_ctx,
    };

    let enforced = match enforce_l7_pipeline(&state, &headers, &eval_req, started).await {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };

    // If a verified CAISSON C7 Wasm declassifier executed, forward ONLY the canonical JCS bytes!
    let outbound_body_bytes = enforced.declassified_body.clone().unwrap_or(body_bytes);

    let allow_operator_pinned_literal = if is_forward_mode {
        !state.active_upstreams_guard().forward_allowlist.is_empty()
    } else {
        true
    };
    let pinned_target = match resolve_outbound_ssrf(
        &state,
        &upstream_url,
        allow_operator_pinned_literal,
        is_forward_mode,
        route_kind,
        method.as_str(),
        &safe_upstream_url,
        &trace_ctx,
        started,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let (status, content_type, resp_bytes) = if upstream_url.starts_with("http://") {
        let hyper_uri: axum::http::Uri = match upstream_url.parse() {
            Ok(u) => u,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &ProxyError::UpstreamFailure(format!("invalid API upstream URI: {e}")),
                    started,
                );
            }
        };
        let mut req_builder = axum::http::Request::builder()
            .method(method.clone())
            .uri(hyper_uri);
        if enforced.declassified_body.is_some() {
            req_builder =
                req_builder.header(H_CONTENT_TYPE, HeaderValue::from_static("application/json"));
        } else if let Some(ct) = headers.get(&H_CONTENT_TYPE) {
            if let Ok(ct_str) = ct.to_str() {
                if !ct_str.bytes().any(|b| b.is_ascii_control()) {
                    req_builder = req_builder.header(H_CONTENT_TYPE, ct.clone());
                }
            }
        }
        let mut hyper_req = match req_builder.body(Full::new(outbound_body_bytes)) {
            Ok(r) => r,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &ProxyError::UpstreamFailure(format!("failed building upstream request: {e}")),
                    started,
                );
            }
        };
        stamp_hyper_lineage_headers(
            hyper_req.headers_mut(),
            &headers,
            enforced.lineage_hex.as_deref(),
            enforced.receipt_ref.as_deref(),
            &trace_ctx,
        );
        if let Some(ref verified_digest) = enforced.declassifier_verified_digest {
            if let Ok(hv) = HeaderValue::from_str(verified_digest) {
                hyper_req.headers_mut().insert(H_DECLASSIFIER_VERIFIED, hv);
            }
        }

        let hyper_resp = match send_http_request(&state, hyper_req, pinned_target.as_ref()).await {
            Ok(r) => r,
            Err(err) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &err,
                    started,
                );
            }
        };

        let status = hyper_resp.status();
        let content_type = validated_http_content_type(hyper_resp.headers());
        let content_len = parse_http_content_length(hyper_resp.headers());
        let resp_bytes = match tokio::time::timeout(
            HYPER_UPSTREAM_TIMEOUT,
            read_bounded_hyper_body(hyper_resp.into_body(), content_len, MAX_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &err,
                    started,
                );
            }
            Err(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &ProxyError::UpstreamFailure("timed out reading upstream body".to_string()),
                    started,
                );
            }
        };
        (status, content_type, resp_bytes)
    } else {
        if let Some(ref p) = pinned_target {
            if !p.is_ip_literal {
                state.ssrf_guard.push_reqwest_pin(&p.host, p.addrs.clone());
            }
        }
        let Ok(reqwest_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_ctx),
                &ProxyError::BadRequest(format!("invalid HTTP method `{method}`")),
                started,
            );
        };

        let mut req_builder = state.http_client.request(reqwest_method, &upstream_url);
        if enforced.declassified_body.is_some() {
            req_builder = req_builder.header(&H_CONTENT_TYPE, "application/json");
        } else if let Some(ct) = headers.get(&H_CONTENT_TYPE) {
            if let Ok(ct_str) = ct.to_str() {
                if !ct_str.bytes().any(|b| b.is_ascii_control()) {
                    req_builder = req_builder.header(&H_CONTENT_TYPE, ct_str);
                }
            }
        }
        if let Some(ref verified_digest) = enforced.declassifier_verified_digest {
            req_builder = req_builder.header(&H_DECLASSIFIER_VERIFIED, verified_digest.as_str());
        }
        req_builder = stamp_lineage_headers(
            req_builder,
            &headers,
            enforced.lineage_hex.as_deref(),
            enforced.receipt_ref.as_deref(),
            &trace_ctx,
        );

        let upstream_resp = match req_builder.body(outbound_body_bytes).send().await {
            Ok(r) => r,
            Err(e) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &ProxyError::UpstreamFailure(e.to_string()),
                    started,
                );
            }
        };

        let status = upstream_resp.status();
        let content_type = validated_upstream_content_type(upstream_resp.headers());
        let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal(
                        route_kind,
                        method.as_str(),
                        &safe_upstream_url,
                        trace_ctx,
                    ),
                    &err,
                    started,
                );
            }
        };
        (status, content_type, resp_bytes)
    };

    // Passive CHeaT canary scan on upstream API/Forward response body.
    if state.cheat_tripwire.canary_count() > 0 {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_bytes(&resp_bytes, CanarySurface::McpResponse)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                enforced.epoch_prefix,
                enforced.actor_spiffe_id().unwrap_or(&safe_upstream_url),
                enforced.agent_checksum(),
                route_kind,
                method.as_str(),
                &safe_upstream_url,
                Some(&tool_name),
                &trace_ctx,
                started,
            )
            .await
            {
                return resp;
            }
        }
    }

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, content_type)],
        resp_bytes,
    )
        .into_response();
    if let Some(ref lineage) = enforced.lineage_hex {
        attach_header(&mut response, &H_LINEAGE, lineage);
    }
    if let Some(ref rcpt_ref) = enforced.receipt_ref {
        attach_header(&mut response, &H_RECEIPT_REF, rcpt_ref);
    }
    if let Some(ref verified_digest) = enforced.declassifier_verified_digest {
        attach_header(&mut response, &H_DECLASSIFIER_VERIFIED, verified_digest);
    }
    attach_trace_headers(&mut response, &trace_ctx);
    response
}

// ============================================================================
// Core 7-Step Deterministic L7 Enforcement Pipeline
// ============================================================================

struct L7EnforcementInput<'a> {
    route_kind: &'a str,
    method: &'a str,
    target_uri: &'a str,
    tool_name: &'a str,
    mcp_server_uri: Option<&'a str>,
    canonical_args: &'a Value,
    full_json_body: Option<&'a Value>,
    raw_body: Option<&'a [u8]>,
    payload_bytes: usize,
    trace_ctx: &'a TraceContext,
}

struct L7EnforcementOutcome {
    epoch_prefix: u64,
    authority_epoch_prefix: u64,
    compiled: Option<Arc<CompiledCapToken>>,
    lineage_hex: Option<String>,
    receipt_ref: Option<String>,
    declassified_body: Option<Bytes>,
    declassifier_verified_digest: Option<String>,
}

impl L7EnforcementOutcome {
    #[inline]
    fn actor_spiffe_id(&self) -> Option<&str> {
        self.compiled
            .as_deref()
            .map(|c| c.active_spiffe_id.as_str())
    }

    #[inline]
    fn agent_checksum(&self) -> Option<&str> {
        self.compiled
            .as_deref()
            .map(|c| c.active_agent_checksum.as_ref())
    }
}

#[allow(clippy::too_many_lines)]
async fn enforce_l7_pipeline(
    state: &ProxyState,
    headers: &HeaderMap,
    input: &L7EnforcementInput<'_>,
    started: Instant,
) -> Result<L7EnforcementOutcome, Response> {
    let mode = state.active_mode();

    // Step 1: Raw-header cached CapToken + BuildTrustBundle agent_checksum + SPIFFE identity.
    let Some(raw_token) = extract_captoken_header(headers) else {
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_ctx: input.trace_ctx.clone(),
                actor_spiffe_id: None,
                epoch_prefix: 0,
                agent_checksum: None,
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(
                state,
                &ctx,
                &ProxyError::MissingCapToken,
                started,
            ));
        }
        record_shadow(
            state,
            &input.trace_ctx.trace_id,
            ShadowFindingKind::MissingCapToken,
            input.route_kind,
            input.target_uri,
            format!("missing CapToken for tool `{}`", input.tool_name),
        );
        return Ok(observe_passthrough_receipt(state, input, started));
    };

    let (compiled, epoch_prefix) = match verify_token_identity_only(state, raw_token, headers) {
        Ok(v) => v,
        Err(err) => {
            if mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: input.route_kind,
                    method: input.method,
                    target_uri: input.target_uri.to_string(),
                    tool_name: Some(input.tool_name.to_string()),
                    trace_ctx: input.trace_ctx.clone(),
                    actor_spiffe_id: None,
                    epoch_prefix: 0,
                    agent_checksum: None,
                    taint_c: 0,
                    taint_i: 0,
                    class_uid: OCSF_CLASS_AUTHENTICATION,
                };
                return Err(deny_response(state, &ctx, &err, started));
            }
            let kind = match err {
                ProxyError::AgentChecksumMismatch { .. } => {
                    ShadowFindingKind::AgentChecksumMismatch
                }
                _ => ShadowFindingKind::InvalidCapToken,
            };
            record_shadow(
                state,
                &input.trace_ctx.trace_id,
                kind,
                input.route_kind,
                input.target_uri,
                err.to_string(),
            );
            return Ok(observe_passthrough_receipt(state, input, started));
        }
    };

    let spiffe_id = compiled.active_spiffe_id.as_str();
    let agent_checksum = compiled.active_agent_checksum.as_ref();

    // Step 2: Wait-free Sparse Epoch-Tree revocation check (<25 ns via ArcSwap).
    if let Some(rec) = check_revoked_prefix(state, compiled.epoch_prefix, epoch_prefix) {
        let err = ProxyError::RevokedEpoch {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            reason: format!("{:?}", rec.reason_code),
        };
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_ctx: input.trace_ctx.clone(),
                actor_spiffe_id: Some(spiffe_id.to_string()),
                epoch_prefix,
                agent_checksum: Some(agent_checksum.to_string()),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &err, started));
        }
        record_shadow(
            state,
            &input.trace_ctx.trace_id,
            ShadowFindingKind::RevokedEpoch,
            input.route_kind,
            input.target_uri,
            err.to_string(),
        );
    }

    // Step 2b: Lock-free atomic GCRA sliding-window velocity circuit breaker (request rate).
    if let Err(err) = state
        .velocity_limiter
        .check_request_and_spend(epoch_prefix, 0)
    {
        if let ProxyError::VelocityLimitExceeded { scope, kind, .. } = err {
            state.metrics.record_velocity_trip(scope, kind);
        }
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_ctx: input.trace_ctx.clone(),
                actor_spiffe_id: Some(spiffe_id.to_string()),
                epoch_prefix,
                agent_checksum: Some(agent_checksum.to_string()),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_API_ACTIVITY,
            };
            return Err(deny_response(state, &ctx, &err, started));
        }
        record_shadow(
            state,
            &input.trace_ctx.trace_id,
            ShadowFindingKind::VelocityLimitExceeded,
            input.route_kind,
            input.target_uri,
            err.to_string(),
        );
    }

    // Step 3: Pre-folded O(1) CompiledCapToken caveat authorization (~40 ns, zero Ed25519!).
    let context_class = match extract_context_class(headers, &compiled) {
        Ok(cc) => cc,
        Err(err) => {
            return Err(deny_response(
                state,
                &DenyContext::minimal(
                    input.route_kind,
                    input.method,
                    input.target_uri,
                    input.trace_ctx.clone(),
                ),
                &err,
                started,
            ));
        }
    };
    let current_spend = if compiled.max_spend_microusd.is_some() {
        state
            .spend_ledger
            .snapshot(epoch_prefix)
            .map_or(0, |s| s.spent_microusd)
            .max(
                state
                    .spend_ledger
                    .mandate_snapshot(epoch_prefix)
                    .map_or(0, |s| s.spent_microusd),
            )
    } else {
        0
    };
    let auth_query = AuthorizationQuery {
        tool_name: input.tool_name,
        target_uri: input.target_uri,
        requested_spend_microusd: current_spend,
        now_unix_sec: state.now_unix_sec(),
        active_agent_checksum: agent_checksum,
        active_context_class: context_class,
    };
    if let Err(err) = compiled.authorize(&auth_query) {
        let proxy_err = ProxyError::InvalidCapToken(err.to_string());
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_ctx: input.trace_ctx.clone(),
                actor_spiffe_id: Some(spiffe_id.to_string()),
                epoch_prefix,
                agent_checksum: Some(agent_checksum.to_string()),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &proxy_err, started));
        }
        record_shadow(
            state,
            &input.trace_ctx.trace_id,
            ShadowFindingKind::InvalidCapToken,
            input.route_kind,
            input.target_uri,
            proxy_err.to_string(),
        );
    }

    // Step 4: Passive L1-bitset CHeaT canary tripwire scan (0-canary fast exit, single-pass body).
    if state.cheat_tripwire.canary_count() > 0 {
        let cheat_hit = scan_headers_for_cheat(state, headers).or_else(|| {
            scan_body_for_cheat(
                state,
                input.full_json_body.or(Some(input.canonical_args)),
                input.raw_body,
                CanarySurface::ToolArgs,
            )
        });
        if let Some(hit) = cheat_hit {
            if let Some(resp) = handle_cheat_hit(
                state,
                hit,
                epoch_prefix,
                spiffe_id,
                Some(agent_checksum),
                input.route_kind,
                input.method,
                input.target_uri,
                Some(input.tool_name),
                input.trace_ctx,
                started,
            )
            .await
            {
                return Err(resp);
            }
        }
    }

    // Step 5: Wait-free FIDES (C,I) Taint Lattice & pre-indexed Progent TaintPdp evaluation.
    let (context_label, arg_label) =
        match compute_request_taint(state, headers, &compiled, context_class) {
            Ok(pair) => pair,
            Err(err) => {
                if mode == ProxyMode::Enforce {
                    let ctx = DenyContext {
                        route_kind: input.route_kind,
                        method: input.method,
                        target_uri: input.target_uri.to_string(),
                        tool_name: Some(input.tool_name.to_string()),
                        trace_ctx: input.trace_ctx.clone(),
                        actor_spiffe_id: Some(spiffe_id.to_string()),
                        epoch_prefix,
                        agent_checksum: Some(agent_checksum.to_string()),
                        taint_c: 0,
                        taint_i: TAINT_I_UNTRUSTED,
                        class_uid: OCSF_CLASS_API_ACTIVITY,
                    };
                    let signed = record_deny_receipt(state, &ctx, &err, started);
                    let ocsf_sha = signed
                        .as_ref()
                        .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
                    let _ = emit_containment_trigger(
                        state,
                        epoch_prefix,
                        spiffe_id,
                        0,
                        ContainmentTriggerReason::TaintViolation,
                        &ocsf_sha,
                    )
                    .await;
                    return Err(build_error_response(
                        &err,
                        signed.as_ref(),
                        Some(&ctx.trace_ctx),
                    ));
                }
                record_shadow(
                    state,
                    &input.trace_ctx.trace_id,
                    ShadowFindingKind::TaintViolation,
                    input.route_kind,
                    input.target_uri,
                    err.to_string(),
                );
                (TaintLabel::clean_signed(), None)
            }
        };

    // Account TaintPdp per-session call caps against the immutable 48-bit mandate root so rotating
    // 16-bit branch suffixes cannot bypass per-session Progent ceilings (zero-alloc stack hex!).
    let session_id = format_epoch_prefix_stack(compiled.epoch_prefix & MANDATE_ROOT_MASK);
    let arg_slice = arg_label.as_slice();
    let declassifier_id = header_str_name(headers, &H_DECLASSIFIER);
    let declassifier_digest = header_str_name(headers, &H_DECLASSIFIER_DIGEST);
    let has_valid_intent_seal = !compiled.root_seal_id.is_empty();
    let pdp = state.taint_pdp.load();

    // Execute real pinned CAISSON C7 Wasm declassifier via `wasmi` BEFORE burning TaintPdp quota.
    // NEVER trust a bare spoofable `X-Caplock-Declassifier-Digest` header without verified Wasm execution!
    let c7_input_bytes_owned;
    let c7_input_slice: &[u8] = if let Some(raw) = input.raw_body {
        raw
    } else {
        c7_input_bytes_owned = serde_json::to_vec(input.canonical_args).unwrap_or_default();
        &c7_input_bytes_owned
    };
    let mut c7_outcome: Option<C7TransduceOutcome> = None;
    if declassifier_id.is_some() || declassifier_digest.is_some() {
        match execute_pinned_c7_declassifier(
            state,
            &pdp,
            declassifier_id,
            declassifier_digest,
            c7_input_slice,
        ) {
            Ok(outcome) => {
                c7_outcome = outcome;
            }
            Err(proxy_err) => {
                let (trigger_reason, shadow_kind) = match proxy_err {
                    ProxyError::ManifestDrift { .. } => (
                        ContainmentTriggerReason::ManifestDrift,
                        ShadowFindingKind::ManifestDrift,
                    ),
                    _ => (
                        ContainmentTriggerReason::TaintViolation,
                        ShadowFindingKind::TaintViolation,
                    ),
                };
                if mode == ProxyMode::Enforce {
                    let ctx = DenyContext {
                        route_kind: input.route_kind,
                        method: input.method,
                        target_uri: input.target_uri.to_string(),
                        tool_name: Some(input.tool_name.to_string()),
                        trace_ctx: input.trace_ctx.clone(),
                        actor_spiffe_id: Some(spiffe_id.to_string()),
                        epoch_prefix,
                        agent_checksum: Some(agent_checksum.to_string()),
                        taint_c: context_label.taint_c,
                        taint_i: context_label.taint_i,
                        class_uid: OCSF_CLASS_API_ACTIVITY,
                    };
                    let signed = record_deny_receipt(state, &ctx, &proxy_err, started);
                    let ocsf_sha = signed
                        .as_ref()
                        .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
                    let _ = emit_containment_trigger(
                        state,
                        epoch_prefix,
                        spiffe_id,
                        0,
                        trigger_reason,
                        &ocsf_sha,
                    )
                    .await;
                    return Err(build_error_response(
                        &proxy_err,
                        signed.as_ref(),
                        Some(&ctx.trace_ctx),
                    ));
                }
                record_shadow(
                    state,
                    &input.trace_ctx.trace_id,
                    shadow_kind,
                    input.route_kind,
                    input.target_uri,
                    proxy_err.to_string(),
                );
            }
        }
    }

    let effective_payload_bytes = c7_outcome
        .as_ref()
        .map_or(input.payload_bytes, |out| out.canonical_jcs.len());

    let taint_eval = pdp.evaluate_with_counters(
        &ToolInvocationRequest {
            session_id: session_id.as_str(),
            context_label,
            arg_labels: arg_slice,
            tool_name: input.tool_name,
            sink_uri: input.target_uri,
            payload_bytes: effective_payload_bytes,
            declassifier_id,
            has_valid_intent_seal,
        },
        state.taint_counters.as_ref(),
    );

    let (effective_label, pdp_requires_ebdp, is_tier0_sink) = match taint_eval {
        Ok(dec) => (
            dec.effective_label,
            dec.requires_ebdp,
            dec.sink_class == caplock_taint::SinkClass::Tier0Critical,
        ),
        Err(err) => {
            let proxy_err = ProxyError::from(err);
            if mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: input.route_kind,
                    method: input.method,
                    target_uri: input.target_uri.to_string(),
                    tool_name: Some(input.tool_name.to_string()),
                    trace_ctx: input.trace_ctx.clone(),
                    actor_spiffe_id: Some(spiffe_id.to_string()),
                    epoch_prefix,
                    agent_checksum: Some(agent_checksum.to_string()),
                    taint_c: context_label.taint_c,
                    taint_i: context_label.taint_i,
                    class_uid: OCSF_CLASS_API_ACTIVITY,
                };
                let signed = record_deny_receipt(state, &ctx, &proxy_err, started);
                let ocsf_sha = signed
                    .as_ref()
                    .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
                let _ = emit_containment_trigger(
                    state,
                    epoch_prefix,
                    spiffe_id,
                    0,
                    ContainmentTriggerReason::TaintViolation,
                    &ocsf_sha,
                )
                .await;
                return Err(build_error_response(
                    &proxy_err,
                    signed.as_ref(),
                    Some(&ctx.trace_ctx),
                ));
            }
            record_shadow(
                state,
                &input.trace_ctx.trace_id,
                ShadowFindingKind::TaintViolation,
                input.route_kind,
                input.target_uri,
                proxy_err.to_string(),
            );
            (context_label, false, false)
        }
    };

    // Step 6: Lock-free atomic Tiered CAP Lease check (`Tier0` <= 2s, `Tier1` <= 10s, `Tier2` <= 60s).
    let bundle_requires_ebdp = state
        .mcp_pins
        .load()
        .as_deref()
        .is_some_and(|reg| reg.requires_tier0_ebdp(input.tool_name));
    let lease_tier = if is_tier0_sink || bundle_requires_ebdp {
        LeaseTier::Tier0
    } else if input.method == Method::GET.as_str() {
        LeaseTier::Tier2
    } else {
        LeaseTier::Tier1
    };
    if let Err(err) = state.cap_lease.check_lease(lease_tier, state.now_unix_ms()) {
        let proxy_err = ProxyError::from(err);
        if mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_ctx: input.trace_ctx.clone(),
                actor_spiffe_id: Some(spiffe_id.to_string()),
                epoch_prefix,
                agent_checksum: Some(agent_checksum.to_string()),
                taint_c: effective_label.taint_c,
                taint_i: effective_label.taint_i,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &proxy_err, started));
        }
        record_shadow(
            state,
            &input.trace_ctx.trace_id,
            ShadowFindingKind::LeaseExpired,
            input.route_kind,
            input.target_uri,
            proxy_err.to_string(),
        );
    }

    // Step 7: Single-use EBDP/v1 call-hash verification & 64-stripe atomic replay protection.
    let ebdp_header = header_str_name(headers, &H_EBDP);
    let ebdp_required = pdp_requires_ebdp || bundle_requires_ebdp;
    let ebdp_verified = match verify_optional_ebdp(
        state,
        ebdp_header,
        ebdp_required,
        &compiled,
        agent_checksum,
        input,
    ) {
        Ok(verified) => verified,
        Err((proxy_err, trigger_reason)) => {
            if mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: input.route_kind,
                    method: input.method,
                    target_uri: input.target_uri.to_string(),
                    tool_name: Some(input.tool_name.to_string()),
                    trace_ctx: input.trace_ctx.clone(),
                    actor_spiffe_id: Some(spiffe_id.to_string()),
                    epoch_prefix,
                    agent_checksum: Some(agent_checksum.to_string()),
                    taint_c: effective_label.taint_c,
                    taint_i: effective_label.taint_i,
                    class_uid: OCSF_CLASS_API_ACTIVITY,
                };
                let signed = record_deny_receipt(state, &ctx, &proxy_err, started);
                let ocsf_sha = signed
                    .as_ref()
                    .map_or_else(fallback_ocsf_sha256, |s| s.ocsf_sha256.clone());
                if let Some(reason) = trigger_reason {
                    let _ = emit_containment_trigger(
                        state,
                        epoch_prefix,
                        spiffe_id,
                        0,
                        reason,
                        &ocsf_sha,
                    )
                    .await;
                }
                return Err(build_error_response(
                    &proxy_err,
                    signed.as_ref(),
                    Some(&ctx.trace_ctx),
                ));
            }
            let kind = match proxy_err {
                ProxyError::EbdpRequired(_) => ShadowFindingKind::MissingEbdp,
                _ => ShadowFindingKind::EbdpViolation,
            };
            record_shadow(
                state,
                &input.trace_ctx.trace_id,
                kind,
                input.route_kind,
                input.target_uri,
                proxy_err.to_string(),
            );
            false
        }
    };

    // Stamp verified 16-byte X-Caplock-Lineage (stack LUT!) + async zero-Ed25519 receipt enqueue!
    let cap_bits = build_lineage_cap_bits(state, has_valid_intent_seal, ebdp_verified);
    let lineage = LineageTaintV1::from_label(epoch_prefix, effective_label, cap_bits);
    let lineage_hex_stack = lineage.encode_hex_stack(&state.config.lineage_session_key);
    let lineage_hex = lineage_hex_stack.as_str().to_string();

    let receipt_ref = match enqueue_allow_receipt(
        state,
        &AllowReceiptInput {
            route_kind: input.route_kind,
            method: input.method,
            target_uri: input.target_uri,
            tool_name: Some(input.tool_name),
            trace_ctx: input.trace_ctx,
            actor_spiffe_id: Some(spiffe_id),
            epoch_prefix,
            agent_checksum: Some(agent_checksum),
            taint_c: effective_label.taint_c,
            taint_i: effective_label.taint_i,
            http_status: 200,
            spend_microusd: None,
            lineage_hex: Some(&lineage_hex),
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW",
        },
        started,
    ) {
        Ok(r) => r,
        Err(err) => {
            return Err(build_error_response(&err, None, Some(input.trace_ctx)));
        }
    };

    let authority_epoch_prefix = compiled.epoch_prefix;
    let (declassified_body, declassifier_verified_digest) = match c7_outcome {
        Some(out) => (Some(out.canonical_jcs), Some(out.wasm_blake3)),
        None => (None, None),
    };
    Ok(L7EnforcementOutcome {
        epoch_prefix,
        authority_epoch_prefix,
        compiled: Some(compiled),
        lineage_hex: Some(lineage_hex),
        receipt_ref,
        declassified_body,
        declassifier_verified_digest,
    })
}

fn verify_optional_ebdp(
    state: &ProxyState,
    ebdp_header: Option<&str>,
    required: bool,
    compiled: &CompiledCapToken,
    agent_checksum: &str,
    input: &L7EnforcementInput<'_>,
) -> Result<bool, (ProxyError, Option<ContainmentTriggerReason>)> {
    let Some(raw_ebdp) = ebdp_header else {
        if required {
            return Err((ProxyError::EbdpRequired(input.tool_name.to_string()), None));
        }
        return Ok(false);
    };

    let permit = decode_ebdp_header(raw_ebdp).map_err(|e| (e, None))?;

    if permit.ibct_digest != compiled.ibct_digest.as_ref() {
        return Err((
            ProxyError::EbdpInvalid("EBDP ibct_digest does not match active CapToken".to_string()),
            None,
        ));
    }

    let wm_prefix = parse_epoch_prefix_hex(&permit.epoch_watermark.branch_prefix).map_err(|e| {
        (
            ProxyError::EbdpInvalid(format!("malformed EBDP epoch_watermark.branch_prefix: {e}")),
            None,
        )
    })?;
    if let Some(rec) = state.epoch_tree.revocation_match(wm_prefix) {
        return Err((
            ProxyError::RevokedEpoch {
                epoch_prefix: permit.epoch_watermark.branch_prefix,
                reason: format!("{:?}", rec.reason_code),
            },
            None,
        ));
    }

    let expected_manifest_hash =
        resolve_expected_manifest_hash(state, &permit, input.mcp_server_uri)?;
    let binding = EbdpCallBinding {
        target_uri: input.target_uri,
        tool_name: input.tool_name,
        canonical_args: input.canonical_args,
        agent_checksum,
        nonce: &permit.nonce,
        exp: permit.exp,
    };

    verify_ebdp_permit(
        &permit,
        &binding,
        &expected_manifest_hash,
        &state.config.ebdp_pdp_verifying_key,
        state.now_unix_sec(),
        &state.ebdp_replay_guard,
    )
    .map_err(|err| match err {
        TokenError::EbdpReplayDetected { permit_id } => {
            (ProxyError::EbdpReplay { permit_id }, None)
        }
        TokenError::EbdpParameterSubstitution => (
            ProxyError::EbdpSubstitution,
            Some(ContainmentTriggerReason::EbdpSubstitution),
        ),
        TokenError::ManifestDrift {
            server_uri,
            expected,
            observed,
        } => (
            ProxyError::ManifestDrift {
                server_uri,
                expected,
                observed,
            },
            Some(ContainmentTriggerReason::ManifestDrift),
        ),
        other => (ProxyError::EbdpInvalid(other.to_string()), None),
    })?;

    Ok(true)
}

fn resolve_expected_manifest_hash(
    state: &ProxyState,
    permit: &EbdpPermit,
    mcp_server_uri: Option<&str>,
) -> Result<String, (ProxyError, Option<ContainmentTriggerReason>)> {
    if let Some(server_uri) = mcp_server_uri {
        let guard = state.mcp_pins.load();
        if let Some(reg) = guard.as_deref() {
            match reg.verify_live_manifest_digest(server_uri, &permit.tool_manifest_hash) {
                Ok(()) => return Ok(permit.tool_manifest_hash.clone()),
                Err(TokenError::ManifestDrift {
                    server_uri,
                    expected,
                    observed,
                }) => {
                    return Err((
                        ProxyError::ManifestDrift {
                            server_uri,
                            expected,
                            observed,
                        },
                        Some(ContainmentTriggerReason::ManifestDrift),
                    ));
                }
                Err(TokenError::UnpinnedMcpServer(s)) => {
                    return Err((
                        ProxyError::UnpinnedMcpServer(s),
                        Some(ContainmentTriggerReason::ManifestDrift),
                    ));
                }
                Err(_) => {}
            }
        }
    }
    Ok(permit.tool_manifest_hash.clone())
}

/// Executes a verified in-process `CAISSON` C7 zero-import Wasm declassifier via `wasmi`,
/// cryptographically cross-checking the loaded binary digest against `DeclassifierRule::wasm_blake3`,
/// `BuildTrustBundle/v1`, and any optional `X-Caplock-Declassifier-Digest` header.
///
/// Security invariant (P0 fix): NEVER trust a bare spoofable `X-Caplock-Declassifier-Digest` HTTP
/// header to endorse untrusted taint without actual in-process verified Wasm execution!
#[allow(clippy::too_many_lines)]
fn execute_pinned_c7_declassifier(
    state: &ProxyState,
    pdp: &TaintPdp,
    declassifier_id: Option<&str>,
    declassifier_digest: Option<&str>,
    payload_bytes: &[u8],
) -> Result<Option<C7TransduceOutcome>, ProxyError> {
    let Some(decl_id) = declassifier_id else {
        if let Some(observed) = declassifier_digest {
            return Err(ProxyError::ManifestDrift {
                server_uri: format!("{CAISSON_DECLASSIFIER_URI_PREFIX}<unspecified>"),
                expected: "<none>".to_string(),
                observed: observed.to_string(),
            });
        }
        return Ok(None);
    };

    let pin_uri = format!("{CAISSON_DECLASSIFIER_URI_PREFIX}{decl_id}");
    let rule = pdp.declassifier_rule(decl_id);
    let rule_pin = match rule.and_then(|r| r.wasm_blake3.as_deref()) {
        Some(raw) => {
            let Some(canon) = caplock_taint::normalize_blake3_pin(raw) else {
                return Err(ProxyError::ManifestDrift {
                    server_uri: pin_uri,
                    expected: "<canonical-blake3>".to_string(),
                    observed: raw.to_string(),
                });
            };
            Some(canon)
        }
        None => None,
    };

    let pins_guard = state.mcp_pins.load();
    let bundle_pin = pins_guard
        .as_deref()
        .and_then(|reg| reg.pinned_caisson_declassifier_digest(decl_id));

    if let (Some(ref rpin), Some(bpin)) = (&rule_pin, bundle_pin) {
        let same: bool = rpin.as_bytes().ct_eq(bpin.as_bytes()).into();
        if !same {
            return Err(ProxyError::ManifestDrift {
                server_uri: pin_uri,
                expected: bpin.to_string(),
                observed: rpin.clone(),
            });
        }
    }

    let compiled_wasm = state.c7_declassifier(decl_id);
    let expected_pin: Option<String> = bundle_pin
        .map(ToString::to_string)
        .or_else(|| rule_pin.clone())
        .or_else(|| {
            compiled_wasm
                .as_deref()
                .map(|c| c.wasm_blake3().to_string())
        });

    let Some(expected) = expected_pin else {
        // Legacy unpinned v0.3 declassifier: reject spoofed X-Caplock-Declassifier-Digest headers.
        if let Some(observed) = declassifier_digest {
            return Err(ProxyError::ManifestDrift {
                server_uri: pin_uri,
                expected: "<unpinned>".to_string(),
                observed: observed.to_string(),
            });
        }
        return Ok(None);
    };

    // Fail-closed: a pinned C7 declassifier MUST have its verified `.wasm` binary loaded in-process!
    // A bare client-supplied `X-Caplock-Declassifier-Digest` header can NEVER substitute for execution.
    let Some(compiled) = compiled_wasm else {
        return Err(ProxyError::ManifestDrift {
            server_uri: pin_uri,
            expected,
            observed: "<unloaded-wasm-header-only-bypass-rejected>".to_string(),
        });
    };

    let actual_wasm_digest = compiled.wasm_blake3();

    // Cross-verify the compiled in-process `.wasm` digest against BuildTrustBundle/v1.
    if let Some(reg) = pins_guard.as_deref() {
        if bundle_pin.is_some() {
            reg.verify_caisson_declassifier_pin(decl_id, actual_wasm_digest)
                .map_err(|err| match err {
                    TokenError::ManifestDrift {
                        server_uri,
                        expected,
                        observed,
                    } => ProxyError::ManifestDrift {
                        server_uri,
                        expected,
                        observed,
                    },
                    other => ProxyError::ManifestDrift {
                        server_uri: pin_uri.clone(),
                        expected: expected.clone(),
                        observed: other.to_string(),
                    },
                })?;
        }
    }

    // Cross-verify against policy `wasm_blake3`.
    if let Some(ref rpin) = rule_pin {
        let matches: bool = rpin.as_bytes().ct_eq(actual_wasm_digest.as_bytes()).into();
        if !matches {
            return Err(ProxyError::ManifestDrift {
                server_uri: pin_uri,
                expected: rpin.clone(),
                observed: actual_wasm_digest.to_string(),
            });
        }
    }

    // If the caller ALSO provided X-Caplock-Declassifier-Digest, require strict canonical match
    // (rejecting malformed, comma-smuggled, or mismatched claims).
    if let Some(observed) = declassifier_digest {
        if !is_canonical_blake3_digest(observed) {
            return Err(ProxyError::ManifestDrift {
                server_uri: pin_uri,
                expected: actual_wasm_digest.to_string(),
                observed: observed.to_string(),
            });
        }
        let matches: bool = actual_wasm_digest
            .as_bytes()
            .ct_eq(observed.as_bytes())
            .into();
        if !matches {
            return Err(ProxyError::ManifestDrift {
                server_uri: pin_uri,
                expected: actual_wasm_digest.to_string(),
                observed: observed.to_string(),
            });
        }
    }

    // Execute the verified zero-import Wasm C7 transducer in-process with deterministic fuel/memory limits!
    let outcome = compiled.transduce(payload_bytes)?;
    state.metrics.record_c7_wasm_execution();
    Ok(Some(outcome))
}

// ============================================================================
// Helper Functions (Parsing, Taint, CHeaT, Lineage, Receipts, Errors)
// ============================================================================

fn verify_token_identity_only(
    state: &ProxyState,
    raw_token: &str,
    headers: &HeaderMap,
) -> Result<(Arc<CompiledCapToken>, u64), ProxyError> {
    verify_token_identity_and_target(state, raw_token, headers, None)
}

fn verify_token_identity_and_target(
    state: &ProxyState,
    raw_token: &str,
    headers: &HeaderMap,
    expected_target_uri: Option<&str>,
) -> Result<(Arc<CompiledCapToken>, u64), ProxyError> {
    let compiled = state
        .captoken_verifier
        .verify_raw_header(raw_token, &state.config.captoken_root_verifying_key)
        .map_err(|e| ProxyError::InvalidCapToken(e.to_string()))?;

    let now_sec = state.now_unix_sec();
    if now_sec < compiled.iat || now_sec > compiled.effective_exp {
        return Err(ProxyError::InvalidCapToken(format!(
            "token outside valid time window ({}..={}) at {now_sec}",
            compiled.iat, compiled.effective_exp
        )));
    }
    if let Some(max_d) = compiled.max_delegation_depth {
        if compiled.current_depth > max_d {
            return Err(ProxyError::InvalidCapToken(format!(
                "delegation depth {} exceeds limit {max_d}",
                compiled.current_depth
            )));
        }
    }
    if let Some(target_uri) = expected_target_uri {
        if let Some(ref prefix) = compiled.target_prefix {
            if !target_uri.starts_with(prefix.as_ref()) {
                return Err(ProxyError::InvalidCapToken(format!(
                    "target_uri `{target_uri}` does not match required prefix `{prefix}`"
                )));
            }
        }
        if compiled.is_target_forbidden(target_uri) {
            return Err(ProxyError::InvalidCapToken(format!(
                "target_uri `{target_uri}` matched forbidden sink"
            )));
        }
    }

    let active_spiffe = compiled.active_spiffe_id.as_str();
    if let Some(claimed_spiffe) = header_str_name(headers, &H_SPIFFE_ID) {
        let parsed = SpiffeId::parse(claimed_spiffe)
            .map_err(|e| ProxyError::InvalidCapToken(e.to_string()))?;
        if parsed.as_str() != active_spiffe {
            return Err(ProxyError::InvalidCapToken(format!(
                "SPIFFE header `{}` does not match CapToken actor `{active_spiffe}`",
                parsed.as_str()
            )));
        }
    }

    let observed_checksum = header_str_name(headers, &H_AGENT_CHECKSUM)
        .unwrap_or(compiled.active_agent_checksum.as_ref());
    if observed_checksum != compiled.active_agent_checksum.as_ref() {
        return Err(ProxyError::AgentChecksumMismatch {
            observed: observed_checksum.to_string(),
        });
    }
    if !state.is_agent_checksum_allowed(observed_checksum) {
        return Err(ProxyError::AgentChecksumMismatch {
            observed: observed_checksum.to_string(),
        });
    }

    let auth_ep = compiled.epoch_prefix;
    let epoch_prefix = if let Some(ep_hex) = header_str_name(headers, &H_EPOCH_PREFIX) {
        let claimed = parse_epoch_prefix_hex(ep_hex).map_err(|e| {
            ProxyError::InvalidCapToken(format!("invalid epoch_prefix header: {e}"))
        })?;
        if (auth_ep & 0xFFFF) != 0 {
            if claimed != auth_ep {
                return Err(ProxyError::InvalidCapToken(format!(
                    "X-Caplock-Epoch-Prefix `{ep_hex}` does not match pinned CapToken epoch_prefix `{}`",
                    format_epoch_prefix(auth_ep)
                )));
            }
        } else if (claimed & MANDATE_ROOT_MASK) != (auth_ep & MANDATE_ROOT_MASK) {
            return Err(ProxyError::InvalidCapToken(format!(
                "X-Caplock-Epoch-Prefix `{ep_hex}` lies outside CapToken 48-bit mandate subtree `{}`",
                format_epoch_prefix(auth_ep)
            )));
        }
        claimed
    } else {
        auth_ep
    };

    Ok((compiled, epoch_prefix))
}

fn check_revoked_prefix(
    state: &ProxyState,
    authority_epoch_prefix: u64,
    active_epoch_prefix: u64,
) -> Option<caplock_epoch::RevocationRecord> {
    state
        .epoch_tree
        .revocation_match(active_epoch_prefix)
        .or_else(|| {
            if authority_epoch_prefix == active_epoch_prefix {
                None
            } else {
                state.epoch_tree.revocation_match(authority_epoch_prefix)
            }
        })
}

fn extract_context_class(
    headers: &HeaderMap,
    compiled: &CompiledCapToken,
) -> Result<ContextClass, ProxyError> {
    if let Some(raw) = header_str_name(headers, &H_CONTEXT_CLASS) {
        if raw.eq_ignore_ascii_case("UNTRUSTED_WORKER_ZERO_SECRET") {
            return Ok(ContextClass::UntrustedWorkerZeroSecret);
        }
        if raw.eq_ignore_ascii_case("PRIVILEGED_PLANNER_CLEAN_ONLY") {
            return Ok(ContextClass::PrivilegedPlannerCleanOnly);
        }
        return Err(ProxyError::BadRequest(format!(
            "unrecognized `{HEADER_CONTEXT_CLASS}` value `{raw}`"
        )));
    }
    if matches!(
        compiled.required_context_class,
        Some(ContextClass::UntrustedWorkerZeroSecret)
    ) {
        return Ok(ContextClass::UntrustedWorkerZeroSecret);
    }
    Ok(ContextClass::PrivilegedPlannerCleanOnly)
}

fn compute_request_taint(
    state: &ProxyState,
    headers: &HeaderMap,
    compiled: &CompiledCapToken,
    context_class: ContextClass,
) -> Result<(TaintLabel, Option<TaintLabel>), ProxyError> {
    let mut label = if context_class == ContextClass::UntrustedWorkerZeroSecret {
        TaintLabel::untrusted()
    } else if !compiled.root_seal_id.is_empty() {
        TaintLabel::clean_root()
    } else {
        TaintLabel::clean_signed()
    };

    // Verify BOTH X-Caplock-Lineage AND all W3C baggage headers (never ignore one when the other
    // is present, and reject conflicting lineage epoch_prefixes or duplicate baggage members).
    let parsed_header = if let Some(raw_lineage) = header_str_name(headers, &H_LINEAGE) {
        let (parsed, _) = parse_http_header(raw_lineage, &state.config.lineage_session_key)?;
        label = label.join(parsed.taint_label());
        Some(parsed)
    } else {
        None
    };

    if let Some(raw_baggage_lineage) = extract_single_baggage_lineage_member(headers)? {
        let (parsed_baggage, _) =
            parse_http_header(&raw_baggage_lineage, &state.config.lineage_session_key)?;
        if let Some(hdr) = parsed_header {
            if hdr.epoch_prefix != parsed_baggage.epoch_prefix {
                return Err(ProxyError::TaintViolation(
                    "conflicting epoch_prefix between X-Caplock-Lineage and W3C baggage"
                        .to_string(),
                ));
            }
        }
        label = label.join(parsed_baggage.taint_label());
    }

    // Explicit headers can ONLY monotonically add taint compartments/degradation (OR-join).
    if let Some(raw_c) = header_str_name(headers, &H_TAINT_C) {
        let c = parse_hex_or_dec_u32(raw_c)?;
        label = label.join(TaintLabel::new(c, 0));
    }
    if let Some(raw_i) = header_str_name(headers, &H_TAINT_I) {
        let i = parse_hex_or_dec_u16(raw_i)?;
        label = label.join(TaintLabel::new(TAINT_C_CLEAN, i));
    }

    let arg_label = if let Some(raw_arg_i) = header_str_name(headers, &H_ARG_TAINT_I) {
        let i = parse_hex_or_dec_u16(raw_arg_i)?;
        Some(TaintLabel::new(TAINT_C_CLEAN, i))
    } else {
        None
    };

    Ok((label, arg_label))
}

fn parse_hex_or_dec_u32(raw: &str) -> Result<u32, ProxyError> {
    let trimmed = raw.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_str, 16)
            .map_err(|e| ProxyError::BadRequest(format!("invalid hex taint_c `{raw}`: {e}")))
    } else {
        trimmed
            .parse::<u32>()
            .map_err(|e| ProxyError::BadRequest(format!("invalid taint_c `{raw}`: {e}")))
    }
}

fn parse_hex_or_dec_u16(raw: &str) -> Result<u16, ProxyError> {
    let trimmed = raw.trim();
    if let Some(hex_str) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u16::from_str_radix(hex_str, 16)
            .map_err(|e| ProxyError::BadRequest(format!("invalid hex taint_i `{raw}`: {e}")))
    } else {
        trimmed
            .parse::<u16>()
            .map_err(|e| ProxyError::BadRequest(format!("invalid taint_i `{raw}`: {e}")))
    }
}

fn decode_ebdp_header(raw: &str) -> Result<EbdpPermit, ProxyError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str(trimmed)
            .map_err(|e| ProxyError::EbdpInvalid(format!("invalid EBDP JSON: {e}")))
    } else {
        let bytes = URL_SAFE_NO_PAD
            .decode(trimmed.as_bytes())
            .map_err(|_| ProxyError::EbdpInvalid("invalid EBDP base64url encoding".to_string()))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| ProxyError::EbdpInvalid(format!("invalid EBDP JSON payload: {e}")))
    }
}

fn extract_captoken_header(headers: &HeaderMap) -> Option<&str> {
    if let Some(tok) = header_str_name(headers, &H_CAPTOKEN) {
        return Some(tok);
    }
    if let Some(auth) = header_str_name(headers, &H_AUTHORIZATION) {
        if let Some(tok) = auth.strip_prefix("CapToken ") {
            return Some(tok.trim());
        }
    }
    None
}

fn detect_leaked_static_llm_key(headers: &HeaderMap, query: Option<&str>) -> Option<&'static str> {
    for candidate in [
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-goog-api-key",
    ] {
        for raw_val in headers.get_all(candidate) {
            let Ok(val_str) = raw_val.to_str() else {
                return Some(candidate);
            };
            let val = val_str.trim();
            if val.is_empty() {
                continue;
            }
            if candidate == "authorization" && val.starts_with("CapToken ") {
                continue;
            }
            if looks_like_static_secret(val) || candidate != "authorization" {
                return Some(candidate);
            }
        }
    }
    if let Some(q) = query {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "api_key" | "apikey" | "key" | "token" | "access_token"
                ) && looks_like_static_secret(v)
                {
                    return Some("query");
                }
            }
        }
    }
    None
}

fn scan_headers_for_cheat(
    state: &ProxyState,
    headers: &HeaderMap,
) -> Option<caplock_epoch::CheatCanaryHit> {
    if state.cheat_tripwire.canary_count() == 0 {
        return None;
    }
    state.cheat_tripwire.scan_headers_iter(
        headers
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.as_str(), vs))),
    )
}

fn scan_body_for_cheat(
    state: &ProxyState,
    json_body: Option<&Value>,
    raw_body: Option<&[u8]>,
    surface: CanarySurface,
) -> Option<caplock_epoch::CheatCanaryHit> {
    if state.cheat_tripwire.canary_count() == 0 {
        return None;
    }
    if let Some(raw) = raw_body {
        if !raw.contains(&b'\\') {
            return state.cheat_tripwire.scan_bytes(raw, surface);
        }
        // JSON contains backslash escapes (e.g. `\u0041KIA`): check decoded JSON strings too.
        if let Some(val) = json_body {
            if let Some(hit) = state.cheat_tripwire.scan_json(val, surface) {
                return Some(hit);
            }
        }
        return state.cheat_tripwire.scan_bytes(raw, surface);
    }
    json_body.and_then(|v| state.cheat_tripwire.scan_json(v, surface))
}

#[allow(clippy::too_many_arguments)]
async fn handle_cheat_hit(
    state: &ProxyState,
    hit: caplock_epoch::CheatCanaryHit,
    epoch_prefix: u64,
    spiffe_id: &str,
    agent_checksum: Option<&str>,
    route_kind: &str,
    method: &str,
    target_uri: &str,
    tool_name: Option<&str>,
    trace_ctx: &TraceContext,
    started: Instant,
) -> Option<Response> {
    let proxy_err = ProxyError::CheatCanaryHit {
        canary_id: hit.canary.canary_id.clone(),
        surface: format!("{:?}", hit.surface),
    };

    if state.active_mode() == ProxyMode::Observe {
        record_shadow(
            state,
            &trace_ctx.trace_id,
            ShadowFindingKind::CheatCanaryHit,
            route_kind,
            target_uri,
            proxy_err.to_string(),
        );
        return None;
    }

    let ctx = CheatEnforcementContext {
        source_spiffe_id: state.config.proxy_spiffe_id.clone(),
        offending_spiffe_id: spiffe_id.to_string(),
        offending_epoch_prefix: epoch_prefix,
        pid_or_sock_cookie: 0,
        timestamp_ms: state.now_unix_ms(),
    };

    let deny_ctx = DenyContext {
        route_kind,
        method,
        target_uri: target_uri.to_string(),
        tool_name: tool_name.map(ToString::to_string),
        trace_ctx: trace_ctx.clone(),
        actor_spiffe_id: Some(spiffe_id.to_string()),
        epoch_prefix,
        agent_checksum: agent_checksum.map(ToString::to_string),
        taint_c: 0,
        taint_i: TAINT_I_UNTRUSTED,
        class_uid: OCSF_CLASS_API_ACTIVITY,
    };
    let signed_receipt = record_deny_receipt(state, &deny_ctx, &proxy_err, started);

    match state.cheat_tripwire.trigger_containment(
        hit,
        &ctx,
        &state.epoch_tree,
        Some(&state.gossip_hub),
        &state.config.proxy_signing_seed,
    ) {
        Ok(trip) => {
            if let Ok(wire) = trip.revocation_frame.encode() {
                let _ = state.epoch_sync_log.record_frame(wire);
            }
            let _ = emit_signed_containment_trigger(state, trip.containment_trigger).await;
        }
        Err(err) => {
            warn!(error = %err, "failed building CHeaT containment trigger");
        }
    }

    Some(build_error_response(
        &proxy_err,
        signed_receipt.as_ref(),
        Some(trace_ctx),
    ))
}

fn revoke_and_gossip(state: &ProxyState, epoch_prefix: u64, reason: RevocationReasonCode) {
    let now_ms = state.now_unix_ms();
    let bitlen = state.config.kill_signal_prefix_bit_len;
    let _ = state
        .epoch_tree
        .revoke_prefix(epoch_prefix, bitlen, reason, now_ms);
    let tenant_epoch = state.epoch_tree.next_tenant_epoch(state.config.tenant_id);
    if let Ok(mut frame) = EpochRevocationFrameV1::new_revoke_prefix(
        reason,
        state.config.tenant_id,
        tenant_epoch,
        epoch_prefix,
        bitlen,
        FRAME_FLAG_TIER0_FAIL_CLOSED | FRAME_FLAG_PROPAGATE_BULKHEAD,
        now_ms,
    ) {
        if let Ok(wire) = frame.sign_and_encode(&state.config.proxy_signing_seed) {
            let _ = state.epoch_sync_log.record_frame(wire);
            let _ = state.gossip_hub.publish_raw(wire);
        }
    }
}

fn build_lineage_cap_bits(state: &ProxyState, has_oob_seal: bool, ebdp_ok: bool) -> u8 {
    let mut bits = 0_u8;
    if has_oob_seal {
        bits |= FLAG_OOB_SEAL;
    }
    if ebdp_ok {
        bits |= FLAG_EBDP_OK;
    }
    if state.cheat_tripwire.canary_count() > 0 {
        bits |= FLAG_CANARY_ON;
    }
    bits
}

#[inline]
fn format_baggage_lineage_stack(lineage_hex: &str) -> Option<[u8; 48]> {
    const PREFIX: &[u8; 16] = b"caplock-lineage=";
    let hex_bytes = lineage_hex.as_bytes();
    if hex_bytes.len() != 32 {
        return None;
    }
    let mut buf = [0_u8; 48];
    buf[..16].copy_from_slice(PREFIX);
    buf[16..48].copy_from_slice(hex_bytes);
    Some(buf)
}

fn stamp_hyper_lineage_headers(
    out_headers: &mut HeaderMap,
    incoming_headers: &HeaderMap,
    lineage_hex: Option<&str>,
    receipt_ref: Option<&str>,
    trace_ctx: &TraceContext,
) {
    if let Ok(hv) = HeaderValue::from_str(&trace_ctx.trace_id) {
        out_headers.insert(H_TRACE_ID, hv);
    }
    let tp = trace_ctx.outbound_traceparent_stack();
    if let Ok(hv) = HeaderValue::from_bytes(&tp) {
        out_headers.insert(H_TRACEPARENT, hv);
    }
    if let Some(ref ts) = trace_ctx.tracestate {
        if let Ok(hv) = HeaderValue::from_str(ts.as_str()) {
            out_headers.insert(H_TRACESTATE, hv);
        }
    }
    if let Some(hex) = lineage_hex {
        if let Ok(hv) = HeaderValue::from_str(hex) {
            out_headers.insert(H_LINEAGE, hv);
        }
        if incoming_headers.get(&H_BAGGAGE).is_none() {
            if let Some(buf) = format_baggage_lineage_stack(hex) {
                if let Ok(hv) = HeaderValue::from_bytes(&buf) {
                    out_headers.insert(H_BAGGAGE, hv);
                }
            } else {
                let baggage = merge_w3c_baggage(None, hex);
                if let Ok(hv) = HeaderValue::from_str(&baggage) {
                    out_headers.insert(H_BAGGAGE, hv);
                }
            }
        } else {
            let combined_baggage = join_baggage_headers(incoming_headers);
            let baggage = merge_w3c_baggage(combined_baggage.as_deref(), hex);
            if let Ok(hv) = HeaderValue::from_str(&baggage) {
                out_headers.insert(H_BAGGAGE, hv);
            }
        }
    }
    if let Some(rcpt) = receipt_ref {
        if let Ok(hv) = HeaderValue::from_str(rcpt) {
            out_headers.insert(H_RECEIPT_REF, hv);
        }
    }
}

fn stamp_lineage_headers(
    mut builder: reqwest::RequestBuilder,
    incoming_headers: &HeaderMap,
    lineage_hex: Option<&str>,
    receipt_ref: Option<&str>,
    trace_ctx: &TraceContext,
) -> reqwest::RequestBuilder {
    builder = builder.header(&H_TRACE_ID, &trace_ctx.trace_id);
    let tp = trace_ctx.outbound_traceparent_stack();
    if let Ok(hv) = HeaderValue::from_bytes(&tp) {
        builder = builder.header(&H_TRACEPARENT, hv);
    }
    if let Some(ref ts) = trace_ctx.tracestate {
        builder = builder.header(&H_TRACESTATE, ts.as_str());
    }
    if let Some(hex) = lineage_hex {
        builder = builder.header(&H_LINEAGE, hex);
        if incoming_headers.get(&H_BAGGAGE).is_none() {
            if let Some(buf) = format_baggage_lineage_stack(hex) {
                if let Ok(hv) = HeaderValue::from_bytes(&buf) {
                    builder = builder.header(&H_BAGGAGE, hv);
                }
            } else {
                let baggage = merge_w3c_baggage(None, hex);
                builder = builder.header(&H_BAGGAGE, baggage);
            }
        } else {
            let combined_baggage = join_baggage_headers(incoming_headers);
            let baggage = merge_w3c_baggage(combined_baggage.as_deref(), hex);
            builder = builder.header(&H_BAGGAGE, baggage);
        }
    }
    if let Some(rcpt) = receipt_ref {
        builder = builder.header(&H_RECEIPT_REF, rcpt);
    }
    builder
}

fn join_baggage_headers(headers: &HeaderMap) -> Option<String> {
    let parts: Vec<&str> = headers
        .get_all(&H_BAGGAGE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

fn resolve_mcp_upstream_url(
    state: &ProxyState,
    mcp_server_uri: &str,
    subpath: Option<&str>,
) -> Result<String, ProxyError> {
    let upstreams = state.active_upstreams_guard();
    if let Some(mapped) = upstreams.mcp_routes.get(mcp_server_uri) {
        return Ok(mapped.clone());
    }
    let Some(ref base) = upstreams.mcp_upstream else {
        return Err(ProxyError::UpstreamNotConfigured(format!(
            "no MCP upstream configured for `{mcp_server_uri}`"
        )));
    };
    let trimmed = base.trim_end_matches('/');
    match subpath {
        Some(p) if !p.is_empty() => Ok(format!("{trimmed}/mcp/{p}")),
        _ => Ok(format!("{trimmed}/mcp")),
    }
}

fn resolve_llm_upstream_url(
    state: &ProxyState,
    provider: &str,
    upstream_path: &str,
    query: Option<&str>,
) -> Result<String, ProxyError> {
    let upstreams = state.active_upstreams_guard();
    let base = upstreams
        .llm_routes
        .get(&provider.to_ascii_lowercase())
        .or(upstreams.llm_upstream.as_ref())
        .ok_or_else(|| {
            ProxyError::UpstreamNotConfigured(format!(
                "no LLM upstream configured for provider `{provider}`"
            ))
        })?;
    let mut url = format!("{}{}", base.trim_end_matches('/'), upstream_path);
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    Ok(url)
}

fn resolve_api_or_forward_url(
    state: &ProxyState,
    headers: &HeaderMap,
    api_subpath: &str,
    query: Option<&str>,
    is_forward_mode: bool,
) -> Result<(String, String), ProxyError> {
    let upstreams = state.active_upstreams_guard();
    if is_forward_mode {
        if !upstreams.allow_forward_proxy {
            return Err(ProxyError::UpstreamNotConfigured(
                "transparent forward proxy mode is disabled".to_string(),
            ));
        }
        let target = header_str_name(headers, &H_UPSTREAM).ok_or_else(|| {
            ProxyError::BadRequest(format!(
                "missing `{HEADER_UPSTREAM}` header for transparent forward proxy"
            ))
        })?;
        let canonical = validate_forward_target(target, &upstreams.forward_allowlist)?;
        let path = extract_path_from_url(&canonical);
        return Ok((canonical, path));
    }

    let base = upstreams.api_upstream.as_deref().ok_or_else(|| {
        ProxyError::UpstreamNotConfigured("no API upstream configured for /api/*".to_string())
    })?;
    let upstream_path = if api_subpath.is_empty() {
        "/".to_string()
    } else {
        format!("/{api_subpath}")
    };
    let mut url = format!("{}{}", base.trim_end_matches('/'), upstream_path);
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    Ok((url, upstream_path))
}

fn validate_forward_target(target: &str, allowlist: &[String]) -> Result<String, ProxyError> {
    if target.is_empty()
        || target
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || target.contains('\\')
        || target.contains('#')
    {
        return Err(ProxyError::BadRequest(
            "forward target URL is empty or contains forbidden whitespace, control, backslash, or fragment characters"
                .to_string(),
        ));
    }

    let lower = target.to_ascii_lowercase();
    if lower.contains("%2e%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%0d")
        || lower.contains("%0a")
    {
        return Err(ProxyError::BadRequest(
            "forward target URL contains forbidden percent-encoded traversal or control sequence"
                .to_string(),
        ));
    }

    let parsed = reqwest::Url::parse(target)
        .map_err(|e| ProxyError::BadRequest(format!("malformed forward target URL: {e}")))?;

    if !matches!(parsed.scheme(), "http" | "https") || parsed.cannot_be_a_base() {
        return Err(ProxyError::BadRequest(
            "forward target URL must use http:// or https:// scheme".to_string(),
        ));
    }

    // Strictly reject userinfo (both parsed username/password and empty `:@` forms in raw authority).
    let raw_after_scheme = target.split_once("://").map_or("", |(_, rest)| rest);
    let raw_authority = raw_after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || raw_authority.is_empty()
        || raw_authority.contains('@')
    {
        return Err(ProxyError::BadRequest(
            "forward target URL must not contain userinfo or empty authority".to_string(),
        ));
    }

    let Some(host) = parsed.host_str() else {
        return Err(ProxyError::BadRequest(
            "forward target URL missing host".to_string(),
        ));
    };
    if host.is_empty() || host.ends_with('.') {
        return Err(ProxyError::BadRequest(format!(
            "invalid forward target host `{host}`"
        )));
    }

    if is_cloud_imds_host(host, &crate::ssrf::EgressPolicy::default()) {
        return Err(ProxyError::SsrfBlocked(format!(
            "forward target host `{host}` targets forbidden Cloud IMDS / link-local metadata address"
        )));
    }

    if allowlist.is_empty() {
        if is_disallowed_internal_host(host) {
            return Err(ProxyError::SsrfBlocked(format!(
                "forward target host `{host}` is a disallowed loopback/private/link-local address"
            )));
        }
        return Ok(parsed.to_string());
    }

    if !allowlist
        .iter()
        .any(|prefix| parsed_url_matches_allowlist(&parsed, prefix))
    {
        return Err(ProxyError::UpstreamNotConfigured(format!(
            "forward target `{}` is outside configured forward_allowlist",
            redact_uri_secrets(parsed.as_str())
        )));
    }
    Ok(parsed.to_string())
}

fn parsed_url_matches_allowlist(target: &reqwest::Url, prefix: &str) -> bool {
    let Ok(allowed) = reqwest::Url::parse(prefix) else {
        return false;
    };
    if !matches!(allowed.scheme(), "http" | "https") {
        return false;
    }
    if target.scheme() != allowed.scheme() {
        return false;
    }
    if target.host_str() != allowed.host_str() {
        return false;
    }
    if target.port_or_known_default() != allowed.port_or_known_default() {
        return false;
    }
    let allowed_path = allowed.path();
    let target_path = target.path();
    let path_ok = if allowed_path == "/" {
        true
    } else {
        let base = allowed_path.trim_end_matches('/');
        target_path == base
            || target_path
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if !path_ok {
        return false;
    }
    if let Some(allowed_q) = allowed.query() {
        if target.query() != Some(allowed_q) {
            return false;
        }
    }
    true
}

fn is_disallowed_internal_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_disallowed_ipv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ipv4(mapped);
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
        Err(_) => false,
    }
}

const fn is_disallowed_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || oct[0] == 0 // 0.0.0.0/8
}

fn has_unsafe_path_segments(path: &str) -> bool {
    if path.contains('\\') || path.bytes().any(|b| b.is_ascii_control()) {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e%2e") || lower.contains("%5c") || lower.contains("%00") {
        return true;
    }
    path.split('/').any(|seg| seg == "..")
}

fn urls_canonically_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (reqwest::Url::parse(a), reqwest::Url::parse(b)) {
        (Ok(ua), Ok(ub)) => ua == ub,
        _ => false,
    }
}

fn redact_uri_secrets(uri: &str) -> String {
    let Some((base, query)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let redacted_pairs: Vec<String> = query
        .split('&')
        .map(|pair| {
            if let Some((k, v)) = pair.split_once('=') {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "api_key" | "apikey" | "key" | "token" | "access_token" | "secret"
                ) || looks_like_static_secret(v)
                {
                    return format!("{k}=[REDACTED]");
                }
            }
            pair.to_string()
        })
        .collect();
    format!("{base}?{}", redacted_pairs.join("&"))
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    #[inline]
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_serialized_len(val: &Value) -> usize {
    let mut counter = CountingWriter(0);
    let _ = serde_json::to_writer(&mut counter, val);
    let _ = counter.flush();
    counter.0
}

fn validated_upstream_content_type(headers: &reqwest::header::HeaderMap) -> String {
    validated_http_content_type(headers)
}

fn validated_http_content_type(headers: &HeaderMap) -> String {
    headers
        .get(&H_CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty() && !s.bytes().any(|b| b.is_ascii_control()))
        .unwrap_or("application/json")
        .to_string()
}

fn extract_http_mcp_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get(&H_MCP_SESSION_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.bytes().any(|b| b.is_ascii_control()))
        .map(ToString::to_string)
}

fn parse_http_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(&H_CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn client_accepts_sse(headers: &HeaderMap) -> bool {
    headers.get_all(axum::http::header::ACCEPT).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .map(|part| part.split(';').next().unwrap_or(part).trim())
                .any(|mime| mime.eq_ignore_ascii_case("text/event-stream"))
        })
    })
}

fn payload_too_large_response(
    state: &ProxyState,
    ctx: &DenyContext<'_>,
    started: Instant,
) -> Response {
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let receipt = ActionReceiptV1 {
        schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: Uuid::now_v7().to_string(),
        ocsf_version: OCSF_VERSION.to_string(),
        class_uid: ctx.class_uid,
        trace_id: ctx.trace_ctx.trace_id.clone(),
        span_id: Some(ctx.trace_ctx.span_id.clone()),
        parent_span_id: ctx.trace_ctx.parent_span_id.clone(),
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.active_mode().as_str().to_string(),
        decision: ReceiptDecision::Deny,
        reason_code: "PAYLOAD_TOO_LARGE".to_string(),
        proxy_spiffe_id: state.config.proxy_spiffe_id.clone(),
        actor_spiffe_id: ctx.actor_spiffe_id.clone(),
        epoch_prefix: format_epoch_prefix(ctx.epoch_prefix),
        agent_checksum: ctx.agent_checksum.clone(),
        route_kind: ctx.route_kind.to_string(),
        method: ctx.method.to_string(),
        target_uri: ctx.target_uri.clone(),
        tool_name: ctx.tool_name.clone(),
        taint_c: ctx.taint_c,
        taint_i: ctx.taint_i,
        decision_latency_us: latency_us,
        http_status: StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
        spend_microusd: None,
        lineage_hex: None,
        chain_seq: None,
        prev_receipt_digest: None,
        sig: String::new(),
    };
    let signed = match state.receipt_logger.record(receipt) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::error!(error = %err, "failed persisting PAYLOAD_TOO_LARGE audit receipt");
            state
                .metrics
                .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
            None
        }
    };
    state.metrics.record_decision(
        ctx.route_kind,
        StatusCode::PAYLOAD_TOO_LARGE.as_u16(),
        ReceiptDecision::Deny,
        "PAYLOAD_TOO_LARGE",
        latency_us,
    );
    let body = json!({
        "error": "PAYLOAD_TOO_LARGE",
        "message": format!("request body exceeds {MAX_BODY_BYTES}-byte limit"),
        "receipt_id": signed.as_ref().map(|s| s.receipt.receipt_id.as_str()),
        "trace_id": signed.as_ref().map(|s| s.receipt.trace_id.as_str()),
    });
    let mut response = (StatusCode::PAYLOAD_TOO_LARGE, Json(body)).into_response();
    if let Some(rcpt) = signed {
        attach_header(&mut response, &H_RECEIPT_REF, &rcpt.receipt_ref);
    }
    attach_trace_headers(&mut response, &ctx.trace_ctx);
    response
}

async fn next_hyper_data_frame(
    body: &mut hyper::body::Incoming,
) -> Result<Option<Bytes>, ProxyError> {
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            ProxyError::UpstreamFailure(format!("failed reading upstream body: {e}"))
        })?;
        if let Ok(data) = frame.into_data() {
            if !data.is_empty() {
                return Ok(Some(data));
            }
        }
    }
    Ok(None)
}

/// Zero-copy single-frame bounded body collector for `hyper::body::Incoming`.
///
/// Returns the first `Bytes` frame directly with **0 `Vec` allocations and 0 `memcpy`** when the
/// response fits in a single HTTP/1.1 frame, while strictly enforcing `max_bytes` and draining
/// EOF so idle keep-alive sockets return cleanly to the `hyper-util` pool.
async fn read_bounded_hyper_body(
    mut body: hyper::body::Incoming,
    content_length: Option<u64>,
    max_bytes: usize,
) -> Result<Bytes, ProxyError> {
    if let Some(len) = content_length {
        match usize::try_from(len) {
            Ok(n) if n <= max_bytes => {}
            _ => {
                return Err(ProxyError::UpstreamFailure(format!(
                    "upstream response exceeds {max_bytes}-byte limit"
                )));
            }
        }
    }

    let Some(first) = next_hyper_data_frame(&mut body).await? else {
        return Ok(Bytes::new());
    };
    if first.len() > max_bytes {
        return Err(ProxyError::UpstreamFailure(format!(
            "upstream response exceeded {max_bytes}-byte limit"
        )));
    }
    if http_body::Body::is_end_stream(&body) {
        return Ok(first);
    }

    let Some(second) = next_hyper_data_frame(&mut body).await? else {
        return Ok(first);
    };
    let combined_len = first.len().saturating_add(second.len());
    if combined_len > max_bytes {
        return Err(ProxyError::UpstreamFailure(format!(
            "upstream response exceeded {max_bytes}-byte limit"
        )));
    }

    let initial_cap = content_length
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n <= max_bytes)
        .map_or(combined_len, |n| n.max(combined_len));
    let mut buf = Vec::with_capacity(initial_cap);
    buf.extend_from_slice(&first);
    buf.extend_from_slice(&second);

    while let Some(chunk) = next_hyper_data_frame(&mut body).await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ProxyError::UpstreamFailure(format!(
                "upstream response exceeded {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

async fn next_reqwest_nonempty_chunk(
    resp: &mut reqwest::Response,
) -> Result<Option<Bytes>, ProxyError> {
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ProxyError::UpstreamFailure(format!("failed reading upstream body: {e}")))?
    {
        if !chunk.is_empty() {
            return Ok(Some(chunk));
        }
    }
    Ok(None)
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, ProxyError> {
    let content_length = resp.content_length();
    if let Some(len) = content_length {
        match usize::try_from(len) {
            Ok(n) if n <= max_bytes => {}
            _ => {
                return Err(ProxyError::UpstreamFailure(format!(
                    "upstream response exceeds {max_bytes}-byte limit"
                )));
            }
        }
    }

    let Some(first) = next_reqwest_nonempty_chunk(&mut resp).await? else {
        return Ok(Bytes::new());
    };
    if first.len() > max_bytes {
        return Err(ProxyError::UpstreamFailure(format!(
            "upstream response exceeded {max_bytes}-byte limit"
        )));
    }
    // Zero-copy single-frame fast path: 0 Vec allocations, 0 memcpy!
    let Some(second) = next_reqwest_nonempty_chunk(&mut resp).await? else {
        return Ok(first);
    };
    let combined_len = first.len().saturating_add(second.len());
    if combined_len > max_bytes {
        return Err(ProxyError::UpstreamFailure(format!(
            "upstream response exceeded {max_bytes}-byte limit"
        )));
    }

    let initial_cap = content_length
        .and_then(|n| usize::try_from(n).ok())
        .filter(|&n| n <= max_bytes)
        .map_or(combined_len, |n| n.max(combined_len));
    let mut buf = Vec::with_capacity(initial_cap);
    buf.extend_from_slice(&first);
    buf.extend_from_slice(&second);

    while let Some(chunk) = next_reqwest_nonempty_chunk(&mut resp).await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ProxyError::UpstreamFailure(format!(
                "upstream response exceeded {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

fn extract_path_from_url(url: &str) -> String {
    let without_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    match without_scheme.find('/') {
        Some(idx) => without_scheme[idx..]
            .split('?')
            .next()
            .unwrap_or("/")
            .to_string(),
        None => "/".to_string(),
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[inline]
fn header_str_name<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[inline]
fn attach_header(response: &mut Response, name: &HeaderName, value: &str) {
    if let Ok(h_val) = HeaderValue::from_str(value) {
        response.headers_mut().insert(name.clone(), h_val);
    }
}

#[inline]
fn attach_trace_headers(response: &mut Response, trace_ctx: &TraceContext) {
    let tp = trace_ctx.outbound_traceparent_stack();
    if let Ok(hv) = HeaderValue::from_bytes(&tp) {
        response.headers_mut().insert(H_TRACEPARENT, hv);
    }
    attach_header(response, &H_TRACE_ID, &trace_ctx.trace_id);
}

fn record_shadow(
    state: &ProxyState,
    trace_id: &str,
    kind: ShadowFindingKind,
    route_kind: &str,
    target_uri: &str,
    detail: String,
) {
    state.record_shadow_finding(ShadowFinding {
        timestamp_ms: state.now_unix_ms(),
        trace_id: trace_id.to_string(),
        kind,
        route_kind: route_kind.to_string(),
        target_uri: target_uri.to_string(),
        detail,
    });
}

#[allow(clippy::too_many_arguments)]
async fn resolve_outbound_ssrf(
    state: &ProxyState,
    upstream_url: &str,
    allow_operator_pinned_literal: bool,
    enforce_egress_allow_domains: bool,
    route_kind: &str,
    method: &str,
    safe_target_uri: &str,
    trace_ctx: &TraceContext,
    started: Instant,
) -> Result<Option<PinnedOutboundTarget>, Response> {
    match state
        .ssrf_guard
        .resolve_and_validate_url(
            upstream_url,
            allow_operator_pinned_literal,
            enforce_egress_allow_domains,
        )
        .await
    {
        Ok(pinned) => Ok(Some(pinned)),
        Err(err) => {
            if state.active_mode() == ProxyMode::Enforce {
                let ctx =
                    DenyContext::minimal(route_kind, method, safe_target_uri, trace_ctx.clone());
                return Err(deny_response(state, &ctx, &err, started));
            }
            record_shadow(
                state,
                &trace_ctx.trace_id,
                ShadowFindingKind::SsrfBlocked,
                route_kind,
                safe_target_uri,
                err.to_string(),
            );
            Ok(None)
        }
    }
}

/// Sends an outbound plain `http://` request:
/// - For literal IP upstreams, uses the pooled `hyper_http_client` (`TCP_NODELAY`, `http1_writev`).
/// - For DNS-resolved hostnames, dials the exact verified `SocketAddr` directly with
///   `tokio::net::TcpStream::connect(pinned_addr)` so DNS is NEVER re-queried (zero TOCTOU rebinding!).
async fn send_http_request(
    state: &ProxyState,
    mut req: axum::http::Request<Full<Bytes>>,
    pinned: Option<&PinnedOutboundTarget>,
) -> Result<axum::http::Response<hyper::body::Incoming>, ProxyError> {
    if let Some(target) = pinned.filter(|p| !p.is_ip_literal) {
        let addr = target.primary_addr();
        let host_header = if target.port == 80 {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };
        if let Ok(hv) = HeaderValue::from_str(&host_header) {
            req.headers_mut().insert(axum::http::header::HOST, hv);
        }
        let origin_uri = req
            .uri()
            .path_and_query()
            .map_or("/", axum::http::uri::PathAndQuery::as_str);
        if let Ok(parsed_origin) = origin_uri.parse::<axum::http::Uri>() {
            *req.uri_mut() = parsed_origin;
        }
        let connect_fut = tokio::net::TcpStream::connect(addr);
        let stream = tokio::time::timeout(Duration::from_secs(5), connect_fut)
            .await
            .map_err(|_| {
                ProxyError::UpstreamFailure("pinned upstream connect timed out".to_string())
            })?
            .map_err(|e| {
                ProxyError::UpstreamFailure(format!("pinned upstream connect failed: {e}"))
            })?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let (mut sender, conn) = tokio::time::timeout(
            Duration::from_secs(5),
            hyper::client::conn::http1::handshake(io),
        )
        .await
        .map_err(|_| {
            ProxyError::UpstreamFailure("pinned upstream HTTP/1.1 handshake timed out".to_string())
        })?
        .map_err(|e| {
            ProxyError::UpstreamFailure(format!("pinned upstream HTTP/1.1 handshake failed: {e}"))
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        return tokio::time::timeout(HYPER_UPSTREAM_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| {
                ProxyError::UpstreamFailure("pinned upstream request timed out".to_string())
            })?
            .map_err(|e| ProxyError::UpstreamFailure(e.to_string()));
    }

    tokio::time::timeout(HYPER_UPSTREAM_TIMEOUT, state.hyper_http_client.request(req))
        .await
        .map_err(|_| ProxyError::UpstreamFailure("upstream request timed out".to_string()))?
        .map_err(|e| ProxyError::UpstreamFailure(e.to_string()))
}

fn observe_passthrough_receipt(
    state: &ProxyState,
    input: &L7EnforcementInput<'_>,
    started: Instant,
) -> L7EnforcementOutcome {
    let receipt_ref = enqueue_allow_receipt(
        state,
        &AllowReceiptInput {
            route_kind: input.route_kind,
            method: input.method,
            target_uri: input.target_uri,
            tool_name: Some(input.tool_name),
            trace_ctx: input.trace_ctx,
            actor_spiffe_id: None,
            epoch_prefix: 0,
            agent_checksum: None,
            taint_c: 0,
            taint_i: TAINT_I_SIGNED,
            http_status: 200,
            spend_microusd: None,
            lineage_hex: None,
            decision: ReceiptDecision::ShadowFinding,
            reason_code: "OBSERVE_SHADOW_PASSTHROUGH",
        },
        started,
    )
    .ok()
    .flatten();
    L7EnforcementOutcome {
        epoch_prefix: 0,
        authority_epoch_prefix: 0,
        compiled: None,
        lineage_hex: None,
        receipt_ref,
        declassified_body: None,
        declassifier_verified_digest: None,
    }
}

struct DenyContext<'a> {
    route_kind: &'a str,
    method: &'a str,
    target_uri: String,
    tool_name: Option<String>,
    trace_ctx: TraceContext,
    actor_spiffe_id: Option<String>,
    epoch_prefix: u64,
    agent_checksum: Option<String>,
    taint_c: u32,
    taint_i: u16,
    class_uid: u32,
}

impl<'a> DenyContext<'a> {
    fn minimal(
        route_kind: &'a str,
        method: &'a str,
        target_uri: &str,
        trace_ctx: TraceContext,
    ) -> Self {
        Self {
            route_kind,
            method,
            target_uri: target_uri.to_string(),
            tool_name: None,
            trace_ctx,
            actor_spiffe_id: None,
            epoch_prefix: 0,
            agent_checksum: None,
            taint_c: 0,
            taint_i: 0,
            class_uid: OCSF_CLASS_API_ACTIVITY,
        }
    }
}

struct AllowReceiptInput<'a> {
    route_kind: &'a str,
    method: &'a str,
    target_uri: &'a str,
    tool_name: Option<&'a str>,
    trace_ctx: &'a TraceContext,
    actor_spiffe_id: Option<&'a str>,
    epoch_prefix: u64,
    agent_checksum: Option<&'a str>,
    taint_c: u32,
    taint_i: u16,
    http_status: u16,
    spend_microusd: Option<u64>,
    lineage_hex: Option<&'a str>,
    decision: ReceiptDecision,
    reason_code: &'a str,
}

fn build_allow_receipt(
    state: &ProxyState,
    input: &AllowReceiptInput<'_>,
    started: Instant,
) -> (ActionReceiptV1, u64) {
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let receipt = ActionReceiptV1 {
        schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: Uuid::now_v7().to_string(),
        ocsf_version: OCSF_VERSION.to_string(),
        class_uid: OCSF_CLASS_API_ACTIVITY,
        trace_id: input.trace_ctx.trace_id.clone(),
        span_id: Some(input.trace_ctx.span_id.clone()),
        parent_span_id: input.trace_ctx.parent_span_id.clone(),
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.active_mode().as_str().to_string(),
        decision: input.decision,
        reason_code: input.reason_code.to_string(),
        proxy_spiffe_id: state.config.proxy_spiffe_id.clone(),
        actor_spiffe_id: input.actor_spiffe_id.map(ToString::to_string),
        epoch_prefix: format_epoch_prefix(input.epoch_prefix),
        agent_checksum: input.agent_checksum.map(ToString::to_string),
        route_kind: input.route_kind.to_string(),
        method: input.method.to_string(),
        target_uri: input.target_uri.to_string(),
        tool_name: input.tool_name.map(ToString::to_string),
        taint_c: input.taint_c,
        taint_i: input.taint_i,
        decision_latency_us: latency_us,
        http_status: input.http_status,
        spend_microusd: input.spend_microusd,
        lineage_hex: input.lineage_hex.map(ToString::to_string),
        chain_seq: None,
        prev_receipt_digest: None,
        sig: String::new(),
    };
    (receipt, latency_us)
}

/// Zero-Ed25519 async fast path for `ALLOW` / shadow-passthrough receipts where only
/// `X-Caplock-Receipt-Ref` is needed on the HTTP response critical path.
///
/// Surfaces [`ProxyError::AuditPersistenceFailure`] when `fail_closed_on_receipt_error` is enabled
/// and the audit journal cannot persist to disk.
fn enqueue_allow_receipt(
    state: &ProxyState,
    input: &AllowReceiptInput<'_>,
    started: Instant,
) -> Result<Option<String>, ProxyError> {
    let (receipt, latency_us) = build_allow_receipt(state, input, started);
    match state.receipt_logger.enqueue_with_ref(receipt) {
        Ok(rcpt_ref) => {
            state.metrics.record_decision(
                input.route_kind,
                input.http_status,
                input.decision,
                input.reason_code,
                latency_us,
            );
            Ok(Some(rcpt_ref))
        }
        Err(err @ ProxyError::AuditPersistenceFailure(_)) => {
            state
                .metrics
                .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
            state.metrics.record_decision(
                input.route_kind,
                err.http_status().as_u16(),
                ReceiptDecision::Deny,
                err.error_code(),
                latency_us,
            );
            Err(err)
        }
        Err(err) => {
            tracing::error!(error = %err, "failed enqueueing allow receipt");
            state
                .metrics
                .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
            state.metrics.record_decision(
                input.route_kind,
                input.http_status,
                input.decision,
                input.reason_code,
                latency_us,
            );
            Ok(None)
        }
    }
}

/// Synchronous barrier path for allow receipts that also need `signed.ocsf_sha256` immediately
/// (e.g., post-reconciliation spend cap breach triggering `ContainmentTrigger/v1`).
fn record_allow_receipt_sync(
    state: &ProxyState,
    input: &AllowReceiptInput<'_>,
    started: Instant,
) -> Result<Option<SignedActionReceipt>, ProxyError> {
    let (receipt, latency_us) = build_allow_receipt(state, input, started);
    match state.receipt_logger.record(receipt) {
        Ok(signed) => {
            state.metrics.record_decision(
                input.route_kind,
                input.http_status,
                input.decision,
                input.reason_code,
                latency_us,
            );
            Ok(Some(signed))
        }
        Err(err @ ProxyError::AuditPersistenceFailure(_)) => {
            state
                .metrics
                .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
            state.metrics.record_decision(
                input.route_kind,
                err.http_status().as_u16(),
                ReceiptDecision::Deny,
                err.error_code(),
                latency_us,
            );
            Err(err)
        }
        Err(err) => {
            tracing::error!(error = %err, "failed recording allow receipt synchronously");
            state
                .metrics
                .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
            state.metrics.record_decision(
                input.route_kind,
                input.http_status,
                input.decision,
                input.reason_code,
                latency_us,
            );
            Ok(None)
        }
    }
}

fn record_deny_receipt(
    state: &ProxyState,
    ctx: &DenyContext<'_>,
    err: &ProxyError,
    started: Instant,
) -> Option<SignedActionReceipt> {
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let http_status = err.http_status().as_u16();
    let reason_code = err.error_code();
    let receipt = ActionReceiptV1 {
        schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: Uuid::now_v7().to_string(),
        ocsf_version: OCSF_VERSION.to_string(),
        class_uid: ctx.class_uid,
        trace_id: ctx.trace_ctx.trace_id.clone(),
        span_id: Some(ctx.trace_ctx.span_id.clone()),
        parent_span_id: ctx.trace_ctx.parent_span_id.clone(),
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.active_mode().as_str().to_string(),
        decision: ReceiptDecision::Deny,
        reason_code: reason_code.to_string(),
        proxy_spiffe_id: state.config.proxy_spiffe_id.clone(),
        actor_spiffe_id: ctx.actor_spiffe_id.clone(),
        epoch_prefix: format_epoch_prefix(ctx.epoch_prefix),
        agent_checksum: ctx.agent_checksum.clone(),
        route_kind: ctx.route_kind.to_string(),
        method: ctx.method.to_string(),
        target_uri: ctx.target_uri.clone(),
        tool_name: ctx.tool_name.clone(),
        taint_c: ctx.taint_c,
        taint_i: ctx.taint_i,
        decision_latency_us: latency_us,
        http_status,
        spend_microusd: None,
        lineage_hex: None,
        chain_seq: None,
        prev_receipt_digest: None,
        sig: String::new(),
    };
    state.metrics.record_decision(
        ctx.route_kind,
        http_status,
        ReceiptDecision::Deny,
        reason_code,
        latency_us,
    );
    match state.receipt_logger.record(receipt) {
        Ok(signed) => Some(signed),
        Err(persist_err) => {
            tracing::error!(error = %persist_err, "failed persisting deny audit receipt");
            state
                .metrics
                .set_receipt_write_errors_total(state.receipt_logger.write_error_count());
            None
        }
    }
}

fn deny_response(
    state: &ProxyState,
    ctx: &DenyContext<'_>,
    err: &ProxyError,
    started: Instant,
) -> Response {
    let signed = record_deny_receipt(state, ctx, err, started);
    build_error_response(err, signed.as_ref(), Some(&ctx.trace_ctx))
}

fn build_error_response(
    err: &ProxyError,
    signed: Option<&SignedActionReceipt>,
    trace_ctx: Option<&TraceContext>,
) -> Response {
    let status = err.http_status();
    let body = json!({
        "error": err.error_code(),
        "message": err.to_string(),
        "receipt_id": signed.map(|s| s.receipt.receipt_id.as_str()),
        "trace_id": signed.map(|s| s.receipt.trace_id.as_str()),
    });
    let mut response = (status, Json(body)).into_response();
    if let ProxyError::VelocityLimitExceeded { retry_after_ms, .. } = err {
        let retry_after_secs = retry_after_ms.div_ceil(1_000).max(1);
        attach_header(&mut response, &H_RETRY_AFTER, &retry_after_secs.to_string());
    }
    if let Some(rcpt) = signed {
        attach_header(&mut response, &H_RECEIPT_REF, &rcpt.receipt_ref);
    }
    if let Some(tc) = trace_ctx {
        attach_trace_headers(&mut response, tc);
    }
    response
}

fn fallback_ocsf_sha256() -> String {
    format!(
        "sha256:{}",
        hex::encode(Sha256::digest(b"caplock-ocsf-fallback"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use caplock_taint::LINEAGE_HEADER_NAME;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ssrf_forward_target_exhaustive_matrix() {
        let ipv4_allowlist = vec!["http://127.0.0.1:8080".to_string()];
        let domain_allowlist = vec!["https://api.example.com".to_string()];
        let scoped_allowlist = vec!["https://api.example.com/public".to_string()];
        let ipv6_allowlist = vec!["http://[::1]:8080".to_string()];

        // Legitimate matches normalize cleanly
        assert_eq!(
            validate_forward_target("http://127.0.0.1:8080/status", &ipv4_allowlist)
                .expect("exact ipv4"),
            "http://127.0.0.1:8080/status"
        );
        assert_eq!(
            validate_forward_target("HTTPS://API.EXAMPLE.COM:443/v1", &domain_allowlist)
                .expect("normalized uppercase"),
            "https://api.example.com/v1"
        );
        assert_eq!(
            validate_forward_target("https://api.example.com/public/items", &scoped_allowlist)
                .expect("path-scoped"),
            "https://api.example.com/public/items"
        );
        assert_eq!(
            validate_forward_target("http://[::1]:8080/ok", &ipv6_allowlist)
                .expect("explicit ipv6 allowlist"),
            "http://[::1]:8080/ok"
        );

        // IPv6, IPv4-mapped IPv6, and unbracketed IPv6 against IPv4 allowlist
        for bad in [
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://::1:8080/",
            "http://[::1/",
        ] {
            assert!(
                validate_forward_target(bad, &ipv4_allowlist).is_err(),
                "must reject IPv6 SSRF `{bad}`"
            );
        }

        // Userinfo bypasses
        for bad in [
            "http://127.0.0.1:8080@evil.com/",
            "http://user:pass@127.0.0.1:8080/",
            "http://:@127.0.0.1:8080/",
            "https://api.example.com@evil.com/v1",
            "https://user:pass@api.example.com/v1",
        ] {
            assert!(
                validate_forward_target(bad, &domain_allowlist).is_err(),
                "must reject userinfo `{bad}`"
            );
            assert!(
                validate_forward_target(bad, &ipv4_allowlist).is_err(),
                "must reject userinfo `{bad}`"
            );
        }

        // Non-HTTP schemes (including uppercase)
        for bad in [
            "file:///etc/passwd",
            "FILE:///etc/passwd",
            "gopher://127.0.0.1:70/",
            "ftp://api.example.com/file",
            "javascript:alert(1)",
            "data:text/plain,hello",
        ] {
            assert!(
                validate_forward_target(bad, &domain_allowlist).is_err(),
                "must reject non-HTTP scheme `{bad}`"
            );
            assert!(
                validate_forward_target(bad, &[]).is_err(),
                "must reject non-HTTP scheme `{bad}` with empty allowlist"
            );
        }

        // Uppercase scheme downgrade, port confusion, trailing dot, subdomain confusion
        for bad in [
            "HTTP://api.example.com/v1",
            "HTTPS://evil.example.com/v1",
            "https://api.example.com:8443/v1",
            "https://api.example.com:4430/v1",
            "https://api.example.com./v1",
            "https://api.example.com.evil.com/v1",
            "https://sub.api.example.com/v1",
            "https://evil-api.example.com/v1",
        ] {
            assert!(
                validate_forward_target(bad, &domain_allowlist).is_err(),
                "must reject host/port/scheme confusion `{bad}`"
            );
        }
        for bad in [
            "http://127.0.0.1:80800/status",
            "http://127.0.0.1:808/status",
            "http://127.0.0.1:80/status",
            "http://127.0.0.1/status",
        ] {
            assert!(
                validate_forward_target(bad, &ipv4_allowlist).is_err(),
                "must reject port confusion `{bad}`"
            );
        }

        // Path-scoped traversal & prefix boundary confusion
        for bad in [
            "https://api.example.com/public/../admin",
            "https://api.example.com/public/%2e%2e/admin",
            "https://api.example.com/public/%2fadmin",
            "https://api.example.com/public2/items",
            "https://api.example.com/public\\@evil.com",
        ] {
            assert!(
                validate_forward_target(bad, &scoped_allowlist).is_err(),
                "must reject path-scoped bypass `{bad}`"
            );
        }

        // Empty, whitespace, CRLF, control chars, fragment
        for bad in [
            "",
            "   ",
            "http://127.0.0.1:8080/a\r\nX-Injected: 1",
            "http://127.0.0.1:8080/a\nb",
            "http://127.0.0.1:8080/a b",
            "http://127.0.0.1:8080/status#frag",
            "http://127.0.0.1:8080/status%0d%0a",
        ] {
            assert!(
                validate_forward_target(bad, &ipv4_allowlist).is_err(),
                "must reject malformed/CRLF URL `{bad}`"
            );
        }

        // Empty allowlist still blocks loopback, private, link-local, CGNAT, IPv6 ULA/LL/mapped
        for internal in [
            "http://127.0.0.1:8080/",
            "http://localhost:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.1/",
            "http://0.0.0.0/",
            "http://[::1]:8080/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
        ] {
            assert!(
                validate_forward_target(internal, &[]).is_err(),
                "empty allowlist must block internal address `{internal}`"
            );
        }
    }

    #[test]
    fn incoming_header_smuggling_duplicates_and_baggage_edge_cases_rejected() {
        // Duplicate single-valued security headers
        for dup_name in [
            LINEAGE_HEADER_NAME,
            HEADER_CAPTOKEN,
            HEADER_EBDP,
            HEADER_UPSTREAM,
            "host",
            "authorization",
        ] {
            let mut hm = HeaderMap::new();
            let hn = HeaderName::from_bytes(dup_name.as_bytes()).expect("hdr name");
            hm.append(hn.clone(), HeaderValue::from_static("first"));
            hm.append(hn, HeaderValue::from_static("second"));
            assert!(
                validate_incoming_headers(&hm, false).is_err(),
                "duplicate `{dup_name}` must fail closed"
            );
        }

        // Conflicting X-Caplock-Token and Authorization: CapToken
        let mut conflict = HeaderMap::new();
        conflict.insert(
            HeaderName::from_static("x-caplock-token"),
            HeaderValue::from_static("tokA"),
        );
        conflict.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("CapToken tokB"),
        );
        assert!(validate_incoming_headers(&conflict, false).is_err());

        // Transfer-Encoding + Content-Length smuggling
        let mut te_cl = HeaderMap::new();
        te_cl.insert(
            HeaderName::from_static("transfer-encoding"),
            HeaderValue::from_static("chunked"),
        );
        te_cl.insert(
            HeaderName::from_static("content-length"),
            HeaderValue::from_static("42"),
        );
        assert!(validate_incoming_headers(&te_cl, false).is_err());

        // Hop-by-hop Connection stripping X-Caplock-Token or baggage
        let mut conn_smuggle = HeaderMap::new();
        conn_smuggle.insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("keep-alive, X-Caplock-Token"),
        );
        assert!(validate_incoming_headers(&conn_smuggle, false).is_err());

        // Proxy-Authorization rejected on non-LLM routes
        let mut proxy_auth = HeaderMap::new();
        proxy_auth.insert(
            HeaderName::from_static("proxy-authorization"),
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        assert!(validate_incoming_headers(&proxy_auth, false).is_err());

        // Duplicate caplock-lineage across two baggage headers
        let mut dup_baggage = HeaderMap::new();
        dup_baggage.append(
            HeaderName::from_static("baggage"),
            HeaderValue::from_static("tenant=a, caplock-lineage=00000000000000000000000000000000"),
        );
        dup_baggage.append(
            HeaderName::from_static("baggage"),
            HeaderValue::from_static("CAPLOCK-LINEAGE=11111111111111111111111111111111"),
        );
        assert!(validate_incoming_headers(&dup_baggage, false).is_err());

        // merge_w3c_baggage strips uppercase CAPLOCK-LINEAGE and control-char members
        let hex = "0194b8f27c417e200000000b0009b74b";
        let merged = merge_w3c_baggage(
            Some("tenant=acme, CAPLOCK-LINEAGE=deadbeef, bad=a\r\nb, env=prod"),
            hex,
        );
        assert!(merged.starts_with(&format!("caplock-lineage={hex}")));
        assert!(merged.contains("tenant=acme"));
        assert!(merged.contains("env=prod"));
        assert!(!merged.contains("deadbeef"));
        assert!(!merged.contains('\r'));
    }

    #[test]
    fn secret_scrubbing_and_uri_redaction_remove_vault_and_query_keys() {
        let scrubbed = scrub_secret_bytes(
            Bytes::from_static(b"err: key sk-vault-999 echoed twice sk-vault-999!"),
            Some("sk-vault-999"),
        );
        assert_eq!(
            scrubbed.as_ref(),
            b"err: key [REDACTED] echoed twice [REDACTED]!"
        );
        assert_eq!(
            scrub_secret_str("failed with sk-vault-999", Some("sk-vault-999")),
            "failed with [REDACTED]"
        );

        let redacted = redact_uri_secrets(
            "https://api.example.com/v1?model=gpt-5&api_key=sk-proj-secret123456&key=AIzaSy123456789",
        );
        assert!(redacted.contains("model=gpt-5"));
        assert!(redacted.contains("api_key=[REDACTED]"));
        assert!(redacted.contains("key=[REDACTED]"));
        assert!(!redacted.contains("sk-proj-secret123456"));
        assert!(!redacted.contains("AIzaSy123456789"));
    }
}
