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

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{DefaultBodyLimit, OriginalUri, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use caplock_epoch::{
    format_epoch_prefix, parse_epoch_prefix_hex, CanarySurface, CheatEnforcementContext,
    ContainmentTriggerReason, EpochRevocationFrameV1, LeaseTier, RevocationReasonCode,
    FRAME_FLAG_PROPAGATE_BULKHEAD, FRAME_FLAG_TIER0_FAIL_CLOSED,
};
use caplock_taint::{
    parse_http_header, LineageTaintV1, TaintLabel, ToolInvocationRequest, FLAG_CANARY_ON,
    FLAG_EBDP_OK, FLAG_OOB_SEAL, LINEAGE_BAGGAGE_KEY, LINEAGE_HEADER_NAME, TAINT_C_CLEAN,
    TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
};
use caplock_token::{
    verify_ebdp_permit, AuthorizationQuery, CapToken, ContextClass, EbdpCallBinding, EbdpPermit,
    SpiffeId, TokenError,
};
use intentseal_verify::canonicalize_jcs_value;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit_mcp::looks_like_static_secret;
use crate::budget::{estimate_llm_tokens, extract_llm_usage};
use crate::error::ProxyError;
use crate::receipts::{
    generate_trace_id, ActionReceiptV1, ReceiptDecision, SignedActionReceipt,
    ACTION_RECEIPT_SCHEMA_V1, OCSF_CLASS_API_ACTIVITY, OCSF_CLASS_AUTHENTICATION, OCSF_VERSION,
    RECEIPT_REF_HEADER_NAME,
};
use crate::state::{ProxyMode, ProxyState, ShadowFinding, ShadowFindingKind};
use crate::uds::{
    emit_containment_trigger, emit_signed_containment_trigger, spawn_kill_signal_listener,
    UdsControlHandle,
};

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

/// Maximum HTTP request and upstream response body size enforced by `caplock-proxy` (`8 MiB`).
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MANDATE_ROOT_MASK: u64 = !0xFFFF_u64;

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
        let server_task = tokio::spawn(async move {
            let serve = axum::serve(listener, router).with_graceful_shutdown(async move {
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

    /// Gracefully shuts down both the HTTP reverse proxy and the UDS control listener.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.server_task.await;
        if let Some(uds) = self.uds_handle {
            uds.shutdown().await;
        }
    }
}

/// Constructs the Axum [`Router`] for all CAPLOCK L7 proxy routes.
pub fn build_router(state: Arc<ProxyState>) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/_caplock/status", get(handle_status))
        .route("/_caplock/receipts", get(handle_receipts))
        .route("/_caplock/findings", get(handle_findings))
        .route("/mcp", post(handle_mcp_root))
        .route("/mcp/{*path}", post(handle_mcp_path))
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
    let lease = state.cap_lease.snapshot();
    Json(json!({
        "mode": state.config.mode.as_str(),
        "proxy_spiffe_id": state.config.proxy_spiffe_id,
        "revoked_prefixes": state.epoch_tree.revoked_prefix_count(),
        "epoch_merkle_root": hex::encode(state.epoch_tree.merkle_root()),
        "lease": {
            "last_heartbeat_ms": lease.last_heartbeat_ms,
            "last_tenant_epoch": lease.last_tenant_epoch,
            "heartbeats_accepted": lease.heartbeats_accepted,
            "policy": lease.policy,
        },
        "receipts_recorded": state.receipt_logger.len(),
        "shadow_findings": state.shadow_findings().len(),
        "total_spend_microusd": state.spend_ledger.total_spend_microusd(),
        "canaries_armed": state.cheat_tripwire.canary_count(),
    }))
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
// MCP JSON-RPC Proxy Implementation
// ============================================================================

#[allow(clippy::too_many_lines)]
async fn process_mcp_request(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    subpath: Option<String>,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let trace_id = extract_trace_id(&headers);

    if let Err(err) = validate_incoming_headers(&headers, false) {
        return deny_response(
            &state,
            &DenyContext::minimal("mcp", "POST", "/mcp", trace_id),
            &err,
            started,
        );
    }

    if let Some(ref sp) = subpath {
        if has_unsafe_path_segments(sp) {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", "/mcp", trace_id),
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
                &DenyContext::minimal("mcp", "POST", "/mcp", trace_id),
                &ProxyError::BadRequest(format!("invalid MCP JSON-RPC payload: {e}")),
                started,
            );
        }
    };

    if !rpc_json.is_object() {
        return deny_response(
            &state,
            &DenyContext::minimal("mcp", "POST", "/mcp", trace_id),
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
            &DenyContext::minimal("mcp", "POST", "/mcp", trace_id),
            &ProxyError::BadRequest(
                "MCP JSON-RPC payload missing non-empty string `method`".to_string(),
            ),
            started,
        );
    };

    let mcp_server_uri = header_str(&headers, HEADER_MCP_SERVER).map_or_else(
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
                &DenyContext::minimal("mcp", "POST", &mcp_server_uri, trace_id),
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
            trace_id,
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
        trace_id,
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
    trace_id: String,
    started: Instant,
) -> Response {
    let mut actor_spiffe_id = None;
    let mut epoch_prefix = 0_u64;
    let mut agent_checksum = None;

    if let Some(raw_token) = extract_captoken_header(&headers) {
        match verify_token_identity_only(&state, raw_token, &headers) {
            Ok((tok, spiffe, chk, ep)) => {
                if let Some(rec) = check_revoked_prefix(&state, tok.authority.epoch_prefix, ep) {
                    let err = ProxyError::RevokedEpoch {
                        epoch_prefix: format_epoch_prefix(ep),
                        reason: format!("{:?}", rec.reason_code),
                    };
                    if state.config.mode == ProxyMode::Enforce {
                        let ctx = DenyContext {
                            route_kind: "mcp",
                            method: "POST",
                            target_uri: mcp_server_uri.to_string(),
                            tool_name: Some("tools/list".to_string()),
                            trace_id,
                            actor_spiffe_id: Some(spiffe),
                            epoch_prefix: ep,
                            agent_checksum: Some(chk),
                            taint_c: 0,
                            taint_i: 0,
                            class_uid: OCSF_CLASS_AUTHENTICATION,
                        };
                        return deny_response(&state, &ctx, &err, started);
                    }
                    record_shadow(
                        &state,
                        &trace_id,
                        ShadowFindingKind::RevokedEpoch,
                        "mcp",
                        mcp_server_uri,
                        err.to_string(),
                    );
                }
                let _ = tok;
                actor_spiffe_id = Some(spiffe);
                agent_checksum = Some(chk);
                epoch_prefix = ep;
            }
            Err(err) => {
                if state.config.mode == ProxyMode::Enforce {
                    let ctx = DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id);
                    return deny_response(&state, &ctx, &err, started);
                }
                record_shadow(
                    &state,
                    &trace_id,
                    ShadowFindingKind::InvalidCapToken,
                    "mcp",
                    mcp_server_uri,
                    err.to_string(),
                );
            }
        }
    } else if headers.get(axum::http::header::AUTHORIZATION).is_none() {
        record_shadow(
            &state,
            &trace_id,
            ShadowFindingKind::UnauthenticatedMcp,
            "mcp",
            mcp_server_uri,
            format!("unauthenticated MCP tools/list access to {mcp_server_uri}"),
        );
    }

    if let Some(hit) = scan_headers_for_cheat(&state, &headers) {
        if let Some(resp) = handle_cheat_hit(
            &state,
            hit,
            epoch_prefix,
            actor_spiffe_id.as_deref().unwrap_or(mcp_server_uri),
            agent_checksum.as_deref(),
            "mcp",
            "POST",
            mcp_server_uri,
            Some("tools/list"),
            &trace_id,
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
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                &ProxyError::from(e),
                started,
            );
        }
    };

    let upstream_resp = match state
        .http_client
        .post(upstream_url)
        .header("content-type", "application/json")
        .body(canonical_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                &ProxyError::UpstreamFailure(e.to_string()),
                started,
            );
        }
    };

    let status = upstream_resp.status();
    let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                &err,
                started,
            );
        }
    };

    let resp_json: Value = match serde_json::from_slice(&resp_bytes) {
        Ok(v) => v,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                &ProxyError::UpstreamFailure(format!("upstream MCP tools/list non-JSON: {e}")),
                started,
            );
        }
    };

    if let Ok(resp_str) = std::str::from_utf8(&resp_bytes) {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_str(resp_str, CanarySurface::McpResponse)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                epoch_prefix,
                actor_spiffe_id.as_deref().unwrap_or(mcp_server_uri),
                agent_checksum.as_deref(),
                "mcp",
                "POST",
                mcp_server_uri,
                Some("tools/list"),
                &trace_id,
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
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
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
        let guard = state.mcp_pins.read();
        guard
            .as_ref()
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

        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "mcp",
                method: "POST",
                target_uri: mcp_server_uri.to_string(),
                tool_name: Some("tools/list".to_string()),
                trace_id,
                actor_spiffe_id: actor_spiffe_id.clone(),
                epoch_prefix,
                agent_checksum,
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
            let spiffe = actor_spiffe_id.as_deref().unwrap_or(mcp_server_uri);
            let _ = emit_containment_trigger(
                &state,
                epoch_prefix,
                spiffe,
                0,
                ContainmentTriggerReason::ManifestDrift,
                &ocsf_sha,
            )
            .await;

            return build_error_response(&proxy_err, signed.as_ref());
        }

        record_shadow(
            &state,
            &trace_id,
            shadow_kind,
            "mcp",
            mcp_server_uri,
            proxy_err.to_string(),
        );
    }

    let signed = record_allow_receipt(
        &state,
        &AllowReceiptInput {
            route_kind: "mcp",
            method: "POST",
            target_uri: mcp_server_uri,
            tool_name: Some("tools/list"),
            trace_id: &trace_id,
            actor_spiffe_id: actor_spiffe_id.as_deref(),
            epoch_prefix,
            agent_checksum: agent_checksum.as_deref(),
            taint_c: 0,
            taint_i: 0,
            http_status: status.as_u16(),
            spend_microusd: None,
            lineage_hex: None,
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW",
        },
        started,
    );

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        resp_bytes,
    )
        .into_response();
    attach_header(&mut response, HEADER_MANIFEST_DIGEST, &observed_digest);
    if let Some(ref rcpt) = signed {
        attach_header(&mut response, RECEIPT_REF_HEADER_NAME, &rcpt.receipt_ref);
    }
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
    trace_id: String,
    started: Instant,
) -> Response {
    let (raw_tool_name, arguments) = if rpc_method == "tools/call" {
        let Some(params_obj) = rpc_json.get("params").and_then(Value::as_object) else {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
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
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                &ProxyError::BadRequest(
                    "MCP tools/call requires a non-empty string `params.name`".to_string(),
                ),
                started,
            );
        };
        let args = match params_obj.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                    &ProxyError::BadRequest(
                        "MCP tools/call `params.arguments` must be a JSON object".to_string(),
                    ),
                    started,
                );
            }
        };
        (name, args)
    } else {
        let params_val = match rpc_json.get("params") {
            None | Some(Value::Null) => json!({}),
            Some(v @ (Value::Object(_) | Value::Array(_))) => v.clone(),
            Some(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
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
    if let Some(header_tool) = header_str(&headers, HEADER_TOOL) {
        if header_tool != derived_tool_name && header_tool != raw_tool_name {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TOOL}` header `{header_tool}` does not match MCP JSON-RPC tool `{derived_tool_name}`"
                )),
                started,
            );
        }
    }
    let tool_name = derived_tool_name;

    if let Some(header_target) = header_str(&headers, HEADER_TARGET_URI) {
        if header_target != mcp_server_uri {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", mcp_server_uri, trace_id),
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
        canonical_args: &arguments,
        full_json_body: Some(rpc_json),
        raw_body: Some(raw_body.as_ref()),
        payload_bytes: arguments.to_string().len(),
        trace_id: &trace_id,
    };

    let enforced = match enforce_l7_pipeline(&state, &headers, &eval_req, started).await {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };

    let canonical_body = match canonicalize_jcs_value(rpc_json) {
        Ok(s) => s,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", &target_uri, trace_id),
                &ProxyError::from(e),
                started,
            );
        }
    };

    let mut req_builder = state
        .http_client
        .post(upstream_url)
        .header("content-type", "application/json");
    req_builder = stamp_lineage_headers(
        req_builder,
        &headers,
        enforced.lineage_hex.as_deref(),
        enforced.receipt_ref.as_deref(),
        &trace_id,
    );

    let upstream_resp = match req_builder.body(canonical_body).send().await {
        Ok(r) => r,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", &target_uri, trace_id),
                &ProxyError::UpstreamFailure(e.to_string()),
                started,
            );
        }
    };

    let status = upstream_resp.status();
    let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("mcp", "POST", &target_uri, trace_id),
                &err,
                started,
            );
        }
    };

    // Passive CHeaT canary scan on upstream MCP response payload
    if let Ok(resp_str) = std::str::from_utf8(&resp_bytes) {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_str(resp_str, CanarySurface::McpResponse)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                enforced.epoch_prefix,
                enforced
                    .actor_spiffe_id
                    .as_deref()
                    .unwrap_or(mcp_server_uri),
                enforced.agent_checksum.as_deref(),
                "mcp",
                "POST",
                &target_uri,
                Some(&tool_name),
                &trace_id,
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
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        resp_bytes,
    )
        .into_response();
    if let Some(ref lineage) = enforced.lineage_hex {
        attach_header(&mut response, LINEAGE_HEADER_NAME, lineage);
    }
    if let Some(ref rcpt_ref) = enforced.receipt_ref {
        attach_header(&mut response, RECEIPT_REF_HEADER_NAME, rcpt_ref);
    }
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
    let trace_id = extract_trace_id(&headers);

    if let Err(err) = validate_incoming_headers(&headers, true) {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", upstream_path, trace_id),
            &err,
            started,
        );
    }

    if has_unsafe_path_segments(upstream_path) {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", upstream_path, trace_id),
            &ProxyError::BadRequest("LLM path contains illegal traversal segment".to_string()),
            started,
        );
    }

    let target_uri = match resolve_llm_upstream_url(&state, provider, upstream_path, query) {
        Ok(u) => u,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", upstream_path, trace_id),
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
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: safe_target_uri.clone(),
                tool_name: Some(format!("llm:{provider}")),
                trace_id,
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
            &trace_id,
            ShadowFindingKind::StaticLlmKeyLeaked,
            "llm",
            &safe_target_uri,
            err.to_string(),
        );
    }

    // Reject duplicate `Authorization` headers once static key leaks have been checked.
    if headers.get_all("authorization").iter().count() > 1 {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
            &ProxyError::BadRequest("duplicate `authorization` header is forbidden".to_string()),
            started,
        );
    }

    let req_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
                &ProxyError::BadRequest(format!("invalid LLM JSON body: {e}")),
                started,
            );
        }
    };

    if !req_json.is_object() {
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
            &ProxyError::BadRequest("LLM JSON payload must be a JSON object".to_string()),
            started,
        );
    }

    // 2. Authenticate caller via SPIFFE / CapToken + EpochTree + CapLease.
    let model_name = req_json
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let derived_tool_name = format!("llm:{provider}:{model_name}");
    if let Some(header_tool) = header_str(&headers, HEADER_TOOL) {
        if header_tool != derived_tool_name {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TOOL}` header `{header_tool}` does not match LLM route `{derived_tool_name}`"
                )),
                started,
            );
        }
    }
    let tool_name = derived_tool_name;

    let (epoch_prefix, actor_spiffe_id, agent_checksum, cap_max_spend, has_oob_seal, taint_label) =
        match authenticate_llm_caller(
            &state,
            &headers,
            &tool_name,
            &safe_target_uri,
            &trace_id,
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
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: safe_target_uri.clone(),
                tool_name: Some(tool_name.clone()),
                trace_id,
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
            return build_error_response(&err, signed.as_ref());
        }
        record_shadow(
            &state,
            &trace_id,
            ShadowFindingKind::TaintViolation,
            "llm",
            &safe_target_uri,
            err.to_string(),
        );
    }

    // 3. Passive CHeaT canary scan across headers and prompt JSON.
    if let Some(hit) = scan_headers_for_cheat(&state, &headers)
        .or_else(|| {
            state
                .cheat_tripwire
                .scan_json(&req_json, CanarySurface::PromptContext)
        })
        .or_else(|| {
            std::str::from_utf8(&body).ok().and_then(|s| {
                state
                    .cheat_tripwire
                    .scan_str(s, CanarySurface::PromptContext)
            })
        })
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
            &trace_id,
            started,
        )
        .await
        {
            return resp;
        }
    }

    // 4. Hard per-lineage USD / token / loop spend circuit breaker (pre-flight reservation).
    // Client-supplied estimate hints must be valid non-negative integers and may ONLY raise
    // (never lower) deterministic token pricing.
    let (est_in, est_out) = estimate_llm_tokens(&req_json, body.len());
    let pricing = state.spend_ledger.pricing_for_model(&model_name);
    let computed_microusd = pricing.compute_microusd(est_in, est_out);
    let est_microusd = if let Some(raw_hint) = header_str(&headers, HEADER_ESTIMATED_COST_MICROUSD)
    {
        match raw_hint.parse::<u64>() {
            Ok(hint) => computed_microusd.max(hint),
            Err(_) => {
                return deny_response(
                    &state,
                    &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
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

    let reservation = match state.spend_ledger.check_and_reserve(
        epoch_prefix,
        est_microusd,
        est_tokens,
        cap_max_spend,
    ) {
        Ok(res) => Some(res),
        Err(err) => {
            if state.config.mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: "llm",
                    method: "POST",
                    target_uri: safe_target_uri.clone(),
                    tool_name: Some(tool_name.clone()),
                    trace_id,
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
                return build_error_response(&err, signed.as_ref());
            }
            record_shadow(
                &state,
                &trace_id,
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
    if vault_cred.is_none() && state.config.mode == ProxyMode::Enforce {
        if let Some(res) = reservation {
            state.spend_ledger.release_reservation(res);
        }
        return deny_response(
            &state,
            &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
            &ProxyError::MissingVaultCredential(provider.to_string()),
            started,
        );
    }

    // 6. Canonicalize structured JSON-RPC / tool-call IPC via RFC 8785 JCS.
    let outbound_body = if state.config.canonicalize_llm_tool_ipc {
        match canonicalize_jcs_value(&req_json) {
            Ok(jcs) => Bytes::from(jcs.into_bytes()),
            Err(e) => {
                if let Some(res) = reservation {
                    state.spend_ledger.release_reservation(res);
                }
                return deny_response(
                    &state,
                    &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
                    &ProxyError::from(e),
                    started,
                );
            }
        }
    } else {
        body
    };

    // 7. Stamp verified 16-byte X-Caplock-Lineage + W3C baggage + vaulted key and forward upstream.
    let cap_bits = build_lineage_cap_bits(&state, has_oob_seal, false);
    let lineage = LineageTaintV1::from_label(epoch_prefix, taint_label, cap_bits);
    let lineage_hex = lineage.encode_hex(&state.config.lineage_session_key);

    let scrub_secret = vault_cred
        .as_ref()
        .filter(|c| !c.secret_str().is_empty())
        .map(|c| Zeroizing::new(c.secret_str().to_string()));

    let mut req_builder = state
        .http_client
        .post(&target_uri)
        .header("content-type", "application/json");
    if let Some(cred) = vault_cred {
        let header_val = cred.formatted_header_value();
        req_builder = req_builder.header(cred.header_name.as_str(), header_val.as_str());
    }
    req_builder = stamp_lineage_headers(req_builder, &headers, Some(&lineage_hex), None, &trace_id);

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
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
                &ProxyError::UpstreamFailure(safe_msg),
                started,
            );
        }
    };

    let status = upstream_resp.status();
    let raw_resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            if let Some(res) = reservation {
                state.spend_ledger.release_reservation(res);
            }
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &safe_target_uri, trace_id),
                &err,
                started,
            );
        }
    };

    // Scrub any accidentally echoed vaulted API key from upstream LLM response bytes.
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
    if let Ok(resp_str) = std::str::from_utf8(&resp_bytes) {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_str(resp_str, CanarySurface::PromptContext)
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
                &trace_id,
                started,
            )
            .await
            {
                return resp;
            }
        }
    }

    let signed = record_allow_receipt(
        &state,
        &AllowReceiptInput {
            route_kind: "llm",
            method: "POST",
            target_uri: &safe_target_uri,
            tool_name: Some(&tool_name),
            trace_id: &trace_id,
            actor_spiffe_id: actor_spiffe_id.as_deref(),
            epoch_prefix,
            agent_checksum: agent_checksum.as_deref(),
            taint_c: taint_label.taint_c,
            taint_i: taint_label.taint_i,
            http_status: status.as_u16(),
            spend_microusd: Some(billed_microusd),
            lineage_hex: Some(&lineage_hex),
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW",
        },
        started,
    );

    if breached_after_reconcile && state.config.mode == ProxyMode::Enforce {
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
    }

    let mut response = (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        resp_bytes,
    )
        .into_response();
    attach_header(&mut response, LINEAGE_HEADER_NAME, &lineage_hex);
    attach_header(
        &mut response,
        HEADER_SPEND_MICROUSD,
        &billed_microusd.to_string(),
    );
    if let Some(ref rcpt) = signed {
        attach_header(&mut response, RECEIPT_REF_HEADER_NAME, &rcpt.receipt_ref);
    }
    response
}

type LlmCallerAuth = (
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
    trace_id: &str,
    started: Instant,
) -> Result<LlmCallerAuth, Response> {
    let Some(raw_token) = extract_captoken_header(headers) else {
        if state.config.mode == ProxyMode::Enforce {
            return Err(deny_response(
                state,
                &DenyContext::minimal("llm", "POST", target_uri, trace_id.to_string()),
                &ProxyError::MissingCapToken,
                started,
            ));
        }
        record_shadow(
            state,
            trace_id,
            ShadowFindingKind::MissingCapToken,
            "llm",
            target_uri,
            "LLM inference request lacked CapToken".to_string(),
        );
        return Ok((0, None, None, None, false, TaintLabel::clean_signed()));
    };

    let (token, spiffe, checksum, epoch_prefix) =
        match verify_token_identity_only(state, raw_token, headers) {
            Ok(v) => v,
            Err(err) => {
                if state.config.mode == ProxyMode::Enforce {
                    return Err(deny_response(
                        state,
                        &DenyContext::minimal("llm", "POST", target_uri, trace_id.to_string()),
                        &err,
                        started,
                    ));
                }
                record_shadow(
                    state,
                    trace_id,
                    ShadowFindingKind::InvalidCapToken,
                    "llm",
                    target_uri,
                    err.to_string(),
                );
                return Ok((0, None, None, None, false, TaintLabel::clean_signed()));
            }
        };

    // Verify full CapToken caveats against LLM query.
    let context_class = match extract_context_class(headers, &token) {
        Ok(cc) => cc,
        Err(err) => {
            return Err(deny_response(
                state,
                &DenyContext::minimal("llm", "POST", target_uri, trace_id.to_string()),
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
        active_agent_checksum: &checksum,
        active_context_class: context_class,
    };
    let decision = match state.captoken_verifier.verify_and_authorize(
        &token,
        &state.config.captoken_root_verifying_key,
        &query,
    ) {
        Ok(d) => Some(d),
        Err(err) => {
            if state.config.mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: "llm",
                    method: "POST",
                    target_uri: target_uri.to_string(),
                    tool_name: Some(tool_name.to_string()),
                    trace_id: trace_id.to_string(),
                    actor_spiffe_id: Some(spiffe),
                    epoch_prefix,
                    agent_checksum: Some(checksum),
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
                trace_id,
                ShadowFindingKind::InvalidCapToken,
                "llm",
                target_uri,
                err.to_string(),
            );
            None
        }
    };

    // EpochTree revocation check (<5 us).
    if let Some(rec) = check_revoked_prefix(state, token.authority.epoch_prefix, epoch_prefix) {
        let err = ProxyError::RevokedEpoch {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            reason: format!("{:?}", rec.reason_code),
        };
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: target_uri.to_string(),
                tool_name: Some(tool_name.to_string()),
                trace_id: trace_id.to_string(),
                actor_spiffe_id: Some(spiffe),
                epoch_prefix,
                agent_checksum: Some(checksum),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &err, started));
        }
        record_shadow(
            state,
            trace_id,
            ShadowFindingKind::RevokedEpoch,
            "llm",
            target_uri,
            err.to_string(),
        );
    }

    // Tiered CAP Lease check.
    if let Err(err) = state
        .cap_lease
        .check_lease(LeaseTier::Tier1, state.now_unix_ms())
    {
        let proxy_err = ProxyError::from(err);
        if state.config.mode == ProxyMode::Enforce {
            return Err(deny_response(
                state,
                &DenyContext::minimal("llm", "POST", target_uri, trace_id.to_string()),
                &proxy_err,
                started,
            ));
        }
        record_shadow(
            state,
            trace_id,
            ShadowFindingKind::LeaseExpired,
            "llm",
            target_uri,
            proxy_err.to_string(),
        );
    }

    let (taint_label, _) = match compute_request_taint(state, headers, &token, context_class) {
        Ok(t) => t,
        Err(err) => {
            if state.config.mode == ProxyMode::Enforce {
                return Err(deny_response(
                    state,
                    &DenyContext::minimal("llm", "POST", target_uri, trace_id.to_string()),
                    &err,
                    started,
                ));
            }
            (TaintLabel::clean_signed(), Vec::new())
        }
    };

    let max_spend = decision.and_then(|d| d.max_spend_microusd);
    let has_oob = !token.authority.root_seal_id.is_empty();
    Ok((
        epoch_prefix,
        Some(spiffe),
        Some(checksum),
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
    let method = req.method().clone();
    let uri = req.uri().clone();
    let headers = req.headers().clone();
    let trace_id = extract_trace_id(&headers);
    let route_kind = if is_forward_mode { "forward" } else { "api" };

    if let Err(err) = validate_incoming_headers(&headers, false) {
        return deny_response(
            &state,
            &DenyContext::minimal(route_kind, method.as_str(), &uri.to_string(), trace_id),
            &err,
            started,
        );
    }

    if !is_forward_mode && has_unsafe_path_segments(&api_subpath) {
        return deny_response(
            &state,
            &DenyContext::minimal(route_kind, method.as_str(), &uri.to_string(), trace_id),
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
                &DenyContext::minimal(route_kind, method.as_str(), &uri.to_string(), trace_id),
                &err,
                started,
            );
        }
    };
    let safe_upstream_url = redact_uri_secrets(&upstream_url);

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES).await {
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
                        trace_id,
                    ),
                    started,
                );
            }
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_id),
                &ProxyError::BadRequest(format!("failed reading request body: {msg}")),
                started,
            );
        }
    };

    let parsed_json = if body_bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice::<Value>(&body_bytes).unwrap_or_else(|_| json!({}))
    };
    let derived_tool_name = format!("{method} {upstream_path}");
    if let Some(header_tool) = header_str(&headers, HEADER_TOOL) {
        if header_tool != derived_tool_name {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_id),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TOOL}` header `{header_tool}` does not match route `{derived_tool_name}`"
                )),
                started,
            );
        }
    }
    let tool_name = derived_tool_name;

    if let Some(header_target) = header_str(&headers, HEADER_TARGET_URI) {
        if !urls_canonically_equal(header_target, &upstream_url) {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_id),
                &ProxyError::BadRequest(format!(
                    "`{HEADER_TARGET_URI}` header does not match resolved upstream target"
                )),
                started,
            );
        }
    }
    let target_uri = upstream_url.clone();

    let eval_req = L7EnforcementInput {
        route_kind,
        method: method.as_str(),
        target_uri: &target_uri,
        tool_name: &tool_name,
        mcp_server_uri: None,
        canonical_args: &parsed_json,
        full_json_body: (!body_bytes.is_empty()).then_some(&parsed_json),
        raw_body: (!body_bytes.is_empty()).then_some(body_bytes.as_ref()),
        payload_bytes: body_bytes.len(),
        trace_id: &trace_id,
    };

    let enforced = match enforce_l7_pipeline(&state, &headers, &eval_req, started).await {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };

    let Ok(reqwest_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return deny_response(
            &state,
            &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_id),
            &ProxyError::BadRequest(format!("invalid HTTP method `{method}`")),
            started,
        );
    };

    let mut req_builder = state.http_client.request(reqwest_method, &upstream_url);
    if let Some(ct) = headers.get(axum::http::header::CONTENT_TYPE) {
        if let Ok(ct_str) = ct.to_str() {
            if !ct_str.bytes().any(|b| b.is_ascii_control()) {
                req_builder = req_builder.header("content-type", ct_str);
            }
        }
    }
    req_builder = stamp_lineage_headers(
        req_builder,
        &headers,
        enforced.lineage_hex.as_deref(),
        enforced.receipt_ref.as_deref(),
        &trace_id,
    );

    let upstream_resp = match req_builder.body(body_bytes).send().await {
        Ok(r) => r,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_id),
                &ProxyError::UpstreamFailure(e.to_string()),
                started,
            );
        }
    };

    let status = upstream_resp.status();
    let content_type = upstream_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.bytes().any(|b| b.is_ascii_control()))
        .unwrap_or("application/json")
        .to_string();
    let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &safe_upstream_url, trace_id),
                &err,
                started,
            );
        }
    };

    // Passive CHeaT canary scan on upstream API/Forward response body.
    if let Ok(resp_str) = std::str::from_utf8(&resp_bytes) {
        if let Some(hit) = state
            .cheat_tripwire
            .scan_str(resp_str, CanarySurface::McpResponse)
        {
            if let Some(resp) = handle_cheat_hit(
                &state,
                hit,
                enforced.epoch_prefix,
                enforced
                    .actor_spiffe_id
                    .as_deref()
                    .unwrap_or(&safe_upstream_url),
                enforced.agent_checksum.as_deref(),
                route_kind,
                method.as_str(),
                &safe_upstream_url,
                Some(&tool_name),
                &trace_id,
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
        attach_header(&mut response, LINEAGE_HEADER_NAME, lineage);
    }
    if let Some(ref rcpt_ref) = enforced.receipt_ref {
        attach_header(&mut response, RECEIPT_REF_HEADER_NAME, rcpt_ref);
    }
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
    trace_id: &'a str,
}

struct L7EnforcementOutcome {
    epoch_prefix: u64,
    actor_spiffe_id: Option<String>,
    agent_checksum: Option<String>,
    lineage_hex: Option<String>,
    receipt_ref: Option<String>,
}

#[allow(clippy::too_many_lines)]
async fn enforce_l7_pipeline(
    state: &ProxyState,
    headers: &HeaderMap,
    input: &L7EnforcementInput<'_>,
    started: Instant,
) -> Result<L7EnforcementOutcome, Response> {
    // Step 1: Verify CapToken + BuildTrustBundle agent_checksum + SPIFFE identity.
    let Some(raw_token) = extract_captoken_header(headers) else {
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_id: input.trace_id.to_string(),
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
            input.trace_id,
            ShadowFindingKind::MissingCapToken,
            input.route_kind,
            input.target_uri,
            format!("missing CapToken for tool `{}`", input.tool_name),
        );
        return Ok(observe_passthrough_receipt(state, input, started));
    };

    let (token, spiffe_id, agent_checksum, epoch_prefix) =
        match verify_token_identity_only(state, raw_token, headers) {
            Ok(v) => v,
            Err(err) => {
                if state.config.mode == ProxyMode::Enforce {
                    let ctx = DenyContext {
                        route_kind: input.route_kind,
                        method: input.method,
                        target_uri: input.target_uri.to_string(),
                        tool_name: Some(input.tool_name.to_string()),
                        trace_id: input.trace_id.to_string(),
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
                    input.trace_id,
                    kind,
                    input.route_kind,
                    input.target_uri,
                    err.to_string(),
                );
                return Ok(observe_passthrough_receipt(state, input, started));
            }
        };

    // Step 2: <5 us Sparse Epoch-Tree revocation check (covers both root authority & child branch).
    if let Some(rec) = check_revoked_prefix(state, token.authority.epoch_prefix, epoch_prefix) {
        let err = ProxyError::RevokedEpoch {
            epoch_prefix: format_epoch_prefix(epoch_prefix),
            reason: format!("{:?}", rec.reason_code),
        };
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_id: input.trace_id.to_string(),
                actor_spiffe_id: Some(spiffe_id),
                epoch_prefix,
                agent_checksum: Some(agent_checksum),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &err, started));
        }
        record_shadow(
            state,
            input.trace_id,
            ShadowFindingKind::RevokedEpoch,
            input.route_kind,
            input.target_uri,
            err.to_string(),
        );
    }

    // Step 3: Offline Biscuit-style CapToken chain + caveat authorization.
    let context_class = match extract_context_class(headers, &token) {
        Ok(cc) => cc,
        Err(err) => {
            return Err(deny_response(
                state,
                &DenyContext::minimal(
                    input.route_kind,
                    input.method,
                    input.target_uri,
                    input.trace_id.to_string(),
                ),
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
    let auth_query = AuthorizationQuery {
        tool_name: input.tool_name,
        target_uri: input.target_uri,
        requested_spend_microusd: current_spend,
        now_unix_sec: state.now_unix_sec(),
        active_agent_checksum: &agent_checksum,
        active_context_class: context_class,
    };
    if let Err(err) = state.captoken_verifier.verify_and_authorize(
        &token,
        &state.config.captoken_root_verifying_key,
        &auth_query,
    ) {
        let proxy_err = ProxyError::InvalidCapToken(err.to_string());
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_id: input.trace_id.to_string(),
                actor_spiffe_id: Some(spiffe_id),
                epoch_prefix,
                agent_checksum: Some(agent_checksum),
                taint_c: 0,
                taint_i: 0,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &proxy_err, started));
        }
        record_shadow(
            state,
            input.trace_id,
            ShadowFindingKind::InvalidCapToken,
            input.route_kind,
            input.target_uri,
            proxy_err.to_string(),
        );
    }

    // Step 4: Passive 200-LoC CHeaT canary tripwire scan (headers + tool arguments + raw body).
    let cheat_hit = scan_headers_for_cheat(state, headers)
        .or_else(|| {
            state
                .cheat_tripwire
                .scan_json(input.canonical_args, CanarySurface::ToolArgs)
        })
        .or_else(|| {
            input
                .full_json_body
                .and_then(|v| state.cheat_tripwire.scan_json(v, CanarySurface::ToolArgs))
        })
        .or_else(|| {
            input
                .raw_body
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(|s| state.cheat_tripwire.scan_str(s, CanarySurface::ToolArgs))
        });
    if let Some(hit) = cheat_hit {
        if let Some(resp) = handle_cheat_hit(
            state,
            hit,
            epoch_prefix,
            &spiffe_id,
            Some(&agent_checksum),
            input.route_kind,
            input.method,
            input.target_uri,
            Some(input.tool_name),
            input.trace_id,
            started,
        )
        .await
        {
            return Err(resp);
        }
    }

    // Step 5: FIDES (C,I) Taint Lattice & Progent TaintPdp evaluation.
    let (context_label, arg_labels) =
        match compute_request_taint(state, headers, &token, context_class) {
            Ok(pair) => pair,
            Err(err) => {
                if state.config.mode == ProxyMode::Enforce {
                    let ctx = DenyContext {
                        route_kind: input.route_kind,
                        method: input.method,
                        target_uri: input.target_uri.to_string(),
                        tool_name: Some(input.tool_name.to_string()),
                        trace_id: input.trace_id.to_string(),
                        actor_spiffe_id: Some(spiffe_id.clone()),
                        epoch_prefix,
                        agent_checksum: Some(agent_checksum.clone()),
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
                        &spiffe_id,
                        0,
                        ContainmentTriggerReason::TaintViolation,
                        &ocsf_sha,
                    )
                    .await;
                    return Err(build_error_response(&err, signed.as_ref()));
                }
                record_shadow(
                    state,
                    input.trace_id,
                    ShadowFindingKind::TaintViolation,
                    input.route_kind,
                    input.target_uri,
                    err.to_string(),
                );
                (TaintLabel::clean_signed(), Vec::new())
            }
        };

    // Account TaintPdp per-session call caps against the immutable 48-bit mandate root so rotating
    // 16-bit branch suffixes cannot bypass per-session Progent ceilings.
    let session_id = format_epoch_prefix(token.authority.epoch_prefix & MANDATE_ROOT_MASK);
    let declassifier_id = header_str(headers, HEADER_DECLASSIFIER);
    let has_valid_intent_seal = !token.authority.root_seal_id.is_empty();
    let taint_eval = state
        .taint_pdp
        .lock()
        .evaluate_invocation(&ToolInvocationRequest {
            session_id: &session_id,
            context_label,
            arg_labels: &arg_labels,
            tool_name: input.tool_name,
            sink_uri: input.target_uri,
            payload_bytes: input.payload_bytes,
            declassifier_id,
            has_valid_intent_seal,
        });

    let (effective_label, pdp_requires_ebdp, is_tier0_sink) = match taint_eval {
        Ok(dec) => (
            dec.effective_label,
            dec.requires_ebdp,
            dec.sink_class == caplock_taint::SinkClass::Tier0Critical,
        ),
        Err(err) => {
            let proxy_err = ProxyError::from(err);
            if state.config.mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: input.route_kind,
                    method: input.method,
                    target_uri: input.target_uri.to_string(),
                    tool_name: Some(input.tool_name.to_string()),
                    trace_id: input.trace_id.to_string(),
                    actor_spiffe_id: Some(spiffe_id.clone()),
                    epoch_prefix,
                    agent_checksum: Some(agent_checksum.clone()),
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
                    &spiffe_id,
                    0,
                    ContainmentTriggerReason::TaintViolation,
                    &ocsf_sha,
                )
                .await;
                return Err(build_error_response(&proxy_err, signed.as_ref()));
            }
            record_shadow(
                state,
                input.trace_id,
                ShadowFindingKind::TaintViolation,
                input.route_kind,
                input.target_uri,
                proxy_err.to_string(),
            );
            (context_label, false, false)
        }
    };

    // Step 6: Tiered CAP Lease check (`Tier0` <= 2s for Tier-0 sinks, `Tier1` <= 10s standard).
    let bundle_requires_ebdp = state
        .mcp_pins
        .read()
        .as_ref()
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
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: input.route_kind,
                method: input.method,
                target_uri: input.target_uri.to_string(),
                tool_name: Some(input.tool_name.to_string()),
                trace_id: input.trace_id.to_string(),
                actor_spiffe_id: Some(spiffe_id),
                epoch_prefix,
                agent_checksum: Some(agent_checksum),
                taint_c: effective_label.taint_c,
                taint_i: effective_label.taint_i,
                class_uid: OCSF_CLASS_AUTHENTICATION,
            };
            return Err(deny_response(state, &ctx, &proxy_err, started));
        }
        record_shadow(
            state,
            input.trace_id,
            ShadowFindingKind::LeaseExpired,
            input.route_kind,
            input.target_uri,
            proxy_err.to_string(),
        );
    }

    // Step 7: Single-use EBDP/v1 call-hash verification & atomic replay protection.
    let ebdp_header = header_str(headers, HEADER_EBDP);
    let ebdp_required = pdp_requires_ebdp || bundle_requires_ebdp;
    let ebdp_verified = match verify_optional_ebdp(
        state,
        ebdp_header,
        ebdp_required,
        &token,
        &agent_checksum,
        input,
    ) {
        Ok(verified) => verified,
        Err((proxy_err, trigger_reason)) => {
            if state.config.mode == ProxyMode::Enforce {
                let ctx = DenyContext {
                    route_kind: input.route_kind,
                    method: input.method,
                    target_uri: input.target_uri.to_string(),
                    tool_name: Some(input.tool_name.to_string()),
                    trace_id: input.trace_id.to_string(),
                    actor_spiffe_id: Some(spiffe_id.clone()),
                    epoch_prefix,
                    agent_checksum: Some(agent_checksum),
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
                        &spiffe_id,
                        0,
                        reason,
                        &ocsf_sha,
                    )
                    .await;
                }
                return Err(build_error_response(&proxy_err, signed.as_ref()));
            }
            let kind = match proxy_err {
                ProxyError::EbdpRequired(_) => ShadowFindingKind::MissingEbdp,
                _ => ShadowFindingKind::EbdpViolation,
            };
            record_shadow(
                state,
                input.trace_id,
                kind,
                input.route_kind,
                input.target_uri,
                proxy_err.to_string(),
            );
            false
        }
    };

    // Stamp verified 16-byte X-Caplock-Lineage + emit signed ActionReceipt/v1.
    let cap_bits = build_lineage_cap_bits(state, has_valid_intent_seal, ebdp_verified);
    let lineage = LineageTaintV1::from_label(epoch_prefix, effective_label, cap_bits);
    let lineage_hex = lineage.encode_hex(&state.config.lineage_session_key);

    let signed = record_allow_receipt(
        state,
        &AllowReceiptInput {
            route_kind: input.route_kind,
            method: input.method,
            target_uri: input.target_uri,
            tool_name: Some(input.tool_name),
            trace_id: input.trace_id,
            actor_spiffe_id: Some(&spiffe_id),
            epoch_prefix,
            agent_checksum: Some(&agent_checksum),
            taint_c: effective_label.taint_c,
            taint_i: effective_label.taint_i,
            http_status: 200,
            spend_microusd: None,
            lineage_hex: Some(&lineage_hex),
            decision: ReceiptDecision::Allow,
            reason_code: "ALLOW",
        },
        started,
    );

    Ok(L7EnforcementOutcome {
        epoch_prefix,
        actor_spiffe_id: Some(spiffe_id),
        agent_checksum: Some(agent_checksum),
        lineage_hex: Some(lineage_hex),
        receipt_ref: signed.map(|s| s.receipt_ref),
    })
}

fn verify_optional_ebdp(
    state: &ProxyState,
    ebdp_header: Option<&str>,
    required: bool,
    token: &CapToken,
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

    let expected_ibct = token.ibct_digest();
    if permit.ibct_digest != expected_ibct {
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
        let guard = state.mcp_pins.read();
        if let Some(reg) = guard.as_ref() {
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

// ============================================================================
// Helper Functions (Parsing, Taint, CHeaT, Lineage, Receipts, Errors)
// ============================================================================

fn verify_token_identity_only(
    state: &ProxyState,
    raw_token: &str,
    headers: &HeaderMap,
) -> Result<(CapToken, String, String, u64), ProxyError> {
    let token = CapToken::decode_base64url(raw_token)
        .map_err(|e| ProxyError::InvalidCapToken(e.to_string()))?;
    let effective = token
        .verify_chain(&state.config.captoken_root_verifying_key)
        .map_err(|e| ProxyError::InvalidCapToken(e.to_string()))?;

    let active_spiffe = effective.active_spiffe_id.as_str().to_string();
    if let Some(claimed_spiffe) = header_str(headers, HEADER_SPIFFE_ID) {
        let parsed = SpiffeId::parse(claimed_spiffe)
            .map_err(|e| ProxyError::InvalidCapToken(e.to_string()))?;
        if parsed.as_str() != active_spiffe {
            return Err(ProxyError::InvalidCapToken(format!(
                "SPIFFE header `{}` does not match CapToken actor `{active_spiffe}`",
                parsed.as_str()
            )));
        }
    }

    let observed_checksum = header_str(headers, HEADER_AGENT_CHECKSUM).map_or_else(
        || effective.active_agent_checksum.clone(),
        ToString::to_string,
    );
    if observed_checksum != effective.active_agent_checksum {
        return Err(ProxyError::AgentChecksumMismatch {
            observed: observed_checksum,
        });
    }
    if !state.is_agent_checksum_allowed(&observed_checksum) {
        return Err(ProxyError::AgentChecksumMismatch {
            observed: observed_checksum,
        });
    }

    let auth_ep = token.authority.epoch_prefix;
    let epoch_prefix = if let Some(ep_hex) = header_str(headers, HEADER_EPOCH_PREFIX) {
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

    Ok((token, active_spiffe, observed_checksum, epoch_prefix))
}

fn check_revoked_prefix(
    state: &ProxyState,
    authority_epoch_prefix: u64,
    active_epoch_prefix: u64,
) -> Option<caplock_epoch::RevocationRecord> {
    state
        .epoch_tree
        .revocation_match(active_epoch_prefix)
        .or_else(|| state.epoch_tree.revocation_match(authority_epoch_prefix))
}

fn extract_context_class(
    headers: &HeaderMap,
    token: &CapToken,
) -> Result<ContextClass, ProxyError> {
    if let Some(raw) = header_str(headers, HEADER_CONTEXT_CLASS) {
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
    for caveat in token
        .authority
        .caveats
        .iter()
        .chain(token.blocks.iter().flat_map(|b| b.caveats.iter()))
    {
        if matches!(
            caveat,
            caplock_token::Caveat::RequireContextClass(ContextClass::UntrustedWorkerZeroSecret)
        ) {
            return Ok(ContextClass::UntrustedWorkerZeroSecret);
        }
    }
    Ok(ContextClass::PrivilegedPlannerCleanOnly)
}

fn compute_request_taint(
    state: &ProxyState,
    headers: &HeaderMap,
    token: &CapToken,
    context_class: ContextClass,
) -> Result<(TaintLabel, Vec<TaintLabel>), ProxyError> {
    let mut label = if context_class == ContextClass::UntrustedWorkerZeroSecret {
        TaintLabel::untrusted()
    } else if !token.authority.root_seal_id.is_empty() {
        TaintLabel::clean_root()
    } else {
        TaintLabel::clean_signed()
    };

    // Verify BOTH X-Caplock-Lineage AND all W3C baggage headers (never ignore one when the other
    // is present, and reject conflicting lineage epoch_prefixes or duplicate baggage members).
    let parsed_header = if let Some(raw_lineage) = header_str(headers, LINEAGE_HEADER_NAME) {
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
    if let Some(raw_c) = header_str(headers, HEADER_TAINT_C) {
        let c = parse_hex_or_dec_u32(raw_c)?;
        label = label.join(TaintLabel::new(c, 0));
    }
    if let Some(raw_i) = header_str(headers, HEADER_TAINT_I) {
        let i = parse_hex_or_dec_u16(raw_i)?;
        label = label.join(TaintLabel::new(TAINT_C_CLEAN, i));
    }

    let mut arg_labels = Vec::new();
    if let Some(raw_arg_i) = header_str(headers, HEADER_ARG_TAINT_I) {
        let i = parse_hex_or_dec_u16(raw_arg_i)?;
        arg_labels.push(TaintLabel::new(TAINT_C_CLEAN, i));
    }

    Ok((label, arg_labels))
}

fn extract_single_baggage_lineage_member(
    headers: &HeaderMap,
) -> Result<Option<String>, ProxyError> {
    let mut found: Option<String> = None;
    for val in headers.get_all("baggage") {
        let raw = val
            .to_str()
            .map_err(|_| ProxyError::BadRequest("non-UTF-8 `baggage` header".to_string()))?;
        for member in raw.split(',') {
            let trimmed = member.trim();
            let Some((key, rest)) = trimmed.split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                let raw_value = rest.split(';').next().unwrap_or(rest).trim();
                if found.is_some() {
                    return Err(ProxyError::BadRequest(
                        "duplicate `caplock-lineage` member in W3C `baggage` header".to_string(),
                    ));
                }
                found = Some(raw_value.to_string());
            }
        }
    }
    Ok(found)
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
    if let Some(tok) = header_str(headers, HEADER_CAPTOKEN) {
        return Some(tok);
    }
    if let Some(auth) = header_str(headers, "authorization") {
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
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.as_str(), vs)))
        .collect();
    state.cheat_tripwire.scan_headers(&pairs)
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
    trace_id: &str,
    started: Instant,
) -> Option<Response> {
    let proxy_err = ProxyError::CheatCanaryHit {
        canary_id: hit.canary.canary_id.clone(),
        surface: format!("{:?}", hit.surface),
    };

    if state.config.mode == ProxyMode::Observe {
        record_shadow(
            state,
            trace_id,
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
        trace_id: trace_id.to_string(),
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
            let _ = emit_signed_containment_trigger(state, trip.containment_trigger).await;
        }
        Err(err) => {
            warn!(error = %err, "failed building CHeaT containment trigger");
        }
    }

    Some(build_error_response(&proxy_err, signed_receipt.as_ref()))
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

fn stamp_lineage_headers(
    mut builder: reqwest::RequestBuilder,
    incoming_headers: &HeaderMap,
    lineage_hex: Option<&str>,
    receipt_ref: Option<&str>,
    trace_id: &str,
) -> reqwest::RequestBuilder {
    builder = builder.header(HEADER_TRACE_ID, trace_id);
    if let Some(hex) = lineage_hex {
        builder = builder.header(LINEAGE_HEADER_NAME, hex);
        let combined_baggage = join_baggage_headers(incoming_headers);
        let baggage = merge_w3c_baggage(combined_baggage.as_deref(), hex);
        builder = builder.header("baggage", baggage);
    }
    if let Some(rcpt) = receipt_ref {
        builder = builder.header(RECEIPT_REF_HEADER_NAME, rcpt);
    }
    builder
}

fn join_baggage_headers(headers: &HeaderMap) -> Option<String> {
    let parts: Vec<&str> = headers
        .get_all("baggage")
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

/// Merges `caplock-lineage=<32-hex>` into an optional existing W3C `baggage` header value,
/// replacing any prior untrusted `caplock-lineage` member while preserving sibling members.
#[must_use]
pub fn merge_w3c_baggage(existing: Option<&str>, lineage_hex: &str) -> String {
    let new_member = format!("{LINEAGE_BAGGAGE_KEY}={lineage_hex}");
    let Some(raw) = existing else {
        return new_member;
    };
    let mut kept: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|m| {
            !m.is_empty()
                && !m.bytes().any(|b| b.is_ascii_control())
                && m.split_once('=')
                    .is_none_or(|(k, _)| !k.trim().eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY))
        })
        .collect();
    kept.insert(0, &new_member);
    kept.join(",")
}

fn resolve_mcp_upstream_url(
    state: &ProxyState,
    mcp_server_uri: &str,
    subpath: Option<&str>,
) -> Result<String, ProxyError> {
    if let Some(mapped) = state.config.upstream_targets.mcp_routes.get(mcp_server_uri) {
        return Ok(mapped.clone());
    }
    let Some(ref base) = state.config.upstream_targets.mcp_upstream else {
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
    let base = state
        .config
        .upstream_targets
        .llm_routes
        .get(&provider.to_ascii_lowercase())
        .or(state.config.upstream_targets.llm_upstream.as_ref())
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
    if is_forward_mode {
        if !state.config.upstream_targets.allow_forward_proxy {
            return Err(ProxyError::UpstreamNotConfigured(
                "transparent forward proxy mode is disabled".to_string(),
            ));
        }
        let target = header_str(headers, HEADER_UPSTREAM).ok_or_else(|| {
            ProxyError::BadRequest(format!(
                "missing `{HEADER_UPSTREAM}` header for transparent forward proxy"
            ))
        })?;
        let canonical =
            validate_forward_target(target, &state.config.upstream_targets.forward_allowlist)?;
        let path = extract_path_from_url(&canonical);
        return Ok((canonical, path));
    }

    let base = state
        .config
        .upstream_targets
        .api_upstream
        .as_deref()
        .ok_or_else(|| {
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

    if allowlist.is_empty() {
        if is_disallowed_internal_host(host) {
            return Err(ProxyError::UpstreamNotConfigured(format!(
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

#[allow(clippy::too_many_lines)]
fn validate_incoming_headers(
    headers: &HeaderMap,
    allow_multi_auth: bool,
) -> Result<(), ProxyError> {
    for (name, val) in headers {
        if val
            .as_bytes()
            .iter()
            .any(|&b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(ProxyError::BadRequest(format!(
                "header `{name}` contains forbidden control/CRLF characters"
            )));
        }
    }

    let te_count = headers.get_all("transfer-encoding").iter().count();
    let cl_count = headers.get_all("content-length").iter().count();
    if te_count > 0 && cl_count > 0 {
        return Err(ProxyError::BadRequest(
            "ambiguous request containing both Transfer-Encoding and Content-Length".to_string(),
        ));
    }
    if te_count > 1 {
        return Err(ProxyError::BadRequest(
            "duplicate Transfer-Encoding header is forbidden".to_string(),
        ));
    }
    if let Some(te) = headers.get("transfer-encoding") {
        let te_str = te
            .to_str()
            .map_err(|_| ProxyError::BadRequest("non-UTF-8 Transfer-Encoding".to_string()))?;
        if !te_str.trim().eq_ignore_ascii_case("chunked") {
            return Err(ProxyError::BadRequest(format!(
                "unsupported Transfer-Encoding `{te_str}`"
            )));
        }
    }

    // Reject hop-by-hop `Connection` smuggling attempting to strip CAPLOCK security headers.
    for conn in headers.get_all("connection") {
        let conn_str = conn
            .to_str()
            .map_err(|_| ProxyError::BadRequest("non-UTF-8 Connection header".to_string()))?;
        for token in conn_str.split(',').map(str::trim) {
            let lower = token.to_ascii_lowercase();
            if lower.starts_with("x-caplock-")
                || matches!(lower.as_str(), "authorization" | "baggage" | "host")
            {
                return Err(ProxyError::BadRequest(format!(
                    "Connection header may not nominate security header `{token}` for hop-by-hop stripping"
                )));
            }
        }
    }

    if !allow_multi_auth && headers.contains_key("proxy-authorization") {
        return Err(ProxyError::BadRequest(
            "`proxy-authorization` hop-by-hop header is forbidden".to_string(),
        ));
    }

    let single_valued: &[&str] = &[
        HEADER_CAPTOKEN,
        HEADER_EBDP,
        LINEAGE_HEADER_NAME,
        HEADER_AGENT_CHECKSUM,
        HEADER_SPIFFE_ID,
        HEADER_MCP_SERVER,
        HEADER_TARGET_URI,
        HEADER_TOOL,
        HEADER_TAINT_C,
        HEADER_TAINT_I,
        HEADER_ARG_TAINT_I,
        HEADER_CONTEXT_CLASS,
        HEADER_DECLASSIFIER,
        HEADER_EPOCH_PREFIX,
        HEADER_UPSTREAM,
        HEADER_ESTIMATED_COST_MICROUSD,
        HEADER_TRACE_ID,
        "host",
        "content-length",
    ];
    for &name in single_valued {
        let mut iter = headers.get_all(name).iter();
        if let Some(first) = iter.next() {
            if first.to_str().is_err() {
                return Err(ProxyError::BadRequest(format!(
                    "non-UTF-8 security header `{name}`"
                )));
            }
            if iter.next().is_some() {
                return Err(ProxyError::BadRequest(format!(
                    "duplicate `{name}` header is forbidden"
                )));
            }
        }
    }

    if !allow_multi_auth {
        let mut auth_iter = headers.get_all("authorization").iter();
        if let Some(first) = auth_iter.next() {
            if first.to_str().is_err() {
                return Err(ProxyError::BadRequest(
                    "non-UTF-8 `authorization` header".to_string(),
                ));
            }
            if auth_iter.next().is_some() {
                return Err(ProxyError::BadRequest(
                    "duplicate `authorization` header is forbidden".to_string(),
                ));
            }
        }
    }

    // Reject conflicting CapToken credentials across X-Caplock-Token and Authorization.
    if let Some(tok_hdr) = header_str(headers, HEADER_CAPTOKEN) {
        for auth in headers.get_all("authorization") {
            if let Ok(auth_str) = auth.to_str() {
                if let Some(auth_tok) = auth_str.trim().strip_prefix("CapToken ") {
                    if auth_tok.trim() != tok_hdr {
                        return Err(ProxyError::BadRequest(
                            "conflicting CapToken values in X-Caplock-Token and Authorization"
                                .to_string(),
                        ));
                    }
                }
            }
        }
    }

    // Reject duplicate `caplock-lineage` members across all W3C `baggage` headers up front.
    let _ = extract_single_baggage_lineage_member(headers)?;

    Ok(())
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

fn scrub_secret_bytes(bytes: Bytes, secret: Option<&str>) -> Bytes {
    let Some(sec) = secret else {
        return bytes;
    };
    let needle = sec.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    let mut found = false;
    while idx < bytes.len() {
        if idx + needle.len() <= bytes.len() && &bytes[idx..idx + needle.len()] == needle {
            out.extend_from_slice(b"[REDACTED]");
            idx += needle.len();
            found = true;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    if found {
        Bytes::from(out)
    } else {
        bytes
    }
}

fn scrub_secret_str(text: &str, secret: Option<&str>) -> String {
    let Some(sec) = secret else {
        return text.to_string();
    };
    if sec.is_empty() {
        return text.to_string();
    }
    text.replace(sec, "[REDACTED]")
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
        trace_id: ctx.trace_id.clone(),
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.config.mode.as_str().to_string(),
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
        sig: String::new(),
    };
    let signed = state.receipt_logger.record(receipt).ok();
    let body = json!({
        "error": "PAYLOAD_TOO_LARGE",
        "message": format!("request body exceeds {MAX_BODY_BYTES}-byte limit"),
        "receipt_id": signed.as_ref().map(|s| s.receipt.receipt_id.as_str()),
        "trace_id": signed.as_ref().map(|s| s.receipt.trace_id.as_str()),
    });
    let mut response = (StatusCode::PAYLOAD_TOO_LARGE, Json(body)).into_response();
    if let Some(rcpt) = signed {
        attach_header(&mut response, RECEIPT_REF_HEADER_NAME, &rcpt.receipt_ref);
    }
    response
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, ProxyError> {
    if let Some(len) = resp.content_length() {
        if usize::try_from(len).map_or(true, |n| n > max_bytes) {
            return Err(ProxyError::UpstreamFailure(format!(
                "upstream response exceeds {max_bytes}-byte limit"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ProxyError::UpstreamFailure(format!("failed reading upstream body: {e}")))?
    {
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

fn extract_trace_id(headers: &HeaderMap) -> String {
    if let Some(raw) = header_str(headers, HEADER_TRACE_ID) {
        if raw.len() == 32 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return raw.to_string();
        }
    }
    generate_trace_id()
}

fn attach_header(response: &mut Response, name: &'static str, value: &str) {
    if let (Ok(h_name), Ok(h_val)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        response.headers_mut().insert(h_name, h_val);
    }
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

fn observe_passthrough_receipt(
    state: &ProxyState,
    input: &L7EnforcementInput<'_>,
    started: Instant,
) -> L7EnforcementOutcome {
    let signed = record_allow_receipt(
        state,
        &AllowReceiptInput {
            route_kind: input.route_kind,
            method: input.method,
            target_uri: input.target_uri,
            tool_name: Some(input.tool_name),
            trace_id: input.trace_id,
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
    );
    L7EnforcementOutcome {
        epoch_prefix: 0,
        actor_spiffe_id: None,
        agent_checksum: None,
        lineage_hex: None,
        receipt_ref: signed.map(|s| s.receipt_ref),
    }
}

struct DenyContext<'a> {
    route_kind: &'a str,
    method: &'a str,
    target_uri: String,
    tool_name: Option<String>,
    trace_id: String,
    actor_spiffe_id: Option<String>,
    epoch_prefix: u64,
    agent_checksum: Option<String>,
    taint_c: u32,
    taint_i: u16,
    class_uid: u32,
}

impl<'a> DenyContext<'a> {
    fn minimal(route_kind: &'a str, method: &'a str, target_uri: &str, trace_id: String) -> Self {
        Self {
            route_kind,
            method,
            target_uri: target_uri.to_string(),
            tool_name: None,
            trace_id,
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
    trace_id: &'a str,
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

fn record_allow_receipt(
    state: &ProxyState,
    input: &AllowReceiptInput<'_>,
    started: Instant,
) -> Option<SignedActionReceipt> {
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let receipt = ActionReceiptV1 {
        schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: Uuid::now_v7().to_string(),
        ocsf_version: OCSF_VERSION.to_string(),
        class_uid: OCSF_CLASS_API_ACTIVITY,
        trace_id: input.trace_id.to_string(),
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.config.mode.as_str().to_string(),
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
        sig: String::new(),
    };
    state.receipt_logger.record(receipt).ok()
}

fn record_deny_receipt(
    state: &ProxyState,
    ctx: &DenyContext<'_>,
    err: &ProxyError,
    started: Instant,
) -> Option<SignedActionReceipt> {
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let receipt = ActionReceiptV1 {
        schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
        receipt_id: Uuid::now_v7().to_string(),
        ocsf_version: OCSF_VERSION.to_string(),
        class_uid: ctx.class_uid,
        trace_id: ctx.trace_id.clone(),
        timestamp_ms: state.now_unix_ms(),
        proxy_mode: state.config.mode.as_str().to_string(),
        decision: ReceiptDecision::Deny,
        reason_code: err.error_code().to_string(),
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
        http_status: err.http_status().as_u16(),
        spend_microusd: None,
        lineage_hex: None,
        sig: String::new(),
    };
    state.receipt_logger.record(receipt).ok()
}

fn deny_response(
    state: &ProxyState,
    ctx: &DenyContext<'_>,
    err: &ProxyError,
    started: Instant,
) -> Response {
    let signed = record_deny_receipt(state, ctx, err, started);
    build_error_response(err, signed.as_ref())
}

fn build_error_response(err: &ProxyError, signed: Option<&SignedActionReceipt>) -> Response {
    let status = err.http_status();
    let body = json!({
        "error": err.error_code(),
        "message": err.to_string(),
        "receipt_id": signed.map(|s| s.receipt.receipt_id.as_str()),
        "trace_id": signed.map(|s| s.receipt.trace_id.as_str()),
    });
    let mut response = (status, Json(body)).into_response();
    if let Some(rcpt) = signed {
        attach_header(&mut response, RECEIPT_REF_HEADER_NAME, &rcpt.receipt_ref);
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
