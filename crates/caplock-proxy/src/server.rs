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
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method};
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
    parse_http_header, parse_w3c_baggage, LineageTaintV1, TaintLabel, ToolInvocationRequest,
    FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL, LINEAGE_BAGGAGE_KEY, LINEAGE_HEADER_NAME,
    TAINT_C_CLEAN, TAINT_I_SIGNED, TAINT_I_UNTRUSTED,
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

const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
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

async fn process_mcp_request(
    state: Arc<ProxyState>,
    headers: HeaderMap,
    subpath: Option<String>,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let trace_id = extract_trace_id(&headers);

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

    let method = rpc_json.get("method").and_then(Value::as_str).unwrap_or("");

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
                if let Some(rec) = state.epoch_tree.revocation_match(ep) {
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
    rpc_method: &str,
    trace_id: String,
    started: Instant,
) -> Response {
    let params = rpc_json.get("params").cloned().unwrap_or_else(|| json!({}));
    let raw_tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(rpc_method);
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let tool_name = resolve_mcp_tool_name(&headers, mcp_server_uri, raw_tool_name);
    let target_uri = header_str(&headers, HEADER_TARGET_URI)
        .unwrap_or(mcp_server_uri)
        .to_string();

    let eval_req = L7EnforcementInput {
        route_kind: "mcp",
        method: "POST",
        target_uri: &target_uri,
        tool_name: &tool_name,
        mcp_server_uri: Some(mcp_server_uri),
        canonical_args: &arguments,
        full_json_body: Some(rpc_json),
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

    // 1. Detect and strip any leaked static client LLM API keys.
    if let Some(leaked_header) = detect_leaked_static_llm_key(&headers) {
        let err = ProxyError::StaticKeyLeaked {
            header: leaked_header.to_string(),
        };
        if state.config.mode == ProxyMode::Enforce {
            let ctx = DenyContext {
                route_kind: "llm",
                method: "POST",
                target_uri: target_uri.clone(),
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
            &target_uri,
            err.to_string(),
        );
    }

    let req_json: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &target_uri, trace_id),
                &ProxyError::BadRequest(format!("invalid LLM JSON body: {e}")),
                started,
            );
        }
    };

    // 2. Authenticate caller via SPIFFE / CapToken + EpochTree + CapLease.
    let model_name = req_json
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let tool_name = header_str(&headers, HEADER_TOOL).map_or_else(
        || format!("llm:{provider}:{model_name}"),
        ToString::to_string,
    );

    let (epoch_prefix, actor_spiffe_id, agent_checksum, cap_max_spend, has_oob_seal, taint_label) =
        match authenticate_llm_caller(
            &state,
            &headers,
            &tool_name,
            &target_uri,
            &trace_id,
            started,
        ) {
            Ok(info) => info,
            Err(resp) => return resp,
        };

    // 3. Passive CHeaT canary scan across headers and prompt JSON.
    if let Some(hit) = scan_headers_for_cheat(&state, &headers).or_else(|| {
        state
            .cheat_tripwire
            .scan_json(&req_json, CanarySurface::PromptContext)
    }) {
        if let Some(resp) = handle_cheat_hit(
            &state,
            hit,
            epoch_prefix,
            actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
            agent_checksum.as_deref(),
            "llm",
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

    // 4. Hard per-lineage USD / token / loop spend circuit breaker (pre-flight reservation).
    // Client-supplied estimate hints may ONLY raise (never lower) deterministic token pricing.
    let (est_in, est_out) = estimate_llm_tokens(&req_json, body.len());
    let pricing = state.spend_ledger.pricing_for_model(&model_name);
    let computed_microusd = pricing.compute_microusd(est_in, est_out);
    let est_microusd = header_str(&headers, HEADER_ESTIMATED_COST_MICROUSD)
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(computed_microusd, |hint| computed_microusd.max(hint));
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
                    target_uri: target_uri.clone(),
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
                &target_uri,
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
            &DenyContext::minimal("llm", "POST", &target_uri, trace_id),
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
                    &DenyContext::minimal("llm", "POST", &target_uri, trace_id),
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
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &target_uri, trace_id),
                &ProxyError::UpstreamFailure(e.to_string()),
                started,
            );
        }
    };

    let status = upstream_resp.status();
    let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            if let Some(res) = reservation {
                state.spend_ledger.release_reservation(res);
            }
            return deny_response(
                &state,
                &DenyContext::minimal("llm", "POST", &target_uri, trace_id),
                &err,
                started,
            );
        }
    };

    // 8. Reconcile exact upstream usage against reservation.
    let mut billed_microusd = est_microusd;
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
        if reconciled.breached_limit && state.config.mode == ProxyMode::Enforce {
            let _ = emit_containment_trigger(
                &state,
                epoch_prefix,
                actor_spiffe_id.as_deref().unwrap_or("spiffe://unknown"),
                0,
                ContainmentTriggerReason::SpendCapBreach,
                &fallback_ocsf_sha256(),
            )
            .await;
        }
    }

    let signed = record_allow_receipt(
        &state,
        &AllowReceiptInput {
            route_kind: "llm",
            method: "POST",
            target_uri: &target_uri,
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
    let context_class = extract_context_class(headers, &token);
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

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &upstream_url, trace_id),
                &ProxyError::BadRequest(format!("failed reading request body: {e}")),
                started,
            );
        }
    };

    let parsed_json = if body_bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice::<Value>(&body_bytes).unwrap_or_else(|_| json!({}))
    };
    let tool_name = header_str(&headers, HEADER_TOOL)
        .map_or_else(|| format!("{method} {upstream_path}"), ToString::to_string);
    let target_uri = header_str(&headers, HEADER_TARGET_URI)
        .unwrap_or(&upstream_url)
        .to_string();

    let eval_req = L7EnforcementInput {
        route_kind,
        method: method.as_str(),
        target_uri: &target_uri,
        tool_name: &tool_name,
        mcp_server_uri: None,
        canonical_args: &parsed_json,
        full_json_body: (!body_bytes.is_empty()).then_some(&parsed_json),
        payload_bytes: body_bytes.len(),
        trace_id: &trace_id,
    };

    let enforced = match enforce_l7_pipeline(&state, &headers, &eval_req, started).await {
        Ok(ok) => ok,
        Err(resp) => return resp,
    };

    let reqwest_method = match reqwest::Method::from_bytes(method.as_str().as_bytes()) {
        Ok(m) => m,
        Err(_) => reqwest::Method::GET,
    };

    let mut req_builder = state.http_client.request(reqwest_method, &upstream_url);
    if let Some(ct) = headers.get(axum::http::header::CONTENT_TYPE) {
        if let Ok(ct_str) = ct.to_str() {
            req_builder = req_builder.header("content-type", ct_str);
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
                &DenyContext::minimal(route_kind, method.as_str(), &upstream_url, trace_id),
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
        .unwrap_or("application/json")
        .to_string();
    let resp_bytes = match read_bounded_response_bytes(upstream_resp, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(err) => {
            return deny_response(
                &state,
                &DenyContext::minimal(route_kind, method.as_str(), &upstream_url, trace_id),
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
    let context_class = extract_context_class(headers, &token);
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

    // Step 4: Passive 200-LoC CHeaT canary tripwire scan (headers + tool arguments).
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

fn extract_context_class(headers: &HeaderMap, token: &CapToken) -> ContextClass {
    if let Some(raw) = header_str(headers, HEADER_CONTEXT_CLASS) {
        if raw.eq_ignore_ascii_case("UNTRUSTED_WORKER_ZERO_SECRET") {
            return ContextClass::UntrustedWorkerZeroSecret;
        }
        if raw.eq_ignore_ascii_case("PRIVILEGED_PLANNER_CLEAN_ONLY") {
            return ContextClass::PrivilegedPlannerCleanOnly;
        }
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
            return ContextClass::UntrustedWorkerZeroSecret;
        }
    }
    ContextClass::PrivilegedPlannerCleanOnly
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

    // Verify incoming X-Caplock-Lineage or W3C baggage MAC before trusting carried taint.
    if let Some(raw_lineage) = header_str(headers, LINEAGE_HEADER_NAME) {
        let (parsed, _) = parse_http_header(raw_lineage, &state.config.lineage_session_key)?;
        label = label.join(parsed.taint_label());
    } else if let Some(raw_baggage) = header_str(headers, "baggage") {
        if raw_baggage.contains(LINEAGE_BAGGAGE_KEY) {
            let (parsed, _) = parse_w3c_baggage(raw_baggage, &state.config.lineage_session_key)?;
            label = label.join(parsed.taint_label());
        }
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

fn detect_leaked_static_llm_key(headers: &HeaderMap) -> Option<&'static str> {
    for candidate in ["authorization", "x-api-key", "api-key", "x-goog-api-key"] {
        if let Some(val) = header_str(headers, candidate) {
            if candidate == "authorization" && val.starts_with("CapToken ") {
                continue;
            }
            if looks_like_static_secret(val) || candidate != "authorization" {
                return Some(candidate);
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
        let baggage = merge_w3c_baggage(header_str(incoming_headers, "baggage"), hex);
        builder = builder.header("baggage", baggage);
    }
    if let Some(rcpt) = receipt_ref {
        builder = builder.header(RECEIPT_REF_HEADER_NAME, rcpt);
    }
    builder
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
                && m.split_once('=')
                    .is_none_or(|(k, _)| k.trim() != LINEAGE_BAGGAGE_KEY)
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
        validate_forward_target(target, &state.config.upstream_targets.forward_allowlist)?;
        let path = extract_path_from_url(target);
        return Ok((target.to_string(), path));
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

fn validate_forward_target(target: &str, allowlist: &[String]) -> Result<(), ProxyError> {
    let without_scheme = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .ok_or_else(|| {
            ProxyError::BadRequest(
                "forward target URL must start with http:// or https://".to_string(),
            )
        })?;
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(ProxyError::BadRequest(format!(
            "invalid forward target authority in `{target}`"
        )));
    }
    if !allowlist.is_empty()
        && !allowlist
            .iter()
            .any(|prefix| url_matches_allowlist_prefix(target, prefix))
    {
        return Err(ProxyError::UpstreamNotConfigured(format!(
            "forward target `{target}` is outside configured forward_allowlist"
        )));
    }
    Ok(())
}

fn url_matches_allowlist_prefix(target: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        return target.starts_with(prefix);
    }
    let Some(rest) = target.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')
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
