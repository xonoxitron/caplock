//! Distributed multi-sidecar signed Epoch-Tree gossip synchronization endpoints & peer client.
//!
//! Implements authenticated, fail-closed `GET /_caplock/epochs/root` and
//! `POST /_caplock/epochs/sync` wire contracts plus the 1-RTT bidirectional convergence client
//! [`sync_epoch_with_peer`].
//!
//! Security invariants:
//! - Disabled by default (`enable_epoch_sync_endpoints == false` -> `403 EPOCH_SYNC_DISABLED`).
//! - Agent `CapToken` credentials (`X-Caplock-Token` or `Authorization: CapToken ...`) are
//!   explicitly rejected (`403 EPOCH_SYNC_DENIED`).
//! - Requires a configured dedicated bearer token verified in constant time via
//!   `subtle::ConstantTimeEq` over 32-byte BLAKE3 digests (`403 EPOCH_SYNC_DENIED`).
//! - Rejects batches larger than [`MAX_EPOCH_SYNC_BATCH`] (`256`) with `400 BAD_REQUEST`.
//! - Strictly verifies every 92-byte `EpochRevocationFrame/v1` against `trusted_gossip_pubkeys`
//!   via [`verify_and_apply_sync_batch`].

use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_epoch::{
    verify_and_apply_sync_batch, EpochSyncBatchOutcome, EPOCH_REVOCATION_FRAME_BYTES,
    EPOCH_ROOT_SCHEMA_V1, EPOCH_SYNC_SCHEMA_V1, MAX_EPOCH_SYNC_BATCH,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;

use crate::error::ProxyError;
use crate::headers::{H_AUTHORIZATION, H_CAPTOKEN};
use crate::server::MAX_BODY_BYTES;
use crate::state::ProxyState;

/// Response payload returned by `GET /_caplock/epochs/root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochRootResponse {
    /// Wire schema identifier (`"caplock.epoch_root/v1"`).
    pub schema: String,
    /// 64-character lowercase hex BLAKE3 Merkle root of the local `EpochTree`.
    pub merkle_root: String,
    /// Number of active revoked prefix entries installed in the local `EpochTree`.
    pub revoked_prefixes: usize,
    /// Current monotonic `EpochSyncLog` cursor (`0` before any frame is recorded).
    pub frame_cursor: u64,
    /// Responder wall-clock timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
}

/// Request payload accepted by `POST /_caplock/epochs/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochSyncRequest {
    /// Wire schema identifier; MUST equal `"caplock.epoch_sync/v1"`.
    pub schema: String,
    /// Requesting peer sidecar's SPIFFE workload identifier.
    pub peer_spiffe_id: String,
    /// Requesting peer's 64-character hex `EpochTree` BLAKE3 Merkle root prior to this exchange.
    pub peer_merkle_root: String,
    /// Monotonic cursor on the responder's `EpochSyncLog` after which missing frames are desired.
    #[serde(default)]
    pub since_cursor: u64,
    /// Maximum number of missing frames to return (clamped to [`MAX_EPOCH_SYNC_BATCH`]).
    #[serde(default = "default_max_frames")]
    pub max_frames: usize,
    /// Base64URL-unpadded 92-byte signed `EpochRevocationFrame/v1` frames pushed by the caller.
    #[serde(default)]
    pub frames_b64: Vec<String>,
}

const fn default_max_frames() -> usize {
    MAX_EPOCH_SYNC_BATCH
}

/// Response payload returned by `POST /_caplock/epochs/sync` and [`sync_epoch_with_peer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochSyncResponse {
    /// Wire schema identifier (`"caplock.epoch_sync/v1"`).
    pub schema: String,
    /// Responder's 64-character lowercase hex `EpochTree` BLAKE3 Merkle root after applying valid frames.
    pub merkle_root: String,
    /// `true` iff both peers share the exact same `EpochTree` BLAKE3 Merkle root after sync.
    pub converged: bool,
    /// Number of incoming signed frames newly verified and applied.
    pub applied_count: usize,
    /// Number of incoming frames already recorded in `EpochSyncLog` (skipped idempotently).
    pub duplicate_count: usize,
    /// Number of incoming frames rejected (bad encoding, wrong length, bad signature, or future skew).
    pub rejected_count: usize,
    /// Responder's monotonic `EpochSyncLog` cursor after processing the batch.
    pub next_cursor: u64,
    /// Base64URL-unpadded 92-byte signed frames returned for 1-RTT bidirectional convergence.
    #[serde(default)]
    pub missing_frames_b64: Vec<String>,
}

/// Enforces the fail-closed authentication and isolation gate for `/_caplock/epochs/*` endpoints.
///
/// # Errors
/// Returns `(StatusCode::FORBIDDEN, error_code, message)` when the endpoints are disabled,
/// an agent `CapToken` is presented, no bearer token is configured, or the bearer token does
/// not match in constant time.
pub(crate) fn authorize_epoch_sync_request(
    state: &ProxyState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, &'static str, &'static str)> {
    if !state.epoch_sync_endpoints_enabled() {
        return Err((
            StatusCode::FORBIDDEN,
            "EPOCH_SYNC_DISABLED",
            "/_caplock/epochs/* sync endpoints are disabled by default; enable explicitly with a bearer token",
        ));
    }

    // Fail-closed: agent CapToken credentials are NEVER permitted on gossip control-plane routes.
    if headers.contains_key(&H_CAPTOKEN) {
        return Err((
            StatusCode::FORBIDDEN,
            "EPOCH_SYNC_DENIED",
            "agent CapToken credentials are never accepted on /_caplock/epochs/*",
        ));
    }

    let mut auth_header: Option<&str> = None;
    for raw in headers.get_all(&H_AUTHORIZATION) {
        let Ok(val_str) = raw.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                "EPOCH_SYNC_DENIED",
                "non-UTF-8 Authorization header on /_caplock/epochs/*",
            ));
        };
        let trimmed = val_str.trim();
        if trimmed
            .get(..9)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("captoken "))
            || trimmed.eq_ignore_ascii_case("captoken")
        {
            return Err((
                StatusCode::FORBIDDEN,
                "EPOCH_SYNC_DENIED",
                "agent Authorization: CapToken credentials are never accepted on /_caplock/epochs/*",
            ));
        }
        if auth_header.is_some() {
            return Err((
                StatusCode::FORBIDDEN,
                "EPOCH_SYNC_DENIED",
                "duplicate Authorization headers are forbidden on /_caplock/epochs/*",
            ));
        }
        auth_header = Some(trimmed);
    }

    let Some(expected_token) = state.epoch_sync_bearer_token().filter(|t| !t.is_empty()) else {
        return Err((
            StatusCode::FORBIDDEN,
            "EPOCH_SYNC_DENIED",
            "fail-closed: /_caplock/epochs/* requires a configured epoch_sync_bearer_token",
        ));
    };

    let provided = auth_header
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(provided_token) = provided else {
        return Err((
            StatusCode::FORBIDDEN,
            "EPOCH_SYNC_DENIED",
            "missing or invalid Authorization: Bearer token for /_caplock/epochs/*",
        ));
    };

    let expected_digest = blake3::hash(expected_token.as_bytes());
    let provided_digest = blake3::hash(provided_token.as_bytes());
    if !bool::from(expected_digest.as_bytes().ct_eq(provided_digest.as_bytes())) {
        return Err((
            StatusCode::FORBIDDEN,
            "EPOCH_SYNC_DENIED",
            "invalid Authorization: Bearer token for /_caplock/epochs/*",
        ));
    }

    Ok(())
}

/// Builds the current [`EpochRootResponse`] snapshot for `GET /_caplock/epochs/root`.
#[must_use]
pub(crate) fn build_epoch_root_response(state: &ProxyState) -> EpochRootResponse {
    EpochRootResponse {
        schema: EPOCH_ROOT_SCHEMA_V1.to_string(),
        merkle_root: hex::encode(state.epoch_tree.merkle_root()),
        revoked_prefixes: state.epoch_tree.revoked_prefix_count(),
        frame_cursor: state.epoch_sync_log.cursor(),
        timestamp_ms: state.now_unix_ms(),
    }
}

/// Validates, verifies, and applies a peer's [`EpochSyncRequest`] locally and builds the
/// 1-RTT bidirectional [`EpochSyncResponse`].
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if the schema is invalid or `frames_b64.len()` exceeds
/// [`MAX_EPOCH_SYNC_BATCH`], or [`ProxyError::Crypto`] if trusted peer verifying keys are invalid.
pub(crate) fn process_epoch_sync_request(
    state: &ProxyState,
    req: &EpochSyncRequest,
) -> Result<EpochSyncResponse, ProxyError> {
    if req.schema != EPOCH_SYNC_SCHEMA_V1 {
        return Err(ProxyError::BadRequest(format!(
            "unsupported epoch sync schema `{}`; expected `{EPOCH_SYNC_SCHEMA_V1}`",
            req.schema
        )));
    }
    if req.frames_b64.len() > MAX_EPOCH_SYNC_BATCH {
        return Err(ProxyError::BadRequest(format!(
            "epoch sync batch size {} exceeds maximum {}",
            req.frames_b64.len(),
            MAX_EPOCH_SYNC_BATCH
        )));
    }

    let outcome = apply_incoming_sync_frames(state, &req.frames_b64)?;
    let local_merkle_root = hex::encode(state.epoch_tree.merkle_root());
    let converged = req
        .peer_merkle_root
        .trim()
        .eq_ignore_ascii_case(&local_merkle_root);

    let (missing_frames_b64, next_cursor) = if converged {
        (Vec::new(), outcome.last_cursor)
    } else {
        let limit = req.max_frames.min(MAX_EPOCH_SYNC_BATCH);
        let (wires, cursor) = state.epoch_sync_log.frames_since(req.since_cursor, limit);
        let encoded = wires.iter().map(encode_frame_b64).collect();
        (encoded, cursor)
    };

    Ok(EpochSyncResponse {
        schema: EPOCH_SYNC_SCHEMA_V1.to_string(),
        merkle_root: local_merkle_root,
        converged,
        applied_count: outcome.applied_count,
        duplicate_count: outcome.duplicate_count,
        rejected_count: outcome.rejected_count,
        next_cursor,
        missing_frames_b64,
    })
}

/// Decodes and batch-verifies up to [`MAX_EPOCH_SYNC_BATCH`] Base64URL-encoded 92-byte
/// `EpochRevocationFrame/v1` frames against `state.trusted_gossip_pubkeys()`, applying all
/// valid new frames into `state.epoch_tree`, `state.cap_lease`, `state.epoch_sync_log`, and
/// `state.gossip_hub`, and recording Prometheus `caplock_epoch_sync_frames_total` metrics.
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if `frames_b64.len() > MAX_EPOCH_SYNC_BATCH`, or
/// [`ProxyError::Crypto`] if local trusted gossip pubkeys fail validation.
pub(crate) fn apply_incoming_sync_frames(
    state: &ProxyState,
    frames_b64: &[String],
) -> Result<EpochSyncBatchOutcome, ProxyError> {
    if frames_b64.len() > MAX_EPOCH_SYNC_BATCH {
        return Err(ProxyError::BadRequest(format!(
            "epoch sync batch size {} exceeds maximum {}",
            frames_b64.len(),
            MAX_EPOCH_SYNC_BATCH
        )));
    }

    let (decoded, decode_rejected) = decode_frames_b64(frames_b64);
    let trusted = state.trusted_gossip_pubkeys();
    let mut outcome = verify_and_apply_sync_batch(
        &decoded,
        &trusted,
        &state.epoch_tree,
        Some(&state.cap_lease),
        &state.epoch_sync_log,
        Some(&state.gossip_hub),
        state.now_unix_ms(),
    )
    .map_err(|e| ProxyError::Crypto(format!("epoch sync verification error: {e}")))?;

    outcome.rejected_count = outcome.rejected_count.saturating_add(decode_rejected);
    state.metrics.record_epoch_sync_frames(
        u64::try_from(outcome.applied_count).unwrap_or(u64::MAX),
        u64::try_from(outcome.duplicate_count).unwrap_or(u64::MAX),
        u64::try_from(outcome.rejected_count).unwrap_or(u64::MAX),
    );
    Ok(outcome)
}

/// Executes 1-RTT bidirectional signed Epoch-Tree synchronization with a peer CAPLOCK sidecar.
///
/// 1. Queries `GET {peer_base_url}/_caplock/epochs/root`. If the peer's BLAKE3 `merkle_root`
///    already matches the local `EpochTree`, short-circuits immediately with `converged: true`
///    and zero frame transfer.
/// 2. Otherwise pushes local `EpochSyncLog` frames via `POST {peer_base_url}/_caplock/epochs/sync`
///    and applies any returned `missing_frames_b64` locally so both sidecars converge in 1 RTT.
///
/// # Errors
/// Returns [`ProxyError::UpstreamFailure`] on network/HTTP/JSON failures or [`ProxyError::Crypto`]
/// if verifying returned peer frames fails due to invalid local trusted keys.
pub async fn sync_epoch_with_peer(
    state: &ProxyState,
    peer_base_url: &str,
    bearer_token: &str,
    since_cursor: u64,
) -> Result<EpochSyncResponse, ProxyError> {
    let base = peer_base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(ProxyError::BadRequest(
            "peer_base_url must not be empty".to_string(),
        ));
    }

    let auth_header = format!("Bearer {bearer_token}");
    let root_url = format!("{base}/_caplock/epochs/root");
    let root_resp = state
        .http_client
        .get(&root_url)
        .timeout(Duration::from_secs(10))
        .header("authorization", &auth_header)
        .send()
        .await
        .map_err(|e| ProxyError::UpstreamFailure(format!("epoch root fetch failed: {e}")))?;

    if !root_resp.status().is_success() {
        return Err(ProxyError::UpstreamFailure(format!(
            "peer GET /_caplock/epochs/root returned HTTP {}",
            root_resp.status()
        )));
    }
    let root_bytes = read_bounded_peer_bytes(root_resp, MAX_BODY_BYTES).await?;
    let peer_root: EpochRootResponse = serde_json::from_slice(&root_bytes).map_err(|e| {
        ProxyError::UpstreamFailure(format!("invalid peer EpochRootResponse JSON: {e}"))
    })?;
    if peer_root.schema != EPOCH_ROOT_SCHEMA_V1 {
        return Err(ProxyError::UpstreamFailure(format!(
            "unexpected peer EpochRootResponse schema `{}`",
            peer_root.schema
        )));
    }

    let local_root = hex::encode(state.epoch_tree.merkle_root());
    if peer_root
        .merkle_root
        .trim()
        .eq_ignore_ascii_case(&local_root)
    {
        return Ok(EpochSyncResponse {
            schema: EPOCH_SYNC_SCHEMA_V1.to_string(),
            merkle_root: peer_root.merkle_root,
            converged: true,
            applied_count: 0,
            duplicate_count: 0,
            rejected_count: 0,
            next_cursor: peer_root.frame_cursor,
            missing_frames_b64: Vec::new(),
        });
    }

    // Collect local signed frames (up to MAX_EPOCH_SYNC_BATCH) to push in the same RTT.
    let local_cursor = state.epoch_sync_log.cursor();
    let local_since =
        local_cursor.saturating_sub(u64::try_from(MAX_EPOCH_SYNC_BATCH).unwrap_or(u64::MAX));
    let (local_wires, _) = state
        .epoch_sync_log
        .frames_since(local_since, MAX_EPOCH_SYNC_BATCH);
    let frames_b64: Vec<String> = local_wires.iter().map(encode_frame_b64).collect();

    let sync_req = EpochSyncRequest {
        schema: EPOCH_SYNC_SCHEMA_V1.to_string(),
        peer_spiffe_id: state.config.proxy_spiffe_id.clone(),
        peer_merkle_root: local_root,
        since_cursor,
        max_frames: MAX_EPOCH_SYNC_BATCH,
        frames_b64,
    };

    let sync_url = format!("{base}/_caplock/epochs/sync");
    let sync_http = state
        .http_client
        .post(&sync_url)
        .timeout(Duration::from_secs(10))
        .header("authorization", &auth_header)
        .json(&sync_req)
        .send()
        .await
        .map_err(|e| ProxyError::UpstreamFailure(format!("epoch sync POST failed: {e}")))?;

    if !sync_http.status().is_success() {
        return Err(ProxyError::UpstreamFailure(format!(
            "peer POST /_caplock/epochs/sync returned HTTP {}",
            sync_http.status()
        )));
    }

    let sync_bytes = read_bounded_peer_bytes(sync_http, MAX_BODY_BYTES).await?;
    let mut sync_resp: EpochSyncResponse = serde_json::from_slice(&sync_bytes).map_err(|e| {
        ProxyError::UpstreamFailure(format!("invalid peer EpochSyncResponse JSON: {e}"))
    })?;
    if sync_resp.schema != EPOCH_SYNC_SCHEMA_V1 {
        return Err(ProxyError::UpstreamFailure(format!(
            "unexpected peer EpochSyncResponse schema `{}`",
            sync_resp.schema
        )));
    }

    if !sync_resp.missing_frames_b64.is_empty() {
        let _ = apply_incoming_sync_frames(state, &sync_resp.missing_frames_b64)?;
    }

    let post_local_root = hex::encode(state.epoch_tree.merkle_root());
    sync_resp.converged = post_local_root.eq_ignore_ascii_case(sync_resp.merkle_root.trim());

    Ok(sync_resp)
}

#[inline]
fn encode_frame_b64(wire: &[u8; EPOCH_REVOCATION_FRAME_BYTES]) -> String {
    URL_SAFE_NO_PAD.encode(wire)
}

/// Exact unpadded `Base64URL` character length of a 92-byte `EpochRevocationFrame/v1` (`ceil(92 * 4 / 3)`).
const EPOCH_FRAME_B64URL_LEN: usize = 123;

fn decode_frames_b64(frames_b64: &[String]) -> (Vec<[u8; EPOCH_REVOCATION_FRAME_BYTES]>, usize) {
    let mut decoded = Vec::with_capacity(frames_b64.len());
    let mut rejected = 0_usize;
    let mut stack_buf = [0_u8; 96];
    for raw in frames_b64 {
        let trimmed = raw.trim();
        if trimmed.len() != EPOCH_FRAME_B64URL_LEN {
            rejected = rejected.saturating_add(1);
            continue;
        }
        let Ok(written) = URL_SAFE_NO_PAD.decode_slice(trimmed.as_bytes(), &mut stack_buf) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        if written != EPOCH_REVOCATION_FRAME_BYTES {
            rejected = rejected.saturating_add(1);
            continue;
        }
        let Ok(arr) = <[u8; EPOCH_REVOCATION_FRAME_BYTES]>::try_from(&stack_buf[..written]) else {
            rejected = rejected.saturating_add(1);
            continue;
        };
        decoded.push(arr);
    }
    (decoded, rejected)
}

async fn read_bounded_peer_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<bytes::Bytes, ProxyError> {
    if let Some(len) = resp.content_length() {
        match usize::try_from(len) {
            Ok(n) if n <= max_bytes => {}
            _ => {
                return Err(ProxyError::UpstreamFailure(format!(
                    "peer epoch sync response exceeds {max_bytes}-byte limit"
                )));
            }
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ProxyError::UpstreamFailure(format!("failed reading peer response: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ProxyError::UpstreamFailure(format!(
                "peer epoch sync response exceeded {max_bytes}-byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(bytes::Bytes::from(buf))
}
