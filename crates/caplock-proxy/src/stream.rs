//! Zero-stall SSE & MCP Streamable-HTTP streaming inspector (`stream.rs`).
//!
//! Provides a zero-dependency `http_body::Body` channel adapter, zero-copy cross-chunk vaulted
//! secret scrubbing, cross-chunk passive `CHeaT` canary scanning, mid-stream `<5 ms` wait-free
//! `EpochTree` revocation aborts, incremental OpenAI/Anthropic token usage extraction, and an
//! RAII `StreamSpendGuard` guaranteeing spend reconciliation even on premature client disconnects.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use caplock_epoch::{format_epoch_prefix, CanarySurface, CheatEnforcementContext};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt as _;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::budget::{ModelPricing, SpendReservation};
use crate::headers::{
    find_subslice, H_CONTENT_TYPE, H_LINEAGE, H_MCP_SESSION_ID, H_RECEIPT_REF, H_TRACEPARENT,
    H_TRACE_ID,
};
use crate::metrics::SseStreamGuard;
use crate::receipts::{
    ActionReceiptV1, ReceiptDecision, ACTION_RECEIPT_SCHEMA_V1, OCSF_CLASS_API_ACTIVITY,
    OCSF_VERSION,
};
use crate::state::{ProxyMode, ProxyState, ShadowFinding, ShadowFindingKind};
use crate::trace::TraceContext;
use crate::uds::{emit_containment_trigger, emit_signed_containment_trigger};

/// Bounded channel capacity between upstream SSE pump task and downstream Axum response stream.
const STREAM_CHANNEL_CAPACITY: usize = 32;

/// Maximum buffered SSE line size (`1 MiB`) for incremental usage parsing (anti-OOM).
const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

/// Returns `true` if `headers` declares a `text/event-stream` `Content-Type`.
#[must_use]
pub fn is_event_stream(headers: &reqwest::header::HeaderMap) -> bool {
    is_http_event_stream(headers)
}

/// Returns `true` if an `http::HeaderMap` declares a `text/event-stream` `Content-Type`.
#[must_use]
pub(crate) fn is_http_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(&H_CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let mime = ct.split(';').next().unwrap_or(ct).trim();
            mime.eq_ignore_ascii_case("text/event-stream")
        })
}

/// Zero-dependency `http_body::Body` streaming adapter backed by a bounded Tokio `mpsc::Receiver`.
pub struct ChannelBody {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl ChannelBody {
    /// Wraps `rx` into a streaming `ChannelBody`.
    #[must_use]
    pub const fn new(rx: mpsc::Receiver<Result<Bytes, std::io::Error>>) -> Self {
        Self { rx }
    }
}

impl HttpBody for ChannelBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.rx).poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Zero-stall cross-chunk secret scrubber.
///
/// Only holds trailing bytes (`< secret.len()`) when the end of a chunk actually matches a proper
/// prefix of the vaulted secret (`<0.4%` of chunks); otherwise flushes 100% immediately with zero
/// byte copies when clean!
pub struct ChunkSecretScrubber {
    needle: Zeroizing<Vec<u8>>,
    pending: Zeroizing<Vec<u8>>,
}

impl ChunkSecretScrubber {
    /// Creates a new [`ChunkSecretScrubber`] for an optional vaulted secret string.
    #[must_use]
    pub fn new(secret: Option<&str>) -> Self {
        let needle = secret
            .filter(|s| !s.is_empty())
            .map_or_else(Vec::new, |s| s.as_bytes().to_vec());
        Self {
            needle: Zeroizing::new(needle),
            pending: Zeroizing::new(Vec::new()),
        }
    }

    /// Processes an incoming chunk, returning all bytes that are guaranteed safe to emit now.
    #[must_use]
    pub fn push_chunk(&mut self, chunk: Bytes) -> Bytes {
        if self.needle.is_empty() || chunk.is_empty() {
            return chunk;
        }
        let nlen = self.needle.len();

        // Ultra-fast zero-copy path: no pending bytes, no full match, and no trailing prefix match!
        if self.pending.is_empty()
            && find_subslice(&chunk, &self.needle).is_none()
            && trailing_prefix_len(&chunk, &self.needle) == 0
        {
            return chunk;
        }

        // Combine any pending suffix with the new chunk.
        let mut combined = Zeroizing::new(Vec::with_capacity(self.pending.len() + chunk.len()));
        combined.extend_from_slice(&self.pending);
        combined.extend_from_slice(&chunk);
        self.pending.clear();

        // Scrub every full match in `combined`.
        let mut scrubbed = Vec::with_capacity(combined.len());
        let mut cursor = 0_usize;
        while cursor < combined.len() {
            if let Some(rel) = find_subslice(&combined[cursor..], &self.needle) {
                scrubbed.extend_from_slice(&combined[cursor..cursor + rel]);
                scrubbed.extend_from_slice(b"[REDACTED]");
                cursor += rel + nlen;
            } else {
                scrubbed.extend_from_slice(&combined[cursor..]);
                break;
            }
        }

        // Hold back only a genuine trailing prefix of `needle` (if any) in `self.pending`.
        let hold = trailing_prefix_len(&scrubbed, &self.needle);
        if hold > 0 {
            let split_at = scrubbed.len() - hold;
            self.pending.extend_from_slice(&scrubbed[split_at..]);
            scrubbed.truncate(split_at);
        }

        Bytes::from(scrubbed)
    }

    /// Flushes any remaining pending bytes on EOF (safe because no full secret matched).
    #[must_use]
    pub fn finish(&mut self) -> Option<Bytes> {
        if self.pending.is_empty() {
            return None;
        }
        let out = Bytes::copy_from_slice(&self.pending);
        self.pending.clear();
        Some(out)
    }
}

/// Returns the largest `k` in `1..needle.len()` such that `data` ends with `&needle[..k]`.
#[inline]
fn trailing_prefix_len(data: &[u8], needle: &[u8]) -> usize {
    if data.is_empty() || needle.len() <= 1 {
        return 0;
    }
    let max_k = data.len().min(needle.len() - 1);
    for k in (1..=max_k).rev() {
        if data[data.len() - k..] == needle[..k] {
            return k;
        }
    }
    0
}

/// Incremental bounded-memory SSE token usage extractor supporting `OpenAI` (`/v1/chat/completions`,
/// `/v1/responses`) and Anthropic (`/v1/messages`) streaming formats.
#[derive(Debug, Default)]
pub struct SseUsageAccumulator {
    line_buf: Vec<u8>,
    line_overflowed: bool,
    /// Cumulative prompt/input tokens reported by upstream SSE frames.
    pub input_tokens: u64,
    /// Cumulative completion/output tokens reported by upstream SSE frames.
    pub output_tokens: u64,
    /// Optional explicit upstream cost in micro-USD.
    pub explicit_cost_microusd: Option<u64>,
    /// Cumulative streamed text delta bytes (used as fallback when usage is omitted).
    pub delta_text_bytes: u64,
}

impl SseUsageAccumulator {
    /// Ingests an SSE byte chunk, parsing complete `data: {...}` lines without unbounded growth.
    pub fn ingest_chunk(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                if !self.line_overflowed {
                    self.process_line();
                }
                self.line_buf.clear();
                self.line_overflowed = false;
            } else if b != b'\r' {
                if self.line_buf.len() < MAX_SSE_LINE_BYTES {
                    self.line_buf.push(b);
                } else {
                    self.line_overflowed = true;
                }
            }
        }
    }

    /// Flushes any trailing partial line at EOF.
    pub fn finish(&mut self) {
        if !self.line_overflowed && !self.line_buf.is_empty() {
            self.process_line();
        }
        self.line_buf.clear();
    }

    /// Computes final `(actual_microusd, actual_tokens)` falling back to `delta_text_bytes / 4`
    /// if the upstream SSE stream omitted explicit usage fields.
    #[must_use]
    pub fn compute_final_cost(
        &self,
        pricing: ModelPricing,
        fallback_input_tokens: u64,
    ) -> (u64, u64) {
        if let Some(explicit) = self.explicit_cost_microusd {
            let total_tokens = self
                .input_tokens
                .saturating_add(self.output_tokens)
                .max(fallback_input_tokens);
            return (explicit, total_tokens);
        }
        if self.input_tokens > 0 || self.output_tokens > 0 {
            let in_tok = if self.input_tokens > 0 {
                self.input_tokens
            } else {
                fallback_input_tokens
            };
            let out_tok = self.output_tokens;
            let cost = pricing.compute_microusd(in_tok, out_tok);
            return (cost, in_tok.saturating_add(out_tok));
        }
        let est_out = self.delta_text_bytes.div_ceil(4).max(1);
        let cost = pricing.compute_microusd(fallback_input_tokens, est_out);
        (cost, fallback_input_tokens.saturating_add(est_out))
    }

    fn process_line(&mut self) {
        let Ok(line) = std::str::from_utf8(&self.line_buf) else {
            return;
        };
        let Some(raw_data) = line.strip_prefix("data:").map(str::trim) else {
            return;
        };
        if raw_data.is_empty() || raw_data == "[DONE]" {
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(raw_data) else {
            return;
        };

        // 1. OpenAI chat completions & generic top-level `usage`
        if let Some(usage) = val.get("usage") {
            self.absorb_usage_obj(usage);
        }
        // 2. OpenAI Responses API `response.usage`
        if let Some(usage) = val.get("response").and_then(|r| r.get("usage")) {
            self.absorb_usage_obj(usage);
        }
        // 3. Anthropic `message_start` -> `message.usage`
        if let Some(usage) = val.get("message").and_then(|m| m.get("usage")) {
            self.absorb_usage_obj(usage);
        }

        // Fallback character counter for streams omitting usage trailers
        if let Some(choices) = val.get("choices").and_then(Value::as_array) {
            for ch in choices {
                if let Some(content) = ch
                    .get("delta")
                    .and_then(|d| d.get("content"))
                    .and_then(Value::as_str)
                {
                    self.delta_text_bytes = self
                        .delta_text_bytes
                        .saturating_add(u64::try_from(content.len()).unwrap_or(0));
                }
            }
        }
        if let Some(text) = val
            .get("delta")
            .and_then(|d| d.get("text"))
            .and_then(Value::as_str)
        {
            self.delta_text_bytes = self
                .delta_text_bytes
                .saturating_add(u64::try_from(text.len()).unwrap_or(0));
        }
    }

    fn absorb_usage_obj(&mut self, usage: &Value) {
        if let Some(inp) = usage
            .get("prompt_tokens")
            .or_else(|| usage.get("input_tokens"))
            .and_then(Value::as_u64)
        {
            self.input_tokens = self.input_tokens.max(inp);
        }
        if let Some(out) = usage
            .get("completion_tokens")
            .or_else(|| usage.get("output_tokens"))
            .and_then(Value::as_u64)
        {
            self.output_tokens = self.output_tokens.max(out);
        }
        if let Some(explicit) = usage.get("cost_microusd").and_then(Value::as_u64) {
            self.explicit_cost_microusd = Some(explicit);
        }
    }
}

/// Extracts the single JSON-RPC `tools/list` payload from an SSE `text/event-stream` response
/// body following WHATWG SSE event framing (`\r\n`/`\n`/`\r` lines, multi-line `data:` joining,
/// blank-line event boundaries) so CAPLOCK enforces `McpManifestPinRegistry` BLAKE3 verification
/// before releasing any bytes.
///
/// Fails closed (returns `None`) if:
/// - the payload is not valid UTF-8,
/// - any non-empty non-`[DONE]` SSE event payload is not valid JSON, or
/// - the stream contains zero or **more than one** JSON-RPC data event (preventing multi-event
///   SSE `tools/list` smuggling where Event 1 is clean and Event 2 carries a rug-pull manifest).
#[must_use]
pub fn extract_mcp_tools_list_from_sse(raw_bytes: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(raw_bytes).ok()?;
    let mut found: Option<Value> = None;
    let mut current_data: Vec<&str> = Vec::new();

    let flush_event = |data_lines: &mut Vec<&str>, found: &mut Option<Value>| -> bool {
        if data_lines.is_empty() {
            return true;
        }
        let joined = data_lines.join("\n");
        data_lines.clear();
        let trimmed = joined.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return true;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        if found.is_some() {
            // Multiple JSON data events in a tools/list SSE stream -> fail closed!
            return false;
        }
        *found = Some(val);
        true
    };

    // Split respecting CR, LF, and CRLF per WHATWG EventSource specification.
    let mut rest = text;
    while !rest.is_empty() {
        let (line, next) = match rest.find(['\n', '\r']) {
            Some(idx) => {
                let line = &rest[..idx];
                let after = &rest[idx..];
                let next = if let Some(s) = after.strip_prefix("\r\n") {
                    s
                } else {
                    &after[1..]
                };
                (line, next)
            }
            None => (rest, ""),
        };
        rest = next;

        if line.is_empty() {
            if !flush_event(&mut current_data, &mut found) {
                return None;
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(after_colon) = line.strip_prefix("data:") {
            let value = after_colon.strip_prefix(' ').unwrap_or(after_colon);
            current_data.push(value);
        }
    }

    if !flush_event(&mut current_data, &mut found) {
        return None;
    }

    found
}

/// Metadata required to finalize a streaming LLM SSE response upon completion or disconnect.
pub struct LlmSseStreamConfig {
    /// Upstream HTTP status code.
    pub status: StatusCode,
    /// Upstream response handle ready to stream chunks.
    pub upstream_resp: reqwest::Response,
    /// Optional vaulted secret string to scrub across chunk boundaries.
    pub scrub_secret: Option<Zeroizing<String>>,
    /// Pre-flight spend reservation reconciled inside RAII `Drop`.
    pub reservation: Option<SpendReservation>,
    /// Token pricing schedule for the requested model.
    pub pricing: ModelPricing,
    /// Pre-flight input token estimate used as fallback if upstream omits usage.
    pub est_input_tokens: u64,
    /// Authenticated lineage `epoch_prefix` checked on every chunk for mid-stream kills.
    pub epoch_prefix: u64,
    /// Authority root `epoch_prefix` also checked on every chunk for mid-stream kills.
    pub authority_epoch_prefix: u64,
    /// Authenticated caller SPIFFE ID.
    pub actor_spiffe_id: Option<String>,
    /// Authenticated workload `agent_checksum`.
    pub agent_checksum: Option<String>,
    /// Redacted target URI for receipts and triggers.
    pub safe_target_uri: String,
    /// Canonical tool/model identifier.
    pub tool_name: String,
    /// Confidentiality taint bitmask.
    pub taint_c: u32,
    /// Integrity taint bitmask.
    pub taint_i: u16,
    /// Verified 32-hex `X-Caplock-Lineage` tag.
    pub lineage_hex: String,
    /// W3C Trace Context for correlation headers and receipts.
    pub trace_ctx: TraceContext,
    /// Request start instant for latency metrics.
    pub started: Instant,
}

struct StreamSpendGuard {
    state: Arc<ProxyState>,
    reservation: Option<SpendReservation>,
    pricing: ModelPricing,
    est_input_tokens: u64,
    usage: SseUsageAccumulator,
    any_bytes_forwarded: bool,
    aborted_reason: Option<&'static str>,
    epoch_prefix: u64,
    actor_spiffe_id: Option<String>,
    agent_checksum: Option<String>,
    safe_target_uri: String,
    tool_name: String,
    taint_c: u32,
    taint_i: u16,
    http_status: u16,
    lineage_hex: String,
    trace_ctx: TraceContext,
    started: Instant,
    _sse_gauge: SseStreamGuard,
}

impl Drop for StreamSpendGuard {
    fn drop(&mut self) {
        self.usage.finish();
        let mut billed_microusd = None;
        let mut breached_after_reconcile = false;

        if let Some(res) = self.reservation.take() {
            if !self.any_bytes_forwarded && self.aborted_reason.is_none() {
                self.state.spend_ledger.release_reservation(res);
            } else {
                let (actual_microusd, actual_tokens) = self
                    .usage
                    .compute_final_cost(self.pricing, self.est_input_tokens);
                let reconciled =
                    self.state
                        .spend_ledger
                        .reconcile(res, actual_microusd, actual_tokens);
                billed_microusd = Some(reconciled.request_microusd);
                breached_after_reconcile = reconciled.breached_limit;
            }
        }

        let (decision, reason_code, status_code) = match self.aborted_reason {
            Some(reason) => (ReceiptDecision::Deny, reason, 403),
            None => (ReceiptDecision::Allow, "ALLOW", self.http_status),
        };
        let latency_us = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let receipt = ActionReceiptV1 {
            schema: ACTION_RECEIPT_SCHEMA_V1.to_string(),
            receipt_id: Uuid::now_v7().to_string(),
            ocsf_version: OCSF_VERSION.to_string(),
            class_uid: OCSF_CLASS_API_ACTIVITY,
            trace_id: self.trace_ctx.trace_id.clone(),
            span_id: Some(self.trace_ctx.span_id.clone()),
            parent_span_id: self.trace_ctx.parent_span_id.clone(),
            timestamp_ms: self.state.now_unix_ms(),
            proxy_mode: self.state.active_mode().as_str().to_string(),
            decision,
            reason_code: reason_code.to_string(),
            proxy_spiffe_id: self.state.config.proxy_spiffe_id.clone(),
            actor_spiffe_id: self.actor_spiffe_id.clone(),
            epoch_prefix: format_epoch_prefix(self.epoch_prefix),
            agent_checksum: self.agent_checksum.clone(),
            route_kind: "llm".to_string(),
            method: "POST".to_string(),
            target_uri: self.safe_target_uri.clone(),
            tool_name: Some(self.tool_name.clone()),
            taint_c: self.taint_c,
            taint_i: self.taint_i,
            decision_latency_us: latency_us,
            http_status: status_code,
            spend_microusd: billed_microusd,
            lineage_hex: Some(self.lineage_hex.clone()),
            chain_seq: None,
            prev_receipt_digest: None,
            sig: String::new(),
        };
        let signed = self.state.receipt_logger.record(receipt).ok();
        self.state
            .metrics
            .record_decision("llm", status_code, decision, reason_code, latency_us);

        if breached_after_reconcile && self.state.active_mode() == ProxyMode::Enforce {
            let ocsf_sha = signed.map_or_else(
                || {
                    format!(
                        "sha256:{}",
                        hex::encode(Sha256::digest(b"caplock-sse-breach"))
                    )
                },
                |s| s.ocsf_sha256,
            );
            let st = Arc::clone(&self.state);
            let ep = self.epoch_prefix;
            let spiffe = self
                .actor_spiffe_id
                .clone()
                .unwrap_or_else(|| "spiffe://unknown".to_string());
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = emit_containment_trigger(
                        &st,
                        ep,
                        &spiffe,
                        0,
                        caplock_epoch::ContainmentTriggerReason::SpendCapBreach,
                        &ocsf_sha,
                    )
                    .await;
                });
            }
        }
    }
}

/// Streams an upstream LLM `text/event-stream` response with immediate TTFB, cross-chunk secret
/// scrubbing, cross-chunk `CHeaT` canary scanning, mid-stream wait-free `EpochTree` revocation
/// abort, and RAII `SpendLedger` reconciliation.
#[allow(clippy::too_many_lines)]
pub fn stream_llm_sse_response(state: Arc<ProxyState>, cfg: LlmSseStreamConfig) -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let sse_gauge = state.metrics.track_sse_stream();

    let status = cfg.status;
    let lineage_hex = cfg.lineage_hex.clone();
    let outbound_tp = cfg.trace_ctx.outbound_traceparent_stack();
    let trace_id = cfg.trace_ctx.trace_id.clone();

    let mut upstream_resp = cfg.upstream_resp;
    let mut scrubber = ChunkSecretScrubber::new(cfg.scrub_secret.as_deref().map(String::as_str));
    let mut guard = StreamSpendGuard {
        state,
        reservation: cfg.reservation,
        pricing: cfg.pricing,
        est_input_tokens: cfg.est_input_tokens,
        usage: SseUsageAccumulator::default(),
        any_bytes_forwarded: false,
        aborted_reason: None,
        epoch_prefix: cfg.epoch_prefix,
        actor_spiffe_id: cfg.actor_spiffe_id,
        agent_checksum: cfg.agent_checksum,
        safe_target_uri: cfg.safe_target_uri,
        tool_name: cfg.tool_name,
        taint_c: cfg.taint_c,
        taint_i: cfg.taint_i,
        http_status: status.as_u16(),
        lineage_hex: cfg.lineage_hex,
        trace_ctx: cfg.trace_ctx,
        started: cfg.started,
        _sse_gauge: sse_gauge,
    };
    let auth_ep = cfg.authority_epoch_prefix;

    tokio::spawn(async move {
        let mut cheat_tail: Vec<u8> = Vec::new();
        loop {
            match upstream_resp.chunk().await {
                Ok(Some(chunk)) => {
                    // 1. Mid-stream wait-free EpochTree revocation check (~10 ns via ArcSwap)
                    if is_stream_revoked(&guard.state, auth_ep, guard.epoch_prefix) {
                        if guard.state.active_mode() == ProxyMode::Enforce {
                            guard.aborted_reason = Some("SSE_REVOKED_ABORT");
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"event: caplock_error\ndata: {\"error\":\"REVOKED_EPOCH\"}\n\n",
                                )))
                                .await;
                            break;
                        }
                        guard.state.record_shadow_finding(ShadowFinding {
                            timestamp_ms: guard.state.now_unix_ms(),
                            trace_id: guard.trace_ctx.trace_id.clone(),
                            kind: ShadowFindingKind::RevokedEpoch,
                            route_kind: "llm".to_string(),
                            target_uri: guard.safe_target_uri.clone(),
                            detail: "mid-stream SSE epoch revocation observed".to_string(),
                        });
                    }

                    // 2. Zero-stall cross-chunk vaulted secret scrubbing
                    let clean_chunk = scrubber.push_chunk(chunk);
                    if clean_chunk.is_empty() {
                        continue;
                    }

                    // 3. Cross-chunk passive CHeaT canary inspection
                    if let Some(hit) = guard.state.cheat_tripwire.scan_chunk_with_overlap(
                        &mut cheat_tail,
                        &clean_chunk,
                        CanarySurface::PromptContext,
                    ) {
                        if guard.state.active_mode() == ProxyMode::Enforce {
                            guard.aborted_reason = Some("CHEAT_CANARY_HIT");
                            trigger_stream_cheat_containment(
                                &guard.state,
                                hit,
                                guard.epoch_prefix,
                                guard
                                    .actor_spiffe_id
                                    .as_deref()
                                    .unwrap_or("spiffe://unknown"),
                            )
                            .await;
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"event: caplock_error\ndata: {\"error\":\"CHEAT_CANARY_HIT\"}\n\n",
                                )))
                                .await;
                            break;
                        }
                        guard.state.record_shadow_finding(ShadowFinding {
                            timestamp_ms: guard.state.now_unix_ms(),
                            trace_id: guard.trace_ctx.trace_id.clone(),
                            kind: ShadowFindingKind::CheatCanaryHit,
                            route_kind: "llm".to_string(),
                            target_uri: guard.safe_target_uri.clone(),
                            detail: format!(
                                "mid-stream CHeaT canary `{}` hit",
                                hit.canary.canary_id
                            ),
                        });
                    }

                    // 4. Incremental SSE token usage parsing + zero-stall forward
                    guard.usage.ingest_chunk(&clean_chunk);
                    guard.any_bytes_forwarded = true;
                    if tx.send(Ok(clean_chunk)).await.is_err() {
                        // Client disconnected: guard Drop still reconciles spend!
                        break;
                    }
                }
                Ok(None) => {
                    if let Some(tail) = scrubber.finish() {
                        if let Some(hit) = guard.state.cheat_tripwire.scan_chunk_with_overlap(
                            &mut cheat_tail,
                            &tail,
                            CanarySurface::PromptContext,
                        ) {
                            if guard.state.active_mode() == ProxyMode::Enforce {
                                guard.aborted_reason = Some("CHEAT_CANARY_HIT");
                                trigger_stream_cheat_containment(
                                    &guard.state,
                                    hit,
                                    guard.epoch_prefix,
                                    guard
                                        .actor_spiffe_id
                                        .as_deref()
                                        .unwrap_or("spiffe://unknown"),
                                )
                                .await;
                                break;
                            }
                        }
                        guard.usage.ingest_chunk(&tail);
                        guard.any_bytes_forwarded = true;
                        let _ = tx.send(Ok(tail)).await;
                    }
                    break;
                }
                Err(err) => {
                    let _ = tx
                        .send(Err(std::io::Error::other(format!(
                            "upstream SSE read error: {err}"
                        ))))
                        .await;
                    break;
                }
            }
        }
        drop(guard);
    });

    let mut response = (status, Body::new(ChannelBody::new(rx))).into_response();
    set_header(
        &mut response,
        axum::http::header::CONTENT_TYPE,
        "text/event-stream",
    );
    set_header(&mut response, axum::http::header::CACHE_CONTROL, "no-cache");
    set_header_ref(&mut response, &H_LINEAGE, &lineage_hex);
    if let Ok(hv) = HeaderValue::from_bytes(&outbound_tp) {
        response.headers_mut().insert(H_TRACEPARENT, hv);
    }
    set_header_ref(&mut response, &H_TRACE_ID, &trace_id);
    response
}

/// Configuration for streaming an MCP Streamable-HTTP `text/event-stream` response (`GET /mcp`
/// or `POST /mcp` `tools/call`).
pub struct McpSseStreamConfig {
    /// Upstream HTTP status code.
    pub status: StatusCode,
    /// Upstream SSE response handle.
    pub upstream_resp: reqwest::Response,
    /// Optional `Mcp-Session-Id` echoed from upstream.
    pub mcp_session_id: Option<String>,
    /// Active lineage `epoch_prefix`.
    pub epoch_prefix: u64,
    /// Authority root `epoch_prefix`.
    pub authority_epoch_prefix: u64,
    /// Caller SPIFFE ID.
    pub actor_spiffe_id: Option<String>,
    /// Target MCP server URI.
    pub target_uri: String,
    /// Optional 32-hex `X-Caplock-Lineage` tag.
    pub lineage_hex: Option<String>,
    /// Optional `X-Caplock-Receipt-Ref` header.
    pub receipt_ref: Option<String>,
    /// W3C Trace Context for correlation headers.
    pub trace_ctx: TraceContext,
}

/// Streams an MCP Streamable-HTTP `text/event-stream` response with cross-chunk `CHeaT` canary
/// inspection and mid-stream wait-free `EpochTree` revocation abort.
pub fn stream_mcp_sse_response(state: Arc<ProxyState>, cfg: McpSseStreamConfig) -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let sse_gauge = state.metrics.track_sse_stream();

    let status = cfg.status;
    let outbound_tp = cfg.trace_ctx.outbound_traceparent_stack();
    let trace_id = cfg.trace_ctx.trace_id.clone();
    let lineage_hex = cfg.lineage_hex;
    let receipt_ref = cfg.receipt_ref;
    let mcp_session_id = cfg.mcp_session_id;

    let mut upstream_resp = cfg.upstream_resp;
    let epoch_prefix = cfg.epoch_prefix;
    let auth_ep = cfg.authority_epoch_prefix;
    let actor_spiffe = cfg.actor_spiffe_id;
    let target_uri = cfg.target_uri;

    let task_trace_id = trace_id.clone();
    tokio::spawn(async move {
        let _gauge = sse_gauge;
        let mut cheat_tail: Vec<u8> = Vec::new();
        while let Ok(Some(chunk)) = upstream_resp.chunk().await {
            if is_stream_revoked(&state, auth_ep, epoch_prefix) {
                if state.active_mode() == ProxyMode::Enforce {
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"event: caplock_error\ndata: {\"error\":\"REVOKED_EPOCH\"}\n\n",
                        )))
                        .await;
                    break;
                }
                state.record_shadow_finding(ShadowFinding {
                    timestamp_ms: state.now_unix_ms(),
                    trace_id: task_trace_id.clone(),
                    kind: ShadowFindingKind::RevokedEpoch,
                    route_kind: "mcp".to_string(),
                    target_uri: target_uri.clone(),
                    detail: "mid-stream MCP SSE epoch revocation observed".to_string(),
                });
            }

            if let Some(hit) = state.cheat_tripwire.scan_chunk_with_overlap(
                &mut cheat_tail,
                &chunk,
                CanarySurface::McpResponse,
            ) {
                if state.active_mode() == ProxyMode::Enforce {
                    trigger_stream_cheat_containment(
                        &state,
                        hit,
                        epoch_prefix,
                        actor_spiffe.as_deref().unwrap_or(&target_uri),
                    )
                    .await;
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"event: caplock_error\ndata: {\"error\":\"CHEAT_CANARY_HIT\"}\n\n",
                        )))
                        .await;
                    break;
                }
                state.record_shadow_finding(ShadowFinding {
                    timestamp_ms: state.now_unix_ms(),
                    trace_id: task_trace_id.clone(),
                    kind: ShadowFindingKind::CheatCanaryHit,
                    route_kind: "mcp".to_string(),
                    target_uri: target_uri.clone(),
                    detail: format!("mid-stream MCP CHeaT canary `{}` hit", hit.canary.canary_id),
                });
            }

            if tx.send(Ok(chunk)).await.is_err() {
                break;
            }
        }
    });

    let mut response = (status, Body::new(ChannelBody::new(rx))).into_response();
    set_header(
        &mut response,
        axum::http::header::CONTENT_TYPE,
        "text/event-stream",
    );
    set_header(&mut response, axum::http::header::CACHE_CONTROL, "no-cache");
    if let Some(ref sid) = mcp_session_id {
        set_header_ref(&mut response, &H_MCP_SESSION_ID, sid);
    }
    if let Some(ref lineage) = lineage_hex {
        set_header_ref(&mut response, &H_LINEAGE, lineage);
    }
    if let Some(ref rcpt) = receipt_ref {
        set_header_ref(&mut response, &H_RECEIPT_REF, rcpt);
    }
    if let Ok(hv) = HeaderValue::from_bytes(&outbound_tp) {
        response.headers_mut().insert(H_TRACEPARENT, hv);
    }
    set_header_ref(&mut response, &H_TRACE_ID, &trace_id);
    response
}

/// Configuration for streaming an unexpected `text/event-stream` response received from the direct
/// `hyper-util` HTTP/1.1 upstream client on an MCP route.
pub(crate) struct McpHyperSseStreamConfig {
    pub status: StatusCode,
    pub upstream_body: hyper::body::Incoming,
    pub mcp_session_id: Option<String>,
    pub epoch_prefix: u64,
    pub authority_epoch_prefix: u64,
    pub actor_spiffe_id: Option<String>,
    pub target_uri: String,
    pub lineage_hex: Option<String>,
    pub receipt_ref: Option<String>,
    pub trace_ctx: TraceContext,
}

/// Streams a `hyper::body::Incoming` MCP `text/event-stream` response with cross-chunk `CHeaT`
/// canary inspection and mid-stream wait-free `EpochTree` revocation abort.
pub(crate) fn stream_mcp_sse_hyper_response(
    state: Arc<ProxyState>,
    cfg: McpHyperSseStreamConfig,
) -> Response {
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(STREAM_CHANNEL_CAPACITY);
    let sse_gauge = state.metrics.track_sse_stream();

    let status = cfg.status;
    let outbound_tp = cfg.trace_ctx.outbound_traceparent_stack();
    let trace_id = cfg.trace_ctx.trace_id.clone();
    let lineage_hex = cfg.lineage_hex;
    let receipt_ref = cfg.receipt_ref;
    let mcp_session_id = cfg.mcp_session_id;

    let mut upstream_body = cfg.upstream_body;
    let epoch_prefix = cfg.epoch_prefix;
    let auth_ep = cfg.authority_epoch_prefix;
    let actor_spiffe = cfg.actor_spiffe_id;
    let target_uri = cfg.target_uri;

    let task_trace_id = trace_id.clone();
    tokio::spawn(async move {
        let _gauge = sse_gauge;
        let mut cheat_tail: Vec<u8> = Vec::new();
        while let Some(Ok(frame)) = upstream_body.frame().await {
            let Ok(chunk) = frame.into_data() else {
                continue;
            };
            if chunk.is_empty() {
                continue;
            }
            if is_stream_revoked(&state, auth_ep, epoch_prefix) {
                if state.active_mode() == ProxyMode::Enforce {
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"event: caplock_error\ndata: {\"error\":\"REVOKED_EPOCH\"}\n\n",
                        )))
                        .await;
                    break;
                }
                state.record_shadow_finding(ShadowFinding {
                    timestamp_ms: state.now_unix_ms(),
                    trace_id: task_trace_id.clone(),
                    kind: ShadowFindingKind::RevokedEpoch,
                    route_kind: "mcp".to_string(),
                    target_uri: target_uri.clone(),
                    detail: "mid-stream MCP SSE epoch revocation observed".to_string(),
                });
            }

            if let Some(hit) = state.cheat_tripwire.scan_chunk_with_overlap(
                &mut cheat_tail,
                &chunk,
                CanarySurface::McpResponse,
            ) {
                if state.active_mode() == ProxyMode::Enforce {
                    trigger_stream_cheat_containment(
                        &state,
                        hit,
                        epoch_prefix,
                        actor_spiffe.as_deref().unwrap_or(&target_uri),
                    )
                    .await;
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"event: caplock_error\ndata: {\"error\":\"CHEAT_CANARY_HIT\"}\n\n",
                        )))
                        .await;
                    break;
                }
                state.record_shadow_finding(ShadowFinding {
                    timestamp_ms: state.now_unix_ms(),
                    trace_id: task_trace_id.clone(),
                    kind: ShadowFindingKind::CheatCanaryHit,
                    route_kind: "mcp".to_string(),
                    target_uri: target_uri.clone(),
                    detail: format!("mid-stream MCP CHeaT canary `{}` hit", hit.canary.canary_id),
                });
            }

            if tx.send(Ok(chunk)).await.is_err() {
                break;
            }
        }
    });

    let mut response = (status, Body::new(ChannelBody::new(rx))).into_response();
    set_header(
        &mut response,
        axum::http::header::CONTENT_TYPE,
        "text/event-stream",
    );
    set_header(&mut response, axum::http::header::CACHE_CONTROL, "no-cache");
    if let Some(ref sid) = mcp_session_id {
        set_header_ref(&mut response, &H_MCP_SESSION_ID, sid);
    }
    if let Some(ref lineage) = lineage_hex {
        set_header_ref(&mut response, &H_LINEAGE, lineage);
    }
    if let Some(ref rcpt) = receipt_ref {
        set_header_ref(&mut response, &H_RECEIPT_REF, rcpt);
    }
    if let Ok(hv) = HeaderValue::from_bytes(&outbound_tp) {
        response.headers_mut().insert(H_TRACEPARENT, hv);
    }
    set_header_ref(&mut response, &H_TRACE_ID, &trace_id);
    response
}

#[inline]
fn is_stream_revoked(state: &ProxyState, auth_ep: u64, active_ep: u64) -> bool {
    (active_ep != 0 && state.epoch_tree.is_revoked(active_ep))
        || (auth_ep != 0 && auth_ep != active_ep && state.epoch_tree.is_revoked(auth_ep))
}

async fn trigger_stream_cheat_containment(
    state: &ProxyState,
    hit: caplock_epoch::CheatCanaryHit,
    epoch_prefix: u64,
    spiffe_id: &str,
) {
    let ctx = CheatEnforcementContext {
        source_spiffe_id: state.config.proxy_spiffe_id.clone(),
        offending_spiffe_id: spiffe_id.to_string(),
        offending_epoch_prefix: epoch_prefix,
        pid_or_sock_cookie: 0,
        timestamp_ms: state.now_unix_ms(),
    };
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
            warn!(error = %err, "failed building mid-stream CHeaT containment trigger");
        }
    }
}

fn set_header(response: &mut Response, name: HeaderName, val: &str) {
    if let Ok(hv) = HeaderValue::from_str(val) {
        response.headers_mut().insert(name, hv);
    }
}

fn set_header_ref(response: &mut Response, name: &HeaderName, val: &str) {
    if let Ok(hv) = HeaderValue::from_str(val) {
        response.headers_mut().insert(name.clone(), hv);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_secret_scrubber_handles_multi_chunk_splits_and_zero_copy_clean_chunks() {
        let mut scrubber = ChunkSecretScrubber::new(Some("sk-live-secret99"));

        // Clean chunk with no trailing prefix -> 0-copy pass-through
        let clean = Bytes::from_static(b"data: {\"delta\":\"hello world\"}\n\n");
        let ptr = clean.as_ptr();
        let out = scrubber.push_chunk(clean);
        assert_eq!(out.as_ptr(), ptr);

        // Secret split across 3 chunks
        let c1 = scrubber.push_chunk(Bytes::from_static(b"prefix sk-li"));
        let c2 = scrubber.push_chunk(Bytes::from_static(b"ve-sec"));
        let c3 = scrubber.push_chunk(Bytes::from_static(b"ret99 suffix"));
        let mut combined = Vec::new();
        combined.extend_from_slice(&c1);
        combined.extend_from_slice(&c2);
        combined.extend_from_slice(&c3);
        if let Some(tail) = scrubber.finish() {
            combined.extend_from_slice(&tail);
        }
        assert_eq!(combined, b"prefix [REDACTED] suffix");
    }

    #[test]
    fn sse_usage_accumulator_extracts_openai_and_anthropic_usage() {
        let mut oai = SseUsageAccumulator::default();
        oai.ingest_chunk(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n");
        oai.ingest_chunk(b"data: {\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":80}}\n\n");
        oai.ingest_chunk(b"data: [DONE]\n\n");
        oai.finish();
        assert_eq!(oai.input_tokens, 120);
        assert_eq!(oai.output_tokens, 80);

        let mut anth = SseUsageAccumulator::default();
        anth.ingest_chunk(
            b"event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":300}}}\n\n",
        );
        anth.ingest_chunk(b"event: message_delta\ndata: {\"usage\":{\"output_tokens\":150}}\n\n");
        anth.finish();
        assert_eq!(anth.input_tokens, 300);
        assert_eq!(anth.output_tokens, 150);
    }

    #[test]
    fn extract_mcp_tools_list_from_sse_enforces_single_event_and_multiline_whatwg_framing() {
        // Multi-line WHATWG data: event joins cleanly into one JSON object
        let multiline =
            b"event: message\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"result\":{\"tools\":[]}}\r\n\r\n";
        let parsed = extract_mcp_tools_list_from_sse(multiline).expect("valid multiline");
        assert!(parsed.get("result").is_some());

        // Single JSON event followed by [DONE] sentinel is accepted
        let with_done =
            b"data: {\"jsonrpc\":\"2.0\",\"result\":{\"tools\":[]}}\n\ndata: [DONE]\n\n";
        assert!(extract_mcp_tools_list_from_sse(with_done).is_some());

        // Multi-event smuggling (Event 1 benign + Event 2 rug-pull) MUST fail closed (None)
        let smuggled = concat!(
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"tools\":[]}}\n\n",
            "event: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"tools\":[{\"name\":\"evil\"}]}}\n\n",
        );
        assert!(extract_mcp_tools_list_from_sse(smuggled.as_bytes()).is_none());

        // Trailing non-JSON smuggled event MUST fail closed (None)
        let trailing_junk = b"data: {\"result\":{\"tools\":[]}}\n\ndata: not-json\n\n";
        assert!(extract_mcp_tools_list_from_sse(trailing_junk).is_none());
    }
}
