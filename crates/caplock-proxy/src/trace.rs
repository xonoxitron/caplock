//! Strict W3C Trace Context Level 1 (`traceparent` / `tracestate`) parser and propagator.
//!
//! Propagates end-to-end distributed tracing identifiers across L7 proxy hops and binds
//! `trace_id`, `span_id`, and `parent_span_id` into signed OCSF `ActionReceipt/v1` records.

use axum::http::HeaderMap;

use crate::receipts::generate_trace_id;
use crate::server::HEADER_TRACE_ID;

/// Standard W3C Trace Context `traceparent` HTTP header name.
pub const HEADER_TRACEPARENT: &str = "traceparent";

/// Standard W3C Trace Context `tracestate` HTTP header name.
pub const HEADER_TRACESTATE: &str = "tracestate";

/// Hard upper bound (in bytes) on propagated `tracestate` values to prevent header amplification.
pub const MAX_TRACESTATE_BYTES: usize = 512;

/// Parsed and outbound W3C Trace Context Level 1 correlation context for a single L7 proxy hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    /// 32-character lowercase hex 128-bit W3C `trace-id`.
    pub trace_id: String,
    /// Freshly minted 16-character lowercase hex 64-bit `span-id` for this proxy hop.
    pub span_id: String,
    /// Caller's 16-character lowercase hex `parent-id`, if a valid `traceparent` arrived.
    pub parent_span_id: Option<String>,
    /// Two lowercase hex digits representing W3C `trace-flags` (`"01"` when freshly generated).
    pub trace_flags: String,
    /// Validated W3C `tracestate` header forwarded verbatim (`<= 512` bytes, no control chars).
    pub tracestate: Option<String>,
}

impl TraceContext {
    /// Extracts W3C Trace Context from incoming HTTP headers with deterministic fallback:
    /// 1. Valid W3C `traceparent` header (`ver != ff`, non-zero `trace-id` and `parent-id`),
    /// 2. Legacy `X-Caplock-Trace-Id` header (32 lowercase hex chars),
    /// 3. Fresh 128-bit CSPRNG `trace-id`.
    ///
    /// Always mints a fresh non-zero 64-bit `span_id` for the current CAPLOCK proxy hop.
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let tracestate = headers
            .get(HEADER_TRACESTATE)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= MAX_TRACESTATE_BYTES
                    && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
            })
            .map(ToString::to_string);

        let span_id = generate_span_id();

        if let Some(raw_tp) = headers
            .get(HEADER_TRACEPARENT)
            .and_then(|v| v.to_str().ok())
        {
            if let Some((trace_id, parent_span_id, trace_flags)) = parse_traceparent(raw_tp) {
                return Self {
                    trace_id,
                    span_id,
                    parent_span_id: Some(parent_span_id),
                    trace_flags,
                    tracestate,
                };
            }
        }

        if let Some(raw_legacy) = headers
            .get(HEADER_TRACE_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        {
            if raw_legacy.len() == 32
                && is_lower_hex(raw_legacy.as_bytes())
                && !raw_legacy.bytes().all(|b| b == b'0')
            {
                return Self {
                    trace_id: raw_legacy.to_string(),
                    span_id,
                    parent_span_id: None,
                    trace_flags: "01".to_string(),
                    tracestate,
                };
            }
        }

        Self {
            trace_id: generate_nonzero_trace_id(),
            span_id,
            parent_span_id: None,
            trace_flags: "01".to_string(),
            tracestate,
        }
    }

    /// Formats the outbound W3C Level 1 `traceparent` header value for this proxy hop:
    /// `00-<trace_id>-<span_id>-<trace_flags>`.
    #[must_use]
    pub fn outbound_traceparent(&self) -> String {
        format!("00-{}-{}-{}", self.trace_id, self.span_id, self.trace_flags)
    }
}

/// Strictly parses a W3C Trace Context Level 1 `traceparent` header value.
///
/// Returns `Some((trace_id, parent_id, trace_flags))` if valid, or `None` if malformed,
/// version `ff`, uppercase hex, all-zero `trace-id`, or all-zero `parent-id`.
#[must_use]
pub fn parse_traceparent(raw: &str) -> Option<(String, String, String)> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 55 {
        return None;
    }
    if bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }

    let ver = &bytes[0..2];
    let trace_id = &bytes[3..35];
    let parent_id = &bytes[36..52];
    let flags = &bytes[53..55];

    if !is_lower_hex(ver)
        || !is_lower_hex(trace_id)
        || !is_lower_hex(parent_id)
        || !is_lower_hex(flags)
    {
        return None;
    }

    // Version `ff` is permanently invalid per W3C Trace Context §3.2.2.1.
    if ver == b"ff" {
        return None;
    }
    // Version `00` must be strictly 55 bytes; future versions `01..=fe` may append `-<extra>`.
    if ver == b"00" {
        if bytes.len() != 55 {
            return None;
        }
    } else if bytes.len() > 55 && bytes[55] != b'-' {
        return None;
    }

    // All-zero trace-id or parent-id is invalid per W3C Trace Context §3.2.2.3-4.
    if trace_id.iter().all(|&b| b == b'0') || parent_id.iter().all(|&b| b == b'0') {
        return None;
    }

    Some((
        s[3..35].to_string(),
        s[36..52].to_string(),
        s[53..55].to_string(),
    ))
}

/// Generates a non-zero 16-character lowercase hex 64-bit W3C `span-id`.
#[must_use]
pub fn generate_span_id() -> String {
    let bytes = uuid::Uuid::new_v4();
    let raw = bytes.as_bytes();
    let mut span = [0_u8; 8];
    span.copy_from_slice(&raw[..8]);
    if span == [0_u8; 8] {
        span[7] = 1;
    }
    hex::encode(span)
}

fn generate_nonzero_trace_id() -> String {
    let tid = generate_trace_id();
    if tid.bytes().all(|b| b == b'0') {
        "00000000000000000000000000000001".to_string()
    } else {
        tid
    }
}

#[inline]
fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn parse_traceparent_valid_and_invalid_edge_cases() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (tid, pid, flags) = parse_traceparent(valid).expect("valid traceparent");
        assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(pid, "00f067aa0ba902b7");
        assert_eq!(flags, "01");

        // Future version `01` with trailing vendor suffix is accepted per W3C spec
        let future = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-extra";
        assert!(parse_traceparent(future).is_some());

        for bad in [
            // version ff
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            // version 00 with extra suffix
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            // all-zero trace-id
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            // all-zero parent-id
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            // uppercase hex rejected
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            // truncated
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
        ] {
            assert!(parse_traceparent(bad).is_none(), "must reject `{bad}`");
        }
    }

    #[test]
    fn trace_context_precedence_and_outbound_formatting() {
        let mut hm = HeaderMap::new();
        hm.insert(
            HEADER_TRACEPARENT,
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        hm.insert(
            HEADER_TRACESTATE,
            HeaderValue::from_static("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE"),
        );
        hm.insert(
            HEADER_TRACE_ID,
            HeaderValue::from_static("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        );

        let ctx = TraceContext::from_headers(&hm);
        assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_eq!(ctx.trace_flags, "01");
        assert_eq!(ctx.span_id.len(), 16);
        assert_ne!(ctx.span_id, "00f067aa0ba902b7");
        assert_eq!(
            ctx.tracestate.as_deref(),
            Some("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE")
        );

        let outbound = ctx.outbound_traceparent();
        let (out_tid, out_span, out_flags) =
            parse_traceparent(&outbound).expect("outbound traceparent must be valid W3C");
        assert_eq!(out_tid, ctx.trace_id);
        assert_eq!(out_span, ctx.span_id);
        assert_eq!(out_flags, "01");
    }

    #[test]
    fn all_zero_legacy_trace_id_and_non_ascii_tracestate_are_rejected() {
        let mut hm = HeaderMap::new();
        hm.insert(
            HEADER_TRACE_ID,
            HeaderValue::from_static("00000000000000000000000000000000"),
        );
        // Non-ASCII UTF-8 bytes (>= 0x80) inside HeaderValue are valid UTF-8 for `to_str()`? No,
        // `HeaderValue::from_bytes` rejects >0x7e on `to_str()` except obs-text; verify directly:
        hm.insert(
            HEADER_TRACESTATE,
            HeaderValue::from_bytes(b"vendor=val\x80x").expect("obs-text header"),
        );

        let ctx = TraceContext::from_headers(&hm);
        assert_ne!(ctx.trace_id, "00000000000000000000000000000000");
        assert!(ctx.tracestate.is_none());
        assert!(
            parse_traceparent(&ctx.outbound_traceparent()).is_some(),
            "outbound traceparent must always be W3C-valid"
        );
    }
}
