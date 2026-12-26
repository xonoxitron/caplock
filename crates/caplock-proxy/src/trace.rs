//! Strict W3C Trace Context Level 1 (`traceparent` / `tracestate`) parser and propagator.
//!
//! Propagates end-to-end distributed tracing identifiers across L7 proxy hops and binds
//! `trace_id`, `span_id`, and `parent_span_id` into signed OCSF `ActionReceipt/v1` records.

use axum::http::HeaderMap;
use rand::RngCore as _;

use crate::headers::{H_TRACEPARENT, H_TRACESTATE, H_TRACE_ID};

const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

const HEX_PAIRS: [[u8; 2]; 256] = {
    let mut table = [[0_u8; 2]; 256];
    let mut i = 0_usize;
    while i < 256 {
        table[i] = [HEX_DIGITS[i >> 4], HEX_DIGITS[i & 0x0F]];
        i += 1;
    }
    table
};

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
    /// 3. Fresh 128-bit thread-local CSPRNG `trace-id`.
    ///
    /// Always mints a fresh non-zero 64-bit `span_id` for the current CAPLOCK proxy hop with
    /// zero per-request `getrandom()` syscalls.
    #[must_use]
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let tracestate = headers
            .get(&H_TRACESTATE)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && s.len() <= MAX_TRACESTATE_BYTES
                    && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
            })
            .map(ToString::to_string);

        if let Some(raw_tp) = headers.get(&H_TRACEPARENT).and_then(|v| v.to_str().ok()) {
            if let Some((trace_id, parent_span_id, trace_flags)) = parse_traceparent(raw_tp) {
                return Self {
                    trace_id,
                    span_id: generate_span_id(),
                    parent_span_id: Some(parent_span_id),
                    trace_flags,
                    tracestate,
                };
            }
        }

        if let Some(raw_legacy) = headers
            .get(&H_TRACE_ID)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        {
            if raw_legacy.len() == 32
                && is_lower_hex(raw_legacy.as_bytes())
                && !raw_legacy.bytes().all(|b| b == b'0')
            {
                return Self {
                    trace_id: raw_legacy.to_string(),
                    span_id: generate_span_id(),
                    parent_span_id: None,
                    trace_flags: "01".to_string(),
                    tracestate,
                };
            }
        }

        // Single 24-byte thread-local CSPRNG fill for both trace-id (16B) and span-id (8B).
        let mut rnd = [0_u8; 24];
        rand::thread_rng().fill_bytes(&mut rnd);
        let mut tid_bytes = [0_u8; 16];
        tid_bytes.copy_from_slice(&rnd[..16]);
        if tid_bytes == [0_u8; 16] {
            tid_bytes[15] = 1;
        }
        let mut span_bytes = [0_u8; 8];
        span_bytes.copy_from_slice(&rnd[16..24]);
        if span_bytes == [0_u8; 8] {
            span_bytes[7] = 1;
        }

        Self {
            trace_id: encode_hex_16(&tid_bytes),
            span_id: encode_hex_8(span_bytes),
            parent_span_id: None,
            trace_flags: "01".to_string(),
            tracestate,
        }
    }

    /// Formats the outbound W3C Level 1 `traceparent` header value into a stack-allocated
    /// 55-byte ASCII buffer (`00-<32-hex>-<16-hex>-<2-hex>`), avoiding heap allocations on hot paths.
    #[must_use]
    pub fn outbound_traceparent_stack(&self) -> [u8; 55] {
        let mut out = [b'0'; 55];
        out[2] = b'-';
        out[35] = b'-';
        out[52] = b'-';

        let tid = self.trace_id.as_bytes();
        let tid_len = tid.len().min(32);
        out[3..3 + tid_len].copy_from_slice(&tid[..tid_len]);

        let sid = self.span_id.as_bytes();
        let sid_len = sid.len().min(16);
        out[36..36 + sid_len].copy_from_slice(&sid[..sid_len]);

        let flg = self.trace_flags.as_bytes();
        let flg_len = flg.len().min(2);
        out[53..53 + flg_len].copy_from_slice(&flg[..flg_len]);

        out
    }

    /// Formats the outbound W3C Level 1 `traceparent` header value for this proxy hop:
    /// `00-<trace_id>-<span_id>-<trace_flags>`.
    #[must_use]
    pub fn outbound_traceparent(&self) -> String {
        let buf = self.outbound_traceparent_stack();
        core::str::from_utf8(&buf).map_or_else(
            |_| format!("00-{}-{}-{}", self.trace_id, self.span_id, self.trace_flags),
            ToString::to_string,
        )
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

/// Generates a non-zero 16-character lowercase hex 64-bit W3C `span-id` using the thread-local
/// CSPRNG and a 512-byte LUT (zero `getrandom()` syscalls per request).
#[must_use]
pub fn generate_span_id() -> String {
    let mut span = [0_u8; 8];
    rand::thread_rng().fill_bytes(&mut span);
    if span == [0_u8; 8] {
        span[7] = 1;
    }
    encode_hex_8(span)
}

#[inline]
pub(crate) fn encode_hex_8(bytes: [u8; 8]) -> String {
    let mut buf = [0_u8; 16];
    let mut i = 0;
    while i < 8 {
        let pair = HEX_PAIRS[usize::from(bytes[i])];
        buf[i * 2] = pair[0];
        buf[i * 2 + 1] = pair[1];
        i += 1;
    }
    core::str::from_utf8(&buf)
        .unwrap_or("0000000000000001")
        .to_string()
}

#[inline]
pub(crate) fn encode_hex_16(bytes: &[u8; 16]) -> String {
    let mut buf = [0_u8; 32];
    let mut i = 0;
    while i < 16 {
        let pair = HEX_PAIRS[usize::from(bytes[i])];
        buf[i * 2] = pair[0];
        buf[i * 2 + 1] = pair[1];
        i += 1;
    }
    core::str::from_utf8(&buf)
        .unwrap_or("00000000000000000000000000000001")
        .to_string()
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
    use crate::server::HEADER_TRACE_ID;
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

    #[test]
    fn outbound_traceparent_stack_matches_string_and_fresh_headers_mint_valid_ids() {
        let hm = HeaderMap::new();
        let ctx = TraceContext::from_headers(&hm);
        assert_eq!(ctx.trace_id.len(), 32);
        assert_eq!(ctx.span_id.len(), 16);
        assert_ne!(ctx.trace_id, "00000000000000000000000000000000");
        assert_ne!(ctx.span_id, "0000000000000000");
        assert!(ctx.parent_span_id.is_none());

        let stack = ctx.outbound_traceparent_stack();
        let heap = ctx.outbound_traceparent();
        assert_eq!(stack.as_slice(), heap.as_bytes());
        assert!(parse_traceparent(&heap).is_some());
    }
}
