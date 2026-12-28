//! High-throughput single-pass HTTP header validator, quoted-comma-aware W3C `baggage` merger,
//! and zero-copy secret scrubbing for `caplock-proxy`.

use axum::http::{HeaderMap, HeaderName};
use bytes::Bytes;
use caplock_taint::LINEAGE_BAGGAGE_KEY;

use crate::error::ProxyError;

/// Static lowercase `HeaderName` constants avoiding per-request string lowercasing.
pub const H_CAPTOKEN: HeaderName = HeaderName::from_static("x-caplock-token");
/// Single-use `EBDP/v1` permit header name.
pub const H_EBDP: HeaderName = HeaderName::from_static("x-caplock-ebdp");
/// 16-byte `X-Caplock-Lineage` header name.
pub const H_LINEAGE: HeaderName = HeaderName::from_static("x-caplock-lineage");
/// Execution-bound `agent_checksum` header name.
pub const H_AGENT_CHECKSUM: HeaderName = HeaderName::from_static("x-caplock-agent-checksum");
/// Caller SPIFFE URI header name.
pub const H_SPIFFE_ID: HeaderName = HeaderName::from_static("x-caplock-spiffe-id");
/// Logical MCP server URI header name.
pub const H_MCP_SERVER: HeaderName = HeaderName::from_static("x-caplock-mcp-server");
/// Canonical target URI override header name.
pub const H_TARGET_URI: HeaderName = HeaderName::from_static("x-caplock-target-uri");
/// Canonical tool name override header name.
pub const H_TOOL: HeaderName = HeaderName::from_static("x-caplock-tool");
/// Confidentiality taint bitmask header name.
pub const H_TAINT_C: HeaderName = HeaderName::from_static("x-caplock-taint-c");
/// Integrity taint bitmask header name.
pub const H_TAINT_I: HeaderName = HeaderName::from_static("x-caplock-taint-i");
/// Argument integrity taint bitmask header name.
pub const H_ARG_TAINT_I: HeaderName = HeaderName::from_static("x-caplock-arg-taint-i");
/// Execution context class header name.
pub const H_CONTEXT_CLASS: HeaderName = HeaderName::from_static("x-caplock-context-class");
/// Declassifier ID header name.
pub const H_DECLASSIFIER: HeaderName = HeaderName::from_static("x-caplock-declassifier");
/// Pinned `CAISSON` C7 WASI declassifier `.wasm` BLAKE3 digest header name (`X-Caplock-Declassifier-Digest`).
pub const H_DECLASSIFIER_DIGEST: HeaderName =
    HeaderName::from_static("x-caplock-declassifier-digest");
/// Proxy-authenticated header stamped ONLY after real in-process `wasmi` C7 declassifier execution.
pub const H_DECLASSIFIER_VERIFIED: HeaderName =
    HeaderName::from_static("x-caplock-declassifier-verified");
/// Descendant `epoch_prefix` header name.
pub const H_EPOCH_PREFIX: HeaderName = HeaderName::from_static("x-caplock-epoch-prefix");
/// Transparent forward-proxy target header name.
pub const H_UPSTREAM: HeaderName = HeaderName::from_static("x-caplock-upstream");
/// Pre-flight estimated micro-USD cost hint header name.
pub const H_ESTIMATED_COST: HeaderName =
    HeaderName::from_static("x-caplock-estimated-cost-microusd");
/// Legacy CAPLOCK trace ID header name.
pub const H_TRACE_ID: HeaderName = HeaderName::from_static("x-caplock-trace-id");
/// W3C Trace Context `traceparent` header name.
pub const H_TRACEPARENT: HeaderName = HeaderName::from_static("traceparent");
/// MCP Streamable-HTTP `Mcp-Session-Id` header name.
pub const H_MCP_SESSION_ID: HeaderName = HeaderName::from_static("mcp-session-id");
/// Standard `Host` header name.
pub const H_HOST: HeaderName = HeaderName::from_static("host");
/// Standard `Content-Length` header name.
pub const H_CONTENT_LENGTH: HeaderName = HeaderName::from_static("content-length");
/// Standard `Transfer-Encoding` header name.
pub const H_TRANSFER_ENCODING: HeaderName = HeaderName::from_static("transfer-encoding");
/// Standard `Connection` header name.
pub const H_CONNECTION: HeaderName = HeaderName::from_static("connection");
/// Standard `Authorization` header name.
pub const H_AUTHORIZATION: HeaderName = HeaderName::from_static("authorization");
/// Standard `Proxy-Authorization` header name.
pub const H_PROXY_AUTHORIZATION: HeaderName = HeaderName::from_static("proxy-authorization");
/// Standard W3C `baggage` header name.
pub const H_BAGGAGE: HeaderName = HeaderName::from_static("baggage");
/// Authenticated `ActionReceipt/v1` HMAC reference response header name.
pub const H_RECEIPT_REF: HeaderName = HeaderName::from_static("x-caplock-receipt-ref");
/// Verified MCP `tools/list` BLAKE3 manifest digest header name.
pub const H_MANIFEST_DIGEST: HeaderName = HeaderName::from_static("x-caplock-manifest-digest");
/// Reconciled LLM spend in micro-USD response header name.
pub const H_SPEND_MICROUSD: HeaderName = HeaderName::from_static("x-caplock-spend-microusd");
/// Standard W3C Trace Context `tracestate` header name.
pub const H_TRACESTATE: HeaderName = HeaderName::from_static("tracestate");
/// Standard `Content-Type` header name.
pub const H_CONTENT_TYPE: HeaderName = HeaderName::from_static("content-type");
/// Standard `Retry-After` HTTP rate-limit response header name.
pub const H_RETRY_AFTER: HeaderName = HeaderName::from_static("retry-after");

/// Validates all incoming HTTP headers in a single `O(header_count)` pass.
///
/// Enforces:
/// - Zero CRLF/NUL injection bytes in any header value,
/// - Anti-smuggling `Transfer-Encoding` + `Content-Length` exclusion & `chunked`-only TE,
/// - Anti-hop-by-hop `Connection` stripping of security headers,
/// - `Proxy-Authorization` rejection (when `!allow_multi_auth`),
/// - Strict single-valued UTF-8 enforcement across all 22 security headers via a `u32` seen bitmask,
/// - Zero conflicting `X-Caplock-Token` vs `Authorization: CapToken ...` values,
/// - Zero duplicate `caplock-lineage` members across all W3C `baggage` headers (quoted-comma safe).
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] on any header smuggling, encoding, or duplication violation.
#[allow(clippy::too_many_lines)]
pub fn validate_incoming_headers(
    headers: &HeaderMap,
    allow_multi_auth: bool,
) -> Result<(), ProxyError> {
    let mut seen_mask: u32 = 0;
    let mut te_count: u8 = 0;
    let mut cl_count: u8 = 0;
    let mut auth_count: u8 = 0;
    let mut captoken_hdr: Option<&str> = None;
    let mut auth_captoken: Option<&str> = None;
    let mut seen_baggage_lineage = false;

    for (name, val) in headers {
        let raw_bytes = val.as_bytes();
        if raw_bytes
            .iter()
            .any(|&b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(ProxyError::BadRequest(format!(
                "header `{name}` contains forbidden control/CRLF characters"
            )));
        }

        if let Some(bit_idx) = single_valued_header_bit(name) {
            let val_str = val.to_str().map_err(|_| {
                ProxyError::BadRequest(format!("non-UTF-8 security header `{name}`"))
            })?;
            let bit = 1_u32 << bit_idx;
            if (seen_mask & bit) != 0 {
                return Err(ProxyError::BadRequest(format!(
                    "duplicate `{name}` header is forbidden"
                )));
            }
            seen_mask |= bit;
            if bit_idx == 0 {
                let trimmed = val_str.trim();
                if !trimmed.is_empty() {
                    captoken_hdr = Some(trimmed);
                }
            } else if bit_idx == 19 {
                cl_count = cl_count.saturating_add(1);
            }
            continue;
        }

        if name == H_TRANSFER_ENCODING {
            te_count = te_count.saturating_add(1);
            if te_count > 1 {
                return Err(ProxyError::BadRequest(
                    "duplicate Transfer-Encoding header is forbidden".to_string(),
                ));
            }
            let te_str = val
                .to_str()
                .map_err(|_| ProxyError::BadRequest("non-UTF-8 Transfer-Encoding".to_string()))?;
            if !te_str.trim().eq_ignore_ascii_case("chunked") {
                return Err(ProxyError::BadRequest(format!(
                    "unsupported Transfer-Encoding `{te_str}`"
                )));
            }
        } else if name == H_CONNECTION {
            let conn_str = val
                .to_str()
                .map_err(|_| ProxyError::BadRequest("non-UTF-8 Connection header".to_string()))?;
            for token in conn_str.split(',').map(str::trim) {
                let lower = token.to_ascii_lowercase();
                if lower.starts_with("x-caplock-")
                    || matches!(
                        lower.as_str(),
                        "authorization" | "baggage" | "host" | "traceparent" | "mcp-session-id"
                    )
                {
                    return Err(ProxyError::BadRequest(format!(
                        "Connection header may not nominate security header `{token}` for hop-by-hop stripping"
                    )));
                }
            }
        } else if name == H_PROXY_AUTHORIZATION {
            if !allow_multi_auth {
                return Err(ProxyError::BadRequest(
                    "`proxy-authorization` hop-by-hop header is forbidden".to_string(),
                ));
            }
        } else if name == H_AUTHORIZATION {
            auth_count = auth_count.saturating_add(1);
            if !allow_multi_auth {
                let auth_str = val.to_str().map_err(|_| {
                    ProxyError::BadRequest("non-UTF-8 `authorization` header".to_string())
                })?;
                if auth_count > 1 {
                    return Err(ProxyError::BadRequest(
                        "duplicate `authorization` header is forbidden".to_string(),
                    ));
                }
                if let Some(tok) = auth_str.trim().strip_prefix("CapToken ") {
                    auth_captoken = Some(tok.trim());
                }
            } else if let Ok(auth_str) = val.to_str() {
                if let Some(tok) = auth_str.trim().strip_prefix("CapToken ") {
                    let trimmed = tok.trim();
                    if let Some(prev) = auth_captoken {
                        if prev != trimmed {
                            return Err(ProxyError::BadRequest(
                                "conflicting CapToken values in Authorization headers".to_string(),
                            ));
                        }
                    }
                    auth_captoken = Some(trimmed);
                }
            }
        } else if name == H_BAGGAGE {
            let raw = val
                .to_str()
                .map_err(|_| ProxyError::BadRequest("non-UTF-8 `baggage` header".to_string()))?;
            scan_baggage_members(raw, |member| {
                if let Some((key, _)) = member.trim().split_once('=') {
                    if key.trim().eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                        if seen_baggage_lineage {
                            return Err(ProxyError::BadRequest(
                                "duplicate `caplock-lineage` member in W3C `baggage` header"
                                    .to_string(),
                            ));
                        }
                        seen_baggage_lineage = true;
                    }
                }
                Ok(())
            })?;
        }
    }

    if te_count > 0 && cl_count > 0 {
        return Err(ProxyError::BadRequest(
            "ambiguous request containing both Transfer-Encoding and Content-Length".to_string(),
        ));
    }

    if let (Some(hdr_tok), Some(auth_tok)) = (captoken_hdr, auth_captoken) {
        if hdr_tok != auth_tok {
            return Err(ProxyError::BadRequest(
                "conflicting CapToken values in X-Caplock-Token and Authorization".to_string(),
            ));
        }
    }

    Ok(())
}

/// Extracts at most one `caplock-lineage` member value across all W3C `baggage` headers using
/// a quoted-comma-aware zero-allocation cursor scan.
///
/// # Errors
/// Returns [`ProxyError::BadRequest`] if any `baggage` header is non-UTF-8, contains an
/// unterminated quote, or carries duplicate `caplock-lineage` members.
pub fn extract_single_baggage_lineage_member(
    headers: &HeaderMap,
) -> Result<Option<String>, ProxyError> {
    let mut found: Option<String> = None;
    for val in headers.get_all(&H_BAGGAGE) {
        let raw = val
            .to_str()
            .map_err(|_| ProxyError::BadRequest("non-UTF-8 `baggage` header".to_string()))?;
        scan_baggage_members(raw, |member| {
            let trimmed = member.trim();
            if let Some((key, rest)) = trimmed.split_once('=') {
                if key.trim().eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                    let raw_value = rest.split(';').next().unwrap_or(rest).trim();
                    if found.is_some() {
                        return Err(ProxyError::BadRequest(
                            "duplicate `caplock-lineage` member in W3C `baggage` header"
                                .to_string(),
                        ));
                    }
                    found = Some(raw_value.to_string());
                }
            }
            Ok(())
        })?;
    }
    Ok(found)
}

/// Merges `caplock-lineage=<32-hex>` into an optional existing W3C `baggage` header value,
/// replacing any prior untrusted `caplock-lineage` member while preserving sibling members
/// (including quoted values containing commas).
#[must_use]
pub fn merge_w3c_baggage(existing: Option<&str>, lineage_hex: &str) -> String {
    let new_member = format!("{LINEAGE_BAGGAGE_KEY}={lineage_hex}");
    let Some(raw) = existing else {
        return new_member;
    };
    let mut out = String::with_capacity(new_member.len() + raw.len() + 1);
    out.push_str(&new_member);
    let _ = scan_baggage_members(raw, |member| {
        let trimmed = member.trim();
        let keep = !trimmed.is_empty()
            && !trimmed.bytes().any(|b| b.is_ascii_control())
            && trimmed
                .split_once('=')
                .is_none_or(|(k, _)| !k.trim().eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY));
        if keep {
            out.push(',');
            out.push_str(trimmed);
        }
        Ok(())
    });
    out
}

/// Zero-copy fast-path byte scrubber replacing every exact occurrence of `secret` with
/// `b"[REDACTED]"`.
///
/// Scans without allocating first; when `secret` does not appear (99.99% of LLM responses),
/// returns the original `Bytes` handle with **0 allocations and 0 byte copies**.
#[must_use]
pub fn scrub_secret_bytes(bytes: Bytes, secret: Option<&str>) -> Bytes {
    let Some(sec) = secret else {
        return bytes;
    };
    let needle = sec.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return bytes;
    }

    let Some(first_pos) = find_subslice(&bytes, needle) else {
        return bytes;
    };

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first_pos]);
    out.extend_from_slice(b"[REDACTED]");
    let mut cursor = first_pos + needle.len();
    while cursor < bytes.len() {
        if let Some(rel) = find_subslice(&bytes[cursor..], needle) {
            out.extend_from_slice(&bytes[cursor..cursor + rel]);
            out.extend_from_slice(b"[REDACTED]");
            cursor += rel + needle.len();
        } else {
            out.extend_from_slice(&bytes[cursor..]);
            break;
        }
    }
    Bytes::from(out)
}

/// Replaces all exact occurrences of `secret` in `text` with `"[REDACTED]"`.
#[must_use]
pub fn scrub_secret_str(text: &str, secret: Option<&str>) -> String {
    let Some(sec) = secret else {
        return text.to_string();
    };
    if sec.is_empty() || !text.contains(sec) {
        return text.to_string();
    }
    text.replace(sec, "[REDACTED]")
}

/// Fast subslice search with first-byte skip (`#![forbid(unsafe_code)]`).
#[inline]
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let nlen = needle.len();
    if haystack.len() < nlen {
        return None;
    }
    let last_start = haystack.len() - nlen;
    let mut i = 0;
    while i <= last_start {
        if haystack[i] == first && &haystack[i..i + nlen] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Zero-allocation quoted-comma-aware scanner over W3C `baggage` list members.
fn scan_baggage_members<F>(header: &str, mut visit: F) -> Result<(), ProxyError>
where
    F: FnMut(&str) -> Result<(), ProxyError>,
{
    let bytes = header.as_bytes();
    let mut start = 0_usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                visit(&header[start..idx])?;
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return Err(ProxyError::BadRequest(
            "malformed W3C `baggage` header with unterminated quote".to_string(),
        ));
    }
    visit(&header[start..])
}

#[inline]
fn single_valued_header_bit(name: &HeaderName) -> Option<u32> {
    if name == H_CAPTOKEN {
        Some(0)
    } else if name == H_EBDP {
        Some(1)
    } else if name == H_LINEAGE {
        Some(2)
    } else if name == H_AGENT_CHECKSUM {
        Some(3)
    } else if name == H_SPIFFE_ID {
        Some(4)
    } else if name == H_MCP_SERVER {
        Some(5)
    } else if name == H_TARGET_URI {
        Some(6)
    } else if name == H_TOOL {
        Some(7)
    } else if name == H_TAINT_C {
        Some(8)
    } else if name == H_TAINT_I {
        Some(9)
    } else if name == H_ARG_TAINT_I {
        Some(10)
    } else if name == H_CONTEXT_CLASS {
        Some(11)
    } else if name == H_DECLASSIFIER {
        Some(12)
    } else if name == H_EPOCH_PREFIX {
        Some(13)
    } else if name == H_UPSTREAM {
        Some(14)
    } else if name == H_ESTIMATED_COST {
        Some(15)
    } else if name == H_TRACE_ID {
        Some(16)
    } else if name == H_TRACEPARENT {
        Some(17)
    } else if name == H_MCP_SESSION_ID {
        Some(18)
    } else if name == H_CONTENT_LENGTH {
        Some(19)
    } else if name == H_HOST {
        Some(20)
    } else if name == H_DECLASSIFIER_DIGEST {
        Some(21)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn scrub_secret_bytes_zero_copy_when_absent_and_replaces_all_occurrences() {
        let clean = Bytes::from_static(b"{\"choices\":[{\"text\":\"hello world\"}]}");
        let ptr_before = clean.as_ptr();
        let after = scrub_secret_bytes(clean, Some("sk-live-vault-secret-xyz"));
        assert_eq!(after.as_ptr(), ptr_before, "clean response must be 0-copy");

        let leaked =
            Bytes::from_static(b"err: sk-live-vault-secret-xyz and sk-live-vault-secret-xyz");
        let scrubbed = scrub_secret_bytes(leaked, Some("sk-live-vault-secret-xyz"));
        assert_eq!(scrubbed.as_ref(), b"err: [REDACTED] and [REDACTED]");
    }

    #[test]
    fn baggage_quoted_comma_siblings_preserved_and_unterminated_quote_rejected() {
        let hex = "0194b8f27c417e200000000b0009b74b";
        let merged = merge_w3c_baggage(
            Some(r#"meta="a,b,caplock-lineage=fake", caplock-lineage=deadbeef, env=prod"#),
            hex,
        );
        assert_eq!(
            merged,
            format!(r#"caplock-lineage={hex},meta="a,b,caplock-lineage=fake",env=prod"#)
        );

        let mut hm = HeaderMap::new();
        hm.insert(H_BAGGAGE, HeaderValue::from_static(r#"meta="unterminated"#));
        assert!(validate_incoming_headers(&hm, false).is_err());
    }
}
