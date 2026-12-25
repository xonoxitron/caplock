//! Exact 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) binary/hex codec, 12-bit truncated
//! SipHash-2-4 MAC authentication, and HTTP / W3C `baggage` / `CAPLOCK_LINEAGE` env parsers.

use core::hash::Hasher;
use siphasher::sip::SipHasher24;

use crate::error::LineageError;
use crate::lattice::TaintLabel;

/// Canonical HTTP/gRPC/MCP header carrying the 16-byte `LineageTaint/v1` payload as 32-char hex.
pub const LINEAGE_HEADER_NAME: &str = "X-Caplock-Lineage";

/// W3C `baggage` member key carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_BAGGAGE_KEY: &str = "caplock-lineage";

/// Subprocess environment variable carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_ENV_VAR: &str = "CAPLOCK_LINEAGE";

/// Fixed raw byte length of `LineageTaint/v1` (`8B epoch_prefix + 4B taint_C + 2B taint_I + 2B flags`).
pub const LINEAGE_BYTE_LEN: usize = 16;

/// Fixed lowercase hexadecimal character length of `X-Caplock-Lineage`.
pub const LINEAGE_HEX_LEN: usize = LINEAGE_BYTE_LEN * 2;

/// Capability flag bit 0: mandate originated from a verified out-of-band `IntentSeal/v1`.
pub const FLAG_OOB_SEAL: u8 = 0x01;
/// Capability flag bit 1: invocation passed single-use `EBDP/v1` verification.
pub const FLAG_EBDP_OK: u8 = 0x02;
/// Capability flag bit 2: tool executed inside an ephemeral WASI/CoW sandbox.
pub const FLAG_SANDBOXED: u8 = 0x04;
/// Capability flag bit 3: passive `CHeaT` canary tripwires are armed for this session.
pub const FLAG_CANARY_ON: u8 = 0x08;

/// 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) cross-layer provenance and `(C,I)` taint tag.
///
/// Big-endian wire layout:
/// - Bytes `0..8`: `epoch_prefix: u64` (`[tenant16 | mandate_blake3_32 | branch16]`)
/// - Bytes `8..12`: `taint_c: u32`
/// - Bytes `12..14`: `taint_i: u16`
/// - Bytes `14..16`: `flags: u16 = ((mac12 << 4) | (cap_bits & 0x0F))`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LineageTaint {
    /// 64-bit big-endian lineage epoch prefix (`[tenant16 | mandate32 | branch16]`).
    pub epoch_prefix: u64,
    /// 32-bit confidentiality compartment bitmask.
    pub taint_c: u32,
    /// 16-bit integrity level bitmask.
    pub taint_i: u16,
    /// Low 4-bit capability flags (`FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_SANDBOXED | FLAG_CANARY_ON`).
    pub cap_bits: u8,
}

/// Canonical alias matching `LineageTaintV1` references across specs and consumers.
pub type LineageTaintV1 = LineageTaint;

impl LineageTaint {
    /// Constructs a [`LineageTaint`] from an `epoch_prefix`, [`TaintLabel`], and 4-bit `cap_bits`.
    #[must_use]
    pub const fn from_label(epoch_prefix: u64, label: TaintLabel, cap_bits: u8) -> Self {
        Self {
            epoch_prefix,
            taint_c: label.taint_c,
            taint_i: label.taint_i,
            cap_bits: cap_bits & 0x0F,
        }
    }

    /// Extracts the carried `FIDES` `(C,I)` [`TaintLabel`].
    #[must_use]
    pub const fn taint_label(&self) -> TaintLabel {
        TaintLabel::new(self.taint_c, self.taint_i)
    }

    /// Constructs the 64-bit `epoch_prefix` from `tenant_epoch_low16`, `seal_id` (`BLAKE3` prefix),
    /// and `branch_prefix_16` per `docs/protocols/EBDP_AND_TAINT.md` §5.
    #[must_use]
    pub fn build_epoch_prefix(
        tenant_epoch_low16: u16,
        seal_id: &str,
        branch_prefix_16: u16,
    ) -> u64 {
        let digest = blake3::hash(seal_id.as_bytes());
        let b = digest.as_bytes();
        let mandate32 = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        (u64::from(tenant_epoch_low16) << 48)
            | (u64::from(mandate32) << 16)
            | u64::from(branch_prefix_16)
    }

    /// Computes the exact 12-bit truncated SipHash-2-4 MAC (`0..=4095`) over the 15-byte
    /// big-endian input `epoch_prefix[8] || taint_c[4] || taint_i[2] || (cap_bits & 0x0F)[1]`.
    ///
    /// Uses `Hasher::write(&mut h, &mac_input)` directly (never `Hash::hash`, which appends a
    /// slice length/delimiter byte) to stay bit-identical to Aumasson-Bernstein SipHash-2-4 and C/eBPF.
    #[must_use]
    pub fn compute_mac12(&self, session_key: &[u8; 16]) -> u16 {
        let cap = self.cap_bits & 0x0F;
        let mut mac_input = [0u8; 15];
        mac_input[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        mac_input[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        mac_input[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        mac_input[14] = cap;

        let mut h = SipHasher24::new_with_key(session_key);
        h.write(&mac_input);
        (h.finish() & 0x0FFF) as u16
    }

    /// Encodes this lineage tag and its 12-bit SipHash-2-4 MAC into exact 16 big-endian bytes.
    #[must_use]
    pub fn encode_bytes(&self, session_key: &[u8; 16]) -> [u8; LINEAGE_BYTE_LEN] {
        let cap = self.cap_bits & 0x0F;
        let mac12 = self.compute_mac12(session_key);
        let flags: u16 = (mac12 << 4) | u16::from(cap);

        let mut out = [0u8; LINEAGE_BYTE_LEN];
        out[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        out[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        out[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        out[14..16].copy_from_slice(&flags.to_be_bytes());
        out
    }

    /// Encodes this lineage tag into its strict 32-character lowercase ASCII hex wire string.
    #[must_use]
    pub fn encode_hex(&self, session_key: &[u8; 16]) -> String {
        hex::encode(self.encode_bytes(session_key))
    }

    /// Formats the canonical HTTP/1.1 header line `"X-Caplock-Lineage: <32-hex>"`.
    #[must_use]
    pub fn format_http_header(&self, session_key: &[u8; 16]) -> String {
        format!("{LINEAGE_HEADER_NAME}: {}", self.encode_hex(session_key))
    }

    /// Formats the canonical W3C `baggage` member `"caplock-lineage=<32-hex>"`.
    #[must_use]
    pub fn format_w3c_baggage_member(&self, session_key: &[u8; 16]) -> String {
        format!("{LINEAGE_BAGGAGE_KEY}={}", self.encode_hex(session_key))
    }

    /// Formats the canonical subprocess environment entry `"CAPLOCK_LINEAGE=<32-hex>"`.
    #[must_use]
    pub fn format_env_entry(&self, session_key: &[u8; 16]) -> String {
        format!("{LINEAGE_ENV_VAR}={}", self.encode_hex(session_key))
    }

    /// Decodes a 16-byte raw big-endian buffer and verifies its 12-bit SipHash-2-4 MAC.
    ///
    /// Returns `(parsed_lineage, raw_flags_u16)` so callers (e.g., `BULKHEAD` `CausalEdge`)
    /// retain the exact 2-byte `flags` field (`bytes 14..16`).
    ///
    /// # Errors
    /// Returns [`LineageError::InvalidMac`] if the MAC does not match `session_key`.
    pub fn decode_and_verify_bytes(
        raw: &[u8; LINEAGE_BYTE_LEN],
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        let epoch_prefix = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let taint_c = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let taint_i = u16::from_be_bytes([raw[12], raw[13]]);
        let flags = u16::from_be_bytes([raw[14], raw[15]]);
        let cap_bits = (flags & 0x000F) as u8;
        let received_mac12 = flags >> 4;

        let parsed = Self {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };
        let expected_mac12 = parsed.compute_mac12(session_key);
        if (received_mac12 ^ expected_mac12) != 0 {
            return Err(LineageError::InvalidMac);
        }
        Ok((parsed, flags))
    }

    /// Decodes and strictly verifies a 32-character lowercase ASCII hex wire value.
    ///
    /// Rejects uppercase hex, `0x` prefixes, whitespace, wrong lengths, or forged MAC bits.
    ///
    /// # Errors
    /// Returns [`LineageError::InvalidHexFormat`] or [`LineageError::InvalidMac`].
    pub fn decode_and_verify_hex(
        s: &str,
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        if s.len() != LINEAGE_HEX_LEN || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(LineageError::InvalidHexFormat);
        }
        let mut raw = [0u8; LINEAGE_BYTE_LEN];
        hex::decode_to_slice(s, &mut raw).map_err(|_| LineageError::InvalidHexFormat)?;
        Self::decode_and_verify_bytes(&raw, session_key)
    }
}

/// Parses and verifies the value of an `X-Caplock-Lineage` HTTP/gRPC/MCP header.
///
/// # Errors
/// Returns [`LineageError::InvalidHexFormat`] or [`LineageError::InvalidMac`].
pub fn parse_http_header(
    header_value: &str,
    session_key: &[u8; 16],
) -> Result<(LineageTaint, u16), LineageError> {
    LineageTaint::decode_and_verify_hex(header_value, session_key)
}

/// Parses and verifies the `caplock-lineage=<32-hex>` member from a W3C `baggage` header value.
///
/// Supports multiple comma-separated members, RFC 7230 HTTP optional whitespace (`SP` / `HTAB`)
/// around delimiters, and optional W3C baggage properties (`;prop=val`).
///
/// Fail-closed invariants:
/// - Rejects duplicate `caplock-lineage` members (including case-variant smuggling such as
///   `caplock-lineage=... , CAPLOCK-LINEAGE=...`) with [`LineageError::DuplicateBaggageMember`].
/// - Never strips `\r` / `\n` (CRLF injection rejected as [`LineageError::InvalidHexFormat`]).
/// - Rejects quoted values (`"..."`), percent-encoded hex values (`%XX`), bare `caplock-lineage`
///   keys without `=`, and unclosed quotes.
/// - Ignores commas inside quoted sibling values so a sibling cannot smuggle a fake member.
///
/// # Errors
/// Returns [`LineageError::MissingBaggageMember`], [`LineageError::DuplicateBaggageMember`],
/// [`LineageError::InvalidHexFormat`], or [`LineageError::InvalidMac`].
pub fn parse_w3c_baggage(
    baggage_header: &str,
    session_key: &[u8; 16],
) -> Result<(LineageTaint, u16), LineageError> {
    let members = split_baggage_members(baggage_header)?;
    let mut candidate: Option<&str> = None;
    let mut exact_count: usize = 0;
    let mut case_variant_seen = false;
    let mut malformed_lineage_member = false;

    for raw_member in members {
        let trimmed = trim_http_ows(raw_member);
        if trimmed.is_empty() {
            continue;
        }
        // Split off optional W3C baggage properties (`;key=val`) BEFORE splitting `key=value`,
        // so a malformed bare member like `caplock-lineage;hop=1` cannot split on the property's `=`.
        let (kv_part, _props) = trimmed.split_once(';').unwrap_or((trimmed, ""));
        if let Some((raw_key, raw_value)) = kv_part.split_once('=') {
            let key = trim_http_ows(raw_key);
            if key == LINEAGE_BAGGAGE_KEY {
                exact_count += 1;
                if exact_count > 1 {
                    return Err(LineageError::DuplicateBaggageMember);
                }
                if trimmed.contains('\r') || trimmed.contains('\n') {
                    malformed_lineage_member = true;
                    continue;
                }
                candidate = Some(trim_http_ows(raw_value));
            } else if key.eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                case_variant_seen = true;
            }
        } else {
            let bare_key = trim_http_ows(kv_part);
            if bare_key == LINEAGE_BAGGAGE_KEY {
                exact_count += 1;
                if exact_count > 1 {
                    return Err(LineageError::DuplicateBaggageMember);
                }
                malformed_lineage_member = true;
            } else if bare_key.eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                case_variant_seen = true;
            }
        }
    }

    if exact_count > 1 || (exact_count == 1 && case_variant_seen) {
        return Err(LineageError::DuplicateBaggageMember);
    }
    if malformed_lineage_member {
        return Err(LineageError::InvalidHexFormat);
    }
    match candidate {
        Some(raw_value) => LineageTaint::decode_and_verify_hex(raw_value, session_key),
        None => Err(LineageError::MissingBaggageMember),
    }
}

/// Trims RFC 7230 HTTP optional whitespace (`SP` `0x20` and `HTAB` `0x09`) only.
fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
}

/// Splits a W3C `baggage` header on top-level commas outside double-quoted strings.
/// Fails closed if a double-quoted string is unclosed.
fn split_baggage_members(header: &str) -> Result<Vec<&str>, LineageError> {
    let mut members = Vec::new();
    let bytes = header.as_bytes();
    let mut start = 0_usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b',' {
            members.push(&header[start..idx]);
            start = idx + 1;
        }
    }

    if in_quotes {
        return Err(LineageError::InvalidHexFormat);
    }
    members.push(&header[start..]);
    Ok(members)
}

/// Parses and verifies a `"CAPLOCK_LINEAGE=<32-hex>"` environment entry string.
///
/// # Errors
/// Returns [`LineageError::InvalidEnvEntry`], [`LineageError::InvalidHexFormat`],
/// or [`LineageError::InvalidMac`].
pub fn parse_env_entry(
    env_entry: &str,
    session_key: &[u8; 16],
) -> Result<(LineageTaint, u16), LineageError> {
    let hex_val = env_entry
        .strip_prefix(LINEAGE_ENV_VAR)
        .and_then(|rest| rest.strip_prefix('='))
        .ok_or(LineageError::InvalidEnvEntry)?;
    LineageTaint::decode_and_verify_hex(hex_val, session_key)
}

/// Parses and verifies the raw value read from the `CAPLOCK_LINEAGE` environment variable.
///
/// # Errors
/// Returns [`LineageError::InvalidHexFormat`] or [`LineageError::InvalidMac`].
pub fn parse_env_value(
    env_value: &str,
    session_key: &[u8; 16],
) -> Result<(LineageTaint, u16), LineageError> {
    LineageTaint::decode_and_verify_hex(env_value, session_key)
}
