//! Exact 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) binary/hex codec, 12-bit truncated
//! SipHash-2-4 MAC authentication, and HTTP / W3C `baggage` / `CAPLOCK_LINEAGE` env parsers.

use core::fmt;
use core::hash::Hasher;
use siphasher::sip::SipHasher24;

use crate::error::LineageError;
use crate::lattice::TaintLabel;

/// Lowercase ASCII hexadecimal lookup table for zero-allocation stack encoding.
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Zero-allocation stack-resident 32-byte lowercase ASCII hex wire tag (`X-Caplock-Lineage`).
///
/// Every byte is guaranteed to be an ASCII lowercase hexadecimal digit (`0-9`, `a-f`), making
/// [`Self::as_str`] total and panic-free under `#![forbid(unsafe_code)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LineageHex([u8; LINEAGE_HEX_LEN]);

impl LineageHex {
    /// Returns the raw 32-byte lowercase ASCII hex wire representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; LINEAGE_HEX_LEN] {
        &self.0
    }

    /// Returns the 32-character lowercase ASCII hex wire string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Pure safe Rust (#![forbid(unsafe_code)]): all bytes originate from HEX_LOWER (ASCII).
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Display for LineageHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for LineageHex {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for LineageHex {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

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

    /// Encodes this lineage tag into a stack-allocated 32-byte lowercase ASCII hex wire tag
    /// with zero heap allocations.
    #[must_use]
    pub fn encode_hex_stack(&self, session_key: &[u8; 16]) -> LineageHex {
        let raw = self.encode_bytes(session_key);
        let mut out = [0_u8; LINEAGE_HEX_LEN];
        for (i, &b) in raw.iter().enumerate() {
            out[i * 2] = HEX_LOWER[usize::from(b >> 4)];
            out[i * 2 + 1] = HEX_LOWER[usize::from(b & 0x0F)];
        }
        LineageHex(out)
    }

    /// Encodes this lineage tag into its strict 32-character lowercase ASCII hex wire string.
    #[must_use]
    pub fn encode_hex(&self, session_key: &[u8; 16]) -> String {
        self.encode_hex_stack(session_key).as_str().to_owned()
    }

    /// Formats the canonical HTTP/1.1 header line `"X-Caplock-Lineage: <32-hex>"`.
    #[must_use]
    pub fn format_http_header(&self, session_key: &[u8; 16]) -> String {
        format!(
            "{LINEAGE_HEADER_NAME}: {}",
            self.encode_hex_stack(session_key)
        )
    }

    /// Formats the canonical W3C `baggage` member `"caplock-lineage=<32-hex>"`.
    #[must_use]
    pub fn format_w3c_baggage_member(&self, session_key: &[u8; 16]) -> String {
        format!(
            "{LINEAGE_BAGGAGE_KEY}={}",
            self.encode_hex_stack(session_key)
        )
    }

    /// Formats the canonical subprocess environment entry `"CAPLOCK_LINEAGE=<32-hex>"`.
    #[must_use]
    pub fn format_env_entry(&self, session_key: &[u8; 16]) -> String {
        format!("{LINEAGE_ENV_VAR}={}", self.encode_hex_stack(session_key))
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
        let bytes = s.as_bytes();
        if bytes.len() != LINEAGE_HEX_LEN {
            return Err(LineageError::InvalidHexFormat);
        }
        let mut raw = [0_u8; LINEAGE_BYTE_LEN];
        for (i, slot) in raw.iter_mut().enumerate() {
            let hi = decode_lower_nibble(bytes[i * 2]).ok_or(LineageError::InvalidHexFormat)?;
            let lo = decode_lower_nibble(bytes[i * 2 + 1]).ok_or(LineageError::InvalidHexFormat)?;
            *slot = (hi << 4) | lo;
        }
        Self::decode_and_verify_bytes(&raw, session_key)
    }
}

/// Decodes a single strict lowercase ASCII hexadecimal nibble (`'0'..='9' | 'a'..='f'`).
#[inline]
const fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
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
    let mut state = BaggageScanState {
        candidate: None,
        exact_count: 0,
        case_variant_seen: false,
        malformed_lineage_member: false,
    };

    let bytes = baggage_header.as_bytes();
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
            state.inspect_member(&baggage_header[start..idx]);
            start = idx + 1;
        }
    }

    if in_quotes {
        return Err(LineageError::InvalidHexFormat);
    }
    state.inspect_member(&baggage_header[start..]);

    if state.exact_count > 1 || (state.exact_count == 1 && state.case_variant_seen) {
        return Err(LineageError::DuplicateBaggageMember);
    }
    if state.malformed_lineage_member {
        return Err(LineageError::InvalidHexFormat);
    }
    match state.candidate {
        Some(raw_value) => LineageTaint::decode_and_verify_hex(raw_value, session_key),
        None => Err(LineageError::MissingBaggageMember),
    }
}

/// Zero-allocation accumulator for single-pass W3C `baggage` member scanning.
struct BaggageScanState<'a> {
    candidate: Option<&'a str>,
    exact_count: usize,
    case_variant_seen: bool,
    malformed_lineage_member: bool,
}

impl<'a> BaggageScanState<'a> {
    fn inspect_member(&mut self, raw_member: &'a str) {
        let trimmed = trim_http_ows(raw_member);
        if trimmed.is_empty() {
            return;
        }
        // Split off optional W3C baggage properties (`;key=val`) BEFORE splitting `key=value`,
        // so a malformed bare member like `caplock-lineage;hop=1` cannot split on the property's `=`.
        let (kv_part, _props) = trimmed.split_once(';').unwrap_or((trimmed, ""));
        if let Some((raw_key, raw_value)) = kv_part.split_once('=') {
            let key = trim_http_ows(raw_key);
            if key == LINEAGE_BAGGAGE_KEY {
                self.exact_count = self.exact_count.saturating_add(1);
                if trimmed.contains('\r') || trimmed.contains('\n') {
                    self.malformed_lineage_member = true;
                    return;
                }
                if self.exact_count == 1 {
                    self.candidate = Some(trim_http_ows(raw_value));
                }
            } else if key.eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                self.case_variant_seen = true;
            }
        } else {
            let bare_key = trim_http_ows(kv_part);
            if bare_key == LINEAGE_BAGGAGE_KEY {
                self.exact_count = self.exact_count.saturating_add(1);
                self.malformed_lineage_member = true;
            } else if bare_key.eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                self.case_variant_seen = true;
            }
        }
    }
}

/// Trims RFC 7230 HTTP optional whitespace (`SP` `0x20` and `HTAB` `0x09`) only.
fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t'))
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
