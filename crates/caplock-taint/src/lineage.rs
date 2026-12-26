//! Exact 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) binary/hex codec, 12-bit truncated
//! SipHash-2-4 MAC authentication, and HTTP / W3C `baggage` / `CAPLOCK_LINEAGE` env parsers.

use core::fmt;

use crate::error::LineageError;
use crate::lattice::TaintLabel;

/// Lowercase ASCII hexadecimal digits used to construct compile-time lookup tables.
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// 512-byte compile-time lookup table mapping every byte `0x00..=0xFF` to its two lowercase ASCII
/// hex bytes for single-lookup stack encoding.
const HEX_PAIRS: [[u8; 2]; 256] = {
    let mut table = [[0_u8; 2]; 256];
    let mut i = 0_usize;
    while i < 256 {
        table[i] = [HEX_LOWER[i >> 4], HEX_LOWER[i & 0x0F]];
        i += 1;
    }
    table
};

/// Sentinel value in [`HEX_DECODE_LOWER`] marking any byte outside `'0'..='9'` and `'a'..='f'`.
const HEX_INVALID: u8 = 0xFF;

/// 256-byte compile-time lookup table for branchless strict lowercase ASCII hex decoding.
///
/// Maps `'0'..='9'` to `0..=9`, `'a'..='f'` to `10..=15`, and all other byte values (including
/// uppercase `'A'..='F'`, whitespace, control characters, and non-ASCII bytes) to `0xFF`.
const HEX_DECODE_LOWER: [u8; 256] = {
    let mut table = [HEX_INVALID; 256];
    let mut digit: u8 = 0;
    while digit < 10 {
        table[(b'0' + digit) as usize] = digit;
        digit += 1;
    }
    let mut alpha: u8 = 0;
    while alpha < 6 {
        table[(b'a' + alpha) as usize] = 10 + alpha;
        alpha += 1;
    }
    table
};

/// Single Aumasson-Bernstein `SipRound` permutation step.
#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Computes the exact 12-bit truncated Aumasson-Bernstein SipHash-2-4 MAC (`0..=4095`) over a
/// fixed 15-byte big-endian input `epoch_prefix[8] || taint_c[4] || taint_i[2] || (cap_bits & 0x0F)[1]`.
///
/// Specializing for the exact 15-byte wire length (1 full 8-byte block + 7-byte final block with
/// length byte `15` in bits `56..64`) eliminates streaming tail state machines while remaining
/// bit-identical to `siphasher::sip::SipHasher24::write(&mac_input)` and C/eBPF.
#[inline]
fn siphash_mac12_from_input(mac_input: &[u8; 15], session_key: &[u8; 16]) -> u16 {
    let k0 = u64::from_le_bytes([
        session_key[0],
        session_key[1],
        session_key[2],
        session_key[3],
        session_key[4],
        session_key[5],
        session_key[6],
        session_key[7],
    ]);
    let k1 = u64::from_le_bytes([
        session_key[8],
        session_key[9],
        session_key[10],
        session_key[11],
        session_key[12],
        session_key[13],
        session_key[14],
        session_key[15],
    ]);

    let mut v0 = 0x736f_6d65_7073_6575_u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6d_u64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261_u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573_u64 ^ k1;

    let m0 = u64::from_le_bytes([
        mac_input[0],
        mac_input[1],
        mac_input[2],
        mac_input[3],
        mac_input[4],
        mac_input[5],
        mac_input[6],
        mac_input[7],
    ]);
    v3 ^= m0;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m0;

    let m1 = u64::from_le_bytes([
        mac_input[8],
        mac_input[9],
        mac_input[10],
        mac_input[11],
        mac_input[12],
        mac_input[13],
        mac_input[14],
        15,
    ]);
    v3 ^= m1;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m1;

    v2 ^= 0xFF;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    ((v0 ^ v1 ^ v2 ^ v3) & 0x0FFF) as u16
}

/// Cold error constructor so LLVM keeps nibble packing in registers instead of sinking shifts
/// past the branchless hex-validation check.
#[cold]
#[inline(never)]
const fn invalid_hex_format() -> LineageError {
    LineageError::InvalidHexFormat
}

/// Cold error constructor for MAC verification failures.
#[cold]
#[inline(never)]
const fn invalid_mac() -> LineageError {
    LineageError::InvalidMac
}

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
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Pure safe Rust (#![forbid(unsafe_code)]): all bytes originate from HEX_PAIRS (ASCII).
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
    #[inline]
    #[must_use]
    pub fn compute_mac12(&self, session_key: &[u8; 16]) -> u16 {
        let cap = self.cap_bits & 0x0F;
        let mut mac_input = [0_u8; 15];
        mac_input[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        mac_input[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        mac_input[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        mac_input[14] = cap;
        siphash_mac12_from_input(&mac_input, session_key)
    }

    /// Encodes this lineage tag and its 12-bit SipHash-2-4 MAC into exact 16 big-endian bytes.
    #[inline]
    #[must_use]
    pub fn encode_bytes(&self, session_key: &[u8; 16]) -> [u8; LINEAGE_BYTE_LEN] {
        let cap = self.cap_bits & 0x0F;
        let mut mac_input = [0_u8; 15];
        mac_input[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        mac_input[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        mac_input[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        mac_input[14] = cap;

        let mac12 = siphash_mac12_from_input(&mac_input, session_key);
        let flags: u16 = (mac12 << 4) | u16::from(cap);

        let mut out = [0_u8; LINEAGE_BYTE_LEN];
        out[0..14].copy_from_slice(&mac_input[0..14]);
        out[14..16].copy_from_slice(&flags.to_be_bytes());
        out
    }

    /// Encodes this lineage tag into a stack-allocated 32-byte lowercase ASCII hex wire tag
    /// with zero heap allocations.
    #[inline]
    #[must_use]
    pub fn encode_hex_stack(&self, session_key: &[u8; 16]) -> LineageHex {
        let raw = self.encode_bytes(session_key);
        let mut out = [0_u8; LINEAGE_HEX_LEN];
        for (i, &b) in raw.iter().enumerate() {
            let pair = HEX_PAIRS[usize::from(b)];
            out[i * 2] = pair[0];
            out[i * 2 + 1] = pair[1];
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
    #[inline]
    pub fn decode_and_verify_bytes(
        raw: &[u8; LINEAGE_BYTE_LEN],
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        let flags = u16::from_be_bytes([raw[14], raw[15]]);
        let cap_bits = raw[15] & 0x0F;
        let received_mac12 = flags >> 4;

        // Zero-repack MAC input: bytes 0..14 are already big-endian (epoch_prefix || taint_c || taint_i),
        // and byte 15 low nibble holds `cap_bits & 0x0F`.
        let mut mac_input = [0_u8; 15];
        mac_input[0..14].copy_from_slice(&raw[0..14]);
        mac_input[14] = cap_bits;

        let expected_mac12 = siphash_mac12_from_input(&mac_input, session_key);
        if (received_mac12 ^ expected_mac12) != 0 {
            return Err(invalid_mac());
        }

        let epoch_prefix = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let taint_c = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let taint_i = u16::from_be_bytes([raw[12], raw[13]]);

        Ok((
            Self {
                epoch_prefix,
                taint_c,
                taint_i,
                cap_bits,
            },
            flags,
        ))
    }

    /// Decodes and strictly verifies a 32-character lowercase ASCII hex wire value.
    ///
    /// Rejects uppercase hex, `0x` prefixes, whitespace, wrong lengths, or forged MAC bits.
    ///
    /// # Errors
    /// Returns [`LineageError::InvalidHexFormat`] or [`LineageError::InvalidMac`].
    #[inline]
    pub fn decode_and_verify_hex(
        s: &str,
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        let Ok(bytes): Result<&[u8; LINEAGE_HEX_LEN], _> = s.as_bytes().try_into() else {
            return Err(invalid_hex_format());
        };
        let mut raw = [0_u8; LINEAGE_BYTE_LEN];
        let mut err = 0_u8;
        let mut i = 0_usize;
        while i < LINEAGE_BYTE_LEN {
            let hi = HEX_DECODE_LOWER[usize::from(bytes[i * 2])];
            let lo = HEX_DECODE_LOWER[usize::from(bytes[i * 2 + 1])];
            err |= hi | lo;
            raw[i] = (hi << 4) | lo;
            i += 1;
        }
        let verified = Self::decode_and_verify_bytes(&raw, session_key);
        if (err & 0xF0) != 0 {
            return Err(invalid_hex_format());
        }
        verified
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
