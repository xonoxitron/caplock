//! Single-use Execution-Bound Delegation Permits (`EBDP/v1`) and thread-safe anti-replay cache.
//!
//! Binds every Tier-2/3 mutating or egress invocation to a canonical RFC 8785 JCS SHA-256
//! `call_digest` over `(target_uri, tool_name, canonical_args, agent_checksum, nonce, exp)`,
//! signed with Ed25519 and consumed atomically in [`EbdpReplayGuard`].

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwapOption;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use caplock_taint::TaintLabel;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use intentseal_verify::{write_jcs_string_to, write_jcs_value_to};
use intentseal_verify::{ED25519_B64URL_LEN, MIN_NONCE_BYTES};
use parking_lot::{Mutex, MutexGuard};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::attenuation::DigestBuildHasher;
use crate::batch_verify::{is_canonical_non_small_order_point, verify_ed25519_batch_strict};
use crate::error::TokenError;

/// Number of independent lock stripes in [`EbdpReplayGuard`] (power of two).
const REPLAY_STRIPES: usize = 64;

/// Maximum unpadded `Base64URL` length decoded on stack (`<= 128` raw bytes; `(171/4 + 1) * 3 = 129 <= 132`).
const STACK_NONCE_MAX_B64_LEN: usize = 171;

/// Stack buffer capacity for `EBDP/v1` canonical signing payloads (overflows to heap only if `> 1024B`).
const EBDP_STACK_PAYLOAD_CAP: usize = 1024;

/// Canonical wire schema identifier for Execution-Bound Dynamic Permits (`EBDP/v1`).
pub const EBDP_SCHEMA_V1: &str = "caplock.ebdp/v1";

/// NUL-terminated domain separator prepended to `EBDP/v1` JCS signing bytes.
pub const EBDP_DOMAIN_SEP: &[u8] = b"caplock.ebdp/v1\0";

/// Default maximum entries retained simultaneously in [`EbdpReplayGuard`].
pub const DEFAULT_REPLAY_CACHE_CAPACITY: usize = 100_000;

/// Lowercase ASCII hex decode LUT (`'0'..='9'` -> `0..=9`, `'a'..='f'` -> `10..=15`, all else `0xFF`).
const HEX_DECODE_LOWER: [u8; 256] = {
    let mut table = [0xFF_u8; 256];
    let mut d = 0_u8;
    while d < 10 {
        table[(b'0' + d) as usize] = d;
        d += 1;
    }
    let mut a = 0_u8;
    while a < 6 {
        table[(b'a' + a) as usize] = 10 + a;
        a += 1;
    }
    table
};

/// Decimal ASCII digits LUT for fast allocation-free `u64` formatting.
const DEC_DIGITS: [u8; 10] = *b"0123456789";

/// Formats `n` in base-10 into `buf` without `core::fmt` overhead and returns the populated slice.
#[inline]
fn format_u64_stack(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    if n == 0 {
        buf[19] = b'0';
        return &buf[19..];
    }
    let mut pos = 20_usize;
    while n > 0 {
        pos -= 1;
        let digit = usize::try_from(n % 10).unwrap_or(0);
        buf[pos] = DEC_DIGITS[digit];
        n /= 10;
    }
    &buf[pos..]
}

/// Decodes `"sha256:<64-lowercase-hex>"` into `[u8; 32]` on the stack, rejecting uppercase or malformed hex.
#[inline]
fn decode_sha256_digest_lower(s: &str) -> Option<[u8; 32]> {
    let hex_part = s.strip_prefix("sha256:")?;
    let bytes = hex_part.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0_u8; 32];
    let mut err = 0_u8;
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = HEX_DECODE_LOWER[usize::from(pair[0])];
        let lo = HEX_DECODE_LOWER[usize::from(pair[1])];
        err |= hi | lo;
        *dst = (hi << 4) | lo;
    }
    if (err & 0xF0) != 0 {
        return None;
    }
    Some(out)
}

/// Streaming zero-allocation SHA-256 [`fmt::Write`] sink with a 256-byte stack staging buffer.
struct Sha256FmtWriter {
    hasher: Sha256,
    buf: [u8; 256],
    len: usize,
}

impl Sha256FmtWriter {
    #[inline]
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            buf: [0_u8; 256],
            len: 0,
        }
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        if bytes.len() <= self.buf.len() - self.len {
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        } else {
            if self.len > 0 {
                self.hasher.update(&self.buf[..self.len]);
                self.len = 0;
            }
            if bytes.len() < self.buf.len() {
                self.buf[..bytes.len()].copy_from_slice(bytes);
                self.len = bytes.len();
            } else {
                self.hasher.update(bytes);
            }
        }
    }

    #[inline]
    fn write_u64(&mut self, val: u64) {
        let mut tmp = [0_u8; 20];
        self.write_bytes(format_u64_stack(val, &mut tmp));
    }

    #[inline]
    fn finalize(mut self) -> [u8; 32] {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
        }
        self.hasher.finalize().into()
    }
}

impl fmt::Write for Sha256FmtWriter {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

/// Reusable 1,024-byte stack-first payload buffer that spills to heap `Vec<u8>` only when `> 1024B`.
struct EbdpPayloadBuf {
    stack: [u8; EBDP_STACK_PAYLOAD_CAP],
    len: usize,
    heap: Option<Vec<u8>>,
}

impl EbdpPayloadBuf {
    #[inline]
    const fn new() -> Self {
        Self {
            stack: [0_u8; EBDP_STACK_PAYLOAD_CAP],
            len: 0,
            heap: None,
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        match &self.heap {
            Some(vec) => vec.as_slice(),
            None => &self.stack[..self.len],
        }
    }

    #[inline]
    fn into_vec(self) -> Vec<u8> {
        match self.heap {
            Some(vec) => vec,
            None => self.stack[..self.len].to_vec(),
        }
    }

    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        if let Some(ref mut vec) = self.heap {
            vec.extend_from_slice(bytes);
            return;
        }
        if bytes.len() <= EBDP_STACK_PAYLOAD_CAP - self.len {
            self.stack[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        } else {
            let cap = (self.len + bytes.len()).max(EBDP_STACK_PAYLOAD_CAP * 2);
            let mut vec = Vec::with_capacity(cap);
            vec.extend_from_slice(&self.stack[..self.len]);
            vec.extend_from_slice(bytes);
            self.heap = Some(vec);
        }
    }
}

impl fmt::Write for EbdpPayloadBuf {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_bytes(s.as_bytes());
        Ok(())
    }
}

/// Minimal byte sink shared between stack-buffered single-permit and contiguous batch payload encoding.
trait PayloadByteSink: fmt::Write {
    fn push_bytes(&mut self, bytes: &[u8]);

    #[inline]
    fn push_u64(&mut self, val: u64) {
        let mut tmp = [0_u8; 20];
        self.push_bytes(format_u64_stack(val, &mut tmp));
    }
}

impl PayloadByteSink for EbdpPayloadBuf {
    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        Self::push_bytes(self, bytes);
    }
}

struct VecPayloadSink<'a>(&'a mut Vec<u8>);

impl fmt::Write for VecPayloadSink<'_> {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl PayloadByteSink for VecPayloadSink<'_> {
    #[inline]
    fn push_bytes(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }
}

/// Taint state snapshot recorded inside an [`EbdpPermit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbdpTaintState {
    /// Hex-formatted 32-bit confidentiality bitmask (e.g., `"0x00000000"`).
    pub confidentiality_mask: String,
    /// Canonical integrity label (e.g., `"I_ROOT"`, `"I_SIGNED"`, `"I_INTERNAL_DB"`).
    pub integrity_level: String,
    /// Whether Hard `C=SECRET`/`I=UNTRUSTED` Context Split was verified by the PDP.
    pub context_segregation_verified: bool,
    /// Optional registered declassifier ID authorized for this invocation.
    #[serde(default)]
    pub declassifier_id: Option<String>,
}

impl EbdpTaintState {
    /// Constructs an [`EbdpTaintState`] directly from a `caplock_taint::TaintLabel`.
    #[must_use]
    pub fn from_taint_label(label: TaintLabel, declassifier_id: Option<String>) -> Self {
        Self {
            confidentiality_mask: format!("0x{:08x}", label.taint_c),
            integrity_level: label.effective_integrity().as_wire_str().to_string(),
            context_segregation_verified: !label.violates_context_split() && !label.is_violation(),
            declassifier_id,
        }
    }
}

/// Epoch-tree revocation watermark embedded in an [`EbdpPermit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochWatermark {
    /// Monotonic tenant epoch counter observed by the PDP when minting this permit.
    pub tenant_epoch: u32,
    /// Exact 16-character lowercase hex `epoch_prefix` (`u64` big-endian).
    pub branch_prefix: String,
}

/// Complete single-use Execution-Bound Delegation Permit (`EBDP/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbdpPermit {
    /// Wire schema; MUST equal `"caplock.ebdp/v1"`.
    pub schema: String,
    /// Unique permit identifier (`UUIDv7` recommended).
    pub permit_id: String,
    /// BLAKE3 digest of the governing `CapToken` (`"blake3:<64-hex>"`).
    pub ibct_digest: String,
    /// Pinned workload `agent_checksum` (`"blake3:<64-hex>"`).
    pub agent_checksum: String,
    /// Canonical SHA-256 call-hash (`"sha256:<64-hex>"`) over [`EbdpCallBinding`].
    pub call_digest: String,
    /// Pinned BLAKE3 digest of the invoked MCP tool manifest.
    pub tool_manifest_hash: String,
    /// Snapshot of verified `(C,I)` taint state at mint time.
    pub taint_state: EbdpTaintState,
    /// Monotonic step sequence number within the agent session.
    pub step_seq: u64,
    /// Tenant epoch and lineage branch watermark.
    pub epoch_watermark: EpochWatermark,
    /// Unpadded base64url CSPRNG single-use nonce (`"base64url:<>=16B>"`).
    pub nonce: String,
    /// Short-lived expiration Unix timestamp in seconds (typically 5–30 seconds).
    pub exp: u64,
    /// BLAKE3 digest of the FROST-signed PDP policy active when minting.
    pub pdp_quorum_policy_hash: String,
    /// Ed25519 signature over `b"caplock.ebdp/v1\0" || JCS(permit without "sig")`.
    pub sig: String,
}

/// Canonical call binding hashed into `EbdpPermit::call_digest`.
///
/// Binds `target_uri`, `tool_name`, `canonical_args`, `agent_checksum`, `nonce`, and `exp`
/// via RFC 8785 JCS + SHA-256 so any confused-deputy or parameter-substitution mutation
/// cryptographically invalidates the permit.
#[derive(Debug, Clone, Serialize)]
pub struct EbdpCallBinding<'a> {
    /// Target resource/endpoint URI.
    pub target_uri: &'a str,
    /// Invoked tool or operation name.
    pub tool_name: &'a str,
    /// Structured JSON arguments (canonicalized via RFC 8785 JCS).
    pub canonical_args: &'a Value,
    /// Active workload `agent_checksum`.
    pub agent_checksum: &'a str,
    /// Single-use permit nonce (`"base64url:..."`).
    pub nonce: &'a str,
    /// Permit expiration timestamp in seconds.
    pub exp: u64,
}

/// Verified summary returned after [`verify_ebdp_permit`] or [`verify_ebdp_batch`] succeeds and
/// consumes the single-use nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEbdp {
    /// Consumed permit ID.
    pub permit_id: String,
    /// Verified `call_digest`.
    pub call_digest: String,
    /// Verified `agent_checksum`.
    pub agent_checksum: String,
    /// Verified `epoch_watermark`.
    pub epoch_watermark: EpochWatermark,
    /// Step sequence number.
    pub step_seq: u64,
}

/// Computes the raw 32-byte SHA-256 digest over RFC 8785 JCS of [`EbdpCallBinding`] by streaming
/// directly into [`Sha256`] with zero intermediate heap allocations.
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] if JCS encoding fails (e.g., non-finite floats or
/// excessive JSON nesting depth).
pub fn compute_ebdp_call_digest_raw(binding: &EbdpCallBinding<'_>) -> Result<[u8; 32], TokenError> {
    let mut w = Sha256FmtWriter::new();
    w.write_bytes(b"{\"agent_checksum\":");
    write_jcs_string_to(binding.agent_checksum, &mut w)?;
    w.write_bytes(b",\"canonical_args\":");
    write_jcs_value_to(binding.canonical_args, &mut w)?;
    w.write_bytes(b",\"exp\":");
    w.write_u64(binding.exp);
    w.write_bytes(b",\"nonce\":");
    write_jcs_string_to(binding.nonce, &mut w)?;
    w.write_bytes(b",\"target_uri\":");
    write_jcs_string_to(binding.target_uri, &mut w)?;
    w.write_bytes(b",\"tool_name\":");
    write_jcs_string_to(binding.tool_name, &mut w)?;
    w.write_bytes(b"}");
    Ok(w.finalize())
}

/// Computes the canonical `sha256:<64-hex>` call digest over RFC 8785 JCS of [`EbdpCallBinding`].
///
/// Streams the 6 sorted JCS fields directly into SHA-256 via [`compute_ebdp_call_digest_raw`]
/// without deep-cloning `binding.canonical_args` or allocating intermediate JSON buffers.
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] if JCS encoding fails (e.g., non-finite floats or
/// excessive JSON nesting depth).
pub fn compute_ebdp_call_digest(binding: &EbdpCallBinding<'_>) -> Result<String, TokenError> {
    let hash = compute_ebdp_call_digest_raw(binding)?;
    let mut hex_buf = [0_u8; 64];
    let _ = hex::encode_to_slice(hash, &mut hex_buf);
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    if let Ok(hex_str) = core::str::from_utf8(&hex_buf) {
        out.push_str(hex_str);
    }
    Ok(out)
}

fn write_ebdp_signing_payload_to_sink<S: PayloadByteSink>(
    permit: &EbdpPermit,
    out: &mut S,
) -> Result<(), TokenError> {
    out.push_bytes(b"caplock.ebdp/v1\0{\"agent_checksum\":");
    write_jcs_string_to(&permit.agent_checksum, out)?;
    out.push_bytes(b",\"call_digest\":");
    write_jcs_string_to(&permit.call_digest, out)?;
    out.push_bytes(b",\"epoch_watermark\":{\"branch_prefix\":");
    write_jcs_string_to(&permit.epoch_watermark.branch_prefix, out)?;
    out.push_bytes(b",\"tenant_epoch\":");
    out.push_u64(u64::from(permit.epoch_watermark.tenant_epoch));
    out.push_bytes(b"},\"exp\":");
    out.push_u64(permit.exp);
    out.push_bytes(b",\"ibct_digest\":");
    write_jcs_string_to(&permit.ibct_digest, out)?;
    out.push_bytes(b",\"nonce\":");
    write_jcs_string_to(&permit.nonce, out)?;
    out.push_bytes(b",\"pdp_quorum_policy_hash\":");
    write_jcs_string_to(&permit.pdp_quorum_policy_hash, out)?;
    out.push_bytes(b",\"permit_id\":");
    write_jcs_string_to(&permit.permit_id, out)?;
    out.push_bytes(b",\"schema\":");
    write_jcs_string_to(&permit.schema, out)?;
    out.push_bytes(b",\"step_seq\":");
    out.push_u64(permit.step_seq);
    out.push_bytes(b",\"taint_state\":{\"confidentiality_mask\":");
    write_jcs_string_to(&permit.taint_state.confidentiality_mask, out)?;
    out.push_bytes(b",\"context_segregation_verified\":");
    out.push_bytes(if permit.taint_state.context_segregation_verified {
        b"true"
    } else {
        b"false"
    });
    out.push_bytes(b",\"declassifier_id\":");
    match &permit.taint_state.declassifier_id {
        Some(id) => write_jcs_string_to(id, out)?,
        None => out.push_bytes(b"null"),
    }
    out.push_bytes(b",\"integrity_level\":");
    write_jcs_string_to(&permit.taint_state.integrity_level, out)?;
    out.push_bytes(b"},\"tool_manifest_hash\":");
    write_jcs_string_to(&permit.tool_manifest_hash, out)?;
    out.push_bytes(b"}");
    Ok(())
}

/// Encodes the exact `EBDP/v1` signing payload into a stack-first [`EbdpPayloadBuf`] (1,024-byte
/// stack buffer overflowing to `Vec<u8>` only if `> 1024B`).
fn ebdp_signing_payload_into(
    permit: &EbdpPermit,
    out: &mut EbdpPayloadBuf,
) -> Result<(), TokenError> {
    write_ebdp_signing_payload_to_sink(permit, out)
}

/// Computes the exact byte payload signed/verified by `EBDP/v1`:
/// `b"caplock.ebdp/v1\0" || JCS(permit without "sig")`.
///
/// Streams the domain separator and all 12 sorted RFC 8785 JCS fields directly via
/// stack-buffered formatting without constructing an intermediate `serde_json::Value` tree.
///
/// # Errors
/// Returns [`TokenError::Canonicalization`] or [`TokenError::InvalidEbdp`].
pub fn ebdp_signing_payload(permit: &EbdpPermit) -> Result<Vec<u8>, TokenError> {
    let mut buf = EbdpPayloadBuf::new();
    ebdp_signing_payload_into(permit, &mut buf)?;
    Ok(buf.into_vec())
}

/// Signs an [`EbdpPermit`] with the PDP's Ed25519 key, setting `permit.sig` to
/// `"ed25519-hsm:base64url:<86-char>"`.
///
/// # Errors
/// Returns [`TokenError`] if canonicalization fails.
pub fn sign_ebdp_permit(
    permit: &mut EbdpPermit,
    pdp_signing_seed: &[u8; 32],
) -> Result<(), TokenError> {
    let mut payload = EbdpPayloadBuf::new();
    ebdp_signing_payload_into(permit, &mut payload)?;
    let sk = SigningKey::from_bytes(pdp_signing_seed);
    let sig = sk.sign(payload.as_slice());
    permit.sig = format!(
        "ed25519-hsm:base64url:{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    );
    Ok(())
}

/// Single lock-striped shard inside [`EbdpReplayGuard`] holding both consumed `permit_id` digests
/// and consumed `nonce` digests directly behind one [`parking_lot::Mutex`].
#[derive(Debug, Default)]
struct ReplayStripe {
    permits: HashMap<[u8; 32], u64, DigestBuildHasher>,
    nonces: HashMap<[u8; 32], u64, DigestBuildHasher>,
}

struct BatchReplayKey<'a> {
    permit_id: &'a str,
    permit_key: [u8; 32],
    nonce_key: [u8; 32],
    exp: u64,
}

/// Thread-safe, bounded single-use anti-replay cache tracking consumed `EBDP/v1` permit IDs & nonces.
///
/// Keys both internal maps by 256-bit cryptographic BLAKE3 digests (`[u8; 32]`) with a fast
/// `u64`-slice hasher (zero `String` heap allocations, zero `SipHash`) directly inside 64
/// strictly ordered lock stripes (`purge_lock < stripes[0] < ... < stripes[63]`). Each single
/// `check_and_consume` acquires at most 1–2 uncontended mutexes with zero TOCTOU and zero
/// deadlock risk, and batch consumption acquires all touched stripes in ascending index order so
/// failing batches never mutate state or leak replay slots.
#[derive(Debug)]
pub struct EbdpReplayGuard {
    max_entries: usize,
    stripes: [Mutex<ReplayStripe>; REPLAY_STRIPES],
    active_count: AtomicUsize,
    purge_lock: Mutex<()>,
    cached_pdp_vk: ArcSwapOption<([u8; 32], VerifyingKey)>,
}

impl Default for EbdpReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl EbdpReplayGuard {
    /// Creates an [`EbdpReplayGuard`] with default capacity (`100,000` active entries).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_REPLAY_CACHE_CAPACITY)
    }

    /// Creates an [`EbdpReplayGuard`] with an explicit maximum entry capacity.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            stripes: core::array::from_fn(|_| {
                Mutex::new(ReplayStripe {
                    permits: HashMap::with_hasher(DigestBuildHasher),
                    nonces: HashMap::with_hasher(DigestBuildHasher),
                })
            }),
            active_count: AtomicUsize::new(0),
            purge_lock: Mutex::new(()),
            cached_pdp_vk: ArcSwapOption::empty(),
        }
    }

    /// Resolves and caches the decompressed Ed25519 [`VerifyingKey`] for `pdp_verifying_key`
    /// wait-free across threads, rejecting weak/small-order or non-canonical keys up front and
    /// avoiding ~15 us of repeated Edwards point decompression per call.
    fn resolve_verifying_key(
        &self,
        pdp_verifying_key: &[u8; 32],
    ) -> Result<VerifyingKey, TokenError> {
        if let Some(cached) = self.cached_pdp_vk.load().as_deref() {
            if cached.0 == *pdp_verifying_key {
                return Ok(cached.1);
            }
        }
        if !is_canonical_non_small_order_point(pdp_verifying_key) {
            return Err(TokenError::InvalidEbdp(
                "invalid or weak PDP Ed25519 verifying key".to_string(),
            ));
        }
        let vk = VerifyingKey::from_bytes(pdp_verifying_key).map_err(|_| {
            TokenError::InvalidEbdp("invalid PDP Ed25519 verifying key".to_string())
        })?;
        if vk.is_weak() {
            return Err(TokenError::InvalidEbdp(
                "weak small-order PDP Ed25519 verifying key".to_string(),
            ));
        }
        self.cached_pdp_vk
            .store(Some(Arc::new((*pdp_verifying_key, vk))));
        Ok(vk)
    }

    /// Atomically verifies that neither `permit_id` nor `nonce` has been consumed and records both.
    ///
    /// Lazily purges expired entries (`stored_exp < now_unix_sec`) whenever capacity is reached.
    ///
    /// # Errors
    /// Returns [`TokenError::EbdpReplayDetected`] if either `permit_id` or `nonce` was already seen,
    /// or [`TokenError::ReplayCacheExhausted`] if capacity remains full after purging expired keys.
    pub fn check_and_consume(
        &self,
        permit_id: &str,
        nonce: &str,
        exp: u64,
        now_unix_sec: u64,
    ) -> Result<(), TokenError> {
        let permit_key = *blake3::hash(permit_id.as_bytes()).as_bytes();
        let nonce_key = *blake3::hash(nonce.as_bytes()).as_bytes();

        let s1 = usize::from(permit_key[0] & 63);
        let s2 = usize::from(nonce_key[0] & 63);

        let mut purged_once = false;
        loop {
            if s1 == s2 {
                let mut g = self.stripes[s1].lock();
                if g.permits.contains_key(&permit_key) || g.nonces.contains_key(&nonce_key) {
                    return Err(TokenError::EbdpReplayDetected {
                        permit_id: permit_id.to_string(),
                    });
                }
                if self.try_reserve_slots(1).is_ok() {
                    g.permits.insert(permit_key, exp);
                    g.nonces.insert(nonce_key, exp);
                    return Ok(());
                }
                drop(g);
            } else {
                let (first, second) = if s1 < s2 { (s1, s2) } else { (s2, s1) };
                let mut g_first = self.stripes[first].lock();
                let mut g_second = self.stripes[second].lock();
                let (p_stripe, n_stripe) = if s1 < s2 {
                    (&mut *g_first, &mut *g_second)
                } else {
                    (&mut *g_second, &mut *g_first)
                };
                if p_stripe.permits.contains_key(&permit_key)
                    || n_stripe.nonces.contains_key(&nonce_key)
                {
                    return Err(TokenError::EbdpReplayDetected {
                        permit_id: permit_id.to_string(),
                    });
                }
                if self.try_reserve_slots(1).is_ok() {
                    p_stripe.permits.insert(permit_key, exp);
                    n_stripe.nonces.insert(nonce_key, exp);
                    return Ok(());
                }
                // Capacity full: drop stripe guards BEFORE acquiring `purge_lock` so the global
                // lock order (`purge_lock < stripes[0] < ... < stripes[63]`) is strictly acyclic.
                drop(g_second);
                drop(g_first);
            }

            if purged_once {
                return Err(TokenError::ReplayCacheExhausted {
                    capacity: self.max_entries,
                });
            }
            self.purge_expired(now_unix_sec);
            purged_once = true;
        }
    }

    /// Atomically verifies and consumes an entire batch of unique `(permit_id, nonce)` pairs.
    ///
    /// Acquires all distinct touched stripes in strictly ascending order (`0..64`) via a 64-bit
    /// bitmask so concurrent single/batch/purge calls can never deadlock, checks EVERY item for
    /// replay BEFORE reserving capacity or mutating any stripe, and leaves the guard completely
    /// unchanged (zero leaked slots) if any item collides or capacity is exhausted.
    fn check_and_consume_batch(
        &self,
        keys: &[BatchReplayKey<'_>],
        now_unix_sec: u64,
    ) -> Result<(), (usize, TokenError)> {
        if keys.is_empty() {
            return Ok(());
        }

        let mut stripe_mask = 0_u64;
        for item in keys {
            stripe_mask |= 1_u64 << (item.permit_key[0] & 63);
            stripe_mask |= 1_u64 << (item.nonce_key[0] & 63);
        }

        let mut purged_once = false;
        loop {
            let mut guards: [Option<MutexGuard<'_, ReplayStripe>>; REPLAY_STRIPES] =
                core::array::from_fn(|_| None);
            let mut bits = stripe_mask;
            while bits != 0 {
                let idx = usize::try_from(bits.trailing_zeros()).unwrap_or(0);
                guards[idx] = Some(self.stripes[idx].lock());
                bits &= bits - 1;
            }

            // Pass 1: reject ANY already-consumed permit_id or nonce with zero mutations.
            for (idx, item) in keys.iter().enumerate() {
                let ps = usize::from(item.permit_key[0] & 63);
                let ns = usize::from(item.nonce_key[0] & 63);
                let p_seen = guards[ps]
                    .as_ref()
                    .is_some_and(|g| g.permits.contains_key(&item.permit_key));
                let n_seen = guards[ns]
                    .as_ref()
                    .is_some_and(|g| g.nonces.contains_key(&item.nonce_key));
                if p_seen || n_seen {
                    return Err((
                        idx,
                        TokenError::EbdpReplayDetected {
                            permit_id: item.permit_id.to_string(),
                        },
                    ));
                }
            }

            // Pass 2: atomically reserve `keys.len()` capacity slots via CAS loop.
            match self.try_reserve_slots(keys.len()) {
                Ok(()) => {
                    for item in keys {
                        let ps = usize::from(item.permit_key[0] & 63);
                        let ns = usize::from(item.nonce_key[0] & 63);
                        if let Some(g) = guards[ps].as_mut() {
                            g.permits.insert(item.permit_key, item.exp);
                        }
                        if let Some(g) = guards[ns].as_mut() {
                            g.nonces.insert(item.nonce_key, item.exp);
                        }
                    }
                    return Ok(());
                }
                Err(remaining_slots) => {
                    // Drop ALL stripe guards BEFORE acquiring `purge_lock`!
                    for guard in &mut guards {
                        *guard = None;
                    }
                    if purged_once {
                        let fail_idx = remaining_slots.min(keys.len().saturating_sub(1));
                        return Err((
                            fail_idx,
                            TokenError::ReplayCacheExhausted {
                                capacity: self.max_entries,
                            },
                        ));
                    }
                    self.purge_expired(now_unix_sec);
                    purged_once = true;
                }
            }
        }
    }

    /// Evicts all consumed entries whose expiration timestamp is strictly earlier than `now_unix_sec`.
    pub fn purge_expired(&self, now_unix_sec: u64) {
        let _purge = self.purge_lock.lock();
        let mut stripe_guards: [MutexGuard<'_, ReplayStripe>; REPLAY_STRIPES] =
            core::array::from_fn(|i| self.stripes[i].lock());
        let mut remaining = 0_usize;
        for guard in &mut stripe_guards {
            guard.permits.retain(|_, &mut exp| exp >= now_unix_sec);
            guard.nonces.retain(|_, &mut exp| exp >= now_unix_sec);
            remaining += guard.permits.len();
        }
        self.active_count.store(remaining, Ordering::Release);
    }

    /// Returns the number of currently tracked active permit IDs.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Atomically reserves `count` capacity slots via a `compare_exchange_weak` CAS loop.
    ///
    /// On failure, returns `Err(remaining_free_slots)`.
    fn try_reserve_slots(&self, count: usize) -> Result<(), usize> {
        let mut cur = self.active_count.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(count) else {
                return Err(self.max_entries.saturating_sub(cur));
            };
            if next > self.max_entries {
                return Err(self.max_entries.saturating_sub(cur));
            }
            match self.active_count.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => cur = observed,
            }
        }
    }
}

/// Validates all pre-crypto `EBDP/v1` invariants (`schema`, `permit_id`, `agent_checksum`,
/// `branch_prefix`, `exp`, `context_segregation_verified`, `tool_manifest_hash`, `nonce`,
/// constant-time zero-alloc `call_digest`, and stack-decoded 64-byte Ed25519 signature).
fn validate_ebdp_pre_crypto(
    permit: &EbdpPermit,
    expected_call: &EbdpCallBinding<'_>,
    expected_manifest_hash: &str,
    now_unix_sec: u64,
) -> Result<Signature, TokenError> {
    if permit.schema != EBDP_SCHEMA_V1 {
        return Err(TokenError::InvalidEbdp(format!(
            "unexpected EBDP schema `{}`; expected `{EBDP_SCHEMA_V1}`",
            permit.schema
        )));
    }
    if permit.permit_id.is_empty() {
        return Err(TokenError::InvalidEbdp(
            "permit_id must not be empty".to_string(),
        ));
    }
    if permit.agent_checksum.is_empty() {
        return Err(TokenError::InvalidEbdp(
            "agent_checksum must not be empty".to_string(),
        ));
    }
    validate_branch_prefix(&permit.epoch_watermark.branch_prefix)?;
    if now_unix_sec > permit.exp {
        return Err(TokenError::EbdpExpired {
            now: now_unix_sec,
            exp: permit.exp,
        });
    }
    if !permit.taint_state.context_segregation_verified {
        return Err(TokenError::InvalidEbdp(
            "EBDP permit reports context_segregation_verified == false".to_string(),
        ));
    }
    if permit.agent_checksum != expected_call.agent_checksum {
        return Err(TokenError::AgentChecksumMismatch {
            expected: permit.agent_checksum.clone(),
            observed: expected_call.agent_checksum.to_string(),
        });
    }
    if permit.tool_manifest_hash != expected_manifest_hash {
        return Err(TokenError::ManifestDrift {
            server_uri: expected_call.target_uri.to_string(),
            expected: expected_manifest_hash.to_string(),
            observed: permit.tool_manifest_hash.clone(),
        });
    }

    validate_ebdp_nonce(&permit.nonce)?;
    if permit.nonce != expected_call.nonce || permit.exp != expected_call.exp {
        return Err(TokenError::EbdpParameterSubstitution);
    }

    // Zero-alloc constant-time comparison of canonical JCS SHA-256 call_digest
    // (defeats parameter substitution without heap allocations).
    let expected_raw = compute_ebdp_call_digest_raw(expected_call)?;
    let Some(claimed_raw) = decode_sha256_digest_lower(&permit.call_digest) else {
        return Err(TokenError::EbdpParameterSubstitution);
    };
    let digest_matches: bool = claimed_raw.ct_eq(&expected_raw).into();
    if !digest_matches {
        return Err(TokenError::EbdpParameterSubstitution);
    }

    decode_ebdp_signature(&permit.sig)
}

fn decode_ebdp_signature(sig_field: &str) -> Result<Signature, TokenError> {
    let sig_b64 = sig_field
        .strip_prefix("ed25519-hsm:base64url:")
        .or_else(|| sig_field.strip_prefix("ed25519:base64url:"))
        .ok_or_else(|| {
            TokenError::InvalidEbdp(
                "EBDP sig must start with `ed25519-hsm:base64url:` or `ed25519:base64url:`"
                    .to_string(),
            )
        })?;
    if sig_b64.len() != ED25519_B64URL_LEN {
        return Err(TokenError::InvalidEbdp(
            "malformed EBDP base64url signature".to_string(),
        ));
    }
    // `base64 0.22` requires `decoded_len_estimate(86) == 66` scratch bytes; use 68 on stack.
    let mut sig_buf = [0_u8; 68];
    let written = URL_SAFE_NO_PAD
        .decode_slice(sig_b64.as_bytes(), &mut sig_buf)
        .map_err(|_| TokenError::InvalidEbdp("invalid EBDP signature base64url".to_string()))?;
    if written != 64 {
        return Err(TokenError::InvalidEbdp(
            "EBDP signature was not 64 bytes".to_string(),
        ));
    }
    let sig_arr: [u8; 64] = sig_buf
        .get(..64)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| TokenError::InvalidEbdp("EBDP signature was not 64 bytes".to_string()))?;
    Ok(Signature::from_bytes(&sig_arr))
}

/// Strictly verifies a single-use [`EbdpPermit`] against the live [`EbdpCallBinding`],
/// pinned MCP `tool_manifest_hash`, PDP Ed25519 verifying key, wall-clock expiry, and
/// [`EbdpReplayGuard`].
///
/// The single-use nonce is consumed ONLY AFTER cryptographic signature and call-hash
/// verification succeed, preventing unauthenticated forged-permit cache-flooding attacks.
///
/// # Errors
/// Returns [`TokenError::InvalidEbdp`], [`TokenError::EbdpExpired`],
/// [`TokenError::AgentChecksumMismatch`], [`TokenError::ManifestDrift`],
/// [`TokenError::EbdpParameterSubstitution`], [`TokenError::EbdpReplayDetected`], or
/// [`TokenError::ReplayCacheExhausted`].
pub fn verify_ebdp_permit(
    permit: &EbdpPermit,
    expected_call: &EbdpCallBinding<'_>,
    expected_manifest_hash: &str,
    pdp_verifying_key: &[u8; 32],
    now_unix_sec: u64,
    replay_guard: &EbdpReplayGuard,
) -> Result<VerifiedEbdp, TokenError> {
    let sig =
        validate_ebdp_pre_crypto(permit, expected_call, expected_manifest_hash, now_unix_sec)?;

    let mut payload = EbdpPayloadBuf::new();
    ebdp_signing_payload_into(permit, &mut payload)?;
    let vk = replay_guard.resolve_verifying_key(pdp_verifying_key)?;
    vk.verify_strict(payload.as_slice(), &sig)
        .map_err(|_| TokenError::InvalidEbdp("EBDP signature verify_strict failed".to_string()))?;

    // Consume single-use (permit_id, nonce) atomically AFTER signature verification succeeds.
    replay_guard.check_and_consume(&permit.permit_id, &permit.nonce, permit.exp, now_unix_sec)?;

    Ok(VerifiedEbdp {
        permit_id: permit.permit_id.clone(),
        call_digest: permit.call_digest.clone(),
        agent_checksum: permit.agent_checksum.clone(),
        epoch_watermark: permit.epoch_watermark.clone(),
        step_seq: permit.step_seq,
    })
}

/// Strictly verifies a batch of single-use [`EbdpPermit`] items under a shared PDP Ed25519
/// verifying key using cofactorless batch verification ([`verify_ed25519_batch_strict`]) and
/// atomic all-or-nothing [`EbdpReplayGuard`] consumption.
///
/// - Empty `items` returns `Ok(Vec::new())`.
/// - All pre-crypto invariants (`schema`, `exp`, `agent_checksum`, `tool_manifest_hash`,
///   `call_digest`, `nonce`, `permit_id`, signature decode) are validated for every item first.
/// - All Ed25519 signatures are verified strictly via [`verify_ed25519_batch_strict`] against the
///   validated non-weak PDP [`VerifyingKey`].
/// - Intra-batch duplicate `permit_id` or `nonce` values are rejected BEFORE touching
///   `replay_guard`.
/// - Replay guard consumption is completely atomic: if ANY item collides with an existing entry or
///   hits capacity, ZERO slots are inserted or leaked into `replay_guard`.
///
/// # Errors
/// Returns `Err((first_failing_index, TokenError))` if any item fails structural, cryptographic,
/// intra-batch duplicate, replay, or capacity checks.
pub fn verify_ebdp_batch(
    items: &[(&EbdpPermit, &EbdpCallBinding<'_>, &str)],
    pdp_verifying_key: &[u8; 32],
    now_unix_sec: u64,
    replay_guard: &EbdpReplayGuard,
) -> Result<Vec<VerifiedEbdp>, (usize, TokenError)> {
    let n = items.len();
    if n == 0 {
        return Ok(Vec::new());
    }
    if n == 1 {
        let (permit, binding, manifest_hash) = items[0];
        return verify_ebdp_permit(
            permit,
            binding,
            manifest_hash,
            pdp_verifying_key,
            now_unix_sec,
            replay_guard,
        )
        .map(|v| vec![v])
        .map_err(|err| (0, err));
    }

    // Step 1: Validate all pre-crypto invariants and pack all signing payloads contiguously.
    let mut sigs = Vec::with_capacity(n);
    let mut payload_slab = Vec::with_capacity(n.saturating_mul(640));
    let mut payload_ranges = Vec::with_capacity(n);

    for (idx, &(permit, expected_call, expected_manifest_hash)) in items.iter().enumerate() {
        let sig =
            validate_ebdp_pre_crypto(permit, expected_call, expected_manifest_hash, now_unix_sec)
                .map_err(|err| (idx, err))?;
        let start = payload_slab.len();
        let mut sink = VecPayloadSink(&mut payload_slab);
        write_ebdp_signing_payload_to_sink(permit, &mut sink).map_err(|err| (idx, err))?;
        let end = payload_slab.len();
        sigs.push(sig);
        payload_ranges.push((start, end));
    }

    // Step 2: Resolve & validate PDP VerifyingKey once (enforces canonical point & `!vk.is_weak()`).
    let vk = replay_guard
        .resolve_verifying_key(pdp_verifying_key)
        .map_err(|err| (0, err))?;

    // Step 3: Strict cofactorless batch Ed25519 verification across all `n` permits.
    let msg_refs: Vec<&[u8]> = payload_ranges
        .iter()
        .map(|&(start, end)| &payload_slab[start..end])
        .collect();
    let vks = vec![vk; n];
    verify_ed25519_batch_strict(&msg_refs, &sigs, &vks).map_err(|fail_idx| {
        (
            fail_idx,
            TokenError::InvalidEbdp("EBDP signature verify_strict failed".to_string()),
        )
    })?;

    // Step 4: Detect intra-batch duplicate `permit_id` or `nonce` BEFORE consuming any slot.
    let mut batch_keys = Vec::with_capacity(n);
    let mut seen_permits: HashSet<[u8; 32], DigestBuildHasher> =
        HashSet::with_capacity_and_hasher(n, DigestBuildHasher);
    let mut seen_nonces: HashSet<[u8; 32], DigestBuildHasher> =
        HashSet::with_capacity_and_hasher(n, DigestBuildHasher);

    for (idx, &(permit, _, _)) in items.iter().enumerate() {
        let permit_key = *blake3::hash(permit.permit_id.as_bytes()).as_bytes();
        let nonce_key = *blake3::hash(permit.nonce.as_bytes()).as_bytes();
        if !seen_permits.insert(permit_key) || !seen_nonces.insert(nonce_key) {
            return Err((
                idx,
                TokenError::EbdpReplayDetected {
                    permit_id: permit.permit_id.clone(),
                },
            ));
        }
        batch_keys.push(BatchReplayKey {
            permit_id: permit.permit_id.as_str(),
            permit_key,
            nonce_key,
            exp: permit.exp,
        });
    }

    // Step 5: Atomically consume all `n` slots in `replay_guard` (0 leaked slots on any error).
    replay_guard.check_and_consume_batch(&batch_keys, now_unix_sec)?;

    let verified = items
        .iter()
        .map(|&(permit, _, _)| VerifiedEbdp {
            permit_id: permit.permit_id.clone(),
            call_digest: permit.call_digest.clone(),
            agent_checksum: permit.agent_checksum.clone(),
            epoch_watermark: permit.epoch_watermark.clone(),
            step_seq: permit.step_seq,
        })
        .collect();
    Ok(verified)
}

fn validate_branch_prefix(branch_prefix: &str) -> Result<(), TokenError> {
    if branch_prefix.len() != 16
        || !branch_prefix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(TokenError::InvalidEbdp(format!(
            "epoch_watermark.branch_prefix must be exact 16 lowercase hex chars, got `{branch_prefix}`"
        )));
    }
    Ok(())
}

fn validate_ebdp_nonce(nonce: &str) -> Result<(), TokenError> {
    let b64 = nonce.strip_prefix("base64url:").ok_or_else(|| {
        TokenError::InvalidEbdp("EBDP nonce must start with `base64url:`".to_string())
    })?;
    let decoded_len = if b64.len() <= STACK_NONCE_MAX_B64_LEN {
        let mut stack_buf = [0_u8; 132];
        URL_SAFE_NO_PAD
            .decode_slice(b64.as_bytes(), &mut stack_buf)
            .map_err(|_| TokenError::InvalidEbdp("invalid EBDP nonce base64url".to_string()))?
    } else {
        URL_SAFE_NO_PAD
            .decode(b64.as_bytes())
            .map_err(|_| TokenError::InvalidEbdp("invalid EBDP nonce base64url".to_string()))?
            .len()
    };
    if decoded_len < MIN_NONCE_BYTES {
        return Err(TokenError::InvalidEbdp(format!(
            "EBDP nonce must decode to at least {MIN_NONCE_BYTES} bytes"
        )));
    }
    Ok(())
}
