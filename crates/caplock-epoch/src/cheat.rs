//! Passive `CHeaT` Honeytoken Tripwire (zero fake state).
//!
//! Deterministically mints high-realism decoy keys, dormant MCP parameters, and decoy records
//! authenticated with keyed `BLAKE3` tags, scans raw bytes, tool arguments, HTTP headers, prompt
//! contexts, and MCP responses in `O(1)` per candidate match — defeating case-folding, hex
//! encoding, single/double URL percent-encoding, and standard/URL-safe Base64 (with or without
//! padding and across all 0/1/2-byte alignment shifts) — and on ANY hit immediately:
//! 1. Revokes the offending lineage subtree inside [`EpochTree`] (and broadcasts a signed 92-byte
//!    [`EpochRevocationFrameV1`] over [`EpochGossipHub`] when attached), AND
//! 2. Mints and signs a [`ContainmentTriggerV1`] (`CHEAT_CANARY_HIT`) ready for `BULKHEAD`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::epoch_tree::{
    format_epoch_prefix, prefix_bitmask, EpochGossipHub, EpochRevocationFrameV1, EpochTree,
    RevocationReasonCode, FRAME_FLAG_PROPAGATE_BULKHEAD, FRAME_FLAG_TIER0_FAIL_CLOSED,
};
use crate::error::EpochError;
use crate::signals::{
    encode_containment_trigger_ndjson, sign_containment_trigger, ContainmentTriggerReason,
    ContainmentTriggerV1, CONTAINMENT_TRIGGER_SCHEMA_V1,
};

const B64_STD_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Surface where a planted `CHeaT` canary token was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanarySurface {
    /// Tool invocation arguments (JSON or string).
    ToolArgs,
    /// HTTP / gRPC / MCP request or response header.
    HttpHeader,
    /// Model prompt or system/user context payload.
    PromptContext,
    /// Upstream or downstream MCP response body.
    McpResponse,
}

/// High-realism decoy token format supported by [`CheatTripwire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanaryKind {
    /// Realistic AWS IAM access key ID (`AKIA` + 16 uppercase base32-safe chars, 20 chars).
    AwsAccessKey,
    /// Realistic live API bearer token (`sk_live_` + 24 lowercase hex chars, 32 chars).
    BearerApiToken,
    /// Dormant MCP parameter value (`ct_mcp_` + 24 lowercase hex chars, 31 chars).
    McpDormantParam,
    /// Decoy internal service record (`svc-canary-` + 16 lowercase hex chars + `@internal.invalid`).
    DbRecordCanary,
}

impl CanaryKind {
    const fn tag_byte(self) -> u8 {
        match self {
            Self::AwsAccessKey => 0x01,
            Self::BearerApiToken => 0x02,
            Self::McpDormantParam => 0x03,
            Self::DbRecordCanary => 0x04,
        }
    }
}

/// Deterministic, zero-fake-state canary record registered in [`CheatTripwire`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheatCanary {
    /// Keyed BLAKE3 identifier (`16` lowercase hex chars) safe for audit logs (never the raw secret).
    pub canary_id: String,
    /// Decoy format kind.
    pub kind: CanaryKind,
    /// Exact high-realism decoy string planted in prompts, headers, or dormant parameters.
    pub token: String,
    /// Tenant identifier owning this canary.
    pub tenant_id: u16,
    /// Bound lineage `epoch_prefix` associated with the decoy placement.
    pub bound_epoch_prefix: u64,
    /// Subtree bit-prefix length (`1..=64`) revoked when this canary fires.
    pub revoke_prefix_bit_len: u8,
    /// Human-readable placement label (e.g., `"mcp-dormant-arg"`).
    pub label: String,
}

/// Match descriptor returned when a planted canary is detected in a scanned payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheatCanaryHit {
    /// Matched canary descriptor.
    pub canary: CheatCanary,
    /// Surface where the canary was observed.
    pub surface: CanarySurface,
    /// Optional header name or JSON field path where the canary appeared.
    pub location: Option<String>,
}

/// Context supplied when triggering containment on a `CHeaT` canary hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheatEnforcementContext {
    /// Issuing `CAPLOCK` proxy SPIFFE ID.
    pub source_spiffe_id: String,
    /// Offending agent workload SPIFFE ID.
    pub offending_spiffe_id: String,
    /// Active 64-bit `epoch_prefix` of the offending request lineage.
    pub offending_epoch_prefix: u64,
    /// Linux PID or BPF socket cookie of the offending connection.
    pub pid_or_sock_cookie: u64,
    /// Detection timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
}

/// Combined local revocation and outbound `BULKHEAD` trigger produced on a `CHeaT` hit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheatTripResult {
    /// Exact canary match details.
    pub hit: CheatCanaryHit,
    /// Offending `epoch_prefix` revoked inside [`EpochTree`].
    pub revoked_epoch_prefix: u64,
    /// Bit-prefix length revoked inside [`EpochTree`].
    pub revoke_prefix_bit_len: u8,
    /// Signed 92-byte gossip revocation frame for fleet propagation.
    pub revocation_frame: EpochRevocationFrameV1,
    /// Number of [`EpochGossipHub`] subscribers notified.
    pub gossip_receivers: usize,
    /// Signed `ContainmentTrigger/v1` (`CHEAT_CANARY_HIT`) ready to emit to `/run/bulkhead/trigger.sock`.
    pub containment_trigger: ContainmentTriggerV1,
    /// Wire-encoded single-line NDJSON for `containment_trigger`.
    pub containment_ndjson: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum B64Alphabet {
    Standard,
    UrlSafe,
    Either,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct B64Entry {
    canary_idx: usize,
    lead_bytes: [u8; 2],
    lead_len: u8,
    tail_bytes: [u8; 2],
    tail_len: u8,
    alphabet: B64Alphabet,
}

const NEEDLE_SHARDS: usize = 64;
const FX_K: u64 = 0x517c_c1b7_2722_0a95;

/// Fast internal multiplicative hasher for defender-minted `CHeaT` needle tables (zero `HashDoS` risk).
#[derive(Debug, Default, Clone, Copy)]
struct FxBuildHasher;

#[derive(Debug, Default)]
struct FxHasher(u64);

impl FxHasher {
    #[inline]
    fn add_word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(FX_K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            if let Some((chunk, rest)) = bytes.split_first_chunk::<8>() {
                self.add_word(u64::from_ne_bytes(*chunk));
                bytes = rest;
            }
        }
        if bytes.len() >= 4 {
            if let Some((chunk, rest)) = bytes.split_first_chunk::<4>() {
                self.add_word(u64::from(u32::from_ne_bytes(*chunk)));
                bytes = rest;
            }
        }
        if bytes.len() >= 2 {
            if let Some((chunk, rest)) = bytes.split_first_chunk::<2>() {
                self.add_word(u64::from(u16::from_ne_bytes(*chunk)));
                bytes = rest;
            }
        }
        if let Some(&b) = bytes.first() {
            self.add_word(u64::from(b));
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add_word(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add_word(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add_word(u64::try_from(i).unwrap_or(u64::MAX));
    }
}

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher(0)
    }
}

/// Maps a 4-byte window into a 16-bit slot (`0..65536`) in an 8 KiB L1-resident bitset.
#[inline]
const fn mix_u32_to_16(w: u32) -> usize {
    ((w.wrapping_mul(0x9E37_79B1)) >> 16) as usize
}

/// Maps a 4-byte window into an 18-bit slot (`0..262144`) in a 32 KiB L1-resident stride-4 bitset.
#[inline]
const fn mix_u32_to_18(w: u32) -> usize {
    ((w.wrapping_mul(0x9E37_79B1)) >> 14) as usize
}

#[inline]
const fn set_p4_bit(bits: &mut [u64; 1024], w: u32) {
    let slot = mix_u32_to_16(w);
    bits[slot >> 6] |= 1_u64 << (slot & 63);
}

#[inline]
const fn test_p4_bit_u64(bits: &[u64; 1024], w: u32) -> u64 {
    let slot = mix_u32_to_16(w);
    (bits[slot >> 6] >> (slot & 63)) & 1
}

#[inline]
const fn set_p4_bit_18(bits: &mut [u64; 4096], w: u32) {
    let slot = mix_u32_to_18(w);
    bits[slot >> 6] |= 1_u64 << (slot & 63);
}

#[inline]
const fn test_p4_bit_18(bits: &[u64; 4096], w: u32) -> u64 {
    let slot = mix_u32_to_18(w);
    (bits[slot >> 6] >> (slot & 63)) & 1
}

/// SWAR zero-branch check for any occurrence of `byte` across an 8-byte `u64` lane.
#[inline]
const fn has_byte_u64(x: u64, byte: u8) -> u64 {
    let v = x ^ u64::from_ne_bytes([byte; 8]);
    v.wrapping_sub(0x0101_0101_0101_0101) & !v & 0x8080_8080_8080_8080
}

#[inline]
fn needle_shard_idx(bytes: &[u8]) -> usize {
    let mut h = FxHasher(0);
    h.write(bytes);
    let v = h.finish();
    usize::try_from((v ^ (v >> 32)) & 63).unwrap_or(0)
}

type CiNeedleShard = HashMap<Arc<[u8]>, usize, FxBuildHasher>;
type B64CoreShard = HashMap<Arc<[u8]>, Vec<B64Entry>, FxBuildHasher>;

#[inline]
fn low_u32(v: u64) -> u32 {
    u32::try_from(v & 0xFFFF_FFFF).unwrap_or(0)
}

#[derive(Debug, Clone)]
struct CanaryIndex {
    /// Registered canaries indexed by dense slot ID.
    canaries: Vec<Arc<CheatCanary>>,
    /// Exact `O(1)` lookup from full canonical canary token string -> slot ID.
    by_token: HashMap<Arc<str>, usize, FxBuildHasher>,
    /// Unified 32 KiB L1-resident 262,144-bit stride-4 prefilter (`| 0x2020_2020` folded over
    /// offsets `0..4` of every CI and B64 needle of length `>= 7`), allowing 4-byte stride
    /// scanning (4x fewer memory loads, 0% FN).
    stride4_p4_bits: Box<[u64; 4096]>,
    /// Unified 8 KiB L1-resident 65,536-bit prefilter (`| 0x2020_2020` folded over BOTH CI and B64
    /// 4-byte prefixes) used as 1-byte-step fallback if any needle has length `< 7`.
    combined_p4_bits: Box<[u64; 1024]>,
    /// 8 KiB L1-resident 65,536-bit prefilter for case-insensitive 4-byte prefixes (`| 0x2020_2020`).
    ci_p4_bits: Box<[u64; 1024]>,
    /// Lowercased 4-byte ASCII prefix -> distinct candidate lengths (literal + hex needles).
    ci_prefix4_lengths: HashMap<[u8; 4], Vec<usize>, FxBuildHasher>,
    /// Sharded COW maps of lowercased full literal or hex needle bytes -> canary slot ID.
    ci_by_needle: [Option<Arc<CiNeedleShard>>; NEEDLE_SHARDS],
    /// 8 KiB L1-resident 65,536-bit prefilter for exact Base64 4-byte prefixes.
    b64_p4_bits: Box<[u64; 1024]>,
    /// Exact 4-byte Base64 prefix -> distinct aligned core lengths.
    b64_prefix4_lengths: HashMap<[u8; 4], Vec<usize>, FxBuildHasher>,
    /// Sharded COW maps of exact Base64 aligned core bytes -> candidate verification entries.
    b64_by_core: [Option<Arc<B64CoreShard>>; NEEDLE_SHARDS],
    /// Minimum needle length across all indexed CI needles and B64 cores (`usize::MAX` when empty).
    min_needle_len: usize,
    /// Maximum raw needle span length across literal, hex, and full shifted-Base64 needles.
    max_needle_len: usize,
    /// Maximum canonical plaintext token length across all registered canaries.
    max_token_len: usize,
}

fn alloc_zeroed_u64_4096() -> Box<[u64; 4096]> {
    let boxed: Box<[u64]> = vec![0_u64; 4096].into_boxed_slice();
    boxed.try_into().unwrap_or_else(|_| {
        #[allow(clippy::large_stack_arrays)]
        {
            Box::new([0_u64; 4096])
        }
    })
}

impl Default for CanaryIndex {
    fn default() -> Self {
        Self {
            canaries: Vec::new(),
            by_token: HashMap::with_hasher(FxBuildHasher),
            stride4_p4_bits: alloc_zeroed_u64_4096(),
            combined_p4_bits: Box::new([0_u64; 1024]),
            ci_p4_bits: Box::new([0_u64; 1024]),
            ci_prefix4_lengths: HashMap::with_hasher(FxBuildHasher),
            ci_by_needle: std::array::from_fn(|_| None),
            b64_p4_bits: Box::new([0_u64; 1024]),
            b64_prefix4_lengths: HashMap::with_hasher(FxBuildHasher),
            b64_by_core: std::array::from_fn(|_| None),
            min_needle_len: usize::MAX,
            max_needle_len: 0,
            max_token_len: 0,
        }
    }
}

impl CanaryIndex {
    fn insert(&mut self, canary: CheatCanary) {
        if let Some(&existing_idx) = self.by_token.get(canary.token.as_str()) {
            self.canaries[existing_idx] = Arc::new(canary);
            return;
        }
        let idx = self.canaries.len();
        let token_bytes = canary.token.as_bytes().to_vec();
        self.max_token_len = self.max_token_len.max(token_bytes.len());
        self.by_token.insert(Arc::from(canary.token.as_str()), idx);
        self.canaries.push(Arc::new(canary));

        // 1. Literal token (case-insensitive ASCII).
        let lower_token: Vec<u8> = token_bytes.iter().map(u8::to_ascii_lowercase).collect();
        let upper_token: Vec<u8> = token_bytes.iter().map(u8::to_ascii_uppercase).collect();
        self.insert_ci_needle(&lower_token, idx);

        // 2. Hex-encoded token (case-insensitive hex matches lowercase, uppercase, and mixed hex)
        //    covering canonical, lowercased, and uppercased token bytes.
        let canonical_hex = hex::encode(&token_bytes).into_bytes();
        self.insert_ci_needle(&canonical_hex, idx);
        if lower_token != token_bytes {
            let lower_hex = hex::encode(&lower_token).into_bytes();
            self.insert_ci_needle(&lower_hex, idx);
        }
        if upper_token != token_bytes && upper_token != lower_token {
            let upper_hex = hex::encode(&upper_token).into_bytes();
            self.insert_ci_needle(&upper_hex, idx);
        }

        // 3. Base64 aligned cores across all 3 byte-alignment shifts (0, 1, 2), Standard & URL-safe,
        //    for canonical and case-folded token variants.
        self.insert_b64_variants(idx, &token_bytes);
        if lower_token != token_bytes {
            self.insert_b64_variants(idx, &lower_token);
        }
        if upper_token != token_bytes && upper_token != lower_token {
            self.insert_b64_variants(idx, &upper_token);
        }
    }

    fn insert_ci_needle(&mut self, lower_needle: &[u8], canary_idx: usize) {
        if lower_needle.len() < 4 {
            return;
        }
        self.min_needle_len = self.min_needle_len.min(lower_needle.len());
        self.max_needle_len = self.max_needle_len.max(lower_needle.len());
        let p4 = [
            lower_needle[0].to_ascii_lowercase(),
            lower_needle[1].to_ascii_lowercase(),
            lower_needle[2].to_ascii_lowercase(),
            lower_needle[3].to_ascii_lowercase(),
        ];
        // Fold with | 0x2020_2020 so ANY ASCII case-insensitive haystack window matches with 0% FN.
        let w_ci = u32::from_le_bytes(p4) | 0x2020_2020;
        set_p4_bit(&mut self.ci_p4_bits, w_ci);
        set_p4_bit(&mut self.combined_p4_bits, w_ci);
        if lower_needle.len() >= 7 {
            for s in 0..4 {
                let w = u32::from_le_bytes([
                    lower_needle[s],
                    lower_needle[s + 1],
                    lower_needle[s + 2],
                    lower_needle[s + 3],
                ]) | 0x2020_2020;
                set_p4_bit_18(&mut self.stride4_p4_bits, w);
            }
        }

        let lengths = self.ci_prefix4_lengths.entry(p4).or_default();
        if !lengths.contains(&lower_needle.len()) {
            lengths.push(lower_needle.len());
        }

        let s_idx = needle_shard_idx(lower_needle);
        if let Some(shard) = &self.ci_by_needle[s_idx] {
            if shard.contains_key(lower_needle) {
                return;
            }
        }
        let mut next_shard = self.ci_by_needle[s_idx]
            .as_deref()
            .cloned()
            .unwrap_or_else(|| HashMap::with_hasher(FxBuildHasher));
        next_shard.insert(Arc::from(lower_needle), canary_idx);
        self.ci_by_needle[s_idx] = Some(Arc::new(next_shard));
    }

    fn insert_b64_variants(&mut self, canary_idx: usize, token_bytes: &[u8]) {
        for shift in 0_u8..3 {
            let skip = usize::from((3 - shift) % 3);
            if token_bytes.len() < skip + 3 {
                continue;
            }
            let aligned_len = ((token_bytes.len() - skip) / 3) * 3;
            if aligned_len < 12 {
                continue;
            }
            let core_plain = &token_bytes[skip..skip + aligned_len];
            let lead_slice = &token_bytes[..skip];
            let tail_slice = &token_bytes[skip + aligned_len..];

            let mut lead_bytes = [0_u8; 2];
            for (dst, &src) in lead_bytes.iter_mut().zip(lead_slice.iter()) {
                *dst = src;
            }
            let mut tail_bytes = [0_u8; 2];
            for (dst, &src) in tail_bytes.iter_mut().zip(tail_slice.iter()) {
                *dst = src;
            }
            let lead_len = u8::try_from(lead_slice.len()).unwrap_or(0);
            let tail_len = u8::try_from(tail_slice.len()).unwrap_or(0);

            let core_std = b64_encode_aligned(core_plain, false);
            let core_url = b64_encode_aligned(core_plain, true);
            if core_std == core_url {
                self.insert_b64_core(
                    &core_std,
                    B64Entry {
                        canary_idx,
                        lead_bytes,
                        lead_len,
                        tail_bytes,
                        tail_len,
                        alphabet: B64Alphabet::Either,
                    },
                );
            } else {
                self.insert_b64_core(
                    &core_std,
                    B64Entry {
                        canary_idx,
                        lead_bytes,
                        lead_len,
                        tail_bytes,
                        tail_len,
                        alphabet: B64Alphabet::Standard,
                    },
                );
                self.insert_b64_core(
                    &core_url,
                    B64Entry {
                        canary_idx,
                        lead_bytes,
                        lead_len,
                        tail_bytes,
                        tail_len,
                        alphabet: B64Alphabet::UrlSafe,
                    },
                );
            }
        }
    }

    fn insert_b64_core(&mut self, core: &[u8], entry: B64Entry) {
        if core.len() < 4 {
            return;
        }
        let full_b64_span = core.len()
            + if entry.lead_len > 0 { 4 } else { 0 }
            + match entry.tail_len {
                1 => 2,
                2 => 3,
                _ => 0,
            };
        self.min_needle_len = self.min_needle_len.min(core.len());
        self.max_needle_len = self.max_needle_len.max(full_b64_span);

        let p4 = [core[0], core[1], core[2], core[3]];
        let w_b64 = u32::from_le_bytes(p4);
        set_p4_bit(&mut self.b64_p4_bits, w_b64);
        set_p4_bit(&mut self.combined_p4_bits, w_b64 | 0x2020_2020);
        if core.len() >= 7 {
            for s in 0..4 {
                let w = u32::from_le_bytes([core[s], core[s + 1], core[s + 2], core[s + 3]])
                    | 0x2020_2020;
                set_p4_bit_18(&mut self.stride4_p4_bits, w);
            }
        }

        let lengths = self.b64_prefix4_lengths.entry(p4).or_default();
        if !lengths.contains(&core.len()) {
            lengths.push(core.len());
        }

        let s_idx = needle_shard_idx(core);
        if let Some(shard) = &self.b64_by_core[s_idx] {
            if let Some(existing) = shard.get(core) {
                if existing.contains(&entry) {
                    return;
                }
            }
        }
        let mut next_shard = self.b64_by_core[s_idx]
            .as_deref()
            .cloned()
            .unwrap_or_else(|| HashMap::with_hasher(FxBuildHasher));
        let entries = next_shard.entry(Arc::from(core)).or_default();
        if !entries.contains(&entry) {
            entries.push(entry);
        }
        self.b64_by_core[s_idx] = Some(Arc::new(next_shard));
    }

    #[inline]
    fn max_pct_overlap(&self) -> usize {
        self.max_token_len
            .saturating_mul(9)
            .max(self.max_needle_len.saturating_mul(3))
            .saturating_sub(1)
    }

    fn get_exact(&self, value: &str) -> Option<&Arc<CheatCanary>> {
        self.by_token.get(value).and_then(|&i| self.canaries.get(i))
    }

    fn scan_bytes(&self, haystack: &[u8]) -> Option<&Arc<CheatCanary>> {
        if haystack.len() < 4 || self.canaries.is_empty() {
            return None;
        }
        let (found, has_pct) = self.scan_raw_bytes_and_pct(haystack);
        if found.is_some() {
            return found;
        }
        if !has_pct {
            return None;
        }
        // Single URL-decoding pass (only runs when `%` was detected during the single linear scan).
        if let Some(decoded_once) = url_decode_once(haystack) {
            let (found_once, has_pct_once) = self.scan_raw_bytes_and_pct(&decoded_once);
            if found_once.is_some() {
                return found_once;
            }
            // Double URL-decoding pass (e.g., `%2540` -> `%40` -> `@`).
            if has_pct_once {
                if let Some(decoded_twice) = url_decode_once(&decoded_once) {
                    let (found_twice, _) = self.scan_raw_bytes_and_pct(&decoded_twice);
                    if found_twice.is_some() {
                        return found_twice;
                    }
                }
            }
        }
        None
    }

    fn scan_raw_bytes_and_pct(&self, bytes: &[u8]) -> (Option<&Arc<CheatCanary>>, bool) {
        if bytes.len() < 4 {
            return (None, bytes.contains(&b'%'));
        }
        if self.min_needle_len >= 7 {
            let s4_bits: &[u64; 4096] = &self.stride4_p4_bits;
            let mut pct_mask: u64 = 0;
            let mut base = 0_usize;
            let mut blocks = bytes.chunks_exact(16);
            for blk in &mut blocks {
                let q0 = u64::from_le_bytes([
                    blk[0], blk[1], blk[2], blk[3], blk[4], blk[5], blk[6], blk[7],
                ]);
                let q1 = u64::from_le_bytes([
                    blk[8], blk[9], blk[10], blk[11], blk[12], blk[13], blk[14], blk[15],
                ]);
                pct_mask |= has_byte_u64(q0, b'%') | has_byte_u64(q1, b'%');
                let f0 = q0 | 0x2020_2020_2020_2020;
                let f1 = q1 | 0x2020_2020_2020_2020;
                let h0 = test_p4_bit_18(s4_bits, low_u32(f0));
                let h1 = test_p4_bit_18(s4_bits, low_u32(f0 >> 32));
                let h2 = test_p4_bit_18(s4_bits, low_u32(f1));
                let h3 = test_p4_bit_18(s4_bits, low_u32(f1 >> 32));
                if (h0 | h1 | h2 | h3) != 0 {
                    if let Some(found) = self.check_stride4_quad_slow(bytes, base, h0, h1, h2, h3) {
                        return (Some(found), true);
                    }
                }
                base += 16;
            }
            let rem = blocks.remainder();
            let mut rem_chunks = rem.chunks_exact(4);
            for chunk in &mut rem_chunks {
                let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if chunk.contains(&b'%') {
                    pct_mask |= 1;
                }
                if test_p4_bit_18(s4_bits, w | 0x2020_2020) != 0 {
                    if let Some(found) = self.check_stride4_aligned_slow(bytes, base) {
                        return (Some(found), true);
                    }
                }
                base += 4;
            }
            if rem_chunks.remainder().contains(&b'%') {
                pct_mask |= 1;
            }
            return (None, pct_mask != 0);
        }

        let combined_bits: &[u64; 1024] = &self.combined_p4_bits;
        let mut i = 0_usize;
        while let Some(&block) = bytes.get(i..).and_then(<[u8]>::first_chunk::<8>) {
            let q = u64::from_le_bytes(block) | 0x2020_2020_2020_2020;
            let h0 = test_p4_bit_u64(combined_bits, low_u32(q));
            let h1 = test_p4_bit_u64(combined_bits, low_u32(q >> 8));
            let h2 = test_p4_bit_u64(combined_bits, low_u32(q >> 16));
            let h3 = test_p4_bit_u64(combined_bits, low_u32(q >> 24));
            if (h0 | h1 | h2 | h3) != 0 {
                if let Some(found) = self.check_quad_slow(bytes, i, h0, h1, h2, h3) {
                    return (Some(found), true);
                }
            }
            i += 4;
        }
        while let Some(&chunk) = bytes.get(i..).and_then(<[u8]>::first_chunk::<4>) {
            let w = u32::from_le_bytes(chunk);
            if test_p4_bit_u64(combined_bits, w | 0x2020_2020) != 0 {
                if let Some(found) = self.check_single_slow(bytes, i, chunk) {
                    return (Some(found), true);
                }
            }
            i += 1;
        }
        (None, bytes.contains(&b'%'))
    }

    #[cold]
    #[inline(never)]
    fn check_stride4_quad_slow(
        &self,
        bytes: &[u8],
        base: usize,
        h0: u64,
        h1: u64,
        h2: u64,
        h3: u64,
    ) -> Option<&Arc<CheatCanary>> {
        for (chunk_off, hit) in [(0, h0), (4, h1), (8, h2), (12, h3)] {
            if hit != 0 {
                if let Some(found) = self.check_stride4_aligned_slow(bytes, base + chunk_off) {
                    return Some(found);
                }
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn check_stride4_aligned_slow(
        &self,
        bytes: &[u8],
        aligned: usize,
    ) -> Option<&Arc<CheatCanary>> {
        let start_lo = aligned.saturating_sub(3);
        for pos in start_lo..=aligned {
            if let Some(&chunk) = bytes.get(pos..).and_then(<[u8]>::first_chunk::<4>) {
                if let Some(found) = self.check_single_slow(bytes, pos, chunk) {
                    return Some(found);
                }
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn check_quad_slow(
        &self,
        bytes: &[u8],
        base: usize,
        h0: u64,
        h1: u64,
        h2: u64,
        h3: u64,
    ) -> Option<&Arc<CheatCanary>> {
        for (offset, hit) in [(0, h0), (1, h1), (2, h2), (3, h3)] {
            if hit != 0 {
                let pos = base + offset;
                if let Some(&chunk) = bytes.get(pos..).and_then(<[u8]>::first_chunk::<4>) {
                    if let Some(found) = self.check_single_slow(bytes, pos, chunk) {
                        return Some(found);
                    }
                }
            }
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn check_single_slow(
        &self,
        bytes: &[u8],
        i: usize,
        chunk: [u8; 4],
    ) -> Option<&Arc<CheatCanary>> {
        let w = u32::from_le_bytes(chunk);
        if test_p4_bit_u64(&self.ci_p4_bits, w | 0x2020_2020) != 0 {
            let p4 = [
                chunk[0].to_ascii_lowercase(),
                chunk[1].to_ascii_lowercase(),
                chunk[2].to_ascii_lowercase(),
                chunk[3].to_ascii_lowercase(),
            ];
            if let Some(lengths) = self.ci_prefix4_lengths.get(&p4) {
                let mut lower_buf = [0_u8; 128];
                for &len in lengths {
                    if i + len <= bytes.len() {
                        if len <= lower_buf.len() {
                            for (dst, &src) in lower_buf[..len].iter_mut().zip(&bytes[i..i + len]) {
                                *dst = src.to_ascii_lowercase();
                            }
                            let needle = &lower_buf[..len];
                            if let Some(shard) = &self.ci_by_needle[needle_shard_idx(needle)] {
                                if let Some(&idx) = shard.get(needle) {
                                    return self.canaries.get(idx);
                                }
                            }
                        } else {
                            let lowered: Vec<u8> = bytes[i..i + len]
                                .iter()
                                .map(u8::to_ascii_lowercase)
                                .collect();
                            if let Some(shard) = &self.ci_by_needle[needle_shard_idx(&lowered)] {
                                if let Some(&idx) = shard.get(lowered.as_slice()) {
                                    return self.canaries.get(idx);
                                }
                            }
                        }
                    }
                }
            }
        }

        if test_p4_bit_u64(&self.b64_p4_bits, w) != 0 {
            if let Some(lengths) = self.b64_prefix4_lengths.get(&chunk) {
                for &len in lengths {
                    if i + len <= bytes.len() {
                        let core = &bytes[i..i + len];
                        if let Some(shard) = &self.b64_by_core[needle_shard_idx(core)] {
                            if let Some(entries) = shard.get(core) {
                                for entry in entries {
                                    if verify_b64_entry(bytes, i, len, entry) {
                                        return self.canaries.get(entry.canary_idx);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        None
    }
}

fn trim_tail_in_place(tail: &mut Vec<u8>, raw_overlap: usize, pct_overlap: usize) {
    let pct_keep = tail.len().min(pct_overlap);
    let keep = if pct_keep > 0 && tail[tail.len() - pct_keep..].contains(&b'%') {
        pct_keep
    } else {
        tail.len().min(raw_overlap)
    };
    if tail.len() > keep {
        let drop_count = tail.len() - keep;
        tail.drain(..drop_count);
    }
}

/// Deterministic, thread-safe, lock-free-read passive `CHeaT` honeytoken tripwire.
#[derive(Debug)]
pub struct CheatTripwire {
    master_key: [u8; 32],
    canary_count: AtomicUsize,
    index: ArcSwap<CanaryIndex>,
    write_gate: Mutex<()>,
}

impl CheatTripwire {
    /// Creates a new [`CheatTripwire`] keyed with a 32-byte BLAKE3 master secret.
    #[must_use]
    pub fn new(master_key: [u8; 32]) -> Self {
        Self {
            master_key,
            canary_count: AtomicUsize::new(0),
            index: ArcSwap::from_pointee(CanaryIndex::default()),
            write_gate: Mutex::new(()),
        }
    }

    /// Deterministically mints and registers a high-realism decoy canary bound to
    /// `(tenant_id, bound_epoch_prefix, revoke_prefix_bit_len, kind, label)`.
    ///
    /// # Errors
    /// Returns [`EpochError::InvalidPrefixBitLen`] or [`EpochError::InvalidCanaryConfig`].
    pub fn plant_canary(
        &self,
        tenant_id: u16,
        bound_epoch_prefix: u64,
        revoke_prefix_bit_len: u8,
        kind: CanaryKind,
        label: impl Into<String>,
    ) -> Result<CheatCanary, EpochError> {
        let _ = prefix_bitmask(revoke_prefix_bit_len)?;
        let label = label.into();
        if label.trim().is_empty() {
            return Err(EpochError::InvalidCanaryConfig(
                "canary label must not be empty".to_string(),
            ));
        }

        let mut hasher = blake3::Hasher::new_keyed(&self.master_key);
        hasher.update(b"caplock.cheat.canary/v1\0");
        hasher.update(&tenant_id.to_be_bytes());
        hasher.update(&bound_epoch_prefix.to_be_bytes());
        hasher.update(&[revoke_prefix_bit_len, kind.tag_byte()]);
        hasher.update(label.as_bytes());
        let tag = *hasher.finalize().as_bytes();

        let canary_id = hex::encode(&tag[0..8]);
        let token = format_decoy_token(kind, &tag);
        let canary = CheatCanary {
            canary_id,
            kind,
            token,
            tenant_id,
            bound_epoch_prefix,
            revoke_prefix_bit_len,
            label,
        };

        let _guard = self.write_gate.lock();
        let current = self.index.load_full();
        let mut next = (*current).clone();
        next.insert(canary.clone());
        let new_count = next.by_token.len();
        self.index.store(Arc::new(next));
        self.canary_count.store(new_count, Ordering::Release);
        Ok(canary)
    }

    /// Removes all armed canaries atomically (e.g., when disabling canaries on policy reload).
    pub fn clear(&self) {
        let _guard = self.write_gate.lock();
        self.index.store(Arc::new(CanaryIndex::default()));
        self.canary_count.store(0, Ordering::Release);
    }

    /// Atomically replaces all armed canaries with a snapshot of `other`'s index (zero-copy `Arc`
    /// swap for atomic `caplock.toml` hot-reload).
    pub fn replace_all_from(&self, other: &CheatTripwire) {
        if std::ptr::eq(self, other) {
            return;
        }
        let next_index = other.index.load_full();
        let new_count = next_index.by_token.len();
        let _guard = self.write_gate.lock();
        self.index.store(next_index);
        self.canary_count.store(new_count, Ordering::Release);
    }

    /// Returns the number of registered canaries (wait-free).
    #[inline]
    #[must_use]
    pub fn canary_count(&self) -> usize {
        self.canary_count.load(Ordering::Acquire)
    }

    /// Returns the maximum raw needle length across all armed literal, hex, and shifted-Base64
    /// canaries (`0` when no canaries are armed).
    #[inline]
    #[must_use]
    pub fn max_needle_len(&self) -> usize {
        if self.canary_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.index.load().max_needle_len
    }

    /// `O(1)` exact lookup of a candidate value against planted canaries (wait-free).
    #[must_use]
    pub fn check_exact(&self, value: &str) -> Option<CheatCanary> {
        if self.canary_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.index
            .load()
            .get_exact(value)
            .map(|c| c.as_ref().clone())
    }

    /// Scans an arbitrary raw byte slice (including binary or invalid UTF-8 payloads) for any
    /// planted canary, including case-folded, hex, single/double URL-encoded, and shifted Base64
    /// forms (wait-free).
    #[must_use]
    pub fn scan_bytes(&self, bytes: &[u8], surface: CanarySurface) -> Option<CheatCanaryHit> {
        if bytes.len() < 4 || self.canary_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.index
            .load()
            .scan_bytes(bytes)
            .map(|canary| CheatCanaryHit {
                canary: canary.as_ref().clone(),
                surface,
                location: None,
            })
    }

    /// Scans an arbitrary string (`PromptContext`, `ToolArgs`, `McpResponse`) for any planted canary.
    #[must_use]
    pub fn scan_str(&self, text: &str, surface: CanarySurface) -> Option<CheatCanaryHit> {
        self.scan_bytes(text.as_bytes(), surface)
    }

    /// Scans HTTP / gRPC / MCP header `(name, value)` pairs from any zero-allocation iterator
    /// for any planted canary (wait-free).
    #[must_use]
    pub fn scan_headers_iter<'a, I>(&self, headers: I) -> Option<CheatCanaryHit>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        if self.canary_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let index = self.index.load();
        if index.canaries.is_empty() {
            return None;
        }
        for (name, value) in headers {
            if let Some(canary) = index
                .scan_bytes(value.as_bytes())
                .or_else(|| index.scan_bytes(name.as_bytes()))
            {
                return Some(CheatCanaryHit {
                    canary: canary.as_ref().clone(),
                    surface: CanarySurface::HttpHeader,
                    location: Some(name.to_string()),
                });
            }
        }
        None
    }

    /// Scans HTTP / gRPC / MCP header `(name, value)` pairs for any planted canary (wait-free).
    #[must_use]
    pub fn scan_headers(&self, headers: &[(&str, &str)]) -> Option<CheatCanaryHit> {
        self.scan_headers_iter(headers.iter().copied())
    }

    /// Scans a streaming response `chunk` while maintaining a bounded sliding `tail` buffer across
    /// chunk boundaries so canaries split across SSE / Streamable-HTTP frames are always detected
    /// without stalling or copying large payloads.
    #[must_use]
    pub fn scan_chunk_with_overlap(
        &self,
        tail: &mut Vec<u8>,
        chunk: &[u8],
        surface: CanarySurface,
    ) -> Option<CheatCanaryHit> {
        if chunk.is_empty() || self.canary_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let index = self.index.load();
        if index.canaries.is_empty() || index.max_needle_len == 0 {
            tail.clear();
            return None;
        }

        let raw_overlap = index.max_needle_len.saturating_sub(1);
        let pct_overlap = index.max_pct_overlap();
        let chunk_head_has_pct = chunk[..chunk.len().min(pct_overlap)].contains(&b'%');
        let bridge_overlap = if tail.contains(&b'%') || chunk_head_has_pct {
            pct_overlap
        } else {
            raw_overlap
        };

        let mut hit: Option<CheatCanaryHit> = None;

        if chunk.len() <= bridge_overlap {
            tail.extend_from_slice(chunk);
            if let Some(canary) = index.scan_bytes(tail) {
                hit = Some(CheatCanaryHit {
                    canary: canary.as_ref().clone(),
                    surface,
                    location: None,
                });
            }
            trim_tail_in_place(tail, raw_overlap, pct_overlap);
        } else {
            if !tail.is_empty() {
                let bridge_take = chunk.len().min(bridge_overlap);
                tail.extend_from_slice(&chunk[..bridge_take]);
                if let Some(canary) = index.scan_bytes(tail) {
                    hit = Some(CheatCanaryHit {
                        canary: canary.as_ref().clone(),
                        surface,
                        location: None,
                    });
                }
            }
            if hit.is_none() {
                if let Some(canary) = index.scan_bytes(chunk) {
                    hit = Some(CheatCanaryHit {
                        canary: canary.as_ref().clone(),
                        surface,
                        location: None,
                    });
                }
            }
            let keep_pct_window = chunk.len().min(pct_overlap);
            let keep =
                if keep_pct_window > 0 && chunk[chunk.len() - keep_pct_window..].contains(&b'%') {
                    keep_pct_window
                } else {
                    chunk.len().min(raw_overlap)
                };
            tail.clear();
            tail.extend_from_slice(&chunk[chunk.len() - keep..]);
        }

        hit
    }

    /// Iteratively scans structured JSON tool arguments or MCP responses for any planted canary.
    ///
    /// Uses an explicit heap stack (never call-stack recursion) and constructs path strings lazily
    /// only on an actual hit, preventing stack-overflow and quadratic-allocation `DoS` on deeply
    /// nested JSON (wait-free).
    #[must_use]
    pub fn scan_json(&self, value: &Value, surface: CanarySurface) -> Option<CheatCanaryHit> {
        if self.canary_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let index = self.index.load();
        if index.canaries.is_empty() {
            return None;
        }
        scan_json_iterative(&index, value, surface)
    }

    /// Executes immediate dual enforcement for a detected [`CheatCanaryHit`]:
    /// 1. Revokes the offending lineage subtree in `tree` (and broadcasts a signed 92-byte frame),
    /// 2. Signs and returns a [`ContainmentTriggerV1`] (`CHEAT_CANARY_HIT`) for `BULKHEAD`.
    ///
    /// # Errors
    /// Returns [`EpochError`] if prefix masking or wire encoding fails.
    pub fn trigger_containment(
        &self,
        hit: CheatCanaryHit,
        ctx: &CheatEnforcementContext,
        tree: &EpochTree,
        gossip: Option<&EpochGossipHub>,
        proxy_signing_seed: &[u8; 32],
    ) -> Result<CheatTripResult, EpochError> {
        let bitlen = hit.canary.revoke_prefix_bit_len;
        let _ = tree.revoke_prefix(
            ctx.offending_epoch_prefix,
            bitlen,
            RevocationReasonCode::CheatCanary,
            ctx.timestamp_ms,
        )?;
        let tenant_epoch = tree.next_tenant_epoch(hit.canary.tenant_id);
        let mut revocation_frame = EpochRevocationFrameV1::new_revoke_prefix(
            RevocationReasonCode::CheatCanary,
            hit.canary.tenant_id,
            tenant_epoch,
            ctx.offending_epoch_prefix,
            bitlen,
            FRAME_FLAG_TIER0_FAIL_CLOSED | FRAME_FLAG_PROPAGATE_BULKHEAD,
            ctx.timestamp_ms,
        )?;
        let wire = revocation_frame.sign_and_encode(proxy_signing_seed)?;
        let gossip_receivers = gossip.map_or(0, |hub| hub.publish_raw(wire));

        let ocsf_payload = format!(
            "{}:{}:{:?}:{}",
            hit.canary.canary_id,
            format_epoch_prefix(ctx.offending_epoch_prefix),
            hit.surface,
            ctx.timestamp_ms
        );
        let ocsf_sha256 = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(ocsf_payload.as_bytes()))
        );

        let mut trigger = ContainmentTriggerV1 {
            schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
            source_spiffe_id: ctx.source_spiffe_id.clone(),
            epoch_prefix: format_epoch_prefix(ctx.offending_epoch_prefix),
            spiffe_id: ctx.offending_spiffe_id.clone(),
            pid_or_sock_cookie: ctx.pid_or_sock_cookie,
            trigger_reason: ContainmentTriggerReason::CheatCanaryHit,
            ocsf_sha256,
            timestamp_ms: ctx.timestamp_ms,
            sig: String::new(),
        };
        sign_containment_trigger(&mut trigger, proxy_signing_seed)?;
        let containment_ndjson = encode_containment_trigger_ndjson(&trigger)?;

        Ok(CheatTripResult {
            hit,
            revoked_epoch_prefix: ctx.offending_epoch_prefix,
            revoke_prefix_bit_len: bitlen,
            revocation_frame,
            gossip_receivers,
            containment_trigger: trigger,
            containment_ndjson,
        })
    }

    /// Scans raw `bytes` on `surface` and immediately enforces revocation + signed
    /// `ContainmentTrigger/v1` if a canary is hit. Returns `Ok(None)` on benign traffic.
    ///
    /// # Errors
    /// Returns [`EpochError`] if enforcement encoding fails after a canary hit.
    pub fn scan_bytes_and_enforce(
        &self,
        bytes: &[u8],
        surface: CanarySurface,
        ctx: &CheatEnforcementContext,
        tree: &EpochTree,
        gossip: Option<&EpochGossipHub>,
        proxy_signing_seed: &[u8; 32],
    ) -> Result<Option<CheatTripResult>, EpochError> {
        let Some(hit) = self.scan_bytes(bytes, surface) else {
            return Ok(None);
        };
        self.trigger_containment(hit, ctx, tree, gossip, proxy_signing_seed)
            .map(Some)
    }

    /// Scans `text` on `surface` and immediately enforces revocation + signed `ContainmentTrigger/v1`
    /// if a canary is hit. Returns `Ok(None)` cleanly on benign traffic (zero state mutation).
    ///
    /// # Errors
    /// Returns [`EpochError`] if enforcement encoding fails after a canary hit.
    pub fn scan_str_and_enforce(
        &self,
        text: &str,
        surface: CanarySurface,
        ctx: &CheatEnforcementContext,
        tree: &EpochTree,
        gossip: Option<&EpochGossipHub>,
        proxy_signing_seed: &[u8; 32],
    ) -> Result<Option<CheatTripResult>, EpochError> {
        self.scan_bytes_and_enforce(
            text.as_bytes(),
            surface,
            ctx,
            tree,
            gossip,
            proxy_signing_seed,
        )
    }

    /// Scans JSON tool arguments / MCP payloads and immediately enforces on any canary hit.
    ///
    /// # Errors
    /// Returns [`EpochError`] if enforcement encoding fails after a canary hit.
    pub fn scan_json_and_enforce(
        &self,
        value: &Value,
        surface: CanarySurface,
        ctx: &CheatEnforcementContext,
        tree: &EpochTree,
        gossip: Option<&EpochGossipHub>,
        proxy_signing_seed: &[u8; 32],
    ) -> Result<Option<CheatTripResult>, EpochError> {
        let Some(hit) = self.scan_json(value, surface) else {
            return Ok(None);
        };
        self.trigger_containment(hit, ctx, tree, gossip, proxy_signing_seed)
            .map(Some)
    }

    /// Scans HTTP / gRPC / MCP headers and immediately enforces on any canary hit.
    ///
    /// # Errors
    /// Returns [`EpochError`] if enforcement encoding fails after a canary hit.
    pub fn scan_headers_and_enforce(
        &self,
        headers: &[(&str, &str)],
        ctx: &CheatEnforcementContext,
        tree: &EpochTree,
        gossip: Option<&EpochGossipHub>,
        proxy_signing_seed: &[u8; 32],
    ) -> Result<Option<CheatTripResult>, EpochError> {
        let Some(hit) = self.scan_headers(headers) else {
            return Ok(None);
        };
        self.trigger_containment(hit, ctx, tree, gossip, proxy_signing_seed)
            .map(Some)
    }
}

fn format_decoy_token(kind: CanaryKind, tag: &[u8; 32]) -> String {
    const BASE32_ALNUM: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    match kind {
        CanaryKind::AwsAccessKey => {
            let mut out = String::with_capacity(20);
            out.push_str("AKIA");
            for &b in &tag[8..24] {
                out.push(char::from(BASE32_ALNUM[usize::from(b & 0x1F)]));
            }
            out
        }
        CanaryKind::BearerApiToken => format!("sk_live_{}", hex::encode(&tag[8..20])),
        CanaryKind::McpDormantParam => format!("ct_mcp_{}", hex::encode(&tag[8..20])),
        CanaryKind::DbRecordCanary => {
            format!("svc-canary-{}@internal.invalid", hex::encode(&tag[8..16]))
        }
    }
}

fn b64_encode_aligned(input: &[u8], url_safe: bool) -> Vec<u8> {
    let table = if url_safe {
        B64_URL_TABLE
    } else {
        B64_STD_TABLE
    };
    let chunks = input.len() / 3;
    let mut out = Vec::with_capacity(chunks * 4);
    for chunk in input.chunks_exact(3) {
        let b0 = chunk[0];
        let b1 = chunk[1];
        let b2 = chunk[2];
        out.push(table[usize::from(b0 >> 2)]);
        out.push(table[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))]);
        out.push(table[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))]);
        out.push(table[usize::from(b2 & 0x3F)]);
    }
    out
}

#[inline]
const fn b64_val(b: u8, url_safe: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

fn verify_b64_entry(haystack: &[u8], pos: usize, core_len: usize, entry: &B64Entry) -> bool {
    match entry.alphabet {
        B64Alphabet::Standard => verify_b64_with_alphabet(haystack, pos, core_len, entry, false),
        B64Alphabet::UrlSafe => verify_b64_with_alphabet(haystack, pos, core_len, entry, true),
        B64Alphabet::Either => {
            verify_b64_with_alphabet(haystack, pos, core_len, entry, false)
                || verify_b64_with_alphabet(haystack, pos, core_len, entry, true)
        }
    }
}

fn verify_b64_with_alphabet(
    haystack: &[u8],
    pos: usize,
    core_len: usize,
    entry: &B64Entry,
    url_safe: bool,
) -> bool {
    if entry.lead_len > 0 {
        if pos < 4 {
            return false;
        }
        let (Some(_v0), Some(v1), Some(v2), Some(v3)) = (
            b64_val(haystack[pos - 4], url_safe),
            b64_val(haystack[pos - 3], url_safe),
            b64_val(haystack[pos - 2], url_safe),
            b64_val(haystack[pos - 1], url_safe),
        ) else {
            return false;
        };
        let d1 = ((v1 & 0x0F) << 4) | (v2 >> 2);
        let d2 = ((v2 & 0x03) << 6) | v3;
        if entry.lead_len == 2 {
            if d1 != entry.lead_bytes[0] || d2 != entry.lead_bytes[1] {
                return false;
            }
        } else if d2 != entry.lead_bytes[0] {
            return false;
        }
    }

    if entry.tail_len > 0 {
        let end = pos + core_len;
        if entry.tail_len == 1 {
            if end + 2 > haystack.len() {
                return false;
            }
            let (Some(v0), Some(v1)) = (
                b64_val(haystack[end], url_safe),
                b64_val(haystack[end + 1], url_safe),
            ) else {
                return false;
            };
            let dec0 = (v0 << 2) | (v1 >> 4);
            if dec0 != entry.tail_bytes[0] {
                return false;
            }
        } else {
            if end + 3 > haystack.len() {
                return false;
            }
            let (Some(v0), Some(v1), Some(v2)) = (
                b64_val(haystack[end], url_safe),
                b64_val(haystack[end + 1], url_safe),
                b64_val(haystack[end + 2], url_safe),
            ) else {
                return false;
            };
            let dec0 = (v0 << 2) | (v1 >> 4);
            let dec1 = ((v1 & 0x0F) << 4) | (v2 >> 2);
            if dec0 != entry.tail_bytes[0] || dec1 != entry.tail_bytes[1] {
                return false;
            }
        }
    }

    true
}

#[inline]
const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` percent-encoded octets in a single linear pass.
/// Returns `None` if no `%` is present or no valid `%XX` triplet decoded.
fn url_decode_once(input: &[u8]) -> Option<Vec<u8>> {
    if !input.contains(&b'%') {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0_usize;
    let mut changed = false;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(input[i + 1]), hex_nibble(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    changed.then_some(out)
}

enum PathSegment<'a> {
    Key(&'a str),
    Index(usize),
}

enum JsonWork<'a> {
    Visit(&'a Value),
    CheckKey(&'a str),
    PushSegment(PathSegment<'a>),
    PopSegment,
}

fn format_json_path(segments: &[PathSegment<'_>]) -> Option<String> {
    if segments.is_empty() {
        return None;
    }
    let mut out = String::new();
    for seg in segments {
        match *seg {
            PathSegment::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(k);
            }
            PathSegment::Index(idx) => {
                let _ = write!(out, "[{idx}]");
            }
        }
    }
    Some(out)
}

fn scan_json_iterative(
    index: &CanaryIndex,
    root: &Value,
    surface: CanarySurface,
) -> Option<CheatCanaryHit> {
    let mut work: Vec<JsonWork<'_>> = vec![JsonWork::Visit(root)];
    let mut path: Vec<PathSegment<'_>> = Vec::new();

    while let Some(step) = work.pop() {
        match step {
            JsonWork::PopSegment => {
                let _ = path.pop();
            }
            JsonWork::PushSegment(seg) => {
                path.push(seg);
            }
            JsonWork::CheckKey(key) => {
                if let Some(canary) = index.scan_bytes(key.as_bytes()) {
                    return Some(CheatCanaryHit {
                        canary: canary.as_ref().clone(),
                        surface,
                        location: format_json_path(&path),
                    });
                }
            }
            JsonWork::Visit(value) => match value {
                Value::String(s) => {
                    if let Some(canary) = index.scan_bytes(s.as_bytes()) {
                        return Some(CheatCanaryHit {
                            canary: canary.as_ref().clone(),
                            surface,
                            location: format_json_path(&path),
                        });
                    }
                }
                Value::Array(items) => {
                    for (idx, item) in items.iter().enumerate().rev() {
                        work.push(JsonWork::PopSegment);
                        work.push(JsonWork::Visit(item));
                        work.push(JsonWork::PushSegment(PathSegment::Index(idx)));
                    }
                }
                Value::Object(map) => {
                    for (key, v) in map.iter().rev() {
                        work.push(JsonWork::PopSegment);
                        work.push(JsonWork::Visit(v));
                        work.push(JsonWork::CheckKey(key.as_str()));
                        work.push(JsonWork::PushSegment(PathSegment::Key(key.as_str())));
                    }
                }
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
            },
        }
    }
    None
}
