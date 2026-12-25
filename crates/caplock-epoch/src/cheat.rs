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

use parking_lot::RwLock;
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

#[derive(Debug)]
struct CanaryIndex {
    /// Registered canaries indexed by dense slot ID.
    canaries: Vec<CheatCanary>,
    /// Exact `O(1)` lookup from full canonical canary token string -> slot ID.
    by_token: HashMap<String, usize>,
    /// Case-insensitive first-byte filter (marks both ASCII lower and upper byte values).
    ci_first_bytes: [bool; 256],
    /// Lowercased 4-byte ASCII prefix -> distinct candidate lengths (literal + hex needles).
    ci_prefix4_lengths: HashMap<[u8; 4], Vec<usize>>,
    /// Lowercased full literal or hex needle bytes -> canary slot ID.
    ci_by_needle: HashMap<Vec<u8>, usize>,
    /// Case-sensitive first-byte filter for Base64 aligned core needles.
    b64_first_bytes: [bool; 256],
    /// Exact 4-byte Base64 prefix -> distinct aligned core lengths.
    b64_prefix4_lengths: HashMap<[u8; 4], Vec<usize>>,
    /// Exact Base64 aligned core bytes -> candidate verification entries (lead/tail exact checks).
    b64_by_core: HashMap<Vec<u8>, Vec<B64Entry>>,
}

impl Default for CanaryIndex {
    fn default() -> Self {
        Self {
            canaries: Vec::new(),
            by_token: HashMap::new(),
            ci_first_bytes: [false; 256],
            ci_prefix4_lengths: HashMap::new(),
            ci_by_needle: HashMap::new(),
            b64_first_bytes: [false; 256],
            b64_prefix4_lengths: HashMap::new(),
            b64_by_core: HashMap::new(),
        }
    }
}

impl CanaryIndex {
    fn insert(&mut self, canary: CheatCanary) {
        if let Some(&existing_idx) = self.by_token.get(&canary.token) {
            self.canaries[existing_idx] = canary;
            return;
        }
        let idx = self.canaries.len();
        let token_bytes = canary.token.as_bytes().to_vec();
        self.by_token.insert(canary.token.clone(), idx);
        self.canaries.push(canary);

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
        let first_lo = lower_needle[0].to_ascii_lowercase();
        let first_hi = first_lo.to_ascii_uppercase();
        self.ci_first_bytes[usize::from(first_lo)] = true;
        self.ci_first_bytes[usize::from(first_hi)] = true;

        let prefix = [
            lower_needle[0],
            lower_needle[1],
            lower_needle[2],
            lower_needle[3],
        ];
        let lengths = self.ci_prefix4_lengths.entry(prefix).or_default();
        if !lengths.contains(&lower_needle.len()) {
            lengths.push(lower_needle.len());
        }
        self.ci_by_needle
            .entry(lower_needle.to_vec())
            .or_insert(canary_idx);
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
                    core_std,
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
                    core_std,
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
                    core_url,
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

    fn insert_b64_core(&mut self, core: Vec<u8>, entry: B64Entry) {
        if core.len() < 4 {
            return;
        }
        self.b64_first_bytes[usize::from(core[0])] = true;
        let prefix = [core[0], core[1], core[2], core[3]];
        let lengths = self.b64_prefix4_lengths.entry(prefix).or_default();
        if !lengths.contains(&core.len()) {
            lengths.push(core.len());
        }
        let entries = self.b64_by_core.entry(core).or_default();
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }

    fn get_exact(&self, value: &str) -> Option<&CheatCanary> {
        self.by_token.get(value).and_then(|&i| self.canaries.get(i))
    }

    fn scan_bytes(&self, haystack: &[u8]) -> Option<&CheatCanary> {
        if haystack.len() < 4 || self.canaries.is_empty() {
            return None;
        }
        if let Some(found) = self.scan_raw_bytes(haystack) {
            return Some(found);
        }
        // Single URL-decoding pass (only allocates if `%` actually decodes >= 1 `%XX` octet).
        if let Some(decoded_once) = url_decode_once(haystack) {
            if let Some(found) = self.scan_raw_bytes(&decoded_once) {
                return Some(found);
            }
            // Double URL-decoding pass (e.g., `%2540` -> `%40` -> `@`).
            if let Some(decoded_twice) = url_decode_once(&decoded_once) {
                if let Some(found) = self.scan_raw_bytes(&decoded_twice) {
                    return Some(found);
                }
            }
        }
        None
    }

    fn scan_raw_bytes(&self, bytes: &[u8]) -> Option<&CheatCanary> {
        if bytes.len() < 4 {
            return None;
        }
        let mut lower_buf = [0_u8; 128];
        let last_start = bytes.len() - 4;
        for i in 0..=last_start {
            let b0 = bytes[i];
            if self.ci_first_bytes[usize::from(b0)] {
                let p4 = [
                    b0.to_ascii_lowercase(),
                    bytes[i + 1].to_ascii_lowercase(),
                    bytes[i + 2].to_ascii_lowercase(),
                    bytes[i + 3].to_ascii_lowercase(),
                ];
                if let Some(lengths) = self.ci_prefix4_lengths.get(&p4) {
                    for &len in lengths {
                        if i + len <= bytes.len() {
                            if len <= lower_buf.len() {
                                for (dst, &src) in
                                    lower_buf[..len].iter_mut().zip(&bytes[i..i + len])
                                {
                                    *dst = src.to_ascii_lowercase();
                                }
                                if let Some(&idx) = self.ci_by_needle.get(&lower_buf[..len]) {
                                    return self.canaries.get(idx);
                                }
                            } else {
                                let lowered: Vec<u8> = bytes[i..i + len]
                                    .iter()
                                    .map(u8::to_ascii_lowercase)
                                    .collect();
                                if let Some(&idx) = self.ci_by_needle.get(&lowered) {
                                    return self.canaries.get(idx);
                                }
                            }
                        }
                    }
                }
            }

            if self.b64_first_bytes[usize::from(b0)] {
                let p4 = [b0, bytes[i + 1], bytes[i + 2], bytes[i + 3]];
                if let Some(lengths) = self.b64_prefix4_lengths.get(&p4) {
                    for &len in lengths {
                        if i + len <= bytes.len() {
                            if let Some(entries) = self.b64_by_core.get(&bytes[i..i + len]) {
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

/// Deterministic, thread-safe, zero-fake-state passive `CHeaT` honeytoken tripwire.
#[derive(Debug)]
pub struct CheatTripwire {
    master_key: [u8; 32],
    index: RwLock<CanaryIndex>,
}

impl CheatTripwire {
    /// Creates a new [`CheatTripwire`] keyed with a 32-byte BLAKE3 master secret.
    #[must_use]
    pub fn new(master_key: [u8; 32]) -> Self {
        Self {
            master_key,
            index: RwLock::new(CanaryIndex::default()),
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
        self.index.write().insert(canary.clone());
        Ok(canary)
    }

    /// Returns the number of registered canaries.
    #[must_use]
    pub fn canary_count(&self) -> usize {
        self.index.read().by_token.len()
    }

    /// `O(1)` exact lookup of a candidate value against planted canaries.
    #[must_use]
    pub fn check_exact(&self, value: &str) -> Option<CheatCanary> {
        self.index.read().get_exact(value).cloned()
    }

    /// Scans an arbitrary raw byte slice (including binary or invalid UTF-8 payloads) for any
    /// planted canary, including case-folded, hex, single/double URL-encoded, and shifted Base64 forms.
    #[must_use]
    pub fn scan_bytes(&self, bytes: &[u8], surface: CanarySurface) -> Option<CheatCanaryHit> {
        self.index
            .read()
            .scan_bytes(bytes)
            .cloned()
            .map(|canary| CheatCanaryHit {
                canary,
                surface,
                location: None,
            })
    }

    /// Scans an arbitrary string (`PromptContext`, `ToolArgs`, `McpResponse`) for any planted canary.
    #[must_use]
    pub fn scan_str(&self, text: &str, surface: CanarySurface) -> Option<CheatCanaryHit> {
        self.scan_bytes(text.as_bytes(), surface)
    }

    /// Scans HTTP / gRPC / MCP header `(name, value)` pairs for any planted canary.
    #[must_use]
    pub fn scan_headers(&self, headers: &[(&str, &str)]) -> Option<CheatCanaryHit> {
        let guard = self.index.read();
        for &(name, value) in headers {
            if let Some(canary) = guard
                .scan_bytes(value.as_bytes())
                .or_else(|| guard.scan_bytes(name.as_bytes()))
            {
                return Some(CheatCanaryHit {
                    canary: canary.clone(),
                    surface: CanarySurface::HttpHeader,
                    location: Some(name.to_string()),
                });
            }
        }
        None
    }

    /// Iteratively scans structured JSON tool arguments or MCP responses for any planted canary.
    ///
    /// Uses an explicit heap stack (never call-stack recursion) and constructs path strings lazily
    /// only on an actual hit, preventing stack-overflow and quadratic-allocation `DoS` on deeply nested JSON.
    #[must_use]
    pub fn scan_json(&self, value: &Value, surface: CanarySurface) -> Option<CheatCanaryHit> {
        let guard = self.index.read();
        scan_json_iterative(&guard, value, surface)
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
                        canary: canary.clone(),
                        surface,
                        location: format_json_path(&path),
                    });
                }
            }
            JsonWork::Visit(value) => match value {
                Value::String(s) => {
                    if let Some(canary) = index.scan_bytes(s.as_bytes()) {
                        return Some(CheatCanaryHit {
                            canary: canary.clone(),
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
                    let mut keys: Vec<&String> = map.keys().collect();
                    keys.sort();
                    for key in keys.into_iter().rev() {
                        work.push(JsonWork::PopSegment);
                        if let Some(v) = map.get(key) {
                            work.push(JsonWork::Visit(v));
                        }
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
