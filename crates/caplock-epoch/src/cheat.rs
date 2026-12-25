//! Passive ~200-LoC `CHeaT` Honeytoken Tripwire (zero fake state).
//!
//! Deterministically mints high-realism decoy keys, dormant MCP parameters, and decoy records
//! authenticated with keyed `BLAKE3` tags, scans tool arguments, HTTP headers, prompt contexts,
//! and MCP responses in `O(1)` per candidate match, and on ANY hit immediately:
//! 1. Revokes the offending lineage subtree inside [`EpochTree`] (and broadcasts a signed 92-byte
//!    [`EpochRevocationFrameV1`] over [`EpochGossipHub`] when attached), AND
//! 2. Mints and signs a [`ContainmentTriggerV1`] (`CHEAT_CANARY_HIT`) ready for `BULKHEAD`.

use std::collections::HashMap;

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

#[derive(Debug)]
struct CanaryIndex {
    /// Exact `O(1)` lookup table from full canary token string -> [`CheatCanary`].
    by_token: HashMap<String, CheatCanary>,
    /// First-byte bloom filter for zero-allocation linear substring scanning.
    first_bytes: [bool; 256],
    /// 4-byte ASCII prefix -> distinct candidate token lengths (`O(1)` per prefix hit).
    prefix4_lengths: HashMap<[u8; 4], Vec<usize>>,
}

impl Default for CanaryIndex {
    fn default() -> Self {
        Self {
            by_token: HashMap::new(),
            first_bytes: [false; 256],
            prefix4_lengths: HashMap::new(),
        }
    }
}

impl CanaryIndex {
    fn insert(&mut self, canary: CheatCanary) {
        let bytes = canary.token.as_bytes();
        if bytes.len() >= 4 {
            self.first_bytes[usize::from(bytes[0])] = true;
            let prefix = [bytes[0], bytes[1], bytes[2], bytes[3]];
            let lengths = self.prefix4_lengths.entry(prefix).or_default();
            if !lengths.contains(&bytes.len()) {
                lengths.push(bytes.len());
            }
        }
        self.by_token.insert(canary.token.clone(), canary);
    }

    fn scan_slice(&self, haystack: &str) -> Option<&CheatCanary> {
        if let Some(exact) = self.by_token.get(haystack) {
            return Some(exact);
        }
        let bytes = haystack.as_bytes();
        if bytes.len() < 4 || self.by_token.is_empty() {
            return None;
        }
        for i in 0..=bytes.len() - 4 {
            if !self.first_bytes[usize::from(bytes[i])] {
                continue;
            }
            let prefix = [bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]];
            if let Some(lengths) = self.prefix4_lengths.get(&prefix) {
                for &len in lengths {
                    if i + len <= bytes.len() {
                        if let Some(candidate) = haystack.get(i..i + len) {
                            if let Some(found) = self.by_token.get(candidate) {
                                return Some(found);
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
        if label.is_empty() {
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
        self.index.read().by_token.get(value).cloned()
    }

    /// Scans an arbitrary string (`PromptContext`, `ToolArgs`, `McpResponse`) for any planted canary.
    #[must_use]
    pub fn scan_str(&self, text: &str, surface: CanarySurface) -> Option<CheatCanaryHit> {
        self.index
            .read()
            .scan_slice(text)
            .cloned()
            .map(|canary| CheatCanaryHit {
                canary,
                surface,
                location: None,
            })
    }

    /// Scans HTTP / gRPC / MCP header `(name, value)` pairs for any planted canary.
    #[must_use]
    pub fn scan_headers(&self, headers: &[(&str, &str)]) -> Option<CheatCanaryHit> {
        let guard = self.index.read();
        for &(name, value) in headers {
            if let Some(canary) = guard.scan_slice(value).or_else(|| guard.scan_slice(name)) {
                return Some(CheatCanaryHit {
                    canary: canary.clone(),
                    surface: CanarySurface::HttpHeader,
                    location: Some(name.to_string()),
                });
            }
        }
        None
    }

    /// Recursively scans structured JSON tool arguments or MCP responses for any planted canary.
    #[must_use]
    pub fn scan_json(&self, value: &Value, surface: CanarySurface) -> Option<CheatCanaryHit> {
        let guard = self.index.read();
        scan_json_inner(&guard, value, "", surface)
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
        let Some(hit) = self.scan_str(text, surface) else {
            return Ok(None);
        };
        self.trigger_containment(hit, ctx, tree, gossip, proxy_signing_seed)
            .map(Some)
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

fn scan_json_inner(
    index: &CanaryIndex,
    value: &Value,
    path: &str,
    surface: CanarySurface,
) -> Option<CheatCanaryHit> {
    match value {
        Value::String(s) => index.scan_slice(s).cloned().map(|canary| CheatCanaryHit {
            canary,
            surface,
            location: (!path.is_empty()).then(|| path.to_string()),
        }),
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                if let Some(hit) = scan_json_inner(index, item, &child_path, surface) {
                    return Some(hit);
                }
            }
            None
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if let Some(canary) = index.scan_slice(key) {
                    return Some(CheatCanaryHit {
                        canary: canary.clone(),
                        surface,
                        location: Some(child_path),
                    });
                }
                if let Some(v) = map.get(key) {
                    if let Some(hit) = scan_json_inner(index, v, &child_path, surface) {
                        return Some(hit);
                    }
                }
            }
            None
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
    }
}
