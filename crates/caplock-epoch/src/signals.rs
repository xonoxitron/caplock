//! Wire codecs, strict Ed25519 signing/verification, bounded NDJSON framing, and `EpochTree`
//! integration for `KillSignal/v1` (`BULKHEAD` -> `CAPLOCK`) and `ContainmentTrigger/v1`
//! (`CAPLOCK` -> `BULKHEAD`).

use std::time::Instant;

use dashmap::DashMap;
use intentseal_verify::{
    canonicalize_jcs_value, sign_detached_ed25519_str, verify_detached_ed25519_str,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _};

use crate::epoch_tree::{
    parse_epoch_prefix_hex, prefix_bitmask, EpochGossipHub, EpochRevocationFrameV1, EpochTree,
    RevocationReasonCode, EPOCH_REVOCATION_FRAME_BYTES, FRAME_FLAG_TIER0_FAIL_CLOSED,
};
use crate::error::EpochError;

/// Canonical wire schema identifier for inbound `KillSignal/v1` messages (`BULKHEAD` -> `CAPLOCK`).
pub const KILLSIGNAL_SCHEMA_V1: &str = "killsignal/v1";

/// NUL-terminated domain separator prepended to `KillSignal/v1` JCS signing bytes (14 bytes).
pub const KILLSIGNAL_DOMAIN_SEP: &[u8] = b"killsignal/v1\0";

/// Canonical wire schema identifier for outbound `ContainmentTrigger/v1` messages (`CAPLOCK` -> `BULKHEAD`).
pub const CONTAINMENT_TRIGGER_SCHEMA_V1: &str = "containment_trigger/v1";

/// NUL-terminated domain separator prepended to `ContainmentTrigger/v1` JCS signing bytes (23 bytes).
pub const CONTAINMENT_TRIGGER_DOMAIN_SEP: &[u8] = b"containment_trigger/v1\0";

/// Hard maximum NDJSON frame size in bytes (64 KiB) per `docs/protocols/EBDP_AND_TAINT.md` §6.
pub const MAX_UDS_NDJSON_FRAME_BYTES: usize = 65_536;

/// Default freshness window (`30,000 ms` = `30 s`) for verifying `KillSignal/v1` timestamps.
pub const DEFAULT_SIGNAL_FRESHNESS_MS: u64 = 30_000;

/// Default bounded capacity of [`KillSignalReplayGuard`].
pub const DEFAULT_KILL_REPLAY_CAPACITY: usize = 65_536;

/// Default production UDS path for inbound `KillSignal/v1` (`BULKHEAD` -> `CAPLOCK`).
pub const DEFAULT_CAPLOCK_CONTROL_SOCK: &str = "/run/caplock/control.sock";

/// Default production UDS path for outbound `ContainmentTrigger/v1` (`CAPLOCK` -> `BULKHEAD`).
pub const DEFAULT_BULKHEAD_TRIGGER_SOCK: &str = "/run/bulkhead/trigger.sock";

/// Optional NDJSON acknowledgement frame written by UDS bridge servers per `docs/protocols/EBDP_AND_TAINT.md` §6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdsAck {
    /// Processing status: `"ok"` or `"error"`.
    pub status: String,
    /// Acknowledged identifier (`causal_cut_id` or `epoch_prefix`).
    pub ack_id: String,
    /// Optional machine-readable error code (`"INVALID_SIG"`, `"STALE_TIMESTAMP"`, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// Server processing latency in microseconds.
    pub latency_us: u64,
}

/// Canonical trigger reason carried by [`KillSignalV1`] (`BULKHEAD` -> `CAPLOCK`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KillTriggerReason {
    /// `BULKHEAD` Airlock Dinic min-cut containment triggered.
    #[serde(rename = "AIRLOCK_MINCUT")]
    AirlockMincut,
    /// Host JIT-LLM beacon / anonymous execution detected.
    #[serde(rename = "JIT_LLM_EXEC")]
    JitLlmExec,
    /// Passive `CHeaT` honeytoken canary tripped on host.
    #[serde(rename = "CHEAT_CANARY")]
    CheatCanary,
    /// Kernel `ActPlane` LSM detected tainted secret exfiltration.
    #[serde(rename = "ACTPLANE_TAINT_EXFIL")]
    ActplaneTaintExfil,
    /// Per-cgroup eBPF ringbuf backpressure flood threshold breached.
    #[serde(rename = "BACKPRESSURE_FLOOD")]
    BackpressureFlood,
}

impl KillTriggerReason {
    /// Maps a `KillSignal/v1` trigger reason to its 1-byte [`RevocationReasonCode`] for binary gossip.
    #[must_use]
    pub const fn to_revocation_reason(self) -> RevocationReasonCode {
        match self {
            Self::AirlockMincut | Self::BackpressureFlood => RevocationReasonCode::AirlockMincut,
            Self::JitLlmExec => RevocationReasonCode::JitLlmExec,
            Self::CheatCanary => RevocationReasonCode::CheatCanary,
            Self::ActplaneTaintExfil => RevocationReasonCode::TaintViolation,
        }
    }
}

/// Signed `KillSignal/v1` wire envelope sent from `BULKHEAD` to `CAPLOCK` over `/run/caplock/control.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KillSignalV1 {
    /// Wire schema; MUST equal `"killsignal/v1"`.
    pub schema: String,
    /// Issuing `BULKHEAD` node SPIFFE ID.
    pub source_spiffe_id: String,
    /// Exact 16 lowercase hexadecimal characters encoding the big-endian `u64` `epoch_prefix`.
    pub epoch_prefix: String,
    /// Target agent workload SPIFFE ID being revoked.
    pub spiffe_id: String,
    /// Unique identifier of the causal min-cut (`UUIDv7` recommended; deduplicated in replay window).
    pub causal_cut_id: String,
    /// Deterministic trigger reason.
    pub trigger_reason: KillTriggerReason,
    /// SHA-256 digest of the backing OCSF forensic finding (`"sha256:<64-lowercase-hex>"`).
    pub ocsf_sha256: String,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Detached Ed25519 signature (`"ed25519:base64url:<86-char>"`) over `b"killsignal/v1\0" || JCS`.
    pub sig: String,
}

/// Canonical trigger reason carried by [`ContainmentTriggerV1`] (`CAPLOCK` -> `BULKHEAD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContainmentTriggerReason {
    /// Passive `CHeaT` honeytoken canary touched in tool args, headers, prompt, or MCP response.
    #[serde(rename = "CHEAT_CANARY_HIT")]
    CheatCanaryHit,
    /// Single-use `EBDP/v1` call-hash parameter substitution attempt detected.
    #[serde(rename = "EBDP_SUBSTITUTION")]
    EbdpSubstitution,
    /// Pinned MCP `tools/list` BLAKE3 manifest hash drifted unexpectedly.
    #[serde(rename = "MANIFEST_DRIFT")]
    ManifestDrift,
    /// `FIDES` `(C,I)` taint violation or Hard Context Split invariant breached.
    #[serde(rename = "TAINT_VIOLATION")]
    TaintViolation,
    /// Agent session breached hard per-lineage USD / token circuit breaker.
    #[serde(rename = "SPEND_CAP_BREACH")]
    SpendCapBreach,
}

impl ContainmentTriggerReason {
    /// Maps a `ContainmentTrigger/v1` reason to its 1-byte [`RevocationReasonCode`].
    #[must_use]
    pub const fn to_revocation_reason(self) -> RevocationReasonCode {
        match self {
            Self::CheatCanaryHit => RevocationReasonCode::CheatCanary,
            Self::EbdpSubstitution => RevocationReasonCode::EbdpSubstitution,
            Self::ManifestDrift => RevocationReasonCode::ManifestDrift,
            Self::TaintViolation => RevocationReasonCode::TaintViolation,
            Self::SpendCapBreach => RevocationReasonCode::ManualOperator,
        }
    }
}

/// Signed `ContainmentTrigger/v1` wire envelope sent from `CAPLOCK` to `BULKHEAD` over `/run/bulkhead/trigger.sock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentTriggerV1 {
    /// Wire schema; MUST equal `"containment_trigger/v1"`.
    pub schema: String,
    /// Issuing `CAPLOCK` proxy SPIFFE ID.
    pub source_spiffe_id: String,
    /// Exact 16 lowercase hexadecimal characters encoding the big-endian `u64` `epoch_prefix`.
    pub epoch_prefix: String,
    /// Target agent workload SPIFFE ID to soft-fence / contain.
    pub spiffe_id: String,
    /// Target Linux PID (`tgid`) or BPF socket cookie (`sock_cookie`).
    pub pid_or_sock_cookie: u64,
    /// Deterministic trigger reason.
    pub trigger_reason: ContainmentTriggerReason,
    /// SHA-256 digest of the backing OCSF forensic event (`"sha256:<64-lowercase-hex>"`).
    pub ocsf_sha256: String,
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Detached Ed25519 signature (`"ed25519:base64url:<86-char>"`) over `b"containment_trigger/v1\0" || JCS`.
    pub sig: String,
}

fn signing_jcs_without_sig<T: Serialize>(envelope: &T) -> Result<String, EpochError> {
    let mut val = serde_json::to_value(envelope)
        .map_err(|e| EpochError::Canonicalization(format!("JSON value serialize error: {e}")))?;
    let Value::Object(ref mut map) = val else {
        return Err(EpochError::Canonicalization(
            "wire envelope did not serialize to a JSON object".to_string(),
        ));
    };
    map.remove("sig");
    canonicalize_jcs_value(&val).map_err(|e| EpochError::Canonicalization(e.to_string()))
}

fn validate_sha256_digest(field: &'static str, digest: &str) -> Result<(), EpochError> {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err(EpochError::InvalidField {
            field,
            reason: "must start with `sha256:`".to_string(),
        });
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(EpochError::InvalidField {
            field,
            reason: "must contain exactly 64 lowercase hexadecimal chars after `sha256:`"
                .to_string(),
        });
    }
    Ok(())
}

fn encode_ndjson<T: Serialize>(value: &T) -> Result<String, EpochError> {
    let mut line = serde_json::to_string(value)
        .map_err(|e| EpochError::NdjsonCodec(format!("serialize failed: {e}")))?;
    if line.contains('\n') || line.contains('\r') {
        return Err(EpochError::NdjsonCodec(
            "serialized NDJSON frame unexpectedly contained unescaped newline".to_string(),
        ));
    }
    line.push('\n');
    if line.len() > MAX_UDS_NDJSON_FRAME_BYTES {
        return Err(EpochError::FrameTooLarge {
            size: line.len(),
            max: MAX_UDS_NDJSON_FRAME_BYTES,
        });
    }
    Ok(line)
}

fn decode_ndjson<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, EpochError> {
    if line.len() > MAX_UDS_NDJSON_FRAME_BYTES {
        return Err(EpochError::FrameTooLarge {
            size: line.len(),
            max: MAX_UDS_NDJSON_FRAME_BYTES,
        });
    }
    let trimmed = line
        .strip_suffix('\n')
        .unwrap_or(line)
        .strip_suffix('\r')
        .unwrap_or_else(|| line.strip_suffix('\n').unwrap_or(line));
    if trimmed.is_empty() {
        return Err(EpochError::NdjsonCodec("empty NDJSON frame".to_string()));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(EpochError::NdjsonCodec(
            "NDJSON frame must not contain embedded newlines".to_string(),
        ));
    }
    serde_json::from_str(trimmed)
        .map_err(|e| EpochError::NdjsonCodec(format!("deserialize failed: {e}")))
}

/// Computes the canonical RFC 8785 JCS string signed by [`KillSignalV1`] (`"sig"` excluded).
///
/// # Errors
/// Returns [`EpochError::Canonicalization`] if JCS encoding fails.
pub fn kill_signal_signing_jcs(signal: &KillSignalV1) -> Result<String, EpochError> {
    signing_jcs_without_sig(signal)
}

/// Signs a [`KillSignalV1`] with Ed25519 over `b"killsignal/v1\0" || JCS`, populating `signal.sig`.
///
/// # Errors
/// Returns [`EpochError::Canonicalization`] if JCS encoding fails.
pub fn sign_kill_signal(
    signal: &mut KillSignalV1,
    signing_seed: &[u8; 32],
) -> Result<(), EpochError> {
    let jcs = kill_signal_signing_jcs(signal)?;
    signal.sig = sign_detached_ed25519_str(KILLSIGNAL_DOMAIN_SEP, jcs.as_bytes(), signing_seed);
    Ok(())
}

/// Strictly verifies a [`KillSignalV1`]'s schema, fields, freshness window, and Ed25519 signature.
///
/// Returns the parsed big-endian `u64` `epoch_prefix` on success.
///
/// # Errors
/// Returns [`EpochError`] if schema, fields, timestamp freshness, or `verify_strict` fails.
pub fn verify_kill_signal(
    signal: &KillSignalV1,
    verifying_key: &[u8; 32],
    now_ms: Option<u64>,
    max_freshness_ms: u64,
) -> Result<u64, EpochError> {
    if signal.schema != KILLSIGNAL_SCHEMA_V1 {
        return Err(EpochError::InvalidSchema {
            expected: KILLSIGNAL_SCHEMA_V1,
            actual: signal.schema.clone(),
        });
    }
    if signal.source_spiffe_id.trim().is_empty() {
        return Err(EpochError::InvalidField {
            field: "source_spiffe_id",
            reason: "must not be empty".to_string(),
        });
    }
    if signal.spiffe_id.trim().is_empty() {
        return Err(EpochError::InvalidField {
            field: "spiffe_id",
            reason: "must not be empty".to_string(),
        });
    }
    if signal.causal_cut_id.trim().is_empty() {
        return Err(EpochError::InvalidField {
            field: "causal_cut_id",
            reason: "must not be empty".to_string(),
        });
    }
    let epoch_prefix = parse_epoch_prefix_hex(&signal.epoch_prefix)?;
    validate_sha256_digest("ocsf_sha256", &signal.ocsf_sha256)?;

    if let Some(now) = now_ms {
        let delta_ms = now.abs_diff(signal.timestamp_ms);
        if delta_ms > max_freshness_ms {
            return Err(EpochError::StaleTimestamp {
                delta_ms,
                max_skew_ms: max_freshness_ms,
            });
        }
    }

    let jcs = kill_signal_signing_jcs(signal)?;
    verify_detached_ed25519_str(
        KILLSIGNAL_DOMAIN_SEP,
        jcs.as_bytes(),
        &signal.sig,
        verifying_key,
    )
    .map_err(map_intentseal_sig_error)?;

    Ok(epoch_prefix)
}

/// Encodes a [`KillSignalV1`] as a bounded single-line NDJSON frame terminated by `\n`.
///
/// # Errors
/// Returns [`EpochError::NdjsonCodec`] or [`EpochError::FrameTooLarge`].
pub fn encode_kill_signal_ndjson(signal: &KillSignalV1) -> Result<String, EpochError> {
    encode_ndjson(signal)
}

/// Decodes a bounded NDJSON line (`<= 65,536` bytes) into a [`KillSignalV1`].
///
/// # Errors
/// Returns [`EpochError::FrameTooLarge`] or [`EpochError::NdjsonCodec`].
pub fn decode_kill_signal_ndjson(line: &str) -> Result<KillSignalV1, EpochError> {
    decode_ndjson(line)
}

/// Computes the canonical RFC 8785 JCS string signed by [`ContainmentTriggerV1`] (`"sig"` excluded).
///
/// # Errors
/// Returns [`EpochError::Canonicalization`] if JCS encoding fails.
pub fn containment_trigger_signing_jcs(
    trigger: &ContainmentTriggerV1,
) -> Result<String, EpochError> {
    signing_jcs_without_sig(trigger)
}

/// Signs a [`ContainmentTriggerV1`] with Ed25519 over `b"containment_trigger/v1\0" || JCS`,
/// populating `trigger.sig`.
///
/// # Errors
/// Returns [`EpochError::Canonicalization`] if JCS encoding fails.
pub fn sign_containment_trigger(
    trigger: &mut ContainmentTriggerV1,
    signing_seed: &[u8; 32],
) -> Result<(), EpochError> {
    let jcs = containment_trigger_signing_jcs(trigger)?;
    trigger.sig =
        sign_detached_ed25519_str(CONTAINMENT_TRIGGER_DOMAIN_SEP, jcs.as_bytes(), signing_seed);
    Ok(())
}

/// Strictly verifies a [`ContainmentTriggerV1`]'s schema, fields, optional freshness window,
/// and Ed25519 signature.
///
/// Returns the parsed big-endian `u64` `epoch_prefix` on success.
///
/// # Errors
/// Returns [`EpochError`] if schema, fields, timestamp freshness, or `verify_strict` fails.
pub fn verify_containment_trigger(
    trigger: &ContainmentTriggerV1,
    verifying_key: &[u8; 32],
    now_ms: Option<u64>,
    max_freshness_ms: u64,
) -> Result<u64, EpochError> {
    if trigger.schema != CONTAINMENT_TRIGGER_SCHEMA_V1 {
        return Err(EpochError::InvalidSchema {
            expected: CONTAINMENT_TRIGGER_SCHEMA_V1,
            actual: trigger.schema.clone(),
        });
    }
    if trigger.source_spiffe_id.trim().is_empty() {
        return Err(EpochError::InvalidField {
            field: "source_spiffe_id",
            reason: "must not be empty".to_string(),
        });
    }
    if trigger.spiffe_id.trim().is_empty() {
        return Err(EpochError::InvalidField {
            field: "spiffe_id",
            reason: "must not be empty".to_string(),
        });
    }
    let epoch_prefix = parse_epoch_prefix_hex(&trigger.epoch_prefix)?;
    validate_sha256_digest("ocsf_sha256", &trigger.ocsf_sha256)?;

    if let Some(now) = now_ms {
        let delta_ms = now.abs_diff(trigger.timestamp_ms);
        if delta_ms > max_freshness_ms {
            return Err(EpochError::StaleTimestamp {
                delta_ms,
                max_skew_ms: max_freshness_ms,
            });
        }
    }

    let jcs = containment_trigger_signing_jcs(trigger)?;
    verify_detached_ed25519_str(
        CONTAINMENT_TRIGGER_DOMAIN_SEP,
        jcs.as_bytes(),
        &trigger.sig,
        verifying_key,
    )
    .map_err(map_intentseal_sig_error)?;

    Ok(epoch_prefix)
}

/// Encodes a [`ContainmentTriggerV1`] as a bounded single-line NDJSON frame terminated by `\n`.
///
/// # Errors
/// Returns [`EpochError::NdjsonCodec`] or [`EpochError::FrameTooLarge`].
pub fn encode_containment_trigger_ndjson(
    trigger: &ContainmentTriggerV1,
) -> Result<String, EpochError> {
    encode_ndjson(trigger)
}

/// Decodes a bounded NDJSON line (`<= 65,536` bytes) into a [`ContainmentTriggerV1`].
///
/// # Errors
/// Returns [`EpochError::FrameTooLarge`] or [`EpochError::NdjsonCodec`].
pub fn decode_containment_trigger_ndjson(line: &str) -> Result<ContainmentTriggerV1, EpochError> {
    decode_ndjson(line)
}

/// Encodes a [`UdsAck`] as a bounded single-line NDJSON frame terminated by `\n`.
///
/// # Errors
/// Returns [`EpochError::NdjsonCodec`] or [`EpochError::FrameTooLarge`].
pub fn encode_uds_ack_ndjson(ack: &UdsAck) -> Result<String, EpochError> {
    encode_ndjson(ack)
}

/// Decodes a bounded NDJSON line (`<= 65,536` bytes) into a [`UdsAck`].
///
/// # Errors
/// Returns [`EpochError::FrameTooLarge`] or [`EpochError::NdjsonCodec`].
pub fn decode_uds_ack_ndjson(line: &str) -> Result<UdsAck, EpochError> {
    decode_ndjson(line)
}

/// Reads a single bounded NDJSON line (`<= 65,536` bytes) from an async UDS or buffered stream.
///
/// Uses `take(MAX_UDS_NDJSON_FRAME_BYTES + 1)` to prevent local OOM denial-of-service from
/// unterminated or oversized frames per `docs/protocols/EBDP_AND_TAINT.md` §6. Returns `Ok(None)` on clean EOF.
///
/// # Errors
/// Returns [`EpochError::FrameTooLarge`] if a frame exceeds `65,536` bytes or
/// [`EpochError::NdjsonCodec`] on I/O or UTF-8 failure.
pub async fn read_bounded_ndjson_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, EpochError> {
    let limit = u64::try_from(MAX_UDS_NDJSON_FRAME_BYTES).unwrap_or(65_536) + 1;
    let mut buf = Vec::new();
    let n = reader
        .take(limit)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|e| EpochError::NdjsonCodec(format!("async read failed: {e}")))?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_UDS_NDJSON_FRAME_BYTES {
        return Err(EpochError::FrameTooLarge {
            size: buf.len(),
            max: MAX_UDS_NDJSON_FRAME_BYTES,
        });
    }
    let line = String::from_utf8(buf)
        .map_err(|e| EpochError::NdjsonCodec(format!("invalid UTF-8 in NDJSON frame: {e}")))?;
    Ok(Some(line))
}

fn map_intentseal_sig_error(err: intentseal_verify::IntentSealError) -> EpochError {
    match err {
        intentseal_verify::IntentSealError::MalformedSignature(msg) => {
            EpochError::MalformedSignature(msg)
        }
        intentseal_verify::IntentSealError::InvalidVerifyingKey(msg) => {
            EpochError::InvalidVerifyingKey(msg)
        }
        other => EpochError::SignatureVerificationFailed(other.to_string()),
    }
}

/// Thread-safe replay guard rejecting duplicate `causal_cut_id` values within the freshness window.
#[derive(Debug)]
pub struct KillSignalReplayGuard {
    max_entries: usize,
    seen: DashMap<String, u64>,
    gate: Mutex<()>,
}

impl Default for KillSignalReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl KillSignalReplayGuard {
    /// Creates a replay guard with default capacity (`65,536` active cut IDs).
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_KILL_REPLAY_CAPACITY)
    }

    /// Creates a replay guard with an explicit capacity ceiling.
    #[must_use]
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seen: DashMap::new(),
            gate: Mutex::new(()),
        }
    }

    /// Atomically checks that `causal_cut_id` has not been seen and inserts it with `timestamp_ms`.
    ///
    /// Lazily evicts expired entries older than `now_ms - freshness_window_ms` when full.
    ///
    /// # Errors
    /// Returns [`EpochError::DuplicateCausalCutId`] or [`EpochError::ReplayCacheExhausted`].
    pub fn check_and_record(
        &self,
        causal_cut_id: &str,
        timestamp_ms: u64,
        now_ms: u64,
        freshness_window_ms: u64,
    ) -> Result<(), EpochError> {
        if self.seen.contains_key(causal_cut_id) {
            return Err(EpochError::DuplicateCausalCutId(causal_cut_id.to_string()));
        }
        let _guard = self.gate.lock();
        if self.seen.contains_key(causal_cut_id) {
            return Err(EpochError::DuplicateCausalCutId(causal_cut_id.to_string()));
        }
        if self.seen.len() >= self.max_entries {
            let cutoff = now_ms.saturating_sub(freshness_window_ms);
            self.seen.retain(|_, &mut ts| ts >= cutoff);
            if self.seen.len() >= self.max_entries {
                return Err(EpochError::ReplayCacheExhausted {
                    capacity: self.max_entries,
                });
            }
        }
        self.seen.insert(causal_cut_id.to_string(), timestamp_ms);
        Ok(())
    }

    /// Returns the number of currently tracked `causal_cut_id` entries.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.seen.len()
    }
}

/// Configuration parameters for [`apply_kill_signal`].
#[derive(Debug, Clone, Copy)]
pub struct KillSignalApplyOptions {
    /// Trusted 32-byte Ed25519 verifying key of the issuing `BULKHEAD` node.
    pub bulkhead_verifying_key: [u8; 32],
    /// Local `CAPLOCK` proxy 32-byte Ed25519 signing seed for broadcasting the 92-byte gossip frame.
    pub proxy_signing_seed: [u8; 32],
    /// Tenant identifier stamped into the broadcast `EpochRevocationFrame/v1`.
    pub tenant_id: u16,
    /// Bit-prefix length (`1..=64`) applied when installing the subtree revocation (e.g. `48` or `64`).
    pub prefix_bit_len: u8,
    /// Maximum allowed freshness skew in milliseconds (defaults to `30,000 ms`).
    pub max_freshness_ms: u64,
    /// Frame control flags stamped into the broadcast 92-byte frame.
    pub frame_flags: u8,
}

impl KillSignalApplyOptions {
    /// Creates [`KillSignalApplyOptions`] with canonical defaults (`prefix_bit_len = 64`,
    /// `max_freshness_ms = 30_000`, `frame_flags = FRAME_FLAG_TIER0_FAIL_CLOSED`).
    #[must_use]
    pub const fn new(
        bulkhead_verifying_key: [u8; 32],
        proxy_signing_seed: [u8; 32],
        tenant_id: u16,
    ) -> Self {
        Self {
            bulkhead_verifying_key,
            proxy_signing_seed,
            tenant_id,
            prefix_bit_len: 64,
            max_freshness_ms: DEFAULT_SIGNAL_FRESHNESS_MS,
            frame_flags: FRAME_FLAG_TIER0_FAIL_CLOSED,
        }
    }

    /// Overrides the `prefix_bit_len` (`1..=64`) used for recursive subtree revocation.
    #[must_use]
    pub const fn with_prefix_bit_len(mut self, prefix_bit_len: u8) -> Self {
        self.prefix_bit_len = prefix_bit_len;
        self
    }
}

/// Outcome of successfully applying an inbound [`KillSignalV1`] to the local [`EpochTree`] and gossip hub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillSignalApplyResult {
    /// Parsed 64-bit `epoch_prefix` from `KillSignalV1`.
    pub epoch_prefix: u64,
    /// Prefix bit length installed in [`EpochTree`].
    pub prefix_bit_len: u8,
    /// `true` if this revocation entry was newly added to [`EpochTree`].
    pub newly_revoked: bool,
    /// Signed 92-byte gossip frame struct produced for fleet propagation.
    pub broadcast_frame: EpochRevocationFrameV1,
    /// Exact 92-byte big-endian wire encoding of `broadcast_frame`.
    pub broadcast_wire: [u8; EPOCH_REVOCATION_FRAME_BYTES],
    /// Number of active [`EpochGossipHub`] subscribers that received the frame.
    pub gossip_receivers: usize,
    /// Ready-to-send [`UdsAck`] response for `/run/caplock/control.sock`.
    pub ack: UdsAck,
}

/// Verifies an inbound [`KillSignalV1`] (strict Ed25519 + `<= 30 s` freshness + replay protection),
/// inserts the recursive subtree revocation into `tree`, signs a 92-byte [`EpochRevocationFrameV1`],
/// and broadcasts it over `gossip` (if supplied).
///
/// # Errors
/// Returns [`EpochError`] if verification, freshness, replay protection, or prefix masking fails.
pub fn apply_kill_signal(
    signal: &KillSignalV1,
    tree: &EpochTree,
    gossip: Option<&EpochGossipHub>,
    replay_guard: Option<&KillSignalReplayGuard>,
    opts: &KillSignalApplyOptions,
    now_ms: u64,
) -> Result<KillSignalApplyResult, EpochError> {
    let started = Instant::now();

    let epoch_prefix = verify_kill_signal(
        signal,
        &opts.bulkhead_verifying_key,
        Some(now_ms),
        opts.max_freshness_ms,
    )?;

    // Validate prefix_bit_len and replay state BEFORE mutating tree.tenant_epochs so invalid
    // options or replayed KillSignals can never advance the monotonic epoch counter.
    let _ = prefix_bitmask(opts.prefix_bit_len)?;

    if let Some(guard) = replay_guard {
        guard.check_and_record(
            &signal.causal_cut_id,
            signal.timestamp_ms,
            now_ms,
            opts.max_freshness_ms,
        )?;
    }

    let reason_code = signal.trigger_reason.to_revocation_reason();
    let tenant_epoch = tree.next_tenant_epoch(opts.tenant_id);
    let mut broadcast_frame = EpochRevocationFrameV1::new_revoke_prefix(
        reason_code,
        opts.tenant_id,
        tenant_epoch,
        epoch_prefix,
        opts.prefix_bit_len,
        opts.frame_flags,
        signal.timestamp_ms,
    )?;

    let newly_revoked = tree.revoke_prefix(
        epoch_prefix,
        opts.prefix_bit_len,
        reason_code,
        signal.timestamp_ms,
    )?;

    let broadcast_wire = broadcast_frame.sign_and_encode(&opts.proxy_signing_seed)?;
    let gossip_receivers = gossip.map_or(0, |hub| hub.publish_raw(broadcast_wire));
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);

    Ok(KillSignalApplyResult {
        epoch_prefix,
        prefix_bit_len: opts.prefix_bit_len,
        newly_revoked,
        broadcast_frame,
        broadcast_wire,
        gossip_receivers,
        ack: UdsAck {
            status: "ok".to_string(),
            ack_id: signal.causal_cut_id.clone(),
            error_code: None,
            latency_us,
        },
    })
}
