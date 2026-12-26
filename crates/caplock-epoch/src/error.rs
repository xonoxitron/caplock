//! Error types for `caplock-epoch` revocation, lease enforcement, wire codecs, and `CHeaT` canaries.

use crate::cap_lease::LeaseTier;

/// Unified error type returned by all `caplock-epoch` operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EpochError {
    /// Prefix bit length was outside the valid inclusive range `1..=64`.
    #[error("invalid prefix bit length {0}; must be in 1..=64")]
    InvalidPrefixBitLen(u8),

    /// Binary `EpochRevocationFrame/v1` slice did not have exact length 92 bytes.
    #[error("invalid epoch revocation frame length: expected 92 bytes, got {0}")]
    InvalidFrameLength(usize),

    /// Binary frame header declared an unsupported protocol version.
    #[error("unsupported epoch frame version {0}; expected 1")]
    UnsupportedFrameVersion(u8),

    /// Binary frame header contained an unknown command nibble.
    #[error("unknown epoch frame command code {0}")]
    UnknownFrameCommand(u8),

    /// Binary frame header contained an unknown or disallowed revocation reason code.
    #[error("unknown or disallowed revocation reason code {0}")]
    UnknownReasonCode(u8),

    /// Binary frame header contained non-zero reserved bytes (`bytes 18..20`).
    #[error("non-zero reserved bytes in epoch frame header: 0x{0:04x}")]
    NonZeroReserved(u16),

    /// Supplied 32-byte Ed25519 verifying key was not a valid compressed Edwards point.
    #[error("invalid Ed25519 verifying key: {0}")]
    InvalidVerifyingKey(String),

    /// Strict Ed25519 verification (`verify_strict`) rejected the signature.
    #[error("Ed25519 strict signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    /// Wire signature field had invalid prefix, length, or base64url encoding.
    #[error("malformed signature encoding: {0}")]
    MalformedSignature(String),

    /// Hex `epoch_prefix` string was not exactly 16 lowercase hexadecimal characters.
    #[error("invalid epoch_prefix hex `{0}`: expected exactly 16 lowercase hex chars")]
    InvalidEpochPrefixHex(String),

    /// JSON wire envelope declared an unexpected `schema` field.
    #[error("invalid wire schema `{actual}`; expected `{expected}`")]
    InvalidSchema {
        /// Expected schema string.
        expected: &'static str,
        /// Observed schema string.
        actual: String,
    },

    /// Required field was empty or violated structural invariants.
    #[error("invalid wire field `{field}`: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Explanation of the validation failure.
        reason: String,
    },

    /// NDJSON frame exceeded the 64 KiB maximum wire limit.
    #[error("NDJSON frame exceeds maximum wire limit ({size} > {max} bytes)")]
    FrameTooLarge {
        /// Observed frame size in bytes.
        size: usize,
        /// Maximum permitted size in bytes.
        max: usize,
    },

    /// NDJSON serialization or deserialization failed.
    #[error("NDJSON codec error: {0}")]
    NdjsonCodec(String),

    /// RFC 8785 JCS canonicalization failed.
    #[error("RFC 8785 JCS canonicalization error: {0}")]
    Canonicalization(String),

    /// Signal timestamp fell outside the allowed freshness window.
    #[error(
        "signal timestamp outside freshness window: delta {delta_ms} ms > max {max_skew_ms} ms"
    )]
    StaleTimestamp {
        /// Absolute timestamp difference in milliseconds.
        delta_ms: u64,
        /// Maximum permitted skew in milliseconds.
        max_skew_ms: u64,
    },

    /// Inbound `KillSignal/v1` carried a previously processed `causal_cut_id`.
    #[error("duplicate causal_cut_id `{0}` rejected as replay")]
    DuplicateCausalCutId(String),

    /// Replay cache reached capacity even after purging expired entries.
    #[error("kill-signal replay cache exhausted (capacity {capacity})")]
    ReplayCacheExhausted {
        /// Configured replay cache capacity.
        capacity: usize,
    },

    /// Heartbeat staleness exceeded the maximum allowed age for the requested CAP lease tier.
    #[error(
        "CAP lease fail-closed for {tier:?}: heartbeat age {age_ms} ms > max {max_stale_ms} ms"
    )]
    LeaseExpired {
        /// Evaluated operation tier.
        tier: LeaseTier,
        /// Observed heartbeat staleness in milliseconds.
        age_ms: u64,
        /// Maximum allowed staleness for `tier` in milliseconds.
        max_stale_ms: u64,
    },

    /// No verified Epoch-Tree heartbeat has been recorded yet.
    #[error("CAP lease fail-closed for {tier:?}: no verified Epoch-Tree heartbeat received")]
    NoHeartbeatReceived {
        /// Evaluated operation tier.
        tier: LeaseTier,
    },

    /// Heartbeat timestamp exceeded the permitted future clock skew bound.
    #[error(
        "heartbeat timestamp {heartbeat_ms} ms exceeds future skew bound against now {now_ms} ms"
    )]
    FutureHeartbeatTimestamp {
        /// Heartbeat timestamp in Unix milliseconds.
        heartbeat_ms: u64,
        /// Local clock timestamp in Unix milliseconds.
        now_ms: u64,
    },

    /// Invalid CAP lease policy parameters were supplied.
    #[error("invalid CAP lease policy: {0}")]
    InvalidLeasePolicy(String),

    /// Invalid `CHeaT` honeytoken configuration or registration parameter.
    #[error("invalid CHeaT canary configuration: {0}")]
    InvalidCanaryConfig(String),

    /// Gossip channel receive error (closed or lagged).
    #[error("epoch gossip receive error: {0}")]
    GossipReceive(String),

    /// Epoch sync batch exceeded the maximum permitted frame count.
    #[error("epoch sync batch size {size} exceeds maximum {max} frames")]
    SyncBatchTooLarge {
        /// Observed number of frames in the sync batch.
        size: usize,
        /// Maximum permitted frames per sync batch.
        max: usize,
    },
}
