//! Error types for `caplock-token` (SPIFFE/WIMSE, `BuildTrustBundle/v1`, `CapToken`, and `EBDP/v1`).

use thiserror::Error;

/// Errors returned by `caplock-token` parsers, verifiers, and capability evaluators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TokenError {
    /// RFC 8785 JCS canonicalization or JSON serialization error.
    #[error("canonicalization error: {0}")]
    Canonicalization(String),
    /// Invalid SPIFFE URI syntax.
    #[error("invalid SPIFFE ID `{uri}`: {reason}")]
    InvalidSpiffeId {
        /// Raw URI input.
        uri: String,
        /// Specific SPIFFE syntax violation.
        reason: String,
    },
    /// SPIFFE ID trust domain or path violated the configured [`crate::TrustDomainPolicy`].
    #[error("SPIFFE trust-domain policy violation for `{uri}`: {reason}")]
    UntrustedSpiffeDomain {
        /// Rejected SPIFFE URI.
        uri: String,
        /// Policy rejection reason.
        reason: String,
    },
    /// WIMSE workload Proof-of-Possession signature or validity window failed.
    #[error("WIMSE Proof-of-Possession verification failed: {0}")]
    WimsePopFailed(String),
    /// DSSE envelope payloadType, base64 encoding, or signature failed verification.
    #[error("DSSE envelope verification failed: {0}")]
    InvalidDsseEnvelope(String),
    /// `BuildTrustBundle/v1` statement failed schema or structural validation.
    #[error("invalid BuildTrustBundle/v1 statement: {0}")]
    InvalidTrustBundle(String),
    /// Live MCP server `tools/list` digest differed from the pinned manifest digest (rug pull).
    #[error("MCP manifest drift on `{server_uri}`: expected `{expected}`, observed `{observed}`")]
    ManifestDrift {
        /// MCP server URI.
        server_uri: String,
        /// Pinned BLAKE3 digest from `BuildTrustBundle/v1`.
        expected: String,
        /// Live observed digest.
        observed: String,
    },
    /// Referenced MCP server is not registered in the pinned manifest registry.
    #[error("unpinned MCP server `{0}` denied (fail-closed)")]
    UnpinnedMcpServer(String),
    /// `CapToken` cryptographic chain, key, or hash link failed verification.
    #[error("CapToken chain verification failed: {0}")]
    InvalidCapTokenChain(String),
    /// Attempted to attenuate a `CapToken` with wider permissions than its parent.
    #[error("non-monotonic capability attenuation rejected: {0}")]
    NonMonotonicAttenuation(String),
    /// Deterministic Datalog caveat evaluation denied the requested authorization query.
    #[error("CapToken authorization denied: {0}")]
    CaveatDenied(String),
    /// `EBDP/v1` envelope schema, signature, or key encoding was invalid.
    #[error("invalid EBDP/v1 permit: {0}")]
    InvalidEbdp(String),
    /// `EBDP/v1` permit has expired.
    #[error("EBDP/v1 permit expired: now={now}, exp={exp}")]
    EbdpExpired {
        /// Current Unix timestamp in seconds.
        now: u64,
        /// Permit expiration Unix timestamp in seconds.
        exp: u64,
    },
    /// Active workload `agent_checksum` did not match the permit or token binding.
    #[error("agent_checksum mismatch: expected `{expected}`, observed `{observed}`")]
    AgentChecksumMismatch {
        /// Expected `agent_checksum`.
        expected: String,
        /// Observed `agent_checksum`.
        observed: String,
    },
    /// `EBDP/v1` canonical JCS `call_digest` did not match the live tool call (confused deputy / arg tampering).
    #[error("EBDP/v1 parameter substitution detected (call_digest mismatch)")]
    EbdpParameterSubstitution,
    /// `EBDP/v1` `permit_id` or `nonce` was already consumed (single-use replay attack).
    #[error("EBDP/v1 replay detected for permit `{permit_id}`")]
    EbdpReplayDetected {
        /// Replayed permit identifier.
        permit_id: String,
    },
    /// `EbdpReplayGuard` reached hard capacity without reclaimable expired entries.
    #[error("EBDP replay guard capacity exhausted ({capacity} active entries)")]
    ReplayCacheExhausted {
        /// Configured maximum cache entries.
        capacity: usize,
    },
}

impl From<intentseal_verify::JcsError> for TokenError {
    fn from(err: intentseal_verify::JcsError) -> Self {
        Self::Canonicalization(err.to_string())
    }
}

impl From<intentseal_verify::IntentSealError> for TokenError {
    fn from(err: intentseal_verify::IntentSealError) -> Self {
        Self::InvalidEbdp(err.to_string())
    }
}
