//! Unified error types and deterministic HTTP/machine error codes for `caplock-proxy`.

use axum::http::StatusCode;
use thiserror::Error;

/// Unified error type returned across `caplock-proxy` L7 routes, UDS bridges, budget accounting,
/// signed receipts, and MCP security auditing.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Agent lineage `epoch_prefix` was revoked inside `EpochTree`.
    #[error("revoked lineage epoch `{epoch_prefix}`: {reason}")]
    RevokedEpoch {
        /// 16-character lowercase hex `epoch_prefix`.
        epoch_prefix: String,
        /// Revocation reason description.
        reason: String,
    },

    /// Tiered CAP Lease failed closed because Epoch-Tree heartbeat was missing or stale.
    #[error("CAP lease fail-closed: {0}")]
    LeaseExpired(String),

    /// Required `CapToken` credential was missing from the request.
    #[error("missing CapToken authorization credential")]
    MissingCapToken,

    /// `CapToken` cryptographic chain, caveat, or SPIFFE binding failed verification.
    #[error("CapToken verification failed: {0}")]
    InvalidCapToken(String),

    /// Workload `agent_checksum` did not match the verified `BuildTrustBundle/v1` allowlist.
    #[error("unpinned or mismatched agent_checksum `{observed}`")]
    AgentChecksumMismatch {
        /// Observed workload `agent_checksum`.
        observed: String,
    },

    /// Live MCP `tools/list` BLAKE3 digest differed from the pinned `BuildTrustBundle/v1` manifest.
    #[error("MCP manifest drift on `{server_uri}`: expected `{expected}`, observed `{observed}`")]
    ManifestDrift {
        /// MCP server URI.
        server_uri: String,
        /// Pinned BLAKE3 digest.
        expected: String,
        /// Observed live BLAKE3 digest.
        observed: String,
    },

    /// Invoked MCP server was not present in the pinned `McpManifestPinRegistry`.
    #[error("unpinned MCP server `{0}` denied (fail-closed)")]
    UnpinnedMcpServer(String),

    /// Single-use `EBDP/v1` execution-bound permit was required for this sink but omitted.
    #[error("single-use EBDP/v1 permit required for tool `{0}`")]
    EbdpRequired(String),

    /// Single-use `EBDP/v1` permit ID or nonce was replayed.
    #[error("EBDP/v1 single-use replay detected for permit `{permit_id}`")]
    EbdpReplay {
        /// Replayed permit identifier.
        permit_id: String,
    },

    /// Single-use `EBDP/v1` canonical JCS call-hash did not match live call parameters.
    #[error("EBDP/v1 parameter substitution detected (call_digest mismatch)")]
    EbdpSubstitution,

    /// `EBDP/v1` permit was expired, malformed, or failed Ed25519 `verify_strict`.
    #[error("invalid EBDP/v1 permit: {0}")]
    EbdpInvalid(String),

    /// `FIDES` `(C,I)` taint lattice, Hard Context Split, or `Progent` PDP blocked the call.
    #[error("taint policy violation: {0}")]
    TaintViolation(String),

    /// Passive `CHeaT` honeytoken canary was touched in headers, tool args, prompt, or response.
    #[error("passive CHeaT canary `{canary_id}` tripped on surface `{surface}`")]
    CheatCanaryHit {
        /// Safe keyed BLAKE3 canary identifier (never raw secret).
        canary_id: String,
        /// Detection surface description.
        surface: String,
    },

    /// Per-lineage USD, token, or request-loop spend circuit breaker tripped.
    #[error(
        "spend cap exceeded for lineage `{epoch_prefix}`: attempted {attempted_microusd} micro-USD > limit {limit_microusd} micro-USD"
    )]
    SpendCapExceeded {
        /// 16-character lowercase hex `epoch_prefix`.
        epoch_prefix: String,
        /// Cumulative attempted spend in micro-USD.
        attempted_microusd: u64,
        /// Active hard ceiling in micro-USD.
        limit_microusd: u64,
    },

    /// Per-agent or per-tenant sliding-window velocity circuit breaker tripped.
    #[error(
        "velocity limit exceeded ({scope}/{kind}) for lineage `{epoch_prefix}`; retry after {retry_after_ms}ms"
    )]
    VelocityLimitExceeded {
        /// Enforcement scope (`"agent"` or `"tenant"`).
        scope: &'static str,
        /// Limit dimension (`"requests"` or `"spend"`).
        kind: &'static str,
        /// 16-character lowercase hex `epoch_prefix`.
        epoch_prefix: String,
        /// Suggested backoff duration in milliseconds (`>= 1`).
        retry_after_ms: u64,
    },

    /// Caller leaked a static upstream LLM API key on the keyless inference route.
    #[error("static upstream LLM API key rejected in Enforce mode ({header})")]
    StaticKeyLeaked {
        /// Header name containing the leaked static key.
        header: String,
    },

    /// Required vaulted upstream provider credential was not configured in `KeylessVault`.
    #[error("no vaulted upstream credential configured for provider `{0}`")]
    MissingVaultCredential(String),

    /// Incoming request payload, header, or URI was syntactically malformed.
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Upstream target configuration was missing or disallowed.
    #[error("upstream route misconfigured: {0}")]
    UpstreamNotConfigured(String),

    /// Upstream HTTP forwarding failed.
    #[error("upstream request failed: {0}")]
    UpstreamFailure(String),

    /// RFC 8785 JCS canonicalization or JSON serialization error.
    #[error("canonicalization error: {0}")]
    Canonicalization(String),

    /// Cryptographic signing, DSSE envelope, or receipt verification error.
    #[error("cryptographic error: {0}")]
    Crypto(String),

    /// Unix Domain Socket bind, connect, framing, or acknowledgement error.
    #[error("UDS control-plane error: {0}")]
    Uds(String),

    /// Outbound HTTP/DNS target violated SSRF / Cloud IMDS / RFC1918 / egress policy.
    #[error("SSRF / egress policy blocked target: {0}")]
    SsrfBlocked(String),

    /// Audit receipt journal failed to persist to disk while fail-closed persistence is enabled.
    #[error("fail-closed audit receipt persistence failure: {0}")]
    AuditPersistenceFailure(String),

    /// Local filesystem or network bind I/O error.
    #[error("I/O error: {0}")]
    Io(String),
}

impl ProxyError {
    /// Returns the deterministic machine-readable error code emitted in HTTP JSON responses
    /// and OCSF `ActionReceipt/v1` records.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::RevokedEpoch { .. } => "REVOKED_EPOCH",
            Self::LeaseExpired(_) => "LEASE_EXPIRED",
            Self::MissingCapToken => "MISSING_CAPTOKEN",
            Self::InvalidCapToken(_) => "INVALID_CAPTOKEN",
            Self::AgentChecksumMismatch { .. } => "AGENT_CHECKSUM_MISMATCH",
            Self::ManifestDrift { .. } => "MANIFEST_DRIFT",
            Self::UnpinnedMcpServer(_) => "UNPINNED_MCP_SERVER",
            Self::EbdpRequired(_) => "EBDP_REQUIRED",
            Self::EbdpReplay { .. } => "EBDP_REPLAY",
            Self::EbdpSubstitution => "EBDP_SUBSTITUTION",
            Self::EbdpInvalid(_) => "EBDP_INVALID",
            Self::TaintViolation(_) => "TAINT_VIOLATION",
            Self::CheatCanaryHit { .. } => "CHEAT_CANARY_HIT",
            Self::SpendCapExceeded { .. } => "SPEND_CAP_EXCEEDED",
            Self::VelocityLimitExceeded { .. } => "VELOCITY_LIMIT_EXCEEDED",
            Self::StaticKeyLeaked { .. } => "STATIC_KEY_LEAKED",
            Self::MissingVaultCredential(_) => "MISSING_VAULT_CREDENTIAL",
            Self::BadRequest(_) => "BAD_REQUEST",
            Self::UpstreamNotConfigured(_) => "UPSTREAM_NOT_CONFIGURED",
            Self::UpstreamFailure(_) => "UPSTREAM_FAILURE",
            Self::Canonicalization(_) => "CANONICALIZATION_ERROR",
            Self::Crypto(_) => "CRYPTO_ERROR",
            Self::Uds(_) => "UDS_ERROR",
            Self::SsrfBlocked(_) => "SSRF_BLOCKED",
            Self::AuditPersistenceFailure(_) => "AUDIT_PERSISTENCE_FAILURE",
            Self::Io(_) => "IO_ERROR",
        }
    }

    /// Returns the canonical HTTP status code for this proxy decision error.
    #[must_use]
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::MissingCapToken | Self::InvalidCapToken(_) => StatusCode::UNAUTHORIZED,
            Self::RevokedEpoch { .. }
            | Self::AgentChecksumMismatch { .. }
            | Self::ManifestDrift { .. }
            | Self::UnpinnedMcpServer(_)
            | Self::EbdpRequired(_)
            | Self::EbdpReplay { .. }
            | Self::EbdpSubstitution
            | Self::EbdpInvalid(_)
            | Self::TaintViolation(_)
            | Self::CheatCanaryHit { .. }
            | Self::StaticKeyLeaked { .. }
            | Self::SsrfBlocked(_) => StatusCode::FORBIDDEN,
            Self::SpendCapExceeded { .. } | Self::VelocityLimitExceeded { .. } => {
                StatusCode::TOO_MANY_REQUESTS
            }
            Self::LeaseExpired(_) | Self::AuditPersistenceFailure(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::BadRequest(_) | Self::Canonicalization(_) => StatusCode::BAD_REQUEST,
            Self::UpstreamNotConfigured(_)
            | Self::UpstreamFailure(_)
            | Self::MissingVaultCredential(_) => StatusCode::BAD_GATEWAY,
            Self::Crypto(_) | Self::Uds(_) | Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl From<intentseal_verify::JcsError> for ProxyError {
    fn from(err: intentseal_verify::JcsError) -> Self {
        Self::Canonicalization(err.to_string())
    }
}

impl From<caplock_epoch::EpochError> for ProxyError {
    fn from(err: caplock_epoch::EpochError) -> Self {
        match err {
            caplock_epoch::EpochError::LeaseExpired { .. }
            | caplock_epoch::EpochError::NoHeartbeatReceived { .. } => {
                Self::LeaseExpired(err.to_string())
            }
            other => Self::Uds(other.to_string()),
        }
    }
}

impl From<caplock_taint::TaintError> for ProxyError {
    fn from(err: caplock_taint::TaintError) -> Self {
        Self::TaintViolation(err.to_string())
    }
}

impl From<caplock_taint::LineageError> for ProxyError {
    fn from(err: caplock_taint::LineageError) -> Self {
        Self::TaintViolation(format!("invalid X-Caplock-Lineage: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn all_proxy_error_variants_have_expected_codes_and_http_statuses() {
        let cases: Vec<(ProxyError, &str, StatusCode)> = vec![
            (
                ProxyError::RevokedEpoch {
                    epoch_prefix: "0194b8f27c417e20".to_string(),
                    reason: "test".to_string(),
                },
                "REVOKED_EPOCH",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::LeaseExpired("stale".to_string()),
                "LEASE_EXPIRED",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ProxyError::MissingCapToken,
                "MISSING_CAPTOKEN",
                StatusCode::UNAUTHORIZED,
            ),
            (
                ProxyError::InvalidCapToken("bad".to_string()),
                "INVALID_CAPTOKEN",
                StatusCode::UNAUTHORIZED,
            ),
            (
                ProxyError::AgentChecksumMismatch {
                    observed: "blake3:00".to_string(),
                },
                "AGENT_CHECKSUM_MISMATCH",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::ManifestDrift {
                    server_uri: "mcp://x".to_string(),
                    expected: "a".to_string(),
                    observed: "b".to_string(),
                },
                "MANIFEST_DRIFT",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::UnpinnedMcpServer("mcp://x".to_string()),
                "UNPINNED_MCP_SERVER",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::EbdpRequired("shell:exec".to_string()),
                "EBDP_REQUIRED",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::EbdpReplay {
                    permit_id: "p1".to_string(),
                },
                "EBDP_REPLAY",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::EbdpSubstitution,
                "EBDP_SUBSTITUTION",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::EbdpInvalid("exp".to_string()),
                "EBDP_INVALID",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::TaintViolation("split".to_string()),
                "TAINT_VIOLATION",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::CheatCanaryHit {
                    canary_id: "c1".to_string(),
                    surface: "ToolArgs".to_string(),
                },
                "CHEAT_CANARY_HIT",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::SpendCapExceeded {
                    epoch_prefix: "0194b8f27c417e20".to_string(),
                    attempted_microusd: 200,
                    limit_microusd: 100,
                },
                "SPEND_CAP_EXCEEDED",
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                ProxyError::VelocityLimitExceeded {
                    scope: "agent",
                    kind: "requests",
                    epoch_prefix: "0194b8f27c417e20".to_string(),
                    retry_after_ms: 250,
                },
                "VELOCITY_LIMIT_EXCEEDED",
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                ProxyError::StaticKeyLeaked {
                    header: "authorization".to_string(),
                },
                "STATIC_KEY_LEAKED",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::MissingVaultCredential("openai".to_string()),
                "MISSING_VAULT_CREDENTIAL",
                StatusCode::BAD_GATEWAY,
            ),
            (
                ProxyError::BadRequest("bad".to_string()),
                "BAD_REQUEST",
                StatusCode::BAD_REQUEST,
            ),
            (
                ProxyError::UpstreamNotConfigured("none".to_string()),
                "UPSTREAM_NOT_CONFIGURED",
                StatusCode::BAD_GATEWAY,
            ),
            (
                ProxyError::UpstreamFailure("down".to_string()),
                "UPSTREAM_FAILURE",
                StatusCode::BAD_GATEWAY,
            ),
            (
                ProxyError::Canonicalization("jcs".to_string()),
                "CANONICALIZATION_ERROR",
                StatusCode::BAD_REQUEST,
            ),
            (
                ProxyError::Crypto("sig".to_string()),
                "CRYPTO_ERROR",
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                ProxyError::Uds("sock".to_string()),
                "UDS_ERROR",
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                ProxyError::SsrfBlocked("imds".to_string()),
                "SSRF_BLOCKED",
                StatusCode::FORBIDDEN,
            ),
            (
                ProxyError::AuditPersistenceFailure("enospc".to_string()),
                "AUDIT_PERSISTENCE_FAILURE",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ProxyError::Io("io".to_string()),
                "IO_ERROR",
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];

        for (err, expected_code, expected_status) in cases {
            assert_eq!(err.error_code(), expected_code);
            assert_eq!(err.http_status(), expected_status);
            assert_ne!(err.to_string(), "");
        }
    }
}
