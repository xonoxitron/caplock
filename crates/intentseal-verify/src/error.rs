//! Error types for `intentseal-verify`.

use alloc::string::String;
use thiserror::Error;

/// Errors returned during RFC 8785 JSON Canonicalization Scheme (JCS) encoding.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JcsError {
    /// Failed to serialize a Rust value into `serde_json::Value`.
    #[error("failed to convert value to JSON")]
    Serialize,
    /// Encountered a `NaN`, `+Inf`, or `-Inf` floating-point number (forbidden by RFC 8785).
    #[error("non-finite floating-point number is forbidden in RFC 8785 JCS")]
    NonFiniteNumber,
    /// Encountered an unsupported JSON numeric representation.
    #[error("unsupported JSON number representation")]
    UnsupportedNumber,
    /// JSON container nesting exceeded the hard stack-safety ceiling.
    #[error("JSON nesting depth exceeded maximum allowed limit ({0})")]
    MaxDepthExceeded(usize),
    /// JSON object emitted a duplicate property name during canonical serialization.
    #[error("duplicate JSON object key `{0}` is forbidden in canonical JCS")]
    DuplicateKey(String),
}

/// Errors returned during `IntentSeal/v1` verification, signing, or governance guard checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IntentSealError {
    /// Canonical JCS serialization failed.
    #[error("RFC 8785 JCS error: {0}")]
    Jcs(#[from] JcsError),
    /// Envelope `schema` field did not equal `"intentseal/v1"`.
    #[error("invalid IntentSeal schema: expected `intentseal/v1`, got `{0}`")]
    InvalidSchema(String),
    /// Envelope expiration timestamp is not strictly greater than issued-at timestamp.
    #[error("invalid timestamp window: exp ({exp}) must be strictly greater than iat ({iat})")]
    InvalidTimeWindow {
        /// Issued-at Unix timestamp (seconds).
        iat: u64,
        /// Expiration Unix timestamp (seconds).
        exp: u64,
    },
    /// Envelope is not yet valid at the supplied verification time (beyond allowed clock skew).
    #[error("IntentSeal not yet valid: now={now}, iat={iat}, max_skew={max_skew}")]
    NotYetValid {
        /// Verification Unix timestamp (seconds).
        now: u64,
        /// Issued-at Unix timestamp (seconds).
        iat: u64,
        /// Allowed clock skew (seconds).
        max_skew: u64,
    },
    /// Envelope has expired at the supplied verification time.
    #[error("IntentSeal expired: now={now}, exp={exp}")]
    Expired {
        /// Verification Unix timestamp (seconds).
        now: u64,
        /// Expiration Unix timestamp (seconds).
        exp: u64,
    },
    /// Target `relying_party_origin` did not match the expected origin.
    #[error("relying party origin mismatch: expected `{expected}`, got `{actual}`")]
    RelyingPartyOriginMismatch {
        /// Expected relying party origin.
        expected: String,
        /// Actual origin carried in the seal.
        actual: String,
    },
    /// Nonce was malformed or had fewer than 16 decoded bytes.
    #[error("invalid nonce: {0}")]
    InvalidNonce(String),
    /// `max_spend_usd` was non-finite or negative.
    #[error("invalid max_spend_usd constraint: must be finite and non-negative")]
    InvalidSpendCap,
    /// `target.constraint_digest` did not match `BLAKE3(JCS(constraints))`.
    #[error("constraint_digest mismatch: expected `{expected}`, got `{actual}`")]
    ConstraintDigestMismatch {
        /// Computed canonical BLAKE3 constraint digest.
        expected: String,
        /// Digest claimed in `target.constraint_digest`.
        actual: String,
    },
    /// Quorum threshold, participant count, or signer count violated protocol invariants.
    #[error("invalid quorum configuration: {0}")]
    InvalidQuorum(String),
    /// Duplicate signer DID detected in `quorum.signers`.
    #[error("duplicate signer DID in quorum: `{0}`")]
    DuplicateSigner(String),
    /// Action tier policy violated (e.g., missing OOB verification or single signer on `TIER_0_QUORUM`).
    #[error("tier policy violation: {0}")]
    TierPolicyViolation(String),
    /// Out-of-band device attestation failed validation (e.g., same-workstation host attestation).
    #[error("invalid out-of-band device attestation: {0}")]
    InvalidOobDeviceAttestation(String),
    /// Signature wire format was malformed or did not match the declared `QuorumScheme`.
    #[error("malformed signature encoding: {0}")]
    MalformedSignature(String),
    /// Key resolver could not locate a verifying key for a signer or FROST group.
    #[error("verifying key not found for `{0}`")]
    KeyNotFound(String),
    /// A resolved 32-byte key was not a valid compressed Ed25519 point.
    #[error("invalid Ed25519 verifying key for `{0}`")]
    InvalidVerifyingKey(String),
    /// Strict Ed25519 signature verification failed.
    #[error("cryptographic signature verification failed for `{0}`")]
    SignatureVerificationFailed(String),
    /// Top-level JSON structure of `IntentSealV1` was not a JSON object.
    #[error("IntentSeal serialization did not produce a JSON object")]
    MalformedEnvelopeObject,
    /// Approver exceeded the anti-fatigue weekly Tier-0 prompt ceiling.
    #[error(
        "Tier-0 prompt rate limit exceeded for `{approver}`: {used}/{limit} prompts in rolling window"
    )]
    PromptRateLimitExceeded {
        /// Approver DID that hit the prompt ceiling.
        approver: String,
        /// Number of prompts already recorded in the active rolling window.
        used: usize,
        /// Configured ceiling for the rolling window.
        limit: usize,
    },
    /// FROST threshold key generation or signing failed.
    #[error("FROST threshold signing error: {0}")]
    FrostError(String),
}
