//! Error types for `caplock-taint` (`FIDES` lattice, `TaintPdp`, and `LineageTaint/v1`).

use thiserror::Error;

/// Errors returned during `FIDES` `(C,I)` taint lattice, Hard Context Split, or `TaintPdp` checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TaintError {
    /// Hard Context Split invariant violated: a single context held both `C != 0` and `I_UNTRUSTED`.
    #[error(
        "hard context split violation: simultaneous C=SECRET (0x{taint_c:08x}) and I=UNTRUSTED (0x{taint_i:04x})"
    )]
    HardContextSplitViolation {
        /// Confidentiality compartment bitmask.
        taint_c: u32,
        /// Integrity level bitmask.
        taint_i: u16,
    },
    /// Flow already carries explicit `TAINT_I_VIOLATION` poison flag.
    #[error("taint flow is poisoned with TAINT_I_VIOLATION (0x{taint_i:04x})")]
    FlowPoisoned {
        /// Observed integrity bitmask.
        taint_i: u16,
    },
    /// Attempted to ingest untrusted data into a `PrivilegedPlanner` context window.
    #[error("privileged planner context `{context_id}` refused untrusted data (taint_i=0x{taint_i:04x})")]
    UntrustedDataInPrivilegedContext {
        /// Context window identifier.
        context_id: String,
        /// Integrity bitmask of rejected input.
        taint_i: u16,
    },
    /// Attempted to ingest confidential secret data into an `UntrustedWorker` context window.
    #[error(
        "untrusted worker context `{context_id}` refused secret data (taint_c=0x{taint_c:08x})"
    )]
    SecretDataInUntrustedWorker {
        /// Context window identifier.
        context_id: String,
        /// Confidentiality bitmask of rejected input.
        taint_c: u32,
    },
    /// Tool or sink is not registered in the fail-closed `TaintPdp`.
    #[error("fail-closed: no Progent policy rule registered for tool `{tool}` -> sink `{sink}`")]
    UnknownSinkDenied {
        /// Invoked tool identifier.
        tool: String,
        /// Target sink URI.
        sink: String,
    },
    /// Confidential secret compartment(s) attempted to flow into an unauthorized or untrusted sink.
    #[error(
        "secret exfiltration blocked on `{tool}` -> `{sink}`: disallowed confidentiality bits 0x{leaked_compartments:08x}"
    )]
    SecretExfiltrationBlocked {
        /// Invoked tool identifier.
        tool: String,
        /// Target sink URI.
        sink: String,
        /// Disallowed `taint_c` compartment bits.
        leaked_compartments: u32,
    },
    /// Untrusted or insufficiently trusted flow attempted to invoke a privileged tool (APEX/MCPTox pivot).
    #[error(
        "untrusted taint invocation blocked on `{tool}` -> `{sink}` (taint_i=0x{taint_i:04x})"
    )]
    UntrustedInvocationBlocked {
        /// Invoked tool identifier.
        tool: String,
        /// Target sink URI.
        sink: String,
        /// Observed integrity bitmask.
        taint_i: u16,
    },
    /// Referenced declassifier ID is unknown or does not authorize the requested label transition.
    #[error("declassifier `{declassifier_id}` denied flow: {reason}")]
    DeclassifierDenied {
        /// Referenced declassifier ID.
        declassifier_id: String,
        /// Reason for denial.
        reason: String,
    },
    /// Session call count cap enforced by a `ProgentRule` or `DeclassifierRule` was exceeded.
    #[error("session call cap exceeded for `{scope}`: limit is {limit} calls")]
    SessionCallCapExceeded {
        /// Rule or declassifier scope.
        scope: String,
        /// Maximum permitted calls per session.
        limit: u32,
    },
    /// Payload size cap enforced by a `ProgentRule` or `DeclassifierRule` was exceeded.
    #[error("payload byte cap exceeded for `{scope}`: {actual} > {limit} bytes")]
    PayloadCapExceeded {
        /// Rule or declassifier scope.
        scope: String,
        /// Observed payload size in bytes.
        actual: usize,
        /// Configured byte cap.
        limit: usize,
    },
    /// Attempted to widen a policy rule when monotonic narrowing was required.
    #[error("non-monotonic policy mutation rejected for `{tool_pattern}`: {reason}")]
    NonMonotonicPolicy {
        /// Tool pattern being updated.
        tool_pattern: String,
        /// Explanation of why the update widened permissions.
        reason: String,
    },
}

/// Errors returned while decoding or verifying 16-byte `X-Caplock-Lineage` carriers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LineageError {
    /// Hex string was not strictly 32 lowercase ASCII hexadecimal characters `[0-9a-f]{32}`.
    #[error("invalid X-Caplock-Lineage hex format: expected exact 32 lowercase hex chars")]
    InvalidHexFormat,
    /// 12-bit truncated SipHash-2-4 MAC did not match the node-local SPIFFE session key.
    #[error("X-Caplock-Lineage SipHash-2-4 MAC verification failed (possible forgery)")]
    InvalidMac,
    /// Required `caplock-lineage` member was absent from a W3C `baggage` header.
    #[error("W3C baggage header does not contain a `caplock-lineage` member")]
    MissingBaggageMember,
    /// W3C `baggage` header contained multiple `caplock-lineage` members (fail-closed against smuggling).
    #[error("W3C baggage header contains duplicate `caplock-lineage` members")]
    DuplicateBaggageMember,
    /// Environment variable string did not begin with `CAPLOCK_LINEAGE=`.
    #[error("expected `CAPLOCK_LINEAGE=<32-hex>` environment entry")]
    InvalidEnvEntry,
}
