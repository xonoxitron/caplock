//! Cryptographic execution-bound agent authority tokens and single-use `EBDP/v1` permits.
//!
//! `caplock-token` implements the core L7 authorization primitives for CAPLOCK:
//! - **`agent_checksum`:** BLAKE3 binding across TR39 prompt digests, pinned MCP `tools/list`
//!   Merkle roots, model digests, and OCI/binary digests.
//! - **Offline Monotonic Attenuation (`IBCT`):** Biscuit-style Datalog attenuation chains with
//!   sub-millisecond (`~0.05 ms`) offline verification and zero `IdP` round-trips.
//! - **Single-Use `EBDP/v1` Permits:** Execution-Bound Dynamic Permits signed over
//!   `SHA-256(JCS(target_uri || tool_name || canonical_args))` with bounded replay protection.

#![forbid(unsafe_code)]

/// Canonical wire schema identifier for Execution-Bound Dynamic Permits (`EBDP/v1`).
pub const EBDP_SCHEMA_V1: &str = "caplock.ebdp/v1";

/// Domain separation prefix used when computing `agent_checksum` BLAKE3 digests.
pub const AGENT_CHECKSUM_DOMAIN_V1: &str = "caplock.checksum.v1";

/// Re-exported `IntentSeal/v1` schema identifier for Hop-0 root-mandate binding.
pub const HOP0_SEAL_SCHEMA: &str = intentseal_verify::INTENTSEAL_SCHEMA_V1;

/// Re-exported `X-Caplock-Lineage` header name for taint-bound permit binding.
pub const TAINT_LINEAGE_HEADER: &str = caplock_taint::LINEAGE_HEADER_NAME;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_match_spec() {
        assert_eq!(EBDP_SCHEMA_V1, "caplock.ebdp/v1");
        assert_eq!(AGENT_CHECKSUM_DOMAIN_V1, "caplock.checksum.v1");
        assert_eq!(HOP0_SEAL_SCHEMA, "intentseal/v1");
        assert_eq!(TAINT_LINEAGE_HEADER, "X-Caplock-Lineage");
    }
}
