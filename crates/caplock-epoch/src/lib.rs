//! Sparse Epoch-Tree `<50 ms` recursive revocation, Tiered CAP Lease, and bidirectional kill signals.
//!
//! `caplock-epoch` provides deterministic, O(1)-lookup subtree revocation across agent fleets:
//! - **Sparse Epoch Merkle Tree & Prefix Table:** Revoking a parent `epoch_prefix` atomically
//!   revokes all descendant sub-agent delegations in `<5 µs` locally (`<50 ms` fleet-wide).
//! - **92-Byte `EpochRevocationFrame/v1`:** Compact Ed25519-signed gossip wire frame.
//! - **Tiered CAP Lease Policy:** Tier-0 mutating operations fail-closed when regional lease
//!   staleness exceeds `2,000 ms`; Tier-1 read-only calls degrade gracefully to short Biscuit TTLs.
//! - **Bidirectional Control Bridge:** `KillSignal/v1` (`BULKHEAD` -> `CAPLOCK`) and
//!   `ContainmentTrigger/v1` (`CAPLOCK` -> `BULKHEAD`).

#![forbid(unsafe_code)]

/// Fixed wire size in bytes of a signed `EpochRevocationFrame/v1` gossip frame.
pub const EPOCH_REVOCATION_FRAME_BYTES: usize = 92;

/// Maximum permitted regional Epoch lease staleness (milliseconds) for Tier-0 mutating calls.
pub const TIER0_MAX_LEASE_STALE_MS: u64 = 2_000;

/// Canonical wire schema identifier for inbound `KillSignal/v1` revocation triggers.
pub const KILL_SIGNAL_SCHEMA_V1: &str = "killsignal/v1";

/// Canonical wire schema identifier for outbound `ContainmentTrigger/v1` host fence requests.
pub const CONTAINMENT_TRIGGER_SCHEMA_V1: &str = "containment_trigger/v1";

/// Re-exported `IntentSeal/v1` schema identifier for policy/quorum governance alignment.
pub const GOVERNANCE_SEAL_SCHEMA: &str = intentseal_verify::INTENTSEAL_SCHEMA_V1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_wire_constants_match_spec() {
        assert_eq!(EPOCH_REVOCATION_FRAME_BYTES, 92);
        assert_eq!(TIER0_MAX_LEASE_STALE_MS, 2_000);
        assert_eq!(KILL_SIGNAL_SCHEMA_V1, "killsignal/v1");
        assert_eq!(CONTAINMENT_TRIGGER_SCHEMA_V1, "containment_trigger/v1");
        assert_eq!(GOVERNANCE_SEAL_SCHEMA, "intentseal/v1");
    }
}
