//! Cross-OS async L7 MCP/HTTP2 enforcement proxy, Keyless LLM Broker, and passive `CHeaT` tripwire.
//!
//! `caplock-proxy` executes CAPLOCK's 7-step deterministic inline L7 enforcement pipeline
//! in pure user-space Rust with zero kernel drivers and zero runtime LLMs:
//! 1. SPIFFE/WIMSE workload identity & pinned MCP `tools/list` BLAKE3 verification.
//! 2. `<5 µs` Sparse Epoch-Tree revocation lookup + Tiered CAP Lease validation.
//! 3. `~0.05 ms` offline Biscuit-style capability attenuation check.
//! 4. `FIDES` `(C,I)` taint check, Hard Context Split enforcement, and 200-LoC passive `CHeaT`
//!    canary sensing (firing instant `<50 ms` revocation without ever serving fake state).
//! 5. Single-use `EBDP/v1` canonical call-hash verification and replay protection.
//! 6. Keyless LLM inference brokering (HSM/KMS key injection + USD/token/loop circuit breakers)
//!    and 16-byte `X-Caplock-Lineage` header stamping.
//! 7. Signed `in-toto`/OCSF `ActionReceipt/v1` forensic emission.

#![forbid(unsafe_code)]

/// Default local listen address for the CAPLOCK L7 MCP and Keyless LLM proxy.
pub const DEFAULT_PROXY_ADDR: &str = "127.0.0.1:8787";

/// Default local listen address for the Epoch control-plane and health listener.
pub const DEFAULT_CONTROL_ADDR: &str = "127.0.0.1:9091";

/// Runtime summary of the active wire protocol versions supported by `caplock-proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshProtocolSummary {
    /// `IntentSeal/v1` schema identifier.
    pub intent_seal_schema: &'static str,
    /// `EBDP/v1` schema identifier.
    pub ebdp_schema: &'static str,
    /// `LineageTaint/v1` HTTP/MCP header name.
    pub lineage_header: &'static str,
    /// Signed `EpochRevocationFrame/v1` wire length in bytes.
    pub revocation_frame_bytes: usize,
}

/// Returns the compiled protocol summary for this CAPLOCK proxy build.
#[must_use]
pub const fn protocol_summary() -> MeshProtocolSummary {
    MeshProtocolSummary {
        intent_seal_schema: intentseal_verify::INTENTSEAL_SCHEMA_V1,
        ebdp_schema: caplock_token::EBDP_SCHEMA_V1,
        lineage_header: caplock_taint::LINEAGE_HEADER_NAME,
        revocation_frame_bytes: caplock_epoch::EPOCH_REVOCATION_FRAME_BYTES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_protocol_summary_is_consistent() {
        let summary = protocol_summary();
        assert_eq!(summary.intent_seal_schema, "intentseal/v1");
        assert_eq!(summary.ebdp_schema, "caplock.ebdp/v1");
        assert_eq!(summary.lineage_header, "X-Caplock-Lineage");
        assert_eq!(summary.revocation_frame_bytes, 92);
    }
}
