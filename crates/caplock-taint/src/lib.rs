//! Dynamic `FIDES` `(C,I)` information-flow control (IFC) lattice and `LineageTaint/v1` codec.
//!
//! `caplock-taint` enforces deterministic confidentiality (`taint_C: u32`) and integrity
//! (`taint_I: u16`) tracking across agent contexts and tool boundaries, including:
//! - **Hard Context Split Invariant:** No single LLM context window may simultaneously hold
//!   `taint_C != 0` (`C = SECRET`) and `taint_I >= 0x0008` (`I = UNTRUSTED`).
//! - **Monotonic Sink Policies:** `Progent`-style deterministic sink rules and entropy caps.
//! - **16-Byte `X-Caplock-Lineage` Codec:** Fixed 32-character lowercase hex wire encoding
//!   with 12-bit SipHash-2-4 authentication for seamless `BULKHEAD` eBPF `TASK_STORAGE` handoff.

#![forbid(unsafe_code)]

/// Canonical HTTP/gRPC/MCP header carrying the 16-byte `LineageTaint/v1` payload as 32-char hex.
pub const LINEAGE_HEADER_NAME: &str = "X-Caplock-Lineage";

/// Fixed raw byte length of `LineageTaint/v1` (`8B epoch_prefix + 4B taint_C + 2B taint_I + 2B flags`).
pub const LINEAGE_BYTE_LEN: usize = 16;

/// Fixed lowercase hexadecimal character length of `X-Caplock-Lineage`.
pub const LINEAGE_HEX_LEN: usize = LINEAGE_BYTE_LEN * 2;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_wire_dimensions_match_spec() {
        assert_eq!(LINEAGE_HEADER_NAME, "X-Caplock-Lineage");
        assert_eq!(LINEAGE_BYTE_LEN, 16);
        assert_eq!(LINEAGE_HEX_LEN, 32);
    }
}
