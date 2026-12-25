//! Minimal `#![no_std]` + `alloc` verifier for `IntentSeal/v1` envelopes.
//!
//! `intentseal-verify` forms the shared Hop-0 cryptographic root of trust across both
//! `CAPLOCK` (out-of-band agent mandates, Helpdesk MFA resets, backup/KMS quorums) and
//! `IRONFORGE` (build/CI file locks, `N`-PR security-boundary waivers, and human-anchored specs).
//!
//! # Security Invariants
//! - `#![no_std]` + `alloc` only: zero implicit host I/O or OS assumptions.
//! - `#![forbid(unsafe_code)]`: strictly memory-safe pure Rust.
//! - Zero runtime LLMs: strictly deterministic RFC 8785 JCS and FIDO2/FROST Ed25519 verification.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;

/// Canonical wire schema identifier for `IntentSeal/v1` envelopes.
pub const INTENTSEAL_SCHEMA_V1: &str = "intentseal/v1";

/// Hard upper bound on out-of-band Tier-0 human signing prompts per approver per week.
pub const MAX_WEEKLY_PROMPTS_PER_USER: u8 = 5;

/// Returns the canonical `IntentSeal/v1` schema identifier as an owned `alloc::string::String`.
#[must_use]
pub fn schema_id() -> String {
    String::from(INTENTSEAL_SCHEMA_V1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_identifier_matches_spec() {
        assert_eq!(schema_id(), "intentseal/v1");
        assert_eq!(MAX_WEEKLY_PROMPTS_PER_USER, 5);
    }
}
