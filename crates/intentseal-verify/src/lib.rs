//! Minimal `#![no_std]` + `alloc` verifier for `IntentSeal/v1` envelopes.
//!
//! `intentseal-verify` forms the shared Hop-0 cryptographic root of trust across both
//! `CAPLOCK` (out-of-band agent mandates, Helpdesk MFA resets, backup/KMS quorums) and
//! `IRONFORGE` (build/CI file locks, `N`-PR security-boundary waivers, and human-anchored specs).
//!
//! # Security Invariants
//! - `#![no_std]` + `alloc` only: zero implicit host I/O or OS assumptions.
//! - `#![forbid(unsafe_code)]`: strictly memory-safe pure Rust.
//! - Strict RFC 8785 JCS canonicalization via `ryu-js` and `ed25519-dalek` `verify_strict`.
//! - Anti-fatigue governance guards (`PromptRateGuard`, OOB device separation, `BehavioralDeltaDetector`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod guards;
pub mod jcs;
pub mod signing;
pub mod types;
pub mod verify;

use alloc::string::String;

pub use error::{IntentSealError, JcsError};
pub use guards::{
    parse_oob_attestation, validate_oob_attestation, BehavioralDelta, BehavioralDeltaDetector,
    DeltaObservation, DeviceAttestationKind, OobDeviceAttestation, PromptQuotaStatus,
    PromptRateGuard, DEFAULT_PROMPT_WINDOW_SECS, MAX_WEEKLY_PROMPTS_PER_USER,
    MIN_OOB_EVIDENCE_HEX_LEN,
};
pub use jcs::{
    canonicalize_jcs, canonicalize_jcs_value, write_jcs_string_into, write_jcs_string_to,
    write_jcs_value_into, write_jcs_value_to, MAX_JCS_DEPTH,
};
pub use signing::{
    ed25519_verifying_key_from_seed, encode_ed25519_sig, sign_detached_ed25519_str,
    sign_ed25519_multisig, sign_ed25519_single, verify_detached_ed25519_str,
};
#[cfg(feature = "signing")]
pub use signing::{generate_frost_quorum_keys, sign_frost_quorum, FrostKeyset};
pub use types::{
    ActionTier, ActionType, Constraints, IntentSealV1, Quorum, QuorumScheme, Requester, Target,
    VerifiedSeal, INTENTSEAL_DOMAIN_SEP, INTENTSEAL_SCHEMA_V1,
};
pub use verify::{
    compute_constraint_digest, signing_jcs, signing_payload, verify_intent_seal,
    verify_intent_seal_with_origin, KeyResolver, StaticKeyResolver, VerifyOptions,
    DEFAULT_MAX_CLOCK_SKEW_SECS, ED25519_B64URL_LEN, MIN_NONCE_BYTES,
};

/// Returns the canonical `IntentSeal/v1` schema identifier as an owned `alloc::string::String`.
#[must_use]
pub fn schema_id() -> String {
    String::from(INTENTSEAL_SCHEMA_V1)
}

#[cfg(test)]
mod corner_case_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    const ALICE_SEED: [u8; 32] = [0x11; 32];
    const BOB_SEED: [u8; 32] = [0x22; 32];
    const ALICE_PK_HEX: &str = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    const BOB_PK_HEX: &str = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";
    const FROST_GROUP_PK_HEX: &str =
        "292a9edb3b62cbbefd5c99cfa5622e804ff1fb0fa57509b164b2024007535013";

    const GOLDEN_CONSTRAINTS_JCS: &str = r#"{"allowed_tools":["github:pull_request:comment","mcp://code-search/query"],"delta_summary_wysiwys":"NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite","forbidden_sinks":["github:release:publish","aws:iam:*","shell:exec"],"max_delegation_depth":3,"max_external_calls":150,"max_spend_usd":25,"ttl_sec":3600}"#;
    const GOLDEN_CONSTRAINT_DIGEST: &str =
        "blake3:952a1369979f1561185ec4bc0ebc8e98a0f1735b34f646231b169405154de685";
    const GOLDEN_NONCE: &str = "base64url:paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU";
    const GOLDEN_FROST_JCS: &str = r#"{"action_tier":"TIER_0_QUORUM","action_type":"IRONFORGE_BOUNDARY_WAIVER","behavioral_deltas":["NEW_AGENT_CHECKSUM_FIRST_SEEN","SPEND_CAP_2.5X_TEAM_MEDIAN"],"constraints":{"allowed_tools":["github:pull_request:comment","mcp://code-search/query"],"delta_summary_wysiwys":"NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite","forbidden_sinks":["github:release:publish","aws:iam:*","shell:exec"],"max_delegation_depth":3,"max_external_calls":150,"max_spend_usd":25,"ttl_sec":3600},"exp":1798234860,"iat":1798234800,"nonce":"base64url:paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU","quorum":{"oob_verified":true,"participants_n":3,"scheme":"FROST_ED25519_SHA512","signers":["did:caplock:acme:eng-alice","did:caplock:acme:sec-bob"],"threshold_m":2},"requester":{"device_attestation":"oob-ios-secure-enclave:9f3a88c1e0b24d77","sub":"did:caplock:acme:eng-alice"},"schema":"intentseal/v1","seal_id":"0194b8f2-7c41-7e20-9a11-4d3e8f2a901b","target":{"base_anchor_sha":"7c11e9a40f82b31d55e0123456789abcdef01234","build_trust_bundle_digest":"blake3:8d41c9e0b1a20000000000000000000000000000000000000000000000000001","constraint_digest":"blake3:952a1369979f1561185ec4bc0ebc8e98a0f1735b34f646231b169405154de685","relying_party_origin":"https://caplock-pdp.acme.internal","repo_uri":"git+https://github.com/acme/payments-api","resource_uri":"spiffe://acme.prod/ns/ci-agents/sa/pr-reviewer","target_commit_sha":"a94f82c1e099ab1234567890fedcba9876543210"}}"#;
    const GOLDEN_FROST_INPUT_BLAKE3: &str =
        "c8d0a9972dcaf55ec685359b244c0f2e1271db1bfd4479e43979f98ca7731260";
    const GOLDEN_FROST_SIG: &str = "frost-ed25519:base64url:ZMOx1vUdlHnP0ERnPxMF7v6fgl0LNMqHhxTc_pPMjr81iBuAGmtIY0krErlgfJCt-XUUF2pwm0x_HBRuA08KDQ";
    const GOLDEN_SINGLE_SIG: &str = "ed25519:base64url:34MS2PKH0Rl9as3CHkW522rW5bLMlozRmR-sJbeOgabAsMc10asg95x_xkzkc9I6zLOgMbLSqsjjROJyu3MwAw";
    const GOLDEN_MULTISIG_SIG: &str = "ed25519-multisig:base64url:84X1PM0gY2pvdhGS2xAcnhQqEsFghXLrjPNqyCJpjgALidSnfAfImOVOMCmLHPD_hLCDdE0lvQ3dbOq_muKVCw,base64url:7muMCc5T_I4oq078E3yMe3HwVuV1qxEmeXCU_L45EeWi8SvtEqkCsiTxlacwJ7fF_CPXTexrQ7Cpw-8czAp-Dg";

    fn decode_hex_32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out).expect("valid 32-byte hex");
        out
    }

    fn golden_constraints() -> Constraints {
        Constraints {
            delta_summary_wysiwys:
                "NEW TIER0_IAM edge /v2/refund -> arn:aws:iam::123456789012:role/LedgerWrite"
                    .to_string(),
            allowed_tools: vec![
                "github:pull_request:comment".to_string(),
                "mcp://code-search/query".to_string(),
            ],
            forbidden_sinks: vec![
                "github:release:publish".to_string(),
                "aws:iam:*".to_string(),
                "shell:exec".to_string(),
            ],
            max_delegation_depth: 3,
            max_spend_usd: 25.00,
            max_external_calls: 150,
            ttl_sec: 3600,
        }
    }

    fn golden_vector_1a() -> IntentSealV1 {
        IntentSealV1 {
            schema: INTENTSEAL_SCHEMA_V1.to_string(),
            seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
            action_tier: ActionTier::Tier0Quorum,
            action_type: ActionType::IronforgeBoundaryWaiver,
            requester: Requester {
                sub: "did:caplock:acme:eng-alice".to_string(),
                device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
            },
            target: Target {
                relying_party_origin: "https://caplock-pdp.acme.internal".to_string(),
                resource_uri: "spiffe://acme.prod/ns/ci-agents/sa/pr-reviewer".to_string(),
                repo_uri: Some("git+https://github.com/acme/payments-api".to_string()),
                base_anchor_sha: Some("7c11e9a40f82b31d55e0123456789abcdef01234".to_string()),
                target_commit_sha: Some("a94f82c1e099ab1234567890fedcba9876543210".to_string()),
                build_trust_bundle_digest: Some(
                    "blake3:8d41c9e0b1a20000000000000000000000000000000000000000000000000001"
                        .to_string(),
                ),
                constraint_digest: GOLDEN_CONSTRAINT_DIGEST.to_string(),
            },
            constraints: golden_constraints(),
            behavioral_deltas: vec![
                "NEW_AGENT_CHECKSUM_FIRST_SEEN".to_string(),
                "SPEND_CAP_2.5X_TEAM_MEDIAN".to_string(),
            ],
            quorum: Quorum {
                scheme: QuorumScheme::FrostEd25519Sha512,
                threshold_m: 2,
                participants_n: 3,
                signers: vec![
                    "did:caplock:acme:eng-alice".to_string(),
                    "did:caplock:acme:sec-bob".to_string(),
                ],
                oob_verified: true,
            },
            nonce: GOLDEN_NONCE.to_string(),
            iat: 1_798_234_800,
            exp: 1_798_234_860,
            sig: GOLDEN_FROST_SIG.to_string(),
            rekor_log_index: Some(491_827_341),
        }
    }

    fn golden_resolver() -> StaticKeyResolver {
        let mut r = StaticKeyResolver::new();
        r.insert_signer("did:caplock:acme:eng-alice", decode_hex_32(ALICE_PK_HEX));
        r.insert_signer("did:caplock:acme:sec-bob", decode_hex_32(BOB_PK_HEX));
        r.set_default_frost_group_key(decode_hex_32(FROST_GROUP_PK_HEX));
        r
    }

    #[test]
    fn schema_identifier_matches_spec() {
        assert_eq!(schema_id(), "intentseal/v1");
        assert_eq!(MAX_WEEKLY_PROMPTS_PER_USER, 5);
        assert_eq!(
            hex::encode(ed25519_verifying_key_from_seed(&ALICE_SEED)),
            ALICE_PK_HEX
        );
        assert_eq!(
            hex::encode(ed25519_verifying_key_from_seed(&BOB_SEED)),
            BOB_PK_HEX
        );
    }

    #[test]
    fn golden_constraints_jcs_and_digest() {
        let constraints = golden_constraints();
        let jcs = canonicalize_jcs(&constraints).expect("jcs");
        assert_eq!(jcs, GOLDEN_CONSTRAINTS_JCS);
        let digest = compute_constraint_digest(&constraints).expect("digest");
        assert_eq!(digest, GOLDEN_CONSTRAINT_DIGEST);
    }

    #[test]
    fn jcs_utf16_key_sort_and_negative_zero() {
        // RFC 8785 §3.2.3: U+E000 (0xE000) sorts AFTER U+1F600 (surrogate pair 0xD83D 0xDE00)!
        let json: serde_json::Value = serde_json::json!({
            "\u{E000}": 1,
            "\u{1F600}": 2,
            "neg_zero": -0.0_f64,
            "int_float": 25.0_f64
        });
        let jcs = canonicalize_jcs_value(&json).expect("jcs");
        assert_eq!(
            jcs,
            "{\"int_float\":25,\"neg_zero\":0,\"\u{1F600}\":2,\"\u{E000}\":1}"
        );
    }

    #[test]
    fn golden_vector_1a_frost_and_rekor_invariance() {
        let mut seal = golden_vector_1a();
        let jcs = signing_jcs(&seal).expect("signing jcs");
        assert_eq!(jcs, GOLDEN_FROST_JCS);

        let payload = signing_payload(&seal).expect("payload");
        assert_eq!(
            hex::encode(blake3::hash(&payload).as_bytes()),
            GOLDEN_FROST_INPUT_BLAKE3
        );

        let resolver = golden_resolver();
        let opts = VerifyOptions {
            now_unix_sec: Some(1_798_234_830),
            max_clock_skew_sec: 30,
            expected_relying_party_origin: Some("https://caplock-pdp.acme.internal"),
        };

        let verified_with_rekor = verify_intent_seal(&seal, &resolver, &opts).expect("verify 1a");
        assert_eq!(
            verified_with_rekor.signing_input_blake3,
            GOLDEN_FROST_INPUT_BLAKE3
        );
        assert_eq!(verified_with_rekor.rekor_log_index, Some(491_827_341));

        // Rekor invariance: removing rekor_log_index MUST still verify with the exact same sig.
        seal.rekor_log_index = None;
        let verified_without_rekor =
            verify_intent_seal(&seal, &resolver, &opts).expect("rekor invariance");
        assert_eq!(verified_without_rekor.rekor_log_index, None);
    }

    #[test]
    fn golden_vector_1b_ed25519_single_verify_and_sign() {
        let mut seal = golden_vector_1a();
        seal.action_tier = ActionTier::Tier0SingleOob;
        seal.action_type = ActionType::MintHop0AgentMandate;
        seal.quorum = Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec!["did:caplock:acme:eng-alice".to_string()],
            oob_verified: true,
        };
        seal.rekor_log_index = None;
        seal.sig.clear();

        sign_ed25519_single(&mut seal, &ALICE_SEED).expect("sign 1b");
        assert_eq!(seal.sig, GOLDEN_SINGLE_SIG);

        let resolver = golden_resolver();
        let opts = VerifyOptions {
            now_unix_sec: Some(1_798_234_820),
            ..VerifyOptions::default()
        };
        let verified = verify_intent_seal(&seal, &resolver, &opts).expect("verify 1b");
        assert_eq!(verified.scheme, QuorumScheme::Ed25519Single);
    }

    #[test]
    fn golden_vector_1c_ed25519_threshold_multisig_verify_and_sign() {
        let mut seal = golden_vector_1a();
        seal.quorum.scheme = QuorumScheme::Ed25519ThresholdMultisig;
        seal.sig.clear();

        sign_ed25519_multisig(&mut seal, &[ALICE_SEED, BOB_SEED]).expect("sign 1c");
        assert_eq!(seal.sig, GOLDEN_MULTISIG_SIG);

        let resolver = golden_resolver();
        let opts = VerifyOptions {
            now_unix_sec: Some(1_798_234_820),
            ..VerifyOptions::default()
        };
        let verified = verify_intent_seal(&seal, &resolver, &opts).expect("verify 1c");
        assert_eq!(verified.scheme, QuorumScheme::Ed25519ThresholdMultisig);
    }

    #[cfg(feature = "signing")]
    #[test]
    fn live_frost_2of3_keygen_and_signing_roundtrip() {
        use rand_chacha::rand_core::SeedableRng as _;
        use rand_chacha::ChaCha20Rng;

        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let keyset = generate_frost_quorum_keys(3, 2, &mut rng).expect("frost keygen");
        assert_eq!(hex::encode(keyset.group_verifying_key), FROST_GROUP_PK_HEX);

        let mut seal = golden_vector_1a();
        seal.sig.clear();
        sign_frost_quorum(&mut seal, &keyset, &[1, 2], &mut rng).expect("frost sign");
        assert!(seal.sig.starts_with("frost-ed25519:base64url:"));

        let resolver = golden_resolver();
        let verified = verify_intent_seal(&seal, &resolver, &VerifyOptions::default())
            .expect("verify live frost");
        assert_eq!(verified.scheme, QuorumScheme::FrostEd25519Sha512);
    }

    #[test]
    fn negative_checks_tamper_expiry_origin_digest_quorum_oob() {
        let resolver = golden_resolver();
        let base = golden_vector_1a();

        // Tampered spend cap fails constraint_digest before crypto
        let mut tampered_digest = base.clone();
        tampered_digest.constraints.max_spend_usd = 250.0;
        assert!(matches!(
            verify_intent_seal(&tampered_digest, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::ConstraintDigestMismatch { .. })
        ));

        // Tampered seal_id fails strict signature verification
        let mut tampered_id = base.clone();
        tampered_id.seal_id = "0194b8f2-7c41-7e20-9a11-4d3e8f2a901c".to_string();
        assert!(matches!(
            verify_intent_seal(&tampered_id, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::SignatureVerificationFailed(_))
        ));

        // Expired seal rejected
        let expired_opts = VerifyOptions {
            now_unix_sec: Some(base.exp + 1),
            ..VerifyOptions::default()
        };
        assert!(matches!(
            verify_intent_seal(&base, &resolver, &expired_opts),
            Err(IntentSealError::Expired { .. })
        ));

        // Wrong relying party origin rejected
        let wrong_origin = VerifyOptions {
            expected_relying_party_origin: Some("https://evil.example.com"),
            ..VerifyOptions::default()
        };
        assert!(matches!(
            verify_intent_seal(&base, &resolver, &wrong_origin),
            Err(IntentSealError::RelyingPartyOriginMismatch { .. })
        ));

        // Duplicate signer rejected
        let mut dup = base.clone();
        dup.quorum.signers = vec![
            "did:caplock:acme:eng-alice".to_string(),
            "did:caplock:acme:eng-alice".to_string(),
        ];
        assert!(matches!(
            verify_intent_seal(&dup, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::DuplicateSigner(_))
        ));

        // Same-workstation attestation rejected when oob_verified == true
        let mut host_tpm = base.clone();
        host_tpm.requester.device_attestation = "host-tpm:9f3a88c1e0b24d77".to_string();
        assert!(matches!(
            verify_intent_seal(&host_tpm, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidOobDeviceAttestation(_))
        ));

        // TIER_0_QUORUM without OOB rejected
        let mut no_oob = base;
        no_oob.quorum.oob_verified = false;
        assert!(matches!(
            verify_intent_seal(&no_oob, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::TierPolicyViolation(_))
        ));
    }

    #[test]
    fn prompt_rate_guard_enforces_five_per_week_ceiling() {
        let mut guard = PromptRateGuard::new();
        let approver = "did:caplock:acme:eng-alice";
        let t0 = 1_798_000_000_u64;

        for i in 0..5_u64 {
            let status = guard
                .check_and_record(approver, t0 + i * 3600)
                .expect("within <=5/wk ceiling");
            assert_eq!(status.used, usize::try_from(i + 1).expect("fits"));
            assert_eq!(status.remaining, usize::try_from(4 - i).expect("fits"));
        }

        // 6th prompt in same week MUST be rejected
        assert!(matches!(
            guard.check_and_record(approver, t0 + 5 * 3600),
            Err(IntentSealError::PromptRateLimitExceeded {
                used: 5,
                limit: 5,
                ..
            })
        ));

        // After rolling 7-day window expires past t0, new prompt succeeds
        let next_week = t0 + DEFAULT_PROMPT_WINDOW_SECS + 1;
        let status = guard
            .check_and_record(approver, next_week)
            .expect("slot reclaimed after 7 days");
        assert_eq!(status.used, 5);
        assert_eq!(status.remaining, 0);
    }

    #[test]
    fn behavioral_delta_detector_flags_first_seen_checksum_and_spend_spike() {
        let mut detector = BehavioralDeltaDetector::new();
        let baseline_tools = vec!["github:pull_request:comment".to_string()];
        let baseline = DeltaObservation {
            agent_checksum: Some("blake3:old0000"),
            relying_party_origin: "https://caplock-pdp.acme.internal",
            allowed_tools: &baseline_tools,
            max_spend_usd: 10.0,
            max_delegation_depth: 2,
            max_external_calls: 50,
        };
        detector.record_approved(&baseline);
        detector.record_approved(&baseline);

        let seal = golden_vector_1a();
        let deltas = detector.evaluate_seal(&seal, Some("blake3:new9999"));
        let codes: alloc::vec::Vec<String> =
            deltas.iter().map(BehavioralDelta::banner_code).collect();

        assert!(codes.iter().any(|c| c == "NEW_AGENT_CHECKSUM_FIRST_SEEN"));
        assert!(codes.iter().any(|c| c == "SPEND_CAP_2.5X_TEAM_MEDIAN"));
        assert!(codes
            .iter()
            .any(|c| c == "NEW_TOOL_SCOPE:mcp://code-search/query"));
        assert!(codes.iter().any(|c| c == "DELEGATION_DEPTH_EXPANSION"));
        assert!(codes.iter().any(|c| c == "EXTERNAL_CALL_CAP_SPIKE"));
    }

    #[test]
    fn constraint_digest_alias_deserialization() {
        // Verify tolerant deserialization of legacy plural "constraints_digest" alias
        let raw = r#"{
            "relying_party_origin": "https://caplock-pdp.acme.internal",
            "resource_uri": "spiffe://acme.prod/ns/ci/sa/a",
            "constraints_digest": "blake3:952a1369979f1561185ec4bc0ebc8e98a0f1735b34f646231b169405154de685"
        }"#;
        let parsed: Target = serde_json::from_str(raw).expect("alias deserialize");
        assert_eq!(parsed.constraint_digest, GOLDEN_CONSTRAINT_DIGEST);
        let serialized = canonicalize_jcs(&parsed).expect("serialize");
        assert!(serialized.contains("\"constraint_digest\":"));
        assert!(!serialized.contains("\"constraints_digest\":"));
    }

    #[test]
    fn caplock_policy_update_action_type_roundtrip_and_verify() {
        let mut seal = golden_vector_1a();
        seal.action_tier = ActionTier::Tier0SingleOob;
        seal.action_type = ActionType::CaplockPolicyUpdate;
        seal.target.resource_uri = "spiffe://acme.prod/ns/sec/sa/caplock-proxy".to_string();
        seal.target.target_commit_sha = Some(
            "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        );
        seal.quorum = Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec!["did:caplock:acme:eng-alice".to_string()],
            oob_verified: true,
        };
        seal.rekor_log_index = None;
        seal.sig.clear();

        sign_ed25519_single(&mut seal, &ALICE_SEED).expect("sign policy update");
        let jcs = signing_jcs(&seal).expect("jcs");
        assert!(jcs.contains("\"action_type\":\"CAPLOCK_POLICY_UPDATE\""));

        let resolver = golden_resolver();
        let verified = verify_intent_seal_with_origin(
            &seal,
            &resolver,
            Some(1_798_234_830),
            30,
            Some("https://caplock-pdp.acme.internal"),
        )
        .expect("verify policy update");
        assert_eq!(verified.action_type, ActionType::CaplockPolicyUpdate);
    }

    #[test]
    fn stack_sig_decode_rejects_bad_lengths_and_non_canonical_padding() {
        let mut seal = golden_vector_1a();
        seal.action_tier = ActionTier::Tier0SingleOob;
        seal.quorum = Quorum {
            scheme: QuorumScheme::Ed25519Single,
            threshold_m: 1,
            participants_n: 1,
            signers: vec!["did:caplock:acme:eng-alice".to_string()],
            oob_verified: true,
        };
        let resolver = golden_resolver();

        // 85-char truncated base64url
        seal.sig = format!("ed25519:base64url:{}", "A".repeat(85));
        assert!(matches!(
            verify_intent_seal(&seal, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::MalformedSignature(_))
        ));

        // 86-char string with non-zero trailing bits in last base64url char ('B' has bit 0 set)
        seal.sig = format!("ed25519:base64url:{}B", "A".repeat(85));
        assert!(matches!(
            verify_intent_seal(&seal, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::MalformedSignature(_))
        ));

        // Invalid base64url char ('!' inside 86 chars)
        seal.sig = format!("ed25519:base64url:{}!", "A".repeat(85));
        assert!(matches!(
            verify_intent_seal(&seal, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::MalformedSignature(_))
        ));
    }

    #[test]
    fn write_jcs_value_into_and_string_into_append_cleanly() {
        let mut buf = String::from("prefix:");
        write_jcs_string_into("hello \"world\"\n\t\u{0001}🚀\\end", &mut buf);
        assert_eq!(buf, "prefix:\"hello \\\"world\\\"\\n\\t\\u0001🚀\\\\end\"");

        let mut val_buf = String::from("caplock.ebdp/v1\0");
        let val = serde_json::json!({"z": 1, "a": [true, -0.0_f64, "ok"]});
        write_jcs_value_into(&val, &mut val_buf).expect("write_jcs_value_into");
        assert_eq!(val_buf, "caplock.ebdp/v1\0{\"a\":[true,0,\"ok\"],\"z\":1}");
    }
}
