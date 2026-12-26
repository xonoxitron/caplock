//! Exhaustive Pass 2 corner-case tests for `intentseal-verify` (`#![no_std]` + `alloc`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::ser::{SerializeMap, SerializeStruct};
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use crate::{
    canonicalize_jcs, canonicalize_jcs_value, compute_constraint_digest,
    ed25519_verifying_key_from_seed, encode_ed25519_sig, parse_oob_attestation,
    sign_detached_ed25519_str, sign_ed25519_multisig, sign_ed25519_single, signing_jcs,
    validate_oob_attestation, verify_detached_ed25519_str, verify_intent_seal,
    verify_intent_seal_with_origin, ActionTier, ActionType, BehavioralDelta,
    BehavioralDeltaDetector, Constraints, DeltaObservation, DeviceAttestationKind, IntentSealError,
    IntentSealV1, JcsError, PromptRateGuard, Quorum, QuorumScheme, Requester, StaticKeyResolver,
    Target, VerifyOptions, DEFAULT_PROMPT_WINDOW_SECS, INTENTSEAL_DOMAIN_SEP, INTENTSEAL_SCHEMA_V1,
    MAX_JCS_DEPTH,
};

const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const SEED_C: [u8; 32] = [0x33; 32];

fn make_base_constraints() -> Constraints {
    Constraints {
        delta_summary_wysiwys: "test wysiwys".to_string(),
        allowed_tools: vec!["mcp://search/query".to_string()],
        forbidden_sinks: vec!["shell:exec".to_string()],
        max_delegation_depth: 2,
        max_spend_usd: 10.0,
        max_external_calls: 50,
        ttl_sec: 300,
    }
}

fn make_multisig_seal() -> IntentSealV1 {
    let constraints = make_base_constraints();
    let digest = compute_constraint_digest(&constraints).expect("digest");
    let mut seal = IntentSealV1 {
        schema: INTENTSEAL_SCHEMA_V1.to_string(),
        seal_id: "0194b8f2-7c41-7e20-9a11-4d3e8f2a901b".to_string(),
        action_tier: ActionTier::Tier0Quorum,
        action_type: ActionType::MintHop0AgentMandate,
        requester: Requester {
            sub: "did:caplock:acme:alice".to_string(),
            device_attestation: "oob-ios-secure-enclave:9f3a88c1e0b24d77".to_string(),
        },
        target: Target {
            relying_party_origin: "https://caplock-pdp.acme.internal".to_string(),
            resource_uri: "spiffe://acme.prod/ns/agents/sa/worker".to_string(),
            repo_uri: None,
            base_anchor_sha: None,
            target_commit_sha: None,
            build_trust_bundle_digest: None,
            constraint_digest: digest,
        },
        constraints,
        behavioral_deltas: vec![],
        quorum: Quorum {
            scheme: QuorumScheme::Ed25519ThresholdMultisig,
            threshold_m: 2,
            participants_n: 3,
            signers: vec![
                "did:caplock:acme:alice".to_string(),
                "did:caplock:acme:bob".to_string(),
            ],
            oob_verified: true,
        },
        nonce: format!("base64url:{}", URL_SAFE_NO_PAD.encode([0xAA_u8; 24])),
        iat: 1_700_000_000,
        exp: 1_700_000_300,
        sig: String::new(),
        rekor_log_index: None,
    };
    sign_ed25519_multisig(&mut seal, &[SEED_A, SEED_B]).expect("sign multisig");
    seal
}

fn make_single_seal() -> IntentSealV1 {
    let mut seal = make_multisig_seal();
    seal.action_tier = ActionTier::Tier0SingleOob;
    seal.quorum = Quorum {
        scheme: QuorumScheme::Ed25519Single,
        threshold_m: 1,
        participants_n: 1,
        signers: vec!["did:caplock:acme:alice".to_string()],
        oob_verified: true,
    };
    seal.sig.clear();
    sign_ed25519_single(&mut seal, &SEED_A).expect("sign single");
    seal
}

fn make_resolver() -> StaticKeyResolver {
    let mut r = StaticKeyResolver::new();
    r.insert_signer(
        "did:caplock:acme:alice",
        ed25519_verifying_key_from_seed(&SEED_A),
    );
    r.insert_signer(
        "did:caplock:acme:bob",
        ed25519_verifying_key_from_seed(&SEED_B),
    );
    r.insert_signer(
        "did:caplock:acme:carol",
        ed25519_verifying_key_from_seed(&SEED_C),
    );
    r
}

// =========================================================================
// 1. RFC 8785 JCS Edge Cases
// =========================================================================

#[test]
fn jcs_negative_zero_and_non_finite_floats() {
    assert_eq!(canonicalize_jcs(&(-0.0_f64)).expect("neg zero f64"), "0");
    assert_eq!(canonicalize_jcs(&(-0.0_f32)).expect("neg zero f32"), "0");
    assert_eq!(canonicalize_jcs(&0.0_f64).expect("pos zero f64"), "0");

    let parsed_neg_zero: Value = serde_json::from_str("-0.0").expect("parse -0.0");
    assert_eq!(canonicalize_jcs_value(&parsed_neg_zero).expect("jcs"), "0");
    let parsed_neg_int_zero: Value = serde_json::from_str("-0").expect("parse -0");
    assert_eq!(
        canonicalize_jcs_value(&parsed_neg_int_zero).expect("jcs"),
        "0"
    );

    // Non-finite floats MUST be rejected (never coerced to "null")!
    for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(
            canonicalize_jcs(&non_finite),
            Err(JcsError::NonFiniteNumber)
        );
        let nested = vec![non_finite];
        assert_eq!(canonicalize_jcs(&nested), Err(JcsError::NonFiniteNumber));
    }
    for non_finite_f32 in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert_eq!(
            canonicalize_jcs(&non_finite_f32),
            Err(JcsError::NonFiniteNumber)
        );
    }

    // Constraints & IntentSealV1 with NaN/Inf spend cap MUST fail JCS (never hash "null")!
    let mut bad_constraints = make_base_constraints();
    bad_constraints.max_spend_usd = f64::NAN;
    assert_eq!(
        compute_constraint_digest(&bad_constraints),
        Err(IntentSealError::Jcs(JcsError::NonFiniteNumber))
    );
    let mut bad_seal = make_single_seal();
    bad_seal.constraints.max_spend_usd = f64::INFINITY;
    assert_eq!(
        signing_jcs(&bad_seal),
        Err(IntentSealError::Jcs(JcsError::NonFiniteNumber))
    );
}

#[test]
fn jcs_utf16_code_unit_key_ordering_rfc8785_3_2_3() {
    // Critical RFC 8785 §3.2.3 trap:
    // In UTF-8 bytes: U+E000 (EE 80 80) < U+10000 (F0 90 80 80)
    // In UTF-16 code units: U+10000 (D800 DC00) < U+E000 (E000)!
    let mut map = Map::new();
    map.insert("\u{E000}".to_string(), Value::from("e000"));
    map.insert("\u{10000}".to_string(), Value::from("10000"));
    let jcs = canonicalize_jcs_value(&Value::Object(map)).expect("jcs");
    assert_eq!(jcs, "{\"\u{10000}\":\"10000\",\"\u{E000}\":\"e000\"}");

    // Full RFC 8785 §3.2.3 sorting table + supplementary surrogates
    let mut full = Map::new();
    full.insert("\u{FB33}".to_string(), Value::from(9));
    full.insert("\u{E000}".to_string(), Value::from(8));
    full.insert("\u{10FFFF}".to_string(), Value::from(7));
    full.insert("\u{1F600}".to_string(), Value::from(6));
    full.insert("\u{10000}".to_string(), Value::from(5));
    full.insert("\u{20AC}".to_string(), Value::from(4));
    full.insert("\u{00F6}".to_string(), Value::from(3));
    full.insert("\u{0080}".to_string(), Value::from(2));
    full.insert("1".to_string(), Value::from(1));
    full.insert("\r".to_string(), Value::from(0));

    let ordered = canonicalize_jcs_value(&Value::Object(full)).expect("full utf16 sort");
    assert_eq!(
        ordered,
        "{\"\\r\":0,\"1\":1,\"\u{0080}\":2,\"\u{00F6}\":3,\"\u{20AC}\":4,\"\u{10000}\":5,\"\u{1F600}\":6,\"\u{10FFFF}\":7,\"\u{E000}\":8,\"\u{FB33}\":9}"
    );
}

#[test]
fn jcs_deep_nesting_exact_boundary_and_stack_safety() {
    fn build_nested_arrays(depth: usize) -> Value {
        let mut cur = Value::from(1);
        for _ in 0..depth {
            cur = Value::Array(vec![cur]);
        }
        cur
    }

    fn build_nested_objects(depth: usize) -> Value {
        let mut cur = Value::Null;
        for _ in 0..depth {
            let mut m = Map::new();
            m.insert("a".to_string(), cur);
            cur = Value::Object(m);
        }
        cur
    }

    // Exact MAX_JCS_DEPTH (128) succeeds for both arrays & objects via both APIs
    let arr_ok = build_nested_arrays(MAX_JCS_DEPTH);
    assert!(canonicalize_jcs_value(&arr_ok).is_ok());
    assert!(canonicalize_jcs(&arr_ok).is_ok());

    let obj_ok = build_nested_objects(MAX_JCS_DEPTH);
    assert!(canonicalize_jcs_value(&obj_ok).is_ok());
    assert!(canonicalize_jcs(&obj_ok).is_ok());

    // Exact MAX_JCS_DEPTH + 1 (129) MUST fail closed
    let arr_too_deep = build_nested_arrays(MAX_JCS_DEPTH + 1);
    assert_eq!(
        canonicalize_jcs_value(&arr_too_deep),
        Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))
    );
    assert_eq!(
        canonicalize_jcs(&arr_too_deep),
        Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))
    );

    let obj_too_deep = build_nested_objects(MAX_JCS_DEPTH + 1);
    assert_eq!(
        canonicalize_jcs_value(&obj_too_deep),
        Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))
    );
    assert_eq!(
        canonicalize_jcs(&obj_too_deep),
        Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))
    );

    // Deeper (256) safely rejects without stack overflow
    let very_deep = build_nested_arrays(256);
    assert_eq!(
        canonicalize_jcs_value(&very_deep),
        Err(JcsError::MaxDepthExceeded(MAX_JCS_DEPTH))
    );
}

#[test]
fn jcs_empty_containers_and_all_control_char_escapes() {
    assert_eq!(
        canonicalize_jcs_value(&Value::Array(vec![])).expect("[]"),
        "[]"
    );
    assert_eq!(
        canonicalize_jcs_value(&Value::Object(Map::new())).expect("{}"),
        "{}"
    );
    assert_eq!(canonicalize_jcs(&"").expect("empty str"), "\"\"");
    assert_eq!(
        canonicalize_jcs(&Option::<u32>::None).expect("null"),
        "null"
    );
    assert_eq!(canonicalize_jcs(&true).expect("true"), "true");
    assert_eq!(canonicalize_jcs(&false).expect("false"), "false");

    // Exhaustively test every control character U+0000..=U+001F
    for code in 0x00_u32..=0x1F_u32 {
        let ch = char::from_u32(code).expect("valid control char");
        let s = ch.to_string();
        let got = canonicalize_jcs(&s).expect("escape control char");
        let expected = match code {
            0x08 => "\"\\b\"".to_string(),
            0x09 => "\"\\t\"".to_string(),
            0x0A => "\"\\n\"".to_string(),
            0x0C => "\"\\f\"".to_string(),
            0x0D => "\"\\r\"".to_string(),
            other => format!("\"\\u{other:04x}\""),
        };
        assert_eq!(got, expected, "mismatch for control char U+{code:04X}");
    }

    // Quote, backslash, unescaped forward slash, and raw DEL (U+007F)
    let specials = "\"\\/a\u{007F}é";
    assert_eq!(
        canonicalize_jcs(&specials).expect("specials"),
        "\"\\\"\\\\/a\u{007F}é\""
    );
}

#[test]
fn jcs_huge_integers_and_es6_float_boundaries() {
    assert_eq!(
        canonicalize_jcs(&i64::MIN).expect("i64 min"),
        "-9223372036854775808"
    );
    assert_eq!(
        canonicalize_jcs(&i64::MAX).expect("i64 max"),
        "9223372036854775807"
    );
    assert_eq!(
        canonicalize_jcs(&u64::MAX).expect("u64 max"),
        "18446744073709551615"
    );
    assert_eq!(
        canonicalize_jcs(&u128::MAX),
        Err(JcsError::UnsupportedNumber)
    );
    assert_eq!(
        canonicalize_jcs(&i128::MIN),
        Err(JcsError::UnsupportedNumber)
    );

    // ES6 / RFC 8785 §3.2.2.3 number formatting vectors
    assert_eq!(
        canonicalize_jcs(&1e20_f64).expect("1e20"),
        "100000000000000000000"
    );
    assert_eq!(canonicalize_jcs(&1e21_f64).expect("1e21"), "1e+21");
    assert_eq!(canonicalize_jcs(&1e-6_f64).expect("1e-6"), "0.000001");
    assert_eq!(canonicalize_jcs(&1e-7_f64).expect("1e-7"), "1e-7");
    assert_eq!(
        canonicalize_jcs(&f64::MAX).expect("f64 max"),
        "1.7976931348623157e+308"
    );
    assert_eq!(
        canonicalize_jcs(&f64::MIN).expect("f64 min"),
        "-1.7976931348623157e+308"
    );
    assert_eq!(
        canonicalize_jcs(&f64::from_bits(1)).expect("subnormal"),
        "5e-324"
    );
}

#[test]
fn jcs_rejects_duplicate_object_keys() {
    struct DupMap;
    impl Serialize for DupMap {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut map = serializer.serialize_map(Some(2))?;
            map.serialize_entry("dup", &1)?;
            map.serialize_entry("dup", &2)?;
            map.end()
        }
    }

    struct DupStruct;
    impl Serialize for DupStruct {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut st = serializer.serialize_struct("DupStruct", 2)?;
            st.serialize_field("k", &1)?;
            st.serialize_field("k", &2)?;
            st.end()
        }
    }

    assert_eq!(
        canonicalize_jcs(&DupMap),
        Err(JcsError::DuplicateKey("dup".to_string()))
    );
    assert_eq!(
        canonicalize_jcs(&DupStruct),
        Err(JcsError::DuplicateKey("k".to_string()))
    );

    // Integer map keys serialize identically to serde_json
    let mut int_map = BTreeMap::new();
    int_map.insert(2_u32, "b");
    int_map.insert(10_u32, "a");
    assert_eq!(
        canonicalize_jcs(&int_map).expect("int map"),
        "{\"10\":\"a\",\"2\":\"b\"}"
    );
}

// =========================================================================
// 2. Quorum, Clock, Nonce, Key, Signature & FROST Verification Edge Cases
// =========================================================================

#[test]
fn quorum_threshold_and_duplicate_pubkey_multisig_bypass_rejected() {
    let mut resolver = make_resolver();

    // threshold_m == 0
    let mut s = make_multisig_seal();
    s.quorum.threshold_m = 0;
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // participants_n == 0
    let mut s = make_multisig_seal();
    s.quorum.threshold_m = 1;
    s.quorum.participants_n = 0;
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // threshold_m > participants_n
    let mut s = make_multisig_seal();
    s.quorum.threshold_m = 4;
    s.quorum.participants_n = 3;
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // signers.len() < threshold_m
    let mut s = make_multisig_seal();
    s.quorum.signers = vec!["did:caplock:acme:alice".to_string()];
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // signers.len() > participants_n
    let mut s = make_multisig_seal();
    s.quorum.participants_n = 2;
    s.quorum.signers.push("did:caplock:acme:carol".to_string());
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // Empty signer DID
    let mut s = make_multisig_seal();
    s.quorum.signers[1] = String::new();
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // Duplicate signer DID in ED25519_THRESHOLD_MULTISIG
    let mut s = make_multisig_seal();
    s.quorum.signers = vec![
        "did:caplock:acme:alice".to_string(),
        "did:caplock:acme:alice".to_string(),
    ];
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::DuplicateSigner(_))
    ));

    // CRITICAL: Two DIFFERENT signer DIDs resolving to the SAME Ed25519 public key MUST NOT
    // count twice toward threshold_m == 2!
    resolver.insert_signer(
        "did:caplock:acme:alice-alias",
        ed25519_verifying_key_from_seed(&SEED_A),
    );
    let mut alias_seal = make_multisig_seal();
    alias_seal.quorum.signers = vec![
        "did:caplock:acme:alice".to_string(),
        "did:caplock:acme:alice-alias".to_string(),
    ];
    // sign_ed25519_multisig itself must refuse duplicate signing keys
    assert!(matches!(
        sign_ed25519_multisig(&mut alias_seal, &[SEED_A, SEED_A]),
        Err(IntentSealError::DuplicateSigner(_))
    ));
    // Even if an attacker manually crafts two valid Ed25519 signatures from SEED_A under
    // distinct DIDs, verify_intent_seal MUST reject the duplicate public key!
    let payload = crate::signing_payload(&alias_seal).expect("payload");
    let single_sig = sign_detached_ed25519_str(&[], &payload, &SEED_A);
    let b64 = single_sig
        .strip_prefix("ed25519:")
        .expect("prefixed base64url");
    alias_seal.sig = format!("ed25519-multisig:{b64},{b64}");
    assert!(matches!(
        verify_intent_seal(&alias_seal, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::DuplicateSigner(_))
    ));
}

#[test]
fn clock_window_u64_max_overflow_and_exact_boundaries() {
    let resolver = make_resolver();

    // iat == exp rejected
    let mut s = make_single_seal();
    s.exp = s.iat;
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidTimeWindow { .. })
    ));

    // iat > exp rejected
    let mut s = make_single_seal();
    s.exp = s.iat - 1;
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidTimeWindow { .. })
    ));

    // Exact skew lower bound and exact expiry upper bound
    let s = make_single_seal();
    let ok_lower = VerifyOptions {
        now_unix_sec: Some(s.iat - 30),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    verify_intent_seal(&s, &resolver, &ok_lower).expect("exact skew lower bound passes");

    let fail_lower = VerifyOptions {
        now_unix_sec: Some(s.iat - 31),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &fail_lower),
        Err(IntentSealError::NotYetValid { .. })
    ));

    let ok_upper = VerifyOptions {
        now_unix_sec: Some(s.exp),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    verify_intent_seal(&s, &resolver, &ok_upper).expect("exact exp boundary passes");

    let fail_upper = VerifyOptions {
        now_unix_sec: Some(s.exp + 1),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    assert!(matches!(
        verify_intent_seal(&s, &resolver, &fail_upper),
        Err(IntentSealError::Expired { .. })
    ));

    // u64::MAX clock arithmetic safety (no overflow/underflow)
    let mut max_seal = make_single_seal();
    max_seal.iat = u64::MAX - 10;
    max_seal.exp = u64::MAX;
    max_seal.sig.clear();
    sign_ed25519_single(&mut max_seal, &SEED_A).expect("sign max");
    let max_opts = VerifyOptions {
        now_unix_sec: Some(u64::MAX),
        max_clock_skew_sec: u64::MAX,
        expected_relying_party_origin: None,
    };
    verify_intent_seal(&max_seal, &resolver, &max_opts).expect("u64::MAX safe");

    // Near-zero epoch underflow safety
    let mut epoch0_seal = make_single_seal();
    epoch0_seal.iat = 10;
    epoch0_seal.exp = 20;
    epoch0_seal.sig.clear();
    sign_ed25519_single(&mut epoch0_seal, &SEED_A).expect("sign epoch0");
    let zero_opts = VerifyOptions {
        now_unix_sec: Some(0),
        max_clock_skew_sec: 30,
        expected_relying_party_origin: None,
    };
    verify_intent_seal(&epoch0_seal, &resolver, &zero_opts).expect("near-zero safe");
}

#[test]
fn invalid_schema_nonce_spend_signatures_keys_and_tiers() {
    let resolver = make_resolver();

    // Wrong schema versions
    for bad_schema in ["", "intentseal/v2", "INTENTSEAL/V1", "intentseal/v1 "] {
        let mut s = make_single_seal();
        s.schema = bad_schema.to_string();
        assert!(matches!(
            verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidSchema(_))
        ));
    }

    // Invalid nonces (prefix, padding, standard base64, short < 16 bytes)
    let short_15 = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x55_u8; 15]));
    let padded = format!("base64url:{}", STANDARD.encode([0x55_u8; 16]));
    for bad_nonce in [
        "",
        "raw:aaaaaaaaaaaaaaaaaaaaaaaa",
        "base64url:",
        "base64url:not*valid*b64url*chars!",
        "base64url:++++++++++++++++++++++",
        &short_15,
        &padded,
    ] {
        let mut s = make_single_seal();
        s.nonce = bad_nonce.to_string();
        assert!(matches!(
            verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidNonce(_))
        ));
    }

    // Exact 16-byte nonce passes
    let mut exact_16 = make_single_seal();
    exact_16.nonce = format!("base64url:{}", URL_SAFE_NO_PAD.encode([0x77_u8; 16]));
    exact_16.sig.clear();
    sign_ed25519_single(&mut exact_16, &SEED_A).expect("sign");
    verify_intent_seal(&exact_16, &resolver, &VerifyOptions::default()).expect("16B nonce valid");

    // Non-finite or negative max_spend_usd rejected
    for bad_spend in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01] {
        let mut s = make_single_seal();
        s.constraints.max_spend_usd = bad_spend;
        assert!(matches!(
            verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::InvalidSpendCap)
        ));
    }

    // Malformed signature wire formats (wrong prefix, length 85/87, padding, non-canonical tail)
    let good_single = make_single_seal();
    let good_b64 = good_single
        .sig
        .strip_prefix("ed25519:base64url:")
        .expect("prefix");
    let mut non_canonical_tail = good_b64.to_string();
    let last = non_canonical_tail.pop().expect("86 chars");
    // Flip a trailing bit in the final 6-bit base64url char (bottom 4 bits are unused for 64B)
    non_canonical_tail.push(if last == 'A' { 'B' } else { 'A' });

    for bad_sig in [
        "",
        "frost-ed25519:base64url:AAAA",
        &format!("ed25519:base64url:{}", &good_b64[..85]),
        &format!("ed25519:base64url:{good_b64}A"),
        &format!("ed25519:base64url:{good_b64}=="),
        &format!("ed25519:base64url:{non_canonical_tail}"),
    ] {
        let mut s = good_single.clone();
        s.sig = bad_sig.to_string();
        assert!(matches!(
            verify_intent_seal(&s, &resolver, &VerifyOptions::default()),
            Err(IntentSealError::MalformedSignature(_))
        ));
    }

    // Invalid / weak Ed25519 public keys rejected by verify_strict
    for bad_pk in [[0xFF_u8; 32], [0x00_u8; 32], {
        let mut id = [0u8; 32];
        id[0] = 1; // Ed25519 identity (small-order) point
        id
    }] {
        let mut bad_resolver = StaticKeyResolver::new();
        bad_resolver.insert_signer("did:caplock:acme:alice", bad_pk);
        let res = verify_intent_seal(&good_single, &bad_resolver, &VerifyOptions::default());
        assert!(matches!(
            res,
            Err(IntentSealError::InvalidVerifyingKey(_)
                | IntentSealError::SignatureVerificationFailed(_))
        ));
    }

    // Unknown signer -> KeyNotFound
    let empty_resolver = StaticKeyResolver::new();
    assert!(matches!(
        verify_intent_seal(&good_single, &empty_resolver, &VerifyOptions::default()),
        Err(IntentSealError::KeyNotFound(_))
    ));
}

#[test]
fn tier_policies_frost_min_threshold_and_detached_ed25519_edges() {
    let resolver = make_resolver();
    let good_single = make_single_seal();

    // Tier policies: TIER_0_QUORUM forbids ED25519_SINGLE and threshold_m < 2
    let mut bad_tier = make_single_seal();
    bad_tier.action_tier = ActionTier::Tier0Quorum;
    assert!(matches!(
        verify_intent_seal(&bad_tier, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::TierPolicyViolation(_))
    ));

    // TIER_0_SINGLE_OOB requires oob_verified == true
    let mut no_oob_single = make_single_seal();
    no_oob_single.quorum.oob_verified = false;
    assert!(matches!(
        verify_intent_seal(&no_oob_single, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::TierPolicyViolation(_))
    ));

    // TIER_1_STANDARD without OOB allows host-tpm attestation, but with oob_verified==true still enforces OOB
    let mut tier1 = make_single_seal();
    tier1.action_tier = ActionTier::Tier1Standard;
    tier1.quorum.oob_verified = false;
    tier1.requester.device_attestation = "host-tpm:9f3a88c1e0b24d77".to_string();
    tier1.sig.clear();
    sign_ed25519_single(&mut tier1, &SEED_A).expect("sign tier1");
    verify_intent_seal(&tier1, &resolver, &VerifyOptions::default()).expect("tier1 no-oob ok");

    tier1.quorum.oob_verified = true;
    assert!(matches!(
        verify_intent_seal(&tier1, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidOobDeviceAttestation(_))
    ));

    // FROST with threshold_m < 2 rejected even on TIER_1_STANDARD
    let mut bad_frost = make_single_seal();
    bad_frost.action_tier = ActionTier::Tier1Standard;
    bad_frost.quorum.scheme = QuorumScheme::FrostEd25519Sha512;
    bad_frost.quorum.threshold_m = 1;
    assert!(matches!(
        verify_intent_seal(&bad_frost, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::InvalidQuorum(_))
    ));

    // Detached Ed25519 helper roundtrip + negative checks
    let pk_a = ed25519_verifying_key_from_seed(&SEED_A);
    let pk_b = ed25519_verifying_key_from_seed(&SEED_B);
    let detached = sign_detached_ed25519_str(INTENTSEAL_DOMAIN_SEP, b"{\"a\":1}", &SEED_A);
    verify_detached_ed25519_str(INTENTSEAL_DOMAIN_SEP, b"{\"a\":1}", &detached, &pk_a)
        .expect("detached valid");
    assert!(matches!(
        verify_detached_ed25519_str(b"other\0", b"{\"a\":1}", &detached, &pk_a),
        Err(IntentSealError::SignatureVerificationFailed(_))
    ));
    assert!(matches!(
        verify_detached_ed25519_str(INTENTSEAL_DOMAIN_SEP, b"{\"a\":1}", &detached, &pk_b),
        Err(IntentSealError::SignatureVerificationFailed(_))
    ));
    assert!(matches!(
        verify_detached_ed25519_str(INTENTSEAL_DOMAIN_SEP, b"{\"a\":1}", "bad-sig", &pk_a),
        Err(IntentSealError::MalformedSignature(_))
    ));
    assert!(encode_ed25519_sig(&[0u8; 64]).starts_with("ed25519:base64url:"));

    // Dynamic origin check with runtime &str
    let origin = String::from("https://caplock-pdp.acme.internal");
    verify_intent_seal_with_origin(&good_single, &resolver, None, 30, Some(&origin))
        .expect("runtime origin ok");
}

#[cfg(feature = "signing")]
#[test]
fn frost_quorum_signing_edge_cases() {
    use crate::{generate_frost_quorum_keys, sign_frost_quorum};
    use rand_chacha::rand_core::SeedableRng as _;
    use rand_chacha::ChaCha20Rng;

    let mut rng = ChaCha20Rng::from_seed([0x99; 32]);

    // Invalid keygen bounds
    assert!(matches!(
        generate_frost_quorum_keys(3, 1, &mut rng),
        Err(IntentSealError::FrostError(_))
    ));
    assert!(matches!(
        generate_frost_quorum_keys(2, 3, &mut rng),
        Err(IntentSealError::FrostError(_))
    ));
    assert!(matches!(
        generate_frost_quorum_keys(0, 0, &mut rng),
        Err(IntentSealError::FrostError(_))
    ));

    let keyset = generate_frost_quorum_keys(3, 2, &mut rng).expect("2-of-3 keygen");
    let mut resolver = StaticKeyResolver::new();
    resolver.insert_frost_group_key_for_resource(
        "spiffe://acme.prod/ns/agents/sa/worker",
        keyset.group_verifying_key,
    );

    let mut seal = make_multisig_seal();
    seal.quorum.scheme = QuorumScheme::FrostEd25519Sha512;
    seal.sig.clear();

    // Duplicate participant indices MUST be rejected
    assert!(matches!(
        sign_frost_quorum(&mut seal, &keyset, &[1, 1], &mut rng),
        Err(IntentSealError::InvalidQuorum(_))
    ));
    assert!(matches!(
        sign_frost_quorum(&mut seal, &keyset, &[1, 2, 1], &mut rng),
        Err(IntentSealError::InvalidQuorum(_))
    ));
    // Below threshold / above participants_n / invalid participant index
    assert!(matches!(
        sign_frost_quorum(&mut seal, &keyset, &[1], &mut rng),
        Err(IntentSealError::InvalidQuorum(_))
    ));
    assert!(matches!(
        sign_frost_quorum(&mut seal, &keyset, &[1, 2, 3, 4], &mut rng),
        Err(IntentSealError::InvalidQuorum(_))
    ));
    assert!(matches!(
        sign_frost_quorum(&mut seal, &keyset, &[0, 1], &mut rng),
        Err(IntentSealError::FrostError(_))
    ));
    assert!(matches!(
        sign_frost_quorum(&mut seal, &keyset, &[1, 9], &mut rng),
        Err(IntentSealError::FrostError(_))
    ));

    // Different valid 2-of-3 and 3-of-3 subsets all verify under the same group key
    for subset in [&[1_u16, 3][..], &[2, 3][..], &[1, 2, 3][..]] {
        let mut s = seal.clone();
        sign_frost_quorum(&mut s, &keyset, subset, &mut rng).expect("frost sign subset");
        verify_intent_seal(&s, &resolver, &VerifyOptions::default()).expect("frost verify subset");
    }
}

// =========================================================================
// 3. PromptRateGuard Corner Cases
// =========================================================================

#[test]
fn prompt_rate_guard_exact_7d_boundary_clock_backwards_and_zero_config() {
    let approver = "did:caplock:acme:alice";
    let t0 = 1_700_000_000_u64;

    // 1. Exact 7d - 1s vs 7d boundary + same-second burst cap
    let mut guard = PromptRateGuard::new();
    for i in 0..5 {
        let st = guard.check_and_record(approver, t0).expect("burst <= 5");
        assert_eq!(st.used, i + 1);
        assert_eq!(st.remaining, 4 - i);
    }
    assert_eq!(guard.count_in_window(approver, t0), 5);
    assert_eq!(guard.remaining(approver, t0), 0);

    // At exact 7d - 1s, all 5 prompts are STILL active -> 6th rejected
    let t_minus_1 = t0 + DEFAULT_PROMPT_WINDOW_SECS - 1;
    assert_eq!(guard.count_in_window(approver, t_minus_1), 5);
    assert!(matches!(
        guard.check_and_record(approver, t_minus_1),
        Err(IntentSealError::PromptRateLimitExceeded {
            used: 5,
            limit: 5,
            ..
        })
    ));

    // At exact 7d, all 5 prompts have aged out -> new prompt starts fresh (used: 1, remaining: 4)
    let t_exact_7d = t0 + DEFAULT_PROMPT_WINDOW_SECS;
    assert_eq!(guard.count_in_window(approver, t_exact_7d), 0);
    let st = guard
        .check_and_record(approver, t_exact_7d)
        .expect("reclaimed at exact 7d");
    assert_eq!(st.used, 1);
    assert_eq!(st.remaining, 4);

    // Per-approver isolation
    assert_eq!(guard.remaining("did:caplock:acme:bob", t_exact_7d), 5);

    // 2. Clock-backwards safety (now < entry): MUST NOT evict future entries AND must prune older entries
    let mut bw = PromptRateGuard::with_limits(2, DEFAULT_PROMPT_WINDOW_SECS);
    bw.check_and_record(approver, 2_000).expect("entry 1");
    bw.check_and_record(approver, 1_000)
        .expect("entry 2 after clock step back");
    // Bucket full; stepping clock backwards further MUST NOT bypass ceiling
    assert!(matches!(
        bw.check_and_record(approver, 500),
        Err(IntentSealError::PromptRateLimitExceeded {
            used: 2,
            limit: 2,
            ..
        })
    ));
    // At 1_000 + 7d, entry 1_000 expires while 2_000 stays active (even though 2_000 is at front!)
    let t_prune = 1_000 + DEFAULT_PROMPT_WINDOW_SECS;
    assert_eq!(bw.count_in_window(approver, t_prune), 1);
    let st = bw
        .check_and_record(approver, t_prune)
        .expect("1000 pruned behind 2000");
    assert_eq!(st.used, 2);
    assert_eq!(bw.count_in_window(approver, t_prune), 2);

    // 3. Epoch-0 (now < window_secs) & u64::MAX safety
    let mut epoch_guard = PromptRateGuard::with_limits(2, DEFAULT_PROMPT_WINDOW_SECS);
    epoch_guard.check_and_record(approver, 0).expect("t=0 ok");
    assert_eq!(epoch_guard.count_in_window(approver, 0), 1);
    assert_eq!(epoch_guard.count_in_window(approver, 100), 1);
    epoch_guard
        .check_and_record(approver, 100)
        .expect("t=100 ok");
    assert!(matches!(
        epoch_guard.check_and_record(approver, 200),
        Err(IntentSealError::PromptRateLimitExceeded {
            used: 2,
            limit: 2,
            ..
        })
    ));
    let mut max_guard = PromptRateGuard::with_limits(1, DEFAULT_PROMPT_WINDOW_SECS);
    max_guard
        .check_and_record(approver, u64::MAX)
        .expect("u64::MAX ok");
    assert!(matches!(
        max_guard.check_and_record(approver, u64::MAX),
        Err(IntentSealError::PromptRateLimitExceeded { .. })
    ));

    // 4. Zero / empty configs
    let mut zero_limit = PromptRateGuard::with_limits(0, DEFAULT_PROMPT_WINDOW_SECS);
    assert_eq!(zero_limit.remaining(approver, t0), 0);
    assert!(matches!(
        zero_limit.check_and_record(approver, t0),
        Err(IntentSealError::PromptRateLimitExceeded {
            used: 0,
            limit: 0,
            ..
        })
    ));

    let mut zero_window = PromptRateGuard::with_limits(2, 0);
    zero_window.check_and_record(approver, t0).expect("1/2");
    zero_window.check_and_record(approver, t0).expect("2/2");
    assert_eq!(zero_window.count_in_window(approver, t0), 2);
    assert!(matches!(
        zero_window.check_and_record(approver, t0),
        Err(IntentSealError::PromptRateLimitExceeded {
            used: 2,
            limit: 2,
            ..
        })
    ));
    zero_window
        .check_and_record(approver, t0 + 1)
        .expect("reclaimed at t0+1");
}

// =========================================================================
// 4. OOB Device Attestation Edge Cases
// =========================================================================

#[test]
fn oob_device_attestation_all_kinds_malformed_and_binding() {
    let valid_cases = [
        (
            "oob-ios-secure-enclave:9f3a88c1e0b24d77",
            DeviceAttestationKind::IosSecureEnclave,
        ),
        (
            "oob-android-strongbox:abcdef01234567890123456789abcdef",
            DeviceAttestationKind::AndroidStrongBox,
        ),
        (
            "oob-fido2-screen-token:0123456789abcdef",
            DeviceAttestationKind::Fido2ScreenToken,
        ),
        (
            "oob-yubikey-bio:deadbeefcafebabe",
            DeviceAttestationKind::YubiKeyBio,
        ),
    ];
    for (raw, expected_kind) in valid_cases {
        let parsed = parse_oob_attestation(raw).expect("valid oob");
        assert_eq!(parsed.kind, expected_kind);
        validate_oob_attestation(raw).expect("validate ok");
    }

    // Rejected: workstation prefixes, malformed format, uppercase hex, odd/short hex, all-zero, control chars
    for bad in [
        "",
        "oob-ios-secure-enclave",
        ":9f3a88c1e0b24d77",
        "oob-ios-secure-enclave:",
        "oob-ios-secure-enclave:9f3a88c1e0b24d", // 14 chars (<16)
        "oob-ios-secure-enclave:9f3a88c1e0b24d77a", // 17 chars (odd)
        "oob-ios-secure-enclave:9F3A88C1E0B24D77", // uppercase hex
        "oob-ios-secure-enclave:9f3a88c1e0b24d7g", // non-hex
        "oob-ios-secure-enclave:9f3a88c1:e0b24d77", // extra colon
        "oob-ios-secure-enclave:0000000000000000", // all-zero evidence
        "oob-ios-secure-enclave:9f3a88c1e0b24d77\n",
        " oob-ios-secure-enclave:9f3a88c1e0b24d77",
        "OOB-IOS-SECURE-ENCLAVE:9f3a88c1e0b24d77",
        "oob-unknown-device:9f3a88c1e0b24d77",
        "host-tpm:9f3a88c1e0b24d77",
        "local-touchid:9f3a88c1e0b24d77",
        "workstation:9f3a88c1e0b24d77",
        "browser-webauthn:9f3a88c1e0b24d77",
    ] {
        assert!(
            matches!(
                parse_oob_attestation(bad),
                Err(IntentSealError::InvalidOobDeviceAttestation(_))
            ),
            "expected `{bad:?}` to fail OOB attestation validation"
        );
    }

    // Swapping device_attestation to a different valid OOB device after signing fails signature binding
    let resolver = make_resolver();
    let mut swapped_device = make_single_seal();
    swapped_device.requester.device_attestation = "oob-yubikey-bio:deadbeefcafebabe".to_string();
    assert!(matches!(
        verify_intent_seal(&swapped_device, &resolver, &VerifyOptions::default()),
        Err(IntentSealError::SignatureVerificationFailed(_))
    ));
}

// =========================================================================
// 5. BehavioralDeltaDetector Corner Cases
// =========================================================================

#[test]
fn behavioral_delta_detector_empty_single_nan_inf_divzero_and_overflow() {
    let tools_a = vec!["tool:a".to_string()];

    // 1. Empty history
    let empty = BehavioralDeltaDetector::new();
    assert_eq!(empty.median_spend_usd(), None);
    assert_eq!(empty.median_external_calls(), None);
    let obs_no_chk = DeltaObservation {
        agent_checksum: None,
        relying_party_origin: "https://pdp.internal",
        allowed_tools: &tools_a,
        max_spend_usd: 100.0,
        max_delegation_depth: 5,
        max_external_calls: 1000,
    };
    assert_eq!(empty.evaluate(&obs_no_chk), Vec::new());

    let obs_with_chk = DeltaObservation {
        agent_checksum: Some("blake3:first"),
        ..obs_no_chk.clone()
    };
    assert_eq!(
        empty.evaluate(&obs_with_chk),
        vec![BehavioralDelta::FirstSeenAgentChecksum {
            agent_checksum: "blake3:first".to_string(),
        }]
    );

    // 2. Single entry + exact 2.0x boundaries (strictly `>` triggers spike)
    let mut single = BehavioralDeltaDetector::new();
    single.record_approved(&DeltaObservation {
        agent_checksum: Some("blake3:first"),
        relying_party_origin: "https://pdp.internal",
        allowed_tools: &tools_a,
        max_spend_usd: 10.0,
        max_delegation_depth: 2,
        max_external_calls: 50,
    });
    assert_eq!(single.median_spend_usd(), Some(10.0));
    assert_eq!(single.median_external_calls(), Some(50));

    let at_boundary = DeltaObservation {
        agent_checksum: Some("blake3:first"),
        relying_party_origin: "https://pdp.internal",
        allowed_tools: &tools_a,
        max_spend_usd: 20.0, // exact 2.0x -> NOT flagged
        max_delegation_depth: 2,
        max_external_calls: 100, // exact 2x -> NOT flagged
    };
    assert_eq!(single.evaluate(&at_boundary), Vec::new());

    // 3. NaN / +Inf / -Inf / negative / -0.0 in BOTH record_approved and evaluate (no panic, no NaN/Inf ratio)
    for weird in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -50.0, -0.0] {
        let weird_obs = DeltaObservation {
            agent_checksum: Some("blake3:first"),
            relying_party_origin: "https://pdp.internal",
            allowed_tools: &tools_a,
            max_spend_usd: weird,
            max_delegation_depth: 2,
            max_external_calls: 50,
        };
        let deltas = single.evaluate(&weird_obs);
        assert_eq!(
            deltas,
            Vec::new(),
            "unexpected delta for weird spend {weird:?}: {deltas:?}"
        );
    }

    // Recording NaN/Inf/negative must not pollute median_spend_usd
    let mut clean_rec = BehavioralDeltaDetector::new();
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
        clean_rec.record_approved(&DeltaObservation {
            agent_checksum: None,
            relying_party_origin: "https://pdp.internal",
            allowed_tools: &tools_a,
            max_spend_usd: bad,
            max_delegation_depth: 1,
            max_external_calls: 0,
        });
    }
    assert_eq!(clean_rec.median_spend_usd(), None);
}

#[test]
fn behavioral_delta_detector_divzero_overflow_multiplier_and_dedup() {
    let tools_a = vec!["tool:a".to_string()];

    // 4. Division-by-zero protection when baseline median spend == 0.0 and median_calls == 0
    let mut zero_base = BehavioralDeltaDetector::new();
    zero_base.record_approved(&DeltaObservation {
        agent_checksum: Some("blake3:z"),
        relying_party_origin: "https://pdp.internal",
        allowed_tools: &tools_a,
        max_spend_usd: -0.0,
        max_delegation_depth: 0,
        max_external_calls: 0,
    });
    assert_eq!(zero_base.median_spend_usd(), Some(0.0));
    assert_eq!(zero_base.median_external_calls(), Some(0));
    let zero_eval = zero_base.evaluate(&DeltaObservation {
        agent_checksum: Some("blake3:z"),
        relying_party_origin: "https://pdp.internal",
        allowed_tools: &tools_a,
        max_spend_usd: 100.0,
        max_delegation_depth: 0,
        max_external_calls: 100,
    });
    assert_eq!(zero_eval, Vec::new());

    // 5. Overflow-safe even-count midpoint & u32::MAX external calls & invalid multiplier fallback
    for bad_mult in [f64::NAN, 0.0, -2.0, f64::INFINITY, f64::NEG_INFINITY] {
        let mut d = BehavioralDeltaDetector::with_spend_multiplier(bad_mult);
        d.record_approved(&DeltaObservation {
            agent_checksum: Some("blake3:m"),
            relying_party_origin: "https://pdp.internal",
            allowed_tools: &tools_a,
            max_spend_usd: 10.0,
            max_delegation_depth: 1,
            max_external_calls: u32::MAX,
        });
        d.record_approved(&DeltaObservation {
            agent_checksum: Some("blake3:m"),
            relying_party_origin: "https://pdp.internal",
            allowed_tools: &tools_a,
            max_spend_usd: 10.0,
            max_delegation_depth: 1,
            max_external_calls: u32::MAX,
        });
        assert_eq!(d.median_external_calls(), Some(u32::MAX));
        let deltas = d.evaluate(&DeltaObservation {
            agent_checksum: Some("blake3:m"),
            relying_party_origin: "https://pdp.internal",
            allowed_tools: &tools_a,
            max_spend_usd: 25.0, // > 2.0x fallback
            max_delegation_depth: 1,
            max_external_calls: u32::MAX,
        });
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].banner_code(), "SPEND_CAP_2.5X_TEAM_MEDIAN");
    }

    // f64::MAX even-count midpoint must not overflow to Inf
    let mut big_f64 = BehavioralDeltaDetector::new();
    for _ in 0..2 {
        big_f64.record_approved(&DeltaObservation {
            agent_checksum: None,
            relying_party_origin: "https://pdp.internal",
            allowed_tools: &tools_a,
            max_spend_usd: f64::MAX,
            max_delegation_depth: 1,
            max_external_calls: 10,
        });
    }
    assert_eq!(big_f64.median_spend_usd(), Some(f64::MAX));

    // Duplicate unseen tools deduplicated + NewRelyingPartyOrigin banner check
    let mut single = BehavioralDeltaDetector::new();
    single.record_approved(&DeltaObservation {
        agent_checksum: Some("blake3:first"),
        relying_party_origin: "https://pdp.internal",
        allowed_tools: &tools_a,
        max_spend_usd: 10.0,
        max_delegation_depth: 2,
        max_external_calls: 50,
    });
    let dup_tools = vec![
        "tool:new".to_string(),
        "tool:new".to_string(),
        "tool:a".to_string(),
    ];
    let deltas = single.evaluate(&DeltaObservation {
        agent_checksum: Some("blake3:first"),
        relying_party_origin: "https://other.internal",
        allowed_tools: &dup_tools,
        max_spend_usd: 10.0,
        max_delegation_depth: 2,
        max_external_calls: 50,
    });
    let codes: Vec<String> = deltas.iter().map(BehavioralDelta::banner_code).collect();
    assert_eq!(
        codes,
        vec![
            "NEW_RELYING_PARTY_ORIGIN".to_string(),
            "NEW_TOOL_SCOPE:tool:new".to_string(),
        ]
    );
}
