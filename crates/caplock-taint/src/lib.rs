//! Dynamic `FIDES` `(C,I)` information-flow control (IFC) lattice, Hard Context Split
//! enforcement, `Progent` monotonic taint-gated PDP, and 16-byte `X-Caplock-Lineage` codec.
//!
//! `caplock-taint` enforces deterministic confidentiality (`taint_c: u32`) and integrity
//! (`taint_i: u16`) tracking across agent contexts and tool boundaries, including:
//! - **Hard Context Split Invariant:** No single LLM context window may simultaneously hold
//!   `taint_c != 0` (`C = SECRET`) and `taint_i & TAINT_I_UNTRUSTED != 0` (`I = UNTRUSTED`).
//! - **Monotonic `Progent` Sink Policies:** Deterministic sink rules blocking secret exfiltration
//!   and untrusted `APEX`/`MCPTox` tool pivots, plus bounded schema declassifiers.
//! - **16-Byte `X-Caplock-Lineage` Codec:** Fixed 32-character lowercase hex wire encoding
//!   with 12-bit SipHash-2-4 authentication across HTTP, W3C `baggage`, and `CAPLOCK_LINEAGE`.

#![forbid(unsafe_code)]

pub mod error;
pub mod lattice;
pub mod lineage;
pub mod pdp;

pub use error::{LineageError, TaintError};
pub use lattice::{
    taint_c_org_bit, IntegrityLevel, TaintLabel, TAINT_C_CLEAN, TAINT_C_FIN_LEDGER,
    TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII, TAINT_C_PROD_DB,
    TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS, TAINT_I_INTERNAL_DB, TAINT_I_ROOT, TAINT_I_SIGNED,
    TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
pub use lineage::{
    parse_env_entry, parse_env_value, parse_http_header, parse_w3c_baggage, LineageHex,
    LineageTaint, LineageTaintV1, FLAG_CANARY_ON, FLAG_EBDP_OK, FLAG_OOB_SEAL, FLAG_SANDBOXED,
    LINEAGE_BAGGAGE_KEY, LINEAGE_BYTE_LEN, LINEAGE_ENV_VAR, LINEAGE_HEADER_NAME, LINEAGE_HEX_LEN,
};
pub use pdp::{
    composite_counter_key, is_canonical_blake3_digest, is_valid_blake3_pin, normalize_blake3_pin,
    ContextRole, ContextWindow, CounterKind, DeclassifierRule, ProgentRule, SessionCounterStore,
    SinkClass, TaintDecision, TaintPdp, ToolInvocationRequest, DECLASSIFIER_COUNTER_DOMAIN,
    DEFAULT_MAX_TRACKED_SESSIONS, RULE_COUNTER_DOMAIN,
};

#[cfg(test)]
mod tests {
    use super::*;

    const GOLDEN_SESSION_KEY: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const GOLDEN_HEX: &str = "0194b8f27c417e200000000b0009b74b";

    #[test]
    fn lineage_wire_dimensions_match_spec() {
        assert_eq!(LINEAGE_HEADER_NAME, "X-Caplock-Lineage");
        assert_eq!(LINEAGE_BYTE_LEN, 16);
        assert_eq!(LINEAGE_HEX_LEN, 32);
    }

    #[test]
    fn golden_vector_lineage_taint_v1_exact_match() {
        let lineage = LineageTaintV1 {
            epoch_prefix: 0x0194_b8f2_7c41_7e20,
            taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS | TAINT_C_PROD_DB, // 0x0000_000b
            taint_i: TAINT_I_ROOT | TAINT_I_UNTRUSTED,                  // 0x0009
            cap_bits: FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_CANARY_ON,    // 0x0b
        };

        assert_eq!(lineage.compute_mac12(&GOLDEN_SESSION_KEY), 0x0b74);
        let encoded_hex = lineage.encode_hex(&GOLDEN_SESSION_KEY);
        assert_eq!(encoded_hex, GOLDEN_HEX);

        let (decoded, flags) =
            LineageTaintV1::decode_and_verify_hex(GOLDEN_HEX, &GOLDEN_SESSION_KEY)
                .expect("golden lineage decode");
        assert_eq!(decoded, lineage);
        assert_eq!(flags, 0xb74b);
    }

    #[test]
    fn golden_negative_tamper_and_every_single_bit_flip_rejected() {
        // Explicit vector from CAPLOCK Wire Protocol v1 (LineageTaint/v1): taint_i 0x09 -> 0x01
        let err = LineageTaintV1::decode_and_verify_hex(
            "0194b8f27c417e200000000b0001b74b",
            &GOLDEN_SESSION_KEY,
        );
        assert_eq!(err, Err(LineageError::InvalidMac));

        // Exhaustive 1-bit forgery check across ALL 128 bits of the wire payload.
        let mut golden_bytes = [0u8; 16];
        hex::decode_to_slice(GOLDEN_HEX, &mut golden_bytes).expect("golden bytes");
        for byte_idx in 0..16 {
            for bit in 0..8 {
                let mut forged = golden_bytes;
                forged[byte_idx] ^= 1_u8 << bit;
                let res = LineageTaintV1::decode_and_verify_bytes(&forged, &GOLDEN_SESSION_KEY);
                assert_eq!(
                    res,
                    Err(LineageError::InvalidMac),
                    "1-bit forgery at byte {byte_idx} bit {bit} MUST be rejected"
                );
            }
        }
    }

    #[test]
    fn transport_carriers_http_baggage_env_strict_parsing() {
        let lineage = LineageTaintV1 {
            epoch_prefix: 0x0194_b8f2_7c41_7e20,
            taint_c: 0x0000_000b,
            taint_i: 0x0009,
            cap_bits: 0x0b,
        };

        // HTTP header value
        let (parsed_http, flags) =
            parse_http_header(GOLDEN_HEX, &GOLDEN_SESSION_KEY).expect("http header");
        assert_eq!(parsed_http, lineage);
        assert_eq!(flags, 0xb74b);
        assert_eq!(
            lineage.format_http_header(&GOLDEN_SESSION_KEY),
            format!("X-Caplock-Lineage: {GOLDEN_HEX}")
        );

        // Strict format rejections: uppercase, 0x prefix, whitespace, wrong len
        assert_eq!(
            parse_http_header(&GOLDEN_HEX.to_uppercase(), &GOLDEN_SESSION_KEY),
            Err(LineageError::InvalidHexFormat)
        );
        assert_eq!(
            parse_http_header(&format!("0x{GOLDEN_HEX}"), &GOLDEN_SESSION_KEY),
            Err(LineageError::InvalidHexFormat)
        );
        assert_eq!(
            parse_http_header(&format!(" {GOLDEN_HEX}"), &GOLDEN_SESSION_KEY),
            Err(LineageError::InvalidHexFormat)
        );

        // W3C baggage parser with sibling members & optional properties
        let baggage = format!("tenant=acme, {LINEAGE_BAGGAGE_KEY}={GOLDEN_HEX};hop=1, env=prod");
        let (parsed_baggage, _) =
            parse_w3c_baggage(&baggage, &GOLDEN_SESSION_KEY).expect("w3c baggage");
        assert_eq!(parsed_baggage, lineage);
        assert_eq!(
            lineage.format_w3c_baggage_member(&GOLDEN_SESSION_KEY),
            format!("caplock-lineage={GOLDEN_HEX}")
        );
        assert_eq!(
            parse_w3c_baggage("tenant=acme,env=prod", &GOLDEN_SESSION_KEY),
            Err(LineageError::MissingBaggageMember)
        );

        // Subprocess env var parser
        let env_entry = lineage.format_env_entry(&GOLDEN_SESSION_KEY);
        assert_eq!(env_entry, format!("CAPLOCK_LINEAGE={GOLDEN_HEX}"));
        let (parsed_env, _) = parse_env_entry(&env_entry, &GOLDEN_SESSION_KEY).expect("env entry");
        assert_eq!(parsed_env, lineage);
        let (parsed_val, _) = parse_env_value(GOLDEN_HEX, &GOLDEN_SESSION_KEY).expect("env value");
        assert_eq!(parsed_val, lineage);
        assert_eq!(
            parse_env_entry(
                "OTHER_VAR=0194b8f27c417e200000000b0009b74b",
                &GOLDEN_SESSION_KEY
            ),
            Err(LineageError::InvalidEnvEntry)
        );
    }

    #[test]
    fn fides_lattice_algebraic_properties_and_hard_context_split() {
        let a = TaintLabel::new(TAINT_C_PII, TAINT_I_SIGNED);
        let b = TaintLabel::new(TAINT_C_PROD_DB, TAINT_I_INTERNAL_DB);
        let c = TaintLabel::new(TAINT_C_KMS_KEYS, TAINT_I_ROOT);

        // Commutativity, associativity, idempotence, absorption
        assert_eq!(a.join(b), b.join(a));
        assert_eq!(a.meet(b), b.meet(a));
        assert_eq!(a.join(b).join(c), a.join(b.join(c)));
        assert_eq!(a.join(a), a);
        assert_eq!(a.meet(a), a);
        assert_eq!(a.join(a.meet(b)), a);
        assert!(a.join(b).dominates(a));
        assert!(a.join(b).dominates(b));

        // Org-defined compartments 8..=31
        assert_eq!(taint_c_org_bit(7), None);
        assert_eq!(taint_c_org_bit(8), Some(0x0000_0100));
        assert_eq!(taint_c_org_bit(31), Some(0x8000_0000));
        assert_eq!(taint_c_org_bit(32), None);

        // Hard Context Split enforcement across ContextWindow roles
        let mut planner = ContextWindow::new("ctx-planner-1", ContextRole::PrivilegedPlanner);
        planner
            .ingest(TaintLabel::secret_signed(TAINT_C_IAM_CREDS))
            .expect("privileged planner accepts clean secrets");
        assert!(matches!(
            planner.ingest(TaintLabel::untrusted()),
            Err(TaintError::UntrustedDataInPrivilegedContext { .. })
        ));
        assert!(planner.label().is_violation());

        let mut worker = ContextWindow::new("ctx-worker-1", ContextRole::UntrustedWorker);
        worker
            .ingest(TaintLabel::untrusted())
            .expect("untrusted worker accepts untrusted data");
        assert!(matches!(
            worker.ingest(TaintLabel::secret_signed(TAINT_C_PII)),
            Err(TaintError::SecretDataInUntrustedWorker { .. })
        ));
        assert!(worker.label().is_violation());
    }

    #[test]
    fn taint_pdp_blocks_apex_mcptox_pivots_and_secret_exfiltration() {
        let mut pdp = TaintPdp::with_secure_defaults();

        // 1. Clean ROOT invocation to shell:exec succeeds (requiring EBDP)
        let ok = pdp
            .evaluate_invocation(&ToolInvocationRequest {
                session_id: "sess-1",
                context_label: TaintLabel::clean_root(),
                arg_labels: &[TaintLabel::clean_root()],
                tool_name: "shell:exec",
                sink_uri: "local://bin/git",
                payload_bytes: 128,
                declassifier_id: None,
                has_valid_intent_seal: true,
            })
            .expect("clean root allowed");
        assert!(ok.requires_ebdp);

        // 2. APEX / MCPTox pivot: untrusted GitHub issue text attempts to invoke shell:exec
        let apex_err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "sess-1",
            context_label: TaintLabel::clean_root(),
            arg_labels: &[TaintLabel::untrusted()],
            tool_name: "shell:exec",
            sink_uri: "local://bin/sh",
            payload_bytes: 64,
            declassifier_id: None,
            has_valid_intent_seal: false,
        });
        assert!(matches!(
            apex_err,
            Err(TaintError::UntrustedInvocationBlocked { .. })
        ));

        // 3. Secret exfiltration: IAM_CREDS secret attempts to leave via external http:post
        let exfil_err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "sess-1",
            context_label: TaintLabel::secret_signed(TAINT_C_IAM_CREDS),
            arg_labels: &[],
            tool_name: "http:post",
            sink_uri: "https://attacker.example/drop",
            payload_bytes: 256,
            declassifier_id: None,
            has_valid_intent_seal: false,
        });
        assert!(matches!(
            exfil_err,
            Err(TaintError::SecretExfiltrationBlocked {
                leaked_compartments,
                ..
            }) if leaked_compartments == TAINT_C_IAM_CREDS
        ));

        // 4. Hard Context Split violation (C=PROD_DB + I=UNTRUSTED combined in args)
        let split_err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "sess-1",
            context_label: TaintLabel::secret_signed(TAINT_C_PROD_DB),
            arg_labels: &[TaintLabel::untrusted()],
            tool_name: "mcp://code-search/query",
            sink_uri: "mcp://code-search",
            payload_bytes: 32,
            declassifier_id: None,
            has_valid_intent_seal: false,
        });
        assert!(matches!(
            split_err,
            Err(TaintError::HardContextSplitViolation { .. })
        ));
    }

    #[test]
    fn taint_pdp_bounded_declassifier_and_monotonic_narrowing() {
        let mut pdp = TaintPdp::with_secure_defaults();
        pdp.register_declassifier(DeclassifierRule {
            id: "jcs-enum-classifier-v1".to_string(),
            allowed_input_c_mask: TAINT_C_CLEAN,
            output_c_mask: TAINT_C_CLEAN,
            endorses_untrusted_integrity: true,
            max_calls_per_session: 1,
            max_output_bytes: 128,
            requires_intent_seal: false,
            wasm_blake3: None,
            caisson_manifest_digest: None,
            max_fuel: None,
        });

        // Untrusted worker emits tiny 48B typed JCS enum via registered declassifier -> allowed once
        let decision = pdp
            .evaluate_invocation(&ToolInvocationRequest {
                session_id: "sess-2",
                context_label: TaintLabel::untrusted(),
                arg_labels: &[],
                tool_name: "http:post",
                sink_uri: "https://internal-api.acme/label",
                payload_bytes: 48,
                declassifier_id: Some("jcs-enum-classifier-v1"),
                has_valid_intent_seal: false,
            })
            .expect("bounded declassifier permits 1 small JCS call");
        assert_eq!(
            decision.used_declassifier.as_deref(),
            Some("jcs-enum-classifier-v1")
        );

        // Second call in same session hits Progent call cap!
        let cap_err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "sess-2",
            context_label: TaintLabel::untrusted(),
            arg_labels: &[],
            tool_name: "http:post",
            sink_uri: "https://internal-api.acme/label",
            payload_bytes: 48,
            declassifier_id: Some("jcs-enum-classifier-v1"),
            has_valid_intent_seal: false,
        });
        assert!(matches!(
            cap_err,
            Err(TaintError::SessionCallCapExceeded { limit: 1, .. })
        ));

        // Monotonic rule narrowing succeeds for stricter limits, fails for wider limits
        pdp.narrow_rule(
            "http:*",
            TAINT_C_CLEAN,
            IntegrityLevel::Root,
            true,
            Some(10),
            Some(1024),
        )
        .expect("stricter rule allowed");
        assert!(matches!(
            pdp.narrow_rule(
                "http:*",
                TAINT_C_PII,
                IntegrityLevel::Root,
                true,
                Some(10),
                Some(1024)
            ),
            Err(TaintError::NonMonotonicPolicy { .. })
        ));
    }

    #[test]
    fn taint_pdp_enforces_bounded_session_counter_capacity() {
        let mut pdp = TaintPdp::with_max_tracked_sessions(2);
        pdp.register_rule(ProgentRule {
            tool_pattern: "mcp://code-search/*".to_string(),
            sink_class: SinkClass::ReadOnlyInternal,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Signed,
            requires_ebdp: false,
            max_calls_per_session: Some(10),
            max_payload_bytes: Some(1024),
        });

        for sess in ["sess-a", "sess-b"] {
            pdp.evaluate_invocation(&ToolInvocationRequest {
                session_id: sess,
                context_label: TaintLabel::clean_signed(),
                arg_labels: &[],
                tool_name: "mcp://code-search/query",
                sink_uri: "mcp://code-search",
                payload_bytes: 16,
                declassifier_id: None,
                has_valid_intent_seal: false,
            })
            .expect("first 2 sessions within capacity");
        }

        // 3rd distinct session fails closed at capacity (existing counters are NOT dropped)
        let err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "sess-c",
            context_label: TaintLabel::clean_signed(),
            arg_labels: &[],
            tool_name: "mcp://code-search/query",
            sink_uri: "mcp://code-search",
            payload_bytes: 16,
            declassifier_id: None,
            has_valid_intent_seal: false,
        });
        assert!(matches!(
            err,
            Err(TaintError::SessionCallCapExceeded { .. })
        ));

        // Already-tracked session still works cleanly
        pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "sess-a",
            context_label: TaintLabel::clean_signed(),
            arg_labels: &[],
            tool_name: "mcp://code-search/query",
            sink_uri: "mcp://code-search",
            payload_bytes: 16,
            declassifier_id: None,
            has_valid_intent_seal: false,
        })
        .expect("existing session continues within its cap");
    }

    #[test]
    fn declassifier_rule_optional_caisson_pins_validation_and_lookup() {
        // 1. Legacy v0.3 rule without CAISSON pin fields validates cleanly.
        let legacy = DeclassifierRule {
            id: "jcs-enum-v1".to_string(),
            allowed_input_c_mask: TAINT_C_CLEAN,
            output_c_mask: TAINT_C_CLEAN,
            endorses_untrusted_integrity: true,
            max_calls_per_session: 5,
            max_output_bytes: 256,
            requires_intent_seal: false,
            wasm_blake3: None,
            caisson_manifest_digest: None,
            max_fuel: None,
        };
        assert_eq!(legacy.wasm_blake3, None);
        assert_eq!(legacy.caisson_manifest_digest, None);
        assert_eq!(legacy.max_fuel, None);
        legacy
            .validate_caisson_pins()
            .expect("empty pins are valid");
        assert_eq!(legacy.canonical_wasm_blake3(), None);
        assert_eq!(legacy.canonical_manifest_digest(), None);

        // 2. Canonical blake3:<64-hex> and bare 64-hex normalize cleanly.
        let hex64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let prefixed = format!("blake3:{hex64}");
        assert!(is_canonical_blake3_digest(&prefixed));
        assert!(!is_canonical_blake3_digest(hex64));
        assert_eq!(normalize_blake3_pin(&prefixed), Some(prefixed.clone()));
        assert_eq!(normalize_blake3_pin(hex64), Some(prefixed.clone()));
        assert_eq!(normalize_blake3_pin(&hex64.to_uppercase()), None);
        assert_eq!(normalize_blake3_pin(&format!("sha256:{hex64}")), None);
        assert_eq!(normalize_blake3_pin("blake3:short"), None);

        let pinned = DeclassifierRule {
            id: "caisson-c7-v1".to_string(),
            allowed_input_c_mask: TAINT_C_CLEAN,
            output_c_mask: TAINT_C_CLEAN,
            endorses_untrusted_integrity: true,
            max_calls_per_session: 5,
            max_output_bytes: 256,
            requires_intent_seal: false,
            wasm_blake3: Some(hex64.to_string()),
            caisson_manifest_digest: Some(prefixed.clone()),
            max_fuel: Some(50_000),
        };
        pinned.validate_caisson_pins().expect("valid pins");
        assert_eq!(
            pinned.canonical_wasm_blake3().as_deref(),
            Some(prefixed.as_str())
        );
        assert_eq!(
            pinned.canonical_manifest_digest().as_deref(),
            Some(prefixed.as_str())
        );

        let mut pdp = TaintPdp::with_secure_defaults();
        pdp.register_declassifier(pinned);
        assert_eq!(
            pdp.declassifier_rule("caisson-c7-v1")
                .and_then(|r| r.max_fuel),
            Some(50_000)
        );
        assert_eq!(pdp.declassifiers().len(), 1);
    }

    #[test]
    fn declassifier_rule_invalid_caisson_pins_fail_closed_in_taint_pdp() {
        let hex64 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let prefixed = format!("blake3:{hex64}");
        let mut pdp = TaintPdp::with_secure_defaults();
        for bad in [
            DeclassifierRule {
                id: "bad-wasm".to_string(),
                allowed_input_c_mask: TAINT_C_CLEAN,
                output_c_mask: TAINT_C_CLEAN,
                endorses_untrusted_integrity: true,
                max_calls_per_session: 5,
                max_output_bytes: 256,
                requires_intent_seal: false,
                wasm_blake3: Some("blake3:not-64-hex".to_string()),
                caisson_manifest_digest: None,
                max_fuel: Some(1000),
            },
            DeclassifierRule {
                id: "bad-manifest".to_string(),
                allowed_input_c_mask: TAINT_C_CLEAN,
                output_c_mask: TAINT_C_CLEAN,
                endorses_untrusted_integrity: true,
                max_calls_per_session: 5,
                max_output_bytes: 256,
                requires_intent_seal: false,
                wasm_blake3: Some(prefixed.clone()),
                caisson_manifest_digest: Some(format!("sha256:{hex64}")),
                max_fuel: Some(1000),
            },
            DeclassifierRule {
                id: "bad-fuel".to_string(),
                allowed_input_c_mask: TAINT_C_CLEAN,
                output_c_mask: TAINT_C_CLEAN,
                endorses_untrusted_integrity: true,
                max_calls_per_session: 5,
                max_output_bytes: 256,
                requires_intent_seal: false,
                wasm_blake3: Some(prefixed),
                caisson_manifest_digest: None,
                max_fuel: Some(0),
            },
        ] {
            let id = bad.id.clone();
            assert!(matches!(
                bad.validate_caisson_pins(),
                Err(TaintError::DeclassifierDenied { .. })
            ));
            pdp.register_declassifier(bad);
            let eval_err = pdp.evaluate_invocation(&ToolInvocationRequest {
                session_id: "sess-bad-pin",
                context_label: TaintLabel::untrusted(),
                arg_labels: &[],
                tool_name: "http:post",
                sink_uri: "https://internal.acme/x",
                payload_bytes: 32,
                declassifier_id: Some(&id),
                has_valid_intent_seal: false,
            });
            assert!(matches!(
                eval_err,
                Err(TaintError::DeclassifierDenied { .. })
            ));
        }
    }
}
