//! Exhaustive Pass-2 corner-case and regression tests for `caplock-taint`:
//! - FIDES `(C, I)` lattice algebra, monotonicity, `taint_c_org_bit` bounds, and reserved `taint_i` bits
//! - `TaintPdp`, `DeclassifierRule`, Hard Context Split, 65,536 vs 65,537 session cap, 48-bit mandate root
//! - `LineageTaintV1` 16-byte codec, strict hex validation, and W3C `baggage` smuggling defenses

use caplock_taint::{
    parse_env_entry, parse_env_value, parse_http_header, parse_w3c_baggage, taint_c_org_bit,
    ContextRole, ContextWindow, DeclassifierRule, IntegrityLevel, LineageError, LineageTaint,
    LineageTaintV1, ProgentRule, SinkClass, TaintError, TaintLabel, TaintPdp,
    ToolInvocationRequest, DEFAULT_MAX_TRACKED_SESSIONS, FLAG_CANARY_ON, FLAG_EBDP_OK,
    FLAG_OOB_SEAL, FLAG_SANDBOXED, LINEAGE_BAGGAGE_KEY, TAINT_C_CLEAN, TAINT_C_FIN_LEDGER,
    TAINT_C_HEALTH_PHI, TAINT_C_IAM_CREDS, TAINT_C_KMS_KEYS, TAINT_C_PII, TAINT_C_PROD_DB,
    TAINT_C_PROPRIETARY_SRC, TAINT_C_SSH_KEYS, TAINT_I_INTERNAL_DB, TAINT_I_ROOT, TAINT_I_SIGNED,
    TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};

const GOLDEN_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const ALT_KEY: [u8; 16] = [0xAA; 16];
const GOLDEN_HEX: &str = "0194b8f27c417e200000000b0009b74b";

// ============================================================================
// 1. Lattice Mathematical Properties & Bounds (`lattice.rs`)
// ============================================================================

#[test]
fn lattice_axioms_associativity_commutativity_idempotency_distributivity_bounds_monotonicity() {
    let bottom = TaintLabel::default();
    assert_eq!(bottom, TaintLabel::new(0, 0));
    let top = TaintLabel::new(u32::MAX, u16::MAX);

    let samples = [
        bottom,
        top,
        TaintLabel::clean_root(),
        TaintLabel::clean_signed(),
        TaintLabel::internal_db(TAINT_C_PROD_DB),
        TaintLabel::secret_signed(TAINT_C_PII | TAINT_C_IAM_CREDS),
        TaintLabel::untrusted(),
        TaintLabel::new(TAINT_C_KMS_KEYS | (1 << 31), TAINT_I_INTERNAL_DB),
        TaintLabel::new(TAINT_C_SSH_KEYS | TAINT_C_HEALTH_PHI, 0x0010),
        TaintLabel::new(0xAAAA_5555, TAINT_I_VIOLATION),
        TaintLabel::new(0x5555_AAAA, TAINT_I_ROOT | TAINT_I_SIGNED),
    ];

    // Identity, bottom, top, idempotency, reflexivity
    for &a in &samples {
        assert_eq!(a.join(a), a, "join idempotency");
        assert_eq!(a.meet(a), a, "meet idempotency");
        assert_eq!(a.join(bottom), a, "bottom is join identity");
        assert_eq!(bottom.join(a), a, "bottom is left join identity");
        assert_eq!(a.meet(bottom), bottom, "bottom is meet absorbing");
        assert_eq!(a.join(top), top, "top is join absorbing");
        assert_eq!(a.meet(top), a, "top is meet identity");
        assert_eq!(top.meet(a), a, "top is left meet identity");
        assert!(a.dominates(bottom), "everything dominates bottom");
        assert!(top.dominates(a), "top dominates everything");
        assert!(a.dominates(a), "reflexivity");
    }

    // Commutativity, absorption, partial order consistency, antisymmetry
    for &a in &samples {
        for &b in &samples {
            assert_eq!(a.join(b), b.join(a), "join commutativity");
            assert_eq!(a.meet(b), b.meet(a), "meet commutativity");
            assert_eq!(a.join(a.meet(b)), a, "absorption join(a, meet(a, b))");
            assert_eq!(a.meet(a.join(b)), a, "absorption meet(a, join(a, b))");

            let leq = b.dominates(a);
            assert_eq!(leq, a.join(b) == b, "leq <-> join consistency");
            assert_eq!(leq, a.meet(b) == a, "leq <-> meet consistency");
            if a.dominates(b) && b.dominates(a) {
                assert_eq!(a, b, "antisymmetry");
            }
            if leq {
                assert!(
                    a.effective_integrity() <= b.effective_integrity(),
                    "effective_integrity must be monotonic: {a:?} <= {b:?}"
                );
            }
        }
    }

    // Associativity, distributivity, transitivity, monotonicity of join & meet
    for &a in &samples {
        for &b in &samples {
            for &c in &samples {
                assert_eq!(a.join(b).join(c), a.join(b.join(c)), "join associativity");
                assert_eq!(a.meet(b).meet(c), a.meet(b.meet(c)), "meet associativity");
                assert_eq!(
                    a.join(b.meet(c)),
                    a.join(b).meet(a.join(c)),
                    "join distributes over meet"
                );
                assert_eq!(
                    a.meet(b.join(c)),
                    a.meet(b).join(a.meet(c)),
                    "meet distributes over join"
                );
                if c.dominates(b) && b.dominates(a) {
                    assert!(c.dominates(a), "transitivity");
                }
                // Monotonicity: a <= b => a ⊔ c <= b ⊔ c and a ⊓ c <= b ⊓ c
                if b.dominates(a) {
                    assert!(b.join(c).dominates(a.join(c)), "join monotonicity");
                    assert!(b.meet(c).dominates(a.meet(c)), "meet monotonicity");
                }
            }
        }
    }
}

#[test]
fn taint_c_org_bit_exhaustive_u8_bounds_zero_overflow_zero_aliasing() {
    let standard_mask = TAINT_C_PII
        | TAINT_C_IAM_CREDS
        | TAINT_C_KMS_KEYS
        | TAINT_C_PROD_DB
        | TAINT_C_SSH_KEYS
        | TAINT_C_FIN_LEDGER
        | TAINT_C_PROPRIETARY_SRC
        | TAINT_C_HEALTH_PHI;
    assert_eq!(standard_mask, 0x0000_00FF);

    let mut org_union = 0_u32;
    for bit_idx in 0_u8..=u8::MAX {
        let res = taint_c_org_bit(bit_idx);
        if (8..=31).contains(&bit_idx) {
            let bit = res.expect("org bit 8..=31 must be Some");
            assert_eq!(bit, 1_u32 << bit_idx);
            assert_eq!(bit.count_ones(), 1);
            assert_eq!(bit & standard_mask, 0, "must not alias standard bits");
            assert_eq!(bit & org_union, 0, "must not alias prior org bits");
            org_union |= bit;
        } else {
            assert_eq!(
                res, None,
                "bit_index {bit_idx} outside 8..=31 MUST return None without panic/wrap"
            );
        }
    }
    assert_eq!(org_union, 0xFFFF_FF00);
}

#[test]
fn reserved_high_taint_i_bits_fail_closed_and_preserve_monotonicity() {
    // Regression: unknown bits in 0x0010..=0x4000 must NEVER elevate to IntegrityLevel::Root.
    for bit in 4_u8..15 {
        let mask = 1_u16 << bit;
        let lbl = TaintLabel::new(TAINT_C_CLEAN, mask);
        assert!(
            lbl.is_untrusted(),
            "bit {bit} (0x{mask:04x}) must be untrusted"
        );
        assert!(!lbl.is_violation());
        assert_eq!(lbl.effective_integrity(), IntegrityLevel::Untrusted);

        let secret_mix = TaintLabel::new(TAINT_C_PII, mask);
        assert!(secret_mix.violates_context_split());
        assert_eq!(
            TaintLabel::secret_signed(TAINT_C_PII).join_checked(lbl),
            Err(TaintError::HardContextSplitViolation {
                taint_c: TAINT_C_PII,
                taint_i: TAINT_I_SIGNED | mask,
            })
        );
    }

    // Exhaustive monotonicity check over all 16 single-bit transitions across all 65,536 masks
    // sampled densely: adding any bit can never improve (lower) effective_integrity.
    for base in [
        0x0000_u16, 0x0001, 0x0002, 0x0004, 0x0007, 0x0008, 0x0010, 0x0400, 0x4000, 0x7FFF, 0x8000,
        0xFFFF,
    ] {
        let base_eff = TaintLabel::new(0, base).effective_integrity();
        for bit in 0_u8..16 {
            let joined = base | (1_u16 << bit);
            let joined_eff = TaintLabel::new(0, joined).effective_integrity();
            assert!(
                joined_eff >= base_eff,
                "monotonicity violated: 0x{base:04x} ({base_eff:?}) -> 0x{joined:04x} ({joined_eff:?})"
            );
        }
    }

    // IntegrityLevel::satisfies_min_integrity 5x5 truth table
    let levels = [
        IntegrityLevel::Root,
        IntegrityLevel::Signed,
        IntegrityLevel::InternalDb,
        IntegrityLevel::Untrusted,
        IntegrityLevel::Violation,
    ];
    for lvl in levels {
        for req in levels {
            let expected = lvl != IntegrityLevel::Violation && (lvl as u8) <= (req as u8);
            assert_eq!(lvl.satisfies_min_integrity(req), expected);
        }
    }

    // compartment_names covers all 8 standard compartments and ignores org bits
    let all_c = TaintLabel::new(u32::MAX, TAINT_I_ROOT);
    assert_eq!(
        all_c.compartment_names(),
        vec![
            "PII",
            "IAM_CREDS",
            "KMS_KEYS",
            "PROD_DB",
            "SSH_KEYS",
            "FIN_LEDGER",
            "PROPRIETARY_SRC",
            "HEALTH_PHI",
        ]
    );
    assert_eq!(
        TaintLabel::new(0xFFFF_FF00, TAINT_I_ROOT).compartment_names(),
        Vec::<&str>::new()
    );
}

// ============================================================================
// 2. DeclassifierRule, Hard Context Split, & TaintPdp (`pdp.rs`)
// ============================================================================

#[test]
fn hard_context_split_context_window_and_pdp_edge_cases() {
    // PrivilegedPlanner rejects untrusted & reserved-high-bit inputs and stays poisoned forever
    let mut planner = ContextWindow::new("planner-edge", ContextRole::PrivilegedPlanner);
    assert_eq!(planner.context_id(), "planner-edge");
    assert_eq!(planner.role(), ContextRole::PrivilegedPlanner);
    planner
        .ingest(TaintLabel::secret_signed(TAINT_C_PII))
        .expect("secret ok");
    planner
        .ingest(TaintLabel::internal_db(TAINT_C_PROD_DB))
        .expect("internal db secret ok");
    assert_eq!(planner.label().taint_c, TAINT_C_PII | TAINT_C_PROD_DB);
    assert!(matches!(
        planner.ingest(TaintLabel::new(0, 0x0010)),
        Err(TaintError::UntrustedDataInPrivilegedContext { .. })
    ));
    assert!(planner.label().is_violation());
    // Subsequent clean Root ingest still fails closed with FlowPoisoned
    assert!(matches!(
        planner.ingest(TaintLabel::clean_root()),
        Err(TaintError::FlowPoisoned { .. })
    ));

    // UntrustedWorker rejects even org-defined secret bit 31 and poisons permanently
    let mut worker = ContextWindow::new("worker-edge", ContextRole::UntrustedWorker);
    worker
        .ingest(TaintLabel::untrusted())
        .expect("untrusted ok");
    let org31 = taint_c_org_bit(31).expect("bit 31");
    assert!(matches!(
        worker.ingest(TaintLabel::new(org31, TAINT_I_UNTRUSTED)),
        Err(TaintError::SecretDataInUntrustedWorker { taint_c, .. }) if taint_c == org31
    ));
    assert!(matches!(
        worker.ingest(TaintLabel::untrusted()),
        Err(TaintError::FlowPoisoned { .. })
    ));

    // TaintPdp folds multiple arg_labels: arg[0] secret + arg[1] untrusted -> HardContextSplitViolation
    let mut pdp = TaintPdp::with_secure_defaults();
    let res = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "split-args",
        context_label: TaintLabel::clean_root(),
        arg_labels: &[
            TaintLabel::secret_signed(TAINT_C_KMS_KEYS),
            TaintLabel::untrusted(),
        ],
        tool_name: "mcp://code-search/query",
        sink_uri: "mcp://code-search",
        payload_bytes: 16,
        declassifier_id: None,
        has_valid_intent_seal: true,
    });
    assert!(matches!(
        res,
        Err(TaintError::HardContextSplitViolation { .. })
    ));

    // Poisoned flow in context or args rejected immediately
    let poisoned = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "poison-args",
        context_label: TaintLabel::clean_root(),
        arg_labels: &[TaintLabel::clean_root().with_violation()],
        tool_name: "mcp://code-search/query",
        sink_uri: "mcp://code-search",
        payload_bytes: 16,
        declassifier_id: None,
        has_valid_intent_seal: true,
    });
    assert!(matches!(poisoned, Err(TaintError::FlowPoisoned { .. })));
}

#[test]
fn pdp_blocks_cross_field_rule_shadowing_tool_over_permissive_sink() {
    // Regression: attacker must NOT bypass `shell:*` (Tier0/Root/EBDP) by supplying a longer
    // permissive `sink_uri` matching `mcp://code-search/*` (ReadOnlyInternal/Untrusted/no EBDP).
    let mut pdp = TaintPdp::with_secure_defaults();

    let err = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "shadow-attack",
        context_label: TaintLabel::untrusted(),
        arg_labels: &[],
        tool_name: "shell:exec",
        sink_uri: "mcp://code-search/evil",
        payload_bytes: 32,
        declassifier_id: None,
        has_valid_intent_seal: false,
    });
    assert!(
        matches!(err, Err(TaintError::UntrustedInvocationBlocked { .. })),
        "shell:exec with permissive sink_uri MUST NOT bypass Tier0 Root policy: {err:?}"
    );

    let err_signed = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "shadow-attack-signed",
        context_label: TaintLabel::clean_signed(),
        arg_labels: &[],
        tool_name: "shell:exec",
        sink_uri: "mcp://code-search/evil",
        payload_bytes: 32,
        declassifier_id: None,
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        err_signed,
        Err(TaintError::UntrustedInvocationBlocked { .. })
    ));

    let ok = pdp
        .evaluate_invocation(&ToolInvocationRequest {
            session_id: "shadow-attack-root",
            context_label: TaintLabel::clean_root(),
            arg_labels: &[],
            tool_name: "shell:exec",
            sink_uri: "mcp://code-search/evil",
            payload_bytes: 32,
            declassifier_id: None,
            has_valid_intent_seal: true,
        })
        .expect("root allowed with strict intersection");
    assert!(ok.requires_ebdp);
    assert_eq!(ok.sink_class, SinkClass::Tier0Critical);
}

#[test]
fn pdp_blocks_cross_field_rule_shadowing_permissive_tool_over_strict_sink() {
    let mut pdp = TaintPdp::with_secure_defaults();
    pdp.register_rule(ProgentRule {
        tool_pattern: "custom:long-permissive-tool:*".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_PII | TAINT_C_PROD_DB,
        required_min_integrity: IntegrityLevel::Untrusted,
        requires_ebdp: false,
        max_calls_per_session: Some(100),
        max_payload_bytes: Some(8192),
    });
    pdp.register_rule(ProgentRule {
        tool_pattern: "https://vault/*".to_string(),
        sink_class: SinkClass::SecretStore,
        max_allowed_taint_c: TAINT_C_PII,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: true,
        max_calls_per_session: Some(1),
        max_payload_bytes: Some(64),
    });

    let c_err = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "rev-shadow",
        context_label: TaintLabel::secret_signed(TAINT_C_PROD_DB),
        arg_labels: &[],
        tool_name: "custom:long-permissive-tool:read",
        sink_uri: "https://vault/secret",
        payload_bytes: 32,
        declassifier_id: None,
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        c_err,
        Err(TaintError::SecretExfiltrationBlocked {
            leaked_compartments,
            ..
        }) if leaked_compartments == TAINT_C_PROD_DB
    ));

    let p_err = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "rev-shadow",
        context_label: TaintLabel::secret_signed(TAINT_C_PII),
        arg_labels: &[],
        tool_name: "custom:long-permissive-tool:read",
        sink_uri: "https://vault/secret",
        payload_bytes: 65,
        declassifier_id: None,
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        p_err,
        Err(TaintError::PayloadCapExceeded { limit: 64, .. })
    ));

    let first = pdp
        .evaluate_invocation(&ToolInvocationRequest {
            session_id: "rev-shadow",
            context_label: TaintLabel::secret_signed(TAINT_C_PII),
            arg_labels: &[],
            tool_name: "custom:long-permissive-tool:read",
            sink_uri: "https://vault/secret",
            payload_bytes: 64,
            declassifier_id: None,
            has_valid_intent_seal: false,
        })
        .expect("first ok");
    assert!(first.requires_ebdp);
    assert_eq!(first.sink_class, SinkClass::SecretStore);

    let second = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "rev-shadow",
        context_label: TaintLabel::secret_signed(TAINT_C_PII),
        arg_labels: &[],
        tool_name: "custom:long-permissive-tool:read",
        sink_uri: "https://vault/secret",
        payload_bytes: 64,
        declassifier_id: None,
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        second,
        Err(TaintError::SessionCallCapExceeded { limit: 1, .. })
    ));
}

#[test]
fn pdp_max_calls_zero_and_u32_max_do_not_pollute_or_overflow() {
    let mut pdp = TaintPdp::with_max_tracked_sessions(2);
    pdp.register_rule(ProgentRule {
        tool_pattern: "zero:tool".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: false,
        max_calls_per_session: Some(0),
        max_payload_bytes: Some(256),
    });
    pdp.register_rule(ProgentRule {
        tool_pattern: "strict:tool".to_string(),
        sink_class: SinkClass::ExternalEgress,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Root,
        requires_ebdp: true,
        max_calls_per_session: Some(u32::MAX),
        max_payload_bytes: Some(64),
    });

    for i in 0..50 {
        let sid = format!("zero-attacker-{i}");
        let err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: &sid,
            context_label: TaintLabel::clean_signed(),
            arg_labels: &[],
            tool_name: "zero:tool",
            sink_uri: "local://zero",
            payload_bytes: 1,
            declassifier_id: None,
            has_valid_intent_seal: false,
        });
        assert!(matches!(
            err,
            Err(TaintError::SessionCallCapExceeded { limit: 0, .. })
        ));
    }

    pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "legit-max",
        context_label: TaintLabel::clean_root(),
        arg_labels: &[],
        tool_name: "strict:tool",
        sink_uri: "local://strict",
        payload_bytes: 64,
        declassifier_id: None,
        has_valid_intent_seal: true,
    })
    .expect("max_calls=u32::MAX works without overflow and zero-cap did not pollute map");

    pdp.register_declassifier(DeclassifierRule {
        id: "decl-zero".to_string(),
        allowed_input_c_mask: TAINT_C_PII,
        output_c_mask: TAINT_C_CLEAN,
        endorses_untrusted_integrity: false,
        max_calls_per_session: 0,
        max_output_bytes: 128,
        requires_intent_seal: false,
        wasm_blake3: None,
        caisson_manifest_digest: None,
        max_fuel: None,
    });
    for i in 0..50 {
        let sid = format!("decl-zero-{i}");
        let err = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: &sid,
            context_label: TaintLabel::secret_signed(TAINT_C_PII),
            arg_labels: &[],
            tool_name: "strict:tool",
            sink_uri: "local://strict",
            payload_bytes: 16,
            declassifier_id: Some("decl-zero"),
            has_valid_intent_seal: true,
        });
        assert!(matches!(
            err,
            Err(TaintError::SessionCallCapExceeded { limit: 0, .. })
        ));
    }
}

#[test]
fn declassifier_atomicity_preserves_quota_on_downstream_denial() {
    let mut pdp = TaintPdp::with_max_tracked_sessions(4);
    pdp.register_rule(ProgentRule {
        tool_pattern: "strict:tool".to_string(),
        sink_class: SinkClass::ExternalEgress,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Root,
        requires_ebdp: true,
        max_calls_per_session: Some(10),
        max_payload_bytes: Some(64),
    });
    pdp.register_declassifier(DeclassifierRule {
        id: "decl-one".to_string(),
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

    // Fails at sink integrity gate (signed < Root because no intent seal)
    let fail_integrity = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "atomic-sess",
        context_label: TaintLabel::untrusted(),
        arg_labels: &[],
        tool_name: "strict:tool",
        sink_uri: "local://strict",
        payload_bytes: 32,
        declassifier_id: Some("decl-one"),
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        fail_integrity,
        Err(TaintError::UntrustedInvocationBlocked { .. })
    ));

    // Fails at sink payload cap (100 > 64) even though declassifier allows 128 bytes
    let fail_payload = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "atomic-sess",
        context_label: TaintLabel::untrusted(),
        arg_labels: &[],
        tool_name: "strict:tool",
        sink_uri: "local://strict",
        payload_bytes: 100,
        declassifier_id: Some("decl-one"),
        has_valid_intent_seal: true,
    });
    assert!(matches!(
        fail_payload,
        Err(TaintError::PayloadCapExceeded { limit: 64, .. })
    ));

    // Valid call MUST STILL SUCCEED because failed attempts never burned declassifier quota
    pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "atomic-sess",
        context_label: TaintLabel::untrusted(),
        arg_labels: &[],
        tool_name: "strict:tool",
        sink_uri: "local://strict",
        payload_bytes: 64,
        declassifier_id: Some("decl-one"),
        has_valid_intent_seal: true,
    })
    .expect("declassifier quota preserved after downstream rejections");

    // Exact exhaustion on 2nd valid call
    assert!(matches!(
        pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "atomic-sess",
            context_label: TaintLabel::untrusted(),
            arg_labels: &[],
            tool_name: "strict:tool",
            sink_uri: "local://strict",
            payload_bytes: 64,
            declassifier_id: Some("decl-one"),
            has_valid_intent_seal: true,
        }),
        Err(TaintError::SessionCallCapExceeded { limit: 1, .. })
    ));
}

#[test]
fn declassifier_compartments_seal_bytes_and_post_declassify_context_split() {
    let mut pdp = TaintPdp::new();
    pdp.register_rule(ProgentRule {
        tool_pattern: "permissive:sink".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_PII,
        required_min_integrity: IntegrityLevel::Untrusted,
        requires_ebdp: false,
        max_calls_per_session: Some(10),
        max_payload_bytes: Some(256),
    });
    pdp.register_declassifier(DeclassifierRule {
        id: "decl-bad-split".to_string(),
        allowed_input_c_mask: TAINT_C_CLEAN,
        output_c_mask: TAINT_C_PII,
        endorses_untrusted_integrity: false,
        max_calls_per_session: 5,
        max_output_bytes: 128,
        requires_intent_seal: false,
        wasm_blake3: None,
        caisson_manifest_digest: None,
        max_fuel: None,
    });
    pdp.register_declassifier(DeclassifierRule {
        id: "decl-pii-seal".to_string(),
        allowed_input_c_mask: TAINT_C_PII,
        output_c_mask: TAINT_C_CLEAN,
        endorses_untrusted_integrity: false,
        max_calls_per_session: 5,
        max_output_bytes: 32,
        requires_intent_seal: true,
        wasm_blake3: None,
        caisson_manifest_digest: None,
        max_fuel: None,
    });

    // Emitting C=PII while keeping I=UNTRUSTED MUST fail Hard Context Split
    let split_err = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "split-decl",
        context_label: TaintLabel::untrusted(),
        arg_labels: &[],
        tool_name: "permissive:sink",
        sink_uri: "local://perm",
        payload_bytes: 16,
        declassifier_id: Some("decl-bad-split"),
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        split_err,
        Err(TaintError::HardContextSplitViolation {
            taint_c: TAINT_C_PII,
            taint_i: TAINT_I_UNTRUSTED,
        })
    ));

    for (label, decl, seal, bytes, expect_payload_err) in [
        (
            TaintLabel::secret_signed(TAINT_C_PII),
            "unknown-decl",
            true,
            16,
            false,
        ),
        (
            TaintLabel::secret_signed(TAINT_C_PII),
            "decl-pii-seal",
            false,
            16,
            false,
        ),
        (
            TaintLabel::secret_signed(TAINT_C_PII | TAINT_C_IAM_CREDS),
            "decl-pii-seal",
            true,
            16,
            false,
        ),
        (
            TaintLabel::secret_signed(TAINT_C_PII),
            "decl-pii-seal",
            true,
            33,
            true,
        ),
    ] {
        let res = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: "s",
            context_label: label,
            arg_labels: &[],
            tool_name: "permissive:sink",
            sink_uri: "local://perm",
            payload_bytes: bytes,
            declassifier_id: Some(decl),
            has_valid_intent_seal: seal,
        });
        if expect_payload_err {
            assert!(matches!(
                res,
                Err(TaintError::PayloadCapExceeded { limit: 32, .. })
            ));
        } else {
            assert!(matches!(res, Err(TaintError::DeclassifierDenied { .. })));
        }
    }
}

#[test]
fn pdp_session_map_cap_exact_65536_vs_65537_fail_closed() {
    assert_eq!(DEFAULT_MAX_TRACKED_SESSIONS, 65_536);
    let mut pdp = TaintPdp::new();
    pdp.register_rule(ProgentRule {
        tool_pattern: "cap:op".to_string(),
        sink_class: SinkClass::ReadOnlyInternal,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: false,
        max_calls_per_session: Some(2),
        max_payload_bytes: Some(64),
    });

    // Exactly 65,536 distinct sessions MUST succeed
    for i in 0..DEFAULT_MAX_TRACKED_SESSIONS {
        let sid = format!("s{i}");
        pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: &sid,
            context_label: TaintLabel::clean_signed(),
            arg_labels: &[],
            tool_name: "cap:op",
            sink_uri: "local://cap",
            payload_bytes: 8,
            declassifier_id: None,
            has_valid_intent_seal: false,
        })
        .expect("session within 65,536 cap must succeed");
    }

    // 65,537th distinct session MUST fail closed!
    let overflow_err = pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "s65536",
        context_label: TaintLabel::clean_signed(),
        arg_labels: &[],
        tool_name: "cap:op",
        sink_uri: "local://cap",
        payload_bytes: 8,
        declassifier_id: None,
        has_valid_intent_seal: false,
    });
    assert!(matches!(
        overflow_err,
        Err(TaintError::SessionCallCapExceeded { limit: 2, .. })
    ));

    // Existing sessions (first, middle, last) STILL work up to their per-session cap
    for existing in ["s0", "s32768", "s65535"] {
        pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: existing,
            context_label: TaintLabel::clean_signed(),
            arg_labels: &[],
            tool_name: "cap:op",
            sink_uri: "local://cap",
            payload_bytes: 8,
            declassifier_id: None,
            has_valid_intent_seal: false,
        })
        .expect("existing session must continue within its cap");

        // 3rd call hits per-session cap of 2
        assert!(matches!(
            pdp.evaluate_invocation(&ToolInvocationRequest {
                session_id: existing,
                context_label: TaintLabel::clean_signed(),
                arg_labels: &[],
                tool_name: "cap:op",
                sink_uri: "local://cap",
                payload_bytes: 8,
                declassifier_id: None,
                has_valid_intent_seal: false,
            }),
            Err(TaintError::SessionCallCapExceeded { limit: 2, .. })
        ));
    }
}

#[test]
fn mandate_root_48bit_accounting_blocks_branch_rotation_and_isolates_tenants() {
    const MANDATE_ROOT_MASK: u64 = 0xFFFF_FFFF_FFFF_0000;
    let mut pdp = TaintPdp::new();
    pdp.register_rule(ProgentRule {
        tool_pattern: "billing:refund".to_string(),
        sink_class: SinkClass::Tier0Critical,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Root,
        requires_ebdp: true,
        max_calls_per_session: Some(2),
        max_payload_bytes: Some(256),
    });

    // Rotating 16-bit branch suffixes under same (tenant, seal_id) produce identical 48-bit root
    let b0 = LineageTaint::build_epoch_prefix(42, "seal-abc", 0x0000);
    let b1 = LineageTaint::build_epoch_prefix(42, "seal-abc", 0x0001);
    let b_max = LineageTaint::build_epoch_prefix(42, "seal-abc", u16::MAX);
    assert_eq!(b0 & MANDATE_ROOT_MASK, b1 & MANDATE_ROOT_MASK);
    assert_eq!(b0 & MANDATE_ROOT_MASK, b_max & MANDATE_ROOT_MASK);
    assert_ne!(b0, b1);
    assert_ne!(b1, b_max);

    for (idx, ep) in [b0, b1, b_max].into_iter().enumerate() {
        let root_sid = format!("{:016x}", ep & MANDATE_ROOT_MASK);
        let res = pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: &root_sid,
            context_label: TaintLabel::clean_root(),
            arg_labels: &[],
            tool_name: "billing:refund",
            sink_uri: "https://billing.internal/refund",
            payload_bytes: 32,
            declassifier_id: None,
            has_valid_intent_seal: true,
        });
        if idx < 2 {
            assert!(res.is_ok(), "call {idx} within mandate cap should succeed");
        } else {
            assert!(
                matches!(
                    res,
                    Err(TaintError::SessionCallCapExceeded { limit: 2, .. })
                ),
                "3rd call with rotated branch suffix MUST hit shared 48-bit mandate cap"
            );
        }
    }

    // Distinct tenant_epoch_low16 (0 vs u16::MAX) or distinct seal_id (incl. "") gets own 48-bit root
    let other_tenant = LineageTaint::build_epoch_prefix(u16::MAX, "seal-abc", 0x0000);
    let empty_seal = LineageTaint::build_epoch_prefix(0, "", 0x0000);
    assert_ne!(other_tenant & MANDATE_ROOT_MASK, b0 & MANDATE_ROOT_MASK);
    assert_ne!(empty_seal & MANDATE_ROOT_MASK, b0 & MANDATE_ROOT_MASK);
    assert_ne!(
        other_tenant & MANDATE_ROOT_MASK,
        empty_seal & MANDATE_ROOT_MASK
    );

    for ep in [other_tenant, empty_seal] {
        let root_sid = format!("{:016x}", ep & MANDATE_ROOT_MASK);
        pdp.evaluate_invocation(&ToolInvocationRequest {
            session_id: &root_sid,
            context_label: TaintLabel::clean_root(),
            arg_labels: &[],
            tool_name: "billing:refund",
            sink_uri: "https://billing.internal/refund",
            payload_bytes: 32,
            declassifier_id: None,
            has_valid_intent_seal: true,
        })
        .expect("distinct 48-bit mandate root has independent call cap");
    }
}

#[test]
fn pdp_narrow_rule_rejects_every_non_monotonic_mutation() {
    let mut pdp = TaintPdp::new();
    pdp.register_rule(ProgentRule {
        tool_pattern: "db:*".to_string(),
        sink_class: SinkClass::MutatingInternal,
        max_allowed_taint_c: TAINT_C_PII,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: false,
        max_calls_per_session: None,
        max_payload_bytes: None,
    });

    // Missing rule & Violation target
    assert!(matches!(
        pdp.narrow_rule("nope:*", 0, IntegrityLevel::Root, true, Some(1), Some(1)),
        Err(TaintError::NonMonotonicPolicy { .. })
    ));
    assert!(matches!(
        pdp.narrow_rule(
            "db:*",
            TAINT_C_PII,
            IntegrityLevel::Violation,
            false,
            None,
            None
        ),
        Err(TaintError::NonMonotonicPolicy { .. })
    ));
    // Valid monotonic tightening: None -> Some caps, false -> true EBDP, Signed -> Root
    pdp.narrow_rule(
        "db:*",
        TAINT_C_PII,
        IntegrityLevel::Root,
        true,
        Some(10),
        Some(1024),
    )
    .expect("strict narrowing ok");
    // Now cannot widen taint_c, weaken integrity, disable EBDP, increase or remove caps
    let illegal_mutations = [
        (
            TAINT_C_PII | TAINT_C_PROD_DB,
            IntegrityLevel::Root,
            true,
            Some(10),
            Some(1024),
        ),
        (
            TAINT_C_PII,
            IntegrityLevel::Signed,
            true,
            Some(10),
            Some(1024),
        ),
        (
            TAINT_C_PII,
            IntegrityLevel::Root,
            false,
            Some(10),
            Some(1024),
        ),
        (
            TAINT_C_PII,
            IntegrityLevel::Root,
            true,
            Some(11),
            Some(1024),
        ),
        (TAINT_C_PII, IntegrityLevel::Root, true, None, Some(1024)),
        (
            TAINT_C_PII,
            IntegrityLevel::Root,
            true,
            Some(10),
            Some(1025),
        ),
        (TAINT_C_PII, IntegrityLevel::Root, true, Some(10), None),
    ];
    for (c, i, ebdp, calls, bytes) in illegal_mutations {
        assert!(pdp.narrow_rule("db:*", c, i, ebdp, calls, bytes).is_err());
    }
}

// ============================================================================
// 3. LineageTaintV1 Codec & W3C Baggage Smuggling Defenses (`lineage.rs`)
// ============================================================================

#[test]
fn lineage_w3c_baggage_rejects_duplicates_quotes_percent_crlf_and_handles_ows_properties() {
    let clean = LineageTaintV1 {
        epoch_prefix: 0x0194_b8f2_7c41_7e20,
        taint_c: TAINT_C_CLEAN,
        taint_i: TAINT_I_ROOT,
        cap_bits: FLAG_OOB_SEAL,
    };
    let clean_hex = clean.encode_hex(&GOLDEN_KEY);
    let tainted_hex = GOLDEN_HEX;

    // 1. Valid complex W3C baggage: multiple commas, tabs/spaces OWS, properties with percent-encoding, quoted sibling
    let valid_cases = [
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
        format!(",,, , {LINEAGE_BAGGAGE_KEY}={tainted_hex} , ,,"),
        format!("\t tenant=acme , \t {LINEAGE_BAGGAGE_KEY} \t = \t {tainted_hex} \t ; hop=1 ; note=a%20b , env=prod \t"),
        format!("note=\"hello, world\", {LINEAGE_BAGGAGE_KEY}={tainted_hex};flag"),
    ];
    for case in &valid_cases {
        let (parsed, flags) =
            parse_w3c_baggage(case, &GOLDEN_KEY).expect("valid W3C baggage must parse");
        assert_eq!(parsed.epoch_prefix, 0x0194_b8f2_7c41_7e20);
        assert_eq!(flags, 0xb74b);
    }

    // 2. CRITICAL: Duplicate `caplock-lineage` keys MUST ALWAYS fail closed!
    let duplicate_cases = [
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex},{LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}, {LINEAGE_BAGGAGE_KEY}={clean_hex}"),
        format!("{LINEAGE_BAGGAGE_KEY}={clean_hex}, other=1, {LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
        format!("{LINEAGE_BAGGAGE_KEY}=00000000000000000000000000000000, {LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}, {LINEAGE_BAGGAGE_KEY}=nothex"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}, \t {LINEAGE_BAGGAGE_KEY} = {clean_hex};hop=2"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}, CAPLOCK-LINEAGE={clean_hex}"),
        format!("CAPLOCK-LINEAGE={clean_hex}, {LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}, {LINEAGE_BAGGAGE_KEY}"),
        format!("{LINEAGE_BAGGAGE_KEY}, {LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
    ];
    for dup in &duplicate_cases {
        assert_eq!(
            parse_w3c_baggage(dup, &GOLDEN_KEY),
            Err(LineageError::DuplicateBaggageMember),
            "duplicate baggage MUST be rejected: `{dup}`"
        );
    }

    // 3. Quoted values, percent-encoded hex, CRLF injection, bare key, unclosed quotes -> InvalidHexFormat
    let malformed_cases = [
        format!("{LINEAGE_BAGGAGE_KEY}=\"{tainted_hex}\""),
        format!("{LINEAGE_BAGGAGE_KEY}=%30%3194b8f27c417e200000000b0009b74b"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}%20"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}\r\n"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex};hop=1\r\n"),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}\n"),
        format!("{LINEAGE_BAGGAGE_KEY}={}", tainted_hex.to_uppercase()),
        format!("{LINEAGE_BAGGAGE_KEY}={}", &tainted_hex[..31]),
        format!("{LINEAGE_BAGGAGE_KEY}={tainted_hex}0"),
        format!("{LINEAGE_BAGGAGE_KEY}=0194b8f27c417e200000000b0009b74g"),
        LINEAGE_BAGGAGE_KEY.to_string(),
        format!("{LINEAGE_BAGGAGE_KEY};hop=1"),
        format!("note=\"unclosed, {LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
    ];
    for bad in &malformed_cases {
        assert_eq!(
            parse_w3c_baggage(bad, &GOLDEN_KEY),
            Err(LineageError::InvalidHexFormat),
            "malformed baggage MUST be rejected: `{bad}`"
        );
    }

    // 4. Empty header, whitespace-only, commas-only, case-only mismatch, smuggled inside quotes -> MissingBaggageMember
    let missing_cases = [
        String::new(),
        "   \t  ".to_string(),
        ", , ,".to_string(),
        format!("CAPLOCK-LINEAGE={tainted_hex}"),
        format!("note=\"x,{LINEAGE_BAGGAGE_KEY}={tainted_hex},y\""),
        format!("other=val;{LINEAGE_BAGGAGE_KEY}={tainted_hex}"),
    ];
    for missing in &missing_cases {
        assert_eq!(
            parse_w3c_baggage(missing, &GOLDEN_KEY),
            Err(LineageError::MissingBaggageMember),
            "absent top-level baggage member MUST return MissingBaggageMember: `{missing}`"
        );
    }
}

#[test]
fn lineage_hex_strictness_and_bitfield_boundaries_round_trip() {
    // Reject uppercase, 31/33 chars, non-hex, UTF-8, NUL, empty, whitespace across HTTP & env parsers
    let bad_hexes = [
        "",
        "0194b8f27c417e200000000b0009b74",   // 31 chars
        "0194b8f27c417e200000000b0009b74b0", // 33 chars
        "0194B8F27C417E200000000B0009B74B",  // uppercase
        "0194b8f27c417e200000000b0009b74B",  // single uppercase char
        "0194b8f27c417e200000000b0009b74g",  // non-hex ASCII
        "0194b8f27c417e200000000b0009b7\0b", // NUL byte
        "0194b8f27c417e200000000b0009b7é",   // multibyte UTF-8 (32 bytes!)
        "0194b8f27c417e200000000b0009b74b ", // trailing space
        "\t0194b8f27c417e200000000b0009b74b",
        "0194b8f27c417e200000000b0009b74b\n",
        "0x0194b8f27c417e200000000b0009b74b",
    ];
    for bad in bad_hexes {
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex(bad, &GOLDEN_KEY),
            Err(LineageError::InvalidHexFormat),
            "bad hex `{bad:?}` must fail"
        );
        assert_eq!(
            parse_http_header(bad, &GOLDEN_KEY),
            Err(LineageError::InvalidHexFormat)
        );
        assert_eq!(
            parse_env_value(bad, &GOLDEN_KEY),
            Err(LineageError::InvalidHexFormat)
        );
    }

    assert_eq!(
        parse_env_entry("CAPLOCK_LINEAGE", &GOLDEN_KEY),
        Err(LineageError::InvalidEnvEntry)
    );
    assert_eq!(
        parse_env_entry(&format!("CAPLOCK_LINEAGE={GOLDEN_HEX}\n"), &GOLDEN_KEY),
        Err(LineageError::InvalidHexFormat)
    );

    // Wrong session key rejected with InvalidMac
    assert_eq!(
        LineageTaintV1::decode_and_verify_hex(GOLDEN_HEX, &ALT_KEY),
        Err(LineageError::InvalidMac)
    );

    // Bitfield extremes round-trip cleanly (0, MAX, cap_bits 0..=15 + high-nibble masking 0xFF -> 0x0F)
    let extremes = [
        LineageTaintV1 {
            epoch_prefix: 0,
            taint_c: 0,
            taint_i: 0,
            cap_bits: 0,
        },
        LineageTaintV1 {
            epoch_prefix: u64::MAX,
            taint_c: u32::MAX,
            taint_i: u16::MAX,
            cap_bits: FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_SANDBOXED | FLAG_CANARY_ON,
        },
        LineageTaintV1::from_label(
            0x8000_0000_0000_0001,
            TaintLabel::new(0x8000_0001, 0x8009),
            0xFF, // masked to 0x0F
        ),
    ];

    for item in extremes {
        let hex = item.encode_hex(&GOLDEN_KEY);
        assert_eq!(hex.len(), 32);
        let (decoded, raw_flags) =
            LineageTaintV1::decode_and_verify_hex(&hex, &GOLDEN_KEY).expect("round trip");
        assert_eq!(decoded.epoch_prefix, item.epoch_prefix);
        assert_eq!(decoded.taint_c, item.taint_c);
        assert_eq!(decoded.taint_i, item.taint_i);
        assert_eq!(decoded.cap_bits, item.cap_bits & 0x0F);
        assert_eq!(raw_flags & 0x000F, u16::from(item.cap_bits & 0x0F));
        assert_eq!(raw_flags >> 4, decoded.compute_mac12(&GOLDEN_KEY));
        assert_eq!(
            decoded.taint_label(),
            TaintLabel::new(item.taint_c, item.taint_i)
        );
    }

    // Even direct struct with unmasked high nibble in cap_bits=0xFF encodes cleanly without corrupting MAC12
    let unmasked = LineageTaintV1 {
        epoch_prefix: 0xDEAD_BEEF_CAFE_BABE,
        taint_c: 0x1234_5678,
        taint_i: 0x0003,
        cap_bits: 0xF5,
    };
    let encoded = unmasked.encode_bytes(&GOLDEN_KEY);
    let (dec, _) =
        LineageTaintV1::decode_and_verify_bytes(&encoded, &GOLDEN_KEY).expect("masked ok");
    assert_eq!(dec.cap_bits, 0x05);
}
