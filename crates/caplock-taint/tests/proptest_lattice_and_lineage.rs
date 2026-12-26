//! Property-based fuzzing & algebraic verification tests for `caplock-taint` v0.2.0:
//! 1. Full bounded distributive lattice axioms & monotonicity on `(C, I)`
//! 2. Hard Context Split biconditional soundness (`join_checked` & `ContextWindow`)
//! 3. `LineageHex` stack encode/decode round-trip & 1-bit tamper rejection
//! 4. W3C `baggage` zero-allocation cursor equivalence vs `Vec` oracle & never-panic fuzz
//! 5. `TaintPdp::narrow_rule` monotonicity & safety preservation
//! 6. Indexed `TaintPdp` matcher exact equivalence vs linear-scan oracle

use core::hash::Hasher;
use std::collections::HashMap;
use std::sync::Mutex;

use caplock_taint::{
    parse_w3c_baggage, ContextRole, ContextWindow, CounterKind, IntegrityLevel, LineageError,
    LineageTaintV1, ProgentRule, SessionCounterStore, SinkClass, TaintError, TaintLabel, TaintPdp,
    ToolInvocationRequest, LINEAGE_BAGGAGE_KEY, LINEAGE_BYTE_LEN, LINEAGE_HEX_LEN, TAINT_C_CLEAN,
    TAINT_I_UNTRUSTED, TAINT_I_VIOLATION,
};
use proptest::prelude::*;
use siphasher::sip::SipHasher24;

fn arb_integrity_level() -> impl Strategy<Value = IntegrityLevel> {
    prop_oneof![
        Just(IntegrityLevel::Root),
        Just(IntegrityLevel::Signed),
        Just(IntegrityLevel::InternalDb),
        Just(IntegrityLevel::Untrusted),
        Just(IntegrityLevel::Violation),
    ]
}

fn arb_valid_min_integrity() -> impl Strategy<Value = IntegrityLevel> {
    prop_oneof![
        Just(IntegrityLevel::Root),
        Just(IntegrityLevel::Signed),
        Just(IntegrityLevel::InternalDb),
        Just(IntegrityLevel::Untrusted),
    ]
}

fn arb_sink_class() -> impl Strategy<Value = SinkClass> {
    prop_oneof![
        Just(SinkClass::ReadOnlyInternal),
        Just(SinkClass::MutatingInternal),
        Just(SinkClass::ExternalEgress),
        Just(SinkClass::SecretStore),
        Just(SinkClass::Tier0Critical),
    ]
}

fn arb_taint_label() -> impl Strategy<Value = TaintLabel> {
    (any::<u32>(), any::<u16>()).prop_map(|(c, i)| TaintLabel::new(c, i))
}

/// Reference `Vec`-based W3C `baggage` oracle mirroring the v0.1.0 `split_baggage_members` algorithm.
fn oracle_parse_w3c_baggage(
    baggage_header: &str,
    session_key: &[u8; 16],
) -> Result<(LineageTaintV1, u16), LineageError> {
    let mut members = Vec::new();
    let bytes = baggage_header.as_bytes();
    let mut start = 0_usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b',' {
            members.push(&baggage_header[start..idx]);
            start = idx + 1;
        }
    }
    if in_quotes {
        return Err(LineageError::InvalidHexFormat);
    }
    members.push(&baggage_header[start..]);

    let mut candidate: Option<&str> = None;
    let mut exact_count: usize = 0;
    let mut case_variant_seen = false;
    let mut malformed_lineage_member = false;

    for raw_member in members {
        let trimmed = raw_member.trim_matches(|c| matches!(c, ' ' | '\t'));
        if trimmed.is_empty() {
            continue;
        }
        let (kv_part, _props) = trimmed.split_once(';').unwrap_or((trimmed, ""));
        if let Some((raw_key, raw_value)) = kv_part.split_once('=') {
            let key = raw_key.trim_matches(|c| matches!(c, ' ' | '\t'));
            if key == LINEAGE_BAGGAGE_KEY {
                exact_count += 1;
                if exact_count > 1 {
                    return Err(LineageError::DuplicateBaggageMember);
                }
                if trimmed.contains('\r') || trimmed.contains('\n') {
                    malformed_lineage_member = true;
                    continue;
                }
                candidate = Some(raw_value.trim_matches(|c| matches!(c, ' ' | '\t')));
            } else if key.eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                case_variant_seen = true;
            }
        } else {
            let bare_key = kv_part.trim_matches(|c| matches!(c, ' ' | '\t'));
            if bare_key == LINEAGE_BAGGAGE_KEY {
                exact_count += 1;
                if exact_count > 1 {
                    return Err(LineageError::DuplicateBaggageMember);
                }
                malformed_lineage_member = true;
            } else if bare_key.eq_ignore_ascii_case(LINEAGE_BAGGAGE_KEY) {
                case_variant_seen = true;
            }
        }
    }

    if exact_count > 1 || (exact_count == 1 && case_variant_seen) {
        return Err(LineageError::DuplicateBaggageMember);
    }
    if malformed_lineage_member {
        return Err(LineageError::InvalidHexFormat);
    }
    match candidate {
        Some(raw_value) => LineageTaintV1::decode_and_verify_hex(raw_value, session_key),
        None => Err(LineageError::MissingBaggageMember),
    }
}

/// Reference linear-scan matcher oracle mirroring the v0.1.0 rule selection semantics.
fn linear_oracle_match<'a>(rules: &'a [ProgentRule], candidate: &str) -> Option<&'a ProgentRule> {
    if let Some(exact) = rules
        .iter()
        .find(|r| !r.tool_pattern.ends_with('*') && r.tool_pattern == candidate)
    {
        return Some(exact);
    }
    rules
        .iter()
        .filter(|r| {
            r.tool_pattern == candidate
                || r.tool_pattern
                    .strip_suffix('*')
                    .is_some_and(|prefix| candidate.starts_with(prefix))
        })
        .max_by_key(|r| r.tool_pattern.len())
}

const fn sink_severity(class: SinkClass) -> u8 {
    match class {
        SinkClass::ReadOnlyInternal => 0,
        SinkClass::MutatingInternal => 1,
        SinkClass::ExternalEgress => 2,
        SinkClass::SecretStore => 3,
        SinkClass::Tier0Critical => 4,
    }
}

type OracleEffectiveRule = (
    String,
    SinkClass,
    u32,
    IntegrityLevel,
    bool,
    Option<(String, usize)>,
);

fn oracle_intersect_rules(
    t: Option<&ProgentRule>,
    s: Option<&ProgentRule>,
) -> Option<OracleEffectiveRule> {
    match (t, s) {
        (None, None) => None,
        (Some(r), None) | (None, Some(r)) => Some((
            r.tool_pattern.clone(),
            r.sink_class,
            r.max_allowed_taint_c,
            r.required_min_integrity,
            r.requires_ebdp,
            r.max_payload_bytes.map(|b| (r.tool_pattern.clone(), b)),
        )),
        (Some(tr), Some(sr)) if tr.tool_pattern == sr.tool_pattern => Some((
            tr.tool_pattern.clone(),
            tr.sink_class,
            tr.max_allowed_taint_c,
            tr.required_min_integrity,
            tr.requires_ebdp,
            tr.max_payload_bytes.map(|b| (tr.tool_pattern.clone(), b)),
        )),
        (Some(tr), Some(sr)) => {
            let sink_more = sink_severity(sr.sink_class) > sink_severity(tr.sink_class);
            let sc = if sink_more {
                sr.sink_class
            } else {
                tr.sink_class
            };
            let mr = if sink_more {
                sr.tool_pattern.clone()
            } else {
                tr.tool_pattern.clone()
            };
            let mi = if (sr.required_min_integrity as u8) < (tr.required_min_integrity as u8) {
                sr.required_min_integrity
            } else {
                tr.required_min_integrity
            };
            let mb = match (tr.max_payload_bytes, sr.max_payload_bytes) {
                (Some(a), Some(b)) if b < a => Some((sr.tool_pattern.clone(), b)),
                (Some(a), _) => Some((tr.tool_pattern.clone(), a)),
                (None, Some(b)) => Some((sr.tool_pattern.clone(), b)),
                (None, None) => None,
            };
            Some((
                mr,
                sc,
                tr.max_allowed_taint_c & sr.max_allowed_taint_c,
                mi,
                tr.requires_ebdp || sr.requires_ebdp,
                mb,
            ))
        }
    }
}

fn oracle_evaluate_stateless(
    rules: &[ProgentRule],
    req: &ToolInvocationRequest<'_>,
) -> Result<(String, SinkClass, bool), TaintError> {
    let mut combined = req.context_label;
    for &arg in req.arg_labels {
        combined = combined.join(arg);
    }
    if combined.is_violation() {
        return Err(TaintError::FlowPoisoned {
            taint_i: combined.taint_i,
        });
    }
    if combined.violates_context_split() {
        return Err(TaintError::HardContextSplitViolation {
            taint_c: combined.taint_c,
            taint_i: combined.taint_i,
        });
    }

    let Some((matched_rule, sink_class, max_c, min_i, req_ebdp, max_bytes)) =
        oracle_intersect_rules(
            linear_oracle_match(rules, req.tool_name),
            linear_oracle_match(rules, req.sink_uri),
        )
    else {
        return Err(TaintError::UnknownSinkDenied {
            tool: req.tool_name.to_string(),
            sink: req.sink_uri.to_string(),
        });
    };

    let leaked = combined.taint_c & !max_c;
    if leaked != TAINT_C_CLEAN {
        return Err(TaintError::SecretExfiltrationBlocked {
            tool: req.tool_name.to_string(),
            sink: req.sink_uri.to_string(),
            leaked_compartments: leaked,
        });
    }
    if !combined
        .effective_integrity()
        .satisfies_min_integrity(min_i)
    {
        return Err(TaintError::UntrustedInvocationBlocked {
            tool: req.tool_name.to_string(),
            sink: req.sink_uri.to_string(),
            taint_i: combined.taint_i,
        });
    }
    if let Some((scope, limit)) = max_bytes {
        if req.payload_bytes > limit {
            return Err(TaintError::PayloadCapExceeded {
                scope,
                actual: req.payload_bytes,
                limit,
            });
        }
    }

    Ok((matched_rule, sink_class, req_ebdp))
}

fn arb_baggage_token(valid_hex: &str) -> impl Strategy<Value = String> {
    prop_oneof![
        Just(format!("{LINEAGE_BAGGAGE_KEY}={valid_hex}")),
        Just(format!(
            " \t {LINEAGE_BAGGAGE_KEY} = {valid_hex} ; hop=1 \t "
        )),
        Just(format!("CAPLOCK-LINEAGE={valid_hex}")),
        Just(format!("{LINEAGE_BAGGAGE_KEY}=\"{valid_hex}\"")),
        Just(format!("{LINEAGE_BAGGAGE_KEY}={valid_hex}\r\n")),
        Just(LINEAGE_BAGGAGE_KEY.to_string()),
        Just(format!("{LINEAGE_BAGGAGE_KEY};prop=1")),
        Just(format!("note=\"a, {LINEAGE_BAGGAGE_KEY}={valid_hex}, b\"")),
        Just("note=\"escaped \\\"quote\\\", comma\"".to_string()),
        Just("note=\"unclosed quote".to_string()),
        Just("tenant=acme".to_string()),
        Just(String::new()),
        "[^,]{0,24}",
    ]
}

fn arb_rule_pattern() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*".to_string()),
        Just("**".to_string()),
        Just("a*".to_string()),
        Just("ab*".to_string()),
        Just("abc*".to_string()),
        Just("ab".to_string()),
        Just("abc".to_string()),
        Just("shell:*".to_string()),
        Just("shell:exec".to_string()),
        Just("shell:exec:*".to_string()),
        Just("mcp://a/*".to_string()),
        Just("mcp://a/b/*".to_string()),
        Just("mcp://a/b/c".to_string()),
        Just("https://sink/*".to_string()),
        Just("https://sink/v1".to_string()),
        Just(String::new()),
    ]
}

fn arb_candidate() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("*".to_string()),
        Just("**".to_string()),
        Just("a".to_string()),
        Just("ab".to_string()),
        Just("abc".to_string()),
        Just("abcd".to_string()),
        Just("shell:exec".to_string()),
        Just("shell:exec:git".to_string()),
        Just("shell:other".to_string()),
        Just("mcp://a/x".to_string()),
        Just("mcp://a/b/c".to_string()),
        Just("mcp://a/b/d".to_string()),
        Just("https://sink/v1".to_string()),
        Just("https://sink/v2".to_string()),
        Just("unknown:tool".to_string()),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 256,
        ..ProptestConfig::default()
    })]

    /// 1. Full bounded distributive lattice axioms & monotonicity on `(C, I)`.
    #[test]
    fn prop_fides_lattice_axioms_and_monotonicity(
        a in arb_taint_label(),
        b in arb_taint_label(),
        c in arb_taint_label(),
    ) {
        let bottom = TaintLabel::new(0, 0);
        let top = TaintLabel::new(u32::MAX, u16::MAX);

        // Bounds & idempotence
        prop_assert_eq!(a.join(a), a);
        prop_assert_eq!(a.meet(a), a);
        prop_assert_eq!(a.join(bottom), a);
        prop_assert_eq!(a.meet(bottom), bottom);
        prop_assert_eq!(a.join(top), top);
        prop_assert_eq!(a.meet(top), a);
        prop_assert!(a.dominates(bottom));
        prop_assert!(top.dominates(a));
        prop_assert!(a.dominates(a));

        // Commutativity, associativity, absorption, distributivity
        prop_assert_eq!(a.join(b), b.join(a));
        prop_assert_eq!(a.meet(b), b.meet(a));
        prop_assert_eq!(a.join(b).join(c), a.join(b.join(c)));
        prop_assert_eq!(a.meet(b).meet(c), a.meet(b.meet(c)));
        prop_assert_eq!(a.join(a.meet(b)), a);
        prop_assert_eq!(a.meet(a.join(b)), a);
        prop_assert_eq!(a.join(b.meet(c)), a.join(b).meet(a.join(c)));
        prop_assert_eq!(a.meet(b.join(c)), a.meet(b).join(a.meet(c)));

        // Dominance partial-order equivalence & monotonicity
        let b_dom_a = b.dominates(a);
        prop_assert_eq!(b_dom_a, a.join(b) == b);
        prop_assert_eq!(b_dom_a, a.meet(b) == a);
        prop_assert!(a.join(b).dominates(a));
        prop_assert!(a.join(b).dominates(b));
        prop_assert!(a.dominates(a.meet(b)));
        prop_assert!(b.dominates(a.meet(b)));

        // Effective integrity monotonicity under join: a <= a ⊔ b => eff(a) <= eff(a ⊔ b)
        prop_assert!(a.effective_integrity() <= a.join(b).effective_integrity());
        prop_assert!(b.effective_integrity() <= a.join(b).effective_integrity());
        prop_assert!(a.meet(b).effective_integrity() <= a.effective_integrity());
    }

    /// 2. Hard Context Split biconditional soundness (`join_checked` and `ContextWindow`).
    #[test]
    fn prop_hard_context_split_biconditional_soundness(
        a in arb_taint_label(),
        b in arb_taint_label(),
    ) {
        let joined = a.join(b);
        let has_violation = (joined.taint_i & TAINT_I_VIOLATION) != 0;
        let has_untrusted = (joined.taint_i & (TAINT_I_UNTRUSTED | 0x7FF0)) != 0;
        let has_secret = joined.taint_c != TAINT_C_CLEAN;

        match a.join_checked(b) {
            Err(TaintError::FlowPoisoned { taint_i }) => {
                prop_assert!(has_violation);
                prop_assert_eq!(taint_i, joined.taint_i);
            }
            Err(TaintError::HardContextSplitViolation { taint_c, taint_i }) => {
                prop_assert!(!has_violation);
                prop_assert!(has_secret && has_untrusted);
                prop_assert_eq!(taint_c, joined.taint_c);
                prop_assert_eq!(taint_i, joined.taint_i);
            }
            Ok(out) => {
                prop_assert!(!has_violation);
                prop_assert!(!(has_secret && has_untrusted));
                prop_assert_eq!(out, joined);
            }
            Err(other) => prop_assert!(false, "unexpected error variant: {other:?}"),
        }

        // ContextWindow role biconditionals on a single ingest of `a`
        let mut planner = ContextWindow::new("planner", ContextRole::PrivilegedPlanner);
        let planner_res = planner.ingest(a);
        let planner_should_ok = !a.is_violation() && !a.is_untrusted();
        prop_assert_eq!(planner_res.is_ok(), planner_should_ok);
        if !planner_should_ok {
            prop_assert!(planner.label().is_violation());
        }

        let mut worker = ContextWindow::new("worker", ContextRole::UntrustedWorker);
        let worker_res = worker.ingest(a);
        let worker_should_ok = !a.is_violation() && !a.is_secret();
        prop_assert_eq!(worker_res.is_ok(), worker_should_ok);
        if !worker_should_ok {
            prop_assert!(worker.label().is_violation());
        }
    }

    /// 3. `LineageHex` stack encode/decode round-trip, trait parity, and 1-bit tamper rejection.
    #[test]
    fn prop_lineage_hex_stack_roundtrip_and_1bit_tamper_rejection(
        epoch_prefix in any::<u64>(),
        taint_c in any::<u32>(),
        taint_i in any::<u16>(),
        cap_bits in any::<u8>(),
        session_key in any::<[u8; 16]>(),
        flip_bit in 0_usize..128,
    ) {
        let tag = LineageTaintV1 {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };

        let stack_hex = tag.encode_hex_stack(&session_key);
        let alloc_hex = tag.encode_hex(&session_key);
        prop_assert_eq!(stack_hex.as_str(), alloc_hex.as_str());
        prop_assert_eq!(stack_hex.as_bytes().len(), LINEAGE_HEX_LEN);
        let displayed = stack_hex.to_string();
        prop_assert_eq!(displayed.as_str(), alloc_hex.as_str());
        let as_str_ref: &str = stack_hex.as_ref();
        let as_bytes_ref: &[u8] = stack_hex.as_ref();
        prop_assert_eq!(as_str_ref, alloc_hex.as_str());
        prop_assert_eq!(as_bytes_ref, alloc_hex.as_bytes());
        prop_assert!(stack_hex.as_bytes().iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

        let (decoded, flags) =
            LineageTaintV1::decode_and_verify_hex(stack_hex.as_str(), &session_key)
                .expect("stack-encoded lineage hex must verify");
        prop_assert_eq!(decoded.epoch_prefix, epoch_prefix);
        prop_assert_eq!(decoded.taint_c, taint_c);
        prop_assert_eq!(decoded.taint_i, taint_i);
        prop_assert_eq!(decoded.cap_bits, cap_bits & 0x0F);
        prop_assert_eq!(flags & 0x000F, u16::from(cap_bits & 0x0F));
        prop_assert_eq!(flags >> 4, decoded.compute_mac12(&session_key));

        // Flip exactly 1 bit in the 128-bit wire representation:
        // - Any flip in the 12 MAC bits (`raw[14]` bits 0..8 or `raw[15]` bits 4..8) MUST ALWAYS
        //   reject with `InvalidMac` (payload unchanged, MAC altered).
        // - Any flip in the 116 payload bits MUST reject unless the 12-bit truncated SipHash-2-4
        //   MAC hits a genuine 1/4096 collision on the mutated payload.
        let mut raw = tag.encode_bytes(&session_key);
        prop_assert_eq!(raw.len(), LINEAGE_BYTE_LEN);
        raw[flip_bit / 8] ^= 1_u8 << (flip_bit % 8);
        let forged_hex = hex::encode(raw);
        let is_mac_bit = (112..120).contains(&flip_bit) || (124..128).contains(&flip_bit);
        match LineageTaintV1::decode_and_verify_hex(&forged_hex, &session_key) {
            Err(LineageError::InvalidMac) => {}
            Ok((forged_decoded, forged_flags)) if !is_mac_bit => {
                prop_assert_ne!(forged_decoded, decoded);
                prop_assert_eq!(forged_decoded.compute_mac12(&session_key), forged_flags >> 4);
            }
            other => prop_assert!(
                false,
                "unexpected 1-bit forgery outcome at bit {flip_bit}: {other:?}"
            ),
        }

        // If any hex digit is 'a'..='f', uppercasing it MUST reject with InvalidHexFormat
        if let Some(pos) = stack_hex.as_bytes().iter().position(|b| matches!(b, b'a'..=b'f')) {
            let mut upper = *stack_hex.as_bytes();
            upper[pos] = upper[pos].to_ascii_uppercase();
            let upper_str = core::str::from_utf8(&upper).expect("ascii");
            prop_assert_eq!(
                LineageTaintV1::decode_and_verify_hex(upper_str, &session_key),
                Err(LineageError::InvalidHexFormat)
            );
        }
    }

    /// 4. W3C `baggage` zero-alloc cursor equivalence vs `Vec` oracle & never-panic arbitrary UTF-8 fuzz.
    #[test]
    fn prop_w3c_baggage_zero_alloc_equivalence_and_never_panic(
        session_key in any::<[u8; 16]>(),
        epoch_prefix in any::<u64>(),
        raw_fuzz in ".*",
        structured_parts in prop::collection::vec(
            arb_baggage_token("0194b8f27c417e200000000b0009b74b"),
            0..6
        ),
    ) {
        // Arbitrary UTF-8 fuzz: never panics and matches reference Vec oracle identically.
        let fuzz_actual = parse_w3c_baggage(&raw_fuzz, &session_key);
        let fuzz_oracle = oracle_parse_w3c_baggage(&raw_fuzz, &session_key);
        prop_assert_eq!(fuzz_actual, fuzz_oracle);

        // Structured adversarial W3C baggage with real freshly-signed token mixed with quotes/dups/CRLF.
        let live_tag = LineageTaintV1::from_label(epoch_prefix, TaintLabel::clean_root(), 0x05);
        let live_hex = live_tag.encode_hex_stack(&session_key);
        let joined = structured_parts
            .join(",")
            .replace("0194b8f27c417e200000000b0009b74b", live_hex.as_str());
        let actual = parse_w3c_baggage(&joined, &session_key);
        let oracle = oracle_parse_w3c_baggage(&joined, &session_key);
        prop_assert_eq!(actual, oracle);
    }

    /// 5. `TaintPdp::narrow_rule` monotonicity: succeeds iff equal-or-stricter, never widens an existing deny into allow.
    #[test]
    fn prop_taint_pdp_narrow_rule_monotonicity(
        old_c in any::<u32>(),
        old_i in arb_valid_min_integrity(),
        old_ebdp in any::<bool>(),
        old_calls in prop::option::of(0_u32..50),
        old_bytes in prop::option::of(0_usize..4096),
        new_c in any::<u32>(),
        new_i in arb_integrity_level(),
        new_ebdp in any::<bool>(),
        new_calls in prop::option::of(0_u32..50),
        new_bytes in prop::option::of(0_usize..4096),
        req_label in arb_taint_label(),
        req_payload in 0_usize..4096,
    ) {
        let mut pdp_before = TaintPdp::new();
        pdp_before.register_rule(ProgentRule {
            tool_pattern: "svc:*".to_string(),
            sink_class: SinkClass::MutatingInternal,
            max_allowed_taint_c: old_c,
            required_min_integrity: old_i,
            requires_ebdp: old_ebdp,
            max_calls_per_session: old_calls,
            max_payload_bytes: old_bytes,
        });

        let expected_ok = !matches!(new_i, IntegrityLevel::Violation)
            && (new_c & !old_c) == 0
            && (new_i as u8) <= (old_i as u8)
            && (!old_ebdp || new_ebdp)
            && old_calls.is_none_or(|oc| new_calls.is_some_and(|nc| nc <= oc))
            && old_bytes.is_none_or(|ob| new_bytes.is_some_and(|nb| nb <= ob));

        let mut pdp_after = pdp_before.clone();
        let res = pdp_after.narrow_rule("svc:*", new_c, new_i, new_ebdp, new_calls, new_bytes);
        prop_assert_eq!(res.is_ok(), expected_ok);

        let req = ToolInvocationRequest {
            session_id: "mono-sess",
            context_label: req_label,
            arg_labels: &[],
            tool_name: "svc:write",
            sink_uri: "local://svc",
            payload_bytes: req_payload,
            declassifier_id: None,
            has_valid_intent_seal: true,
        };

        let before_dec = pdp_before.evaluate_invocation(&req);
        let after_dec = pdp_after.evaluate_invocation(&req);

        if expected_ok {
            // Monotonic safety: anything denied BEFORE narrowing MUST remain denied AFTER narrowing.
            if before_dec.is_err() {
                prop_assert!(after_dec.is_err());
            }
            // If allowed after narrowing, EBDP requirement can only strengthen (false -> true).
            if let (Ok(b), Ok(a)) = (&before_dec, &after_dec) {
                if b.requires_ebdp {
                    prop_assert!(a.requires_ebdp);
                }
            }
        } else {
            // Rejected non-monotonic mutation MUST leave policy state completely unchanged.
            prop_assert_eq!(before_dec, after_dec);
        }
    }

    /// 6. Indexed `TaintPdp` matcher matches linear-scan oracle across overlapping exact/wildcard rules and replacements.
    #[test]
    fn prop_taint_pdp_indexed_matcher_matches_linear_oracle(
        rule_specs in prop::collection::vec(
            (
                arb_rule_pattern(),
                arb_sink_class(),
                any::<u32>(),
                arb_valid_min_integrity(),
                any::<bool>(),
                prop::option::of(0_usize..2048),
            ),
            0..12
        ),
        tool_name in arb_candidate(),
        sink_uri in arb_candidate(),
        context_label in arb_taint_label(),
        payload_bytes in 0_usize..2048,
    ) {
        let mut pdp = TaintPdp::new();
        let mut oracle_rules: Vec<ProgentRule> = Vec::new();

        for (pat, sc, max_c, min_i, req_ebdp, max_bytes) in rule_specs {
            let rule = ProgentRule {
                tool_pattern: pat,
                sink_class: sc,
                max_allowed_taint_c: max_c,
                required_min_integrity: min_i,
                requires_ebdp: req_ebdp,
                max_calls_per_session: None,
                max_payload_bytes: max_bytes,
            };
            if let Some(existing) = oracle_rules.iter_mut().find(|r| r.tool_pattern == rule.tool_pattern) {
                *existing = rule.clone();
            } else {
                oracle_rules.push(rule.clone());
            }
            pdp.register_rule(rule);
        }

        let req = ToolInvocationRequest {
            session_id: "oracle-sess",
            context_label,
            arg_labels: &[],
            tool_name: &tool_name,
            sink_uri: &sink_uri,
            payload_bytes,
            declassifier_id: None,
            has_valid_intent_seal: true,
        };

        let actual = pdp
            .evaluate_invocation(&req)
            .map(|d| (d.matched_rule, d.sink_class, d.requires_ebdp));
        let expected = oracle_evaluate_stateless(&oracle_rules, &req);
        prop_assert_eq!(actual, expected);
    }
}

/// Independent reference field-repack `decode_and_verify_bytes` oracle mirroring the v0.2.0
/// unpack-then-repack algorithm (`u64::to_be_bytes` || `u32::to_be_bytes` || `u16::to_be_bytes`
/// || `cap_bits`).
fn oracle_field_repack_decode_and_verify_bytes(
    raw: &[u8; LINEAGE_BYTE_LEN],
    session_key: &[u8; 16],
) -> Result<(LineageTaintV1, u16), LineageError> {
    let epoch_prefix = u64::from_be_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let taint_c = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let taint_i = u16::from_be_bytes([raw[12], raw[13]]);
    let flags = u16::from_be_bytes([raw[14], raw[15]]);
    let cap_bits = (flags & 0x000F) as u8;
    let received_mac12 = flags >> 4;

    let mut mac_input = [0_u8; 15];
    mac_input[0..8].copy_from_slice(&epoch_prefix.to_be_bytes());
    mac_input[8..12].copy_from_slice(&taint_c.to_be_bytes());
    mac_input[12..14].copy_from_slice(&taint_i.to_be_bytes());
    mac_input[14] = cap_bits & 0x0F;

    let mut h = SipHasher24::new_with_key(session_key);
    h.write(&mac_input);
    let expected_mac12 = (h.finish() & 0x0FFF) as u16;
    if (received_mac12 ^ expected_mac12) != 0 {
        return Err(LineageError::InvalidMac);
    }

    Ok((
        LineageTaintV1 {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        },
        flags,
    ))
}

/// Minimal mutex-backed `SessionCounterStore` for testing `evaluate_with_counters` parity.
#[derive(Default)]
struct SimpleCounterTables {
    rules: HashMap<[u8; 16], u32>,
    declassifiers: HashMap<[u8; 16], u32>,
}

#[derive(Default)]
struct SimpleCounterStore {
    inner: Mutex<SimpleCounterTables>,
}

impl SessionCounterStore for SimpleCounterStore {
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool {
        let guard = self.inner.lock().expect("lock");
        let map = match kind {
            CounterKind::Rule => &guard.rules,
            CounterKind::Declassifier => &guard.declassifiers,
        };
        match map.get(&key).copied() {
            Some(cur) => cur < limit,
            None => limit > 0 && map.len() < max_tracked_sessions,
        }
    }

    fn try_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32> {
        let mut guard = self.inner.lock().expect("lock");
        let map = match kind {
            CounterKind::Rule => &mut guard.rules,
            CounterKind::Declassifier => &mut guard.declassifiers,
        };
        if let Some(cur) = map.get_mut(&key) {
            if *cur >= limit {
                return None;
            }
            *cur = cur.saturating_add(1);
            Some(*cur)
        } else {
            if limit == 0 || map.len() >= max_tracked_sessions {
                return None;
            }
            map.insert(key, 1);
            Some(1)
        }
    }

    fn rollback_increment(&self, kind: CounterKind, key: [u8; 16]) {
        let mut guard = self.inner.lock().expect("lock");
        let map = match kind {
            CounterKind::Rule => &mut guard.rules,
            CounterKind::Declassifier => &mut guard.declassifiers,
        };
        if let Some(cur) = map.get_mut(&key) {
            if *cur <= 1 {
                map.remove(&key);
            } else {
                *cur -= 1;
            }
        }
    }
}

fn arb_wildcard_only_pattern() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("*".to_string()),
        Just("**".to_string()),
        Just("a*".to_string()),
        Just("ab*".to_string()),
        Just("ac*".to_string()),
        Just("shell:*".to_string()),
        Just("aws:iam:*".to_string()),
        Just("http:*".to_string()),
        Just("mcp://service-10/*".to_string()),
        Just("mcp://service-12/*".to_string()),
        Just("mcp://code-search/*".to_string()),
        Just("α*".to_string()),
        Just("αβ*".to_string()),
    ]
}

fn arb_extended_rule_pattern() -> impl Strategy<Value = String> {
    prop_oneof![
        arb_rule_pattern(),
        arb_wildcard_only_pattern(),
        Just("mcp://service-12".to_string()),
        Just("mcp://service-12/query".to_string()),
        Just("αβ".to_string()),
    ]
}

fn arb_extended_candidate() -> impl Strategy<Value = String> {
    prop_oneof![
        arb_candidate(),
        Just("ac".to_string()),
        Just("acx".to_string()),
        Just("aws:iam:AssumeRole".to_string()),
        Just("http:post".to_string()),
        Just("mcp://service-10/query".to_string()),
        Just("mcp://service-12/query".to_string()),
        Just("mcp://service-12".to_string()),
        Just("mcp://code-search/query".to_string()),
        Just("zzz://unmatched".to_string()),
        Just("α".to_string()),
        Just("αβ".to_string()),
        Just("αβγ".to_string()),
        Just("αδ".to_string()),
        Just("β".to_string()),
    ]
}

fn arb_non_lower_hex_ascii_byte() -> impl Strategy<Value = u8> {
    (0_u8..=127_u8).prop_filter(
        "must not be lowercase hex",
        |b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'),
    )
}

/// 7. Exhaustive 256-byte LUT bijection for `HEX_PAIRS` and strict rejection for `HEX_DECODE_LOWER`.
#[test]
fn hex_lut_exhaustive_256_byte_bijection_and_strict_rejection() {
    let key: [u8; 16] = [
        0x10, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];

    // Cover every single byte value 0x00..=0xFF inside bytes 0..14 across 19 tags (19 * 14 = 266 >= 256).
    let mut seen_bytes = [false; 256];
    for chunk in 0_usize..19 {
        let mut buf = [0_u8; 14];
        for (j, slot) in buf.iter_mut().enumerate() {
            let val = u8::try_from((chunk * 14 + j) & 0xFF).expect("masked byte");
            *slot = val;
            seen_bytes[usize::from(val)] = true;
        }
        let tag = LineageTaintV1 {
            epoch_prefix: u64::from_be_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            taint_c: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            taint_i: u16::from_be_bytes([buf[12], buf[13]]),
            cap_bits: u8::try_from(chunk & 0x0F).expect("nibble"),
        };

        let raw = tag.encode_bytes(&key);
        let stack_hex = tag.encode_hex_stack(&key);
        let expected_hex = hex::encode(raw);
        assert_eq!(stack_hex.as_str(), expected_hex);

        let (decoded, flags) =
            LineageTaintV1::decode_and_verify_hex(stack_hex.as_str(), &key).expect("round-trip");
        assert_eq!(decoded, tag);
        assert_eq!(flags, u16::from_be_bytes([raw[14], raw[15]]));
    }
    assert!(
        seen_bytes.iter().all(|&s| s),
        "all 256 byte values must be exercised"
    );

    // Exhaustively test EVERY ASCII byte 0x00..=0x7F at both high and low nibble positions.
    let base_tag = LineageTaintV1::from_label(0x0123_4567_89ab_cdef, TaintLabel::clean_root(), 0x5);
    let valid_bytes = *base_tag.encode_hex_stack(&key).as_bytes();
    for pos in [0_usize, 1, 14, 15, 30, 31] {
        for byte in 0_u8..=127_u8 {
            let mut mutated = valid_bytes;
            mutated[pos] = byte;
            let s = core::str::from_utf8(&mutated).expect("ascii");
            let res = LineageTaintV1::decode_and_verify_hex(s, &key);
            if matches!(byte, b'0'..=b'9' | b'a'..=b'f') {
                assert_ne!(
                    res,
                    Err(LineageError::InvalidHexFormat),
                    "valid lowercase hex byte 0x{byte:02x} at pos {pos} must pass format check"
                );
            } else {
                assert_eq!(
                    res,
                    Err(LineageError::InvalidHexFormat),
                    "invalid byte 0x{byte:02x} at pos {pos} MUST be rejected with InvalidHexFormat"
                );
            }
        }
    }

    // Non-ASCII valid UTF-8 strings with exact byte length 32 MUST reject with InvalidHexFormat.
    let utf8_2b = "é".repeat(16); // 16 * 2 = 32 bytes
    assert_eq!(utf8_2b.len(), LINEAGE_HEX_LEN);
    assert_eq!(
        LineageTaintV1::decode_and_verify_hex(&utf8_2b, &key),
        Err(LineageError::InvalidHexFormat)
    );
    let utf8_4b = "🦀".repeat(8); // 8 * 4 = 32 bytes
    assert_eq!(utf8_4b.len(), LINEAGE_HEX_LEN);
    assert_eq!(
        LineageTaintV1::decode_and_verify_hex(&utf8_4b, &key),
        Err(LineageError::InvalidHexFormat)
    );

    // Wrong lengths, 0x prefix, and whitespace wrappers MUST reject with InvalidHexFormat.
    let valid_str = core::str::from_utf8(&valid_bytes).expect("ascii");
    for bad_len in 0_usize..=64 {
        if bad_len == LINEAGE_HEX_LEN {
            continue;
        }
        let s = "a".repeat(bad_len);
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex(&s, &key),
            Err(LineageError::InvalidHexFormat)
        );
    }
    for wrapped in [
        format!("0x{valid_str}"),
        format!(" {valid_str}"),
        format!("{valid_str} "),
        format!("\t{valid_str}"),
        format!("{valid_str}\n"),
    ] {
        assert_eq!(
            LineageTaintV1::decode_and_verify_hex(&wrapped, &key),
            Err(LineageError::InvalidHexFormat)
        );
    }
}

fn make_edge_rule(pat: &str, class: SinkClass, ebdp: bool) -> ProgentRule {
    ProgentRule {
        tool_pattern: pat.to_string(),
        sink_class: class,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: ebdp,
        max_calls_per_session: Some(10),
        max_payload_bytes: Some(512),
    }
}

fn eval_same_tool_sink(pdp: &mut TaintPdp, cand: &str) -> Result<String, TaintError> {
    pdp.evaluate_invocation(&ToolInvocationRequest {
        session_id: "edge-sess",
        context_label: TaintLabel::clean_root(),
        arg_labels: &[],
        tool_name: cand,
        sink_uri: cand,
        payload_bytes: 4,
        declassifier_id: None,
        has_valid_intent_seal: true,
    })
    .map(|d| d.matched_rule)
}

/// 8. Deterministic edge cases for `TaintPdp` first/last-byte pre-check, bare `"*"`, and dedup.
#[test]
fn taint_pdp_first_byte_last_byte_and_wildcard_star_edge_cases() {
    // Empty PDP fails closed on "", "*", and normal tools.
    let mut empty = TaintPdp::new();
    for cand in ["", "*", "shell:exec"] {
        assert!(matches!(
            eval_same_tool_sink(&mut empty, cand),
            Err(TaintError::UnknownSinkDenied { .. })
        ));
    }

    // Bare "*" alone matches "", "*", and arbitrary tools; re-registering updates in place;
    // narrow_rule("*") enforces strict monotonicity.
    let mut star_only = TaintPdp::new();
    star_only.register_rule(make_edge_rule("*", SinkClass::ReadOnlyInternal, false));
    for cand in ["", "*", "anything:here"] {
        assert_eq!(
            eval_same_tool_sink(&mut star_only, cand).expect("star"),
            "*"
        );
    }
    star_only.register_rule(make_edge_rule("*", SinkClass::ExternalEgress, true));
    assert_eq!(star_only.rules().len(), 1);
    star_only
        .narrow_rule(
            "*",
            TAINT_C_CLEAN,
            IntegrityLevel::Root,
            true,
            Some(5),
            Some(64),
        )
        .expect("narrowing bare star succeeds");
    assert!(matches!(
        star_only.narrow_rule(
            "*",
            TAINT_C_CLEAN,
            IntegrityLevel::Signed,
            true,
            Some(5),
            Some(64)
        ),
        Err(TaintError::NonMonotonicPolicy { .. })
    ));

    // Exact "" beats bare "*"; "**" beats bare "*" on "*" and "**"; UTF-8 prefixes match cleanly.
    let mut pdp = TaintPdp::new();
    for (pat, class, ebdp) in [
        ("*", SinkClass::ReadOnlyInternal, false),
        ("", SinkClass::MutatingInternal, true),
        ("**", SinkClass::ExternalEgress, true),
        ("mcp://service-10/*", SinkClass::ReadOnlyInternal, false),
        ("mcp://service-12/*", SinkClass::Tier0Critical, true),
        ("α*", SinkClass::ReadOnlyInternal, false),
        ("αβ*", SinkClass::SecretStore, true),
    ] {
        pdp.register_rule(make_edge_rule(pat, class, ebdp));
    }

    for (cand, expected_rule) in [
        ("", ""),
        ("*", "**"),
        ("**", "**"),
        ("mcp://service-12/query", "mcp://service-12/*"),
        // Same first byte 'm', differing last byte '2' vs '/' -> falls through to "*"
        ("mcp://service-12", "*"),
        // Absent first byte 'z' -> skipped by bitmap, falls through to "*"
        ("zzz://none", "*"),
        // UTF-8 multi-byte prefix precedence
        ("αβγ", "αβ*"),
        ("αδ", "α*"),
        ("β", "*"),
    ] {
        assert_eq!(
            eval_same_tool_sink(&mut pdp, cand).expect("match"),
            expected_rule,
            "candidate `{cand}` should match `{expected_rule}`"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: None,
        cases: 256,
        ..ProptestConfig::default()
    })]

    /// 9. `HEX_PAIRS` / `HEX_DECODE_LOWER` LUT bijection + uppercase/non-hex/control-char/UTF-8 rejection.
    #[test]
    fn prop_hex_lut_bijection_and_adversarial_mutation_rejection(
        epoch_prefix in any::<u64>(),
        taint_c in any::<u32>(),
        taint_i in any::<u16>(),
        cap_bits in any::<u8>(),
        session_key in any::<[u8; 16]>(),
        mut_pos in 0_usize..LINEAGE_HEX_LEN,
        bad_ascii in arb_non_lower_hex_ascii_byte(),
        utf8_pos in 0_usize..=(LINEAGE_HEX_LEN - 2),
        two_byte_ch in proptest::char::range('\u{0080}', '\u{07FF}'),
    ) {
        let tag = LineageTaintV1 {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };
        let raw = tag.encode_bytes(&session_key);
        let stack_hex = tag.encode_hex_stack(&session_key);
        let oracle_hex = hex::encode(raw);
        prop_assert_eq!(stack_hex.as_str(), oracle_hex.as_str());

        let (decoded, flags) =
            LineageTaintV1::decode_and_verify_hex(stack_hex.as_str(), &session_key)
                .expect("valid LUT-encoded hex must decode");
        prop_assert_eq!(decoded.epoch_prefix, epoch_prefix);
        prop_assert_eq!(decoded.taint_c, taint_c);
        prop_assert_eq!(decoded.taint_i, taint_i);
        prop_assert_eq!(decoded.cap_bits, cap_bits & 0x0F);
        prop_assert_eq!(flags, u16::from_be_bytes([raw[14], raw[15]]));

        // Single non-lowercase-hex ASCII byte (uppercase A-F, control char, whitespace, symbol) rejected
        let mut mutated = *stack_hex.as_bytes();
        mutated[mut_pos] = bad_ascii;
        let mutated_str = core::str::from_utf8(&mutated).expect("ascii");
        prop_assert_eq!(
            LineageTaintV1::decode_and_verify_hex(mutated_str, &session_key),
            Err(LineageError::InvalidHexFormat)
        );

        // Splice a 2-byte non-ASCII UTF-8 character preserving exact 32-byte length -> rejected
        let mut utf8_buf = [0_u8; 2];
        let encoded_ch = two_byte_ch.encode_utf8(&mut utf8_buf);
        prop_assert_eq!(encoded_ch.len(), 2);
        let mut utf8_bytes = *stack_hex.as_bytes();
        utf8_bytes[utf8_pos] = utf8_buf[0];
        utf8_bytes[utf8_pos + 1] = utf8_buf[1];
        let utf8_str = core::str::from_utf8(&utf8_bytes).expect("valid utf8");
        prop_assert_eq!(utf8_str.len(), LINEAGE_HEX_LEN);
        prop_assert_eq!(
            LineageTaintV1::decode_and_verify_hex(utf8_str, &session_key),
            Err(LineageError::InvalidHexFormat)
        );
    }

    /// 10. Zero-repack `decode_and_verify_bytes` vs independent field-repack MAC parity.
    #[test]
    fn prop_zero_repack_decode_and_verify_bytes_mac_parity(
        epoch_prefix in any::<u64>(),
        taint_c in any::<u32>(),
        taint_i in any::<u16>(),
        cap_bits in any::<u8>(),
        session_key in any::<[u8; 16]>(),
        random_raw in any::<[u8; LINEAGE_BYTE_LEN]>(),
        flip_bit in 0_usize..128,
    ) {
        let tag = LineageTaintV1 {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };
        let encoded = tag.encode_bytes(&session_key);

        // 1. Valid encoded bytes: zero-repack matches field-repack oracle identically.
        let actual_valid = LineageTaintV1::decode_and_verify_bytes(&encoded, &session_key);
        let oracle_valid = oracle_field_repack_decode_and_verify_bytes(&encoded, &session_key);
        prop_assert_eq!(&actual_valid, &oracle_valid);
        prop_assert!(actual_valid.is_ok());

        // 2. Single-bit flipped wire bytes: zero-repack MUST match field-repack identically
        //    (including rare 1/4096 12-bit MAC collisions on payload flips), and flipping any
        //    of the 12 MAC bits MUST always reject with InvalidMac.
        let mut flipped = encoded;
        flipped[flip_bit / 8] ^= 1_u8 << (flip_bit % 8);
        let actual_flip = LineageTaintV1::decode_and_verify_bytes(&flipped, &session_key);
        let oracle_flip = oracle_field_repack_decode_and_verify_bytes(&flipped, &session_key);
        prop_assert_eq!(&actual_flip, &oracle_flip);
        let mac_bit_idx = flip_bit % 12;
        let mut mac_flipped = encoded;
        if mac_bit_idx < 8 {
            mac_flipped[14] ^= 1_u8 << mac_bit_idx;
        } else {
            mac_flipped[15] ^= 1_u8 << (mac_bit_idx - 4);
        }
        prop_assert_eq!(
            LineageTaintV1::decode_and_verify_bytes(&mac_flipped, &session_key),
            Err(LineageError::InvalidMac)
        );

        // 3. Completely arbitrary 16-byte raw payload (even rare 1/4096 accidental MAC collisions):
        //    zero-repack and field-repack MUST agree bit-for-bit.
        let actual_rand = LineageTaintV1::decode_and_verify_bytes(&random_raw, &session_key);
        let oracle_rand = oracle_field_repack_decode_and_verify_bytes(&random_raw, &session_key);
        prop_assert_eq!(actual_rand, oracle_rand);
    }

    /// 11. Wildcard-only `TaintPdp` (`exact_rules.is_empty()`) matches linear-scan oracle.
    #[test]
    fn prop_taint_pdp_wildcard_only_empty_exact_rules_matches_linear_oracle(
        rule_specs in prop::collection::vec(
            (
                arb_wildcard_only_pattern(),
                arb_sink_class(),
                any::<u32>(),
                arb_valid_min_integrity(),
                any::<bool>(),
                prop::option::of(0_usize..2048),
            ),
            0..14
        ),
        tool_name in arb_extended_candidate(),
        sink_uri in arb_extended_candidate(),
        same_tool_sink in any::<bool>(),
        context_label in arb_taint_label(),
        payload_bytes in 0_usize..2048,
    ) {
        let mut pdp = TaintPdp::new();
        let mut oracle_rules: Vec<ProgentRule> = Vec::new();

        for (pat, sc, max_c, min_i, req_ebdp, max_bytes) in rule_specs {
            let rule = ProgentRule {
                tool_pattern: pat,
                sink_class: sc,
                max_allowed_taint_c: max_c,
                required_min_integrity: min_i,
                requires_ebdp: req_ebdp,
                max_calls_per_session: None,
                max_payload_bytes: max_bytes,
            };
            if let Some(existing) = oracle_rules.iter_mut().find(|r| r.tool_pattern == rule.tool_pattern) {
                *existing = rule.clone();
            } else {
                oracle_rules.push(rule.clone());
            }
            pdp.register_rule(rule);
        }

        let eff_sink = if same_tool_sink {
            tool_name.as_str()
        } else {
            sink_uri.as_str()
        };
        let req = ToolInvocationRequest {
            session_id: "wc-only-sess",
            context_label,
            arg_labels: &[],
            tool_name: &tool_name,
            sink_uri: eff_sink,
            payload_bytes,
            declassifier_id: None,
            has_valid_intent_seal: true,
        };

        let expected = oracle_evaluate_stateless(&oracle_rules, &req);
        let actual_mut = pdp
            .evaluate_invocation(&req)
            .map(|d| (d.matched_rule, d.sink_class, d.requires_ebdp));
        let counters = SimpleCounterStore::default();
        let actual_shared = pdp
            .evaluate_with_counters(&req, &counters)
            .map(|d| (d.matched_rule, d.sink_class, d.requires_ebdp));

        prop_assert_eq!(&actual_mut, &expected);
        prop_assert_eq!(&actual_shared, &expected);
    }

    /// 12. Mixed exact, prefix, bare `"*"`, and UTF-8 `TaintPdp` matches linear-scan oracle.
    #[test]
    fn prop_taint_pdp_mixed_exact_prefix_star_and_dedup_matches_linear_oracle(
        rule_specs in prop::collection::vec(
            (
                arb_extended_rule_pattern(),
                arb_sink_class(),
                any::<u32>(),
                arb_valid_min_integrity(),
                any::<bool>(),
                prop::option::of(0_usize..2048),
            ),
            0..16
        ),
        tool_name in arb_extended_candidate(),
        sink_uri in arb_extended_candidate(),
        same_tool_sink in any::<bool>(),
        context_label in arb_taint_label(),
        payload_bytes in 0_usize..2048,
    ) {
        let mut pdp = TaintPdp::new();
        let mut oracle_rules: Vec<ProgentRule> = Vec::new();

        for (pat, sc, max_c, min_i, req_ebdp, max_bytes) in rule_specs {
            let rule = ProgentRule {
                tool_pattern: pat,
                sink_class: sc,
                max_allowed_taint_c: max_c,
                required_min_integrity: min_i,
                requires_ebdp: req_ebdp,
                max_calls_per_session: None,
                max_payload_bytes: max_bytes,
            };
            if let Some(existing) = oracle_rules.iter_mut().find(|r| r.tool_pattern == rule.tool_pattern) {
                *existing = rule.clone();
            } else {
                oracle_rules.push(rule.clone());
            }
            pdp.register_rule(rule);
        }

        let eff_sink = if same_tool_sink {
            tool_name.as_str()
        } else {
            sink_uri.as_str()
        };
        let req = ToolInvocationRequest {
            session_id: "mixed-dedup-sess",
            context_label,
            arg_labels: &[],
            tool_name: &tool_name,
            sink_uri: eff_sink,
            payload_bytes,
            declassifier_id: None,
            has_valid_intent_seal: true,
        };

        let expected = oracle_evaluate_stateless(&oracle_rules, &req);
        let actual_mut = pdp
            .evaluate_invocation(&req)
            .map(|d| (d.matched_rule, d.sink_class, d.requires_ebdp));
        let counters = SimpleCounterStore::default();
        let actual_shared = pdp
            .evaluate_with_counters(&req, &counters)
            .map(|d| (d.matched_rule, d.sink_class, d.requires_ebdp));

        prop_assert_eq!(&actual_mut, &expected);
        prop_assert_eq!(&actual_shared, &expected);
    }

    /// 13. Deduplicated `tool_name == sink_uri` charges per-session call caps exactly once per call.
    #[test]
    fn prop_taint_pdp_same_tool_and_sink_dedup_single_counter_charge(
        pattern in prop_oneof![
            Just("*".to_string()),
            Just("shell:*".to_string()),
            Just("shell:exec".to_string()),
        ],
        limit in 0_u32..=4,
    ) {
        let mut pdp_mut = TaintPdp::new();
        pdp_mut.register_rule(ProgentRule {
            tool_pattern: pattern.clone(),
            sink_class: SinkClass::Tier0Critical,
            max_allowed_taint_c: TAINT_C_CLEAN,
            required_min_integrity: IntegrityLevel::Root,
            requires_ebdp: true,
            max_calls_per_session: Some(limit),
            max_payload_bytes: Some(256),
        });
        let pdp_shared = pdp_mut.clone();
        let counters = SimpleCounterStore::default();

        let req = ToolInvocationRequest {
            session_id: "dedup-cap-sess",
            context_label: TaintLabel::clean_root(),
            arg_labels: &[],
            tool_name: "shell:exec",
            sink_uri: "shell:exec",
            payload_bytes: 32,
            declassifier_id: None,
            has_valid_intent_seal: true,
        };

        for attempt in 0..(limit + 2) {
            let res_mut = pdp_mut.evaluate_invocation(&req);
            let res_shared = pdp_shared.evaluate_with_counters(&req, &counters);
            if attempt < limit {
                prop_assert!(res_mut.is_ok(), "attempt {attempt} < limit {limit} must pass");
                prop_assert!(res_shared.is_ok(), "shared attempt {attempt} < limit {limit} must pass");
            } else {
                let mut_capped = matches!(
                    res_mut,
                    Err(TaintError::SessionCallCapExceeded { limit: l, .. }) if l == limit
                );
                let shared_capped = matches!(
                    res_shared,
                    Err(TaintError::SessionCallCapExceeded { limit: l, .. }) if l == limit
                );
                prop_assert!(
                    mut_capped,
                    "expected SessionCallCapExceeded(limit={limit}), got {res_mut:?}"
                );
                prop_assert!(
                    shared_capped,
                    "expected shared SessionCallCapExceeded(limit={limit}), got {res_shared:?}"
                );
            }
        }
    }
}
