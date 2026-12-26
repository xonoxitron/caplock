//! Property-based fuzzing suite for `intentseal-verify` RFC 8785 JCS and anti-fatigue guards.

use core::fmt::Write as _;
use intentseal_verify::{
    canonicalize_jcs, canonicalize_jcs_value, parse_oob_attestation, validate_oob_attestation,
    write_jcs_string_into, write_jcs_value_into, write_jcs_value_to, IntentSealError, JcsError,
    PromptRateGuard, DEFAULT_PROMPT_WINDOW_SECS, MAX_JCS_DEPTH, MAX_WEEKLY_PROMPTS_PER_USER,
};
use proptest::prelude::*;
use serde_json::{Map, Number, Value};

fn naive_write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn arb_json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
        any::<u64>().prop_map(|n| Value::Number(Number::from(n))),
        ".{0,24}".prop_map(Value::String),
    ]
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    arb_json_leaf().prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(".{0,12}", inner, 0..6).prop_map(|m| {
                let mut map = Map::new();
                for (k, v) in m {
                    map.insert(k, v);
                }
                Value::Object(map)
            }),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_jcs_key_permutation_invariance(
        entries in prop::collection::btree_map("[a-zA-Z0-9_\\-\u{00E9}\u{1F600}\u{E000}]{1,10}", arb_json_value(), 0..10)
    ) {
        let mut forward = Map::new();
        for (k, v) in &entries {
            forward.insert(k.clone(), v.clone());
        }
        let mut reverse = Map::new();
        for (k, v) in entries.iter().rev() {
            reverse.insert(k.clone(), v.clone());
        }
        let jcs_fwd = canonicalize_jcs_value(&Value::Object(forward)).expect("fwd jcs");
        let jcs_rev = canonicalize_jcs_value(&Value::Object(reverse)).expect("rev jcs");
        prop_assert_eq!(&jcs_fwd, &jcs_rev);

        // Idempotence: parsing canonical output and re-canonicalizing yields identical bytes.
        let reparsed: Value = serde_json::from_str(&jcs_fwd).expect("valid json");
        let mut into_buf = String::new();
        write_jcs_value_into(&reparsed, &mut into_buf).expect("write_jcs_value_into");
        prop_assert_eq!(jcs_fwd, into_buf);
    }

    #[test]
    fn prop_jcs_utf16_surrogate_pair_sort_matches_oracle(
        keys in prop::collection::btree_set(
            prop::collection::vec(
                prop_oneof![
                    prop::char::range('a', 'z'),
                    prop::char::range('A', 'Z'),
                    prop::char::range('0', '9'),
                    Just('\u{007F}'),
                    Just('\u{00E9}'),
                    Just('\u{D7FF}'),
                    Just('\u{E000}'),
                    Just('\u{FFFD}'),
                    Just('\u{10000}'),
                    Just('\u{1F600}'),
                ],
                1..6,
            ).prop_map(|chars| chars.into_iter().collect::<String>()),
            2..12,
        )
    ) {
        let mut map = Map::new();
        for (idx, k) in keys.iter().enumerate() {
            map.insert(k.clone(), Value::Number(Number::from(idx as u64)));
        }
        let jcs = canonicalize_jcs_value(&Value::Object(map)).expect("jcs");

        let mut expected_keys: Vec<String> = keys.into_iter().collect();
        expected_keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));

        // Extract emitted key order from canonical JCS by parsing sequential top-level keys.
        let mut pos = 1; // skip '{'
        let bytes = jcs.as_bytes();
        let mut emitted_keys = Vec::new();
        while pos < bytes.len() && bytes[pos] != b'}' {
            let start = pos;
            pos += 1; // opening '"'
            while pos < bytes.len() {
                if bytes[pos] == b'\\' {
                    pos += 2;
                } else if bytes[pos] == b'"' {
                    pos += 1;
                    break;
                } else {
                    pos += 1;
                }
            }
            let decoded: String = serde_json::from_str(&jcs[start..pos]).expect("key json");
            emitted_keys.push(decoded);
            // Skip ":<number>" and optional ','
            while pos < bytes.len() && bytes[pos] != b',' && bytes[pos] != b'}' {
                pos += 1;
            }
            if pos < bytes.len() && bytes[pos] == b',' {
                pos += 1;
            }
        }
        prop_assert_eq!(emitted_keys, expected_keys);
    }

    #[test]
    fn prop_jcs_ryu_js_es6_roundtrip_and_neg_zero(raw_bits in any::<u64>()) {
        let f = f64::from_bits(raw_bits);
        if f.is_finite() {
            let encoded = canonicalize_jcs(&f).expect("finite f64 must canonicalize");
            if f == 0.0 {
                prop_assert_eq!(encoded, "0");
            } else {
                // Verify both valid JSON syntax and exact 0-ULP IEEE-754 ES6 round-trip.
                prop_assert!(serde_json::from_str::<Value>(&encoded).is_ok());
                let parsed: f64 = encoded.parse().expect("valid IEEE-754 number");
                prop_assert_eq!(parsed.to_bits(), f.to_bits());
            }
        } else {
            let err = canonicalize_jcs(&f).expect_err("non-finite f64 must fail closed");
            prop_assert!(matches!(err, JcsError::NonFiniteNumber));
        }
    }

    #[test]
    fn prop_write_jcs_string_into_matches_char_by_char_oracle(s in ".*") {
        let mut fast = String::new();
        write_jcs_string_into(&s, &mut fast);
        let mut oracle = String::new();
        naive_write_jcs_string(&s, &mut oracle);
        prop_assert_eq!(&fast, &oracle);

        let decoded: String = serde_json::from_str(&fast).expect("valid JSON string");
        prop_assert_eq!(decoded, s);
    }

    #[test]
    fn prop_jcs_rejects_excessive_depth_and_accepts_max_depth(
        extra in 1_usize..12,
        use_objects in any::<bool>()
    ) {
        let mut ok_val = Value::Null;
        for _ in 0..MAX_JCS_DEPTH {
            ok_val = if use_objects {
                let mut m = Map::new();
                m.insert("a".to_string(), ok_val);
                Value::Object(m)
            } else {
                Value::Array(vec![ok_val])
            };
        }
        prop_assert!(canonicalize_jcs_value(&ok_val).is_ok());

        let mut deep_val = ok_val;
        for _ in 0..extra {
            deep_val = if use_objects {
                let mut m = Map::new();
                m.insert("a".to_string(), deep_val);
                Value::Object(m)
            } else {
                Value::Array(vec![deep_val])
            };
        }
        let err = canonicalize_jcs_value(&deep_val).expect_err("depth > MAX_JCS_DEPTH must error");
        prop_assert!(matches!(err, JcsError::MaxDepthExceeded(MAX_JCS_DEPTH)));
    }

    #[test]
    fn prop_oob_attestation_never_panics_and_enforces_rules(raw in ".*") {
        let parsed = parse_oob_attestation(&raw);
        let validated = validate_oob_attestation(&raw);
        match parsed {
            Ok(att) => {
                prop_assert!(validated.is_ok());
                prop_assert_ne!(att.evidence_hex.as_str(), "");
                prop_assert!(att.evidence_hex.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            Err(_) => {
                prop_assert!(validated.is_err());
            }
        }
    }

    #[test]
    fn prop_prompt_rate_guard_monotonic_under_clock_rollback(
        base_ts in 1_700_000_000_u64..1_900_000_000_u64,
        deltas in prop::collection::vec(-3600_i64..7200_i64, 1..20)
    ) {
        let mut guard = PromptRateGuard::new();
        let mut accepted_times: Vec<u64> = Vec::new();
        let mut current = base_ts;
        let user = "did:caplock:acme:prop-user";

        let max_prompts = usize::from(MAX_WEEKLY_PROMPTS_PER_USER);

        for delta in deltas {
            current = if delta >= 0 {
                current.saturating_add(delta.unsigned_abs())
            } else {
                current.saturating_sub(delta.unsigned_abs())
            };
            let res = guard.check_and_record(user, current);
            match res {
                Ok(status) => {
                    accepted_times.push(current);
                    prop_assert!(status.used <= max_prompts);
                    prop_assert_eq!(status.used + status.remaining, max_prompts);
                }
                Err(IntentSealError::PromptRateLimitExceeded { used, limit, .. }) => {
                    prop_assert_eq!(limit, max_prompts);
                    prop_assert!(used >= limit);
                    // Clock rollback must never forgive already-recorded prompts within window
                    let min_in_window = accepted_times
                        .iter()
                        .filter(|&&t| current.saturating_sub(t) < DEFAULT_PROMPT_WINDOW_SECS)
                        .count();
                    prop_assert!(min_in_window >= max_prompts);
                }
                Err(other) => prop_assert!(false, "unexpected error: {other:?}"),
            }
        }
    }

    #[test]
    fn prop_jcs_stack_vs_heap_sort_parity_across_boundaries(
        entries in prop::collection::btree_map(
            prop::collection::vec(
                prop_oneof![
                    prop::char::range('a', 'z'),
                    Just('\u{00E9}'),
                    Just('\u{D7FF}'),
                    Just('\u{E000}'),
                    Just('\u{10000}'),
                    Just('\u{1F600}'),
                ],
                1..5,
            ).prop_map(|chars| chars.into_iter().collect::<String>()),
            arb_json_leaf(),
            0..=32,
        )
    ) {
        let mut map = Map::new();
        for (k, v) in &entries {
            map.insert(k.clone(), v.clone());
        }
        let val = Value::Object(map);
        let fast = canonicalize_jcs_value(&val).expect("fast jcs");
        let oracle = naive_oracle_jcs(&val);
        prop_assert_eq!(fast, oracle);
    }

    #[test]
    fn prop_jcs_nested_small_and_large_objects_parity(
        outer in prop::collection::btree_map("[a-z\u{E000}\u{1F600}]{1,4}", arb_json_value(), 0..20)
    ) {
        let mut map = Map::new();
        for (k, v) in outer {
            map.insert(k, v);
        }
        let val = Value::Object(map);
        prop_assert_eq!(canonicalize_jcs_value(&val).expect("nested jcs"), naive_oracle_jcs(&val));
    }

    #[test]
    fn prop_write_jcs_value_to_matches_canonicalize_jcs_value(val in arb_json_value()) {
        struct CountingSink {
            buf: String,
            chunks: usize,
        }
        impl core::fmt::Write for CountingSink {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.chunks += 1;
                self.buf.push_str(s);
                Ok(())
            }
        }
        let expected = canonicalize_jcs_value(&val).expect("canonicalize");
        let mut sink = CountingSink {
            buf: String::new(),
            chunks: 0,
        };
        write_jcs_value_to(&val, &mut sink).expect("write_jcs_value_to");
        prop_assert_eq!(sink.buf, expected);
        prop_assert!(sink.chunks > 0);
    }
}

fn naive_oracle_jcs(val: &Value) -> String {
    let mut out = String::new();
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    out.push('0');
                } else {
                    let mut buf = ryu_js::Buffer::new();
                    out.push_str(buf.format_finite(f));
                }
            }
        }
        Value::String(s) => naive_write_jcs_string(s, &mut out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&naive_oracle_jcs(item));
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                naive_write_jcs_string(k, &mut out);
                out.push(':');
                out.push_str(&naive_oracle_jcs(v));
            }
            out.push('}');
        }
    }
    out
}

#[test]
fn jcs_boundary_key_counts_0_1_15_16_17_32_with_surrogates() {
    for count in [0_usize, 1, 15, 16, 17, 32] {
        let mut map = Map::new();
        for idx in 0..count {
            let key = if idx % 3 == 0 {
                format!("\u{E000}_{idx:02}")
            } else if idx % 3 == 1 {
                format!("\u{1F600}_{idx:02}")
            } else {
                format!("ascii_{idx:02}")
            };
            map.insert(key, Value::Number(Number::from(idx as u64)));
        }
        let val = Value::Object(map);
        let fast = canonicalize_jcs_value(&val).expect("boundary jcs");
        assert_eq!(fast, naive_oracle_jcs(&val), "mismatch at count={count}");
    }
}

#[test]
fn jcs_write_to_propagates_writer_error() {
    struct FailAfter {
        remaining: usize,
    }
    impl core::fmt::Write for FailAfter {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            if s.len() > self.remaining {
                return Err(core::fmt::Error);
            }
            self.remaining -= s.len();
            Ok(())
        }
    }

    let val = serde_json::json!({"alpha": 1, "beta": "hello", "gamma": [true, false]});
    let mut sink = FailAfter { remaining: 8 };
    let err = write_jcs_value_to(&val, &mut sink).expect_err("must propagate fmt::Error");
    assert!(matches!(err, JcsError::Serialize));
}
