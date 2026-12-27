//! Unit & integration tests for `caplock-taint` v0.2.0:
//! - `LineageHex` stack codec traits, formatting helpers, and strict nibble boundaries
//! - `SessionCounterStore` + `TaintPdp::evaluate_with_counters` (rule caps, declassifier caps,
//!   atomic rollback, session cardinality cap, and multi-threaded `Arc<TaintPdp>` contention)
//! - `composite_counter_key` domain/boundary separation and indexed `TaintPdp` mutation/cloning

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;

use caplock_taint::{
    composite_counter_key, CounterKind, DeclassifierRule, IntegrityLevel, LineageError, LineageHex,
    LineageTaintV1, ProgentRule, SessionCounterStore, SinkClass, TaintError, TaintLabel, TaintPdp,
    ToolInvocationRequest, DECLASSIFIER_COUNTER_DOMAIN, FLAG_CANARY_ON, FLAG_EBDP_OK,
    FLAG_OOB_SEAL, FLAG_SANDBOXED, LINEAGE_HEX_LEN, RULE_COUNTER_DOMAIN, TAINT_C_CLEAN,
    TAINT_C_IAM_CREDS, TAINT_C_PII, TAINT_C_PROD_DB, TAINT_I_ROOT, TAINT_I_UNTRUSTED,
};

const GOLDEN_KEY: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const GOLDEN_HEX: &str = "0194b8f27c417e200000000b0009b74b";

/// Thread-safe `SessionCounterStore` modeling `caplock-proxy`'s sharded `AtomicU32` + `AtomicUsize`
/// counter store without requiring external map dependencies in `caplock-taint`.
#[derive(Default)]
struct ConcurrentTable {
    entries: RwLock<HashMap<[u8; 16], AtomicU32>>,
    tracked: AtomicUsize,
}

impl ConcurrentTable {
    fn cas_increment(counter: &AtomicU32, limit: u32) -> Option<u32> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            let next = cur + 1;
            match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(next),
                Err(actual) => cur = actual,
            }
        }
    }

    fn can_increment(&self, key: [u8; 16], limit: u32, max_tracked: usize) -> bool {
        let guard = self.entries.read().expect("read lock");
        match guard.get(&key) {
            Some(counter) => counter.load(Ordering::Acquire) < limit,
            None => limit > 0 && self.tracked.load(Ordering::Acquire) < max_tracked,
        }
    }

    fn try_increment(&self, key: [u8; 16], limit: u32, max_tracked: usize) -> Option<u32> {
        // Fast path: key already exists under shared read lock (atomic CAS on AtomicU32).
        {
            let guard = self.entries.read().expect("read lock");
            if let Some(counter) = guard.get(&key) {
                return Self::cas_increment(counter, limit);
            }
        }

        if limit == 0 {
            return None;
        }

        // Slow path: insert new key under write lock with exact fail-closed cardinality check.
        let mut guard = self.entries.write().expect("write lock");
        match guard.entry(key) {
            Entry::Occupied(occ) => Self::cas_increment(occ.get(), limit),
            Entry::Vacant(vac) => {
                if self.tracked.load(Ordering::Acquire) >= max_tracked {
                    return None;
                }
                vac.insert(AtomicU32::new(1));
                self.tracked.fetch_add(1, Ordering::Release);
                Some(1)
            }
        }
    }

    fn rollback_increment(&self, key: [u8; 16]) {
        let mut guard = self.entries.write().expect("write lock");
        if let Entry::Occupied(occ) = guard.entry(key) {
            let prev = occ.get().fetch_sub(1, Ordering::AcqRel);
            if prev <= 1 {
                occ.remove();
                self.tracked.fetch_sub(1, Ordering::Release);
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.read().expect("read lock").len()
    }

    fn entry_count(&self) -> usize {
        self.len()
    }
}

#[derive(Default)]
struct ConcurrentCounterStore {
    rules: ConcurrentTable,
    declassifiers: ConcurrentTable,
}

impl ConcurrentCounterStore {
    fn table(&self, kind: CounterKind) -> &ConcurrentTable {
        match kind {
            CounterKind::Rule => &self.rules,
            CounterKind::Declassifier => &self.declassifiers,
        }
    }
}

impl SessionCounterStore for ConcurrentCounterStore {
    fn can_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> bool {
        self.table(kind)
            .can_increment(key, limit, max_tracked_sessions)
    }

    fn try_increment(
        &self,
        kind: CounterKind,
        key: [u8; 16],
        limit: u32,
        max_tracked_sessions: usize,
    ) -> Option<u32> {
        self.table(kind)
            .try_increment(key, limit, max_tracked_sessions)
    }

    fn rollback_increment(&self, kind: CounterKind, key: [u8; 16]) {
        self.table(kind).rollback_increment(key);
    }
}

// ============================================================================
// 1. LineageHex Stack Codec Edge Cases
// ============================================================================

#[test]
fn lineage_hex_stack_api_traits_and_strict_nibble_boundaries() {
    let golden = LineageTaintV1 {
        epoch_prefix: 0x0194_b8f2_7c41_7e20,
        taint_c: TAINT_C_PII | TAINT_C_IAM_CREDS | TAINT_C_PROD_DB,
        taint_i: TAINT_I_ROOT | TAINT_I_UNTRUSTED,
        cap_bits: FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_CANARY_ON,
    };

    let stack: LineageHex = golden.encode_hex_stack(&GOLDEN_KEY);
    let copied: LineageHex = stack; // Copy semantics
    assert_eq!(stack, copied);
    assert_eq!(stack.as_bytes().len(), LINEAGE_HEX_LEN);
    assert_eq!(stack.as_str(), GOLDEN_HEX);
    assert_eq!(format!("{stack}"), GOLDEN_HEX);
    let s_ref: &str = stack.as_ref();
    let b_ref: &[u8] = stack.as_ref();
    assert_eq!(s_ref, GOLDEN_HEX);
    assert_eq!(b_ref, GOLDEN_HEX.as_bytes());
    assert_eq!(golden.encode_hex(&GOLDEN_KEY), GOLDEN_HEX);
    assert_eq!(
        golden.format_http_header(&GOLDEN_KEY),
        format!("X-Caplock-Lineage: {GOLDEN_HEX}")
    );
    assert_eq!(
        golden.format_w3c_baggage_member(&GOLDEN_KEY),
        format!("caplock-lineage={GOLDEN_HEX}")
    );
    assert_eq!(
        golden.format_env_entry(&GOLDEN_KEY),
        format!("CAPLOCK_LINEAGE={GOLDEN_HEX}")
    );

    // Hash + Eq usability in HashSet
    let zero_tag = LineageTaintV1::from_label(0, TaintLabel::new(0, 0), 0);
    let max_tag = LineageTaintV1::from_label(
        u64::MAX,
        TaintLabel::new(u32::MAX, u16::MAX),
        FLAG_OOB_SEAL | FLAG_EBDP_OK | FLAG_SANDBOXED | FLAG_CANARY_ON,
    );
    let mut set = HashSet::new();
    set.insert(stack);
    set.insert(zero_tag.encode_hex_stack(&GOLDEN_KEY));
    set.insert(max_tag.encode_hex_stack(&GOLDEN_KEY));
    assert_eq!(set.len(), 3);

    // Single-pass nibble decoder boundary rejections right outside '0'..='9' and 'a'..='f'
    for bad_byte in [b'/', b':', b'@', b'A', b'F', b'`', b'g', b' ', 0x00, 0xFF] {
        for pos in [0_usize, 1, 30, 31] {
            let mut mutated = *stack.as_bytes();
            mutated[pos] = bad_byte;
            if let Ok(s) = core::str::from_utf8(&mutated) {
                assert_eq!(
                    LineageTaintV1::decode_and_verify_hex(s, &GOLDEN_KEY),
                    Err(LineageError::InvalidHexFormat),
                    "byte 0x{bad_byte:02x} at pos {pos} must be rejected"
                );
            }
        }
    }
}

// ============================================================================
// 2. evaluate_with_counters: Rule Caps, Declassifier Caps & Atomic Rollback
// ============================================================================

fn make_rule(
    pattern: &str,
    sink_class: SinkClass,
    max_c: u32,
    min_i: IntegrityLevel,
    requires_ebdp: bool,
    max_calls: Option<u32>,
    max_bytes: Option<usize>,
) -> ProgentRule {
    ProgentRule {
        tool_pattern: pattern.to_string(),
        sink_class,
        max_allowed_taint_c: max_c,
        required_min_integrity: min_i,
        requires_ebdp,
        max_calls_per_session: max_calls,
        max_payload_bytes: max_bytes,
    }
}

fn make_req<'a>(
    session_id: &'a str,
    context_label: TaintLabel,
    tool_name: &'a str,
    sink_uri: &'a str,
    payload_bytes: usize,
    declassifier_id: Option<&'a str>,
    has_valid_intent_seal: bool,
) -> ToolInvocationRequest<'a> {
    ToolInvocationRequest {
        session_id,
        context_label,
        arg_labels: &[],
        tool_name,
        sink_uri,
        payload_bytes,
        declassifier_id,
        has_valid_intent_seal,
    }
}

#[test]
fn evaluate_with_counters_enforces_rule_declassifier_caps_and_atomic_rollback() {
    let mut pdp = TaintPdp::with_max_tracked_sessions(16);
    pdp.register_rule(make_rule(
        "tool:primary",
        SinkClass::MutatingInternal,
        TAINT_C_CLEAN,
        IntegrityLevel::Signed,
        false,
        Some(5),
        Some(128),
    ));
    pdp.register_rule(make_rule(
        "https://strict-sink/*",
        SinkClass::ExternalEgress,
        TAINT_C_CLEAN,
        IntegrityLevel::Root,
        true,
        Some(1),
        Some(64),
    ));
    pdp.register_declassifier(DeclassifierRule {
        id: "decl-strict".to_string(),
        allowed_input_c_mask: TAINT_C_CLEAN,
        output_c_mask: TAINT_C_CLEAN,
        endorses_untrusted_integrity: true,
        max_calls_per_session: 2,
        max_output_bytes: 128,
        requires_intent_seal: false,
        wasm_blake3: None,
        caisson_manifest_digest: None,
        max_fuel: None,
    });

    let counters = ConcurrentCounterStore::default();

    // 1. Downstream failure (payload 100 > sink cap 64) MUST NOT burn declassifier or rule quota.
    let err = pdp.evaluate_with_counters(
        &make_req(
            "sess-atomic",
            TaintLabel::untrusted(),
            "tool:primary",
            "https://strict-sink/op",
            100,
            Some("decl-strict"),
            true,
        ),
        &counters,
    );
    assert!(matches!(
        err,
        Err(TaintError::PayloadCapExceeded { limit: 64, .. })
    ));
    assert_eq!(counters.rules.entry_count(), 0);
    assert_eq!(counters.declassifiers.entry_count(), 0);

    // 2. First valid intersected call succeeds: increments decl (1/2), tool:primary (1/5), strict-sink (1/1).
    let valid_req = make_req(
        "sess-atomic",
        TaintLabel::untrusted(),
        "tool:primary",
        "https://strict-sink/op",
        32,
        Some("decl-strict"),
        true,
    );
    let dec = pdp
        .evaluate_with_counters(&valid_req, &counters)
        .expect("first intersected call succeeds");
    assert!(dec.requires_ebdp);
    assert_eq!(dec.used_declassifier.as_deref(), Some("decl-strict"));

    // 3. Second intersected call fails on sink cap (1/1) -> MUST roll back BOTH decl and tool:primary!
    assert!(matches!(
        pdp.evaluate_with_counters(&valid_req, &counters),
        Err(TaintError::SessionCallCapExceeded { limit: 1, .. })
    ));

    // 4. Prove decl-strict still has its 2nd call available on a non-exhausted sink!
    let other_sink_req = make_req(
        "sess-atomic",
        TaintLabel::untrusted(),
        "tool:primary",
        "local://unmatched-sink",
        32,
        Some("decl-strict"),
        false,
    );
    pdp.evaluate_with_counters(&other_sink_req, &counters)
        .expect("rolled-back declassifier call must still be available");

    // 5. Third decl call now hits decl cap (2/2).
    assert!(matches!(
        pdp.evaluate_with_counters(&other_sink_req, &counters),
        Err(TaintError::SessionCallCapExceeded { limit: 2, .. })
    ));
}

// ============================================================================
// 3. evaluate_with_counters: Session Cardinality Cap & Multi-Rule Rollback
// ============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn evaluate_with_counters_enforces_session_cardinality_cap_fail_closed() {
    let mut pdp = TaintPdp::with_max_tracked_sessions(2);
    pdp.register_rule(make_rule(
        "op:a",
        SinkClass::ReadOnlyInternal,
        TAINT_C_CLEAN,
        IntegrityLevel::Signed,
        false,
        Some(10),
        Some(256),
    ));
    pdp.register_rule(make_rule(
        "https://sink-b/*",
        SinkClass::ReadOnlyInternal,
        TAINT_C_CLEAN,
        IntegrityLevel::Signed,
        false,
        Some(10),
        Some(256),
    ));
    pdp.register_declassifier(DeclassifierRule {
        id: "decl-cap".to_string(),
        allowed_input_c_mask: TAINT_C_CLEAN,
        output_c_mask: TAINT_C_CLEAN,
        endorses_untrusted_integrity: true,
        max_calls_per_session: 5,
        max_output_bytes: 64,
        requires_intent_seal: false,
        wasm_blake3: None,
        caisson_manifest_digest: None,
        max_fuel: None,
    });

    let counters = ConcurrentCounterStore::default();
    let s1_req = make_req(
        "sess-1",
        TaintLabel::clean_signed(),
        "op:a",
        "local://none",
        16,
        None,
        false,
    );

    // Fill 1 of 2 rule slots with sess-1 on op:a
    pdp.evaluate_with_counters(&s1_req, &counters)
        .expect("slot 1/2 succeeds");
    assert_eq!(counters.rules.len(), 1);

    // sess-2 tries an intersection requiring TWO new rule slots when only 1 slot remains -> roll back!
    let cap_err = pdp.evaluate_with_counters(
        &make_req(
            "sess-2",
            TaintLabel::untrusted(),
            "op:a",
            "https://sink-b/read",
            16,
            Some("decl-cap"),
            false,
        ),
        &counters,
    );
    assert!(matches!(
        cap_err,
        Err(TaintError::SessionCallCapExceeded { .. })
    ));
    assert_eq!(
        counters.rules.len(),
        1,
        "failed intersection must not leak rule cardinality slot"
    );
    assert_eq!(
        counters.declassifiers.len(),
        0,
        "failed intersection must roll back declassifier slot"
    );

    // Single-rule sess-2 succeeds (filling slot 2/2)
    pdp.evaluate_with_counters(
        &make_req(
            "sess-2",
            TaintLabel::clean_signed(),
            "op:a",
            "local://none",
            16,
            None,
            false,
        ),
        &counters,
    )
    .expect("slot 2/2 succeeds");
    assert_eq!(counters.rules.len(), 2);

    // sess-3 exceeds max_tracked_sessions=2 -> fails closed
    assert!(matches!(
        pdp.evaluate_with_counters(
            &make_req(
                "sess-3",
                TaintLabel::clean_signed(),
                "op:a",
                "local://none",
                16,
                None,
                false,
            ),
            &counters,
        ),
        Err(TaintError::SessionCallCapExceeded { .. })
    ));

    // Existing sess-1 continues cleanly even when rule cardinality table is full
    pdp.evaluate_with_counters(&s1_req, &counters)
        .expect("existing session unaffected by full cardinality table");
}

// ============================================================================
// 4. Concurrent Arc<TaintPdp> Readers & Exact Multi-Threaded Quota Accounting
// ============================================================================

#[test]
fn evaluate_with_counters_concurrent_arc_readers_and_exact_quota_enforcement() {
    let mut pdp = TaintPdp::with_max_tracked_sessions(128);
    pdp.register_rule(ProgentRule {
        tool_pattern: "api:*".to_string(),
        sink_class: SinkClass::ExternalEgress,
        max_allowed_taint_c: TAINT_C_CLEAN,
        required_min_integrity: IntegrityLevel::Signed,
        requires_ebdp: true,
        max_calls_per_session: Some(50),
        max_payload_bytes: Some(1024),
    });

    let shared_pdp = Arc::new(pdp);
    let shared_counters = Arc::new(ConcurrentCounterStore::default());

    let allowed = Arc::new(AtomicUsize::new(0));
    let cap_denied = Arc::new(AtomicUsize::new(0));
    let apex_denied = Arc::new(AtomicUsize::new(0));

    let threads = 16_usize;
    let calls_per_thread = 20_usize;
    let mut handles = Vec::with_capacity(threads);

    for tid in 0..threads {
        let pdp_ref = Arc::clone(&shared_pdp);
        let counters_ref = Arc::clone(&shared_counters);
        let allowed_ref = Arc::clone(&allowed);
        let cap_denied_ref = Arc::clone(&cap_denied);
        let apex_denied_ref = Arc::clone(&apex_denied);

        handles.push(thread::spawn(move || {
            for iter in 0..calls_per_thread {
                // Mix legitimate calls on a shared contended session with untrusted APEX attempts
                let res = pdp_ref.evaluate_with_counters(
                    &ToolInvocationRequest {
                        session_id: "hot-shared-session",
                        context_label: TaintLabel::clean_signed(),
                        arg_labels: &[],
                        tool_name: "api:call",
                        sink_uri: "https://api.internal/v1",
                        payload_bytes: 64,
                        declassifier_id: None,
                        has_valid_intent_seal: false,
                    },
                    counters_ref.as_ref(),
                );
                match res {
                    Ok(dec) => {
                        assert!(dec.requires_ebdp);
                        assert_eq!(dec.matched_rule, "api:*");
                        allowed_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TaintError::SessionCallCapExceeded { limit: 50, .. }) => {
                        cap_denied_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected error on thread {tid} iter {iter}: {other:?}"),
                }

                // Concurrent APEX pivot attempt must ALWAYS fail without consuming shared quota
                let apex = pdp_ref.evaluate_with_counters(
                    &ToolInvocationRequest {
                        session_id: "hot-shared-session",
                        context_label: TaintLabel::untrusted(),
                        arg_labels: &[],
                        tool_name: "api:call",
                        sink_uri: "https://api.internal/v1",
                        payload_bytes: 32,
                        declassifier_id: None,
                        has_valid_intent_seal: false,
                    },
                    counters_ref.as_ref(),
                );
                assert!(matches!(
                    apex,
                    Err(TaintError::UntrustedInvocationBlocked { .. })
                ));
                apex_denied_ref.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    // Exact linearizable quota enforcement across 16 concurrent readers: 50 allowed, 270 denied!
    assert_eq!(allowed.load(Ordering::Acquire), 50);
    assert_eq!(
        cap_denied.load(Ordering::Acquire),
        threads * calls_per_thread - 50
    );
    assert_eq!(
        apex_denied.load(Ordering::Acquire),
        threads * calls_per_thread
    );
}

// ============================================================================
// 5. composite_counter_key Domain & Concatenation Boundary Separation
// ============================================================================

#[test]
fn composite_counter_key_domain_and_boundary_separation() {
    let k_rule = composite_counter_key(RULE_COUNTER_DOMAIN, "sess-1", "shell:*");
    let k_rule_again = composite_counter_key(RULE_COUNTER_DOMAIN, "sess-1", "shell:*");
    let k_decl = composite_counter_key(DECLASSIFIER_COUNTER_DOMAIN, "sess-1", "shell:*");

    assert_eq!(k_rule, k_rule_again, "key derivation must be deterministic");
    assert_ne!(
        k_rule, k_decl,
        "rule and declassifier domains must not collide"
    );

    // Length-prefixed framing prevents concatenation and embedded-NUL collisions
    let cases = [
        composite_counter_key(RULE_COUNTER_DOMAIN, "ab", "c"),
        composite_counter_key(RULE_COUNTER_DOMAIN, "a", "bc"),
        composite_counter_key(RULE_COUNTER_DOMAIN, "a\0", "b"),
        composite_counter_key(RULE_COUNTER_DOMAIN, "a", "\0b"),
        composite_counter_key(RULE_COUNTER_DOMAIN, "", "abc"),
        composite_counter_key(RULE_COUNTER_DOMAIN, "abc", ""),
        composite_counter_key(RULE_COUNTER_DOMAIN, "", ""),
    ];
    let unique: HashSet<[u8; 16]> = cases.into_iter().collect();
    assert_eq!(unique.len(), cases.len());
}

// ============================================================================
// 6. Indexed TaintPdp Replacement, Narrowing, & Clone Snapshot Isolation
// ============================================================================

fn build_indexed_pdp() -> TaintPdp {
    let mut pdp = TaintPdp::new();
    // Register wildcard rules in unsorted order + exact rule sharing prefix
    pdp.register_rule(make_rule(
        "*",
        SinkClass::ReadOnlyInternal,
        TAINT_C_CLEAN,
        IntegrityLevel::Untrusted,
        false,
        Some(100),
        Some(4096),
    ));
    pdp.register_rule(make_rule(
        "mcp://repo/admin/*",
        SinkClass::Tier0Critical,
        TAINT_C_CLEAN,
        IntegrityLevel::Root,
        true,
        Some(5),
        Some(512),
    ));
    pdp.register_rule(make_rule(
        "mcp://repo/*",
        SinkClass::MutatingInternal,
        TAINT_C_PII,
        IntegrityLevel::Signed,
        false,
        Some(50),
        Some(2048),
    ));
    pdp.register_rule(make_rule(
        "mcp://repo/admin/status",
        SinkClass::ReadOnlyInternal,
        TAINT_C_CLEAN,
        IntegrityLevel::Signed,
        false,
        Some(20),
        Some(1024),
    ));
    pdp
}

#[test]
fn indexed_taint_pdp_register_replace_narrow_and_clone_snapshot_isolation() {
    let mut pdp = build_indexed_pdp();

    assert_eq!(pdp.rules().len(), 4);
    assert_eq!(
        pdp.max_tracked_sessions(),
        caplock_taint::DEFAULT_MAX_TRACKED_SESSIONS
    );

    // Exact match beats longest wildcard
    let status_req = make_req(
        "idx-sess",
        TaintLabel::clean_signed(),
        "mcp://repo/admin/status",
        "local://none",
        32,
        None,
        false,
    );
    let exact_dec = pdp
        .evaluate_invocation(&status_req)
        .expect("exact match wins over mcp://repo/admin/*");
    assert_eq!(exact_dec.matched_rule, "mcp://repo/admin/status");
    assert!(!exact_dec.requires_ebdp);

    // Longest wildcard beats shorter wildcard and catch-all "*"
    assert!(matches!(
        pdp.evaluate_invocation(&make_req(
            "idx-sess",
            TaintLabel::clean_signed(),
            "mcp://repo/admin/delete",
            "local://none",
            32,
            None,
            false,
        )),
        Err(TaintError::UntrustedInvocationBlocked { .. })
    ));

    // Overwrite exact rule in-place via register_rule (rule count stays 4, index stays valid)
    pdp.register_rule(make_rule(
        "mcp://repo/admin/status",
        SinkClass::MutatingInternal,
        TAINT_C_CLEAN,
        IntegrityLevel::Signed,
        true,
        Some(20),
        Some(1024),
    ));
    assert_eq!(pdp.rules().len(), 4);

    // Clone snapshot for hot-reload mutation; narrowing the clone must NOT mutate the original!
    let mut narrowed_snapshot = pdp.clone();
    narrowed_snapshot
        .narrow_rule(
            "mcp://repo/admin/status",
            TAINT_C_CLEAN,
            IntegrityLevel::Root,
            true,
            Some(5),
            Some(256),
        )
        .expect("narrowing cloned snapshot succeeds");

    let s2_req = make_req(
        "idx-sess-2",
        TaintLabel::clean_signed(),
        "mcp://repo/admin/status",
        "local://none",
        32,
        None,
        false,
    );
    let orig_dec = pdp
        .evaluate_invocation(&s2_req)
        .expect("original snapshot still permits Signed with replaced EBDP=true");
    assert!(orig_dec.requires_ebdp);
    assert!(matches!(
        narrowed_snapshot.evaluate_invocation(&s2_req),
        Err(TaintError::UntrustedInvocationBlocked { .. })
    ));
}
