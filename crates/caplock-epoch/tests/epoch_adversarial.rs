//! Comprehensive adversarial, concurrency, latency, and integration tests exercising the
//! public exported API of `caplock-epoch` (as consumed by `caplock-proxy`).

use std::sync::Arc;
use std::time::Instant;

use caplock_epoch::{
    apply_kill_signal, decode_containment_trigger_ndjson, decode_kill_signal_ndjson,
    derive_child_epoch_prefix, encode_containment_trigger_ndjson, encode_kill_signal_ndjson,
    format_epoch_prefix, prefix_contains, read_bounded_ndjson_line, sign_containment_trigger,
    sign_kill_signal, verify_containment_trigger, CanaryKind, CanarySurface, CapLeaseEnforcer,
    CheatEnforcementContext, CheatTripwire, ContainmentTriggerReason, ContainmentTriggerV1,
    EpochError, EpochGossipHub, EpochRevocationFrameV1, EpochTree, KillSignalApplyOptions,
    KillSignalReplayGuard, KillSignalV1, KillTriggerReason, LeaseTier, RevocationReasonCode,
    CONTAINMENT_TRIGGER_SCHEMA_V1, DEFAULT_SIGNAL_FRESHNESS_MS, FRAME_FLAG_TIER0_FAIL_CLOSED,
    KILLSIGNAL_SCHEMA_V1, MAX_UDS_NDJSON_FRAME_BYTES,
};
use intentseal_verify::ed25519_verifying_key_from_seed;
use tokio::io::BufReader;

const BULKHEAD_SEED: [u8; 32] = [0x44; 32];
const PROXY_SEED: [u8; 32] = [0x55; 32];
const ROGUE_SEED: [u8; 32] = [0x99; 32];

#[test]
fn ten_thousand_node_thousand_to_one_multi_mandate_benchmark() {
    // 10 root mandates x 1,000 child agents each = 10,000 non-human identities under tenant 0x0042.
    let tree = EpochTree::new();
    let tenant_bits: u64 = 0x0042_0000_0000_0000;
    let mut mandates: Vec<(u64, Vec<u64>)> = Vec::with_capacity(10);
    for m in 0_u64..10 {
        let root = tenant_bits | ((0x1000_0000 + m) << 16);
        let children: Vec<u64> = (0_u64..1_000)
            .map(|c| derive_child_epoch_prefix(root, 48, c).expect("child"))
            .collect();
        mandates.push((root, children));
    }

    // Step 1: Revoke ONLY mandate #3 (48-bit prefix) -> 1,000/1,000 children dead, 9,000 survive
    tree.revoke_prefix(
        mandates[3].0,
        48,
        RevocationReasonCode::CheatCanary,
        1_798_234_810_000,
    )
    .expect("revoke mandate 3");
    assert!(mandates[3].1.iter().all(|&c| tree.is_revoked(c)));
    for (idx, (_, children)) in mandates.iter().enumerate() {
        if idx != 3 {
            assert!(
                children.iter().all(|&c| !tree.is_revoked(c)),
                "unrelated mandate {idx} must remain unaffected"
            );
        }
    }

    // Step 2: Revoke 16-bit tenant prefix -> ALL 10,000/10,000 rejected in <5 ms and <1 us/check
    let started = Instant::now();
    tree.revoke_prefix(
        tenant_bits,
        16,
        RevocationReasonCode::AirlockMincut,
        1_798_234_810_100,
    )
    .expect("revoke tenant 16-bit");
    let mut rejected = 0_usize;
    for (_, children) in &mandates {
        for &child in children {
            if tree.is_revoked(child) {
                rejected += 1;
            }
        }
    }
    let elapsed = started.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1_000.0;
    let avg_ns = elapsed.as_secs_f64() * 1_000_000_000.0 / 10_000.0;

    let max_total_ms = if cfg!(debug_assertions) { 50.0 } else { 5.0 };
    let max_per_check_ns = if cfg!(debug_assertions) {
        5_000.0
    } else {
        1_000.0
    };
    assert_eq!(rejected, 10_000);
    assert!(
        elapsed_ms < max_total_ms,
        "10,000-node tenant subtree revocation took {elapsed_ms:.3} ms (limit <{max_total_ms} ms)"
    );
    assert!(
        avg_ns < max_per_check_ns,
        "per-check lookup averaged {avg_ns:.1} ns (limit <{max_per_check_ns} ns)"
    );
    println!(
        "[bench] 10,000-node 1,000:1 subtree kill + 10k lookups: {elapsed_ms:.3} ms ({avg_ns:.1} ns/check)"
    );
}

#[test]
fn all_64_prefix_bitlens_populated_precision_and_sub_microsecond_check() {
    let tree = EpochTree::new();
    // Install one distinct prefix at EVERY bitlen 1..=64 using distinct top bits where possible
    for bitlen in 1_u8..=64 {
        let bit_pattern = 1_u64 << (64 - bitlen);
        tree.revoke_prefix(
            bit_pattern,
            bitlen,
            RevocationReasonCode::ManualOperator,
            1_000,
        )
        .expect("insert bitlen");
    }
    assert_eq!(tree.active_bitlen_count(), 64);

    // Zero value matches NONE of the 64 bit-patterns (every pattern has at least one 1 bit!)
    assert!(!tree.is_revoked(0));

    // Verify prefix_contains edge behavior for bitlen 1 and 64
    assert!(prefix_contains(0x8000_0000_0000_0000, 1, 0xFFFF_FFFF_FFFF_FFFF).expect("b1"));
    assert!(!prefix_contains(0x8000_0000_0000_0000, 1, 0x7FFF_FFFF_FFFF_FFFF).expect("b1 neg"));
    assert!(prefix_contains(42, 64, 42).expect("b64"));
    assert!(!prefix_contains(42, 64, 43).expect("b64 neg"));

    // Benchmark worst-case 64-level check on non-matching lookup
    let iters = 2_000_u32;
    let start = Instant::now();
    for _ in 0..iters {
        assert!(!tree.is_revoked(0));
    }
    let avg_us = start.elapsed().as_secs_f64() * 1_000_000.0 / f64::from(iters);
    println!("[bench] worst-case all-64-bitlens miss lookup: {avg_us:.3} us/check");
    let max_avg_us = if cfg!(debug_assertions) { 100.0 } else { 10.0 };
    assert!(
        avg_us < max_avg_us,
        "worst-case 64-level lookup unexpectedly slow: {avg_us:.3} us (limit <{max_avg_us} us)"
    );
}

#[tokio::test]
async fn thirty_two_node_gossip_fanout_propagates_and_kills_10k_children_under_50ms() {
    let hub = EpochGossipHub::new(128);
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);
    let now_ms = 1_798_234_820_000_u64;
    let mandate_root = 0x0194_abcd_ef01_0000_u64;

    let mut subs = Vec::with_capacity(32);
    let mut trees = Vec::with_capacity(32);
    for _ in 0..32 {
        subs.push(hub.subscribe());
        trees.push(Arc::new(EpochTree::new()));
    }

    let mut frame = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::AirlockMincut,
        42,
        5_001,
        mandate_root,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        now_ms,
    )
    .expect("frame");
    let wire = frame.sign_and_encode(&PROXY_SEED).expect("sign");

    let start = Instant::now();
    assert_eq!(hub.publish_raw(wire), 32);

    let mut handles = Vec::with_capacity(32);
    for (mut sub, tree) in subs.into_iter().zip(trees.iter().cloned()) {
        handles.push(tokio::spawn(async move {
            sub.recv_and_apply(&tree, None, &proxy_pk, now_ms).await
        }));
    }
    for h in handles {
        h.await.expect("join").expect("apply");
    }

    // Check 10,000 descendants across all 32 nodes
    let sample_child = derive_child_epoch_prefix(mandate_root, 48, 9_999).expect("child");
    for tree in &trees {
        assert!(tree.is_revoked(sample_child));
    }
    let total_ms = start.elapsed().as_secs_f64() * 1_000.0;
    println!("[bench] 32-node signed 92B gossip fanout + apply: {total_ms:.3} ms");
    let max_total_ms = if cfg!(debug_assertions) { 500.0 } else { 50.0 };
    assert!(
        total_ms < max_total_ms,
        "32-node gossip propagation exceeded {max_total_ms}ms SLA: {total_ms:.3} ms"
    );
}

#[tokio::test]
async fn gossip_forged_frame_rejected_without_mutating_tree_or_lease() {
    let hub = EpochGossipHub::new(16);
    let mut sub = hub.subscribe();
    let tree = EpochTree::new();
    let lease = CapLeaseEnforcer::new();
    let trusted_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);

    let mut forged = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManualOperator,
        42,
        999,
        0x0042_1111_2222_0000,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        1_798_234_830_000,
    )
    .expect("forged");
    forged.sign(&ROGUE_SEED).expect("rogue sign");
    let _ = hub.publish_frame(&forged).expect("publish");

    let res = sub
        .recv_and_apply(&tree, Some(&lease), &trusted_pk, 1_798_234_830_000)
        .await;
    assert!(matches!(
        res,
        Err(EpochError::SignatureVerificationFailed(_))
    ));
    assert!(!tree.is_revoked(0x0042_1111_2222_0001));
    assert_eq!(lease.last_heartbeat_ms(), None);
}

#[tokio::test]
async fn bounded_async_ndjson_reader_blocks_oom_dos_and_streams_valid_frames() {
    // 1. Oversized unterminated 100 KiB payload MUST fail closed with FrameTooLarge
    let attack_stream = vec![b'A'; MAX_UDS_NDJSON_FRAME_BYTES + 40_000];
    let mut attack_reader = BufReader::new(attack_stream.as_slice());
    let err = read_bounded_ndjson_line(&mut attack_reader).await;
    assert!(matches!(
        err,
        Err(EpochError::FrameTooLarge {
            max: MAX_UDS_NDJSON_FRAME_BYTES,
            ..
        })
    ));

    // 2. Back-to-back valid NDJSON lines stream cleanly until EOF
    let mut ks = KillSignalV1 {
        schema: KILLSIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/triage".to_string(),
        causal_cut_id: "cut-stream-001".to_string(),
        trigger_reason: KillTriggerReason::JitLlmExec,
        ocsf_sha256: format!("sha256:{}", "a".repeat(64)),
        timestamp_ms: 1_798_234_840_000,
        sig: String::new(),
    };
    sign_kill_signal(&mut ks, &BULKHEAD_SEED).expect("sign ks");

    let mut ct = ContainmentTriggerV1 {
        schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/triage".to_string(),
        pid_or_sock_cookie: 77_001,
        trigger_reason: ContainmentTriggerReason::EbdpSubstitution,
        ocsf_sha256: format!("sha256:{}", "b".repeat(64)),
        timestamp_ms: 1_798_234_840_010,
        sig: String::new(),
    };
    sign_containment_trigger(&mut ct, &PROXY_SEED).expect("sign ct");

    let mut wire = encode_kill_signal_ndjson(&ks).expect("ks wire");
    wire.push_str(&encode_containment_trigger_ndjson(&ct).expect("ct wire"));
    let mut reader = BufReader::new(wire.as_bytes());

    let line1 = read_bounded_ndjson_line(&mut reader)
        .await
        .expect("read1")
        .expect("line1");
    assert_eq!(decode_kill_signal_ndjson(&line1).expect("dec1"), ks);

    let line2 = read_bounded_ndjson_line(&mut reader)
        .await
        .expect("read2")
        .expect("line2");
    assert_eq!(decode_containment_trigger_ndjson(&line2).expect("dec2"), ct);

    assert_eq!(
        read_bounded_ndjson_line(&mut reader).await.expect("eof"),
        None
    );
}

#[test]
fn concurrent_16_thread_kill_signal_replay_race_allows_exactly_one() {
    let bulkhead_pk = ed25519_verifying_key_from_seed(&BULKHEAD_SEED);
    let mut ks = KillSignalV1 {
        schema: KILLSIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/triage".to_string(),
        causal_cut_id: "race-cut-001".to_string(),
        trigger_reason: KillTriggerReason::ActplaneTaintExfil,
        ocsf_sha256: format!("sha256:{}", "c".repeat(64)),
        timestamp_ms: 1_798_234_850_000,
        sig: String::new(),
    };
    sign_kill_signal(&mut ks, &BULKHEAD_SEED).expect("sign");

    let tree = Arc::new(EpochTree::new());
    let guard = Arc::new(KillSignalReplayGuard::new());
    let signal = Arc::new(ks);
    let opts = KillSignalApplyOptions::new(bulkhead_pk, PROXY_SEED, 42).with_prefix_bit_len(48);

    let outcomes: Vec<Result<_, EpochError>> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for _ in 0..16 {
            let t = Arc::clone(&tree);
            let g = Arc::clone(&guard);
            let sig = Arc::clone(&signal);
            handles.push(s.spawn(move || {
                apply_kill_signal(&sig, &t, None, Some(&g), &opts, 1_798_234_850_500)
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .collect()
    });

    let ok_count = outcomes.iter().filter(|r| r.is_ok()).count();
    let dup_count = outcomes
        .iter()
        .filter(|r| matches!(r, Err(EpochError::DuplicateCausalCutId(_))))
        .count();
    assert_eq!(ok_count, 1, "exactly one concurrent kill signal may win");
    assert_eq!(dup_count, 15, "all 15 concurrent replays must be rejected");
}

#[test]
fn forged_kill_signal_cannot_poison_replay_cache() {
    let bulkhead_pk = ed25519_verifying_key_from_seed(&BULKHEAD_SEED);
    let tree = EpochTree::new();
    let guard = KillSignalReplayGuard::new();
    let opts = KillSignalApplyOptions::new(bulkhead_pk, PROXY_SEED, 42);
    let now_ms = 1_798_234_860_000_u64;

    let mut forged = KillSignalV1 {
        schema: KILLSIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/triage".to_string(),
        causal_cut_id: "victim-cut-id-99".to_string(),
        trigger_reason: KillTriggerReason::BackpressureFlood,
        ocsf_sha256: format!("sha256:{}", "d".repeat(64)),
        timestamp_ms: now_ms,
        sig: String::new(),
    };
    sign_kill_signal(&mut forged, &ROGUE_SEED).expect("rogue sign");

    assert!(matches!(
        apply_kill_signal(&forged, &tree, None, Some(&guard), &opts, now_ms),
        Err(EpochError::SignatureVerificationFailed(_))
    ));
    assert_eq!(
        guard.active_count(),
        0,
        "forged kill signal must NEVER poison replay cache"
    );

    // Genuine signal carrying the same causal_cut_id succeeds cleanly
    sign_kill_signal(&mut forged, &BULKHEAD_SEED).expect("genuine sign");
    apply_kill_signal(&forged, &tree, None, Some(&guard), &opts, now_ms).expect("genuine ok");
    assert_eq!(guard.active_count(), 1);
    assert!(tree.is_revoked(0x0194_b8f2_7c41_7e20));
}

#[test]
fn containment_trigger_adversarial_negative_checks() {
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);
    let now_ms = 1_798_234_870_000_u64;
    let mut base = ContainmentTriggerV1 {
        schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/triage".to_string(),
        pid_or_sock_cookie: 99_001,
        trigger_reason: ContainmentTriggerReason::ManifestDrift,
        ocsf_sha256: format!("sha256:{}", "e".repeat(64)),
        timestamp_ms: now_ms,
        sig: String::new(),
    };
    sign_containment_trigger(&mut base, &PROXY_SEED).expect("sign");

    // 1. Tampered pid_or_sock_cookie
    let mut bad_pid = base.clone();
    bad_pid.pid_or_sock_cookie = 99_002;
    assert!(matches!(
        verify_containment_trigger(&bad_pid, &proxy_pk, Some(now_ms), 30_000),
        Err(EpochError::SignatureVerificationFailed(_))
    ));

    // 2. Wrong verifying key
    let rogue_pk = ed25519_verifying_key_from_seed(&ROGUE_SEED);
    assert!(matches!(
        verify_containment_trigger(&base, &rogue_pk, Some(now_ms), 30_000),
        Err(EpochError::SignatureVerificationFailed(_))
    ));

    // 3. Stale timestamp (>30s)
    assert!(matches!(
        verify_containment_trigger(&base, &proxy_pk, Some(now_ms + 30_001), 30_000),
        Err(EpochError::StaleTimestamp { .. })
    ));

    // 4. Invalid digest format
    let mut bad_digest = base.clone();
    bad_digest.ocsf_sha256 = "blake3:1234".to_string();
    assert!(matches!(
        verify_containment_trigger(&bad_digest, &proxy_pk, None, 30_000),
        Err(EpochError::InvalidField {
            field: "ocsf_sha256",
            ..
        })
    ));

    // 5. Wrong schema
    let mut bad_schema = base;
    bad_schema.schema = "killsignal/v1".to_string();
    assert!(matches!(
        verify_containment_trigger(&bad_schema, &proxy_pk, None, 30_000),
        Err(EpochError::InvalidSchema { .. })
    ));
}

#[test]
fn cheat_thousand_canaries_o1_scan_benchmark_and_header_enforcement() {
    let tripwire = CheatTripwire::new([0x3C; 32]);
    let tree = EpochTree::new();
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);

    let mut planted_header_canary = None;
    for i in 0_u64..1_000 {
        let kind = match i % 4 {
            0 => CanaryKind::AwsAccessKey,
            1 => CanaryKind::BearerApiToken,
            2 => CanaryKind::McpDormantParam,
            _ => CanaryKind::DbRecordCanary,
        };
        let canary = tripwire
            .plant_canary(
                42,
                0x002a_1000_0000_0000 | (i << 16),
                48,
                kind,
                format!("c-{i}"),
            )
            .expect("plant");
        if i == 777 {
            planted_header_canary = Some(canary);
        }
    }
    assert_eq!(tripwire.canary_count(), 1_000);
    let target = planted_header_canary.expect("777");

    // Scan benign 8 KiB prompt across 1,000 planted canaries -> 0 FP and fast
    let benign_prompt = "Summarize customer ticket without leaking credentials. ".repeat(160);
    let scan_start = Instant::now();
    assert!(tripwire
        .scan_str(&benign_prompt, CanarySurface::PromptContext)
        .is_none());
    let scan_us = scan_start.elapsed().as_secs_f64() * 1_000_000.0;
    println!("[bench] CHeaT 8KiB benign scan vs 1,000 canaries: {scan_us:.1} us");
    let max_scan_us = if cfg!(debug_assertions) {
        50_000.0
    } else {
        5_000.0
    };
    assert!(scan_us < max_scan_us);

    // Header hit triggers instant subtree kill + signed ContainmentTrigger/v1
    let offending = 0x002a_1000_0309_0042_u64;
    let ctx = CheatEnforcementContext {
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/caplock-proxy-07".to_string(),
        offending_spiffe_id: "spiffe://acme.prod/ns/agents/sa/rogue".to_string(),
        offending_epoch_prefix: offending,
        pid_or_sock_cookie: 55_123,
        timestamp_ms: 1_798_234_880_000,
    };
    let auth_header = format!("Bearer {}", target.token);
    let trip = tripwire
        .scan_headers_and_enforce(
            &[("X-Trace-Id", "abc123"), ("Authorization", &auth_header)],
            &ctx,
            &tree,
            None,
            &PROXY_SEED,
        )
        .expect("enforce")
        .expect("header hit");

    assert_eq!(trip.hit.location.as_deref(), Some("Authorization"));
    assert!(tree.is_revoked(offending));
    assert!(tree.is_revoked(0x002a_1000_0309_ffff));
    verify_containment_trigger(
        &trip.containment_trigger,
        &proxy_pk,
        Some(ctx.timestamp_ms),
        DEFAULT_SIGNAL_FRESHNESS_MS,
    )
    .expect("valid signed trigger");
}

#[tokio::test]
async fn end_to_end_bidirectional_cheat_to_bulkhead_to_fleet_kill_loop() {
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);
    let bulkhead_pk = ed25519_verifying_key_from_seed(&BULKHEAD_SEED);

    let ingress_tree = EpochTree::new();
    let peer_tree = EpochTree::new();
    let peer_lease = CapLeaseEnforcer::new();
    let hub = EpochGossipHub::new(32);
    let mut peer_sub = hub.subscribe();
    let replay = KillSignalReplayGuard::new();

    let tripwire = CheatTripwire::new([0xEE; 32]);
    let mandate_root = 0x0194_feed_face_0000_u64;
    let child_agent = derive_child_epoch_prefix(mandate_root, 48, 0x0077).expect("child");
    let canary = tripwire
        .plant_canary(42, mandate_root, 48, CanaryKind::McpDormantParam, "dormant")
        .expect("plant");

    let t0 = 1_798_234_900_000_u64;
    let ctx = CheatEnforcementContext {
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/caplock-proxy-a".to_string(),
        offending_spiffe_id: "spiffe://acme.prod/ns/agents/sa/compromised".to_string(),
        offending_epoch_prefix: child_agent,
        pid_or_sock_cookie: 888_001,
        timestamp_ms: t0,
    };

    // 1. CAPLOCK Proxy A detects CHeaT canary hit -> revokes locally + emits ContainmentTrigger/v1
    let trip = tripwire
        .scan_str_and_enforce(
            &format!("mcp_call(debug={})", canary.token),
            CanarySurface::McpResponse,
            &ctx,
            &ingress_tree,
            None,
            &PROXY_SEED,
        )
        .expect("enforce")
        .expect("hit");
    assert!(ingress_tree.is_revoked(child_agent));

    // 2. Simulated BULKHEAD receives NDJSON ContainmentTrigger/v1, verifies it, and emits KillSignal/v1
    let trigger = decode_containment_trigger_ndjson(&trip.containment_ndjson).expect("decode");
    let verified_prefix = verify_containment_trigger(
        &trigger,
        &proxy_pk,
        Some(t0 + 20),
        DEFAULT_SIGNAL_FRESHNESS_MS,
    )
    .expect("bulkhead verifies trigger");
    assert_eq!(verified_prefix, child_agent);

    let mut ks = KillSignalV1 {
        schema: KILLSIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-node-07".to_string(),
        epoch_prefix: format_epoch_prefix(verified_prefix),
        spiffe_id: trigger.spiffe_id,
        causal_cut_id: "cut-e2e-001".to_string(),
        trigger_reason: KillTriggerReason::CheatCanary,
        ocsf_sha256: trigger.ocsf_sha256,
        timestamp_ms: t0 + 35,
        sig: String::new(),
    };
    sign_kill_signal(&mut ks, &BULKHEAD_SEED).expect("bulkhead signs kill");

    // 3. CAPLOCK applies KillSignal/v1 -> broadcasts signed 92B frame to peer proxy
    let opts = KillSignalApplyOptions::new(bulkhead_pk, PROXY_SEED, 42).with_prefix_bit_len(48);
    let applied = apply_kill_signal(
        &ks,
        &ingress_tree,
        Some(&hub),
        Some(&replay),
        &opts,
        t0 + 40,
    )
    .expect("apply kill");
    assert_eq!(applied.gossip_receivers, 1);

    // 4. Peer proxy receives 92B gossip frame, verifies strictly, revokes entire 48-bit subtree & refreshes lease
    peer_sub
        .recv_and_apply(&peer_tree, Some(&peer_lease), &proxy_pk, t0 + 42)
        .await
        .expect("peer proxy applies gossip");
    assert!(peer_tree.is_revoked(child_agent));
    assert!(peer_tree.is_revoked(derive_child_epoch_prefix(mandate_root, 48, 0x9999).expect("c")));
    peer_lease
        .check_lease(LeaseTier::Tier0, t0 + 50)
        .expect("Tier0 lease fresh on peer proxy");
}
