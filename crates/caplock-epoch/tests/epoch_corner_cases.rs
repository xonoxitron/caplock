//! Exhaustive Pass-2 corner-case, boundary, evasion, and regression tests for `caplock-epoch`:
//! - Sparse Epoch-Tree bit-shift boundaries (`0, 1, 63, 64, 65, 255`), overlapping prefixes, sibling isolation,
//!   idempotency, `RoaringBitmap` spillover, concurrent R/W, and 92-byte frame codec edge cases
//! - `CapLeaseEnforcer` exact Tier0/1/2 boundaries, clock-backwards fail-closed safety, future-skew clamping, `u64::MAX`
//! - `KillSignal/v1` & `ContainmentTrigger/v1` JCS canonicalization, replay/eviction/expiry, malformed fields, invalid `prefix_bits`
//! - `CHeaT` canary generation, binary/invalid-UTF-8, deeply nested JSON, URL/double-URL/Base64 (std & URL-safe,
//!   padded/unpadded, 0/1/2-byte alignment shifts)/hex/case-folding, split/substring FP resistance, and huge-payload `DoS`

use std::sync::Arc;
use std::time::Instant;

use caplock_epoch::{
    apply_kill_signal, containment_trigger_signing_jcs, decode_containment_trigger_ndjson,
    decode_kill_signal_ndjson, decode_uds_ack_ndjson, derive_child_epoch_prefix,
    encode_containment_trigger_ndjson, encode_kill_signal_ndjson, encode_uds_ack_ndjson,
    format_epoch_prefix, kill_signal_signing_jcs, mask_epoch_prefix, parse_epoch_prefix_hex,
    prefix_bitmask, prefix_contains, read_bounded_ndjson_line, sign_containment_trigger,
    sign_kill_signal, verify_containment_trigger, verify_kill_signal, CanaryKind, CanarySurface,
    CapLeaseEnforcer, CapLeasePolicy, CheatTripwire, ContainmentTriggerReason,
    ContainmentTriggerV1, EpochError, EpochFrameCommand, EpochGossipHub, EpochRevocationFrameV1,
    EpochTree, KillSignalApplyOptions, KillSignalReplayGuard, KillSignalV1, KillTriggerReason,
    LeaseTier, RevocationReasonCode, UdsAck, CONTAINMENT_TRIGGER_SCHEMA_V1,
    DEFAULT_SIGNAL_FRESHNESS_MS, EPOCH_REVOCATION_FRAME_BYTES, FRAME_FLAG_TIER0_FAIL_CLOSED,
    KILLSIGNAL_SCHEMA_V1, MAX_UDS_NDJSON_FRAME_BYTES,
};
use intentseal_verify::ed25519_verifying_key_from_seed;
use serde_json::{json, Map, Value};
use tokio::io::BufReader;

const BULKHEAD_SEED: [u8; 32] = [0x44; 32];
const PROXY_SEED: [u8; 32] = [0x55; 32];
const ROGUE_SEED: [u8; 32] = [0x99; 32];

// Pure-Rust Base64 helper for test vector generation (std & URL-safe, with or without padding).
fn test_b64_encode(input: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= input.len() {
        let (b0, b1, b2) = (input[i], input[i + 1], input[i + 2]);
        out.push(char::from(table[usize::from(b0 >> 2)]));
        out.push(char::from(
            table[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        out.push(char::from(
            table[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))],
        ));
        out.push(char::from(table[usize::from(b2 & 0x3F)]));
        i += 3;
    }
    match input.len() - i {
        1 => {
            let b0 = input[i];
            out.push(char::from(table[usize::from(b0 >> 2)]));
            out.push(char::from(table[usize::from((b0 & 0x03) << 4)]));
            if pad {
                out.push_str("==");
            }
        }
        2 => {
            let (b0, b1) = (input[i], input[i + 1]);
            out.push(char::from(table[usize::from(b0 >> 2)]));
            out.push(char::from(
                table[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
            ));
            out.push(char::from(table[usize::from((b1 & 0x0F) << 2)]));
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

fn test_url_encode_all(input: &[u8], uppercase: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len() * 3);
    for &b in input {
        if uppercase {
            let _ = write!(out, "%{b:02X}");
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
    out
}

// ============================================================================
// 1. Sparse Epoch-Tree & 92-Byte Frame Codec Corner Cases (`epoch_tree.rs`)
// ============================================================================

#[test]
fn epoch_tree_bitlen_0_1_63_64_65_255_and_every_sibling_boundary() {
    let tree = EpochTree::new();

    // Invalid bitlens MUST NEVER panic or shift-overflow
    for bad in [0_u8, 65, 66, 128, 255] {
        assert_eq!(
            prefix_bitmask(bad),
            Err(EpochError::InvalidPrefixBitLen(bad))
        );
        assert_eq!(
            mask_epoch_prefix(u64::MAX, bad),
            Err(EpochError::InvalidPrefixBitLen(bad))
        );
        assert_eq!(
            prefix_contains(u64::MAX, bad, u64::MAX),
            Err(EpochError::InvalidPrefixBitLen(bad))
        );
        assert_eq!(
            derive_child_epoch_prefix(0xFFFF_0000_0000_0000, bad, 1),
            Err(EpochError::InvalidPrefixBitLen(bad))
        );
        assert_eq!(
            tree.revoke_prefix(u64::MAX, bad, RevocationReasonCode::ManualOperator, 100),
            Err(EpochError::InvalidPrefixBitLen(bad))
        );
    }
    // derive_child_epoch_prefix also rejects bitlen 64 (no child bits remain)
    assert_eq!(
        derive_child_epoch_prefix(42, 64, 1),
        Err(EpochError::InvalidPrefixBitLen(64))
    );

    // bitlen = 1 exact boundary (MSB split)
    let t1 = EpochTree::new();
    t1.revoke_prefix(
        0x8000_0000_0000_0000,
        1,
        RevocationReasonCode::ManualOperator,
        1,
    )
    .expect("revoke /1 top half");
    assert!(t1.is_revoked(0x8000_0000_0000_0000));
    assert!(t1.is_revoked(u64::MAX));
    assert!(!t1.is_revoked(0x7FFF_FFFF_FFFF_FFFF));
    assert!(!t1.is_revoked(0));

    let t1_zero = EpochTree::new();
    t1_zero
        .revoke_prefix(
            0x0000_0000_0000_0000,
            1,
            RevocationReasonCode::ManualOperator,
            1,
        )
        .expect("revoke /1 bottom half");
    assert!(t1_zero.is_revoked(0));
    assert!(t1_zero.is_revoked(0x7FFF_FFFF_FFFF_FFFF));
    assert!(!t1_zero.is_revoked(0x8000_0000_0000_0000));
    assert!(!t1_zero.is_revoked(u64::MAX));

    // bitlen = 64 exact leaf boundary at 0 and u64::MAX
    let t64 = EpochTree::new();
    t64.revoke_prefix(0, 64, RevocationReasonCode::CheatCanary, 1)
        .expect("revoke 0/64");
    t64.revoke_prefix(u64::MAX, 64, RevocationReasonCode::CheatCanary, 2)
        .expect("revoke MAX/64");
    assert!(t64.is_revoked(0));
    assert!(!t64.is_revoked(1));
    assert!(!t64.is_revoked(0x8000_0000_0000_0000));
    assert!(t64.is_revoked(u64::MAX));
    assert!(!t64.is_revoked(u64::MAX - 1));

    // Sweep EVERY bitlen 1..=64: exact sibling (1 bit flipped at boundary) MUST remain unrevoked!
    let base: u64 = 0xA5A5_5A5A_1234_5678;
    for bitlen in 1_u8..=64 {
        let single = EpochTree::new();
        single
            .revoke_prefix(base, bitlen, RevocationReasonCode::TaintViolation, 500)
            .expect("revoke bitlen");
        let mask = prefix_bitmask(bitlen).expect("mask");
        let sibling_flip_bit = 1_u64 << (64 - bitlen);
        let sibling = base ^ sibling_flip_bit;
        let max_descendant = (base & mask) | !mask;
        let min_descendant = base & mask;

        assert!(single.is_revoked(base), "base revoked at /{bitlen}");
        assert!(
            single.is_revoked(min_descendant),
            "min descendant revoked at /{bitlen}"
        );
        assert!(
            single.is_revoked(max_descendant),
            "max descendant revoked at /{bitlen}"
        );
        assert!(
            !single.is_revoked(sibling),
            "1-bit-flipped sibling MUST NOT be revoked at /{bitlen}"
        );
    }
}

#[test]
fn epoch_tree_overlapping_prefixes_idempotency_and_roaring16_spillover() {
    let tree = EpochTree::new();
    let leaf: u64 = 0x0042_DEAD_BEEF_1234;

    // Install /64, then /48, then /16 overlapping revocations
    assert!(tree
        .revoke_prefix(leaf, 64, RevocationReasonCode::EbdpSubstitution, 100)
        .expect("/64"));
    assert_eq!(
        tree.revocation_match(leaf).expect("match").prefix_bit_len,
        64
    );

    assert!(tree
        .revoke_prefix(leaf, 48, RevocationReasonCode::CheatCanary, 200)
        .expect("/48"));
    // Shortest (broadest ancestor) wins
    assert_eq!(
        tree.revocation_match(leaf).expect("match").prefix_bit_len,
        48
    );

    assert!(tree
        .revoke_prefix(leaf, 16, RevocationReasonCode::AirlockMincut, 300)
        .expect("/16"));
    let broadest = tree.revocation_match(leaf).expect("broadest");
    assert_eq!(broadest.prefix_bit_len, 16);
    assert_eq!(broadest.reason_code, RevocationReasonCode::AirlockMincut);
    assert_eq!(broadest.revoked_at_ms, 300);
    assert_eq!(tree.revoked_prefix_count(), 3);
    assert_eq!(tree.active_bitlen_count(), 3);

    // Regression: duplicate revocation is idempotent AND preserves original forensic record!
    let root_before = tree.merkle_root();
    assert!(!tree
        .revoke_prefix(leaf, 16, RevocationReasonCode::ManualOperator, 999)
        .expect("dup /16"));
    let still_original = tree.revocation_match(leaf).expect("still original");
    assert_eq!(
        still_original.reason_code,
        RevocationReasonCode::AirlockMincut
    );
    assert_eq!(still_original.revoked_at_ms, 300);
    assert_eq!(tree.revoked_prefix_count(), 3);
    assert_eq!(tree.merkle_root(), root_before);

    // Spill level 15 past inline fast-path (>4 entries) to exercise RoaringBitmap path thoroughly
    for tenant in 100_u64..120 {
        tree.revoke_prefix(tenant << 48, 16, RevocationReasonCode::ManualOperator, 400)
            .expect("spill /16");
    }
    for tenant in 100_u64..120 {
        assert!(tree.is_revoked((tenant << 48) | 0x0000_CAFE_BABE_1111));
    }
    assert!(!tree.is_revoked((99_u64 << 48) | 0x1));
    assert!(!tree.is_revoked((120_u64 << 48) | 0x1));
}

#[test]
fn epoch_tree_concurrent_multi_bitlen_reads_writes_and_merkle_root() {
    let tree = Arc::new(EpochTree::new());
    std::thread::scope(|s| {
        for w in 0_u64..4 {
            let t = Arc::clone(&tree);
            s.spawn(move || {
                for i in 0_u64..32 {
                    let p48 = ((w + 1) << 48) | ((0x1000 + i) << 16);
                    t.revoke_prefix(p48, 48, RevocationReasonCode::CheatCanary, 1_000 + i)
                        .expect("w48");
                    let p64 = ((w + 10) << 48) | i;
                    t.revoke_prefix(p64, 64, RevocationReasonCode::TaintViolation, 2_000 + i)
                        .expect("w64");
                }
                let _ = t.merkle_root();
            });
        }
        for r in 0_u64..8 {
            let t = Arc::clone(&tree);
            s.spawn(move || {
                for i in 0_u64..1_000 {
                    let probe = ((r % 4 + 1) << 48) | ((0x1000 + (i % 32)) << 16) | (i & 0xFFFF);
                    let _ = t.is_revoked(probe);
                    let _ = t.revocation_match(probe);
                }
            });
        }
    });

    assert_eq!(tree.revoked_prefix_count(), 256);
    assert_eq!(tree.active_bitlen_count(), 2);
    for w in 0_u64..4 {
        for i in 0_u64..32 {
            assert!(tree.is_revoked(((w + 1) << 48) | ((0x1000 + i) << 16) | 0xABCD));
            assert!(tree.is_revoked(((w + 10) << 48) | i));
            assert!(!tree.is_revoked(((w + 10) << 48) | (i + 1000)));
        }
    }
}

#[test]
fn epoch_revocation_frame_92b_codec_malformed_headers_and_lengths() {
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);
    let rogue_pk = ed25519_verifying_key_from_seed(&ROGUE_SEED);

    let mut frame = EpochRevocationFrameV1::new_revoke_prefix(
        RevocationReasonCode::ManifestDrift,
        7,
        9,
        0x0007_1122_3344_5566,
        48,
        FRAME_FLAG_TIER0_FAIL_CLOSED,
        u64::MAX,
    )
    .expect("u64::MAX timestamp frame");
    let wire = frame.sign_and_encode(&PROXY_SEED).expect("sign u64::MAX");
    assert_eq!(wire.len(), EPOCH_REVOCATION_FRAME_BYTES);
    let verified = EpochRevocationFrameV1::decode_and_verify(&wire, &proxy_pk).expect("verify");
    assert_eq!(verified.timestamp_ms, u64::MAX);

    for bad_len in [0_usize, 1, 27, 28, 91, 93, 128] {
        let buf = vec![0_u8; bad_len];
        assert_eq!(
            EpochRevocationFrameV1::decode_and_verify(&buf, &proxy_pk),
            Err(EpochError::InvalidFrameLength(bad_len))
        );
    }
    for bad_ver in [0_u8, 2, 15] {
        let mut b = wire;
        b[0] = (bad_ver << 4) | 1;
        assert_eq!(
            EpochRevocationFrameV1::decode_unverified(&b),
            Err(EpochError::UnsupportedFrameVersion(bad_ver))
        );
    }
    for bad_cmd in [0_u8, 4, 15] {
        let mut b = wire;
        b[0] = 0x10 | bad_cmd;
        assert_eq!(
            EpochRevocationFrameV1::decode_unverified(&b),
            Err(EpochError::UnknownFrameCommand(bad_cmd))
        );
    }
    for bad_reason in [8_u8, 255] {
        let mut b = wire;
        b[1] = bad_reason;
        assert_eq!(
            EpochRevocationFrameV1::decode_unverified(&b),
            Err(EpochError::UnknownReasonCode(bad_reason))
        );
    }
    for bad_bl in [0_u8, 65, 255] {
        let mut b = wire;
        b[16] = bad_bl;
        assert_eq!(
            EpochRevocationFrameV1::decode_unverified(&b),
            Err(EpochError::InvalidPrefixBitLen(bad_bl))
        );
    }
    assert!(matches!(
        EpochRevocationFrameV1::decode_and_verify(&wire, &rogue_pk),
        Err(EpochError::SignatureVerificationFailed(_))
    ));
}

#[tokio::test]
async fn epoch_revocation_frame_command_reason_strictness_and_future_heartbeat_isolation() {
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);

    assert_eq!(
        EpochRevocationFrameV1::new_revoke_prefix(
            RevocationReasonCode::Heartbeat,
            1,
            1,
            1,
            64,
            0,
            100
        ),
        Err(EpochError::UnknownReasonCode(0))
    );
    assert_eq!(
        EpochRevocationFrameV1::new_revoke_tenant(RevocationReasonCode::Heartbeat, 1, 1, 0, 100),
        Err(EpochError::UnknownReasonCode(0))
    );

    // Regression: LeaseHeartbeat with non-Heartbeat reason rejected!
    let mut bad_hb = EpochRevocationFrameV1::new_lease_heartbeat(1, 1, 100);
    bad_hb.reason_code = RevocationReasonCode::CheatCanary;
    assert_eq!(
        bad_hb.validate_header(),
        Err(EpochError::UnknownReasonCode(3))
    );
    let mut hb_wire = EpochRevocationFrameV1::new_lease_heartbeat(1, 1, 100)
        .sign_and_encode(&PROXY_SEED)
        .expect("valid hb");
    hb_wire[1] = RevocationReasonCode::ManualOperator.as_wire();
    assert_eq!(
        EpochRevocationFrameV1::decode_unverified(&hb_wire),
        Err(EpochError::UnknownReasonCode(7))
    );

    // Regression: future-dated signed LeaseHeartbeat via gossip MUST NOT advance tree.tenant_epoch
    let hub = EpochGossipHub::new(8);
    let mut sub = hub.subscribe();
    let tree = EpochTree::new();
    let lease = CapLeaseEnforcer::new();
    let now_ms = 1_798_234_900_000_u64;

    let mut future_hb = EpochRevocationFrameV1::new_lease_heartbeat(42, 777, now_ms + 60_000);
    let future_wire = future_hb.sign_and_encode(&PROXY_SEED).expect("sign future");
    assert_eq!(hub.publish_raw(future_wire), 1);
    assert!(matches!(
        sub.recv_and_apply(&tree, Some(&lease), &proxy_pk, now_ms)
            .await,
        Err(EpochError::FutureHeartbeatTimestamp { .. })
    ));
    assert_eq!(tree.tenant_epoch(42), 0);
    assert_eq!(lease.last_heartbeat_ms(), None);

    for code in 1_u8..=3 {
        assert_eq!(
            EpochFrameCommand::from_wire(code).expect("cmd").as_wire(),
            code
        );
    }
    for code in 0_u8..=7 {
        assert_eq!(
            RevocationReasonCode::from_wire(code)
                .expect("reason")
                .as_wire(),
            code
        );
    }
}

// ============================================================================
// 2. CapLeaseEnforcer Boundaries, Clock-Backwards, & u64::MAX (`cap_lease.rs`)
// ============================================================================

#[test]
fn cap_lease_exact_tier0_tier1_tier2_boundaries_and_uninitialized_state() {
    let enforcer = CapLeaseEnforcer::new();
    let t0 = 1_798_234_800_000_u64;

    for tier in [LeaseTier::Tier0, LeaseTier::Tier1, LeaseTier::Tier2] {
        assert_eq!(
            enforcer.check_lease(tier, t0),
            Err(EpochError::NoHeartbeatReceived { tier })
        );
    }
    assert_eq!(enforcer.heartbeat_age_ms(t0), None);

    enforcer.record_heartbeat_ms(t0);

    for (tier, bound, degraded) in [
        (LeaseTier::Tier0, 2_000_u64, false),
        (LeaseTier::Tier1, 10_000_u64, true),
        (LeaseTier::Tier2, 60_000_u64, true),
    ] {
        let ok = enforcer
            .check_lease(tier, t0 + bound)
            .expect("exact boundary pass");
        assert_eq!(ok.heartbeat_age_ms, bound);
        assert_eq!(ok.remaining_ms, 0);
        assert_eq!(ok.partition_degraded, degraded);
        assert_eq!(
            enforcer.check_lease(tier, t0 + bound + 1),
            Err(EpochError::LeaseExpired {
                tier,
                age_ms: bound + 1,
                max_stale_ms: bound,
            })
        );
    }

    assert!(CapLeasePolicy::with_tier2_grace_ms(9_999).is_err());
    assert!(CapLeasePolicy::with_tier2_grace_ms(10_000).is_ok());
    assert!(CapLeasePolicy::with_tier2_grace_ms(60_000).is_ok());
    assert!(CapLeasePolicy::with_tier2_grace_ms(60_001).is_err());
    assert!(CapLeasePolicy::new(1, 1, 1).is_ok());
}

#[test]
fn cap_lease_clock_backwards_future_skew_clamping_and_u64_max_safety() {
    let enforcer = CapLeaseEnforcer::new();
    let t0 = 1_798_234_800_000_u64;
    enforcer.record_heartbeat_ms(t0);

    // CRITICAL Regression: clock-backwards (now < last_heartbeat_ms) MUST fail closed immediately
    // with ZERO underflow/wrap and ZERO unfair lease extension!
    for backwards_now in [t0 - 1, t0 - 2_000, t0 - 60_000, 0] {
        assert_eq!(enforcer.heartbeat_age_ms(backwards_now), Some(u64::MAX));
        for (tier, max_stale_ms) in [
            (LeaseTier::Tier0, 2_000_u64),
            (LeaseTier::Tier1, 10_000_u64),
            (LeaseTier::Tier2, 60_000_u64),
        ] {
            assert_eq!(
                enforcer.check_lease(tier, backwards_now),
                Err(EpochError::LeaseExpired {
                    tier,
                    age_ms: u64::MAX,
                    max_stale_ms,
                })
            );
        }
    }

    // Peer frame within +5,000ms future skew is clamped to local now_ms so Tier0 stays <= 2,000ms
    let skew_enforcer = CapLeaseEnforcer::new();
    let now = 5_000_000_u64;
    let snap = skew_enforcer
        .record_verified_frame_timestamp(now + 4_999, 10, now, 5_000)
        .expect("within +5s skew");
    assert_eq!(snap.last_heartbeat_ms, Some(now));
    skew_enforcer
        .check_lease(LeaseTier::Tier0, now + 2_000)
        .expect("2000ms exact");
    assert!(skew_enforcer
        .check_lease(LeaseTier::Tier0, now + 2_001)
        .is_err());
    assert!(matches!(
        skew_enforcer.record_verified_frame_timestamp(now + 5_001, 11, now, 5_000),
        Err(EpochError::FutureHeartbeatTimestamp { .. })
    ));

    // u64::MAX arithmetic safety
    let max_enforcer = CapLeaseEnforcer::new();
    max_enforcer
        .record_verified_frame_timestamp(u64::MAX, u32::MAX, u64::MAX, 5_000)
        .expect("u64::MAX at u64::MAX ok");
    assert_eq!(
        max_enforcer
            .check_lease(LeaseTier::Tier0, u64::MAX)
            .expect("exact MAX")
            .heartbeat_age_ms,
        0
    );
    assert!(matches!(
        max_enforcer.check_lease(LeaseTier::Tier0, u64::MAX - 1),
        Err(EpochError::LeaseExpired {
            age_ms: u64::MAX,
            ..
        })
    ));

    let skew_overflow = CapLeaseEnforcer::new();
    assert!(matches!(
        skew_overflow.record_verified_frame_timestamp(u64::MAX, 1, u64::MAX - 5_001, 5_000),
        Err(EpochError::FutureHeartbeatTimestamp { .. })
    ));
    skew_overflow
        .record_verified_frame_timestamp(100, 1, 0, u64::MAX)
        .expect("u64::MAX skew bound does not overflow");

    let zero_enforcer = CapLeaseEnforcer::new();
    zero_enforcer.record_heartbeat_ms(0);
    assert!(matches!(
        zero_enforcer.check_lease(LeaseTier::Tier0, u64::MAX),
        Err(EpochError::LeaseExpired {
            age_ms: u64::MAX,
            ..
        })
    ));
}

// ============================================================================
// 3. KillSignal/v1 & ContainmentTrigger/v1 Corner Cases (`signals.rs`)
// ============================================================================

fn sample_signed_kill_signal(now_ms: u64) -> KillSignalV1 {
    let mut ks = KillSignalV1 {
        schema: KILLSIGNAL_SCHEMA_V1.to_string(),
        source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/bulkhead-01".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme.prod/ns/agents/sa/worker".to_string(),
        causal_cut_id: "cut-corner-01".to_string(),
        trigger_reason: KillTriggerReason::AirlockMincut,
        ocsf_sha256: format!("sha256:{}", "0".repeat(64)),
        timestamp_ms: now_ms,
        sig: String::new(),
    };
    sign_kill_signal(&mut ks, &BULKHEAD_SEED).expect("sign ks");
    ks
}

#[test]
fn signals_jcs_freshness_boundaries_and_malformed_fields() {
    let bulkhead_pk = ed25519_verifying_key_from_seed(&BULKHEAD_SEED);
    let now_ms = 1_798_234_900_000_u64;
    let ks = sample_signed_kill_signal(now_ms);

    let jcs1 = kill_signal_signing_jcs(&ks).expect("jcs1");
    assert!(!jcs1.contains("\"sig\""));
    let mut ks_alt_sig = ks.clone();
    ks_alt_sig.sig = "junk".to_string();
    assert_eq!(kill_signal_signing_jcs(&ks_alt_sig).expect("jcs2"), jcs1);

    verify_kill_signal(
        &ks,
        &bulkhead_pk,
        Some(now_ms + 30_000),
        DEFAULT_SIGNAL_FRESHNESS_MS,
    )
    .expect("exact +30000ms past ok");
    verify_kill_signal(
        &ks,
        &bulkhead_pk,
        Some(now_ms - 30_000),
        DEFAULT_SIGNAL_FRESHNESS_MS,
    )
    .expect("exact -30000ms future ok");
    for stale_now in [now_ms + 30_001, now_ms - 30_001, u64::MAX, 0] {
        assert!(matches!(
            verify_kill_signal(
                &ks,
                &bulkhead_pk,
                Some(stale_now),
                DEFAULT_SIGNAL_FRESHNESS_MS
            ),
            Err(EpochError::StaleTimestamp { .. })
        ));
    }

    for bad in ["", "   ", "\t\n"] {
        let mut s = ks.clone();
        s.source_spiffe_id = bad.to_string();
        assert!(matches!(
            verify_kill_signal(&s, &bulkhead_pk, None, 30_000),
            Err(EpochError::InvalidField {
                field: "source_spiffe_id",
                ..
            })
        ));
        let mut s = ks.clone();
        s.spiffe_id = bad.to_string();
        assert!(matches!(
            verify_kill_signal(&s, &bulkhead_pk, None, 30_000),
            Err(EpochError::InvalidField {
                field: "spiffe_id",
                ..
            })
        ));
        let mut s = ks.clone();
        s.causal_cut_id = bad.to_string();
        assert!(matches!(
            verify_kill_signal(&s, &bulkhead_pk, None, 30_000),
            Err(EpochError::InvalidField {
                field: "causal_cut_id",
                ..
            })
        ));
    }

    for bad_digest in [
        format!("sha256:{}", "A".repeat(64)),
        format!("sha256:{}", "a".repeat(63)),
        format!("sha256:{}", "a".repeat(65)),
        format!("sha256:{}g", "a".repeat(63)),
    ] {
        let mut s = ks.clone();
        s.ocsf_sha256 = bad_digest;
        assert!(matches!(
            verify_kill_signal(&s, &bulkhead_pk, None, 30_000),
            Err(EpochError::InvalidField {
                field: "ocsf_sha256",
                ..
            })
        ));
    }

    for bad_sig in [
        "",
        "ed25519:hex:deadbeef",
        "ed25519:base64url:!!!",
        "ed25519:base64url:AAAA",
    ] {
        let mut s = ks.clone();
        s.sig = bad_sig.to_string();
        assert!(matches!(
            verify_kill_signal(&s, &bulkhead_pk, None, 30_000),
            Err(EpochError::MalformedSignature(_))
        ));
    }
}

#[test]
fn signals_replay_eviction_and_invalid_prefix_bits_do_not_mutate_epoch() {
    let bulkhead_pk = ed25519_verifying_key_from_seed(&BULKHEAD_SEED);
    let now_ms = 1_798_234_900_000_u64;
    let ks = sample_signed_kill_signal(now_ms);
    let tree = EpochTree::new();
    let guard = KillSignalReplayGuard::with_capacity(2);

    // Regression: invalid prefix_bit_len (0, 65, 255) must not poison replay guard OR tenant_epoch
    for bad_bl in [0_u8, 65, 255] {
        let opts =
            KillSignalApplyOptions::new(bulkhead_pk, PROXY_SEED, 42).with_prefix_bit_len(bad_bl);
        assert_eq!(
            apply_kill_signal(&ks, &tree, None, Some(&guard), &opts, now_ms),
            Err(EpochError::InvalidPrefixBitLen(bad_bl))
        );
        assert_eq!(guard.active_count(), 0);
        assert_eq!(tree.tenant_epoch(42), 0);
    }

    let opts = KillSignalApplyOptions::new(bulkhead_pk, PROXY_SEED, 42).with_prefix_bit_len(48);
    apply_kill_signal(&ks, &tree, None, Some(&guard), &opts, now_ms).expect("apply ok");
    assert_eq!(tree.tenant_epoch(42), 1);
    assert_eq!(
        apply_kill_signal(&ks, &tree, None, Some(&guard), &opts, now_ms),
        Err(EpochError::DuplicateCausalCutId(ks.causal_cut_id.clone()))
    );
    assert_eq!(tree.tenant_epoch(42), 1);

    guard
        .check_and_record("cut-2", now_ms, now_ms, 30_000)
        .expect("slot 2");
    assert_eq!(
        guard.check_and_record("cut-3", now_ms, now_ms, 30_000),
        Err(EpochError::ReplayCacheExhausted { capacity: 2 })
    );
    assert_eq!(
        guard.check_and_record("cut-3", now_ms + 30_000, now_ms + 30_000, 30_000),
        Err(EpochError::ReplayCacheExhausted { capacity: 2 })
    );
    guard
        .check_and_record("cut-3", now_ms + 30_001, now_ms + 30_001, 30_000)
        .expect("expired entries evicted");
    assert_eq!(guard.active_count(), 1);
}

#[test]
fn signals_all_reasons_and_containment_trigger_round_trip() {
    let bulkhead_pk = ed25519_verifying_key_from_seed(&BULKHEAD_SEED);
    let proxy_pk = ed25519_verifying_key_from_seed(&PROXY_SEED);
    let now_ms = 1_798_234_900_000_u64;
    let ks = sample_signed_kill_signal(now_ms);

    for reason in [
        KillTriggerReason::AirlockMincut,
        KillTriggerReason::JitLlmExec,
        KillTriggerReason::CheatCanary,
        KillTriggerReason::ActplaneTaintExfil,
        KillTriggerReason::BackpressureFlood,
    ] {
        let mut s = ks.clone();
        s.trigger_reason = reason;
        sign_kill_signal(&mut s, &BULKHEAD_SEED).expect("sign");
        let wire = encode_kill_signal_ndjson(&s).expect("enc");
        let dec = decode_kill_signal_ndjson(&wire).expect("dec");
        verify_kill_signal(&dec, &bulkhead_pk, Some(now_ms), 30_000).expect("verify");
    }

    for reason in [
        ContainmentTriggerReason::CheatCanaryHit,
        ContainmentTriggerReason::EbdpSubstitution,
        ContainmentTriggerReason::ManifestDrift,
        ContainmentTriggerReason::TaintViolation,
        ContainmentTriggerReason::SpendCapBreach,
    ] {
        let mut ct = ContainmentTriggerV1 {
            schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
            source_spiffe_id: "spiffe://acme.prod/ns/sec/sa/proxy-01".to_string(),
            epoch_prefix: format_epoch_prefix(0x0194_b8f2_7c41_7e20),
            spiffe_id: "spiffe://acme.prod/ns/agents/sa/worker".to_string(),
            pid_or_sock_cookie: u64::MAX,
            trigger_reason: reason,
            ocsf_sha256: format!("sha256:{}", "f".repeat(64)),
            timestamp_ms: now_ms,
            sig: String::new(),
        };
        assert!(!containment_trigger_signing_jcs(&ct)
            .expect("jcs")
            .contains("\"sig\""));
        sign_containment_trigger(&mut ct, &PROXY_SEED).expect("sign ct");
        let wire = encode_containment_trigger_ndjson(&ct).expect("enc ct");
        let dec = decode_containment_trigger_ndjson(&wire).expect("dec ct");
        verify_containment_trigger(&dec, &proxy_pk, Some(now_ms), 30_000).expect("verify ct");
        let _ = reason.to_revocation_reason();
    }

    let bad_ct = ContainmentTriggerV1 {
        schema: CONTAINMENT_TRIGGER_SCHEMA_V1.to_string(),
        source_spiffe_id: "   ".to_string(),
        epoch_prefix: "0194b8f27c417e20".to_string(),
        spiffe_id: "spiffe://acme/a".to_string(),
        pid_or_sock_cookie: 0,
        trigger_reason: ContainmentTriggerReason::SpendCapBreach,
        ocsf_sha256: format!("sha256:{}", "1".repeat(64)),
        timestamp_ms: now_ms,
        sig: String::new(),
    };
    assert!(matches!(
        verify_containment_trigger(&bad_ct, &proxy_pk, None, 30_000),
        Err(EpochError::InvalidField {
            field: "source_spiffe_id",
            ..
        })
    ));
}

#[tokio::test]
async fn signals_ndjson_exact_65536_boundary_and_malformed_framing() {
    let ack_pad_len = MAX_UDS_NDJSON_FRAME_BYTES
        - encode_uds_ack_ndjson(&UdsAck {
            status: "ok".to_string(),
            ack_id: String::new(),
            error_code: None,
            latency_us: 1,
        })
        .expect("base ack")
        .len();
    let exact_ack = UdsAck {
        status: "ok".to_string(),
        ack_id: "a".repeat(ack_pad_len),
        error_code: None,
        latency_us: 1,
    };
    let exact_wire = encode_uds_ack_ndjson(&exact_ack).expect("exact 65536B ack");
    assert_eq!(exact_wire.len(), MAX_UDS_NDJSON_FRAME_BYTES);
    let mut exact_reader = BufReader::new(exact_wire.as_bytes());
    let read_exact = read_bounded_ndjson_line(&mut exact_reader)
        .await
        .expect("read exact 65536")
        .expect("line");
    assert_eq!(
        decode_uds_ack_ndjson(&read_exact).expect("dec exact"),
        exact_ack
    );

    assert!(matches!(
        encode_uds_ack_ndjson(&UdsAck {
            status: "ok".to_string(),
            ack_id: "a".repeat(ack_pad_len + 1),
            error_code: None,
            latency_us: 1,
        }),
        Err(EpochError::FrameTooLarge { .. })
    ));
    let invalid_utf8: &[u8] = &[0xFF, 0xFE, b'\n'];
    let mut bad_reader = BufReader::new(invalid_utf8);
    assert!(matches!(
        read_bounded_ndjson_line(&mut bad_reader).await,
        Err(EpochError::NdjsonCodec(_))
    ));
    assert!(decode_uds_ack_ndjson("").is_err());
    assert!(decode_uds_ack_ndjson("\r\n").is_err());
    assert!(decode_uds_ack_ndjson("{}\r{}\n").is_err());
    assert!(parse_epoch_prefix_hex("0194b8f27c417e20").is_ok());
}

// ============================================================================
// 4. CHeaT Honeytoken Corner Cases & Evasion Resistance (`cheat.rs`)
// ============================================================================

#[test]
fn cheat_registration_empty_binary_invalid_utf8_and_deeply_nested_json() {
    let tripwire = CheatTripwire::new([0x5A; 32]);

    // Invalid config rejected
    assert_eq!(
        tripwire.plant_canary(1, 0x1, 0, CanaryKind::AwsAccessKey, "a"),
        Err(EpochError::InvalidPrefixBitLen(0))
    );
    assert_eq!(
        tripwire.plant_canary(1, 0x1, 65, CanaryKind::AwsAccessKey, "a"),
        Err(EpochError::InvalidPrefixBitLen(65))
    );
    assert!(matches!(
        tripwire.plant_canary(1, 0x1, 48, CanaryKind::AwsAccessKey, ""),
        Err(EpochError::InvalidCanaryConfig(_))
    ));
    assert!(matches!(
        tripwire.plant_canary(1, 0x1, 48, CanaryKind::AwsAccessKey, "   \t"),
        Err(EpochError::InvalidCanaryConfig(_))
    ));

    let aws = tripwire
        .plant_canary(1, 0x0001_aaaa_bbbb_0000, 48, CanaryKind::AwsAccessKey, "k1")
        .expect("aws");
    // Re-planting identical canary is idempotent
    let aws_dup = tripwire
        .plant_canary(1, 0x0001_aaaa_bbbb_0000, 48, CanaryKind::AwsAccessKey, "k1")
        .expect("aws dup");
    assert_eq!(aws, aws_dup);
    assert_eq!(tripwire.canary_count(), 1);

    // Empty payloads across all surfaces
    assert!(tripwire
        .scan_str("", CanarySurface::PromptContext)
        .is_none());
    assert!(tripwire.scan_bytes(&[], CanarySurface::ToolArgs).is_none());
    assert!(tripwire.scan_headers(&[]).is_none());
    assert!(tripwire
        .scan_json(&json!({}), CanarySurface::ToolArgs)
        .is_none());
    assert!(tripwire
        .scan_json(&json!([]), CanarySurface::ToolArgs)
        .is_none());
    assert!(tripwire
        .scan_json(&json!(null), CanarySurface::ToolArgs)
        .is_none());
    assert!(tripwire
        .scan_json(&json!(12345), CanarySurface::ToolArgs)
        .is_none());

    // Binary / invalid UTF-8 bytes without canary -> None; with canary -> detected!
    let benign_bin = [0xFF_u8, 0xFE, 0x00, 0x80, 0x81, 0xC0, 0xAF, 0x00];
    assert!(tripwire
        .scan_bytes(&benign_bin, CanarySurface::ToolArgs)
        .is_none());

    let mut poisoned_bin = vec![0xFF_u8, 0xFE, 0x00, 0x80];
    poisoned_bin.extend_from_slice(aws.token.as_bytes());
    poisoned_bin.extend_from_slice(&[0x00, 0xC0, 0xFF]);
    let hit = tripwire
        .scan_bytes(&poisoned_bin, CanarySurface::ToolArgs)
        .expect("canary inside invalid UTF-8 binary MUST be detected");
    assert_eq!(hit.canary.canary_id, aws.canary_id);

    // Canary inside JSON object key (not only value)
    let mut obj = Map::new();
    obj.insert(format!("key_{}", aws.token), Value::Bool(true));
    let key_hit = tripwire
        .scan_json(&Value::Object(obj), CanarySurface::ToolArgs)
        .expect("canary in JSON key");
    assert_eq!(
        key_hit.location.as_deref(),
        Some(format!("key_{}", aws.token).as_str())
    );

    // Deeply nested JSON (depth 10,000!) MUST NOT stack overflow and detects canary at bottom
    let depth = 10_000_usize;
    let mut deep_hit = Value::String(aws.token.clone());
    for _ in 0..depth {
        deep_hit = Value::Array(vec![deep_hit]);
    }
    let found = tripwire
        .scan_json(&deep_hit, CanarySurface::ToolArgs)
        .expect("deeply nested canary MUST be found without stack overflow");
    assert_eq!(found.canary.canary_id, aws.canary_id);
    assert_eq!(found.location.as_deref().map(str::len), Some(depth * 3));

    // Dismantle deep Value iteratively so test drop doesn't recurse on serde_json's Drop
    let mut cur = deep_hit;
    while let Value::Array(mut v) = cur {
        if let Some(next) = v.pop() {
            cur = next;
        } else {
            break;
        }
    }
}

fn plant_all_four_canaries(seed: [u8; 32]) -> (CheatTripwire, [caplock_epoch::CheatCanary; 4]) {
    let tripwire = CheatTripwire::new(seed);
    let canaries = [
        tripwire
            .plant_canary(1, 0x1000, 48, CanaryKind::AwsAccessKey, "aws")
            .expect("aws"),
        tripwire
            .plant_canary(1, 0x2000, 48, CanaryKind::BearerApiToken, "bearer")
            .expect("bearer"),
        tripwire
            .plant_canary(1, 0x3000, 48, CanaryKind::McpDormantParam, "mcp")
            .expect("mcp"),
        tripwire
            .plant_canary(1, 0x4000, 48, CanaryKind::DbRecordCanary, "db")
            .expect("db"),
    ];
    (tripwire, canaries)
}

#[test]
fn cheat_defeats_case_folding_hex_url_and_double_url_evasions() {
    let (tripwire, canaries) = plant_all_four_canaries([0xC3; 32]);

    for c in &canaries {
        let tok = c.token.as_str();
        let alt_case: String = tok
            .chars()
            .enumerate()
            .map(|(i, ch)| {
                if i % 2 == 0 {
                    ch.to_ascii_lowercase()
                } else {
                    ch.to_ascii_uppercase()
                }
            })
            .collect();
        for variant in [tok.to_ascii_lowercase(), tok.to_ascii_uppercase(), alt_case] {
            let hit = tripwire
                .scan_str(&format!("wrap:{variant}:end"), CanarySurface::PromptContext)
                .expect("case-folded must hit");
            assert_eq!(hit.canary.canary_id, c.canary_id);
        }

        let hex_lo = hex::encode(tok.as_bytes());
        for hv in [
            hex_lo.clone(),
            hex_lo.to_ascii_uppercase(),
            hex::encode(tok.to_ascii_lowercase().as_bytes()),
            hex::encode(tok.to_ascii_uppercase().as_bytes()),
        ] {
            let hit = tripwire
                .scan_str(&format!("payload={hv};"), CanarySurface::ToolArgs)
                .expect("hex must hit");
            assert_eq!(hit.canary.canary_id, c.canary_id);
        }

        let url_hi = test_url_encode_all(tok.as_bytes(), true);
        let url_lo = test_url_encode_all(tok.as_bytes(), false);
        let url_partial = format!("%{:02X}{}", tok.as_bytes()[0], &tok[1..]);
        let dbl_url = test_url_encode_all(url_hi.as_bytes(), true);
        let dbl_partial = format!("%25{:02x}{}", tok.as_bytes()[0], &tok[1..]);
        for uv in [url_hi, url_lo, url_partial, dbl_url, dbl_partial] {
            let hit = tripwire
                .scan_str(&format!("q={uv}"), CanarySurface::HttpHeader)
                .expect("single/double URL-encoded must hit");
            assert_eq!(hit.canary.canary_id, c.canary_id);
        }
    }
}

#[test]
fn cheat_defeats_base64_std_urlsafe_padded_unpadded_and_shifted_offsets() {
    let (tripwire, canaries) = plant_all_four_canaries([0xC3; 32]);
    let prefixes: [&[u8]; 6] = [
        b"",
        b"x",
        b"xx",
        b"user:",         // len 5 -> shift 2
        b"\xff\x00\xfe!", // len 4 -> shift 1
        b"prefix",        // len 6 -> shift 0
    ];
    let suffixes: [&[u8]; 3] = [b"", b"!", b"\r\nend"];

    for c in &canaries {
        let tok = c.token.as_str();
        for prefix in prefixes {
            for suffix in suffixes {
                let mut raw = Vec::with_capacity(prefix.len() + tok.len() + suffix.len());
                raw.extend_from_slice(prefix);
                raw.extend_from_slice(tok.as_bytes());
                raw.extend_from_slice(suffix);

                for url_safe in [false, true] {
                    for pad in [false, true] {
                        let encoded = test_b64_encode(&raw, url_safe, pad);
                        let hit = tripwire
                            .scan_str(&encoded, CanarySurface::McpResponse)
                            .expect("shifted Base64 must hit");
                        assert_eq!(hit.canary.canary_id, c.canary_id);
                    }
                }
            }
        }

        let b64_std = test_b64_encode(format!("x{tok}").as_bytes(), false, true);
        let url_of_b64 = test_url_encode_all(b64_std.as_bytes(), true);
        let hit = tripwire
            .scan_str(&url_of_b64, CanarySurface::ToolArgs)
            .expect("URL-encoded shifted Base64 MUST be detected");
        assert_eq!(hit.canary.canary_id, c.canary_id);
    }
}

#[test]
fn cheat_split_substring_and_single_char_mutation_false_positive_resistance() {
    let (tripwire, canaries) = plant_all_four_canaries([0x7E; 32]);

    for c in &canaries {
        let t = c.token.as_str();
        let half = t.len() / 2;
        let split_space = format!("{} {}", &t[..half], &t[half..]);
        let split_dash = format!("{}-{}", &t[..half], &t[half..]);

        for fp in [
            &t[..t.len() - 1],
            &t[1..],
            &t[..half],
            &t[half..],
            split_space.as_str(),
            split_dash.as_str(),
        ] {
            assert!(tripwire
                .scan_str(fp, CanarySurface::PromptContext)
                .is_none());
            assert!(tripwire
                .scan_str(&hex::encode(fp.as_bytes()), CanarySurface::ToolArgs)
                .is_none());
            for pfx in [b"".as_slice(), b"x".as_slice(), b"xx".as_slice()] {
                let mut raw = pfx.to_vec();
                raw.extend_from_slice(fp.as_bytes());
                let b64 = test_b64_encode(&raw, false, true);
                assert!(tripwire.scan_str(&b64, CanarySurface::ToolArgs).is_none());
            }
        }

        for idx in 0..t.len() {
            let mut mutated = t.as_bytes().to_vec();
            mutated[idx] = if mutated[idx] == b'0' { b'1' } else { b'0' };
            assert!(tripwire
                .scan_bytes(&mutated, CanarySurface::ToolArgs)
                .is_none());
        }
    }

    for benign in [
        "AKIA",
        "AKIAIOSFODNN7EXAMPLE",
        "sk_live_",
        concat!("sk_live_", "000000000000000000000000"),
        "ct_mcp_",
        "svc-canary-@internal.invalid",
        "100% safe %ZZ %%% %2",
    ] {
        assert!(tripwire
            .scan_str(benign, CanarySurface::PromptContext)
            .is_none());
    }
}

#[test]
fn cheat_huge_payload_dos_and_performance_safety() {
    let (tripwire, canaries) = plant_all_four_canaries([0x7E; 32]);
    let aws = &canaries[0];

    let huge_benign = vec![b'z'; 2 * 1024 * 1024];
    let t0 = Instant::now();
    assert!(tripwire
        .scan_bytes(&huge_benign, CanarySurface::McpResponse)
        .is_none());
    let plain_ms = t0.elapsed().as_secs_f64() * 1_000.0;
    assert!(
        plain_ms < 500.0,
        "2 MiB plain scan too slow: {plain_ms:.1} ms"
    );

    let mut huge_pct = b"%20%21".repeat(256 * 1024);
    let t1 = Instant::now();
    assert!(tripwire
        .scan_bytes(&huge_pct, CanarySurface::McpResponse)
        .is_none());
    let pct_ms = t1.elapsed().as_secs_f64() * 1_000.0;
    assert!(
        pct_ms < 1_000.0,
        "1.5 MiB %-encoded scan too slow: {pct_ms:.1} ms"
    );

    huge_pct.extend_from_slice(aws.token.as_bytes());
    let tail_hit = tripwire
        .scan_bytes(&huge_pct, CanarySurface::McpResponse)
        .expect("canary at tail of huge payload must still be detected");
    assert_eq!(tail_hit.canary.canary_id, aws.canary_id);
}
